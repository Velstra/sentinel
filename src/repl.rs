//! The interactive `configure` shell: command execution shared by the
//! interactive (rustyline, with tab-completion) and piped (plain stdin) paths.

use std::borrow::Cow;
use std::path::{Path, PathBuf};

use std::io::IsTerminal;

use anyhow::{Context, Result, anyhow};
use rustyline::{
    Helper, completion::Completer, completion::Pair, highlight::Highlighter, hint::Hinter,
    validate::Validator,
};

use crate::agent_start::{self, Next};
use crate::{compile, session::Session, system, ui};

/// Where the velstra agent reads its compiled config from (writable runtime
/// path, not the read-only image).
pub const DEFAULT_VELSTRA_OUT: &str = "/run/sentinel/velstra.toml";
/// The systemd unit running the data plane.
pub const DEFAULT_UNIT: &str = "velstra.service";
/// Where the Wren routing daemon reads its compiled config from.
pub const DEFAULT_WREN_OUT: &str = "/run/sentinel/wren.toml";
/// The systemd unit running the routing daemon.
pub const DEFAULT_WREN_UNIT: &str = "wren.service";

/// How `commit` applies the validated config to the running system.
pub struct Apply {
    /// Where to write the compiled velstra agent config.
    pub velstra_out: PathBuf,
    /// The systemd unit running the data plane (reloaded after writing).
    pub unit: String,
    /// Where to write the compiled Wren routing config.
    pub wren_out: PathBuf,
    /// The systemd unit running the routing daemon (reloaded after writing).
    pub wren_unit: String,
    /// Whether to actually touch the live system. Off-box / in tests this is
    /// false: `commit` validates only; `save` persists without live apply.
    pub enabled: bool,
}

impl Apply {
    /// Apply disabled — validate + save only.
    ///
    /// Used off-box, in tests, and by the installer wizard: the wizard is
    /// building a document for a system that does not exist yet, so applying it
    /// to the *live* medium would configure the installer rather than the
    /// appliance being installed.
    pub fn off() -> Self {
        Self {
            velstra_out: PathBuf::from(DEFAULT_VELSTRA_OUT),
            unit: DEFAULT_UNIT.to_string(),
            wren_out: PathBuf::from(DEFAULT_WREN_OUT),
            wren_unit: DEFAULT_WREN_UNIT.to_string(),
            enabled: false,
        }
    }

    /// Apply enabled: the box's own runtime paths and units, as `configure`
    /// on the appliance commits.
    pub fn on() -> Self {
        Self {
            enabled: true,
            ..Self::off()
        }
    }
}

/// Run one command line against the session. Returns `true` when the session
/// should exit (`exit`/`quit`). Errors are printed, not propagated, so the shell
/// keeps running.
/// Split a command line into words.
///
/// Whitespace separates, a `"` groups, and `\"` inside a group is a literal
/// quote. Without the grouping, a value containing a space could not be typed at
/// all: `set pki ca house common-name "Velstra Test CA"` arrived as five words
/// and the quotes ended up *inside* the value, where the subject validator
/// rightly refused them. Every free-text field — a description, a portal
/// message, an SNMP location — was unreachable the same way.
///
/// A `#` that *starts a word* begins a comment; one inside a word does not, and
/// one inside quotes is text. The reason for the rule: a password may contain
/// `#` and must survive, while a pasted block of documented commands — or a
/// saved `.cli` file with a header — must not fail on its own explanation.
///
/// A control character can never be part of a word (audit 8b6181, CTRL-08):
/// systemd reads a lone CR as a line break, so a CR kept inside a quoted value
/// became a second directive in whichever unit the value reached. Outside a
/// word, whitespace control characters (a tab, the CR of a CRLF file) still
/// only separate words; anything else is refused with the line, naming the
/// character and never the value, which may be a password.
pub(crate) fn split_line(line: &str) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    let mut word = String::new();
    let mut have_word = false;
    let mut quoted = false;
    let mut escape = false;
    for c in line.chars() {
        if crate::textcheck::is_forbidden(c) && (quoted || escape || !c.is_whitespace()) {
            anyhow::bail!(
                "the line contains the control character U+{:04X}, which no value may hold",
                c as u32
            );
        }
        if escape {
            word.push(c);
            escape = false;
            continue;
        }
        match c {
            '\\' if quoted => escape = true,
            // A quote groups only where a word *begins*. One inside a word is an
            // ordinary character, because it already was: a Suricata rule says
            // `msg:"…"` and a saved `.cli` carries it verbatim, so treating that
            // quote as grouping would silently strip it and change the rule. The
            // capability that was missing is `description "two words"`, and that
            // is what this adds — nothing more.
            '"' if !have_word || quoted => {
                quoted = !quoted;
                have_word = true; // `""` is an empty word, not no word
            }
            c if c.is_whitespace() && !quoted => {
                if have_word {
                    out.push(std::mem::take(&mut word));
                    have_word = false;
                }
            }
            '#' if !quoted && !have_word => return Ok(out), // a comment starts here
            c => {
                word.push(c);
                have_word = true;
            }
        }
    }
    if have_word {
        out.push(word);
    }
    Ok(out)
}

pub fn exec_line(session: &mut Session, act: &Apply, ctx: &mut Vec<String>, line: &str) -> bool {
    let owned = match split_line(line) {
        Ok(words) => words,
        Err(e) => {
            eprintln!("{} {e}", ui::red("error:"));
            note_refusal();
            return false;
        }
    };
    let args: Vec<&str> = owned.iter().map(String::as_str).collect();

    // `service` is what VyOS calls this subtree and what people type; the config
    // file's table is `[services]`, so the tree is spelled that way. Accept the
    // singular — but ONLY where a subtree name belongs. Rewriting the word
    // wherever it appears also rewrote it inside a rule description, which is
    // free text, and silently changed what an operator had written.
    let mut args = args;
    if args.len() > 1
        && matches!(args[0], "set" | "delete" | "show" | "edit" | "comment")
        && args[1] == "service"
    {
        args[1] = "services";
    }
    let args = args;
    let Some((&cmd, rest)) = args.split_first() else {
        return false; // blank line
    };

    // The `edit` context is an implicit path prefix for set/delete/show
    // (VyOS-style): `edit firewall rule web` + `set action drop` ≡
    // `set firewall rule web action drop`.
    let with_ctx = |rest: &[&str]| -> Vec<String> {
        ctx.iter()
            .cloned()
            .chain(rest.iter().map(|s| s.to_string()))
            .collect()
    };

    let result: Result<()> = match cmd {
        "set" => {
            let full = with_ctx(rest);
            let view: Vec<&str> = full.iter().map(String::as_str).collect();
            let result = session.set(&view);
            // A key or seed `generate` just minted: the one time it is shown.
            for line in crate::session::take_generated() {
                println!("{line}");
            }
            result
        }
        "delete" | "del" => {
            let full = with_ctx(rest);
            let view: Vec<&str> = full.iter().map(String::as_str).collect();
            session.delete(&view)
        }
        "show" => (|| -> Result<()> {
            // What you are looking at is *your* candidate. If somebody else has
            // committed since you started, say so here — this is where an
            // operator looks to find out what the box is doing, and letting them
            // read a stale answer is how two people undo each other's work.
            if session.committed_elsewhere()?.is_some() {
                eprintln!(
                    "{}",
                    ui::yellow(
                        "note: another session has committed since you started. What follows \
                         is your candidate, not what the box is running — `compare running` \
                         shows the difference, `discard` adopts theirs."
                    )
                );
            }
            let full = with_ctx(rest);
            match full.first() {
                None => print!("{}", session.show()),
                Some(section) => print!("{}", session.show_checked(section)?),
            }
            Ok(())
        })(),
        "edit" => {
            if rest.is_empty() {
                Err(anyhow!("edit needs a path, e.g. `edit firewall rule web`"))
            } else {
                // Deep validation: accept any path that names an interior node of
                // the grammar (an instance name is allowed even before it exists —
                // creation happens on the first `set` inside), reject garbage with
                // a hint listing what IS valid there.
                let full = with_ctx(rest);
                if is_interior_node(&full) {
                    *ctx = full;
                    announce_context(ctx);
                    Ok(())
                } else {
                    Err(edit_error(&full))
                }
            }
        }
        // `up` moves one level towards the top; a keyword+instance pair
        // (`interface eth0`) counts as ONE level.
        "up" => {
            pop_level(ctx);
            announce_context(ctx);
            Ok(())
        }
        "top" => {
            ctx.clear();
            announce_context(ctx);
            Ok(())
        }
        // VyOS `run`: run an operational command without leaving config mode.
        "run" => match std::env::current_exe() {
            Ok(exe) => {
                let status = std::process::Command::new(exe).args(rest).status();
                match status {
                    Ok(status) if status.success() => Ok(()),
                    Ok(status) => Err(anyhow!("operational command failed: {status}")),
                    Err(e) => Err(anyhow!("running operational command: {e}")),
                }
            }
            Err(e) => Err(anyhow!("resolving the sentinel binary: {e}")),
        },
        "compare" => do_compare(session, rest),
        "commit" => return commit(session, act),
        "commit-confirm" => return commit_confirm_line(session, act, rest),
        "confirm" => crate::confirm::confirm(act, rest.first().copied()),
        "rollback" => return rollback_line(session, act, rest),
        "save" => (|| -> Result<()> {
            // A save never confirms a trial implicitly, including --no-apply
            // or exports from an appliance. Keep admission and persistence in
            // one mutation interval so a timer cannot appear between them.
            let _lock = system::apply_lock()?;
            crate::confirm::ensure_idle_for_write(act.enabled)?;
            if act.enabled {
                session.ensure_current()?;
            }
            let to = rest.first().map(Path::new);
            // On the appliance `save` writes what is running (CTRL-14); off-box
            // there is no running system and the file being edited is the
            // whole point, so the candidate is written.
            let saved = if act.enabled {
                session.save_running(to)
            } else {
                session.save_offline(to)
            };
            saved.map(|p| {
                if act.enabled && to.is_none() {
                    crate::boot_fallback::clear_status();
                    crate::boot_fallback::clear_legacy();
                }
                eprintln!(
                    "{} saved {} (persists across reboot)",
                    ui::green("✔"),
                    p.display()
                );
            })
        })(),
        "discard" => (|| {
            if act.enabled {
                *session = Session::load_live(session.config_path())?;
            } else {
                session.discard()?;
            }
            eprintln!("discarded edits; candidate reloaded");
            Ok(())
        })(),
        "exit" | "quit" => {
            // VyOS: inside an edit context, `exit` returns to the top of the
            // tree; only at the top does it leave configuration mode.
            if !ctx.is_empty() {
                ctx.clear();
                announce_context(ctx);
                return false;
            }
            if session.dirty() {
                eprintln!(
                    "{}",
                    ui::yellow("warning: uncommitted edits (use `commit`/`save`, or `discard`)")
                );
            }
            // Leaving the CLI leaves the box. Anything else hands the next
            // person who walks up to the console a logged-in shell with the
            // configuration of a firewall behind it. Best-effort and only
            // inside a real login session: run from a script or a pipe, there
            // is no session to end and this is a no-op.
            if std::io::stdin().is_terminal()
                && let Err(e) = crate::system::terminate_own_session()
            {
                eprintln!("{}", ui::dim(&format!("(not logging out: {e})")));
            }
            return true;
        }
        "help" => {
            match rest.first() {
                None => eprint!("{}", help_overview()),
                Some(name) => match help_command(name) {
                    Some(text) => eprint!("{text}"),
                    None => eprintln!("no help for {name:?} — `help` lists all commands"),
                },
            }
            Ok(())
        }
        // Anything else is not a command. The grammar is deliberately explicit
        // (pure VyOS): a bare config path is NOT a shorthand for set/edit, so
        // every line means exactly one thing. The error still points migrating
        // fingers in the right direction (renamed spellings, node hints, typos).
        _ => Err(unknown_command(cmd, rest, ctx)),
    };
    if let Err(e) = result {
        eprintln!("{} {e}", ui::red("error:"));
        FAILED_LINES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    false
}

/// How many lines this process has refused.
///
/// A non-interactive `configure` printed each refusal and then exited 0, so
/// every caller that judged by exit status — a script, and the REST API, which
/// reports `"ok": <exit status>` — announced success for a configuration that
/// was never made.
static FAILED_LINES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The number of refused lines so far, for a caller that has to answer for them.
pub fn failed_lines() -> usize {
    FAILED_LINES.load(std::sync::atomic::Ordering::Relaxed)
}

/// Record a refusal that did not travel back as an `Err` from [`exec_line`].
///
/// `commit`, `commit-confirm` and `rollback` return early — they decide for
/// themselves whether to leave the session, so their result cannot be the
/// dispatcher's `Result`. That put them outside the accounting above, and a
/// *commit* refused by validation is the refusal a script most needs to hear
/// about: `sentinel configure` printed the error and exited 0.
pub(crate) fn note_refusal() {
    FAILED_LINES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// The child keywords the grammar offers directly beneath `path` (an absolute
/// config path, i.e. relative to the top of the tree). Reuses the completion
/// tables so `edit`/context-entry validity stays in lockstep with Tab/`?`.
fn child_keywords(path: &[String]) -> Vec<&'static str> {
    let mut toks: Vec<&str> = Vec::with_capacity(path.len() + 1);
    toks.push("set");
    toks.extend(path.iter().map(String::as_str));
    candidates(&toks).iter().map(|(k, _)| *k).collect()
}

/// Whether `path` names an interior node we can descend into — used by `edit`
/// and by unknown_command's `edit` hint. An instance-name position
/// (`firewall rule web`, `interface eth0`) counts as interior even before the
/// instance exists; creation happens on the first `set` inside.
fn is_interior_node(path: &[String]) -> bool {
    !path.is_empty() && !child_keywords(path).is_empty()
}

/// Pop one *level* off the edit context: drop the last token, then keep dropping
/// trailing tokens until the context is empty or again names a real interior
/// node. This steps `up` one level even when a level spans a keyword+instance
/// pair (`interface eth0`, `firewall rule web`, `… neighbor X`).
fn pop_level(ctx: &mut Vec<String>) {
    ctx.pop();
    while !ctx.is_empty() && !is_interior_node(ctx) {
        ctx.pop();
    }
}

/// The error for an `edit`/descend to an unknown path: point at the first bad
/// token and list what WOULD be valid at that level.
fn edit_error(full: &[String]) -> anyhow::Error {
    for cut in (0..full.len()).rev() {
        let kids = child_keywords(&full[..cut]);
        if !kids.is_empty() {
            return anyhow!(
                "unknown config node {:?} — valid here: {}",
                full[cut],
                kids.join(" | ")
            );
        }
    }
    anyhow!(
        "unknown config node {:?}",
        full.first().map(String::as_str).unwrap_or("")
    )
}

/// Render the edit context as the VyOS/JunOS banner line: `[edit]` at the top,
/// `[edit firewall rule web]` inside a subtree. The interactive loop prints it
/// (dimmed) above the prompt while a context is active; command handlers print
/// it whenever the context changes.
pub fn edit_banner(ctx: &[String]) -> String {
    match ctx.is_empty() {
        true => "[edit]".to_string(),
        false => format!("[edit {}]", ctx.join(" ")),
    }
}

/// Print the context banner after a context change (`edit`/`up`/`top`/`exit`).
fn announce_context(ctx: &[String]) {
    eprintln!("{}", ui::cyan(&edit_banner(ctx)));
}

/// Edit distance for did-you-mean suggestions on mistyped commands.
fn levenshtein(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != *cb);
            cur.push((prev[j] + cost).min(prev[j + 1] + 1).min(cur[j] + 1));
        }
        prev = cur;
    }
    prev[b.len()]
}

/// The command closest to `word` (edit distance ≤ 2), if any.
fn closest_command(word: &str) -> Option<&'static str> {
    COMMANDS
        .iter()
        .map(|(k, _)| (levenshtein(word, k), *k))
        .filter(|(d, _)| *d <= 2)
        .min_by_key(|(d, _)| *d)
        .map(|(_, k)| k)
}

/// The error for a first token that is not a command. Strict on grammar,
/// generous on guidance: retired spellings name their replacement, a config
/// node typed bare gets the explicit `set`/`edit` spellings, and a typo gets
/// the nearest command.
fn unknown_command(cmd: &str, rest: &[&str], ctx: &[String]) -> anyhow::Error {
    let renamed = match cmd {
        "no" => Some("delete"),
        "do" => Some("run"),
        "end" => Some("top"),
        _ => None,
    };
    if let Some(new) = renamed {
        return anyhow!("`{cmd}` is not a command here — use `{new}`");
    }
    // A config keyword typed bare (e.g. `interface eth0` or, inside a rule
    // context, `action accept`): show the explicit spellings.
    let mut toks: Vec<&str> = vec!["set"];
    toks.extend(ctx.iter().map(String::as_str));
    if candidates(&toks).iter().any(|(k, _)| *k == cmd) {
        let path = std::iter::once(cmd)
            .chain(rest.iter().copied())
            .collect::<Vec<_>>()
            .join(" ");
        // Offer `edit` only when the path really names a subtree (context-
        // relative); a leaf like `action accept` gets just the `set` spelling.
        let full: Vec<String> = ctx
            .iter()
            .cloned()
            .chain(std::iter::once(cmd.to_string()))
            .chain(rest.iter().map(|s| (*s).to_string()))
            .collect();
        return match is_interior_node(&full) {
            true => anyhow!(
                "{cmd:?} is a config node, not a command — `set {path} …` sets a value, \
                 `edit {path}` enters the subtree"
            ),
            false => anyhow!("{cmd:?} is a config node, not a command — use `set {path}`"),
        };
    }
    match closest_command(cmd) {
        Some(s) => {
            anyhow!("unknown command {cmd:?} — did you mean `{s}`? (`help` lists all commands)")
        }
        None => anyhow!("unknown command {cmd:?} — `help` lists all commands"),
    }
}

/// `commit`: validate the candidate, then — if enabled — apply it to
/// the **running** system: recompile the firewall and reload the velstra data
/// plane, and set the hostname live. No rebuild, no reboot. Never exits the
/// shell. Returns `false`.
fn commit(session: &mut Session, act: &Apply) -> bool {
    // Before the lock: the downloads and lookups the apply will fold in.
    if act.enabled
        && let Ok(candidate) = session.preview()
    {
        refresh_groups(&candidate);
    }
    let _transaction = match system::apply_lock() {
        Ok(lock) => lock,
        Err(error) => {
            eprintln!("error: {error:#}");
            note_refusal();
            return false;
        }
    };
    // A candidate cannot erase a concurrent write or bypass a protected trial
    // with --no-apply on the appliance. Off-box validation remains portable.
    let admission = crate::confirm::ensure_idle_for_write(act.enabled).and_then(|()| {
        if act.enabled {
            session.ensure_current()
        } else {
            Ok(())
        }
    });
    if let Err(error) = admission {
        eprintln!("error: {error:#}");
        note_refusal();
        return false;
    }
    // Both baselines the lockout warning compares against, read before anything
    // moves: the saved file is what the next boot loads, and the running
    // snapshot is what an *earlier* commit applied — which this commit is about
    // to overwrite with its own.
    let baselines = (|| -> Result<_> {
        if act.enabled {
            // Do not turn a root-only recovery baseline into None. The session
            // reader and its rollback reader need the same privilege boundary.
            Ok((
                Session::read_saved_at(session.config_path())?,
                Session::read_running_at(Path::new(Session::RUNNING))?
                    .map(|text| crate::config::Appliance::from_toml(&text))
                    .transpose()?,
            ))
        } else {
            Ok((
                crate::config::Appliance::load(session.config_path()).ok(),
                Session::running_snapshot()
                    .and_then(|text| crate::config::Appliance::from_toml(&text).ok()),
            ))
        }
    })();
    let (saved_before, running_before) = match baselines {
        Ok(baselines) => baselines,
        Err(error) => {
            eprintln!("error: reading recovery configuration: {error:#}");
            note_refusal();
            return false;
        }
    };
    // From here to the recorded RUNNING the commit must finish or roll back,
    // whatever happens to the terminal (CTRL-15).
    // Off-box nothing live is touched and there is nothing to protect.
    let guard = act.enabled.then(crate::commit_guard::Guard::enter);
    let committed = commit_admitted(session, act, saved_before, running_before);
    let deferred = guard
        .as_ref()
        .and_then(crate::commit_guard::Guard::deferred);
    drop(guard);
    if let Some(signal) = deferred {
        eprintln!(
            "{}",
            ui::yellow(&format!(
                "note: signal {signal} arrived during the commit and was deferred until it finished"
            ))
        );
    }
    committed
}

/// The part of `commit` after admission: validate, activate, record.
fn commit_admitted(
    session: &mut Session,
    act: &Apply,
    saved_before: Option<crate::config::Appliance>,
    running_before: Option<crate::config::Appliance>,
) -> bool {
    // T4.8-bkcommit: which HA role this commit is made under, read before it
    // applies (the apply itself may restart the agent).
    let ha_role = act
        .enabled
        .then(|| crate::ha::role_before_commit(running_before.as_ref().or(saved_before.as_ref())))
        .flatten();
    let appliance = match session.commit() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e:#}");
            note_refusal();
            return false;
        }
    };
    let summary = format!(
        "{} interface(s), {} rule(s)",
        appliance.interfaces.len(),
        appliance.rules.len()
    );
    for w in appliance.warnings() {
        eprintln!("{} {w}", ui::yellow("warning:"));
    }
    if let Some(before) = running_before.as_ref().or(saved_before.as_ref())
        && let Some(w) = crate::wren::restart_warning(before, &appliance)
    {
        eprintln!("{} {w}", ui::yellow("warning:"));
    }
    // Not a property of the configuration — a property of the box it is being
    // committed to — so it is said here rather than in `warnings()`, which is
    // pure. This is the moment the operator asked for a schedule to take
    // effect, and the moment to say the box does not know what time it is.
    if let Some(w) = crate::clock::schedule_warning(&appliance) {
        eprintln!("{} {w}", ui::yellow("warning:"));
    }

    if !act.enabled {
        eprintln!("{} commit ok (validated): {summary}", ui::green("✔"));
        eprintln!(
            "{}",
            ui::dim("  note: live apply disabled (off-box or --no-apply)")
        );
        return false;
    }

    // VyOS semantics: commit applies to the RUNNING system only. It does not
    // persist — `save` writes the boot config so a change survives reboot.
    let old_host = system::current_hostname();
    eprintln!("commit: {summary}; applying to the running system…");
    // The reconcile target for a failed broad apply: the config the box was
    // running before this commit (the live snapshot, or the saved file if there
    // is no snapshot yet). `net::apply` is level-triggered, so re-applying it
    // rolls a partial failure back to last-good instead of leaving a mix.
    let last_good = running_before.as_ref().or(saved_before.as_ref());
    if let Err(e) = apply_live(&appliance, act, last_good) {
        let message = apply_error_message(
            &anyhow!(e.to_string()),
            [
                Some(&appliance),
                running_before.as_ref(),
                saved_before.as_ref(),
            ]
            .into_iter()
            .flatten(),
        );
        eprintln!("{} applying config: {message}", ui::red("error:"));
        // The refusal was only ever on this terminal (PERF-06); the next person
        // to look at the box must be able to find it.
        crate::journal::note(
            crate::journal::Severity::Error,
            "sentinel-commit",
            &format!("commit refused while applying: {message}"),
        );
        // Admitted but not applied: the candidate is not what runs.
        session.mark_uncommitted();
        note_refusal();
        return false;
    }
    // Record what this commit applied, so the *next* session can tell the box
    // has moved on — but only AFTER apply succeeded. Writing it earlier meant a
    // failed apply (which rolls back) left running.toml permanently claiming a
    // config that was never run, and the next operator's `save` would then read
    // as overwriting phantom work. Only when it was really applied — an off-box
    // `--no-apply` edit changed nothing about what is running.
    if let Err(error) = appliance
        .to_toml()
        .and_then(|toml| session.note_committed(&toml))
    {
        eprintln!(
            "{} configuration applied, but the running snapshot could not be recorded: {error:#}",
            ui::red("error:")
        );
        note_refusal();
        return false;
    }
    // This session showed every rule the boot ran as the previous version
    // enforced it the way it is written, and the commit validated: each one
    // was fixed or deleted, so what is running no longer holds any of them.
    crate::boot_fallback::clear_legacy();
    if appliance.system.hostname != old_host {
        eprintln!("  hostname: {old_host} -> {}", appliance.system.hostname);
    }
    // Queue the applied intent durably; a down peer is retried by the worker.
    // Local API updates queue too; received revisions never do.
    if let Err(e) = crate::configsync::enqueue(&appliance, last_good) {
        eprintln!("{} config-sync: {e}", ui::yellow("warning:"));
    }
    eprintln!(
        "{} commit ok: applied live {}",
        ui::green("✔"),
        ui::dim("(not persisted — `save` to keep across reboot)")
    );
    warn_of_pending_routes(&appliance);
    if let Some(status) = ha_role
        && let Some(w) = crate::ha::commit_role_warning(
            appliance.system.ha.as_ref().is_some_and(|h| h.enabled),
            status.as_ref(),
        )
    {
        eprintln!("{} {w}", ui::yellow("warning:"));
    }
    // Last, and only when this commit really changed the way in: the line above
    // says "not persisted" about every commit, which is exactly why it stops
    // being read. `commit-confirm` deliberately does not do this — its whole
    // mechanism is a timer that puts the saved config back, so an unsaved
    // change to management access is what the operator asked for.
    if let Some(u) =
        crate::lockout::unsaved_access(saved_before.as_ref(), running_before.as_ref(), &appliance)
    {
        eprint!("{} {}", ui::yellow("warning:"), u.message());
    }
    false
}

/// Name the static routes of an applied configuration that are not in use.
pub(crate) fn warn_of_pending_routes(appliance: &crate::config::Appliance) {
    for warning in crate::pending_routes::report(appliance) {
        eprintln!("{} {warning}", ui::yellow("warning:"));
    }
}

/// `commit-confirm [minutes]`: apply live + arm the auto-rollback timer (roadmap
/// C21). Parses the optional window (default [`crate::confirm::
/// DEFAULT_CONFIRM_MINUTES`]) and never exits the shell. Returns `false`.
fn commit_confirm_line(session: &mut Session, act: &Apply, rest: &[&str]) -> bool {
    // Before the lock `commit_confirm` takes: the downloads and lookups.
    if act.enabled
        && let Ok(candidate) = session.preview()
    {
        refresh_groups(&candidate);
    }
    let minutes = match rest.first() {
        None => crate::confirm::DEFAULT_CONFIRM_MINUTES,
        Some(s) => match s.parse::<u32>() {
            Ok(m) if m >= 1 => m,
            _ => {
                eprintln!("error: commit-confirm <minutes> must be a positive integer");
                note_refusal();
                return false;
            }
        },
    };
    if let Err(e) = crate::confirm::commit_confirm(session, act, minutes) {
        eprintln!("error: {e:#}");
        note_refusal();
    }
    false
}

/// `compare [<N> [<M>]]`: diff the candidate against the saved config (no args),
/// against archived revision N (one arg), or revision N against revision M (two
/// args) — the VyOS `compare` spellings. Prints the diff or a "no differences"
/// note.
fn do_compare(session: &Session, rest: &[&str]) -> Result<()> {
    let rev = |s: &str| -> Result<usize> {
        s.parse::<usize>().map_err(|_| {
            anyhow!("compare: {s:?} is not a revision number (see `run show system commit`)")
        })
    };
    let diff = match rest {
        [] => session.compare()?,
        ["running"] => session.compare_running()?,
        [n] => session.compare_revision(rev(n)?)?,
        [n, m] => session.compare_revisions(rev(n)?, rev(m)?)?,
        _ => {
            return Err(anyhow!(
                "compare [running | <rev> [<rev>]] — against the running config, or 0-2 revisions"
            ));
        }
    };
    if diff.is_empty() {
        eprintln!("no differences");
    } else {
        print!("{diff}");
        if matches!(rest, [] | ["running"])
            && let Some(w) = session.routing_restart_warning()
        {
            eprintln!("{} {w}", ui::yellow("warning:"));
        }
    }
    Ok(())
}

/// `rollback <N>`: revert the running system to archived revision N (0 = newest)
/// — the config-history counterpart to `commit-confirm` (roadmap C21). Never
/// exits the shell. Returns `false`.
fn rollback_line(session: &mut Session, act: &Apply, rest: &[&str]) -> bool {
    let Some(n) = rest.first().and_then(|s| s.parse::<usize>().ok()) else {
        eprintln!("error: rollback <N> needs a revision number (see `run show system commit`)");
        note_refusal();
        return false;
    };
    let restored = (|| {
        // An archived revision is a new configuration replacement, not the
        // explicit cancellation/recovery of an existing protected trial.
        let _lock = system::apply_lock()?;
        crate::confirm::ensure_idle_for_write(act.enabled)?;
        crate::safe_apply::ensure_writable(session.config_path())?;
        if act.enabled {
            session.ensure_current()?;
        }
        // Like commit: finish or roll back whatever happens to the terminal.
        let _guard = act.enabled.then(crate::commit_guard::Guard::enter);
        crate::archive::rollback(session, act, n)
    })();
    match restored {
        Ok(()) => eprintln!("rolled back to revision {n} (applied live + saved)."),
        Err(e) => {
            eprintln!("error: {e:#}");
            note_refusal();
        }
    }
    false
}

/// A stack of best-effort undo actions, run in reverse when a later apply stage
/// fails, so a partial `commit` never leaves the running system in a state
/// *worse* than "commit refused" (e.g. a new firewall live over stale routing).
/// A named best-effort undo action.
type UndoStep = (&'static str, Box<dyn FnOnce() -> Result<()>>);

struct Rollback {
    steps: Vec<UndoStep>,
}

impl Rollback {
    fn new() -> Self {
        Self { steps: Vec::new() }
    }

    fn push(&mut self, what: &'static str, undo: impl FnOnce() -> Result<()> + 'static) {
        self.steps.push((what, Box::new(undo)));
    }

    /// The apply completed: nothing is left to undo.
    fn disarm(&mut self) {
        self.steps.clear();
    }

    /// Run every recorded undo in reverse order. Returns the names of any that
    /// themselves failed, so the operator learns exactly what is left
    /// inconsistent (rather than a bare "commit failed").
    fn unwind(mut self) -> Vec<String> {
        let mut failures = Vec::new();
        for (what, undo) in std::mem::take(&mut self.steps).into_iter().rev() {
            if let Err(e) = undo() {
                failures.push(format!("{what} ({e})"));
            }
        }
        failures
    }
}

/// A rollback stack dropped while still armed — the apply was abandoned by a
/// panic between two stages — undoes what it recorded rather than leaving the
/// earlier stages live over a later one that never ran (CTRL-15).
impl Drop for Rollback {
    fn drop(&mut self) {
        for (what, undo) in std::mem::take(&mut self.steps).into_iter().rev() {
            if let Err(error) = undo() {
                eprintln!("warning: undoing {what} after an abandoned apply: {error:#}");
            }
        }
    }
}

/// Write `bytes` to `path` via a temp file + rename, so a reader never sees a
/// half-written config.
fn atomic_install(path: &Path, bytes: &[u8]) -> Result<()> {
    crate::system::write_compiled(path, bytes)
}

/// Restore a config file to a snapshot taken before the apply: rewrite the old
/// contents, or remove the file if there was none.
fn restore_file(path: &Path, prev: Option<&[u8]>) -> Result<()> {
    match prev {
        Some(bytes) => atomic_install(path, bytes),
        None => match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).with_context(|| format!("removing {}", path.display())),
        },
    }
}

/// A missing baseline is distinct from one we could not read. Refuse the latter
/// before publishing any candidate or advancing the mutation generation.
fn read_previous_file(path: &Path) -> Result<Option<Vec<u8>>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    // Compiled runtime files are regular files, never symlinks/devices/FIFOs.
    // 64MiB deliberately accommodates large generated route/rule inventories
    // while bounding allocation and rejecting a growing/untrusted baseline.
    const MAX_COMPILED_BYTES: u64 = 64 * 1024 * 1024;
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("opening previous {}", path.display()));
        }
    };
    let metadata = file
        .metadata()
        .context("inspecting previous compiled file")?;
    anyhow::ensure!(
        metadata.is_file(),
        "previous compiled configuration is not a regular file"
    );
    anyhow::ensure!(
        metadata.len() <= MAX_COMPILED_BYTES,
        "previous compiled configuration exceeds 64MiB limit"
    );
    let mut bytes = Vec::new();
    file.take(MAX_COMPILED_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading previous {}", path.display()))?;
    anyhow::ensure!(
        bytes.len() as u64 <= MAX_COMPILED_BYTES,
        "previous compiled configuration exceeds 64MiB limit"
    );
    Ok(Some(bytes))
}

#[derive(Debug)]
enum ServiceRecovery {
    Restored,
    Incomplete(anyhow::Error),
}

/// Keep recovery separate from the original failure until the common error
/// boundary decides whether a clean rollback can truthfully be reported.
#[derive(Debug)]
struct ServiceApplyFailure {
    cause: anyhow::Error,
    recovery: ServiceRecovery,
}

impl std::fmt::Display for ServiceApplyFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("compiled service apply failed")
    }
}

impl std::error::Error for ServiceApplyFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.cause.as_ref())
    }
}

/// Private dependency injection: production always uses the fixed system
/// adapter; tests supply replies without replacing binaries or environment.
trait ServiceControl: Clone + 'static {
    fn launch_changed(&self) -> bool {
        false
    }
    fn restore_launch(&self) -> Result<()> {
        Ok(())
    }
    fn reload(&self, unit: &str, previous: Option<&[u8]>, next: &[u8]) -> Result<()>;
    /// Bring `unit` back to `previous`. `installed` is what it may run now; `None` if it
    /// has to start anew whatever that is.
    fn restore(&self, unit: &str, installed: Option<&[u8]>, previous: &[u8]) -> Result<()> {
        self.reload(unit, installed, previous)
    }
    fn ready(&self, unit: &str) -> Result<()>;
    fn wait_ready(&self, unit: &str) -> Result<()> {
        self.ready(unit)
    }
    fn is_running(&self, unit: &str) -> bool {
        self.ready(unit).is_ok()
    }
}

#[derive(Clone, Copy)]
struct SystemServiceControl;

/// The agent's launch settings for the firewall stage of an apply.
///
/// That stage runs before the broad network apply creates this commit's
/// links. When the uplink the new settings name is not there yet — a VLAN,
/// bridge or other virtual link this very commit adds — restarting the agent
/// onto it makes the agent exit (`--iface` must exist), and the commit fails
/// with an unready data plane. So the firewall stage keeps the running
/// settings and reloads the policy live; the agent hooks config-named links
/// as they appear, and `net::apply_agent_iface` switches the uplink, with one
/// restart, once the network apply has created it.
fn launch_environment(
    next: Option<Vec<u8>>,
    previous: Option<&[u8]>,
    uplink_present: bool,
) -> Option<Vec<u8>> {
    match next {
        Some(_) if !uplink_present => previous.map(<[u8]>::to_vec),
        next => next,
    }
}

#[derive(Clone)]
struct DataplaneServiceControl {
    environment: Option<Vec<u8>>,
    previous_environment: Option<Vec<u8>>,
}

impl ServiceControl for DataplaneServiceControl {
    fn launch_changed(&self) -> bool {
        self.environment != self.previous_environment
    }

    fn restore_launch(&self) -> Result<()> {
        restore_file(
            Path::new(crate::net::AGENT_ENV),
            self.previous_environment.as_deref(),
        )
    }

    fn reload(&self, unit: &str, previous: Option<&[u8]>, next: &[u8]) -> Result<()> {
        restore_file(
            Path::new(crate::net::AGENT_ENV),
            self.environment.as_deref(),
        )?;
        if self.launch_changed() && system::compiled_dataplane_enabled(next)? {
            system::service_restart(unit)
        } else {
            SystemServiceControl.reload(unit, previous, next)
        }
    }

    fn restore(&self, unit: &str, installed: Option<&[u8]>, previous: &[u8]) -> Result<()> {
        if self.launch_changed() && system::compiled_dataplane_enabled(previous)? {
            system::service_restart(unit)
        } else {
            SystemServiceControl.restore(unit, installed, previous)
        }
    }

    fn ready(&self, unit: &str) -> Result<()> {
        SystemServiceControl.ready(unit)
    }

    fn wait_ready(&self, unit: &str) -> Result<()> {
        SystemServiceControl.wait_ready(unit)
    }
}

impl ServiceControl for SystemServiceControl {
    fn reload(&self, unit: &str, previous: Option<&[u8]>, next: &[u8]) -> Result<()> {
        system::reload_compiled(unit, previous, next)
    }

    fn restore(&self, unit: &str, installed: Option<&[u8]>, previous: &[u8]) -> Result<()> {
        restore_compiled_service(
            unit,
            installed,
            previous,
            system::reload_compiled,
            system::service_restart,
        )
    }

    fn ready(&self, unit: &str) -> Result<()> {
        service_ready(unit)
    }

    fn wait_ready(&self, unit: &str) -> Result<()> {
        // Read-only startup observation, never a retry of candidate mutation.
        // A final probe can add at most 3s (root) / 4s (sudo monitor) to the
        // wait, apart from OS scheduling/teardown delays.
        let probe = || self.ready(unit);
        let note = |line: &str| {
            crate::journal::note(crate::journal::Severity::Info, "sentinel-commit", line)
        };
        match ReadinessService::from_unit(unit)? {
            ReadinessService::Dataplane => {
                let _notice = agent_start::Notice::watch();
                wait_until_ready(unit, probe, agent_start::for_agent(), note)
            }
            ReadinessService::Routing => {
                let wait = agent_start::for_service(agent_start::WINDOW);
                wait_until_ready(unit, probe, wait, note)
            }
        }
    }

    fn is_running(&self, unit: &str) -> bool {
        system::service_active(unit)
    }
}

/// Ask `probe` until it answers ready, fails for real, or `wait` is over.
/// A pending answer (see `readiness_pending`) is asked again. Once the wait is
/// over, the last answer stands, so a commit fails closed.
/// `note` receives one line per retry after a probe timeout.
fn wait_until_ready<L: FnMut() -> Option<agent_start::Process>>(
    unit: &str,
    mut probe: impl FnMut() -> Result<()>,
    mut wait: agent_start::Wait<L>,
    mut note: impl FnMut(&str),
) -> Result<()> {
    let mut attempt = 1;
    loop {
        let error = match probe() {
            Ok(()) => return Ok(()),
            Err(error) if !readiness_pending(&error) => return Err(error),
            Err(error) => error,
        };
        match wait.next() {
            Next::Stop => return Err(error),
            Next::TooLong => return Err(error.context(wait.too_long())),
            Next::Again(pause) => {
                attempt += 1;
                // A probe that ran out of time is the retry an operator needs
                // to find afterwards: it means a starved box. A socket that is
                // not listening yet is ordinary start-up and stays quiet.
                if error.downcast_ref::<ReadinessTimedOut>().is_some() {
                    note(&format!(
                        "{unit} readiness probe timed out, retrying (attempt {attempt}, {:.1} s left)",
                        wait.left().as_secs_f64()
                    ));
                }
                std::thread::sleep(pause);
            }
        }
    }
}

/// Wren for a configuration the box ran before. Nothing comes after a restore that fails:
/// the operator may have no other way in. So a reload that fails is followed by a restart.
#[derive(Clone, Copy)]
struct RestoringRouting;

impl ServiceControl for RestoringRouting {
    fn reload(&self, unit: &str, previous: Option<&[u8]>, next: &[u8]) -> Result<()> {
        SystemServiceControl.restore(unit, previous, next)
    }

    fn ready(&self, unit: &str) -> Result<()> {
        SystemServiceControl.ready(unit)
    }

    fn wait_ready(&self, unit: &str) -> Result<()> {
        SystemServiceControl.wait_ready(unit)
    }

    fn is_running(&self, unit: &str) -> bool {
        SystemServiceControl.is_running(unit)
    }
}

fn restore_compiled_service(
    unit: &str,
    installed: Option<&[u8]>,
    previous: &[u8],
    reload: impl FnOnce(&str, Option<&[u8]>, &[u8]) -> Result<()>,
    restart: impl FnOnce(&str) -> Result<()>,
) -> Result<()> {
    match ReadinessService::from_unit(unit)? {
        // The unit's reload ends once the daemon runs the restored file, so only a
        // reload that fails needs the restart, which drops every session.
        ReadinessService::Routing if system::static_routes_only_changed(installed, previous) => {
            reload(unit, installed, previous).or_else(|error| {
                let line = format!("reloading {unit} failed, restarting it: {error:#}");
                eprintln!("{} {line}", ui::yellow("warning:"));
                crate::journal::note(crate::journal::Severity::Warning, "sentinel-commit", &line);
                restart(unit)
            })
        }
        ReadinessService::Routing => restart(unit),
        ReadinessService::Dataplane => reload(unit, installed, previous),
    }
}

#[derive(Clone, Copy)]
enum ReadinessService {
    Dataplane,
    Routing,
}

#[derive(Debug)]
struct ReadinessSocketStarting(std::io::Error);

impl std::fmt::Display for ReadinessSocketStarting {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("readiness socket is not listening yet")
    }
}

impl std::error::Error for ReadinessSocketStarting {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// A readiness probe that ran out of its own time budget. On a CPU-starved
/// host the probe itself (sudo, the helper's exec, systemctl, the socket round
/// trip) can outlast that budget while the service is fine, so this is pending
/// (`readiness_pending`), not a failure.
#[derive(Debug)]
struct ReadinessTimedOut;

impl std::fmt::Display for ReadinessTimedOut {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("readiness probe timed out")
    }
}

impl std::error::Error for ReadinessTimedOut {}

fn readiness_connect_error(error: std::io::Error) -> anyhow::Error {
    if matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
    ) {
        ReadinessSocketStarting(error).into()
    } else {
        error.into()
    }
}

impl ReadinessService {
    fn from_unit(unit: &str) -> Result<Self> {
        match unit {
            "velstra.service" => Ok(Self::Dataplane),
            "wren.service" => Ok(Self::Routing),
            _ => anyhow::bail!("no readiness probe is defined for {unit}"),
        }
    }

    fn unit(self) -> &'static str {
        match self {
            Self::Dataplane => "velstra.service",
            Self::Routing => "wren.service",
        }
    }
}

fn service_ready(unit: &str) -> Result<()> {
    let service = ReadinessService::from_unit(unit)?;
    if system::is_root() {
        return service_ready_root(service);
    }
    // The privileged helper enforces its own three-second probe deadline.
    // Killing an unprivileged sudo monitor cannot itself guarantee killing a
    // root-owned/detached child; the inner deadline must not depend on that.
    let mut command = std::process::Command::new("sudo");
    command.args([
        "-n",
        &system::bin("sentinel-self"),
        "service-readiness",
        service.unit(),
    ]);
    let output = readiness_process(
        &mut command,
        std::time::Instant::now() + std::time::Duration::from_secs(4),
    )?;
    readiness_reply(service, &output)
}

/// The caller's reading of the privileged helper's token (`readiness_token`).
/// The helper is this same binary (`sentinel-self`), so both read one table.
fn readiness_reply(service: ReadinessService, output: &[u8]) -> Result<()> {
    match output {
        b"ready\n" => Ok(()),
        b"starting\n" => {
            Err(ReadinessSocketStarting(std::io::Error::from(std::io::ErrorKind::NotFound)).into())
        }
        b"timeout\n" => Err(ReadinessTimedOut.into()),
        b"failed\n" => anyhow::bail!("{} readiness probe failed", service.unit()),
        _ => anyhow::bail!("invalid privileged readiness response"),
    }
}

/// The data plane's readiness, judged exactly as a commit judges it: the unit
/// is active and the agent answers `Ready` (or, with no interface selected,
/// the unit is deliberately inactive). Used by the boot verifier.
pub(crate) fn dataplane_ready() -> Result<()> {
    service_ready(DEFAULT_UNIT)
}

/// Fixed read-only privilege boundary, with no caller-supplied socket or verb.
/// Only a small status token crosses stdout, never daemon/config diagnostics.
pub(crate) fn service_readiness(unit: &str) -> Result<()> {
    let service = ReadinessService::from_unit(unit)?;
    anyhow::ensure!(system::is_root(), "service readiness helper requires root");
    println!("{}", readiness_token(&service_ready_root(service)));
    Ok(())
}

/// The token the privileged helper prints for one root probe.
fn readiness_token(result: &Result<()>) -> &'static str {
    match result {
        Ok(()) => "ready",
        Err(error) if readiness_socket_starting(error) => "starting",
        Err(error) if error.downcast_ref::<ReadinessTimedOut>().is_some() => "timeout",
        Err(_) => "failed",
    }
}

fn service_ready_root(service: ReadinessService) -> Result<()> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    if matches!(service, ReadinessService::Dataplane) {
        let compiled = read_previous_file(Path::new(DEFAULT_VELSTRA_OUT))?
            .context("compiled dataplane configuration is missing")?;
        if !system::compiled_dataplane_enabled(&compiled)? {
            // Factory intent deliberately selects no NIC. Success means that
            // the service is actually inactive, not failed/starting or still
            // running an obsolete attachment. Never waive readiness for a
            // configured interface, even if it is missing or has no carrier.
            let mut command = std::process::Command::new(system::bin("systemctl"));
            command.args(["show", "--property=ActiveState", "--value", service.unit()]);
            let state = readiness_process(&mut command, deadline)?;
            anyhow::ensure!(
                inactive_dataplane_ready(&state),
                "unconfigured dataplane service is not inactive"
            );
            return Ok(());
        }
    }
    let mut command = std::process::Command::new(system::bin("systemctl"));
    command.args(["is-active", "--quiet", service.unit()]);
    readiness_process(&mut command, deadline).context("checking service active state")?;
    match service {
        ReadinessService::Dataplane => {
            let reply = readiness_query(Path::new("/run/velstra/query.sock"), "status", deadline)?;
            anyhow::ensure!(
                reply.trim() == "Ready",
                "dataplane configuration is not Ready"
            );
        }
        ReadinessService::Routing => {
            let reply = readiness_query(Path::new("/run/wren/wren.sock"), "show vrf", deadline)?;
            anyhow::ensure!(
                routing_ready_reply(&reply),
                "routing control response is not ready"
            );
        }
    }
    Ok(())
}

fn inactive_dataplane_ready(state: &[u8]) -> bool {
    state == b"inactive\n"
}

/// Private runner used only for the two fixed readiness commands above. The
/// leader is observed without reaping, so killpg cannot target a reused PID.
/// OS-uninterruptible processes remain an OS limitation, not a successful probe.
fn readiness_process(
    command: &mut std::process::Command,
    deadline: std::time::Instant,
) -> Result<Vec<u8>> {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;

    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0);
    let mut child = command.spawn().context("starting readiness probe")?;
    let pid = child.id() as libc::pid_t;
    let result = (|| {
        let mut stdout = child.stdout.take().context("readiness stdout missing")?;
        let fd = stdout.as_raw_fd();
        // SAFETY: fd is owned by stdout for the duration of this probe.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        anyhow::ensure!(
            flags >= 0 && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } >= 0,
            "setting readiness pipe nonblocking failed"
        );
        let mut output = Vec::new();
        let mut eof = false;
        loop {
            if std::time::Instant::now() >= deadline {
                return Err(ReadinessTimedOut.into());
            }
            let mut bytes = [0u8; 4096];
            match stdout.read(&mut bytes) {
                Ok(0) => eof = true,
                Ok(size) => {
                    anyhow::ensure!(
                        output.len() + size <= 65_536,
                        "readiness output limit exceeded"
                    );
                    output.extend_from_slice(&bytes[..size]);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error).context("reading readiness response"),
            }
            // SAFETY: waitid only observes our child and WNOWAIT keeps it owned.
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let status = unsafe {
                libc::waitid(
                    libc::P_PID,
                    child.id(),
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            if status != 0 {
                return Err(std::io::Error::last_os_error()).context("observing readiness helper");
            }
            if eof && unsafe { info.si_pid() } == pid {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        Ok(output)
    })();
    // SAFETY: process_group(0) created this group, and its leader has not been
    // reaped. Never signal a caller-supplied process/group identifier.
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }
    let status = child.wait().context("reaping readiness helper")?;
    let output = result?;
    anyhow::ensure!(status.success(), "readiness command failed");
    Ok(output)
}

fn readiness_wait_fd(
    fd: std::os::fd::RawFd,
    events: libc::c_short,
    deadline: std::time::Instant,
) -> Result<()> {
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(ReadinessTimedOut.into());
        }
        let mut poll = libc::pollfd {
            fd,
            events,
            revents: 0,
        };
        // SAFETY: poll points at one valid pollfd, whose fd remains owned.
        let result = unsafe {
            libc::poll(
                &mut poll,
                1,
                remaining.as_millis().clamp(1, i32::MAX as u128) as i32,
            )
        };
        if result > 0 {
            return Ok(());
        }
        if result < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
                return Err(error.into());
            }
        }
    }
}

fn readiness_query(path: &Path, request: &str, deadline: std::time::Instant) -> Result<String> {
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::UnixStream;

    // SAFETY: no pointer arguments; the returned descriptor is immediately owned.
    let raw = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = path.as_os_str().as_bytes();
    anyhow::ensure!(
        bytes.len() < address.sun_path.len() && !bytes.contains(&0),
        "invalid readiness socket path"
    );
    for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
        *slot = *byte as libc::c_char;
    }
    // SAFETY: address is initialized and contains a terminated pathname.
    if unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&address as *const libc::sockaddr_un).cast(),
            std::mem::size_of_val(&address) as libc::socklen_t,
        )
    } < 0
    {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(readiness_connect_error(error));
        }
        readiness_wait_fd(fd.as_raw_fd(), libc::POLLOUT, deadline)?;
        let mut error = 0i32;
        let mut len = std::mem::size_of_val(&error) as libc::socklen_t;
        // SAFETY: both output pointers have the correct sizes and live storage.
        if unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut error as *mut i32).cast(),
                &mut len,
            )
        } < 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        if error != 0 {
            return Err(readiness_connect_error(std::io::Error::from_raw_os_error(
                error,
            )));
        }
    }
    let mut stream = UnixStream::from(fd);
    let message = format!("{request}\n");
    let mut pending = message.as_bytes();
    while !pending.is_empty() {
        readiness_wait_fd(stream.as_raw_fd(), libc::POLLOUT, deadline)?;
        match stream.write(pending) {
            Ok(0) => anyhow::bail!("readiness socket closed before request"),
            Ok(size) => pending = &pending[size..],
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                ) => {}
            Err(error) => return Err(error.into()),
        }
    }
    let mut output = Vec::new();
    loop {
        readiness_wait_fd(stream.as_raw_fd(), libc::POLLIN, deadline)?;
        let mut bytes = [0u8; 4096];
        match stream.read(&mut bytes) {
            Ok(0) => {
                return String::from_utf8(output).context("invalid readiness response encoding");
            }
            Ok(size) => {
                anyhow::ensure!(
                    output.len() + size <= 65_536,
                    "readiness output limit exceeded"
                );
                output.extend_from_slice(&bytes[..size]);
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                ) => {}
            Err(error) => return Err(error.into()),
        }
    }
}

fn readiness_socket_starting(error: &anyhow::Error) -> bool {
    // An absent/not-yet-listening startup socket. An actual Failed reply, an
    // inactive unit or a malformed response is a failure, never polled until
    // it happens to look healthy.
    error.downcast_ref::<ReadinessSocketStarting>().is_some()
}

/// Whether a failed probe only means "not ready yet", worth asking again
/// within the readiness window: the startup socket is not listening yet, or
/// the probe ran out of its own time budget. A starved host can stretch sudo,
/// the helper's exec and systemctl past that budget while the service is
/// fine. A service that never answers in time still fails, once the window
/// has passed.
fn readiness_pending(error: &anyhow::Error) -> bool {
    readiness_socket_starting(error) || error.downcast_ref::<ReadinessTimedOut>().is_some()
}

/// Match the boot-readiness gate's central routing-task response, not merely
/// the existence of a listener or an active systemd process.
fn routing_ready_reply(reply: &str) -> bool {
    let reply = reply.trim();
    reply == "no vrfs configured"
        || reply
            .lines()
            .next()
            .is_some_and(|line| line.split_whitespace().eq(["vrf", "table", "rd", "routes"]))
}

fn restore_service<C: ServiceControl>(
    out: &Path,
    unit: &str,
    installed: Option<&[u8]>,
    previous: Option<&[u8]>,
    control: &C,
) -> Result<()> {
    control
        .restore_launch()
        .context("restoring previous service launch settings")?;
    restore_file(out, previous).context("restoring previous compiled file")?;
    let previous = previous.context(
        "candidate file removed, but no previous compiled configuration exists; daemon state is unknown",
    )?;
    control
        .restore(unit, installed, previous)
        .with_context(|| format!("reloading previous configuration for {unit}"))?;
    control
        .wait_ready(unit)
        .with_context(|| format!("verifying recovered {unit}"))?;
    anyhow::ensure!(
        read_previous_file(out)?.as_deref() == Some(previous),
        "recovered compiled file no longer matches the previous configuration"
    );
    Ok(())
}

/// Leave the routing daemon on its previous configuration, once the network and the
/// firewall are back on theirs. `is_restored` says that it already was before that. A
/// restart drops every session, so a daemon that still answers is then left alone, but only
/// if the network is the same all along: protocols read their interfaces when they start,
/// and one whose interface was missing or replaced meanwhile stays down while the daemon
/// answers.
fn recover_routing<C: ServiceControl>(
    out: &Path,
    unit: &str,
    installed: &[u8],
    previous: Option<&[u8]>,
    control: &C,
    is_restored: bool,
    is_same_network: bool,
) -> Result<()> {
    if is_restored
        && is_same_network
        && read_previous_file(out)?.as_deref() == previous
        && control.wait_ready(unit).is_ok()
    {
        return Ok(());
    }
    let installed = is_same_network.then_some(installed);
    restore_service(out, unit, installed, previous, control).map_err(|error| {
        if control.is_running(unit) {
            error
        } else {
            error.context(format!(
                "{unit} is not running, so all routing protocols are down until it starts"
            ))
        }
    })
}

/// Whether applying `candidate` and going back to `previous` leaves every link, address and
/// VRF as it was. `true` only if they differ in routing or firewall rules and nothing else:
/// links come from many places of a configuration.
fn is_same_network(
    candidate: &crate::config::Appliance,
    previous: &crate::config::Appliance,
) -> bool {
    let network = |appliance| {
        let mut all = serde_json::to_value(appliance).ok()?;
        let sections = all.as_object_mut()?;
        sections.remove("policy");
        sections.remove("rule");
        let protocols = sections.remove("protocols").unwrap_or_default();
        let part = |name: &str| protocols.get(name).cloned();
        Some((part("vrf"), part("vrrp"), all))
    };
    let previous = network(previous);
    previous.is_some() && network(candidate) == previous
}

/// A failed candidate always remains an error, even when recovery succeeds.
/// A successful undo requires both the prior file and a verified daemon reload;
/// neither restoring bytes alone nor systemd's active state proves recovery.
fn apply_service(
    out: &Path,
    unit: &str,
    new: &[u8],
    prev: Option<&[u8]>,
    verify: crate::net::Verify,
) -> Result<Box<dyn FnOnce() -> Result<()>>> {
    match verify {
        crate::net::Verify::Forward => {
            apply_service_with(out, unit, new, prev, SystemServiceControl)
        }
        crate::net::Verify::Restore => apply_service_with(out, unit, new, prev, RestoringRouting),
    }
}

fn apply_service_with<C: ServiceControl>(
    out: &Path,
    unit: &str,
    new: &[u8],
    prev: Option<&[u8]>,
    control: C,
) -> Result<Box<dyn FnOnce() -> Result<()>>> {
    ReadinessService::from_unit(unit)?;
    // This is a readiness snapshot, not a promise of ongoing cluster authority.
    if prev == Some(new) && !control.launch_changed() && control.ready(unit).is_ok() {
        let out = out.to_path_buf();
        let unit = unit.to_owned();
        let previous = new.to_vec();
        return Ok(Box::new(move || {
            anyhow::ensure!(
                read_previous_file(&out)?.as_deref() == Some(previous.as_slice()),
                "unchanged compiled file no longer matches the previous configuration"
            );
            control
                .ready(&unit)
                .context("verifying unchanged service during rollback")
        }));
    }
    if let Err(cause) = atomic_install(out, new) {
        // No reload was issued. Do not gratuitously bounce a daemon on an
        // install failure, but verify the old bytes and readiness before saying
        // that the earlier state was retained.
        let retained = (|| {
            anyhow::ensure!(
                prev.is_some(),
                "no previous compiled configuration; daemon state is unknown"
            );
            anyhow::ensure!(
                read_previous_file(out)?.as_deref() == prev,
                "previous compiled file was not retained"
            );
            control.ready(unit)
        })();
        return Err(ServiceApplyFailure {
            cause: cause.context(format!("installing {}", out.display())),
            recovery: match retained {
                Ok(()) => ServiceRecovery::Restored,
                Err(error) => ServiceRecovery::Incomplete(error),
            },
        }
        .into());
    }
    let applied = control
        .reload(unit, prev, new)
        .and_then(|()| control.wait_ready(unit));
    if let Err(cause) = applied {
        let recovery = match restore_service(out, unit, Some(new), prev, &control) {
            Ok(()) => ServiceRecovery::Restored,
            Err(error) => ServiceRecovery::Incomplete(error),
        };
        return Err(ServiceApplyFailure {
            cause: cause.context(format!("reloading {unit}")),
            recovery,
        }
        .into());
    }
    let out = out.to_path_buf();
    let unit = unit.to_string();
    let prev = prev.map(<[u8]>::to_vec);
    let installed = new.to_vec();
    Ok(Box::new(move || {
        restore_service(&out, &unit, Some(&installed), prev.as_deref(), &control)
    }))
}

/// Combine the original stage error with the rollback outcome into one report.
/// Only for stages the rollback stack actually covers (firewall, routing,
/// hostname) — where "rolled back to the previous running config" is the truth.
fn unwind_err<'a>(
    rb: Rollback,
    cause: anyhow::Error,
    stage: &str,
    configurations: impl IntoIterator<Item = &'a crate::config::Appliance>,
) -> anyhow::Error {
    let configurations: Vec<_> = configurations.into_iter().collect();
    let mut failures: Vec<_> = rb
        .unwind()
        .into_iter()
        .map(|failure| diagnostic_chain(&anyhow!(failure), &configurations))
        .collect();
    if let Some(ServiceApplyFailure {
        recovery: ServiceRecovery::Incomplete(error),
        ..
    }) = cause.downcast_ref::<ServiceApplyFailure>()
    {
        failures.push(format!(
            "failed {stage} recovery ({})",
            diagnostic_chain(error, &configurations)
        ));
    }
    let cause = diagnostic_chain(&cause, &configurations);
    let error = if failures.is_empty() {
        anyhow!("applying {stage} failed: {cause}\n  rolled back to the previous running config")
    } else {
        anyhow!(
            "applying {stage} failed: {cause}\n  ROLLBACK INCOMPLETE — still inconsistent: {}",
            failures.join("; ")
        )
    };
    // This error also crosses the API boundary: sanitize here, not only when
    // the interactive CLI prints it. Never retain the unsanitized source chain.
    anyhow!(apply_error_message(&error, configurations))
}

/// Keep nested operational causes, but never append parser source excerpts or
/// raw multi-line configuration documents to a reload diagnostic.
fn diagnostic_chain(error: &anyhow::Error, configurations: &[&crate::config::Appliance]) -> String {
    error
        .chain()
        .map(|cause| {
            // Redact before truncation: a multi-line credential must not leave
            // an unmatched secret prefix behind when source lines are omitted.
            let text =
                apply_error_message(&anyhow!(cause.to_string()), configurations.iter().copied());
            let mut lines = text.lines();
            let first = lines.next().unwrap_or("unspecified error");
            let mut summary = first.to_string();
            if lines.next().is_some() {
                summary.push_str(" [additional diagnostic lines omitted]");
            }
            summary
        })
        .collect::<Vec<_>>()
        .join(": ")
}

/// Diagnostics are not a credential export. Reuse the configuration secret
/// inventory for both new and old credentials, including quoted spellings.
pub(crate) fn apply_error_message<'a>(
    error: &anyhow::Error,
    configurations: impl IntoIterator<Item = &'a crate::config::Appliance>,
) -> String {
    let mut secrets: Vec<_> = configurations
        .into_iter()
        .flat_map(crate::redact::every_secret_value)
        .collect();
    for secret in secrets.clone() {
        let quoted = format!("{secret:?}");
        secrets.push(quoted[1..quoted.len() - 1].to_string());
        if let Ok(quoted) = serde_json::to_string(&secret) {
            secrets.push(quoted[1..quoted.len() - 1].to_string());
        }
    }
    secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    secrets.dedup();
    let scrubbed = scrub_diagnostic_secrets(&format!("{error:#}"), &secrets);
    let mut message = String::new();
    for character in scrubbed.chars() {
        if character.is_control() && character != '\n' {
            message.extend(character.escape_debug());
        } else {
            message.push(character);
        }
    }
    message
}

/// Match once against the original text. Short configured secrets are still
/// protected, but must not recursively expand the replacement marker (including
/// a marker emitted by an earlier shared/API diagnostic boundary).
fn scrub_diagnostic_secrets(text: &str, secrets: &[String]) -> String {
    let mut scrubbed = String::with_capacity(text.len());
    let mut remaining = text;
    while !remaining.is_empty() {
        let starts_marker = remaining.starts_with(crate::redact::REDACTED);
        // A real credential can itself start with the marker. Match that whole
        // longer credential before treating an existing marker as atomic.
        let secret = secrets.iter().find(|secret| {
            !secret.is_empty()
                && (!starts_marker || secret.len() > crate::redact::REDACTED.len())
                && remaining.starts_with(secret.as_str())
        });
        if let Some(secret) = secret {
            scrubbed.push_str(crate::redact::REDACTED);
            remaining = &remaining[secret.len()..];
        } else if let Some(rest) = remaining.strip_prefix(crate::redact::REDACTED) {
            scrubbed.push_str(crate::redact::REDACTED);
            remaining = rest;
        } else {
            let character = remaining.chars().next().expect("nonempty diagnostic");
            scrubbed.push(character);
            remaining = &remaining[character.len_utf8()..];
        }
    }
    scrubbed
}

/// Report a failure after broad `net::apply` began, without a last-good target.
///
/// That stage reconciles roughly thirty sub-systems — DNS, NTP, PKI, sshd, the
/// login passwords, IPsec, the VPNs, the reverse proxy, IDS and the box services
/// — none of which the rollback stack above knows how to undo. When it fails
/// partway there is no honest way to claim a clean rollback: the firewall,
/// routing and hostname stages are undone, but whatever this stage managed to
/// apply before it failed is still live, so the running system matches neither
/// the old config nor the new one. Say exactly that, and point the operator at a
/// way back to a known state rather than letting them trust a rollback that did
/// not happen.
fn unwind_err_mixed(rb: Rollback, cause: anyhow::Error) -> anyhow::Error {
    let failures = rb.unwind();
    let rolled = if failures.is_empty() {
        "the firewall, routing and hostname changes were rolled back".to_string()
    } else {
        format!(
            "the firewall/routing/hostname rollback itself did not fully complete ({})",
            failures.join("; ")
        )
    };
    anyhow!(
        "applying system configuration failed: {cause:#}\n  \
         MIXED STATE — {rolled}, but the rest of this commit (DNS, NTP, PKI, \
         sshd, login passwords, IPsec, the VPNs and the box services) has no \
         automatic undo and may be partly applied. The running system now \
         matches neither the previous config nor the new one.\n  \
         Recover by re-applying a known-good configuration: reboot to return to \
         the saved config, or `rollback <N>` to a known-good archived revision \
         (see `run show system commit`). Fix the cause first if it was a bad value."
    )
}

/// Reconcile the broad `net::apply` back to the last-good config after it
/// failed partway, then unwind the firewall/routing/hostname stages, and report
/// honestly which of the two happened.
///
/// `net::apply` is a declarative, level-triggered reconcile — "apply = bring the
/// box to this config": each of its ~30 sub-systems writes its drop-in (removing
/// what the config no longer names) and (re)starts its daemon only when the
/// rendered config changed, and the kernel-state ones (policy routes, Multi-WAN,
/// QoS, the swanctl load) tear their whole owned scope down before rebuilding it.
/// So re-running `net::apply` against the config the box was running *before*
/// this commit overwrites whatever the failed apply left half-done — the same
/// safe revert [`crate::confirm::rollback`] already performs. When that reconcile
/// succeeds this is a TRUE rollback, not the mixed state the un-reconciled path
/// (see [`unwind_err_mixed`]) has to report.
///
/// It stays honest about the two ways it can still fall short — the reconcile
/// itself failing (a genuine mixed state), or the firewall/routing/hostname
/// restore not completing — and about what a *successful* reconcile still does
/// not undo: transient disruption. An IPsec SA that was torn and re-established,
/// a daemon that was already restarted, a login password briefly set to the new
/// value and back — the box's *configuration* is at last-good and nothing is
/// left half-configured, but those events happened, so the message names them.
fn unwind_to_last_good(
    rb: Rollback,
    cause: anyhow::Error,
    prev: &crate::config::Appliance,
) -> anyhow::Error {
    // The level-triggered rollback: reconcile the ~30 sub-systems to last-good.
    // A restore: a held link that stays dark does not fail it (see
    // `net::judge_links`).
    let reconcile = crate::net::apply(prev, crate::net::Verify::Restore);
    // Then the three stages the undo stack does cover, in reverse.
    let failures = rb.unwind();
    mixed_or_rolled_message(&cause, &reconcile, failures)
}

/// Compose the honest report for a failed broad apply from the two outcomes of
/// the attempted rollback: whether the `net::apply(last_good)` reconcile
/// succeeded, and which (if any) of the firewall/routing/hostname undos failed.
///
/// Split out from [`unwind_to_last_good`] with no live side effects of its own so
/// the three cases — true rollback, rollback-with-incomplete-stage-restore, and
/// genuine mixed state — can be asserted directly.
fn mixed_or_rolled_message(
    cause: &anyhow::Error,
    reconcile: &Result<()>,
    unwind_failures: Vec<String>,
) -> anyhow::Error {
    match reconcile {
        Ok(()) if unwind_failures.is_empty() => anyhow!(
            "applying system configuration failed: {cause:#}\n  \
             ROLLED BACK to the last-good running configuration — the box was \
             reconciled back to the config it ran before this commit. Services \
             that had to be bounced to get there (IPsec tunnels, and any daemon \
             already restarted before the failure) will have blipped, but their \
             configuration matches last-good again. Fix the cause first if it was \
             a bad value."
        ),
        Ok(()) => anyhow!(
            "applying system configuration failed: {cause:#}\n  \
             the broad system apply was rolled back to the last-good config, but \
             restoring the firewall/routing/hostname did not fully complete ({}). \
             Re-check those, or reboot to return to the saved config.",
            unwind_failures.join("; ")
        ),
        Err(re) => {
            let rolled = if unwind_failures.is_empty() {
                "the firewall, routing and hostname changes were rolled back".to_string()
            } else {
                format!(
                    "the firewall/routing/hostname rollback itself did not fully complete ({})",
                    unwind_failures.join("; ")
                )
            };
            anyhow!(
                "applying system configuration failed: {cause:#}\n  \
                 MIXED STATE — reconciling back to the last-good config ALSO \
                 failed ({re:#}); {rolled}. The broad system apply (DNS, NTP, PKI, \
                 sshd, login passwords, IPsec, the VPNs and the box services) may \
                 be partly on the new config and partly on the old, so the running \
                 system matches neither cleanly.\n  \
                 Recover by re-applying a known-good configuration: reboot to \
                 return to the saved config, or `rollback <N>` to a known-good \
                 archived revision (see `run show system commit`). Fix the cause \
                 first if it was a bad value."
            )
        }
    }
}

/// Apply a validated appliance config to the running system: compile
/// **everything** first (so a bad config is rejected before any live change),
/// then apply firewall and hostname, reconcile network addresses/co-services,
/// and finally routing. Firewall protection precedes link activation; new
/// routes may depend on addresses from this same transaction.
///
/// The rollback stack covers firewall launch/configuration, hostname and
/// routing directly. When `rollback_to` names the config the box was running
/// before this commit — the broad `net::apply` too, by reconciling it back to
/// that last-good config on failure (a level-triggered rollback, see
/// [`unwind_to_last_good`]): most partial failures then become a TRUE rollback
/// rather than a mixed state. `rollback_to` is `None` only where there is no
/// meaningful "before" to reconcile to — a `net::apply` failure there falls back
/// to the honest MIXED-STATE report (see [`unwind_err_mixed`]). This is the case
/// for the revert paths themselves (`confirm`/archive rollback): reconciling a
/// failed revert back to the config it is trying to leave would defeat it.
/// Fetch the feed groups and resolve the domain groups `appliance` names, so
/// the apply that follows folds in fresh answers.
///
/// Call it **before** taking the configuration lock: it waits on other
/// people's web and name servers, and everything that needs the lock would
/// wait with it (audit 2026-11-27 §5.5). The apply itself only reads what this
/// recorded; with the lock already held this does nothing but say so.
pub(crate) fn refresh_groups(appliance: &crate::config::Appliance) {
    crate::domain::refresh(&appliance.firewall.group.domain);
    crate::feed::refresh(&appliance.firewall.group.feed);
}

/// [`refresh_groups`] for a document that has not been parsed into a
/// configuration yet — a request body, still unvalidated and possibly still
/// carrying redaction markers. Only the group lists are read; anything else,
/// or a body that does not parse at all, fetches nothing.
pub(crate) fn refresh_groups_in(document: &serde_json::Value) {
    #[derive(serde::Deserialize, Default)]
    struct Lists {
        #[serde(default)]
        domain: std::collections::BTreeMap<String, Vec<String>>,
        #[serde(default)]
        feed: std::collections::BTreeMap<String, Vec<String>>,
    }
    let Some(group) = document.get("firewall").and_then(|f| f.get("group")) else {
        return;
    };
    let Ok(lists) = serde_json::from_value::<Lists>(group.clone()) else {
        return;
    };
    crate::domain::refresh(&lists.domain);
    crate::feed::refresh(&lists.feed);
}

/// Groups an apply under the lock had no answer on record for (a document
/// that arrived through a door that did not fetch first: config-sync, HA
/// pairing, fleet, an archived revision). The firewall refresh unit fetches
/// outside the lock and re-applies; enqueued, never waited for, because the
/// caller still holds the lock that unit will take.
fn schedule_group_refresh(appliance: &crate::config::Appliance, act: &Apply) {
    if !act.enabled {
        return;
    }
    let missing: Vec<String> = crate::feed::unfetched(appliance)
        .into_iter()
        .chain(crate::domain::unresolved(appliance))
        .collect();
    if missing.is_empty() {
        return;
    }
    eprintln!(
        "note: {} has no answer on record yet; fetching it outside the configuration lock \
         and re-applying the firewall",
        missing.join(", ")
    );
    if let Err(e) = system::service_start_nowait("sentinel-fwsched.service") {
        eprintln!(
            "warning: could not schedule the group refresh ({e:#}); \
             run `sentinel refresh-firewall` to fetch them"
        );
    }
}

pub(crate) fn apply_live(
    appliance: &crate::config::Appliance,
    act: &Apply,
    rollback_to: Option<&crate::config::Appliance>,
) -> Result<()> {
    // Low-level activation: callers must admit the candidate against their
    // authoritative saved/running baseline while holding apply.lock BEFORE
    // entering this function (and before journaling or arming recovery).
    // `rollback_to` is an undo target, never an admission authority. Reading
    // DEFAULT_CONFIG here would incorrectly reject callers with another path.
    apply_live_as(appliance, act, rollback_to, crate::net::Verify::Forward)
}

/// [`apply_live`] for the paths that put back a configuration the box ran
/// before — a commit-confirm revert, a management transaction's recovery —
/// rather than moving it forward. The one difference: a held link the data
/// plane cannot raise is reported, not fatal, because it stays dark either way
/// and failing the restore would only wedge the box on the configuration it is
/// leaving (see `net::judge_links`). No last-good to reconcile back
/// to, for the same reason as every revert.
pub(crate) fn restore_live(appliance: &crate::config::Appliance, act: &Apply) -> Result<()> {
    apply_live_as(appliance, act, None, crate::net::Verify::Restore)
}

fn apply_live_as(
    appliance: &crate::config::Appliance,
    act: &Apply,
    rollback_to: Option<&crate::config::Appliance>,
    verify: crate::net::Verify,
) -> Result<()> {
    // Serialise the whole apply against a concurrent commit / API PUT / boot-late
    // reconcile: staging uses fixed temp filenames under /run/sentinel, so two
    // writers at once could splice a networkd unit or a half-written velstra.toml.
    // Held until this function returns.
    let _lock = system::apply_lock()?;
    crate::safe_apply::ensure_writable(Path::new(crate::session::DEFAULT_CONFIG))?;

    // ---- Phase 1: prepare (fallible, NO live side effects) ----
    // Domain groups become address groups here: the compiler matches addresses and
    // knows nothing about names. Only answers on record are read: the lookups
    // and downloads ran before the lock (`refresh_groups`), and one missing
    // here is fetched after it (`schedule_group_refresh`).
    schedule_group_refresh(appliance, act);
    let is_same_network = rollback_to.is_some_and(|previous| is_same_network(appliance, previous));
    let appliance = &crate::identity::with_resolved(&crate::feed::with_fetched(
        &crate::domain::with_resolved(appliance),
    ));
    // Validation saw these groups empty; a fetched feed can carry thousands of
    // prefixes, so the data-plane budget is checked again on what is applied.
    compile::check_capacity(appliance).context("feed, domain and user groups as resolved")?;
    let rendered = crate::filled_groups::render(appliance)?;
    // Ask the agent's own parser before anything live moves (DP-01 class). A
    // refusal here costs nothing; a refusal by the running agent closes the
    // packet gate for the failed reload and again for its rollback. A restore
    // puts back a configuration the agent was running, and must not be
    // blocked by a check of it.
    if act.enabled && verify == crate::net::Verify::Forward {
        crate::agent_contract::check_rendered(&rendered, &[appliance])?;
    }
    let wren_rendered = crate::wren::compile_wren(appliance)
        .to_toml()
        .context("compiling routing config")?;
    // Snapshot the currently-installed configs so a later failure can restore
    // them (None ⇒ there was no file, so rollback removes ours).
    let velstra_prev = read_previous_file(&act.velstra_out)?;
    let wren_prev = read_previous_file(&act.wren_out)?;
    let previous_environment = read_previous_file(Path::new(crate::net::AGENT_ENV))?;
    let dataplane_control = DataplaneServiceControl {
        environment: launch_environment(
            crate::net::agent_environment(appliance).map(String::into_bytes),
            previous_environment.as_deref(),
            crate::net::agent_uplink_present(appliance),
        ),
        previous_environment,
    };
    let old_host = system::current_hostname();

    // ---- Phase 2: apply, each stage undoable on a later failure ----
    if act.enabled {
        crate::net::preflight_login_accounts(appliance)?;
        crate::mutation::advance()?;
    }
    let mut rb = Rollback::new();

    // Close new HA data links before the old process can detach its hooks.
    // Restoring a known previous guard is part of the same rollback stack.
    if crate::ha::needs_guard_preparation(appliance, rollback_to) {
        let previous = velstra_prev
            .as_ref()
            .and_then(|v| String::from_utf8(v.clone()).ok());
        rb.push("HA fence", move || {
            let previous =
                previous.context("no previous dataplane intent; HA links remain safely fenced")?;
            crate::ha::prepare_guard(&previous)
        });
        if let Err(error) = crate::ha::prepare_guard(&rendered) {
            return Err(unwind_err(
                rb,
                error,
                "HA fence",
                [Some(appliance), rollback_to].into_iter().flatten(),
            ));
        }
    }
    // If routing later fails, its final recovery must follow the firewall undo:
    // restoring the old hooks can itself raise a previously held-down uplink.
    // Keep the HA guard earlier in the stack so it is still restored last.
    let routing_recovery_slot = rb.steps.len();
    if act.enabled {
        match crate::bond_hold::before_firewall(appliance, verify) {
            Ok(bonds) if bonds.is_empty() => {}
            Ok(bonds) => rb.push("closed bonds", || {
                crate::bond_hold::firewall_restored(bonds)
            }),
            Err(error) => {
                return Err(unwind_err(
                    rb,
                    error,
                    "bonds",
                    [Some(appliance), rollback_to].into_iter().flatten(),
                ));
            }
        }
    }
    // Before the data plane judges a new parent of VLANs, or a new VLAN on one.
    if act.enabled {
        crate::vlan_tags::keep(appliance);
    }
    // Firewall install/reload may now have an earlier guard to unwind.
    let undo = match apply_service_with(
        &act.velstra_out,
        &act.unit,
        rendered.as_bytes(),
        velstra_prev.as_deref(),
        dataplane_control,
    ) {
        Ok(undo) => undo,
        Err(error) => {
            return Err(unwind_err(
                rb,
                error,
                "firewall",
                [Some(appliance), rollback_to].into_iter().flatten(),
            ));
        }
    };
    rb.push("firewall", undo);

    // Hostname: set it live.
    if let Err(e) = system::set_hostname(&appliance.system.hostname) {
        return Err(unwind_err(
            rb,
            e,
            "hostname",
            [Some(appliance), rollback_to].into_iter().flatten(),
        ));
    }
    rb.push("hostname", move || system::set_hostname(&old_host));

    // The broad system apply: networkd units plus ~30 co-services (DNS, NTP,
    // PKI, sshd, login passwords, IPsec, the VPNs, the box services…). None of
    // these is on the rollback stack. Because `net::apply` is a level-triggered
    // reconcile, a failure here is rolled back by re-running it against the
    // last-good config (`rollback_to`) — turning most partial failures into a
    // TRUE rollback. Only where there is no last-good to reconcile to
    // (`None` — the revert paths, and a first-ever commit) does it fall back to
    // the honest MIXED-STATE report that undoes just firewall/routing/hostname.
    if let Err(e) = crate::net::apply(appliance, verify) {
        return Err(match rollback_to {
            Some(prev) => unwind_to_last_good(rb, e, prev),
            None => unwind_err_mixed(rb, e),
        });
    }
    // Synchronous FIB convergence needs the newly reconciled interface addresses.
    // On failure the broad network changes must also be undone, not just the
    // compiled files. Keep the same last-good recovery path as net::apply.
    if let Err(error) = apply_service(
        &act.wren_out,
        &act.wren_unit,
        wren_rendered.as_bytes(),
        wren_prev.as_deref(),
        verify,
    ) {
        // The immediate service-local recovery ran on the new network. Make sure
        // of Wren again AFTER last-good network reconciliation AND firewall
        // recovery, which restores the old uplink's hooks and can bring that
        // link up.
        let is_restored = error
            .downcast_ref::<ServiceApplyFailure>()
            .is_some_and(|failure| matches!(failure.recovery, ServiceRecovery::Restored));
        let out = act.wren_out.clone();
        let unit = act.wren_unit.clone();
        let installed = wren_rendered.into_bytes();
        rb.steps.insert(
            routing_recovery_slot,
            (
                "routing",
                Box::new(move || {
                    recover_routing(
                        &out,
                        &unit,
                        &installed,
                        wren_prev.as_deref(),
                        &SystemServiceControl,
                        is_restored,
                        is_same_network,
                    )
                }),
            ),
        );
        return Err(match rollback_to {
            Some(prev) => unwind_to_last_good(rb, error, prev),
            None => unwind_err_mixed(rb, error),
        });
    }
    rb.disarm();
    Ok(())
}

/// One command's help. `usage` + `summary` drive the `help` overview; the
/// `detail` paragraph and `examples` complete `help <command>`.
struct CmdHelp {
    name: &'static str,
    usage: &'static str,
    summary: &'static str,
    detail: &'static str,
    examples: &'static [&'static str],
}

/// The `help` overview groups, in display order. Every name must exist in
/// `CMD_HELP` (enforced by a test).
const HELP_GROUPS: &[(&str, &[&str])] = &[
    (
        "Edit the candidate",
        &["set", "delete", "edit", "up", "top"],
    ),
    ("Inspect", &["show", "compare", "run"]),
    (
        "Apply and persist",
        &[
            "commit",
            "commit-confirm",
            "confirm",
            "save",
            "rollback",
            "discard",
        ],
    ),
    ("Session", &["exit", "help"]),
];

const CMD_HELP: &[CmdHelp] = &[
    CmdHelp {
        name: "set",
        usage: "set <path> <value>",
        summary: "set a configuration value",
        detail: "The configuration is a tree. <path> walks it from the top (or from the \
                 current edit context) down to a field; the last word(s) are the value. \
                 Tab or `?` lists what is valid at every step, so the whole tree is \
                 discoverable without documentation.",
        examples: &[
            "set system hostname fw1",
            "set interface eth0 address 10.0.0.1/24",
            "set firewall rule web action accept",
            "set protocols bgp neighbor 10.0.0.2 remote-as 65002",
        ],
    },
    CmdHelp {
        name: "delete",
        usage: "delete <path>",
        summary: "delete a node or reset a value",
        detail: "Removes the named node (an instance like a rule, or a single field). \
                 Deleting a field restores its default.",
        examples: &["delete firewall rule web", "delete interface eth0 address"],
    },
    CmdHelp {
        name: "edit",
        usage: "edit <path>",
        summary: "enter a subtree; paths become relative to it",
        detail: "Descends into any interior node of the tree — `set`, `delete` and \
                 `show` are then relative to it, and the prompt shows the position as \
                 `[edit <path>]`. Leave with `up` (one level), `top` or `exit` (back to \
                 the top).",
        examples: &[
            "edit firewall rule web",
            "set action accept        (= set firewall rule web action accept)",
            "edit protocols bgp neighbor 10.0.0.1",
        ],
    },
    CmdHelp {
        name: "up",
        usage: "up",
        summary: "go one level up from the edit context",
        detail: "A keyword+instance pair (`interface eth0`) counts as one level.",
        examples: &[],
    },
    CmdHelp {
        name: "top",
        usage: "top",
        summary: "return to the top of the tree",
        detail: "",
        examples: &[],
    },
    CmdHelp {
        name: "show",
        usage: "show [path]",
        summary: "show the candidate configuration",
        detail: "Without arguments the whole candidate config; with a section name \
                 (system, interfaces, firewall, nat, protocols, services, multiwan, \
                 vpn) just that part. Inside an edit context, `show` is relative to it.",
        examples: &["show", "show firewall"],
    },
    CmdHelp {
        name: "compare",
        usage: "compare [N [M]]",
        summary: "diff the candidate against saved or archived configs",
        detail: "No arguments: candidate vs the saved config. One argument: vs archived \
                 revision N. Two: revision N vs revision M. List the archive with \
                 `run show system commit`.",
        examples: &["compare", "compare 1", "compare 2 1"],
    },
    CmdHelp {
        name: "run",
        usage: "run <operational command>",
        summary: "run an operational command without leaving configure",
        detail: "",
        examples: &[
            "run show ip route",
            "run show ip bgp summary",
            "run show firewall log",
        ],
    },
    CmdHelp {
        name: "commit",
        usage: "commit",
        summary: "apply the candidate to the running system",
        detail: "Validates the candidate, then applies it live — no rebuild, no reboot. \
                 A commit does NOT persist across reboot; follow up with `save` once \
                 the change is proven good.",
        examples: &[],
    },
    CmdHelp {
        name: "commit-confirm",
        usage: "commit-confirm [minutes]",
        summary: "commit with an automatic revert unless confirmed",
        detail: "Applies the candidate live, then reverts to the saved config after \
                 <minutes> (default 10) unless you type `confirm` — the safety net for \
                 editing a firewall over the very link it filters.",
        examples: &["commit-confirm 5", "confirm"],
    },
    CmdHelp {
        name: "confirm",
        usage: "confirm [<transaction-id>]",
        summary: "keep a commit-confirm change (cancel the revert)",
        detail: "A bare `confirm` keeps only this shell's `commit-confirm`. A change \
                 applied from the API or console is kept by naming its transaction id.",
        examples: &["confirm"],
    },
    CmdHelp {
        name: "save",
        usage: "save [path]",
        summary: "persist the configuration across reboot",
        detail: "Writes the committed (running) config to the boot location (or to <path> \
                 for a backup copy). Refused while the candidate has uncommitted edits: \
                 `commit` them first, or `discard` them. Off-box (--no-apply) it writes \
                 the file being edited.",
        examples: &[],
    },
    CmdHelp {
        name: "rollback",
        usage: "rollback <N>",
        summary: "revert to archived revision N (0 = newest)",
        detail: "Every save archives the previous config. List the revisions with \
                 `run show system commit`, inspect a diff first with `compare <N>`.",
        examples: &["rollback 0"],
    },
    CmdHelp {
        name: "discard",
        usage: "discard",
        summary: "drop all uncommitted edits",
        detail: "",
        examples: &[],
    },
    CmdHelp {
        name: "exit",
        usage: "exit",
        summary: "leave the edit context; at the top, leave configure",
        detail: "Inside an edit context, `exit` returns to the top of the tree. At the \
                 top it ends the session (warning if edits are uncommitted). `quit` is \
                 an alias.",
        examples: &[],
    },
    CmdHelp {
        name: "help",
        usage: "help [command]",
        summary: "this overview, or details on one command",
        detail: "",
        examples: &["help commit-confirm"],
    },
];

/// The grouped, aligned `help` overview.
/// What a path that stops short still wants, if the grammar knows.
///
/// `set services web enable` is not an unknown path — it is a known one with
/// its value missing. Answering that with the whole config tree buries the one
/// word that was needed under ninety lines that were not.
pub(crate) fn missing_value_hint(tokens: &[&str]) -> Option<String> {
    let cands = candidates(tokens);
    if cands.is_empty() {
        return None;
    }
    let shown: Vec<&str> = cands.iter().take(8).map(|(k, _)| *k).collect();
    let more = if cands.len() > shown.len() {
        format!(", … ({} in total)", cands.len())
    } else {
        String::new()
    };
    Some(format!(
        "`{}` needs a value. Expected: {}{more}",
        tokens.join(" "),
        shown.join(", ")
    ))
}

pub fn help_overview() -> String {
    use std::fmt::Write;
    let w = CMD_HELP.iter().map(|c| c.usage.len()).max().unwrap_or(0);
    let mut out = String::new();
    let _ = writeln!(out, "{}", ui::bold("Sentinel configuration mode"));
    let _ = writeln!(
        out,
        "{}",
        ui::dim("  The configuration is a tree; every command names a path in it.")
    );
    for (title, names) in HELP_GROUPS {
        let _ = writeln!(out);
        let _ = writeln!(out, "{}", ui::bold(title));
        for name in *names {
            let c = CMD_HELP
                .iter()
                .find(|c| c.name == *name)
                .expect("HELP_GROUPS names a known command");
            let padded = format!("{:<w$}", c.usage);
            let _ = writeln!(out, "  {}  {}", ui::cyan(&padded), c.summary);
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{}",
        ui::dim(
            "  `help <command>` shows details and examples; Tab or `?` completes the next word."
        )
    );
    out
}

/// Detailed help for one command (`help <command>`), if it exists.
pub fn help_command(name: &str) -> Option<String> {
    use std::fmt::Write;
    let canonical = match name {
        "quit" => "exit",
        "del" => "delete",
        other => other,
    };
    let c = CMD_HELP.iter().find(|c| c.name == canonical)?;
    let mut out = String::new();
    let _ = writeln!(out, "{} {}", ui::bold("Usage:"), ui::cyan(c.usage));
    let _ = writeln!(out, "  {}", c.summary);
    if !c.detail.is_empty() {
        let _ = writeln!(out);
        for line in wrap(c.detail, 76) {
            let _ = writeln!(out, "  {line}");
        }
    }
    if !c.examples.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "{}", ui::bold("Examples:"));
        for e in c.examples {
            let _ = writeln!(out, "  {}", ui::cyan(e));
        }
    }
    Some(out)
}

/// Greedy word-wrap for the `help <command>` detail paragraphs.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut cur = String::new();
    for word in text.split_whitespace() {
        if !cur.is_empty() && cur.len() + 1 + word.len() > width {
            lines.push(std::mem::take(&mut cur));
        }
        if !cur.is_empty() {
            cur.push(' ');
        }
        cur.push_str(word);
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    lines
}

/// A completion candidate: the keyword to insert plus a short description shown
/// in the Tab/`?` listing (VyOS/vtysh style).
pub type Cand = (&'static str, &'static str);

const COMMANDS: &[Cand] = &[
    ("set", "set a configuration value"),
    ("delete", "remove a node or clear a field"),
    (
        "show",
        "show the candidate configuration (optionally a section)",
    ),
    ("edit", "descend into a config subtree (VyOS-style context)"),
    ("up", "move one level up from the edit context"),
    ("top", "return to the top of the config tree"),
    ("run", "run an operational command (e.g. run show ip route)"),
    (
        "compare",
        "diff the candidate vs saved, or vs/between archived revisions",
    ),
    ("commit", "apply the candidate to the running system (live)"),
    (
        "commit-confirm",
        "apply live with an auto-rollback timer (default 10 min)",
    ),
    (
        "confirm",
        "keep a commit-confirm change (cancel the auto-rollback)",
    ),
    ("save", "persist the configuration across reboot"),
    (
        "rollback",
        "revert to an archived config revision (N; 0 = newest)",
    ),
    ("discard", "drop uncommitted edits"),
    ("exit", "leave the edit context / configuration mode"),
    ("help", "show command help"),
];

// `run <Tab>` — the operational commands reachable from config mode.
const RUN_TOP: &[Cand] = &[
    ("show", "operational show commands"),
    ("clear", "clear operational state (run-time blocks)"),
];
// `run clear <Tab>`.
const OP_CLEAR: &[Cand] = &[
    ("ids", "intrusion-detection state"),
    ("portal", "captive-portal sessions"),
    ("port-mapping", "ports hosts on the inside opened"),
];
// `run clear portal <Tab>`.
const OP_CLEAR_PORTAL: &[Cand] = &[
    ("session", "end one device's session, by MAC"),
    ("sessions", "end every session"),
];
// `run clear ids <Tab>`.
const OP_CLEAR_IDS: &[Cand] = &[
    ("block", "lift the block on one address"),
    ("blocks", "lift every run-time block"),
];
// `run show bfd <Tab>`: both name the one session table.
const OP_SHOW_BFD: &[Cand] = &[
    ("sessions", "BFD session table"),
    ("peers", "BFD session table"),
];
/// `run show spb <Tab>`: the daemon's SPB views.
const OP_SHOW_SPB: &[Cand] = &[
    ("adjacency", "ports, neighbours, states and refused Hellos"),
    ("database", "the SPB IS-IS link-state database"),
    (
        "fdb",
        "the computed forwarding database (unicast / multicast / spbv)",
    ),
    ("path", "the path to a bridge (<system-id> [ect <n>])"),
];
const OP_SHOW_SPB_FDB: &[Cand] = &[
    ("unicast", "B-MAC/B-VID → port"),
    ("multicast", "per-I-SID trees"),
    ("spbv", "SPVID trees and SPBV addresses"),
];
const OP_SHOW_TOP: &[Cand] = &[
    ("interfaces", "live interfaces and addresses"),
    ("ip", "IPv4: route / bgp / ospf / rip"),
    ("ipv6", "IPv6: route / ospf3 / ripng"),
    ("isis", "IS-IS adjacencies / interfaces / database"),
    (
        "spb",
        "shortest path bridging: adjacency / database / fdb / path",
    ),
    ("babel", "Babel neighbours / routes"),
    ("vrrp", "VRRP virtual-router state"),
    ("ha", "leased HA authority and standby readiness"),
    ("bfd", "BFD sessions"),
    ("vrf", "the VRFs that are running, and their devices"),
    (
        "multiwan",
        "each uplink's measured quality, and where steering is sending traffic",
    ),
    (
        "fabric",
        "registration with the fabric controller: state, last success, last error",
    ),
    (
        "multicast",
        "the multicast forwarding cache / joined groups",
    ),
    (
        "firewall",
        "firewall summary / statistics / capacity / counters / events / states / hits / log",
    ),
    ("nat", "NAT configuration summary"),
    ("ids", "intrusion detection: what is watched, what fired"),
    (
        "portal",
        "captive portal: what holds the guest zone, and who is on",
    ),
    ("load-balancer", "load-balanced services + their pools"),
    (
        "vpn",
        "VPN: security associations / connections / users (who is connected)",
    ),
    ("pki", "local CAs + issued certificates (expiry)"),
    ("configuration", "the saved configuration (config syntax)"),
    (
        "subscription",
        "update channels + entitlement state (key masked, last check)",
    ),
    ("arp", "the ARP / neighbour table"),
    ("system", "hostname, services, interfaces"),
    ("log", "recent service log (velstra | wren)"),
    ("version", "software versions"),
];
const OP_SHOW_FIREWALL: &[Cand] = &[
    ("zones", "interface membership and zone posture"),
    ("statistics", "data-plane packet statistics"),
    (
        "capacity",
        "observed kernel map occupancy and sampling status (JSON)",
    ),
    ("counters", "rule packet and byte counters (JSON)"),
    ("events", "recent packet events; optionally since <id>"),
    ("states", "active connection states (JSON)"),
    ("hits", "rule traffic attribution"),
    ("flows", "tracked flows (JSON)"),
    ("flowspec", "FlowSpec enforcement state"),
    ("top-talkers", "top traffic sources"),
    (
        "log",
        "firewall journal; optionally <count> or since <window>",
    ),
];
const OP_IP: &[Cand] = &[
    ("route", "the routing table (via the wren RIB)"),
    ("bgp", "BGP routes / summary / neighbors"),
    ("ospf", "OSPF neighbors / interfaces / database"),
    ("rip", "RIP state"),
];
const OP_IPV6: &[Cand] = &[
    ("route", "the IPv6 routing table"),
    ("ospf3", "OSPFv3 neighbors / interfaces"),
    ("ripng", "RIPng state"),
];
const OP_VPN: &[Cand] = &[
    ("ipsec", "IPsec security associations (swanctl --list-sas)"),
    ("sas", "IPsec security associations"),
    (
        "connections",
        "loaded IPsec connections (swanctl --list-conns)",
    ),
];
// Top level: four nodes, each a clear domain — host settings, the NICs, the
// firewall (filtering), and NAT (address translation). NAT is deliberately NOT
// under firewall: filtering and translation are different things.
const TOP: &[Cand] = &[
    ("system", "host-wide settings (hostname, …)"),
    ("interface", "per-NIC zone, address, VLAN"),
    (
        "firewall",
        "packet filtering: global defaults, zones, rules",
    ),
    (
        "nat",
        "address translation: source (masquerade), destination (port-forward)",
    ),
    (
        "load-balancer",
        "load-balanced services: a virtual address in front of a backend pool",
    ),
    (
        "protocols",
        "dynamic routing: router-id, static routes, BGP",
    ),
    (
        "services",
        "box-wide services: DNS, NTP, LLDP, SNMP, mDNS, dyndns, DHCP-relay",
    ),
    (
        "multiwan",
        "WAN uplinks: failover / load-balance + health checks",
    ),
    ("vpn", "site-to-site VPN: IKEv2 IPsec tunnels (strongSwan)"),
    (
        "pki",
        "certificates: local CA, issued certs, ACME (Let's Encrypt)",
    ),
    (
        "policy",
        "routing policy: prefix-lists + route-maps (match/set)",
    ),
    (
        "evpn",
        "one tenant network across several boxes: BGP control plane + VXLAN/Geneve",
    ),
    (
        "update",
        "signed update channel: URL + pinned release signing key",
    ),
    (
        "fabric",
        "register this box as a host with a fabric controller (AddHost)",
    ),
    ("fleet", "optional authenticated fleet management"),
];
// `policy <Tab>` reveals the two object kinds (VyOS-style, roadmap policy).
/// `policy route <name> <Tab>` — which traffic consults which table.
const POLICY_ROUTE_FIELDS: &[Cand] = &[
    (
        "table",
        "the routing table matching traffic consults (required)",
    ),
    ("source", "where it has to come from (host or CIDR)"),
    ("destination", "where it has to be going"),
    ("interface", "the interface it arrived on"),
    ("proto", "tcp or udp — needed before a port can be matched"),
    ("source-port", "source port, or a low-high range"),
    ("destination-port", "destination port, or a low-high range"),
    (
        "priority",
        "where this rule sits among the others (lower is first)",
    ),
    ("disabled", "off without deleting it (true|false)"),
];
const POLICY_NODES: &[Cand] = &[
    (
        "prefix-list",
        "a named, reusable set of prefix ranges (by name)",
    ),
    ("route-map", "an ordered match/set route policy (by name)"),
    (
        "route",
        "policy routing: send traffic by where it came from (by name)",
    ),
];
// `policy prefix-list <name> rule <seq> <Tab>`.
const PREFIX_LIST_RULE_FIELDS: &[Cand] = &[
    ("prefix", "the base prefix (addr/len)"),
    ("ge", "match prefixes at least this long"),
    ("le", "match prefixes at most this long"),
];
// `policy prefix-list <name> <Tab>`. Without this the level was silent: an
// operator who named a prefix-list was shown nothing at all, so `rule` — the
// only thing that can follow — had to be known in advance or read out of the
// source.
const PREFIX_LIST_FIELDS: &[Cand] = &[("rule", "a rule, keyed by a sequence number (<seq>)")];
// `policy route-map <name> <Tab>`.
const ROUTE_MAP_FIELDS: &[Cand] = &[
    ("default", "action when no rule matches (permit / deny)"),
    ("rule", "a rule, keyed by a sequence number (<seq>)"),
];
// `policy route-map <name> rule <seq> <Tab>`.
const ROUTE_MAP_RULE_FIELDS: &[Cand] = &[
    ("action", "permit / deny a matching route"),
    ("match", "conditions a route must meet (ANDed)"),
    ("set", "attributes to change on a matching route"),
];
// `policy route-map <name> rule <seq> match <Tab>`.
const ROUTE_MAP_MATCH_FIELDS: &[Cand] = &[
    ("prefix-list", "match a named policy prefix-list"),
    (
        "prefix",
        "match an inline prefix pattern (e.g. 10.0.0.0/8+)",
    ),
    ("protocol", "match this route's protocol"),
    ("metric-le", "match metric ≤ this"),
    ("metric-ge", "match metric ≥ this"),
];
// `policy route-map <name> rule <seq> set <Tab>`.
const ROUTE_MAP_SET_FIELDS: &[Cand] = &[
    (
        "next-hop",
        "forward matching routes via this address (replaces the whole next-hop set)",
    ),
    ("metric", "set the route's metric"),
    ("add-metric", "add a signed delta to the metric"),
    ("preference", "set the administrative preference"),
    ("community", "replace communities"),
    ("add-community", "append a community"),
    ("large-community", "replace large communities"),
    ("add-large-community", "append a large community"),
    ("ext-community", "replace extended communities"),
    ("add-ext-community", "append an extended community"),
];
const PERMIT_DENY: &[Cand] = &[
    ("permit", "permit the route"),
    ("deny", "deny (drop) the route"),
];
// `fabric <Tab>`: whom to register with, as whom, and how often to ask again.
// What is registered (VTEP, underlay, encapsulation) comes from `evpn`.
const FABRIC_FIELDS: &[Cand] = &[
    (
        "controller",
        "orchestrator endpoint https://host:port (repeat for a cluster)",
    ),
    (
        "host-id",
        "this box's fabric host id (= client certificate CN)",
    ),
    ("ca-certificate", "controller TLS CA certificate path"),
    ("client-certificate", "mTLS client certificate path"),
    ("client-key", "private mTLS client key path (0600)"),
    (
        "server-name",
        "name to verify the controller certificate against",
    ),
    (
        "reassert-interval",
        "seconds between re-registrations (10–86400, default 600)",
    ),
];
// `update <Tab>` reveals the signed-update-channel fields (roadmap C13).
const FLEET_FIELDS: &[Cand] = &[
    ("controller-url", "HTTPS fleet controller base URL"),
    ("node-id", "stable enrolled appliance identity"),
    (
        "enrollment-token",
        "private enrollment credential or file:/path",
    ),
    ("ca-certificate", "controller TLS CA certificate path"),
    (
        "client-certificate",
        "enrolled mTLS client certificate path",
    ),
    ("client-key", "private mTLS client key path (0600)"),
    ("signing-key", "base64 Ed25519 command verification key"),
    (
        "poll-interval",
        "check-in interval in seconds (1–300, default 5)",
    ),
    (
        "flow-telemetry",
        "send per-flow detail (addresses) in telemetry; default counters only",
    ),
];
const UPDATE_FIELDS: &[Cand] = &[
    (
        "url",
        "default channel base URL (holds manifest.json + images)",
    ),
    (
        "public-key",
        "pinned Ed25519 signing key (PEM or file:<path>)",
    ),
    ("channel", UPDATE_CHANNEL_HELP),
];
// The console shows this line under its "Active channel" field, so it names a
// subscription only where one exists: in the Enterprise edition.
const UPDATE_CHANNEL_HELP: &str = if crate::build_info::ENTERPRISE {
    "a named channel (per-channel key + subscription); bare = select the active one"
} else {
    "a named channel (its own URL + signing key); bare = select the active one"
};
// `update channel <name> <Tab>` — one named channel's fields.
const UPDATE_CHANNEL_FIELDS: &[Cand] = &[
    ("url", "this channel's base URL (manifest.json + images)"),
    (
        "public-key",
        "THIS channel's pinned Ed25519 signing key (PEM or file:<path>)",
    ),
    (
        "subscription-key",
        "entitlement sent as a bearer token; a rejected key only pauses updates",
    ),
];
// `multiwan <Tab>` reveals the mode + the uplinks (each keyed by interface).
const MULTIWAN_NODES: &[Cand] = &[
    ("mode", "failover (primary/backup) or load-balance"),
    (
        "uplink",
        "a WAN uplink (by interface): priority, gateway, health-check",
    ),
    (
        "policy",
        "steering: which traffic prefers which uplink (by name)",
    ),
];
const WAN_MODES: &[Cand] = &[
    (
        "failover",
        "one active uplink; fail over to the next on loss",
    ),
    (
        "load-balance",
        "spread flows across all healthy uplinks by weight",
    ),
];
// `multiwan uplink <if> <Tab>` reveals the per-uplink fields.
const UPLINK_FIELDS: &[Cand] = &[
    (
        "priority",
        "failover order (lower = preferred; default by config order)",
    ),
    ("weight", "load-balance share (default 1)"),
    ("table", "policy-routing table id (default 200 + index)"),
    (
        "gateway",
        "next-hop IPv4, or `dhcp` (resolve from the lease)",
    ),
    (
        "check",
        "health check: targets + interval/timeout/fail/rise",
    ),
];
// `multiwan uplink <if> check <Tab>` reveals the health-check fields.
/// `multiwan policy <name> <Tab>` — which traffic prefers which uplink.
const WAN_POLICY_FIELDS: &[Cand] = &[
    (
        "uplink",
        "preferred uplinks, best first (comma-separated interface names)",
    ),
    ("source", "where the traffic comes from (host or CIDR)"),
    ("destination", "where it is going"),
    ("proto", "tcp or udp — needed before a port can be matched"),
    ("source-port", "source port, or a low-high range"),
    ("destination-port", "destination port, or a low-high range"),
    (
        "strict",
        "hold the traffic rather than send it over a path that misses its SLA",
    ),
    ("disabled", "off without deleting it (true|false)"),
];
const CHECK_FIELDS: &[Cand] = &[
    ("target", "an IPv4 to ping out this uplink (repeatable)"),
    ("interval", "seconds between probe rounds (default 5)"),
    ("timeout", "per-ping timeout seconds (default 2)"),
    ("fail", "consecutive losses to mark down (default 3)"),
    ("rise", "consecutive successes to mark up (default 3)"),
    (
        "latency",
        "round-trip above which this uplink is out of SLA (ms)",
    ),
    ("jitter", "RTT variation above which it is out of SLA (ms)"),
    ("loss", "packet loss above which it is out of SLA (percent)"),
    (
        "probes",
        "pings per round — a threshold needs a sample (default 5)",
    ),
];
// `vpn <Tab>` reveals the VPN types (IPsec today; OpenVPN/road-warrior later).
const VPN_NODES: &[Cand] = &[
    ("ipsec", "an IKEv2 site-to-site IPsec tunnel (by name)"),
    (
        "wireguard",
        "a WireGuard tunnel's keys + peers (by interface name)",
    ),
    (
        "openconnect",
        "the OpenConnect (AnyConnect) road-warrior VPN server",
    ),
];
// `vpn openconnect <Tab>` reveals the road-warrior server fields (roadmap C17).
const OPENCONNECT_FIELDS: &[Cand] = &[
    (
        "certificate",
        "TLS server identity — a `pki certificate` name",
    ),
    ("port", "TCP/UDP listen port (default 443)"),
    ("pool", "client address pool (IPv4 CIDR, e.g. 10.99.0.0/24)"),
    ("dns", "DNS resolver(s) pushed to clients (repeatable)"),
    (
        "routes",
        "split-tunnel subnets pushed to clients (repeatable)",
    ),
    (
        "default-route",
        "full tunnel: push a default route (true|false)",
    ),
    ("zone", "the firewall zone of the clients"),
    (
        "disabled",
        "administratively disable the server (true|false)",
    ),
    ("user", "a client login (by name) + password"),
];
const OPENCONNECT_USER_FIELDS: &[Cand] = &[("password", "the client account password (secret)")];
// `vpn ipsec <name> <Tab>` reveals the per-connection fields.
const IPSEC_FIELDS: &[Cand] = &[
    ("local", "this box's IKE endpoint (IPv4)"),
    ("remote", "the peer's IKE endpoint (IPv4)"),
    (
        "local-subnet",
        "local protected subnet (IPv4 CIDR) — required unless route-based",
    ),
    (
        "remote-subnet",
        "remote protected subnet (IPv4 CIDR) — required unless route-based",
    ),
    (
        "vti",
        "bind to a `type = vti` link, making the tunnel route-based",
    ),
    ("psk", "pre-shared key (secret)"),
    ("ike-version", "IKE version 1 or 2 (default 2)"),
    (
        "ike-proposal",
        "IKE cipher proposal (default aes256-sha256-modp2048)",
    ),
    (
        "esp-proposal",
        "ESP cipher proposal (default aes256-sha256-modp2048)",
    ),
    ("local-id", "local IKE identity (default = local address)"),
    (
        "remote-id",
        "remote IKE identity (default = remote address)",
    ),
    ("start-action", "start | trap | none (default start)"),
];
// `vpn ipsec <name> start-action <Tab>` reveals the child-SA start actions.
const IPSEC_START_ACTIONS: &[Cand] = &[
    ("start", "initiate the tunnel as soon as the config loads"),
    (
        "trap",
        "install a policy; initiate on first matching packet",
    ),
    ("none", "wait for the peer to initiate (a responder)"),
];
// `pki <Tab>` reveals the PKI object kinds (roadmap C19).
const PKI_NODES: &[Cand] = &[
    ("ca", "a local certificate authority (by name)"),
    ("certificate", "an issued leaf certificate (by name)"),
    ("acme", "the ACME account (Let's Encrypt) for public certs"),
];
// `pki ca <name> <Tab>` reveals the CA fields.
const PKI_CA_FIELDS: &[Cand] = &[
    ("common-name", "the CA subject common name (CN)"),
    ("organization", "the CA subject organization (O)"),
    ("key-type", "ec (P-256, default) or rsa (3072-bit)"),
    (
        "validity-days",
        "certificate lifetime in days (default 3650)",
    ),
];
// `pki certificate <name> <Tab>` reveals the leaf-cert fields.
const PKI_CERT_FIELDS: &[Cand] = &[
    ("ca", "the signing CA (a local CA name, or acme)"),
    ("common-name", "the subject common name (CN)"),
    ("subject-alt-name", "a SAN: DNS:<host> or IP:<addr>"),
    ("key-type", "ec (default) or rsa"),
    ("usage", "server (default) or client"),
    (
        "validity-days",
        "certificate lifetime in days (default 825)",
    ),
];
// `pki acme <Tab>` reveals the ACME-account fields.
const PKI_ACME_FIELDS: &[Cand] = &[
    (
        "email",
        "ACME contact email (registration + expiry notices)",
    ),
    (
        "directory-url",
        "ACME directory (default Let's Encrypt prod)",
    ),
    ("challenge", "http-01 (default) or dns-01"),
    (
        "agree-tos",
        "agree to the ACME terms of service (true/false)",
    ),
];
// `pki ca <name> key-type <Tab>` / `pki certificate <name> key-type <Tab>`.
const PKI_KEY_TYPES: &[Cand] = &[
    ("ec", "NIST P-256 elliptic-curve key (small, fast)"),
    ("rsa", "3072-bit RSA key"),
];
// `pki certificate <name> usage <Tab>`.
const PKI_USAGES: &[Cand] = &[
    ("server", "TLS/IKE server certificate (serverAuth)"),
    ("client", "client certificate (clientAuth)"),
];
// `pki acme challenge <Tab>`.
const PKI_CHALLENGES: &[Cand] = &[
    ("http-01", "HTTP-01 challenge (port 80 reachable)"),
    ("dns-01", "DNS-01 challenge (a TXT record, wildcards)"),
];
// `services <Tab>` reveals the box-wide services (compiled to their daemons' config).
const SERVICES_NODES: &[Cand] = &[
    (
        "dns",
        "LAN DNS forwarder: upstreams + interfaces to serve on",
    ),
    (
        "ntp",
        "LAN NTP server: upstream sources + interfaces to serve on",
    ),
    ("lldp", "LLDP link-layer discovery (lldpd)"),
    ("snmp", "read-only SNMP agent (net-snmp)"),
    ("ssh", "SSH management access (openssh, key-only)"),
    (
        "web",
        "web console + REST management API (off by default, localhost)",
    ),
    ("mdns", "mDNS reflector between segments (avahi)"),
    ("dyndns", "dynamic-DNS client (ddclient)"),
    (
        "dhcp-relay",
        "relay DHCP to an upstream server (isc dhcrelay)",
    ),
    (
        "pppoe-server",
        "terminate subscriber PPPoE sessions (the BNG role)",
    ),
    (
        "reverse-proxy",
        "L7 reverse proxy / load balancer (haproxy, by name)",
    ),
    (
        "broadcast-relay",
        "carry a UDP broadcast between segments (by name)",
    ),
    (
        "portal",
        "captive portal: hold a guest zone until each device is admitted",
    ),
    (
        "port-mapping",
        "NAT-PMP: let a host on the inside open its own inbound port",
    ),
    (
        "syslog",
        "ship the journal to remote collectors (rsyslog, RFC 5424)",
    ),
    ("alerts", "notify on a failed unit: webhook and/or mail"),
    (
        "flow-export",
        "ship flow records to an IPFIX collector (RFC 7011)",
    ),
    ("ids", "intrusion detection: watch links with suricata"),
];
// `services portal <Tab>`: which zone is gated, and what a visitor has to do.
const PORTAL_FIELDS: &[Cand] = &[
    ("zone", "the zone held behind the portal (this turns it on)"),
    ("port", "TCP port the portal page listens on (default 8082)"),
    (
        "passphrase",
        "what a visitor must type (omit for click-through)",
    ),
    (
        "session-timeout",
        "how long one admission lasts, in seconds (default 3600)",
    ),
    ("message", "a line of text shown on the page"),
];

// `services port-mapping <Tab>`: who may ask, and where the port is opened.
const PORTMAP_FIELDS: &[Cand] = &[
    ("zone", "the zone whose hosts may ask (this turns it on)"),
    ("wan-zone", "the zone a mapping is opened on — the uplink"),
    (
        "max-lifetime",
        "the longest mapping handed out, in seconds (default 7200)",
    ),
    (
        "allow-privileged",
        "allow an external port below 1024 (default false)",
    ),
];

// `services ids <Tab>`: what to watch, what counts as inside, and the rules.
const IDS_NODES: &[Cand] = &[
    ("interface", "a link to watch (repeatable)"),
    (
        "home-net",
        "an address range that counts as inside (default: the private ranges)",
    ),
    (
        "rule",
        "a suricata rule, quoted (repeatable; replaced by sid)",
    ),
    (
        "ruleset",
        "absolute path to a rule file on the box (repeatable)",
    ),
    (
        "block-on-alert",
        "have an alert block its source in the data plane (default false)",
    ),
    (
        "block-severity",
        "the least severe alert that blocks, 1..=4 (default 1, most severe)",
    ),
    (
        "block-duration",
        "how long a block lasts, in seconds (default 3600)",
    ),
    (
        "never-block",
        "a source that must never be blocked — your way in (repeatable)",
    ),
    (
        "sni-block",
        "refuse a TLS server by the name in its handshake (repeatable)",
    ),
];
/// `services flow-export <Tab>` — where the flow records go.
const FLOW_EXPORT_FIELDS: &[Cand] = &[
    ("collector", "the IPFIX collector, host:port"),
    ("interval", "seconds between exports (default 60)"),
    (
        "domain",
        "the Observation Domain ID a collector groups this box's flows under",
    ),
];
// `show ids <Tab>`.
const OP_IDS: &[Cand] = &[
    ("status", "what is watched and whether the detector runs"),
    ("alerts", "the most recent alerts (default 20)"),
    (
        "blocks",
        "sources blocked right now, and for how much longer",
    ),
];
// `services alerts <Tab>`: where an alert goes.
const ALERTS_NODES: &[Cand] = &[
    (
        "webhook",
        "POST a JSON alert to an http(s) endpoint (repeatable)",
    ),
    ("mail", "mail an alert through a smarthost (msmtp)"),
];
const ALERT_MAIL_FIELDS: &[Cand] = &[
    ("to", "recipient address (required to send)"),
    ("from", "envelope sender (default sentinel@<hostname>)"),
    ("relay", "smarthost to submit through (required to send)"),
    ("port", "submission port (default 587)"),
    ("user", "SMTP AUTH user (omit ⇒ unauthenticated)"),
    ("password", "SMTP AUTH password (stored 0600)"),
    (
        "starttls",
        "encrypt the submission (default true; credentials require it)",
    ),
];
// `services syslog <Tab>`: one node, since a collector is all there is to set.
const SYSLOG_NODES: &[Cand] = &[("target", "a collector to ship to, by host")];
// `services syslog target <host> <Tab>` — every field has a working default, so a
// bare `target <host>` already forwards.
const SYSLOG_FIELDS: &[Cand] = &[
    ("port", "collector port (default 514)"),
    ("proto", "udp (default) / tcp"),
    (
        "level",
        "minimum severity to ship, that level and above (default info)",
    ),
    (
        "facility",
        "which facilities to ship (auth, daemon, local7…; default all)",
    ),
];
const SYSLOG_PROTOS: &[Cand] = &[
    ("udp", "fire-and-forget; cannot report a failure"),
    ("tcp", "acknowledged; buffered when the collector is away"),
];
const SYSLOG_LEVELS: &[Cand] = &[
    ("emerg", "system is unusable"),
    ("alert", "action must be taken immediately"),
    ("crit", "critical conditions"),
    ("err", "errors"),
    ("warning", "warnings and above"),
    ("notice", "normal but significant"),
    ("info", "informational and above (the default)"),
    ("debug", "everything the journal holds"),
];
// `services reverse-proxy <name> <Tab>` reveals the frontend fields (roadmap C22).
const BROADCAST_RELAY_FIELDS: &[Cand] = &[
    ("port", "the UDP port to relay"),
    (
        "interface",
        "an interface this relay bridges (repeatable; at least two)",
    ),
    ("description", "free-text label for this relay"),
    (
        "disabled",
        "administratively disable this relay (true|false)",
    ),
];
const REVERSE_PROXY_FIELDS: &[Cand] = &[
    ("mode", "http (default) or tcp passthrough"),
    ("port", "listen port (default 443)"),
    (
        "certificate",
        "TLS termination cert — a `pki certificate` name (omit ⇒ plain HTTP)",
    ),
    (
        "backends",
        "upstream host:port targets (round-robin; repeatable)",
    ),
    (
        "disabled",
        "administratively disable this frontend (true|false)",
    ),
];
// `services lldp <Tab>` reveals the LLDP fields.
const LLDP_FIELDS: &[Cand] = &[
    ("enable", "turn LLDP on (off by default)"),
    (
        "interface",
        "interfaces to run LLDP on (comma-separated; omit for all)",
    ),
];
// `services snmp <Tab>` reveals the read-only agent fields.
const SNMP_FIELDS: &[Cand] = &[
    ("community", "the v2c read-only community string (secret)"),
    ("listen", "agent listen address (net-snmp agentaddress)"),
    ("location", "advertised syslocation"),
    ("contact", "advertised syscontact"),
    (
        "allow",
        "source subnets allowed to poll (comma-separated CIDRs)",
    ),
];
// `services ssh <Tab>` reveals the SSH DAEMON fields (per-user keys live under
// `system login`).
const WEB_FIELDS: &[Cand] = &[
    (
        "confirm-timeout",
        "management confirmation window in seconds (default 60)",
    ),
    (
        "enable",
        "serve the web console (true|false; default false)",
    ),
    ("port", "TCP port to serve on (default 8080)"),
    (
        "listen-address",
        "local address to bind (default 127.0.0.1 - the box itself only)",
    ),
    (
        "tls",
        "serve HTTPS (true|false; default true - a self-signed certificate is minted if none is given)",
    ),
    (
        "tls-cert",
        "PEM certificate chain to serve instead of the self-signed one",
    ),
    ("tls-key", "PEM private key belonging to tls-cert"),
];

const SSH_FIELDS: &[Cand] = &[
    ("enable", "run the SSH daemon (true|false; default true)"),
    ("port", "TCP port sshd listens on (default 22)"),
    (
        "listen-address",
        "restrict sshd to one local address (default: all)",
    ),
    (
        "password-authentication",
        "allow password logins over SSH (true|false; default false, key-only)",
    ),
    (
        "loglevel",
        "how much sshd logs: QUIET/FATAL/ERROR/INFO/VERBOSE/DEBUG1-3",
    ),
];
// `system login <name> <Tab>` reveals a local account's fields (VyOS-style).
// `system group <name> <Tab>`: what its members may do.
const GROUP_FIELDS: &[Cand] = &[(
    "permission",
    "what members may do through the API and console",
)];
const PERMISSIONS: &[Cand] = &[
    ("read-only", "may read everything and change nothing"),
    ("read-write", "may do anything the CLI can"),
];
/// `system aaa <Tab>` — where a password is checked when it is not checked here.
/// `system login <name> totp <Tab>` — paste one, or let the box make one.
const TOTP_GEN: &[Cand] = &[(
    "generate",
    "make a secret here and print it plus the otpauth:// URI",
)];
/// `system metrics <Tab>` — whether the box keeps a history of itself.
const METRICS_FIELDS: &[Cand] = &[(
    "enable",
    "record throughput and sessions over time (true|false)",
)];
const AAA_FIELDS: &[Cand] = &[
    (
        "radius",
        "a RADIUS server (by host): secret / port / timeout",
    ),
    (
        "ldap",
        "an LDAP directory (by host): base-dn / user-attribute / tls / port / timeout",
    ),
    (
        "tacacs",
        "a TACACS+ server (by host): secret / port / timeout",
    ),
    (
        "default-group",
        "the group a directory account gets with no local entry",
    ),
];
const AAA_LDAP_FIELDS: &[Cand] = &[
    ("base-dn", "where the accounts live (required)"),
    (
        "user-attribute",
        "the attribute naming an account (default uid; AD wants sAMAccountName)",
    ),
    ("tls", "ldaps (default) / starttls / none"),
    ("port", "server port (default 636 for ldaps, else 389)"),
    ("timeout", "seconds to wait for an answer (default 5)"),
];
const AAA_LDAP_TLS: &[Cand] = &[
    ("ldaps", "TLS from the first byte, on 636"),
    ("starttls", "upgrade on 389, and fail rather than fall back"),
    ("none", "no TLS — the bind password goes in the clear"),
];
const AAA_RADIUS_FIELDS: &[Cand] = &[
    ("secret", "the shared secret (required)"),
    ("port", "server port (default 1812)"),
    ("timeout", "seconds to wait for an answer (default 3)"),
];
const AAA_TACACS_FIELDS: &[Cand] = &[
    ("secret", "the shared secret (required)"),
    ("port", "server port (default 49, TCP)"),
    ("timeout", "seconds to wait for an answer (default 3)"),
];
const LOGIN_FIELDS: &[Cand] = &[
    (
        "ssh-key",
        "an OpenSSH public key allowed to log in as this user (repeatable)",
    ),
    (
        "password",
        "set the password; the appliance hashes it and keeps only the hash",
    ),
    (
        "totp",
        "a base32 TOTP secret — this account then needs a code as well",
    ),
    (
        "hashed-password",
        "a crypt(3) password hash for console+sudo ($6$… from mkpasswd)",
    ),
    (
        "group",
        "the permission group this account has management access through",
    ),
];
// `services mdns <Tab>` reveals the reflector fields.
const MDNS_FIELDS: &[Cand] = &[(
    "interface",
    "interfaces to reflect mDNS between (comma-separated, ≥2)",
)];
// `services dyndns <Tab>` reveals the dynamic-DNS client fields.
const DYNDNS_FIELDS: &[Cand] = &[
    ("provider", "ddclient protocol (dyndns2/cloudflare/…)"),
    ("server", "the provider's update endpoint host"),
    ("hostname", "the FQDN to keep up to date"),
    ("login", "account login/username"),
    ("password", "account password / API token (secret)"),
    (
        "interface",
        "interface whose address to publish (else use=web)",
    ),
];
// `services dhcp-relay <Tab>` reveals the relay fields.
/// `services pppoe-server <Tab>` — the other end of a `type = pppoe` interface.
const PPPOE_SERVER_FIELDS: &[Cand] = &[
    ("interface", "the subscriber-facing link to serve on"),
    (
        "local-address",
        "this box's address inside every session (the subscriber's gateway)",
    ),
    ("pool-start", "the first address handed to a subscriber"),
    (
        "max-sessions",
        "how many sessions may be up at once (default 64, at most 512)",
    ),
    (
        "dns",
        "resolvers offered to subscribers (comma-separated IPv4)",
    ),
    ("service-name", "the PPPoE service name offered in PADO"),
    (
        "ac-name",
        "the access-concentrator name, and who this box authenticates as",
    ),
    ("mtu", "the MTU/MRU offered inside a session (default 1492)"),
    ("zone", "the firewall zone of the subscribers"),
    ("user", "a subscriber this concentrator accepts, by login"),
];

/// `services pppoe-server user <name> <Tab>`.
const PPPOE_USER_FIELDS: &[Cand] = &[
    ("password", "the subscriber's secret (PAP or CHAP)"),
    ("address", "a fixed address instead of one out of the pool"),
];

const DHCP_RELAY_FIELDS: &[Cand] = &[
    (
        "interface",
        "interfaces to relay on (comma-separated: client + upstream links)",
    ),
    (
        "server",
        "upstream DHCP server addresses (comma-separated IPv4)",
    ),
    (
        "server6",
        "upstream DHCPv6 server addresses (comma-separated IPv6; or ff05::1:3)",
    ),
];
// `services ntp <Tab>` reveals the NTP-server fields (a chrony confdir drop-in).
const NTP_FIELDS: &[Cand] = &[
    (
        "upstream",
        "upstream NTP sources (comma-separated IPs/hostnames)",
    ),
    (
        "serve-on",
        "interfaces whose subnet may query us (comma-separated)",
    ),
    (
        "allow-from",
        "networks allowed to query us, as prefixes (comma-separated)",
    ),
];
// `services dns <Tab>` reveals the forwarder fields (a systemd-resolved drop-in).
const DNS_FIELDS: &[Cand] = &[
    (
        "upstream",
        "upstream resolvers to forward to (comma-separated IPs)",
    ),
    (
        "serve-on",
        "interfaces to listen on for LAN queries (comma-separated)",
    ),
    ("negative-ttl", "seconds to cache a 'does not exist' answer"),
    (
        "txt-record",
        "a local TXT record (by name): the text to serve",
    ),
    (
        "host-override",
        "a local DNS record: <name> <ip> (split-horizon)",
    ),
    (
        "blocklist",
        "sinkhole a domain (ad/tracker/malware blocking)",
    ),
    (
        "secure-upstream",
        "an encrypted upstream: tls://<host> (DoT) or https://<host>/dns-query (DoH)",
    ),
    (
        "allow-from",
        "which clients may query (hosts/CIDRs; default: anyone that reaches it)",
    ),
    (
        "dont-query",
        "domains never forwarded upstream (answered NXDOMAIN here)",
    ),
    ("dnssec", "DNSSEC mode: yes / no / allow-downgrade"),
    ("cache-size", "max cached answers (dnsmasq cache-size)"),
    ("local-domain", "site local domain (local=/… + domain=)"),
];
const DNSSEC_MODES: &[Cand] = &[
    ("yes", "validate"),
    ("no", "do not validate (appliance default)"),
    (
        "allow-downgrade",
        "validate, but tolerate non-DNSSEC upstreams",
    ),
];
// `protocols <Tab>` reveals the routing sub-tree (compiled to the Wren daemon).
const PROTOCOLS_NODES: &[Cand] = &[
    ("router-id", "the 32-bit router id (an IPv4 address)"),
    ("static", "a static route (<prefix> via <ip> | dev <if>)"),
    ("ospf", "OSPFv2: interfaces, area, redistribution"),
    ("ospf3", "OSPFv3 (IPv6): interfaces, area, redistribution"),
    ("rip", "RIPv2 (IPv4): interfaces, redistribution"),
    ("ripng", "RIPng (IPv6): interfaces, redistribution"),
    ("babel", "Babel (dual-stack): interfaces, redistribution"),
    ("isis", "IS-IS: interfaces, system-id, area, level"),
    (
        "spb",
        "shortest path bridging (802.1aq): ports, B-VIDs, I-SID services",
    ),
    ("bgp", "BGP-4: local-as, networks, neighbors"),
    ("vrrp", "VRRP virtual router (first-hop redundancy)"),
    ("vrf", "a VRF (named isolated routing table)"),
    ("bfd", "global BFD timing / authentication defaults"),
    ("multicast", "IGMP/MLD querier + RFC 4605 proxy"),
    (
        "import",
        "per-protocol import route-map (<proto> <route-map>)",
    ),
    (
        "export",
        "redistribution export route-map (<proto> <route-map>)",
    ),
];
const OSPF_FIELDS: &[Cand] = &[
    (
        "interface",
        "a NIC OSPF runs on (add `area <id>` for its area)",
    ),
    ("area", "the OSPF area id (dotted quad, e.g. 0.0.0.0)"),
    ("router-priority", "DR-election priority (0 = never DR)"),
    ("cost", "output cost for these interfaces"),
    ("network-type", "broadcast / point-to-point"),
    (
        "passive-interface",
        "advertise the subnet, form no adjacency",
    ),
    (
        "redistribute",
        "inject a route source (static / connected / bgp)",
    ),
    ("redistribute-metric", "metric for redistributed routes"),
    ("stub-area", "an area with no AS-external LSAs"),
    ("stub-default-cost", "metric of the injected stub default"),
    ("nssa-area", "a not-so-stubby area (RFC 3101)"),
    ("totally-stubby-area", "a no-summary stub area"),
    ("totally-nssa-area", "a no-summary NSSA"),
    (
        "nssa-default-area",
        "an NSSA with an injected type-7 default",
    ),
    ("auth-type", "packet auth: none / text / md5"),
    ("auth-key", "the shared authentication key"),
    ("auth-key-id", "the MD5 key identifier"),
    ("auth-replay-protection", "MD5 anti-replay (true/false)"),
    ("hello-interval", "seconds between Hellos"),
    ("dead-interval", "seconds before a neighbour is dead"),
    (
        "graceful-restart",
        "act as a GR restarting router (true/false)",
    ),
    (
        "graceful-restart-period",
        "the advertised grace period (seconds)",
    ),
    (
        "secondary-subnets",
        "advertise all subnets of an interface (default true)",
    ),
    (
        "mtu-ignore",
        "accept a neighbour with a larger MTU (true/false)",
    ),
    ("bfd", "run a BFD session to each neighbour (true/false)"),
    ("vrf", "the VRF this instance runs in"),
];
const OSPF3_FIELDS: &[Cand] = &[
    ("interface", "a NIC OSPFv3 runs on (add `area <id>`)"),
    ("area", "the OSPFv3 area id (dotted quad)"),
    ("router-priority", "DR-election priority (0 = never DR)"),
    ("cost", "output cost for these interfaces"),
    ("network-type", "broadcast / point-to-point"),
    ("instance-id", "the OSPFv3 Instance ID"),
    ("redistribute", "inject a route source (static)"),
    ("redistribute-metric", "metric for redistributed routes"),
    (
        "mtu-ignore",
        "accept a neighbour with a larger MTU (true/false)",
    ),
    ("bfd", "run a BFD session to each neighbour (true/false)"),
];
const OSPF_IFACE_FIELDS: &[Cand] = &[("area", "the area this interface belongs to (dotted quad)")];
const OSPF_NETWORK_TYPES: &[Cand] = &[
    ("broadcast", "elect a designated router"),
    ("point-to-point", "direct link, no DR"),
];
const OSPF_AUTH_TYPES: &[Cand] = &[
    ("none", "no authentication"),
    ("text", "cleartext password"),
    ("md5", "keyed-MD5 digest"),
];
const RIP_FIELDS: &[Cand] = &[
    ("interface", "a NIC this protocol runs on"),
    (
        "redistribute",
        "inject a route source (static / connected / bgp)",
    ),
    ("redistribute-metric", "metric for redistributed routes"),
    ("bfd", "run BFD to each neighbour (true/false)"),
    ("vrf", "the VRF this instance runs in"),
];
const RIPNG_FIELDS: &[Cand] = &[
    ("interface", "a NIC RIPng runs on"),
    ("redistribute", "inject a route source"),
    ("redistribute-metric", "metric for redistributed routes"),
];
const BABEL_IFACE_FIELDS: &[Cand] = &[(
    "rxcost",
    "what it costs to receive here, 1-65534 (default 256)",
)];
const BABEL_FIELDS: &[Cand] = &[
    ("interface", "a NIC Babel runs on (add `rxcost <n>`)"),
    ("network", "a prefix to originate"),
    ("router-id", "the Babel Router-ID (dotted quad)"),
    (
        "max-neighbors",
        "most neighbours on all interfaces together (default 1024)",
    ),
    (
        "max-routes",
        "most routes of all neighbours together (default 400000)",
    ),
    (
        "max-routes-per-neighbor",
        "most routes of one neighbour (default 100000)",
    ),
    ("redistribute", "inject a route source"),
    ("redistribute-metric", "metric for redistributed routes"),
    ("bfd", "run BFD to each neighbour (true/false)"),
    ("vrf", "the VRF this instance runs in"),
];
const ISIS_FIELDS: &[Cand] = &[
    ("interface", "a NIC IS-IS runs on"),
    ("system-id", "the 6-byte system id (0000.0000.0001)"),
    ("area", "the area address (49.0001)"),
    ("level", "1 / 2 / 1-2"),
    ("priority", "DIS-election priority (0-127)"),
    ("metric", "the metric advertised for each interface"),
    ("hello-interval", "HelloInterval in seconds"),
    ("network-type", "broadcast / point-to-point"),
    ("redistribute", "inject a route source"),
    ("redistribute-metric", "metric for redistributed routes"),
    ("l2-to-l1-leaking", "leak L2 prefixes into L1 (true/false)"),
    (
        "auth-type",
        "PDU auth: none / text / hmac-md5 / hmac-sha256",
    ),
    ("auth-key", "the shared password or HMAC key"),
    ("auth-key-id", "the wire key id (hmac-sha256 only)"),
    ("bfd", "run BFD to each neighbour (true/false)"),
    ("vrf", "the VRF this instance runs in"),
];
const ISIS_LEVELS: &[Cand] = &[("1", "level 1"), ("2", "level 2"), ("1-2", "both levels")];
const ISIS_AUTH_TYPES: &[Cand] = &[
    ("none", "no authentication"),
    ("text", "cleartext password (readable on the wire)"),
    (
        "hmac-md5",
        "HMAC-MD5 digest (RFC 5304) — the vendor default",
    ),
    ("hmac-sha256", "HMAC-SHA-256 digest (RFC 5310) — preferred"),
];
/// `protocols spb <Tab>` — the bridge's identity, its timers, and the four
/// kinds of object it holds.
const SPB_FIELDS: &[Cand] = &[
    (
        "system-id",
        "the nodal B-MAC (default: the first port's mac / hw-id)",
    ),
    (
        "bridge-priority",
        "bridge priority for ECT tie-breaking (multiple of 4096)",
    ),
    (
        "sp-source-id",
        "SPSourceID for SPBM multicast, or auto (default: low 20 bits of system-id)",
    ),
    ("mt-id", "the IS-IS topology (default 0)"),
    (
        "mcid-name",
        "the region's MCID name, the same on every bridge (default IEEE802.1 SPB Default)",
    ),
    (
        "mcid-revision",
        "the region's MCID revision, the same on every bridge (default 0)",
    ),
    (
        "mcid-check",
        "a neighbour with another MCID: strict keeps the link out of use, ignore does not compare",
    ),
    (
        "spvid-pool",
        "the VIDs SPVIDs come from, the same on every bridge (default 3600-3999 with SPBV)",
    ),
    (
        "digest-convention",
        "what waits for a neighbour to agree on a changed topology",
    ),
    ("area", "the area address in hex (default 00)"),
    ("hello-interval", "seconds between Hellos (default 10)"),
    (
        "hello-multiplier",
        "Hellos missed before an adjacency drops (2-100)",
    ),
    (
        "max-lsps",
        "LSPs from other bridges held at most (default 4096)",
    ),
    (
        "unicast-entries",
        "data plane unicast forwarding entries (default 16384)",
    ),
    (
        "multicast-entries",
        "data plane multicast trees (default 16384)",
    ),
    (
        "learned-macs",
        "customer MACs the data plane learns (default 8192)",
    ),
    (
        "auth-type",
        "PDU auth: none / text / hmac-md5 / hmac-sha256",
    ),
    ("auth-key", "the shared password or HMAC key"),
    ("auth-key-id", "the wire key id (hmac-sha256 only)"),
    (
        "interface",
        "a network-to-network port (<if> metric|port-id)",
    ),
    (
        "bvid",
        "a B-VID (spbm) or Base VID (spbv) and its ECT algorithm",
    ),
    (
        "service",
        "an SPBM I-SID on a B-VID (<i-sid> bvid|transmit|receive)",
    ),
    ("spbv-mac", "an SPBV group or unicast MAC on a Base VID"),
];
const SPB_IFACE_FIELDS: &[Cand] = &[
    ("metric", "the SPB link metric (1-16777214, default 10)"),
    (
        "port-id",
        "port identifier: 4 bits priority + 12 bits port number",
    ),
];
const SPB_BVID_FIELDS: &[Cand] = &[
    ("mode", "spbm (MAC-in-MAC) or spbv (Q-in-Q)"),
    ("ect", "ECT algorithm 1-16 (00-80-C2-01 … 00-80-C2-10)"),
    (
        "spvid",
        "this bridge's SPVID for an spbv Base VID, or auto (from spvid-pool)",
    ),
    (
        "attachment",
        "an spbv edge: a customer port (or a VLAN on it)",
    ),
];
const SPB_MCID_CHECKS: &[Cand] = &[
    (
        "strict",
        "the link carries no SPB traffic until the MCIDs match (default)",
    ),
    (
        "ignore",
        "do not compare: only while a region is upgraded (not conformant)",
    ),
];
const SPB_DIGEST_CONVENTIONS: &[Cand] = &[
    ("loop-free-both", "multicast and unicast wait (default)"),
    ("loop-free-mcast-only", "only multicast waits"),
    ("off", "nothing waits: transient loops are possible"),
];
const SPB_ATTACHMENT_FIELDS: &[Cand] = &[(
    "vid",
    "the customer VLAN on the port (none: the whole port / untagged)",
)];
const SPB_MODES: &[Cand] = &[
    ("spbm", "SPB-MAC: 802.1ah MAC-in-MAC on a B-VID"),
    ("spbv", "SPB-VID: 802.1ad Q-in-Q with per-bridge SPVIDs"),
];
const SPB_SERVICE_FIELDS: &[Cand] = &[
    ("bvid", "the SPBM B-VID the I-SID is carried on"),
    (
        "transmit",
        "this bridge transmits on the I-SID (true/false)",
    ),
    ("receive", "this bridge receives the I-SID (true/false)"),
    (
        "attachment",
        "a customer port (or a VLAN on it) in the I-SID",
    ),
];
const SPBV_MAC_FIELDS: &[Cand] = &[
    ("vid", "the SPBV Base VID the address belongs to"),
    ("transmit", "transmit allowed (true/false)"),
    ("receive", "receive allowed (true/false)"),
];
const VRRP_FIELDS: &[Cand] = &[
    ("interface", "the NIC the virtual router runs on"),
    ("vrid", "virtual router id (1-255)"),
    ("priority", "election priority (higher wins)"),
    ("advert-interval", "advertisement interval (milliseconds)"),
    ("preempt", "preempt a lower-priority master (true/false)"),
    (
        "prefix-length",
        "the prefix length for each virtual address",
    ),
    ("track-interface", "track an interface; if down, demote"),
    (
        "priority-decrement",
        "priority drop while a tracked NIC is down",
    ),
    (
        "address-interface",
        "hold the address on this link instead of the one advertisements use",
    ),
    ("virtual-address", "the shared virtual IP"),
];
const BFD_FIELDS: &[Cand] = &[
    ("min-tx", "Desired Min TX Interval (ms)"),
    ("min-rx", "Required Min RX Interval (ms)"),
    ("detect-mult", "Detect Mult (missed intervals to fail)"),
    ("auth-type", "authentication type"),
    ("auth-key-id", "the wire key id"),
    ("auth-key", "the shared secret"),
    ("echo", "enable the Echo function (true/false)"),
    ("echo-interval", "interval between Echo packets (ms)"),
    ("multihop", "timing of the multihop sessions (RFC 5883)"),
];
const BFD_MULTIHOP_FIELDS: &[Cand] = &[
    ("min-tx", "Desired Min TX Interval (ms, default 1000)"),
    ("min-rx", "Required Min RX Interval (ms, default 1000)"),
    (
        "detect-mult",
        "Detect Mult (missed intervals to fail, default 3)",
    ),
];
const MULTICAST_FIELDS: &[Cand] = &[
    ("enabled", "enable multicast IGMP/MLD (true/false)"),
    ("igmp", "run the IGMP querier/proxy (true/false)"),
    ("mld", "run the MLDv2 querier/proxy (true/false)"),
    ("igmp-version", "default IGMP version (2 or 3)"),
    ("robustness", "the Robustness Variable (QRV)"),
    ("query-interval", "the Query Interval (seconds)"),
    (
        "query-response-interval",
        "the Query Response Interval (seconds)",
    ),
    ("interface", "a NIC and its multicast role (<name> role …)"),
    ("pim", "PIM-SM: route multicast between segments (RFC 7761)"),
];
/// `protocols multicast pim <Tab>` — sparse mode with a static rendezvous point.
const PIM_FIELDS: &[Cand] = &[
    ("enabled", "run PIM-SM (true/false)"),
    ("rp-address", "the rendezvous point (required when enabled)"),
    ("interface", "a NIC PIM speaks on (repeatable)"),
    ("hello-interval", "seconds between Hellos (default 30)"),
    (
        "spt-threshold",
        "kbit/s above which a group switches to the source tree (0 = at once)",
    ),
];
const MULTICAST_IFACE_FIELDS: &[Cand] = &[
    ("role", "querier / upstream / downstream"),
    ("igmp-version", "IGMP version for this interface (2 or 3)"),
];
const MULTICAST_ROLES: &[Cand] = &[
    ("querier", "act as the IGMP querier on this LAN"),
    ("upstream", "RFC 4605 proxy upstream (pull streams)"),
    ("downstream", "RFC 4605 proxy downstream (membership)"),
];
const VRF_FIELDS: &[Cand] = &[
    ("table", "the kernel routing table id"),
    ("rd", "the Route Distinguisher (e.g. 65000:1)"),
    ("interface", "an interface bound to this VRF"),
    ("import", "a filter applied to routes entering the VRF"),
    ("export", "a filter applied to routes leaving the VRF"),
];
const EXPORT_PROTOS: &[Cand] = &[
    ("kernel", "filter routes before the kernel FIB"),
    ("bgp", "filter routes redistributed into BGP"),
    ("ospf", "filter routes redistributed into OSPF"),
    ("rip", "filter routes redistributed into RIP"),
    ("ripng", "filter routes redistributed into RIPng"),
    ("babel", "filter routes redistributed into Babel"),
    ("isis", "filter routes redistributed into IS-IS"),
];
const IMPORT_PROTOS: &[Cand] = &[
    ("connected", "filter connected routes on import"),
    ("static", "filter static routes on import"),
    ("kernel", "filter kernel routes on import"),
    ("rip", "filter RIP routes on import"),
    ("ospf", "filter OSPF routes on import"),
    ("bgp", "filter BGP routes on import"),
    ("isis", "filter IS-IS routes on import"),
    ("babel", "filter Babel routes on import"),
];
const STATIC_FIELDS: &[Cand] = &[
    (
        "blackhole",
        "discard what matches instead of forwarding it (no via/dev)",
    ),
    (
        "distance",
        "administrative distance, lower wins (0-255) — how a static route floats",
    ),
    ("via", "next-hop gateway IP"),
    ("dev", "outgoing interface (on-link route)"),
    ("metric", "route metric (lower wins)"),
    ("vrf", "the VRF this route belongs to"),
];
const BGP_FIELDS: &[Cand] = &[
    ("local-as", "this router's AS number"),
    (
        "router-id",
        "BGP router-id (defaults to protocols router-id)",
    ),
    ("hold-time", "the OPEN Hold Time in seconds (default 180)"),
    (
        "flowspec-enforce",
        "act on the FlowSpec rules peers advertise (true|false)",
    ),
    (
        "flowspec-min-prefix",
        "the broadest prefix an advertised rule may carry",
    ),
    ("cluster-id", "route-reflector CLUSTER_ID (dotted quad)"),
    ("network", "a prefix to originate/advertise"),
    ("redistribute", "inject a route source (static / connected)"),
    ("community", "a community attached to originated routes"),
    ("large-community", "a large community on originated routes"),
    ("ext-community", "an ext community on originated routes"),
    ("multipath", "max equal-cost paths (BGP multipath / ECMP)"),
    ("confederation", "confederation id / member (RFC 5065)"),
    ("aggregate", "a covering aggregate prefix (<prefix>)"),
    ("roa", "a static RPKI ROA (<prefix> origin-as <n>)"),
    ("rpki", "RPKI: reject-invalid, rtr cache"),
    ("ebgp-require-policy", "require a policy on every eBGP peer"),
    (
        "fast-external-failover",
        "end an eBGP session when its link goes down (default true)",
    ),
    ("vrf", "the VRF this BGP instance runs in"),
    ("neighbor", "a BGP peer (<ip> remote-as <n> ...)"),
];
// A BGP neighbour's per-peer policy surface.
const NEIGHBOR_FIELDS: &[Cand] = &[
    ("remote-as", "the peer's AS number"),
    ("passive", "wait for the peer to connect"),
    ("route-reflector-client", "this iBGP peer is an RR client"),
    ("ttl-security", "GTSM max hops to the peer (1-254)"),
    ("password", "TCP-MD5 signature password"),
    ("ao-key", "TCP-AO master key"),
    ("ao-key-id", "TCP-AO key id (default 100)"),
    ("max-prefix", "tear down over this many prefixes"),
    ("default-originate", "advertise a default route to the peer"),
    ("add-path", "negotiate ADD-PATH (RFC 7911)"),
    ("extended-nexthop", "negotiate IPv4-over-IPv6 next hop"),
    ("evpn", "negotiate the EVPN address family"),
    ("flowspec", "negotiate the FlowSpec address family"),
    ("srpolicy", "negotiate the SR Policy address family"),
    ("link-state", "negotiate the BGP-LS address family"),
    ("import", "inbound route policy (a filter name)"),
    ("export", "outbound route policy (a filter name)"),
    ("role", "BGP Role toward the peer (RFC 9234)"),
    ("bfd", "run a BFD session to the peer"),
    ("bfd-auth-type", "per-neighbour BFD auth type"),
    ("bfd-auth-key-id", "BFD auth wire key id (default 1)"),
    ("bfd-auth-key", "BFD auth shared secret"),
    (
        "bfd-multihop",
        "multihop session, RFC 5883 (unset: follows from the BGP session)",
    ),
    (
        "bfd-min-ttl",
        "least TTL of the peer's multihop BFD packets (1-255)",
    ),
    ("local-as", "override this speaker's AS for this session"),
    ("update-source", "source address for the outgoing session"),
    (
        "ebgp-multihop",
        "session TTL for a distant eBGP peer (1-255)",
    ),
    ("description", "free-form label for this neighbour"),
    ("shutdown", "administratively shut the session down"),
    ("hold-time", "per-session hold-time proposed in the OPEN"),
];
// Values for `neighbor <ip> role`.
const BGP_ROLES: &[Cand] = &[
    ("provider", "transit provider (OTC applies)"),
    ("customer", "transit customer"),
    ("peer", "settlement-free peer"),
    ("rs-server", "route-server"),
    ("rs-client", "route-server client"),
];
// Values for `neighbor <ip> bfd-auth-type`.
const BFD_AUTH_TYPES: &[Cand] = &[
    ("simple", "simple password"),
    ("keyed-md5", "keyed MD5"),
    ("meticulous-md5", "meticulous keyed MD5"),
    ("keyed-sha1", "keyed SHA1"),
    ("meticulous-sha1", "meticulous keyed SHA1"),
];
const CONFEDERATION_FIELDS: &[Cand] = &[
    ("id", "the confederation identifier (AS shown externally)"),
    ("member", "a member-AS of this confederation"),
];
const RPKI_FIELDS: &[Cand] = &[
    ("reject-invalid", "drop RPKI-Invalid routes"),
    ("rtr", "RTR validating cache (host:port)"),
    ("rtr-refresh", "RTR refresh interval (seconds)"),
];
const AGGREGATE_FIELDS: &[Cand] = &[("summary-only", "advertise only the aggregate")];
const ROA_FIELDS: &[Cand] = &[
    ("origin-as", "the AS authorised to originate the prefix"),
    ("max-length", "the longest prefix length authorised"),
];
// A route filter's fields, and one rule's fields.
const REDIST: &[Cand] = &[
    ("static", "redistribute static routes"),
    ("connected", "redistribute connected (interface) routes"),
    ("bgp", "redistribute BGP routes"),
];
// `services dyndns provider <Tab>` — the ddclient protocols we render for.
const DYNDNS_PROVIDERS: &[Cand] = &[
    ("dyndns2", "the generic DynDNS v2 protocol (default)"),
    ("cloudflare", "Cloudflare DNS"),
    ("duckdns", "Duck DNS"),
    ("noip", "No-IP"),
];
// `protocols filter <name> rule <n> protocol <Tab>` — the route sources a filter
// rule can match on.
const FILTER_PROTOCOLS: &[Cand] = &[
    ("connected", "connected (interface) routes"),
    ("static", "static routes"),
    ("kernel", "kernel routes"),
    ("rip", "RIP routes"),
    ("ospf", "OSPF routes"),
    ("bgp", "BGP routes"),
    ("isis", "IS-IS routes"),
    ("babel", "Babel routes"),
];
// `firewall <Tab>` reveals the three firewall sub-trees (NAT lives at top level).
const FIREWALL_NODES: &[Cand] = &[
    ("global", "default posture inherited by every zone"),
    (
        "zone",
        "per-zone overrides (ICMP, stateful, default-action, …)",
    ),
    ("rule", "zone-to-zone allow/deny rules"),
    ("group", "named address/port aliases referenced by rules"),
    (
        "syn-protect",
        "TCP ports whose handshake the firewall completes itself (SYN flood)",
    ),
];
// `firewall syn-protect <port> <Tab>`: the one thing a protected port can be
// told. The port itself is a number, so there is nothing to offer at that level
// — which is why there is no candidate list between the two.
const SYN_PROTECT_FIELDS: &[Cand] = &[(
    "mss",
    "maximum segment size the synthesised SYN-ACK advertises (536-1460)",
)];
// `firewall group <Tab>` reveals the alias kinds.
const GROUP_NODES: &[Cand] = &[
    (
        "address-group",
        "a reusable set of hosts/CIDRs (rule source-group)",
    ),
    (
        "port-group",
        "a reusable set of ports/ranges (rule port-group)",
    ),
    (
        "interface-group",
        "a set of links, for a rule that applies to some of a zone (rule interface-group)",
    ),
    (
        "mac-group",
        "hardware addresses, for a rule that names devices (rule source-mac-group)",
    ),
    (
        "user-group",
        "VPN users, resolved to the addresses they hold (rule source/destination-group)",
    ),
    (
        "feed-group",
        "a published address list, fetched over https (rule source/destination-group)",
    ),
    (
        "domain-group",
        "DNS names resolved to addresses (rule source/destination-group)",
    ),
];
const ADDRESS_GROUP_FIELDS: &[Cand] = &[(
    "address",
    "members: hosts/CIDRs, comma-separated (replaces the set)",
)];
const PORT_GROUP_FIELDS: &[Cand] = &[(
    "port",
    "members: ports/ranges, comma-separated (replaces the set)",
)];
const USER_GROUP_FIELDS: &[Cand] = &[("user", "a VPN username (repeatable, comma-separated)")];
const IFACE_GROUP_FIELDS: &[Cand] = &[(
    "interface",
    "members: interface names, comma-separated (replaces the set)",
)];
const MAC_GROUP_FIELDS: &[Cand] = &[(
    "mac",
    "members: hardware addresses, comma-separated (replaces the set)",
)];
const FEED_GROUP_FIELDS: &[Cand] = &[(
    "url",
    "an https URL publishing the list (repeatable, comma-separated)",
)];
const DOMAIN_GROUP_FIELDS: &[Cand] = &[(
    "domain",
    "members: DNS names, comma-separated (replaces the set)",
)];
// `nat <Tab>` reveals the NAT directions (VyOS-style) plus NAT64.
const NAT_NODES: &[Cand] = &[
    ("source", "SNAT/masquerade a zone's outbound traffic"),
    (
        "destination",
        "inbound DNAT port-forward to an internal host",
    ),
    (
        "nat64",
        "stateful IPv6→IPv4 translation (tayga) + DNS64 (unbound)",
    ),
    (
        "npt66",
        "stateless IPv6 prefix translation (RFC 6296, checksum-neutral)",
    ),
];
// `nat npt66 <name> <Tab>` reveals the NPTv6 rule fields.
const NAT_NPT66_FIELDS: &[Cand] = &[
    ("interface", "the boundary (WAN) interface to translate on"),
    ("internal", "internal IPv6 prefix, e.g. fd00:1::/48"),
    (
        "external",
        "external (delegated) IPv6 prefix, e.g. 2001:db8:1::/48",
    ),
    ("description", "free-text label for this rule"),
];
// `nat nat64 <Tab>` reveals the NAT64 fields.
const NAT64_FIELDS: &[Cand] = &[
    ("enabled", "turn NAT64 on (off by default)"),
    ("prefix", "translation prefix /96 (default 64:ff9b::/96)"),
    ("pool", "IPv4 source pool for translated flows (a CIDR)"),
    (
        "interface",
        "the IPv6-only side (DNS64 binds its v6 address)",
    ),
    ("dns64", "synthesize AAAA for v4-only names (true|false)"),
];
/// `system console <Tab>` — which port, and how fast.
const CONSOLE_FIELDS: &[Cand] = &[
    ("device", "the tty, without /dev (ttyS0)"),
    ("speed", "baud rate (9600, 115200)"),
];
const SYSTEM_FIELDS: &[Cand] = &[
    ("ha", "witness or two-node active/passive pairing"),
    ("ha-witness", "independent durable lease witness"),
    ("hostname", "the appliance hostname"),
    (
        "keyboard",
        "console keyboard layout (de, us, fr, …) — everything typed there uses it",
    ),
    ("locale", "system locale, e.g. de_DE.UTF-8"),
    (
        "timezone",
        "IANA timezone (Europe/Berlin, UTC) — every log line is stamped with it",
    ),
    (
        "console",
        "the serial console: `device <tty>` / `speed <baud>`",
    ),
    (
        "commit-revisions",
        "how many past revisions the archive keeps",
    ),
    (
        "sysctl",
        "a kernel parameter (by name): `value <v>` — net.* / vm.* only",
    ),
    (
        "login",
        "a local login account (by username): ssh-key / hashed-password / group",
    ),
    (
        "group",
        "a management permission group (by name): read-only or read-write",
    ),
    (
        "config-sync",
        "push the running config to peer firewalls on commit (HA)",
    ),
    (
        "conntrack-sync",
        "authenticated state replication; requires an explicitly configured 32..1024-byte config-sync secret",
    ),
];
const HA_FIELDS: &[Cand] = &[
    ("enabled", "activate leased HA (true|false)"),
    ("cluster", "stable cluster identifier"),
    ("node", "member 1 or 2"),
    ("witness", "independent witness IP:port"),
    (
        "mode",
        "witness (default) or two-node (total partition can split brain)",
    ),
    (
        "heartbeat-listen",
        "local numeric IP:port paths (1..4, two-node mode)",
    ),
    (
        "heartbeat-peer",
        "peer numeric IP:port paths, matching listen order",
    ),
    ("peer-timeout-ms", "two-node peer silence timeout in ms"),
    (
        "startup-delay-ms",
        "two-node cold-start wait, at least twice peer timeout",
    ),
    ("sync-interface", "dedicated control interface"),
    ("priority", "election priority 1..255"),
    (
        "preempt",
        "preempt after a complete state snapshot (true|false)",
    ),
    (
        "management-fingerprint",
        "this member's management TLS SPKI",
    ),
    ("peer-identity", "peer-specific facts as a JSON object"),
    (
        "lease-ms",
        "lease in ms (default 1000, two-node 250; same on the witness)",
    ),
    (
        "io-timeout-ms",
        "bound on one exchange in ms (default 250, two-node 80; about 3 round trips)",
    ),
];
const HA_WITNESS_FIELDS: &[Cand] = &[
    ("listen", "listen IP:port"),
    ("key", "derived witness key (sentinel ha witness-key)"),
    ("member", "the two member source addresses"),
    ("cluster", "cluster identifier (required with key)"),
    ("lease-ms", "lease granted in ms (default 1000)"),
    (
        "peer-silence-ms",
        "silence before a lone cold member may take over (default 10000)",
    ),
    ("secret", "deprecated: the members' credential; use key"),
];
// `system config-sync <Tab>` reveals the HA config-sync fields.
const CONFIGSYNC_FIELDS: &[Cand] = &[
    (
        "peer",
        "a peer firewall to push to — host or host:port (repeatable)",
    ),
    ("secret", "the shared bearer token both peers present"),
    (
        "peer-fingerprint",
        "the peer's base64 SHA-256 TLS public-key pin",
    ),
];
// `system conntrack-sync <Tab>` reveals the HA conntrack-sync fields (C9).
const CONNTRACKSYNC_FIELDS: &[Cand] = &[
    (
        "listen",
        "local bind endpoint for peer state — host or host:port (default :5429)",
    ),
    (
        "peer",
        "a peer firewall to push conntrack state to — host or host:port (repeatable)",
    ),
    (
        "interval",
        "optional polling seconds (default authenticated polling: 50ms)",
    ),
];
const CONNTRACK_FIELDS: &[Cand] = &[
    ("tcp-syn", "idle timeout in seconds"),
    ("tcp-established", "idle timeout in seconds"),
    ("tcp-closing", "idle timeout in seconds"),
    ("udp", "idle timeout in seconds"),
    ("udp-stream", "idle timeout in seconds"),
    ("icmp", "idle timeout in seconds"),
];
const GLOBAL_FIELDS: &[Cand] = &[
    ("conntrack", "connection tracking idle timeouts (seconds)"),
    (
        "stateful",
        "track flows so return traffic is allowed (true|false)",
    ),
    (
        "block-icmp",
        "drop new inbound ICMP by default; replies, errors and ND still pass (true|false)",
    ),
    (
        "default-action",
        "default ingress action (accept|drop|reject)",
    ),
    (
        "log",
        "log drops and rejects by default; live view: all traffic (true|false)",
    ),
    (
        "fail-closed",
        "drop packets the data plane cannot parse (true|false)",
    ),
    (
        "source-validation",
        "reject spoofed source addresses (disable|loose|strict)",
    ),
    (
        "geoip-block",
        "drop every source in a country (ISO code, e.g. CN; repeatable)",
    ),
    ("block", "drop a source IP/CIDR everywhere"),
];
const ZONE_FIELDS: &[Cand] = &[
    (
        "local",
        "this zone IS the appliance — traffic terminating here (true|false)",
    ),
    ("description", "free-text label for this zone"),
    ("stateful", "stateful inspection for this zone (true|false)"),
    (
        "block-icmp",
        "drop new inbound ICMP on this zone; replies, errors and ND still pass (true|false)",
    ),
    (
        "default-action",
        "ingress action for this zone (accept|drop|reject)",
    ),
    (
        "log",
        "log this zone's drops and rejects; live view: all traffic (true|false)",
    ),
    (
        "source-validation",
        "reject spoofed sources on this zone (disable|loose|strict)",
    ),
    (
        "geoip-block",
        "drop every source in a country on this zone (ISO code)",
    ),
    ("block", "drop a source IP/CIDR on this zone"),
];
const NAT_SOURCE_FIELDS: &[Cand] = &[
    ("to", "static SNAT IPv4 address (absent: masquerade)"),
    ("zone", "egress (WAN) zone to masquerade"),
    (
        "cgnat-block-size",
        "deterministic CGNAT: WAN ports per internal address",
    ),
    (
        "cgnat-base-port",
        "first WAN port CGNAT hands out (default 32768)",
    ),
    ("description", "free-text label for this rule"),
    (
        "disabled",
        "administratively disable this rule (true|false)",
    ),
];
// A load-balanced service (roadmap C22): the VIP clients reach and the pool
// behind it.
const LB_FIELDS: &[Cand] = &[
    ("zone", "ingress zone clients arrive from"),
    ("vip", "the virtual address clients connect to"),
    ("proto", "tcp / udp"),
    ("port", "the virtual port clients connect to"),
    (
        "backend",
        "add a pool member: ip, or ip:port to change the port",
    ),
    ("description", "free-text label for this service"),
    (
        "disabled",
        "administratively disable this service (true|false)",
    ),
];

const NAT_DEST_FIELDS: &[Cand] = &[
    ("zone", "ingress zone (public side)"),
    ("proto", "tcp / udp"),
    ("port", "public destination port"),
    ("to", "internal target ip or ip:port"),
    (
        "hairpin",
        "NAT reflection: reach this service via the public IP from inside (true|false)",
    ),
    ("description", "free-text label for this rule"),
    (
        "disabled",
        "administratively disable this rule (true|false)",
    ),
];
const BOOLS: &[Cand] = &[("true", "enabled"), ("false", "disabled")];
const ACTIONS: &[Cand] = &[
    ("accept", "allow matching traffic"),
    ("drop", "silently discard"),
    ("reject", "discard with an ICMP error"),
];
const SOURCE_VALIDATION: &[Cand] = &[
    ("disable", "accept any source address (default)"),
    ("loose", "the source must be routable somewhere"),
    (
        "strict",
        "...and by the interface it arrived on (BCP 38; breaks asymmetric routing)",
    ),
];
/// A hint rather than a list: there are ~250 codes and offering all of them
/// would bury the prompt. The commit names an unknown one against the image's
/// own database, which is a better answer than a menu.
const COUNTRY_CODES: &[Cand] = &[("<CC>", "ISO 3166-1 alpha-2 country code (CN, RU, …)")];
/// The two protocols that carry ports — what a port forward or a load-balanced
/// service can be fronted on. Kept apart from [`PROTOS`] on purpose: offering
/// ICMP where a port is required is a completion that leads to a refusal.
const SYSCTL_FIELDS: &[Cand] = &[("value", "the value to set this parameter to")];

/// The offload switches a NIC may be given, in `ethtool -K`'s own short keys.
const OFFLOAD_FIELDS: &[Cand] = &[
    ("gro", "generic receive offload"),
    ("gso", "generic segmentation offload"),
    ("tso", "TCP segmentation offload"),
    ("lro", "large receive offload"),
    ("sg", "scatter-gather"),
    ("rx", "receive checksum offload"),
    ("tx", "transmit checksum offload"),
    ("rxvlan", "receive VLAN tag hardware acceleration"),
    ("txvlan", "transmit VLAN tag hardware acceleration"),
    ("ntuple", "n-tuple receive filters"),
    ("rxhash", "receive hashing"),
];

const PORT_PROTOS: &[Cand] = &[("tcp", "TCP"), ("udp", "UDP")];

/// Every protocol a firewall rule can name.
const PROTOS: &[Cand] = &[
    ("tcp", "TCP — with `port`, a specific service"),
    ("udp", "UDP — with `port`, a specific service"),
    ("tcp_udp", "both TCP and UDP on the same port"),
    (
        "icmp",
        "ICMP (IPv4) — no port; this is how ping is permitted",
    ),
    (
        "icmpv6",
        "ICMPv6 — no port; IPv6 does not work without neighbour discovery",
    ),
    ("vrrp", "VRRP advertisements (IANA 112)"),
    ("esp", "IPsec ESP (IANA 50)"),
    ("ah", "IPsec AH (IANA 51)"),
    ("gre", "GRE (IANA 47)"),
    (
        "ospf",
        "OSPF (IANA 89) — what an OSPFv2/v3 adjacency is made of",
    ),
    ("pim", "PIM (IANA 103) — multicast join/prune"),
];
const IFACE_FIELDS: &[Cand] = &[
    (
        "description",
        "free-text label (rendered as a unit comment)",
    ),
    ("disabled", "administratively disable this NIC (true|false)"),
    ("zone", "the zone this NIC belongs to"),
    ("address", "static CIDR or `dhcp`"),
    (
        "address6",
        "static IPv6 CIDR, `auto` (SLAAC) or `dhcp` (DHCPv6)",
    ),
    (
        "ingress-limit",
        "cap what this port may send into the box, in Mbit/s",
    ),
    (
        "port-security",
        "bind this port to one MAC and set of addresses (tenant ports)",
    ),
    (
        "pd-from",
        "request a delegated IPv6 prefix from this uplink (DHCPv6-PD)",
    ),
    (
        "pd-subnet",
        "which /64 of the delegated prefix to use (0-255)",
    ),
    ("parent", "parent interface (VLAN subinterface or macvlan)"),
    ("vlan", "802.1Q VLAN id 1–4094 (with `parent`)"),
    (
        "vlan-protocol",
        "VLAN tag protocol: 802.1q (default) | 802.1ad (QinQ S-tag)",
    ),
    (
        "macvlan-mode",
        "MACVLAN mode: bridge | private | vepa | passthru (type=macvlan)",
    ),
    (
        "macsec-key",
        "MACsec pre-shared key, 32/64 hex chars (type=macsec)",
    ),
    ("macsec-peer", "MACsec peer MAC address (type=macsec)"),
    ("dhcp-server", "serve DHCP from this NIC's static subnet"),
    ("router-advert", "emit IPv6 Router Advertisements (SLAAC)"),
    (
        "type",
        "bridge | bond | dummy | wireguard | pppoe | gre | ipip | gretap | macvlan | macsec | l2tpv3 | vti | wireless | wwan",
    ),
    ("local", "tunnel local endpoint IP (type gre/ipip/gretap)"),
    ("remote", "tunnel remote endpoint IP (type gre/ipip/gretap)"),
    ("key", "GRE key (type gre/gretap) — demultiplexes tunnels"),
    ("ttl", "tunnel outer TTL 0–255 (0 = inherit inner)"),
    (
        "member",
        "enslave a NIC to this bridge/bond device (repeatable)",
    ),
    ("bond-mode", "bonding mode (on a type=bond device)"),
    (
        "vlan-aware",
        "802.1Q VLAN filtering on this bridge (true|false)",
    ),
    (
        "vlan-tagged",
        "tagged VLAN ids on a vlan-aware bridge port (csv)",
    ),
    (
        "vlan-untagged",
        "untagged/PVID VLAN id on a vlan-aware bridge port",
    ),
    ("mtu", "link MTU in bytes (e.g. 1492 PPPoE, 9000 jumbo)"),
    (
        "mss",
        "clamp TCP MSS on this link: <bytes> or `pmtu` (tunnels need it)",
    ),
    (
        "hw-id",
        "pin this name to a NIC by its MAC, so it survives a reboot/swap",
    ),
    (
        "offload",
        "a NIC offload switch: <gro|gso|tso|lro|sg|rx|tx|...> <true|false>",
    ),
    (
        "mac",
        "override the link MAC (MAC cloning), e.g. 52:54:00:12:34:56",
    ),
    (
        "qos",
        "egress traffic shaping (cake / fq_codel — bufferbloat)",
    ),
    (
        "mirror-ingress",
        "copy every frame arriving here to this interface (SPAN)",
    ),
    (
        "mirror-egress",
        "copy every frame leaving here to this interface (SPAN)",
    ),
    (
        "vti-key",
        "route-based IPsec link id, matched by the tunnel (type=vti)",
    ),
    (
        "wireless",
        "the radio: access-point or station, SSID, channel, band, WPA",
    ),
    (
        "wwan",
        "the cellular bearer: APN, credentials, SIM PIN, IP type",
    ),
    (
        "ethernet",
        "NIC hardware: link speed/duplex, ring buffers, interrupt coalescing",
    ),
    (
        "bridge",
        "spanning tree, timers and multicast on a type=bridge device",
    ),
    (
        "bridge-port",
        "this link's cost/priority/learning as a port of a bridge",
    ),
    (
        "bond",
        "hashing, failure detection and the preferred member (type=bond)",
    ),
    ("ip", "per-link IPv4 behaviour: forwarding, ARP, broadcast"),
    (
        "ipv6",
        "per-link IPv6 behaviour: forwarding, link-local, DAD",
    ),
    (
        "dhcp",
        "what this link's DHCPv4 client sends (address dhcp)",
    ),
    (
        "dhcpv6",
        "what this link's DHCPv6 client sends (address6 dhcp)",
    ),
    ("pppoe", "PPPoE client credentials (on a type=pppoe uplink)"),
];
/// `interface <name> wwan <Tab>` — what it takes to dial a bearer.
/// The two halves of port security (roadmap B12), each independently useful:
/// a tap gets both, a trunk port to a switch might reasonably get neither.
const IFACE_PORT_SECURITY_FIELDS: &[Cand] = &[
    ("mac", "the only source MAC this port may use"),
    ("address", "an address this port may send from (repeatable)"),
];

const IFACE_WWAN_FIELDS: &[Cand] = &[
    ("apn", "the APN the operator gave you (required)"),
    ("username", "PAP/CHAP user, where the operator wants one"),
    ("password", "PAP/CHAP password (secret)"),
    ("pin", "the SIM PIN, 4-8 digits (secret)"),
    ("ip-type", "ipv4 | ipv6 | ipv4v6 (the default)"),
];
const WWAN_IP_TYPES: &[Cand] = &[
    ("ipv4", "IPv4 only"),
    ("ipv6", "IPv6 only"),
    ("ipv4v6", "both (the default)"),
];
/// `interface <name> wireless <Tab>`.
const IFACE_WIRELESS_FIELDS: &[Cand] = &[
    ("mode", "access-point (make a network) | station (join one)"),
    ("ssid", "the network name (1-32 characters)"),
    (
        "country",
        "regulatory domain as a two-letter ISO code — required on an AP",
    ),
    ("channel", "the channel to use; unset lets the driver pick"),
    (
        "band",
        "b | g | a | n | ac | ax — carries the frequency as well",
    ),
    ("hide-ssid", "keep the SSID out of beacons (true|false)"),
    (
        "isolate-stations",
        "stop associated clients reaching each other (true|false)",
    ),
    (
        "max-stations",
        "the most clients that may associate at once",
    ),
    ("wpa", "WPA — required on an access point"),
];
const WIRELESS_MODES: &[Cand] = &[
    ("access-point", "this box makes the network (hostapd)"),
    ("station", "this box joins one (wpa_supplicant)"),
];
const WIRELESS_BANDS: &[Cand] = &[
    ("b", "802.11b, 2.4 GHz"),
    ("g", "802.11g, 2.4 GHz"),
    ("n", "802.11n, 2.4 GHz"),
    ("a", "802.11a, 5 GHz"),
    ("ac", "802.11ac, 5 GHz"),
    ("ax", "802.11ax, 5 GHz"),
];
const WIRELESS_WPA_FIELDS: &[Cand] = &[
    ("mode", "wpa2 | wpa3 | wpa2+wpa3 (a transition network)"),
    ("passphrase", "the pre-shared key, 8-63 characters (secret)"),
];
const WIRELESS_WPA_MODES: &[Cand] = &[
    ("wpa2", "WPA2-PSK"),
    (
        "wpa3",
        "WPA3-SAE, with management-frame protection required",
    ),
    (
        "wpa2+wpa3",
        "both, so older clients can still join (protection optional)",
    ),
];
/// `interface <name> ethernet <Tab>` — the NIC's own hardware.
const IFACE_ETHERNET_FIELDS: &[Cand] = &[
    ("speed", "force the link speed in Mbit/s (needs duplex)"),
    ("duplex", "full | half, alongside speed"),
    (
        "rx-ring",
        "receive ring-buffer depth — the answer to rx_dropped",
    ),
    ("tx-ring", "transmit ring-buffer depth"),
    (
        "rx-usecs",
        "microseconds before a receive interrupt (0 = latency first)",
    ),
    ("tx-usecs", "microseconds before a transmit interrupt"),
    (
        "adaptive-rx",
        "let the driver vary receive coalescing with load (true|false)",
    ),
    ("adaptive-tx", "the transmit counterpart (true|false)"),
];
const DUPLEX_MODES: &[Cand] = &[("full", "full duplex"), ("half", "half duplex")];
/// `interface <name> bridge <Tab>` — what a bridge device itself decides.
const IFACE_BRIDGE_FIELDS: &[Cand] = &[
    ("stp", "run the Spanning Tree Protocol (true|false)"),
    (
        "priority",
        "this bridge's STP priority, lower wins the root election",
    ),
    (
        "hello-time",
        "seconds between configuration BPDUs (with stp)",
    ),
    (
        "max-age",
        "seconds a learned topology is trusted (with stp)",
    ),
    (
        "forward-delay",
        "seconds a port listens and learns before forwarding (with stp)",
    ),
    (
        "ageing-time",
        "seconds a learned MAC stays in the forwarding table (0 = no learning)",
    ),
    (
        "igmp-snooping",
        "forward a multicast group only to the ports that asked (true|false)",
    ),
    (
        "igmp-querier",
        "send IGMP queries from the bridge itself (true|false)",
    ),
];
/// `interface <name> bridge-port <Tab>` — what this link is as a port.
const IFACE_BRIDGE_PORT_FIELDS: &[Cand] = &[
    ("cost", "STP path cost through this port (1-65535)"),
    (
        "priority",
        "STP port priority, the tie-break at equal cost (0-63)",
    ),
    (
        "learning",
        "learn source MACs here; false makes it flood-only (true|false)",
    ),
];
/// `interface <name> bond <Tab>`.
const IFACE_BOND_FIELDS: &[Cand] = &[
    (
        "hash-policy",
        "how a frame picks its member: layer2 | layer2+3 | layer3+4 | encap2+3 | encap3+4",
    ),
    ("lacp-rate", "LACPDU interval: slow (30s) | fast (1s)"),
    ("min-links", "members that must be up for the bond to be up"),
    ("primary", "the member preferred while it is up"),
    (
        "mii-interval",
        "milliseconds between carrier checks (default 100, 0 = off)",
    ),
    (
        "arp-interval",
        "milliseconds between ARP probes — catches a link that is up and dead",
    ),
    (
        "arp-target",
        "an address ARP monitoring probes (repeatable)",
    ),
];
const BOND_HASH_POLICIES: &[Cand] = &[
    (
        "layer2",
        "by MAC — one conversation rides one member (default)",
    ),
    ("layer2+3", "by MAC and IP"),
    (
        "layer3+4",
        "by IP and port — what spreads a busy pair of hosts",
    ),
    ("encap2+3", "by the encapsulated MAC and IP"),
    ("encap3+4", "by the encapsulated IP and port"),
];
const LACP_RATES: &[Cand] = &[
    ("slow", "an LACPDU every 30 seconds (default)"),
    ("fast", "an LACPDU every second — failure noticed in three"),
];
/// `interface <name> ip <Tab>` — the IPv4 switches that belong to one link.
const IFACE_IP_FIELDS: &[Cand] = &[
    (
        "disable-forwarding",
        "do not route IPv4 out of this link (true|false)",
    ),
    (
        "proxy-arp",
        "answer ARP here for hosts that live elsewhere (true|false)",
    ),
    (
        "proxy-arp-pvlan",
        "proxy ARP between isolated ports of one private VLAN (true|false)",
    ),
    (
        "arp-cache-timeout",
        "seconds a reachable ARP entry is trusted before re-probing",
    ),
    (
        "arp-filter",
        "only answer ARP for an address on this link (true|false)",
    ),
    (
        "arp-accept",
        "learn from unsolicited/gratuitous ARP (true|false)",
    ),
    (
        "arp-announce",
        "source ARP from an address on the target's subnet (true|false)",
    ),
    (
        "arp-ignore",
        "ignore ARP for addresses configured elsewhere (true|false)",
    ),
    (
        "directed-broadcast",
        "forward subnet-directed broadcasts onto this link (true|false)",
    ),
];
/// `interface <name> ipv6 <Tab>`.
const IFACE_IP6_FIELDS: &[Cand] = &[
    (
        "disable-forwarding",
        "do not route IPv6 out of this link (true|false)",
    ),
    (
        "no-link-local",
        "do not form the automatic fe80:: address (true|false)",
    ),
    (
        "dad-transmits",
        "duplicate-address-detection probes to send (0 disables)",
    ),
    (
        "accept-dad",
        "on DAD failure: 0 keep | 1 disable the address | 2 disable IPv6",
    ),
];
/// `interface <name> dhcp <Tab>` — the DHCPv4 client's identity on the wire.
const IFACE_DHCP_FIELDS: &[Cand] = &[
    ("client-id", "what goes in option 61: mac | duid"),
    (
        "duid",
        "fixed DUID for the client identifier (with client-id duid)",
    ),
    ("host-name", "hostname sent to the server (option 12)"),
    ("vendor-class-id", "vendor class identifier (option 60)"),
    ("user-class", "user class (option 77)"),
    (
        "no-default-route",
        "take the address but not the default route (true|false)",
    ),
    (
        "default-route-distance",
        "metric of the default route this lease installs",
    ),
    (
        "reject",
        "refuse offers from this server address/CIDR (repeatable)",
    ),
];
/// `interface <name> dhcp client-id <Tab>` — the two identifiers the network
/// layer can actually put in option 61.
const DHCP_CLIENT_ID: &[Cand] = &[
    ("mac", "this link's MAC — the lease survives a reinstall"),
    ("duid", "an RFC 4361 IAID+DUID (the default)"),
];
/// `interface <name> dhcpv6 <Tab>`.
const IFACE_DHCP6_FIELDS: &[Cand] = &[
    (
        "duid",
        "fixed DUID as colon-separated hex (keeps the delegated prefix)",
    ),
    (
        "rapid-commit",
        "two-message exchange instead of four (true|false)",
    ),
    (
        "parameters-only",
        "ask for DNS/NTP but not an address (true|false)",
    ),
    (
        "no-release",
        "do not RELEASE the lease when the link drops (true|false)",
    ),
];
const ADDRESS6_HINT: &[Cand] = &[
    ("auto", "accept Router Advertisements (SLAAC)"),
    (
        "dhcp",
        "DHCPv6 client (WAN uplink; may request a delegated prefix)",
    ),
];
const IFACE_TYPES: &[Cand] = &[
    ("bridge", "an L2 switch; enslave NICs with `member`"),
    ("bond", "link aggregation; enslave NICs with `member`"),
    (
        "dummy",
        "a link that is always up, for an address no cable can take away",
    ),
    (
        "wireguard",
        "a WireGuard tunnel; keys/peers under `vpn wireguard`",
    ),
    (
        "pppoe",
        "a PPPoE client over a raw uplink NIC (VDSL/fibre WAN)",
    ),
    (
        "gre",
        "a GRE L3 tunnel (local/remote endpoints, optional key)",
    ),
    ("ipip", "an IPIP (IPv4-in-IPv4) L3 tunnel (no key)"),
    (
        "gretap",
        "a GRETAP L2 tunnel (GRE carrying Ethernet frames)",
    ),
    (
        "macvlan",
        "a MACVLAN pseudo-NIC on a `parent` (own MAC; `macvlan-mode`)",
    ),
    (
        "macsec",
        "an encrypted MACsec (802.1AE) link on a `parent` (PSK; `macsec-key`/`macsec-peer`)",
    ),
    (
        "l2tpv3",
        "an L2TPv3 Ethernet pseudowire between `local`/`remote` IPs (`key` = tunnel id)",
    ),
    (
        "vti",
        "a route-based IPsec link (`vti-key` = its id; bind a tunnel with `vpn ipsec <n> vti`)",
    ),
    (
        "wireless",
        "a radio: `wireless mode access-point` makes a network, `station` joins one",
    ),
    (
        "wwan",
        "a cellular modem; `wwan apn <name>` dials, `address dhcp` gets the address",
    ),
];
const MACVLAN_MODES: &[Cand] = &[
    ("bridge", "sub-interfaces can talk to each other (default)"),
    ("private", "sub-interfaces are isolated from each other"),
    ("vepa", "traffic goes out to an 802.1Qbg switch and back"),
    ("passthru", "one sub-interface gets the parent's queue"),
];
const VLAN_PROTOCOLS: &[Cand] = &[
    ("802.1q", "a C-VLAN customer tag (the default)"),
    ("802.1ad", "an S-VLAN service tag (QinQ outer tag)"),
];
const PPPOE_FIELDS: &[Cand] = &[
    ("username", "ISP login (PPPoE/PAP/CHAP username)"),
    (
        "password",
        "ISP password (stored 0600, rendered to chap/pap-secrets)",
    ),
    (
        "service-name",
        "optional PPPoE service name (rp_pppoe_service)",
    ),
    (
        "ac-name",
        "optional PPPoE access-concentrator name (rp_pppoe_ac)",
    ),
    ("mru", "PPP MRU in bytes (default = mtu or 1492)"),
];
const QOS_FIELDS: &[Cand] = &[
    (
        "discipline",
        "cake (shaper+AQM, the default) or fq_codel (AQM only)",
    ),
    (
        "bandwidth",
        "CAKE shaping rate, e.g. 100mbit (or `unlimited`)",
    ),
    (
        "rtt",
        "CAKE path RTT, a time (100ms) or keyword (internet/lan/…)",
    ),
    ("nat", "CAKE: per-host fairness through NAT (true / false)"),
    (
        "ack-filter",
        "CAKE: thin redundant ACKs on an asymmetric link (true/false)",
    ),
    (
        "diffserv",
        "CAKE tin mode (besteffort/diffserv3/diffserv4/diffserv8)",
    ),
    ("target", "fq_codel target delay, e.g. 5ms"),
    ("interval", "fq_codel interval, e.g. 100ms"),
    ("limit", "fq_codel backlog packet limit"),
];
const QOS_DISCIPLINES: &[Cand] = &[
    (
        "cake",
        "combined shaper + AQM + fairness (WAN uplink default)",
    ),
    ("fq_codel", "flow-queuing CoDel AQM (no built-in shaper)"),
];
const QOS_RTT: &[Cand] = &[
    ("datacentre", "~100us — same rack"),
    ("lan", "~1ms — local network"),
    ("metro", "~10ms — metropolitan"),
    ("regional", "~30ms"),
    ("internet", "~100ms — the default WAN preset"),
    ("oceanic", "~300ms"),
    ("satellite", "~1000ms"),
    ("interplanetary", "very high"),
];
const QOS_DIFFSERV: &[Cand] = &[
    ("besteffort", "one tin (no DSCP prioritisation)"),
    ("precedence", "legacy IP precedence"),
    ("diffserv3", "3 tins (bulk / best-effort / voice)"),
    ("diffserv4", "4 tins (bulk / best-effort / video / voice)"),
    ("diffserv8", "8 tins"),
];
const BOND_MODES: &[Cand] = &[
    (
        "active-backup",
        "one active link, the rest standby (no switch config)",
    ),
    ("802.3ad", "LACP link aggregation (needs switch support)"),
    ("balance-rr", "round-robin across links"),
    ("balance-xor", "hash-based load balancing"),
    ("broadcast", "transmit on all links"),
    ("balance-tlb", "adaptive transmit load balancing"),
    ("balance-alb", "adaptive load balancing (tx+rx)"),
];
const DHCP_SERVER_FIELDS: &[Cand] = &[
    ("enable", "turn the DHCP server on"),
    ("disable", "turn the DHCP server off"),
    ("pool-offset", "first pool address offset within the subnet"),
    ("pool-size", "number of addresses in the pool"),
    ("dns", "DNS servers to advertise (comma-separated)"),
    ("lease-time", "default lease time (12h, 1h30m, or seconds)"),
    (
        "default-router",
        "override the advertised gateway (option 3)",
    ),
    ("domain", "domain name to advertise (option 15)"),
    ("static-mapping", "a fixed lease: <name> mac <mac> ip <ip>"),
];
const STATIC_MAPPING_FIELDS: &[Cand] = &[
    ("mac", "the client MAC (52:54:00:12:34:56)"),
    ("ip", "the fixed address (inside the server subnet)"),
];
const RA_FIELDS: &[Cand] = &[
    ("enable", "turn the RA sender on"),
    ("disable", "turn the RA sender off"),
    ("prefix", "IPv6 /64 prefixes to advertise (comma-separated)"),
    ("dns", "IPv6 DNS servers to advertise (comma-separated)"),
    ("managed", "set the Managed (M) flag (true / false)"),
    (
        "other-config",
        "set the Other-config (O) flag (true / false)",
    ),
    (
        "router-lifetime",
        "router lifetime seconds (0 = not a default router)",
    ),
    (
        "dhcp6-pool",
        "stateful DHCPv6 address pool (start / end / lease-time)",
    ),
];
const RA_DHCP6_POOL_FIELDS: &[Cand] = &[
    ("start", "first IPv6 address of the pool"),
    ("end", "last IPv6 address of the pool"),
    ("lease-time", "lease time (12h, 1h30m, or seconds)"),
];
const WG_KEY_GEN: &[Cand] = &[("generate", "generate a fresh WireGuard keypair")];
const WG_TUNNEL_FIELDS: &[Cand] = &[
    ("private-key", "WireGuard private key (or `generate`)"),
    ("listen-port", "WireGuard UDP listen port"),
    ("peer", "WireGuard peer (by public key)"),
];
const PEER_FIELDS: &[Cand] = &[
    ("allowed-ips", "CIDRs routed to this peer (comma-separated)"),
    ("endpoint", "peer's public host:port"),
    ("keepalive", "persistent-keepalive seconds"),
    ("preshared-key", "optional pre-shared key"),
];
/// `firewall rule <n> family <Tab>`.
/// `evpn <Tab>` — the box's own overlay identity, then its segments and tenants.
const EVPN_FIELDS: &[Cand] = &[
    ("vtep-ip", "this box's tunnel endpoint address (required)"),
    (
        "underlay-interface",
        "the link encapsulated traffic leaves by (required)",
    ),
    (
        "additional-underlay-interface",
        "a further uplink that tunnel packets may arrive on: only a network between \
         your own machines, as whoever sends from a peer's address there reaches every segment",
    ),
    ("encapsulation", "vxlan (RFC 7348) or geneve (RFC 8926)"),
    ("udp-port", "override the destination port (4789 / 6081)"),
    ("mtu", "the underlay MTU, when it is not the link's own"),
    (
        "srv6-locator",
        "use SRv6 service SIDs instead of a UDP encap",
    ),
    ("instance", "a layer-2 segment, by name"),
    ("ip-vrf", "a layer-3 tenant, by vrf name"),
];
/// `evpn encapsulation <Tab>`.
const EVPN_ENCAPS: &[Cand] = &[
    ("vxlan", "RFC 7348, UDP/4789 — what every switch speaks"),
    (
        "geneve",
        "RFC 8926, UDP/6081 — carries options, costs 8 more bytes",
    ),
];
/// `evpn instance <name> <Tab>` — one stretched layer-2 segment.
const EVPN_INSTANCE_FIELDS: &[Cand] = &[
    ("evi", "the EVPN instance id carried in this box's routes"),
    ("vni", "the segment id on the wire (1..16777215)"),
    ("rd", "route distinguisher (ip:value or asn:value)"),
    ("rt-import", "a route target to accept (rt:asn:value)"),
    ("rt-export", "a route target to stamp on what is announced"),
    ("interface", "a local port on this segment (repeatable)"),
    ("advertise-mac", "announce a MAC before it has been seen"),
];
/// `evpn ip-vrf <name> <Tab>` — routing between segments (RFC 9136 type-5).
const EVPN_IPVRF_FIELDS: &[Cand] = &[
    ("l3-vni", "the routing domain's id on the wire"),
    ("rd", "route distinguisher (ip:value or asn:value)"),
    ("rt-import", "a route target to accept (rt:asn:value)"),
    ("rt-export", "a route target to stamp on what is announced"),
    (
        "advertise-prefix",
        "originate this prefix as a type-5 route",
    ),
    ("router-mac", "the MAC a peer routes into this tenant with"),
];

const RULE_FAMILIES: &[Cand] = &[("ipv4", "IPv4 only"), ("ipv6", "IPv6 only")];
/// `firewall rule <n> direction <Tab>`.
const RULE_DIRECTIONS: &[Cand] = &[
    ("in", "traffic arriving on the zone's interfaces"),
    (
        "out",
        "traffic leaving them, including what this box originates (IPv4 only)",
    ),
    ("both", "arriving and leaving traffic alike"),
];
/// `firewall rule <n> icmp-type <Tab>` — the names worth offering, both families.
/// A number is accepted too; the registry is longer than any list worth shipping.
const ICMP_TYPE_NAMES: &[Cand] = &[
    ("echo-request", "a ping (icmp 8 / icmpv6 128)"),
    ("echo-reply", "a ping answer (icmp 0 / icmpv6 129)"),
    (
        "destination-unreachable",
        "no route / port closed (icmp 3 / icmpv6 1)",
    ),
    (
        "packet-too-big",
        "icmpv6 2 — path MTU discovery; blocking it breaks large transfers",
    ),
    ("time-exceeded", "a hop expired (icmp 11 / icmpv6 3)"),
    (
        "parameter-problem",
        "a malformed header (icmp 12 / icmpv6 4)",
    ),
    ("redirect", "a better first hop (icmp 5 / icmpv6 137)"),
    ("router-solicitation", "icmp 10 / icmpv6 133"),
    ("router-advertisement", "icmp 9 / icmpv6 134"),
    (
        "neighbor-solicitation",
        "icmpv6 135 — v6 address resolution; the ARP equivalent",
    ),
    ("neighbor-advertisement", "icmpv6 136"),
];

const RULE_FIELDS: &[Cand] = &[
    ("description", "free-text label for this rule"),
    (
        "disabled",
        "administratively disable this rule (true|false)",
    ),
    ("from", "source zone"),
    ("to", "destination zone"),
    ("action", "accept / drop / reject"),
    ("proto", "tcp / udp"),
    ("port", "destination port or range (e.g. 443 or 8000-8100)"),
    (
        "icmp-type",
        "ICMP/ICMPv6 message type: a name (echo-request) or a number",
    ),
    (
        "source-mac-group",
        "match the sender's hardware address (a verdict on the device)",
    ),
    (
        "interface-group",
        "apply only on these links, rather than everywhere in the zone",
    ),
    ("family", "restrict to one address family (ipv4 / ipv6)"),
    (
        "direction",
        "restrict to arriving (in) or leaving (out) traffic; out is IPv4 only",
    ),
    (
        "log",
        "log this rule's drops, or each new flow it accepts (true / false)",
    ),
    (
        "source",
        "source address/CIDR (e.g. 10.0.0.0/24); default any",
    ),
    (
        "source-group",
        "match an address-group (alias) as the source",
    ),
    (
        "destination",
        "destination address/CIDR (e.g. 192.168.4.0/24); default any",
    ),
    (
        "destination-group",
        "match an address-group (alias) as the destination",
    ),
    ("limit", "rate-limit new flows this rule admits (packets/s)"),
    (
        "burst",
        "burst capacity for `limit` (packets); default 1s of it",
    ),
    (
        "port-group",
        "match a port-group (alias) instead of a single port",
    ),
    (
        "schedule",
        "time-based activation window (days / start / end, local time)",
    ),
];
// `firewall rule <name> schedule <Tab>` — the weekly-window fields.
const SCHEDULE_FIELDS: &[Cand] = &[
    ("days", "weekdays the window is open (mon,tue,… csv)"),
    ("start", "window start, local HH:MM (inclusive)"),
    ("end", "window end, local HH:MM (exclusive)"),
];

// ---- Display-only value placeholders (vtysh style) --------------------------
// A completion candidate whose keyword starts with '<' is a *hint* at a value
// position (`<A.B.C.D>`, `<1-65535>`, …). It is shown in the Tab/`?` list but
// never inserted — see [`is_placeholder`]/[`matches_for`], which give it a
// no-op replacement so it can never be typed literally. Defined once here and
// reused across every value position so the vocabulary stays consistent, and so
// new grammar entries can drop in the same shared consts.
const PH_IPV4: Cand = ("<A.B.C.D>", "an IPv4 address");
const PH_IPV6: Cand = ("<X:X::X:X>", "an IPv6 address");
const PH_IPV4_CIDR: Cand = ("<A.B.C.D/M>", "an IPv4 prefix (address/length)");
const PH_IPV6_CIDR: Cand = ("<X:X::X:X/M>", "an IPv6 prefix (address/length)");
const PH_IPV4_TO: Cand = ("<A.B.C.D:port>", "an internal target — ip or ip:port");
const PH_PORT: Cand = ("<1-65535>", "a TCP/UDP port");
/// The same placeholder as a static slice, for the grammar table.
const PORT_VALUE: &[Cand] = &[PH_PORT];
const PH_PORT_RANGE: Cand = ("<port|lo-hi>", "a port or range (e.g. 443 or 8000-8100)");
const PH_ASN: Cand = ("<1-4294967295>", "an AS number");
const PH_VLAN: Cand = ("<1-4094>", "a VLAN id");
const PH_VLAN_CSV: Cand = ("<id,…>", "comma-separated VLAN ids");
const PH_PUBKEY: Cand = ("<pubkey>", "the peer's WireGuard public key");
const PH_U8: Cand = ("<0-255>", "a number 0-255");
const PH_SECONDS: Cand = ("<seconds>", "a duration in seconds");
const PH_NAME: Cand = ("<name>", "a name");
const PH_TEXT: Cand = ("<text>", "free-form text");
const PH_MAC: Cand = ("<xx:xx:xx:xx:xx:xx>", "a MAC address");
const PH_KEY: Cand = ("<key>", "a key / secret");
const PH_HOST_PORT: Cand = ("<host:port>", "a host and port");
const PH_URL: Cand = ("<url>", "a URL");
const PH_MTU: Cand = ("<68-9216>", "link MTU in bytes");
const PH_NUMBER: Cand = ("<number>", "a number");
const PH_DURATION: Cand = ("<12h|30m|3600>", "a duration (12h, 1h30m, or seconds)");

/// Whether a completion keyword is a display-only value placeholder (see the
/// `PH_*` consts) rather than a real, insertable keyword.
fn is_placeholder(keyword: &str) -> bool {
    keyword.starts_with('<')
}

/// Filter `all` candidates for the word the user has typed (`prefix`) and decide
/// what each inserts. Real keywords are prefix-filtered as usual; display-only
/// placeholders (`<…>`) always pass — even once the user has started typing a
/// value like `10.` — and insert the current word unchanged, i.e. a no-op, so a
/// literal `<A.B.C.D>` can never end up in the line. Returns, per surviving
/// candidate, `(keyword, description, replacement)`.
fn matches_for<'a>(all: &'a [(String, String)], prefix: &str) -> Vec<(&'a str, &'a str, String)> {
    all.iter()
        .filter(|(kw, _)| is_placeholder(kw) || kw.starts_with(prefix))
        .map(|(kw, desc)| {
            let replacement = if is_placeholder(kw) {
                prefix.to_string() // no-op: leave the typed word untouched
            } else {
                format!("{kw} ")
            };
            (kw.as_str(), desc.as_str(), replacement)
        })
        .collect()
}

/// Static completion candidates for the token being typed, given the
/// already-complete `tokens` before it. The interface/rule/zone/nat **name**
/// positions, the zone-value positions and every free-form **value** position
/// (which get `<…>` placeholders) are filled dynamically — see [`dyn_candidates`].
pub(crate) fn candidates(tokens: &[&str]) -> &'static [Cand] {
    match tokens {
        [] => COMMANDS,
        // `help <Tab>` completes the command names.
        ["help"] => COMMANDS,
        ["set" | "delete"] => TOP,
        ["set" | "delete", "system"] => SYSTEM_FIELDS,
        // `set interface <name> <field>` — name is freeform, then fields.
        ["set" | "delete", "interface", _name] => IFACE_FIELDS,
        ["set", "interface", _name, "vlan-aware"] => BOOLS,
        // WireGuard keys + peers live under `vpn wireguard <ifname>` (the
        // interface itself only carries `type wireguard` + address/zone).
        ["set" | "delete", "vpn", "wireguard", _name] => WG_TUNNEL_FIELDS,
        ["set", "vpn", "wireguard", _name, "private-key"] => WG_KEY_GEN,
        ["set", "system", "login", _name, "totp"] => TOTP_GEN,
        ["set" | "delete", "vpn", "wireguard", _name, "peer", _pk] => PEER_FIELDS,
        // OpenConnect road-warrior server (singleton): its fields, then a user.
        ["set" | "delete", "vpn", "openconnect"] => OPENCONNECT_FIELDS,
        ["set" | "delete", "vpn", "openconnect", "user", _u] => OPENCONNECT_USER_FIELDS,
        ["set", "vpn", "openconnect", "default-route" | "disabled"] => BOOLS,
        ["set", "protocols", "bgp", "flowspec-enforce"] => BOOLS,
        // `address6 auto` completes the SLAAC keyword.
        ["set", "interface", _name, "address6"] => ADDRESS6_HINT,
        ["set" | "delete", "interface", _name, "port-security"] => IFACE_PORT_SECURITY_FIELDS,
        // Per-link kernel behaviour and DHCP-client identity: one level of
        // fields, then a boolean wherever the field is a switch.
        ["set" | "delete", "interface", _name, "wwan"] => IFACE_WWAN_FIELDS,
        ["set", "interface", _name, "wwan", "ip-type"] => WWAN_IP_TYPES,
        ["set" | "delete", "interface", _name, "wireless"] => IFACE_WIRELESS_FIELDS,
        ["set" | "delete", "interface", _name, "wireless", "wpa"] => WIRELESS_WPA_FIELDS,
        ["set", "interface", _name, "wireless", "mode"] => WIRELESS_MODES,
        ["set", "interface", _name, "wireless", "band"] => WIRELESS_BANDS,
        ["set", "interface", _name, "wireless", "wpa", "mode"] => WIRELESS_WPA_MODES,
        [
            "set",
            "interface",
            _name,
            "wireless",
            "hide-ssid" | "isolate-stations",
        ] => BOOLS,
        ["set" | "delete", "interface", _name, "ethernet"] => IFACE_ETHERNET_FIELDS,
        ["set", "interface", _name, "ethernet", "duplex"] => DUPLEX_MODES,
        [
            "set",
            "interface",
            _name,
            "ethernet",
            "adaptive-rx" | "adaptive-tx",
        ] => BOOLS,
        ["set" | "delete", "interface", _name, "bridge"] => IFACE_BRIDGE_FIELDS,
        ["set" | "delete", "interface", _name, "bridge-port"] => IFACE_BRIDGE_PORT_FIELDS,
        ["set" | "delete", "interface", _name, "bond"] => IFACE_BOND_FIELDS,
        [
            "set",
            "interface",
            _name,
            "bridge",
            "stp" | "igmp-snooping" | "igmp-querier",
        ] => BOOLS,
        ["set", "interface", _name, "bridge-port", "learning"] => BOOLS,
        ["set", "interface", _name, "bond", "hash-policy"] => BOND_HASH_POLICIES,
        ["set", "interface", _name, "bond", "lacp-rate"] => LACP_RATES,
        ["set" | "delete", "interface", _name, "ip"] => IFACE_IP_FIELDS,
        ["set" | "delete", "interface", _name, "ipv6"] => IFACE_IP6_FIELDS,
        ["set" | "delete", "interface", _name, "dhcp"] => IFACE_DHCP_FIELDS,
        // Words that mean a field here and a value elsewhere, so the
        // name-based fallback cannot decide them.
        ["set", "interface", _name, "dhcp", "reject"] => &[PH_IPV4_CIDR],
        ["set", "interface", _name, "dhcp" | "dhcpv6", "duid"] => {
            &[("<duid>", "an RFC 4361 IAID+DUID")]
        }
        ["set", "interface", _name, "mac"] => &[PH_MAC],
        ["set", "firewall", "group", "mac-group", _n, "mac"] => &[PH_MAC],
        ["set", "vpn", "ipsec", _n, "vti"] => &[("<ifname>", "a vti interface name")],
        ["set", "nat", "destination", _n, "to"] => &[PH_IPV4_TO],
        ["set", "firewall", "rule", _n, "schedule", "start" | "end"] => V_TIME_OF_DAY,
        ["set", "services", "dns", "host-override"] => {
            &[("<host> <A.B.C.D>", "a name and the address it resolves to")]
        }
        ["set", "services", "dns", "txt-record"] => &[("<name> <text>", "a name and its text")],
        // `from`/`to` name zones in a firewall rule and mailboxes here, so the
        // name-based fallback cannot decide them.
        ["set", "services", "alerts", "mail", "from" | "to"] => &[("<email>", "an email address")],
        ["set", "services", "ids", "rule"] => &[("<suricata rule>", "one whole Suricata rule")],
        ["set" | "delete", "interface", _name, "dhcpv6"] => IFACE_DHCP6_FIELDS,
        [
            "set",
            "interface",
            _name,
            "ip",
            "disable-forwarding" | "proxy-arp" | "proxy-arp-pvlan" | "arp-filter" | "arp-accept"
            | "arp-announce" | "arp-ignore" | "directed-broadcast",
        ] => BOOLS,
        [
            "set",
            "interface",
            _name,
            "ipv6",
            "disable-forwarding" | "no-link-local",
        ] => BOOLS,
        ["set", "interface", _name, "dhcp", "no-default-route"] => BOOLS,
        ["set", "interface", _name, "dhcp", "client-id"] => DHCP_CLIENT_ID,
        [
            "set",
            "interface",
            _name,
            "dhcpv6",
            "rapid-commit" | "parameters-only" | "no-release",
        ] => BOOLS,
        // Bridge/bond value completions.
        ["set", "interface", _name, "type"] => IFACE_TYPES,
        ["set", "interface", _name, "bond-mode"] => BOND_MODES,
        ["set", "interface", _name, "macvlan-mode"] => MACVLAN_MODES,
        ["set", "interface", _name, "vlan-protocol"] => VLAN_PROTOCOLS,
        // The PPPoE-client sub-tree of an interface.
        ["set" | "delete", "interface", _name, "pppoe"] => PPPOE_FIELDS,
        // The QoS / traffic-shaping sub-tree of an interface.
        ["set" | "delete", "interface", _name, "qos"] => QOS_FIELDS,
        ["set", "interface", _name, "qos", "discipline"] => QOS_DISCIPLINES,
        ["set", "interface", _name, "qos", "rtt"] => QOS_RTT,
        ["set", "interface", _name, "qos", "diffserv"] => QOS_DIFFSERV,
        ["set", "interface", _name, "qos", "nat" | "ack-filter"] => BOOLS,
        // The DHCP-server sub-tree of an interface, incl. per-reservation fields.
        ["set" | "delete", "interface", _name, "dhcp-server"] => DHCP_SERVER_FIELDS,
        [
            "set" | "delete",
            "interface",
            _name,
            "dhcp-server",
            "static-mapping",
            _lname,
        ] => STATIC_MAPPING_FIELDS,
        ["set", "interface", _name, "disabled"] => BOOLS,
        // The IPv6 Router-Advertisement sub-tree of an interface.
        ["set" | "delete", "interface", _name, "router-advert"] => RA_FIELDS,
        [
            "set",
            "interface",
            _name,
            "router-advert",
            "managed" | "other-config",
        ] => BOOLS,
        [
            "set" | "delete",
            "interface",
            _name,
            "router-advert",
            "dhcp6-pool",
        ] => RA_DHCP6_POOL_FIELDS,

        // The box-wide services sub-tree, and the DNS forwarder within it.
        ["set" | "delete", "services"] => SERVICES_NODES,
        ["set" | "delete", "services", "dns"] => DNS_FIELDS,
        ["set", "services", "dns", "dnssec"] => DNSSEC_MODES,
        ["set" | "delete", "services", "ntp"] => NTP_FIELDS,
        ["set" | "delete", "services", "lldp"] => LLDP_FIELDS,
        ["set", "services", "web", "enable"] => BOOLS,
        ["set", "services", "web", "tls"] => BOOLS,
        ["set", "services", "web", "confirm-timeout"] => &[("<seconds>", "1–3600; default 60")],
        ["set", "services", "web", "port"] => PORT_VALUE,
        ["set", "services", "lldp", "enable"] => BOOLS,
        ["set" | "delete", "services", "snmp"] => SNMP_FIELDS,
        ["set" | "delete", "services", "web"] => WEB_FIELDS,
        ["set" | "delete", "services", "ssh"] => SSH_FIELDS,
        [
            "set",
            "services",
            "ssh",
            "enable" | "password-authentication",
        ] => BOOLS,
        ["set" | "delete", "system", "login", _name] => LOGIN_FIELDS,
        ["set" | "delete", "system", "group", _name] => GROUP_FIELDS,
        ["set", "system", "group", _name, "permission"] => PERMISSIONS,
        ["set" | "delete", "system", "ha"] => HA_FIELDS,
        ["set" | "delete", "system", "ha-witness"] => HA_WITNESS_FIELDS,
        ["set" | "delete", "system", "config-sync"] => CONFIGSYNC_FIELDS,
        ["set" | "delete", "system", "conntrack-sync"] => CONNTRACKSYNC_FIELDS,
        ["set" | "delete", "services", "mdns"] => MDNS_FIELDS,
        ["set" | "delete", "services", "dyndns"] => DYNDNS_FIELDS,
        ["set", "services", "dyndns", "provider"] => DYNDNS_PROVIDERS,
        ["set" | "delete", "services", "dhcp-relay"] => DHCP_RELAY_FIELDS,
        ["set" | "delete", "services", "pppoe-server"] => PPPOE_SERVER_FIELDS,
        ["set" | "delete", "services", "pppoe-server", "user", _name] => PPPOE_USER_FIELDS,
        ["set" | "delete", "services", "reverse-proxy", _name] => REVERSE_PROXY_FIELDS,
        ["set", "services", "reverse-proxy", _name, "disabled"] => BOOLS,
        ["set", "services", "reverse-proxy", _name, "mode"] => &[
            ("http", "HTTP reverse proxy"),
            ("tcp", "TCP stream passthrough"),
        ],
        ["set" | "delete", "services", "broadcast-relay", _name] => BROADCAST_RELAY_FIELDS,
        ["set", "services", "broadcast-relay", _name, "disabled"] => BOOLS,
        ["set" | "delete", "services", "alerts"] => ALERTS_NODES,
        ["set" | "delete", "services", "alerts", "mail"] => ALERT_MAIL_FIELDS,
        ["set", "services", "alerts", "mail", "starttls"] => BOOLS,
        ["set" | "delete", "services", "portal"] => PORTAL_FIELDS,
        ["set" | "delete", "services", "port-mapping"] => PORTMAP_FIELDS,
        ["set", "services", "port-mapping", "allow-privileged"] => BOOLS,
        ["set" | "delete", "services", "ids"] => IDS_NODES,
        ["set" | "delete", "services", "flow-export"] => FLOW_EXPORT_FIELDS,
        ["set", "services", "ids", "block-on-alert"] => BOOLS,
        ["set" | "delete", "services", "syslog"] => SYSLOG_NODES,
        ["set" | "delete", "services", "syslog", "target", _host] => SYSLOG_FIELDS,
        ["set" | "delete", "system", "sysctl", _name] => SYSCTL_FIELDS,
        ["set" | "delete", "system", "aaa"] => AAA_FIELDS,
        ["set" | "delete", "system", "metrics"] => METRICS_FIELDS,
        ["set", "system", "metrics", "enable"] => BOOLS,
        ["set" | "delete", "system", "aaa", "radius", _host] => AAA_RADIUS_FIELDS,
        ["set" | "delete", "system", "aaa", "ldap", _host] => AAA_LDAP_FIELDS,
        ["set" | "delete", "system", "aaa", "tacacs", _host] => AAA_TACACS_FIELDS,
        ["set", "system", "aaa", "ldap", _host, "tls"] => AAA_LDAP_TLS,
        ["set" | "delete", "system", "console"] => CONSOLE_FIELDS,
        ["set" | "delete", "interface", _name, "offload"] => OFFLOAD_FIELDS,
        ["set", "services", "syslog", "target", _host, "proto"] => SYSLOG_PROTOS,
        ["set", "services", "syslog", "target", _host, "level"] => SYSLOG_LEVELS,

        // The firewall sub-tree.
        ["set" | "delete", "firewall"] => FIREWALL_NODES,
        // firewall group: the alias kinds + their member fields.
        ["set" | "delete", "firewall", "group"] => GROUP_NODES,
        ["set" | "delete", "firewall", "syn-protect", _port] => SYN_PROTECT_FIELDS,
        [
            "set" | "delete",
            "firewall",
            "group",
            "address-group",
            _name,
        ] => ADDRESS_GROUP_FIELDS,
        ["set" | "delete", "firewall", "group", "port-group", _name] => PORT_GROUP_FIELDS,
        ["set" | "delete", "firewall", "group", "domain-group", _name] => DOMAIN_GROUP_FIELDS,
        [
            "set" | "delete",
            "firewall",
            "group",
            "interface-group",
            _name,
        ] => IFACE_GROUP_FIELDS,
        ["set" | "delete", "firewall", "group", "mac-group", _name] => MAC_GROUP_FIELDS,
        ["set" | "delete", "firewall", "group", "feed-group", _name] => FEED_GROUP_FIELDS,
        ["set" | "delete", "firewall", "group", "user-group", _name] => USER_GROUP_FIELDS,
        ["set" | "delete", "firewall", "global"] => GLOBAL_FIELDS,
        ["set" | "delete", "firewall", "global", "conntrack"] => CONNTRACK_FIELDS,
        [
            "set",
            "firewall",
            "global",
            "stateful" | "block-icmp" | "log" | "fail-closed",
        ] => BOOLS,
        ["set", "firewall", "global", "default-action"] => ACTIONS,
        ["set", "firewall", "global", "source-validation"] => SOURCE_VALIDATION,
        ["set", "firewall", "global" | "zone", ..] if tokens.last() == Some(&"geoip-block") => {
            COUNTRY_CODES
        }
        ["set" | "delete", "firewall", "zone", _name] => ZONE_FIELDS,
        [
            "set",
            "firewall",
            "zone",
            _name,
            "stateful" | "block-icmp" | "log",
        ] => BOOLS,
        ["set", "firewall", "zone", _name, "default-action"] => ACTIONS,
        ["set", "firewall", "zone", _name, "source-validation"] => SOURCE_VALIDATION,
        ["set" | "delete", "firewall", "rule", _name] => RULE_FIELDS,
        ["set", "firewall", "rule", _name, "action"] => ACTIONS,
        // Both families' names are offered: which one applies depends on the
        // rule's `proto`, which the completion layer does not read, and an
        // operator picking the wrong one is told so at commit.
        ["set", "firewall", "rule", _name, "icmp-type"] => ICMP_TYPE_NAMES,
        ["set", "firewall", "rule", _name, "family"] => RULE_FAMILIES,
        ["set", "firewall", "rule", _name, "direction"] => RULE_DIRECTIONS,
        ["set", "firewall", "rule", _name, "proto"] => PROTOS,
        ["set", "firewall", "rule", _name, "log" | "disabled"] => BOOLS,
        ["set" | "delete", "firewall", "rule", _name, "schedule"] => SCHEDULE_FIELDS,

        // The nat sub-tree (its own top-level node).
        ["set" | "delete", "load-balancer", _name] => LB_FIELDS,
        ["set", "load-balancer", _name, "proto"] => PORT_PROTOS,
        ["set", "load-balancer", _name, "disabled"] => BOOLS,

        ["set" | "delete", "nat"] => NAT_NODES,
        ["set" | "delete", "nat", "source", _name] => NAT_SOURCE_FIELDS,
        ["set", "nat", "source", _name, "disabled"] => BOOLS,
        ["set" | "delete", "nat", "destination", _name] => NAT_DEST_FIELDS,
        ["set", "nat", "destination", _name, "proto"] => PORT_PROTOS,
        ["set", "nat", "destination", _name, "disabled" | "hairpin"] => BOOLS,
        ["set" | "delete", "nat", "npt66", _name] => NAT_NPT66_FIELDS,
        ["set" | "delete", "nat", "nat64"] => NAT64_FIELDS,
        ["set", "nat", "nat64", "enabled" | "dns64"] => BOOLS,

        // The protocols (routing) sub-tree.
        ["set" | "delete", "protocols"] => PROTOCOLS_NODES,
        ["set" | "delete", "protocols", "static", _prefix] => STATIC_FIELDS,
        ["set" | "delete", "protocols", "bgp"] => BGP_FIELDS,
        ["set", "protocols", "bgp", "redistribute"] => REDIST,
        [
            "set",
            "protocols",
            "bgp",
            "ebgp-require-policy" | "fast-external-failover",
        ] => BOOLS,
        ["set" | "delete", "protocols", "bgp", "confederation"] => CONFEDERATION_FIELDS,
        ["set" | "delete", "protocols", "bgp", "rpki"] => RPKI_FIELDS,
        ["set", "protocols", "bgp", "rpki", "reject-invalid"] => BOOLS,
        ["set" | "delete", "protocols", "bgp", "aggregate", _prefix] => AGGREGATE_FIELDS,
        [
            "set",
            "protocols",
            "bgp",
            "aggregate",
            _prefix,
            "summary-only",
        ] => BOOLS,
        ["set" | "delete", "protocols", "bgp", "roa", _prefix] => ROA_FIELDS,
        ["set" | "delete", "protocols", "bgp", "neighbor", _addr] => NEIGHBOR_FIELDS,
        ["set", "protocols", "bgp", "neighbor", _addr, "role"] => BGP_ROLES,
        [
            "set",
            "protocols",
            "bgp",
            "neighbor",
            _addr,
            "bfd-auth-type",
        ] => BFD_AUTH_TYPES,
        [
            "set",
            "protocols",
            "bgp",
            "neighbor",
            _addr,
            "passive"
            | "route-reflector-client"
            | "default-originate"
            | "add-path"
            | "extended-nexthop"
            | "evpn"
            | "flowspec"
            | "srpolicy"
            | "link-state"
            | "bfd"
            | "bfd-multihop"
            | "shutdown",
        ] => BOOLS,
        // Routing policy (VyOS-style `[policy]`): prefix-lists + route-maps.
        ["set" | "delete", "policy"] => POLICY_NODES,
        ["set" | "delete", "policy", "prefix-list", _name] => PREFIX_LIST_FIELDS,
        ["set" | "delete", "policy", "prefix-list", _name, "rule", _n] => PREFIX_LIST_RULE_FIELDS,
        ["set" | "delete", "policy", "route-map", _name] => ROUTE_MAP_FIELDS,
        ["set" | "delete", "policy", "route", _name] => POLICY_ROUTE_FIELDS,
        ["set", "policy", "route", _name, "proto"] => PORT_PROTOS,
        ["set", "policy", "route", _name, "disabled"] => BOOLS,
        ["set", "policy", "route-map", _name, "default"] => PERMIT_DENY,
        ["set" | "delete", "policy", "route-map", _name, "rule", _n] => ROUTE_MAP_RULE_FIELDS,
        ["set", "policy", "route-map", _name, "rule", _n, "action"] => PERMIT_DENY,
        [
            "set" | "delete",
            "policy",
            "route-map",
            _name,
            "rule",
            _n,
            "match",
        ] => ROUTE_MAP_MATCH_FIELDS,
        [
            "set",
            "policy",
            "route-map",
            _name,
            "rule",
            _n,
            "match",
            "protocol",
        ] => FILTER_PROTOCOLS,
        [
            "set" | "delete",
            "policy",
            "route-map",
            _name,
            "rule",
            _n,
            "set",
        ] => ROUTE_MAP_SET_FIELDS,
        ["set" | "delete", "protocols", "ospf"] => OSPF_FIELDS,
        ["set", "protocols", "ospf", "redistribute"] => REDIST,
        ["set", "protocols", "ospf", "network-type"] => OSPF_NETWORK_TYPES,
        ["set", "protocols", "ospf", "auth-type"] => OSPF_AUTH_TYPES,
        [
            "set",
            "protocols",
            "ospf",
            "auth-replay-protection"
            | "graceful-restart"
            | "mtu-ignore"
            | "secondary-subnets"
            | "bfd",
        ] => BOOLS,
        // A per-interface area: `ospf interface <name> area <id>`.
        [
            "set" | "delete",
            "protocols",
            "ospf" | "ospf3",
            "interface",
            _name,
        ] => OSPF_IFACE_FIELDS,
        ["set" | "delete", "protocols", "ospf3"] => OSPF3_FIELDS,
        ["set", "protocols", "ospf3", "redistribute"] => REDIST,
        ["set", "protocols", "ospf3", "network-type"] => OSPF_NETWORK_TYPES,
        ["set", "protocols", "ospf3", "mtu-ignore" | "bfd"] => BOOLS,
        ["set" | "delete", "protocols", "rip"] => RIP_FIELDS,
        ["set" | "delete", "protocols", "ripng"] => RIPNG_FIELDS,
        ["set" | "delete", "protocols", "babel"] => BABEL_FIELDS,
        ["set" | "delete", "protocols", "babel", "interface", _name] => BABEL_IFACE_FIELDS,
        [
            "set",
            "protocols",
            "rip" | "ripng" | "babel",
            "redistribute",
        ] => REDIST,
        ["set", "protocols", "rip" | "babel", "bfd"] => BOOLS,
        ["set" | "delete", "protocols", "isis"] => ISIS_FIELDS,
        ["set", "protocols", "isis", "redistribute"] => REDIST,
        ["set", "protocols", "isis", "network-type"] => OSPF_NETWORK_TYPES,
        ["set", "protocols", "isis", "level"] => ISIS_LEVELS,
        ["set", "protocols", "isis", "auth-type"] => ISIS_AUTH_TYPES,
        ["set", "protocols", "isis", "l2-to-l1-leaking" | "bfd"] => BOOLS,
        ["set" | "delete", "protocols", "spb"] => SPB_FIELDS,
        ["set", "protocols", "spb", "auth-type"] => ISIS_AUTH_TYPES,
        ["set", "protocols", "spb", "mcid-check"] => SPB_MCID_CHECKS,
        ["set", "protocols", "spb", "digest-convention"] => SPB_DIGEST_CONVENTIONS,
        ["set" | "delete", "protocols", "spb", "interface", _name] => SPB_IFACE_FIELDS,
        ["set" | "delete", "protocols", "spb", "bvid", _vid] => SPB_BVID_FIELDS,
        ["set", "protocols", "spb", "bvid", _vid, "mode"] => SPB_MODES,
        ["set" | "delete", "protocols", "spb", "service", _isid] => SPB_SERVICE_FIELDS,
        ["set" | "delete", "protocols", "spb", "spbv-mac", _mac] => SPBV_MAC_FIELDS,
        [
            "set" | "delete",
            "protocols",
            "spb",
            "service" | "bvid",
            _key,
            "attachment",
            _if,
        ] => SPB_ATTACHMENT_FIELDS,
        [
            "set",
            "protocols",
            "spb",
            "service" | "spbv-mac",
            _key,
            "transmit" | "receive",
        ] => BOOLS,
        ["set" | "delete", "protocols", "vrrp", _name] => VRRP_FIELDS,
        ["set", "protocols", "vrrp", _name, "preempt"] => BOOLS,
        // Global BFD timing / authentication defaults.
        ["set" | "delete", "protocols", "bfd"] => BFD_FIELDS,
        ["set", "protocols", "bfd", "auth-type"] => BFD_AUTH_TYPES,
        ["set", "protocols", "bfd", "echo"] => BOOLS,
        ["set" | "delete", "protocols", "bfd", "multihop"] => BFD_MULTIHOP_FIELDS,
        // Multicast (IGMP/MLD querier + proxy).
        ["set" | "delete", "evpn"] => EVPN_FIELDS,
        ["set", "evpn", "encapsulation"] => EVPN_ENCAPS,
        ["set" | "delete", "evpn", "instance", _name] => EVPN_INSTANCE_FIELDS,
        ["set" | "delete", "evpn", "ip-vrf", _name] => EVPN_IPVRF_FIELDS,
        ["set" | "delete", "protocols", "multicast"] => MULTICAST_FIELDS,
        ["set" | "delete", "protocols", "multicast", "pim"] => PIM_FIELDS,
        ["set", "protocols", "multicast", "pim", "enabled"] => BOOLS,
        ["set", "protocols", "multicast", "enabled" | "igmp" | "mld"] => BOOLS,
        [
            "set" | "delete",
            "protocols",
            "multicast",
            "interface",
            _name,
        ] => MULTICAST_IFACE_FIELDS,
        ["set", "protocols", "multicast", "interface", _name, "role"] => MULTICAST_ROLES,
        // VRF instances.
        ["set" | "delete", "protocols", "vrf", _name] => VRF_FIELDS,
        // Global redistribution filters.
        ["set" | "delete", "protocols", "export"] => EXPORT_PROTOS,
        ["set" | "delete", "protocols", "import"] => IMPORT_PROTOS,

        // The multiwan (Multi-WAN failover / load-balance) sub-tree.
        ["set" | "delete", "multiwan"] => MULTIWAN_NODES,
        ["set", "multiwan", "mode"] => WAN_MODES,
        ["set" | "delete", "multiwan", "uplink", _iface] => UPLINK_FIELDS,
        ["set" | "delete", "multiwan", "uplink", _iface, "check"] => CHECK_FIELDS,
        ["set" | "delete", "multiwan", "policy", _name] => WAN_POLICY_FIELDS,
        ["set", "multiwan", "policy", _name, "proto"] => PORT_PROTOS,
        ["set", "multiwan", "policy", _name, "strict" | "disabled"] => BOOLS,

        // The vpn (IKEv2 site-to-site IPsec) sub-tree.
        ["set" | "delete", "vpn"] => VPN_NODES,
        ["set" | "delete", "vpn", "ipsec", _name] => IPSEC_FIELDS,
        ["set", "vpn", "ipsec", _name, "start-action"] => IPSEC_START_ACTIONS,

        // The pki (certificate authority + ACME) sub-tree.
        ["set" | "delete", "pki"] => PKI_NODES,
        ["set" | "delete", "fleet"] => FLEET_FIELDS,
        ["set" | "delete", "fabric"] => FABRIC_FIELDS,
        ["set" | "delete", "update"] => UPDATE_FIELDS,
        ["set" | "delete", "update", "channel", _name] => UPDATE_CHANNEL_FIELDS,
        ["set" | "delete", "pki", "ca", _name] => PKI_CA_FIELDS,
        ["set", "pki", "ca", _name, "key-type"] => PKI_KEY_TYPES,
        ["set" | "delete", "pki", "certificate", _name] => PKI_CERT_FIELDS,
        ["set", "pki", "certificate", _name, "key-type"] => PKI_KEY_TYPES,
        ["set", "pki", "certificate", _name, "usage"] => PKI_USAGES,
        ["set" | "delete", "pki", "acme"] => PKI_ACME_FIELDS,
        ["set", "pki", "acme", "challenge"] => PKI_CHALLENGES,

        // `run` — operational commands from config mode (vtysh-style).
        ["run"] => RUN_TOP,
        ["run", "show"] => OP_SHOW_TOP,
        ["run", "show", "firewall"] => OP_SHOW_FIREWALL,
        ["run", "show", "ip"] => OP_IP,
        ["run", "show", "ipv6"] => OP_IPV6,
        ["run", "show", "vpn"] => OP_VPN,
        ["run", "show", "ids"] => OP_IDS,
        ["run", "show", "bfd"] => OP_SHOW_BFD,
        ["run", "show", "spb"] => OP_SHOW_SPB,
        ["run", "show", "spb", "fdb"] => OP_SHOW_SPB_FDB,
        ["run", "clear"] => OP_CLEAR,
        ["run", "clear", "ids"] => OP_CLEAR_IDS,
        ["run", "clear", "portal"] => OP_CLEAR_PORTAL,
        _ => &[],
    }
}

// One-element tables, so a hint can be returned as the `&'static [Cand]` the
// completion works in.
const V_IPV4: &[Cand] = &[PH_IPV4];
const V_IPV6: &[Cand] = &[PH_IPV6];
const V_CIDR: &[Cand] = &[PH_IPV4_CIDR];
const V_PORT: &[Cand] = &[PH_PORT];
const V_NUMBER: &[Cand] = &[PH_NUMBER];
const V_SECONDS: &[Cand] = &[PH_SECONDS];
const V_MILLIS: &[Cand] = &[("<ms>", "a duration in milliseconds")];
const V_KEY: &[Cand] = &[PH_KEY];
const V_NAME: &[Cand] = &[PH_NAME];
const V_MAC: &[Cand] = &[PH_MAC];
const V_URL: &[Cand] = &[PH_URL];
const V_IFACE: &[Cand] = &[("<ifname>", "an interface name")];
const V_ZONE: &[Cand] = &[("<zone>", "a zone name")];
const V_AREA: &[Cand] = &[("<area-id>", "an area id (0, 0.0.0.0, …)")];
const V_RT: &[Cand] = &[("<asn:value>", "a route target / distinguisher")];
const V_FQDN: &[Cand] = &[("<fqdn>", "a hostname")];
const V_CC: &[Cand] = &[("<CC>", "a two-letter country code")];
const V_TIME_OF_DAY: &[Cand] = &[("<HH:MM>", "a time of day")];
const V_DAYS: &[Cand] = &[("<mon,tue,…>", "comma-separated week days")];
const V_SYSID: &[Cand] = &[("<xxxx.xxxx.xxxx>", "an IS-IS system id")];
const V_PREFIX: &[Cand] = &[("<prefix>", "an address prefix (addr/len)")];

/// The type of value a field takes, named from the field itself.
///
/// Consulted only where the tree above says nothing. Deliberately a closed
/// list: a field that is not in it gets no hint, so a *complete* line — `…
/// action accept` — is never made to look as though it still wants a value.
fn value_hint(field: &str) -> &'static [Cand] {
    // A number of hops, where every other `-ttl` is a time.
    if field == "bfd-min-ttl" {
        return V_NUMBER;
    }
    // Shapes first: whole families share a suffix, and a rule ages better than
    // two dozen names.
    if field.ends_with("-interval")
        || field.ends_with("-time")
        || field.ends_with("-timeout")
        || field.ends_with("-lifetime")
        || field.ends_with("-ttl")
        || field.ends_with("-period")
        || field.ends_with("-delay")
    {
        return V_SECONDS;
    }
    if field.ends_with("-port") {
        return V_PORT;
    }
    if field.ends_with("-key") {
        return V_KEY;
    }
    if field.ends_with("-key-id") || field.ends_with("-id") && field != "system-id" {
        return V_NUMBER;
    }
    match field {
        // switches
        "gro" | "gso" | "lro" | "tso" | "sg" | "tx" | "rx" | "rxhash" | "rxvlan" | "txvlan"
        | "ntuple" | "blackhole" | "agree-tos" | "dont-query" | "local" => BOOLS,
        // 0, 1 or 2 — not a switch, whatever the name suggests.
        "accept-dad" => V_NUMBER,
        // addresses and prefixes
        "rp-address" | "vtep-ip" | "target" | "arp-target" | "relay" | "router-id" => V_IPV4,
        "srv6-locator" => V_IPV6,
        "network" | "advertise-prefix" | "home-net" | "never-block" | "sni-block"
        | "allow-from" | "allow" | "source" | "destination" => V_CIDR,
        "address" => V_CIDR,
        "prefix" => V_PREFIX,
        "macsec-peer" | "router-mac" | "hw-id" | "advertise-mac" => V_MAC,
        "interface"
        | "passive-interface"
        | "track-interface"
        | "mirror-ingress"
        | "mirror-egress"
        | "underlay-interface"
        | "additional-underlay-interface"
        | "address-interface"
        | "primary"
        | "serve-on"
        | "uplink" => V_IFACE,
        "zone" | "wan-zone" => V_ZONE,
        // numbers
        "port" => V_PORT,
        "interval" | "timeout" | "max-age" => V_SECONDS,
        "ike-version" => &[("<1|2>", "IKEv1 or IKEv2")],
        "priority"
        | "cost"
        | "metric"
        | "weight"
        | "limit"
        | "burst"
        | "distance"
        | "probes"
        | "loss"
        | "jitter"
        | "latency"
        | "mss"
        | "mtu"
        | "vni"
        | "evi"
        | "l3-vni"
        | "table"
        | "commit-revisions"
        | "rise"
        | "fail"
        | "speed"
        | "channel"
        | "robustness"
        | "vrid"
        | "detect-mult"
        | "multipath"
        | "prefix-length"
        | "validity-days"
        | "ttl-security"
        | "ebgp-multihop"
        | "max-prefix"
        | "max-length"
        | "redistribute-metric"
        | "rxcost"
        | "max-neighbors"
        | "max-routes"
        | "max-routes-per-neighbor"
        | "stub-default-cost"
        | "spt-threshold"
        | "cache-size"
        | "max-stations"
        | "min-links"
        | "dad-transmits"
        | "rx-ring"
        | "tx-ring"
        | "rx-usecs"
        | "tx-usecs"
        | "priority-decrement"
        | "router-priority"
        | "bandwidth"
        | "block-severity"
        | "block-duration"
        | "cgnat-block-size"
        | "cgnat-base-port"
        | "igmp-version"
        | "default-route-distance"
        | "min-links-up" => V_NUMBER,
        "min-rx" | "min-tx" => V_MILLIS,
        // text-ish
        "secret" | "passphrase" | "hashed-password" | "psk" | "pin" | "ao-key" | "auth-key"
        | "bfd-auth-key" | "macsec-key" | "vti-key" => V_KEY,
        "url" | "secure-upstream" => V_URL,
        "domain" | "local-domain" | "host-name" | "common-name" | "subject-alt-name" => V_FQDN,
        "country" => V_CC,

        "days" => V_DAYS,
        "system-id" => V_SYSID,
        "area"
        | "stub-area"
        | "nssa-area"
        | "nssa-default-area"
        | "totally-nssa-area"
        | "totally-stubby-area" => V_AREA,
        "rd" | "rt-import" | "rt-export" | "community" | "large-community" | "ext-community"
        | "cluster-id" => V_RT,
        "group" | "interface-group" | "source-mac-group" | "ca" | "ruleset" | "collector"
        | "facility" | "loglevel" | "device" | "keyboard" | "locale" | "timezone" | "apn"
        | "ssid" | "user" | "username" | "login" | "organization" | "message" | "value"
        | "description" | "user-class" | "vendor-class-id" | "service-name" | "ac-name"
        | "ike-proposal" | "esp-proposal" | "local-id" | "remote-id" | "blocklist" => V_NAME,
        _ => &[],
    }
}

/// Live config names the completer offers for the name positions, refreshed
/// from the session after each command.
#[derive(Default)]
pub struct DynNames {
    pub interfaces: Vec<String>,
    pub rules: Vec<String>,
    pub zones: Vec<String>,
    pub load_balancers: Vec<String>,
    pub syslog_targets: Vec<String>,
    pub nat_source: Vec<String>,
    pub nat_destination: Vec<String>,
    pub nat_npt66: Vec<String>,
    pub address_groups: Vec<String>,
    pub port_groups: Vec<String>,
    /// Declared domain-group names.
    pub domain_groups: Vec<String>,
    pub filters: Vec<String>,
    pub vrfs: Vec<String>,
    pub ipsec: Vec<String>,
    pub pki_cas: Vec<String>,
    pub pki_certificates: Vec<String>,
    pub wireguard: Vec<String>,
    pub reverse_proxy: Vec<String>,
    pub broadcast_relay: Vec<String>,
    pub prefix_lists: Vec<String>,
    /// Declared update channel names (`set update channel <name> …`).
    pub update_channels: Vec<String>,
}

/// Own a static `Cand` slice into `(keyword, description)` pairs — the bridge
/// from the static grammar / `PH_*` placeholders to the owned candidate list.
fn own_cands(slice: &[Cand]) -> Vec<(String, String)> {
    slice
        .iter()
        .map(|(k, d)| (k.to_string(), d.to_string()))
        .collect()
}

/// Candidates for `tokens`, splicing in the live interface/rule/zone names at the
/// name + zone-value positions, `<…>` value placeholders at every free-form value
/// leaf, and falling back to the static grammar elsewhere. Returns owned
/// `(keyword, description)` pairs. New grammar leaves adopt the same pattern:
/// add an arm returning `own_cands(&[PH_…])` (a value) or the live names plus a
/// `<name>` placeholder (a keyed instance).
pub(crate) fn dyn_candidates(tokens: &[&str], names: &DynNames) -> Vec<(String, String)> {
    // Reference an existing zone (a value position).
    let zones = |label: &'static str| -> Vec<(String, String)> {
        names
            .zones
            .iter()
            .map(|z| (z.clone(), label.to_string()))
            .collect()
    };
    // Pick a live NIC (a value position that names an interface).
    let nics = |label: &'static str| -> Vec<(String, String)> {
        names
            .interfaces
            .iter()
            .map(|n| (n.clone(), label.to_string()))
            .collect()
    };
    // A keyed-instance NAME position: the existing instances, then a `<name>`
    // placeholder inviting a fresh one (VyOS-style discovery).
    let named =
        |items: &[String], label: &'static str, hint: &'static str| -> Vec<(String, String)> {
            let mut v: Vec<(String, String)> = items
                .iter()
                .map(|n| (n.clone(), label.to_string()))
                .collect();
            v.push(("<name>".to_string(), hint.to_string()));
            v
        };
    match tokens {
        // ---- Keyed-instance NAME positions: live names + a `<name>` hint -----
        ["set" | "delete", "interface"] => named(
            &names.interfaces,
            "interface",
            "a new interface name (wg0, br0, …)",
        ),
        ["set" | "delete", "firewall", "rule"] => named(&names.rules, "rule", "a new rule name"),
        ["set" | "delete", "services", "syslog", "target"] => named(
            &names.syslog_targets,
            "syslog target",
            "a collector's address or hostname",
        ),
        ["set" | "delete", "load-balancer"] => named(
            &names.load_balancers,
            "load-balancer",
            "a new load-balanced service name",
        ),
        ["set" | "delete", "nat", "source"] => named(
            &names.nat_source,
            "nat source",
            "a new source-NAT rule name",
        ),
        ["set" | "delete", "nat", "destination"] => named(
            &names.nat_destination,
            "nat destination",
            "a new destination-NAT rule name",
        ),
        ["set" | "delete", "nat", "npt66"] => {
            named(&names.nat_npt66, "nat npt66", "a new NPTv6 rule name")
        }
        ["set" | "delete", "firewall", "zone"] => named(&names.zones, "zone", "a new zone name"),
        ["set" | "delete", "firewall", "group", "address-group"] => named(
            &names.address_groups,
            "address-group",
            "a new address-group name",
        ),
        ["set" | "delete", "firewall", "group", "port-group"] => {
            named(&names.port_groups, "port-group", "a new port-group name")
        }
        ["set" | "delete", "firewall", "group", "domain-group"] => named(
            &names.domain_groups,
            "domain-group",
            "a new domain-group name",
        ),
        ["set" | "delete", "protocols", "vrrp"] => own_cands(&[PH_NAME]),
        ["set" | "delete", "vpn", "ipsec"] => {
            named(&names.ipsec, "IPsec connection", "a new connection name")
        }
        ["set" | "delete", "pki", "ca"] => named(&names.pki_cas, "CA", "a new CA name"),
        ["set" | "delete", "pki", "certificate"] => named(
            &names.pki_certificates,
            "certificate",
            "a new certificate name",
        ),
        ["set" | "delete", "policy", "route-map"] => {
            named(&names.filters, "route-map", "a new route-map name")
        }
        ["set" | "delete", "policy", "prefix-list"] => {
            named(&names.prefix_lists, "prefix-list", "a new prefix-list name")
        }
        [
            "set",
            "policy",
            "route-map",
            _name,
            "rule",
            _n,
            "match",
            "prefix-list",
        ] => {
            let mut v: Vec<(String, String)> = names
                .prefix_lists
                .iter()
                .map(|n| (n.clone(), "a declared policy prefix-list".to_string()))
                .collect();
            v.push((PH_NAME.0.to_string(), "a prefix-list name".to_string()));
            v
        }
        ["set" | "delete", "protocols", "vrf"] => named(&names.vrfs, "VRF", "a new VRF name"),
        ["set" | "delete", "services", "reverse-proxy"] => named(
            &names.reverse_proxy,
            "reverse-proxy frontend",
            "a new reverse-proxy frontend name",
        ),
        ["set" | "delete", "services", "broadcast-relay"] => named(
            &names.broadcast_relay,
            "broadcast relay",
            "a new broadcast-relay name",
        ),

        [
            "set" | "delete",
            "interface",
            _name,
            "dhcp-server",
            "static-mapping",
        ] => own_cands(&[PH_NAME]),
        // Prefix / address instance positions.
        ["set" | "delete", "protocols", "static"] => own_cands(&[PH_IPV4_CIDR, PH_IPV6_CIDR]),
        ["set" | "delete", "protocols", "bgp", "aggregate" | "roa"] => {
            own_cands(&[PH_IPV4_CIDR, PH_IPV6_CIDR])
        }
        ["set" | "delete", "protocols", "bgp", "neighbor"] => own_cands(&[PH_IPV4, PH_IPV6]),
        ["set" | "delete", "protocols", "filter", _name, "rule"] => {
            own_cands(&[("<1-4294967295>", "a rule index (lower runs first)")])
        }

        // ---- NIC-picker sub-positions (choose a live interface) --------------
        ["set" | "delete", "multiwan", "uplink"] => nics("interface"),
        ["set", "nat", "nat64", "interface"] => nics("interface"),
        [
            "set" | "delete",
            "protocols",
            "ospf" | "ospf3" | "rip" | "ripng" | "babel" | "isis" | "multicast" | "spb",
            "interface",
        ] => nics("interface"),
        [
            "set" | "delete",
            "protocols",
            "spb",
            "service" | "bvid",
            _,
            "attachment",
        ] => nics("customer port"),
        [
            "set",
            "protocols",
            "spb",
            "service" | "bvid",
            _,
            "attachment",
            _,
            "vid",
        ] => own_cands(&[PH_VLAN]),
        // The SPB objects are keyed by what names them on the wire.
        ["set" | "delete", "protocols", "spb", "bvid"] => own_cands(&[PH_VLAN]),
        ["set" | "delete", "protocols", "spb", "service"] => {
            own_cands(&[("<1-16777215>", "an I-SID")])
        }
        ["set" | "delete", "protocols", "spb", "spbv-mac"] => own_cands(&[PH_MAC]),
        ["set", "protocols", "spb", "system-id"] => {
            own_cands(&[("<xxxx.xxxx.xxxx>", "the bridge's nodal B-MAC")])
        }
        ["set", "protocols", "spb", "bridge-priority"] => {
            own_cands(&[("<0-61440>", "a multiple of 4096")])
        }
        ["set", "protocols", "spb", "sp-source-id"] => own_cands(&[
            ("<1-1048575>", "a 20-bit SPSourceID"),
            ("auto", "allocated by the routing daemon"),
        ]),
        ["set", "protocols", "spb", "mt-id"] => own_cands(&[("<0-4095>", "an IS-IS topology")]),
        ["set", "protocols", "spb", "mcid-name"] => {
            own_cands(&[("<text>", "a name of up to 32 bytes")])
        }
        ["set", "protocols", "spb", "mcid-revision"] => {
            own_cands(&[("<0-65535>", "an MCID revision")])
        }
        ["set", "protocols", "spb", "spvid-pool"] => {
            own_cands(&[("<vid|lo-hi,…>", "VIDs and ranges (101-105,3600-3999)")])
        }
        ["set", "protocols", "spb", "area"] => {
            own_cands(&[("<area-hex>", "1-13 bytes of hex (00, 49.0001)")])
        }
        ["set", "protocols", "spb", "hello-multiplier"] => {
            own_cands(&[("<2-100>", "Hellos missed before an adjacency drops")])
        }
        ["set", "protocols", "spb", "max-lsps"] => {
            own_cands(&[("<64-32768>", "LSPs from other bridges")])
        }
        [
            "set",
            "protocols",
            "spb",
            "unicast-entries" | "multicast-entries",
        ] => own_cands(&[("<1-1048576>", "data plane table entries")]),
        ["set", "protocols", "spb", "learned-macs"] => {
            own_cands(&[("<1-262144>", "learned customer MACs")])
        }
        ["set", "protocols", "spb", "interface", _n, "metric"] => {
            own_cands(&[("<1-16777214>", "an SPB link metric")])
        }
        ["set", "protocols", "spb", "interface", _n, "port-id"] => {
            own_cands(&[("<1-65535>", "a port identifier")])
        }
        ["set", "protocols", "spb", "bvid", _v, "ect"] => {
            own_cands(&[("<1-16>", "an ECT algorithm index")])
        }
        ["set", "protocols", "spb", "bvid", _, "spvid"] => {
            own_cands(&[PH_VLAN, ("auto", "allocated from spvid-pool")])
        }
        ["set", "protocols", "spb", "service", _, "bvid"]
        | ["set", "protocols", "spb", "spbv-mac", _, "vid"] => own_cands(&[PH_VLAN]),
        ["set", "protocols", "vrrp", _name, "interface"] => nics("interface"),
        ["set", "protocols", "static", _pfx, "dev"] => nics("interface"),
        ["set", "interface", _name, "parent"] => nics("parent interface"),
        ["set", "interface", _name, "pd-from"] => nics("uplink interface"),
        ["set", "services", "dns" | "ntp", "serve-on"] => nics("interface"),
        [
            "set",
            "services",
            "lldp" | "mdns" | "dyndns" | "dhcp-relay" | "pppoe-server",
            "interface",
        ] => nics("interface"),
        ["set", "services", "broadcast-relay", _name, "interface"] => {
            nics("an interface this relay bridges")
        }

        // ---- Zone-VALUE positions (reference an existing zone) ---------------
        ["set", "interface", _name, "zone"] => zones("zone"),
        ["set", "firewall", "rule", _name, "from" | "to"] => zones("zone"),
        ["set", "load-balancer", _name, "zone"] => zones("zone"),
        ["set", "nat", "source", _name, "to"] => own_cands(&[PH_IPV4]),
        ["set", "nat", "source", _name, "zone"] => zones("zone"),
        ["set", "nat", "destination", _name, "zone"] => zones("zone"),
        // Group-REFERENCE positions (an existing alias, no `<name>` invite).
        ["set", "firewall", "rule", _, "source-group"] => names
            .address_groups
            .iter()
            .map(|n| (n.clone(), "address-group".to_string()))
            .collect(),
        ["set", "firewall", "rule", _, "destination-group"] => names
            .address_groups
            .iter()
            .map(|n| (n.clone(), "address-group".to_string()))
            .collect(),
        ["set", "firewall", "rule", _, "port-group"] => names
            .port_groups
            .iter()
            .map(|n| (n.clone(), "port-group".to_string()))
            .collect(),

        // ---- Interface value leaves ------------------------------------------
        ["set", "interface", _name, "address"] => {
            own_cands(&[PH_IPV4_CIDR, ("dhcp", "obtain the address via DHCP")])
        }
        ["set", "interface", _name, "address6"] => {
            let mut v = own_cands(&[PH_IPV6_CIDR]);
            v.extend(own_cands(ADDRESS6_HINT));
            v
        }
        ["set", "interface", _name, "vlan"] => own_cands(&[PH_VLAN]),
        ["set", "interface", _name, "pd-subnet" | "ttl"] => own_cands(&[PH_U8]),
        ["set", "interface", _name, "mtu"] => own_cands(&[PH_MTU]),
        ["set", "interface", _name, "ingress-limit"] => {
            own_cands(&[("<mbit>", "megabits per second this port may send")])
        }
        ["set", "interface", _name, "mac"] => own_cands(&[PH_MAC]),
        // Port security. The MAC hint is the placeholder rather than the link's
        // current address on purpose: binding a tenant port to whatever it
        // happens to be sending from today would defeat the point of binding it.
        ["set" | "delete", "interface", _name, "port-security", "mac"] => own_cands(&[PH_MAC]),
        [
            "set" | "delete",
            "interface",
            _name,
            "port-security",
            "address",
        ] => own_cands(&[PH_IPV4, PH_IPV6]),
        // Bridge/bond membership + per-port VLAN filtering.
        ["set" | "delete", "interface", _name, "member"] => nics("member NIC"),
        ["set", "interface", _name, "vlan-untagged"] => own_cands(&[PH_VLAN]),
        ["set", "interface", _name, "vlan-tagged"] => own_cands(&[PH_VLAN_CSV]),
        // WireGuard tunnel config (under `vpn wireguard <ifname>`): offer the
        // declared type=wireguard interfaces first, all NICs as fallback.
        ["set" | "delete", "vpn", "wireguard"] => {
            let mut v: Vec<(String, String)> = names
                .wireguard
                .iter()
                .map(|n| (n.clone(), "a type=wireguard interface".to_string()))
                .collect();
            if v.is_empty() {
                v = nics("an interface (set `type wireguard` on it)");
            }
            v.push((PH_NAME.0.to_string(), PH_NAME.1.to_string()));
            v
        }
        // Filter-name reference positions: the declared route filters.
        ["set", "protocols", "import" | "export", _]
        | [
            "set",
            "protocols",
            "bgp",
            "neighbor",
            _,
            "import" | "export",
        ]
        | ["set", "protocols", "vrf", _, "import" | "export"] => {
            let mut v: Vec<(String, String)> = names
                .filters
                .iter()
                .map(|n| (n.clone(), "a declared route filter".to_string()))
                .collect();
            v.push((PH_NAME.0.to_string(), "a filter name".to_string()));
            v
        }
        // VRF-name reference positions: the declared VRFs.
        ["set", "protocols", "static", _, "vrf"]
        | [
            "set",
            "protocols",
            "bgp" | "ospf" | "ospf3" | "rip" | "ripng" | "babel" | "isis",
            "vrf",
        ] => {
            let mut v: Vec<(String, String)> = names
                .vrfs
                .iter()
                .map(|n| (n.clone(), "a declared VRF".to_string()))
                .collect();
            v.push((PH_NAME.0.to_string(), "a VRF name".to_string()));
            v
        }
        ["set" | "delete", "vpn", "wireguard", _name, "peer"] => own_cands(&[PH_PUBKEY]),
        ["set", "vpn", "wireguard", _name, "listen-port"] => own_cands(&[PH_PORT]),
        ["set", "vpn", "wireguard", _name, "private-key"] => {
            let mut v = own_cands(&[PH_KEY]);
            v.extend(own_cands(WG_KEY_GEN));
            v
        }
        ["set", "vpn", "wireguard", _name, "peer", _pk, "endpoint"] => own_cands(&[PH_HOST_PORT]),
        ["set", "vpn", "wireguard", _name, "peer", _pk, "allowed-ips"] => {
            own_cands(&[PH_IPV4_CIDR, PH_IPV6_CIDR])
        }
        ["set", "vpn", "wireguard", _name, "peer", _pk, "keepalive"] => own_cands(&[PH_SECONDS]),
        [
            "set",
            "vpn",
            "wireguard",
            _name,
            "peer",
            _pk,
            "preshared-key",
        ] => own_cands(&[PH_KEY]),
        ["set", "interface", _name, "local" | "remote"] => own_cands(&[PH_IPV4]),
        [
            "set",
            "interface",
            _name,
            "dhcp-server",
            "dns" | "default-router",
        ] => own_cands(&[PH_IPV4]),
        [
            "set",
            "interface",
            _name,
            "dhcp-server",
            "static-mapping",
            _l,
            "mac",
        ] => own_cands(&[PH_MAC]),
        [
            "set",
            "interface",
            _name,
            "dhcp-server",
            "static-mapping",
            _l,
            "ip",
        ] => own_cands(&[PH_IPV4]),
        ["set", "interface", _name, "router-advert", "prefix"] => own_cands(&[PH_IPV6_CIDR]),
        ["set", "interface", _name, "router-advert", "dns"] => own_cands(&[PH_IPV6]),
        [
            "set",
            "interface",
            _name,
            "router-advert",
            "router-lifetime",
        ] => own_cands(&[PH_SECONDS]),
        [
            "set",
            "interface",
            _name,
            "router-advert",
            "dhcp6-pool",
            "start" | "end",
        ] => own_cands(&[PH_IPV6]),
        [
            "set",
            "interface",
            _name,
            "router-advert",
            "dhcp6-pool",
            "lease-time",
        ] => own_cands(&[PH_DURATION]),
        ["set", "interface", _name, "pppoe", "mru"] => own_cands(&[PH_MTU]),
        ["set", "interface", _name, "key"] => {
            own_cands(&[("<0-4294967295>", "a GRE key (demultiplexes tunnels)")])
        }
        [
            "set",
            "interface",
            _name,
            "dhcp-server",
            "pool-offset" | "pool-size",
        ] => own_cands(&[PH_NUMBER]),
        ["set", "interface", _name, "dhcp-server", "lease-time"] => own_cands(&[PH_DURATION]),
        ["set", "interface", _name, "qos", "limit"] => {
            own_cands(&[("<packets>", "fq_codel backlog packet limit")])
        }

        // ---- protocols value leaves ------------------------------------------
        ["set", "protocols", "router-id"] => own_cands(&[PH_IPV4]),
        ["set", "protocols", "static", _pfx, "via"] => own_cands(&[PH_IPV4, PH_IPV6]),
        ["set", "protocols", "babel", "router-id"] => own_cands(&[PH_IPV4]),
        ["set", "protocols", "bgp", "local-as"] => own_cands(&[PH_ASN]),
        ["set", "protocols", "bgp", "router-id"] => own_cands(&[PH_IPV4]),
        ["set", "firewall", "global", "conntrack", _] => own_cands(&[PH_SECONDS]),
        ["set", "protocols", "bgp", "hold-time"] => own_cands(&[PH_SECONDS]),
        ["set", "protocols", "bgp", "flowspec-min-prefix"] => own_cands(&[PH_U8]),
        ["set", "protocols", "bgp", "network"] => own_cands(&[PH_IPV4_CIDR, PH_IPV6_CIDR]),
        ["set", "protocols", "bgp", "confederation", "id" | "member"] => own_cands(&[PH_ASN]),
        ["set", "protocols", "bgp", "rpki", "rtr"] => own_cands(&[PH_HOST_PORT]),
        ["set", "protocols", "bgp", "rpki", "rtr-refresh"] => own_cands(&[PH_SECONDS]),
        ["set", "protocols", "bgp", "roa", _pfx, "origin-as"] => own_cands(&[PH_ASN]),
        [
            "set",
            "protocols",
            "bgp",
            "neighbor",
            _addr,
            "remote-as" | "local-as",
        ] => own_cands(&[PH_ASN]),
        ["set", "protocols", "bgp", "neighbor", _addr, "hold-time"] => own_cands(&[PH_SECONDS]),
        [
            "set",
            "protocols",
            "bgp",
            "neighbor",
            _addr,
            "update-source",
        ] => own_cands(&[PH_IPV4, PH_IPV6]),
        ["set", "protocols", "vrrp", _name, "virtual-address"] => own_cands(&[PH_IPV4, PH_IPV6]),

        // ---- firewall / nat value leaves -------------------------------------
        ["set", "firewall", "global", "block"] => own_cands(&[PH_IPV4_CIDR, PH_IPV6_CIDR]),
        ["set", "firewall", "zone", _name, "block"] => own_cands(&[PH_IPV4_CIDR, PH_IPV6_CIDR]),
        ["set", "firewall", "rule", _name, "source"] => own_cands(&[PH_IPV4_CIDR, PH_IPV6_CIDR]),
        ["set", "firewall", "rule", _name, "destination"] => {
            own_cands(&[PH_IPV4_CIDR, PH_IPV6_CIDR])
        }
        ["set", "firewall", "rule", _name, "port"] => own_cands(&[PH_PORT_RANGE]),
        ["set", "services", "alerts", "webhook"] => own_cands(&[PH_URL]),
        ["set", "services", "alerts", "mail", "port"] => own_cands(&[PH_PORT]),
        ["set", "services", "syslog", "target", _host, "port"] => own_cands(&[PH_PORT]),
        ["set", "load-balancer", _name, "port"] => own_cands(&[PH_PORT]),
        ["set", "load-balancer", _name, "vip"] => own_cands(&[PH_IPV4]),
        // A bare address keeps the client's port, so the pool member placeholder
        // is the same "ip or ip:port" shape a port-forward target takes.
        ["set" | "delete", "load-balancer", _name, "backend"] => own_cands(&[PH_IPV4_TO]),
        ["set", "nat", "destination", _name, "port"] => own_cands(&[PH_PORT]),
        ["set", "nat", "destination", _name, "to"] => own_cands(&[PH_IPV4_TO]),
        ["set", "nat", "npt66", _name, "internal" | "external"] => own_cands(&[PH_IPV6_CIDR]),
        ["set", "nat", "nat64", "prefix"] => own_cands(&[PH_IPV6_CIDR]),
        ["set", "nat", "nat64", "pool"] => own_cands(&[PH_IPV4_CIDR]),

        // ---- services value leaves -------------------------------------------
        ["set", "services", "dns" | "ntp", "upstream"] => own_cands(&[PH_IPV4, PH_IPV6]),
        ["set", "services", "snmp", "listen"] => own_cands(&[PH_IPV4]),
        ["set", "services", "web", "listen-address"] => own_cands(&[PH_IPV4]),
        ["set", "services", "ssh", "listen-address"] => own_cands(&[PH_IPV4]),
        ["set", "system", "login", _name, "ssh-key"] => own_cands(&[PH_KEY]),
        ["set", "system", "ha", "peer-identity"] => {
            own_cands(&[("<json>", "explicit peer-specific HaIdentity JSON")])
        }
        [
            "set",
            "system",
            "ha",
            "witness" | "heartbeat-listen" | "heartbeat-peer",
        ]
        | ["set", "system", "ha-witness", "listen"] => {
            own_cands(&[("<host:port>", "numeric IP:port; bracket IPv6")])
        }
        ["set", "system", "ha", "mode"] => own_cands(&[
            ("witness", "external arbiter (default)"),
            (
                "two-node",
                "peer heartbeats; total partition can split brain",
            ),
        ]),
        ["set", "system", "ha", "node"] => {
            own_cands(&[("1", "primary member"), ("2", "secondary member")])
        }
        ["set", "system", "config-sync", "peer"] => own_cands(&[PH_IPV4]),
        ["set", "system", "config-sync", "peer-fingerprint"] => own_cands(&[PH_PUBKEY]),
        ["set", "system", "conntrack-sync", "listen" | "peer"] => own_cands(&[PH_IPV4]),
        ["set", "services", "snmp", "community"] => own_cands(&[PH_KEY]),
        ["set", "services", "snmp", "location" | "contact"] => own_cands(&[PH_TEXT]),
        [
            "set",
            "services",
            "pppoe-server",
            "local-address" | "pool-start" | "dns",
        ] => own_cands(&[PH_IPV4]),
        ["set", "services", "pppoe-server", "max-sessions"] => {
            own_cands(&[("<1-512>", "how many sessions")])
        }
        ["set", "services", "pppoe-server", "zone"] => zones("zone"),
        ["set", "services", "pppoe-server", "mtu"] => own_cands(&[PH_MTU]),
        ["set", "services", "pppoe-server", "user", _name, "address"] => own_cands(&[PH_IPV4]),
        ["set", "services", "pppoe-server", "user", _name, "password"] => own_cands(&[PH_KEY]),
        ["set", "services", "dhcp-relay", "server"] => own_cands(&[PH_IPV4]),
        ["set", "services", "dhcp-relay", "server6"] => own_cands(&[PH_IPV6]),
        ["set", "services", "dyndns", "hostname"] => {
            own_cands(&[("<fqdn>", "a fully-qualified domain name")])
        }
        ["set", "services", "dyndns", "server"] => own_cands(&[PH_HOST_PORT]),

        // ---- multiwan / vpn / pki value leaves -------------------------------
        ["set", "multiwan", "uplink", _if, "gateway"] => {
            own_cands(&[PH_IPV4, ("dhcp", "resolve from the DHCP lease")])
        }
        ["set", "multiwan", "uplink", _if, "check", "target"] => own_cands(&[PH_IPV4]),
        ["set", "vpn", "ipsec", _name, "local" | "remote"] => own_cands(&[PH_IPV4]),
        [
            "set",
            "vpn",
            "ipsec",
            _name,
            "local-subnet" | "remote-subnet",
        ] => own_cands(&[PH_IPV4_CIDR]),
        ["set", "vpn", "ipsec", _name, "psk"] => own_cands(&[PH_KEY]),
        // OpenConnect value positions.
        ["set", "vpn", "openconnect", "certificate"] => {
            let mut v: Vec<(String, String)> = names
                .pki_certificates
                .iter()
                .map(|n| (n.clone(), "a declared pki certificate".to_string()))
                .collect();
            v.push((
                "acme".to_string(),
                "an ACME-obtained certificate".to_string(),
            ));
            v
        }
        ["set", "vpn", "openconnect", "port"] => own_cands(&[PH_PORT]),
        ["set", "vpn", "openconnect", "pool"] => own_cands(&[PH_IPV4_CIDR]),
        // Reverse-proxy value positions (roadmap C22).
        ["set", "services", "reverse-proxy", _name, "certificate"] => {
            let mut v: Vec<(String, String)> = names
                .pki_certificates
                .iter()
                .map(|n| (n.clone(), "a declared pki certificate".to_string()))
                .collect();
            v.push((
                "acme".to_string(),
                "an ACME-obtained certificate".to_string(),
            ));
            v
        }
        ["set", "services", "reverse-proxy", _name, "port"] => own_cands(&[PH_PORT]),
        ["set", "services", "broadcast-relay", _name, "port"] => own_cands(&[PH_PORT]),
        ["set", "services", "reverse-proxy", _name, "backends"] => own_cands(&[PH_HOST_PORT]),
        ["set", "vpn", "openconnect", "dns"] => own_cands(&[PH_IPV4, PH_IPV6]),
        ["set", "vpn", "openconnect", "routes"] => own_cands(&[PH_IPV4_CIDR, PH_IPV6_CIDR]),
        ["set", "vpn", "openconnect", "zone"] => zones("zone"),
        ["set" | "delete", "vpn", "openconnect", "user"] => own_cands(&[PH_NAME]),
        ["set", "vpn", "openconnect", "user", _u, "password"] => own_cands(&[PH_KEY]),
        // Routing-policy value positions (VyOS `[policy]`).
        ["set" | "delete", "policy", "prefix-list", _name, "rule"] => {
            own_cands(&[("<seq>", "a rule sequence number")])
        }
        ["set" | "delete", "policy", "route-map", _name, "rule"] => {
            own_cands(&[("<seq>", "a rule sequence number")])
        }
        ["set", "policy", "prefix-list", _name, "rule", _n, "prefix"]
        | [
            "set",
            "policy",
            "route-map",
            _name,
            "rule",
            _n,
            "match",
            "prefix",
        ] => own_cands(&[PH_IPV4_CIDR, PH_IPV6_CIDR]),
        [
            "set",
            "policy",
            "prefix-list",
            _name,
            "rule",
            _n,
            "ge" | "le",
        ]
        | [
            "set",
            "policy",
            "route-map",
            _name,
            "rule",
            _n,
            "match",
            "metric-le" | "metric-ge",
        ] => own_cands(&[("<0-128>", "a prefix length / metric bound")]),
        [
            "set",
            "policy",
            "route-map",
            _name,
            "rule",
            _n,
            "set",
            "metric" | "add-metric" | "preference",
        ] => own_cands(&[PH_NUMBER]),
        [
            "set",
            "policy",
            "route-map",
            _name,
            "rule",
            _n,
            "set",
            _attr,
        ] => own_cands(&[("<asn:value>", "a community value")]),
        ["set", "fabric", "controller"] => {
            own_cands(&[("<https://host:port>", "a controller orchestrator endpoint")])
        }
        ["set", "fabric", "host-id"] => own_cands(&[PH_NAME]),
        [
            "set",
            "fabric",
            "ca-certificate" | "client-certificate" | "client-key",
        ] => own_cands(&[("<absolute-path>", "absolute file path")]),
        ["set", "fabric", "server-name"] => own_cands(&[("<fqdn>", "a DNS name")]),
        ["set", "fabric", "reassert-interval"] => own_cands(&[("<seconds>", "10–86400 seconds")]),
        ["set", "fleet", "controller-url"] => own_cands(&[PH_URL]),
        ["set", "fleet", "node-id"] => own_cands(&[PH_NAME]),
        ["set", "fleet", "enrollment-token"] => own_cands(&[(
            "<enrollment-token>",
            "private enrollment credential or file:/path",
        )]),
        ["set", "fleet", "signing-key"] => {
            own_cands(&[("<ed25519-base64>", "base64 Ed25519 public key")])
        }
        [
            "set",
            "fleet",
            "ca-certificate" | "client-certificate" | "client-key",
        ] => own_cands(&[("<absolute-path>", "absolute file path")]),
        ["set", "fleet", "poll-interval"] => own_cands(&[("<seconds>", "1–300 seconds")]),
        ["set", "fleet", "flow-telemetry"] => own_cands(&[
            (
                "true",
                "include connection states, NAT flows and top talkers",
            ),
            ("false", "counters only (the default)"),
        ]),
        ["set", "update", "url"] => own_cands(&[PH_URL]),
        ["set", "update", "public-key"] => {
            own_cands(&[("<pem|file:path>", "PEM key or file:<path>")])
        }
        // A named channel: the ones that exist, plus a `<name>` inviting a new
        // one (naming it alone selects it as the active channel).
        ["set" | "delete", "update", "channel"] => named(
            &names.update_channels,
            "update channel",
            "a new channel name (selects it as active)",
        ),
        ["set", "update", "channel", _name, "url"] => own_cands(&[PH_URL]),
        ["set", "update", "channel", _name, "public-key"] => {
            own_cands(&[("<pem|file:path>", "PEM key or file:<path>")])
        }
        ["set", "update", "channel", _name, "subscription-key"] => own_cands(&[PH_KEY]),
        ["set", "pki", "acme", "directory-url"] => own_cands(&[PH_URL]),
        ["set", "pki", "acme", "email"] => own_cands(&[("<email>", "a contact email address")]),

        // ---- Generic trailing hints (field names that mean the same anywhere) -
        ["set", .., "hostname"] => own_cands(&[PH_NAME]),
        [.., "password"] => own_cands(&[PH_KEY]),
        [.., "description"] => own_cands(&[PH_TEXT]),

        // Last resort: a value goes here and no arm above says what kind, so
        // name the type from the field. Without this, `?` at 265 positions in
        // the tree showed nothing at all — which reads as "the path ends
        // here", not as "type something", so the only way to learn what a
        // field wanted was to guess or to read the source.
        //
        // Deliberately here and not in [`candidates`]: that one also answers
        // "is this a node I can `edit` into?", and a value hint there turns
        // every field into a level to descend.
        _ => {
            let stat = candidates(tokens);
            if stat.is_empty() {
                own_cands(value_hint(tokens.last().copied().unwrap_or_default()))
            } else {
                own_cands(stat)
            }
        }
    }
}

/// The terminal width (columns), so the completion menu can be laid out one
/// candidate per line. Falls back to 80 when it can't be queried.
fn term_width() -> usize {
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        if libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) == 0 && ws.ws_col > 0 {
            return ws.ws_col as usize;
        }
    }
    80
}

/// rustyline helper providing tab/`?` completion over the configure grammar,
/// including the live interface/rule names. The hint/highlight/validate traits
/// are no-ops; only completion is implemented.
/// The tokens candidate lookup should see for a line being completed: the
/// `edit` context is spliced in right after the command word for path commands,
/// and `edit` / scoped `show` complete like `set` paths (same tree).
fn effective_tokens(before: &[&str], ctx: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    match before.split_first() {
        Some((&cmd, rest)) if matches!(cmd, "set" | "delete" | "edit" | "show") => {
            out.push(if cmd == "edit" || cmd == "show" {
                "set".to_string()
            } else {
                cmd.to_string()
            });
            out.extend(ctx.iter().cloned());
            out.extend(rest.iter().map(|s| s.to_string()));
        }
        _ => out.extend(before.iter().map(|s| s.to_string())),
    }
    out
}

pub struct ConfigCompleter {
    names: std::cell::RefCell<DynNames>,
    /// The `edit` context: tokens implicitly prefixed to set/delete/show paths.
    context: std::cell::RefCell<Vec<String>>,
}

impl ConfigCompleter {
    pub fn new() -> Self {
        Self {
            names: std::cell::RefCell::new(DynNames::default()),
            context: std::cell::RefCell::new(Vec::new()),
        }
    }

    /// Refresh the `edit` context so completion offers candidates relative to
    /// it (`edit firewall` + `set <Tab>` lists the firewall sub-tree).
    pub fn set_context(&self, ctx: &[String]) {
        *self.context.borrow_mut() = ctx.to_vec();
    }

    /// Refresh the live instance names offered at the name + reference-value
    /// positions. Called from the configure loop after every command so new
    /// interfaces/rules/zones/filters/… become completable immediately.
    pub fn set_names(&self, names: DynNames) {
        *self.names.borrow_mut() = names;
    }
}

/// The commands the shell actually accepts, for first-word highlighting: the
/// completion table plus the two working aliases (`del`, `quit`). Retired Cisco
/// spellings (`no`/`do`/`end`) are deliberately absent — they render red.
fn is_known_command(word: &str) -> bool {
    COMMANDS.iter().any(|(k, _)| *k == word) || matches!(word, "del" | "quit")
}

/// A ghost hint that is displayed but never inserted: `completion()` returns
/// `None`, so right-arrow/End does nothing and a value placeholder like
/// `<A.B.C.D>` can never leak into the line (unlike the stock `String` hint).
pub struct ValueHint(String);
impl rustyline::hint::Hint for ValueHint {
    fn display(&self) -> &str {
        &self.0
    }
    fn completion(&self) -> Option<&str> {
        None
    }
}

impl Hinter for ConfigCompleter {
    type Hint = ValueHint;

    /// At a fresh word boundary (the line ends in a space) whose next token is a
    /// value position, show the `<…>` placeholder(s) as dimmed ghost text — so
    /// the box says *what to type* even where there is a single value and no
    /// keyword list to Tab through.
    fn hint(&self, line: &str, pos: usize, _ctx: &rustyline::Context<'_>) -> Option<ValueHint> {
        if pos != line.len() || !ui::enabled() || !line.ends_with(char::is_whitespace) {
            return None;
        }
        let before: Vec<&str> = line.split_whitespace().collect();
        if before.is_empty() {
            return None;
        }
        let ctx = self.context.borrow();
        let eff = effective_tokens(&before, &ctx);
        let eff_view: Vec<&str> = eff.iter().map(String::as_str).collect();
        let names = self.names.borrow();
        let hints: Vec<String> = dyn_candidates(&eff_view, &names)
            .into_iter()
            .map(|(k, _)| k)
            .filter(|k| is_placeholder(k))
            .collect();
        if hints.is_empty() {
            return None;
        }
        Some(ValueHint(ui::dim(&format!(" {}", hints.join(" | ")))))
    }
}

impl Highlighter for ConfigCompleter {
    /// Colour the first word once it is complete (a space follows it): bold green
    /// if it is a real command, bold red if not. The rest of the line is left
    /// untouched, and a half-typed command (no space yet) is not flagged.
    fn highlight<'l>(&self, line: &'l str, _pos: usize) -> Cow<'l, str> {
        if !ui::enabled() {
            return Cow::Borrowed(line);
        }
        let lead = line.len() - line.trim_start().len();
        let rest = &line[lead..];
        let Some(word_len) = rest.find(char::is_whitespace) else {
            return Cow::Borrowed(line); // first word not finished yet
        };
        let word = &rest[..word_len];
        let coloured = if is_known_command(word) {
            ui::green_bold(word)
        } else {
            ui::red_bold(word)
        };
        Cow::Owned(format!("{}{coloured}{}", &line[..lead], &rest[word_len..]))
    }

    /// Bold the prompt. rustyline measures the *plain* prompt passed to
    /// `readline` for its width maths, so wrapping it in ANSI here is safe — the
    /// `*` dirty-marker stays part of that plain prompt.
    fn highlight_prompt<'b, 's: 'b, 'p: 'b>(
        &'s self,
        prompt: &'p str,
        _default: bool,
    ) -> Cow<'b, str> {
        if ui::enabled() {
            Cow::Owned(ui::bold(prompt))
        } else {
            Cow::Borrowed(prompt)
        }
    }

    /// Re-highlight once the first word is complete (a space is present): cheap,
    /// and enough to catch the word flipping known↔unknown as it is edited.
    fn highlight_char(&self, line: &str, _pos: usize, forced: bool) -> bool {
        forced || (ui::enabled() && line.contains(char::is_whitespace))
    }
}
impl Validator for ConfigCompleter {}
impl Helper for ConfigCompleter {}

impl Completer for ConfigCompleter {
    type Candidate = Pair;

    fn complete(
        &self,
        line: &str,
        pos: usize,
        _ctx: &rustyline::Context<'_>,
    ) -> rustyline::Result<(usize, Vec<Pair>)> {
        let head = &line[..pos];
        // The word under the cursor (empty if the line ends in whitespace) and
        // the complete tokens before it.
        let (prefix, start) = match head.rfind(char::is_whitespace) {
            Some(i) => (&head[i + 1..], i + 1),
            None => (head, 0),
        };
        let before: Vec<&str> = head[..start].split_whitespace().collect();

        let ctx = self.context.borrow();
        let eff = effective_tokens(&before, &ctx);
        let eff_view: Vec<&str> = eff.iter().map(String::as_str).collect();
        let names = self.names.borrow();
        // Pure grammar everywhere: at the first token only the commands are
        // offered (a bare config path is not a command), deeper positions
        // complete the config tree.
        let all = dyn_candidates(&eff_view, &names);
        // Real keywords are prefix-filtered; `<…>` placeholders always show (and
        // insert nothing) — so a value position keeps hinting even mid-value.
        let matched = matches_for(&all, prefix);

        // Align the keyword column on VISIBLE width (the keywords carry no colour
        // yet), colour each piece, then pad each row out to the terminal width so
        // rustyline lists one candidate per line, vtysh-style, not a packed grid.
        let kw_w = matched.iter().map(|(kw, _, _)| kw.len()).max().unwrap_or(0);
        let row_w = term_width().saturating_sub(1);
        let matches = matched
            .iter()
            .map(|(kw, desc, repl)| {
                // Keyword column bold; a `<…>` placeholder italic+yellow; the
                // description column dimmed.
                let kw_col = if is_placeholder(kw) {
                    ui::italic(&ui::yellow(kw))
                } else {
                    ui::bold(kw)
                };
                // Compute the row's VISIBLE width from the plain pieces so the
                // padding is right despite the (zero-visible-width) colour codes.
                let (body, visible) = if desc.is_empty() {
                    (kw_col, kw.len())
                } else {
                    let gap = " ".repeat(kw_w.saturating_sub(kw.len()));
                    (
                        format!("{kw_col}{gap}  {}", ui::dim(desc)),
                        kw_w + 2 + desc.len(),
                    )
                };
                let pad = " ".repeat(row_w.saturating_sub(visible));
                Pair {
                    display: format!("{body}{pad}"),
                    replacement: repl.clone(),
                }
            })
            .collect();
        Ok((start, matches))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The help names the defaults the member really uses, for each mode.
    #[test]
    fn the_help_of_the_ha_timers_names_the_defaults_in_effect() {
        let help = |fields: &[Cand], name: &str| {
            let field = fields.iter().find(|(field, _)| *field == name);
            field.unwrap().1.to_string()
        };
        let per_mode = |witness, two_node| format!("default {witness}, two-node {two_node}");
        let lease = help(HA_FIELDS, "lease-ms");
        let expected = per_mode(crate::ha::LEASE_MS, crate::ha::TWO_NODE_LEASE_MS);
        assert!(lease.contains(&expected), "{lease}");
        let exchange = help(HA_FIELDS, "io-timeout-ms");
        let expected = per_mode(crate::ha::IO_MS, crate::ha::TWO_NODE_IO_MS);
        assert!(exchange.contains(&expected), "{exchange}");
        let granted = help(HA_WITNESS_FIELDS, "lease-ms");
        let expected = format!("default {}", crate::ha::LEASE_MS);
        assert!(granted.contains(&expected), "{granted}");
    }

    /// reconciliation: a commit whose only zoned link is a VLAN it creates
    /// must not restart the agent onto that link before it exists.
    #[test]
    fn launch_settings_wait_for_an_uplink_the_commit_still_has_to_create() {
        let next = Some(b"VELSTRA_IFACE=tenant0\n".to_vec());
        let running: Option<&[u8]> = Some(b"VELSTRA_IFACE=eth2\n");
        assert_eq!(
            launch_environment(next.clone(), running, false).as_deref(),
            running
        );
        assert_eq!(launch_environment(next.clone(), None, false), None);
        assert_eq!(launch_environment(next.clone(), running, true), next);
        // No zoned link at all: the settings go, as before.
        assert_eq!(launch_environment(None, running, false), None);
    }

    type ReloadHook = Box<dyn FnMut(&str, Option<&[u8]>, &[u8]) -> Result<()>>;
    type ReadyHook = Box<dyn FnMut(&str) -> Result<()>>;

    #[derive(Clone)]
    struct TestServiceControl {
        reload: std::rc::Rc<std::cell::RefCell<ReloadHook>>,
        ready: std::rc::Rc<std::cell::RefCell<ReadyHook>>,
        launch_changed: bool,
        restore_launch: std::rc::Rc<dyn Fn() -> Result<()>>,
    }

    impl TestServiceControl {
        fn new(
            reload: impl FnMut(&str, Option<&[u8]>, &[u8]) -> Result<()> + 'static,
            ready: impl FnMut(&str) -> Result<()> + 'static,
        ) -> Self {
            Self {
                reload: std::rc::Rc::new(std::cell::RefCell::new(Box::new(reload))),
                ready: std::rc::Rc::new(std::cell::RefCell::new(Box::new(ready))),
                launch_changed: false,
                restore_launch: std::rc::Rc::new(|| Ok(())),
            }
        }
    }

    impl ServiceControl for TestServiceControl {
        fn launch_changed(&self) -> bool {
            self.launch_changed
        }

        fn restore_launch(&self) -> Result<()> {
            (self.restore_launch)()
        }

        fn reload(&self, unit: &str, previous: Option<&[u8]>, next: &[u8]) -> Result<()> {
            self.reload.borrow_mut()(unit, previous, next)
        }

        fn ready(&self, unit: &str) -> Result<()> {
            self.ready.borrow_mut()(unit)
        }
    }

    struct ServiceTestDir(PathBuf);

    impl ServiceTestDir {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "sentinel-service-recovery-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn config(&self) -> PathBuf {
            self.0.join("compiled.toml")
        }
    }

    impl Drop for ServiceTestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn changed_launch_settings_force_reload_and_restore_before_the_old_daemon() {
        let dir = ServiceTestDir::new();
        let path = dir.config();
        std::fs::write(&path, b"unchanged-policy").unwrap();
        let restored = std::rc::Rc::new(std::cell::Cell::new(false));
        let observed = restored.clone();
        let mut calls = 0;
        let mut control = TestServiceControl::new(
            move |_, _, _| {
                calls += 1;
                if calls == 1 {
                    assert!(!observed.get());
                    anyhow::bail!("new interface could not start");
                }
                assert!(observed.get(), "old launch settings must precede recovery");
                Ok(())
            },
            |_| Ok(()),
        );
        control.launch_changed = true;
        let flag = restored.clone();
        control.restore_launch = std::rc::Rc::new(move || {
            flag.set(true);
            Ok(())
        });
        assert!(
            apply_service_with(
                &path,
                "velstra.service",
                b"unchanged-policy",
                Some(b"unchanged-policy"),
                control
            )
            .is_err()
        );
        assert!(restored.get());
        assert_eq!(std::fs::read(path).unwrap(), b"unchanged-policy");
    }

    #[test]
    fn first_failed_service_restores_launch_settings_even_without_a_previous_config() {
        let dir = ServiceTestDir::new();
        let restored = std::rc::Rc::new(std::cell::Cell::new(false));
        let flag = restored.clone();
        let mut control =
            TestServiceControl::new(|_, _, _| anyhow::bail!("startup failed"), |_| Ok(()));
        control.restore_launch = std::rc::Rc::new(move || {
            flag.set(true);
            Ok(())
        });
        assert!(
            apply_service_with(&dir.config(), "velstra.service", b"new", None, control).is_err()
        );
        assert!(restored.get());
        assert!(!dir.config().exists());
    }

    #[test]
    fn service_recovery_restore_and_snapshot_refuse_real_filesystem_errors() {
        let dir = ServiceTestDir::new();
        let path = dir.config();
        assert_eq!(read_previous_file(&path).unwrap(), None);
        restore_file(&path, None).unwrap();
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("owned-proof"), b"unchanged").unwrap();
        assert!(restore_file(&path, None).is_err());
        assert!(read_previous_file(&path).is_err());
        assert_eq!(
            std::fs::read(path.join("owned-proof")).unwrap(),
            b"unchanged"
        );
    }

    #[test]
    fn service_recovery_baseline_rejects_fifo_symlink_and_oversized_regular_file() {
        use std::os::unix::ffi::OsStrExt;
        let dir = ServiceTestDir::new();
        let fifo = dir.0.join("previous.fifo");
        let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: name is a valid terminated pathname in this owned fixture dir.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let started = std::time::Instant::now();
        assert!(
            read_previous_file(&fifo)
                .unwrap_err()
                .to_string()
                .contains("not a regular file")
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        assert!(
            fifo.exists(),
            "read refusal must not remove the original object"
        );

        let real = dir.0.join("real.toml");
        std::fs::write(&real, b"original").unwrap();
        let link = dir.0.join("linked.toml");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(read_previous_file(&link).is_err());
        assert!(link.is_symlink());
        assert_eq!(std::fs::read(&real).unwrap(), b"original");

        let oversized = dir.0.join("oversized.toml");
        std::fs::File::create(&oversized)
            .unwrap()
            .set_len(64 * 1024 * 1024 + 1)
            .unwrap();
        assert!(
            read_previous_file(&oversized)
                .unwrap_err()
                .to_string()
                .contains("64MiB limit")
        );
        assert_eq!(
            std::fs::metadata(&oversized).unwrap().len(),
            64 * 1024 * 1024 + 1
        );
        assert!(
            !dir.config().exists(),
            "baseline failure occurs without candidate publication"
        );
    }

    #[test]
    fn service_recovery_failed_candidate_restores_file_and_reloads_old_daemon() {
        let dir = ServiceTestDir::new();
        let path = dir.config();
        std::fs::write(&path, b"old").unwrap();
        let observed = path.clone();
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        let count = calls.clone();
        let control = TestServiceControl::new(
            move |_, previous, next| {
                count.set(count.get() + 1);
                assert_eq!(std::fs::read(&observed).unwrap(), next);
                match count.get() {
                    1 => {
                        assert_eq!(previous, Some(b"old".as_slice()));
                        assert_eq!(next, b"new");
                        Err(anyhow!("candidate rejected"))
                    }
                    2 => {
                        assert_eq!(previous, Some(b"new".as_slice()));
                        assert_eq!(next, b"old");
                        Ok(())
                    }
                    _ => panic!("candidate must never be retried"),
                }
            },
            |_| Ok(()),
        );
        let failure = apply_service_with(&path, "velstra.service", b"new", Some(b"old"), control)
            .err()
            .expect("recovered rejection remains an error");
        assert_eq!(calls.get(), 2);
        assert_eq!(std::fs::read(path).unwrap(), b"old");
        let message = unwind_err(Rollback::new(), failure, "firewall", []).to_string();
        assert!(message.contains("candidate rejected"), "{message}");
        assert!(
            message.contains("rolled back to the previous running config"),
            "{message}"
        );
        assert!(!message.contains("ROLLBACK INCOMPLETE"), "{message}");
    }

    #[test]
    fn unconfigured_dataplane_readiness_is_not_a_waiver_for_failed_services() {
        assert!(inactive_dataplane_ready(b"inactive\n"));
        for state in [
            b"active\n".as_slice(),
            b"failed\n",
            b"activating\n",
            b"deactivating\n",
            b"",
            b"inactive",
            b"unknown\n",
            b"inactive\nfailed\n",
        ] {
            assert!(!inactive_dataplane_ready(state));
        }
    }

    #[test]
    fn service_recovery_restore_write_fault_is_incomplete_and_earlier_stages_unwind() {
        let dir = ServiceTestDir::new();
        let path = dir.config();
        std::fs::write(&path, b"old").unwrap();
        let blocked_temp = path.with_extension("toml.tmp");
        let control = TestServiceControl::new(
            move |_, _, _| {
                // Real filesystem obstruction, independent of effective UID.
                std::fs::create_dir(&blocked_temp).unwrap();
                Err(anyhow!("candidate refused"))
            },
            |_| panic!("failed restore must not claim daemon readiness"),
        );
        let failure = apply_service_with(&path, "velstra.service", b"new", Some(b"old"), control)
            .err()
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        let earlier = std::rc::Rc::new(std::cell::Cell::new(false));
        let marker = earlier.clone();
        let mut rb = Rollback::new();
        rb.push("earlier stage", move || {
            marker.set(true);
            Ok(())
        });
        let message = unwind_err(rb, failure, "firewall", []).to_string();
        assert!(earlier.get());
        assert!(message.contains("ROLLBACK INCOMPLETE"), "{message}");
        assert!(
            message.contains("restoring previous compiled file"),
            "{message}"
        );
        assert!(
            !message.contains("rolled back to the previous running config"),
            "{message}"
        );
    }

    #[test]
    fn service_recovery_reload_or_readiness_failure_never_claims_clean_rollback() {
        for reload_fails in [true, false] {
            let dir = ServiceTestDir::new();
            let path = dir.config();
            std::fs::write(&path, b"old").unwrap();
            let mut count = 0;
            let control = TestServiceControl::new(
                move |_, _, _| {
                    count += 1;
                    if count == 1 {
                        Err(anyhow!("candidate rejected"))
                    } else if reload_fails {
                        Err(anyhow!("old daemon refused reload"))
                    } else {
                        Ok(())
                    }
                },
                |_| Err(anyhow!("dataplane configuration is not Ready")),
            );
            let failure =
                apply_service_with(&path, "velstra.service", b"new", Some(b"old"), control)
                    .err()
                    .unwrap();
            assert_eq!(std::fs::read(path).unwrap(), b"old");
            let message = unwind_err(Rollback::new(), failure, "firewall", []).to_string();
            assert!(message.contains("ROLLBACK INCOMPLETE"), "{message}");
            assert!(
                message.contains(if reload_fails {
                    "old daemon refused reload"
                } else {
                    "not Ready"
                }),
                "{message}"
            );
            assert!(
                !message.contains("rolled back to the previous running config"),
                "{message}"
            );
        }
    }

    #[test]
    fn service_recovery_without_baseline_removes_file_but_reports_unknown_daemon() {
        let dir = ServiceTestDir::new();
        let path = dir.config();
        let mut count = 0;
        let control = TestServiceControl::new(
            move |_, _, _| {
                count += 1;
                assert_eq!(count, 1);
                Err(anyhow!("candidate rejected"))
            },
            |_| panic!("no old configuration exists to verify"),
        );
        let failure = apply_service_with(&path, "velstra.service", b"new", None, control)
            .err()
            .unwrap();
        assert!(!path.exists());
        let message = unwind_err(Rollback::new(), failure, "firewall", []).to_string();
        assert!(message.contains("ROLLBACK INCOMPLETE"), "{message}");
        assert!(message.contains("daemon state is unknown"), "{message}");
    }

    #[test]
    fn service_recovery_same_bytes_failed_daemon_is_reloaded_not_skipped() {
        let dir = ServiceTestDir::new();
        let path = dir.config();
        std::fs::write(&path, b"same").unwrap();
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        let count = calls.clone();
        let mut probes = 0;
        let control = TestServiceControl::new(
            move |_, previous, next| {
                count.set(count.get() + 1);
                assert_eq!(previous, Some(b"same".as_slice()));
                assert_eq!(next, b"same");
                Ok(())
            },
            move |_| {
                probes += 1;
                if probes == 1 {
                    Err(anyhow!("active but Failed"))
                } else {
                    Ok(())
                }
            },
        );
        let _undo =
            apply_service_with(&path, "velstra.service", b"same", Some(b"same"), control).unwrap();
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn service_recovery_successful_stage_undo_propagates_reload_failure() {
        let dir = ServiceTestDir::new();
        let path = dir.config();
        std::fs::write(&path, b"old").unwrap();
        let mut count = 0;
        let control = TestServiceControl::new(
            move |_, _, _| {
                count += 1;
                if count == 1 {
                    Ok(())
                } else {
                    Err(anyhow!("undo refused"))
                }
            },
            |_| Ok(()),
        );
        let undo =
            apply_service_with(&path, "velstra.service", b"new", Some(b"old"), control).unwrap();
        let mut rb = Rollback::new();
        rb.push("firewall", undo);
        let message = unwind_err(rb, anyhow!("later stage refused"), "routing", []).to_string();
        assert_eq!(std::fs::read(path).unwrap(), b"old");
        assert!(message.contains("ROLLBACK INCOMPLETE"), "{message}");
        assert!(
            message.contains("reloading previous configuration for velstra.service"),
            "{message}"
        );
    }

    #[test]
    fn service_recovery_install_fault_retains_healthy_baseline_without_reload() {
        let dir = ServiceTestDir::new();
        let path = dir.config();
        std::fs::write(&path, b"old").unwrap();
        std::fs::create_dir(path.with_extension("toml.tmp")).unwrap();
        let control =
            TestServiceControl::new(|_, _, _| panic!("install failed before reload"), |_| Ok(()));
        let failure = apply_service_with(&path, "velstra.service", b"new", Some(b"old"), control)
            .err()
            .unwrap();
        let message = unwind_err(Rollback::new(), failure, "firewall", []).to_string();
        assert_eq!(std::fs::read(path).unwrap(), b"old");
        assert!(
            message.contains("rolled back to the previous running config"),
            "{message}"
        );
    }

    #[test]
    fn service_recovery_readiness_matches_boot_gate_and_only_retries_startup_socket() {
        for reply in [
            "no vrfs configured\n",
            "vrf table rd routes\nblue 100 - 2\n",
        ] {
            assert!(routing_ready_reply(reply));
        }
        for reply in [
            "",
            "ok",
            "error: unavailable",
            "vrf table rd routes unexpected",
        ] {
            assert!(!routing_ready_reply(reply));
        }
        for kind in [
            std::io::ErrorKind::NotFound,
            std::io::ErrorKind::ConnectionRefused,
        ] {
            assert!(readiness_socket_starting(&readiness_connect_error(
                std::io::Error::from(kind)
            )));
            assert!(
                !readiness_socket_starting(&anyhow::Error::new(std::io::Error::from(kind))),
                "missing systemctl/sudo must not be treated as a starting socket"
            );
        }
        assert!(!readiness_socket_starting(&anyhow!(
            "dataplane configuration is not Ready"
        )));
        assert!(!readiness_socket_starting(&anyhow::Error::new(
            std::io::Error::from(std::io::ErrorKind::TimedOut)
        )));
    }

    #[test]
    fn service_recovery_unknown_unit_is_refused_before_file_or_service_mutation() {
        let dir = ServiceTestDir::new();
        let path = dir.config();
        std::fs::write(&path, b"old").unwrap();
        let control = TestServiceControl::new(
            |_, _, _| panic!("unknown service must not be reloaded"),
            |_| panic!("unknown service must not borrow another service's probe"),
        );
        assert!(apply_service_with(&path, "other.service", b"new", Some(b"old"), control).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
        assert!(!path.with_extension("toml.tmp").exists());
    }

    #[test]
    fn service_recovery_typed_incomplete_error_is_sanitized_at_api_boundary() {
        let mut candidate =
            crate::config::Appliance::from_toml("[system]\nhostname = \"test\"\n").unwrap();
        candidate.system.config_sync.secret = Some("candidate-private".into());
        let mut previous = candidate.clone();
        previous.system.config_sync.secret = Some("previous-private".into());
        let failure = ServiceApplyFailure {
            cause: anyhow!("candidate-private rejected\nsecret = unknown-candidate-source"),
            recovery: ServiceRecovery::Incomplete(anyhow!(
                "previous-private failed\nsecret = unknown-previous-source"
            )),
        };
        let error = unwind_err(
            Rollback::new(),
            failure.into(),
            "firewall",
            [&candidate, &previous],
        );
        let message = format!("{error:#}");
        assert!(message.contains("ROLLBACK INCOMPLETE"), "{message}");
        for secret in [
            "candidate-private",
            "previous-private",
            "unknown-candidate-source",
            "unknown-previous-source",
        ] {
            assert!(!message.contains(secret), "{message}");
        }
        assert!(message.contains(crate::redact::REDACTED), "{message}");
    }

    #[test]
    fn service_recovery_noop_undo_rechecks_readiness_without_a_reload() {
        let dir = ServiceTestDir::new();
        let path = dir.config();
        std::fs::write(&path, b"same").unwrap();
        let mut probes = 0;
        let control = TestServiceControl::new(
            |_, _, _| panic!("unchanged healthy service needs no reload"),
            move |_| {
                probes += 1;
                if probes == 1 {
                    Ok(())
                } else {
                    Err(anyhow!("later daemon failure"))
                }
            },
        );
        let undo =
            apply_service_with(&path, "velstra.service", b"same", Some(b"same"), control).unwrap();
        assert!(undo().is_err(), "initial Ready is not permanent health");
    }

    #[test]
    fn service_recovery_restarts_wren_for_more_than_static_routes() {
        restore_compiled_service(
            "wren.service",
            Some(b"router-id = \"192.0.2.1\""),
            b"router-id = \"192.0.2.2\"",
            |_, _, _| panic!("a reload does not take every setting"),
            |unit| {
                assert_eq!(unit, "wren.service");
                Ok(())
            },
        )
        .unwrap();
        let error = restore_compiled_service(
            "wren.service",
            Some(b"new"),
            b"old",
            |_, _, _| panic!("a failed recovery restart must not fall back to reload"),
            |_| Err(anyhow!("recovery restart failed")),
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "recovery restart failed");
        restore_compiled_service(
            "velstra.service",
            Some(b"new"),
            b"old",
            |unit, installed, previous| {
                assert_eq!(unit, "velstra.service");
                assert_eq!(installed, Some(b"new".as_slice()));
                assert_eq!(previous, b"old");
                Ok(())
            },
            |_| panic!("dataplane retains its acknowledged reload protocol"),
        )
        .unwrap();
    }

    #[test]
    fn service_recovery_reloads_wren_when_only_static_routes_differ() {
        let new = b"[[static]]\nprefix = \"10.1.0.0/16\"\nvia = \"192.0.2.1\"\n";
        let restarts = std::cell::Cell::new(0);
        for (reload_works, expected) in [(true, 0), (false, 1)] {
            restarts.set(0);
            restore_compiled_service(
                "wren.service",
                Some(new),
                b"",
                |unit, installed, previous| {
                    assert_eq!(unit, "wren.service");
                    assert_eq!(installed, Some(new.as_slice()));
                    assert_eq!(previous, b"");
                    anyhow::ensure!(reload_works, "no answer");
                    Ok(())
                },
                |_| {
                    restarts.set(restarts.get() + 1);
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(restarts.get(), expected);
        }
    }

    #[test]
    fn service_recovery_leaves_a_restored_wren_alone() {
        let dir = ServiceTestDir::new();
        let path = dir.config();
        let recover = |is_restored: bool, is_same_network: bool, is_ready: bool| {
            std::fs::write(&path, b"old").unwrap();
            let restores = std::rc::Rc::new(std::cell::Cell::new(0));
            let counted = restores.clone();
            let control = TestServiceControl::new(
                move |_, installed, _| {
                    // Only a daemon that starts anew looks for its interfaces again.
                    assert_eq!(installed.is_none(), !is_same_network);
                    counted.set(counted.get() + 1);
                    Ok(())
                },
                move |_| {
                    anyhow::ensure!(is_ready, "no answer");
                    Ok(())
                },
            );
            let result = recover_routing(
                &path,
                "wren.service",
                b"new",
                Some(b"old"),
                &control,
                is_restored,
                is_same_network,
            );
            (restores.get(), result)
        };
        assert!(matches!(recover(true, true, true), (0, Ok(()))));
        assert!(matches!(recover(false, true, true), (1, Ok(()))));
        // An interface that OSPF needs was missing in between.
        assert!(matches!(recover(true, false, true), (1, Ok(()))));
        let (restores, result) = recover(true, true, false);
        assert_eq!(restores, 1);
        // This is what a rollback report shows of it.
        assert!(
            result
                .unwrap_err()
                .to_string()
                .starts_with("wren.service is not running")
        );
    }

    #[test]
    fn service_recovery_restarts_wren_on_another_network() {
        let new = b"[[static]]\nprefix = \"10.1.0.0/16\"\nvia = \"192.0.2.1\"\n";
        for (installed, expected) in [(Some(new.as_slice()), "reload"), (None, "restart")] {
            let done = std::cell::RefCell::new(Vec::new());
            let note = |what| {
                done.borrow_mut().push(what);
                Ok(())
            };
            restore_compiled_service(
                "wren.service",
                installed,
                b"",
                |_, _, _| note("reload"),
                |_| note("restart"),
            )
            .unwrap();
            assert_eq!(*done.borrow(), [expected]);
        }
    }

    #[test]
    fn only_routing_and_rules_leave_the_network_as_it_is() {
        const BASE: &str = r#"
[system]
hostname = "edge"
[[interface]]
name = "lan0"
zone = "lan"
address = "192.0.2.1/24"
"#;
        let parse = |text: &str| crate::config::Appliance::from_toml(text).unwrap();
        let base = parse(BASE);
        let route = "[[protocols.static]]\nprefix = \"10.1.0.0/16\"\nvia = \"192.0.2.9\"\n";
        let ospf = "[protocols.ospf]\ninterfaces = [\"lan0\"]\n";
        let rule = "[[rule]]\nname = \"web\"\nfrom = \"lan\"\naction = \"accept\"\n";
        for same in [route, ospf, rule] {
            let candidate = parse(&format!("{BASE}{same}"));
            assert!(is_same_network(&candidate, &base), "{same}");
            assert!(is_same_network(&base, &candidate), "{same}");
        }
        let vlan = "[[interface]]\nname = \"lan0.20\"\nparent = \"lan0\"\nvlan = 20\n";
        let vrf = "[[protocols.vrf]]\nname = \"blue\"\ntable = 100\n";
        for other in [
            format!("{BASE}{vlan}"),
            format!("{BASE}{vrf}"),
            format!("{BASE}{route}{vrf}"),
            BASE.replace("192.0.2.1/24", "192.0.2.2/24"),
        ] {
            assert!(!is_same_network(&parse(&other), &base), "{other}");
        }
    }

    #[test]
    fn service_recovery_readiness_process_deadline_and_output_limit_are_real() {
        let start = std::time::Instant::now();
        let mut stalled = std::process::Command::new("sh");
        stalled.args(["-c", "sleep 30 & wait"]);
        let error = readiness_process(&mut stalled, start + std::time::Duration::from_millis(100))
            .unwrap_err();
        assert!(error.to_string().contains("timed out"), "{error:#}");
        assert!(start.elapsed() < std::time::Duration::from_secs(3));
        let mut oversized = std::process::Command::new("sh");
        oversized.args(["-c", "yes readiness"]);
        let error = readiness_process(
            &mut oversized,
            std::time::Instant::now() + std::time::Duration::from_secs(3),
        )
        .unwrap_err();
        assert!(error.to_string().contains("output limit"), "{error:#}");
        let mut good = std::process::Command::new("sh");
        good.args(["-c", "printf ready"]);
        assert_eq!(
            readiness_process(
                &mut good,
                std::time::Instant::now() + std::time::Duration::from_secs(3)
            )
            .unwrap(),
            b"ready"
        );
    }

    #[test]
    fn service_recovery_readiness_socket_is_deadline_and_output_bounded() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;
        for mode in ["ready", "stall", "oversized"] {
            let dir = ServiceTestDir::new();
            let path = dir.0.join("probe.sock");
            let listener = UnixListener::bind(&path).unwrap();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0u8; 7];
                stream.read_exact(&mut request).unwrap();
                assert_eq!(&request, b"status\n");
                match mode {
                    "ready" => stream.write_all(b"Ready\n").unwrap(),
                    "stall" => std::thread::sleep(std::time::Duration::from_millis(200)),
                    _ => {
                        let _ = stream.write_all(&vec![b'x'; 70_000]);
                    }
                }
            });
            let timeout = if mode == "stall" { 50 } else { 1000 };
            let result = readiness_query(
                &path,
                "status",
                std::time::Instant::now() + std::time::Duration::from_millis(timeout),
            );
            match mode {
                "ready" => assert_eq!(result.unwrap(), "Ready\n"),
                "stall" => {
                    let error = result.unwrap_err();
                    assert!(error.to_string().contains("timed out"), "{error:#}");
                    assert!(readiness_pending(&error), "{error:#}");
                }
                _ => assert!(result.unwrap_err().to_string().contains("output limit")),
            }
            server.join().unwrap();
        }
    }

    /// On a CPU-starved host the probe itself can outlast its budget while the
    /// service is fine: a timed-out probe is pending, through any context. A
    /// unit that is not active, a reply that is not Ready, or a timeout from
    /// anything but the probe's own deadline is a failure.
    #[test]
    fn service_recovery_a_timed_out_probe_is_pending_and_a_real_failure_is_not() {
        let mut stalled = std::process::Command::new("sh");
        stalled.args(["-c", "sleep 30 & wait"]);
        let timed_out = readiness_process(
            &mut stalled,
            std::time::Instant::now() + std::time::Duration::from_millis(50),
        )
        .context("checking service active state")
        .unwrap_err();
        assert!(readiness_pending(&timed_out), "{timed_out:#}");
        assert!(
            format!("{timed_out:#}").contains("readiness probe timed out"),
            "{timed_out:#}"
        );
        // `systemctl is-active --quiet` exits 3 for an inactive or failed unit.
        let mut inactive = std::process::Command::new("sh");
        inactive.args(["-c", "exit 3"]);
        let failed = readiness_process(
            &mut inactive,
            std::time::Instant::now() + std::time::Duration::from_secs(3),
        )
        .context("checking service active state")
        .unwrap_err();
        assert!(!readiness_pending(&failed), "{failed:#}");
        for error in [
            anyhow!("dataplane configuration is not Ready"),
            anyhow!("routing control response is not ready"),
            anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::TimedOut)),
        ] {
            assert!(!readiness_pending(&error), "{error:#}");
        }
    }

    /// The sudo path carries each root verdict through one token, and a probe
    /// that timed out inside the privileged helper stays retryable.
    #[test]
    fn service_recovery_helper_tokens_keep_a_timed_out_probe_retryable() {
        let service = ReadinessService::Dataplane;
        let starting = readiness_connect_error(std::io::Error::from(std::io::ErrorKind::NotFound));
        let timed_out =
            anyhow::Error::from(ReadinessTimedOut).context("checking service active state");
        let cases = [
            (Ok(()), "ready", None),
            (Err(starting), "starting", Some(true)),
            (Err(timed_out), "timeout", Some(true)),
            (
                Err(anyhow!("dataplane configuration is not Ready")),
                "failed",
                Some(false),
            ),
        ];
        for (result, token, pending) in cases {
            assert_eq!(readiness_token(&result), token);
            let reply = readiness_reply(service, format!("{token}\n").as_bytes());
            match pending {
                None => reply.unwrap(),
                Some(pending) => {
                    let error = reply.unwrap_err();
                    assert_eq!(readiness_pending(&error), pending, "{token}: {error:#}");
                }
            }
        }
        let malformed = readiness_reply(service, b"Ready\n").unwrap_err();
        assert!(!readiness_pending(&malformed), "{malformed:#}");
    }

    /// A commit's readiness wait asks again after a timed-out probe and notes
    /// each such retry, fails at once on a real failure, and still fails closed
    /// once its window has passed.
    #[test]
    fn service_recovery_wait_retries_a_timed_out_probe_and_still_fails_closed() {
        let mut answers = vec![
            Err(anyhow::Error::from(ReadinessTimedOut).context("checking service active state")),
            Err(anyhow::Error::from(ReadinessTimedOut)),
            Err(readiness_connect_error(std::io::Error::from(
                std::io::ErrorKind::ConnectionRefused,
            ))),
            Ok(()),
        ]
        .into_iter();
        let mut asked = 0;
        let mut notes = Vec::new();
        wait_until_ready(
            "velstra.service",
            || {
                asked += 1;
                answers.next().unwrap()
            },
            agent_start::for_service(std::time::Duration::from_secs(5)),
            |line| notes.push(line.to_string()),
        )
        .unwrap();
        assert_eq!(asked, 4);
        // One line per retry after a timeout. A socket that is not listening
        // yet is ordinary start-up, retried without a line.
        assert_eq!(notes.len(), 2, "{notes:?}");
        for (line, attempt) in notes.iter().zip([2, 3]) {
            let prefix =
                format!("velstra.service readiness probe timed out, retrying (attempt {attempt}, ");
            assert!(
                line.starts_with(&prefix) && line.ends_with(" s left)"),
                "{line}"
            );
        }

        let mut asked = 0;
        let mut notes = Vec::new();
        let error = wait_until_ready(
            "velstra.service",
            || {
                asked += 1;
                Err(anyhow!("dataplane configuration is not Ready"))
            },
            agent_start::for_service(std::time::Duration::from_secs(5)),
            |line| notes.push(line.to_string()),
        )
        .unwrap_err();
        assert_eq!(asked, 1, "a real failure must not be retried: {error:#}");
        assert!(notes.is_empty(), "{notes:?}");

        let window = std::time::Duration::from_millis(200);
        let start = std::time::Instant::now();
        let mut asked = 0;
        let mut notes = Vec::new();
        let error = wait_until_ready(
            "wren.service",
            || {
                asked += 1;
                Err(anyhow::Error::from(ReadinessTimedOut))
            },
            agent_start::for_service(window),
            |line| notes.push(line.to_string()),
        )
        .unwrap_err();
        let elapsed = start.elapsed();
        assert!(
            elapsed >= window && elapsed < std::time::Duration::from_secs(2),
            "{elapsed:?}"
        );
        assert!(asked > 1, "asked {asked} times");
        assert!(
            format!("{error:#}").contains("readiness probe timed out"),
            "{error:#}"
        );
        // Every retry is noted; the last probe, after the window, is the error.
        assert_eq!(notes.len(), asked - 1, "{notes:?}");
        assert!(
            notes.iter().all(|line| line.starts_with("wren.service ")),
            "{notes:?}"
        );
    }

    /// A restarted agent opens its socket only once its programs are loaded. As
    /// long as it is the same process, a commit waits beyond the window.
    #[test]
    fn service_recovery_waits_for_an_agent_that_is_still_loading() {
        let window = std::time::Duration::from_millis(100);
        let limit = std::time::Duration::from_millis(1500);
        let starting = || {
            Err(readiness_connect_error(std::io::Error::from(
                std::io::ErrorKind::ConnectionRefused,
            )))
        };
        let run = |later: fn(Option<agent_start::Process>) -> Option<agent_start::Process>,
                   answer: &dyn Fn(std::time::Duration) -> Result<()>| {
            let agent = agent_start::Process::fresh(812, 0);
            let mut looks = [agent].into_iter();
            let look = || looks.next().unwrap_or_else(|| later(agent));
            let start = std::time::Instant::now();
            let wait = agent_start::Wait::new(window, limit, look);
            let probe = || answer(start.elapsed());
            let result = wait_until_ready("velstra.service", probe, wait, |_| {});
            (result, start.elapsed())
        };
        type Agent = Option<agent_start::Process>;
        let same = |agent: Agent| agent;
        let dead = |_: Agent| None;
        let again = |_: Agent| agent_start::Process::fresh(813, 1);

        let loaded = window * 4;
        let (slow, elapsed) = run(same, &|at| if at < loaded { starting() } else { Ok(()) });
        slow.unwrap();
        assert!(elapsed >= loaded && elapsed < limit, "{elapsed:?}");

        // Dead, or a crash loop that systemd has started once more: the window.
        for later in [dead, again] {
            let (gone, elapsed) = run(later, &|_| starting());
            let error = format!("{:#}", gone.unwrap_err());
            assert!(error.contains("not listening yet"), "{error}");
            assert!(elapsed >= window && elapsed < limit, "{elapsed:?}");
        }
        // Between two tries of a crash loop the unit is not active: at once,
        // also when that happens during the longer wait.
        let (failed, elapsed) = run(same, &|at| {
            if at < window * 2 {
                starting()
            } else {
                Err(anyhow!("readiness command failed"))
            }
        });
        assert!(failed.is_err() && elapsed < limit, "{elapsed:?}");

        let (endless, elapsed) = run(same, &|_| starting());
        let error = format!("{:#}", endless.unwrap_err());
        assert!(elapsed >= limit, "{elapsed:?}");
        assert!(
            error.starts_with("the firewall agent has run for more than"),
            "{error}"
        );
    }

    #[test]
    fn reload_diagnostic_preserves_root_cause_and_clean_rollback() {
        let cause = anyhow!("interface IPv4 inventory no longer matches the prepared policy")
            .context("error: applying configuration")
            .context("reloading velstra.service");
        let error = unwind_err(Rollback::new(), cause, "firewall", []);
        let message = apply_error_message(&error, []);
        assert!(message.contains("reloading velstra.service"), "{message}");
        assert!(
            message.contains("error: applying configuration"),
            "{message}"
        );
        assert!(
            message.contains("interface IPv4 inventory no longer matches the prepared policy"),
            "{message}"
        );
        assert!(
            message.ends_with("rolled back to the previous running config"),
            "{message}"
        );
        assert!(!message.contains("ROLLBACK INCOMPLETE"), "{message}");
    }

    #[test]
    fn reload_diagnostic_preserves_failure_and_incomplete_rollback() {
        let mut rb = Rollback::new();
        rb.push("routing", || {
            Err(anyhow!("connection refused").context("reloading wren.service"))
        });
        let error = unwind_err(
            rb,
            anyhow!("candidate map insertion failed").context("reloading velstra.service"),
            "firewall",
            [],
        );
        let message = apply_error_message(&error, []);
        assert!(
            message.contains("candidate map insertion failed"),
            "{message}"
        );
        assert!(
            message.contains("routing (reloading wren.service)"),
            "{message}"
        );
        assert!(message.contains("ROLLBACK INCOMPLETE"), "{message}");
        assert!(
            !message.contains("rolled back to the previous running config"),
            "{message}"
        );
    }

    #[test]
    fn reload_diagnostic_omits_parser_source_and_scrubs_old_and_new_credentials() {
        let mut candidate =
            crate::config::Appliance::from_toml("[system]\nhostname = \"test\"\n").unwrap();
        candidate.system.config_sync.secret = Some("new-credential\\with\"quotes".into());
        let mut previous = candidate.clone();
        previous.system.config_sync.secret = Some("old-credential".into());
        let new = candidate.system.config_sync.secret.as_ref().unwrap();
        let cause = anyhow!("TOML parse error at line 2, column 1\n2 | secret = \"unrecognised-source-credential\"\n  | invalid value")
            .context(format!("peer refused {new:?} and old-credential"))
            .context("reloading velstra.service");
        let error = unwind_err(Rollback::new(), cause, "firewall", [&candidate, &previous]);
        // The API renders the returned error directly, without the CLI helper.
        let message = format!("{error:#}");
        assert!(
            message.contains("TOML parse error at line 2, column 1"),
            "{message}"
        );
        assert!(
            message.contains("additional diagnostic lines omitted"),
            "{message}"
        );
        for forbidden in [
            new.as_str(),
            "old-credential",
            "unrecognised-source-credential",
            "secret =",
        ] {
            assert!(!message.contains(forbidden), "{message}");
        }
        assert!(!message.contains(&format!("{new:?}")), "{message}");
        assert!(message.contains(crate::redact::REDACTED), "{message}");
        assert!(
            message.ends_with("rolled back to the previous running config"),
            "{message}"
        );
    }

    #[test]
    fn reload_diagnostic_escapes_terminal_controls_before_api_return() {
        let error = unwind_err(
            Rollback::new(),
            anyhow!("reload refused: \u{1b}[2Jpolicy\tinvalid\u{7}")
                .context("reloading velstra.service"),
            "firewall",
            [],
        );
        let message = format!("{error:#}");
        assert!(message.contains("reloading velstra.service"), "{message}");
        assert!(
            message.contains("\\u{1b}[2Jpolicy\\tinvalid\\u{7}"),
            "{message}"
        );
        assert!(
            message.chars().all(|c| !c.is_control() || c == '\n'),
            "{message:?}"
        );
    }

    #[test]
    fn reload_diagnostic_scrubs_multiline_credential_before_omitting_lines() {
        let mut candidate =
            crate::config::Appliance::from_toml("[system]\nhostname = \"test\"\n").unwrap();
        candidate.system.config_sync.secret = Some("secret-first-line\nsecret-second-line".into());
        let error = unwind_err(
            Rollback::new(),
            anyhow!("peer rejected secret-first-line\nsecret-second-line\nsource excerpt")
                .context("reloading velstra.service"),
            "firewall",
            [&candidate],
        );
        let message = format!("{error:#}");
        assert!(message.contains(crate::redact::REDACTED), "{message}");
        assert!(!message.contains("secret-first-line"), "{message}");
        assert!(!message.contains("secret-second-line"), "{message}");
        assert!(!message.contains("source excerpt"), "{message}");
        assert!(
            message.contains("additional diagnostic lines omitted"),
            "{message}"
        );
    }

    #[test]
    fn reload_diagnostic_omits_incomplete_rollback_source_excerpts() {
        let mut previous =
            crate::config::Appliance::from_toml("[system]\nhostname = \"test\"\n").unwrap();
        previous.system.config_sync.secret = Some("old-secret-first\nold-secret-second".into());
        let mut rb = Rollback::new();
        rb.push("routing", || {
            Err(anyhow!(
                "reload refused old-secret-first\nold-secret-second\nsecret = unknown-source-credential"
            ))
        });
        let error = unwind_err(rb, anyhow!("candidate refused"), "hostname", [&previous]);
        let message = format!("{error:#}");
        assert!(message.contains("ROLLBACK INCOMPLETE"), "{message}");
        assert!(message.contains("routing (reload refused"), "{message}");
        assert!(message.contains(crate::redact::REDACTED), "{message}");
        for forbidden in [
            "old-secret-first",
            "old-secret-second",
            "unknown-source-credential",
            "secret =",
        ] {
            assert!(!message.contains(forbidden), "{message}");
        }
    }

    #[test]
    fn reload_diagnostic_short_secret_redaction_is_bounded_and_idempotent() {
        let secrets: Vec<_> = ["_", "a", "c", "d", "e", "r", "t", "é"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let text = "error: update refused é __redacted__";
        let once = scrub_diagnostic_secrets(text, &secrets);
        assert!(once.len() <= text.len() * crate::redact::REDACTED.len());
        assert_eq!(scrub_diagnostic_secrets(&once, &secrets), once);
        let unmasked = once.replace(crate::redact::REDACTED, "");
        for secret in secrets {
            assert!(!unmasked.contains(&secret), "{once}");
        }
    }

    #[test]
    fn reload_diagnostic_scrubs_complete_overlapping_and_marker_prefixed_secrets() {
        let secrets = ["__redacted__private-suffix", "abcdef", "abc", "_", ""].map(str::to_string);
        let once = scrub_diagnostic_secrets(
            "rejected __redacted__private-suffix and abcdef; existing __redacted__",
            &secrets,
        );
        assert_eq!(
            once,
            "rejected __redacted__ and __redacted__; existing __redacted__"
        );
        assert_eq!(scrub_diagnostic_secrets(&once, &secrets), once);
    }

    /// The keywords offered for a context (drops the descriptions).
    fn kw(tokens: &[&str]) -> Vec<&'static str> {
        candidates(tokens).iter().map(|(k, _)| *k).collect()
    }

    #[test]
    fn operational_firewall_completion_exposes_capacity_and_existing_views() {
        let offered = kw(&["run", "show", "firewall"]);
        for command in [
            "capacity",
            "states",
            "counters",
            "events",
            "statistics",
            "zones",
        ] {
            assert!(offered.contains(&command), "missing {command}: {offered:?}");
        }
        assert!(kw(&["run", "show", "firewall", "capacity"]).is_empty());
    }

    /// A successful reconcile with every covered stage restored is a TRUE
    /// rollback — the box is back at last-good — and the report must say so
    /// rather than the old mixed-state hedge. It still names the cause (so a bad
    /// value can be found) and is honest that services blipped on the way back.
    #[test]
    fn a_clean_reconcile_reports_a_true_rollback() {
        let msg = format!(
            "{:#}",
            mixed_or_rolled_message(&anyhow!("sshd refused the new port"), &Ok(()), Vec::new())
        );
        assert!(msg.contains("ROLLED BACK to the last-good"), "{msg}");
        assert!(msg.contains("sshd refused the new port"), "{msg}");
        // Not the mixed-state language — this is the case that used to lie.
        assert!(!msg.contains("MIXED STATE"), "{msg}");
        // Honest about the one thing a reconcile does not undo: the blip.
        assert!(msg.contains("blipped"), "{msg}");
    }

    /// The reconcile succeeded but a firewall/routing/hostname undo did not:
    /// still a rollback of the broad apply, but the operator is told exactly
    /// which stage is left to re-check — not a bare success.
    #[test]
    fn a_reconcile_with_a_stuck_stage_names_the_stage() {
        let msg = format!(
            "{:#}",
            mixed_or_rolled_message(
                &anyhow!("ipsec load failed"),
                &Ok(()),
                vec!["routing (wren reload failed)".to_string()],
            )
        );
        assert!(msg.contains("rolled back to the last-good"), "{msg}");
        assert!(msg.contains("did not fully complete"), "{msg}");
        assert!(msg.contains("routing (wren reload failed)"), "{msg}");
        assert!(!msg.contains("ROLLED BACK"), "{msg}");
    }

    /// When the reconcile ITSELF fails there is no honest rollback to claim: the
    /// box may be part-new, part-old. The report must say MIXED STATE, name both
    /// the original cause and the reconcile failure, and point at recovery.
    #[test]
    fn a_failed_reconcile_reports_an_honest_mixed_state() {
        let msg = format!(
            "{:#}",
            mixed_or_rolled_message(
                &anyhow!("ipsec load failed"),
                &Err(anyhow!("networkd would not restart")),
                Vec::new(),
            )
        );
        assert!(msg.contains("MIXED STATE"), "{msg}");
        assert!(msg.contains("ipsec load failed"), "{msg}");
        assert!(msg.contains("networkd would not restart"), "{msg}");
        assert!(
            msg.contains("firewall, routing and hostname changes were rolled back"),
            "{msg}"
        );
        assert!(msg.contains("rollback"), "{msg}");
    }

    /// The rollback stack unwinds in reverse and reports exactly the steps whose
    /// own undo failed — the failure list `mixed_or_rolled_message` reads to
    /// decide whether the covered stages are truly restored.
    #[test]
    fn the_rollback_stack_unwinds_in_reverse_and_reports_failures() {
        use std::cell::RefCell;
        use std::rc::Rc;
        let order = Rc::new(RefCell::new(Vec::<&'static str>::new()));
        let mut rb = Rollback::new();
        let (o1, o2, o3) = (order.clone(), order.clone(), order.clone());
        rb.push("firewall", move || {
            o1.borrow_mut().push("firewall");
            Ok(())
        });
        rb.push("routing", move || {
            o2.borrow_mut().push("routing");
            anyhow::bail!("wren would not reload")
        });
        rb.push("hostname", move || {
            o3.borrow_mut().push("hostname");
            Ok(())
        });
        let failures = rb.unwind();
        // Reverse of push order.
        assert_eq!(*order.borrow(), ["hostname", "routing", "firewall"]);
        // Only the failing step is reported, with its cause.
        assert_eq!(failures.len(), 1);
        assert!(failures[0].contains("routing"), "{:?}", failures);
        assert!(
            failures[0].contains("wren would not reload"),
            "{:?}",
            failures
        );
    }

    /// Being offered at a level is half of it; the other half is that the branch
    /// leads somewhere. A node that completes and then goes silent tells an
    /// operator the tree ends there, which is how a setting stays unfound.
    #[test]
    fn a_firewall_branch_leads_somewhere() {
        // The port itself is a number, so nothing is offered in between — but
        // what a protected port can be told has to be discoverable.
        assert_eq!(kw(&["set", "firewall", "syn-protect", "443"]), ["mss"]);
        assert_eq!(kw(&["delete", "firewall", "syn-protect", "443"]), ["mss"]);
    }

    fn words(line: &str) -> Vec<String> {
        split_line(line).unwrap()
    }

    #[test]
    fn a_control_character_is_never_part_of_a_word() {
        // CTRL-08: the CR a quoted value used to keep was a line break to
        // systemd, and a second directive in the unit the value reached.
        for line in [
            "set services snmp location \"rack\r4\"",
            "set services snmp location \"rack\n4\"",
            "set services snmp location \"rack\\\r4\"",
            "set services snmp location rack\u{0}4",
            "set services snmp location rack\u{1b}4",
            "set services snmp location \"rack\u{2028}4\"",
            "set services snmp location \"rack\t4\"",
        ] {
            let error = split_line(line).expect_err(line);
            assert!(error.to_string().contains("control character"), "{error}");
        }
        // Outside a word a tab or a CRLF's CR still only separates.
        assert_eq!(words("set\ta b\r"), ["set", "a", "b"]);
    }

    #[test]
    fn a_quoted_value_keeps_its_spaces_and_loses_its_quotes() {
        // Every free-text field — a certificate subject, a description, a portal
        // message — was unreachable before this: the words arrived separately and
        // the quotes ended up inside the value.
        assert_eq!(
            words(r#"set pki ca house common-name "Velstra Test CA""#),
            [
                "set",
                "pki",
                "ca",
                "house",
                "common-name",
                "Velstra Test CA"
            ]
        );
        // A quote inside a quoted value, and an empty value.
        assert_eq!(
            words(r#"set x y "a \"b\" c""#),
            ["set", "x", "y", r#"a "b" c"#]
        );
        // A quote that does NOT begin a word is an ordinary character. This is
        // the whole compatibility rule: a Suricata rule reads
        // `msg:"velstra ids echo request";` and every word of it has to arrive
        // exactly as written, quotes included, or the rule that gets loaded is
        // not the rule that was typed.
        assert_eq!(
            words(
                r#"set services ids rule alert icmp any any -> any any (msg:"an echo"; itype:8;)"#
            ),
            [
                "set",
                "services",
                "ids",
                "rule",
                "alert",
                "icmp",
                "any",
                "any",
                "->",
                "any",
                "any",
                r#"(msg:"an"#,
                r#"echo";"#,
                "itype:8;)"
            ]
        );
        assert_eq!(words(r#"set x y """#), ["set", "x", "y", ""]);
        // Unquoted behaviour is unchanged, comment rule included.
        assert_eq!(words("  set  a   b  "), ["set", "a", "b"]);
        assert_eq!(words("set a b # why"), ["set", "a", "b"]);
        assert_eq!(
            words("set system login bob password corr#ect"),
            ["set", "system", "login", "bob", "password", "corr#ect"]
        );
        // A `#` inside quotes is text, not a comment.
        assert_eq!(words(r#"set x y "a # b""#), ["set", "x", "y", "a # b"]);
        assert_eq!(words("# whole line"), Vec::<String>::new());
        assert_eq!(words(""), Vec::<String>::new());
    }

    #[test]
    fn a_comment_ends_a_line_but_a_hash_inside_a_word_does_not() {
        // The shell's rule, and the reason for it: the documentation and the
        // saved `.cli` files both carry `#` explanations, and a block pasted
        // from either must not fail on its own header — while a password
        // containing `#` has to survive intact.
        fn strip(line: &str) -> Vec<&str> {
            line.split_whitespace()
                .take_while(|w| !w.starts_with('#'))
                .collect()
        }
        assert_eq!(strip("# a whole-line comment"), Vec::<&str>::new());
        assert_eq!(strip("   # indented too"), Vec::<&str>::new());
        assert_eq!(
            strip("set system hostname fw   # the rack label"),
            ["set", "system", "hostname", "fw"]
        );
        // A `#` inside a word is part of the word.
        assert_eq!(
            strip("set system login bob password corr#ect"),
            ["set", "system", "login", "bob", "password", "corr#ect"]
        );
        assert_eq!(strip(""), Vec::<&str>::new());
    }

    #[test]
    fn completion_grammar_is_context_aware() {
        assert_eq!(
            kw(&[]),
            [
                "set",
                "delete",
                "show",
                "edit",
                "up",
                "top",
                "run",
                "compare",
                "commit",
                "commit-confirm",
                "confirm",
                "save",
                "rollback",
                "discard",
                "exit",
                "help"
            ]
        );
        assert_eq!(
            kw(&["set"]),
            [
                "system",
                "interface",
                "firewall",
                "nat",
                "load-balancer",
                "protocols",
                "services",
                "multiwan",
                "vpn",
                "pki",
                "policy",
                "evpn",
                "update",
                "fabric",
                "fleet"
            ]
        );
        assert_eq!(
            kw(&["set", "system"]),
            [
                "ha",
                "ha-witness",
                "hostname",
                "keyboard",
                "locale",
                "timezone",
                "console",
                "commit-revisions",
                "sysctl",
                "login",
                "group",
                "config-sync",
                "conntrack-sync"
            ]
        );
        assert_eq!(
            kw(&["set", "system", "config-sync"]),
            ["peer", "secret", "peer-fingerprint"]
        );
        assert_eq!(
            kw(&["set", "system", "conntrack-sync"]),
            ["listen", "peer", "interval"]
        );
        assert_eq!(
            kw(&["set", "interface", "wan0"]),
            [
                "description",
                "disabled",
                "zone",
                "address",
                "address6",
                "ingress-limit",
                "port-security",
                "pd-from",
                "pd-subnet",
                "parent",
                "vlan",
                "vlan-protocol",
                "macvlan-mode",
                "macsec-key",
                "macsec-peer",
                "dhcp-server",
                "router-advert",
                "type",
                "local",
                "remote",
                "key",
                "ttl",
                "member",
                "bond-mode",
                "vlan-aware",
                "vlan-tagged",
                "vlan-untagged",
                "mtu",
                "mss",
                "hw-id",
                "offload",
                "mac",
                "qos",
                "mirror-ingress",
                "mirror-egress",
                "vti-key",
                "wireless",
                "wwan",
                "ethernet",
                "bridge",
                "bridge-port",
                "bond",
                "ip",
                "ipv6",
                "dhcp",
                "dhcpv6",
                "pppoe"
            ]
        );
        // WireGuard tunnel config is discoverable under `vpn wireguard`.
        assert_eq!(
            kw(&["set", "vpn", "wireguard", "wg0"]),
            ["private-key", "listen-port", "peer"]
        );
        assert_eq!(
            kw(&["set", "vpn", "wireguard", "wg0", "peer", "PUBKEY"]),
            ["allowed-ips", "endpoint", "keepalive", "preshared-key"]
        );
        // The QoS sub-tree of an interface is discoverable.
        assert_eq!(
            kw(&["set", "interface", "wan0", "qos"]),
            [
                "discipline",
                "bandwidth",
                "rtt",
                "nat",
                "ack-filter",
                "diffserv",
                "target",
                "interval",
                "limit"
            ]
        );
        assert_eq!(
            kw(&["set", "interface", "wan0", "qos", "discipline"]),
            ["cake", "fq_codel"]
        );
        // The DHCP-server sub-tree of an interface is discoverable.
        assert_eq!(
            kw(&["set", "interface", "lan0", "dhcp-server"]),
            [
                "enable",
                "disable",
                "pool-offset",
                "pool-size",
                "dns",
                "lease-time",
                "default-router",
                "domain",
                "static-mapping"
            ]
        );
        // A per-reservation sub-context (mac / ip) is discoverable.
        assert_eq!(
            kw(&[
                "set",
                "interface",
                "lan0",
                "dhcp-server",
                "static-mapping",
                "printer"
            ]),
            ["mac", "ip"]
        );
        // The router-advert sub-tree of an interface is discoverable too.
        assert_eq!(
            kw(&["set", "interface", "lan0", "router-advert"]),
            [
                "enable",
                "disable",
                "prefix",
                "dns",
                "managed",
                "other-config",
                "router-lifetime",
                "dhcp6-pool"
            ]
        );
        // The stateful-DHCPv6 pool sub-tree offers its start/end/lease fields.
        assert_eq!(
            kw(&["set", "interface", "lan0", "router-advert", "dhcp6-pool"]),
            ["start", "end", "lease-time"]
        );
        // The PPPoE-client sub-tree of an interface is discoverable.
        assert_eq!(
            kw(&["set", "interface", "ppp0", "pppoe"]),
            ["username", "password", "service-name", "ac-name", "mru"]
        );
        // WireGuard keys/peers moved to `vpn wireguard` — the interface no
        // longer offers them (asserted via the exact IFACE_FIELDS list above).
        // The firewall sub-tree is discoverable level by level (NAT is separate).
        assert_eq!(
            kw(&["set", "firewall"]),
            ["global", "zone", "rule", "group", "syn-protect"]
        );
        // The group sub-tree: alias kinds and their member fields.
        assert_eq!(
            kw(&["set", "firewall", "group"]),
            [
                "address-group",
                "port-group",
                "interface-group",
                "mac-group",
                "user-group",
                "feed-group",
                "domain-group"
            ]
        );
        assert_eq!(
            kw(&["set", "firewall", "group", "address-group", "mgmt"]),
            ["address"]
        );
        assert_eq!(
            kw(&["set", "firewall", "group", "port-group", "web"]),
            ["port"]
        );
        assert_eq!(
            kw(&["set", "firewall", "global"]),
            [
                "conntrack",
                "stateful",
                "block-icmp",
                "default-action",
                "log",
                "fail-closed",
                "source-validation",
                "geoip-block",
                "block"
            ]
        );
        assert_eq!(
            kw(&["set", "firewall", "global", "stateful"]),
            ["true", "false"]
        );
        assert_eq!(
            kw(&["set", "firewall", "global", "fail-closed"]),
            ["true", "false"]
        );
        assert_eq!(
            kw(&["set", "firewall", "global", "default-action"]),
            ["accept", "drop", "reject"]
        );
        assert_eq!(
            kw(&["set", "firewall", "zone", "wan"]),
            [
                "local",
                "description",
                "stateful",
                "block-icmp",
                "default-action",
                "log",
                "source-validation",
                "geoip-block",
                "block"
            ]
        );
        assert_eq!(
            kw(&["set", "firewall", "zone", "wan", "block-icmp"]),
            ["true", "false"]
        );
        assert_eq!(
            kw(&["set", "firewall", "rule", "web"]),
            [
                "description",
                "disabled",
                "from",
                "to",
                "action",
                "proto",
                "port",
                "icmp-type",
                "source-mac-group",
                "interface-group",
                "family",
                "direction",
                "log",
                "source",
                "source-group",
                "destination",
                "destination-group",
                "limit",
                "burst",
                "port-group",
                "schedule"
            ]
        );
        assert_eq!(
            kw(&["set", "firewall", "rule", "web", "schedule"]),
            ["days", "start", "end"]
        );
        assert_eq!(
            kw(&["set", "firewall", "rule", "web", "log"]),
            ["true", "false"]
        );
        assert_eq!(
            kw(&["set", "firewall", "rule", "web", "action"]),
            ["accept", "drop", "reject"]
        );
        assert_eq!(
            kw(&["set", "firewall", "rule", "web", "proto"]),
            [
                "tcp", "udp", "tcp_udp", "icmp", "icmpv6", "vrrp", "esp", "ah", "gre", "ospf",
                "pim"
            ]
        );
        // The nat sub-tree: source (masquerade) + destination (port-forward) +
        // nat64 + npt66 (NPTv6).
        assert_eq!(
            kw(&["set", "nat"]),
            ["source", "destination", "nat64", "npt66"]
        );
        assert_eq!(
            kw(&["set", "nat", "npt66", "v6-npt"]),
            ["interface", "internal", "external", "description"]
        );
        assert_eq!(
            kw(&["set", "nat", "nat64"]),
            ["enabled", "prefix", "pool", "interface", "dns64"]
        );
        assert_eq!(
            kw(&["set", "nat", "source", "wan-masq"]),
            [
                "to",
                "zone",
                "cgnat-block-size",
                "cgnat-base-port",
                "description",
                "disabled"
            ]
        );
        assert_eq!(
            kw(&["set", "nat", "destination", "web"]),
            [
                "zone",
                "proto",
                "port",
                "to",
                "hairpin",
                "description",
                "disabled"
            ]
        );
        assert_eq!(
            kw(&["set", "nat", "destination", "web", "proto"]),
            ["tcp", "udp"]
        );
        // The box-services sub-tree is discoverable level by level — and because
        // contexts derive from these tables, each new leaf is an enterable context.
        assert_eq!(
            kw(&["set", "services"]),
            [
                "dns",
                "ntp",
                "lldp",
                "snmp",
                "ssh",
                "web",
                "mdns",
                "dyndns",
                "dhcp-relay",
                "pppoe-server",
                "reverse-proxy",
                "broadcast-relay",
                "portal",
                "port-mapping",
                "syslog",
                "alerts",
                "flow-export",
                "ids"
            ]
        );
        assert_eq!(
            kw(&["set", "services", "ids"]),
            [
                "interface",
                "home-net",
                "rule",
                "ruleset",
                "block-on-alert",
                "block-severity",
                "block-duration",
                "never-block",
                "sni-block"
            ]
        );
        assert_eq!(
            kw(&["set", "services", "ids", "block-on-alert"]),
            ["true", "false"]
        );
        assert_eq!(kw(&["set", "services", "syslog"]), ["target"]);
        assert_eq!(
            kw(&["set", "services", "syslog", "target", "10.0.0.9"]),
            ["port", "proto", "level", "facility"]
        );
        assert_eq!(
            kw(&["set", "services", "syslog", "target", "10.0.0.9", "proto"]),
            ["udp", "tcp"]
        );
        assert_eq!(
            kw(&["set", "services", "ssh"]),
            [
                "enable",
                "port",
                "listen-address",
                "password-authentication",
                "loglevel"
            ]
        );
        assert_eq!(kw(&["set", "services", "ssh", "enable"]), ["true", "false"]);
        assert_eq!(
            kw(&["set", "system", "login", "ops"]),
            ["ssh-key", "password", "totp", "hashed-password", "group"]
        );
        assert_eq!(kw(&["set", "services", "lldp"]), ["enable", "interface"]);
        assert_eq!(
            kw(&["set", "services", "lldp", "enable"]),
            ["true", "false"]
        );
        assert_eq!(
            kw(&["set", "services", "snmp"]),
            ["community", "listen", "location", "contact", "allow"]
        );
        assert_eq!(kw(&["set", "services", "mdns"]), ["interface"]);
        assert_eq!(
            kw(&["set", "services", "dyndns"]),
            [
                "provider",
                "server",
                "hostname",
                "login",
                "password",
                "interface"
            ]
        );
        assert_eq!(
            kw(&["set", "services", "dhcp-relay"]),
            ["interface", "server", "server6"]
        );
        // zone-value positions are dynamic now (see dynamic_candidates test).
        assert!(kw(&["set", "firewall", "rule", "web", "from"]).is_empty());
        assert!(kw(&["set", "interface", "wan0", "zone"]).is_empty());
        // Unknown contexts complete nothing.
        assert!(candidates(&["bogus"]).is_empty());
    }

    #[test]
    fn bgp_and_filter_completion_is_discoverable() {
        // Route policy lives under the top-level `policy` node (prefix-list +
        // route-map), not under `protocols`.
        assert!(kw(&["set"]).contains(&"policy"));
        assert_eq!(
            kw(&["set", "policy"]),
            ["prefix-list", "route-map", "route"]
        );
        // The extended BGP field set.
        let bgp = kw(&["set", "protocols", "bgp"]);
        for f in [
            "hold-time",
            "confederation",
            "rpki",
            "aggregate",
            "roa",
            "neighbor",
        ] {
            assert!(bgp.contains(&f), "bgp fields missing {f:?}: {bgp:?}");
        }
        // A neighbour's full per-peer surface.
        let n = kw(&["set", "protocols", "bgp", "neighbor", "10.0.0.2"]);
        for f in [
            "remote-as",
            "passive",
            "role",
            "import",
            "export",
            "bfd-auth-type",
        ] {
            assert!(n.contains(&f), "neighbor fields missing {f:?}: {n:?}");
        }
        // Value-keyword lists.
        assert_eq!(
            kw(&["set", "protocols", "bgp", "neighbor", "10.0.0.2", "role"]),
            ["provider", "customer", "peer", "rs-server", "rs-client"]
        );
        assert_eq!(
            kw(&["set", "protocols", "bgp", "neighbor", "10.0.0.2", "passive"]),
            ["true", "false"]
        );
        assert_eq!(
            kw(&["set", "protocols", "bgp", "confederation"]),
            ["id", "member"]
        );
        assert_eq!(
            kw(&["set", "protocols", "bgp", "rpki"]),
            ["reject-invalid", "rtr", "rtr-refresh"]
        );
        assert_eq!(
            kw(&["set", "protocols", "bgp", "aggregate", "10.0.0.0/8"]),
            ["summary-only"]
        );
        assert_eq!(
            kw(&["set", "protocols", "bgp", "roa", "10.0.0.0/8"]),
            ["origin-as", "max-length"]
        );
        // Routing policy (VyOS `[policy]`): prefix-list + route-map with match/set.
        assert_eq!(
            kw(&["set", "policy"]),
            ["prefix-list", "route-map", "route"]
        );
        assert_eq!(
            kw(&["set", "policy", "route-map", "RM"]),
            ["default", "rule"]
        );
        assert_eq!(
            kw(&["set", "policy", "route-map", "RM", "default"]),
            ["permit", "deny"]
        );
        assert_eq!(
            kw(&["set", "policy", "route-map", "RM", "rule", "10"]),
            ["action", "match", "set"]
        );
        assert_eq!(
            kw(&["set", "policy", "route-map", "RM", "rule", "10", "action"]),
            ["permit", "deny"]
        );
        assert!(
            kw(&["set", "policy", "route-map", "RM", "rule", "10", "match"])
                .contains(&"prefix-list")
        );
        assert!(
            kw(&["set", "policy", "route-map", "RM", "rule", "10", "set"]).contains(&"community")
        );
        assert_eq!(
            kw(&["set", "policy", "prefix-list", "LAN", "rule", "10"]),
            ["prefix", "ge", "le"]
        );
    }

    #[test]
    fn dynamic_candidates_offer_live_names() {
        let names = DynNames {
            interfaces: vec!["eth0".into(), "eth1".into()],
            rules: vec!["web".into()],
            zones: vec!["lan".into(), "wan".into()],
            load_balancers: vec!["api-vip".into()],
            syslog_targets: vec!["10.0.0.9".into()],
            nat_source: vec!["wan-masq".into()],
            nat_destination: vec!["web-fwd".into()],
            nat_npt66: vec!["v6-npt".into()],
            address_groups: vec!["mgmt".into()],
            port_groups: vec!["webports".into()],
            domain_groups: vec!["ads".into()],
            filters: vec!["from-peer".into()],
            vrfs: vec!["blue".into()],
            ipsec: vec!["hq".into()],
            pki_cas: vec!["root".into()],
            pki_certificates: vec!["api".into()],
            wireguard: vec!["wg0".into()],
            reverse_proxy: vec!["web".into()],
            broadcast_relay: vec!["wol".into()],
            prefix_lists: vec!["LAN".into()],
            update_channels: vec!["enterprise".into()],
        };
        let kws = |toks: &[&str]| -> Vec<String> {
            dyn_candidates(toks, &names)
                .into_iter()
                .map(|(k, _)| k)
                .collect()
        };
        // Name positions splice in the live interface/rule/zone/nat names, then
        // a `<name>` placeholder inviting a fresh instance.
        assert_eq!(kws(&["set", "interface"]), ["eth0", "eth1", "<name>"]);
        assert_eq!(kws(&["delete", "firewall", "rule"]), ["web", "<name>"]);
        assert_eq!(kws(&["set", "nat", "source"]), ["wan-masq", "<name>"]);
        assert_eq!(kws(&["set", "nat", "destination"]), ["web-fwd", "<name>"]);
        assert_eq!(kws(&["set", "firewall", "zone"]), ["lan", "wan", "<name>"]);
        assert_eq!(kws(&["set", "update", "channel"]), ["enterprise", "<name>"]);
        // Zone-value positions splice in the known zone names.
        assert_eq!(kws(&["set", "interface", "eth0", "zone"]), ["lan", "wan"]);
        assert_eq!(
            kws(&["set", "firewall", "rule", "web", "from"]),
            ["lan", "wan"]
        );
        assert_eq!(
            kws(&["set", "nat", "source", "wan-masq", "zone"]),
            ["lan", "wan"]
        );
        assert_eq!(
            kws(&["set", "nat", "destination", "web-fwd", "zone"]),
            ["lan", "wan"]
        );
        // Group-DEFINITION positions splice in the declared alias names, then a
        // `<name>` invite; group-REFERENCE positions (a rule) list only the
        // existing aliases.
        assert_eq!(
            kws(&["set", "firewall", "group", "address-group"]),
            ["mgmt", "<name>"]
        );
        assert_eq!(
            kws(&["set", "firewall", "group", "port-group"]),
            ["webports", "<name>"]
        );
        assert_eq!(
            kws(&["set", "firewall", "rule", "web", "source-group"]),
            ["mgmt"]
        );
        assert_eq!(
            kws(&["set", "firewall", "rule", "web", "port-group"]),
            ["webports"]
        );
        // Other positions fall back to the static grammar.
        assert_eq!(
            kws(&["set"]),
            [
                "system",
                "interface",
                "firewall",
                "nat",
                "load-balancer",
                "protocols",
                "services",
                "multiwan",
                "vpn",
                "pki",
                "policy",
                "evpn",
                "update",
                "fabric",
                "fleet"
            ]
        );
        assert_eq!(
            kws(&["set", "interface", "eth0"]),
            [
                "description",
                "disabled",
                "zone",
                "address",
                "address6",
                "ingress-limit",
                "port-security",
                "pd-from",
                "pd-subnet",
                "parent",
                "vlan",
                "vlan-protocol",
                "macvlan-mode",
                "macsec-key",
                "macsec-peer",
                "dhcp-server",
                "router-advert",
                "type",
                "local",
                "remote",
                "key",
                "ttl",
                "member",
                "bond-mode",
                "vlan-aware",
                "vlan-tagged",
                "vlan-untagged",
                "mtu",
                "mss",
                "hw-id",
                "offload",
                "mac",
                "qos",
                "mirror-ingress",
                "mirror-egress",
                "vti-key",
                "wireless",
                "wwan",
                "ethernet",
                "bridge",
                "bridge-port",
                "bond",
                "ip",
                "ipv6",
                "dhcp",
                "dhcpv6",
                "pppoe"
            ]
        );
        // WireGuard keys/peers live under `vpn wireguard <ifname>`, not on the
        // interface.
        assert_eq!(
            kws(&["set", "vpn", "wireguard", "wg0"]),
            ["private-key", "listen-port", "peer"]
        );
        assert_eq!(
            kws(&["set", "vpn", "wireguard", "wg0", "private-key"]),
            ["<key>", "generate"]
        );
    }

    #[test]
    fn value_positions_offer_display_only_placeholders() {
        let names = DynNames::default();
        let kws = |toks: &[&str]| -> Vec<String> {
            dyn_candidates(toks, &names)
                .into_iter()
                .map(|(k, _)| k)
                .collect()
        };
        // A BGP neighbour address position hints both address families.
        let n = kws(&["set", "protocols", "bgp", "neighbor"]);
        assert!(n.contains(&"<A.B.C.D>".to_string()), "{n:?}");
        assert!(n.contains(&"<X:X::X:X>".to_string()), "{n:?}");
        // remote-as / hold-time / interface address / nat to / firewall source /
        // rule port / mac / psk each get their vtysh-style value hint.
        assert_eq!(
            kws(&[
                "set",
                "protocols",
                "bgp",
                "neighbor",
                "10.0.0.2",
                "remote-as"
            ]),
            ["<1-4294967295>"]
        );
        assert_eq!(
            kws(&["set", "protocols", "bgp", "hold-time"]),
            ["<seconds>"]
        );
        assert_eq!(
            kws(&["set", "interface", "eth0", "address"]),
            ["<A.B.C.D/M>", "dhcp"]
        );
        assert_eq!(
            kws(&["set", "interface", "eth0", "address6"]),
            ["<X:X::X:X/M>", "auto", "dhcp"]
        );
        assert_eq!(kws(&["set", "interface", "eth0", "vlan"]), ["<1-4094>"]);
        assert_eq!(
            kws(&["set", "interface", "eth0", "mac"]),
            ["<xx:xx:xx:xx:xx:xx>"]
        );
        assert_eq!(
            kws(&["set", "nat", "destination", "web", "to"]),
            ["<A.B.C.D:port>"]
        );
        assert_eq!(
            kws(&["set", "firewall", "rule", "web", "source"]),
            ["<A.B.C.D/M>", "<X:X::X:X/M>"]
        );
        assert_eq!(
            kws(&["set", "firewall", "rule", "web", "port"]),
            ["<port|lo-hi>"]
        );
        assert_eq!(kws(&["set", "vpn", "ipsec", "t0", "psk"]), ["<key>"]);
        // Signed update channel value positions (roadmap C13).
        assert_eq!(kws(&["set", "update", "url"]), ["<url>"]);
        assert_eq!(kws(&["set", "update", "public-key"]), ["<pem|file:path>"]);
        // Named channels: the name position invites a new channel, and each
        // channel carries url / its own key / the subscription entitlement.
        assert_eq!(kws(&["set", "update", "channel"]), ["<name>"]);
        assert_eq!(
            kws(&["set", "update", "channel", "enterprise"]),
            ["url", "public-key", "subscription-key"]
        );
        assert_eq!(
            kws(&["set", "update", "channel", "enterprise", "url"]),
            ["<url>"]
        );
        assert_eq!(
            kws(&["set", "update", "channel", "enterprise", "subscription-key"]),
            ["<key>"]
        );
        // OpenConnect value positions get their vtysh-style hints, and the
        // certificate position offers the literal `acme` fallback.
        assert_eq!(kws(&["set", "vpn", "openconnect", "pool"]), ["<A.B.C.D/M>"]);
        assert_eq!(kws(&["set", "vpn", "openconnect", "port"]), ["<1-65535>"]);
        assert!(kws(&["set", "vpn", "openconnect", "certificate"]).contains(&"acme".to_string()));
        assert_eq!(kws(&["set", "vpn", "openconnect", "user"]), ["<name>"]);
        assert_eq!(
            kws(&["set", "vpn", "openconnect", "user", "alice", "password"]),
            ["<key>"]
        );
        // A description anywhere, and any password, get generic hints.
        assert_eq!(
            kws(&["set", "firewall", "rule", "web", "description"]),
            ["<text>"]
        );
        assert_eq!(kws(&["set", "system", "hostname"]), ["<name>"]);
        assert_eq!(
            kws(&["set", "interface", "ppp0", "pppoe", "password"]),
            ["<key>"]
        );
        // A fresh keyed-instance name position invites a `<name>`.
        assert_eq!(kws(&["set", "vpn", "ipsec"]), ["<name>"]);
        assert_eq!(kws(&["set", "pki", "ca"]), ["<name>"]);
    }

    #[test]
    fn matches_for_keeps_placeholders_and_makes_them_no_ops() {
        let all = vec![
            ("<A.B.C.D/M>".to_string(), "an IPv4 prefix".to_string()),
            ("dhcp".to_string(), "obtain via DHCP".to_string()),
        ];
        let names = |v: &[(&str, &str, String)]| -> Vec<String> {
            v.iter().map(|(k, _, _)| k.to_string()).collect()
        };
        // Empty prefix: both the placeholder and the real keyword show.
        let m = matches_for(&all, "");
        assert_eq!(names(&m), ["<A.B.C.D/M>", "dhcp"]);
        // A typed value prefix (`10.`) still lists the placeholder, but drops the
        // now-non-matching real keyword.
        let m = matches_for(&all, "10.");
        assert_eq!(names(&m), ["<A.B.C.D/M>"]);
        // The placeholder's replacement is a no-op: it re-inserts the typed word
        // unchanged, so a literal `<A.B.C.D/M>` is never entered.
        assert_eq!(m[0].2, "10.");
        // With prefix `d` both the (always-shown) placeholder and `dhcp` match;
        // the real keyword inserts itself plus a trailing space.
        let m = matches_for(&all, "d");
        assert_eq!(names(&m), ["<A.B.C.D/M>", "dhcp"]);
        let dhcp = m.iter().find(|(k, _, _)| *k == "dhcp").unwrap();
        assert_eq!(dhcp.2, "dhcp ");
    }

    #[test]
    fn followup_audit_positions_are_covered() {
        // Closed-enum tables (static grammar).
        assert!(kw(&["set", "protocols", "ospf", "redistribute"]).contains(&"bgp"));
        assert_eq!(
            kw(&["set", "services", "dyndns", "provider"]),
            ["dyndns2", "cloudflare", "duckdns", "noip"]
        );
        assert_eq!(
            kw(&[
                "set",
                "policy",
                "route-map",
                "f",
                "rule",
                "10",
                "match",
                "protocol"
            ]),
            [
                "connected",
                "static",
                "kernel",
                "rip",
                "ospf",
                "bgp",
                "isis",
                "babel"
            ]
        );

        // Interface-name splices reuse the live NIC list.
        let names = DynNames {
            interfaces: vec!["eth0".into(), "eth1".into()],
            ..DynNames::default()
        };
        let kws = |toks: &[&str]| -> Vec<String> {
            dyn_candidates(toks, &names)
                .into_iter()
                .map(|(k, _)| k)
                .collect()
        };
        for toks in [
            vec!["set", "interface", "vlan10", "parent"],
            vec!["set", "interface", "lan0", "pd-from"],
            vec!["set", "services", "dns", "serve-on"],
            vec!["set", "services", "ntp", "serve-on"],
            vec!["set", "services", "lldp", "interface"],
            vec!["set", "services", "mdns", "interface"],
            vec!["set", "services", "dhcp-relay", "interface"],
            vec!["set", "protocols", "vrrp", "v1", "interface"],
            vec!["set", "protocols", "static", "10.0.0.0/8", "dev"],
            vec!["set", "protocols", "ospf", "interface"],
        ] {
            assert_eq!(
                kws(&toks),
                ["eth0", "eth1"],
                "NIC splice missing at {toks:?}"
            );
        }

        // Format-hint placeholders at the remaining value leaves.
        let ph = |toks: &[&str]| -> Vec<String> { kws(toks) };
        assert_eq!(ph(&["set", "interface", "eth0", "mtu"]), ["<68-9216>"]);
        assert_eq!(ph(&["set", "interface", "gre0", "key"]), ["<0-4294967295>"]);
        assert_eq!(
            ph(&["set", "interface", "lan0", "dhcp-server", "pool-offset"]),
            ["<number>"]
        );
        assert_eq!(
            ph(&["set", "interface", "lan0", "dhcp-server", "lease-time"]),
            ["<12h|30m|3600>"]
        );
        assert_eq!(
            ph(&[
                "set",
                "interface",
                "lan0",
                "router-advert",
                "router-lifetime"
            ]),
            ["<seconds>"]
        );
        assert_eq!(
            ph(&["set", "interface", "wan0", "qos", "limit"]),
            ["<packets>"]
        );
        // dhcp-relay server is an IP value, not a NIC.
        assert_eq!(
            ph(&["set", "services", "dhcp-relay", "server"]),
            ["<A.B.C.D>"]
        );
    }

    #[test]
    fn command_word_recognition_drives_highlighting() {
        // Real commands (and the working aliases) are known; retired spellings
        // and typos are not (they highlight red).
        for ok in ["set", "delete", "show", "commit", "del", "quit"] {
            assert!(is_known_command(ok), "{ok} should be known");
        }
        for bad in ["no", "do", "end", "interface", "shwo"] {
            assert!(!is_known_command(bad), "{bad} should be unknown");
        }
    }

    #[test]
    fn invalid_show_sections_are_counted_as_command_failures() {
        // The REPL counter is process-wide; isolate from parallel refusal tests.
        use std::os::unix::process::CommandExt;
        if std::env::args().next().as_deref() != Some("sentinel-show-errors-child") {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg0("sentinel-show-errors-child")
                .args([
                    "--exact",
                    "repl::tests::invalid_show_sections_are_counted_as_command_failures",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
            return;
        }
        let mut session = Session::empty();
        let act = Apply::off();
        let mut context = Vec::new();
        let before = failed_lines();
        assert!(!exec_line(
            &mut session,
            &act,
            &mut context,
            "show configuration"
        ));
        assert_eq!(failed_lines(), before + 1);
        assert!(!exec_line(
            &mut session,
            &act,
            &mut context,
            "show nonsense"
        ));
        assert_eq!(failed_lines(), before + 2);
        assert!(!exec_line(&mut session, &act, &mut context, "show system"));
        assert_eq!(failed_lines(), before + 2);
        let error = session
            .show_checked("configuration")
            .unwrap_err()
            .to_string();
        assert!(error.contains("run show config"));
    }

    #[test]
    fn exec_line_runs_commands_and_signals_exit() {
        // A throwaway session via a temp file so save/load work.
        let dir = std::env::temp_dir().join(format!("sentinel-repl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a.toml");
        let mut s = Session::load(&path).unwrap();
        let act = Apply::off(); // no live apply in tests

        let mut ctx = Vec::new();
        assert!(!exec_line(
            &mut s,
            &act,
            &mut ctx,
            "set system hostname fw1"
        ));
        assert!(!exec_line(&mut s, &act, &mut ctx, "show"));
        // commit validates (apply off ⇒ no live changes) but does NOT persist.
        assert!(!exec_line(&mut s, &act, &mut ctx, "commit"));
        assert!(
            !path.exists(),
            "commit must not persist (VyOS: that's `save`)"
        );
        // save persists the config to disk.
        assert!(!exec_line(&mut s, &act, &mut ctx, "save"));
        assert!(path.exists(), "save persisted the config");
        // exit returns true.
        assert!(exec_line(&mut s, &act, &mut ctx, "exit"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A commit refused by validation has to reach the exit status.
    ///
    /// `set` and `delete` travelled back to the dispatcher as an `Err` and were
    /// counted; `commit` returns early, so a configuration the model rejected
    /// printed its error and `sentinel configure` exited 0 — the exact failure
    /// the counter was introduced to end, left behind in the one command whose
    /// refusal matters most.
    #[test]
    fn a_refused_commit_is_counted_like_a_refused_line() {
        let dir = std::env::temp_dir().join(format!("sentinel-refused-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut s = Session::load(&dir.join("a.toml")).unwrap();
        let act = Apply::off();
        let mut ctx = Vec::new();

        let before = failed_lines();
        // A rule pointing at a group nobody declared: accepted line by line,
        // refused as a whole at commit.
        assert!(!exec_line(
            &mut s,
            &act,
            &mut ctx,
            "set firewall rule web from lan"
        ));
        assert!(!exec_line(
            &mut s,
            &act,
            &mut ctx,
            "set firewall rule web action accept"
        ));
        assert!(!exec_line(
            &mut s,
            &act,
            &mut ctx,
            "set firewall rule web source-group nosuch"
        ));
        assert!(!exec_line(&mut s, &act, &mut ctx, "commit"));
        assert!(
            failed_lines() > before,
            "a refused commit left the exit status saying the change was made"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn edit_context_makes_paths_relative_vyos_style() {
        let dir = std::env::temp_dir().join(format!("sentinel-edit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a.toml");
        let mut s = Session::load(&path).unwrap();
        let act = Apply::off();
        let mut ctx = Vec::new();

        // `edit protocols` + relative set ≡ `set protocols router-id …`.
        assert!(!exec_line(&mut s, &act, &mut ctx, "set system hostname r1"));
        assert!(!exec_line(&mut s, &act, &mut ctx, "edit protocols"));
        assert_eq!(ctx, vec!["protocols"]);
        assert!(!exec_line(&mut s, &act, &mut ctx, "set router-id 10.9.9.9"));
        // `edit` deeper from within the context appends.
        assert!(!exec_line(&mut s, &act, &mut ctx, "edit bgp"));
        assert_eq!(ctx, vec!["protocols", "bgp"]);
        assert!(!exec_line(&mut s, &act, &mut ctx, "set local-as 65001"));
        assert!(!exec_line(&mut s, &act, &mut ctx, "up"));
        assert_eq!(ctx, vec!["protocols"]);
        // `exit` inside a context returns to top — it does NOT leave the session.
        assert!(!exec_line(&mut s, &act, &mut ctx, "exit"));
        assert!(ctx.is_empty());
        // An unknown top-level node is rejected.
        assert!(!exec_line(&mut s, &act, &mut ctx, "edit bogus"));
        assert!(ctx.is_empty());

        // The relative sets landed on the real paths.
        let shown = s.show();
        assert!(shown.contains("router-id 10.9.9.9"), "{shown}");
        assert!(shown.contains("local-as 65001"), "{shown}");
        // Scoped show: only the protocols section.
        let scoped = s.show_only("protocols");
        assert!(scoped.contains("router-id 10.9.9.9"), "{scoped}");
        assert!(!scoped.contains("hostname"), "{scoped}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn edit_contexts_cover_protocol_subtrees_and_relative_sets() {
        let dir = std::env::temp_dir().join(format!("sentinel-ctx-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a.toml");
        let mut s = Session::load(&path).unwrap();
        let act = Apply::off();
        let mut ctx = Vec::new();

        exec_line(&mut s, &act, &mut ctx, "set system hostname r1");
        // `edit` descends into the OSPF context; `set` is relative to it.
        exec_line(&mut s, &act, &mut ctx, "edit protocols ospf");
        assert_eq!(ctx, vec!["protocols", "ospf"]);
        exec_line(&mut s, &act, &mut ctx, "set area 0.0.0.0");
        exec_line(&mut s, &act, &mut ctx, "set hello-interval 5");
        exec_line(&mut s, &act, &mut ctx, "set bfd true");
        exec_line(&mut s, &act, &mut ctx, "top");
        assert!(ctx.is_empty());
        // A named VRF context.
        exec_line(&mut s, &act, &mut ctx, "edit protocols vrf blue");
        assert_eq!(ctx, vec!["protocols", "vrf", "blue"]);
        exec_line(&mut s, &act, &mut ctx, "set table 100");
        exec_line(&mut s, &act, &mut ctx, "top");
        // A multicast interface context (keyed node), entered stepwise.
        exec_line(&mut s, &act, &mut ctx, "edit protocols multicast");
        exec_line(&mut s, &act, &mut ctx, "set enabled true");
        exec_line(&mut s, &act, &mut ctx, "edit interface lan0");
        assert_eq!(ctx, vec!["protocols", "multicast", "interface", "lan0"]);
        exec_line(&mut s, &act, &mut ctx, "set role querier");
        exec_line(&mut s, &act, &mut ctx, "top");

        let shown = s.show();
        assert!(shown.contains("hello-interval 5"), "{shown}");
        assert!(shown.contains("bfd true"), "{shown}");
        assert!(shown.contains("vrf blue {"), "{shown}");
        assert!(shown.contains("table 100"), "{shown}");
        assert!(shown.contains("multicast {"), "{shown}");
        assert!(shown.contains("role querier"), "{shown}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn completion_splices_the_edit_context() {
        // With ctx = [firewall], `set <Tab>` must offer the firewall sub-tree.
        let ctx = vec!["firewall".to_string()];
        let eff = effective_tokens(&["set"], &ctx);
        assert_eq!(eff, ["set", "firewall"]);
        // `edit` completes like `set` paths.
        let eff = effective_tokens(&["edit"], &[]);
        assert_eq!(eff, ["set"]);
        // Non-path commands pass through untouched.
        let eff = effective_tokens(&["run", "show"], &ctx);
        assert_eq!(eff, ["run", "show"]);
    }

    fn sv(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn edit_banner_renders_vyos_style() {
        assert_eq!(edit_banner(&[]), "[edit]");
        assert_eq!(
            edit_banner(&sv(&["firewall", "rule", "web"])),
            "[edit firewall rule web]"
        );
        assert_eq!(
            edit_banner(&sv(&["protocols", "bgp", "neighbor", "10.0.0.1"])),
            "[edit protocols bgp neighbor 10.0.0.1]"
        );
    }

    #[test]
    fn is_interior_node_accepts_nodes_and_instances_rejects_garbage() {
        assert!(is_interior_node(&sv(&["firewall"])));
        assert!(is_interior_node(&sv(&["firewall", "rule", "web"]))); // instance ok
        assert!(is_interior_node(&sv(&["interface", "eth0"])));
        assert!(is_interior_node(&sv(&["protocols", "bgp"])));
        assert!(!is_interior_node(&sv(&["bogus"])));
        assert!(!is_interior_node(&[])); // empty is not a node
        // A value-leaf path (past a value) is not descendable.
        assert!(!is_interior_node(&sv(&[
            "firewall", "rule", "web", "action", "drop"
        ])));
    }

    /// Build a throwaway session backed by a temp file.
    fn scratch_session(tag: &str) -> (Session, std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("sentinel-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a.toml");
        let s = Session::load(&path).unwrap();
        (s, path, dir)
    }

    #[test]
    fn exit_returns_to_top_and_up_pops_one_level() {
        let (mut s, _p, dir) = scratch_session("exit");
        let act = Apply::off();
        let mut ctx = Vec::new();

        // `up` pops one level: bgp → protocols → top.
        exec_line(&mut s, &act, &mut ctx, "edit protocols bgp");
        assert_eq!(ctx, vec!["protocols", "bgp"]);
        exec_line(&mut s, &act, &mut ctx, "up");
        assert_eq!(ctx, vec!["protocols"]);
        exec_line(&mut s, &act, &mut ctx, "up");
        assert!(ctx.is_empty());

        // A keyword+instance pair (`interface eth0`) pops as ONE level.
        exec_line(&mut s, &act, &mut ctx, "edit interface eth0");
        assert_eq!(ctx, vec!["interface", "eth0"]);
        exec_line(&mut s, &act, &mut ctx, "up");
        assert!(ctx.is_empty(), "interface+name pops as one level");

        // `exit` inside a context returns to the TOP (VyOS), not one level.
        exec_line(
            &mut s,
            &act,
            &mut ctx,
            "edit protocols bgp neighbor 10.0.0.1",
        );
        assert!(!exec_line(&mut s, &act, &mut ctx, "exit"));
        assert!(ctx.is_empty());

        // `top` clears from any depth.
        exec_line(&mut s, &act, &mut ctx, "edit firewall rule web");
        assert_eq!(ctx, vec!["firewall", "rule", "web"]);
        assert!(!exec_line(&mut s, &act, &mut ctx, "top"));
        assert!(ctx.is_empty());

        // At the top, `exit` leaves the session (returns true).
        assert!(exec_line(&mut s, &act, &mut ctx, "exit"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bare_paths_are_rejected_with_guidance_and_do_not_mutate() {
        let (mut s, _p, dir) = scratch_session("bare");
        let act = Apply::off();
        let mut ctx = Vec::new();

        // Pure grammar: a bare config path is NOT a command — it neither
        // descends nor sets, and the draft stays untouched.
        let before = s.show();
        assert!(!exec_line(&mut s, &act, &mut ctx, "interface eth0"));
        assert!(ctx.is_empty(), "a bare path must not change the context");
        assert!(!exec_line(&mut s, &act, &mut ctx, "totally bogus"));
        assert_eq!(s.show(), before, "a rejected line must not mutate");

        // The error text points at the explicit spellings.
        let err = unknown_command("interface", &["eth0"], &[]).to_string();
        assert!(err.contains("set interface eth0"), "{err}");
        assert!(err.contains("edit interface eth0"), "{err}");
        // Inside a context, a bare leaf gets the relative `set` hint.
        let rule_ctx = sv(&["firewall", "rule", "web"]);
        let err = unknown_command("action", &["accept"], &rule_ctx).to_string();
        assert!(err.contains("set action accept"), "{err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn retired_spellings_and_typos_get_suggestions() {
        // The retired Cisco spellings name their replacement.
        for (old, new) in [("no", "delete"), ("do", "run"), ("end", "top")] {
            let err = unknown_command(old, &[], &[]).to_string();
            assert!(err.contains(&format!("`{new}`")), "{old}: {err}");
        }
        // A typo suggests the nearest command.
        let err = unknown_command("shwo", &[], &[]).to_string();
        assert!(err.contains("did you mean `show`"), "{err}");
        assert_eq!(closest_command("comit"), Some("commit"));
        assert_eq!(closest_command("xyzzy"), None);
    }

    #[test]
    fn delete_is_relative_to_the_edit_context() {
        let (mut s, _p, dir) = scratch_session("delrel");
        let act = Apply::off();
        let mut ctx = Vec::new();

        exec_line(&mut s, &act, &mut ctx, "edit firewall rule web");
        exec_line(&mut s, &act, &mut ctx, "set action accept");
        assert!(s.show().contains("accept"), "{}", s.show());
        // `delete` deletes relative to the context.
        assert!(!exec_line(&mut s, &act, &mut ctx, "delete action"));
        assert!(!s.show().contains("accept"), "{}", s.show());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn help_engine_is_complete_and_consistent() {
        // Every command in the completion table has help, and every help group
        // entry names a real command (the overview renderer asserts the
        // reverse direction via expect()).
        for (name, _) in COMMANDS {
            assert!(
                help_command(name).is_some(),
                "command {name:?} has no CMD_HELP entry"
            );
        }
        for (_, names) in HELP_GROUPS {
            for n in *names {
                assert!(
                    CMD_HELP.iter().any(|c| c.name == *n),
                    "HELP_GROUPS references unknown command {n:?}"
                );
            }
        }
        // The overview lists every grouped command's usage.
        let overview = help_overview();
        for c in CMD_HELP {
            assert!(overview.contains(c.usage), "overview misses {:?}", c.usage);
        }
        // Aliases resolve; garbage does not.
        assert!(help_command("quit").is_some());
        assert!(help_command("del").is_some());
        assert!(help_command("bogus").is_none());
        // Per-command help carries usage + examples.
        let cc = help_command("commit-confirm").unwrap();
        assert!(cc.contains("commit-confirm [minutes]"), "{cc}");
        assert!(cc.contains("confirm"), "{cc}");
    }

    #[test]
    fn wrap_breaks_lines_at_word_boundaries() {
        let lines = wrap("aa bb cc dd", 5);
        assert_eq!(lines, ["aa bb", "cc dd"]);
        assert!(wrap("", 10).is_empty());
        // A single overlong word is kept whole (never split mid-word).
        assert_eq!(wrap("supercalifragilistic", 5), ["supercalifragilistic"]);
    }

    #[test]
    fn edit_rejects_garbage_with_a_helpful_error() {
        let (mut s, _p, dir) = scratch_session("editerr");
        let act = Apply::off();
        let mut ctx = Vec::new();
        // Deep validation still accepts a valid interior node.
        assert!(!exec_line(&mut s, &act, &mut ctx, "edit protocols bgp"));
        assert_eq!(ctx, vec!["protocols", "bgp"]);
        // The error helper points at the first bad token and lists valid children.
        let err = edit_error(&sv(&["firewall", "bogus"]));
        let msg = err.to_string();
        assert!(msg.contains("\"bogus\""), "{msg}");
        assert!(msg.contains("rule"), "{msg}"); // a real firewall child
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn first_token_completion_offers_only_commands() {
        let names = DynNames::default();
        // At the first token only the commands are offered — a bare config
        // path is not a command, so the subtree keywords must NOT appear.
        let top: Vec<String> = dyn_candidates(&[], &names)
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        assert!(top.contains(&"set".to_string()));
        assert!(top.contains(&"help".to_string()));
        assert!(!top.contains(&"end".to_string()));
        assert!(!top.contains(&"no".to_string()));
        assert!(!top.contains(&"do".to_string()));
        assert!(!top.contains(&"interface".to_string()));
        assert!(!top.contains(&"protocols".to_string()));

        // `help <Tab>` completes the command names.
        let help_args: Vec<String> = dyn_candidates(&["help"], &names)
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        assert!(help_args.contains(&"commit".to_string()), "{help_args:?}");
    }

    #[test]
    fn vyos_style_session_end_to_end() {
        let (mut s, _p, dir) = scratch_session("e2e");
        let act = Apply::off();
        let mut ctx = Vec::new();
        // A realistic session: edit, relative sets, exit to top, flat sets, a
        // deeper context, and a relative delete.
        for line in [
            "edit interface eth0",
            "set zone lan",
            "set address 10.0.0.1/24",
            "exit",
            "edit firewall rule web",
            "set from lan",
            "set action accept",
            "top",
            "set protocols bgp local-as 65001",
            "edit protocols bgp neighbor 10.0.0.2",
            "set remote-as 65002",
            "delete remote-as",
            "set remote-as 65003",
            "exit",
        ] {
            assert!(!exec_line(&mut s, &act, &mut ctx, line), "line: {line}");
        }
        assert!(ctx.is_empty());
        let shown = s.show();
        for needle in ["eth0", "10.0.0.1/24", "web", "accept", "65001", "65003"] {
            assert!(shown.contains(needle), "missing {needle:?} in:\n{shown}");
        }
        assert!(!shown.contains("65002"), "deleted value survived:\n{shown}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn flat_grammar_still_works_from_the_top() {
        // Regression: the flat grammar (no context) must behave exactly as before,
        // since piped scripts / nixosTests depend on it.
        let (mut s, _p, dir) = scratch_session("flat");
        let act = Apply::off();
        let mut ctx = Vec::new();
        assert!(!exec_line(
            &mut s,
            &act,
            &mut ctx,
            "set protocols bgp neighbor 1.2.3.4 remote-as 65001"
        ));
        assert!(ctx.is_empty(), "a flat `set` must not change the context");
        let shown = s.show();
        assert!(shown.contains("1.2.3.4"), "{shown}");
        assert!(shown.contains("65001"), "{shown}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_unwinds_in_reverse_and_reports_failures() {
        use std::cell::RefCell;
        use std::rc::Rc;

        // A shared log records the order undos run in.
        let order = Rc::new(RefCell::new(Vec::<&'static str>::new()));
        let mut rb = Rollback::new();
        for name in ["first", "second", "third"] {
            let order = order.clone();
            rb.push(name, move || {
                order.borrow_mut().push(name);
                // "second" fails to undo; the others succeed.
                if name == "second" {
                    Err(anyhow!("boom"))
                } else {
                    Ok(())
                }
            });
        }
        let failures = rb.unwind();
        // Undos run LIFO: third, second, first.
        assert_eq!(*order.borrow(), ["third", "second", "first"]);
        // Only the failing undo is reported, with its cause.
        assert_eq!(failures.len(), 1);
        assert!(failures[0].contains("second"), "{:?}", failures);
        assert!(failures[0].contains("boom"), "{:?}", failures);
    }

    #[test]
    fn an_abandoned_apply_undoes_its_stages_and_a_finished_one_does_not() {
        // CTRL-15: a panic between two stages dropped the stack and left the
        // earlier stages live. An armed stack now undoes itself on drop.
        let undone = std::rc::Rc::new(std::cell::Cell::new(0));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut rb = Rollback::new();
            let seen = undone.clone();
            rb.push("firewall", move || {
                seen.set(seen.get() + 1);
                Ok(())
            });
            panic!("EIO while reporting progress");
        }));
        assert!(result.is_err());
        assert_eq!(undone.get(), 1, "the abandoned stage was not undone");
        let mut rb = Rollback::new();
        let seen = undone.clone();
        rb.push("firewall", move || {
            seen.set(seen.get() + 1);
            Ok(())
        });
        rb.disarm();
        drop(rb);
        assert_eq!(undone.get(), 1, "a finished apply was undone");
    }

    #[test]
    fn routing_recovery_follows_old_packet_hooks_but_precedes_guard_restore() {
        let order = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut rb = Rollback::new();
        let seen = order.clone();
        rb.push("HA fence", move || {
            seen.borrow_mut().push("guard");
            Ok(())
        });
        let routing_recovery_slot = rb.steps.len();
        for name in ["firewall", "hostname"] {
            let seen = order.clone();
            rb.push(name, move || {
                seen.borrow_mut().push(name);
                Ok(())
            });
        }
        let seen = order.clone();
        rb.steps.insert(
            routing_recovery_slot,
            (
                "routing",
                Box::new(move || {
                    assert!(
                        seen.borrow().contains(&"firewall"),
                        "old hooks must be ready"
                    );
                    assert!(
                        !seen.borrow().contains(&"guard"),
                        "guard recovery stays last"
                    );
                    seen.borrow_mut().push("routing");
                    Ok(())
                }),
            ),
        );
        assert!(rb.unwind().is_empty());
        assert_eq!(
            *order.borrow(),
            ["hostname", "firewall", "routing", "guard"]
        );
    }

    #[test]
    fn restore_file_rewrites_or_removes() {
        let dir = std::env::temp_dir().join(format!("sentinel-restore-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("velstra.toml");

        // Snapshot Some(old) restores the old contents even after an overwrite.
        std::fs::write(&path, b"new").unwrap();
        restore_file(&path, Some(b"old")).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"old");

        // Snapshot None (no file existed) removes the file we wrote.
        restore_file(&path, None).unwrap();
        assert!(
            !path.exists(),
            "restore of a None snapshot removes the file"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
