//! First-boot setup on the local console, for an image that booted with no
//! configuration of its own.
//!
//! The factory image has no administrator, no password and no address, and it
//! must not have one (the image asserts it). A box imported from the raw or
//! QCOW2 image without a seed medium therefore came up at a `login:` prompt
//! nobody could use. This asks the minimum on the local console instead — an
//! administrator, its password, the management interface and its address — and
//! saves what the installer would have produced for those answers.
//!
//! **When it runs.** Only while the saved configuration is still, byte for byte,
//! the factory default the boot seed copied ([`pending`]). Anything else means a
//! configuration was saved, seeded offline, installed or imported from a seed
//! medium, and the setup never starts; once it has saved, it never starts again.
//!
//! **How it shares the consoles.** Before any getty starts, a gate unit leaves
//! a marker in /run for each console the setup is offered on ([`offer`]). The
//! console's getty skips itself while the marker exists, and one unit per
//! console runs the setup only while it does; the marker goes and the getty
//! starts once the box is set up ([`release`]). Nothing but the setup itself
//! ever opens the console, so no getty can hang it up mid-question. Whichever console confirms first takes the
//! claim (an exclusive file in /run) and saves; the other notices — the
//! configuration is no longer the factory one, or another console holds the
//! claim — stops asking, waits for the outcome, and either says the box was set
//! up elsewhere or, if that attempt failed, starts again.
//!
//! **Nothing half-done.** Nothing is written and nothing listens on the network
//! until the operator confirms. The answers are replayed through the real
//! command grammar, checked as a whole document first, then committed and saved
//! by the same `configure` path an operator's own session uses, with the
//! interrupt signals deferred until both are done. A save that fails after the
//! commit put the factory configuration back live. Ctrl-C, Ctrl-D or a console
//! that goes away before that point leaves the box exactly as it was.

use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use crate::config::Appliance;
use crate::prompt::{self, Layout};
use crate::session::Session;
use crate::{repl, system, wizard};

mod claim;
mod plan;
mod reader;

use claim::{held_elsewhere, try_claim};
use reader::{ConsoleReader, Stop, catch_interrupt, io_stop, stop_of};

use plan::{
    Address, MGMT_ZONE, NicChoice, Plan, Report, WEB_PORT, check_gateway, check_username,
    ipv4_from_ip_json, parse_address, pick_nic, render_report, review, setup_lines,
};

/// Where the consoles' markers and the claim live (tmpfs: gone at reboot).
pub(crate) const STATE_DIR: &str = "/run/sentinel/console-setup";
/// The certificate the web console serves when no other is configured.
const WEB_CERT: &str = "/var/lib/sentinel/web-tls/cert.pem";
/// How often a waiting question looks whether another console finished.
const POLL: Duration = Duration::from_millis(500);
/// How long the end of the setup waits for a DHCP lease and for the console.
const SETTLE: Duration = Duration::from_secs(30);
/// The journal tag of everything this logs.
const TAG: &str = "sentinel-console-setup";

// ── when it runs ────────────────────────────────────────────────────────────

/// Whether a box is still as the factory left it: its saved configuration is
/// the very document the boot seed copied from the factory default. A saved,
/// seeded, installed or imported configuration is anything else.
pub(crate) fn factory_state(saved: Option<&[u8]>, factory: &[u8]) -> bool {
    matches!(saved, Some(saved) if !factory.is_empty() && saved == factory)
}

/// Whether the setup is offered: the box is in the [`factory_state`], and the
/// factory default names no login account, so nobody can sign in. No saved
/// configuration at all is not the factory state: the boot seed always writes
/// one, so its absence means that step failed, and the setup is not the way to
/// repair it. An image built with an account of its own has a way in already.
pub(crate) fn pending(config: &Path, factory_path: &Path) -> Result<bool> {
    let factory = std::fs::read(factory_path)
        .with_context(|| format!("reading the factory default {}", factory_path.display()))?;
    let saved = match std::fs::symlink_metadata(config) {
        Ok(info) if info.file_type().is_file() => {
            Some(std::fs::read(config).with_context(|| format!("reading {}", config.display()))?)
        }
        Ok(_) => None,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(error).with_context(|| format!("inspecting {}", config.display()));
        }
    };
    if !factory_state(saved.as_deref(), &factory) {
        return Ok(false);
    }
    let document = Appliance::load(factory_path)?;
    Ok(document.system.logins.is_empty())
}

/// A console name as systemd's `%I` gives it: `tty1`, `ttyS0`, `hvc0`.
pub(crate) fn console_name(name: &str) -> Result<&str> {
    anyhow::ensure!(
        !name.is_empty() && name.len() <= 32 && name.chars().all(|c| c.is_ascii_alphanumeric()),
        "{name:?} is not a console name"
    );
    Ok(name)
}

/// The getty unit that serves `console` once the box is set up: a virtual
/// terminal's or a serial line's.
pub(crate) fn getty_unit(console: &str) -> String {
    let virtual_terminal = console
        .strip_prefix("tty")
        .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
    if virtual_terminal {
        format!("getty@{console}.service")
    } else {
        format!("serial-getty@{console}.service")
    }
}

fn marker(console: &str) -> PathBuf {
    Path::new(STATE_DIR).join(format!("active-{console}"))
}

/// Whether `/dev/<console>` is a terminal that can be opened. A serial port
/// the kernel registered without a UART behind it fails here, so a box with no
/// serial line does not restart a setup on it forever.
fn usable_console(console: &str) -> bool {
    use std::os::unix::fs::OpenOptionsExt;
    let Ok(tty) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
        .open(Path::new("/dev").join(console))
    else {
        return false;
    };
    use std::os::fd::AsRawFd;
    // SAFETY: an all-zero termios is a valid value for tcgetattr to fill.
    let mut termios: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: a valid descriptor and a writable termios.
    unsafe { libc::tcgetattr(tty.as_raw_fd(), &mut termios) == 0 }
}

/// Before any getty starts (the gate unit, once per console): offer the setup
/// on `console` by leaving its marker, if the box is in the factory state and
/// the console is a working terminal. The console's getty skips itself while
/// the marker exists, and the console's setup unit runs only while it does.
/// Never fails the boot: what it could not do is said, and the console keeps
/// its getty.
pub(crate) fn offer(console: &str, config: &Path, factory: &Path) {
    let offered = pending(config, factory).unwrap_or_else(|error| {
        eprintln!("{TAG}: not offered: {error:#}");
        false
    }) && usable_console(console);
    if !offered {
        return;
    }
    use std::os::unix::fs::DirBuilderExt;
    let marked = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(STATE_DIR)
        .and_then(|()| std::fs::write(marker(console), b""));
    match marked {
        Ok(()) => println!("{TAG}: first-boot setup offered on {console}"),
        Err(error) => eprintln!("{TAG}: not offered on {console}: {error}"),
    }
}

/// `ExecStopPost`: while the box is still in the factory state the marker
/// stays, the getty stays away and systemd starts the setup again. Once it is
/// set up (here or elsewhere) the marker goes and the console's getty starts.
/// Never fails: what it could not do is said, and the unit is not marked
/// failed for it.
pub(crate) fn release(console: &str, config: &Path, factory: &Path) {
    claim::clear_stale();
    if pending(config, factory).unwrap_or(true) {
        return;
    }
    if let Err(error) = std::fs::remove_file(marker(console))
        && error.kind() != std::io::ErrorKind::NotFound
    {
        eprintln!("{TAG}: removing the marker of {console}: {error}");
        return;
    }
    let getty = getty_unit(console);
    if let Err(error) = system::service_start_nowait(&getty) {
        eprintln!("{TAG}: starting {getty}: {error:#}");
    }
}

// ── the interfaces ──────────────────────────────────────────────────────────

/// What the kernel says about a link without the setup raising it: raising a
/// link would already put the box on the network.
fn link_state(name: &str) -> String {
    let sys = Path::new("/sys/class/net").join(name);
    let read = |file: &str| {
        std::fs::read_to_string(sys.join(file))
            .ok()
            .map(|s| s.trim().to_string())
    };
    match (read("operstate").as_deref(), read("carrier").as_deref()) {
        (_, Some("1")) => "link up".into(),
        (Some("down"), _) | (_, None) => "down (not configured)".into(),
        (_, Some(_)) => "no link".into(),
    }
}

fn nic_choices() -> Result<Vec<NicChoice>> {
    let mut nics = crate::link_names::present()?;
    nics.sort_by_key(|n| n.ifindex);
    Ok(nics
        .into_iter()
        .map(|n| NicChoice {
            state: link_state(&n.name),
            name: n.name,
            mac: n.mac,
        })
        .collect())
}

// ── the questions ───────────────────────────────────────────────────────────

type Asker<F> = prompt::Console<BufReader<ConsoleReader<F>>, std::io::Stdout>;

fn say(text: &str) {
    let mut out = std::io::stdout();
    let _ = writeln!(out, "{text}");
    let _ = out.flush();
}

/// Ask until `accept` takes the answer, saying why when it does not.
fn ask_until<F: FnMut() -> bool, T>(
    c: &mut Asker<F>,
    msg: &str,
    default: &str,
    mut accept: impl FnMut(&str) -> Result<T>,
) -> Result<T> {
    loop {
        let answer = c.ask(msg, default)?;
        match accept(&answer) {
            Ok(value) => return Ok(value),
            Err(error) => say(&format!("  {error}")),
        }
    }
}

/// `refused`: why the seed this box found was refused, if it found one.
fn banner(console: &str, refused: Option<&str>) -> String {
    let refused = refused.map_or_else(String::new, |why| {
        format!("{}\n", crate::seed_refusal::notice(why))
    });
    format!(
        "\n\
         Sentinel first-boot setup (console {console})\n\
         \n\
         {refused}\
         This box has no configuration yet: no administrator and no address.\n\
         Four questions create an administrator and a management interface that\n\
         serves SSH and the web console. Nothing is saved, and nothing listens on\n\
         the network, until you confirm at the end. Ctrl-C starts again.\n\
         The same setup is offered on the box's other console; the first to\n\
         finish wins.\n"
    )
}

/// Ask the questions; `None` when the operator declined at the review.
fn ask_plan<F: FnMut() -> bool>(
    c: &mut Asker<F>,
    console: &str,
    base: &Appliance,
    refused: Option<&str>,
) -> Result<Option<Plan>> {
    say(&banner(console, refused));
    let nics = nic_choices()?;
    anyhow::ensure!(
        !nics.is_empty(),
        "this box has no network interface to manage it through"
    );

    let username = ask_until(c, "Administrator username", "admin", |answer| {
        check_username(base, answer).map(|()| answer.to_string())
    })?;
    let password = loop {
        let first = c.secret(&format!(
            "Password for {username} (at least {} characters, not shown)",
            wizard::MIN_PASSWORD_LEN
        ))?;
        let again = c.secret("Repeat the password")?;
        match wizard::password_problem(&first, &again) {
            None => break first,
            Some(problem) => say(&format!("  {problem}")),
        }
    };

    say("\nNetwork interfaces:");
    for (i, nic) in nics.iter().enumerate() {
        say(&format!(
            "  [{}] {:<15} {}  {}",
            i + 1,
            nic.name,
            nic.mac,
            nic.state
        ));
    }
    let nic = ask_until(c, "Management interface (number or name)", "1", |answer| {
        pick_nic(&nics, answer).cloned()
    })?;
    let mut address = ask_until(
        c,
        &format!(
            "Address for {}: `dhcp`, or a static address with its prefix length (e.g. 192.0.2.10/24)",
            nic.name
        ),
        "dhcp",
        |answer| parse_address(base, &nic.name, answer),
    )?;
    if let Address::Static { cidr, gateway } = &mut address {
        let answer = ask_until(c, "Default gateway (Enter for none)", "", |answer| {
            if !answer.is_empty() {
                check_gateway(base, &nic.name, cidr, answer)?;
            }
            Ok(answer.to_string())
        })?;
        *gateway = (!answer.is_empty()).then_some(answer);
    }
    let plan = Plan {
        username,
        password,
        nic: nic.name,
        mac: nic.mac,
        address,
    };
    say(&review(&plan));
    Ok(c.ask_yes("Save and apply this configuration?", true)?
        .then_some(plan))
}

// ── saving ──────────────────────────────────────────────────────────────────

/// Run `f` with standard output and error (and its children's) going to a
/// private buffer, and return that too. When the buffer cannot be made, the
/// output goes where it always went and nothing is returned.
fn captured<T>(f: impl FnOnce() -> T) -> (T, String) {
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    // SAFETY: plain descriptor syscalls on descriptors this function owns;
    // every one is checked, and the streams are put back before returning.
    unsafe {
        let buffer = libc::memfd_create(c"console-setup-output".as_ptr(), libc::MFD_CLOEXEC);
        if buffer < 0 {
            return (f(), String::new());
        }
        let saved = [
            libc::fcntl(libc::STDOUT_FILENO, libc::F_DUPFD_CLOEXEC, 3),
            libc::fcntl(libc::STDERR_FILENO, libc::F_DUPFD_CLOEXEC, 3),
        ];
        if saved.iter().any(|fd| *fd < 0)
            || libc::dup2(buffer, libc::STDOUT_FILENO) < 0
            || libc::dup2(buffer, libc::STDERR_FILENO) < 0
        {
            for (fd, target) in saved.iter().zip([libc::STDOUT_FILENO, libc::STDERR_FILENO]) {
                if *fd >= 0 {
                    libc::dup2(*fd, target);
                    libc::close(*fd);
                }
            }
            libc::close(buffer);
            return (f(), String::new());
        }
        let result = f();
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        for (fd, target) in saved.iter().zip([libc::STDOUT_FILENO, libc::STDERR_FILENO]) {
            libc::dup2(*fd, target);
            libc::close(*fd);
        }
        use std::io::Seek;
        use std::os::fd::FromRawFd;
        let mut file = std::fs::File::from_raw_fd(buffer);
        let mut text = String::new();
        if file.seek(std::io::SeekFrom::Start(0)).is_ok() {
            let mut bytes = Vec::new();
            let _ = file.read_to_end(&mut bytes);
            text = String::from_utf8_lossy(&bytes).into_owned();
        }
        (result, text)
    }
}

/// How far a commit and save got.
#[derive(Debug, PartialEq, Eq)]
enum Applied {
    Saved,
    /// Refused before anything live changed (a `set`, or the commit, which
    /// rolls itself back).
    Refused,
    /// Committed and running, but not saved.
    Unsaved,
}

/// Replay `lines`, commit and save, through the same path `sentinel configure`
/// takes on the box.
fn commit_and_save(lines: &[String], config: &Path) -> Result<Applied> {
    let act = repl::Apply::on();
    let mut session = Session::load_live(config)?;
    let mut ctx = Vec::new();
    let before = repl::failed_lines();
    for line in lines {
        repl::exec_line(&mut session, &act, &mut ctx, line);
        if repl::failed_lines() > before {
            return Ok(Applied::Refused);
        }
    }
    repl::exec_line(&mut session, &act, &mut ctx, "commit");
    if repl::failed_lines() > before {
        return Ok(Applied::Refused);
    }
    repl::exec_line(&mut session, &act, &mut ctx, "save");
    if repl::failed_lines() > before {
        return Ok(Applied::Unsaved);
    }
    Ok(Applied::Saved)
}

/// Put the factory configuration back live after a commit that could not be
/// saved, so the box runs what it will boot.
fn restore_factory(base: &Appliance) -> Result<()> {
    repl::restore_live(base, &repl::Apply::on())?;
    match std::fs::remove_file(Session::RUNNING) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
        _ => Ok(()),
    }
}

/// Validate, then commit and save `plan` — or leave the box as it was.
fn apply(
    plan: &Plan,
    base: &Appliance,
    console: &str,
    config: &Path,
    factory: &Path,
) -> Result<()> {
    let lines = setup_lines(plan);
    // The whole document first, with nothing live touched.
    plan::validated(base, &lines).context("the configuration was refused")?;
    let Some(_claim) = try_claim(console)? else {
        return Err(Stop::Superseded.into());
    };
    if !pending(config, factory)? {
        return Err(Stop::Superseded.into());
    }
    say("\nApplying the configuration ...");
    // From here until saved or put back, an interrupt or a closed console must
    // not stop half-way.
    let guard = crate::commit_guard::Guard::enter();
    let (applied, output) = captured(|| commit_and_save(&lines, config));
    let outcome = match applied {
        Ok(Applied::Saved) => Ok(()),
        Ok(Applied::Refused) => Err(anyhow::anyhow!("the configuration was refused")),
        Ok(Applied::Unsaved) | Err(_) => {
            let restored = restore_factory(base);
            let why = match &applied {
                Err(error) => format!("{error:#}"),
                Ok(_) => "the configuration could not be saved".into(),
            };
            Err(match restored {
                Ok(()) => anyhow::anyhow!("{why}; the factory configuration is back in place"),
                Err(error) => anyhow::anyhow!(
                    "{why}, and putting the factory configuration back failed: {error:#}"
                ),
            })
        }
    };
    drop(guard);
    crate::journal::note(
        if outcome.is_ok() {
            crate::journal::Severity::Info
        } else {
            crate::journal::Severity::Error
        },
        TAG,
        &format!("commit and save on {console}: {}", output.trim()),
    );
    if outcome.is_err() && !output.trim().is_empty() {
        say(output.trim_end());
    }
    outcome
}

// ── the end ─────────────────────────────────────────────────────────────────

fn wait_for_lease(nic: &str) -> Option<String> {
    let deadline = Instant::now() + SETTLE;
    loop {
        let found = std::process::Command::new(system::bin("ip"))
            .args(["-j", "-4", "address", "show", "dev", nic])
            .output()
            .ok()
            .filter(|out| out.status.success())
            .and_then(|out| ipv4_from_ip_json(&String::from_utf8_lossy(&out.stdout)));
        if found.is_some() || Instant::now() >= deadline {
            return found;
        }
        std::thread::sleep(POLL);
    }
}

/// Wait until the web console accepts connections, then read the
/// fingerprint of the certificate it serves (it writes the certificate
/// before it listens).
fn served_fingerprint(address: &str) -> Result<String> {
    let host = if address == "0.0.0.0" {
        "127.0.0.1"
    } else {
        address
    };
    let target: std::net::SocketAddr = format!("{host}:{WEB_PORT}")
        .parse()
        .context("the web console address")?;
    let deadline = Instant::now() + SETTLE;
    while std::net::TcpStream::connect_timeout(&target, POLL).is_err() {
        anyhow::ensure!(
            Instant::now() < deadline,
            "the web console did not start within {} s; `journalctl -u sentinel-api` says why",
            SETTLE.as_secs()
        );
        std::thread::sleep(POLL);
    }
    system::cert_sha256_fingerprint(Path::new(WEB_CERT))
}

/// After a successful save: where to go now.
fn report(plan: &Plan) -> Report {
    let address = match &plan.address {
        Address::Static { .. } => Some(plan.listen_address().to_string()),
        Address::Dhcp => {
            say(&format!("Waiting for {} to get an address ...", plan.nic));
            wait_for_lease(&plan.nic)
        }
    };
    Report {
        username: plan.username.clone(),
        nic: plan.nic.clone(),
        fingerprint: served_fingerprint(plan.listen_address()).map_err(|e| format!("{e:#}")),
        address,
    }
}

// ── the session ─────────────────────────────────────────────────────────────

/// How a wait for another console ended.
enum Elsewhere {
    Done,
    Abandoned,
}

fn wait_for_other(config: &Path, factory: &Path) -> Elsewhere {
    let mut told = false;
    loop {
        if !pending(config, factory).unwrap_or(true) {
            return Elsewhere::Done;
        }
        match held_elsewhere() {
            None => return Elsewhere::Abandoned,
            Some(console) if !told => {
                say(&format!(
                    "\n\nThe box is being set up on console {console}; waiting for it ..."
                ));
                told = true;
            }
            Some(_) => {}
        }
        std::thread::sleep(POLL);
    }
}

/// One pass: the questions, then the save. `Ok(None)`: declined at the review.
fn attempt(console: &str, config: &Path, factory: &Path) -> Result<Option<Plan>> {
    let superseded = || !pending(config, factory).unwrap_or(true) || held_elsewhere().is_some();
    let mut c: Asker<_> = prompt::Console {
        fd: libc::STDIN_FILENO,
        input: BufReader::new(ConsoleReader {
            fd: libc::STDIN_FILENO,
            superseded,
        }),
        out: std::io::stdout(),
        layout: Layout::Block,
    };
    // What the box runs now: the answers are checked as changes to it.
    let base = Appliance::load(factory).context("reading the factory configuration")?;
    let refused = crate::seed_refusal::current(config, Path::new(Session::RUNNING));
    let Some(plan) = ask_plan(
        &mut c,
        console,
        &base,
        refused.as_ref().map(|why| why.full.as_str()),
    )?
    else {
        return Ok(None);
    };
    apply(&plan, &base, console, config, factory)?;
    Ok(Some(plan))
}

/// Wait for Enter after an error, so a failure that repeats does not repeat
/// in a tight loop. Only the console closing ends the setup from here.
fn pause(config: &Path, factory: &Path) -> Result<()> {
    let superseded = || !pending(config, factory).unwrap_or(true) || held_elsewhere().is_some();
    let mut reader = BufReader::new(ConsoleReader {
        fd: libc::STDIN_FILENO,
        superseded,
    });
    say("Press Enter to start again.");
    let mut line = String::new();
    match std::io::BufRead::read_line(&mut reader, &mut line) {
        Err(error) if io_stop(&error) == Some(Stop::Closed) => Err(Stop::Closed.into()),
        _ => Ok(()),
    }
}

/// `ExecStart`: the setup on this process's console, until the box is set up
/// (here or elsewhere) or the console closes.
pub(crate) fn run(console: &str, config: &Path, factory: &Path) -> Result<()> {
    match session(console, config, factory) {
        // Not an error to report: systemd starts the setup again.
        Err(error) if stop_of(&error) == Some(Stop::Closed) => {
            say("\nThe console closed. Nothing was saved; the setup starts again.");
            std::process::exit(1)
        }
        outcome => outcome,
    }
}

fn session(console: &str, config: &Path, factory: &Path) -> Result<()> {
    catch_interrupt();
    loop {
        if !pending(config, factory)? {
            say("\nThis box is set up. Log in with the administrator account.");
            return Ok(());
        }
        let error = match attempt(console, config, factory) {
            Ok(Some(plan)) => {
                say(&render_report(&report(&plan)));
                crate::journal::note(
                    crate::journal::Severity::Info,
                    TAG,
                    &format!(
                        "first-boot setup completed on {console}: administrator {}, management interface {} in zone {MGMT_ZONE}",
                        plan.username, plan.nic
                    ),
                );
                return Ok(());
            }
            Ok(None) => {
                say("\nNothing was saved. Starting again.");
                continue;
            }
            Err(error) => error,
        };
        match stop_of(&error) {
            Some(Stop::Cancelled) => say("\n\nCancelled. Nothing was saved. Starting again."),
            Some(Stop::Closed) => return Err(error),
            Some(Stop::Superseded) => match wait_for_other(config, factory) {
                Elsewhere::Done => {
                    say(
                        "\n\nA configuration was saved elsewhere (another console or session).\n\
                         Log in with its administrator account.",
                    );
                    crate::journal::note(
                        crate::journal::Severity::Info,
                        TAG,
                        &format!("{console}: stopped asking, a configuration was saved elsewhere"),
                    );
                    return Ok(());
                }
                Elsewhere::Abandoned => {
                    say("\nThe other console did not finish; nothing was saved. Starting again.")
                }
            },
            None => {
                say(&format!("\nerror: {error:#}\nNothing was saved."));
                pause(config, factory)?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Appliance;

    #[test]
    fn the_banner_says_that_a_seed_was_refused_and_nothing_new_without_one() {
        let plain = "\nSentinel first-boot setup (console tty1)\n\n\
            This box has no configuration yet: no administrator and no address.\n\
            Four questions create an administrator and a management interface that\n\
            serves SSH and the web console. Nothing is saved, and nothing listens on\n\
            the network, until you confirm at the end. Ctrl-C starts again.\n\
            The same setup is offered on the box's other console; the first to\n\
            finish wins.\n";
        assert_eq!(banner("tty1", None), plain);
        let refused = banner("tty1", Some("/dev/sr0:/appliance.toml: line 3: bad"));
        assert!(refused.contains("refused:\n  /dev/sr0:/appliance.toml: line 3: bad\n"));
        // Beside the setup's own words, none of which is lost.
        for line in plain.lines() {
            assert!(refused.contains(line), "{line}");
        }
    }

    #[test]
    fn only_the_factory_document_itself_is_the_factory_state() {
        let factory = b"# factory\n[system]\nhostname = \"sentinel-fw\"\n";
        assert!(factory_state(Some(factory), factory));
        // Saved through any writer: canonical TOML, never the factory bytes.
        assert!(!factory_state(
            Some(b"[system]\nhostname = \"sentinel-fw\"\n"),
            factory
        ));
        // Imported, seeded or installed: another document.
        assert!(!factory_state(
            Some(b"[system]\nhostname = \"x\"\n"),
            factory
        ));
        // The boot seed always writes one; none at all is not this setup's case.
        assert!(!factory_state(None, factory));
        assert!(!factory_state(Some(b""), b""));
    }

    #[test]
    fn the_files_decide_and_a_save_ends_the_factory_state() {
        let dir =
            std::env::temp_dir().join(format!("sentinel-console-setup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let factory = dir.join("factory.toml");
        let config = dir.join("appliance.toml");
        let shipped = include_str!("../example-appliance.toml");
        std::fs::write(&factory, shipped).unwrap();
        assert!(
            !pending(&config, &factory).unwrap(),
            "no saved configuration"
        );
        crate::factory_seed::seed_factory(&factory, &config).unwrap();
        assert!(
            pending(&config, &factory).unwrap(),
            "seeded from the factory"
        );
        let saved = Appliance::from_toml(shipped).unwrap();
        crate::session::persist_appliance(&saved, &config, false).unwrap();
        assert!(
            !pending(&config, &factory).unwrap(),
            "the same settings, saved, are a saved configuration"
        );
        // A factory default that ships an account is never offered the setup.
        let with_login = format!(
            "{shipped}\n[[system.login]]\nusername = \"ops\"\nssh-key = [\"{}\"]\n",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops"
        );
        std::fs::write(&factory, &with_login).unwrap();
        std::fs::remove_file(&config).unwrap();
        crate::factory_seed::seed_factory(&factory, &config).unwrap();
        assert!(
            !pending(&config, &factory).unwrap(),
            "the factory has an account"
        );
        std::fs::write(&factory, shipped).unwrap();
        std::fs::remove_file(&config).unwrap();
        std::os::unix::fs::symlink(&factory, &config).unwrap();
        assert!(
            !pending(&config, &factory).unwrap(),
            "a symlink is never ours"
        );
        assert!(pending(&dir.join("missing"), &dir.join("absent")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn consoles_map_to_their_getty() {
        assert_eq!(getty_unit("tty1"), "getty@tty1.service");
        assert_eq!(getty_unit("ttyS0"), "serial-getty@ttyS0.service");
        assert_eq!(getty_unit("hvc0"), "serial-getty@hvc0.service");
        assert_eq!(getty_unit("tty"), "serial-getty@tty.service");
        assert!(console_name("ttyS0").is_ok());
        for bad in ["", "../tty1", "tty 1", "tty1/", "a".repeat(33).as_str()] {
            assert!(console_name(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn captured_output_includes_what_children_write() {
        // `captured` moves the process-wide descriptors 1 and 2, which every
        // test thread in this binary shares; run alone in a child process.
        use std::os::unix::process::CommandExt;
        if std::env::args().next().as_deref() != Some("sentinel-captured-output-child") {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg0("sentinel-captured-output-child")
                .args([
                    "--exact",
                    "console_setup::tests::captured_output_includes_what_children_write",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
            return;
        }
        let ((), text) = captured(|| {
            // Straight to the descriptor: the test harness captures `println!`.
            let line = b"from this process\n";
            assert_eq!(
                unsafe { libc::write(libc::STDOUT_FILENO, line.as_ptr().cast(), line.len()) },
                line.len() as isize
            );
            let _ = std::process::Command::new("sh")
                .args(["-c", "echo from a child >&2"])
                .status();
        });
        assert!(text.contains("from this process"), "{text:?}");
        assert!(text.contains("from a child"), "{text:?}");
    }
}
