//! How long a commit waits for the firewall agent to load.
//!
//! The agent opens its socket only after its programs are loaded, which takes
//! more than 20 seconds on a slow box with one processor. systemd calls the
//! unit active all that time. So a commit gives every service [`WINDOW`], and
//! waits on for an agent that is still the same process, until [`LIMIT`] has
//! passed since that process started. One that died or was started again by
//! systemd gets no more than the window. What the last agent pinned filters the
//! traffic meanwhile.
//!
//! The limit counts from the start of the process and not of the wait. So an
//! agent that hangs is waited for once, and every later wait for it is short.
//!
//! The boot verifier does not wait longer, see [`never_wait_longer`].

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const UNIT: &str = "velstra.service";
const PROPERTIES: &str = "--property=ActiveState,MainPID,NRestarts,ExecMainStartTimestampMonotonic";

/// How long a commit waits for a service in any case.
pub(crate) const WINDOW: Duration = Duration::from_secs(15);
/// How long an agent may take to load, from the start of its process.
pub(crate) const LIMIT: Duration = Duration::from_secs(90);

/// Whether this process gives an agent the window only.
static WINDOW_ONLY: AtomicBool = AtomicBool::new(false);

/// Give an agent no more than the window from now on, in this process. For the
/// boot verifier: it has its own longer wait for the agent, and after that it
/// tries one configuration after the other within the time limit of its unit.
/// With a longer wait for each, the last one, which keeps the box reachable,
/// would not have its turn.
pub(crate) fn never_wait_longer() {
    WINDOW_ONLY.store(true, Ordering::Relaxed);
}

pub(crate) fn may_wait_longer() -> bool {
    !WINDOW_ONLY.load(Ordering::Relaxed)
}

/// The agent that a longer wait is for, if there may be one.
fn loading(may_wait_longer: bool, look: impl FnOnce() -> Option<Process>) -> Option<Process> {
    if may_wait_longer { look() } else { None }
}

/// What an agent that hangs costs before another one starts: the window of a
/// caller that asks it, then systemd's limit for stopping it (the default, 90
/// seconds). An agent that is loading does not stop before it is through.
pub(crate) const HUNG: Duration = WINDOW.saturating_add(Duration::from_secs(90));

/// Between two looks. A look costs processor time that a loading agent needs, so
/// after the window there are fewer.
const PAUSE: Duration = Duration::from_millis(50);
const LONG_PAUSE: Duration = Duration::from_millis(500);

/// One process of the agent, as systemd counts them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Process {
    pid: u32,
    restarts: u32,
    /// When it started, on the clock of [`uptime`].
    started: Duration,
}

/// CLOCK_MONOTONIC, the clock of systemd's timestamps.
fn uptime() -> Duration {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is a valid place for the result.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) };
    Duration::new(now.tv_sec as u64, now.tv_nsec as u32)
}

impl Process {
    /// The process the unit runs now, if it is active.
    fn now() -> Option<Self> {
        let output = std::process::Command::new(crate::system::bin("systemctl"))
            .args(["show", PROPERTIES, UNIT])
            .output()
            .ok()?;
        Self::parse(std::str::from_utf8(&output.stdout).ok()?)
    }

    /// One that starts now.
    #[cfg(test)]
    pub(crate) fn fresh(pid: u32, restarts: u32) -> Option<Self> {
        Self::started_at(pid, restarts, uptime())
    }

    #[cfg(test)]
    fn started_at(pid: u32, restarts: u32, started: Duration) -> Option<Self> {
        Some(Self {
            pid,
            restarts,
            started,
        })
    }

    /// What is left of `limit`, which counts from the start of the process.
    fn left(self, limit: Duration) -> Duration {
        (self.started + limit).saturating_sub(uptime())
    }

    fn parse(properties: &str) -> Option<Self> {
        let value = |name: &str| {
            let mut lines = properties.lines().filter_map(|line| line.split_once('='));
            lines.find(|(key, _)| *key == name).map(|(_, value)| value)
        };
        let pid = value("MainPID")?.parse().ok()?;
        let restarts = value("NRestarts")?.parse().ok()?;
        let started = value("ExecMainStartTimestampMonotonic")?.parse().ok()?;
        (value("ActiveState")? == "active" && pid != 0).then_some(Self {
            pid,
            restarts,
            started: Duration::from_micros(started),
        })
    }
}

/// What to do after a look that found the service not ready.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Next {
    /// Look again after this pause.
    Again(Duration),
    /// The window has passed, and no agent is loading.
    Stop,
    /// The agent runs, but both the window and its limit have passed.
    TooLong,
}

/// One wait for a service.
pub(crate) struct Wait<L> {
    window_ends: Instant,
    limit: Duration,
    first: Option<Process>,
    look: L,
}

/// A wait for the firewall agent, which may take until [`LIMIT`].
pub(crate) fn for_agent() -> Wait<impl FnMut() -> Option<Process>> {
    Wait::new(WINDOW, LIMIT, || loading(may_wait_longer(), Process::now))
}

/// A wait for any other service.
pub(crate) fn for_service(window: Duration) -> Wait<impl FnMut() -> Option<Process>> {
    Wait::new(window, window, || None)
}

impl<L: FnMut() -> Option<Process>> Wait<L> {
    pub(crate) fn new(window: Duration, limit: Duration, mut look: L) -> Self {
        let window_ends = Instant::now() + window;
        let first = look();
        Self {
            window_ends,
            limit,
            first,
            look,
        }
    }

    pub(crate) fn next(&mut self) -> Next {
        if Instant::now() < self.window_ends {
            return Next::Again(PAUSE);
        }
        if self.first.is_none() || (self.look)() != self.first {
            return Next::Stop;
        }
        match self.agent_has_left() {
            Duration::ZERO => Next::TooLong,
            left => Next::Again(LONG_PAUSE.min(left)),
        }
    }

    fn agent_has_left(&self) -> Duration {
        self.first
            .map_or(Duration::ZERO, |agent| agent.left(self.limit))
    }

    /// The time until the window ends, or after that until the limit does.
    pub(crate) fn left(&self) -> Duration {
        match self.window_ends.saturating_duration_since(Instant::now()) {
            Duration::ZERO => self.agent_has_left(),
            window => window,
        }
    }

    /// The reason to give up after [`Next::TooLong`].
    pub(crate) fn too_long(&self) -> String {
        format!(
            "the firewall agent has run for more than {} seconds, but is not ready",
            self.limit.as_secs()
        )
    }
}

/// Tells the operator and the journal, once, that a commit waits longer for the
/// agent. Dropped when the wait is over.
///
/// It has a thread of its own: an operator's commit waits in a privileged helper
/// whose output nobody sees before it ends.
pub(crate) struct Notice {
    over: Option<std::sync::mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Notice {
    pub(crate) fn watch() -> Self {
        let look = || loading(may_wait_longer(), Process::now);
        Self::watch_with(WINDOW, LIMIT, look, |line| {
            eprintln!("{line}");
            crate::journal::note(crate::journal::Severity::Info, "sentinel-commit", line);
        })
    }

    fn watch_with(
        window: Duration,
        limit: Duration,
        mut look: impl FnMut() -> Option<Process> + Send + 'static,
        say: impl FnOnce(&str) + Send + 'static,
    ) -> Self {
        let (over, wait) = std::sync::mpsc::channel::<()>();
        let watch = move || {
            let first = look();
            let ended = wait.recv_timeout(window);
            let is_waiting = ended == Err(std::sync::mpsc::RecvTimeoutError::Timeout);
            let is_loading = |agent: Process| !agent.left(limit).is_zero();
            if is_waiting && first.is_some_and(is_loading) && look() == first {
                say("the firewall agent is still loading, waiting for it");
            }
        };
        Self {
            over: Some(over),
            // Without the line a commit is as good.
            thread: std::thread::Builder::new().spawn(watch).ok(),
        }
    }
}

impl Drop for Notice {
    fn drop(&mut self) {
        drop(self.over.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    const SHORT: Duration = Duration::from_millis(40);
    const LONG: Duration = Duration::from_millis(400);

    fn process(pid: u32, restarts: u32) -> Option<Process> {
        Process::started_at(pid, restarts, Duration::from_secs(1))
    }

    #[test]
    fn systemd_names_the_process_only_of_an_active_unit() {
        let shown = |state: &str, pid: u32| {
            Process::parse(&format!(
                "ActiveState={state}\nMainPID={pid}\nNRestarts=2\n\
                 ExecMainStartTimestampMonotonic=1500000\n"
            ))
        };
        let started = Duration::from_millis(1500);
        assert_eq!(shown("active", 812), Process::started_at(812, 2, started));
        // Between two tries of a crash loop, then failed, then stopped.
        assert_eq!(shown("activating", 0), None);
        assert_eq!(shown("failed", 0), None);
        assert_eq!(shown("deactivating", 812), None);
        assert_eq!(shown("active", 0), None);
        assert_eq!(Process::parse(""), None);
    }

    #[test]
    fn the_same_process_gets_until_the_limit() {
        let agent = Process::fresh(812, 0);
        let mut wait = Wait::new(SHORT, LONG, || agent);
        assert_eq!(wait.next(), Next::Again(PAUSE));
        std::thread::sleep(SHORT);
        assert!(matches!(wait.next(), Next::Again(pause) if pause > PAUSE));
        assert!(wait.left() > SHORT);
        std::thread::sleep(LONG);
        assert_eq!(wait.next(), Next::TooLong);
    }

    /// Waited for before: the next wait for it is not a long one again.
    #[test]
    fn an_agent_past_its_limit_gets_the_window_only() {
        let agent = Process::started_at(812, 0, uptime().saturating_sub(LONG));
        let mut wait = Wait::new(SHORT, LONG, || agent);
        assert_eq!(wait.next(), Next::Again(PAUSE));
        assert!(wait.left() <= SHORT);
        std::thread::sleep(SHORT);
        assert_eq!(wait.next(), Next::TooLong);
    }

    #[test]
    fn an_agent_that_died_or_was_restarted_gets_the_window_only() {
        for later in [None, process(813, 1), process(812, 1)] {
            let mut looks = [process(812, 0), later].into_iter();
            let mut wait = Wait::new(SHORT, LONG, || looks.next().unwrap());
            assert_eq!(wait.next(), Next::Again(PAUSE));
            std::thread::sleep(SHORT);
            assert_eq!(wait.next(), Next::Stop, "{later:?}");
        }
        // It did not run at the start: which process is loading is unknown.
        let mut looks = [None, process(812, 0)].into_iter();
        let mut wait = Wait::new(SHORT, LONG, || looks.next().flatten());
        std::thread::sleep(SHORT);
        assert_eq!(wait.next(), Next::Stop);
    }

    #[test]
    fn another_service_gets_the_window_only() {
        let mut wait = for_service(SHORT);
        assert_eq!(wait.next(), Next::Again(PAUSE));
        std::thread::sleep(SHORT);
        assert_eq!(wait.next(), Next::Stop);
    }

    /// The boot verifier: the wait and the silence are those of a service that
    /// is not the agent, however the agent does.
    #[test]
    fn the_boot_verifier_gives_an_agent_that_loads_the_window_only() {
        let agent = Process::fresh(812, 0);
        let mut wait = Wait::new(SHORT, LONG, || loading(false, || agent));
        assert_eq!(wait.next(), Next::Again(PAUSE));
        std::thread::sleep(SHORT);
        assert_eq!(wait.next(), Next::Stop);
        assert_eq!(loading(true, || agent), agent);
    }

    #[test]
    fn the_operator_is_told_once_and_only_of_a_longer_wait() {
        let told = |first: Option<Process>, later: Option<Process>, lasts: Duration| {
            let (said, lines) = mpsc::channel();
            let mut looks = [first, later].into_iter();
            let notice = Notice::watch_with(
                SHORT,
                LONG,
                move || looks.next().flatten(),
                move |line| said.send(line.to_string()).unwrap(),
            );
            std::thread::sleep(lasts);
            drop(notice);
            lines.iter().collect::<Vec<_>>()
        };
        let agent = Process::fresh(812, 0);
        assert_eq!(
            told(agent, agent, LONG / 2),
            ["the firewall agent is still loading, waiting for it"]
        );
        let agent = Process::fresh(812, 0);
        assert!(told(agent, agent, Duration::ZERO).is_empty());
        assert!(told(agent, process(813, 1), LONG / 2).is_empty());
        assert!(told(Process::fresh(812, 0), None, LONG / 2).is_empty());
        // Loaded long ago, and only slow with its answer.
        let loaded = Process::started_at(812, 0, uptime().saturating_sub(LONG));
        assert!(told(loaded, loaded, LONG / 2).is_empty());
    }
}
