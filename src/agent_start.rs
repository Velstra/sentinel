//! How long a commit waits for the firewall agent to load.
//!
//! The agent opens its socket only after its programs are loaded, which takes
//! more than 20 seconds on a slow box with one processor. systemd calls the
//! unit active all that time. So a commit gives every service [`WINDOW`], and an
//! agent that is still the same running process up to [`LIMIT`]. One that died
//! or was started again by systemd gets no more than the window. What the last
//! agent pinned filters the traffic meanwhile.

use std::time::{Duration, Instant};

const UNIT: &str = "velstra.service";

/// How long a commit waits for a service in any case.
pub(crate) const WINDOW: Duration = Duration::from_secs(15);
/// How long it waits for an agent that is still loading.
pub(crate) const LIMIT: Duration = Duration::from_secs(90);

/// Between two looks. A look costs processor time that a loading agent needs, so
/// after the window there are fewer.
const PAUSE: Duration = Duration::from_millis(50);
const LONG_PAUSE: Duration = Duration::from_millis(500);

/// One process of the agent, as systemd counts them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Process {
    pid: u32,
    restarts: u32,
}

impl Process {
    /// The process the unit runs now, if it is active.
    fn now() -> Option<Self> {
        let output = std::process::Command::new(crate::system::bin("systemctl"))
            .args(["show", "--property=ActiveState,MainPID,NRestarts", UNIT])
            .output()
            .ok()?;
        Self::parse(std::str::from_utf8(&output.stdout).ok()?)
    }

    #[cfg(test)]
    pub(crate) fn with(pid: u32, restarts: u32) -> Option<Self> {
        Some(Self { pid, restarts })
    }

    fn parse(properties: &str) -> Option<Self> {
        let value = |name: &str| {
            let mut lines = properties.lines().filter_map(|line| line.split_once('='));
            lines.find(|(key, _)| *key == name).map(|(_, value)| value)
        };
        let pid = value("MainPID")?.parse().ok()?;
        let restarts = value("NRestarts")?.parse().ok()?;
        (value("ActiveState")? == "active" && pid != 0).then_some(Self { pid, restarts })
    }
}

/// What to do after a look that found the service not ready.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Next {
    /// Look again after this pause.
    Again(Duration),
    /// The window has passed, and no agent is loading.
    Stop,
    /// The agent is still loading, but the limit has passed.
    TooLong,
}

/// One wait for a service.
pub(crate) struct Wait<L> {
    start: Instant,
    window: Duration,
    limit: Duration,
    first: Option<Process>,
    look: L,
}

/// A wait for the firewall agent, which may take until [`LIMIT`].
pub(crate) fn for_agent() -> Wait<impl FnMut() -> Option<Process>> {
    Wait::new(WINDOW, LIMIT, Process::now)
}

/// A wait for any other service.
pub(crate) fn for_service(window: Duration) -> Wait<impl FnMut() -> Option<Process>> {
    Wait::new(window, window, || None)
}

impl<L: FnMut() -> Option<Process>> Wait<L> {
    pub(crate) fn new(window: Duration, limit: Duration, mut look: L) -> Self {
        let start = Instant::now();
        let first = look();
        Self {
            start,
            window,
            limit,
            first,
            look,
        }
    }

    pub(crate) fn next(&mut self) -> Next {
        let elapsed = self.start.elapsed();
        if elapsed < self.window {
            return Next::Again(PAUSE);
        }
        if self.first.is_none() || (self.look)() != self.first {
            return Next::Stop;
        }
        if elapsed < self.limit {
            Next::Again(LONG_PAUSE.min(self.limit - elapsed))
        } else {
            Next::TooLong
        }
    }

    /// The time until the window ends, or after that until the limit does.
    pub(crate) fn left(&self) -> Duration {
        let elapsed = self.start.elapsed();
        let end = if elapsed < self.window {
            self.window
        } else {
            self.limit
        };
        end.saturating_sub(elapsed)
    }

    /// The reason to give up after [`Next::TooLong`].
    pub(crate) fn too_long(&self) -> String {
        format!(
            "the firewall agent runs, but has not finished loading within {} seconds",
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
        Self::watch_with(WINDOW, Process::now, |line| {
            eprintln!("{line}");
            crate::journal::note(crate::journal::Severity::Info, "sentinel-commit", line);
        })
    }

    fn watch_with(
        window: Duration,
        mut look: impl FnMut() -> Option<Process> + Send + 'static,
        say: impl FnOnce(&str) + Send + 'static,
    ) -> Self {
        let (over, wait) = std::sync::mpsc::channel::<()>();
        let watch = move || {
            let first = look();
            let ended = wait.recv_timeout(window);
            let is_waiting = ended == Err(std::sync::mpsc::RecvTimeoutError::Timeout);
            if is_waiting && first.is_some() && look() == first {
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
        Process::with(pid, restarts)
    }

    #[test]
    fn systemd_names_the_process_only_of_an_active_unit() {
        let shown = |state: &str, pid: u32| {
            Process::parse(&format!(
                "ActiveState={state}\nMainPID={pid}\nNRestarts=2\n"
            ))
        };
        assert_eq!(shown("active", 812), process(812, 2));
        // Between two tries of a crash loop, then failed, then stopped.
        assert_eq!(shown("activating", 0), None);
        assert_eq!(shown("failed", 0), None);
        assert_eq!(shown("deactivating", 812), None);
        assert_eq!(shown("active", 0), None);
        assert_eq!(Process::parse(""), None);
    }

    #[test]
    fn the_same_process_gets_until_the_limit() {
        let mut wait = Wait::new(SHORT, LONG, || process(812, 0));
        assert_eq!(wait.next(), Next::Again(PAUSE));
        std::thread::sleep(SHORT);
        assert!(matches!(wait.next(), Next::Again(pause) if pause > PAUSE));
        assert!(wait.left() > SHORT);
        std::thread::sleep(LONG);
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

    #[test]
    fn the_operator_is_told_once_and_only_of_a_longer_wait() {
        let told = |later: Option<Process>, lasts: Duration| {
            let (said, lines) = mpsc::channel();
            let mut looks = [process(812, 0), later].into_iter();
            let notice = Notice::watch_with(
                SHORT,
                move || looks.next().flatten(),
                move |line| said.send(line.to_string()).unwrap(),
            );
            std::thread::sleep(lasts);
            drop(notice);
            lines.iter().collect::<Vec<_>>()
        };
        let lines = told(process(812, 0), LONG);
        assert_eq!(
            lines,
            ["the firewall agent is still loading, waiting for it"]
        );
        assert!(told(process(812, 0), Duration::ZERO).is_empty());
        assert!(told(process(813, 1), LONG).is_empty());
        assert!(told(None, LONG).is_empty());
    }
}
