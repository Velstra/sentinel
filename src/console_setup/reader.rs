//! Reading the console so that a question can be abandoned: by Ctrl-C, by
//! the console going away, and by another console finishing the setup.

use std::io::Read;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};

use super::POLL;

/// Why a question stopped being asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stop {
    /// Ctrl-C.
    Cancelled,
    /// The box was set up, or is being set up, on another console.
    Superseded,
    /// The console reached its end: Ctrl-D, or the line went away.
    Closed,
}

impl std::fmt::Display for Stop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Stop::Cancelled => "cancelled",
            Stop::Superseded => "set up on another console",
            Stop::Closed => "the console closed",
        })
    }
}

impl std::error::Error for Stop {}

/// The [`Stop`] an I/O error carries, if it is one.
pub(super) fn io_stop(error: &std::io::Error) -> Option<Stop> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<Stop>())
        .copied()
}

/// The [`Stop`] somewhere in `error`'s chain, if that is what ended it.
pub(crate) fn stop_of(error: &anyhow::Error) -> Option<Stop> {
    error.chain().find_map(|cause| {
        cause
            .downcast_ref::<Stop>()
            .copied()
            .or_else(|| cause.downcast_ref::<std::io::Error>().and_then(io_stop))
    })
}

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

extern "C" fn interrupted(_: libc::c_int) {
    // Async-signal-safe: a single atomic store.
    INTERRUPTED.store(true, Ordering::Relaxed);
}

/// Ctrl-C cancels the questions instead of ending the process. No
/// `SA_RESTART`, so a wait for input returns and sees it.
pub(super) fn catch_interrupt() {
    // SAFETY: a zeroed sigaction is a valid starting value; the handler only
    // performs an atomic store.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = interrupted as extern "C" fn(libc::c_int) as usize;
        libc::sigemptyset(&mut action.sa_mask);
        libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
    }
}

/// The console's input, read so that a question can be abandoned: by Ctrl-C,
/// and by `superseded` turning true while nobody is typing here.
pub(super) struct ConsoleReader<F: FnMut() -> bool> {
    pub(super) fd: RawFd,
    pub(super) superseded: F,
}

impl<F: FnMut() -> bool> Read for ConsoleReader<F> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let stop = |why: Stop| Err(std::io::Error::other(why));
        loop {
            if INTERRUPTED.swap(false, Ordering::Relaxed) {
                return stop(Stop::Cancelled);
            }
            let mut poll = libc::pollfd {
                fd: self.fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid pollfd.
            let ready = unsafe { libc::poll(&mut poll, 1, POLL.as_millis() as libc::c_int) };
            if ready < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if ready == 0 {
                if (self.superseded)() {
                    return stop(Stop::Superseded);
                }
                continue;
            }
            // SAFETY: reading into the caller's buffer.
            let n = unsafe { libc::read(self.fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 {
                let error = std::io::Error::last_os_error();
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                ) {
                    continue;
                }
                return Err(error);
            }
            if n == 0 {
                return stop(Stop::Closed);
            }
            return Ok(n as usize);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stop_is_found_through_io_errors_and_context() {
        let io = std::io::Error::other(Stop::Superseded);
        let error = anyhow::Error::from(io).context("reading input");
        assert_eq!(stop_of(&error), Some(Stop::Superseded));
        let error = anyhow::Error::from(Stop::Cancelled).context("asking");
        assert_eq!(stop_of(&error), Some(Stop::Cancelled));
        assert_eq!(stop_of(&anyhow::anyhow!("refused")), None);
    }

    /// The reader a question waits in: Ctrl-C, another console finishing and
    /// the console closing each end the wait, typed input is passed through.
    #[test]
    fn a_waiting_question_ends_on_interrupt_supersession_and_end_of_input() {
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let [read, write] = fds;
        let mut calls = 0;
        let mut reader = ConsoleReader {
            fd: read,
            superseded: || {
                calls += 1;
                calls > 1
            },
        };
        let mut buf = [0u8; 16];
        let error = reader.read(&mut buf).unwrap_err();
        assert_eq!(stop_of(&error.into()), Some(Stop::Superseded));

        let mut reader = ConsoleReader {
            fd: read,
            superseded: || false,
        };
        assert_eq!(
            unsafe { libc::write(write, b"admin\n".as_ptr().cast(), 6) },
            6
        );
        assert_eq!(reader.read(&mut buf).unwrap(), 6);
        INTERRUPTED.store(true, Ordering::Relaxed);
        let error = reader.read(&mut buf).unwrap_err();
        assert_eq!(stop_of(&error.into()), Some(Stop::Cancelled));
        unsafe { libc::close(write) };
        let error = reader.read(&mut buf).unwrap_err();
        assert_eq!(stop_of(&error.into()), Some(Stop::Closed));
        unsafe { libc::close(read) };
    }
}
