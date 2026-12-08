//! Reading a secret from a terminal without echoing it.
//!
//! The order is the whole point, and getpass(3) has it right: echo goes off
//! BEFORE the prompt is shown. Shown first, the prompt invites the answer while
//! the terminal still echoes, and whatever lands in that window (an operator
//! typing ahead, a paste, a driver that answers the moment it sees the prompt)
//! is printed back in clear on the console.

use std::io::{self, BufRead, Write};
use std::os::fd::RawFd;

use anyhow::{Context, Result};

/// Echo turned off on a terminal for as long as this lives. Dropping it puts
/// the saved settings back, so an error, an early return or a panic between
/// the prompt and the answer still leaves the console as it was found.
struct EchoOff {
    fd: RawFd,
    saved: libc::termios,
}

impl EchoOff {
    /// `None` when `fd` is not a terminal (a piped answer file): there is no
    /// echo to turn off. On a terminal whose echo cannot be turned off this
    /// refuses rather than reading the secret in clear.
    fn engage(fd: RawFd) -> io::Result<Option<Self>> {
        // SAFETY: an all-zero termios is a valid value for tcgetattr to fill.
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `saved` is a valid, writable termios.
        if unsafe { libc::tcgetattr(fd, &mut saved) } != 0 {
            return Ok(None);
        }
        let mut quiet = saved;
        quiet.c_lflag &= !libc::ECHO;
        // TCSANOW, not TCSAFLUSH: flushing would discard input that is already
        // queued, and that input is the answer.
        set_termios(fd, &quiet)?;
        Ok(Some(Self { fd, saved }))
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        // Nothing useful is left to do if this fails: the error being returned
        // (or the panic unwinding) is the one the operator needs to see.
        let _ = set_termios(self.fd, &self.saved);
    }
}

fn set_termios(fd: RawFd, termios: &libc::termios) -> io::Result<()> {
    loop {
        // SAFETY: `termios` is a valid termios borrowed for the call.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, termios) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Show `prompt` on `out` and read one line from `input`, with echo off on the
/// terminal `fd` from before the prompt appears until the line has been read.
/// Returns the line as typed, newline included.
pub(crate) fn read_secret(
    fd: RawFd,
    prompt: &str,
    out: &mut impl Write,
    input: &mut impl BufRead,
) -> Result<String> {
    let quiet = EchoOff::engage(fd).context("turning off echo before asking for a secret")?;
    let mut line = String::new();
    let read = write!(out, "{prompt}")
        .and_then(|()| out.flush())
        .and_then(|()| input.read_line(&mut line));
    if let Some(quiet) = quiet {
        drop(quiet);
        // The newline the operator typed was swallowed with the echo; put it
        // back so the next prompt starts on its own line.
        let _ = writeln!(out);
    }
    read.context("reading input")?;
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::time::{Duration, Instant};

    const ANSWER: &str = "hunter2-typed-ahead";
    const END: &str = "--transcript-end--";

    /// A pseudo-terminal pair: `slave` is the console the installer sees,
    /// `master` is the operator (or `expect`) on the other side.
    struct Pty {
        master: File,
        slave: File,
    }

    impl Pty {
        fn open() -> Self {
            // SAFETY: plain libc calls on descriptors this function owns; every
            // result is checked before it is used.
            unsafe {
                let master = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
                assert!(master >= 0, "posix_openpt: {}", io::Error::last_os_error());
                let master = File::from_raw_fd(master);
                assert_eq!(libc::grantpt(master.as_raw_fd()), 0);
                assert_eq!(libc::unlockpt(master.as_raw_fd()), 0);
                let mut name = [0 as libc::c_char; 128];
                assert_eq!(
                    libc::ptsname_r(master.as_raw_fd(), name.as_mut_ptr(), name.len()),
                    0
                );
                let slave = libc::open(name.as_ptr(), libc::O_RDWR | libc::O_NOCTTY);
                assert!(slave >= 0, "open slave: {}", io::Error::last_os_error());
                Self {
                    master,
                    slave: File::from_raw_fd(slave),
                }
            }
        }

        fn echo_on(&self) -> bool {
            // SAFETY: as in `EchoOff::engage`.
            let mut termios: libc::termios = unsafe { std::mem::zeroed() };
            assert_eq!(
                unsafe { libc::tcgetattr(self.slave.as_raw_fd(), &mut termios) },
                0
            );
            termios.c_lflag & libc::ECHO != 0
        }

        /// The operator answers: write the line into the terminal and wait
        /// until the line discipline has taken it in (a canonical-mode slave
        /// polls readable only once a whole line is queued). Echo is decided
        /// at that moment, so the waiting makes the outcome deterministic.
        fn type_line(&self, text: &str) {
            (&self.master)
                .write_all(format!("{text}\n").as_bytes())
                .unwrap();
            assert!(
                poll_readable(self.slave.as_raw_fd()),
                "the typed line never reached the terminal"
            );
        }

        /// Everything the console showed: the prompt, any echo, and a marker
        /// written last, so reading up to it collects all that came before.
        fn transcript(&self) -> String {
            (&self.slave)
                .write_all(format!("{END}\n").as_bytes())
                .unwrap();
            let mut seen = Vec::new();
            let mut chunk = [0u8; 256];
            while !String::from_utf8_lossy(&seen).contains(END) {
                assert!(
                    poll_readable(self.master.as_raw_fd()),
                    "transcript ended early: {:?}",
                    String::from_utf8_lossy(&seen)
                );
                let n = io::Read::read(&mut &self.master, &mut chunk).unwrap();
                seen.extend_from_slice(&chunk[..n]);
            }
            String::from_utf8_lossy(&seen).into_owned()
        }
    }

    fn poll_readable(fd: RawFd) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        while Instant::now() < deadline {
            // SAFETY: one valid pollfd.
            if unsafe { libc::poll(&mut pfd, 1, 100) } > 0 {
                return true;
            }
        }
        false
    }

    /// The console as the installer writes to it, with an operator who
    /// answers the instant the prompt is flushed: the fastest typist there is,
    /// and exactly what `expect` does.
    struct AnswersOnPrompt<'a> {
        pty: &'a Pty,
        prompted: bool,
    }

    impl Write for AnswersOnPrompt<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.prompted |= !bytes.is_empty();
            (&self.pty.slave).write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            if std::mem::take(&mut self.prompted) {
                self.pty.type_line(ANSWER);
            }
            Ok(())
        }
    }

    #[test]
    fn an_answer_typed_the_instant_the_prompt_appears_is_not_echoed() {
        let pty = Pty::open();
        assert!(pty.echo_on(), "a fresh terminal echoes");
        let mut out = AnswersOnPrompt {
            pty: &pty,
            prompted: false,
        };
        let mut input = io::BufReader::new(&pty.slave);

        let line = read_secret(pty.slave.as_raw_fd(), "Password: ", &mut out, &mut input).unwrap();

        assert_eq!(line, format!("{ANSWER}\n"));
        assert!(pty.echo_on(), "echo was not restored");
        let shown = pty.transcript();
        assert!(shown.contains("Password: "), "{shown:?}");
        assert!(!shown.contains(ANSWER), "the secret was echoed: {shown:?}");
    }

    /// The harness above can fail: the ordering this module replaced (prompt
    /// first, echo off after) shows the answer through the very same terminal.
    #[test]
    fn prompting_before_turning_echo_off_leaks_the_answer() {
        let pty = Pty::open();
        let mut out = AnswersOnPrompt {
            pty: &pty,
            prompted: false,
        };
        let mut input = io::BufReader::new(&pty.slave);

        write!(out, "Password: ").unwrap();
        out.flush().unwrap();
        let quiet = EchoOff::engage(pty.slave.as_raw_fd()).unwrap();
        let mut line = String::new();
        input.read_line(&mut line).unwrap();
        drop(quiet);

        assert_eq!(line, format!("{ANSWER}\n"));
        assert!(pty.transcript().contains(ANSWER));
    }

    #[test]
    fn echo_comes_back_when_reading_the_answer_fails() {
        struct Broken;
        impl io::Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("console went away"))
            }
        }
        let pty = Pty::open();
        let mut out = Vec::new();

        let read = read_secret(
            pty.slave.as_raw_fd(),
            "Password: ",
            &mut out,
            &mut io::BufReader::new(Broken),
        );

        assert!(read.is_err());
        assert!(pty.echo_on(), "a failed read left echo off");
        assert_eq!(out, b"Password: \n");
    }

    #[test]
    fn echo_comes_back_when_the_prompt_cannot_be_shown() {
        struct Full;
        impl Write for Full {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::other("console full"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let pty = Pty::open();

        let read = read_secret(
            pty.slave.as_raw_fd(),
            "Password: ",
            &mut Full,
            &mut io::Cursor::new(b"never read\n"),
        );

        assert!(read.is_err());
        assert!(pty.echo_on(), "a failed prompt left echo off");
    }

    #[test]
    fn a_piped_answer_is_read_as_is() {
        let null = File::open("/dev/null").unwrap();
        let mut out = Vec::new();

        let line = read_secret(
            null.as_raw_fd(),
            "Password: ",
            &mut out,
            &mut io::Cursor::new(b"from-a-file\nrest\n"),
        )
        .unwrap();

        assert_eq!(line, "from-a-file\n");
        // No terminal, so no swallowed newline to put back.
        assert_eq!(out, b"Password: ");
    }
}
