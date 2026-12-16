//! The line-by-line questions the installer and the first-boot console setup
//! ask: one answer per line, a default in brackets, secrets read with echo off.
//!
//! Both front ends ask the same way so an operator who has seen one has seen
//! the other. They differ only in where the answer is typed:
//!
//! * [`Layout::Inline`] puts it after the question (`Username [admin]: `), the
//!   installer's long-standing form.
//! * [`Layout::Block`] ends the question with a line break and takes the answer
//!   on its own `> ` line. A serial console shows a question only once its line
//!   is complete in some clients and loggers; ending it first means whoever is
//!   at the other end of the line always sees what is being asked.

use std::io::{BufRead, Write};
use std::os::fd::RawFd;

use anyhow::{Context, Result};

/// Where an answer is typed: after the question, or on a line of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Layout {
    Inline,
    Block,
}

/// The text shown for a question with an optional default.
pub(crate) fn question(msg: &str, default: &str, layout: Layout) -> String {
    let asked = if default.is_empty() {
        msg.to_string()
    } else {
        format!("{msg} [{default}]")
    };
    match layout {
        Layout::Inline => format!("{asked}: "),
        Layout::Block => format!("{asked}:\n> "),
    }
}

/// The answer to a yes/no question; `None` when it is neither.
pub(crate) fn yes_no(answer: &str, default_yes: bool) -> Option<bool> {
    match answer.trim().to_ascii_lowercase().as_str() {
        "" => Some(default_yes),
        "y" | "yes" | "j" | "ja" => Some(true),
        "n" | "no" | "nein" => Some(false),
        _ => None,
    }
}

/// A console to ask on: the terminal `fd` (for echo control), where answers
/// are read from and where questions are written.
pub(crate) struct Console<R: BufRead, W: Write> {
    pub(crate) fd: RawFd,
    pub(crate) input: R,
    pub(crate) out: W,
    pub(crate) layout: Layout,
}

/// The process's own standard input and output, asked the installer's way.
pub(crate) fn stdio() -> Console<std::io::StdinLock<'static>, std::io::Stdout> {
    Console {
        fd: libc::STDIN_FILENO,
        input: std::io::stdin().lock(),
        out: std::io::stdout(),
        layout: Layout::Inline,
    }
}

impl<R: BufRead, W: Write> Console<R, W> {
    /// Show `shown` and read one line, newline included (empty at the end of
    /// the input: a reader that must not take that as an answer says so itself).
    pub(crate) fn line(&mut self, shown: &str) -> Result<String> {
        write!(self.out, "{shown}")
            .and_then(|()| self.out.flush())
            .context("writing to the console")?;
        let mut line = String::new();
        self.input.read_line(&mut line).context("reading input")?;
        Ok(line)
    }

    /// Ask a question with a default; an empty answer takes the default.
    pub(crate) fn ask(&mut self, msg: &str, default: &str) -> Result<String> {
        let got = self.line(&question(msg, default, self.layout))?;
        let got = got.trim();
        Ok(if got.is_empty() {
            default.to_string()
        } else {
            got.to_string()
        })
    }

    /// Ask a yes/no question. Anything that is not a yes is a no, as the
    /// installer always had it.
    pub(crate) fn ask_yes(&mut self, msg: &str, default_yes: bool) -> Result<bool> {
        let d = if default_yes { "Y/n" } else { "y/N" };
        let got = self.line(&question(msg, d, self.layout))?;
        Ok(yes_no(&got, default_yes).unwrap_or(false))
    }

    /// Ask for a secret: echo goes off before the question is shown (see
    /// `secret_prompt`). Returns the line without its line ending; nothing
    /// else is trimmed, so a password keeps every character it was typed with.
    pub(crate) fn secret(&mut self, msg: &str) -> Result<String> {
        let shown = question(msg, "", self.layout);
        let line =
            crate::secret_prompt::read_secret(self.fd, &shown, &mut self.out, &mut self.input)?;
        Ok(line.trim_end_matches(['\n', '\r']).to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn console(input: &str, layout: Layout) -> Console<&[u8], Vec<u8>> {
        Console {
            // Not a terminal: no echo to turn off.
            fd: -1,
            input: input.as_bytes(),
            out: Vec::new(),
            layout,
        }
    }

    #[test]
    fn the_installer_layout_is_unchanged_and_the_block_layout_ends_the_line() {
        assert_eq!(
            question("Username", "admin", Layout::Inline),
            "Username [admin]: "
        );
        assert_eq!(
            question("SSH public key (Enter for none)", "", Layout::Inline),
            "SSH public key (Enter for none): "
        );
        assert_eq!(
            question("Username", "admin", Layout::Block),
            "Username [admin]:\n> "
        );
    }

    #[test]
    fn an_empty_answer_takes_the_default() {
        let mut c = console("\n  eth1 \n", Layout::Block);
        assert_eq!(c.ask("Interface", "eth0").unwrap(), "eth0");
        assert_eq!(c.ask("Interface", "eth0").unwrap(), "eth1");
        // As the installer always had it: no input at all is no answer.
        assert_eq!(c.ask("Interface", "eth0").unwrap(), "eth0");
        assert_eq!(
            String::from_utf8(c.out).unwrap(),
            "Interface [eth0]:\n> Interface [eth0]:\n> Interface [eth0]:\n> "
        );
    }

    #[test]
    fn a_secret_keeps_its_spaces_and_loses_only_the_line_ending() {
        let mut c = console("  two  words \r\n", Layout::Inline);
        assert_eq!(c.secret("Password").unwrap(), "  two  words ");
    }

    #[test]
    fn yes_and_no_are_read_in_both_languages_and_anything_else_is_neither() {
        assert_eq!(yes_no("", true), Some(true));
        assert_eq!(yes_no(" Y ", false), Some(true));
        assert_eq!(yes_no("ja", false), Some(true));
        assert_eq!(yes_no("no", true), Some(false));
        assert_eq!(yes_no("maybe", true), None);
        let mut c = console("maybe\n", Layout::Inline);
        assert!(!c.ask_yes("Continue?", true).unwrap());
    }
}
