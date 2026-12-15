//! Which console saves: the first to confirm creates the claim file
//! exclusively; the others see a live holder and stand down.

use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::STATE_DIR;

/// The file whose exclusive creation decides which console saves.
const CLAIM: &str = "claim";

/// The claim this process holds; removed when dropped.
pub(super) struct Claim(PathBuf);

impl Drop for Claim {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn alive(pid: libc::pid_t) -> bool {
    // SAFETY: signal 0 only asks whether the process exists.
    pid > 0
        && (unsafe { libc::kill(pid, 0) } == 0
            || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM))
}

/// Who holds the claim: its process and console.
fn claim_holder() -> Option<(libc::pid_t, String)> {
    let text = std::fs::read_to_string(Path::new(STATE_DIR).join(CLAIM)).ok()?;
    let (pid, console) = text.trim().split_once(' ')?;
    Some((pid.parse().ok()?, console.to_string()))
}

/// The console another live setup process claimed, if one did.
pub(super) fn held_elsewhere() -> Option<String> {
    let (pid, console) = claim_holder()?;
    // SAFETY: getpid cannot fail.
    (pid != unsafe { libc::getpid() } && alive(pid)).then_some(console)
}

/// Take the claim for `console`. `None` when another live console holds it.
pub(super) fn try_claim(console: &str) -> Result<Option<Claim>> {
    use std::os::unix::fs::OpenOptionsExt;
    let path = Path::new(STATE_DIR).join(CLAIM);
    for _ in 0..2 {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(mut file) => {
                // SAFETY: getpid cannot fail.
                let pid = unsafe { libc::getpid() };
                let claim = Claim(path.clone());
                file.write_all(format!("{pid} {console}\n").as_bytes())
                    .context("writing the setup claim")?;
                return Ok(Some(claim));
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                if held_elsewhere().is_some() {
                    return Ok(None);
                }
                // A claim its process left behind when it died.
                let _ = std::fs::remove_file(&path);
            }
            Err(error) => return Err(error).context("taking the setup claim"),
        }
    }
    Ok(None)
}

/// Remove a claim its process left behind when it died.
pub(super) fn clear_stale() {
    if let Some((pid, _)) = claim_holder()
        && !alive(pid)
    {
        let _ = std::fs::remove_file(Path::new(STATE_DIR).join(CLAIM));
    }
}
