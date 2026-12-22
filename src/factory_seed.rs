//! First-boot seeding of the editable configuration from the image's factory
//! default.
//!
//! The seed must survive a power cut at any instant. A plain copy does not:
//! the next durable write on the data partition (apply-boot's own atomic
//! installs fsync the directory) journals the new file's inode while its
//! delayed-allocation data is still only in the page cache, so a power cut
//! in the following seconds leaves a ZERO-LENGTH `appliance.toml`. That file
//! is no longer "absent", so it was never seeded again, and every later boot
//! failed to parse it and came up without a data plane, routing or SSH.
//!
//! This seed is atomic (staged beside the destination, flushed, renamed into
//! place, directory flushed), so the destination is either absent or the
//! whole factory document. A zero-length destination can only be such an
//! interrupted seed: every product writer replaces the file atomically and an
//! empty document is never a valid configuration. It is restored from the
//! factory default instead of being kept.

use anyhow::{Context, Result};
use std::io::Write;
use std::path::Path;

use crate::seed_refusal::Reason;

/// The mode the former `cp` from the read-only store gave the seeded file.
/// Every later save replaces it through the regular atomic installer.
const SEED_MODE: u32 = 0o444;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Seed {
    /// A saved configuration exists; it is never touched.
    Kept,
    /// There was none: the factory default was installed.
    Seeded,
    /// It was empty (an interrupted first-boot seed): the factory default was
    /// installed in its place.
    Repaired,
}

/// A document imported from a local seed medium may carry secrets (password
/// hashes, VPN keys): the mode and group every saved configuration has.
pub(crate) const IMPORT_MODE: u32 = 0o640;

/// Whether `config` needs seeding: `None` when it already holds a document.
fn needs_seed(config: &Path) -> Result<Option<Seed>> {
    match std::fs::symlink_metadata(config) {
        Ok(info) if info.file_type().is_file() && info.len() > 0 => Ok(None),
        Ok(info) if info.file_type().is_file() => Ok(Some(Seed::Repaired)),
        Ok(_) => anyhow::bail!(
            "{} is not a regular file; not seeding over it",
            config.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Some(Seed::Seeded)),
        Err(error) => Err(error).with_context(|| format!("inspecting {}", config.display())),
    }
}

/// Install `contents` as `config`, crash-safe.
pub(crate) fn install_seed(
    config: &Path,
    contents: &[u8],
    mode: u32,
    group: Option<u32>,
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::AsRawFd;
    anyhow::ensure!(!contents.is_empty(), "refusing to seed an empty document");
    let parent = config
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // Stage beside the destination, flush, rename, flush the directory: the
    // destination is never visible with less than the whole document, and
    // the rename is durable before apply-boot reads it.
    let mut stage = crate::system::PrivateStage::create(parent, mode)
        .with_context(|| format!("staging the seed in {}", parent.display()))?;
    if let Some(gid) = group {
        anyhow::ensure!(
            unsafe { libc::fchown(stage.file.as_raw_fd(), !0, gid) } == 0,
            std::io::Error::last_os_error()
        );
    }
    // Creation mode is masked by umask; set it before any byte is written.
    stage
        .file
        .set_permissions(std::fs::Permissions::from_mode(mode))?;
    stage.file.write_all(contents)?;
    stage.file.sync_all()?;
    std::fs::rename(&stage.path, config)
        .with_context(|| format!("installing {}", config.display()))?;
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

/// Install `factory` as `config` unless `config` already holds a document.
pub(crate) fn seed_factory(factory: &Path, config: &Path) -> Result<Seed> {
    let Some(outcome) = needs_seed(config)? else {
        return Ok(Seed::Kept);
    };
    let contents = std::fs::read(factory)
        .with_context(|| format!("reading the factory default {}", factory.display()))?;
    anyhow::ensure!(
        !contents.is_empty(),
        "the factory default {} is empty",
        factory.display()
    );
    install_seed(config, &contents, SEED_MODE, None)?;
    Ok(outcome)
}

/// The factory default's hostname, for an imported configuration that names
/// none of its own.
fn factory_hostname(factory: &Path) -> String {
    std::fs::read_to_string(factory)
        .ok()
        .and_then(|text| crate::config::Appliance::from_toml(&text).ok())
        .map(|appliance| appliance.system.hostname)
        .unwrap_or_else(|| "sentinel".into())
}

/// `sentinel seed-factory`: the first step of the boot seed stage. With
/// `datasource`, an unseeded box first looks for a local seed medium (see
/// `cloud_seed`) and installs what it offers; anything else, including a
/// refused document, falls back to the factory default. Why it was refused is
/// left for the console (see `seed_refusal`).
pub(crate) fn run(factory: &Path, config: &Path, datasource: bool) -> Result<()> {
    let Some(outcome) = needs_seed(config)? else {
        return Ok(());
    };
    let imported = datasource.then(|| crate::cloud_seed::import(&factory_hostname(factory)));
    seed_from(factory, config, outcome, imported)
}

/// The seed once the medium has been read (`imported`, when it was asked).
fn seed_from(
    factory: &Path,
    config: &Path,
    outcome: Seed,
    imported: Option<crate::cloud_seed::Imported>,
) -> Result<()> {
    crate::seed_refusal::forget(config);
    let mut refused = None;
    if let Some(imported) = imported {
        match imported {
            crate::cloud_seed::Imported::Document { text, origin } => {
                // A failed write must not leave the box without a seed: the
                // factory default (console access) is installed instead.
                match install_seed(
                    config,
                    text.as_bytes(),
                    IMPORT_MODE,
                    crate::system::wheel_gid(),
                ) {
                    Ok(()) => {
                        eprintln!("imported the first-boot configuration from {origin}");
                        return Ok(());
                    }
                    Err(error) => {
                        eprintln!(
                            "warning: the first-boot configuration from {origin} could not be saved ({error:#}); the box starts from the factory default"
                        );
                        refused = Some(
                            Reason::plain(&format!("could not be saved: {error:#}")).after(&origin),
                        );
                    }
                }
            }
            crate::cloud_seed::Imported::Refused(why) => {
                eprintln!(
                    "warning: the first-boot configuration on the seed medium was refused, so the box starts from the factory default: {why}"
                );
                refused = Some(why);
            }
            crate::cloud_seed::Imported::Nothing(why) => {
                eprintln!("first-boot import: {why}; using the factory default")
            }
        }
    }
    // Before the factory default is installed: a power cut in between imports
    // again, one after it would leave a box that never says why. Only a notice,
    // so failing to leave it does not fail the boot.
    if let Some(why) = refused
        && let Err(error) = std::fs::read(factory)
            .map_err(Into::into)
            .and_then(|contents| crate::seed_refusal::record(config, &contents, &why))
    {
        eprintln!("warning: {error:#}");
    }
    seed_factory(factory, config)?;
    if outcome == Seed::Repaired {
        eprintln!(
            "warning: {} was empty (a first-boot seed interrupted by a power loss); restored the factory default",
            config.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const FACTORY: &str = "[system]\nhostname = \"sentinel-fw\"\n";

    struct Scratch(std::path::PathBuf);
    impl Scratch {
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn scratch(name: &str) -> (Scratch, std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "sentinel-factory-seed-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let state = dir.join("state");
        std::fs::create_dir_all(&state).unwrap();
        let factory = dir.join("factory.toml");
        std::fs::write(&factory, FACTORY).unwrap();
        let config = state.join("appliance.toml");
        (Scratch(dir), factory, config)
    }

    fn leftovers(config: &Path) -> Vec<String> {
        std::fs::read_dir(config.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name != "appliance.toml")
            .collect()
    }

    #[test]
    fn an_absent_configuration_is_seeded_from_the_factory_default() {
        let (_dir, factory, config) = scratch("absent");
        assert_eq!(seed_factory(&factory, &config).unwrap(), Seed::Seeded);
        assert_eq!(std::fs::read_to_string(&config).unwrap(), FACTORY);
        let mode = std::fs::metadata(&config).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, SEED_MODE);
        assert!(leftovers(&config).is_empty(), "{:?}", leftovers(&config));
    }

    /// The state a power cut seconds after the first boot left behind: the
    /// file exists, its contents never reached the disk.
    #[test]
    fn a_zero_length_configuration_left_by_a_power_cut_is_reseeded() {
        let (_dir, factory, config) = scratch("zero");
        std::fs::write(&config, "").unwrap();
        assert_eq!(seed_factory(&factory, &config).unwrap(), Seed::Repaired);
        assert_eq!(std::fs::read_to_string(&config).unwrap(), FACTORY);
        assert!(leftovers(&config).is_empty(), "{:?}", leftovers(&config));
        crate::config::Appliance::load_lenient(&config)
            .expect("the repaired configuration must load at boot");
    }

    #[test]
    fn a_saved_configuration_is_never_replaced() {
        let (_dir, factory, config) = scratch("saved");
        let saved = "[system]\nhostname = \"operator\"\n";
        std::fs::write(&config, saved).unwrap();
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(seed_factory(&factory, &config).unwrap(), Seed::Kept);
        assert_eq!(std::fs::read_to_string(&config).unwrap(), saved);
        let mode = std::fs::metadata(&config).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o640);
    }

    #[test]
    fn a_non_regular_destination_is_refused_not_replaced() {
        let (dir, factory, config) = scratch("symlink");
        let elsewhere = dir.path().join("elsewhere.toml");
        std::fs::write(&elsewhere, "").unwrap();
        std::os::unix::fs::symlink(&elsewhere, &config).unwrap();
        assert!(seed_factory(&factory, &config).is_err());
        assert!(
            std::fs::symlink_metadata(&config)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "");
    }

    #[test]
    fn an_imported_document_is_installed_private_and_never_over_a_saved_one() {
        let (_dir, factory, config) = scratch("imported");
        install_seed(
            &config,
            b"[system]\nhostname = \"imported\"\n",
            IMPORT_MODE,
            None,
        )
        .unwrap();
        let mode = std::fs::metadata(&config).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, IMPORT_MODE);
        assert!(leftovers(&config).is_empty(), "{:?}", leftovers(&config));
        // Seeded now: neither the importer nor the factory seed touches it.
        assert_eq!(needs_seed(&config).unwrap(), None);
        assert_eq!(seed_factory(&factory, &config).unwrap(), Seed::Kept);
        assert!(
            std::fs::read_to_string(&config)
                .unwrap()
                .contains("imported")
        );
        assert!(install_seed(&config, b"", IMPORT_MODE, None).is_err());
    }

    #[test]
    fn an_import_that_cannot_be_saved_falls_back_to_the_factory_default() {
        use crate::cloud_seed::Imported;
        let (_dir, factory, config) = scratch("importfail");
        // An empty document is refused by the writer, like a full disk would be.
        let failed = Imported::Document {
            text: String::new(),
            origin: "/dev/sr0:/appliance.toml".into(),
        };
        seed_from(&factory, &config, Seed::Seeded, Some(failed)).unwrap();
        assert_eq!(std::fs::read_to_string(&config).unwrap(), FACTORY);
        // Nothing but the reason, for the console.
        assert_eq!(leftovers(&config), ["seed-refused.json"]);
        // And a refusal or an empty medium seeds the factory default too.
        for imported in [
            Imported::Refused(Reason::plain("x")),
            Imported::Nothing("y".into()),
        ] {
            let (_dir, factory, config) = scratch("importnone");
            seed_from(&factory, &config, Seed::Seeded, Some(imported)).unwrap();
            assert_eq!(std::fs::read_to_string(&config).unwrap(), FACTORY);
        }
        let (_dir, factory, config) = scratch("imported-ok");
        let document = "[system]\nhostname = \"from-medium\"\n";
        let imported = Imported::Document {
            text: document.into(),
            origin: "/dev/sr0:/appliance.toml".into(),
        };
        seed_from(&factory, &config, Seed::Seeded, Some(imported)).unwrap();
        assert_eq!(std::fs::read_to_string(&config).unwrap(), document);
    }

    #[test]
    fn a_refused_seed_leaves_its_reason_and_every_other_outcome_none() {
        use crate::cloud_seed::Imported;
        use crate::seed_refusal::current;
        let document = |text: &str| Imported::Document {
            text: text.into(),
            origin: "/dev/sr0:/appliance.toml".into(),
        };
        let running = Path::new("/nonexistent/running.toml");
        for (name, imported, reason) in [
            (
                "why-refused",
                Some(Imported::Refused(Reason::plain(
                    "/dev/sr0:/appliance.toml: x",
                ))),
                Some("/dev/sr0:/appliance.toml: x"),
            ),
            (
                "why-unsaved",
                Some(document("")),
                Some("/dev/sr0:/appliance.toml: could not be saved"),
            ),
            ("why-nothing", Some(Imported::Nothing("y".into())), None),
            ("why-not-asked", None, None),
            (
                "why-imported",
                Some(document("[system]\nhostname = \"m\"\n")),
                None,
            ),
        ] {
            let (_dir, factory, config) = scratch(name);
            // An earlier first boot on this disk was refused for another reason.
            crate::seed_refusal::record(&config, FACTORY.as_bytes(), &Reason::plain("stale"))
                .unwrap();
            seed_from(&factory, &config, Seed::Seeded, imported).unwrap();
            let said = current(&config, running);
            match reason {
                Some(reason) => {
                    assert!(
                        said.as_ref().is_some_and(|s| s.full.starts_with(reason)),
                        "{name}: {said:?}"
                    );
                }
                None => {
                    assert_eq!(said, None, "{name}");
                    assert!(leftovers(&config).is_empty(), "{name}");
                }
            }
        }
    }

    #[test]
    fn the_factory_hostname_is_read_from_the_factory_default() {
        let (_dir, factory, _config) = scratch("hostname");
        assert_eq!(factory_hostname(&factory), "sentinel-fw");
        assert_eq!(factory_hostname(Path::new("/nonexistent")), "sentinel");
    }

    #[test]
    fn an_empty_factory_default_is_refused() {
        let (_dir, factory, config) = scratch("emptyfactory");
        std::fs::write(&factory, "").unwrap();
        assert!(seed_factory(&factory, &config).is_err());
        assert!(!config.exists());
    }
}
