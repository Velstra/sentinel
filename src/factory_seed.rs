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

/// Install `factory` as `config` unless `config` already holds a document.
pub(crate) fn seed_factory(factory: &Path, config: &Path) -> Result<Seed> {
    let outcome = match std::fs::symlink_metadata(config) {
        Ok(info) if info.file_type().is_file() && info.len() > 0 => return Ok(Seed::Kept),
        Ok(info) if info.file_type().is_file() => Seed::Repaired,
        Ok(_) => anyhow::bail!(
            "{} is not a regular file; not seeding over it",
            config.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Seed::Seeded,
        Err(error) => {
            return Err(error).with_context(|| format!("inspecting {}", config.display()));
        }
    };
    let contents = std::fs::read(factory)
        .with_context(|| format!("reading the factory default {}", factory.display()))?;
    anyhow::ensure!(
        !contents.is_empty(),
        "the factory default {} is empty",
        factory.display()
    );
    let parent = config
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // Stage beside the destination, flush, rename, flush the directory: the
    // destination is never visible with less than the whole document, and
    // the rename is durable before apply-boot reads it.
    let mut stage = crate::system::PrivateStage::create(parent, SEED_MODE)
        .with_context(|| format!("staging the factory default in {}", parent.display()))?;
    stage.file.write_all(&contents)?;
    stage.file.sync_all()?;
    std::fs::rename(&stage.path, config)
        .with_context(|| format!("installing {}", config.display()))?;
    std::fs::File::open(parent)?.sync_all()?;
    Ok(outcome)
}

/// `sentinel seed-factory`: the first step of the boot seed stage.
pub(crate) fn run(factory: &Path, config: &Path) -> Result<()> {
    if seed_factory(factory, config)? == Seed::Repaired {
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
    fn an_empty_factory_default_is_refused() {
        let (_dir, factory, config) = scratch("emptyfactory");
        std::fs::write(&factory, "").unwrap();
        assert!(seed_factory(&factory, &config).is_err());
        assert!(!config.exists());
    }
}
