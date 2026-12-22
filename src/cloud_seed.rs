//! First-boot configuration from a LOCAL config drive (audit 2026-11-27 §2.3).
//!
//! A factory image imported into a cloud boots with no address, no account and
//! no SSH key: unreachable unless its data partition was seeded offline. This
//! reads the two local seed media clouds attach, on an UNSEEDED box only:
//!
//! * a NoCloud seed — iso9660 or vfat labelled `cidata`;
//! * an OpenStack config drive — iso9660 or vfat labelled `config-2`.
//!
//! In order, the first that is present decides:
//!
//! 1. `/appliance.toml` on either medium: the whole configuration.
//! 2. `openstack/latest/user_data` (config drive, at most 64 KiB) when it is a
//!    valid appliance document. Anything else there — cloud-init input
//!    (`#cloud-config`, a script, MIME), other TOML, an invalid document — is
//!    ignored with a journal line, and the metadata decides.
//! 3. `openstack/latest/meta_data.json` (config drive): its public SSH keys and
//!    hostname, put into a minimal configuration that makes the box reachable —
//!    DHCP and SSH on the first NIC, keys for `admin`, everything else dropped.
//!
//! A document is validated exactly like a received one (strict schema, capacity,
//! the data plane's own validator). A refused document leaves the box on its
//! factory default and says why, in the journal and on the console
//! (`seed_refusal`), without quoting a secret; it is never partly applied.
//! Nothing is read from the network (no metadata service), the medium is
//! mounted read-only without devices, set-id or exec, every file is
//! size-bounded and opened without following a symlink, and the result is
//! installed with the factory seed's crash-safe writer. The caller only asks
//! when there is no saved configuration, so an import never replaces one, and a
//! later boot with the medium still attached changes nothing.

use std::ffi::CString;
use std::io::Read;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};

use crate::config::Appliance;
use crate::{seed_refusal, system};

/// Labels cloud-init accepts, compared without regard to case (vfat stores
/// them upper case).
const NOCLOUD_LABEL: &str = "cidata";
const CONFIG_DRIVE_LABEL: &str = "config-2";
const FILESYSTEMS: [&str; 2] = ["iso9660", "vfat"];
/// The same bound the offline seeding tool puts on a configuration.
const MAX_DOCUMENT_BYTES: u64 = 4 * 1024 * 1024;
const MAX_METADATA_BYTES: u64 = 256 * 1024;
/// Nova accepts at most 64 KiB of user data; anything larger is not from it.
const MAX_USER_DATA_BYTES: u64 = 64 * 1024;
/// More keys than any real instance carries; bounds what one medium can add.
const MAX_KEYS: usize = 32;
const MAX_KEY_BYTES: usize = 16 * 1024;
const APPLIANCE: &str = "appliance.toml";
const USER_DATA: &str = "openstack/latest/user_data";
const META_DATA: &str = "openstack/latest/meta_data.json";
const MOUNT_PARENT: &str = "/run/sentinel";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    NoCloud,
    ConfigDrive,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Source {
    pub(crate) device: String,
    pub(crate) fstype: String,
    pub(crate) kind: Kind,
}

/// What the medium offered.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Imported {
    /// A validated configuration and where it came from.
    Document { text: String, origin: String },
    /// No medium, or nothing on it for this box.
    Nothing(String),
    /// A document was there and was refused, or could not be read. The text
    /// names the place and quotes no secret.
    Refused(String),
}

/// The seed medium in `lsblk -J -l -p -o PATH,LABEL,FSTYPE` output, if there
/// is exactly one. `Err` when more than one would qualify: which one the cloud
/// meant cannot be told, so none is read.
pub(crate) fn select_source(lsblk_json: &str) -> Result<Option<Source>> {
    let parsed: serde_json::Value = serde_json::from_str(lsblk_json).context("parsing lsblk")?;
    let devices = parsed
        .get("blockdevices")
        .and_then(|v| v.as_array())
        .context("lsblk printed no blockdevices")?;
    let mut found = Vec::new();
    for device in devices {
        let field = |name: &str| device.get(name).and_then(|v| v.as_str()).unwrap_or("");
        let fstype = field("fstype");
        if !FILESYSTEMS.contains(&fstype) {
            continue;
        }
        let label = field("label").to_ascii_lowercase();
        let kind = match label.as_str() {
            NOCLOUD_LABEL => Kind::NoCloud,
            CONFIG_DRIVE_LABEL => Kind::ConfigDrive,
            _ => continue,
        };
        found.push(Source {
            device: field("path").to_string(),
            fstype: fstype.to_string(),
            kind,
        });
    }
    match found.len() {
        0 => Ok(None),
        1 => Ok(found.pop()),
        _ => anyhow::bail!(
            "{} seed media are attached ({}); none is read",
            found.len(),
            found
                .iter()
                .map(|s| s.device.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// Read `relative` below `root` without following any symlink on the way,
/// refusing anything but a regular file of at most `limit` bytes. `None` when
/// it does not exist.
pub(crate) fn read_beneath(root: &Path, relative: &str, limit: u64) -> Result<Option<Vec<u8>>> {
    let open = |at: libc::c_int, name: &[u8], flags: libc::c_int| -> std::io::Result<OwnedFd> {
        let name = CString::new(name).map_err(|_| std::io::ErrorKind::InvalidInput)?;
        let fd = unsafe {
            libc::openat(
                at,
                name.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    };
    let not_found = |error: &std::io::Error| error.kind() == std::io::ErrorKind::NotFound;
    let mut directory = match open(
        libc::AT_FDCWD,
        root.as_os_str().as_bytes(),
        libc::O_DIRECTORY | libc::O_RDONLY,
    ) {
        Ok(fd) => fd,
        Err(error) => return Err(error).with_context(|| format!("opening {}", root.display())),
    };
    let parts: Vec<&str> = relative.split('/').collect();
    anyhow::ensure!(
        parts
            .iter()
            .all(|p| !p.is_empty() && *p != "." && *p != ".."),
        "invalid path {relative:?}"
    );
    let (file, directories) = parts.split_last().context("empty path")?;
    use std::os::fd::AsRawFd;
    for part in directories {
        directory = match open(
            directory.as_raw_fd(),
            part.as_bytes(),
            libc::O_DIRECTORY | libc::O_RDONLY,
        ) {
            Ok(fd) => fd,
            Err(error) if not_found(&error) => return Ok(None),
            Err(error) => return Err(error).with_context(|| format!("opening {relative}")),
        };
    }
    let fd = match open(
        directory.as_raw_fd(),
        file.as_bytes(),
        libc::O_RDONLY | libc::O_NONBLOCK,
    ) {
        Ok(fd) => fd,
        Err(error) if not_found(&error) => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("opening {relative}")),
    };
    let mut handle = std::fs::File::from(fd);
    let meta = handle.metadata()?;
    anyhow::ensure!(meta.is_file(), "{relative} is not a regular file");
    anyhow::ensure!(
        meta.len() <= limit,
        "{relative} is larger than {limit} bytes"
    );
    let mut bytes = Vec::new();
    handle.by_ref().take(limit + 1).read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() as u64 <= limit,
        "{relative} is larger than {limit} bytes"
    );
    Ok(Some(bytes))
}

/// The configuration must pass every check a received document passes.
pub(crate) fn validate(text: &str) -> Result<()> {
    let appliance = Appliance::from_toml(text)?;
    crate::compile::check_capacity(&appliance)?;
    crate::agent_contract::check(&appliance)?;
    Ok(())
}

/// The first-line markers by which cloud-init recognises its own user-data
/// formats (`#cloud-config` also covers `-archive` and `-jsonp`, `#include`
/// also covers `#include-once`). Gzip input is not UTF-8 and never reaches
/// this list.
const CLOUD_INIT_MARKERS: [&str; 8] = [
    "#cloud-config",
    "#!",
    "#include",
    "#cloud-boothook",
    "#upstart-job",
    "#part-handler",
    "## template:",
    "Content-Type:",
];

/// `user_data` that is an appliance document, not cloud-init input. Anything
/// cloud-init would act on starts with one of [`CLOUD_INIT_MARKERS`]; a
/// document that is not even TOML is not ours either. Those are ignored, not
/// refused. A plain `#` is only a TOML comment: the shipped example, `sentinel
/// config init` and most hand-written documents start with one, and treating
/// it as cloud-init left such a box on the factory default, unreachable.
pub(crate) fn appliance_user_data(bytes: &[u8]) -> Option<&str> {
    let text = unmarked_text(bytes)?;
    text.parse::<toml::Table>().ok().map(|_| text)
}

/// `user_data` that no marker gives to cloud-init.
fn unmarked_text(bytes: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(bytes).ok()?;
    let head = text.trim_start();
    let not_ours = head.is_empty()
        || CLOUD_INIT_MARKERS
            .iter()
            .any(|marker| head.starts_with(marker));
    (!not_ours).then_some(text)
}

/// Why `user_data` that may have been an appliance document is not even TOML;
/// `None` for what is clearly somebody else's input.
fn unparsable_user_data(bytes: &[u8]) -> Option<String> {
    let text = unmarked_text(bytes)?;
    let error = text.parse::<toml::Table>().err()?;
    Some(format!(
        "neither cloud-init input nor TOML: {}",
        seed_refusal::explain(text, &error.into())
    ))
}

/// A string as a TOML literal (quoted and escaped).
fn quoted(value: &str) -> String {
    toml::Value::String(value.to_string()).to_string()
}

/// The first DNS label of a metadata hostname, if it is a valid hostname.
fn hostname_from(metadata: &serde_json::Value) -> Option<String> {
    ["hostname", "name"].iter().find_map(|field| {
        let label = metadata
            .get(*field)?
            .as_str()?
            .split('.')
            .next()?
            .to_ascii_lowercase();
        crate::config::validate_hostname(&label).ok()?;
        Some(label)
    })
}

/// The public SSH keys an OpenStack `meta_data.json` carries, in a stable
/// order, each a single line: `public_keys` (name -> key) and the newer
/// `keys` list (`type = "ssh"`).
fn keys_from(metadata: &serde_json::Value) -> Result<Vec<String>> {
    let mut keys: Vec<String> = Vec::new();
    if let Some(map) = metadata.get("public_keys").and_then(|v| v.as_object()) {
        let mut names: Vec<&String> = map.keys().collect();
        names.sort();
        keys.extend(
            names
                .into_iter()
                .filter_map(|n| map[n].as_str().map(str::to_string)),
        );
    }
    if let Some(list) = metadata.get("keys").and_then(|v| v.as_array()) {
        keys.extend(
            list.iter()
                .filter(|k| k.get("type").and_then(|t| t.as_str()) == Some("ssh"))
                .filter_map(|k| k.get("data").and_then(|d| d.as_str()).map(str::to_string)),
        );
    }
    let mut lines: Vec<String> = Vec::new();
    for key in keys {
        let line = key.trim().to_string();
        anyhow::ensure!(
            line.len() <= MAX_KEY_BYTES && !line.contains(['\n', '\r']),
            "a public key in meta_data.json is not a single OpenSSH key line"
        );
        if !line.is_empty() && !lines.contains(&line) {
            lines.push(line);
        }
    }
    anyhow::ensure!(
        lines.len() <= MAX_KEYS,
        "meta_data.json carries more than {MAX_KEYS} public keys"
    );
    anyhow::ensure!(
        !lines.is_empty(),
        "meta_data.json carries no public SSH key, so nothing could log in"
    );
    Ok(lines)
}

/// The minimal configuration built from OpenStack metadata: `admin` with the
/// instance's keys, DHCP on `nic` (bound to its MAC), and a management zone
/// that admits DHCP replies and SSH to the box and drops the rest.
pub(crate) fn metadata_document(
    metadata_json: &[u8],
    nic: &crate::link_names::Nic,
    factory_hostname: &str,
) -> Result<String> {
    let metadata: serde_json::Value =
        serde_json::from_slice(metadata_json).context("meta_data.json is not JSON")?;
    let keys = keys_from(&metadata)?;
    let hostname = hostname_from(&metadata).unwrap_or_else(|| factory_hostname.to_string());
    let keys = keys
        .iter()
        .map(|k| quoted(k))
        .collect::<Vec<_>>()
        .join(", ");
    Ok(format!(
        r#"# Imported on the first boot from the OpenStack config drive's
# meta_data.json: its SSH keys log in as admin, and the first NIC takes an
# address by DHCP and admits SSH. Everything else is the factory default.
[system]
hostname = {hostname}

[[system.group]]
name = "admins"
permission = "read-write"

[[system.login]]
username = "admin"
group = "admins"
ssh-key = [{keys}]

[zone.mgmt]
default_action = "drop"

[zone.firewall]
local = true

[[interface]]
name = {name}
hw-id = {mac}
zone = "mgmt"
address = "dhcp"

[[rule]]
name = "mgmt-dhcp"
from = "mgmt"
proto = "udp"
port = "68"
action = "accept"

[[rule]]
name = "mgmt-ssh"
from = "mgmt"
to = "firewall"
proto = "tcp"
port = "22"
action = "accept"

[services.ssh]
enable = true
"#,
        hostname = quoted(&hostname),
        name = quoted(&nic.name),
        mac = quoted(&nic.mac),
    ))
}

/// What the mounted medium at `root` offers. `first_nic` is asked only when
/// the metadata route needs it.
pub(crate) fn document_from(
    root: &Path,
    source: &Source,
    first_nic: impl FnOnce() -> Option<crate::link_names::Nic>,
    factory_hostname: &str,
) -> Imported {
    let origin = |file: &str| format!("{}:/{file}", source.device);
    let checked = |text: String, file: &str| match validate(&text) {
        Ok(()) => Imported::Document {
            text,
            origin: origin(file),
        },
        Err(error) => Imported::Refused(format!(
            "{}: {}",
            origin(file),
            seed_refusal::explain(&text, &error)
        )),
    };
    let read =
        |file: &str, limit: u64| read_beneath(root, file, limit).with_context(|| origin(file));
    match read(APPLIANCE, MAX_DOCUMENT_BYTES) {
        Err(error) => return Imported::Refused(format!("{error:#}")),
        Ok(Some(bytes)) => {
            return match String::from_utf8(bytes) {
                Ok(text) => checked(text, APPLIANCE),
                Err(_) => Imported::Refused(format!("{} is not UTF-8", origin(APPLIANCE))),
            };
        }
        Ok(None) => {}
    }
    if source.kind == Kind::NoCloud {
        return Imported::Nothing(format!("{} holds no {APPLIANCE}", source.device));
    }
    // user_data is shared with cloud-init and other tools: it is ours only
    // when it is a complete, valid appliance document. Anything else is
    // ignored (and said so), and the metadata route decides. If that does not
    // configure the box either, user data that may have been meant for it is
    // the reason.
    let mut passed_over = None;
    match read(USER_DATA, MAX_USER_DATA_BYTES) {
        Err(error) => {
            eprintln!("first-boot import: ignoring user_data: {error:#}");
            passed_over = Some(format!("{error:#}"));
        }
        Ok(Some(bytes)) => match appliance_user_data(&bytes) {
            None => {
                eprintln!(
                    "first-boot import: ignoring {}: cloud-init input, not an appliance document",
                    origin(USER_DATA)
                );
                passed_over =
                    unparsable_user_data(&bytes).map(|why| format!("{}: {why}", origin(USER_DATA)));
            }
            Some(text) => match validate(text) {
                Ok(()) => {
                    return Imported::Document {
                        text: text.to_string(),
                        origin: origin(USER_DATA),
                    };
                }
                Err(error) => {
                    let why = format!(
                        "{}: not a valid appliance document: {}",
                        origin(USER_DATA),
                        seed_refusal::explain(text, &error)
                    );
                    eprintln!("first-boot import: ignoring {why}");
                    passed_over = Some(why);
                }
            },
        },
        Ok(None) => {}
    }
    let from_metadata = match read(META_DATA, MAX_METADATA_BYTES) {
        Err(error) => Imported::Refused(format!("{error:#}")),
        Ok(None) => Imported::Nothing(format!(
            "{} holds no {APPLIANCE}, appliance user_data or {META_DATA}",
            source.device
        )),
        Ok(Some(bytes)) => {
            let document = first_nic()
                .context("this box has no NIC to put the address on")
                .and_then(|nic| metadata_document(&bytes, &nic, factory_hostname));
            match document {
                Ok(text) => checked(text, META_DATA),
                Err(error) => Imported::Refused(format!("{}: {error:#}", origin(META_DATA))),
            }
        }
    };
    match (from_metadata, passed_over) {
        (Imported::Nothing(_), Some(why)) => Imported::Refused(why),
        (Imported::Refused(metadata), Some(why)) => Imported::Refused(format!("{why}; {metadata}")),
        (imported, _) => imported,
    }
}

/// A private, read-only mount of the medium, undone on drop.
struct Mounted(PathBuf);

impl Mounted {
    fn new(source: &Source) -> Result<Self> {
        let mut random = [0u8; 8];
        getrandom::getrandom(&mut random)
            .map_err(|error| anyhow::anyhow!("mount point entropy: {error}"))?;
        let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let point = Path::new(MOUNT_PARENT).join(format!(".seed-medium-{suffix}"));
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&point)
            .with_context(|| format!("creating {}", point.display()))?;
        let mut options = String::from("ro,nosuid,nodev,noexec");
        if source.fstype == "vfat" {
            options.push_str(",uid=0,gid=0,fmask=0177,dmask=0077");
        }
        let status = Command::new(system::bin("mount"))
            .args(["-t", &source.fstype, "-o", &options, &source.device])
            .arg(&point)
            .status()
            .context("running mount")?;
        if !status.success() {
            let _ = std::fs::remove_dir(&point);
            anyhow::bail!("mounting {} failed ({status})", source.device);
        }
        Ok(Self(point))
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        let unmounted = Command::new(system::bin("umount"))
            .arg(&self.0)
            .status()
            .is_ok_and(|s| s.success());
        if unmounted {
            let _ = std::fs::remove_dir(&self.0);
        } else {
            eprintln!("warning: could not unmount {}", self.0.display());
        }
    }
}

fn first_nic() -> Option<crate::link_names::Nic> {
    match crate::link_names::present() {
        Ok(nics) => nics.into_iter().min_by_key(|n| n.ifindex),
        Err(error) => {
            eprintln!("warning: listing the NICs: {error:#}");
            None
        }
    }
}

/// Look for a seed medium and read what it offers. Never fails: every problem
/// is an [`Imported::Nothing`] or [`Imported::Refused`] the caller reports.
pub(crate) fn import(factory_hostname: &str) -> Imported {
    // Block devices (a CD-ROM's medium included) are announced by udev.
    crate::link_names::settle_udev();
    let listing = match Command::new(system::bin("lsblk"))
        .args(["-J", "-l", "-p", "-o", "PATH,LABEL,FSTYPE"])
        .output()
    {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).into_owned(),
        Ok(out) => return Imported::Nothing(format!("lsblk failed ({})", out.status)),
        Err(error) => return Imported::Nothing(format!("running lsblk: {error}")),
    };
    let source = match select_source(&listing) {
        Ok(Some(source)) => source,
        Ok(None) => return Imported::Nothing("no config drive or NoCloud seed is attached".into()),
        Err(error) => return Imported::Refused(format!("{error:#}")),
    };
    let mounted = match Mounted::new(&source) {
        Ok(mounted) => mounted,
        Err(error) => return Imported::Refused(format!("{error:#}")),
    };
    document_from(&mounted.0, &source, first_nic, factory_hostname)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExam test";

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn medium(name: &str, files: &[(&str, &str)]) -> Scratch {
        let root =
            std::env::temp_dir().join(format!("sentinel-cloud-seed-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        for (path, contents) in files {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }
        Scratch(root)
    }

    fn nic() -> crate::link_names::Nic {
        crate::link_names::Nic {
            ifindex: 2,
            name: "enp3s0".into(),
            mac: "fa:16:3e:00:00:01".into(),
            altnames: Vec::new(),
            up: false,
        }
    }

    fn source(kind: Kind) -> Source {
        Source {
            device: "/dev/sr0".into(),
            fstype: "iso9660".into(),
            kind,
        }
    }

    fn metadata(extra: &str) -> String {
        format!(
            r#"{{"uuid": "0c8c1c3e", "hostname": "edge-1.novalocal", "name": "edge-1",
               "public_keys": {{"ops": "{KEY}"}}{extra}}}"#
        )
    }

    const REACHABLE: &str = r#"
[system]
hostname = "from-cidata"
[[system.group]]
name = "admins"
permission = "read-write"
[[system.login]]
username = "admin"
group = "admins"
ssh-key = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExam test"]
[services.ssh]
enable = true
"#;

    #[test]
    fn the_documented_example_is_importable() {
        validate(include_str!("../examples/cloud-first-boot.toml")).unwrap();
    }

    #[test]
    fn exactly_one_labelled_iso9660_or_vfat_medium_is_selected() {
        let listing = |rows: &str| format!(r#"{{"blockdevices": [{rows}]}}"#);
        let row = |path: &str, label: &str, fstype: &str| {
            format!(r#"{{"path": "{path}", "label": "{label}", "fstype": "{fstype}"}}"#)
        };
        let disk = row("/dev/vda6", "data", "ext4");
        assert_eq!(select_source(&listing(&disk)).unwrap(), None);
        let iso = row("/dev/sr0", "config-2", "iso9660");
        assert_eq!(
            select_source(&listing(&format!("{disk}, {iso}"))).unwrap(),
            Some(source(Kind::ConfigDrive))
        );
        let vfat = row("/dev/vdb", "CIDATA", "vfat");
        assert_eq!(
            select_source(&listing(&vfat)).unwrap().unwrap().kind,
            Kind::NoCloud
        );
        // The label on a filesystem we do not read is not a seed.
        assert_eq!(
            select_source(&listing(&row("/dev/vdb", "cidata", "ext4"))).unwrap(),
            None
        );
        assert!(select_source(&listing(&format!("{iso}, {vfat}"))).is_err());
        // A null label (lsblk prints null) is not a seed either.
        let null = r#"{"path": "/dev/vdc", "label": null, "fstype": "vfat"}"#;
        assert_eq!(select_source(&listing(null)).unwrap(), None);
    }

    #[test]
    fn an_appliance_document_on_the_medium_is_imported_when_valid() {
        let scratch = medium("nocloud", &[("appliance.toml", REACHABLE)]);
        let imported = document_from(&scratch.0, &source(Kind::NoCloud), || None, "sentinel-fw");
        assert_eq!(
            imported,
            Imported::Document {
                text: REACHABLE.into(),
                origin: "/dev/sr0:/appliance.toml".into()
            }
        );
    }

    #[test]
    fn an_invalid_appliance_document_is_refused_not_partly_applied() {
        let bad = format!("{REACHABLE}\n[services.unknown-thing]\nenable = true\n");
        let scratch = medium("refused", &[("appliance.toml", &bad)]);
        let imported = document_from(&scratch.0, &source(Kind::NoCloud), || None, "sentinel-fw");
        assert!(matches!(imported, Imported::Refused(_)), "{imported:?}");
        // And it does not fall through to the metadata route either.
        let scratch = medium(
            "refused-cd",
            &[("appliance.toml", &bad), (META_DATA, &metadata(""))],
        );
        let imported = document_from(
            &scratch.0,
            &source(Kind::ConfigDrive),
            || Some(nic()),
            "sentinel-fw",
        );
        assert!(matches!(imported, Imported::Refused(_)), "{imported:?}");
    }

    fn refusal(imported: Imported) -> String {
        match imported {
            Imported::Refused(why) => why,
            other => panic!("not refused: {other:?}"),
        }
    }

    #[test]
    fn a_refusal_names_the_place_and_the_reason_and_no_secret() {
        let invalid = format!("{REACHABLE}\n[services.unknown-thing]\nenable = true\n");
        let unparsable = format!("{REACHABLE}\n[system.config-sync]\nsecret = \"hunter2\n");
        for (name, document, reason) in [
            ("why-invalid", &invalid, "unknown-thing"),
            ("why-unparsable", &unparsable, "line "),
        ] {
            let scratch = medium(name, &[(APPLIANCE, document)]);
            let why = refusal(document_from(
                &scratch.0,
                &source(Kind::NoCloud),
                || None,
                "fw",
            ));
            assert!(why.starts_with("/dev/sr0:/appliance.toml: "), "{why}");
            assert!(
                why.contains(reason) && !why.contains("hunter2"),
                "{name}: {why}"
            );
        }
        let scratch = medium("why-unreadable", &[]);
        std::fs::create_dir(scratch.0.join(APPLIANCE)).unwrap();
        let why = refusal(document_from(
            &scratch.0,
            &source(Kind::NoCloud),
            || None,
            "fw",
        ));
        assert!(
            why.starts_with("/dev/sr0:/appliance.toml: ") && why.contains("not a regular file"),
            "{why}"
        );
    }

    /// Without usable metadata nothing else configures the box, so user data
    /// that was meant for it is what the operator has to hear about.
    #[test]
    fn passed_over_user_data_is_the_reason_when_nothing_else_configures_the_box() {
        let invalid = format!("{REACHABLE}\n[services.unknown-thing]\nenable = true\n");
        let unparsable = REACHABLE.replacen("\"\n", "\n", 1);
        let oversized = format!("{REACHABLE}\n# {}\n", "x".repeat(70 * 1024));
        for (name, document, reason) in [
            ("over-invalid", &invalid, "unknown-thing"),
            ("over-unparsable", &unparsable, "line "),
            ("over-oversized", &oversized, "larger than"),
        ] {
            for metadata in [None, Some("{}")] {
                let mut files = vec![(USER_DATA, document.as_str())];
                files.extend(metadata.map(|m| (META_DATA, m)));
                let scratch = medium(name, &files);
                let why = refusal(document_from(
                    &scratch.0,
                    &source(Kind::ConfigDrive),
                    || Some(nic()),
                    "fw",
                ));
                assert!(
                    why.starts_with("/dev/sr0:/openstack/latest/user_data: ")
                        && why.contains(reason),
                    "{name}: {why}"
                );
                assert_eq!(why.contains("meta_data.json"), metadata.is_some(), "{why}");
            }
        }
        // Input for cloud-init was never meant for this box.
        for other in ["#cloud-config\nusers: []\n", "#!/bin/sh\n", ""] {
            let scratch = medium("over-cloudinit", &[(USER_DATA, other)]);
            let imported =
                document_from(&scratch.0, &source(Kind::ConfigDrive), || Some(nic()), "fw");
            assert!(matches!(imported, Imported::Nothing(_)), "{imported:?}");
        }
    }

    #[test]
    fn openstack_metadata_becomes_a_reachable_minimal_configuration() {
        let scratch = medium("metadata", &[(META_DATA, &metadata(""))]);
        let Imported::Document { text, origin } = document_from(
            &scratch.0,
            &source(Kind::ConfigDrive),
            || Some(nic()),
            "sentinel-fw",
        ) else {
            panic!("not imported");
        };
        assert_eq!(origin, "/dev/sr0:/openstack/latest/meta_data.json");
        let appliance = Appliance::from_toml(&text).unwrap();
        assert_eq!(appliance.system.hostname, "edge-1");
        let admin = &appliance.system.logins[0];
        assert_eq!(admin.username, "admin");
        assert_eq!(admin.ssh_keys, vec![KEY.to_string()]);
        let interface = &appliance.interfaces[0];
        assert_eq!(interface.name, "enp3s0");
        assert_eq!(interface.hw_id.as_deref(), Some("fa:16:3e:00:00:01"));
        assert_eq!(interface.address.as_deref(), Some("dhcp"));
        assert!(appliance.services.ssh.enable);
    }

    #[test]
    fn metadata_without_a_usable_key_is_refused() {
        for (name, document) in [
            ("nokey", r#"{"hostname": "edge-1"}"#.to_string()),
            (
                "newline",
                format!(r#"{{"public_keys": {{"a": "{KEY}\nssh-rsa AAAA x"}}}}"#),
            ),
            ("garbage", "not json".to_string()),
        ] {
            let scratch = medium(name, &[(META_DATA, &document)]);
            let imported =
                document_from(&scratch.0, &source(Kind::ConfigDrive), || Some(nic()), "fw");
            assert!(
                matches!(imported, Imported::Refused(_)),
                "{name}: {imported:?}"
            );
        }
    }

    #[test]
    fn keys_from_both_metadata_forms_are_merged_once_and_hostname_falls_back() {
        let second = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ second";
        let document = format!(
            r#"{{"hostname": "-bad-", "public_keys": {{"ops": "{KEY}"}},
                "keys": [{{"type": "ssh", "data": "{KEY}"}}, {{"type": "ssh", "data": "{second}"}},
                         {{"type": "x509", "data": "cert"}}]}}"#
        );
        let text = metadata_document(document.as_bytes(), &nic(), "sentinel-fw").unwrap();
        let appliance = Appliance::from_toml(&text).unwrap();
        assert_eq!(appliance.system.hostname, "sentinel-fw");
        assert_eq!(
            appliance.system.logins[0].ssh_keys,
            vec![KEY.to_string(), second.to_string()]
        );
    }

    #[test]
    fn a_quote_in_metadata_cannot_inject_configuration() {
        let hostile = r#"ssh-ed25519 AAAA x\"] [services.web] enable = true #"#;
        let document = format!(r#"{{"public_keys": {{"a": "{hostile}"}}}}"#);
        // The whole string stays one key: never a new table.
        let text = metadata_document(document.as_bytes(), &nic(), "fw").unwrap();
        let appliance = Appliance::from_toml(&text).unwrap();
        assert!(!appliance.services.web.enable);
        assert_eq!(
            appliance.system.logins[0].ssh_keys,
            vec![r#"ssh-ed25519 AAAA x"] [services.web] enable = true #"#.to_string()]
        );
    }

    #[test]
    fn an_appliance_document_that_starts_with_a_comment_is_used() {
        let example = include_str!("../examples/cloud-first-boot.toml");
        assert!(example.starts_with('#'));
        assert_eq!(appliance_user_data(example.as_bytes()), Some(example));
        assert!(crate::config::EXAMPLE.starts_with('#'));
        assert!(appliance_user_data(crate::config::EXAMPLE.as_bytes()).is_some());
        let commented = format!("# hand-written\n\n{REACHABLE}");
        assert_eq!(
            appliance_user_data(commented.as_bytes()),
            Some(commented.as_str())
        );
        let scratch = medium(
            "commented",
            &[(USER_DATA, commented.as_str()), (META_DATA, &metadata(""))],
        );
        let imported = document_from(&scratch.0, &source(Kind::ConfigDrive), || Some(nic()), "fw");
        assert!(
            matches!(&imported, Imported::Document { origin, .. } if origin.ends_with("user_data")),
            "{imported:?}"
        );
        for marker in CLOUD_INIT_MARKERS {
            let payload = format!("{marker} x\n{REACHABLE}");
            assert_eq!(appliance_user_data(payload.as_bytes()), None, "{marker}");
        }
        for payload in [
            "#cloud-config-archive\n- x\n",
            "#include-once\nhttp://x\n",
            "  #cloud-config\n",
        ] {
            assert_eq!(appliance_user_data(payload.as_bytes()), None, "{payload}");
        }
    }

    #[test]
    fn cloud_init_user_data_is_ignored_and_an_appliance_document_is_used() {
        assert_eq!(appliance_user_data(b"#cloud-config\nusers: []\n"), None);
        assert_eq!(appliance_user_data(b"#!/bin/sh\necho hi\n"), None);
        assert_eq!(
            appliance_user_data(b"Content-Type: multipart/mixed\n"),
            None
        );
        assert_eq!(appliance_user_data(b"users: [a, b]\n  - x"), None);
        assert_eq!(appliance_user_data(b"\xff\xfe"), None);
        assert_eq!(appliance_user_data(REACHABLE.as_bytes()), Some(REACHABLE));
        let scratch = medium(
            "userdata",
            &[(USER_DATA, REACHABLE), (META_DATA, &metadata(""))],
        );
        let imported = document_from(&scratch.0, &source(Kind::ConfigDrive), || Some(nic()), "fw");
        assert!(
            matches!(&imported, Imported::Document { origin, .. } if origin.ends_with("user_data")),
            "{imported:?}"
        );
        for (name, other) in [
            ("cloudconfig", "#cloud-config\n".to_string()),
            ("othertoml", "[tool]\nsetting = 1\n".to_string()),
            (
                "badappliance",
                format!("{REACHABLE}\n[services.unknown-thing]\n"),
            ),
            (
                "oversized",
                format!("{REACHABLE}\n# {}\n", "x".repeat(70 * 1024)),
            ),
        ] {
            let scratch = medium(name, &[(USER_DATA, &other), (META_DATA, &metadata(""))]);
            let imported =
                document_from(&scratch.0, &source(Kind::ConfigDrive), || Some(nic()), "fw");
            assert!(
                matches!(&imported, Imported::Document { origin, .. } if origin.ends_with("meta_data.json")),
                "{name}: {imported:?}"
            );
        }
        let scratch = medium(
            "cloudconfig",
            &[(USER_DATA, "#cloud-config\n"), (META_DATA, &metadata(""))],
        );
        let imported = document_from(&scratch.0, &source(Kind::ConfigDrive), || Some(nic()), "fw");
        assert!(
            matches!(&imported, Imported::Document { origin, .. } if origin.ends_with("meta_data.json")),
            "{imported:?}"
        );
    }

    #[test]
    fn a_nocloud_seed_without_a_document_offers_nothing() {
        let scratch = medium("empty", &[(META_DATA, &metadata(""))]);
        let imported = document_from(&scratch.0, &source(Kind::NoCloud), || Some(nic()), "fw");
        assert!(matches!(imported, Imported::Nothing(_)), "{imported:?}");
    }

    #[test]
    fn symlinks_oversized_and_special_files_are_never_read() {
        let scratch = medium("links", &[("openstack/real/meta_data.json", "{}")]);
        let root = &scratch.0;
        std::os::unix::fs::symlink("/etc/passwd", root.join("appliance.toml")).unwrap();
        assert!(read_beneath(root, APPLIANCE, 1024).is_err());
        std::os::unix::fs::symlink("real", root.join("openstack/latest")).unwrap();
        assert!(read_beneath(root, META_DATA, 1024).is_err());
        std::fs::write(root.join("big"), vec![b'a'; 2048]).unwrap();
        assert!(read_beneath(root, "big", 1024).is_err());
        std::fs::create_dir(root.join("dir")).unwrap();
        assert!(read_beneath(root, "dir", 1024).is_err());
        assert!(read_beneath(root, "../etc/passwd", 1024).is_err());
        assert_eq!(read_beneath(root, "absent/file", 1024).unwrap(), None);
        assert_eq!(
            read_beneath(root, "openstack/real/meta_data.json", 1024).unwrap(),
            Some(b"{}".to_vec())
        );
    }
}
