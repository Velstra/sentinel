//! On which cards the data plane does not run in the driver, although the driver
//! takes the program.
//!
//! Such a driver passes frames on without the program, so the agent uses generic
//! mode there. The same list is in the agent's `native_xdp.rs`. A driver that has
//! no native mode at all is not in it: only the agent finds out, by trying.

use std::{io, path::Path};

pub(crate) const INTERFACES: &str = "/sys/class/net";

/// `VIRTIO_NET_F_MRG_RXBUF` in the kernel's `include/uapi/linux/virtio_net.h`.
const MERGEABLE_BUFFERS: usize = 15;

/// Interfaces are not stacked deeper than this; a loop ends here as well.
const DEEPEST: usize = 8;

/// Why the agent does not use the driver on `iface`, because of its own card or
/// of one below it. `None` as well for an interface that is not there.
pub(crate) fn unfit(interfaces: &Path, iface: &str) -> Option<String> {
    look(interfaces, iface, 0)
}

fn look(interfaces: &Path, iface: &str, above: usize) -> Option<String> {
    let path = interfaces.join(iface);
    if let Some(reason) = own(&path) {
        return Some(format!("{iface}: {reason}"));
    }
    if above == DEEPEST {
        return None;
    }
    let below = below(&path);
    below
        .iter()
        .find_map(|name| look(interfaces, name, above + 1))
}

fn own(path: &Path) -> Option<String> {
    let driver = match std::fs::read_link(path.join("device/driver")) {
        Ok(driver) => driver,
        // Not there, or not backed by a device, like a VLAN, a bond or a veth.
        Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
        Err(error) => return Some(format!("its driver is not known: {error}")),
    };
    match driver.file_name()?.to_str()? {
        "virtio_net" => match std::fs::read_to_string(path.join("device/features")) {
            Ok(features) if has(&features, MERGEABLE_BUFFERS) => None,
            Ok(_) => Some("this virtio card has no mergeable receive buffers".into()),
            Err(error) => Some(format!("the features of this virtio card: {error}")),
        },
        driver @ ("hv_netvsc" | "vmxnet3") => Some(format!("the driver {driver}")),
        _ => None,
    }
}

/// One character for each feature, the first for number 0.
fn has(features: &str, number: usize) -> bool {
    features.as_bytes().get(number) == Some(&b'1')
}

fn below(path: &Path) -> Vec<String> {
    let entries = std::fs::read_dir(path).into_iter().flatten().flatten();
    entries
        .filter_map(|entry| {
            let name = entry.file_name();
            Some(name.to_str()?.strip_prefix("lower_")?.to_owned())
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{fs, os::unix::fs::symlink, path::PathBuf};

    use super::*;

    /// As a virtio card shows them, with mergeable buffers and without.
    pub(crate) const MERGEABLE: &str = "1111010111111111111101010000110010000000";
    pub(crate) const NOT_MERGEABLE: &str = "1111010111111110111101010000110010000000";

    /// A `/sys/class/net` of its own.
    pub(crate) struct Interfaces(pub(crate) PathBuf);

    impl Interfaces {
        pub(crate) fn new(test: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("sentinel-native-{}-{test}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            Self(root)
        }

        pub(crate) fn card(&self, name: &str, driver: &str, features: Option<&str>) {
            let device = self.0.join(name).join("device");
            fs::create_dir_all(&device).unwrap();
            symlink(Path::new("/drivers").join(driver), device.join("driver")).unwrap();
            if let Some(features) = features {
                fs::write(device.join("features"), format!("{features}\n")).unwrap();
            }
        }

        fn stacked(&self, name: &str, lower: &str) {
            let path = self.0.join(name);
            fs::create_dir_all(&path).unwrap();
            symlink(self.0.join(lower), path.join(format!("lower_{lower}"))).unwrap();
        }

        fn unfit(&self, name: &str) -> bool {
            unfit(&self.0, name).is_some()
        }
    }

    impl Drop for Interfaces {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_virtio_card_needs_mergeable_buffers() {
        let all = Interfaces::new("virtio");
        all.card("good", "virtio_net", Some(MERGEABLE));
        all.card("bad", "virtio_net", Some(NOT_MERGEABLE));
        all.card("short", "virtio_net", Some("1111"));
        all.card("unread", "virtio_net", None);
        assert!(!all.unfit("good"));
        assert!(all.unfit("bad"));
        assert!(all.unfit("short"));
        assert!(all.unfit("unread"));
    }

    #[test]
    fn other_drivers_are_judged_by_name() {
        let all = Interfaces::new("drivers");
        for (name, unfit) in [("hv_netvsc", true), ("vmxnet3", true), ("ixgbe", false)] {
            all.card(name, name, None);
            assert_eq!(all.unfit(name), unfit, "{name}");
        }
        fs::create_dir_all(all.0.join("veth0")).unwrap();
        assert!(!all.unfit("veth0"));
        assert!(!all.unfit("gone"));
    }

    #[test]
    fn a_card_below_counts_and_a_loop_ends() {
        let all = Interfaces::new("stacked");
        all.card("bad", "vmxnet3", None);
        all.stacked("bad.10", "bad");
        assert!(all.unfit("bad.10"));
        all.stacked("a", "b");
        all.stacked("b", "a");
        assert!(!all.unfit("a"));
    }
}
