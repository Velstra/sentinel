//! `show dhcp leases`: the IPv4 addresses this box's DHCP servers handed out.
//!
//! networkd runs the IPv4 server. Its leases are read from networkd itself
//! (`networkctl --json=short status <links>`), never from its state files: the
//! file layout is private to networkd and moved between releases. The bound
//! leases lived in a per-interface subdirectory this command never descended
//! into, so it reported "no DHCP leases" while clients held addresses, and
//! systemd 262 stopped writing the client-side files it did read.

use serde_json::Value;

/// One address networkd's DHCP server has bound or reserved on an interface.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ServerLease {
    pub interface: String,
    pub address: String,
    pub hardware: Option<String>,
    pub hostname: Option<String>,
    /// `None` for a static reservation, which does not expire.
    pub expires_epoch: Option<i64>,
    pub reserved: bool,
}

/// Every server lease in networkctl's JSON output. Accepts one link object,
/// an array of them, or several objects one after another, so the result does
/// not depend on how networkctl joins the output for several links.
pub(crate) fn parse(output: &[u8]) -> Vec<ServerLease> {
    let mut leases = Vec::new();
    for value in serde_json::Deserializer::from_slice(output).into_iter::<Value>() {
        let Ok(value) = value else { break };
        match value {
            Value::Array(links) => links.iter().for_each(|link| from_link(link, &mut leases)),
            link => from_link(&link, &mut leases),
        }
    }
    leases
}

fn from_link(link: &Value, leases: &mut Vec<ServerLease>) {
    let Some(interface) = link.get("Name").and_then(Value::as_str) else {
        return;
    };
    let Some(server) = link.get("DHCPServer") else {
        return;
    };
    for (key, reserved) in [("Leases", false), ("StaticLeases", true)] {
        let Some(entries) = server.get(key).and_then(Value::as_array) else {
            continue;
        };
        for entry in entries {
            let Some(address) = address(entry) else {
                continue;
            };
            leases.push(ServerLease {
                interface: interface.to_string(),
                address,
                hardware: hardware(entry),
                hostname: entry
                    .get("Hostname")
                    .and_then(Value::as_str)
                    .filter(|h| !h.is_empty())
                    .map(str::to_string),
                expires_epoch: entry
                    .get("ExpirationRealtimeUSec")
                    .and_then(Value::as_i64)
                    .filter(|_| !reserved)
                    .map(|usec| usec / 1_000_000),
                reserved,
            });
        }
    }
}

fn address(entry: &Value) -> Option<String> {
    if let Some(text) = entry.get("AddressString").and_then(Value::as_str) {
        return Some(text.to_string());
    }
    let octets = bytes(entry.get("Address")?)?;
    let octets: [u8; 4] = octets.try_into().ok()?;
    Some(std::net::Ipv4Addr::from(octets).to_string())
}

fn hardware(entry: &Value) -> Option<String> {
    let raw = bytes(entry.get("HardwareAddress")?)?;
    let len = entry
        .get("HardwareAddressLength")
        .and_then(Value::as_u64)
        .and_then(|l| usize::try_from(l).ok())
        .unwrap_or(raw.len())
        .min(raw.len());
    (len > 0).then(|| {
        raw[..len]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":")
    })
}

fn bytes(value: &Value) -> Option<Vec<u8>> {
    value
        .as_array()?
        .iter()
        .map(|b| b.as_u64().and_then(|b| u8::try_from(b).ok()))
        .collect()
}

/// The leases as aligned lines, one per address.
pub(crate) fn render(leases: &[ServerLease]) -> String {
    let rows: Vec<[String; 5]> = leases
        .iter()
        .map(|l| {
            [
                l.interface.clone(),
                l.address.clone(),
                l.hardware.clone().unwrap_or_else(|| "-".into()),
                l.hostname.clone().unwrap_or_else(|| "-".into()),
                match (l.reserved, l.expires_epoch) {
                    (true, _) => "reserved".into(),
                    (false, Some(at)) => format!("expires {}", crate::archive::fmt_utc(at)),
                    (false, None) => "-".into(),
                },
            ]
        })
        .collect();
    let mut width = [0usize; 4];
    for row in &rows {
        for (w, cell) in width.iter_mut().zip(row.iter()) {
            *w = (*w).max(cell.chars().count());
        }
    }
    let mut out = String::new();
    for row in &rows {
        for (cell, w) in row.iter().zip(width.iter()) {
            out.push_str(&format!("{cell:<w$}  "));
        }
        out.push_str(&row[4]);
        out.push('\n');
    }
    out
}

/// The server leases networkd holds on this box's links. Empty when networkd
/// is not running or answers nothing usable: a read-only `show` stays quiet.
pub(crate) fn collect() -> Vec<ServerLease> {
    let mut links: Vec<String> = std::fs::read_dir("/sys/class/net")
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|name| name != "lo")
                .collect()
        })
        .unwrap_or_default();
    if links.is_empty() {
        return Vec::new();
    }
    links.sort();
    let mut args = vec!["--json=short".to_string(), "status".to_string()];
    args.extend(links);
    match std::process::Command::new(crate::system::bin("networkctl"))
        .args(&args)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
    {
        Ok(out) => parse(&out.stdout),
        Err(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verbatim from systemd 262 networkd in `checks.dhcp` (one bound lease).
    const LINK: &str = r#"{"Index":3,"Name":"eth1","DHCPServer":{"PoolOffset":100,"PoolSize":50,"Leases":[{"ClientId":[255,8,36,69,14,0,2,0,0,171,17,162,67,176,161,156,222,98,79],"AddressString":"10.0.0.137","Address":[10,0,0,137],"Hostname":"client","HardwareAddressType":1,"HardwareAddressLength":6,"HardwareAddress":[82,84,0,18,1,1],"ExpirationUSec":3618707709,"ExpirationRealtimeUSec":1796783642468329}]}}"#;

    #[test]
    fn a_bound_lease_reports_address_hardware_hostname_and_expiry() {
        let leases = parse(LINK.as_bytes());
        assert_eq!(
            leases,
            vec![ServerLease {
                interface: "eth1".into(),
                address: "10.0.0.137".into(),
                hardware: Some("52:54:00:12:01:01".into()),
                hostname: Some("client".into()),
                expires_epoch: Some(1_796_783_642),
                reserved: false,
            }]
        );
        let text = render(&leases);
        assert!(
            text.starts_with("eth1  10.0.0.137  52:54:00:12:01:01  client  expires "),
            "{text}"
        );
        assert!(text.ends_with(" UTC\n"), "{text}");
    }

    #[test]
    fn several_links_in_a_stream_or_an_array_are_all_read() {
        let other = r#"{"Name":"eth2","DHCPServer":{"Leases":[],"StaticLeases":[{"Address":[192,168,9,5],"HardwareAddress":[2,0,0,0,0,9],"HardwareAddressLength":6}]}}"#;
        let plain = r#"{"Name":"eth0","Type":"ether"}"#;
        for joined in [
            format!("{LINK}\n{plain}\n{other}\n"),
            format!("[{LINK},{plain},{other}]"),
        ] {
            let leases = parse(joined.as_bytes());
            assert_eq!(leases.len(), 2, "{joined}");
            assert_eq!(leases[1].interface, "eth2");
            assert_eq!(leases[1].address, "192.168.9.5");
            assert_eq!(leases[1].hardware.as_deref(), Some("02:00:00:00:00:09"));
            assert!(leases[1].reserved);
            assert_eq!(leases[1].expires_epoch, None);
        }
        assert!(
            render(&parse(other.as_bytes()))
                .trim_end()
                .ends_with("reserved")
        );
    }

    #[test]
    fn unusable_output_yields_no_leases_rather_than_an_error() {
        for junk in [
            "",
            "not json",
            "{\"Name\":\"eth1\"}",
            "{\"DHCPServer\":{\"Leases\":[{\"AddressString\":\"10.0.0.2\"}]}}",
            "{\"Name\":\"eth1\",\"DHCPServer\":{\"Leases\":[{\"Address\":[10,0,0]}]}}",
        ] {
            assert!(parse(junk.as_bytes()).is_empty(), "{junk}");
        }
        assert_eq!(render(&[]), "");
    }
}
