//! A walk of the entire `set` grammar, driven through a real session.
//!
//! Every other test in this crate picks a feature and proves that feature. This
//! one asks the opposite question: is there anywhere in the configuration tree
//! that the completion offers a setting the session then refuses, silently
//! drops, cannot save, or cannot delete? A path like that is invisible to
//! feature tests — nobody writes a test for a setting they never knew existed —
//! and it is exactly what an operator finds by typing `?` and following it.
//!
//! The tree is not a list kept beside the grammar; it *is* the grammar. The walk
//! asks [`dyn_candidates`] for the children of a path, the same function Tab
//! and `?` ask, so a setting that gains a field gains a test the same day.
//!
//! For every leaf the walk finds a value the CLI accepts and puts the line
//! through four gates:
//!
//! 1. **accepted** — some value is accepted at all;
//! 2. **shown** — it then appears in `show configuration`, so it was stored
//!    rather than parsed and thrown away;
//! 3. **persisted** — it survives a commit, a save and a re-load;
//! 4. **deletable** — the matching `delete` removes it again.
//!
//! A commit that is refused is recorded separately: a setting may legitimately
//! depend on another one, and the message says which.

#![cfg(test)]

use std::collections::BTreeSet;
use std::io::Write;

use crate::repl::{DynNames, dyn_candidates};
use crate::session::Session;

/// The names the completion knows about while walking. Seeded to match
/// [`BASE`], so a position that references an existing object (a zone, a
/// prefix-list) offers a name that really is there — a walk against an empty
/// box would test every reference against a dangling one.
fn seeded_names() -> DynNames {
    DynNames {
        interfaces: vec!["eth0".into()],
        rules: vec!["r1".into()],
        zones: vec!["lan".into()],
        load_balancers: vec!["lb1".into()],
        syslog_targets: vec!["10.9.9.9".into()],
        nat_source: vec!["s1".into()],
        nat_destination: vec!["d1".into()],
        nat_npt66: vec!["n1".into()],
        address_groups: vec!["ag1".into()],
        port_groups: vec!["pg1".into()],
        domain_groups: vec!["dg1".into()],
        filters: vec!["rm1".into()],
        vrfs: vec!["blue".into()],
        ipsec: vec!["tun1".into()],
        pki_cas: vec!["ca1".into()],
        pki_certificates: vec!["crt1".into()],
        wireguard: vec!["wg0".into()],
        reverse_proxy: vec!["fe1".into()],
        broadcast_relay: vec!["br1".into()],
        prefix_lists: vec!["pl1".into()],
        update_channels: vec![],
    }
}

/// The configuration the walk starts from: one of every object the grammar
/// lets other settings point at. Without it a third of the tree fails for the
/// one uninteresting reason that its target does not exist.
const BASE: &[&str] = &[
    "set system hostname walker",
    "set interface eth0 zone lan",
    "set interface eth0 address 10.0.0.1/24",
    "set interface eth1 zone wan",
    "set interface eth1 address 198.51.100.2/24",
    "set firewall zone lan default-action accept",
    "set firewall zone wan default-action drop",
    "set firewall rule r1 from lan",
    "set firewall rule r1 action accept",
    "set firewall group address-group ag1 address 10.0.0.0/8",
    "set firewall group port-group pg1 port 443",
    "set firewall group domain-group dg1 domain example.com",
    "set policy prefix-list pl1 rule 10 prefix 10.0.0.0/8",
    "set policy route-map rm1 rule 10 action permit",
    "set protocols vrf blue table 100",
    "set pki ca ca1 common-name test-ca",
    "set pki certificate crt1 ca ca1",
    "set pki certificate crt1 common-name host.example.com",
    "set nat source s1 zone wan",
    "set nat destination d1 zone wan",
    "set nat destination d1 proto tcp",
    "set nat destination d1 port 443",
    "set nat destination d1 to 10.0.0.9:443",
];

/// Settings that only mean something beside another setting. The model is
/// right to refuse them on their own; the walk supplies the company they need
/// so the setting itself gets tested rather than its precondition.
///
/// Keyed on a path prefix; every matching entry's lines are applied, in order,
/// on top of [`BASE`].
/// eth0's zone and address moved to a spare port, so eth0 can be an SPB port.
const SPB_ETH0: &[&str] = &[
    "set interface eth4 zone lan",
    "set interface eth4 address 10.0.0.1/24",
    "delete interface eth0 zone",
    "delete interface eth0 address",
];

/// The same, for eth0 as a backbone port, with room for the backbone header.
const SPB_ETH0_NNI: &[&str] = &[
    "set interface eth4 zone lan",
    "set interface eth4 address 10.0.0.1/24",
    "delete interface eth0 zone",
    "delete interface eth0 address",
    "set interface eth0 mtu 1522",
];

const CONTEXT: &[(&str, &[&str])] = &[
    (
        "fleet",
        &[
            "set fleet controller-url https://fleet.example",
            "set fleet node-id sentinel-test",
            "set fleet enrollment-token test-enrollment-credential",
            "set fleet ca-certificate /etc/fleet/ca.pem",
            "set fleet client-certificate /etc/fleet/client.pem",
            "set fleet client-key /etc/fleet/client.key",
            "set fleet signing-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        ],
    ),
    (
        "fabric",
        &[
            "set protocols bgp local-as 65001",
            "set protocols bgp neighbor 10.0.0.2 remote-as 65001",
            "set protocols bgp neighbor 10.0.0.2 evpn true",
            "set evpn vtep-ip 10.0.0.1",
            "set evpn underlay-interface eth1",
            "set fabric controller https://10.0.0.5:50052",
            "set fabric host-id sentinel-test",
            "set fabric ca-certificate /etc/fabric/ca.pem",
            "set fabric client-certificate /etc/fabric/client.pem",
            "set fabric client-key /etc/fabric/client.key",
        ],
    ),
    (
        "protocols bgp",
        &[
            "set protocols bgp local-as 65001",
            "set protocols bgp router-id 10.0.0.1",
        ],
    ),
    (
        "evpn",
        &[
            "set protocols bgp local-as 65001",
            "set protocols bgp neighbor 10.0.0.2 remote-as 65001",
            "set protocols bgp neighbor 10.0.0.2 evpn true",
            "set evpn vtep-ip 10.0.0.1",
            "set evpn underlay-interface eth1",
        ],
    ),
    (
        "interface eth0 qos",
        &["set interface eth0 qos discipline cake"],
    ),
    ("interface eth0 bond", &["set interface eth0 type bond"]),
    ("interface eth0 member", &["set interface eth0 type bond"]),
    (
        "interface eth0 bond-mode",
        &["set interface eth0 type bond"],
    ),
    ("interface eth0 bridge", &["set interface eth0 type bridge"]),
    (
        "interface eth0 vlan-aware",
        &["set interface eth0 type bridge"],
    ),
    (
        "interface eth0 wireless",
        &[
            "set interface eth0 type wireless",
            "set interface eth0 wireless mode access-point",
            "set interface eth0 wireless ssid velstra",
            "set interface eth0 wireless wpa passphrase velstra-secret",
            "set interface eth0 wireless country DE",
        ],
    ),
    (
        "interface eth0 wwan",
        &[
            "set interface eth0 type wwan",
            "set interface eth0 wwan apn internet",
            "delete interface eth0 address",
            "set interface eth0 address dhcp",
        ],
    ),
    (
        "interface eth0 dhcp ",
        &[
            "delete interface eth0 address",
            "set interface eth0 address dhcp",
        ],
    ),
    (
        "interface eth0 dhcpv6",
        &["set interface eth0 address6 fd00:a::1/64"],
    ),
    (
        "interface eth0 macsec",
        &[
            "set interface eth0 type macsec",
            "set interface eth0 parent eth1",
            "set interface eth1 mac 02:00:00:00:00:11",
            "set interface eth0 macsec-key 0123456789abcdef0123456789abcdef",
            "set interface eth0 macsec-peer 02:00:00:00:00:22",
        ],
    ),
    (
        "firewall rule r1 icmp-type",
        &["set firewall rule r1 proto icmp"],
    ),
    (
        "vpn ipsec tun1",
        &[
            "set vpn ipsec tun1 local 198.51.100.2",
            "set vpn ipsec tun1 remote 198.51.100.9",
            "set vpn ipsec tun1 psk shared-secret",
            "set vpn ipsec tun1 local-subnet 10.0.0.0/24",
            "set vpn ipsec tun1 remote-subnet 10.9.0.0/24",
        ],
    ),
    (
        "vpn openconnect",
        &[
            "set vpn openconnect pool 10.99.0.0/24",
            "set vpn openconnect certificate crt1",
            "set vpn openconnect user alice password s3cret",
        ],
    ),
    (
        "vpn wireguard wg0",
        &[
            "set interface wg0 type wireguard",
            "set interface wg0 zone lan",
            "set vpn wireguard wg0 private-key generate",
        ],
    ),
    (
        "protocols vrrp t1",
        &[
            "set protocols vrrp t1 interface eth0",
            "set protocols vrrp t1 vrid 10",
            "set protocols vrrp t1 virtual-address 10.0.0.250",
        ],
    ),
    (
        "load-balancer lb1",
        &[
            "set load-balancer lb1 zone lan",
            "set load-balancer lb1 vip 10.0.0.200",
            "set load-balancer lb1 proto tcp",
            "set load-balancer lb1 port 80",
            "set load-balancer lb1 backend 10.0.0.11:80",
        ],
    ),
    (
        "services dyndns",
        &["set services dyndns hostname h.example.com"],
    ),
    (
        "services reverse-proxy fe1",
        &["set services reverse-proxy fe1 backends 10.0.0.11:80"],
    ),
    (
        "services alerts mail",
        &[
            "set services alerts mail to ops@example.com",
            "set services alerts mail relay 10.0.0.25",
        ],
    ),
    (
        "nat nat64",
        &[
            "set nat nat64 prefix 64:ff9b::/96",
            "set nat nat64 pool 10.64.0.0/24",
        ],
    ),
    ("services portal", &["set services portal zone lan"]),
    (
        "services port-mapping",
        &[
            "set services port-mapping zone lan",
            "set services port-mapping wan-zone wan",
        ],
    ),
    (
        "services broadcast-relay br1",
        &[
            "set services broadcast-relay br1 interface eth0",
            "set services broadcast-relay br1 interface eth1",
            "set services broadcast-relay br1 port 6000",
        ],
    ),
    (
        "protocols bgp neighbor",
        &[
            "set protocols bgp neighbor 10.20.30.40 remote-as 65002",
            "set protocols bgp neighbor fd00:20::1 remote-as 65002",
        ],
    ),
    // A bridge needs an identity, a zoneless port and a VID before anything
    // else in the section commits; `bvid 100` is the one the walk's VID
    // positions name, and eth3 the customer port an attachment names.
    (
        "protocols spb",
        &[
            "set interface eth2 description backbone",
            "set interface eth2 mtu 1522",
            "set interface eth3 description customer",
            "set protocols spb system-id 0200.5e00.0001",
            "set protocols spb interface eth2",
            "set protocols spb bvid 4051 mode spbm",
            "set protocols spb bvid 100 mode spbm",
        ],
    ),
    (
        "protocols spb service",
        &["set protocols spb service 10000 bvid 4051"],
    ),
    // `auto` is a word of its own to the walk, on an SPBV Base VID.
    (
        "protocols spb bvid 100 spvid auto",
        &[
            "set protocols spb bvid 100 mode spbv",
            "set protocols spb bvid 100 spvid 101",
        ],
    ),
    (
        "protocols spb bvid 100 attachment",
        &[
            "set protocols spb bvid 100 mode spbv",
            "set protocols spb bvid 100 spvid 101",
        ],
    ),
    // The walk's NIC is eth0, a firewall port; an SPB port carries bridged
    // frames only, so these leaves hand its zone to another port first.
    ("protocols spb interface eth0", SPB_ETH0_NNI),
    ("protocols spb service 10000 attachment eth0", SPB_ETH0),
    ("protocols spb bvid 100 attachment eth0", SPB_ETH0),
    (
        "protocols spb spbv-mac",
        &[
            "set protocols spb bvid 200 mode spbv",
            "set protocols spb bvid 200 spvid 201",
            "set protocols spb bvid 100 mode spbv",
            "set protocols spb bvid 100 spvid 101",
            "set protocols spb spbv-mac 02:00:00:00:00:01 vid 200",
        ],
    ),
    ("policy route", &["set policy route x1 table 100"]),
    ("multiwan policy", &["set multiwan policy x1 uplink eth0"]),
    ("evpn instance", &["set evpn instance x1 vni 100"]),
    (
        "evpn ip-vrf",
        &[
            "set protocols vrf x1 table 200",
            "set evpn ip-vrf x1 l3-vni 200",
        ],
    ),
    (
        "protocols static",
        &[
            "set protocols static 10.20.30.0/24 via 10.0.0.9",
            "set protocols static fd00:20::/64 via fd00:a::9",
        ],
    ),
    ("services snmp", &["set services snmp community public"]),
    ("pki acme", &["set pki acme email ops@example.com"]),
    // A named update channel needs its url + pinned key before it commits —
    // the walk supplies both so each field is tested rather than its
    // preconditions. (`t1` is what `<name>` descends with.)
    (
        "update channel",
        &[
            "set update channel t1 url https://updates.example.test/chan",
            "set update channel t1 public-key file:/tmp/walker.pem",
        ],
    ),
    (
        "services dhcp-relay",
        &[
            "set services dhcp-relay interface eth0",
            "set services dhcp-relay interface eth1",
            "set services dhcp-relay server 10.0.0.53",
        ],
    ),
    (
        "multiwan",
        &[
            "set multiwan uplink eth0 priority 1",
            "set multiwan uplink eth1 priority 2",
        ],
    ),
    (
        "nat npt66 n1",
        &[
            "set nat npt66 n1 interface eth1",
            "set nat npt66 n1 internal fd00:1::/48",
            "set nat npt66 n1 external 2001:db8:1::/48",
        ],
    ),
];

/// A leaf of the configuration tree: the path, and the type the completion
/// declares for its value — `None` where the completion declares nothing, which
/// is a finding in its own right.
struct Leaf {
    path: Vec<String>,
    hint: Option<String>,
}

fn is_ph(k: &str) -> bool {
    k.starts_with('<')
}

/// A value for a `<…>` placeholder — the type the completion itself declares.
fn from_hint(ph: &str) -> &'static str {
    match ph {
        "<A.B.C.D>" => "10.20.30.40",
        "<A.B.C.D/M>" => "10.20.30.0/24",
        "<X:X::X:X>" => "fd00:20::1",
        "<X:X::X:X/M>" => "fd00:20::/64",
        "<A.B.C.D:port>" => "10.20.30.40:8080",
        "<1-65535>" | "<port|lo-hi>" => "8080",
        "<1-4294967295>" => "65001",
        "<0-4294967295>" => "100",
        "<1-4094>" => "100",
        "<1-16777215>" => "10000",
        "<1-16777214>" => "20",
        "<1-1048575>" => "7",
        "<0-4095>" => "5",
        "<0-61440>" => "4096",
        "<2-100>" => "4",
        "<64-32768>" => "2048",
        "<1-16>" => "2",
        "<0-65535>" => "7",
        "<vid|lo-hi,…>" => "101-199",
        "<area-hex>" => "49.0001",
        "<xxxx.xxxx.xxxx>" => "0200.5e00.0002",
        "<id,…>" => "100,200",
        "<0-255>" => "10",
        "<0-128>" => "64",
        "<68-9216>" => "1400",
        "<seconds>" | "<number>" | "<packets>" | "<seq>" => "10",
        "<12h|30m|3600>" => "30m",
        "<asn:value>" => "65001:100",
        "<CC>" => "DE",
        "<email>" => "ops@example.com",
        "<fqdn>" => "host.example.com",
        "<url>" => "https://example.com/hook",
        "<https://host:port>" => "https://10.20.30.40:50052",
        "<enrollment-token>" => "test-enrollment-credential",
        "<ed25519-base64>" => "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "<absolute-path>" => "/etc/fleet/client.pem",
        "<host:port>" => "10.20.30.40:514",
        "<key>" => "sample-secret",
        "<text>" => "sample",
        "<name>" => "t1",
        "<xx:xx:xx:xx:xx:xx>" => "02:00:00:00:00:01",
        "<pubkey>" => "d0JCPLcS8bXlwuA6xdaHrqLdEeQz9M+xUsHhVJnEbn0=",
        "<json>" => {
            r#"{"node":2,"hostname":"peer","management-endpoint":"10.0.0.2:8080","management-fingerprint":"d0JCPLcS8bXlwuA6xdaHrqLdEeQz9M+xUsHhVJnEbn0=","state-listen":"10.0.0.2:5429","priority":100}"#
        }
        "<pem|file:path>" => "file:/tmp/walker.pem",
        _ => "sample",
    }
}

/// Values tried, in order, at a position the completion says nothing about.
/// The first the session accepts is the one the line is built with — so the
/// walk never has to know a field's type, only that *some* value works.
const PROBE: &[&str] = &[
    "10",
    "true",
    "10.20.30.40",
    "10.20.30.0/24",
    "fd00:20::1",
    "fd00:20::/64",
    "02:00:00:00:00:01",
    "08:00",
    "mon",
    "eth0",
    "lan",
    "permit",
    "tcp",
    "example.com",
    "DE",
    "1",
    "2",
    "info",
    "local0",
    "DNS:host.example.com",
    "wpa2",
    "1000",
    "https://feed.example.com/list",
    "d0JCPLcS8bXlwuA6xdaHrqLdEeQz9M+xUsHhVJnEbn0=",
    // Positions whose value is more than one word. The completion says nothing
    // at any of them, which is why they have to be spelled out here.
    "h.example.com 10.0.0.5",
    "x.example.com hello",
    "alert tcp any any -> any any (msg:\"t\"; sid:1000001; rev:1;)",
    "sample",
];

/// Every leaf the grammar can reach.
fn walk_leaves() -> Vec<Leaf> {
    let names = seeded_names();
    let mut out: Vec<Leaf> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    walk(&mut vec!["set".to_string()], &names, &mut out, &mut seen);
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out.dedup_by(|a, b| a.path == b.path);
    out
}

/// A token to descend an unhinted interior position with. Any token does — the
/// grammar matches these positions with a wildcard — but a plausible one keeps
/// the emitted lines readable.
fn descend_token(field: &str) -> &'static str {
    match field {
        "syn-protect" => "443",
        _ => "x1",
    }
}

fn walk(
    path: &mut Vec<String>,
    names: &DynNames,
    out: &mut Vec<Leaf>,
    seen: &mut BTreeSet<String>,
) {
    if path.len() > 14 || !seen.insert(path.join(" ")) {
        return;
    }
    let view: Vec<&str> = path.iter().map(String::as_str).collect();
    let kids = dyn_candidates(&view, names);

    if kids.is_empty() {
        // Nothing is offered here. Either the path ends (a value goes here, and
        // the completion declares no type for it), or it is an interior
        // position the grammar matches with a wildcard — `firewall syn-protect
        // <port>` has fields below it but no hint at the port.
        let field = path.last().cloned().unwrap_or_default();
        path.push(descend_token(&field).to_string());
        let v: Vec<&str> = path.iter().map(String::as_str).collect();
        let interior = !dyn_candidates(&v, names).is_empty();
        if interior {
            walk(path, names, out, seen);
            path.pop();
        } else {
            path.pop();
            out.push(Leaf {
                path: path.clone(),
                hint: None,
            });
        }
        return;
    }

    let plain: Vec<String> = kids
        .iter()
        .map(|(k, _)| k.clone())
        .filter(|k| !is_ph(k))
        .collect();
    let phs: Vec<String> = kids
        .iter()
        .map(|(k, _)| k.clone())
        .filter(|k| is_ph(k))
        .collect();

    // A keyed-instance NAME position offers the objects that exist plus a
    // `<name>` inviting a new one. Both lead to the same fields, so the walk
    // takes the existing object only — a second pass under a fresh name would
    // duplicate every field below it.
    let name_position = phs.iter().any(|p| p == "<name>") && !plain.is_empty() && {
        path.push(plain[0].clone());
        let v: Vec<&str> = path.iter().map(String::as_str).collect();
        let has = !dyn_candidates(&v, names).is_empty();
        path.pop();
        has
    };
    if name_position {
        path.push(plain[0].clone());
        walk(path, names, out, seen);
        path.pop();
        return;
    }

    // A keyword child is followed unconditionally: whether it ends the line
    // (`action accept`), takes a value the grammar says nothing about
    // (`bridge priority <?>`), or opens a wildcard level (`syn-protect
    // <port> mss`) is decided one level down, by the branch above.
    for k in &plain {
        path.push(k.clone());
        walk(path, names, out, seen);
        path.pop();
    }
    for p in &phs {
        let tok = from_hint(p).to_string();
        path.push(tok);
        let v: Vec<&str> = path.iter().map(String::as_str).collect();
        if dyn_candidates(&v, names).is_empty() {
            let mut l = path.clone();
            l.pop();
            out.push(Leaf {
                path: l,
                hint: Some(p.clone()),
            });
            path.pop();
        } else {
            walk(path, names, out, seen);
            path.pop();
        }
    }
}

/// The prerequisite lines this leaf needs, from [`CONTEXT`].
fn context_for(path: &[String]) -> Vec<&'static str> {
    let printed = format!("{} ", path[1..].join(" "));
    let mut out: Vec<&'static str> = Vec::new();
    for (prefix, lines) in CONTEXT {
        if printed.starts_with(prefix) {
            for l in *lines {
                if !out.contains(l) {
                    out.push(l);
                }
            }
        }
    }
    out
}

/// A saved configuration holding [`BASE`] plus `extra`, and what it reads back
/// as. Both are needed: a setting the file keeps but `show configuration`
/// never prints is configured, applied — and invisible.
struct Ground {
    path: std::path::PathBuf,
    toml: String,
    show: String,
}

fn ground(dir: &std::path::Path, key: usize, extra: &[&str]) -> Ground {
    try_ground(dir, &format!("base-{key}"), None, BASE, extra).unwrap_or_else(|e| panic!("{e}"))
}

/// [`ground`] from an optional saved file `seed` and any starting lines,
/// reporting the first line refused instead of panicking — a leaf's context
/// may itself need [`BASE`].
fn try_ground(
    dir: &std::path::Path,
    name: &str,
    seed: Option<&str>,
    base: &[&str],
    extra: &[&str],
) -> Result<Ground, String> {
    let path = dir.join(format!("{name}.toml"));
    let _ = std::fs::remove_file(&path);
    if let Some(text) = seed {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(&path, text).map_err(|e| format!("seed: {e}"))?;
        // Admission reads a saved file only when group and others cannot write
        // it, whatever the umask of the machine running the test.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("seed mode: {e}"))?;
    }
    let mut s = Session::load(&path).map_err(|e| format!("seed session: {e}"))?;
    for line in base.iter().chain(extra.iter()) {
        let mut toks: Vec<&str> = line.split_whitespace().collect();
        let cmd = toks.remove(0);
        let r = if cmd == "delete" {
            s.delete(&toks)
        } else {
            s.set(&toks)
        };
        r.map_err(|e| format!("context line {line:?}: {e}"))?;
    }
    s.save(Some(&path))
        .map_err(|e| format!("save ground: {e}"))?;
    Ok(Ground {
        toml: std::fs::read_to_string(&path).map_err(|e| e.to_string())?,
        show: Session::load(&path).map_err(|e| e.to_string())?.show(),
        path,
    })
}

struct Outcome {
    line: String,
    stage: &'static str,
    detail: String,
}

/// Find a value this leaf accepts, and return the whole line.
fn accepted_line(leaf: &Leaf, base: &std::path::Path) -> Result<Vec<String>, String> {
    let try_line = |toks: &[String]| -> Result<(), String> {
        let mut s = Session::load(base).map_err(|e| e.to_string())?;
        let view: Vec<&str> = toks.iter().map(String::as_str).collect();
        s.set(&view).map_err(|e| e.to_string())
    };
    let body: Vec<String> = leaf.path.iter().skip(1).cloned().collect();

    let mut first_err = String::new();
    let mut candidates: Vec<String> = Vec::new();
    match &leaf.hint {
        Some(h) => {
            candidates.push(from_hint(h).to_string());
            candidates.extend(PROBE.iter().map(|s| s.to_string()));
        }
        // The grammar says nothing here. The line may already be complete (a
        // permitted value, a switch), so the empty value is tried first.
        None => {
            candidates.push(String::new());
            candidates.extend(PROBE.iter().map(|s| s.to_string()));
        }
    }
    for c in candidates {
        // `false` is every switch's default, and a switch left at its default
        // cannot be told from one that was never set. Try the other side first.
        let c = if c == "false" { "true".to_string() } else { c };
        let mut toks = body.clone();
        if !c.is_empty() {
            toks.extend(c.split_whitespace().map(str::to_string));
        }
        match try_line(&toks) {
            Ok(()) => return Ok(toks),
            Err(e) => {
                if first_err.is_empty() {
                    first_err = e;
                }
            }
        }
    }
    Err(first_err)
}

#[test]
fn every_settable_path_is_accepted_shown_persisted_and_deletable() {
    let leaves = walk_leaves();
    assert!(
        leaves.len() > 700,
        "the walk found only {} leaves — the grammar cannot have shrunk that far, \
         so the walker itself is broken",
        leaves.len()
    );

    let dir = std::env::temp_dir().join(format!("sentinel-walk-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // One ground configuration per distinct set of prerequisites, built once.
    let mut grounds: Vec<(Vec<&'static str>, Ground)> = Vec::new();

    let mut bad: Vec<Outcome> = Vec::new();
    let mut unhinted: Vec<String> = Vec::new();
    let mut noop: Vec<String> = Vec::new();
    let mut refused: Vec<String> = Vec::new();
    let mut needs_company: Vec<String> = Vec::new();
    let mut ok = 0usize;

    for leaf in &leaves {
        let extra = context_for(&leaf.path);
        let idx = match grounds.iter().position(|(k, _)| *k == extra) {
            Some(i) => i,
            None => {
                let g = ground(&dir, grounds.len(), &extra);
                grounds.push((extra.clone(), g));
                grounds.len() - 1
            }
        };
        let base_path = grounds[idx].1.path.clone();
        let base_toml = grounds[idx].1.toml.clone();
        let base_show = grounds[idx].1.show.clone();

        let printed = leaf.path.join(" ");
        let toks = match accepted_line(leaf, &base_path) {
            Ok(t) => t,
            Err(e) => {
                bad.push(Outcome {
                    line: printed,
                    stage: "accepted",
                    detail: e,
                });
                continue;
            }
        };
        let line = format!("set {}", toks.join(" "));
        let view: Vec<&str> = toks.iter().map(String::as_str).collect();
        // A value had to be supplied, and the completion declared no type for
        // it: `?` at this position shows nothing, so the only way to learn what
        // goes here is to guess or read the source.
        if leaf.hint.is_none() && toks.len() > leaf.path.len() - 1 {
            unhinted.push(line.clone());
        }

        let p = dir.join("one.toml");
        let _ = std::fs::remove_file(&p);
        std::fs::copy(&base_path, &p).unwrap();
        let mut s = Session::load(&p).unwrap();
        s.set(&view).unwrap();
        let after_show = s.show();
        // A commit failure is usually the configuration model doing its job —
        // a setting that only makes sense beside another one. Recorded, then
        // reviewed by reading the message.
        if let Err(e) = s.commit() {
            needs_company.push(format!("{line} — {e}"));
            continue;
        }
        s.save(Some(&p)).expect("save");
        let after_toml = std::fs::read_to_string(&p).unwrap();

        // The two ways a setting can fail to register, told apart: the file
        // kept it but `show` will not print it (invisible), or nothing changed
        // anywhere (the set did nothing — usually because the value already
        // was the value, which is fine, and listed rather than failed).
        if after_toml == base_toml {
            if after_show == base_show {
                noop.push(line);
            } else {
                bad.push(Outcome {
                    line,
                    stage: "unsaved",
                    detail: "shown in the candidate but absent from the saved file".into(),
                });
            }
            continue;
        }
        if after_show == base_show {
            bad.push(Outcome {
                line,
                stage: "shown",
                detail: "saved, but `show configuration` never prints it".into(),
            });
            continue;
        }
        if Session::load(&p).unwrap().show() != after_show {
            bad.push(Outcome {
                line,
                stage: "persisted",
                detail: "the saved configuration reads back differently".into(),
            });
            continue;
        }

        // Deletable: VyOS-style, either naming the value or not. Judged on the
        // saved file, not on `show`, because a secret is deliberately absent
        // from `show` and removing one changes nothing visible.
        //
        // Three outcomes are told apart. A delete the grammar does not know is
        // a hole. A delete that works but leaves a configuration the model then
        // refuses is the model doing its job — the field was required — and is
        // recorded, not failed. Anything else removed the setting.
        let del = dir.join("del.toml");
        let attempt = |args: &[&str]| -> Result<bool, String> {
            let mut s3 = Session::load(&p).unwrap();
            s3.delete(args).map_err(|e| e.to_string())?;
            let _ = std::fs::remove_file(&del);
            match s3.save(Some(&del)) {
                // Removed, and the result is still a valid configuration.
                Ok(_) => Ok(
                    std::fs::read_to_string(&del).unwrap_or_default() != after_toml
                        || s3.show() != after_show,
                ),
                // Removed, and now something else is missing. Correct.
                Err(_) => Ok(true),
            }
        };
        let without: Vec<&str> = view[..view.len().saturating_sub(1)].to_vec();
        let with_err = attempt(&view);
        let plain_err = if without.is_empty() || without == view {
            Err(String::new())
        } else {
            attempt(&without)
        };
        match (&with_err, &plain_err) {
            (Ok(true), _) | (_, Ok(true)) => ok += 1,
            // Removing a switch that is already off changes nothing, and
            // should not: `false` is what "not set" means.
            (Ok(false), _) | (_, Ok(false)) => {
                if view.last() == Some(&"false") {
                    noop.push(line);
                } else {
                    bad.push(Outcome {
                        line,
                        stage: "deletable",
                        detail: "delete left the configuration unchanged".into(),
                    });
                }
            }
            (Err(a), Err(b)) => {
                let msg = if b.is_empty() { a.clone() } else { b.clone() };
                // A refusal the grammar never heard of is a hole. A refusal
                // that explains itself — "required, delete the whole object" —
                // is a decision, and is recorded rather than failed.
                let hole = msg.contains("unknown delete path") || msg.contains("has no field");
                if hole {
                    bad.push(Outcome {
                        line,
                        stage: "deletable",
                        detail: msg,
                    });
                } else {
                    refused.push(format!("{line} — {msg}"));
                }
            }
        }
    }

    let report = std::path::PathBuf::from("target/grammar-walk.txt");
    std::fs::create_dir_all(report.parent().unwrap()).unwrap();
    let mut f = std::fs::File::create(&report).unwrap();
    writeln!(
        f,
        "leaves: {}  clean: {}  failing: {}  unhinted: {}  no-op: {}  \
         delete-refused: {}  needs-company: {}",
        leaves.len(),
        ok,
        bad.len(),
        unhinted.len(),
        noop.len(),
        refused.len(),
        needs_company.len()
    )
    .unwrap();
    for b in &bad {
        // One finding per line: an error message that wraps would otherwise
        // read as a dozen findings.
        let d: String = b
            .detail
            .replace(['\n', '\t'], " ")
            .chars()
            .take(160)
            .collect();
        writeln!(f, "{}\t{}\t{}", b.stage, b.line, d).unwrap();
    }
    for u in &unhinted {
        writeln!(f, "unhinted\t{u}\t").unwrap();
    }
    for n in &noop {
        writeln!(f, "no-op\t{n}\t").unwrap();
    }
    for r in &refused {
        writeln!(f, "delete-refused\t{r}\t").unwrap();
    }
    for c in &needs_company {
        let c: String = c.replace(['\n', '\t'], " ").chars().take(200).collect();
        writeln!(f, "needs-company\t{c}\t").unwrap();
    }
    eprintln!("grammar walk report: {}", report.display());

    assert!(
        bad.is_empty(),
        "{} of {} configuration paths do not work (report: {}):\n{}",
        bad.len(),
        leaves.len(),
        report.display(),
        bad.iter()
            .take(40)
            .map(|b| format!("  [{}] {} — {}", b.stage, b.line, b.detail))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// The saved file [`every_settable_path_persists_on_an_empty_configuration`]
/// starts from. Loaded, not built with `set`: a session loaded from a file
/// holds every section at its serde default — the state of a box configured
/// from what it booted — while lines typed into an empty session leave some
/// postures unset, and an unset posture serializes as a non-default one
/// (`fail_closed = false`) that keeps its section in the file anyway.
const ALONE: &str = "[system]\nhostname = \"walker\"\n";

/// Every settable path, set **alone** on an otherwise empty configuration,
/// survives a commit, a save and a re-load.
///
/// The walk above starts from [`BASE`], which already fills the firewall, NAT,
/// policy, PKI and VRF sections. A section's serde skip predicate that forgets
/// one of its fields is invisible there: the section is written anyway because
/// a sibling the predicate does check is set. `firewall syn-protect` was
/// exactly that — kept beside the base's zones and rules, silently dropped on
/// its own, so the proxy ran after `commit` and was gone from `running.toml`
/// and the next boot (DP-31-persist). Starting from nothing makes the leaf the
/// only reason its section exists, so every skip predicate is judged by every
/// field the grammar can set — with no list of either kept here.
///
/// A leaf the empty configuration cannot hold (its context, its value or its
/// commit needs an object from [`BASE`]) is skipped: the walk above judges it.
#[test]
fn every_settable_path_persists_on_an_empty_configuration() {
    let leaves = walk_leaves();
    let dir = std::env::temp_dir().join(format!("sentinel-walk-alone-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut grounds: Vec<(Vec<&'static str>, Option<Ground>)> = Vec::new();
    let mut lost: Vec<Outcome> = Vec::new();
    let mut judged: Vec<String> = Vec::new();

    for leaf in &leaves {
        let extra = context_for(&leaf.path);
        let idx = match grounds.iter().position(|(k, _)| *k == extra) {
            Some(i) => i,
            None => {
                let name = format!("alone-{}", grounds.len());
                let ground = try_ground(&dir, &name, Some(ALONE), &[], &extra).ok();
                grounds.push((extra.clone(), ground));
                grounds.len() - 1
            }
        };
        let Some(g) = &grounds[idx].1 else {
            continue;
        };
        let Ok(toks) = accepted_line(leaf, &g.path) else {
            continue;
        };
        let line = format!("set {}", toks.join(" "));
        let view: Vec<&str> = toks.iter().map(String::as_str).collect();

        let p = dir.join("one.toml");
        let _ = std::fs::remove_file(&p);
        std::fs::copy(&g.path, &p).unwrap();
        let mut s = Session::load(&p).unwrap();
        s.set(&view).unwrap();
        let after_show = s.show();
        if s.commit().is_err() {
            continue;
        }
        s.save(Some(&p)).expect("save");
        let after_toml = std::fs::read_to_string(&p).unwrap();
        if after_show == g.show {
            // The value already was the value: nothing to persist.
            continue;
        }
        judged.push(line.clone());
        if after_toml == g.toml {
            lost.push(Outcome {
                line,
                stage: "unsaved",
                detail: "shown in the candidate, absent from the saved file".into(),
            });
        } else if Session::load(&p).unwrap().show() != after_show {
            lost.push(Outcome {
                line,
                stage: "persisted",
                detail: "the saved configuration reads back differently".into(),
            });
        }
    }

    // The walk must have judged something real, including the setting that
    // motivated it — otherwise a broken walker reports a clean tree.
    assert!(
        judged.len() > 200,
        "only {} paths could be judged alone — the walker is broken",
        judged.len()
    );
    assert!(
        judged
            .iter()
            .any(|l| l.starts_with("set firewall syn-protect")),
        "the walk never set `firewall syn-protect` on its own"
    );
    assert!(
        lost.is_empty(),
        "{} of {} paths set alone are lost on save:\n{}",
        lost.len(),
        judged.len(),
        lost.iter()
            .map(|b| format!("  [{}] {} — {}", b.stage, b.line, b.detail))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// Every top-level section can be cleared in one line — or says why not.
///
/// The tree's thirteen sections were split eight-to-five on this, for no reason
/// an operator could see: `delete protocols` worked, `delete firewall` came back
/// "unknown delete path". Starting a part of a configuration over means emptying
/// that part, not hunting its fields one at a time, and a refusal is only an
/// answer if it explains itself.
#[test]
fn every_top_level_section_can_be_cleared_or_says_why_not() {
    let names = seeded_names();
    let sections: Vec<String> = dyn_candidates(&["set"], &names)
        .into_iter()
        .map(|(k, _)| k)
        .filter(|k| !is_ph(k))
        .collect();
    assert!(
        sections.len() > 8,
        "only {} top-level sections?",
        sections.len()
    );

    let dir = std::env::temp_dir().join(format!("sentinel-walk-top-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let g = ground(&dir, 0, &[]);

    let mut bad: Vec<String> = Vec::new();
    for section in &sections {
        let mut s = Session::load(&g.path).unwrap();
        if let Err(e) = s.delete(&[section.as_str()]) {
            let msg = e.to_string();
            if msg.contains("unknown delete path") || msg.contains("has no field") {
                bad.push(format!("delete {section} — {msg}"));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "a section that cannot be cleared and cannot say why:\n  {}",
        bad.join("\n  ")
    );
}

/// The positions whose children are a vocabulary rather than settings.
///
/// `action` offers `accept`, `drop` and `reject`; `zone` offers the zones that
/// exist — sometimes only one, since a vocabulary drawn from the configuration
/// is as long as the configuration makes it. Both look exactly like a field
/// with sub-fields from the outside, and the difference is visible only in the
/// shape underneath: every child ends the line and none of them takes a value.
/// A bare flag (`disable`) fails that test on its siblings — it sits under an
/// object that also has keyword children that go deeper, like `static-mapping`.
///
/// A `<value>` sibling does **not** disqualify a position: `redistribute` offers
/// `connected`, `static` and `bgp` *and* a comma-separated list to type instead,
/// and `address` takes an address or the word `dhcp`. Those words are still the
/// vocabulary of one setting, and reading them as settings of their own put
/// `protocols connected` and `interface dhcp` in the inventory — pairs no
/// interface can be measured against.
fn value_enumerations(leaves: &[Leaf]) -> BTreeSet<Vec<String>> {
    let mut terminal: std::collections::BTreeMap<Vec<String>, usize> =
        std::collections::BTreeMap::new();
    let mut has_other: BTreeSet<Vec<String>> = BTreeSet::new();
    for leaf in leaves {
        if leaf.path.len() < 2 {
            continue;
        }
        let parent = leaf.path[..leaf.path.len() - 1].to_vec();
        if leaf.hint.is_none() {
            *terminal.entry(parent).or_default() += 1;
        } else {
            // A hinted child needs a value: its parent is an object, not a
            // vocabulary. A value hint on the parent itself still permits
            // keyword alternatives such as `address dhcp | <IPv4/CIDR>`.
            has_other.insert(parent);
        }
        // Anything further above has a child that leads deeper than one word.
        for n in 1..leaf.path.len().saturating_sub(1) {
            has_other.insert(leaf.path[..n].to_vec());
        }
    }
    terminal
        .into_iter()
        .filter(|(path, n)| *n >= 1 && !has_other.contains(path))
        .map(|(path, _)| path)
        .collect()
}

#[test]
fn typed_object_fields_are_not_mistaken_for_keyword_values() {
    let path = |s: &str| s.split_whitespace().map(str::to_string).collect();
    let leaves = [
        Leaf {
            path: path("set system ha-witness listen"),
            hint: Some("<host:port>".into()),
        },
        Leaf {
            path: path("set system ha-witness secret"),
            hint: None,
        },
        Leaf {
            path: path("set system ha-witness cluster"),
            hint: None,
        },
        Leaf {
            path: path("set interface eth0 address dhcp"),
            hint: None,
        },
        Leaf {
            path: path("set interface eth0 address"),
            hint: Some("<IPv4/CIDR>".into()),
        },
    ];
    let vocabularies = value_enumerations(&leaves);
    assert!(!vocabularies.contains(&path("set system ha-witness")));
    assert!(vocabularies.contains(&path("set interface eth0 address")));
}

/// The inventory the web console is measured against, as a committed file.
///
/// The console's own coverage pass (`tests/console/coverage.mjs`) can report
/// what it is able to write, but it has nothing to compare that with — and a
/// coverage figure computed against a list somebody typed by hand measures the
/// list. So the CLI half comes from the same walk as everything else here.
///
/// Recorded as `<section> <field>` rather than as whole paths on purpose: the
/// two sides name objects differently (the walk uses seeded names like `eth0`,
/// the console a placeholder), and a comparison that has to reconcile those
/// mostly measures the reconciliation. What a section can express is the
/// question worth asking, and it survives both spellings.
///
/// Golden, not generated on the fly: `UPDATE_CLI_FIELDS=1 cargo test` rewrites
/// it, and any other run fails on a difference. Silent drift here would move
/// the console's coverage number without anyone deciding to.
#[test]
fn the_cli_field_inventory_is_current() {
    let leaves = walk_leaves();
    let enumerations = value_enumerations(&leaves);
    let mut fields: BTreeSet<String> = BTreeSet::new();
    for leaf in &leaves {
        // `set <section> … <field>` — drop `set`, keep the section and the leaf.
        // Except where the leaf is one of a position's *values* rather than a
        // setting of its own: `action accept` configures `action`, and counting
        // `accept`, `drop` and `reject` as three separate things a section can
        // express is how a coverage figure ends up measuring vocabularies.
        let end = leaf.path.len() - 1;
        let field_at =
            if leaf.hint.is_none() && end >= 2 && enumerations.contains(&leaf.path[..end]) {
                end - 1
            } else {
                end
            };
        let (Some(section), Some(field)) = (leaf.path.get(1), leaf.path.get(field_at)) else {
            continue;
        };
        if field_at < 1 || is_ph(section) || is_ph(field) {
            continue;
        }
        fields.insert(format!("{section} {field}"));
    }
    assert!(
        fields.len() > 400,
        "only {} section/field pairs — the grammar cannot have shrunk that far",
        fields.len()
    );

    let path = std::path::Path::new("tests/console/cli-fields.txt");
    let body = fields.into_iter().collect::<Vec<_>>().join("\n") + "\n";
    if std::env::var_os("UPDATE_CLI_FIELDS").is_some() {
        std::fs::write(path, &body).unwrap();
        return;
    }
    let Ok(have) = std::fs::read_to_string(path) else {
        // A build from the git tree only carries tracked files, so an inventory
        // that exists on disk and not in the index is simply absent here — and
        // "the inventory has moved" would be a confusing way to say that.
        panic!(
            "{} is missing — generate it with UPDATE_CLI_FIELDS=1 and `git add` it",
            path.display()
        );
    };
    if have == body {
        return;
    }
    let old: BTreeSet<&str> = have.lines().collect();
    let new: BTreeSet<&str> = body.lines().collect();
    let added: Vec<&&str> = new.difference(&old).take(10).collect();
    let gone: Vec<&&str> = old.difference(&new).take(10).collect();
    panic!(
        "the CLI field inventory has moved — re-run with UPDATE_CLI_FIELDS=1 \
         and look at what the console coverage does in response.\n  \
         added: {added:?}\n  gone:  {gone:?}"
    );
}

/// Every setting the CLI accepts comes back out of `show configuration commands`.
///
/// [`every_settable_path_is_accepted_shown_persisted_and_deletable`] proves a
/// setting reaches the *file*. This asks the other half: does it reach the
/// **commands** — the flat `set` lines an operator copies into a ticket or onto
/// a second appliance, and the exact form the web console reads and writes?
///
/// The two are not the same question, and the difference has bitten. Permission
/// grants were saved, shown in the brace document and lost by the flattener; a
/// blackhole route rendered as a block with no fields, and a block with no
/// fields flattens to no command at all. Both were invisible to a file-level
/// test. The hand-written round trips in `session.rs` cover five fixtures'
/// worth of the tree; this one covers the tree, from the grammar itself, so a
/// setting added tomorrow is tested tomorrow.
///
/// What breaks if it fails: a configuration copied off the box arrives on the
/// next one missing settings, with no error anywhere — a firewall that is
/// quietly more open than the one it was copied from.
#[test]
fn every_settable_path_survives_show_configuration_commands() {
    use crate::session::{flatten_config, render_appliance};

    let leaves = walk_leaves();
    let dir = std::env::temp_dir().join(format!("sentinel-walk-flat-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut grounds: Vec<(Vec<&'static str>, Ground)> = Vec::new();
    let mut lost: Vec<String> = Vec::new();
    let mut rejected: Vec<String> = Vec::new();
    let mut ok = 0usize;

    for leaf in &leaves {
        let extra = context_for(&leaf.path);
        let idx = match grounds.iter().position(|(k, _)| *k == extra) {
            Some(i) => i,
            None => {
                let g = ground(&dir, grounds.len(), &extra);
                grounds.push((extra.clone(), g));
                grounds.len() - 1
            }
        };
        let base_path = grounds[idx].1.path.clone();
        let Ok(toks) = accepted_line(leaf, &base_path) else {
            // Acceptance is the other test's business; a line nobody can type
            // has nothing to say about flattening.
            continue;
        };
        let view: Vec<&str> = toks.iter().map(String::as_str).collect();
        let mut s = Session::load(&base_path).unwrap();
        if s.set(&view).is_err() {
            continue;
        }
        let Ok(appliance) = s.commit() else {
            continue; // a setting that needs company — recorded by the other test
        };
        let line = format!("set {}", toks.join(" "));
        let original = render_appliance(&appliance);
        let commands = flatten_config(&original);

        let replay_path = dir.join("replay.toml");
        let _ = std::fs::remove_file(&replay_path);
        let mut fresh = Session::load(&replay_path).unwrap();
        let mut refused: Vec<String> = Vec::new();
        for cmd in &commands {
            let args: Vec<&str> = cmd.split_whitespace().skip(1).collect();
            if let Err(e) = fresh.set(&args) {
                refused.push(format!("{cmd} — {e}"));
            }
        }
        if !refused.is_empty() {
            rejected.push(format!("{line}\n      {}", refused.join("\n      ")));
            continue;
        }
        if fresh.commit().is_err() {
            rejected.push(format!("{line} — the replayed commands do not commit"));
            continue;
        }
        // Compared as **saved configurations**, not as two renderings of one.
        // A field the renderer forgets is missing from both sides of a
        // rendered comparison, which then agrees about a setting that has been
        // dropped; the file is where the setting either is or is not.
        let want = dir.join("want.toml");
        let got = dir.join("got.toml");
        let _ = std::fs::remove_file(&want);
        let _ = std::fs::remove_file(&got);
        s.save(Some(&want)).expect("save the original");
        fresh.save(Some(&got)).expect("save the replay");
        let want_toml = std::fs::read_to_string(&want).unwrap();
        let got_toml = std::fs::read_to_string(&got).unwrap();
        if want_toml == got_toml {
            ok += 1;
            continue;
        }
        let missing: Vec<String> = want_toml
            .lines()
            .filter(|l| !got_toml.lines().any(|g| g == *l))
            .map(str::to_string)
            .collect();
        let extra: Vec<String> = got_toml
            .lines()
            .filter(|l| !want_toml.lines().any(|w| w == *l))
            .map(str::to_string)
            .collect();
        lost.push(format!(
            "{line}\n      lost: {}\n      gained: {}",
            missing.join(" | "),
            extra.join(" | ")
        ));
    }

    let report = std::path::PathBuf::from("target/grammar-walk-flatten.txt");
    std::fs::create_dir_all(report.parent().unwrap()).unwrap();
    let mut f = std::fs::File::create(&report).unwrap();
    writeln!(
        f,
        "leaves: {}  clean: {}  lost: {}  rejected: {}",
        leaves.len(),
        ok,
        lost.len(),
        rejected.len()
    )
    .unwrap();
    for l in lost.iter().chain(rejected.iter()) {
        writeln!(f, "{l}").unwrap();
    }
    eprintln!("flatten walk report: {}", report.display());

    assert!(
        lost.is_empty() && rejected.is_empty(),
        "{} settings do not survive `show configuration commands` and {} produce a \
         command the CLI refuses (report: {}):\n{}",
        lost.len(),
        rejected.len(),
        report.display(),
        lost.iter()
            .chain(rejected.iter())
            .take(30)
            .map(|l| format!("  {l}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// A field of the console can hold entries that have settings of their own, as in
/// `ospf interface eth1 area 0.0.0.1`. The page reads the first word of a line as
/// the setting and the rest as its value, so such an entry has to be a block, and
/// a change must not clear the whole list. Asked of every field in the catalogue
/// of the console and every path of the grammar.
#[test]
fn the_console_can_read_and_edit_entries_with_settings_of_their_own() {
    use crate::session::{flatten_pairs, render_appliance};

    let catalogue: Vec<(String, String, String)> =
        serde_json::from_str(include_str!("settings-index.json")).unwrap();
    let fields: Vec<Vec<&str>> = catalogue
        .iter()
        .map(|(_, _, path)| path.split_whitespace().collect())
        .collect();
    let page = crate::webui::page();
    let by_entry = page.split("const BY_ENTRY = new Set([").nth(1).unwrap();
    let by_entry = by_entry.split("])").next().unwrap();

    let dir = std::env::temp_dir().join(format!("sentinel-walk-entries-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut found = BTreeSet::new();
    let mut wrong = Vec::new();
    for (key, leaf) in walk_leaves().iter().enumerate() {
        let path: Vec<&str> = leaf.path[1..].iter().map(String::as_str).collect();
        // The field, the name of an entry, and a setting of that entry.
        let is_field = |field: &&Vec<&str>| {
            path.len() >= field.len() + 2
                && (field.iter().zip(&path)).all(|(want, got)| is_ph(want) || want == got)
        };
        let Some(field) = fields.iter().find(is_field) else {
            continue;
        };
        found.insert(field.join(" "));
        let base = ground(&dir, key, &context_for(&leaf.path)).path;
        let line = accepted_line(leaf, &base).unwrap();
        let mut session = Session::load(&base).unwrap();
        session
            .set(&line.iter().map(String::as_str).collect::<Vec<_>>())
            .unwrap();
        let shown = flatten_pairs(&render_appliance(&session.commit().unwrap()));
        let entry = path[..field.len() + 2].join(" ");
        if !shown.iter().any(|(path, _)| path.starts_with(&entry)) {
            wrong.push(format!("{entry}: not a block in `show configuration`"));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    // One choice, not a list: the active channel, beside the channels themselves.
    found.remove("update channel");
    for field in &found {
        if !by_entry.contains(&format!("\"{field}\"")) {
            wrong.push(format!("{field}: not in BY_ENTRY of the console"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    let known = ["babel", "ospf", "ospf3"].map(|p| format!("protocols {p} interface"));
    assert!(known.iter().all(|k| found.contains(k)), "{found:?}");
}

/// Every top-level section can also be *looked at* on its own.
///
/// `show <section>` is how an operator inspects one part of a candidate without
/// reading the whole document, and the set of sections it accepts is a list
/// written out by hand beside the tree — so it falls behind the tree. Two of
/// the thirteen had: `set load-balancer …` and `set evpn …` both configure,
/// commit and render perfectly well, and `show load-balancer` came back
/// "error: unknown section", naming eleven others. An operator reading that has
/// no way to tell a section they cannot look at from a section that does not
/// exist.
///
/// Driven from the same completion the walk uses, so a section added tomorrow
/// is checked tomorrow rather than whenever somebody remembers the list.
#[test]
fn every_top_level_section_can_be_shown_on_its_own() {
    let names = seeded_names();
    let sections: Vec<String> = dyn_candidates(&["set"], &names)
        .into_iter()
        .map(|(k, _)| k)
        .filter(|k| !is_ph(k))
        .collect();
    assert!(
        sections.len() > 8,
        "only {} top-level sections?",
        sections.len()
    );

    let dir = std::env::temp_dir().join(format!("sentinel-walk-show-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let g = ground(&dir, 0, &[]);
    let s = Session::load(&g.path).unwrap();

    let bad: Vec<String> = sections
        .iter()
        .filter(|section| s.show_only(section).starts_with("error:"))
        .map(|section| format!("show {section} — {}", s.show_only(section).trim()))
        .collect();
    assert!(
        bad.is_empty(),
        "a section that can be configured but not shown:\n  {}",
        bad.join("\n  ")
    );
}

/// An interface whose *only* setting is one field is still shown.
///
/// `show configuration` hides interfaces that carry no configuration, so that a
/// box with twelve NICs and two in use does not print ten empty blocks. The
/// test for "carries no configuration" is a single hand-written conjunction of
/// forty-odd `is_none()`s, one per settable field — and a field added without a
/// clause there is a field that makes an interface *invisible* whenever it
/// stands alone. It has happened: `mss` was missing, so an interface whose only
/// setting was a TCP clamp rendered as nothing at all, and the clamp was lost
/// by every copy of the configuration.
///
/// The walk builds each interface setting on its own — the interface is then
/// stripped of the zone and addresses the ground gave it, so what is left is
/// the one field under test — and asks whether the interface is printed.
#[test]
fn an_interface_with_only_one_setting_is_still_shown() {
    use crate::session::render_appliance;

    let leaves = walk_leaves();
    let dir = std::env::temp_dir().join(format!("sentinel-walk-lonely-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut grounds: Vec<(Vec<&'static str>, Ground)> = Vec::new();
    let mut invisible: Vec<String> = Vec::new();
    let mut checked = 0usize;

    for leaf in &leaves {
        if leaf.path.get(1).map(String::as_str) != Some("interface") {
            continue;
        }
        // The three settings the ground itself supplies are stripped below, so
        // they cannot be the field under test.
        let field = leaf.path.get(3).map(String::as_str).unwrap_or_default();
        if matches!(field, "zone" | "address" | "address6") {
            continue;
        }
        let extra = context_for(&leaf.path);
        let idx = match grounds.iter().position(|(k, _)| *k == extra) {
            Some(i) => i,
            None => {
                let g = ground(&dir, grounds.len(), &extra);
                grounds.push((extra.clone(), g));
                grounds.len() - 1
            }
        };
        let base_path = grounds[idx].1.path.clone();
        let Ok(toks) = accepted_line(leaf, &base_path) else {
            continue;
        };
        // A switch turned to `false` and a `disable` are both "not set": they
        // leave nothing behind, and an interface carrying nothing is right to
        // stay hidden.
        if toks.last().map(String::as_str) == Some("false") || toks.iter().any(|t| t == "disable") {
            continue;
        }
        let view: Vec<&str> = toks.iter().map(String::as_str).collect();
        let mut s = Session::load(&base_path).unwrap();
        if s.set(&view).is_err() {
            continue;
        }
        let Ok(mut appliance) = s.commit() else {
            continue;
        };
        let Some(mut iface) = appliance
            .interfaces
            .iter()
            .find(|i| i.name == "eth0")
            .cloned()
        else {
            continue;
        };
        iface.zone = None;
        iface.address = None;
        iface.address6 = None;
        // Rendered on its own: no zone, no address, nothing but the setting the
        // line under test put there.
        appliance.interfaces = vec![iface];
        checked += 1;
        if !render_appliance(&appliance).contains("interface eth0 {") {
            invisible.push(format!("set {}", toks.join(" ")));
        }
    }

    assert!(
        checked > 100,
        "only {checked} interface settings were reached — the walker is broken"
    );
    assert!(
        invisible.is_empty(),
        "{} interface settings make the interface disappear from \
         `show configuration` when they stand alone:\n  {}",
        invisible.len(),
        invisible.join("\n  ")
    );
}
