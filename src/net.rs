//! Live L3 addressing + VLAN subinterfaces via systemd-networkd.
//!
//! Each interface that carries an `address` is rendered to a `.network` unit in
//! networkd's **runtime** dir (`/run/systemd/network`, tmpfs) and networkd is
//! told to re-apply it — so `set interface eth0 address 10.0.0.1/24` configures
//! the NIC immediately, with no rebuild. A VLAN subinterface (`parent` + `vlan`)
//! additionally gets a `.netdev` that creates the 802.1Q link, and its parent's
//! `.network` gains a `VLAN=` reference so networkd attaches it. The units are
//! named so they take precedence over the image defaults, and the boot service
//! re-renders them from the saved config each boot (the same runtime-apply model
//! the hostname uses). Removing config removes the units, so changes reconcile
//! both ways.

use std::collections::{BTreeMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use anyhow::{Context, Result};

use crate::config::{
    Appliance, BridgePort, Dhcp6Client, DhcpClient, DhcpRelay, DhcpServer, Dns, Dyndns, IfaceType,
    Interface, Ip6Options, IpOptions, Lldp, Mdns, MultiWan, Nat64, Ntp, PppoeServer, Qos,
    QosDiscipline, RouterAdvert, Snmp, Ssh, Syslog, SyslogLevel, SyslogProto, WAN_CHECK_FAIL,
    WAN_CHECK_INTERVAL, WAN_CHECK_RISE, WAN_CHECK_TIMEOUT, WanMode, WireguardTunnel,
};
use crate::system::{self, NETWORKD_RUNTIME_DIR};

/// Filename prefix for the units we own. The low number sorts ahead of the
/// image/test defaults so our config wins; the marker lets us reconcile
/// (remove ours without touching anyone else's).
const PREFIX: &str = "10-sentinel-";

fn network_name(iface: &str) -> String {
    format!("{PREFIX}{iface}.network")
}

fn netdev_name(iface: &str) -> String {
    format!("{PREFIX}{iface}.netdev")
}

fn link_name(iface: &str) -> String {
    format!("{PREFIX}{iface}.link")
}

/// The `.link` that pins a NIC's *name* to its MAC.
///
/// Renaming happens when the device appears, which is before anything else this
/// appliance does — so it belongs to networkd rather than to a command we run
/// afterwards. Matching on the permanent address (`MACAddressPolicy=none` is
/// implied by naming a name) is what keeps `eth2` meaning the same card across
/// a reboot, a firmware update or a swap.
fn link_body(iface: &str, mac: &str) -> String {
    format!("[Match]\nMACAddress={mac}\n\n[Link]\nName={iface}\n")
}

/// The `.netdev` that creates a VLAN link `iface` with the given id. `protocol`
/// selects the tag TPID: `802.1q` (or `None` — the default C-VLAN) renders no
/// `Protocol=` line, while `802.1ad` emits `Protocol=802.1ad` for an S-VLAN
/// (service tag). Stacking an `802.1q` VLAN on an `802.1ad` VLAN gives 802.1ad
/// QinQ (roadmap C14).
fn netdev_body(iface: &str, vlan: u16, protocol: Option<&str>) -> String {
    let mut body = format!("[NetDev]\nName={iface}\nKind=vlan\n\n[VLAN]\nId={vlan}\n");
    if protocol == Some("802.1ad") {
        body.push_str("Protocol=802.1ad\n");
    }
    body
}

/// The `.netdev` for a MACVLAN pseudo-interface (roadmap C14): `Kind=macvlan`
/// plus a `[MACVLAN] Mode=` (default `bridge`). The device attaches to its
/// `parent` NIC through the parent's `.network` (`MACVLAN=<name>`), not here —
/// mirroring how a VLAN child attaches via the parent's `VLAN=`.
fn macvlan_netdev_body(iface: &Interface) -> String {
    let mode = iface.macvlan_mode.as_deref().unwrap_or("bridge");
    format!(
        "[NetDev]\nName={}\nKind=macvlan\n\n[MACVLAN]\nMode={mode}\n",
        iface.name
    )
}

/// The `.netdev` for a MACsec (802.1AE) device (roadmap C14): a `Kind=macsec` link
/// that encrypts + authenticates every frame on its `parent` with a pre-shared
/// key. Point to point — our transmit association uses the shared key, and one
/// receive channel/association keyed to the peer's MAC accepts its frames with the
/// same key (symmetric PSK). The key is a secret, so the whole file is installed
/// 0640; `KeyId` is fixed at `01` on both ends. The device attaches to its parent
/// via the parent's `.network` (`MACsec=<name>`), like a VLAN/MACVLAN child.
fn macsec_netdev_body(iface: &Interface, parent_mac: &str) -> String {
    // networkd creates the base macsec device (with a deterministic MAC → SCI), but
    // NOT the secure associations: its static-SA support hits a kernel EBUSY on
    // install here, so the keys are added out of band by the `sentinel-macsec` unit
    // via `ip macsec add` (see `macsec_sa_setup_body`). Pinning the device MAC to
    // the parent's keeps the transmit SCI stable and matching the peer's
    // `macsec-peer`.
    format!(
        "[NetDev]\nName={}\nKind=macsec\nMACAddress={parent_mac}\n\n[MACsec]\nPort=1\nEncrypt=yes\n",
        iface.name
    )
}

/// The `ip macsec` setup script installing the secure associations (the keys) for
/// every macsec device — run by the `sentinel-macsec` unit after networkd has
/// created the devices. networkd's own static-SA config fails with EBUSY here, but
/// the imperative `ip macsec add` path is reliable. Idempotent: each SA is deleted
/// (best effort) before it is re-added, so a live reconfigure re-keys cleanly. Both
/// ends use a symmetric key with KeyId `01`; the transmit SA sends, and one receive
/// SA per peer MAC accepts the peer's frames. Returns `None` when no macsec device
/// is configured.
fn macsec_sa_setup_body(ifaces: &[Interface]) -> Option<String> {
    let mut body = String::from("#!/bin/sh\n# rendered by sentinel — MACsec SA install\nset -e\n");
    let mut any = false;
    for i in ifaces.iter().filter(|i| i.is_macsec()) {
        let (Some(key), Some(peer)) = (i.macsec_key.as_deref(), i.macsec_peer.as_deref()) else {
            continue;
        };
        let dev = &i.name;
        // Wait for networkd to create the device, then (re)install the SAs.
        body.push_str(&format!(
            "for _ in $(seq 1 50); do ip link show {dev} >/dev/null 2>&1 && break; sleep 0.1; done\n"
        ));
        body.push_str(&format!(
            "ip macsec del {dev} tx sa 0 2>/dev/null || true\n"
        ));
        body.push_str(&format!(
            "ip macsec del {dev} rx address {peer} port 1 2>/dev/null || true\n"
        ));
        body.push_str(&format!(
            "ip macsec add {dev} tx sa 0 pn 1 on key 01 {key}\n"
        ));
        body.push_str(&format!("ip macsec add {dev} rx address {peer} port 1\n"));
        body.push_str(&format!(
            "ip macsec add {dev} rx address {peer} port 1 sa 0 pn 1 on key 01 {key}\n"
        ));
        any = true;
    }
    any.then_some(body)
}

/// The `ip l2tp` setup script that creates every L2TPv3 (roadmap C14) Ethernet
/// pseudowire — run by the `sentinel-l2tp` unit (networkd has no L2TPv3 netdev, so
/// the tunnels are built imperatively). Each tunnel is torn down (best effort) then
/// recreated so a live reconfigure is idempotent; the `key` is the shared tunnel/
/// session id (both ends use it symmetrically). networkd then addresses the
/// resulting `<name>` link via its `.network`. Returns `None` when none configured.
fn l2tp_setup_body(ifaces: &[Interface]) -> Option<String> {
    let mut body = String::from("#!/bin/sh\n# rendered by sentinel — L2TPv3 pseudowires\n");
    let mut any = false;
    for i in ifaces.iter().filter(|i| i.is_l2tpv3()) {
        let (Some(local), Some(remote), Some(id)) =
            (i.local.as_deref(), i.remote.as_deref(), i.tunnel_key)
        else {
            continue;
        };
        let dev = &i.name;
        body.push_str(&format!(
            "ip l2tp del session tunnel_id {id} session_id {id} 2>/dev/null || true\n"
        ));
        body.push_str(&format!(
            "ip l2tp del tunnel tunnel_id {id} 2>/dev/null || true\n"
        ));
        body.push_str(&format!(
            "ip l2tp add tunnel tunnel_id {id} peer_tunnel_id {id} encap ip local {local} remote {remote}\n"
        ));
        body.push_str(&format!(
            "ip l2tp add session name {dev} tunnel_id {id} session_id {id} peer_session_id {id}\n"
        ));
        // A zoned pseudowire is held down until the data plane has hooked it
        // (`held_until_attached`); raising it here would forward unfiltered
        // until then. networkd and the agent raise it in that case.
        if !held_until_attached(i) {
            body.push_str(&format!("ip link set {dev} up\n"));
        }
        any = true;
    }
    any.then_some(body)
}

/// The `[BridgeVLAN]` port section for a member of a VLAN-aware bridge: a `VLAN=`
/// per tagged id, plus `PVID=`/`EgressUntagged=` for the single untagged VLAN.
/// networkd merges the keys, so one section suffices. Empty when the port has no
/// VLAN membership (so it appends nothing).
fn bridge_vlan_body(tagged: &[u16], untagged: Option<u16>) -> String {
    if tagged.is_empty() && untagged.is_none() {
        return String::new();
    }
    let mut body = String::from("\n[BridgeVLAN]\n");
    for id in tagged {
        body.push_str(&format!("VLAN={id}\n"));
    }
    if let Some(pvid) = untagged {
        body.push_str(&format!("PVID={pvid}\nEgressUntagged={pvid}\n"));
    }
    body
}

/// The `.netdev` for a virtual L2 device: a bridge (`Kind=bridge`) or a bond
/// (`Kind=bond` + `[Bond] Mode=`, default `active-backup`). Members attach via
/// their own `.network` (`Bridge=`/`Bond=`), not here.
/// A millisecond interval as systemd's time syntax wants it. networkd's
/// `…Sec=` settings take a span, not a number of seconds, so a bond's
/// millisecond interval has to say so — `100` would mean a hundred *seconds*,
/// which for a link monitor is the difference between noticing a failure and
/// not.
fn millis(ms: u32) -> String {
    format!("{ms}ms")
}

/// Milliseconds between the carrier checks of a bond that configures none. The
/// kernel's own default is not to check (except for LACP and the tlb/alb modes),
/// and then a member that lost its cable stays in use.
const BOND_MII_INTERVAL: u32 = 100;

/// The interfaces whose device this box creates through the virtual-L2 netdev
/// renderer: bridges, bonds, dummies and route-based IPsec links.
///
/// A function rather than an inline filter because getting it wrong is silent —
/// the interface configures, validates and renders a `.network` unit, and the
/// device simply is not there.
fn virtual_l2_netdev_ifaces(ifaces: &[Interface]) -> Vec<&Interface> {
    ifaces
        .iter()
        .filter(|i| i.is_virtual_l2() || i.is_dummy() || i.is_vti())
        .collect()
}

fn virtual_l2_netdev_body(iface: &Interface) -> String {
    match iface.if_type {
        Some(IfaceType::Bridge) => {
            let mut body = format!("[NetDev]\nName={}\nKind=bridge\n", iface.name);
            let b = &iface.bridge;
            // A VLAN-aware bridge does 802.1Q filtering in the switch; the member
            // ports carry their tagged/untagged VLANs in `[BridgeVLAN]` sections.
            // Spanning tree, the timers it uses and multicast snooping share the
            // same `[Bridge]` section, so the header is opened once.
            if iface.vlan_aware == Some(true) || !b.is_empty() {
                body.push_str("\n[Bridge]\n");
            }
            if iface.vlan_aware == Some(true) {
                body.push_str("VLANFiltering=yes\n");
            }
            if b.stp {
                body.push_str("STP=yes\n");
            }
            if let Some(p) = b.priority {
                body.push_str(&format!("Priority={p}\n"));
            }
            for (val, key) in [
                (b.hello_time, "HelloTimeSec"),
                (b.max_age, "MaxAgeSec"),
                (b.forward_delay, "ForwardDelaySec"),
                (b.ageing_time, "AgeingTimeSec"),
            ] {
                if let Some(v) = val {
                    body.push_str(&format!("{key}={v}\n"));
                }
            }
            if b.igmp_snooping {
                body.push_str("MulticastSnooping=yes\n");
            }
            if b.igmp_querier {
                body.push_str("MulticastQuerier=yes\n");
            }
            body
        }
        Some(IfaceType::Bond) => {
            let mode = iface.bond_mode.as_deref().unwrap_or("active-backup");
            let mut body = format!(
                "[NetDev]\nName={}\nKind=bond\n\n[Bond]\nMode={mode}\n",
                iface.name
            );
            let b = &iface.bond;
            if let Some(h) = &b.hash_policy {
                body.push_str(&format!("TransmitHashPolicy={h}\n"));
            }
            if let Some(r) = &b.lacp_rate {
                body.push_str(&format!("LACPTransmitRate={r}\n"));
            }
            if let Some(n) = b.min_links {
                body.push_str(&format!("MinLinks={n}\n"));
            }
            // Carrier checks unless ARP monitoring is configured: the kernel
            // does one or the other, and refuses to create a bond asked for both.
            let mii = b
                .mii_interval
                .or_else(|| b.arp_interval.is_none().then_some(BOND_MII_INTERVAL));
            if let Some(ms) = mii {
                body.push_str(&format!("MIIMonitorSec={}\n", millis(ms)));
            }
            // ARP monitoring notices the failure carrier detection misses: a link
            // that is up and carries nothing.
            if let Some(ms) = b.arp_interval {
                body.push_str(&format!("ARPIntervalSec={}\n", millis(ms)));
            }
            for t in &b.arp_target {
                body.push_str(&format!("ARPIPTargets={t}\n"));
            }
            body
        }
        // A dummy link has nothing to configure beyond existing.
        Some(IfaceType::Dummy) => format!("[NetDev]\nName={}\nKind=dummy\n", iface.name),
        // A route-based IPsec link. `Independent=yes` because there is no
        // underlying device to offload to and none to inherit state from: the
        // link is up when the SA is, not when some NIC is. `InterfaceId` is what
        // the tunnel's `if_id_in`/`if_id_out` match, and validation has already
        // insisted on it.
        Some(IfaceType::Vti) => format!(
            "[NetDev]\nName={}\nKind=xfrm\n\n[Xfrm]\nInterfaceId={}\nIndependent=yes\n",
            iface.name,
            iface.vti_key.unwrap_or_default()
        ),
        // A wireless radio is a real NIC the kernel already provides; hostapd or
        // wpa_supplicant runs on it. Nothing to create, so no netdev.
        // A PPPoE client is brought up by `pppd` over its parent NIC, not by a
        // networkd netdev — `apply_pppoe` owns it, so there is nothing to render
        // here (same as an interface with no type). Kernel tunnels are handled by
        // `tunnel_netdev_body`, not this virtual-L2 renderer.
        None
        | Some(
            IfaceType::Pppoe
            | IfaceType::Wireless
            | IfaceType::Wwan
            | IfaceType::Wireguard
            | IfaceType::Gre
            | IfaceType::Ipip
            | IfaceType::Gretap
            // MACVLAN and MACsec get their own netdev renderers (macvlan_netdev_body
            // / macsec_netdev_body); L2TPv3 is built imperatively via `ip l2tp`.
            // None of them use this virtual-L2 renderer.
            | IfaceType::Macvlan
            | IfaceType::Macsec
            | IfaceType::L2tpv3,
        ) => String::new(),
    }
}

/// The `.netdev` for a kernel point-to-point tunnel (roadmap C3): `Kind=gre`,
/// `ipip` or `gretap`, plus a `[Tunnel]` section carrying the `Local`/`Remote`
/// endpoint addresses and the optional `Key`/`TTL`. `Independent=yes` makes the
/// tunnel a standalone device (created from its endpoint addresses, not stacked
/// on a named base `.network`). The GRE `Key` is only emitted for gre/gretap —
/// validation rejects a key on ipip, so this never drops a meaningful value.
fn tunnel_netdev_body(iface: &Interface) -> String {
    let kind = match iface.if_type {
        Some(IfaceType::Gre) => "gre",
        Some(IfaceType::Ipip) => "ipip",
        Some(IfaceType::Gretap) => "gretap",
        // Non-tunnel types never reach here (apply only calls this for tunnels).
        _ => return String::new(),
    };
    let mut body = format!("[NetDev]\nName={}\nKind={kind}\n\n[Tunnel]\n", iface.name);
    if let Some(local) = &iface.local {
        body.push_str(&format!("Local={local}\n"));
    }
    if let Some(remote) = &iface.remote {
        body.push_str(&format!("Remote={remote}\n"));
    }
    if iface.tunnel_supports_key()
        && let Some(key) = iface.tunnel_key
    {
        body.push_str(&format!("Key={key}\n"));
    }
    if let Some(ttl) = iface.ttl {
        body.push_str(&format!("TTL={ttl}\n"));
    }
    body.push_str("Independent=yes\n");
    body
}

/// The `.netdev` that creates a WireGuard link: the `[WireGuard]` section
/// carries the private key (and optional listen port), and one
/// `[WireGuardPeer]` block per peer. The crypto is sourced from the interface's
/// matching `[[vpn.wireguard]]` tunnel. The file is a secret (private key) and is
/// installed 0640 root:systemd-network by [`apply`].
fn wireguard_netdev_body(name: &str, tunnel: &WireguardTunnel) -> String {
    let mut body = format!("[NetDev]\nName={name}\nKind=wireguard\n\n[WireGuard]\n");
    body.push_str(&format!("PrivateKey={}\n", tunnel.private_key));
    if let Some(port) = tunnel.listen_port {
        body.push_str(&format!("ListenPort={port}\n"));
    }
    for peer in &tunnel.peers {
        body.push_str("\n[WireGuardPeer]\n");
        body.push_str(&format!("PublicKey={}\n", peer.public_key));
        if !peer.allowed_ips.is_empty() {
            body.push_str(&format!("AllowedIPs={}\n", peer.allowed_ips.join(",")));
        }
        if let Some(ep) = &peer.endpoint {
            body.push_str(&format!("Endpoint={ep}\n"));
        }
        if let Some(psk) = &peer.preshared_key {
            body.push_str(&format!("PresharedKey={psk}\n"));
        }
        if let Some(k) = peer.persistent_keepalive {
            body.push_str(&format!("PersistentKeepalive={k}\n"));
        }
    }
    body
}

/// A WireGuard device's key, port and peers in `wg`'s own configuration format,
/// for `wg syncconf` — the values the `.netdev` carries, under `wg`'s section
/// names. syncconf makes the device match the file: changed peers are updated,
/// absent ones removed. The point of not recreating the device is that its
/// addresses, routes and data-plane hooks stay. Sessions do not: networkd
/// re-applies the changed `.netdev` on the reload before this with
/// `WGDEVICE_F_REPLACE_PEERS`, so every peer handshakes again (WireGuard does
/// that on its own within its rekey timeout).
fn wireguard_sync_body(tunnel: &WireguardTunnel) -> String {
    let mut body = format!("[Interface]\nPrivateKey={}\n", tunnel.private_key);
    if let Some(port) = tunnel.listen_port {
        body.push_str(&format!("ListenPort={port}\n"));
    }
    for peer in &tunnel.peers {
        body.push_str(&format!("\n[Peer]\nPublicKey={}\n", peer.public_key));
        if let Some(psk) = &peer.preshared_key {
            body.push_str(&format!("PresharedKey={psk}\n"));
        }
        if !peer.allowed_ips.is_empty() {
            body.push_str(&format!("AllowedIPs={}\n", peer.allowed_ips.join(",")));
        }
        if let Some(ep) = &peer.endpoint {
            body.push_str(&format!("Endpoint={ep}\n"));
        }
        if let Some(k) = peer.persistent_keepalive {
            body.push_str(&format!("PersistentKeepalive={k}\n"));
        }
    }
    body
}

/// Apply a changed key/port/peer set to the live WireGuard device `name`.
///
/// The file holds the private key, so it is staged 0600 root and removed again
/// whatever `wg` made of it.
fn sync_wireguard(appliance: &Appliance, name: &str) -> Result<()> {
    let tunnel = appliance
        .vpn
        .wireguard
        .iter()
        .find(|t| t.name == name)
        .with_context(|| format!("no vpn wireguard {name} to apply"))?;
    let path = Path::new("/run/sentinel").join(format!(".wg-{name}.conf"));
    system::install_private_file(&path, &wireguard_sync_body(tunnel))?;
    let result = system::wg_syncconf(name, &path);
    system::remove_file(&path)?;
    result
}

/// Render a `.network` unit for `iface`: bind its `address` (if any) and declare
/// any child VLAN links so networkd attaches them to this (parent) interface.
/// `"dhcp"` asks networkd to run a DHCP client; anything else is a static CIDR.
// A `.network` unit has many independent, orthogonal inputs (both address
// families, VLAN children, DHCP-server, RA, bridge/bond master, prefix
// delegation); passing them as discrete `Option`s keeps each render path
// explicit and each caller's intent readable.
#[allow(clippy::too_many_arguments)]
/// [`network_unit_body`] for an interface with no captive portal.
///
/// Only the tests call it now — the one production caller always knows whether
/// the interface it is rendering carries a portal — but it keeps a dozen tests
/// whose subject is something else from each carrying a trailing `None`.
#[cfg(test)]
fn network_body(
    iface: &str,
    address: Option<&str>,
    address6: Option<&str>,
    vlan_children: &[String],
    macvlan_children: &[String],
    macsec_children: &[String],
    dhcp: Option<&DhcpServer>,
    ra: Option<&RouterAdvert>,
    master: Option<&str>,
    pd: Option<(&str, u8)>,
    mtu: Option<u16>,
    mac: Option<&str>,
    description: Option<&str>,
    disabled: bool,
) -> String {
    network_unit_body(
        iface,
        address,
        address6,
        vlan_children,
        macvlan_children,
        macsec_children,
        dhcp,
        ra,
        master,
        pd,
        mtu,
        mac,
        description,
        disabled,
        None,
        &LinkTunables::default(),
    )
}

/// The per-link kernel switches and DHCP-client identity of one interface,
/// borrowed together.
///
/// One struct rather than a dozen more positional parameters: the render
/// function already takes fifteen, and four independent blocks arriving as
/// `bool, bool, Option<u32>, bool, bool, …` is a call site where a transposed
/// pair of booleans compiles and quietly configures the wrong link behaviour.
#[derive(Default, Clone, Copy)]
pub struct LinkTunables<'a> {
    /// `[interface.ip]` — IPv4 forwarding, ARP and directed broadcast.
    pub ip: Option<&'a IpOptions>,
    /// `[interface.ipv6]` — IPv6 forwarding, link-local and DAD.
    pub ipv6: Option<&'a Ip6Options>,
    /// `[interface.dhcp]` — what the DHCPv4 client sends and accepts.
    pub dhcp: Option<&'a DhcpClient>,
    /// `[interface.dhcpv6]` — what the DHCPv6 client sends and accepts.
    pub dhcpv6: Option<&'a Dhcp6Client>,
    /// `[interface.bridge-port]` — this link's cost, priority and learning as a
    /// port of whichever bridge enslaves it.
    pub bridge_port: Option<&'a BridgePort>,
    /// True when the bond that enslaves this link names it as its `primary`.
    /// Derived on the *bond* and written on the *member*, because that is where
    /// networkd wants it.
    pub bond_primary: bool,
}

/// [`network_body`], plus the captive-portal URI this interface's DHCP server
/// announces (roadmap C20).
///
/// Split rather than folded in because exactly one interface on an appliance has
/// a portal and every other caller would be passing `None` — including a dozen
/// tests whose subject is something else entirely.
#[allow(clippy::too_many_arguments)]
fn network_unit_body(
    iface: &str,
    address: Option<&str>,
    address6: Option<&str>,
    vlan_children: &[String],
    macvlan_children: &[String],
    macsec_children: &[String],
    dhcp: Option<&DhcpServer>,
    ra: Option<&RouterAdvert>,
    master: Option<&str>,
    pd: Option<(&str, u8)>,
    mtu: Option<u16>,
    mac: Option<&str>,
    description: Option<&str>,
    disabled: bool,
    portal_uri: Option<&str>,
    tun: &LinkTunables<'_>,
) -> String {
    let bond_primary = tun.bond_primary;
    let v4dhcp = address == Some("dhcp");
    let v6dhcp = address6 == Some("dhcp");
    // An operator description becomes a comment header on the unit — documentary
    // only, but it makes a generated `/run` unit self-explaining.
    let mut body = String::new();
    if let Some(desc) = description {
        body.push_str(&format!("# {desc}\n"));
    }
    body.push_str(&format!("[Match]\nName={iface}\n\n[Network]\n"));
    // Static addresses (v4 then v6). "dhcp" is handled by the combined DHCP=
    // directive below; "auto" (v6) accepts RAs (SLAAC).
    if let Some(addr) = address
        && addr != "dhcp"
    {
        body.push_str(&format!("Address={addr}\n"));
    }
    match address6 {
        Some("auto") => body.push_str("IPv6AcceptRA=yes\n"),
        Some("dhcp") => {}
        Some(addr) => body.push_str(&format!("Address={addr}\n")),
        None => {}
    }
    // One combined DHCP= directive covers both families (v4 `address = "dhcp"`
    // keeps the historical `yes`; a v6-only DHCPv6 client is `ipv6`).
    match (v4dhcp, v6dhcp) {
        (true, _) => body.push_str("DHCP=yes\n"),
        (false, true) => body.push_str("DHCP=ipv6\n"),
        (false, false) => {}
    }
    // Enslavement to a bridge/bond master (`Bridge=br0` / `Bond=bond0`) — a
    // [Network] directive, so it goes here before any sub-section opens.
    if let Some(m) = master {
        body.push_str(&format!("{m}\n"));
    }
    // The bond's preferred member. Configured on the bond (`bond primary eth3`)
    // and written here, on eth3, because networkd asks the member whether it is
    // the primary rather than asking the bond which member is.
    if bond_primary {
        body.push_str("PrimarySlave=yes\n");
    }
    for child in vlan_children {
        body.push_str(&format!("VLAN={child}\n"));
    }
    // MACVLAN children attach to this (parent) interface the same way VLAN
    // children do — a `[Network]` directive naming each pseudo-NIC riding on it.
    for child in macvlan_children {
        body.push_str(&format!("MACVLAN={child}\n"));
    }
    // MACsec devices (802.1AE) stack on this parent NIC the same way — a
    // `[Network] MACsec=` directive per encrypted link riding on it (roadmap C14).
    for child in macsec_children {
        body.push_str(&format!("MACsec={child}\n"));
    }
    // Both the DHCP server and the RA sender are switched on by a directive in
    // [Network]; their detailed [DHCPServer] / [IPv6SendRA] / [IPv6Prefix]
    // sections follow. The enabling directives must be emitted here, before we
    // open any sub-section, or they would land in the wrong section.
    if dhcp.is_some() {
        body.push_str("DHCPServer=yes\n");
    }
    if ra.is_some() {
        body.push_str("IPv6SendRA=yes\n");
    }
    // A DHCPv6-PD downstream requests a slice of the uplink's delegated prefix
    // (the enabling directive stays in [Network]).
    if pd.is_some() {
        body.push_str("DHCPPrefixDelegation=yes\n");
    }
    // Per-link kernel behaviour networkd has a directive for. Still inside
    // [Network], so it has to be written before any sub-section opens — the ARP
    // switches it has no directive for are sysctls, written by `link_sysctls`.
    //
    // Forwarding is written in **both** directions rather than only when it is
    // switched off. This box is a router, and a router that says nothing about
    // forwarding is at the mercy of whatever networkd's own default happens to
    // be — which is how a link ends up with `forwarding: 0` after a reconfigure,
    // despite the boot script having set the global `ip_forward`. A VM check
    // found exactly that, and the symptom is a link that carries traffic to the
    // box and none through it.
    if let Some(p) = tun.ip {
        let on = if p.disable_forwarding { "no" } else { "yes" };
        body.push_str(&format!("IPv4Forwarding={on}\n"));
        if p.proxy_arp {
            body.push_str("IPv4ProxyARP=yes\n");
        }
        if p.proxy_arp_pvlan {
            body.push_str("IPv4ProxyARPPrivateVLAN=yes\n");
        }
    }
    if let Some(p) = tun.ipv6 {
        let on = if p.disable_forwarding { "no" } else { "yes" };
        body.push_str(&format!("IPv6Forwarding={on}\n"));
        if p.no_link_local {
            body.push_str("LinkLocalAddressing=no\n");
        }
        if let Some(n) = p.dad_transmits {
            body.push_str(&format!("IPv6DuplicateAddressDetection={n}\n"));
        }
    }

    // This link as a port of a bridge. Its own `[Bridge]` section in the
    // *network* unit, distinct from the bridge device's `[Bridge]` in the netdev
    // — same name, opposite ends of the relationship.
    if let Some(p) = tun.bridge_port.filter(|p| !p.is_empty()) {
        body.push_str("\n[Bridge]\n");
        if let Some(c) = p.cost {
            body.push_str(&format!("Cost={c}\n"));
        }
        if let Some(v) = p.priority {
            body.push_str(&format!("Priority={v}\n"));
        }
        if let Some(l) = p.learning {
            body.push_str(&format!("Learning={}\n", if l { "yes" } else { "no" }));
        }
    }

    // What this link's DHCPv4 client sends and accepts. Emitted from the block
    // alone rather than from `address = "dhcp"`: commit already refuses one
    // without the other, so the two can never disagree here, and reading the
    // address again would be a second place to get that rule slightly wrong.
    if v4dhcp || tun.dhcp.is_some_and(|d| !d.is_empty()) {
        body.push_str("\n[DHCPv4]\n");
        // Initial offers otherwise target an address not yet owned by this
        // appliance. Keep bootstrap replies local without opening forwarded
        // UDP/68 traffic through a default-drop firewall.
        if v4dhcp {
            body.push_str("RequestBroadcast=yes\n");
        }
    }
    if let Some(d) = tun.dhcp.filter(|d| !d.is_empty()) {
        // `ClientIdentifier=`, not `SendOption=61:…`. Option 61 is one the
        // network layer builds itself, so an arbitrary one handed to it is
        // discarded — a VM check watching the server's log found the option
        // simply absent, with the configuration reporting success.
        if let Some(id) = &d.client_id {
            body.push_str(&format!("ClientIdentifier={id}\n"));
        }
        if let Some(duid) = &d.duid {
            body.push_str("DUIDType=raw\n");
            body.push_str(&format!("DUIDRawData={duid}\n"));
        }
        if let Some(h) = &d.host_name {
            body.push_str(&format!("Hostname={h}\n"));
        }
        if let Some(v) = &d.vendor_class_id {
            body.push_str(&format!("VendorClassIdentifier={v}\n"));
        }
        if let Some(u) = &d.user_class {
            body.push_str(&format!("UserClass={u}\n"));
        }
        if d.no_default_route {
            // DHCP option 121 can carry a default route independently of the
            // Router option. UseGateway alone does not suppress that route.
            body.push_str("UseGateway=no\nUseRoutes=no\n");
        }
        if let Some(m) = d.default_route_distance {
            body.push_str(&format!("RouteMetric={m}\n"));
        }
        if !d.reject.is_empty() {
            body.push_str(&format!("DenyList={}\n", d.reject.join(" ")));
        }
    }

    // A DHCPv6 client (WAN uplink): solicit immediately rather than waiting for
    // a Router Advertisement, so a prefix delegation is requested up front.
    // `parameters-only` changes that to an information request — the stateless
    // case, where the address comes from SLAAC and only DNS/NTP are asked for.
    let d6 = tun.dhcpv6.filter(|d| !d.is_empty());
    if v6dhcp || d6.is_some() {
        body.push_str("\n[DHCPv6]\n");
        if v6dhcp {
            let mode = match d6 {
                Some(d) if d.parameters_only => "information-request",
                _ => "solicit",
            };
            body.push_str(&format!("WithoutRA={mode}\n"));
        }
        if let Some(d) = d6 {
            if let Some(duid) = &d.duid {
                body.push_str("DUIDType=raw\n");
                body.push_str(&format!("DUIDRawData={duid}\n"));
            }
            if d.rapid_commit {
                body.push_str("RapidCommit=yes\n");
            }
            if d.no_release {
                body.push_str("SendRelease=no\n");
            }
        }
    }
    // The prefix-delegation downstream: take subnet `id` out of the uplink's
    // delegated prefix and advertise the resulting /64 to this interface's LAN.
    if let Some((uplink, subnet)) = pd {
        body.push_str("\n[DHCPPrefixDelegation]\n");
        body.push_str(&format!("UplinkInterface={uplink}\n"));
        body.push_str(&format!("SubnetId={subnet}\n"));
        body.push_str("Announce=yes\n");
    }

    // A built-in DHCP server serving this interface's static subnet. `EmitDNS`
    // and `DNS=` are only written when DNS servers were configured.
    if let Some(d) = dhcp {
        body.push_str("\n[DHCPServer]\n");
        if let Some(off) = d.pool_offset {
            body.push_str(&format!("PoolOffset={off}\n"));
        }
        if let Some(size) = d.pool_size {
            body.push_str(&format!("PoolSize={size}\n"));
        }
        if let Some(lease) = d.lease_time {
            body.push_str(&format!("DefaultLeaseTimeSec={lease}\n"));
        }
        if !d.dns.is_empty() {
            body.push_str("EmitDNS=yes\n");
            body.push_str(&format!("DNS={}\n", d.dns.join(" ")));
        }
        // An override default-router (option 3) — the operator's, or the
        // segment's virtual address (`dhcp_server_view`). Unset ⇒ networkd
        // advertises the server's own address, so we emit nothing.
        if let Some(gw) = &d.default_router {
            body.push_str(&format!("EmitRouter=yes\nRouter={gw}\n"));
        }
        // A domain name (option 15) — networkd has no dedicated key, so use the
        // generic SendOption escape hatch (`option:type:value`).
        if let Some(domain) = &d.domain {
            body.push_str(&format!("SendOption=15:string:{domain}\n"));
        }
        // C20 / RFC 8910: the captive-portal URI (option 114). This is how a
        // device *learns* there is a portal — the client's own operating system
        // opens what is announced here — and it is the reason this appliance
        // never has to intercept anybody's connection to show them a page.
        if let Some(uri) = portal_uri {
            body.push_str(&format!("SendOption=114:string:{uri}\n"));
        }
        // Static reservations become one [DHCPServerStaticLease] section each
        // (networkd keys on MAC + address; the CLI `name` is not emitted).
        for lease in &d.static_mappings {
            body.push_str("\n[DHCPServerStaticLease]\n");
            body.push_str(&format!("MACAddress={}\n", lease.mac));
            body.push_str(&format!("Address={}\n", lease.ip));
        }
    }

    // IPv6 Router Advertisements: the [IPv6SendRA] flags/DNS, then one
    // [IPv6Prefix] per advertised prefix (`Assign=yes` so the router also binds
    // an address from each prefix to this interface — no separate v6 address).
    if let Some(r) = ra {
        body.push_str("\n[IPv6SendRA]\n");
        // A stateful `dhcp6-pool` forces the Managed (M) flag: clients must ask the
        // DHCPv6 server (our second dnsmasq instance) for an address, not autoconf.
        if r.managed || r.dhcp6_pool.is_some() {
            body.push_str("Managed=yes\n");
        }
        if r.other_config {
            body.push_str("OtherInformation=yes\n");
        }
        if let Some(life) = r.router_lifetime {
            body.push_str(&format!("RouterLifetimeSec={life}\n"));
        }
        if !r.dns.is_empty() {
            body.push_str("EmitDNS=yes\n");
            body.push_str(&format!("DNS={}\n", r.dns.join(" ")));
        }
        for prefix in &r.prefixes {
            body.push_str("\n[IPv6Prefix]\n");
            body.push_str(&format!("Prefix={prefix}\n"));
            body.push_str("Assign=yes\n");
        }
    }

    // Link tunables (MTU / MAC cloning) plus an admin-down policy — a `[Link]`
    // section networkd applies to the interface. Emitted only when something is
    // set. `ActivationPolicy=down` keeps an administratively disabled interface
    // down (networkd 257 also accepts `always-down`; `down` still allows a manual
    // `ip link set up` for diagnostics, which is the friendlier default).
    if mtu.is_some() || mac.is_some() || disabled {
        body.push_str("\n[Link]\n");
        if let Some(m) = mtu {
            body.push_str(&format!("MTUBytes={m}\n"));
        }
        if let Some(mac) = mac {
            body.push_str(&format!("MACAddress={mac}\n"));
        }
        if disabled {
            body.push_str("ActivationPolicy=down\n");
        }
    }
    body
}

/// systemd-resolved's runtime drop-in dir. A `.conf` here overrides the image
/// `resolved.conf`, and (like the networkd units) it lives on tmpfs so it is
/// re-asserted from the saved config each boot.
const RESOLVED_DROPIN_DIR: &str = "/run/systemd/resolved.conf.d";
const RESOLVED_DROPIN: &str = "10-sentinel-dns.conf";

/// Render the systemd-resolved drop-in — the **box's own** resolver, which
/// forwards the appliance's queries to the configured upstreams. `None` when no
/// upstream is set. LAN serving, host-overrides and blocklists are dnsmasq's job
/// ([`dnsmasq_conf_body`]), so this no longer binds LAN stub listeners.
fn resolved_dropin_body(dns: &Dns) -> Option<String> {
    if dns.upstream.is_empty() {
        return None;
    }
    let mut body = String::from("[Resolve]\n");
    body.push_str(&format!("DNS={}\n", dns.upstream.join(" ")));
    // A forwarder trusts its upstream; default DNSSEC off so an unsigned or
    // validation-breaking upstream still resolves. An explicit value overrides.
    body.push_str(&format!(
        "DNSSEC={}\n",
        dns.dnssec.as_deref().unwrap_or("no")
    ));
    Some(body)
}

/// dnsmasq's runtime confdir (the image enables `services.dnsmasq` with a
/// `conf-dir` pointing here). A `.conf` here turns the box into a LAN resolver:
/// forwarding, host-overrides and DNS blocklists, bound to the serving links.
const DNSMASQ_CONFDIR: &str = "/run/sentinel/dnsmasq.d";
const DNSMASQ_CONF: &str = "sentinel.conf";
/// dnsmasq's own cache size (`CACHESIZ`), and the smallest it validates with.
const DNSMASQ_DEFAULT_CACHE: u32 = 150;

/// Reject a value that would break the line-oriented daemon config it is
/// interpolated into. Control characters (newline/CR/NUL/tab) can splice an extra
/// directive; `extra` names any config-specific delimiter that would also corrupt
/// syntax (e.g. `'` inside a single-quoted field, `/` inside a `/domain/` pattern).
///
/// This is render-time defense in depth: config-side validation should already
/// reject these, but a hostile value must never reach a generated config intact —
/// and we prefer erroring loudly over silently mangling it. `field` names the
/// offending input so the error is actionable.
/// What else ends a word of an `ARGS=`-style environment file, besides control
/// characters: systemd splits an unquoted `$VAR` on whitespace, and its
/// environment-file parser strips quotes and backslashes before that.
const ENV_WORD_UNSAFE: &[char] = &[' ', '"', '\'', '\\'];

/// What ends or splits an unquoted ddclient value besides a line break: its
/// parser takes whitespace and commas as option separators, quotes and a
/// backslash as quoting, and `#` as a comment.
const DDCLIENT_WORD_UNSAFE: &[char] = &[' ', '\t', ',', '"', '\'', '\\', '#'];

fn reject_unsafe(field: &str, value: &str, extra: &[char]) -> Result<()> {
    crate::textcheck::reject_unsafe(field, value, extra)
}

/// Render-time guard for the networkd units (audit 8b6181, CTRL-08/13/17).
///
/// The unit bodies interpolate dozens of interface fields with `format!`, and a
/// line break in any one of them is a `[Section]` or a directive nobody
/// configured — `ActivationPolicy=always-up` raising a zoned link before the
/// data plane hooks it, `[Match] Name=*` capturing every other link. So every
/// string of every interface (and of the WireGuard tunnels whose keys land in a
/// `.netdev`) is checked here, before anything is rendered, and the two enums
/// that reach a `.netdev` verbatim are checked against the values networkd
/// takes. Independent of `Appliance::validate`, which should already have
/// refused all of it.
fn networkd_inputs_safe(appliance: &Appliance) -> Result<()> {
    for i in &appliance.interfaces {
        crate::textcheck::reject_unsafe_in(&format!("interface {}", i.name), i)?;
        if let Some(h) = &i.bond.hash_policy {
            crate::fieldcheck::bond_hash_policy(h)?;
        }
        if let Some(r) = &i.bond.lacp_rate {
            crate::fieldcheck::bond_lacp_rate(r)?;
        }
    }
    for t in &appliance.vpn.wireguard {
        crate::textcheck::reject_unsafe_in(&format!("wireguard tunnel {}", t.name), t)?;
    }
    Ok(())
}

/// Render-time guard for the sshd drop-in (CTRL-03): every directive is one
/// line of `sshd_config` read by a root daemon before authentication, so the
/// level must be a level and nothing may hold a line break.
fn ssh_dropin_safe(ssh: &Ssh) -> Result<()> {
    crate::textcheck::reject_unsafe_in("services ssh", ssh)?;
    if let Some(level) = &ssh.loglevel {
        crate::fieldcheck::ssh_loglevel(level)?;
    }
    if let Some(a) = &ssh.listen_address {
        reject_unsafe("ssh listen-address", a, &[' ', '\t', '#', '"'])?;
    }
    Ok(())
}

/// Render-time guard for chrony.conf (CTRL-16): `server <host> iburst` and
/// `allow <net>` are single directives, so a host is one word and a network is
/// an address or a prefix.
fn chrony_inputs_safe(ntp: &Ntp) -> Result<()> {
    for up in &ntp.upstream {
        reject_unsafe("ntp upstream", up, &[' ', '\t', '#', '"'])?;
    }
    for net in &ntp.allow_from {
        crate::fieldcheck::ntp_allow_from(net)?;
    }
    Ok(())
}

/// Render-time guard for pppd's chap/pap secrets (CTRL-18): each row is quoted
/// words, so no field may hold a quote, a backslash or a line break, a
/// subscriber may not be the `*` wildcard, and no secret may start with `@`
/// (pppd would read the secret from the file it names).
fn ppp_secrets_safe(ifaces: &[Interface], bng: &PppoeServer) -> Result<()> {
    // The same rows `ppp_secrets_body` writes: only active uplinks.
    for p in ifaces
        .iter()
        .filter(|i| is_active_pppoe(i))
        .filter_map(|i| i.pppoe.as_ref())
    {
        reject_unsafe("pppoe username", &p.username, &['"', '\\'])?;
        reject_unsafe("pppoe password", &p.password, &['"', '\\'])?;
        crate::fieldcheck::pppoe_client_password(&p.password)?;
    }
    for u in &bng.users {
        reject_unsafe("pppoe-server user", &u.name, &[])?;
        reject_unsafe("pppoe-server password", &u.password, &[])?;
        crate::fieldcheck::pppoe_subscriber(u)?;
    }
    if let Some(ac) = &bng.ac_name {
        reject_unsafe("pppoe-server ac-name", ac, &['"', '\\', ' ', '\t'])?;
    }
    Ok(())
}

/// Whether `iface` is held administratively down until the data plane has
/// attached its hooks — every enabled, zoned link networkd brings up itself.
///
/// The fail-closed shape for a link that is new or recreated: a link that is
/// down neither receives nor transmits, so nothing crosses it before the
/// firewall can see it, in either address family, however long the agent takes
/// to notice. The agent is told which links these are (`activate` in its
/// configuration) and raises each once hooked.
///
/// A radio and a modem's link are held too: networkd raises whatever matches a
/// `.network` file of its own, long before hostapd or ModemManager gets to it.
/// Those programs can raise the link as well, so they wait for the hooks
/// ([`crate::hook_wait`]). A PPPoE session has no `.network` file; there pppd
/// alone waits.
///
/// The cost is deliberate: with the agent not running, a held link stays down.
/// An unzoned interface is never filtered and never held, which is what keeps
/// out-of-band management reachable then.
pub(crate) fn held_until_attached(iface: &Interface) -> bool {
    !iface.disabled && iface.zone.is_some() && !iface.is_pppoe()
}

/// The DHCP server as it is rendered: the configured one, with the segment's
/// virtual address filled in where the operator left the choice to networkd.
///
/// Unset, networkd advertises the serving router's own address as gateway, and
/// that address does not move on failover — the virtual one does. Likewise the
/// resolver, when this box serves DNS on the segment: dnsmasq follows addresses
/// as they appear (`bind-dynamic`), so it answers on the virtual address on
/// whichever member holds it. An explicit `default-router` or `dns` always wins.
fn dhcp_server_view(appliance: &Appliance, iface: &Interface) -> Option<DhcpServer> {
    let mut view = iface.dhcp_server.clone()?;
    if let Some(vip) = appliance.segment_virtual_ipv4(iface) {
        if view.default_router.is_none() {
            view.default_router = Some(vip.clone());
        }
        if view.dns.is_empty() && appliance.services.dns.serve_on.contains(&iface.name) {
            view.dns = vec![vip];
        }
    }
    Some(view)
}

/// Render the dnsmasq drop-in for the LAN resolver, or `None` when no interface
/// serves DNS. `interface=`/`bind-dynamic` (base config) restrict dnsmasq to
/// exactly the serving links (so it never fights resolved for 127.0.0.53);
/// `server=` sets the upstreams, `address=/name/ip` is a host-override, and
/// `address=/domain/0.0.0.0` (+`::`) sinkholes a blocked domain.
fn dnsmasq_conf_body(dns: &Dns) -> Result<Option<String>> {
    if dns.serve_on.is_empty() {
        return Ok(None);
    }
    let mut body = String::from("# rendered by sentinel — LAN DNS (dnsmasq)\nno-resolv\n");
    if dns.secure_upstream.is_empty() {
        for up in &dns.upstream {
            body.push_str(&format!("server={up}\n"));
        }
    } else {
        // One upstream, and it is the local proxy that speaks TLS. The plaintext
        // servers are still configured, but they are the proxy's *bootstrap* —
        // leaving them here as well would quietly send queries in the clear to
        // whichever answered first, which is the opposite of what was asked for.
        body.push_str(&format!("server=127.0.0.1#{DNSPROXY_PORT}\n"));
    }
    for name in &dns.serve_on {
        body.push_str(&format!("interface={name}\n"));
    }
    // Cache sizing (dnsmasq default is 150) and the site's local domain: `local=`
    // answers the domain authoritatively (never forwarded) and `domain=` hands it
    // to clients as the DHCP/search suffix.
    let validates = dns.dnssec.as_deref() == Some("yes");
    if let Some(n) = dns.cache_size {
        // With `dnssec`, dnsmasq does not start on a cache below its default.
        let n = if validates {
            n.max(DNSMASQ_DEFAULT_CACHE)
        } else {
            n
        };
        body.push_str(&format!("cache-size={n}\n"));
    }
    // Who may ask. `serve-on` decides where the resolver listens; this decides
    // which clients it answers, and the two are not the same question — an open
    // resolver on a segment it is meant to serve is still an open resolver to
    // everything else on that segment.
    for who in &dns.allow_from {
        reject_unsafe("dns allow-from", who, &['/'])?;
        body.push_str(&format!("local-service-from={who}\n"));
    }
    // Never forwarded, answered NXDOMAIN here. The reverse zones for private
    // space are why this exists: without it a PTR for an internal address goes
    // out to a stranger, says something about the addressing, and returns
    // nothing anyway.
    for domain in &dns.dont_query {
        reject_unsafe("dns dont-query", domain, &['/'])?;
        body.push_str(&format!("server=/{domain}/\n"));
    }
    if let Some(dom) = &dns.local_domain {
        // The domain is delimited by `/` in `local=/dom/`; a `/` (or control char)
        // would break the pattern and could splice a directive.
        reject_unsafe("dns local-domain", dom, &['/'])?;
        body.push_str(&format!("local=/{dom}/\n"));
        body.push_str(&format!("domain={dom}\n"));
    }
    for (host, ip) in &dns.host_override {
        reject_unsafe("dns host-override name", host, &['/'])?;
        body.push_str(&format!("address=/{host}/{ip}\n"));
    }
    for domain in &dns.blocklist {
        reject_unsafe("dns blocklist entry", domain, &['/'])?;
        // Sinkhole to a dead address (v4 and v6), the pfBlocker/pi-hole convention.
        body.push_str(&format!("address=/{domain}/0.0.0.0\n"));
        body.push_str(&format!("address=/{domain}/::\n"));
    }
    // How long a "does not exist" is remembered. Left to dnsmasq unless named:
    // its default follows the upstream's SOA minimum, which on a badly kept zone
    // can be hours — long enough that a name created this afternoon stays
    // missing until tomorrow.
    if let Some(ttl) = dns.negative_ttl {
        body.push_str(&format!("neg-ttl={ttl}\n"));
    }
    // Local TXT records. `local=/name/` alongside makes the appliance
    // authoritative for the suffix, which is the point: a resolver that gets
    // SERVFAIL treats it as an outage, while an empty authoritative answer is
    // an honest "no such record".
    for (name, text) in &dns.txt_record {
        reject_unsafe("dns txt-record name", name, &['/', ','])?;
        reject_unsafe("dns txt-record text", text, &['"', '\\'])?;
        body.push_str(&format!("local=/{name}/\n"));
        body.push_str(&format!("txt-record={name},\"{text}\"\n"));
    }
    // The trust anchor `dnssec` needs is in the image's base config (flake.nix).
    if validates {
        body.push_str("dnssec\n");
    }
    Ok(Some(body))
}

/// chrony's runtime confdir (the image enables `services.chrony` and includes
/// this dir). This drop-in owns all appliance time sources, plus optional LAN
/// serving, re-asserted from the saved config each boot like the rest.
const CHRONY_CONFDIR: &str = "/run/sentinel/chrony.d";
const CHRONY_CONF: &str = "sentinel.conf";

/// The IPv4 network of a static CIDR (`"10.0.0.1/24"` → `"10.0.0.0/24"`) — the
/// subnet chrony `allow`s for a serving interface. `None` for a non-IPv4/`dhcp`
/// address (validation forbids serving NTP on such an interface).
fn ipv4_network(cidr: &str) -> Option<String> {
    let (ip, prefix) = cidr.split_once('/')?;
    let ip: Ipv4Addr = ip.parse().ok()?;
    let prefix: u8 = prefix.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let mask: u32 = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let net = u32::from(ip) & mask;
    Some(format!("{}/{prefix}", Ipv4Addr::from(net)))
}

/// Always keep the appliance clock synchronized. Explicit upstreams replace
/// public defaults rather than merely adding sources the operator did not ask
/// to trust. Serving LAN clients is independent and remains opt-in via `allow`.
fn chrony_conf_body(ntp: &Ntp, ifaces: &[Interface]) -> String {
    let mut body = String::new();
    if ntp.upstream.is_empty() {
        body.push_str("pool 0.nixos.pool.ntp.org iburst maxsources 4\n");
        body.push_str("pool 1.nixos.pool.ntp.org iburst maxsources 4\n");
        body.push_str("pool 2.nixos.pool.ntp.org iburst maxsources 2\n");
    } else {
        for up in &ntp.upstream {
            body.push_str(&format!("server {up} iburst\n"));
        }
    }
    for name in &ntp.serve_on {
        if let Some(net) = ifaces
            .iter()
            .find(|i| &i.name == name)
            .and_then(|i| i.address.as_deref())
            .and_then(ipv4_network)
        {
            body.push_str(&format!("allow {net}\n"));
        }
    }
    // Networks named outright, for clients that are not on an attached subnet.
    for net in &ntp.allow_from {
        body.push_str(&format!("allow {net}\n"));
    }
    body
}

/// Which stage of the system's life a `net::apply` runs in — the difference is
/// whether it may touch running services. `Live` (a `commit`) reloads/restarts
/// units so a change lands immediately. `Boot` is the early `sentinel-boot`
/// service, which is ordered **Before** systemd-networkd: it may ONLY render
/// files (networkd units + resolved/dnsmasq/chrony drop-ins + pppoe peers) and
/// must perform ZERO unit operations — no `networkctl`, no `systemctl restart`,
/// no sudo — because every service it would poke is ordered after the network,
/// so any such call would deadlock networkd's own start against this unit. The
/// services read the freshly written files on their own (later) start; that is
/// exactly why sentinel-boot runs before them. Runtime-only state (tc qdiscs,
/// policy routes) that a file can't express is (re)applied by the post-networkd
/// `sentinel-boot-late` stage instead — see [`apply_link_runtime`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ApplyMode {
    /// `commit` on the running system — reload/restart units to apply live.
    Live,
    /// Early boot (before networkd) — render files only, never touch a unit.
    Boot,
}

/// Reconcile the chrony confdir drop-in to `appliance.services.ntp`: write it
/// for appliance clock sources and optional LAN serving, and (only in `Live`
/// mode, and only when it changed) restart chrony — so a non-NTP commit never
/// disturbs the box's timekeeping, and boot never restarts a service out of
/// order (chronyd reads the drop-in on its own start).
fn apply_chrony(appliance: &Appliance, mode: ApplyMode) -> Result<()> {
    let path = Path::new(CHRONY_CONFDIR).join(CHRONY_CONF);
    chrony_inputs_safe(&appliance.services.ntp)?;
    let body = chrony_conf_body(&appliance.services.ntp, &appliance.interfaces);
    crate::reconcile::service_file(&path, Some(&body), mode, system::install_file, |changed| {
        if changed {
            system::reload_chrony()
        } else {
            system::service_start("chronyd.service")
        }
    })
}

/// Reconcile the box's resolver, retaining failed activations for retry.
fn apply_resolved(appliance: &Appliance, mode: ApplyMode) -> Result<()> {
    let path = Path::new(RESOLVED_DROPIN_DIR).join(RESOLVED_DROPIN);
    crate::reconcile::service_file(
        &path,
        resolved_dropin_body(&appliance.services.dns).as_deref(),
        mode,
        system::install_file,
        |changed| {
            if changed {
                system::reload_resolved()
            } else {
                system::service_start("systemd-resolved.service")
            }
        },
    )
}

/// Reconcile LAN DNS without restarting an unchanged, successfully applied config.
fn apply_dnsmasq(appliance: &Appliance, mode: ApplyMode) -> Result<()> {
    let path = Path::new(DNSMASQ_CONFDIR).join(DNSMASQ_CONF);
    crate::reconcile::service_file(
        &path,
        dnsmasq_conf_body(&appliance.services.dns)?.as_deref(),
        mode,
        system::install_file,
        |changed| {
            if changed {
                system::reload_dnsmasq()
            } else {
                system::service_start("dnsmasq.service")
            }
        },
    )
}

// --- Box services (roadmap C18) --------------------------------------------
//
// LLDP / SNMP / mDNS-reflector / dynamic-DNS / DHCP-relay are box-wide services
// the appliance *offers* (like DNS/NTP), each built on a standard NixOS-packaged
// daemon Sentinel owns the lifecycle of. Unlike the always-on resolved/dnsmasq/
// chrony co-services (whose drop-ins render in `apply_persistent`), these are
// off by default: Sentinel renders each one's config to a `/run/sentinel` file
// and starts/stops its unit from `apply_link_runtime` — the post-networkd stage,
// since a link-scoped service (LLDP/mDNS/relay) needs its interfaces up. All
// follow the change-detect-then-restart model the co-service drop-ins use.

/// lldpd's confdir (symlinked from `/etc/lldpd.d` by the appliance module, which
/// lldpd reads at start): a `.conf` here is an lldpcli command script scoping the
/// advertised interfaces.
const LLDPD_CONFDIR: &str = "/run/sentinel/lldpd.d";
const LLDPD_CONF: &str = "sentinel.conf";
const LLDPD_UNIT: &str = "lldpd.service";

/// The net-snmp agent config (rendered 0640 — it carries the community string)
/// and the Sentinel-owned unit that runs `snmpd` against it.
const SNMPD_CONF: &str = "/run/sentinel/snmpd.conf";
const SNMPD_UNIT: &str = "sentinel-snmpd.service";

/// Remote syslog forwarding (roadmap C12): the rendered rsyslog config, its
/// Sentinel-owned unit, and the persistent directory holding the journal cursor
/// (under `/var/lib`, not `/run`, so a restart resumes instead of re-shipping the
/// whole journal).
const RSYSLOG_CONF: &str = "/run/sentinel/rsyslog.conf";
const RSYSLOG_UNIT: &str = "sentinel-syslog.service";

/// The captive-portal service (roadmap C20).
const PORTAL_UNIT: &str = "sentinel-portal.service";

/// The NAT-PMP service (roadmap C18).
const PORTMAP_UNIT: &str = "sentinel-portmap.service";
const RSYSLOG_STATE_DIR: &str = "/var/lib/sentinel/rsyslog";

/// The avahi reflector config + its Sentinel-owned unit.
const MDNS_CONF: &str = "/run/sentinel/avahi/avahi-daemon.conf";
const MDNS_UNIT: &str = "sentinel-mdns.service";

/// The ddclient config (rendered 0640 — it carries the provider password) + its
/// Sentinel-owned unit.
const DDCLIENT_CONF: &str = "/run/sentinel/ddclient/ddclient.conf";
const DDCLIENT_UNIT: &str = "sentinel-ddclient.service";

/// The DHCP-relay config (a dnsmasq relay-only instance) + its Sentinel-owned
/// unit. isc-dhcp's `dhcrelay` is gone from nixpkgs, so the relay rides on
/// dnsmasq's `--dhcp-relay` mode (the daemon is already in the image); this is a
/// SECOND, DNS-disabled dnsmasq instance distinct from the LAN resolver.
const DHCP_RELAY_CONF: &str = "/run/sentinel/dhcp-relay/relay.conf";
const DHCP_RELAY_UNIT: &str = "sentinel-dhcp-relay.service";

/// Stateful DHCPv6 server: a THIRD dnsmasq instance (DNS + RA both disabled) that
/// only hands out addresses from each interface's `dhcp6-pool`. networkd owns the
/// RA (with the Managed flag forced on above); dnsmasq answers the DHCPv6 request
/// the M flag triggers. Same second-instance pattern as the DHCP relay.
const DHCP6_CONF: &str = "/run/sentinel/dhcp6/dhcp6.conf";
const DHCP6_UNIT: &str = "sentinel-dhcp6.service";

/// NAT64 (roadmap C10). tayga's daemon config + a datapath setup script (the
/// `nat64` tun device + pool/prefix routes tayga can't add itself), driven by the
/// Sentinel-owned `sentinel-nat64` unit. DNS64 rides a second `sentinel-dns64`
/// unit running unbound against a rendered config.
/// MACsec (802.1AE, roadmap C14): networkd creates the encrypted device, but its
/// secure associations (the keys) are installed out of band by this Sentinel-owned
/// unit via `ip macsec add` — networkd's static-SA install fails with EBUSY.
const MACSEC_SETUP: &str = "/run/sentinel/macsec/setup.sh";
const MACSEC_UNIT: &str = "sentinel-macsec.service";

/// L2TPv3 (roadmap C14): networkd has no L2TPv3 device, so the static Ethernet
/// pseudowires are built by this Sentinel-owned unit via `ip l2tp`; networkd then
/// addresses the resulting links.
const L2TP_SETUP: &str = "/run/sentinel/l2tp/setup.sh";
const L2TP_UNIT: &str = "sentinel-l2tp.service";

/// Time-based firewall rules (roadmap C15): a dynamically rendered systemd timer
/// that fires at every scheduled rule's window boundary and re-applies the config
/// (`sentinel-fwsched.service`, static in the image), so the compiler re-emits the
/// rule set for the new time. Written under `/run/systemd/system` (a valid unit
/// dir) so it can be created/removed as schedules come and go.
const FWSCHED_TIMER: &str = "/run/systemd/system/sentinel-fwsched.timer";
const FWSCHED_UNIT: &str = "sentinel-fwsched.timer";

/// Encrypted DNS upstreams: the local proxy dnsmasq forwards to when
/// `[services.dns] secure-upstream` is set. Loopback only — it exists to be
/// dnsmasq's upstream, not to serve anybody.
const DNSPROXY_PORT: u16 = 5353;
const DNSPROXY_ARGS: &str = "/run/sentinel/dnsproxy.env";
const DNSPROXY_UNIT: &str = "sentinel-dnsproxy.service";

/// The proxy's arguments as a systemd environment file, or `None` when no
/// encrypted upstream is configured.
///
/// `ARGS=` rather than the tool's own YAML: systemd splits an unquoted `$ARGS`
/// into words itself, with no shell involved, so this uses dnsproxy's
/// documented command-line flags instead of a config schema. One less thing
/// that can be subtly wrong, and an upstream's hostname never reaches a shell.
///
/// Every value is one word of that line, so a value systemd would split or
/// unquote is refused here even though `validate` already rejects it — the
/// alternative is a proxy started with arguments nobody configured.
fn dnsproxy_args_body(dns: &Dns) -> Result<Option<String>> {
    if dns.secure_upstream.is_empty() {
        return Ok(None);
    }
    let mut args = vec![
        "--listen=127.0.0.1".to_string(),
        format!("--port={DNSPROXY_PORT}"),
    ];
    for up in &dns.secure_upstream {
        reject_unsafe("dns secure-upstream", up, ENV_WORD_UNSAFE)?;
        args.push(format!("--upstream={up}"));
    }
    // The bootstrap. An encrypted upstream named by hostname cannot be reached
    // until something resolves that hostname, and that something has to be
    // plaintext — so the configured plaintext servers answer exactly one
    // question rather than every question.
    for b in &dns.upstream {
        reject_unsafe("dns upstream", b, ENV_WORD_UNSAFE)?;
        args.push(format!("--bootstrap={b}"));
    }
    Ok(Some(format!(
        "# rendered by sentinel — encrypted DNS upstreams\nARGS={}\n",
        args.join(" ")
    )))
}

/// Reconcile the encrypted-DNS proxy to the configuration.
fn apply_dnsproxy(appliance: &Appliance, mode: ApplyMode) -> Result<()> {
    let body = dnsproxy_args_body(&appliance.services.dns)?;
    crate::reconcile::service_file(
        Path::new(DNSPROXY_ARGS),
        body.as_deref(),
        mode,
        system::install_file,
        |changed| {
            if body.is_some() {
                if changed {
                    system::service_restart(DNSPROXY_UNIT)
                } else {
                    system::service_start(DNSPROXY_UNIT)
                }
            } else {
                system::service_stop(DNSPROXY_UNIT)
            }
        },
    )
}

/// The history sampler (roadmap: history) — a timer and the one-shot it fires.
/// Both are rendered rather than shipped in the image, so a box that keeps no
/// history carries no unit for it either.
const METRICS_TIMER: &str = "/run/systemd/system/sentinel-metrics.timer";
const METRICS_SERVICE: &str = "/run/systemd/system/sentinel-metrics.service";
const METRICS_TIMER_UNIT: &str = "sentinel-metrics.timer";

/// Render the time-based-rules timer, or `None` when no rule has a schedule. One
/// `OnCalendar=` per distinct window boundary (start + end) across all scheduled
/// rules, in the box's local time (matching the compiler's schedule evaluation).
fn fwsched_timer_body(appliance: &Appliance) -> Option<String> {
    let mut lines: Vec<String> = Vec::new();
    for r in &appliance.rules {
        if let Some(s) = &r.schedule {
            let days = s
                .days
                .iter()
                .map(|d| d.calendar())
                .collect::<Vec<_>>()
                .join(",");
            for time in [&s.start, &s.end] {
                let line = format!("OnCalendar={days} {time}");
                if !lines.contains(&line) {
                    lines.push(line);
                }
            }
        }
    }
    if lines.is_empty() {
        return None;
    }
    let mut body = String::from(
        "[Unit]\nDescription=re-apply time-based firewall rules at window boundaries\n\n[Timer]\n",
    );
    for line in &lines {
        body.push_str(line);
        body.push('\n');
    }
    // A schedule is decided by the wall clock at compile time, so a clock
    // that is wrong at boot and stepped later by NTP — or a time-zone change
    // — must re-apply too. Otherwise the box keeps the state it computed from
    // the wrong time until the next boundary, which can be days away.
    body.push_str("OnClockChange=true\nOnTimezoneChange=true\n");
    body.push_str("\n[Install]\nWantedBy=timers.target\n");
    Some(body)
}

/// Domain groups (roadmap C15): a periodic re-apply so a group tracks the DNS
/// answers as they change. A commit resolves once; without this the firewall would
/// keep matching whatever the addresses were at commit time, which for a
/// load-balanced or CDN-hosted name is stale within minutes.
const FWDOMAIN_TIMER: &str = "/run/systemd/system/sentinel-fwdomain.timer";
const FWDOMAIN_UNIT: &str = "sentinel-fwdomain.timer";

/// How often a domain group is re-resolved. Fixed rather than TTL-driven: the
/// resolver API in use reports no TTL, and inventing a shorter interval to
/// compensate would hammer the name server for a firewall rule that changes rarely.
const FWDOMAIN_INTERVAL: &str = "15min";

/// The static re-apply unit both dynamic timers trigger.
const FWSCHED_SERVICE: &str = "sentinel-fwsched.service";

/// Render the domain-refresh timer, or `None` when no domain group is declared.
fn fwdomain_timer_body(appliance: &Appliance) -> Option<String> {
    // Feed groups ride the same timer: both are a group whose members are
    // decided somewhere else and go stale, and re-applying resolves either.
    // Their own freshness is a TTL in the cache, so a fifteen-minute tick does
    // not mean re-downloading somebody's list four times an hour.
    if appliance.firewall.group.domain.is_empty() && appliance.firewall.group.feed.is_empty() {
        return None;
    }
    // `Unit=` is not optional here: a timer activates the service of its own name
    // by default, and there is no `sentinel-fwdomain.service` — it drives the same
    // re-apply unit the schedule timer does, so there is one such unit, not two
    // that can drift.
    Some(format!(
        "[Unit]\nDescription=refresh firewall domain and feed groups\n\n\
         [Timer]\nUnit={FWSCHED_SERVICE}\nOnBootSec=2min\n\
         OnUnitActiveSec={FWDOMAIN_INTERVAL}\n\n\
         [Install]\nWantedBy=timers.target\n"
    ))
}

/// Install/remove the domain-refresh timer, mirroring [`apply_fwsched`]. It drives
/// the same static `sentinel-fwsched.service` (a plain re-apply), so there is one
/// re-apply unit rather than two that could drift apart.
fn apply_fwdomain(appliance: &Appliance, mode: ApplyMode) -> Result<()> {
    apply_dynamic_timer(
        Path::new(FWDOMAIN_TIMER),
        FWDOMAIN_UNIT,
        fwdomain_timer_body(appliance),
        mode,
    )
}

/// User groups: the reconciliation that catches what ocserv's session scripts
/// did not report — a crash, a restart, a disconnect script that never ran.
/// The scripts are the fast path (a connect is not admitted before its groups
/// are in force); this is the bound on how long a missed change can last.
const IDENTITY_TIMER: &str = "/run/systemd/system/sentinel-identity.timer";
const IDENTITY_TIMER_UNIT: &str = "sentinel-identity.timer";

/// How often user groups are re-checked against occtl. Short, because what it
/// bounds is how long access can outlive a session whose end was missed; one
/// occtl query and an unchanged compile is all a tick costs.
const IDENTITY_INTERVAL: &str = "30s";

/// The static unit the identity timer triggers (`sentinel identity-reconcile`).
const IDENTITY_SERVICE: &str = "sentinel-identity.service";

/// Render the user-group reconciliation timer, or `None` when no user group is
/// declared.
fn identity_timer_body(appliance: &Appliance) -> Option<String> {
    if appliance.firewall.group.user.is_empty() {
        return None;
    }
    Some(format!(
        "[Unit]\nDescription=reconcile firewall user groups with connected VPN sessions\n\n\
         [Timer]\nUnit={IDENTITY_SERVICE}\nOnBootSec={IDENTITY_INTERVAL}\n\
         OnUnitActiveSec={IDENTITY_INTERVAL}\nAccuracySec=1s\n\n\
         [Install]\nWantedBy=timers.target\n"
    ))
}

fn apply_identity_timer(appliance: &Appliance, mode: ApplyMode) -> Result<()> {
    apply_dynamic_timer(
        Path::new(IDENTITY_TIMER),
        IDENTITY_TIMER_UNIT,
        identity_timer_body(appliance),
        mode,
    )
}

/// Install (and on a live apply, start) a timer rendered to `/run`, or stop and
/// remove it when `body` is `None`. Writing under `/run/systemd/system` needs a
/// `daemon-reload` before the unit can be (re)started. At boot the file is only
/// written: systemd has long read its units by then, and starting this one is
/// for [`start_rendered_timers`].
fn apply_dynamic_timer(
    path: &Path,
    unit: &str,
    body: Option<String>,
    mode: ApplyMode,
) -> Result<()> {
    match body {
        Some(body) => {
            let changed = file_changed(path, &body);
            system::install_file(path, &body)?;
            if mode == ApplyMode::Live && changed {
                let _ = system::daemon_reload();
                if let Err(e) = system::service_restart(unit) {
                    eprintln!("warning: starting {unit} failed: {e}");
                }
            }
        }
        None => {
            if path.exists() {
                if mode == ApplyMode::Live {
                    let _ = system::service_stop(unit);
                }
                system::remove_file(path)?;
                if mode == ApplyMode::Live {
                    let _ = system::daemon_reload();
                }
            }
        }
    }
    Ok(())
}

/// The timers Sentinel renders, each with its file.
const RENDERED_TIMERS: [(&str, &str); 4] = [
    (FWSCHED_TIMER, FWSCHED_UNIT),
    (FWDOMAIN_TIMER, FWDOMAIN_UNIT),
    (IDENTITY_TIMER, IDENTITY_TIMER_UNIT),
    (METRICS_TIMER, METRICS_TIMER_UNIT),
];

/// Start every rendered timer that does not run. Boot only writes the files,
/// and `WantedBy=` does nothing for a unit nobody enables. A file is there
/// exactly while the configuration needs its timer.
fn start_rendered_timers() {
    for (path, unit) in RENDERED_TIMERS {
        if !Path::new(path).exists() || system::unit_active(unit) {
            continue;
        }
        if let Err(e) = system::service_start(unit) {
            eprintln!("warning: starting {unit} failed: {e}");
            continue;
        }
        // The rules were compiled when the boot began. A window boundary or a
        // corrected clock since then is nothing the timer will report. Queued:
        // the re-apply waits for the lock the caller holds.
        if unit == FWSCHED_UNIT
            && let Err(e) = system::service_start_nowait(FWSCHED_SERVICE)
        {
            eprintln!("warning: queueing {FWSCHED_SERVICE} failed: {e}");
        }
    }
}

const NAT64_DIR: &str = "/run/sentinel/nat64";
const TAYGA_CONF: &str = "/run/sentinel/nat64/tayga.conf";
const TAYGA_SETUP: &str = "/run/sentinel/nat64/setup.sh";
const NAT64_UNIT: &str = "sentinel-nat64.service";
const DNS64_CONF: &str = "/run/sentinel/nat64/unbound.conf";
const DNS64_UNIT: &str = "sentinel-dns64.service";
/// The tun device tayga translates on (matches the `tun-device` in tayga.conf and
/// the routes in the setup script).
const NAT64_DEV: &str = "nat64";

/// Render lldpd's confdir drop-in, or `None` when LLDP is off. When an interface
/// whitelist is given it becomes an lldpcli `configure system interface pattern`
/// (a comma-separated glob list); an empty list ⇒ every interface (lldpd's own
/// default), so we emit just the header.
fn lldpd_conf_body(lldp: &Lldp) -> Option<String> {
    if !lldp.enable {
        return None;
    }
    let mut body = String::from("# rendered by sentinel — LLDP (lldpd)\n");
    if !lldp.interface.is_empty() {
        body.push_str(&format!(
            "configure system interface pattern {}\n",
            lldp.interface.join(",")
        ));
    }
    Some(body)
}

/// Render the net-snmp `snmpd.conf`, or `None` when no agent is configured. The
/// agent is read-only by construction — only `rocommunity`/`rocommunity6` lines
/// are ever emitted, never `rwcommunity`. Each source subnet scopes one
/// community clause; an empty `allow` list ⇒ `default` (any source).
fn snmpd_conf_body(snmp: &Snmp) -> Result<Option<String>> {
    let Some(community) = snmp.community.as_ref() else {
        return Ok(None);
    };
    // Defense in depth (config validation already rejects these): the community is
    // rendered unquoted into `rocommunity`, so a newline would inject a directive
    // such as `rwcommunity` and whitespace would split the line; the listen spec
    // becomes `agentaddress`. Refuse to emit either with an unsafe character.
    reject_unsafe("snmp community", community, &[' ', '\t', '"', '\\'])?;
    let listen = snmp.listen.as_deref().unwrap_or("udp:161");
    reject_unsafe("snmp listen", listen, &[' ', '\t', '"', '\\'])?;
    let mut body = String::from("# rendered by sentinel — SNMP (read-only)\n");
    body.push_str(&format!("agentaddress {listen}\n"));
    if snmp.allow.is_empty() {
        body.push_str(&format!("rocommunity {community} default\n"));
    } else {
        for src in &snmp.allow {
            // net-snmp splits the read-only community by address family:
            // `rocommunity` for IPv4 sources, `rocommunity6` for IPv6.
            let directive = if src.contains(':') {
                "rocommunity6"
            } else {
                "rocommunity"
            };
            body.push_str(&format!("{directive} {community} {src}\n"));
        }
    }
    if let Some(loc) = &snmp.location {
        // syslocation/syscontact take the rest of the line as free text; a newline
        // would inject a fresh directive (e.g. `rwcommunity`), so reject controls.
        reject_unsafe("snmp location", loc, &[])?;
        body.push_str(&format!("syslocation {loc}\n"));
    }
    if let Some(contact) = &snmp.contact {
        reject_unsafe("snmp contact", contact, &[])?;
        body.push_str(&format!("syscontact {contact}\n"));
    }
    Ok(Some(body))
}

/// Render the rsyslog config that ships the journal to remote collectors
/// (roadmap C12), or `None` when none is configured.
///
/// `imjournal` reads the journal every Sentinel service already logs to, and one
/// `omfwd` action per target forwards in RFC 5424 format
/// (`RSYSLOG_SyslogProtocol23Format`) — the modern framing a collector needs to
/// get structured fields and a real timestamp rather than the legacy BSD line.
///
/// Two details that are not optional:
///
/// * **Every action gets its own disk-assisted queue.** Without one, a TCP
///   collector that stops answering blocks rsyslog's main queue, and from the
///   outside the box looks wedged. `action.resumeRetryCount="-1"` keeps retrying
///   instead of discarding the action after a few failures.
/// * **`StateFile` lives under `/var/lib`.** The journal cursor has to survive a
///   restart, or every restart re-ships the whole journal to the collector.
///   `IgnorePreviousMessages` covers the *first* start, where there is no cursor
///   yet and the alternative is a flood of history.
fn rsyslog_conf_body(syslog: &Syslog) -> Result<Option<String>> {
    if syslog.targets.is_empty() {
        return Ok(None);
    }
    let mut body = String::from("# rendered by sentinel — remote syslog forwarding\n");
    body.push_str(&format!("global(workDirectory=\"{RSYSLOG_STATE_DIR}\")\n"));
    body.push_str(
        "module(load=\"imjournal\" StateFile=\"journal.state\" \
         IgnorePreviousMessages=\"on\" Ratelimit.Interval=\"0\")\n",
    );
    for t in &syslog.targets {
        // Defense in depth (validation already rejects these): host and the
        // numeric fields are rendered into a quoted rsyslog parameter, so a quote
        // or backslash would end the string and let the rest be read as config.
        reject_unsafe("syslog target host", &t.host, &[' ', '\t', '"', '\\'])?;
        let port = t.port.unwrap_or(crate::config::DEFAULT_SYSLOG_PORT);
        let proto = match t.proto.unwrap_or(SyslogProto::Udp) {
            SyslogProto::Udp => "udp",
            SyslogProto::Tcp => "tcp",
        };
        let level = t.level.unwrap_or(SyslogLevel::Info).rsyslog();
        // `*` is every facility; naming some builds the `auth,daemon.info`
        // selector rsyslog expects instead.
        let selector = if t.facility.is_empty() {
            "*".to_string()
        } else {
            for f in &t.facility {
                reject_unsafe(
                    "syslog target facility",
                    f,
                    &[' ', '\t', '"', '\\', '.', '*'],
                )?;
            }
            t.facility.join(",")
        };
        body.push_str(&format!(
            "{selector}.{level} action(type=\"omfwd\" target=\"{}\" port=\"{port}\" \
             protocol=\"{proto}\" template=\"RSYSLOG_SyslogProtocol23Format\" \
             queue.type=\"linkedList\" queue.size=\"10000\" \
             queue.saveOnShutdown=\"on\" action.resumeRetryCount=\"-1\")\n",
            t.host
        ));
    }
    Ok(Some(body))
}

/// Render the avahi reflector config, or `None` when no reflector is configured.
/// `enable-reflector` bridges mDNS between the `allow-interfaces`; publishing is
/// disabled so the box only relays neighbours' announcements, never its own.
fn avahi_conf_body(mdns: &Mdns) -> Option<String> {
    if mdns.interface.is_empty() {
        return None;
    }
    let mut body = String::from("# rendered by sentinel — mDNS reflector (avahi)\n[server]\n");
    body.push_str(&format!("allow-interfaces={}\n", mdns.interface.join(",")));
    body.push_str("use-ipv4=yes\nuse-ipv6=yes\n");
    // No system bus on the appliance — avahi runs standalone as a pure reflector.
    body.push_str("enable-dbus=no\n");
    body.push_str("[publish]\ndisable-publishing=yes\n");
    body.push_str("[reflector]\nenable-reflector=yes\n");
    Some(body)
}

/// Render the ddclient config, or `None` when no client is configured. `use=if`
/// publishes a named interface's address; with no interface we fall back to
/// `use=web` (discover the WAN IP via the provider's checkip — correct behind
/// CGNAT). The password is single-quoted so an odd character can't break the
/// line; the whole file is installed 0640 (it carries the secret).
fn ddclient_conf_body(dd: &Dyndns) -> Result<Option<String>> {
    let Some(hostname) = dd.hostname.as_ref() else {
        return Ok(None);
    };
    // Every interpolated field lands on its own `key=value` (or bare) line, so a
    // newline in any of them would inject a directive; the password is additionally
    // single-quoted, so a literal `'` would break out of the quoting.
    reject_unsafe("dyndns hostname", hostname, DDCLIENT_WORD_UNSAFE)?;
    let provider = dd.provider.as_deref().unwrap_or("dyndns2");
    crate::config::validate_dyndns_provider(provider)?;
    let mut body = String::from("# rendered by sentinel — dynamic DNS (ddclient)\n");
    body.push_str("daemon=300\nsyslog=yes\nssl=yes\n");
    body.push_str(&format!("protocol={provider}\n"));
    match &dd.interface {
        Some(iface) => {
            reject_unsafe("dyndns interface", iface, ENV_WORD_UNSAFE)?;
            body.push_str(&format!("use=if, if={iface}\n"));
        }
        None => body.push_str("use=web\n"),
    }
    if let Some(server) = &dd.server {
        reject_unsafe("dyndns server", server, DDCLIENT_WORD_UNSAFE)?;
        body.push_str(&format!("server={server}\n"));
    }
    if let Some(login) = &dd.login {
        // ddclient splits an unquoted value on whitespace and commas into
        // further options (`usev4=cmdv4 cmdv4=…` is a root command): CTRL-02.
        crate::fieldcheck::dyndns_login(login)?;
        body.push_str(&format!("login={login}\n"));
    }
    if let Some(password) = &dd.password {
        reject_unsafe("dyndns password", password, &['\'', '\\'])?;
        body.push_str(&format!("password='{password}'\n"));
    }
    body.push_str(&format!("{hostname}\n"));
    Ok(Some(body))
}

/// The bare IPv4 of a static CIDR (`"10.0.7.1/24"` → `"10.0.7.1"`), or `None` for
/// a non-IPv4/`dhcp` address. The relay stamps this as the DHCP giaddr.
fn ipv4_of(addr: &str) -> Option<String> {
    let ip = addr.split('/').next()?;
    ip.parse::<Ipv4Addr>().ok().map(|_| ip.to_string())
}

/// Render the dnsmasq relay-only config, or `None` when no relay is configured.
/// `port=0` disables the DNS half (this instance ONLY relays DHCP), then one
/// `dhcp-relay=<local-addr>,<server>` line per (client-facing interface, upstream
/// server): dnsmasq listens for DHCP on the interface owning `<local-addr>` and
/// forwards to `<server>`. Interfaces without a resolvable static IPv4 are
/// skipped (validation already forbids them).
fn dhcp_relay_conf_body(relay: &DhcpRelay, ifaces: &[Interface]) -> Option<String> {
    if (relay.server.is_empty() && relay.server6.is_empty()) || relay.interface.is_empty() {
        return None;
    }
    let mut body = String::from("# rendered by sentinel — DHCP relay (dnsmasq)\nport=0\n");
    let mut any = false;
    for name in &relay.interface {
        let iface = ifaces.iter().find(|i| &i.name == name);
        // IPv4 relay: `dhcp-relay=<iface v4>,<server>` — the interface's own address
        // is stamped as the giaddr.
        if let Some(local) = iface.and_then(|i| i.address.as_deref()).and_then(ipv4_of) {
            for server in &relay.server {
                body.push_str(&format!("dhcp-relay={local},{server}\n"));
                any = true;
            }
        }
        // IPv6 relay: `dhcp-relay=<iface v6>,<server6>` — dnsmasq relays DHCPv6 out of
        // the interface owning the local v6 address to each upstream (unicast, or the
        // relay multicast ff05::1:3).
        if let Some(local6) = iface.and_then(|i| i.address6.as_deref()).and_then(ipv6_of) {
            for server in &relay.server6 {
                body.push_str(&format!("dhcp-relay={local6},{server}\n"));
                any = true;
            }
        }
    }
    any.then_some(body)
}

/// The stateful-DHCPv6 default lease, in seconds (12h) — matches the config-layer
/// EXAMPLE and the DHCPv4 server's conventions.
const DHCP6_DEFAULT_LEASE: u32 = 43_200;

/// Render the DHCPv6 dnsmasq config, or `None` when no interface declares a
/// `dhcp6-pool`. `port=0` disables the DNS half; the absence of `enable-ra` keeps
/// dnsmasq from sending RAs (networkd owns those), so it hands out addresses only.
/// One `interface=` + `dhcp-range=<start>,<end>,<prefix-len>,<lease>` per pool; the
/// prefix length is taken from the advertised prefix containing the pool (validation
/// guarantees one exists — fall back to /64, dnsmasq's own default).
fn dhcp6_conf_body(ifaces: &[Interface]) -> Option<String> {
    let mut body = String::from("# rendered by sentinel — stateful DHCPv6 (dnsmasq)\nport=0\n");
    let mut any = false;
    for iface in ifaces {
        let Some(ra) = iface.router_advert.as_ref() else {
            continue;
        };
        let Some(pool) = ra.dhcp6_pool.as_ref() else {
            continue;
        };
        let start: Ipv6Addr = match pool.start.parse() {
            Ok(a) => a,
            Err(_) => continue,
        };
        let plen = ra
            .prefixes
            .iter()
            .filter(|p| crate::config::ipv6_in_prefix(&start, p))
            .find_map(|p| p.split('/').nth(1).and_then(|l| l.parse::<u8>().ok()))
            .unwrap_or(64);
        let lease = pool.lease_time.unwrap_or(DHCP6_DEFAULT_LEASE);
        body.push_str(&format!("interface={}\n", iface.name));
        body.push_str(&format!(
            "dhcp-range={},{},{},{}\n",
            pool.start, pool.end, plen, lease
        ));
        any = true;
    }
    any.then_some(body)
}

/// Reconcile one Sentinel-owned box service to its rendered config: write the
/// file (0640 when it carries a secret) and (re)start the unit when the config
/// changed, or stop the unit and drop the file when the service is unconfigured.
/// The generic core behind [`apply_lldp`]/[`apply_snmp`]/… — mirrors
/// [`apply_multiwan`]'s model, parameterised over unit + path + body.
fn apply_box_service(unit: &str, path: &Path, body: Option<String>, secret: bool) -> Result<()> {
    crate::reconcile::service_file(
        path,
        body.as_deref(),
        ApplyMode::Live,
        |path, body| {
            if secret {
                system::install_service_secret(path, body)
            } else {
                system::install_file(path, body)
            }
        },
        |changed| {
            if body.is_some() {
                if changed {
                    system::service_restart(unit)
                } else {
                    system::service_start(unit)
                }
            } else {
                system::service_stop(unit)
            }
        },
    )
}

/// The units an `OnFailure=` alert drop-in is installed on (roadmap C23).
///
/// Deliberately the units whose failure means the **appliance stops doing its
/// job** — the data plane, the routing daemon, and the services that carry a
/// segment's traffic. Not every Sentinel-owned unit: alerting on, say, the mDNS
/// reflector would train an operator to ignore the alert, which is worse than not
/// sending it. Units that are not present or not running are simply skipped by
/// systemd, so listing an inactive one costs nothing.
const ALERT_WATCHED_UNITS: &[&str] = &[
    "velstra.service",
    "wren.service",
    "sentinel-dnsmasq.service",
    "sentinel-dhcp6.service",
    "sentinel-dhcp-relay.service",
    "sentinel-syslog.service",
    // A detector that died is the textbook silent failure: nothing about the
    // appliance looks wrong, and the absence of alerts reads as good news. The
    // watcher likewise: with it gone, alerts still arrive and nothing acts.
    "sentinel-ids.service",
    "sentinel-ids-watch.service",
    // A portal that died leaves a guest zone that holds everybody and explains
    // nothing — the gate is in the data plane and keeps working perfectly.
    "sentinel-portal.service",
    "sentinel-portmap.service",
    "sentinel-nat64.service",
    "sentinel-proxy.service",
    "sentinel-ocserv.service",
    "strongswan.service",
];

/// Where the alert drop-ins live: one `<unit>.d/` directory per watched unit under
/// `/run/systemd/system`, so they appear and disappear with the config and never
/// outlive a boot.
fn alert_dropin_path(unit: &str) -> std::path::PathBuf {
    Path::new("/run/systemd/system")
        .join(format!("{unit}.d"))
        .join("50-sentinel-alert.conf")
}

/// The drop-in systemd parses. `%n` expands to the failing unit's name, so one
/// templated handler covers every unit instead of a drop-in per unit that names
/// itself. Its own function because it is a unit file: a stray leading space
/// before `[Unit]` makes systemd ignore the section, and that is worth a test
/// rather than a VM run.
fn alert_dropin_body() -> String {
    "# rendered by sentinel — alert on failure (roadmap C23)\n\
     [Unit]\n\
     OnFailure=sentinel-alert@%n.service\n"
        .to_string()
}

/// Reconcile the alert drop-ins (roadmap C23): install `OnFailure=` on each
/// watched unit while alerts are configured, remove them when not.
///
/// `%n` expands to the failing unit's name, so one templated handler covers every
/// unit instead of a drop-in per unit that names itself.
fn apply_alerts(appliance: &Appliance, mode: ApplyMode) -> Result<()> {
    let configured = !appliance.services.alerts.is_empty();
    let mut changed = false;
    for unit in ALERT_WATCHED_UNITS {
        let path = alert_dropin_path(unit);
        if configured {
            let body = alert_dropin_body();
            if file_changed(&path, &body) {
                changed = true;
            }
            system::install_file(&path, &body)?;
        } else if path.exists() {
            system::remove_file(&path)?;
            changed = true;
        }
    }
    // A drop-in only takes effect after a reload; at boot systemd reads it on its
    // own start, so only a live apply needs to ask.
    if changed && mode == ApplyMode::Live {
        let _ = system::daemon_reload();
    }
    // The msmtp config carries the relay password, so it is installed 0600 — msmtp
    // refuses to run against anything looser.
    let conf = Path::new(crate::alert::MSMTP_CONF);
    match crate::alert::msmtp_conf_body(&appliance.services.alerts) {
        Some(body) => system::install_alert_secret(conf, &body)?,
        None => {
            if conf.exists() {
                system::remove_file(conf)?;
            }
        }
    }
    Ok(())
}

/// Reconcile the time-based-rules timer (roadmap C15) to the config: write (and
/// start) the dynamic `sentinel-fwsched.timer` when any rule has a schedule, or
/// stop + remove it when none do. Writing under `/run/systemd/system` needs a
/// `daemon-reload` before the unit can be (re)started. Live only touches units; at
/// boot [`start_rendered_timers`] starts it later.
fn apply_fwsched(appliance: &Appliance, mode: ApplyMode) -> Result<()> {
    apply_dynamic_timer(
        Path::new(FWSCHED_TIMER),
        FWSCHED_UNIT,
        fwsched_timer_body(appliance),
        mode,
    )
}

/// The sampler's two units, or `None` when no history is being kept.
///
/// One minute, and `Persistent=false`: a box that was off does not want the
/// samples it missed replayed into the same second on boot, because that is a
/// spike in the graph that never happened.
fn metrics_units(appliance: &Appliance) -> Option<(String, String)> {
    if !appliance.system.metrics.enable {
        return None;
    }
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "/run/current-system/sw/bin/sentinel".into());
    let service = format!(
        "# rendered by sentinel — history sampler\n\
         [Unit]\nDescription=Sample counters into the appliance's history\n\
         [Service]\nType=oneshot\nExecStart={exe} record-metrics\n"
    );
    let timer = "# rendered by sentinel — history sampler
                 [Unit]
Description=Sample counters once a minute
                 [Timer]
OnBootSec=60
OnUnitActiveSec=60
AccuracySec=5s
Persistent=false
                 [Install]
WantedBy=timers.target
"
    .to_string();
    Some((timer, service))
}

/// Reconcile the history sampler to the configuration.
fn apply_metrics(appliance: &Appliance, mode: ApplyMode) -> Result<()> {
    let timer_path = Path::new(METRICS_TIMER);
    let service_path = Path::new(METRICS_SERVICE);
    match metrics_units(appliance) {
        Some((timer, service)) => {
            let changed = file_changed(timer_path, &timer) || file_changed(service_path, &service);
            system::install_file(service_path, &service)?;
            system::install_file(timer_path, &timer)?;
            if mode == ApplyMode::Live && changed {
                let _ = system::daemon_reload();
                if let Err(e) = system::service_restart(METRICS_TIMER_UNIT) {
                    eprintln!("warning: starting {METRICS_TIMER_UNIT} failed: {e}");
                }
            }
        }
        None => {
            if timer_path.exists() {
                if mode == ApplyMode::Live {
                    let _ = system::service_stop(METRICS_TIMER_UNIT);
                }
                system::remove_file(timer_path)?;
                system::remove_file(service_path)?;
                if mode == ApplyMode::Live {
                    let _ = system::daemon_reload();
                }
            }
        }
    }
    Ok(())
}

/// Reconcile all box services (LLDP/SNMP/mDNS/dyndns/DHCP-relay) to the config.
fn apply_box_services(appliance: &Appliance) -> Result<()> {
    let s = &appliance.services;
    apply_box_service(
        LLDPD_UNIT,
        &Path::new(LLDPD_CONFDIR).join(LLDPD_CONF),
        lldpd_conf_body(&s.lldp),
        false,
    )?;
    apply_box_service(
        SNMPD_UNIT,
        Path::new(SNMPD_CONF),
        snmpd_conf_body(&s.snmp)?,
        true,
    )?;
    apply_box_service(
        MDNS_UNIT,
        Path::new(MDNS_CONF),
        avahi_conf_body(&s.mdns),
        false,
    )?;
    // The state dir must exist before rsyslog starts, or imjournal has nowhere to
    // keep the cursor and silently re-reads the journal on every restart.
    let syslog_body = rsyslog_conf_body(&s.syslog)?;
    if syslog_body.is_some() {
        std::fs::create_dir_all(RSYSLOG_STATE_DIR)
            .with_context(|| format!("creating {RSYSLOG_STATE_DIR}"))?;
    }
    apply_box_service(RSYSLOG_UNIT, Path::new(RSYSLOG_CONF), syslog_body, false)?;
    apply_box_service(
        DDCLIENT_UNIT,
        Path::new(DDCLIENT_CONF),
        ddclient_conf_body(&s.dyndns)?,
        true,
    )?;
    apply_box_service(
        DHCP_RELAY_UNIT,
        Path::new(DHCP_RELAY_CONF),
        dhcp_relay_conf_body(&s.dhcp_relay, &appliance.interfaces),
        false,
    )?;
    apply_box_service(
        DHCP6_UNIT,
        Path::new(DHCP6_CONF),
        dhcp6_conf_body(&appliance.interfaces),
        false,
    )?;
    // MACsec SA install (roadmap C14). The script carries the pre-shared keys, so
    // it is a secret (0640). Runs after networkd has created the devices (apply
    // ordering + the script's own wait-loop).
    apply_box_service(
        MACSEC_UNIT,
        Path::new(MACSEC_SETUP),
        macsec_sa_setup_body(&appliance.interfaces),
        true,
    )?;
    // The captive portal (roadmap C20). The rendered state carries the
    // passphrase, so it is a secret; installing it is what starts the service,
    // and removing it is what stops it.
    apply_box_service(
        PORTAL_UNIT,
        Path::new(crate::portal::STATE_FILE),
        crate::portal::render(appliance),
        true,
    )?;
    // NAT-PMP (roadmap C18). No secret in it, but it names the zone a host on
    // the inside may open a port on, which is worth the same install-and-restart
    // treatment as everything else.
    apply_box_service(
        PORTMAP_UNIT,
        Path::new(crate::portmap::STATE_FILE),
        crate::portmap::render(appliance),
        false,
    )?;
    // L2TPv3 pseudowires (roadmap C14): imperative `ip l2tp` setup, run after
    // networkd (which then addresses the created links). No secret.
    apply_box_service(
        L2TP_UNIT,
        Path::new(L2TP_SETUP),
        l2tp_setup_body(&appliance.interfaces),
        false,
    )?;
    Ok(())
}

// SSH management access (roadmap C21). The image ships a key-only sshd; Sentinel
// makes it runtime-configurable through files under `/run/sentinel-ssh`, which the
// image points sshd at. That dir is root:root 0755 — crucially NOT under the
// wheel-writable `/var/lib/sentinel`, because sshd's StrictModes rejects an
// AuthorizedKeysFile with ANY group-writable ancestor. `/run` is a tmpfs, so the
// files are re-rendered from the saved config at boot (apply_persistent Boot), and
// sshd is ordered after sentinel-boot so they are present on its first start.
//   /run/sentinel-ssh/authorized_keys.<user> — a login's allowed public keys (the
//     image's authorizedKeysFiles is `…/authorized_keys.%u`)
//   /run/sentinel-ssh/10-sentinel.conf — listen settings and the explicit
//     password-transport policy, including the key-only default.
const SSH_DIR: &str = "/run/sentinel-ssh";
const SSH_DROPIN: &str = "/run/sentinel-ssh/10-sentinel.conf";
// Root-owned effective policy, rebuilt on every boot and live commit. The
// shipped unit checks this before starting; reading the saved TOML instead
// would incorrectly reject a live enable that has not been saved yet.
const SSH_ENABLED: &str = "/run/sentinel-ssh/enabled";
const SSH_UNIT: &str = "sshd.service";
const LOGIN_REGISTRY: &str = "/var/lib/sentinel/login-accounts.json";

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedLogin {
    // None is a durable creation intent, written BEFORE useradd. If creation
    // crashes, the next apply still owns/reconciles that explicitly named user.
    uid: Option<u32>,
    active: bool,
    administrator: bool,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginRegistry {
    version: u8,
    accounts: BTreeMap<String, ManagedLogin>,
}

fn managed_login_name(name: &str) -> bool {
    let mut chars = name.chars();
    name.len() <= 32
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        && !matches!(name, "root" | "nobody" | "sshd")
        && name != crate::openconnect::WORKER_USER
        && !name.starts_with("systemd-")
}

fn validate_managed_login_identity(recorded: Option<u32>, actual: Option<u32>) -> Result<()> {
    if let (Some(expected), Some(actual)) = (recorded, actual) {
        anyhow::ensure!(
            expected == actual,
            "managed login changed UID; reconcile ownership before applying"
        );
    }
    Ok(())
}

impl LoginRegistry {
    fn verify_observer(&self, name: &str, uid: u32, actual: Option<u32>) -> Result<()> {
        let record = self
            .accounts
            .get(name)
            .context("local observation requires a reconciled managed login")?;
        anyhow::ensure!(
            system::managed_login_uid(uid)
                && record.active
                && record.uid == Some(uid)
                && actual == Some(uid),
            "local observation identity is retired, pending or has changed UID"
        );
        Ok(())
    }

    fn read(path: &Path) -> Result<Self> {
        let registry = match system::read_owned_regular(path, 1024 * 1024)? {
            Some(body) => Self::decode(&body)?,
            None => Self {
                version: 1,
                accounts: BTreeMap::new(),
            },
        };
        Ok(registry)
    }

    fn decode(body: &str) -> Result<Self> {
        let registry: Self =
            serde_json::from_str(body).context("invalid managed-login registry")?;
        anyhow::ensure!(
            registry.version == 1,
            "unsupported managed-login registry version"
        );
        let mut used = HashSet::new();
        for (name, account) in &registry.accounts {
            anyhow::ensure!(
                managed_login_name(name),
                "unsafe managed-login registry name"
            );
            anyhow::ensure!(
                account.uid.is_none_or(system::managed_login_uid),
                "unsafe managed-login registry UID"
            );
            if let Some(uid) = account.uid {
                anyhow::ensure!(used.insert(uid), "duplicate managed-login registry UID");
            }
        }
        Ok(registry)
    }

    fn persist(&self) -> Result<()> {
        system::install_ha_secret(Path::new(LOGIN_REGISTRY), &serde_json::to_string(self)?)
            .context("persisting managed-login ownership")
    }
}

/// The capability never infers ownership from a reusable username, wheel or an
/// environment claim. Account retirement/UID changes revoke reads immediately.
pub(crate) fn verify_observer_login(name: &str, uid: u32) -> Result<()> {
    LoginRegistry::read(Path::new(LOGIN_REGISTRY))?.verify_observer(
        name,
        uid,
        system::local_login_uid(name)?,
    )
}

fn preflight_login_lifecycle(appliance: &Appliance, registry: &LoginRegistry) -> Result<()> {
    // The operator, also when their session runs as root through sudo.
    let caller_uid = system::commit_caller_uid();
    for (name, record) in &registry.accounts {
        let actual = system::local_login_uid(name)?;
        validate_managed_login_identity(record.uid, actual)
            .with_context(|| format!("managed login {name:?}"))?;
        let desired = appliance.system.logins.iter().find(|l| l.username == *name);
        anyhow::ensure!(
            record.uid.is_some() || actual.is_none() || desired.is_some(),
            "pending managed login {name:?} has an unconfirmed UID; reconcile ownership before removing it"
        );
        let demoted = desired
            .is_some_and(|login| record.administrator && !login_administrator(appliance, login));
        anyhow::ensure!(
            actual != Some(caller_uid) || (desired.is_some() && !demoted),
            "cannot remove or demote the account running this commit; use another administrator or the root recovery console"
        );
    }
    for login in &appliance.system.logins {
        if let Some(uid) = system::local_login_uid(&login.username)? {
            anyhow::ensure!(
                system::managed_login_uid(uid),
                "refusing to adopt operating-system account {:?}",
                login.username
            );
            anyhow::ensure!(
                !registry
                    .accounts
                    .iter()
                    .any(|(name, record)| name != &login.username && record.uid == Some(uid)),
                "login UID is reserved by another managed identity or retirement tombstone"
            );
            if !login_administrator(appliance, login) && system::login_in_wheel(&login.username)? {
                anyhow::ensure!(
                    uid != caller_uid,
                    "cannot demote the account running this commit; use another administrator or the root recovery console"
                );
            }
        }
    }
    Ok(())
}

/// Run before the first apply mutation, not merely before account operations:
/// a CLI must not partially apply a configuration that would revoke its own
/// ability to finish/recover the transaction.
pub(crate) fn preflight_login_accounts(appliance: &Appliance) -> Result<()> {
    preflight_login_lifecycle(appliance, &LoginRegistry::read(Path::new(LOGIN_REGISTRY))?)
}

/// Render BOTH password transports explicitly, even at defaults. An omitted
/// PasswordAuthentication setting must not inherit a permissive daemon policy,
/// and PAM keyboard-interactive must not bypass the operator's key-only choice.
fn ssh_dropin_body(ssh: &Ssh) -> String {
    let mut body = String::from("# rendered by sentinel — [services.ssh]\n");
    if let Some(p) = ssh.port {
        body.push_str(&format!("Port {p}\n"));
    }
    if let Some(a) = &ssh.listen_address {
        body.push_str(&format!("ListenAddress {a}\n"));
    }
    if let Some(l) = &ssh.loglevel {
        body.push_str(&format!("LogLevel {l}\n"));
    }
    // Port/ListenAddress must precede Match; these authentication directives
    // are permitted within it and apply to every connecting account.
    body.push_str("Match all\n    KbdInteractiveAuthentication no\n");
    body.push_str(if ssh.password_authentication {
        "    PasswordAuthentication yes\n"
    } else {
        "    PasswordAuthentication no\n"
    });
    body
}

/// Reconcile sshd + the login accounts to the config. Files are written in BOTH
/// modes (re-rendered at boot from the saved config); unit ops (start/stop/restart)
/// run in Live only. At boot the unit's condition honors the rendered enable
/// marker, rather than starting an explicitly disabled management listener.
fn apply_ssh(appliance: &Appliance, mode: ApplyMode) -> Result<()> {
    let ssh = &appliance.services.ssh;

    // Per-user authorized_keys, then daemon settings. Keys are read per connection
    // (no restart); a drop-in change needs a restart to rebind / flip password auth.
    apply_logins(appliance, mode)?;

    let dropin = Path::new(SSH_DROPIN);
    ssh_dropin_safe(ssh)?;
    let body = ssh_dropin_body(ssh);
    let dropin_changed = file_changed(dropin, &body);
    system::install_file(dropin, &body)?;
    if ssh.enable {
        system::install_file(Path::new(SSH_ENABLED), "enabled\n")?;
    } else {
        system::remove_file(Path::new(SSH_ENABLED))?;
    }

    if mode == ApplyMode::Live {
        if ssh.enable {
            // Ensure running without cutting live sessions; restart only to rebind
            // a changed Port/ListenAddress (or a password-auth toggle).
            if let Err(e) = system::service_start(SSH_UNIT) {
                eprintln!("warning: starting {SSH_UNIT} failed: {e}");
            }
            if dropin_changed && let Err(e) = system::service_restart(SSH_UNIT) {
                eprintln!("warning: restarting {SSH_UNIT} failed: {e}");
            }
        } else if let Err(e) = system::service_stop(SSH_UNIT) {
            eprintln!("warning: stopping {SSH_UNIT}: {e}");
        }
    }
    Ok(())
}

/// Reconcile the local login accounts (`[[system.login]]`, VyOS-style). Each named
/// account is created if missing and wheel membership follows its permission
/// group. Its pre-hashed password is set when given, and its SSH keys are rendered
/// to `/run/sentinel-ssh/authorized_keys.<user>`. Key files for users no longer in
/// the config are removed and managed accounts are locked/expired, stripped of
/// wheel, and their sessions ended. UID/home data are retained. Retired ownership
/// records survive reboot, including removal of a configured bootstrap admin.
/// Accounts and tmpfs key files are reconciled at both boot and live apply.
fn login_administrator(appliance: &Appliance, login: &crate::config::Login) -> bool {
    match login.group.as_deref() {
        Some(name) => appliance
            .system
            .groups
            .iter()
            .find(|group| group.name == name)
            .is_some_and(|group| group.permission.may_write()),
        // Keep the factory recovery identity usable before provisioning.
        // An explicitly read-only group still demotes that account.
        None => login.username == "admin",
    }
}

pub(crate) fn validate_present_interfaces(appliance: &Appliance, present: &[String]) -> Result<()> {
    let missing: Vec<&str> = appliance
        .interfaces
        .iter()
        .filter(|interface| {
            !interface.disabled
                && interface.if_type.is_none()
                && interface.parent.is_none()
                && interface.vlan.is_none()
        })
        .filter(|interface| {
            interface.zone.is_some() || interface.address.is_some() || interface.address6.is_some()
        })
        .filter(|interface| !present.contains(&interface.name))
        .map(|interface| interface.name.as_str())
        .collect();
    anyhow::ensure!(
        missing.is_empty(),
        "configured physical interfaces are missing: {}",
        missing.join(", ")
    );
    Ok(())
}

fn apply_logins(appliance: &Appliance, mode: ApplyMode) -> Result<()> {
    use std::collections::BTreeSet;
    let _transaction = system::apply_lock()?;
    let logins = &appliance.system.logins;
    let mut registry = LoginRegistry::read(Path::new(LOGIN_REGISTRY))?;
    preflight_login_lifecycle(appliance, &registry)?;

    // An interface the box does not have. The installer names links as the
    // *live medium* saw them, and a config written there can arrive on hardware
    // that calls them something else — at which point the networkd unit matches
    // nothing, the link stays down, and everything reports success.
    {
        let present = system::discover_interfaces();
        for iface in appliance
            .interfaces
            .iter()
            .filter(|i| i.zone.is_some() || i.address.is_some())
            // Only links the box is supposed to already have: everything we
            // create ourselves (VLANs, bridges, bonds, tunnels, wireguard,
            // PPPoE, dummies) is legitimately absent until it is made.
            .filter(|i| i.if_type.is_none() && i.parent.is_none() && i.vlan.is_none())
            .filter(|i| !present.contains(&i.name))
        {
            // A NIC bound by hw-id that is up under another name is renamed by
            // the next boot, not by this apply (an up link cannot be renamed).
            let bound = iface.hw_id.as_deref().and_then(|mac| {
                crate::link_names::present()
                    .ok()?
                    .into_iter()
                    .find(|nic| nic.mac.eq_ignore_ascii_case(mac))
            });
            match bound {
                Some(nic) => eprintln!(
                    "warning: interface {:?} is bound by hw-id to the NIC now called {:?}; \
                     it takes the name {:?}, and this configuration, at the next boot.",
                    iface.name, nic.name, iface.name
                ),
                None => eprintln!(
                    "warning: this box has no interface {:?}, so nothing was configured for \
                     it (no address, no DHCP). `show interfaces` lists the real names.",
                    iface.name
                ),
            }
        }
    }

    // A password that cannot be used is worth a sentence. This appliance is
    // key-only unless asked otherwise, so `set system login <u> password …`
    // quietly produces a credential SSH will refuse — and the operator finds
    // out by being locked out, which is the worst possible time.
    if mode == ApplyMode::Live && !appliance.services.ssh.password_authentication {
        for login in logins
            .iter()
            .filter(|l| l.hashed_password.is_some() && l.ssh_keys.is_empty())
        {
            eprintln!(
                "warning: {} has a password but no SSH key, and this appliance accepts \
                 keys only — that password will not work over SSH. Allow it with \
                 `set services ssh password-authentication true`, or give the account \
                 a key with `set system login {} ssh-key <key>`.",
                login.username, login.username
            );
        }
    }

    // Render each configured user's authorized_keys file (root-owned, 0644).
    let mut wanted: BTreeSet<String> = BTreeSet::new();
    for login in logins {
        wanted.insert(login.username.clone());
        let administrator = login_administrator(appliance, login);
        let current_uid = system::local_login_uid(&login.username)?;
        let was_administrator = registry
            .accounts
            .get(&login.username)
            .is_some_and(|record| record.administrator)
            || (current_uid.is_some() && system::login_in_wheel(&login.username)?);
        let planned_uid = match current_uid.or_else(|| {
            registry
                .accounts
                .get(&login.username)
                .and_then(|record| record.uid)
        }) {
            Some(uid) => uid,
            None => system::allocate_login_uid(
                &registry
                    .accounts
                    .values()
                    .filter_map(|record| record.uid)
                    .collect::<Vec<_>>(),
            )?,
        };
        // Adopt ONLY explicitly configured normal local identities. Historical
        // accounts absent from the configuration cannot safely be guessed from
        // /etc/passwd and are not automatically revoked on migration.
        registry
            .accounts
            .entry(login.username.clone())
            .or_insert(ManagedLogin {
                uid: Some(planned_uid),
                active: false,
                administrator: was_administrator,
            });
        registry.accounts.get_mut(&login.username).unwrap().uid = Some(planned_uid);
        registry.persist()?;
        let uid = system::ensure_login_created(&login.username, Some(planned_uid))?;
        let record = registry.accounts.get_mut(&login.username).unwrap();
        record.uid = Some(uid);
        registry.persist()?;
        // Only a UID whose durable ownership is recorded may acquire wheel,
        // a usable password or rendered SSH credentials.
        system::ensure_login_account(&login.username, administrator)?;
        system::activate_login_password(&login.username, login.hashed_password.as_deref())?;
        if mode == ApplyMode::Live && was_administrator && !administrator {
            system::end_login_sessions(&login.username, uid)?;
        }
        let path = format!("{SSH_DIR}/authorized_keys.{}", login.username);
        if login.ssh_keys.is_empty() {
            system::remove_file(Path::new(&path))?;
        } else {
            let mut body = format!(
                "# rendered by sentinel — [[system.login]] {} ssh-key\n",
                login.username
            );
            for key in &login.ssh_keys {
                body.push_str(key.trim());
                body.push('\n');
            }
            system::install_file(Path::new(&path), &body)?;
        }

        let record = registry.accounts.get_mut(&login.username).unwrap();
        record.active = true;
        record.administrator = administrator;
        registry.persist()?;
    }

    // A retirement failure is an apply failure, never a success with a still-
    // privileged login. Keep tombstones and re-enforce them on every boot.
    let retired: Vec<String> = registry
        .accounts
        .keys()
        .filter(|name| !wanted.contains(*name))
        .cloned()
        .collect();
    for name in retired {
        system::remove_file(&Path::new(SSH_DIR).join(format!("authorized_keys.{name}")))?;
        if let Some(uid) = registry.accounts[&name].uid {
            // Before networkd/basic.target, logind must not be activated by an
            // early boot renderer. Credentials/fencing apply now; only a LIVE
            // change has user sessions to terminate through logind and pkill.
            system::retire_login_account(&name, uid, mode == ApplyMode::Live)?;
        }
        let record = registry.accounts.get_mut(&name).unwrap();
        record.active = false;
        record.administrator = false;
        registry.persist()?;
    }
    // Strictly revoke legacy rendered keys too, without assuming ownership of
    // the associated Unix account or swallowing a permission/I/O error.
    match std::fs::read_dir(SSH_DIR) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.context("reading rendered login key entry")?;
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                if let Some(user) = name.strip_prefix("authorized_keys.")
                    && !wanted.contains(user)
                {
                    system::remove_file(&entry.path())?;
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("reading rendered login keys"),
    }
    // An empty first registry still marks the migration boundary explicitly;
    // no unknown historical Unix identity is silently claimed or removed.
    registry.persist()?;
    Ok(())
}

// HA config sync (roadmap C21). The RECEIVING side: when a `secret` is set, share it
// as the API's bearer token and widen the API to listen off-box so a peer can push
// here. The env file overrides the unit's default `SENTINEL_API_LISTEN`.
const API_TOKEN: &str = "/var/lib/sentinel/api-token";
const API_ENV: &str = "/run/sentinel/api.env";
// The interface the data plane attaches its XDP hook to. Written from the
// appliance config, because that is where an operator says which link is the
// uplink — it used to be baked into the image at build time, which meant that
// on any box whose NIC was not literally named `eth0` the agent failed to start
// and the firewall silently did not run at all.
pub(crate) const AGENT_ENV: &str = "/run/sentinel/velstra.env";
const AGENT_UNIT: &str = "velstra.service";
/// The routing daemon's control socket, which is also where its FlowSpec feed
/// comes from. One socket, one daemon.
pub(crate) const WREN_SOCKET: &str = "/run/wren/wren.sock";
const API_UNIT: &str = "sentinel-api.service";
const API_LISTENER: &str = "/run/sentinel/api-listener.json";
/// A restart the API is owed: its env file changed in a commit that has not
/// restarted it yet ([`start_api_live`]). A file, so an apply that fails before
/// its end leaves the debt to the next one rather than a stale listener.
const API_RESTART_OWED: &str = "/run/sentinel/api.restart-owed";

/// Reconcile the receiving side of HA config sync to `[system.config-sync]`: a
/// configured `secret` starts the API at its configured management bind (the
/// API accepts it as the peer credential); it never widens an address. A commit
/// (re)starts the API at the end of its apply ([`start_api_live`]); at boot it
/// is started without waiting for it.
///
/// The secret is **not** written into the machine token file any more
/// (CTRL-01): the API reads it from the active configuration and accepts it as
/// the peer credential, which may only read and synchronize. A token file an
/// earlier release filled with the secret — current, or since removed
/// (CTRL-07) — is replaced by a fresh random token here, at the first apply
/// after the upgrade and at every apply after.
fn apply_configsync(appliance: &Appliance, mode: ApplyMode) -> Result<()> {
    let cs = &appliance.system.config_sync;
    retire_shared_machine_token(Path::new(API_TOKEN), cs.secret.as_deref());
    if let Some(why) = cs
        .secret
        .as_deref()
        .and_then(crate::config::sync_secret_weakness)
    {
        eprintln!(
            "{}",
            crate::ui::yellow(&format!(
                "warning: system config-sync secret {why}. Anybody who can reach the management \
                 port can test guesses against it offline. No configuration change is accepted \
                 until it is rotated: run `sentinel ha secret generate` and set the result on \
                 both members."
            ))
        );
    }
    apply_api(appliance, mode)
}

/// Retire a machine token an earlier release filled with a config-sync secret
/// ([`crate::api::machine_token_disposition`]). Best effort: the API keeps
/// serving either way, and a token that cannot be read or replaced is said so
/// in the journal rather than failing the whole apply.
fn retire_shared_machine_token(path: &Path, secret: Option<&str>) {
    let current = match system::read_owned_private(path, 4096) {
        Ok(Some(current)) => current.trim().to_string(),
        // Absent: the API mints (and records) a random one when it starts.
        Ok(None) => return,
        Err(error) => {
            eprintln!(
                "warning: could not check the API machine token {}: {error:#}",
                path.display()
            );
            return;
        }
    };
    let marker = crate::api::minted_marker(path);
    let minted = system::read_owned_private(&marker, 256).ok().flatten();
    let mentioned =
        || archived_configs_mention(Path::new(crate::session::DEFAULT_CONFIG), &current);
    let disposition = crate::api::machine_token_disposition(
        &current,
        secret,
        minted.as_deref().map(str::trim),
        mentioned,
    );
    let outcome = match disposition {
        crate::api::TokenDisposition::Keep => return,
        crate::api::TokenDisposition::Adopt => {
            system::install_ha_secret(&marker, &crate::api::minted_digest(&current))
        }
        crate::api::TokenDisposition::Replace => crate::api::generate_machine_token()
            .and_then(|token| {
                system::install_token(path, &token)?;
                system::install_ha_secret(&marker, &crate::api::minted_digest(&token))
            })
            .map(|()| {
                eprintln!(
                    "config-sync: the API machine token held a config-sync secret (an earlier \
                     release installed it there); replaced it with a new random token in {}. The \
                     secret now only authenticates config-sync and HA pairing.",
                    path.display()
                )
            }),
    };
    if let Err(error) = outcome {
        eprintln!(
            "warning: could not update the API machine token {}: {error:#}",
            path.display()
        );
    }
}

/// Whether `token` appears in the saved configuration or any archived revision
/// of it — i.e. was a configured secret at some point. Unreadable revisions
/// are skipped (this runs as root at boot, where they are readable).
fn archived_configs_mention(config: &Path, token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    let saved = std::fs::read_to_string(config).is_ok_and(|text| text.contains(token));
    saved
        || (0..crate::archive::list_revisions(config).len()).any(|n| {
            crate::archive::read_revision(config, n).is_ok_and(|text| text.contains(token))
        })
}

/// Reconcile the one HTTP server the box runs: the web console and the REST API
/// behind it (`[services.web]`), which is also what HA config sync pushes to.
///
/// Both wants land here rather than in two places, because they are one server
/// and one listen address — two writers of `api.env` would take turns undoing
/// each other, and which of them ran last would decide whether the console was
/// reachable.
fn api_listen_address(appliance: &Appliance) -> Option<String> {
    let web = &appliance.services.web;
    // Config sync is not permission to expose every management endpoint on
    // every address. Remote peers require a deliberate reachable bind.
    (web.enable || appliance.system.config_sync.secret.is_some()).then(|| web.bind())
}

fn apply_api(appliance: &Appliance, mode: ApplyMode) -> Result<()> {
    let web = &appliance.services.web;
    match api_listen_address(appliance) {
        Some(addr) => {
            // SECURITY (H3): the management server is HTTPS by default, so an
            // off-box console is encrypted. Only warn when the operator has opted
            // OUT of TLS (`[services.web] tls = false`) AND bound it off loopback —
            // then passwords, TOTP and bearer tokens really do cross the wire in
            // the clear, and the segment must be a trusted one.
            let exposed = !(addr.starts_with("127.") || addr.starts_with("[::1]"));
            if exposed && !appliance.services.web.tls {
                eprintln!(
                    "{}",
                    crate::ui::yellow(&format!(
                        "warning: the management console/API is reachable off-box on {addr} \
                         over PLAINTEXT HTTP (tls is disabled) — passwords, TOTP and bearer \
                         tokens cross the wire in the clear. Enable tls, or expose it only on \
                         a trusted management network."
                    ))
                );
            }
            // A TLS-only edit also needs a fresh listener. No certificate/key
            // contents or paths enter unit metadata; only this configuration hash.
            let tls = serde_json::to_vec(&(web.tls, &web.tls_cert, &web.tls_key))?;
            let revision: String = ring::digest::digest(&ring::digest::SHA256, &tls)
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            system::install_config_file(Path::new(API_LISTENER), &serde_json::to_string(web)?)?;
            let env = format!(
                "SENTINEL_API_LISTEN={addr}\nSENTINEL_API_TLS_REVISION={revision}\nSENTINEL_API_LISTENER_CONFIG={API_LISTENER}\n"
            );
            // EnvironmentFile is read at start, so a changed one needs a
            // restart rather than a start. Recorded before the env is written.
            if mode == ApplyMode::Live && file_changed(Path::new(API_ENV), &env) {
                system::install_file(Path::new(API_RESTART_OWED), "")?;
            }
            system::install_file(Path::new(API_ENV), &env)?;
            // Started at boot as well, not only on a commit: the unit carries no
            // `wantedBy`, so nothing else brings it up, and a console that
            // disappears on the first reboot is worse than one that was never
            // offered. A commit (re)starts it at the end of [`apply`] instead.
            if mode == ApplyMode::Boot
                && let Err(e) = system::service_start_nowait(API_UNIT)
            {
                eprintln!("warning: starting {API_UNIT} failed: {e}");
            }
        }
        None => {
            // Stop it only if we are the one who asked for it. The env file is
            // that record: without it the unit was started by something else —
            // an operator, or a check — and stopping it here means the server
            // kills itself while answering the very request that applied this
            // config, which is what `PUT /config` did.
            if Path::new(API_ENV).exists() {
                system::remove_file(Path::new(API_ENV))?;
                system::remove_file(Path::new(API_LISTENER))?;
                system::remove_file(Path::new(API_RESTART_OWED))?;
                if mode == ApplyMode::Live {
                    let _ = system::service_stop(API_UNIT);
                }
            }
        }
    }
    Ok(())
}

/// The live half of [`apply_api`]: (re)start the API once the network it
/// listens on is in place (#160). The API is ready only once it listens, and
/// a static address on a newly zoned link is configured only after the data
/// plane has raised that link — later in the same [`apply`] than the API's
/// files, which is how the first-boot setup moves the console onto its
/// management interface.
fn start_api_live(appliance: &Appliance) {
    if api_listen_address(appliance).is_none() {
        return;
    }
    let owed = Path::new(API_RESTART_OWED).exists();
    // Settled once asked for: systemd reads the env file at every start,
    // its own restarts after a failed one included.
    if owed && let Err(e) = system::remove_file(Path::new(API_RESTART_OWED)) {
        eprintln!("warning: could not clear {API_RESTART_OWED}: {e:#}");
    }
    let r = if owed {
        system::service_restart(API_UNIT)
    } else {
        system::service_start(API_UNIT)
    };
    if let Err(e) = r {
        eprintln!("warning: (re)starting {API_UNIT} failed: {e}");
    }
}

/// Build the URL authority (`host[:port]`) for a config-sync peer, defaulting the
/// port to 8080. A bare IPv6 literal must be bracketed or the URL is malformed —
/// `peer.contains(':')` alone mistook `2001:db8::1` for a `host:port` and emitted
/// `http://2001:db8::1/…`, which every HTTP client rejects.
pub fn configsync_authority(peer: &str) -> String {
    if peer.starts_with('[') {
        // Already bracketed IPv6, with or without a trailing `:port`.
        peer.to_string()
    } else if peer.matches(':').count() > 1 {
        // A bare IPv6 literal (more than one colon, no brackets): bracket it and
        // add the default port.
        format!("[{peer}]:8080")
    } else if peer.contains(':') {
        // `host:port` or `v4:port` — take it as given.
        peer.to_string()
    } else {
        // A bare host / IPv4 with no port — add the default.
        format!("{peer}:8080")
    }
}

/// Where a learned trust-on-first-use pin for `authority` is stored. Under the
/// A/B-stable `/var/lib/sentinel` so the pin survives reboots and image updates;
/// the filename is the authority with every non-alphanumeric byte flattened to
/// `_` so a `host:port` or a `[v6]:port` is a safe single path component.
fn configsync_pin_path(authority: &str) -> std::path::PathBuf {
    let hash = ring::digest::digest(&ring::digest::SHA256, authority.as_bytes());
    let safe: String = hash.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    Path::new("/var/lib/sentinel/configsync").join(format!("{safe}.pin"))
}

/// The TLS public-key pin to verify `authority` with (H3). The configured
/// `peer-fingerprint` wins when set — it pins every peer to that key, which fits
/// the common single-peer HA pair. Otherwise it is trust-on-first-use: a pin
/// learned from the peer and stored per-authority, so only the very first contact
/// rests on the network and every later push is pinned. Returns the base64 pin
/// (curl's `sha256//` value without the prefix).
pub fn peer_pin(cs: &crate::config::ConfigSync, authority: &str) -> Result<String> {
    if let Some(fp) = &cs.peer_fingerprint {
        return Ok(fp.clone());
    }
    let pin_path = configsync_pin_path(authority);
    if let Some(stored) = system::read_owned_file(&pin_path)? {
        let stored = stored.trim();
        anyhow::ensure!(
            crate::config::is_valid_pinned_sha256(stored),
            "invalid stored peer TLS fingerprint"
        );
        return Ok(stored.into());
    }
    let secret = cs
        .secret
        .as_deref()
        .context("config-sync credential missing")?;
    let pin = crate::ha::authenticate_peer(authority, secret)?;
    system::ensure_dir_mode(pin_path.parent().context("peer pin directory")?, "0700")?;
    system::install_config_file(&pin_path, &pin)?;
    Ok(pin)
}

/// Deliver one durable-outbox revision over pinned HTTPS. Transport errors must
/// reach the worker so it retains this peer for retry.
pub(crate) fn push_config_peer(appliance: &Appliance, peer: &str, bases: &[String]) -> Result<()> {
    let secret = appliance
        .system
        .config_sync
        .secret
        .as_deref()
        .context("config-sync credential missing")?;
    push_config_peer_with_secret(appliance, peer, secret, bases)
}
/// Push `appliance` to `peer`. `bases` are the shared revisions the push may
/// be built on (see [`crate::configsync::shared_revision`]); the peer refuses
/// it with a `409 Conflict` when it holds none of them.
pub(crate) fn push_config_peer_with_secret(
    appliance: &Appliance,
    peer: &str,
    secret: &str,
    bases: &[String],
) -> Result<()> {
    use std::io::Write;
    let mut credential = appliance.system.config_sync.clone();
    credential.secret = Some(secret.into());
    let cs = &credential;
    let mut shared = appliance.clone();
    shared.fleet = None; // Enrollment credentials belong only to this member.
    shared.fabric = None; // So does the fabric host identity.
    let json = serde_json::to_string(&shared).context("serializing config for sync")?;
    let mut staged = system::PrivateStage::create(Path::new("/run/sentinel"), 0o600)?;
    staged.file.write_all(json.as_bytes())?;
    let authority = configsync_authority(peer);
    let pin = peer_pin(cs, &authority)?;
    let mut url = format!("https://{authority}/api/v1/config-sync");
    if !bases.is_empty() {
        // SHA-256s in hex: nothing in them needs escaping in a query.
        anyhow::ensure!(
            bases
                .iter()
                .all(|b| b.bytes().all(|c| c.is_ascii_hexdigit())),
            "invalid config-sync base revision"
        );
        url.push_str(&format!(
            "?{}={}",
            crate::configsync::BASE_PARAMETER,
            bases.join(",")
        ));
    }
    let answer = system::curl_put_config(&url, secret, &staged.path, Some(&pin))?;
    eprintln!("config-sync → {peer}");
    for warning in crate::configsync::unused_routes(&answer) {
        eprintln!("config-sync: {peer}: {warning}");
    }
    Ok(())
}

// --- NAT64 + DNS64 (roadmap C10) -------------------------------------------
//
// tayga translates an IPv6-only segment's traffic to `64:ff9b::<v4>` into real
// IPv4 sourced from `pool`; unbound (DNS64) synthesises AAAA in the prefix for
// v4-only names so unmodified clients resolve+reach v4 hosts. Both are Sentinel-
// owned units started/stopped from apply_link_runtime (after networkd, so tayga's
// routes land on up links and unbound can bind the serving interface's address).

/// The bare IPv6 host of a static CIDR (`"2001:db8::1/64"` → `"2001:db8::1"`), or
/// `None` for a non-IPv6/`auto`/`dhcp` address. DNS64's unbound binds this.
fn ipv6_of(addr: &str) -> Option<String> {
    let ip = addr.split('/').next()?;
    ip.parse::<Ipv6Addr>().ok().map(|_| ip.to_string())
}

/// tayga's own IPv4 address — the first host of the pool (`"192.0.2.0/24"` →
/// `"192.0.2.1"`). tayga reserves this from the dynamic pool for its self / ICMP.
fn nat64_router_ipv4(pool: &str) -> Option<String> {
    let (net, prefix) = pool.split_once('/')?;
    let net: Ipv4Addr = net.parse().ok()?;
    let prefix: u8 = prefix.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    // Mask to the network address, then +1 for the first host (a /0 masks nothing;
    // shifting a u32 by 32 is UB, so special-case it).
    let mask: u32 = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let network = u32::from(net) & mask;
    Some(Ipv4Addr::from(network + 1).to_string())
}

/// Render tayga's daemon config, or `None` when NAT64 is off. The tun device +
/// prefix/pool routes are set up out-of-band by [`tayga_setup_body`]; this file is
/// only the translator's own knobs (its self-addresses, the prefix, the pool).
/// `ipv6-addr` is tayga's own node address (the source of its ICMPv6 errors),
/// taken from the serving interface's static v6 address — mandatory with the
/// well-known prefix and a non-global (e.g. behind-NAT) IPv4 pool.
fn tayga_conf_body(n64: &Nat64, ifaces: &[Interface]) -> Option<String> {
    if !n64.enabled {
        return None;
    }
    let pool = n64.pool.as_deref()?;
    let router = nat64_router_ipv4(pool)?;
    let iface = n64.interface.as_deref()?;
    let node6 = ifaces
        .iter()
        .find(|i| i.name == iface)
        .and_then(|i| i.address6.as_deref())
        .and_then(ipv6_of)?;
    let mut body = String::from("# rendered by sentinel — NAT64 (tayga)\n");
    body.push_str(&format!("tun-device {NAT64_DEV}\n"));
    body.push_str(&format!("ipv4-addr {router}\n"));
    body.push_str(&format!("ipv6-addr {node6}\n"));
    body.push_str(&format!("prefix {}\n", n64.effective_prefix()));
    body.push_str(&format!("dynamic-pool {pool}\n"));
    body.push_str(&format!("data-dir {NAT64_DIR}\n"));
    Some(body)
}

/// Render the datapath setup script tayga's unit runs before the daemon: create
/// the `nat64` tun, bring it up, add tayga's self-address and the pool/prefix
/// routes (so the kernel forwards `64:ff9b::/96` and pool traffic to the tun), and
/// enable forwarding. Idempotent (`replace`/existence-guarded) so a re-apply or a
/// restart is safe. `None` when NAT64 is off.
fn tayga_setup_body(n64: &Nat64) -> Option<String> {
    if !n64.enabled {
        return None;
    }
    let pool = n64.pool.as_deref()?;
    let router = nat64_router_ipv4(pool)?;
    let prefix = n64.effective_prefix();
    let mut body = String::from(
        "#!/bin/sh\n# rendered by sentinel — NAT64 datapath (tayga tun + routes)\nset -e\n",
    );
    body.push_str(&format!(
        "ip link show {NAT64_DEV} >/dev/null 2>&1 || tayga --mktun --config {TAYGA_CONF}\n"
    ));
    body.push_str(&format!("ip link set {NAT64_DEV} up\n"));
    body.push_str(&format!("ip addr replace {router}/32 dev {NAT64_DEV}\n"));
    body.push_str(&format!("ip route replace {pool} dev {NAT64_DEV}\n"));
    body.push_str(&format!("ip -6 route replace {prefix} dev {NAT64_DEV}\n"));
    body.push_str("sysctl -qw net.ipv6.conf.all.forwarding=1\n");
    body.push_str("sysctl -qw net.ipv4.ip_forward=1\n");
    Some(body)
}

/// Render the DNS64 unbound config, or `None` when DNS64 is off. unbound binds the
/// serving interface's IPv6 address on :53, forwards every query to the box's
/// configured upstream(s), and synthesises `AAAA` inside the NAT64 prefix for
/// v4-only names (`module-config: "dns64 iterator"`). Privilege-drop/chroot are
/// disabled — the unit already sandboxes it and /run is the only writable path.
fn unbound_dns64_body(n64: &Nat64, dns: &Dns, ifaces: &[Interface]) -> Option<String> {
    if !n64.enabled || !n64.dns64 {
        return None;
    }
    // Bind the serving interface's static IPv6 address (validation guarantees it).
    let iface = n64.interface.as_deref()?;
    let listen = ifaces
        .iter()
        .find(|i| i.name == iface)
        .and_then(|i| i.address6.as_deref())
        .and_then(ipv6_of)?;
    if dns.upstream.is_empty() {
        return None;
    }
    let mut body = String::from("# rendered by sentinel — DNS64 (unbound)\nserver:\n");
    body.push_str("    verbosity: 1\n");
    body.push_str(&format!("    interface: {listen}\n"));
    body.push_str("    port: 53\n");
    // Bind the serving v6 address even if networkd has not brought it up yet, so
    // a fresh commit/boot doesn't fail the first start (it would restart, but
    // freebind avoids the window entirely).
    body.push_str("    ip-freebind: yes\n");
    body.push_str("    do-ip4: yes\n    do-ip6: yes\n    do-udp: yes\n    do-tcp: yes\n");
    body.push_str("    access-control: 0.0.0.0/0 allow\n    access-control: ::/0 allow\n");
    body.push_str("    module-config: \"dns64 iterator\"\n");
    body.push_str(&format!("    dns64-prefix: {}\n", n64.effective_prefix()));
    body.push_str(&format!("    directory: \"{NAT64_DIR}\"\n"));
    body.push_str("    chroot: \"\"\n    username: \"\"\n    pidfile: \"\"\n    use-syslog: yes\n");
    body.push_str("forward-zone:\n    name: \".\"\n");
    for up in &dns.upstream {
        body.push_str(&format!("    forward-addr: {up}\n"));
    }
    Some(body)
}

/// Reconcile NAT64 (tayga) + DNS64 (unbound) to the config. tayga owns two
/// artifacts (its conf + the datapath setup script) behind one unit, so it can't
/// use the single-file [`apply_box_service`]; DNS64 (one config, one unit) does.
fn apply_nat64(appliance: &Appliance) -> Result<()> {
    let n64 = &appliance.nat.nat64;
    let conf_path = Path::new(TAYGA_CONF);
    let setup_path = Path::new(TAYGA_SETUP);
    match (
        tayga_conf_body(n64, &appliance.interfaces),
        tayga_setup_body(n64),
    ) {
        (Some(conf), Some(setup)) => {
            let changed = file_changed(conf_path, &conf) || file_changed(setup_path, &setup);
            system::ensure_dir(Path::new(NAT64_DIR))?;
            system::install_file(conf_path, &conf)?;
            system::install_file(setup_path, &setup)?;
            if changed && let Err(e) = system::service_restart(NAT64_UNIT) {
                eprintln!("warning: (re)starting {NAT64_UNIT} failed (applies on next start): {e}");
            }
        }
        _ => {
            if conf_path.exists() || setup_path.exists() {
                if let Err(e) = system::service_stop(NAT64_UNIT) {
                    eprintln!("warning: stopping {NAT64_UNIT}: {e}");
                }
                if conf_path.exists() {
                    system::remove_file(conf_path)?;
                }
                if setup_path.exists() {
                    system::remove_file(setup_path)?;
                }
            }
        }
    }
    // DNS64 (unbound) — a single config behind a single unit.
    apply_box_service(
        DNS64_UNIT,
        Path::new(DNS64_CONF),
        unbound_dns64_body(n64, &appliance.services.dns, &appliance.interfaces),
        false,
    )?;
    Ok(())
}

// --- PPPoE client (roadmap C5) ---------------------------------------------
//
// A `type = "pppoe"` interface is brought up by `pppd` (not networkd) over the
// raw uplink NIC in `parent`, using the `rp-pppoe` plugin. Sentinel renders the
// pppd peer options to `/run/sentinel/ppp/peers/<name>` and the ISP credentials
// to a 0600 `chap-secrets`/`pap-secrets` (symlinked from pppd's `/etc/ppp`
// lookup paths by the appliance module), then (re)starts one `sentinel-pppoe@`
// systemd instance per session. On a PPPoE (and generally tunnel) egress the
// TCP MSS must be clamped to the path MTU, or large-segment TCP wedges behind
// the smaller PPPoE MTU — that clamp lives in the **data plane** now (`mss` on
// the interface reaches the `MSS_CLAMP` map and the TC egress hook rewrites the
// option), which is where every other packet-touching thing in this appliance
// already was. All render+reload paths follow the same change-detect model the
// DNS/NTP drop-ins use.

/// pppd peer-option files, one per session — `pppd file <this>` reads them.
const PPPOE_PEERS_DIR: &str = "/run/sentinel/ppp/peers";
/// The credential files (both CHAP and PAP forms — pppd picks whichever the ISP
/// negotiates). 0600 root:root; the appliance module symlinks pppd's standard
/// `/etc/ppp/{chap,pap}-secrets` lookup paths here.
const PPP_CHAP_SECRETS: &str = "/run/sentinel/ppp/chap-secrets";
const PPP_PAP_SECRETS: &str = "/run/sentinel/ppp/pap-secrets";
/// The pppd options every accepted subscriber session runs with (C17), and the
/// concentrator's own arguments as an environment file its unit reads.
///
/// Beside the other rendered files rather than in the `ppp/` directory next to
/// the credentials, and the reason is not tidiness: that directory is 0700 and
/// `sentinel` runs as the admin account, so a `Path::exists()` inside it answers
/// "no" for a file that is plainly there. Neither of these holds a secret — the
/// passwords are in `chap-secrets` — so keeping them where the process can read
/// them removes a whole class of wrong answer rather than working around it.
const PPPOE_SERVER_OPTIONS: &str = "/run/sentinel/pppoe-server-options";
const PPPOE_SERVER_ARGS: &str = "/run/sentinel/pppoe-server.env";
const PPPOE_SERVER_UNIT: &str = "sentinel-pppoe-server.service";

/// Render a pppd peer-options file for a PPPoE client interface. pppd's bundled
/// `pppoe.so` plugin rides on `parent` (the raw uplink NIC, given as `nic-<if>`);
/// `ifname` pins the resulting link name; `defaultroute`/`usepeerdns` take the
/// WAN default route + DNS from the ISP; `persist` re-dials on drop. The password
/// is NOT here — it lives in the 0600 secrets file, matched by `user`.
///
/// The plugin is `pppoe.so` (ppp ≥ 2.5), and the uplink is selected with the
/// `nic-<iface>` option rather than the legacy `plugin rp-pppoe.so <iface>`
/// positional form (removed in ppp 2.5). The `rp_pppoe_service`/`rp_pppoe_ac`
/// options are still accepted as legacy aliases by that plugin.
/// A PPPoE client that should be dialing: a `type = "pppoe"` interface that is
/// not administratively disabled. A disabled one renders no pppd peer/secret and
/// no MSS clamp, and — being absent from the desired set — is torn down by
/// [`apply_pppoe`] exactly like a removed interface.
fn is_active_pppoe(iface: &Interface) -> bool {
    iface.is_pppoe() && !iface.disabled
}

/// The script that holds a zoned session until its link is filtered, or ends it
/// (`sentinel await-hooks`; installed by the image). The unit does not start a
/// session whose script is missing: pppd would go on without a word.
const PPPOE_PRE_UP: &str = "/etc/sentinel/pppoe-pre-up";
/// The same for a subscriber's session (`sentinel await-session`), and the
/// program the PPPoE server starts for each session in place of pppd. It names
/// the link ([`crate::session_links`]) and starts none if the script is missing.
const PPPOE_SESSION_PRE_UP: &str = "/etc/sentinel/pppoe-session-pre-up";
const PPPOE_SESSION: &str = "/etc/sentinel/pppoe-session";

fn pppoe_peer_body(iface: &Interface) -> String {
    let p = iface
        .pppoe
        .as_ref()
        .expect("pppoe_peer_body on a non-pppoe interface");
    let parent = iface.parent.as_deref().unwrap_or_default();
    // PPPoE over 1500-byte Ethernet leaves 1492 after the 8-byte PPPoE header —
    // the classic default. An explicit `mtu` overrides; `mru` defaults to it.
    let mtu = iface.mtu.unwrap_or(1492);
    let mru = p.mru.unwrap_or(mtu);
    let mut body = format!("# rendered by sentinel — PPPoE client {}\n", iface.name);
    body.push_str(&format!("plugin pppoe.so\nnic-{parent}\n"));
    body.push_str(&format!("ifname {}\n", iface.name));
    body.push_str(&format!("user \"{}\"\n", p.username));
    body.push_str(&format!("mtu {mtu}\nmru {mru}\n"));
    if let Some(sn) = &p.service_name {
        body.push_str(&format!("rp_pppoe_service {sn}\n"));
    }
    if let Some(ac) = &p.ac_name {
        body.push_str(&format!("rp_pppoe_ac {ac}\n"));
    }
    // noipdefault: take our address from the peer (IPCP). noauth: don't require
    // the ISP to authenticate to us (we authenticate to it). LCP echoes detect a
    // dead session so `persist` re-dials.
    body.push_str(
        "noipdefault\ndefaultroute\npersist\nusepeerdns\nnoauth\nlcp-echo-interval 20\nlcp-echo-failure 3\n",
    );
    // Every session is a new device, which the data plane has yet to hook. pppd
    // waits for `net-init` before it negotiates anything, so a provider sees no
    // login that could not lead to a line. It waits for `net-pre-up` before it
    // negotiates any address, in case a hook is gone by then: IPv6CP raises the
    // link while an `ip-pre-up` still runs.
    if iface.zone.is_some() {
        body.push_str(&format!("net-init-script {PPPOE_PRE_UP}\n"));
        body.push_str(&format!("net-pre-up-script {PPPOE_PRE_UP}\n"));
    }
    body
}

/// Render the shared PPPoE secrets file (`<user> * <password> *`, one line per
/// PPPoE interface). The same body is written to both the CHAP and PAP paths, so
/// whichever auth the ISP negotiates finds the credential. `None` when no PPPoE
/// interface is configured.
fn ppp_secrets_body(ifaces: &[Interface], bng: &PppoeServer) -> Option<String> {
    let ppp: Vec<&Interface> = ifaces.iter().filter(|i| is_active_pppoe(i)).collect();
    let serving = bng.runnable();
    if ppp.is_empty() && (!serving || bng.users.is_empty()) {
        return None;
    }
    let mut body =
        String::from("# rendered by sentinel — PPPoE credentials\n# client\tserver\tsecret\tIP\n");
    for i in ppp {
        if let Some(p) = &i.pppoe {
            body.push_str(&format!("\"{}\"\t*\t\"{}\"\t*\n", p.username, p.password));
        }
    }
    // The subscribers this box accepts (roadmap C17). Their **server** field is
    // this concentrator's name rather than `*`, and the session options set
    // `name` to match. A secrets row is a table row and not a direction: with
    // `*` here, an ISP login this box uses upstream would also be a login into
    // it, which is not a thing anybody configured and not a thing they would
    // find by reading either half.
    //
    // The fourth field is the address the subscriber may have. Naming one both
    // authorises and assigns it; `*` leaves the address to the pool.
    if serving && !bng.users.is_empty() {
        let ac = server_name(bng);
        body.push_str("# subscribers of this box's own concentrator\n");
        for u in &bng.users {
            let addr = u.address.as_deref().unwrap_or("*");
            body.push_str(&format!(
                "\"{}\"\t\"{ac}\"\t\"{}\"\t{addr}\n",
                u.name, u.password
            ));
        }
    }
    Some(body)
}

/// The name this concentrator answers to and authenticates as. The configured
/// `ac-name`, or the box's hostname — which is what an operator would expect to
/// see in a subscriber's log.
fn server_name(bng: &PppoeServer) -> String {
    bng.ac_name.clone().unwrap_or_else(system::current_hostname)
}

/// The pppd options every accepted session runs with.
///
/// Addresses are **not** here: `pppoe-server` puts `<local>:<remote>` on each
/// session's command line, and a second opinion in this file would be one that
/// silently wins or silently loses depending on pppd's option order.
///
/// A `filtered` session waits for the firewall before it negotiates anything,
/// and again before its link comes up, as in [`pppoe_peer_body`].
fn pppoe_server_options_body(bng: &PppoeServer, filtered: bool) -> String {
    let mtu = bng.mtu.unwrap_or(1492);
    let mut body = String::from("# rendered by sentinel — PPPoE server session options\n");
    // `auth` and nothing weaker: a concentrator that accepts an unauthenticated
    // session is one that hands an address to whoever asks.
    body.push_str("auth\n");
    body.push_str(&format!("name \"{}\"\n", server_name(bng)));
    body.push_str(&format!("mtu {mtu}\nmru {mtu}\n"));
    for d in &bng.dns {
        body.push_str(&format!("ms-dns {d}\n"));
    }
    // A subscriber's link is not this box's way out: a default route learned
    // from a session would point the concentrator at one of its own customers.
    body.push_str("nodefaultroute\n");
    // Subscribers get IPv4 only. With IPv6 negotiated the link would have a
    // random link-local address, so each login would bring this box a new one
    // ([`crate::session_links::server_addresses`]).
    body.push_str("noipv6\n");
    // A dead session holds an address out of the pool until something notices,
    // so something notices.
    body.push_str("lcp-echo-interval 20\nlcp-echo-failure 3\n");
    if filtered {
        body.push_str(&format!("net-init-script {PPPOE_SESSION_PRE_UP}\n"));
        body.push_str(&format!("net-pre-up-script {PPPOE_SESSION_PRE_UP}\n"));
    }
    body
}

/// Whether writing `body` to `path` would change what is already there (or the
/// file is absent) — the same change-detect the DNS/NTP drop-ins use.
pub(crate) fn file_changed(path: &Path, body: &str) -> bool {
    std::fs::read_to_string(path)
        .map(|c| c != body)
        .unwrap_or(true)
}

/// Reconcile the PPPoE clients to `appliance`: render each session's pppd peer
/// options + the shared secrets, load the MSS-clamp ruleset, and (re)start /
/// stop the `sentinel-pppoe@` instances — restarting only sessions whose
/// rendered config changed, so an unrelated commit never drops a live WAN link.
fn apply_pppoe(appliance: &Appliance) -> Result<()> {
    let ifaces = &appliance.interfaces;
    // Only *active* (enabled) PPPoE clients dial. A disabled interface is left out
    // of `desired` below, so the teardown loop stops+removes its session exactly
    // as it would for an interface deleted from the config.
    let ppp: Vec<&Interface> = ifaces.iter().filter(|i| is_active_pppoe(i)).collect();

    system::ensure_dir(Path::new(PPPOE_PEERS_DIR))?;

    // Peer-option files: write each wanted one, note which changed (→ restart).
    let mut desired: HashSet<String> = HashSet::new();
    let mut restart: HashSet<String> = HashSet::new();
    for i in &ppp {
        let path = Path::new(PPPOE_PEERS_DIR).join(&i.name);
        let body = pppoe_peer_body(i);
        if file_changed(&path, &body) {
            restart.insert(i.name.clone());
        }
        system::install_file(&path, &body)?;
        desired.insert(i.name.clone());
    }
    // Stop + remove sessions no longer configured.
    if let Ok(entries) = std::fs::read_dir(PPPOE_PEERS_DIR) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !desired.contains(&name) {
                if let Err(err) = system::pppoe_stop(&name) {
                    eprintln!("warning: stopping pppoe session {name}: {err}");
                }
                system::remove_file(&e.path())?;
            }
        }
    }

    // Credentials (CHAP + PAP). A change re-dials every session (any could use
    // the changed line). Removed when no PPPoE interface remains.
    let mut secrets_changed = false;
    ppp_secrets_safe(ifaces, &appliance.services.pppoe_server)?;
    match ppp_secrets_body(ifaces, &appliance.services.pppoe_server) {
        Some(body) => {
            let changed = file_changed(Path::new(PPP_CHAP_SECRETS), &body);
            secrets_changed = changed;
            system::install_ppp_secret(Path::new(PPP_CHAP_SECRETS), &body)?;
            system::install_ppp_secret(Path::new(PPP_PAP_SECRETS), &body)?;
            if changed {
                restart.extend(ppp.iter().map(|i| i.name.clone()));
            }
        }
        None => {
            system::remove_file(Path::new(PPP_CHAP_SECRETS))?;
            system::remove_file(Path::new(PPP_PAP_SECRETS))?;
        }
    }

    // The MSS clamp used to be an nftables table rendered here. It is in the data
    // plane now — `mss` on the interface reaches `MSS_CLAMP`, and the TC egress
    // hook rewrites the option as the SYN leaves. Nothing to install.

    // (Re)start the changed/new sessions.
    for name in &restart {
        if let Err(e) = system::pppoe_restart(name) {
            eprintln!(
                "warning: (re)starting pppoe session {name} failed (applies on next start): {e}"
            );
        }
    }

    apply_pppoe_server(appliance, secrets_changed)
}

/// The concentrator's own session options and unit (roadmap C17).
///
/// Separate from the client loop above and sharing only the secrets file, which
/// is the one thing the two halves genuinely have in common. `secrets_changed`
/// comes from that shared write: a subscriber whose password was just edited
/// must not keep its session on the old one.
fn apply_pppoe_server(appliance: &Appliance, secrets_changed: bool) -> Result<()> {
    let bng = &appliance.services.pppoe_server;
    if !bng.runnable() {
        // Whether one is running is asked of **systemd**, not of the rendered
        // file. The files live in the 0700 directory that holds the credentials,
        // and `sentinel` runs as the admin account rather than as root: a
        // `Path::exists()` there answers "no" for a file that is plainly present,
        // because the process may not stat inside the directory at all. That
        // false negative left a concentrator answering PADI after its
        // configuration had been deleted, and it is not a thing a test of the
        // rendering could have caught. `systemctl is-active` needs no privilege.
        if system::unit_active(PPPOE_SERVER_UNIT) {
            // Said out loud: a concentrator going away takes every subscriber
            // with it, and an operator who removed one line should see that
            // rather than discover it from a support call.
            println!("pppoe-server: no concentrator configured; stopping it");
            if let Err(e) = system::service_stop(PPPOE_SERVER_UNIT) {
                eprintln!("warning: stopping {PPPOE_SERVER_UNIT}: {e}");
            }
            // Best-effort, and for the same reason: the removal is tidiness, and
            // the unit being stopped is what actually matters.
            let _ = system::remove_file(Path::new(PPPOE_SERVER_OPTIONS));
            let _ = system::remove_file(Path::new(PPPOE_SERVER_ARGS));
        }
        return Ok(());
    }

    let filtered = crate::session_links::is_filtered(appliance, "services pppoe-server");
    let options = pppoe_server_options_body(bng, filtered);
    let args = pppoe_server_args_body(bng)?;
    let changed = file_changed(Path::new(PPPOE_SERVER_OPTIONS), &options)
        || file_changed(Path::new(PPPOE_SERVER_ARGS), &args)
        || secrets_changed;
    system::install_file(Path::new(PPPOE_SERVER_OPTIONS), &options)?;
    system::install_file(Path::new(PPPOE_SERVER_ARGS), &args)?;
    if changed {
        // Restart, not reload: `pppoe-server` reads its arguments once, at
        // start. Live sessions go with it, which is why the change detection
        // above is per-file rather than "something in the config moved".
        if let Err(e) = system::service_restart(PPPOE_SERVER_UNIT) {
            eprintln!(
                "warning: (re)starting {PPPOE_SERVER_UNIT} failed \
                 (applies on next start): {e}"
            );
        }
    }
    Ok(())
}

/// The concentrator's command-line arguments, as an environment file the unit
/// splices in.
///
/// A file rather than a fixed `ExecStart`, for the same reason the data plane's
/// interface is one: which link to serve on and which addresses to hand out are
/// decisions an operator makes at run time, and a unit rebuilt to change them
/// would need a new image.
///
/// Each value is refused rather than rendered if it would not stay one word —
/// `validate` already says so, and this is what holds if something reaches the
/// renderer without passing through it.
fn pppoe_server_args_body(bng: &PppoeServer) -> Result<String> {
    let iface = bng.interface.as_deref().unwrap_or_default();
    let local = bng.local_address.as_deref().unwrap_or_default();
    let pool = bng.pool_start.as_deref().unwrap_or_default();
    let max = bng.sessions();
    let name = server_name(bng);
    for (field, value) in [
        ("pppoe-server interface", iface),
        ("pppoe-server local-address", local),
        ("pppoe-server pool-start", pool),
        ("pppoe-server ac-name", name.as_str()),
        (
            "pppoe-server service-name",
            bng.service_name.as_deref().unwrap_or_default(),
        ),
    ] {
        reject_unsafe(field, value, ENV_WORD_UNSAFE)?;
    }
    let mut args = format!("-F -I {iface} -L {local} -R {pool} -N {max} -C \"{name}\"");
    if let Some(sn) = &bng.service_name {
        args.push_str(&format!(" -S \"{sn}\""));
    }
    args.push_str(&format!(" -O {PPPOE_SERVER_OPTIONS}"));
    // `-u` tells the program the number of the session, counted from 0.
    args.push_str(&format!(" -u -q {PPPOE_SESSION}"));
    Ok(format!("PPPOE_SERVER_ARGS={args}\n"))
}

// --- QoS / traffic shaping (roadmap C8) ------------------------------------
//
// A `[interface.qos]` block attaches a root egress qdisc — `cake` (a combined
// shaper + AQM that kills bufferbloat on a WAN uplink with one `bandwidth` knob)
// or `fq_codel` (a pure flow-queuing AQM). Unlike addressing (networkd) this is
// applied directly with `tc`, so it takes effect the instant a commit lands and
// is re-asserted each boot. Each shaped interface's rendered qdisc spec is
// stamped under `/run/sentinel/qos/<name>`; we only (re)run `tc` when that spec
// changed, so an unrelated commit never disturbs a live queue.

/// Runtime dir of per-interface qdisc-spec stamps (tmpfs; re-seeded each boot).
const QOS_RUNTIME_DIR: &str = "/run/sentinel/qos";

/// Build the `tc qdisc` argument vector for a QoS block — everything AFTER
/// `tc qdisc replace dev <name> root`. The field order is fixed so the joined
/// spec is a canonical change-detect stamp.
fn qos_qdisc_args(qos: &Qos) -> Vec<String> {
    let mut a: Vec<String> = Vec::new();
    match qos.discipline {
        QosDiscipline::Cake => {
            a.push("cake".into());
            // CAKE always takes a shaping rate; absent ⇒ `unlimited` (AQM only).
            match &qos.bandwidth {
                Some(bw) => {
                    a.push("bandwidth".into());
                    a.push(bw.clone());
                }
                None => a.push("unlimited".into()),
            }
            // A CAKE RTT preset (`internet`, `lan`, …) is a bare keyword; an
            // explicit time is given as `rtt <time>`.
            if let Some(rtt) = &qos.rtt {
                if crate::config::CAKE_RTT_KEYWORDS.contains(&rtt.as_str()) {
                    a.push(rtt.clone());
                } else {
                    a.push("rtt".into());
                    a.push(rtt.clone());
                }
            }
            // diffserv mode is a standalone keyword (`diffserv4`, `besteffort`, …).
            if let Some(ds) = &qos.diffserv {
                a.push(ds.clone());
            }
            if qos.nat {
                a.push("nat".into());
            }
            if qos.ack_filter {
                a.push("ack-filter".into());
            }
        }
        QosDiscipline::FqCodel => {
            a.push("fq_codel".into());
            if let Some(t) = &qos.target {
                a.push("target".into());
                a.push(t.clone());
            }
            if let Some(i) = &qos.interval {
                a.push("interval".into());
                a.push(i.clone());
            }
            if let Some(l) = qos.limit {
                a.push("limit".into());
                a.push(l.to_string());
            }
        }
    }
    a
}

/// Reconcile per-interface QoS to `appliance`: attach/refresh a root qdisc on
/// each shaped interface (only when its spec changed) and strip shaping from any
/// interface that no longer declares it. All `tc` calls are best-effort — a
/// device that isn't up yet (a PPPoE `ppp0`, a late VLAN) re-applies on the next
/// commit/boot rather than failing the whole reconcile.
fn apply_qos(appliance: &Appliance) -> Result<()> {
    let shaped: Vec<&Interface> = appliance
        .interfaces
        .iter()
        .filter(|i| i.qos.is_some())
        .collect();
    system::ensure_dir(Path::new(QOS_RUNTIME_DIR))?;

    let mut desired: HashSet<String> = HashSet::new();
    for i in &shaped {
        let qos = i.qos.as_ref().expect("filtered to qos-carrying interfaces");
        let args = qos_qdisc_args(qos);
        let spec = args.join(" ");
        let path = Path::new(QOS_RUNTIME_DIR).join(&i.name);
        if file_changed(&path, &spec) {
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            if let Err(e) = system::tc_qdisc_replace(&i.name, &refs) {
                eprintln!(
                    "warning: applying qos on {} failed (applies on next commit/boot): {e}",
                    i.name
                );
            }
        }
        system::install_file(&path, &spec)?;
        desired.insert(i.name.clone());
    }
    // Strip shaping from interfaces that no longer declare qos.
    if let Ok(entries) = std::fs::read_dir(QOS_RUNTIME_DIR) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !desired.contains(&name) {
                if let Err(err) = system::tc_qdisc_del(&name) {
                    eprintln!("warning: clearing qos on {name}: {err}");
                }
                system::remove_file(&e.path())?;
            }
        }
    }
    Ok(())
}

/// Where the applied mirror spec per source interface is remembered, so a
/// reconcile can tell a changed mirror from an unchanged one and a removed
/// mirror from one that was never there.
const MIRROR_RUNTIME_DIR: &str = "/run/sentinel/mirror";

/// The `tc` arguments that mirror one direction of `src` to `dst`.
///
/// `clsact` rather than a root qdisc, deliberately: it offers an ingress *and* an
/// egress hook without owning the root, so mirroring coexists with the CAKE or
/// fq_codel shaper an interface may already have — and with the datapath's own
/// TC program, which attaches to the same qdisc.
fn mirror_filter_args<'a>(src: &'a str, dir: &'a str, dst: &'a str) -> Vec<&'a str> {
    vec![
        "filter", "replace", "dev", src, dir, "protocol", "all", "prio", "49999", "matchall",
        "action", "mirred", "egress", "mirror", "dev", dst,
    ]
}

/// Reconcile port mirroring to `appliance`.
///
/// Best-effort per interface, like QoS: a destination that is not up yet must not
/// fail the whole commit, and the mirror re-applies on the next one.
fn apply_mirror(appliance: &Appliance) -> Result<()> {
    system::ensure_dir(Path::new(MIRROR_RUNTIME_DIR))?;
    let mut desired: HashSet<String> = HashSet::new();
    for i in &appliance.interfaces {
        let mut spec = String::new();
        for (dir, dst) in [("ingress", &i.mirror_ingress), ("egress", &i.mirror_egress)] {
            if let Some(dst) = dst {
                spec.push_str(&format!("{dir} {dst}\n"));
            }
        }
        if spec.is_empty() {
            continue;
        }
        desired.insert(i.name.clone());
        let path = Path::new(MIRROR_RUNTIME_DIR).join(&i.name);
        if file_changed(&path, &spec) {
            // `add`, not `replace`: replacing the qdisc would take the filters
            // and the datapath's own TC program down with it. An already-present
            // clsact is the normal case and not an error.
            let _ = system::tc_qdisc_add_clsact(&i.name);
            // Both directions are re-asserted whenever either changed, and the
            // stale one is removed first — otherwise turning a mirror around
            // would leave the old direction filtering forever.
            for dir in ["ingress", "egress"] {
                let _ = system::tc_filter_del(&i.name, dir, "49999");
            }
            let mut applied = true;
            for (dir, dst) in [("ingress", &i.mirror_ingress), ("egress", &i.mirror_egress)] {
                let Some(dst) = dst else { continue };
                if let Err(e) = system::tc_run(&mirror_filter_args(&i.name, dir, dst)) {
                    eprintln!(
                        "warning: mirroring {} {dir} to {dst} failed (applies on next commit/boot): {e}",
                        i.name
                    );
                    applied = false;
                }
            }
            // The stamp is what a later reconcile compares against, so recording
            // a spec that did not take would mean the next commit sees no change
            // and never retries — the mirror would stay dark until the setting
            // was edited. A destination that is not up yet is the normal reason
            // for this, and it is up by the next commit.
            if applied {
                system::install_file(&path, &spec)?;
            }
        } else {
            system::install_file(&path, &spec)?;
        }
    }
    if let Ok(entries) = std::fs::read_dir(MIRROR_RUNTIME_DIR) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !desired.contains(&name) {
                for dir in ["ingress", "egress"] {
                    let _ = system::tc_filter_del(&name, dir, "49999");
                }
                system::remove_file(&e.path())?;
            }
        }
    }
    Ok(())
}

// --- Multi-WAN (roadmap C6) ------------------------------------------------
//
// Several WAN uplinks reconciled into failover or load-balancing with per-uplink
// health checks and policy-based routing — the VyOS `wan-load-balance` model.
// Each uplink owns a routing table (a default route via its gateway); a small
// rendered daemon pings every uplink's targets and programs the `main`-table
// default from the healthy uplinks (the lowest-`priority` one in failover, a
// weighted multipath across all of them in load-balance). Sentinel renders the
// daemon shell script + a change-detect stamp and (re)starts the
// `sentinel-multiwan` unit only when the rendered config changed; when no uplink
// is configured it stops the daemon and flushes the tables it owned. The tables
// managed on the last apply are recorded so a later teardown can flush them.

/// Runtime dir for the Multi-WAN daemon script + state (tmpfs; re-seeded each
/// boot from the saved config, like the other render artifacts).
const MULTIWAN_RUNTIME_DIR: &str = "/run/sentinel/multiwan";
/// The rendered health-check + failover daemon (run by `sentinel-multiwan`).
const MULTIWAN_SCRIPT: &str = "/run/sentinel/multiwan/health.sh";
/// The routing-table ids the daemon owns on the current apply — read on the next
/// reconcile so a removed uplink's table can be flushed.
const MULTIWAN_TABLES: &str = "/run/sentinel/multiwan/tables";

/// Quote one literal shell token, including metacharacters in operator labels.
/// Validation is not an escaping mechanism; keep this safe independently.
fn shq(s: &str) -> String {
    format!(
        "\"{}\"",
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('$', "\\$")
            .replace('`', "\\`")
    )
}

/// Render the Multi-WAN health-check + failover daemon for `mw`. The script sets
/// up each uplink's routing table + a source-based `ip rule`, then loops probing
/// the uplinks and reprogramming the `main` default route on any up/down change.
/// The per-uplink parameters are unrolled into parallel bash arrays; the control
/// logic below them is fixed. `None` when no uplink is configured.
fn multiwan_script_body(mw: &MultiWan) -> Option<String> {
    if mw.uplinks.is_empty() {
        return None;
    }
    // Per-uplink parallel arrays, in configuration order.
    let mut ifs = Vec::new();
    let mut gws = Vec::new();
    let mut tbs = Vec::new();
    let mut wts = Vec::new();
    let mut prs = Vec::new();
    let mut tgts = Vec::new();
    let mut tmos = Vec::new();
    let mut failn = Vec::new();
    let mut risen = Vec::new();
    let mut ivs = Vec::new();
    let (mut lat, mut jit, mut los, mut prb) = (vec![], vec![], vec![], vec![]);
    for (idx, u) in mw.uplinks.iter().enumerate() {
        ifs.push(shq(&u.interface));
        // A `dhcp` (or unset) gateway is resolved at runtime from the link's
        // learned default route; an empty token signals that to the daemon.
        let gw = match u.gateway.as_deref() {
            Some("dhcp") | None => "",
            Some(g) => g,
        };
        gws.push(shq(gw));
        tbs.push(mw.table_for(idx, u).to_string());
        wts.push(u.weight.unwrap_or(1).to_string());
        // Default priority follows configuration order (10, 20, …) so uplinks
        // fail over in the order declared unless overridden.
        prs.push(u.priority.unwrap_or((idx as u32 + 1) * 10).to_string());
        tgts.push(shq(&u.check.targets.join(" ")));
        tmos.push(u.check.timeout.unwrap_or(WAN_CHECK_TIMEOUT).to_string());
        failn.push(u.check.fail.unwrap_or(WAN_CHECK_FAIL).to_string());
        risen.push(u.check.rise.unwrap_or(WAN_CHECK_RISE).to_string());
        // Each uplink keeps its OWN probe interval — the daemon schedules each on
        // its own cadence (see MULTIWAN_LOGIC), so a slow uplink is not dragged to
        // a fast neighbour's rate (nor the reverse).
        ivs.push(u.check.interval.unwrap_or(WAN_CHECK_INTERVAL).to_string());
        // 0 means "not a threshold" — the daemon measures either way, but only
        // a set threshold can disqualify a path.
        lat.push(u.check.latency.unwrap_or(0).to_string());
        jit.push(u.check.jitter.unwrap_or(0).to_string());
        los.push(u.check.loss.unwrap_or(0).to_string());
        // One ping cannot measure loss or jitter. A check with a threshold needs
        // a sample; one without stays a single probe, as it was.
        prb.push(
            u.check
                .probes
                .unwrap_or(if u.check.has_sla() { 5 } else { 1 })
                .to_string(),
        );
    }
    // The steering policies, as parallel arrays too. `PUP` is a space-separated
    // preference list of uplink indices, resolved here so the daemon never has
    // to map an interface name back to a table.
    let index_of = |iface: &str| {
        mw.uplinks
            .iter()
            .position(|u| u.interface == iface)
            .map(|i| i.to_string())
    };
    let (mut pnm, mut psel, mut pup, mut pstrict) = (vec![], vec![], vec![], vec![]);
    for p in &mw.policies {
        if p.disabled {
            continue;
        }
        pnm.push(shq(&p.name));
        let mut sel: Vec<String> = Vec::new();
        if let Some(v) = &p.source {
            sel.push(format!("from {v}"));
        }
        if let Some(v) = &p.destination {
            sel.push(format!("to {v}"));
        }
        if let Some(v) = &p.proto {
            sel.push(format!("ipproto {v}"));
        }
        if let Some(v) = &p.source_port {
            sel.push(format!("sport {v}"));
        }
        if let Some(v) = &p.destination_port {
            sel.push(format!("dport {v}"));
        }
        psel.push(shq(&sel.join(" ")));
        pup.push(shq(&p
            .uplinks
            .iter()
            .filter_map(|i| index_of(i))
            .collect::<Vec<_>>()
            .join(" ")));
        pstrict.push(if p.strict { "1" } else { "0" }.to_string());
    }
    let mode = match mw.mode {
        WanMode::Failover => "failover",
        WanMode::LoadBalance => "load-balance",
    };

    let mut s = String::new();
    s.push_str("#!/usr/bin/env bash\n");
    s.push_str("# rendered by sentinel — Multi-WAN health check + failover (roadmap C6)\n");
    s.push_str("set -u\n");
    s.push_str(&format!("MODE={}\n", shq(mode)));
    s.push_str(&format!("IF=({})\n", ifs.join(" ")));
    s.push_str(&format!("GW=({})\n", gws.join(" ")));
    s.push_str(&format!("TB=({})\n", tbs.join(" ")));
    s.push_str(&format!("WT=({})\n", wts.join(" ")));
    s.push_str(&format!("PR=({})\n", prs.join(" ")));
    s.push_str(&format!("TGT=({})\n", tgts.join(" ")));
    s.push_str(&format!("TMO=({})\n", tmos.join(" ")));
    s.push_str(&format!("FAILN=({})\n", failn.join(" ")));
    s.push_str(&format!("RISEN=({})\n", risen.join(" ")));
    s.push_str(&format!("IV=({})\n", ivs.join(" ")));
    s.push_str(&format!("LAT=({})\n", lat.join(" ")));
    s.push_str(&format!("JIT=({})\n", jit.join(" ")));
    s.push_str(&format!("LOS=({})\n", los.join(" ")));
    s.push_str(&format!("PRB=({})\n", prb.join(" ")));
    s.push_str(&format!("PNM=({})\n", pnm.join(" ")));
    s.push_str(&format!("PSEL=({})\n", psel.join(" ")));
    s.push_str(&format!("PUP=({})\n", pup.join(" ")));
    s.push_str(&format!("PSTRICT=({})\n", pstrict.join(" ")));
    // The fixed control logic. Kept as a raw block so the daemon reads clearly;
    // every dynamic value is already baked into the arrays above.
    s.push_str(MULTIWAN_LOGIC);
    Some(s)
}

/// The Multi-WAN daemon's fixed logic, appended after the per-uplink arrays.
/// `gw_of` resolves a runtime (DHCP) gateway from the link's learned default
/// route; `setup` programs each uplink's table + a source `ip rule`; `apply`
/// brings the `main` default in line with the usable uplinks. The loop probes
/// the uplinks that are due and then does all of it again, whether or not
/// anything changed.
const MULTIWAN_LOGIC: &str = r#"
N=${#IF[@]}
NP=${#PNM[@]}
# SLA[i] is 1 while uplink i meets every threshold it was given. It is a
# separate answer from UP[i]: a link that answers every probe in 400 ms is up by
# any reachability test and useless for a call, and steering exists to tell the
# two apart.
declare -a UP SLA FAILC RISEC NEXT RTT JTR LSS
# What the link of uplink i offers right now (see `look`), whether it ever had a
# carrier, whether it answered its last probe, and its line for `show multiwan`.
declare -a HOP SRC CAR SEEN ANSWERED STAT
declare -A SAID
# The longest the loop sleeps: a missing route is put back within this time,
# however slowly the uplinks are probed.
MAXSLEEP=5
now=$(date +%s)
# NEXT[i] is the epoch second uplink i is next due to be probed; seeding it to
# `now` makes every uplink due on the first pass, then each reschedules itself
# IV[i] seconds ahead — so each uplink is probed strictly on its own interval.
for ((i=0;i<N;i++)); do
  UP[i]=1; SLA[i]=1; FAILC[i]=0; RISEC[i]=0; NEXT[i]=$now
  RTT[i]=0; JTR[i]=0; LSS[i]=0
  HOP[i]=""; SRC[i]=""; CAR[i]=0; SEEN[i]=0; ANSWERED[i]=0; STAT[i]=""
done

# Log message $2 about subject $1, once until it changes: every step here is
# repeated each round, and so would its error be.
say() {
  [ "${SAID[$1]:-}" = "$2" ] && return
  SAID[$1]=$2
  [ -z "$2" ] || echo "$2" >&2
}

# Run a command for subject $1; log what it is for ($2) and its error if it fails.
try() {
  local key=$1 what=$2 err
  shift 2
  if err=$("$@" 2>&1); then say "$key" ""; return 0; fi
  say "$key" "$what: ${err//$'\n'/; }"
  return 1
}

gw_of() { # echo the gateway for uplink $1 (static, or learned from the link)
  local i=$1
  if [ -n "${GW[i]}" ]; then echo "${GW[i]}"; return; fi
  # The lease's own route first; then another one, which may be ours, from the
  # lease before; then the uplink's own table. Next hops of a multipath route
  # are left out: it is listed for each of its links, with all of them.
  { ip -4 route show default dev "${IF[i]}"; ip -4 route show default dev "${IF[i]}" table "${TB[i]}"; } 2>/dev/null \
    | awk '/^default via/{ if (/proto dhcp/) { d = $3; exit } if (g == "") g = $3 } END { print (d != "" ? d : g) }'
}

# Read what the link of uplink $1 offers: carrier, own address and next hop. An
# address and a DHCP gateway come and go while the daemon runs, and at boot they
# usually come after it has started.
look() {
  local i=$1 gw c="" flags=0
  { read -r c < "/sys/class/net/${IF[i]}/carrier"; } 2>/dev/null
  { read -r flags < "/sys/class/net/${IF[i]}/flags"; } 2>/dev/null
  if [ "$c" = 1 ]; then CAR[i]=1; SEEN[i]=1; else CAR[i]=0; fi
  SRC[i]=$(ip -4 -o addr show dev "${IF[i]}" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n1)
  gw=$(gw_of "$i")
  if [ -n "$gw" ]; then HOP[i]="via $gw dev ${IF[i]}"
  elif (( flags & 0x10 )); then HOP[i]="dev ${IF[i]}"   # point-to-point (PPPoE): no gateway
  else HOP[i]=""; fi
}

usable() { [ "${CAR[$1]}" = 1 ] && [ -n "${SRC[$1]}" ] && [ -n "${HOP[$1]}" ]; }

setup() {
  local i
  for ((i=0;i<N;i++)); do
    look "$i"
    if ! usable "$i"; then
      if [ "${CAR[i]}" = 0 ]; then say "link$i" "uplink ${IF[i]}: no carrier"
      elif [ -z "${SRC[i]}" ]; then say "link$i" "uplink ${IF[i]}: no IPv4 address yet"
      else say "link$i" "uplink ${IF[i]}: no gateway learned yet"; fi
      continue
    fi
    say "link$i" "uplink ${IF[i]}: ready, ${HOP[i]}"
    # shellcheck disable=SC2086
    try "table$i" "uplink ${IF[i]}: cannot set the default route of table ${TB[i]}" \
      ip route replace default ${HOP[i]} table "${TB[i]}"
    # Source-based PBR: traffic from this uplink's own address egresses via its
    # table, so a reply to an inbound connection returns out the same uplink.
    ip rule del from "${SRC[i]}" lookup "${TB[i]}" 2>/dev/null || true
    try "rule$i" "uplink ${IF[i]}: cannot add the rule for its own address" \
      ip rule add from "${SRC[i]}" lookup "${TB[i]}" priority $((1000 + i))
  done
}

# Probe uplink $1 and record what it measured. Returns 0 when the uplink
# answered at all — reachability. Whether it answered *well enough* is SLA[i],
# set here from the same sample, because measuring twice would double the probe
# traffic to say the same thing.
check() {
  local i=$1 t out loss avg mdev
  SLA[i]=1
  if [ "${CAR[i]}" = 0 ]; then SLA[i]=0; return 1; fi
  [ -z "${TGT[i]}" ] && return 0   # no targets ⇒ link state only
  for t in ${TGT[i]}; do
    out=$(ping -I "${IF[i]}" -c "${PRB[i]}" -W "${TMO[i]}" "$t" 2>/dev/null) || continue
    loss=$(printf '%s' "$out" | sed -n 's/.*[^0-9]\([0-9]\+\)% packet loss.*/\1/p' | head -n1)
    # `rtt min/avg/max/mdev = 0.3/0.4/0.5/0.1 ms` — avg is field 2, mdev is 4.
    # mdev is not jitter in the RFC sense, but it is the deviation this sample
    # actually has and it moves for the same reasons.
    avg=$(printf '%s' "$out" | awk -F'[ /]' '/rtt|round-trip/{printf "%.0f", $8}')
    mdev=$(printf '%s' "$out" | awk -F'[ /]' '/rtt|round-trip/{printf "%.0f", $10}')
    RTT[i]=${avg:-0}; JTR[i]=${mdev:-0}; LSS[i]=${loss:-0}
    # 100% loss on one target is not an answer; try the next.
    [ "${LSS[i]}" = 100 ] && continue
    [ "${LAT[i]}" -gt 0 ] && [ "${RTT[i]}" -gt "${LAT[i]}" ] && SLA[i]=0
    [ "${JIT[i]}" -gt 0 ] && [ "${JTR[i]}" -gt "${JIT[i]}" ] && SLA[i]=0
    [ "${LOS[i]}" -gt 0 ] && [ "${LSS[i]}" -gt "${LOS[i]}" ] && SLA[i]=0
    return 0
  done
  SLA[i]=0
  return 1
}

# Where each steering policy should send its traffic right now: the first
# preferred uplink that is up *and* within SLA, else the first that is merely up
# — a degraded path still beats no path — unless the policy said otherwise.
steer() {
  local p i best fallback
  for ((p=0;p<NP;p++)); do
    best=-1; fallback=-1
    for i in ${PUP[p]}; do
      [ "${UP[i]}" = 1 ] || continue
      [ "$fallback" -lt 0 ] && fallback=$i
      if [ "${SLA[i]}" = 1 ]; then best=$i; break; fi
    done
    [ "$best" -lt 0 ] && [ "${PSTRICT[p]}" = 0 ] && best=$fallback
    local prio=$(( 20000 + p ))
    ip rule del priority "$prio" 2>/dev/null || true
    if [ "$best" -ge 0 ]; then
      # shellcheck disable=SC2086
      try "policy$p" "policy ${PNM[p]}: cannot add its rule" \
        ip rule add ${PSEL[p]} lookup "${TB[best]}" priority "$prio"
      echo "${PNM[p]} ${IF[best]}" >> /run/sentinel/multiwan/steering.new 2>/dev/null || true
    else
      # Strict, and nothing qualified: refuse to send it rather than send it
      # somewhere that does not meet what was asked for.
      # shellcheck disable=SC2086
      try "policy$p" "policy ${PNM[p]}: cannot add its rule" \
        ip rule add ${PSEL[p]} blackhole priority "$prio"
      echo "${PNM[p]} (none — held)" >> /run/sentinel/multiwan/steering.new 2>/dev/null || true
    fi
  done
  mv -f /run/sentinel/multiwan/steering.new /run/sentinel/multiwan/steering 2>/dev/null || true
}

# The default route of the main table without a metric — the one this daemon owns
# — as `gateway,device,weight` words. A lease's own default has a metric.
installed() {
  ip -4 route show default 2>/dev/null | awk '
    /^default/ { own = !/ metric / }
    own {
      gw = ""; dev = ""; w = 1
      for (f = 1; f < NF; f++) {
        if ($f == "via") gw = $(f+1)
        if ($f == "dev") dev = $(f+1)
        if ($f == "weight") w = $(f+1)
      }
      if (dev != "") printf "%s,%s,%s ", gw, dev, w
    }'
}

# Install the default route $1 (words as `installed` prints them) with the `ip
# route` arguments that follow, unless it is there already.
install() {
  local want=$1
  shift
  if [ "$(installed)" != "$want" ]; then
    try default "cannot set the default route $*" ip route replace default "$@" || return 1
    SAID[route]=""   # it was missing or different: log that it is set
  fi
  say route "default route: $*"
}

word() { # uplink $1 with weight $2 as `installed` prints it
  local gw=""
  case "${HOP[$1]}" in via*) gw=${HOP[$1]#via }; gw=${gw%% *};; esac
  echo "$gw,${IF[$1]},$2"
}

# Uplinks to try for a single default route, best first. Those that are up, by
# priority. Then, because a degraded path still beats no path: the one in use,
# those that answered their last probe, and those that merely have a link.
ACTIVE=-1
candidates() {
  local i order
  order=$(for ((i=0;i<N;i++)); do usable "$i" && echo "${PR[i]} $i"; done | sort -n -k1,1 -k2,2 | awk '{print $2}')
  for i in $order; do [ "${UP[i]}" = 1 ] && echo "$i"; done
  for i in $order; do [ "${ANSWERED[i]}" = 1 ] && [ "$i" = "$ACTIVE" ] && echo "$i"; done
  for i in $order; do [ "${ANSWERED[i]}" = 1 ] && echo "$i"; done
  for i in $order; do [ "$i" = "$ACTIVE" ] && echo "$i"; done
  for i in $order; do echo "$i"; done
}

# Bring the main table's default route in line with the uplinks. Runs every
# round, not only when an uplink changed: the route can be refused (no address
# yet) or removed (the address went away) without any uplink changing. Returns 1
# while there is no route to install.
apply() {
  local i want="" args=() n=0
  if [ "$MODE" = "load-balance" ]; then
    for ((i=0;i<N;i++)); do
      [ "${UP[i]}" = 1 ] && usable "$i" || continue
      # shellcheck disable=SC2206
      args+=(nexthop ${HOP[i]} weight "${WT[i]}")
      want+=$(word "$i" "${WT[i]}")" "
      n=$(( n + 1 ))
    done
    # One next hop is an ordinary route, below.
    if [ "$n" -gt 1 ] && install "$want" "${args[@]}"; then return 0; fi
  fi
  for i in $(candidates); do
    # shellcheck disable=SC2086
    if install "$(word "$i" 1) " ${HOP[i]}; then
      ACTIVE=$i
      [ "$MODE" = "load-balance" ] || echo "$i" > /run/sentinel/multiwan/active 2>/dev/null || true
      return 0
    fi
  done
  say route "no uplink can carry a default route"
  ACTIVE=-1
  rm -f /run/sentinel/multiwan/active
  return 1
}

setup
apply
steer
while true; do
  # Re-assert each uplink's table + source rule every tick: idempotent (`route
  # replace` / `rule del`+`add`), so this self-heals an uplink whose address
  # appears after the daemon starts, without ever blipping a live table.
  setup
  now=$(date +%s)
  for ((i=0;i<N;i++)); do
    # A link that loses its carrier is down at once, there is nothing to probe.
    # One that has had none since the start gets its `fail` checks: at boot the
    # links come up after the daemon.
    if [ "${UP[i]}" = 1 ] && [ "${CAR[i]}" = 0 ] && [ "${SEEN[i]}" = 1 ]; then
      UP[i]=0; RISEC[i]=0; ANSWERED[i]=0
      say "state$i" "uplink ${IF[i]}: down, lost its carrier"
    fi
    # Skip uplinks not yet due; each one probes only every IV[i] seconds, so its
    # fail/rise counters advance at its own cadence.
    [ "$now" -lt "${NEXT[i]}" ] && continue
    NEXT[i]=$(( now + IV[i] ))
    if check "$i"; then
      ANSWERED[i]=1; RISEC[i]=$(( RISEC[i] + 1 )); FAILC[i]=0
      if [ "${UP[i]}" = 0 ] && [ "${RISEC[i]}" -ge "${RISEN[i]}" ]; then
        UP[i]=1; say "state$i" "uplink ${IF[i]}: up"
      fi
      STAT[i]="sla=${SLA[i]} rtt=${RTT[i]}ms jitter=${JTR[i]}ms loss=${LSS[i]}%"
    else
      ANSWERED[i]=0; FAILC[i]=$(( FAILC[i] + 1 )); RISEC[i]=0
      if [ "${UP[i]}" = 1 ] && [ "${FAILC[i]}" -ge "${FAILN[i]}" ]; then
        UP[i]=0; say "state$i" "uplink ${IF[i]}: down, ${FAILC[i]} checks failed"
      fi
      STAT[i]="sla=0 rtt=-- jitter=-- loss=100%"
    fi
  done
  : > /run/sentinel/multiwan/sla.new 2>/dev/null || true
  for ((i=0;i<N;i++)); do
    [ -z "${STAT[i]}" ] || echo "${IF[i]} up=${UP[i]} ${STAT[i]}" >> /run/sentinel/multiwan/sla.new 2>/dev/null || true
  done
  apply; routed=$?
  # A path that fell out of SLA has not gone down, but every policy that prefers
  # it has to move. Re-steering on the same tick as the measurement is what makes
  # the difference visible.
  steer
  mv -f /run/sentinel/multiwan/sla.new /run/sentinel/multiwan/sla 2>/dev/null || true
  # Sleep only until the soonest uplink is next due — no fixed tick, so distinct
  # per-uplink intervals are each honoured without busy-looping.
  nxt=${NEXT[0]}
  for ((i=1;i<N;i++)); do [ "${NEXT[i]}" -lt "$nxt" ] && nxt=${NEXT[i]}; done
  s=$(( nxt - $(date +%s) ))
  # Without a default route, look again every second.
  [ "$routed" = 0 ] || s=1
  [ "$s" -gt "$MAXSLEEP" ] && s=$MAXSLEEP
  [ "$s" -lt 1 ] && s=1
  sleep "$s"
done
"#;

/// Reconcile the Multi-WAN daemon to `appliance.multiwan`: render the health
/// script + record the tables it owns, then (re)start `sentinel-multiwan` when
/// the script changed. When no uplink is configured, stop the daemon and flush
/// any routing tables a previous apply owned (so a removed uplink leaves no stale
/// policy route). Restarts are gated on a real change, so an unrelated commit
/// never disturbs a live failover daemon.
fn apply_multiwan(appliance: &Appliance) -> Result<()> {
    let mw = &appliance.multiwan;
    system::ensure_dir(Path::new(MULTIWAN_RUNTIME_DIR))?;
    let tables_path = Path::new(MULTIWAN_TABLES);
    let script_path = Path::new(MULTIWAN_SCRIPT);

    match multiwan_script_body(mw) {
        Some(body) => {
            let changed = file_changed(script_path, &body);
            system::install_file(script_path, &body)?;
            // Record the tables we own (newline-separated) for a future teardown.
            let tables: Vec<String> = mw
                .uplinks
                .iter()
                .enumerate()
                .map(|(idx, u)| mw.table_for(idx, u).to_string())
                .collect();
            system::install_file(tables_path, &format!("{}\n", tables.join("\n")))?;
            if changed && let Err(e) = system::multiwan_restart() {
                eprintln!(
                    "warning: (re)starting the multiwan daemon failed (applies on next start): {e}"
                );
            }
        }
        None => {
            // No uplink configured: stop the daemon and flush the tables it owned
            // (recorded on the last apply), then drop the runtime artifacts.
            if script_path.exists()
                && let Err(e) = system::multiwan_stop()
            {
                eprintln!("warning: stopping the multiwan daemon: {e}");
            }
            if let Ok(list) = std::fs::read_to_string(tables_path) {
                for t in list.split_whitespace() {
                    if let Ok(table) = t.parse::<u32>()
                        && let Err(e) = system::ip_route_flush_table(table)
                    {
                        eprintln!("warning: flushing multiwan table {table}: {e}");
                    }
                }
            }
            system::remove_file(script_path)?;
            system::remove_file(tables_path)?;
            system::remove_file(&Path::new(MULTIWAN_RUNTIME_DIR).join("active"))?;
        }
    }
    Ok(())
}

/// Render the persistent network config: write a `.netdev` for every VLAN
/// subinterface and a `.network` for every interface that needs one (it has an
/// address, is a VLAN, or is a parent carrying VLANs), remove any stale sentinel
/// units, then reconcile the always-on co-services (resolved / dnsmasq / chrony)
/// by writing their drop-ins. In `ApplyMode::Boot` this is ALL it does — pure
/// file rendering, zero unit operations — so it is safe for the early
/// `sentinel-boot` unit ordered Before networkd (every service it would poke is
/// ordered after the network, so poking one deadlocks the boot; the services read
/// the freshly written files on their own start). In `ApplyMode::Live` (`commit`,
/// networkd already up) it additionally reloads networkd and restarts the changed
/// co-services so the change lands immediately. The link-dependent runtime state
/// (incl. PPPoE) is deferred to [`apply_link_runtime`].
/// The link the data plane hooks. The first zoned interface the box actually
/// has, so a config naming a link that is not there cannot leave the agent
/// pointed at nothing.
fn agent_uplink(appliance: &Appliance) -> Option<String> {
    let present = system::discover_interfaces();
    let zoned: Vec<&str> = appliance
        .interfaces
        .iter()
        .filter(|i| i.zone.is_some())
        .map(|i| i.name.as_str())
        .collect();
    zoned
        .iter()
        .find(|n| present.iter().any(|p| p == *n))
        .or(zoned.first())
        .map(|n| n.to_string())
}

/// Whether the link [`agent_uplink`] picks exists on the box right now. It may
/// not when the only zoned links are ones the current apply is about to create.
pub(crate) fn agent_uplink_present(appliance: &Appliance) -> bool {
    agent_uplink(appliance).is_some_and(|iface| system::discover_interfaces().contains(&iface))
}

/// Tell the agent's unit which link to attach to, and restart it when that
/// changes. Without this the choice was a build-time constant.
fn apply_agent_iface(appliance: &Appliance, mode: ApplyMode) -> Result<()> {
    let Some(iface) = agent_uplink(appliance) else {
        // Worth saying out loud: with no interface to attach to, the data plane
        // does not run, and a box whose firewall is not running looks exactly
        // like one whose rules all permit.
        if mode == ApplyMode::Live {
            eprintln!(
                "warning: no interface has a zone, so the firewall data plane has \
                 nothing to attach to and is not filtering. Give the uplink a zone: \
                 `set interface <name> zone <zone>`."
            );
        }
        return Ok(());
    };
    if mode == ApplyMode::Live && !system::discover_interfaces().contains(&iface) {
        eprintln!(
            "warning: this box has no interface {iface:?}, so the firewall data plane \
             cannot attach and is not filtering. `show interfaces` lists the real names."
        );
    }
    let env = agent_environment_for_iface(appliance, &iface);
    let changed = file_changed(Path::new(AGENT_ENV), &env);
    if changed {
        system::install_file(Path::new(AGENT_ENV), &env)?;
    }
    if changed && mode == ApplyMode::Live {
        system::service_restart(AGENT_UNIT).context("applying data-plane launch settings")?;
    }
    Ok(())
}

/// Prepare launch settings before the first dataplane activation. The caller
/// owns the transactional snapshot/restore; rendering alone has no side effects.
pub(crate) fn agent_environment(appliance: &Appliance) -> Option<String> {
    agent_uplink(appliance).map(|iface| agent_environment_for_iface(appliance, &iface))
}

fn agent_environment_for_iface(appliance: &Appliance, iface: &str) -> String {
    // A3: whether the agent enforces what BGP peers advertise, as arguments the
    // unit splices in. Written here rather than baked into the unit for the same
    // reason the interface is: it is a decision an operator makes at run time,
    // and a unit rebuilt to change it would need a new image.
    let bgp = &appliance.protocols.bgp;
    let flowspec = match bgp.as_ref().filter(|b| b.flowspec_enforce) {
        Some(b) => {
            let floor = b.flowspec_min_prefix.unwrap_or(8);
            format!(
                "VELSTRA_FLOWSPEC_ARGS=--flowspec --wren-socket {WREN_SOCKET}                  --flowspec-min-prefix {floor}\n"
            )
        }
        // Empty rather than absent: systemd drops an empty `$VAR` from the
        // command line entirely, so this is how the arguments go away again when
        // enforcement is turned off.
        None => "VELSTRA_FLOWSPEC_ARGS=\n".to_string(),
    };
    format!("VELSTRA_IFACE={iface}\n{flowspec}")
}

pub fn apply_persistent(appliance: &Appliance, mode: ApplyMode, verify: Verify) -> Result<()> {
    let configured = appliance;
    let appliance = &*crate::bond_hold::without_idle_cards(configured);
    preflight_login_accounts(appliance)?;
    crate::ipsec_guards::prepare(appliance)?;
    // Before any link is configured: a new SPB port comes up closed. At boot a
    // failure holds the SPB ports down instead of failing the whole apply.
    let spb_held_down = matches!(
        crate::spb_isolation::apply(appliance, mode)?,
        crate::spb_isolation::Isolation::HeldDown(_)
    );
    networkd_inputs_safe(appliance)?;
    let ifaces = &appliance.interfaces;

    // The members named as a bond's `primary`. Collected from the bonds, applied
    // to the members — the relationship is configured on one end and written on
    // the other.
    let bond_primaries: HashSet<&str> = ifaces
        .iter()
        .filter_map(|i| i.bond.primary.as_deref())
        .collect();

    // Map each parent interface to the VLAN child links riding on it.
    let mut children: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for i in ifaces {
        if let (Some(parent), Some(_)) = (&i.parent, i.vlan) {
            children
                .entry(parent.as_str())
                .or_default()
                .push(i.name.clone());
        }
    }

    // Map each parent NIC to the MACVLAN pseudo-interfaces riding on it — the
    // MACVLAN counterpart of the VLAN `children` map (roadmap C14). A macvlan's
    // `parent` names its host NIC, whose `.network` gains a `MACVLAN=` per child.
    let mut macvlan_children: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for i in ifaces {
        if i.is_macvlan()
            && let Some(parent) = &i.parent
        {
            macvlan_children
                .entry(parent.as_str())
                .or_default()
                .push(i.name.clone());
        }
    }

    // Map each parent NIC to the MACsec (802.1AE) devices riding on it — the
    // parent's `.network` gains a `MACsec=` per encrypted link (roadmap C14).
    let mut macsec_children: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for i in ifaces {
        if i.is_macsec()
            && let Some(parent) = &i.parent
        {
            macsec_children
                .entry(parent.as_str())
                .or_default()
                .push(i.name.clone());
        }
    }

    // Map each member NIC to its owning bridge/bond device (name + whether it is a
    // bond), derived from every device's `member` list — the inverse of the old
    // per-member `master`. A member's `.network` gets `Bridge=`/`Bond=` from this.
    let mut master_of: BTreeMap<&str, (&str, bool)> = BTreeMap::new();
    for dev in ifaces {
        if dev.is_virtual_l2() {
            for m in &dev.members {
                master_of.insert(m.as_str(), (dev.name.as_str(), dev.is_bond()));
            }
        }
    }

    // Index the WireGuard tunnels by interface name so a `type = "wireguard"`
    // interface's `.netdev` can pull its keys + peers from `[[vpn.wireguard]]`.
    let wg_by_name: BTreeMap<&str, &WireguardTunnel> = appliance
        .vpn
        .wireguard
        .iter()
        .map(|t| (t.name.as_str(), t))
        .collect();

    // Before a link comes up, and before networkd gives one its addresses back.
    crate::carriers::apply(appliance)?;
    let without_ipv6 = crate::carriers::without_ipv6(appliance);

    system::ensure_dir(Path::new(NETWORKD_RUNTIME_DIR))?;

    let mut keep: HashSet<String> = HashSet::new();
    let mut writes: Vec<(String, String)> = Vec::new();
    // Files that carry a secret (a WireGuard private key): 0640 root:systemd-network.
    let mut secrets: HashSet<String> = HashSet::new();

    // VLAN .netdev units. `vlan_protocol` selects the tag TPID (802.1q default /
    // 802.1ad S-VLAN); a VLAN whose parent is itself a VLAN stacks (QinQ).
    for i in ifaces {
        if let (Some(_), Some(vlan)) = (&i.parent, i.vlan) {
            let name = netdev_name(&i.name);
            let body = netdev_body(&i.name, vlan, i.vlan_protocol.as_deref());
            writes.push((name.clone(), body));
            keep.insert(name);
        }
    }

    // MACVLAN .netdev units (roadmap C14): a pseudo-NIC with its own MAC on a
    // parent link. The parent's `.network` references it via `MACVLAN=` below.
    for i in ifaces {
        if i.is_macvlan() {
            let name = netdev_name(&i.name);
            writes.push((name.clone(), macvlan_netdev_body(i)));
            keep.insert(name);
        }
    }

    // MACsec .netdev units (secret — the pre-shared key lives here → 0640). Each
    // is a Kind=macsec device on its parent NIC (roadmap C14).
    for i in ifaces {
        if i.is_macsec() {
            // The device inherits its parent NIC's MAC so its SCI is deterministic
            // (validation guarantees the parent is declared with an explicit `mac`).
            let parent_mac = i
                .parent
                .as_deref()
                .and_then(|p| ifaces.iter().find(|x| x.name == p))
                .and_then(|p| p.mac.as_deref())
                .unwrap_or("");
            let name = netdev_name(&i.name);
            writes.push((name.clone(), macsec_netdev_body(i, parent_mac)));
            secrets.insert(name.clone());
            keep.insert(name);
        }
    }

    // `.link` units that pin a NIC's name to its MAC (`hw-id`). These act when
    // the device appears, ahead of everything else here, which is why they are
    // networkd's job and not a command run afterwards.
    for i in ifaces {
        if let Some(mac) = &i.hw_id {
            let name = link_name(&i.name);
            writes.push((name.clone(), link_body(&i.name, mac)));
            keep.insert(name);
        }
    }

    let spb_ports = crate::spb_dataplane::forwarding_ports(appliance);
    let spb_isolated = crate::spb_isolation::ports(appliance);
    // C20: the captive portal's URI, announced in DHCP option 114 by the DHCP
    // server on the gated zone's own interface. Derived here, once, from the
    // same address the portal binds — a second derivation would eventually point
    // clients at an address the portal is not listening on.
    let portal_uri: Option<(String, String)> = crate::portal::resolve(appliance).map(|state| {
        (
            appliance.services.portal.zone.clone().unwrap_or_default(),
            format!("http://{}/", state.bind),
        )
    });

    // WireGuard .netdev units (secret — the private key lives here → 0640). The
    // crypto comes from the matching `[[vpn.wireguard]]` tunnel; validation
    // guarantees one exists for every `type = "wireguard"` interface.
    for i in ifaces {
        if i.is_wireguard() {
            let Some(tunnel) = wg_by_name.get(i.name.as_str()) else {
                continue;
            };
            let name = netdev_name(&i.name);
            writes.push((name.clone(), wireguard_netdev_body(&i.name, tunnel)));
            secrets.insert(name.clone());
            keep.insert(name);
        }
    }

    // Bridge / bond / dummy .netdev units (devices this box synthesises).
    //
    // `is_dummy()` and not `is_virtual_l2()`: the renderer below has always known
    // how to write `Kind=dummy`, but nothing ever asked it to, because the
    // predicate that decides who gets a `.netdev` is the same one that decides
    // who may enslave members — and a dummy enslaves nothing. So a dummy
    // interface validated, rendered a `.network` unit, and the device was never
    // created. Found by a VM check that needed a second link to route out of.
    for i in virtual_l2_netdev_ifaces(ifaces) {
        let name = netdev_name(&i.name);
        writes.push((name.clone(), virtual_l2_netdev_body(i)));
        keep.insert(name);
    }

    // Kernel tunnel .netdev units (GRE / IPIP / GRETAP point-to-point, roadmap C3).
    for i in ifaces {
        if i.is_tunnel() {
            let name = netdev_name(&i.name);
            writes.push((name.clone(), tunnel_netdev_body(i)));
            keep.insert(name);
        }
    }

    // .network units: anything with an address, a VLAN of its own, child VLANs,
    // a WireGuard link (which needs a `.network` to be brought up even when it
    // carries only AllowedIPs routes and no local address), a bridge/bond device,
    // or a member enslaved to one.
    let mut reloaded: Vec<String> = ifaces
        .iter()
        // Every declared link needs an explicit unit, including one from which
        // the last address/MTU/member setting was removed. Otherwise an image
        // default can take over instead of clearing the old desired state.
        .filter(|i| !i.is_pppoe())
        .map(|i| {
            let kids = children
                .get(i.name.as_str())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let mv_kids = macvlan_children
                .get(i.name.as_str())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let ms_kids = macsec_children
                .get(i.name.as_str())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            // Resolve this interface's bridge/bond membership (derived from the
            // owning device's `member` list) to the networkd directive.
            let master = master_of.get(i.name.as_str()).map(|(dev, is_bond)| {
                if *is_bond {
                    format!("Bond={dev}")
                } else {
                    format!("Bridge={dev}")
                }
            });
            let pd = i
                .pd_from
                .as_deref()
                .map(|up| (up, i.pd_subnet.unwrap_or(0)));
            // networkd would wait for an address the kernel does not make there.
            let ipv6 = Ip6Options {
                no_link_local: i.ipv6.no_link_local || without_ipv6.contains(&i.name),
                ..i.ipv6.clone()
            };
            let name = network_name(&i.name);
            let mut body = network_unit_body(
                &i.name,
                i.address.as_deref(),
                i.address6.as_deref(),
                kids,
                mv_kids,
                ms_kids,
                dhcp_server_view(appliance, i).as_ref(),
                i.router_advert.as_ref(),
                master.as_deref(),
                pd,
                crate::network_reconcile::effective_mtu(i, ifaces),
                i.mac.as_deref(),
                i.description.as_deref(),
                i.disabled,
                portal_uri
                    .as_ref()
                    .filter(|(zone, _)| Some(zone.as_str()) == i.zone.as_deref())
                    .map(|(_, uri)| uri.as_str()),
                &LinkTunables {
                    ip: Some(&i.ip),
                    ipv6: Some(&ipv6),
                    dhcp: Some(&i.dhcp),
                    dhcpv6: Some(&i.dhcpv6),
                    bridge_port: Some(&i.bridge_port),
                    bond_primary: bond_primaries.contains(i.name.as_str()),
                },
            );
            // Held down until the data plane has hooked the link: networkd
            // creates it, the agent attaches XDP/TC, puts the policy in force
            // and only then brings it up. Without the hold a new or recreated
            // link forwards unfiltered until the agent's next pass finds it.
            // HA-guarded links are held for the same reason. The HA guard
            // releases only those the data plane does not hold; a zoned one
            // comes up when the guard AND the firewall's hooks are both on it,
            // raised by the agent alone so neither can open it early.
            if !i.disabled
                && (held_until_attached(i)
                    || crate::ha::guarded_interfaces(appliance).contains(&i.name))
            {
                body.push_str("\n[Link]\nActivationPolicy=manual\n");
            }
            // A port of an 802.1aq bridge receives frames for other stations'
            // addresses (customer MACs, other bridges' B-MACs, SPBM group
            // addresses), which the NIC's own filter would drop.
            if spb_ports.contains(&i.name) {
                body.push_str("\n[Link]\nPromiscuous=yes\n");
            }
            // And has no presence of the bridge's own on it (spb_isolation).
            if spb_isolated.contains(&i.name) {
                body.push_str(crate::spb_isolation::NETWORK);
                if spb_held_down {
                    body.push_str("\n[Link]\nActivationPolicy=down\n");
                }
            }
            // 802.1Q port membership on a VLAN-aware bridge (appended as its own
            // [BridgeVLAN] section; empty for a non-filtering port).
            body.push_str(&bridge_vlan_body(&i.vlan_tagged, i.vlan_untagged));
            writes.push((name.clone(), body));
            keep.insert(name);
            i.name.clone()
        })
        .collect();

    let mut previous = BTreeMap::new();
    for entry in std::fs::read_dir(NETWORKD_RUNTIME_DIR)?.collect::<std::io::Result<Vec<_>>>()? {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(PREFIX)
            && (name.ends_with(".network") || name.ends_with(".netdev") || name.ends_with(".link"))
            && let Some(body) = system::read_owned_file(&entry.path())?
        {
            previous.insert(name, body);
        }
    }
    let desired: BTreeMap<String, String> = writes.iter().cloned().collect();
    let journal = Path::new("/run/sentinel/network-retire.json");
    let mut retire = crate::network_reconcile::retire(&previous, &desired);
    // WireGuard key/port/peer edits go onto the live device instead of
    // through retirement — see `network_reconcile::wireguard_updates`.
    let wireguard_updates = crate::network_reconcile::wireguard_updates(&previous, &desired);
    let observed = if mode == ApplyMode::Live {
        let observed = crate::network_reconcile::inventory()?;
        crate::network_reconcile::retire_drifted(&previous, ifaces, &observed, &mut retire);
        observed
    } else {
        BTreeMap::new()
    };
    let mut retry_network = false;
    if mode == ApplyMode::Live {
        retire.extend(crate::bond_hold::left_empty(appliance));
        if let Some(pending) = system::read_owned_file(journal)? {
            retry_network = true;
            retire.extend(
                serde_json::from_str::<std::collections::BTreeSet<String>>(&pending)
                    .context("reading pending network reconciliation")?,
            );
        }
        // Before networkd hears of a new bond, or makes one anew. And before anything is
        // recorded: a commit that is refused here leaves the bonds as they are.
        crate::bond_hold::before_links(configured, &retire, verify)?;
        if previous != desired || !retire.is_empty() {
            // Persist before changing files, so an interrupted/failed apply can
            // still retire the old kernel devices on an unchanged retry.
            system::install_file(journal, &serde_json::to_string(&retire)?)?;
        }
    }
    for name in previous.keys() {
        if !keep.contains(name) {
            system::remove_file(&Path::new(NETWORKD_RUNTIME_DIR).join(name))?;
        }
    }

    reloaded.retain(|name| {
        retry_network
            || retire.contains(name)
            || !Path::new("/sys/class/net").join(name).exists()
            || crate::network_reconcile::network_changed(name, &previous, &desired)
            || crate::network_reconcile::recreates_child(name, &desired, &retire)
            // Retiring a bridge/bond releases its unchanged members too.
            || master_of
                .get(name.as_str())
                .is_some_and(|(master, _)| retire.contains(*master))
            || (mode == ApplyMode::Live
                && ifaces
                    .iter()
                    .find(|iface| &iface.name == name)
                    .is_some_and(|iface| {
                        crate::network_reconcile::drifted(
                            iface,
                            ifaces,
                            master_of.get(name.as_str()).map(|(master, _)| *master),
                            &observed,
                        )
                    }))
    });

    // Write the wanted units. A WireGuard `.netdev` embeds the private key, so
    // it is installed 0640 root:systemd-network (readable by networkd, not by
    // ordinary users); everything else stays the default 0644.
    let write = |name: &String, body: &String| -> Result<()> {
        if previous.get(name) == Some(body) {
            return Ok(());
        }
        let path = Path::new(NETWORKD_RUNTIME_DIR).join(name);
        if !file_changed(&path, body) {
            if secrets.contains(name) {
                system::set_mode(&path, "0640")?;
            }
            return Ok(());
        }
        if secrets.contains(name) {
            system::install_secret_file(&path, body)
        } else {
            system::install_file(&path, body)
        }
    };
    for (name, body) in &writes {
        // A CR is a line break to systemd's parser, and a NUL ends the read:
        // neither may reach a unit, whatever produced it.
        crate::textcheck::reject_unsafe_text(&format!("networkd unit {name}"), body)?;
    }
    let master = |name: &str| {
        let master = master_of.get(name);
        master.map(|(master, _)| (*master).to_owned())
    };
    // At boot nothing is deleted, and `retire` has no meaning.
    let later = if mode == ApplyMode::Live {
        let units = writes.iter().map(|(name, _)| name.as_str());
        crate::network_reconcile::join_afterwards(units, master, &retire)
    } else {
        Default::default()
    };
    let (later, now): (Vec<_>, Vec<_>) = writes.iter().partition(|(name, _)| later.contains(name));
    for (name, body) in now {
        write(name, body)?;
    }

    // Live only: ask networkd to re-read the units. At boot we DON'T — networkd
    // reads them on its own start, and a `networkctl reload` here would D-Bus-
    // activate networkd out of order (sentinel-boot is Before networkd) and
    // deadlock the boot.
    if mode == ApplyMode::Live {
        // An unchanged rendered configuration is not proof the supervising
        // daemon is still running. start is idempotent and preserves leases.
        system::service_start("systemd-networkd.service")
            .context("ensuring network supervision is running")?;
        // networkd raises a member again that goes on by itself or into a bond;
        // with a zone, the data plane does.
        for name in crate::network_reconcile::leaving_a_bond(&observed, master, &retire) {
            system::ip_link(&["set", "dev", &name, "down"])
                .with_context(|| format!("setting {name} down before it leaves its bond"))?;
        }
        if !retire.is_empty() {
            // Forget removed definitions before deleting their devices, so
            // networkd cannot recreate a removed link using an old definition.
            system::networkctl_reload(&[])?;
            let index = |name: &String| crate::held_links::link_index(name);
            let indexes: Vec<u32> = retire.iter().filter_map(index).collect();
            for name in &retire {
                system::delete_virtual_link(name)?;
            }
            let known = Path::new(crate::network_reconcile::NETWORKD_LINKS);
            let late = !crate::network_reconcile::wait_until_forgotten(
                known,
                &indexes,
                LINK_CREATE_TIMEOUT,
            );
            handled_in_time(late, verify)?;
        }
        for (name, body) in later {
            write(name, body)?;
        }
        // Before a card that was in a bond is raised with an address of its own.
        crate::bond_hold::links_released(configured, verify)?;
        // Reconfigure parents before their child links (including QinQ).
        reloaded.sort_by_key(|name| {
            let mut depth = 0;
            let mut parent = ifaces
                .iter()
                .find(|i| &i.name == name)
                .and_then(|i| i.parent.as_deref());
            while let Some(p) = parent {
                depth += 1;
                if depth > ifaces.len() {
                    break;
                }
                parent = ifaces
                    .iter()
                    .find(|i| i.name == p)
                    .and_then(|i| i.parent.as_deref());
            }
            depth
        });
        let exists = |name: &str| Path::new("/sys/class/net").join(name).exists();
        // Not yet built: their unit runs after this reload (`apply_box_services`)
        // and networkd configures each from its `.network` as it appears. A
        // commit checks they came, once their unit has run (`apply`).
        let scripted = unbuilt_scripted_links(&reloaded, ifaces, exists);
        reloaded.retain(|name| !scripted.contains(name));
        let absent = absent_kernel_links(&reloaded, ifaces, &desired, exists);
        for name in &absent {
            eprintln!(
                "warning: interface {name:?} is not present on this system; its configuration \
                 is in place and applies when the device appears"
            );
        }
        reloaded.retain(|name| !absent.contains(name));
        if retry_network || previous != desired || !reloaded.is_empty() || !retire.is_empty() {
            system::networkctl_reload(&reloaded).context("applying live network configuration")?;
        }
        for name in wireguard_updates
            .iter()
            .filter(|name| !retire.contains(*name))
            .filter(|name| Path::new("/sys/class/net").join(name).exists())
        {
            // The unit files already say the new thing, so a retry would see
            // nothing left to update: a device that refused the sync is
            // replaced instead, which converges the slow way rather than not
            // at all.
            if let Err(e) = sync_wireguard(appliance, name) {
                eprintln!("warning: updating {name} in place failed ({e:#}); recreating it");
                system::delete_virtual_link(name)?;
                system::networkctl_reload(std::slice::from_ref(name))
                    .with_context(|| format!("recreating {name}"))?;
            }
        }
        release_links(&crate::network_reconcile::released_links(
            &previous, &desired,
        ))?;
        remove_foreign_addresses(appliance)?;
        system::remove_file(journal)?;
    }

    // DNS: resolved is the box's own forwarder (`[services.dns] upstream`),
    // dnsmasq is the LAN resolver (`serve-on` + host-overrides + blocklists).
    // Both track `[services.dns]` and (in Live mode) restart only when changed.
    apply_resolved(appliance, mode)?;
    apply_dnsmasq(appliance, mode)?;
    // The NTP server (chrony) likewise — its confdir drop-in tracks
    // `[services.ntp]`, and chrony is restarted only when that changed.
    apply_chrony(appliance, mode)?;
    // PKI (roadmap C19): the ACME descriptor renders in both modes; CA/leaf key
    // material is minted on a live commit only (idempotent, link-independent).
    crate::pki::apply(appliance, mode)?;
    // Time-based firewall rules (roadmap C15): (re)create or remove the dynamic
    // timer that re-applies the config at each scheduled rule's window boundaries.
    apply_fwsched(appliance, mode)?;
    apply_fwdomain(appliance, mode)?;
    apply_identity_timer(appliance, mode)?;
    // Alert notifications (roadmap C23): the OnFailure drop-ins on the units whose
    // failure means the appliance stopped working, plus the alert-mail config.
    apply_alerts(appliance, mode)?;
    // SSH management access (roadmap C21): the persistent authorized_keys + the
    // Port/ListenAddress drop-in; sshd (re)started only in Live mode.
    apply_ssh(appliance, mode)?;
    apply_console(appliance, mode)?;
    apply_locale(appliance, mode)?;
    apply_metrics(appliance, mode)?;
    apply_dnsproxy(appliance, mode)?;
    apply_policy_routes(appliance, mode)?;
    // HA config sync (roadmap C21): the receiving side — retire a shared machine token + start
    // the API when a secret is set. The sending side (push) is driven from commit.
    apply_agent_iface(appliance, mode)?;
    apply_configsync(appliance, mode)?;
    crate::ha::apply_witness(appliance, mode == ApplyMode::Live)?;
    Ok(())
}

/// The links among `reloaded` that are missing and that nothing here creates:
/// a NIC, radio or modem the kernel provides, which has been unplugged, moved to
/// another network namespace or renamed.
///
/// `networkctl_reload` waits for each link it reconfigures to exist, because a
/// device networkd creates from a `.netdev` (a VLAN, a bridge, a tunnel) appears
/// asynchronously and a commit must not report success over one that never
/// came. A kernel-provided link is different: no amount of waiting creates it,
/// and refusing the commit over it — and then the rollback to the last-good
/// config, which declares it too — would leave every other change on the box
/// unappliable until the hardware came back. Its unit is written either way, so
/// networkd configures it (held, if it is zoned) when the device appears.
fn absent_kernel_links(
    reloaded: &[String],
    ifaces: &[Interface],
    desired: &BTreeMap<String, String>,
    exists: impl Fn(&str) -> bool,
) -> Vec<String> {
    reloaded
        .iter()
        .filter(|name| !exists(name))
        .filter(|name| !desired.contains_key(&netdev_name(name)))
        .filter(|name| {
            ifaces
                .iter()
                .find(|i| &i.name == *name)
                .is_some_and(|i| !(i.is_vlan() || i.is_l2tpv3() || i.is_vti() || i.is_pppoe()))
        })
        .cloned()
        .collect()
}

/// Links among `reloaded` that do not exist yet and that a Sentinel unit builds
/// imperatively rather than networkd: the L2TPv3 pseudowires (`sentinel-l2tp`,
/// since networkd has no L2TPv3 netdev). That unit runs in the link runtime
/// stage, after networkd has been reloaded, so waiting for such a link inside the
/// reload waits for something that cannot happen yet and fails every commit
/// that adds one.
fn unbuilt_scripted_links(
    reloaded: &[String],
    ifaces: &[Interface],
    exists: impl Fn(&str) -> bool,
) -> Vec<String> {
    reloaded
        .iter()
        .filter(|name| !exists(name))
        .filter(|name| ifaces.iter().any(|i| &i.name == *name && i.is_l2tpv3()))
        .cloned()
        .collect()
}

/// The script-built links (see [`unbuilt_scripted_links`]) this configuration
/// asks for that did not appear once their unit ran. A commit does not report
/// success over a pseudowire that was never created.
fn missing_scripted_links(appliance: &Appliance, exists: impl Fn(&str) -> bool) -> Vec<String> {
    appliance
        .interfaces
        .iter()
        .filter(|i| i.is_l2tpv3() && !i.disabled)
        .filter(|i| i.local.is_some() && i.remote.is_some() && i.tunnel_key.is_some())
        .map(|i| i.name.clone())
        .filter(|name| !exists(name))
        .collect()
}

/// Empty and take down physical links this configuration stopped declaring (see
/// [`crate::network_reconcile::released_links`]). Link-local addresses stay: they
/// route nothing, and a link that comes back keeps its neighbours' caches sane.
fn release_links(names: &std::collections::BTreeSet<String>) -> Result<()> {
    for name in names {
        if !Path::new("/sys/class/net").join(name).exists() {
            continue;
        }
        system::ip_addr(&["flush", "dev", name, "scope", "global"])
            .with_context(|| format!("removing the addresses of released link {name}"))?;
        system::ip_link(&["set", "dev", name, "down"])
            .with_context(|| format!("taking released link {name} down"))?;
    }
    Ok(())
}

/// Delete static addresses the configuration does not put on a declared link
/// (see [`crate::network_reconcile::foreign_addresses`]).
///
/// Read after networkd has applied this commit, so an address it is replacing
/// in the same pass is not mistaken for an intruder. Each deletion is
/// best-effort: networkd may remove an address it owned between the read and
/// the delete, and that race ends where it should.
fn remove_foreign_addresses(appliance: &Appliance) -> Result<()> {
    let observed = crate::network_reconcile::inventory()?;
    for iface in &appliance.interfaces {
        let virtual_addresses: Vec<std::net::IpAddr> = appliance
            .protocols
            .vrrp
            .iter()
            .filter(|v| v.address_interface.as_deref().unwrap_or(&v.interface) == iface.name)
            .flat_map(|v| v.virtual_address.iter())
            .filter_map(|a| a.split('/').next()?.parse().ok())
            .collect();
        for (address, prefix) in
            crate::network_reconcile::foreign_addresses(iface, &observed, &virtual_addresses)
        {
            let cidr = format!("{address}/{prefix}");
            eprintln!(
                "{}: removing address {cidr} the configuration does not set",
                iface.name
            );
            if let Err(e) = system::ip_addr(&["del", &cidr, "dev", &iface.name]) {
                eprintln!("warning: removing {cidr} from {}: {e:#}", iface.name);
            }
        }
    }
    Ok(())
}

/// Live runtime state that only exists once networkd has brought the links up:
/// the PPPoE sessions (pppd needs the parent NIC up), the tc egress qdiscs (QoS),
/// the Multi-WAN policy routes/tables, and the IPsec SAs loaded into charon. None
/// of it survives a reboot — the kernel comes up with a bare qdisc, no policy
/// routes and an empty charon — and none of it can be applied before its target
/// links exist (and starting a session/daemon from the early, Before-networkd
/// `sentinel-boot` would deadlock the boot). So `commit` runs it inline (the links
/// are already up), while at boot the dedicated `sentinel-boot-late` unit (ordered
/// after systemd-networkd) re-applies it.
pub fn apply_link_runtime(appliance: &Appliance) -> Result<()> {
    // First: rules with a schedule do not depend on anything below.
    start_rendered_timers();
    // PPPoE clients (pppd peer options + secrets + the MSS-clamp ruleset). This
    // *starts* the `sentinel-pppoe@` sessions, so it belongs after networkd (the
    // pppd discovery needs the parent NIC up) and out of the early sentinel-boot:
    // that unit is ordered Before networkd, and starting a session there — the
    // pppoe unit is After sentinel-boot — would deadlock the boot. The parent
    // NIC's own `.network` unit is still written by apply_persistent above.
    apply_pppoe(appliance)?;
    // Egress traffic shaping (tc qdiscs) — applied directly, after the links are
    // (re)configured so the target devices exist.
    apply_qos(appliance)?;
    // After QoS, because both touch `tc` on the same devices and mirroring adds
    // a qdisc the shaper must not have just replaced out from under it.
    apply_mirror(appliance)?;
    if appliance.system.ha.is_some()
        || system::owned_file_exists(Path::new("/sys/fs/bpf/velstra-ha/deadline"))?
    {
        system::ha_guard(Path::new("/run/sentinel/velstra.toml"))?;
    }
    // Per-NIC offload switches — after the links are up, since ethtool needs the
    // device. A NIC that refuses a feature is a warning, not a failed commit:
    // offload support is a property of the driver, and a configuration that
    // names one this card lacks must not take the firewall's policy down with
    // it.
    apply_offload(appliance)?;
    crate::vlan_tags::report(appliance);
    // Kernel parameters (`[system.sysctl]`) — after the links exist, because a
    // per-interface parameter needs its interface.
    apply_sysctl(appliance)?;
    crate::carriers::apply(appliance)?;
    // Multi-WAN failover daemon (roadmap C6) — rendered + (re)started last, after
    // the uplinks it steers are addressed/up.
    apply_multiwan(appliance)?;
    // IPsec tunnels (roadmap C2) — rendered swanctl config loaded into charon,
    // after the underlay uplinks the tunnels ride on are up.
    crate::ipsec::apply(appliance)?;
    // OpenConnect road-warrior VPN (roadmap C17) — rendered ocserv.conf + 0600
    // ocpasswd, then the ocserv unit (re)started, after the WAN the server binds
    // is up and after the PKI leaf it serves was minted by apply_persistent.
    crate::openconnect::apply(appliance)?;
    // The radios. After the links exist, because hostapd binds an interface the
    // kernel has to have already.
    crate::wireless::apply(appliance)?;
    // The cellular uplinks, last: the modem's net device only exists once
    // ModemManager has probed it, and its address comes from DHCP like any
    // other uplink's.
    crate::wwan::apply(appliance)?;
    // ACME before the proxy that may terminate with its certificate: a proxy
    // refusal (an emptied certificate, say) must not keep the run that
    // re-installs it, or the renewal timer only this starts, from happening.
    crate::acme::apply(appliance)?;
    // L7 reverse proxy / load balancer (roadmap C22) — rendered haproxy.cfg +
    // per-frontend TLS bundles, then the haproxy unit (re)started, after the WAN
    // it binds is up and after the PKI leaf it terminates with was minted by
    // apply_persistent.
    crate::proxy::apply(appliance)?;
    // Intrusion detection (roadmap C11) — Suricata on the watched links. After
    // networkd, since AF_PACKET needs the interface to exist before it can bind.
    crate::ids::apply(appliance)?;
    crate::relay::apply(appliance)?;
    // Box services (roadmap C18) — LLDP/SNMP/mDNS/dyndns/DHCP-relay, each a
    // Sentinel-owned daemon (re)started after networkd so the link-scoped ones
    // (LLDP/mDNS/relay) see their interfaces up.
    apply_box_services(appliance)?;
    crate::fleet::reconcile(appliance, ApplyMode::Live)?;
    crate::fabric::reconcile(appliance, ApplyMode::Live)?;
    // NAT64 + DNS64 (roadmap C10) — tayga's tun/routes need the up links, and the
    // DNS64 unbound binds the serving interface's address, so reconcile them here
    // (after networkd) too.
    apply_nat64(appliance)?;
    Ok(())
}

/// Whether to go on when networkd is `late` with the deletion of links. A commit
/// ends here: a link made anew could come without its members, and nothing after
/// this would tell. Going back does not stop half way.
fn handled_in_time(late: bool, verify: Verify) -> Result<()> {
    const WHY: &str = "networkd did not handle the deletion of links in time";
    anyhow::ensure!(!late || verify == Verify::Restore, WHY);
    if late {
        eprintln!("warning: {WHY}");
    }
    Ok(())
}

/// What an apply is for, which decides how it takes a held link the data plane
/// could not raise (see [`judge_links`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verify {
    /// A commit moving the box to a new configuration.
    Forward,
    /// A rollback or recovery putting back a configuration the box ran before.
    Restore,
}

/// Apply the full network config to the running system: the persistent render
/// (networkd units + co-services) followed by the link-dependent runtime state.
/// Used by `commit`, where the links are already up so both phases run back to
/// back. The boot path splits them across two units (see [`apply_persistent`]
/// and [`apply_link_runtime`]) so the runtime state lands after networkd.
/// `verify` says whether this moves the box forward or puts a previous
/// configuration back.
pub fn apply(appliance: &Appliance, verify: Verify) -> Result<()> {
    if let Err(error) = apply_persistent(appliance, ApplyMode::Live, verify) {
        // Going back does not stop half way: a bond that cannot be closed is made
        // without its members, and everything else is as it was.
        let goes_on = |open: &crate::bond_hold::NotClosed| {
            verify == Verify::Restore || crate::bond_hold::are_empty(open)
        };
        match error.downcast_ref::<crate::bond_hold::NotClosed>() {
            Some(open) if goes_on(open) => apply_persistent(
                &crate::bond_hold::emptied(appliance, open),
                ApplyMode::Live,
                // For the bonds: go on although the table does not load.
                Verify::Restore,
            )?,
            _ => return Err(error),
        }
    }
    apply_link_runtime(appliance)?;
    let missing = missing_scripted_links(appliance, |name| {
        system::wait_for_link(name, LINK_CREATE_TIMEOUT)
    });
    anyhow::ensure!(
        missing.is_empty(),
        "network interface {} was not created",
        missing.join(", ")
    );
    if needs_data_plane_verify(appliance, |name| {
        Path::new("/sys/class/net").join(name).exists()
    }) {
        system::service_start(AGENT_UNIT).context("starting the data plane")?;
        let reply = crate::velstra::query("reconcile-links")
            .context("verifying packet hooks after network reconciliation")?;
        let found = look_at_hooks(appliance);
        let generic = found.as_ref().map_or(Vec::new(), |f| f.generic.clone());
        judge_links(&reply, found, verify, |name| {
            let link = appliance.interfaces.iter().find(|i| i.name == name);
            link.is_some_and(crate::hook_wait::has_own_program)
        })?;
        let refused = crate::bond_zones::refusals_after_apply(appliance, &generic);
        judge_bonds(&refused, verify)?;
    }
    start_api_live(appliance);
    Ok(())
}

/// Look at every zoned link, at the members of the bonds with a zone, and at the
/// ports of the bridges that have no zone of their own.
fn look_at_hooks(appliance: &Appliance) -> Result<crate::hook_wait::Findings> {
    let zoned = || {
        let enabled = appliance.interfaces.iter().filter(|i| !i.disabled);
        enabled.filter(|i| i.zone.is_some())
    };
    let mut links: Vec<&str> = zoned().map(|i| i.name.as_str()).collect();
    let ports = |upper: &Interface| -> Vec<String> {
        let own_zone = |port: &str| upper.is_bridge() && links.contains(&port);
        let ports = upper.members.iter().filter(|port| !own_zone(port));
        ports.map(|port| format!("{port}={}", upper.name)).collect()
    };
    let bridges = appliance.interfaces.iter().filter(|i| i.is_bridge());
    let members: Vec<String> = zoned()
        .filter(|i| i.is_bond())
        .chain(bridges.filter(|i| !i.disabled))
        .flat_map(ports)
        .collect();
    // Of the links of sessions, those that exist.
    let servers = crate::session_links::filtered(appliance);
    let sessions: Vec<String> = servers
        .iter()
        .flat_map(|server| server.links(appliance))
        .filter(|name| Path::new("/sys/class/net").join(name).exists())
        .collect();
    links.extend(sessions.iter().map(String::as_str));
    crate::hook_wait::look(&links, &members)
}

/// How long a commit waits for a link something else creates asynchronously.
const LINK_CREATE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Whether a commit must hear from the data plane that it hooked the zoned
/// links: whenever any enabled, zoned link exists on the box.
///
/// When none does — every zoned link is a NIC that is unplugged, moved to
/// another namespace or not there at all — there is nothing to hook and
/// nothing that can forward, and the agent, which needs its uplink, cannot
/// start to say so. The apply has already warned that the data plane is not
/// filtering (`apply_agent_iface`); demanding an answer from an agent that
/// cannot run would turn that warning into a refused commit, and the rollback
/// to a configuration naming the same NIC would fail the same way. A zoned
/// link that does exist is still held down until hooked, and still verified.
fn needs_data_plane_verify(appliance: &Appliance, exists: impl Fn(&str) -> bool) -> bool {
    appliance
        .interfaces
        .iter()
        .any(|i| i.zone.is_some() && !i.disabled && exists(&i.name))
}

/// The part of [`judge_links`] for the links that are up.
fn judge_open_links(found: Result<crate::hook_wait::Findings>, verify: Verify) -> Result<()> {
    let found = match found.context("looking whether the firewall is active on the links") {
        Ok(found) => found,
        Err(error) if verify == Verify::Restore => {
            eprintln!("warning: restored, but {error:#}");
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    for (link, warning) in &found.warnings {
        eprintln!("warning: {link}: {warning}");
    }
    if let Some(why) = &found.not_ready {
        if verify == Verify::Restore {
            eprintln!("warning: restored, but the firewall does not say that it is ready ({why})");
            return Ok(());
        }
        anyhow::bail!(
            "the firewall does not say that it is ready ({why}), so nobody knows whether it is \
             active on every link with a zone. Check: systemctl status velstra"
        );
    }
    if found.open.is_empty() {
        return Ok(());
    }
    let open: Vec<String> = (found.open.iter())
        .map(|(link, why)| format!("{link}: {why}"))
        .collect();
    let open = open.join("; ");
    if verify == Verify::Restore {
        eprintln!("warning: restored, but the firewall is not active on a link that is up. {open}");
        return Ok(());
    }
    anyhow::bail!(
        "the firewall is not active on a link that is up. {open}. Fix the cause, or disable the \
         link or remove its zone to commit without it"
    )
}

/// Judge the VLANs whose zone the firewall cannot enforce, because it does not
/// run in the driver of the bond below them. A restore names them and goes on.
fn judge_bonds(refused: &[String], verify: Verify) -> Result<()> {
    if verify == Verify::Restore {
        for refusal in refused {
            eprintln!("warning: restored, but {refusal}");
        }
        return Ok(());
    }
    anyhow::ensure!(refused.is_empty(), "{}", refused.join("; "));
    Ok(())
}

/// Judge how the zoned links stand after an apply: the agent's `reconcile-links`
/// answer for the links that are down, `found` for those that are up.
///
/// A held link still down (`held-down: <link>…`) is dark, not open: it stays
/// down rather than forward unfiltered, whatever is decided here. A commit
/// moving forward fails on it, so nobody is told "applied" over a segment that
/// went dark — and the way out is named, because disabling the link or taking
/// its zone away makes the commit succeed without it.
///
/// A restore does not. It exists to get back to a configuration that worked,
/// and the link that will not come up is a property of the NIC or the
/// datapath, not of either document: refusing the restore would not raise the
/// link, it would only leave the box on the configuration being abandoned and,
/// after the recovery timer's bounded attempts, refuse every write until
/// somebody accepts that state by hand. So it reports the dark links (and the
/// link watch keeps alerting on them) and succeeds. Anything else the agent
/// says — a reconcile that itself failed, an agent that does not answer — is
/// a failed apply either way.
///
/// A link that is `late` (a radio, a modem) may be down for reasons of its own:
/// switched off by hand, no SIM, its program just starting. It is named, and
/// fails nothing.
///
/// A link that is up without its hooks is open, whatever kind it is, and that
/// fails a commit. A restore names it and goes on, for the reason above.
fn judge_links(
    reply: &str,
    found: Result<crate::hook_wait::Findings>,
    verify: Verify,
    late: impl Fn(&str) -> bool,
) -> Result<()> {
    let reply = reply.trim();
    let links = match reply.strip_prefix("held-down:") {
        Some(links) => links,
        None if reply == "ok" => "",
        None => anyhow::bail!("data-plane interface reconciliation: {reply}"),
    };
    judge_open_links(found, verify)?;
    let (late, links): (Vec<_>, Vec<_>) = links.split_whitespace().partition(|name| late(name));
    if !late.is_empty() {
        eprintln!(
            "warning: {} is down for now; it comes up once its radio or modem is ready and the \
             firewall is active on it (`show interfaces`)",
            late.join(", ")
        );
    }
    if links.is_empty() {
        return Ok(());
    }
    let links = links.join(", ");
    match verify {
        Verify::Forward => anyhow::bail!(
            "{links} held down: the data plane could not hook them, so they stay \
             dark rather than forward unfiltered. Fix the cause (`show interfaces`, \
             the velstra journal), or disable the interface or remove its zone to \
             commit without it"
        ),
        Verify::Restore => {
            eprintln!(
                "warning: restored, but {links} stay held down: the data plane could \
                 not hook them (`show interfaces`, the velstra journal)"
            );
            Ok(())
        }
    }
}

/// Apply each interface's offload switches with `ethtool -K`, and its hardware
/// settings with `-s`/`-G`/`-C`.
///
/// Every one of these is best-effort on purpose. A NIC that does not implement
/// ring resizing, or refuses a coalescing value, or has no notion of a forced
/// speed — a virtio device has none of the three — must not take a whole
/// configuration down with it. Each failure warns and names the setting; the rest
/// still apply.
fn apply_offload(appliance: &Appliance) -> Result<()> {
    for i in &appliance.interfaces {
        for (feature, on) in &i.offload {
            if let Err(e) = system::ethtool_offload(&i.name, feature, *on) {
                eprintln!(
                    "warning: setting offload {feature} on {} failed: {e}",
                    i.name
                );
            }
        }
        let e = &i.ethernet;
        if let (Some(speed), Some(duplex)) = (e.speed, e.duplex.as_deref())
            && let Err(err) = system::ethtool_link(&i.name, speed, duplex)
        {
            eprintln!(
                "warning: forcing {speed}/{duplex} on {} failed: {err}",
                i.name
            );
        }
        if (e.rx_ring.is_some() || e.tx_ring.is_some())
            && let Err(err) = system::ethtool_ring(&i.name, e.rx_ring, e.tx_ring)
        {
            eprintln!("warning: resizing rings on {} failed: {err}", i.name);
        }
        let coalesce = coalesce_params(e);
        if !coalesce.is_empty()
            && let Err(err) = system::ethtool_coalesce(&i.name, &coalesce)
        {
            eprintln!("warning: setting coalescing on {} failed: {err}", i.name);
        }
    }
    Ok(())
}

/// The `ethtool -C` arguments implied by an interface's `[interface.ethernet]`,
/// in a fixed order so a re-apply is byte-identical.
fn coalesce_params(e: &crate::config::Ethernet) -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, String)> = Vec::new();
    if let Some(n) = e.rx_usecs {
        out.push(("rx-usecs", n.to_string()));
    }
    if let Some(n) = e.tx_usecs {
        out.push(("tx-usecs", n.to_string()));
    }
    // Written only when switched on: `off` is the kernel default, and asserting
    // it would fight a driver that has no adaptive mode to switch off.
    if e.adaptive_rx {
        out.push(("adaptive-rx", "on".into()));
    }
    if e.adaptive_tx {
        out.push(("adaptive-tx", "on".into()));
    }
    out
}

/// Where the kernel parameters from `[system.sysctl]` are written.
const SYSCTL_DROPIN: &str = "/run/sysctl.d/70-sentinel.conf";
/// The priority band the appliance owns for policy-routing rules. Reconciling
/// only this band is what lets an operator (or another tool) keep rules of their
/// own in the same table without this one deleting them.
pub const PBR_PRIORITY_BASE: u32 = 10_000;
const PBR_PRIORITY_END: u32 = 19_999;

/// The serial-getty drop-in directory. One `serial-getty@<tty>.service.d` per
/// configured console — the unit itself is what systemd already ships.
const CONSOLE_DROPIN_DIR: &str = "/run/systemd/system";

/// Write the configured kernel parameters and apply them.
///
/// A drop-in *and* an immediate apply: the file is what makes the setting
/// survive a reboot, the apply is what makes `commit` mean now. Failing to set
/// one is a warning rather than a failed commit — a parameter this kernel does
/// not have must not take the whole configuration down with it, and the file
/// stays so a kernel that does have it picks it up next boot.
fn apply_sysctl(appliance: &Appliance) -> Result<()> {
    let params = routing_sysctls(appliance);
    let per_link = link_sysctls(appliance);
    let mut body =
        String::from("# Written by sentinel from [system.sysctl] and per-interface settings.\n");
    for (key, value) in &params {
        // `key = value` lines: a line break in either, or a space or `=` in the
        // name, is a second parameter (CTRL-29).
        crate::fieldcheck::sysctl_key(key)?;
        reject_unsafe("system sysctl value", value, &[])?;
        body.push_str(&format!("{key} = {value}\n"));
    }
    for (dir, iface, knob, value) in &per_link {
        body.push_str(&format!(
            "{} = {value}\n",
            system::sysctl_iface_key(dir, iface, knob)
        ));
    }
    system::ensure_dir(Path::new("/run/sysctl.d"))?;
    system::install_file(Path::new(SYSCTL_DROPIN), &body)?;
    for (key, value) in &params {
        if matches!(
            key.as_str(),
            "net.ipv4.ip_forward" | "net.ipv6.conf.all.forwarding"
        ) {
            system::sysctl_write(key, value)
                .with_context(|| format!("applying routing parameter {key}"))?;
            continue;
        }
        if let Err(e) = system::sysctl_write(key, value) {
            eprintln!("warning: setting {key} failed (applies on next boot): {e}");
        }
    }
    for (dir, iface, knob, value) in &per_link {
        if let Err(e) = system::sysctl_write_iface(dir, iface, knob, value) {
            eprintln!(
                "warning: setting {dir}.{iface}.{knob} failed (applies at next link-up): {e}"
            );
        }
    }
    Ok(())
}

/// Per-link IPv6Forwarding alone does not enable Linux's ip6_forward path.
/// Keep both global routing gates in the desired state too. Explicit system
/// parameters may disable routing; removing that override restores the defaults.
fn routing_sysctls(appliance: &Appliance) -> BTreeMap<String, String> {
    let mut params = BTreeMap::from([
        ("net.ipv4.ip_forward".into(), "1".into()),
        ("net.ipv6.conf.all.forwarding".into(), "1".into()),
    ]);
    params.extend(appliance.system.sysctl.clone());
    params
}

/// The per-interface kernel parameters implied by `[interface.ip]` and
/// `[interface.ipv6]`, as `(directory, interface, knob, value)`.
///
/// These are the ones systemd-networkd has no directive for — the ARP switches
/// and the neighbour timer. The rest of both blocks is rendered into the
/// `.network` unit, where it belongs; splitting on "does networkd express it"
/// rather than on "is it IPv4" keeps each setting in the one place that owns it,
/// instead of having networkd and a sysctl file quietly disagree.
pub(crate) fn link_sysctls(
    appliance: &Appliance,
) -> Vec<(&'static str, String, &'static str, String)> {
    let mut out = Vec::new();
    let disabled = |key: &str| {
        appliance
            .system
            .sysctl
            .get(key)
            .and_then(|s| s.parse::<u32>().ok())
            == Some(0)
    };
    let ipv4_off = disabled("net.ipv4.ip_forward");
    let ipv6_off = disabled("net.ipv6.conf.all.forwarding");
    let spb = crate::spb_isolation::ports(appliance);
    for i in &appliance.interfaces {
        let p = &i.ip;
        let name = &i.name;
        // An SPB port gets its own set and nothing the interface blocks say:
        // commit refuses every layer-3 setting on it anyway.
        if spb.contains(name) {
            for (dir, knob, value) in crate::spb_isolation::SYSCTLS {
                out.push((*dir, name.clone(), *knob, (*value).to_string()));
            }
            continue;
        }
        // Changing either global routing gate can reset per-link settings.
        // Reassert the same desired values networkd renders after that change,
        // including on an otherwise unchanged commit that heals kernel drift.
        out.push((
            "net.ipv4.conf",
            name.clone(),
            "forwarding",
            if ipv4_off || i.disabled || p.disable_forwarding {
                "0"
            } else {
                "1"
            }
            .into(),
        ));
        out.push((
            "net.ipv6.conf",
            name.clone(),
            "forwarding",
            if ipv6_off || i.disabled || i.ipv6.disable_forwarding {
                "0"
            } else {
                "1"
            }
            .into(),
        ));
        for (on, knob) in [
            (p.arp_filter, "arp_filter"),
            (p.arp_accept, "arp_accept"),
            (p.directed_broadcast, "bc_forwarding"),
        ] {
            if on {
                out.push(("net.ipv4.conf", name.clone(), knob, "1".to_string()));
            }
        }
        // `arp_announce`/`arp_ignore` are levels, not switches. The configuration
        // offers the useful level rather than the number: 2 ("use an address on
        // the target's subnet") and 1 ("only answer for this link") are what the
        // multi-homed case wants, and the intermediate levels exist mostly to
        // describe the kernel's own history.
        if p.arp_announce {
            out.push(("net.ipv4.conf", name.clone(), "arp_announce", "2".into()));
        }
        if p.arp_ignore {
            out.push(("net.ipv4.conf", name.clone(), "arp_ignore", "1".into()));
        }
        // The neighbour timer is in milliseconds under `neigh`, not `conf`.
        if let Some(secs) = p.arp_cache_timeout {
            out.push((
                "net.ipv4.neigh",
                name.clone(),
                "base_reachable_time_ms",
                (u64::from(secs) * 1000).to_string(),
            ));
        }
        if let Some(n) = i.ipv6.accept_dad {
            out.push(("net.ipv6.conf", name.clone(), "accept_dad", n.to_string()));
        }
    }
    out
}

/// One policy rule as the arguments `ip rule` wants, in the order it wants them.
/// Selectors first, then where a match is sent. Returns `None` for a rule that
/// is switched off.
fn pbr_args(r: &crate::config::PolicyRoute, priority: u32) -> Option<Vec<String>> {
    if r.disabled {
        return None;
    }
    let mut a: Vec<String> = vec!["priority".into(), priority.to_string()];
    if let Some(v) = &r.source {
        a.push("from".into());
        a.push(v.clone());
    }
    if let Some(v) = &r.destination {
        a.push("to".into());
        a.push(v.clone());
    }
    if let Some(v) = &r.interface {
        a.push("iif".into());
        a.push(v.clone());
    }
    if let Some(v) = &r.proto {
        a.push("ipproto".into());
        a.push(v.clone());
    }
    if let Some(v) = &r.source_port {
        a.push("sport".into());
        a.push(v.clone());
    }
    if let Some(v) = &r.destination_port {
        a.push("dport".into());
        a.push(v.clone());
    }
    // `ip rule` needs a family, and there is no "both": a rule with no address
    // selector is installed for each family separately by the caller.
    a.push("lookup".into());
    a.push(r.table.to_string());
    Some(a)
}

/// Which family a rule is about. A selector names it; without one the rule
/// applies to both, and the caller installs it twice.
fn pbr_families(r: &crate::config::PolicyRoute) -> Vec<&'static str> {
    let names_v6 = |v: &Option<String>| v.as_deref().is_some_and(|x| x.contains(':'));
    if names_v6(&r.source) || names_v6(&r.destination) {
        vec!["-6"]
    } else if r.source.is_some() || r.destination.is_some() {
        vec!["-4"]
    } else {
        vec!["-4", "-6"]
    }
}

/// Reconcile the kernel's routing-policy rules to the configuration.
///
/// Ordinary routing asks where a packet is going. These rules ask the other
/// questions — where it came from, over which link, to which port — and send the
/// answer to a different table. Only the appliance's own priority band is
/// touched: a rule somebody else put in the table stays.
fn apply_policy_routes(appliance: &Appliance, mode: ApplyMode) -> Result<()> {
    if mode != ApplyMode::Live {
        return Ok(());
    }
    // Tear our band down first. Deleting by priority is exact and does not
    // depend on reconstructing the selectors of a rule that has since changed.
    if let Ok(listing) = system::ip_rule_list() {
        for line in listing.lines() {
            let Some((prio, _)) = line.split_once(':') else {
                continue;
            };
            let Ok(p) = prio.trim().parse::<u32>() else {
                continue;
            };
            if !(PBR_PRIORITY_BASE..=PBR_PRIORITY_END).contains(&p) {
                continue;
            }
            let family = if line.contains("from all") && !line.contains('.') {
                "-6"
            } else {
                "-4"
            };
            let _ = system::ip_rule(&[family, "del", "priority", &p.to_string()]);
            // The same priority can hold one rule per family.
            let other = if family == "-4" { "-6" } else { "-4" };
            let _ = system::ip_rule(&[other, "del", "priority", &p.to_string()]);
        }
    }
    for (i, r) in appliance.policy.routes.iter().enumerate() {
        let priority = r
            .priority
            .unwrap_or(PBR_PRIORITY_BASE + i as u32)
            .clamp(PBR_PRIORITY_BASE, PBR_PRIORITY_END);
        let Some(args) = pbr_args(r, priority) else {
            continue;
        };
        for family in pbr_families(r) {
            let mut all: Vec<&str> = vec![family, "add"];
            all.extend(args.iter().map(String::as_str));
            if let Err(e) = system::ip_rule(&all) {
                eprintln!("warning: installing policy route {:?} failed: {e}", r.name);
            }
        }
    }
    Ok(())
}

/// The serial console: a getty on the named tty at the named speed.
///
/// This is the port somebody reaches for when the network this box manages is
/// the thing that is broken, so getting the baud rate wrong is not a cosmetic
/// fault — it is the difference between a login prompt and a screen of noise.
/// Rendered as a drop-in that overrides the unit's `ExecStart`, because the baud
/// rate is an argument to agetty rather than a setting it reads.
/// Where the console keymap and the locale are written for the next boot.
///
/// A drop-in *and* a live apply, the pair every other setting here uses: the
/// file is what survives a reboot, the apply is what makes `commit` mean now.
const VCONSOLE_CONF: &str = "/run/systemd/vconsole.conf";
const LOCALE_CONF: &str = "/run/systemd/locale.conf";

/// Apply the console keyboard, the locale and the timezone.
///
/// Best-effort on each: a keymap this image does not ship, or a `timedatectl`
/// that refuses, must not take a whole commit down — the firewall rules in the
/// same commit matter more than the console layout. Each failure names the
/// setting.
/// Public entry point for the console-only re-apply (`sentinel apply-console`).
pub fn apply_console_settings(appliance: &Appliance) -> Result<()> {
    apply_locale(appliance, ApplyMode::Live)
}

fn apply_locale(appliance: &Appliance, mode: ApplyMode) -> Result<()> {
    let sys = &appliance.system;
    // Loaded in both modes, not just live. The file below is under /run, which
    // is a tmpfs, and this runs after systemd-vconsole-setup has already read
    // its own — so at boot the drop-in changes nothing at all. Writing it and
    // stopping there is why an installed box kept coming up on the layout the
    // operator had just replaced.
    if let Some(k) = &sys.keyboard {
        system::install_file(Path::new(VCONSOLE_CONF), &format!("KEYMAP={k}\n"))?;
        if let Err(e) = system::load_keymap(k) {
            eprintln!("warning: loading keymap {k} failed: {e}");
        }
    }
    if let Some(l) = &sys.locale {
        system::install_file(Path::new(LOCALE_CONF), &format!("LANG={l}\n"))?;
    }
    // Boot has set it already, before it compiled the rules.
    if mode == ApplyMode::Live {
        apply_timezone(appliance);
    }
    Ok(())
}

/// The timezone is a symlink `timedatectl` owns, so there is no drop-in to
/// write — the call is the whole of it. Same reasoning as the keymap: on an
/// image-based appliance /etc does not survive, so it has to be set every
/// boot, not only when an operator commits.
pub fn apply_timezone(appliance: &Appliance) {
    if let Some(tz) = &appliance.system.timezone
        && let Err(e) = system::set_timezone(tz)
    {
        eprintln!("warning: setting timezone {tz} failed: {e}");
    }
}

fn apply_console(appliance: &Appliance, mode: ApplyMode) -> Result<()> {
    let console = &appliance.system.console;
    let (Some(device), Some(speed)) = (&console.device, console.speed) else {
        return Ok(());
    };
    let dir = Path::new(CONSOLE_DROPIN_DIR).join(format!("serial-getty@{device}.service.d"));
    let body = format!(
        "# Written by sentinel from [system.console].\n\
         [Service]\n\
         ExecStart=\n\
         ExecStart=-/sbin/agetty -o '-p -- \\\\u' --keep-baud {speed} %I $TERM\n"
    );
    let dropin = dir.join("50-sentinel.conf");
    let changed = file_changed(&dropin, &body);
    system::ensure_dir(&dir)?;
    system::install_file(&dropin, &body)?;
    // A getty that is already up keeps the old speed until it is restarted, and
    // an operator who just set the speed is quite possibly not on it yet.
    if changed && mode == ApplyMode::Live {
        if let Err(e) = system::daemon_reload() {
            eprintln!("warning: reloading systemd for the console failed: {e}");
        }
        let unit = format!("serial-getty@{device}.service");
        if let Err(e) = system::service_restart(&unit) {
            eprintln!("warning: restarting {unit} failed (applies on next boot): {e}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn managed_login_registry_refuses_unowned_system_and_malformed_identities() {
        use super::{LoginRegistry, validate_managed_login_identity};
        let good = r#"{"version":1,"accounts":{"ops":{"uid":1002,"active":true,"administrator":true},"admin":{"uid":1000,"active":false,"administrator":false}}}"#;
        let registry = LoginRegistry::decode(good).unwrap();
        assert_eq!(registry.accounts.len(), 2);
        assert!(!registry.accounts["admin"].active);
        for bad in [
            "{",
            r#"{"version":2,"accounts":{}}"#,
            r#"{"version":1,"accounts":{"root":{"uid":0,"active":false,"administrator":false}}}"#,
            r#"{"version":1,"accounts":{"ops":{"uid":999,"active":true,"administrator":true}}}"#,
            r#"{"version":1,"accounts":{"ops":{"uid":65534,"active":true,"administrator":true}}}"#,
            r#"{"version":1,"accounts":{"../ops":{"uid":1002,"active":true,"administrator":true}}}"#,
            r#"{"version":1,"accounts":{"ops":{"uid":1002,"active":true,"administrator":true,"unknown":true}}}"#,
        ] {
            assert!(LoginRegistry::decode(bad).is_err(), "{bad}");
        }
        assert!(validate_managed_login_identity(Some(1002), Some(1003)).is_err());
        assert!(validate_managed_login_identity(Some(1002), Some(1002)).is_ok());
        assert!(validate_managed_login_identity(Some(1002), None).is_ok());
        assert!(validate_managed_login_identity(None, Some(1002)).is_ok());
    }

    #[test]
    fn generated_shell_arrays_do_not_evaluate_operator_text() {
        for value in [
            "",
            "ordinary-label",
            "$(printf injected)",
            "`printf injected`",
            "\"; printf injected; #",
            "back\\slash$HOME",
            "line\nsecond'line",
        ] {
            let output = std::process::Command::new("bash")
                .args([
                    "-c",
                    &format!("value={}; printf '%s' \"$value\"", super::shq(value)),
                ])
                .output()
                .unwrap();
            assert!(output.status.success());
            assert_eq!(String::from_utf8(output.stdout).unwrap(), value);
        }
    }

    #[test]
    fn live_config_validation_checks_real_physical_not_future_virtual_devices() {
        let appliance = Appliance::from_toml(
            r#"
            [system]
            hostname = "hardware-preflight"
            [[interface]]
            name = "wan0"
            zone = "wan"
            address = "dhcp"
            [[interface]]
            name = "spare0"
            disabled = true
            [[interface]]
            name = "dummy0"
            type = "dummy"
            address = "192.0.2.1/24"
        "#,
        )
        .unwrap();
        assert!(validate_present_interfaces(&appliance, &["wan0".into()]).is_ok());
        let error = validate_present_interfaces(&appliance, &[])
            .unwrap_err()
            .to_string();
        assert!(error.contains("wan0"), "{error}");
        assert!(
            !error.contains("dummy0") && !error.contains("spare0"),
            "{error}"
        );
    }

    #[test]
    fn local_read_only_and_ungrouped_accounts_do_not_receive_sudo() {
        let mut appliance = Appliance::from_toml(
            r#"
            [system]
            hostname = "account-policy"
            [[system.group]]
            name = "viewers"
            permission = "read-only"
            [[system.group]]
            name = "operators"
            permission = "read-write"
            [[system.login]]
            username = "viewer"
            group = "viewers"
            [[system.login]]
            username = "operator"
            group = "operators"
            [[system.login]]
            username = "shellonly"
            [[system.login]]
            username = "admin"
        "#,
        )
        .unwrap();
        let grants: Vec<bool> = appliance
            .system
            .logins
            .iter()
            .map(|login| login_administrator(&appliance, login))
            .collect();
        assert_eq!(grants, [false, true, false, true]);
        appliance.system.logins[3].group = Some("viewers".into());
        assert!(!login_administrator(
            &appliance,
            &appliance.system.logins[3]
        ));
        appliance.system.logins[1].group = Some("missing".into());
        assert!(!login_administrator(
            &appliance,
            &appliance.system.logins[1]
        ));
    }

    #[test]
    fn a_commit_ends_when_networkd_is_late_and_going_back_goes_on() {
        assert!(handled_in_time(false, Verify::Forward).is_ok());
        assert!(handled_in_time(true, Verify::Forward).is_err());
        assert!(handled_in_time(true, Verify::Restore).is_ok());
    }

    /// A link that is up without its hooks is not the same as one that is down:
    /// it is open, and no kind of link is excused for that.
    #[test]
    fn an_open_link_fails_a_commit_and_a_restore_names_it() {
        let open = || {
            Ok(crate::hook_wait::Findings {
                open: vec![("wlan0".into(), "the firewall has not hooked it".into())],
                ..Default::default()
            })
        };
        let radio = |name: &str| name.starts_with("wlan");
        for reply in ["ok\n", "held-down: wlan1\n"] {
            let error = judge_links(reply, open(), Verify::Forward, radio).unwrap_err();
            let error = error.to_string();
            assert!(
                error.contains("wlan0: the firewall has not hooked it"),
                "{error}"
            );
        }
        assert!(judge_links("ok\n", open(), Verify::Restore, radio).is_ok());
        let silent = || {
            Ok(crate::hook_wait::Findings {
                not_ready: Some("Updating".into()),
                ..Default::default()
            })
        };
        let error = judge_links("ok\n", silent(), Verify::Forward, radio).unwrap_err();
        assert!(error.to_string().contains("ready (Updating)"), "{error}");
        assert!(judge_links("ok\n", silent(), Verify::Restore, radio).is_ok());
        // Not being able to look is no proof that all is well.
        let blind = || Err(anyhow::anyhow!("refused"));
        assert!(judge_links("ok\n", blind(), Verify::Forward, radio).is_err());
        assert!(judge_links("ok\n", blind(), Verify::Restore, radio).is_ok());
    }

    #[test]
    fn a_zone_that_cannot_be_enforced_fails_a_commit_and_not_a_restore() {
        let refused = ["interface bond0.20: its zone".to_owned()];
        let error = judge_bonds(&refused, Verify::Forward).unwrap_err();
        assert!(error.to_string().contains("bond0.20"), "{error}");
        assert!(judge_bonds(&refused, Verify::Restore).is_ok());
        assert!(judge_bonds(&[], Verify::Forward).is_ok());
    }

    /// A NIC that cannot take XDP is dark under the old configuration and the
    /// new one alike. A commit that leaves it dark fails and says how to get
    /// past it; a rollback to the previous configuration must not, or the
    /// recovery timer retries it to exhaustion and every write is refused.
    #[test]
    fn a_dark_held_link_fails_a_commit_but_not_a_restore() {
        let never = |_: &str| false;
        let judge = |reply: &str, verify, late: fn(&str) -> bool| {
            judge_links(reply, Ok(Default::default()), verify, late)
        };
        assert!(judge("ok\n", Verify::Forward, never).is_ok());
        assert!(judge("ok\n", Verify::Restore, never).is_ok());
        let dark = "held-down: lan0 eth2\n";
        let error = judge(dark, Verify::Forward, never).unwrap_err().to_string();
        assert!(error.starts_with("lan0, eth2 held down"), "{error}");
        assert!(error.contains("remove its zone"), "{error}");
        assert!(judge(dark, Verify::Restore, never).is_ok());
        // A reconcile that failed outright fails a restore too: only a link
        // that is dark — the fail-closed state — is survivable.
        let failed = "error: reconciling packet hooks: Failed (traffic blocked)\n";
        for verify in [Verify::Forward, Verify::Restore] {
            assert!(judge(failed, verify, never).is_err());
        }

        // A radio that is off fails nothing, and does not hide a NIC that is dark.
        let radio = |name: &str| name == "wlan0";
        assert!(judge("held-down: wlan0\n", Verify::Forward, radio).is_ok());
        let error = judge("held-down: wlan0 eth2\n", Verify::Forward, radio)
            .unwrap_err()
            .to_string();
        assert!(error.starts_with("eth2 held down"), "{error}");
    }

    /// A box with no domain group must not carry the refresh timer at all — an
    /// idle timer that re-applies the whole config every 15 minutes is a moving
    /// part nobody asked for.
    /// DP-40: a schedule is evaluated against the wall clock when the policy
    /// is compiled. A box that boots with a wrong clock and is stepped by NTP
    /// later must re-apply then, not at the next window boundary.
    #[test]
    fn the_schedule_timer_also_fires_when_the_clock_or_time_zone_changes() {
        let appliance = Appliance::from_toml(
            r#"
[system]
hostname = "fw"
[[interface]]
name = "eth0"
zone = "lan"
[[rule]]
name = "office"
from = "lan"
proto = "tcp"
port = 22
action = "accept"
[rule.schedule]
days = ["mon"]
start = "09:00"
end = "17:00"
"#,
        )
        .unwrap();
        let body = fwsched_timer_body(&appliance).expect("a schedule needs the timer");
        assert!(body.contains("OnCalendar=Mon 09:00"), "{body}");
        assert!(body.contains("OnClockChange=true"), "{body}");
        assert!(body.contains("OnTimezoneChange=true"), "{body}");
    }

    #[test]
    fn the_identity_timer_exists_only_when_a_user_group_does() {
        let plain = Appliance::from_toml("[system]\nhostname = \"fw\"\n").unwrap();
        assert!(identity_timer_body(&plain).is_none());

        let with_group = Appliance::from_toml(
            "[system]\nhostname = \"fw\"\n[firewall.group.user]\nadmins = [\"alice\"]\n",
        )
        .unwrap();
        let body = identity_timer_body(&with_group).expect("a user group needs the timer");
        // It bounds how long a missed disconnect keeps its grant, so it is
        // seconds, not the domain refresh's quarter hour.
        assert!(body.contains("OnUnitActiveSec=30s"), "{body}");
        assert!(body.contains("OnBootSec=30s"), "{body}");
        assert!(body.contains("[Install]"), "{body}");
        assert!(
            body.contains("Unit=sentinel-identity.service"),
            "the timer must name the unit it triggers: {body}"
        );
    }

    #[test]
    fn the_domain_timer_exists_only_when_a_domain_group_does() {
        let plain = Appliance::from_toml("[system]\nhostname = \"fw\"\n").unwrap();
        assert!(fwdomain_timer_body(&plain).is_none());

        let with_group = Appliance::from_toml(
            "[system]\nhostname = \"fw\"\n[firewall.group.domain]\nads = [\"example.com\"]\n",
        )
        .unwrap();
        let body = fwdomain_timer_body(&with_group).expect("a domain group needs the timer");
        // Periodic, not calendar-based: the answer can change at any moment, so
        // there is no boundary to fire on.
        assert!(body.contains("OnUnitActiveSec="), "{body}");
        // …and it must fire after a boot too, or a box that rebooted keeps the
        // addresses it resolved before the reboot until the first interval passes.
        assert!(body.contains("OnBootSec="), "{body}");
        assert!(body.contains("[Install]"), "{body}");
        // A timer activates the service of its own name unless told otherwise, and
        // no `sentinel-fwdomain.service` exists — without this the timer would fire
        // forever and re-apply nothing.
        assert!(
            body.contains("Unit=sentinel-fwsched.service"),
            "the timer must name the unit it triggers: {body}"
        );
    }
    use super::*;
    use crate::config::{DhcpStaticLease, Pppoe, Qos, QosDiscipline, SyslogTarget};

    #[test]
    fn peer_pin_prefers_the_configured_fingerprint() {
        // A configured fingerprint is used verbatim, with no filesystem or
        // network access (so this is a pure unit test).
        let cs = crate::config::ConfigSync {
            peer_fingerprint: Some("PINNEDVALUE".to_string()),
            ..Default::default()
        };
        assert_eq!(peer_pin(&cs, "10.0.0.2:8080").unwrap(), "PINNEDVALUE");
    }

    #[test]
    fn configsync_pin_path_is_a_safe_filename() {
        // A `host:port` or a `[v6]:port` flattens to one safe path component.
        let p = configsync_pin_path("[2001:db8::1]:8080");
        let name = p.file_name().unwrap().to_string_lossy();
        assert!(
            !name.contains(':') && !name.contains('[') && !name.contains(']'),
            "{name}"
        );
        assert!(name.ends_with(".pin"), "{name}");
        assert!(
            p.starts_with("/var/lib/sentinel/configsync"),
            "{}",
            p.display()
        );
    }

    #[test]
    fn configsync_authority_brackets_bare_ipv6() {
        // Bare host / IPv4 → default port.
        assert_eq!(configsync_authority("10.0.0.2"), "10.0.0.2:8080");
        assert_eq!(configsync_authority("backup.local"), "backup.local:8080");
        // host:port / v4:port → as given.
        assert_eq!(configsync_authority("10.0.0.2:9000"), "10.0.0.2:9000");
        // Bare IPv6 → bracketed + default port (was malformed before).
        assert_eq!(configsync_authority("2001:db8::1"), "[2001:db8::1]:8080");
        // Already bracketed, with or without a port → untouched.
        assert_eq!(
            configsync_authority("[2001:db8::1]:9000"),
            "[2001:db8::1]:9000"
        );
        assert_eq!(configsync_authority("[2001:db8::1]"), "[2001:db8::1]");
    }

    /// Audit of 1.0.4, P2-5: a `bandwidth` with no `discipline` must shape.
    /// It defaults to cake, the only discipline with a shaper, through the
    /// saved-config path as through the CLI.
    #[test]
    fn qos_bandwidth_without_a_discipline_renders_a_cake_shaper() {
        let a = Appliance::from_toml(
            "[system]\nhostname = \"fw\"\n\n[[interface]]\nname = \"eth2\"\n\
             zone = \"wan\"\naddress = \"dhcp\"\n\n[interface.qos]\nbandwidth = \"200mbit\"\n",
        )
        .expect("a qos block without a discipline loads");
        let qos = a.interfaces[0].qos.as_ref().unwrap();
        assert_eq!(qos_qdisc_args(qos).join(" "), "cake bandwidth 200mbit");
        // An fq_codel knob with no discipline is refused with a pointer to it.
        let refused = Appliance::from_toml(
            "[system]\nhostname = \"fw\"\n\n[[interface]]\nname = \"eth2\"\n\
             zone = \"wan\"\naddress = \"dhcp\"\n\n[interface.qos]\ntarget = \"5ms\"\n",
        )
        .unwrap_err();
        assert!(
            format!("{refused:#}").contains("discipline fq_codel"),
            "{refused:#}"
        );
    }

    #[test]
    fn qos_qdisc_args_renders_cake_and_fq_codel() {
        // CAKE with the full knob set — order is fixed (canonical stamp).
        let cake = Qos {
            discipline: QosDiscipline::Cake,
            bandwidth: Some("100mbit".into()),
            rtt: Some("internet".into()),
            nat: true,
            ack_filter: true,
            diffserv: Some("diffserv4".into()),
            target: None,
            interval: None,
            limit: None,
        };
        assert_eq!(
            qos_qdisc_args(&cake).join(" "),
            "cake bandwidth 100mbit internet diffserv4 nat ack-filter"
        );

        // An explicit RTT time is prefixed with `rtt` (vs a bare preset keyword).
        let explicit = Qos {
            rtt: Some("50ms".into()),
            ..cake.clone()
        };
        assert_eq!(
            qos_qdisc_args(&explicit).join(" "),
            "cake bandwidth 100mbit rtt 50ms diffserv4 nat ack-filter"
        );

        // CAKE with no bandwidth ⇒ `unlimited` (AQM only, no shaper).
        let bare = Qos {
            discipline: QosDiscipline::Cake,
            bandwidth: None,
            rtt: None,
            nat: false,
            ack_filter: false,
            diffserv: None,
            target: None,
            interval: None,
            limit: None,
        };
        assert_eq!(qos_qdisc_args(&bare).join(" "), "cake unlimited");

        // fq_codel with its own knobs.
        let fq = Qos {
            discipline: QosDiscipline::FqCodel,
            bandwidth: None,
            rtt: None,
            nat: false,
            ack_filter: false,
            diffserv: None,
            target: Some("5ms".into()),
            interval: Some("100ms".into()),
            limit: Some(1200),
        };
        assert_eq!(
            qos_qdisc_args(&fq).join(" "),
            "fq_codel target 5ms interval 100ms limit 1200"
        );
    }

    #[test]
    fn static_address_renders_address_directive() {
        let u = network_body(
            "eth0",
            Some("10.0.0.1/24"),
            None,
            &[],
            &[],
            &[],
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        );
        assert!(u.contains("Name=eth0"));
        assert!(u.contains("Address=10.0.0.1/24"));
    }

    #[test]
    fn ssh_key_only_dropin_disables_both_password_transports() {
        let body = ssh_dropin_body(&Ssh::default());
        assert!(body.contains(
            "Match all\n    KbdInteractiveAuthentication no\n    PasswordAuthentication no\n"
        ));
        assert!(!body.contains("Authentication yes"));
    }

    #[test]
    fn ssh_password_opt_in_does_not_reopen_keyboard_interactive() {
        let body = ssh_dropin_body(&Ssh {
            password_authentication: true,
            port: Some(2222),
            listen_address: Some("198.18.88.100".into()),
            loglevel: Some("VERBOSE".into()),
            ..Ssh::default()
        });
        assert!(body.starts_with("# rendered by sentinel — [services.ssh]\nPort 2222\nListenAddress 198.18.88.100\nLogLevel VERBOSE\nMatch all\n"));
        assert!(body.contains("KbdInteractiveAuthentication no\n    PasswordAuthentication yes\n"));
        assert_eq!(body.matches("Match all").count(), 1);
    }

    #[test]
    fn dhcp_address_renders_dhcp_directive() {
        let u = network_body(
            "eth0",
            Some("dhcp"),
            None,
            &[],
            &[],
            &[],
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        );
        assert!(u.contains("DHCP=yes"));
        assert_eq!(u.matches("[DHCPv4]").count(), 1);
        assert!(u.contains("RequestBroadcast=yes"));
        assert!(!u.contains("Address="));
    }

    #[test]
    fn vlan_netdev_declares_kind_and_id() {
        let d = netdev_body("eth1.20", 20, None);
        assert!(d.contains("Name=eth1.20"));
        assert!(d.contains("Kind=vlan"));
        assert!(d.contains("Id=20"));
        // A plain (802.1q) VLAN renders no Protocol= line.
        assert!(!d.contains("Protocol="));
        assert_eq!(netdev_name("eth1.20"), "10-sentinel-eth1.20.netdev");

        // An 802.1ad S-VLAN adds Protocol=802.1ad; explicit 802.1q stays bare.
        let sv = netdev_body("eth1.100", 100, Some("802.1ad"));
        assert!(sv.contains("Protocol=802.1ad"), "{sv}");
        let cv = netdev_body("eth1.30", 30, Some("802.1q"));
        assert!(!cv.contains("Protocol="), "{cv}");
    }

    #[test]
    fn macvlan_netdev_declares_kind_and_mode() {
        // A macvlan renders Kind=macvlan + [MACVLAN] Mode=; the mode defaults to
        // bridge when unset (roadmap C14).
        let mv = Interface {
            name: "mv0".into(),
            hw_id: None,
            bind_mac: None,
            bind_addresses: Vec::new(),
            ingress_limit: None,
            offload: Default::default(),
            vti_key: None,
            wireless: None,
            wwan: None,
            ethernet: Default::default(),
            bridge: Default::default(),
            bridge_port: Default::default(),
            bond: Default::default(),
            mirror_ingress: None,
            mirror_egress: None,
            ip: Default::default(),
            ipv6: Default::default(),
            dhcp: Default::default(),
            dhcpv6: Default::default(),
            zone: Some("lan".into()),
            address: Some("10.9.0.2/24".into()),
            address6: None,
            parent: Some("eth1".into()),
            vlan: None,
            vlan_protocol: None,
            macvlan_mode: Some("bridge".into()),
            macsec_key: None,
            macsec_peer: None,
            dhcp_server: None,
            router_advert: None,
            if_type: Some(IfaceType::Macvlan),
            members: vec![],
            vlan_aware: None,
            vlan_tagged: vec![],
            vlan_untagged: None,
            bond_mode: None,
            pd_from: None,
            pd_subnet: None,
            mtu: None,
            mss: None,
            mac: None,
            local: None,
            remote: None,
            tunnel_key: None,
            ttl: None,
            qos: None,
            pppoe: None,
            description: None,
            disabled: false,
        };
        let d = macvlan_netdev_body(&mv);
        assert!(d.contains("Name=mv0"), "{d}");
        assert!(d.contains("Kind=macvlan"), "{d}");
        assert!(d.contains("Mode=bridge"), "{d}");

        // An unset mode still defaults to bridge.
        let mv2 = Interface {
            macvlan_mode: None,
            macsec_key: None,
            macsec_peer: None,
            ..mv.clone()
        };
        assert!(macvlan_netdev_body(&mv2).contains("Mode=bridge"));

        // A vepa mode is rendered verbatim.
        let mv3 = Interface {
            macvlan_mode: Some("vepa".into()),
            ..mv.clone()
        };
        assert!(macvlan_netdev_body(&mv3).contains("Mode=vepa"));
    }

    #[test]
    fn macsec_netdev_renders_kind_key_channel_and_association() {
        let mut ms = iface_addr("macsec0", "10.9.0.1/24");
        ms.if_type = Some(IfaceType::Macsec);
        ms.parent = Some("eth1".into());
        ms.macsec_key = Some("00112233445566778899aabbccddeeff".into());
        ms.macsec_peer = Some("52:54:00:12:02:02".into());
        let d = macsec_netdev_body(&ms, "02:00:00:00:00:01");
        assert!(d.contains("Kind=macsec"), "{d}");
        // The device pins the parent's MAC (deterministic SCI) + enables encryption.
        // The keys (SAs) are NOT in the netdev — networkd's static-SA install EBUSYs,
        // so they are added by the sentinel-macsec unit instead.
        assert!(d.contains("MACAddress=02:00:00:00:00:01"), "{d}");
        assert!(d.contains("[MACsec]\nPort=1\nEncrypt=yes"), "{d}");
        assert!(!d.contains("MACsecTransmitAssociation"), "{d}");

        // The SA setup script installs the transmit + receive associations.
        let s = macsec_sa_setup_body(std::slice::from_ref(&ms)).expect("configured");
        assert!(
            s.contains(
                "ip macsec add macsec0 tx sa 0 pn 1 on key 01 00112233445566778899aabbccddeeff"
            ),
            "{s}"
        );
        assert!(
            s.contains("ip macsec add macsec0 rx address 52:54:00:12:02:02 port 1"),
            "{s}"
        );
        assert!(macsec_sa_setup_body(&[iface_addr("eth0", "10.0.0.1/24")]).is_none());
    }

    #[test]
    fn l2tp_setup_renders_ip_l2tp_tunnel_and_session() {
        let mut l = iface_addr("l2tp0", "192.168.5.1/24");
        l.if_type = Some(IfaceType::L2tpv3);
        l.local = Some("10.0.0.1".into());
        l.remote = Some("10.0.0.2".into());
        l.tunnel_key = Some(100);
        let s = l2tp_setup_body(std::slice::from_ref(&l)).expect("configured");
        assert!(
            s.contains("ip l2tp add tunnel tunnel_id 100 peer_tunnel_id 100 encap ip local 10.0.0.1 remote 10.0.0.2"),
            "{s}"
        );
        assert!(
            s.contains(
                "ip l2tp add session name l2tp0 tunnel_id 100 session_id 100 peer_session_id 100"
            ),
            "{s}"
        );
        assert!(s.contains("ip link set l2tp0 up"), "{s}");
        // A zoned pseudowire is held for the data plane: the script creates it
        // and leaves raising it to the agent.
        l.zone = Some("wan".into());
        let held = l2tp_setup_body(std::slice::from_ref(&l)).expect("configured");
        assert!(held.contains("ip l2tp add session name l2tp0"), "{held}");
        assert!(!held.contains("ip link set l2tp0 up"), "{held}");
        // No l2tpv3 interfaces ⇒ no script.
        assert!(l2tp_setup_body(&[iface_addr("eth0", "10.0.0.1/24")]).is_none());
    }

    #[test]
    fn parent_network_references_macvlan_children() {
        // The parent NIC's .network lists each macvlan riding on it via MACVLAN=,
        // mirroring how VLAN children get VLAN= (roadmap C14).
        let u = network_body(
            "eth1",
            Some("10.0.0.1/24"),
            None,
            &[],
            &["mv0".into(), "mv1".into()],
            &[],
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        );
        assert!(u.contains("MACVLAN=mv0"), "{u}");
        assert!(u.contains("MACVLAN=mv1"), "{u}");
    }

    #[test]
    fn tunnel_netdev_renders_kind_endpoints_key_and_ttl() {
        // A keyed GRE tunnel emits Kind=gre + a [Tunnel] with Local/Remote/Key/TTL
        // and Independent=yes (a standalone device from its endpoint addresses).
        let gre = Interface {
            name: "gre0".into(),
            hw_id: None,
            bind_mac: None,
            bind_addresses: Vec::new(),
            ingress_limit: None,
            offload: Default::default(),
            vti_key: None,
            wireless: None,
            wwan: None,
            ethernet: Default::default(),
            bridge: Default::default(),
            bridge_port: Default::default(),
            bond: Default::default(),
            mirror_ingress: None,
            mirror_egress: None,
            ip: Default::default(),
            ipv6: Default::default(),
            dhcp: Default::default(),
            dhcpv6: Default::default(),
            zone: Some("vpn".into()),
            address: Some("172.16.0.1/30".into()),
            address6: None,
            parent: None,
            vlan: None,
            vlan_protocol: None,
            macvlan_mode: None,
            macsec_key: None,
            macsec_peer: None,
            dhcp_server: None,
            router_advert: None,
            if_type: Some(IfaceType::Gre),
            members: vec![],
            vlan_aware: None,
            vlan_tagged: vec![],
            vlan_untagged: None,
            bond_mode: None,
            pd_from: None,
            pd_subnet: None,
            mtu: None,
            mss: None,
            mac: None,
            local: Some("10.0.0.1".into()),
            remote: Some("10.0.0.2".into()),
            tunnel_key: Some(42),
            ttl: Some(64),
            qos: None,
            pppoe: None,
            description: None,
            disabled: false,
        };
        let d = tunnel_netdev_body(&gre);
        assert!(d.contains("Name=gre0"), "{d}");
        assert!(d.contains("Kind=gre"), "{d}");
        assert!(d.contains("Local=10.0.0.1"), "{d}");
        assert!(d.contains("Remote=10.0.0.2"), "{d}");
        assert!(d.contains("Key=42"), "{d}");
        assert!(d.contains("TTL=64"), "{d}");
        assert!(d.contains("Independent=yes"), "{d}");

        // IPIP carries no key: the same struct rendered as ipip drops Key= even if
        // one is set (validation forbids it upstream; the renderer is defensive).
        let ipip = Interface {
            if_type: Some(IfaceType::Ipip),
            ..gre.clone()
        };
        let d = tunnel_netdev_body(&ipip);
        assert!(d.contains("Kind=ipip"), "{d}");
        assert!(!d.contains("Key="), "{d}");
    }

    #[test]
    fn parent_network_references_child_vlans() {
        let u = network_body(
            "eth1",
            Some("10.0.0.1/24"),
            None,
            &["eth1.20".into(), "eth1.30".into()],
            &[],
            &[],
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        );
        assert!(u.contains("VLAN=eth1.20"));
        assert!(u.contains("VLAN=eth1.30"));
    }

    #[test]
    fn unit_name_is_prefixed_and_scoped() {
        assert_eq!(network_name("eth0"), "10-sentinel-eth0.network");
    }

    #[test]
    fn dhcp_server_renders_pool_and_dns() {
        let dhcp = DhcpServer {
            pool_offset: Some(100),
            pool_size: Some(50),
            dns: vec!["10.0.0.1".into()],
            lease_time: Some(3600),
            default_router: None,
            domain: None,
            static_mappings: vec![],
        };
        let u = network_body(
            "eth1",
            Some("10.0.0.1/24"),
            None,
            &[],
            &[],
            &[],
            Some(&dhcp),
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        );
        // The static subnet is still bound, and the server is switched on.
        assert!(u.contains("Address=10.0.0.1/24"));
        assert!(u.contains("DHCPServer=yes"));
        // The [DHCPServer] section carries the pool + lease + DNS refinements.
        assert!(u.contains("[DHCPServer]"));
        assert!(u.contains("PoolOffset=100"));
        assert!(u.contains("PoolSize=50"));
        assert!(u.contains("DefaultLeaseTimeSec=3600"));
        assert!(u.contains("EmitDNS=yes"));
        assert!(u.contains("DNS=10.0.0.1"));
    }

    #[test]
    /// RFC 8910: option 114 is how a device learns there is a portal at all. If
    /// it is missing, the gate still holds the zone and nothing tells the guest
    /// why — which is the whole feature failing silently.
    fn dhcp_server_announces_the_portal() {
        let dhcp = DhcpServer {
            pool_offset: Some(100),
            pool_size: Some(50),
            dns: vec![],
            lease_time: None,
            default_router: None,
            domain: None,
            static_mappings: vec![],
        };
        let u = network_unit_body(
            "eth1",
            Some("192.168.50.1/24"),
            None,
            &[],
            &[],
            &[],
            Some(&dhcp),
            None,
            None,
            None,
            None,
            None,
            None,
            false,
            Some("http://192.168.50.1:8082/"),
            &LinkTunables::default(),
        );
        assert!(
            u.contains("SendOption=114:string:http://192.168.50.1:8082/"),
            "{u}"
        );
        // …and a zone without a portal announces nothing, rather than an empty
        // option a client would try to open.
        let plain = network_body(
            "eth1",
            Some("192.168.50.1/24"),
            None,
            &[],
            &[],
            &[],
            Some(&dhcp),
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        );
        assert!(!plain.contains("SendOption=114"), "{plain}");
    }

    #[test]
    fn dhcp_server_without_dns_omits_emit_dns() {
        let dhcp = DhcpServer {
            pool_offset: None,
            pool_size: None,
            dns: vec![],
            lease_time: None,
            default_router: None,
            domain: None,
            static_mappings: vec![],
        };
        let u = network_body(
            "eth1",
            Some("10.0.0.1/24"),
            None,
            &[],
            &[],
            &[],
            Some(&dhcp),
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        );
        assert!(u.contains("DHCPServer=yes"));
        assert!(u.contains("[DHCPServer]"));
        assert!(!u.contains("EmitDNS"));
        assert!(!u.contains("DNS="));
    }

    #[test]
    fn dhcp_server_renders_router_domain_and_static_leases() {
        let dhcp = DhcpServer {
            pool_offset: Some(100),
            pool_size: Some(50),
            dns: vec!["10.0.0.1".into()],
            lease_time: Some(43_200),
            default_router: Some("10.0.0.254".into()),
            domain: Some("lan.example".into()),
            static_mappings: vec![DhcpStaticLease {
                name: "printer".into(),
                mac: "52:54:00:12:34:56".into(),
                ip: "10.0.0.20".into(),
            }],
        };
        let u = network_body(
            "eth1",
            Some("10.0.0.1/24"),
            None,
            &[],
            &[],
            &[],
            Some(&dhcp),
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        );
        // The override gateway (option 3) and domain (option 15).
        assert!(u.contains("EmitRouter=yes"), "got:\n{u}");
        assert!(u.contains("Router=10.0.0.254"), "got:\n{u}");
        assert!(u.contains("SendOption=15:string:lan.example"), "got:\n{u}");
        // The default lease time round-trips as networkd's key.
        assert!(u.contains("DefaultLeaseTimeSec=43200"), "got:\n{u}");
        // The static reservation becomes its own section keyed on MAC + address.
        assert!(u.contains("[DHCPServerStaticLease]"), "got:\n{u}");
        assert!(u.contains("MACAddress=52:54:00:12:34:56"), "got:\n{u}");
        assert!(u.contains("Address=10.0.0.20"), "got:\n{u}");
    }

    #[test]
    fn interface_description_and_disabled_render() {
        // A description becomes a leading comment; `disabled` adds a [Link] with
        // ActivationPolicy=down even when no MTU/MAC is set.
        let u = network_body(
            "eth7",
            Some("10.0.0.1/24"),
            None,
            &[],
            &[],
            &[],
            None,
            None,
            None,
            None,
            None,
            None,
            Some("office LAN"),
            true,
        );
        assert!(u.starts_with("# office LAN\n"), "got:\n{u}");
        assert!(u.contains("[Link]"), "got:\n{u}");
        assert!(u.contains("ActivationPolicy=down"), "got:\n{u}");
    }

    #[test]
    fn dnsmasq_renders_cache_size_and_local_domain() {
        let dns = Dns {
            allow_from: Vec::new(),
            dont_query: Vec::new(),
            secure_upstream: Vec::new(),
            negative_ttl: None,
            txt_record: Default::default(),
            upstream: vec!["9.9.9.9".into()],
            serve_on: vec!["lan0".into()],
            host_override: std::collections::BTreeMap::new(),
            blocklist: vec![],
            dnssec: None,
            cache_size: Some(1000),
            local_domain: Some("lan.example".into()),
        };
        let d = dnsmasq_conf_body(&dns)
            .unwrap()
            .expect("LAN resolver configured");
        assert!(d.contains("cache-size=1000"), "got:\n{d}");
        assert!(d.contains("local=/lan.example/"), "got:\n{d}");
        assert!(d.contains("domain=lan.example"), "got:\n{d}");
    }

    #[test]
    fn dnsmasq_validates_only_with_a_cache_it_accepts() {
        let conf = |dnssec: Option<&str>, cache_size| {
            let dns = Dns {
                upstream: vec!["9.9.9.9".into()],
                serve_on: vec!["lan0".into()],
                dnssec: dnssec.map(Into::into),
                cache_size,
                ..Dns::default()
            };
            dnsmasq_conf_body(&dns).unwrap().unwrap()
        };

        let small = conf(Some("yes"), Some(50));
        assert!(small.contains("\ndnssec\n"), "got:\n{small}");
        assert!(small.contains("\ncache-size=150\n"), "got:\n{small}");
        assert!(conf(Some("yes"), Some(1000)).contains("\ncache-size=1000\n"));
        assert!(!conf(Some("yes"), None).contains("cache-size"));

        for mode in [None, Some("no"), Some("allow-downgrade")] {
            let d = conf(mode, Some(50));
            assert!(!d.contains("dnssec"), "got:\n{d}");
            assert!(d.contains("\ncache-size=50\n"), "got:\n{d}");
        }
    }

    #[test]
    fn dnsmasq_rejects_injection_in_local_domain() {
        // A `/` closes the `local=/dom/` pattern early; a newline splices a line.
        let slash = Dns {
            allow_from: Vec::new(),
            dont_query: Vec::new(),
            secure_upstream: Vec::new(),
            negative_ttl: None,
            txt_record: Default::default(),
            serve_on: vec!["lan0".into()],
            local_domain: Some("lan/address=/evil.com/1.2.3.4".into()),
            ..Dns::default()
        };
        assert!(dnsmasq_conf_body(&slash).is_err());
        let nl = Dns {
            allow_from: Vec::new(),
            dont_query: Vec::new(),
            secure_upstream: Vec::new(),
            negative_ttl: None,
            txt_record: Default::default(),
            serve_on: vec!["lan0".into()],
            local_domain: Some("lan\nserver=6.6.6.6".into()),
            ..Dns::default()
        };
        assert!(dnsmasq_conf_body(&nl).is_err());
    }

    #[test]
    fn ntp_server_renders_chrony_confdir() {
        let ntp = Ntp {
            upstream: vec!["pool.ntp.org".into(), "10.0.0.99".into()],
            serve_on: vec!["lan0".into()],
            allow_from: Vec::new(),
        };
        let ifaces = vec![Interface {
            name: "lan0".into(),
            hw_id: None,
            bind_mac: None,
            bind_addresses: Vec::new(),
            ingress_limit: None,
            offload: Default::default(),
            vti_key: None,
            wireless: None,
            wwan: None,
            ethernet: Default::default(),
            bridge: Default::default(),
            bridge_port: Default::default(),
            bond: Default::default(),
            mirror_ingress: None,
            mirror_egress: None,
            ip: Default::default(),
            ipv6: Default::default(),
            dhcp: Default::default(),
            dhcpv6: Default::default(),
            zone: Some("lan".into()),
            address: Some("10.0.0.1/24".into()),
            address6: None,
            parent: None,
            vlan: None,
            vlan_protocol: None,
            macvlan_mode: None,
            macsec_key: None,
            macsec_peer: None,
            dhcp_server: None,
            router_advert: None,
            if_type: None,
            members: vec![],
            vlan_aware: None,
            vlan_tagged: vec![],
            vlan_untagged: None,
            bond_mode: None,
            pd_from: None,
            pd_subnet: None,
            mtu: None,
            mss: None,
            mac: None,
            local: None,
            remote: None,
            tunnel_key: None,
            ttl: None,
            qos: None,
            pppoe: None,
            description: None,
            disabled: false,
        }];
        let body = chrony_conf_body(&ntp, &ifaces);
        assert!(body.contains("server pool.ntp.org iburst"));
        assert!(body.contains("server 10.0.0.99 iburst"));
        // The serving interface's *subnet* is allowed, not its host address.
        assert!(body.contains("allow 10.0.0.0/24"), "got:\n{body}");
        let defaults = chrony_conf_body(&Ntp::default(), &ifaces);
        assert!(defaults.contains("pool 0.nixos.pool.ntp.org iburst"));
        assert!(
            !defaults.contains("allow "),
            "default clock client must not serve the LAN"
        );
    }

    #[test]
    fn ntp_custom_upstreams_are_exclusive_client_sources() {
        let ntp = Ntp {
            upstream: vec![
                "10.10.10.1".into(),
                "2001:db8::123".into(),
                "clock.example.net".into(),
            ],
            ..Ntp::default()
        };
        let body = chrony_conf_body(&ntp, &[]);
        assert_eq!(
            body,
            "server 10.10.10.1 iburst\nserver 2001:db8::123 iburst\nserver clock.example.net iburst\n"
        );
        assert!(!body.contains("pool "));
        assert!(!body.contains("allow "));
    }

    #[test]
    fn ntp_reset_restores_default_sources_and_never_server_permissions() {
        let custom = chrony_conf_body(
            &Ntp {
                upstream: vec!["10.0.0.99".into()],
                allow_from: vec!["198.18.0.0/24".into()],
                ..Ntp::default()
            },
            &[],
        );
        assert!(custom.contains("allow 198.18.0.0/24\n"));
        let reset = chrony_conf_body(&Ntp::default(), &[]);
        assert_eq!(reset.lines().count(), 3);
        assert!(reset.lines().all(|line| line.starts_with("pool ")));
        assert!(!reset.contains("10.0.0.99"));
        assert!(!reset.contains("allow "));
        assert_eq!(reset, chrony_conf_body(&Ntp::default(), &[]));
    }

    #[test]
    fn ntp_server_permissions_do_not_disable_default_clock_sources() {
        let body = chrony_conf_body(
            &Ntp {
                allow_from: vec!["198.18.0.0/24".into()],
                ..Ntp::default()
            },
            &[],
        );
        assert!(body.contains("pool 0.nixos.pool.ntp.org iburst"));
        assert!(body.contains("allow 198.18.0.0/24\n"));
    }

    #[test]
    fn ipv4_network_masks_host_bits() {
        assert_eq!(ipv4_network("10.0.0.1/24").as_deref(), Some("10.0.0.0/24"));
        assert_eq!(
            ipv4_network("192.168.5.130/26").as_deref(),
            Some("192.168.5.128/26")
        );
        assert_eq!(ipv4_network("10.9.9.9/8").as_deref(), Some("10.0.0.0/8"));
        assert_eq!(ipv4_network("dhcp"), None);
    }

    #[test]
    fn dns_renders_box_resolver_and_lan_dnsmasq() {
        let mut host_override = std::collections::BTreeMap::new();
        host_override.insert("nas.lan".to_string(), "10.0.0.5".to_string());
        let dns = Dns {
            allow_from: Vec::new(),
            dont_query: Vec::new(),
            secure_upstream: Vec::new(),
            negative_ttl: None,
            txt_record: Default::default(),
            upstream: vec!["9.9.9.9".into(), "2620:fe::fe".into()],
            serve_on: vec!["lan0".into()],
            host_override,
            blocklist: vec!["ads.example".into()],
            dnssec: None,
            cache_size: None,
            local_domain: None,
        };
        // resolved is the box's own forwarder: upstreams + DNSSEC, NO LAN stub.
        let r = resolved_dropin_body(&dns).expect("box forwarder configured");
        assert!(r.contains("[Resolve]"));
        assert!(r.contains("DNS=9.9.9.9 2620:fe::fe"));
        assert!(
            !r.contains("DNSStubListenerExtra"),
            "LAN serving is dnsmasq's job"
        );
        assert!(r.contains("DNSSEC=no"));
        // dnsmasq is the LAN resolver: forward, serve on the link, override + block.
        let d = dnsmasq_conf_body(&dns)
            .unwrap()
            .expect("LAN resolver configured");
        assert!(d.contains("server=9.9.9.9"), "got:\n{d}");
        assert!(d.contains("interface=lan0"), "got:\n{d}");
        assert!(
            d.contains("address=/nas.lan/10.0.0.5"),
            "host override:\n{d}"
        );
        assert!(
            d.contains("address=/ads.example/0.0.0.0"),
            "blocklist v4:\n{d}"
        );
        assert!(d.contains("address=/ads.example/::"), "blocklist v6:\n{d}");
        // No upstream ⇒ no box forwarder; no serve-on ⇒ no LAN resolver.
        assert!(resolved_dropin_body(&Dns::default()).is_none());
        assert!(dnsmasq_conf_body(&Dns::default()).unwrap().is_none());
    }

    #[test]
    fn dhcpv6_pd_renders_client_and_delegation() {
        // WAN uplink: DHCPv6 client soliciting up front (no RA needed).
        let wan = network_body(
            "wan0",
            Some("dhcp"),
            Some("dhcp"),
            &[],
            &[],
            &[],
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        );
        assert!(wan.contains("DHCP=yes")); // v4 dhcp + v6 dhcp
        assert!(wan.contains("[DHCPv6]"));
        assert!(wan.contains("WithoutRA=solicit"));
        // A v6-only DHCPv6 client renders DHCP=ipv6, not yes.
        let wan6 = network_body(
            "wan0",
            None,
            Some("dhcp"),
            &[],
            &[],
            &[],
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        );
        assert!(wan6.contains("DHCP=ipv6"));
        // LAN downstream: request subnet 2 of the uplink's delegated prefix and
        // advertise it.
        let lan = network_body(
            "lan0",
            Some("10.0.0.1/24"),
            None,
            &[],
            &[],
            &[],
            None,
            None,
            None,
            Some(("wan0", 2)),
            None,
            None,
            None,
            false,
        );
        assert!(lan.contains("DHCPPrefixDelegation=yes"));
        assert!(lan.contains("[DHCPPrefixDelegation]"));
        assert!(lan.contains("UplinkInterface=wan0"));
        assert!(lan.contains("SubnetId=2"));
        assert!(lan.contains("Announce=yes"));
    }

    #[test]
    fn mtu_and_mac_render_link_section() {
        let u = network_body(
            "wan0",
            Some("dhcp"),
            None,
            &[],
            &[],
            &[],
            None,
            None,
            None,
            None,
            Some(1492),
            Some("52:54:00:12:34:56"),
            None,
            false,
        );
        assert!(u.contains("[Link]"));
        assert!(u.contains("MTUBytes=1492"));
        assert!(u.contains("MACAddress=52:54:00:12:34:56"));
        let plain = network_body(
            "lan0",
            Some("10.0.0.1/24"),
            None,
            &[],
            &[],
            &[],
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        );
        assert!(!plain.contains("[Link]"));
    }

    #[test]
    fn dual_stack_and_slaac_address6_render() {
        // A static dual-stack interface emits both an IPv4 and an IPv6 Address=.
        let u = network_body(
            "lan0",
            Some("10.0.0.1/24"),
            Some("2001:db8:1::1/64"),
            &[],
            &[],
            &[],
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        );
        assert!(u.contains("Address=10.0.0.1/24"));
        assert!(u.contains("Address=2001:db8:1::1/64"));
        // `auto` accepts RAs (SLAAC) instead of binding a static v6 address.
        let a = network_body(
            "wan0",
            Some("dhcp"),
            Some("auto"),
            &[],
            &[],
            &[],
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        );
        assert!(a.contains("DHCP=yes"));
        assert!(a.contains("IPv6AcceptRA=yes"));
        assert!(!a.contains("Address=auto"));
    }

    #[test]
    fn bridge_netdev_and_member_enslavement_render() {
        let br = Interface {
            name: "br0".into(),
            hw_id: None,
            bind_mac: None,
            bind_addresses: Vec::new(),
            ingress_limit: None,
            offload: Default::default(),
            vti_key: None,
            wireless: None,
            wwan: None,
            ethernet: Default::default(),
            bridge: Default::default(),
            bridge_port: Default::default(),
            bond: Default::default(),
            mirror_ingress: None,
            mirror_egress: None,
            ip: Default::default(),
            ipv6: Default::default(),
            dhcp: Default::default(),
            dhcpv6: Default::default(),
            zone: Some("lan".into()),
            address: Some("10.0.0.1/24".into()),
            address6: None,
            parent: None,
            vlan: None,
            vlan_protocol: None,
            macvlan_mode: None,
            macsec_key: None,
            macsec_peer: None,
            dhcp_server: None,
            router_advert: None,
            if_type: Some(IfaceType::Bridge),
            members: vec![],
            vlan_aware: None,
            vlan_tagged: vec![],
            vlan_untagged: None,
            bond_mode: None,
            pd_from: None,
            pd_subnet: None,
            mtu: None,
            mss: None,
            mac: None,
            local: None,
            remote: None,
            tunnel_key: None,
            ttl: None,
            qos: None,
            pppoe: None,
            description: None,
            disabled: false,
        };
        let d = virtual_l2_netdev_body(&br);
        assert!(d.contains("Name=br0"));
        assert!(d.contains("Kind=bridge"));
        assert!(!d.contains("[Bond]"));
        // A member's .network carries the Bridge= enslavement in [Network].
        let member = network_body(
            "lan1",
            None,
            None,
            &[],
            &[],
            &[],
            None,
            None,
            Some("Bridge=br0"),
            None,
            None,
            None,
            None,
            false,
        );
        assert!(member.contains("[Network]"));
        assert!(member.contains("Bridge=br0"));
    }

    #[test]
    fn bond_netdev_renders_kind_and_mode() {
        let bond = Interface {
            name: "bond0".into(),
            hw_id: None,
            bind_mac: None,
            bind_addresses: Vec::new(),
            ingress_limit: None,
            offload: Default::default(),
            vti_key: None,
            wireless: None,
            wwan: None,
            ethernet: Default::default(),
            bridge: Default::default(),
            bridge_port: Default::default(),
            bond: Default::default(),
            mirror_ingress: None,
            mirror_egress: None,
            ip: Default::default(),
            ipv6: Default::default(),
            dhcp: Default::default(),
            dhcpv6: Default::default(),
            zone: None,
            address: None,
            address6: None,
            parent: None,
            vlan: None,
            vlan_protocol: None,
            macvlan_mode: None,
            macsec_key: None,
            macsec_peer: None,
            dhcp_server: None,
            router_advert: None,
            if_type: Some(IfaceType::Bond),
            members: vec![],
            vlan_aware: None,
            vlan_tagged: vec![],
            vlan_untagged: None,
            bond_mode: Some("802.3ad".into()),
            pd_from: None,
            pd_subnet: None,
            mtu: None,
            mss: None,
            mac: None,
            local: None,
            remote: None,
            tunnel_key: None,
            ttl: None,
            qos: None,
            pppoe: None,
            description: None,
            disabled: false,
        };
        let d = virtual_l2_netdev_body(&bond);
        assert!(d.contains("Kind=bond"));
        assert!(d.contains("[Bond]"));
        assert!(d.contains("Mode=802.3ad"));
        let mut b2 = bond.clone();
        b2.bond_mode = None;
        assert!(virtual_l2_netdev_body(&b2).contains("Mode=active-backup"));
        // Carrier checks run without being asked for, in every mode; a value
        // that was set stays, including the 0 that turns them off.
        assert!(d.contains("MIIMonitorSec=100ms\n"), "got:\n{d}");
        assert!(virtual_l2_netdev_body(&b2).contains("MIIMonitorSec=100ms\n"));
        for ms in [0, 250] {
            b2.bond.mii_interval = Some(ms);
            let d = virtual_l2_netdev_body(&b2);
            assert!(d.contains(&format!("MIIMonitorSec={ms}ms\n")), "got:\n{d}");
            assert_eq!(d.matches("MIIMonitorSec").count(), 1, "got:\n{d}");
        }
        // ARP monitoring excludes them.
        b2.bond.mii_interval = None;
        b2.bond.arp_interval = Some(2000);
        b2.bond.arp_target = vec!["10.0.0.1".into()];
        let d = virtual_l2_netdev_body(&b2);
        assert!(d.contains("ARPIntervalSec=2000ms\n"), "got:\n{d}");
        assert!(!d.contains("MIIMonitorSec"), "got:\n{d}");
        let member = network_body(
            "lan2",
            None,
            None,
            &[],
            &[],
            &[],
            None,
            None,
            Some("Bond=bond0"),
            None,
            None,
            None,
            None,
            false,
        );
        assert!(member.contains("Bond=bond0"));
    }

    #[test]
    fn router_advert_renders_send_ra_prefix_and_dns() {
        let ra = RouterAdvert {
            prefixes: vec!["2001:db8:1::/64".into()],
            dns: vec!["2001:db8:1::1".into()],
            managed: false,
            other_config: true,
            router_lifetime: Some(1800),
            dhcp6_pool: None,
        };
        let u = network_body(
            "lan0",
            Some("10.0.0.1/24"),
            None,
            &[],
            &[],
            &[],
            None,
            Some(&ra),
            None,
            None,
            None,
            None,
            None,
            false,
        );
        // The enabling directive stays in [Network]; the detail sections follow.
        assert!(u.contains("IPv6SendRA=yes"));
        assert!(u.contains("[IPv6SendRA]"));
        assert!(u.contains("OtherInformation=yes"));
        assert!(u.contains("RouterLifetimeSec=1800"));
        assert!(u.contains("EmitDNS=yes"));
        assert!(u.contains("DNS=2001:db8:1::1"));
        assert!(u.contains("[IPv6Prefix]"));
        assert!(u.contains("Prefix=2001:db8:1::/64"));
        assert!(u.contains("Assign=yes"));
        assert!(!u.contains("Managed=yes"));
    }

    #[test]
    fn dhcp_and_ra_enabling_directives_both_land_in_network_section() {
        // When an interface runs both a DHCP server and RA, both `DHCPServer=yes`
        // and `IPv6SendRA=yes` must appear before any sub-section opens, else one
        // would be swallowed into the other's section.
        let dhcp = DhcpServer {
            pool_offset: Some(100),
            pool_size: Some(10),
            dns: vec![],
            lease_time: None,
            default_router: None,
            domain: None,
            static_mappings: vec![],
        };
        let ra = RouterAdvert {
            prefixes: vec!["2001:db8:9::/64".into()],
            dns: vec![],
            managed: false,
            other_config: false,
            router_lifetime: None,
            dhcp6_pool: None,
        };
        let u = network_body(
            "lan0",
            Some("10.0.0.1/24"),
            None,
            &[],
            &[],
            &[],
            Some(&dhcp),
            Some(&ra),
            None,
            None,
            None,
            None,
            None,
            false,
        );
        let network_hdr = u.find("[Network]").unwrap();
        let first_subsection = u.find("[DHCPServer]").unwrap();
        let dhcp_on = u.find("DHCPServer=yes").unwrap();
        let ra_on = u.find("IPv6SendRA=yes").unwrap();
        // Both enabling directives sit inside [Network], above the first section.
        assert!(network_hdr < dhcp_on && dhcp_on < first_subsection);
        assert!(network_hdr < ra_on && ra_on < first_subsection);
    }

    #[test]
    fn wireguard_netdev_renders_kind_key_and_peer() {
        use crate::config::{WgPeer, WireguardTunnel};
        // The crypto now lives in a [[vpn.wireguard]] tunnel keyed by interface name.
        let tunnel = WireguardTunnel {
            name: "wg0".into(),
            private_key: "ICOioMTTlfQE/2NndOoEntortz+0tZ5Hll0AEM7tdmE=".into(),
            listen_port: Some(51820),
            peers: vec![WgPeer {
                public_key: "ukF+iwo+aai/wm9k1nIlxCBFRnZ+bLPb2xIu4+4PvmQ=".into(),
                allowed_ips: vec!["10.9.0.2/32".into()],
                endpoint: Some("192.0.2.7:51820".into()),
                persistent_keepalive: Some(25),
                preshared_key: None,
            }],
        };
        let d = wireguard_netdev_body("wg0", &tunnel);
        assert!(d.contains("Kind=wireguard"));
        assert!(d.contains("PrivateKey=ICOioMTTlfQE/2NndOoEntortz+0tZ5Hll0AEM7tdmE="));
        assert!(d.contains("ListenPort=51820"));
        assert!(d.contains("[WireGuardPeer]"));
        assert!(d.contains("PublicKey=ukF+iwo+aai/wm9k1nIlxCBFRnZ+bLPb2xIu4+4PvmQ="));
        assert!(d.contains("AllowedIPs=10.9.0.2/32"));
        assert!(d.contains("Endpoint=192.0.2.7:51820"));
        assert!(d.contains("PersistentKeepalive=25"));
    }

    /// What `wg syncconf` is handed when a peer edit is applied to the live
    /// device: the same key, port and peers as the `.netdev`, in `wg`'s own
    /// format. syncconf removes every peer the file does not list, so the file
    /// must list every peer — a missing one would be silently disconnected.
    #[test]
    fn wireguard_sync_carries_the_whole_peer_set_in_wg_format() {
        use crate::config::{WgPeer, WireguardTunnel};
        let peer = |key: &str, ip: &str| WgPeer {
            public_key: key.into(),
            allowed_ips: vec![ip.into(), "fd00::2/128".into()],
            endpoint: Some("192.0.2.7:51820".into()),
            persistent_keepalive: Some(25),
            preshared_key: Some("psk".into()),
        };
        let tunnel = WireguardTunnel {
            name: "wg0".into(),
            private_key: "priv".into(),
            listen_port: Some(51820),
            peers: vec![peer("a", "10.9.0.2/32"), peer("b", "10.9.0.3/32")],
        };
        let body = wireguard_sync_body(&tunnel);
        assert!(
            body.starts_with("[Interface]\nPrivateKey=priv\nListenPort=51820\n"),
            "{body}"
        );
        assert_eq!(body.matches("[Peer]").count(), 2, "{body}");
        assert!(
            !body.contains("WireGuard"),
            "networkd sections in a wg file:\n{body}"
        );
        for line in [
            "PublicKey=a",
            "PublicKey=b",
            "AllowedIPs=10.9.0.3/32,fd00::2/128",
            "Endpoint=192.0.2.7:51820",
            "PresharedKey=psk",
            "PersistentKeepalive=25",
        ] {
            assert!(body.lines().any(|l| l == line), "{line} missing:\n{body}");
        }
        // No peers left: an [Interface] alone, so syncconf removes them all.
        let empty = WireguardTunnel {
            peers: vec![],
            ..tunnel
        };
        assert!(!wireguard_sync_body(&empty).contains("[Peer]"));
    }

    #[test]
    fn vlan_aware_bridge_renders_filtering_and_port_vlans() {
        // A vlan-aware bridge netdev carries VLANFiltering=yes.
        let br = Interface {
            name: "br0".into(),
            hw_id: None,
            bind_mac: None,
            bind_addresses: Vec::new(),
            ingress_limit: None,
            offload: Default::default(),
            vti_key: None,
            wireless: None,
            wwan: None,
            ethernet: Default::default(),
            bridge: Default::default(),
            bridge_port: Default::default(),
            bond: Default::default(),
            mirror_ingress: None,
            mirror_egress: None,
            ip: Default::default(),
            ipv6: Default::default(),
            dhcp: Default::default(),
            dhcpv6: Default::default(),
            zone: Some("lan".into()),
            address: Some("10.0.0.1/24".into()),
            address6: None,
            parent: None,
            vlan: None,
            vlan_protocol: None,
            macvlan_mode: None,
            macsec_key: None,
            macsec_peer: None,
            dhcp_server: None,
            router_advert: None,
            if_type: Some(IfaceType::Bridge),
            members: vec!["lan1".into()],
            vlan_aware: Some(true),
            vlan_tagged: vec![],
            vlan_untagged: None,
            bond_mode: None,
            pd_from: None,
            pd_subnet: None,
            mtu: None,
            mss: None,
            mac: None,
            local: None,
            remote: None,
            tunnel_key: None,
            ttl: None,
            qos: None,
            pppoe: None,
            description: None,
            disabled: false,
        };
        let d = virtual_l2_netdev_body(&br);
        assert!(d.contains("VLANFiltering=yes"), "{d}");
        // A port's [BridgeVLAN] section: one VLAN= per tagged id + PVID/EgressUntagged.
        let port = bridge_vlan_body(&[10, 20], Some(1));
        assert!(port.contains("[BridgeVLAN]"), "{port}");
        assert!(port.contains("VLAN=10"), "{port}");
        assert!(port.contains("VLAN=20"), "{port}");
        assert!(port.contains("PVID=1"), "{port}");
        assert!(port.contains("EgressUntagged=1"), "{port}");
        // A non-filtering port renders nothing.
        assert!(bridge_vlan_body(&[], None).is_empty());
    }

    /// A PPPoE client interface `ppp0` over uplink `parent`, with the given
    /// credentials — for the render tests below.
    fn pppoe_iface(parent: &str, username: &str, password: &str) -> Interface {
        Interface {
            name: "ppp0".into(),
            hw_id: None,
            bind_mac: None,
            bind_addresses: Vec::new(),
            ingress_limit: None,
            offload: Default::default(),
            vti_key: None,
            wireless: None,
            wwan: None,
            ethernet: Default::default(),
            bridge: Default::default(),
            bridge_port: Default::default(),
            bond: Default::default(),
            mirror_ingress: None,
            mirror_egress: None,
            ip: Default::default(),
            ipv6: Default::default(),
            dhcp: Default::default(),
            dhcpv6: Default::default(),
            zone: Some("wan".into()),
            address: None,
            address6: None,
            pd_from: None,
            pd_subnet: None,
            parent: Some(parent.into()),
            vlan: None,
            vlan_protocol: None,
            macvlan_mode: None,
            macsec_key: None,
            macsec_peer: None,
            dhcp_server: None,
            router_advert: None,
            if_type: Some(IfaceType::Pppoe),
            members: vec![],
            vlan_aware: None,
            vlan_tagged: vec![],
            vlan_untagged: None,
            bond_mode: None,
            mtu: Some(1492),
            mss: None,
            mac: None,
            local: None,
            remote: None,
            tunnel_key: None,
            ttl: None,
            qos: None,
            pppoe: Some(Pppoe {
                username: username.into(),
                password: password.into(),
                service_name: Some("internet".into()),
                ac_name: None,
                mru: None,
            }),
            description: None,
            disabled: false,
        }
    }

    #[test]
    fn pppoe_peer_body_has_plugin_user_and_mtu() {
        let iface = pppoe_iface("eth0", "user@isp.de", "s3cret");
        let body = pppoe_peer_body(&iface);
        assert!(body.contains("plugin pppoe.so"), "got:\n{body}");
        assert!(body.contains("nic-eth0"), "got:\n{body}");
        assert!(body.contains("ifname ppp0"), "got:\n{body}");
        assert!(body.contains("user \"user@isp.de\""), "got:\n{body}");
        assert!(body.contains("mtu 1492"), "got:\n{body}");
        assert!(body.contains("mru 1492"), "got:\n{body}");
        assert!(body.contains("rp_pppoe_service internet"), "got:\n{body}");
        assert!(body.contains("defaultroute"), "got:\n{body}");
        assert!(body.contains("usepeerdns"), "got:\n{body}");
        assert!(body.contains("persist"), "got:\n{body}");
        // The password NEVER appears in the world-readable peer options.
        assert!(
            !body.contains("s3cret"),
            "peer options must not carry the password:\n{body}"
        );
    }

    #[test]
    fn only_a_zoned_pppoe_session_waits_for_the_data_plane() {
        let mut iface = pppoe_iface("eth0", "user@isp.de", "s3cret");
        iface.zone = Some("wan".into());
        let waits = format!("\nnet-init-script {PPPOE_PRE_UP}\nnet-pre-up-script {PPPOE_PRE_UP}\n");
        assert!(pppoe_peer_body(&iface).contains(&waits));
        iface.zone = None;
        assert!(!pppoe_peer_body(&iface).contains("-script"));
    }

    #[test]
    fn ppp_secrets_body_lists_credentials_only_for_pppoe() {
        let ifaces = vec![pppoe_iface("eth0", "user@isp.de", "s3cret")];
        let body = ppp_secrets_body(&ifaces, &PppoeServer::default())
            .expect("a pppoe interface yields secrets");
        assert!(
            body.contains("\"user@isp.de\"\t*\t\"s3cret\"\t*"),
            "got:\n{body}"
        );
        // No PPPoE interface → no secrets file at all.
        assert!(ppp_secrets_body(&[], &PppoeServer::default()).is_none());
    }

    /// Steering renders into the daemon as a preference of *indices*, resolved
    /// here so the daemon never has to map an interface name back to a table —
    /// and so an uplink named in a policy but absent from the box drops out
    /// rather than steering to whatever index it happened to collide with.
    #[test]
    fn a_steering_policy_renders_as_a_resolved_preference() {
        use crate::config::{HealthCheck, WanPolicy, WanUplink};
        let uplink = |iface: &str, sla: bool| WanUplink {
            interface: iface.into(),
            priority: None,
            weight: None,
            table: None,
            gateway: None,
            check: HealthCheck {
                targets: vec!["9.9.9.9".into()],
                latency: sla.then_some(80),
                ..Default::default()
            },
        };
        let mw = MultiWan {
            mode: WanMode::Failover,
            uplinks: vec![uplink("eth1", true), uplink("eth2", false)],
            policies: vec![WanPolicy {
                name: "voip".into(),
                proto: Some("udp".into()),
                destination_port: Some("5060".into()),
                uplinks: vec!["eth2".into(), "eth1".into()],
                strict: true,
                ..Default::default()
            }],
        };
        let body = multiwan_script_body(&mw).expect("uplinks render a daemon");

        // The preference is in the order it was written, as indices.
        assert!(body.contains(r#"PUP=("1 0")"#), "got:\n{body}");
        assert!(
            body.contains(r#"PSEL=("ipproto udp dport 5060")"#),
            "got:\n{body}"
        );
        assert!(body.contains("PSTRICT=(1)"), "got:\n{body}");
        // A threshold turns a single ping into a sample, because one probe
        // cannot measure loss or jitter at all.
        assert!(body.contains("PRB=(5 1)"), "got:\n{body}");
        assert!(body.contains("LAT=(80 0)"), "got:\n{body}");

        // An uplink the box does not have cannot be steered to.
        let mut ghost = mw.clone();
        ghost.policies[0].uplinks = vec!["eth9".into(), "eth1".into()];
        let body = multiwan_script_body(&ghost).unwrap();
        assert!(
            body.contains(r#"PUP=("0")"#),
            "a ghost uplink survived:\n{body}"
        );
    }

    /// A policy route is selectors first, then where a match is sent — the
    /// order `ip rule` wants. A rule with no address selector belongs to both
    /// families, because the kernel has no rule that spans them.
    #[test]
    fn a_policy_route_becomes_the_rule_the_kernel_wants() {
        use crate::config::PolicyRoute;
        let r = PolicyRoute {
            name: "guests".into(),
            source: Some("10.9.0.0/24".into()),
            table: 100,
            ..Default::default()
        };
        let args = pbr_args(&r, 10_000).expect("an enabled rule renders");
        assert_eq!(
            args,
            vec!["priority", "10000", "from", "10.9.0.0/24", "lookup", "100"]
        );
        assert_eq!(pbr_families(&r), vec!["-4"]);

        // A v6 selector makes it a v6 rule…
        let v6 = PolicyRoute {
            source: Some("fd00::/8".into()),
            ..r.clone()
        };
        assert_eq!(pbr_families(&v6), vec!["-6"]);

        // …and no address selector at all means both, since the kernel has no
        // rule that covers the two families at once.
        let ports = PolicyRoute {
            name: "voip".into(),
            proto: Some("udp".into()),
            destination_port: Some("5060".into()),
            table: 101,
            ..Default::default()
        };
        assert_eq!(pbr_families(&ports), vec!["-4", "-6"]);
        assert_eq!(
            pbr_args(&ports, 10_001).unwrap(),
            vec![
                "priority", "10001", "ipproto", "udp", "dport", "5060", "lookup", "101"
            ]
        );

        // A rule switched off installs nothing rather than installing something
        // that matches nothing.
        let off = PolicyRoute {
            disabled: true,
            ..r
        };
        assert!(pbr_args(&off, 10_000).is_none());
    }

    /// The point of the whole feature: when an encrypted upstream is set, the
    /// plaintext servers stop being upstreams. Leaving them in dnsmasq as well
    /// would send queries in the clear to whichever answered first, which is
    /// the opposite of what was asked for — so they become the proxy's
    /// bootstrap, answering exactly one question instead of every question.
    #[test]
    fn an_encrypted_upstream_takes_the_plaintext_ones_out_of_the_resolver() {
        let dns = Dns {
            serve_on: vec!["eth0".into()],
            upstream: vec!["9.9.9.9".into()],
            secure_upstream: vec!["tls://dns.quad9.net".into()],
            ..Default::default()
        };
        let conf = dnsmasq_conf_body(&dns)
            .unwrap()
            .expect("a resolver is served");
        assert!(
            conf.contains(&format!("server=127.0.0.1#{DNSPROXY_PORT}")),
            "dnsmasq does not forward to the proxy:\n{conf}"
        );
        assert!(
            !conf.contains("server=9.9.9.9"),
            "the plaintext upstream is still an upstream:\n{conf}"
        );

        let args = dnsproxy_args_body(&dns)
            .unwrap()
            .expect("an encrypted upstream renders a proxy");
        assert!(args.contains("--upstream=tls://dns.quad9.net"), "{args}");
        assert!(args.contains("--bootstrap=9.9.9.9"), "{args}");
        assert!(
            args.contains("--listen=127.0.0.1"),
            "loopback only:\n{args}"
        );
        // systemd word-splits `$ARGS`, so every flag has to be on that one line.
        assert!(args.lines().any(|l| l.starts_with("ARGS=")), "{args}");

        // …and with none set, nothing changes and no proxy is rendered.
        let plain = Dns {
            secure_upstream: vec![],
            ..dns.clone()
        };
        assert!(dnsproxy_args_body(&plain).unwrap().is_none());
        assert!(
            dnsmasq_conf_body(&plain)
                .unwrap()
                .unwrap()
                .contains("server=9.9.9.9"),
            "the plaintext upstream must still be the upstream when nothing is encrypted"
        );
    }

    /// Defence in depth behind `validate_secure_upstream`: `ARGS=` is split into
    /// words by systemd, so an upstream (or bootstrap) carrying whitespace, a
    /// quote, a backslash or a newline is refused at render time — the proxy is
    /// not started with an argument line somebody else wrote.
    #[test]
    fn the_proxy_argument_line_refuses_a_value_that_would_split() {
        for (secure, bootstrap) in [
            ("tls://dns.quad9.net --listen=0.0.0.0", "9.9.9.9"),
            ("tls://dns.quad9.net\nLD_PRELOAD=/x.so", "9.9.9.9"),
            ("tls://\"dns.quad9.net\"", "9.9.9.9"),
            ("tls://dns.quad9.net", "9.9.9.9 --listen=0.0.0.0"),
            ("tls://dns.quad9.net", "9.9.9.9\\"),
        ] {
            let dns = Dns {
                upstream: vec![bootstrap.into()],
                secure_upstream: vec![secure.into()],
                ..Default::default()
            };
            assert!(
                dnsproxy_args_body(&dns).is_err(),
                "{secure:?} / {bootstrap:?} rendered"
            );
        }
    }

    #[test]
    fn disabled_pppoe_renders_nothing_and_is_torn_down_like_a_removed_one() {
        let mut iface = pppoe_iface("eth0", "user@isp.de", "s3cret");
        iface.disabled = true;
        // A disabled PPPoE client is not "active": no pppd session should dial.
        assert!(!is_active_pppoe(&iface));
        // No credentials are rendered for it.
        assert!(
            ppp_secrets_body(std::slice::from_ref(&iface), &PppoeServer::default()).is_none(),
            "disabled pppoe must not emit credentials"
        );
        // The MSS clamp moved into the data plane, so there is no ruleset to
        // inspect here any more; `compile.rs` asserts the ceiling instead.
        // It is absent from the desired set that `apply_pppoe` builds, so the
        // teardown loop stops+removes its session exactly as for a removed one —
        // the same mechanism the enabled case leaves untouched.
        let mut enabled = pppoe_iface("eth0", "user@isp.de", "s3cret");
        enabled.disabled = false;
        assert!(is_active_pppoe(&enabled));
        assert!(
            ppp_secrets_body(std::slice::from_ref(&enabled), &PppoeServer::default()).is_some()
        );
    }

    fn bng(users: &[(&str, &str, Option<&str>)]) -> PppoeServer {
        PppoeServer {
            interface: Some("eth1".into()),
            local_address: Some("10.90.0.1".into()),
            pool_start: Some("10.90.0.100".into()),
            users: users
                .iter()
                .map(|(n, p, a)| crate::config::PppoeUser {
                    name: (*n).to_string(),
                    password: (*p).to_string(),
                    address: a.map(str::to_string),
                })
                .collect(),
            ..PppoeServer::default()
        }
    }

    #[test]
    fn a_concentrator_needs_a_link_an_address_and_a_pool_before_it_runs() {
        // Answering PADI and then failing every session looks to a subscriber
        // exactly like a broken line rather than an unconfigured box.
        let mut half = PppoeServer {
            interface: Some("eth1".into()),
            ..PppoeServer::default()
        };
        assert!(!half.runnable(), "a link alone is not a concentrator");
        half.local_address = Some("10.90.0.1".into());
        assert!(!half.runnable(), "no pool to hand out");
        half.pool_start = Some("10.90.0.100".into());
        assert!(half.runnable());
    }

    #[test]
    fn a_subscriber_row_names_this_concentrator_as_its_server() {
        // A secrets row is a table row, not a direction. With `*` in the server
        // field an ISP login this box uses upstream would also be a login *into*
        // it — which nobody configured and nobody would find by reading either
        // half.
        let mut server = bng(&[("alice", "s3cret", None)]);
        server.ac_name = Some("bng-1".into());
        let body = ppp_secrets_body(&[], &server).expect("subscribers yield credentials");
        assert!(
            body.contains("\"alice\"\t\"bng-1\"\t\"s3cret\"\t*"),
            "{body}"
        );
        assert!(
            !body.contains("\"alice\"\t*"),
            "the row is not direction-free: {body}"
        );
    }

    #[test]
    fn a_fixed_address_rides_in_the_row_that_authorises_it() {
        let mut server = bng(&[("bob", "pw", Some("10.90.0.7"))]);
        server.ac_name = Some("bng-1".into());
        let body = ppp_secrets_body(&[], &server).unwrap();
        assert!(body.contains("10.90.0.7"), "{body}");
    }

    #[test]
    fn both_halves_share_one_secrets_file_without_sharing_a_row() {
        let mut server = bng(&[("alice", "s3cret", None)]);
        server.ac_name = Some("bng-1".into());
        let client = pppoe_iface("eth0", "user@isp.de", "isp-pw");
        let body = ppp_secrets_body(std::slice::from_ref(&client), &server).unwrap();
        assert!(
            body.contains("\"user@isp.de\"\t*"),
            "the client row is gone: {body}"
        );
        assert!(
            body.contains("\"alice\"\t\"bng-1\""),
            "the server row is gone: {body}"
        );
    }

    #[test]
    fn the_session_options_carry_no_addresses() {
        // `pppoe-server` puts `<local>:<remote>` on each session's command line.
        // A second opinion here would silently win or lose on option order.
        let body = pppoe_server_options_body(&bng(&[]), true);
        assert!(!body.contains("10.90.0.1"), "{body}");
        assert!(
            body.contains("auth"),
            "an unauthenticated concentrator: {body}"
        );
        assert!(body.contains("nodefaultroute"), "{body}");
        assert!(body.contains("\nnoipv6\n"), "{body}");
    }

    #[test]
    fn a_filtered_session_waits_for_the_firewall_before_it_negotiates_and_comes_up() {
        let script = "/etc/sentinel/pppoe-session-pre-up";
        let body = pppoe_server_options_body(&bng(&[]), true);
        for option in ["net-init-script", "net-pre-up-script"] {
            let line = format!("{option} {script}");
            assert!(body.lines().any(|l| l == line), "no {line:?} in {body}");
        }
        assert!(!pppoe_server_options_body(&bng(&[]), false).contains(script));
    }

    #[test]
    fn the_arguments_name_the_link_the_gateway_and_the_pool() {
        let args = pppoe_server_args_body(&bng(&[])).unwrap();
        assert!(args.contains("-I eth1"), "{args}");
        assert!(args.contains("-L 10.90.0.1"), "{args}");
        assert!(args.contains("-R 10.90.0.100"), "{args}");
        assert!(
            args.contains("-N 64"),
            "the default session ceiling is gone: {args}"
        );
        // The program that names the link of each session by its number.
        assert!(
            args.contains(" -u -q /etc/sentinel/pppoe-session\n"),
            "{args}"
        );
    }

    /// Defence in depth behind `Appliance::validate`: every value becomes a word
    /// of `$PPPOE_SERVER_ARGS`, which systemd splits on whitespace after its
    /// environment-file parser has stripped quotes and backslashes. A value that
    /// reached the renderer unchecked must be refused, not rendered.
    #[test]
    fn the_argument_line_refuses_a_value_that_would_become_another_word() {
        for poison in [
            |b: &mut PppoeServer| b.interface = Some("eth1 -O /tmp/evil".into()),
            |b: &mut PppoeServer| b.local_address = Some("10.90.0.1\nX=1".into()),
            |b: &mut PppoeServer| b.pool_start = Some("10.90.0.100\t-q".into()),
            |b: &mut PppoeServer| b.service_name = Some("a\" -O x".into()),
            |b: &mut PppoeServer| b.ac_name = Some("bng\\ 1".into()),
        ] {
            let mut b = bng(&[]);
            poison(&mut b);
            assert!(pppoe_server_args_body(&b).is_err(), "{b:?}");
        }
    }

    #[test]
    fn a_service_name_is_offered_only_when_one_was_asked_for() {
        // Announcing a service name a subscriber did not ask for is how a PADI
        // goes unanswered.
        let plain = pppoe_server_args_body(&bng(&[])).unwrap();
        assert!(!plain.contains("-S"), "{plain}");
        let mut named = bng(&[]);
        named.service_name = Some("velstra".into());
        assert!(
            pppoe_server_args_body(&named)
                .unwrap()
                .contains("-S \"velstra\"")
        );
    }

    #[test]
    fn multiwan_script_renders_arrays_tables_and_failover() {
        use crate::config::{HealthCheck, MultiWan, WanMode, WanUplink};
        let mw = MultiWan {
            policies: Vec::new(),
            mode: WanMode::Failover,
            uplinks: vec![
                WanUplink {
                    interface: "wan0".into(),
                    priority: Some(10),
                    weight: None,
                    table: None,
                    gateway: Some("10.1.0.254".into()),
                    check: HealthCheck {
                        latency: None,
                        jitter: None,
                        loss: None,
                        probes: None,
                        targets: vec!["1.1.1.1".into()],
                        interval: Some(2),
                        timeout: Some(1),
                        fail: Some(2),
                        rise: Some(2),
                    },
                },
                WanUplink {
                    interface: "wan1".into(),
                    priority: Some(20),
                    weight: None,
                    table: None,
                    gateway: Some("10.2.0.254".into()),
                    check: HealthCheck::default(),
                },
            ],
        };
        let s = multiwan_script_body(&mw).expect("uplinks configured");
        // Per-uplink arrays are unrolled with the config values.
        assert!(s.contains("MODE=\"failover\""), "got:\n{s}");
        assert!(s.contains("IF=(\"wan0\" \"wan1\")"), "got:\n{s}");
        assert!(
            s.contains("GW=(\"10.1.0.254\" \"10.2.0.254\")"),
            "got:\n{s}"
        );
        // Derived table ids (WAN_TABLE_BASE + idx).
        assert!(s.contains("TB=(200 201)"), "got:\n{s}");
        assert!(s.contains("PR=(10 20)"), "got:\n{s}");
        // Each uplink keeps its own probe interval (uplink 1 falls back to the
        // WAN_CHECK_INTERVAL default of 5) — no collapse to a single global tick.
        assert!(s.contains("IV=(2 5)"), "got:\n{s}");
        assert!(!s.contains("INTERVAL="), "no single global tick:\n{s}");
        // The scheduler probes each uplink only when its own NEXT[i] falls due.
        assert!(s.contains("NEXT[i]=$(( now + IV[i] ))"), "got:\n{s}");
        // The fixed logic sets up per-uplink tables + programs the main default.
        assert!(
            s.contains("ip route replace default ${HOP[i]} table \"${TB[i]}\""),
            "got:\n{s}"
        );
        assert!(
            s.contains("ip rule add from \"${SRC[i]}\" lookup \"${TB[i]}\""),
            "got:\n{s}"
        );
        // The default route is compared with the uplinks in every round, not
        // only when one changed: at boot no uplink changes, it gets an address.
        let rounds = s.split_once("while true; do").expect("a loop").1;
        assert!(rounds.contains("\n  setup\n"), "got:\n{s}");
        assert!(rounds.contains("\n  apply; routed=$?\n"), "got:\n{s}");
        // No uplink ⇒ no script.
        assert!(multiwan_script_body(&MultiWan::default()).is_none());
    }

    #[test]
    fn multiwan_load_balance_mode_renders() {
        use crate::config::{HealthCheck, MultiWan, WanMode, WanUplink};
        let mw = MultiWan {
            policies: Vec::new(),
            mode: WanMode::LoadBalance,
            uplinks: vec![
                WanUplink {
                    interface: "wan0".into(),
                    priority: None,
                    weight: Some(3),
                    table: Some(210),
                    gateway: None, // dhcp ⇒ resolved at runtime (empty token)
                    check: HealthCheck::default(),
                },
                WanUplink {
                    interface: "wan1".into(),
                    priority: None,
                    weight: Some(1),
                    table: Some(211),
                    gateway: Some("10.2.0.254".into()),
                    check: HealthCheck::default(),
                },
            ],
        };
        let s = multiwan_script_body(&mw).expect("uplinks configured");
        assert!(s.contains("MODE=\"load-balance\""), "got:\n{s}");
        // A dhcp/unset gateway renders an empty token (resolved at runtime).
        assert!(s.contains("GW=(\"\" \"10.2.0.254\")"), "got:\n{s}");
        assert!(s.contains("WT=(3 1)"), "got:\n{s}");
        assert!(s.contains("TB=(210 211)"), "got:\n{s}");
        // The multipath default is built from healthy uplinks by weight.
        assert!(
            s.contains("nexthop ${HOP[i]} weight \"${WT[i]}\""),
            "got:\n{s}"
        );
    }

    #[test]
    fn multiwan_uplinks_keep_distinct_check_intervals() {
        use crate::config::{HealthCheck, MultiWan, WanMode, WanUplink};
        let mk = |iface: &str, interval: u32| WanUplink {
            interface: iface.into(),
            priority: None,
            weight: None,
            table: None,
            gateway: Some("10.0.0.254".into()),
            check: HealthCheck {
                latency: None,
                jitter: None,
                loss: None,
                probes: None,
                targets: vec!["1.1.1.1".into()],
                interval: Some(interval),
                ..HealthCheck::default()
            },
        };
        let mw = MultiWan {
            policies: Vec::new(),
            mode: WanMode::Failover,
            uplinks: vec![mk("wan0", 5), mk("wan1", 30)],
        };
        let s = multiwan_script_body(&mw).expect("uplinks configured");
        // Both cadences survive verbatim — the fast uplink does not force the slow
        // one to 5s, nor does the slow one relax the fast one to 30s.
        assert!(s.contains("IV=(5 30)"), "got:\n{s}");
        // A per-uplink next-due gate drives the scheduling.
        assert!(
            s.contains("[ \"$now\" -lt \"${NEXT[i]}\" ] && continue"),
            "got:\n{s}"
        );
        // The daemon sleeps only until the soonest uplink is due, never a fixed tick.
        assert!(s.contains("s=$(( nxt - $(date +%s) ))"), "got:\n{s}");
        assert!(!s.contains("sleep \"$INTERVAL\""), "no global tick:\n{s}");
    }

    // --- Box services (roadmap C18) ---------------------------------------

    #[test]
    fn lldp_conf_renders_pattern_or_nothing() {
        // Disabled ⇒ no file at all (the daemon stays stopped).
        assert!(lldpd_conf_body(&Lldp::default()).is_none());
        // Enabled with a whitelist ⇒ an interface pattern.
        let l = Lldp {
            enable: true,
            interface: vec!["lan0".into(), "wan0".into()],
        };
        let body = lldpd_conf_body(&l).expect("enabled");
        assert!(
            body.contains("configure system interface pattern lan0,wan0"),
            "got:\n{body}"
        );
        // Enabled with no whitelist ⇒ header only (lldpd's default = all links).
        let all = Lldp {
            enable: true,
            interface: vec![],
        };
        let body = lldpd_conf_body(&all).expect("enabled");
        assert!(!body.contains("interface pattern"), "got:\n{body}");
    }

    /// A drop-in is a unit file: a leading space before `[Unit]` makes systemd
    /// ignore the section, and the alert then silently never fires.
    #[test]
    fn the_alert_dropin_is_a_parseable_unit_file() {
        let body = alert_dropin_body();
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines[1], "[Unit]", "got {:?}", lines[1]);
        assert_eq!(lines[2], "OnFailure=sentinel-alert@%n.service");
        assert!(body.ends_with('\n'), "got:\n{body}");
        assert_eq!(
            alert_dropin_path("velstra.service").to_str(),
            Some("/run/systemd/system/velstra.service.d/50-sentinel-alert.conf")
        );
    }

    /// The two defaults that keep a collector from being flooded or a wedged one
    /// from taking rsyslog with it are the whole reason this render is not a
    /// one-liner, so they are asserted rather than assumed.
    #[test]
    fn rsyslog_conf_buffers_every_target_and_keeps_its_journal_cursor() {
        assert!(rsyslog_conf_body(&Syslog::default()).unwrap().is_none());
        let s = Syslog {
            targets: vec![
                SyslogTarget {
                    facility: Vec::new(),
                    host: "10.0.0.9".into(),
                    port: None,
                    proto: None,
                    level: None,
                },
                SyslogTarget {
                    facility: Vec::new(),
                    host: "logs.example.com".into(),
                    port: Some(6514),
                    proto: Some(SyslogProto::Tcp),
                    level: Some(SyslogLevel::Warning),
                },
            ],
        };
        let body = rsyslog_conf_body(&s).unwrap().expect("configured");

        // Defaults: udp, 514, info — a bare `target <host>` forwards.
        assert!(
            body.contains(
                "*.info action(type=\"omfwd\" target=\"10.0.0.9\" port=\"514\" protocol=\"udp\""
            ),
            "got:\n{body}"
        );
        assert!(
            body.contains("target=\"logs.example.com\" port=\"6514\" protocol=\"tcp\""),
            "got:\n{body}"
        );
        assert!(body.contains("*.warning action("), "got:\n{body}");

        // RFC 5424 framing, not the legacy BSD line: a collector needs the
        // structured fields and a real timestamp.
        assert_eq!(body.matches("RSYSLOG_SyslogProtocol23Format").count(), 2);

        // Every action queues and retries forever. Without this a TCP collector
        // that stops answering blocks the main queue and the box looks wedged.
        assert_eq!(body.matches("queue.type=\"linkedList\"").count(), 2);
        assert_eq!(body.matches("action.resumeRetryCount=\"-1\"").count(), 2);

        // The journal cursor is persistent, or every restart re-ships the whole
        // journal; ignore-previous covers the first start, where there is none.
        assert!(body.contains("/var/lib/sentinel/rsyslog"), "got:\n{body}");
        assert!(body.contains("StateFile=\"journal.state\""), "got:\n{body}");
        assert!(
            body.contains("IgnorePreviousMessages=\"on\""),
            "got:\n{body}"
        );
    }

    /// A host is rendered into a quoted rsyslog parameter, so a quote would end
    /// the string and let the rest be read as configuration.
    #[test]
    fn a_syslog_host_with_an_unsafe_character_is_refused() {
        let s = Syslog {
            targets: vec![SyslogTarget {
                facility: Vec::new(),
                host: "10.0.0.9\" x=\"y".into(),
                port: None,
                proto: None,
                level: None,
            }],
        };
        assert!(rsyslog_conf_body(&s).is_err());
    }

    #[test]
    fn snmp_conf_is_read_only_and_scopes_by_family() {
        assert!(snmpd_conf_body(&Snmp::default()).unwrap().is_none());
        let s = Snmp {
            community: Some("public".into()),
            listen: Some("udp:10.0.0.1:161".into()),
            location: Some("rack 4".into()),
            contact: Some("noc@example".into()),
            allow: vec!["10.0.0.0/24".into(), "fd00::/64".into()],
        };
        let body = snmpd_conf_body(&s).unwrap().expect("configured");
        assert!(
            body.contains("agentaddress udp:10.0.0.1:161"),
            "got:\n{body}"
        );
        // IPv4 source ⇒ rocommunity; IPv6 source ⇒ rocommunity6. Read-only only.
        assert!(
            body.contains("rocommunity public 10.0.0.0/24"),
            "got:\n{body}"
        );
        assert!(
            body.contains("rocommunity6 public fd00::/64"),
            "got:\n{body}"
        );
        assert!(
            !body.contains("rwcommunity"),
            "must never render write access"
        );
        assert!(body.contains("syslocation rack 4"), "got:\n{body}");
        // No allow list ⇒ `default` (any source).
        let any = Snmp {
            community: Some("public".into()),
            ..Snmp::default()
        };
        assert!(
            snmpd_conf_body(&any)
                .unwrap()
                .expect("configured")
                .contains("rocommunity public default")
        );
    }

    #[test]
    fn snmp_rejects_injection_in_location_and_contact() {
        // A newline in location/contact would splice a fresh snmpd directive.
        let loc = Snmp {
            community: Some("public".into()),
            location: Some("rack\nrwcommunity evil".into()),
            ..Snmp::default()
        };
        assert!(snmpd_conf_body(&loc).is_err());
        let contact = Snmp {
            community: Some("public".into()),
            contact: Some("noc\nrwcommunity evil".into()),
            ..Snmp::default()
        };
        assert!(snmpd_conf_body(&contact).is_err());
    }

    #[test]
    fn avahi_reflector_conf_renders() {
        assert!(avahi_conf_body(&Mdns::default()).is_none());
        let m = Mdns {
            interface: vec!["lan0".into(), "iot0".into()],
        };
        let body = avahi_conf_body(&m).expect("configured");
        assert!(body.contains("enable-reflector=yes"), "got:\n{body}");
        assert!(body.contains("allow-interfaces=lan0,iot0"), "got:\n{body}");
    }

    #[test]
    fn ddclient_conf_renders_secret_and_use_modes() {
        assert!(ddclient_conf_body(&Dyndns::default()).unwrap().is_none());
        // An interface ⇒ use=if; a password is single-quoted.
        let d = Dyndns {
            provider: Some("cloudflare".into()),
            server: None,
            hostname: Some("fw.example.com".into()),
            login: Some("user@example".into()),
            password: Some("secret-token".into()),
            interface: Some("wan0".into()),
        };
        let body = ddclient_conf_body(&d).unwrap().expect("configured");
        assert!(body.contains("protocol=cloudflare"), "got:\n{body}");
        assert!(body.contains("use=if, if=wan0"), "got:\n{body}");
        assert!(body.contains("password='secret-token'"), "got:\n{body}");
        assert!(body.trim_end().ends_with("fw.example.com"), "got:\n{body}");
        // No interface ⇒ use=web (discover the WAN IP).
        let web = Dyndns {
            interface: None,
            ..d
        };
        assert!(
            ddclient_conf_body(&web)
                .unwrap()
                .expect("configured")
                .contains("use=web")
        );
    }

    #[test]
    fn ddclient_rejects_injection_in_fields() {
        for provider in [
            "dyndns2\nssl=no",
            "dyndns2\rssl=no",
            "dyndns2,ssl=no",
            "",
            "dyndns2 ssl=no",
        ] {
            let dd = Dyndns {
                hostname: Some("fw.example.com".into()),
                provider: Some(provider.into()),
                ..Dyndns::default()
            };
            assert!(
                ddclient_conf_body(&dd).is_err(),
                "unsafe provider {provider:?}"
            );
        }
        // A `'` in the single-quoted password breaks out of the quoting.
        let pw = Dyndns {
            hostname: Some("fw.example.com".into()),
            password: Some("a'; evil".into()),
            ..Dyndns::default()
        };
        assert!(ddclient_conf_body(&pw).is_err());
        // A newline in a bare/`key=value` field would inject a directive.
        let host = Dyndns {
            hostname: Some("fw.example.com\nlogin=evil".into()),
            ..Dyndns::default()
        };
        assert!(ddclient_conf_body(&host).is_err());
        let login = Dyndns {
            hostname: Some("fw.example.com".into()),
            login: Some("u\nserver=evil".into()),
            ..Dyndns::default()
        };
        assert!(ddclient_conf_body(&login).is_err());
    }

    /// A bare interface carrying just a name + address (Interface has no Default).
    fn iface_addr(name: &str, address: &str) -> Interface {
        Interface {
            name: name.into(),
            hw_id: None,
            bind_mac: None,
            bind_addresses: Vec::new(),
            ingress_limit: None,
            offload: Default::default(),
            vti_key: None,
            wireless: None,
            wwan: None,
            ethernet: Default::default(),
            bridge: Default::default(),
            bridge_port: Default::default(),
            bond: Default::default(),
            mirror_ingress: None,
            mirror_egress: None,
            ip: Default::default(),
            ipv6: Default::default(),
            dhcp: Default::default(),
            dhcpv6: Default::default(),
            zone: None,
            address: Some(address.into()),
            address6: None,
            parent: None,
            vlan: None,
            vlan_protocol: None,
            macvlan_mode: None,
            macsec_key: None,
            macsec_peer: None,
            dhcp_server: None,
            router_advert: None,
            if_type: None,
            members: vec![],
            vlan_aware: None,
            vlan_tagged: vec![],
            vlan_untagged: None,
            bond_mode: None,
            pd_from: None,
            pd_subnet: None,
            mtu: None,
            mss: None,
            mac: None,
            local: None,
            remote: None,
            tunnel_key: None,
            ttl: None,
            qos: None,
            pppoe: None,
            description: None,
            disabled: false,
        }
    }

    /// The two halves of the per-link blocks land in the two places that own
    /// them: what networkd has a directive for goes in the `.network` unit, the
    /// ARP switches it has none for go in the sysctl drop-in. The point of
    /// asserting both together is that neither half may quietly become the empty
    /// set.
    #[test]
    fn per_link_options_split_between_networkd_and_sysctl() {
        let ip = IpOptions {
            disable_forwarding: true,
            proxy_arp: true,
            proxy_arp_pvlan: true,
            arp_cache_timeout: Some(30),
            arp_filter: true,
            arp_accept: true,
            arp_announce: true,
            arp_ignore: false,
            directed_broadcast: true,
        };
        let ipv6 = Ip6Options {
            disable_forwarding: true,
            no_link_local: true,
            dad_transmits: Some(2),
            accept_dad: Some(2),
        };
        let dhcp = DhcpClient {
            client_id: Some("duid".into()),
            duid: Some("00:03:00:01:02:00:00:00:00:02".into()),
            host_name: Some("fw".into()),
            vendor_class_id: Some("sentinel".into()),
            user_class: Some("residential".into()),
            no_default_route: true,
            default_route_distance: Some(210),
            reject: vec!["192.0.2.9".into(), "198.51.100.0/24".into()],
        };
        let dhcpv6 = Dhcp6Client {
            duid: Some("00:03:00:01:02:00:00:00:00:01".into()),
            rapid_commit: true,
            parameters_only: true,
            no_release: true,
        };
        let u = network_unit_body(
            "wan0",
            Some("dhcp"),
            Some("dhcp"),
            &[],
            &[],
            &[],
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
            None,
            &LinkTunables {
                ip: Some(&ip),
                ipv6: Some(&ipv6),
                dhcp: Some(&dhcp),
                dhcpv6: Some(&dhcpv6),
                ..Default::default()
            },
        );
        for want in [
            "IPv4Forwarding=no",
            "IPv4ProxyARP=yes",
            "IPv4ProxyARPPrivateVLAN=yes",
            "IPv6Forwarding=no",
            "LinkLocalAddressing=no",
            "IPv6DuplicateAddressDetection=2",
            "ClientIdentifier=duid",
            "DUIDRawData=00:03:00:01:02:00:00:00:00:02",
            "Hostname=fw",
            "VendorClassIdentifier=sentinel",
            "UserClass=residential",
            "UseGateway=no",
            "UseRoutes=no",
            "RouteMetric=210",
            "DenyList=192.0.2.9 198.51.100.0/24",
            "WithoutRA=information-request",
            "DUIDType=raw",
            "DUIDRawData=00:03:00:01:02:00:00:00:00:01",
            "RapidCommit=yes",
            "SendRelease=no",
        ] {
            assert!(u.contains(want), "{want:?} missing from:\n{u}");
        }
        // Every [Network] directive has to precede the first sub-section, or it
        // lands in [DHCPv4] and is ignored.
        let first_section = u.find("\n[DHCPv4]").expect("a [DHCPv4] section");
        assert_eq!(u.matches("[DHCPv4]").count(), 1);
        assert!(u.contains("RequestBroadcast=yes"));
        assert!(u[..first_section].contains("IPv4ProxyARP=yes"));

        // The ARP switches have no networkd directive and must not be invented.
        assert!(
            !u.contains("arp_filter"),
            "sysctls leaked into the unit:\n{u}"
        );

        let mut a = Appliance::from_toml("[system]\nhostname = \"fw\"\n").unwrap();
        let mut i = iface_addr("wan0", "dhcp");
        i.ip = ip;
        i.ipv6 = ipv6;
        a.interfaces = vec![i];
        let sys: Vec<String> = link_sysctls(&a)
            .into_iter()
            .map(|(dir, iface, knob, v)| format!("{dir}.{iface}.{knob}={v}"))
            .collect();
        assert_eq!(
            sys,
            [
                "net.ipv4.conf.wan0.forwarding=0",
                "net.ipv6.conf.wan0.forwarding=0",
                "net.ipv4.conf.wan0.arp_filter=1",
                "net.ipv4.conf.wan0.arp_accept=1",
                "net.ipv4.conf.wan0.bc_forwarding=1",
                "net.ipv4.conf.wan0.arp_announce=2",
                // seconds in the configuration, milliseconds in the kernel
                "net.ipv4.neigh.wan0.base_reachable_time_ms=30000",
                "net.ipv6.conf.wan0.accept_dad=2",
            ]
        );
    }

    #[test]
    fn routing_gates_have_defaults_and_explicit_overrides_are_reversible() {
        let mut a = Appliance::from_toml("[system]\nhostname = \"fw\"\n").unwrap();
        assert_eq!(routing_sysctls(&a)["net.ipv6.conf.all.forwarding"], "1");
        assert_eq!(routing_sysctls(&a)["net.ipv4.ip_forward"], "1");
        a.system
            .sysctl
            .insert("net.ipv6.conf.all.forwarding".into(), "0".into());
        assert_eq!(routing_sysctls(&a)["net.ipv6.conf.all.forwarding"], "0");
        a.system.sysctl.clear();
        assert_eq!(routing_sysctls(&a)["net.ipv6.conf.all.forwarding"], "1");
    }

    /// A NIC that has gone (unplugged, moved to another namespace) is not
    /// waited for: nothing would create it, and failing on it fails the
    /// rollback too. A link a `.netdev` or Sentinel itself creates still is.
    #[test]
    fn a_missing_kernel_link_is_not_awaited_but_a_created_one_is() {
        let a = Appliance::from_toml(
            r#"
[system]
hostname = "fw"
[[interface]]
name = "eth0"
[[interface]]
name = "wlan1"
zone = "lan"
[[interface]]
name = "lo1"
type = "dummy"
[[interface]]
name = "eth0.20"
parent = "eth0"
vlan = 20
"#,
        )
        .unwrap();
        let reloaded: Vec<String> = ["eth0", "wlan1", "lo1", "eth0.20"]
            .map(String::from)
            .to_vec();
        let desired: BTreeMap<String, String> = [netdev_name("lo1"), netdev_name("eth0.20")]
            .into_iter()
            .map(|n| (n, String::new()))
            .collect();
        // Only eth0 is present: wlan1 is a kernel link that left, lo1 and the
        // VLAN are devices networkd has yet to create.
        let absent = absent_kernel_links(&reloaded, &a.interfaces, &desired, |n| n == "eth0");
        assert_eq!(absent, vec!["wlan1".to_string()]);
        // The VLAN is awaited even without a `.netdev` in hand.
        let absent =
            absent_kernel_links(&reloaded, &a.interfaces, &BTreeMap::new(), |n| n == "eth0");
        assert!(!absent.contains(&"eth0.20".to_string()), "{absent:?}");
        // Nothing is absent when everything is present.
        assert!(absent_kernel_links(&reloaded, &a.interfaces, &desired, |_| true).is_empty());
    }

    const L2TP_APPLIANCE: &str = r#"
[system]
hostname = "fw"
[[interface]]
name = "eth1"
zone = "wan"
address = "10.0.0.1/24"
[[interface]]
name = "l2tp0"
type = "l2tpv3"
local = "10.0.0.1"
remote = "10.0.0.2"
key = 100
address = "192.168.5.1/24"
"#;

    /// An L2TPv3 pseudowire is built by `sentinel-l2tp`, which runs after the
    /// networkd reload. Waiting for it inside the reload failed every commit that
    /// added one ("network interface l2tp0 was not created"), so it is taken out
    /// of the reload until it exists — and checked once its unit has run.
    #[test]
    fn a_script_built_link_is_awaited_after_its_script_not_in_the_reload() {
        let a = Appliance::from_toml(L2TP_APPLIANCE).unwrap();
        let reloaded: Vec<String> = ["eth1", "l2tp0"].map(String::from).to_vec();
        assert_eq!(
            unbuilt_scripted_links(&reloaded, &a.interfaces, |n| n == "eth1"),
            vec!["l2tp0".to_string()]
        );
        // Once it exists it is reconfigured like any other link.
        assert!(unbuilt_scripted_links(&reloaded, &a.interfaces, |_| true).is_empty());
        // ...and its absence after the script ran fails the commit.
        assert_eq!(
            missing_scripted_links(&a, |n| n == "eth1"),
            vec!["l2tp0".to_string()]
        );
        assert!(missing_scripted_links(&a, |_| true).is_empty());
        // A disabled pseudowire is not built, so it is not missing.
        let mut disabled = a.clone();
        disabled.interfaces[1].disabled = true;
        assert!(missing_scripted_links(&disabled, |n| n == "eth1").is_empty());
    }

    /// The data plane is asked to confirm its hooks whenever a zoned link
    /// exists; with every zoned link absent there is nothing to hook, and an
    /// agent that cannot start must not turn the "not filtering" warning into a
    /// refused commit.
    #[test]
    fn data_plane_verification_needs_a_zoned_link_that_exists() {
        let a = Appliance::from_toml(L2TP_APPLIANCE).unwrap();
        assert!(needs_data_plane_verify(&a, |_| true));
        assert!(needs_data_plane_verify(&a, |n| n == "eth1"));
        // Only the unzoned pseudowire is there: nothing zoned to verify.
        assert!(!needs_data_plane_verify(&a, |n| n == "l2tp0"));
        assert!(!needs_data_plane_verify(&a, |_| false));
        // A disabled zoned link is never raised, so it needs no hooks.
        let mut disabled = a.clone();
        disabled.interfaces[0].disabled = true;
        assert!(!needs_data_plane_verify(&disabled, |_| true));
    }

    /// The bridge's own settings reach its `.netdev`, under one `[Bridge]`
    /// header shared with VLAN filtering.
    #[test]
    fn a_bridge_netdev_carries_its_spanning_tree_and_multicast_settings() {
        let a = Appliance::from_toml(
            r#"
[system]
hostname = "fw"
[[interface]]
name = "br0"
type = "bridge"
address = "10.0.0.1/24"
[interface.bridge]
stp = true
priority = 4096
hello-time = 2
max-age = 20
forward-delay = 4
ageing-time = 120
igmp-snooping = true
igmp-querier = true
"#,
        )
        .unwrap();
        let body = virtual_l2_netdev_body(&a.interfaces[0]);
        for want in [
            "Kind=bridge",
            "[Bridge]",
            "STP=yes",
            "Priority=4096",
            "HelloTimeSec=2",
            "MaxAgeSec=20",
            "ForwardDelaySec=4",
            "AgeingTimeSec=120",
            "MulticastSnooping=yes",
            "MulticastQuerier=yes",
        ] {
            assert!(body.contains(want), "{want:?} missing from:\n{body}");
        }
        assert_eq!(body.matches("[Bridge]").count(), 1, "{body}");
    }

    /// A dummy link needs a `.netdev` written for it or the device never exists.
    ///
    /// The renderer had always known how to write `Kind=dummy`; the predicate
    /// deciding who gets a `.netdev` was the one deciding who may enslave
    /// members, and a dummy enslaves nothing. So `type = "dummy"` validated,
    /// rendered a `.network` unit, and produced no link — visible only as
    /// `networkctl reconfigure dum0: No such device` in a warning.
    #[test]
    fn a_dummy_link_is_among_the_devices_this_box_creates() {
        let mut dum = iface_addr("dum0", "10.255.0.1/32");
        dum.if_type = Some(IfaceType::Dummy);
        let mut br = iface_addr("br0", "10.0.0.1/24");
        br.if_type = Some(IfaceType::Bridge);
        let plain = iface_addr("eth0", "10.1.0.1/24");
        let ifaces = vec![dum, br, plain];

        let names: Vec<&str> = virtual_l2_netdev_ifaces(&ifaces)
            .iter()
            .map(|i| i.name.as_str())
            .collect();
        assert_eq!(names, ["dum0", "br0"]);
        assert!(virtual_l2_netdev_body(&ifaces[0]).contains("Kind=dummy"));
    }

    /// A VLAN subinterface is `eth0.100`, and the kernel spells its sysctls with
    /// the dot and the slash swapped. Getting this wrong writes to a path that
    /// does not exist — on a firewall, most of its interfaces.
    #[test]
    fn a_vlan_subinterface_sysctl_swaps_the_dot_and_the_slash() {
        assert_eq!(
            system::sysctl_iface_key("net.ipv4.conf", "eth0.100", "arp_filter"),
            "net.ipv4.conf.eth0/100.arp_filter"
        );
        assert_eq!(
            system::sysctl_iface_key("net.ipv4.conf", "eth0", "arp_filter"),
            "net.ipv4.conf.eth0.arp_filter"
        );
    }

    #[test]
    fn dhcp_relay_conf_renders_dnsmasq_relay_or_nothing() {
        let ifaces = vec![
            iface_addr("lan0", "10.0.7.1/24"),
            iface_addr("wan0", "dhcp"),
        ];
        assert!(dhcp_relay_conf_body(&DhcpRelay::default(), &ifaces).is_none());
        // No server ⇒ nothing (a relay needs an upstream).
        let no_srv = DhcpRelay {
            interface: vec!["lan0".into()],
            server: vec![],
            server6: vec![],
        };
        assert!(dhcp_relay_conf_body(&no_srv, &ifaces).is_none());
        // A static-addressed relay interface ⇒ a `dhcp-relay=<local>,<server>`
        // line per server; `port=0` disables this instance's DNS half.
        let r = DhcpRelay {
            interface: vec!["lan0".into()],
            server: vec!["10.0.99.1".into(), "10.0.99.2".into()],
            server6: vec![],
        };
        let body = dhcp_relay_conf_body(&r, &ifaces).expect("configured");
        assert!(body.contains("port=0"), "got:\n{body}");
        assert!(
            body.contains("dhcp-relay=10.0.7.1,10.0.99.1"),
            "got:\n{body}"
        );
        assert!(
            body.contains("dhcp-relay=10.0.7.1,10.0.99.2"),
            "got:\n{body}"
        );
    }

    #[test]
    fn dhcp_relay_conf_renders_ipv6_and_dual_stack() {
        // A dual-stack interface (v4 `address` + v6 `address6`) relaying both
        // families emits a v4 line (giaddr) AND a v6 line (local v6) per upstream.
        let mut lan = iface_addr("lan0", "10.0.7.1/24");
        lan.address6 = Some("2001:db8:7::1/64".into());
        let ifaces = vec![lan];
        let r = DhcpRelay {
            interface: vec!["lan0".into()],
            server: vec!["10.0.99.1".into()],
            server6: vec!["2001:db8:99::1".into(), "ff05::1:3".into()],
        };
        let body = dhcp_relay_conf_body(&r, &ifaces).expect("configured");
        assert!(
            body.contains("dhcp-relay=10.0.7.1,10.0.99.1"),
            "got:\n{body}"
        );
        assert!(
            body.contains("dhcp-relay=2001:db8:7::1,2001:db8:99::1"),
            "got:\n{body}"
        );
        assert!(
            body.contains("dhcp-relay=2001:db8:7::1,ff05::1:3"),
            "got:\n{body}"
        );

        // v6-only: an interface with only `address6` and only `server6` set still
        // relays v6 (no v4 line, no v4 address needed).
        let v6only = DhcpRelay {
            interface: vec!["lan0".into()],
            server: vec![],
            server6: vec!["2001:db8:99::1".into()],
        };
        let body = dhcp_relay_conf_body(&v6only, &ifaces).expect("configured");
        assert!(
            body.contains("dhcp-relay=2001:db8:7::1,2001:db8:99::1"),
            "got:\n{body}"
        );
        assert!(!body.contains("10.0.99"), "no v4 lines expected:\n{body}");
    }

    #[test]
    fn dhcp6_conf_renders_stateful_pool_or_nothing() {
        use crate::config::Dhcp6Pool;
        // No interface with a pool ⇒ nothing.
        let plain = vec![iface_addr("lan0", "10.0.0.1/24")];
        assert!(dhcp6_conf_body(&plain).is_none());
        // An interface whose RA carries a `dhcp6-pool` ⇒ one `interface=` +
        // `dhcp-range=<start>,<end>,<prefix-len>,<lease>`; prefix-len taken from the
        // advertised prefix, lease defaulting to 12h when unset.
        let mut lan = iface_addr("lan0", "10.0.0.1/24");
        lan.router_advert = Some(RouterAdvert {
            prefixes: vec!["2001:db8:1::/64".into()],
            dns: vec![],
            managed: false,
            other_config: false,
            router_lifetime: None,
            dhcp6_pool: Some(Dhcp6Pool {
                start: "2001:db8:1::100".into(),
                end: "2001:db8:1::1ff".into(),
                lease_time: None,
            }),
        });
        let body = dhcp6_conf_body(&[lan]).expect("configured");
        assert!(body.contains("port=0"), "got:\n{body}");
        assert!(body.contains("interface=lan0"), "got:\n{body}");
        assert!(
            body.contains("dhcp-range=2001:db8:1::100,2001:db8:1::1ff,64,43200"),
            "got:\n{body}"
        );
        // An explicit lease overrides the default.
        let mut lan = iface_addr("lan0", "10.0.0.1/24");
        lan.router_advert = Some(RouterAdvert {
            prefixes: vec!["2001:db8:2::/60".into()],
            dns: vec![],
            managed: true,
            other_config: false,
            router_lifetime: None,
            dhcp6_pool: Some(Dhcp6Pool {
                start: "2001:db8:2::10".into(),
                end: "2001:db8:2::20".into(),
                lease_time: Some(7200),
            }),
        });
        let body = dhcp6_conf_body(&[lan]).expect("configured");
        assert!(
            body.contains("dhcp-range=2001:db8:2::10,2001:db8:2::20,60,7200"),
            "got:\n{body}"
        );
    }

    #[test]
    fn nat64_router_ipv4_is_pool_first_host() {
        assert_eq!(
            nat64_router_ipv4("192.0.2.0/24").as_deref(),
            Some("192.0.2.1")
        );
        assert_eq!(
            nat64_router_ipv4("10.64.0.0/10").as_deref(),
            Some("10.64.0.1")
        );
        assert!(nat64_router_ipv4("192.0.2.1").is_none()); // no prefix
    }

    #[test]
    fn tayga_renders_conf_and_setup_or_nothing() {
        let mut lan6 = iface_addr("lan6", "dhcp");
        lan6.address = None;
        lan6.address6 = Some("2001:db8:64::1/64".into());
        let ifaces = vec![lan6];
        // Off ⇒ nothing.
        assert!(tayga_conf_body(&Nat64::default(), &ifaces).is_none());
        assert!(tayga_setup_body(&Nat64::default()).is_none());
        // Enabled with the well-known prefix + a pool ⇒ tayga.conf + setup script.
        let n64 = Nat64 {
            enabled: true,
            prefix: None,
            pool: Some("192.0.2.0/24".into()),
            interface: Some("lan6".into()),
            dns64: true,
        };
        let conf = tayga_conf_body(&n64, &ifaces).expect("configured");
        assert!(conf.contains("tun-device nat64"), "got:\n{conf}");
        assert!(conf.contains("ipv4-addr 192.0.2.1"), "got:\n{conf}");
        assert!(conf.contains("ipv6-addr 2001:db8:64::1"), "got:\n{conf}");
        assert!(conf.contains("prefix 64:ff9b::/96"), "got:\n{conf}");
        assert!(conf.contains("dynamic-pool 192.0.2.0/24"), "got:\n{conf}");
        let setup = tayga_setup_body(&n64).expect("configured");
        assert!(setup.contains("tayga --mktun"), "got:\n{setup}");
        assert!(
            setup.contains("ip route replace 192.0.2.0/24 dev nat64"),
            "got:\n{setup}"
        );
        assert!(
            setup.contains("ip -6 route replace 64:ff9b::/96 dev nat64"),
            "got:\n{setup}"
        );
        assert!(
            setup.contains("net.ipv6.conf.all.forwarding=1"),
            "got:\n{setup}"
        );
    }

    #[test]
    fn unbound_dns64_renders_synth_or_nothing() {
        let mut lan6 = iface_addr("lan6", "dhcp");
        lan6.address = None;
        lan6.address6 = Some("2001:db8:64::1/64".into());
        let ifaces = vec![lan6];
        let dns = Dns {
            allow_from: Vec::new(),
            dont_query: Vec::new(),
            secure_upstream: Vec::new(),
            negative_ttl: None,
            txt_record: Default::default(),
            upstream: vec!["10.64.2.2".into()],
            ..Dns::default()
        };
        // dns64 off ⇒ nothing.
        let off = Nat64 {
            enabled: true,
            pool: Some("192.0.2.0/24".into()),
            interface: Some("lan6".into()),
            dns64: false,
            ..Nat64::default()
        };
        assert!(unbound_dns64_body(&off, &dns, &ifaces).is_none());
        // dns64 on ⇒ unbound binds the serving interface's v6 addr, DNS64 synthesis
        // in the prefix, forwarding to the upstream.
        let on = Nat64 { dns64: true, ..off };
        let body = unbound_dns64_body(&on, &dns, &ifaces).expect("configured");
        assert!(body.contains("interface: 2001:db8:64::1"), "got:\n{body}");
        assert!(
            body.contains("module-config: \"dns64 iterator\""),
            "got:\n{body}"
        );
        assert!(body.contains("dns64-prefix: 64:ff9b::/96"), "got:\n{body}");
        assert!(body.contains("forward-addr: 10.64.2.2"), "got:\n{body}");
    }
}

/// DHCP on a segment whose gateway is a virtual (VRRP / HA) address. Without
/// `default-router` networkd advertises the serving member's *own* address, and
/// that address leaves with the member: after a failover every client keeps a
/// gateway that no longer answers until its lease runs out.
#[cfg(test)]
mod dhcp_vip_tests {
    use super::*;
    use crate::config::DhcpServer;

    fn ha_with_dhcp() -> Appliance {
        let mut a = crate::ha::paired_fixture();
        a.interfaces[0].dhcp_server = Some(DhcpServer {
            pool_offset: Some(100),
            pool_size: Some(50),
            ..Default::default()
        });
        a.validate().unwrap();
        a
    }

    #[test]
    fn the_virtual_address_is_the_gateway_handed_out() {
        let a = ha_with_dhcp();
        let view = dhcp_server_view(&a, &a.interfaces[0]).expect("a server");
        assert_eq!(view.default_router.as_deref(), Some("10.10.0.254"));
        let body = network_body(
            "wan0",
            Some("10.10.0.1/24"),
            None,
            &[],
            &[],
            &[],
            Some(&view),
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        );
        assert!(body.contains("Router=10.10.0.254"), "{body}");
        assert!(!body.contains("Router=10.10.0.1"), "{body}");
    }

    #[test]
    fn the_virtual_address_is_the_resolver_when_this_box_serves_dns_there() {
        let mut a = ha_with_dhcp();
        // Not serving DNS on the segment: the resolvers are networkd's to choose.
        let view = dhcp_server_view(&a, &a.interfaces[0]).unwrap();
        assert!(view.dns.is_empty(), "{:?}", view.dns);
        a.services.dns.serve_on = vec!["wan0".into()];
        let view = dhcp_server_view(&a, &a.interfaces[0]).unwrap();
        assert_eq!(view.dns, vec!["10.10.0.254".to_string()]);
    }

    #[test]
    fn an_operator_choice_is_never_overridden() {
        let mut a = ha_with_dhcp();
        a.services.dns.serve_on = vec!["wan0".into()];
        let server = a.interfaces[0].dhcp_server.as_mut().unwrap();
        server.default_router = Some("10.10.0.250".into());
        server.dns = vec!["10.10.0.53".into()];
        let view = dhcp_server_view(&a, &a.interfaces[0]).unwrap();
        assert_eq!(view.default_router.as_deref(), Some("10.10.0.250"));
        assert_eq!(view.dns, vec!["10.10.0.53".to_string()]);
    }

    #[test]
    fn a_segment_without_a_virtual_address_is_unchanged() {
        let a = Appliance::from_toml(
            "[system]\nhostname = \"fw\"\n[[interface]]\nname = \"lan0\"\nzone = \"lan\"\n\
             address = \"10.1.0.1/24\"\n[interface.dhcp-server]\npool-offset = 100\n[zone.lan]\n",
        )
        .unwrap();
        let view = dhcp_server_view(&a, &a.interfaces[0]).unwrap();
        assert!(view.default_router.is_none());
        assert!(view.dns.is_empty());
    }
}
#[test]
fn observation_identity_requires_active_matching_managed_uid() {
    let active = LoginRegistry::decode(
        r#"{"version":1,"accounts":{"viewer":{"uid":1234,"active":true,"administrator":false}}}"#,
    )
    .unwrap();
    assert!(active.verify_observer("viewer", 1234, Some(1234)).is_ok());
    assert!(active.verify_observer("other", 1234, Some(1234)).is_err());
    assert!(active.verify_observer("viewer", 2345, Some(2345)).is_err());
    assert!(active.verify_observer("viewer", 1234, Some(2345)).is_err());
    assert!(active.verify_observer("viewer", 1234, None).is_err());
    for (uid, flag) in [("1234", false), ("null", true)] {
        let body = format!(
            "{{\"version\":1,\"accounts\":{{\"viewer\":{{\"uid\":{uid},\"active\":{flag},\"administrator\":false}}}}}}"
        );
        let registry = LoginRegistry::decode(&body).unwrap();
        assert!(
            registry
                .verify_observer("viewer", 1234, Some(1234))
                .is_err()
        );
    }
}

#[cfg(test)]
#[path = "net_inject_props.rs"]
mod inject_props;

#[cfg(test)]
mod management_bind_tests {
    use super::*;

    #[test]
    fn config_sync_never_widens_default_or_explicit_management_binds() {
        for web in [false, true] {
            for (address, expected) in [
                (None, "127.0.0.1:8080"),
                (Some("127.0.0.1"), "127.0.0.1:8080"),
                (Some("::1"), "[::1]:8080"),
                (Some("10.72.1.1"), "10.72.1.1:8080"),
                (Some("2001:db8:72::1"), "[2001:db8:72::1]:8080"),
                (Some("0.0.0.0"), "0.0.0.0:8080"),
                (Some("::"), "[::]:8080"),
            ] {
                let mut appliance =
                    Appliance::from_toml("[system]\nhostname='bind-test'\n").unwrap();
                appliance.services.web.enable = web;
                appliance.services.web.listen_address = address.map(str::to_string);
                appliance.system.config_sync.secret =
                    Some("disposable-api-bind-test-secret".into());
                assert_eq!(
                    api_listen_address(&appliance).as_deref(),
                    Some(expected),
                    "web={web}, address={address:?}"
                );
                assert!(
                    appliance.services.web.tls,
                    "listener selection must not downgrade TLS"
                );
            }
        }
    }

    #[test]
    fn listener_activation_and_custom_port_use_one_shared_web_configuration() {
        let mut appliance = Appliance::from_toml("[system]\nhostname='bind-test'\n").unwrap();
        appliance.services.web.listen_address = Some("10.72.1.1".into());
        appliance.services.web.port = Some(9443);
        assert_eq!(api_listen_address(&appliance), None);
        appliance.services.web.enable = true;
        assert_eq!(
            api_listen_address(&appliance).as_deref(),
            Some("10.72.1.1:9443")
        );
        appliance.services.web.enable = false;
        appliance.system.config_sync.secret = Some("disposable-api-bind-test-secret".into());
        assert_eq!(
            api_listen_address(&appliance).as_deref(),
            Some("10.72.1.1:9443")
        );
        appliance.system.config_sync.secret = None;
        assert_eq!(api_listen_address(&appliance), None);
    }
}
