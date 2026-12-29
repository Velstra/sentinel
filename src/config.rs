//! The declarative appliance configuration — the single source of truth for an
//! **immutable** Sentinel box.
//!
//! Sentinel is not a mutable system you log into and tweak (VyOS-style). The
//! whole appliance state is one declarative document: you *declare* interfaces,
//! zones, and firewall rules, and the box reconciles to it atomically. This
//! module is the model + parser + validator the CLI is built on; compiling it
//! down to the Velstra data-plane config is the next slice.

use std::{
    collections::{BTreeMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
};

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

/// A commented starting config, emitted by `sentinel config init`.
pub const EXAMPLE: &str = r#"# Velstra Sentinel — declarative appliance config.
# Declare the whole box here; `sentinel apply` reconciles to it.

[system]
hostname = "sentinel-fw"

# Global firewall defaults — every zone inherits these unless it overrides them.
# stateful: allow return traffic for established flows (default true).
# block_icmp: drop inbound ICMP (default false).  blocklist: global source drops.
[firewall]
stateful = true
block_icmp = false
blocklist = []

# Per-zone posture overrides. Zones are arbitrary names; each becomes one
# data-plane policy. Here ICMP is blocked on the WAN but allowed elsewhere.
[zone.wan]
block_icmp = true

[zone.lan]
block_icmp = false

# Interfaces are assigned to a zone. Address is "dhcp" or a CIDR. A VLAN
# subinterface adds `parent` + `vlan`.
[[interface]]
name = "wan0"
zone = "wan"
address = "dhcp"

[[interface]]
name = "lan0"
zone = "lan"
address = "10.0.0.1/24"
# A free-text label (shown in `show`, rendered as a comment on the networkd
# unit) and an administrative disable (link kept down + dropped from the data
# plane) are available on any interface:
# description = "office LAN"
# disabled = false
# Dual-stack: add a static IPv6 (or "auto" for SLAAC / accept-RA).
# address6 = "2001:db8:1::1/64"

# A LAN DHCP server on lan0: hand out a pool, advertise DNS + a gateway, and
# pin a couple of hosts to fixed addresses. In TOML lease-time is seconds (the
# CLI additionally accepts a human duration like 12h / 1h30m).
# [interface.dhcp-server]
# pool-offset = 100
# pool-size = 100
# dns = ["10.0.0.1"]
# lease-time = 43200
# default-router = "10.0.0.1"
# domain = "lan.example"
# [[interface.dhcp-server.static-mapping]]
# name = "printer"
# mac = "52:54:00:12:34:56"
# ip = "10.0.0.20"

# A VLAN subinterface on lan0, in its own zone (802.1Q tagged link). `parent`
# and `vlan` are inferred from a `<parent>.<id>` name, so naming it "lan0.20" is
# enough; set them explicitly only to override — a name/value mismatch is an error.
# [[interface]]
# name = "lan0.20"
# zone = "iot"
# address = "10.0.20.1/24"

# IPv6 on the LAN by SLAAC: advertise a /64 and hosts autoconfigure. The router
# also binds its own address from the prefix, so no separate v6 address needed.
# [interface.router-advert]
# prefixes = ["2001:db8:1::/64"]
# dns = ["2001:db8:1::1"]

# Stateful DHCPv6 instead of SLAAC (roadmap C7): hand out addresses from a pool
# inside the advertised prefix. The Managed (M) flag is forced on so clients ask
# via DHCPv6; a dnsmasq server on the interface leases the addresses.
# [interface.router-advert]
# prefixes = ["2001:db8:1::/64"]
# dhcp6-pool = { start = "2001:db8:1::100", end = "2001:db8:1::1ff", lease-time = 43200 }

# A bridge (switch) that holds the LAN address; the member NICs are listed on
# the device itself with a `member` array (repeated `member <nic>` in the CLI):
# [[interface]]
# name = "br0"
# type = "bridge"
# zone = "lan"
# address = "10.0.0.1/24"
# member = ["lan1", "lan2"]
#
# A bond (link aggregation) — set the mode and the members on the device:
# [[interface]]
# name = "bond0"
# type = "bond"
# bond-mode = "active-backup"
# member = ["lan3", "lan4"]
#
# A VLAN-aware bridge does 802.1Q filtering in the switch: mark the bridge
# `vlan-aware`, then give each member port its tagged VLAN ids and/or a single
# untagged (PVID) VLAN:
# [[interface]]
# name = "br1"
# type = "bridge"
# vlan-aware = true
# member = ["lan5", "lan6"]
# [[interface]]
# name = "lan5"
# vlan-tagged = [10, 20]
# vlan-untagged = 1
#
# MACVLAN (roadmap C14): a pseudo-NIC with its own MAC on a parent link.
# [[interface]]
# name = "mv0"
# type = "macvlan"
# parent = "eth0"
# macvlan-mode = "bridge"        # bridge (default) | private | vepa | passthru
# address = "10.0.0.9/24"
#
# QinQ (roadmap C14): stack a C-tag VLAN on an 802.1ad S-tag VLAN.
# [[interface]]
# name = "eth0.100"              # the outer S-VLAN (service tag)
# parent = "eth0"
# vlan = 100
# vlan-protocol = "802.1ad"
# [[interface]]
# name = "eth0.100.20"           # the inner C-VLAN, riding the S-VLAN
# parent = "eth0.100"
# vlan = 20

# A broad rule (no proto/port) opens a zone's posture with `action = "accept"`
# — here the LAN may initiate outbound. The WAN stays default-drop (the global
# `default-action`), so nothing is needed to keep inbound traffic out; a broad
# `drop`/`reject` rule is a datapath no-op and is rejected at commit — express an
# explicit deny with `firewall zone <z> default-action drop` instead.
# `to = "<zone>"` is optional and declares zone-pair intent; the datapath does
# not enforce the destination zone yet, so setting it draws a commit warning.
[[rule]]
name = "lan-out"
from = "lan"
action = "accept"

# Port rules open a specific proto/port even on a default-drop zone — here,
# inbound HTTPS from the WAN.
[[rule]]
name = "allow-https-in"
from = "wan"
action = "accept"
proto = "tcp"
port = 443

# Box-wide services live under [services.*]. A LAN-facing DNS forwarder (built
# on systemd-resolved, no extra daemon) forwards client queries to upstream
# resolvers and listens for them on lan0:
# [services.dns]
# upstream = ["9.9.9.9", "1.1.1.1"]
# serve-on = ["lan0"]
# cache-size = 1000        # max cached answers (dnsmasq default is 150)
# local-domain = "lan.example"  # answered locally + handed to clients
#
# A LAN NTP server (built on chrony): sync to upstreams, serve lan0's subnet.
# [services.ntp]
# upstream = ["pool.ntp.org"]
# serve-on = ["lan0"]
#
# LLDP link-layer discovery (built on lldpd): advertise + learn neighbours.
# [services.lldp]
# enable = true
# interface = ["lan0", "wan0"]   # omit for every interface
#
# A read-only SNMP agent (built on net-snmp): v2c, scoped to the NOC subnet.
# [services.snmp]
# community = "public"
# location = "rack 4"
# contact = "noc@example"
# allow = ["10.0.0.0/24"]
#
# An mDNS reflector (built on avahi): bridge Bonjour between two segments.
# [services.mdns]
# interface = ["lan0", "iot0"]
#
# A dynamic-DNS client (built on ddclient): keep an FQDN pointed at the WAN IP.
# [services.dyndns]
# provider = "cloudflare"
# hostname = "fw.example.com"
# login = "user@example"
# password = "secret-token"
# interface = "wan0"
#
# A DHCP relay (built on isc dhcrelay): forward DHCP to an upstream server.
# [services.dhcp-relay]
# interface = ["lan0"]
# server = ["10.0.99.1"]
#
# L7 reverse proxy / load balancer (roadmap C22): terminate TLS on a listen
# port (cert from the on-box PKI) and forward to one or more backends
# round-robin. Omit `certificate` for a plain-HTTP proxy.
# [[services.reverse-proxy]]
# name = "web"
# port = 443
# certificate = "web-cert"          # a [[pki.certificate]] name (or "acme")
# backends = ["10.0.0.10:8080", "10.0.0.11:8080"]

# NAT is its own thing (address translation, not filtering). Source NAT
# masquerades a zone's outbound traffic to its egress IP; destination NAT is an
# inbound port-forward.
# [[nat.source]]
# name = "wan-masq"
# zone = "wan"
#
# [[nat.destination]]
# name = "web"
# zone = "wan"
# proto = "tcp"
# port = 443
# to = "10.0.0.10:8443"
#
# NAT64 (roadmap C10): an IPv6-only LAN reaching the IPv4 internet. tayga
# translates 64:ff9b::<v4> → real IPv4 out of `pool`; DNS64 (unbound on
# `interface`) synthesises AAAA for v4-only names so clients need no config.
# Sentinel ships NO application-layer gateways (FTP/SIP ALG) — the modern secure
# default; apps needing NAT traversal use STUN/ICE/TURN.
# [nat.nat64]
# enabled = true
# prefix = "64:ff9b::/96"   # default (RFC 6052 well-known); omit to use it
# pool = "192.0.2.0/24"     # IPv4 source pool for translated flows
# interface = "lan6"        # the IPv6-only side (DNS64 binds its v6 address)
# dns64 = true              # synthesize AAAA (needs [services.dns] upstream)

# Multi-WAN (roadmap C6): two uplinks with health-checked failover. The lowest
# `priority` is the primary; if its health check fails, the default route swings
# to the backup and swings back on recovery. Each uplink also gets its own
# policy-routing table (default route via its gateway). Set mode = "load-balance"
# to spread flows across both uplinks by `weight` instead.
# [multiwan]
# mode = "failover"
#
# [[multiwan.uplink]]
# interface = "wan0"
# priority = 10
# gateway = "192.0.2.1"
# [multiwan.uplink.health-check]
# targets = ["1.1.1.1", "8.8.8.8"]
# interval = 5
# fail = 3
# rise = 3
#
# [[multiwan.uplink]]
# interface = "wan1"
# priority = 20
# gateway = "198.51.100.1"
# [multiwan.uplink.health-check]
# targets = ["1.0.0.1"]
#
# [[vpn.ipsec]]
# name = "site-a"
# local = "203.0.113.1"
# remote = "198.51.100.1"
# local-subnet = "10.0.0.0/24"
# remote-subnet = "10.1.0.0/24"
# psk = "change-me-to-a-strong-shared-secret"
#
# WireGuard (roadmap C1): create a `type = "wireguard"` interface (address/zone
# like any interface), then configure its keys + peers under vpn, keyed by the
# interface name. `private-key` accepts a literal key or `generate` in the CLI.
# [[interface]]
# name = "wg0"
# type = "wireguard"
# zone = "vpn"
# address = "10.9.0.1/24"
# [[vpn.wireguard]]
# name = "wg0"
# private-key = "OK+2...base64-32-bytes...=="
# listen-port = 51820
# [[vpn.wireguard.peer]]
# public-key = "HIGw...peer-pubkey...=="
# allowed-ips = ["10.9.0.2/32"]
# endpoint = "203.0.113.9:51820"
# persistent-keepalive = 25
#
# OpenConnect (roadmap C17): an AnyConnect-compatible TLS road-warrior VPN for
# client devices — a single server, not a tunnel list. Its TLS identity is a
# leaf issued by the on-box PKI (C19). Each connecting client is handed an
# address from `pool`; `routes` are the subnets pushed to the client (omit +
# `default-route = true` for a full tunnel). Users authenticate by password.
# [vpn.openconnect]
# certificate = "vpn-server"    # a [[pki.certificate]] name (or "acme")
# port = 443
# pool = "10.99.0.0/24"
# dns = ["10.0.0.1"]
# routes = ["10.0.0.0/24"]      # split tunnel; omit for `default-route = true`
# zone = "vpn"
# [[vpn.openconnect.user]]
# name = "alice"
# password = "change-me"

# Dynamic routing (the Wren control plane). BGP with a fully-specified peer and
# a named route filter used as its import policy. Every field maps 1:1 onto the
# Wren daemon's config.
# [protocols]
# router-id = "10.0.0.1"
#
# [protocols.bgp]
# local-as = 65001
# hold-time = 90
# network = ["10.11.0.0/24"]
# redistribute = ["static", "connected"]
# community = ["65001:100"]
# multipath = 4
# ebgp-require-policy = true
#
# [[protocols.bgp.aggregate]]
# prefix = "10.11.0.0/16"
# summary-only = true
#
# [[protocols.bgp.neighbor]]
# address = "10.10.0.2"
# remote-as = 65002
# local-as = 65099             # per-session AS override (IOS/FRR local-as)
# update-source = "10.10.0.11" # source address for the outgoing session
# description = "R2 transit uplink"
# hold-time = 30               # per-session hold-time (negotiated = min)
# shutdown = false             # true = administratively down
# password = "peer-secret"
# ttl-security = 1             # or ebgp-multihop = 4 for a distant peer
# max-prefix = 1000
# role = "customer"
# import = "from-peer"
# export = "to-peer"
# bfd = true
#
# Routing policy (VyOS-style): a prefix-list and a route-map that references it.
# The route-map is named from a neighbour's import/export (above), a VRF's
# import/export, or the redistribution maps (below).
# [[policy.prefix-list]]
# name = "LAN"
# [[policy.prefix-list.rule]]
# seq = 10
# prefix = "10.0.0.0/8"
# le = 24
# [[policy.route-map]]
# name = "from-peer"
# default = "reject"
# [[policy.route-map.rule]]
# seq = 10
# action = "permit"
# match-prefix-list = "LAN"
# set-metric = 100
#
# OSPFv2 with an area border interface, authentication, timers and a stub area.
# [protocols.ospf]
# interfaces = ["eth0"]
# area = "0.0.0.0"
# router-priority = 5
# passive-interfaces = ["eth2"]
# auth-type = "md5"
# auth-key = "s3cret"
# hello-interval = 5
# dead-interval = 20
# graceful-restart = true
# bfd = true
# vrf = "blue"
# mtu-ignore = true             # accept a neighbour with a larger interface MTU
# [[protocols.ospf.interface]]
# name = "eth1"
# area = "0.0.0.1"
#
# A VRF (isolated routing table), a static route placed in it, and BGP bound to it.
# [[protocols.vrf]]
# name = "blue"
# table = 100
# interfaces = ["eth3"]
# import = "from-peer"
# [[protocols.static]]
# prefix = "10.9.0.0/24"
# via = "10.0.0.2"
# vrf = "blue"
#
# Global BFD defaults, IGMP/MLD multicast, and redistribution export filters.
# [protocols.bfd]
# min-tx = 250
# min-rx = 250
# detect-mult = 4
# [protocols.bfd.multihop]      # a BGP neighbour behind other routers
# min-tx = 1000
# [protocols.multicast]
# enabled = true
# [[protocols.multicast.interface]]
# name = "lan0"
# role = "querier"
# [protocols.export]
# kernel = "from-peer"
# import = { static = "from-peer" }

# Signed update channel (roadmap C13): the A/B image updater
# (`sentinel update`) only writes a slot if the release manifest is signed by
# this pinned Ed25519 key. `url` holds manifest.json + its .sig + the images;
# `public-key` is the PEM (or `file:<path>` so it can live in the image).
# [update]
# url = "https://updates.example.com/sentinel/stable"
# public-key = "file:/etc/sentinel/update-key.pem"
#
# Named channels: several sources side by side (a community channel and a
# subscription channel carrying tested, delayed-stability images), each signed
# by its OWN key — the per-channel key is the point, since a channel is only as
# trustworthy as the key that vouches for it. `channel` selects the active one;
# a bare `url`/`public-key` (above) stays valid as the unnamed default channel.
# `subscription-key` is the entitlement sent as a bearer token; an expired or
# rejected key only makes NEW images from that channel unavailable — it never
# disables or degrades the appliance.
# channel = "enterprise"
# [[update.channels]]
# name = "enterprise"
# url = "https://updates.example.com/sentinel/enterprise"
# public-key = "file:/etc/sentinel/enterprise-key.pem"
# subscription-key = "…"
"#;

/// The whole declarative appliance config.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Appliance {
    pub system: System,
    /// Global firewall posture (stateful inspection, ICMP, source blocklist).
    /// Omitted in older configs ⇒ defaults (stateful on, ICMP allowed, no
    /// blocklist); skipped on output when it is exactly the default so saved
    /// files stay clean.
    #[serde(default, skip_serializing_if = "Firewall::is_default")]
    pub firewall: Firewall,
    /// Per-zone posture overrides, keyed by zone name (`[zone.wan]` …). A zone
    /// need not appear here — referencing it from an interface is enough; this
    /// table only carries non-default posture.
    #[serde(default, rename = "zone", skip_serializing_if = "BTreeMap::is_empty")]
    pub zones: BTreeMap<String, ZoneCfg>,
    #[serde(default, rename = "interface")]
    pub interfaces: Vec<Interface>,
    #[serde(default, rename = "rule")]
    pub rules: Vec<Rule>,
    /// NAT — address translation, a top-level category distinct from the
    /// firewall (which only *filters*). `[[nat.source]]` masquerades a zone's
    /// outbound traffic; `[[nat.destination]]` is an inbound DNAT port-forward.
    /// Omitted from saved configs when empty.
    #[serde(default, skip_serializing_if = "Nat::is_empty")]
    pub nat: Nat,
    /// Load-balanced virtual services (roadmap C22): a VIP fronting a pool of
    /// real servers, DNAT-rewritten in XDP. Distinct from `[[nat.destination]]`,
    /// which forwards to exactly one host — a load balancer spreads connections
    /// across several and keeps each one pinned to its backend.
    #[serde(
        default,
        rename = "load-balancer",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub load_balancers: Vec<LoadBalancer>,
    /// Dynamic routing (the Wren control plane): a router-id, static routes and
    /// BGP. Compiled to `/run/sentinel/wren.toml` and served by `wren.service`;
    /// operational state is inspected with `wren show …`. Omitted from saved
    /// configs when nothing is configured.
    #[serde(default, skip_serializing_if = "Protocols::is_empty")]
    pub protocols: Protocols,
    /// EVPN: one tenant network stretched across several boxes, with BGP as the
    /// control plane and an encapsulation as the transport.
    ///
    /// Its own top-level section because it is the one setting that feeds *both*
    /// lower halves from a single statement: the routing daemon learns which MACs
    /// and prefixes to advertise, and the data plane learns how to wrap and
    /// unwrap the frames. An operator writing a VTEP address twice, once for each,
    /// is an operator with two chances to write it differently.
    #[serde(default, skip_serializing_if = "Evpn::is_empty")]
    pub evpn: Evpn,
    /// Box-wide network services the appliance *offers* (as opposed to filtering
    /// or routing): the DNS forwarder today, NTP / mDNS / LLDP / SNMP / … as they
    /// land. Grouped under one `[services.*]` category (the VyOS `service` model)
    /// so the top level stays uncluttered as services multiply. Interface-scoped
    /// services (a per-link DHCP server, Router Advertisements) stay on the
    /// `[[interface]]` instead — those are one-per-link, not one-per-box. Omitted
    /// from saved configs when nothing is configured.
    #[serde(default, skip_serializing_if = "Services::is_empty")]
    pub services: Services,
    /// Multi-WAN (roadmap C6): several WAN uplinks with health-checked failover
    /// or load-balancing + policy-based routing. A distinct top-level category
    /// (like [`Nat`]) because it *steers* packets across links — neither pure
    /// filtering (`firewall`) nor route computation (`protocols`). Omitted from
    /// saved configs when no uplink is declared.
    #[serde(default, skip_serializing_if = "MultiWan::is_empty")]
    pub multiwan: MultiWan,
    /// VPN services (roadmap C2): IKEv2 site-to-site IPsec today (strongSwan);
    /// OpenVPN / road-warrior land here later. A distinct top-level category
    /// grouped like [`Services`] so VPN types share one namespace. Omitted from
    /// saved configs when no tunnel is declared.
    #[serde(default, skip_serializing_if = "Vpn::is_empty")]
    pub vpn: Vpn,
    /// Public-key infrastructure (roadmap C19): an on-box certificate authority
    /// to issue certs for VPN/management, plus an ACME (Let's Encrypt) client for
    /// public certs. Its own top-level domain (like [`Vpn`]), not a "service".
    /// Key material is minted at commit time into the persistent
    /// `/var/lib/sentinel/pki` store (never in the image); the config carries only
    /// the declarative definitions. Omitted from saved configs when empty.
    #[serde(default, skip_serializing_if = "Pki::is_empty")]
    pub pki: Pki,
    /// Routing policy (VyOS-style `[policy]`): named prefix-lists + route-maps,
    /// referenced by BGP neighbours, VRFs and redistribution. Its own top-level
    /// node so route-maps + prefix-lists live under one place instead of inside
    /// `[protocols]`. Omitted from saved configs when empty.
    #[serde(default, skip_serializing_if = "Policy::is_empty")]
    pub policy: Policy,
    /// Signed update channel(s) (roadmap C13): where to fetch A/B image updates
    /// from and the pinned public key that must have signed them. The
    /// slot-write and boot-switch already exist (`sentinel update`); this adds
    /// the authenticity gate in front of it, so only a release signed by the
    /// pinned key is ever written to a slot. Omitted from saved configs when
    /// not configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update: Option<Update>,
    /// Optional outbound fleet management. No controller is contacted when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fleet: Option<Fleet>,
    /// Optional registration with a Velstra fabric controller as a fabric host
    /// (a VTEP). Outbound only; no controller is contacted when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fabric: Option<Fabric>,
}

/// `[fabric]`: register this appliance with a Velstra fabric controller as a
/// fabric host, so controller-managed hosts can reach the MACs EVPN learns
/// behind it. What is registered (VTEP address, underlay link, encapsulation)
/// comes from `[evpn]` and is not configured twice. The controller never
/// configures this box: registration is the only thing sent.
///
/// No `deny_unknown_fields`: strictness about unknown keys lives with the
/// caller (`account_for_unknown`), so an older image booting a configuration
/// written by a newer one warns about the extra key and keeps the rest.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Fabric {
    /// The controller's orchestrator endpoints (`https://host:port`), tried in
    /// order. Several for a Raft cluster: a follower refuses the write and the
    /// next endpoint is asked.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub controller: Vec<String>,
    /// This box's fabric host id. With an mTLS controller it must equal the
    /// Common Name of the client certificate: a node may only register itself.
    pub host_id: String,
    /// The CA that signed the controller's certificate (a file path).
    pub ca_certificate: String,
    /// This box's client certificate (a file path).
    pub client_certificate: String,
    /// The client certificate's private key (a file path; the key itself stays
    /// in the file, which must be owned by root and mode 0600).
    pub client_key: String,
    /// The name to verify the controller's certificate against, when the
    /// endpoint is an address the certificate does not carry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    /// Seconds between re-registrations once registered (default 600). A
    /// controller without persistence forgets its hosts on restart; asking
    /// again is how it learns this one back. Registration is idempotent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reassert_interval: Option<u32>,
}

/// Provisioned fleet identity. Private key material stays in private files.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Fleet {
    pub controller_url: String,
    pub node_id: String,
    pub enrollment_token: String,
    pub ca_certificate: String,
    pub client_certificate: String,
    pub client_key: String,
    /// Base64-encoded raw Ed25519 public key, independent of the TLS CA.
    pub signing_key: String,
    /// Omitted means five seconds; zero and values above 300 are refused.
    pub poll_interval: Option<u32>,
    /// Include flow-level detail in fleet telemetry: the sampled connection
    /// states, the NAT flow table and the top talkers — every one of them a
    /// list of client and server addresses. Off by default, so a controller
    /// receives counters (totals, rule hits, interfaces, HA, routing, VPN
    /// handshakes) and learns who talked to whom only where the operator of
    /// this box has said so. Part of `[fleet]`, so a controller cannot turn it
    /// on for itself.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub flow_telemetry: bool,
}
impl std::fmt::Debug for Fleet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fleet")
            .field("controller_url", &self.controller_url)
            .field("node_id", &self.node_id)
            .finish_non_exhaustive()
    }
}

/// The `[update]` section (roadmap C13): the signed update channel(s).
///
/// Two shapes live here on purpose. The original single-channel form — a bare
/// `url` + `public-key` — keeps working exactly as before, because a box in the
/// field must not lose its update path on upgrade; it is treated as the unnamed
/// **default** channel. The named form (`[[update.channels]]` + `channel`
/// selecting the active one) is what carries the community/subscription split:
/// each channel is signed by its **own** key, so trusting a channel means
/// pinning that channel's key and nothing wider.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Update {
    /// Base URL of the unnamed default channel — the directory holding
    /// `manifest.json` (+ its `.sig`) and the images it names. Must be
    /// `https://` (or `file://` for a local/offline mirror). The original
    /// single-channel form; optional once named channels exist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The pinned Ed25519 public key for the unnamed default channel, PEM
    /// (`-----BEGIN PUBLIC KEY-----`) or a `file:<path>` reference (so the key
    /// can live in the image, not the config). Required beside `url`.
    #[serde(
        default,
        rename = "public-key",
        skip_serializing_if = "Option::is_none"
    )]
    pub public_key: Option<String>,
    /// Which named channel updates come from. Must name an entry in
    /// `channels`; when unset, the bare `url` above is the channel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    /// The named channels. Each carries its own URL and its own signing key —
    /// per-channel trust is the design: the subscription channel's releases are
    /// signed by a different key than the community channel's.
    #[serde(default, rename = "channels", skip_serializing_if = "Vec::is_empty")]
    pub channels: Vec<UpdateChannelCfg>,
}

/// One named update channel (`[[update.channels]]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateChannelCfg {
    /// The channel's name — how `channel` selects it and how refusals name it.
    pub name: String,
    /// Base URL of this channel (holds `manifest.json` + `.sig` + images).
    /// `https://` or `file://`. Required at commit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The pinned Ed25519 key THIS channel's manifests must be signed with —
    /// PEM or `file:<path>`. Required at commit; deliberately per-channel.
    #[serde(
        default,
        rename = "public-key",
        skip_serializing_if = "Option::is_none"
    )]
    pub public_key: Option<String>,
    /// The subscription entitlement, sent to the channel server as an
    /// `Authorization: Bearer` header. A SECRET: redacted by the read API,
    /// masked in operational `show` output, never logged. A rejected or expired
    /// key only makes new images from this channel unavailable — the appliance
    /// itself keeps running, unchanged (see `update::fetch`).
    #[serde(
        default,
        rename = "subscription-key",
        skip_serializing_if = "Option::is_none"
    )]
    pub subscription_key: Option<String>,
}

/// The **resolved** update channel `sentinel update check`/`install` runs
/// against: one URL, one pinned key, at most one entitlement. Built by
/// [`Update::active`] from whichever config shape is in use — the code that
/// fetches and verifies never has to know whether the operator wrote the
/// legacy single-channel form or a named channel.
#[derive(Debug, Clone)]
pub struct UpdateChannel {
    /// The channel's configured name; `None` for the unnamed default channel.
    pub name: Option<String>,
    /// Base URL of the channel directory.
    pub url: String,
    /// The pinned Ed25519 release-signing key (PEM or `file:<path>`).
    pub public_key: String,
    /// The subscription key sent as a bearer token, if this channel has one.
    pub subscription_key: Option<String>,
}

impl UpdateChannel {
    /// How refusals and status lines name this channel.
    pub fn label(&self) -> &str {
        self.name.as_deref().unwrap_or("default")
    }
}

impl Update {
    /// Resolve the channel updates currently come from, or say exactly what is
    /// missing. Selection order is deliberate and small: an explicit `channel`
    /// wins; otherwise the legacy bare `url` is the channel. Named channels
    /// that exist but were never selected are NOT guessed at — updating from a
    /// channel nobody chose would be the guess that matters most.
    pub fn active(&self) -> anyhow::Result<UpdateChannel> {
        if let Some(name) = &self.channel {
            let Some(c) = self.channels.iter().find(|c| &c.name == name) else {
                bail!(
                    "update: the selected channel {name:?} is not defined — define it \
                     (set update channel {name} url …) or select an existing one"
                );
            };
            return Ok(UpdateChannel {
                name: Some(c.name.clone()),
                url: c.url.clone().unwrap_or_default(),
                public_key: c.public_key.clone().unwrap_or_default(),
                subscription_key: c.subscription_key.clone(),
            });
        }
        if let Some(url) = &self.url {
            return Ok(UpdateChannel {
                name: None,
                url: url.clone(),
                public_key: self.public_key.clone().unwrap_or_default(),
                subscription_key: None,
            });
        }
        if !self.channels.is_empty() {
            let names: Vec<&str> = self.channels.iter().map(|c| c.name.as_str()).collect();
            bail!(
                "update: no channel selected — pick one with `set update channel <name>` \
                 (defined: {})",
                names.join(", ")
            );
        }
        bail!("no [update] channel configured (set update url + public-key, then save)")
    }
}

/// IPFIX flow export (roadmap C12). The data plane already counts every
/// translated connection; this ships those counts to a collector so the box can
/// answer what happened, not only what is happening.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowExport {
    /// Where the collector listens, `host:port`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collector: Option<String>,
    /// Seconds between exports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<u64>,
    /// IPFIX observation domain — what tells one appliance's records from
    /// another's at a collector receiving both.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<u32>,
}

impl FlowExport {
    /// Nothing configured — the whole block stays out of a saved config.
    pub fn is_empty(&self) -> bool {
        self.collector.is_none()
    }
}

/// The box-wide services category (`[services.*]`). A thin grouping so DNS, NTP
/// and the rest share one namespace instead of sprawling across the top level.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Services {
    /// IPFIX flow export to a collector (`[services.flow-export]`).
    #[serde(
        default,
        rename = "flow-export",
        skip_serializing_if = "FlowExport::is_empty"
    )]
    pub flow_export: FlowExport,
    /// The LAN DNS forwarder (`[services.dns]`).
    #[serde(default, skip_serializing_if = "Dns::is_empty")]
    pub dns: Dns,
    /// The LAN NTP server (`[services.ntp]`).
    #[serde(default, skip_serializing_if = "Ntp::is_empty")]
    pub ntp: Ntp,
    /// LLDP link-layer discovery (`[services.lldp]`).
    #[serde(default, skip_serializing_if = "Lldp::is_empty")]
    pub lldp: Lldp,
    /// Read-only SNMP agent (`[services.snmp]`).
    #[serde(default, skip_serializing_if = "Snmp::is_empty")]
    pub snmp: Snmp,
    /// SSH management access (`[services.ssh]`).
    #[serde(default, skip_serializing_if = "Ssh::is_empty")]
    pub ssh: Ssh,
    /// Web console + REST management API (`[services.web]`).
    #[serde(default, skip_serializing_if = "WebConsole::is_empty")]
    pub web: WebConsole,
    /// mDNS reflector (`[services.mdns]`).
    #[serde(default, skip_serializing_if = "Mdns::is_empty")]
    pub mdns: Mdns,
    /// Dynamic-DNS client (`[services.dyndns]`).
    #[serde(default, skip_serializing_if = "Dyndns::is_empty")]
    pub dyndns: Dyndns,
    /// PPPoE server — the BNG role (`[services.pppoe-server]`, roadmap C17).
    #[serde(
        default,
        rename = "pppoe-server",
        skip_serializing_if = "PppoeServer::is_empty"
    )]
    pub pppoe_server: PppoeServer,
    /// DHCP relay agent (`[services.dhcp-relay]`).
    #[serde(
        default,
        rename = "dhcp-relay",
        skip_serializing_if = "DhcpRelay::is_empty"
    )]
    pub dhcp_relay: DhcpRelay,
    /// L7 reverse-proxy / load-balancer frontends (`[[services.reverse-proxy]]`,
    /// roadmap C22): each terminates a listen port (optionally with TLS from the
    /// on-box PKI) and forwards to one or more backends (round-robin).
    #[serde(
        default,
        rename = "reverse-proxy",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub reverse_proxy: Vec<ReverseProxy>,
    /// Remote syslog forwarding (`[services.syslog]`, roadmap C12).
    #[serde(default, skip_serializing_if = "Syslog::is_empty")]
    pub syslog: Syslog,
    /// Alert notifications (`[services.alerts]`, roadmap C23).
    #[serde(default, skip_serializing_if = "Alerts::is_empty")]
    pub alerts: Alerts,
    /// Intrusion detection (`[services.ids]`, roadmap C11).
    #[serde(default, skip_serializing_if = "Ids::is_empty")]
    pub ids: Ids,
    /// UDP broadcast relays (`[[services.broadcast-relay]]`, roadmap C18).
    #[serde(
        default,
        rename = "broadcast-relay",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub broadcast_relay: Vec<BroadcastRelay>,
    /// Captive portal for a guest zone (`[services.portal]`, roadmap C20).
    #[serde(default, skip_serializing_if = "Portal::is_empty")]
    pub portal: Portal,
    /// NAT-PMP port mapping (`[services.port-mapping]`, roadmap C18).
    #[serde(
        default,
        rename = "port-mapping",
        skip_serializing_if = "PortMapping::is_empty"
    )]
    pub port_mapping: PortMapping,
}

impl Services {
    /// True when no service is configured — lets `[services]` be omitted.
    ///
    /// Asked of the serializer rather than of a hand-kept list of sub-blocks.
    /// The list version had fallen behind: `flow-export` was missing from it,
    /// so an appliance whose only service was IPFIX export accepted the
    /// setting, showed it, ran with it — and wrote a saved configuration
    /// without it, losing the collector at the next boot. Anything that
    /// serializes to nothing is empty, by construction, for every sub-block
    /// added from here on.
    pub fn is_empty(&self) -> bool {
        toml::to_string(self).is_ok_and(|s| s.trim().is_empty())
    }
}

/// NAT-PMP port mapping (`[services.port-mapping]`, roadmap C18).
///
/// This is the one service where a host on the **inside** opens an inbound port
/// with no person deciding — a console or a call app asking for what it needs
/// instead of waiting for somebody to configure it. That is a real transfer of
/// authority, so nothing here has a default that switches it on: naming the zone
/// allowed to ask is what turns it on, and naming the uplink is what says where
/// the port is opened.
///
/// UPnP IGD is deliberately not offered. It is SOAP over HTTP with device
/// discovery and XML descriptions, i.e. a much larger parser on a port every LAN
/// host can reach, for the same outcome NAT-PMP reaches in four message types.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PortMapping {
    /// The zone whose hosts may ask. Unset ⇒ off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    /// The zone a mapping is opened on — the uplink.
    #[serde(default, rename = "wan-zone", skip_serializing_if = "Option::is_none")]
    pub wan_zone: Option<String>,
    /// The longest mapping handed out, in seconds. Unset ⇒
    /// [`DEFAULT_MAPPING_LIFETIME`]. A client asking for longer is granted this
    /// and told so, which is what the protocol has a lifetime field for.
    #[serde(
        default,
        rename = "max-lifetime",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_lifetime: Option<u64>,
    /// Allow a host to claim an external port below 1024. Off unless asked for:
    /// a LAN host taking port 22 or 443 on the uplink is either a mistake or an
    /// attempt to stand in front of something the operator runs.
    #[serde(
        default,
        rename = "allow-privileged",
        skip_serializing_if = "Option::is_none"
    )]
    pub allow_privileged: Option<bool>,
}

/// The longest mapping handed out when the config names no ceiling: two hours,
/// which is what PCP suggests and long enough that a client renewing at half the
/// lifetime does so rarely.
pub const DEFAULT_MAPPING_LIFETIME: u64 = 7200;

impl PortMapping {
    /// True when no zone may ask — a zone is what turns this on.
    pub fn is_empty(&self) -> bool {
        self.zone.is_none()
    }

    /// The longest mapping handed out.
    pub fn max_lifetime(&self) -> u64 {
        self.max_lifetime.unwrap_or(DEFAULT_MAPPING_LIFETIME)
    }
}

/// A captive portal for one zone (`[services.portal]`, roadmap C20).
///
/// The gate itself lives in the data plane: a device on the named zone reaches
/// the appliance and nothing else until it has been admitted, and an admission
/// is a run-time fact with a deadline rather than a change to this file. What is
/// configured here is the *policy around* that gate — which zone, what a visitor
/// has to do to get in, and for how long.
///
/// How a device finds the portal is **RFC 8910**: the DHCP server hands out the
/// portal's URI in option 114, and the client's own operating system opens it.
/// There is no HTTP interception, for the reason given in the firewall handbook:
/// intercepting means parsing and rewriting somebody's connection, and it stops
/// working the moment that connection is TLS — which today it is.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Portal {
    /// The zone held behind the portal. Unset ⇒ no portal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    /// TCP port the portal page listens on. Unset ⇒ [`DEFAULT_PORTAL_PORT`].
    ///
    /// Not 80: the appliance's own management surfaces already contend for the
    /// well-known ports, and a portal announced by option 114 carries its port in
    /// the URI, so nothing is gained by squatting on one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// What a visitor must type. Unset ⇒ **click-through**: the page states the
    /// terms and a button admits the device.
    ///
    /// Kept as written rather than hashed, and deliberately: this is a shared
    /// secret printed on a card by the door, not a credential belonging to a
    /// person. Hashing it would stop the operator reading back what they set
    /// while protecting nothing that is not already on that card.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
    /// How long an admission lasts, in seconds. Unset ⇒
    /// [`DEFAULT_PORTAL_SESSION`].
    #[serde(
        default,
        rename = "session-timeout",
        skip_serializing_if = "Option::is_none"
    )]
    pub session_timeout: Option<u64>,
    /// A line of text shown on the page — the network's name, the terms, who to
    /// ask. Unset ⇒ a plain welcome.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// The portal's default listen port. See [`Portal::port`].
pub const DEFAULT_PORTAL_PORT: u16 = 8082;

/// How long an admission lasts when the config names no length: one hour, the
/// same bound the agent applies to a run-time block.
pub const DEFAULT_PORTAL_SESSION: u64 = 3600;

impl Portal {
    /// True when no portal is configured — a zone is what turns it on.
    pub fn is_empty(&self) -> bool {
        self.zone.is_none()
    }

    /// The port the page listens on.
    pub fn port(&self) -> u16 {
        self.port.unwrap_or(DEFAULT_PORTAL_PORT)
    }

    /// How long one admission lasts.
    pub fn session_timeout(&self) -> u64 {
        self.session_timeout.unwrap_or(DEFAULT_PORTAL_SESSION)
    }
}

/// Alert notifications (`[services.alerts]`, roadmap C23).
///
/// Remote syslog ships *everything* somewhere for later; an alert is the opposite
/// — it tells a human, now, about the few events that mean the appliance is not
/// doing its job. The one that matters most is a **failed unit**: an appliance
/// whose data plane died is still pingable and still answers SSH, so nothing
/// reveals it until traffic is already broken.
///
/// The event source is **systemd**, via an `OnFailure=` drop-in on each unit
/// Sentinel owns — not a log scrape. A pattern match on the journal would fire on
/// a message that merely mentions a failure, and would miss one that never logged.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Alerts {
    /// Endpoints to POST a JSON alert to. Repeatable; `https` or `http`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub webhook: Vec<String>,
    /// Where to mail an alert (`[services.alerts.mail]`).
    #[serde(default, skip_serializing_if = "AlertMail::is_empty")]
    pub mail: AlertMail,
}

impl Alerts {
    pub fn is_empty(&self) -> bool {
        self.webhook.is_empty() && self.mail.is_empty()
    }
}

/// Default submission port for alert mail — 587 (RFC 6409 message submission),
/// not 25: a relay that accepts authenticated submission is what an appliance
/// actually has credentials for.
pub const DEFAULT_ALERT_MAIL_PORT: u16 = 587;

/// Mail delivery for alerts (`[services.alerts.mail]`), realised by **msmtp** —
/// a send-only SMTP client, so the appliance never runs a listening mail server.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AlertMail {
    /// The recipient. Unset ⇒ no mail is sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    /// The envelope sender. Unset ⇒ `sentinel@<hostname>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// The smarthost to submit through. Required for mail to work.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    /// Its port. Unset ⇒ 587.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// SMTP AUTH user. Unset ⇒ submit unauthenticated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// SMTP AUTH password. Rendered into a 0600 msmtp config, never
    /// world-readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Use STARTTLS. Defaults to **true** — an appliance mailing a password over
    /// a cleartext link would leak it, so turning encryption off has to be a
    /// written decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starttls: Option<bool>,
}

impl AlertMail {
    pub fn is_empty(&self) -> bool {
        self.to.is_none()
            && self.from.is_none()
            && self.relay.is_none()
            && self.port.is_none()
            && self.user.is_none()
            && self.password.is_none()
            && self.starttls.is_none()
    }

    /// Whether enough is set to actually send: a recipient and a smarthost.
    pub fn is_deliverable(&self) -> bool {
        self.to.is_some() && self.relay.is_some()
    }
}

/// Default remote-syslog port — 514, the IANA-assigned syslog port every
/// collector listens on out of the box.
pub const DEFAULT_SYSLOG_PORT: u16 = 514;

/// The first WAN port deterministic CGNAT hands out when none is given: the start
/// of the ephemeral range, so the well-known and registered ports stay free for
/// port-forwards on the same address.
pub const DEFAULT_CGNAT_BASE_PORT: u16 = 32768;

/// Remote syslog forwarding (`[services.syslog]`, roadmap C12).
///
/// An appliance whose logs only exist on the appliance is one you cannot
/// investigate after it reboots, and cannot correlate with anything else on the
/// network. This ships the journal to one or more collectors as RFC 5424 syslog,
/// which is what Graylog / rsyslog / syslog-ng / a SIEM all speak.
///
/// Realised by **rsyslog** reading the journal (`imjournal`) and forwarding
/// (`omfwd`) — the journal is already the single sink every Sentinel service logs
/// to, so there is nothing to re-plumb.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Syslog {
    /// Where to ship. Empty ⇒ forwarding is off (the local journal is unaffected
    /// either way — this adds a copy, it never redirects).
    #[serde(default, rename = "target", skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<SyslogTarget>,
}

impl Syslog {
    pub fn is_empty(&self) -> bool {
        self.targets.is_empty()
    }
}

/// One syslog collector (`[[services.syslog.target]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyslogTarget {
    /// The collector's address or hostname.
    pub host: String,
    /// Its port. Unset ⇒ 514.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// `udp` (default) or `tcp`. UDP cannot tell you it failed; TCP can, at the
    /// cost of needing somewhere to buffer when the collector is away — see
    /// `net.rs`, which always renders that buffer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto: Option<SyslogProto>,
    /// The minimum severity to ship. Unset ⇒ `info` — `debug` ships everything
    /// the journal holds, which is rarely what an operator wants on the wire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<SyslogLevel>,
    /// Which facilities to ship, as syslog facility names (`auth`, `daemon`,
    /// `local7`, …). Empty ⇒ all of them.
    ///
    /// A collector that only wants the authentication trail should not be sent
    /// every kernel message to filter out again — and on a link that is charged
    /// for or watched, "ship it all and sort it there" is not free.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub facility: Vec<String>,
}

/// The transport for a syslog target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SyslogProto {
    Udp,
    Tcp,
}

/// A syslog severity (RFC 5424 §6.2.1), named as operators name them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SyslogLevel {
    Emerg,
    Alert,
    Crit,
    Err,
    Warning,
    Notice,
    Info,
    Debug,
}

impl SyslogLevel {
    /// The rsyslog selector spelling (`*.<level>` ships that level *and above*).
    pub fn rsyslog(self) -> &'static str {
        match self {
            SyslogLevel::Emerg => "emerg",
            SyslogLevel::Alert => "alert",
            SyslogLevel::Crit => "crit",
            SyslogLevel::Err => "err",
            SyslogLevel::Warning => "warning",
            SyslogLevel::Notice => "notice",
            SyslogLevel::Info => "info",
            SyslogLevel::Debug => "debug",
        }
    }
}

/// The address ranges `HOME_NET` covers when the operator names none: the three
/// RFC 1918 blocks plus RFC 6598 CGNAT space. Nearly every published rule is
/// written as "external → home", so an empty `HOME_NET` silently matches nothing
/// and the whole ruleset goes quiet — the one failure mode an IDS must not have.
pub const DEFAULT_IDS_HOME_NET: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
];

/// Intrusion detection (`[services.ids]`, roadmap C11).
///
/// Suricata watching named interfaces through AF_PACKET. It works here because
/// the data plane ends an allowed packet on `XDP_PASS` and lets the kernel route
/// it, so the packet still traverses the stack where AF_PACKET can see it.
///
/// **Detection only — it does not drop.** Suricata's IPS modes need either
/// NFQUEUE or an inline AF_PACKET pair, and both would put a second, competing
/// verdict stage behind the eBPF firewall: a packet could then vanish for a reason
/// `show firewall` cannot explain. Blocking belongs to the data plane that already
/// owns the policy, so an alert here is evidence, not an action.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Ids {
    /// Interfaces to watch. Empty ⇒ intrusion detection is off.
    #[serde(default, rename = "interface", skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
    /// What counts as "inside" for rules written against `$HOME_NET`. Unset ⇒
    /// [`DEFAULT_IDS_HOME_NET`].
    #[serde(default, rename = "home-net", skip_serializing_if = "Vec::is_empty")]
    pub home_net: Vec<String>,
    /// Rules written inline in the configuration, one Suricata rule per entry.
    #[serde(default, rename = "rule", skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<String>,
    /// Server names to refuse (roadmap C23). Matched against the **SNI** a TLS
    /// client announces, so it works for a name the client resolved somewhere
    /// this appliance never saw — over DoH, from a cache, or as a literal
    /// address. A leading dot matches the domain and everything under it.
    #[serde(default, rename = "sni-block", skip_serializing_if = "Vec::is_empty")]
    pub sni_block: Vec<String>,
    /// Absolute paths to rule files the operator put on the box (an Emerging
    /// Threats set, say). Kept as paths rather than content because a ruleset is
    /// megabytes and does not belong in a configuration file.
    #[serde(default, rename = "ruleset", skip_serializing_if = "Vec::is_empty")]
    pub rulesets: Vec<String>,
    /// Have an alert block its source in the data plane (roadmap C11).
    ///
    /// Off unless asked for. Acting on a detection means dropping traffic on the
    /// strength of a pattern match, and a false positive then takes a real user
    /// off the network — that is a decision an operator makes, not a default.
    #[serde(
        default,
        rename = "block-on-alert",
        skip_serializing_if = "Option::is_none"
    )]
    pub block_on_alert: Option<bool>,
    /// The least severe alert that blocks. Suricata numbers severity with **1 as
    /// the most severe**, so this is an upper bound. Unset ⇒ 1: only what the
    /// ruleset itself calls critical.
    #[serde(
        default,
        rename = "block-severity",
        skip_serializing_if = "Option::is_none"
    )]
    pub block_severity: Option<u8>,
    /// How long a block lasts, in seconds. Unset ⇒ [`DEFAULT_IDS_BLOCK_SECONDS`].
    #[serde(
        default,
        rename = "block-duration",
        skip_serializing_if = "Option::is_none"
    )]
    pub block_duration: Option<u64>,
    /// Sources that must never be blocked, however they alert.
    ///
    /// This is the lockout guard. An alert can fire on the management network —
    /// a scanner, a monitoring probe, an operator's own traffic — and blocking it
    /// removes the way in to fix the problem, at the moment there is a problem.
    #[serde(default, rename = "never-block", skip_serializing_if = "Vec::is_empty")]
    pub never_block: Vec<String>,
}

/// How long an automatic block lasts when none is configured — an hour. Long
/// enough to see off what triggered it, short enough that a wrong one is an
/// inconvenience rather than an outage.
pub const DEFAULT_IDS_BLOCK_SECONDS: u64 = 3600;

/// The default severity ceiling for an automatic block: only alerts the ruleset
/// itself calls critical (Suricata counts 1 as most severe).
pub const DEFAULT_IDS_BLOCK_SEVERITY: u8 = 1;

impl Ids {
    /// True when nothing is watched — lets `[services.ids]` be omitted.
    pub fn is_empty(&self) -> bool {
        self.interfaces.is_empty()
    }

    /// Whether an alert should block its source.
    pub fn blocks_on_alert(&self) -> bool {
        self.block_on_alert.unwrap_or(false)
    }

    /// The severity ceiling for an automatic block.
    pub fn block_severity(&self) -> u8 {
        self.block_severity.unwrap_or(DEFAULT_IDS_BLOCK_SEVERITY)
    }

    /// How long an automatic block lasts.
    pub fn block_duration(&self) -> u64 {
        self.block_duration.unwrap_or(DEFAULT_IDS_BLOCK_SECONDS)
    }

    /// Whether `addr` is protected from automatic blocking.
    ///
    /// Matched as a prefix, not as a string: `never-block 10.0.0.0/8` has to
    /// protect every host inside it, which is the only way the guard is usable.
    pub fn is_never_blocked(&self, addr: &str) -> bool {
        let Ok(ip) = addr.parse::<std::net::IpAddr>() else {
            // Something that is not an address cannot be matched against a
            // prefix, and blocking it would fail anyway — treat it as protected
            // rather than pass it on to the data plane.
            return true;
        };
        self.never_block.iter().any(|entry| match (&ip, entry) {
            (std::net::IpAddr::V4(v4), e) => ipv4_in_prefix(v4, e),
            (std::net::IpAddr::V6(v6), e) => ipv6_in_prefix(v6, e),
        })
    }

    /// The `HOME_NET` members, configured or default.
    pub fn home_net(&self) -> Vec<String> {
        if self.home_net.is_empty() {
            DEFAULT_IDS_HOME_NET.iter().map(|s| s.to_string()).collect()
        } else {
            self.home_net.clone()
        }
    }
}

/// Default reverse-proxy listen port when none is given — 443 (HTTPS), the
/// common case for a TLS-terminating proxy.
pub const DEFAULT_REVERSE_PROXY_PORT: u16 = 443;

/// One L7 reverse-proxy / load-balancer frontend (`[[services.reverse-proxy]]`,
/// roadmap C22). Rendered by `proxy.rs` into an HAProxy `frontend`/`backend`
/// pair: it binds `port` (TLS-terminated when `certificate` names a PKI leaf,
/// else plain HTTP) and forwards requests to `backends` round-robin. The XDP L4
/// load-balancer (fabric) is the separate high-throughput path; this is the L7
/// tier that does TLS termination + HTTP-aware routing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyMode {
    #[default]
    Http,
    Tcp,
}

impl ProxyMode {
    pub fn is_http(&self) -> bool {
        *self == Self::Http
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReverseProxy {
    /// HTTP processing by default; TCP forwards the stream unchanged (TLS
    /// passthrough when no termination certificate is selected).
    #[serde(default, skip_serializing_if = "ProxyMode::is_http")]
    pub mode: ProxyMode,
    /// Frontend name — the HAProxy `frontend`/`backend` id + the log tag.
    /// Required; `[A-Za-z0-9_-]` (rendered as a config section name).
    pub name: String,
    /// Administratively disable this frontend without deleting it. Off by default.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
    /// The port to listen on. Defaults to [`DEFAULT_REVERSE_PROXY_PORT`] (443).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// The PKI certificate (`[[pki.certificate]]` name, or `acme`) used to
    /// terminate TLS on the listen port. Unset ⇒ plain HTTP (no termination).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
    /// The upstream backends as `host:port`, load-balanced round-robin. At least
    /// one is required.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backends: Vec<String>,
}

impl ReverseProxy {
    /// The effective listen port (explicit or the 443 default).
    pub fn port(&self) -> u16 {
        self.port.unwrap_or(DEFAULT_REVERSE_PROXY_PORT)
    }
}

/// LLDP link-layer discovery (`[services.lldp]`) — the box advertises itself and
/// learns its neighbours over 802.1AB, built on the image's `lldpd` (Sentinel
/// owns its lifecycle: off unless enabled). `show`-able with `lldpctl`. Empty by
/// default (no discovery).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Lldp {
    /// Turn LLDP on. Without it the daemon stays stopped (the appliance ships no
    /// neighbour discovery by default).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enable: bool,
    /// Interfaces to run LLDP on (a whitelist). Each must be a declared
    /// interface. Empty ⇒ every interface (lldpd's default) — the usual case.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interface: Vec<String>,
}

impl Lldp {
    /// True when LLDP is off and unconfigured — lets `[services.lldp]` be omitted.
    pub fn is_empty(&self) -> bool {
        !self.enable && self.interface.is_empty()
    }
}

/// A read-only SNMP agent (`[services.snmp]`) — built on the image's net-snmp
/// `snmpd`, exposing the box's MIBs (interfaces, counters, sysUpTime) to a v2c
/// monitoring station. Read-only by construction (an `rocommunity`; no write
/// community is ever rendered). Empty by default; a `community` turns it on.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Snmp {
    /// The v2c read-only community string (the shared secret a poller presents).
    /// Rendered into a 0640 `snmpd.conf`, never world-readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub community: Option<String>,
    /// The address:port the agent listens on (net-snmp `agentaddress`, e.g.
    /// `"udp:161"` or `"udp:10.0.0.1:161"`). Unset ⇒ `udp:161` (all addresses).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    /// The advertised `syslocation` (a free-form string, e.g. `"rack 4"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// The advertised `syscontact` (a free-form string, e.g. `"noc@example"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact: Option<String>,
    /// Source subnets allowed to poll (IPv4/IPv6 CIDRs or bare IPs). Each becomes
    /// the source clause of an `rocommunity`. Empty ⇒ `default` (any source can
    /// poll with the community) — set at least one to scope it to the NOC.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
}

/// SSH management access (`[services.ssh]`). The image ships a key-only sshd; this
/// section makes it runtime-configurable: which public keys may log in (as the
/// `admin` user), whether the daemon runs at all, and an optional non-default port
/// / listen-address. Key-only by default; the explicit password opt-in enables
/// only PasswordAuthentication, never the equivalent PAM keyboard-interactive
/// path. Keys/settings are re-rendered under root-owned `/run/sentinel-ssh` from
/// the persistent configuration before sshd starts; host keys persist separately
/// under `/var/lib/sentinel/ssh/`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ssh {
    /// Run the SSH daemon. Defaults to `true` (an appliance is managed over SSH);
    /// set `false` to stop it (e.g. a box reachable only on the console).
    #[serde(default = "default_true")]
    pub enable: bool,
    /// The TCP port sshd listens on. Unset ⇒ 22.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Restrict sshd to this local address (an IPv4/IPv6 the box holds). Unset ⇒
    /// all addresses. Scopes management to, e.g., the LAN or a dedicated mgmt IP.
    #[serde(
        rename = "listen-address",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub listen_address: Option<String>,
    /// How much sshd says about what it is doing (`QUIET`, `FATAL`, `ERROR`,
    /// `INFO`, `VERBOSE`, `DEBUG1`–`DEBUG3`). Unset ⇒ sshd's own default
    /// (`INFO`). `VERBOSE` is the one worth knowing: it logs the fingerprint of
    /// the key that was used, which is what turns "somebody logged in as admin"
    /// into "*this* key logged in as admin".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loglevel: Option<String>,
    /// Allow password logins over SSH. Off by default — the appliance is key-only
    /// (a user's `[[system.login]]` hashed-password is for console + sudo). Turn on
    /// to also accept that password over SSH. The authorized keys themselves live
    /// per-user under `[[system.login]] ssh-key`, not here.
    #[serde(
        rename = "password-authentication",
        default,
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub password_authentication: bool,
}

impl Default for Ssh {
    fn default() -> Self {
        Ssh {
            enable: true,
            port: None,
            listen_address: None,
            loglevel: None,
            password_authentication: false,
        }
    }
}

impl Ssh {
    /// True when SSH is at its defaults (enabled, port 22, all addresses, key-only)
    /// — lets `[services.ssh]` be omitted from a saved config. A box with default
    /// SSH keeps the image's key-only sshd untouched.
    pub fn is_empty(&self) -> bool {
        self.enable
            && self.port.is_none()
            && self.listen_address.is_none()
            && self.loglevel.is_none()
            && !self.password_authentication
    }
}

/// The web console and REST management API (`[services.web]`).
///
/// One server: the browser console and the REST API the CLI's own `configure`
/// path is mirrored on. Off by default — a firewall does not open a management
/// surface to the network unless it is asked to — and bound to localhost when
/// enabled without an address, so turning it on is not the same as exposing it.
///
/// TLS (H3): the server is HTTPS by default. With no `tls-cert`/`tls-key`, the
/// box mints and persists its own self-signed certificate on first start
/// ([`crate::api`]), so the management plane is encrypted out of the box without
/// the operator standing up a PKI; an operator who has a real certificate points
/// `tls-cert`/`tls-key` at it instead. `tls = false` opts back into plaintext
/// HTTP — only sensible for a loopback/dev box or one fronted by its own TLS
/// terminator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebConsole {
    /// Management confirmation window in seconds. Default 60.
    #[serde(
        rename = "confirm-timeout",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub confirm_timeout: Option<u32>,
    /// Serve the console. Off by default.
    #[serde(default)]
    pub enable: bool,
    /// The TCP port to serve on. Unset ⇒ 8080.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// The local address to bind. Unset ⇒ 127.0.0.1, i.e. reachable only from
    /// the box itself. Give an address the box holds to reach it from a
    /// management network, or `0.0.0.0` for every address.
    #[serde(
        rename = "listen-address",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub listen_address: Option<String>,
    /// Serve over HTTPS. **On by default** — the management plane is not exposed
    /// in the clear. `false` serves plaintext HTTP (loopback/dev, or behind an
    /// external TLS terminator).
    #[serde(default = "default_true")]
    pub tls: bool,
    /// Operator-supplied TLS certificate chain, a PEM file path. Unset ⇒ the box
    /// generates and persists a self-signed certificate itself. Must be set
    /// together with `tls-key`.
    #[serde(rename = "tls-cert", default, skip_serializing_if = "Option::is_none")]
    pub tls_cert: Option<String>,
    /// Operator-supplied TLS private key, a PEM file path. Must accompany
    /// `tls-cert`.
    #[serde(rename = "tls-key", default, skip_serializing_if = "Option::is_none")]
    pub tls_key: Option<String>,
}

impl Default for WebConsole {
    fn default() -> Self {
        Self {
            confirm_timeout: None,
            enable: false,
            port: None,
            listen_address: None,
            // Mirrors the serde default: TLS is on unless explicitly disabled, so
            // a `WebConsole` built in code is as safe as one parsed from config.
            tls: true,
            tls_cert: None,
            tls_key: None,
        }
    }
}

impl WebConsole {
    /// TLS fields are literal file references, never inline material or CLI
    /// lines. Preserve legal filename bytes, but refuse empty/NUL/line breaks
    /// before a value can be saved or rendered as a separate command.
    pub(crate) fn validate_tls_path(field: &str, path: &str) -> Result<()> {
        if path.is_empty() || path.chars().any(crate::textcheck::is_forbidden) {
            bail!(
                "services web {field}: path must be nonempty and must not contain NUL, CR, LF or \
                 another control character"
            );
        }
        Ok(())
    }

    /// True only at defaults, so `[services.web]` can be omitted. Explicitly
    /// disabling TLS is configuration even before an endpoint is enabled.
    pub fn is_empty(&self) -> bool {
        !self.enable
            && self.tls
            && self.confirm_timeout.is_none()
            && self.port.is_none()
            && self.listen_address.is_none()
            && self.tls_cert.is_none()
            && self.tls_key.is_none()
    }

    /// The address the server binds, defaults applied.
    pub fn bind(&self) -> String {
        let addr = self.listen_address.as_deref().unwrap_or("127.0.0.1");
        let port = self.port.unwrap_or(8080);
        if addr.contains(':') {
            format!("[{addr}]:{port}")
        } else {
            format!("{addr}:{port}")
        }
    }
}

impl Snmp {
    /// True when no agent is configured — lets `[services.snmp]` be omitted.
    pub fn is_empty(&self) -> bool {
        self.community.is_none()
            && self.listen.is_none()
            && self.location.is_none()
            && self.contact.is_none()
            && self.allow.is_empty()
    }
}

/// mDNS reflector (`[services.mdns]`) — reflects multicast-DNS (Bonjour/Avahi)
/// service announcements between two or more segments so a printer/Chromecast on
/// one VLAN is discoverable from another. Built on the image's `avahi-daemon` in
/// reflector mode (Sentinel owns its lifecycle). Empty by default.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Mdns {
    /// Interfaces to reflect mDNS between. At least two are needed for a reflector
    /// to have anything to bridge; each must be a declared interface.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interface: Vec<String>,
}

impl Mdns {
    /// True when no reflector is configured — lets `[services.mdns]` be omitted.
    pub fn is_empty(&self) -> bool {
        self.interface.is_empty()
    }
}

/// A UDP broadcast relay (`[[services.broadcast-relay]]`, roadmap C18) — carries
/// a broadcast that would otherwise stop at the router onto the other segments,
/// so discovery that assumes one flat LAN keeps working across VLANs (Wake-on-LAN
/// magic packets, SSDP, game-server browsers, industrial gear that announces
/// itself).
///
/// Each relay names one UDP port and the interfaces it bridges; a packet arriving
/// on one is re-emitted on every other. **The original source address is
/// preserved**, which is what makes request/response discovery work: a device
/// answering an SSDP `M-SEARCH` replies unicast to the address it saw, and if
/// that were the router the answer would never reach the asker.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BroadcastRelay {
    /// A name for this relay, used in `show` and to address it from the CLI.
    pub name: String,
    /// A free-text label. Purely documentary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Administratively disable this relay without deleting it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
    /// The UDP port to relay. One port per relay — a relay carrying two unrelated
    /// protocols would have to be reasoned about as two anyway.
    pub port: u16,
    /// The interfaces this relay bridges. At least two: a relay onto the segment
    /// a packet came from has nothing to do.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interface: Vec<String>,
}

/// A dynamic-DNS client (`[services.dyndns]`) — keeps a hostname's A/AAAA record
/// pointed at the box's (possibly dynamic) WAN address, built on the image's
/// `ddclient`. Empty by default; a `hostname` turns it on.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Dyndns {
    /// The ddclient protocol (the provider), e.g. `"dyndns2"`, `"cloudflare"`,
    /// `"namecheap"`. Unset ⇒ `dyndns2` (the de-facto default protocol).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// The provider's update endpoint host (ddclient `server=`), e.g.
    /// `"members.dyndns.org"`. Unset ⇒ the provider protocol's built-in default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// The hostname (FQDN) whose record is kept up to date.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// The account login/username at the provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<String>,
    /// The account password / API token. Rendered into a 0640 `ddclient.conf`,
    /// never world-readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// The interface whose address to publish (ddclient `use=if, if=<iface>`).
    /// Each must be a declared interface. Unset ⇒ `use=web` (discover the WAN IP
    /// via the provider's checkip service — the right choice behind CGNAT).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
}

impl Dyndns {
    /// True when no client is configured — lets `[services.dyndns]` be omitted.
    pub fn is_empty(&self) -> bool {
        self.provider.is_none()
            && self.server.is_none()
            && self.hostname.is_none()
            && self.login.is_none()
            && self.password.is_none()
            && self.interface.is_none()
    }
}

/// A DHCP relay agent (`[services.dhcp-relay]`) — forwards DHCP between a
/// client-facing interface and an upstream server on another segment (the box
/// runs no pool itself), built on the image's isc `dhcrelay`. Empty by default;
/// an upstream `server` turns it on.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DhcpRelay {
    /// Interfaces the relay listens/relays on — both the client-facing segment(s)
    /// and the link toward the server. Each must be a declared interface, and
    /// (validated) must NOT also run a `[interface.dhcp-server]` — a link is
    /// either served locally or relayed, never both.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interface: Vec<String>,
    /// Upstream DHCP server addresses to relay requests to (IPv4).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub server: Vec<String>,
    /// Upstream DHCPv6 server addresses to relay requests to (IPv6). A unicast
    /// server address, or the well-known relay multicast `ff05::1:3`. Enables the
    /// v6 relay independently of the v4 one — a link can relay either family or both.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub server6: Vec<String>,
}

impl DhcpRelay {
    /// True when no relay is configured — lets `[services.dhcp-relay]` be omitted.
    pub fn is_empty(&self) -> bool {
        self.interface.is_empty() && self.server.is_empty() && self.server6.is_empty()
    }
}

/// The box-wide NTP server (`[services.ntp]`) — a LAN time source built on the
/// image's chrony (no extra unit): the box syncs to `upstream` time sources and
/// serves clients on the subnets of the `serve-on` interfaces. Empty by default.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Ntp {
    /// Upstream NTP sources the box syncs to (IPs or hostnames, e.g.
    /// `"pool.ntp.org"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstream: Vec<String>,
    /// Interfaces whose subnet is allowed to query this NTP server. Each must be
    /// a declared interface carrying a static address (its subnet is `allow`ed).
    #[serde(default, rename = "serve-on", skip_serializing_if = "Vec::is_empty")]
    pub serve_on: Vec<String>,
    /// Networks allowed to query this NTP server, written as prefixes.
    ///
    /// `serve-on` answers "which of my links may ask", which is the common case
    /// and needs no arithmetic. This answers "which networks may ask" — for a
    /// client that is not on a directly attached subnet, reached over a tunnel
    /// or a routed segment, where naming a link cannot express it.
    #[serde(default, rename = "allow-from", skip_serializing_if = "Vec::is_empty")]
    pub allow_from: Vec<String>,
}

impl Ntp {
    /// True when no NTP server is configured — lets `[services.ntp]` be omitted.
    pub fn is_empty(&self) -> bool {
        self.upstream.is_empty() && self.serve_on.is_empty() && self.allow_from.is_empty()
    }
}

/// The box-wide DNS forwarder — rendered to a systemd-resolved drop-in. Empty by
/// default (no forwarder); the presence of an upstream + a serving interface is
/// what turns it on.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Dns {
    /// Upstream resolvers the box forwards client queries to (IPv4 or IPv6).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstream: Vec<String>,
    /// Interfaces the LAN resolver (dnsmasq) listens on for client queries. Each
    /// must be a declared interface carrying a static address. Serving turns on
    /// dnsmasq (forwarding + host-overrides + blocklists); the box's own
    /// resolution stays on systemd-resolved.
    #[serde(default, rename = "serve-on", skip_serializing_if = "Vec::is_empty")]
    pub serve_on: Vec<String>,
    /// Encrypted upstreams: `tls://<host>` (DNS over TLS, RFC 7858) or
    /// `https://<host>/dns-query` (DNS over HTTPS, RFC 8484).
    ///
    /// The resolver clients talk to does not change — dnsmasq still answers on
    /// the LAN. What changes is where it asks: a local proxy that speaks TLS
    /// takes its place as the upstream, so the queries leaving this box are no
    /// longer readable by everything between here and the provider.
    ///
    /// **Setting this demotes `upstream` to bootstrap.** An encrypted upstream
    /// named by hostname cannot be reached until something resolves that
    /// hostname, and that something has to be plaintext. Leaving the plaintext
    /// servers in place *as upstreams* would leak every query they still
    /// answered, which is the opposite of what was asked for — so they answer
    /// exactly one question, the one the encrypted upstream's own name poses.
    ///
    /// A `tls://` naming an address rather than a hostname works only where the
    /// provider publishes the address in its certificate. Several do; if the
    /// handshake fails, that is why.
    #[serde(
        default,
        rename = "secure-upstream",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub secure_upstream: Vec<String>,
    /// Which clients may ask, as hosts or CIDRs in either family. Empty ⇒ anyone
    /// that can reach the listener.
    ///
    /// Not the same knob as `serve-on`, which is about *where* the resolver
    /// listens. An open resolver on an interface that faces a provider network
    /// is a reflection amplifier whether or not you meant to run one, and the
    /// listener alone cannot say no to a client on that same segment.
    #[serde(default, rename = "allow-from", skip_serializing_if = "Vec::is_empty")]
    pub allow_from: Vec<String>,
    /// Domains never forwarded upstream — answered `NXDOMAIN` locally instead.
    ///
    /// The canonical use is the reverse zones for private space: without this a
    /// PTR lookup for an RFC 1918 address goes out to the internet, tells a
    /// stranger about the internal addressing, and comes back empty anyway.
    #[serde(default, rename = "dont-query", skip_serializing_if = "Vec::is_empty")]
    pub dont_query: Vec<String>,
    /// Local DNS records: name → IP (v4 or v6). A LAN query for the name is
    /// answered authoritatively with the address instead of being forwarded —
    /// the pfSense "host override" / split-horizon convenience.
    #[serde(
        default,
        rename = "host-override",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub host_override: BTreeMap<String, String>,
    /// Domains to sinkhole: a LAN query for the domain (or any subdomain) is
    /// answered with `0.0.0.0` / `::` instead of being forwarded — the
    /// pfBlocker/pi-hole DNS-blocklist convention (ad/tracker/malware blocking).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocklist: Vec<String>,
    /// DNSSEC validation mode: `"yes"`, `"no"` or `"allow-downgrade"`. Unset ⇒
    /// the appliance default (`no`) — a forwarder trusts its upstream, and many
    /// upstreams break strict validation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnssec: Option<String>,
    /// Maximum number of cached DNS answers the LAN resolver (dnsmasq) keeps —
    /// rendered as dnsmasq `cache-size=<n>`. Unset ⇒ dnsmasq's default (150),
    /// which is also the least it gets with `dnssec = "yes"`.
    #[serde(
        default,
        rename = "cache-size",
        skip_serializing_if = "Option::is_none"
    )]
    pub cache_size: Option<u32>,
    /// The site's local domain. Rendered as dnsmasq `local=/<domain>/` (queries
    /// for it are answered locally, never forwarded) plus `domain=<domain>` (the
    /// suffix handed to DHCP clients / appended to bare names). `None` ⇒ none.
    #[serde(
        default,
        rename = "local-domain",
        skip_serializing_if = "Option::is_none"
    )]
    pub local_domain: Option<String>,
    /// How long a *negative* answer is cached, in seconds (dnsmasq `neg-ttl`).
    ///
    /// Worth its own knob because the default is to cache the upstream's SOA
    /// minimum, which on a badly configured zone can be hours — and a name that
    /// has just been created then stays "does not exist" for the rest of the
    /// afternoon. Unset ⇒ dnsmasq's own behaviour.
    #[serde(
        default,
        rename = "negative-ttl",
        skip_serializing_if = "Option::is_none"
    )]
    pub negative_ttl: Option<u32>,
    /// Local TXT records (`name` → text), served authoritatively.
    ///
    /// The use that keeps coming up is not documentation: a cluster resolving a
    /// bare suffix — `something.svc` — gets SERVFAIL from the root and treats it
    /// as an outage, so the site serves an empty zone for that suffix to turn
    /// the failure into an honest "no such record".
    #[serde(
        default,
        rename = "txt-record",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub txt_record: BTreeMap<String, String>,
}

impl Dns {
    /// True when no DNS service is configured — lets `[services.dns]` be omitted.
    pub fn is_empty(&self) -> bool {
        self.upstream.is_empty()
            && self.serve_on.is_empty()
            && self.host_override.is_empty()
            && self.blocklist.is_empty()
            && self.dnssec.is_none()
            && self.cache_size.is_none()
            && self.local_domain.is_none()
            && self.negative_ttl.is_none()
            && self.txt_record.is_empty()
    }
}

/// EVPN (`[evpn]`): a layer-2 segment that spans several appliances, and the
/// layer-3 routing between such segments.
///
/// **What each half does.** BGP carries who is where — a MAC learned on this box
/// is announced to the others (RFC 7432 type-2), a subnet behind it as a prefix
/// (RFC 9136 type-5). The data plane carries the frames, wrapped in VXLAN or
/// Geneve toward the box that announced the destination. Neither half is useful
/// alone, which is why they are configured together here rather than twice.
///
/// **Nothing here is learned state.** MAC-to-VTEP entries, flood lists and
/// neighbour suppression arrive at run time from the routing daemon, not from a
/// configuration file — an operator who has to write down which MAC is where has
/// not been given EVPN.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Evpn {
    /// This box's VTEP address — the outer source of everything it encapsulates,
    /// and the next hop it announces itself under. Required once anything else
    /// here is set.
    #[serde(default, rename = "vtep-ip", skip_serializing_if = "Option::is_none")]
    pub vtep_ip: Option<String>,
    /// The interface encapsulated traffic leaves by. Its MAC becomes the outer
    /// source; the underlay's MTU decides how much room the inner frame has.
    #[serde(
        default,
        rename = "underlay-interface",
        skip_serializing_if = "Option::is_none"
    )]
    pub underlay_interface: Option<String>,
    /// Interfaces besides [`Evpn::underlay_interface`] on which tunnel packets
    /// may arrive: see [`crate::evpn::underlays`].
    #[serde(
        default,
        rename = "additional-underlay-interface",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub additional_underlay_interfaces: Vec<String>,
    /// `vxlan` (RFC 7348, UDP/4789) or `geneve` (RFC 8926, UDP/6081).
    ///
    /// VXLAN is what every switch speaks. Geneve carries options VXLAN cannot,
    /// which matters where something in the path wants to annotate a frame — and
    /// costs eight more bytes of every packet. Unset ⇒ VXLAN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encapsulation: Option<String>,
    /// Override the destination UDP port. Unset ⇒ the encapsulation's own
    /// (4789 / 6081). Worth having because a network that already carries VXLAN
    /// on the standard port may need a second, separate overlay.
    #[serde(default, rename = "udp-port", skip_serializing_if = "Option::is_none")]
    pub udp_port: Option<u16>,
    /// The underlay MTU, if it is not the interface's own. What it buys is a
    /// clear failure instead of a silent one: the data plane knows how much of a
    /// tenant frame fits and can say so.
    #[serde(default, rename = "mtu", skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    /// An SRv6 locator, when the transport is SRv6 service SIDs rather than a UDP
    /// encapsulation. Left unset by everything that uses VXLAN or Geneve.
    #[serde(
        default,
        rename = "srv6-locator",
        skip_serializing_if = "Option::is_none"
    )]
    pub srv6_locator: Option<String>,
    /// This box's SRv6 source address — the outer IPv6 source of everything it
    /// encapsulates, an address out of its own locator.
    ///
    /// Required alongside a locator, and separate from it because the two are
    /// different things: the routing daemon announces service SIDs *within* the
    /// locator, and the data plane needs one concrete address to send from.
    #[serde(
        default,
        rename = "srv6-source",
        skip_serializing_if = "Option::is_none"
    )]
    pub srv6_source: Option<String>,
    /// The peers this box accepts an SRv6 decapsulation from — each peer's own
    /// source address.
    ///
    /// A trust list, not a reachability list. Without it anything that can reach
    /// this box's SID could inject a frame straight onto a tenant segment,
    /// bypassing every zone the firewall has — the same reason the VXLAN side
    /// keeps a trusted-VTEP set.
    #[serde(default, rename = "srv6-peer", skip_serializing_if = "Vec::is_empty")]
    pub srv6_peers: Vec<String>,
    /// The layer-2 segments this box takes part in.
    #[serde(default, rename = "instance", skip_serializing_if = "Vec::is_empty")]
    pub instances: Vec<EvpnInstance>,
    /// The layer-3 tenants — routing *between* segments (RFC 9136 type-5).
    #[serde(default, rename = "ip-vrf", skip_serializing_if = "Vec::is_empty")]
    pub ip_vrfs: Vec<EvpnIpVrf>,
}

impl Evpn {
    /// Asked of the serializer, for the reason spelled out at
    /// [`Services::is_empty`]: a hand-kept list of fields falls behind the
    /// struct, and what it forgets disappears from the saved configuration
    /// without anything looking wrong.
    pub fn is_empty(&self) -> bool {
        toml::to_string(self).is_ok_and(|s| s.trim().is_empty())
    }
}

/// One layer-2 EVPN instance (`[[evpn.instance]]`): a segment, its VNI, and the
/// local interfaces that are on it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EvpnInstance {
    /// A name for this segment, used in `show` output and nowhere on the wire.
    pub name: String,
    /// The EVPN instance id, as carried in the routes this box originates.
    pub evi: u16,
    /// The VNI the frames are tagged with. Also the data plane's segment id, so
    /// two instances cannot share one.
    pub vni: u32,
    /// The Route Distinguisher that makes this box's routes for this segment
    /// distinct from another box's. Unset ⇒ derived from the VTEP address and the
    /// EVI, which is what an operator would have written anyway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rd: Option<String>,
    /// Which route targets to accept into this segment.
    #[serde(default, rename = "rt-import", skip_serializing_if = "Vec::is_empty")]
    pub rt_import: Vec<String>,
    /// Which route targets to stamp on what this box announces.
    #[serde(default, rename = "rt-export", skip_serializing_if = "Vec::is_empty")]
    pub rt_export: Vec<String>,
    /// The local interfaces on this segment — the tenant-facing ports whose
    /// frames are carried. Each is bound to this VNI in the data plane.
    #[serde(default, rename = "interface", skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
    /// MACs to announce whether or not they have been seen locally. For an
    /// address that must be reachable before it has spoken.
    #[serde(
        default,
        rename = "advertise-mac",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub advertise_mac: Vec<String>,
}

/// One layer-3 EVPN tenant (`[[evpn.ip-vrf]]`): routing between segments without
/// stretching them, which is what a tenant with more than one subnet needs.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EvpnIpVrf {
    /// The VRF this tenant's routes live in — a `[[protocols.vrf]]` name.
    pub name: String,
    /// The VNI that identifies this tenant's routing domain on the wire.
    #[serde(rename = "l3-vni")]
    pub l3_vni: u32,
    /// The Route Distinguisher. Unset ⇒ derived from the VTEP address and the
    /// L3 VNI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rd: Option<String>,
    #[serde(default, rename = "rt-import", skip_serializing_if = "Vec::is_empty")]
    pub rt_import: Vec<String>,
    #[serde(default, rename = "rt-export", skip_serializing_if = "Vec::is_empty")]
    pub rt_export: Vec<String>,
    /// Prefixes to originate as type-5 routes.
    #[serde(
        default,
        rename = "advertise-prefix",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub advertise_prefix: Vec<String>,
    /// The MAC a peer rewrites the inner destination to when it routes into this
    /// tenant (RFC 9135). Unset ⇒ the underlay interface's own, which is what
    /// symmetric IRB expects.
    #[serde(
        default,
        rename = "router-mac",
        skip_serializing_if = "Option::is_none"
    )]
    pub router_mac: Option<String>,
}

/// Dynamic routing configuration — the [`Protocols`] tree maps onto the Wren
/// routing daemon's config (`router-id`, `[[static]]`, `[bgp]`). Kept as its own
/// top-level category (like [`Nat`]) because routing is a distinct concern from
/// filtering: Velstra moves/​filters packets, Wren computes the routes.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Protocols {
    /// The router id (a 32-bit id, written as an IPv4 address). Also the default
    /// BGP router-id when `[protocols.bgp] router-id` is unset.
    #[serde(default, rename = "router-id", skip_serializing_if = "Option::is_none")]
    pub router_id: Option<String>,
    /// Operator-configured static routes.
    #[serde(default, rename = "static", skip_serializing_if = "Vec::is_empty")]
    pub statics: Vec<StaticRoute>,
    /// OSPFv2 configuration, if the protocol is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ospf: Option<Ospf>,
    /// OSPFv3 (IPv6) configuration, if the protocol is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ospf3: Option<Ospf3>,
    /// RIPv2 (IPv4) configuration, if the protocol is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rip: Option<Rip>,
    /// RIPng (IPv6) configuration, if the protocol is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ripng: Option<Rip>,
    /// Babel (dual-stack) configuration, if the protocol is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub babel: Option<Rip>,
    /// IS-IS configuration, if the protocol is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isis: Option<Isis>,
    /// Shortest Path Bridging (IEEE 802.1aq), if the protocol is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spb: Option<Spb>,
    /// BGP-4 configuration, if the protocol is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bgp: Option<Bgp>,
    /// VRRP virtual routers (first-hop redundancy / firewall HA).
    #[serde(default, rename = "vrrp", skip_serializing_if = "Vec::is_empty")]
    pub vrrp: Vec<Vrrp>,
    /// VRF (Virtual Routing and Forwarding) instances — named isolated tables.
    #[serde(default, rename = "vrf", skip_serializing_if = "Vec::is_empty")]
    pub vrfs: Vec<VrfDef>,
    /// BFD (RFC 5880) global timing / authentication defaults. Compiled to Wren's
    /// top-level `[bfd]` block; shared by every BFD session a protocol starts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bfd: Option<Bfd>,
    /// Multicast (IGMP/MLD querier + RFC 4605 proxy). Compiled to Wren's
    /// `[multicast]` block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multicast: Option<Multicast>,
    /// Per-protocol import filters (protocol name → filter name), applied to every
    /// route that protocol announces before it enters the RIB. Compiled to Wren's
    /// top-level `[import]` map.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub import: BTreeMap<String, String>,
    /// Export redistribution filters (per consumer protocol → filter name).
    /// Compiled to Wren's top-level `[export]` block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export: Option<Export>,
}

impl Protocols {
    /// True when no routing is configured — lets `[protocols]` be omitted.
    pub fn is_empty(&self) -> bool {
        self.router_id.is_none()
            && self.statics.is_empty()
            && self.ospf.is_none()
            && self.ospf3.is_none()
            && self.rip.is_none()
            && self.ripng.is_none()
            && self.babel.is_none()
            && self.isis.is_none()
            && self.spb.is_none()
            && self.bgp.is_none()
            && self.vrrp.is_empty()
            && self.vrfs.is_empty()
            && self.bfd.is_none()
            && self.multicast.is_none()
            && self.import.is_empty()
            && self.export.is_none()
    }
}

/// OSPFv2 configuration: the interfaces (with a shared area or per-interface
/// areas), authentication, timers, area-type (stub/NSSA) and redistribution. The
/// router-id is the global `[protocols] router-id`. Every field maps 1:1 onto
/// the Wren daemon's `[ospf]` block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ospf {
    /// Interfaces OSPF runs on (all in [`Ospf::area`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
    /// Per-interface entries with their own area (an area border router with
    /// interfaces in several areas). Interfaces in [`Ospf::interfaces`] use
    /// [`Ospf::area`]; these override the area per interface.
    #[serde(default, rename = "interface", skip_serializing_if = "Vec::is_empty")]
    pub interface: Vec<OspfInterface>,
    /// The area these interfaces belong to (dotted quad, e.g. `"0.0.0.0"`).
    /// Defaults to the backbone `0.0.0.0` when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub area: Option<String>,
    /// This router's priority for DR election on these interfaces (0 = never DR).
    #[serde(
        default,
        rename = "router-priority",
        skip_serializing_if = "Option::is_none"
    )]
    pub router_priority: Option<u8>,
    /// The output cost advertised for these interfaces (lower is preferred).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<u16>,
    /// Network type: `"broadcast"` (elects a DR) or `"point-to-point"`.
    #[serde(
        default,
        rename = "network-type",
        skip_serializing_if = "Option::is_none"
    )]
    pub network_type: Option<String>,
    /// Interfaces on which OSPF runs passively (subnet advertised, no adjacency).
    /// Each must also be an OSPF interface.
    #[serde(
        default,
        rename = "passive-interfaces",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub passive_interfaces: Vec<String>,
    /// Route sources redistributed into OSPF as AS-external LSAs (`"static"`,
    /// `"connected"`, `"bgp"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redistribute: Vec<String>,
    /// The external metric advertised for redistributed routes (default 20).
    #[serde(
        default,
        rename = "redistribute-metric",
        skip_serializing_if = "Option::is_none"
    )]
    pub redistribute_metric: Option<u32>,
    /// Stub areas (no AS-external LSAs; an ABR injects a default), by id.
    #[serde(default, rename = "stub-areas", skip_serializing_if = "Vec::is_empty")]
    pub stub_areas: Vec<String>,
    /// The metric an ABR advertises for the default it injects into stub areas.
    #[serde(
        default,
        rename = "stub-default-cost",
        skip_serializing_if = "Option::is_none"
    )]
    pub stub_default_cost: Option<u32>,
    /// Not-so-stubby areas (NSSA, RFC 3101), by id.
    #[serde(default, rename = "nssa-areas", skip_serializing_if = "Vec::is_empty")]
    pub nssa_areas: Vec<String>,
    /// Totally-stubby ("no-summary" stub) areas, by id.
    #[serde(
        default,
        rename = "totally-stubby-areas",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub totally_stubby_areas: Vec<String>,
    /// Totally-NSSA ("no-summary" NSSA) areas, by id.
    #[serde(
        default,
        rename = "totally-nssa-areas",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub totally_nssa_areas: Vec<String>,
    /// Plain NSSAs into which the ABR additionally injects a type-7 default, by id.
    #[serde(
        default,
        rename = "nssa-default-areas",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub nssa_default_areas: Vec<String>,
    /// Packet authentication scheme: `"none"`, `"text"` or `"md5"`.
    #[serde(default, rename = "auth-type", skip_serializing_if = "Option::is_none")]
    pub auth_type: Option<String>,
    /// The shared authentication key (cleartext password or MD5 secret).
    #[serde(default, rename = "auth-key", skip_serializing_if = "Option::is_none")]
    pub auth_key: Option<String>,
    /// The MD5 key identifier (`auth-type = "md5"` only). Defaults to 1.
    #[serde(
        default,
        rename = "auth-key-id",
        skip_serializing_if = "Option::is_none"
    )]
    pub auth_key_id: Option<u8>,
    /// Enforce RFC 2328 §D.3 anti-replay for `auth-type = "md5"` (default true).
    #[serde(
        default,
        rename = "auth-replay-protection",
        skip_serializing_if = "Option::is_none"
    )]
    pub auth_replay_protection: Option<bool>,
    /// Seconds between Hellos on every OSPF interface (default 10).
    #[serde(
        default,
        rename = "hello-interval",
        skip_serializing_if = "Option::is_none"
    )]
    pub hello_interval: Option<u16>,
    /// Seconds of silence after which a neighbour is declared down (default 40).
    #[serde(
        default,
        rename = "dead-interval",
        skip_serializing_if = "Option::is_none"
    )]
    pub dead_interval: Option<u32>,
    /// Act as a graceful-restart (RFC 3623) restarting router. Defaults to false.
    #[serde(
        default,
        rename = "graceful-restart",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub graceful_restart: bool,
    /// The grace period (seconds) advertised in the Grace-LSA (default 120).
    #[serde(
        default,
        rename = "graceful-restart-period",
        skip_serializing_if = "Option::is_none"
    )]
    pub graceful_restart_period: Option<u32>,
    /// Run a BFD session to each OSPF neighbour for fast failure detection.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bfd: bool,
    /// The VRF this OSPF instance runs in (a `[[protocols.vrf]]` name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// Accept a neighbour whose interface MTU is larger than ours. The check
    /// (RFC 2328 §10.6) keeps such an adjacency from forming, because packets
    /// that do not fit would be lost.
    #[serde(
        default,
        rename = "mtu-ignore",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub mtu_ignore: bool,
    /// Whether the further subnets of an interface with several addresses are
    /// advertised, too. Wren does unless this is `false`.
    #[serde(
        default,
        rename = "secondary-subnets",
        skip_serializing_if = "Option::is_none"
    )]
    pub secondary_subnets: Option<bool>,
}

/// One OSPF/OSPFv3 interface placed in a specific area (`[[…ospf.interface]]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OspfInterface {
    /// The interface name.
    pub name: String,
    /// The area it belongs to (dotted quad); defaults to the section `area`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub area: Option<String>,
}

/// OSPFv3 (IPv6) configuration — the IPv6 sibling of [`Ospf`]. OSPFv3 adds an
/// Instance ID but has no authentication / stub-area / timer knobs of its own.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ospf3 {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
    /// Per-interface entries with their own area (reuses [`OspfInterface`]).
    #[serde(default, rename = "interface", skip_serializing_if = "Vec::is_empty")]
    pub interface: Vec<OspfInterface>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub area: Option<String>,
    /// This router's priority for DR election on these interfaces (0 = never DR).
    #[serde(
        default,
        rename = "router-priority",
        skip_serializing_if = "Option::is_none"
    )]
    pub router_priority: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<u16>,
    #[serde(
        default,
        rename = "network-type",
        skip_serializing_if = "Option::is_none"
    )]
    pub network_type: Option<String>,
    /// The Instance ID — lets several OSPFv3 instances share one link (default 0).
    #[serde(
        default,
        rename = "instance-id",
        skip_serializing_if = "Option::is_none"
    )]
    pub instance_id: Option<u8>,
    /// Redistribute sources into OSPFv3 (only `"static"` is honoured by the
    /// daemon's OSPFv3 externals).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redistribute: Vec<String>,
    /// The external metric advertised for redistributed routes (default 20).
    #[serde(
        default,
        rename = "redistribute-metric",
        skip_serializing_if = "Option::is_none"
    )]
    pub redistribute_metric: Option<u32>,
    /// Run a BFD session to each Full neighbour for fast failure detection.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bfd: bool,
    /// Accept a neighbour whose interface MTU is larger than ours. The check
    /// (RFC 2328 §10.6) keeps such an adjacency from forming, because packets
    /// that do not fit would be lost.
    #[serde(
        default,
        rename = "mtu-ignore",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub mtu_ignore: bool,
}

/// RIP-family configuration shared by RIPv2, RIPng and Babel: which interfaces to
/// run on and what to redistribute. Some knobs only apply to a subset (Wren's
/// RIPng has no `bfd`/`vrf`; only Babel takes `network`/`router-id`) — the CLI
/// grammar restricts them accordingly, and emission only writes the fields the
/// target protocol accepts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rip {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redistribute: Vec<String>,
    #[serde(
        default,
        rename = "redistribute-metric",
        skip_serializing_if = "Option::is_none"
    )]
    pub redistribute_metric: Option<u32>,
    /// Networks originated beyond the connected ones (Babel only), as `addr/len`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network: Vec<String>,
    /// The Router-ID (Babel only), a dotted quad; defaults to `[protocols]
    /// router-id`.
    #[serde(default, rename = "router-id", skip_serializing_if = "Option::is_none")]
    pub router_id: Option<String>,
    /// Run BFD (RFC 5880) to each neighbour (RIP and Babel only).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bfd: bool,
    /// The VRF this instance runs in, a `[[protocols.vrf]]` name (RIP and Babel
    /// only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// Interfaces with a cost of their own (Babel only). Babel runs on them
    /// whether or not `interfaces` lists them, too.
    #[serde(default, rename = "interface", skip_serializing_if = "Vec::is_empty")]
    pub interface: Vec<BabelInterface>,
    /// The most neighbours Babel keeps, on all interfaces together, and the most
    /// routes, of all neighbours and of one (Babel only). The daemon ignores what
    /// goes beyond. Its defaults are 1024, 400000 and 100000.
    #[serde(
        default,
        rename = "max-neighbors",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_neighbors: Option<u32>,
    #[serde(
        default,
        rename = "max-routes",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_routes: Option<u32>,
    #[serde(
        default,
        rename = "max-routes-per-neighbor",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_routes_per_neighbor: Option<u32>,
}

impl Rip {
    /// The limits of Babel by name, each with its value if it is set.
    fn limits(&self) -> [(&'static str, Option<u32>); 3] {
        [
            ("max-neighbors", self.max_neighbors),
            ("max-routes", self.max_routes),
            ("max-routes-per-neighbor", self.max_routes_per_neighbor),
        ]
    }
}

/// One Babel interface with settings of its own (`[[protocols.babel.interface]]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BabelInterface {
    /// The interface name.
    pub name: String,
    /// What it costs to receive on this interface, 1 to 65534. The neighbours
    /// use it as the cost of the link towards this box. Wren's default is 256.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rxcost: Option<u16>,
}

/// IS-IS configuration: the interfaces, this router's identity (system-id / area)
/// and level, with optional network-type and redistribution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Isis {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
    /// The 6-byte IS-IS system id (`"0000.0000.0001"`).
    #[serde(default, rename = "system-id", skip_serializing_if = "Option::is_none")]
    pub system_id: Option<String>,
    /// The area address (`"49.0001"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub area: Option<String>,
    /// The IS-IS level: `"1"`, `"2"` or `"1-2"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
    /// This router's DIS-election priority (0–127). Defaults to 64.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u8>,
    /// The metric advertised for each interface's links. Defaults to 10.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<u32>,
    /// HelloInterval in seconds. Defaults to 10.
    #[serde(
        default,
        rename = "hello-interval",
        skip_serializing_if = "Option::is_none"
    )]
    pub hello_interval: Option<u64>,
    /// Network type: `"broadcast"` or `"point-to-point"`.
    #[serde(
        default,
        rename = "network-type",
        skip_serializing_if = "Option::is_none"
    )]
    pub network_type: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redistribute: Vec<String>,
    #[serde(
        default,
        rename = "redistribute-metric",
        skip_serializing_if = "Option::is_none"
    )]
    pub redistribute_metric: Option<u32>,
    /// Leak Level-2 prefixes down into this router's Level-1 area (RFC 5302).
    #[serde(
        default,
        rename = "l2-to-l1-leaking",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub l2_to_l1_leaking: bool,
    /// Run BFD (RFC 5880) to each neighbour with an up adjacency.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bfd: bool,
    /// The VRF this IS-IS instance runs in (a `[[protocols.vrf]]` name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// PDU authentication: `"text"` (cleartext password, ISO 10589 §9.8),
    /// `"hmac-md5"` (RFC 5304) or `"hmac-sha256"` (RFC 5310). IS-IS rides directly on
    /// the data link, so without this any on-link host can form an adjacency and
    /// inject LSPs. Unset ⇒ no authentication.
    #[serde(default, rename = "auth-type", skip_serializing_if = "Option::is_none")]
    pub auth_type: Option<String>,
    /// The shared secret: the password (`"text"`) or the HMAC key. Required when
    /// `auth-type` is set.
    #[serde(default, rename = "auth-key", skip_serializing_if = "Option::is_none")]
    pub auth_key: Option<String>,
    /// The Key ID advertised beside the digest (`"hmac-sha256"` only; RFC 5304 has
    /// none). Defaults to 1.
    #[serde(
        default,
        rename = "auth-key-id",
        skip_serializing_if = "Option::is_none"
    )]
    pub auth_key_id: Option<u16>,
}

/// Shortest Path Bridging (`[protocols.spb]`, IEEE 802.1aq / RFC 6329): SPBM
/// (MAC-in-MAC, 802.1ah) and SPBV (Q-in-Q, 802.1ad) on the bridge's
/// network-to-network ports.
///
/// The routing daemon runs it as its own level-1 IS-IS instance, separate from
/// `[protocols.isis]`: point-to-point adjacencies only, and a port is either an
/// SPB port or an IS-IS one, never both. What it computes is a forwarding
/// database (B-MAC/B-VID → port, per-I-SID multicast trees), which the daemon
/// streams to a data plane; nothing is programmed into the kernel. Every field
/// maps 1:1 onto the daemon's `[spb]` table; [`crate::spb`] checks it with the
/// daemon's own rules so a commit is refused here rather than at reload.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Spb {
    /// The bridge's nodal B-MAC, which is also its IS-IS System ID
    /// (`"0200.5e00.0001"` or `"02:00:5e:00:00:01"`). Unset ⇒ the first SPB
    /// interface's own address: its `mac` if set, else its `hw-id`.
    #[serde(default, rename = "system-id", skip_serializing_if = "Option::is_none")]
    pub system_id: Option<String>,
    /// The 16-bit bridge priority: the high half of the Bridge Identifier the
    /// ECT tie-breakers work on. A multiple of 4096. Defaults to 32768.
    #[serde(
        default,
        rename = "bridge-priority",
        skip_serializing_if = "Option::is_none"
    )]
    pub bridge_priority: Option<u16>,
    /// The 20-bit SPSourceID in this bridge's SPBM multicast addresses. Must be
    /// unique in the region. Defaults to the low 20 bits of the System ID.
    #[serde(
        default,
        rename = "sp-source-id",
        skip_serializing_if = "Option::is_none"
    )]
    pub sp_source_id: Option<AutoOr<u32>>,
    /// The IS-IS topology the instance runs in. Defaults to 0.
    #[serde(default, rename = "mt-id", skip_serializing_if = "Option::is_none")]
    pub mt_id: Option<u16>,
    /// The Configuration Name of the region's MST Configuration Identifier
    /// (IEEE 802.1Q §13.8), at most 32 bytes. The same on every bridge of the
    /// region. Unset ⇒ `"IEEE802.1 SPB Default"`.
    #[serde(default, rename = "mcid-name", skip_serializing_if = "Option::is_none")]
    pub mcid_name: Option<String>,
    /// The MCID's Revision Level, the same on every bridge. Defaults to 0.
    #[serde(
        default,
        rename = "mcid-revision",
        skip_serializing_if = "Option::is_none"
    )]
    pub mcid_revision: Option<u16>,
    /// A neighbour with another MCID: `"strict"` (the default) keeps the link
    /// out of SPB use, `"ignore"` does not compare (not conformant).
    #[serde(
        default,
        rename = "mcid-check",
        skip_serializing_if = "Option::is_none"
    )]
    pub mcid_check: Option<String>,
    /// The VIDs the region's SPVIDs are drawn from (`"101-199"`,
    /// `"101-105,3600-3999"`), the same on every bridge. Unset ⇒ 3600–3999
    /// less any configured VID when an SPBV Base VID is configured, else none.
    #[serde(
        default,
        rename = "spvid-pool",
        skip_serializing_if = "Option::is_none"
    )]
    pub spvid_pool: Option<String>,
    /// What waits for a neighbour to agree on a changed topology (IEEE 802.1Q
    /// §28.4.3): `"loop-free-both"` (the default), `"loop-free-mcast-only"` or
    /// `"off"`.
    #[serde(
        default,
        rename = "digest-convention",
        skip_serializing_if = "Option::is_none"
    )]
    pub digest_convention: Option<String>,
    /// The area address, in hex (`"00"`, `"49.0001"`). Defaults to `"00"`, the
    /// area a stand-alone SPB bridge uses (RFC 6329 §9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub area: Option<String>,
    /// Seconds between Hellos. Defaults to 10.
    #[serde(
        default,
        rename = "hello-interval",
        skip_serializing_if = "Option::is_none"
    )]
    pub hello_interval: Option<u16>,
    /// Hellos missed before an adjacency is dropped (2–100). Defaults to 3.
    #[serde(
        default,
        rename = "hello-multiplier",
        skip_serializing_if = "Option::is_none"
    )]
    pub hello_multiplier: Option<u16>,
    /// The most LSPs from other bridges the SPB database holds. Defaults to
    /// 4096.
    #[serde(default, rename = "max-lsps", skip_serializing_if = "Option::is_none")]
    pub max_lsps: Option<u32>,
    /// The data plane's unicast forwarding entries: SPBM B-MACs per B-VID plus
    /// SPBV customer MACs (1–1048576). Unset ⇒ the agent's 16384.
    #[serde(
        default,
        rename = "unicast-entries",
        skip_serializing_if = "Option::is_none"
    )]
    pub unicast_entries: Option<u32>,
    /// The data plane's multicast trees: one per source bridge and I-SID, plus
    /// SPBV group trees (1–1048576). Unset ⇒ the agent's 16384.
    #[serde(
        default,
        rename = "multicast-entries",
        skip_serializing_if = "Option::is_none"
    )]
    pub multicast_entries: Option<u32>,
    /// Customer MACs the data plane learns at this bridge (1–262144). Unset ⇒
    /// the agent's 8192.
    #[serde(
        default,
        rename = "learned-macs",
        skip_serializing_if = "Option::is_none"
    )]
    pub learned_macs: Option<u32>,
    /// PDU authentication, as for IS-IS: `"none"`, `"text"`, `"hmac-md5"`
    /// (RFC 5304) or `"hmac-sha256"` (RFC 5310). Unset ⇒ none.
    #[serde(default, rename = "auth-type", skip_serializing_if = "Option::is_none")]
    pub auth_type: Option<String>,
    /// The password or HMAC key. Required with any `auth-type` but `"none"`.
    #[serde(default, rename = "auth-key", skip_serializing_if = "Option::is_none")]
    pub auth_key: Option<String>,
    /// The Key ID sent with `"hmac-sha256"`. Defaults to 1.
    #[serde(
        default,
        rename = "auth-key-id",
        skip_serializing_if = "Option::is_none"
    )]
    pub auth_key_id: Option<u16>,
    /// The network-to-network ports SPB runs on, in order: the first one names
    /// the default System ID.
    #[serde(default, rename = "interface", skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<SpbInterface>,
    /// The B-VIDs (SPBM) and Base VIDs (SPBV).
    #[serde(default, rename = "bvid", skip_serializing_if = "Vec::is_empty")]
    pub bvids: Vec<SpbBvid>,
    /// SPBM services: I-SIDs, each on one B-VID.
    #[serde(default, rename = "service", skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<SpbService>,
    /// SPBV MAC addresses, each on one Base VID.
    #[serde(default, rename = "spbv-mac", skip_serializing_if = "Vec::is_empty")]
    pub spbv_macs: Vec<SpbvMac>,
}

impl Spb {
    /// Asked of the serializer, for the reason spelled out at
    /// [`Services::is_empty`].
    pub fn is_empty(&self) -> bool {
        toml::to_string(self).is_ok_and(|s| s.trim().is_empty())
    }
}

/// One SPB network-to-network port (`[[protocols.spb.interface]]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SpbInterface {
    /// The interface, a declared `[[interface]]`.
    pub name: String,
    /// The SPB link metric, 1–16777214. Defaults to 10.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<u32>,
    /// The 16-bit port identifier: four bits of priority, twelve of port number
    /// (non-zero, unique). Defaults to `0x8000` plus the port's position.
    #[serde(default, rename = "port-id", skip_serializing_if = "Option::is_none")]
    pub port_id: Option<u16>,
}

/// One SPB VID (`[[protocols.spb.bvid]]`): an SPBM B-VID or an SPBV Base VID.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SpbBvid {
    /// The VID, 1–4094.
    pub vid: u16,
    /// `"spbm"` or `"spbv"`. Required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// The ECT algorithm index 1–16 (`00-80-C2-01` … `00-80-C2-10`). Defaults
    /// to 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ect: Option<u8>,
    /// SPBV only, and required there: this bridge's SPVID for the Base VID, or
    /// `"auto"` to have the routing daemon allocate one from `spvid-pool`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spvid: Option<AutoOr<u16>>,
    /// SPBV only: the customer ports (or VLANs on them) whose frames enter
    /// this Base VID. Data plane only; the routing daemon never sees them.
    #[serde(default, rename = "attachment", skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<SpbAttachment>,
}

/// A number, or `"auto"` to have the routing daemon allocate one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoOr<T> {
    Auto,
    Value(T),
}

impl<T: std::fmt::Display> std::fmt::Display for AutoOr<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Value(v) => v.fmt(f),
        }
    }
}

impl<T: Serialize> Serialize for AutoOr<T> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::Auto => s.serialize_str("auto"),
            Self::Value(v) => v.serialize(s),
        }
    }
}

impl<'de, T: TryFrom<u64>> Deserialize<'de> for AutoOr<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Visit<T>(std::marker::PhantomData<T>);
        impl<T: TryFrom<u64>> serde::de::Visitor<'_> for Visit<T> {
            type Value = AutoOr<T>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a number or \"auto\"")
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<AutoOr<T>, E> {
                T::try_from(v).map(AutoOr::Value).map_err(|_| {
                    E::invalid_value(serde::de::Unexpected::Unsigned(v), &"a number in range")
                })
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<AutoOr<T>, E> {
                match u64::try_from(v) {
                    Ok(v) => self.visit_u64(v),
                    Err(_) => Err(E::invalid_value(
                        serde::de::Unexpected::Signed(v),
                        &"a number in range",
                    )),
                }
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<AutoOr<T>, E> {
                match v {
                    "auto" => Ok(AutoOr::Auto),
                    _ => Err(E::invalid_value(serde::de::Unexpected::Str(v), &self)),
                }
            }
        }
        d.deserialize_any(Visit(std::marker::PhantomData))
    }
}

/// Where a customer meets the bridge (`[[protocols.spb.service.attachment]]`,
/// `[[protocols.spb.bvid.attachment]]`): a port, or one VLAN on it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SpbAttachment {
    /// The customer port: a declared interface that is not an SPB port.
    pub interface: String,
    /// The customer VLAN on the port, 1–4094: its tagged frames join, and lose
    /// the tag. Absent (or 0): the port's frames no VLAN attachment claims (a
    /// service), or its untagged frames (an SPBV Base VID).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vid: Option<u16>,
}

/// One SPBM service (`[[protocols.spb.service]]`): an I-SID on a B-VID.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SpbService {
    /// The 24-bit I-SID.
    pub isid: u32,
    /// The SPBM B-VID the I-SID is carried on. Required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bvid: Option<u16>,
    /// T: this bridge transmits on the I-SID. Defaults to true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transmit: Option<bool>,
    /// R: this bridge receives on the I-SID. Defaults to true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receive: Option<bool>,
    /// The customer ports (or VLANs on them) carried in this I-SID. Data plane
    /// only; the routing daemon never sees them.
    #[serde(default, rename = "attachment", skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<SpbAttachment>,
}

/// One SPBV address (`[[protocols.spb.spbv-mac]]`): a group or unicast MAC on
/// a Base VID.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SpbvMac {
    /// The MAC address.
    pub mac: String,
    /// The SPBV Base VID it belongs to. Required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vid: Option<u16>,
    /// T: transmit allowed. Defaults to true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transmit: Option<bool>,
    /// R: receive allowed. Defaults to true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receive: Option<bool>,
}

/// A VRRP virtual router (RFC 5798) — first-hop redundancy / firewall HA: a
/// group of routers share a virtual IP, the highest-priority one owning it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Vrrp {
    /// A name addressing this virtual router in the CLI (tag-node); not passed to
    /// the daemon, which keys on `interface`+`vrid`.
    pub name: String,
    /// The interface the virtual router runs on.
    pub interface: String,
    /// The virtual router id (1–255), shared by every member of the group.
    pub vrid: u8,
    /// This router's priority (higher wins; 255 = address owner). Optional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u8>,
    /// Advertisement interval in milliseconds (rounded to centiseconds). Optional.
    #[serde(
        default,
        rename = "advert-interval",
        skip_serializing_if = "Option::is_none"
    )]
    pub advert_interval: Option<u32>,
    /// Whether to preempt a lower-priority master. Unset uses the daemon default
    /// (true).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preempt: Option<bool>,
    /// The prefix length to assign each virtual address with. Unset defaults per
    /// family at the daemon (24 for IPv4, 64 for IPv6).
    #[serde(
        default,
        rename = "prefix-length",
        skip_serializing_if = "Option::is_none"
    )]
    pub prefix_length: Option<u8>,
    /// Interfaces to track: if any is down, effective priority drops by
    /// `priority-decrement`, letting a peer with healthy uplinks take over.
    #[serde(
        default,
        rename = "track-interface",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub track_interfaces: Vec<String>,
    /// How much to subtract from `priority` while a tracked interface is down.
    #[serde(
        default,
        rename = "priority-decrement",
        skip_serializing_if = "Option::is_none"
    )]
    pub priority_decrement: Option<u8>,
    /// The virtual IP address(es) the group presents as the gateway.
    #[serde(
        rename = "virtual-address",
        skip_serializing_if = "Vec::is_empty",
        default
    )]
    pub virtual_address: Vec<String>,
    /// The interface the virtual address(es) live on, when that is *not* the
    /// interface the advertisements go out of.
    ///
    /// A firewall with many tagged segments runs one election over the link it
    /// shares with its peer and holds addresses on the segments it serves.
    /// Without this every segment needs a virtual router and a vrid of its own,
    /// which is a lot of protocol for one question — who is master — that has
    /// the same answer everywhere.
    #[serde(
        default,
        rename = "address-interface",
        skip_serializing_if = "Option::is_none"
    )]
    pub address_interface: Option<String>,
}

/// A static route: `prefix` reached `via` a gateway and/or out `dev` an
/// interface, with an optional `metric`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticRoute {
    /// Destination network in CIDR form (`"0.0.0.0/0"`, `"10.20.0.0/16"`).
    pub prefix: String,
    /// Next-hop gateway address. At least one of `via` / `dev` is required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// Outgoing interface for an on-link route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dev: Option<String>,
    /// Route metric (lower wins). Optional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<u32>,
    /// The VRF this route belongs to (a `[[protocols.vrf]]` name). Unset means the
    /// default VRF (main table).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// Discard what matches instead of forwarding it. Takes no `via`/`dev` —
    /// having nowhere to send is the point. Two uses: null-routing a prefix, and
    /// holding a BGP summary up so it is announced whether or not anything
    /// inside it is currently reachable.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub blackhole: bool,
    /// Administrative distance, lower wins. Unset ⇒ the protocol's own.
    ///
    /// This is what makes a static route *float*: give it a distance worse than
    /// the protocol you expect to learn the prefix from, and it sits unused
    /// until that protocol stops offering it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distance: Option<u32>,
}

/// BGP-4 configuration: the local AS, an optional router-id, originated
/// networks, redistribution, policy knobs and the peer list. The full surface
/// maps 1:1 onto the Wren daemon's `[bgp]` block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bgp {
    /// The local autonomous system number (32-bit / 4-octet ASN).
    #[serde(rename = "local-as")]
    pub local_as: u32,
    /// BGP router-id; falls back to `[protocols] router-id` when unset.
    #[serde(default, rename = "router-id", skip_serializing_if = "Option::is_none")]
    pub router_id: Option<String>,
    /// The Hold Time proposed in OPEN, in seconds (default 180 at the daemon).
    #[serde(default, rename = "hold-time", skip_serializing_if = "Option::is_none")]
    pub hold_time: Option<u16>,
    /// Prefixes originated into BGP (advertised to peers).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network: Vec<String>,
    /// Route sources redistributed into BGP (`"static"`, `"connected"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redistribute: Vec<String>,
    /// Enforce the FlowSpec rules learned from peers in the data plane (roadmap
    /// A3). Off by default, and deliberately: it means letting a BGP peer drop
    /// traffic on this box, which is a decision an operator makes rather than
    /// one they discover. Negotiating the address family (per neighbour) only
    /// *learns* the rules — this is what acts on them.
    #[serde(
        default,
        rename = "flowspec-enforce",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub flowspec_enforce: bool,
    /// The broadest prefix an advertised FlowSpec rule may carry; anything
    /// broader is refused and named in the log. Unset ⇒ /8, which stops a peer
    /// having a bad day from taking the site off the air with one `0.0.0.0/0`.
    #[serde(
        default,
        rename = "flowspec-min-prefix",
        skip_serializing_if = "Option::is_none"
    )]
    pub flowspec_min_prefix: Option<u8>,
    /// The route reflector CLUSTER_ID (dotted quad); defaults to the router-id.
    #[serde(
        default,
        rename = "cluster-id",
        skip_serializing_if = "Option::is_none"
    )]
    pub cluster_id: Option<String>,
    /// The Confederation Identifier (RFC 5065) — the AS shown to true external
    /// peers. When set, `local-as` is this router's Member-AS.
    #[serde(
        default,
        rename = "confederation-id",
        skip_serializing_if = "Option::is_none"
    )]
    pub confederation_id: Option<u32>,
    /// The Member-AS numbers of the other sub-ASes in this confederation.
    #[serde(
        default,
        rename = "confederation-members",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub confederation_members: Vec<u32>,
    /// COMMUNITIES (RFC 1997) attached to every originated route.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub community: Vec<String>,
    /// LARGE_COMMUNITY (RFC 8092) tags attached to every originated route.
    #[serde(
        default,
        rename = "large-community",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub large_community: Vec<String>,
    /// EXTENDED_COMMUNITIES (RFC 4360) attached to every originated route.
    #[serde(
        default,
        rename = "ext-community",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub ext_community: Vec<String>,
    /// The maximum number of equal-cost paths to install as ECMP (BGP multipath).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multipath: Option<usize>,
    /// Address aggregates (RFC 4271 §9.2.2.2): a covering prefix advertised when
    /// a more-specific route falls inside it.
    #[serde(default, rename = "aggregate", skip_serializing_if = "Vec::is_empty")]
    pub aggregate: Vec<BgpAggregate>,
    /// Static RPKI ROAs (RFC 6811) to validate received route origins against.
    #[serde(default, rename = "roa", skip_serializing_if = "Vec::is_empty")]
    pub roa: Vec<BgpRoa>,
    /// An RTR (RFC 8210) validating cache to fetch ROAs from live.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtr: Option<BgpRtr>,
    /// Reject any received route RPKI origin validation classifies as Invalid.
    #[serde(
        default,
        rename = "rpki-reject-invalid",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub rpki_reject_invalid: bool,
    /// RFC 8212 strict default-deny for eBGP: require an explicit policy on every
    /// eBGP peer before it exchanges transit routes.
    #[serde(
        default,
        rename = "ebgp-require-policy",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub ebgp_require_policy: bool,
    /// Whether the session with a directly connected eBGP neighbour ends as soon
    /// as its link goes down. It does unless this is `false`; it then waits for
    /// the hold time or BFD.
    #[serde(
        default,
        rename = "fast-external-failover",
        skip_serializing_if = "Option::is_none"
    )]
    pub fast_external_failover: Option<bool>,
    /// The VRF this BGP instance runs in (a `[[protocols.vrf]]` name). Unset runs
    /// BGP in the default VRF (main table).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// BGP peers.
    #[serde(default, rename = "neighbor", skip_serializing_if = "Vec::is_empty")]
    pub neighbors: Vec<BgpNeighbor>,
}

/// One BGP address aggregate (`[[protocols.bgp.aggregate]]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BgpAggregate {
    /// The covering prefix to advertise, as `addr/len`.
    pub prefix: String,
    /// Suppress the contributing more-specifics, advertising only the aggregate.
    #[serde(
        default,
        rename = "summary-only",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub summary_only: bool,
}

/// One static RPKI ROA (`[[protocols.bgp.roa]]`, RFC 6811).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BgpRoa {
    /// The authorised prefix, as `addr/len`.
    pub prefix: String,
    /// The longest prefix length the origin may announce within `prefix`.
    #[serde(
        default,
        rename = "max-length",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_length: Option<u8>,
    /// The Autonomous System authorised to originate it.
    #[serde(rename = "origin-as")]
    pub origin_as: u32,
}

/// An RTR validating cache to fetch RPKI ROAs from (`[protocols.bgp.rtr]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BgpRtr {
    /// The cache's `host:port` (the RTR port is conventionally 3323).
    pub server: String,
    /// The refresh interval in seconds; unset uses the cache's advertised value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh: Option<u32>,
}

/// A BGP peer: its address, remote AS and the full per-neighbor policy surface.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BgpNeighbor {
    /// Peer IP address.
    pub address: String,
    /// The peer's autonomous system number.
    #[serde(rename = "remote-as")]
    pub remote_as: u32,
    /// Wait for the peer to connect rather than initiating the TCP connection.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub passive: bool,
    /// This iBGP peer is a route-reflector client (RFC 4456).
    #[serde(
        default,
        rename = "route-reflector-client",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub route_reflector_client: bool,
    /// GTSM (RFC 5082) maximum number of hops to the peer (1 for a directly
    /// connected eBGP neighbour). Unset disables GTSM.
    #[serde(
        default,
        rename = "ttl-security",
        skip_serializing_if = "Option::is_none"
    )]
    pub ttl_security: Option<u8>,
    /// A TCP-MD5 signature password (RFC 2385). Mutually exclusive with `ao-key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// A TCP-AO master key (RFC 5925). Mutually exclusive with `password`.
    #[serde(default, rename = "ao-key", skip_serializing_if = "Option::is_none")]
    pub ao_key: Option<String>,
    /// The TCP-AO key id (SendID/RecvID), default 100. Ignored without `ao-key`.
    #[serde(default, rename = "ao-key-id", skip_serializing_if = "Option::is_none")]
    pub ao_key_id: Option<u8>,
    /// The maximum number of prefixes to accept from this peer (RFC 4486 §4).
    #[serde(
        default,
        rename = "max-prefix",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_prefix: Option<u32>,
    /// Advertise a default route (`0.0.0.0/0`) to this peer unconditionally.
    #[serde(
        default,
        rename = "default-originate",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub default_originate: bool,
    /// Negotiate ADD-PATH (RFC 7911) with this neighbour for IPv4 unicast.
    #[serde(
        default,
        rename = "add-path",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub add_path: bool,
    /// Negotiate Extended Next Hop Encoding (RFC 5549 / RFC 8950).
    #[serde(
        default,
        rename = "extended-nexthop",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub extended_nexthop: bool,
    /// Negotiate the EVPN address family (RFC 7432) with this neighbour.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub evpn: bool,
    /// Negotiate the FlowSpec address family (RFC 8955) with this neighbour.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub flowspec: bool,
    /// Negotiate the SR Policy address family (RFC 9256) with this neighbour.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub srpolicy: bool,
    /// Negotiate the BGP-LS address family (RFC 7752) with this neighbour.
    #[serde(
        default,
        rename = "link-state",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub link_state: bool,
    /// Inbound route policy: the name of a `[[policy.route-map]]` (import).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub import: Option<String>,
    /// Outbound route policy: the name of a `[[policy.route-map]]` (export).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export: Option<String>,
    /// This speaker's BGP Role toward this neighbour (RFC 9234): `provider`,
    /// `customer`, `peer`, `rs-server` or `rs-client`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Run a BFD (RFC 5880) session to this neighbour for fast failure detection.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bfd: bool,
    /// Per-neighbour BFD authentication type: `simple`, `keyed-md5`,
    /// `meticulous-md5`, `keyed-sha1` or `meticulous-sha1`.
    #[serde(
        default,
        rename = "bfd-auth-type",
        skip_serializing_if = "Option::is_none"
    )]
    pub bfd_auth_type: Option<String>,
    /// The wire key id for this neighbour's BFD authentication (default 1).
    #[serde(
        default,
        rename = "bfd-auth-key-id",
        skip_serializing_if = "Option::is_none"
    )]
    pub bfd_auth_key_id: Option<u8>,
    /// The shared secret for this neighbour's BFD authentication.
    #[serde(
        default,
        rename = "bfd-auth-key",
        skip_serializing_if = "Option::is_none"
    )]
    pub bfd_auth_key: Option<String>,
    /// Whether BFD with this neighbour is multihop (RFC 5883, UDP 4784) or
    /// single-hop (UDP 3784). Unset, the routing daemon decides: multihop for
    /// iBGP, `ebgp-multihop` and `ttl-security` above 1, unless the neighbour
    /// is on a connected network.
    #[serde(
        default,
        rename = "bfd-multihop",
        skip_serializing_if = "Option::is_none"
    )]
    pub bfd_multihop: Option<bool>,
    /// The least TTL a multihop BFD packet of this neighbour may arrive with.
    /// Unset, `ttl-security` decides, else any TTL will do.
    #[serde(
        default,
        rename = "bfd-min-ttl",
        skip_serializing_if = "Option::is_none"
    )]
    pub bfd_min_ttl: Option<u8>,
    /// Override this speaker's AS for THIS session only (like IOS/FRR
    /// `neighbor X local-as`): sent as My-AS in the OPEN, used for eBGP/iBGP
    /// classification and prepended on eBGP export toward this peer.
    #[serde(default, rename = "local-as", skip_serializing_if = "Option::is_none")]
    pub local_as: Option<u32>,
    /// Bind the outgoing session to this source address (must match the
    /// neighbour's address family).
    #[serde(
        default,
        rename = "update-source",
        skip_serializing_if = "Option::is_none"
    )]
    pub update_source: Option<String>,
    /// Session TTL for a non-directly-connected eBGP peer (1-255). Mutually
    /// exclusive with `ttl-security` (GTSM).
    #[serde(
        default,
        rename = "ebgp-multihop",
        skip_serializing_if = "Option::is_none"
    )]
    pub ebgp_multihop: Option<u8>,
    /// Free-form label for this neighbour, shown in `show bgp neighbors`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Administratively shut the session down: never dial, refuse inbound.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shutdown: bool,
    /// Per-session hold-time proposed in the OPEN (seconds); the negotiated
    /// value is the minimum of both sides.
    #[serde(default, rename = "hold-time", skip_serializing_if = "Option::is_none")]
    pub hold_time: Option<u16>,
}

/// A named route filter (`[[protocols.filter]]`): an ordered list of rules plus
/// a default action, referenced by name from a neighbour's `import` / `export`.
/// Maps onto Wren's top-level `[[filter]]` block.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Filter {
    /// The filter's name, referenced from a neighbour's import/export.
    pub name: String,
    /// The action when no rule matches: `"accept"` (default) or `"reject"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    /// The rules, evaluated in order (first match wins).
    #[serde(default, rename = "rule", skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<FilterRule>,
}

/// One rule of a [`Filter`] (`[[protocols.filter.rule]]`). Conditions present are
/// ANDed; `set-*`/`add-*` modify a matching route before `action` is taken.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FilterRule {
    /// The rule sequence number (VyOS `rule <N>`): rules are evaluated in
    /// ascending `seq` order, first match wins. Defaults to 0 for a legacy rule
    /// with no explicit number (they keep their file order among equal seqs).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub seq: u32,
    /// Match a named `[[policy.prefix-list]]` (its patterns are ORed into this
    /// rule's prefix match at compile). The VyOS `match prefix-list` clause.
    #[serde(
        default,
        rename = "match-prefix-list",
        skip_serializing_if = "Option::is_none"
    )]
    pub match_prefix_list: Option<String>,
    /// Inline prefix patterns (any-match), e.g. `["10.0.0.0/8+"]`. ORed with the
    /// `match-prefix-list` patterns.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefix: Vec<String>,
    /// Match this protocol name (`connected`/`static`/`bgp`/…).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// The route's metric must be ≤ this.
    #[serde(default, rename = "metric-le", skip_serializing_if = "Option::is_none")]
    pub metric_le: Option<u32>,
    /// The route's metric must be ≥ this.
    #[serde(default, rename = "metric-ge", skip_serializing_if = "Option::is_none")]
    pub metric_ge: Option<u32>,
    /// Set the matching route's metric to this.
    #[serde(
        default,
        rename = "set-metric",
        skip_serializing_if = "Option::is_none"
    )]
    pub set_metric: Option<u32>,
    /// Add this signed delta to the matching route's metric.
    #[serde(
        default,
        rename = "add-metric",
        skip_serializing_if = "Option::is_none"
    )]
    pub add_metric: Option<i64>,
    /// Send the matching route via this address instead of wherever it said.
    ///
    /// Replaces the route's whole next-hop set, so a multipath route collapses
    /// to this one gateway — which is what naming a single next hop means.
    /// Either family: an IPv4 route via an IPv6 next hop is RFC 5549.
    #[serde(
        default,
        rename = "set-next-hop",
        skip_serializing_if = "Option::is_none"
    )]
    pub set_next_hop: Option<String>,
    /// Set the matching route's administrative preference to this.
    #[serde(
        default,
        rename = "set-preference",
        skip_serializing_if = "Option::is_none"
    )]
    pub set_preference: Option<u32>,
    /// Replace the matching route's communities with these.
    #[serde(
        default,
        rename = "set-community",
        skip_serializing_if = "Option::is_none"
    )]
    pub set_community: Option<Vec<String>>,
    /// Append these communities to the matching route.
    #[serde(
        default,
        rename = "add-community",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub add_community: Vec<String>,
    /// Replace the matching route's large communities with these.
    #[serde(
        default,
        rename = "set-large-community",
        skip_serializing_if = "Option::is_none"
    )]
    pub set_large_community: Option<Vec<String>>,
    /// Append these large communities to the matching route.
    #[serde(
        default,
        rename = "add-large-community",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub add_large_community: Vec<String>,
    /// Replace the matching route's extended communities with these.
    #[serde(
        default,
        rename = "set-ext-community",
        skip_serializing_if = "Option::is_none"
    )]
    pub set_ext_community: Option<Vec<String>>,
    /// Append these extended communities to the matching route.
    #[serde(
        default,
        rename = "add-ext-community",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub add_ext_community: Vec<String>,
    /// Whether a matching route is `"accept"`ed (VyOS `permit`) or `"reject"`ed
    /// (VyOS `deny`). The CLI spells these `permit`/`deny`; both spellings parse.
    pub action: String,
}

/// serde `skip_serializing_if` helper: true when a `u32` is its default (0), so
/// an unnumbered rule's `seq` is omitted from the saved config.
fn is_zero_u32(n: &u32) -> bool {
    *n == 0
}

/// The routing-policy toolbox (`[policy]`, VyOS-style): named prefix-lists and
/// route-maps, grouped under one node. Route-maps are referenced by name from a
/// BGP neighbour's `import`/`export`, a VRF's `import`/`export`, and the
/// per-protocol `[protocols.import]`/`[protocols.export]` redistribution maps —
/// the route-map decides which routes pass and how their attributes are set;
/// prefix-lists are reusable match helpers a route-map rule names via
/// `match prefix-list`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Policy {
    /// Named prefix-lists (`[[policy.prefix-list]]`) — reusable sets of prefix
    /// ranges a route-map rule matches with `match prefix-list <name>`.
    #[serde(default, rename = "prefix-list", skip_serializing_if = "Vec::is_empty")]
    pub prefix_lists: Vec<PrefixList>,
    /// Named route-maps (`[[policy.route-map]]`) — ordered match/set rules with a
    /// default action, compiled to Wren's top-level `[[filter]]`.
    #[serde(default, rename = "route-map", skip_serializing_if = "Vec::is_empty")]
    pub route_maps: Vec<Filter>,
    /// Policy-based routing (`[[policy.route]]`): send traffic by where it came
    /// from rather than where it is going.
    #[serde(default, rename = "route", skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<PolicyRoute>,
}

impl Policy {
    /// True when no policy object is configured — lets `[policy]` be omitted.
    pub fn is_empty(&self) -> bool {
        self.prefix_lists.is_empty() && self.route_maps.is_empty() && self.routes.is_empty()
    }
}

/// One policy-routing rule (`[[policy.route]]`).
///
/// Ordinary routing asks one question: where is this going? A policy route asks
/// the others — where did it come from, over which link, to which port — and
/// sends the answer to a different routing table. That is what makes a guest
/// network leave by the cheap uplink while everything else takes the good one,
/// and it is the piece multi-WAN needs to be more than failover.
///
/// Rendered as a kernel routing-policy rule (`ip rule`). The appliance owns the
/// priority band 10000-19999 and reconciles only that band, so a rule somebody
/// else put in the table is left alone.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PolicyRoute {
    /// A name for the rule, so it can be talked about and edited.
    pub name: String,
    /// Where the traffic has to come from (host or CIDR, either family).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Where it has to be going.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    /// The interface it arrived on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// `tcp` or `udp` — needed before a port can be matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto: Option<String>,
    /// Source port, or a `low-high` range.
    #[serde(
        default,
        rename = "source-port",
        skip_serializing_if = "Option::is_none"
    )]
    pub source_port: Option<String>,
    /// Destination port, or a `low-high` range.
    #[serde(
        default,
        rename = "destination-port",
        skip_serializing_if = "Option::is_none"
    )]
    pub destination_port: Option<String>,
    /// The routing table to consult for traffic that matches. Required — a rule
    /// that does not redirect anywhere is not a policy route.
    pub table: u32,
    /// Where this rule sits among the others (lower is consulted first). Unset ⇒
    /// assigned in declaration order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u32>,
    /// Off without being deleted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
}

/// A named prefix-list (`[[policy.prefix-list]]`): an ordered set of prefix
/// ranges. Each entry is a prefix plus optional `ge`/`le` bounds on the match
/// length (VyOS semantics). At compile each entry becomes one Wren prefix
/// pattern (`p/len`, `p/len{ge,le}`), ORed into any route-map rule that names
/// this list. Entries are permit-only (a deny is expressed by a route-map rule
/// `action deny`, not inside the list).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PrefixList {
    /// The list name, referenced by a route-map rule's `match prefix-list`.
    pub name: String,
    /// The entries, keyed and ordered by `seq` (VyOS-style rule numbers).
    #[serde(default, rename = "rule", skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<PrefixEntry>,
}

/// One entry of a [`PrefixList`] (`[[policy.prefix-list.rule]]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PrefixEntry {
    /// The rule sequence number (ordering; VyOS-style).
    pub seq: u32,
    /// The base prefix, `addr/len`.
    pub prefix: String,
    /// Match prefixes at least this long (VyOS `ge`). Unset ⇒ the prefix's own
    /// length.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ge: Option<u8>,
    /// Match prefixes at most this long (VyOS `le`). Unset ⇒ the address
    /// family's max (32 / 128).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub le: Option<u8>,
}

/// BFD (RFC 5880) global timing / authentication defaults (`[protocols.bfd]`).
/// Shared by every BFD session a protocol starts. Maps onto Wren's `[bfd]`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Bfd {
    /// Desired Min TX Interval in milliseconds (default 300).
    #[serde(default, rename = "min-tx", skip_serializing_if = "Option::is_none")]
    pub min_tx: Option<u32>,
    /// Required Min RX Interval in milliseconds (default 300).
    #[serde(default, rename = "min-rx", skip_serializing_if = "Option::is_none")]
    pub min_rx: Option<u32>,
    /// Detect Mult — the session fails after this many missed intervals (default 3).
    #[serde(
        default,
        rename = "detect-mult",
        skip_serializing_if = "Option::is_none"
    )]
    pub detect_mult: Option<u8>,
    /// Authentication type: `simple`, `keyed-md5`, `meticulous-md5`, `keyed-sha1`
    /// or `meticulous-sha1`. Unset runs sessions without authentication.
    #[serde(default, rename = "auth-type", skip_serializing_if = "Option::is_none")]
    pub auth_type: Option<String>,
    /// The authentication key id advertised on the wire (0–255, default 1).
    #[serde(
        default,
        rename = "auth-key-id",
        skip_serializing_if = "Option::is_none"
    )]
    pub auth_key_id: Option<u8>,
    /// The shared secret. Required when `auth-type` is set.
    #[serde(default, rename = "auth-key", skip_serializing_if = "Option::is_none")]
    pub auth_key: Option<String>,
    /// Enable the Echo function on every IPv4 session. Defaults to false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub echo: bool,
    /// The interval between transmitted Echo packets, in milliseconds (default 100).
    #[serde(
        default,
        rename = "echo-interval",
        skip_serializing_if = "Option::is_none"
    )]
    pub echo_interval: Option<u32>,
    /// The timing of multihop sessions, which the values above are not for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multihop: Option<BfdMultihop>,
}

/// The timing of multihop BFD sessions (RFC 5883), `[protocols.bfd.multihop]`.
/// Slower than single-hop by default, so that an IGP on the way can find
/// another path first.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BfdMultihop {
    /// Desired Min TX Interval in milliseconds (default 1000).
    #[serde(default, rename = "min-tx", skip_serializing_if = "Option::is_none")]
    pub min_tx: Option<u32>,
    /// Required Min RX Interval in milliseconds (default 1000).
    #[serde(default, rename = "min-rx", skip_serializing_if = "Option::is_none")]
    pub min_rx: Option<u32>,
    /// Detect Mult — the session fails after this many missed intervals (default 3).
    #[serde(
        default,
        rename = "detect-mult",
        skip_serializing_if = "Option::is_none"
    )]
    pub detect_mult: Option<u8>,
}

/// Multicast (`[protocols.multicast]`): the IGMP/MLD querier (RFC 3376) and the
/// RFC 4605 proxy. Maps onto Wren's `[multicast]` block.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Multicast {
    /// Whether multicast (IGMP/MLD) is enabled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enabled: bool,
    /// Run the IGMP querier/proxy (IPv4). Defaults to true at the daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub igmp: Option<bool>,
    /// Run the MLDv2 querier/proxy (IPv6). Defaults to false at the daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mld: Option<bool>,
    /// IGMP version to speak by default (2 or 3). Defaults to 3.
    #[serde(
        default,
        rename = "igmp-version",
        skip_serializing_if = "Option::is_none"
    )]
    pub igmp_version: Option<u8>,
    /// The Robustness Variable (QRV). Defaults to 2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub robustness: Option<u8>,
    /// The Query Interval in seconds. Defaults to 125.
    #[serde(
        default,
        rename = "query-interval",
        skip_serializing_if = "Option::is_none"
    )]
    pub query_interval: Option<u32>,
    /// The Query Response Interval (max response time) in seconds. Defaults to 10.
    #[serde(
        default,
        rename = "query-response-interval",
        skip_serializing_if = "Option::is_none"
    )]
    pub query_response_interval: Option<u32>,
    /// The interfaces multicast runs on, each with a role.
    /// PIM-SM (`[protocols.multicast.pim]`): routing multicast *between*
    /// segments, where the querier and the RFC 4605 proxy only carry it within
    /// one. A proxy has a single upstream and forwards whatever was asked for; a
    /// router picks a path per group and can have several neighbours.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pim: Option<Pim>,
    #[serde(default, rename = "interface", skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<MulticastInterface>,
}

/// PIM-SM (`[protocols.multicast.pim]`, RFC 7761 sparse mode) with a statically
/// configured Rendezvous Point.
///
/// Sparse mode with a static RP is the shape a firewall actually deploys: the
/// alternatives (bootstrap-router election, Auto-RP) exist to distribute the RP
/// address to routers that were not configured with it, which is not a problem
/// an appliance with one configuration file has.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Pim {
    /// Run PIM-SM.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enabled: bool,
    /// The Rendezvous Point: the root of the shared tree, and where a receiver's
    /// join is sent before anybody knows who the source is. Required when
    /// enabled — sparse mode has no meaning without one.
    #[serde(
        default,
        rename = "rp-address",
        skip_serializing_if = "Option::is_none"
    )]
    pub rp_address: Option<String>,
    /// The interfaces PIM speaks on. Each must also be a multicast interface:
    /// PIM decides where a group goes, and IGMP is what tells it somebody on
    /// this segment wants it.
    #[serde(default, rename = "interface", skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
    /// Seconds between Hellos (RFC 7761 §4.11). Default 30.
    #[serde(
        default,
        rename = "hello-interval",
        skip_serializing_if = "Option::is_none"
    )]
    pub hello_interval: Option<u16>,
    /// Switch a group from the shared tree to the source's own tree once it
    /// exceeds this many kbit/s. `0` switches on the first packet; unset keeps
    /// the shared tree, which is the conservative choice and the one that keeps
    /// state small.
    #[serde(
        default,
        rename = "spt-threshold",
        skip_serializing_if = "Option::is_none"
    )]
    pub spt_threshold: Option<u32>,
}

/// One `[[protocols.multicast.interface]]`: an interface and the role it plays.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MulticastInterface {
    /// The interface name.
    pub name: String,
    /// The role: `querier`, `upstream` (proxy upstream) or `downstream` (proxy
    /// downstream). Defaults to `querier`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// IGMP version for this interface (2 or 3), overriding the section default.
    #[serde(
        default,
        rename = "igmp-version",
        skip_serializing_if = "Option::is_none"
    )]
    pub igmp_version: Option<u8>,
}

/// A VRF instance (`[[protocols.vrf]]`): a named, isolated routing table. Maps
/// onto Wren's `[[vrf]]` block.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VrfDef {
    /// The VRF's name, referenced by static routes and per-protocol `vrf` fields.
    pub name: String,
    /// The kernel routing table id this VRF programs its routes into.
    pub table: u32,
    /// The VRF's Route Distinguisher (RFC 4364, e.g. `"65000:1"`). Optional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rd: Option<String>,
    /// Interfaces bound to this VRF.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
    /// A named route filter applied to routes entering this VRF.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub import: Option<String>,
    /// A named route filter applied to routes leaving this VRF to the kernel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export: Option<String>,
}

/// Export redistribution filters (`[protocols.export]`): which named filter gates
/// routes leaving the RIB to each consumer. Maps onto Wren's `[export]`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Export {
    /// Filter applied to best-path routes before the kernel forwarding table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel: Option<String>,
    /// Filter applied to best-path routes before redistribution into BGP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bgp: Option<String>,
    /// Filter applied to best-path routes before redistribution into OSPF.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ospf: Option<String>,
    /// Filter applied to best-path routes before redistribution into RIP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rip: Option<String>,
    /// Filter applied to best-path routes before redistribution into RIPng.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ripng: Option<String>,
    /// Filter applied to best-path routes before redistribution into Babel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub babel: Option<String>,
    /// Filter applied to best-path routes before redistribution into IS-IS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isis: Option<String>,
}

/// NAT — Network Address Translation. Kept separate from [`Firewall`] because it
/// *rewrites* addresses rather than *filtering* packets — a different thing that
/// happens at a different stage. Split into source NAT (`[[nat.source]]`,
/// masquerade) and destination NAT (`[[nat.destination]]`, port-forward),
/// mirroring the VyOS `nat source` / `nat destination` model.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Nat {
    /// Source NAT: masquerade traffic egressing a zone to that zone's egress IP
    /// (the classic WAN uplink). Enforced in the data plane (Phase 4b).
    #[serde(default, rename = "source", skip_serializing_if = "Vec::is_empty")]
    pub source: Vec<NatSource>,
    /// Destination NAT: inbound port-forwards.
    #[serde(default, rename = "destination", skip_serializing_if = "Vec::is_empty")]
    pub destination: Vec<NatDestination>,
    /// NAT64 (roadmap C10): stateful IPv6→IPv4 translation for an IPv6-only client
    /// network reaching the IPv4 internet, plus optional DNS64 AAAA synthesis.
    /// Omitted from saved configs when unconfigured.
    #[serde(default, skip_serializing_if = "Nat64::is_empty")]
    pub nat64: Nat64,
    /// NPTv6 (roadmap C16, RFC 6296): stateless IPv6 prefix translation between an
    /// internal and an external (provider-delegated) prefix. Checksum-neutral, no
    /// per-flow state.
    #[serde(default, rename = "npt66", skip_serializing_if = "Vec::is_empty")]
    pub npt66: Vec<NatNpt66>,
}

impl Nat {
    /// True when no NAT is configured — lets `[nat]` be omitted from a saved
    /// config that never set any.
    pub fn is_empty(&self) -> bool {
        self.source.is_empty()
            && self.destination.is_empty()
            && self.nat64.is_empty()
            && self.npt66.is_empty()
    }
}

/// A NPTv6 (RFC 6296) prefix-translation rule: on the boundary `interface`, an
/// internal IPv6 source leaving is rewritten to the external prefix, and an
/// external destination arriving is rewritten back — stateless, checksum-neutral.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatNpt66 {
    pub name: String,
    /// A free-text label, shown in `show`. Purely documentary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The boundary (WAN) interface this translation is applied on.
    pub interface: String,
    /// Internal IPv6 prefix, e.g. `"fd00:1::/48"`.
    pub internal: String,
    /// External (provider-delegated) IPv6 prefix, e.g. `"2001:db8:1::/48"`.
    pub external: String,
}

/// The well-known NAT64 prefix (RFC 6052 §2.1 / RFC 6146) — the default when the
/// operator names no explicit prefix. Always a `/96`.
pub const NAT64_WELL_KNOWN_PREFIX: &str = "64:ff9b::/96";

/// A source-NAT (masquerade) rule: SNAT all traffic egressing `zone` to that
/// zone's egress address. The classic WAN masquerade.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatSource {
    /// Static SNAT address; absent uses the egress interface address. Return
    /// traffic to this address must be routed to the appliance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    pub name: String,
    /// A free-text label, shown in `show`. Purely documentary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Administratively disable this masquerade rule: the compiler drops it (the
    /// zone's interfaces are not marked `masquerade`). Off by default.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
    /// The egress (WAN) zone whose outbound traffic is masqueraded — must be
    /// backed by an interface.
    pub zone: String,
    /// Deterministic CGNAT (roadmap C16): ports per internal address. Set together
    /// with `cgnat-base-port` to give every internal address a **fixed block** of
    /// WAN ports, so a WAN port attributes to a subscriber by arithmetic rather
    /// than by logging every translation. Unset ⇒ ordinary masquerade.
    #[serde(
        default,
        rename = "cgnat-block-size",
        skip_serializing_if = "Option::is_none"
    )]
    pub cgnat_block_size: Option<u16>,
    /// The first WAN port CGNAT may hand out. Defaults to 32768 (the ephemeral
    /// range) when a block size is set, leaving the well-known and registered
    /// ports alone.
    #[serde(
        default,
        rename = "cgnat-base-port",
        skip_serializing_if = "Option::is_none"
    )]
    pub cgnat_base_port: Option<u16>,
}

/// A destination-NAT (port-forward) rule: traffic hitting `zone`'s public
/// address on `proto`/`port` is rewritten to the internal host `to` (`"ip"` or
/// `"ip:port"`). The reply is SNAT'd back automatically and the firewall is
/// opened for it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatDestination {
    pub name: String,
    /// A free-text label, shown in `show`. Purely documentary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Administratively disable this port-forward: the compiler drops it (no
    /// `[[port_forward]]` emitted). Off by default.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
    /// The ingress zone (the public side) — must be backed by an interface.
    pub zone: String,
    pub proto: Proto,
    /// Public destination port matched inbound.
    pub port: u16,
    /// Internal target, `"10.0.0.10"` or `"10.0.0.10:8443"`.
    pub to: String,
    /// Hairpin NAT (NAT reflection): also let internal clients reach this service
    /// via the box's public address. The compiler emits an extra reflection entry
    /// per other zone (matched on the public IP, source-NAT'd to the box's address
    /// on the client's segment) so the internal server's reply routes back through
    /// the box. Requires the ingress zone to have a static address. Off by default.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hairpin: bool,
}

/// A load-balanced virtual service (roadmap C22): traffic reaching `vip` on
/// `proto`/`port` from `zone` is spread across `backends`, each connection pinned
/// to one backend by a source hash so it stays there for its lifetime.
///
/// This is fabric's XDP load balancer, which the appliance had no way to reach —
/// the data plane has had `[[service]]` since phase 3, but nothing emitted it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadBalancer {
    pub name: String,
    /// A free-text label, shown in `show`. Purely documentary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Administratively disable this service: the compiler drops it. Off by default.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
    /// The zone clients arrive from — the service is matched under that zone's
    /// policy, mirroring `[[nat.destination]]`.
    pub zone: String,
    /// The virtual address clients connect to.
    pub vip: String,
    pub proto: Proto,
    /// The virtual port clients connect to.
    pub port: u16,
    /// The backend pool, each `"ip"` or `"ip:port"`. A bare address keeps the
    /// client's original destination port.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backends: Vec<String>,
}

/// NAT64 (roadmap C10) — stateful IPv6→IPv4 translation. An IPv6-only client
/// network reaches the IPv4 internet by addressing v4 destinations inside a
/// NAT64 prefix (`64:ff9b::<v4>`); the box translates those to real IPv4 with a
/// pooled source address. Realised by **tayga** (a userspace `nat64` tun device)
/// — chosen over Jool because it needs no out-of-tree kernel module, so it runs
/// unmodified in the appliance image and the CI VM. `dns64` layers on an
/// **unbound** resolver that synthesises `AAAA` records inside the prefix for
/// v4-only names, so unmodified IPv6-only clients resolve+reach v4 hosts.
///
/// No ALG: Sentinel ships no FTP/SIP/etc. application-layer gateways — the modern
/// secure default (ALGs mangle payloads, break TLS/SIP-over-TLS and are a
/// recurring CVE source). Applications that need NAT traversal use STUN/ICE/TURN.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Nat64 {
    /// Turn NAT64 on. Off by default; the pool (and, for DNS64, a serving
    /// interface) must also be set. Skipped from output when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enabled: bool,
    /// The NAT64 translation prefix — an IPv6 `/96`. Unset ⇒ the well-known
    /// [`NAT64_WELL_KNOWN_PREFIX`] (`64:ff9b::/96`, RFC 6052).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// The IPv4 pool (a CIDR like `"192.0.2.0/24"`) tayga draws translated source
    /// addresses from — the box's public/routable v4 space (or a private range
    /// masqueraded out the WAN). Required when `enabled`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    /// The IPv6-only side — a declared interface. DNS64 binds its resolver to this
    /// interface's IPv6 address so only that segment's clients get synthesised
    /// answers. Required when `dns64` is on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Synthesize `AAAA` records inside the NAT64 prefix for v4-only names (an
    /// unbound resolver on `interface`). Off by default. Needs `interface` (with a
    /// static IPv6 address) and an upstream (`[services.dns] upstream`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dns64: bool,
}

impl Nat64 {
    /// True when NAT64 is unconfigured — lets `[nat.nat64]` be omitted.
    pub fn is_empty(&self) -> bool {
        !self.enabled
            && self.prefix.is_none()
            && self.pool.is_none()
            && self.interface.is_none()
            && !self.dns64
    }

    /// The effective translation prefix — the operator's, else the well-known.
    pub fn effective_prefix(&self) -> &str {
        self.prefix.as_deref().unwrap_or(NAT64_WELL_KNOWN_PREFIX)
    }
}

/// Multi-WAN (roadmap C6) — several WAN uplinks reconciled into failover or
/// load-balancing with per-uplink health checks and policy-based routing. The
/// model mirrors VyOS `wan-load-balance`: each uplink owns a routing table (a
/// default route via its gateway), a small daemon pings the uplink's targets,
/// and the winning uplink(s) become the `main`-table default. Empty by default.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MultiWan {
    /// `failover` (one active uplink, the rest standby — the lowest `priority`
    /// number wins) or `load-balance` (spread flows across every healthy uplink
    /// by `weight`). Defaults to `failover`.
    ///
    /// Written out even when it *is* the default. Skipping it there meant
    /// `set multiwan mode failover` was displayed by the candidate and then
    /// dropped by the save, so the configuration a session showed and the
    /// configuration the box kept disagreed for as long as the session lasted.
    /// The whole `[multiwan]` table is still omitted when nothing is set
    /// (see [`MultiWan::is_empty`]).
    #[serde(default)]
    pub mode: WanMode,
    /// The WAN uplinks, in configuration order.
    #[serde(default, rename = "uplink", skip_serializing_if = "Vec::is_empty")]
    pub uplinks: Vec<WanUplink>,
    /// Steering policies (`[[multiwan.policy]]`): which traffic prefers which
    /// uplink, and what happens when that uplink stops meeting its SLA.
    #[serde(default, rename = "policy", skip_serializing_if = "Vec::is_empty")]
    pub policies: Vec<WanPolicy>,
}

/// One SD-WAN steering policy.
///
/// Failover answers "the uplink died, now what". Steering answers the question
/// before it: *this* traffic belongs on *that* uplink, and should move only when
/// that uplink stops being good enough for it. A video call and a backup want
/// opposite things from the same two links, and priority alone cannot say so.
///
/// The match is the same vocabulary a policy route uses, because it is the same
/// question. What differs is the answer: a policy route names one table, this
/// names an ordered preference and lets the daemon pick.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WanPolicy {
    /// A name, so it can be talked about and edited.
    pub name: String,
    /// Where the traffic comes from (host or CIDR).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Where it is going.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    /// `tcp` or `udp` — needed before a port can be matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto: Option<String>,
    /// Source port, or a `low-high` range.
    #[serde(
        default,
        rename = "source-port",
        skip_serializing_if = "Option::is_none"
    )]
    pub source_port: Option<String>,
    /// Destination port, or a `low-high` range.
    #[serde(
        default,
        rename = "destination-port",
        skip_serializing_if = "Option::is_none"
    )]
    pub destination_port: Option<String>,
    /// The uplinks this traffic prefers, best first, by interface name. The
    /// daemon sends it out the first one that is up **and** within its SLA; if
    /// none qualifies it falls back to the first that is merely up, because a
    /// degraded path still beats no path.
    #[serde(default, rename = "uplink", skip_serializing_if = "Vec::is_empty")]
    pub uplinks: Vec<String>,
    /// Refuse to send this traffic at all rather than send it over a path that
    /// does not meet its SLA. For the traffic where a bad answer is worse than
    /// no answer.
    #[serde(default, rename = "strict", skip_serializing_if = "std::ops::Not::not")]
    pub strict: bool,
    /// Off without being deleted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
}

/// How a [`MultiWan`] group reconciles its uplinks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WanMode {
    /// One active uplink at a time; on its failure the next-preferred healthy
    /// uplink takes the default route (primary/backup).
    #[default]
    Failover,
    /// Spread outbound flows across all healthy uplinks, weighted (a multipath
    /// default route).
    LoadBalance,
}

impl WanMode {
    /// True for the default (`failover`) — lets `mode` be omitted from output.
    pub fn is_default(&self) -> bool {
        matches!(self, WanMode::Failover)
    }
}

/// The base routing-table id Multi-WAN uplinks are numbered from when no
/// explicit `table` is given: uplink `idx` owns `WAN_TABLE_BASE + idx`.
pub const WAN_TABLE_BASE: u32 = 200;
/// Default health-check ping interval (seconds).
pub const WAN_CHECK_INTERVAL: u32 = 5;
/// Default per-ping timeout (seconds).
pub const WAN_CHECK_TIMEOUT: u32 = 2;
/// Default consecutive failures before an uplink is marked down.
pub const WAN_CHECK_FAIL: u32 = 3;
/// Default consecutive successes before a down uplink is marked back up.
pub const WAN_CHECK_RISE: u32 = 3;

impl MultiWan {
    /// True when nothing is configured — no uplink AND the default mode — lets
    /// `[multiwan]` be omitted. A non-default `mode` alone keeps it (so a
    /// mode-without-uplinks misconfiguration round-trips and is caught at commit).
    pub fn is_empty(&self) -> bool {
        self.uplinks.is_empty() && self.mode.is_default()
    }

    /// The routing-table id uplink `u` at index `idx` owns: its explicit
    /// `table`, else the derived `WAN_TABLE_BASE + idx`.
    pub fn table_for(&self, idx: usize, u: &WanUplink) -> u32 {
        u.table.unwrap_or(WAN_TABLE_BASE + idx as u32)
    }
}

/// One WAN uplink in a [`MultiWan`] group.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WanUplink {
    /// The egress interface (a declared `[[interface]]`).
    pub interface: String,
    /// Failover ordering — the lowest number is the preferred (primary) uplink.
    /// Unset ⇒ derived from configuration order (`10 * idx`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u32>,
    /// Relative share under `load-balance` (a multipath nexthop weight). Unset ⇒
    /// `1`. Ignored in `failover` mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight: Option<u32>,
    /// The policy-routing table id this uplink owns. Unset ⇒ `WAN_TABLE_BASE +
    /// idx` (see [`MultiWan::table_for`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<u32>,
    /// The next-hop gateway for this uplink's default route — an IPv4 address, or
    /// `"dhcp"` (the default) to resolve it from the link's DHCP lease at runtime.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    /// The health check that decides whether this uplink is up. Declared last so
    /// its TOML sub-table serialises after the scalar keys.
    #[serde(
        default,
        rename = "health-check",
        skip_serializing_if = "HealthCheck::is_default"
    )]
    pub check: HealthCheck,
}

/// A per-uplink health check (roadmap C6): the daemon pings each of `targets`
/// out the uplink every `interval` seconds; `fail` consecutive losses mark the
/// uplink down and `rise` consecutive successes mark it back up. Empty `targets`
/// ⇒ the uplink is assumed up whenever its link is (no active probing).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HealthCheck {
    /// IPv4 addresses pinged out the uplink (any one reachable ⇒ up).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
    /// Seconds between probe rounds (default [`WAN_CHECK_INTERVAL`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<u32>,
    /// Per-ping timeout in seconds (default [`WAN_CHECK_TIMEOUT`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u32>,
    /// Consecutive failures before marking the uplink down (default
    /// [`WAN_CHECK_FAIL`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail: Option<u32>,
    /// Consecutive successes before marking a down uplink up (default
    /// [`WAN_CHECK_RISE`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rise: Option<u32>,
    /// Round-trip time above which the uplink is **out of SLA**, in
    /// milliseconds. Unset ⇒ latency is measured but never disqualifies.
    ///
    /// Out of SLA is not the same as down. A link that answers every probe in
    /// 400 ms is up by any reachability test and useless for a call, and the
    /// whole point of steering is to notice the difference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency: Option<u32>,
    /// Variation in round-trip time above which the uplink is out of SLA, in
    /// milliseconds. What a call hears before it hears latency.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter: Option<u32>,
    /// Packet loss above which the uplink is out of SLA, in percent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss: Option<u32>,
    /// Probes sent per round when an SLA threshold is set. One ping cannot
    /// measure loss or jitter, so a threshold needs a sample. Unset ⇒ 5.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probes: Option<u32>,
}

impl HealthCheck {
    /// True when nothing is set — lets `health-check` be omitted from output.
    pub fn is_default(&self) -> bool {
        self.targets.is_empty()
            && self.interval.is_none()
            && self.timeout.is_none()
            && self.fail.is_none()
            && self.rise.is_none()
            && self.latency.is_none()
            && self.jitter.is_none()
            && self.loss.is_none()
            && self.probes.is_none()
    }

    /// Whether this check measures quality rather than only reachability.
    pub fn has_sla(&self) -> bool {
        self.latency.is_some() || self.jitter.is_some() || self.loss.is_some()
    }
}

/// VPN services (roadmap C2). Currently IKEv2 site-to-site IPsec (strongSwan);
/// OpenVPN / road-warrior responders land here later. Grouped like [`Services`]
/// so VPN types share one `[vpn.*]` namespace instead of sprawling across the
/// top level. Empty by default.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Vpn {
    /// IKEv2 site-to-site IPsec connections (`[[vpn.ipsec]]`), rendered to a
    /// strongSwan swanctl.conf + a 0600 PSK secrets file.
    #[serde(default, rename = "ipsec", skip_serializing_if = "Vec::is_empty")]
    pub ipsec: Vec<IpsecConnection>,
    /// WireGuard tunnels (`[[vpn.wireguard]]`), each keyed by the name of a
    /// `type = "wireguard"` interface. Carries the private key, listen port and
    /// peers — the interface itself only declares the address/zone/mtu.
    #[serde(default, rename = "wireguard", skip_serializing_if = "Vec::is_empty")]
    pub wireguard: Vec<WireguardTunnel>,
    /// The OpenConnect (AnyConnect-compatible) road-warrior VPN server
    /// (`[vpn.openconnect]`), rendered to an `ocserv.conf` + a 0600 password
    /// file. At most one per box — it is a single listening service, unlike the
    /// site-to-site tunnel lists above.
    #[serde(
        default,
        rename = "openconnect",
        skip_serializing_if = "Option::is_none"
    )]
    pub openconnect: Option<OpenConnectServer>,
}

impl Vpn {
    /// True when no VPN is configured — lets `[vpn]` be omitted from output.
    pub fn is_empty(&self) -> bool {
        self.ipsec.is_empty() && self.wireguard.is_empty() && self.openconnect.is_none()
    }
}

/// Default TCP/UDP port the OpenConnect server listens on — 443, so it traverses
/// restrictive networks that only allow HTTPS (the whole point of a TLS VPN).
pub const DEFAULT_OPENCONNECT_PORT: u16 = 443;

/// The OpenConnect (AnyConnect-compatible) VPN server (`[vpn.openconnect]`) —
/// a TLS road-warrior VPN for client devices, complementing site-to-site IPsec
/// and peer-to-peer WireGuard. Rendered by `openconnect.rs` into an `ocserv.conf`
/// (served by `ocserv`) plus a 0600 `ocpasswd` file for the user credentials.
/// The server certificate is a leaf issued by the on-box PKI (C19).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenConnectServer {
    /// Administratively disable the server without deleting its config (parks it
    /// like `interface … disabled`). Off by default.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
    /// TCP (and UDP/DTLS) port to listen on. Defaults to
    /// [`DEFAULT_OPENCONNECT_PORT`] (443).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// The PKI certificate (`[[pki.certificate]]` name, or `acme`) used as the
    /// server's TLS identity. Required — the client validates it.
    pub certificate: String,
    /// The client address pool as a CIDR (e.g. `10.99.0.0/24`): each connected
    /// client is handed an address from it. Required.
    pub pool: String,
    /// DNS resolvers pushed to connected clients. Empty ⇒ none pushed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<String>,
    /// Split-tunnel routes pushed to clients (CIDRs the client sends over the
    /// VPN). Empty with `default-route = false` ⇒ the client keeps its own
    /// default and only the pushed routes go over the tunnel.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<String>,
    /// Push a default route so ALL client traffic goes over the VPN (full
    /// tunnel). Mutually exclusive with a non-empty `routes` list.
    #[serde(
        default,
        rename = "default-route",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub default_route: bool,
    /// The firewall zone of the clients. What holds without one is decided in
    /// [`crate::session_links`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    /// The users allowed to connect (`[[vpn.openconnect.user]]`). Each is a
    /// name + password rendered into the 0600 password file. At least one is
    /// required — a server with no users can accept no one.
    #[serde(default, rename = "user", skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<OpenConnectUser>,
}

impl OpenConnectServer {
    /// The effective listen port (explicit or the 443 default).
    pub fn port(&self) -> u16 {
        self.port.unwrap_or(DEFAULT_OPENCONNECT_PORT)
    }
}

/// One OpenConnect client credential (`[[vpn.openconnect.user]]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenConnectUser {
    /// Login name. Required; `[A-Za-z0-9_.-]` (rendered into a line-based
    /// password file).
    pub name: String,
    /// The account password. Secret — rendered to the 0600 password file,
    /// never into ocserv.conf. Required.
    pub password: String,
}

/// One WireGuard tunnel (`[[vpn.wireguard]]`) — the keys + peers for the
/// `type = "wireguard"` interface named in `name`. The interface declares the
/// link's L3 config (address/zone/mtu); this carries the crypto. Rendered by
/// `net.rs` into the interface's `.netdev` (`[WireGuard]` + `[WireGuardPeer]`
/// sections), which is a secret (private key) installed 0640 root:systemd-network.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireguardTunnel {
    /// The interface this tunnel configures — must name a declared
    /// `type = "wireguard"` interface.
    pub name: String,
    /// WireGuard private key (base64 of 32 raw bytes). Required — a
    /// `type = "wireguard"` interface without one is rejected at commit.
    #[serde(rename = "private-key")]
    pub private_key: String,
    /// UDP port WireGuard listens on. Optional (an outbound-only tunnel needs
    /// none); when set the peer can reach us at this port.
    #[serde(
        default,
        rename = "listen-port",
        skip_serializing_if = "Option::is_none"
    )]
    pub listen_port: Option<u16>,
    /// WireGuard peers reachable over this tunnel.
    #[serde(default, rename = "peer", skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<WgPeer>,
}

/// Default IKE (phase-1) proposal when none is given: AES-256 / SHA-256 with a
/// 2048-bit MODP DH group — a strong, near-universally-interoperable baseline.
pub const DEFAULT_IKE_PROPOSAL: &str = "aes256-sha256-modp2048";
/// Default ESP (phase-2) proposal when none is given — the same suite, so the
/// child SA gets PFS from the modp2048 group.
pub const DEFAULT_ESP_PROPOSAL: &str = "aes256-sha256-modp2048";
/// Default child-SA start action: initiate the tunnel as soon as the config is
/// loaded (the friendly default for a site-to-site that should come up now).
pub const DEFAULT_IPSEC_START_ACTION: &str = "start";

/// One IKEv2 site-to-site IPsec connection (`[[vpn.ipsec]]`) — a policy-based
/// tunnel between two endpoints authenticated with a pre-shared key. Compiled to
/// a strongSwan swanctl `connections`/`children` block plus a 0600 `secrets`
/// entry for the PSK (never written into the world-readable swanctl.conf).
/// Route-based (XFRM-interface) mode with a firewall zone, road-warrior
/// responders (`%any` remotes + EAP) and certificate auth are follow-ups.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpsecConnection {
    /// Connection name — the swanctl connection id and the secrets tag. Required;
    /// restricted to `[A-Za-z0-9_-]` since it is rendered as a config section key.
    pub name: String,
    /// This box's IKE endpoint address (`local_addrs`). Required — an IPv4.
    pub local: String,
    /// The peer's IKE endpoint address (`remote_addrs`). Required — an IPv4.
    pub remote: String,
    /// The local protected subnet — the child SA's `local_ts` traffic selector.
    /// An IPv4 CIDR (or host). Required on a **policy-based** tunnel, where the
    /// selectors are the only thing deciding what is encrypted; optional on a
    /// route-based one (`vti`), where the routing table decides and the
    /// selectors default to `0.0.0.0/0`.
    #[serde(
        default,
        rename = "local-subnet",
        skip_serializing_if = "Option::is_none"
    )]
    pub local_subnet: Option<String>,
    /// The remote protected subnet — the child SA's `remote_ts`. Same rule as
    /// [`IpsecConnection::local_subnet`].
    #[serde(
        default,
        rename = "remote-subnet",
        skip_serializing_if = "Option::is_none"
    )]
    pub remote_subnet: Option<String>,
    /// Bind this tunnel to a `type = "vti"` interface, making it **route-based**:
    /// what is encrypted is what the routing table sends out that link, not what
    /// a traffic selector happens to name.
    ///
    /// The difference is not cosmetic. A policy-based tunnel's reach is a list of
    /// subnets negotiated with the peer, so adding one means editing both ends and
    /// renegotiating; a route-based tunnel's reach is a route, so it can be added,
    /// withdrawn or learned from a routing protocol. It is also what lets the
    /// tunnel carry a **firewall zone** — a policy-based SA has no link for a zone
    /// to be attached to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vti: Option<String>,
    /// The pre-shared key. Secret — rendered to a 0600 secrets file, never into
    /// the swanctl.conf. Required.
    pub psk: String,
    /// IKE major version: `2` (IKEv2, the default) or `1` (IKEv1). Unset ⇒ 2.
    #[serde(
        default,
        rename = "ike-version",
        skip_serializing_if = "Option::is_none"
    )]
    pub ike_version: Option<u8>,
    /// IKE (phase-1) cipher proposal (`aes256-sha256-modp2048`, …). Unset ⇒
    /// [`DEFAULT_IKE_PROPOSAL`].
    #[serde(
        default,
        rename = "ike-proposal",
        skip_serializing_if = "Option::is_none"
    )]
    pub ike_proposal: Option<String>,
    /// ESP (phase-2) cipher proposal. Unset ⇒ [`DEFAULT_ESP_PROPOSAL`].
    #[serde(
        default,
        rename = "esp-proposal",
        skip_serializing_if = "Option::is_none"
    )]
    pub esp_proposal: Option<String>,
    /// The local IKE identity (`local.id`). Unset ⇒ the `local` address.
    #[serde(default, rename = "local-id", skip_serializing_if = "Option::is_none")]
    pub local_id: Option<String>,
    /// The remote IKE identity (`remote.id`). Unset ⇒ the `remote` address.
    #[serde(default, rename = "remote-id", skip_serializing_if = "Option::is_none")]
    pub remote_id: Option<String>,
    /// Child-SA start action: `start` (initiate on load — the default), `trap`
    /// (install a policy and initiate on first matching packet) or `none` (wait
    /// for the peer — a responder). Unset ⇒ [`DEFAULT_IPSEC_START_ACTION`].
    #[serde(
        default,
        rename = "start-action",
        skip_serializing_if = "Option::is_none"
    )]
    pub start_action: Option<String>,
}

/// Built-in public-key infrastructure (roadmap C19): an on-box certificate
/// authority for issuing VPN/management certs, plus an ACME (Let's Encrypt)
/// client for public certs. A distinct top-level tree (like [`Vpn`]) — its own
/// domain, not a "service". Key material is generated at commit time into the
/// persistent `/var/lib/sentinel/pki` store; only the declarative definitions
/// live in the config. Empty by default.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Pki {
    /// Local certificate authorities (`[[pki.ca]]`) — each self-signed, its key
    /// (0600) + cert generated into `/var/lib/sentinel/pki/ca/<name>/`.
    #[serde(default, rename = "ca", skip_serializing_if = "Vec::is_empty")]
    pub cas: Vec<Ca>,
    /// Issued leaf certificates (`[[pki.certificate]]`) — signed by a local CA or
    /// obtained via ACME.
    #[serde(default, rename = "certificate", skip_serializing_if = "Vec::is_empty")]
    pub certificates: Vec<Certificate>,
    /// ACME account (`[pki.acme]`) — the directory / email / challenge used to
    /// obtain every `ca = "acme"` certificate. Absent ⇒ no ACME.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acme: Option<Acme>,
}

impl Pki {
    /// True when no PKI is configured — lets `[pki]` be omitted from output.
    pub fn is_empty(&self) -> bool {
        self.cas.is_empty() && self.certificates.is_empty() && self.acme.is_none()
    }
}

/// The reserved `ca` value that marks a [`Certificate`] as ACME-obtained rather
/// than signed by a local [`Ca`].
pub const ACME_CA: &str = "acme";
/// Default key type for a CA / leaf when none is given: NIST P-256 (EC) — small,
/// fast and universally accepted for TLS and IKE.
pub const DEFAULT_PKI_KEY_TYPE: &str = "ec";
/// Default validity of a local CA certificate: 10 years.
pub const DEFAULT_CA_VALIDITY_DAYS: u32 = 3650;
/// Default validity of an issued leaf certificate: 825 days (the CA/Browser
/// Forum maximum for a publicly-trusted server certificate).
pub const DEFAULT_CERT_VALIDITY_DAYS: u32 = 825;
/// Default ACME directory: Let's Encrypt production. Point at the staging
/// directory (`…/acme-staging-v02…`) while testing to avoid rate limits.
pub const DEFAULT_ACME_DIRECTORY: &str = "https://acme-v02.api.letsencrypt.org/directory";

/// One local certificate authority (`[[pki.ca]]`). Self-signed at commit time;
/// its key (0600) + cert live under `/var/lib/sentinel/pki/ca/<name>/` and are
/// never regenerated once present.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ca {
    /// CA name — the store subdirectory and the `ca` reference from a
    /// certificate. Required; restricted to `[A-Za-z0-9_-]` since it names a
    /// filesystem path.
    pub name: String,
    /// The CA certificate's subject common name (`CN`). Required.
    #[serde(rename = "common-name")]
    pub common_name: String,
    /// The subject organization (`O`). Optional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    /// Key type: `ec` (P-256, the default) or `rsa` (3072-bit). Unset ⇒
    /// [`DEFAULT_PKI_KEY_TYPE`].
    #[serde(default, rename = "key-type", skip_serializing_if = "Option::is_none")]
    pub key_type: Option<String>,
    /// Certificate validity in days. Unset ⇒ [`DEFAULT_CA_VALIDITY_DAYS`].
    #[serde(
        default,
        rename = "validity-days",
        skip_serializing_if = "Option::is_none"
    )]
    pub validity_days: Option<u32>,
}

/// One issued leaf certificate (`[[pki.certificate]]`). For a CA-signed cert the
/// key (0600) + cert are generated into `/var/lib/sentinel/pki/certs/<name>/`;
/// for `ca = "acme"` the cert is obtained from the [`Acme`] account instead.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Certificate {
    /// Certificate name — the store subdirectory. Required; `[A-Za-z0-9_-]`.
    pub name: String,
    /// The signing authority: the name of a local [`Ca`], or [`ACME_CA`]
    /// (`"acme"`) for an ACME-obtained cert. Required.
    pub ca: String,
    /// The subject common name (`CN`). Required.
    #[serde(rename = "common-name")]
    pub common_name: String,
    /// Subject alternative names, each `DNS:<host>` or `IP:<addr>` — modern
    /// clients match on these, not the CN.
    #[serde(
        default,
        rename = "subject-alt-name",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub subject_alt_names: Vec<String>,
    /// Key type: `ec` (default) or `rsa`. Unset ⇒ [`DEFAULT_PKI_KEY_TYPE`].
    #[serde(default, rename = "key-type", skip_serializing_if = "Option::is_none")]
    pub key_type: Option<String>,
    /// Intended usage: `server` (the default) or `client` — selects the extended
    /// key usage (serverAuth vs clientAuth). Unset ⇒ server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<String>,
    /// Certificate validity in days. Unset ⇒ [`DEFAULT_CERT_VALIDITY_DAYS`].
    #[serde(
        default,
        rename = "validity-days",
        skip_serializing_if = "Option::is_none"
    )]
    pub validity_days: Option<u32>,
}

/// The ACME account (`[pki.acme]`) used to obtain every `ca = "acme"`
/// certificate. Live issuance needs external reachability (an HTTP-01 / DNS-01
/// challenge) and is performed on hardware; in the appliance the account
/// descriptor is rendered so the config round-trips and the wiring is in place.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Acme {
    /// The ACME contact email (account registration + expiry notices). Required.
    pub email: String,
    /// The ACME directory URL. Unset ⇒ [`DEFAULT_ACME_DIRECTORY`] (Let's Encrypt
    /// production).
    #[serde(
        default,
        rename = "directory-url",
        skip_serializing_if = "Option::is_none"
    )]
    pub directory_url: Option<String>,
    /// Challenge type: `http-01` (the default) or `dns-01`. Unset ⇒ http-01.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<String>,
    /// Whether the ACME terms of service are agreed to (required for issuance).
    #[serde(default, rename = "agree-tos", skip_serializing_if = "Option::is_none")]
    pub agree_tos: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct System {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ha: Option<Ha>,
    #[serde(
        default,
        rename = "ha-witness",
        skip_serializing_if = "Option::is_none"
    )]
    pub ha_witness: Option<HaWitness>,
    pub hostname: String,
    /// The console keyboard layout (`"de"`, `"us"`, `"fr"`, …).
    ///
    /// First among these three on purpose: everything an operator types at the
    /// console goes through it, and a passphrase entered on the wrong layout is
    /// a box that cannot be unlocked. Applies to the physical and serial
    /// consoles; an SSH session brings its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyboard: Option<String>,
    /// The system locale (`"de_DE.UTF-8"`, `"en_GB.UTF-8"`, …). Decides how
    /// dates, numbers and messages are rendered for anything that asks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    /// The IANA timezone (`"Europe/Berlin"`, `"UTC"`, …).
    ///
    /// It matters more here than on a desktop: every log line, every firewall
    /// hit, every certificate expiry and every scheduled rule is stamped with
    /// it, and correlating an incident across boxes whose clocks read different
    /// zones is a well-known way to lose an hour. `UTC` is the safe default and
    /// what an unset value leaves in place.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    /// Kernel parameters to set (`[system.sysctl]`), as `name = "value"`.
    ///
    /// A deliberate escape hatch, not a feature: the settings a firewall needs
    /// that this schema has no opinion about. `net.ipv4.ip_nonlocal_bind` is the
    /// canonical one — a service binds a virtual address that this box does not
    /// hold right now, which is exactly the situation a VRRP backup is in.
    ///
    /// Written to a drop-in and applied on commit. Only `net.*` and `vm.*` are
    /// accepted: everything else on a firewall is a way to make the box
    /// unbootable from a config file, and an appliance that offers that is
    /// offering a foot-gun rather than a knob.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sysctl: BTreeMap<String, String>,
    /// Local login accounts (`[[system.login]]`, VyOS-style). Each carries the
    /// SSH public keys allowed to log in as that user and an optional pre-hashed
    /// login password (console + sudo). Empty ⇒ only the image's built-in `admin`.
    #[serde(default, rename = "login", skip_serializing_if = "Vec::is_empty")]
    pub logins: Vec<Login>,
    /// Permission groups for management access (`[[system.group]]`).
    ///
    /// A group is where a permission is written down once and a set of people
    /// point at it, rather than each account carrying its own answer — which is
    /// how an appliance ends up with one account nobody dares touch because
    /// nobody remembers what it may do.
    #[serde(default, rename = "group", skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<Group>,
    /// HA config sync (`[system.config-sync]`, roadmap C21): push the running config
    /// to peer firewalls on every commit. Empty ⇒ off.
    #[serde(
        rename = "config-sync",
        default,
        skip_serializing_if = "ConfigSync::is_empty"
    )]
    pub config_sync: ConfigSync,
    /// HA conntrack-state sync (`[system.conntrack-sync]`, roadmap C9): mirror the
    /// eBPF conntrack table to peer firewalls so established (NAT'd) flows survive a
    /// VRRP failover. Empty ⇒ off.
    #[serde(
        rename = "conntrack-sync",
        default,
        skip_serializing_if = "ConntrackSync::is_empty"
    )]
    pub conntrack_sync: ConntrackSync,
    /// Keeping a history of what the box did (`[system.metrics]`).
    #[serde(default, skip_serializing_if = "Metrics::is_default")]
    pub metrics: Metrics,
    /// Where a password is checked when it is not checked here
    /// (`[system.aaa]`). Empty ⇒ local accounts only.
    #[serde(default, skip_serializing_if = "Aaa::is_empty")]
    pub aaa: Aaa,
    /// Serial console (`[system.console]`). A box in a rack is reached over its
    /// serial port when the network it manages is the thing that is broken, and
    /// the speed has to match what is on the other end of the cable.
    #[serde(default, skip_serializing_if = "Console::is_empty")]
    pub console: Console,
    /// How many past revisions the archive keeps (`system commit-revisions`).
    ///
    /// Not a constant, because how far back you can roll is a policy: a box that
    /// is changed twice a year wants a longer memory than one that is changed
    /// twice a day. Unset ⇒ the appliance default.
    #[serde(
        rename = "commit-revisions",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub commit_revisions: Option<u32>,
}

/// Keeping a history (`[system.metrics]`).
///
/// Live counters answer "what is happening"; they cannot answer "was this
/// happening at three in the morning last Tuesday", which is the question an
/// operator actually arrives with. Off by default: a box with a small or
/// read-mostly disk should not start writing to it because a graph might be
/// nice, and saying so is better than a knob nobody finds.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Metrics {
    /// Record a history at all.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enable: bool,
}

impl Metrics {
    pub fn is_default(&self) -> bool {
        !self.enable
    }
}

/// Authentication that is not local (`[system.aaa]`).
///
/// A local account list is a shadow account list: it has to be maintained
/// alongside the real one, and it is the one nobody remembers to remove
/// somebody from. This is how the directory answers instead.
///
/// The order is deliberate and not configurable: **local first, then the
/// servers in the order given**. A box whose directory is unreachable must
/// still be enterable by the account written on it, and that is precisely the
/// moment the directory is likely to be unreachable.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Aaa {
    /// RADIUS servers, tried in order. The first that answers decides — a
    /// reject from a reachable server is an answer, not a reason to ask the
    /// next one.
    #[serde(default, rename = "radius", skip_serializing_if = "Vec::is_empty")]
    pub radius: Vec<RadiusServer>,
    /// LDAP directories, tried after the RADIUS servers. The first that answers
    /// decides.
    #[serde(default, rename = "ldap", skip_serializing_if = "Vec::is_empty")]
    pub ldap: Vec<LdapServer>,
    /// TACACS+ servers, tried after the LDAP directories. The first that
    /// answers decides.
    #[serde(default, rename = "tacacs", skip_serializing_if = "Vec::is_empty")]
    pub tacacs: Vec<TacacsServer>,
    /// The permission group an account authenticated by a server gets when this
    /// box has no local entry for it. Unset ⇒ a directory account still needs a
    /// local `[[system.login]]` naming its group, which is the safe default:
    /// without it, everybody in the directory would have management access the
    /// moment a server is configured.
    #[serde(
        default,
        rename = "default-group",
        skip_serializing_if = "Option::is_none"
    )]
    pub default_group: Option<String>,
}

impl Aaa {
    pub fn is_empty(&self) -> bool {
        self.radius.is_empty()
            && self.ldap.is_empty()
            && self.tacacs.is_empty()
            && self.default_group.is_none()
    }

    /// Whether any server of any kind is configured — the gate the login path
    /// uses to decide whether there is a directory to consult at all.
    pub fn has_servers(&self) -> bool {
        !self.radius.is_empty() || !self.ldap.is_empty() || !self.tacacs.is_empty()
    }
}

/// One LDAP directory (`[[system.aaa.ldap]]`).
///
/// A **simple bind** as the user, not a search-then-bind. Searching first needs
/// a service account whose password then sits on the firewall, and a template
/// DN covers the flat directories people actually point a firewall at. If a
/// deployment genuinely needs a search, that is a later addition rather than a
/// reason to keep a second credential here now.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LdapServer {
    /// Its address or hostname.
    pub server: String,
    /// Its port. Unset ⇒ 636 for `ldaps`, 389 otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Where the accounts live — `"ou=people,dc=example,dc=com"`. The bind DN is
    /// `<user-attribute>=<username>,<base-dn>`.
    #[serde(rename = "base-dn")]
    pub base_dn: String,
    /// The attribute naming an account. Unset ⇒ `uid`; Active Directory usually
    /// wants `sAMAccountName` or a userPrincipalName instead.
    #[serde(
        default,
        rename = "user-attribute",
        skip_serializing_if = "Option::is_none"
    )]
    pub user_attribute: Option<String>,
    /// How the connection is protected: `ldaps` (default), `starttls`, or
    /// `none`.
    ///
    /// `none` sends the password in the clear. It exists because a directory on
    /// a loopback or a wire you already control is a real deployment, and
    /// refusing it outright would push people to a worse workaround — but it is
    /// not the default and it is not silent: `commit` says so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<String>,
    /// How long to wait for an answer, in seconds. Unset ⇒ 5.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u32>,
}

/// One RADIUS server (`[[system.aaa.radius]]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RadiusServer {
    /// Its address or hostname.
    pub server: String,
    /// Its port. Unset ⇒ 1812.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// The shared secret. RFC 2865 hides the password with MD5 against this,
    /// which is not encryption in any modern sense — a RADIUS server belongs on
    /// a segment you already trust, and this is worth saying out loud rather
    /// than leaving for somebody to discover.
    pub secret: String,
    /// How long to wait for an answer, in seconds. Unset ⇒ 3. A login is a
    /// person waiting, so this is short on purpose.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u32>,
}

/// One TACACS+ server (`[[system.aaa.tacacs]]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TacacsServer {
    /// Its address or hostname.
    pub server: String,
    /// Its port. Unset ⇒ 49, TACACS+'s registered TCP port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// The shared secret. RFC 8907 XORs the packet body against an MD5 chain
    /// over this, which the RFC itself calls obfuscation rather than
    /// encryption — a TACACS+ server belongs on a segment you already trust,
    /// exactly like a RADIUS server.
    pub secret: String,
    /// How long to wait for an answer, in seconds. Unset ⇒ 3. A login is a
    /// person waiting, so this is short on purpose.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u32>,
}

/// Serial console (`[system.console]`). `device` is a tty on this box (`ttyS0`,
/// `ttyAMA0`); `speed` is its baud rate. Both or neither — a speed without a
/// device says nothing about which port it applies to.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Console {
    /// The tty, without `/dev/` (`ttyS0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// Baud rate. The usual answers are 9600 and 115200.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed: Option<u32>,
}

impl Console {
    pub fn is_empty(&self) -> bool {
        self.device.is_none() && self.speed.is_none()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum HaMode {
    #[default]
    Witness,
    TwoNode,
}
impl HaMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Witness => "witness",
            Self::TwoNode => "two-node",
        }
    }
}
impl std::str::FromStr for HaMode {
    type Err = anyhow::Error;
    fn from_str(value: &str) -> Result<Self> {
        match value {
            "witness" => Ok(Self::Witness),
            "two-node" => Ok(Self::TwoNode),
            _ => bail!("HA mode must be witness or two-node"),
        }
    }
}

/// Leased active/passive mode. A witness endpoint can be prepared before pairing;
/// `enabled` is set only after both member identities have been validated.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Ha {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub cluster: String,
    #[serde(default)]
    pub node: Option<u8>,
    #[serde(default)]
    pub mode: HaMode,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub witness: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub heartbeat_listen: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub heartbeat_peer: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_delay_ms: Option<u64>,
    #[serde(default)]
    pub sync_interface: String,
    #[serde(default)]
    pub priority: Option<u8>,
    #[serde(default)]
    pub preempt: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub management_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_identity: Option<HaIdentity>,
    /// The witness lease in milliseconds (default 1000 in witness mode, 250 in
    /// two-node mode; 1.0.0 used 250 for both). Set the witness's `lease-ms`
    /// to the same value: a member honours the shorter of the two.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_ms: Option<u64>,
    /// Bound on one complete witness exchange (default 250 in witness mode, 80
    /// in two-node mode), about three round trips. `2 x io-timeout-ms + 45`
    /// must not exceed `lease-ms`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_timeout_ms: Option<u64>,
}
impl Ha {
    pub fn node(&self) -> u8 {
        self.node.unwrap_or(1)
    }
    pub fn priority(&self) -> u8 {
        self.priority
            .unwrap_or(if self.node() == 1 { 200 } else { 100 })
    }
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct HaIdentity {
    pub node: u8,
    pub hostname: String,
    pub router_id: Option<String>,
    pub management_endpoint: String,
    pub management_fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub management_web: Option<WebConsole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub management_ssh: Option<Ssh>,
    pub state_listen: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub heartbeat_listen: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub heartbeat_peer: Vec<String>,
    pub priority: u8,
    #[serde(default)]
    // Also holds explicitly prepared facts for shared links not declared yet.
    // Reverse config-sync retains these local intentions while fresh captured
    // peer facts replace entries for links that the sender actually declares.
    pub interfaces: BTreeMap<String, HaInterfaceIdentity>,
    /// Member-local dedicated control links. The peer need not use the same
    /// physical NIC name or MAC binding. Only this complete, validated control
    /// ancestry is replaced; shared data interface names remain canonical.
    /// Omitted by legacy pairings, which retain their same-name behaviour.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control: Option<HaControlIdentity>,
    /// A dedicated control tunnel remains member-specific. Data VPNs share the
    /// cluster's long-term identity and rehandshake after promotion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_wireguard: Option<WireguardTunnel>,
    /// Additional dedicated heartbeat tunnels, each member's own keys/endpoints.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub control_wireguards: Vec<WireguardTunnel>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct HaInterfaceIdentity {
    pub address: Option<String>,
    pub address6: Option<String>,
    pub local: Option<String>,
    /// Local hardware/endpoint facts for a shared logical link. An absent
    /// legacy profile retains the source facts; a present empty field clears
    /// the source's binding rather than accidentally installing its MAC here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<HaInterfaceLinkIdentity>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct HaInterfaceLinkIdentity {
    pub hw_id: Option<String>,
    /// A data tunnel's destination is member-local just like its source;
    /// copying it unchanged would make the standby tunnel to itself.
    pub remote: Option<String>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct HaControlIdentity {
    pub sync_interface: String,
    #[serde(rename = "interface", default)]
    pub interfaces: Vec<HaControlInterface>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct HaControlInterface {
    /// Preserve document ordering across an exact member-profile round trip.
    pub position: usize,
    pub configuration: Interface,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HaWitness {
    pub listen: String,
    /// Deprecated: the members' enrollment credential, which is also their
    /// API machine token. Still honoured so an upgraded witness keeps serving
    /// its pair, but `key` gives the witness only what it needs.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub secret: String,
    /// The derived witness key (`sentinel ha witness-key`). It authenticates
    /// lease sessions and nothing else; it cannot sign in to either member.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key: String,
    #[serde(default)]
    pub cluster: String,
    /// The two members' source addresses; every other source is refused
    /// before it can hold a session.
    #[serde(rename = "member", default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<String>,
    #[serde(rename = "lease-ms", default, skip_serializing_if = "Option::is_none")]
    pub lease_ms: Option<u64>,
    /// How long one member must be silent before the other may start a new,
    /// empty epoch alone (default 10000).
    #[serde(
        rename = "peer-silence-ms",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub peer_silence_ms: Option<u64>,
}

/// HA config sync (`[system.config-sync]`). Local CLI commits and API updates
/// enter a durable outbox delivered to each peer's `PUT /api/v1/config-sync`.
/// Failed peers are retried; receiving a revision does not queue another push.
/// The receiver preserves its member addresses and validates the merged shared
/// policy before applying and atomically persisting it. Configuring a `secret`
/// also arms the receiving side:
/// this box runs its own API (on `:8080`, token = the secret) so a peer can push to
/// it. Firewall rules gate who may reach that port.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConfigSync {
    /// Peer firewalls to push the config to — `host` or `host:port` (default port
    /// 8080). Repeatable.
    #[serde(rename = "peer", default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<String>,
    /// The shared bearer token both peers present. Required once any peer is set;
    /// it is written to this box's API token file so a peer may push here too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    /// The peer's pinned TLS certificate public-key fingerprint (H3), in curl's
    /// `--pinnedpubkey sha256//<base64>` form: base64 of the SHA-256 of the
    /// peer's DER SubjectPublicKeyInfo. When set, the push verifies the peer's
    /// certificate against it, which pins a self-signed peer without a shared CA.
    /// Unset ⇒ trust-on-first-use: the peer's key is learned and pinned on the
    /// first push, then enforced. Either way the push is HTTPS and the config
    /// (WireGuard keys, PSKs, the shared secret) never crosses the wire in clear.
    #[serde(
        rename = "peer-fingerprint",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub peer_fingerprint: Option<String>,
}

impl ConfigSync {
    /// True when no config sync is configured — lets `[system.config-sync]` be
    /// omitted from a saved config.
    pub fn is_empty(&self) -> bool {
        self.peers.is_empty() && self.secret.is_none() && self.peer_fingerprint.is_none()
    }
}

/// A configuration file's text, read the way the appliance's own CLI must be
/// able to read it (PROV-05).
///
/// The administrator runs `configure`, `trace` and friends as themselves, not
/// as root (`nix/appliance.nix`): Sentinel writes the saved configuration
/// 0640 root:wheel, and the CLI escalates through the protected reader when a
/// file is not readable to it. `Appliance::load` read with plain `std::fs`,
/// so a saved file left 0600 by a seeding step made `sentinel trace` (and any
/// other path through `load`) fail with Permission denied unless run under
/// sudo. On a refused read, a non-root caller now asks the same protected
/// reader the session code uses (root- or caller-owned regular file, not
/// group/world-writable); when that is not available either, the original
/// error is what the operator sees.
fn read_config_text(path: &Path) -> Result<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(error)
            if error.kind() == std::io::ErrorKind::PermissionDenied
                && !crate::system::is_root() =>
        {
            match crate::system::read_owned_regular(path, 64 * 1024 * 1024) {
                Ok(Some(text)) => Ok(text),
                _ => Err(error).with_context(|| format!("reading {}", path.display())),
            }
        }
        Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
    }
}

/// The byte lengths a `system config-sync secret` may have.
pub const SYNC_SECRET_BYTES: std::ops::RangeInclusive<usize> = 32..=1024;

/// The least entropy a config-sync secret must be estimated to carry.
const SYNC_SECRET_MIN_BITS: f64 = 128.0;

/// Why `secret` cannot be a config-sync / HA enrollment credential, or `None`.
///
/// The secret is a credential an unauthenticated client can test offline: the
/// HA enrollment proof (`GET /api/v1/ha/proof/<nonce>`) answers anybody with an
/// HMAC keyed by it, and that proof is what lets a member be paired before
/// either side holds the other's identity. A short or patterned string falls
/// to a dictionary in milliseconds (CTRL-01: `summer2026` was cracked from one
/// proof in 0.16 ms). Nothing can measure the entropy of a string a person
/// chose, so this refuses what is *demonstrably* weak — too short, too few
/// distinct characters, a repeated pattern, too small an alphabet for its
/// length — and the supported source is `sentinel ha secret generate`.
pub fn sync_secret_weakness(secret: &str) -> Option<String> {
    let bytes = secret.as_bytes();
    if !SYNC_SECRET_BYTES.contains(&bytes.len()) {
        return Some(format!(
            "must contain {}..{} bytes (it has {})",
            SYNC_SECRET_BYTES.start(),
            SYNC_SECRET_BYTES.end(),
            bytes.len()
        ));
    }
    if secret.chars().any(char::is_control) {
        return Some("must not contain control characters".into());
    }
    let distinct: std::collections::BTreeSet<u8> = bytes.iter().copied().collect();
    if distinct.len() < 10 {
        return Some(format!(
            "uses only {} distinct characters; a random secret uses many more",
            distinct.len()
        ));
    }
    // A repeated short pattern (`summer2026summer2026…`) has few distinct
    // four-byte windows for its length; a random string has almost none twice.
    let windows: Vec<&[u8]> = bytes.windows(4).collect();
    let unique: std::collections::BTreeSet<&[u8]> = windows.iter().copied().collect();
    if (unique.len() as f64) < 0.75 * windows.len() as f64 {
        return Some("repeats a short pattern".into());
    }
    let bits = estimated_bits(bytes);
    if bits < SYNC_SECRET_MIN_BITS {
        return Some(format!(
            "reads like words or a sequence rather than random data (about {bits:.0} bits \
             estimated, at least {SYNC_SECRET_MIN_BITS:.0} needed)"
        ));
    }
    None
}

/// A conservative estimate of the entropy in `bytes`, for refusing secrets a
/// person made up.
///
/// Each byte is worth `log2` of the alphabet the whole string draws from
/// (lowercase, uppercase, digits, other), except where it is predictable:
/// - a byte that continues a constant step of -1, 0 or +1 (`aaaa`, `abcd`,
///   `4321`) is worth one bit;
/// - a letter inside a run of four or more letters of one case is worth 1.5
///   bits — English text carries about that much per letter, so a passphrase
///   of words (`pair-vm-credential-with-…`) estimates far below its length;
/// - a separator (`-`, `_`, `.`, space) between such runs is worth one bit.
///
/// Random data loses little: 64 hex digits estimate about 300 bits and never
/// fell below 200 in simulation; a 44-byte base64 string about 250. The estimate is deliberately pessimistic for
/// anything that looks composed; the generator is the supported source.
fn estimated_bits(bytes: &[u8]) -> f64 {
    type Class = (fn(&u8) -> bool, u32);
    let classes: [Class; 4] = [
        (u8::is_ascii_lowercase, 26),
        (u8::is_ascii_uppercase, 26),
        (u8::is_ascii_digit, 10),
        (|b: &u8| !b.is_ascii_alphanumeric(), 33),
    ];
    let alphabet: u32 = classes
        .iter()
        .filter(|(member, _)| bytes.iter().any(member))
        .map(|(_, size)| size)
        .sum();
    let per_byte = f64::from(alphabet.max(2)).log2();
    // Mark the bytes inside runs of ≥4 same-case letters.
    let mut in_word = vec![false; bytes.len()];
    let mut start = 0;
    while start < bytes.len() {
        let case = |b: u8| {
            if b.is_ascii_lowercase() {
                1
            } else if b.is_ascii_uppercase() {
                2
            } else {
                0
            }
        };
        let kind = case(bytes[start]);
        let mut end = start + 1;
        while end < bytes.len() && kind != 0 && case(bytes[end]) == kind {
            end += 1;
        }
        if kind != 0 && end - start >= 4 {
            in_word[start..end].fill(true);
        }
        start = end;
    }
    let mut bits = 0.0;
    for (i, &b) in bytes.iter().enumerate() {
        // The third byte of a constant step of -1, 0 or +1 (`aaa`, `abc`,
        // `321`): a lone repeated pair occurs in random data, a run does not.
        let sequence = i >= 2 && {
            let (one, two) = (i16::from(bytes[i - 1]), i16::from(bytes[i - 2]));
            let step = i16::from(b) - one;
            step.abs() <= 1 && step == one - two
        };
        bits += if sequence {
            1.0
        } else if in_word[i] {
            1.5
        } else if matches!(b, b'-' | b'_' | b'.' | b' ')
            && (i > 0 && in_word[i - 1] || in_word.get(i + 1).copied().unwrap_or(false))
        {
            1.0
        } else {
            per_byte
        };
    }
    bits
}

/// A fresh config-sync secret: 32 random bytes as 64 lowercase hex digits.
///
/// Hex rather than the machine token's URL-safe base64, so the two are never
/// mistaken for each other by a person, and so the value needs no quoting in
/// the CLI or a shell.
pub fn generate_sync_secret() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|e| anyhow::anyhow!("generating a secret: {e}"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

impl Appliance {
    /// Refuse a configuration whose config-sync secret is weak (see
    /// [`sync_secret_weakness`]).
    ///
    /// Deliberately not part of [`Appliance::validate`]: validation also runs
    /// at boot and on every load, and an appliance upgraded with a weak secret
    /// must still come up, keep its pairing and answer its management API.
    /// This is checked where a configuration is *admitted* — a commit, an API
    /// write, a received pairing or push, `config check` — so such a box warns
    /// at every apply and refuses every change until the secret is rotated
    /// (`sentinel ha secret generate`, set on both members).
    pub fn refuse_weak_sync_secret(&self) -> Result<()> {
        if let Some(secret) = &self.system.config_sync.secret
            && let Some(why) = sync_secret_weakness(secret)
        {
            bail!(
                "system config-sync secret {why}. It authenticates HA pairing and config-sync \
                 and anybody who can reach the management port can test guesses against it \
                 offline; generate one with `sentinel ha secret generate` and set it on both \
                 members"
            );
        }
        Ok(())
    }
}

/// Whether `s` is curl's `--pinnedpubkey sha256//<base64>` value: the standard
/// base64 of a 32-byte SHA-256, which is 43 base64 characters plus one `=` pad.
pub fn is_valid_pinned_sha256(s: &str) -> bool {
    s.len() == 44
        && s.ends_with('=')
        && s.as_bytes()[..43]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/')
}

/// HA conntrack-state sync (`[system.conntrack-sync]`, roadmap C9). The velstra
/// data plane binds an authenticated TCP socket on `listen`, pushes state to
/// each explicit `peer`, and applies authenticated entries a peer pushes — a
/// pfsync-analog for the eBPF conntrack table. Together with VRRP (virtual IP) and
/// `[system.config-sync]` (running config) it completes the HA triad: a failover
/// keeps established, NAT'd connections alive instead of dropping every flow.
///
/// Requires a 32..1024-byte `system.config-sync.secret`, polling changes every
/// 50ms by default. Legacy credential-free UDP is rejected, not automatically
/// migrated or enabled even on a trusted link. Authentication does not encrypt flow
/// metadata: use WireGuard when the HA network is not private.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConntrackSync {
    /// Address the data plane binds to receive peer state — `host` or `host:port`
    /// (default port `5429`). When peers are set but `listen` is omitted, the box
    /// binds `0.0.0.0:5429`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    /// Peer firewalls to push conntrack state to — `host` or `host:port` (default
    /// port `5429`). Repeatable.
    #[serde(rename = "peer", default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<String>,
    /// Optional polling interval in seconds. Unset: authenticated 50ms polling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<u64>,
}

impl ConntrackSync {
    /// Default authenticated TCP port for the conntrack-sync socket.
    pub const DEFAULT_PORT: u16 = 5429;

    /// True when no conntrack sync is configured — lets `[system.conntrack-sync]`
    /// be omitted from a saved config.
    pub fn is_empty(&self) -> bool {
        self.listen.is_none() && self.peers.is_empty() && self.interval.is_none()
    }

    /// The `listen` value normalized to `ip:port` for the velstra agent config —
    /// appending the default port when only a host was given, and defaulting the
    /// whole endpoint to `0.0.0.0:PORT` when unset. Returns `None` when not enabled.
    pub fn listen_endpoint(&self) -> Option<String> {
        if self.is_empty() {
            return None;
        }
        Some(match &self.listen {
            Some(l) => with_default_port(l, Self::DEFAULT_PORT),
            None => format!("0.0.0.0:{}", Self::DEFAULT_PORT),
        })
    }

    /// The peers normalized to `ip:port` for the velstra agent config.
    pub fn peer_endpoints(&self) -> Vec<String> {
        self.peers
            .iter()
            .map(|p| with_default_port(p, Self::DEFAULT_PORT))
            .collect()
    }
}

/// Append `:port` to a `host` that has no explicit port; leave a `host:port`
/// (including a bracketed `[v6]:port`) untouched. A bare IPv6 literal (which
/// contains colons but no port) is bracketed and given the default port.
fn with_default_port(host: &str, port: u16) -> String {
    // Already `host:port`? A single trailing `:digits` on an IPv4/hostname, or a
    // bracketed `[v6]:digits`, means a port is present.
    if let Some((h, p)) = host.rsplit_once(':') {
        let has_port = !p.is_empty()
            && p.chars().all(|c| c.is_ascii_digit())
            && (h.starts_with('[') || !h.contains(':'));
        if has_port {
            return host.to_string();
        }
    }
    // A bare IPv6 literal has colons but no port — bracket it.
    if host.parse::<Ipv6Addr>().is_ok() {
        return format!("[{host}]:{port}");
    }
    format!("{host}:{port}")
}

/// A local login account (`[[system.login]]`). Users are reconciled onto the box
/// at commit time (mutableUsers): a named account is created if missing, its SSH
/// keys and (pre-hashed) password are set. The password is for console + sudo;
/// SSH stays key-only unless `[services.ssh] password-authentication` is on.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Login {
    /// The account name (POSIX: starts with a letter, then letters/digits/`-`/`_`).
    pub username: String,
    /// OpenSSH public keys that may log in as this user. Repeatable.
    #[serde(rename = "ssh-key", default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_keys: Vec<String>,
    /// A pre-hashed login password in crypt(3) form (`$6$salt$hash`, as produced by
    /// `mkpasswd -m sha-512`). Never a plaintext password. Unset ⇒ no password
    /// (login only by key). Sets the OS password used for console + sudo.
    #[serde(
        rename = "hashed-password",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub hashed_password: Option<String>,
    /// A base32 TOTP secret (RFC 6238). Set ⇒ this account must give a
    /// six-digit code as well as its password to reach the API or the console.
    ///
    /// Console and API only. A second factor on the serial console would lock
    /// somebody out of the port they reach for when the network is down, and a
    /// second factor on SSH belongs to sshd's own configuration, not here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<String>,
    /// The permission group this account belongs to, for **management access**
    /// (the API and the console). Unset ⇒ an ordinary local account has no
    /// management access. Only the configured builtin `admin` retains its
    /// bootstrap administrator grant, matching its Unix wheel membership.
    /// Directory-only accounts may use `system.aaa.default-group` instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
}

/// A permission group (`[[system.group]]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Group {
    /// The group name accounts point at.
    pub name: String,
    /// What members may do through the management API and the console.
    pub permission: Permission,
}

/// What a group's members may do through the management interfaces.
///
/// Two levels, and deliberately only two. Every finer split invites the question
/// "may this person change *that* setting", which on a firewall is a question
/// about the ruleset rather than about the person — and a permission model that
/// cannot answer it honestly is worse than one that does not pretend to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Permission {
    /// May read everything: the configuration, the status, every `show`.
    /// May change nothing, run no capture, clear no state.
    ReadOnly,
    /// May do anything the CLI can: change the configuration, apply it, clear
    /// run-time state, take a capture.
    ReadWrite,
}

impl Permission {
    /// Whether this permission allows a request that changes something.
    pub fn may_write(self) -> bool {
        matches!(self, Permission::ReadWrite)
    }

    /// The name it is written as, for messages and for `show`.
    pub fn as_str(self) -> &'static str {
        match self {
            Permission::ReadOnly => "read-only",
            Permission::ReadWrite => "read-write",
        }
    }
}

/// Source-address validation (uRPF, RFC 3704) for a zone's interfaces.
///
/// The question it answers is "could this sender's address really be over
/// there?", asked of the routing table: the box looks up a route back to the
/// packet's source and compares it against the interface the packet came in on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SourceValidation {
    /// Accept any source address. The default — this drops traffic, and *which*
    /// traffic depends on the routing table, so it is never switched on for you.
    #[default]
    Disable,
    /// The source must be routable somewhere. Catches addresses that could never
    /// answer, and survives asymmetric routing.
    Loose,
    /// The route back to the source must leave by the interface it arrived on.
    /// This is BCP 38 — the rule that stops a WAN neighbour from claiming a LAN
    /// address, and stops your own network from being a spoofing source. It also
    /// drops legitimate traffic wherever routing is asymmetric (two uplinks, a
    /// VPN that returns by another path), which is what `loose` is for.
    Strict,
}

impl SourceValidation {
    /// The word this mode is written as, in TOML and in `show`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disable => "disable",
            Self::Loose => "loose",
            Self::Strict => "strict",
        }
    }
}

/// Global firewall settings, applied to every firewalled (zoned) interface.
/// These map onto Velstra's per-policy `stateful` / `drop_icmp` / `blocklist`
/// — capabilities the data plane already enforces.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Firewall {
    #[serde(default, skip_serializing_if = "ConntrackTimeouts::is_default")]
    pub conntrack: ConntrackTimeouts,
    /// Stateful inspection: track allowed flows so return traffic comes back
    /// without an explicit rule. On by default (a real firewall default).
    #[serde(default = "default_true")]
    pub stateful: bool,
    /// Drop NEW inbound ICMP at firewalled interfaces (echo requests, etc.);
    /// replies, errors about tracked flows and IPv6 ND/MLD still pass. Off by default
    /// — ICMP is useful (PMTU, ping); turn on to go quiet.
    #[serde(default)]
    pub block_icmp: bool,
    /// Source IPs/CIDRs dropped outright on every firewalled interface — a
    /// global denylist evaluated before any zone posture.
    #[serde(default)]
    pub blocklist: Vec<String>,
    /// The default ingress action a zone inherits when it neither sets its own
    /// `default_action` nor is opened by a broad accept rule. `drop` by default.
    #[serde(default = "default_drop")]
    pub default_action: Action,
    /// Log matched traffic by default (zones inherit this). Off by default.
    #[serde(default)]
    pub log: bool,
    /// Drop a packet the data plane cannot parse, instead of passing it.
    ///
    /// **On by default**, because this appliance denies by default and the two
    /// have to agree: a packet the filter cannot understand is exactly the one a
    /// deny-by-default posture must not admit. It used to be off, on the
    /// reasoning that a firewall should not black-hole traffic because of its
    /// own parsing limits — which is a real argument, and the reason this is a
    /// switch rather than a constant. Turn it off if you would rather an
    /// encapsulation the parser does not know be passed than dropped.
    ///
    /// Applies to the whole box, not per zone: the parse fails before any zone
    /// is known.
    #[serde(default = "default_true")]
    pub fail_closed: bool,
    /// ISO country codes whose addresses are dropped on every firewalled
    /// interface — the global list every zone inherits (roadmap C15 GeoIP).
    ///
    /// This blocks **sources**: it stops those countries reaching you, not you
    /// reaching them. The addresses come from the image's own database, so it
    /// works on an isolated network and changes only when the image does.
    #[serde(default, rename = "geoip-block", skip_serializing_if = "Vec::is_empty")]
    pub geoip_block: Vec<String>,
    /// Source-address validation (uRPF) every zone inherits. `disable` by
    /// default; set it per zone to validate only where it belongs.
    #[serde(
        rename = "source-validation",
        default,
        skip_serializing_if = "SourceValidation::is_disabled"
    )]
    pub source_validation: SourceValidation,
    /// Named address/port groups (aliases) that rules reference by name.
    #[serde(default, skip_serializing_if = "Groups::is_empty")]
    pub group: Groups,
    /// TCP ports a SYN proxy stands in front of (roadmap C15).
    ///
    /// The firewall answers every SYN to these ports itself, with a cookie, and
    /// only opens the real connection once a client returns it — so a SYN flood
    /// costs one reply packet and no state instead of a half-open connection on
    /// the server. Proxied connections trade window scaling, SACK and
    /// timestamps for that; see the handbook.
    #[serde(default, rename = "syn-protect", skip_serializing_if = "Vec::is_empty")]
    pub syn_protect: Vec<SynProtect>,
}

/// Stateful-firewall idle timeouts in seconds, applied live to the data plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct ConntrackTimeouts {
    pub tcp_syn: u32,
    pub tcp_established: u32,
    pub tcp_closing: u32,
    pub udp: u32,
    pub udp_stream: u32,
    pub icmp: u32,
}
impl Default for ConntrackTimeouts {
    fn default() -> Self {
        Self {
            tcp_syn: 30,
            tcp_established: 86400,
            tcp_closing: 30,
            udp: 30,
            udp_stream: 180,
            icmp: 10,
        }
    }
}
impl ConntrackTimeouts {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
    pub fn entries(&self) -> [(&'static str, u32); 6] {
        [
            ("tcp-syn", self.tcp_syn),
            ("tcp-established", self.tcp_established),
            ("tcp-closing", self.tcp_closing),
            ("udp", self.udp),
            ("udp-stream", self.udp_stream),
            ("icmp", self.icmp),
        ]
    }
    pub fn set(&mut self, name: &str, value: Option<u32>) -> Result<()> {
        let defaults = Self::default();
        match name {
            "tcp-syn" => self.tcp_syn = value.unwrap_or(defaults.tcp_syn),
            "tcp-established" => self.tcp_established = value.unwrap_or(defaults.tcp_established),
            "tcp-closing" => self.tcp_closing = value.unwrap_or(defaults.tcp_closing),
            "udp" => self.udp = value.unwrap_or(defaults.udp),
            "udp-stream" => self.udp_stream = value.unwrap_or(defaults.udp_stream),
            "icmp" => self.icmp = value.unwrap_or(defaults.icmp),
            _ => bail!("unknown conntrack timeout {name:?}"),
        }
        self.validate()
    }
    pub fn validate(&self) -> Result<()> {
        for (name, value) in self.entries() {
            anyhow::ensure!(
                (1..=604800).contains(&value),
                "firewall conntrack {name}: must be 1..=604800 seconds"
            );
        }
        Ok(())
    }
}

/// A TCP port protected by the SYN proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SynProtect {
    /// The TCP port to protect.
    pub port: u16,
    /// MSS the synthesised SYN-ACK advertises. Omitted means the untunnelled
    /// Ethernet maximum; lower it where the path is smaller (a tunnel, PPPoE).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mss: Option<u16>,
}

impl SourceValidation {
    /// Serde skip predicate — the default needs no line in a saved config.
    fn is_disabled(&self) -> bool {
        *self == SourceValidation::Disable
    }
}

fn default_true() -> bool {
    true
}

/// Whether `value` serializes exactly as `T::default()` — the value a
/// `#[serde(default)]` field takes back when its table is absent, so omitting
/// it from a saved file loses nothing. Derived from the serializer so a field
/// added later is counted the day it is added; a value that cannot be
/// serialized is never treated as default.
fn serializes_as_default<T: Serialize + Default>(value: &T) -> bool {
    match (
        toml::Value::try_from(value),
        toml::Value::try_from(T::default()),
    ) {
        (Ok(value), Ok(default)) => value == default,
        _ => false,
    }
}

fn default_drop() -> Action {
    Action::Drop
}

impl Default for Firewall {
    fn default() -> Self {
        Firewall {
            conntrack: ConntrackTimeouts::default(),
            stateful: true,
            block_icmp: false,
            blocklist: Vec::new(),
            default_action: Action::Drop,
            fail_closed: true,
            log: false,
            source_validation: SourceValidation::Disable,
            geoip_block: Vec::new(),
            group: Groups::default(),
            syn_protect: Vec::new(),
        }
    }
}

impl Firewall {
    /// True when this is exactly the default posture — used to omit `[firewall]`
    /// from saved configs that never touched it.
    ///
    /// Asked of the serializer, not of a field list: the list fell behind once
    /// (`syn_protect`, DP-31-persist), and an omitted table takes every setting
    /// in it along — the proxy kept running after `commit` and was gone from
    /// `running.toml`, the saved file and the next boot.
    pub fn is_default(&self) -> bool {
        serializes_as_default(self)
    }
}

/// Named firewall groups (aliases): reusable sets of addresses and ports that
/// rules reference by name instead of repeating literals — the VyOS/pfSense
/// "group"/"alias" ergonomic. A rule referencing a group expands at compile time
/// to one data-plane rule per member (addresses stay as CIDRs — a `/24` is one
/// LPM entry, not 256 hosts), so groups cost nothing extra in the data plane.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Groups {
    /// Address groups: name → hosts/CIDRs. Referenced by a rule's `source_group`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub address: BTreeMap<String, Vec<String>>,
    /// Port groups: name → ports/ranges. Referenced by a rule's `port_group`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub port: BTreeMap<String, Vec<PortSpec>>,
    /// Domain groups: name → DNS names, resolved to addresses at apply time and
    /// refreshed on a timer. Referenced by a rule's `source_group` /
    /// `destination_group` exactly like an address group — the apply path folds
    /// the resolved addresses into [`Groups::address`] before the compiler runs,
    /// so a rule never has to know which kind of group it names.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub domain: BTreeMap<String, Vec<String>>,
    /// User groups: name → VPN usernames, resolved at apply time to whatever
    /// addresses those people currently hold and folded into
    /// [`Groups::address`]. A rule naming one says *who*, not where.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub user: BTreeMap<String, Vec<String>>,
    /// Interface groups: named sets of links, for a rule that applies to some
    /// of a zone's interfaces rather than all of them.
    ///
    /// A zone is already a named set of links, so this is for the case a zone
    /// cannot express: two rules over different subsets of the *same* zone.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub interface: BTreeMap<String, Vec<String>>,
    /// MAC groups: hardware addresses, for a rule that names devices rather than
    /// addresses. A device keeps its MAC when its address changes, and cannot
    /// spoof one past the first switch — which is what makes this worth having
    /// beside an address group.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mac: BTreeMap<String, Vec<String>>,
    /// Feed groups: name → HTTPS URLs of published address lists, fetched and
    /// folded into [`Groups::address`] at apply time exactly like a domain
    /// group. The lists worth having — bogons, exit nodes, a provider's own
    /// prefixes — are maintained elsewhere, and one copied in by hand is wrong
    /// within a week without anybody noticing.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub feed: BTreeMap<String, Vec<String>>,
}

impl Groups {
    /// No groups defined (lets `[firewall]` be omitted when untouched).
    pub fn is_empty(&self) -> bool {
        self.address.is_empty()
            && self.port.is_empty()
            && self.domain.is_empty()
            && self.feed.is_empty()
            && self.user.is_empty()
            && self.mac.is_empty()
            && self.interface.is_empty()
    }

    /// Whether `name` is a declared address, domain **or** feed group — all
    /// three share a namespace, since a rule references any of them through the
    /// same field and the apply path folds the latter two into the first.
    pub fn has_address_like(&self, name: &str) -> bool {
        self.address.contains_key(name)
            || self.domain.contains_key(name)
            || self.feed.contains_key(name)
            || self.user.contains_key(name)
    }
}

/// The widest expansion (sources × ports) a single grouped rule may produce —
/// keeps a rule that crosses a big address group with a big port group from
/// flooding the data-plane rule map. Addresses stay as CIDRs, so this is
/// members-times-ports, not hosts-times-ports.
pub const MAX_RULE_EXPANSION: usize = 4096;

/// A named network zone — the trust boundary a firewall reasons about. Zones are
/// arbitrary (`wan`, `lan`, `dmz`, `guest`, `iot`, …); each becomes one Velstra
/// policy. Per-zone posture fields are optional and inherit the global
/// [`Firewall`] defaults when unset, so you can (for example) block ICMP on
/// `wan` but allow it on `lan`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ZoneCfg {
    /// A free-text label for this zone, shown in `show`. Purely documentary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// This zone *is* the appliance: traffic that terminates on the box rather
    /// than passing through it.
    ///
    /// Every other zone is a set of links. This one is a set of addresses — the
    /// ones this box holds — so `to <local zone>` compiles to a destination
    /// match on them. Without it, "what may reach the firewall itself" has no
    /// expression: it is not a link, so it could not be named, and the rules
    /// that govern management access had to be written as zone-wide posture.
    ///
    /// A local zone carries no interface, and validation says so rather than
    /// asking for one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local: bool,
    /// Stateful inspection for this zone (inherits `[firewall] stateful`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stateful: Option<bool>,
    /// Drop inbound ICMP on this zone (inherits `[firewall] block_icmp`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_icmp: Option<bool>,
    /// Source IPs/CIDRs dropped on this zone's interfaces (added to the global
    /// blocklist).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocklist: Vec<String>,
    /// Ingress default action for this zone (inherits `[firewall]
    /// default_action`, else `drop`). An explicit value overrides the
    /// rule-derived posture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_action: Option<Action>,
    /// Log matched traffic for this zone (inherits `[firewall] log`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log: Option<bool>,
    /// Countries dropped on this zone, **added to** the global `geoip-block`
    /// rather than replacing it: a country blocked everywhere should not quietly
    /// become reachable because one zone named a different one.
    #[serde(default, rename = "geoip-block", skip_serializing_if = "Vec::is_empty")]
    pub geoip_block: Vec<String>,
    /// Source-address validation for this zone (inherits `[firewall]
    /// source-validation`).
    #[serde(
        rename = "source-validation",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub source_validation: Option<SourceValidation>,
}

/// A zone's posture after inheriting the global `[firewall]` defaults — the
/// concrete values the compiler emits onto the zone's Velstra policy.
#[derive(Debug, Clone)]
pub struct ResolvedZone {
    pub stateful: bool,
    pub block_icmp: bool,
    pub blocklist: Vec<String>,
    /// An explicit per-zone default-action override; `None` ⇒ the compiler uses
    /// the rule-derived posture (broad accept ⇒ pass) or the firewall default.
    pub default_action: Option<Action>,
    pub log: bool,
    pub source_validation: SourceValidation,
    /// The countries this zone drops: the global list plus the zone's own.
    pub geoip_block: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Interface {
    pub name: String,
    /// A free-text label shown in `show` and rendered as a comment header on the
    /// generated networkd `.network` unit. Purely documentary — never affects the
    /// data plane. `None` for an undocumented interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Administratively disable this interface: networkd keeps the link down
    /// (`[Link] ActivationPolicy=down`) and the compiler drops it from the Velstra
    /// data plane (no policy binding, so no XDP attach). Off by default.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
    /// The zone this interface belongs to (a key in `[zone.*]` / referenced by
    /// rules). `None` for a NIC the system provides but the operator hasn't
    /// assigned yet (it shows up in the config but is not firewalled until a zone
    /// is set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    /// `"dhcp"` or a CIDR like `"10.0.0.1/24"`. `None` if not yet configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Port security (roadmap B12): the hardware address this port is bound to.
    ///
    /// Frames arriving with any other source MAC are dropped by the data plane.
    /// Meant for a port whose far end is not trusted to say who it is — a VM's
    /// tap, a container veth. `None` on an uplink, where the far end is a whole
    /// network and no single address is right.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_mac: Option<String>,
    /// What this port may **send into the box**, in megabits per second
    /// (roadmap B13). Unset ⇒ no ceiling.
    ///
    /// Policing, not shaping, and deliberately named apart from `[qos]`: a qdisc
    /// queues what *leaves* on this link and smooths it, while this drops what
    /// arrives over budget. On a tenant port the second is the one that matters
    /// — a guest that floods costs every other guest on the fabric, and no
    /// amount of queueing on the way out fixes that.
    #[serde(
        default,
        rename = "ingress-limit",
        skip_serializing_if = "Option::is_none"
    )]
    pub ingress_limit: Option<u32>,
    /// Port security: the addresses this port may send from.
    ///
    /// A list, because one port legitimately has several. Each family is
    /// enforced only if at least one address of that family is bound, so binding
    /// an IPv4 address does not silently black-hole a dual-stack guest's IPv6.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bind_addresses: Vec<String>,
    /// The interface's IPv6 address — a static CIDR (`"2001:db8:1::1/64"`),
    /// `"auto"` (accept Router Advertisements / SLAAC), or `"dhcp"` (DHCPv6
    /// client — the typical WAN uplink, which can also request a delegated
    /// prefix). Independent of `address`, so an interface can be dual-stack.
    /// `None` for a v4-only interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address6: Option<String>,
    /// Request a delegated IPv6 prefix (DHCPv6-PD) from the uplink interface
    /// named here — the German-ISP WAN model: the WAN (`address6 = "dhcp"`) gets
    /// a prefix from the ISP, and each `pd-from` interface carves a /64 out of it
    /// and advertises it to its LAN. `None` for an interface that is not a PD
    /// downstream.
    #[serde(default, rename = "pd-from", skip_serializing_if = "Option::is_none")]
    pub pd_from: Option<String>,
    /// The subnet id (0-255) this downstream takes within the delegated prefix —
    /// which /64 of the ISP's block it uses. Defaults to `0`. Set together with
    /// `pd-from`.
    #[serde(default, rename = "pd-subnet", skip_serializing_if = "Option::is_none")]
    pub pd_subnet: Option<u8>,
    /// For an 802.1Q VLAN subinterface: the parent interface it rides on. Set
    /// together with `vlan`. `None` for a physical NIC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// VLAN id (1–4094) for a subinterface. Set together with `parent`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan: Option<u16>,
    /// The VLAN tag protocol for a subinterface (roadmap C14 QinQ): `802.1q`
    /// (the default C-VLAN) or `802.1ad` (an S-VLAN / service tag). Stacking a
    /// `802.1q` VLAN whose `parent` is an `802.1ad` VLAN gives 802.1ad QinQ
    /// (S-tag outer, C-tag inner). Only valid on a VLAN subinterface.
    #[serde(
        default,
        rename = "vlan-protocol",
        skip_serializing_if = "Option::is_none"
    )]
    pub vlan_protocol: Option<String>,
    /// The MACVLAN mode for a `type = "macvlan"` interface (roadmap C14):
    /// `bridge` (default — the sub-interfaces can talk to each other),
    /// `private`, `vepa`, or `passthru`. Only valid on a macvlan interface.
    #[serde(
        default,
        rename = "macvlan-mode",
        skip_serializing_if = "Option::is_none"
    )]
    pub macvlan_mode: Option<String>,
    /// The pre-shared key (hex, 32 chars = 128-bit or 64 chars = 256-bit) for a
    /// `type = "macsec"` interface (roadmap C14, MACsec / 802.1AE L2 encryption).
    /// Both ends of the link share this key. A secret — rendered into the 0600
    /// `.netdev`. Only valid on a macsec interface.
    #[serde(
        default,
        rename = "macsec-key",
        skip_serializing_if = "Option::is_none"
    )]
    pub macsec_key: Option<String>,
    /// The peer's MAC address on the parent link for a `type = "macsec"` interface
    /// — names the receive secure channel (the peer's SCI). Only valid on a macsec
    /// interface.
    #[serde(
        default,
        rename = "macsec-peer",
        skip_serializing_if = "Option::is_none"
    )]
    pub macsec_peer: Option<String>,
    /// When set, networkd runs a built-in DHCP server on this interface, handing
    /// out leases from the interface's own static subnet. Requires a static
    /// `address` (the server needs a subnet to allocate from).
    #[serde(
        default,
        rename = "dhcp-server",
        skip_serializing_if = "Option::is_none"
    )]
    pub dhcp_server: Option<DhcpServer>,
    /// When set, networkd emits IPv6 Router Advertisements on this interface —
    /// the IPv6 counterpart of the DHCP server. LAN hosts autoconfigure (SLAAC)
    /// an address from each advertised prefix and learn this box as their default
    /// router (and, optionally, DNS). Needs no IPv4 address; the router binds an
    /// address from each advertised prefix itself.
    #[serde(
        default,
        rename = "router-advert",
        skip_serializing_if = "Option::is_none"
    )]
    pub router_advert: Option<RouterAdvert>,
    /// For a **virtual L2 device** — a `bridge` or a `bond` this box creates
    /// (rather than a physical NIC). The device is a networkd `.netdev`
    /// (`Kind=bridge`/`bond`); the member NICs are listed on the device in
    /// `members`. A bridge switches its members; a bond aggregates them (mode via
    /// `bond-mode`). Set on the *device* interface, not its members.
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub if_type: Option<IfaceType>,
    /// The member NICs enslaved to this `bridge`/`bond` device — each gets
    /// `Bridge=`/`Bond=` in its own `.network`, derived from this list. Only valid
    /// on a `type = "bridge"`/`"bond"` device; every member must be a declared or
    /// discovered interface, may belong to at most one bond/bridge, and must not
    /// itself be a bond/bridge/VLAN. Empty on a non-device interface.
    #[serde(default, rename = "member", skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<String>,
    /// Bonding mode for a `type = "bond"` device (`"active-backup"`,
    /// `"802.3ad"`, `"balance-rr"`, …). Only meaningful on a bond device;
    /// defaults to `active-backup` when unset.
    #[serde(default, rename = "bond-mode", skip_serializing_if = "Option::is_none")]
    pub bond_mode: Option<String>,
    /// Enable 802.1Q VLAN filtering on a `type = "bridge"` device (networkd
    /// `[Bridge] VLANFiltering=yes`). Only valid on a bridge. When on, each member
    /// port carries its own tagged/untagged VLAN membership (`vlan-tagged` /
    /// `vlan-untagged`). Unset ⇒ a plain, VLAN-unaware bridge.
    #[serde(
        default,
        rename = "vlan-aware",
        skip_serializing_if = "Option::is_none"
    )]
    pub vlan_aware: Option<bool>,
    /// The 802.1Q VLAN ids this port carries **tagged** (one `[BridgeVLAN] VLAN=`
    /// each). Only valid on a member port of a `vlan-aware` bridge. Empty ⇒ the
    /// port carries no tagged VLANs.
    #[serde(default, rename = "vlan-tagged", skip_serializing_if = "Vec::is_empty")]
    pub vlan_tagged: Vec<u16>,
    /// The single **untagged** (PVID + egress-untagged) VLAN id for this port
    /// (`[BridgeVLAN] PVID=`/`EgressUntagged=`). Only valid on a member port of a
    /// `vlan-aware` bridge. `None` ⇒ the port has no untagged VLAN.
    #[serde(
        default,
        rename = "vlan-untagged",
        skip_serializing_if = "Option::is_none"
    )]
    pub vlan_untagged: Option<u16>,
    /// Link MTU in bytes (e.g. `1492` for PPPoE, `9000` for jumbo frames).
    /// `None` leaves the kernel/driver default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    /// Clamp the TCP MSS of segments crossing this link, in bytes, or the string
    /// `"pmtu"` to clamp to whatever the path MTU turns out to be.
    ///
    /// A tunnel is where this bites. The two ends agree an MSS from *their* MTUs
    /// during the handshake, and neither of them knows about the encapsulation
    /// in between — so the session establishes, small requests work, and the
    /// first large response disappears. It looks like an application fault for
    /// as long as it takes somebody to think of MTU. PPPoE is clamped
    /// automatically because its MTU is not negotiable; a WireGuard or GRE link
    /// has to be told.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mss: Option<String>,
    /// Override the link's MAC address (`"52:54:00:12:34:56"`) — MAC cloning, as
    /// some ISPs bind service to the CPE's original MAC. `None` keeps the NIC's
    /// hardware address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    /// Pin this interface's *name* to a NIC by its MAC (`hw-id`).
    ///
    /// Names are assigned in whatever order the kernel probes the devices, so
    /// `eth2` need not be the same card after a reboot, a firmware update or a
    /// card being swapped. On a firewall that is not cosmetic: a zone follows a
    /// name, so a name that moves takes the policy with it.
    #[serde(default, rename = "hw-id", skip_serializing_if = "Option::is_none")]
    pub hw_id: Option<String>,
    /// Per-NIC offload features (`[interface.offload] gro = true`).
    ///
    /// Both directions are real: turning offload on is throughput, turning it
    /// off is the first thing anyone tries when a NIC reorders or corrupts under
    /// load. Applied with `ethtool -K`, which is where the whole set lives —
    /// `systemd.link` covers only some of these switches.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub offload: BTreeMap<String, bool>,
    /// For a **kernel tunnel** (`type = "gre"|"ipip"|"gretap"`, roadmap C3): the
    /// local endpoint address — the underlay source the tunnel packets leave from
    /// (an address configured on this box). Required on a tunnel; `None` on any
    /// other interface. Must be the same family as `remote`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local: Option<String>,
    /// For a kernel tunnel: the remote endpoint address — the far end's underlay
    /// address the tunnel packets are sent to. Required on a tunnel; `None`
    /// otherwise. Must be the same family as `local`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<String>,
    /// Optional GRE key (`type = "gre"|"gretap"`) — a 32-bit tag that demultiplexes
    /// several tunnels sharing the same `local`/`remote` pair; both ends must
    /// agree. Not valid on an `ipip` tunnel (IPIP carries no key). `None` for an
    /// unkeyed tunnel.
    #[serde(default, rename = "key", skip_serializing_if = "Option::is_none")]
    pub tunnel_key: Option<u32>,
    /// Outer TTL for a kernel tunnel's encapsulating packets (`1`–`255`); `0`
    /// inherits the inner packet's TTL. `None` leaves the kernel default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u8>,
    /// The id of a `type = "vti"` interface, matched by the IPsec connection that
    /// binds to it (`1`–`4294967295`). Two links may not share one: the id is how
    /// the kernel decides which SA a packet leaving here belongs to.
    #[serde(default, rename = "vti-key", skip_serializing_if = "Option::is_none")]
    pub vti_key: Option<u32>,
    /// Copy every frame **arriving** on this link to the named interface — port
    /// mirroring, a SPAN port. What an IDS is fed from, and the first thing
    /// anyone reaches for when the packet counters disagree with the story.
    ///
    /// The copy is a copy: the original still goes wherever it was going. A
    /// destination that cannot keep up drops the mirror, not the traffic.
    #[serde(
        default,
        rename = "mirror-ingress",
        skip_serializing_if = "Option::is_none"
    )]
    pub mirror_ingress: Option<String>,
    /// Copy every frame **leaving** this link to the named interface. Set
    /// separately from [`Interface::mirror_ingress`] because one direction is
    /// usually what is wanted — mirroring both doubles the destination's load and
    /// makes a transit flow appear twice.
    #[serde(
        default,
        rename = "mirror-egress",
        skip_serializing_if = "Option::is_none"
    )]
    pub mirror_egress: Option<String>,
    /// A cellular modem on a `type = "wwan"` link (`[interface.wwan]`) — the
    /// bearer it dials. The address comes from `address = "dhcp"` like any other
    /// uplink; this is only what it takes to get the bearer up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wwan: Option<Wwan>,
    /// Wireless on a `type = "wireless"` link (`[interface.wireless]`) — the
    /// radio's own settings, and which side of the air it is on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wireless: Option<Wireless>,
    /// NIC hardware settings applied with `ethtool` (`[interface.ethernet]`) —
    /// link speed and duplex, ring-buffer depth and interrupt coalescing.
    ///
    /// Separate from [`Interface::offload`], which is also `ethtool`, because
    /// these are not switches: each is a number the card may clamp, refuse, or
    /// not implement at all. A card that refuses one draws a warning and the rest
    /// still apply — the alternative is a commit that fails because of a NIC
    /// feature nobody was relying on.
    #[serde(default, skip_serializing_if = "Ethernet::is_empty")]
    pub ethernet: Ethernet,
    /// Spanning tree, timers and multicast on a `type = "bridge"` device
    /// (`[interface.bridge]`). Set on the *bridge*, not on its ports.
    #[serde(default, skip_serializing_if = "BridgeOptions::is_empty")]
    pub bridge: BridgeOptions,
    /// This link's behaviour as a **port of** a bridge (`[interface.bridge-port]`)
    /// — its spanning-tree cost and priority, and whether it learns. Set on the
    /// member, not on the bridge, because each port has its own.
    #[serde(
        default,
        rename = "bridge-port",
        skip_serializing_if = "BridgePort::is_empty"
    )]
    pub bridge_port: BridgePort,
    /// Link-aggregation detail on a `type = "bond"` device (`[interface.bond]`)
    /// — how frames are hashed across members, how failure is detected, and which
    /// member is preferred. The mode itself stays `bond-mode`.
    #[serde(default, skip_serializing_if = "BondOptions::is_empty")]
    pub bond: BondOptions,
    /// Per-link IPv4 behaviour (`[interface.ip]`) — forwarding, ARP and directed
    /// broadcast. Everything here is a property of *this* link rather than of the
    /// box, which is why it is not in `[system]`: a router forwards on its LAN and
    /// answers ARP for absent hosts on exactly one segment, not everywhere.
    #[serde(default, skip_serializing_if = "IpOptions::is_empty")]
    pub ip: IpOptions,
    /// Per-link IPv6 behaviour (`[interface.ipv6]`) — the v6 counterpart of
    /// [`Interface::ip`], plus duplicate-address detection and the link-local
    /// address the kernel forms unasked.
    #[serde(default, skip_serializing_if = "Ip6Options::is_empty")]
    pub ipv6: Ip6Options,
    /// What this link's **DHCPv4 client** sends and accepts (`[interface.dhcp]`).
    /// Only meaningful with `address = "dhcp"`. An ISP that identifies a line by
    /// client-id or hostname makes these the difference between a lease and no
    /// lease.
    #[serde(default, skip_serializing_if = "DhcpClient::is_empty")]
    pub dhcp: DhcpClient,
    /// What this link's **DHCPv6 client** sends and accepts
    /// (`[interface.dhcpv6]`). Only meaningful with `address6 = "dhcp"`.
    #[serde(default, skip_serializing_if = "Dhcp6Client::is_empty")]
    pub dhcpv6: Dhcp6Client,
    /// Egress traffic shaping / queue management on this interface (roadmap C8) —
    /// a `cake` shaper+AQM (the bufferbloat killer for a WAN uplink) or a
    /// `fq_codel` AQM. `None` leaves the kernel default qdisc. Declared as a
    /// sub-table before `pppoe` so it serialises after every scalar interface key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qos: Option<Qos>,
    /// PPPoE client parameters for a `type = "pppoe"` interface — the German
    /// VDSL/fibre WAN model. The session rides over the raw uplink NIC named in
    /// `parent`; `pppoe.username`/`pppoe.password` are the ISP login (the
    /// password is a secret, rendered to a 0600 `chap-secrets`/`pap-secrets`).
    /// `None` for any non-PPPoE interface. Declared last so its TOML sub-table
    /// serialises after every scalar interface key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pppoe: Option<Pppoe>,
}

/// A cellular modem's bearer (`[interface.wwan]`).
///
/// The split is deliberate: this block gets the *bearer* up, and the address
/// comes from `address = "dhcp"` the way it does on any other uplink. A modem is
/// a WAN link that happens to dial, and treating it as its own kind of
/// addressing would mean a second path to the same answer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wwan {
    /// The APN. Required, and the one thing every operator gives you.
    pub apn: String,
    /// PAP/CHAP user, where the operator wants one. Most do not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// PAP/CHAP password. Secret — the rendered dial script holds it and is
    /// written 0600.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// The SIM PIN, where the card has one. Secret, and worth thinking about
    /// before setting: a wrong PIN tried three times locks the card, and a box
    /// that retries a dial on failure is a box that will try three times.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<String>,
    /// `"ipv4"`, `"ipv6"` or `"ipv4v6"`. Unset asks for `ipv4v6`, which every
    /// current network offers and which no longer costs anything where it is
    /// only half available.
    #[serde(default, rename = "ip-type", skip_serializing_if = "Option::is_none")]
    pub ip_type: Option<String>,
}

/// Wireless on a `type = "wireless"` link (`[interface.wireless]`).
///
/// Deliberately the settings an operator sets, and not every flag the radio has.
/// VyOS exposes ~150 nodes here, of which about 130 are the HT/VHT/HE capability
/// trees — a passthrough of hostapd's own switches, each meaningful only with a
/// particular chipset and each able to make a working radio silently refuse to
/// come up. What is here is what decides whether the network exists, who may
/// join it, and on which channel.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wireless {
    /// `"access-point"` (this box makes the network, via hostapd) or
    /// `"station"` (this box joins one, via wpa_supplicant). Required — the two
    /// share almost nothing, and a radio that is neither does nothing.
    pub mode: String,
    /// The network name. Required in both roles: an access point announces it,
    /// a station looks for it.
    pub ssid: String,
    /// The regulatory domain as an ISO 3166 pair (`"DE"`). Required on an access
    /// point, because the channels and powers that are legal are a property of
    /// where the box is, and a radio with no country set is restricted to the
    /// intersection of every regime — which on 5 GHz is almost nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// The channel to use. Unset lets the driver pick, which is right for a
    /// station and wrong for an access point sharing a room with others.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<u8>,
    /// The generation the radio runs: `"b"`, `"g"`, `"a"`, `"n"`, `"ac"` or
    /// `"ax"`. Decides the band as well — `b`/`g`/`n` are 2.4 GHz, `a`/`ac`/`ax`
    /// are 5 GHz — so it has to agree with `channel`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub band: Option<String>,
    /// Do not put the SSID in beacons. Worth knowing that this hides the network
    /// from a casual scan and from nobody else: a client that knows the name
    /// broadcasts it while looking, so a hidden network is announced by its own
    /// clients instead of by its access point.
    #[serde(
        default,
        rename = "hide-ssid",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub hide_ssid: bool,
    /// Stop associated clients from reaching each other over the air. A guest
    /// network wants it; a network with a printer on it does not.
    #[serde(
        default,
        rename = "isolate-stations",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub isolate_stations: bool,
    /// The most clients that may associate at once.
    #[serde(
        default,
        rename = "max-stations",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_stations: Option<u16>,
    /// WPA. Unset means an **open** network, which commit refuses on an access
    /// point: an unencrypted network is not a configuration choice this appliance
    /// makes silently.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wpa: Option<WirelessWpa>,
}

impl Wireless {
    /// True when this radio makes a network rather than joining one.
    pub fn is_access_point(&self) -> bool {
        self.mode == "access-point"
    }
}

/// WPA on a wireless link (`[interface.wireless.wpa]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WirelessWpa {
    /// `"wpa2"`, `"wpa3"`, or `"wpa2+wpa3"` for a transition network that takes
    /// both. WPA and WEP are not offered: both are broken, and offering a broken
    /// cipher is offering to be asked for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// The pre-shared key, 8–63 characters. A secret: the rendered radio config
    /// contains it and is written 0600.
    pub passphrase: String,
}

/// NIC hardware settings applied with `ethtool` (`[interface.ethernet]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ethernet {
    /// Force the link speed in Mbit/s instead of autonegotiating. Needed where
    /// the far side does not negotiate — an old switch port, a media converter,
    /// a direct-attach cable — and a good way to break a working link otherwise.
    /// Requires `duplex`: the two are set together or the card ignores both.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed: Option<u32>,
    /// `full` or `half`, alongside `speed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplex: Option<String>,
    /// Receive ring-buffer depth, in descriptors. Raising it is the first answer
    /// to a NIC dropping packets under burst — visible as `rx_dropped` climbing
    /// while the CPU is idle.
    #[serde(default, rename = "rx-ring", skip_serializing_if = "Option::is_none")]
    pub rx_ring: Option<u32>,
    /// Transmit ring-buffer depth, in descriptors.
    #[serde(default, rename = "tx-ring", skip_serializing_if = "Option::is_none")]
    pub tx_ring: Option<u32>,
    /// Microseconds the card waits before raising a receive interrupt. Higher
    /// trades latency for fewer interrupts; on a firewall forwarding small
    /// packets that trade is usually worth making, and `0` is what a latency-
    /// sensitive link wants.
    #[serde(default, rename = "rx-usecs", skip_serializing_if = "Option::is_none")]
    pub rx_usecs: Option<u32>,
    /// Microseconds before a transmit interrupt.
    #[serde(default, rename = "tx-usecs", skip_serializing_if = "Option::is_none")]
    pub tx_usecs: Option<u32>,
    /// Let the driver vary the receive coalescing itself with load. Mutually
    /// exclusive with a fixed `rx-usecs`: setting both means asking the driver to
    /// both hold a number and change it.
    #[serde(
        default,
        rename = "adaptive-rx",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub adaptive_rx: bool,
    /// The transmit counterpart of [`Ethernet::adaptive_rx`].
    #[serde(
        default,
        rename = "adaptive-tx",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub adaptive_tx: bool,
}

impl Ethernet {
    /// True when this NIC keeps every hardware default.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Spanning tree, timers and multicast on a bridge (`[interface.bridge]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeOptions {
    /// Run the Spanning Tree Protocol. Off by default, and that is the right
    /// default for a bridge whose ports are known: STP costs 30 seconds of
    /// forwarding delay at every link-up. On the moment a loop is possible —
    /// two ports to the same switch, a port an operator can patch anywhere —
    /// it is the difference between a slow start and a broadcast storm.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stp: bool,
    /// This bridge's spanning-tree priority (`0`–`65535`, lower wins the root
    /// election). Only consulted with `stp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    /// Seconds between configuration BPDUs. Only consulted with `stp`.
    #[serde(
        default,
        rename = "hello-time",
        skip_serializing_if = "Option::is_none"
    )]
    pub hello_time: Option<u32>,
    /// Seconds a learned topology is trusted before it is re-elected. Only
    /// consulted with `stp`.
    #[serde(default, rename = "max-age", skip_serializing_if = "Option::is_none")]
    pub max_age: Option<u32>,
    /// Seconds a port spends listening and learning before it forwards. Only
    /// consulted with `stp` — and the reason a port with STP on appears dead for
    /// half a minute after every link-up.
    #[serde(
        default,
        rename = "forward-delay",
        skip_serializing_if = "Option::is_none"
    )]
    pub forward_delay: Option<u32>,
    /// Seconds a learned MAC stays in the forwarding table. Lower notices a moved
    /// host sooner and floods more; `0` disables learning entirely, turning the
    /// bridge into a hub.
    #[serde(
        default,
        rename = "ageing-time",
        skip_serializing_if = "Option::is_none"
    )]
    pub ageing_time: Option<u32>,
    /// Watch IGMP and forward a multicast group only to the ports that asked for
    /// it. Without it every group floods every port, which is what turns one IPTV
    /// or discovery stream into a load on the whole segment.
    #[serde(
        default,
        rename = "igmp-snooping",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub igmp_snooping: bool,
    /// Send IGMP queries from the bridge itself. Snooping needs somebody to ask;
    /// on a segment with no multicast router, nobody does, and the memberships
    /// time out until the groups flood again.
    #[serde(
        default,
        rename = "igmp-querier",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub igmp_querier: bool,
}

impl BridgeOptions {
    /// True when nothing here departs from the kernel default.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// This link's behaviour as a port of a bridge (`[interface.bridge-port]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgePort {
    /// Spanning-tree path cost through this port (`1`–`65535`). What decides
    /// which of two paths to the root is blocked — the whole point of setting it
    /// by hand is to choose the link that is blocked rather than let the speed
    /// heuristic choose it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<u32>,
    /// Spanning-tree port priority (`0`–`63`), the tie-break when two ports have
    /// the same cost.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    /// Learn source MACs on this port. Off makes the port flood-only — what a
    /// monitoring or IDS port wants, so that a device listening there cannot
    /// attract traffic by being seen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub learning: Option<bool>,
}

impl BridgePort {
    /// True when this link is an ordinary bridge port.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Link-aggregation detail on a bond (`[interface.bond]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BondOptions {
    /// How a frame chooses its member: `layer2` (MAC), `layer2+3` (MAC + IP),
    /// `layer3+4` (IP + port), `encap2+3`, `encap3+4`.
    ///
    /// The default `layer2` puts every frame between one pair of MACs on one
    /// member, so a bond between two switches carries a single conversation at
    /// the speed of one link no matter how many are in it. `layer3+4` is what
    /// makes an aggregate behave like the sum of its parts.
    #[serde(
        default,
        rename = "hash-policy",
        skip_serializing_if = "Option::is_none"
    )]
    pub hash_policy: Option<String>,
    /// LACPDU interval: `slow` (30 s, the default) or `fast` (1 s). `fast`
    /// notices a partner that stopped speaking in three seconds instead of ninety.
    #[serde(default, rename = "lacp-rate", skip_serializing_if = "Option::is_none")]
    pub lacp_rate: Option<String>,
    /// The number of members that must be up for the bond itself to be up. `0`
    /// (the default) means one is enough — set it higher where half an aggregate
    /// is worse than none, because the traffic it attracts will not fit.
    #[serde(default, rename = "min-links", skip_serializing_if = "Option::is_none")]
    pub min_links: Option<u16>,
    /// The member preferred while it is up (active-backup and the balance-tlb/alb
    /// modes). Without it, a failover does not fail back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary: Option<String>,
    /// Milliseconds between MII link checks. This is carrier detection: it
    /// notices an unplugged cable and nothing else. Unset, the bond checks every
    /// 100 ms, or not at all when ARP monitoring is configured; `0` turns the
    /// checks off.
    #[serde(
        default,
        rename = "mii-interval",
        skip_serializing_if = "Option::is_none"
    )]
    pub mii_interval: Option<u32>,
    /// Milliseconds between ARP probes to [`BondOptions::arp_target`]. Carrier
    /// detection misses the failure that matters most on an aggregate — a link
    /// that is up and carries nothing, because the switch on the far side is
    /// wedged. ARP monitoring notices it.
    #[serde(
        default,
        rename = "arp-interval",
        skip_serializing_if = "Option::is_none"
    )]
    pub arp_interval: Option<u32>,
    /// The addresses ARP monitoring probes. Something that answers and is reached
    /// *through* the bond — its own gateway, typically.
    #[serde(default, rename = "arp-target", skip_serializing_if = "Vec::is_empty")]
    pub arp_target: Vec<String>,
}

impl BondOptions {
    /// True when nothing here departs from the kernel default.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Per-link IPv4 behaviour (`[interface.ip]`).
///
/// These are the knobs that decide what the *kernel* does with IPv4 on one link,
/// as opposed to what the firewall does with a packet. Most of them are ARP: on a
/// box with several NICs in the same subnet — a firewall, in other words — Linux
/// will by default answer an ARP request on any of them and source an ARP request
/// from whichever address it likes, which is how a redundant pair of links turns
/// into a pair of hosts that disagree about who owns an address.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpOptions {
    /// Do not forward IPv4 *out of* this link. The box stays a router everywhere
    /// else; this link only terminates traffic. A management port is the case:
    /// reachable, and not a path through the box.
    #[serde(
        default,
        rename = "disable-forwarding",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub disable_forwarding: bool,
    /// Answer ARP on this link for addresses that live elsewhere — the box lends
    /// its own MAC to a host that is not on this segment. What makes a router
    /// transparent to a host with a wrong (too wide) netmask.
    #[serde(
        default,
        rename = "proxy-arp",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub proxy_arp: bool,
    /// Proxy ARP *between* ports of the same private VLAN — the isolated-ports
    /// case, where two clients on one segment may only reach each other through
    /// the router. Without it a proxy-ARP router refuses to answer for the segment
    /// it heard the request on.
    #[serde(
        default,
        rename = "proxy-arp-pvlan",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub proxy_arp_pvlan: bool,
    /// How long a reachable ARP entry is trusted before it is probed again, in
    /// seconds. Lower means a moved host or a failed-over VRRP MAC is noticed
    /// sooner, at the cost of ARP traffic.
    #[serde(
        default,
        rename = "arp-cache-timeout",
        skip_serializing_if = "Option::is_none"
    )]
    pub arp_cache_timeout: Option<u32>,
    /// Only answer ARP for an address configured *on this link* (`arp_filter`).
    /// The default answers for any of the box's addresses, so two NICs in one
    /// subnet both reply and the peer's cache depends on which reply arrived last.
    #[serde(
        default,
        rename = "arp-filter",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub arp_filter: bool,
    /// Learn from unsolicited (gratuitous) ARP — create a cache entry for a sender
    /// that was not already known. Speeds up failover; also lets an unasked host
    /// put itself in the table, so it is off by default.
    #[serde(
        default,
        rename = "arp-accept",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub arp_accept: bool,
    /// Choose the *source* address of an ARP request to be on the target's subnet
    /// (`arp_announce = 2`) rather than whatever the outgoing route says. Keeps a
    /// multi-homed router from announcing an address the peer cannot place.
    #[serde(
        default,
        rename = "arp-announce",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub arp_announce: bool,
    /// Only answer an ARP request whose target address is configured on the link
    /// it arrived on (`arp_ignore = 1`) — the reply half of `arp-filter`.
    #[serde(
        default,
        rename = "arp-ignore",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub arp_ignore: bool,
    /// Forward directed broadcasts onto this link — a packet addressed to a
    /// subnet's broadcast address from off-subnet. Wake-on-LAN across a router
    /// wants it; it is also the amplifier half of a smurf attack, so it is off
    /// until asked for.
    #[serde(
        default,
        rename = "directed-broadcast",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub directed_broadcast: bool,
}

impl IpOptions {
    /// True when nothing on this link departs from the kernel default, so the
    /// whole `[interface.ip]` table can be left out of the saved configuration.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Per-link IPv6 behaviour (`[interface.ipv6]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ip6Options {
    /// Do not forward IPv6 out of this link — the v6 half of
    /// [`IpOptions::disable_forwarding`]. Set independently, because a link is
    /// routinely a router for one family and a host for the other.
    #[serde(
        default,
        rename = "disable-forwarding",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub disable_forwarding: bool,
    /// Do not form the automatic link-local (`fe80::`) address on this link.
    /// A link that carries only IPv4 has no use for it, and on a segment with
    /// strict neighbour policy an address nobody configured is an address nobody
    /// audits.
    #[serde(
        default,
        rename = "no-link-local",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub no_link_local: bool,
    /// How many Duplicate Address Detection probes to send before an address is
    /// used. `0` skips DAD entirely — which a point-to-point link can afford and a
    /// shared segment cannot.
    #[serde(
        default,
        rename = "dad-transmits",
        skip_serializing_if = "Option::is_none"
    )]
    pub dad_transmits: Option<u8>,
    /// What to do when DAD fails: `0` keeps the address anyway, `1` disables it
    /// (the default), `2` disables IPv6 on the link. `2` is the honest setting for
    /// a link where a duplicate means somebody else is impersonating this router.
    #[serde(
        default,
        rename = "accept-dad",
        skip_serializing_if = "Option::is_none"
    )]
    pub accept_dad: Option<u8>,
}

impl Ip6Options {
    /// True when nothing on this link departs from the kernel default.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// What this link's DHCPv4 client sends and accepts (`[interface.dhcp]`).
///
/// A residential or business uplink frequently keys the subscriber off one of
/// these fields, and the failure mode when it is missing is not an error message
/// — it is a line that never gets an address.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpClient {
    /// What goes in DHCP option 61, the client identifier: `"mac"` (hardware
    /// type + this link's MAC) or `"duid"` (an RFC 4361 IAID+DUID).
    ///
    /// A choice rather than free text, because that is what actually reaches the
    /// wire. Other vendors let an operator type an arbitrary client-id because
    /// their client is `dhclient`; this box's network layer builds option 61
    /// itself, and an arbitrary string handed to it is discarded without a word.
    ///
    /// The choice is not cosmetic. `mac` keys the lease to the NIC, so it
    /// survives a reinstall; the default `duid` is derived from the machine-id,
    /// so reinstalling the appliance asks for a different lease.
    #[serde(default, rename = "client-id", skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// A fixed DUID for the DHCPv4 client identifier, as colon-separated hex.
    /// Only reaches the wire with `client-id = "duid"`, which is what carries it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duid: Option<String>,
    /// The hostname sent to the server (option 12) — often what appears in the
    /// provider's portal, and what a dynamic-DNS-updating server registers.
    #[serde(default, rename = "host-name", skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
    /// Vendor class identifier (option 60). Provider networks use it to hand a
    /// CPE a different lease from a set-top box on the same wire.
    #[serde(
        default,
        rename = "vendor-class-id",
        skip_serializing_if = "Option::is_none"
    )]
    pub vendor_class_id: Option<String>,
    /// User class (option 77) — the subscriber's own label, where the operator
    /// asked for one.
    #[serde(
        default,
        rename = "user-class",
        skip_serializing_if = "Option::is_none"
    )]
    pub user_class: Option<String>,
    /// Take the address and DNS from the lease, but not DHCP-provided routes
    /// (including classless default routes). For a
    /// second uplink whose route is chosen by policy rather than by whichever
    /// server answered first.
    #[serde(
        default,
        rename = "no-default-route",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub no_default_route: bool,
    /// The metric of the default route this lease installs. Two DHCP uplinks with
    /// the same metric is a coin toss; distinct metrics are a primary and a
    /// backup.
    #[serde(
        default,
        rename = "default-route-distance",
        skip_serializing_if = "Option::is_none"
    )]
    pub default_route_distance: Option<u32>,
    /// Refuse offers from these servers (addresses or CIDRs). The rogue-DHCP
    /// case, and the one where a lab server on the same wire is faster than the
    /// real one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reject: Vec<String>,
}

impl DhcpClient {
    /// True when this link's DHCP client is entirely stock.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// What this link's DHCPv6 client sends and accepts (`[interface.dhcpv6]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dhcp6Client {
    /// A fixed DUID as colon-separated hex, replacing the one derived from this
    /// box's machine-id. Reinstalling the appliance otherwise changes its DUID and
    /// with it the prefix the ISP delegates — every LAN address changes because
    /// the router was rebuilt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duid: Option<String>,
    /// Ask for the address and the reply in one exchange (two messages instead of
    /// four). Faster; not every server implements it.
    #[serde(
        default,
        rename = "rapid-commit",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub rapid_commit: bool,
    /// Ask only for parameters — DNS, NTP, domain — and not for an address. The
    /// stateless case, where the address comes from SLAAC.
    #[serde(
        default,
        rename = "parameters-only",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub parameters_only: bool,
    /// Do not send a RELEASE when the link goes down. Keeps the same address
    /// across a restart on servers that would otherwise hand it to somebody else.
    #[serde(
        default,
        rename = "no-release",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub no_release: bool,
}

impl Dhcp6Client {
    /// True when this link's DHCPv6 client is entirely stock.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// The `type` of a synthesised or client interface. `bridge`/`bond` are
/// **virtual L2 devices** Sentinel creates to enslave members; `wireguard` is a
/// WireGuard tunnel device whose keys + peers are configured under `[[vpn.wireguard]]`;
/// `pppoe` is a PPPoE **client** session brought up over a raw uplink NIC (`parent`);
/// `gre`/`ipip`/`gretap` are **kernel point-to-point tunnels** (roadmap C3) built
/// between two endpoint addresses (`local`/`remote`). Physical NICs and 802.1Q
/// VLAN subinterfaces carry no `type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IfaceType {
    Bridge,
    Bond,
    /// A dummy device (`Kind=dummy`): a link that is always up, carrying an
    /// address that does not depend on any cable. What a router-id, a VRRP
    /// address that must not follow a port, or a service bound to "this box"
    /// wants — a loopback of one's own, addressable from the network.
    Dummy,
    /// A WireGuard tunnel device (`Kind=wireguard`). The private key, listen port
    /// and peers live in the matching [`WireguardTunnel`] under `[[vpn.wireguard]]`.
    Wireguard,
    Pppoe,
    /// A GRE (Generic Routing Encapsulation) L3 tunnel — carries IP, supports an
    /// optional 32-bit `key` to demultiplex several tunnels between the same pair.
    Gre,
    /// An IPIP (IPv4-in-IPv4) L3 tunnel — the simplest encapsulation; no `key`.
    Ipip,
    /// A GRETAP L2 tunnel — GRE carrying Ethernet frames (a virtual bridge port
    /// over GRE); like `gre` but the link is a broadcast-capable L2 device.
    Gretap,
    /// A MACVLAN pseudo-interface (roadmap C14): a virtual NIC with its own MAC
    /// on top of a `parent` physical NIC (`Kind=macvlan` + `[MACVLAN] Mode=`).
    /// Lets one link carry several L2 identities (containers/VMs, a management
    /// address separate from the host, …).
    Macvlan,
    /// A MACsec (802.1AE) device (roadmap C14): a `Kind=macsec` link on a `parent`
    /// NIC that encrypts + authenticates every frame with a pre-shared key. Point
    /// to point; the peer is named by its MAC (`macsec-peer`).
    Macsec,
    /// An L2TPv3 (RFC 3931) static Ethernet pseudowire (roadmap C14): a point-to-
    /// point L2 tunnel between two endpoint IPs (`local`/`remote`) carrying
    /// Ethernet frames over IP. Created imperatively via `ip l2tp` (not networkd);
    /// `key` is the tunnel/session id shared by both ends.
    L2tpv3,
    /// A **route-based IPsec** interface (`vti-key` is its id): a link whose
    /// traffic is encrypted by whichever `[[vpn.ipsec]]` connection binds to it.
    ///
    /// Built as an `xfrm` device rather than the older `vti` netdev the name comes
    /// from. `vti` keys on a mark, is one device per address family, and wants the
    /// endpoints repeated on the link; `xfrm` keys on an interface id, carries both
    /// families on one link, and is what strongSwan's `if_id_in`/`if_id_out` are
    /// built for. The word stays `vti` because that is what the feature is called
    /// everywhere an operator would look it up.
    Vti,
    /// A wireless radio. `[interface.wireless]` says which side of the air it is
    /// on: an access point is run by hostapd, a station by wpa_supplicant.
    Wireless,
    /// A cellular modem. The kernel provides the net device; `[interface.wwan]`
    /// says which bearer to dial.
    Wwan,
}

/// PPPoE client parameters (a `type = "pppoe"` interface). The session is
/// established by `pppd` over the raw uplink NIC (`parent`) with the `rp-pppoe`
/// plugin; the box's WAN address, default route and DNS come from the peer
/// (IPCP). Credentials are the ISP login — the `password` is a secret rendered
/// to a 0600 `chap-secrets`/`pap-secrets`, never world-readable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pppoe {
    /// The PPPoE/PAP/CHAP username (the ISP login, e.g. a German Telekom
    /// `anschlusskennung...@t-online.de`). Required.
    pub username: String,
    /// The PPPoE password. Secret — rendered to a 0600 secrets file, never into
    /// the world-readable peer options. Required.
    pub password: String,
    /// Optional PPPoE service name (`rp_pppoe_service`); most ISPs need none.
    #[serde(
        default,
        rename = "service-name",
        skip_serializing_if = "Option::is_none"
    )]
    pub service_name: Option<String>,
    /// Optional PPPoE access-concentrator name (`rp_pppoe_ac`) to pin the
    /// session to a specific AC; most ISPs need none.
    #[serde(default, rename = "ac-name", skip_serializing_if = "Option::is_none")]
    pub ac_name: Option<String>,
    /// PPP MRU in bytes. Defaults to the interface `mtu` (or 1492 — the classic
    /// PPPoE-over-1500 value, 8 bytes of PPPoE overhead) when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mru: Option<u16>,
}

/// The PPPoE **server** (`[services.pppoe-server]`, roadmap C17) — the other end
/// of [`Pppoe`], and the role a box takes when it is the access concentrator
/// rather than a subscriber.
///
/// One `pppoe-server` listens on a subscriber-facing link; each session it
/// accepts is handed to its own `pppd`, which authenticates the subscriber
/// against the local user list and gives it an address out of the pool. So the
/// two halves of PPPoE in this appliance share their machinery — the same
/// `pppd`, the same secrets files — and differ in which end of the conversation
/// they are.
///
/// **Server credentials are kept apart from client ones.** A `chap-secrets`
/// entry is a table row, not a direction: `alice * secret *` both lets this box
/// log in *as* alice and lets an incoming alice log in *to* it. The server side
/// therefore names itself (`name <ac-name>` in the session options) and its user
/// rows name that server, so an ISP login this box uses upstream can never be
/// used to dial into it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PppoeServer {
    /// The subscriber-facing interface to serve on. Required to run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// The address this box holds inside every session — the subscriber's
    /// gateway. Required to run.
    #[serde(
        default,
        rename = "local-address",
        skip_serializing_if = "Option::is_none"
    )]
    pub local_address: Option<String>,
    /// The first address handed to a subscriber. `pppoe-server` allocates
    /// upwards from here, one per session.
    #[serde(
        default,
        rename = "pool-start",
        skip_serializing_if = "Option::is_none"
    )]
    pub pool_start: Option<String>,
    /// How many sessions may be up at once, which is also how many addresses the
    /// pool holds. Unset ⇒ [`crate::session_links::DEFAULT_SUBSCRIBERS`].
    #[serde(
        default,
        rename = "max-sessions",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_sessions: Option<u16>,
    /// Resolvers handed to subscribers over IPCP. Empty ⇒ none offered, and a
    /// subscriber then needs its own.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<String>,
    /// The PPPoE service name this concentrator offers. Unset ⇒ it answers a
    /// client asking for any service, which is what most subscribers send.
    #[serde(
        default,
        rename = "service-name",
        skip_serializing_if = "Option::is_none"
    )]
    pub service_name: Option<String>,
    /// The access-concentrator name announced in PADO, and the name this box
    /// authenticates *as* — see the note on credentials above. Unset ⇒ the
    /// hostname.
    #[serde(default, rename = "ac-name", skip_serializing_if = "Option::is_none")]
    pub ac_name: Option<String>,
    /// The MTU/MRU offered inside a session. Unset ⇒ 1492, the classic value
    /// once PPPoE's 8 bytes come off a 1500-byte Ethernet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    /// The firewall zone of the subscribers. What holds without one is decided
    /// in [`crate::session_links`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    /// The subscribers this concentrator will accept.
    #[serde(default, rename = "user", skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<PppoeUser>,
}

impl PppoeServer {
    /// True when nothing is configured — lets the whole section be omitted.
    pub fn is_empty(&self) -> bool {
        self.interface.is_none()
            && self.local_address.is_none()
            && self.pool_start.is_none()
            && self.zone.is_none()
            && self.users.is_empty()
    }

    /// How many sessions the server accepts at once.
    pub fn sessions(&self) -> u16 {
        self.max_sessions
            .unwrap_or(crate::session_links::DEFAULT_SUBSCRIBERS)
    }

    /// Whether this box should be running a concentrator at all. Deliberately
    /// stricter than "somebody typed something": without a link, an address of
    /// our own and a pool to hand out, a `pppoe-server` would answer PADI and
    /// then fail every session — which looks to a subscriber exactly like a
    /// broken line rather than an unconfigured one.
    pub fn runnable(&self) -> bool {
        self.interface.is_some() && self.local_address.is_some() && self.pool_start.is_some()
    }
}

/// One subscriber of the [`PppoeServer`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PppoeUser {
    /// The login the subscriber presents (PAP or CHAP; whichever it negotiates).
    pub name: String,
    /// Its secret. Rendered to the 0600 secrets file, never to a world-readable
    /// options file.
    pub password: String,
    /// A fixed address for this subscriber instead of one out of the pool. Unset
    /// ⇒ the next free pool address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
}

/// The Linux bonding modes networkd accepts (`[Bond] Mode=`).
pub const BOND_MODES: &[&str] = &[
    "balance-rr",
    "active-backup",
    "balance-xor",
    "broadcast",
    "802.3ad",
    "balance-tlb",
    "balance-alb",
];

/// The kernel's fallback tunnel devices — each tunnel module auto-creates one of
/// these when it loads (`ip_gre` → `gre0`/`gretap0`, `ipip` → `tunl0`, …). Naming
/// a configured tunnel after a fallback collides with it (networkd reports
/// "Failed to create netdev: File exists"), leaving the unconfigured catch-all in
/// place — which has no `remote`, so it silently black-holes traffic. Reject these
/// names on a tunnel interface and point the operator at a distinct name.
pub const RESERVED_TUNNEL_DEVICES: &[&str] = &[
    "gre0",
    "gretap0",
    "tunl0",
    "erspan0",
    "sit0",
    "ip6tnl0",
    "ip6gre0",
    "ip6gretap0",
];

/// A built-in (systemd-networkd) IPv6 Router Advertiser on an interface — the
/// IPv6 SLAAC counterpart of [`DhcpServer`]. The presence of the block turns RA
/// on; every field refines networkd's defaults. Advertising a prefix lets hosts
/// on the link autoconfigure a global address without any DHCP.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterAdvert {
    /// IPv6 prefixes advertised for SLAAC — each should be a `/64` (the width
    /// stateless autoconfiguration requires). Hosts on the link form an address
    /// in each; the router also binds one from each prefix to this interface
    /// (`Assign=yes`), so no separate IPv6 address is needed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefixes: Vec<String>,
    /// IPv6 DNS servers advertised to clients in the RA (RDNSS). Emitted only
    /// when non-empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<String>,
    /// Set the "Managed address configuration" (M) flag: clients should obtain
    /// their address via DHCPv6 rather than SLAAC. Off by default (pure SLAAC).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub managed: bool,
    /// Set the "Other configuration" (O) flag: clients get other settings (DNS,
    /// NTP …) via DHCPv6 while still forming their address by SLAAC. Off by
    /// default.
    #[serde(
        default,
        rename = "other-config",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub other_config: bool,
    /// Router lifetime, in seconds. `0` advertises this box as *not* a default
    /// router (prefix/DNS only — useful for a pure address/DNS advertiser).
    /// Unset ⇒ networkd's default (a sane nonzero lifetime).
    #[serde(
        default,
        rename = "router-lifetime",
        skip_serializing_if = "Option::is_none"
    )]
    pub router_lifetime: Option<u32>,
    /// Stateful DHCPv6 address pool (roadmap C7). When set, this box hands out
    /// addresses from `[start, end]` over DHCPv6 — a dnsmasq server bound to the
    /// interface, since networkd's DHCP server is IPv4-only. The RA's Managed (M)
    /// flag is forced on so clients obtain their address via DHCPv6 rather than
    /// SLAAC. `None` ⇒ pure SLAAC (prefixes are advertised, no address server).
    #[serde(
        default,
        rename = "dhcp6-pool",
        skip_serializing_if = "Option::is_none"
    )]
    pub dhcp6_pool: Option<Dhcp6Pool>,
}

/// A stateful DHCPv6 address pool on a [`RouterAdvert`] (roadmap C7): the box
/// leases IPv6 addresses in `[start, end]` to clients over DHCPv6 via a dnsmasq
/// server bound to the interface. Both endpoints must be in the same /64 as an
/// advertised prefix; the RA's M flag (forced on) is what makes clients ask.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Dhcp6Pool {
    /// First address of the pool, e.g. `"2001:db8:1::100"`.
    pub start: String,
    /// Last address of the pool, e.g. `"2001:db8:1::1ff"`.
    pub end: String,
    /// Lease time in seconds. The CLI accepts a human duration (`12h`, `1h30m`,
    /// or a bare number of seconds) and stores the resolved seconds here; rendered
    /// as the dnsmasq `dhcp-range` lease field. Unset ⇒ dnsmasq's default.
    #[serde(
        default,
        rename = "lease-time",
        skip_serializing_if = "Option::is_none"
    )]
    pub lease_time: Option<u32>,
}

/// A built-in (systemd-networkd) DHCP server on an interface that carries a
/// static address. All fields are optional refinements of networkd's defaults;
/// the presence of the block is what turns the server on.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DhcpServer {
    /// Offset of the first pool address within the interface's subnet.
    #[serde(
        default,
        rename = "pool-offset",
        skip_serializing_if = "Option::is_none"
    )]
    pub pool_offset: Option<u32>,
    /// Number of addresses in the pool.
    #[serde(default, rename = "pool-size", skip_serializing_if = "Option::is_none")]
    pub pool_size: Option<u32>,
    /// DNS servers advertised to clients (emitted only when non-empty).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<String>,
    /// Default lease time, in seconds. The CLI accepts a human duration
    /// (`12h`, `1h30m`, or a bare number of seconds) and stores the resolved
    /// seconds here; rendered as networkd `DefaultLeaseTimeSec=`.
    #[serde(
        default,
        rename = "lease-time",
        skip_serializing_if = "Option::is_none"
    )]
    pub lease_time: Option<u32>,
    /// The default-router (gateway) address handed to clients (DHCP option 3),
    /// rendered as networkd `[DHCPServer] Router=`. Unset ⇒ networkd advertises
    /// the server's own address (the usual case).
    #[serde(
        default,
        rename = "default-router",
        skip_serializing_if = "Option::is_none"
    )]
    pub default_router: Option<String>,
    /// The domain name handed to clients (DHCP option 15), rendered as a networkd
    /// `[DHCPServer] SendOption=15:string:<domain>`. `None` sends no domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Static host reservations: a fixed address bound to a client MAC. Each
    /// becomes a networkd `[DHCPServerStaticLease]` section. The `name` is a CLI
    /// handle only (networkd keys on MAC + address).
    #[serde(
        default,
        rename = "static-mapping",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub static_mappings: Vec<DhcpStaticLease>,
}

/// A static DHCP reservation on a [`DhcpServer`]: bind `ip` to the client whose
/// hardware address is `mac`. Rendered to a networkd `[DHCPServerStaticLease]`
/// (`MACAddress=` + `Address=`); the `name` is a documentary CLI handle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhcpStaticLease {
    pub name: String,
    pub mac: String,
    pub ip: String,
}

/// A traffic-shaping / queue-management discipline attached to an interface's
/// egress (roadmap C8). `cake` is a combined shaper + AQM + fairness qdisc (the
/// right default for a WAN uplink — one `bandwidth` knob kills bufferbloat);
/// `fq_codel` is a pure flow-queuing AQM with no built-in shaper.
///
/// `cake` is the default: a `bandwidth` is the usual reason for a QoS block,
/// and cake is the only discipline that shapes to one. A block that names no
/// discipline used to be refused at commit, which read as "set but nothing
/// happens" to an operator who never saw the refusal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QosDiscipline {
    #[default]
    Cake,
    FqCodel,
}

/// CAKE path-RTT keywords (`rtt <kw>`) — presets that tune CoDel's target for a
/// link class instead of an explicit time.
pub const CAKE_RTT_KEYWORDS: &[&str] = &[
    "datacentre",
    "lan",
    "metro",
    "regional",
    "internet",
    "oceanic",
    "satellite",
    "interplanetary",
];

/// CAKE diffserv/tin modes (`diffserv <mode>`) — how many priority tins CAKE
/// splits traffic into by DSCP.
pub const CAKE_DIFFSERV_MODES: &[&str] = &[
    "besteffort",
    "precedence",
    "diffserv3",
    "diffserv4",
    "diffserv8",
];

/// Per-interface QoS (roadmap C8). The presence of the block attaches a root
/// qdisc to the interface's egress; which fields are meaningful depends on
/// `discipline` (CAKE shapes + classifies; fq_codel only AQMs). Cross-discipline
/// fields are rejected at validation so a config never silently drops a knob.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Qos {
    /// The queue discipline: `cake` (shaper + AQM, wants `bandwidth`; the
    /// default) or `fq_codel` (AQM only — shape it with an outer qdisc or run
    /// at line rate).
    #[serde(default)]
    pub discipline: QosDiscipline,
    /// Shaping rate — a tc rate like `"100mbit"` / `"20gbit"` (or `"unlimited"`).
    /// **CAKE only** (CAKE's built-in shaper); set it a few % under the link's
    /// true rate so the queue lives here, not in the modem. fq_codel does not
    /// shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth: Option<String>,
    /// CAKE path-RTT hint — a time like `"100ms"` or a keyword
    /// (`internet`, `lan`, …). **CAKE only.**
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt: Option<String>,
    /// CAKE `nat`: look through NAT so per-host fairness keys on the inside (LAN)
    /// address. **CAKE only.**
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nat: bool,
    /// CAKE `ack-filter`: thin redundant TCP ACKs on an asymmetric link (rescues
    /// the tiny upload of an ADSL/VDSL). **CAKE only.**
    #[serde(
        default,
        rename = "ack-filter",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub ack_filter: bool,
    /// CAKE diffserv/tin mode (`besteffort`/`diffserv3`/…). **CAKE only.**
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diffserv: Option<String>,
    /// fq_codel target delay — a time like `"5ms"`. **fq_codel only.**
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// fq_codel interval — a time like `"100ms"`. **fq_codel only.**
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<String>,
    /// fq_codel backlog packet limit. **fq_codel only.**
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

impl Qos {
    /// True for a `cake` qdisc.
    pub fn is_cake(&self) -> bool {
        self.discipline == QosDiscipline::Cake
    }
}

/// A WireGuard peer: the far end of a tunnel, listed under a `[[vpn.wireguard]]`
/// entry (`[[vpn.wireguard.peer]]`). Keys are the standard base64 encoding of 32
/// raw bytes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WgPeer {
    #[serde(rename = "public-key")]
    pub public_key: String,
    #[serde(default, rename = "allowed-ips", skip_serializing_if = "Vec::is_empty")]
    pub allowed_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(
        default,
        rename = "persistent-keepalive",
        skip_serializing_if = "Option::is_none"
    )]
    pub persistent_keepalive: Option<u16>,
    #[serde(
        default,
        rename = "preshared-key",
        skip_serializing_if = "Option::is_none"
    )]
    pub preshared_key: Option<String>,
}

impl Interface {
    /// A WireGuard interface is a `type = "wireguard"` device; its keys + peers
    /// live in the matching [`WireguardTunnel`] under `[[vpn.wireguard]]`.
    pub fn is_wireguard(&self) -> bool {
        self.if_type == Some(IfaceType::Wireguard)
    }
    /// True for a bond device (`type = "bond"`).
    pub fn is_bond(&self) -> bool {
        self.if_type == Some(IfaceType::Bond)
    }
    /// True for a bridge device (`type = "bridge"`).
    pub fn is_bridge(&self) -> bool {
        self.if_type == Some(IfaceType::Bridge)
    }
    /// True for a virtual L2 device (bridge or bond) this box synthesises. A
    /// `pppoe` client is NOT an L2 device (it has no netdev and enslaves no
    /// members), so it is excluded here.
    pub fn is_virtual_l2(&self) -> bool {
        matches!(
            self.if_type,
            Some(IfaceType::Bridge) | Some(IfaceType::Bond)
        )
    }
    /// True for a route-based IPsec interface (`type = "vti"`).
    pub fn is_vti(&self) -> bool {
        self.if_type == Some(IfaceType::Vti)
    }
    /// True for a dummy device (`type = "dummy"`).
    ///
    /// Deliberately *not* folded into [`Interface::is_virtual_l2`]: that
    /// predicate also decides whether an interface may carry `member`s, and a
    /// dummy enslaves nothing. It shares only the fact that both need a
    /// `.netdev` written for them.
    pub fn is_dummy(&self) -> bool {
        self.if_type == Some(IfaceType::Dummy)
    }
    /// True for a PPPoE client interface (`type = "pppoe"`).
    pub fn is_pppoe(&self) -> bool {
        self.if_type == Some(IfaceType::Pppoe)
    }
    /// True for a kernel point-to-point tunnel (`gre`/`ipip`/`gretap`, roadmap C3).
    pub fn is_tunnel(&self) -> bool {
        matches!(
            self.if_type,
            Some(IfaceType::Gre) | Some(IfaceType::Ipip) | Some(IfaceType::Gretap)
        )
    }
    /// True for a tunnel type that carries a GRE key (`gre`/`gretap`); IPIP does not.
    pub fn tunnel_supports_key(&self) -> bool {
        matches!(self.if_type, Some(IfaceType::Gre) | Some(IfaceType::Gretap))
    }
    /// True for a MACVLAN pseudo-interface (`type = "macvlan"`, roadmap C14).
    pub fn is_macvlan(&self) -> bool {
        self.if_type == Some(IfaceType::Macvlan)
    }
    /// True for a MACsec (802.1AE) device (`type = "macsec"`, roadmap C14).
    pub fn is_macsec(&self) -> bool {
        self.if_type == Some(IfaceType::Macsec)
    }
    /// True for an L2TPv3 pseudowire (`type = "l2tpv3"`, roadmap C14).
    pub fn is_l2tpv3(&self) -> bool {
        self.if_type == Some(IfaceType::L2tpv3)
    }
    /// True for a VLAN subinterface (has both `parent` and `vlan`).
    pub fn is_vlan(&self) -> bool {
        self.parent.is_some() && self.vlan.is_some()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Accept,
    Drop,
    Reject,
}

/// An action as the operator writes it, for messages.
pub(crate) fn action_word(action: Action) -> &'static str {
    match action {
        Action::Accept => "accept",
        Action::Drop => "drop",
        Action::Reject => "reject",
    }
}

/// L4 protocol for a port rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
    /// ICMP for IPv4. Carries no port, so a rule naming it matches on the
    /// protocol alone — "let these two zones ping each other" is a rule, not a
    /// zone-wide switch.
    Icmp,
    /// ICMPv6 (IANA 58). Its own protocol, not a flavour of ICMP, and the one
    /// that carries neighbour discovery: an IPv6 segment without it does not
    /// work at all.
    #[serde(rename = "icmpv6", alias = "ipv6-icmp", alias = "icmp6")]
    Icmpv6,
    /// VRRP (IANA 112) — what a redundant pair says to each other.
    Vrrp,
    /// ESP (IANA 50) — the payload half of IPsec.
    Esp,
    /// AH (IANA 51) — the authentication half of IPsec.
    Ah,
    /// GRE (IANA 47).
    Gre,
    /// OSPF (IANA 89) — what an OSPFv2/OSPFv3 adjacency is made of. It rides
    /// directly on IP, so no TCP or UDP rule can describe it: without a name of
    /// its own, a box running an IGP behind `default-action drop` had no way to
    /// admit its own neighbours, and `set protocols ospf …` produced a router
    /// whose hellos its own firewall discarded.
    Ospf,
    /// PIM (IANA 103) — multicast join/prune, its own IP protocol for the same
    /// reason, and configurable here for the same one.
    Pim,
    /// Both TCP and UDP, as one rule. VyOS spells it `tcp_udp` and it earns its
    /// place: a service reached over either — DNS, NTP, a Samba share — is one
    /// decision to an operator, and writing it twice means two rules to keep in
    /// step afterwards. The data plane has no such protocol, so the compiler
    /// emits the pair.
    #[serde(rename = "tcp_udp", alias = "tcp-udp")]
    TcpUdp,
}

impl Proto {
    /// Whether this protocol has ports. Everything else is matched on the
    /// protocol alone; the data plane keys such a rule with port `0`, which is
    /// also what it reads off a packet that has no ports.
    pub fn has_ports(self) -> bool {
        matches!(self, Proto::Tcp | Proto::Udp | Proto::TcpUdp)
    }

    /// What the data plane has to be programmed with. Everything is itself
    /// except `tcp_udp`, which is a convenience of the grammar and becomes the
    /// two rules it stands for.
    pub fn concrete(self) -> &'static [Proto] {
        match self {
            Proto::TcpUdp => &[Proto::Tcp, Proto::Udp],
            Proto::Tcp => &[Proto::Tcp],
            Proto::Udp => &[Proto::Udp],
            Proto::Icmp => &[Proto::Icmp],
            Proto::Icmpv6 => &[Proto::Icmpv6],
            Proto::Vrrp => &[Proto::Vrrp],
            Proto::Esp => &[Proto::Esp],
            Proto::Ah => &[Proto::Ah],
            Proto::Gre => &[Proto::Gre],
            Proto::Ospf => &[Proto::Ospf],
            Proto::Pim => &[Proto::Pim],
        }
    }
}

/// The widest port range a single rule may span (inclusive count). A range is
/// expanded into one data-plane port rule per port at compile time, so this cap
/// keeps a stray `1-65535` from blowing up the map.
pub const MAX_PORT_RANGE: u32 = 1024;

/// A rule's destination-port match: a single port (`443`) or an inclusive range
/// (`"8000-8100"`). In TOML a single port stays a bare integer (`port = 443`) and
/// a range is a string (`port = "8000-8100"`), so existing single-port configs
/// are unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortSpec {
    /// A single destination port.
    Single(u16),
    /// An inclusive `lo..=hi` range.
    Range(u16, u16),
}

impl PortSpec {
    /// Parse the CLI/text form: `"443"` or `"8000-8100"`.
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim();
        if let Some((lo, hi)) = s.split_once('-') {
            let lo: u16 = lo
                .trim()
                .parse()
                .with_context(|| format!("invalid port {lo:?}"))?;
            let hi: u16 = hi
                .trim()
                .parse()
                .with_context(|| format!("invalid port {hi:?}"))?;
            Ok(PortSpec::Range(lo, hi))
        } else {
            let p: u16 = s.parse().with_context(|| format!("invalid port {s:?}"))?;
            Ok(PortSpec::Single(p))
        }
    }

    /// Inclusive `(lo, hi)` bounds.
    pub fn bounds(self) -> (u16, u16) {
        match self {
            PortSpec::Single(p) => (p, p),
            PortSpec::Range(lo, hi) => (lo, hi),
        }
    }

    /// The ports this spec matches, expanded.
    pub fn ports(self) -> std::ops::RangeInclusive<u16> {
        let (lo, hi) = self.bounds();
        lo..=hi
    }

    /// Reject a port 0, an inverted range, or a range wider than [`MAX_PORT_RANGE`].
    pub fn validate(self) -> Result<()> {
        let (lo, hi) = self.bounds();
        if lo == 0 {
            bail!("port 0 is not valid");
        }
        if lo > hi {
            bail!("port range {lo}-{hi} is inverted (start > end)");
        }
        let count = hi as u32 - lo as u32 + 1;
        if count > MAX_PORT_RANGE {
            bail!("port range {lo}-{hi} spans {count} ports, over the {MAX_PORT_RANGE} cap");
        }
        Ok(())
    }
}

/// Serde for a rule's port list, so every shape an operator has already written
/// keeps working: `port = 443` (integer), `port = "8000-8100"` (string),
/// `port = "139,445"` (a list), `port = [80, 443]` (an array).
///
/// It serialises back the way it came in as far as that is possible — one plain
/// port stays an integer — because a config that rewrites itself on every save
/// makes every diff a lie about what changed.
mod port_list {
    use super::PortSpec;
    use serde::Deserialize;
    use serde::de::{Deserializer, Error as _};
    use serde::ser::{SerializeSeq, Serializer};

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Wire {
        One(u16),
        Text(String),
        Many(Vec<PortSpec>),
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<PortSpec>, D::Error> {
        Ok(match Wire::deserialize(d)? {
            Wire::One(p) => vec![PortSpec::Single(p)],
            Wire::Text(t) => {
                let mut out = Vec::new();
                for one in t.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    out.push(PortSpec::parse(one).map_err(D::Error::custom)?);
                }
                out
            }
            Wire::Many(v) => v,
        })
    }

    pub fn serialize<S: Serializer>(v: &[PortSpec], s: S) -> Result<S::Ok, S::Error> {
        match v {
            [PortSpec::Single(p)] => s.serialize_u16(*p),
            [one] => s.serialize_str(&one.to_string()),
            many => {
                let mut seq = s.serialize_seq(Some(many.len()))?;
                for one in many {
                    seq.serialize_element(one)?;
                }
                seq.end()
            }
        }
    }
}

impl std::fmt::Display for PortSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PortSpec::Single(p) => write!(f, "{p}"),
            PortSpec::Range(lo, hi) => write!(f, "{lo}-{hi}"),
        }
    }
}

impl Serialize for PortSpec {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            // A single port round-trips as a bare TOML integer; a range as a string.
            PortSpec::Single(p) => s.serialize_u16(*p),
            PortSpec::Range(lo, hi) => s.serialize_str(&format!("{lo}-{hi}")),
        }
    }
}

impl<'de> Deserialize<'de> for PortSpec {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = PortSpec;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a port number or a \"lo-hi\" range string")
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<PortSpec, E> {
                u16::try_from(v)
                    .map(PortSpec::Single)
                    .map_err(|_| E::custom(format!("port {v} out of range (0–65535)")))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<PortSpec, E> {
                u16::try_from(v)
                    .map(PortSpec::Single)
                    .map_err(|_| E::custom(format!("port {v} out of range (0–65535)")))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<PortSpec, E> {
                PortSpec::parse(v).map_err(|e| E::custom(e.to_string()))
            }
        }
        d.deserialize_any(V)
    }
}

/// A saved rule or setting the boot applied differently from how it is written,
/// because this version refuses it as written (DP-14, audit 2026-11-27 P0-2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct BootLegacy {
    /// The operator-facing sentence: what was refused and what was booted.
    pub(crate) message: String,
    /// The rule as saved, or the path of the setting.
    pub(crate) written: serde_json::Value,
    /// The rule as booted; `None` when it was dropped, and for a setting.
    pub(crate) booted: Option<serde_json::Value>,
}

impl BootLegacy {
    fn new(message: String, written: &Rule, booted: Option<&Rule>) -> Self {
        Self {
            message,
            written: serde_json::to_value(written).unwrap_or_default(),
            booted: booted.map(|b| serde_json::to_value(b).unwrap_or_default()),
        }
    }

    /// A setting that is no rule. The configuration keeps it as written, and
    /// only the renderer leaves it out, so there is nothing to put back. The
    /// value stays out of the note: the file it goes to is world-readable.
    fn setting(path: &str, message: String) -> Self {
        Self {
            message,
            written: serde_json::json!({ "setting": path }),
            booted: None,
        }
    }

    /// A value the load replaced or switched off. The message never holds a
    /// secret, for the same reason as in [`Self::setting`].
    fn changed(message: String) -> Self {
        Self {
            written: serde_json::json!({ "changed": message }),
            message,
            booted: None,
        }
    }

    /// A key the load dropped because this version does not know it.
    fn unknown(path: &str) -> Self {
        Self {
            message: format!(
                "ignoring configuration key `{path}`, which this version of Sentinel does not \
                 recognise (written by a newer version?)"
            ),
            written: serde_json::json!({ "unknown": path }),
            booted: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub name: String,
    /// A free-text label for this rule, shown in `show`. Purely documentary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Administratively disable this rule: the compiler drops it from the Velstra
    /// data plane (no port rule / no effect on the zone's derived posture). Off by
    /// default. Lets an operator park a rule without deleting it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
    /// Source zone name (must be a zone backed by at least one interface).
    pub from: String,
    /// Destination zone name. Optional: without it the rule honestly matches
    /// traffic from `from` toward anywhere — which is exactly what the
    /// datapath enforces today. Setting it declares zone-pair intent and
    /// draws a commit warning until the datapath can match on egress zone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    pub action: Action,
    /// With `port`, makes this a **port rule** (a specific proto/port);
    /// without, it is a **broad** rule that sets the from-zone's posture.
    #[serde(default)]
    pub proto: Option<Proto>,
    /// The destination ports this rule matches: a single port (`port = 443`), an
    /// inclusive range (`port = "8000-8100"`), or several of either
    /// (`port = "139,445"`).
    ///
    /// A list is not sugar. Services that are one service to an operator are
    /// several ports to a firewall — SMB is 139 and 445, IPMI is a handful —
    /// and writing them as separate rules means separate rules to keep in step
    /// afterwards. A named `port-group` is the right answer once the same set
    /// appears twice; this is the answer the first time.
    #[serde(default, with = "port_list", skip_serializing_if = "Vec::is_empty")]
    pub port: Vec<PortSpec>,
    /// The ICMP or ICMPv6 message type this rule matches, by name
    /// (`echo-request`) or by number. Absent means every type, which is what a
    /// rule naming only `icmp` has always meant.
    ///
    /// A name resolves against the rule's own protocol, because the two
    /// numberings disagree: `echo-request` is 8 in ICMP and 128 in ICMPv6, and
    /// `time-exceeded` is 11 and 3. Writing the name rather than the number is
    /// therefore both the readable choice and the portable one.
    #[serde(default, rename = "icmp-type", skip_serializing_if = "Option::is_none")]
    pub icmp_type: Option<String>,
    /// Match the sender's hardware address, by naming a `[firewall.group.mac]`.
    ///
    /// A verdict on the device, not a condition that combines with a protocol or
    /// a port: the data plane consults MACs once from the Ethernet header rather
    /// than as a dimension of its rule tries, and pretending otherwise would give
    /// a rule that reads narrow and matches everything.
    #[serde(
        default,
        rename = "source-mac-group",
        skip_serializing_if = "Option::is_none"
    )]
    pub source_mac_group: Option<String>,
    /// Apply this rule only on the links in a `[firewall.group.interface]`.
    ///
    /// The interface is matched in the data plane's rule key, so a scoped rule
    /// and an unscoped one are different entries — and the scoped one wins,
    /// because naming the link is the more specific statement.
    #[serde(
        default,
        rename = "interface-group",
        skip_serializing_if = "Option::is_none"
    )]
    pub interface_group: Option<String>,
    /// Restrict this rule to one address family (`ipv4` / `ipv6`). Absent means
    /// both, which is what a rule with no address constraint has always meant.
    ///
    /// This is the answer to two rule sets sharing a name: instead of a second
    /// namespace, a rule says which family it is for. A rule that pins an
    /// address already implies its family and needs nothing here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    /// The direction this rule applies in: `in` (traffic arriving from the
    /// `from` zone), `out` (traffic leaving through that zone's links) or
    /// `both`. Absent means `in` — what `from <zone>` says. It used to mean
    /// both, which made `from wan proto tcp port 25 drop` also stop LAN hosts
    /// sending mail out through WAN (release audit DP-15).
    ///
    /// `out` is the only way to describe traffic **this box originates**: the
    /// egress hook is where a locally-generated packet is seen, and rules that
    /// only ever run on arrival cannot say anything about it. Both IPv4 and IPv6
    /// are enforced by the egress hooks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    /// Log packets matching this (port) rule, independent of the zone's `log`.
    /// Off by default; only meaningful on a port rule.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub log: bool,
    /// Optional source-address constraint — an IPv4 CIDR (`"10.0.0.0/24"`) or a
    /// bare host (`"198.51.100.7"`). Absent means "from any source". Only
    /// meaningful on a port rule; a more specific source wins over `from any`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Reference an address group (`[firewall.group.address]`) as the source
    /// constraint instead of an inline `source` — mutually exclusive with it.
    #[serde(
        default,
        alias = "source-group",
        skip_serializing_if = "Option::is_none"
    )]
    pub source_group: Option<String>,
    /// Optional destination-address constraint — an IPv4 CIDR or a bare host, same
    /// forms as `source`. Absent means "to any destination", and a more specific
    /// constraint wins over a less specific one whichever end it names.
    ///
    /// Mutually exclusive with `source`/`source-group`: the data plane ranks each
    /// end in its own longest-prefix table and one rule cannot sit in both, so a
    /// rule naming both ends is refused rather than half-enforced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    /// Reference an address group as the destination constraint instead of an
    /// inline `destination` — mutually exclusive with it.
    #[serde(
        default,
        alias = "destination-group",
        skip_serializing_if = "Option::is_none"
    )]
    pub destination_group: Option<String>,
    /// Rate-limit the **new** flows this rule admits, in packets per second.
    /// Absent means unlimited. Only meaningful on an `accept` rule — a limit on a
    /// drop rule would throttle traffic that is refused anyway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// How much idle time the limit may bank, in packets. Defaults to one second's
    /// worth of `limit`, which is what an operator means by "100 a second"; a burst
    /// of one would meter every single packet instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst: Option<u32>,
    /// Reference a port group (`[firewall.group.port]`) instead of an inline
    /// `port`/range — mutually exclusive with it.
    #[serde(default, alias = "port-group", skip_serializing_if = "Option::is_none")]
    pub port_group: Option<String>,
    /// Time-based activation (roadmap C15): the rule is only in force during this
    /// weekly schedule (local time). Enforced at compile time — the compiler emits
    /// the rule only while the window is open, and a systemd timer re-applies at the
    /// window boundaries. Absent means "always active".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<Schedule>,
}

/// A weekly time window a firewall rule is active in (roadmap C15). Times are the
/// box's **local** time, `"HH:MM"`, and the window does not span midnight
/// (`start < end`). `days` lists the weekdays it applies on.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Schedule {
    /// Weekdays the window is open on (at least one).
    pub days: Vec<Day>,
    /// Window start, local `"HH:MM"` (inclusive).
    pub start: String,
    /// Window end, local `"HH:MM"` (exclusive).
    pub end: String,
}

/// A day of the week, `tm_wday`-compatible (`Sun` = 0).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Day {
    Sun,
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
}

impl Day {
    /// The libc `tm_wday` value (Sunday = 0) — matches `localtime_r`.
    pub fn wday(self) -> i32 {
        match self {
            Day::Sun => 0,
            Day::Mon => 1,
            Day::Tue => 2,
            Day::Wed => 3,
            Day::Thu => 4,
            Day::Fri => 5,
            Day::Sat => 6,
        }
    }
    /// The systemd `OnCalendar` day abbreviation.
    pub fn calendar(self) -> &'static str {
        match self {
            Day::Sun => "Sun",
            Day::Mon => "Mon",
            Day::Tue => "Tue",
            Day::Wed => "Wed",
            Day::Thu => "Thu",
            Day::Fri => "Fri",
            Day::Sat => "Sat",
        }
    }
    /// Parse a lowercase day name (`"mon"`), or `None`.
    pub fn parse(s: &str) -> Option<Day> {
        Some(match s {
            "sun" => Day::Sun,
            "mon" => Day::Mon,
            "tue" => Day::Tue,
            "wed" => Day::Wed,
            "thu" => Day::Thu,
            "fri" => Day::Fri,
            "sat" => Day::Sat,
            _ => return None,
        })
    }
}

/// Parse an `"HH:MM"` local time into minutes since midnight (`0..=1439`), or
/// `None` if malformed / out of range.
pub(crate) fn parse_hhmm(s: &str) -> Option<u16> {
    let (h, m) = s.split_once(':')?;
    let h: u16 = h.parse().ok()?;
    let m: u16 = m.parse().ok()?;
    if h > 23 || m > 59 {
        return None;
    }
    Some(h * 60 + m)
}

impl Schedule {
    /// Whether the window is open on `wday` (`tm_wday`, Sun = 0) at `minute`
    /// (minutes since local midnight). Pure — the caller supplies the clock.
    pub fn is_active_at(&self, wday: i32, minute: u16) -> bool {
        let (Some(start), Some(end)) = (parse_hhmm(&self.start), parse_hhmm(&self.end)) else {
            return false;
        };
        self.days.iter().any(|d| d.wday() == wday) && minute >= start && minute < end
    }

    /// Whether the window is open right now, in the box's local time.
    pub fn is_active_now(&self) -> bool {
        unsafe extern "C" {
            fn tzset();
        }
        // `localtime_r` alone keeps the zone it read first, and this process may
        // have set another one since.
        // SAFETY: no arguments; it reads the environment, which only unit tests
        // change.
        unsafe { tzset() };
        // SAFETY: `localtime_r` fills a caller-owned `tm` from a `time_t`; both
        // pointers are valid for the call.
        let now = unsafe { libc::time(std::ptr::null_mut()) };
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        unsafe { libc::localtime_r(&now, &mut tm) };
        let minute = (tm.tm_hour * 60 + tm.tm_min) as u16;
        self.is_active_at(tm.tm_wday, minute)
    }
}

impl Rule {
    /// A broad zone rule (no proto/port) — sets the from-zone's default posture.
    pub fn is_broad(&self) -> bool {
        self.proto.is_none() && self.port.is_empty() && self.port_group.is_none()
    }
    /// A rule the data plane carries as a `(protocol, port)` entry: a literal
    /// port or a port group on TCP/UDP, or any of the port-less protocols, which
    /// match on the protocol alone with the port left at `0`.
    pub fn is_port_rule(&self) -> bool {
        match self.proto {
            None => false,
            Some(p) if p.has_ports() => !self.port.is_empty() || self.port_group.is_some(),
            Some(_) => true,
        }
    }

    /// The source constraints this rule matches, expanding a `source_group`
    /// (each member becomes its own data-plane rule). `None` means "from any";
    /// an unknown group name resolves to nothing (validation rejects it first).
    pub fn resolved_sources(&self, groups: &Groups) -> Vec<Option<String>> {
        if let Some(g) = &self.source_group {
            groups
                .address
                .get(g)
                .map(|m| m.iter().cloned().map(Some).collect())
                .unwrap_or_default()
        } else if let Some(s) = &self.source {
            vec![Some(s.clone())]
        } else {
            vec![None]
        }
    }

    /// The destination constraints this rule matches, expanding a
    /// `destination_group`. `None` means "to any"; mirrors [`Self::resolved_sources`].
    pub fn resolved_destinations(&self, groups: &Groups) -> Vec<Option<String>> {
        if let Some(g) = &self.destination_group {
            groups
                .address
                .get(g)
                .map(|m| m.iter().cloned().map(Some).collect())
                .unwrap_or_default()
        } else if let Some(d) = &self.destination {
            vec![Some(d.clone())]
        } else {
            vec![None]
        }
    }

    /// The ports this rule matches, expanding a `port_group` or a single
    /// spec/range into concrete ports.
    pub fn resolved_ports(&self, groups: &Groups) -> Vec<u16> {
        if let Some(g) = &self.port_group {
            groups
                .port
                .get(g)
                .map(|specs| specs.iter().flat_map(|p| p.ports()).collect())
                .unwrap_or_default()
        } else if !self.port.is_empty() {
            self.port.iter().flat_map(|p| p.ports()).collect()
        } else if self.proto.is_some_and(|p| !p.has_ports()) {
            // One entry at port 0: the data plane reads 0 off a packet that has
            // no ports, so this is the key that matches every packet of this
            // protocol under the rule's address constraints.
            vec![0]
        } else {
            Vec::new()
        }
    }
}

/// The settings of a document this version does not know, as `serde_ignored`
/// spells their paths. A type of its own for a reader that must not repeat
/// every name (`seed_refusal`).
#[derive(Debug)]
pub(crate) struct UnknownSettings(pub(crate) Vec<String>);

impl std::fmt::Display for UnknownSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<String> = self.0.iter().map(|path| format!("`{path}`")).collect();
        write!(
            f,
            "unknown field {}: not a setting this version of Sentinel knows",
            names.join(", ")
        )
    }
}

impl std::error::Error for UnknownSettings {}

/// What an unrecognised configuration key means to a parse.
///
/// The distinction the old `#[serde(deny_unknown_fields)]` could not draw,
/// because it was a compile-time property of the structs and the same structs
/// are read by both a strict `config check` and a must-not-fail boot apply. See
/// [`Appliance::parse_toml`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum UnknownKeys {
    /// An unknown key fails the parse, naming the key. For anything a person
    /// initiates.
    Reject,
    /// An unknown key is logged and dropped, and a value this version refuses
    /// is neutralised with an error. For a boot-time apply of a saved config,
    /// where an unconfigured appliance is the worse outcome.
    Warn,
    /// As [`Self::Warn`] without a word: a service that reads the saved
    /// configuration again and again. The boot has said it.
    Quiet,
    /// As [`Self::Quiet`], but an unknown key fails: whether an image may stay.
    /// It would run without a setting another image applied.
    Verdict,
}

impl UnknownKeys {
    /// Whether a value this version refuses is neutralised rather than refused.
    fn tolerant(self) -> bool {
        self != UnknownKeys::Reject
    }

    /// The same leniency, for a forbidden character in a received document.
    fn screen(self) -> crate::textcheck::Screen {
        if self.tolerant() {
            crate::textcheck::Screen::Neutralise
        } else {
            crate::textcheck::Screen::Refuse
        }
    }
}

impl Appliance {
    /// Parse and validate a config from TOML text.
    pub fn from_toml(toml_text: &str) -> Result<Self> {
        Self::parse_toml(toml_text, UnknownKeys::Reject)
    }

    /// Parse and validate a config from JSON text.
    pub fn from_json(json_text: &str) -> Result<Self> {
        Self::parse_json(json_text, UnknownKeys::Reject)
    }

    /// Parse TOML, deciding what an unrecognised key means with `unknown`.
    ///
    /// The strictness that catches a typo used to live on the structs, as
    /// `#[serde(deny_unknown_fields)]` on every one — which is right for a
    /// person editing a config and catastrophic for a machine applying a saved
    /// one. A `deny` is compile-time: it cannot tell `config check` (where an
    /// unknown key is a mistake to refuse) from a boot-time apply (where an
    /// unknown key must not keep the appliance from coming up). So strictness
    /// moved here, to the caller's choice, and the structs merely *ignore* what
    /// they do not know — `serde_ignored` reports each ignored path and this
    /// decides whether that is a refusal or a warning.
    fn parse_toml(toml_text: &str, unknown: UnknownKeys) -> Result<Self> {
        Self::parse_toml_noted(toml_text, unknown).map(|(appliance, _)| appliance)
    }

    /// [`Self::parse_toml`], also returning what a lenient load neutralised.
    fn parse_toml_noted(toml_text: &str, unknown: UnknownKeys) -> Result<(Self, Vec<BootLegacy>)> {
        // The document as received, before serde has a chance to drop a field a
        // `skip_serializing_if` would later hide from `validate` (CTRL-08).
        if let Some(screened) = crate::textcheck::screen_toml(toml_text, unknown.screen())? {
            return Self::parse_screened(screened, unknown);
        }
        let mut ignored = Vec::new();
        let de = toml::Deserializer::parse(toml_text).context("parsing TOML config")?;
        let appliance: Appliance =
            serde_ignored::deserialize(de, |path| ignored.push(path.to_string()))
                .context("parsing TOML config")?;
        appliance.admitted(&ignored, unknown)
    }

    /// The JSON half of [`Self::parse_toml`].
    fn parse_json(json_text: &str, unknown: UnknownKeys) -> Result<Self> {
        Self::parse_json_noted(json_text, unknown).map(|(appliance, _)| appliance)
    }

    /// [`Self::parse_json`], also returning what a lenient load neutralised.
    fn parse_json_noted(json_text: &str, unknown: UnknownKeys) -> Result<(Self, Vec<BootLegacy>)> {
        if let Some(screened) = crate::textcheck::screen_json(json_text, unknown.screen())? {
            return Self::parse_screened(screened, unknown);
        }
        let mut ignored = Vec::new();
        let mut de = serde_json::Deserializer::from_str(json_text);
        let appliance: Appliance =
            serde_ignored::deserialize(&mut de, |path| ignored.push(path.to_string()))
                .context("parsing JSON config")?;
        de.end().context("trailing data after JSON config")?;
        appliance.admitted(&ignored, unknown)
    }

    /// Parse a document [`crate::textcheck`] took forbidden characters out of.
    fn parse_screened(
        (json, said): (String, Vec<String>),
        unknown: UnknownKeys,
    ) -> Result<(Self, Vec<BootLegacy>)> {
        if unknown == UnknownKeys::Warn {
            for message in &said {
                eprintln!("error: {message}");
            }
        }
        let (appliance, later) = Self::parse_json_noted(&json, unknown)?;
        let notes = said.into_iter().map(BootLegacy::changed);
        Ok((appliance, notes.chain(later).collect()))
    }

    /// The second half of either parser: what a parsed document needs before it
    /// may be used, with a note for all a lenient load left out or changed.
    fn admitted(
        mut self,
        ignored: &[String],
        unknown: UnknownKeys,
    ) -> Result<(Self, Vec<BootLegacy>)> {
        // "unknown field" is the phrasing the strict path has always used — an
        // operator greps for it, and a test asserts it — so it is kept verbatim
        // even though the check now lives here rather than in serde.
        if !ignored.is_empty() && matches!(unknown, UnknownKeys::Reject | UnknownKeys::Verdict) {
            return Err(UnknownSettings(ignored.to_vec()).into());
        }
        self.normalize();
        let mut notes = Vec::new();
        if unknown.tolerant() {
            let refused = crate::fieldcheck::quarantine(&mut self);
            let refused: Vec<_> = refused.into_iter().map(BootLegacy::changed).collect();
            let legacy = self.neutralise_for_boot_noted();
            // A saved config is being applied, not checked. Name each dropped
            // key on stderr — systemd carries it into the journal, so a rollback
            // that silently ignored a newer field still leaves a trail — and
            // keep the rest of the configuration, which is the whole point:
            // coming up and warning beats coming up blank.
            let dropped: Vec<_> = ignored.iter().map(|p| BootLegacy::unknown(p)).collect();
            if unknown == UnknownKeys::Warn {
                for note in &dropped {
                    eprintln!("warning: {}", note.message);
                }
                for note in refused.iter().chain(&legacy) {
                    eprintln!("error: {}", note.message);
                }
            }
            notes = [dropped, refused, legacy].concat();
        }
        self.validate()?;
        Ok((self, notes))
    }

    /// Fill in inferred VLAN `parent`/`vlan` from a `<parent>.<id>` interface name
    /// (both derived from the name only when unset and the interface carries no
    /// `type`; explicit values always win, and a name/value mismatch is caught by
    /// [`Self::validate`]). Runs before validation so a bare
    /// `interface eth0.20 address …` works without repeating parent/vlan.
    pub fn normalize(&mut self) {
        for iface in &mut self.interfaces {
            if iface.if_type.is_some() || iface.parent.is_some() || iface.vlan.is_some() {
                continue;
            }
            if let Some((parent, id)) = iface.name.rsplit_once('.') {
                if parent.is_empty() {
                    continue;
                }
                if let Ok(vlan) = id.parse::<u16>()
                    && (1..=4094).contains(&vlan)
                {
                    iface.parent = Some(parent.to_string());
                    iface.vlan = Some(vlan);
                }
            }
        }
    }

    /// Load and validate a config file, picking the format by extension
    /// (`.json` → JSON, anything else → TOML).
    pub fn load(path: &Path) -> Result<Self> {
        let text = read_config_text(path)?;
        if path.extension().and_then(|e| e.to_str()) == Some("json") {
            Self::from_json(&text)
        } else {
            Self::from_toml(&text)
        }
    }

    /// Operational views use the last successfully applied intent, not an
    /// older boot file. A corrupt/inaccessible runtime snapshot is an error,
    /// never permission to silently report a different firewall configuration.
    pub fn load_active(path: &Path) -> Result<Self> {
        Self::load_active_at(path, Path::new(crate::session::Session::RUNNING))
    }

    pub(crate) fn load_active_at(path: &Path, running: &Path) -> Result<Self> {
        match crate::session::Session::read_running_at(running)? {
            Some(text) => Self::from_toml(&text).context("validating active configuration"),
            // Nothing committed since boot: the box runs what it booted.
            None => {
                let text = crate::session::Session::read_running_at(path)?
                    .context("saved configuration is missing")?;
                Self::own(path, &text)
            }
        }
    }

    /// Load a **saved** configuration for a boot-time apply, tolerating keys this
    /// version does not know.
    ///
    /// The strict [`Self::load`] is right everywhere a person is asking a
    /// question — `config check`, `show`, an interactive edit — because there an
    /// unknown key is a mistake to surface. It is wrong at the one place the
    /// appliance applies its *own* saved config on the way up: a key the schema
    /// does not recognise there is almost always a field a newer image wrote and
    /// this one has not learned, and refusing it turns an A/B rollback — the
    /// thing reached for when a box is already in trouble — into a box that
    /// comes up with no configuration at all. This warns about each such key (to
    /// the journal) and applies the rest. A genuinely malformed config still
    /// fails, because only *unknown keys* are tolerated, never a value that does
    /// not parse or does not validate.
    pub fn load_lenient(path: &Path) -> Result<Self> {
        let text = read_config_text(path)?;
        Self::saved_lenient(path, &text)
    }

    /// [`Self::load_lenient`] for text already read from `path` (whose
    /// extension picks the format). For the box's **own** saved configuration
    /// only — the boot apply and an operator's `configure` session, which must
    /// never be locked out by an update that tightened a rule (audit 8b6181,
    /// CTRL-08). A document *received* from the API, a peer or a fleet
    /// controller stays strict.
    pub(crate) fn saved_lenient(path: &Path, text: &str) -> Result<Self> {
        Self::saved_lenient_noted(path, text).map(|(appliance, _)| appliance)
    }

    /// [`Self::saved_lenient`], also returning each rule the load booted
    /// differently from how it is written — what `sentinel-boot` publishes.
    pub(crate) fn saved_lenient_noted(path: &Path, text: &str) -> Result<(Self, Vec<BootLegacy>)> {
        Self::saved_noted(path, text, UnknownKeys::Warn)
    }

    fn saved_noted(
        path: &Path,
        text: &str,
        unknown: UnknownKeys,
    ) -> Result<(Self, Vec<BootLegacy>)> {
        if path.extension().and_then(|e| e.to_str()) == Some("json") {
            Self::parse_json_noted(text, unknown)
        } else {
            Self::parse_toml_noted(text, unknown)
        }
    }

    /// [`Self::load_lenient`], also returning what it neutralised.
    pub(crate) fn load_lenient_noted(path: &Path) -> Result<(Self, Vec<BootLegacy>)> {
        let text = read_config_text(path)?;
        Self::saved_lenient_noted(path, &text)
    }

    /// [`Self::load_lenient`] without a word, for a service of the box that reads
    /// the saved configuration while it runs. Strict there would mean that a
    /// value the boot tolerated stops alerts, refreshes or the update check
    /// until somebody commits; loud would fill the journal at every read.
    pub(crate) fn load_own(path: &Path) -> Result<Self> {
        Self::own(path, &read_config_text(path)?)
    }

    /// [`Self::load_own`] for text already read from `path`.
    pub(crate) fn own(path: &Path, text: &str) -> Result<Self> {
        Self::saved_noted(path, text, UnknownKeys::Quiet).map(|(appliance, _)| appliance)
    }

    /// The saved configuration as this image boots it, for the verdict that
    /// lets an image stay: what a commit would refuse is noted, a key this
    /// version does not know is an error that names it.
    pub(crate) fn load_for_verdict(path: &Path) -> Result<(Self, Vec<BootLegacy>)> {
        Self::saved_noted(path, &read_config_text(path)?, UnknownKeys::Verdict)
    }

    /// The virtual IPv4 address a segment's clients should use as their gateway:
    /// a VRRP address held on `iface` that lies inside its static subnet.
    ///
    /// A first-hop redundancy group exists so the gateway outlives any one
    /// router. Handing clients a member's own address instead — which is what
    /// networkd's DHCP server does when told nothing — undoes that for every
    /// DHCP client on the segment.
    pub(crate) fn segment_virtual_ipv4(&self, iface: &Interface) -> Option<String> {
        let subnet = iface.address.as_deref().filter(|a| *a != "dhcp")?;
        self.protocols
            .vrrp
            .iter()
            .filter(|v| v.address_interface.as_deref().unwrap_or(&v.interface) == iface.name)
            .flat_map(|v| v.virtual_address.iter())
            .find(|vip| ipv4_in_cidr(vip, subnet).unwrap_or(false))
            .cloned()
    }

    /// DHCP on a leased HA pair. Leases are not replicated between members, so
    /// the design is that only the lease owner serves: the standby's data links
    /// are fenced by the HA guard, which drops a DISCOVER before the standby's
    /// server can hear it, and networkd derives each client's address from a
    /// hash of its identifier, so the new owner tends to hand a returning client
    /// the address it already had.
    ///
    /// Two configurations break that, and both are refused rather than warned
    /// about, because each fails exactly when the pair is needed:
    /// - a server on a link outside the fence (the control link) runs on both
    ///   members at once, from one pool, onto one segment — duplicate leases by
    ///   construction;
    /// - a server with no gateway to hand out but the member's own address
    ///   leaves every client pointing at a dead router after failover.
    fn validate_ha_dhcp(&self) -> Result<()> {
        if self.system.ha.as_ref().is_none_or(|ha| !ha.enabled) {
            return Ok(());
        }
        let fenced = crate::ha::guarded_interfaces(self);
        for iface in self.interfaces.iter().filter(|i| !i.disabled) {
            let Some(dhcp) = &iface.dhcp_server else {
                continue;
            };
            if !fenced.contains(&iface.name) {
                bail!(
                    "interface {:?} dhcp-server: this link is not fenced by HA, so both members \
                     would serve the same pool to it at once; serve DHCP on a data link",
                    iface.name
                );
            }
            if dhcp.default_router.is_none() && self.segment_virtual_ipv4(iface).is_none() {
                bail!(
                    "interface {:?} dhcp-server: clients would be handed this member's own \
                     address as their gateway, which is gone after a failover; declare a VRRP \
                     virtual-address inside the subnet or set default-router",
                    iface.name
                );
            }
        }
        Ok(())
    }

    /// Serialize to canonical TOML.
    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).context("serializing to TOML")
    }

    /// Serialize to pretty JSON (for editors / a future web UI).
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self).context("serializing to JSON")
    }

    /// Reject configs that parse but are not coherent, or that hold a value
    /// that would be read as syntax by a file generated from it.
    ///
    /// The one validator every path runs — `config check`, `commit`, the API
    /// document endpoints, config-sync, fleet push and archive rollback — so a
    /// check that lives here holds everywhere, and one that lives only in a CLI
    /// `set` handler holds nowhere else (audit 8b6181, CTRL-08).
    pub fn validate(&self) -> Result<()> {
        self.validate_structure()?;
        crate::textcheck::check_appliance(self)?;
        crate::fieldcheck::validate(self)
    }

    /// The coherence checks of [`Self::validate`].
    fn validate_structure(&self) -> Result<()> {
        crate::ha::validate(self)?;
        self.validate_ha_dhcp()?;
        validate_hostname(&self.system.hostname)?;
        self.firewall.conntrack.validate()?;

        // Every blocklist entry must be a valid IPv4 address or CIDR.
        for entry in &self.firewall.blocklist {
            validate_cidr_or_ip(entry).context("firewall.blocklist")?;
        }

        // Per-zone blocklists must also be valid; an optional zone description
        // must be a sane one-line label.
        for (name, z) in &self.zones {
            for entry in &z.blocklist {
                validate_cidr_or_ip(entry).with_context(|| format!("zone {name:?} blocklist"))?;
            }
            if let Some(d) = &z.description {
                validate_description(d).with_context(|| format!("zone {name:?} description"))?;
            }
        }

        let names: HashSet<&str> = self.interfaces.iter().map(|i| i.name.as_str()).collect();
        let mut seen = HashSet::new();
        let mut addresses = std::collections::BTreeMap::new();
        for iface in &self.interfaces {
            validate_iface_name(&iface.name)?;
            if let Some(d) = &iface.description {
                validate_description(d)
                    .with_context(|| format!("interface {:?} description", iface.name))?;
            }
            if let Some(parent) = &iface.parent {
                validate_iface_name(parent)
                    .with_context(|| format!("interface {:?} parent", iface.name))?;
            }
            if !seen.insert(&iface.name) {
                bail!("duplicate interface {:?}", iface.name);
            }
            if let Some(addr) = &iface.address {
                validate_address(addr).with_context(|| format!("interface {:?}", iface.name))?;
            }
            if let Some(addr6) = &iface.address6 {
                validate_address6(addr6)
                    .with_context(|| format!("interface {:?} address6", iface.name))?;
            }
            if !iface.disabled {
                let table = self
                    .protocols
                    .vrfs
                    .iter()
                    .find(|vrf| vrf.interfaces.contains(&iface.name))
                    .map_or(254, |vrf| vrf.table);
                for address in [&iface.address, &iface.address6].into_iter().flatten() {
                    let Some((host, _)) = address.split_once('/') else {
                        continue;
                    };
                    let ip: std::net::IpAddr = host.parse()?;
                    // IPv6 link-local addresses are scoped to the interface.
                    if matches!(ip, std::net::IpAddr::V6(v6) if v6.is_unicast_link_local()) {
                        continue;
                    }
                    if let Some(other) = addresses.insert((table, ip), &iface.name) {
                        bail!(
                            "interface {:?}: address {ip} is already assigned to interface {other:?} in routing table {table}",
                            iface.name
                        );
                    }
                }
            }
            // DHCPv6-PD downstream: the uplink must be a declared interface (and
            // a different one). `pd-subnet` without `pd-from` is meaningless.
            if let Some(up) = &iface.pd_from {
                if !self.interfaces.iter().any(|i| &i.name == up) {
                    bail!(
                        "interface {:?}: pd-from {up:?} is not a declared interface",
                        iface.name
                    );
                }
                if up == &iface.name {
                    bail!("interface {:?}: pd-from cannot be itself", iface.name);
                }
            } else if iface.pd_subnet.is_some() {
                bail!("interface {:?}: pd-subnet requires pd-from", iface.name);
            }
            // Link tunables: a sane MTU (IPv6 needs ≥1280; cap at jumbo) and a
            // well-formed MAC when cloning one.
            if let Some(mtu) = iface.mtu
                && !(68..=9216).contains(&mtu)
            {
                bail!(
                    "interface {:?}: mtu {mtu} out of range (68–9216)",
                    iface.name
                );
            }
            if let Some(mac) = &iface.mac {
                validate_mac(mac).with_context(|| format!("interface {:?} mac", iface.name))?;
            }
            // QoS: validate the shaping parameters and enforce that only knobs
            // that belong to the chosen discipline are set (cross-discipline knobs
            // are a config error, not a silent no-op).
            if let Some(qos) = &iface.qos {
                validate_qos(qos).with_context(|| format!("interface {:?} qos", iface.name))?;
            }
            // VLAN subinterface: parent + vlan come as a pair; vlan in range; the
            // parent must be a declared interface. A PPPoE client and a MACVLAN
            // also carry a `parent` (the raw uplink NIC / the parent link) but no
            // `vlan`, so they are validated separately below — skip the pairing
            // rule for them.
            if !iface.is_pppoe() && !iface.is_macvlan() && !iface.is_macsec() {
                match (&iface.parent, iface.vlan) {
                    (Some(parent), Some(vlan)) => {
                        if !(1..=4094).contains(&vlan) {
                            bail!(
                                "interface {:?}: vlan {vlan} out of range (1–4094)",
                                iface.name
                            );
                        }
                        if !names.contains(parent.as_str()) {
                            bail!(
                                "interface {:?}: parent {parent:?} is not a declared interface",
                                iface.name
                            );
                        }
                        // If the name is `<parent>.<id>`, the explicit parent/vlan
                        // must agree with it (inference filled them when unset, so
                        // reaching here with a mismatch means they were set by hand
                        // to something inconsistent with the name).
                        if let Some((np, nid)) = iface.name.rsplit_once('.')
                            && let Ok(nvlan) = nid.parse::<u16>()
                            && (parent != np || vlan != nvlan)
                            && !np.is_empty()
                        {
                            bail!(
                                "interface {:?}: name implies parent {np:?} vlan {nvlan}, but parent {parent:?} vlan {vlan} were set",
                                iface.name
                            );
                        }
                    }
                    (None, None) => {}
                    _ => bail!(
                        "interface {:?}: `parent` and `vlan` must be set together",
                        iface.name
                    ),
                }
            }

            // PPPoE client (`type = "pppoe"`): a session `pppd` brings up over the
            // raw uplink NIC named in `parent`. Requires credentials and a declared
            // parent; the box's address comes from the peer (IPCP), so a static
            // `address`/`address6` on it is a misconfiguration. Cannot also be a
            // VLAN / WireGuard / bridge/bond.
            if iface.is_pppoe() {
                if !iface.name.starts_with("ppp") {
                    bail!(
                        "interface {:?}: a pppoe interface must be named `ppp*` (e.g. ppp0)",
                        iface.name
                    );
                }
                let Some(p) = &iface.pppoe else {
                    bail!(
                        "interface {:?}: type=pppoe requires `pppoe` credentials (username/password)",
                        iface.name
                    );
                };
                if p.username.is_empty() {
                    bail!("interface {:?}: pppoe username is required", iface.name);
                }
                if p.password.is_empty() {
                    bail!("interface {:?}: pppoe password is required", iface.name);
                }
                // These credentials flow verbatim into the root-run pppd options
                // file (`user "…"`, `rp_pppoe_service …`, `rp_pppoe_ac …`) and the
                // CHAP/PAP secrets file. A newline injects a fresh pppd directive
                // (connect, pty, plugin, …) that pppd executes AS ROOT, and a quote
                // or backslash breaks out of the quoted fields — so reject any
                // control character, quote or backslash in every one of them.
                for (field, val) in [("username", &p.username), ("password", &p.password)] {
                    if val
                        .bytes()
                        .any(|b| b.is_ascii_control() || matches!(b, b'"' | b'\\'))
                    {
                        bail!(
                            "interface {:?}: pppoe {field} must not contain a control \
                             character, quote or backslash",
                            iface.name
                        );
                    }
                }
                // service-name / ac-name are rendered *unquoted*, so besides the
                // above they must not contain whitespace or a comment marker that
                // would split the directive or start a new one.
                for (field, val) in [("service-name", &p.service_name), ("ac-name", &p.ac_name)] {
                    if let Some(v) = val
                        && v.bytes().any(|b| {
                            b.is_ascii_control() || matches!(b, b' ' | b'\t' | b'"' | b'\\' | b'#')
                        })
                    {
                        bail!(
                            "interface {:?}: pppoe {field} must not contain whitespace, a \
                                 control character, quote, backslash or '#'",
                            iface.name
                        );
                    }
                }
                match &iface.parent {
                    Some(parent) if names.contains(parent.as_str()) => {
                        if parent == &iface.name {
                            bail!("interface {:?}: pppoe parent cannot be itself", iface.name);
                        }
                    }
                    Some(parent) => bail!(
                        "interface {:?}: pppoe parent {parent:?} is not a declared interface",
                        iface.name
                    ),
                    None => bail!(
                        "interface {:?}: type=pppoe requires a `parent` uplink interface",
                        iface.name
                    ),
                }
                if iface.vlan.is_some() {
                    bail!(
                        "interface {:?}: a pppoe interface cannot also be a VLAN",
                        iface.name
                    );
                }
                if iface.address.is_some() || iface.address6.is_some() {
                    bail!(
                        "interface {:?}: a pppoe interface gets its address from the peer — do not set `address`",
                        iface.name
                    );
                }
                if let Some(mru) = p.mru
                    && !(68..=9216).contains(&mru)
                {
                    bail!(
                        "interface {:?}: pppoe mru {mru} out of range (68–9216)",
                        iface.name
                    );
                }
                // A PPP session has no L2 device to clone a MAC onto, so `mac`
                // is dead here — reject it rather than silently drop it.
                if iface.mac.is_some() {
                    bail!(
                        "interface {:?}: `mac` is not applicable to a pppoe interface \
                         (a PPP session has no L2 device to clone a MAC onto)",
                        iface.name
                    );
                }
            } else if iface.pppoe.is_some() {
                bail!(
                    "interface {:?}: `pppoe` credentials require `type = \"pppoe\"`",
                    iface.name
                );
            }

            // WireGuard: a `type = "wireguard"` device. Its private key, listen
            // port and peers live in the matching `[[vpn.wireguard]]` entry
            // (cross-checked + validated in the vpn pass below); here we only
            // reject combining the tunnel device with a VLAN.
            if iface.is_wireguard() && (iface.parent.is_some() || iface.vlan.is_some()) {
                bail!(
                    "interface {:?}: a wireguard interface cannot also be a VLAN",
                    iface.name
                );
            }

            // Kernel tunnel (`type = gre|ipip|gretap`, roadmap C3): a point-to-point
            // link between two endpoint addresses. Requires `local` + `remote` of the
            // same family; the GRE `key` is only valid on gre/gretap; and a tunnel
            // cannot double as a VLAN. Endpoint
            // addresses are a security boundary too — they are rendered verbatim into
            // a networkd `[Tunnel]` section.
            if iface.is_tunnel() {
                if RESERVED_TUNNEL_DEVICES.contains(&iface.name.as_str()) {
                    bail!(
                        "interface {:?}: name collides with the kernel's fallback tunnel device \
                         (the tunnel module auto-creates it) — use a distinct name like \"tun0\"",
                        iface.name
                    );
                }
                let (Some(local), Some(remote)) = (&iface.local, &iface.remote) else {
                    bail!(
                        "interface {:?}: a tunnel requires both `local` and `remote` endpoint addresses",
                        iface.name
                    );
                };
                let lip = local.parse::<IpAddr>().map_err(|_| {
                    anyhow::anyhow!(
                        "interface {:?}: local {local:?} is not an IP address",
                        iface.name
                    )
                })?;
                let rip = remote.parse::<IpAddr>().map_err(|_| {
                    anyhow::anyhow!(
                        "interface {:?}: remote {remote:?} is not an IP address",
                        iface.name
                    )
                })?;
                if lip.is_ipv4() != rip.is_ipv4() {
                    bail!(
                        "interface {:?}: local {local:?} and remote {remote:?} must be the same IP family",
                        iface.name
                    );
                }
                if iface.tunnel_key.is_some() && !iface.tunnel_supports_key() {
                    bail!(
                        "interface {:?}: a `key` is only valid on a gre/gretap tunnel (ipip carries none)",
                        iface.name
                    );
                }
                if iface.parent.is_some() || iface.vlan.is_some() {
                    bail!("interface {:?}: a tunnel cannot also be a VLAN", iface.name);
                }
            } else if iface.is_l2tpv3() {
                // L2TPv3 (`type = l2tpv3`, roadmap C14): a static Ethernet
                // pseudowire between two endpoint IPs. Needs `local` + `remote` of
                // the same family and a `key` (the shared tunnel/session id); it is
                // not a VLAN. `ttl` is not carried by the `ip l2tp` static setup.
                let (Some(local), Some(remote)) = (&iface.local, &iface.remote) else {
                    bail!(
                        "interface {:?}: an l2tpv3 pseudowire requires both `local` and `remote` endpoint IPs",
                        iface.name
                    );
                };
                let lip = local.parse::<IpAddr>().map_err(|_| {
                    anyhow::anyhow!(
                        "interface {:?}: local {local:?} is not an IP address",
                        iface.name
                    )
                })?;
                let rip = remote.parse::<IpAddr>().map_err(|_| {
                    anyhow::anyhow!(
                        "interface {:?}: remote {remote:?} is not an IP address",
                        iface.name
                    )
                })?;
                if lip.is_ipv4() != rip.is_ipv4() {
                    bail!(
                        "interface {:?}: local {local:?} and remote {remote:?} must be the same IP family",
                        iface.name
                    );
                }
                if iface.tunnel_key.is_none() {
                    bail!(
                        "interface {:?}: an l2tpv3 pseudowire needs a `key` (the tunnel/session id shared by both ends)",
                        iface.name
                    );
                }
                if iface.parent.is_some() || iface.vlan.is_some() {
                    bail!(
                        "interface {:?}: an l2tpv3 pseudowire cannot also be a VLAN",
                        iface.name
                    );
                }
            } else if iface.local.is_some()
                || iface.remote.is_some()
                || iface.tunnel_key.is_some()
                || iface.ttl.is_some()
            {
                bail!(
                    "interface {:?}: local/remote/key/ttl require `type = \"gre\"|\"ipip\"|\"gretap\"|\"l2tpv3\"`",
                    iface.name
                );
            }

            // MACsec (`type = macsec`, roadmap C14): a Kind=macsec link on a parent
            // NIC, encrypted with a pre-shared key. Requires `parent`, a valid hex
            // key (128- or 256-bit), and the peer's MAC; the key/peer fields are only
            // valid on a macsec interface.
            if iface.is_macsec() {
                let Some(parent) = iface.parent.as_deref() else {
                    bail!(
                        "interface {:?}: a macsec interface needs a `parent` NIC to protect",
                        iface.name
                    );
                };
                // The macsec device pins its parent's MAC so its secure-channel id
                // is deterministic and the peer can name it — so the parent must be
                // declared with an explicit `mac`.
                match self.interfaces.iter().find(|x| x.name == parent) {
                    None => bail!(
                        "interface {:?}: macsec parent {parent:?} is not a declared interface",
                        iface.name
                    ),
                    Some(p) if p.mac.is_none() => bail!(
                        "interface {:?}: macsec parent {parent:?} needs an explicit `mac` (the device inherits it for a stable SCI)",
                        iface.name
                    ),
                    Some(_) => {}
                }
                let key = iface.macsec_key.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("interface {:?}: macsec needs a `macsec-key`", iface.name)
                })?;
                if !matches!(key.len(), 32 | 64) || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
                    bail!(
                        "interface {:?}: macsec-key must be 32 hex chars (128-bit) or 64 (256-bit)",
                        iface.name
                    );
                }
                let peer = iface.macsec_peer.as_deref().ok_or_else(|| {
                    anyhow::anyhow!(
                        "interface {:?}: macsec needs a `macsec-peer` MAC address",
                        iface.name
                    )
                })?;
                validate_mac(peer)
                    .with_context(|| format!("interface {:?} macsec-peer", iface.name))?;
            } else if iface.macsec_key.is_some() || iface.macsec_peer.is_some() {
                bail!(
                    "interface {:?}: macsec-key/macsec-peer require `type = \"macsec\"`",
                    iface.name
                );
            }

            // DHCP server: needs the interface's own static subnet to hand out
            // addresses, so a static CIDR `address` is mandatory. Any advertised
            // DNS servers must be valid IPv4 addresses.
            if let Some(dhcp) = &iface.dhcp_server {
                match iface.address.as_deref() {
                    Some(addr) if addr != "dhcp" => {}
                    _ => bail!("dhcp-server requires a static address on {}", iface.name),
                }
                for dns in &dhcp.dns {
                    validate_ipv4(dns)
                        .with_context(|| format!("interface {:?} dhcp-server dns", iface.name))?;
                }
                // Rendered as networkd's `SendOption=15:string:<domain>` — a line
                // of the unit, so a newline in it would be the next directive.
                if let Some(domain) = &dhcp.domain {
                    validate_host(domain).with_context(|| {
                        format!("interface {:?} dhcp-server domain", iface.name)
                    })?;
                }
                // `address` is a static CIDR here (checked just above).
                let subnet = iface.address.as_deref().unwrap_or("");
                // The default-router (gateway) handed to clients must be a valid
                // IPv4 that lies inside the server's own subnet.
                if let Some(gw) = &dhcp.default_router {
                    validate_ipv4(gw).with_context(|| {
                        format!("interface {:?} dhcp-server default-router", iface.name)
                    })?;
                    if !ipv4_in_cidr(gw, subnet).unwrap_or(false) {
                        bail!(
                            "interface {:?} dhcp-server default-router {gw}: not inside the server subnet {subnet}",
                            iface.name
                        );
                    }
                }
                // The lease pool (offset addresses in, `size` long) must fit
                // inside the interface's subnet — a pool that runs off the end
                // hands out addresses the subnet doesn't contain.
                if let (Some(off), Some(size)) = (dhcp.pool_offset, dhcp.pool_size)
                    && !dhcp_pool_fits(subnet, off, size)
                {
                    bail!(
                        "interface {:?} dhcp-server: pool (offset {off} + size {size}) does not fit inside the subnet {subnet}",
                        iface.name
                    );
                }
                // Static reservations: a valid MAC and an address inside the
                // server's own subnet (a lease outside it can never be handed out).
                for m in &dhcp.static_mappings {
                    validate_mac(&m.mac).with_context(|| {
                        format!(
                            "interface {:?} dhcp-server static-mapping {:?}",
                            iface.name, m.name
                        )
                    })?;
                    validate_ipv4(&m.ip).with_context(|| {
                        format!(
                            "interface {:?} dhcp-server static-mapping {:?}",
                            iface.name, m.name
                        )
                    })?;
                    if !ipv4_in_cidr(&m.ip, subnet).unwrap_or(false) {
                        bail!(
                            "interface {:?} dhcp-server static-mapping {:?}: ip {} is not inside the server subnet {}",
                            iface.name,
                            m.name,
                            m.ip,
                            subnet
                        );
                    }
                }
            }

            // Router Advertisements: advertised prefixes must be IPv6 CIDRs (a
            // /64 for SLAAC) and any advertised DNS must be IPv6 addresses.
            if let Some(ra) = &iface.router_advert {
                for prefix in &ra.prefixes {
                    validate_ipv6_cidr(prefix).with_context(|| {
                        format!("interface {:?} router-advert prefix", iface.name)
                    })?;
                    // Stateless autoconfiguration (SLAAC) requires a /64.
                    if !prefix.ends_with("/64") {
                        bail!(
                            "interface {:?} router-advert prefix {prefix:?}: must be a /64 (required for SLAAC)",
                            iface.name
                        );
                    }
                }
                for dns in &ra.dns {
                    validate_ipv6(dns)
                        .with_context(|| format!("interface {:?} router-advert dns", iface.name))?;
                }
                // Stateful DHCPv6 pool (roadmap C7): both endpoints must be IPv6,
                // ordered, and — since DHCPv6 hands out addresses from an
                // advertised prefix — fall inside one of the RA's /64 prefixes.
                if let Some(pool) = &ra.dhcp6_pool {
                    let start = pool.start.parse::<Ipv6Addr>().map_err(|_| {
                        anyhow::anyhow!(
                            "interface {:?} router-advert dhcp6-pool start {:?}: not an IPv6 address",
                            iface.name,
                            pool.start
                        )
                    })?;
                    let end = pool.end.parse::<Ipv6Addr>().map_err(|_| {
                        anyhow::anyhow!(
                            "interface {:?} router-advert dhcp6-pool end {:?}: not an IPv6 address",
                            iface.name,
                            pool.end
                        )
                    })?;
                    if start > end {
                        bail!(
                            "interface {:?} router-advert dhcp6-pool: start {:?} is above end {:?}",
                            iface.name,
                            pool.start,
                            pool.end
                        );
                    }
                    if ra.prefixes.is_empty() {
                        bail!(
                            "interface {:?} router-advert dhcp6-pool: needs an advertised prefix the pool sits in",
                            iface.name
                        );
                    }
                    let in_a_prefix = ra
                        .prefixes
                        .iter()
                        .any(|p| ipv6_in_prefix(&start, p) && ipv6_in_prefix(&end, p));
                    if !in_a_prefix {
                        bail!(
                            "interface {:?} router-advert dhcp6-pool: {:?}-{:?} is not inside any advertised prefix",
                            iface.name,
                            pool.start,
                            pool.end
                        );
                    }
                }
            }

            // Bridge / bond: a `type` device cannot also be a VLAN subinterface;
            // `member` is only valid on such a device; a `bond-mode` is only
            // meaningful on a bond; `vlan-aware` only on a bridge. The membership
            // list is cross-checked in a second pass below, once every interface's
            // type is known.
            if iface.is_virtual_l2() && (iface.parent.is_some() || iface.vlan.is_some()) {
                bail!(
                    "interface {:?}: a bridge/bond device cannot also be a VLAN",
                    iface.name
                );
            }
            if !iface.members.is_empty() && !iface.is_virtual_l2() {
                bail!(
                    "interface {:?}: `member` is only valid on a type=bridge/bond device",
                    iface.name
                );
            }

            // MACVLAN (roadmap C14): needs a `parent`, a valid mode, and cannot
            // also be a VLAN. The parent must be a declared/discovered interface.
            if iface.is_macvlan() {
                match &iface.parent {
                    None => bail!(
                        "interface {:?}: a type=macvlan interface needs a `parent` NIC",
                        iface.name
                    ),
                    Some(p) if !self.interfaces.iter().any(|i| &i.name == p) => bail!(
                        "interface {:?}: macvlan parent {p:?} is not a declared interface",
                        iface.name
                    ),
                    Some(_) => {}
                }
                if iface.vlan.is_some() {
                    bail!(
                        "interface {:?}: a macvlan cannot also be a VLAN (drop `vlan`)",
                        iface.name
                    );
                }
            }
            if let Some(mode) = &iface.macvlan_mode {
                if !iface.is_macvlan() {
                    bail!(
                        "interface {:?}: macvlan-mode is only valid on a type=macvlan",
                        iface.name
                    );
                }
                if !matches!(mode.as_str(), "bridge" | "private" | "vepa" | "passthru") {
                    bail!(
                        "interface {:?}: macvlan-mode {mode:?} must be bridge, private, vepa or passthru",
                        iface.name
                    );
                }
            }
            // QinQ (roadmap C14): `vlan-protocol` only on a VLAN subinterface, and
            // one of the two 802.1 tag protocols.
            if let Some(proto) = &iface.vlan_protocol {
                if !iface.is_vlan() {
                    bail!(
                        "interface {:?}: vlan-protocol is only valid on a VLAN subinterface (needs parent + vlan)",
                        iface.name
                    );
                }
                if !matches!(proto.as_str(), "802.1q" | "802.1ad") {
                    bail!(
                        "interface {:?}: vlan-protocol {proto:?} must be 802.1q or 802.1ad",
                        iface.name
                    );
                }
            }
            if let Some(mode) = &iface.bond_mode {
                if !iface.is_bond() {
                    bail!(
                        "interface {:?}: bond-mode is only valid on a type=bond",
                        iface.name
                    );
                }
                if !BOND_MODES.contains(&mode.as_str()) {
                    bail!(
                        "interface {:?}: bond-mode {mode:?} is not one of {BOND_MODES:?}",
                        iface.name
                    );
                }
            }
            if iface.vlan_aware.is_some() && !iface.is_bridge() {
                bail!(
                    "interface {:?}: vlan-aware is only valid on a type=bridge",
                    iface.name
                );
            }
            // Per-port VLAN ids must be in range; their scoping to a vlan-aware
            // bridge is checked in the membership pass (which knows who owns whom).
            for id in iface.vlan_tagged.iter().copied().chain(iface.vlan_untagged) {
                if !(1..=4094).contains(&id) {
                    bail!(
                        "interface {:?}: vlan id {id} out of range (1–4094)",
                        iface.name
                    );
                }
            }
        }

        // Membership pass: resolve each bridge/bond device's `member` list. A
        // member must be a declared/known interface, may belong to at most one
        // bond/bridge, and must not itself be a bond/bridge/VLAN (no nesting or
        // loops). The member → owning-device map also scopes the per-port VLAN
        // filtering below.
        let mut member_of: BTreeMap<&str, &str> = BTreeMap::new();
        for dev in &self.interfaces {
            for m in &dev.members {
                if m == &dev.name {
                    bail!("interface {:?}: cannot enslave itself", dev.name);
                }
                let Some(mi) = self.interfaces.iter().find(|i| &i.name == m) else {
                    bail!(
                        "interface {:?}: member {m:?} is not a declared interface",
                        dev.name
                    );
                };
                if mi.is_virtual_l2()
                    || mi.vlan.is_some()
                    || mi.is_pppoe()
                    || mi.is_wireguard()
                    || mi.is_tunnel()
                {
                    bail!(
                        "interface {:?}: member {m:?} is itself a bridge/bond/VLAN/pppoe/wireguard/tunnel and cannot be enslaved",
                        dev.name
                    );
                }
                if let Some(prev) = member_of.insert(m.as_str(), dev.name.as_str()) {
                    bail!(
                        "interface {m:?}: already a member of {prev:?}, cannot also join {:?}",
                        dev.name
                    );
                }
            }
        }

        // Per-port VLAN filtering (`vlan-tagged`/`vlan-untagged`) is only valid on
        // a port that is a member of a vlan-aware bridge.
        for iface in &self.interfaces {
            if iface.vlan_tagged.is_empty() && iface.vlan_untagged.is_none() {
                continue;
            }
            let bridge = member_of
                .get(iface.name.as_str())
                .and_then(|owner| self.interfaces.iter().find(|d| d.name.as_str() == *owner));
            match bridge {
                Some(b) if b.is_bridge() && b.vlan_aware == Some(true) => {}
                _ => bail!(
                    "interface {:?}: vlan-tagged/vlan-untagged require membership of a vlan-aware bridge",
                    iface.name
                ),
            }
        }

        // Firewall groups (aliases): address members are hosts or CIDRs in either
        // family — the data plane has a longest-prefix trie for each — so a
        // hostname is what cannot apply, not IPv6.
        for (name, members) in &self.firewall.group.address {
            for m in members {
                if validate_cidr_or_ip(m).is_err() {
                    bail!("firewall group address-group {name:?}: {m:?} is not a host or CIDR");
                }
            }
        }
        // All four address-like group types share one rule-reference namespace.
        // Never union static membership with a VPN identity or a dynamic feed:
        // that would silently broaden the authorization attached to the name.
        let mut address_group_types = BTreeMap::new();
        for (kind, groups) in [
            ("address-group", &self.firewall.group.address),
            ("domain-group", &self.firewall.group.domain),
            ("feed-group", &self.firewall.group.feed),
            ("user-group", &self.firewall.group.user),
        ] {
            for name in groups.keys() {
                if let Some(previous) = address_group_types.insert(name, kind) {
                    bail!(
                        "firewall group {kind} {name:?}: a group of that name already \
                         exists as an {previous}; address-like group names must be unique"
                    );
                }
            }
        }
        for (name, domains) in &self.firewall.group.domain {
            if domains.is_empty() {
                bail!("firewall group domain-group {name:?}: no domains — remove it instead");
            }
            for d in domains {
                validate_domain_name(d)
                    .with_context(|| format!("firewall group domain-group {name:?}: {d:?}"))?;
            }
        }
        for (name, specs) in &self.firewall.group.port {
            for s in specs {
                s.validate()
                    .with_context(|| format!("firewall group port-group {name:?}"))?;
            }
        }

        // Every rule's zones must be backed by at least one *assigned* interface
        // or by the sessions of a VPN or PPPoE server,
        // else the rule can never match — a common, silent misconfiguration.
        let zones_in_use: HashSet<&str> = self
            .interfaces
            .iter()
            .filter_map(|i| i.zone.as_deref())
            .chain(crate::session_links::zones(self))
            .collect();
        // What a NIC is pinned to, and which offload switches it names.
        let mut vti_keys: HashSet<u32> = HashSet::new();
        // One NIC has one name: a MAC bound twice would rename only one of them
        // and leave the other configured link missing on every boot.
        let mut bound_macs: std::collections::HashMap<String, &str> =
            std::collections::HashMap::new();
        for i in &self.interfaces {
            if let Some(mac) = &i.hw_id {
                validate_mac(mac).with_context(|| format!("interface {:?} hw-id", i.name))?;
                if let Some(other) = bound_macs.insert(mac.to_ascii_lowercase(), &i.name) {
                    bail!(
                        "interfaces {other:?} and {:?} have the same hw-id {mac}; one NIC takes one name",
                        i.name
                    );
                }
            }
            for feature in i.offload.keys() {
                if !OFFLOAD_FEATURES.contains(&feature.as_str()) {
                    bail!(
                        "interface {:?}: unknown offload feature {feature:?} (known: {})",
                        i.name,
                        OFFLOAD_FEATURES.join(", ")
                    );
                }
            }
            // Speed and duplex are one setting in two halves: `ethtool -s`
            // applies them together, and a card handed only one of them
            // autonegotiates as before — the link comes up at the wrong speed
            // with nothing reporting a problem.
            let e = &i.ethernet;
            if e.speed.is_some() != e.duplex.is_some() {
                bail!(
                    "interface {:?}: ethernet speed and duplex are set together",
                    i.name
                );
            }
            if let Some(d) = &e.duplex
                && !matches!(d.as_str(), "full" | "half")
            {
                bail!("interface {:?}: ethernet duplex {d:?}: full | half", i.name);
            }
            // Adaptive coalescing means "the driver picks"; a fixed value means
            // "the driver holds this". Asking for both is asking for neither.
            if (e.adaptive_rx && e.rx_usecs.is_some()) || (e.adaptive_tx && e.tx_usecs.is_some()) {
                bail!(
                    "interface {:?}: ethernet adaptive coalescing and a fixed usecs contradict each other",
                    i.name
                );
            }
            // Bridge and bond detail belongs to the device it describes. Set on
            // anything else it commits and is never read — the shape this
            // appliance refuses everywhere else.
            if !i.bridge.is_empty() && i.if_type != Some(IfaceType::Bridge) {
                bail!(
                    "interface {:?}: [interface.bridge] is only meaningful on a `type = \"bridge\"` device",
                    i.name
                );
            }
            if !i.bond.is_empty() && i.if_type != Some(IfaceType::Bond) {
                bail!(
                    "interface {:?}: [interface.bond] is only meaningful on a `type = \"bond\"` device",
                    i.name
                );
            }
            // The STP timers are read only when STP runs, so setting one without
            // it is a number that does nothing.
            let b = &i.bridge;
            if !b.stp
                && (b.priority.is_some()
                    || b.hello_time.is_some()
                    || b.max_age.is_some()
                    || b.forward_delay.is_some())
            {
                bail!(
                    "interface {:?}: bridge priority/hello-time/max-age/forward-delay need `bridge stp true`",
                    i.name
                );
            }
            // A querier that snoops nothing sends queries nobody uses.
            if b.igmp_querier && !b.igmp_snooping {
                bail!(
                    "interface {:?}: bridge igmp-querier needs bridge igmp-snooping",
                    i.name
                );
            }
            if let Some(p) = &i.bond.primary
                && !i.members.iter().any(|m| m == p)
            {
                bail!(
                    "interface {:?}: bond primary {p:?} is not one of its members",
                    i.name
                );
            }
            for t in &i.bond.arp_target {
                validate_ipv4(t)
                    .with_context(|| format!("interface {:?} bond arp-target", i.name))?;
            }
            // ARP monitoring probes an address; an interval with nothing to probe
            // monitors nothing, and targets with no interval are never probed.
            if i.bond.arp_interval.is_some() == i.bond.arp_target.is_empty() {
                bail!(
                    "interface {:?}: bond arp-interval and arp-target go together",
                    i.name
                );
            }
            // A modem's bearer belongs to a modem, and a modem needs one.
            if i.wwan.is_some() && i.if_type != Some(IfaceType::Wwan) {
                bail!(
                    "interface {:?}: [interface.wwan] is only meaningful on a `type = \"wwan\"` link",
                    i.name
                );
            }
            if i.if_type == Some(IfaceType::Wwan) {
                let Some(w) = &i.wwan else {
                    bail!(
                        "interface {:?}: a `type = \"wwan\"` link needs [interface.wwan]",
                        i.name
                    );
                };
                if w.apn.is_empty() {
                    bail!("interface {:?}: wwan apn is required", i.name);
                }
                // The APN and credentials go into an `mmcli --simple-connect`
                // value, which is comma-separated: one inside a field would be
                // read as the start of the next.
                for (which, val) in [
                    ("apn", Some(&w.apn)),
                    ("username", w.username.as_ref()),
                    ("password", w.password.as_ref()),
                ] {
                    if let Some(v) = val
                        && (v.contains(',') || v.contains('\n'))
                    {
                        bail!(
                            "interface {:?}: wwan {which} may not contain a comma or newline",
                            i.name
                        );
                    }
                }
                // PAP/CHAP needs both halves; a password with nobody to be is a
                // credential the modem cannot send.
                if w.password.is_some() != w.username.is_some() {
                    bail!(
                        "interface {:?}: wwan username and password are set together",
                        i.name
                    );
                }
                if let Some(t) = &w.ip_type
                    && !matches!(t.as_str(), "ipv4" | "ipv6" | "ipv4v6")
                {
                    bail!(
                        "interface {:?}: wwan ip-type {t:?}: ipv4 | ipv6 | ipv4v6",
                        i.name
                    );
                }
                // A SIM PIN is four to eight digits, and a wrong one is spent off
                // a counter of three — so a malformed one is refused here rather
                // than tried against the card.
                if let Some(p) = &w.pin
                    && (!(4..=8).contains(&p.len()) || !p.bytes().all(|b| b.is_ascii_digit()))
                {
                    bail!("interface {:?}: wwan pin must be 4-8 digits", i.name);
                }
                // The bearer gets the link up; the address comes from DHCP, the
                // same as any other uplink. Without it the modem dials and the
                // box has no address on it.
                if i.address.as_deref() != Some("dhcp") && i.address6.as_deref() != Some("dhcp") {
                    bail!(
                        "interface {:?}: a wwan link needs `address dhcp` (or `address6 dhcp`) — the bearer does not carry the address",
                        i.name
                    );
                }
            }
            // Wireless: the radio's settings belong to a radio, and a radio needs
            // them. Both directions are refused, because either way round the
            // link comes up and no network exists.
            if i.wireless.is_some() && i.if_type != Some(IfaceType::Wireless) {
                bail!(
                    "interface {:?}: [interface.wireless] is only meaningful on a `type = \"wireless\"` link",
                    i.name
                );
            }
            if i.if_type == Some(IfaceType::Wireless) {
                let Some(w) = &i.wireless else {
                    bail!(
                        "interface {:?}: a `type = \"wireless\"` link needs [interface.wireless]",
                        i.name
                    );
                };
                if !matches!(w.mode.as_str(), "access-point" | "station") {
                    bail!(
                        "interface {:?}: wireless mode {:?}: access-point | station",
                        i.name,
                        w.mode
                    );
                }
                if w.ssid.is_empty() || w.ssid.len() > 32 {
                    bail!(
                        "interface {:?}: wireless ssid must be 1-32 characters",
                        i.name
                    );
                }
                if let Some(b) = &w.band
                    && !matches!(b.as_str(), "b" | "g" | "a" | "n" | "ac" | "ax")
                {
                    bail!(
                        "interface {:?}: wireless band {b:?}: b | g | a | n | ac | ax",
                        i.name
                    );
                }
                if let Some(c) = &w.country
                    && (c.len() != 2 || !c.bytes().all(|b| b.is_ascii_uppercase()))
                {
                    bail!(
                        "interface {:?}: wireless country {c:?} is not a two-letter ISO code",
                        i.name
                    );
                }
                match &w.wpa {
                    Some(wpa) => {
                        if let Some(m) = &wpa.mode
                            && !matches!(m.as_str(), "wpa2" | "wpa3" | "wpa2+wpa3")
                        {
                            bail!(
                                "interface {:?}: wireless wpa mode {m:?}: wpa2 | wpa3 | wpa2+wpa3",
                                i.name
                            );
                        }
                        // The 802.11i bound, and the reason a shorter one is a
                        // typo rather than a choice.
                        if !(8..=63).contains(&wpa.passphrase.len()) {
                            bail!(
                                "interface {:?}: wireless wpa passphrase must be 8-63 characters",
                                i.name
                            );
                        }
                    }
                    // An access point with no WPA is an open network. Refused
                    // rather than warned: it is not a thing to arrive at by
                    // leaving something out.
                    None if w.is_access_point() => bail!(
                        "interface {:?}: an access point needs [interface.wireless.wpa] — an open network has to be asked for somewhere this appliance does not offer",
                        i.name
                    ),
                    None => {}
                }
                // A country is what makes channels and powers legal; without one
                // the radio is held to the intersection of every regime.
                if w.is_access_point() && w.country.is_none() {
                    bail!(
                        "interface {:?}: an access point needs a wireless country",
                        i.name
                    );
                }
            }
            // A route-based IPsec link is nothing without its id — the id is the
            // only thing tying it to an SA, so one without it is a link that
            // comes up and carries plaintext into a black hole.
            if i.is_vti() && i.vti_key.is_none() {
                bail!(
                    "interface {:?}: a `type = \"vti\"` link needs `vti-key`",
                    i.name
                );
            }
            if i.vti_key.is_some() && !i.is_vti() {
                bail!(
                    "interface {:?}: vti-key is only meaningful on a `type = \"vti\"` link",
                    i.name
                );
            }
            if let Some(key) = i.vti_key
                && !vti_keys.insert(key)
            {
                bail!(
                    "interface {:?}: vti-key {key} is already used by another link — the kernel would not know which SA a packet belongs to",
                    i.name
                );
            }
            // Per-link kernel behaviour: refuse the combinations that would
            // commit cleanly and then do nothing, because each of them fails as
            // an absence rather than an error.
            if !i.dhcp.is_empty() && i.address.as_deref() != Some("dhcp") {
                bail!(
                    "interface {:?}: dhcp client options need `address dhcp`",
                    i.name
                );
            }
            if !i.dhcpv6.is_empty() && i.address6.as_deref() != Some("dhcp") {
                bail!(
                    "interface {:?}: dhcpv6 client options need `address6 dhcp`",
                    i.name
                );
            }
            if let Some(id) = &i.dhcp.client_id
                && !matches!(id.as_str(), "mac" | "duid")
            {
                bail!(
                    "interface {:?}: dhcp client-id {id:?} is not `mac` or `duid`",
                    i.name
                );
            }
            // A DUID only reaches the wire as the client identifier, so one
            // configured beside `client-id mac` is a value nothing carries.
            if let Some(duid) = &i.dhcp.duid {
                validate_duid(duid).with_context(|| format!("interface {:?} dhcp duid", i.name))?;
                if i.dhcp.client_id.as_deref() != Some("duid") {
                    bail!(
                        "interface {:?}: dhcp duid needs `dhcp client-id duid`",
                        i.name
                    );
                }
            }
            for r in &i.dhcp.reject {
                validate_cidr_or_ip(r)
                    .with_context(|| format!("interface {:?} dhcp reject", i.name))?;
            }
            if let Some(duid) = &i.dhcpv6.duid {
                validate_duid(duid)
                    .with_context(|| format!("interface {:?} dhcpv6 duid", i.name))?;
            }
            if let Some(n) = i.ipv6.accept_dad
                && n > 2
            {
                bail!(
                    "interface {:?}: ipv6 accept-dad {n} is not 0, 1 or 2",
                    i.name
                );
            }
            // A mirror to a link this box does not have is a monitor port that
            // is quietly dark — the one failure mode that looks exactly like
            // "there was no interesting traffic".
            for (which, dst) in [
                ("mirror-ingress", &i.mirror_ingress),
                ("mirror-egress", &i.mirror_egress),
            ] {
                let Some(dst) = dst else { continue };
                if dst == &i.name {
                    bail!(
                        "interface {:?}: {which} {dst:?} mirrors the link to itself",
                        i.name
                    );
                }
                if !self.interfaces.iter().any(|o| &o.name == dst) {
                    bail!(
                        "interface {:?}: {which} {dst:?} is not a configured interface",
                        i.name
                    );
                }
            }
            // Proxy ARP between private-VLAN ports is a modifier on proxy ARP:
            // on its own the kernel never consults it.
            if i.ip.proxy_arp_pvlan && !i.ip.proxy_arp {
                bail!(
                    "interface {:?}: ip proxy-arp-pvlan needs ip proxy-arp",
                    i.name
                );
            }
            // Answering ARP for absent hosts and refusing to answer for anything
            // not on this link are opposite instructions; the kernel resolves it
            // by ignoring the proxy, so the operator would see nothing at all.
            if i.ip.proxy_arp && i.ip.arp_ignore {
                bail!(
                    "interface {:?}: ip proxy-arp and ip arp-ignore contradict each other",
                    i.name
                );
            }
        }
        // Console keyboard, locale and timezone.
        //
        // Checked against what this system actually provides rather than
        // against a table compiled into the binary: the set of keymaps comes
        // from the console-data package and the set of zones from tzdata, both
        // of which move independently of this appliance. A list here would
        // eventually refuse a zone that exists, which is worse than not
        // checking — and it would do so at commit, on a box the operator is
        // already logged into.
        if let Some(tz) = &self.system.timezone {
            if tz.contains("..") || tz.starts_with('/') || tz.contains('\0') {
                bail!("system timezone {tz:?} is not a zone name");
            }
            let path = std::path::Path::new("/usr/share/zoneinfo").join(tz);
            // Absent zoneinfo (a container, a test) is not evidence the zone is
            // wrong, so the check only fires when there is something to check
            // against.
            if std::path::Path::new("/usr/share/zoneinfo").is_dir() && !path.is_file() {
                bail!(
                    "system timezone {tz:?}: no such zone (see /usr/share/zoneinfo, e.g. Europe/Berlin)"
                );
            }
        }
        // The serial console's tty names a directory and a unit instance
        // (`serial-getty@<device>.service.d`), so it must be a bare device name:
        // a `/` or `..` would put the drop-in somewhere else entirely.
        if let Some(device) = &self.system.console.device
            && (device.is_empty()
                || device.len() > 32
                || !device.bytes().all(|b| b.is_ascii_alphanumeric()))
        {
            bail!("system console device {device:?}: a tty name like `ttyS0`, without /dev/");
        }
        if let Some(k) = &self.system.keyboard
            && (k.is_empty()
                || !k
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
        {
            bail!("system keyboard {k:?}: a keymap name like `de` or `us`");
        }
        if let Some(l) = &self.system.locale {
            // `xx_YY.CHARSET`, or one of the two that name no territory.
            // The charset (and an `@modifier`) used to be taken on trust, and
            // the whole value is written as `LANG=<locale>` into locale.conf —
            // so a newline after the dot was a second assignment in that file.
            let ok = l == "C" || l == "POSIX" || {
                let (lang, charset) = l.split_once('.').unwrap_or((l.as_str(), "x"));
                let (a, b) = lang.split_once('_').unwrap_or(("", ""));
                a.len() == 2
                    && b.len() >= 2
                    && a.bytes().all(|c| c.is_ascii_lowercase())
                    && b.bytes().all(|c| c.is_ascii_uppercase())
                    && !charset.is_empty()
                    && charset
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'@'))
            };
            if !ok {
                bail!("system locale {l:?}: expected e.g. `de_DE.UTF-8`, `C` or `POSIX`");
            }
        }
        // Kernel parameters: a narrow allow-list on purpose. A firewall that can
        // be made unbootable from its own configuration file is a firewall whose
        // rollback cannot save you.
        for (key, value) in &self.system.sysctl {
            if !(key.starts_with("net.") || key.starts_with("vm.")) {
                bail!("system sysctl {key:?}: only net.* and vm.* parameters may be set here");
            }
            if key.contains('/') || value.contains('\n') {
                bail!("system sysctl {key:?}: not a kernel parameter name/value");
            }
        }
        for rule in &self.rules {
            if let Some(d) = &rule.description {
                validate_description(d)
                    .with_context(|| format!("rule {:?} description", rule.name))?;
            }
            let mut zone_refs = vec![("from", &rule.from)];
            if let Some(to) = &rule.to {
                zone_refs.push(("to", to));
            }
            for (which, zone) in zone_refs {
                // A local zone is the appliance itself, so it has no interface
                // to be in use on — naming one is the whole point.
                let is_local = self.zones.get(zone.as_str()).is_some_and(|z| z.local);
                if !is_local && !zones_in_use.contains(zone.as_str()) {
                    // The usual way here is `to firewall` copied from an
                    // example: a zone meaning "this box" is an ordinary zone
                    // marked local, not a reserved name.
                    let hint = if which == "to" {
                        format!(
                            " — to mean this appliance itself, declare it a local zone: \
                             `set firewall zone {zone} local true`"
                        )
                    } else {
                        String::new()
                    };
                    bail!(
                        "rule {:?}: {which} zone {zone:?} has no interface{hint}",
                        rule.name
                    );
                }
            }
            // A port match is an inline `port`/range OR a `port-group`, never
            // both; likewise a `source` OR a `source-group`. And a port rule
            // needs a proto paired with a port (either form).
            if !rule.port.is_empty() && rule.port_group.is_some() {
                bail!("rule {:?}: set `port` or `port-group`, not both", rule.name);
            }
            // A port on a protocol that has none is a rule that would match
            // something other than what it says. ICMP's second header byte is a
            // *code*, not a port, and the data plane reads 0 there — so the port
            // would be quietly dropped and the rule would match all of it.
            if let Some(p) = rule.proto
                && !p.has_ports()
                && (!rule.port.is_empty() || rule.port_group.is_some())
            {
                bail!(
                    "rule {:?}: {} carries no ports — drop the port to match the \
                         protocol, or name tcp/udp",
                    rule.name,
                    proto_str(p)
                );
            }
            // A type belongs to a protocol that has types. Accepting it
            // elsewhere would read as a narrow rule and match every packet of
            // that protocol.
            if let Some(t) = &rule.icmp_type {
                match rule.proto {
                    Some(Proto::Icmp) => {
                        resolve_icmp_type(t, false)
                            .with_context(|| format!("rule {:?}: icmp-type", rule.name))?;
                    }
                    Some(Proto::Icmpv6) => {
                        resolve_icmp_type(t, true)
                            .with_context(|| format!("rule {:?}: icmp-type", rule.name))?;
                    }
                    _ => bail!(
                        "rule {:?}: icmp-type needs `protocol icmp` or `protocol icmpv6`",
                        rule.name
                    ),
                }
            }
            if let Some(g) = &rule.interface_group {
                match self.firewall.group.interface.get(g) {
                    None => bail!("rule {:?}: no interface-group {g:?}", rule.name),
                    Some(members) => {
                        for m in members {
                            if !self.interfaces.iter().any(|i| &i.name == m) {
                                bail!(
                                    "rule {:?}: interface-group {g:?} names {m:?}, \
                                     which is not a declared interface",
                                    rule.name
                                );
                            }
                        }
                    }
                }
            }
            if let Some(g) = &rule.source_mac_group {
                if !self.firewall.group.mac.contains_key(g) {
                    bail!("rule {:?}: no mac-group {g:?}", rule.name);
                }
                if rule.proto.is_some() || !rule.port.is_empty() || rule.source.is_some() {
                    bail!(
                        "rule {:?}: a mac-group rule is a verdict on the device — it cannot \
                         also carry a protocol, a port or a source address",
                        rule.name
                    );
                }
                // The device is matched once per frame, before any address: a
                // destination has nowhere to go, so an accept naming one would
                // admit the device toward every zone.
                if !rule.disabled
                    && rule.action == Action::Accept
                    && (rule.to.is_some()
                        || rule.destination.is_some()
                        || rule.destination_group.is_some())
                {
                    bail!(
                        "rule {:?}: a mac-group rule is a verdict on the device — `to`, \
                         `destination` and `destination-group` cannot narrow it, so this accept \
                         would admit the device toward EVERY zone. Remove them, or match the \
                         device's address with `source` on a rule with a proto",
                        rule.name
                    );
                }
            }
            if let Some(f) = &rule.family
                && !matches!(f.as_str(), "ipv4" | "ipv6")
            {
                bail!("rule {:?}: family {f:?} is not ipv4 or ipv6", rule.name);
            }
            if let Some(d) = &rule.direction
                && !matches!(d.as_str(), "in" | "out" | "both")
            {
                bail!(
                    "rule {:?}: direction {d:?} is not in, out or both",
                    rule.name
                );
            }
            if rule.source.is_some() && rule.source_group.is_some() {
                bail!(
                    "rule {:?}: set `source` or `source-group`, not both",
                    rule.name
                );
            }
            // A port rule's `to` zone is enforced by matching that zone's subnets
            // as the destination, so it occupies the destination end and cannot be
            // combined with an explicit one — nor with a source constraint, since
            // the data plane ranks one end per rule.
            if rule.to.is_some()
                && rule.is_port_rule()
                && (rule.destination.is_some() || rule.destination_group.is_some())
            {
                bail!(
                    "rule {:?}: `to` is enforced as a destination match, so it cannot be \
                     combined with an explicit `destination` — remove one of them",
                    rule.name
                );
            }
            // `to <zone>` is compiled as a destination match on the zone's static
            // subnets. Where that would make an accept reach further than it says,
            // the rule is refused rather than compiled toward every zone (audit
            // 2026-11-27, P0-2): a warning followed by such a rule is how a DMZ
            // reached the LAN. (A new deny toward a zone is admission's to refuse.)
            if let Some(why) = crate::compile::destination_zone::refusal(self, rule) {
                bail!("{why}");
            }
            // A limit throttles what a rule lets through, so it needs a rule that
            // lets something through — and a port to bound. Refused rather than
            // ignored: a configured limit that silently does nothing is the kind of
            // thing an operator only discovers during the flood it was meant to
            // stop.
            if let Some(limit) = rule.limit {
                if limit == 0 {
                    bail!("rule {:?}: `limit` must be at least 1 packet/s", rule.name);
                }
                if rule.action != Action::Accept {
                    bail!(
                        "rule {:?}: `limit` throttles traffic a rule admits, so it only \
                         applies to an `accept` rule",
                        rule.name
                    );
                }
                if !rule.is_port_rule() {
                    bail!(
                        "rule {:?}: `limit` needs a proto/port — a broad rule sets a zone's \
                         posture and has no per-rule budget to spend",
                        rule.name
                    );
                }
            }
            if rule.burst.is_some() && rule.limit.is_none() {
                bail!(
                    "rule {:?}: `burst` sizes a `limit`; set one or remove the burst",
                    rule.name
                );
            }
            if rule.destination.is_some() && rule.destination_group.is_some() {
                bail!(
                    "rule {:?}: set `destination` or `destination-group`, not both",
                    rule.name
                );
            }
            // One rule, one end. The data plane ranks each end in its own
            // longest-prefix table, so a rule constraining both would have to sit in
            // two of them — and whichever one matched would enforce only half of
            // what the rule says. Two rules do NOT express it either: two accepts
            // admit the union of both ends, not the pair (the old advice to
            // "split it" widened an accept to every source or every destination).
            if (rule.source.is_some() || rule.source_group.is_some())
                && (rule.destination.is_some() || rule.destination_group.is_some())
            {
                bail!(
                    "rule {:?}: a rule constrains a source or a destination, not both — keep \
                     the end that matters (two rules would admit or deny the union of both \
                     ends, not the pair)",
                    rule.name
                );
            }
            // A port without a protocol is a rule that cannot be keyed, and a
            // TCP/UDP rule without a port is not a port rule at all — it only
            // changes the zone's posture, which is rarely what was meant.
            // A port-less protocol is the exception: naming it *is* the match.
            let has_port = !rule.port.is_empty() || rule.port_group.is_some();
            let wants_port = rule.proto.is_some_and(|p| p.has_ports());
            if has_port && rule.proto.is_none() {
                bail!(
                    "rule {:?}: a port needs a `proto` to key it (tcp, udp or tcp_udp)",
                    rule.name
                );
            }
            if wants_port && !has_port {
                bail!(
                    "rule {:?}: `proto` and a port (`port` or `port-group`) must be set together",
                    rule.name
                );
            }
            // A literal port (or range) must be in range and not inverted/too wide.
            for port in &rule.port {
                port.validate()
                    .with_context(|| format!("rule {:?}", rule.name))?;
            }
            // An inline source constraint must be an IPv4 host or CIDR.
            if let Some(src) = &rule.source {
                validate_cidr_or_ip(src).with_context(|| format!("rule {:?} source", rule.name))?;
            }
            if let Some(dst) = &rule.destination {
                validate_cidr_or_ip(dst)
                    .with_context(|| format!("rule {:?} destination", rule.name))?;
            }
            // A broad rule (no proto/port) only *opens* a zone with `accept`; the
            // data plane derives a zone's deny posture from its default-action, so
            // a broad `drop`/`reject` never reaches the datapath — reject it rather
            // than let it silently do nothing.
            // …unless it names a mac-group. That rule *is* deliberately broad —
            // it is a verdict on the device, not on a service — and it reaches
            // the data plane through its own map rather than through the zone's
            // posture, so it does something.
            if rule.is_broad()
                && rule.source_mac_group.is_none()
                && matches!(rule.action, Action::Drop | Action::Reject)
            {
                // The default of a zone judges what arrives through it only. For what
                // leaves, the zones that send are the ones to close.
                let zone = &rule.from;
                let own_default = match rule.direction.as_deref() {
                    Some("out") => Some(String::new()),
                    Some("both") => Some(format!(
                        "`firewall zone {zone} default-action drop` for what arrives through it, and "
                    )),
                    _ => None,
                };
                if let Some(own_default) = own_default {
                    bail!(
                        "rule {:?}: a drop or reject rule for what leaves through {zone} needs a \
                         `proto`, and a port for tcp and udp. To close {zone} as a whole, set \
                         {own_default}`default-action drop` on the zones that send to {zone}, and \
                         accept what they need",
                        rule.name
                    );
                }
                bail!(
                    "rule {:?}: broad drop/reject rules are not supported yet — set \
                     `firewall zone {} default-action drop` instead, or give the rule proto/port",
                    rule.name,
                    rule.from
                );
            }
            if rule.is_broad() && rule.source_mac_group.is_none() && rule.action == Action::Accept {
                self.validate_broad_accept(rule)?;
            }
            // A referenced group must be declared.
            if let Some(g) = &rule.source_group
                && !self.firewall.group.has_address_like(g)
            {
                bail!(
                    "rule {:?}: source-group {g:?} is not a declared address or domain group",
                    rule.name
                );
            }
            if let Some(g) = &rule.destination_group
                && !self.firewall.group.has_address_like(g)
            {
                bail!(
                    "rule {:?}: destination-group {g:?} is not a declared address or \
                         domain group",
                    rule.name
                );
            }
            if let Some(g) = &rule.port_group
                && !self.firewall.group.port.contains_key(g)
            {
                bail!(
                    "rule {:?}: port-group {g:?} is not a declared port group",
                    rule.name
                );
            }
            // Time-based schedule (roadmap C15): valid days + HH:MM window that does
            // not span midnight. Only meaningful on a port rule (a broad rule sets a
            // zone's standing posture, which can't flip on a timer).
            if let Some(sched) = &rule.schedule {
                if sched.days.is_empty() {
                    bail!("rule {:?}: schedule needs at least one day", rule.name);
                }
                let start = parse_hhmm(&sched.start).ok_or_else(|| {
                    anyhow::anyhow!(
                        "rule {:?}: schedule start {:?} is not HH:MM",
                        rule.name,
                        sched.start
                    )
                })?;
                let end = parse_hhmm(&sched.end).ok_or_else(|| {
                    anyhow::anyhow!(
                        "rule {:?}: schedule end {:?} is not HH:MM",
                        rule.name,
                        sched.end
                    )
                })?;
                if start >= end {
                    bail!(
                        "rule {:?}: schedule start {:?} must be before end {:?} (a window cannot span midnight)",
                        rule.name,
                        sched.start,
                        sched.end
                    );
                }
                if !rule.is_port_rule() {
                    bail!(
                        "rule {:?}: a schedule is only valid on a port rule (proto + port)",
                        rule.name
                    );
                }
            }
            // Bound the compile-time expansion (sources × ports) so a rule
            // crossing two big groups can't flood the data-plane rule map.
            if rule.is_port_rule() {
                let expansion = rule.resolved_sources(&self.firewall.group).len()
                    * rule.resolved_ports(&self.firewall.group).len();
                if expansion > MAX_RULE_EXPANSION {
                    bail!(
                        "rule {:?}: expands to {expansion} data-plane rules, over the \
                         {MAX_RULE_EXPANSION} cap (shrink the address/port group)",
                        rule.name
                    );
                }
            }
        }

        // Each egress zone has one unambiguous source-NAT policy.
        let mut snat_zones = HashSet::new();
        for src in &self.nat.source {
            if !src.disabled && !snat_zones.insert(src.zone.as_str()) {
                bail!("nat source: multiple enabled rules for zone {:?}", src.zone);
            }
            if let Some(d) = &src.description {
                validate_description(d)
                    .with_context(|| format!("nat source {:?} description", src.name))?;
            }
            if !zones_in_use.contains(src.zone.as_str()) {
                bail!(
                    "nat source {:?}: zone {:?} has no interface",
                    src.name,
                    src.zone
                );
            }
            if let Some(address) = &src.to {
                let ip: std::net::Ipv4Addr = address
                    .parse()
                    .context("nat source to must be an IPv4 address")?;
                anyhow::ensure!(
                    !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
                    "nat source to must be a unicast IPv4 address"
                );
            }
            // A base port without a block size configures nothing; a block size
            // that leaves no room for even one block would silently fall back to
            // ordinary masquerade, which is the opposite of what an operator who
            // asked for deterministic blocks needs.
            if src.cgnat_base_port.is_some() && src.cgnat_block_size.is_none() {
                bail!(
                    "nat source {:?}: `cgnat-base-port` sizes nothing without \
                     `cgnat-block-size`",
                    src.name
                );
            }
            if let Some(size) = src.cgnat_block_size {
                let base = src.cgnat_base_port.unwrap_or(DEFAULT_CGNAT_BASE_PORT);
                if size == 0 {
                    bail!(
                        "nat source {:?}: `cgnat-block-size` must be at least 1",
                        src.name
                    );
                }
                if base == 0 {
                    bail!(
                        "nat source {:?}: `cgnat-base-port` must be at least 1",
                        src.name
                    );
                }
                let space = u32::from(u16::MAX) - u32::from(base) + 1;
                if space < u32::from(size) {
                    bail!(
                        "nat source {:?}: a block of {size} does not fit above port {base} \
                         ({space} ports left)",
                        src.name
                    );
                }
            }
        }

        // Destination NAT (port-forward) targets a zone (must have an interface)
        // and a valid internal host.
        for dst in &self.nat.destination {
            if let Some(d) = &dst.description {
                validate_description(d)
                    .with_context(|| format!("nat destination {:?} description", dst.name))?;
            }
            if !zones_in_use.contains(dst.zone.as_str()) {
                bail!(
                    "nat destination {:?}: zone {:?} has no interface",
                    dst.name,
                    dst.zone
                );
            }
            if dst.port == 0 {
                bail!("nat destination {:?}: port 0 is not valid", dst.name);
            }
            // The data plane's port-forward is keyed on (zone, protocol, port)
            // and parses tcp and udp only; `tcp_udp` compiles to one forward
            // each. Anything else used to pass here and make the agent refuse
            // the whole configuration at commit — or at boot.
            if !dst.proto.concrete().iter().all(|p| p.has_ports()) {
                bail!(
                    "nat destination {:?}: proto {} carries no ports to forward — a \
                     port-forward is tcp, udp or tcp_udp",
                    dst.name,
                    proto_str(dst.proto)
                );
            }
            let (_to_ip, to_port) = parse_host_port(&dst.to)
                .with_context(|| format!("nat destination {:?}", dst.name))?;
            // An explicit `ip:0` target port is invalid (a bare `ip` with no
            // colon legitimately parses to 0, meaning "keep the public port").
            if dst.to.contains(':') && to_port == 0 {
                bail!(
                    "nat destination {:?}: target port 0 in {:?} is not valid",
                    dst.name,
                    dst.to
                );
            }
        }

        // Load-balanced services (C22). Every rejection here is a configuration
        // the data plane would accept and then behave surprisingly on.
        let mut lb_names: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        let mut lb_keys: std::collections::BTreeSet<(&str, &str, u16)> =
            std::collections::BTreeSet::new();
        for lb in &self.load_balancers {
            if lb.name.is_empty() {
                bail!("a load-balancer needs a name");
            }
            if !lb_names.insert(lb.name.as_str()) {
                bail!("duplicate load-balancer {:?}", lb.name);
            }
            if let Some(d) = &lb.description {
                validate_description(d)
                    .with_context(|| format!("load-balancer {:?} description", lb.name))?;
            }
            if !zones_in_use.contains(lb.zone.as_str()) {
                bail!(
                    "load-balancer {:?}: zone {:?} has no interface",
                    lb.name,
                    lb.zone
                );
            }
            // A service is keyed by (policy, vip, port, proto) and the agent
            // parses tcp and udp only; `tcp_udp` compiles to one service each.
            // The comment that stood here claimed `Proto` was tcp|udp — it has
            // eleven variants, and icmp/esp/gre/tcp_udp all passed to be refused
            // by the agent at commit.
            if !lb.proto.concrete().iter().all(|p| p.has_ports()) {
                bail!(
                    "load-balancer {:?}: proto {} carries no ports to balance — a load \
                     balancer is tcp, udp or tcp_udp",
                    lb.name,
                    proto_str(lb.proto)
                );
            }
            // A second service on the same tuple would not conflict — it would
            // overwrite the first in the map, silently.
            for &concrete in lb.proto.concrete() {
                let proto = proto_str(concrete);
                if !lb_keys.insert((lb.zone.as_str(), proto, lb.port)) {
                    bail!(
                        "load-balancer {:?}: zone {:?} already fronts {proto}/{} — one service \
                         per (zone, protocol, port)",
                        lb.name,
                        lb.zone,
                        lb.port
                    );
                }
            }
            validate_ipv4(&lb.vip).with_context(|| format!("load-balancer {:?} vip", lb.name))?;
            if lb.port == 0 {
                bail!("load-balancer {:?}: port 0 is not valid", lb.name);
            }
            for backend in &lb.backends {
                let (_ip, port) = parse_host_port(backend)
                    .with_context(|| format!("load-balancer {:?} backend {backend:?}", lb.name))?;
                if backend.contains(':') && port == 0 {
                    bail!(
                        "load-balancer {:?}: backend port 0 in {backend:?} is not valid",
                        lb.name
                    );
                }
            }
            // An empty pool is allowed on purpose: draining a service to zero
            // backends is a normal operation, and the datapath passes the traffic
            // through (counting lb_no_backend) rather than blackholing it.
        }

        // NAT64 (roadmap C10): stateful IPv6→IPv4 translation (tayga) + DNS64.
        let n64 = &self.nat.nat64;
        if n64.enabled {
            // The IPv4 pool tayga maps into is required and must be a real CIDR
            // (not a bare host) — the pool needs a prefix length to size the range.
            let pool = n64.pool.as_deref().ok_or_else(|| {
                anyhow::anyhow!("nat nat64: pool <ipv4-cidr> is required when enabled")
            })?;
            if !pool.contains('/') {
                bail!("nat nat64 pool {pool:?}: expected an IPv4 CIDR like \"192.0.2.0/24\"");
            }
            validate_cidr_or_ip(pool).with_context(|| "nat nat64 pool")?;
            // The translation prefix (operator's or the well-known) must be a
            // valid IPv6 CIDR, and — per RFC 6146 for the well-known form — a /96.
            let prefix = n64.effective_prefix();
            validate_ipv6_cidr(prefix).with_context(|| "nat nat64 prefix")?;
            if !prefix.ends_with("/96") {
                bail!("nat nat64 prefix {prefix:?}: must be a /96 (RFC 6052)");
            }
            // The IPv6-only side interface + its static IPv6 address are required:
            // it is the segment NAT64 serves, DNS64 binds its resolver to that
            // address, and tayga sources its own node/ICMPv6 address from it —
            // mandatory with the well-known prefix and a non-global pool.
            let iface = n64.interface.as_deref().ok_or_else(|| {
                anyhow::anyhow!("nat nat64: needs interface <name> (the IPv6-only side)")
            })?;
            let decl = self
                .interfaces
                .iter()
                .find(|i| i.name == iface)
                .ok_or_else(|| {
                    anyhow::anyhow!("nat nat64 interface {iface:?}: not a declared interface")
                })?;
            match decl.address6.as_deref() {
                Some(a) if a.contains(':') && a.contains('/') => {
                    validate_ipv6_cidr(a)
                        .with_context(|| format!("nat nat64 interface {iface:?} address6"))?;
                }
                _ => bail!(
                    "nat nat64: interface {iface:?} needs a static IPv6 address6 (the v6 side + tayga's node address)"
                ),
            }
            // DNS64 additionally forwards synthesis misses upstream.
            if n64.dns64 && self.services.dns.upstream.is_empty() {
                bail!("nat nat64 dns64: needs an upstream resolver ([services.dns] upstream)");
            }
        }

        // NPTv6 (roadmap C16, RFC 6296): stateless prefix translation. The boundary
        // interface must be declared; both prefixes must be v6 CIDRs of equal length
        // that is a non-zero multiple of 16 bits ≤ /64 (the v1 datapath scope).
        for n in &self.nat.npt66 {
            if let Some(desc) = &n.description {
                validate_description(desc)
                    .with_context(|| format!("nat npt66 {:?} description", n.name))?;
            }
            if !self.interfaces.iter().any(|i| i.name == n.interface) {
                bail!(
                    "nat npt66 {:?}: interface {:?} is not a declared interface",
                    n.name,
                    n.interface
                );
            }
            validate_ipv6_cidr(&n.internal)
                .with_context(|| format!("nat npt66 {:?} internal", n.name))?;
            validate_ipv6_cidr(&n.external)
                .with_context(|| format!("nat npt66 {:?} external", n.name))?;
            let cidr_len = |s: &str| -> u8 {
                s.split('/')
                    .nth(1)
                    .and_then(|l| l.parse().ok())
                    .unwrap_or(0)
            };
            let ilen = cidr_len(&n.internal);
            let elen = cidr_len(&n.external);
            if ilen != elen {
                bail!(
                    "nat npt66 {:?}: internal /{ilen} and external /{elen} prefix lengths must match",
                    n.name
                );
            }
            if ilen == 0 || ilen > 64 || ilen % 16 != 0 {
                bail!(
                    "nat npt66 {:?}: prefix /{ilen} must be a non-zero multiple of 16 bits, ≤ /64",
                    n.name
                );
            }
        }

        // Routing (Wren): validate router-id, static routes and BGP peers.
        if let Some(rid) = &self.protocols.router_id {
            validate_ipv4(rid).with_context(|| "protocols router-id")?;
        }
        // AAA. A server with no secret cannot be talked to at all, and a
        // default group that does not exist would hand a directory account a
        // permission nobody wrote down.
        for r in &self.system.aaa.radius {
            validate_host(&r.server).context("system aaa radius")?;
            if r.secret.is_empty() {
                bail!(
                    "system aaa radius {:?}: needs a shared secret — without one the server \
                     cannot check the answer and will ignore the request",
                    r.server
                );
            }
        }
        for d in &self.system.aaa.ldap {
            validate_host(&d.server).context("system aaa ldap")?;
            if d.base_dn.is_empty() {
                bail!(
                    "system aaa ldap {:?}: needs a base-dn — without it there is no DN to bind as",
                    d.server
                );
            }
        }
        for t in &self.system.aaa.tacacs {
            validate_host(&t.server).context("system aaa tacacs")?;
            if t.secret.is_empty() {
                bail!(
                    "system aaa tacacs {:?}: needs a shared secret — without one the packet \
                     body cannot be de-obfuscated and the server will drop the session",
                    t.server
                );
            }
            if t.port == Some(0) {
                bail!(
                    "system aaa tacacs {:?}: port 0 is not a port — delete the port to use \
                     TACACS+'s default of 49",
                    t.server
                );
            }
        }
        if let Some(g) = &self.system.aaa.default_group
            && !self.system.groups.iter().any(|x| &x.name == g)
        {
            bail!("system aaa default-group {g:?}: no such permission group");
        }
        for l in &self.system.logins {
            if let Some(secret) = &l.totp {
                crate::aaa::base32_decode(secret)
                    .with_context(|| format!("system login {:?} totp", l.username))?;
            }
        }
        // Steering: a policy that names an uplink this box does not have would
        // silently never steer anything, which is the worst way for it to fail.
        let mut seen_pol = std::collections::BTreeSet::new();
        for p in &self.multiwan.policies {
            validate_wan_policy(p)?;
            if !seen_pol.insert(p.name.as_str()) {
                bail!("multiwan policy {:?}: declared twice", p.name);
            }
            if p.uplinks.is_empty() {
                bail!(
                    "multiwan policy {:?}: needs at least one uplink to prefer",
                    p.name
                );
            }
            for want in &p.uplinks {
                if !self.multiwan.uplinks.iter().any(|u| &u.interface == want) {
                    bail!(
                        "multiwan policy {:?}: uplink {want:?} is not a configured uplink",
                        p.name
                    );
                }
            }
            if (p.source_port.is_some() || p.destination_port.is_some()) && p.proto.is_none() {
                bail!(
                    "multiwan policy {:?}: a port needs a `proto` to key it (tcp or udp)",
                    p.name
                );
            }
            for (what, v) in [("source", &p.source), ("destination", &p.destination)] {
                if let Some(a) = v {
                    validate_cidr_or_ip(a)
                        .with_context(|| format!("multiwan policy {:?} {what}", p.name))?;
                }
            }
            // Preferring a path that cannot be measured means the preference can
            // never be acted on — the daemon has nothing to compare.
            if p.strict
                && !p
                    .uplinks
                    .iter()
                    .filter_map(|i| self.multiwan.uplinks.iter().find(|u| &u.interface == i))
                    .any(|u| u.check.has_sla())
            {
                bail!(
                    "multiwan policy {:?} is strict, but none of its uplinks has an SLA \
                     threshold to be strict about",
                    p.name
                );
            }
        }
        // Policy routing: a rule that redirects nowhere, or matches a port
        // without saying which protocol's port, is a rule the kernel will
        // refuse — better to say so here, with the name in hand.
        let mut seen_pbr = std::collections::BTreeSet::new();
        for r in &self.policy.routes {
            if !seen_pbr.insert(r.name.as_str()) {
                bail!("policy route {:?}: declared twice", r.name);
            }
            if r.table == 0 {
                bail!(
                    "policy route {:?}: needs a table — a rule that redirects nowhere is not a policy route",
                    r.name
                );
            }
            // 0 and 253-255 are the kernel's own (unspec/default/main/local).
            if (253..=255).contains(&r.table) {
                bail!(
                    "policy route {:?}: table {} is the kernel's own (253-255)",
                    r.name,
                    r.table
                );
            }
            if (r.source_port.is_some() || r.destination_port.is_some()) && r.proto.is_none() {
                bail!(
                    "policy route {:?}: a port needs a `proto` to key it (tcp or udp)",
                    r.name
                );
            }
            for (what, v) in [("source", &r.source), ("destination", &r.destination)] {
                if let Some(a) = v {
                    validate_cidr_or_ip(a)
                        .with_context(|| format!("policy route {:?} {what}", r.name))?;
                }
            }
            // Both ends in one rule is fine; both *families* in one rule is not,
            // because a kernel rule belongs to one.
            if let (Some(s), Some(d)) = (&r.source, &r.destination)
                && s.contains(':') != d.contains(':')
            {
                bail!(
                    "policy route {:?}: source and destination are different address families",
                    r.name
                );
            }
        }
        for r in &self.protocols.statics {
            // A static route may be IPv4 or IPv6; wren installs either. The
            // nexthop family must match the prefix (no v4 via for a v6 route).
            let prefix_v6 = route_prefix_family(&r.prefix)
                .with_context(|| format!("protocols static route {:?}", r.prefix))?;
            // A discard route is the one that legitimately has nowhere to send.
            if r.blackhole && (r.via.is_some() || r.dev.is_some()) {
                bail!(
                    "protocols static route {:?}: a blackhole discards what it matches, \
                     so it cannot also have a next-hop",
                    r.prefix
                );
            }
            if !r.blackhole && r.via.is_none() && r.dev.is_none() {
                bail!(
                    "protocols static route {:?}: needs a via <ip>, dev <if> or blackhole",
                    r.prefix
                );
            }
            if let Some(via) = &r.via {
                let via_v6 = match ip_family(via) {
                    Some(f) => f,
                    None => bail!(
                        "protocols static route {:?} via {via:?}: not an IP",
                        r.prefix
                    ),
                };
                if via_v6 != prefix_v6 {
                    bail!(
                        "protocols static route {:?}: via {via:?} family does not match the prefix",
                        r.prefix
                    );
                }
            }
        }
        // The set of declared route-map names — a BGP neighbour's import/export,
        // a VRF's import/export and the redistribution maps must reference one of
        // these (they compile to Wren's `[[filter]]` blocks).
        let filter_names: HashSet<&str> = self
            .policy
            .route_maps
            .iter()
            .map(|f| f.name.as_str())
            .collect();
        // The set of declared VRF names — every per-protocol / static `vrf` and a
        // VRF's own name must resolve here.
        let vrf_names: HashSet<&str> = self
            .protocols
            .vrfs
            .iter()
            .map(|v| v.name.as_str())
            .collect();
        let check_filter_ref = |name: &str, whose: &str| -> Result<()> {
            if !filter_names.contains(name) {
                bail!("protocols {whose} references unknown filter {name:?}");
            }
            Ok(())
        };
        let check_vrf_ref = |name: &Option<String>, whose: &str| -> Result<()> {
            if let Some(name) = name
                && !vrf_names.contains(name.as_str())
            {
                bail!("protocols {whose} references unknown vrf {name:?}");
            }
            Ok(())
        };
        // Static routes may name a VRF (validated once the VRF set is known).
        // AAA. A server with no secret cannot be talked to at all, and a
        // default group that does not exist would hand a directory account a
        // permission nobody wrote down.
        for r in &self.system.aaa.radius {
            validate_host(&r.server).context("system aaa radius")?;
            if r.secret.is_empty() {
                bail!(
                    "system aaa radius {:?}: needs a shared secret — without one the server \
                     cannot check the answer and will ignore the request",
                    r.server
                );
            }
        }
        for d in &self.system.aaa.ldap {
            validate_host(&d.server).context("system aaa ldap")?;
            if d.base_dn.is_empty() {
                bail!(
                    "system aaa ldap {:?}: needs a base-dn — without it there is no DN to bind as",
                    d.server
                );
            }
        }
        for t in &self.system.aaa.tacacs {
            validate_host(&t.server).context("system aaa tacacs")?;
            if t.secret.is_empty() {
                bail!(
                    "system aaa tacacs {:?}: needs a shared secret — without one the packet \
                     body cannot be de-obfuscated and the server will drop the session",
                    t.server
                );
            }
            if t.port == Some(0) {
                bail!(
                    "system aaa tacacs {:?}: port 0 is not a port — delete the port to use \
                     TACACS+'s default of 49",
                    t.server
                );
            }
        }
        if let Some(g) = &self.system.aaa.default_group
            && !self.system.groups.iter().any(|x| &x.name == g)
        {
            bail!("system aaa default-group {g:?}: no such permission group");
        }
        for l in &self.system.logins {
            if let Some(secret) = &l.totp {
                crate::aaa::base32_decode(secret)
                    .with_context(|| format!("system login {:?} totp", l.username))?;
            }
        }
        // Steering: a policy that names an uplink this box does not have would
        // silently never steer anything, which is the worst way for it to fail.
        let mut seen_pol = std::collections::BTreeSet::new();
        for p in &self.multiwan.policies {
            if !seen_pol.insert(p.name.as_str()) {
                bail!("multiwan policy {:?}: declared twice", p.name);
            }
            if p.uplinks.is_empty() {
                bail!(
                    "multiwan policy {:?}: needs at least one uplink to prefer",
                    p.name
                );
            }
            for want in &p.uplinks {
                if !self.multiwan.uplinks.iter().any(|u| &u.interface == want) {
                    bail!(
                        "multiwan policy {:?}: uplink {want:?} is not a configured uplink",
                        p.name
                    );
                }
            }
            if (p.source_port.is_some() || p.destination_port.is_some()) && p.proto.is_none() {
                bail!(
                    "multiwan policy {:?}: a port needs a `proto` to key it (tcp or udp)",
                    p.name
                );
            }
            for (what, v) in [("source", &p.source), ("destination", &p.destination)] {
                if let Some(a) = v {
                    validate_cidr_or_ip(a)
                        .with_context(|| format!("multiwan policy {:?} {what}", p.name))?;
                }
            }
            // Preferring a path that cannot be measured means the preference can
            // never be acted on — the daemon has nothing to compare.
            if p.strict
                && !p
                    .uplinks
                    .iter()
                    .filter_map(|i| self.multiwan.uplinks.iter().find(|u| &u.interface == i))
                    .any(|u| u.check.has_sla())
            {
                bail!(
                    "multiwan policy {:?} is strict, but none of its uplinks has an SLA \
                     threshold to be strict about",
                    p.name
                );
            }
        }
        // Policy routing: a rule that redirects nowhere, or matches a port
        // without saying which protocol's port, is a rule the kernel will
        // refuse — better to say so here, with the name in hand.
        let mut seen_pbr = std::collections::BTreeSet::new();
        for r in &self.policy.routes {
            if !seen_pbr.insert(r.name.as_str()) {
                bail!("policy route {:?}: declared twice", r.name);
            }
            if r.table == 0 {
                bail!(
                    "policy route {:?}: needs a table — a rule that redirects nowhere is not a policy route",
                    r.name
                );
            }
            // 0 and 253-255 are the kernel's own (unspec/default/main/local).
            if (253..=255).contains(&r.table) {
                bail!(
                    "policy route {:?}: table {} is the kernel's own (253-255)",
                    r.name,
                    r.table
                );
            }
            if (r.source_port.is_some() || r.destination_port.is_some()) && r.proto.is_none() {
                bail!(
                    "policy route {:?}: a port needs a `proto` to key it (tcp or udp)",
                    r.name
                );
            }
            for (what, v) in [("source", &r.source), ("destination", &r.destination)] {
                if let Some(a) = v {
                    validate_cidr_or_ip(a)
                        .with_context(|| format!("policy route {:?} {what}", r.name))?;
                }
            }
            // Both ends in one rule is fine; both *families* in one rule is not,
            // because a kernel rule belongs to one.
            if let (Some(s), Some(d)) = (&r.source, &r.destination)
                && s.contains(':') != d.contains(':')
            {
                bail!(
                    "policy route {:?}: source and destination are different address families",
                    r.name
                );
            }
        }
        for r in &self.protocols.statics {
            check_vrf_ref(&r.vrf, &format!("static route {:?}", r.prefix))?;
        }
        // Routing-table ids the Multi-WAN uplinks own (explicit `table` or the
        // derived `WAN_TABLE_BASE + idx`) — a VRF table must not collide.
        let wan_tables: HashSet<u32> = self
            .multiwan
            .uplinks
            .iter()
            .enumerate()
            .map(|(idx, u)| self.multiwan.table_for(idx, u))
            .collect();
        // VRF definitions: a table id (unique, in range, not a WAN table) and
        // import/export naming declared filters.
        let mut seen_vrf_tables: HashSet<u32> = HashSet::new();
        for v in &self.protocols.vrfs {
            if v.name.is_empty() {
                bail!("protocols vrf: a vrf needs a name");
            }
            // 0 and 253–255 (default/main/local) are kernel-reserved.
            if !(1..=252).contains(&v.table) {
                bail!(
                    "protocols vrf {:?}: table {} out of range (1–252; 0 and 253–255 are reserved)",
                    v.name,
                    v.table
                );
            }
            if !seen_vrf_tables.insert(v.table) {
                bail!(
                    "protocols vrf {:?}: table {} is used by more than one vrf",
                    v.name,
                    v.table
                );
            }
            if wan_tables.contains(&v.table) {
                bail!(
                    "protocols vrf {:?}: table {} collides with a multiwan uplink routing table",
                    v.name,
                    v.table
                );
            }
            if let Some(f) = &v.import {
                check_filter_ref(f, &format!("vrf {:?} import", v.name))?;
            }
            if let Some(f) = &v.export {
                check_filter_ref(f, &format!("vrf {:?} export", v.name))?;
            }
        }
        // Global export / import redistribution filters must name declared filters.
        if let Some(export) = &self.protocols.export {
            for (proto, name) in [
                ("kernel", &export.kernel),
                ("bgp", &export.bgp),
                ("ospf", &export.ospf),
                ("rip", &export.rip),
                ("ripng", &export.ripng),
                ("babel", &export.babel),
                ("isis", &export.isis),
            ] {
                if let Some(name) = name {
                    check_filter_ref(name, &format!("export {proto}"))?;
                }
            }
        }
        for (proto, name) in &self.protocols.import {
            if !IMPORT_PROTOCOLS.contains(&proto.as_str()) {
                bail!(
                    "protocols import: unknown protocol {proto:?} (expected one of {IMPORT_PROTOCOLS:?})"
                );
            }
            check_filter_ref(name, &format!("import {proto}"))?;
        }
        if let Some(bgp) = &self.protocols.bgp {
            check_vrf_ref(&bgp.vrf, "bgp vrf")?;
            if bgp.local_as == 0 {
                bail!("protocols bgp: local-as must be non-zero");
            }
            if let Some(rid) = &bgp.router_id {
                validate_ipv4(rid).with_context(|| "protocols bgp router-id")?;
            }
            if let Some(cid) = &bgp.cluster_id {
                validate_ipv4(cid).with_context(|| "protocols bgp cluster-id (dotted quad)")?;
            }
            for net in &bgp.network {
                validate_cidr_or_ip(net)
                    .with_context(|| format!("protocols bgp network {net:?}"))?;
            }
            // Each wire attribute has its own encoding and numeric bounds.
            // Sharing only a colon-shape check admits values Wren cannot encode.
            for c in &bgp.community {
                validate_community(c).with_context(|| "protocols bgp community")?;
            }
            for c in &bgp.large_community {
                validate_large_community(c).with_context(|| "protocols bgp large-community")?;
            }
            for c in &bgp.ext_community {
                validate_ext_community(c).with_context(|| "protocols bgp ext-community")?;
            }
            for a in &bgp.aggregate {
                validate_cidr_or_ip(&a.prefix)
                    .with_context(|| format!("protocols bgp aggregate {:?}", a.prefix))?;
            }
            for r in &bgp.roa {
                validate_cidr_or_ip(&r.prefix)
                    .with_context(|| format!("protocols bgp roa {:?}", r.prefix))?;
                if r.origin_as == 0 {
                    bail!(
                        "protocols bgp roa {:?}: origin-as must be non-zero",
                        r.prefix
                    );
                }
                if let Some(ml) = r.max_length
                    && ml > 128
                {
                    bail!(
                        "protocols bgp roa {:?}: max-length {ml} out of range (0–128)",
                        r.prefix
                    );
                }
            }
            if let Some(rtr) = &bgp.rtr {
                if rtr.server.is_empty() {
                    bail!("protocols bgp rtr: server (host:port) must be set");
                }
                validate_endpoint(&rtr.server).with_context(|| "protocols bgp rtr server")?;
            }
            for n in &bgp.neighbors {
                validate_bgp_neighbor(n, &filter_names)?;
            }
        }
        // Routing policy (VyOS `[policy]`): prefix-lists + route-maps. Validate
        // the prefix-lists, then the route-maps (whose `match prefix-list` must
        // name a declared list).
        let prefix_list_names: HashSet<&str> = self
            .policy
            .prefix_lists
            .iter()
            .map(|p| p.name.as_str())
            .collect();
        let mut seen_pl = HashSet::new();
        for pl in &self.policy.prefix_lists {
            if pl.name.is_empty() {
                bail!("policy prefix-list: a name must not be empty");
            }
            if !seen_pl.insert(pl.name.as_str()) {
                bail!("policy prefix-list: duplicate list {:?}", pl.name);
            }
            for e in &pl.entries {
                validate_cidr_or_ip(&e.prefix)
                    .with_context(|| format!("policy prefix-list {:?} prefix", pl.name))?;
                let maxlen = if e.prefix.contains(':') { 128 } else { 32 };
                for (which, b) in [("ge", e.ge), ("le", e.le)] {
                    if let Some(b) = b
                        && b > maxlen
                    {
                        bail!(
                            "policy prefix-list {:?}: {which} {b} exceeds the max prefix length {maxlen}",
                            pl.name
                        );
                    }
                }
                if let (Some(ge), Some(le)) = (e.ge, e.le)
                    && ge > le
                {
                    bail!(
                        "policy prefix-list {:?}: ge {ge} must be <= le {le}",
                        pl.name
                    );
                }
            }
        }
        let mut seen_rm = HashSet::new();
        for rm in &self.policy.route_maps {
            if rm.name.is_empty() {
                bail!("policy route-map: a name must not be empty");
            }
            if !seen_rm.insert(rm.name.as_str()) {
                bail!("policy route-map: duplicate route-map {:?}", rm.name);
            }
            for rule in &rm.rules {
                if let Some(pl) = &rule.match_prefix_list
                    && !prefix_list_names.contains(pl.as_str())
                {
                    bail!(
                        "policy route-map {:?}: match prefix-list {pl:?} is not a declared policy prefix-list",
                        rm.name
                    );
                }
            }
            validate_filter(rm)?;
        }
        if let Some(ospf) = &self.protocols.ospf {
            if let Some(area) = &ospf.area {
                validate_ipv4(area).with_context(|| "protocols ospf area (dotted quad)")?;
            }
            for i in &ospf.interface {
                if let Some(area) = &i.area {
                    validate_ipv4(area).with_context(|| {
                        format!("protocols ospf interface {:?} area (dotted quad)", i.name)
                    })?;
                }
            }
            for (which, areas) in [
                ("stub-areas", &ospf.stub_areas),
                ("nssa-areas", &ospf.nssa_areas),
                ("totally-stubby-areas", &ospf.totally_stubby_areas),
                ("totally-nssa-areas", &ospf.totally_nssa_areas),
                ("nssa-default-areas", &ospf.nssa_default_areas),
            ] {
                for a in areas {
                    validate_ipv4(a)
                        .with_context(|| format!("protocols ospf {which} (dotted quad)"))?;
                }
            }
            if let Some(at) = &ospf.auth_type
                && !matches!(at.as_str(), "none" | "text" | "md5")
            {
                bail!("protocols ospf auth-type {at:?}: expected \"none\", \"text\" or \"md5\"");
            }
            validate_ospf_network_type(ospf.network_type.as_deref(), "ospf")?;
            // Timers: a Hello ≥ 1s, and a Dead strictly greater than the Hello
            // (a Dead ≤ Hello would expire a neighbour before its first Hello).
            if ospf.hello_interval == Some(0) {
                bail!("protocols ospf hello-interval must be >= 1 second");
            }
            if let (Some(hello), Some(dead)) = (ospf.hello_interval, ospf.dead_interval)
                && dead <= hello as u32
            {
                bail!(
                    "protocols ospf dead-interval {dead} must be greater than hello-interval {hello}"
                );
            }
            check_vrf_ref(&ospf.vrf, "ospf vrf")?;
        }
        if let Some(o) = &self.protocols.ospf3 {
            if let Some(area) = &o.area {
                validate_ipv4(area).with_context(|| "protocols ospf3 area (dotted quad)")?;
            }
            for i in &o.interface {
                if let Some(area) = &i.area {
                    validate_ipv4(area)
                        .with_context(|| format!("protocols ospf3 interface {:?} area", i.name))?;
                }
            }
            validate_ospf_network_type(o.network_type.as_deref(), "ospf3")?;
        }
        // RIP / RIPng / Babel: VRF references, and the RIPng-only restriction that
        // it accepts none of the RIP/Babel extras (Wren's Ripng lacks them).
        if let Some(rip) = &self.protocols.rip {
            check_vrf_ref(&rip.vrf, "rip vrf")?;
        }
        for (name, section) in [
            ("rip", &self.protocols.rip),
            ("ripng", &self.protocols.ripng),
        ] {
            let Some(section) = section else { continue };
            if !section.interface.is_empty() {
                bail!("protocols {name}: only Babel has settings per interface");
            }
            if let Some((limit, _)) = section.limits().iter().find(|(_, v)| v.is_some()) {
                bail!("protocols {name}: only Babel has {limit}");
            }
        }
        if let Some(ripng) = &self.protocols.ripng
            && (ripng.bfd
                || ripng.vrf.is_some()
                || !ripng.network.is_empty()
                || ripng.router_id.is_some())
        {
            bail!("protocols ripng: bfd / vrf / network / router-id are not supported for RIPng");
        }
        if let Some(babel) = &self.protocols.babel {
            check_vrf_ref(&babel.vrf, "babel vrf")?;
            for net in &babel.network {
                // Babel is dual-stack; accept an IPv4 or IPv6 prefix.
                route_prefix_family(net)
                    .with_context(|| format!("protocols babel network {net:?}"))?;
            }
            if let Some(rid) = &babel.router_id {
                validate_ipv4(rid).with_context(|| "protocols babel router-id (dotted quad)")?;
            }
            for (limit, value) in babel.limits() {
                if value == Some(0) {
                    bail!("protocols babel {limit} must be 1 to {}", u32::MAX);
                }
            }
            let mut named = HashSet::new();
            for i in &babel.interface {
                if !named.insert(&i.name) {
                    bail!("protocols babel interface {}: listed twice", i.name);
                }
                if matches!(i.rxcost, Some(0 | u16::MAX)) {
                    bail!(
                        "protocols babel interface {}: rxcost must be 1 to 65534",
                        i.name
                    );
                }
            }
        }
        if let Some(isis) = &self.protocols.isis {
            if let Some(lvl) = &isis.level
                && !matches!(lvl.as_str(), "1" | "2" | "1-2")
            {
                bail!("protocols isis level {lvl:?}: expected \"1\", \"2\" or \"1-2\"");
            }
            if let Some(nt) = &isis.network_type
                && nt != "broadcast"
                && nt != "point-to-point"
            {
                bail!(
                    "protocols isis network-type {nt:?}: expected \"broadcast\" or \"point-to-point\""
                );
            }
            if let Some(p) = isis.priority
                && p > 127
            {
                bail!("protocols isis priority {p} out of range (0–127)");
            }
            if isis.hello_interval == Some(0) {
                bail!("protocols isis hello-interval must be >= 1 second");
            }
            // Catch a mistyped scheme or a keyless one here: the daemon would refuse
            // its whole config, so an IS-IS instance that looked committed would come
            // up with no routing at all.
            if let Some(at) = &isis.auth_type {
                if !matches!(at.as_str(), "none" | "text" | "hmac-md5" | "hmac-sha256") {
                    bail!(
                        "protocols isis auth-type {at:?}: expected \"none\", \"text\", \
                         \"hmac-md5\" or \"hmac-sha256\""
                    );
                }
                if at != "none" && isis.auth_key.as_deref().unwrap_or("").is_empty() {
                    bail!("protocols isis auth-type {at:?} requires a non-empty auth-key");
                }
            }
            check_vrf_ref(&isis.vrf, "isis vrf")?;
        }
        for v in &self.protocols.vrrp {
            if v.interface.is_empty() {
                bail!("protocols vrrp: interface must be set");
            }
            if v.vrid == 0 {
                bail!("protocols vrrp {:?}: vrid must be 1–255", v.name);
            }
            // Either family. VRRP over IPv6 is RFC 5798 and the daemon speaks it;
            // refusing it here made a valid dual-stack pair unconfigurable, which
            // is the commonest shape on a firewall with tagged segments.
            let mut families = std::collections::BTreeSet::new();
            for addr in &v.virtual_address {
                let ip: std::net::IpAddr = addr.parse().with_context(|| {
                    format!(
                        "protocols vrrp {:?}: virtual-address {addr:?} is not an IP address",
                        v.name
                    )
                })?;
                families.insert(ip.is_ipv6());
            }
            // One virtual router carries one family: the advertisement itself is
            // sent over one, and a group holding both would be two routers wearing
            // one name — which is what a second `vrid` is for.
            if families.len() > 1 {
                bail!(
                    "protocols vrrp {:?}: virtual-address mixes IPv4 and IPv6 —                      give each family its own group and vrid",
                    v.name
                );
            }
            // The address link, when it is named, has to be one this appliance has.
            if let Some(ai) = &v.address_interface
                && !self.interfaces.iter().any(|i| &i.name == ai)
            {
                bail!(
                    "protocols vrrp {:?}: address-interface {ai:?} is not a configured interface",
                    v.name
                );
            }
        }
        // BFD global defaults: the authentication type, when set.
        if let Some(bfd) = &self.protocols.bfd {
            if let Some(t) = &bfd.auth_type
                && !BFD_AUTH_TYPES.contains(&t.as_str())
            {
                bail!("protocols bfd auth-type {t:?} not one of {BFD_AUTH_TYPES:?}");
            }
            if bfd.detect_mult == Some(0) {
                bail!("protocols bfd detect-mult must be >= 1");
            }
            if bfd.min_tx == Some(0) {
                bail!("protocols bfd min-tx must be >= 1 ms");
            }
            if bfd.min_rx == Some(0) {
                bail!("protocols bfd min-rx must be >= 1 ms");
            }
        }
        crate::bfd::validate_multihop(self)?;
        // Multicast: interface roles and IGMP versions.
        if let Some(mc) = &self.protocols.multicast {
            for i in &mc.interfaces {
                if i.name.is_empty() {
                    bail!("protocols multicast interface: name must be set");
                }
                if let Some(role) = &i.role
                    && !MULTICAST_ROLES.contains(&role.as_str())
                {
                    bail!(
                        "protocols multicast interface {:?}: role {role:?} not one of {MULTICAST_ROLES:?}",
                        i.name
                    );
                }
                if let Some(v) = i.igmp_version
                    && v != 2
                    && v != 3
                {
                    bail!(
                        "protocols multicast interface {:?}: igmp-version {v} must be 2 or 3",
                        i.name
                    );
                }
            }
            if let Some(v) = mc.igmp_version
                && v != 2
                && v != 3
            {
                bail!("protocols multicast igmp-version {v} must be 2 or 3");
            }
            if let Some(pim) = &mc.pim {
                if pim.enabled {
                    // Sparse mode is defined in terms of the shared tree, and the
                    // shared tree is rooted at the RP. Without one there is
                    // nowhere to send a join, so the daemon would start and
                    // quietly route nothing.
                    match &pim.rp_address {
                        None => bail!(
                            "protocols multicast pim: rp-address is required — sparse mode \
                             sends every join toward the rendezvous point"
                        ),
                        Some(rp) => validate_ipv4(rp)
                            .with_context(|| "protocols multicast pim rp-address")?,
                    }
                    if pim.interfaces.is_empty() {
                        bail!("protocols multicast pim: no interface — pim has to speak somewhere");
                    }
                }
                for name in &pim.interfaces {
                    // PIM decides where a group is forwarded; IGMP is what tells
                    // it that somebody on this segment wants the group. A link
                    // that runs one without the other is half a router.
                    if !mc.interfaces.iter().any(|i| &i.name == name) {
                        bail!(
                            "protocols multicast pim interface {name:?}: not a multicast \
                             interface — add `protocols multicast interface {name} role <role>`"
                        );
                    }
                }
                if let Some(0) = pim.hello_interval {
                    bail!("protocols multicast pim hello-interval must be >= 1 second");
                }
            }
        }

        // DNS forwarder: upstreams are IPs (v4 or v6); every serving interface
        // must be declared and carry a static address (the resolver binds its
        // stub listener to that IP); DNSSEC mode is one of the resolved values.
        let dns = &self.services.dns;
        for up in &dns.upstream {
            if validate_ipv4(up).is_err() && validate_ipv6(up).is_err() {
                bail!("services dns upstream {up:?}: not an IPv4 or IPv6 address");
            }
        }
        for iface in &dns.serve_on {
            match self.interfaces.iter().find(|i| &i.name == iface) {
                Some(i) => match i.address.as_deref() {
                    Some(addr) if addr != "dhcp" => {}
                    _ => bail!("services dns serve-on {iface:?}: interface needs a static address"),
                },
                None => bail!("services dns serve-on {iface:?}: not a declared interface"),
            }
        }
        if let Some(mode) = &dns.dnssec
            && !matches!(mode.as_str(), "yes" | "no" | "allow-downgrade")
        {
            bail!("services dns dnssec {mode:?}: expected \"yes\", \"no\" or \"allow-downgrade\"");
        }
        // Host-overrides map a name to a literal IP (v4 or v6); blocklist entries
        // are domain names. Serving overrides/blocklists needs a serve-on iface
        // (dnsmasq must have somewhere to listen).
        for (name, ip) in &dns.host_override {
            validate_host(name).with_context(|| "services dns host-override name")?;
            if validate_ipv4(ip).is_err() && validate_ipv6(ip).is_err() {
                bail!("services dns host-override {name:?}: {ip:?} is not an IPv4/IPv6 address");
            }
        }
        for domain in &dns.blocklist {
            validate_host(domain).with_context(|| "services dns blocklist")?;
        }
        if (!dns.host_override.is_empty() || !dns.blocklist.is_empty()) && dns.serve_on.is_empty() {
            bail!("services dns host-override/blocklist need at least one `serve-on` interface");
        }
        // local-domain is rendered into dnsmasq `local=/<domain>/` + `domain=`
        // directives, so it must be a plain domain-label sequence (no slash, no
        // whitespace) — validate_host enforces exactly that label charset.
        if let Some(dom) = &dns.local_domain {
            validate_host(dom).with_context(|| "services dns local-domain")?;
        }
        // Encrypted upstreams become words of the proxy's command line, which
        // systemd splits out of `ARGS=` on whitespace. Checked here rather than
        // only in the CLI's `set`, because the API document, config-sync and a
        // fleet push never pass through that parser.
        for up in &dns.secure_upstream {
            validate_secure_upstream(up)
                .with_context(|| format!("services dns secure-upstream {up:?}"))?;
        }

        // NTP server: upstreams are IPs or hostnames; every serving interface
        // must be declared and carry a static address (its subnet is `allow`ed).
        let ntp = &self.services.ntp;
        for up in &ntp.upstream {
            validate_host(up).with_context(|| "services ntp upstream")?;
        }
        for iface in &ntp.serve_on {
            match self.interfaces.iter().find(|i| &i.name == iface) {
                Some(i) => match i.address.as_deref() {
                    Some(addr) if addr != "dhcp" => {}
                    _ => bail!("services ntp serve-on {iface:?}: interface needs a static address"),
                },
                None => bail!("services ntp serve-on {iface:?}: not a declared interface"),
            }
        }

        // LLDP: every listed interface must be a declared interface (no address
        // requirement — LLDP rides any link, addressed or not).
        for iface in &self.services.lldp.interface {
            if !self.interfaces.iter().any(|i| &i.name == iface) {
                bail!("services lldp interface {iface:?}: not a declared interface");
            }
        }

        // SNMP: the source `allow` clauses are IPv4/IPv6 CIDRs or bare IPs; the
        // agent listens on a net-snmp transport spec. Location/contact are opaque
        // strings (rendered quoted). The community itself is unconstrained (a
        // shared secret), but an empty one would be nonsensical.
        let snmp = &self.services.snmp;
        if let Some(c) = &snmp.community
            && c.is_empty()
        {
            bail!("services snmp community: must not be empty");
        }
        // `community` is rendered UNQUOTED into snmpd.conf (`rocommunity <community>
        // …`), so a newline injects a fresh directive — e.g. `rwcommunity`, turning
        // the read-only agent read-write — and whitespace splits it into extra
        // tokens. `listen` becomes the `agentaddress` transport spec. Reject any
        // control character, whitespace, quote or backslash in both (location and
        // contact are guarded separately below as they are rendered quoted).
        for (field, val) in [("community", &snmp.community), ("listen", &snmp.listen)] {
            if let Some(v) = val
                && v.bytes()
                    .any(|b| b.is_ascii_control() || matches!(b, b' ' | b'\t' | b'"' | b'\\'))
            {
                bail!(
                    "services snmp {field}: must not contain whitespace, a control \
                         character, quote or backslash"
                );
            }
        }
        // location/contact are rendered as quoted syslocation/syscontact lines in
        // snmpd.conf — a newline, quote or backslash could break out of the line.
        for (field, val) in [("location", &snmp.location), ("contact", &snmp.contact)] {
            if let Some(v) = val
                && v.bytes().any(|b| matches!(b, b'\n' | b'\r' | b'"' | b'\\'))
            {
                bail!("services snmp {field}: must not contain a newline, quote or backslash");
            }
        }
        for src in &snmp.allow {
            if validate_cidr_or_ip(src).is_err() && validate_ipv6_cidr(src).is_err() {
                bail!("services snmp allow {src:?}: not an IPv4/IPv6 address or CIDR");
            }
        }
        if snmp.community.is_none() && !snmp.is_empty() {
            bail!("services snmp: a `community` is required to run the agent");
        }

        // SSH daemon: an optional non-default port (u16, so >0 by construction —
        // reject 0) and an optional listen-address that must be a real IP the box
        // could hold. The keys themselves live per-user under [[system.login]].
        let ssh = &self.services.ssh;
        if let Some(p) = ssh.port
            && p == 0
        {
            bail!("services ssh port: must be 1-65535");
        }
        if let Some(addr) = &ssh.listen_address
            && validate_ipv4(addr).is_err()
            && validate_ipv6(addr).is_err()
        {
            bail!("services ssh listen-address {addr:?}: not an IPv4/IPv6 address");
        }

        // Web console: same shape as sshd's. The port defaults to 8080 and the
        // bind address to localhost, so an enabled console is not an exposed one
        // until an address is named.
        let web = &self.services.web;
        if web
            .confirm_timeout
            .is_some_and(|seconds| !(1..=3600).contains(&seconds))
        {
            bail!("services web confirm-timeout: must be 1–3600 seconds");
        }
        if let Some(p) = web.port
            && p == 0
        {
            bail!("services web port: must be 1-65535");
        }
        if let Some(addr) = &web.listen_address
            && validate_ipv4(addr).is_err()
            && validate_ipv6(addr).is_err()
        {
            bail!("services web listen-address {addr:?}: not an IPv4/IPv6 address");
        }
        // TLS (H3): an operator-supplied certificate needs both halves — a cert
        // without its key (or vice versa) cannot serve TLS — and neither half is
        // meaningful once TLS is turned off.
        for (field, path) in [("tls-cert", &web.tls_cert), ("tls-key", &web.tls_key)] {
            if let Some(path) = path {
                WebConsole::validate_tls_path(field, path)?;
            }
        }
        match (&web.tls_cert, &web.tls_key) {
            (Some(_), None) => bail!("services web tls-cert: also set tls-key (both or neither)"),
            (None, Some(_)) => bail!("services web tls-key: also set tls-cert (both or neither)"),
            _ => {}
        }
        if !web.tls && (web.tls_cert.is_some() || web.tls_key.is_some()) {
            bail!("services web: tls-cert/tls-key set but tls is false — enable tls or drop them");
        }

        // Local login accounts ([[system.login]]): a POSIX-ish username, single-line
        // OpenSSH keys (written verbatim into a per-user authorized_keys, so a
        // newline would inject a second key line), and a crypt(3) hashed password
        // (never plaintext — a value that is not `$id$salt$hash` is almost certainly
        // a plaintext password pasted by mistake, which we must refuse to store).
        let mut seen_users = std::collections::BTreeSet::new();
        for login in &self.system.logins {
            let u = &login.username;
            if matches!(u.as_str(), "root" | "nobody" | "sshd")
                || u == crate::openconnect::WORKER_USER
                || u.starts_with("systemd-")
            {
                bail!("system login {u:?}: reserved operating-system account");
            }
            if !seen_users.insert(u.as_str()) {
                bail!("system login {u:?}: duplicate username");
            }
            let mut chars = u.chars();
            let ok_first = chars
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
            let ok_rest = chars.all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
            if u.is_empty() || u.len() > 32 || !ok_first || !ok_rest {
                bail!(
                    "system login {u:?}: not a valid username \
                     (letter/underscore then letters/digits/-/_, max 32)"
                );
            }
            for key in &login.ssh_keys {
                let k = key.trim();
                if k.is_empty() || k.starts_with('#') {
                    bail!("system login {u} ssh-key: must be a non-empty OpenSSH key line");
                }
                if key.bytes().any(|b| matches!(b, b'\n' | b'\r')) {
                    bail!("system login {u} ssh-key: must not contain a newline");
                }
                if k.split_whitespace().count() < 2 {
                    bail!(
                        "system login {u} ssh-key {key:?}: not an OpenSSH key \
                         (expected `<type> <base64> [comment]`)"
                    );
                }
            }
            if let Some(h) = &login.hashed_password {
                // A crypt(3) hash is `$<id>$[params$]<salt>$<hash>` — at least three
                // `$`-separated non-empty fields after the leading `$`. Reject a bare
                // string (a plaintext password) or a `$`-less value.
                let looks_hashed = h.starts_with('$')
                    && h.split('$').filter(|s| !s.is_empty()).count() >= 3
                    && !h.bytes().any(|b| matches!(b, b'\n' | b'\r' | b':'));
                if !looks_hashed {
                    bail!(
                        "system login {u} hashed-password: must be a crypt(3) hash \
                         like `$6$salt$hash` (from `mkpasswd -m sha-512`), not a plaintext password"
                    );
                }
            }
        }

        // HA config sync ([system.config-sync]): each peer is a host or host:port
        // the config is pushed to; a shared secret is required to authenticate the
        // push (and to arm this box's receiving API), so peers without a secret are
        // a misconfiguration that would silently never sync.
        let cs = &self.system.config_sync;
        for peer in &cs.peers {
            validate_sync_peer(peer).map_err(|e| anyhow::anyhow!("system config-sync peer {e}"))?;
        }
        if !cs.peers.is_empty() {
            match &cs.secret {
                Some(s) if !s.is_empty() => {}
                _ => bail!("system config-sync: a `secret` is required to push to peers"),
            }
        }
        // A pinned peer fingerprint (H3) is curl's `sha256//<base64>` value: the
        // base64 of a 32-byte SHA-256, i.e. 44 base64 characters ending in `=`.
        // Reject anything else so a typo is caught at commit, not as a silent
        // "peer refused" at push time.
        if let Some(fp) = &cs.peer_fingerprint
            && !is_valid_pinned_sha256(fp)
        {
            bail!(
                "system config-sync peer-fingerprint {fp:?}: expected the base64 SHA-256 of \
                     the peer's public key (44 base64 chars, printed in the peer's log as \
                     `TLS pin sha256//…` when its console starts)"
            );
        }

        // HA conntrack sync ([system.conntrack-sync], C9): the eBPF conntrack table
        // is mirrored to each peer so established NAT flows survive a VRRP failover.
        // `listen` and every `peer` must be a host or host:port; the interval must
        // be a sane, non-zero cadence.
        let cts = &self.system.conntrack_sync;
        if !cts.is_empty() {
            if !cs
                .secret
                .as_ref()
                .is_some_and(|secret| (32..=1024).contains(&secret.len()))
            {
                bail!(
                    "system conntrack-sync: legacy unauthenticated replication is disabled; explicitly configure a 32..1024-byte random system config-sync secret and state peers on both nodes, or delete system conntrack-sync before upgrading; no credential or management listener is configured automatically"
                );
            }
            if cts.peers.is_empty() {
                bail!(
                    "system conntrack-sync: authenticated state replication requires explicit peers; listen-only legacy replication is disabled"
                );
            }
        }
        if let Some(listen) = &cts.listen {
            validate_sync_peer(listen)
                .map_err(|e| anyhow::anyhow!("system conntrack-sync listen {e}"))?;
        }
        for peer in &cts.peers {
            validate_sync_peer(peer)
                .map_err(|e| anyhow::anyhow!("system conntrack-sync peer {e}"))?;
        }
        if let Some(iv) = cts.interval
            && (iv == 0 || iv > 3600)
        {
            bail!("system conntrack-sync: interval {iv} must be 1..=3600 seconds");
        }

        // mDNS reflector: every listed interface must be declared, and a reflector
        // needs at least two links to bridge between.
        let mdns = &self.services.mdns;
        for iface in &mdns.interface {
            if !self.interfaces.iter().any(|i| &i.name == iface) {
                bail!("services mdns interface {iface:?}: not a declared interface");
            }
        }
        if !mdns.interface.is_empty() && mdns.interface.len() < 2 {
            bail!("services mdns: a reflector needs at least two interfaces to bridge between");
        }

        // Dynamic DNS: a configured client needs a hostname; the watched interface
        // (if given) must be declared.
        let dd = &self.services.dyndns;
        if !dd.is_empty() && dd.hostname.is_none() {
            bail!("services dyndns: a `hostname` is required");
        }
        if let Some(provider) = &dd.provider {
            validate_dyndns_provider(provider)?;
        }
        if let Some(h) = &dd.hostname {
            validate_host(h).with_context(|| "services dyndns hostname")?;
        }
        if let Some(s) = &dd.server {
            validate_host(s).with_context(|| "services dyndns server")?;
        }
        // login/password are rendered into ddclient.conf lines — a newline or a
        // single-quote could smuggle another directive.
        for (field, val) in [("login", &dd.login), ("password", &dd.password)] {
            if let Some(v) = val
                && v.bytes().any(|b| matches!(b, b'\n' | b'\r' | b'\''))
            {
                bail!("services dyndns {field}: must not contain a newline or single-quote");
            }
        }
        if let Some(iface) = &dd.interface
            && !self.interfaces.iter().any(|i| &i.name == iface)
        {
            bail!("services dyndns interface {iface:?}: not a declared interface");
        }

        // PPPoE server: a subscriber is its password. The delete path already
        // refuses to take one away — "a subscriber without a password is one
        // anybody can be" — but the create path let one be born without: naming
        // any other field (`… user alice address 10.0.0.5`) made the account,
        // and the empty secret went straight into `chap-secrets` as a row that
        // authenticates on an empty password.
        // Everything else the concentrator is told arrives as words of one
        // `$PPPOE_SERVER_ARGS` line, so each value must be exactly one word of
        // the shape it claims to be — a space in an interface name is an extra
        // `pppoe-server` option, a newline another environment assignment.
        let bng = &self.services.pppoe_server;
        if let Some(iface) = &bng.interface
            && !self.interfaces.iter().any(|i| &i.name == iface)
        {
            bail!("services pppoe-server interface {iface:?}: not a declared interface");
        }
        for (field, value) in [
            ("local-address", &bng.local_address),
            ("pool-start", &bng.pool_start),
        ] {
            if let Some(v) = value {
                validate_ipv4(v).with_context(|| format!("services pppoe-server {field}"))?;
            }
        }
        for d in &bng.dns {
            validate_ipv4(d).with_context(|| "services pppoe-server dns")?;
        }
        for (field, value) in [
            ("service-name", &bng.service_name),
            ("ac-name", &bng.ac_name),
        ] {
            if let Some(v) = value
                && (v.is_empty()
                    || v.bytes().any(|b| {
                        b.is_ascii_control() || matches!(b, b' ' | b'"' | b'\\' | b'\'' | b'#')
                    }))
            {
                bail!(
                    "services pppoe-server {field}: must be one word, without whitespace, a \
                         control character, quote, backslash or '#'"
                );
            }
        }
        for u in &self.services.pppoe_server.users {
            if u.name.trim().is_empty() {
                bail!("services pppoe-server: a subscriber name must not be empty");
            }
            if u.password.is_empty() {
                bail!(
                    "services pppoe-server: user {:?} password is required — a subscriber \
                     without a password is one anybody can be",
                    u.name
                );
            }
        }

        // DHCP relay: upstream servers are IPv4; every relay interface must be
        // declared and must NOT also run a local DHCP server (a link is either
        // served locally or relayed upstream, never both).
        let relay = &self.services.dhcp_relay;
        if !relay.is_empty() {
            if relay.server.is_empty() && relay.server6.is_empty() {
                bail!(
                    "services dhcp-relay: at least one upstream `server` (IPv4) or `server6` (IPv6) is required"
                );
            }
            if relay.interface.is_empty() {
                bail!("services dhcp-relay: at least one `interface` to relay on is required");
            }
        }
        for srv in &relay.server {
            validate_ipv4(srv).with_context(|| "services dhcp-relay server")?;
        }
        for srv in &relay.server6 {
            validate_ipv6(srv).with_context(|| "services dhcp-relay server6")?;
        }
        let has_static =
            |a: &Option<String>| matches!(a.as_deref(), Some(x) if x != "dhcp" && x != "auto");
        for iface in &relay.interface {
            match self.interfaces.iter().find(|i| &i.name == iface) {
                Some(i) if i.dhcp_server.is_some() => bail!(
                    "services dhcp-relay interface {iface:?}: already runs a DHCP server (a link is either served or relayed, not both)"
                ),
                // The relay (dnsmasq) listens on the interface's own address and
                // stamps it as the relay source, so a client-facing relay link needs
                // a static address in each relayed family (a `dhcp`/`auto`/unset link
                // cannot relay that family). v4 relay ⇒ needs `address`; v6 relay ⇒
                // needs `address6`.
                Some(i) => {
                    if !relay.server.is_empty() && !has_static(&i.address) {
                        bail!(
                            "services dhcp-relay interface {iface:?}: needs a static `address` to relay IPv4 (stamped as the DHCP giaddr)"
                        );
                    }
                    if !relay.server6.is_empty() && !has_static(&i.address6) {
                        bail!(
                            "services dhcp-relay interface {iface:?}: needs a static `address6` to relay IPv6"
                        );
                    }
                }
                None => bail!("services dhcp-relay interface {iface:?}: not a declared interface"),
            }
        }

        // L7 reverse proxy (roadmap C22): each frontend needs a safe name, a
        // valid port, at least one host:port backend, and — when TLS-terminating
        // — a certificate that names a declared PKI leaf (or ACME). Names and
        // ports must not collide across frontends.
        let mut seen_proxy = HashSet::new();
        let mut seen_proxy_port = HashSet::new();
        for rp in &self.services.reverse_proxy {
            if rp.name.is_empty() {
                bail!("services reverse-proxy: a frontend name must not be empty");
            }
            if !rp
                .name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            {
                bail!(
                    "services reverse-proxy {:?}: name may only contain letters, digits, '-' and '_'",
                    rp.name
                );
            }
            if !seen_proxy.insert(rp.name.as_str()) {
                bail!("services reverse-proxy: duplicate frontend {:?}", rp.name);
            }
            if rp.port == Some(0) {
                bail!("services reverse-proxy {:?}: port 0 is not valid", rp.name);
            }
            if !seen_proxy_port.insert(rp.port()) {
                bail!(
                    "services reverse-proxy {:?}: port {} is already bound by another frontend",
                    rp.name,
                    rp.port()
                );
            }
            if rp.backends.is_empty() {
                bail!(
                    "services reverse-proxy {:?}: at least one `backend` (host:port) is required",
                    rp.name
                );
            }
            for b in &rp.backends {
                validate_endpoint(b)
                    .with_context(|| format!("services reverse-proxy {:?} backend", rp.name))?;
            }
            if let Some(cert) = &rp.certificate {
                let cert_ok =
                    cert == ACME_CA || self.pki.certificates.iter().any(|c| &c.name == cert);
                if !cert_ok {
                    bail!(
                        "services reverse-proxy {:?}: certificate {cert:?} is not a declared pki certificate",
                        rp.name
                    );
                }
            }
        }

        // UDP broadcast relay (roadmap C18): a relay needs a name nothing else
        // uses, a real port, and interfaces that exist. A relay naming an
        // interface the box does not have would bind nothing and carry nothing,
        // while `show` listed it as configured.
        let mut seen_relay = HashSet::new();
        for r in &self.services.broadcast_relay {
            if r.name.is_empty() {
                bail!("services broadcast-relay: a relay name must not be empty");
            }
            if !seen_relay.insert(r.name.as_str()) {
                bail!("services broadcast-relay: duplicate relay {:?}", r.name);
            }
            crate::relay::validate(r)?;
            for iface in &r.interface {
                if !self.interfaces.iter().any(|i| &i.name == iface) {
                    bail!(
                        "services broadcast-relay {:?}: {iface:?} is not a declared interface",
                        r.name
                    );
                }
            }
        }

        // Remote syslog (roadmap C12): a collector needs a reachable address and a
        // real port. A duplicate target is refused rather than deduped — two
        // identical `omfwd` actions would double every message at the collector,
        // and someone who wrote it twice meant two different collectors.
        let mut seen_syslog = HashSet::new();
        for t in &self.services.syslog.targets {
            if t.host.trim().is_empty() {
                bail!("services syslog: a target needs a `host`");
            }
            validate_host(&t.host).with_context(|| "services syslog target host")?;
            if t.port == Some(0) {
                bail!("services syslog target {:?}: port 0 is not valid", t.host);
            }
            let key = (t.host.as_str(), t.port.unwrap_or(DEFAULT_SYSLOG_PORT));
            if !seen_syslog.insert(key) {
                bail!("services syslog: duplicate target {}:{}", key.0, key.1);
            }
        }

        // Alert notifications (roadmap C23). The point of this block is to refuse
        // a configuration that LOOKS like it alerts and does not: half a mail
        // target is worse than none, because nobody goes looking for the alert
        // that never arrives.
        let alerts = &self.services.alerts;
        let mut seen_hook = HashSet::new();
        for url in &alerts.webhook {
            // Named by scheme and host only: the rest of the URL is its
            // bearer token, which configuration reads redact for accounts.
            let shown = crate::alert::webhook_label(url);
            if !(url.starts_with("https://") || url.starts_with("http://")) {
                bail!("services alerts webhook {shown}: must be an http(s) URL");
            }
            reject_config_token("services alerts webhook", url)?;
            if !seen_hook.insert(url.as_str()) {
                bail!("services alerts: duplicate webhook {shown}");
            }
        }
        let mail = &alerts.mail;
        if !mail.is_empty() && !mail.is_deliverable() {
            bail!(
                "services alerts mail: both `to` and `relay` are required to send \
                 (got to={:?}, relay={:?})",
                mail.to,
                mail.relay
            );
        }
        if let Some(relay) = &mail.relay {
            validate_host(relay).with_context(|| "services alerts mail relay")?;
        }
        if mail.port == Some(0) {
            bail!("services alerts mail: port 0 is not valid");
        }
        for (field, addr) in [("to", &mail.to), ("from", &mail.from)] {
            if let Some(a) = addr {
                // Not a full RFC 5322 parse — just enough that msmtp gets an
                // address rather than a word, and that nothing can break out of
                // the rendered config line.
                if !a.contains('@') || a.starts_with('@') || a.ends_with('@') {
                    bail!("services alerts mail {field} {a:?}: not an email address");
                }
                reject_config_token(&format!("services alerts mail {field}"), a)?;
            }
        }
        if mail.password.is_some() && mail.user.is_none() {
            bail!("services alerts mail: a `password` without a `user` cannot authenticate");
        }
        if let Some(user) = &mail.user {
            reject_config_token("services alerts mail user", user)?;
        }
        if let Some(pw) = &mail.password {
            // A password may contain spaces; a newline or quote would still break
            // out of the rendered msmtp line.
            if pw
                .bytes()
                .any(|b| b.is_ascii_control() || matches!(b, b'"' | b'\\'))
            {
                bail!(
                    "services alerts mail password: must not contain a control \
                     character, quote or backslash"
                );
            }
        }
        // An authenticated submission over a cleartext link hands the relay
        // password to anyone on the path. Refusing is better than a warning
        // nobody reads.
        if mail.user.is_some() && mail.starttls == Some(false) {
            bail!(
                "services alerts mail: refusing to send SMTP credentials without \
                 STARTTLS — remove `user`/`password`, or leave `starttls` on"
            );
        }

        // Intrusion detection (roadmap C11). Everything here is refused at commit
        // rather than discovered at run time, because the failure is silent in the
        // worst way: Suricata that will not start, or starts with no rules, leaves
        // an operator believing the box is watched when nothing is.
        // Management groups. Refused rather than warned about: an account
        // pointing at a group that does not exist would be an account with no
        // management access, which reads from the configuration as though it had
        // some.
        let mut seen_group = HashSet::new();
        for g in &self.system.groups {
            validate_hostname(&g.name).with_context(|| format!("system group {:?}", g.name))?;
            if !seen_group.insert(g.name.as_str()) {
                bail!("duplicate system group {:?}", g.name);
            }
        }
        for login in &self.system.logins {
            if let Some(group) = &login.group
                && !self.system.groups.iter().any(|g| &g.name == group)
            {
                bail!(
                    "system login {:?}: group {group:?} is not declared — \
                         add `set system group {group} permission read-only` or \
                         read-write",
                    login.username
                );
            }
        }

        // C20 captive portal. Everything here is refused rather than warned
        // about, because each failure looks the same from the outside — a guest
        // zone with no way onto the network — and none of them is visible until
        // somebody is standing there with a laptop.
        let portal = &self.services.portal;
        if let Some(zone) = &portal.zone {
            if !self
                .interfaces
                .iter()
                .any(|i| i.zone.as_deref() == Some(zone))
            {
                bail!(
                    "services portal zone {zone:?}: no interface is in that zone, \
                     so there is nobody to hold at the gate"
                );
            }
            // The portal binds the appliance's address in the gated zone and
            // announces it in DHCP option 114. Without a static address there is
            // nothing to bind and nothing to announce — and the gate would close
            // the zone around a page nobody can reach.
            let addressed = self
                .interfaces
                .iter()
                .any(|i| i.zone.as_deref() == Some(zone) && !i.disabled && i.address.is_some());
            if !addressed {
                bail!(
                    "services portal zone {zone:?}: needs an enabled interface with a \
                     static address — that address is what the portal listens on and \
                     what DHCP option 114 points clients at"
                );
            }
            if let Some(pass) = &portal.passphrase {
                if pass.trim().is_empty() {
                    bail!(
                        "services portal passphrase: empty — omit it for a \
                         click-through portal rather than setting nothing"
                    );
                }
                reject_config_token("services portal passphrase", pass)?;
            }
            if let Some(msg) = &portal.message {
                validate_description(msg).context("services portal message")?;
            }
            if let Some(secs) = portal.session_timeout {
                // The agent's own ceiling. Refusing here beats having every login
                // silently granted a shorter session than the config promises.
                if secs == 0 || secs > 86_400 {
                    bail!(
                        "services portal session-timeout {secs}: must be 1..=86400 \
                         seconds — an admission that outlives the visit is an access \
                         nobody remembers granting"
                    );
                }
            }
            if let Some(port) = portal.port
                && port == 0
            {
                bail!("services portal port 0: not a port");
            }
        }

        // C18 NAT-PMP. Both zones are refused rather than warned about: a wrong
        // one here means either a daemon nobody can reach or — worse — mappings
        // opened on the wrong zone, and neither shows up until somebody's
        // console cannot connect.
        let pm = &self.services.port_mapping;
        if let Some(zone) = &pm.zone {
            let Some(wan) = &pm.wan_zone else {
                bail!(
                    "services port-mapping: needs `wan-zone` — a mapping has to be \
                     opened on some zone, and opening it on all of them would open \
                     the port on the LAN too"
                );
            };
            if wan == zone {
                bail!(
                    "services port-mapping: zone and wan-zone are both {zone:?}; \
                     that maps a port on the very zone the request came from"
                );
            }
            for (what, z) in [("zone", zone), ("wan-zone", wan)] {
                let addressed = self
                    .interfaces
                    .iter()
                    .any(|i| i.zone.as_deref() == Some(z) && !i.disabled && i.address.is_some());
                if !addressed {
                    bail!(
                        "services port-mapping {what} {z:?}: needs an enabled interface \
                         with a static address"
                    );
                }
            }
            if let Some(secs) = pm.max_lifetime {
                // The agent's own ceiling. Refusing here beats granting a client
                // less than the configuration promised it.
                if secs == 0 || secs > 86_400 {
                    bail!(
                        "services port-mapping max-lifetime {secs}: must be 1..=86400 \
                         seconds — an inbound port that outlives what asked for it is \
                         a hole nobody can account for"
                    );
                }
            }
        }

        let ids = &self.services.ids;
        if !ids.is_empty() {
            let mut seen_iface = HashSet::new();
            for name in &ids.interfaces {
                // Deliberately NOT required to be a declared interface: an
                // appliance can perfectly well watch a link whose addressing it
                // does not own, and a check against the config would refuse that.
                validate_iface_name(name).with_context(|| "services ids interface")?;
                if !seen_iface.insert(name.as_str()) {
                    bail!("services ids: interface {name:?} is watched twice");
                }
            }
            for net in &ids.home_net {
                validate_cidr_or_ip(net).with_context(|| "services ids home-net")?;
            }
            if ids.rules.is_empty() && ids.rulesets.is_empty() {
                bail!(
                    "services ids: no rules — add `rule` or `ruleset`, or remove \
                     the interfaces; a detector with no rules detects nothing"
                );
            }
            let mut seen_sid = HashSet::new();
            for rule in &ids.rules {
                let sid = validate_ids_rule(rule)?;
                if !seen_sid.insert(sid) {
                    // Suricata refuses to load a duplicate sid at all, so this
                    // would take down the whole ruleset, not just one rule.
                    bail!("services ids: duplicate rule sid {sid}");
                }
            }
            let mut seen_set = HashSet::new();
            for path in &ids.rulesets {
                if !path.starts_with('/') {
                    bail!(
                        "services ids ruleset {path:?}: must be an absolute path \
                         (the detector's working directory is not the operator's)"
                    );
                }
                reject_config_token("services ids ruleset", path)?;
                if !seen_set.insert(path.as_str()) {
                    bail!("services ids: duplicate ruleset {path:?}");
                }
            }
            for entry in &ids.never_block {
                validate_cidr_or_ip(entry).with_context(|| "services ids never-block")?;
            }
            if let Some(sev) = ids.block_severity {
                // Suricata's own range. A ceiling of 0 blocks nothing while
                // looking switched on, which is the failure this whole block of
                // validation exists to prevent.
                if !(1..=4).contains(&sev) {
                    bail!(
                        "services ids block-severity {sev}: must be 1..=4 \
                         (1 is the most severe)"
                    );
                }
            }
            if ids.block_duration == Some(0) {
                bail!("services ids block-duration: 0 seconds is not a block");
            }
            if !ids.blocks_on_alert()
                && (ids.block_severity.is_some()
                    || ids.block_duration.is_some()
                    || !ids.never_block.is_empty())
            {
                bail!(
                    "services ids: block-severity/block-duration/never-block have \
                     no effect without `block-on-alert true`"
                );
            }
            if ids.blocks_on_alert() && ids.never_block.is_empty() {
                // A warning, not a refusal: which addresses must stay reachable
                // is genuinely the operator's call, and some boxes have no
                // management network to protect. But nobody discovers they needed
                // this before they needed it.
                warn_once(
                    self,
                    &format!(
                        "warning: services ids: block-on-alert is on with no \
                         `never-block` — an alert on your management network will \
                         block your own way in. Blocks do expire (after {}s).",
                        ids.block_duration()
                    ),
                );
            }
        }

        // Multi-WAN (roadmap C6): every uplink must name a declared interface,
        // no interface or routing-table id may be shared between uplinks, table
        // ids must avoid the kernel's reserved tables, gateways are IPv4 (or
        // `dhcp`) and health-check targets are IPv4. A single uplink is allowed
        // (it just has nothing to fail over to) — no artificial floor.
        let mw = &self.multiwan;
        if mw.uplinks.is_empty() && !mw.mode.is_default() {
            bail!("multiwan mode set but no uplinks defined");
        }
        let mut seen_if: HashSet<&str> = HashSet::new();
        let mut seen_tbl: HashSet<u32> = HashSet::new();
        for (idx, u) in mw.uplinks.iter().enumerate() {
            if !self.interfaces.iter().any(|i| i.name == u.interface) {
                bail!(
                    "multiwan uplink {:?}: not a declared interface",
                    u.interface
                );
            }
            if !seen_if.insert(u.interface.as_str()) {
                bail!(
                    "multiwan uplink {:?}: an interface may back only one uplink",
                    u.interface
                );
            }
            let tbl = mw.table_for(idx, u);
            // 0 = unspec, 253 = default, 254 = main, 255 = local — kernel-reserved.
            if matches!(tbl, 0 | 253 | 254 | 255) {
                bail!(
                    "multiwan uplink {:?}: table {tbl} is reserved (local/main/default)",
                    u.interface
                );
            }
            if !seen_tbl.insert(tbl) {
                bail!(
                    "multiwan uplink {:?}: routing-table {tbl} is used by more than one uplink",
                    u.interface
                );
            }
            if let Some(w) = u.weight
                && w == 0
            {
                bail!("multiwan uplink {:?}: weight must be non-zero", u.interface);
            }
            if let Some(gw) = &u.gateway
                && gw != "dhcp"
            {
                validate_ipv4(gw)
                    .with_context(|| format!("multiwan uplink {:?} gateway", u.interface))?;
            }
            for t in &u.check.targets {
                validate_ipv4(t).with_context(|| {
                    format!("multiwan uplink {:?} health-check target", u.interface)
                })?;
            }
            if u.check.interval == Some(0) {
                bail!(
                    "multiwan uplink {:?}: health-check interval must be >= 1 second",
                    u.interface
                );
            }
            if u.check.timeout == Some(0) {
                bail!(
                    "multiwan uplink {:?}: health-check timeout must be >= 1 second",
                    u.interface
                );
            }
        }

        // VPN / IPsec (roadmap C2): a policy-based IKEv2 site-to-site tunnel.
        // Names are unique + section-key-safe; endpoints are IPv4; the traffic
        // selectors are IPv4 CIDRs; a PSK is mandatory; the IKE version,
        // start-action and proposals come from the accepted sets/charset (all
        // three are rendered verbatim into swanctl.conf, so they are a security
        // boundary — a value must not smuggle a config line).
        let mut seen_vpn: HashSet<&str> = HashSet::new();
        for c in &self.vpn.ipsec {
            if c.name.is_empty() {
                bail!("vpn ipsec: a connection name must not be empty");
            }
            if !c
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                bail!(
                    "vpn ipsec {:?}: name may only contain letters, digits, '-' and '_'",
                    c.name
                );
            }
            if !seen_vpn.insert(c.name.as_str()) {
                bail!("vpn ipsec: duplicate connection {:?}", c.name);
            }
            validate_ipv4(&c.local).with_context(|| format!("vpn ipsec {:?} local", c.name))?;
            validate_ipv4(&c.remote).with_context(|| format!("vpn ipsec {:?} remote", c.name))?;
            for (which, subnet) in [
                ("local-subnet", &c.local_subnet),
                ("remote-subnet", &c.remote_subnet),
            ] {
                match subnet {
                    Some(s) => validate_cidr_or_ip(s)
                        .with_context(|| format!("vpn ipsec {:?} {which}", c.name))?,
                    // A policy-based tunnel's selectors *are* its reach: without
                    // them charon negotiates nothing and the tunnel encrypts no
                    // traffic at all. A route-based one takes them from the
                    // routing table, so leaving them out is the normal case.
                    None if c.vti.is_none() => bail!(
                        "vpn ipsec {:?}: {which} is required on a policy-based tunnel (or bind a `vti`)",
                        c.name
                    ),
                    None => {}
                }
            }
            let default_selector = |net: &Option<String>| {
                net.as_deref().is_some_and(|s| {
                    s.rsplit_once('/')
                        .is_some_and(|(_, prefix)| prefix.parse::<u8>().ok() == Some(0))
                })
            };
            if c.vti.is_none()
                && default_selector(&c.local_subnet)
                && default_selector(&c.remote_subnet)
            {
                bail!(
                    "vpn ipsec {:?}: policy IPsec cannot use /0 on both sides; bind a `vti` and configure routes instead (otherwise the inbound policy also requires LAN ingress to be encrypted)",
                    c.name
                );
            }
            // The interface a route-based tunnel binds to has to exist and has to
            // be one — binding to an ordinary NIC would load, and encrypt nothing.
            if let Some(vti) = &c.vti {
                match self.interfaces.iter().find(|i| &i.name == vti) {
                    None => bail!(
                        "vpn ipsec {:?}: vti {vti:?} is not a configured interface",
                        c.name
                    ),
                    Some(i) if !i.is_vti() => bail!(
                        "vpn ipsec {:?}: vti {vti:?} is not a `type = \"vti\"` interface",
                        c.name
                    ),
                    Some(_) => {}
                }
            }
            if c.psk.is_empty() {
                bail!("vpn ipsec {:?}: psk is required", c.name);
            }
            if c.psk.len() < 8 {
                bail!("vpn ipsec {:?}: psk must be at least 8 characters", c.name);
            }
            // The PSK is rendered inside double quotes in the secrets file — a
            // quote or a newline would break out of it.
            if c.psk.bytes().any(|b| b == b'"' || b == b'\n' || b == b'\r') {
                bail!(
                    "vpn ipsec {:?}: psk must not contain a quote or newline",
                    c.name
                );
            }
            if let Some(v) = c.ike_version
                && v != 1
                && v != 2
            {
                bail!("vpn ipsec {:?}: ike-version {v} must be 1 or 2", c.name);
            }
            if let Some(sa) = &c.start_action
                && !matches!(sa.as_str(), "start" | "trap" | "none")
            {
                bail!(
                    "vpn ipsec {:?}: start-action {sa:?} must be start|trap|none",
                    c.name
                );
            }
            if let Some(p) = &c.ike_proposal {
                validate_ipsec_proposal(p)
                    .with_context(|| format!("vpn ipsec {:?} ike-proposal", c.name))?;
            }
            if let Some(p) = &c.esp_proposal {
                validate_ipsec_proposal(p)
                    .with_context(|| format!("vpn ipsec {:?} esp-proposal", c.name))?;
            }
            if let Some(id) = &c.local_id {
                validate_ipsec_id(id)
                    .with_context(|| format!("vpn ipsec {:?} local-id", c.name))?;
            }
            if let Some(id) = &c.remote_id {
                validate_ipsec_id(id)
                    .with_context(|| format!("vpn ipsec {:?} remote-id", c.name))?;
            }
        }

        // vpn wireguard (roadmap C1): each tunnel names a `type = "wireguard"`
        // interface and carries its private key, listen port and peers (the keys
        // are a security boundary — rendered verbatim into the interface's
        // `.netdev`). Names are unique and must reference a declared wireguard
        // interface; conversely, every wireguard interface must have exactly one
        // tunnel (its private key lives here, not on the interface).
        let mut seen_wg: HashSet<&str> = HashSet::new();
        for t in &self.vpn.wireguard {
            if !seen_wg.insert(t.name.as_str()) {
                bail!("vpn wireguard: duplicate tunnel {:?}", t.name);
            }
            match self.interfaces.iter().find(|i| i.name == t.name) {
                Some(i) if i.is_wireguard() => {}
                Some(_) => bail!(
                    "vpn wireguard {:?}: interface {:?} is not type=wireguard",
                    t.name,
                    t.name
                ),
                None => bail!(
                    "vpn wireguard {:?}: no such interface (declare `interface {} type wireguard` first)",
                    t.name,
                    t.name
                ),
            }
            if t.private_key.is_empty() {
                bail!("vpn wireguard {:?}: private-key is required", t.name);
            }
            validate_wg_key(&t.private_key)
                .with_context(|| format!("vpn wireguard {:?} private-key", t.name))?;
            if t.listen_port == Some(0) {
                bail!("vpn wireguard {:?}: listen-port 0 is not valid", t.name);
            }
            for peer in &t.peers {
                validate_wg_key(&peer.public_key)
                    .with_context(|| format!("vpn wireguard {:?} peer public-key", t.name))?;
                for cidr in &peer.allowed_ips {
                    validate_cidr_or_ip(cidr)
                        .with_context(|| format!("vpn wireguard {:?} peer allowed-ips", t.name))?;
                }
                if let Some(ep) = &peer.endpoint {
                    validate_endpoint(ep)
                        .with_context(|| format!("vpn wireguard {:?} peer endpoint", t.name))?;
                }
                if let Some(psk) = &peer.preshared_key {
                    validate_wg_key(psk).with_context(|| {
                        format!("vpn wireguard {:?} peer preshared-key", t.name)
                    })?;
                }
            }
        }
        // Every `type = "wireguard"` interface needs its matching tunnel — the
        // private key lives under vpn, so a bare wireguard interface is incomplete.
        for iface in &self.interfaces {
            if iface.is_wireguard() && !seen_wg.contains(iface.name.as_str()) {
                bail!(
                    "interface {:?}: missing vpn wireguard {} private-key",
                    iface.name,
                    iface.name
                );
            }
        }

        // OpenConnect road-warrior server (roadmap C17): a single TLS VPN
        // service. The server cert must be a declared PKI leaf (or ACME); the
        // pool/routes/dns are IP formats; users carry a safe charset + secret
        // that lands in a line-based password file.
        if let Some(oc) = &self.vpn.openconnect {
            if oc.port == Some(0) {
                bail!("vpn openconnect: port 0 is not valid");
            }
            if !oc.pool.contains('/') {
                bail!(
                    "vpn openconnect: pool must be a CIDR with a prefix length (e.g. 10.99.0.0/24)"
                );
            }
            validate_cidr_or_ip(&oc.pool).with_context(
                || "vpn openconnect: pool must be an IPv4 CIDR (e.g. 10.99.0.0/24)",
            )?;
            for d in &oc.dns {
                if d.parse::<IpAddr>().is_err() {
                    bail!("vpn openconnect: dns {d:?} is not an IP address");
                }
            }
            for r in &oc.routes {
                validate_cidr_or_ip(r).with_context(|| format!("vpn openconnect: route {r:?}"))?;
            }
            if oc.default_route && !oc.routes.is_empty() {
                bail!(
                    "vpn openconnect: `default-route` (full tunnel) and an explicit `routes` \
                     list are mutually exclusive"
                );
            }
            // The server certificate must name a declared leaf (or ACME).
            let cert_ok = oc.certificate == ACME_CA
                || self
                    .pki
                    .certificates
                    .iter()
                    .any(|c| c.name == oc.certificate);
            if !cert_ok {
                bail!(
                    "vpn openconnect: certificate {:?} is not a declared pki certificate",
                    oc.certificate
                );
            }
            if oc.users.is_empty() {
                bail!(
                    "vpn openconnect: at least one user is required (a server with no users \
                     can accept no one)"
                );
            }
            let mut seen_user = HashSet::new();
            for u in &oc.users {
                if u.name.is_empty() {
                    bail!("vpn openconnect: a user name must not be empty");
                }
                if !u
                    .name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                {
                    bail!(
                        "vpn openconnect: user {:?} name may only contain letters, digits, \
                         '-', '_' and '.'",
                        u.name
                    );
                }
                if !seen_user.insert(u.name.as_str()) {
                    bail!("vpn openconnect: duplicate user {:?}", u.name);
                }
                if u.password.is_empty() {
                    bail!("vpn openconnect: user {:?} password is required", u.name);
                }
                // The password lands in a line-based password file — a control
                // char (newline) would forge extra entries.
                if u.password.chars().any(|c| c.is_control()) {
                    bail!(
                        "vpn openconnect: user {:?} password must not contain control characters",
                        u.name
                    );
                }
            }
        }

        // PKI (roadmap C19): local CAs, issued leaf certs, an ACME account.
        // Names are unique + store-subdir-safe; subject components and SANs carry
        // only a safe charset (they are rendered into openssl subject / extension
        // arguments, so they are an injection boundary); a leaf's `ca` must name a
        // declared CA or be "acme" (in which case an [pki.acme] account must
        // exist); key types / usages / challenges come from the accepted sets.
        let mut seen_ca: HashSet<&str> = HashSet::new();
        for ca in &self.pki.cas {
            if ca.name.is_empty() {
                bail!("pki ca: a CA name must not be empty");
            }
            if !ca
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                bail!(
                    "pki ca {:?}: name may only contain letters, digits, '-' and '_'",
                    ca.name
                );
            }
            if ca.name == ACME_CA {
                bail!("pki ca: {ACME_CA:?} is reserved for ACME-obtained certificates");
            }
            if !seen_ca.insert(ca.name.as_str()) {
                bail!("pki ca: duplicate CA {:?}", ca.name);
            }
            validate_subject_component(&ca.common_name)
                .with_context(|| format!("pki ca {:?} common-name", ca.name))?;
            if let Some(o) = &ca.organization {
                validate_subject_component(o)
                    .with_context(|| format!("pki ca {:?} organization", ca.name))?;
            }
            if let Some(kt) = &ca.key_type
                && !matches!(kt.as_str(), "ec" | "rsa")
            {
                bail!("pki ca {:?}: key-type {kt:?} must be ec or rsa", ca.name);
            }
            if ca.validity_days == Some(0) {
                bail!("pki ca {:?}: validity-days must be greater than 0", ca.name);
            }
        }
        let mut seen_cert: HashSet<&str> = HashSet::new();
        for cert in &self.pki.certificates {
            if cert.name.is_empty() {
                bail!("pki certificate: a certificate name must not be empty");
            }
            if !cert
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                bail!(
                    "pki certificate {:?}: name may only contain letters, digits, '-' and '_'",
                    cert.name
                );
            }
            if !seen_cert.insert(cert.name.as_str()) {
                bail!("pki certificate: duplicate certificate {:?}", cert.name);
            }
            // The signing authority is a declared local CA, or "acme".
            if cert.ca == ACME_CA {
                if self.pki.acme.is_none() {
                    bail!(
                        "pki certificate {:?}: ca = \"acme\" but no [pki.acme] account is configured",
                        cert.name
                    );
                }
            } else if !self.pki.cas.iter().any(|c| c.name == cert.ca) {
                bail!(
                    "pki certificate {:?}: unknown ca {:?} (declare [[pki.ca]] or use \"acme\")",
                    cert.name,
                    cert.ca
                );
            }
            validate_subject_component(&cert.common_name)
                .with_context(|| format!("pki certificate {:?} common-name", cert.name))?;
            for san in &cert.subject_alt_names {
                validate_san(san).with_context(|| format!("pki certificate {:?}", cert.name))?;
            }
            if let Some(kt) = &cert.key_type
                && !matches!(kt.as_str(), "ec" | "rsa")
            {
                bail!(
                    "pki certificate {:?}: key-type {kt:?} must be ec or rsa",
                    cert.name
                );
            }
            if let Some(u) = &cert.usage
                && !matches!(u.as_str(), "server" | "client")
            {
                bail!(
                    "pki certificate {:?}: usage {u:?} must be server or client",
                    cert.name
                );
            }
            if cert.validity_days == Some(0) {
                bail!(
                    "pki certificate {:?}: validity-days must be greater than 0",
                    cert.name
                );
            }
        }
        if let Some(acme) = &self.pki.acme {
            validate_email(&acme.email).context("pki acme email")?;
            if let Some(url) = &acme.directory_url {
                validate_https_url(url).context("pki acme directory-url")?;
            }
            if let Some(ch) = &acme.challenge
                && !matches!(ch.as_str(), "http-01" | "dns-01")
            {
                bail!("pki acme: challenge {ch:?} must be http-01 or dns-01");
            }
        }
        // GeoIP (roadmap C15): a country the image has no addresses for would
        // block nothing while `show` listed it — the worst outcome for a feature
        // whose whole job is to block. How many prefixes the countries add, per
        // zone, is counted with every other map by `compile::capacity_errors`
        // at the end of validation.
        {
            // Every declared country is checked, even one no interface uses yet:
            // finding out it is unknown when a zone is first assigned is worse.
            let mut wanted: Vec<String> = self.firewall.geoip_block.clone();
            for z in self.zones.values() {
                for cc in &z.geoip_block {
                    if !wanted.contains(cc) {
                        wanted.push(cc.clone());
                    }
                }
            }
            for cc in &wanted {
                geoip_prefixes(cc)?;
            }
        }

        // What issuance itself needs, on top of a well-formed account: the rules
        // that would otherwise fail hours later inside a timer, with nobody
        // watching (roadmap C19).
        crate::acme::validate(&self.pki)?;

        if let Some(fleet) = &self.fleet {
            crate::fleet::validate(fleet)?;
        }

        // Signed update channel(s) (roadmap C13): every URL must be a fetchable
        // channel and every inline key must be a complete Ed25519 public SPKI,
        // not merely contain a PEM heading. Signature validity remains checked
        // by OpenSSL at update time. One checker, because the bare channel and each
        // named channel must be held to exactly the same bar.
        if let Some(up) = &self.update {
            let check_url = |what: &str, url: &str| -> Result<()> {
                // https (or file:// for an air-gapped mirror) only: a plain-http
                // channel would hand the manifest fetch to whoever is on path,
                // and the signature check should be the second line, not the
                // first.
                if !(url.starts_with("https://") || url.starts_with("file://")) {
                    bail!("{what}: url {url:?} must be an https:// or file:// URL");
                }
                Ok(())
            };
            let check_key = |what: &str, key: &str| -> Result<()> {
                if key.trim().is_empty() {
                    bail!("{what}: public-key is required (the pinned release signing key)");
                }
                crate::update_key::reference_or_pem(key)
                    .map_err(|error| anyhow::anyhow!("{what}: {error}"))?;
                Ok(())
            };
            // The legacy unnamed channel: `url` and `public-key` come together.
            match (&up.url, &up.public_key) {
                (Some(url), key) => {
                    check_url("update", url)?;
                    check_key("update", key.as_deref().unwrap_or(""))?;
                }
                (None, Some(_)) => bail!(
                    "update: public-key without a url — add `set update url <https-url>` \
                     or move both onto a named channel (set update channel <name> …)"
                ),
                (None, None) => {}
            }
            // Named channels: each is a complete channel on its own.
            let mut seen: Vec<&str> = Vec::new();
            for c in &up.channels {
                let what = format!("update channel {}", c.name);
                if seen.contains(&c.name.as_str()) {
                    bail!("update: channel {:?} is defined twice", c.name);
                }
                seen.push(&c.name);
                match &c.url {
                    Some(url) => check_url(&what, url)?,
                    None => bail!(
                        "{what}: url is required — set update channel {} url <https-url>",
                        c.name
                    ),
                }
                check_key(&what, c.public_key.as_deref().unwrap_or(""))?;
            }
            // The selection must point at something that exists — an update
            // path that dangles is found at 03:00 during an incident otherwise.
            if let Some(sel) = &up.channel
                && !up.channels.iter().any(|c| &c.name == sel)
            {
                bail!(
                    "update: channel {sel:?} is selected but not defined — define it \
                         (set update channel {sel} url …) or delete the selection \
                         (delete update channel)"
                );
            }
        }
        // EVPN: one identity feeding two lower halves, so the checks are about
        // agreement between them rather than about any single field.
        if !self.evpn.is_empty() {
            let e = &self.evpn;
            // EVPN's routes are BGP routes. Without a BGP router there is no
            // control plane, and the overlay would carry frames toward peers
            // nobody ever announced.
            if self.protocols.bgp.is_none() {
                bail!(
                    "evpn: no bgp router — EVPN's control plane *is* BGP; add \
                     `protocols bgp local-as <n>` and a neighbour with `evpn true`"
                );
            }
            match &e.vtep_ip {
                None => bail!(
                    "evpn: vtep-ip is required — it is the outer source of everything \
                     this box encapsulates and the next hop it announces itself under"
                ),
                Some(ip) => validate_ipv4(ip).with_context(|| "evpn vtep-ip")?,
            }
            match &e.underlay_interface {
                None => bail!(
                    "evpn: underlay-interface is required — encapsulated traffic \
                               has to leave by something"
                ),
                Some(name) => {
                    if !self.interfaces.iter().any(|i| &i.name == name) {
                        bail!("evpn underlay-interface {name:?}: not a declared interface");
                    }
                }
            }
            crate::evpn::check_additional_underlays(self)?;
            if let Some(enc) = &e.encapsulation
                && !matches!(enc.as_str(), "vxlan" | "geneve")
            {
                bail!("evpn encapsulation {enc:?}: use vxlan or geneve");
            }
            if let Some(loc) = &e.srv6_locator {
                validate_cidr_or_ip(loc).with_context(|| "evpn srv6-locator")?;
                match &e.srv6_source {
                    None => bail!(
                        "evpn: srv6-locator needs srv6-source — the daemon announces SIDs \
                         within the locator, the data plane sends from one address"
                    ),
                    Some(src) => {
                        validate_ipv6(src).with_context(|| "evpn srv6-source")?;
                    }
                }
                if e.srv6_peers.is_empty() {
                    bail!(
                        "evpn: srv6-locator needs at least one srv6-peer — without a trust \
                         list anything that reaches this box's SID can inject a frame onto a \
                         tenant segment, past every zone"
                    );
                }
            } else if e.srv6_source.is_some() || !e.srv6_peers.is_empty() {
                bail!("evpn: srv6-source/srv6-peer without srv6-locator configures nothing");
            }
            for p in &e.srv6_peers {
                validate_ipv6(p).with_context(|| "evpn srv6-peer")?;
            }
            if let Some(mac) = e.ip_vrfs.iter().find_map(|v| v.router_mac.as_deref()) {
                validate_mac(mac).with_context(|| "evpn ip-vrf router-mac")?;
            }
            let mut seen_vni = std::collections::BTreeSet::new();
            for inst in &e.instances {
                if inst.name.is_empty() {
                    bail!("evpn instance: name must be set");
                }
                if inst.vni == 0 || inst.vni > 0xff_ffff {
                    bail!(
                        "evpn instance {:?}: vni {} is outside 1..=16777215 (24 bits)",
                        inst.name,
                        inst.vni
                    );
                }
                // The VNI is the data plane's segment id, so two instances
                // sharing one would put two tenants on the same wire.
                if !seen_vni.insert(inst.vni) {
                    bail!(
                        "evpn instance {:?}: vni {} is already used by another instance",
                        inst.name,
                        inst.vni
                    );
                }
                for iface in &inst.interfaces {
                    if !self.interfaces.iter().any(|i| &i.name == iface) {
                        bail!(
                            "evpn instance {:?} interface {iface:?}: not a declared interface",
                            inst.name
                        );
                    }
                    // A tenant port carrying frames for a segment cannot also be
                    // the link those frames leave by: the same interface would be
                    // both inside and outside the tunnel.
                    if Some(iface) == e.underlay_interface.as_ref() {
                        bail!(
                            "evpn instance {:?}: interface {iface:?} is also the underlay — \
                             a port cannot be both inside and outside the tunnel",
                            inst.name
                        );
                    }
                }
                for mac in &inst.advertise_mac {
                    validate_mac(mac)
                        .with_context(|| format!("evpn instance {:?} advertise-mac", inst.name))?;
                }
                for rt in inst.rt_import.iter().chain(&inst.rt_export) {
                    validate_route_target(rt)
                        .with_context(|| format!("evpn instance {:?} route target", inst.name))?;
                }
            }
            for vrf in &e.ip_vrfs {
                if vrf.l3_vni == 0 || vrf.l3_vni > 0xff_ffff {
                    bail!(
                        "evpn ip-vrf {:?}: l3-vni {} is outside 1..=16777215",
                        vrf.name,
                        vrf.l3_vni
                    );
                }
                if !seen_vni.insert(vrf.l3_vni) {
                    bail!(
                        "evpn ip-vrf {:?}: l3-vni {} collides with another vni",
                        vrf.name,
                        vrf.l3_vni
                    );
                }
                // A type-5 route is imported into a routing table, and the table
                // has to exist for the routes to land anywhere.
                if !self.protocols.vrfs.iter().any(|v| v.name == vrf.name) {
                    bail!(
                        "evpn ip-vrf {:?}: no such vrf — add `protocols vrf {} table <n>`",
                        vrf.name,
                        vrf.name
                    );
                }
                for p in &vrf.advertise_prefix {
                    validate_cidr_or_ip(p)
                        .with_context(|| format!("evpn ip-vrf {:?} advertise-prefix", vrf.name))?;
                }
                for rt in vrf.rt_import.iter().chain(&vrf.rt_export) {
                    validate_route_target(rt)
                        .with_context(|| format!("evpn ip-vrf {:?} route target", vrf.name))?;
                }
            }
        }

        // Last: can this configuration actually be handed to the routing daemon?
        //
        // Rendering is pure, so asking is cheap — and the answer has to be
        // known *here*, because a commit persists before it applies. A setting
        // the renderer refuses would otherwise be accepted, written to disk, and
        // then fail at apply, leaving the box saved into a configuration it
        // cannot start with. Better to refuse the setting than to accept it and
        // discover the problem on the next boot.
        crate::wren::compile_wren(self).to_toml()?;
        // Data-plane capacity is deliberately NOT checked here: `validate`
        // also runs on the boot-time load, and a configuration that no longer
        // fits must reach the boot fallback rather than fail validation first.
        // `compile::check_capacity` runs on `config check`, the configure
        // session's candidate, every live apply and every refresh instead.
        Ok(())
    }

    /// Advisories for settings the data plane cannot carry the way they read,
    /// each said where the operator is already reading (`config check`,
    /// `commit`) rather than discovered on the wire.
    fn compile_contract_warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        let web = &self.services.web;
        if web.enable && web.listen_address.is_none() {
            out.push(format!(
                "services web: no listen-address is set, so the console and API listen on {} \
                 only — reachable from this box (for example through an SSH tunnel) and from \
                 no network. Set `services web listen-address <address>` to an address this \
                 box holds on the management segment to serve it there",
                web.bind()
            ));
        }
        // Reflection needs the public address at compile time, and a DHCP
        // uplink only learns it at run time — so the plain forward is
        // emitted and the reflection silently was not.
        for dst in self
            .nat
            .destination
            .iter()
            .filter(|d| !d.disabled && d.hairpin)
        {
            let static_public = self.interfaces.iter().any(|i| {
                !i.disabled
                    && i.zone.as_deref() == Some(dst.zone.as_str())
                    && i.address
                        .as_deref()
                        .and_then(|a| a.split('/').next())
                        .is_some_and(|a| a.parse::<std::net::Ipv4Addr>().is_ok())
            });
            if !static_public {
                out.push(format!(
                    "nat destination {:?}: hairpin has no effect — zone {:?} has no static IPv4 \
                     address (a DHCP or PPPoE uplink learns its address only at run time), so \
                     internal clients reaching the public address are not reflected. Use \
                     split DNS for internal clients, or give the uplink a static address",
                    dst.name, dst.zone
                ));
            }
        }
        // The SYN proxy's scope (DP-31) is decided where the zones' rules and
        // forwards are compiled, and reported from there (`rule_key_warnings`).
        out
    }

    /// Make a saved configuration that a newer validation refuses boot the way
    /// it booted before, instead of not at all. Only the boot-time lenient
    /// load calls this; every interactive path still refuses the same input,
    /// so the operator has to fix it at the next commit.
    ///
    /// For each broad accept `validate_broad_accept` refuses (release audit
    /// DP-14), an `error:` line names the rule and what is done to it:
    /// - inert under an explicit zone default-action: dropped (it opened
    ///   nothing, so the policy is unchanged);
    /// - carrying qualifiers the data plane never honoured: the qualifiers are
    ///   removed and the rule kept, which is exactly what was enforced before
    ///   (the zone's default became accept). Dropping it instead would close a
    ///   zone that was open on the previous boot — possibly the one management
    ///   is reached through.
    ///
    /// The boot reads [`Self::neutralise_for_boot_noted`]; this sentence-only
    /// form is what the tests compare.
    #[cfg(test)]
    fn neutralise_for_boot(&mut self) -> Vec<String> {
        self.neutralise_for_boot_noted()
            .into_iter()
            .map(|n| n.message)
            .collect()
    }

    /// [`Self::neutralise_for_boot`], keeping each rule as written and as
    /// booted, so the boot can say so where an operator looks and a
    /// `configure` session can show the rule as written.
    pub(crate) fn neutralise_for_boot_noted(&mut self) -> Vec<BootLegacy> {
        let mut said: Vec<BootLegacy> = Vec::new();
        let mut kept = Vec::with_capacity(self.rules.len());
        for mut rule in std::mem::take(&mut self.rules) {
            let refused = rule.is_broad()
                && rule.source_mac_group.is_none()
                && rule.action == Action::Accept
                && self.validate_broad_accept(&rule).is_err();
            if !refused {
                kept.push(rule);
                continue;
            }
            let inert = !rule.disabled
                && self
                    .zone_posture(&rule.from)
                    .default_action
                    .is_some_and(|d| d != Action::Accept);
            if inert {
                said.push(BootLegacy::new(
                    format!(
                        "rule {:?}: dropped at boot — a broad accept under zone {:?}'s explicit \
                         default-action has no effect; `commit` will refuse it until it is \
                         removed or given a proto",
                        rule.name, rule.from
                    ),
                    &rule,
                    None,
                ));
                continue;
            }
            let original = rule.clone();
            let message = format!(
                "rule {:?}: booted without to, source, destination, groups, family, direction, \
                 icmp-type and log — a rule without `proto` never honoured them and opens all \
                 of zone {:?}; `commit` will refuse it until it is given a proto",
                rule.name, rule.from
            );
            rule.source = None;
            rule.source_group = None;
            rule.destination = None;
            rule.destination_group = None;
            rule.to = None;
            rule.interface_group = None;
            rule.family = None;
            rule.direction = None;
            rule.icmp_type = None;
            rule.log = false;
            said.push(BootLegacy::new(message, &original, Some(&rule)));
            kept.push(rule);
        }
        self.rules = kept;
        said.extend(self.neutralise_destination_zones_for_boot());
        let keys = crate::bfd::boot_notes(self).into_iter();
        said.extend(keys.map(|(path, message)| BootLegacy::setting(&path, message)));
        said
    }

    /// The boot half of the `to <zone>` refusals (audit 2026-11-27, P0-2).
    ///
    /// A saved accept this version refuses, because it would reach every zone,
    /// boots **exactly as the previous version enforced it**: the compiler
    /// never honoured its `to` (or, on a mac-group rule, its destination), so
    /// removing them changes nothing in the data plane — the compiled policy
    /// is byte-identical, and an HA pair can upgrade warm. Leaving the rule out
    /// instead would cut connectivity the box had, possibly the path
    /// management arrives on. The opening it made stays until the operator
    /// fixes the rule; each one is named on an `error:` line, in
    /// `show system`, in the `configure` banner, and a `configure` session
    /// shows it as written, so the next commit refuses it until it is fixed.
    fn neutralise_destination_zones_for_boot(&mut self) -> Vec<BootLegacy> {
        let mut said = Vec::new();
        let mut kept = Vec::with_capacity(self.rules.len());
        for mut rule in std::mem::take(&mut self.rules) {
            let original = rule.clone();
            if rule.source_mac_group.is_some()
                && !rule.disabled
                && rule.action == Action::Accept
                && (rule.to.is_some()
                    || rule.destination.is_some()
                    || rule.destination_group.is_some())
            {
                rule.to = None;
                rule.destination = None;
                rule.destination_group = None;
                said.push(BootLegacy::new(
                    format!(
                        "rule {:?}: booted without `to`/`destination`, as the previous \
                         version enforced it — a mac-group rule never honoured them, so it \
                         admits the device toward every zone; fix the rule: `commit` refuses \
                         it as written",
                        rule.name
                    ),
                    &original,
                    Some(&rule),
                ));
                kept.push(rule);
                continue;
            }
            if let Some(why) = crate::compile::destination_zone::refusal(self, &rule) {
                rule.to = None;
                said.push(BootLegacy::new(
                    format!(
                        "{why}. Booted as the previous version enforced it — `to` ignored, so it \
                         still admits toward every zone — to keep the connectivity this box \
                         had; fix the rule: `commit` refuses it as written"
                    ),
                    &original,
                    Some(&rule),
                ));
            }
            kept.push(rule);
        }
        self.rules = kept;
        said
    }

    /// A broad accept (no `proto`) is not a rule the data plane carries: it
    /// sets its zone's default to `pass`. Everything that would narrow it —
    /// an address, a group, a family, a direction, a log flag — therefore has
    /// nowhere to go, and used to be dropped without a word:
    /// `from lan source 192.168.50.5 accept` let the whole LAN in. And under a
    /// zone whose `default-action` is set explicitly, the posture is that
    /// setting, so the same rule did nothing at all while reading as an
    /// opening. Both are refused, naming what cannot be honoured.
    fn validate_broad_accept(&self, rule: &Rule) -> Result<()> {
        let ignored: Vec<&str> = [
            (rule.source.is_some(), "source"),
            (rule.source_group.is_some(), "source-group"),
            (rule.destination.is_some(), "destination"),
            (rule.destination_group.is_some(), "destination-group"),
            // Not even `to`: the zone's posture applies toward every zone, so
            // `from dmz to wan accept` opened the DMZ to the LAN as well.
            (rule.to.is_some(), "to"),
            (rule.interface_group.is_some(), "interface-group"),
            (rule.family.is_some(), "family"),
            (rule.direction.is_some(), "direction"),
            (rule.icmp_type.is_some(), "icmp-type"),
            (rule.log, "log"),
        ]
        .into_iter()
        .filter_map(|(set, name)| set.then_some(name))
        .collect();
        if !ignored.is_empty() {
            bail!(
                "rule {:?}: without `proto` this rule is not a rule the data plane carries — it \
                 sets zone {:?}'s default to accept everything — so it cannot honour {}. Give it \
                 a proto (and a port for tcp/udp) to make those apply, or remove them",
                rule.name,
                rule.from,
                ignored.join(", ")
            );
        }
        if !rule.disabled
            && let Some(default) = self.zone_posture(&rule.from).default_action
            && default != Action::Accept
        {
            bail!(
                "rule {:?}: has no effect — zone {:?} sets default-action {}, which decides \
                 its posture, so a rule without `proto` opens nothing. Give the rule a proto \
                 (and a port for tcp/udp), or remove the zone's default-action",
                rule.name,
                rule.from,
                match default {
                    Action::Accept => "accept",
                    Action::Drop => "drop",
                    Action::Reject => "reject",
                }
            );
        }
        Ok(())
    }

    /// The resolved posture for a zone: the zone's own override (`[zone.<name>]`)
    /// falling back to the global `[firewall]` defaults. Used by the compiler.
    /// The zones that carry a posture block. A block may name a zone no
    /// interface is in; that block does nothing, and a view that lists zones
    /// should still show it rather than let it sit there unnoticed.
    pub fn firewall_zone_names(&self) -> Vec<String> {
        self.zones.keys().cloned().collect()
    }

    pub fn zone_posture(&self, zone: &str) -> ResolvedZone {
        let z = self.zones.get(zone);
        let fw = &self.firewall;
        let mut blocklist = fw.blocklist.clone();
        if let Some(z) = z {
            blocklist.extend(z.blocklist.iter().cloned());
        }
        ResolvedZone {
            stateful: z.and_then(|z| z.stateful).unwrap_or(fw.stateful),
            block_icmp: z.and_then(|z| z.block_icmp).unwrap_or(fw.block_icmp),
            blocklist,
            default_action: z.and_then(|z| z.default_action),
            log: z.and_then(|z| z.log).unwrap_or(fw.log),
            source_validation: z
                .and_then(|z| z.source_validation)
                .unwrap_or(fw.source_validation),
            geoip_block: {
                let mut all = fw.geoip_block.clone();
                if let Some(z) = z {
                    for cc in &z.geoip_block {
                        if !all.contains(cc) {
                            all.push(cc.clone());
                        }
                    }
                }
                all
            },
        }
    }

    /// `config check` advisories for zoned physical NICs bound by kernel name
    /// only (PROV-04). Predictable names follow the PCI slot order: detach one
    /// port and reboot, and every later NIC takes the previous name, so a zone
    /// silently moves to a different network. `hw-id` pins the name to the MAC.
    /// Kept out of [`Appliance::warnings`]: commit and the API report those on
    /// every change, and a lab box without bindings is not an error.
    pub fn interface_identity_warnings(&self) -> Vec<String> {
        self.interfaces
            .iter()
            .filter(|i| {
                i.zone.is_some() && i.hw_id.is_none() && i.if_type.is_none() && !i.is_vlan()
            })
            .map(|i| {
                format!(
                    "interface {:?} (zone {:?}) is bound by kernel name only; a removed or \
                     re-ordered NIC moves its zone to another port. Pin it with \
                     `set interface {} hw-id <mac>`",
                    i.name,
                    i.zone.as_deref().unwrap_or_default(),
                    i.name
                )
            })
            .collect()
    }

    /// Non-fatal advisories surfaced by operators' commit/check paths. A
    /// destination zone binds connected address prefixes, not the actual
    /// outgoing interface; unsupported source/broad forms can be wider still.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        out.extend(crate::redact::stored_marker_warning(self));
        out.extend(crate::ha::witness_warnings(self));
        out.extend(crate::fabric::credential_warnings(self));
        out.extend(crate::compile::destination_zone_warnings(self));
        out.extend(crate::compile::rule_key_warnings(self));
        out.extend(crate::compile::capacity_warnings(self));
        out.extend(crate::spb::warnings(self));
        out.extend(crate::vlan_tags::warnings(self));
        out.extend(crate::carriers::warnings(self));
        out.extend(crate::bond_zones::refusals(self));
        out.extend(crate::bond_zones::warnings(self));
        out.extend(crate::wren::multiwan_default_warning(self));
        out.extend(crate::wren::replaced_static_warnings(self));
        out.extend(crate::bfd::warnings(self));
        out.extend(crate::bgp_policy::warnings(self));
        out.extend(crate::evpn::warnings(self));
        out.extend(crate::evpn::underlay_warnings(self));
        out.extend(crate::session_links::warnings(self));
        out.extend(self.compile_contract_warnings());
        // An encrypted upstream named by hostname cannot be reached until
        // something resolves that hostname, and that something has to be
        // plaintext. Without one the box looks like "DNS is broken" rather than
        // like a setting is missing — so it is said here, where somebody is
        // already reading.
        // A directory reached without TLS is a password on the wire. It is
        // allowed — a directory on a wire you already control is a real
        // deployment — but never silently.
        for d in &self.system.aaa.ldap {
            if d.tls.as_deref() == Some("none") {
                out.push(format!(
                    "system aaa ldap {:?}: tls none sends the bind password in the clear",
                    d.server
                ));
            }
        }
        let dns = &self.services.dns;
        if !dns.secure_upstream.is_empty() && dns.upstream.is_empty() {
            let by_name = dns.secure_upstream.iter().any(|u| {
                u.trim_start_matches("tls://")
                    .trim_start_matches("https://")
                    .trim_start_matches("quic://")
                    .split(['/', ':'])
                    .next()
                    .is_some_and(|h| h.parse::<std::net::IpAddr>().is_err())
            });
            if by_name {
                out.push(
                    "services dns: an encrypted upstream is named by hostname but no plain \
                     `upstream` is set to bootstrap it — nothing can resolve that name to \
                     connect to it"
                        .to_string(),
                );
            }
        }
        for rule in &self.rules {
            // Only a rule that DECLARES a destination zone warns: `to` is
            // optional, and omitting it states exactly what the datapath does.
            let Some(to) = &rule.to else { continue };
            // A port rule's `to` IS enforced now: the compiler turns it into a
            // destination match on that zone's subnets. What it cannot cover is a
            // zone with no statically addressed interface — there is no subnet to
            // match, so the rule falls back to applying toward every zone.
            if rule.is_port_rule() {
                // A rule constrains one address end. When it already binds the
                // source, that end is taken and `to` cannot also be matched — the
                // source is the narrower, operator-written constraint, so it wins
                // and `to` stays documentation. Warned every commit, because the
                // rule then reaches further than it reads.
                // Only a drop/reject gets here: validation refuses an accept
                // that would widen this way (audit 2026-11-27, P0-2). A deny that
                // widens denies more than written, which is the safe direction.
                if rule.source.is_some() || rule.source_group.is_some() {
                    out.push(format!(
                        "rule {:?}: `to {to}` is not enforced because the rule constrains its \
                         source — a rule matches one address end, so this {} applies from {} \
                         toward ALL zones, wider than written.",
                        rule.name,
                        action_word(rule.action),
                        rule.from
                    ));
                    continue;
                }
                // A **local** zone has no interfaces of its own — it *is* this box
                // — so looking for an addressed interface in it always fails.
                // The compiler already knows better: `to <local zone>` compiles
                // to a destination match on the addresses this box holds. Without
                // this the warning fired for every such rule, which on a real
                // configuration meant a hundred false ones burying the true ones.
                let local = self.zones.get(to.as_str()).is_some_and(|z| z.local);
                // Either family. The compiler binds `to <zone>` on the zone's v4
                // *and* v6 subnets, so asking only about IPv4 called a rule
                // unenforceable on every v6-only segment — which on a dual-stacked
                // network is most of them.
                let addressed = local
                    || self.interfaces.iter().any(|i| {
                        !i.disabled
                            && i.zone.as_deref() == Some(to.as_str())
                            && (i.address.as_deref().is_some_and(|a| a.contains('/'))
                                || i.address6.as_deref().is_some_and(|a| a.contains('/')))
                    })
                    || !crate::session_links::networks(self, to).is_empty();
                if !addressed {
                    out.push(format!(
                        "rule {:?}: `to {to}` cannot be enforced — zone {to:?} has no \
                         statically addressed interface, so there is no subnet to match \
                         and this {} applies from {} toward ALL zones, wider than written",
                        rule.name,
                        action_word(rule.action),
                        rule.from
                    ));
                }
                continue;
            }
            // A broad rule sets its from-zone's ingress posture, which is a
            // property of one zone; there is nothing per-destination to enforce.
            // Validation refuses `to` on a broad accept, so what is left here is
            // a mac-group drop/reject, which `to` widens to the whole device.
            out.push(format!(
                "rule {:?}: `to {to}` does not narrow a broad rule — it sets zone {:?}'s \
                 posture, which applies toward every zone. Give the rule a proto/port to \
                 make the destination zone enforceable.",
                rule.name, rule.from
            ));
        }
        for i in &self.interfaces {
            // An enabled interface that carries an address but has no zone is bound
            // to no policy, so the agent never attaches XDP to it and its traffic
            // passes UNFILTERED. That is a valid state (a NIC awaiting assignment, a
            // management port), but a silent one on a firewall — surface it. An
            // address-less interface (e.g. a pure VLAN/PPPoE trunk parent whose
            // children carry the zoned, addressed traffic) is not flagged.
            if !i.disabled && i.zone.is_none() && (i.address.is_some() || i.address6.is_some()) {
                out.push(format!(
                    "interface {:?}: no zone assigned — it is not firewalled and its traffic \
                     passes unfiltered; assign one with `set interface {} zone <name>`",
                    i.name, i.name
                ));
            }
        }
        // A broadcast relay reads from an ordinary socket, so the packets have
        // already passed the XDP firewall by the time it sees them. Under a
        // deny-by-default zone they never arrive, and the relay looks broken
        // while being blameless — the hardest kind of failure to attribute.
        for r in &self.services.broadcast_relay {
            if r.disabled {
                continue;
            }
            let mut unopened: Vec<&str> = Vec::new();
            for iface in &r.interface {
                let Some(zone) = self
                    .interfaces
                    .iter()
                    .find(|i| &i.name == iface)
                    .and_then(|i| i.zone.as_deref())
                else {
                    continue; // an unzoned interface is unfiltered; nothing to open
                };
                if self.zone_posture(zone).default_action == Some(Action::Accept) {
                    continue;
                }
                let admitted = self.rules.iter().any(|rule| {
                    !rule.disabled
                        && rule.from == zone
                        && rule.action == Action::Accept
                        && match rule.proto {
                            Some(Proto::Udp) => rule.port.iter().any(|spec| {
                                let (lo, hi) = spec.bounds();
                                (lo..=hi).contains(&r.port)
                            }),
                            // A broad accept from the zone opens everything,
                            // including this port.
                            None => rule.port.is_empty(),
                            _ => false,
                        }
                });
                if !admitted && !unopened.contains(&zone) {
                    unopened.push(zone);
                }
            }
            for zone in unopened {
                out.push(format!(
                    "services broadcast-relay {:?}: zone {zone:?} does not admit udp/{}, so the \
                     broadcasts are dropped before the relay sees them; add a rule accepting \
                     udp/{} from {zone}",
                    r.name, r.port, r.port
                ));
            }
        }
        // An http-01 challenge is fetched over port 80, from outside. A zone
        // that does not admit it starves the renewal — which then fails in a
        // timer, weeks later, when the certificate is already close to expiry.
        if self
            .pki
            .certificates
            .iter()
            .any(|c| c.ca == ACME_CA && self.pki.acme.is_some())
        {
            // Only a box that actually filters can be starving the challenge:
            // with no zoned interface nothing is being filtered, and warning
            // there would be noise on every fresh appliance.
            let zoned: Vec<&str> = self
                .interfaces
                .iter()
                .filter(|i| !i.disabled)
                .filter_map(|i| i.zone.as_deref())
                .collect();
            let opened = zoned.iter().any(|zone| {
                if self.zone_posture(zone).default_action == Some(Action::Accept) {
                    return true;
                }
                self.rules.iter().any(|rule| {
                    !rule.disabled
                        && rule.from == *zone
                        && rule.action == Action::Accept
                        && match rule.proto {
                            Some(Proto::Tcp) => rule.port.iter().any(|spec| {
                                let (lo, hi) = spec.bounds();
                                (lo..=hi).contains(&80)
                            }),
                            None => rule.port.is_empty(),
                            _ => false,
                        }
                })
            });
            if !zoned.is_empty() && !opened {
                out.push(
                    "pki acme: no zone admits tcp/80, so the http-01 challenge cannot reach \
                     this box and issuance will fail in the renewal timer; add a rule \
                     accepting tcp/80 from the zone the certificate's name resolves to"
                        .to_string(),
                );
            }
        }

        // Strict source validation asks that the route back to a sender leave by
        // the interface it arrived on. With a second uplink that is exactly what
        // fails: a reply may legitimately return by the other one, and the traffic
        // simply disappears — the failure mode nobody debugs to uRPF. Loose still
        // catches unroutable sources without making that assumption.
        if self.multiwan.uplinks.len() > 1 {
            let mut strict: Vec<&str> = self
                .interfaces
                .iter()
                .filter(|i| !i.disabled)
                .filter_map(|i| i.zone.as_deref())
                .filter(|z| self.zone_posture(z).source_validation == SourceValidation::Strict)
                .collect();
            strict.sort_unstable();
            strict.dedup();
            for zone in strict {
                out.push(format!(
                    "zone {zone:?}: `source-validation strict` with {} WAN uplinks will drop \
                     traffic that returns by the other path; use `loose` unless routing is \
                     symmetric",
                    self.multiwan.uplinks.len()
                ));
            }
        }
        out
    }

    /// A human-readable summary for `config show`.
    pub fn summary(&self) -> String {
        let mut out = format!("hostname: {}\n", self.system.hostname);
        // What happens to a packet no rule mentions is the single most important
        // fact about a firewall, and this summary did not carry it: an operator
        // read the rule list and had to open `show firewall zones`, or the
        // configuration, to find out whether the box was dropping or accepting
        // everything else.
        out.push_str(&format!(
            "default:    {}   stateful {}   block-icmp {}   log {}{}\n",
            match self.firewall.default_action {
                Action::Accept => "accept",
                Action::Drop => "drop",
                Action::Reject => "reject",
            },
            self.firewall.stateful,
            self.firewall.block_icmp,
            self.firewall.log,
            if self.firewall.fail_closed {
                "   fail-closed true"
            } else {
                ""
            },
        ));
        out.push_str(&format!("interfaces ({}):\n", self.interfaces.len()));
        for i in &self.interfaces {
            out.push_str(&format!(
                "  {:<8} {:<12} {}\n",
                i.name,
                i.zone.as_deref().unwrap_or("(unassigned)"),
                i.address.as_deref().unwrap_or("(auto)"),
            ));
        }
        // Source validation is silent when it works and invisible when it does
        // not, so a zone that validates says so here. Zones that don't are
        // omitted: listing "disable" against every zone would bury the one line
        // that matters.
        let mut validating: Vec<(&str, &'static str)> = Vec::new();
        for iface in &self.interfaces {
            let Some(zone) = iface.zone.as_deref() else {
                continue;
            };
            if validating.iter().any(|(z, _)| *z == zone) {
                continue;
            }
            let mode = self.zone_posture(zone).source_validation;
            if mode != SourceValidation::Disable {
                validating.push((zone, mode.as_str()));
            }
        }
        if !validating.is_empty() {
            out.push_str("source validation:\n");
            for (zone, mode) in validating {
                out.push_str(&format!("  {zone:<8} {mode}\n"));
            }
        }
        // GeoIP blocks with the number of prefixes each costs: an operator who
        // hits the data plane's ceiling needs to see where it went.
        let mut geo: Vec<(&str, Vec<String>)> = Vec::new();
        for iface in &self.interfaces {
            let Some(zone) = iface.zone.as_deref() else {
                continue;
            };
            if geo.iter().any(|(z, _)| *z == zone) {
                continue;
            }
            let blocked = self.zone_posture(zone).geoip_block;
            if !blocked.is_empty() {
                geo.push((zone, blocked));
            }
        }
        if !geo.is_empty() {
            out.push_str("geoip blocks:\n");
            for (zone, countries) in geo {
                let n: usize = countries
                    .iter()
                    .map(|cc| geoip_prefixes(cc).map(|p| p.len()).unwrap_or(0))
                    .sum();
                out.push_str(&format!(
                    "  {zone:<8} {}  ({n} prefixes)\n",
                    countries.join(",")
                ));
            }
        }
        out.push_str(&format!("rules ({}):\n", self.rules.len()));
        for r in &self.rules {
            let proto_port = match (r.proto, r.port.as_slice()) {
                (Some(p), []) => format!("  {}", proto_str(p)),
                (Some(p), ports) => format!(
                    "  {}/{}",
                    proto_str(p),
                    ports
                        .iter()
                        .map(|s| s.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                _ => String::new(),
            };
            out.push_str(&format!(
                "  {:<16} {} -> {}  {}{}\n",
                r.name,
                r.from,
                r.to.as_deref().unwrap_or("any"),
                action_str(r.action),
                proto_port,
            ));
        }
        out
    }
}

/// Where the per-country CIDR lists live. Overridden by `SENTINEL_GEOIP_DIR`,
/// which the image's wrapper sets to the extracted database.
pub fn geoip_dir() -> std::path::PathBuf {
    std::env::var("SENTINEL_GEOIP_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from("/etc/sentinel/geoip"))
}

/// Accept a country as an ISO 3166-1 alpha-2 code, upper-cased.
///
/// Only the shape is checked here — whether the image actually has addresses for
/// that country is a question for commit time, where the answer can name the
/// database instead of a syntax rule.
pub fn normalise_country(code: &str) -> Result<String> {
    let cc = code.trim().to_ascii_uppercase();
    if cc.len() != 2 || !cc.chars().all(|c| c.is_ascii_alphabetic()) {
        bail!("{code:?} is not a two-letter country code (e.g. CN, RU)");
    }
    Ok(cc)
}

/// The CIDRs the image holds for `country`, both families, or an error naming the
/// country if it has none.
///
/// A country the database does not cover is an **error, not an empty list**: a
/// rule that silently blocks nothing is the worst outcome for a feature whose
/// whole job is to block.
pub fn geoip_prefixes(country: &str) -> Result<Vec<String>> {
    let dir = geoip_dir();
    let mut out = Vec::new();
    for suffix in ["v4", "v6"] {
        let path = dir.join(format!("{country}.{suffix}"));
        let Ok(body) = std::fs::read_to_string(&path) else {
            continue;
        };
        out.extend(
            body.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_string),
        );
    }
    if out.is_empty() {
        bail!(
            "geoip: no addresses for country {country:?} in {} — check the code, or the \
             image's database does not cover it",
            dir.display()
        );
    }
    Ok(out)
}

/// Validate a bare IPv4 address (router-id, gateway, BGP peer — no prefix).
/// Validate a DNS name a domain group may resolve: labels of letters, digits and
/// hyphens, separated by dots, at least two labels. Deliberately strict — a
/// wildcard or a URL here would resolve to nothing and leave the group silently
/// empty, which on a blocking rule means "allowed".
pub(crate) fn validate_domain_name(s: &str) -> Result<()> {
    let name = s.strip_suffix('.').unwrap_or(s);
    if name.is_empty() || name.len() > 253 {
        bail!("{s:?} is not a DNS name");
    }
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() < 2 {
        bail!("{s:?} needs at least two labels (e.g. \"example.com\")");
    }
    for label in labels {
        if label.is_empty() || label.len() > 63 {
            bail!("{s:?} has an empty or over-long label");
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            bail!("{s:?} may only contain letters, digits, hyphens and dots");
        }
        if label.starts_with('-') || label.ends_with('-') {
            bail!("{s:?} has a label starting or ending with a hyphen");
        }
    }
    Ok(())
}

/// Validate a DHCPv6 DUID: colon-separated hex octets, 2–130 of them (RFC 8415
/// bounds the DUID at 128 bytes plus the two-byte type).
///
/// Worth checking rather than passing through, because a malformed DUID is not
/// rejected by the client — it is *sent*, and the server answers a different
/// subscriber or nobody at all. The symptom is an uplink that has no address for
/// a reason nothing on the box reports.
pub(crate) fn validate_duid(s: &str) -> Result<()> {
    let octets: Vec<&str> = s.split(':').collect();
    if octets.len() < 2 || octets.len() > 130 {
        bail!("{s:?} is not a DUID: 2 to 130 colon-separated hex octets");
    }
    for o in octets {
        if o.len() != 2 || !o.chars().all(|c| c.is_ascii_hexdigit()) {
            bail!("{s:?} is not a DUID: {o:?} is not a hex octet");
        }
    }
    Ok(())
}

pub(crate) fn validate_ipv4(s: &str) -> Result<()> {
    s.parse::<Ipv4Addr>()
        .with_context(|| format!("{s:?} is not an IPv4 address"))?;
    Ok(())
}

/// Validate a bare IPv6 address (an advertised RDNSS server — no prefix).
pub(crate) fn validate_ipv6(s: &str) -> Result<()> {
    s.parse::<Ipv6Addr>()
        .with_context(|| format!("{s:?} is not an IPv6 address"))?;
    Ok(())
}

/// Validate a MAC address: six colon-separated hex octets
/// (`"52:54:00:12:34:56"`). A security boundary too — the value is rendered
/// verbatim into a networkd unit, so it must not smuggle other characters.
/// The offload features an interface may name — `ethtool -K`'s own short keys,
/// which is what an operator reading a NIC's manual has in front of them.
pub const OFFLOAD_FEATURES: &[&str] = &[
    "gro", "gso", "tso", "lro", "sg", "rx", "tx", "rxvlan", "txvlan", "ntuple", "rxhash",
];

pub(crate) fn validate_mac(s: &str) -> Result<()> {
    let octets: Vec<&str> = s.split(':').collect();
    if octets.len() != 6
        || !octets
            .iter()
            .all(|o| o.len() == 2 && o.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        bail!("mac {s:?}: expected six colon-separated hex octets");
    }
    Ok(())
}

/// tc rate units accepted for a QoS `bandwidth` (case as tc prints them).
const TC_RATE_UNITS: &[&str] = &[
    "bit", "kbit", "mbit", "gbit", "tbit", "kibit", "mibit", "gibit", "tibit", "bps", "kbps",
    "mbps", "gbps", "tbps",
];

/// tc time units accepted for a QoS `rtt`/`target`/`interval`.
const TC_TIME_UNITS: &[&str] = &["s", "sec", "secs", "ms", "msec", "us", "usec"];

/// Split a `<number><unit>` token into its numeric head and unit tail. The head
/// is the leading run of digits and at most one decimal point.
fn split_number_unit(s: &str) -> (&str, &str) {
    let end = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    s.split_at(end)
}

/// Validate a tc rate (`"100mbit"`, `"20gbit"`, a bare number = bytes/sec, or
/// the literal `"unlimited"`). Also an injection guard — only a number plus a
/// known unit ever reaches the `tc` command line.
pub(crate) fn validate_tc_rate(s: &str) -> Result<()> {
    if s == "unlimited" {
        return Ok(());
    }
    let (num, unit) = split_number_unit(s);
    if num.is_empty() || num.parse::<f64>().is_err() {
        bail!("invalid rate {s:?}: expected a number like \"100mbit\" or \"unlimited\"");
    }
    if !unit.is_empty() && !TC_RATE_UNITS.contains(&unit) {
        bail!("invalid rate unit in {s:?}: use bit/kbit/mbit/gbit/tbit or bps/kbps/mbps/gbps");
    }
    Ok(())
}

/// Validate a tc time (`"5ms"`, `"100ms"`, `"1s"`, or a bare number = seconds).
pub(crate) fn validate_tc_time(s: &str) -> Result<()> {
    let (num, unit) = split_number_unit(s);
    if num.is_empty() || num.parse::<f64>().is_err() {
        bail!("invalid time {s:?}: expected a number like \"5ms\" or \"100ms\"");
    }
    if !unit.is_empty() && !TC_TIME_UNITS.contains(&unit) {
        bail!("invalid time unit in {s:?}: use s/ms/us");
    }
    Ok(())
}

/// Validate a per-interface QoS block: check every set value is well-formed and
/// enforce that only the knobs belonging to the chosen discipline are present
/// (a CAKE knob on an fq_codel qdisc — or vice versa — is a config error).
pub(crate) fn validate_qos(qos: &Qos) -> Result<()> {
    if let Some(bw) = &qos.bandwidth {
        validate_tc_rate(bw).context("bandwidth")?;
    }
    if let Some(rtt) = &qos.rtt {
        // rtt is a time OR one of CAKE's link-class keywords.
        if !CAKE_RTT_KEYWORDS.contains(&rtt.as_str()) {
            validate_tc_time(rtt)
                .with_context(|| format!("rtt {rtt:?}: expected a time or a CAKE keyword"))?;
        }
    }
    if let Some(ds) = &qos.diffserv
        && !CAKE_DIFFSERV_MODES.contains(&ds.as_str())
    {
        bail!("invalid diffserv mode {ds:?}: use besteffort/diffserv3/diffserv4/diffserv8");
    }
    if let Some(t) = &qos.target {
        validate_tc_time(t).context("target")?;
    }
    if let Some(i) = &qos.interval {
        validate_tc_time(i).context("interval")?;
    }
    // Cross-discipline knobs: reject rather than silently ignore.
    if qos.is_cake() {
        if qos.target.is_some() || qos.interval.is_some() || qos.limit.is_some() {
            bail!(
                "target/interval/limit are fq_codel knobs — not valid on a cake qdisc \
                 (cake is the default; set discipline fq_codel to use them)"
            );
        }
    } else {
        // fq_codel: no built-in shaper or CAKE-specific classification.
        if qos.bandwidth.is_some()
            || qos.rtt.is_some()
            || qos.nat
            || qos.ack_filter
            || qos.diffserv.is_some()
        {
            bail!(
                "bandwidth/rtt/nat/ack-filter/diffserv are cake knobs — \
                 not valid on an fq_codel qdisc (fq_codel does not shape)"
            );
        }
    }
    Ok(())
}

/// The address family of a bare IP: `Some(true)` for IPv6, `Some(false)` for
/// IPv4, `None` if it is neither. A `prefix/len` is reduced to its address part.
pub(crate) fn ip_family(s: &str) -> Option<bool> {
    let head = s.split('/').next().unwrap_or(s);
    if head.parse::<Ipv4Addr>().is_ok() {
        Some(false)
    } else if head.parse::<Ipv6Addr>().is_ok() {
        Some(true)
    } else {
        None
    }
}

/// Validate a static-route prefix (an IPv4 or IPv6 CIDR, or a bare host) and
/// return its family (`true` = IPv6). Checks the prefix length is in range.
pub(crate) fn route_prefix_family(s: &str) -> Result<bool> {
    match s.split_once('/') {
        Some((ip, pfx)) => {
            let len: u16 = pfx
                .parse()
                .with_context(|| format!("invalid prefix length in {s:?}"))?;
            if ip.parse::<Ipv4Addr>().is_ok() {
                if len > 32 {
                    bail!("prefix /{len} in {s:?} exceeds /32");
                }
                Ok(false)
            } else if ip.parse::<Ipv6Addr>().is_ok() {
                if len > 128 {
                    bail!("prefix /{len} in {s:?} exceeds /128");
                }
                Ok(true)
            } else {
                bail!("invalid IP in {s:?}")
            }
        }
        None => ip_family(s).with_context(|| format!("{s:?} is not an IP or CIDR")),
    }
}

/// Validate a host that is either an IP literal (v4/v6) or a DNS hostname — used
/// for an NTP upstream, which may be given by name (`pool.ntp.org`) or address.
/// Reject a value that cannot be rendered as a single bare token: whitespace, a
/// control character, a quote or a backslash. Every consumer here (an msmtp
/// directive, a curl argument) takes the rest of a line or an argv slot, so one of
/// these turns a value into extra configuration.
fn reject_config_token(field: &str, v: &str) -> Result<()> {
    if v.bytes()
        .any(|b| b.is_ascii_control() || matches!(b, b' ' | b'\t' | b'"' | b'\\'))
    {
        bail!("{field}: must not contain whitespace, a control character, quote or backslash");
    }
    Ok(())
}

/// The rule actions Suricata accepts. `drop`/`reject` are refused below: they are
/// only honoured in an IPS mode Sentinel deliberately does not run.
const IDS_RULE_ACTIONS: &[&str] = &["alert", "pass", "drop", "reject", "rejectsrc", "rejectdst"];

/// Check one inline Suricata rule far enough to keep a typo from taking the whole
/// ruleset down, and return its `sid`.
///
/// Not a Suricata parser — the detector is the authority on its own grammar. This
/// catches the mistakes that are both common and catastrophic: a rule Suricata
/// refuses to load makes it exit, and an exiting detector means nothing is watched
/// at all. A rule that merely fails to *match* is the operator's business.
pub(crate) fn validate_ids_rule(rule: &str) -> Result<u32> {
    let r = rule.trim();
    if r.is_empty() {
        bail!("services ids: an empty rule");
    }
    if r.contains('\n') {
        bail!("services ids rule: one rule per entry — {r:?} spans lines");
    }
    let action = r.split_whitespace().next().unwrap_or_default();
    if !IDS_RULE_ACTIONS.contains(&action) {
        bail!(
            "services ids rule: {action:?} is not a rule action \
             (expected one of {})",
            IDS_RULE_ACTIONS.join(", ")
        );
    }
    // A verdict action would be silently inert: Suricata only enforces it in an
    // IPS mode, and Sentinel runs detection alongside the eBPF data plane rather
    // than in the forwarding path. Saying so at commit beats a rule that appears
    // to block for as long as nobody tests it.
    if action != "alert" && action != "pass" {
        bail!(
            "services ids rule: {action:?} only takes effect in IPS mode, which \
             Sentinel does not run — the eBPF firewall owns blocking. Use `alert` \
             and write a firewall rule for the drop."
        );
    }
    let body_start = r.find('(');
    let (Some(open), true) = (body_start, r.ends_with(')')) else {
        bail!("services ids rule: no `(...)` option block in {r:?}");
    };
    let body = &r[open + 1..r.len() - 1];
    // action proto src sport direction dst dport — Suricata rejects the rule
    // outright if the header is short, which stops the whole load.
    if r[..open].split_whitespace().count() != 7 {
        bail!(
            "services ids rule: the header before `(` must be \
             `<action> <proto> <src> <sport> <dir> <dst> <dport>` — got {:?}",
            r[..open].trim()
        );
    }
    let sid = body
        .split(';')
        .map(str::trim)
        .find_map(|opt| opt.strip_prefix("sid:"))
        .ok_or_else(|| {
            anyhow::anyhow!("services ids rule: no `sid:` in {r:?} — Suricata requires one")
        })?;
    let sid: u32 = sid
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("services ids rule: sid {sid:?} is not a number"))?;
    if !body.contains("msg:") {
        bail!(
            "services ids rule sid {sid}: no `msg:` — an alert with no message is \
             unreadable in the log it lands in"
        );
    }
    Ok(sid)
}

pub(crate) fn validate_host(s: &str) -> Result<()> {
    if s.parse::<Ipv4Addr>().is_ok() || s.parse::<Ipv6Addr>().is_ok() {
        return Ok(());
    }
    let ok = !s.is_empty()
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        });
    if !ok {
        bail!("{s:?} is not a valid host (IP or hostname)");
    }
    Ok(())
}

/// Validate an HA peer/listen endpoint: a bare host (IPv4 / IPv6 / hostname) or
/// `host:port` (`[v6]:port` for an IPv6 literal). Shared by config-sync and
/// conntrack-sync so both accept the same forms. The bare forms are tried first so
/// a colon-bearing IPv6 literal is not mis-split as `host:port`.
pub(crate) fn validate_sync_peer(peer: &str) -> Result<()> {
    let bare = validate_ipv4(peer).is_ok()
        || validate_ipv6(peer).is_ok()
        || validate_hostname(peer).is_ok();
    let host_port = peer.rsplit_once(':').is_some_and(|(h, p)| {
        !p.is_empty()
            && p.chars().all(|c| c.is_ascii_digit())
            && (validate_ipv4(h).is_ok()
                || validate_hostname(h).is_ok()
                || h.strip_prefix('[')
                    .and_then(|x| x.strip_suffix(']'))
                    .is_some_and(|v6| validate_ipv6(v6).is_ok()))
    });
    if !bare && !host_port {
        bail!("{peer:?}: not a host or host:port");
    }
    Ok(())
}

/// Whether `addr` falls inside the IPv6 CIDR `prefix` (`"2001:db8::/64"`). A
/// malformed prefix, a missing length, or `len > 128` returns `false` (the prefix
/// is validated as a CIDR elsewhere); used to keep a stateful DHCPv6 pool inside
/// one of the interface's advertised prefixes.
/// Whether `addr` falls inside the IPv4 CIDR `prefix`. A bare address counts as
/// a `/32`, because that is how an operator writes "this one host".
pub(crate) fn ipv4_in_prefix(addr: &Ipv4Addr, prefix: &str) -> bool {
    let (net, len) = match prefix.split_once('/') {
        Some((n, l)) => (n, l.parse::<u32>().ok()),
        None => (prefix, Some(32)),
    };
    let (Ok(net), Some(len)) = (net.parse::<Ipv4Addr>(), len) else {
        return false;
    };
    if len > 32 {
        return false;
    }
    let mask: u32 = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    (u32::from(*addr) & mask) == (u32::from(net) & mask)
}

pub(crate) fn ipv6_in_prefix(addr: &Ipv6Addr, prefix: &str) -> bool {
    let Some((net, len)) = prefix.split_once('/') else {
        return false;
    };
    let (Ok(net), Ok(len)) = (net.parse::<Ipv6Addr>(), len.parse::<u32>()) else {
        return false;
    };
    if len > 128 {
        return false;
    }
    let mask: u128 = if len == 0 {
        0
    } else {
        u128::MAX << (128 - len)
    };
    (u128::from(*addr) & mask) == (u128::from(net) & mask)
}

/// Validate an IPv6 CIDR such as an advertised RA prefix (`2001:db8:1::/64`).
pub(crate) fn validate_ipv6_cidr(s: &str) -> Result<()> {
    let (ip, prefix) = s
        .split_once('/')
        .with_context(|| format!("prefix {s:?} must be an IPv6 CIDR like \"2001:db8:1::/64\""))?;
    ip.parse::<Ipv6Addr>()
        .with_context(|| format!("invalid IPv6 in {s:?}"))?;
    let prefix: u8 = prefix
        .parse()
        .with_context(|| format!("invalid prefix in {s:?}"))?;
    if prefix > 128 {
        bail!("prefix /{prefix} in {s:?} exceeds /128");
    }
    Ok(())
}

/// Validate a system hostname to the RFC 1123 label charset. A security
/// boundary as well as correctness: the hostname is rendered into the shell's
/// `PS1`, systemd units and `/etc/hostname`, so it must not carry shell
/// metacharacters, whitespace or other unexpected bytes.
pub(crate) fn validate_hostname(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 63 {
        bail!("system.hostname: must be 1–63 characters");
    }
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        bail!("system.hostname {name:?}: only ASCII letters, digits and '-' are allowed");
    }
    if name.starts_with('-') || name.ends_with('-') {
        bail!("system.hostname {name:?}: must not start or end with '-'");
    }
    Ok(())
}

/// Validate a network-interface name. This is a security boundary, not just
/// cosmetics: interface names flow verbatim into hand-written systemd-networkd
/// unit files and their filenames (`src/net.rs`). Without this check a name
/// containing `/` or `..` escapes the runtime unit directory (path traversal)
/// and a name containing a newline injects arbitrary `.network`/`.netdev`
/// directives. Restrict to the kernel's `IFNAMSIZ` charset (Linux permits at
/// most 15 bytes and forbids `/` and whitespace in link names anyway).
pub(crate) fn validate_iface_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 15 {
        bail!("interface name {name:?}: must be 1–15 characters");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
    {
        bail!("interface name {name:?}: only ASCII letters, digits, '.', '_' and '-' are allowed");
    }
    Ok(())
}

fn validate_wan_policy(policy: &WanPolicy) -> Result<()> {
    if policy.name.is_empty()
        || policy.name.len() > 64
        || !policy
            .name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!("multiwan policy name: use 1–64 ASCII letters, digits, '.', '_' or '-'");
    }
    if let Some(proto) = &policy.proto
        && !matches!(proto.as_str(), "tcp" | "udp")
    {
        bail!(
            "multiwan policy {:?}: proto must be tcp or udp",
            policy.name
        );
    }
    for (field, value) in [
        ("source-port", &policy.source_port),
        ("destination-port", &policy.destination_port),
    ] {
        if let Some(value) = value {
            // ip rule accepts a numeric port or an inclusive range. Do not use
            // the firewall expansion cap here: the kernel handles the range.
            let port = PortSpec::parse(value)
                .with_context(|| format!("multiwan policy {:?} {field}", policy.name))?;
            let (lo, hi) = port.bounds();
            if lo == 0 || lo > hi || value.bytes().any(|c| !c.is_ascii_digit() && c != b'-') {
                bail!(
                    "multiwan policy {:?} {field}: expected a port or ordered range in 1–65535",
                    policy.name
                );
            }
        }
    }
    Ok(())
}

/// The BGP Roles a speaker may take toward a neighbour (RFC 9234).
const BGP_ROLES: &[&str] = &["provider", "customer", "peer", "rs-server", "rs-client"];

/// The protocol names an `[import]` map may key on — wren's authoritative set
/// (`protocol_from_name` in wren-daemon). A stray key used to be silently
/// dropped by the daemon, so an unknown one is a commit error. Note this is
/// NOT the `[export]` set: import filters route *sources* (incl. connected/
/// static), export has fixed per-protocol fields; there is no `ripng` source.
const IMPORT_PROTOCOLS: &[&str] = &[
    "connected",
    "static",
    "kernel",
    "rip",
    "ospf",
    "isis",
    "babel",
    "bgp",
];

/// ICMP message types by name (RFC 792 and the IANA registry), for the names an
/// operator actually writes in a rule.
///
/// Deliberately short. A firewall rule names a type to allow ping, to keep path
/// MTU discovery working, or to let traceroute answer — the long tail of
/// deprecated and experimental types is reachable by number, and listing them
/// would suggest they are worth matching on.
pub const ICMP_TYPES: &[(&str, u8)] = &[
    ("echo-reply", 0),
    ("destination-unreachable", 3),
    ("source-quench", 4),
    ("redirect", 5),
    ("echo-request", 8),
    ("router-advertisement", 9),
    ("router-solicitation", 10),
    ("time-exceeded", 11),
    ("parameter-problem", 12),
    ("timestamp-request", 13),
    ("timestamp-reply", 14),
];

/// ICMPv6 message types by name (RFC 4443, 4861).
///
/// The names overlap with [`ICMP_TYPES`] and the numbers do not, which is the
/// whole reason a name is resolved against the rule's protocol. Neighbour
/// discovery is here because a rule that filters ICMPv6 without it breaks
/// address resolution — the v6 equivalent of blocking ARP.
pub const ICMPV6_TYPES: &[(&str, u8)] = &[
    ("destination-unreachable", 1),
    ("packet-too-big", 2),
    ("time-exceeded", 3),
    ("parameter-problem", 4),
    ("echo-request", 128),
    ("echo-reply", 129),
    ("router-solicitation", 133),
    ("router-advertisement", 134),
    ("neighbor-solicitation", 135),
    ("neighbor-advertisement", 136),
    ("redirect", 137),
];

/// Resolve an `icmp-type` value against the protocol it is written on.
///
/// Accepts a name from the tables above or a plain number. The number is
/// accepted because the registry is longer than any list worth shipping; the
/// name is what should normally be written, since the two numberings disagree.
pub fn resolve_icmp_type(value: &str, v6: bool) -> Result<u8> {
    let table = if v6 { ICMPV6_TYPES } else { ICMP_TYPES };
    let key = value.trim().to_ascii_lowercase();
    if let Some((_, n)) = table.iter().find(|(name, _)| *name == key) {
        return Ok(*n);
    }
    if let Ok(n) = key.parse::<u8>() {
        return Ok(n);
    }
    let names: Vec<&str> = table.iter().map(|(n, _)| *n).collect();
    bail!(
        "{value:?} is not an {} type — use a number 0-255 or one of {names:?}",
        if v6 { "icmpv6" } else { "icmp" }
    )
}

/// Validate a route target as the routing daemon spells it: `rt:<asn>:<n>`,
/// `ro:<asn>:<n>`, or the IPv4 form `rt:<a.b.c.d>:<n>` (RFC 4360).
///
/// The bare `65001:100` an operator knows from other vendors is **not** accepted,
/// because the daemon does not accept it — and a route target this appliance
/// takes and the daemon then refuses is a configuration that commits and does
/// not start. Saying so here is the only place it can be said in time.
pub fn validate_route_target(s: &str) -> Result<()> {
    let mut parts = s.split(':');
    let kind = parts.next().unwrap_or("");
    if !matches!(kind, "rt" | "ro") {
        bail!("{s:?} must start with rt: or ro: (it is an extended community, not a plain pair)");
    }
    let (admin, value) = match (parts.next(), parts.next(), parts.next()) {
        (Some(a), Some(v), None) => (a, v),
        _ => bail!("{s:?} must be {kind}:<asn|ipv4>:<number>"),
    };
    if admin.contains('.') {
        validate_ipv4(admin).with_context(|| format!("{s:?}: administrator field"))?;
    } else if admin.parse::<u32>().is_err() {
        bail!("{s:?}: {admin:?} is neither an AS number nor an IPv4 address");
    }
    if value.parse::<u32>().is_err() {
        bail!("{s:?}: {value:?} is not a number");
    }
    Ok(())
}

/// The multicast interface roles Wren accepts (its `MulticastRole`, lowercase).
const MULTICAST_ROLES: &[&str] = &["querier", "upstream", "downstream"];

/// The per-neighbour BFD authentication types Wren accepts.
const BFD_AUTH_TYPES: &[&str] = &[
    "simple",
    "keyed-md5",
    "meticulous-md5",
    "keyed-sha1",
    "meticulous-sha1",
];

/// Validate one BGP neighbour: its address/AS plus the policy knobs, with
/// import/export referring to a declared filter (`filter_names`).
fn validate_bgp_neighbor(n: &BgpNeighbor, filter_names: &HashSet<&str>) -> Result<()> {
    // Either family: wren speaks MP-BGP, and an IPv6 peering is not exotic — on
    // a dual-stacked network most sessions are one. Refusing it here made every
    // v6 neighbour unconfigurable while the daemon underneath was ready for it.
    n.address
        .parse::<std::net::IpAddr>()
        .map(|_| ())
        .with_context(|| format!("protocols bgp neighbor {:?}", n.address))?;
    if n.remote_as == 0 {
        bail!(
            "protocols bgp neighbor {:?}: remote-as must be non-zero",
            n.address
        );
    }
    if let Some(role) = &n.role
        && !BGP_ROLES.contains(&role.as_str())
    {
        bail!(
            "protocols bgp neighbor {:?}: role {role:?} not one of {BGP_ROLES:?}",
            n.address
        );
    }
    if let Some(hops) = n.ttl_security
        && !(1..=254).contains(&hops)
    {
        bail!(
            "protocols bgp neighbor {:?}: ttl-security {hops} out of range 1..=254",
            n.address
        );
    }
    if let Some(max) = n.max_prefix
        && max == 0
    {
        bail!(
            "protocols bgp neighbor {:?}: max-prefix must be non-zero",
            n.address
        );
    }
    // TCP-MD5 (RFC 2385) and TCP-AO (RFC 5925) are different TCP options that
    // cannot both protect one session.
    if n.password.is_some() && n.ao_key.is_some() {
        bail!(
            "protocols bgp neighbor {:?}: password (TCP-MD5) and ao-key (TCP-AO) are mutually exclusive",
            n.address
        );
    }
    if let Some(t) = &n.bfd_auth_type
        && !BFD_AUTH_TYPES.contains(&t.as_str())
    {
        bail!(
            "protocols bgp neighbor {:?}: bfd-auth-type {t:?} not one of {BFD_AUTH_TYPES:?}",
            n.address
        );
    }
    for (which, name) in [("import", &n.import), ("export", &n.export)] {
        if let Some(name) = name
            && !filter_names.contains(name.as_str())
        {
            bail!(
                "protocols bgp neighbor {:?}: {which} references unknown filter {name:?}",
                n.address
            );
        }
    }
    if n.local_as == Some(0) {
        bail!(
            "protocols bgp neighbor {:?}: local-as must be non-zero",
            n.address
        );
    }
    if let Some(src) = &n.update_source {
        // The session's source is an address this box holds, in whichever
        // family the session runs.
        src.parse::<std::net::IpAddr>()
            .map(|_| ())
            .with_context(|| format!("protocols bgp neighbor {:?} update-source", n.address))?;
    }
    if let Some(ttl) = n.ebgp_multihop {
        if ttl == 0 {
            bail!(
                "protocols bgp neighbor {:?}: ebgp-multihop must be 1..=255",
                n.address
            );
        }
        // RFC 5082 practice: GTSM and a relaxed multihop TTL contradict each
        // other on one session — wren rejects the combination too.
        if n.ttl_security.is_some() {
            bail!(
                "protocols bgp neighbor {:?}: ebgp-multihop and ttl-security are mutually exclusive",
                n.address
            );
        }
    }
    if let Some(hold) = n.hold_time
        && hold != 0
        && hold < 3
    {
        bail!(
            "protocols bgp neighbor {:?}: hold-time must be 0 or >= 3 seconds (RFC 4271)",
            n.address
        );
    }
    Ok(())
}

/// Validate one named route filter: the default/rule actions ∈ {accept,reject},
/// non-empty prefix patterns and well-formed community tags.
fn validate_filter(f: &Filter) -> Result<()> {
    if f.name.is_empty() {
        bail!("protocols filter: a filter needs a name");
    }
    if let Some(d) = &f.default {
        validate_filter_action(d)
            .with_context(|| format!("protocols filter {:?} default", f.name))?;
    }
    for (i, r) in f.rules.iter().enumerate() {
        validate_filter_action(&r.action)
            .with_context(|| format!("protocols filter {:?} rule {i} action", f.name))?;
        if let Some(protocol) = &r.protocol
            && !matches!(
                protocol.trim().to_ascii_lowercase().as_str(),
                "connected" | "static" | "kernel" | "rip" | "ospf" | "isis" | "babel" | "bgp"
            )
        {
            bail!(
                "protocols filter {:?} rule {i}: unknown protocol {protocol:?}",
                f.name
            );
        }
        if let Some(next_hop) = &r.set_next_hop {
            next_hop.parse::<std::net::IpAddr>().with_context(|| {
                format!(
                    "protocols filter {:?} rule {i} set-next-hop must be an IP address",
                    f.name
                )
            })?;
        }
        for p in &r.prefix {
            if p.is_empty() {
                bail!(
                    "protocols filter {:?} rule {i}: empty prefix pattern",
                    f.name
                );
            }
            validate_filter_prefix(p)
                .with_context(|| format!("protocols filter {:?} rule {i} prefix", f.name))?;
        }
        let communities = [
            (r.set_community.as_deref().unwrap_or(&[]), 0),
            (r.add_community.as_slice(), 0),
            (r.set_large_community.as_deref().unwrap_or(&[]), 1),
            (r.add_large_community.as_slice(), 1),
            (r.set_ext_community.as_deref().unwrap_or(&[]), 2),
            (r.add_ext_community.as_slice(), 2),
        ];
        for (set, kind) in communities {
            for c in set {
                match kind {
                    0 => validate_community(c),
                    1 => validate_large_community(c),
                    _ => validate_ext_community(c),
                }
                .with_context(|| format!("protocols filter {:?} rule {i}", f.name))?;
            }
        }
    }
    Ok(())
}

/// A ddclient protocol is one token, not an arbitrary configuration fragment.
/// Keep extension protocols possible without allowing commas, whitespace or
/// control characters to introduce another ddclient directive.
pub(crate) fn validate_dyndns_provider(provider: &str) -> Result<()> {
    if provider.is_empty()
        || !provider
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        bail!(
            "services dyndns provider: expected a non-empty protocol name (letters, digits, hyphen or underscore)"
        );
    }
    Ok(())
}

/// Validate a route-filter prefix pattern: an IPv4 or IPv6 CIDR, optionally with
/// a Wren match-modifier suffix — a trailing `+` (this and more-specific), `-`
/// (this and less-specific), or a `{min,max}` length range. The base CIDR is
/// checked v4-or-v6; the whole modifier grammar must also be valid.
fn validate_filter_prefix(p: &str) -> Result<()> {
    let p = p.trim();
    let base = if let Some(base) = p.strip_suffix('+').or_else(|| p.strip_suffix('-')) {
        base
    } else if let Some((base, window)) = p.split_once('{') {
        let window = window
            .strip_suffix('}')
            .context("unterminated prefix length window")?;
        let (lo, hi) = window
            .split_once(',')
            .context("prefix length window needs min,max")?;
        // Wren intentionally clamps/orders u8 windows to the prefix's family.
        // Validate the complete syntax, not only the CIDR before the opening brace.
        lo.trim()
            .parse::<u8>()
            .context("invalid minimum prefix length")?;
        hi.trim()
            .parse::<u8>()
            .context("invalid maximum prefix length")?;
        base
    } else {
        p
    };
    route_prefix_family(base.trim())
        .map(|_| ())
        .with_context(|| format!("prefix pattern {p:?} is not a valid IPv4/IPv6 CIDR"))
}

/// A filter action must be `accept` or `reject`.
fn validate_filter_action(a: &str) -> Result<()> {
    if a != "accept" && a != "reject" {
        bail!("action {a:?}: expected \"accept\" or \"reject\"");
    }
    Ok(())
}

/// RFC 1997, with exactly the numeric bounds accepted by Wren's wire encoder.
pub(crate) fn validate_community(c: &str) -> Result<()> {
    let c = c.trim();
    const WELL_KNOWN: &[&str] = &["no-export", "no-advertise", "no-export-subconfed"];
    if WELL_KNOWN.contains(&c.to_ascii_lowercase().as_str()) {
        return Ok(());
    }
    let valid = match c.split_once(':') {
        Some((asn, value)) => asn.parse::<u16>().is_ok() && value.parse::<u16>().is_ok(),
        None => c.parse::<u32>().is_ok(),
    };
    if !valid {
        bail!("community {c:?}: expected a well-known name, u32 integer or u16:u16");
    }
    Ok(())
}

fn validate_large_community(c: &str) -> Result<()> {
    let parts: Vec<_> = c.trim().split(':').collect();
    if parts.len() != 3 || parts.iter().any(|part| part.parse::<u32>().is_err()) {
        bail!("large community {c:?}: expected three u32 integers global:local1:local2");
    }
    Ok(())
}

fn validate_ext_community(c: &str) -> Result<()> {
    let value = c.trim();
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        if hex.len() == 16 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(());
        }
    } else if let Some((kind, rest)) = value.split_once(':')
        && matches!(kind.to_ascii_lowercase().as_str(), "rt" | "ro" | "soo")
        && let Some((admin, local)) = rest.split_once(':')
    {
        let valid = if admin.parse::<Ipv4Addr>().is_ok() {
            local.parse::<u16>().is_ok()
        } else if let Ok(asn) = admin.parse::<u32>() {
            if asn <= u16::MAX as u32 {
                local.parse::<u32>().is_ok()
            } else {
                local.parse::<u16>().is_ok()
            }
        } else {
            false
        };
        if valid {
            return Ok(());
        }
    }
    bail!("extended community {c:?}: expected rt/ro/soo:ASN:value, IPv4:value or 0x<16 hex digits>")
}

/// Validate an OSPF/OSPFv3 `network-type` (`broadcast` / `point-to-point`).
fn validate_ospf_network_type(nt: Option<&str>, proto: &str) -> Result<()> {
    if let Some(nt) = nt
        && nt != "broadcast"
        && nt != "point-to-point"
    {
        bail!(
            "protocols {proto} network-type {nt:?}: expected \"broadcast\" or \"point-to-point\""
        );
    }
    Ok(())
}

/// Validate an interface address: `"dhcp"` or an IPv4 CIDR.
fn validate_address(addr: &str) -> Result<()> {
    if addr == "dhcp" {
        return Ok(());
    }
    let (ip, prefix) = addr
        .split_once('/')
        .with_context(|| format!("address {addr:?} must be \"dhcp\" or an IPv4 CIDR"))?;
    ip.parse::<Ipv4Addr>()
        .with_context(|| format!("invalid IPv4 in {addr:?}"))?;
    let prefix: u8 = prefix
        .parse()
        .with_context(|| format!("invalid prefix in {addr:?}"))?;
    if prefix > 32 {
        bail!("prefix /{prefix} in {addr:?} exceeds /32");
    }
    Ok(())
}

/// Validate an interface's IPv6 address: `"auto"` (SLAAC / accept-RA), `"dhcp"`
/// (DHCPv6 client) or a static IPv6 CIDR (`"2001:db8:1::1/64"`).
fn validate_address6(addr: &str) -> Result<()> {
    if addr == "auto" || addr == "dhcp" {
        return Ok(());
    }
    validate_ipv6_cidr(addr)
}

/// Parse a port-forward target `"ip"` or `"ip:port"` into an IPv4 + a port
/// (`0` when omitted, meaning "keep the public port").
pub(crate) fn parse_host_port(s: &str) -> Result<(Ipv4Addr, u16)> {
    let (ip, port) = match s.rsplit_once(':') {
        Some((ip, port)) => (
            ip,
            port.parse::<u16>()
                .with_context(|| format!("invalid port in {s:?}"))?,
        ),
        None => (s, 0),
    };
    let ip = ip
        .parse::<Ipv4Addr>()
        .with_context(|| format!("invalid IPv4 in {s:?}"))?;
    Ok((ip, port))
}

/// True when the IPv4 `ip` falls inside the IPv4 CIDR `cidr` (host bits masked).
/// Returns an error if either side fails to parse — the caller treats that as
/// "not inside". Used to keep a DHCP static reservation within the server subnet.
pub(crate) fn ipv4_in_cidr(ip: &str, cidr: &str) -> Result<bool> {
    let addr: Ipv4Addr = ip
        .parse()
        .with_context(|| format!("{ip:?} is not an IPv4 address"))?;
    let (net, prefix) = cidr
        .split_once('/')
        .with_context(|| format!("{cidr:?} is not an IPv4 CIDR"))?;
    let net: Ipv4Addr = net
        .parse()
        .with_context(|| format!("invalid IPv4 in {cidr:?}"))?;
    let prefix: u8 = prefix
        .parse()
        .with_context(|| format!("invalid prefix in {cidr:?}"))?;
    if prefix > 32 {
        bail!("prefix /{prefix} in {cidr:?} exceeds /32");
    }
    // A /0 masks everything (mask 0); shifting a u32 by 32 is UB, so special-case.
    let mask: u32 = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    Ok((u32::from(addr) & mask) == (u32::from(net) & mask))
}

/// True when a DHCP lease pool (`size` addresses starting at host-offset
/// `offset`) fits inside the IPv4 `cidr`. networkd numbers `PoolOffset` from the
/// network address, so the pool occupies indices `offset ..= offset + size - 1`,
/// which must stay within the subnet's address count. Returns false on a
/// malformed CIDR or a zero-length pool.
pub(crate) fn dhcp_pool_fits(cidr: &str, offset: u32, size: u32) -> bool {
    if size == 0 {
        return false;
    }
    let Some((_net, prefix)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    if prefix > 32 {
        return false;
    }
    // Total addresses in the subnet (u64 so a /0 does not overflow).
    let count: u64 = 1u64 << (32 - prefix as u64);
    offset >= 1 && (offset as u64) + (size as u64) <= count
}

/// Validate a free-text `description` (interface/rule/zone/nat label): non-empty
/// after trimming and within a sane length, and free of control characters — the
/// value is echoed into a networkd comment / the CLI, so it must stay one line.
pub(crate) fn validate_description(s: &str) -> Result<()> {
    const MAX_DESCRIPTION_LEN: usize = 256;
    if s.trim().is_empty() {
        bail!("description must not be empty");
    }
    if s.len() > MAX_DESCRIPTION_LEN {
        bail!("description too long ({} > {MAX_DESCRIPTION_LEN})", s.len());
    }
    if s.chars().any(|c| c.is_control()) {
        bail!("description must not contain control characters (incl. newlines)");
    }
    Ok(())
}

/// Validate a firewall blocklist entry: a bare IPv4 (`192.0.2.5`) or an IPv4
/// CIDR (`10.6.6.0/24`).
pub(crate) fn validate_cidr_or_ip(s: &str) -> Result<()> {
    // Either family. The data plane ranks each in its own longest-prefix trie,
    // and which one a constraint belongs to follows from what it says — so an
    // operator writing `fd12::/64` means what they mean by `10.0.0.0/8` and does
    // not have to know there are two tries underneath.
    let v6 = s.contains(':');
    if let Some((ip, prefix)) = s.split_once('/') {
        if v6 {
            ip.parse::<std::net::Ipv6Addr>()
                .with_context(|| format!("invalid IPv6 in {s:?}"))?;
            let prefix: u8 = prefix
                .parse()
                .with_context(|| format!("invalid prefix in {s:?}"))?;
            if prefix > 128 {
                bail!("prefix /{prefix} in {s:?} exceeds /128");
            }
            return Ok(());
        }
        ip.parse::<Ipv4Addr>()
            .with_context(|| format!("invalid IPv4 in {s:?}"))?;
        let prefix: u8 = prefix
            .parse()
            .with_context(|| format!("invalid prefix in {s:?}"))?;
        if prefix > 32 {
            bail!("prefix /{prefix} in {s:?} exceeds /32");
        }
    } else if v6 {
        s.parse::<std::net::Ipv6Addr>()
            .with_context(|| format!("invalid IP/CIDR {s:?}"))?;
    } else {
        s.parse::<Ipv4Addr>()
            .with_context(|| format!("invalid IP/CIDR {s:?}"))?;
    }
    Ok(())
}

/// Validate a WireGuard key (private, peer public, or preshared): the standard
/// base64 encoding of exactly 32 raw bytes — the `wg` tool's format.
///
/// The error names what is wrong and never the value: this checks private and
/// preshared keys too, and an error is printed to a terminal, returned by the
/// API and kept in the commit log — none of them a place for key material.
pub(crate) fn validate_wg_key(s: &str) -> Result<()> {
    let raw = STANDARD.decode(s).map_err(|_| {
        anyhow::anyhow!(
            "wireguard key ({} characters) is not valid base64 — expected the 44-character \
             form `wg genkey` prints",
            s.len()
        )
    })?;
    if raw.len() != 32 {
        bail!("wireguard key decodes to {} bytes, expected 32", raw.len());
    }
    Ok(())
}

/// Validate an encrypted DNS upstream (`services dns secure-upstream`): DNS over
/// TLS (`tls://`), HTTPS (`https://`) or QUIC (`quic://`), then a host — an IPv4
/// literal, a bracketed IPv6 literal or a DNS name — an optional port, and, for
/// HTTPS only, a path.
///
/// Strict on purpose: the value becomes one word of the proxy's command line
/// (`--upstream=<value>` in an `ARGS=` environment file that systemd splits on
/// whitespace). Anything outside this grammar — a space, a quote, a newline — is
/// a second argument or a second assignment, not an unusual upstream.
pub(crate) fn validate_secure_upstream(s: &str) -> Result<()> {
    let (scheme, rest) = ["tls://", "https://", "quic://"]
        .iter()
        .find_map(|scheme| s.strip_prefix(scheme).map(|rest| (*scheme, rest)))
        .context("expected tls://<host>, https://<host>/dns-query or quic://<host>")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if !path.is_empty() {
        if scheme != "https://" {
            bail!("only an https:// upstream has a path");
        }
        if !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'.' | b'_' | b'~'))
        {
            bail!("the path may hold only letters, digits and / - . _ ~");
        }
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (addr, after) = v6.split_once(']').context("unterminated [IPv6] literal")?;
        validate_ipv6(addr)?;
        let port = match after {
            "" => None,
            _ => Some(
                after
                    .strip_prefix(':')
                    .context("expected :port after the [IPv6] literal")?,
            ),
        };
        (None, port)
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (Some(host), Some(port)),
            None => (Some(authority), None),
        }
    };
    if let Some(host) = host {
        // validate_host would also take a bare IPv6 literal, whose colons are
        // indistinguishable from a port separator here — brackets are required.
        if host.contains(':') || validate_host(host).is_err() {
            bail!("{host:?} is not an IPv4 address or host name (bracket an IPv6 literal)");
        }
    }
    if let Some(port) = port {
        match port.parse::<u16>() {
            Ok(p) if p > 0 => {}
            _ => bail!("{port:?} is not a port (1-65535)"),
        }
    }
    Ok(())
}

/// Validate an IPsec cipher proposal token (`aes256-sha256-modp2048`, or
/// comma-separated alternatives). Rendered verbatim into swanctl.conf, so it must
/// carry only the charon proposal charset — no whitespace, quotes or newlines
/// that could smuggle another config directive.
pub(crate) fn validate_ipsec_proposal(s: &str) -> Result<()> {
    if s.is_empty() {
        bail!("ipsec proposal is empty");
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b',')
    {
        bail!("ipsec proposal {s:?}: only letters, digits, '-' and ',' are allowed");
    }
    Ok(())
}

/// Validate an IPsec IKE identity (`local-id`/`remote-id`) — an IP, an FQDN, a
/// user-FQDN (`user@example.com`) or a `%any` wildcard. Rendered verbatim into
/// swanctl.conf, so it is a security boundary: restrict it to a safe charset that
/// still covers the common identity forms, and forbid anything that could break
/// out of the `id = <value>` line.
pub(crate) fn validate_ipsec_id(s: &str) -> Result<()> {
    if s.is_empty() {
        bail!("ipsec id is empty");
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'@' | b':' | b'%'))
    {
        bail!(
            "ipsec id {s:?}: only letters, digits and '.-_@:%' are allowed \
             (use an IP, FQDN, user@fqdn or %any)"
        );
    }
    Ok(())
}

/// Validate a certificate subject component (a CN or O, roadmap C19). It is
/// rendered into an openssl `-subj "/CN=…"` argument, so it must not carry the
/// `/` or `=` separators, a quote/backslash or a control character that would
/// break the field apart.
pub(crate) fn validate_subject_component(s: &str) -> Result<()> {
    if s.is_empty() {
        bail!("certificate subject component is empty");
    }
    if s.len() > 64 {
        bail!("certificate subject component {s:?}: max 64 characters");
    }
    if s.bytes()
        .any(|b| matches!(b, b'/' | b'=' | b'"' | b'\\') || b.is_ascii_control())
    {
        bail!(
            "certificate subject component {s:?}: '/', '=', '\"', '\\' and control \
             characters are not allowed"
        );
    }
    Ok(())
}

/// Validate a certificate Subject Alternative Name: `DNS:<hostname>` or
/// `IP:<address>`. Rendered verbatim into an openssl extension file, so both the
/// tag and the value are constrained.
pub(crate) fn validate_san(s: &str) -> Result<()> {
    let (tag, value) = s
        .split_once(':')
        .with_context(|| format!("subject-alt-name {s:?} must be DNS:<host> or IP:<addr>"))?;
    match tag {
        "DNS" => validate_host(value).with_context(|| format!("subject-alt-name {s:?}"))?,
        "IP" => {
            if value.parse::<Ipv4Addr>().is_err() && value.parse::<Ipv6Addr>().is_err() {
                bail!("subject-alt-name {s:?}: {value:?} is not an IP address");
            }
        }
        other => bail!("subject-alt-name {s:?}: tag {other:?} must be DNS or IP"),
    }
    Ok(())
}

/// Validate an ACME contact email — a minimal, injection-safe check (exactly one
/// `@`, no whitespace or control characters), not full RFC 5322.
pub(crate) fn validate_email(s: &str) -> Result<()> {
    let ok = s.matches('@').count() == 1
        && !s.starts_with('@')
        && !s.ends_with('@')
        && s.bytes()
            .all(|b| !b.is_ascii_whitespace() && !b.is_ascii_control());
    if !ok {
        bail!("{s:?} is not a valid email address");
    }
    Ok(())
}

/// Validate an ACME directory URL: an `https://…` URL free of whitespace and
/// control characters (a security-relevant endpoint — plain http would expose
/// the account key exchange).
pub(crate) fn validate_https_url(s: &str) -> Result<()> {
    if !s.starts_with("https://") || s.len() <= "https://".len() {
        bail!("{s:?} must be an https:// URL");
    }
    if s.bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        bail!("{s:?}: URL must not contain whitespace or control characters");
    }
    Ok(())
}

/// Validate a WireGuard peer endpoint `host:port`: the host is an IPv4 literal
/// or a DNS hostname, the port is 1..=65535.
pub(crate) fn validate_endpoint(s: &str) -> Result<()> {
    let (host, port) = s
        .rsplit_once(':')
        .with_context(|| format!("endpoint {s:?} must be host:port"))?;
    let port: u16 = port
        .parse()
        .with_context(|| format!("invalid port in endpoint {s:?}"))?;
    if port == 0 {
        bail!("endpoint {s:?}: port 0 is not valid");
    }
    if host.is_empty() {
        bail!("endpoint {s:?}: host is empty");
    }
    // An IPv4 literal is fine; otherwise require a plausible DNS hostname (labels
    // of alphanumerics/hyphen, dot-separated) so we don't smuggle an INI newline.
    if host.parse::<Ipv4Addr>().is_ok() {
        return Ok(());
    }
    let ok = host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    });
    if !ok {
        bail!("endpoint {s:?}: host is not a valid IPv4 or hostname");
    }
    Ok(())
}

fn action_str(a: Action) -> &'static str {
    match a {
        Action::Accept => "accept",
        Action::Drop => "drop",
        Action::Reject => "reject",
    }
}

fn proto_str(p: Proto) -> &'static str {
    match p {
        Proto::Tcp => "tcp",
        Proto::Udp => "udp",
        Proto::Icmp => "icmp",
        Proto::Icmpv6 => "icmpv6",
        Proto::Vrrp => "vrrp",
        Proto::Esp => "esp",
        Proto::Ah => "ah",
        Proto::Gre => "gre",
        Proto::Ospf => "ospf",
        Proto::Pim => "pim",
        Proto::TcpUdp => "tcp_udp",
    }
}

#[cfg(test)]
thread_local! {
    /// What [`warn_once`] printed on this thread, for the tests.
    static WARNED_HERE: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Print a validation warning once per configuration generation. The
/// long-running watchers (link-watch, ha-watch, ...) load and validate the
/// running configuration every two seconds, and a warning printed on every
/// validation was 43,200 identical journal lines a day. It is printed again
/// when the configuration changes, so a commit still shows it. Only a digest
/// of the configuration is kept, never its content.
fn warn_once(appliance: &Appliance, message: &str) {
    use std::hash::{Hash, Hasher};
    let digest = |value: &dyn Fn(&mut std::collections::hash_map::DefaultHasher)| {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        value(&mut hasher);
        hasher.finish()
    };
    let topic = digest(&|h| message.hash(h));
    let generation = digest(&|h| format!("{appliance:?}").hash(h));
    // The recent generations each message was printed for: a handful, so two
    // configurations read in turn (the saved one and the running one) do not
    // undo each other, and bounded, so a daemon running for months stays small.
    const RECENT: usize = 16;
    static PRINTED: std::sync::Mutex<Vec<(u64, u64)>> = std::sync::Mutex::new(Vec::new());
    let mut printed = PRINTED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if printed.contains(&(topic, generation)) {
        return;
    }
    if printed.iter().filter(|(t, _)| *t == topic).count() >= RECENT
        && let Some(oldest) = printed.iter().position(|(t, _)| *t == topic)
    {
        printed.remove(oldest);
    }
    printed.push((topic, generation));
    drop(printed);
    eprintln!("{message}");
    #[cfg(test)]
    WARNED_HERE.with(|w| w.borrow_mut().push(message.to_string()));
}

#[cfg(test)]
mod tests {
    #[test]
    fn duplicate_local_addresses_are_scoped_by_routing_table_not_prefix_text() {
        let config = |a: &str, b: &str, extra: &str| {
            format!(
                "[system]\nhostname='fw'\n[[interface]]\nname='a'\n{a}\n[[interface]]\nname='b'\n{b}\n{extra}\n"
            )
        };
        for (a, b) in [
            ("address='192.0.2.1/24'", "address='192.0.2.1/32'"),
            (
                "address6='2001:db8::1/64'",
                "address6='2001:db8:0:0::1/128'",
            ),
        ] {
            let error = super::Appliance::from_toml(&config(a, b, "")).unwrap_err();
            assert!(error.to_string().contains("already assigned"), "{error:#}");
            super::Appliance::from_toml(&config(
                a,
                b,
                "[[protocols.vrf]]\nname='blue'\ntable=100\ninterfaces=['b']",
            ))
            .unwrap();
            super::Appliance::from_toml(&config(a, &format!("{b}\ndisabled=true"), "")).unwrap();
        }
        super::Appliance::from_toml(&config("address='dhcp'", "address='dhcp'", "")).unwrap();
        super::Appliance::from_toml(&config(
            "address6='fe80::1/64'",
            "address6='fe80::1/64'",
            "",
        ))
        .unwrap();
    }

    /// The long-running watchers validate the running configuration every
    /// two seconds; a validation warning was printed every time (43,200 lines
    /// a day). It is printed once per configuration, and again only when the
    /// configuration changes.
    #[test]
    fn a_validation_warning_is_logged_once_per_configuration() {
        let text = |name: &str| {
            format!(
                "[system]\nhostname = \"{name}\"\n[[interface]]\nname = \"eth1\"\n\
                 [services.ids]\ninterface = [\"eth1\"]\nblock-on-alert = true\n\
                 ruleset = [\"/var/lib/suricata/rules/et.rules\"]\n"
            )
        };
        let unique = format!("warn-once-{}", std::process::id());
        let warned = || {
            WARNED_HERE.with(|w| {
                w.borrow()
                    .iter()
                    .filter(|m| m.contains("never-block"))
                    .count()
            })
        };
        // Parsing validates too.
        let before = warned();
        let first = Appliance::from_toml(&text(&unique)).unwrap();
        for _ in 0..5 {
            first.validate().unwrap();
        }
        assert_eq!(warned() - before, 1, "one configuration, one warning");
        let changed = Appliance::from_toml(&text(&format!("{unique}-b"))).unwrap();
        changed.validate().unwrap();
        changed.validate().unwrap();
        assert_eq!(warned() - before, 2, "a new configuration warns again");
    }

    #[test]
    fn multiwan_shell_selectors_have_a_strict_wire_grammar() {
        use super::{WanPolicy, validate_wan_policy};
        for (field, value) in [
            ("name", "$(touch /tmp/not-allowed)"),
            ("name", "bad\";reboot;#"),
            ("proto", "tcp;reboot"),
            ("proto", "icmp"),
            ("source-port", "0"),
            ("source-port", "22;reboot"),
            ("source-port", "22 23"),
            ("destination-port", "100-1"),
            ("destination-port", "65536"),
            ("destination-port", "$(id)"),
        ] {
            let mut policy = WanPolicy {
                name: "safe-policy".into(),
                ..Default::default()
            };
            match field {
                "name" => policy.name = value.into(),
                "proto" => policy.proto = Some(value.into()),
                "source-port" => policy.source_port = Some(value.into()),
                _ => policy.destination_port = Some(value.into()),
            }
            assert!(
                validate_wan_policy(&policy).is_err(),
                "accepted {field}: {value}"
            );
        }
        validate_wan_policy(&WanPolicy {
            name: "voice_1.2".into(),
            proto: Some("udp".into()),
            destination_port: Some("1-65535".into()),
            ..Default::default()
        })
        .unwrap();
    }

    #[test]
    fn address_like_group_names_are_unique_across_every_type_pair() {
        let kinds = [
            ("address", "10.0.0.0/24"),
            ("domain", "example.com"),
            ("feed", "https://example.com/addresses.txt"),
            ("user", "alice"),
        ];
        for (left, left_value) in kinds {
            for (right, right_value) in kinds {
                if left == right {
                    continue;
                }
                let document = format!(
                    "[system]\nhostname = \"fw\"\n\
                     [firewall.group.{left}]\nadmins = [{left_value:?}]\n\
                     [firewall.group.{right}]\nadmins = [{right_value:?}]\n"
                );
                let error = super::Appliance::from_toml(&document).unwrap_err();
                assert!(
                    error.to_string().contains("group names must be unique"),
                    "{left} and {right}: {error:#}"
                );
                let distinct = document.replace(
                    &format!("[firewall.group.{right}]\nadmins"),
                    &format!("[firewall.group.{right}]\nother"),
                );
                super::Appliance::from_toml(&distinct).unwrap();
            }
        }
    }

    #[test]
    fn ipv6_egress_rules_validate_and_round_trip() {
        let text = r#"
            [system]
            hostname = "fw"
            [[interface]]
            name = "eth0"
            zone = "wan"
            [[rule]]
            name = "reply6"
            from = "wan"
            proto = "icmpv6"
            icmp-type = "echo-reply"
            family = "ipv6"
            direction = "out"
            action = "drop"
        "#;
        let config = super::Appliance::from_toml(text).unwrap();
        let encoded = config.to_toml().unwrap();
        let decoded = super::Appliance::from_toml(&encoded).unwrap();
        assert_eq!(decoded.rules[0].direction.as_deref(), Some("out"));
        assert_eq!(decoded.rules[0].family.as_deref(), Some("ipv6"));
        assert!(
            super::Appliance::from_toml(
                &text.replace("direction = \"out\"", "direction = \"sideways\"")
            )
            .is_err()
        );
    }

    /// The back-compat promise: a config written before named channels — a
    /// bare `[update] url` + `public-key` — parses, validates and resolves as
    /// the unnamed default channel. A box in the field must not lose its
    /// update path on upgrade.
    #[test]
    fn source_nat_rejects_conflicting_egress_translations() {
        let text = r#"
            [system]
            hostname = "fw"
            [[interface]]
            name = "eth0"
            zone = "wan"
            [[nat.source]]
            name = "a"
            zone = "wan"
            to = "203.0.113.10"
            [[nat.source]]
            name = "b"
            zone = "wan"
        "#;
        assert!(
            super::Appliance::from_toml(text)
                .unwrap_err()
                .to_string()
                .contains("multiple enabled")
        );
        assert!(
            super::Appliance::from_toml(
                &text.replace("name = \"b\"", "name = \"b\"\ndisabled = true")
            )
            .is_ok()
        );
    }

    #[test]
    fn default_and_named_inline_update_keys_require_complete_public_ed25519_material() {
        let valid = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n-----END PUBLIC KEY-----";
        for section in [
            "[update]",
            "[update]\nchannel='business'\n[[update.channels]]\nname='business'",
        ] {
            for key in [
                valid,
                "-----BEGIN PUBLIC KEY----- junk -----END PUBLIC KEY-----",
                "-----BEGIN PRIVATE KEY----- private-fixture -----END PRIVATE KEY-----",
            ] {
                let text = format!(
                    "[system]\nhostname='fw'\n{section}\nurl='https://updates.example.com'\npublic-key='''{key}'''\n"
                );
                let parsed = super::Appliance::from_toml(&text);
                if key == valid {
                    assert!(parsed.is_ok(), "{parsed:?}");
                } else {
                    assert!(parsed.unwrap_err().to_string().contains("public-key"));
                }
            }
        }
    }

    #[test]
    fn a_bare_update_url_is_the_unnamed_default_channel() {
        let toml = r#"
[system]
hostname = "fw"
[update]
url = "https://updates.velstra.example/sentinel"
public-key = "file:/etc/sentinel/release.pem"
"#;
        let a = super::Appliance::from_toml(toml).expect("the old shape parses");
        a.validate().expect("…and still validates");
        let chan = a.update.as_ref().unwrap().active().expect("…and resolves");
        assert_eq!(chan.name, None);
        assert_eq!(chan.label(), "default");
        assert_eq!(chan.url, "https://updates.velstra.example/sentinel");
        assert_eq!(chan.public_key, "file:/etc/sentinel/release.pem");
        assert_eq!(chan.subscription_key, None);
    }

    /// The named shape: the selection resolves to that channel's own url, key
    /// and entitlement; channels defined but unselected are not guessed at.
    #[test]
    fn named_channels_resolve_by_selection_and_never_by_guess() {
        let toml = r#"
[system]
hostname = "fw"
[update]
channel = "enterprise"
[[update.channels]]
name = "community"
url = "https://updates.velstra.example/community"
public-key = "file:/etc/sentinel/community.pem"
[[update.channels]]
name = "enterprise"
url = "https://updates.velstra.example/enterprise"
public-key = "file:/etc/sentinel/enterprise.pem"
subscription-key = "velstra-ent-11aa22bb"
"#;
        let a = super::Appliance::from_toml(toml).expect("parses");
        a.validate().expect("validates");
        let chan = a.update.as_ref().unwrap().active().expect("resolves");
        assert_eq!(chan.name.as_deref(), Some("enterprise"));
        assert_eq!(chan.public_key, "file:/etc/sentinel/enterprise.pem");
        assert_eq!(
            chan.subscription_key.as_deref(),
            Some("velstra-ent-11aa22bb")
        );

        // Drop the selection: two channels, no choice — an error naming them,
        // never a silent pick.
        let mut up = a.update.clone().unwrap();
        up.channel = None;
        let err = up.active().unwrap_err().to_string();
        assert!(err.contains("no channel selected"), "got: {err}");
        assert!(err.contains("community"), "got: {err}");

        // Duplicate names are refused at validate time.
        let mut b = a.clone();
        let dup = b.update.as_ref().unwrap().channels[0].clone();
        b.update.as_mut().unwrap().channels.push(dup);
        let err = b.validate().unwrap_err().to_string();
        assert!(err.contains("defined twice"), "got: {err}");
    }

    /// A local zone has no interfaces of its own — it *is* the box — so a check
    /// for "an addressed interface in that zone" can never pass for one. The
    /// compiler already knows better and matches this box's own addresses, so
    /// the warning was telling operators a rule was unenforceable while it was
    /// being enforced. On a real configuration it fired eighty-nine times and
    /// buried the sixty-two that were true.
    #[test]
    fn a_rule_toward_the_local_zone_is_not_reported_as_unenforceable() {
        let toml = r#"
[system]
hostname = "fw"
[[interface]]
name = "eth0"
zone = "lan"
address = "10.0.0.1/24"
[[interface]]
name = "eth1"
zone = "wan"
[zone.firewall]
local = true
[zone.wan]
default_action = "drop"
[[rule]]
name = "ssh-in"
from = "lan"
to = "firewall"
action = "accept"
proto = "tcp"
port = 22
"#;
        let a = Appliance::from_toml(toml).expect("parses");
        let warnings = a.warnings();
        assert!(
            !warnings.iter().any(|w| w.contains("cannot be enforced")),
            "a rule toward the local zone was called unenforceable: {warnings:?}"
        );

        // …and the check still works where it should: a zone with interfaces but
        // no static address genuinely has no subnet to match. An accept toward
        // it would admit every zone, so it is refused (audit 2026-11-27, P0-2);
        // a deny toward it denies more than written, so it only warns.
        let toml = toml.replace("to = \"firewall\"", "to = \"wan\"");
        let err = Appliance::from_toml(&toml).expect_err("an accept that opens every zone");
        assert!(
            format!("{err:#}").contains("cannot be enforced"),
            "an unaddressed destination zone stopped being caught: {err:#}"
        );
        let toml = toml.replace("action = \"accept\"", "action = \"drop\"");
        let a = Appliance::from_toml(&toml).expect("a widened deny parses");
        assert!(
            a.warnings()
                .iter()
                .any(|w| w.contains("cannot be enforced")),
            "an unaddressed destination zone stopped warning"
        );
    }
    use super::*;

    #[test]
    fn the_example_config_is_valid() {
        let a = Appliance::from_toml(EXAMPLE).expect("example must parse + validate");
        assert_eq!(a.system.hostname, "sentinel-fw");
        assert_eq!(a.interfaces.len(), 2);
        assert_eq!(a.rules.len(), 2); // 1 broad accept + 1 port rule
        // The port rule has proto+port; the broad ones don't.
        assert_eq!(a.rules.iter().filter(|r| r.is_port_rule()).count(), 1);
    }

    #[test]
    fn a_babel_interface_has_one_entry() {
        let entry =
            |name: &str| format!("[[protocols.babel.interface]]\nname = {name:?}\nrxcost = 96\n");
        let with = |second: &str| {
            Appliance::from_toml(&format!(
                "[system]\nhostname = \"r1\"\n[protocols]\nrouter-id = \"10.0.0.1\"\n{}{}",
                entry("eth1"),
                entry(second)
            ))
        };
        with("eth2").unwrap();
        let refused = with("eth1").unwrap_err().to_string();
        assert!(refused.contains("babel interface eth1"), "{refused}");
    }

    #[test]
    fn rejects_duplicate_interfaces() {
        let toml = r#"
            [system]
            hostname = "x"
            [[interface]]
            name = "eth0"
            zone = "wan"
            address = "dhcp"
            [[interface]]
            name = "eth0"
            zone = "lan"
            address = "10.0.0.1/24"
        "#;
        assert!(Appliance::from_toml(toml).is_err());
    }

    #[test]
    fn rejects_interface_name_with_path_traversal() {
        // A '/' (or '..') in an interface name would escape the networkd runtime
        // unit directory when net.rs joins it onto a path.
        let toml = r#"
            [system]
            hostname = "x"
            [[interface]]
            name = "../../etc/evil"
            zone = "wan"
            address = "dhcp"
        "#;
        assert!(Appliance::from_toml(toml).is_err());
    }

    #[test]
    fn rejects_interface_name_with_newline_injection() {
        // A newline would inject extra INI directives into the rendered .network
        // file, which is line-oriented with no quoting.
        let toml = "[system]\nhostname = \"x\"\n[[interface]]\nname = \"eth0\\n[Network]\\nIPForward=yes\"\nzone = \"wan\"\naddress = \"dhcp\"\n";
        assert!(Appliance::from_toml(toml).is_err());
    }

    #[test]
    fn accepts_ordinary_and_vlan_interface_names() {
        assert!(validate_iface_name("eth0").is_ok());
        assert!(validate_iface_name("eth1.20").is_ok());
        assert!(validate_iface_name("wan-uplink_0").is_ok());
        assert!(validate_iface_name("").is_err());
        assert!(validate_iface_name("thisnameistoolong").is_err()); // > 15
    }

    #[test]
    fn rejects_rule_zone_without_interface() {
        let toml = r#"
            [system]
            hostname = "x"
            [[interface]]
            name = "eth0"
            zone = "lan"
            address = "10.0.0.1/24"
            [[rule]]
            name = "r"
            from = "lan"
            to = "dmz"
            action = "accept"
        "#;
        // `dmz` has no interface → invalid.
        assert!(Appliance::from_toml(toml).is_err());
    }

    #[test]
    fn rejects_bad_address_and_empty_hostname() {
        assert!(validate_address("10.0.0.1/33").is_err());
        assert!(validate_address("not-an-ip").is_err());
        assert!(validate_address("dhcp").is_ok());
        assert!(validate_address("192.168.1.1/24").is_ok());
    }

    #[test]
    fn nat_tables_round_trip_through_toml() {
        let toml = r#"
[system]
hostname = "fw"
[[interface]]
name = "wan0"
zone = "wan"
[[interface]]
name = "lan0"
zone = "lan"
address = "10.0.0.1/24"

[[nat.source]]
name = "wan-masq"
zone = "wan"

[[nat.destination]]
name = "web"
zone = "wan"
proto = "tcp"
port = 443
to = "10.0.0.10:8443"
"#;
        let a = Appliance::from_toml(toml).expect("nat config parses + validates");
        assert_eq!(a.nat.source.len(), 1);
        assert_eq!(a.nat.destination.len(), 1);
        // Serialize back out and reparse — the `[[nat.source]]`/`[[nat.destination]]`
        // tables must survive a save→load cycle unchanged.
        let out = a.to_toml().unwrap();
        assert!(out.contains("[[nat.source]]"), "got:\n{out}");
        assert!(out.contains("[[nat.destination]]"), "got:\n{out}");
        let b = Appliance::from_toml(&out).expect("re-parses");
        assert_eq!(b.nat.source[0].zone, "wan");
        assert_eq!(b.nat.destination[0].to, "10.0.0.10:8443");
    }

    /// DP-31-persist: a firewall whose only non-default setting is a SYN proxy
    /// must keep it through a save. `[firewall]` was omitted whenever its
    /// global posture was default, so the proxy ran after `commit` and was gone
    /// from `running.toml`, the saved file and the next boot.
    #[test]
    fn a_firewall_holding_only_syn_protect_survives_a_round_trip() {
        let toml = r#"
[system]
hostname = "fw"

[[firewall.syn-protect]]
port = 8080

[[firewall.syn-protect]]
port = 9443
mss = 1400
"#;
        let a = Appliance::from_toml(toml).expect("syn-protect config parses + validates");
        assert_eq!(a.firewall.syn_protect.len(), 2);
        let out = a.to_toml().unwrap();
        let b = Appliance::from_toml(&out).expect("re-parses");
        assert_eq!(
            b.firewall.syn_protect, a.firewall.syn_protect,
            "saved:\n{out}"
        );
    }

    #[test]
    fn multiwan_round_trips_and_validates() {
        let toml = r#"
[system]
hostname = "fw"
[[interface]]
name = "wan0"
zone = "wan"
address = "dhcp"
[[interface]]
name = "wan1"
zone = "wan"
address = "dhcp"

[multiwan]
mode = "load-balance"

[[multiwan.uplink]]
interface = "wan0"
priority = 10
gateway = "192.0.2.1"
[multiwan.uplink.health-check]
targets = ["1.1.1.1"]
interval = 5

[[multiwan.uplink]]
interface = "wan1"
priority = 20
"#;
        let a = Appliance::from_toml(toml).expect("multiwan config parses + validates");
        assert_eq!(a.multiwan.mode, WanMode::LoadBalance);
        assert_eq!(a.multiwan.uplinks.len(), 2);
        // Derived table ids: no explicit `table` ⇒ WAN_TABLE_BASE + idx.
        assert_eq!(a.multiwan.table_for(0, &a.multiwan.uplinks[0]), 200);
        assert_eq!(a.multiwan.table_for(1, &a.multiwan.uplinks[1]), 201);
        // Round-trips through TOML unchanged.
        let out = a.to_toml().unwrap();
        assert!(out.contains("[[multiwan.uplink]]"), "got:\n{out}");
        assert!(out.contains("mode = \"load-balance\""), "got:\n{out}");
        let b = Appliance::from_toml(&out).expect("re-parses");
        assert_eq!(b.multiwan.uplinks[0].gateway.as_deref(), Some("192.0.2.1"));
        assert_eq!(
            b.multiwan.uplinks[0].check.targets,
            vec!["1.1.1.1".to_string()]
        );
    }

    #[test]
    fn pki_round_trips_and_validates() {
        let toml = r#"
[system]
hostname = "fw"

[[pki.ca]]
name = "corp"
common-name = "corp.example.com"
organization = "Example Inc"
key-type = "ec"
validity-days = 3650

[[pki.certificate]]
name = "vpn-server"
ca = "corp"
common-name = "vpn.example.com"
subject-alt-name = ["DNS:vpn.example.com", "IP:10.0.0.1"]
usage = "server"

[pki.acme]
email = "admin@example.com"
challenge = "http-01"
agree-tos = true
"#;
        let a = Appliance::from_toml(toml).expect("pki config parses + validates");
        assert_eq!(a.pki.cas.len(), 1);
        assert_eq!(a.pki.cas[0].name, "corp");
        assert_eq!(a.pki.cas[0].organization.as_deref(), Some("Example Inc"));
        assert_eq!(a.pki.certificates.len(), 1);
        assert_eq!(a.pki.certificates[0].ca, "corp");
        assert_eq!(
            a.pki.certificates[0].subject_alt_names,
            vec!["DNS:vpn.example.com".to_string(), "IP:10.0.0.1".to_string()]
        );
        assert_eq!(
            a.pki.acme.as_ref().map(|c| c.email.as_str()),
            Some("admin@example.com")
        );
        // Round-trips through TOML unchanged, and `[pki]` is emitted.
        let out = a.to_toml().unwrap();
        assert!(out.contains("[[pki.ca]]"), "got:\n{out}");
        assert!(out.contains("[[pki.certificate]]"), "got:\n{out}");
        assert!(out.contains("[pki.acme]"), "got:\n{out}");
        let b = Appliance::from_toml(&out).expect("re-parses");
        assert_eq!(b.pki.certificates[0].common_name, "vpn.example.com");
    }

    #[test]
    fn pki_empty_is_omitted_from_output() {
        let a = Appliance::from_toml("[system]\nhostname = \"fw\"\n").unwrap();
        assert!(a.pki.is_empty());
        assert!(!a.to_toml().unwrap().contains("[pki"));
    }

    #[test]
    fn pki_rejects_cert_referencing_undeclared_ca() {
        let toml = r#"
[system]
hostname = "fw"
[[pki.certificate]]
name = "leaf"
ca = "ghost"
common-name = "leaf.example.com"
"#;
        let err = Appliance::from_toml(toml).unwrap_err().to_string();
        assert!(err.contains("unknown ca"), "got: {err}");
    }

    #[test]
    fn pki_rejects_acme_cert_without_account() {
        let toml = r#"
[system]
hostname = "fw"
[[pki.certificate]]
name = "public"
ca = "acme"
common-name = "www.example.com"
"#;
        let err = Appliance::from_toml(toml).unwrap_err().to_string();
        assert!(err.contains("no [pki.acme] account"), "got: {err}");
    }

    #[test]
    fn pki_rejects_bad_key_type_san_and_challenge() {
        let bad_key = "[system]\nhostname=\"fw\"\n[[pki.ca]]\nname=\"c\"\ncommon-name=\"c\"\nkey-type=\"dsa\"\n";
        assert!(
            Appliance::from_toml(bad_key)
                .unwrap_err()
                .to_string()
                .contains("key-type")
        );
        let bad_san = "[system]\nhostname=\"fw\"\n[[pki.ca]]\nname=\"c\"\ncommon-name=\"c\"\n[[pki.certificate]]\nname=\"l\"\nca=\"c\"\ncommon-name=\"l\"\nsubject-alt-name=[\"EMAIL:a@b\"]\n";
        assert!(
            format!("{:#}", Appliance::from_toml(bad_san).unwrap_err())
                .contains("must be DNS or IP")
        );
        let bad_ch =
            "[system]\nhostname=\"fw\"\n[pki.acme]\nemail=\"a@b.com\"\nchallenge=\"tls-alpn-01\"\n";
        assert!(
            Appliance::from_toml(bad_ch)
                .unwrap_err()
                .to_string()
                .contains("challenge")
        );
    }

    #[test]
    fn multiwan_rejects_unknown_interface_and_dup_table() {
        // An uplink naming an interface that isn't declared is rejected.
        let bad_if = r#"
[system]
hostname = "fw"
[[interface]]
name = "wan0"
zone = "wan"
[[multiwan.uplink]]
interface = "nope0"
"#;
        assert!(Appliance::from_toml(bad_if).is_err());
        // Two uplinks pinned to the same routing table collide.
        let dup_tbl = r#"
[system]
hostname = "fw"
[[interface]]
name = "wan0"
zone = "wan"
[[interface]]
name = "wan1"
zone = "wan"
[[multiwan.uplink]]
interface = "wan0"
table = 201
[[multiwan.uplink]]
interface = "wan1"
table = 201
"#;
        assert!(Appliance::from_toml(dup_tbl).is_err());
        // The main table (254) is reserved.
        let reserved = r#"
[system]
hostname = "fw"
[[interface]]
name = "wan0"
zone = "wan"
[[multiwan.uplink]]
interface = "wan0"
table = 254
"#;
        assert!(Appliance::from_toml(reserved).is_err());
    }

    #[test]
    fn portspec_parses_single_and_range() {
        assert_eq!(PortSpec::parse("443").unwrap(), PortSpec::Single(443));
        assert_eq!(
            PortSpec::parse("8000-8100").unwrap(),
            PortSpec::Range(8000, 8100)
        );
        // Whitespace around the dash is tolerated.
        assert_eq!(
            PortSpec::parse(" 100 - 200 ").unwrap(),
            PortSpec::Range(100, 200)
        );
        assert!(PortSpec::parse("not-a-port").is_err());
        assert!(PortSpec::parse("70000").is_err()); // > u16
    }

    #[test]
    fn portspec_rejects_inverted_zero_and_oversized() {
        assert!(PortSpec::Single(0).validate().is_err());
        assert!(PortSpec::Range(200, 100).validate().is_err()); // inverted
        assert!(PortSpec::Range(443, 443).validate().is_ok());
        // Exactly the cap is allowed; one past it is not.
        let lo = 1000;
        let hi = lo + MAX_PORT_RANGE as u16 - 1;
        assert!(PortSpec::Range(lo, hi).validate().is_ok());
        assert!(PortSpec::Range(lo, hi + 1).validate().is_err());
    }

    #[test]
    fn portspec_single_is_integer_range_is_string_in_toml() {
        // A single port stays a bare integer; a range becomes a string. Both
        // survive a save→load cycle.
        let toml = r#"
[system]
hostname = "fw"
[[interface]]
name = "wan0"
zone = "wan"
[[interface]]
name = "lan0"
zone = "lan"
address = "10.0.0.1/24"
[[rule]]
name = "https"
from = "wan"
to = "lan"
action = "accept"
proto = "tcp"
port = 443
[[rule]]
name = "range"
from = "wan"
to = "lan"
action = "accept"
proto = "tcp"
port = "8000-8100"
"#;
        let a = Appliance::from_toml(toml).expect("range config parses");
        assert_eq!(a.rules[0].port, vec![PortSpec::Single(443)]);
        assert_eq!(a.rules[1].port, vec![PortSpec::Range(8000, 8100)]);
        let out = a.to_toml().unwrap();
        assert!(out.contains("port = 443"), "single stays integer:\n{out}");
        assert!(
            out.contains("port = \"8000-8100\""),
            "range stays string:\n{out}"
        );
        // Re-parse the saved form unchanged.
        let b = Appliance::from_toml(&out).unwrap();
        assert_eq!(b.rules[1].port, vec![PortSpec::Range(8000, 8100)]);
    }

    #[test]
    fn a_refused_broad_drop_names_only_what_works_in_its_direction() {
        let refusal = |direction: &str| {
            let toml = format!(
                "[system]\nhostname = \"fw\"\n\
                 [[interface]]\nname = \"dmz0\"\nzone = \"dmz\"\n\
                 [[rule]]\nname = \"closed\"\nfrom = \"dmz\"\naction = \"drop\"\n{direction}"
            );
            format!("{:#}", Appliance::from_toml(&toml).unwrap_err())
        };
        for inbound in ["", "direction = \"in\"\n"] {
            let said = refusal(inbound);
            assert!(
                said.contains("set `firewall zone dmz default-action drop` instead"),
                "{said}"
            );
        }
        let (out, both) = (
            refusal("direction = \"out\"\n"),
            refusal("direction = \"both\"\n"),
        );
        for said in [&out, &both] {
            assert!(said.contains("`proto`"), "{said}");
            assert!(said.contains("the zones that send to dmz"), "{said}");
        }
        // The default of the rule's own zone covers what arrives through it only.
        assert!(!out.contains("zone dmz default-action"), "{out}");
        assert!(
            both.contains("`firewall zone dmz default-action drop`"),
            "{both}"
        );
    }

    #[test]
    fn rejects_oversized_port_range_in_a_rule() {
        let toml = r#"
[system]
hostname = "fw"
[[interface]]
name = "wan0"
zone = "wan"
[[interface]]
name = "lan0"
zone = "lan"
[[rule]]
name = "huge"
from = "wan"
to = "lan"
action = "accept"
proto = "tcp"
port = "1-65535"
"#;
        // The range is far over the cap → validation rejects it.
        assert!(Appliance::from_toml(toml).is_err());
    }

    #[test]
    fn firewall_groups_validate_references_and_exclusivity() {
        let base = |rule: &str| {
            format!(
                r#"
[system]
hostname = "fw"
[firewall.group.address]
mgmt = ["10.0.0.0/24"]
[firewall.group.port]
web = [80, 443]
[[interface]]
name = "wan0"
zone = "wan"
[[interface]]
name = "lan0"
zone = "lan"
[[rule]]
name = "r"
from = "wan"
action = "accept"
proto = "tcp"
{rule}
"#
            )
        };
        // A rule referencing declared groups is accepted.
        assert!(
            Appliance::from_toml(&base("source_group = \"mgmt\"\nport_group = \"web\"")).is_ok()
        );
        // An unknown group is rejected.
        assert!(Appliance::from_toml(&base("port_group = \"nope\"")).is_err());
        assert!(
            Appliance::from_toml(&base("source_group = \"nope\"\nport_group = \"web\"")).is_err()
        );
        // A literal and a group on the same axis is rejected (ambiguous).
        assert!(
            Appliance::from_toml(&base("port = 22\nport_group = \"web\"")).is_err(),
            "port and port-group are mutually exclusive"
        );
        assert!(
            Appliance::from_toml(&base(
                "source = \"10.1.0.0/24\"\nsource_group = \"mgmt\"\nport_group = \"web\""
            ))
            .is_err(),
            "source and source-group are mutually exclusive"
        );
        // A bad address-group member (a hostname, not an IP/CIDR) is rejected.
        let bad = r#"
[system]
hostname = "fw"
[firewall.group.address]
mgmt = ["not-an-ip"]
[[interface]]
name = "wan0"
zone = "wan"
"#;
        assert!(Appliance::from_toml(bad).is_err());
    }

    #[test]
    fn zoneless_addressed_interface_draws_a_warning() {
        let toml = r#"
[system]
hostname = "fw"
[[interface]]
name = "wan0"
zone = "wan"
address = "203.0.113.2/24"
[[interface]]
name = "lan0"
zone = "lan"
address = "10.0.0.1/24"
[[interface]]
name = "mgmt0"
address = "192.168.9.1/24"
[[interface]]
name = "spare0"
[[rule]]
name = "allow-out"
from = "lan"
action = "accept"
"#;
        let a = Appliance::from_toml(toml).expect("valid config");
        let warns = a.warnings();
        // The zoneless but ADDRESSED NIC is flagged as unfirewalled...
        assert!(
            warns
                .iter()
                .any(|w| w.contains("mgmt0") && w.contains("no zone")),
            "expected a zoneless-interface warning for mgmt0, got: {warns:?}"
        );
        // ...while a zoned interface never is, and an address-less NIC (a pure
        // trunk/spare) is not noise-warned.
        assert!(
            !warns
                .iter()
                .any(|w| w.contains("wan0") || w.contains("lan0") || w.contains("spare0")),
            "only the zoneless addressed NIC should warn, got: {warns:?}"
        );
    }

    #[test]
    fn mtu_and_mac_parse_and_validate() {
        let toml = r#"
[system]
hostname = "fw"
[[interface]]
name = "wan0"
zone = "wan"
address = "dhcp"
mtu = 1492
mac = "52:54:00:12:34:56"
"#;
        let a = Appliance::from_toml(toml).expect("mtu/mac config validates");
        assert_eq!(a.interfaces[0].mtu, Some(1492));
        assert_eq!(a.interfaces[0].mac.as_deref(), Some("52:54:00:12:34:56"));
        assert!(Appliance::from_toml(&a.to_toml().unwrap()).is_ok());
        // A silly MTU and a malformed MAC are rejected.
        assert!(validate_mac("52:54:00:12:34").is_err()); // 5 octets
        assert!(validate_mac("zz:54:00:12:34:56").is_err()); // non-hex
        let bad_mtu = r#"
[system]
hostname = "fw"
[[interface]]
name = "wan0"
zone = "wan"
mtu = 42
"#;
        assert!(Appliance::from_toml(bad_mtu).is_err());
    }

    #[test]
    fn static_routes_are_dual_stack() {
        let toml = r#"
[system]
hostname = "fw"
[[interface]]
name = "wan0"
zone = "wan"
address = "10.0.0.1/24"

[[protocols.static]]
prefix = "192.0.2.0/24"
via = "10.0.0.254"

[[protocols.static]]
prefix = "2001:db8:beef::/48"
via = "2001:db8:0::1"
"#;
        let a = Appliance::from_toml(toml).expect("dual-stack static routes validate");
        assert_eq!(a.protocols.statics.len(), 2);
        assert_eq!(a.protocols.statics[1].prefix, "2001:db8:beef::/48");
        // A v4 nexthop for a v6 prefix is rejected (family mismatch).
        let mismatch = r#"
[system]
hostname = "fw"
[[interface]]
name = "wan0"
zone = "wan"
address = "10.0.0.1/24"
[[protocols.static]]
prefix = "2001:db8:beef::/48"
via = "10.0.0.254"
"#;
        assert!(Appliance::from_toml(mismatch).is_err());
    }

    #[test]
    fn dhcpv6_pd_parses_and_validates() {
        let toml = r#"
[system]
hostname = "fw"
[[interface]]
name = "wan0"
zone = "wan"
address = "dhcp"
address6 = "dhcp"
[[interface]]
name = "lan0"
zone = "lan"
address = "10.0.0.1/24"
pd-from = "wan0"
pd-subnet = 1
"#;
        let a = Appliance::from_toml(toml).expect("DHCPv6-PD config parses + validates");
        assert_eq!(a.interfaces[0].address6.as_deref(), Some("dhcp"));
        assert_eq!(a.interfaces[1].pd_from.as_deref(), Some("wan0"));
        assert_eq!(a.interfaces[1].pd_subnet, Some(1));
        let out = a.to_toml().unwrap();
        assert!(out.contains("pd-from = \"wan0\""), "got:\n{out}");
        assert!(Appliance::from_toml(&out).is_ok());
        // pd-from pointing at an undeclared interface is rejected.
        let bad = r#"
[system]
hostname = "fw"
[[interface]]
name = "lan0"
zone = "lan"
address = "10.0.0.1/24"
pd-from = "nope0"
"#;
        assert!(Appliance::from_toml(bad).is_err());
    }

    #[test]
    fn dual_stack_address6_parses_and_validates() {
        let toml = r#"
[system]
hostname = "fw"
[[interface]]
name = "lan0"
zone = "lan"
address = "10.0.0.1/24"
address6 = "2001:db8:1::1/64"
[[interface]]
name = "wan0"
zone = "wan"
address = "dhcp"
address6 = "auto"
"#;
        let a = Appliance::from_toml(toml).expect("dual-stack config parses + validates");
        assert_eq!(
            a.interfaces[0].address6.as_deref(),
            Some("2001:db8:1::1/64")
        );
        assert_eq!(a.interfaces[1].address6.as_deref(), Some("auto"));
        // Round-trips.
        let out = a.to_toml().unwrap();
        assert!(
            out.contains("address6 = \"2001:db8:1::1/64\""),
            "got:\n{out}"
        );
        assert!(Appliance::from_toml(&out).is_ok());
        // An IPv4 CIDR in address6 is rejected (it must be v6 or "auto").
        let bad = r#"
[system]
hostname = "fw"
[[interface]]
name = "lan0"
zone = "lan"
address6 = "10.0.0.1/24"
"#;
        assert!(Appliance::from_toml(bad).is_err());
    }

    #[test]
    fn bridge_and_bond_parse_and_validate() {
        let toml = r#"
[system]
hostname = "fw"
[[interface]]
name = "br0"
type = "bridge"
zone = "lan"
address = "10.0.0.1/24"
member = ["lan1"]
[[interface]]
name = "lan1"
[[interface]]
name = "bond0"
type = "bond"
bond-mode = "802.3ad"
member = ["lan2"]
[[interface]]
name = "lan2"
"#;
        let a = Appliance::from_toml(toml).expect("bridge/bond config parses + validates");
        assert_eq!(a.interfaces[0].if_type, Some(IfaceType::Bridge));
        assert_eq!(a.interfaces[0].members, vec!["lan1".to_string()]);
        assert!(a.interfaces[2].is_bond());
        assert_eq!(a.interfaces[2].bond_mode.as_deref(), Some("802.3ad"));
        assert_eq!(a.interfaces[2].members, vec!["lan2".to_string()]);
        // Round-trips through TOML (type + members survive).
        let out = a.to_toml().unwrap();
        assert!(out.contains("type = \"bridge\""), "got:\n{out}");
        assert!(out.contains("member = [\"lan2\"]"), "got:\n{out}");
        assert!(Appliance::from_toml(&out).is_ok());
    }

    #[test]
    fn pppoe_client_parses_validates_and_round_trips() {
        let toml = r#"
[system]
hostname = "fw"
[[interface]]
name = "eth0"
[[interface]]
name = "ppp0"
type = "pppoe"
parent = "eth0"
zone = "wan"
mtu = 1492
[interface.pppoe]
username = "user@isp.de"
password = "s3cret"
service-name = "internet"
mru = 1492
"#;
        let a = Appliance::from_toml(toml).expect("pppoe config parses + validates");
        let ppp = &a.interfaces[1];
        assert!(ppp.is_pppoe());
        assert!(!ppp.is_virtual_l2(), "pppoe is not an L2 device");
        assert_eq!(ppp.parent.as_deref(), Some("eth0"));
        let p = ppp.pppoe.as_ref().unwrap();
        assert_eq!(p.username, "user@isp.de");
        assert_eq!(p.password, "s3cret");
        assert_eq!(p.service_name.as_deref(), Some("internet"));
        // Round-trips (type + credentials survive TOML).
        let out = a.to_toml().unwrap();
        assert!(out.contains("type = \"pppoe\""), "got:\n{out}");
        assert!(out.contains("username = \"user@isp.de\""), "got:\n{out}");
        assert!(Appliance::from_toml(&out).is_ok());
    }

    #[test]
    fn rejects_pppoe_credential_injection() {
        // A newline in a PPPoE credential injects a fresh pppd options directive
        // (connect, pty, plugin, …) that pppd runs AS ROOT — the credentials must
        // be charset-validated, not merely checked for emptiness.
        let base = |user: &str| {
            format!(
                "[system]\nhostname = \"fw\"\n\
                 [[interface]]\nname = \"eth0\"\n\
                 [[interface]]\nname = \"ppp0\"\ntype = \"pppoe\"\nparent = \"eth0\"\nzone = \"wan\"\n\
                 [interface.pppoe]\nusername = {user}\npassword = \"s3cret\"\n"
            )
        };
        // A clean username validates; a newline- or quote-bearing one is rejected.
        assert!(Appliance::from_toml(&base("\"user@isp.de\"")).is_ok());
        assert!(Appliance::from_toml(&base("\"user\\nconnect /bin/sh\"")).is_err());
        assert!(Appliance::from_toml(&base("\"user\\\"evil\"")).is_err());
    }

    #[test]
    fn rejects_snmp_community_and_listen_injection() {
        // A newline in the community injects an `rwcommunity` directive into
        // snmpd.conf (read-only agent → read-write); the listen spec is likewise
        // rendered verbatim. Both must be charset-validated.
        let cfg = |line: &str| format!("[system]\nhostname = \"fw\"\n[services.snmp]\n{line}\n");
        assert!(Appliance::from_toml(&cfg("community = \"public\"")).is_ok());
        assert!(Appliance::from_toml(&cfg("community = \"public\\nrwcommunity secret\"")).is_err());
        assert!(
            Appliance::from_toml(&cfg(
                "community = \"public\"\nlisten = \"udp:161\\nrwcommunity x\""
            ))
            .is_err()
        );
    }

    /// A setting the schema does not have is refused, not ignored.
    ///
    /// Ninety-five of the config structs already said `deny_unknown_fields`;
    /// the twelve that did not were the ones an operator writes by hand most —
    /// the document root, `[system]`, `[[interface]]`, `[[rule]]`,
    /// `[interface.dhcp-server]`. A key those did not know was dropped in
    /// silence and `sentinel config check` still answered "is valid", so a rule
    /// written `prot = "tcp"` matched every protocol, and a DHCP pool written
    /// `range-start` was no pool at all. Both of those were live in this
    /// repository's own test fixtures — which is what the silence costs: the
    /// tests had drifted off the schema and still passed.
    ///
    /// Each case pairs the typo with the spelling that works, so the test
    /// cannot pass merely because the whole document became invalid.
    #[test]
    fn a_misspelled_setting_in_the_config_file_is_refused_not_ignored() {
        let doc = |extra: &str| {
            format!(
                "[system]\nhostname = \"fw\"\n\
                 [[interface]]\nname = \"eth0\"\nzone = \"lan\"\naddress = \"10.0.0.1/24\"\n\
                 [zone.lan]\ndefault_action = \"accept\"\n{extra}\n"
            )
        };
        let cases: [(&str, &str); 5] = [
            // The document root.
            ("[firewal]\nstateful = true", "[firewall]\nstateful = true"),
            // `[system]`, one letter out.
            (
                "[system.consle]\ndevice = \"ttyS0\"",
                "[system.console]\ndevice = \"ttyS0\"",
            ),
            // A firewall rule: the field that says which protocol it matches.
            (
                "[[rule]]\nname = \"r\"\nfrom = \"lan\"\naction = \"drop\"\nprot = \"tcp\"\nport = \"22\"",
                "[[rule]]\nname = \"r\"\nfrom = \"lan\"\naction = \"drop\"\nproto = \"tcp\"\nport = \"22\"",
            ),
            // A DHCP pool, spelled the way another appliance spells it.
            (
                "[[interface]]\nname = \"eth1\"\nzone = \"lan\"\naddress = \"10.1.0.1/24\"\n\
                 [interface.dhcp-server]\nrange-start = \"10.1.0.100\"",
                "[[interface]]\nname = \"eth1\"\nzone = \"lan\"\naddress = \"10.1.0.1/24\"\n\
                 [interface.dhcp-server]\npool-offset = 100",
            ),
            // A bridge's ports, in the plural that reads more naturally.
            (
                "[[interface]]\nname = \"eth1\"\n[[interface]]\nname = \"br0\"\n\
                 type = \"bridge\"\nmembers = [\"eth1\"]",
                "[[interface]]\nname = \"eth1\"\n[[interface]]\nname = \"br0\"\n\
                 type = \"bridge\"\nmember = [\"eth1\"]",
            ),
        ];
        for (bad, good) in cases {
            let ok = Appliance::from_toml(&doc(good));
            assert!(ok.is_ok(), "the correct spelling must parse: {ok:?}");
            let err = match Appliance::from_toml(&doc(bad)) {
                Ok(_) => panic!("a key the schema does not have was accepted:\n{}", doc(bad)),
                Err(e) => format!("{e:#}"),
            };
            assert!(
                err.contains("unknown field"),
                "the refusal should name the key: {err}"
            );
        }
    }

    /// A saved config carrying a key this version does not know still comes up
    /// at boot, with the rest of it applied and a warning about the key.
    ///
    /// This is the rollback case: an A/B downgrade lands on an older image whose
    /// schema is missing a field the newer image wrote. The strict path (above)
    /// refuses it — right for `config check`, wrong for boot, where the choice
    /// is between "come up and warn" and "come up blank". A field that does not
    /// PARSE, or a value that does not VALIDATE, must still fail even here; only
    /// an unrecognised *key* is tolerated.
    /// A saved configuration that was valid before DP-14's refusal must
    /// still boot (release audit P0 class: a new refusal must not brick a box
    /// on its own saved config). The boot load neutralises the rule, says so,
    /// and boots with the effect it had; the strict path still refuses it.
    #[test]
    fn a_saved_broad_accept_refused_by_dp14_still_boots_and_says_why() {
        let text = r#"
[system]
hostname = "fw"
[[interface]]
name = "eth0"
zone = "wan"
address = "198.51.100.2/24"
[[interface]]
name = "eth1"
zone = "lan"
address = "192.168.50.1/24"
[zone.wan]
default_action = "drop"
[[rule]]
name = "admin-only"
from = "lan"
source = "192.168.50.5"
action = "accept"
[[rule]]
name = "wan-open"
from = "wan"
action = "accept"
"#;
        assert!(
            Appliance::from_toml(text).is_err(),
            "the strict path refuses it"
        );
        let path =
            std::env::temp_dir().join(format!("sentinel-dp14-boot-{}.toml", std::process::id()));
        std::fs::write(&path, text).unwrap();
        let booted = Appliance::load_lenient(&path);
        let _ = std::fs::remove_file(&path);
        let booted = booted.expect("a pre-update saved config must still boot");
        // The qualified accept keeps the effect it had (lan opens), minus the
        // qualifier the data plane never honoured; the inert one is gone.
        let admin = booted
            .rules
            .iter()
            .find(|r| r.name == "admin-only")
            .unwrap();
        assert!(admin.source.is_none());
        assert!(booted.rules.iter().all(|r| r.name != "wan-open"));
        let cfg = crate::compile::compile(&booted);
        let lan = cfg.policies.iter().find(|p| p.name == "lan").unwrap();
        assert_eq!(
            lan.default_action, "pass",
            "the zone stays as open as it booted before"
        );
        // …and each change is announced.
        let mut raw: Appliance = toml::from_str(text).unwrap();
        let said = raw.neutralise_for_boot().join("\n");
        assert!(
            said.contains("admin-only") && said.contains("wan-open"),
            "{said}"
        );
    }

    #[test]
    fn a_saved_config_with_a_key_from_a_newer_version_still_loads_leniently() {
        // A valid document plus one key no schema of this version has, at the
        // document root and inside a nested table, so both traversal cases are
        // covered.
        let text = "[system]\nhostname = \"fw\"\n\
                    quantum_entangler = true\n\
                    [[interface]]\nname = \"eth0\"\nzone = \"lan\"\naddress = \"10.0.0.1/24\"\n\
                    [zone.lan]\ndefault_action = \"accept\"\nwarp_factor = 9\n";

        // Strict refuses it.
        assert!(
            Appliance::from_toml(text).is_err(),
            "the strict path must still reject an unknown key"
        );

        // Lenient accepts it, and what it kept is the known configuration.
        let a = Appliance::parse_toml(text, UnknownKeys::Warn)
            .expect("the lenient path dropped a valid config over an unknown key");
        assert_eq!(a.system.hostname, "fw");
        assert_eq!(a.interfaces.len(), 1);
        assert_eq!(a.interfaces[0].name, "eth0");
        assert!(a.zones.contains_key("lan"));

        // But leniency is only about unknown *keys*: a value that cannot parse
        // still fails, or the boot path would apply a config it misread.
        let bad_value = "[system]\nhostname = \"fw\"\n\
                         [[interface]]\nname = \"eth0\"\nzone = \"lan\"\naddress = \"not-an-ip\"\n";
        assert!(
            Appliance::parse_toml(bad_value, UnknownKeys::Warn).is_err(),
            "lenient must not swallow a value that does not parse or validate"
        );
    }

    /// A PPPoE subscriber cannot exist without a password.
    ///
    /// The CLI creates the account from whichever field is set first, so
    /// `set services pppoe-server user alice address 10.0.0.5` used to make a
    /// subscriber whose password was the empty string — and that went into
    /// `chap-secrets` as a row that authenticates on an empty secret. Anybody
    /// who knows the login is that subscriber. The delete path had refused to
    /// remove a password for exactly this reason since the feature landed; the
    /// create path had never been asked.
    #[test]
    fn a_pppoe_subscriber_without_a_password_is_refused() {
        let with = |password: &str| {
            format!(
                r#"
[system]
hostname = "fw"
[[interface]]
name = "eth0"
zone = "lan"
address = "10.0.0.1/24"
[services.pppoe-server]
interface = "eth0"
local-address = "10.9.0.1"
pool-start = "10.9.0.10"
max-sessions = 32
[[services.pppoe-server.user]]
name = "alice"
password = "{password}"
address = "10.9.0.5"
"#
            )
        };
        let good = Appliance::from_toml(&with("s3cret"));
        assert!(
            good.is_ok(),
            "a subscriber with a password is fine: {good:?}"
        );

        let err = Appliance::from_toml(&with(""))
            .expect_err("a subscriber with an empty password must be refused")
            .to_string();
        assert!(
            err.contains("pppoe-server") && err.contains("alice"),
            "the refusal has to name the subscriber: {err}"
        );
    }

    #[test]
    fn pppoe_rejects_bad_configs() {
        // type=pppoe without credentials is rejected.
        let no_creds = r#"
[system]
hostname = "fw"
[[interface]]
name = "eth0"
[[interface]]
name = "ppp0"
type = "pppoe"
parent = "eth0"
"#;
        assert!(Appliance::from_toml(no_creds).is_err());
        // A pppoe parent that isn't a declared interface is rejected.
        let bad_parent = r#"
[system]
hostname = "fw"
[[interface]]
name = "ppp0"
type = "pppoe"
parent = "eth9"
[interface.pppoe]
username = "u"
password = "p"
"#;
        assert!(Appliance::from_toml(bad_parent).is_err());
        // A non-`ppp*` name for a pppoe interface is rejected.
        let bad_name = r#"
[system]
hostname = "fw"
[[interface]]
name = "eth0"
[[interface]]
name = "wan0"
type = "pppoe"
parent = "eth0"
[interface.pppoe]
username = "u"
password = "p"
"#;
        assert!(Appliance::from_toml(bad_name).is_err());
        // A static address on a pppoe interface (its address comes from the peer)
        // is rejected.
        let with_addr = r#"
[system]
hostname = "fw"
[[interface]]
name = "eth0"
[[interface]]
name = "ppp0"
type = "pppoe"
parent = "eth0"
address = "10.0.0.1/24"
[interface.pppoe]
username = "u"
password = "p"
"#;
        assert!(Appliance::from_toml(with_addr).is_err());
        // `pppoe` credentials without type=pppoe are rejected.
        let creds_no_type = r#"
[system]
hostname = "fw"
[[interface]]
name = "eth0"
[interface.pppoe]
username = "u"
password = "p"
"#;
        assert!(Appliance::from_toml(creds_no_type).is_err());
    }

    #[test]
    fn qos_parses_validates_and_round_trips() {
        let toml = r#"
[system]
hostname = "fw"
[[interface]]
name = "eth0"
address = "10.0.0.1/24"
[interface.qos]
discipline = "cake"
bandwidth = "100mbit"
rtt = "internet"
nat = true
ack-filter = true
diffserv = "diffserv4"
"#;
        let a = Appliance::from_toml(toml).expect("cake qos parses + validates");
        let q = a.interfaces[0].qos.as_ref().unwrap();
        assert!(q.is_cake());
        assert_eq!(q.bandwidth.as_deref(), Some("100mbit"));
        assert_eq!(q.diffserv.as_deref(), Some("diffserv4"));
        assert!(q.nat && q.ack_filter);
        // Round-trips: the sub-table survives serialize→parse.
        let out = a.to_toml().unwrap();
        assert!(out.contains("[interface.qos]"), "got:\n{out}");
        assert!(out.contains("discipline = \"cake\""), "got:\n{out}");
        let a2 = Appliance::from_toml(&out).expect("qos re-parses");
        assert_eq!(
            a2.interfaces[0].qos.as_ref().unwrap().bandwidth.as_deref(),
            Some("100mbit")
        );

        // fq_codel with its own knobs.
        let fq = r#"
[system]
hostname = "fw"
[[interface]]
name = "eth0"
address = "10.0.0.1/24"
[interface.qos]
discipline = "fq_codel"
target = "5ms"
interval = "100ms"
limit = 1200
"#;
        let a = Appliance::from_toml(fq).expect("fq_codel qos parses");
        let q = a.interfaces[0].qos.as_ref().unwrap();
        assert!(!q.is_cake());
        assert_eq!(q.target.as_deref(), Some("5ms"));
        assert_eq!(q.limit, Some(1200));
    }

    #[test]
    fn qos_rejects_bad_and_cross_discipline_configs() {
        let base = |block: &str| {
            format!(
                "[system]\nhostname = \"fw\"\n[[interface]]\nname = \"eth0\"\naddress = \"10.0.0.1/24\"\n[interface.qos]\n{block}"
            )
        };
        // fq_codel knobs on a cake qdisc are rejected.
        assert!(Appliance::from_toml(&base("discipline = \"cake\"\ntarget = \"5ms\"\n")).is_err());
        // cake knobs on an fq_codel qdisc are rejected (fq_codel doesn't shape).
        assert!(
            Appliance::from_toml(&base(
                "discipline = \"fq_codel\"\nbandwidth = \"100mbit\"\n"
            ))
            .is_err()
        );
        // A malformed tc rate is rejected.
        assert!(
            Appliance::from_toml(&base(
                "discipline = \"cake\"\nbandwidth = \"100furlongs\"\n"
            ))
            .is_err()
        );
        // A malformed tc time is rejected.
        assert!(
            Appliance::from_toml(&base("discipline = \"fq_codel\"\ntarget = \"soon\"\n")).is_err()
        );
        // An unknown diffserv mode is rejected.
        assert!(
            Appliance::from_toml(&base("discipline = \"cake\"\ndiffserv = \"diffserv5\"\n"))
                .is_err()
        );
        // Direct validator checks.
        assert!(validate_tc_rate("100mbit").is_ok());
        assert!(validate_tc_rate("unlimited").is_ok());
        assert!(validate_tc_rate("20gbit").is_ok());
        assert!(validate_tc_rate("100furlongs").is_err());
        assert!(validate_tc_time("5ms").is_ok());
        assert!(validate_tc_time("1s").is_ok());
        assert!(validate_tc_time("nope").is_err());
    }

    #[test]
    fn bridge_bond_reject_bad_master_mode_and_combos() {
        // `member` on a non-device interface is rejected.
        let member_on_plain = r#"
[system]
hostname = "fw"
[[interface]]
name = "eth0"
zone = "lan"
member = ["eth1"]
[[interface]]
name = "eth1"
"#;
        assert!(Appliance::from_toml(member_on_plain).is_err());
        // A member that is not a declared interface is rejected.
        let unknown_member = r#"
[system]
hostname = "fw"
[[interface]]
name = "br0"
type = "bridge"
member = ["ghost"]
"#;
        assert!(Appliance::from_toml(unknown_member).is_err());
        // A member enslaved to two devices is rejected.
        let double_member = r#"
[system]
hostname = "fw"
[[interface]]
name = "br0"
type = "bridge"
member = ["eth1"]
[[interface]]
name = "bond0"
type = "bond"
member = ["eth1"]
[[interface]]
name = "eth1"
"#;
        assert!(Appliance::from_toml(double_member).is_err());
        // A member that is itself a bridge/bond is rejected (no nesting).
        let nested_member = r#"
[system]
hostname = "fw"
[[interface]]
name = "br0"
type = "bridge"
member = ["bond0"]
[[interface]]
name = "bond0"
type = "bond"
"#;
        assert!(Appliance::from_toml(nested_member).is_err());
        // bond-mode on a bridge is rejected.
        let mode_on_bridge = r#"
[system]
hostname = "fw"
[[interface]]
name = "br0"
type = "bridge"
bond-mode = "active-backup"
"#;
        assert!(Appliance::from_toml(mode_on_bridge).is_err());
        // an unknown bonding mode is rejected.
        let bad_mode = r#"
[system]
hostname = "fw"
[[interface]]
name = "bond0"
type = "bond"
bond-mode = "round-robin"
"#;
        assert!(Appliance::from_toml(bad_mode).is_err());
    }

    #[test]
    fn wireguard_moves_under_vpn() {
        let key = "OK+2ftLGli1Dle9tRWx5Bj0eLc0X7KcInScVBpg+3lc=";
        let toml = format!(
            r#"
[system]
hostname = "fw"
[[interface]]
name = "wg0"
type = "wireguard"
zone = "vpn"
address = "10.9.0.1/24"
[[vpn.wireguard]]
name = "wg0"
private-key = "{key}"
listen-port = 51820
[[vpn.wireguard.peer]]
public-key = "{key}"
allowed-ips = ["10.9.0.2/32"]
endpoint = "203.0.113.9:51820"
persistent-keepalive = 25
"#
        );
        let a = Appliance::from_toml(&toml).expect("wireguard config parses + validates");
        assert!(a.interfaces[0].is_wireguard());
        assert_eq!(a.vpn.wireguard.len(), 1);
        assert_eq!(a.vpn.wireguard[0].name, "wg0");
        assert_eq!(a.vpn.wireguard[0].peers.len(), 1);
        // Round-trips.
        let out = a.to_toml().unwrap();
        assert!(out.contains("type = \"wireguard\""), "got:\n{out}");
        assert!(out.contains("[[vpn.wireguard]]"), "got:\n{out}");
        assert!(Appliance::from_toml(&out).is_ok());
    }

    #[test]
    fn wireguard_iface_without_tunnel_is_rejected() {
        let toml = r#"
[system]
hostname = "fw"
[[interface]]
name = "wg0"
type = "wireguard"
address = "10.9.0.1/24"
"#;
        // A type=wireguard interface with no [[vpn.wireguard]] entry is an error.
        assert!(Appliance::from_toml(toml).is_err());
    }

    #[test]
    fn wireguard_tunnel_without_iface_is_rejected() {
        let key = "OK+2ftLGli1Dle9tRWx5Bj0eLc0X7KcInScVBpg+3lc=";
        let toml = format!(
            r#"
[system]
hostname = "fw"
[[vpn.wireguard]]
name = "wg0"
private-key = "{key}"
"#
        );
        // A tunnel that names no declared wireguard interface is an error.
        assert!(Appliance::from_toml(&toml).is_err());
    }

    #[test]
    fn one_hw_id_bound_to_two_interfaces_is_refused() {
        let toml = |second: &str| {
            format!(
                "[system]\nhostname = \"fw\"\n[[interface]]\nname = \"eth0\"\nhw-id = \"52:54:00:10:00:02\"\n\
                 [[interface]]\nname = \"eth1\"\nhw-id = \"{second}\"\n"
            )
        };
        let error = Appliance::from_toml(&toml("52:54:00:10:00:02")).unwrap_err();
        assert!(format!("{error:#}").contains("same hw-id"), "{error:#}");
        // MACs compare without regard to case.
        assert!(Appliance::from_toml(&toml("52:54:00:10:00:02".to_uppercase().as_str())).is_err());
        assert!(Appliance::from_toml(&toml("52:54:00:10:00:03")).is_ok());
    }

    #[test]
    fn zoned_nic_without_hw_id_draws_an_identity_warning_only_in_check() {
        let a = Appliance::from_toml(
            r#"
            [system]
            hostname = "fw"
            [[interface]]
            name = "enp3s0"
            zone = "wan"
            address = "dhcp"
            [[interface]]
            name = "enp4s0"
            zone = "lan"
            hw-id = "52:54:00:10:00:02"
            address = "10.0.0.1/24"
            [[interface]]
            name = "enp5s0"
            [[interface]]
            name = "enp4s0.20"
            zone = "lan"
            address = "10.0.20.1/24"
        "#,
        )
        .unwrap();
        let warnings = a.interface_identity_warnings();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("\"enp3s0\"") && warnings[0].contains("hw-id"));
        assert!(
            !a.warnings().iter().any(|w| w.contains("kernel name only")),
            "commit-time warnings must not carry the check-only advisory"
        );
    }

    #[test]
    fn vlan_parent_and_id_inferred_from_name() {
        let toml = r#"
[system]
hostname = "fw"
[[interface]]
name = "eth0"
zone = "lan"
address = "10.0.0.1/24"
[[interface]]
name = "eth0.20"
zone = "iot"
address = "10.0.20.1/24"
"#;
        let a = Appliance::from_toml(toml).expect("vlan inference parses + validates");
        assert_eq!(a.interfaces[1].parent.as_deref(), Some("eth0"));
        assert_eq!(a.interfaces[1].vlan, Some(20));
        // A name/value mismatch is rejected.
        let mismatch = r#"
[system]
hostname = "fw"
[[interface]]
name = "eth0"
zone = "lan"
address = "10.0.0.1/24"
[[interface]]
name = "eth0.20"
parent = "eth0"
vlan = 30
zone = "iot"
address = "10.0.20.1/24"
"#;
        assert!(Appliance::from_toml(mismatch).is_err());
    }

    #[test]
    fn vlan_aware_bridge_ports_parse_and_validate() {
        let toml = r#"
[system]
hostname = "fw"
[[interface]]
name = "br0"
type = "bridge"
vlan-aware = true
zone = "lan"
address = "10.0.0.1/24"
member = ["lan1"]
[[interface]]
name = "lan1"
vlan-tagged = [10, 20]
vlan-untagged = 1
"#;
        let a = Appliance::from_toml(toml).expect("vlan-aware bridge parses + validates");
        assert_eq!(a.interfaces[0].vlan_aware, Some(true));
        assert_eq!(a.interfaces[1].vlan_tagged, vec![10u16, 20u16]);
        assert_eq!(a.interfaces[1].vlan_untagged, Some(1));
        assert!(Appliance::from_toml(&a.to_toml().unwrap()).is_ok());
        // vlan-aware on a non-bridge is rejected.
        let aware_on_bond = r#"
[system]
hostname = "fw"
[[interface]]
name = "bond0"
type = "bond"
vlan-aware = true
"#;
        assert!(Appliance::from_toml(aware_on_bond).is_err());
        // vlan-tagged on a port that isn't a member of a vlan-aware bridge.
        let orphan_tagged = r#"
[system]
hostname = "fw"
[[interface]]
name = "eth0"
zone = "lan"
vlan-tagged = [10]
"#;
        assert!(Appliance::from_toml(orphan_tagged).is_err());
    }

    #[test]
    fn tunnel_parses_validates_and_round_trips() {
        // A well-formed keyed GRE tunnel parses, validates and survives a
        // TOML round-trip (endpoints, key, ttl, zone + inner address preserved).
        let toml = r#"
[system]
hostname = "fw"
[[interface]]
name = "tun0"
type = "gre"
zone = "vpn"
address = "172.16.0.1/30"
local = "10.0.0.1"
remote = "10.0.0.2"
key = 42
ttl = 64
"#;
        let a = Appliance::from_toml(toml).expect("gre tunnel parses + validates");
        let gre = a.interfaces.iter().find(|i| i.name == "tun0").unwrap();
        assert_eq!(gre.if_type, Some(IfaceType::Gre));
        assert_eq!(gre.local.as_deref(), Some("10.0.0.1"));
        assert_eq!(gre.remote.as_deref(), Some("10.0.0.2"));
        assert_eq!(gre.tunnel_key, Some(42));
        assert_eq!(gre.ttl, Some(64));
        let out = a.to_toml().expect("serialises");
        Appliance::from_toml(&out).expect("re-parses");
    }

    #[test]
    fn tunnel_rejects_bad_combos() {
        // A tunnel without endpoints is rejected.
        let no_endpoints = r#"
[system]
hostname = "fw"
[[interface]]
name = "tun0"
type = "gre"
"#;
        assert!(Appliance::from_toml(no_endpoints).is_err());
        // Mismatched endpoint families (v4 local, v6 remote) are rejected.
        let mixed = r#"
[system]
hostname = "fw"
[[interface]]
name = "tun0"
type = "gre"
local = "10.0.0.1"
remote = "2001:db8::2"
"#;
        assert!(Appliance::from_toml(mixed).is_err());
        // A key on an IPIP tunnel (which carries none) is rejected.
        let ipip_key = r#"
[system]
hostname = "fw"
[[interface]]
name = "ipip0"
type = "ipip"
local = "10.0.0.1"
remote = "10.0.0.2"
key = 7
"#;
        assert!(Appliance::from_toml(ipip_key).is_err());
        // local/remote without a tunnel `type` is rejected.
        let orphan = r#"
[system]
hostname = "fw"
[[interface]]
name = "eth0"
local = "10.0.0.1"
remote = "10.0.0.2"
"#;
        assert!(Appliance::from_toml(orphan).is_err());
        // A tunnel named after the kernel's fallback device (`gre0`) is rejected:
        // it would collide with the module's auto-created catch-all and black-hole.
        let fallback_name = r#"
[system]
hostname = "fw"
[[interface]]
name = "gre0"
type = "gre"
local = "10.0.0.1"
remote = "10.0.0.2"
"#;
        assert!(Appliance::from_toml(fallback_name).is_err());
    }

    #[test]
    fn dns_forwarder_parses_validates_and_round_trips() {
        let toml = r#"
[system]
hostname = "fw"
[[interface]]
name = "lan0"
zone = "lan"
address = "10.0.0.1/24"

[services.dns]
upstream = ["9.9.9.9", "2620:fe::fe"]
serve-on = ["lan0"]
dnssec = "no"
"#;
        let a = Appliance::from_toml(toml).expect("dns config parses + validates");
        assert_eq!(a.services.dns.upstream, vec!["9.9.9.9", "2620:fe::fe"]);
        assert_eq!(a.services.dns.serve_on, vec!["lan0"]);
        let out = a.to_toml().unwrap();
        assert!(out.contains("[services.dns]"), "got:\n{out}");
        let b = Appliance::from_toml(&out).expect("re-parses");
        assert_eq!(b.services.dns.upstream.len(), 2);
    }

    #[test]
    fn ntp_server_parses_validates_and_round_trips() {
        let toml = r#"
[system]
hostname = "fw"
[[interface]]
name = "lan0"
zone = "lan"
address = "10.0.0.1/24"

[services.ntp]
upstream = ["pool.ntp.org", "10.0.0.99"]
serve-on = ["lan0"]
"#;
        let a = Appliance::from_toml(toml).expect("ntp config parses + validates");
        assert_eq!(a.services.ntp.upstream, vec!["pool.ntp.org", "10.0.0.99"]);
        assert_eq!(a.services.ntp.serve_on, vec!["lan0"]);
        let out = a.to_toml().unwrap();
        assert!(out.contains("[services.ntp]"), "got:\n{out}");
        assert!(Appliance::from_toml(&out).is_ok());
        // serve-on an interface without a static address is rejected.
        let bad = r#"
[system]
hostname = "fw"
[[interface]]
name = "wan0"
zone = "wan"
address = "dhcp"
[services.ntp]
serve-on = ["wan0"]
"#;
        assert!(Appliance::from_toml(bad).is_err());
    }

    /// A refused webhook is named by scheme and host only. The rest of an
    /// incoming-webhook URL is its bearer token, which every configuration read
    /// redacts for accounts; the commit error must not hand it out instead.
    #[test]
    fn a_refused_webhook_is_named_without_its_token() {
        let base = "[system]\nhostname = \"fw\"\n[services.alerts]\n";
        let token = "zq-hook-token";
        for (hooks, expected) in [
            (
                format!(
                    "webhook = [\"https://u:p@hooks.example.test/s/{token}\", \"https://u:p@hooks.example.test/s/{token}\"]"
                ),
                "duplicate webhook https://hooks.example.test",
            ),
            (
                format!("webhook = [\"ftp://hooks.example.test/s/{token}?k={token}\"]"),
                "webhook ftp://hooks.example.test: must be an http(s) URL",
            ),
        ] {
            let err = Appliance::from_toml(&format!("{base}{hooks}\n"))
                .expect_err("refused")
                .to_string();
            assert!(err.contains(expected), "{err}");
            assert!(!err.contains(token) && !err.contains("u:p"), "{err}");
        }
    }

    #[test]
    fn box_services_parse_validate_and_round_trip() {
        let toml = r#"
[system]
hostname = "fw"
[[interface]]
name = "lan0"
zone = "lan"
address = "10.0.0.1/24"
[[interface]]
name = "iot0"
zone = "iot"
address = "10.0.7.1/24"

[services.lldp]
enable = true
interface = ["lan0", "iot0"]

[services.snmp]
community = "public"
location = "rack 4"
contact = "noc@example"
allow = ["10.0.0.0/24", "fd00::/64"]

[services.mdns]
interface = ["lan0", "iot0"]

[services.dyndns]
provider = "cloudflare"
hostname = "fw.example.com"
login = "user@example"
password = "secret-token"
interface = "lan0"

[services.dhcp-relay]
interface = ["iot0"]
server = ["10.0.0.99"]
"#;
        let a = Appliance::from_toml(toml).expect("box services parse + validate");
        assert!(a.services.lldp.enable);
        assert_eq!(a.services.lldp.interface, vec!["lan0", "iot0"]);
        assert_eq!(a.services.snmp.community.as_deref(), Some("public"));
        assert_eq!(a.services.snmp.allow.len(), 2);
        assert_eq!(a.services.mdns.interface, vec!["lan0", "iot0"]);
        assert_eq!(
            a.services.dyndns.hostname.as_deref(),
            Some("fw.example.com")
        );
        assert_eq!(a.services.dhcp_relay.server, vec!["10.0.0.99"]);
        let out = a.to_toml().unwrap();
        for section in [
            "[services.lldp]",
            "[services.snmp]",
            "[services.mdns]",
            "[services.dyndns]",
            "[services.dhcp-relay]",
        ] {
            assert!(out.contains(section), "missing {section}:\n{out}");
        }
        let b = Appliance::from_toml(&out).expect("re-parses");
        assert_eq!(b.services.dhcp_relay.interface, vec!["iot0"]);
    }

    #[test]
    fn dhcp_relay_v6_parses_validates_and_round_trips() {
        let base = |relay: &str| {
            format!(
                r#"
[system]
hostname = "fw"
[[interface]]
name = "lan0"
zone = "lan"
address = "10.0.0.1/24"
address6 = "2001:db8:1::1/64"
[services.dhcp-relay]
interface = ["lan0"]
{relay}
"#
            )
        };
        // A v6-only relay (server6, no v4 server) validates and round-trips.
        let a = Appliance::from_toml(&base("server6 = [\"2001:db8:99::1\", \"ff05::1:3\"]"))
            .expect("v6 relay parses + validates");
        assert_eq!(
            a.services.dhcp_relay.server6,
            vec!["2001:db8:99::1", "ff05::1:3"]
        );
        assert!(a.services.dhcp_relay.server.is_empty());
        let round = Appliance::from_toml(&a.to_toml().unwrap()).unwrap();
        assert_eq!(
            round.services.dhcp_relay.server6,
            a.services.dhcp_relay.server6
        );

        // Dual-stack (server + server6) also validates.
        assert!(
            Appliance::from_toml(&base(
                "server = [\"10.0.0.99\"]\nserver6 = [\"2001:db8:99::1\"]"
            ))
            .is_ok()
        );

        // Bad: server6 that is not an IPv6.
        assert!(Appliance::from_toml(&base("server6 = [\"not-a-v6\"]")).is_err());

        // Bad: relaying v6 on an interface without a static `address6`.
        let no_v6 = r#"
[system]
hostname = "fw"
[[interface]]
name = "lan0"
zone = "lan"
address = "10.0.0.1/24"
[services.dhcp-relay]
interface = ["lan0"]
server6 = ["2001:db8:99::1"]
"#;
        assert!(Appliance::from_toml(no_v6).is_err());
    }

    #[test]
    fn box_services_reject_invalid_config() {
        // SNMP allow that is not an IP/CIDR is rejected.
        let bad_snmp = r#"
[system]
hostname = "fw"
[services.snmp]
community = "public"
allow = ["not-a-cidr"]
"#;
        assert!(Appliance::from_toml(bad_snmp).is_err());

        // A DHCP relay on the same interface as a DHCP server is rejected.
        let both = r#"
[system]
hostname = "fw"
[[interface]]
name = "lan0"
zone = "lan"
address = "10.0.0.1/24"
[interface.dhcp-server]
pool-offset = 100
pool-size = 100
[services.dhcp-relay]
interface = ["lan0"]
server = ["10.0.99.1"]
"#;
        assert!(Appliance::from_toml(both).is_err());

        // An mDNS reflector with a single interface is rejected.
        let one_iface = r#"
[system]
hostname = "fw"
[[interface]]
name = "lan0"
zone = "lan"
address = "10.0.0.1/24"
[services.mdns]
interface = ["lan0"]
"#;
        assert!(Appliance::from_toml(one_iface).is_err());

        // A dyndns client without a hostname is rejected.
        let no_host = r#"
[system]
hostname = "fw"
[services.dyndns]
provider = "dyndns2"
login = "user"
"#;
        assert!(Appliance::from_toml(no_host).is_err());
    }

    #[test]
    fn dns_forwarder_rejects_bad_upstream_and_serve_on() {
        // serve-on an interface with no static address is rejected.
        let no_addr = r#"
[system]
hostname = "fw"
[[interface]]
name = "wan0"
zone = "wan"
address = "dhcp"
[services.dns]
serve-on = ["wan0"]
"#;
        assert!(Appliance::from_toml(no_addr).is_err());
        // A non-IP upstream is rejected.
        let bad_up = r#"
[system]
hostname = "fw"
[[interface]]
name = "lan0"
zone = "lan"
address = "10.0.0.1/24"
[services.dns]
upstream = ["not-an-ip"]
serve-on = ["lan0"]
"#;
        assert!(Appliance::from_toml(bad_up).is_err());
    }

    #[test]
    fn router_advert_parses_and_round_trips() {
        let toml = r#"
[system]
hostname = "fw"
[[interface]]
name = "lan0"
zone = "lan"
address = "10.0.0.1/24"

[interface.router-advert]
prefixes = ["2001:db8:1::/64"]
dns = ["2001:db8:1::1"]
other-config = true
router-lifetime = 1800
"#;
        let a = Appliance::from_toml(toml).expect("RA config parses + validates");
        let ra = a.interfaces[0].router_advert.as_ref().expect("has RA");
        assert_eq!(ra.prefixes, vec!["2001:db8:1::/64"]);
        assert_eq!(ra.dns, vec!["2001:db8:1::1"]);
        assert!(ra.other_config && !ra.managed);
        assert_eq!(ra.router_lifetime, Some(1800));
        // Survives a save → load cycle.
        let out = a.to_toml().unwrap();
        assert!(out.contains("[interface.router-advert]"), "got:\n{out}");
        let b = Appliance::from_toml(&out).expect("re-parses");
        assert_eq!(
            b.interfaces[0]
                .router_advert
                .as_ref()
                .unwrap()
                .prefixes
                .len(),
            1
        );
    }

    #[test]
    fn dhcp6_pool_parses_validates_and_round_trips() {
        let toml = r#"
[system]
hostname = "fw"
[[interface]]
name = "lan0"
zone = "lan"
address = "10.0.0.1/24"

[interface.router-advert]
prefixes = ["2001:db8:1::/64"]
dhcp6-pool = { start = "2001:db8:1::100", end = "2001:db8:1::1ff", lease-time = 43200 }
"#;
        let a = Appliance::from_toml(toml).expect("dhcp6-pool parses + validates");
        let pool = a.interfaces[0]
            .router_advert
            .as_ref()
            .unwrap()
            .dhcp6_pool
            .as_ref()
            .expect("has a pool");
        assert_eq!(pool.start, "2001:db8:1::100");
        assert_eq!(pool.end, "2001:db8:1::1ff");
        assert_eq!(pool.lease_time, Some(43200));
        // Survives save → load.
        let out = a.to_toml().unwrap();
        assert!(out.contains("dhcp6-pool"), "got:\n{out}");
        assert!(Appliance::from_toml(&out).is_ok());
    }

    #[test]
    fn dhcp6_pool_rejects_bad_combos() {
        let base = |pool: &str| {
            format!(
                r#"
[system]
hostname = "fw"
[[interface]]
name = "lan0"
zone = "lan"
address = "10.0.0.1/24"
[interface.router-advert]
prefixes = ["2001:db8:1::/64"]
dhcp6-pool = {pool}
"#
            )
        };
        // start above end.
        assert!(
            Appliance::from_toml(&base(
                r#"{ start = "2001:db8:1::200", end = "2001:db8:1::100" }"#
            ))
            .is_err()
        );
        // pool outside every advertised prefix.
        assert!(
            Appliance::from_toml(&base(
                r#"{ start = "2001:db8:2::10", end = "2001:db8:2::20" }"#
            ))
            .is_err()
        );
        // a non-IPv6 endpoint.
        assert!(
            Appliance::from_toml(&base(r#"{ start = "10.0.0.1", end = "2001:db8:1::20" }"#))
                .is_err()
        );
        // a pool with no advertised prefix to sit in.
        let no_prefix = r#"
[system]
hostname = "fw"
[[interface]]
name = "lan0"
zone = "lan"
address = "10.0.0.1/24"
[interface.router-advert]
dhcp6-pool = { start = "2001:db8:1::10", end = "2001:db8:1::20" }
"#;
        assert!(Appliance::from_toml(no_prefix).is_err());
    }

    #[test]
    fn router_advert_rejects_bad_prefix_and_dns() {
        // A non-/64-shaped but syntactically bad prefix (IPv4) is rejected.
        let bad_prefix = r#"
[system]
hostname = "fw"
[[interface]]
name = "lan0"
zone = "lan"
[interface.router-advert]
prefixes = ["10.0.0.0/24"]
"#;
        assert!(Appliance::from_toml(bad_prefix).is_err());
        // An IPv4 RDNSS in an IPv6 RA is rejected.
        let bad_dns = r#"
[system]
hostname = "fw"
[[interface]]
name = "lan0"
zone = "lan"
[interface.router-advert]
prefixes = ["2001:db8:1::/64"]
dns = ["10.0.0.1"]
"#;
        assert!(Appliance::from_toml(bad_dns).is_err());
    }

    #[test]
    fn toml_json_roundtrip_is_lossless() {
        let a = Appliance::from_toml(EXAMPLE).unwrap();
        // TOML -> JSON -> TOML preserves the config.
        let via_json = Appliance::from_json(&a.to_json().unwrap()).unwrap();
        let via_toml = Appliance::from_toml(&a.to_toml().unwrap()).unwrap();
        assert_eq!(a.summary(), via_json.summary());
        assert_eq!(a.summary(), via_toml.summary());
    }

    #[test]
    fn nat64_parses_validates_and_round_trips() {
        let toml = r#"
[system]
hostname = "fw"
[[interface]]
name = "lan6"
zone = "lan"
address6 = "2001:db8:64::1/64"
[zone.lan]
[services.dns]
upstream = ["10.64.2.2"]
[nat.nat64]
enabled = true
prefix = "64:ff9b::/96"
pool = "192.0.2.0/24"
interface = "lan6"
dns64 = true
"#;
        let a = Appliance::from_toml(toml).expect("nat64 config parses + validates");
        assert!(a.nat.nat64.enabled && a.nat.nat64.dns64);
        assert_eq!(a.nat.nat64.effective_prefix(), "64:ff9b::/96");
        assert_eq!(a.nat.nat64.pool.as_deref(), Some("192.0.2.0/24"));
        assert!(!a.nat.is_empty());
        // Round-trips through TOML losslessly.
        let b = Appliance::from_toml(&a.to_toml().unwrap()).expect("re-parses");
        assert_eq!(a.summary(), b.summary());
        // The well-known prefix is the default when omitted.
        let dflt = Nat64 {
            enabled: true,
            pool: Some("192.0.2.0/24".into()),
            ..Default::default()
        };
        assert_eq!(dflt.effective_prefix(), NAT64_WELL_KNOWN_PREFIX);
    }

    #[test]
    fn nat64_validation_rejects_bad_config() {
        let base = |body: &str| {
            format!(
                "[system]\nhostname = \"fw\"\n[[interface]]\nname = \"lan6\"\nzone = \"lan\"\naddress6 = \"2001:db8:64::1/64\"\n[zone.lan]\n[services.dns]\nupstream = [\"10.64.2.2\"]\n{body}"
            )
        };
        // enabled without a pool.
        assert!(
            Appliance::from_toml(&base("[nat.nat64]\nenabled = true\ninterface = \"lan6\"\n"))
                .is_err()
        );
        // enabled without an interface (the v6 side is required).
        assert!(
            Appliance::from_toml(&base(
                "[nat.nat64]\nenabled = true\npool = \"192.0.2.0/24\"\n"
            ))
            .is_err()
        );
        // A pool that is a bare host, not a CIDR.
        assert!(
            Appliance::from_toml(&base(
                "[nat.nat64]\nenabled = true\npool = \"192.0.2.1\"\ninterface = \"lan6\"\n"
            ))
            .is_err()
        );
        // A prefix that is not a /96.
        assert!(Appliance::from_toml(&base(
            "[nat.nat64]\nenabled = true\npool = \"192.0.2.0/24\"\ninterface = \"lan6\"\nprefix = \"64:ff9b::/64\"\n"
        ))
        .is_err());
        // dns64 naming an undeclared interface.
        assert!(Appliance::from_toml(&base(
            "[nat.nat64]\nenabled = true\npool = \"192.0.2.0/24\"\ninterface = \"nope\"\ndns64 = true\n"
        ))
        .is_err());
        // A valid dns64 config parses.
        assert!(Appliance::from_toml(&base(
            "[nat.nat64]\nenabled = true\npool = \"192.0.2.0/24\"\ninterface = \"lan6\"\ndns64 = true\n"
        ))
        .is_ok());
    }

    #[test]
    fn nat64_dns64_requires_upstream() {
        // dns64 on, interface with static v6, but no [services.dns] upstream.
        let toml = r#"
[system]
hostname = "fw"
[[interface]]
name = "lan6"
zone = "lan"
address6 = "2001:db8:64::1/64"
[zone.lan]
[nat.nat64]
enabled = true
pool = "192.0.2.0/24"
interface = "lan6"
dns64 = true
"#;
        assert!(Appliance::from_toml(toml).is_err());
    }

    #[test]
    fn bgp_full_neighbor_and_filter_parse_validate_and_round_trip() {
        let toml = r#"
[system]
hostname = "r1"
[protocols]
router-id = "10.0.0.1"
[protocols.bgp]
local-as = 65001
hold-time = 90
confederation-id = 65000
confederation-members = [65002]
community = ["65001:100", "no-export"]
multipath = 4
ebgp-require-policy = true
[[protocols.bgp.roa]]
prefix = "10.0.0.0/8"
max-length = 24
origin-as = 65001
[[protocols.bgp.neighbor]]
address = "10.10.0.2"
remote-as = 65002
passive = true
route-reflector-client = true
ttl-security = 1
password = "s3cret"
max-prefix = 1000
role = "customer"
import = "from-peer"
export = "to-peer"
bfd = true
bfd-auth-type = "meticulous-sha1"
bfd-auth-key = "bfd-s3cret"
[[policy.route-map]]
name = "from-peer"
default = "reject"
[[policy.route-map.rule]]
seq = 10
prefix = ["10.0.0.0/8+"]
set-metric = 100
set-community = ["65001:200"]
action = "accept"
[[policy.route-map]]
name = "to-peer"
"#;
        let a = Appliance::from_toml(toml).expect("full bgp config parses + validates");
        let bgp = a.protocols.bgp.as_ref().unwrap();
        assert_eq!(bgp.hold_time, Some(90));
        assert_eq!(bgp.confederation_members, vec![65002]);
        let n = &bgp.neighbors[0];
        assert!(n.passive && n.route_reflector_client && n.bfd);
        assert_eq!(n.ttl_security, Some(1));
        assert_eq!(n.role.as_deref(), Some("customer"));
        assert_eq!(n.import.as_deref(), Some("from-peer"));
        assert_eq!(a.policy.route_maps.len(), 2);
        assert_eq!(a.policy.route_maps[0].rules[0].action, "accept");
        // Round-trips through TOML losslessly.
        let b = Appliance::from_toml(&a.to_toml().unwrap()).expect("re-parses");
        assert_eq!(a.summary(), b.summary());
    }

    #[test]
    fn dyndns_provider_is_one_safe_protocol_token() {
        for provider in ["dyndns2", "cloudflare", "noip", "custom-provider_v2"] {
            let text = format!(
                "[system]\nhostname=\"qa\"\n[services.dyndns]\nhostname=\"qa.example\"\nprovider={}\n",
                toml::Value::String(provider.into())
            );
            Appliance::from_toml(&text).unwrap();
        }
        for provider in [
            "",
            "dyndns2\nssl=no",
            "dyndns2\rssl=no",
            "dyndns2,ssl=no",
            "dyndns2 ssl=no",
            "dyndns2\tssl=no",
            "'dyndns2'",
            "dyndns2\0",
        ] {
            let text = format!(
                "[system]\nhostname=\"qa\"\n[services.dyndns]\nhostname=\"qa.example\"\nprovider={}\n",
                toml::Value::String(provider.into())
            );
            assert!(
                Appliance::from_toml(&text).is_err(),
                "unsafe provider {provider:?}"
            );
        }
    }

    #[test]
    fn route_map_validation_checks_the_complete_engine_grammar() {
        let base = "[system]\nhostname=\"qa\"\n[[policy.route-map]]\nname=\"qa\"\n[[policy.route-map.rule]]\naction=\"accept\"\n";
        for clause in [
            "set-next-hop=\"not-an-ip\"",
            "protocol=\"not-a-protocol\"",
            "set-community=[\"AS:VALUE\"]",
            "add-community=[\"65536:1\"]",
            "set-large-community=[\"AS:VALUE:OTHER\"]",
            "add-large-community=[\"1:2\"]",
            "set-ext-community=[\"unknown:65001:1\"]",
            "add-ext-community=[\"rt:65536:65536\"]",
            "prefix=[\"198.19.244.0/24{bad,32}\"]",
            "prefix=[\"198.19.244.0/24{24,32\"]",
            "prefix=[\"198.19.244.0/24++\"]",
            "prefix=[\"198.19.244.0/24{24,32}junk\"]",
        ] {
            assert!(
                Appliance::from_toml(&format!("{base}{clause}\n")).is_err(),
                "admitted {clause}"
            );
        }
        for clause in [
            "set-next-hop=\"2001:db8::1\"",
            "protocol=\"STATIC\"",
            "set-community=[\"65535:65535\",\"4294967295\",\"NO-EXPORT\"]",
            "set-large-community=[\"4294967295:0:4294967295\"]",
            "set-ext-community=[\"rt:65001:4294967295\",\"rt:65536:65535\",\"soo:192.0.2.1:65535\",\"0x0002fde900000001\"]",
            "prefix=[\"198.19.244.0/24-\",\"198.19.244.0/24{24,99}\",\"2001:db8::/64+\"]",
        ] {
            Appliance::from_toml(&format!("{base}{clause}\n"))
                .unwrap_or_else(|e| panic!("refused {clause}: {e:#}"));
        }
    }

    #[test]
    fn originated_bgp_communities_use_their_own_wire_grammar() {
        let base = "[system]\nhostname=\"qa\"\n[protocols.bgp]\nlocal-as=65001\n";
        for clause in [
            "community=[\"no-export\",\"65535:65535\"]",
            "large-community=[\"65001:1:2\",\"4294967295:0:4294967295\"]",
            "ext-community=[\"rt:65001:4294967295\",\"rt:65536:65535\",\"soo:192.0.2.1:65535\"]",
        ] {
            Appliance::from_toml(&format!("{base}{clause}\n"))
                .unwrap_or_else(|e| panic!("refused {clause}: {e:#}"));
        }
        for clause in [
            "community=[\"65001:1:2\"]",
            "community=[\"65536:1\"]",
            "large-community=[\"65001:1\"]",
            "large-community=[\"4294967296:1:2\"]",
            "ext-community=[\"no-export\"]",
            "ext-community=[\"rt:65536:65536\"]",
        ] {
            assert!(
                Appliance::from_toml(&format!("{base}{clause}\n")).is_err(),
                "admitted {clause}"
            );
        }
    }

    #[test]
    fn bgp_and_filter_validation_rejects_bad_values() {
        let base = "[system]\nhostname = \"r1\"\n[protocols]\n[protocols.bgp]\nlocal-as = 65001\n";
        // An unknown role is rejected.
        let bad_role = format!(
            "{base}[[protocols.bgp.neighbor]]\naddress = \"10.0.0.2\"\nremote-as = 65002\nrole = \"bogus\"\n"
        );
        assert!(Appliance::from_toml(&bad_role).is_err());
        // ttl-security out of range is rejected.
        let bad_ttl = format!(
            "{base}[[protocols.bgp.neighbor]]\naddress = \"10.0.0.2\"\nremote-as = 65002\nttl-security = 255\n"
        );
        assert!(Appliance::from_toml(&bad_ttl).is_err());
        // An import referencing an undeclared filter is rejected.
        let dangling = format!(
            "{base}[[protocols.bgp.neighbor]]\naddress = \"10.0.0.2\"\nremote-as = 65002\nimport = \"nope\"\n"
        );
        assert!(Appliance::from_toml(&dangling).is_err());
        // A route-map rule with a non-accept/reject action is rejected.
        let bad_action = "[system]\nhostname = \"r1\"\n[[policy.route-map]]\nname = \"f\"\n[[policy.route-map.rule]]\naction = \"drop\"\n";
        assert!(Appliance::from_toml(bad_action).is_err());
    }

    #[test]
    fn protocols_igp_full_surface_parses_validates_and_round_trips() {
        let toml = r#"
[system]
hostname = "r1"
[protocols]
router-id = "10.0.0.1"
import = { static = "f1" }
[[policy.route-map]]
name = "f1"
default = "accept"
[[protocols.vrf]]
name = "blue"
table = 100
interfaces = ["eth3"]
import = "f1"
[[protocols.static]]
prefix = "10.9.0.0/24"
via = "10.0.0.2"
vrf = "blue"
[protocols.export]
kernel = "f1"
[protocols.ospf]
interfaces = ["eth0"]
router-priority = 5
auth-type = "md5"
hello-interval = 5
graceful-restart = true
bfd = true
vrf = "blue"
[[protocols.ospf.interface]]
name = "eth1"
area = "0.0.0.1"
[protocols.ospf3]
interfaces = ["eth0"]
instance-id = 2
[protocols.babel]
interfaces = ["eth0"]
network = ["2001:db8::/64"]
bfd = true
vrf = "blue"
[protocols.bfd]
min-tx = 250
auth-type = "meticulous-sha1"
auth-key = "bfd-s3cret"
echo = true
[protocols.multicast]
enabled = true
[[protocols.multicast.interface]]
name = "wan0"
role = "upstream"
[[protocols.vrrp]]
name = "v1"
interface = "eth0"
vrid = 10
advert-interval = 500
preempt = false
track-interface = ["eth1"]
priority-decrement = 30
virtual-address = ["10.0.0.254"]
"#;
        let a = Appliance::from_toml(toml).expect("parses + validates");
        let p = &a.protocols;
        assert_eq!(
            p.ospf.as_ref().unwrap().interface[0].area.as_deref(),
            Some("0.0.0.1")
        );
        assert_eq!(p.ospf3.as_ref().unwrap().instance_id, Some(2));
        assert_eq!(p.vrfs[0].table, 100);
        assert_eq!(
            p.multicast.as_ref().unwrap().interfaces[0].role.as_deref(),
            Some("upstream")
        );
        assert_eq!(p.vrrp[0].preempt, Some(false));
        // Round-trips through its own serialization.
        let a2 = Appliance::from_toml(&a.to_toml().unwrap()).expect("re-parses");
        assert_eq!(a2.protocols.bfd.as_ref().unwrap().min_tx, Some(250));
    }

    #[test]
    fn protocols_new_validation_rejects_bad_values() {
        let base = "[system]\nhostname = \"r1\"\n[protocols]\n";
        // RIPng rejects the RIP/Babel-only extras.
        assert!(Appliance::from_toml(&format!("{base}[protocols.ripng]\nbfd = true\n")).is_err());
        // An unknown VRF reference is rejected.
        assert!(
            Appliance::from_toml(&format!("{base}[protocols.ospf]\nvrf = \"nope\"\n")).is_err()
        );
        // A bad multicast role is rejected.
        assert!(Appliance::from_toml(&format!(
            "{base}[protocols.multicast]\nenabled = true\n[[protocols.multicast.interface]]\nname = \"lan0\"\nrole = \"bogus\"\n"
        ))
        .is_err());
        // A bad OSPF auth-type is rejected.
        assert!(
            Appliance::from_toml(&format!("{base}[protocols.ospf]\nauth-type = \"sha256\"\n"))
                .is_err()
        );
        // Same for IS-IS: a mistyped scheme, and a scheme with no key. Both would let
        // the daemon reject its whole config, so IS-IS would come up with no routing.
        assert!(
            Appliance::from_toml(&format!(
                "{base}[protocols.isis]\nauth-type = \"hmac-sha-256\"\nauth-key = \"k\"\n"
            ))
            .is_err()
        );
        assert!(
            Appliance::from_toml(&format!(
                "{base}[protocols.isis]\nauth-type = \"hmac-md5\"\n"
            ))
            .is_err()
        );
        // The three valid schemes with a key are accepted.
        for t in ["text", "hmac-md5", "hmac-sha256"] {
            Appliance::from_toml(&format!(
                "{base}[protocols.isis]\nauth-type = \"{t}\"\nauth-key = \"s3cr3t\"\n"
            ))
            .unwrap_or_else(|e| panic!("isis auth-type {t:?} should be valid: {e}"));
        }
        // An export referencing an undeclared filter is rejected.
        assert!(
            Appliance::from_toml(&format!("{base}[protocols.export]\nkernel = \"nope\"\n"))
                .is_err()
        );
    }

    #[test]
    fn schedule_activity_and_validation() {
        use super::{Day, Schedule, parse_hhmm};
        assert_eq!(parse_hhmm("09:30"), Some(570));
        assert_eq!(parse_hhmm("24:00"), None);
        assert_eq!(parse_hhmm("noon"), None);

        // mon-fri 09:00-17:00.
        let s = Schedule {
            days: vec![Day::Mon, Day::Tue, Day::Wed, Day::Thu, Day::Fri],
            start: "09:00".into(),
            end: "17:00".into(),
        };
        // Wednesday (wday 3) at 12:00 → open.
        assert!(s.is_active_at(3, 12 * 60));
        // Wednesday at 08:59 → closed (before start); 17:00 → closed (end exclusive).
        assert!(!s.is_active_at(3, 8 * 60 + 59));
        assert!(!s.is_active_at(3, 17 * 60));
        // Sunday (wday 0) at noon → closed (not in the day set).
        assert!(!s.is_active_at(0, 12 * 60));

        // Validation: a schedule needs a port rule, a valid HH:MM window, start<end.
        let base = "[system]\nhostname = \"fw\"\n[[interface]]\nname=\"eth0\"\nzone=\"lan\"\n";
        // Good: a scheduled port rule.
        assert!(Appliance::from_toml(&format!(
            "{base}[[rule]]\nname=\"r\"\nfrom=\"lan\"\naction=\"accept\"\nproto=\"tcp\"\nport=443\n[rule.schedule]\ndays=[\"mon\"]\nstart=\"09:00\"\nend=\"17:00\"\n"
        )).is_ok());
        // Bad: start after end.
        assert!(Appliance::from_toml(&format!(
            "{base}[[rule]]\nname=\"r\"\nfrom=\"lan\"\naction=\"accept\"\nproto=\"tcp\"\nport=443\n[rule.schedule]\ndays=[\"mon\"]\nstart=\"17:00\"\nend=\"09:00\"\n"
        )).is_err());
        // Bad: schedule on a broad rule (no port).
        assert!(Appliance::from_toml(&format!(
            "{base}[[rule]]\nname=\"r\"\nfrom=\"lan\"\naction=\"accept\"\n[rule.schedule]\ndays=[\"mon\"]\nstart=\"09:00\"\nend=\"17:00\"\n"
        )).is_err());
    }

    #[test]
    fn ssh_and_login_parse_validate_and_round_trip() {
        let base = "[system]\nhostname = \"fw\"\n";
        let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc admin@host";
        // A real sha-512 crypt hash shape ($6$salt$hash).
        let hash = "$6$abcdefghijklmnop$0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ab.";

        // [services.ssh] daemon settings + a [[system.login]] user with a key and a
        // hashed password: parse, validate, survive a TOML round-trip.
        let toml = format!(
            "[system]\nhostname = \"fw\"\n[[system.login]]\nusername = \"ops\"\nssh-key = [\"{key}\"]\nhashed-password = \"{hash}\"\n[services.ssh]\nport = 2222\nlisten-address = \"10.0.0.1\"\npassword-authentication = true\n"
        );
        let a = Appliance::from_toml(&toml).expect("ssh + login parse + validate");
        assert_eq!(a.services.ssh.port, Some(2222));
        assert!(a.services.ssh.password_authentication);
        assert_eq!(a.system.logins.len(), 1);
        assert_eq!(a.system.logins[0].username, "ops");
        assert_eq!(a.system.logins[0].ssh_keys, vec![key.to_string()]);
        assert_eq!(a.system.logins[0].hashed_password.as_deref(), Some(hash));
        let round = Appliance::from_toml(&a.to_toml().unwrap()).unwrap();
        assert_eq!(round.system.logins[0].ssh_keys, a.system.logins[0].ssh_keys);
        assert!(round.services.ssh.password_authentication);

        // Default SSH (no section, no logins) is `is_empty` → omitted from a save.
        let plain = Appliance::from_toml(base).unwrap();
        assert!(plain.services.ssh.is_empty());
        assert!(plain.system.logins.is_empty());
        assert!(!plain.to_toml().unwrap().contains("[services.ssh]"));

        // Bad: a login key with a newline (would inject a second authorized_keys line).
        assert!(
            Appliance::from_toml(&format!(
                "{base}[[system.login]]\nusername = \"ops\"\nssh-key = [\"{key}\\nssh-rsa B x\"]\n"
            ))
            .is_err()
        );
        // Bad: a plaintext password where a crypt hash is required.
        assert!(
            Appliance::from_toml(&format!(
                "{base}[[system.login]]\nusername = \"ops\"\nhashed-password = \"hunter2\"\n"
            ))
            .is_err()
        );
        // Bad: an invalid username.
        assert!(
            Appliance::from_toml(&format!(
                "{base}[[system.login]]\nusername = \"1bad name\"\n"
            ))
            .is_err()
        );
        // Bad: a listen-address that is not an IP.
        assert!(
            Appliance::from_toml(&format!(
                "{base}[services.ssh]\nlisten-address = \"not-an-ip\"\n"
            ))
            .is_err()
        );
    }

    #[test]
    fn config_sync_parses_validates_and_round_trips() {
        let base = "[system]\nhostname = \"fw\"\n";

        // A full [system.config-sync] parses, validates, round-trips.
        let toml = format!(
            "{base}[system.config-sync]\npeer = [\"10.0.0.2\", \"10.0.0.3:9000\"]\nsecret = \"s3cr3t\"\n"
        );
        let a = Appliance::from_toml(&toml).expect("config-sync parses + validates");
        assert_eq!(
            a.system.config_sync.peers,
            vec!["10.0.0.2", "10.0.0.3:9000"]
        );
        assert_eq!(a.system.config_sync.secret.as_deref(), Some("s3cr3t"));
        let round = Appliance::from_toml(&a.to_toml().unwrap()).unwrap();
        assert_eq!(round.system.config_sync.peers, a.system.config_sync.peers);

        // Default (no section) is empty → omitted from a save.
        let plain = Appliance::from_toml(base).unwrap();
        assert!(plain.system.config_sync.is_empty());
        assert!(!plain.to_toml().unwrap().contains("config-sync"));

        // Bad: a peer without a secret can never sync.
        assert!(
            Appliance::from_toml(&format!(
                "{base}[system.config-sync]\npeer = [\"10.0.0.2\"]\n"
            ))
            .is_err()
        );
        // Bad: a peer that is not a host / host:port.
        assert!(
            Appliance::from_toml(&format!(
                "{base}[system.config-sync]\npeer = [\"10.0.0.2:bad\"]\nsecret = \"x\"\n"
            ))
            .is_err()
        );
    }

    #[test]
    fn config_sync_peer_fingerprint_parses_and_validates() {
        let base = "[system]\nhostname = \"fw\"\n";
        let pin = format!("{}=", "A".repeat(43));

        // A valid pinned fingerprint parses and round-trips.
        let a = Appliance::from_toml(&format!(
            "{base}[system.config-sync]\npeer = [\"10.0.0.2\"]\nsecret = \"s\"\n\
             peer-fingerprint = \"{pin}\"\n"
        ))
        .expect("a valid peer-fingerprint parses");
        assert_eq!(
            a.system.config_sync.peer_fingerprint.as_deref(),
            Some(pin.as_str())
        );
        let round = Appliance::from_toml(&a.to_toml().unwrap()).unwrap();
        assert_eq!(
            round.system.config_sync.peer_fingerprint,
            a.system.config_sync.peer_fingerprint
        );

        // A malformed fingerprint is refused at validate.
        assert!(
            Appliance::from_toml(&format!(
                "{base}[system.config-sync]\npeer = [\"10.0.0.2\"]\nsecret = \"s\"\n\
                 peer-fingerprint = \"nope\"\n"
            ))
            .is_err()
        );
    }

    #[test]
    fn web_tls_defaults_on_and_validates_cert_pairing() {
        let base = "[system]\nhostname = \"fw\"\n";

        // TLS is on by default — parsed from config and built in code.
        let w = Appliance::from_toml(&format!("{base}[services.web]\nenable = true\n")).unwrap();
        assert!(w.services.web.tls, "TLS must default on");
        assert!(
            WebConsole::default().tls,
            "a code-built WebConsole is TLS-on too"
        );

        // An operator certificate needs both halves.
        assert!(
            Appliance::from_toml(&format!(
                "{base}[services.web]\nenable = true\ntls-cert = \"/c.pem\"\n"
            ))
            .is_err(),
            "cert without key is refused"
        );
        // A certificate with TLS turned off is contradictory.
        assert!(
            Appliance::from_toml(&format!(
                "{base}[services.web]\nenable = true\ntls = false\n\
                 tls-cert = \"/c.pem\"\ntls-key = \"/k.pem\"\n"
            ))
            .is_err()
        );
        // Both halves with TLS on is accepted and round-trips.
        let ok = Appliance::from_toml(&format!(
            "{base}[services.web]\nenable = true\ntls-cert = \"/c.pem\"\ntls-key = \"/k.pem\"\n"
        ))
        .expect("cert+key parses");
        assert_eq!(ok.services.web.tls_cert.as_deref(), Some("/c.pem"));
        let round = Appliance::from_toml(&ok.to_toml().unwrap()).unwrap();
        assert_eq!(round.services.web.tls_key.as_deref(), Some("/k.pem"));
    }

    #[test]
    fn web_disabled_explicit_tls_false_survives_toml_and_json_round_trips() {
        let base = "[system]\nhostname = \"fw\"\n";
        let configured = Appliance::from_toml(&format!(
            "{base}[services.web]\nenable = false\ntls = false\n"
        ))
        .unwrap();
        assert!(!configured.services.web.is_empty());
        assert!(!configured.services.is_empty());
        let saved_toml = configured.to_toml().unwrap();
        let saved_json = configured.to_json().unwrap();
        let toml_value: toml::Value = toml::from_str(&saved_toml).unwrap();
        let json_value: serde_json::Value = serde_json::from_str(&saved_json).unwrap();
        assert_eq!(toml_value["services"]["web"]["tls"].as_bool(), Some(false));
        assert_eq!(json_value["services"]["web"]["tls"].as_bool(), Some(false));
        let default = Appliance::from_toml(base).unwrap();
        let intended_revision = crate::configsync::shared_revision(&configured).unwrap();
        assert_ne!(
            intended_revision,
            crate::configsync::shared_revision(&default).unwrap(),
            "disabling TLS must remain a shared security-policy change"
        );
        for mut round in [
            Appliance::from_toml(&saved_toml).unwrap(),
            Appliance::from_json(&saved_json).unwrap(),
        ] {
            assert!(!round.services.web.enable);
            assert!(!round.services.web.tls);
            assert_eq!(round.services.web.listen_address, None);
            assert_eq!(round.services.web.port, None);
            assert_eq!(round.services.web.confirm_timeout, None);
            assert_eq!(
                crate::configsync::shared_revision(&round).unwrap(),
                intended_revision
            );
            // Enabling a saved disabled service must not silently undo the
            // operator's explicit protocol selection. This starts no server.
            round.services.web.enable = true;
            let enabled = Appliance::from_toml(&round.to_toml().unwrap()).unwrap();
            assert!(enabled.services.web.enable);
            assert!(!enabled.services.web.tls);
        }
    }

    #[test]
    fn web_disabled_default_tls_still_omits_an_unconfigured_service() {
        let default = Appliance::from_toml("[system]\nhostname = \"fw\"\n").unwrap();
        assert!(default.services.web.is_empty());
        let saved_toml: toml::Value = toml::from_str(&default.to_toml().unwrap()).unwrap();
        let saved_json: serde_json::Value =
            serde_json::from_str(&default.to_json().unwrap()).unwrap();
        assert!(saved_toml.get("services").is_none());
        assert!(saved_json.get("services").is_none());
        assert!(default.services.web.tls);
        assert!(!default.services.web.enable);
    }

    #[test]
    fn pinned_sha256_shape_is_enforced() {
        assert!(is_valid_pinned_sha256(&format!("{}=", "A".repeat(43))));
        assert!(!is_valid_pinned_sha256("tooshort"));
        // 44 chars but no `=` pad.
        assert!(!is_valid_pinned_sha256(&"A".repeat(44)));
        // 43 chars total (missing a byte of the digest).
        assert!(!is_valid_pinned_sha256(&format!("{}=", "A".repeat(42))));
        // Right length, but not the base64 alphabet.
        assert!(!is_valid_pinned_sha256(&format!("{}=", "!".repeat(43))));
    }

    #[test]
    fn with_default_port_normalizes_endpoints() {
        // Bare host → default port; explicit port preserved; IPv6 literal bracketed.
        assert_eq!(with_default_port("10.0.0.2", 5429), "10.0.0.2:5429");
        assert_eq!(with_default_port("10.0.0.2:9999", 5429), "10.0.0.2:9999");
        assert_eq!(with_default_port("fw.local", 5429), "fw.local:5429");
        assert_eq!(with_default_port("fd00::2", 5429), "[fd00::2]:5429");
        assert_eq!(with_default_port("[fd00::2]:7000", 5429), "[fd00::2]:7000");
    }

    #[test]
    fn conntrack_sync_parses_validates_and_round_trips() {
        let base = "[system]\nhostname = \"fw\"\n[system.config-sync]\nsecret = \"unit-test-credential-at-least-32-bytes\"\n";

        // A full [system.conntrack-sync] parses, validates, round-trips, and
        // normalizes to ip:port endpoints for the agent config.
        let toml = format!(
            "{base}[system.conntrack-sync]\nlisten = \"0.0.0.0\"\npeer = [\"10.9.0.2\", \"10.9.0.3:6000\"]\ninterval = 2\n"
        );
        let a = Appliance::from_toml(&toml).expect("conntrack-sync parses + validates");
        let cts = &a.system.conntrack_sync;
        assert_eq!(cts.listen_endpoint().as_deref(), Some("0.0.0.0:5429"));
        assert_eq!(
            cts.peer_endpoints(),
            vec!["10.9.0.2:5429".to_string(), "10.9.0.3:6000".to_string()]
        );
        assert_eq!(cts.interval, Some(2));
        let round = Appliance::from_toml(&a.to_toml().unwrap()).unwrap();
        assert_eq!(round.system.conntrack_sync.peers, cts.peers);

        // Peers-only (no listen) still enables sync and defaults the bind endpoint.
        let a = Appliance::from_toml(&format!(
            "{base}[system.conntrack-sync]\npeer = [\"10.9.0.2\"]\n"
        ))
        .unwrap();
        assert_eq!(
            a.system.conntrack_sync.listen_endpoint().as_deref(),
            Some("0.0.0.0:5429")
        );

        // Default (no section) is empty → omitted from a save, no endpoints.
        let plain = Appliance::from_toml(base).unwrap();
        assert!(plain.system.conntrack_sync.is_empty());
        assert!(plain.system.conntrack_sync.listen_endpoint().is_none());
        assert!(!plain.to_toml().unwrap().contains("conntrack-sync"));

        // Bad: a peer that is not a host / host:port.
        assert!(
            Appliance::from_toml(&format!(
                "{base}[system.conntrack-sync]\npeer = [\"10.9.0.2:bad\"]\n"
            ))
            .is_err()
        );
        // Bad: an out-of-range interval.
        assert!(
            Appliance::from_toml(&format!(
                "{base}[system.conntrack-sync]\nlisten = \"0.0.0.0\"\ninterval = 0\n"
            ))
            .is_err()
        );
    }

    #[test]
    fn conntrack_sync_refuses_legacy_and_weak_credentials_without_config_mutation() {
        for secret in [
            None,
            Some(String::new()),
            Some("short".into()),
            Some("s".repeat(1025)),
        ] {
            let mut appliance = Appliance::from_toml("[system]\nhostname = \"fw\"\n").unwrap();
            appliance.system.conntrack_sync.peers = vec!["10.9.0.2".into()];
            appliance.system.config_sync.secret = secret;
            let before = appliance.to_toml().unwrap();
            let error = appliance.validate().unwrap_err().to_string();
            assert!(error.contains("legacy unauthenticated replication is disabled"));
            assert_eq!(
                appliance.to_toml().unwrap(),
                before,
                "validation must never enroll or mutate API trust"
            );
        }
        let mut appliance = Appliance::from_toml("[system]\nhostname = \"fw\"\n").unwrap();
        appliance.system.config_sync.secret = Some("s".repeat(32));
        appliance.system.conntrack_sync.listen = Some("0.0.0.0:5429".into());
        assert!(
            appliance
                .validate()
                .unwrap_err()
                .to_string()
                .contains("explicit peers")
        );
        appliance.system.conntrack_sync.peers = vec!["10.9.0.2".into()];
        assert!(appliance.validate().is_ok());
    }

    /// CTRL-01: the config-sync secret only had to be non-empty, and the HA
    /// proof endpoint hands anybody an HMAC keyed by it — `summer2026` was
    /// cracked offline from one proof. Demonstrably weak secrets are refused
    /// at admission; what `sentinel ha secret generate` prints, and the VM
    /// fixtures' long descriptive strings, are accepted.
    #[test]
    fn weak_config_sync_secrets_are_refused_and_generated_ones_accepted() {
        for weak in [
            "summer2026",
            "shared-token-123",
            &"s".repeat(32),
            "summer2026summer2026summer2026ab",
            "abababababababababababababababababab",
            "12345678901234567890123456789012",
            "with\na-newline-inside-the-secret-value!",
            &"x".repeat(1025),
            // Long, but words and sequences (the review's examples; the VM
            // fixtures used to look like this).
            "pair-vm-credential-with-at-least-32-bytes",
            "abcdefghijklmnopqrstuvwxyz0123456789",
            "two-node-flow-vm-only-credential-at-least-32-bytes",
            "correct horse battery staple extra words here",
            "public-observe-fixture-machine-secret-never-a-real-token",
        ] {
            assert!(
                sync_secret_weakness(weak).is_some(),
                "{weak:?} was accepted"
            );
            let mut appliance = Appliance::from_toml("[system]\nhostname = \"fw\"\n").unwrap();
            appliance.system.config_sync.secret = Some(weak.into());
            let error = appliance.refuse_weak_sync_secret().unwrap_err().to_string();
            assert!(error.contains("sentinel ha secret generate"), "{error}");
            assert!(
                !error.contains(weak),
                "the refusal must not echo the secret"
            );
        }
        // Every generated secret, not just one: the estimate must never refuse
        // what the generator prints.
        for _ in 0..2000 {
            let generated = generate_sync_secret().unwrap();
            assert_eq!(
                sync_secret_weakness(&generated),
                None,
                "{generated:?} was refused"
            );
        }
        // `openssl rand -base64 32`-style secrets are random too.
        for strong in [
            "q3Jx8Pz0Vt+Lm1Nw4Ry7Bk2Hc5Df9Ga6Se0Ui3Oj8Kl=",
            "8f1c2e0b9a7d4c3e5f6a1b2c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e",
        ] {
            assert_eq!(sync_secret_weakness(strong), None, "{strong:?} was refused");
        }
        // Unset is not weak: there is nothing to guess.
        let appliance = Appliance::from_toml("[system]\nhostname = \"fw\"\n").unwrap();
        assert!(appliance.refuse_weak_sync_secret().is_ok());
    }

    /// Validation runs at boot. A box upgraded with a weak secret must still
    /// load its configuration; only admission refuses it.
    #[test]
    fn a_weak_secret_still_loads_so_an_upgraded_box_boots() {
        let text = "[system]\nhostname = \"fw\"\n[system.config-sync]\nsecret = \"summer2026\"\npeer = [\"10.9.0.2\"]\n";
        let appliance = Appliance::from_toml(text).unwrap();
        assert!(appliance.refuse_weak_sync_secret().is_err());
    }
}

/// Values that end up inside a rendered daemon argument line, environment file,
/// unit name or networkd directive. Each one was checked by the CLI's `set`
/// parser (or by nothing at all), never by `validate` — so the API document
/// path, config-sync and a fleet push delivered them to the renderer unchecked,
/// where a space starts another argument and a newline another directive.
#[cfg(test)]
mod rendered_value_validation_tests {
    use super::*;

    const BASE: &str = "[system]\nhostname = \"fw\"\n\
        [[interface]]\nname = \"eth0\"\nzone = \"lan\"\naddress = \"10.0.0.1/24\"\n\
        [zone.lan]\n";

    fn with(extra: &str) -> Result<Appliance> {
        Appliance::from_toml(&format!("{BASE}{extra}\n"))
    }

    fn secure(upstream: &str) -> Result<Appliance> {
        with(&format!(
            "[services.dns]\nupstream = [\"9.9.9.9\"]\nsecure-upstream = [{}]",
            toml::Value::String(upstream.into())
        ))
    }

    #[test]
    fn secure_upstream_accepts_the_three_encrypted_transports() {
        for ok in [
            "tls://dns.quad9.net",
            "tls://9.9.9.9:853",
            "tls://[2620:fe::fe]:853",
            "https://dns.quad9.net/dns-query",
            "https://cloudflare-dns.com:443/dns-query",
            "quic://dns.adguard-dns.com",
        ] {
            assert!(secure(ok).is_ok(), "{ok}: {:?}", secure(ok).err());
        }
    }

    #[test]
    fn secure_upstream_refuses_anything_that_could_become_another_argument() {
        for bad in [
            // Another dnsproxy flag, spliced in with a space.
            "tls://dns.quad9.net --listen=0.0.0.0",
            // A second environment assignment, spliced in with a newline.
            "tls://dns.quad9.net\nLD_PRELOAD=/tmp/x.so",
            "tls://dns.quad9.net\t--port=53",
            // systemd's EnvironmentFile parser strips quotes and backslashes.
            "tls://\"dns.quad9.net\"",
            "tls://dns.quad9.net\\",
            // Not one of the encrypted transports, or none at all.
            "udp://9.9.9.9",
            "9.9.9.9",
            "--upstream=9.9.9.9",
            "tls://",
            // A path only means something to DNS over HTTPS.
            "tls://dns.quad9.net/dns-query",
            // Malformed authorities.
            "tls://dns.quad9.net:0",
            "tls://dns.quad9.net:99999",
            "tls://-dns.quad9.net",
            "tls://[2620:fe::fe",
            "tls://2620:fe::fe",
            "https://dns.quad9.net/dns query",
            "https://dns.quad9.net/dns-query?x=$(id)",
        ] {
            let err = secure(bad).expect_err(bad);
            assert!(
                format!("{err:#}").contains("secure-upstream"),
                "{bad:?}: the refusal must name the setting: {err:#}"
            );
        }
    }

    #[test]
    fn pppoe_server_values_spliced_into_its_argument_line_are_validated() {
        let ok = "[services.pppoe-server]\ninterface = \"eth0\"\nlocal-address = \"10.90.0.1\"\n\
                  pool-start = \"10.90.0.100\"\ndns = [\"10.90.0.1\"]\nservice-name = \"internet\"\n\
                  ac-name = \"bng-1\"";
        assert!(with(ok).is_ok(), "{:?}", with(ok).err());
        for (field, bad) in [
            ("interface", "eth0 -O /tmp/evil"),
            ("interface", "nope0"),
            ("local-address", "10.90.0.1 -O /tmp/evil"),
            ("pool-start", "10.90.0.100\nX=1"),
            ("service-name", "internet -O /tmp/evil"),
            ("service-name", "inter\"net"),
            ("ac-name", "bng\n-O /tmp/evil"),
        ] {
            let doc = ok
                .lines()
                .map(|l| {
                    if l.starts_with(&format!("{field} =")) {
                        format!("{field} = {}", toml::Value::String(bad.into()))
                    } else {
                        l.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join("\n");
            let err = with(&doc).expect_err(bad);
            assert!(
                format!("{err:#}").contains("pppoe-server"),
                "{field}={bad:?}: {err:#}"
            );
        }
        let bad_dns = ok.replace("dns = [\"10.90.0.1\"]", "dns = [\"10.90.0.1 x\"]");
        assert!(with(&bad_dns).is_err());
    }

    #[test]
    fn dhcp_domain_cannot_splice_a_networkd_directive() {
        let doc = |domain: &str| {
            format!(
                "[system]\nhostname = \"fw\"\n[[interface]]\nname = \"eth0\"\nzone = \"lan\"\n\
                 address = \"10.0.0.1/24\"\n[interface.dhcp-server]\ndomain = {}\n[zone.lan]\n",
                toml::Value::String(domain.into())
            )
        };
        assert!(Appliance::from_toml(&doc("lan.example")).is_ok());
        for bad in [
            "lan.example\n[Network]\nIPv4Forwarding=yes",
            "lan example",
            "",
        ] {
            assert!(Appliance::from_toml(&doc(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn locale_charset_cannot_carry_a_second_assignment() {
        let locale = |l: &str| {
            Appliance::from_toml(&BASE.replace(
                "hostname = \"fw\"\n",
                &format!(
                    "hostname = \"fw\"\nlocale = {}\n",
                    toml::Value::String(l.into())
                ),
            ))
        };
        for ok in [
            "de_DE.UTF-8",
            "en_US.utf8",
            "C",
            "POSIX",
            "de_DE.UTF-8@euro",
            "de_DE",
        ] {
            assert!(locale(ok).is_ok(), "{ok}: {:?}", locale(ok).err());
        }
        for bad in [
            "de_DE.UTF-8\nLD_PRELOAD=/tmp/x.so",
            "de_DE.UTF 8",
            "de_DE./x",
        ] {
            assert!(locale(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn serial_console_device_is_a_tty_name_not_a_path() {
        let console = |d: &str| {
            with(&format!(
                "[system.console]\ndevice = {}\nspeed = 115200",
                toml::Value::String(d.into())
            ))
        };
        for ok in ["ttyS0", "ttyUSB0", "ttyAMA0", "hvc0"] {
            assert!(console(ok).is_ok(), "{ok}: {:?}", console(ok).err());
        }
        for bad in [
            "../../etc/systemd/system/x",
            "ttyS0/..",
            "ttyS0\n",
            "",
            "tty S0",
        ] {
            assert!(console(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_wireguard_key_error_never_prints_the_key() {
        // A private key one character short: still a secret, still not valid.
        let secret = "kHwGDRm2nVmlXQ5hT1F2hb1D/VY2vGb3qpqsGG9Hxl";
        let err = format!("{:#}", validate_wg_key(secret).unwrap_err());
        assert!(!err.contains(secret), "the key leaked into: {err}");
        assert!(
            !err.contains(&secret[..16]),
            "part of the key leaked into: {err}"
        );
        assert!(err.contains("base64"), "say what is wrong: {err}");
        // Valid base64 of the wrong length.
        let short = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let err = format!("{:#}", validate_wg_key(short).unwrap_err());
        assert!(!err.contains(short), "the key leaked into: {err}");
        assert!(err.contains("30 bytes") && err.contains("32"), "{err}");
    }
}

/// A DHCP server on a leased-HA pair. Leases are not replicated, so the design
/// is that only the lease owner serves: the standby's data links are fenced by
/// the HA guard, which drops the DISCOVERs before its server ever sees them. A
/// server on an unfenced link would run on both members at once, from the same
/// pool, and a gateway that is one member's own address is gone after failover.
#[cfg(test)]
mod ha_dhcp_validation_tests {
    use super::*;

    #[test]
    fn a_ha_dhcp_server_needs_a_gateway_that_survives_failover() {
        let mut a = crate::ha::paired_fixture();
        a.interfaces[0].dhcp_server = Some(DhcpServer::default());
        // wan0 carries the VIP 10.10.0.254 inside 10.10.0.0/24: fine.
        a.validate().unwrap();
        // Move the VIP out of the served subnet: the node address would be the
        // gateway, so the server is refused rather than rendered.
        a.protocols.vrrp[0].virtual_address = vec!["10.99.0.254".into()];
        let err = format!("{:#}", a.validate().unwrap_err());
        assert!(
            err.contains("dhcp-server") && err.contains("failover"),
            "{err}"
        );
        // An explicit default-router is the operator's answer to that question.
        a.interfaces[0].dhcp_server.as_mut().unwrap().default_router = Some("10.10.0.250".into());
        a.validate().unwrap();
    }

    #[test]
    fn a_ha_dhcp_server_on_the_unfenced_control_link_is_refused() {
        let mut a = crate::ha::paired_fixture();
        // sync0 is the control link: never fenced, so both members would serve
        // the same pool to the same segment at the same time.
        a.interfaces[1].dhcp_server = Some(DhcpServer {
            default_router: Some("10.20.0.1".into()),
            ..Default::default()
        });
        let err = format!("{:#}", a.validate().unwrap_err());
        assert!(
            err.contains("sync0") && err.contains("both members"),
            "{err}"
        );
    }
}
