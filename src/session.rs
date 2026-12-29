//! An interactive configuration session — the VyOS/JunOS-style `configure`
//! context.
//!
//! You edit a **candidate** config with `set`/`delete`, `show` it, then `commit`
//! (validate + activate) and `save` (persist to disk). Because Sentinel's model
//! is declarative, the candidate is just a draft of the [`Appliance`] document;
//! fields can be set one at a time (so the draft holds optionals) and are
//! materialized into a validated [`Appliance`] at commit/save time.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::config::{
    Acme, Action, AlertMail, Alerts, Appliance, BabelInterface, Bfd, BfdMultihop, Bgp,
    BgpAggregate, BgpNeighbor, BgpRoa, BgpRtr, BondOptions, BridgeOptions, BridgePort,
    BroadcastRelay, Ca, Certificate, ConfigSync, ConntrackSync, Dhcp6Client, Dhcp6Pool, DhcpClient,
    DhcpRelay, DhcpServer, DhcpStaticLease, Dns, Dyndns, Ethernet, Export, Filter, FilterRule,
    Firewall, Group, Groups, HealthCheck, Ids, IfaceType, Interface, Ip6Options, IpOptions,
    IpsecConnection, Isis, Lldp, LoadBalancer, Login, Mdns, MultiWan, Multicast,
    MulticastInterface, Nat, Nat64, NatDestination, NatNpt66, NatSource, Ntp, OpenConnectServer,
    OpenConnectUser, Ospf, Ospf3, OspfInterface, Permission, Pki, Policy, PortMapping, PortSpec,
    Portal, Pppoe, PppoeServer, PrefixEntry, PrefixList, Proto, Protocols, Qos, QosDiscipline,
    ReverseProxy, Rip, RouterAdvert, Rule, Schedule, Services, Snmp, SourceValidation, Ssh,
    StaticRoute, Syslog, SyslogLevel, SyslogProto, SyslogTarget, System, Vpn, VrfDef, Vrrp,
    WanMode, WanUplink, WebConsole, WgPeer, WireguardTunnel, Wireless, WirelessWpa, Wwan, ZoneCfg,
};

/// Default on-disk location of the active appliance config. Writable and
/// persistent (survives reboots); the flake reads it at rebuild time.
pub const DEFAULT_CONFIG: &str = "/var/lib/sentinel/appliance.toml";

/// A partially-specified interface (fields filled in incrementally).
#[derive(Debug, Clone, Default)]
struct IfaceDraft {
    hw_id: Option<String>,
    offload: std::collections::BTreeMap<String, bool>,
    // Documentary label + administrative disable.
    description: Option<String>,
    disabled: Option<bool>,
    zone: Option<String>,
    address: Option<String>,
    address6: Option<String>,
    /// Port security (B12): the MAC this port is bound to, and the addresses it
    /// may send from.
    bind_mac: Option<String>,
    bind_addresses: Vec<String>,
    /// B13: what this port may send, in megabits per second.
    ingress_limit: Option<u32>,
    pd_from: Option<String>,
    pd_subnet: Option<u8>,
    parent: Option<String>,
    vlan: Option<u16>,
    // 802.1ad QinQ tag protocol on a VLAN subinterface, and the MACVLAN mode on
    // a `type = macvlan` pseudo-NIC (roadmap C14).
    vlan_protocol: Option<String>,
    macvlan_mode: Option<String>,
    // MACsec (802.1AE) pre-shared key + peer MAC on a `type = macsec` link (C14).
    macsec_key: Option<String>,
    macsec_peer: Option<String>,
    // A built-in DHCP server serving this interface's static subnet.
    dhcp_server: Option<DhcpServerDraft>,
    // An IPv6 Router Advertiser (SLAAC) on this interface.
    router_advert: Option<RouterAdvertDraft>,
    // Virtual L2 device kind (bridge/bond/wireguard) + bond mode, the member NICs
    // enslaved to a bridge/bond, and (for a vlan-aware bridge) the filtering flag /
    // per-port tagged+untagged VLAN membership.
    if_type: Option<IfaceType>,
    members: Vec<String>,
    bond_mode: Option<String>,
    vlan_aware: Option<bool>,
    vlan_tagged: Vec<u16>,
    vlan_untagged: Option<u16>,
    // Link tunables.
    mtu: Option<u16>,
    /// TCP MSS clamp on this link (`<bytes>` or `pmtu`).
    mss: Option<String>,
    mac: Option<String>,
    // Per-link kernel behaviour and DHCP-client identity. These four carry no
    // "partially specified" state a draft would have to model — every field is
    // already an `Option` or a `bool` that defaults to the kernel's own choice —
    // so the draft holds the committed types rather than four parallel `*Draft`
    // structs that would differ from them only in name.
    vti_key: Option<u32>,
    wireless: Option<WirelessDraft>,
    wwan: Option<WwanDraft>,
    ethernet: Ethernet,
    bridge: BridgeOptions,
    bridge_port: BridgePort,
    bond: BondOptions,
    mirror_ingress: Option<String>,
    mirror_egress: Option<String>,
    ip: IpOptions,
    ipv6: Ip6Options,
    dhcp: DhcpClient,
    dhcpv6: Dhcp6Client,
    // Kernel tunnel (type = gre/ipip/gretap): endpoint addresses + GRE key + TTL.
    local: Option<String>,
    remote: Option<String>,
    tunnel_key: Option<u32>,
    ttl: Option<u8>,
    // Egress traffic shaping (cake / fq_codel).
    qos: Option<QosDraft>,
    // PPPoE client (a `type = pppoe` uplink): credentials + tunables.
    pppoe: Option<PppoeDraft>,
}

impl IfaceDraft {
    /// Mutable access to the DHCP-server sub-draft, enabling it (inserting a
    /// default) if not yet present. Setting any `dhcp-server` field first turns
    /// the server on, mirroring how the first peer field creates the peer.
    fn dhcp_mut(&mut self) -> &mut DhcpServerDraft {
        self.dhcp_server
            .get_or_insert_with(DhcpServerDraft::default)
    }

    /// Mutable access to the RA sub-draft, enabling it (inserting a default) if
    /// not yet present — the first `router-advert` field turns the advertiser
    /// on, mirroring `dhcp_mut`.
    fn ra_mut(&mut self) -> &mut RouterAdvertDraft {
        self.router_advert
            .get_or_insert_with(RouterAdvertDraft::default)
    }

    /// Mutable access to the PPPoE sub-draft, inserting a default if not yet
    /// present — the first `pppoe` field creates it, mirroring `dhcp_mut`.
    fn pppoe_mut(&mut self) -> &mut PppoeDraft {
        self.pppoe.get_or_insert_with(PppoeDraft::default)
    }

    /// Mutable access to the wireless sub-draft, inserting a default if not yet
    /// present — the first `wireless` field creates the radio, mirroring
    /// `pppoe_mut`.
    fn wireless_mut(&mut self) -> &mut WirelessDraft {
        self.wireless.get_or_insert_with(WirelessDraft::default)
    }

    /// Mutable access to the cellular sub-draft, inserting a default if not yet
    /// present.
    fn wwan_mut(&mut self) -> &mut WwanDraft {
        self.wwan.get_or_insert_with(WwanDraft::default)
    }

    /// Mutable access to the QoS sub-draft, inserting a default if not yet
    /// present — the first `qos` field creates it, mirroring `pppoe_mut`.
    fn qos_mut(&mut self) -> &mut QosDraft {
        self.qos.get_or_insert_with(QosDraft::default)
    }
}

/// A partially-specified QoS block (fields filled in incrementally). With no
/// discipline it is cake ([`QosDiscipline::default`]); the rest are
/// per-discipline knobs validated at materialize time by
/// [`crate::config::validate_qos`].
#[derive(Debug, Clone, Default)]
struct QosDraft {
    discipline: Option<QosDiscipline>,
    bandwidth: Option<String>,
    rtt: Option<String>,
    nat: bool,
    ack_filter: bool,
    diffserv: Option<String>,
    target: Option<String>,
    interval: Option<String>,
    limit: Option<u32>,
}

/// A partially-specified PPPoE client (fields filled in incrementally).
#[derive(Debug, Clone, Default)]
struct PppoeDraft {
    username: Option<String>,
    password: Option<String>,
    service_name: Option<String>,
    ac_name: Option<String>,
    mru: Option<u16>,
}

/// A partially-specified cellular bearer. `apn` is required on the committed
/// type, so it is optional here and materialises to an empty string that
/// `validate` rejects by name.
#[derive(Debug, Clone, Default)]
struct WwanDraft {
    apn: Option<String>,
    username: Option<String>,
    password: Option<String>,
    pin: Option<String>,
    ip_type: Option<String>,
}

/// A partially-specified wireless radio. `mode` and `ssid` are required on the
/// committed type, so they are optional here and materialise to empty strings
/// that `validate` rejects by name — the same shape [`PppoeDraft`] uses.
#[derive(Debug, Clone, Default)]
struct WirelessDraft {
    mode: Option<String>,
    ssid: Option<String>,
    country: Option<String>,
    channel: Option<u8>,
    band: Option<String>,
    hide_ssid: bool,
    isolate_stations: bool,
    max_stations: Option<u16>,
    wpa_mode: Option<String>,
    wpa_passphrase: Option<String>,
}

/// A partially-specified DHCP server (fields filled in incrementally).
#[derive(Debug, Clone, Default)]
struct DhcpServerDraft {
    pool_offset: Option<u32>,
    pool_size: Option<u32>,
    dns: Vec<String>,
    lease_time: Option<u32>,
    default_router: Option<String>,
    domain: Option<String>,
    // Static reservations, keyed by their CLI name in configuration order.
    static_mappings: Vec<(String, StaticLeaseDraft)>,
}

/// A partially-specified static DHCP reservation (mac + ip filled in
/// incrementally, keyed by name in the parent [`DhcpServerDraft`]).
#[derive(Debug, Clone, Default)]
struct StaticLeaseDraft {
    mac: Option<String>,
    ip: Option<String>,
}

impl DhcpServerDraft {
    /// Mutable access to the static reservation named `name`, inserting it if new
    /// (reservations are keyed by their CLI name in configuration order).
    fn static_lease_mut(&mut self, name: &str) -> &mut StaticLeaseDraft {
        if let Some(i) = self.static_mappings.iter().position(|(n, _)| n == name) {
            return &mut self.static_mappings[i].1;
        }
        self.static_mappings
            .push((name.to_string(), StaticLeaseDraft::default()));
        &mut self.static_mappings.last_mut().unwrap().1
    }
}

/// A partially-specified IPv6 Router Advertiser (fields filled in incrementally).
#[derive(Debug, Clone, Default)]
struct RouterAdvertDraft {
    prefixes: Vec<String>,
    dns: Vec<String>,
    managed: bool,
    other_config: bool,
    router_lifetime: Option<u32>,
    dhcp6_pool: Option<Dhcp6Pool>,
}

impl RouterAdvertDraft {
    /// Mutable access to the stateful-DHCPv6 pool sub-draft, inserting an empty one
    /// (blank endpoints) if not yet present — the first `dhcp6-pool` field creates
    /// it; commit-time validation rejects a still-incomplete pool.
    fn dhcp6_pool_mut(&mut self) -> &mut Dhcp6Pool {
        self.dhcp6_pool.get_or_insert_with(|| Dhcp6Pool {
            start: String::new(),
            end: String::new(),
            lease_time: None,
        })
    }
}

/// A partially-specified WireGuard peer (keyed by its public key in the draft).
#[derive(Debug, Clone, Default)]
struct PeerDraft {
    allowed_ips: Vec<String>,
    endpoint: Option<String>,
    persistent_keepalive: Option<u16>,
    preshared_key: Option<String>,
}

/// A partially-specified rule.
#[derive(Debug, Clone, Default)]
struct RuleDraft {
    description: Option<String>,
    disabled: Option<bool>,
    from: Option<String>,
    to: Option<String>,
    action: Option<Action>,
    proto: Option<Proto>,
    port: Vec<PortSpec>,
    icmp_type: Option<String>,
    source_mac_group: Option<String>,
    interface_group: Option<String>,
    family: Option<String>,
    direction: Option<String>,
    log: Option<bool>,
    source: Option<String>,
    source_group: Option<String>,
    destination: Option<String>,
    destination_group: Option<String>,
    limit: Option<u32>,
    burst: Option<u32>,
    port_group: Option<String>,
    schedule: Option<Schedule>,
}

impl RuleDraft {
    /// Mutable access to the schedule sub-draft, inserting an empty one (no days,
    /// blank window) if not yet present — commit-time validation rejects a still-
    /// incomplete schedule.
    fn schedule_mut(&mut self) -> &mut Schedule {
        self.schedule.get_or_insert_with(|| Schedule {
            days: Vec::new(),
            start: String::new(),
            end: String::new(),
        })
    }
}

/// A partially-specified source-NAT (masquerade) rule.
#[derive(Debug, Clone, Default)]
struct NatSrcDraft {
    to: Option<String>,
    description: Option<String>,
    disabled: Option<bool>,
    zone: Option<String>,
    cgnat_block_size: Option<u16>,
    cgnat_base_port: Option<u16>,
}

/// A partially-specified destination-NAT (port-forward) rule.
#[derive(Debug, Clone, Default)]
struct NatDstDraft {
    description: Option<String>,
    disabled: Option<bool>,
    zone: Option<String>,
    proto: Option<Proto>,
    port: Option<u16>,
    to: Option<String>,
    hairpin: bool,
}

/// A partially-specified load-balanced service (roadmap C22).
///
/// The backend pool is a plain list rather than a named sub-tree: a backend has
/// no properties of its own beyond `ip[:port]`, so naming each one would add a
/// level of nesting that carries no information.
#[derive(Debug, Clone, Default)]
struct LbDraft {
    description: Option<String>,
    disabled: Option<bool>,
    zone: Option<String>,
    vip: Option<String>,
    proto: Option<Proto>,
    port: Option<u16>,
    backends: Vec<String>,
}

/// A partially-specified NPTv6 (RFC 6296) prefix-translation rule.
#[derive(Debug, Clone, Default)]
struct NatNpt66Draft {
    description: Option<String>,
    interface: Option<String>,
    internal: Option<String>,
    external: Option<String>,
}

/// A partially-specified per-zone posture override.
#[derive(Debug, Clone, Default)]
struct ZoneDraft {
    local: bool,
    description: Option<String>,
    stateful: Option<bool>,
    block_icmp: Option<bool>,
    blocklist: Vec<String>,
    default_action: Option<Action>,
    log: Option<bool>,
    source_validation: Option<SourceValidation>,
    geoip_block: Vec<String>,
}

/// The candidate's global firewall posture. `None` fields fall back to the
/// [`Firewall`] defaults at materialize time; the blocklist is just a set of
/// entries.
#[derive(Debug, Clone, Default)]
struct FirewallDraft {
    conntrack: crate::config::ConntrackTimeouts,
    stateful: Option<bool>,
    block_icmp: Option<bool>,
    blocklist: Vec<String>,
    default_action: Option<Action>,
    log: Option<bool>,
    /// Global only — the data plane cannot know the zone of a packet it failed to
    /// parse, so there is no per-zone counterpart in [`ZoneDraft`].
    fail_closed: Option<bool>,
    /// Source-address validation (uRPF) every zone inherits.
    source_validation: Option<SourceValidation>,
    /// ISO country codes dropped everywhere (roadmap C15 GeoIP).
    geoip_block: Vec<String>,
    /// TCP ports a SYN proxy stands in front of (roadmap C15).
    syn_protect: Vec<crate::config::SynProtect>,
}

/// A partially-specified static route (keyed by its prefix).
#[derive(Debug, Clone, Default)]
struct StaticDraft {
    via: Option<String>,
    dev: Option<String>,
    metric: Option<u32>,
    vrf: Option<String>,
    blackhole: bool,
    distance: Option<u32>,
}

/// The candidate's BGP configuration — the full surface Wren's `[bgp]` accepts.
#[derive(Debug, Clone, Default)]
struct BgpDraft {
    local_as: Option<u32>,
    /// A3: whether the rules peers advertise are enforced, and the broadest
    /// prefix one may carry.
    flowspec_enforce: Option<bool>,
    flowspec_min_prefix: Option<u8>,
    router_id: Option<String>,
    hold_time: Option<u16>,
    network: Vec<String>,
    redistribute: Vec<String>,
    cluster_id: Option<String>,
    confederation_id: Option<u32>,
    confederation_members: Vec<u32>,
    community: Vec<String>,
    large_community: Vec<String>,
    ext_community: Vec<String>,
    multipath: Option<usize>,
    rpki_reject_invalid: bool,
    ebgp_require_policy: bool,
    fast_external_failover: Option<bool>,
    vrf: Option<String>,
    /// The RTR validating cache (`server`, `refresh`), if set.
    rtr: RtrDraft,
    /// Address aggregates, keyed by prefix.
    aggregate: Vec<(String, bool)>,
    /// Static RPKI ROAs, keyed by prefix.
    roa: Vec<(String, RoaDraft)>,
    /// Peers, keyed by address.
    neighbors: Vec<(String, NeighborDraft)>,
}

/// The RTR validating cache draft (`[protocols.bgp.rtr]`).
#[derive(Debug, Clone, Default)]
struct RtrDraft {
    server: Option<String>,
    refresh: Option<u32>,
}

impl RtrDraft {
    fn is_empty(&self) -> bool {
        self.server.is_none() && self.refresh.is_none()
    }
}

/// One static ROA's non-key fields (keyed by prefix in [`BgpDraft::roa`]).
#[derive(Debug, Clone, Default)]
struct RoaDraft {
    max_length: Option<u8>,
    origin_as: Option<u32>,
}

/// A partially-specified BGP neighbor (keyed by its address). Boolean flags
/// default off; `remote-as` is required to materialize.
#[derive(Debug, Clone, Default)]
struct NeighborDraft {
    remote_as: Option<u32>,
    passive: bool,
    route_reflector_client: bool,
    ttl_security: Option<u8>,
    password: Option<String>,
    ao_key: Option<String>,
    ao_key_id: Option<u8>,
    max_prefix: Option<u32>,
    default_originate: bool,
    add_path: bool,
    extended_nexthop: bool,
    evpn: bool,
    flowspec: bool,
    srpolicy: bool,
    link_state: bool,
    import: Option<String>,
    export: Option<String>,
    role: Option<String>,
    bfd: bool,
    bfd_auth_type: Option<String>,
    bfd_auth_key_id: Option<u8>,
    bfd_auth_key: Option<String>,
    bfd_multihop: Option<bool>,
    bfd_min_ttl: Option<u8>,
    local_as: Option<u32>,
    update_source: Option<String>,
    ebgp_multihop: Option<u8>,
    description: Option<String>,
    shutdown: bool,
    hold_time: Option<u16>,
}

impl BgpDraft {
    /// True when nothing has been set — lets `[protocols.bgp]` stay absent.
    fn is_empty(&self) -> bool {
        self.local_as.is_none()
            && self.router_id.is_none()
            && self.hold_time.is_none()
            && self.network.is_empty()
            && self.redistribute.is_empty()
            && self.cluster_id.is_none()
            && self.confederation_id.is_none()
            && self.confederation_members.is_empty()
            && self.community.is_empty()
            && self.large_community.is_empty()
            && self.ext_community.is_empty()
            && self.multipath.is_none()
            && !self.rpki_reject_invalid
            && !self.ebgp_require_policy
            && self.fast_external_failover.is_none()
            && self.vrf.is_none()
            && self.rtr.is_empty()
            && self.aggregate.is_empty()
            && self.roa.is_empty()
            && self.neighbors.is_empty()
    }
}

/// A partially-specified route filter (keyed by name in [`Draft::filters`]).
#[derive(Debug, Clone, Default)]
struct FilterDraft {
    default: Option<String>,
    /// Rules keyed by an integer index, kept sorted by that index.
    rules: Vec<(u32, FilterRuleDraft)>,
}

/// One filter rule's fields (keyed by an integer index in [`FilterDraft::rules`]).
#[derive(Debug, Clone, Default)]
struct FilterRuleDraft {
    /// The named `[[policy.prefix-list]]` this rule matches (`match prefix-list`).
    match_prefix_list: Option<String>,
    prefix: Vec<String>,
    protocol: Option<String>,
    metric_le: Option<u32>,
    metric_ge: Option<u32>,
    set_metric: Option<u32>,
    add_metric: Option<i64>,
    set_preference: Option<u32>,
    set_next_hop: Option<String>,
    set_community: Vec<String>,
    add_community: Vec<String>,
    set_large_community: Vec<String>,
    add_large_community: Vec<String>,
    set_ext_community: Vec<String>,
    add_ext_community: Vec<String>,
    action: Option<String>,
}

impl FilterDraft {
    /// Mutable access to the rule at index `idx`, inserting it (kept sorted by
    /// index) if new.
    fn rule_mut(&mut self, idx: u32) -> &mut FilterRuleDraft {
        if let Some(i) = self.rules.iter().position(|(n, _)| *n == idx) {
            return &mut self.rules[i].1;
        }
        self.rules.push((idx, FilterRuleDraft::default()));
        self.rules.sort_by_key(|(n, _)| *n);
        let i = self.rules.iter().position(|(n, _)| *n == idx).unwrap();
        &mut self.rules[i].1
    }
}

/// A partially-specified prefix-list (keyed by name in [`Draft::prefix_lists`]).
#[derive(Debug, Clone, Default)]
struct PrefixListDraft {
    /// Entries keyed by their sequence number, kept sorted by it.
    entries: Vec<(u32, PrefixEntryDraft)>,
}

/// One prefix-list entry's fields (keyed by `seq` in [`PrefixListDraft::entries`]).
#[derive(Debug, Clone, Default)]
struct PrefixEntryDraft {
    prefix: Option<String>,
    ge: Option<u8>,
    le: Option<u8>,
}

impl PrefixListDraft {
    /// Mutable access to the entry at sequence `seq`, inserting it (kept sorted
    /// by `seq`) if new.
    fn entry_mut(&mut self, seq: u32) -> &mut PrefixEntryDraft {
        if let Some(i) = self.entries.iter().position(|(n, _)| *n == seq) {
            return &mut self.entries[i].1;
        }
        self.entries.push((seq, PrefixEntryDraft::default()));
        self.entries.sort_by_key(|(n, _)| *n);
        let i = self.entries.iter().position(|(n, _)| *n == seq).unwrap();
        &mut self.entries[i].1
    }
}

/// The candidate's OSPFv2/OSPFv3 configuration. A superset draft shared by both
/// (`ospf` / `ospf3`); the CLI grammar only offers each protocol its own valid
/// fields (e.g. auth / stub-areas / timers / vrf are OSPFv2-only, `instance-id`
/// is OSPFv3-only), and materialize/emission read only the relevant subset.
#[derive(Debug, Clone, Default)]
struct OspfDraft {
    interfaces: Vec<String>,
    /// Per-interface areas, keyed by interface name (`interface <name> area <id>`).
    interface_areas: Vec<(String, Option<String>)>,
    area: Option<String>,
    router_priority: Option<u8>,
    cost: Option<u16>,
    network_type: Option<String>,
    passive_interfaces: Vec<String>,
    redistribute: Vec<String>,
    redistribute_metric: Option<u32>,
    stub_areas: Vec<String>,
    stub_default_cost: Option<u32>,
    nssa_areas: Vec<String>,
    totally_stubby_areas: Vec<String>,
    totally_nssa_areas: Vec<String>,
    nssa_default_areas: Vec<String>,
    auth_type: Option<String>,
    auth_key: Option<String>,
    auth_key_id: Option<u8>,
    auth_replay_protection: Option<bool>,
    hello_interval: Option<u16>,
    dead_interval: Option<u32>,
    graceful_restart: bool,
    graceful_restart_period: Option<u32>,
    instance_id: Option<u8>,
    bfd: bool,
    vrf: Option<String>,
    /// OSPFv2 only.
    secondary_subnets: Option<bool>,
    mtu_ignore: bool,
}

impl OspfDraft {
    /// True when nothing has been set — lets `[protocols.ospf]` stay absent.
    fn is_empty(&self) -> bool {
        self.interfaces.is_empty()
            && self.interface_areas.is_empty()
            && self.area.is_none()
            && self.router_priority.is_none()
            && self.cost.is_none()
            && self.network_type.is_none()
            && self.passive_interfaces.is_empty()
            && self.redistribute.is_empty()
            && self.redistribute_metric.is_none()
            && self.stub_areas.is_empty()
            && self.stub_default_cost.is_none()
            && self.nssa_areas.is_empty()
            && self.totally_stubby_areas.is_empty()
            && self.totally_nssa_areas.is_empty()
            && self.nssa_default_areas.is_empty()
            && self.auth_type.is_none()
            && self.auth_key.is_none()
            && self.auth_key_id.is_none()
            && self.auth_replay_protection.is_none()
            && self.hello_interval.is_none()
            && self.dead_interval.is_none()
            && !self.graceful_restart
            && self.graceful_restart_period.is_none()
            && self.instance_id.is_none()
            && !self.bfd
            && self.secondary_subnets.is_none()
            && !self.mtu_ignore
            && self.vrf.is_none()
    }

    /// Mutable access to the per-interface area entry for `name`, inserting it.
    fn interface_area_mut(&mut self, name: &str) -> &mut Option<String> {
        if let Some(i) = self.interface_areas.iter().position(|(n, _)| n == name) {
            return &mut self.interface_areas[i].1;
        }
        self.interface_areas.push((name.to_string(), None));
        &mut self.interface_areas.last_mut().unwrap().1
    }
}

/// A RIP-family draft (RIPv2 / RIPng / Babel — same knobs). `network` /
/// `router_id` are Babel-only and `bfd` / `vrf` are RIP+Babel-only; the CLI
/// grammar restricts them and emission only writes what the target accepts.
#[derive(Debug, Clone, Default)]
struct RipDraft {
    interfaces: Vec<String>,
    redistribute: Vec<String>,
    redistribute_metric: Option<u32>,
    network: Vec<String>,
    router_id: Option<String>,
    bfd: bool,
    vrf: Option<String>,
    /// Per-interface receive costs (`babel interface <name> rxcost <n>`).
    interface_costs: Vec<(String, Option<u16>)>,
    /// What Babel keeps at most.
    max_neighbors: Option<u32>,
    max_routes: Option<u32>,
    max_routes_per_neighbor: Option<u32>,
}

impl RipDraft {
    fn is_empty(&self) -> bool {
        self.interfaces.is_empty()
            && self.redistribute.is_empty()
            && self.redistribute_metric.is_none()
            && self.network.is_empty()
            && self.router_id.is_none()
            && !self.bfd
            && self.vrf.is_none()
            && self.interface_costs.is_empty()
            && self.max_neighbors.is_none()
            && self.max_routes.is_none()
            && self.max_routes_per_neighbor.is_none()
    }

    /// The Babel limit named by its CLI word.
    fn limit_mut(&mut self, limit: &str) -> &mut Option<u32> {
        match limit {
            "max-neighbors" => &mut self.max_neighbors,
            "max-routes" => &mut self.max_routes,
            _ => &mut self.max_routes_per_neighbor,
        }
    }

    /// Mutable access to the cost entry of one interface, inserting it.
    fn interface_cost_mut(&mut self, name: &str) -> &mut Option<u16> {
        if let Some(i) = self.interface_costs.iter().position(|(n, _)| n == name) {
            return &mut self.interface_costs[i].1;
        }
        self.interface_costs.push((name.to_string(), None));
        &mut self.interface_costs.last_mut().unwrap().1
    }
}

/// Build a [`RipDraft`] from a saved RIP-family config section.
fn rip_to_draft(r: &Rip) -> RipDraft {
    RipDraft {
        interfaces: r.interfaces.clone(),
        redistribute: r.redistribute.clone(),
        redistribute_metric: r.redistribute_metric,
        network: r.network.clone(),
        router_id: r.router_id.clone(),
        bfd: r.bfd,
        vrf: r.vrf.clone(),
        interface_costs: r
            .interface
            .iter()
            .map(|i| (i.name.clone(), i.rxcost))
            .collect(),
        max_neighbors: r.max_neighbors,
        max_routes: r.max_routes,
        max_routes_per_neighbor: r.max_routes_per_neighbor,
    }
}

/// Build an [`OspfDraft`] from a saved `[protocols.ospf]` (OSPFv2) section.
fn ospf_to_draft(o: &Ospf) -> OspfDraft {
    OspfDraft {
        interfaces: o.interfaces.clone(),
        interface_areas: o
            .interface
            .iter()
            .map(|i| (i.name.clone(), i.area.clone()))
            .collect(),
        area: o.area.clone(),
        router_priority: o.router_priority,
        cost: o.cost,
        network_type: o.network_type.clone(),
        passive_interfaces: o.passive_interfaces.clone(),
        redistribute: o.redistribute.clone(),
        redistribute_metric: o.redistribute_metric,
        stub_areas: o.stub_areas.clone(),
        stub_default_cost: o.stub_default_cost,
        nssa_areas: o.nssa_areas.clone(),
        totally_stubby_areas: o.totally_stubby_areas.clone(),
        totally_nssa_areas: o.totally_nssa_areas.clone(),
        nssa_default_areas: o.nssa_default_areas.clone(),
        auth_type: o.auth_type.clone(),
        auth_key: o.auth_key.clone(),
        auth_key_id: o.auth_key_id,
        auth_replay_protection: o.auth_replay_protection,
        hello_interval: o.hello_interval,
        dead_interval: o.dead_interval,
        graceful_restart: o.graceful_restart,
        graceful_restart_period: o.graceful_restart_period,
        instance_id: None,
        secondary_subnets: o.secondary_subnets,
        mtu_ignore: o.mtu_ignore,
        bfd: o.bfd,
        vrf: o.vrf.clone(),
    }
}

/// Build an [`OspfDraft`] from a saved `[protocols.ospf3]` (OSPFv3) section.
fn ospf3_to_draft(o: &Ospf3) -> OspfDraft {
    OspfDraft {
        interfaces: o.interfaces.clone(),
        interface_areas: o
            .interface
            .iter()
            .map(|i| (i.name.clone(), i.area.clone()))
            .collect(),
        area: o.area.clone(),
        router_priority: o.router_priority,
        cost: o.cost,
        network_type: o.network_type.clone(),
        redistribute: o.redistribute.clone(),
        redistribute_metric: o.redistribute_metric,
        instance_id: o.instance_id,
        mtu_ignore: o.mtu_ignore,
        bfd: o.bfd,
        ..OspfDraft::default()
    }
}

/// Build a [`BgpDraft`] from a saved `[protocols.bgp]` section.
fn bgp_to_draft(b: &Bgp) -> BgpDraft {
    BgpDraft {
        local_as: Some(b.local_as),
        router_id: b.router_id.clone(),
        hold_time: b.hold_time,
        // Only carried when set, so a round-trip never renders the default back
        // as though somebody had chosen it.
        flowspec_enforce: b.flowspec_enforce.then_some(true),
        flowspec_min_prefix: b.flowspec_min_prefix,
        network: b.network.clone(),
        redistribute: b.redistribute.clone(),
        cluster_id: b.cluster_id.clone(),
        confederation_id: b.confederation_id,
        confederation_members: b.confederation_members.clone(),
        community: b.community.clone(),
        large_community: b.large_community.clone(),
        ext_community: b.ext_community.clone(),
        multipath: b.multipath,
        rpki_reject_invalid: b.rpki_reject_invalid,
        ebgp_require_policy: b.ebgp_require_policy,
        fast_external_failover: b.fast_external_failover,
        vrf: b.vrf.clone(),
        rtr: b.rtr.as_ref().map_or_else(RtrDraft::default, |r| RtrDraft {
            server: Some(r.server.clone()),
            refresh: r.refresh,
        }),
        aggregate: b
            .aggregate
            .iter()
            .map(|a| (a.prefix.clone(), a.summary_only))
            .collect(),
        roa: b
            .roa
            .iter()
            .map(|r| {
                (
                    r.prefix.clone(),
                    RoaDraft {
                        max_length: r.max_length,
                        origin_as: Some(r.origin_as),
                    },
                )
            })
            .collect(),
        neighbors: b
            .neighbors
            .iter()
            .map(|n| (n.address.clone(), neighbor_to_draft(n)))
            .collect(),
    }
}

/// Build a [`NeighborDraft`] from a saved BGP neighbour.
fn neighbor_to_draft(n: &BgpNeighbor) -> NeighborDraft {
    NeighborDraft {
        remote_as: Some(n.remote_as),
        passive: n.passive,
        route_reflector_client: n.route_reflector_client,
        ttl_security: n.ttl_security,
        password: n.password.clone(),
        ao_key: n.ao_key.clone(),
        ao_key_id: n.ao_key_id,
        max_prefix: n.max_prefix,
        default_originate: n.default_originate,
        add_path: n.add_path,
        extended_nexthop: n.extended_nexthop,
        evpn: n.evpn,
        flowspec: n.flowspec,
        srpolicy: n.srpolicy,
        link_state: n.link_state,
        import: n.import.clone(),
        export: n.export.clone(),
        role: n.role.clone(),
        bfd: n.bfd,
        bfd_auth_type: n.bfd_auth_type.clone(),
        bfd_auth_key_id: n.bfd_auth_key_id,
        bfd_auth_key: n.bfd_auth_key.clone(),
        bfd_multihop: n.bfd_multihop,
        bfd_min_ttl: n.bfd_min_ttl,
        local_as: n.local_as,
        update_source: n.update_source.clone(),
        ebgp_multihop: n.ebgp_multihop,
        description: n.description.clone(),
        shutdown: n.shutdown,
        hold_time: n.hold_time,
    }
}

/// Build a [`FilterDraft`] from a saved `[[policy.route-map]]`. Each rule keeps
/// its explicit `seq` (VyOS rule number); a legacy rule with no number falls
/// back to its 1-based position.
fn filter_to_draft(f: &Filter) -> FilterDraft {
    FilterDraft {
        default: f.default.clone(),
        rules: f
            .rules
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let idx = if r.seq != 0 { r.seq } else { (i + 1) as u32 };
                (
                    idx,
                    FilterRuleDraft {
                        match_prefix_list: r.match_prefix_list.clone(),
                        prefix: r.prefix.clone(),
                        protocol: r.protocol.clone(),
                        metric_le: r.metric_le,
                        metric_ge: r.metric_ge,
                        set_metric: r.set_metric,
                        add_metric: r.add_metric,
                        set_preference: r.set_preference,
                        set_next_hop: r.set_next_hop.clone(),
                        set_community: r.set_community.clone().unwrap_or_default(),
                        add_community: r.add_community.clone(),
                        set_large_community: r.set_large_community.clone().unwrap_or_default(),
                        add_large_community: r.add_large_community.clone(),
                        set_ext_community: r.set_ext_community.clone().unwrap_or_default(),
                        add_ext_community: r.add_ext_community.clone(),
                        action: Some(r.action.clone()),
                    },
                )
            })
            .collect(),
    }
}

/// Materialize a [`BgpDraft`] into a validated [`Bgp`]. `local-as` is required.
fn bgp_from_draft(d: &BgpDraft) -> Result<Bgp> {
    Ok(Bgp {
        local_as: d
            .local_as
            .ok_or_else(|| anyhow::anyhow!("protocols bgp: local-as not set"))?,
        router_id: d.router_id.clone(),
        hold_time: d.hold_time,
        flowspec_enforce: d.flowspec_enforce.unwrap_or(false),
        flowspec_min_prefix: d.flowspec_min_prefix,
        network: d.network.clone(),
        redistribute: d.redistribute.clone(),
        cluster_id: d.cluster_id.clone(),
        confederation_id: d.confederation_id,
        confederation_members: d.confederation_members.clone(),
        community: d.community.clone(),
        large_community: d.large_community.clone(),
        ext_community: d.ext_community.clone(),
        multipath: d.multipath,
        aggregate: d
            .aggregate
            .iter()
            .map(|(prefix, summary_only)| BgpAggregate {
                prefix: prefix.clone(),
                summary_only: *summary_only,
            })
            .collect(),
        roa: d
            .roa
            .iter()
            .map(|(prefix, r)| {
                Ok(BgpRoa {
                    prefix: prefix.clone(),
                    max_length: r.max_length,
                    origin_as: r.origin_as.ok_or_else(|| {
                        anyhow::anyhow!("protocols bgp roa {prefix:?}: origin-as not set")
                    })?,
                })
            })
            .collect::<Result<Vec<_>>>()?,
        // A refresh interval on its own has nothing to refresh. Dropping it
        // here silently was worse than refusing it: the session displayed the
        // setting, the commit accepted it, and the saved file did not have it.
        rtr: match (d.rtr.server.as_ref(), d.rtr.refresh) {
            (Some(server), refresh) => Some(BgpRtr {
                server: server.clone(),
                refresh,
            }),
            (None, Some(_)) => bail!(
                "protocols bgp rpki rtr-refresh: there is no validating cache to \
                 refresh — set `protocols bgp rpki rtr <host:port>` as well"
            ),
            (None, None) => None,
        },
        rpki_reject_invalid: d.rpki_reject_invalid,
        ebgp_require_policy: d.ebgp_require_policy,
        fast_external_failover: d.fast_external_failover,
        vrf: d.vrf.clone(),
        neighbors: d
            .neighbors
            .iter()
            .map(|(address, n)| neighbor_from_draft(address, n))
            .collect::<Result<Vec<_>>>()?,
    })
}

/// Materialize a [`NeighborDraft`] into a [`BgpNeighbor`]. `remote-as` is
/// required.
fn neighbor_from_draft(address: &str, n: &NeighborDraft) -> Result<BgpNeighbor> {
    Ok(BgpNeighbor {
        address: address.to_string(),
        remote_as: n.remote_as.ok_or_else(|| {
            anyhow::anyhow!("protocols bgp neighbor {address:?}: remote-as not set")
        })?,
        passive: n.passive,
        route_reflector_client: n.route_reflector_client,
        ttl_security: n.ttl_security,
        password: n.password.clone(),
        ao_key: n.ao_key.clone(),
        ao_key_id: n.ao_key_id,
        max_prefix: n.max_prefix,
        default_originate: n.default_originate,
        add_path: n.add_path,
        extended_nexthop: n.extended_nexthop,
        evpn: n.evpn,
        flowspec: n.flowspec,
        srpolicy: n.srpolicy,
        link_state: n.link_state,
        import: n.import.clone(),
        export: n.export.clone(),
        role: n.role.clone(),
        bfd: n.bfd,
        bfd_auth_type: n.bfd_auth_type.clone(),
        bfd_auth_key_id: n.bfd_auth_key_id,
        bfd_auth_key: n.bfd_auth_key.clone(),
        bfd_multihop: n.bfd_multihop,
        bfd_min_ttl: n.bfd_min_ttl,
        local_as: n.local_as,
        update_source: n.update_source.clone(),
        ebgp_multihop: n.ebgp_multihop,
        description: n.description.clone(),
        shutdown: n.shutdown,
        hold_time: n.hold_time,
    })
}

/// Materialize a [`FilterDraft`] into a [`Filter`]. Every rule needs an `action`.
fn filter_from_draft(name: &str, d: &FilterDraft) -> Result<Filter> {
    let some_if = |v: &[String]| (!v.is_empty()).then(|| v.to_vec());
    Ok(Filter {
        name: name.to_string(),
        default: d.default.clone(),
        rules: d
            .rules
            .iter()
            .map(|(idx, r)| {
                Ok(FilterRule {
                    seq: *idx,
                    match_prefix_list: r.match_prefix_list.clone(),
                    prefix: r.prefix.clone(),
                    protocol: r.protocol.clone(),
                    metric_le: r.metric_le,
                    metric_ge: r.metric_ge,
                    set_metric: r.set_metric,
                    add_metric: r.add_metric,
                    set_preference: r.set_preference,
                    set_next_hop: r.set_next_hop.clone(),
                    set_community: some_if(&r.set_community),
                    add_community: r.add_community.clone(),
                    set_large_community: some_if(&r.set_large_community),
                    add_large_community: r.add_large_community.clone(),
                    set_ext_community: some_if(&r.set_ext_community),
                    add_ext_community: r.add_ext_community.clone(),
                    action: r.action.clone().ok_or_else(|| {
                        anyhow::anyhow!("policy route-map {name:?} rule {idx}: action not set")
                    })?,
                })
            })
            .collect::<Result<Vec<_>>>()?,
    })
}

/// Build a [`PrefixListDraft`] from a saved `[[policy.prefix-list]]`.
fn prefix_list_to_draft(pl: &PrefixList) -> PrefixListDraft {
    PrefixListDraft {
        entries: pl
            .entries
            .iter()
            .map(|e| {
                (
                    e.seq,
                    PrefixEntryDraft {
                        prefix: Some(e.prefix.clone()),
                        ge: e.ge,
                        le: e.le,
                    },
                )
            })
            .collect(),
    }
}

/// Materialize a [`PrefixListDraft`] into a [`PrefixList`]. Every entry needs a
/// base prefix; `ge`/`le` bounds are optional.
fn prefix_list_from_draft(name: &str, d: &PrefixListDraft) -> Result<PrefixList> {
    Ok(PrefixList {
        name: name.to_string(),
        entries: d
            .entries
            .iter()
            .map(|(seq, e)| {
                Ok(PrefixEntry {
                    seq: *seq,
                    prefix: e.prefix.clone().ok_or_else(|| {
                        anyhow::anyhow!("policy prefix-list {name:?} rule {seq}: prefix not set")
                    })?,
                    ge: e.ge,
                    le: e.le,
                })
            })
            .collect::<Result<Vec<_>>>()?,
    })
}

/// An IS-IS draft.
#[derive(Debug, Clone, Default)]
struct IsisDraft {
    interfaces: Vec<String>,
    system_id: Option<String>,
    area: Option<String>,
    level: Option<String>,
    priority: Option<u8>,
    metric: Option<u32>,
    hello_interval: Option<u64>,
    network_type: Option<String>,
    redistribute: Vec<String>,
    redistribute_metric: Option<u32>,
    l2_to_l1_leaking: bool,
    bfd: bool,
    vrf: Option<String>,
    auth_type: Option<String>,
    auth_key: Option<String>,
    auth_key_id: Option<u16>,
}

impl IsisDraft {
    fn is_empty(&self) -> bool {
        self.interfaces.is_empty()
            && self.system_id.is_none()
            && self.area.is_none()
            && self.level.is_none()
            && self.priority.is_none()
            && self.metric.is_none()
            && self.hello_interval.is_none()
            && self.network_type.is_none()
            && self.redistribute.is_empty()
            && self.redistribute_metric.is_none()
            && !self.l2_to_l1_leaking
            && !self.bfd
            && self.vrf.is_none()
            && self.auth_type.is_none()
            && self.auth_key.is_none()
            && self.auth_key_id.is_none()
    }
}

/// A VRRP virtual-router draft (keyed by a CLI name).
#[derive(Debug, Clone, Default)]
struct VrrpDraft {
    interface: Option<String>,
    vrid: Option<u8>,
    priority: Option<u8>,
    advert_interval: Option<u32>,
    preempt: Option<bool>,
    prefix_length: Option<u8>,
    track_interfaces: Vec<String>,
    priority_decrement: Option<u8>,
    virtual_address: Vec<String>,
    address_interface: Option<String>,
}

/// The candidate's global BFD timing / authentication defaults (`[protocols.bfd]`).
#[derive(Debug, Clone, Default)]
struct BfdDraft {
    min_tx: Option<u32>,
    min_rx: Option<u32>,
    detect_mult: Option<u8>,
    auth_type: Option<String>,
    auth_key_id: Option<u8>,
    auth_key: Option<String>,
    echo: bool,
    echo_interval: Option<u32>,
    multihop: BfdMultihop,
}

impl BfdDraft {
    fn is_empty(&self) -> bool {
        self.min_tx.is_none()
            && self.min_rx.is_none()
            && self.detect_mult.is_none()
            && self.auth_type.is_none()
            && self.auth_key_id.is_none()
            && self.auth_key.is_none()
            && !self.echo
            && self.echo_interval.is_none()
            && self.multihop == BfdMultihop::default()
    }
}

/// The candidate's multicast configuration (`[protocols.multicast]`).
#[derive(Debug, Clone, Default)]
struct MulticastDraft {
    enabled: bool,
    igmp: Option<bool>,
    mld: Option<bool>,
    igmp_version: Option<u8>,
    robustness: Option<u8>,
    query_interval: Option<u32>,
    query_response_interval: Option<u32>,
    /// Interfaces keyed by name (role + optional per-interface igmp-version).
    interfaces: Vec<(String, MulticastIfaceDraft)>,
    /// PIM-SM, which routes multicast between segments rather than within one.
    pim: crate::config::Pim,
}

impl MulticastDraft {
    fn is_empty(&self) -> bool {
        !self.enabled
            && self.igmp.is_none()
            && self.mld.is_none()
            && self.igmp_version.is_none()
            && self.robustness.is_none()
            && self.query_interval.is_none()
            && self.query_response_interval.is_none()
            && self.interfaces.is_empty()
            && !self.pim.enabled
            && self.pim.rp_address.is_none()
            && self.pim.interfaces.is_empty()
            && self.pim.hello_interval.is_none()
            && self.pim.spt_threshold.is_none()
    }

    /// Mutable access to the multicast interface `name`, inserting it if new.
    fn interface_mut(&mut self, name: &str) -> &mut MulticastIfaceDraft {
        if let Some(i) = self.interfaces.iter().position(|(n, _)| n == name) {
            return &mut self.interfaces[i].1;
        }
        self.interfaces
            .push((name.to_string(), MulticastIfaceDraft::default()));
        &mut self.interfaces.last_mut().unwrap().1
    }
}

/// One multicast interface's fields (keyed by name in [`MulticastDraft`]).
#[derive(Debug, Clone, Default)]
struct MulticastIfaceDraft {
    role: Option<String>,
    igmp_version: Option<u8>,
}

/// A VRF draft (keyed by name in [`Draft::vrfs`]).
#[derive(Debug, Clone, Default)]
struct VrfDraft {
    table: Option<u32>,
    rd: Option<String>,
    interfaces: Vec<String>,
    import: Option<String>,
    export: Option<String>,
}

/// The candidate's global export redistribution filters (`[protocols.export]`).
#[derive(Debug, Clone, Default)]
struct ExportDraft {
    kernel: Option<String>,
    bgp: Option<String>,
    ospf: Option<String>,
    rip: Option<String>,
    ripng: Option<String>,
    babel: Option<String>,
    isis: Option<String>,
}

impl ExportDraft {
    fn is_empty(&self) -> bool {
        self.kernel.is_none()
            && self.bgp.is_none()
            && self.ospf.is_none()
            && self.rip.is_none()
            && self.ripng.is_none()
            && self.babel.is_none()
            && self.isis.is_none()
    }
}

/// The candidate config — a draft with optional fields, keyed by name so list
/// items (interfaces, rules) are addressable VyOS-"tag-node" style. Insertion
/// order is preserved for stable `show` output.
#[derive(Debug, Clone, Default)]
struct Draft {
    /// Kernel parameters (`system sysctl <name> <value>`).
    sysctl: std::collections::BTreeMap<String, String>,
    hostname: Option<String>,
    /// Console keyboard layout, system locale and timezone
    /// (`system keyboard|locale|timezone`).
    keyboard: Option<String>,
    locale: Option<String>,
    timezone: Option<String>,
    /// Serial console (`system console device|speed`).
    console: crate::config::Console,
    /// Where a password is checked when it is not checked here.
    aaa: crate::config::Aaa,
    /// Whether the box keeps a history of its own counters.
    metrics: crate::config::Metrics,
    /// How many revisions the archive keeps (`system commit-revisions`).
    commit_revisions: Option<u32>,
    firewall: FirewallDraft,
    /// Named firewall groups (aliases) — address + port sets referenced by rules.
    groups: Groups,
    zones: BTreeMap<String, ZoneDraft>,
    interfaces: Vec<(String, IfaceDraft)>,
    rules: Vec<(String, RuleDraft)>,
    /// Load-balanced services (C22), keyed by name in declaration order.
    load_balancers: Vec<(String, LbDraft)>,
    nat_source: Vec<(String, NatSrcDraft)>,
    nat_destination: Vec<(String, NatDstDraft)>,
    nat_npt66: Vec<(String, NatNpt66Draft)>,
    /// NAT64 + DNS64 (roadmap C10) — a single-instance sub-tree under `[nat]`.
    nat64: Nat64Draft,
    router_id: Option<String>,
    statics: Vec<(String, StaticDraft)>,
    ospf: OspfDraft,
    ospf3: OspfDraft,
    rip: RipDraft,
    ripng: RipDraft,
    babel: RipDraft,
    isis: IsisDraft,
    /// Shortest Path Bridging, carried whole like EVPN: its shape is already
    /// the config's.
    spb: crate::config::Spb,
    bgp: BgpDraft,
    vrrp: Vec<(String, VrrpDraft)>,
    /// VRF instances, keyed by name in configuration order.
    vrfs: Vec<(String, VrfDraft)>,
    /// Global BFD timing / authentication defaults (`[protocols.bfd]`).
    bfd: BfdDraft,
    /// Multicast (IGMP/MLD querier + RFC 4605 proxy).
    multicast: MulticastDraft,
    /// EVPN, carried whole: its shape is already the config's, and a draft that
    /// mirrors it field by field would be a second place to forget one.
    evpn: crate::config::Evpn,
    /// Named prefix-lists (`[[policy.prefix-list]]`), keyed by name.
    prefix_lists: Vec<(String, PrefixListDraft)>,
    /// Policy-routing rules (`[[policy.route]]`), keyed by name.
    policy_routes: Vec<(String, crate::config::PolicyRoute)>,
    /// SD-WAN steering policies (`[[multiwan.policy]]`), keyed by name.
    wan_policies: Vec<(String, crate::config::WanPolicy)>,
    /// Named route-maps (`[[policy.route-map]]`, import/export policy), keyed by
    /// name.
    filters: Vec<(String, FilterDraft)>,
    /// Per-protocol import filters (protocol → filter name).
    import: BTreeMap<String, String>,
    /// Global export redistribution filters (`[protocols.export]`).
    export: ExportDraft,
    dns: DnsDraft,
    ntp: NtpDraft,
    lldp: LldpDraft,
    snmp: SnmpDraft,
    /// SSH daemon settings (`[services.ssh]`). A plain owned struct (no partial
    /// state to track), carried through the draft as-is.
    ssh: Ssh,
    web: WebConsole,
    /// Local login accounts (`[[system.login]]`), in configuration order.
    logins: Vec<Login>,
    /// Permission groups for management access, in configuration order. Named
    /// apart from the firewall's address/port `groups`, which are a different
    /// thing entirely.
    admin_groups: Vec<Group>,
    /// HA config sync (`[system.config-sync]`). A plain owned struct.
    ha: Option<crate::config::Ha>,
    ha_witness: Option<crate::config::HaWitness>,
    config_sync: ConfigSync,
    /// HA conntrack sync (`[system.conntrack-sync]`, C9). A plain owned struct.
    conntrack_sync: ConntrackSync,
    mdns: MdnsDraft,
    dyndns: DyndnsDraft,
    /// Remote-syslog collectors (roadmap C12), keyed by host in file order.
    syslog: Vec<(String, SyslogTargetDraft)>,
    /// Alert notification targets (roadmap C23).
    alerts: AlertsDraft,
    /// Intrusion detection (roadmap C11). Every field is a list with a working
    /// default, so the config type doubles as its own draft.
    ids: Ids,
    /// Captive portal (roadmap C20). Every field is optional with a working
    /// default, so — like `ids` — the config type is its own draft.
    portal: Portal,
    /// NAT-PMP port mapping (roadmap C18); its own draft for the same reason.
    port_mapping: PortMapping,
    dhcp_relay: DhcpRelayDraft,
    /// The PPPoE concentrator (roadmap C17). Carried as the config type, like
    /// the portal and the port mapper: nothing about it needs a partially-built
    /// form, so a second shape would only be a second thing to keep in step.
    pppoe_server: PppoeServer,
    /// Multi-WAN (roadmap C6): failover/load-balance mode + the uplinks, keyed by
    /// interface in configuration order.
    multiwan_mode: Option<WanMode>,
    uplinks: Vec<(String, UplinkDraft)>,
    /// IPsec tunnels (roadmap C2): IKEv2 site-to-site connections, keyed by name
    /// in configuration order.
    ipsec: Vec<(String, IpsecDraft)>,
    /// WireGuard tunnels (roadmap C1): keys + peers for each `type = "wireguard"`
    /// interface, keyed by interface name in configuration order.
    wireguard: Vec<(String, WgTunnelDraft)>,
    /// PKI (roadmap C19): local CAs + issued certs, each keyed by name in
    /// configuration order, plus the optional ACME account.
    pki_cas: Vec<(String, PkiCaDraft)>,
    pki_certs: Vec<(String, PkiCertDraft)>,
    acme: Option<AcmeDraft>,
    /// OpenConnect (roadmap C17): the single TLS road-warrior VPN server, or
    /// `None` when unconfigured. A singleton (unlike the ipsec/wireguard lists)
    /// created on the first `set vpn openconnect …`.
    openconnect: Option<OpenConnectDraft>,
    /// Signed update channel(s) (roadmap C13): the legacy pinned URL + release
    /// signing key, the named channels, and which one is active. `None` when
    /// unconfigured; a singleton created on the first `set update …`.
    update: Option<UpdateDraft>,
    fleet: Option<crate::config::Fleet>,
    /// `[fabric]`: registration with a fabric controller. Stored as the model
    /// struct, like fleet: commit's `validate()` says what is missing.
    fabric: Option<crate::config::Fabric>,
    /// L7 reverse-proxy / load-balancer frontends (roadmap C22), keyed by name in
    /// sorted order (a `BTreeMap`, so materialise/show are name-ordered). Each
    /// terminates a listen port (optionally TLS via a PKI cert) and forwards to
    /// one or more backends round-robin.
    reverse_proxy: BTreeMap<String, ReverseProxyDraft>,
    broadcast_relay: BTreeMap<String, BroadcastRelayDraft>,
    /// IPFIX flow export (roadmap C12).
    flow_export: crate::config::FlowExport,
}

/// A partially-specified DNS forwarder (`[services.dns]`).
#[derive(Debug, Clone, Default)]
struct DnsDraft {
    upstream: Vec<String>,
    serve_on: Vec<String>,
    host_override: BTreeMap<String, String>,
    blocklist: Vec<String>,
    dnssec: Option<String>,
    cache_size: Option<u32>,
    local_domain: Option<String>,
    negative_ttl: Option<u32>,
    txt_record: BTreeMap<String, String>,
    allow_from: Vec<String>,
    dont_query: Vec<String>,
    secure_upstream: Vec<String>,
}

/// A partially-specified NTP server (`[services.ntp]`).
#[derive(Debug, Clone, Default)]
struct NtpDraft {
    upstream: Vec<String>,
    serve_on: Vec<String>,
    allow_from: Vec<String>,
}

/// A partially-specified LLDP config (`[services.lldp]`).
#[derive(Debug, Clone, Default)]
struct LldpDraft {
    enable: bool,
    interface: Vec<String>,
}

/// A partially-specified SNMP agent (`[services.snmp]`).
#[derive(Debug, Clone, Default)]
struct SnmpDraft {
    community: Option<String>,
    listen: Option<String>,
    location: Option<String>,
    contact: Option<String>,
    allow: Vec<String>,
}

/// A partially-specified mDNS reflector (`[services.mdns]`).
#[derive(Debug, Clone, Default)]
struct MdnsDraft {
    interface: Vec<String>,
}

/// A partially-specified dynamic-DNS client (`[services.dyndns]`).
#[derive(Debug, Clone, Default)]
struct DyndnsDraft {
    provider: Option<String>,
    server: Option<String>,
    hostname: Option<String>,
    login: Option<String>,
    password: Option<String>,
    interface: Option<String>,
}

/// A partially-specified remote-syslog collector (`[[services.syslog.target]]`).
///
/// Keyed by host in the draft. Two collectors on one host with different ports
/// are legal in the file and survive a commit (both entries are carried), but the
/// CLI addresses the first of them — a same-host pair is rare enough that giving
/// the key a port would cost every ordinary target its readable name.
#[derive(Debug, Clone, Default)]
struct SyslogTargetDraft {
    port: Option<u16>,
    proto: Option<SyslogProto>,
    level: Option<SyslogLevel>,
    facility: Vec<String>,
}

/// A partially-specified alert configuration (`[services.alerts]`, roadmap C23).
#[derive(Debug, Clone, Default)]
struct AlertsDraft {
    webhook: Vec<String>,
    mail: AlertMail,
}

/// A partially-specified DHCP relay (`[services.dhcp-relay]`).
#[derive(Debug, Clone, Default)]
struct DhcpRelayDraft {
    interface: Vec<String>,
    server: Vec<String>,
    server6: Vec<String>,
}

/// A partially-specified NAT64 config (`[nat.nat64]`, roadmap C10).
#[derive(Debug, Clone, Default)]
struct Nat64Draft {
    enabled: Option<bool>,
    prefix: Option<String>,
    pool: Option<String>,
    interface: Option<String>,
    dns64: Option<bool>,
}

/// A partially-specified Multi-WAN uplink (`[[multiwan.uplink]]`), keyed by its
/// interface in the draft. The health-check fields are flattened in here (the
/// CLI addresses them as `… check <field>`) and split back into a
/// [`HealthCheck`] at materialize time.
#[derive(Debug, Clone, Default)]
struct UplinkDraft {
    priority: Option<u32>,
    weight: Option<u32>,
    table: Option<u32>,
    gateway: Option<String>,
    targets: Vec<String>,
    interval: Option<u32>,
    timeout: Option<u32>,
    fail: Option<u32>,
    rise: Option<u32>,
    latency: Option<u32>,
    jitter: Option<u32>,
    loss: Option<u32>,
    probes: Option<u32>,
}

/// A partially-specified IPsec connection (`[[vpn.ipsec]]`), keyed by its name in
/// the draft. The required fields (endpoints, subnets, psk) are `Option` here and
/// checked at materialize/validate time so the CLI can build a connection up
/// incrementally.
#[derive(Debug, Clone, Default)]
struct IpsecDraft {
    local: Option<String>,
    remote: Option<String>,
    local_subnet: Option<String>,
    remote_subnet: Option<String>,
    vti: Option<String>,
    psk: Option<String>,
    ike_version: Option<u8>,
    ike_proposal: Option<String>,
    esp_proposal: Option<String>,
    local_id: Option<String>,
    remote_id: Option<String>,
    start_action: Option<String>,
}

/// A partially-specified WireGuard tunnel (`[[vpn.wireguard]]`), keyed by the
/// interface name in the draft. `private-key` is required at commit; peers are
/// keyed by their public key so fields fill in incrementally.
#[derive(Debug, Clone, Default)]
struct WgTunnelDraft {
    private_key: Option<String>,
    listen_port: Option<u16>,
    peers: Vec<(String, PeerDraft)>,
}

impl WgTunnelDraft {
    /// Mutable access to the peer keyed by public key `pk`, inserting it if new
    /// (peers are identified by their public key).
    fn peer_mut(&mut self, pk: &str) -> &mut PeerDraft {
        if let Some(i) = self.peers.iter().position(|(k, _)| k == pk) {
            return &mut self.peers[i].1;
        }
        self.peers.push((pk.to_string(), PeerDraft::default()));
        &mut self.peers.last_mut().unwrap().1
    }
}

/// A partially-specified OpenConnect server (`[vpn.openconnect]`, roadmap C17).
/// A singleton, so it lives behind an `Option` on the draft rather than in a
/// keyed list. `certificate` + `pool` + at least one user are required at
/// commit; everything else is optional and checked by `validate()`.
#[derive(Debug, Clone, Default)]
struct OpenConnectDraft {
    disabled: bool,
    port: Option<u16>,
    certificate: Option<String>,
    pool: Option<String>,
    dns: Vec<String>,
    routes: Vec<String>,
    default_route: bool,
    zone: Option<String>,
    /// Client credentials keyed by login name (`user <name> password …`).
    users: BTreeMap<String, OcUserDraft>,
}

/// A partially-specified OpenConnect user (`[[vpn.openconnect.user]]`). Keyed by
/// name in [`OpenConnectDraft::users`]; `password` is required at commit.
#[derive(Debug, Clone, Default)]
struct OcUserDraft {
    password: Option<String>,
}

/// The partially-specified `[update]` section (roadmap C13). A singleton
/// behind an `Option` on the draft. The legacy bare `url`/`public-key` pair is
/// the unnamed default channel; `channels` are the named ones and `channel`
/// selects the active one. Required fields left unset materialise as `None`
/// so `validate()` surfaces a clear "required" rather than silently dropping a
/// half-specified channel.
#[derive(Debug, Clone, Default)]
struct UpdateDraft {
    url: Option<String>,
    public_key: Option<String>,
    /// The active channel's name (`set update channel <name>`).
    channel: Option<String>,
    /// The named channels, in the order they were first mentioned.
    channels: Vec<UpdateChannelEntryDraft>,
}

/// One named update channel in the draft (`set update channel <name> …`).
#[derive(Debug, Clone, Default)]
struct UpdateChannelEntryDraft {
    name: String,
    url: Option<String>,
    public_key: Option<String>,
    subscription_key: Option<String>,
}

/// A partially-specified local CA (`[[pki.ca]]`, roadmap C19), keyed by its name
/// in the draft. `common-name` is required (checked at materialize time).
#[derive(Debug, Clone, Default)]
struct PkiCaDraft {
    common_name: Option<String>,
    organization: Option<String>,
    key_type: Option<String>,
    validity_days: Option<u32>,
}

/// A partially-specified issued certificate (`[[pki.certificate]]`, roadmap
/// C19), keyed by its name. `ca` + `common-name` are required.
#[derive(Debug, Clone, Default)]
struct PkiCertDraft {
    ca: Option<String>,
    common_name: Option<String>,
    subject_alt_names: Vec<String>,
    key_type: Option<String>,
    usage: Option<String>,
    validity_days: Option<u32>,
}

/// A partially-specified ACME account (`[pki.acme]`, roadmap C19). `email` is
/// required.
#[derive(Debug, Clone, Default)]
struct AcmeDraft {
    email: Option<String>,
    directory_url: Option<String>,
    challenge: Option<String>,
    agree_tos: Option<bool>,
}

/// A partially-specified L7 reverse-proxy frontend (`[[services.reverse-proxy]]`,
/// roadmap C22). Keyed by name in [`Draft::reverse_proxy`]; at least one backend
/// (`host:port`) is required at commit, and `port`/`certificate` are validated by
/// `config::validate()`. `port` unset ⇒ 443; `certificate` unset ⇒ plain HTTP.
/// A partially-specified UDP broadcast relay (`[[services.broadcast-relay]]`,
/// roadmap C18). Keyed by name in [`Draft::broadcast_relay`]; `relay::validate`
/// enforces the port and the two-interface minimum at commit.
#[derive(Debug, Clone, Default)]
struct BroadcastRelayDraft {
    description: Option<String>,
    disabled: Option<bool>,
    port: Option<u16>,
    interfaces: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct ReverseProxyDraft {
    mode: Option<crate::config::ProxyMode>,
    disabled: Option<bool>,
    port: Option<u16>,
    certificate: Option<String>,
    backends: Vec<String>,
}

impl Draft {
    /// Mutable access to the PPPoE subscriber named `name`, inserting it if new.
    ///
    /// Kept in the order they were declared rather than sorted: a subscriber
    /// list is read as the operator wrote it, and re-ordering it on every edit
    /// makes a diff of the saved config say things nobody changed.
    fn pppoe_user_mut(&mut self, name: &str) -> &mut crate::config::PppoeUser {
        if !self.pppoe_server.users.iter().any(|u| u.name == name) {
            self.pppoe_server.users.push(crate::config::PppoeUser {
                name: name.to_string(),
                ..Default::default()
            });
        }
        self.pppoe_server
            .users
            .iter_mut()
            .find(|u| u.name == name)
            .expect("just inserted")
    }

    /// Mutable access to the static route with `prefix`, inserting it if new.
    fn ldap_mut(&mut self, server: &str) -> &mut crate::config::LdapServer {
        if !self.aaa.ldap.iter().any(|d| d.server == server) {
            self.aaa.ldap.push(crate::config::LdapServer {
                server: server.to_string(),
                ..Default::default()
            });
        }
        self.aaa
            .ldap
            .iter_mut()
            .find(|d| d.server == server)
            .expect("just inserted")
    }

    fn radius_mut(&mut self, server: &str) -> &mut crate::config::RadiusServer {
        if !self.aaa.radius.iter().any(|r| r.server == server) {
            self.aaa.radius.push(crate::config::RadiusServer {
                server: server.to_string(),
                ..Default::default()
            });
        }
        self.aaa
            .radius
            .iter_mut()
            .find(|r| r.server == server)
            .expect("just inserted")
    }

    fn tacacs_mut(&mut self, server: &str) -> &mut crate::config::TacacsServer {
        if !self.aaa.tacacs.iter().any(|t| t.server == server) {
            self.aaa.tacacs.push(crate::config::TacacsServer {
                server: server.to_string(),
                ..Default::default()
            });
        }
        self.aaa
            .tacacs
            .iter_mut()
            .find(|t| t.server == server)
            .expect("just inserted")
    }

    fn wan_policy_mut(&mut self, name: &str) -> &mut crate::config::WanPolicy {
        if !self.wan_policies.iter().any(|(n, _)| n == name) {
            self.wan_policies.push((
                name.to_string(),
                crate::config::WanPolicy {
                    name: name.to_string(),
                    ..Default::default()
                },
            ));
        }
        &mut self
            .wan_policies
            .iter_mut()
            .find(|(n, _)| n == name)
            .expect("just inserted")
            .1
    }

    fn policy_route_mut(&mut self, name: &str) -> &mut crate::config::PolicyRoute {
        if !self.policy_routes.iter().any(|(n, _)| n == name) {
            self.policy_routes.push((
                name.to_string(),
                crate::config::PolicyRoute {
                    name: name.to_string(),
                    ..Default::default()
                },
            ));
        }
        &mut self
            .policy_routes
            .iter_mut()
            .find(|(n, _)| n == name)
            .expect("just inserted")
            .1
    }

    fn static_mut(&mut self, prefix: &str) -> &mut StaticDraft {
        if let Some(i) = self.statics.iter().position(|(p, _)| p == prefix) {
            return &mut self.statics[i].1;
        }
        self.statics
            .push((prefix.to_string(), StaticDraft::default()));
        &mut self.statics.last_mut().unwrap().1
    }

    /// Mutable access to the BGP peer `addr`, inserting it if new.
    fn bgp_neighbor_mut(&mut self, addr: &str) -> &mut NeighborDraft {
        if let Some(i) = self.bgp.neighbors.iter().position(|(a, _)| a == addr) {
            return &mut self.bgp.neighbors[i].1;
        }
        self.bgp
            .neighbors
            .push((addr.to_string(), NeighborDraft::default()));
        &mut self.bgp.neighbors.last_mut().unwrap().1
    }

    /// Mutable access to the `summary-only` flag of the BGP aggregate `prefix`,
    /// inserting the aggregate if new.
    fn bgp_aggregate_mut(&mut self, prefix: &str) -> &mut bool {
        if let Some(i) = self.bgp.aggregate.iter().position(|(p, _)| p == prefix) {
            return &mut self.bgp.aggregate[i].1;
        }
        self.bgp.aggregate.push((prefix.to_string(), false));
        &mut self.bgp.aggregate.last_mut().unwrap().1
    }

    /// Mutable access to the static ROA keyed by `prefix`, inserting it if new.
    fn bgp_roa_mut(&mut self, prefix: &str) -> &mut RoaDraft {
        if let Some(i) = self.bgp.roa.iter().position(|(p, _)| p == prefix) {
            return &mut self.bgp.roa[i].1;
        }
        self.bgp.roa.push((prefix.to_string(), RoaDraft::default()));
        &mut self.bgp.roa.last_mut().unwrap().1
    }

    /// Mutable access to the route-map `name`, inserting it if new.
    fn filter_mut(&mut self, name: &str) -> &mut FilterDraft {
        if let Some(i) = self.filters.iter().position(|(n, _)| n == name) {
            return &mut self.filters[i].1;
        }
        self.filters
            .push((name.to_string(), FilterDraft::default()));
        &mut self.filters.last_mut().unwrap().1
    }

    /// Mutable access to the prefix-list `name`, inserting it if new.
    fn prefix_list_mut(&mut self, name: &str) -> &mut PrefixListDraft {
        if let Some(i) = self.prefix_lists.iter().position(|(n, _)| n == name) {
            return &mut self.prefix_lists[i].1;
        }
        self.prefix_lists
            .push((name.to_string(), PrefixListDraft::default()));
        &mut self.prefix_lists.last_mut().unwrap().1
    }

    /// The RIP-family draft (`rip` / `ripng` / `babel`) named by `proto`.
    fn rip_family_mut(&mut self, proto: &str) -> &mut RipDraft {
        match proto {
            "rip" => &mut self.rip,
            "ripng" => &mut self.ripng,
            _ => &mut self.babel,
        }
    }

    /// The OSPF-family draft (`ospf` / `ospf3`) named by `proto`.
    fn ospf_family_mut(&mut self, proto: &str) -> &mut OspfDraft {
        match proto {
            "ospf3" => &mut self.ospf3,
            _ => &mut self.ospf,
        }
    }

    /// Mutable access to the VRRP instance `name`, inserting it if new.
    fn vrrp_mut(&mut self, name: &str) -> &mut VrrpDraft {
        if let Some(i) = self.vrrp.iter().position(|(n, _)| n == name) {
            return &mut self.vrrp[i].1;
        }
        self.vrrp.push((name.to_string(), VrrpDraft::default()));
        &mut self.vrrp.last_mut().unwrap().1
    }

    /// Mutable access to the login account `name`, inserting it (keys/password
    /// empty) if new. Accounts keep configuration order.
    fn login_mut(&mut self, name: &str) -> &mut Login {
        if let Some(i) = self.logins.iter().position(|l| l.username == name) {
            return &mut self.logins[i];
        }
        self.logins.push(Login {
            username: name.to_string(),
            ssh_keys: Vec::new(),
            hashed_password: None,
            totp: None,
            group: None,
        });
        self.logins.last_mut().unwrap()
    }

    /// Mutable access to the permission group `name`, inserting it if new.
    ///
    /// A group appears the moment it is named, with the safer of the two
    /// permissions: a group created by a typo that then let its members write
    /// would be the worst possible default.
    fn admin_group_mut(&mut self, name: &str) -> &mut Group {
        if let Some(i) = self.admin_groups.iter().position(|g| g.name == name) {
            return &mut self.admin_groups[i];
        }
        self.admin_groups.push(Group {
            name: name.to_string(),
            permission: Permission::ReadOnly,
        });
        self.admin_groups.last_mut().unwrap()
    }

    /// Mutable access to the VRF `name`, inserting it if new.
    fn vrf_mut(&mut self, name: &str) -> &mut VrfDraft {
        if let Some(i) = self.vrfs.iter().position(|(n, _)| n == name) {
            return &mut self.vrfs[i].1;
        }
        self.vrfs.push((name.to_string(), VrfDraft::default()));
        &mut self.vrfs.last_mut().unwrap().1
    }

    /// Mutable access to the Multi-WAN uplink on interface `iface`, inserting it
    /// if new (uplinks are keyed by their interface).
    fn uplink_mut(&mut self, iface: &str) -> &mut UplinkDraft {
        if let Some(i) = self.uplinks.iter().position(|(n, _)| n == iface) {
            return &mut self.uplinks[i].1;
        }
        self.uplinks
            .push((iface.to_string(), UplinkDraft::default()));
        &mut self.uplinks.last_mut().unwrap().1
    }

    /// Mutable access to the IPsec connection `name`, inserting it if new (IPsec
    /// connections are keyed by their name in configuration order).
    fn ipsec_mut(&mut self, name: &str) -> &mut IpsecDraft {
        if let Some(i) = self.ipsec.iter().position(|(n, _)| n == name) {
            return &mut self.ipsec[i].1;
        }
        self.ipsec.push((name.to_string(), IpsecDraft::default()));
        &mut self.ipsec.last_mut().unwrap().1
    }

    /// Mutable access to the WireGuard tunnel keyed by interface `name`, inserting
    /// it if new (tunnels are keyed by interface name in configuration order).
    fn wireguard_mut(&mut self, name: &str) -> &mut WgTunnelDraft {
        if let Some(i) = self.wireguard.iter().position(|(n, _)| n == name) {
            return &mut self.wireguard[i].1;
        }
        self.wireguard
            .push((name.to_string(), WgTunnelDraft::default()));
        &mut self.wireguard.last_mut().unwrap().1
    }

    /// Mutable access to the OpenConnect server, creating an empty one on first
    /// touch (it is a singleton, so `set vpn openconnect …` materialises it).
    fn openconnect_mut(&mut self) -> &mut OpenConnectDraft {
        self.openconnect
            .get_or_insert_with(OpenConnectDraft::default)
    }

    /// Mutable access to the reverse-proxy frontend `name`, inserting an empty one
    /// on first touch (frontends are keyed by name).
    fn reverse_proxy_mut(&mut self, name: &str) -> &mut ReverseProxyDraft {
        self.reverse_proxy.entry(name.to_string()).or_default()
    }

    fn broadcast_relay_mut(&mut self, name: &str) -> &mut BroadcastRelayDraft {
        self.broadcast_relay.entry(name.to_string()).or_default()
    }

    /// Mutable access to the `[update]` section, creating an empty one on
    /// first touch (a singleton, so `set update …` materialises it).
    fn update_mut(&mut self) -> &mut UpdateDraft {
        self.update.get_or_insert_with(UpdateDraft::default)
    }

    /// Mutable access to the named update channel `name`, inserting it if new
    /// (channels are kept in first-mention order, like the CAs).
    fn update_channel_mut(&mut self, name: &str) -> &mut UpdateChannelEntryDraft {
        let up = self.update.get_or_insert_with(UpdateDraft::default);
        if let Some(i) = up.channels.iter().position(|c| c.name == name) {
            return &mut up.channels[i];
        }
        up.channels.push(UpdateChannelEntryDraft {
            name: name.to_string(),
            ..UpdateChannelEntryDraft::default()
        });
        up.channels.last_mut().unwrap()
    }

    /// Mutable access to the local CA `name`, inserting it if new (CAs are keyed
    /// by name in configuration order).
    fn pki_ca_mut(&mut self, name: &str) -> &mut PkiCaDraft {
        if let Some(i) = self.pki_cas.iter().position(|(n, _)| n == name) {
            return &mut self.pki_cas[i].1;
        }
        self.pki_cas.push((name.to_string(), PkiCaDraft::default()));
        &mut self.pki_cas.last_mut().unwrap().1
    }

    /// Mutable access to the certificate `name`, inserting it if new.
    fn pki_cert_mut(&mut self, name: &str) -> &mut PkiCertDraft {
        if let Some(i) = self.pki_certs.iter().position(|(n, _)| n == name) {
            return &mut self.pki_certs[i].1;
        }
        self.pki_certs
            .push((name.to_string(), PkiCertDraft::default()));
        &mut self.pki_certs.last_mut().unwrap().1
    }

    /// Mutable access to the ACME account, creating it on first reference.
    fn acme_mut(&mut self) -> &mut AcmeDraft {
        self.acme.get_or_insert_with(AcmeDraft::default)
    }
}

impl Draft {
    fn iface_mut(&mut self, name: &str) -> &mut IfaceDraft {
        if let Some(i) = self.interfaces.iter().position(|(n, _)| n == name) {
            return &mut self.interfaces[i].1;
        }
        self.interfaces
            .push((name.to_string(), IfaceDraft::default()));
        &mut self.interfaces.last_mut().unwrap().1
    }

    fn rule_mut(&mut self, name: &str) -> &mut RuleDraft {
        if let Some(i) = self.rules.iter().position(|(n, _)| n == name) {
            return &mut self.rules[i].1;
        }
        self.rules.push((name.to_string(), RuleDraft::default()));
        &mut self.rules.last_mut().unwrap().1
    }

    fn zone_mut(&mut self, name: &str) -> &mut ZoneDraft {
        self.zones.entry(name.to_string()).or_default()
    }

    fn nat_source_mut(&mut self, name: &str) -> &mut NatSrcDraft {
        if let Some(i) = self.nat_source.iter().position(|(n, _)| n == name) {
            return &mut self.nat_source[i].1;
        }
        self.nat_source
            .push((name.to_string(), NatSrcDraft::default()));
        &mut self.nat_source.last_mut().unwrap().1
    }

    fn nat_destination_mut(&mut self, name: &str) -> &mut NatDstDraft {
        if let Some(i) = self.nat_destination.iter().position(|(n, _)| n == name) {
            return &mut self.nat_destination[i].1;
        }
        self.nat_destination
            .push((name.to_string(), NatDstDraft::default()));
        &mut self.nat_destination.last_mut().unwrap().1
    }

    fn load_balancer_mut(&mut self, name: &str) -> &mut LbDraft {
        if let Some(i) = self.load_balancers.iter().position(|(n, _)| n == name) {
            return &mut self.load_balancers[i].1;
        }
        self.load_balancers
            .push((name.to_string(), LbDraft::default()));
        &mut self.load_balancers.last_mut().unwrap().1
    }

    fn syslog_target_mut(&mut self, host: &str) -> &mut SyslogTargetDraft {
        if let Some(i) = self.syslog.iter().position(|(h, _)| h == host) {
            return &mut self.syslog[i].1;
        }
        self.syslog
            .push((host.to_string(), SyslogTargetDraft::default()));
        &mut self.syslog.last_mut().unwrap().1
    }

    fn nat_npt66_mut(&mut self, name: &str) -> &mut NatNpt66Draft {
        if let Some(i) = self.nat_npt66.iter().position(|(n, _)| n == name) {
            return &mut self.nat_npt66[i].1;
        }
        self.nat_npt66
            .push((name.to_string(), NatNpt66Draft::default()));
        &mut self.nat_npt66.last_mut().unwrap().1
    }

    fn from_appliance(a: &Appliance) -> Self {
        Draft {
            sysctl: a.system.sysctl.clone(),
            console: a.system.console.clone(),
            aaa: a.system.aaa.clone(),
            metrics: a.system.metrics.clone(),
            commit_revisions: a.system.commit_revisions,
            hostname: Some(a.system.hostname.clone()),
            keyboard: a.system.keyboard.clone(),
            locale: a.system.locale.clone(),
            timezone: a.system.timezone.clone(),
            firewall: FirewallDraft {
                conntrack: a.firewall.conntrack,
                stateful: Some(a.firewall.stateful),
                block_icmp: Some(a.firewall.block_icmp),
                blocklist: a.firewall.blocklist.clone(),
                default_action: Some(a.firewall.default_action),
                log: Some(a.firewall.log),
                fail_closed: Some(a.firewall.fail_closed),
                source_validation: Some(a.firewall.source_validation),
                geoip_block: a.firewall.geoip_block.clone(),
                syn_protect: a.firewall.syn_protect.clone(),
            },
            groups: a.firewall.group.clone(),
            flow_export: a.services.flow_export.clone(),
            load_balancers: a
                .load_balancers
                .iter()
                .map(|l| {
                    (
                        l.name.clone(),
                        LbDraft {
                            description: l.description.clone(),
                            disabled: l.disabled.then_some(true),
                            zone: Some(l.zone.clone()),
                            vip: Some(l.vip.clone()),
                            proto: Some(l.proto),
                            port: Some(l.port),
                            backends: l.backends.clone(),
                        },
                    )
                })
                .collect(),
            zones: a
                .zones
                .iter()
                .map(|(name, z)| {
                    (
                        name.clone(),
                        ZoneDraft {
                            local: z.local,
                            description: z.description.clone(),
                            stateful: z.stateful,
                            block_icmp: z.block_icmp,
                            blocklist: z.blocklist.clone(),
                            default_action: z.default_action,
                            log: z.log,
                            source_validation: z.source_validation,
                            geoip_block: z.geoip_block.clone(),
                        },
                    )
                })
                .collect(),
            interfaces: a
                .interfaces
                .iter()
                .map(|i| {
                    (
                        i.name.clone(),
                        IfaceDraft {
                            hw_id: i.hw_id.clone(),
                            offload: i.offload.clone(),
                            description: i.description.clone(),
                            // Only carry the flag when set, so a round-trip never
                            // renders `disabled false`.
                            disabled: i.disabled.then_some(true),
                            zone: i.zone.clone(),
                            address: i.address.clone(),
                            bind_mac: i.bind_mac.clone(),
                            bind_addresses: i.bind_addresses.clone(),
                            ingress_limit: i.ingress_limit,
                            address6: i.address6.clone(),
                            pd_from: i.pd_from.clone(),
                            pd_subnet: i.pd_subnet,
                            parent: i.parent.clone(),
                            vlan: i.vlan,
                            vlan_protocol: i.vlan_protocol.clone(),
                            macvlan_mode: i.macvlan_mode.clone(),
                            macsec_key: i.macsec_key.clone(),
                            macsec_peer: i.macsec_peer.clone(),
                            dhcp_server: i.dhcp_server.as_ref().map(|d| DhcpServerDraft {
                                pool_offset: d.pool_offset,
                                pool_size: d.pool_size,
                                dns: d.dns.clone(),
                                lease_time: d.lease_time,
                                default_router: d.default_router.clone(),
                                domain: d.domain.clone(),
                                static_mappings: d
                                    .static_mappings
                                    .iter()
                                    .map(|l| {
                                        (
                                            l.name.clone(),
                                            StaticLeaseDraft {
                                                mac: Some(l.mac.clone()),
                                                ip: Some(l.ip.clone()),
                                            },
                                        )
                                    })
                                    .collect(),
                            }),
                            router_advert: i.router_advert.as_ref().map(|r| RouterAdvertDraft {
                                prefixes: r.prefixes.clone(),
                                dns: r.dns.clone(),
                                managed: r.managed,
                                other_config: r.other_config,
                                router_lifetime: r.router_lifetime,
                                dhcp6_pool: r.dhcp6_pool.clone(),
                            }),
                            if_type: i.if_type,
                            members: i.members.clone(),
                            bond_mode: i.bond_mode.clone(),
                            vlan_aware: i.vlan_aware,
                            vlan_tagged: i.vlan_tagged.clone(),
                            vlan_untagged: i.vlan_untagged,
                            mtu: i.mtu,
                            mss: i.mss.clone(),
                            mac: i.mac.clone(),
                            vti_key: i.vti_key,
                            wwan: i.wwan.as_ref().map(|w| WwanDraft {
                                apn: Some(w.apn.clone()),
                                username: w.username.clone(),
                                password: w.password.clone(),
                                pin: w.pin.clone(),
                                ip_type: w.ip_type.clone(),
                            }),
                            wireless: i.wireless.as_ref().map(|w| WirelessDraft {
                                mode: Some(w.mode.clone()),
                                ssid: Some(w.ssid.clone()),
                                country: w.country.clone(),
                                channel: w.channel,
                                band: w.band.clone(),
                                hide_ssid: w.hide_ssid,
                                isolate_stations: w.isolate_stations,
                                max_stations: w.max_stations,
                                wpa_mode: w.wpa.as_ref().and_then(|x| x.mode.clone()),
                                wpa_passphrase: w.wpa.as_ref().map(|x| x.passphrase.clone()),
                            }),
                            ethernet: i.ethernet.clone(),
                            bridge: i.bridge.clone(),
                            bridge_port: i.bridge_port.clone(),
                            bond: i.bond.clone(),
                            mirror_ingress: i.mirror_ingress.clone(),
                            mirror_egress: i.mirror_egress.clone(),
                            ip: i.ip.clone(),
                            ipv6: i.ipv6.clone(),
                            dhcp: i.dhcp.clone(),
                            dhcpv6: i.dhcpv6.clone(),
                            local: i.local.clone(),
                            remote: i.remote.clone(),
                            tunnel_key: i.tunnel_key,
                            ttl: i.ttl,
                            qos: i.qos.as_ref().map(|q| QosDraft {
                                discipline: Some(q.discipline),
                                bandwidth: q.bandwidth.clone(),
                                rtt: q.rtt.clone(),
                                nat: q.nat,
                                ack_filter: q.ack_filter,
                                diffserv: q.diffserv.clone(),
                                target: q.target.clone(),
                                interval: q.interval.clone(),
                                limit: q.limit,
                            }),
                            pppoe: i.pppoe.as_ref().map(|p| PppoeDraft {
                                username: Some(p.username.clone()),
                                password: Some(p.password.clone()),
                                service_name: p.service_name.clone(),
                                ac_name: p.ac_name.clone(),
                                mru: p.mru,
                            }),
                        },
                    )
                })
                .collect(),
            rules: a
                .rules
                .iter()
                .map(|r| {
                    (
                        r.name.clone(),
                        RuleDraft {
                            description: r.description.clone(),
                            disabled: r.disabled.then_some(true),
                            from: Some(r.from.clone()),
                            to: r.to.clone(),
                            action: Some(r.action),
                            proto: r.proto,
                            port: r.port.clone(),
                            icmp_type: r.icmp_type.clone(),
                            source_mac_group: r.source_mac_group.clone(),
                            interface_group: r.interface_group.clone(),
                            family: r.family.clone(),
                            direction: r.direction.clone(),
                            log: Some(r.log),
                            source: r.source.clone(),
                            source_group: r.source_group.clone(),
                            destination: r.destination.clone(),
                            destination_group: r.destination_group.clone(),
                            limit: r.limit,
                            burst: r.burst,
                            port_group: r.port_group.clone(),
                            schedule: r.schedule.clone(),
                        },
                    )
                })
                .collect(),
            nat_source: a
                .nat
                .source
                .iter()
                .map(|s| {
                    (
                        s.name.clone(),
                        NatSrcDraft {
                            to: s.to.clone(),
                            description: s.description.clone(),
                            disabled: s.disabled.then_some(true),
                            zone: Some(s.zone.clone()),
                            cgnat_block_size: s.cgnat_block_size,
                            cgnat_base_port: s.cgnat_base_port,
                        },
                    )
                })
                .collect(),
            nat_destination: a
                .nat
                .destination
                .iter()
                .map(|d| {
                    (
                        d.name.clone(),
                        NatDstDraft {
                            description: d.description.clone(),
                            disabled: d.disabled.then_some(true),
                            zone: Some(d.zone.clone()),
                            proto: Some(d.proto),
                            port: Some(d.port),
                            to: Some(d.to.clone()),
                            hairpin: d.hairpin,
                        },
                    )
                })
                .collect(),
            nat_npt66: a
                .nat
                .npt66
                .iter()
                .map(|n| {
                    (
                        n.name.clone(),
                        NatNpt66Draft {
                            description: n.description.clone(),
                            interface: Some(n.interface.clone()),
                            internal: Some(n.internal.clone()),
                            external: Some(n.external.clone()),
                        },
                    )
                })
                .collect(),
            nat64: Nat64Draft {
                enabled: a.nat.nat64.enabled.then_some(true),
                prefix: a.nat.nat64.prefix.clone(),
                pool: a.nat.nat64.pool.clone(),
                interface: a.nat.nat64.interface.clone(),
                dns64: a.nat.nat64.dns64.then_some(true),
            },
            router_id: a.protocols.router_id.clone(),
            statics: a
                .protocols
                .statics
                .iter()
                .map(|s| {
                    (
                        s.prefix.clone(),
                        StaticDraft {
                            via: s.via.clone(),
                            dev: s.dev.clone(),
                            metric: s.metric,
                            vrf: s.vrf.clone(),
                            blackhole: s.blackhole,
                            distance: s.distance,
                        },
                    )
                })
                .collect(),
            ospf: a
                .protocols
                .ospf
                .as_ref()
                .map(ospf_to_draft)
                .unwrap_or_default(),
            ospf3: a
                .protocols
                .ospf3
                .as_ref()
                .map(ospf3_to_draft)
                .unwrap_or_default(),
            rip: a
                .protocols
                .rip
                .as_ref()
                .map(rip_to_draft)
                .unwrap_or_default(),
            ripng: a
                .protocols
                .ripng
                .as_ref()
                .map(rip_to_draft)
                .unwrap_or_default(),
            babel: a
                .protocols
                .babel
                .as_ref()
                .map(rip_to_draft)
                .unwrap_or_default(),
            isis: a
                .protocols
                .isis
                .as_ref()
                .map(|i| IsisDraft {
                    interfaces: i.interfaces.clone(),
                    system_id: i.system_id.clone(),
                    area: i.area.clone(),
                    level: i.level.clone(),
                    priority: i.priority,
                    metric: i.metric,
                    hello_interval: i.hello_interval,
                    network_type: i.network_type.clone(),
                    redistribute: i.redistribute.clone(),
                    redistribute_metric: i.redistribute_metric,
                    l2_to_l1_leaking: i.l2_to_l1_leaking,
                    bfd: i.bfd,
                    vrf: i.vrf.clone(),
                    auth_type: i.auth_type.clone(),
                    auth_key: i.auth_key.clone(),
                    auth_key_id: i.auth_key_id,
                })
                .unwrap_or_default(),
            spb: a.protocols.spb.clone().unwrap_or_default(),
            vrrp: a
                .protocols
                .vrrp
                .iter()
                .map(|v| {
                    (
                        v.name.clone(),
                        VrrpDraft {
                            interface: Some(v.interface.clone()),
                            vrid: Some(v.vrid),
                            priority: v.priority,
                            advert_interval: v.advert_interval,
                            preempt: v.preempt,
                            prefix_length: v.prefix_length,
                            track_interfaces: v.track_interfaces.clone(),
                            priority_decrement: v.priority_decrement,
                            virtual_address: v.virtual_address.clone(),
                            address_interface: v.address_interface.clone(),
                        },
                    )
                })
                .collect(),
            vrfs: a
                .protocols
                .vrfs
                .iter()
                .map(|v| {
                    (
                        v.name.clone(),
                        VrfDraft {
                            table: Some(v.table),
                            rd: v.rd.clone(),
                            interfaces: v.interfaces.clone(),
                            import: v.import.clone(),
                            export: v.export.clone(),
                        },
                    )
                })
                .collect(),
            bfd: a
                .protocols
                .bfd
                .as_ref()
                .map(|b| BfdDraft {
                    min_tx: b.min_tx,
                    min_rx: b.min_rx,
                    detect_mult: b.detect_mult,
                    auth_type: b.auth_type.clone(),
                    auth_key_id: b.auth_key_id,
                    auth_key: b.auth_key.clone(),
                    echo: b.echo,
                    echo_interval: b.echo_interval,
                    multihop: b.multihop.clone().unwrap_or_default(),
                })
                .unwrap_or_default(),
            evpn: a.evpn.clone(),
            multicast: a
                .protocols
                .multicast
                .as_ref()
                .map(|m| MulticastDraft {
                    enabled: m.enabled,
                    igmp: m.igmp,
                    mld: m.mld,
                    igmp_version: m.igmp_version,
                    robustness: m.robustness,
                    query_interval: m.query_interval,
                    query_response_interval: m.query_response_interval,
                    pim: m.pim.clone().unwrap_or_default(),
                    interfaces: m
                        .interfaces
                        .iter()
                        .map(|i| {
                            (
                                i.name.clone(),
                                MulticastIfaceDraft {
                                    role: i.role.clone(),
                                    igmp_version: i.igmp_version,
                                },
                            )
                        })
                        .collect(),
                })
                .unwrap_or_default(),
            bgp: a
                .protocols
                .bgp
                .as_ref()
                .map(bgp_to_draft)
                .unwrap_or_default(),
            policy_routes: a
                .policy
                .routes
                .iter()
                .map(|r| (r.name.clone(), r.clone()))
                .collect(),
            prefix_lists: a
                .policy
                .prefix_lists
                .iter()
                .map(|pl| (pl.name.clone(), prefix_list_to_draft(pl)))
                .collect(),
            filters: a
                .policy
                .route_maps
                .iter()
                .map(|f| (f.name.clone(), filter_to_draft(f)))
                .collect(),
            import: a.protocols.import.clone(),
            export: a
                .protocols
                .export
                .as_ref()
                .map(|e| ExportDraft {
                    kernel: e.kernel.clone(),
                    bgp: e.bgp.clone(),
                    ospf: e.ospf.clone(),
                    rip: e.rip.clone(),
                    ripng: e.ripng.clone(),
                    babel: e.babel.clone(),
                    isis: e.isis.clone(),
                })
                .unwrap_or_default(),
            dns: DnsDraft {
                secure_upstream: a.services.dns.secure_upstream.clone(),
                allow_from: a.services.dns.allow_from.clone(),
                dont_query: a.services.dns.dont_query.clone(),
                negative_ttl: a.services.dns.negative_ttl,
                txt_record: a.services.dns.txt_record.clone(),
                upstream: a.services.dns.upstream.clone(),
                serve_on: a.services.dns.serve_on.clone(),
                host_override: a.services.dns.host_override.clone(),
                blocklist: a.services.dns.blocklist.clone(),
                dnssec: a.services.dns.dnssec.clone(),
                cache_size: a.services.dns.cache_size,
                local_domain: a.services.dns.local_domain.clone(),
            },
            ntp: NtpDraft {
                upstream: a.services.ntp.upstream.clone(),
                serve_on: a.services.ntp.serve_on.clone(),
                allow_from: a.services.ntp.allow_from.clone(),
            },
            lldp: LldpDraft {
                enable: a.services.lldp.enable,
                interface: a.services.lldp.interface.clone(),
            },
            snmp: SnmpDraft {
                community: a.services.snmp.community.clone(),
                listen: a.services.snmp.listen.clone(),
                location: a.services.snmp.location.clone(),
                contact: a.services.snmp.contact.clone(),
                allow: a.services.snmp.allow.clone(),
            },
            ssh: a.services.ssh.clone(),
            web: a.services.web.clone(),
            logins: a.system.logins.clone(),
            admin_groups: a.system.groups.clone(),
            ha: a.system.ha.clone(),
            ha_witness: a.system.ha_witness.clone(),
            config_sync: a.system.config_sync.clone(),
            conntrack_sync: a.system.conntrack_sync.clone(),
            mdns: MdnsDraft {
                interface: a.services.mdns.interface.clone(),
            },
            dyndns: DyndnsDraft {
                provider: a.services.dyndns.provider.clone(),
                server: a.services.dyndns.server.clone(),
                hostname: a.services.dyndns.hostname.clone(),
                login: a.services.dyndns.login.clone(),
                password: a.services.dyndns.password.clone(),
                interface: a.services.dyndns.interface.clone(),
            },
            syslog: a
                .services
                .syslog
                .targets
                .iter()
                .map(|t| {
                    (
                        t.host.clone(),
                        SyslogTargetDraft {
                            port: t.port,
                            proto: t.proto,
                            level: t.level,
                            facility: t.facility.clone(),
                        },
                    )
                })
                .collect(),
            alerts: AlertsDraft {
                webhook: a.services.alerts.webhook.clone(),
                mail: a.services.alerts.mail.clone(),
            },
            ids: a.services.ids.clone(),
            portal: a.services.portal.clone(),
            port_mapping: a.services.port_mapping.clone(),
            pppoe_server: a.services.pppoe_server.clone(),
            dhcp_relay: DhcpRelayDraft {
                interface: a.services.dhcp_relay.interface.clone(),
                server: a.services.dhcp_relay.server.clone(),
                server6: a.services.dhcp_relay.server6.clone(),
            },
            // Carried in whenever there is a multi-WAN group at all, default or
            // not. Reading it back only when it was non-default meant a session
            // that set the default saw a line the reloaded configuration did
            // not, and `compare` reported a difference no commit could settle.
            multiwan_mode: (!a.multiwan.is_empty()).then_some(a.multiwan.mode),
            wan_policies: a
                .multiwan
                .policies
                .iter()
                .map(|p| (p.name.clone(), p.clone()))
                .collect(),
            uplinks: a
                .multiwan
                .uplinks
                .iter()
                .map(|u| {
                    (
                        u.interface.clone(),
                        UplinkDraft {
                            priority: u.priority,
                            weight: u.weight,
                            table: u.table,
                            gateway: u.gateway.clone(),
                            targets: u.check.targets.clone(),
                            latency: u.check.latency,
                            jitter: u.check.jitter,
                            loss: u.check.loss,
                            probes: u.check.probes,
                            interval: u.check.interval,
                            timeout: u.check.timeout,
                            fail: u.check.fail,
                            rise: u.check.rise,
                        },
                    )
                })
                .collect(),
            ipsec: a
                .vpn
                .ipsec
                .iter()
                .map(|c| {
                    (
                        c.name.clone(),
                        IpsecDraft {
                            local: Some(c.local.clone()),
                            remote: Some(c.remote.clone()),
                            local_subnet: c.local_subnet.clone(),
                            remote_subnet: c.remote_subnet.clone(),
                            vti: c.vti.clone(),
                            psk: Some(c.psk.clone()),
                            ike_version: c.ike_version,
                            ike_proposal: c.ike_proposal.clone(),
                            esp_proposal: c.esp_proposal.clone(),
                            local_id: c.local_id.clone(),
                            remote_id: c.remote_id.clone(),
                            start_action: c.start_action.clone(),
                        },
                    )
                })
                .collect(),
            wireguard: a
                .vpn
                .wireguard
                .iter()
                .map(|t| {
                    (
                        t.name.clone(),
                        WgTunnelDraft {
                            private_key: Some(t.private_key.clone()),
                            listen_port: t.listen_port,
                            peers: t
                                .peers
                                .iter()
                                .map(|p| {
                                    (
                                        p.public_key.clone(),
                                        PeerDraft {
                                            allowed_ips: p.allowed_ips.clone(),
                                            endpoint: p.endpoint.clone(),
                                            persistent_keepalive: p.persistent_keepalive,
                                            preshared_key: p.preshared_key.clone(),
                                        },
                                    )
                                })
                                .collect(),
                        },
                    )
                })
                .collect(),
            pki_cas: a
                .pki
                .cas
                .iter()
                .map(|c| {
                    (
                        c.name.clone(),
                        PkiCaDraft {
                            common_name: Some(c.common_name.clone()),
                            organization: c.organization.clone(),
                            key_type: c.key_type.clone(),
                            validity_days: c.validity_days,
                        },
                    )
                })
                .collect(),
            pki_certs: a
                .pki
                .certificates
                .iter()
                .map(|c| {
                    (
                        c.name.clone(),
                        PkiCertDraft {
                            ca: Some(c.ca.clone()),
                            common_name: Some(c.common_name.clone()),
                            subject_alt_names: c.subject_alt_names.clone(),
                            key_type: c.key_type.clone(),
                            usage: c.usage.clone(),
                            validity_days: c.validity_days,
                        },
                    )
                })
                .collect(),
            acme: a.pki.acme.as_ref().map(|c| AcmeDraft {
                email: Some(c.email.clone()),
                directory_url: c.directory_url.clone(),
                challenge: c.challenge.clone(),
                agree_tos: c.agree_tos,
            }),
            openconnect: a.vpn.openconnect.as_ref().map(|oc| OpenConnectDraft {
                disabled: oc.disabled,
                port: oc.port,
                certificate: Some(oc.certificate.clone()),
                pool: Some(oc.pool.clone()),
                dns: oc.dns.clone(),
                routes: oc.routes.clone(),
                default_route: oc.default_route,
                zone: oc.zone.clone(),
                users: oc
                    .users
                    .iter()
                    .map(|u| {
                        (
                            u.name.clone(),
                            OcUserDraft {
                                password: Some(u.password.clone()),
                            },
                        )
                    })
                    .collect(),
            }),
            fleet: a.fleet.clone(),
            fabric: a.fabric.clone(),
            update: a.update.as_ref().map(|u| UpdateDraft {
                url: u.url.clone(),
                public_key: u.public_key.clone(),
                channel: u.channel.clone(),
                channels: u
                    .channels
                    .iter()
                    .map(|c| UpdateChannelEntryDraft {
                        name: c.name.clone(),
                        url: c.url.clone(),
                        public_key: c.public_key.clone(),
                        subscription_key: c.subscription_key.clone(),
                    })
                    .collect(),
            }),
            reverse_proxy: a
                .services
                .reverse_proxy
                .iter()
                .map(|rp| {
                    (
                        rp.name.clone(),
                        ReverseProxyDraft {
                            mode: Some(rp.mode),
                            disabled: rp.disabled.then_some(true),
                            port: rp.port,
                            certificate: rp.certificate.clone(),
                            backends: rp.backends.clone(),
                        },
                    )
                })
                .collect(),
            broadcast_relay: a
                .services
                .broadcast_relay
                .iter()
                .map(|r| {
                    (
                        r.name.clone(),
                        BroadcastRelayDraft {
                            description: r.description.clone(),
                            disabled: r.disabled.then_some(true),
                            port: Some(r.port),
                            interfaces: r.interface.clone(),
                        },
                    )
                })
                .collect(),
        }
    }
}

/// Where a session obtains authoritative intent for transition admission.
#[derive(Clone, Copy)]
enum AdmissionBaseline {
    Saved,
    Live,
    Detached,
}

/// A running configuration session.
pub struct Session {
    draft: Draft,
    path: PathBuf,
    /// Unsaved/uncommitted edits since the last load/commit.
    dirty: bool,
    /// The running configuration as this session found it, so a change made by
    /// another session is recognisable as such.
    seen_running: Option<String>,
    admission_baseline: AdmissionBaseline,
}

impl Session {
    /// Where a commit records what it applied, so a *second* session can tell
    /// that the box has moved on.
    ///
    /// `commit` changes the running system and writes no configuration file —
    /// only `save` does — so until now nothing distinguished "nobody has
    /// touched this" from "somebody committed a different firewall five minutes
    /// ago". Two operators, one box, and the second one's `save` silently
    /// undoing the first one's work is the failure that follows.
    pub const RUNNING: &'static str = "/run/sentinel/running.toml";

    /// The running snapshot as it is on disk right now, if there is one.
    pub(crate) fn running_snapshot() -> Option<String> {
        std::fs::read_to_string(Self::RUNNING).ok()
    }

    pub(crate) fn read_running_at(path: &Path) -> Result<Option<String>> {
        crate::system::read_owned_regular(path, 64 * 1024 * 1024)
            .context("reading active configuration")
    }

    /// The box's saved configuration, read the way boot reads it: a value an
    /// update has since refused is neutralised with a loud warning rather than
    /// locking the operator out of `configure` (and out of the commit that
    /// would fix it). The next commit saves the neutralised value.
    pub(crate) fn read_saved_at(path: &Path) -> Result<Option<Appliance>> {
        crate::system::read_owned_regular(path, 64 * 1024 * 1024)?
            .map(|text| Appliance::saved_lenient(path, &text))
            .transpose()
    }

    /// Compare-and-swap precondition. Call while holding apply.lock, before
    /// applying OR saving. An already open candidate may not erase a newer deny.
    pub fn ensure_current(&self) -> Result<()> {
        self.ensure_current_at(Path::new(Self::RUNNING))
    }

    fn ensure_current_at(&self, path: &Path) -> Result<()> {
        if Self::read_running_at(path)? != self.seen_running {
            bail!(
                "active configuration changed in another session; discard and reload the current candidate before committing or saving"
            );
        }
        Ok(())
    }

    pub fn load_live(path: &Path) -> Result<Self> {
        let _lock = crate::system::apply_lock()?;
        Self::load_live_at(path, Path::new(Self::RUNNING))
    }

    pub(crate) fn load_live_at(path: &Path, running: &Path) -> Result<Self> {
        let snapshot = Self::read_running_at(running)?;
        let draft = match &snapshot {
            Some(text) => Draft::from_appliance(&as_written(Appliance::from_toml(text)?, running)),
            None => match Self::read_saved_at(path)? {
                Some(appliance) => Draft::from_appliance(&as_written(appliance, running)),
                None => Draft::default(),
            },
        };
        Ok(Self {
            draft,
            path: path.to_path_buf(),
            dirty: false,
            seen_running: snapshot,
            admission_baseline: AdmissionBaseline::Live,
        })
    }

    /// What another session has committed since this one started, if anything.
    /// `None` when nothing has changed under us.
    fn current_snapshot(&self) -> Result<Option<String>> {
        if matches!(self.admission_baseline, AdmissionBaseline::Live) {
            Self::read_running_at(Path::new(Self::RUNNING))
        } else {
            Ok(Self::running_snapshot())
        }
    }

    pub fn committed_elsewhere(&self) -> Result<Option<String>> {
        let Some(now) = self.current_snapshot()? else {
            return Ok(None);
        };
        Ok(match &self.seen_running {
            Some(seen) if *seen == now => None,
            // No snapshot when we started and one now: somebody committed.
            _ => Some(now),
        })
    }

    /// Record what we have just applied, so our own commit does not read as
    /// somebody else's.
    pub fn note_committed(&mut self, toml: &str) -> Result<()> {
        self.note_committed_at(Path::new(Self::RUNNING), toml)
    }

    pub(crate) fn note_committed_at(&mut self, path: &Path, toml: &str) -> Result<()> {
        crate::system::install_config_file(path, toml)?;
        self.seen_running = Some(toml.to_string());
        Ok(())
    }

    /// Open a session, loading `path` as the candidate if it exists.
    pub fn load(path: &Path) -> Result<Self> {
        // Lenient for the same reason as `read_saved_at`: this is a config the
        // operator edits, not a document someone handed the appliance.
        let draft = if path.exists() {
            Draft::from_appliance(&as_written(
                Appliance::load_lenient(path)?,
                Path::new(Self::RUNNING),
            ))
        } else {
            Draft::default()
        };
        Ok(Self {
            draft,
            path: path.to_path_buf(),
            dirty: false,
            // The box's running configuration as this session found it. Anything
            // different later was put there by somebody else.
            seen_running: Self::running_snapshot(),
            admission_baseline: AdmissionBaseline::Saved,
        })
    }

    /// Merge in interfaces the system provides that aren't already in the config,
    /// so they appear (unassigned) in `show` — VyOS-style. These are system facts,
    /// not edits, so the session is not marked dirty.
    pub fn merge_discovered(&mut self, names: Vec<String>) {
        for name in names {
            if !self.draft.interfaces.iter().any(|(n, _)| n == &name) {
                self.draft.interfaces.push((name, IfaceDraft::default()));
            }
        }
    }

    /// A fresh in-memory draft for the installer and isolated tests. Does not
    /// read a backing file or the live appliance's running configuration.
    pub(crate) fn empty() -> Self {
        Self {
            draft: Draft::default(),
            path: PathBuf::from("/dev/null"),
            dirty: false,
            seen_running: None,
            admission_baseline: AdmissionBaseline::Detached,
        }
    }

    pub fn dirty(&self) -> bool {
        self.dirty
    }

    /// The backing config file (where `save` writes and the running/boot config
    /// lives) — `commit-confirm` reverts to it.
    pub fn config_path(&self) -> &Path {
        &self.path
    }

    /// The interface names currently in the candidate (system-discovered +
    /// operator-added) — completion offers these for `set/delete interface …`.
    pub fn interface_names(&self) -> Vec<String> {
        self.draft
            .interfaces
            .iter()
            .map(|(n, _)| n.clone())
            .collect()
    }

    /// The rule names currently in the candidate — completion offers these for
    /// `set/delete rule …`.
    pub fn rule_names(&self) -> Vec<String> {
        self.draft.rules.iter().map(|(n, _)| n.clone()).collect()
    }

    /// The source-NAT (masquerade) rule names — completion offers these for
    /// `set/delete nat source …`.
    pub fn nat_source_names(&self) -> Vec<String> {
        self.draft
            .nat_source
            .iter()
            .map(|(n, _)| n.clone())
            .collect()
    }

    /// The destination-NAT (port-forward) rule names — completion offers these
    /// for `set/delete nat destination …`.
    pub fn nat_destination_names(&self) -> Vec<String> {
        self.draft
            .nat_destination
            .iter()
            .map(|(n, _)| n.clone())
            .collect()
    }

    /// The load-balanced service names — completion offers these for
    /// `set/delete load-balancer …`.
    pub fn load_balancer_names(&self) -> Vec<String> {
        self.draft
            .load_balancers
            .iter()
            .map(|(n, _)| n.clone())
            .collect()
    }

    /// The remote-syslog collector hosts — completion offers these for
    /// `set/delete services syslog target …`.
    pub fn syslog_target_names(&self) -> Vec<String> {
        self.draft.syslog.iter().map(|(h, _)| h.clone()).collect()
    }

    /// The NPTv6 rule names — completion offers these for `set/delete nat npt66 …`.
    pub fn nat_npt66_names(&self) -> Vec<String> {
        self.draft
            .nat_npt66
            .iter()
            .map(|(n, _)| n.clone())
            .collect()
    }

    /// The reverse-proxy frontend names — completion offers these for
    /// `set/delete services reverse-proxy …`. Consumed by `repl.rs` once its
    /// completion table is wired for the C22 grammar (added separately).
    #[allow(dead_code)]
    pub fn reverse_proxy_names(&self) -> Vec<String> {
        self.draft.reverse_proxy.keys().cloned().collect()
    }

    pub fn broadcast_relay_names(&self) -> Vec<String> {
        self.draft.broadcast_relay.keys().cloned().collect()
    }

    /// The declared address-group names — completion offers these for a rule's
    /// `source-group` value and `delete firewall group address-group …`.
    pub fn address_group_names(&self) -> Vec<String> {
        self.draft.groups.address.keys().cloned().collect()
    }

    /// The declared port-group names — completion offers these for a rule's
    /// `port-group` value and `delete firewall group port-group …`.
    pub fn port_group_names(&self) -> Vec<String> {
        self.draft.groups.port.keys().cloned().collect()
    }

    /// The declared domain-group names, for completion and
    /// `delete firewall group domain-group …`.
    pub fn domain_group_names(&self) -> Vec<String> {
        self.draft.groups.domain.keys().cloned().collect()
    }

    /// The zone names known to the candidate — those referenced by an interface
    /// plus those with an explicit `[zone.*]` override. Completion offers these
    /// for `set interface <n> zone …` and `set rule <n> from/to …`.
    pub fn zone_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .draft
            .interfaces
            .iter()
            .filter_map(|(_, d)| d.zone.clone())
            .chain(
                self.draft
                    .openconnect
                    .iter()
                    .filter_map(|oc| oc.zone.clone()),
            )
            .chain(self.draft.pppoe_server.zone.clone())
            .chain(self.draft.zones.keys().cloned())
            .collect();
        names.sort();
        names.dedup();
        names
    }

    /// The declared route-map names — completion offers these for a BGP
    /// neighbour's / VRF's import/export, the redistribution maps and
    /// `delete policy route-map …`.
    pub fn filter_names(&self) -> Vec<String> {
        self.draft.filters.iter().map(|(n, _)| n.clone()).collect()
    }

    /// The declared prefix-list names — completion offers these for a route-map
    /// rule's `match prefix-list` and `delete policy prefix-list …`.
    pub fn prefix_list_names(&self) -> Vec<String> {
        self.draft
            .prefix_lists
            .iter()
            .map(|(n, _)| n.clone())
            .collect()
    }

    /// The declared VRF names — completion offers these for a per-protocol /
    /// static `vrf` value and `delete protocols vrf …`.
    pub fn vrf_names(&self) -> Vec<String> {
        self.draft.vrfs.iter().map(|(n, _)| n.clone()).collect()
    }

    /// The declared IPsec connection names — completion offers these for
    /// `set/delete vpn ipsec …`.
    pub fn ipsec_names(&self) -> Vec<String> {
        self.draft.ipsec.iter().map(|(n, _)| n.clone()).collect()
    }

    /// The declared PKI CA names — completion offers these for a certificate's
    /// `ca` value and `set/delete pki ca …`.
    pub fn pki_ca_names(&self) -> Vec<String> {
        self.draft.pki_cas.iter().map(|(n, _)| n.clone()).collect()
    }

    /// The declared update channel names — completion offers these for
    /// `set/delete update channel …`.
    pub fn update_channel_names(&self) -> Vec<String> {
        self.draft
            .update
            .as_ref()
            .map(|u| u.channels.iter().map(|c| c.name.clone()).collect())
            .unwrap_or_default()
    }

    /// The declared PKI certificate names — completion offers these for
    /// `set/delete pki certificate …`.
    pub fn pki_certificate_names(&self) -> Vec<String> {
        self.draft
            .pki_certs
            .iter()
            .map(|(n, _)| n.clone())
            .collect()
    }

    /// The declared WireGuard tunnel names (keys of `[[vpn.wireguard]]`) —
    /// completion offers these for `set/delete vpn wireguard …`.
    pub fn wireguard_names(&self) -> Vec<String> {
        self.draft
            .wireguard
            .iter()
            .map(|(n, _)| n.clone())
            .collect()
    }

    /// `set <path...> <value>` — set one config node.
    pub fn set(&mut self, args: &[&str]) -> Result<()> {
        match args {
            // Host-wide settings.
            ["system", "hostname", v] => self.draft.hostname = Some((*v).to_string()),
            // Console keyboard, locale and timezone. Validated at commit against
            // what the system actually has, rather than against a list this
            // appliance would have to keep in step with tzdata.
            ["system", "keyboard", v] => self.draft.keyboard = Some((*v).to_string()),
            ["system", "locale", v] => self.draft.locale = Some((*v).to_string()),
            ["system", "timezone", v] => self.draft.timezone = Some((*v).to_string()),

            // Interfaces (incl. VLAN subinterfaces).
            // Bare `set interface <name>` just declares the node (a NIC with no
            // config yet — e.g. a bridge/bond member port that carries no address).
            ["interface", name] => {
                self.draft.iface_mut(name);
            }
            // A free-text description may contain spaces, so the tail is captured
            // and rejoined; `disabled` is a bool.
            ["interface", name, "description", rest @ ..] if !rest.is_empty() => {
                let desc = rest.join(" ");
                crate::config::validate_description(&desc)?;
                self.draft.iface_mut(name).description = Some(desc);
            }
            ["interface", name, "disabled", v] => {
                self.draft.iface_mut(name).disabled = Some(parse_bool(v)?);
            }
            ["interface", name, "zone", v] => {
                self.draft.iface_mut(name).zone = Some((*v).to_string())
            }
            ["interface", name, "address", v] => {
                validate_address(v)?;
                self.draft.iface_mut(name).address = Some((*v).to_string());
            }
            // Port security (B12). Two leaves rather than one because they are
            // independently useful: a tap gets both, a trunk port to a switch
            // might reasonably get neither.
            ["interface", name, "ingress-limit", v] => {
                let mbit: u32 = v
                    .parse()
                    .with_context(|| format!("invalid ingress-limit {v:?}"))?;
                if mbit == 0 {
                    anyhow::bail!(
                        "an ingress-limit of 0 would stop the port entirely; \
                         `delete interface {name} ingress-limit` removes the ceiling"
                    );
                }
                self.draft.iface_mut(name).ingress_limit = Some(mbit);
            }
            ["interface", name, "port-security", "mac", v] => {
                crate::config::validate_mac(v)?;
                self.draft.iface_mut(name).bind_mac = Some(v.to_lowercase());
            }
            ["interface", name, "port-security", "address", v] => {
                validate_bind_address(v)?;
                let e = self.draft.iface_mut(name);
                if !e.bind_addresses.iter().any(|a| a == v) {
                    e.bind_addresses.push((*v).to_string());
                }
            }
            ["interface", name, "address6", v] => {
                if *v != "auto" && *v != "dhcp" {
                    crate::config::validate_ipv6_cidr(v)?;
                }
                self.draft.iface_mut(name).address6 = Some((*v).to_string());
            }
            ["interface", name, "pd-from", v] => {
                self.draft.iface_mut(name).pd_from = Some((*v).to_string());
            }
            ["interface", name, "pd-subnet", v] => {
                let id: u8 = v
                    .parse()
                    .with_context(|| format!("invalid pd-subnet {v:?}"))?;
                self.draft.iface_mut(name).pd_subnet = Some(id);
            }
            ["interface", name, "parent", v] => {
                self.draft.iface_mut(name).parent = Some((*v).to_string())
            }
            ["interface", name, "vlan", v] => {
                self.draft.iface_mut(name).vlan = Some(
                    v.parse()
                        .with_context(|| format!("invalid vlan id {v:?}"))?,
                );
            }

            // Per-port 802.1Q VLAN filtering (only on a member of a vlan-aware
            // bridge): a CSV of tagged ids, and a single untagged (PVID) id.
            ["interface", name, "vlan-tagged", v] => {
                let mut ids = Vec::new();
                for part in v.split(',') {
                    let id: u16 = part
                        .trim()
                        .parse()
                        .with_context(|| format!("invalid vlan id {part:?}"))?;
                    ids.push(id);
                }
                self.draft.iface_mut(name).vlan_tagged = ids;
            }
            ["interface", name, "vlan-untagged", v] => {
                self.draft.iface_mut(name).vlan_untagged = Some(
                    v.parse()
                        .with_context(|| format!("invalid vlan id {v:?}"))?,
                );
            }

            // Built-in DHCP server on an interface (needs a static address).
            // `enable` just switches it on; the sub-fields refine the pool/DNS.
            ["interface", name, "dhcp-server", "enable"] => {
                self.draft.iface_mut(name).dhcp_mut();
            }
            ["interface", name, "dhcp-server", "disable"] => {
                self.draft.iface_mut(name).dhcp_server = None;
            }
            ["interface", name, "dhcp-server", "pool-offset", v] => {
                let off: u32 = v
                    .parse()
                    .with_context(|| format!("invalid pool-offset {v:?}"))?;
                self.draft.iface_mut(name).dhcp_mut().pool_offset = Some(off);
            }
            ["interface", name, "dhcp-server", "pool-size", v] => {
                let size: u32 = v
                    .parse()
                    .with_context(|| format!("invalid pool-size {v:?}"))?;
                self.draft.iface_mut(name).dhcp_mut().pool_size = Some(size);
            }
            ["interface", name, "dhcp-server", "dns", v] => {
                for s in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    validate_ipv4(s)?;
                }
                append_csv(&mut self.draft.iface_mut(name).dhcp_mut().dns, v);
            }
            ["interface", name, "dhcp-server", "lease-time", v] => {
                // Accept a human duration (`12h`, `1h30m`) or bare seconds.
                let lease = parse_duration_secs(v)?;
                self.draft.iface_mut(name).dhcp_mut().lease_time = Some(lease);
            }
            ["interface", name, "dhcp-server", "default-router", v] => {
                validate_ipv4(v)?;
                self.draft.iface_mut(name).dhcp_mut().default_router = Some((*v).to_string());
            }
            ["interface", name, "dhcp-server", "domain", v] => {
                self.draft.iface_mut(name).dhcp_mut().domain = Some((*v).to_string());
            }
            // A static reservation: `static-mapping <name> mac <mac> ip <ip>` in
            // one line, or the mac/ip set separately (both filled by commit).
            [
                "interface",
                name,
                "dhcp-server",
                "static-mapping",
                lname,
                "mac",
                mac,
                "ip",
                ip,
            ] => {
                crate::config::validate_mac(mac)?;
                validate_ipv4(ip)?;
                let lease = self
                    .draft
                    .iface_mut(name)
                    .dhcp_mut()
                    .static_lease_mut(lname);
                lease.mac = Some((*mac).to_string());
                lease.ip = Some((*ip).to_string());
            }
            [
                "interface",
                name,
                "dhcp-server",
                "static-mapping",
                lname,
                "mac",
                mac,
            ] => {
                crate::config::validate_mac(mac)?;
                self.draft
                    .iface_mut(name)
                    .dhcp_mut()
                    .static_lease_mut(lname)
                    .mac = Some((*mac).to_string());
            }
            [
                "interface",
                name,
                "dhcp-server",
                "static-mapping",
                lname,
                "ip",
                ip,
            ] => {
                validate_ipv4(ip)?;
                self.draft
                    .iface_mut(name)
                    .dhcp_mut()
                    .static_lease_mut(lname)
                    .ip = Some((*ip).to_string());
            }

            // IPv6 Router Advertisements (SLAAC) on an interface. `enable` just
            // switches it on; `prefix`/`dns` accept comma-separated lists.
            ["interface", name, "router-advert", "enable"] => {
                self.draft.iface_mut(name).ra_mut();
            }
            ["interface", name, "router-advert", "disable"] => {
                self.draft.iface_mut(name).router_advert = None;
            }
            ["interface", name, "router-advert", "prefix", v] => {
                for p in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    crate::config::validate_ipv6_cidr(p)?;
                }
                append_csv(&mut self.draft.iface_mut(name).ra_mut().prefixes, v);
            }
            ["interface", name, "router-advert", "dns", v] => {
                for s in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    validate_ipv6(s)?;
                }
                append_csv(&mut self.draft.iface_mut(name).ra_mut().dns, v);
            }
            ["interface", name, "router-advert", "managed", v] => {
                self.draft.iface_mut(name).ra_mut().managed = parse_bool(v)?;
            }
            ["interface", name, "router-advert", "other-config", v] => {
                self.draft.iface_mut(name).ra_mut().other_config = parse_bool(v)?;
            }
            ["interface", name, "router-advert", "router-lifetime", v] => {
                let life: u32 = v
                    .parse()
                    .with_context(|| format!("invalid router-lifetime {v:?}"))?;
                self.draft.iface_mut(name).ra_mut().router_lifetime = Some(life);
            }
            // Stateful DHCPv6: `dhcp6-pool start|end <ipv6>` bounds the address pool,
            // `lease-time` sets its lease. Setting any turns the RA's Managed flag on
            // at render; validation ties the pool to an advertised prefix at commit.
            ["interface", name, "router-advert", "dhcp6-pool", "start", v] => {
                validate_ipv6(v)?;
                self.draft.iface_mut(name).ra_mut().dhcp6_pool_mut().start = v.to_string();
            }
            ["interface", name, "router-advert", "dhcp6-pool", "end", v] => {
                validate_ipv6(v)?;
                self.draft.iface_mut(name).ra_mut().dhcp6_pool_mut().end = v.to_string();
            }
            [
                "interface",
                name,
                "router-advert",
                "dhcp6-pool",
                "lease-time",
                v,
            ] => {
                let lease = parse_duration_secs(v)?;
                self.draft
                    .iface_mut(name)
                    .ra_mut()
                    .dhcp6_pool_mut()
                    .lease_time = Some(lease);
            }

            // Bridge / bond / wireguard: `type` makes this a virtual device;
            // `member` enslaves a NIC to a bridge/bond (repeatable → appends);
            // `bond-mode` sets a bond's aggregation mode; `vlan-aware` turns on
            // 802.1Q filtering on a bridge.
            ["interface", name, "type", v] => {
                let ty = match *v {
                    "bridge" => IfaceType::Bridge,
                    "bond" => IfaceType::Bond,
                    "wireguard" => IfaceType::Wireguard,
                    "pppoe" => IfaceType::Pppoe,
                    "gre" => IfaceType::Gre,
                    "ipip" => IfaceType::Ipip,
                    "gretap" => IfaceType::Gretap,
                    "macvlan" => IfaceType::Macvlan,
                    "macsec" => IfaceType::Macsec,
                    "l2tpv3" => IfaceType::L2tpv3,
                    "dummy" => IfaceType::Dummy,
                    "vti" => IfaceType::Vti,
                    "wireless" => IfaceType::Wireless,
                    "wwan" => IfaceType::Wwan,
                    other => {
                        bail!(
                            "interface type {other:?}: expected \"bridge\", \"bond\", \"dummy\", \"wireguard\", \"pppoe\", \"gre\", \"ipip\", \"gretap\", \"macvlan\", \"macsec\", \"l2tpv3\", \"vti\", \"wireless\" or \"wwan\""
                        )
                    }
                };
                self.draft.iface_mut(name).if_type = Some(ty);
            }
            ["interface", name, "member", v] => {
                let members = &mut self.draft.iface_mut(name).members;
                if !members.iter().any(|m| m == v) {
                    members.push((*v).to_string());
                }
            }
            ["interface", name, "bond-mode", v] => {
                if !crate::config::BOND_MODES.contains(v) {
                    bail!(
                        "bond-mode {v:?}: expected one of {:?}",
                        crate::config::BOND_MODES
                    );
                }
                self.draft.iface_mut(name).bond_mode = Some((*v).to_string());
            }
            // 802.1ad QinQ tag protocol on a VLAN subinterface, and the MACVLAN
            // mode on a `type = macvlan` pseudo-NIC (roadmap C14). The cross-field
            // constraints (VLAN-only / macvlan-only) are enforced by `validate`.
            ["interface", name, "vlan-protocol", v] => {
                if !matches!(*v, "802.1q" | "802.1ad") {
                    bail!("vlan-protocol {v:?}: expected \"802.1q\" or \"802.1ad\"");
                }
                self.draft.iface_mut(name).vlan_protocol = Some((*v).to_string());
            }
            ["interface", name, "macvlan-mode", v] => {
                if !matches!(*v, "bridge" | "private" | "vepa" | "passthru") {
                    bail!(
                        "macvlan-mode {v:?}: expected \"bridge\", \"private\", \"vepa\" or \"passthru\""
                    );
                }
                self.draft.iface_mut(name).macvlan_mode = Some((*v).to_string());
            }
            ["interface", name, "macsec-key", v] => {
                // Deep validation (hex length, macsec type) runs at materialize time;
                // reject an obviously non-hex value early for a friendlier error.
                if !v.bytes().all(|b| b.is_ascii_hexdigit()) {
                    bail!("macsec-key must be a hex string (32 or 64 chars)");
                }
                self.draft.iface_mut(name).macsec_key = Some((*v).to_string());
            }
            ["interface", name, "macsec-peer", v] => {
                crate::config::validate_mac(v)?;
                self.draft.iface_mut(name).macsec_peer = Some((*v).to_string());
            }
            ["interface", name, "vlan-aware", v] => {
                self.draft.iface_mut(name).vlan_aware = Some(parse_bool(v)?);
            }
            ["interface", name, "mtu", v] => {
                let mtu: u16 = v.parse().with_context(|| format!("invalid mtu {v:?}"))?;
                self.draft.iface_mut(name).mtu = Some(mtu);
            }
            // `pmtu` clamps to whatever the path turns out to be; a number
            // clamps to that number. Anything under 536 is below the minimum MSS
            // every TCP implementation must accept, so it is a typo, not a
            // policy.
            ["interface", name, "mss", v] => {
                if !v.eq_ignore_ascii_case("pmtu") {
                    let mss: u16 = v
                        .parse()
                        .with_context(|| format!("interface {name} mss {v:?}: a size or `pmtu`"))?;
                    if mss < 536 {
                        bail!(
                            "interface {name} mss {mss}: below the 536-byte minimum every TCP accepts"
                        );
                    }
                }
                self.draft.iface_mut(name).mss = Some(v.to_ascii_lowercase());
            }
            ["interface", name, "mac", v] => {
                crate::config::validate_mac(v)?;
                self.draft.iface_mut(name).mac = Some((*v).to_string());
            }

            // The cellular bearer. The first field creates the block.
            ["interface", name, "wwan", "apn", v] => {
                if v.is_empty() || v.contains(',') {
                    bail!("interface {name} wwan apn {v:?}: non-empty, no comma");
                }
                self.draft.iface_mut(name).wwan_mut().apn = Some((*v).to_string());
            }
            ["interface", name, "wwan", "username", v] => {
                self.draft.iface_mut(name).wwan_mut().username = Some((*v).to_string());
            }
            ["interface", name, "wwan", "password", v] => {
                self.draft.iface_mut(name).wwan_mut().password = Some((*v).to_string());
            }
            ["interface", name, "wwan", "pin", v] => {
                if !(4..=8).contains(&v.len()) || !v.bytes().all(|b| b.is_ascii_digit()) {
                    bail!("interface {name} wwan pin: 4-8 digits");
                }
                self.draft.iface_mut(name).wwan_mut().pin = Some((*v).to_string());
            }
            ["interface", name, "wwan", "ip-type", v] => {
                if !matches!(*v, "ipv4" | "ipv6" | "ipv4v6") {
                    bail!("interface {name} wwan ip-type {v:?}: ipv4 | ipv6 | ipv4v6");
                }
                self.draft.iface_mut(name).wwan_mut().ip_type = Some((*v).to_string());
            }

            // Wireless. The first field creates the block, the way the first
            // `pppoe` field does; commit checks what a radio in each role needs.
            ["interface", name, "wireless", "mode", v] => {
                if !matches!(*v, "access-point" | "station") {
                    bail!("interface {name} wireless mode {v:?}: access-point | station");
                }
                self.draft.iface_mut(name).wireless_mut().mode = Some((*v).to_string());
            }
            ["interface", name, "wireless", "ssid", v] => {
                if v.is_empty() || v.len() > 32 {
                    bail!("interface {name} wireless ssid: 1-32 characters");
                }
                self.draft.iface_mut(name).wireless_mut().ssid = Some((*v).to_string());
            }
            ["interface", name, "wireless", "country", v] => {
                let c = v.to_ascii_uppercase();
                if c.len() != 2 || !c.bytes().all(|b| b.is_ascii_uppercase()) {
                    bail!("interface {name} wireless country {v:?}: a two-letter ISO code");
                }
                self.draft.iface_mut(name).wireless_mut().country = Some(c);
            }
            ["interface", name, "wireless", "channel", v] => {
                let c: u8 = v
                    .parse()
                    .ok()
                    .filter(|c| *c > 0)
                    .with_context(|| format!("interface {name} wireless channel {v:?}"))?;
                self.draft.iface_mut(name).wireless_mut().channel = Some(c);
            }
            ["interface", name, "wireless", "band", v] => {
                if !matches!(*v, "b" | "g" | "a" | "n" | "ac" | "ax") {
                    bail!("interface {name} wireless band {v:?}: b | g | a | n | ac | ax");
                }
                self.draft.iface_mut(name).wireless_mut().band = Some((*v).to_string());
            }
            ["interface", name, "wireless", "hide-ssid", v] => {
                self.draft.iface_mut(name).wireless_mut().hide_ssid = parse_bool(v)?;
            }
            ["interface", name, "wireless", "isolate-stations", v] => {
                self.draft.iface_mut(name).wireless_mut().isolate_stations = parse_bool(v)?;
            }
            ["interface", name, "wireless", "max-stations", v] => {
                let n: u16 = v
                    .parse()
                    .with_context(|| format!("interface {name} wireless max-stations {v:?}"))?;
                self.draft.iface_mut(name).wireless_mut().max_stations = Some(n);
            }
            ["interface", name, "wireless", "wpa", "mode", v] => {
                if !matches!(*v, "wpa2" | "wpa3" | "wpa2+wpa3") {
                    bail!("interface {name} wireless wpa mode {v:?}: wpa2 | wpa3 | wpa2+wpa3");
                }
                self.draft.iface_mut(name).wireless_mut().wpa_mode = Some((*v).to_string());
            }
            ["interface", name, "wireless", "wpa", "passphrase", v] => {
                if !(8..=63).contains(&v.len()) {
                    bail!("interface {name} wireless wpa passphrase: 8-63 characters");
                }
                self.draft.iface_mut(name).wireless_mut().wpa_passphrase = Some((*v).to_string());
            }

            // NIC hardware, applied with `ethtool`. A card that refuses one of
            // these warns rather than failing the commit — see `apply_ethernet`.
            ["interface", name, "ethernet", "speed", v] => {
                let s: u32 = v
                    .parse()
                    .with_context(|| format!("interface {name} ethernet speed {v:?}: Mbit/s"))?;
                self.draft.iface_mut(name).ethernet.speed = Some(s);
            }
            ["interface", name, "ethernet", "duplex", v] => {
                if !matches!(*v, "full" | "half") {
                    bail!("interface {name} ethernet duplex {v:?}: full | half");
                }
                self.draft.iface_mut(name).ethernet.duplex = Some((*v).to_string());
            }
            [
                "interface",
                name,
                "ethernet",
                field @ ("rx-ring" | "tx-ring" | "rx-usecs" | "tx-usecs"),
                v,
            ] => {
                let n: u32 = v.parse().with_context(|| {
                    format!("interface {name} ethernet {field} {v:?}: a number")
                })?;
                let e = &mut self.draft.iface_mut(name).ethernet;
                match *field {
                    "rx-ring" => e.rx_ring = Some(n),
                    "tx-ring" => e.tx_ring = Some(n),
                    "rx-usecs" => e.rx_usecs = Some(n),
                    _ => e.tx_usecs = Some(n),
                }
            }
            ["interface", name, "ethernet", "adaptive-rx", v] => {
                self.draft.iface_mut(name).ethernet.adaptive_rx = parse_bool(v)?;
            }
            ["interface", name, "ethernet", "adaptive-tx", v] => {
                self.draft.iface_mut(name).ethernet.adaptive_tx = parse_bool(v)?;
            }

            // Bridge, bridge-port and bond detail. Numbers are parsed here so a
            // typo is refused where it was typed; the cross-field rules (STP
            // timers without STP, a primary that is not a member) are checked at
            // commit, where the whole device is visible.
            ["interface", name, "bridge", "stp", v] => {
                self.draft.iface_mut(name).bridge.stp = parse_bool(v)?;
            }
            ["interface", name, "bridge", "igmp-snooping", v] => {
                self.draft.iface_mut(name).bridge.igmp_snooping = parse_bool(v)?;
            }
            ["interface", name, "bridge", "igmp-querier", v] => {
                self.draft.iface_mut(name).bridge.igmp_querier = parse_bool(v)?;
            }
            ["interface", name, "bridge", "priority", v] => {
                let p: u16 = v
                    .parse()
                    .with_context(|| format!("interface {name} bridge priority {v:?}: 0-65535"))?;
                self.draft.iface_mut(name).bridge.priority = Some(p);
            }
            [
                "interface",
                name,
                "bridge",
                field @ ("hello-time" | "max-age" | "forward-delay" | "ageing-time"),
                v,
            ] => {
                let secs: u32 = v
                    .parse()
                    .with_context(|| format!("interface {name} bridge {field} {v:?}: seconds"))?;
                let b = &mut self.draft.iface_mut(name).bridge;
                match *field {
                    "hello-time" => b.hello_time = Some(secs),
                    "max-age" => b.max_age = Some(secs),
                    "forward-delay" => b.forward_delay = Some(secs),
                    _ => b.ageing_time = Some(secs),
                }
            }
            ["interface", name, "bridge-port", "cost", v] => {
                let c: u32 = v
                    .parse()
                    .ok()
                    .filter(|c| (1..=65535).contains(c))
                    .with_context(|| format!("interface {name} bridge-port cost {v:?}: 1-65535"))?;
                self.draft.iface_mut(name).bridge_port.cost = Some(c);
            }
            ["interface", name, "bridge-port", "priority", v] => {
                let p: u16 = v.parse().ok().filter(|p| *p <= 63).with_context(|| {
                    format!("interface {name} bridge-port priority {v:?}: 0-63")
                })?;
                self.draft.iface_mut(name).bridge_port.priority = Some(p);
            }
            ["interface", name, "bridge-port", "learning", v] => {
                self.draft.iface_mut(name).bridge_port.learning = Some(parse_bool(v)?);
            }
            ["interface", name, "bond", "hash-policy", v] => {
                crate::fieldcheck::bond_hash_policy(v)
                    .map_err(|e| anyhow::anyhow!("interface {name} {e}"))?;
                self.draft.iface_mut(name).bond.hash_policy = Some((*v).to_string());
            }
            ["interface", name, "bond", "lacp-rate", v] => {
                crate::fieldcheck::bond_lacp_rate(v)
                    .map_err(|e| anyhow::anyhow!("interface {name} {e}"))?;
                self.draft.iface_mut(name).bond.lacp_rate = Some((*v).to_string());
            }
            ["interface", name, "bond", "min-links", v] => {
                let n: u16 = v
                    .parse()
                    .with_context(|| format!("interface {name} bond min-links {v:?}: a count"))?;
                self.draft.iface_mut(name).bond.min_links = Some(n);
            }
            ["interface", name, "bond", "primary", v] => {
                self.draft.iface_mut(name).bond.primary = Some((*v).to_string());
            }
            [
                "interface",
                name,
                "bond",
                field @ ("mii-interval" | "arp-interval"),
                v,
            ] => {
                let ms: u32 = v.parse().with_context(|| {
                    format!("interface {name} bond {field} {v:?}: milliseconds")
                })?;
                let b = &mut self.draft.iface_mut(name).bond;
                if *field == "mii-interval" {
                    b.mii_interval = Some(ms);
                } else {
                    b.arp_interval = Some(ms);
                }
            }
            ["interface", name, "bond", "arp-target", v] => {
                validate_ipv4(v)?;
                let b = &mut self.draft.iface_mut(name).bond;
                if !b.arp_target.iter().any(|t| t == v) {
                    b.arp_target.push((*v).to_string());
                }
            }

            ["interface", name, "vti-key", v] => {
                let key: u32 = v
                    .parse()
                    .ok()
                    .filter(|k| *k != 0)
                    .with_context(|| format!("interface {name} vti-key {v:?}: 1-4294967295"))?;
                self.draft.iface_mut(name).vti_key = Some(key);
            }

            // Port mirroring. The destination is validated at commit — a mirror
            // to a link this box does not have is a monitor port that is quietly
            // dark, which is worse than no mirror at all.
            ["interface", name, "mirror-ingress", v] => {
                self.draft.iface_mut(name).mirror_ingress = Some((*v).to_string());
            }
            ["interface", name, "mirror-egress", v] => {
                self.draft.iface_mut(name).mirror_egress = Some((*v).to_string());
            }

            // Per-link IPv4 behaviour. These are kernel switches, not firewall
            // policy — the firewall decides whether a packet may pass, these
            // decide whether the link is a router, whose ARP it answers and which
            // address it announces itself under.
            ["interface", name, "ip", "disable-forwarding", v] => {
                self.draft.iface_mut(name).ip.disable_forwarding = parse_bool(v)?;
            }
            ["interface", name, "ip", "proxy-arp", v] => {
                self.draft.iface_mut(name).ip.proxy_arp = parse_bool(v)?;
            }
            ["interface", name, "ip", "proxy-arp-pvlan", v] => {
                self.draft.iface_mut(name).ip.proxy_arp_pvlan = parse_bool(v)?;
            }
            ["interface", name, "ip", "arp-cache-timeout", v] => {
                let secs: u32 = v.parse().with_context(|| {
                    format!("interface {name} ip arp-cache-timeout {v:?}: seconds")
                })?;
                if secs == 0 {
                    bail!("interface {name} ip arp-cache-timeout 0: an entry would never be valid");
                }
                self.draft.iface_mut(name).ip.arp_cache_timeout = Some(secs);
            }
            ["interface", name, "ip", "arp-filter", v] => {
                self.draft.iface_mut(name).ip.arp_filter = parse_bool(v)?;
            }
            ["interface", name, "ip", "arp-accept", v] => {
                self.draft.iface_mut(name).ip.arp_accept = parse_bool(v)?;
            }
            ["interface", name, "ip", "arp-announce", v] => {
                self.draft.iface_mut(name).ip.arp_announce = parse_bool(v)?;
            }
            ["interface", name, "ip", "arp-ignore", v] => {
                self.draft.iface_mut(name).ip.arp_ignore = parse_bool(v)?;
            }
            ["interface", name, "ip", "directed-broadcast", v] => {
                self.draft.iface_mut(name).ip.directed_broadcast = parse_bool(v)?;
            }

            // Per-link IPv6 behaviour.
            ["interface", name, "ipv6", "disable-forwarding", v] => {
                self.draft.iface_mut(name).ipv6.disable_forwarding = parse_bool(v)?;
            }
            ["interface", name, "ipv6", "no-link-local", v] => {
                self.draft.iface_mut(name).ipv6.no_link_local = parse_bool(v)?;
            }
            ["interface", name, "ipv6", "dad-transmits", v] => {
                let n: u8 = v.parse().with_context(|| {
                    format!("interface {name} ipv6 dad-transmits {v:?}: a count")
                })?;
                self.draft.iface_mut(name).ipv6.dad_transmits = Some(n);
            }
            // 0 use anyway / 1 disable the address / 2 disable IPv6 on the link.
            ["interface", name, "ipv6", "accept-dad", v] => {
                let n: u8 = v.parse().ok().filter(|n| *n <= 2).with_context(|| {
                    format!("interface {name} ipv6 accept-dad {v:?}: 0, 1 or 2")
                })?;
                self.draft.iface_mut(name).ipv6.accept_dad = Some(n);
            }

            // What the DHCPv4 client on this link sends and accepts.
            ["interface", name, "dhcp", "client-id", v] => {
                if !matches!(*v, "mac" | "duid") {
                    bail!("interface {name} dhcp client-id {v:?}: `mac` or `duid`");
                }
                self.draft.iface_mut(name).dhcp.client_id = Some((*v).to_string());
            }
            ["interface", name, "dhcp", "duid", v] => {
                crate::config::validate_duid(v)?;
                self.draft.iface_mut(name).dhcp.duid = Some(v.to_ascii_lowercase());
            }
            ["interface", name, "dhcp", "host-name", v] => {
                crate::fieldcheck::dhcp_host_name(v)
                    .map_err(|e| anyhow::anyhow!("interface {name} {e}"))?;
                self.draft.iface_mut(name).dhcp.host_name = Some((*v).to_string());
            }
            ["interface", name, "dhcp", "vendor-class-id", v] => {
                self.draft.iface_mut(name).dhcp.vendor_class_id = Some((*v).to_string());
            }
            ["interface", name, "dhcp", "user-class", v] => {
                self.draft.iface_mut(name).dhcp.user_class = Some((*v).to_string());
            }
            ["interface", name, "dhcp", "no-default-route", v] => {
                self.draft.iface_mut(name).dhcp.no_default_route = parse_bool(v)?;
            }
            ["interface", name, "dhcp", "default-route-distance", v] => {
                let m: u32 = v.parse().with_context(|| {
                    format!("interface {name} dhcp default-route-distance {v:?}: a metric")
                })?;
                self.draft.iface_mut(name).dhcp.default_route_distance = Some(m);
            }
            ["interface", name, "dhcp", "reject", v] => {
                crate::config::validate_cidr_or_ip(v)?;
                let d = self.draft.iface_mut(name);
                if !d.dhcp.reject.iter().any(|r| r == v) {
                    d.dhcp.reject.push((*v).to_string());
                }
            }

            // What the DHCPv6 client on this link sends and accepts.
            ["interface", name, "dhcpv6", "duid", v] => {
                crate::config::validate_duid(v)?;
                self.draft.iface_mut(name).dhcpv6.duid = Some(v.to_ascii_lowercase());
            }
            ["interface", name, "dhcpv6", "rapid-commit", v] => {
                self.draft.iface_mut(name).dhcpv6.rapid_commit = parse_bool(v)?;
            }
            ["interface", name, "dhcpv6", "parameters-only", v] => {
                self.draft.iface_mut(name).dhcpv6.parameters_only = parse_bool(v)?;
            }
            ["interface", name, "dhcpv6", "no-release", v] => {
                self.draft.iface_mut(name).dhcpv6.no_release = parse_bool(v)?;
            }

            // Kernel tunnel endpoints/tunables (a `type = gre|ipip|gretap` link,
            // roadmap C3). `local`/`remote` are bare endpoint IPs; `key` is the
            // optional GRE key; `ttl` is the outer TTL. Cross-type consistency
            // (both endpoints, same family, key only on gre/gretap) is checked at
            // commit by `validate`.
            ["interface", name, "local", v] => {
                v.parse::<std::net::IpAddr>()
                    .with_context(|| format!("invalid tunnel local endpoint {v:?}"))?;
                self.draft.iface_mut(name).local = Some((*v).to_string());
            }
            ["interface", name, "remote", v] => {
                v.parse::<std::net::IpAddr>()
                    .with_context(|| format!("invalid tunnel remote endpoint {v:?}"))?;
                self.draft.iface_mut(name).remote = Some((*v).to_string());
            }
            ["interface", name, "key", v] => {
                let key: u32 = v
                    .parse()
                    .with_context(|| format!("invalid tunnel key {v:?} (0–4294967295)"))?;
                self.draft.iface_mut(name).tunnel_key = Some(key);
            }
            ["interface", name, "ttl", v] => {
                let ttl: u8 = v
                    .parse()
                    .with_context(|| format!("invalid tunnel ttl {v:?} (0–255)"))?;
                self.draft.iface_mut(name).ttl = Some(ttl);
            }

            // PPPoE client credentials/tunables (a `type = pppoe` uplink). The
            // password is stored here and rendered to a 0600 secrets file, never
            // into the world-readable peer options.
            ["interface", name, "pppoe", "username", v] => {
                self.draft.iface_mut(name).pppoe_mut().username = Some((*v).to_string());
            }
            ["interface", name, "pppoe", "password", v] => {
                crate::fieldcheck::pppoe_client_password(v)
                    .map_err(|e| anyhow::anyhow!("interface {name} {e}"))?;
                self.draft.iface_mut(name).pppoe_mut().password = Some((*v).to_string());
            }
            ["interface", name, "pppoe", "service-name", v] => {
                self.draft.iface_mut(name).pppoe_mut().service_name = Some((*v).to_string());
            }
            ["interface", name, "pppoe", "ac-name", v] => {
                self.draft.iface_mut(name).pppoe_mut().ac_name = Some((*v).to_string());
            }
            ["interface", name, "pppoe", "mru", v] => {
                let mru: u16 = v.parse().with_context(|| format!("invalid mru {v:?}"))?;
                self.draft.iface_mut(name).pppoe_mut().mru = Some(mru);
            }

            // QoS / traffic shaping (roadmap C8). The first `qos` field creates
            // the block; `discipline` picks cake or fq_codel. Values are format-
            // validated here (tc rate/time) and cross-discipline-checked at commit.
            ["interface", name, "qos", "discipline", v] => {
                let d = match *v {
                    "cake" => QosDiscipline::Cake,
                    "fq_codel" | "fq-codel" => QosDiscipline::FqCodel,
                    other => bail!("qos discipline {other:?}: expected \"cake\" or \"fq_codel\""),
                };
                self.draft.iface_mut(name).qos_mut().discipline = Some(d);
            }
            ["interface", name, "qos", "bandwidth", v] => {
                crate::config::validate_tc_rate(v)?;
                self.draft.iface_mut(name).qos_mut().bandwidth = Some((*v).to_string());
            }
            ["interface", name, "qos", "rtt", v] => {
                if !crate::config::CAKE_RTT_KEYWORDS.contains(v) {
                    crate::config::validate_tc_time(v)?;
                }
                self.draft.iface_mut(name).qos_mut().rtt = Some((*v).to_string());
            }
            ["interface", name, "qos", "nat", v] => {
                self.draft.iface_mut(name).qos_mut().nat = parse_bool(v)?;
            }
            ["interface", name, "qos", "ack-filter", v] => {
                self.draft.iface_mut(name).qos_mut().ack_filter = parse_bool(v)?;
            }
            ["interface", name, "qos", "diffserv", v] => {
                if !crate::config::CAKE_DIFFSERV_MODES.contains(v) {
                    bail!(
                        "qos diffserv {v:?}: expected one of {:?}",
                        crate::config::CAKE_DIFFSERV_MODES
                    );
                }
                self.draft.iface_mut(name).qos_mut().diffserv = Some((*v).to_string());
            }
            ["interface", name, "qos", "target", v] => {
                crate::config::validate_tc_time(v)?;
                self.draft.iface_mut(name).qos_mut().target = Some((*v).to_string());
            }
            ["interface", name, "qos", "interval", v] => {
                crate::config::validate_tc_time(v)?;
                self.draft.iface_mut(name).qos_mut().interval = Some((*v).to_string());
            }
            ["interface", name, "qos", "limit", v] => {
                let limit: u32 = v
                    .parse()
                    .with_context(|| format!("invalid qos limit {v:?}"))?;
                self.draft.iface_mut(name).qos_mut().limit = Some(limit);
            }

            // --- firewall { … } — everything firewall lives under this node ---
            ["firewall", "global", "conntrack", name, value] => {
                let mut candidate = self.draft.firewall.conntrack;
                candidate.set(
                    name,
                    Some(value.parse().context("expected timeout in seconds")?),
                )?;
                self.draft.firewall.conntrack = candidate;
            }
            // firewall global: the defaults every zone inherits.
            ["firewall", "global", "stateful", v] => {
                self.draft.firewall.stateful = Some(parse_bool(v)?)
            }
            ["firewall", "global", "block-icmp", v] => {
                self.draft.firewall.block_icmp = Some(parse_bool(v)?)
            }
            ["firewall", "global", "default-action", v] => {
                self.draft.firewall.default_action = Some(parse_action(v)?)
            }
            ["firewall", "global", "log", v] => self.draft.firewall.log = Some(parse_bool(v)?),
            ["firewall", "global", "fail-closed", v] => {
                self.draft.firewall.fail_closed = Some(parse_bool(v)?)
            }
            ["firewall", "global", "source-validation", v] => {
                self.draft.firewall.source_validation = Some(parse_source_validation(v)?)
            }
            ["firewall", "global", "geoip-block", v] => {
                for cc in v.split(',') {
                    let cc = crate::config::normalise_country(cc)?;
                    push_unique(&mut self.draft.firewall.geoip_block, &cc);
                }
            }
            // C15 SYN proxy. Two forms: the bare port, and the port with the MSS
            // to advertise. Re-stating a port replaces its settings rather than
            // adding a second entry, since one port has one proxy.
            ["firewall", "syn-protect", port] => {
                let port = parse_syn_protect_port(port)?;
                set_syn_protect(&mut self.draft.firewall.syn_protect, port, None);
            }
            ["firewall", "syn-protect", port, "mss", mss] => {
                let port = parse_syn_protect_port(port)?;
                let mss: u16 = mss
                    .parse()
                    .map_err(|_| anyhow::anyhow!("mss must be a number, got {mss:?}"))?;
                // Refused rather than clamped: a proxy quietly advertising
                // something other than what was written is discovered months
                // later as a throughput mystery. 536 is the IPv4 minimum every
                // implementation must accept, 1460 the untunnelled maximum.
                if !(536..=1460).contains(&mss) {
                    bail!("mss {mss} is outside 536..1460");
                }
                set_syn_protect(&mut self.draft.firewall.syn_protect, port, Some(mss));
            }
            ["firewall", "global", "block", v] => {
                validate_block_entry(v)?;
                push_unique(&mut self.draft.firewall.blocklist, v);
            }

            // firewall zone <name>: per-zone posture overrides.
            ["firewall", "zone", name, "description", rest @ ..] if !rest.is_empty() => {
                let desc = rest.join(" ");
                crate::config::validate_description(&desc)?;
                self.draft.zone_mut(name).description = Some(desc);
            }
            ["firewall", "zone", name, "stateful", v] => {
                self.draft.zone_mut(name).stateful = Some(parse_bool(v)?)
            }
            ["firewall", "zone", name, "block-icmp", v] => {
                self.draft.zone_mut(name).block_icmp = Some(parse_bool(v)?)
            }
            ["firewall", "zone", name, "default-action", v] => {
                self.draft.zone_mut(name).default_action = Some(parse_action(v)?)
            }
            ["firewall", "zone", name, "log", v] => {
                self.draft.zone_mut(name).log = Some(parse_bool(v)?)
            }
            ["firewall", "zone", name, "source-validation", v] => {
                self.draft.zone_mut(name).source_validation = Some(parse_source_validation(v)?)
            }
            ["firewall", "zone", name, "geoip-block", v] => {
                for cc in v.split(',') {
                    let cc = crate::config::normalise_country(cc)?;
                    push_unique(&mut self.draft.zone_mut(name).geoip_block, &cc);
                }
            }
            ["firewall", "zone", name, "block", v] => {
                validate_block_entry(v)?;
                push_unique(&mut self.draft.zone_mut(name).blocklist, v);
            }

            // firewall rule <name>: zone-to-zone rules.
            ["firewall", "rule", name, "description", rest @ ..] if !rest.is_empty() => {
                let desc = rest.join(" ");
                crate::config::validate_description(&desc)?;
                self.draft.rule_mut(name).description = Some(desc);
            }
            ["firewall", "rule", name, "disabled", v] => {
                self.draft.rule_mut(name).disabled = Some(parse_bool(v)?)
            }
            ["firewall", "rule", name, "from", v] => {
                self.draft.rule_mut(name).from = Some((*v).to_string())
            }
            ["firewall", "rule", name, "to", v] => {
                self.draft.rule_mut(name).to = Some((*v).to_string())
            }
            ["firewall", "rule", name, "action", v] => {
                self.draft.rule_mut(name).action = Some(parse_action(v)?)
            }
            ["firewall", "rule", name, "proto", v] => {
                self.draft.rule_mut(name).proto = Some(parse_proto(v)?)
            }
            ["firewall", "rule", name, "port", v] => {
                // A comma list is one rule matching several ports, not several
                // rules — which is how a service that *is* several ports (SMB is
                // 139 and 445) stays one thing to keep in step.
                let mut specs = Vec::new();
                for one in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    specs.push(PortSpec::parse(one)?);
                }
                self.draft.rule_mut(name).port = specs;
            }
            ["firewall", "rule", name, "icmp-type", v] => {
                // Stored as written and resolved at commit, when the rule's
                // protocol is known: `echo-request` is 8 in ICMP and 128 in
                // ICMPv6, so the number cannot be decided while the two fields
                // are still being typed in either order.
                self.draft.rule_mut(name).icmp_type = Some((*v).to_string())
            }
            ["firewall", "rule", name, "source-mac-group", v] => {
                self.draft.rule_mut(name).source_mac_group = Some((*v).to_string())
            }
            ["firewall", "rule", name, "interface-group", v] => {
                self.draft.rule_mut(name).interface_group = Some((*v).to_string())
            }
            ["firewall", "rule", name, "family", v] => {
                self.draft.rule_mut(name).family = Some((*v).to_string())
            }
            ["firewall", "rule", name, "direction", v] => {
                self.draft.rule_mut(name).direction = Some((*v).to_string())
            }
            ["firewall", "rule", name, "log", v] => {
                self.draft.rule_mut(name).log = Some(parse_bool(v)?)
            }
            ["firewall", "rule", name, "source", v] => {
                self.draft.rule_mut(name).source = Some((*v).to_string())
            }
            ["firewall", "rule", name, "source-group", v] => {
                self.draft.rule_mut(name).source_group = Some((*v).to_string())
            }
            ["firewall", "rule", name, "destination", v] => {
                self.draft.rule_mut(name).destination = Some((*v).to_string())
            }
            ["firewall", "rule", name, "destination-group", v] => {
                self.draft.rule_mut(name).destination_group = Some((*v).to_string())
            }
            ["firewall", "rule", name, "limit", v] => {
                self.draft.rule_mut(name).limit = Some(parse_u32(v, "limit")?)
            }
            ["firewall", "rule", name, "burst", v] => {
                self.draft.rule_mut(name).burst = Some(parse_u32(v, "burst")?)
            }
            ["firewall", "rule", name, "port-group", v] => {
                self.draft.rule_mut(name).port_group = Some((*v).to_string())
            }
            // Time-based rule schedule (roadmap C15): a weekly local-time window.
            ["firewall", "rule", name, "schedule", "days", v] => {
                let mut days = Vec::new();
                for d in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    days.push(crate::config::Day::parse(d).ok_or_else(|| {
                        anyhow::anyhow!("schedule day {d:?}: expected mon/tue/…/sun")
                    })?);
                }
                self.draft.rule_mut(name).schedule_mut().days = days;
            }
            ["firewall", "rule", name, "schedule", "start", v] => {
                if crate::config::parse_hhmm(v).is_none() {
                    bail!("schedule start {v:?}: expected HH:MM");
                }
                self.draft.rule_mut(name).schedule_mut().start = (*v).to_string();
            }
            ["firewall", "rule", name, "schedule", "end", v] => {
                if crate::config::parse_hhmm(v).is_none() {
                    bail!("schedule end {v:?}: expected HH:MM");
                }
                self.draft.rule_mut(name).schedule_mut().end = (*v).to_string();
            }

            // firewall group <kind> <name>: named aliases (address/port sets)
            // referenced by a rule's source-group / port-group. Members are a
            // comma-separated list and replace the group's contents.
            ["firewall", "group", "address-group", name, "address", v] => {
                let list = self
                    .draft
                    .groups
                    .address
                    .entry((*name).to_string())
                    .or_default();
                append_csv(list, v);
            }
            ["firewall", "group", "user-group", name, "user", v] => {
                let list = self
                    .draft
                    .groups
                    .user
                    .entry((*name).to_string())
                    .or_default();
                append_csv(list, v);
            }
            ["firewall", "group", "interface-group", name, "interface", v] => {
                let members: Vec<String> = v
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect();
                self.draft
                    .groups
                    .interface
                    .insert((*name).to_string(), members);
            }
            ["firewall", "group", "mac-group", name, "mac", v] => {
                let mut out = Vec::new();
                for one in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    crate::config::validate_mac(one)?;
                    out.push(one.to_ascii_lowercase());
                }
                self.draft.groups.mac.insert((*name).to_string(), out);
            }
            ["firewall", "group", "feed-group", name, "url", v] => {
                for one in v.split(',').map(str::trim).filter(|x| !x.is_empty()) {
                    if !one.starts_with("https://") {
                        bail!(
                            "firewall group feed-group {name} url {one:?}: https only — this \
                             list becomes firewall rules, and over plain http anything on the \
                             path decides what this box permits"
                        );
                    }
                }
                let list = self
                    .draft
                    .groups
                    .feed
                    .entry((*name).to_string())
                    .or_default();
                append_csv(list, v);
            }
            ["firewall", "group", "domain-group", name, "domain", v] => {
                let list = self
                    .draft
                    .groups
                    .domain
                    .entry((*name).to_string())
                    .or_default();
                append_csv(list, v);
            }
            ["firewall", "group", "port-group", name, "port", v] => {
                let list = self
                    .draft
                    .groups
                    .port
                    .entry((*name).to_string())
                    .or_default();
                for tok in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    let spec = PortSpec::parse(tok)?;
                    if !list.contains(&spec) {
                        list.push(spec);
                    }
                }
            }

            // --- load-balancer <name> { … } — a load-balanced service (C22) ---
            //
            // Its own top-level node, mirroring the `[[load-balancer]]` file key.
            // Not under `nat`: a service is a thing clients connect to, and
            // filing it under address translation would describe how it happens
            // to be implemented rather than what it is.
            ["load-balancer", name, "description", rest @ ..] if !rest.is_empty() => {
                let desc = rest.join(" ");
                crate::config::validate_description(&desc)?;
                self.draft.load_balancer_mut(name).description = Some(desc);
            }
            ["load-balancer", name, "disabled", v] => {
                self.draft.load_balancer_mut(name).disabled = Some(parse_bool(v)?)
            }
            ["load-balancer", name, "zone", v] => {
                self.draft.load_balancer_mut(name).zone = Some((*v).to_string())
            }
            ["load-balancer", name, "vip", v] => {
                validate_ipv4(v)?;
                self.draft.load_balancer_mut(name).vip = Some((*v).to_string());
            }
            ["load-balancer", name, "proto", v] => {
                self.draft.load_balancer_mut(name).proto = Some(parse_proto(v)?)
            }
            ["load-balancer", name, "port", v] => {
                self.draft.load_balancer_mut(name).port =
                    Some(v.parse().with_context(|| format!("invalid port {v:?}"))?);
            }
            // Appends, deduped — a pool is built one member at a time, and
            // `delete … backend <spec>` takes one back out.
            ["load-balancer", name, "backend", v] => {
                crate::config::parse_host_port(v)?;
                push_unique(&mut self.draft.load_balancer_mut(name).backends, v);
            }

            // --- nat { … } — address translation, its own top-level node ---

            // nat source <name>: masquerade (SNAT) a zone's outbound traffic.
            ["nat", "source", name, "description", rest @ ..] if !rest.is_empty() => {
                let desc = rest.join(" ");
                crate::config::validate_description(&desc)?;
                self.draft.nat_source_mut(name).description = Some(desc);
            }
            ["nat", "source", name, "disabled", v] => {
                self.draft.nat_source_mut(name).disabled = Some(parse_bool(v)?)
            }
            ["nat", "source", name, "cgnat-block-size", v] => {
                self.draft.nat_source_mut(name).cgnat_block_size =
                    Some(parse_u16(v, "cgnat-block-size")?)
            }
            ["nat", "source", name, "cgnat-base-port", v] => {
                self.draft.nat_source_mut(name).cgnat_base_port =
                    Some(parse_u16(v, "cgnat-base-port")?)
            }
            ["nat", "source", name, "to", v] => {
                let ip: std::net::Ipv4Addr =
                    v.parse().context("expected static SNAT IPv4 address")?;
                anyhow::ensure!(
                    !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
                    "expected unicast SNAT address"
                );
                self.draft.nat_source_mut(name).to = Some((*v).to_string());
            }
            ["nat", "source", name, "zone", v] => {
                self.draft.nat_source_mut(name).zone = Some((*v).to_string())
            }

            // nat destination <name>: inbound DNAT port-forward.
            ["nat", "destination", name, "description", rest @ ..] if !rest.is_empty() => {
                let desc = rest.join(" ");
                crate::config::validate_description(&desc)?;
                self.draft.nat_destination_mut(name).description = Some(desc);
            }
            ["nat", "destination", name, "disabled", v] => {
                self.draft.nat_destination_mut(name).disabled = Some(parse_bool(v)?)
            }
            ["nat", "destination", name, "zone", v] => {
                self.draft.nat_destination_mut(name).zone = Some((*v).to_string())
            }
            ["nat", "destination", name, "proto", v] => {
                self.draft.nat_destination_mut(name).proto = Some(parse_proto(v)?)
            }
            ["nat", "destination", name, "port", v] => {
                self.draft.nat_destination_mut(name).port =
                    Some(v.parse().with_context(|| format!("invalid port {v:?}"))?);
            }
            ["nat", "destination", name, "to", v] => {
                crate::config::parse_host_port(v)?;
                self.draft.nat_destination_mut(name).to = Some((*v).to_string());
            }
            ["nat", "destination", name, "hairpin", v] => {
                self.draft.nat_destination_mut(name).hairpin = parse_bool(v)?;
            }

            // nat npt66 <name>: stateless IPv6 prefix translation (RFC 6296).
            ["nat", "npt66", name, "description", rest @ ..] if !rest.is_empty() => {
                let desc = rest.join(" ");
                crate::config::validate_description(&desc)?;
                self.draft.nat_npt66_mut(name).description = Some(desc);
            }
            ["nat", "npt66", name, "interface", v] => {
                self.draft.nat_npt66_mut(name).interface = Some((*v).to_string());
            }
            ["nat", "npt66", name, "internal", v] => {
                crate::config::validate_ipv6_cidr(v)?;
                self.draft.nat_npt66_mut(name).internal = Some((*v).to_string());
            }
            ["nat", "npt66", name, "external", v] => {
                crate::config::validate_ipv6_cidr(v)?;
                self.draft.nat_npt66_mut(name).external = Some((*v).to_string());
            }

            // nat nat64: stateful IPv6→IPv4 translation (tayga) + DNS64 (unbound).
            // A single-instance sub-tree (no name key). Deep validation (prefix /96,
            // pool CIDR, interface declared) runs at materialize time.
            ["nat", "nat64", "enabled", v] => self.draft.nat64.enabled = Some(parse_bool(v)?),
            ["nat", "nat64", "prefix", v] => self.draft.nat64.prefix = Some((*v).to_string()),
            ["nat", "nat64", "pool", v] => self.draft.nat64.pool = Some((*v).to_string()),
            ["nat", "nat64", "interface", v] => self.draft.nat64.interface = Some((*v).to_string()),
            ["nat", "nat64", "dns64", v] => self.draft.nat64.dns64 = Some(parse_bool(v)?),

            // services dns: the box-wide LAN DNS forwarder (systemd-resolved).
            ["services", "dns", "upstream", v] => {
                for u in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if validate_ipv4(u).is_err() && validate_ipv6(u).is_err() {
                        bail!("services dns upstream {u:?}: not an IPv4 or IPv6 address");
                    }
                }
                append_csv(&mut self.draft.dns.upstream, v);
            }
            ["services", "dns", "serve-on", v] => {
                append_csv(&mut self.draft.dns.serve_on, v);
            }
            // A local DNS record: `host-override <name> <ip>` (split-horizon).
            ["services", "dns", "host-override", name, ip] => {
                if validate_ipv4(ip).is_err() && validate_ipv6(ip).is_err() {
                    bail!("services dns host-override {name:?}: {ip:?} is not an IP");
                }
                self.draft
                    .dns
                    .host_override
                    .insert((*name).to_string(), (*ip).to_string());
            }
            // Who may ask, and what is never asked upstream. Both are lists
            // that append rather than replace, like every other member set.
            ["services", "dns", "secure-upstream", v] => {
                for one in v.split(',').map(str::trim).filter(|x| !x.is_empty()) {
                    // The same grammar commit enforces, so a value refused there
                    // is refused here first, where the operator is still typing.
                    crate::config::validate_secure_upstream(one)
                        .with_context(|| format!("services dns secure-upstream {one:?}"))?;
                    push_unique(&mut self.draft.dns.secure_upstream, one);
                }
            }
            ["services", "dns", "allow-from", v] => {
                for one in v.split(',').map(str::trim).filter(|x| !x.is_empty()) {
                    crate::config::validate_cidr_or_ip(one)
                        .with_context(|| format!("services dns allow-from {one:?}"))?;
                    push_unique(&mut self.draft.dns.allow_from, one);
                }
            }
            ["services", "dns", "dont-query", v] => {
                for one in v.split(',').map(str::trim).filter(|x| !x.is_empty()) {
                    push_unique(&mut self.draft.dns.dont_query, one);
                }
            }
            // A sinkholed domain: `blocklist <domain>` (append, deduped).
            ["services", "dns", "blocklist", v] => {
                push_unique(&mut self.draft.dns.blocklist, v);
            }
            ["services", "dns", "dnssec", v] => {
                if !matches!(*v, "yes" | "no" | "allow-downgrade") {
                    bail!(
                        "services dns dnssec {v:?}: expected \"yes\", \"no\" or \"allow-downgrade\""
                    );
                }
                self.draft.dns.dnssec = Some((*v).to_string());
            }
            ["services", "dns", "cache-size", v] => {
                self.draft.dns.cache_size = Some(
                    v.parse()
                        .with_context(|| format!("invalid cache-size {v:?}"))?,
                );
            }
            ["services", "dns", "local-domain", v] => {
                self.draft.dns.local_domain = Some((*v).to_string());
            }

            // services ntp: the box-wide LAN NTP server (chrony).
            ["services", "ntp", "upstream", v] => {
                for u in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    crate::config::validate_host(u)?;
                }
                append_csv(&mut self.draft.ntp.upstream, v);
            }
            // `value` rather than a bare pair: every named thing in this grammar
            // carries named fields, and the console's object language reads that
            // shape. A bare `sysctl <name> <value>` would be the one node in the
            // tree that no generic renderer could show.
            ["firewall", "zone", name, "local", v] => {
                self.draft.zone_mut(name).local = parse_bool(v)?;
            }
            ["services", "dns", "negative-ttl", v] => {
                self.draft.dns.negative_ttl = Some(
                    v.parse()
                        .with_context(|| format!("invalid negative-ttl {v:?}"))?,
                );
            }
            // The text is prose, so it arrives as many tokens: join them back.
            // A TXT record whose value could not contain a space would be a TXT
            // record that cannot hold what people put in one.
            ["services", "dns", "txt-record", name, rest @ ..] if !rest.is_empty() => {
                let text = rest.join(" ");
                crate::fieldcheck::dns_txt(&text)?;
                self.draft.dns.txt_record.insert((*name).to_string(), text);
            }
            ["interface", name, "hw-id", v] => {
                self.draft.iface_mut(name).hw_id = Some((*v).to_string());
            }
            ["interface", name, "offload", feature, v] => {
                let on = parse_bool(v)?;
                self.draft
                    .iface_mut(name)
                    .offload
                    .insert((*feature).to_string(), on);
            }
            ["system", "sysctl", key, "value", v] => {
                crate::fieldcheck::sysctl_key(key)?;
                self.draft
                    .sysctl
                    .insert((*key).to_string(), (*v).to_string());
            }
            ["services", "ntp", "allow-from", v] => {
                for net in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    crate::fieldcheck::ntp_allow_from(net)?;
                }
                append_csv(&mut self.draft.ntp.allow_from, v);
            }
            ["services", "ntp", "serve-on", v] => {
                append_csv(&mut self.draft.ntp.serve_on, v);
            }

            // services lldp: box-wide LLDP link-layer discovery (lldpd).
            ["services", "lldp", "enable", v] => {
                self.draft.lldp.enable = parse_bool(v)?;
            }
            ["services", "lldp", "interface", v] => {
                append_csv(&mut self.draft.lldp.interface, v);
            }

            // services snmp: box-wide read-only SNMP agent (net-snmp).
            ["services", "snmp", "community", v] => {
                self.draft.snmp.community = Some((*v).to_string());
            }
            ["services", "snmp", "listen", v] => {
                self.draft.snmp.listen = Some((*v).to_string());
            }
            // location/contact are free-form strings — absorb trailing words
            // (the `description` convention: `location rack 4`, unquoted).
            ["services", "snmp", "location", rest @ ..] if !rest.is_empty() => {
                self.draft.snmp.location = Some(rest.join(" "));
            }
            ["services", "snmp", "contact", rest @ ..] if !rest.is_empty() => {
                self.draft.snmp.contact = Some(rest.join(" "));
            }
            ["services", "snmp", "allow", v] => {
                for s in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if crate::config::validate_cidr_or_ip(s).is_err()
                        && crate::config::validate_ipv6_cidr(s).is_err()
                    {
                        bail!("services snmp allow {s:?}: not an IPv4/IPv6 address or CIDR");
                    }
                }
                append_csv(&mut self.draft.snmp.allow, v);
            }

            // services ssh: the SSH DAEMON's settings (the image's key-only sshd,
            // made runtime-configurable). Per-user keys live under `system login`.
            ["services", "ssh", "enable", v] => {
                self.draft.ssh.enable = parse_bool(v)?;
            }
            ["services", "ssh", "port", v] => {
                self.draft.ssh.port =
                    Some(v.parse::<u16>().map_err(|_| {
                        anyhow::anyhow!("services ssh port {v:?}: not a 1-65535 port")
                    })?);
            }
            ["services", "ssh", "listen-address", v] => {
                self.draft.ssh.listen_address = Some((*v).to_string());
            }
            ["services", "ssh", "password-authentication", v] => {
                self.draft.ssh.password_authentication = parse_bool(v)?;
            }
            // services web: the browser console and the REST API behind it. Off
            // by default and bound to localhost when it is not; naming an
            // address is the deliberate step that exposes it.
            ["services", "web", "enable", v] => {
                self.draft.web.enable = parse_bool(v)?;
            }
            ["services", "web", "confirm-timeout", v] => {
                self.draft.web.confirm_timeout = Some(
                    v.parse()
                        .map_err(|_| anyhow::anyhow!("confirmation timeout must be seconds"))?,
                );
            }
            ["services", "web", "port", v] => {
                let port = v
                    .parse::<u16>()
                    .ok()
                    .filter(|port| *port != 0)
                    .with_context(|| format!("services web port {v:?}: not a 1-65535 port"))?;
                self.draft.web.port = Some(port);
                self.draft.web.enable = true;
            }
            ["services", "web", "listen-address", v] => {
                if validate_ipv4(v).is_err() && validate_ipv6(v).is_err() {
                    bail!("services web listen-address {v:?}: not an IPv4/IPv6 address");
                }
                self.draft.web.listen_address = Some((*v).to_string());
                self.draft.web.enable = true;
            }
            // TLS is on by default and the box mints its own certificate, so the
            // only reason to name it here is to turn it off (a loopback console,
            // or one behind a terminator that already speaks TLS) or to bring a
            // certificate of your own. Setting any of the three does not imply
            // `enable`: an operator who configures the certificate first and
            // switches the console on afterwards means exactly that.
            ["services", "web", "tls", v] => {
                self.draft.web.tls = parse_bool(v)?;
            }
            ["services", "web", "tls-cert", v] => {
                WebConsole::validate_tls_path("tls-cert", v)?;
                self.draft.web.tls_cert = Some((*v).to_string());
            }
            ["services", "web", "tls-key", v] => {
                WebConsole::validate_tls_path("tls-key", v)?;
                self.draft.web.tls_key = Some((*v).to_string());
            }
            ["services", "ssh", "loglevel", v] => {
                crate::fieldcheck::ssh_loglevel(v)?;
                self.draft.ssh.loglevel = Some(v.to_ascii_uppercase());
            }

            // The serial console, and how far back the archive remembers.
            ["system", "console", "device", v] => {
                if v.contains('/') {
                    bail!("system console device {v:?}: a tty name, not a path (ttyS0)");
                }
                self.draft.console.device = Some((*v).to_string());
            }
            ["system", "console", "speed", v] => {
                self.draft.console.speed = Some(
                    v.parse()
                        .with_context(|| format!("system console speed {v:?}: not a baud rate"))?,
                );
            }
            ["system", "commit-revisions", v] => {
                let n: u32 = v
                    .parse()
                    .with_context(|| format!("system commit-revisions {v:?}: not a count"))?;
                if n == 0 {
                    bail!("system commit-revisions 0: keeping nothing leaves no way back");
                }
                self.draft.commit_revisions = Some(n);
            }

            // system login: local accounts (VyOS-style). Per-user SSH keys + an
            // optional pre-hashed login password (console + sudo).
            ["system", "login", name, "ssh-key", rest @ ..] if !rest.is_empty() => {
                let key = rest.join(" ");
                let login = self.draft.login_mut(name);
                if !login.ssh_keys.contains(&key) {
                    login.ssh_keys.push(key);
                }
            }
            ["system", "login", name, "totp", "generate"] => {
                let secret = crate::aaa::totp_secret();
                self.draft.login_mut(name).totp = Some(secret.clone());
                // The person has to get it into an authenticator, and the URI is
                // what a QR code encodes — so both are printed rather than
                // leaving somebody to assemble it.
                let host = self.draft.hostname.as_deref().unwrap_or("sentinel");
                announce(format!(
                    "generated a one-time-code secret for {name}: {secret}"
                ));
                announce(format!(
                    "  otpauth://totp/{host}:{name}?secret={secret}&issuer={host}"
                ));
                // What the phone should be showing right now. Somebody who
                // enrolled the wrong account finds out here rather than at the
                // next sign-in, locked out of the appliance.
                if let Ok(code) = crate::aaa::totp_at(&secret, crate::aaa::unix_now()) {
                    announce(format!(
                        "  the code right now is {code} — check the phone agrees"
                    ));
                }
            }
            ["system", "login", name, "totp", v] => {
                // Refuse a secret that cannot be decoded now rather than at the
                // next login, when the person holding the phone finds out.
                crate::aaa::base32_decode(v)
                    .with_context(|| format!("system login {name} totp"))?;
                self.draft.login_mut(name).totp = Some((*v).to_string());
            }
            // AAA: where a password is checked when it is not checked here.
            ["system", "metrics", "enable", v] => {
                self.draft.metrics.enable = parse_bool(v)?;
            }
            ["system", "aaa", "default-group", v] => {
                self.draft.aaa.default_group = Some((*v).to_string());
            }
            ["system", "aaa", "ldap", server, field, v] => {
                crate::config::validate_host(server)?;
                let d = self.draft.ldap_mut(server);
                match *field {
                    "base-dn" => d.base_dn = (*v).to_string(),
                    "user-attribute" => d.user_attribute = Some((*v).to_string()),
                    "tls" => {
                        if !matches!(*v, "ldaps" | "starttls" | "none") {
                            bail!("system aaa ldap {server} tls {v:?}: ldaps, starttls or none");
                        }
                        d.tls = Some((*v).to_string());
                    }
                    "port" => {
                        d.port = Some(
                            v.parse()
                                .with_context(|| format!("system aaa ldap {server} port"))?,
                        )
                    }
                    "timeout" => {
                        d.timeout = Some(
                            v.parse()
                                .with_context(|| format!("system aaa ldap {server} timeout"))?,
                        )
                    }
                    other => bail!("system aaa ldap {server}: unknown field {other:?}"),
                }
            }
            ["system", "aaa", "radius", server, field, v] => {
                crate::config::validate_host(server)?;
                let r = self.draft.radius_mut(server);
                match *field {
                    "secret" => r.secret = (*v).to_string(),
                    "port" => {
                        r.port = Some(
                            v.parse()
                                .with_context(|| format!("system aaa radius {server} port"))?,
                        )
                    }
                    "timeout" => {
                        r.timeout = Some(
                            v.parse()
                                .with_context(|| format!("system aaa radius {server} timeout"))?,
                        )
                    }
                    other => bail!("system aaa radius {server}: unknown field {other:?}"),
                }
            }
            ["system", "aaa", "tacacs", server, field, v] => {
                crate::config::validate_host(server)?;
                let t = self.draft.tacacs_mut(server);
                match *field {
                    "secret" => t.secret = (*v).to_string(),
                    "port" => {
                        t.port = Some(
                            v.parse()
                                .with_context(|| format!("system aaa tacacs {server} port"))?,
                        )
                    }
                    "timeout" => {
                        t.timeout = Some(
                            v.parse()
                                .with_context(|| format!("system aaa tacacs {server} timeout"))?,
                        )
                    }
                    other => bail!("system aaa tacacs {server}: unknown field {other:?}"),
                }
            }
            ["system", "login", name, "hashed-password", v] => {
                self.draft.login_mut(name).hashed_password = Some((*v).to_string());
            }
            // The same setting, given the way a person can give it. The
            // plaintext is hashed here and thrown away: what reaches the draft,
            // the file, the archive and the config-sync peers is the hash and
            // nothing else. Asking only for `hashed-password` meant an account
            // could not be created from anywhere but a shell with mkpasswd on
            // it — which is to say, not from the console at all.
            ["system", "login", name, "password", rest @ ..] if !rest.is_empty() => {
                let hashed = crate::passwd::hash(&rest.join(" "))?;
                self.draft.login_mut(name).hashed_password = Some(hashed);
            }
            // Management access is a separate grant from shell access: an
            // account without a group can log in to the box and still reach
            // nothing through the API or the console.
            ["system", "login", name, "group", v] => {
                self.draft.login_mut(name).group = Some((*v).to_string());
            }
            ["system", "group", name, "permission", v] => {
                self.draft.admin_group_mut(name).permission = parse_permission(v)?;
            }

            // system config-sync: push the running config to peer firewalls on
            // every commit (HA). `peer` is a host or host:port; `secret` the shared
            // bearer token (also arms this box's receiving API).
            ["system", "ha", field, value] => {
                let ha = self.draft.ha.get_or_insert_with(Default::default);
                match *field {
                    "enabled" => ha.enabled = parse_bool(value)?,
                    "cluster" => ha.cluster = (*value).into(),
                    "node" => ha.node = Some(value.parse()?),
                    "witness" => ha.witness = (*value).into(),
                    "mode" => ha.mode = value.parse()?,
                    "heartbeat-listen" => append_csv(&mut ha.heartbeat_listen, value),
                    "heartbeat-peer" => append_csv(&mut ha.heartbeat_peer, value),
                    "peer-timeout-ms" => ha.peer_timeout_ms = Some(value.parse()?),
                    "startup-delay-ms" => ha.startup_delay_ms = Some(value.parse()?),
                    "sync-interface" => ha.sync_interface = (*value).into(),
                    "priority" => ha.priority = Some(value.parse()?),
                    "preempt" => ha.preempt = parse_bool(value)?,
                    "management-fingerprint" => ha.management_fingerprint = Some((*value).into()),
                    "peer-identity" => ha.peer_identity = Some(serde_json::from_str(value)?),
                    "lease-ms" => ha.lease_ms = Some(value.parse()?),
                    "io-timeout-ms" => ha.io_timeout_ms = Some(value.parse()?),
                    _ => bail!("unknown HA field: {field}"),
                }
            }
            ["system", "ha-witness", field, value] => {
                let witness = self.draft.ha_witness.get_or_insert_with(Default::default);
                match *field {
                    "listen" => witness.listen = (*value).into(),
                    "secret" => witness.secret = (*value).into(),
                    "key" => witness.key = (*value).into(),
                    "cluster" => witness.cluster = (*value).into(),
                    "member" => append_csv(&mut witness.members, value),
                    "lease-ms" => witness.lease_ms = Some(value.parse()?),
                    "peer-silence-ms" => witness.peer_silence_ms = Some(value.parse()?),
                    _ => bail!("unknown witness field: {field}"),
                }
            }
            ["system", "config-sync", "peer", v] => {
                append_csv(&mut self.draft.config_sync.peers, v);
            }
            ["system", "config-sync", "peer-fingerprint", v] => {
                self.draft.config_sync.peer_fingerprint = Some((*v).to_string());
            }
            ["system", "config-sync", "secret", v] => {
                self.draft.config_sync.secret = Some((*v).to_string());
            }

            // system conntrack-sync (C9): mirror the eBPF conntrack table to peer
            // firewalls so established NAT flows survive a VRRP failover. `listen`
            // is the local bind endpoint, `peer` a host or host:port to push to,
            // `interval` the push cadence in seconds.
            ["system", "conntrack-sync", "listen", v] => {
                self.draft.conntrack_sync.listen = Some((*v).to_string());
            }
            ["system", "conntrack-sync", "peer", v] => {
                append_csv(&mut self.draft.conntrack_sync.peers, v);
            }
            ["system", "conntrack-sync", "interval", v] => {
                self.draft.conntrack_sync.interval = Some(v.parse().map_err(|_| {
                    anyhow::anyhow!("conntrack-sync interval must be a number: {v:?}")
                })?);
            }

            // services mdns: box-wide mDNS reflector (avahi).
            ["services", "mdns", "interface", v] => {
                append_csv(&mut self.draft.mdns.interface, v);
            }

            // services dyndns: box-wide dynamic-DNS client (ddclient).
            ["services", "dyndns", "provider", v] => {
                self.draft.dyndns.provider = Some((*v).to_string());
            }
            ["services", "dyndns", "server", v] => {
                self.draft.dyndns.server = Some((*v).to_string());
            }
            ["services", "dyndns", "hostname", v] => {
                self.draft.dyndns.hostname = Some((*v).to_string());
            }
            ["services", "dyndns", "login", v] => {
                crate::fieldcheck::dyndns_login(v)?;
                self.draft.dyndns.login = Some((*v).to_string());
            }
            ["services", "dyndns", "password", v] => {
                crate::fieldcheck::dyndns_password(v)?;
                self.draft.dyndns.password = Some((*v).to_string());
            }
            ["services", "dyndns", "interface", v] => {
                self.draft.dyndns.interface = Some((*v).to_string());
            }

            // services syslog: ship the journal to remote collectors (C12).
            // A bare `target <host>` is enough to start forwarding — udp/514/info
            // are the defaults every collector accepts.
            ["services", "syslog", "target", host] => {
                crate::config::validate_host(host)?;
                let _ = self.draft.syslog_target_mut(host);
            }
            ["services", "syslog", "target", host, "port", v] => {
                crate::config::validate_host(host)?;
                self.draft.syslog_target_mut(host).port =
                    Some(v.parse().with_context(|| format!("invalid port {v:?}"))?);
            }
            // C12 IPFIX flow export.
            ["services", "flow-export", "collector", v] => {
                // host:port, checked here rather than at the collector: a typo
                // that only shows up as "no graphs appeared" is a bad way to
                // learn about it.
                // An IPv6 literal is full of colons, so "has a colon and ends
                // in a number" called `fd00::1` a host:port with port 1. The
                // address form has to be bracketed, exactly as it is in a URL.
                let host_port = match v.strip_prefix('[') {
                    Some(rest) => rest.split_once("]:"),
                    None if v.matches(':').count() == 1 => v.split_once(':'),
                    None => None,
                };
                match host_port {
                    Some((h, p)) if !h.is_empty() && p.parse::<u16>().is_ok() => {}
                    _ => bail!(
                        "collector must be host:port (an IPv6 address in brackets, \
                         e.g. [2001:db8::1]:4739), got {v:?}"
                    ),
                }
                self.draft.flow_export.collector = Some((*v).to_string());
            }
            ["services", "flow-export", "interval", v] => {
                let secs: u64 = v
                    .parse()
                    .map_err(|_| anyhow::anyhow!("interval must be seconds, got {v:?}"))?;
                if !(1..=3600).contains(&secs) {
                    bail!("interval {secs} is outside 1..3600 seconds");
                }
                self.draft.flow_export.interval = Some(secs);
            }
            ["services", "flow-export", "domain", v] => {
                self.draft.flow_export.domain = Some(
                    v.parse()
                        .map_err(|_| anyhow::anyhow!("domain must be a number, got {v:?}"))?,
                );
            }
            ["services", "syslog", "target", host, "proto", v] => {
                crate::config::validate_host(host)?;
                self.draft.syslog_target_mut(host).proto = Some(parse_syslog_proto(v)?);
            }
            ["services", "syslog", "target", host, "level", v] => {
                crate::config::validate_host(host)?;
                self.draft.syslog_target_mut(host).level = Some(parse_syslog_level(v)?);
            }
            ["services", "syslog", "target", host, "facility", v] => {
                crate::config::validate_host(host)?;
                const FACILITIES: [&str; 21] = [
                    "auth", "authpriv", "cron", "daemon", "ftp", "kern", "lpr", "mail", "news",
                    "syslog", "user", "uucp", "local0", "local1", "local2", "local3", "local4",
                    "local5", "local6", "local7",
                    // Not a facility but rsyslog's own word for all of them,
                    // which is what an operator reaches for first.
                    "all",
                ];
                for one in v.split(',').map(str::trim).filter(|x| !x.is_empty()) {
                    if !FACILITIES.contains(&one) {
                        bail!(
                            "services syslog target {host} facility {one:?}: not a syslog facility"
                        );
                    }
                    // `all` is the default and means "no selector", so it is
                    // stored as the empty set rather than as a name.
                    if one == "all" {
                        self.draft.syslog_target_mut(host).facility.clear();
                        break;
                    }
                    push_unique(&mut self.draft.syslog_target_mut(host).facility, one);
                }
            }

            // services portal: the captive portal (C20). The zone is what turns
            // it on; everything else adjusts a portal that already exists.
            ["services", "portal", "zone", v] => {
                self.draft.portal.zone = Some((*v).to_string());
            }
            ["services", "portal", "port", v] => {
                self.draft.portal.port =
                    Some(v.parse().with_context(|| format!("{v:?} is not a port"))?)
            }
            ["services", "portal", "session-timeout", v] => {
                self.draft.portal.session_timeout = Some(
                    v.parse()
                        .with_context(|| format!("{v:?} is not a number of seconds"))?,
                )
            }
            ["services", "portal", "passphrase", v] => {
                self.draft.portal.passphrase = Some((*v).to_string());
            }
            // The message is the rest of the line, like a description: it is a
            // sentence shown to a guest, and quoting it would be the only thing
            // an operator got wrong about this feature.
            ["services", "portal", "message", rest @ ..] if !rest.is_empty() => {
                self.draft.portal.message = Some(rest.join(" "));
            }

            // services port-mapping: NAT-PMP (C18). The two zones are what turn
            // it on: which hosts may ask, and where the port is opened.
            ["services", "port-mapping", "zone", v] => {
                self.draft.port_mapping.zone = Some((*v).to_string());
            }
            ["services", "port-mapping", "wan-zone", v] => {
                self.draft.port_mapping.wan_zone = Some((*v).to_string());
            }
            ["services", "port-mapping", "max-lifetime", v] => {
                self.draft.port_mapping.max_lifetime = Some(
                    v.parse()
                        .with_context(|| format!("{v:?} is not a number of seconds"))?,
                )
            }
            ["services", "port-mapping", "allow-privileged", v] => {
                self.draft.port_mapping.allow_privileged = Some(parse_bool(v)?)
            }

            // services ids: intrusion detection (C11). Every field is a list that
            // appends, deduped — an operator adds a second watched interface or a
            // second ruleset without restating the first.
            ["services", "ids", "interface", v] => {
                push_unique(&mut self.draft.ids.interfaces, v);
            }
            ["services", "ids", "home-net", v] => {
                push_unique(&mut self.draft.ids.home_net, v);
            }
            ["services", "ids", "ruleset", v] => {
                push_unique(&mut self.draft.ids.rulesets, v);
            }
            ["services", "ids", "never-block", v] => {
                push_unique(&mut self.draft.ids.never_block, v);
            }
            ["services", "ids", "block-on-alert", v] => {
                self.draft.ids.block_on_alert = Some(parse_bool(v)?)
            }
            ["services", "ids", "block-severity", v] => {
                self.draft.ids.block_severity = Some(
                    v.parse()
                        .with_context(|| format!("{v:?} is not a severity (1..=4)"))?,
                )
            }
            ["services", "ids", "block-duration", v] => {
                self.draft.ids.block_duration = Some(
                    v.parse()
                        .with_context(|| format!("{v:?} is not a number of seconds"))?,
                )
            }
            // A rule is one quoted Suricata rule. It is checked here rather than
            // only at commit so the operator sees the mistake next to what they
            // typed, and replaced by sid rather than appended: re-issuing a rule is
            // how you edit one, and two rules sharing a sid stop the whole load.
            // C23: refuse a server name announced in a TLS ClientHello.
            ["services", "ids", "sni-block", v] => {
                let name = v.trim().trim_start_matches('.').to_ascii_lowercase();
                if name.is_empty()
                    || !name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                {
                    bail!("{v:?} is not a server name");
                }
                push_unique(&mut self.draft.ids.sni_block, &name);
            }
            ["services", "ids", "rule", rest @ ..] if !rest.is_empty() => {
                // A Suricata rule always contains spaces, and the CLI splits on
                // whitespace, so the rule is the rest of the line — the same shape
                // `description` uses. Runs of spaces collapse to one; the only
                // place that is observable is inside a `content:"…"` match, where
                // the hex form (`|20 20|`) or a ruleset file is the answer.
                let rule = rest.join(" ");
                let sid = crate::config::validate_ids_rule(&rule)?;
                let v = &rule;
                let rules = &mut self.draft.ids.rules;
                match rules
                    .iter()
                    .position(|r| crate::config::validate_ids_rule(r).ok() == Some(sid))
                {
                    Some(i) => rules[i] = (*v).to_string(),
                    None => rules.push((*v).to_string()),
                }
            }

            // services alerts: notify on a failed unit (C23). Webhooks append
            // (deduped); the mail target is a single relay.
            ["services", "alerts", "webhook", v] => {
                push_unique(&mut self.draft.alerts.webhook, v);
            }
            ["services", "alerts", "mail", "to", v] => {
                self.draft.alerts.mail.to = Some((*v).to_string())
            }
            ["services", "alerts", "mail", "from", v] => {
                self.draft.alerts.mail.from = Some((*v).to_string())
            }
            ["services", "alerts", "mail", "relay", v] => {
                crate::config::validate_host(v)?;
                self.draft.alerts.mail.relay = Some((*v).to_string());
            }
            ["services", "alerts", "mail", "port", v] => {
                self.draft.alerts.mail.port =
                    Some(v.parse().with_context(|| format!("invalid port {v:?}"))?);
            }
            ["services", "alerts", "mail", "user", v] => {
                self.draft.alerts.mail.user = Some((*v).to_string())
            }
            ["services", "alerts", "mail", "password", v] => {
                self.draft.alerts.mail.password = Some((*v).to_string())
            }
            ["services", "alerts", "mail", "starttls", v] => {
                self.draft.alerts.mail.starttls = Some(parse_bool(v)?)
            }

            // services pppoe-server (roadmap C17): the BNG role — this box as
            // the access concentrator rather than the subscriber.
            ["services", "pppoe-server", "interface", v] => {
                self.draft.pppoe_server.interface = Some((*v).to_string());
            }
            ["services", "pppoe-server", "local-address", v] => {
                validate_ipv4(v)?;
                self.draft.pppoe_server.local_address = Some((*v).to_string());
            }
            ["services", "pppoe-server", "pool-start", v] => {
                validate_ipv4(v)?;
                self.draft.pppoe_server.pool_start = Some((*v).to_string());
            }
            ["services", "pppoe-server", "max-sessions", v] => {
                let n: u16 = v
                    .parse()
                    .with_context(|| format!("invalid max-sessions {v:?}"))?;
                crate::fieldcheck::pppoe_sessions(n)?;
                self.draft.pppoe_server.max_sessions = Some(n);
            }
            ["services", "pppoe-server", "dns", v] => {
                for one in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    validate_ipv4(one)?;
                }
                append_csv(&mut self.draft.pppoe_server.dns, v);
            }
            ["services", "pppoe-server", "service-name", v] => {
                self.draft.pppoe_server.service_name = Some((*v).to_string());
            }
            ["services", "pppoe-server", "ac-name", v] => {
                self.draft.pppoe_server.ac_name = Some((*v).to_string());
            }
            ["services", "pppoe-server", "zone", v] => {
                self.draft.pppoe_server.zone = Some((*v).to_string());
            }
            ["services", "pppoe-server", "mtu", v] => {
                self.draft.pppoe_server.mtu =
                    Some(v.parse().with_context(|| format!("invalid mtu {v:?}"))?);
            }
            ["services", "pppoe-server", "user", name, "password", v] => {
                crate::fieldcheck::pppoe_subscriber_password(name, v)?;
                self.draft.pppoe_user_mut(name).password = (*v).to_string();
            }
            ["services", "pppoe-server", "user", name, "address", v] => {
                validate_ipv4(v)?;
                self.draft.pppoe_user_mut(name).address = Some((*v).to_string());
            }
            // services dhcp-relay: box-wide DHCP relay agent (isc dhcrelay).
            ["services", "dhcp-relay", "interface", v] => {
                append_csv(&mut self.draft.dhcp_relay.interface, v);
            }
            ["services", "dhcp-relay", "server", v] => {
                for s in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    validate_ipv4(s)?;
                }
                append_csv(&mut self.draft.dhcp_relay.server, v);
            }
            ["services", "dhcp-relay", "server6", v] => {
                for s in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    crate::config::validate_ipv6(s)?;
                }
                append_csv(&mut self.draft.dhcp_relay.server6, v);
            }

            // services reverse-proxy <name> (roadmap C22): the L7 TLS-terminating
            // load balancer (HAProxy). `backends` append+dedup (CSV) like the
            // other list fields; validation (port≠0/unique across frontends, cert
            // declared in pki, ≥1 `host:port` backend) runs at commit.
            ["services", "reverse-proxy", name, "mode", v] => {
                self.draft.reverse_proxy_mut(name).mode = Some(match *v {
                    "http" => crate::config::ProxyMode::Http,
                    "tcp" => crate::config::ProxyMode::Tcp,
                    _ => bail!("reverse-proxy mode must be http or tcp"),
                });
            }
            ["services", "reverse-proxy", name, "port", v] => {
                let port: u16 = v.parse().with_context(|| format!("invalid port {v:?}"))?;
                if port == 0 {
                    bail!("port 0 is not valid");
                }
                self.draft.reverse_proxy_mut(name).port = Some(port);
            }
            ["services", "reverse-proxy", name, "certificate", v] => {
                self.draft.reverse_proxy_mut(name).certificate = Some((*v).to_string());
            }
            ["services", "reverse-proxy", name, "backends", v] => {
                append_csv(&mut self.draft.reverse_proxy_mut(name).backends, v);
            }
            ["services", "reverse-proxy", name, "disabled", v] => {
                self.draft.reverse_proxy_mut(name).disabled = Some(parse_bool(v)?);
            }

            // services broadcast-relay <name> (roadmap C18): carry a UDP
            // broadcast onto the other segments. `interface` appends+dedups like
            // the other list fields; the two-interface minimum is checked at
            // commit, where the whole relay is visible.
            ["services", "broadcast-relay", name, "port", v] => {
                let port: u16 = v.parse().with_context(|| format!("invalid port {v:?}"))?;
                if port == 0 {
                    bail!("port 0 is not valid");
                }
                self.draft.broadcast_relay_mut(name).port = Some(port);
            }
            ["services", "broadcast-relay", name, "interface", v] => {
                append_csv(&mut self.draft.broadcast_relay_mut(name).interfaces, v);
            }
            ["services", "broadcast-relay", name, "disabled", v] => {
                self.draft.broadcast_relay_mut(name).disabled = Some(parse_bool(v)?);
            }
            [
                "services",
                "broadcast-relay",
                name,
                "description",
                rest @ ..,
            ] if !rest.is_empty() => {
                let desc = rest.join(" ");
                crate::config::validate_description(&desc)?;
                self.draft.broadcast_relay_mut(name).description = Some(desc);
            }

            // protocols: dynamic routing (the Wren control plane).
            // spb: Shortest Path Bridging, its whole grammar in `spb_cli`.
            ["protocols", "spb", rest @ ..] => crate::spb_cli::set(&mut self.draft.spb, rest)?,
            ["protocols", "router-id", v] => {
                self.draft.router_id = Some((*v).to_string());
            }
            ["protocols", "static", prefix, "via", v] => {
                self.draft.static_mut(prefix).via = Some((*v).to_string());
            }
            ["protocols", "static", prefix, "dev", v] => {
                self.draft.static_mut(prefix).dev = Some((*v).to_string());
            }
            ["protocols", "static", prefix, "metric", v] => {
                self.draft.static_mut(prefix).metric =
                    Some(v.parse().with_context(|| format!("invalid metric {v:?}"))?);
            }
            // Policy routing (`policy route <name> …`): which traffic consults
            // which table.
            ["policy", "route", name, field, rest @ ..]
                if !rest.is_empty() || !field.is_empty() =>
            {
                let value = rest.join(" ");
                let r = self.draft.policy_route_mut(name);
                match *field {
                    "source" => r.source = Some(value),
                    "destination" => r.destination = Some(value),
                    "interface" => r.interface = Some(value),
                    "proto" => {
                        if !matches!(value.as_str(), "tcp" | "udp") {
                            bail!("policy route {name} proto {value:?}: tcp or udp");
                        }
                        r.proto = Some(value);
                    }
                    "source-port" => r.source_port = Some(value),
                    "destination-port" => r.destination_port = Some(value),
                    "table" => {
                        r.table = value
                            .parse()
                            .with_context(|| format!("policy route {name} table {value:?}"))?
                    }
                    "priority" => {
                        r.priority = Some(
                            value
                                .parse()
                                .with_context(|| format!("policy route {name} priority"))?,
                        )
                    }
                    "disabled" => r.disabled = parse_bool(&value)?,
                    other => bail!("policy route {name}: unknown field {other:?}"),
                }
            }
            ["protocols", "static", prefix, "blackhole", v] => {
                self.draft.static_mut(prefix).blackhole = parse_bool(v)?;
            }
            ["protocols", "static", prefix, "distance", v] => {
                let d: u32 = v
                    .parse()
                    .with_context(|| format!("protocols static {prefix} distance {v:?}"))?;
                if d > 255 {
                    bail!("protocols static {prefix} distance {d}: 0-255");
                }
                self.draft.static_mut(prefix).distance = Some(d);
            }
            ["protocols", "bgp", "local-as", v] => {
                self.draft.bgp.local_as =
                    Some(v.parse().with_context(|| format!("invalid AS {v:?}"))?);
            }
            ["protocols", "bgp", "router-id", v] => {
                self.draft.bgp.router_id = Some((*v).to_string());
            }
            ["protocols", "bgp", "hold-time", v] => {
                self.draft.bgp.hold_time = Some(
                    v.parse()
                        .with_context(|| format!("invalid hold-time {v:?}"))?,
                );
            }
            // A3. Two leaves rather than one: whether to act on what peers
            // advertise, and how broad a rule they may ask for, are separate
            // decisions — an operator who turns enforcement on has not thereby
            // agreed to accept a `0.0.0.0/0` from anybody.
            ["protocols", "bgp", "flowspec-enforce", v] => {
                self.draft.bgp.flowspec_enforce = Some(parse_bool(v)?);
            }
            ["protocols", "bgp", "flowspec-min-prefix", v] => {
                let bits: u8 = v
                    .parse()
                    .with_context(|| format!("invalid flowspec-min-prefix {v:?}"))?;
                if bits > 32 {
                    anyhow::bail!("flowspec-min-prefix is 0..=32 (IPv4 prefix bits)");
                }
                self.draft.bgp.flowspec_min_prefix = Some(bits);
            }
            ["protocols", "bgp", "cluster-id", v] => {
                self.draft.bgp.cluster_id = Some((*v).to_string());
            }
            ["protocols", "bgp", "multipath", v] => {
                self.draft.bgp.multipath = Some(
                    v.parse()
                        .with_context(|| format!("invalid multipath {v:?}"))?,
                );
            }
            ["protocols", "bgp", "network", v] => {
                append_csv(&mut self.draft.bgp.network, v);
            }
            ["protocols", "bgp", "redistribute", v] => {
                append_csv(&mut self.draft.bgp.redistribute, v);
            }
            ["protocols", "bgp", "community", v] => {
                append_csv(&mut self.draft.bgp.community, v);
            }
            ["protocols", "bgp", "large-community", v] => {
                append_csv(&mut self.draft.bgp.large_community, v);
            }
            ["protocols", "bgp", "ext-community", v] => {
                append_csv(&mut self.draft.bgp.ext_community, v);
            }
            ["protocols", "bgp", "ebgp-require-policy", v] => {
                self.draft.bgp.ebgp_require_policy = parse_bool(v)?;
            }
            ["protocols", "bgp", "fast-external-failover", v] => {
                self.draft.bgp.fast_external_failover = Some(parse_bool(v)?);
            }
            ["protocols", "bgp", "confederation", "id", v] => {
                self.draft.bgp.confederation_id =
                    Some(v.parse().with_context(|| format!("invalid AS {v:?}"))?);
            }
            ["protocols", "bgp", "confederation", "member", v] => {
                for tok in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    let asn: u32 = tok.parse().with_context(|| format!("invalid AS {tok:?}"))?;
                    if !self.draft.bgp.confederation_members.contains(&asn) {
                        self.draft.bgp.confederation_members.push(asn);
                    }
                }
            }
            ["protocols", "bgp", "rpki", "reject-invalid", v] => {
                self.draft.bgp.rpki_reject_invalid = parse_bool(v)?;
            }
            ["protocols", "bgp", "rpki", "rtr", v] => {
                self.draft.bgp.rtr.server = Some((*v).to_string());
            }
            ["protocols", "bgp", "rpki", "rtr-refresh", v] => {
                self.draft.bgp.rtr.refresh = Some(
                    v.parse()
                        .with_context(|| format!("invalid refresh {v:?}"))?,
                );
            }
            ["protocols", "bgp", "aggregate", prefix] => {
                self.draft.bgp_aggregate_mut(prefix);
            }
            ["protocols", "bgp", "aggregate", prefix, "summary-only", v] => {
                *self.draft.bgp_aggregate_mut(prefix) = parse_bool(v)?;
            }
            ["protocols", "bgp", "roa", prefix, "origin-as", v] => {
                self.draft.bgp_roa_mut(prefix).origin_as =
                    Some(v.parse().with_context(|| format!("invalid AS {v:?}"))?);
            }
            ["protocols", "bgp", "roa", prefix, "max-length", v] => {
                self.draft.bgp_roa_mut(prefix).max_length = Some(
                    v.parse()
                        .with_context(|| format!("invalid max-length {v:?}"))?,
                );
            }
            // A neighbour description may contain spaces, so its tail is
            // captured and rejoined (like interface/rule descriptions).
            [
                "protocols",
                "bgp",
                "neighbor",
                addr,
                "description",
                rest @ ..,
            ] if !rest.is_empty() => {
                let desc = rest.join(" ");
                crate::config::validate_description(&desc)?;
                self.draft.bgp_neighbor_mut(addr).description = Some(desc);
            }
            ["protocols", "bgp", "neighbor", addr, field, v] => {
                self.set_neighbor_field(addr, field, v)?;
            }
            // Routing policy (VyOS `[policy]`): prefix-lists + route-maps. A
            // prefix-list entry is `prefix`/`ge`/`le`; a route-map rule has an
            // `action` plus `match`/`set` clauses. `permit`/`deny` map to the
            // stored `accept`/`reject`.
            ["policy", "prefix-list", name, "rule", n, field, v] => {
                let seq = n
                    .parse()
                    .with_context(|| format!("invalid rule seq {n:?}"))?;
                self.set_prefix_list_entry(name, seq, field, v)?;
            }
            ["policy", "route-map", name, "default", v] => {
                self.draft.filter_mut(name).default = Some(permit_deny_to_action(v)?);
            }
            ["policy", "route-map", name, "rule", n, "action", v] => {
                let seq = n
                    .parse()
                    .with_context(|| format!("invalid rule seq {n:?}"))?;
                self.draft.filter_mut(name).rule_mut(seq).action = Some(permit_deny_to_action(v)?);
            }
            ["policy", "route-map", name, "rule", n, "match", field, v] => {
                let seq = n
                    .parse()
                    .with_context(|| format!("invalid rule seq {n:?}"))?;
                self.set_route_map_match(name, seq, field, v)?;
            }
            ["policy", "route-map", name, "rule", n, "set", field, v] => {
                let seq = n
                    .parse()
                    .with_context(|| format!("invalid rule seq {n:?}"))?;
                self.set_route_map_set(name, seq, field, v)?;
            }
            ["protocols", "ospf", "interface", v] => {
                append_csv(&mut self.draft.ospf.interfaces, v);
            }
            ["protocols", "ospf", "area", v] => {
                self.draft.ospf.area = Some(area_id(v)?);
            }
            ["protocols", "ospf", "cost", v] => {
                self.draft.ospf.cost =
                    Some(v.parse().with_context(|| format!("invalid cost {v:?}"))?);
            }
            ["protocols", "ospf", "network-type", v] => {
                self.draft.ospf.network_type = Some((*v).to_string());
            }
            ["protocols", "ospf", "redistribute", v] => {
                append_csv(&mut self.draft.ospf.redistribute, v);
            }

            // ospf3 (OSPFv3, IPv6) — same fields as ospf.
            ["protocols", "ospf3", "interface", v] => {
                append_csv(&mut self.draft.ospf3.interfaces, v);
            }
            ["protocols", "ospf3", "area", v] => self.draft.ospf3.area = Some(area_id(v)?),
            ["protocols", "ospf3", "cost", v] => {
                self.draft.ospf3.cost =
                    Some(v.parse().with_context(|| format!("invalid cost {v:?}"))?);
            }
            ["protocols", "ospf3", "network-type", v] => {
                self.draft.ospf3.network_type = Some((*v).to_string());
            }
            ["protocols", "ospf3", "redistribute", v] => {
                append_csv(&mut self.draft.ospf3.redistribute, v);
            }

            // rip / ripng / babel — same knobs (RipDraft).
            [
                "protocols",
                proto @ ("rip" | "ripng" | "babel"),
                "interface",
                v,
            ] => {
                append_csv(&mut self.draft.rip_family_mut(proto).interfaces, v);
            }
            [
                "protocols",
                proto @ ("rip" | "ripng" | "babel"),
                "redistribute",
                v,
            ] => {
                append_csv(&mut self.draft.rip_family_mut(proto).redistribute, v);
            }
            [
                "protocols",
                proto @ ("rip" | "ripng" | "babel"),
                "redistribute-metric",
                v,
            ] => {
                self.draft.rip_family_mut(proto).redistribute_metric =
                    Some(v.parse().with_context(|| format!("invalid metric {v:?}"))?);
            }

            // isis (IS-IS).
            ["protocols", "isis", "interface", v] => {
                append_csv(&mut self.draft.isis.interfaces, v);
            }
            ["protocols", "isis", "system-id", v] => {
                self.draft.isis.system_id = Some((*v).to_string());
            }
            ["protocols", "isis", "area", v] => self.draft.isis.area = Some((*v).to_string()),
            ["protocols", "isis", "level", v] => self.draft.isis.level = Some((*v).to_string()),
            ["protocols", "isis", "network-type", v] => {
                self.draft.isis.network_type = Some((*v).to_string());
            }
            ["protocols", "isis", "redistribute", v] => {
                append_csv(&mut self.draft.isis.redistribute, v);
            }
            ["protocols", "isis", "redistribute-metric", v] => {
                self.draft.isis.redistribute_metric =
                    Some(v.parse().with_context(|| format!("invalid metric {v:?}"))?);
            }

            // vrrp (a named virtual router).
            ["protocols", "vrrp", name, "interface", v] => {
                self.draft.vrrp_mut(name).interface = Some((*v).to_string());
            }
            ["protocols", "vrrp", name, "vrid", v] => {
                self.draft.vrrp_mut(name).vrid =
                    Some(v.parse().with_context(|| format!("invalid vrid {v:?}"))?);
            }
            ["protocols", "vrrp", name, "priority", v] => {
                self.draft.vrrp_mut(name).priority = Some(
                    v.parse()
                        .with_context(|| format!("invalid priority {v:?}"))?,
                );
            }
            ["protocols", "vrrp", name, "virtual-address", v] => {
                append_csv(&mut self.draft.vrrp_mut(name).virtual_address, v);
            }
            ["protocols", "vrrp", name, "address-interface", v] => {
                self.draft.vrrp_mut(name).address_interface = Some((*v).to_string());
            }

            // static route VRF placement.
            ["protocols", "static", prefix, "vrf", v] => {
                self.draft.static_mut(prefix).vrf = Some((*v).to_string());
            }

            // bgp VRF placement.
            ["protocols", "bgp", "vrf", v] => {
                self.draft.bgp.vrf = Some((*v).to_string());
            }

            // ospf / ospf3 additional fields (per-interface areas, timers, auth,
            // area types, graceful-restart, bfd, vrf). `proto` selects the draft.
            [
                "protocols",
                proto @ ("ospf" | "ospf3"),
                "interface",
                name,
                "area",
                id,
            ] => {
                *self.draft.ospf_family_mut(proto).interface_area_mut(name) = Some(area_id(id)?);
            }
            [
                "protocols",
                proto @ ("ospf" | "ospf3"),
                "router-priority",
                v,
            ] => {
                self.draft.ospf_family_mut(proto).router_priority = Some(
                    v.parse()
                        .with_context(|| format!("invalid priority {v:?}"))?,
                );
            }
            [
                "protocols",
                proto @ ("ospf" | "ospf3"),
                "redistribute-metric",
                v,
            ] => {
                self.draft.ospf_family_mut(proto).redistribute_metric =
                    Some(v.parse().with_context(|| format!("invalid metric {v:?}"))?);
            }
            ["protocols", proto @ ("ospf" | "ospf3"), "bfd", v] => {
                self.draft.ospf_family_mut(proto).bfd = parse_bool(v)?;
            }
            ["protocols", proto @ ("ospf" | "ospf3"), "mtu-ignore", v] => {
                self.draft.ospf_family_mut(proto).mtu_ignore = parse_bool(v)?;
            }
            ["protocols", "ospf", "secondary-subnets", v] => {
                self.draft.ospf.secondary_subnets = Some(parse_bool(v)?);
            }
            ["protocols", "ospf3", "instance-id", v] => {
                self.draft.ospf3.instance_id = Some(
                    v.parse()
                        .with_context(|| format!("invalid instance-id {v:?}"))?,
                );
            }
            ["protocols", "ospf", "passive-interface", v] => {
                append_csv(&mut self.draft.ospf.passive_interfaces, v);
            }
            [
                "protocols",
                "ospf",
                field @ ("stub-area"
                | "nssa-area"
                | "totally-stubby-area"
                | "totally-nssa-area"
                | "nssa-default-area"),
                v,
            ] => {
                let d = &mut self.draft.ospf;
                let set = match *field {
                    "stub-area" => &mut d.stub_areas,
                    "nssa-area" => &mut d.nssa_areas,
                    "totally-stubby-area" => &mut d.totally_stubby_areas,
                    "totally-nssa-area" => &mut d.totally_nssa_areas,
                    _ => &mut d.nssa_default_areas,
                };
                // Each entry is an area id, so `0` is accepted here too.
                for one in v.split(',').map(str::trim).filter(|x| !x.is_empty()) {
                    let id = area_id(one)?;
                    if !set.contains(&id) {
                        set.push(id);
                    }
                }
            }
            ["protocols", "ospf", "stub-default-cost", v] => {
                self.draft.ospf.stub_default_cost =
                    Some(v.parse().with_context(|| format!("invalid cost {v:?}"))?);
            }
            ["protocols", "ospf", "auth-type", v] => {
                self.draft.ospf.auth_type = Some((*v).to_string());
            }
            ["protocols", "ospf", "auth-key", v] => {
                self.draft.ospf.auth_key = Some((*v).to_string());
            }
            ["protocols", "ospf", "auth-key-id", v] => {
                self.draft.ospf.auth_key_id =
                    Some(v.parse().with_context(|| format!("invalid key-id {v:?}"))?);
            }
            ["protocols", "ospf", "auth-replay-protection", v] => {
                self.draft.ospf.auth_replay_protection = Some(parse_bool(v)?);
            }
            ["protocols", "ospf", "hello-interval", v] => {
                self.draft.ospf.hello_interval = Some(
                    v.parse()
                        .with_context(|| format!("invalid hello-interval {v:?}"))?,
                );
            }
            ["protocols", "ospf", "dead-interval", v] => {
                self.draft.ospf.dead_interval = Some(
                    v.parse()
                        .with_context(|| format!("invalid dead-interval {v:?}"))?,
                );
            }
            ["protocols", "ospf", "graceful-restart", v] => {
                self.draft.ospf.graceful_restart = parse_bool(v)?;
            }
            ["protocols", "ospf", "graceful-restart-period", v] => {
                self.draft.ospf.graceful_restart_period =
                    Some(v.parse().with_context(|| format!("invalid period {v:?}"))?);
            }
            ["protocols", "ospf", "vrf", v] => {
                self.draft.ospf.vrf = Some((*v).to_string());
            }

            // rip / babel extras (bfd, vrf); babel-only network / router-id.
            ["protocols", proto @ ("rip" | "babel"), "bfd", v] => {
                self.draft.rip_family_mut(proto).bfd = parse_bool(v)?;
            }
            ["protocols", proto @ ("rip" | "babel"), "vrf", v] => {
                self.draft.rip_family_mut(proto).vrf = Some((*v).to_string());
            }
            ["protocols", "babel", "interface", name, "rxcost", v] => {
                let cost: u16 = v
                    .parse()
                    .ok()
                    .filter(|cost| (1..u16::MAX).contains(cost))
                    .with_context(|| format!("invalid rxcost {v:?} (1 to 65534)"))?;
                *self.draft.babel.interface_cost_mut(name) = Some(cost);
            }
            [
                "protocols",
                "babel",
                limit @ ("max-neighbors" | "max-routes" | "max-routes-per-neighbor"),
                v,
            ] => {
                let most: u32 = v
                    .parse()
                    .ok()
                    .filter(|most| *most > 0)
                    .with_context(|| format!("invalid {limit} {v:?} (1 to {})", u32::MAX))?;
                *self.draft.babel.limit_mut(limit) = Some(most);
            }
            ["protocols", "babel", "network", v] => {
                append_csv(&mut self.draft.rip_family_mut("babel").network, v);
            }
            ["protocols", "babel", "router-id", v] => {
                self.draft.rip_family_mut("babel").router_id = Some((*v).to_string());
            }

            // isis additional fields.
            ["protocols", "isis", "priority", v] => {
                self.draft.isis.priority = Some(
                    v.parse()
                        .with_context(|| format!("invalid priority {v:?}"))?,
                );
            }
            ["protocols", "isis", "metric", v] => {
                self.draft.isis.metric =
                    Some(v.parse().with_context(|| format!("invalid metric {v:?}"))?);
            }
            ["protocols", "isis", "hello-interval", v] => {
                self.draft.isis.hello_interval = Some(
                    v.parse()
                        .with_context(|| format!("invalid hello-interval {v:?}"))?,
                );
            }
            ["protocols", "isis", "l2-to-l1-leaking", v] => {
                self.draft.isis.l2_to_l1_leaking = parse_bool(v)?;
            }
            // IS-IS PDU authentication (ISO 10589 §9.8 cleartext, RFC 5304 HMAC-MD5,
            // RFC 5310 HMAC-SHA-256).
            ["protocols", "isis", "auth-type", v] => {
                self.draft.isis.auth_type = Some((*v).to_string());
            }
            ["protocols", "isis", "auth-key", v] => {
                self.draft.isis.auth_key = Some((*v).to_string());
            }
            ["protocols", "isis", "auth-key-id", v] => {
                self.draft.isis.auth_key_id =
                    Some(v.parse().with_context(|| format!("invalid key-id {v:?}"))?);
            }
            ["protocols", "isis", "bfd", v] => {
                self.draft.isis.bfd = parse_bool(v)?;
            }
            ["protocols", "isis", "vrf", v] => {
                self.draft.isis.vrf = Some((*v).to_string());
            }

            // vrrp additional fields.
            ["protocols", "vrrp", name, "advert-interval", v] => {
                self.draft.vrrp_mut(name).advert_interval = Some(
                    v.parse()
                        .with_context(|| format!("invalid advert-interval {v:?}"))?,
                );
            }
            ["protocols", "vrrp", name, "preempt", v] => {
                self.draft.vrrp_mut(name).preempt = Some(parse_bool(v)?);
            }
            ["protocols", "vrrp", name, "prefix-length", v] => {
                self.draft.vrrp_mut(name).prefix_length = Some(
                    v.parse()
                        .with_context(|| format!("invalid prefix-length {v:?}"))?,
                );
            }
            ["protocols", "vrrp", name, "track-interface", v] => {
                append_csv(&mut self.draft.vrrp_mut(name).track_interfaces, v);
            }
            ["protocols", "vrrp", name, "priority-decrement", v] => {
                self.draft.vrrp_mut(name).priority_decrement = Some(
                    v.parse()
                        .with_context(|| format!("invalid priority-decrement {v:?}"))?,
                );
            }

            // bfd (global timing / authentication defaults).
            ["protocols", "bfd", "multihop", field, v] => {
                let m = &mut self.draft.bfd.multihop;
                match *field {
                    "min-tx" => {
                        m.min_tx = Some(v.parse().with_context(|| format!("invalid ms {v:?}"))?)
                    }
                    "min-rx" => {
                        m.min_rx = Some(v.parse().with_context(|| format!("invalid ms {v:?}"))?)
                    }
                    "detect-mult" => {
                        m.detect_mult =
                            Some(v.parse().with_context(|| format!("invalid mult {v:?}"))?)
                    }
                    other => bail!("protocols bfd multihop has no field {other:?}"),
                }
            }
            ["protocols", "bfd", field, v] => {
                let b = &mut self.draft.bfd;
                match *field {
                    "min-tx" => {
                        b.min_tx = Some(v.parse().with_context(|| format!("invalid ms {v:?}"))?)
                    }
                    "min-rx" => {
                        b.min_rx = Some(v.parse().with_context(|| format!("invalid ms {v:?}"))?)
                    }
                    "detect-mult" => {
                        b.detect_mult =
                            Some(v.parse().with_context(|| format!("invalid mult {v:?}"))?)
                    }
                    "auth-type" => b.auth_type = Some((*v).to_string()),
                    "auth-key-id" => {
                        b.auth_key_id =
                            Some(v.parse().with_context(|| format!("invalid key-id {v:?}"))?)
                    }
                    "auth-key" => b.auth_key = Some((*v).to_string()),
                    "echo" => b.echo = parse_bool(v)?,
                    "echo-interval" => {
                        b.echo_interval =
                            Some(v.parse().with_context(|| format!("invalid ms {v:?}"))?)
                    }
                    other => bail!("protocols bfd has no field {other:?}"),
                }
            }

            // evpn — the box's own identity, then its segments and tenants.
            ["evpn", "instance", name, "interface", v] => {
                append_csv(&mut self.evpn_instance_mut(name).interfaces, v);
            }
            ["evpn", "instance", name, field, v] => {
                let i = self.evpn_instance_mut(name);
                match *field {
                    "evi" => i.evi = v.parse().with_context(|| format!("invalid evi {v:?}"))?,
                    "vni" => i.vni = v.parse().with_context(|| format!("invalid vni {v:?}"))?,
                    "rd" => i.rd = Some((*v).to_string()),
                    "rt-import" => append_csv(&mut i.rt_import, v),
                    "rt-export" => append_csv(&mut i.rt_export, v),
                    "advertise-mac" => append_csv(&mut i.advertise_mac, v),
                    other => bail!("evpn instance has no field {other:?}"),
                }
            }
            ["evpn", "ip-vrf", name, field, v] => {
                let t = self.evpn_ip_vrf_mut(name);
                match *field {
                    "l3-vni" => {
                        t.l3_vni = v.parse().with_context(|| format!("invalid vni {v:?}"))?
                    }
                    "rd" => t.rd = Some((*v).to_string()),
                    "rt-import" => append_csv(&mut t.rt_import, v),
                    "rt-export" => append_csv(&mut t.rt_export, v),
                    "advertise-prefix" => append_csv(&mut t.advertise_prefix, v),
                    "router-mac" => t.router_mac = Some((*v).to_string()),
                    other => bail!("evpn ip-vrf has no field {other:?}"),
                }
            }
            ["evpn", "srv6-peer", v] => append_csv(&mut self.draft.evpn.srv6_peers, v),
            ["evpn", "additional-underlay-interface", v] => {
                append_csv(&mut self.draft.evpn.additional_underlay_interfaces, v)
            }
            ["evpn", field, v] => {
                let e = &mut self.draft.evpn;
                match *field {
                    "vtep-ip" => e.vtep_ip = Some((*v).to_string()),
                    "underlay-interface" => e.underlay_interface = Some((*v).to_string()),
                    "encapsulation" => e.encapsulation = Some((*v).to_string()),
                    "udp-port" => {
                        e.udp_port = Some(v.parse().with_context(|| format!("invalid port {v:?}"))?)
                    }
                    "mtu" => e.mtu = Some(v.parse().with_context(|| format!("invalid mtu {v:?}"))?),
                    "srv6-locator" => e.srv6_locator = Some((*v).to_string()),
                    "srv6-source" => e.srv6_source = Some((*v).to_string()),
                    other => bail!("evpn has no field {other:?}"),
                }
            }
            // multicast (IGMP/MLD querier + RFC 4605 proxy).
            ["protocols", "multicast", "interface", name, "role", v] => {
                self.draft.multicast.interface_mut(name).role = Some((*v).to_string());
            }
            [
                "protocols",
                "multicast",
                "interface",
                name,
                "igmp-version",
                v,
            ] => {
                self.draft.multicast.interface_mut(name).igmp_version = Some(
                    v.parse()
                        .with_context(|| format!("invalid igmp-version {v:?}"))?,
                );
            }
            // pim (routing multicast between segments, not within one).
            ["protocols", "multicast", "pim", "interface", v] => {
                append_csv(&mut self.draft.multicast.pim.interfaces, v);
            }
            ["protocols", "multicast", "pim", field, v] => {
                let p = &mut self.draft.multicast.pim;
                match *field {
                    "enabled" => p.enabled = parse_bool(v)?,
                    "rp-address" => p.rp_address = Some((*v).to_string()),
                    "hello-interval" => {
                        p.hello_interval = Some(
                            v.parse()
                                .with_context(|| format!("invalid interval {v:?}"))?,
                        )
                    }
                    "spt-threshold" => {
                        p.spt_threshold = Some(
                            v.parse()
                                .with_context(|| format!("invalid threshold {v:?}"))?,
                        )
                    }
                    other => bail!("protocols multicast pim has no field {other:?}"),
                }
            }
            ["protocols", "multicast", field, v] => {
                let m = &mut self.draft.multicast;
                match *field {
                    "enabled" => m.enabled = parse_bool(v)?,
                    "igmp" => m.igmp = Some(parse_bool(v)?),
                    "mld" => m.mld = Some(parse_bool(v)?),
                    "igmp-version" => {
                        m.igmp_version = Some(
                            v.parse()
                                .with_context(|| format!("invalid version {v:?}"))?,
                        )
                    }
                    "robustness" => {
                        m.robustness = Some(
                            v.parse()
                                .with_context(|| format!("invalid robustness {v:?}"))?,
                        )
                    }
                    "query-interval" => {
                        m.query_interval = Some(
                            v.parse()
                                .with_context(|| format!("invalid interval {v:?}"))?,
                        )
                    }
                    "query-response-interval" => {
                        m.query_response_interval = Some(
                            v.parse()
                                .with_context(|| format!("invalid interval {v:?}"))?,
                        )
                    }
                    other => bail!("protocols multicast has no field {other:?}"),
                }
            }

            // vrf (a named isolated routing table, keyed by name).
            ["protocols", "vrf", name, "interface", v] => {
                append_csv(&mut self.draft.vrf_mut(name).interfaces, v);
            }
            ["protocols", "vrf", name, field, v] => {
                let d = self.draft.vrf_mut(name);
                match *field {
                    "table" => {
                        d.table = Some(v.parse().with_context(|| format!("invalid table {v:?}"))?)
                    }
                    "rd" => d.rd = Some((*v).to_string()),
                    "import" => d.import = Some((*v).to_string()),
                    "export" => d.export = Some((*v).to_string()),
                    other => bail!("protocols vrf has no field {other:?}"),
                }
            }

            // global export redistribution filters (per consumer protocol).
            ["protocols", "export", proto, v] => {
                let e = &mut self.draft.export;
                let name = Some((*v).to_string());
                match *proto {
                    "kernel" => e.kernel = name,
                    "bgp" => e.bgp = name,
                    "ospf" => e.ospf = name,
                    "rip" => e.rip = name,
                    "ripng" => e.ripng = name,
                    "babel" => e.babel = name,
                    "isis" => e.isis = name,
                    other => bail!("protocols export has no protocol {other:?}"),
                }
            }
            // global per-protocol import filters (protocol → filter name).
            ["protocols", "import", proto, v] => {
                self.draft
                    .import
                    .insert((*proto).to_string(), (*v).to_string());
            }

            // multiwan (roadmap C6): failover/load-balance mode + per-uplink
            // policy-routing and health checks. Uplinks are keyed by interface.
            ["multiwan", "mode", v] => {
                self.draft.multiwan_mode = Some(parse_wan_mode(v)?);
            }
            ["multiwan", "uplink", iface, "priority", v] => {
                self.draft.uplink_mut(iface).priority = Some(
                    v.parse()
                        .with_context(|| format!("invalid priority {v:?}"))?,
                );
            }
            ["multiwan", "uplink", iface, "weight", v] => {
                self.draft.uplink_mut(iface).weight =
                    Some(v.parse().with_context(|| format!("invalid weight {v:?}"))?);
            }
            ["multiwan", "uplink", iface, "table", v] => {
                self.draft.uplink_mut(iface).table =
                    Some(v.parse().with_context(|| format!("invalid table {v:?}"))?);
            }
            ["multiwan", "uplink", iface, "gateway", v] => {
                if *v != "dhcp" {
                    validate_ipv4(v)?;
                }
                self.draft.uplink_mut(iface).gateway = Some((*v).to_string());
            }
            ["multiwan", "uplink", iface, "check", "target", v] => {
                validate_ipv4(v)?;
                let d = self.draft.uplink_mut(iface);
                let t = (*v).to_string();
                if !d.targets.contains(&t) {
                    d.targets.push(t);
                }
            }
            ["multiwan", "uplink", iface, "check", "interval", v] => {
                self.draft.uplink_mut(iface).interval = Some(
                    v.parse()
                        .with_context(|| format!("invalid interval {v:?}"))?,
                );
            }
            ["multiwan", "uplink", iface, "check", "timeout", v] => {
                self.draft.uplink_mut(iface).timeout = Some(
                    v.parse()
                        .with_context(|| format!("invalid timeout {v:?}"))?,
                );
            }
            // The SLA thresholds. Out of SLA is not the same as down, which is
            // why these sit beside `fail`/`rise` rather than replacing them.
            ["multiwan", "uplink", iface, "check", "latency", v] => {
                self.draft.uplink_mut(iface).latency = Some(
                    v.parse()
                        .with_context(|| format!("invalid latency {v:?}"))?,
                );
            }
            ["multiwan", "uplink", iface, "check", "jitter", v] => {
                self.draft.uplink_mut(iface).jitter =
                    Some(v.parse().with_context(|| format!("invalid jitter {v:?}"))?);
            }
            ["multiwan", "uplink", iface, "check", "loss", v] => {
                let pct: u32 = v.parse().with_context(|| format!("invalid loss {v:?}"))?;
                if pct > 100 {
                    bail!("multiwan uplink {iface} check loss {pct}: a percentage");
                }
                self.draft.uplink_mut(iface).loss = Some(pct);
            }
            ["multiwan", "uplink", iface, "check", "probes", v] => {
                let n: u32 = v.parse().with_context(|| format!("invalid probes {v:?}"))?;
                if n == 0 {
                    bail!("multiwan uplink {iface} check probes 0: nothing to measure");
                }
                self.draft.uplink_mut(iface).probes = Some(n);
            }

            // Steering: which traffic prefers which uplink.
            ["multiwan", "policy", name, field, rest @ ..] if !rest.is_empty() => {
                let value = rest.join(" ");
                let p = self.draft.wan_policy_mut(name);
                match *field {
                    "source" => p.source = Some(value),
                    "destination" => p.destination = Some(value),
                    "proto" => {
                        if !matches!(value.as_str(), "tcp" | "udp") {
                            bail!("multiwan policy {name} proto {value:?}: tcp or udp");
                        }
                        p.proto = Some(value);
                    }
                    "source-port" => p.source_port = Some(value),
                    "destination-port" => p.destination_port = Some(value),
                    "uplink" => {
                        for one in value.split(',').map(str::trim).filter(|x| !x.is_empty()) {
                            push_unique(&mut p.uplinks, one);
                        }
                    }
                    "strict" => p.strict = parse_bool(&value)?,
                    "disabled" => p.disabled = parse_bool(&value)?,
                    other => bail!("multiwan policy {name}: unknown field {other:?}"),
                }
            }
            ["multiwan", "uplink", iface, "check", "fail", v] => {
                self.draft.uplink_mut(iface).fail = Some(
                    v.parse()
                        .with_context(|| format!("invalid fail count {v:?}"))?,
                );
            }
            ["multiwan", "uplink", iface, "check", "rise", v] => {
                self.draft.uplink_mut(iface).rise = Some(
                    v.parse()
                        .with_context(|| format!("invalid rise count {v:?}"))?,
                );
            }

            // vpn ipsec (roadmap C2): IKEv2 site-to-site tunnels, keyed by name.
            ["vpn", "ipsec", name, "local", v] => {
                validate_ipv4(v)?;
                self.draft.ipsec_mut(name).local = Some((*v).to_string());
            }
            ["vpn", "ipsec", name, "remote", v] => {
                validate_ipv4(v)?;
                self.draft.ipsec_mut(name).remote = Some((*v).to_string());
            }
            ["vpn", "ipsec", name, "local-subnet", v] => {
                crate::config::validate_cidr_or_ip(v)?;
                self.draft.ipsec_mut(name).local_subnet = Some((*v).to_string());
            }
            ["vpn", "ipsec", name, "remote-subnet", v] => {
                crate::config::validate_cidr_or_ip(v)?;
                self.draft.ipsec_mut(name).remote_subnet = Some((*v).to_string());
            }
            // Binding a tunnel to a link is what makes it route-based; commit
            // checks the link exists and is one.
            ["vpn", "ipsec", name, "vti", v] => {
                self.draft.ipsec_mut(name).vti = Some((*v).to_string());
            }
            ["vpn", "ipsec", name, "psk", v] => {
                self.draft.ipsec_mut(name).psk = Some((*v).to_string());
            }
            ["vpn", "ipsec", name, "ike-version", v] => {
                let n: u8 = v
                    .parse()
                    .with_context(|| format!("invalid ike-version {v:?}"))?;
                if n != 1 && n != 2 {
                    bail!("ike-version {n} must be 1 or 2");
                }
                self.draft.ipsec_mut(name).ike_version = Some(n);
            }
            ["vpn", "ipsec", name, "ike-proposal", v] => {
                crate::config::validate_ipsec_proposal(v)?;
                self.draft.ipsec_mut(name).ike_proposal = Some((*v).to_string());
            }
            ["vpn", "ipsec", name, "esp-proposal", v] => {
                crate::config::validate_ipsec_proposal(v)?;
                self.draft.ipsec_mut(name).esp_proposal = Some((*v).to_string());
            }
            ["vpn", "ipsec", name, "local-id", v] => {
                crate::config::validate_ipsec_id(v)?;
                self.draft.ipsec_mut(name).local_id = Some((*v).to_string());
            }
            ["vpn", "ipsec", name, "remote-id", v] => {
                crate::config::validate_ipsec_id(v)?;
                self.draft.ipsec_mut(name).remote_id = Some((*v).to_string());
            }
            ["vpn", "ipsec", name, "start-action", v] => {
                if !matches!(*v, "start" | "trap" | "none") {
                    bail!("invalid start-action {v:?} (expected start|trap|none)");
                }
                self.draft.ipsec_mut(name).start_action = Some((*v).to_string());
            }

            // vpn wireguard (roadmap C1): keys + peers for a `type = "wireguard"`
            // interface, keyed by the interface name.
            ["vpn", "wireguard", name, "private-key", "generate"] => {
                let (private, public) = crate::wgkey::generate_keypair()?;
                self.draft.wireguard_mut(name).private_key = Some(private);
                // The operator needs the public key to hand to the far end.
                announce(format!(
                    "generated wireguard key for {name}; public key: {public}"
                ));
            }
            ["vpn", "wireguard", name, "private-key", v] => {
                validate_wg_key(v)?;
                self.draft.wireguard_mut(name).private_key = Some((*v).to_string());
            }
            ["vpn", "wireguard", name, "listen-port", v] => {
                let port: u16 = v
                    .parse()
                    .with_context(|| format!("invalid listen-port {v:?}"))?;
                if port == 0 {
                    bail!("listen-port 0 is not valid");
                }
                self.draft.wireguard_mut(name).listen_port = Some(port);
            }
            ["vpn", "wireguard", name, "peer", pk, "allowed-ips", v] => {
                validate_wg_key(pk)?;
                for ip in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    validate_block_entry(ip)?;
                }
                append_csv(
                    &mut self.draft.wireguard_mut(name).peer_mut(pk).allowed_ips,
                    v,
                );
            }
            ["vpn", "wireguard", name, "peer", pk, "endpoint", v] => {
                validate_wg_key(pk)?;
                validate_endpoint(v)?;
                self.draft.wireguard_mut(name).peer_mut(pk).endpoint = Some((*v).to_string());
            }
            ["vpn", "wireguard", name, "peer", pk, "keepalive", v] => {
                validate_wg_key(pk)?;
                let k: u16 = v
                    .parse()
                    .with_context(|| format!("invalid keepalive {v:?}"))?;
                self.draft
                    .wireguard_mut(name)
                    .peer_mut(pk)
                    .persistent_keepalive = Some(k);
            }
            // The same verb the private key takes, for the same reason: the key
            // is 32 bytes of randomness and nothing else, so asking an operator
            // to produce one is asking them to find a source of randomness they
            // trust — and every convenient answer to that is a bad one. Printed
            // rather than kept quiet: this half is *shared*, and it has to be
            // carried to the far end by hand.
            [
                "vpn",
                "wireguard",
                name,
                "peer",
                pk,
                "preshared-key",
                "generate",
            ] => {
                validate_wg_key(pk)?;
                let key = crate::wgkey::generate_preshared_key()?;
                announce(format!(
                    "generated wireguard pre-shared key for {name} peer {pk}: {key}"
                ));
                self.draft.wireguard_mut(name).peer_mut(pk).preshared_key = Some(key);
            }
            ["vpn", "wireguard", name, "peer", pk, "preshared-key", v] => {
                validate_wg_key(pk)?;
                validate_wg_key(v)?;
                self.draft.wireguard_mut(name).peer_mut(pk).preshared_key = Some((*v).to_string());
            }

            // vpn openconnect (roadmap C17): the single TLS road-warrior VPN
            // server. Deep validation (CIDR/IP formats, cert must name a declared
            // leaf, ≥1 user) lives in config `validate()` and runs at commit — here
            // we only shape the draft. `dns`/`routes` append+dedup like the other
            // list fields; users are keyed by login name.
            ["vpn", "openconnect", "certificate", v] => {
                self.draft.openconnect_mut().certificate = Some((*v).to_string());
            }
            ["vpn", "openconnect", "port", v] => {
                let port: u16 = v.parse().with_context(|| format!("invalid port {v:?}"))?;
                if port == 0 {
                    bail!("port 0 is not valid");
                }
                self.draft.openconnect_mut().port = Some(port);
            }
            ["vpn", "openconnect", "pool", v] => {
                self.draft.openconnect_mut().pool = Some((*v).to_string());
            }
            ["vpn", "openconnect", "dns", v] => {
                append_csv(&mut self.draft.openconnect_mut().dns, v);
            }
            ["vpn", "openconnect", "routes", v] => {
                append_csv(&mut self.draft.openconnect_mut().routes, v);
            }
            ["vpn", "openconnect", "default-route", v] => {
                self.draft.openconnect_mut().default_route = parse_bool(v)?;
            }
            ["vpn", "openconnect", "zone", v] => {
                self.draft.openconnect_mut().zone = Some((*v).to_string());
            }
            ["vpn", "openconnect", "disabled", v] => {
                self.draft.openconnect_mut().disabled = parse_bool(v)?;
            }
            ["vpn", "openconnect", "user", name, "password", v] => {
                self.draft
                    .openconnect_mut()
                    .users
                    .entry((*name).to_string())
                    .or_default()
                    .password = Some((*v).to_string());
            }

            // pki (roadmap C19): local CAs, issued certs, the ACME account.
            // The rest of the line, not one token: a subject component is
            // prose, and "Acme Corp Internal CA" is what a CA is actually
            // called. Matching a single word answered that with "unknown set
            // path" — a refusal that reads as "this appliance cannot do it".
            ["pki", "ca", name, "common-name", rest @ ..] if !rest.is_empty() => {
                let v = rest.join(" ");
                crate::config::validate_subject_component(&v)?;
                self.draft.pki_ca_mut(name).common_name = Some(v);
            }
            ["pki", "ca", name, "organization", rest @ ..] if !rest.is_empty() => {
                let v = rest.join(" ");
                crate::config::validate_subject_component(&v)?;
                self.draft.pki_ca_mut(name).organization = Some(v);
            }
            ["pki", "ca", name, "key-type", v] => {
                if !matches!(*v, "ec" | "rsa") {
                    bail!("invalid key-type {v:?} (expected ec|rsa)");
                }
                self.draft.pki_ca_mut(name).key_type = Some((*v).to_string());
            }
            ["pki", "ca", name, "validity-days", v] => {
                let n: u32 = v
                    .parse()
                    .with_context(|| format!("invalid validity-days {v:?}"))?;
                if n == 0 {
                    bail!("validity-days must be greater than 0");
                }
                self.draft.pki_ca_mut(name).validity_days = Some(n);
            }
            ["pki", "certificate", name, "ca", v] => {
                self.draft.pki_cert_mut(name).ca = Some((*v).to_string());
            }
            ["pki", "certificate", name, "common-name", rest @ ..] if !rest.is_empty() => {
                let v = rest.join(" ");
                crate::config::validate_subject_component(&v)?;
                self.draft.pki_cert_mut(name).common_name = Some(v);
            }
            ["pki", "certificate", name, "subject-alt-name", v] => {
                crate::config::validate_san(v)?;
                push_unique(&mut self.draft.pki_cert_mut(name).subject_alt_names, v);
            }
            ["pki", "certificate", name, "key-type", v] => {
                if !matches!(*v, "ec" | "rsa") {
                    bail!("invalid key-type {v:?} (expected ec|rsa)");
                }
                self.draft.pki_cert_mut(name).key_type = Some((*v).to_string());
            }
            ["pki", "certificate", name, "usage", v] => {
                if !matches!(*v, "server" | "client") {
                    bail!("invalid usage {v:?} (expected server|client)");
                }
                self.draft.pki_cert_mut(name).usage = Some((*v).to_string());
            }
            ["pki", "certificate", name, "validity-days", v] => {
                let n: u32 = v
                    .parse()
                    .with_context(|| format!("invalid validity-days {v:?}"))?;
                if n == 0 {
                    bail!("validity-days must be greater than 0");
                }
                self.draft.pki_cert_mut(name).validity_days = Some(n);
            }
            ["pki", "acme", "email", v] => {
                crate::config::validate_email(v)?;
                self.draft.acme_mut().email = Some((*v).to_string());
            }
            ["pki", "acme", "directory-url", v] => {
                crate::config::validate_https_url(v)?;
                self.draft.acme_mut().directory_url = Some((*v).to_string());
            }
            ["pki", "acme", "challenge", v] => {
                if !matches!(*v, "http-01" | "dns-01") {
                    bail!("invalid challenge {v:?} (expected http-01|dns-01)");
                }
                self.draft.acme_mut().challenge = Some((*v).to_string());
            }
            ["pki", "acme", "agree-tos", v] => {
                self.draft.acme_mut().agree_tos = Some(parse_bool(v)?);
            }

            // update (roadmap C13): the signed update channels. The bare
            // `url`/`public-key` pair stays the unnamed default channel (a box
            // in the field must not lose its update path on upgrade); named
            // channels carry per-channel keys and, for a subscription channel,
            // the entitlement. `url` is a single token; `public-key` may be a
            // `file:<path>` ref or an inline PEM whose whitespace-split tokens
            // are rejoined. Format/PEM checks live in config `validate()` and
            // run at commit.
            ["fleet", field, v] => {
                let fleet = self.draft.fleet.get_or_insert_with(Default::default);
                match *field {
                    "controller-url" => fleet.controller_url = (*v).into(),
                    "node-id" => fleet.node_id = (*v).into(),
                    "enrollment-token" => {
                        if *v == KEY_NOT_SHOWN {
                            bail!(
                                "use show configuration commands to obtain the real fleet credential"
                            );
                        }
                        fleet.enrollment_token = (*v).into();
                    }
                    "ca-certificate" => fleet.ca_certificate = (*v).into(),
                    "client-certificate" => fleet.client_certificate = (*v).into(),
                    "client-key" => fleet.client_key = (*v).into(),
                    "signing-key" => fleet.signing_key = (*v).into(),
                    "poll-interval" => {
                        fleet.poll_interval =
                            Some(v.parse().context("fleet poll interval must be seconds")?)
                    }
                    "flow-telemetry" => fleet.flow_telemetry = parse_bool(v)?,
                    _ => bail!("unknown fleet field {field}"),
                }
            }
            // fabric: registration with a fabric controller. `controller`
            // appends (a Raft cluster has several); the rest are single values.
            ["fabric", "controller", v] => {
                let fabric = self.draft.fabric.get_or_insert_with(Default::default);
                append_csv(&mut fabric.controller, v);
            }
            ["fabric", field, v] => {
                let fabric = self.draft.fabric.get_or_insert_with(Default::default);
                match *field {
                    "host-id" => fabric.host_id = (*v).into(),
                    "ca-certificate" => fabric.ca_certificate = (*v).into(),
                    "client-certificate" => fabric.client_certificate = (*v).into(),
                    "client-key" => fabric.client_key = (*v).into(),
                    "server-name" => fabric.server_name = Some((*v).into()),
                    "reassert-interval" => {
                        fabric.reassert_interval = Some(
                            v.parse()
                                .context("fabric reassert-interval must be seconds")?,
                        )
                    }
                    _ => bail!("unknown fabric field {field}"),
                }
            }
            ["update", "url", v] => {
                self.draft.update_mut().url = Some((*v).to_string());
            }
            ["update", "public-key", rest @ ..] if !rest.is_empty() => {
                let key = crate::update_key::reference_or_pem(&rest.join(" "))?;
                self.draft.update_mut().public_key = Some(key);
            }
            // Bare `set update channel <name>` SELECTS the active channel
            // (creating an empty entry if it is new — the next lines fill it).
            // A channel named like a field would make its own delete path
            // unreachable (`delete update channel url` must mean the field),
            // so those names are refused while they can still be renamed.
            ["update", "channel", name] => {
                if ["url", "public-key", "subscription-key"].contains(name) {
                    bail!(
                        "update channel: {name:?} is a field name — a channel called that \
                         could never be addressed again; pick another name"
                    );
                }
                self.draft.update_channel_mut(name);
                self.draft.update_mut().channel = Some((*name).to_string());
            }
            ["update", "channel", name, "url", v] => {
                self.draft.update_channel_mut(name).url = Some((*v).to_string());
            }
            ["update", "channel", name, "public-key", rest @ ..] if !rest.is_empty() => {
                let key = crate::update_key::reference_or_pem(&rest.join(" "))?;
                self.draft.update_channel_mut(name).public_key = Some(key);
            }
            ["update", "channel", name, "subscription-key", v] => {
                // The marker `show configuration` prints in place of a key is
                // not a key. Refused here so that replaying an operator's
                // read-only view stops on this line with a sentence, instead
                // of installing the marker as the entitlement and leaving the
                // appliance to fail its next update check for no visible
                // reason.
                if *v == KEY_NOT_SHOWN {
                    bail!(
                        "{KEY_NOT_SHOWN} is what `show configuration` prints instead of the \
                         key, not the key itself. Copy the real one from the vendor, or use \
                         `show configuration commands`, which carries it."
                    );
                }
                crate::fieldcheck::subscription_key(v)
                    .map_err(|e| anyhow::anyhow!("update channel {name} {e}"))?;
                self.draft.update_channel_mut(name).subscription_key = Some((*v).to_string());
            }

            // A path the grammar knows but that stops before its value is not an
            // unknown path, and answering it with the whole tree buries the one
            // word that was missing.
            _ => {
                if let Some(hint) = cli_spelling_hint("set", args) {
                    bail!("{hint}");
                }
                let mut probe: Vec<&str> = vec!["set"];
                probe.extend_from_slice(args);
                if let Some(hint) = crate::repl::missing_value_hint(&probe) {
                    bail!("{hint}");
                }
                bail!(
                    "unknown set path. The config tree (Tab/`?` explores each level):\n  \
                 set system hostname <name>\n  \
                 set interface <name> zone <zone>\n  \
                 set interface <name> address <dhcp|CIDR>\n  \
                 set interface <name> <parent <iface> | vlan <id>>  (or name it <parent>.<id> to infer)\n  \
                 set interface <name> type <bridge|bond|wireguard|pppoe|gre|ipip|gretap>\n  \
                 set interface <name> <member <nic> | bond-mode <m> | vlan-aware <bool>>\n  \
                 set interface <name> <vlan-tagged <id,...> | vlan-untagged <id>>  (port of a vlan-aware bridge)\n  \
                 set interface <name> type <gre|ipip|gretap> local <ip> remote <ip> [key <n>] [ttl <n>]\n  \
                 set firewall global <stateful|block-icmp|log|fail-closed> <true|false>\n  \
                 set firewall global default-action <accept|drop|reject>\n  \
                 set firewall global block <IP|CIDR>\n  \
                 set firewall zone <name> <stateful|block-icmp|log> <true|false>\n  \
                 set firewall zone <name> default-action <accept|drop|reject>\n  \
                 set firewall zone <name> block <IP|CIDR>\n  \
                 set firewall rule <name> <from|to> <zone>\n  \
                 set firewall rule <name> action <accept|drop|reject>\n  \
                 set firewall rule <name> <proto tcp|udp|tcp_udp|icmp|icmpv6|vrrp|esp|ah|gre | port <n|lo-hi> | log <true|false> | source <cidr>>\n  \
                 set nat source <name> zone <zone>\n  \
                 set nat destination <name> <zone <z> | proto <p> | port <n> | to <ip[:port]>>\n  \
                 set nat nat64 <enabled <true|false> | prefix <64:ff9b::/96> | pool <v4-cidr> | interface <if> | dns64 <true|false>>\n  \
                 set protocols router-id <ip>\n  \
                 set protocols static <prefix> <via <ip> | dev <if> | metric <n>>\n  \
                 set protocols bgp <local-as <n> | router-id <ip> | hold-time <n> | network <prefix> | redistribute <src> | community <c> | multipath <n>>\n  \
                 set protocols bgp <confederation id <n> | confederation member <n> | rpki reject-invalid <bool> | rpki rtr <host:port> | ebgp-require-policy <bool> | fast-external-failover <bool>>\n  \
                 set protocols bgp aggregate <prefix> summary-only <bool>\n  \
                 set protocols bgp neighbor <ip> <remote-as <n> | local-as <n> | update-source <ip> | ebgp-multihop <n> | description <text> | shutdown <bool> | hold-time <s> | passive <bool> | route-reflector-client <bool> | password <k> | ttl-security <n> | max-prefix <n> | role <r> | import <f> | export <f> | bfd <bool> | ...>\n  \
                 set policy prefix-list <name> rule <seq> <prefix <addr/len> | ge <n> | le <n>>\n  \
                 set policy route-map <name> default <permit|deny>\n  \
                 set policy route-map <name> rule <seq> <action <permit|deny> | match <prefix-list <name> | prefix <p> | protocol <p> | metric-le <n> | metric-ge <n>> | set <metric <n> | preference <n> | community <c> | add-community <c> | ...>>\n  \
                 set protocols ospf <interface <if> [area <id>] | area <id> | router-priority <n> | cost <n> | network-type <..> | passive-interface <if> | redistribute <src> | redistribute-metric <n> | stub-area <id> | nssa-area <id> | auth-type <none|text|md5> | auth-key <k> | hello-interval <n> | dead-interval <n> | graceful-restart <bool> | mtu-ignore <bool> | secondary-subnets <bool> | bfd <bool> | vrf <name>>\n  \
                 set protocols ospf3 <interface <if> [area <id>] | area <id> | router-priority <n> | cost <n> | network-type <..> | instance-id <n> | redistribute <src> | redistribute-metric <n> | mtu-ignore <bool> | bfd <bool>>\n  \
                 set protocols <rip|babel> <interface <if> | redistribute <src> | redistribute-metric <n> | bfd <bool> | vrf <name>>; babel also interface <if> rxcost <n> | network <p> | router-id <ip> | max-neighbors <n> | max-routes <n> | max-routes-per-neighbor <n>\n  \
                 set protocols ripng <interface <if> | redistribute <src> | redistribute-metric <n>>\n  \
                 set protocols isis <interface <if> | system-id <id> | area <id> | level <1|2|1-2> | priority <n> | metric <n> | hello-interval <n> | network-type <..> | redistribute <src> | l2-to-l1-leaking <bool> | auth-type <none|text|hmac-md5|hmac-sha256> | auth-key <secret> | auth-key-id <n> | bfd <bool> | vrf <name>>\n  \
                 set protocols spb <system-id <mac> | bridge-priority <n> | sp-source-id <n|auto> | mt-id <n> | mcid-name <text> | mcid-revision <n> | mcid-check <strict|ignore> | spvid-pool <vid|lo-hi,..> | digest-convention <loop-free-both|loop-free-mcast-only|off> | area <hex> | hello-interval <s> | hello-multiplier <n> | max-lsps <n> | unicast-entries <n> | multicast-entries <n> | learned-macs <n> | auth-type <none|text|hmac-md5|hmac-sha256> | auth-key <secret> | auth-key-id <n>>\n  \
                 set protocols spb interface <if> [metric <n> | port-id <n>]\n  \
                 set protocols spb bvid <vid> <mode <spbm|spbv> | ect <1-16> | spvid <vid|auto>>\n  \
                 set protocols spb service <i-sid> <bvid <vid> | transmit <bool> | receive <bool>>\n  \
                 set protocols spb spbv-mac <mac> <vid <vid> | transmit <bool> | receive <bool>>\n  \
                 set protocols vrrp <name> <interface <if> | vrid <n> | priority <n> | advert-interval <ms> | preempt <bool> | prefix-length <n> | track-interface <if> | priority-decrement <n> | virtual-address <ip>>\n  \
                 set protocols vrf <name> <table <n> | rd <v> | interface <if> | import <filter> | export <filter>>\n  \
                 set protocols bfd <min-tx <ms> | min-rx <ms> | detect-mult <n> | auth-type <t> | auth-key-id <n> | auth-key <k> | echo <bool> | echo-interval <ms>>\n  \
                 set protocols bfd multihop <min-tx <ms> | min-rx <ms> | detect-mult <n>>\n  \
                 set protocols multicast <enabled <bool> | igmp <bool> | mld <bool> | igmp-version <2|3> | robustness <n> | query-interval <n> | query-response-interval <n> | interface <name> <role <querier|upstream|downstream> | igmp-version <n>>>\n  \
                 set protocols multicast pim <enabled <bool> | rp-address <ip> | interface <if> | hello-interval <s> | spt-threshold <kbit/s>>\n  \
                 set protocols export <kernel|bgp|ospf|rip|ripng|babel|isis> <filter>\n  \
                 set protocols import <proto> <filter>\n  \
                 set protocols static <prefix> vrf <name>\n  \
                 set protocols bgp vrf <name>\n  \
                 set multiwan mode <failover|load-balance>\n  \
                 set multiwan uplink <if> <priority <n> | weight <n> | table <n> | gateway <ip|dhcp>>\n  \
                 set multiwan uplink <if> check <target <ip> | interval <n> | timeout <n> | fail <n> | rise <n>>\n  \
                 set vpn ipsec <name> <local <ip> | remote <ip> | local-subnet <cidr> | remote-subnet <cidr> | psk <key>>\n  \
                 set vpn ipsec <name> <ike-version <1|2> | ike-proposal <p> | esp-proposal <p> | local-id <id> | remote-id <id> | start-action <start|trap|none>>\n  \
                 set vpn wireguard <ifname> <private-key <key|generate> | listen-port <port>>\n  \
                 set vpn wireguard <ifname> peer <pubkey> <allowed-ips <cidr,...> | endpoint <host:port> | keepalive <s> | preshared-key <key|generate>>\n  \
                 set pki ca <name> <common-name <cn> | organization <o> | key-type <ec|rsa> | validity-days <n>>\n  \
                 set pki certificate <name> <ca <ca-name|acme> | common-name <cn> | subject-alt-name <DNS:host|IP:addr> | key-type <ec|rsa> | usage <server|client> | validity-days <n>>\n  \
                 set pki acme <email <addr> | directory-url <https-url> | challenge <http-01|dns-01> | agree-tos <bool>>\n  \
                 set update <url <https-url|file-url> | public-key <PEM|file:path>>\n  \
                 set update channel <name>  (select the active channel)\n  \
                 set update channel <name> <url <https-url|file-url> | public-key <PEM|file:path> | subscription-key <key>>"
                )
            }
        }
        self.dirty = true;
        Ok(())
    }

    /// `delete <path...>` — remove a node or clear a field.
    /// Clear one field of an OSPF/OSPFv3 draft (both share [`OspfDraft`]).
    fn del_ospf_field(o: &mut OspfDraft, field: &str) -> Result<()> {
        match field {
            "interface" => {
                o.interfaces.clear();
                o.interface_areas.clear();
            }
            "area" => o.area = None,
            "router-priority" => o.router_priority = None,
            "cost" => o.cost = None,
            "network-type" => o.network_type = None,
            "passive-interface" => o.passive_interfaces.clear(),
            "redistribute" => o.redistribute.clear(),
            "redistribute-metric" => o.redistribute_metric = None,
            "stub-area" => o.stub_areas.clear(),
            "stub-default-cost" => o.stub_default_cost = None,
            "nssa-area" => o.nssa_areas.clear(),
            "totally-stubby-area" => o.totally_stubby_areas.clear(),
            "totally-nssa-area" => o.totally_nssa_areas.clear(),
            "nssa-default-area" => o.nssa_default_areas.clear(),
            "auth-type" => o.auth_type = None,
            "auth-key" => o.auth_key = None,
            "auth-key-id" => o.auth_key_id = None,
            "auth-replay-protection" => o.auth_replay_protection = None,
            "hello-interval" => o.hello_interval = None,
            "dead-interval" => o.dead_interval = None,
            "graceful-restart" => o.graceful_restart = false,
            "mtu-ignore" => o.mtu_ignore = false,
            "secondary-subnets" => o.secondary_subnets = None,
            "graceful-restart-period" => o.graceful_restart_period = None,
            "instance-id" => o.instance_id = None,
            "bfd" => o.bfd = false,
            "vrf" => o.vrf = None,
            other => bail!("ospf has no field {other:?}"),
        }
        Ok(())
    }

    /// Clear one field of a BGP neighbour draft (boolean flags revert to off).
    fn del_neighbor_field(n: &mut NeighborDraft, field: &str) -> Result<()> {
        match field {
            "remote-as" => n.remote_as = None,
            "passive" => n.passive = false,
            "route-reflector-client" => n.route_reflector_client = false,
            "ttl-security" => n.ttl_security = None,
            "password" => n.password = None,
            "ao-key" => n.ao_key = None,
            "ao-key-id" => n.ao_key_id = None,
            "max-prefix" => n.max_prefix = None,
            "default-originate" => n.default_originate = false,
            "add-path" => n.add_path = false,
            "extended-nexthop" => n.extended_nexthop = false,
            "evpn" => n.evpn = false,
            "flowspec" => n.flowspec = false,
            "srpolicy" => n.srpolicy = false,
            "link-state" => n.link_state = false,
            "import" => n.import = None,
            "export" => n.export = None,
            "role" => n.role = None,
            "bfd" => n.bfd = false,
            "bfd-auth-type" => n.bfd_auth_type = None,
            "bfd-auth-key-id" => n.bfd_auth_key_id = None,
            "bfd-auth-key" => n.bfd_auth_key = None,
            "bfd-multihop" => n.bfd_multihop = None,
            "bfd-min-ttl" => n.bfd_min_ttl = None,
            "local-as" => n.local_as = None,
            "update-source" => n.update_source = None,
            "ebgp-multihop" => n.ebgp_multihop = None,
            "description" => n.description = None,
            "shutdown" => n.shutdown = false,
            "hold-time" => n.hold_time = None,
            other => bail!("bgp neighbor has no field {other:?}"),
        }
        Ok(())
    }

    /// Clear one `match` field of a route-map rule draft. `item`, if given,
    /// removes just that entry from a repeatable list (`match prefix`).
    fn del_route_map_match(r: &mut FilterRuleDraft, field: &str, item: Option<&str>) -> Result<()> {
        match field {
            "prefix-list" => r.match_prefix_list = None,
            "prefix" => del_from_list(&mut r.prefix, item, "match prefix")?,
            "protocol" => r.protocol = None,
            "metric-le" => r.metric_le = None,
            "metric-ge" => r.metric_ge = None,
            other => bail!("route-map match has no field {other:?}"),
        }
        Ok(())
    }

    /// Clear one `set` field of a route-map rule draft. `item`, if given, removes
    /// just that entry from a repeatable community list (`set add-community` …).
    fn del_route_map_set(r: &mut FilterRuleDraft, field: &str, item: Option<&str>) -> Result<()> {
        match field {
            "metric" => r.set_metric = None,
            "add-metric" => r.add_metric = None,
            "preference" => r.set_preference = None,
            "next-hop" => r.set_next_hop = None,
            "community" => del_from_list(&mut r.set_community, item, "set community")?,
            "add-community" => del_from_list(&mut r.add_community, item, "set add-community")?,
            "large-community" => {
                del_from_list(&mut r.set_large_community, item, "set large-community")?
            }
            "add-large-community" => {
                del_from_list(&mut r.add_large_community, item, "set add-large-community")?
            }
            "ext-community" => del_from_list(&mut r.set_ext_community, item, "set ext-community")?,
            "add-ext-community" => {
                del_from_list(&mut r.add_ext_community, item, "set add-ext-community")?
            }
            other => bail!("route-map set has no field {other:?}"),
        }
        Ok(())
    }

    /// Set one field of the BGP neighbour `addr` (inserting the neighbour if new).
    fn set_neighbor_field(&mut self, addr: &str, field: &str, v: &str) -> Result<()> {
        let n = self.draft.bgp_neighbor_mut(addr);
        match field {
            "remote-as" => {
                n.remote_as = Some(v.parse().with_context(|| format!("invalid AS {v:?}"))?)
            }
            "passive" => n.passive = parse_bool(v)?,
            "route-reflector-client" => n.route_reflector_client = parse_bool(v)?,
            "ttl-security" => {
                n.ttl_security = Some(
                    v.parse()
                        .with_context(|| format!("invalid ttl-security {v:?}"))?,
                )
            }
            "password" => n.password = Some(v.to_string()),
            "ao-key" => n.ao_key = Some(v.to_string()),
            "ao-key-id" => {
                n.ao_key_id = Some(
                    v.parse()
                        .with_context(|| format!("invalid ao-key-id {v:?}"))?,
                )
            }
            "max-prefix" => {
                n.max_prefix = Some(
                    v.parse()
                        .with_context(|| format!("invalid max-prefix {v:?}"))?,
                )
            }
            "default-originate" => n.default_originate = parse_bool(v)?,
            "add-path" => n.add_path = parse_bool(v)?,
            "extended-nexthop" => n.extended_nexthop = parse_bool(v)?,
            "evpn" => n.evpn = parse_bool(v)?,
            "flowspec" => n.flowspec = parse_bool(v)?,
            "srpolicy" => n.srpolicy = parse_bool(v)?,
            "link-state" => n.link_state = parse_bool(v)?,
            "import" => n.import = Some(v.to_string()),
            "export" => n.export = Some(v.to_string()),
            "role" => n.role = Some(v.to_string()),
            "bfd" => n.bfd = parse_bool(v)?,
            "bfd-auth-type" => n.bfd_auth_type = Some(v.to_string()),
            "bfd-auth-key-id" => {
                n.bfd_auth_key_id =
                    Some(v.parse().with_context(|| format!("invalid key-id {v:?}"))?)
            }
            "bfd-auth-key" => n.bfd_auth_key = Some(v.to_string()),
            "bfd-multihop" => n.bfd_multihop = Some(parse_bool(v)?),
            "bfd-min-ttl" => {
                n.bfd_min_ttl = Some(v.parse().with_context(|| format!("invalid TTL {v:?}"))?)
            }
            "local-as" => {
                n.local_as = Some(v.parse().with_context(|| format!("invalid AS {v:?}"))?)
            }
            "update-source" => n.update_source = Some(v.to_string()),
            "ebgp-multihop" => {
                n.ebgp_multihop = Some(
                    v.parse()
                        .with_context(|| format!("invalid ebgp-multihop {v:?}"))?,
                )
            }
            "description" => n.description = Some(v.to_string()),
            "shutdown" => n.shutdown = parse_bool(v)?,
            "hold-time" => {
                n.hold_time = Some(
                    v.parse()
                        .with_context(|| format!("invalid hold-time {v:?}"))?,
                )
            }
            other => bail!("bgp neighbor has no field {other:?}"),
        }
        Ok(())
    }

    /// Set one `match` field of route-map `name` rule `seq` (inserting either if
    /// new). Conditions are ANDed; `match prefix` appends (repeatable).
    fn set_route_map_match(&mut self, name: &str, seq: u32, field: &str, v: &str) -> Result<()> {
        let r = self.draft.filter_mut(name).rule_mut(seq);
        match field {
            "prefix-list" => r.match_prefix_list = Some(v.to_string()),
            "prefix" => append_csv(&mut r.prefix, v),
            "protocol" => r.protocol = Some(v.to_string()),
            "metric-le" => {
                r.metric_le = Some(v.parse().with_context(|| format!("invalid metric {v:?}"))?)
            }
            "metric-ge" => {
                r.metric_ge = Some(v.parse().with_context(|| format!("invalid metric {v:?}"))?)
            }
            other => bail!("route-map match has no field {other:?}"),
        }
        Ok(())
    }

    /// Set one `set` field of route-map `name` rule `seq` (inserting either if
    /// new). A bare `community` replaces the set; `add-community` appends — same
    /// distinction for large- and ext-communities.
    fn set_route_map_set(&mut self, name: &str, seq: u32, field: &str, v: &str) -> Result<()> {
        let r = self.draft.filter_mut(name).rule_mut(seq);
        match field {
            "metric" => {
                r.set_metric = Some(v.parse().with_context(|| format!("invalid metric {v:?}"))?)
            }
            "add-metric" => {
                r.add_metric = Some(v.parse().with_context(|| format!("invalid metric {v:?}"))?)
            }
            "preference" => {
                r.set_preference = Some(
                    v.parse()
                        .with_context(|| format!("invalid preference {v:?}"))?,
                )
            }
            // An address, not a name. This decides where traffic is forwarded,
            // and a name that stopped resolving would move it without the
            // configuration having changed.
            "next-hop" => {
                v.parse::<std::net::IpAddr>()
                    .with_context(|| format!("route-map set next-hop {v:?}"))?;
                r.set_next_hop = Some(v.to_string());
            }
            "community" => append_csv(&mut r.set_community, v),
            "add-community" => append_csv(&mut r.add_community, v),
            "large-community" => append_csv(&mut r.set_large_community, v),
            "add-large-community" => append_csv(&mut r.add_large_community, v),
            "ext-community" => append_csv(&mut r.set_ext_community, v),
            "add-ext-community" => append_csv(&mut r.add_ext_community, v),
            other => bail!("route-map set has no field {other:?}"),
        }
        Ok(())
    }

    /// Set one field (`prefix`/`ge`/`le`) of prefix-list `name` entry `seq`
    /// (inserting either if new).
    fn set_prefix_list_entry(&mut self, name: &str, seq: u32, field: &str, v: &str) -> Result<()> {
        let e = self.draft.prefix_list_mut(name).entry_mut(seq);
        match field {
            "prefix" => e.prefix = Some(v.to_string()),
            "ge" => e.ge = Some(v.parse().with_context(|| format!("invalid ge {v:?}"))?),
            "le" => e.le = Some(v.parse().with_context(|| format!("invalid le {v:?}"))?),
            other => bail!("prefix-list rule has no field {other:?}"),
        }
        Ok(())
    }

    /// Existing rule `seq` of route-map `name`, for `delete` (never inserts).
    fn route_map_rule_mut(&mut self, name: &str, seq: u32) -> Result<&mut FilterRuleDraft> {
        let Some((_, f)) = self.draft.filters.iter_mut().find(|(n, _)| n == name) else {
            bail!("no route-map {name:?}");
        };
        let Some((_, r)) = f.rules.iter_mut().find(|(i, _)| *i == seq) else {
            bail!("no rule {seq} in route-map {name:?}");
        };
        Ok(r)
    }

    /// Existing prefix-list `name`, for `delete` (never inserts).
    fn prefix_list_draft_mut(&mut self, name: &str) -> Result<&mut PrefixListDraft> {
        self.draft
            .prefix_lists
            .iter_mut()
            .find(|(n, _)| n == name)
            .map(|(_, pl)| pl)
            .ok_or_else(|| anyhow::anyhow!("no prefix-list {name:?}"))
    }

    /// Existing entry `seq` of prefix-list `name`, for `delete` (never inserts).
    fn prefix_list_entry_mut(&mut self, name: &str, seq: u32) -> Result<&mut PrefixEntryDraft> {
        let pl = self.prefix_list_draft_mut(name)?;
        pl.entries
            .iter_mut()
            .find(|(i, _)| *i == seq)
            .map(|(_, e)| e)
            .ok_or_else(|| anyhow::anyhow!("no rule {seq} in prefix-list {name:?}"))
    }

    pub fn delete(&mut self, args: &[&str]) -> Result<()> {
        match args {
            ["system", "hostname"] => self.draft.hostname = None,
            ["system", "keyboard"] => self.draft.keyboard = None,
            ["system", "locale"] => self.draft.locale = None,
            ["system", "timezone"] => self.draft.timezone = None,

            ["interface", name] => {
                let before = self.draft.interfaces.len();
                self.draft.interfaces.retain(|(n, _)| n != name);
                if self.draft.interfaces.len() == before {
                    bail!("no interface {name:?}");
                }
            }
            ["interface", name, "description"] => self.iface(name)?.description = None,
            ["interface", name, "disabled"] => self.iface(name)?.disabled = None,
            ["interface", name, "address"] => self.iface(name)?.address = None,
            ["interface", name, "address6"] => self.iface(name)?.address6 = None,
            ["interface", name, "ingress-limit"] => self.iface(name)?.ingress_limit = None,
            ["interface", name, "port-security"] => {
                let e = self.iface(name)?;
                e.bind_mac = None;
                e.bind_addresses.clear();
            }
            ["interface", name, "port-security", "mac"] => self.iface(name)?.bind_mac = None,
            ["interface", name, "port-security", "address"] => {
                self.iface(name)?.bind_addresses.clear();
            }
            ["interface", name, "port-security", "address", v] => {
                self.iface(name)?.bind_addresses.retain(|a| a != v);
            }
            ["interface", name, "pd-from"] => self.iface(name)?.pd_from = None,
            ["interface", name, "pd-subnet"] => self.iface(name)?.pd_subnet = None,
            ["interface", name, "zone"] => self.iface(name)?.zone = None,
            ["interface", name, "parent"] => self.iface(name)?.parent = None,
            ["interface", name, "vlan"] => self.iface(name)?.vlan = None,
            ["interface", name, "type"] => self.iface(name)?.if_type = None,
            ["interface", name, "bond-mode"] => self.iface(name)?.bond_mode = None,
            ["interface", name, "vlan-protocol"] => self.iface(name)?.vlan_protocol = None,
            ["interface", name, "macvlan-mode"] => self.iface(name)?.macvlan_mode = None,
            ["interface", name, "macsec-key"] => self.iface(name)?.macsec_key = None,
            ["interface", name, "macsec-peer"] => self.iface(name)?.macsec_peer = None,
            ["interface", name, "vlan-aware"] => self.iface(name)?.vlan_aware = None,
            ["interface", name, "vlan-tagged"] => self.iface(name)?.vlan_tagged.clear(),
            ["interface", name, "vlan-untagged"] => self.iface(name)?.vlan_untagged = None,
            // `delete interface X member` clears all members; `... member <nic>`
            // removes one.
            ["interface", name, "member"] => self.iface(name)?.members.clear(),
            ["interface", name, "member", m] => {
                let i = self.iface(name)?;
                let before = i.members.len();
                i.members.retain(|x| x != m);
                if i.members.len() == before {
                    bail!("interface {name:?} has no member {m:?}");
                }
            }
            ["interface", name, "mtu"] => self.iface(name)?.mtu = None,
            ["interface", name, "mac"] => self.iface(name)?.mac = None,
            // Deleting a whole per-link block restores the kernel's defaults for
            // every switch in it; deleting one field restores just that one.
            ["interface", name, "vti-key"] => self.iface(name)?.vti_key = None,
            ["interface", name, "wwan"] => self.iface(name)?.wwan = None,
            ["interface", name, "wwan", field] => {
                let Some(w) = self.iface(name)?.wwan.as_mut() else {
                    bail!("interface {name:?} has no wwan config");
                };
                match *field {
                    "username" => w.username = None,
                    "password" => w.password = None,
                    "pin" => w.pin = None,
                    "ip-type" => w.ip_type = None,
                    "apn" => bail!(
                        "wwan apn is required; `delete interface {name} wwan` removes the bearer"
                    ),
                    other => bail!("interface wwan has no field {other:?}"),
                }
            }
            ["interface", name, "wireless"] => self.iface(name)?.wireless = None,
            ["interface", name, "wireless", field] => {
                let Some(w) = self.iface(name)?.wireless.as_mut() else {
                    bail!("interface {name:?} has no wireless config");
                };
                match *field {
                    "country" => w.country = None,
                    "channel" => w.channel = None,
                    "band" => w.band = None,
                    "hide-ssid" => w.hide_ssid = false,
                    "isolate-stations" => w.isolate_stations = false,
                    "max-stations" => w.max_stations = None,
                    "wpa" => {
                        w.wpa_mode = None;
                        w.wpa_passphrase = None;
                    }
                    "mode" | "ssid" => bail!(
                        "wireless {field} is required; `delete interface {name} wireless` removes the radio"
                    ),
                    other => bail!("interface wireless has no field {other:?}"),
                }
            }
            ["interface", name, "wireless", "wpa", field] => {
                let Some(w) = self.iface(name)?.wireless.as_mut() else {
                    bail!("interface {name:?} has no wireless config");
                };
                match *field {
                    "mode" => w.wpa_mode = None,
                    "passphrase" => w.wpa_passphrase = None,
                    other => bail!("interface wireless wpa has no field {other:?}"),
                }
            }
            ["interface", name, "ethernet"] => self.iface(name)?.ethernet = Ethernet::default(),
            ["interface", name, "ethernet", field] => {
                let e = &mut self.iface(name)?.ethernet;
                match *field {
                    "speed" => e.speed = None,
                    "duplex" => e.duplex = None,
                    "rx-ring" => e.rx_ring = None,
                    "tx-ring" => e.tx_ring = None,
                    "rx-usecs" => e.rx_usecs = None,
                    "tx-usecs" => e.tx_usecs = None,
                    "adaptive-rx" => e.adaptive_rx = false,
                    "adaptive-tx" => e.adaptive_tx = false,
                    other => bail!("interface ethernet has no field {other:?}"),
                }
            }
            ["interface", name, "bridge"] => self.iface(name)?.bridge = BridgeOptions::default(),
            ["interface", name, "bridge", field] => {
                let b = &mut self.iface(name)?.bridge;
                match *field {
                    "stp" => b.stp = false,
                    "priority" => b.priority = None,
                    "hello-time" => b.hello_time = None,
                    "max-age" => b.max_age = None,
                    "forward-delay" => b.forward_delay = None,
                    "ageing-time" => b.ageing_time = None,
                    "igmp-snooping" => b.igmp_snooping = false,
                    "igmp-querier" => b.igmp_querier = false,
                    other => bail!("interface bridge has no field {other:?}"),
                }
            }
            ["interface", name, "bridge-port"] => {
                self.iface(name)?.bridge_port = BridgePort::default()
            }
            ["interface", name, "bridge-port", field] => {
                let p = &mut self.iface(name)?.bridge_port;
                match *field {
                    "cost" => p.cost = None,
                    "priority" => p.priority = None,
                    "learning" => p.learning = None,
                    other => bail!("interface bridge-port has no field {other:?}"),
                }
            }
            ["interface", name, "bond"] => self.iface(name)?.bond = BondOptions::default(),
            ["interface", name, "bond", field] => {
                let b = &mut self.iface(name)?.bond;
                match *field {
                    "hash-policy" => b.hash_policy = None,
                    "lacp-rate" => b.lacp_rate = None,
                    "min-links" => b.min_links = None,
                    "primary" => b.primary = None,
                    "mii-interval" => b.mii_interval = None,
                    "arp-interval" => b.arp_interval = None,
                    "arp-target" => b.arp_target.clear(),
                    other => bail!("interface bond has no field {other:?}"),
                }
            }
            ["interface", name, "bond", "arp-target", v] => {
                let b = &mut self.iface(name)?.bond;
                let before = b.arp_target.len();
                b.arp_target.retain(|t| t != v);
                if b.arp_target.len() == before {
                    bail!("interface {name:?} bond does not probe {v:?}");
                }
            }
            ["interface", name, "mirror-ingress"] => self.iface(name)?.mirror_ingress = None,
            ["interface", name, "mirror-egress"] => self.iface(name)?.mirror_egress = None,
            ["interface", name, "ip"] => self.iface(name)?.ip = IpOptions::default(),
            ["interface", name, "ip", field] => {
                let i = &mut self.iface(name)?.ip;
                match *field {
                    "disable-forwarding" => i.disable_forwarding = false,
                    "proxy-arp" => i.proxy_arp = false,
                    "proxy-arp-pvlan" => i.proxy_arp_pvlan = false,
                    "arp-cache-timeout" => i.arp_cache_timeout = None,
                    "arp-filter" => i.arp_filter = false,
                    "arp-accept" => i.arp_accept = false,
                    "arp-announce" => i.arp_announce = false,
                    "arp-ignore" => i.arp_ignore = false,
                    "directed-broadcast" => i.directed_broadcast = false,
                    other => bail!("interface ip has no field {other:?}"),
                }
            }
            ["interface", name, "ipv6"] => self.iface(name)?.ipv6 = Ip6Options::default(),
            ["interface", name, "ipv6", field] => {
                let i = &mut self.iface(name)?.ipv6;
                match *field {
                    "disable-forwarding" => i.disable_forwarding = false,
                    "no-link-local" => i.no_link_local = false,
                    "dad-transmits" => i.dad_transmits = None,
                    "accept-dad" => i.accept_dad = None,
                    other => bail!("interface ipv6 has no field {other:?}"),
                }
            }
            ["interface", name, "dhcp"] => self.iface(name)?.dhcp = DhcpClient::default(),
            ["interface", name, "dhcp", field] => {
                let d = &mut self.iface(name)?.dhcp;
                match *field {
                    "client-id" => d.client_id = None,
                    "duid" => d.duid = None,
                    "host-name" => d.host_name = None,
                    "vendor-class-id" => d.vendor_class_id = None,
                    "user-class" => d.user_class = None,
                    "no-default-route" => d.no_default_route = false,
                    "default-route-distance" => d.default_route_distance = None,
                    "reject" => d.reject.clear(),
                    other => bail!("interface dhcp has no field {other:?}"),
                }
            }
            ["interface", name, "dhcp", "reject", v] => {
                let d = &mut self.iface(name)?.dhcp;
                let before = d.reject.len();
                d.reject.retain(|x| x != v);
                if d.reject.len() == before {
                    bail!("interface {name:?} does not reject {v:?}");
                }
            }
            ["interface", name, "dhcpv6"] => self.iface(name)?.dhcpv6 = Dhcp6Client::default(),
            ["interface", name, "dhcpv6", field] => {
                let d = &mut self.iface(name)?.dhcpv6;
                match *field {
                    "duid" => d.duid = None,
                    "rapid-commit" => d.rapid_commit = false,
                    "parameters-only" => d.parameters_only = false,
                    "no-release" => d.no_release = false,
                    other => bail!("interface dhcpv6 has no field {other:?}"),
                }
            }
            ["interface", name, "local"] => self.iface(name)?.local = None,
            ["interface", name, "remote"] => self.iface(name)?.remote = None,
            ["interface", name, "key"] => self.iface(name)?.tunnel_key = None,
            ["interface", name, "ttl"] => self.iface(name)?.ttl = None,
            ["interface", name, "offload"] => self.iface(name)?.offload.clear(),
            ["interface", name, "offload", feature] => {
                let i = self.iface(name)?;
                if i.offload.remove(*feature).is_none() {
                    bail!("interface {name:?} has no offload setting {feature:?}");
                }
            }
            ["interface", name, "mss"] => self.iface(name)?.mss = None,
            ["interface", name, "qos"] => self.iface(name)?.qos = None,
            ["interface", name, "qos", field] => {
                let i = self.iface(name)?;
                let Some(q) = i.qos.as_mut() else {
                    bail!("interface {name:?} has no qos config");
                };
                match *field {
                    "bandwidth" => q.bandwidth = None,
                    "rtt" => q.rtt = None,
                    "nat" => q.nat = false,
                    "ack-filter" => q.ack_filter = false,
                    "diffserv" => q.diffserv = None,
                    "target" => q.target = None,
                    "interval" => q.interval = None,
                    "limit" => q.limit = None,
                    "discipline" => bail!(
                        "qos discipline is required; `delete interface {name} qos` removes the whole block"
                    ),
                    other => bail!("qos has no field {other:?}"),
                }
            }
            ["interface", name, "pppoe"] => self.iface(name)?.pppoe = None,
            ["interface", name, "pppoe", field] => {
                let i = self.iface(name)?;
                let Some(p) = i.pppoe.as_mut() else {
                    bail!("interface {name:?} has no pppoe config");
                };
                match *field {
                    "service-name" => p.service_name = None,
                    "ac-name" => p.ac_name = None,
                    "mru" => p.mru = None,
                    "username" | "password" => bail!(
                        "pppoe {field} is required; `delete interface {name} pppoe` removes the whole client"
                    ),
                    other => bail!("pppoe has no field {other:?}"),
                }
            }
            ["interface", name, "dhcp-server"] => self.iface(name)?.dhcp_server = None,
            // A single static reservation by name (before the catch-all field arm).
            ["interface", name, "dhcp-server", "static-mapping", lname] => {
                let i = self.iface(name)?;
                let Some(d) = i.dhcp_server.as_mut() else {
                    bail!("interface {name:?} has no dhcp-server");
                };
                let before = d.static_mappings.len();
                d.static_mappings.retain(|(n, _)| n != lname);
                if d.static_mappings.len() == before {
                    bail!("interface {name:?} dhcp-server has no static-mapping {lname:?}");
                }
            }
            // Remove one advertised DNS server (the whole list clears via the
            // `dns` field arm below).
            ["interface", name, "dhcp-server", "dns", v] => {
                let i = self.iface(name)?;
                let Some(d) = i.dhcp_server.as_mut() else {
                    bail!("interface {name:?} has no dhcp-server");
                };
                if !remove_item(&mut d.dns, v) {
                    bail!("interface {name:?} dhcp-server has no dns {v:?}");
                }
            }
            ["interface", name, "dhcp-server", field] => {
                let i = self.iface(name)?;
                let Some(d) = i.dhcp_server.as_mut() else {
                    bail!("interface {name:?} has no dhcp-server");
                };
                match *field {
                    "pool-offset" => d.pool_offset = None,
                    "pool-size" => d.pool_size = None,
                    "dns" => d.dns.clear(),
                    "lease-time" => d.lease_time = None,
                    "default-router" => d.default_router = None,
                    "domain" => d.domain = None,
                    other => bail!("dhcp-server has no field {other:?}"),
                }
            }
            ["interface", name, "router-advert"] => self.iface(name)?.router_advert = None,
            ["interface", name, "router-advert", field] => {
                let i = self.iface(name)?;
                let Some(r) = i.router_advert.as_mut() else {
                    bail!("interface {name:?} has no router-advert");
                };
                match *field {
                    "prefix" => r.prefixes.clear(),
                    "dns" => r.dns.clear(),
                    "managed" => r.managed = false,
                    "other-config" => r.other_config = false,
                    "router-lifetime" => r.router_lifetime = None,
                    "dhcp6-pool" => r.dhcp6_pool = None,
                    other => bail!("router-advert has no field {other:?}"),
                }
            }

            // firewall global …
            // Whole top-level sections. Eight of the thirteen could already be
            // cleared in one line and five could not, for no reason an operator
            // could see — and the way to start a configuration over is to empty
            // the part you are redoing, not to hunt its fields one at a time.
            ["firewall"] => {
                self.draft.firewall = FirewallDraft::default();
                self.draft.zones.clear();
                self.draft.rules.clear();
                self.draft.groups = Groups::default();
            }
            ["nat"] => {
                self.draft.nat_source.clear();
                self.draft.nat_destination.clear();
                self.draft.nat_npt66.clear();
                self.draft.nat64 = Nat64Draft::default();
            }
            ["load-balancer"] => self.draft.load_balancers.clear(),
            // Every interface's configuration, not the interfaces themselves:
            // the box still has the NICs it has, and they come back unassigned.
            ["interface"] => self.draft.interfaces.clear(),
            // `system` is the one section that is not a heap of settings: it
            // holds the hostname the commit requires and the accounts that can
            // sign in. Emptying it in one word is how an operator locks
            // themselves out of the appliance they are standing in front of.
            ["system"] => bail!(
                "system holds the hostname and the accounts that can log in; \
                 delete what you mean (`delete system login <user>`, \
                 `delete system config-sync`, …) rather than all of it"
            ),
            ["firewall", "global", "block", v] => {
                let before = self.draft.firewall.blocklist.len();
                self.draft.firewall.blocklist.retain(|e| e != v);
                if self.draft.firewall.blocklist.len() == before {
                    bail!("{v:?} is not in the global blocklist");
                }
            }
            ["firewall", "syn-protect", port, "mss"] => {
                let port = parse_syn_protect_port(port)?;
                let Some(e) = self
                    .draft
                    .firewall
                    .syn_protect
                    .iter_mut()
                    .find(|e| e.port == port)
                else {
                    bail!("port {port} is not syn-protected");
                };
                e.mss = None;
            }
            ["firewall", "syn-protect", port] => {
                let port = parse_syn_protect_port(port)?;
                let before = self.draft.firewall.syn_protect.len();
                self.draft.firewall.syn_protect.retain(|s| s.port != port);
                if self.draft.firewall.syn_protect.len() == before {
                    bail!("tcp/{port} is not syn-protected");
                }
            }
            ["firewall", "global", "conntrack", name] => {
                self.draft.firewall.conntrack.set(name, None)?
            }
            ["firewall", "global", "conntrack"] => {
                self.draft.firewall.conntrack = Default::default()
            }
            ["firewall", "global", field] => match *field {
                "stateful" => self.draft.firewall.stateful = None,
                "block-icmp" => self.draft.firewall.block_icmp = None,
                "default-action" => self.draft.firewall.default_action = None,
                "log" => self.draft.firewall.log = None,
                "fail-closed" => self.draft.firewall.fail_closed = None,
                "source-validation" => self.draft.firewall.source_validation = None,
                "geoip-block" => self.draft.firewall.geoip_block.clear(),
                other => bail!("firewall global has no field {other:?}"),
            },

            // firewall zone <name> …
            ["firewall", "zone", name] => {
                if self.draft.zones.remove(*name).is_none() {
                    bail!("no zone overrides for {name:?}");
                }
            }
            ["firewall", "zone", name, "block", v] => {
                let z = self
                    .draft
                    .zones
                    .get_mut(*name)
                    .ok_or_else(|| anyhow::anyhow!("no zone {name:?}"))?;
                let before = z.blocklist.len();
                z.blocklist.retain(|e| e != v);
                if z.blocklist.len() == before {
                    bail!("{v:?} is not in zone {name:?} blocklist");
                }
            }
            ["firewall", "zone", name, field] => {
                let z = self
                    .draft
                    .zones
                    .get_mut(*name)
                    .ok_or_else(|| anyhow::anyhow!("no zone {name:?}"))?;
                match *field {
                    "description" => z.description = None,
                    "stateful" => z.stateful = None,
                    "block-icmp" => z.block_icmp = None,
                    "default-action" => z.default_action = None,
                    "log" => z.log = None,
                    "source-validation" => z.source_validation = None,
                    "geoip-block" => z.geoip_block.clear(),
                    // Without this the list could be added to and never
                    // emptied: `delete … block` was refused, so a console
                    // replacing the list left the old entries in force and its
                    // change stuck, unappliable, forever.
                    "block" => z.blocklist.clear(),
                    "local" => z.local = false,
                    other => bail!("zone has no field {other:?}"),
                }
            }

            // firewall rule <name> …
            ["firewall", "rule", name] => {
                let before = self.draft.rules.len();
                self.draft.rules.retain(|(n, _)| n != name);
                if self.draft.rules.len() == before {
                    bail!("no rule {name:?}");
                }
            }
            ["firewall", "rule", name, field] => {
                let r = self.rule(name)?;
                match *field {
                    "description" => r.description = None,
                    "disabled" => r.disabled = None,
                    "from" => r.from = None,
                    "to" => r.to = None,
                    "action" => r.action = None,
                    "proto" => r.proto = None,
                    "port" => r.port.clear(),
                    "icmp-type" => r.icmp_type = None,
                    "source-mac-group" => r.source_mac_group = None,
                    "interface-group" => r.interface_group = None,
                    "family" => r.family = None,
                    "direction" => r.direction = None,
                    "log" => r.log = None,
                    "source" => r.source = None,
                    "source-group" => r.source_group = None,
                    "destination" => r.destination = None,
                    "destination-group" => r.destination_group = None,
                    "limit" => r.limit = None,
                    "burst" => r.burst = None,
                    "port-group" => r.port_group = None,
                    "schedule" => r.schedule = None,
                    other => bail!("rule has no field {other:?}"),
                }
            }

            // firewall group <kind> <name>: remove a whole named alias.
            ["firewall", "group", "address-group", name] => {
                if self.draft.groups.address.remove(*name).is_none() {
                    bail!("no address-group {name:?}");
                }
            }
            // Emptying the membership without deleting the group. The setter
            // appends, so replacing a group's contents means clearing it first
            // — and until now there was no way to: an address an operator
            // believed they had removed went on matching every rule that
            // pointed at the group.
            ["firewall", "group", "address-group", name, "address"] => {
                self.draft
                    .groups
                    .address
                    .get_mut(*name)
                    .ok_or_else(|| anyhow::anyhow!("no address-group {name:?}"))?
                    .clear();
            }
            ["firewall", "group", "domain-group", name, "domain"] => {
                self.draft
                    .groups
                    .domain
                    .get_mut(*name)
                    .ok_or_else(|| anyhow::anyhow!("no domain-group {name:?}"))?
                    .clear();
            }
            ["firewall", "group", "port-group", name, "port"] => {
                self.draft
                    .groups
                    .port
                    .get_mut(*name)
                    .ok_or_else(|| anyhow::anyhow!("no port-group {name:?}"))?
                    .clear();
            }
            // The four remaining alias kinds. Their memberships could be added
            // to and never emptied, and the group itself could not be removed
            // at all — so a feed URL or a MAC an operator believed they had
            // taken out went on deciding what the firewall permitted.
            ["firewall", "group", "user-group", name] => {
                if self.draft.groups.user.remove(*name).is_none() {
                    bail!("no user-group {name:?}");
                }
            }
            ["firewall", "group", "user-group", name, "user"] => {
                self.draft
                    .groups
                    .user
                    .get_mut(*name)
                    .ok_or_else(|| anyhow::anyhow!("no user-group {name:?}"))?
                    .clear();
            }
            ["firewall", "group", "interface-group", name] => {
                if self.draft.groups.interface.remove(*name).is_none() {
                    bail!("no interface-group {name:?}");
                }
            }
            ["firewall", "group", "interface-group", name, "interface"] => {
                self.draft
                    .groups
                    .interface
                    .get_mut(*name)
                    .ok_or_else(|| anyhow::anyhow!("no interface-group {name:?}"))?
                    .clear();
            }
            ["firewall", "group", "mac-group", name] => {
                if self.draft.groups.mac.remove(*name).is_none() {
                    bail!("no mac-group {name:?}");
                }
            }
            ["firewall", "group", "mac-group", name, "mac"] => {
                self.draft
                    .groups
                    .mac
                    .get_mut(*name)
                    .ok_or_else(|| anyhow::anyhow!("no mac-group {name:?}"))?
                    .clear();
            }
            ["firewall", "group", "feed-group", name] => {
                if self.draft.groups.feed.remove(*name).is_none() {
                    bail!("no feed-group {name:?}");
                }
            }
            ["firewall", "group", "feed-group", name, "url"] => {
                self.draft
                    .groups
                    .feed
                    .get_mut(*name)
                    .ok_or_else(|| anyhow::anyhow!("no feed-group {name:?}"))?
                    .clear();
            }
            ["firewall", "group", "domain-group", name] => {
                if self.draft.groups.domain.remove(*name).is_none() {
                    bail!("no domain-group {name:?}");
                }
            }
            ["firewall", "group", "port-group", name] => {
                if self.draft.groups.port.remove(*name).is_none() {
                    bail!("no port-group {name:?}");
                }
            }

            // load-balancer <name>: the whole service, one field, or one backend.
            ["load-balancer", name] => {
                let before = self.draft.load_balancers.len();
                self.draft.load_balancers.retain(|(n, _)| n != name);
                if self.draft.load_balancers.len() == before {
                    bail!("no load-balancer {name:?}");
                }
            }
            // A backend is addressed by its value, so removing one member reads
            // the same as removing a blocklist entry.
            ["load-balancer", name, "backend", v] => {
                let l = self.load_balancer(name)?;
                let before = l.backends.len();
                l.backends.retain(|b| b != v);
                if l.backends.len() == before {
                    bail!("{v:?} is not a backend of load-balancer {name:?}");
                }
            }
            ["load-balancer", name, field] => {
                let l = self.load_balancer(name)?;
                match *field {
                    "description" => l.description = None,
                    "disabled" => l.disabled = None,
                    "zone" => l.zone = None,
                    "vip" => l.vip = None,
                    "proto" => l.proto = None,
                    "port" => l.port = None,
                    // Bare `backend` drains the pool; the datapath keeps the
                    // service and counts `lb_no_backend`.
                    "backend" => l.backends.clear(),
                    other => bail!("load-balancer has no field {other:?}"),
                }
            }

            // nat source <name>
            ["nat", "source", name] => {
                let before = self.draft.nat_source.len();
                self.draft.nat_source.retain(|(n, _)| n != name);
                if self.draft.nat_source.len() == before {
                    bail!("no nat source {name:?}");
                }
            }
            ["nat", "source", name, field] => {
                let s = self.nat_source(name)?;
                match *field {
                    "to" => s.to = None,
                    "zone" => s.zone = None,
                    "description" => s.description = None,
                    "disabled" => s.disabled = None,
                    "cgnat-block-size" => s.cgnat_block_size = None,
                    "cgnat-base-port" => s.cgnat_base_port = None,
                    other => bail!("nat source has no field {other:?}"),
                }
            }

            // nat destination <name>
            ["nat", "destination", name] => {
                let before = self.draft.nat_destination.len();
                self.draft.nat_destination.retain(|(n, _)| n != name);
                if self.draft.nat_destination.len() == before {
                    bail!("no nat destination {name:?}");
                }
            }
            ["nat", "destination", name, field] => {
                let d = self.nat_destination(name)?;
                match *field {
                    "description" => d.description = None,
                    "disabled" => d.disabled = None,
                    "zone" => d.zone = None,
                    "proto" => d.proto = None,
                    "port" => d.port = None,
                    "to" => d.to = None,
                    "hairpin" => d.hairpin = false,
                    other => bail!("nat destination has no field {other:?}"),
                }
            }

            // nat npt66 — the whole rule, or one field.
            ["nat", "npt66", name] => {
                let before = self.draft.nat_npt66.len();
                self.draft.nat_npt66.retain(|(n, _)| n != name);
                if self.draft.nat_npt66.len() == before {
                    bail!("no nat npt66 {name:?}");
                }
            }
            ["nat", "npt66", name, field] => {
                let i = self
                    .draft
                    .nat_npt66
                    .iter()
                    .position(|(n, _)| n == name)
                    .ok_or_else(|| anyhow::anyhow!("no nat npt66 {name:?}"))?;
                let d = &mut self.draft.nat_npt66[i].1;
                match *field {
                    "description" => d.description = None,
                    "interface" => d.interface = None,
                    "internal" => d.internal = None,
                    "external" => d.external = None,
                    other => bail!("nat npt66 has no field {other:?}"),
                }
            }

            // nat nat64 — the whole sub-tree, or one field.
            ["nat", "nat64"] => self.draft.nat64 = Nat64Draft::default(),
            ["nat", "nat64", field] => {
                let n = &mut self.draft.nat64;
                match *field {
                    "enabled" => n.enabled = None,
                    "prefix" => n.prefix = None,
                    "pool" => n.pool = None,
                    "interface" => n.interface = None,
                    "dns64" => n.dns64 = None,
                    other => bail!("nat nat64 has no field {other:?}"),
                }
            }

            // services: box-wide offered services. Bare `delete services` clears
            // them all; `delete services dns`/`ntp` turns off just that one.
            ["services"] => {
                self.draft.dns = DnsDraft::default();
                self.draft.ntp = NtpDraft::default();
                self.draft.lldp = LldpDraft::default();
                self.draft.snmp = SnmpDraft::default();
                self.draft.mdns = MdnsDraft::default();
                self.draft.dyndns = DyndnsDraft::default();
                self.draft.dhcp_relay = DhcpRelayDraft::default();
            }
            ["services", "dns"] => self.draft.dns = DnsDraft::default(),
            // Remove one host-override by name, or one blocklist entry by value.
            ["services", "dns", "host-override", name] => {
                if self.draft.dns.host_override.remove(*name).is_none() {
                    bail!("no host-override {name:?}");
                }
            }
            ["services", "dns", "blocklist", v] => {
                let before = self.draft.dns.blocklist.len();
                self.draft.dns.blocklist.retain(|e| e != v);
                if self.draft.dns.blocklist.len() == before {
                    bail!("{v:?} is not in the dns blocklist");
                }
            }
            ["services", "dns", field] => {
                let d = &mut self.draft.dns;
                match *field {
                    "upstream" => d.upstream.clear(),
                    "serve-on" => d.serve_on.clear(),
                    "host-override" => d.host_override.clear(),
                    "blocklist" => d.blocklist.clear(),
                    "txt-record" => d.txt_record.clear(),
                    "dnssec" => d.dnssec = None,
                    "negative-ttl" => d.negative_ttl = None,
                    "cache-size" => d.cache_size = None,
                    "local-domain" => d.local_domain = None,
                    other => bail!("services dns has no field {other:?}"),
                }
            }
            ["services", "ntp"] => self.draft.ntp = NtpDraft::default(),
            ["services", "ntp", field] => {
                let n = &mut self.draft.ntp;
                match *field {
                    "upstream" => n.upstream.clear(),
                    "serve-on" => n.serve_on.clear(),
                    "allow-from" => n.allow_from.clear(),
                    other => bail!("services ntp has no field {other:?}"),
                }
            }
            ["services", "lldp"] => self.draft.lldp = LldpDraft::default(),
            ["services", "lldp", field] => {
                let l = &mut self.draft.lldp;
                match *field {
                    "enable" => l.enable = false,
                    "interface" => l.interface.clear(),
                    other => bail!("services lldp has no field {other:?}"),
                }
            }
            ["services", "snmp"] => self.draft.snmp = SnmpDraft::default(),
            ["services", "snmp", field] => {
                let s = &mut self.draft.snmp;
                match *field {
                    "community" => s.community = None,
                    "listen" => s.listen = None,
                    "location" => s.location = None,
                    "contact" => s.contact = None,
                    "allow" => s.allow.clear(),
                    other => bail!("services snmp has no field {other:?}"),
                }
            }
            // `delete services ssh` resets the daemon to defaults (enabled, key-only,
            // port 22). `delete services ssh <field>` clears one field.
            ["services", "web"] => self.draft.web = WebConsole::default(),
            ["services", "web", field] => match *field {
                "enable" => self.draft.web.enable = false,
                "confirm-timeout" => self.draft.web.confirm_timeout = None,
                "port" => self.draft.web.port = None,
                "listen-address" => self.draft.web.listen_address = None,
                // Deleting `tls` restores the secure default rather than clearing
                // it: there is no third state, and the safe one is on.
                "tls" => self.draft.web.tls = true,
                "tls-cert" => self.draft.web.tls_cert = None,
                "tls-key" => self.draft.web.tls_key = None,
                other => anyhow::bail!("services web: no field {other:?}"),
            },
            ["services", "ssh"] => self.draft.ssh = Ssh::default(),
            ["services", "ssh", field] => {
                let s = &mut self.draft.ssh;
                match *field {
                    "enable" => s.enable = true,
                    "port" => s.port = None,
                    "listen-address" => s.listen_address = None,
                    "loglevel" => s.loglevel = None,
                    "password-authentication" => s.password_authentication = false,
                    other => bail!("services ssh has no field {other:?}"),
                }
            }
            // `delete system login <name>` removes the account; `delete system login
            // <name> <field>` clears its keys or password; `… ssh-key <key>` drops one.
            ["system", "login", name] => {
                self.draft.logins.retain(|l| l.username != *name);
            }
            ["system", "login", name, "ssh-key", rest @ ..] if !rest.is_empty() => {
                let key = rest.join(" ");
                if let Some(l) = self.draft.logins.iter_mut().find(|l| l.username == *name) {
                    l.ssh_keys.retain(|k| k != &key);
                }
            }
            ["system", "login", name, field] => {
                if let Some(l) = self.draft.logins.iter_mut().find(|l| l.username == *name) {
                    match *field {
                        "ssh-key" => l.ssh_keys.clear(),
                        // `password` is what an operator types to set one; the
                        // stored form is the hash, so both words remove it.
                        "password" | "hashed-password" => l.hashed_password = None,
                        "totp" => l.totp = None,
                        "group" => l.group = None,
                        other => bail!("system login has no field {other:?}"),
                    }
                }
            }
            ["system", "group", name] => {
                self.draft.admin_groups.retain(|g| g.name != *name);
            }
            // AAA: a whole server by host, one of its optional fields, or the
            // default group. A required field (a RADIUS/TACACS+ secret, an
            // LDAP base-dn) cannot be deleted on its own — a server without it
            // is not a server, so the answer names the delete that works.
            ["system", "aaa", "default-group"] => self.draft.aaa.default_group = None,
            ["system", "aaa", "radius", server] => {
                let before = self.draft.aaa.radius.len();
                self.draft.aaa.radius.retain(|r| r.server != *server);
                if self.draft.aaa.radius.len() == before {
                    bail!("no radius server {server:?}");
                }
            }
            ["system", "aaa", "radius", server, field] => {
                let Some(r) = self
                    .draft
                    .aaa
                    .radius
                    .iter_mut()
                    .find(|r| r.server == *server)
                else {
                    bail!("no radius server {server:?}");
                };
                match *field {
                    "secret" => bail!(
                        "the shared secret is required; `delete system aaa radius {server}` \
                         removes the server"
                    ),
                    "port" => r.port = None,
                    "timeout" => r.timeout = None,
                    other => bail!("system aaa radius has no field {other:?}"),
                }
            }
            ["system", "aaa", "ldap", server] => {
                let before = self.draft.aaa.ldap.len();
                self.draft.aaa.ldap.retain(|d| d.server != *server);
                if self.draft.aaa.ldap.len() == before {
                    bail!("no ldap directory {server:?}");
                }
            }
            ["system", "aaa", "ldap", server, field] => {
                let Some(d) = self.draft.aaa.ldap.iter_mut().find(|d| d.server == *server) else {
                    bail!("no ldap directory {server:?}");
                };
                match *field {
                    "base-dn" => bail!(
                        "the base-dn is required; `delete system aaa ldap {server}` removes \
                         the directory"
                    ),
                    "user-attribute" => d.user_attribute = None,
                    "tls" => d.tls = None,
                    "port" => d.port = None,
                    "timeout" => d.timeout = None,
                    other => bail!("system aaa ldap has no field {other:?}"),
                }
            }
            ["system", "aaa", "tacacs", server] => {
                let before = self.draft.aaa.tacacs.len();
                self.draft.aaa.tacacs.retain(|t| t.server != *server);
                if self.draft.aaa.tacacs.len() == before {
                    bail!("no tacacs server {server:?}");
                }
            }
            ["system", "aaa", "tacacs", server, field] => {
                let Some(t) = self
                    .draft
                    .aaa
                    .tacacs
                    .iter_mut()
                    .find(|t| t.server == *server)
                else {
                    bail!("no tacacs server {server:?}");
                };
                match *field {
                    "secret" => bail!(
                        "the shared secret is required; `delete system aaa tacacs {server}` \
                         removes the server"
                    ),
                    "port" => t.port = None,
                    "timeout" => t.timeout = None,
                    other => bail!("system aaa tacacs has no field {other:?}"),
                }
            }
            ["system", "commit-revisions"] => self.draft.commit_revisions = None,
            ["system", "metrics"] | ["system", "metrics", "enable"] => {
                self.draft.metrics = crate::config::Metrics::default();
            }
            ["system", "console"] => self.draft.console = crate::config::Console::default(),
            ["system", "console", field] => {
                let c = &mut self.draft.console;
                match *field {
                    "device" => c.device = None,
                    "speed" => c.speed = None,
                    other => bail!("system console has no field {other:?}"),
                }
            }
            ["system", "group", name, "permission"] => {
                bail!("a group is its permission; `delete system group {name}` removes it")
            }
            ["system", "ha"] => self.draft.ha = None,
            ["system", "ha-witness"] => self.draft.ha_witness = None,
            ["system", "ha", field] => {
                if let Some(h) = &mut self.draft.ha {
                    match *field {
                        "enabled" => h.enabled = false,
                        "cluster" => h.cluster.clear(),
                        "node" => h.node = None,
                        "witness" => h.witness.clear(),
                        "mode" => h.mode = Default::default(),
                        "heartbeat-listen" => h.heartbeat_listen.clear(),
                        "heartbeat-peer" => h.heartbeat_peer.clear(),
                        "peer-timeout-ms" => h.peer_timeout_ms = None,
                        "startup-delay-ms" => h.startup_delay_ms = None,
                        "sync-interface" => h.sync_interface.clear(),
                        "priority" => h.priority = None,
                        "preempt" => h.preempt = false,
                        "management-fingerprint" => h.management_fingerprint = None,
                        "peer-identity" => h.peer_identity = None,
                        "lease-ms" => h.lease_ms = None,
                        "io-timeout-ms" => h.io_timeout_ms = None,
                        _ => bail!("unknown HA field: {field}"),
                    }
                }
            }
            ["system", "ha-witness", field] => {
                if let Some(h) = &mut self.draft.ha_witness {
                    match *field {
                        "listen" => h.listen.clear(),
                        "secret" => h.secret.clear(),
                        "key" => h.key.clear(),
                        "cluster" => h.cluster.clear(),
                        "member" => h.members.clear(),
                        "lease-ms" => h.lease_ms = None,
                        "peer-silence-ms" => h.peer_silence_ms = None,
                        _ => bail!("unknown witness field: {field}"),
                    }
                }
            }
            ["system", "config-sync"] => self.draft.config_sync = ConfigSync::default(),
            ["system", "config-sync", field] => {
                let c = &mut self.draft.config_sync;
                match *field {
                    "peer" => c.peers.clear(),
                    "peer-fingerprint" => c.peer_fingerprint = None,
                    "secret" => c.secret = None,
                    other => bail!("system config-sync has no field {other:?}"),
                }
            }
            ["system", "conntrack-sync"] => self.draft.conntrack_sync = ConntrackSync::default(),
            ["system", "conntrack-sync", field] => {
                let c = &mut self.draft.conntrack_sync;
                match *field {
                    "listen" => c.listen = None,
                    "peer" => c.peers.clear(),
                    "interval" => c.interval = None,
                    other => bail!("system conntrack-sync has no field {other:?}"),
                }
            }
            ["services", "mdns"] => self.draft.mdns = MdnsDraft::default(),
            ["services", "mdns", field] => {
                let m = &mut self.draft.mdns;
                match *field {
                    "interface" => m.interface.clear(),
                    other => bail!("services mdns has no field {other:?}"),
                }
            }
            ["services", "dyndns"] => self.draft.dyndns = DyndnsDraft::default(),
            ["services", "dyndns", field] => {
                let d = &mut self.draft.dyndns;
                match *field {
                    "provider" => d.provider = None,
                    "server" => d.server = None,
                    "hostname" => d.hostname = None,
                    "login" => d.login = None,
                    "password" => d.password = None,
                    "interface" => d.interface = None,
                    other => bail!("services dyndns has no field {other:?}"),
                }
            }
            // services syslog: all forwarding, one collector, or one of its fields.
            ["services", "flow-export"] => {
                self.draft.flow_export = crate::config::FlowExport::default()
            }
            ["services", "syslog"] => self.draft.syslog.clear(),
            ["services", "syslog", "target", host] => {
                let before = self.draft.syslog.len();
                self.draft.syslog.retain(|(h, _)| h != host);
                if self.draft.syslog.len() == before {
                    bail!("no syslog target {host:?}");
                }
            }
            ["services", "syslog", "target", host, field] => {
                let t = self.syslog_target(host)?;
                match *field {
                    "port" => t.port = None,
                    "proto" => t.proto = None,
                    "level" => t.level = None,
                    "facility" => t.facility.clear(),
                    other => bail!("services syslog target has no field {other:?}"),
                }
            }
            ["services", "flow-export", field] => {
                let f = &mut self.draft.flow_export;
                match *field {
                    "collector" => f.collector = None,
                    "interval" => f.interval = None,
                    "domain" => f.domain = None,
                    other => bail!("services flow-export has no field {other:?}"),
                }
            }
            ["services", "dns", "txt-record", name] => {
                let before = self.draft.dns.txt_record.len();
                self.draft.dns.txt_record.retain(|n, _| n != name);
                if self.draft.dns.txt_record.len() == before {
                    bail!("no txt-record for {name:?}");
                }
            }
            ["services", "port-mapping"] => self.draft.port_mapping = PortMapping::default(),
            ["services", "port-mapping", "zone"] => self.draft.port_mapping.zone = None,
            ["services", "port-mapping", "wan-zone"] => self.draft.port_mapping.wan_zone = None,
            ["services", "port-mapping", "max-lifetime"] => {
                self.draft.port_mapping.max_lifetime = None
            }
            ["services", "port-mapping", "allow-privileged"] => {
                self.draft.port_mapping.allow_privileged = None
            }
            ["services", "portal"] => self.draft.portal = Portal::default(),
            ["services", "portal", "zone"] => self.draft.portal.zone = None,
            ["services", "portal", "port"] => self.draft.portal.port = None,
            ["services", "portal", "session-timeout"] => self.draft.portal.session_timeout = None,
            // Deleting the passphrase is not "no portal" — it is a click-through
            // one, which is a mode people actually run.
            ["services", "portal", "passphrase"] => self.draft.portal.passphrase = None,
            ["services", "portal", "message"] => self.draft.portal.message = None,
            // services ids: all of it, one list, or one entry by value. A rule is
            // deleted by its sid as well as by its full text — nobody retypes a
            // Suricata rule verbatim to remove it.
            ["services", "ids"] => self.draft.ids = Ids::default(),
            ["services", "ids", "interface"] => self.draft.ids.interfaces.clear(),
            ["services", "ids", "home-net"] => self.draft.ids.home_net.clear(),
            ["services", "ids", "sni-block"] => self.draft.ids.sni_block.clear(),
            ["services", "ids", "sni-block", v] => {
                let name = v.trim().trim_start_matches('.').to_ascii_lowercase();
                let before = self.draft.ids.sni_block.len();
                self.draft.ids.sni_block.retain(|n| *n != name);
                if self.draft.ids.sni_block.len() == before {
                    bail!("{v:?} is not in sni-block");
                }
            }
            ["services", "ids", "rule"] => self.draft.ids.rules.clear(),
            ["services", "ids", "ruleset"] => self.draft.ids.rulesets.clear(),
            ["services", "ids", "never-block"] => self.draft.ids.never_block.clear(),
            ["services", "ids", "block-on-alert"] => self.draft.ids.block_on_alert = None,
            ["services", "ids", "block-severity"] => self.draft.ids.block_severity = None,
            ["services", "ids", "block-duration"] => self.draft.ids.block_duration = None,
            ["services", "ids", "never-block", v] => {
                remove_value(&mut self.draft.ids.never_block, v, "a never-block entry")?
            }
            ["services", "ids", "interface", v] => {
                remove_value(&mut self.draft.ids.interfaces, v, "a watched interface")?
            }
            ["services", "ids", "home-net", v] => {
                remove_value(&mut self.draft.ids.home_net, v, "a home-net member")?
            }
            ["services", "ids", "ruleset", v] => {
                remove_value(&mut self.draft.ids.rulesets, v, "a configured ruleset")?
            }
            ["services", "ids", "rule", rest @ ..] if !rest.is_empty() => {
                let joined = rest.join(" ");
                let v = &joined;
                let by_sid = v
                    .parse::<u32>()
                    .ok()
                    .or_else(|| crate::config::validate_ids_rule(v).ok());
                let rules = &mut self.draft.ids.rules;
                let before = rules.len();
                match by_sid {
                    Some(sid) => {
                        rules.retain(|r| crate::config::validate_ids_rule(r).ok() != Some(sid))
                    }
                    None => rules.retain(|r| r != v),
                }
                if rules.len() == before {
                    bail!("{v:?} is not a configured rule or rule sid");
                }
            }
            // services alerts: all of it, one webhook by value, or a mail field.
            ["services", "alerts"] => self.draft.alerts = AlertsDraft::default(),
            ["services", "alerts", "webhook"] => self.draft.alerts.webhook.clear(),
            ["services", "alerts", "webhook", v] => {
                let before = self.draft.alerts.webhook.len();
                self.draft.alerts.webhook.retain(|u| u != v);
                if self.draft.alerts.webhook.len() == before {
                    bail!("{v:?} is not a configured webhook");
                }
            }
            ["services", "alerts", "mail"] => self.draft.alerts.mail = AlertMail::default(),
            ["services", "alerts", "mail", field] => {
                let m = &mut self.draft.alerts.mail;
                match *field {
                    "to" => m.to = None,
                    "from" => m.from = None,
                    "relay" => m.relay = None,
                    "port" => m.port = None,
                    "user" => m.user = None,
                    "password" => m.password = None,
                    "starttls" => m.starttls = None,
                    other => bail!("services alerts mail has no field {other:?}"),
                }
            }
            ["services", "pppoe-server"] => {
                self.draft.pppoe_server = crate::config::PppoeServer::default()
            }
            ["services", "pppoe-server", "user", name] => {
                let before = self.draft.pppoe_server.users.len();
                self.draft.pppoe_server.users.retain(|u| u.name != *name);
                if self.draft.pppoe_server.users.len() == before {
                    bail!("no pppoe-server user {name:?}");
                }
            }
            ["services", "pppoe-server", "user", name, field] => {
                let user = self
                    .draft
                    .pppoe_server
                    .users
                    .iter_mut()
                    .find(|u| u.name == *name)
                    .ok_or_else(|| anyhow::anyhow!("no pppoe-server user {name:?}"))?;
                match *field {
                    // Not "clear the password": a subscriber with an empty
                    // secret is one anybody can be, so the whole entry goes.
                    "password" => bail!(
                        "a subscriber without a password is one anybody can be; \
                         delete services pppoe-server user {name} instead"
                    ),
                    "address" => user.address = None,
                    other => bail!("pppoe-server user has no field {other:?}"),
                }
            }
            ["services", "pppoe-server", field] => {
                let p = &mut self.draft.pppoe_server;
                match *field {
                    "interface" => p.interface = None,
                    "local-address" => p.local_address = None,
                    "pool-start" => p.pool_start = None,
                    "max-sessions" => p.max_sessions = None,
                    "dns" => p.dns.clear(),
                    "service-name" => p.service_name = None,
                    "ac-name" => p.ac_name = None,
                    "mtu" => p.mtu = None,
                    "zone" => p.zone = None,
                    other => bail!("services pppoe-server has no field {other:?}"),
                }
            }
            ["services", "dhcp-relay"] => self.draft.dhcp_relay = DhcpRelayDraft::default(),
            ["services", "dhcp-relay", field] => {
                let r = &mut self.draft.dhcp_relay;
                match *field {
                    "interface" => r.interface.clear(),
                    "server" => r.server.clear(),
                    "server6" => r.server6.clear(),
                    other => bail!("services dhcp-relay has no field {other:?}"),
                }
            }

            // services reverse-proxy <name> (roadmap C22): the whole frontend, one
            // backend, or a reset field.
            ["services", "reverse-proxy", name] => {
                if self.draft.reverse_proxy.remove(*name).is_none() {
                    bail!("no reverse-proxy frontend {name:?}");
                }
            }
            ["services", "reverse-proxy", name, "backends", v] => {
                let rp = self.reverse_proxy(name)?;
                if !remove_item(&mut rp.backends, v) {
                    bail!("reverse-proxy {name:?} has no backend {v:?}");
                }
            }
            ["services", "reverse-proxy", name, field] => {
                let rp = self.reverse_proxy(name)?;
                match *field {
                    "mode" => rp.mode = None,
                    "port" => rp.port = None,
                    "certificate" => rp.certificate = None,
                    "backends" => rp.backends.clear(),
                    "disabled" => rp.disabled = None,
                    other => bail!("services reverse-proxy has no field {other:?}"),
                }
            }

            // services broadcast-relay <name> (roadmap C18).
            ["services", "broadcast-relay", name] => {
                if self.draft.broadcast_relay.remove(*name).is_none() {
                    bail!("no broadcast-relay {name:?}");
                }
            }
            ["services", "broadcast-relay", name, "interface", v] => {
                let r = self.broadcast_relay(name)?;
                if !remove_item(&mut r.interfaces, v) {
                    bail!("broadcast-relay {name:?} does not relay on {v:?}");
                }
            }
            ["services", "broadcast-relay", name, field] => {
                let r = self.broadcast_relay(name)?;
                match *field {
                    "port" => r.port = None,
                    "interface" => r.interfaces.clear(),
                    "disabled" => r.disabled = None,
                    "description" => r.description = None,
                    other => bail!("services broadcast-relay has no field {other:?}"),
                }
            }

            // protocols: dynamic routing (Wren).
            // Bare `delete protocols` clears the ENTIRE routing subtree, not just
            // the router-id — otherwise a configured ospf/bgp/… silently survives.
            ["protocols"] => {
                self.draft.router_id = None;
                self.draft.statics.clear();
                self.draft.ospf = OspfDraft::default();
                self.draft.ospf3 = OspfDraft::default();
                self.draft.rip = RipDraft::default();
                self.draft.ripng = RipDraft::default();
                self.draft.babel = RipDraft::default();
                self.draft.isis = IsisDraft::default();
                self.draft.spb = crate::config::Spb::default();
                self.draft.bgp = BgpDraft::default();
                self.draft.vrrp.clear();
                self.draft.vrfs.clear();
                self.draft.bfd = BfdDraft::default();
                self.draft.multicast = MulticastDraft::default();
                self.draft.import.clear();
                self.draft.export = ExportDraft::default();
            }
            ["protocols", "router-id"] => self.draft.router_id = None,
            ["protocols", "spb", rest @ ..] => crate::spb_cli::delete(&mut self.draft.spb, rest)?,
            // One attribute of a static route, rather than the whole route.
            // Without these, changing a next-hop meant deleting the route and
            // typing it again.
            ["protocols", "static", prefix, field] => {
                let Some(r) = self
                    .draft
                    .statics
                    .iter_mut()
                    .find(|(p, _)| p == prefix)
                    .map(|(_, r)| r)
                else {
                    bail!("no static route {prefix:?}");
                };
                match *field {
                    "via" => r.via = None,
                    "dev" => r.dev = None,
                    "metric" => r.metric = None,
                    "distance" => r.distance = None,
                    "blackhole" => r.blackhole = false,
                    "vrf" => r.vrf = None,
                    other => bail!("static route has no field {other:?}"),
                }
            }
            ["protocols", "static", prefix] => {
                let before = self.draft.statics.len();
                self.draft.statics.retain(|(p, _)| p != prefix);
                if self.draft.statics.len() == before {
                    bail!("no static route {prefix:?}");
                }
            }
            ["protocols", "bgp"] => self.draft.bgp = BgpDraft::default(),
            ["protocols", "bgp", "neighbor", addr] => {
                let before = self.draft.bgp.neighbors.len();
                self.draft.bgp.neighbors.retain(|(a, _)| a != addr);
                if self.draft.bgp.neighbors.len() == before {
                    bail!("no bgp neighbor {addr:?}");
                }
            }
            ["protocols", "bgp", "neighbor", addr, field] => {
                match self.draft.bgp.neighbors.iter_mut().find(|(a, _)| a == addr) {
                    Some((_, n)) => Self::del_neighbor_field(n, field)?,
                    None => bail!("no bgp neighbor {addr:?}"),
                }
            }
            ["protocols", "bgp", "aggregate", prefix] => {
                let before = self.draft.bgp.aggregate.len();
                self.draft.bgp.aggregate.retain(|(p, _)| p != prefix);
                if self.draft.bgp.aggregate.len() == before {
                    bail!("no bgp aggregate {prefix:?}");
                }
            }
            ["protocols", "bgp", "aggregate", prefix, "summary-only"] => {
                *self.draft.bgp_aggregate_mut(prefix) = false;
            }
            ["protocols", "bgp", "roa", prefix] => {
                let before = self.draft.bgp.roa.len();
                self.draft.bgp.roa.retain(|(p, _)| p != prefix);
                if self.draft.bgp.roa.len() == before {
                    bail!("no bgp roa {prefix:?}");
                }
            }
            ["protocols", "bgp", "roa", prefix, field] => {
                match self.draft.bgp.roa.iter_mut().find(|(p, _)| p == prefix) {
                    Some((_, r)) => match *field {
                        "origin-as" => r.origin_as = None,
                        "max-length" => r.max_length = None,
                        other => bail!("bgp roa has no field {other:?}"),
                    },
                    None => bail!("no bgp roa {prefix:?}"),
                }
            }
            ["protocols", "bgp", "confederation"] => {
                self.draft.bgp.confederation_id = None;
                self.draft.bgp.confederation_members.clear();
            }
            ["protocols", "bgp", "confederation", field] => {
                let b = &mut self.draft.bgp;
                match *field {
                    "id" => b.confederation_id = None,
                    "member" => b.confederation_members.clear(),
                    other => bail!("bgp confederation has no field {other:?}"),
                }
            }
            ["protocols", "bgp", "rpki"] => {
                self.draft.bgp.rpki_reject_invalid = false;
                self.draft.bgp.rtr = RtrDraft::default();
            }
            ["protocols", "bgp", "rpki", field] => {
                let b = &mut self.draft.bgp;
                match *field {
                    "reject-invalid" => b.rpki_reject_invalid = false,
                    "rtr" => b.rtr.server = None,
                    "rtr-refresh" => b.rtr.refresh = None,
                    other => bail!("bgp rpki has no field {other:?}"),
                }
            }
            ["protocols", "bgp", field] => {
                let b = &mut self.draft.bgp;
                match *field {
                    "local-as" => b.local_as = None,
                    "router-id" => b.router_id = None,
                    "hold-time" => b.hold_time = None,
                    "flowspec-enforce" => b.flowspec_enforce = None,
                    "flowspec-min-prefix" => b.flowspec_min_prefix = None,
                    "cluster-id" => b.cluster_id = None,
                    "multipath" => b.multipath = None,
                    "network" => b.network.clear(),
                    "redistribute" => b.redistribute.clear(),
                    "community" => b.community.clear(),
                    "large-community" => b.large_community.clear(),
                    "ext-community" => b.ext_community.clear(),
                    "ebgp-require-policy" => b.ebgp_require_policy = false,
                    "fast-external-failover" => b.fast_external_failover = None,
                    "vrf" => b.vrf = None,
                    other => bail!("bgp has no field {other:?}"),
                }
            }
            // Routing policy (VyOS `[policy]`): prefix-lists + route-maps.
            ["policy"] => {
                self.draft.prefix_lists.clear();
                self.draft.filters.clear();
            }
            // Policy-based routing: a whole rule, or one of its fields.
            ["policy", "route", name] => {
                let before = self.draft.policy_routes.len();
                self.draft.policy_routes.retain(|(n, _)| n != name);
                if self.draft.policy_routes.len() == before {
                    bail!("no policy route {name:?}");
                }
            }
            ["policy", "route", name, field] => {
                let Some((_, r)) = self.draft.policy_routes.iter_mut().find(|(n, _)| n == name)
                else {
                    bail!("no policy route {name:?}");
                };
                match *field {
                    "source" => r.source = None,
                    "destination" => r.destination = None,
                    "interface" => r.interface = None,
                    "proto" => r.proto = None,
                    "source-port" => r.source_port = None,
                    "destination-port" => r.destination_port = None,
                    "priority" => r.priority = None,
                    "disabled" => r.disabled = false,
                    "table" => bail!(
                        "policy route {name} table is what the rule is for; \
                         `delete policy route {name}` removes the rule"
                    ),
                    other => bail!("policy route has no field {other:?}"),
                }
            }
            ["policy", "prefix-list", name] => {
                let before = self.draft.prefix_lists.len();
                self.draft.prefix_lists.retain(|(n, _)| n != name);
                if self.draft.prefix_lists.len() == before {
                    bail!("no prefix-list {name:?}");
                }
            }
            ["policy", "prefix-list", name, "rule", n] => {
                let seq = parse_seq(n)?;
                let pl = self.prefix_list_draft_mut(name)?;
                let before = pl.entries.len();
                pl.entries.retain(|(i, _)| *i != seq);
                if pl.entries.len() == before {
                    bail!("no rule {seq} in prefix-list {name:?}");
                }
            }
            ["policy", "prefix-list", name, "rule", n, field] => {
                let seq = parse_seq(n)?;
                let e = self.prefix_list_entry_mut(name, seq)?;
                match *field {
                    "prefix" => e.prefix = None,
                    "ge" => e.ge = None,
                    "le" => e.le = None,
                    other => bail!("prefix-list rule has no field {other:?}"),
                }
            }
            ["policy", "route-map", name] => {
                let before = self.draft.filters.len();
                self.draft.filters.retain(|(n, _)| n != name);
                if self.draft.filters.len() == before {
                    bail!("no route-map {name:?}");
                }
            }
            ["policy", "route-map", name, "default"] => {
                match self.draft.filters.iter_mut().find(|(n, _)| n == name) {
                    Some((_, f)) => f.default = None,
                    None => bail!("no route-map {name:?}"),
                }
            }
            ["policy", "route-map", name, "rule", n] => {
                let seq = parse_seq(n)?;
                match self.draft.filters.iter_mut().find(|(fn_, _)| fn_ == name) {
                    Some((_, f)) => {
                        let before = f.rules.len();
                        f.rules.retain(|(i, _)| *i != seq);
                        if f.rules.len() == before {
                            bail!("no rule {seq} in route-map {name:?}");
                        }
                    }
                    None => bail!("no route-map {name:?}"),
                }
            }
            ["policy", "route-map", name, "rule", n, "action"] => {
                self.route_map_rule_mut(name, parse_seq(n)?)?.action = None;
            }
            ["policy", "route-map", name, "rule", n, "match", field] => {
                let r = self.route_map_rule_mut(name, parse_seq(n)?)?;
                Self::del_route_map_match(r, field, None)?;
            }
            ["policy", "route-map", name, "rule", n, "match", field, item] => {
                let r = self.route_map_rule_mut(name, parse_seq(n)?)?;
                Self::del_route_map_match(r, field, Some(item))?;
            }
            ["policy", "route-map", name, "rule", n, "set", field] => {
                let r = self.route_map_rule_mut(name, parse_seq(n)?)?;
                Self::del_route_map_set(r, field, None)?;
            }
            ["policy", "route-map", name, "rule", n, "set", field, item] => {
                let r = self.route_map_rule_mut(name, parse_seq(n)?)?;
                Self::del_route_map_set(r, field, Some(item))?;
            }
            // A per-interface area, back to the section default.
            [
                "protocols",
                proto @ ("ospf" | "ospf3"),
                "interface",
                name,
                "area",
            ] => {
                let ospf = self.draft.ospf_family_mut(proto);
                let own = |(n, area): &(String, Option<String>)| n == name && area.is_some();
                if !ospf.interface_areas.iter().any(own) {
                    bail!("{proto} interface {name} has no area of its own");
                }
                ospf.interface_areas.retain(|(n, _)| n != name);
                append_csv(&mut ospf.interfaces, name);
            }
            ["protocols", proto @ ("ospf" | "ospf3"), "interface", name] => {
                let ospf = self.draft.ospf_family_mut(proto);
                let before = ospf.interface_areas.len();
                ospf.interface_areas.retain(|(n, _)| n != name);
                let had_entry = ospf.interface_areas.len() != before;
                if !remove_item(&mut ospf.interfaces, name) && !had_entry {
                    bail!("{proto} does not run on {name}");
                }
            }
            // Back to the default cost; Babel stays on the interface.
            ["protocols", "babel", "interface", name, "rxcost"] => {
                let babel = &mut self.draft.babel;
                let before = babel.interface_costs.len();
                babel.interface_costs.retain(|(n, _)| n != name);
                if babel.interface_costs.len() == before {
                    bail!("babel interface {name} has no rxcost");
                }
                append_csv(&mut babel.interfaces, name);
            }
            ["protocols", "babel", "interface", name] => {
                let babel = &mut self.draft.babel;
                let before = babel.interface_costs.len();
                babel.interface_costs.retain(|(n, _)| n != name);
                let had_cost = babel.interface_costs.len() != before;
                if !remove_item(&mut babel.interfaces, name) && !had_cost {
                    bail!("babel does not run on {name}");
                }
            }
            ["protocols", "ospf"] => self.draft.ospf = OspfDraft::default(),
            ["protocols", "ospf", field] => Self::del_ospf_field(&mut self.draft.ospf, field)?,
            ["protocols", "ospf3"] => self.draft.ospf3 = OspfDraft::default(),
            ["protocols", "ospf3", field] => Self::del_ospf_field(&mut self.draft.ospf3, field)?,
            ["protocols", proto @ ("rip" | "ripng" | "babel")] => {
                *self.draft.rip_family_mut(proto) = RipDraft::default()
            }
            [
                "protocols",
                "babel",
                limit @ ("max-neighbors" | "max-routes" | "max-routes-per-neighbor"),
            ] => *self.draft.babel.limit_mut(limit) = None,
            ["protocols", proto @ ("rip" | "ripng" | "babel"), field] => {
                let d = self.draft.rip_family_mut(proto);
                match *field {
                    "interface" => {
                        d.interfaces.clear();
                        d.interface_costs.clear();
                    }
                    "redistribute" => d.redistribute.clear(),
                    "redistribute-metric" => d.redistribute_metric = None,
                    "network" => d.network.clear(),
                    "router-id" => d.router_id = None,
                    "bfd" => d.bfd = false,
                    "vrf" => d.vrf = None,
                    other => bail!("{proto} has no field {other:?}"),
                }
            }
            ["protocols", "isis"] => self.draft.isis = IsisDraft::default(),
            ["protocols", "isis", field] => {
                let i = &mut self.draft.isis;
                match *field {
                    "interface" => i.interfaces.clear(),
                    "system-id" => i.system_id = None,
                    "area" => i.area = None,
                    "level" => i.level = None,
                    "priority" => i.priority = None,
                    "metric" => i.metric = None,
                    "hello-interval" => i.hello_interval = None,
                    "network-type" => i.network_type = None,
                    "redistribute" => i.redistribute.clear(),
                    "redistribute-metric" => i.redistribute_metric = None,
                    "l2-to-l1-leaking" => i.l2_to_l1_leaking = false,
                    "bfd" => i.bfd = false,
                    "vrf" => i.vrf = None,
                    "auth-type" => i.auth_type = None,
                    "auth-key" => i.auth_key = None,
                    "auth-key-id" => i.auth_key_id = None,
                    other => bail!("isis has no field {other:?}"),
                }
            }
            ["protocols", "vrrp", name] => {
                let before = self.draft.vrrp.len();
                self.draft.vrrp.retain(|(n, _)| n != name);
                if self.draft.vrrp.len() == before {
                    bail!("no vrrp {name:?}");
                }
            }
            ["protocols", "vrrp", name, field] => {
                let d = self
                    .draft
                    .vrrp
                    .iter_mut()
                    .find(|(n, _)| n == name)
                    .map(|(_, d)| d)
                    .ok_or_else(|| anyhow::anyhow!("no vrrp {name:?}"))?;
                match *field {
                    "interface" => d.interface = None,
                    "vrid" => d.vrid = None,
                    "priority" => d.priority = None,
                    "advert-interval" => d.advert_interval = None,
                    "preempt" => d.preempt = None,
                    "prefix-length" => d.prefix_length = None,
                    "track-interface" => d.track_interfaces.clear(),
                    "priority-decrement" => d.priority_decrement = None,
                    "virtual-address" => d.virtual_address.clear(),
                    "address-interface" => d.address_interface = None,
                    other => bail!("vrrp has no field {other:?}"),
                }
            }
            // bfd global defaults.
            ["protocols", "bfd"] => self.draft.bfd = BfdDraft::default(),
            ["protocols", "bfd", "multihop", field] => {
                let m = &mut self.draft.bfd.multihop;
                match *field {
                    "min-tx" => m.min_tx = None,
                    "min-rx" => m.min_rx = None,
                    "detect-mult" => m.detect_mult = None,
                    other => bail!("protocols bfd multihop has no field {other:?}"),
                }
            }
            ["protocols", "bfd", field] => {
                let b = &mut self.draft.bfd;
                match *field {
                    "min-tx" => b.min_tx = None,
                    "min-rx" => b.min_rx = None,
                    "detect-mult" => b.detect_mult = None,
                    "auth-type" => b.auth_type = None,
                    "auth-key-id" => b.auth_key_id = None,
                    "auth-key" => b.auth_key = None,
                    "echo" => b.echo = false,
                    "echo-interval" => b.echo_interval = None,
                    "multihop" => b.multihop = BfdMultihop::default(),
                    other => bail!("protocols bfd has no field {other:?}"),
                }
            }
            ["evpn"] => self.draft.evpn = crate::config::Evpn::default(),
            ["evpn", "instance", name] => {
                let before = self.draft.evpn.instances.len();
                self.draft.evpn.instances.retain(|i| i.name != *name);
                if self.draft.evpn.instances.len() == before {
                    bail!("no evpn instance {name:?}");
                }
            }
            ["evpn", "ip-vrf", name] => {
                let before = self.draft.evpn.ip_vrfs.len();
                self.draft.evpn.ip_vrfs.retain(|v| v.name != *name);
                if self.draft.evpn.ip_vrfs.len() == before {
                    bail!("no evpn ip-vrf {name:?}");
                }
            }
            ["evpn", "instance", name, field] => {
                let Some(i) = self
                    .draft
                    .evpn
                    .instances
                    .iter_mut()
                    .find(|i| i.name == *name)
                else {
                    bail!("no evpn instance {name:?}");
                };
                match *field {
                    "vni" => i.vni = 0,
                    "evi" => i.evi = 0,
                    "rd" => i.rd = None,
                    "interface" => i.interfaces.clear(),
                    "advertise-mac" => i.advertise_mac.clear(),
                    "route-target" => {
                        i.rt_import.clear();
                        i.rt_export.clear();
                    }
                    other => bail!("evpn instance has no field {other:?}"),
                }
            }
            ["evpn", "ip-vrf", name, field] => {
                let Some(v) = self.draft.evpn.ip_vrfs.iter_mut().find(|v| v.name == *name) else {
                    bail!("no evpn ip-vrf {name:?}");
                };
                match *field {
                    "l3-vni" => v.l3_vni = 0,
                    "rd" => v.rd = None,
                    "advertise-prefix" => v.advertise_prefix.clear(),
                    "router-mac" => v.router_mac = None,
                    "route-target" => {
                        v.rt_import.clear();
                        v.rt_export.clear();
                    }
                    other => bail!("evpn ip-vrf has no field {other:?}"),
                }
            }
            ["evpn", "additional-underlay-interface", v] => {
                if !remove_item(&mut self.draft.evpn.additional_underlay_interfaces, v) {
                    bail!("evpn: no additional-underlay-interface {v:?}");
                }
            }
            ["evpn", field] => {
                let e = &mut self.draft.evpn;
                match *field {
                    "vtep-ip" => e.vtep_ip = None,
                    "underlay-interface" => e.underlay_interface = None,
                    "additional-underlay-interface" => e.additional_underlay_interfaces.clear(),
                    "encapsulation" => e.encapsulation = None,
                    "udp-port" => e.udp_port = None,
                    "mtu" => e.mtu = None,
                    "srv6-locator" => e.srv6_locator = None,
                    "srv6-source" => e.srv6_source = None,
                    "srv6-peer" => e.srv6_peers.clear(),
                    other => bail!("evpn has no field {other:?}"),
                }
            }
            // multicast.
            ["protocols", "multicast"] => self.draft.multicast = MulticastDraft::default(),
            ["protocols", "multicast", "interface", name] => {
                let before = self.draft.multicast.interfaces.len();
                self.draft.multicast.interfaces.retain(|(n, _)| n != name);
                if self.draft.multicast.interfaces.len() == before {
                    bail!("no multicast interface {name:?}");
                }
            }
            ["protocols", "multicast", "interface", name, field] => {
                match self
                    .draft
                    .multicast
                    .interfaces
                    .iter_mut()
                    .find(|(n, _)| n == name)
                {
                    Some((_, d)) => match *field {
                        "role" => d.role = None,
                        "igmp-version" => d.igmp_version = None,
                        other => bail!("multicast interface has no field {other:?}"),
                    },
                    None => bail!("no multicast interface {name:?}"),
                }
            }
            ["protocols", "multicast", "pim"] => {
                self.draft.multicast.pim = crate::config::Pim::default()
            }
            ["protocols", "multicast", "pim", "interface", v] => remove_value(
                &mut self.draft.multicast.pim.interfaces,
                v,
                "a pim interface",
            )?,
            ["protocols", "multicast", "pim", field] => {
                let p = &mut self.draft.multicast.pim;
                match *field {
                    "enabled" => p.enabled = false,
                    "rp-address" => p.rp_address = None,
                    "interface" => p.interfaces.clear(),
                    "hello-interval" => p.hello_interval = None,
                    "spt-threshold" => p.spt_threshold = None,
                    other => bail!("protocols multicast pim has no field {other:?}"),
                }
            }
            ["protocols", "multicast", field] => {
                let m = &mut self.draft.multicast;
                match *field {
                    "enabled" => m.enabled = false,
                    "igmp" => m.igmp = None,
                    "mld" => m.mld = None,
                    "igmp-version" => m.igmp_version = None,
                    "robustness" => m.robustness = None,
                    "query-interval" => m.query_interval = None,
                    "query-response-interval" => m.query_response_interval = None,
                    other => bail!("protocols multicast has no field {other:?}"),
                }
            }
            // vrf instances.
            ["protocols", "vrf", name] => {
                let before = self.draft.vrfs.len();
                self.draft.vrfs.retain(|(n, _)| n != name);
                if self.draft.vrfs.len() == before {
                    bail!("no vrf {name:?}");
                }
            }
            ["protocols", "vrf", name, field] => {
                match self.draft.vrfs.iter_mut().find(|(n, _)| n == name) {
                    Some((_, d)) => match *field {
                        "table" => d.table = None,
                        "rd" => d.rd = None,
                        "interface" => d.interfaces.clear(),
                        "import" => d.import = None,
                        "export" => d.export = None,
                        other => bail!("protocols vrf has no field {other:?}"),
                    },
                    None => bail!("no vrf {name:?}"),
                }
            }
            // global export / import redistribution filters.
            ["protocols", "export"] => self.draft.export = ExportDraft::default(),
            ["protocols", "export", proto] => {
                let e = &mut self.draft.export;
                match *proto {
                    "kernel" => e.kernel = None,
                    "bgp" => e.bgp = None,
                    "ospf" => e.ospf = None,
                    "rip" => e.rip = None,
                    "ripng" => e.ripng = None,
                    "babel" => e.babel = None,
                    "isis" => e.isis = None,
                    other => bail!("protocols export has no protocol {other:?}"),
                }
            }
            ["protocols", "import"] => self.draft.import.clear(),
            ["protocols", "import", proto] => {
                if self.draft.import.remove(*proto).is_none() {
                    bail!("no import filter for {proto:?}");
                }
            }

            // multiwan (roadmap C6). Bare `delete multiwan` clears the whole
            // group; the rest clear a single uplink, one of its fields, or the
            // health check.
            ["multiwan"] => {
                self.draft.multiwan_mode = None;
                self.draft.uplinks.clear();
            }
            ["multiwan", "policy", name] => {
                let before = self.draft.wan_policies.len();
                self.draft.wan_policies.retain(|(n, _)| n != name);
                if self.draft.wan_policies.len() == before {
                    bail!("no multiwan policy {name:?}");
                }
            }
            ["multiwan", "policy", name, "uplink", v] => {
                let Some((_, p)) = self.draft.wan_policies.iter_mut().find(|(n, _)| n == name)
                else {
                    bail!("no multiwan policy {name:?}");
                };
                let before = p.uplinks.len();
                p.uplinks.retain(|u| u != v);
                if p.uplinks.len() == before {
                    bail!("multiwan policy {name:?} does not prefer uplink {v:?}");
                }
            }
            ["multiwan", "policy", name, field] => {
                let Some((_, p)) = self.draft.wan_policies.iter_mut().find(|(n, _)| n == name)
                else {
                    bail!("no multiwan policy {name:?}");
                };
                match *field {
                    "source" => p.source = None,
                    "destination" => p.destination = None,
                    "proto" => p.proto = None,
                    "source-port" => p.source_port = None,
                    "destination-port" => p.destination_port = None,
                    "uplink" => p.uplinks.clear(),
                    "strict" => p.strict = false,
                    "disabled" => p.disabled = false,
                    other => bail!("multiwan policy has no field {other:?}"),
                }
            }
            ["multiwan", "mode"] => self.draft.multiwan_mode = None,
            ["multiwan", "uplink", iface] => {
                let before = self.draft.uplinks.len();
                self.draft.uplinks.retain(|(n, _)| n != iface);
                if self.draft.uplinks.len() == before {
                    bail!("no multiwan uplink {iface:?}");
                }
            }
            ["multiwan", "uplink", iface, "check"] => {
                let d = self.uplink(iface)?;
                d.targets.clear();
                d.interval = None;
                d.timeout = None;
                d.fail = None;
                d.rise = None;
                d.latency = None;
                d.jitter = None;
                d.loss = None;
                d.probes = None;
            }
            ["multiwan", "uplink", iface, "check", "target", v] => {
                let d = self.uplink(iface)?;
                let before = d.targets.len();
                d.targets.retain(|t| t != v);
                if d.targets.len() == before {
                    bail!("{v:?} is not a health-check target of uplink {iface:?}");
                }
            }
            ["multiwan", "uplink", iface, "check", field] => {
                let d = self.uplink(iface)?;
                match *field {
                    "target" => d.targets.clear(),
                    "interval" => d.interval = None,
                    "timeout" => d.timeout = None,
                    "fail" => d.fail = None,
                    "rise" => d.rise = None,
                    "latency" => d.latency = None,
                    "jitter" => d.jitter = None,
                    "loss" => d.loss = None,
                    "probes" => d.probes = None,
                    other => bail!("multiwan health-check has no field {other:?}"),
                }
            }
            ["multiwan", "uplink", iface, field] => {
                let d = self.uplink(iface)?;
                match *field {
                    "priority" => d.priority = None,
                    "weight" => d.weight = None,
                    "table" => d.table = None,
                    "gateway" => d.gateway = None,
                    other => bail!("multiwan uplink has no field {other:?}"),
                }
            }

            // vpn ipsec (roadmap C2). Bare `delete vpn` clears every VPN tunnel
            // (ipsec + wireguard); the rest clear one connection or one of its
            // optional fields (the required endpoints/subnets/psk can only be
            // replaced, not cleared — delete the whole connection to remove them).
            ["vpn"] => {
                self.draft.ipsec.clear();
                self.draft.wireguard.clear();
            }
            ["vpn", "ipsec"] => self.draft.ipsec.clear(),
            ["vpn", "ipsec", name] => {
                let before = self.draft.ipsec.len();
                self.draft.ipsec.retain(|(n, _)| n != name);
                if self.draft.ipsec.len() == before {
                    bail!("no vpn ipsec connection {name:?}");
                }
            }
            ["vpn", "ipsec", name, field] => {
                let d = self.ipsec(name)?;
                match *field {
                    "ike-version" => d.ike_version = None,
                    "ike-proposal" => d.ike_proposal = None,
                    "esp-proposal" => d.esp_proposal = None,
                    "local-id" => d.local_id = None,
                    "remote-id" => d.remote_id = None,
                    "start-action" => d.start_action = None,
                    // Unbinding turns a route-based tunnel back into a
                    // policy-based one, which then needs its selectors — commit
                    // says so rather than this deletion refusing.
                    "vti" => d.vti = None,
                    "local-subnet" => d.local_subnet = None,
                    "remote-subnet" => d.remote_subnet = None,
                    "local" | "remote" | "psk" => bail!(
                        "vpn ipsec {name:?}: {field} is required — delete the whole connection \
                         (`delete vpn ipsec {name}`) to remove it"
                    ),
                    other => bail!("vpn ipsec connection has no field {other:?}"),
                }
            }

            // vpn wireguard (roadmap C1). `delete vpn wireguard` clears every
            // tunnel; `... <name>` one tunnel; `... <name> listen-port` an optional
            // field; `... <name> peer <pk>` one peer, or `... peer <pk> <field>` one
            // of its optional fields (private-key can only be replaced).
            ["vpn", "wireguard"] => self.draft.wireguard.clear(),
            ["vpn", "wireguard", name] => {
                let before = self.draft.wireguard.len();
                self.draft.wireguard.retain(|(n, _)| n != name);
                if self.draft.wireguard.len() == before {
                    bail!("no vpn wireguard tunnel {name:?}");
                }
            }
            ["vpn", "wireguard", name, "listen-port"] => {
                self.wireguard(name)?.listen_port = None;
            }
            ["vpn", "wireguard", name, "peer", pk] => {
                let t = self.wireguard(name)?;
                let before = t.peers.len();
                t.peers.retain(|(k, _)| k != pk);
                if t.peers.len() == before {
                    bail!("vpn wireguard {name:?} has no peer {pk:?}");
                }
            }
            ["vpn", "wireguard", name, "peer", pk, field] => {
                let t = self.wireguard(name)?;
                let Some(idx) = t.peers.iter().position(|(k, _)| k == pk) else {
                    bail!("vpn wireguard {name:?} has no peer {pk:?}");
                };
                let p = &mut t.peers[idx].1;
                match *field {
                    "allowed-ips" => p.allowed_ips.clear(),
                    "endpoint" => p.endpoint = None,
                    "keepalive" => p.persistent_keepalive = None,
                    "preshared-key" => p.preshared_key = None,
                    other => bail!("wireguard peer has no field {other:?}"),
                }
            }
            ["vpn", "wireguard", name, "private-key"] => bail!(
                "vpn wireguard {name:?}: private-key is required — delete the whole tunnel \
                 (`delete vpn wireguard {name}`) to remove it"
            ),

            // vpn openconnect (roadmap C17). Bare `delete vpn openconnect` removes
            // the whole server; a per-item `... dns <ip>` / `... routes <cidr>`
            // drops one entry; `... user <name>` one credential; any other
            // `... <field>` resets an optional field or clears a list. The
            // required `certificate`/`pool` can only be replaced — delete the
            // whole server to remove them.
            ["vpn", "openconnect"] => self.draft.openconnect = None,
            ["vpn", "openconnect", "dns", v] => {
                let oc = self.openconnect()?;
                if !remove_item(&mut oc.dns, v) {
                    bail!("vpn openconnect has no dns {v:?}");
                }
            }
            ["vpn", "openconnect", "routes", v] => {
                let oc = self.openconnect()?;
                if !remove_item(&mut oc.routes, v) {
                    bail!("vpn openconnect has no route {v:?}");
                }
            }
            ["vpn", "openconnect", "user", name, "password"] => bail!(
                "an OpenConnect account is its password; \
                 `delete vpn openconnect user {name}` removes the account"
            ),
            ["vpn", "openconnect", "user", name] => {
                let oc = self.openconnect()?;
                if oc.users.remove(*name).is_none() {
                    bail!("vpn openconnect has no user {name:?}");
                }
            }
            ["vpn", "openconnect", field] => {
                let oc = self.openconnect()?;
                match *field {
                    "port" => oc.port = None,
                    "dns" => oc.dns.clear(),
                    "routes" => oc.routes.clear(),
                    "default-route" => oc.default_route = false,
                    "zone" => oc.zone = None,
                    "disabled" => oc.disabled = false,
                    "certificate" | "pool" => bail!(
                        "vpn openconnect: {field} is required — delete the whole server \
                         (`delete vpn openconnect`) to remove it"
                    ),
                    other => bail!("vpn openconnect has no field {other:?}"),
                }
            }

            // pki (roadmap C19). Bare `delete pki` clears the whole tree; the rest
            // clear one CA / cert / the ACME account or one of their optional
            // fields (the required common-name / ca can only be replaced — delete
            // the whole object to remove them).
            ["pki"] => {
                self.draft.pki_cas.clear();
                self.draft.pki_certs.clear();
                self.draft.acme = None;
            }
            ["pki", "ca"] => self.draft.pki_cas.clear(),
            ["pki", "ca", name] => {
                let before = self.draft.pki_cas.len();
                self.draft.pki_cas.retain(|(n, _)| n != name);
                if self.draft.pki_cas.len() == before {
                    bail!("no pki ca {name:?}");
                }
            }
            ["pki", "ca", name, field] => {
                let d = self.pki_ca(name)?;
                match *field {
                    "organization" => d.organization = None,
                    "key-type" => d.key_type = None,
                    "validity-days" => d.validity_days = None,
                    "common-name" => bail!(
                        "pki ca {name:?}: common-name is required — delete the whole CA \
                         (`delete pki ca {name}`) to remove it"
                    ),
                    other => bail!("pki ca has no field {other:?}"),
                }
            }
            ["pki", "certificate"] => self.draft.pki_certs.clear(),
            ["pki", "certificate", name] => {
                let before = self.draft.pki_certs.len();
                self.draft.pki_certs.retain(|(n, _)| n != name);
                if self.draft.pki_certs.len() == before {
                    bail!("no pki certificate {name:?}");
                }
            }
            ["pki", "certificate", name, "subject-alt-name", v] => {
                let d = self.pki_cert(name)?;
                let before = d.subject_alt_names.len();
                d.subject_alt_names.retain(|s| s != v);
                if d.subject_alt_names.len() == before {
                    bail!("pki certificate {name:?}: no subject-alt-name {v:?}");
                }
            }
            ["pki", "certificate", name, field] => {
                let d = self.pki_cert(name)?;
                match *field {
                    "subject-alt-name" => d.subject_alt_names.clear(),
                    "key-type" => d.key_type = None,
                    "usage" => d.usage = None,
                    "validity-days" => d.validity_days = None,
                    "ca" | "common-name" => bail!(
                        "pki certificate {name:?}: {field} is required — delete the whole \
                         certificate (`delete pki certificate {name}`) to remove it"
                    ),
                    other => bail!("pki certificate has no field {other:?}"),
                }
            }
            ["pki", "acme"] => self.draft.acme = None,
            ["pki", "acme", field] => {
                let Some(d) = self.draft.acme.as_mut() else {
                    bail!("no pki acme account configured");
                };
                match *field {
                    "directory-url" => d.directory_url = None,
                    "challenge" => d.challenge = None,
                    "agree-tos" => d.agree_tos = None,
                    "email" => bail!(
                        "pki acme: email is required — delete the whole account \
                         (`delete pki acme`) to remove it"
                    ),
                    other => bail!("pki acme has no field {other:?}"),
                }
            }

            // update (roadmap C13). Bare `delete update` removes the whole
            // section; `... url` / `... public-key` clears one field of the
            // unnamed default channel (both are required together, so a lone
            // remaining field fails commit — clear the block to fully remove
            // it). `delete update channel` clears the SELECTION; `delete update
            // channel <name>` removes that channel — deliberately without
            // touching the selection, so deleting the active channel is caught
            // by commit ("selected but not defined") rather than silently
            // re-pointing updates somewhere nobody chose.
            ["fleet"] => self.draft.fleet = None,
            ["fleet", field] => {
                if let Some(fleet) = &mut self.draft.fleet {
                    match *field {
                        "controller-url" => fleet.controller_url.clear(),
                        "node-id" => fleet.node_id.clear(),
                        "enrollment-token" => fleet.enrollment_token.clear(),
                        "ca-certificate" => fleet.ca_certificate.clear(),
                        "client-certificate" => fleet.client_certificate.clear(),
                        "client-key" => fleet.client_key.clear(),
                        "signing-key" => fleet.signing_key.clear(),
                        "poll-interval" => fleet.poll_interval = None,
                        "flow-telemetry" => fleet.flow_telemetry = false,
                        _ => bail!("unknown fleet field {field}"),
                    }
                }
            }
            ["fabric"] => self.draft.fabric = None,
            ["fabric", "controller", v] => {
                let removed = self
                    .draft
                    .fabric
                    .as_mut()
                    .is_some_and(|f| remove_item(&mut f.controller, v));
                if !removed {
                    bail!("fabric controller {v:?} is not configured");
                }
            }
            ["fabric", field] => {
                if let Some(fabric) = &mut self.draft.fabric {
                    match *field {
                        "controller" => fabric.controller.clear(),
                        "host-id" => fabric.host_id.clear(),
                        "ca-certificate" => fabric.ca_certificate.clear(),
                        "client-certificate" => fabric.client_certificate.clear(),
                        "client-key" => fabric.client_key.clear(),
                        "server-name" => fabric.server_name = None,
                        "reassert-interval" => fabric.reassert_interval = None,
                        _ => bail!("unknown fabric field {field}"),
                    }
                }
            }
            ["update"] => self.draft.update = None,
            ["update", "channel"] => {
                let Some(d) = self.draft.update.as_mut() else {
                    bail!("no update channel configured");
                };
                if d.channel.take().is_none() {
                    bail!("no update channel selected");
                }
            }
            ["update", "channel", name] => {
                let Some(d) = self.draft.update.as_mut() else {
                    bail!("no update channel configured");
                };
                let before = d.channels.len();
                d.channels.retain(|c| c.name != *name);
                if d.channels.len() == before {
                    bail!("no update channel {name:?}");
                }
            }
            ["update", "channel", name, field] => {
                let Some(d) = self.draft.update.as_mut() else {
                    bail!("no update channel configured");
                };
                let Some(c) = d.channels.iter_mut().find(|c| c.name == *name) else {
                    bail!("no update channel {name:?}");
                };
                match *field {
                    "url" => c.url = None,
                    "public-key" => c.public_key = None,
                    "subscription-key" => c.subscription_key = None,
                    other => bail!("update channel has no field {other:?}"),
                }
            }
            ["update", field] => {
                let Some(d) = self.draft.update.as_mut() else {
                    bail!("no update channel configured");
                };
                match *field {
                    "url" => d.url = None,
                    "public-key" => d.public_key = None,
                    other => bail!("update has no field {other:?}"),
                }
            }
            _ => match cli_spelling_hint("delete", args) {
                Some(hint) => bail!("{hint}"),
                None => bail!("unknown delete path"),
            },
        }
        self.dirty = true;
        Ok(())
    }

    fn iface(&mut self, name: &str) -> Result<&mut IfaceDraft> {
        self.draft
            .interfaces
            .iter_mut()
            .find(|(n, _)| n == name)
            .map(|(_, d)| d)
            .ok_or_else(|| anyhow::anyhow!("no interface {name:?}"))
    }

    fn rule(&mut self, name: &str) -> Result<&mut RuleDraft> {
        self.draft
            .rules
            .iter_mut()
            .find(|(n, _)| n == name)
            .map(|(_, d)| d)
            .ok_or_else(|| anyhow::anyhow!("no rule {name:?}"))
    }

    fn nat_source(&mut self, name: &str) -> Result<&mut NatSrcDraft> {
        self.draft
            .nat_source
            .iter_mut()
            .find(|(n, _)| n == name)
            .map(|(_, d)| d)
            .ok_or_else(|| anyhow::anyhow!("no nat source {name:?}"))
    }

    fn broadcast_relay(&mut self, name: &str) -> Result<&mut BroadcastRelayDraft> {
        self.draft
            .broadcast_relay
            .get_mut(name)
            .ok_or_else(|| anyhow::anyhow!("no broadcast-relay {name:?}"))
    }

    fn reverse_proxy(&mut self, name: &str) -> Result<&mut ReverseProxyDraft> {
        self.draft
            .reverse_proxy
            .get_mut(name)
            .ok_or_else(|| anyhow::anyhow!("no reverse-proxy frontend {name:?}"))
    }

    fn nat_destination(&mut self, name: &str) -> Result<&mut NatDstDraft> {
        self.draft
            .nat_destination
            .iter_mut()
            .find(|(n, _)| n == name)
            .map(|(_, d)| d)
            .ok_or_else(|| anyhow::anyhow!("no nat destination {name:?}"))
    }

    fn load_balancer(&mut self, name: &str) -> Result<&mut LbDraft> {
        self.draft
            .load_balancers
            .iter_mut()
            .find(|(n, _)| n == name)
            .map(|(_, l)| l)
            .ok_or_else(|| anyhow::anyhow!("no load-balancer {name:?}"))
    }

    fn syslog_target(&mut self, host: &str) -> Result<&mut SyslogTargetDraft> {
        self.draft
            .syslog
            .iter_mut()
            .find(|(h, _)| h == host)
            .map(|(_, t)| t)
            .ok_or_else(|| anyhow::anyhow!("no syslog target {host:?}"))
    }

    fn uplink(&mut self, iface: &str) -> Result<&mut UplinkDraft> {
        self.draft
            .uplinks
            .iter_mut()
            .find(|(n, _)| n == iface)
            .map(|(_, d)| d)
            .ok_or_else(|| anyhow::anyhow!("no multiwan uplink {iface:?}"))
    }

    fn ipsec(&mut self, name: &str) -> Result<&mut IpsecDraft> {
        self.draft
            .ipsec
            .iter_mut()
            .find(|(n, _)| n == name)
            .map(|(_, d)| d)
            .ok_or_else(|| anyhow::anyhow!("no vpn ipsec connection {name:?}"))
    }

    fn wireguard(&mut self, name: &str) -> Result<&mut WgTunnelDraft> {
        self.draft
            .wireguard
            .iter_mut()
            .find(|(n, _)| n == name)
            .map(|(_, d)| d)
            .ok_or_else(|| anyhow::anyhow!("no vpn wireguard tunnel {name:?}"))
    }

    fn openconnect(&mut self) -> Result<&mut OpenConnectDraft> {
        self.draft
            .openconnect
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("no vpn openconnect server"))
    }

    fn pki_ca(&mut self, name: &str) -> Result<&mut PkiCaDraft> {
        self.draft
            .pki_cas
            .iter_mut()
            .find(|(n, _)| n == name)
            .map(|(_, d)| d)
            .ok_or_else(|| anyhow::anyhow!("no pki ca {name:?}"))
    }

    fn pki_cert(&mut self, name: &str) -> Result<&mut PkiCertDraft> {
        self.draft
            .pki_certs
            .iter_mut()
            .find(|(n, _)| n == name)
            .map(|(_, d)| d)
            .ok_or_else(|| anyhow::anyhow!("no pki certificate {name:?}"))
    }

    /// Render the candidate in a readable, hierarchical (JunOS-curly) form.
    pub fn show(&self) -> String {
        render_draft(&self.draft, false)
    }

    /// Render the candidate scoped to one top-level section — the VyOS
    /// `show <path>` view. Unknown sections yield an error line.
    #[cfg(test)]
    pub fn show_only(&self, section: &str) -> String {
        self.show_checked(section)
            .unwrap_or_else(|error| format!("error: {error}\n"))
    }

    /// Interactive/batch commands must propagate a rejected section, not print
    /// an error as a successful command. The string view remains for inventory.
    pub fn show_checked(&self, section: &str) -> Result<String> {
        match section {
            // Every section the tree can configure. `load-balancer` and `evpn`
            // were missing here while being settable, committable and
            // renderable — `show load-balancer` answered "unknown section",
            // which reads like the feature does not exist.
            "system" | "interface" | "interfaces" | "firewall" | "nat" | "protocols" | "policy"
            | "services" | "multiwan" | "vpn" | "pki" | "update" | "load-balancer" | "evpn"
            | "fleet" | "fabric" => {
                let out = render_draft_only(&self.draft, false, Some(section));
                if out.is_empty() {
                    Ok(format!("(no {section} configuration)\n"))
                } else {
                    Ok(out)
                }
            }
            other => bail!(
                "unknown section {other:?} (system | interfaces | firewall | nat | \
                 load-balancer | protocols | policy | services | multiwan | vpn | pki | evpn | \
                 fabric | update | fleet). Use `show` for the candidate or `run show config` for operational configuration"
            ),
        }
    }

    /// `compare` — a VyOS-style line diff of the candidate against the
    /// **saved** config on disk (the last `save`d state). Empty when nothing
    /// changed. System-provided but unconfigured interfaces (no role/address)
    /// are excluded so they don't show up as spurious additions.
    /// Compare the candidate against what the box is *running*, rather than
    /// against the saved file.
    ///
    /// The two differ whenever somebody has committed without saving — which is
    /// the normal way to try something out, and therefore the normal way for
    /// two sessions to end up looking at different boxes.
    pub fn compare_running(&self) -> Result<String> {
        let Some(running) = self.current_snapshot()? else {
            bail!(
                "nothing has been committed on this box since it booted, so there is \
                 no running configuration to compare against — `compare` uses the \
                 saved one"
            );
        };
        let baseline = Draft::from_appliance(&Appliance::from_toml(&running)?);
        let old = render_draft(&baseline, true);
        let new = render_draft(&self.draft, true);
        if old == new {
            return Ok(String::new());
        }
        Ok(crate::diff::unified(&old, &new))
    }

    /// Whether committing the candidate would restart the routing daemon
    /// rather than reload it ([`crate::wren::restart_warning`]), against what
    /// is running (or, before the first commit since boot, what was saved).
    /// `None` when the candidate does not materialize yet — `commit` says why.
    pub(crate) fn routing_restart_warning(&self) -> Option<String> {
        let candidate = self.materialize().ok()?;
        let running = match self.current_snapshot().ok()? {
            Some(text) => Appliance::from_toml(&text).ok()?,
            None => Self::read_saved_at(&self.path).ok()??,
        };
        crate::wren::restart_warning(&running, &candidate)
    }

    pub fn compare(&self) -> Result<String> {
        let baseline = if matches!(self.admission_baseline, AdmissionBaseline::Live) {
            Self::read_saved_at(&self.path)?
                .map(|appliance| Draft::from_appliance(&appliance))
                .unwrap_or_default()
        } else if self.path.exists() {
            Draft::from_appliance(&Appliance::load_lenient(&self.path)?)
        } else {
            Draft::default()
        };
        let old = render_draft(&baseline, true);
        let new = render_draft(&self.draft, true);
        if old == new {
            return Ok(String::new()); // unchanged — `unified` would echo context
        }
        Ok(crate::diff::unified(&old, &new))
    }

    /// `compare <N>` — diff the candidate against archived revision `N`
    /// (0 = newest). The config-history counterpart to plain `compare` (roadmap
    /// C21: "archive/history with diff").
    pub fn compare_revision(&self, n: usize) -> Result<String> {
        let rev = self.revision_draft(n)?;
        let old = render_draft(&rev, true);
        let new = render_draft(&self.draft, true);
        Ok(diff_or_empty(&old, &new))
    }

    /// `compare <N> <M>` — diff archived revision `N` against revision `M`.
    pub fn compare_revisions(&self, n: usize, m: usize) -> Result<String> {
        let old = render_draft(&self.revision_draft(n)?, true);
        let new = render_draft(&self.revision_draft(m)?, true);
        Ok(diff_or_empty(&old, &new))
    }

    /// Load archived revision `n` as a draft (for `compare`).
    fn revision_draft(&self, n: usize) -> Result<Draft> {
        let toml = crate::archive::read_revision(&self.path, n)?;
        Ok(Draft::from_appliance(&Appliance::from_toml(&toml)?))
    }

    /// Build a validated [`Appliance`] from the candidate, reporting any
    /// required field that hasn't been set.
    fn materialize(&self) -> Result<Appliance> {
        let hostname = self
            .draft
            .hostname
            .clone()
            .ok_or_else(|| anyhow::anyhow!("system hostname is not set"))?;
        // Interfaces may be unassigned (a NIC the system provides that the
        // operator hasn't given a zone/address yet) — they stay in the config but
        // aren't firewalled, so role/address are optional here.
        let interfaces: Vec<Interface> = self
            .draft
            .interfaces
            .iter()
            .map(|(name, d)| Interface {
                hw_id: d.hw_id.clone(),
                offload: d.offload.clone(),
                name: name.clone(),
                description: d.description.clone(),
                disabled: d.disabled.unwrap_or(false),
                zone: d.zone.clone(),
                address: d.address.clone(),
                address6: d.address6.clone(),
                bind_mac: d.bind_mac.clone(),
                bind_addresses: d.bind_addresses.clone(),
                ingress_limit: d.ingress_limit,
                pd_from: d.pd_from.clone(),
                pd_subnet: d.pd_subnet,
                parent: d.parent.clone(),
                vlan: d.vlan,
                vlan_protocol: d.vlan_protocol.clone(),
                macvlan_mode: d.macvlan_mode.clone(),
                macsec_key: d.macsec_key.clone(),
                macsec_peer: d.macsec_peer.clone(),
                dhcp_server: d.dhcp_server.as_ref().map(|s| DhcpServer {
                    pool_offset: s.pool_offset,
                    pool_size: s.pool_size,
                    dns: s.dns.clone(),
                    lease_time: s.lease_time,
                    default_router: s.default_router.clone(),
                    domain: s.domain.clone(),
                    // A reservation missing its mac/ip becomes empty strings that
                    // `validate` rejects with a clear error (mirrors pppoe above).
                    static_mappings: s
                        .static_mappings
                        .iter()
                        .map(|(lname, l)| DhcpStaticLease {
                            name: lname.clone(),
                            mac: l.mac.clone().unwrap_or_default(),
                            ip: l.ip.clone().unwrap_or_default(),
                        })
                        .collect(),
                }),
                router_advert: d.router_advert.as_ref().map(|r| RouterAdvert {
                    prefixes: r.prefixes.clone(),
                    dns: r.dns.clone(),
                    managed: r.managed,
                    other_config: r.other_config,
                    router_lifetime: r.router_lifetime,
                    dhcp6_pool: r.dhcp6_pool.clone(),
                }),
                if_type: d.if_type,
                members: d.members.clone(),
                bond_mode: d.bond_mode.clone(),
                vlan_aware: d.vlan_aware,
                vlan_tagged: d.vlan_tagged.clone(),
                vlan_untagged: d.vlan_untagged,
                mtu: d.mtu,
                mss: d.mss.clone(),
                mac: d.mac.clone(),
                vti_key: d.vti_key,
                wwan: d.wwan.as_ref().map(|w| Wwan {
                    apn: w.apn.clone().unwrap_or_default(),
                    username: w.username.clone(),
                    password: w.password.clone(),
                    pin: w.pin.clone(),
                    ip_type: w.ip_type.clone(),
                }),
                wireless: d.wireless.as_ref().map(|w| Wireless {
                    mode: w.mode.clone().unwrap_or_default(),
                    ssid: w.ssid.clone().unwrap_or_default(),
                    country: w.country.clone(),
                    channel: w.channel,
                    band: w.band.clone(),
                    hide_ssid: w.hide_ssid,
                    isolate_stations: w.isolate_stations,
                    max_stations: w.max_stations,
                    wpa: w.wpa_passphrase.as_ref().map(|p| WirelessWpa {
                        mode: w.wpa_mode.clone(),
                        passphrase: p.clone(),
                    }),
                }),
                ethernet: d.ethernet.clone(),
                bridge: d.bridge.clone(),
                bridge_port: d.bridge_port.clone(),
                bond: d.bond.clone(),
                mirror_ingress: d.mirror_ingress.clone(),
                mirror_egress: d.mirror_egress.clone(),
                ip: d.ip.clone(),
                ipv6: d.ipv6.clone(),
                dhcp: d.dhcp.clone(),
                dhcpv6: d.dhcpv6.clone(),
                local: d.local.clone(),
                remote: d.remote.clone(),
                tunnel_key: d.tunnel_key,
                ttl: d.ttl,
                qos: d.qos.as_ref().map(|q| Qos {
                    // No discipline named is cake, as in the saved config.
                    discipline: q.discipline.unwrap_or_default(),
                    bandwidth: q.bandwidth.clone(),
                    rtt: q.rtt.clone(),
                    nat: q.nat,
                    ack_filter: q.ack_filter,
                    diffserv: q.diffserv.clone(),
                    target: q.target.clone(),
                    interval: q.interval.clone(),
                    limit: q.limit,
                }),
                // Missing username/password become empty strings that `validate`
                // rejects with a clear "required" error (mirrors how a missing
                // WireGuard key is caught there, not here).
                pppoe: d.pppoe.as_ref().map(|p| Pppoe {
                    username: p.username.clone().unwrap_or_default(),
                    password: p.password.clone().unwrap_or_default(),
                    service_name: p.service_name.clone(),
                    ac_name: p.ac_name.clone(),
                    mru: p.mru,
                }),
            })
            .collect();
        let rules = self
            .draft
            .rules
            .iter()
            .map(|(name, d)| {
                Ok(Rule {
                    name: name.clone(),
                    description: d.description.clone(),
                    disabled: d.disabled.unwrap_or(false),
                    from: d
                        .from
                        .clone()
                        .ok_or_else(|| anyhow::anyhow!("rule {name:?}: from not set"))?,
                    to: d.to.clone(),
                    action: d
                        .action
                        .ok_or_else(|| anyhow::anyhow!("rule {name:?}: action not set"))?,
                    proto: d.proto,
                    icmp_type: d.icmp_type.clone(),
                    source_mac_group: d.source_mac_group.clone(),
                    interface_group: d.interface_group.clone(),
                    family: d.family.clone(),
                    direction: d.direction.clone(),
                    port: d.port.clone(),
                    log: d.log.unwrap_or(false),
                    source: d.source.clone(),
                    source_group: d.source_group.clone(),
                    destination: d.destination.clone(),
                    destination_group: d.destination_group.clone(),
                    limit: d.limit,
                    burst: d.burst,
                    port_group: d.port_group.clone(),
                    schedule: d.schedule.clone(),
                })
            })
            .collect::<Result<Vec<_>>>()?;

        let firewall = Firewall {
            conntrack: self.draft.firewall.conntrack,
            stateful: self.draft.firewall.stateful.unwrap_or(true),
            block_icmp: self.draft.firewall.block_icmp.unwrap_or(false),
            blocklist: self.draft.firewall.blocklist.clone(),
            default_action: self.draft.firewall.default_action.unwrap_or(Action::Drop),
            log: self.draft.firewall.log.unwrap_or(false),
            fail_closed: self.draft.firewall.fail_closed.unwrap_or(false),
            source_validation: self.draft.firewall.source_validation.unwrap_or_default(),
            geoip_block: self.draft.firewall.geoip_block.clone(),
            group: self.draft.groups.clone(),
            syn_protect: self.draft.firewall.syn_protect.clone(),
        };
        let zones: BTreeMap<String, ZoneCfg> = self
            .draft
            .zones
            .iter()
            .map(|(name, z)| {
                (
                    name.clone(),
                    ZoneCfg {
                        local: z.local,
                        description: z.description.clone(),
                        stateful: z.stateful,
                        block_icmp: z.block_icmp,
                        blocklist: z.blocklist.clone(),
                        default_action: z.default_action,
                        log: z.log,
                        source_validation: z.source_validation,
                        geoip_block: z.geoip_block.clone(),
                    },
                )
            })
            .collect();
        let nat_source = self
            .draft
            .nat_source
            .iter()
            .map(|(name, d)| {
                Ok(NatSource {
                    to: d.to.clone(),
                    name: name.clone(),
                    description: d.description.clone(),
                    disabled: d.disabled.unwrap_or(false),
                    zone: d
                        .zone
                        .clone()
                        .ok_or_else(|| anyhow::anyhow!("nat source {name:?}: zone not set"))?,
                    cgnat_block_size: d.cgnat_block_size,
                    cgnat_base_port: d.cgnat_base_port,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let nat_destination =
            self.draft
                .nat_destination
                .iter()
                .map(|(name, d)| {
                    Ok(NatDestination {
                        name: name.clone(),
                        description: d.description.clone(),
                        disabled: d.disabled.unwrap_or(false),
                        zone: d.zone.clone().ok_or_else(|| {
                            anyhow::anyhow!("nat destination {name:?}: zone not set")
                        })?,
                        proto: d.proto.ok_or_else(|| {
                            anyhow::anyhow!("nat destination {name:?}: proto not set")
                        })?,
                        port: d.port.ok_or_else(|| {
                            anyhow::anyhow!("nat destination {name:?}: port not set")
                        })?,
                        to: d.to.clone().ok_or_else(|| {
                            anyhow::anyhow!("nat destination {name:?}: to not set")
                        })?,
                        hairpin: d.hairpin,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
        // A load-balanced service needs all four of zone/vip/proto/port to mean
        // anything; an empty backend pool is legal (a drained service).
        let load_balancers =
            self.draft
                .load_balancers
                .iter()
                .map(|(name, l)| {
                    Ok(LoadBalancer {
                        name: name.clone(),
                        description: l.description.clone(),
                        disabled: l.disabled.unwrap_or(false),
                        zone: l.zone.clone().ok_or_else(|| {
                            anyhow::anyhow!("load-balancer {name:?}: zone not set")
                        })?,
                        vip: l.vip.clone().ok_or_else(|| {
                            anyhow::anyhow!("load-balancer {name:?}: vip not set")
                        })?,
                        proto: l.proto.ok_or_else(|| {
                            anyhow::anyhow!("load-balancer {name:?}: proto not set")
                        })?,
                        port: l.port.ok_or_else(|| {
                            anyhow::anyhow!("load-balancer {name:?}: port not set")
                        })?,
                        backends: l.backends.clone(),
                    })
                })
                .collect::<Result<Vec<_>>>()?;
        let nat_npt66 =
            self.draft
                .nat_npt66
                .iter()
                .map(|(name, d)| {
                    Ok(NatNpt66 {
                        name: name.clone(),
                        description: d.description.clone(),
                        interface: d.interface.clone().ok_or_else(|| {
                            anyhow::anyhow!("nat npt66 {name:?}: interface not set")
                        })?,
                        internal: d.internal.clone().ok_or_else(|| {
                            anyhow::anyhow!("nat npt66 {name:?}: internal prefix not set")
                        })?,
                        external: d.external.clone().ok_or_else(|| {
                            anyhow::anyhow!("nat npt66 {name:?}: external prefix not set")
                        })?,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
        // protocols: dynamic routing (Wren).
        let statics = self
            .draft
            .statics
            .iter()
            .map(|(prefix, d)| StaticRoute {
                prefix: prefix.clone(),
                via: d.via.clone(),
                dev: d.dev.clone(),
                metric: d.metric,
                vrf: d.vrf.clone(),
                blackhole: d.blackhole,
                distance: d.distance,
            })
            .collect();
        let bgp = if self.draft.bgp.is_empty() {
            None
        } else {
            Some(bgp_from_draft(&self.draft.bgp)?)
        };
        let ospf_interfaces = |o: &OspfDraft| {
            o.interface_areas
                .iter()
                .map(|(name, area)| OspfInterface {
                    name: name.clone(),
                    area: area.clone(),
                })
                .collect::<Vec<_>>()
        };
        let ospf = if self.draft.ospf.is_empty() {
            None
        } else {
            let o = &self.draft.ospf;
            Some(Ospf {
                interfaces: o.interfaces.clone(),
                interface: ospf_interfaces(o),
                area: o.area.clone(),
                router_priority: o.router_priority,
                cost: o.cost,
                network_type: o.network_type.clone(),
                passive_interfaces: o.passive_interfaces.clone(),
                redistribute: o.redistribute.clone(),
                redistribute_metric: o.redistribute_metric,
                stub_areas: o.stub_areas.clone(),
                stub_default_cost: o.stub_default_cost,
                nssa_areas: o.nssa_areas.clone(),
                totally_stubby_areas: o.totally_stubby_areas.clone(),
                totally_nssa_areas: o.totally_nssa_areas.clone(),
                nssa_default_areas: o.nssa_default_areas.clone(),
                auth_type: o.auth_type.clone(),
                auth_key: o.auth_key.clone(),
                auth_key_id: o.auth_key_id,
                auth_replay_protection: o.auth_replay_protection,
                hello_interval: o.hello_interval,
                dead_interval: o.dead_interval,
                graceful_restart: o.graceful_restart,
                graceful_restart_period: o.graceful_restart_period,
                secondary_subnets: o.secondary_subnets,
                mtu_ignore: o.mtu_ignore,
                bfd: o.bfd,
                vrf: o.vrf.clone(),
            })
        };
        let ospf3 = if self.draft.ospf3.is_empty() {
            None
        } else {
            let o = &self.draft.ospf3;
            Some(Ospf3 {
                interfaces: o.interfaces.clone(),
                interface: ospf_interfaces(o),
                area: o.area.clone(),
                router_priority: o.router_priority,
                cost: o.cost,
                network_type: o.network_type.clone(),
                instance_id: o.instance_id,
                redistribute: o.redistribute.clone(),
                redistribute_metric: o.redistribute_metric,
                mtu_ignore: o.mtu_ignore,
                bfd: o.bfd,
            })
        };
        let rip_from = |d: &RipDraft| Rip {
            interfaces: d.interfaces.clone(),
            redistribute: d.redistribute.clone(),
            redistribute_metric: d.redistribute_metric,
            network: d.network.clone(),
            router_id: d.router_id.clone(),
            bfd: d.bfd,
            vrf: d.vrf.clone(),
            interface: d
                .interface_costs
                .iter()
                .map(|(name, rxcost)| BabelInterface {
                    name: name.clone(),
                    rxcost: *rxcost,
                })
                .collect(),
            max_neighbors: d.max_neighbors,
            max_routes: d.max_routes,
            max_routes_per_neighbor: d.max_routes_per_neighbor,
        };
        let rip = (!self.draft.rip.is_empty()).then(|| rip_from(&self.draft.rip));
        let ripng = (!self.draft.ripng.is_empty()).then(|| rip_from(&self.draft.ripng));
        let babel = (!self.draft.babel.is_empty()).then(|| rip_from(&self.draft.babel));
        let isis = if self.draft.isis.is_empty() {
            None
        } else {
            let i = &self.draft.isis;
            Some(Isis {
                interfaces: i.interfaces.clone(),
                system_id: i.system_id.clone(),
                area: i.area.clone(),
                level: i.level.clone(),
                priority: i.priority,
                metric: i.metric,
                hello_interval: i.hello_interval,
                network_type: i.network_type.clone(),
                redistribute: i.redistribute.clone(),
                redistribute_metric: i.redistribute_metric,
                l2_to_l1_leaking: i.l2_to_l1_leaking,
                bfd: i.bfd,
                vrf: i.vrf.clone(),
                auth_type: i.auth_type.clone(),
                auth_key: i.auth_key.clone(),
                auth_key_id: i.auth_key_id,
            })
        };
        let vrrp = self
            .draft
            .vrrp
            .iter()
            .map(|(name, d)| {
                Ok(Vrrp {
                    name: name.clone(),
                    interface: d
                        .interface
                        .clone()
                        .ok_or_else(|| anyhow::anyhow!("vrrp {name:?}: interface not set"))?,
                    vrid: d
                        .vrid
                        .ok_or_else(|| anyhow::anyhow!("vrrp {name:?}: vrid not set"))?,
                    priority: d.priority,
                    advert_interval: d.advert_interval,
                    preempt: d.preempt,
                    prefix_length: d.prefix_length,
                    track_interfaces: d.track_interfaces.clone(),
                    priority_decrement: d.priority_decrement,
                    virtual_address: d.virtual_address.clone(),
                    address_interface: d.address_interface.clone(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let vrfs = self
            .draft
            .vrfs
            .iter()
            .map(|(name, d)| {
                Ok(VrfDef {
                    name: name.clone(),
                    table: d
                        .table
                        .ok_or_else(|| anyhow::anyhow!("vrf {name:?}: table not set"))?,
                    rd: d.rd.clone(),
                    interfaces: d.interfaces.clone(),
                    import: d.import.clone(),
                    export: d.export.clone(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let bfd = (!self.draft.bfd.is_empty()).then(|| {
            let b = &self.draft.bfd;
            Bfd {
                min_tx: b.min_tx,
                min_rx: b.min_rx,
                detect_mult: b.detect_mult,
                auth_type: b.auth_type.clone(),
                auth_key_id: b.auth_key_id,
                auth_key: b.auth_key.clone(),
                echo: b.echo,
                echo_interval: b.echo_interval,
                multihop: (b.multihop != BfdMultihop::default()).then(|| b.multihop.clone()),
            }
        });
        let multicast = (!self.draft.multicast.is_empty()).then(|| {
            let m = &self.draft.multicast;
            Multicast {
                enabled: m.enabled,
                igmp: m.igmp,
                mld: m.mld,
                igmp_version: m.igmp_version,
                robustness: m.robustness,
                query_interval: m.query_interval,
                query_response_interval: m.query_response_interval,
                pim: {
                    let p = &m.pim;
                    let set = p.enabled
                        || p.rp_address.is_some()
                        || !p.interfaces.is_empty()
                        || p.hello_interval.is_some()
                        || p.spt_threshold.is_some();
                    set.then(|| p.clone())
                },
                interfaces: m
                    .interfaces
                    .iter()
                    .map(|(name, d)| MulticastInterface {
                        name: name.clone(),
                        role: d.role.clone(),
                        igmp_version: d.igmp_version,
                    })
                    .collect(),
            }
        });
        // Routing policy (VyOS `[policy]`): prefix-lists + route-maps live under
        // their own top-level node, not inside `protocols`.
        let prefix_lists = self
            .draft
            .prefix_lists
            .iter()
            .map(|(name, d)| prefix_list_from_draft(name, d))
            .collect::<Result<Vec<_>>>()?;
        let route_maps = self
            .draft
            .filters
            .iter()
            .map(|(name, d)| filter_from_draft(name, d))
            .collect::<Result<Vec<_>>>()?;
        let export = (!self.draft.export.is_empty()).then(|| {
            let e = &self.draft.export;
            Export {
                kernel: e.kernel.clone(),
                bgp: e.bgp.clone(),
                ospf: e.ospf.clone(),
                rip: e.rip.clone(),
                ripng: e.ripng.clone(),
                babel: e.babel.clone(),
                isis: e.isis.clone(),
            }
        });
        let protocols = Protocols {
            router_id: self.draft.router_id.clone(),
            statics,
            ospf,
            ospf3,
            rip,
            ripng,
            babel,
            isis,
            spb: (!self.draft.spb.is_empty()).then(|| self.draft.spb.clone()),
            bgp,
            vrrp,
            vrfs,
            bfd,
            multicast,
            import: self.draft.import.clone(),
            export,
        };

        // multiwan (roadmap C6): the failover/load-balance uplinks. Health-check
        // fields split back out into a HealthCheck; validation checks each uplink
        // names a declared interface + tables/interfaces are unique.
        let multiwan = MultiWan {
            mode: self.draft.multiwan_mode.unwrap_or_default(),
            uplinks: self
                .draft
                .uplinks
                .iter()
                .map(|(iface, d)| WanUplink {
                    interface: iface.clone(),
                    priority: d.priority,
                    weight: d.weight,
                    table: d.table,
                    gateway: d.gateway.clone(),
                    check: HealthCheck {
                        targets: d.targets.clone(),
                        interval: d.interval,
                        timeout: d.timeout,
                        fail: d.fail,
                        rise: d.rise,
                        latency: d.latency,
                        jitter: d.jitter,
                        loss: d.loss,
                        probes: d.probes,
                    },
                })
                .collect(),
            policies: self
                .draft
                .wan_policies
                .iter()
                .map(|(_, p)| p.clone())
                .collect(),
        };

        // vpn ipsec (roadmap C2): the IKEv2 site-to-site tunnels. Required fields
        // fall back to empty strings so validation surfaces a clear "X is
        // required" / "not an IPv4" message rather than silently dropping a
        // half-specified connection.
        let vpn = Vpn {
            ipsec: self
                .draft
                .ipsec
                .iter()
                .map(|(name, d)| IpsecConnection {
                    name: name.clone(),
                    local: d.local.clone().unwrap_or_default(),
                    remote: d.remote.clone().unwrap_or_default(),
                    local_subnet: d.local_subnet.clone(),
                    remote_subnet: d.remote_subnet.clone(),
                    vti: d.vti.clone(),
                    psk: d.psk.clone().unwrap_or_default(),
                    ike_version: d.ike_version,
                    ike_proposal: d.ike_proposal.clone(),
                    esp_proposal: d.esp_proposal.clone(),
                    local_id: d.local_id.clone(),
                    remote_id: d.remote_id.clone(),
                    start_action: d.start_action.clone(),
                })
                .collect(),
            // WireGuard tunnels (roadmap C1). A missing private-key falls back to
            // an empty string so validation surfaces a clear "private-key is
            // required" rather than silently dropping a half-specified tunnel.
            wireguard: self
                .draft
                .wireguard
                .iter()
                .map(|(name, d)| WireguardTunnel {
                    name: name.clone(),
                    private_key: d.private_key.clone().unwrap_or_default(),
                    listen_port: d.listen_port,
                    peers: d
                        .peers
                        .iter()
                        .map(|(pk, p)| WgPeer {
                            public_key: pk.clone(),
                            allowed_ips: p.allowed_ips.clone(),
                            endpoint: p.endpoint.clone(),
                            persistent_keepalive: p.persistent_keepalive,
                            preshared_key: p.preshared_key.clone(),
                        })
                        .collect(),
                })
                .collect(),
            // OpenConnect road-warrior server (roadmap C17). Required fields
            // (certificate/pool) fall back to empty strings so validation
            // surfaces a clear "X is required" message rather than silently
            // dropping a half-specified server. Users are emitted in name order
            // (the BTreeMap keys).
            openconnect: self.draft.openconnect.as_ref().map(|oc| OpenConnectServer {
                disabled: oc.disabled,
                port: oc.port,
                certificate: oc.certificate.clone().unwrap_or_default(),
                pool: oc.pool.clone().unwrap_or_default(),
                dns: oc.dns.clone(),
                routes: oc.routes.clone(),
                default_route: oc.default_route,
                zone: oc.zone.clone(),
                users: oc
                    .users
                    .iter()
                    .map(|(name, u)| OpenConnectUser {
                        name: name.clone(),
                        password: u.password.clone().unwrap_or_default(),
                    })
                    .collect(),
            }),
        };

        // pki (roadmap C19): local CAs, issued certs, the ACME account. Required
        // fields fall back to empty strings so validation surfaces a clear "X is
        // required" message rather than silently dropping a half-specified object.
        let pki = Pki {
            cas: self
                .draft
                .pki_cas
                .iter()
                .map(|(name, d)| Ca {
                    name: name.clone(),
                    common_name: d.common_name.clone().unwrap_or_default(),
                    organization: d.organization.clone(),
                    key_type: d.key_type.clone(),
                    validity_days: d.validity_days,
                })
                .collect(),
            certificates: self
                .draft
                .pki_certs
                .iter()
                .map(|(name, d)| Certificate {
                    name: name.clone(),
                    ca: d.ca.clone().unwrap_or_default(),
                    common_name: d.common_name.clone().unwrap_or_default(),
                    subject_alt_names: d.subject_alt_names.clone(),
                    key_type: d.key_type.clone(),
                    usage: d.usage.clone(),
                    validity_days: d.validity_days,
                })
                .collect(),
            acme: self.draft.acme.as_ref().map(|d| Acme {
                email: d.email.clone().unwrap_or_default(),
                directory_url: d.directory_url.clone(),
                challenge: d.challenge.clone(),
                agree_tos: d.agree_tos,
            }),
        };

        let mut appliance = Appliance {
            evpn: self.draft.evpn.clone(),
            system: System {
                hostname,
                keyboard: self.draft.keyboard.clone(),
                locale: self.draft.locale.clone(),
                timezone: self.draft.timezone.clone(),
                logins: self.draft.logins.clone(),
                groups: self.draft.admin_groups.clone(),
                ha: self.draft.ha.clone(),
                ha_witness: self.draft.ha_witness.clone(),
                config_sync: self.draft.config_sync.clone(),
                conntrack_sync: self.draft.conntrack_sync.clone(),
                sysctl: self.draft.sysctl.clone(),
                aaa: self.draft.aaa.clone(),
                metrics: self.draft.metrics.clone(),
                console: self.draft.console.clone(),
                commit_revisions: self.draft.commit_revisions,
            },
            firewall,
            zones,
            interfaces,
            rules,
            load_balancers,
            nat: Nat {
                source: nat_source,
                destination: nat_destination,
                nat64: Nat64 {
                    enabled: self.draft.nat64.enabled.unwrap_or(false),
                    prefix: self.draft.nat64.prefix.clone(),
                    pool: self.draft.nat64.pool.clone(),
                    interface: self.draft.nat64.interface.clone(),
                    dns64: self.draft.nat64.dns64.unwrap_or(false),
                },
                npt66: nat_npt66,
            },
            protocols,
            policy: Policy {
                prefix_lists,
                route_maps,
                routes: self
                    .draft
                    .policy_routes
                    .iter()
                    .map(|(_, r)| r.clone())
                    .collect(),
            },
            services: Services {
                dns: Dns {
                    secure_upstream: self.draft.dns.secure_upstream.clone(),
                    allow_from: self.draft.dns.allow_from.clone(),
                    dont_query: self.draft.dns.dont_query.clone(),
                    negative_ttl: self.draft.dns.negative_ttl,
                    txt_record: self.draft.dns.txt_record.clone(),
                    upstream: self.draft.dns.upstream.clone(),
                    serve_on: self.draft.dns.serve_on.clone(),
                    host_override: self.draft.dns.host_override.clone(),
                    blocklist: self.draft.dns.blocklist.clone(),
                    dnssec: self.draft.dns.dnssec.clone(),
                    cache_size: self.draft.dns.cache_size,
                    local_domain: self.draft.dns.local_domain.clone(),
                },
                ntp: Ntp {
                    upstream: self.draft.ntp.upstream.clone(),
                    serve_on: self.draft.ntp.serve_on.clone(),
                    allow_from: self.draft.ntp.allow_from.clone(),
                },
                lldp: Lldp {
                    enable: self.draft.lldp.enable,
                    interface: self.draft.lldp.interface.clone(),
                },
                snmp: Snmp {
                    community: self.draft.snmp.community.clone(),
                    listen: self.draft.snmp.listen.clone(),
                    location: self.draft.snmp.location.clone(),
                    contact: self.draft.snmp.contact.clone(),
                    allow: self.draft.snmp.allow.clone(),
                },
                ssh: self.draft.ssh.clone(),
                web: self.draft.web.clone(),
                ids: self.draft.ids.clone(),
                portal: self.draft.portal.clone(),
                port_mapping: self.draft.port_mapping.clone(),
                alerts: Alerts {
                    webhook: self.draft.alerts.webhook.clone(),
                    mail: self.draft.alerts.mail.clone(),
                },
                syslog: Syslog {
                    targets: self
                        .draft
                        .syslog
                        .iter()
                        .map(|(host, t)| SyslogTarget {
                            host: host.clone(),
                            port: t.port,
                            proto: t.proto,
                            level: t.level,
                            facility: t.facility.clone(),
                        })
                        .collect(),
                },
                mdns: Mdns {
                    interface: self.draft.mdns.interface.clone(),
                },
                dyndns: Dyndns {
                    provider: self.draft.dyndns.provider.clone(),
                    server: self.draft.dyndns.server.clone(),
                    hostname: self.draft.dyndns.hostname.clone(),
                    login: self.draft.dyndns.login.clone(),
                    password: self.draft.dyndns.password.clone(),
                    interface: self.draft.dyndns.interface.clone(),
                },
                pppoe_server: self.draft.pppoe_server.clone(),
                dhcp_relay: DhcpRelay {
                    interface: self.draft.dhcp_relay.interface.clone(),
                    server: self.draft.dhcp_relay.server.clone(),
                    server6: self.draft.dhcp_relay.server6.clone(),
                },
                // L7 reverse-proxy frontends (roadmap C22), name-ordered by the
                // BTreeMap key. `config::validate()` enforces port/cert/backend
                // rules — we just carry the draft across.
                reverse_proxy: self
                    .draft
                    .reverse_proxy
                    .iter()
                    .map(|(name, d)| ReverseProxy {
                        mode: d.mode.unwrap_or_default(),
                        name: name.clone(),
                        disabled: d.disabled.unwrap_or(false),
                        port: d.port,
                        certificate: d.certificate.clone(),
                        backends: d.backends.clone(),
                    })
                    .collect(),
                // UDP broadcast relays (roadmap C18), name-ordered. A relay with
                // no port set materialises to 0 so `validate()` says "port 0 is
                // not a UDP port" rather than silently relaying nothing.
                broadcast_relay: self
                    .draft
                    .broadcast_relay
                    .iter()
                    .map(|(name, d)| BroadcastRelay {
                        name: name.clone(),
                        description: d.description.clone(),
                        disabled: d.disabled.unwrap_or(false),
                        port: d.port.unwrap_or(0),
                        interface: d.interfaces.clone(),
                    })
                    .collect(),
                flow_export: self.draft.flow_export.clone(),
            },
            multiwan,
            vpn,
            pki,
            // Signed update channel(s) (roadmap C13). Required fields left
            // unset stay `None` so `validate()` surfaces a clear "X is
            // required" rather than silently dropping a half-specified channel;
            // a section with nothing in it materialises to None.
            fleet: self.draft.fleet.clone(),
            fabric: self.draft.fabric.clone(),
            update: self.draft.update.as_ref().and_then(|u| {
                if u.url.is_none()
                    && u.public_key.is_none()
                    && u.channel.is_none()
                    && u.channels.is_empty()
                {
                    None
                } else {
                    Some(crate::config::Update {
                        url: u.url.clone(),
                        public_key: u.public_key.clone(),
                        channel: u.channel.clone(),
                        channels: u
                            .channels
                            .iter()
                            .map(|c| crate::config::UpdateChannelCfg {
                                name: c.name.clone(),
                                url: c.url.clone(),
                                public_key: c.public_key.clone(),
                                subscription_key: c.subscription_key.clone(),
                            })
                            .collect(),
                    })
                }
            }),
        };
        // Fill inferred VLAN parent/vlan from `<parent>.<id>` names before
        // validating (mirrors `Appliance::from_toml`).
        appliance.normalize();
        appliance.validate()?;
        // A candidate an operator is building must fit the data plane's maps
        // (release audit DP-17); kept out of `validate` so boot never fails on it.
        crate::compile::check_capacity(&appliance)?;
        Ok(appliance)
    }

    /// Mutable access to an EVPN instance by name, creating it if new.
    fn evpn_instance_mut(&mut self, name: &str) -> &mut crate::config::EvpnInstance {
        if let Some(i) = self
            .draft
            .evpn
            .instances
            .iter()
            .position(|i| i.name == name)
        {
            return &mut self.draft.evpn.instances[i];
        }
        self.draft.evpn.instances.push(crate::config::EvpnInstance {
            name: name.to_string(),
            ..Default::default()
        });
        self.draft.evpn.instances.last_mut().unwrap()
    }

    /// Mutable access to an EVPN IP-VRF by name, creating it if new.
    fn evpn_ip_vrf_mut(&mut self, name: &str) -> &mut crate::config::EvpnIpVrf {
        if let Some(i) = self.draft.evpn.ip_vrfs.iter().position(|v| v.name == name) {
            return &mut self.draft.evpn.ip_vrfs[i];
        }
        self.draft.evpn.ip_vrfs.push(crate::config::EvpnIpVrf {
            name: name.to_string(),
            ..Default::default()
        });
        self.draft.evpn.ip_vrfs.last_mut().unwrap()
    }

    pub(crate) fn replace_candidate(&mut self, appliance: Appliance) {
        self.draft = Draft::from_appliance(&appliance);
        self.dirty = true;
    }

    /// Check a transition against authoritative intent, not the draft loaded
    /// when the session opened. Call under apply.lock, before clearing dirty
    /// state or performing any activation/persistence side effects.
    fn admit(&self, appliance: &Appliance) -> Result<()> {
        match self.admission_baseline {
            AdmissionBaseline::Saved => crate::admission::check_saved(&self.path, false, appliance),
            AdmissionBaseline::Live => crate::admission::check_saved(&self.path, true, appliance),
            AdmissionBaseline::Detached => crate::admission::check(None, appliance),
        }
    }

    /// The candidate as it stands, unvalidated and unadmitted: what a caller
    /// needs to fetch before it takes the configuration lock
    /// ([`crate::repl::refresh_groups`]).
    pub(crate) fn preview(&self) -> Result<Appliance> {
        self.materialize()
    }

    /// Validate and admit the candidate. Activation is performed by the caller.
    pub fn commit(&mut self) -> Result<Appliance> {
        let _lock = crate::system::apply_lock()?;
        let appliance = self.materialize()?;
        self.admit(&appliance)?;
        self.dirty = false;
        Ok(appliance)
    }

    /// Persist the (validated) candidate to disk. Writes to `path` or, if given,
    /// `to`. The appliance's own `save` is [`Self::save_running`]; this form is
    /// the candidate writer the tests and the grammar walk build fixtures with.
    #[cfg(test)]
    pub fn save(&mut self, to: Option<&Path>) -> Result<PathBuf> {
        self.save_with_mode(to, false)
    }

    pub fn save_offline(&mut self, to: Option<&Path>) -> Result<PathBuf> {
        self.save_with_mode(to, true)
    }

    /// A commit admitted this candidate but its activation failed and was rolled
    /// back, so the candidate is not what runs. Keep it marked as an edit: an
    /// `exit` must warn about it and an on-box `save` must not mistake it for
    /// the committed configuration.
    pub(crate) fn mark_uncommitted(&mut self) {
        self.dirty = true;
    }

    /// `save` on the appliance: persist the configuration that is RUNNING — the
    /// one the last commit applied, or, before any commit since boot, the one
    /// the box booted — never the candidate (CTRL-14).
    ///
    /// Writing the candidate let an edit that was never applied, never
    /// lockout-checked and never shown to the data plane become what the next
    /// boot loads; that is how a port-forward the agent refused bricked a box at
    /// boot (DP-01). With uncommitted edits this refuses rather than silently
    /// saving the older running configuration under the operator's nose.
    pub fn save_running(&mut self, to: Option<&Path>) -> Result<PathBuf> {
        self.save_running_at(to, Path::new(Self::RUNNING))
    }

    pub(crate) fn save_running_at(&mut self, to: Option<&Path>, running: &Path) -> Result<PathBuf> {
        let _lock = crate::system::apply_lock()?;
        if self.dirty {
            bail!(
                "the candidate has uncommitted changes; `save` writes the committed (running) \
                 configuration — `commit` them first, or `discard` them"
            );
        }
        let appliance = match Self::read_running_at(running)? {
            Some(text) => {
                Appliance::from_toml(&text).context("reading the running configuration")?
            }
            None => match Self::read_saved_at(&self.path)? {
                // Nothing committed since boot: the box runs what it booted.
                Some(saved) => saved,
                None => self.materialize()?,
            },
        };
        // A rule the boot ran as the previous version enforced it must be fixed,
        // not saved in its booted form: that would quietly keep the opening it
        // makes and drop the only reminder of it.
        let unfixed = crate::boot_fallback::still_as_booted(&appliance, &legacy_beside(running));
        if !unfixed.is_empty() {
            bail!(
                "rule(s) {} run as the previous version enforced them, because this version \
                 refuses them as written (see `show system`); fix them and `commit` before \
                 saving",
                unfixed.join(", ")
            );
        }
        self.persist_checked(&appliance, to, false)
    }

    fn save_with_mode(&mut self, to: Option<&Path>, offline: bool) -> Result<PathBuf> {
        let _lock = crate::system::apply_lock()?;
        let appliance = self.materialize()?;
        self.persist_checked(&appliance, to, offline)
    }

    /// Admission, the data plane's own verdict, then persistence: a saved file
    /// is one the next boot's agent will load, by the same check commit makes.
    fn persist_checked(
        &mut self,
        appliance: &Appliance,
        to: Option<&Path>,
        offline: bool,
    ) -> Result<PathBuf> {
        let appliance = appliance.clone();
        self.admit(&appliance)?;
        crate::agent_contract::check(&appliance)?;
        let path = to.unwrap_or(&self.path).to_path_buf();
        if path != self.path {
            // A legacy policy at the source is not authority to introduce it
            // into another saved configuration. Check both ends: checking only
            // the destination would instead let a new deny borrow its legacy.
            crate::admission::check_saved(&path, false, &appliance)?;
            if path == Path::new(DEFAULT_CONFIG) {
                crate::admission::check_saved(&path, true, &appliance)?;
            }
        }
        // Archive only when saving the box's own config, not an ad-hoc
        // `save <path>` export.
        let written = persist_appliance_mode(&appliance, &path, to.is_none(), offline)?;
        self.dirty = false;
        Ok(written)
    }

    /// Discard all edits, reloading from the backing file (or empty).
    pub fn discard(&mut self) -> Result<()> {
        self.draft = if self.path.exists() {
            // Read as the session was opened, or discarding would fail on a file
            // the box booted with.
            Draft::from_appliance(&as_written(
                Appliance::load_own(&self.path)?,
                Path::new(Self::RUNNING),
            ))
        } else {
            Draft::default()
        };
        self.dirty = false;
        Ok(())
    }
}

/// Persist a validated appliance to `path` — the single save path shared by the
/// CLI `save` and the REST API `PUT /config`, so a config written through either
/// surface lands byte-identically (the "one config model" guarantee). Writes the
/// canonical TOML atomically (temp file + rename, which needs write only on the
/// directory, so it replaces a root-owned/read-only seed file cleanly and the
/// agent never sees a half-written config) and, when `archive` is set, records a
/// revision. Archiving is best-effort — a failed archive must never fail the
/// save that already landed.
pub fn persist_appliance(appliance: &Appliance, path: &Path, archive: bool) -> Result<PathBuf> {
    persist_appliance_mode(appliance, path, archive, false)
}

fn persist_appliance_mode(
    appliance: &Appliance,
    path: &Path,
    archive: bool,
    offline: bool,
) -> Result<PathBuf> {
    // Serialize admission, replacement and archival against other local writers.
    // The writer itself uses an exclusive, private staging file and atomic rename.
    let _lock = crate::system::apply_lock()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let _file = crate::system::lock_config_at(&path.with_extension("transaction.lock"))?;
    crate::safe_apply::ensure_writable(path)?;
    let toml = appliance.to_toml()?;
    if offline {
        crate::system::install_offline_config_file(path, &toml)?;
    } else {
        crate::system::install_config_file(path, &toml)?;
    }
    if archive {
        // The box has a configuration of its own now, whatever it says.
        crate::seed_refusal::forget(path);
        // How far back an operator can roll is a policy, not a constant: a box
        // changed twice a year wants a longer memory than one changed twice a
        // day.
        let keep = appliance
            .system
            .commit_revisions
            .map(|n| n as usize)
            .unwrap_or(crate::archive::ARCHIVE_KEEP);
        if let Err(e) = crate::archive::archive_config(path, &toml, keep) {
            eprintln!("warning: could not archive this config revision: {e}");
        }
    }
    Ok(path.to_path_buf())
}

/// Diff two rendered configs, returning empty when identical (so `compare`
/// reports "no differences" rather than echoing the whole config as context).
fn diff_or_empty(old: &str, new: &str) -> String {
    if old == new {
        String::new()
    } else {
        crate::diff::unified(old, new)
    }
}

/// Render a draft in JunOS-curly form. When `skip_empty_ifaces` is set,
/// interfaces with neither a role nor an address are omitted (used by
/// `compare`, where system-provided placeholders aren't real configuration).
fn render_draft(draft: &Draft, skip_empty_ifaces: bool) -> String {
    render_draft_only(draft, skip_empty_ifaces, None)
}

/// What stands in for the subscription key in the view an operator reads.
///
/// Deliberately not a plausible value, and deliberately **refused by the
/// setter** (see the `subscription-key` arm in `set`). The rule this obeys is
/// the one the PPPoE password learned the hard way: a mask that the CLI would
/// accept is not a redaction, it is a value — replaying a masked document once
/// set every subscriber's password to four asterisks and nothing said so. This
/// marker cannot be replayed at all; a replay carrying it stops on that line.
pub const KEY_NOT_SHOWN: &str = "<not-shown>";

thread_local! {
    /// What a `generate` setter minted that the operator has to carry
    /// somewhere else: a TOTP seed for the phone, a WireGuard pre-shared key
    /// for the far end. No later read shows a secret to an account (audit
    /// 2026-11-27, P0-5b), so this is the one time it is shown — by whoever
    /// ran the `set`: the CLI prints it, `/api/v1/configure` returns it in the
    /// committing response. Never printed by the API process itself, where
    /// stdout is the journal.
    static GENERATED: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Record a line about a value a `generate` setter just minted.
fn announce(line: String) {
    GENERATED.with(|generated| generated.borrow_mut().push(line));
}

/// The lines [`announce`]d on this thread since the last call, in order.
pub(crate) fn take_generated() -> Vec<String> {
    GENERATED.with(|generated| std::mem::take(&mut *generated.borrow_mut()))
}

/// Whether a rendering prints secrets or stands in for them.
///
/// An enum rather than a bool because the two call sites want opposite things
/// and confusing them is silent: the operator's view must not carry the
/// entitlement, and the replayable form must, or restoring a config quietly
/// produces an appliance with no subscription.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Secrets {
    /// In full. The form copied onto a second appliance.
    Shown,
    /// The subscription key is replaced by [`KEY_NOT_SHOWN`].
    ///
    /// Only that one. The IPsec PSK, the WireGuard private key and the PPPoE
    /// passwords still print in full, and the asymmetry is deliberate: those
    /// are device-local secrets that an operator restoring this appliance must
    /// have, while the subscription key is a *vendor entitlement* that
    /// identifies a paying customer and is re-issued rather than recovered.
    Masked,
}

/// Render a saved appliance config in the hierarchical config syntax — the
/// operational-mode `show configuration` view (VyOS-style).
///
/// Faithful: this is what [`flatten_config`] is given, and therefore what gets
/// replayed onto a second appliance. For the view a person reads, use
/// [`render_appliance_for_reading`].
pub fn render_appliance(a: &Appliance) -> String {
    render_draft_only(&Draft::from_appliance(a), true, None)
}

/// The same document, with the subscription key withheld.
///
/// What `show configuration` prints. An install console is a serial line or an
/// IPMI session that keeps its scrollback, and a `show configuration` pasted
/// into a ticket is the ordinary way a support case starts — neither is a
/// place to put a vendor entitlement.
///
/// The field is still *shown*, carrying [`KEY_NOT_SHOWN`], because "a key is
/// configured" and "no key is configured" are different facts about an
/// appliance and an operator needs to be able to tell them apart.
pub fn render_appliance_for_reading(a: &Appliance) -> String {
    render_draft_masked(&Draft::from_appliance(a), true, None, Secrets::Masked)
}

/// The running configuration as the flat `set` commands that would recreate it
/// (VyOS `show configuration commands`).
///
/// The brace document is what an operator reads; this is what an operator
/// *copies* — into a ticket, a second appliance, or a diff. It is also the exact
/// form the web console needs, which is why the rule that produces it lives here
/// where it can be tested rather than being re-derived in a browser.
///
/// The rule is one line: inside a block, a leaf's **first token is the setting
/// and the rest of the line is its value**, and the enclosing block headers are
/// its path. That handles a block header that carries a name (`zone wan {`) and
/// a value that contains spaces (a description) without either case being
/// special — which is why the round-trip test below is the whole specification.
pub fn flatten_config(rendered: &str) -> Vec<String> {
    flatten_pairs(rendered)
        .into_iter()
        .map(|(path, value)| match value.is_empty() {
            true => format!("set {path}"),
            false
                if path == "system ha peer-identity" && value.chars().any(char::is_whitespace) =>
            {
                let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
                format!("set {path} \"{escaped}\"")
            }
            false => format!("set {path} {value}"),
        })
        .collect()
}

/// The same walk as [`flatten_config`], but keeping each leaf's **path** apart
/// from its **value** instead of joining them into one command.
///
/// A caller that wants to talk *about* a setting rather than replay it needs the
/// two separately: the path is what names the setting to an operator, and the
/// value is what tells whether it changed. Re-splitting a `set` line afterwards
/// is not possible in general — a value may contain spaces — so the split has to
/// happen here, where the block structure is still known.
pub fn flatten_pairs(rendered: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    // Whether each open block has produced a line yet. A block that closes
    // having produced none is still a fact about the configuration — a BGP
    // aggregate that is not summary-only has nothing *inside* it, and dropping
    // it here meant the copy of the configuration advertised every specific the
    // original had been told to summarise. Such a block flattens to the bare
    // path that creates it.
    let mut filled: Vec<bool> = Vec::new();
    for raw in rendered.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "}" {
            let empty = !filled.pop().unwrap_or(true);
            if empty && !stack.is_empty() {
                out.push((stack.join(" "), String::new()));
            }
            stack.pop();
            if let Some(parent) = filled.last_mut() {
                *parent = true;
            }
            continue;
        }
        if let Some(head) = line.strip_suffix('{') {
            stack.push(head.trim().to_string());
            filled.push(false);
            continue;
        }
        let path = stack.join(" ");
        if path.is_empty() {
            // A leaf outside every block cannot be addressed by a `set` path;
            // the renderer does not emit one, and inventing a command here
            // would produce a line the CLI rejects.
            continue;
        }
        if let Some(here) = filled.last_mut() {
            *here = true;
        }
        let (setting, value) = line.split_once(' ').unwrap_or((line, ""));
        out.push((format!("{path} {setting}"), value.to_string()));
    }
    out
}

/// Render the draft in config syntax, optionally scoped to ONE top-level section
/// (`system` / `interface` / `firewall` / `nat` / `protocols`) — the VyOS
/// `show <path>` view. `None` renders everything.
fn render_draft_only(draft: &Draft, skip_empty_ifaces: bool, only: Option<&str>) -> String {
    render_draft_masked(draft, skip_empty_ifaces, only, Secrets::Shown)
}

fn render_draft_masked(
    draft: &Draft,
    skip_empty_ifaces: bool,
    only: Option<&str>,
    secrets: Secrets,
) -> String {
    // Which top-level section a filter token selects ("interfaces" ≡ "interface").
    let want = |section: &str| match only {
        None => true,
        Some("interfaces") => section == "interface",
        Some(o) => o == section,
    };
    let mut out = String::new();
    let cs = &draft.config_sync;
    let cs_set = !cs.is_empty();
    let cts = &draft.conntrack_sync;
    let cts_set = !cts.is_empty();
    // Body first, wrapper afterwards. The gate that used to stand here listed
    // the fields it knew about and had fallen behind the body: a box
    // configured with nothing but a timezone, a keyboard layout or a
    // commit-revision count printed no system section at all.
    if want("system") {
        let mut sys = String::new();
        if let Some(ha) = &draft.ha {
            sys.push_str(&format!(
                "    ha {{\n        enabled {}\n        preempt {}\n",
                ha.enabled, ha.preempt
            ));
            if let Some(node) = ha.node {
                sys.push_str(&format!("        node {node}\n"));
            }
            if let Some(priority) = ha.priority {
                sys.push_str(&format!("        priority {priority}\n"));
            }
            for (key, value) in [
                ("mode", &ha.mode.as_str().to_owned()),
                ("cluster", &ha.cluster),
                ("witness", &ha.witness),
                ("sync-interface", &ha.sync_interface),
            ] {
                if !value.is_empty() {
                    sys.push_str(&format!("        {key} {value}\n"));
                }
            }
            if let Some(pin) = &ha.management_fingerprint {
                sys.push_str(&format!("        management-fingerprint {pin}\n"));
            }
            if let Some(ms) = ha.lease_ms {
                sys.push_str(&format!("        lease-ms {ms}\n"));
            }
            if let Some(ms) = ha.io_timeout_ms {
                sys.push_str(&format!("        io-timeout-ms {ms}\n"));
            }
            for (key, values) in [
                ("heartbeat-listen", &ha.heartbeat_listen),
                ("heartbeat-peer", &ha.heartbeat_peer),
            ] {
                if !values.is_empty() {
                    sys.push_str(&format!("        {key} {}\n", values.join(",")));
                }
            }
            for (key, value) in [
                ("peer-timeout-ms", ha.peer_timeout_ms),
                ("startup-delay-ms", ha.startup_delay_ms),
            ] {
                if let Some(ms) = value {
                    sys.push_str(&format!("        {key} {ms}\n"));
                }
            }
            if let Some(identity) = &ha.peer_identity {
                sys.push_str(&format!(
                    "        peer-identity {}\n",
                    serde_json::to_string(identity).expect("serializable identity")
                ));
            }
            sys.push_str("    }\n");
        }
        if let Some(w) = &draft.ha_witness {
            let secret = match secrets {
                Secrets::Shown => w.secret.as_str(),
                _ => "********",
            };
            // The derived key cannot sign in anywhere, but it can still take
            // the pair's authority away; it is masked like the credential.
            let key = match secrets {
                Secrets::Shown => w.key.as_str(),
                _ => "********",
            };
            let members = w.members.join(",");
            sys.push_str("    ha-witness {\n");
            for (name, value) in [
                ("listen", w.listen.as_str()),
                ("cluster", w.cluster.as_str()),
                ("member", members.as_str()),
                ("secret", if w.secret.is_empty() { "" } else { secret }),
                ("key", if w.key.is_empty() { "" } else { key }),
            ] {
                if !value.is_empty() {
                    sys.push_str(&format!("        {name} {value}\n"));
                }
            }
            for (name, value) in [
                ("lease-ms", w.lease_ms),
                ("peer-silence-ms", w.peer_silence_ms),
            ] {
                if let Some(value) = value {
                    sys.push_str(&format!("        {name} {value}\n"));
                }
            }
            sys.push_str("    }\n");
        }
        if let Some(h) = &draft.hostname {
            sys.push_str(&format!("    hostname {h}\n"));
        }
        for (val, kw) in [
            (&draft.keyboard, "keyboard"),
            (&draft.locale, "locale"),
            (&draft.timezone, "timezone"),
        ] {
            if let Some(v) = val {
                sys.push_str(&format!("    {kw} {v}\n"));
            }
        }
        // How many committed revisions the box keeps. It has always been
        // settable and saved; leaving it out of the rendering meant the
        // retention an operator had chosen was invisible everywhere the
        // configuration is read back.
        if let Some(n) = draft.commit_revisions {
            sys.push_str(&format!("    commit-revisions {n}\n"));
        }
        for (k, v) in &draft.sysctl {
            sys.push_str(&format!("    sysctl {k} value {v}\n"));
        }
        for l in &draft.logins {
            sys.push_str(&format!("    login {} {{\n", l.username));
            for k in &l.ssh_keys {
                sys.push_str(&format!("        ssh-key {k}\n"));
            }
            if let Some(h) = &l.hashed_password {
                sys.push_str(&format!("        hashed-password {h}\n"));
            }
            // The second factor, on the same terms as the password hash beside
            // it: the appliance stores secrets in its configuration and prints
            // them (a PSK, a WireGuard private key), and this one used to be
            // the exception. A copied configuration therefore let the account
            // in on a password alone — and an account whose *only* setting was
            // its one-time-code secret rendered as an empty block and
            // disappeared from the copy entirely.
            if let Some(t) = &l.totp {
                sys.push_str(&format!("        totp {t}\n"));
            }
            // The account's management grant. Leaving it out meant `show
            // configuration` described an account that could manage the box as
            // one that could not — and a config copied to a second appliance
            // silently lost every permission it had been given.
            if let Some(g) = &l.group {
                sys.push_str(&format!("        group {g}\n"));
            }
            sys.push_str("    }\n");
        }
        for g in &draft.admin_groups {
            sys.push_str(&format!("    group {} {{\n", g.name));
            sys.push_str(&format!(
                "        permission {}\n",
                match g.permission {
                    crate::config::Permission::ReadOnly => "read-only",
                    crate::config::Permission::ReadWrite => "read-write",
                }
            ));
            sys.push_str("    }\n");
        }
        // Who may authenticate against this box, and where those accounts live.
        // Left out, a configuration copied to a second appliance arrived with no
        // directory at all and fell back to whatever local accounts came with
        // it — an authentication setting that disappears is worse than one that
        // is wrong, because nothing about the copy looks incomplete.
        if !draft.aaa.is_empty() {
            sys.push_str("    aaa {\n");
            for r in &draft.aaa.radius {
                sys.push_str(&format!("        radius {} {{\n", r.server));
                sys.push_str(&format!("            secret {}\n", r.secret));
                if let Some(p) = r.port {
                    sys.push_str(&format!("            port {p}\n"));
                }
                if let Some(t) = r.timeout {
                    sys.push_str(&format!("            timeout {t}\n"));
                }
                sys.push_str("        }\n");
            }
            for l in &draft.aaa.ldap {
                sys.push_str(&format!("        ldap {} {{\n", l.server));
                sys.push_str(&format!("            base-dn {}\n", l.base_dn));
                if let Some(a) = &l.user_attribute {
                    sys.push_str(&format!("            user-attribute {a}\n"));
                }
                if let Some(t) = &l.tls {
                    sys.push_str(&format!("            tls {t}\n"));
                }
                if let Some(p) = l.port {
                    sys.push_str(&format!("            port {p}\n"));
                }
                if let Some(t) = l.timeout {
                    sys.push_str(&format!("            timeout {t}\n"));
                }
                sys.push_str("        }\n");
            }
            for t in &draft.aaa.tacacs {
                sys.push_str(&format!("        tacacs {} {{\n", t.server));
                sys.push_str(&format!("            secret {}\n", t.secret));
                if let Some(p) = t.port {
                    sys.push_str(&format!("            port {p}\n"));
                }
                if let Some(x) = t.timeout {
                    sys.push_str(&format!("            timeout {x}\n"));
                }
                sys.push_str("        }\n");
            }
            if let Some(g) = &draft.aaa.default_group {
                sys.push_str(&format!("        default-group {g}\n"));
            }
            sys.push_str("    }\n");
        }
        if !draft.metrics.is_default() {
            sys.push_str("    metrics {\n");
            sys.push_str("        enable true\n");
            sys.push_str("    }\n");
        }
        if draft.console.device.is_some() || draft.console.speed.is_some() {
            sys.push_str("    console {\n");
            if let Some(d) = &draft.console.device {
                sys.push_str(&format!("        device {d}\n"));
            }
            if let Some(s) = draft.console.speed {
                sys.push_str(&format!("        speed {s}\n"));
            }
            sys.push_str("    }\n");
        }
        if cs_set {
            sys.push_str("    config-sync {\n");
            if !cs.peers.is_empty() {
                sys.push_str(&format!("        peer {}\n", cs.peers.join(",")));
            }
            if let Some(pin) = &cs.peer_fingerprint {
                sys.push_str(&format!("        peer-fingerprint {pin}\n"));
            }
            if let Some(s) = &cs.secret {
                sys.push_str(&format!("        secret {s}\n"));
            }
            sys.push_str("    }\n");
        }
        if cts_set {
            sys.push_str("    conntrack-sync {\n");
            if let Some(l) = &cts.listen {
                sys.push_str(&format!("        listen {l}\n"));
            }
            if !cts.peers.is_empty() {
                sys.push_str(&format!("        peer {}\n", cts.peers.join(",")));
            }
            if let Some(iv) = cts.interval {
                sys.push_str(&format!("        interval {iv}\n"));
            }
            sys.push_str("    }\n");
        }
        if !sys.is_empty() {
            out.push_str("system {\n");
            out.push_str(&sys);
            out.push_str("}\n");
        }
    }
    // Interfaces are top-level (like VyOS), between `system` and `firewall`.
    //
    // A bare interface that another one *enslaves* — a bridge port, a bond
    // member, a VLAN/tunnel parent — is not an unconfigured placeholder even
    // though it carries no settings of its own: it is the declaration the
    // member reference is checked against. Dropped from the rendering, the
    // commands rebuilt a bridge whose members did not exist, and the copy would
    // not commit.
    // An interface another one names (bond member, VLAN parent) or that
    // shortest path bridging names (a port of the bridge) is configuration
    // even with nothing set on it: dropping it would leave the name dangling.
    let spb_ports = draft.spb.interfaces.iter().map(|p| p.name.as_str()).chain(
        draft
            .spb
            .services
            .iter()
            .flat_map(|s| &s.attachments)
            .chain(draft.spb.bvids.iter().flat_map(|b| &b.attachments))
            .map(|a| a.interface.as_str()),
    );
    let enslaved: BTreeSet<&str> = draft
        .interfaces
        .iter()
        .flat_map(|(_, i)| {
            i.members
                .iter()
                .map(String::as_str)
                .chain(i.parent.as_deref())
        })
        .chain(spb_ports)
        .collect();
    for (name, i) in &draft.interfaces {
        if !want("interface") {
            break;
        }
        if skip_empty_ifaces
            && !enslaved.contains(name.as_str())
            && i.description.is_none()
            && i.disabled != Some(true)
            && i.zone.is_none()
            && i.address.is_none()
            && i.address6.is_none()
            && i.pd_from.is_none()
            && i.pd_subnet.is_none()
            && i.parent.is_none()
            && i.vlan.is_none()
            && i.vlan_protocol.is_none()
            && i.macvlan_mode.is_none()
            && i.dhcp_server.is_none()
            && i.router_advert.is_none()
            && i.if_type.is_none()
            && i.members.is_empty()
            && i.bond_mode.is_none()
            && i.vlan_aware.is_none()
            && i.vlan_tagged.is_empty()
            && i.vlan_untagged.is_none()
            && i.mtu.is_none()
            && i.mac.is_none()
            && i.local.is_none()
            && i.remote.is_none()
            && i.tunnel_key.is_none()
            && i.ttl.is_none()
            && i.qos.is_none()
            && i.pppoe.is_none()
            && i.hw_id.is_none()
            && i.offload.is_empty()
            // Port security (B12) and the ingress policer (B13) were missing
            // here for the same reason `mss` was: a port whose only setting is
            // the MAC it is bound to, the addresses it may send from, or its
            // ceiling in megabits is configured — and rendered as nothing, so
            // every copy of the configuration lost the binding that was the
            // whole point of the port.
            && i.bind_mac.is_none()
            && i.bind_addresses.is_empty()
            && i.ingress_limit.is_none()
            // `mss` was missing here: an interface whose only setting was a clamp
            // rendered as nothing at all, so the setting the previous commit
            // taught `show configuration commands` to print was still dropped
            // whenever it stood alone.
            && i.mss.is_none()
            && i.vti_key.is_none()
            && i.wireless.is_none()
            && i.wwan.is_none()
            && i.ethernet.is_empty()
            && i.bridge.is_empty()
            && i.bridge_port.is_empty()
            && i.bond.is_empty()
            && i.mirror_ingress.is_none()
            && i.mirror_egress.is_none()
            && i.ip.is_empty()
            && i.ipv6.is_empty()
            && i.dhcp.is_empty()
            && i.dhcpv6.is_empty()
        {
            continue;
        }
        out.push_str(&format!("interface {name} {{\n"));
        if let Some(desc) = &i.description {
            out.push_str(&format!("    description {desc}\n"));
        }
        if i.disabled == Some(true) {
            out.push_str("    disabled true\n");
        }
        if let Some(ty) = i.if_type {
            let s = match ty {
                IfaceType::Bridge => "bridge",
                IfaceType::Bond => "bond",
                IfaceType::Dummy => "dummy",
                IfaceType::Wireguard => "wireguard",
                IfaceType::Pppoe => "pppoe",
                IfaceType::Gre => "gre",
                IfaceType::Ipip => "ipip",
                IfaceType::Gretap => "gretap",
                IfaceType::Macvlan => "macvlan",
                IfaceType::Macsec => "macsec",
                IfaceType::L2tpv3 => "l2tpv3",
                IfaceType::Vti => "vti",
                IfaceType::Wireless => "wireless",
                IfaceType::Wwan => "wwan",
            };
            out.push_str(&format!("    type {s}\n"));
        }
        if let Some(h) = &i.hw_id {
            out.push_str(&format!("    hw-id {h}\n"));
        }
        for (feature, on) in &i.offload {
            out.push_str(&format!("    offload {feature} {on}\n"));
        }
        if let Some(z) = &i.zone {
            out.push_str(&format!("    zone {z}\n"));
        }
        if let Some(a) = &i.address {
            out.push_str(&format!("    address {a}\n"));
        }
        if let Some(a6) = &i.address6 {
            out.push_str(&format!("    address6 {a6}\n"));
        }
        if let Some(mbit) = i.ingress_limit {
            out.push_str(&format!("    ingress-limit {mbit}\n"));
        }
        if let Some(m) = &i.bind_mac {
            out.push_str(&format!("    port-security mac {m}\n"));
        }
        for a in &i.bind_addresses {
            out.push_str(&format!("    port-security address {a}\n"));
        }
        if let Some(up) = &i.pd_from {
            out.push_str(&format!("    pd-from {up}\n"));
        }
        if let Some(id) = i.pd_subnet {
            out.push_str(&format!("    pd-subnet {id}\n"));
        }
        for m in &i.members {
            out.push_str(&format!("    member {m}\n"));
        }
        if let Some(mode) = &i.bond_mode {
            out.push_str(&format!("    bond-mode {mode}\n"));
        }
        if let Some(aware) = i.vlan_aware {
            out.push_str(&format!("    vlan-aware {aware}\n"));
        }
        if !i.vlan_tagged.is_empty() {
            let ids = i
                .vlan_tagged
                .iter()
                .map(|v| v.to_string())
                .collect::<Vec<_>>()
                .join(",");
            out.push_str(&format!("    vlan-tagged {ids}\n"));
        }
        if let Some(u) = i.vlan_untagged {
            out.push_str(&format!("    vlan-untagged {u}\n"));
        }
        if let Some(mtu) = i.mtu {
            out.push_str(&format!("    mtu {mtu}\n"));
        }
        // The MSS clamp travels with the link it clamps. A tunnel without it
        // carries small traffic fine and hangs on anything large, which is the
        // hardest failure on this list to recognise from the symptom.
        if let Some(mss) = &i.mss {
            out.push_str(&format!("    mss {mss}\n"));
        }
        if let Some(mac) = &i.mac {
            out.push_str(&format!("    mac {mac}\n"));
        }
        if let Some(k) = i.vti_key {
            out.push_str(&format!("    vti-key {k}\n"));
        }
        if let Some(w) = &i.wwan {
            for (val, kw) in [
                (&w.apn, "apn"),
                (&w.username, "username"),
                (&w.password, "password"),
                (&w.pin, "pin"),
                (&w.ip_type, "ip-type"),
            ] {
                if let Some(v) = val {
                    out.push_str(&format!("    wwan {kw} {v}\n"));
                }
            }
        }
        if let Some(w) = &i.wireless {
            // `mode` and `ssid` are required on the committed type but optional
            // in the draft, so a half-built radio still renders what it has.
            for (val, kw) in [(&w.mode, "mode"), (&w.ssid, "ssid")] {
                if let Some(v) = val {
                    out.push_str(&format!("    wireless {kw} {v}\n"));
                }
            }
            if let Some(c) = &w.country {
                out.push_str(&format!("    wireless country {c}\n"));
            }
            if let Some(c) = w.channel {
                out.push_str(&format!("    wireless channel {c}\n"));
            }
            if let Some(b) = &w.band {
                out.push_str(&format!("    wireless band {b}\n"));
            }
            for (on, kw) in [
                (w.hide_ssid, "hide-ssid"),
                (w.isolate_stations, "isolate-stations"),
            ] {
                if on {
                    out.push_str(&format!("    wireless {kw} true\n"));
                }
            }
            if let Some(n) = w.max_stations {
                out.push_str(&format!("    wireless max-stations {n}\n"));
            }
            if let Some(m) = &w.wpa_mode {
                out.push_str(&format!("    wireless wpa mode {m}\n"));
            }
            if let Some(p) = &w.wpa_passphrase {
                out.push_str(&format!("    wireless wpa passphrase {p}\n"));
            }
        }
        {
            let e = &i.ethernet;
            for (val, kw) in [
                (e.speed, "speed"),
                (e.rx_ring, "rx-ring"),
                (e.tx_ring, "tx-ring"),
                (e.rx_usecs, "rx-usecs"),
                (e.tx_usecs, "tx-usecs"),
            ] {
                if let Some(v) = val {
                    out.push_str(&format!("    ethernet {kw} {v}\n"));
                }
            }
            if let Some(d) = &e.duplex {
                out.push_str(&format!("    ethernet duplex {d}\n"));
            }
            for (on, kw) in [
                (e.adaptive_rx, "adaptive-rx"),
                (e.adaptive_tx, "adaptive-tx"),
            ] {
                if on {
                    out.push_str(&format!("    ethernet {kw} true\n"));
                }
            }
        }
        {
            let b = &i.bridge;
            for (on, kw) in [
                (b.stp, "stp"),
                (b.igmp_snooping, "igmp-snooping"),
                (b.igmp_querier, "igmp-querier"),
            ] {
                if on {
                    out.push_str(&format!("    bridge {kw} true\n"));
                }
            }
            if let Some(p) = b.priority {
                out.push_str(&format!("    bridge priority {p}\n"));
            }
            for (val, kw) in [
                (b.hello_time, "hello-time"),
                (b.max_age, "max-age"),
                (b.forward_delay, "forward-delay"),
                (b.ageing_time, "ageing-time"),
            ] {
                if let Some(v) = val {
                    out.push_str(&format!("    bridge {kw} {v}\n"));
                }
            }
        }
        {
            let p = &i.bridge_port;
            if let Some(c) = p.cost {
                out.push_str(&format!("    bridge-port cost {c}\n"));
            }
            if let Some(v) = p.priority {
                out.push_str(&format!("    bridge-port priority {v}\n"));
            }
            if let Some(l) = p.learning {
                out.push_str(&format!("    bridge-port learning {l}\n"));
            }
        }
        {
            let b = &i.bond;
            for (val, kw) in [
                (&b.hash_policy, "hash-policy"),
                (&b.lacp_rate, "lacp-rate"),
                (&b.primary, "primary"),
            ] {
                if let Some(v) = val {
                    out.push_str(&format!("    bond {kw} {v}\n"));
                }
            }
            if let Some(n) = b.min_links {
                out.push_str(&format!("    bond min-links {n}\n"));
            }
            for (val, kw) in [
                (b.mii_interval, "mii-interval"),
                (b.arp_interval, "arp-interval"),
            ] {
                if let Some(v) = val {
                    out.push_str(&format!("    bond {kw} {v}\n"));
                }
            }
            for t in &b.arp_target {
                out.push_str(&format!("    bond arp-target {t}\n"));
            }
        }
        if let Some(dst) = &i.mirror_ingress {
            out.push_str(&format!("    mirror-ingress {dst}\n"));
        }
        if let Some(dst) = &i.mirror_egress {
            out.push_str(&format!("    mirror-egress {dst}\n"));
        }
        // Per-link kernel behaviour and DHCP-client identity. Only what departs
        // from the kernel's own default is written, so an interface that was
        // never told any of this renders exactly as before.
        {
            let p = &i.ip;
            for (on, kw) in [
                (p.disable_forwarding, "disable-forwarding"),
                (p.proxy_arp, "proxy-arp"),
                (p.proxy_arp_pvlan, "proxy-arp-pvlan"),
                (p.arp_filter, "arp-filter"),
                (p.arp_accept, "arp-accept"),
                (p.arp_announce, "arp-announce"),
                (p.arp_ignore, "arp-ignore"),
                (p.directed_broadcast, "directed-broadcast"),
            ] {
                if on {
                    out.push_str(&format!("    ip {kw} true\n"));
                }
            }
            if let Some(t) = p.arp_cache_timeout {
                out.push_str(&format!("    ip arp-cache-timeout {t}\n"));
            }
        }
        {
            let p = &i.ipv6;
            for (on, kw) in [
                (p.disable_forwarding, "disable-forwarding"),
                (p.no_link_local, "no-link-local"),
            ] {
                if on {
                    out.push_str(&format!("    ipv6 {kw} true\n"));
                }
            }
            if let Some(n) = p.dad_transmits {
                out.push_str(&format!("    ipv6 dad-transmits {n}\n"));
            }
            if let Some(n) = p.accept_dad {
                out.push_str(&format!("    ipv6 accept-dad {n}\n"));
            }
        }
        {
            let d = &i.dhcp;
            for (val, kw) in [
                (&d.client_id, "client-id"),
                (&d.duid, "duid"),
                (&d.host_name, "host-name"),
                (&d.vendor_class_id, "vendor-class-id"),
                (&d.user_class, "user-class"),
            ] {
                if let Some(v) = val {
                    out.push_str(&format!("    dhcp {kw} {v}\n"));
                }
            }
            if d.no_default_route {
                out.push_str("    dhcp no-default-route true\n");
            }
            if let Some(m) = d.default_route_distance {
                out.push_str(&format!("    dhcp default-route-distance {m}\n"));
            }
            for r in &d.reject {
                out.push_str(&format!("    dhcp reject {r}\n"));
            }
        }
        {
            let d = &i.dhcpv6;
            if let Some(duid) = &d.duid {
                out.push_str(&format!("    dhcpv6 duid {duid}\n"));
            }
            for (on, kw) in [
                (d.rapid_commit, "rapid-commit"),
                (d.parameters_only, "parameters-only"),
                (d.no_release, "no-release"),
            ] {
                if on {
                    out.push_str(&format!("    dhcpv6 {kw} true\n"));
                }
            }
        }
        if let Some(local) = &i.local {
            out.push_str(&format!("    local {local}\n"));
        }
        if let Some(remote) = &i.remote {
            out.push_str(&format!("    remote {remote}\n"));
        }
        if let Some(key) = i.tunnel_key {
            out.push_str(&format!("    key {key}\n"));
        }
        if let Some(ttl) = i.ttl {
            out.push_str(&format!("    ttl {ttl}\n"));
        }
        if let Some(p) = &i.parent {
            out.push_str(&format!("    parent {p}\n"));
        }
        if let Some(v) = i.vlan {
            out.push_str(&format!("    vlan {v}\n"));
        }
        if let Some(proto) = &i.vlan_protocol {
            out.push_str(&format!("    vlan-protocol {proto}\n"));
        }
        if let Some(mode) = &i.macvlan_mode {
            out.push_str(&format!("    macvlan-mode {mode}\n"));
        }
        if let Some(key) = &i.macsec_key {
            out.push_str(&format!("    macsec-key {key}\n"));
        }
        if let Some(peer) = &i.macsec_peer {
            out.push_str(&format!("    macsec-peer {peer}\n"));
        }
        if let Some(q) = &i.qos {
            out.push_str("    qos {\n");
            // The discipline that takes effect, also when none was named.
            let s = match q.discipline.unwrap_or_default() {
                QosDiscipline::Cake => "cake",
                QosDiscipline::FqCodel => "fq_codel",
            };
            out.push_str(&format!("        discipline {s}\n"));
            if let Some(bw) = &q.bandwidth {
                out.push_str(&format!("        bandwidth {bw}\n"));
            }
            if let Some(rtt) = &q.rtt {
                out.push_str(&format!("        rtt {rtt}\n"));
            }
            if q.nat {
                out.push_str("        nat true\n");
            }
            if q.ack_filter {
                out.push_str("        ack-filter true\n");
            }
            if let Some(ds) = &q.diffserv {
                out.push_str(&format!("        diffserv {ds}\n"));
            }
            if let Some(t) = &q.target {
                out.push_str(&format!("        target {t}\n"));
            }
            if let Some(iv) = &q.interval {
                out.push_str(&format!("        interval {iv}\n"));
            }
            if let Some(l) = q.limit {
                out.push_str(&format!("        limit {l}\n"));
            }
            out.push_str("    }\n");
        }
        if let Some(p) = &i.pppoe {
            out.push_str("    pppoe {\n");
            if let Some(u) = &p.username {
                out.push_str(&format!("        username {u}\n"));
            }
            if let Some(pw) = &p.password {
                out.push_str(&format!("        password {pw}\n"));
            }
            if let Some(sn) = &p.service_name {
                out.push_str(&format!("        service-name {sn}\n"));
            }
            if let Some(ac) = &p.ac_name {
                out.push_str(&format!("        ac-name {ac}\n"));
            }
            if let Some(mru) = p.mru {
                out.push_str(&format!("        mru {mru}\n"));
            }
            out.push_str("    }\n");
        }
        if let Some(d) = &i.dhcp_server {
            out.push_str("    dhcp-server {\n");
            // The switch itself, printed even though the block already implies
            // it. A server left on its defaults rendered as a block with no
            // lines inside, and a block with no lines flattens to no command at
            // all — so a configuration copied off the box arrived with no DHCP
            // server on that interface and nothing to say one had been asked
            // for.
            out.push_str("        enable\n");
            if let Some(off) = d.pool_offset {
                out.push_str(&format!("        pool-offset {off}\n"));
            }
            if let Some(size) = d.pool_size {
                out.push_str(&format!("        pool-size {size}\n"));
            }
            if !d.dns.is_empty() {
                out.push_str(&format!("        dns {}\n", d.dns.join(",")));
            }
            if let Some(lease) = d.lease_time {
                out.push_str(&format!("        lease-time {lease}\n"));
            }
            if let Some(gw) = &d.default_router {
                out.push_str(&format!("        default-router {gw}\n"));
            }
            if let Some(dom) = &d.domain {
                out.push_str(&format!("        domain {dom}\n"));
            }
            for (lname, l) in &d.static_mappings {
                out.push_str(&format!("        static-mapping {lname} {{\n"));
                if let Some(mac) = &l.mac {
                    out.push_str(&format!("            mac {mac}\n"));
                }
                if let Some(ip) = &l.ip {
                    out.push_str(&format!("            ip {ip}\n"));
                }
                out.push_str("        }\n");
            }
            out.push_str("    }\n");
        }
        if let Some(r) = &i.router_advert {
            out.push_str("    router-advert {\n");
            // As with `dhcp-server` above: an advertiser on its defaults is a
            // block with nothing in it, which flattens to nothing, and the copy
            // of the configuration hands IPv6 hosts no addresses.
            out.push_str("        enable\n");
            if !r.prefixes.is_empty() {
                out.push_str(&format!("        prefix {}\n", r.prefixes.join(",")));
            }
            if !r.dns.is_empty() {
                out.push_str(&format!("        dns {}\n", r.dns.join(",")));
            }
            if r.managed {
                out.push_str("        managed true\n");
            }
            if r.other_config {
                out.push_str("        other-config true\n");
            }
            if let Some(life) = r.router_lifetime {
                out.push_str(&format!("        router-lifetime {life}\n"));
            }
            if let Some(pool) = &r.dhcp6_pool {
                out.push_str("        dhcp6-pool {\n");
                out.push_str(&format!("            start {}\n", pool.start));
                out.push_str(&format!("            end {}\n", pool.end));
                if let Some(lease) = pool.lease_time {
                    out.push_str(&format!("            lease-time {lease}\n"));
                }
                out.push_str("        }\n");
            }
            out.push_str("    }\n");
        }
        out.push_str("}\n");
    }

    // The firewall (filtering) is nested under one `firewall { … }` node
    // (VyOS-style): `global` (the defaults), then `zone` and `rule` sub-trees.
    // NAT (translation) is rendered separately, below.
    let mut fwi = String::new(); // inner body, indented one level
    let fw = &draft.firewall;
    if !fw.conntrack.is_default()
        || fw.stateful.is_some()
        || fw.block_icmp.is_some()
        || fw.default_action.is_some()
        || fw.log.is_some()
        || fw.fail_closed.is_some()
        || fw.source_validation.is_some()
        || !fw.geoip_block.is_empty()
        || !fw.blocklist.is_empty()
    {
        fwi.push_str("    global {\n");
        if let Some(s) = fw.stateful {
            fwi.push_str(&format!("        stateful {s}\n"));
        }
        if let Some(b) = fw.block_icmp {
            fwi.push_str(&format!("        block-icmp {b}\n"));
        }
        if let Some(a) = fw.default_action {
            fwi.push_str(&format!("        default-action {}\n", action_str(a)));
        }
        if let Some(l) = fw.log {
            fwi.push_str(&format!("        log {l}\n"));
        }
        if let Some(f) = fw.fail_closed {
            fwi.push_str(&format!("        fail-closed {f}\n"));
        }
        if let Some(v) = fw.source_validation {
            fwi.push_str(&format!("        source-validation {}\n", v.as_str()));
        }
        for cc in &fw.geoip_block {
            fwi.push_str(&format!("        geoip-block {cc}\n"));
        }
        for e in &fw.blocklist {
            fwi.push_str(&format!("        block {e}\n"));
        }
        if !fw.conntrack.is_default() {
            fwi.push_str("        conntrack {\n");
            for (field, value) in fw.conntrack.entries() {
                fwi.push_str(&format!("            {field} {value}\n"));
            }
            fwi.push_str("        }\n");
        }
        fwi.push_str("    }\n");
    }
    // C15 SYN proxy — at firewall level, not under `global`: it names specific
    // services rather than setting a posture everything inherits.
    for sp in &draft.firewall.syn_protect {
        match sp.mss {
            Some(mss) => fwi.push_str(&format!("    syn-protect {} mss {mss}\n", sp.port)),
            None => fwi.push_str(&format!("    syn-protect {}\n", sp.port)),
        }
    }
    for (name, z) in &draft.zones {
        fwi.push_str(&format!("    zone {name} {{\n"));
        if z.local {
            fwi.push_str("        local true\n");
        }
        if let Some(desc) = &z.description {
            fwi.push_str(&format!("        description {desc}\n"));
        }
        if let Some(s) = z.stateful {
            fwi.push_str(&format!("        stateful {s}\n"));
        }
        if let Some(b) = z.block_icmp {
            fwi.push_str(&format!("        block-icmp {b}\n"));
        }
        if let Some(a) = z.default_action {
            fwi.push_str(&format!("        default-action {}\n", action_str(a)));
        }
        if let Some(l) = z.log {
            fwi.push_str(&format!("        log {l}\n"));
        }
        if let Some(v) = z.source_validation {
            fwi.push_str(&format!("        source-validation {}\n", v.as_str()));
        }
        for cc in &z.geoip_block {
            fwi.push_str(&format!("        geoip-block {cc}\n"));
        }
        for e in &z.blocklist {
            fwi.push_str(&format!("        block {e}\n"));
        }
        fwi.push_str("    }\n");
    }
    if !draft.groups.address.is_empty()
        || !draft.groups.port.is_empty()
        || !draft.groups.domain.is_empty()
        || !draft.groups.mac.is_empty()
        || !draft.groups.interface.is_empty()
        || !draft.groups.feed.is_empty()
        || !draft.groups.user.is_empty()
    {
        fwi.push_str("    group {\n");
        for (name, members) in &draft.groups.address {
            fwi.push_str(&format!("        address-group {name} {{\n"));
            if !members.is_empty() {
                fwi.push_str(&format!("            address {}\n", members.join(",")));
            }
            fwi.push_str("        }\n");
        }
        for (name, domains) in &draft.groups.domain {
            fwi.push_str(&format!("        domain-group {name} {{\n"));
            if !domains.is_empty() {
                fwi.push_str(&format!("            domain {}\n", domains.join(",")));
            }
            fwi.push_str("        }\n");
        }
        for (name, specs) in &draft.groups.port {
            fwi.push_str(&format!("        port-group {name} {{\n"));
            if !specs.is_empty() {
                let ports: Vec<String> = specs.iter().map(PortSpec::to_string).collect();
                fwi.push_str(&format!("            port {}\n", ports.join(",")));
            }
            fwi.push_str("        }\n");
        }
        for (name, members) in &draft.groups.interface {
            fwi.push_str(&format!("        interface-group {name} {{\n"));
            if !members.is_empty() {
                fwi.push_str(&format!("            interface {}\n", members.join(",")));
            }
            fwi.push_str("        }\n");
        }
        for (name, macs) in &draft.groups.mac {
            fwi.push_str(&format!("        mac-group {name} {{\n"));
            if !macs.is_empty() {
                fwi.push_str(&format!("            mac {}\n", macs.join(",")));
            }
            fwi.push_str("        }\n");
        }
        for (name, urls) in &draft.groups.feed {
            fwi.push_str(&format!("        feed-group {name} {{\n"));
            if !urls.is_empty() {
                fwi.push_str(&format!("            url {}\n", urls.join(",")));
            }
            fwi.push_str("        }\n");
        }
        for (name, users) in &draft.groups.user {
            fwi.push_str(&format!("        user-group {name} {{\n"));
            if !users.is_empty() {
                fwi.push_str(&format!("            user {}\n", users.join(",")));
            }
            fwi.push_str("        }\n");
        }
        fwi.push_str("    }\n");
    }
    for (name, r) in &draft.rules {
        fwi.push_str(&format!("    rule {name} {{\n"));
        if let Some(desc) = &r.description {
            fwi.push_str(&format!("        description {desc}\n"));
        }
        if r.disabled == Some(true) {
            fwi.push_str("        disabled true\n");
        }
        if let Some(z) = &r.from {
            fwi.push_str(&format!("        from {z}\n"));
        }
        if let Some(z) = &r.to {
            fwi.push_str(&format!("        to {z}\n"));
        }
        if let Some(a) = r.action {
            fwi.push_str(&format!("        action {}\n", action_str(a)));
        }
        if let Some(p) = r.proto {
            fwi.push_str(&format!("        proto {}\n", proto_str(p)));
        }
        // One line, comma-joined: the setter replaces the whole list, so two
        // `port` lines would round-trip to whichever came last.
        if !r.port.is_empty() {
            let ports: Vec<String> = r.port.iter().map(|p| p.to_string()).collect();
            fwi.push_str(&format!("        port {}\n", ports.join(",")));
        }
        if let Some(t) = &r.icmp_type {
            fwi.push_str(&format!("        icmp-type {t}\n"));
        }
        if let Some(g) = &r.source_mac_group {
            fwi.push_str(&format!("        source-mac-group {g}\n"));
        }
        if let Some(g) = &r.interface_group {
            fwi.push_str(&format!("        interface-group {g}\n"));
        }
        if let Some(f) = &r.family {
            fwi.push_str(&format!("        family {f}\n"));
        }
        if let Some(d) = &r.direction {
            fwi.push_str(&format!("        direction {d}\n"));
        }
        if let Some(l) = r.log {
            fwi.push_str(&format!("        log {l}\n"));
        }
        if let Some(s) = &r.source {
            fwi.push_str(&format!("        source {s}\n"));
        }
        if let Some(g) = &r.source_group {
            fwi.push_str(&format!("        source-group {g}\n"));
        }
        if let Some(d) = &r.destination {
            fwi.push_str(&format!("        destination {d}\n"));
        }
        if let Some(g) = &r.destination_group {
            fwi.push_str(&format!("        destination-group {g}\n"));
        }
        if let Some(l) = r.limit {
            fwi.push_str(&format!("        limit {l}\n"));
        }
        if let Some(b) = r.burst {
            fwi.push_str(&format!("        burst {b}\n"));
        }
        if let Some(g) = &r.port_group {
            fwi.push_str(&format!("        port-group {g}\n"));
        }
        if let Some(s) = &r.schedule {
            fwi.push_str("        schedule {\n");
            if !s.days.is_empty() {
                let days = s
                    .days
                    .iter()
                    .map(|d| d.calendar().to_lowercase())
                    .collect::<Vec<_>>()
                    .join(",");
                fwi.push_str(&format!("            days {days}\n"));
            }
            if !s.start.is_empty() {
                fwi.push_str(&format!("            start {}\n", s.start));
            }
            if !s.end.is_empty() {
                fwi.push_str(&format!("            end {}\n", s.end));
            }
            fwi.push_str("        }\n");
        }
        fwi.push_str("    }\n");
    }
    if want("firewall") && !fwi.is_empty() {
        out.push_str("firewall {\n");
        out.push_str(&fwi);
        out.push_str("}\n");
    }

    // Load-balanced services (C22) — one top-level node per service.
    if want("load-balancer") {
        for (name, l) in &draft.load_balancers {
            out.push_str(&format!("load-balancer {name} {{\n"));
            if let Some(desc) = &l.description {
                out.push_str(&format!("    description {desc}\n"));
            }
            if l.disabled == Some(true) {
                out.push_str("    disabled true\n");
            }
            if let Some(z) = &l.zone {
                out.push_str(&format!("    zone {z}\n"));
            }
            if let Some(v) = &l.vip {
                out.push_str(&format!("    vip {v}\n"));
            }
            if let Some(p) = l.proto {
                out.push_str(&format!("    proto {}\n", proto_str(p)));
            }
            if let Some(p) = l.port {
                out.push_str(&format!("    port {p}\n"));
            }
            for b in &l.backends {
                out.push_str(&format!("    backend {b}\n"));
            }
            out.push_str("}\n");
        }
    }

    // NAT is its own top-level node (address translation, not filtering), split
    // into `source` (masquerade) and `destination` (port-forward) sub-trees.
    let mut nati = String::new();
    for (name, s) in &draft.nat_source {
        nati.push_str(&format!("    source {name} {{\n"));
        if let Some(address) = &s.to {
            nati.push_str(&format!("        to {address}\n"));
        }
        if let Some(desc) = &s.description {
            nati.push_str(&format!("        description {desc}\n"));
        }
        if s.disabled == Some(true) {
            nati.push_str("        disabled true\n");
        }
        if let Some(z) = &s.zone {
            nati.push_str(&format!("        zone {z}\n"));
        }
        // Deterministic CGNAT is the difference between "this rule masquerades"
        // and "this rule hands each inside address its own block of ports".
        // Leaving it out of the document meant every reader of the document —
        // the console, a copied config, a diff — saw a plain masquerade.
        if let Some(n) = s.cgnat_block_size {
            nati.push_str(&format!("        cgnat-block-size {n}\n"));
        }
        if let Some(n) = s.cgnat_base_port {
            nati.push_str(&format!("        cgnat-base-port {n}\n"));
        }
        nati.push_str("    }\n");
    }
    for (name, d) in &draft.nat_destination {
        nati.push_str(&format!("    destination {name} {{\n"));
        if let Some(desc) = &d.description {
            nati.push_str(&format!("        description {desc}\n"));
        }
        if d.disabled == Some(true) {
            nati.push_str("        disabled true\n");
        }
        if let Some(z) = &d.zone {
            nati.push_str(&format!("        zone {z}\n"));
        }
        if let Some(p) = d.proto {
            nati.push_str(&format!("        proto {}\n", proto_str(p)));
        }
        if let Some(p) = d.port {
            nati.push_str(&format!("        port {p}\n"));
        }
        if let Some(t) = &d.to {
            nati.push_str(&format!("        to {t}\n"));
        }
        if d.hairpin {
            nati.push_str("        hairpin true\n");
        }
        nati.push_str("    }\n");
    }
    // NPTv6 (roadmap C16) — one named sub-tree per prefix-translation rule.
    for (name, d) in &draft.nat_npt66 {
        nati.push_str(&format!("    npt66 {name} {{\n"));
        if let Some(desc) = &d.description {
            nati.push_str(&format!("        description {desc}\n"));
        }
        if let Some(i) = &d.interface {
            nati.push_str(&format!("        interface {i}\n"));
        }
        if let Some(i) = &d.internal {
            nati.push_str(&format!("        internal {i}\n"));
        }
        if let Some(e) = &d.external {
            nati.push_str(&format!("        external {e}\n"));
        }
        nati.push_str("    }\n");
    }
    // NAT64 + DNS64 (roadmap C10) — a single-instance sub-tree under nat.
    let n64 = &draft.nat64;
    if n64.enabled.is_some()
        || n64.prefix.is_some()
        || n64.pool.is_some()
        || n64.interface.is_some()
        || n64.dns64.is_some()
    {
        nati.push_str("    nat64 {\n");
        if n64.enabled == Some(true) {
            nati.push_str("        enabled true\n");
        }
        if let Some(p) = &n64.prefix {
            nati.push_str(&format!("        prefix {p}\n"));
        }
        if let Some(p) = &n64.pool {
            nati.push_str(&format!("        pool {p}\n"));
        }
        if let Some(i) = &n64.interface {
            nati.push_str(&format!("        interface {i}\n"));
        }
        if n64.dns64 == Some(true) {
            nati.push_str("        dns64 true\n");
        }
        nati.push_str("    }\n");
    }
    if want("nat") && !nati.is_empty() {
        out.push_str("nat {\n");
        out.push_str(&nati);
        out.push_str("}\n");
    }

    // evpn { … } — its own top-level section, because one identity feeds both
    // the routing daemon and the data plane.
    if want("evpn") && !draft.evpn.is_empty() {
        let e = &draft.evpn;
        out.push_str("evpn {\n");
        if let Some(v) = &e.vtep_ip {
            out.push_str(&format!("    vtep-ip {v}\n"));
        }
        if let Some(v) = &e.underlay_interface {
            out.push_str(&format!("    underlay-interface {v}\n"));
        }
        if !e.additional_underlay_interfaces.is_empty() {
            out.push_str(&format!(
                "    additional-underlay-interface {}\n",
                e.additional_underlay_interfaces.join(",")
            ));
        }
        if let Some(v) = &e.encapsulation {
            out.push_str(&format!("    encapsulation {v}\n"));
        }
        if let Some(v) = e.udp_port {
            out.push_str(&format!("    udp-port {v}\n"));
        }
        if let Some(v) = e.mtu {
            out.push_str(&format!("    mtu {v}\n"));
        }
        if let Some(v) = &e.srv6_locator {
            out.push_str(&format!("    srv6-locator {v}\n"));
        }
        if let Some(v) = &e.srv6_source {
            out.push_str(&format!("    srv6-source {v}\n"));
        }
        if !e.srv6_peers.is_empty() {
            out.push_str(&format!("    srv6-peer {}\n", e.srv6_peers.join(",")));
        }
        for i in &e.instances {
            out.push_str(&format!("    instance {} {{\n", i.name));
            out.push_str(&format!("        evi {}\n", i.evi));
            out.push_str(&format!("        vni {}\n", i.vni));
            if let Some(rd) = &i.rd {
                out.push_str(&format!("        rd {rd}\n"));
            }
            // One line each, comma-joined: the setter appends, so a repeated
            // field round-trips as one command rather than several.
            for (k, list) in [
                ("rt-import", &i.rt_import),
                ("rt-export", &i.rt_export),
                ("interface", &i.interfaces),
                ("advertise-mac", &i.advertise_mac),
            ] {
                if !list.is_empty() {
                    out.push_str(&format!("        {k} {}\n", list.join(",")));
                }
            }
            out.push_str("    }\n");
        }
        for v in &e.ip_vrfs {
            out.push_str(&format!("    ip-vrf {} {{\n", v.name));
            out.push_str(&format!("        l3-vni {}\n", v.l3_vni));
            if let Some(rd) = &v.rd {
                out.push_str(&format!("        rd {rd}\n"));
            }
            for (k, list) in [
                ("rt-import", &v.rt_import),
                ("rt-export", &v.rt_export),
                ("advertise-prefix", &v.advertise_prefix),
            ] {
                if !list.is_empty() {
                    out.push_str(&format!("        {k} {}\n", list.join(",")));
                }
            }
            if let Some(mac) = &v.router_mac {
                out.push_str(&format!("        router-mac {mac}\n"));
            }
            out.push_str("    }\n");
        }
        out.push_str("}\n");
    }

    // protocols { … } — dynamic routing (Wren).
    let mut proto = String::new();
    if let Some(rid) = &draft.router_id {
        proto.push_str(&format!("    router-id {rid}\n"));
    }
    for (prefix, s) in &draft.statics {
        proto.push_str(&format!("    static {prefix} {{\n"));
        if let Some(v) = &s.via {
            proto.push_str(&format!("        via {v}\n"));
        }
        if let Some(d) = &s.dev {
            proto.push_str(&format!("        dev {d}\n"));
        }
        if let Some(m) = s.metric {
            proto.push_str(&format!("        metric {m}\n"));
        }
        if let Some(vrf) = &s.vrf {
            proto.push_str(&format!("        vrf {vrf}\n"));
        }
        // A blackhole route has no `via` and no `dev` — nowhere to send is the
        // whole point — so without this it rendered as a block with no fields,
        // which flattens to no `set` line at all and takes the route with it.
        if s.blackhole {
            proto.push_str("        blackhole true\n");
        }
        if let Some(d) = s.distance {
            proto.push_str(&format!("        distance {d}\n"));
        }
        proto.push_str("    }\n");
    }
    if !draft.ospf.is_empty() {
        proto.push_str("    ospf {\n");
        render_ospf_body(&mut proto, &draft.ospf, false);
        proto.push_str("    }\n");
    }
    if !draft.ospf3.is_empty() {
        proto.push_str("    ospf3 {\n");
        render_ospf_body(&mut proto, &draft.ospf3, true);
        proto.push_str("    }\n");
    }
    for (name, r) in [
        ("rip", &draft.rip),
        ("ripng", &draft.ripng),
        ("babel", &draft.babel),
    ] {
        if r.is_empty() {
            continue;
        }
        proto.push_str(&format!("    {name} {{\n"));
        for iface in &r.interfaces {
            proto.push_str(&format!("        interface {iface}\n"));
        }
        for (iface, rxcost) in &r.interface_costs {
            match rxcost {
                Some(cost) => {
                    proto.push_str(&format!(
                        "        interface {iface} {{\n            rxcost {cost}\n        }}\n"
                    ));
                }
                None => proto.push_str(&format!("        interface {iface}\n")),
            }
        }
        for net in &r.network {
            proto.push_str(&format!("        network {net}\n"));
        }
        if let Some(rid) = &r.router_id {
            proto.push_str(&format!("        router-id {rid}\n"));
        }
        for src in &r.redistribute {
            proto.push_str(&format!("        redistribute {src}\n"));
        }
        if let Some(m) = r.redistribute_metric {
            proto.push_str(&format!("        redistribute-metric {m}\n"));
        }
        for (limit, value) in [
            ("max-neighbors", r.max_neighbors),
            ("max-routes", r.max_routes),
            ("max-routes-per-neighbor", r.max_routes_per_neighbor),
        ] {
            if let Some(most) = value {
                proto.push_str(&format!("        {limit} {most}\n"));
            }
        }
        if r.bfd {
            proto.push_str("        bfd true\n");
        }
        if let Some(vrf) = &r.vrf {
            proto.push_str(&format!("        vrf {vrf}\n"));
        }
        proto.push_str("    }\n");
    }
    if !draft.isis.is_empty() {
        let i = &draft.isis;
        proto.push_str("    isis {\n");
        if let Some(s) = &i.system_id {
            proto.push_str(&format!("        system-id {s}\n"));
        }
        if let Some(a) = &i.area {
            proto.push_str(&format!("        area {a}\n"));
        }
        if let Some(l) = &i.level {
            proto.push_str(&format!("        level {l}\n"));
        }
        for iface in &i.interfaces {
            proto.push_str(&format!("        interface {iface}\n"));
        }
        if let Some(p) = i.priority {
            proto.push_str(&format!("        priority {p}\n"));
        }
        if let Some(m) = i.metric {
            proto.push_str(&format!("        metric {m}\n"));
        }
        if let Some(h) = i.hello_interval {
            proto.push_str(&format!("        hello-interval {h}\n"));
        }
        if let Some(nt) = &i.network_type {
            proto.push_str(&format!("        network-type {nt}\n"));
        }
        for src in &i.redistribute {
            proto.push_str(&format!("        redistribute {src}\n"));
        }
        if let Some(m) = i.redistribute_metric {
            proto.push_str(&format!("        redistribute-metric {m}\n"));
        }
        if i.l2_to_l1_leaking {
            proto.push_str("        l2-to-l1-leaking true\n");
        }
        if i.bfd {
            proto.push_str("        bfd true\n");
        }
        if let Some(t) = &i.auth_type {
            proto.push_str(&format!("        auth-type {t}\n"));
        }
        if let Some(k) = &i.auth_key {
            proto.push_str(&format!("        auth-key {k}\n"));
        }
        if let Some(id) = i.auth_key_id {
            proto.push_str(&format!("        auth-key-id {id}\n"));
        }
        if let Some(vrf) = &i.vrf {
            proto.push_str(&format!("        vrf {vrf}\n"));
        }
        proto.push_str("    }\n");
    }
    proto.push_str(&crate::spb_cli::show(&draft.spb));
    for (name, v) in &draft.vrrp {
        proto.push_str(&format!("    vrrp {name} {{\n"));
        if let Some(i) = &v.interface {
            proto.push_str(&format!("        interface {i}\n"));
        }
        if let Some(id) = v.vrid {
            proto.push_str(&format!("        vrid {id}\n"));
        }
        if let Some(p) = v.priority {
            proto.push_str(&format!("        priority {p}\n"));
        }
        if let Some(a) = v.advert_interval {
            proto.push_str(&format!("        advert-interval {a}\n"));
        }
        if let Some(p) = v.preempt {
            proto.push_str(&format!("        preempt {p}\n"));
        }
        if let Some(pl) = v.prefix_length {
            proto.push_str(&format!("        prefix-length {pl}\n"));
        }
        for t in &v.track_interfaces {
            proto.push_str(&format!("        track-interface {t}\n"));
        }
        if let Some(pd) = v.priority_decrement {
            proto.push_str(&format!("        priority-decrement {pd}\n"));
        }
        for a in &v.virtual_address {
            proto.push_str(&format!("        virtual-address {a}\n"));
        }
        if let Some(ai) = &v.address_interface {
            proto.push_str(&format!("        address-interface {ai}\n"));
        }
        proto.push_str("    }\n");
    }
    if !draft.bfd.is_empty() {
        let b = &draft.bfd;
        proto.push_str("    bfd {\n");
        if let Some(v) = b.min_tx {
            proto.push_str(&format!("        min-tx {v}\n"));
        }
        if let Some(v) = b.min_rx {
            proto.push_str(&format!("        min-rx {v}\n"));
        }
        if let Some(v) = b.detect_mult {
            proto.push_str(&format!("        detect-mult {v}\n"));
        }
        if let Some(v) = &b.auth_type {
            proto.push_str(&format!("        auth-type {v}\n"));
        }
        if let Some(v) = b.auth_key_id {
            proto.push_str(&format!("        auth-key-id {v}\n"));
        }
        if let Some(v) = &b.auth_key {
            proto.push_str(&format!("        auth-key {v}\n"));
        }
        if b.echo {
            proto.push_str("        echo true\n");
        }
        if let Some(v) = b.echo_interval {
            proto.push_str(&format!("        echo-interval {v}\n"));
        }
        if b.multihop != BfdMultihop::default() {
            let m = &b.multihop;
            proto.push_str("        multihop {\n");
            for (name, value) in [
                ("min-tx", m.min_tx),
                ("min-rx", m.min_rx),
                ("detect-mult", m.detect_mult.map(u32::from)),
            ] {
                if let Some(v) = value {
                    proto.push_str(&format!("            {name} {v}\n"));
                }
            }
            proto.push_str("        }\n");
        }
        proto.push_str("    }\n");
    }
    if !draft.multicast.is_empty() {
        let m = &draft.multicast;
        proto.push_str("    multicast {\n");
        if m.enabled {
            proto.push_str("        enabled true\n");
        }
        if let Some(v) = m.igmp {
            proto.push_str(&format!("        igmp {v}\n"));
        }
        if let Some(v) = m.mld {
            proto.push_str(&format!("        mld {v}\n"));
        }
        if let Some(v) = m.igmp_version {
            proto.push_str(&format!("        igmp-version {v}\n"));
        }
        if let Some(v) = m.robustness {
            proto.push_str(&format!("        robustness {v}\n"));
        }
        if let Some(v) = m.query_interval {
            proto.push_str(&format!("        query-interval {v}\n"));
        }
        if let Some(v) = m.query_response_interval {
            proto.push_str(&format!("        query-response-interval {v}\n"));
        }
        for (name, d) in &m.interfaces {
            proto.push_str(&format!("        interface {name} {{\n"));
            if let Some(role) = &d.role {
                proto.push_str(&format!("            role {role}\n"));
            }
            if let Some(v) = d.igmp_version {
                proto.push_str(&format!("            igmp-version {v}\n"));
            }
            proto.push_str("        }\n");
        }
        let p = &m.pim;
        if p.enabled
            || p.rp_address.is_some()
            || !p.interfaces.is_empty()
            || p.hello_interval.is_some()
            || p.spt_threshold.is_some()
        {
            proto.push_str("        pim {\n");
            if p.enabled {
                proto.push_str("            enabled true\n");
            }
            if let Some(rp) = &p.rp_address {
                proto.push_str(&format!("            rp-address {rp}\n"));
            }
            for i in &p.interfaces {
                proto.push_str(&format!("            interface {i}\n"));
            }
            if let Some(v) = p.hello_interval {
                proto.push_str(&format!("            hello-interval {v}\n"));
            }
            if let Some(v) = p.spt_threshold {
                proto.push_str(&format!("            spt-threshold {v}\n"));
            }
            proto.push_str("        }\n");
        }
        proto.push_str("    }\n");
    }
    for (name, v) in &draft.vrfs {
        proto.push_str(&format!("    vrf {name} {{\n"));
        if let Some(t) = v.table {
            proto.push_str(&format!("        table {t}\n"));
        }
        if let Some(rd) = &v.rd {
            proto.push_str(&format!("        rd {rd}\n"));
        }
        for iface in &v.interfaces {
            proto.push_str(&format!("        interface {iface}\n"));
        }
        if let Some(f) = &v.import {
            proto.push_str(&format!("        import {f}\n"));
        }
        if let Some(f) = &v.export {
            proto.push_str(&format!("        export {f}\n"));
        }
        proto.push_str("    }\n");
    }
    if !draft.export.is_empty() {
        let e = &draft.export;
        proto.push_str("    export {\n");
        for (proto_name, name) in [
            ("kernel", &e.kernel),
            ("bgp", &e.bgp),
            ("ospf", &e.ospf),
            ("rip", &e.rip),
            ("ripng", &e.ripng),
            ("babel", &e.babel),
            ("isis", &e.isis),
        ] {
            if let Some(name) = name {
                proto.push_str(&format!("        {proto_name} {name}\n"));
            }
        }
        proto.push_str("    }\n");
    }
    for (proto_name, name) in &draft.import {
        proto.push_str(&format!("    import {proto_name} {name}\n"));
    }
    if !draft.bgp.is_empty() {
        let b = &draft.bgp;
        proto.push_str("    bgp {\n");
        if let Some(a) = b.local_as {
            proto.push_str(&format!("        local-as {a}\n"));
        }
        if let Some(rid) = &b.router_id {
            proto.push_str(&format!("        router-id {rid}\n"));
        }
        if let Some(h) = b.hold_time {
            proto.push_str(&format!("        hold-time {h}\n"));
        }
        if b.flowspec_enforce == Some(true) {
            proto.push_str("        flowspec-enforce true\n");
        }
        if let Some(bits) = b.flowspec_min_prefix {
            proto.push_str(&format!("        flowspec-min-prefix {bits}\n"));
        }
        if let Some(c) = &b.cluster_id {
            proto.push_str(&format!("        cluster-id {c}\n"));
        }
        if let Some(m) = b.multipath {
            proto.push_str(&format!("        multipath {m}\n"));
        }
        for net in &b.network {
            proto.push_str(&format!("        network {net}\n"));
        }
        for src in &b.redistribute {
            proto.push_str(&format!("        redistribute {src}\n"));
        }
        for c in &b.community {
            proto.push_str(&format!("        community {c}\n"));
        }
        for c in &b.large_community {
            proto.push_str(&format!("        large-community {c}\n"));
        }
        for c in &b.ext_community {
            proto.push_str(&format!("        ext-community {c}\n"));
        }
        if let Some(id) = b.confederation_id {
            proto.push_str(&format!("        confederation id {id}\n"));
        }
        for m in &b.confederation_members {
            proto.push_str(&format!("        confederation member {m}\n"));
        }
        if b.rpki_reject_invalid {
            proto.push_str("        rpki reject-invalid true\n");
        }
        if let Some(s) = &b.rtr.server {
            proto.push_str(&format!("        rpki rtr {s}\n"));
        }
        if let Some(r) = b.rtr.refresh {
            proto.push_str(&format!("        rpki rtr-refresh {r}\n"));
        }
        if b.ebgp_require_policy {
            proto.push_str("        ebgp-require-policy true\n");
        }
        if let Some(v) = b.fast_external_failover {
            proto.push_str(&format!("        fast-external-failover {v}\n"));
        }
        if let Some(vrf) = &b.vrf {
            proto.push_str(&format!("        vrf {vrf}\n"));
        }
        for (prefix, summary_only) in &b.aggregate {
            proto.push_str(&format!("        aggregate {prefix} {{\n"));
            if *summary_only {
                proto.push_str("            summary-only true\n");
            }
            proto.push_str("        }\n");
        }
        for (prefix, r) in &b.roa {
            proto.push_str(&format!("        roa {prefix} {{\n"));
            if let Some(o) = r.origin_as {
                proto.push_str(&format!("            origin-as {o}\n"));
            }
            if let Some(m) = r.max_length {
                proto.push_str(&format!("            max-length {m}\n"));
            }
            proto.push_str("        }\n");
        }
        for (addr, n) in &b.neighbors {
            render_neighbor(&mut proto, addr, n);
        }
        proto.push_str("    }\n");
    }
    if want("protocols") && !proto.is_empty() {
        out.push_str("protocols {\n");
        out.push_str(&proto);
        out.push_str("}\n");
    }

    // policy: the routing-policy toolbox (VyOS `[policy]`), a top-level node —
    // prefix-lists then route-maps, each with VyOS `match`/`set` grouping.
    if want("policy") {
        let mut pol = String::new();
        for (name, d) in &draft.prefix_lists {
            render_prefix_list(&mut pol, name, d);
        }
        for (name, f) in &draft.filters {
            render_route_map(&mut pol, name, f);
        }
        // Policy-based routing. It was saved and applied but never printed, so
        // a box that sent some of its traffic down a different table described
        // itself as one that did not.
        for (name, r) in &draft.policy_routes {
            pol.push_str(&format!("    route {name} {{\n"));
            for (val, kw) in [
                (&r.source, "source"),
                (&r.destination, "destination"),
                (&r.interface, "interface"),
                (&r.proto, "proto"),
                (&r.source_port, "source-port"),
                (&r.destination_port, "destination-port"),
            ] {
                if let Some(v) = val {
                    pol.push_str(&format!("        {kw} {v}\n"));
                }
            }
            pol.push_str(&format!("        table {}\n", r.table));
            if let Some(p) = r.priority {
                pol.push_str(&format!("        priority {p}\n"));
            }
            if r.disabled {
                pol.push_str("        disabled true\n");
            }
            pol.push_str("    }\n");
        }
        if !pol.is_empty() {
            out.push_str("policy {\n");
            out.push_str(&pol);
            out.push_str("}\n");
        }
    }

    // services: box-wide offered services (dns, ntp), each nested one level.
    let d = &draft.dns;
    let n = &draft.ntp;
    let dns_set = !(d.upstream.is_empty()
        && d.serve_on.is_empty()
        && d.host_override.is_empty()
        && d.txt_record.is_empty()
        && d.blocklist.is_empty()
        && d.dnssec.is_none()
        && d.negative_ttl.is_none()
        && d.cache_size.is_none()
        && d.local_domain.is_none());
    let ntp_set = !(n.upstream.is_empty() && n.serve_on.is_empty() && n.allow_from.is_empty());
    let lldp = &draft.lldp;
    let snmp = &draft.snmp;
    let mdns = &draft.mdns;
    let dyndns = &draft.dyndns;
    let relay = &draft.dhcp_relay;
    let ssh = &draft.ssh;
    let web = &draft.web;
    let lldp_set = lldp.enable || !lldp.interface.is_empty();
    let snmp_set = snmp.community.is_some()
        || snmp.listen.is_some()
        || snmp.location.is_some()
        || snmp.contact.is_some()
        || !snmp.allow.is_empty();
    let ssh_set = !ssh.is_empty();
    let web_set = !web.is_empty();
    let mdns_set = !mdns.interface.is_empty();
    let dyndns_set = dyndns.provider.is_some()
        || dyndns.server.is_some()
        || dyndns.hostname.is_some()
        || dyndns.login.is_some()
        || dyndns.password.is_some()
        || dyndns.interface.is_some();
    let relay_set =
        !relay.interface.is_empty() || !relay.server.is_empty() || !relay.server6.is_empty();
    let rproxy = &draft.reverse_proxy;
    let bcast = &draft.broadcast_relay;
    let syslog_set = !draft.syslog.is_empty();
    let alerts_set = !draft.alerts.webhook.is_empty() || !draft.alerts.mail.is_empty();
    let ids_set = !draft.ids.is_empty();
    // Rendered body first, wrapper afterwards: a services sub-block added
    // below can no longer be missed by a gate up here. It was — portal,
    // port-mapping and several DNS fields were settable, saved and applied,
    // and `show configuration` printed no services section at all, so a
    // review, a diff and a config copied to a second appliance all described
    // a box without them.
    if want("services") {
        let mut svc = String::new();
        if dns_set {
            svc.push_str("    dns {\n");
            if !d.upstream.is_empty() {
                svc.push_str(&format!("        upstream {}\n", d.upstream.join(",")));
            }
            if !d.serve_on.is_empty() {
                svc.push_str(&format!("        serve-on {}\n", d.serve_on.join(",")));
            }
            if let Some(t) = d.negative_ttl {
                svc.push_str(&format!("        negative-ttl {t}\n"));
            }
            for (name, text) in &d.txt_record {
                svc.push_str(&format!("        txt-record {name} {text}\n"));
            }
            for (name, ip) in &d.host_override {
                svc.push_str(&format!("        host-override {name} {ip}\n"));
            }
            for domain in &d.blocklist {
                svc.push_str(&format!("        blocklist {domain}\n"));
            }
            if let Some(mode) = &d.dnssec {
                svc.push_str(&format!("        dnssec {mode}\n"));
            }
            if let Some(n) = d.cache_size {
                svc.push_str(&format!("        cache-size {n}\n"));
            }
            if let Some(dom) = &d.local_domain {
                svc.push_str(&format!("        local-domain {dom}\n"));
            }
            svc.push_str("    }\n");
        }
        if ntp_set {
            svc.push_str("    ntp {\n");
            if !n.upstream.is_empty() {
                svc.push_str(&format!("        upstream {}\n", n.upstream.join(",")));
            }
            if !n.serve_on.is_empty() {
                svc.push_str(&format!("        serve-on {}\n", n.serve_on.join(",")));
            }
            if !n.allow_from.is_empty() {
                svc.push_str(&format!("        allow-from {}\n", n.allow_from.join(",")));
            }
            svc.push_str("    }\n");
        }
        if lldp_set {
            svc.push_str("    lldp {\n");
            if lldp.enable {
                svc.push_str("        enable true\n");
            }
            if !lldp.interface.is_empty() {
                svc.push_str(&format!("        interface {}\n", lldp.interface.join(",")));
            }
            svc.push_str("    }\n");
        }
        if snmp_set {
            svc.push_str("    snmp {\n");
            if let Some(c) = &snmp.community {
                svc.push_str(&format!("        community {c}\n"));
            }
            if let Some(l) = &snmp.listen {
                svc.push_str(&format!("        listen {l}\n"));
            }
            if let Some(l) = &snmp.location {
                svc.push_str(&format!("        location {l}\n"));
            }
            if let Some(c) = &snmp.contact {
                svc.push_str(&format!("        contact {c}\n"));
            }
            if !snmp.allow.is_empty() {
                svc.push_str(&format!("        allow {}\n", snmp.allow.join(",")));
            }
            svc.push_str("    }\n");
        }
        if ssh_set {
            svc.push_str("    ssh {\n");
            if !ssh.enable {
                svc.push_str("        enable false\n");
            }
            if let Some(p) = ssh.port {
                svc.push_str(&format!("        port {p}\n"));
            }
            if let Some(a) = &ssh.listen_address {
                svc.push_str(&format!("        listen-address {a}\n"));
            }
            if let Some(level) = &ssh.loglevel {
                svc.push_str(&format!("        loglevel {level}\n"));
            }
            if ssh.password_authentication {
                svc.push_str("        password-authentication true\n");
            }
            svc.push_str("    }\n");
        }
        if web_set {
            svc.push_str("    web {\n");
            if !web.tls {
                svc.push_str("        tls false\n");
            }
            if let Some(seconds) = web.confirm_timeout {
                svc.push_str(&format!("        confirm-timeout {seconds}\n"));
            }
            if web.enable {
                svc.push_str("        enable true\n");
            }
            if let Some(p) = web.port {
                svc.push_str(&format!("        port {p}\n"));
            }
            if let Some(a) = &web.listen_address {
                svc.push_str(&format!("        listen-address {a}\n"));
            }
            for (field, value) in [("tls-cert", &web.tls_cert), ("tls-key", &web.tls_key)] {
                if let Some(path) = value {
                    // These are nonsecret file references, not key material:
                    // no file is opened. Quote for the CLI lexer, not a shell,
                    // and preserve whitespace, quotes and backslashes exactly.
                    let escaped = path.replace('\\', "\\\\").replace('"', "\\\"");
                    svc.push_str(&format!("        {field} \"{escaped}\"\n"));
                }
            }
            if !web.enable {
                // Setting port/listen-address enables the web service. Restore
                // an explicit disabled state AFTER those setters on replay.
                svc.push_str("        enable false\n");
            }
            svc.push_str("    }\n");
        }
        if mdns_set {
            svc.push_str("    mdns {\n");
            svc.push_str(&format!("        interface {}\n", mdns.interface.join(",")));
            svc.push_str("    }\n");
        }
        if dyndns_set {
            svc.push_str("    dyndns {\n");
            if let Some(p) = &dyndns.provider {
                svc.push_str(&format!("        provider {p}\n"));
            }
            if let Some(s) = &dyndns.server {
                svc.push_str(&format!("        server {s}\n"));
            }
            if let Some(h) = &dyndns.hostname {
                svc.push_str(&format!("        hostname {h}\n"));
            }
            if let Some(l) = &dyndns.login {
                svc.push_str(&format!("        login {l}\n"));
            }
            if let Some(p) = &dyndns.password {
                svc.push_str(&format!("        password {p}\n"));
            }
            if let Some(i) = &dyndns.interface {
                svc.push_str(&format!("        interface {i}\n"));
            }
            svc.push_str("    }\n");
        }
        if ids_set {
            let ids = &draft.ids;
            svc.push_str("    ids {\n");
            for i in &ids.interfaces {
                svc.push_str(&format!("        interface {i}\n"));
            }
            // The default HOME_NET is shown as the members it stands for, not as
            // silence: which addresses count as "inside" decides what nearly every
            // rule matches, and an operator should not have to know the default.
            for n in ids.home_net() {
                svc.push_str(&format!("        home-net {n}\n"));
            }
            for r in &ids.rules {
                svc.push_str(&format!("        rule {r}\n"));
            }
            for r in &ids.rulesets {
                svc.push_str(&format!("        ruleset {r}\n"));
            }
            if let Some(b) = ids.block_on_alert {
                svc.push_str(&format!("        block-on-alert {b}\n"));
            }
            if ids.blocks_on_alert() {
                // The two numbers that decide what an automatic block costs are
                // shown whether or not they were set: an operator reviewing this
                // should not have to know the defaults to know the blast radius.
                svc.push_str(&format!(
                    "        block-severity {}\n",
                    ids.block_severity()
                ));
                svc.push_str(&format!(
                    "        block-duration {}\n",
                    ids.block_duration()
                ));
            }
            for n in &ids.never_block {
                svc.push_str(&format!("        never-block {n}\n"));
            }
            for n in &ids.sni_block {
                svc.push_str(&format!("        sni-block {n}\n"));
            }
            svc.push_str("    }\n");
        }
        if !draft.flow_export.is_empty() {
            svc.push_str("    flow-export {\n");
            if let Some(c) = &draft.flow_export.collector {
                svc.push_str(&format!("        collector {c}\n"));
            }
            if let Some(i) = draft.flow_export.interval {
                svc.push_str(&format!("        interval {i}\n"));
            }
            if let Some(d) = draft.flow_export.domain {
                svc.push_str(&format!("        domain {d}\n"));
            }
            svc.push_str("    }\n");
        }
        if alerts_set {
            svc.push_str("    alerts {\n");
            for url in &draft.alerts.webhook {
                svc.push_str(&format!("        webhook {url}\n"));
            }
            let m = &draft.alerts.mail;
            if !m.is_empty() {
                svc.push_str("        mail {\n");
                // Into `svc` — the services body — and not into `out`. Into
                // `out` they landed *before* `services {` was even opened, so
                // every mail field was printed outside every block: unreachable
                // by any `set` path, dropped by `flatten_config`, and lost the
                // moment a configuration was copied off the box. The alerts
                // then went nowhere on the copy, silently.
                // push_field renders at the 12-space depth these fields sit at.
                push_field(&mut svc, "to", m.to.clone());
                push_field(&mut svc, "from", m.from.clone());
                push_field(&mut svc, "relay", m.relay.clone());
                push_field(&mut svc, "port", m.port.map(|p| p.to_string()));
                push_field(&mut svc, "user", m.user.clone());
                push_field(&mut svc, "password", m.password.clone());
                push_field(&mut svc, "starttls", m.starttls.map(|b| b.to_string()));
                svc.push_str("        }\n");
            }
            svc.push_str("    }\n");
        }
        if syslog_set {
            svc.push_str("    syslog {\n");
            for (host, t) in &draft.syslog {
                svc.push_str(&format!("        target {host} {{\n"));
                if let Some(p) = t.port {
                    svc.push_str(&format!("            port {p}\n"));
                }
                if let Some(p) = t.proto {
                    let proto = match p {
                        SyslogProto::Udp => "udp",
                        SyslogProto::Tcp => "tcp",
                    };
                    svc.push_str(&format!("            proto {proto}\n"));
                }
                if let Some(l) = t.level {
                    svc.push_str(&format!("            level {}\n", l.rsyslog()));
                }
                // Which facilities this target receives. It is settable, saved
                // and built into the rsyslog selector — and it used not to be
                // printed, so a configuration copied off the box arrived
                // shipping *every* facility to a collector that had been asked
                // for two.
                if !t.facility.is_empty() {
                    svc.push_str(&format!("            facility {}\n", t.facility.join(",")));
                }
                svc.push_str("        }\n");
            }
            svc.push_str("    }\n");
        }
        let bng = &draft.pppoe_server;
        if !bng.is_empty() {
            svc.push_str("    pppoe-server {\n");
            if let Some(i) = &bng.interface {
                svc.push_str(&format!("        interface {i}\n"));
            }
            if let Some(a) = &bng.local_address {
                svc.push_str(&format!("        local-address {a}\n"));
            }
            if let Some(a) = &bng.pool_start {
                svc.push_str(&format!("        pool-start {a}\n"));
            }
            if let Some(n) = bng.max_sessions {
                svc.push_str(&format!("        max-sessions {n}\n"));
            }
            if !bng.dns.is_empty() {
                svc.push_str(&format!("        dns {}\n", bng.dns.join(",")));
            }
            if let Some(n) = &bng.service_name {
                svc.push_str(&format!("        service-name {n}\n"));
            }
            if let Some(n) = &bng.ac_name {
                svc.push_str(&format!("        ac-name {n}\n"));
            }
            if let Some(m) = bng.mtu {
                svc.push_str(&format!("        mtu {m}\n"));
            }
            if let Some(z) = &bng.zone {
                svc.push_str(&format!("        zone {z}\n"));
            }
            for u in &bng.users {
                svc.push_str(&format!("        user {} {{\n", u.name));
                // In full, like every other secret this renderer prints — the
                // IPsec PSK, the WireGuard private key, the PPPoE *client*
                // password two blocks up. It used to print `****`, which is
                // not a redaction here: `****` is a password the CLI accepts,
                // so replaying `show configuration commands` onto a second
                // appliance set every subscriber's password to four asterisks
                // and nothing said so.
                svc.push_str(&format!("            password {}\n", u.password));
                if let Some(a) = &u.address {
                    svc.push_str(&format!("            address {a}\n"));
                }
                svc.push_str("        }\n");
            }
            svc.push_str("    }\n");
        }
        if relay_set {
            svc.push_str("    dhcp-relay {\n");
            if !relay.interface.is_empty() {
                svc.push_str(&format!(
                    "        interface {}\n",
                    relay.interface.join(",")
                ));
            }
            if !relay.server.is_empty() {
                svc.push_str(&format!("        server {}\n", relay.server.join(",")));
            }
            if !relay.server6.is_empty() {
                svc.push_str(&format!("        server6 {}\n", relay.server6.join(",")));
            }
            svc.push_str("    }\n");
        }
        // reverse-proxy <name> { … } — L7 frontends, name-ordered (BTreeMap).
        for (name, rp) in rproxy {
            svc.push_str(&format!("    reverse-proxy {name} {{\n"));
            if let Some(mode) = rp.mode {
                let mode = match mode {
                    crate::config::ProxyMode::Http => "http",
                    crate::config::ProxyMode::Tcp => "tcp",
                };
                svc.push_str(&format!("        mode {mode}\n"));
            }
            if let Some(port) = rp.port {
                svc.push_str(&format!("        port {port}\n"));
            }
            if let Some(cert) = &rp.certificate {
                svc.push_str(&format!("        certificate {cert}\n"));
            }
            for backend in &rp.backends {
                svc.push_str(&format!("        backends {backend}\n"));
            }
            if rp.disabled == Some(true) {
                svc.push_str("        disabled true\n");
            }
            svc.push_str("    }\n");
        }
        // broadcast-relay <name> { … } — UDP broadcast relays, name-ordered.
        for (name, r) in bcast {
            svc.push_str(&format!("    broadcast-relay {name} {{\n"));
            if let Some(desc) = &r.description {
                svc.push_str(&format!("        description {desc}\n"));
            }
            if let Some(port) = r.port {
                svc.push_str(&format!("        port {port}\n"));
            }
            for iface in &r.interfaces {
                svc.push_str(&format!("        interface {iface}\n"));
            }
            if r.disabled == Some(true) {
                svc.push_str("        disabled true\n");
            }
            svc.push_str("    }\n");
        }
        // portal { … } and port-mapping { … }. Both were settable and neither
        // was written here, so every reader of this document — the console, a
        // copied config, a diff — saw an appliance with no portal on it.
        let portal = &draft.portal;
        if portal.zone.is_some()
            || portal.port.is_some()
            || portal.passphrase.is_some()
            || portal.session_timeout.is_some()
            || portal.message.is_some()
        {
            svc.push_str("    portal {\n");
            if let Some(z) = &portal.zone {
                svc.push_str(&format!("        zone {z}\n"));
            }
            if let Some(p) = portal.port {
                svc.push_str(&format!("        port {p}\n"));
            }
            if let Some(p) = &portal.passphrase {
                svc.push_str(&format!("        passphrase {p}\n"));
            }
            if let Some(t) = portal.session_timeout {
                svc.push_str(&format!("        session-timeout {t}\n"));
            }
            if let Some(m) = &portal.message {
                svc.push_str(&format!("        message {m}\n"));
            }
            svc.push_str("    }\n");
        }
        let pm = &draft.port_mapping;
        if pm.zone.is_some()
            || pm.wan_zone.is_some()
            || pm.max_lifetime.is_some()
            || pm.allow_privileged.is_some()
        {
            svc.push_str("    port-mapping {\n");
            if let Some(z) = &pm.zone {
                svc.push_str(&format!("        zone {z}\n"));
            }
            if let Some(z) = &pm.wan_zone {
                svc.push_str(&format!("        wan-zone {z}\n"));
            }
            if let Some(v) = pm.max_lifetime {
                svc.push_str(&format!("        max-lifetime {v}\n"));
            }
            if let Some(v) = pm.allow_privileged {
                svc.push_str(&format!("        allow-privileged {v}\n"));
            }
            svc.push_str("    }\n");
        }
        if !svc.is_empty() {
            out.push_str("services {\n");
            out.push_str(&svc);
            out.push_str("}\n");
        }
    }

    // multiwan { … } — WAN uplinks with failover/load-balance + health checks.
    if want("multiwan") {
        let mut mw = String::new();
        if let Some(mode) = draft.multiwan_mode {
            mw.push_str(&format!("    mode {}\n", wan_mode_str(mode)));
        }
        for (iface, u) in &draft.uplinks {
            mw.push_str(&format!("    uplink {iface} {{\n"));
            if let Some(p) = u.priority {
                mw.push_str(&format!("        priority {p}\n"));
            }
            if let Some(w) = u.weight {
                mw.push_str(&format!("        weight {w}\n"));
            }
            if let Some(t) = u.table {
                mw.push_str(&format!("        table {t}\n"));
            }
            if let Some(gw) = &u.gateway {
                mw.push_str(&format!("        gateway {gw}\n"));
            }
            // Built body-first for the same reason as the section itself: the
            // SLA thresholds below were settable and saved, and a `check` block
            // that carried only them printed nothing at all.
            let mut chk = String::new();
            for t in &u.targets {
                chk.push_str(&format!("            target {t}\n"));
            }
            for (val, kw) in [
                (u.interval, "interval"),
                (u.timeout, "timeout"),
                (u.fail, "fail"),
                (u.rise, "rise"),
                (u.latency, "latency"),
                (u.jitter, "jitter"),
                (u.loss, "loss"),
                (u.probes, "probes"),
            ] {
                if let Some(v) = val {
                    chk.push_str(&format!("            {kw} {v}\n"));
                }
            }
            if !chk.is_empty() {
                mw.push_str("        check {\n");
                mw.push_str(&chk);
                mw.push_str("        }\n");
            }
            mw.push_str("    }\n");
        }
        // The traffic rules that pick an uplink. Saved and applied, never
        // printed: an appliance steering traffic by policy looked, in every
        // review and every copy of its configuration, like one that was not.
        for (name, pol) in &draft.wan_policies {
            mw.push_str(&format!("    policy {name} {{\n"));
            for (val, kw) in [
                (&pol.source, "source"),
                (&pol.destination, "destination"),
                (&pol.proto, "proto"),
                (&pol.source_port, "source-port"),
                (&pol.destination_port, "destination-port"),
            ] {
                if let Some(v) = val {
                    mw.push_str(&format!("        {kw} {v}\n"));
                }
            }
            for u in &pol.uplinks {
                mw.push_str(&format!("        uplink {u}\n"));
            }
            if pol.strict {
                mw.push_str("        strict true\n");
            }
            if pol.disabled {
                mw.push_str("        disabled true\n");
            }
            mw.push_str("    }\n");
        }
        if !mw.is_empty() {
            out.push_str("multiwan {\n");
            out.push_str(&mw);
            out.push_str("}\n");
        }
    }

    // vpn { ipsec <name> { … } wireguard <name> { … } openconnect { … } } —
    // IKEv2 site-to-site IPsec (roadmap C2) + WireGuard tunnels (roadmap C1) +
    // the OpenConnect road-warrior server (roadmap C17).
    if want("vpn")
        && (!draft.ipsec.is_empty() || !draft.wireguard.is_empty() || draft.openconnect.is_some())
    {
        out.push_str("vpn {\n");
        for (name, c) in &draft.ipsec {
            out.push_str(&format!("    ipsec {name} {{\n"));
            if let Some(v) = &c.local {
                out.push_str(&format!("        local {v}\n"));
            }
            if let Some(v) = &c.remote {
                out.push_str(&format!("        remote {v}\n"));
            }
            if let Some(v) = &c.local_subnet {
                out.push_str(&format!("        local-subnet {v}\n"));
            }
            if let Some(v) = &c.remote_subnet {
                out.push_str(&format!("        remote-subnet {v}\n"));
            }
            if let Some(v) = &c.vti {
                out.push_str(&format!("        vti {v}\n"));
            }
            if let Some(v) = &c.psk {
                out.push_str(&format!("        psk {v}\n"));
            }
            if let Some(v) = c.ike_version {
                out.push_str(&format!("        ike-version {v}\n"));
            }
            if let Some(v) = &c.ike_proposal {
                out.push_str(&format!("        ike-proposal {v}\n"));
            }
            if let Some(v) = &c.esp_proposal {
                out.push_str(&format!("        esp-proposal {v}\n"));
            }
            if let Some(v) = &c.local_id {
                out.push_str(&format!("        local-id {v}\n"));
            }
            if let Some(v) = &c.remote_id {
                out.push_str(&format!("        remote-id {v}\n"));
            }
            if let Some(v) = &c.start_action {
                out.push_str(&format!("        start-action {v}\n"));
            }
            out.push_str("    }\n");
        }
        for (name, t) in &draft.wireguard {
            out.push_str(&format!("    wireguard {name} {{\n"));
            if let Some(pk) = &t.private_key {
                out.push_str(&format!("        private-key {pk}\n"));
                // Operators need the derived public key to hand to the far end.
                if let Ok(public) = crate::wgkey::public_from_private(pk) {
                    out.push_str(&format!("        # public-key {public}\n"));
                }
            }
            if let Some(port) = t.listen_port {
                out.push_str(&format!("        listen-port {port}\n"));
            }
            for (peer_pk, p) in &t.peers {
                out.push_str(&format!("        peer {peer_pk} {{\n"));
                if !p.allowed_ips.is_empty() {
                    out.push_str(&format!(
                        "            allowed-ips {}\n",
                        p.allowed_ips.join(",")
                    ));
                }
                if let Some(ep) = &p.endpoint {
                    out.push_str(&format!("            endpoint {ep}\n"));
                }
                if let Some(k) = p.persistent_keepalive {
                    out.push_str(&format!("            keepalive {k}\n"));
                }
                if let Some(psk) = &p.preshared_key {
                    out.push_str(&format!("            preshared-key {psk}\n"));
                }
                out.push_str("        }\n");
            }
            out.push_str("    }\n");
        }
        // openconnect { … } — the singleton TLS road-warrior server. Secrets
        // (user passwords) are shown verbatim, matching how wireguard private-key
        // and ipsec psk render above.
        if let Some(oc) = &draft.openconnect {
            out.push_str("    openconnect {\n");
            if oc.disabled {
                out.push_str("        disabled true\n");
            }
            if let Some(cert) = &oc.certificate {
                out.push_str(&format!("        certificate {cert}\n"));
            }
            if let Some(port) = oc.port {
                out.push_str(&format!("        port {port}\n"));
            }
            if let Some(pool) = &oc.pool {
                out.push_str(&format!("        pool {pool}\n"));
            }
            if !oc.dns.is_empty() {
                out.push_str(&format!("        dns {}\n", oc.dns.join(",")));
            }
            if !oc.routes.is_empty() {
                out.push_str(&format!("        routes {}\n", oc.routes.join(",")));
            }
            if oc.default_route {
                out.push_str("        default-route true\n");
            }
            if let Some(zone) = &oc.zone {
                out.push_str(&format!("        zone {zone}\n"));
            }
            for (name, u) in &oc.users {
                out.push_str(&format!("        user {name} {{\n"));
                if let Some(pw) = &u.password {
                    out.push_str(&format!("            password {pw}\n"));
                }
                out.push_str("        }\n");
            }
            out.push_str("    }\n");
        }
        out.push_str("}\n");
    }

    // pki { ca <name> { … } certificate <name> { … } acme { … } } — roadmap C19.
    if want("pki")
        && (!draft.pki_cas.is_empty() || !draft.pki_certs.is_empty() || draft.acme.is_some())
    {
        out.push_str("pki {\n");
        for (name, c) in &draft.pki_cas {
            out.push_str(&format!("    ca {name} {{\n"));
            if let Some(v) = &c.common_name {
                out.push_str(&format!("        common-name {v}\n"));
            }
            if let Some(v) = &c.organization {
                out.push_str(&format!("        organization {v}\n"));
            }
            if let Some(v) = &c.key_type {
                out.push_str(&format!("        key-type {v}\n"));
            }
            if let Some(v) = c.validity_days {
                out.push_str(&format!("        validity-days {v}\n"));
            }
            out.push_str("    }\n");
        }
        for (name, c) in &draft.pki_certs {
            out.push_str(&format!("    certificate {name} {{\n"));
            if let Some(v) = &c.ca {
                out.push_str(&format!("        ca {v}\n"));
            }
            if let Some(v) = &c.common_name {
                out.push_str(&format!("        common-name {v}\n"));
            }
            for san in &c.subject_alt_names {
                out.push_str(&format!("        subject-alt-name {san}\n"));
            }
            if let Some(v) = &c.key_type {
                out.push_str(&format!("        key-type {v}\n"));
            }
            if let Some(v) = &c.usage {
                out.push_str(&format!("        usage {v}\n"));
            }
            if let Some(v) = c.validity_days {
                out.push_str(&format!("        validity-days {v}\n"));
            }
            out.push_str("    }\n");
        }
        if let Some(a) = &draft.acme {
            out.push_str("    acme {\n");
            if let Some(v) = &a.email {
                out.push_str(&format!("        email {v}\n"));
            }
            if let Some(v) = &a.directory_url {
                out.push_str(&format!("        directory-url {v}\n"));
            }
            if let Some(v) = &a.challenge {
                out.push_str(&format!("        challenge {v}\n"));
            }
            if let Some(v) = a.agree_tos {
                out.push_str(&format!("        agree-tos {v}\n"));
            }
            out.push_str("    }\n");
        }
        out.push_str("}\n");
    }

    if want("fleet")
        && let Some(fleet) = &draft.fleet
    {
        out.push_str("fleet {\n");
        for (key, value) in [
            ("controller-url", &fleet.controller_url),
            ("node-id", &fleet.node_id),
            ("enrollment-token", &fleet.enrollment_token),
            ("ca-certificate", &fleet.ca_certificate),
            ("client-certificate", &fleet.client_certificate),
            ("client-key", &fleet.client_key),
            ("signing-key", &fleet.signing_key),
        ] {
            if !value.is_empty() {
                if key == "enrollment-token" && secrets == Secrets::Masked {
                    out.push_str(&format!("    {key} {KEY_NOT_SHOWN}\n"));
                } else {
                    if value.chars().any(char::is_whitespace) || value.starts_with('"') {
                        out.push_str(&format!("    {key} {value:?}\n"));
                    } else {
                        out.push_str(&format!("    {key} {value}\n"));
                    }
                }
            }
        }
        if let Some(seconds) = fleet.poll_interval {
            out.push_str(&format!("    poll-interval {seconds}\n"));
        }
        if fleet.flow_telemetry {
            out.push_str("    flow-telemetry true\n");
        }
        out.push_str("}\n");
    }

    if want("fabric")
        && let Some(fabric) = &draft.fabric
    {
        out.push_str("fabric {\n");
        if !fabric.controller.is_empty() {
            out.push_str(&format!("    controller {}\n", fabric.controller.join(",")));
        }
        for (key, value) in [
            ("host-id", &fabric.host_id),
            ("ca-certificate", &fabric.ca_certificate),
            ("client-certificate", &fabric.client_certificate),
            ("client-key", &fabric.client_key),
        ] {
            if value.is_empty() {
                continue;
            }
            if value.chars().any(char::is_whitespace) || value.starts_with('"') {
                out.push_str(&format!("    {key} {value:?}\n"));
            } else {
                out.push_str(&format!("    {key} {value}\n"));
            }
        }
        if let Some(name) = &fabric.server_name {
            out.push_str(&format!("    server-name {name}\n"));
        }
        if let Some(seconds) = fabric.reassert_interval {
            out.push_str(&format!("    reassert-interval {seconds}\n"));
        }
        out.push_str("}\n");
    }

    // update { … } — the signed update channels (roadmap C13). The pinned key
    // is shown verbatim, matching how wireguard private-key / ipsec psk render
    // (in practice it is a short `file:<path>` ref). The subscription-key too:
    // this document is the replayable configuration (`show configuration
    // commands` is copied onto second appliances), and the `****`-lesson two
    // screens up applies — a mask here is a value the CLI would accept, and a
    // replay would silently install four asterisks as the entitlement. The
    // masked view lives in `show subscription`; the API redacts the field.
    if want("update")
        && let Some(u) = &draft.update
    {
        out.push_str("update {\n");
        if let Some(url) = &u.url {
            out.push_str(&format!("    url {url}\n"));
        }
        if let Some(key) = &u.public_key {
            // One replayable CLI leaf, even for a multi-line PEM. The
            // setter/verifier canonicalize formatting, never key bytes.
            out.push_str(&format!(
                "    public-key {}\n",
                crate::update_key::cli_value(key)
            ));
        }
        // The selection first, then the channels it selects among: replayed
        // top to bottom, the bare `channel <name>` line both creates and
        // selects, and the blocks below fill the fields in.
        if let Some(sel) = &u.channel {
            out.push_str(&format!("    channel {sel}\n"));
        }
        for c in &u.channels {
            out.push_str(&format!("    channel {} {{\n", c.name));
            if let Some(url) = &c.url {
                out.push_str(&format!("        url {url}\n"));
            }
            if let Some(key) = &c.public_key {
                out.push_str(&format!(
                    "        public-key {}\n",
                    crate::update_key::cli_value(key)
                ));
            }
            if let Some(k) = &c.subscription_key {
                let shown = match secrets {
                    Secrets::Shown => k.as_str(),
                    Secrets::Masked => KEY_NOT_SHOWN,
                };
                out.push_str(&format!("        subscription-key {shown}\n"));
            }
            out.push_str("    }\n");
        }
        out.push_str("}\n");
    }

    if out.is_empty() && !skip_empty_ifaces {
        out.push_str("(empty configuration)\n");
    }
    out
}

/// Remove `v` from `list`, reporting what it was supposed to be when it is not
/// there. Deleting something that was never set is a typo far more often than it
/// is a no-op, and a silent success hides it until the next commit does nothing.
fn remove_value(list: &mut Vec<String>, v: &str, what: &str) -> Result<()> {
    let before = list.len();
    list.retain(|e| e != v);
    if list.len() == before {
        bail!("{v:?} is not {what}");
    }
    Ok(())
}

/// Append `v` to `list` unless it's already present (idempotent `set … block`).
/// Parse and validate a `syn-protect` port.
fn parse_syn_protect_port(port: &str) -> Result<u16> {
    let port: u16 = port
        .parse()
        .map_err(|_| anyhow::anyhow!("port must be a number, got {port:?}"))?;
    if port == 0 {
        bail!("port must not be 0");
    }
    Ok(port)
}

/// Record a protected port, replacing any settings it already had.
///
/// A port has one proxy, so re-stating it edits rather than duplicates —
/// otherwise `set … mss 1400` after a bare `set …` would leave two entries and
/// whichever the data plane read last would win.
fn set_syn_protect(list: &mut Vec<crate::config::SynProtect>, port: u16, mss: Option<u16>) {
    match list.iter_mut().find(|s| s.port == port) {
        Some(existing) => {
            if mss.is_some() {
                existing.mss = mss;
            }
        }
        None => list.push(crate::config::SynProtect { port, mss }),
    }
}

fn push_unique(list: &mut Vec<String>, v: &str) {
    if !list.iter().any(|e| e == v) {
        list.push(v.to_string());
    }
}

/// Append every comma-separated item in `v` to `list`, de-duplicating (an item
/// already present is not re-added). The shared `set … <field> <v[,v…]>` idiom
/// for a list that appends rather than replaces — a single value is just a CSV
/// of length one, so `set … <field> <one>` keeps working.
fn append_csv(list: &mut Vec<String>, v: &str) {
    for item in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if !list.iter().any(|e| e == item) {
            list.push(item.to_string());
        }
    }
}

/// Remove a single (trimmed) item from `list` — the `delete … <field> <v>`
/// counterpart of [`append_csv`]. Returns whether anything was removed, so the
/// caller can bail with "not present".
fn remove_item(list: &mut Vec<String>, v: &str) -> bool {
    let v = v.trim();
    let before = list.len();
    list.retain(|e| e != v);
    list.len() != before
}

/// Clear a repeatable draft list, or (when `item` is given) remove just that one
/// entry — the `delete … <field> [<item>]` shape shared by the route-map
/// `match`/`set` clear helpers. Bails if a named `item` is not present.
fn del_from_list(list: &mut Vec<String>, item: Option<&str>, what: &str) -> Result<()> {
    match item {
        Some(v) => {
            if !remove_item(list, v) {
                bail!("no {what} {v:?}");
            }
        }
        None => list.clear(),
    }
    Ok(())
}

/// Parse a VyOS rule/entry sequence number token.
fn parse_seq(n: &str) -> Result<u32> {
    n.parse().with_context(|| format!("invalid rule seq {n:?}"))
}

/// Map the CLI's `permit`/`deny` route-map action to the stored `accept`/`reject`
/// (what config/Wren expect). Accepts the stored spellings too, so a config
/// loaded from disk round-trips.
fn permit_deny_to_action(v: &str) -> Result<String> {
    Ok(match v {
        "permit" | "accept" => "accept".to_string(),
        "deny" | "reject" => "reject".to_string(),
        other => bail!("expected permit or deny, got {other:?}"),
    })
}

/// The inverse of [`permit_deny_to_action`] for `show`: render the stored
/// `accept`/`reject` as the CLI's `permit`/`deny`.
fn action_to_permit_deny(a: &str) -> &str {
    match a {
        "accept" => "permit",
        "reject" => "deny",
        other => other,
    }
}

fn parse_source_validation(s: &str) -> Result<SourceValidation> {
    Ok(match s {
        "disable" => SourceValidation::Disable,
        "loose" => SourceValidation::Loose,
        "strict" => SourceValidation::Strict,
        _ => bail!("invalid source-validation {s:?} (expected disable|loose|strict)"),
    })
}

fn parse_action(s: &str) -> Result<Action> {
    Ok(match s {
        "accept" => Action::Accept,
        "drop" => Action::Drop,
        "reject" => Action::Reject,
        _ => bail!("invalid action {s:?} (expected accept|drop|reject)"),
    })
}

fn parse_proto(s: &str) -> Result<Proto> {
    Ok(match s {
        "tcp" => Proto::Tcp,
        "udp" => Proto::Udp,
        "icmp" => Proto::Icmp,
        "icmpv6" | "ipv6-icmp" | "icmp6" => Proto::Icmpv6,
        "vrrp" => Proto::Vrrp,
        "esp" => Proto::Esp,
        "ah" => Proto::Ah,
        "gre" => Proto::Gre,
        "ospf" => Proto::Ospf,
        "pim" => Proto::Pim,
        "tcp_udp" | "tcp-udp" => Proto::TcpUdp,
        _ => bail!(
            "invalid proto {s:?} (expected tcp, udp, tcp_udp, icmp, icmpv6, vrrp, esp, ah or gre)"
        ),
    })
}

/// The transport for a remote syslog collector.
fn parse_syslog_proto(s: &str) -> Result<SyslogProto> {
    Ok(match s {
        "udp" => SyslogProto::Udp,
        "tcp" => SyslogProto::Tcp,
        _ => bail!("invalid syslog proto {s:?} (expected udp|tcp)"),
    })
}

/// A syslog severity. `*.<level>` ships that level **and everything above it**,
/// so `warning` means warning/err/crit/alert/emerg — worth knowing before setting
/// it, since the name reads like an exact match.
fn parse_syslog_level(s: &str) -> Result<SyslogLevel> {
    Ok(match s {
        "emerg" => SyslogLevel::Emerg,
        "alert" => SyslogLevel::Alert,
        "crit" => SyslogLevel::Crit,
        "err" => SyslogLevel::Err,
        "warning" => SyslogLevel::Warning,
        "notice" => SyslogLevel::Notice,
        "info" => SyslogLevel::Info,
        "debug" => SyslogLevel::Debug,
        _ => bail!(
            "invalid syslog level {s:?} (expected emerg|alert|crit|err|warning|notice|info|debug)"
        ),
    })
}

/// Push `            <key> <val>\n` (12-space indent) when `val` is present.
fn push_field(out: &mut String, key: &str, val: Option<String>) {
    if let Some(v) = val {
        out.push_str(&format!("            {key} {v}\n"));
    }
}

/// Render one BGP neighbour as a nested `neighbor <addr> { … }` block (8-space
/// header, 12-space fields). Booleans print only when set; options when present.
/// Render the body of an `ospf { … }` / `ospf3 { … }` block (fields at 8 spaces).
/// `is_v3` selects the OSPFv3-only knobs (`instance-id`) versus the OSPFv2-only
/// ones (auth / stub areas / timers / graceful-restart / vrf).
fn render_ospf_body(out: &mut String, o: &OspfDraft, is_v3: bool) {
    if let Some(a) = &o.area {
        out.push_str(&format!("        area {a}\n"));
    }
    for iface in &o.interfaces {
        out.push_str(&format!("        interface {iface}\n"));
    }
    for (name, area) in &o.interface_areas {
        match area {
            Some(a) => out.push_str(&format!(
                "        interface {name} {{\n            area {a}\n        }}\n"
            )),
            None => out.push_str(&format!("        interface {name}\n")),
        }
    }
    if let Some(p) = o.router_priority {
        out.push_str(&format!("        router-priority {p}\n"));
    }
    if let Some(c) = o.cost {
        out.push_str(&format!("        cost {c}\n"));
    }
    if let Some(nt) = &o.network_type {
        out.push_str(&format!("        network-type {nt}\n"));
    }
    if is_v3 && let Some(id) = o.instance_id {
        out.push_str(&format!("        instance-id {id}\n"));
    }
    for iface in &o.passive_interfaces {
        out.push_str(&format!("        passive-interface {iface}\n"));
    }
    for src in &o.redistribute {
        out.push_str(&format!("        redistribute {src}\n"));
    }
    if let Some(m) = o.redistribute_metric {
        out.push_str(&format!("        redistribute-metric {m}\n"));
    }
    if !is_v3 {
        for (field, areas) in [
            ("stub-area", &o.stub_areas),
            ("nssa-area", &o.nssa_areas),
            ("totally-stubby-area", &o.totally_stubby_areas),
            ("totally-nssa-area", &o.totally_nssa_areas),
            ("nssa-default-area", &o.nssa_default_areas),
        ] {
            for a in areas {
                out.push_str(&format!("        {field} {a}\n"));
            }
        }
        if let Some(c) = o.stub_default_cost {
            out.push_str(&format!("        stub-default-cost {c}\n"));
        }
        if let Some(v) = &o.auth_type {
            out.push_str(&format!("        auth-type {v}\n"));
        }
        if let Some(v) = &o.auth_key {
            out.push_str(&format!("        auth-key {v}\n"));
        }
        if let Some(v) = o.auth_key_id {
            out.push_str(&format!("        auth-key-id {v}\n"));
        }
        if let Some(v) = o.auth_replay_protection {
            out.push_str(&format!("        auth-replay-protection {v}\n"));
        }
        if let Some(v) = o.secondary_subnets {
            out.push_str(&format!("        secondary-subnets {v}\n"));
        }
        if let Some(v) = o.hello_interval {
            out.push_str(&format!("        hello-interval {v}\n"));
        }
        if let Some(v) = o.dead_interval {
            out.push_str(&format!("        dead-interval {v}\n"));
        }
        if o.graceful_restart {
            out.push_str("        graceful-restart true\n");
        }
        if let Some(v) = o.graceful_restart_period {
            out.push_str(&format!("        graceful-restart-period {v}\n"));
        }
    }
    if o.mtu_ignore {
        out.push_str("        mtu-ignore true\n");
    }
    if o.bfd {
        out.push_str("        bfd true\n");
    }
    if !is_v3 && let Some(vrf) = &o.vrf {
        out.push_str(&format!("        vrf {vrf}\n"));
    }
}

fn render_neighbor(out: &mut String, addr: &str, n: &NeighborDraft) {
    out.push_str(&format!("        neighbor {addr} {{\n"));
    push_field(out, "remote-as", n.remote_as.map(|a| a.to_string()));
    push_field(out, "ttl-security", n.ttl_security.map(|t| t.to_string()));
    push_field(out, "password", n.password.clone());
    push_field(out, "ao-key", n.ao_key.clone());
    push_field(out, "ao-key-id", n.ao_key_id.map(|v| v.to_string()));
    push_field(out, "max-prefix", n.max_prefix.map(|v| v.to_string()));
    push_field(out, "import", n.import.clone());
    push_field(out, "export", n.export.clone());
    push_field(out, "role", n.role.clone());
    push_field(out, "bfd-auth-type", n.bfd_auth_type.clone());
    push_field(
        out,
        "bfd-auth-key-id",
        n.bfd_auth_key_id.map(|v| v.to_string()),
    );
    push_field(out, "bfd-auth-key", n.bfd_auth_key.clone());
    push_field(out, "bfd-multihop", n.bfd_multihop.map(|v| v.to_string()));
    push_field(out, "bfd-min-ttl", n.bfd_min_ttl.map(|v| v.to_string()));
    push_field(out, "local-as", n.local_as.map(|v| v.to_string()));
    push_field(out, "update-source", n.update_source.clone());
    push_field(out, "ebgp-multihop", n.ebgp_multihop.map(|v| v.to_string()));
    push_field(out, "description", n.description.clone());
    push_field(out, "hold-time", n.hold_time.map(|v| v.to_string()));
    for (k, set) in [
        ("passive", n.passive),
        ("route-reflector-client", n.route_reflector_client),
        ("default-originate", n.default_originate),
        ("add-path", n.add_path),
        ("extended-nexthop", n.extended_nexthop),
        ("evpn", n.evpn),
        ("flowspec", n.flowspec),
        ("srpolicy", n.srpolicy),
        ("link-state", n.link_state),
        ("bfd", n.bfd),
        ("shutdown", n.shutdown),
    ] {
        if set {
            out.push_str(&format!("            {k} true\n"));
        }
    }
    out.push_str("        }\n");
}

/// Render one prefix-list as a nested `prefix-list <name> { … }` block (4-space
/// header, `rule <seq>` at 8 spaces, entry fields at 12).
fn render_prefix_list(out: &mut String, name: &str, d: &PrefixListDraft) {
    out.push_str(&format!("    prefix-list {name} {{\n"));
    for (seq, e) in &d.entries {
        out.push_str(&format!("        rule {seq} {{\n"));
        if let Some(p) = &e.prefix {
            out.push_str(&format!("            prefix {p}\n"));
        }
        if let Some(g) = e.ge {
            out.push_str(&format!("            ge {g}\n"));
        }
        if let Some(l) = e.le {
            out.push_str(&format!("            le {l}\n"));
        }
        out.push_str("        }\n");
    }
    out.push_str("    }\n");
}

/// Render one route-map as a nested `route-map <name> { … }` block with VyOS
/// `match`/`set` grouping (4-space header, `rule <seq>` at 8, `action` +
/// `match`/`set` at 12, their fields at 16). The stored `accept`/`reject` render
/// back as `permit`/`deny`.
fn render_route_map(out: &mut String, name: &str, f: &FilterDraft) {
    out.push_str(&format!("    route-map {name} {{\n"));
    if let Some(d) = &f.default {
        out.push_str(&format!("        default {}\n", action_to_permit_deny(d)));
    }
    for (seq, r) in &f.rules {
        out.push_str(&format!("        rule {seq} {{\n"));
        if let Some(a) = &r.action {
            out.push_str(&format!(
                "            action {}\n",
                action_to_permit_deny(a)
            ));
        }
        // match { … } — only when a condition is present.
        let has_match = r.match_prefix_list.is_some()
            || !r.prefix.is_empty()
            || r.protocol.is_some()
            || r.metric_le.is_some()
            || r.metric_ge.is_some();
        if has_match {
            out.push_str("            match {\n");
            if let Some(pl) = &r.match_prefix_list {
                out.push_str(&format!("                prefix-list {pl}\n"));
            }
            for p in &r.prefix {
                out.push_str(&format!("                prefix {p}\n"));
            }
            if let Some(p) = &r.protocol {
                out.push_str(&format!("                protocol {p}\n"));
            }
            if let Some(m) = r.metric_le {
                out.push_str(&format!("                metric-le {m}\n"));
            }
            if let Some(m) = r.metric_ge {
                out.push_str(&format!("                metric-ge {m}\n"));
            }
            out.push_str("            }\n");
        }
        // set { … } — only when an attribute change is present.
        let has_set = r.set_metric.is_some()
            || r.set_next_hop.is_some()
            || r.add_metric.is_some()
            || r.set_preference.is_some()
            || !r.set_community.is_empty()
            || !r.add_community.is_empty()
            || !r.set_large_community.is_empty()
            || !r.add_large_community.is_empty()
            || !r.set_ext_community.is_empty()
            || !r.add_ext_community.is_empty();
        if has_set {
            out.push_str("            set {\n");
            if let Some(nh) = &r.set_next_hop {
                out.push_str(&format!("                next-hop {nh}\n"));
            }
            if let Some(m) = r.set_metric {
                out.push_str(&format!("                metric {m}\n"));
            }
            if let Some(m) = r.add_metric {
                out.push_str(&format!("                add-metric {m}\n"));
            }
            if let Some(p) = r.set_preference {
                out.push_str(&format!("                preference {p}\n"));
            }
            for (k, set) in [
                ("community", &r.set_community),
                ("add-community", &r.add_community),
                ("large-community", &r.set_large_community),
                ("add-large-community", &r.add_large_community),
                ("ext-community", &r.set_ext_community),
                ("add-ext-community", &r.add_ext_community),
            ] {
                for c in set {
                    out.push_str(&format!("                {k} {c}\n"));
                }
            }
            out.push_str("            }\n");
        }
        out.push_str("        }\n");
    }
    out.push_str("    }\n");
}

/// Parse a plain unsigned count, naming the field so the error says which one.
/// Parse a port-sized count, naming the field so the error says which one.
fn parse_u16(s: &str, field: &str) -> Result<u16> {
    s.parse()
        .map_err(|_| anyhow::anyhow!("invalid {field} {s:?} (expected 0-65535)"))
}

fn parse_u32(s: &str, field: &str) -> Result<u32> {
    s.parse()
        .map_err(|_| anyhow::anyhow!("invalid {field} {s:?} (expected a whole number)"))
}

/// Parse a management permission. Only the two levels exist, and an unknown
/// word is refused rather than falling back to the safer one: silently granting
/// less than the operator wrote is how a group ends up unable to do its job for
/// reasons nobody can see in the configuration.
fn parse_permission(s: &str) -> Result<Permission> {
    match s {
        "read-only" => Ok(Permission::ReadOnly),
        "read-write" => Ok(Permission::ReadWrite),
        other => bail!("{other:?} is not a permission (read-only | read-write)"),
    }
}

/// An OSPF area id as the dotted quad the config and the daemon use.
///
/// `area 0` is how everyone writes the backbone, and how VyOS accepts it, but
/// an area id is a 32-bit number whose canonical spelling is a dotted quad. A
/// CLI that refuses the common spelling of the most common area is a CLI that
/// looks broken, so a bare number is converted rather than rejected.
fn area_id(v: &str) -> Result<String> {
    if let Ok(n) = v.parse::<u32>() {
        return Ok(std::net::Ipv4Addr::from(n).to_string());
    }
    crate::config::validate_ipv4(v)
        .with_context(|| format!("area {v:?}: a number (0) or a dotted quad (0.0.0.0)"))?;
    Ok(v.to_string())
}

fn parse_bool(s: &str) -> Result<bool> {
    Ok(match s {
        "true" | "on" | "yes" => true,
        "false" | "off" | "no" => false,
        _ => bail!("invalid boolean {s:?} (expected true|false)"),
    })
}

/// Parse a lease-time as a human duration into seconds. Accepts a bare number
/// (seconds — the historical form) or a compound of `<n>d`/`<n>h`/`<n>m`/`<n>s`
/// units (`12h`, `1h30m`, `7d`). Rejects empty, zero, or unknown units — the
/// resolved seconds render as networkd `DefaultLeaseTimeSec=`.
fn parse_duration_secs(s: &str) -> Result<u32> {
    if s.is_empty() {
        bail!("empty lease-time");
    }
    // A bare number is seconds (back-compatible with the old u32 form).
    if let Ok(n) = s.parse::<u32>() {
        if n == 0 {
            bail!("lease-time must be greater than zero");
        }
        return Ok(n);
    }
    let mut total: u64 = 0;
    let mut num = String::new();
    let mut saw_unit = false;
    for c in s.chars() {
        if c.is_ascii_digit() {
            num.push(c);
            continue;
        }
        if num.is_empty() {
            bail!("invalid lease-time {s:?}: expected <n>d/<n>h/<n>m/<n>s or bare seconds");
        }
        let too_large = || anyhow::anyhow!("lease-time {s:?} is too large");
        let v: u64 = num.parse().map_err(|_| too_large())?;
        let mult = match c {
            'd' => 86_400,
            'h' => 3_600,
            'm' => 60,
            's' => 1,
            _ => bail!("invalid lease-time unit {c:?} in {s:?} (use d/h/m/s)"),
        };
        total = total
            .checked_add(v.checked_mul(mult).ok_or_else(too_large)?)
            .ok_or_else(too_large)?;
        num.clear();
        saw_unit = true;
    }
    if !num.is_empty() {
        bail!("invalid lease-time {s:?}: trailing number without a unit");
    }
    if !saw_unit || total == 0 {
        bail!("lease-time {s:?} resolves to zero");
    }
    u32::try_from(total).map_err(|_| anyhow::anyhow!("lease-time {s:?} is too large"))
}

fn parse_wan_mode(s: &str) -> Result<WanMode> {
    Ok(match s {
        "failover" => WanMode::Failover,
        "load-balance" => WanMode::LoadBalance,
        _ => bail!("invalid multiwan mode {s:?} (expected failover|load-balance)"),
    })
}

/// The rendered keyword for a Multi-WAN mode (the inverse of [`parse_wan_mode`]).
fn wan_mode_str(m: WanMode) -> &'static str {
    match m {
        WanMode::Failover => "failover",
        WanMode::LoadBalance => "load-balance",
    }
}

/// A firewall blocklist entry: an IPv4 or IPv4 CIDR. Delegates to the config
/// validator so set-time feedback matches commit-time validation.
fn validate_block_entry(s: &str) -> Result<()> {
    crate::config::validate_cidr_or_ip(s)
}

/// A WireGuard key (base64 of 32 bytes). Delegates to the config validator so
/// set-time feedback matches commit-time validation.
fn validate_wg_key(s: &str) -> Result<()> {
    crate::config::validate_wg_key(s)
}

/// A WireGuard peer endpoint (`host:port`). Delegates to the config validator.
fn validate_endpoint(s: &str) -> Result<()> {
    crate::config::validate_endpoint(s)
}

/// A bare IPv4 address (e.g. a DHCP-advertised DNS server). Delegates to the
/// config validator.
fn validate_ipv4(s: &str) -> Result<()> {
    crate::config::validate_ipv4(s)
}

/// A bare IPv6 address (e.g. an RA-advertised RDNSS server). Delegates to the
/// config validator.
fn validate_ipv6(s: &str) -> Result<()> {
    crate::config::validate_ipv6(s)
}

fn validate_address(addr: &str) -> Result<()> {
    if addr == "dhcp" {
        return Ok(());
    }
    let (ip, prefix) = addr
        .split_once('/')
        .with_context(|| format!("address {addr:?} must be \"dhcp\" or an IPv4 CIDR"))?;
    ip.parse::<std::net::Ipv4Addr>()
        .with_context(|| format!("invalid IPv4 in {addr:?}"))?;
    let prefix: u8 = prefix
        .parse()
        .with_context(|| format!("invalid prefix in {addr:?}"))?;
    if prefix > 32 {
        bail!("prefix /{prefix} exceeds /32");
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

/// An address a port may be bound to: a bare IPv4 or IPv6 address, never a
/// prefix.
///
/// A CIDR is refused rather than silently truncated: `10.0.0.5/24` looks like it
/// binds a subnet, and a binding that quietly meant only `10.0.0.5` would be a
/// port security control that does not do what it reads as.
fn validate_bind_address(v: &str) -> anyhow::Result<()> {
    if v.contains('/') {
        anyhow::bail!("{v:?} is a prefix; bind one address at a time");
    }
    if v.parse::<std::net::IpAddr>().is_err() {
        anyhow::bail!("{v:?} is not an IP address");
    }
    Ok(())
}

/// The candidate a `configure` session starts from shows each rule a boot ran
/// as the previous version enforced it the way it is written, so the operator
/// sees what the saved file says and the next commit refuses it until fixed.
fn as_written(mut appliance: Appliance, running: &Path) -> Appliance {
    crate::boot_fallback::restore_written(&mut appliance, &legacy_beside(running));
    appliance
}

/// The boot's record of such rules, which lives beside RUNNING
/// ([`crate::boot_fallback::LEGACY`]).
fn legacy_beside(running: &Path) -> Vec<crate::config::BootLegacy> {
    crate::boot_fallback::read_legacy_at(&running.with_file_name("boot-legacy.json"))
}

/// The saved file spells a firewall rule `[[rule]]`, the CLI `firewall rule`
/// (audit 2026-11-27, §5.2). `set rule …` was answered with the whole config
/// tree; name the spelling instead. Not an alias: one path per setting keeps
/// `show`, completion and the grammar walk in step.
fn cli_spelling_hint(verb: &str, args: &[&str]) -> Option<String> {
    match args {
        ["rule", rest @ ..] => Some(format!(
            "unknown {verb} path: the configuration file's `[[rule]]` is `firewall rule` in \
             the CLI — `{verb} firewall rule {}`",
            rest.join(" ")
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    fn destination_zone_deny_candidate() -> Session {
        let mut session = Session::empty();
        for command in [
            "set system hostname transition-test",
            "set interface lan0 zone lan",
            "set interface wan0 zone wan",
            "set interface wan0 address 198.51.100.1/24",
            "set firewall rule restricted from lan",
            "set firewall rule restricted to wan",
            "set firewall rule restricted action drop",
            "set firewall rule restricted proto tcp",
            "set firewall rule restricted port 443",
        ] {
            run(&mut session, command).unwrap();
        }
        session
    }

    #[test]
    fn detached_commit_and_commit_confirm_refuse_ambiguous_deny_without_cleaning_draft() {
        let mut session = destination_zone_deny_candidate();
        assert!(session.materialize().is_ok(), "legacy parsing stays valid");
        assert!(session.commit().is_err());
        assert!(session.dirty());
        assert!(
            crate::confirm::commit_confirm(&mut session, &crate::repl::Apply::off(), 1).is_err()
        );
        assert!(session.dirty());
        run(&mut session, "set firewall rule restricted disabled true").unwrap();
        assert!(
            session.commit().is_ok(),
            "disabled policy can be edited safely"
        );
    }

    #[test]
    fn saved_legacy_deny_allows_unrelated_edit_but_rejects_change_before_save_or_export() {
        let directory = std::env::temp_dir().join(format!(
            "sentinel-destination-admission-{}",
            std::process::id()
        ));
        std::fs::create_dir(&directory).unwrap();
        let saved = directory.join("appliance.toml");
        let original = destination_zone_deny_candidate()
            .materialize()
            .unwrap()
            .to_toml()
            .unwrap();
        std::fs::write(&saved, &original).unwrap();
        let mut session = Session::load(&saved).unwrap();
        run(&mut session, "set system hostname renamed").unwrap();
        assert!(
            session.commit().is_ok(),
            "existing policy must not block unrelated maintenance"
        );
        run(&mut session, "set firewall rule restricted port 8443").unwrap();
        assert!(session.commit().is_err());
        assert!(session.save(None).is_err());
        let export = directory.join("export/appliance.toml");
        assert!(session.save(Some(&export)).is_err());
        assert!(session.dirty());
        assert!(!export.parent().unwrap().exists());
        assert_eq!(std::fs::read_to_string(&saved).unwrap(), original);
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1);

        // A corrupt baseline cannot silently turn into an empty/valid one.
        run(&mut session, "set firewall rule restricted disabled true").unwrap();
        std::fs::write(&saved, "invalid = [").unwrap();
        assert!(session.commit().is_err());
        assert!(session.save(None).is_err());
        assert_eq!(std::fs::read_to_string(&saved).unwrap(), "invalid = [");
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn save_as_cannot_grandfather_a_new_deny_from_the_destination_file() {
        let directory =
            std::env::temp_dir().join(format!("sentinel-save-as-admission-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let source = directory.join("source.toml");
        let destination = directory.join("legacy.toml");
        let original = "[system]\nhostname='safe-source'\n";
        std::fs::write(&source, original).unwrap();
        let legacy = destination_zone_deny_candidate().materialize().unwrap();
        let legacy_bytes = legacy.to_toml().unwrap();
        std::fs::write(&destination, &legacy_bytes).unwrap();
        let mut session = Session::load(&source).unwrap();
        session.replace_candidate(legacy);
        assert!(session.save(Some(&destination)).is_err());
        assert!(session.dirty());
        assert_eq!(std::fs::read_to_string(&source).unwrap(), original);
        assert_eq!(std::fs::read_to_string(&destination).unwrap(), legacy_bytes);
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 2);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn save_as_cannot_introduce_source_legacy_into_a_safe_or_missing_destination() {
        let directory = std::env::temp_dir().join(format!(
            "sentinel-save-as-legacy-source-{}",
            std::process::id()
        ));
        std::fs::create_dir(&directory).unwrap();
        let source = directory.join("legacy.toml");
        let destination = directory.join("safe.toml");
        let missing = directory.join("nested/missing.toml");
        let original = "[system]\nhostname='safe-target'\n";
        let legacy = destination_zone_deny_candidate()
            .materialize()
            .unwrap()
            .to_toml()
            .unwrap();
        std::fs::write(&source, &legacy).unwrap();
        std::fs::write(&destination, original).unwrap();
        let mut session = Session::load(&source).unwrap();
        assert!(
            session.commit().is_ok(),
            "unchanged stored legacy remains valid"
        );
        assert!(session.save(Some(&destination)).is_err());
        assert!(session.save(Some(&missing)).is_err());
        assert_eq!(std::fs::read_to_string(&source).unwrap(), legacy);
        assert_eq!(std::fs::read_to_string(&destination).unwrap(), original);
        assert!(!missing.parent().unwrap().exists());
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 2);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn two_node_ha_commands_round_trip_and_delete_without_losing_fields() {
        let mut s = super::Session::empty();
        for command in [
            "set system ha mode two-node",
            "set system ha heartbeat-listen 10.20.0.1:5441,[2001:db8::1]:5441",
            "set system ha heartbeat-peer 10.20.0.2:5441,[2001:db8::2]:5441",
            "set system ha peer-timeout-ms 1100",
            "set system ha startup-delay-ms 3000",
        ] {
            run(&mut s, command).unwrap();
        }
        let rendered = super::render_draft_only(&s.draft, false, None);
        let mut copy = super::Session::empty();
        for command in super::flatten_config(&rendered) {
            run(&mut copy, &command).unwrap();
        }
        assert_eq!(super::render_draft_only(&copy.draft, false, None), rendered);
        assert_eq!(
            copy.draft.ha.as_ref().unwrap().mode,
            crate::config::HaMode::TwoNode
        );
        assert_eq!(copy.draft.ha.as_ref().unwrap().heartbeat_listen.len(), 2);
        for field in [
            "heartbeat-listen",
            "heartbeat-peer",
            "peer-timeout-ms",
            "startup-delay-ms",
            "mode",
        ] {
            run(&mut copy, &format!("delete system ha {field}")).unwrap();
        }
        let h = copy.draft.ha.as_ref().unwrap();
        assert!(h.heartbeat_listen.is_empty() && h.heartbeat_peer.is_empty());
        assert!(h.peer_timeout_ms.is_none() && h.startup_delay_ms.is_none());
        assert_eq!(h.mode, crate::config::HaMode::Witness);
        assert!(run(&mut s, "set system ha mode automatic").is_err());
    }
    #[test]
    fn save_creates_missing_export_parent_before_locking() {
        let dir = std::env::temp_dir().join(format!("sentinel-save-parent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("nested/appliance.toml");
        let appliance =
            crate::config::Appliance::from_toml("[system]\nhostname=\"exported\"\n").unwrap();
        super::persist_appliance(&appliance, &path, false).unwrap();
        assert_eq!(
            crate::config::Appliance::load(&path)
                .unwrap()
                .system
                .hostname,
            "exported"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_failed_running_publication_does_not_advance_the_sessions_revision() {
        let directory = std::env::temp_dir().join(format!(
            "sentinel-commit-publication-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let mut session = super::Session::load(&directory.join("saved.toml")).unwrap();
        let previous = session.seen_running.clone();
        let blocked = directory.join("not-a-directory");
        std::fs::write(&blocked, "preserved").unwrap();
        assert!(
            session
                .note_committed_at(&blocked.join("running.toml"), "new revision")
                .is_err()
        );
        assert_eq!(session.seen_running, previous);
        assert_eq!(std::fs::read_to_string(&blocked).unwrap(), "preserved");
        let running = directory.join("running.toml");
        session.note_committed_at(&running, "new revision").unwrap();
        assert_eq!(session.seen_running.as_deref(), Some("new revision"));
        assert_eq!(std::fs::read_to_string(running).unwrap(), "new revision");
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn an_on_box_save_writes_the_running_configuration_never_the_candidate() {
        // CTRL-14: `set system hostname never-committed` + `save` wrote the
        // draft into the boot config. On the appliance save writes RUNNING and
        // refuses while the candidate has edits that were never applied.
        let directory =
            std::env::temp_dir().join(format!("sentinel-save-running-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let saved = directory.join("appliance.toml");
        let running = directory.join("running.toml");
        let booted = Appliance::from_toml("[system]\nhostname = 'booted'\n")
            .unwrap()
            .to_toml()
            .unwrap();
        std::fs::write(&saved, &booted).unwrap();

        let mut session = Session::load_live_at(&saved, &running).unwrap();
        session
            .set(&["system", "hostname", "never-committed"])
            .unwrap();
        let error = session.save_running_at(None, &running).unwrap_err();
        assert!(format!("{error:#}").contains("uncommitted"), "{error:#}");
        assert_eq!(std::fs::read_to_string(&saved).unwrap(), booted);

        // A commit that was admitted but whose activation was rolled back is
        // still not what runs.
        session.commit().unwrap();
        session.mark_uncommitted();
        assert!(session.save_running_at(None, &running).is_err());
        assert_eq!(std::fs::read_to_string(&saved).unwrap(), booted);

        // What a successful commit published is what save persists.
        let committed = Appliance::from_toml("[system]\nhostname = 'committed'\n")
            .unwrap()
            .to_toml()
            .unwrap();
        std::fs::write(&running, &committed).unwrap();
        let mut session = Session::load_live_at(&saved, &running).unwrap();
        session.save_running_at(None, &running).unwrap();
        let persisted = Appliance::load(&saved).unwrap();
        assert_eq!(persisted.system.hostname, "committed");
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn live_session_accepts_protected_reader_json_and_refuses_saved_symlinks() {
        let directory =
            std::env::temp_dir().join(format!("sentinel-live-json-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let saved = directory.join("saved.json");
        let running = directory.join("running.toml");
        let appliance = Appliance::from_toml("[system]\nhostname='json-live'\n").unwrap();
        std::fs::write(&saved, serde_json::to_vec(&appliance).unwrap()).unwrap();
        let session = Session::load_live_at(&saved, &running).unwrap();
        assert_eq!(session.materialize().unwrap().system.hostname, "json-live");
        let link = directory.join("linked.json");
        std::os::unix::fs::symlink(&saved, &link).unwrap();
        assert!(Session::load_live_at(&link, &running).is_err());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn fresh_sessions_inherit_unsaved_rules_and_stale_sessions_cannot_replace_them() {
        let directory =
            std::env::temp_dir().join(format!("sentinel-active-candidate-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let saved = directory.join("saved.toml");
        let running = directory.join("running.toml");
        std::fs::write(&saved, "[system]\nhostname='fw'\n").unwrap();
        let mut first = Session::load_live_at(&saved, &running).unwrap();
        let stale = Session::load_live_at(&saved, &running).unwrap();
        for line in [
            "set interface lan0 zone lan",
            "set firewall rule deny-http from lan",
            "set firewall rule deny-http action drop",
            "set firewall rule deny-http proto tcp",
            "set firewall rule deny-http port 80",
        ] {
            run(&mut first, line).unwrap();
        }
        let applied = first.commit().unwrap().to_toml().unwrap();
        first.note_committed_at(&running, &applied).unwrap();
        assert!(stale.ensure_current_at(&running).is_err());
        let mut second = Session::load_live_at(&saved, &running).unwrap();
        second.ensure_current_at(&running).unwrap();
        run(&mut second, "set interface lan0 description updated").unwrap();
        let config = second.commit().unwrap();
        assert_eq!(config.rules.len(), 1);
        assert_eq!(config.rules[0].name, "deny-http");
        assert!(Appliance::load(&saved).unwrap().rules.is_empty());
        assert_eq!(
            Appliance::load_active_at(&saved, &running)
                .unwrap()
                .rules
                .len(),
            1
        );
        std::fs::write(&running, "invalid = [").unwrap();
        assert!(Session::load_live_at(&saved, &running).is_err());
        assert!(Appliance::load_active_at(&saved, &running).is_err());
        std::fs::remove_file(&running).unwrap();
        assert!(first.ensure_current_at(&running).is_err());
        std::os::unix::fs::symlink(&saved, &running).unwrap();
        assert!(Session::load_live_at(&saved, &running).is_err());
        std::fs::remove_dir_all(directory).unwrap();
    }

    fn web_endpoint_session(enabled: bool) -> Session {
        let mut session = Session::empty();
        for command in [
            "set system hostname web-endpoint-atomicity",
            "set services web port 8443",
            "set services web listen-address 127.0.0.1",
            "set services web tls-cert /etc/velstra/certificate.pem",
            "set services web tls-key /etc/velstra/private-key.pem",
        ] {
            run(&mut session, command).unwrap();
        }
        session
            .set(&[
                "services",
                "web",
                "enable",
                if enabled { "true" } else { "false" },
            ])
            .unwrap();
        session.commit().unwrap();
        session
    }

    #[test]
    fn web_endpoint_port_parse_failures_leave_the_entire_candidate_unchanged() {
        for enabled in [false, true] {
            let mut session = web_endpoint_session(enabled);
            let before = session.materialize().unwrap().to_toml().unwrap();
            for value in [
                "",
                "not-a-port",
                "65536",
                "18446744073709551615",
                "-1",
                "1.5",
            ] {
                let dirty = session.dirty;
                let error = session
                    .set(&["services", "web", "port", value])
                    .unwrap_err();
                assert!(error.to_string().contains("services web port"));
                assert_eq!(session.dirty, dirty);
                assert_eq!(
                    session.materialize().unwrap().to_toml().unwrap(),
                    before,
                    "failed port command mutated the candidate: {value:?}"
                );
            }
        }
    }

    #[test]
    fn web_endpoint_zero_port_is_refused_before_enable_or_replacement() {
        for enabled in [false, true] {
            let mut session = web_endpoint_session(enabled);
            let before = session.materialize().unwrap().to_toml().unwrap();
            for value in ["0", "000", "+0"] {
                let dirty = session.dirty;
                let error = session
                    .set(&["services", "web", "port", value])
                    .unwrap_err();
                assert!(error.to_string().contains("1-65535"));
                assert_eq!(session.dirty, dirty);
                assert_eq!(session.materialize().unwrap().to_toml().unwrap(), before);
            }
        }
    }

    #[test]
    fn web_endpoint_invalid_addresses_are_refused_without_candidate_mutation() {
        for enabled in [false, true] {
            let mut session = web_endpoint_session(enabled);
            let before = session.materialize().unwrap().to_toml().unwrap();
            for value in [
                "",
                "not-an-address",
                "10.0.0.256",
                "2001:db8::zz",
                "[::1]",
                "127.0.0.1:8443",
                "127.0.0.1\nset services web enable true",
            ] {
                let dirty = session.dirty;
                let error = session
                    .set(&["services", "web", "listen-address", value])
                    .unwrap_err();
                assert!(error.to_string().contains("services web listen-address"));
                assert_eq!(session.dirty, dirty);
                assert_eq!(session.materialize().unwrap().to_toml().unwrap(), before);
            }
        }
    }

    #[test]
    fn web_endpoint_valid_values_still_deliberately_enable_the_service() {
        for port in ["1", "443", "65535"] {
            let mut session = web_endpoint_session(false);
            session.set(&["services", "web", "port", port]).unwrap();
            assert!(session.dirty);
            let configured = session.commit().unwrap();
            assert!(configured.services.web.enable);
            assert_eq!(configured.services.web.port, Some(port.parse().unwrap()));
            assert_eq!(
                configured.services.web.listen_address.as_deref(),
                Some("127.0.0.1")
            );
            assert_eq!(
                configured.services.web.tls_cert.as_deref(),
                Some("/etc/velstra/certificate.pem")
            );
        }
        for address in ["127.0.0.1", "0.0.0.0", "::1", "::", "2001:db8::1"] {
            let mut session = web_endpoint_session(false);
            session
                .set(&["services", "web", "listen-address", address])
                .unwrap();
            assert!(session.dirty);
            let configured = session.commit().unwrap();
            assert!(configured.services.web.enable);
            assert_eq!(configured.services.web.port, Some(8443));
            assert_eq!(
                configured.services.web.listen_address.as_deref(),
                Some(address)
            );
            assert_eq!(
                configured.services.web.tls_key.as_deref(),
                Some("/etc/velstra/private-key.pem")
            );
        }
    }

    #[test]
    fn disabled_and_enabled_web_tls_false_survive_rendered_cli_replay() {
        for enabled in [false, true] {
            let original = Appliance::from_toml(&format!(
                "[system]\nhostname = \"tls-roundtrip\"\n\
                 [services.web]\nenable = {enabled}\ntls = false\n"
            ))
            .unwrap();
            let rendered = render_appliance(&original);
            let commands = flatten_config(&rendered);
            assert!(
                commands
                    .iter()
                    .any(|line| line == "set services web tls false"),
                "{commands:?}"
            );
            assert!(commands.iter().all(|line| line != "set services web"));
            let mut replay = Session::empty();
            for command in &commands {
                run_cli_tokens(&mut replay, command).unwrap();
            }
            let restored = replay.commit().unwrap();
            assert_eq!(restored.services.web.enable, enabled);
            assert!(!restored.services.web.tls);
            assert_eq!(restored.to_toml().unwrap(), original.to_toml().unwrap());
            run_cli_tokens(&mut replay, "delete services web tls").unwrap();
            let reset = replay.commit().unwrap();
            assert!(reset.services.web.tls);
            assert_eq!(reset.services.web.is_empty(), !enabled);
        }
    }

    #[test]
    fn web_tls_file_references_survive_quoted_reading_and_cli_replay() {
        let paths = [
            ("/etc/velstra/cert.pem", "/etc/velstra/key.pem"),
            (
                "/var/lib/sentinel/TLS cert.pem",
                "/var/lib/sentinel/TLS key.pem",
            ),
            (
                r#"/tmp/cert "quoted" 'name'.pem"#,
                r#"/tmp/key "quoted" 'name'.pem"#,
            ),
            (r"/tmp/cert\literal.pem", r"/tmp/key\literal.pem"),
            ("# certificate.pem", "# private-key.pem"),
            ("  certificate.pem  ", "  private-key.pem  "),
            (
                "/tmp/cert $(literal);`text`&|<>*.pem",
                "/tmp/key $(literal);`text`&|<>*.pem",
            ),
            ("/tmp/cert{}[x]ü.pem", "/tmp/key{}[x]ü.pem"),
        ];
        for (certificate, key) in paths {
            for enabled in [false, true] {
                let mut original =
                    Appliance::from_toml("[system]\nhostname = \"tls-file-roundtrip\"\n").unwrap();
                original.services.web.enable = enabled;
                original.services.web.tls_cert = Some(certificate.into());
                original.services.web.tls_key = Some(key.into());
                original.validate().unwrap();
                for rendered in [
                    render_appliance(&original),
                    render_appliance_for_reading(&original),
                ] {
                    let commands = flatten_config(&rendered);
                    for (field, expected) in [("tls-cert", certificate), ("tls-key", key)] {
                        let matching: Vec<_> = commands
                            .iter()
                            .map(|line| {
                                assert!(!line.contains('\n') && !line.contains('\r'));
                                crate::repl::split_line(line).unwrap()
                            })
                            .filter(|words| words.get(3).is_some_and(|name| name == field))
                            .collect();
                        assert_eq!(matching.len(), 1, "{field}: {commands:?}");
                        assert_eq!(matching[0], ["set", "services", "web", field, expected]);
                    }
                    let mut replay = Session::empty();
                    for command in &commands {
                        run_cli_tokens(&mut replay, command).unwrap();
                    }
                    let restored = replay.commit().unwrap();
                    assert_eq!(restored.to_toml().unwrap(), original.to_toml().unwrap());
                }
            }
        }
    }

    #[test]
    fn web_tls_file_disabled_endpoint_replay_does_not_enable_the_server() {
        for tls in [true, false] {
            let mut original =
                Appliance::from_toml("[system]\nhostname = \"disabled-web-endpoint\"\n").unwrap();
            original.services.web.port = Some(9443);
            original.services.web.listen_address = Some("127.0.0.1".into());
            original.services.web.tls = tls;
            original.validate().unwrap();
            let commands = flatten_config(&render_appliance(&original));
            let mut replay = Session::empty();
            for command in &commands {
                run_cli_tokens(&mut replay, command).unwrap();
            }
            let restored = replay.commit().unwrap();
            assert!(!restored.services.web.enable, "{commands:?}");
            assert_eq!(restored.to_toml().unwrap(), original.to_toml().unwrap());
        }
    }

    #[test]
    fn web_tls_file_unsafe_references_are_rejected_before_candidate_mutation() {
        let mut session = Session::empty();
        run(&mut session, "set system hostname tls-path-validation").unwrap();
        session
            .set(&["services", "web", "tls-cert", "/etc/velstra/cert.pem"])
            .unwrap();
        session
            .set(&["services", "web", "tls-key", "/etc/velstra/key.pem"])
            .unwrap();
        let baseline = session.commit().unwrap();
        for field in ["tls-cert", "tls-key"] {
            // A tab is a control character like the rest: the one rule every
            // setting obeys (audit 8b6181, CTRL-08), not an exception for paths.
            for value in [
                "",
                "\0",
                "/tmp/one\ntwo.pem",
                "/tmp/one\rtwo.pem",
                "/tmp/one\ttwo.pem",
            ] {
                let dirty = session.dirty;
                let error = session
                    .set(&["services", "web", field, value])
                    .expect_err("unsafe path must fail at set time");
                assert!(error.to_string().contains("services web"));
                assert_eq!(session.dirty, dirty);
                assert_eq!(
                    session.materialize().unwrap().to_toml().unwrap(),
                    baseline.to_toml().unwrap()
                );
                let mut invalid = baseline.clone();
                match field {
                    "tls-cert" => invalid.services.web.tls_cert = Some(value.into()),
                    _ => invalid.services.web.tls_key = Some(value.into()),
                }
                let json = serde_json::to_string(&invalid).unwrap();
                let error = Appliance::from_json(&json)
                    .expect_err("declarative input must enforce the same path boundary");
                assert!(error.to_string().contains("services web"));
            }
        }
    }

    #[test]
    fn web_tls_file_reference_rendering_preserves_disclosure_without_reading_contents() {
        let scratch = crate::update::Scratch::new().unwrap();
        let certificate = scratch.join("certificate with spaces.pem");
        let key = scratch.join("key with spaces.pem");
        const CERTIFICATE_CONTENT: &str = "QA_CERT_CONTENT_MUST_NOT_APPEAR";
        const KEY_CONTENT: &str = "QA_KEY_CONTENT_MUST_NOT_APPEAR";
        std::fs::write(&certificate, CERTIFICATE_CONTENT).unwrap();
        std::fs::write(&key, KEY_CONTENT).unwrap();
        let mut session = Session::empty();
        for command in [
            "set system hostname tls-path-disclosure",
            "set update channel ent url https://updates.example/ent",
            "set update channel ent public-key file:/etc/velstra/release.pem",
            "set update channel ent subscription-key velstra-ent-11aa22bb",
        ] {
            run(&mut session, command).unwrap();
        }
        session
            .set(&["services", "web", "tls-cert", certificate.to_str().unwrap()])
            .unwrap();
        session
            .set(&["services", "web", "tls-key", key.to_str().unwrap()])
            .unwrap();
        let original = session.commit().unwrap();
        let redacted =
            crate::redact::appliance(&original, crate::redact::Disclosure::NoSecrets).unwrap();
        for (rendered, entitlement_disclosed) in [
            (render_appliance(&original), true),
            (render_appliance_for_reading(&original), false),
            (render_appliance(&redacted), false),
        ] {
            assert!(!rendered.contains(CERTIFICATE_CONTENT));
            assert!(!rendered.contains(KEY_CONTENT));
            assert_eq!(
                rendered.contains("velstra-ent-11aa22bb"),
                entitlement_disclosed
            );
            for (field, expected) in [
                ("tls-cert", certificate.to_str().unwrap()),
                ("tls-key", key.to_str().unwrap()),
            ] {
                let commands = flatten_config(&rendered);
                assert!(
                    commands
                        .iter()
                        .any(|line| crate::repl::split_line(line).unwrap()
                            == ["set", "services", "web", field, expected]),
                    "{field}: {commands:?}"
                );
            }
        }
    }

    /// The whole specification of `flatten_config`, as a round trip: render a
    /// config, flatten it to commands, feed those commands back through the
    /// *real* CLI parser, and render again. The two documents must be identical.
    ///
    /// That proves three things at once which no narrower test would — every
    /// line it emits is a command the CLI accepts, the path it reconstructs is
    /// the right one, and nothing in the config is lost on the way out. It is
    /// also why the web console can use the same rule to make every setting
    /// editable without knowing what any of them mean.
    #[test]
    fn flattened_commands_rebuild_the_configuration_they_came_from() {
        let toml = r#"
[system]
hostname = "edge"
# Who may manage the box, and with what permission. Here because the renderer
# once dropped both — the console then showed an administrator as having no
# management access, and a config copied to a second appliance lost every
# permission it had been given, silently.
[[system.group]]
name = "operators"
permission = "read-write"
[[system.login]]
username = "vera"
hashed-password = "$6$Xf3Kd8Qz$abcdefghijklmnopqrstuvwxyz0123456789"
group = "operators"
[[interface]]
name = "eth0"
zone = "wan"
address = "203.0.113.2/24"
[[interface]]
name = "eth1"
zone = "lan"
address = "10.0.0.1/24"
[firewall]
blocklist = ["203.0.113.7"]
[zone.lan]
default_action = "accept"
[[rule]]
name = "web-in"
from = "wan"
to = "lan"
proto = "tcp"
port = "443"
action = "accept"
description = "published web service"
[[nat.source]]
name = "wan-masq"
zone = "wan"
[[nat.destination]]
name = "web"
zone = "wan"
proto = "tcp"
port = 443
to = "10.0.0.10:443"
"#;
        let original = render_appliance(&Appliance::from_toml(toml).unwrap());
        let commands = flatten_config(&original);
        assert!(
            commands
                .iter()
                .any(|c| c.contains("description published web service")),
            "a multi-word value was split: {commands:#?}"
        );
        for expected in [
            "set system login vera group operators",
            "set system group operators permission read-write",
        ] {
            assert!(
                commands.iter().any(|c| c == expected),
                "{expected:?} is not in the flattened config: {commands:#?}"
            );
        }

        // Replay into an empty session, exactly as the console would.
        let dir = std::env::temp_dir().join(format!("sentinel-flatten-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("appliance.toml");
        let _ = std::fs::remove_file(&path);
        let mut session = Session::load(&path).unwrap();
        let act = crate::repl::Apply::off();
        let mut ctx: Vec<String> = Vec::new();
        for command in &commands {
            assert!(
                !crate::repl::exec_line(&mut session, &act, &mut ctx, command),
                "{command} ended the session"
            );
        }
        let rebuilt = render_appliance(&session.commit().unwrap());
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            rebuilt, original,
            "the configuration did not survive being flattened to commands"
        );
    }

    /// A bridge port with no settings of its own still comes out of
    /// `show configuration commands`.
    ///
    /// The renderer hides interfaces that carry no configuration, so a box with
    /// twelve NICs and two in use does not print ten empty blocks. A bridge
    /// port carries none — that is what a bridge port *is*, an interface whose
    /// whole job is to be named by the bridge — and hiding it meant the
    /// commands rebuilt a bridge whose members had never been declared. The
    /// copy then refused to commit, naming an interface the operator could see
    /// in front of them on the original box.
    #[test]
    fn a_bridge_port_with_no_settings_of_its_own_survives_the_round_trip() {
        let toml = r#"
[system]
hostname = "fw"
[[interface]]
name = "eth1"
[[interface]]
name = "eth2"
[[interface]]
name = "br0"
type = "bridge"
member = ["eth1", "eth2"]
zone = "lan"
address = "10.0.0.1/24"
[zone.lan]
default_action = "accept"
"#;
        let original = render_appliance(&Appliance::from_toml(toml).unwrap());
        let commands = flatten_config(&original);
        assert!(
            commands.iter().any(|c| c == "set interface eth1"),
            "the port itself has to be declared: {commands:#?}"
        );

        let dir = std::env::temp_dir().join(format!("sentinel-brport-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("appliance.toml");
        let _ = std::fs::remove_file(&path);
        let mut session = Session::load(&path).unwrap();
        for command in &commands {
            let toks: Vec<&str> = command.split_whitespace().skip(1).collect();
            session
                .set(&toks)
                .unwrap_or_else(|e| panic!("{command}: {e:#}"));
        }
        let rebuilt = render_appliance(
            &session
                .commit()
                .expect("the rebuilt bridge commits — its members exist"),
        );
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(rebuilt, original);
    }

    /// The configuration the appliance ships with parses, validates, and comes
    /// back out of `show configuration commands` unchanged.
    ///
    /// `example-appliance.toml` is not documentation: `flake.nix` bakes it into
    /// the image as the **factory configuration** a freshly installed box boots
    /// with. Nothing else in the fast test loop reads it, so a field renamed in
    /// `config.rs` — or a value the validator learned to refuse — takes it out
    /// silently, and the first sign is an installed appliance that comes up
    /// with no configuration at all. Under a fail-closed default that is a box
    /// that cannot be reached to fix.
    ///
    /// The round trip is here for the second half of that: the factory config
    /// is also the first thing anybody copies off a new box, and a setting that
    /// does not survive being flattened is one the copy quietly does without.
    #[test]
    fn the_shipped_factory_configuration_parses_and_survives_a_round_trip() {
        let toml = include_str!("../example-appliance.toml");
        let appliance = Appliance::from_toml(toml)
            .expect("example-appliance.toml is the factory config — it must parse and validate");

        let original = render_appliance(&appliance);
        let commands = flatten_config(&original);
        let dir = std::env::temp_dir().join(format!("sentinel-factory-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("appliance.toml");
        let _ = std::fs::remove_file(&path);
        let mut session = Session::load(&path).unwrap();
        for command in &commands {
            let toks: Vec<&str> = command.split_whitespace().skip(1).collect();
            session
                .set(&toks)
                .unwrap_or_else(|e| panic!("{command}: {e:#}"));
        }
        let rebuilt = render_appliance(&session.commit().expect("the replay commits"));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            rebuilt, original,
            "the factory configuration did not survive `show configuration commands`"
        );
    }

    /// The same round trip over the routing surface, which the fixture above
    /// does not touch at all.
    ///
    /// That gap was not theoretical: `blackhole`, `distance` and `set-next-hop`
    /// were all reachable in the config file, the CLI and the console, and none
    /// of the three came back out of `show configuration commands`. A blackhole
    /// route vanished *entirely* — with no `via` and no `dev` it rendered as a
    /// block with no fields, and a block with no fields flattens to no command.
    ///
    /// What that costs is worth stating: these commands are what gets copied
    /// into a ticket or onto a second appliance. A null route that quietly does
    /// not arrive is traffic being forwarded that somebody decided to discard.
    #[test]
    fn the_routing_configuration_survives_the_same_round_trip() {
        let toml = r#"
[system]
hostname = "edge"
[[interface]]
name = "eth0"
zone = "lan"
address = "10.0.0.1/24"
[[interface]]
name = "eth1"
zone = "wan"
address = "192.0.2.1/24"
address6 = "2001:db8:1::1/64"
[[interface]]
name = "eth2"
hw-id = "52:54:00:00:02:01"
mtu = 1522
[protocols]
router-id = "10.0.0.1"

# Nowhere to send, which is the whole point — and the shape that used to
# disappear.
[[protocols.static]]
prefix = "198.51.100.0/24"
blackhole = true
# A floating default: worse than anything learned, so it only takes over when
# the learned route goes away.
[[protocols.static]]
prefix = "203.0.113.0/24"
via = "192.0.2.254"
distance = 200
[[protocols.static]]
prefix = "10.10.0.0/16"
via = "10.0.0.2"
vrf = "blue"

[protocols.ospf]
redistribute = ["static"]
stub-areas = ["0.0.0.1"]
stub-default-cost = 10
auth-type = "md5"
auth-key = "ospfsecret"
auth-key-id = 7
hello-interval = 5
dead-interval = 20
[[protocols.ospf.interface]]
name = "eth0"
area = "0.0.0.0"
[[protocols.ospf3.interface]]
name = "eth1"
area = "0.0.0.0"

[protocols.rip]
interfaces = ["eth0"]
redistribute = ["connected"]
[protocols.ripng]
interfaces = ["eth1"]
redistribute = ["static"]
[protocols.babel]
interfaces = ["eth0"]
redistribute = ["connected"]

[protocols.isis]
interfaces = ["eth0"]
system-id = "0100.0000.0001"
area = "49.0001"
level = "2"
metric = 20
network-type = "point-to-point"
l2-to-l1-leaking = true
bfd = true
auth-type = "hmac-sha256"
auth-key = "secret123"
auth-key-id = 1

# A bridge whose System ID comes from its port's NIC.
[protocols.spb]
bridge-priority = 4096
sp-source-id = 42
mcid-name = "region one"
mcid-revision = 7
mcid-check = "ignore"
spvid-pool = "101-199"
digest-convention = "loop-free-mcast-only"
hello-interval = 2
auth-type = "hmac-sha256"
auth-key = "spbsecret"
[[protocols.spb.interface]]
name = "eth2"
metric = 20
port-id = 32770
[[protocols.spb.bvid]]
vid = 4051
mode = "spbm"
ect = 2
[[protocols.spb.bvid]]
vid = 100
mode = "spbv"
spvid = 101
[[protocols.spb.service]]
isid = 10000
bvid = 4051
transmit = false
[[protocols.spb.spbv-mac]]
mac = "01:00:5e:00:00:01"
vid = 100
receive = false

[protocols.bgp]
local-as = 65001
network = ["10.0.0.0/24"]
redistribute = ["connected"]
cluster-id = "10.0.0.1"
confederation-id = 65100
confederation-members = [65002]
community = ["65001:200"]
large-community = ["65001:1:2"]
ext-community = ["rt:65001:5"]
multipath = 4
rpki-reject-invalid = true
ebgp-require-policy = true
[[protocols.bgp.aggregate]]
prefix = "10.0.0.0/8"
summary-only = true
[[protocols.bgp.roa]]
prefix = "10.0.0.0/8"
max-length = 24
origin-as = 65001
[[protocols.bgp.neighbor]]
address = "192.0.2.2"
remote-as = 65002
ttl-security = 2
max-prefix = 1000
default-originate = true
add-path = true
extended-nexthop = true
export = "to-peers"
role = "customer"
bfd = true
update-source = "10.0.0.1"
description = "upstream"
hold-time = 90

[[protocols.vrrp]]
name = "ha"
interface = "eth0"
vrid = 51
priority = 200
track-interface = ["eth1"]
virtual-address = ["10.0.0.254"]
address-interface = "eth1"

[[protocols.vrf]]
name = "blue"
table = 100
rd = "65001:100"
interfaces = ["eth0"]
import = "to-peers"

[protocols.bfd]
min-tx = 300
detect-mult = 5
echo = true
[protocols.multicast]
igmp = true
robustness = 3
[[protocols.multicast.interface]]
name = "eth0"
role = "querier"
[[protocols.multicast.interface]]
name = "eth1"
role = "upstream"
[protocols.multicast.pim]
enabled = true
rp-address = "10.0.0.9"
interface = ["eth0", "eth1"]
hello-interval = 15
spt-threshold = 0

[[policy.prefix-list]]
name = "customers"
[[policy.prefix-list.rule]]
seq = 10
prefix = "10.0.0.0/8"
le = 24
[[policy.prefix-list.rule]]
seq = 20
prefix = "172.16.0.0/12"
ge = 16
[evpn]
vtep-ip = "10.0.0.1"
underlay-interface = "eth1"
encapsulation = "vxlan"
udp-port = 4789
mtu = 9000
[[evpn.instance]]
name = "tenant-a"
evi = 100
vni = 10100
rd = "10.0.0.1:100"
rt-import = ["rt:65001:100"]
rt-export = ["rt:65001:100"]
interface = ["eth0"]
advertise-mac = ["02:00:00:00:00:09"]
[[evpn.ip-vrf]]
name = "blue"
l3-vni = 10999
rt-import = ["rt:65001:999"]
rt-export = ["rt:65001:999"]
advertise-prefix = ["10.20.0.0/24"]
router-mac = "02:00:00:00:00:01"

[[policy.route-map]]
name = "to-peers"
default = "reject"
[[policy.route-map.rule]]
seq = 10
match-prefix-list = "customers"
set-metric = 100
set-next-hop = "192.0.2.9"
add-community = ["65001:100"]
action = "accept"
[[policy.route-map.rule]]
seq = 20
protocol = "static"
metric-le = 50
action = "reject"
"#;
        let original = render_appliance(&Appliance::from_toml(toml).unwrap());
        let commands = flatten_config(&original);
        for expected in [
            "set protocols static 198.51.100.0/24 blackhole true",
            "set protocols static 203.0.113.0/24 distance 200",
            "set policy route-map to-peers rule 10 set next-hop 192.0.2.9",
            "set protocols multicast pim rp-address 10.0.0.9",
            "set protocols multicast pim interface eth0",
            "set protocols spb bridge-priority 4096",
            "set protocols spb mcid-name region one",
            "set protocols spb spvid-pool 101-199",
            "set protocols spb interface eth2 port-id 32770",
            "set protocols spb bvid 100 spvid 101",
            "set protocols spb service 10000 transmit false",
            "set protocols spb spbv-mac 01:00:5e:00:00:01 receive false",
            "set evpn instance tenant-a vni 10100",
            "set evpn instance tenant-a rt-import rt:65001:100",
            "set evpn ip-vrf blue l3-vni 10999",
            "set evpn encapsulation vxlan",
            "set evpn instance tenant-a interface eth0",
        ] {
            assert!(
                commands.iter().any(|c| c == expected),
                "{expected:?} is not in the flattened config: {commands:#?}"
            );
        }

        let dir = std::env::temp_dir().join(format!("sentinel-flatten-rt-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("appliance.toml");
        let _ = std::fs::remove_file(&path);
        let mut session = Session::load(&path).unwrap();
        let act = crate::repl::Apply::off();
        let mut ctx: Vec<String> = Vec::new();
        for command in &commands {
            assert!(
                !crate::repl::exec_line(&mut session, &act, &mut ctx, command),
                "{command} ended the session"
            );
        }
        let rebuilt = render_appliance(&session.commit().unwrap());
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            rebuilt, original,
            "the routing configuration did not survive being flattened to commands"
        );
    }

    /// And again over the services, VPN, PKI and account surface, which neither
    /// of the two fixtures above touches.
    ///
    /// This one found `[system.aaa]` and `[system.metrics]` missing entirely.
    /// The AAA loss is the worse of the two: a configuration copied to a second
    /// appliance arrived with no directory at all and fell back to whatever
    /// local accounts came with it. An authentication setting that disappears is
    /// worse than one that is wrong, because nothing about the copy looks
    /// incomplete.
    #[test]
    fn the_services_configuration_survives_the_same_round_trip() {
        let toml = r#"
[system]
hostname = "svc"
[system.metrics]
enable = true
[[system.aaa.radius]]
server = "10.0.0.5"
secret = "radsecret"
[[system.aaa.ldap]]
server = "ldap.example.com"
base-dn = "dc=example,dc=com"
[[system.aaa.tacacs]]
server = "10.0.0.7"
secret = "tacsecret"

[[interface]]
name = "eth0"
zone = "lan"
address = "10.0.0.1/24"
[interface.dhcp-server]
pool-offset = 100
pool-size = 100
[[interface.dhcp-server.static-mapping]]
name = "printer"
mac = "aa:bb:cc:dd:ee:ff"
ip = "10.0.0.50"
[interface.router-advert]
managed = true
[interface.qos]
discipline = "cake"
bandwidth = "100mbit"
[[interface]]
name = "eth1"
zone = "wan"
address = "192.0.2.1/24"
[[interface]]
name = "wg0"
type = "wireguard"
zone = "wan"
address = "10.9.0.1/24"
[[interface]]
name = "vti0"
type = "vti"
vti-key = 42
zone = "lan"
address = "10.255.0.1/30"
mss = "pmtu"

[services.snmp]
community = "public"
location = "rack 4"
contact = "noc@example.com"
[services.mdns]
interface = ["eth0", "eth1"]
[services.dyndns]
provider = "cloudflare"
hostname = "fw.example.com"
login = "user"
password = "pw"
[services.dhcp-relay]
interface = ["eth1"]
server = ["10.0.0.9"]
[[services.syslog.target]]
host = "10.0.0.9"
port = 514
proto = "udp"
[services.alerts]
webhook = ["https://hooks.example.com/x"]
[[services.reverse-proxy]]
name = "site1"
port = 443
backends = ["10.0.0.20:8080"]
[[services.broadcast-relay]]
name = "games"
port = 27015
interface = ["eth0", "eth1"]

[[nat.destination]]
name = "web"
zone = "wan"
proto = "tcp"
port = 443
to = "10.0.0.10:443"
[[load-balancer]]
name = "web"
zone = "wan"
vip = "203.0.113.10"
proto = "tcp"
port = 443
backends = ["10.0.0.11:8443"]
[multiwan]
mode = "failover"

[[vpn.ipsec]]
name = "tun1"
local = "192.0.2.1"
remote = "198.51.100.1"
psk = "sharedsecret"
local-subnet = "10.0.0.0/24"
remote-subnet = "10.1.0.0/24"
[[vpn.ipsec]]
name = "branch"
local = "192.0.2.1"
remote = "198.51.100.2"
psk = "anothersecret"
vti = "vti0"
[[vpn.wireguard]]
name = "wg0"
private-key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
listen-port = 51820

[pki]
[[pki.ca]]
name = "house"
common-name = "House CA"
[[pki.certificate]]
name = "web"
ca = "house"
common-name = "www.example.com"
"#;
        let original = render_appliance(&Appliance::from_toml(toml).unwrap());
        let commands = flatten_config(&original);
        for expected in [
            "set system aaa radius 10.0.0.5 secret radsecret",
            "set system aaa ldap ldap.example.com base-dn dc=example,dc=com",
            "set system aaa tacacs 10.0.0.7 secret tacsecret",
            "set system metrics enable true",
        ] {
            assert!(
                commands.iter().any(|c| c == expected),
                "{expected:?} is not in the flattened config: {commands:#?}"
            );
        }

        let dir = std::env::temp_dir().join(format!("sentinel-flatten-svc-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("appliance.toml");
        let _ = std::fs::remove_file(&path);
        let mut session = Session::load(&path).unwrap();
        let act = crate::repl::Apply::off();
        let mut ctx: Vec<String> = Vec::new();
        for command in &commands {
            assert!(
                !crate::repl::exec_line(&mut session, &act, &mut ctx, command),
                "{command} ended the session"
            );
        }
        let rebuilt = render_appliance(&session.commit().unwrap());
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            rebuilt, original,
            "the services configuration did not survive being flattened to commands"
        );
    }

    /// The fourth pass: the firewall's group kinds, NAT's other shapes, the
    /// detector, flow export and the serial console.
    ///
    /// This one found five more missing — `feed-group`, `user-group`,
    /// `sni-block`, `services flow-export` and `system console` — and, while
    /// fixing them, two of my own: the group renderer wrote `source` where the
    /// grammar says `url` and `user`. Both were caught the same way, by feeding
    /// the printout back in rather than by reading it.
    #[test]
    fn the_firewall_extras_survive_the_same_round_trip() {
        let toml = r#"
[system]
hostname = "fw2"
[system.console]
device = "ttyS0"
speed = 115200
[update]
url = "https://updates.example.com/"
public-key = "file:/etc/sentinel/update.pem"

[[interface]]
name = "eth0"
zone = "lan"
address = "10.0.0.1/24"
[[interface]]
name = "eth1"
zone = "wan"
address = "192.0.2.1/24"
address6 = "2001:db8:1::1/64"
[[interface]]
name = "eth1.20"
parent = "eth1"
vlan = 20
zone = "dmz"
address = "10.20.0.1/24"
[[interface]]
name = "eth2"
[[interface]]
name = "eth3"
[[interface]]
name = "br0"
type = "bridge"
member = ["eth2", "eth3"]
zone = "lan"
[[interface]]
name = "eth4"
description = "pppoe uplink NIC"

[[interface]]
name = "ppp0"
type = "pppoe"
parent = "eth4"
zone = "wan"
[interface.pppoe]
username = "user@isp"
password = "pw"

[firewall]
stateful = true
fail_closed = true
source-validation = "strict"
[firewall.group.address]
servers = ["10.0.0.10/32", "10.0.0.11/32"]
[firewall.group.port]
web = ["80", "443"]
[firewall.group.domain]
ads = ["doubleclick.net", "ads.example.com"]
[firewall.group.user]
admins = ["vera"]
[firewall.group.mac]
printers = ["aa:bb:cc:dd:ee:ff"]
[firewall.group.interface]
trusted = ["eth0"]
[firewall.group.feed]
bogons = ["https://example.com/bogons.txt"]
[[firewall.syn-protect]]
port = 443
mss = 1460

[[rule]]
name = "web-in"
from = "wan"
proto = "tcp"
port = "443"
action = "accept"
log = true
source_group = "servers"
limit = 100
burst = 50
[[rule]]
name = "office-hours"
from = "lan"
to = "wan"
proto = "tcp"
action = "accept"
port_group = "web"
[rule.schedule]
days = ["mon", "tue", "wed", "thu", "fri"]
start = "08:00"
end = "18:00"
[[rule]]
name = "no-ads"
from = "lan"
proto = "tcp"
port = "443"
action = "reject"
destination_group = "ads"
# A rule that names a message type rather than a port.
[[rule]]
name = "ping-in"
from = "wan"
proto = "icmp"
icmp-type = "echo-request"
action = "accept"
[[rule]]
name = "pmtu"
from = "wan"
proto = "icmpv6"
icmp-type = "packet-too-big"
action = "accept"

[[nat.source]]
name = "cgn"
zone = "wan"
cgnat-block-size = 512
cgnat-base-port = 1024
[[nat.destination]]
name = "web"
zone = "wan"
proto = "tcp"
port = 443
to = "10.0.0.10:443"
hairpin = true
[[nat.npt66]]
name = "v6"
interface = "eth1"
internal = "fd00:1::/48"
external = "2001:db8:2::/48"

[services.portal]
zone = "lan"
port = 8080
passphrase = "guest"
[services.ids]
interface = ["eth1"]
home-net = ["10.0.0.0/24"]
block-on-alert = true
ruleset = ["/var/lib/suricata/rules/et.rules"]
sni-block = ["tracker.example.com"]
[services.flow-export]
collector = "10.0.0.9:2055"
interval = 60
[services.port-mapping]
zone = "lan"
wan-zone = "wan"
"#;
        let original = render_appliance(&Appliance::from_toml(toml).unwrap());
        let commands = flatten_config(&original);
        for expected in [
            "set firewall group feed-group bogons url https://example.com/bogons.txt",
            "set firewall group user-group admins user vera",
            "set firewall group mac-group printers mac aa:bb:cc:dd:ee:ff",
            "set firewall group interface-group trusted interface eth0",
            "set services ids sni-block tracker.example.com",
            "set services flow-export collector 10.0.0.9:2055",
            "set system console device ttyS0",
            "set firewall rule ping-in icmp-type echo-request",
            "set firewall rule pmtu icmp-type packet-too-big",
        ] {
            assert!(
                commands.iter().any(|c| c == expected),
                "{expected:?} is not in the flattened config: {commands:#?}"
            );
        }

        let dir = std::env::temp_dir().join(format!("sentinel-flatten-fw2-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("appliance.toml");
        let _ = std::fs::remove_file(&path);
        let mut session = Session::load(&path).unwrap();
        let act = crate::repl::Apply::off();
        let mut ctx: Vec<String> = Vec::new();
        for command in &commands {
            assert!(
                !crate::repl::exec_line(&mut session, &act, &mut ctx, command),
                "{command} ended the session"
            );
        }
        let rebuilt = render_appliance(&session.commit().unwrap());
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            rebuilt, original,
            "the firewall extras did not survive being flattened to commands"
        );
    }

    /// Every interface type the config file accepts is also settable from the
    /// CLI and rendered back.
    ///
    /// The list lives in three places — the enum, the CLI's `set … type` match
    /// and the renderer's — and nothing tied them together. `vti` was added to
    /// the enum and the renderer and not to the setter, which made it
    /// file-configurable and CLI-unreachable: a whole interface type that could
    /// be written into `appliance.toml` and never typed. The round-trip fixture
    /// caught it by accident; this catches it on purpose, and for every type.
    #[test]
    fn every_interface_type_is_reachable_from_the_cli() {
        let types = [
            "bridge",
            "bond",
            "dummy",
            "wireguard",
            "pppoe",
            "gre",
            "ipip",
            "gretap",
            "macvlan",
            "macsec",
            "l2tpv3",
            "vti",
            "wireless",
            "wwan",
        ];
        for ty in types {
            let dir =
                std::env::temp_dir().join(format!("sentinel-iftype-{}-{ty}", std::process::id()));
            let _ = std::fs::create_dir_all(&dir);
            let path = dir.join("appliance.toml");
            let _ = std::fs::remove_file(&path);
            let mut session = Session::load(&path).unwrap();
            let act = crate::repl::Apply::off();
            let mut ctx: Vec<String> = Vec::new();
            for command in [
                "set system hostname fw",
                &format!("set interface x0 type {ty}"),
            ] {
                assert!(
                    !crate::repl::exec_line(&mut session, &act, &mut ctx, command),
                    "{command} ended the session"
                );
            }
            let shown = render_draft_only(&session.draft, true, Some("interface"));
            assert!(
                shown.contains(&format!("type {ty}")),
                "`set interface x0 type {ty}` did not reach the configuration:\n{shown}"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// The fifth pass: the link types that are not just a NIC with an address,
    /// and the road-warrior VPN.
    ///
    /// One loss, and a quiet one — `mss`. A tunnel without its MSS clamp carries
    /// small traffic perfectly and hangs on anything large, which is the hardest
    /// failure on this list to recognise from the symptom.
    #[test]
    fn the_link_types_survive_the_same_round_trip() {
        let toml = r#"
[system]
hostname = "iface"
keyboard = "de"
locale = "de_DE.UTF-8"
timezone = "Europe/Berlin"

[[interface]]
name = "eth0"
zone = "lan"
address = "10.0.0.1/24"
mtu = 9000
mss = "1400"
mac = "02:00:00:00:00:01"
description = "the inside"
[interface.ip]
proxy-arp = true
proxy-arp-pvlan = true
arp-cache-timeout = 30
arp-filter = true
arp-accept = true
arp-announce = true
directed-broadcast = true
[interface.ipv6]
disable-forwarding = true
no-link-local = true
dad-transmits = 2
accept-dad = 2
[[interface]]
name = "eth1"
zone = "wan"
address = "dhcp"
address6 = "dhcp"
[interface.ip]
disable-forwarding = true
arp-ignore = true
[interface.dhcp]
client-id = "duid"
duid = "00:03:00:01:02:00:00:00:00:02"
host-name = "fw"
vendor-class-id = "sentinel"
user-class = "residential"
no-default-route = true
default-route-distance = 210
reject = ["192.0.2.9", "198.51.100.0/24"]
[interface.dhcpv6]
duid = "00:03:00:01:02:00:00:00:00:01"
rapid-commit = true
parameters-only = true
no-release = true
[[interface]]
name = "eth2"
disabled = true
description = "spare"
mirror-ingress = "eth0"
mirror-egress = "eth0"

[[interface]]
name = "eth5"
description = "bridge member"
vlan-tagged = [10, 20]
vlan-untagged = 1
[interface.bridge-port]
cost = 100
priority = 32
learning = false
[[interface]]
name = "eth3"
description = "bond member"
[interface.ethernet]
speed = 1000
duplex = "full"
rx-ring = 4096
tx-ring = 4096
rx-usecs = 50
adaptive-tx = true
[[interface]]
name = "eth4"
description = "bond member"
[[interface]]
name = "bond0"
type = "bond"
member = ["eth3", "eth4"]
bond-mode = "802.3ad"
zone = "lan"
[interface.bond]
hash-policy = "layer3+4"
lacp-rate = "fast"
min-links = 1
primary = "eth3"
mii-interval = 100
arp-interval = 2000
arp-target = ["10.0.0.1"]
[[interface]]
name = "br0"
type = "bridge"
member = ["eth5"]
vlan-aware = true
zone = "lan"
[interface.bridge]
stp = true
priority = 4096
hello-time = 2
max-age = 20
forward-delay = 15
ageing-time = 300
igmp-snooping = true
igmp-querier = true
[[interface]]
name = "eth0.10"
pd-from = "eth1"
pd-subnet = 3
parent = "eth0"
vlan = 10
vlan-protocol = "802.1ad"
zone = "dmz"
address = "10.10.0.1/24"
[[interface]]
name = "mv0"
type = "macvlan"
parent = "eth0"
macvlan-mode = "bridge"
zone = "lan"
[[interface]]
name = "sec0"
type = "macsec"
parent = "eth0"
macsec-key = "0123456789abcdef0123456789abcdef"
macsec-peer = "02:00:00:00:00:99"
zone = "lan"
[[interface]]
name = "tun0"
type = "gre"
local = "192.0.2.1"
remote = "198.51.100.1"
key = 42
ttl = 64
zone = "wan"
[[interface]]
name = "l2tp1"
type = "l2tpv3"
local = "192.0.2.1"
remote = "198.51.100.2"
key = 7
zone = "wan"
[[interface]]
name = "tun1"
type = "ipip"
local = "192.0.2.1"
remote = "198.51.100.3"
zone = "wan"
[[interface]]
name = "dum0"
type = "dummy"
address = "10.255.0.1/32"
zone = "lan"

[vpn.openconnect]
certificate = "web"
port = 4443
zone = "lan"
pool = "10.9.0.0/24"
dns = ["10.0.0.1"]
routes = ["10.0.0.0/8"]
default-route = false
[[vpn.openconnect.user]]
name = "alice"
password = "secretpw"

[pki]
[[pki.ca]]
name = "house"
common-name = "House CA"
[[pki.certificate]]
name = "web"
ca = "house"
common-name = "vpn.example.com"
"#;
        let original = render_appliance(&Appliance::from_toml(toml).unwrap());
        let commands = flatten_config(&original);
        assert!(
            commands.iter().any(|c| c == "set interface eth0 mss 1400"),
            "the MSS clamp is not in the flattened config: {commands:#?}"
        );
        // Spot-check one setting out of each per-link block, because these four
        // arrive from the file as sub-tables and leave through a renderer that
        // has to know each of them by name — the exact shape that has silently
        // dropped settings six times now.
        for want in [
            "set system keyboard de",
            "set system timezone Europe/Berlin",
            "set interface eth0 ip proxy-arp true",
            "set interface eth0 ipv6 accept-dad 2",
            "set interface eth1 dhcp client-id duid",
            "set interface eth1 dhcp duid 00:03:00:01:02:00:00:00:00:02",
            "set interface eth1 dhcp reject 198.51.100.0/24",
            "set interface eth1 dhcpv6 duid 00:03:00:01:02:00:00:00:00:01",
            "set interface eth2 mirror-ingress eth0",
            "set interface br0 bridge stp true",
            "set interface br0 bridge igmp-querier true",
            "set interface eth5 bridge-port cost 100",
            "set interface eth3 ethernet speed 1000",
            "set interface eth3 ethernet rx-ring 4096",
            "set interface eth3 ethernet adaptive-tx true",
            "set interface bond0 bond hash-policy layer3+4",
            "set interface bond0 bond primary eth3",
            "set interface bond0 bond arp-target 10.0.0.1",
        ] {
            assert!(
                commands.iter().any(|c| c == want),
                "{want:?} is not in the flattened config: {commands:#?}"
            );
        }

        let dir = std::env::temp_dir().join(format!("sentinel-flatten-if-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("appliance.toml");
        let _ = std::fs::remove_file(&path);
        let mut session = Session::load(&path).unwrap();
        let act = crate::repl::Apply::off();
        let mut ctx: Vec<String> = Vec::new();
        for command in &commands {
            assert!(
                !crate::repl::exec_line(&mut session, &act, &mut ctx, command),
                "{command} ended the session"
            );
        }
        let rebuilt = render_appliance(&session.commit().unwrap());
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            rebuilt, original,
            "the link types did not survive being flattened to commands"
        );
    }
    use super::*;

    /// A CLI commit rebuilds the whole appliance from the draft, so a service
    /// the config *file* declared has to survive one that never mentioned it —
    /// every field of it, not just its name.
    #[test]
    fn a_file_configured_load_balancer_survives_a_cli_commit() {
        let toml = r#"
[system]
hostname = "fw"
[[interface]]
name = "wan0"
zone = "wan"
[[load-balancer]]
name = "web"
zone = "wan"
vip = "203.0.113.10"
proto = "tcp"
port = 443
backends = ["10.0.0.11:8443"]
"#;
        let appliance = crate::config::Appliance::from_toml(toml).unwrap();
        assert_eq!(appliance.load_balancers.len(), 1);

        // Seed a draft from it, change something unrelated, and materialize again.
        let mut draft = Draft::from_appliance(&appliance);
        draft.hostname = Some("renamed".into());
        let session = Session {
            draft,
            path: std::path::PathBuf::from("/nonexistent"),
            dirty: true,
            seen_running: None,
            admission_baseline: super::AdmissionBaseline::Detached,
        };
        let rebuilt = session.materialize().expect("materialize");
        assert_eq!(rebuilt.system.hostname, "renamed");
        assert_eq!(
            rebuilt.load_balancers, appliance.load_balancers,
            "the load balancer must survive a commit that never mentioned it"
        );
    }

    /// `set services ids …` end to end (roadmap C11), including the refusals that
    /// keep a detector from looking like it is watching when it is not.
    #[test]
    fn ids_grammar_sets_shows_commits_and_refuses_silent_configurations() {
        const PING: &str =
            r#"alert icmp any any -> any any (msg:"ping seen"; itype:8; sid:1000001; rev:1;)"#;
        let mut s = Session::empty();
        for line in [
            "set system hostname fw1",
            "set interface lan0 zone lan",
            "set services ids interface lan0",
            &format!("set services ids rule {PING}"),
        ] {
            run(&mut s, line).unwrap_or_else(|e| panic!("{line}: {e:#}"));
        }
        let a = s.commit().expect("ids commit");
        assert_eq!(a.services.ids.interfaces, ["lan0"]);
        assert_eq!(a.services.ids.rules.len(), 1);
        // Unset home-net is not "no home-net": nearly every rule is written
        // external → home, so it has to stand for the private ranges.
        assert!(
            a.services
                .ids
                .home_net()
                .contains(&"10.0.0.0/8".to_string())
        );

        let shown = render_draft_only(&s.draft, true, Some("services"));
        assert!(shown.contains("    ids {"), "got:\n{shown}");
        assert!(shown.contains("        interface lan0"), "got:\n{shown}");
        // The default HOME_NET is shown, not left to be guessed.
        assert!(
            shown.contains("        home-net 10.0.0.0/8"),
            "got:\n{shown}"
        );

        // Re-issuing a rule with the same sid replaces it — that is how a rule is
        // edited. Two rules sharing a sid would stop Suricata loading either.
        let tightened = r#"alert icmp any any -> $HOME_NET any (msg:"ping seen"; itype:8; sid:1000001; rev:2;)"#;
        run(&mut s, &format!("set services ids rule {tightened}")).unwrap();
        let a = s.commit().unwrap();
        assert_eq!(a.services.ids.rules.len(), 1, "the sid must be replaced");
        assert!(a.services.ids.rules[0].contains("rev:2"));

        // A rule is deleted by sid; nobody retypes a Suricata rule to remove one.
        run(&mut s, "delete services ids rule 1000001").unwrap();
        assert!(run(&mut s, "delete services ids rule 1000001").is_err());

        // And with the last rule gone, the commit is refused: watching an
        // interface with no rules detects nothing, while looking exactly like a
        // working detector from the outside.
        let err = s.commit().unwrap_err();
        assert!(format!("{err:#}").contains("no rules"), "got: {err:#}");

        // A verdict action is inert here: Suricata only enforces it in an IPS mode
        // Sentinel does not run, so accepting it would promise a block that never
        // happens.
        let drop_rule =
            r#"drop icmp any any -> any any (msg:"nope"; itype:8; sid:1000002; rev:1;)"#;
        let err = run(&mut s, &format!("set services ids rule {drop_rule}")).unwrap_err();
        assert!(format!("{err:#}").contains("IPS mode"), "got: {err:#}");

        // Acting on alerts is opt-in, and the knobs that shape it are refused
        // without it — they would read as configured and do nothing.
        run(&mut s, &format!("set services ids rule {PING}")).unwrap();
        run(&mut s, "set services ids block-severity 2").unwrap();
        let err = s.commit().unwrap_err();
        assert!(format!("{err:#}").contains("no effect"), "got: {err:#}");
        run(&mut s, "set services ids block-on-alert true").unwrap();
        run(&mut s, "set services ids never-block 10.9.0.0/16").unwrap();
        let a = s.commit().expect("blocking commit");
        assert!(a.services.ids.blocks_on_alert());
        assert_eq!(a.services.ids.block_severity(), 2);
        assert!(a.services.ids.is_never_blocked("10.9.4.11"));

        // Both numbers are shown once blocking is on, set or not: reviewing this
        // should not require knowing the defaults to know the blast radius.
        let shown = render_draft_only(&s.draft, true, Some("services"));
        assert!(
            shown.contains("        block-on-alert true"),
            "got:\n{shown}"
        );
        assert!(
            shown.contains("        block-duration 3600"),
            "got:\n{shown}"
        );
        assert!(
            shown.contains("        never-block 10.9.0.0/16"),
            "got:\n{shown}"
        );

        // Severity is Suricata's 1..=4; 0 would block nothing while looking on.
        run(&mut s, "set services ids block-severity 0").unwrap();
        assert!(s.commit().is_err());
        run(&mut s, "delete services ids block-severity").unwrap();
        run(&mut s, "delete services ids block-on-alert").unwrap();
        run(&mut s, "delete services ids never-block 10.9.0.0/16").unwrap();
        s.commit().expect("back to detection only");

        // The mistakes that stop the whole ruleset loading, not just one rule.
        for bad in [
            r#"alert icmp any any -> any any (msg:"no sid"; itype:8;)"#,
            r#"alert icmp any any -> any any (itype:8; sid:5;)"#,
            r#"alert icmp any any (msg:"short header"; sid:6;)"#,
            r#"notanaction icmp any any -> any any (msg:"x"; sid:7;)"#,
        ] {
            assert!(
                run(&mut s, &format!("set services ids rule {bad}")).is_err(),
                "must refuse: {bad}"
            );
        }
    }

    /// `set services alerts …` end to end, including the refusals that keep a
    /// half-configured target from looking like a working one.
    #[test]
    fn alerts_grammar_sets_shows_commits_and_refuses_half_targets() {
        let mut s = Session::empty();
        for line in [
            "set system hostname fw1",
            "set interface lan0 zone lan",
            "set services alerts webhook https://hooks.example.com/sentinel",
            "set services alerts mail to noc@example.com",
            "set services alerts mail relay smtp.example.com",
        ] {
            run(&mut s, line).unwrap_or_else(|e| panic!("{line}: {e:#}"));
        }
        let a = s.commit().expect("alerts commit");
        assert_eq!(
            a.services.alerts.webhook,
            ["https://hooks.example.com/sentinel"]
        );
        assert_eq!(
            a.services.alerts.mail.to.as_deref(),
            Some("noc@example.com")
        );
        assert!(a.services.alerts.mail.is_deliverable());

        let shown = render_draft_only(&s.draft, true, Some("services"));
        assert!(shown.contains("    alerts {"), "got:\n{shown}");
        assert!(
            shown.contains("        webhook https://hooks.example.com/sentinel"),
            "got:\n{shown}"
        );
        assert!(
            shown.contains("            relay smtp.example.com"),
            "got:\n{shown}"
        );

        // A webhook appends, deduped, and is removed by value.
        run(
            &mut s,
            "set services alerts webhook https://hooks.example.com/sentinel",
        )
        .unwrap();
        assert_eq!(s.commit().unwrap().services.alerts.webhook.len(), 1);
        assert!(run(&mut s, "delete services alerts webhook https://nope/").is_err());
        run(
            &mut s,
            "set services alerts webhook http://10.0.0.9:9000/hook",
        )
        .unwrap();
        run(
            &mut s,
            "delete services alerts webhook http://10.0.0.9:9000/hook",
        )
        .unwrap();
        assert_eq!(s.commit().unwrap().services.alerts.webhook.len(), 1);

        // A URL that is not http(s) cannot be posted to — refused at commit.
        run(
            &mut s,
            "set services alerts webhook ftp://files.example.com/x",
        )
        .unwrap();
        let err = format!("{:#}", s.commit().unwrap_err());
        assert!(err.contains("http(s) URL"), "got: {err}");
        run(
            &mut s,
            "delete services alerts webhook ftp://files.example.com/x",
        )
        .unwrap();

        // Half a mail target: a recipient with no relay never sends, and nobody
        // goes looking for the alert that never arrived.
        run(&mut s, "delete services alerts mail relay").unwrap();
        let err = format!("{:#}", s.commit().unwrap_err());
        assert!(err.contains("both `to` and `relay`"), "got: {err}");
        run(&mut s, "set services alerts mail relay smtp.example.com").unwrap();

        // Credentials without encryption would hand the relay password to the
        // path; refused rather than warned about.
        run(&mut s, "set services alerts mail user fw@example.com").unwrap();
        run(&mut s, "set services alerts mail password s3cret").unwrap();
        run(&mut s, "set services alerts mail starttls false").unwrap();
        let err = format!("{:#}", s.commit().unwrap_err());
        assert!(err.contains("without STARTTLS"), "got: {err}");
        run(&mut s, "delete services alerts mail starttls").unwrap();
        assert!(s.commit().is_ok());

        // A password with no user cannot authenticate.
        run(&mut s, "delete services alerts mail user").unwrap();
        let err = format!("{:#}", s.commit().unwrap_err());
        assert!(err.contains("without a `user`"), "got: {err}");

        run(&mut s, "delete services alerts").unwrap();
        assert!(s.commit().unwrap().services.alerts.is_empty());
    }

    /// `set services syslog target …` end to end.
    #[test]
    fn syslog_grammar_sets_shows_commits_and_deletes() {
        let mut s = Session::empty();
        for line in [
            "set system hostname fw1",
            "set interface lan0 zone lan",
            // A bare target is enough — udp/514/info are the defaults.
            "set services syslog target 10.0.0.9",
            "set services syslog target logs.example.com port 6514",
            "set services syslog target logs.example.com proto tcp",
            "set services syslog target logs.example.com level warning",
        ] {
            run(&mut s, line).unwrap_or_else(|e| panic!("{line}: {e:#}"));
        }
        let a = s.commit().expect("syslog commit");
        assert_eq!(a.services.syslog.targets.len(), 2);
        let bare = &a.services.syslog.targets[0];
        assert_eq!(bare.host, "10.0.0.9");
        // Nothing is materialized for a default: the renderer owns them, so a
        // later change of default is not silently frozen into saved configs.
        assert_eq!(bare.port, None);
        assert_eq!(bare.proto, None);
        assert_eq!(bare.level, None);
        let named = &a.services.syslog.targets[1];
        assert_eq!(named.port, Some(6514));
        assert_eq!(named.proto, Some(SyslogProto::Tcp));
        assert_eq!(named.level, Some(SyslogLevel::Warning));

        let shown = render_draft_only(&s.draft, true, Some("services"));
        assert!(shown.contains("    syslog {"), "got:\n{shown}");
        assert!(shown.contains("target 10.0.0.9 {"), "got:\n{shown}");
        assert!(shown.contains("            proto tcp"), "got:\n{shown}");
        assert!(shown.contains("            level warning"), "got:\n{shown}");

        // Bad values are refused at entry.
        assert!(run(&mut s, "set services syslog target not_a_host!").is_err());
        assert!(run(&mut s, "set services syslog target 10.0.0.9 proto sctp").is_err());
        assert!(run(&mut s, "set services syslog target 10.0.0.9 level chatty").is_err());
        assert!(run(&mut s, "set services syslog target 10.0.0.9 port 0").is_ok());
        // …port 0 parses as a u16, so it is the validator that must catch it.
        assert!(s.commit().is_err(), "port 0 must not commit");
        run(&mut s, "delete services syslog target 10.0.0.9 port").unwrap();

        // One field, one collector, then all forwarding.
        run(
            &mut s,
            "delete services syslog target logs.example.com level",
        )
        .unwrap();
        assert_eq!(s.commit().unwrap().services.syslog.targets[1].level, None);
        run(&mut s, "delete services syslog target 10.0.0.9").unwrap();
        assert!(run(&mut s, "delete services syslog target 10.0.0.9").is_err());
        assert_eq!(s.commit().unwrap().services.syslog.targets.len(), 1);
        run(&mut s, "delete services syslog").unwrap();
        assert!(s.commit().unwrap().services.syslog.is_empty());
    }

    /// The `set load-balancer …` surface end to end: build a service from
    /// nothing, see it in `show`, commit it, and take it apart again.
    #[test]
    fn load_balancer_grammar_sets_shows_commits_and_deletes() {
        let mut s = Session::empty();
        for line in [
            "set system hostname fw1",
            "set interface wan0 zone wan",
            "set interface wan0 address 203.0.113.2/24",
            "set load-balancer web zone wan",
            "set load-balancer web vip 203.0.113.10",
            "set load-balancer web proto tcp",
            "set load-balancer web port 443",
            "set load-balancer web backend 10.0.0.11:8443",
            "set load-balancer web backend 10.0.0.12",
            "set load-balancer web description public web tier",
        ] {
            run(&mut s, line).unwrap_or_else(|e| panic!("{line}: {e:#}"));
        }

        // A pool member is appended, deduped, and keeps declaration order — the
        // datapath hashes over the pool, so a reordering would move live flows.
        run(&mut s, "set load-balancer web backend 10.0.0.11:8443").unwrap();
        let a = s.materialize().expect("materialize");
        assert_eq!(a.load_balancers.len(), 1);
        let lb = &a.load_balancers[0];
        assert_eq!(lb.name, "web");
        assert_eq!(lb.zone, "wan");
        assert_eq!(lb.vip, "203.0.113.10");
        assert_eq!(lb.port, 443);
        assert_eq!(lb.backends, ["10.0.0.11:8443", "10.0.0.12"]);
        assert_eq!(lb.description.as_deref(), Some("public web tier"));

        // `show` renders it in config syntax, and the section filter finds it.
        let shown = render_draft_only(&s.draft, true, Some("load-balancer"));
        assert!(shown.contains("load-balancer web {"), "got:\n{shown}");
        assert!(shown.contains("    vip 203.0.113.10"), "got:\n{shown}");
        assert!(shown.contains("    backend 10.0.0.12"), "got:\n{shown}");

        // A bad value is refused at entry rather than at commit.
        assert!(run(&mut s, "set load-balancer web vip 203.0.113.999").is_err());
        assert!(run(&mut s, "set load-balancer web port 70000").is_err());
        assert!(run(&mut s, "set load-balancer web backend not-an-ip").is_err());
        assert!(run(&mut s, "set load-balancer web nonsense 1").is_err());

        // Removing one member leaves the rest; removing an absent one errors.
        run(&mut s, "delete load-balancer web backend 10.0.0.12").unwrap();
        assert!(run(&mut s, "delete load-balancer web backend 10.0.0.12").is_err());
        assert_eq!(
            s.materialize().unwrap().load_balancers[0].backends,
            ["10.0.0.11:8443"]
        );

        // Draining the pool keeps the service: the datapath passes that traffic
        // through and counts it, which is what an operator draining wants.
        run(&mut s, "delete load-balancer web backend").unwrap();
        let drained = s.materialize().expect("an empty pool is legal");
        assert!(drained.load_balancers[0].backends.is_empty());

        // A required field cleared is caught at commit, naming the field.
        run(&mut s, "delete load-balancer web vip").unwrap();
        let err = format!("{:#}", s.materialize().unwrap_err());
        assert!(err.contains("vip not set"), "got: {err}");
        run(&mut s, "set load-balancer web vip 203.0.113.10").unwrap();

        // And the whole service goes away by name.
        run(&mut s, "delete load-balancer web").unwrap();
        assert!(run(&mut s, "delete load-balancer web").is_err());
        assert!(s.materialize().unwrap().load_balancers.is_empty());
    }

    fn run(session: &mut Session, line: &str) -> Result<()> {
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts[0] {
            "set" => session.set(&parts[1..]),
            "delete" => session.delete(&parts[1..]),
            _ => panic!("test helper only does set/delete"),
        }
    }

    // Representation regressions must use the shipped quote-aware REPL
    // lexer. split_whitespace deliberately cannot model quoted filenames.
    fn run_cli_tokens(session: &mut Session, line: &str) -> Result<()> {
        let owned = crate::repl::split_line(line)?;
        let parts: Vec<&str> = owned.iter().map(String::as_str).collect();
        match parts[0] {
            "set" => session.set(&parts[1..]),
            "delete" => session.delete(&parts[1..]),
            _ => panic!("test helper only does set/delete"),
        }
    }

    #[test]
    fn dhcp6_pool_grammar_sets_shows_commits_and_deletes() {
        let mut s = Session::empty();
        for line in [
            "set system hostname fw1",
            "set interface lan0 zone lan",
            "set interface lan0 address 10.0.0.1/24",
            "set interface lan0 router-advert enable",
            "set interface lan0 router-advert prefix 2001:db8:1::/64",
            "set interface lan0 router-advert dhcp6-pool start 2001:db8:1::100",
            "set interface lan0 router-advert dhcp6-pool end 2001:db8:1::1ff",
            "set interface lan0 router-advert dhcp6-pool lease-time 12h",
        ] {
            run(&mut s, line).unwrap();
        }
        // `show` renders the pool as a nested block; the human duration is stored
        // as seconds.
        let shown = s.show();
        assert!(shown.contains("dhcp6-pool {"), "got:\n{shown}");
        assert!(shown.contains("start 2001:db8:1::100"), "got:\n{shown}");
        assert!(shown.contains("end 2001:db8:1::1ff"), "got:\n{shown}");
        assert!(shown.contains("lease-time 43200"), "got:\n{shown}");

        let a = s.commit().expect("dhcp6 pool commits");
        let ra = a
            .interfaces
            .iter()
            .find(|i| i.name == "lan0")
            .and_then(|i| i.router_advert.as_ref())
            .expect("ra present");
        let pool = ra.dhcp6_pool.as_ref().expect("pool present");
        assert_eq!(pool.start, "2001:db8:1::100");
        assert_eq!(pool.end, "2001:db8:1::1ff");
        assert_eq!(pool.lease_time, Some(43_200));

        // A pool outside every advertised prefix is rejected at commit.
        run(
            &mut s,
            "set interface lan0 router-advert dhcp6-pool start 2001:db8:9::1",
        )
        .unwrap();
        assert!(
            s.commit().is_err(),
            "pool must sit inside an advertised prefix"
        );

        // `delete` clears the whole pool.
        run(
            &mut s,
            "set interface lan0 router-advert dhcp6-pool start 2001:db8:1::100",
        )
        .unwrap();
        run(&mut s, "delete interface lan0 router-advert dhcp6-pool").unwrap();
        let a = s.commit().expect("commits without a pool");
        let ra = a
            .interfaces
            .iter()
            .find(|i| i.name == "lan0")
            .and_then(|i| i.router_advert.as_ref())
            .expect("ra still present");
        assert!(ra.dhcp6_pool.is_none());
    }

    #[test]
    fn conntrack_sync_grammar_sets_shows_commits_and_deletes() {
        let mut s = Session::empty();
        for line in [
            "set system hostname fw1",
            "set system config-sync secret d706d87cff5f3a57df9482efec10cd52f21a76fd45c7ec1127f2979707d26c4c",
            "set system conntrack-sync listen 0.0.0.0:5429",
            "set system conntrack-sync peer 10.9.0.2",
            "set system conntrack-sync peer 10.9.0.3",
            "set system conntrack-sync interval 2",
        ] {
            run(&mut s, line).unwrap();
        }
        // `show` renders the HA conntrack-sync block.
        let shown = s.show();
        assert!(shown.contains("conntrack-sync {"), "got:\n{shown}");
        assert!(shown.contains("listen 0.0.0.0:5429"), "got:\n{shown}");
        assert!(shown.contains("peer 10.9.0.2,10.9.0.3"), "got:\n{shown}");
        assert!(shown.contains("interval 2"), "got:\n{shown}");

        let a = s.commit().expect("conntrack-sync commits");
        let cts = &a.system.conntrack_sync;
        assert_eq!(cts.peers, vec!["10.9.0.2", "10.9.0.3"]);
        assert_eq!(cts.interval, Some(2));
        assert_eq!(cts.listen.as_deref(), Some("0.0.0.0:5429"));

        // `delete` of a single field clears just it; deleting the section resets all.
        run(&mut s, "delete system conntrack-sync peer").unwrap();
        assert!(
            s.commit()
                .unwrap_err()
                .to_string()
                .contains("explicit peers")
        );

        run(&mut s, "delete system conntrack-sync").unwrap();
        let a = s.commit().unwrap();
        assert!(a.system.conntrack_sync.is_empty());
        assert!(!s.show().contains("conntrack-sync {"));
    }

    #[test]
    fn conntrack_sync_legacy_cli_commit_is_rejected_without_implicit_enrollment() {
        let mut s = Session::empty();
        for line in [
            "set system hostname fw",
            "set system conntrack-sync peer 10.9.0.2",
        ] {
            run(&mut s, line).unwrap();
        }
        let error = s.commit().unwrap_err().to_string();
        assert!(error.contains("legacy unauthenticated replication is disabled"));
        assert!(s.draft.config_sync.is_empty());
        run(&mut s, "set system config-sync secret short").unwrap();
        assert!(s.commit().is_err());
        run(
            &mut s,
            "set system config-sync secret d706d87cff5f3a57df9482efec10cd52f21a76fd45c7ec1127f2979707d26c4c",
        )
        .unwrap();
        assert!(s.commit().is_ok());
    }

    /// Audit 2026-11-27 P0-2: a rule the boot ran as the previous version
    /// enforced it is shown as written, and neither `commit` nor `save` keeps it
    /// until it is fixed — while the running policy stays what it booted.
    #[test]
    fn a_rule_booted_as_before_must_be_fixed_before_commit_or_save() {
        let dir = std::env::temp_dir().join(format!("sentinel-legacy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let saved = dir.join("appliance.toml");
        let running = dir.join("running.toml");
        assert_eq!(
            running.with_file_name("boot-legacy.json").file_name(),
            Path::new(crate::boot_fallback::LEGACY).file_name()
        );
        assert_eq!(
            Path::new(Session::RUNNING).with_file_name("boot-legacy.json"),
            Path::new(crate::boot_fallback::LEGACY)
        );
        let written = r#"
[system]
hostname = "legacy"
[[interface]]
name = "eth0"
zone = "wan"
address = "dhcp"
[[interface]]
name = "eth1"
zone = "dmz"
address = "10.240.20.1/24"
[[rule]]
name = "dmz-web-out"
from = "dmz"
to = "wan"
proto = "tcp"
port = 8080
action = "accept"
"#;
        std::fs::write(&saved, written).unwrap();
        let (booted, legacy) = Appliance::load_lenient_noted(&saved).unwrap();
        assert_eq!(legacy.len(), 1);
        std::fs::write(&running, booted.to_toml().unwrap()).unwrap();
        std::fs::write(
            running.with_file_name("boot-legacy.json"),
            serde_json::to_string(&legacy).unwrap(),
        )
        .unwrap();

        let mut s = Session::load_live_at(&saved, &running).unwrap();
        let shown: Vec<(String, Option<String>)> = s
            .draft
            .rules
            .iter()
            .map(|(name, r)| (name.clone(), r.to.clone()))
            .collect();
        assert_eq!(
            shown,
            vec![("dmz-web-out".to_string(), Some("wan".to_string()))]
        );
        run(&mut s, "set system hostname other").unwrap();
        let err = s.commit().unwrap_err().to_string();
        assert!(err.contains("cannot be enforced"), "{err}");
        let mut fresh = Session::load_live_at(&saved, &running).unwrap();
        let err = fresh
            .save_running_at(None, &running)
            .unwrap_err()
            .to_string();
        assert!(err.contains("dmz-web-out"), "{err}");
        // Fixed — here by dropping `to` on purpose — it commits.
        run(&mut fresh, "delete firewall rule dmz-web-out to").unwrap();
        fresh.commit().expect("a fixed rule commits");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// §5.2: the TOML spelling at the CLI gets the CLI spelling back.
    #[test]
    fn the_file_spelling_of_a_rule_is_answered_with_the_cli_spelling() {
        let mut s = Session::empty();
        let err = run(&mut s, "set rule web from wan")
            .unwrap_err()
            .to_string();
        assert!(err.contains("`set firewall rule web from wan`"), "{err}");
        let err = run(&mut s, "delete rule web").unwrap_err().to_string();
        assert!(err.contains("`delete firewall rule web`"), "{err}");
        assert!(s.draft.rules.is_empty(), "a hint must not create anything");
    }

    #[test]
    fn builds_a_config_incrementally_and_commits() {
        let mut s = Session::empty();
        for line in [
            "set system hostname fw1",
            "set interface wan0 zone wan",
            "set interface wan0 address dhcp",
            "set interface lan0 zone lan",
            "set interface lan0 address 10.0.0.1/24",
            "set firewall rule lan-out from lan",
            "set firewall rule lan-out action accept",
        ] {
            run(&mut s, line).unwrap();
        }
        assert!(s.dirty());
        let a = s.commit().expect("valid config commits");
        assert_eq!(a.system.hostname, "fw1");
        assert_eq!(a.interfaces.len(), 2);
        assert_eq!(a.rules.len(), 1);
        assert!(!s.dirty());
    }

    #[test]
    fn box_services_cli_builds_shows_and_commits() {
        let mut s = Session::empty();
        for line in [
            "set system hostname fw",
            "set interface lan0 zone lan",
            "set interface lan0 address 10.0.0.1/24",
            "set interface iot0 zone iot",
            "set interface iot0 address 10.0.7.1/24",
            // LLDP on the two links.
            "set services lldp enable true",
            "set services lldp interface lan0,iot0",
            // Read-only SNMP scoped to the LAN.
            "set services snmp community public",
            "set services snmp location rack-4",
            "set services snmp allow 10.0.0.0/24",
            // mDNS reflector between the two zones.
            "set services mdns interface lan0,iot0",
            // Dynamic-DNS client watching the LAN address.
            "set services dyndns provider cloudflare",
            "set services dyndns hostname fw.example.com",
            "set services dyndns password secret-token",
            "set services dyndns interface lan0",
            // DHCP relay from iot0 to an upstream server.
            "set services dhcp-relay interface iot0",
            "set services dhcp-relay server 10.0.0.99",
        ] {
            run(&mut s, line).unwrap();
        }

        // `show` renders every new leaf under services.
        let shown = s.show();
        for needle in [
            "lldp {",
            "enable true",
            "interface lan0,iot0",
            "snmp {",
            "community public",
            "location rack-4",
            "allow 10.0.0.0/24",
            "mdns {",
            "dyndns {",
            "provider cloudflare",
            "hostname fw.example.com",
            "dhcp-relay {",
            "server 10.0.0.99",
        ] {
            assert!(shown.contains(needle), "show missing {needle:?}:\n{shown}");
        }

        // It materializes into a validated Appliance carrying every service.
        let a = s.commit().expect("box services commit");
        assert!(a.services.lldp.enable);
        assert_eq!(a.services.lldp.interface, vec!["lan0", "iot0"]);
        assert_eq!(a.services.snmp.community.as_deref(), Some("public"));
        assert_eq!(a.services.snmp.allow, vec!["10.0.0.0/24"]);
        assert_eq!(a.services.mdns.interface, vec!["lan0", "iot0"]);
        assert_eq!(
            a.services.dyndns.hostname.as_deref(),
            Some("fw.example.com")
        );
        assert_eq!(a.services.dhcp_relay.server, vec!["10.0.0.99"]);

        // A full TOML round-trip (save → reload) preserves them.
        let toml = a.to_toml().unwrap();
        let b = Appliance::from_toml(&toml).expect("re-parses");
        assert!(b.services.lldp.enable);
        assert_eq!(b.services.dhcp_relay.interface, vec!["iot0"]);

        // `delete services snmp` clears just that one; the rest survive.
        run(&mut s, "delete services snmp").unwrap();
        let a2 = s.commit().expect("still valid after deleting snmp");
        assert!(a2.services.snmp.is_empty());
        assert!(a2.services.lldp.enable);
    }

    #[test]
    fn multiwan_cli_builds_uplinks_shows_and_commits() {
        let mut s = Session::empty();
        for line in [
            "set system hostname fw",
            "set interface wan0 zone wan",
            "set interface wan1 zone wan",
            "set multiwan mode failover",
            "set multiwan uplink wan0 priority 10",
            "set multiwan uplink wan0 gateway 10.1.0.254",
            "set multiwan uplink wan0 check target 1.1.1.1",
            "set multiwan uplink wan0 check interval 2",
            "set multiwan uplink wan0 check fail 2",
            "set multiwan uplink wan1 priority 20",
            "set multiwan uplink wan1 gateway 10.2.0.254",
        ] {
            run(&mut s, line).unwrap();
        }
        // The show block round-trips the uplinks + the nested health check.
        let shown = s.show_only("multiwan");
        assert!(shown.contains("multiwan {"), "got:\n{shown}");
        assert!(shown.contains("uplink wan0 {"), "got:\n{shown}");
        assert!(shown.contains("gateway 10.1.0.254"), "got:\n{shown}");
        assert!(shown.contains("check {"), "got:\n{shown}");
        assert!(shown.contains("target 1.1.1.1"), "got:\n{shown}");

        let a = s.commit().expect("valid multiwan commits");
        assert_eq!(a.multiwan.mode, WanMode::Failover);
        assert_eq!(a.multiwan.uplinks.len(), 2);
        assert_eq!(a.multiwan.uplinks[0].priority, Some(10));
        assert_eq!(a.multiwan.uplinks[0].check.fail, Some(2));

        // Deleting one field, one target, and a whole uplink all work.
        run(&mut s, "delete multiwan uplink wan0 check target 1.1.1.1").unwrap();
        run(&mut s, "delete multiwan uplink wan1").unwrap();
        let b = s.commit().expect("still valid after deletes");
        assert_eq!(b.multiwan.uplinks.len(), 1);
        assert!(b.multiwan.uplinks[0].check.targets.is_empty());
    }

    #[test]
    fn multiwan_uplink_needs_a_declared_interface() {
        let mut s = Session::empty();
        run(&mut s, "set system hostname fw").unwrap();
        run(&mut s, "set multiwan uplink wan9 priority 10").unwrap();
        // wan9 isn't a declared interface → commit-time validation rejects it.
        let err = s.commit().unwrap_err().to_string();
        assert!(err.contains("not a declared interface"), "got: {err}");
    }

    #[test]
    fn ipsec_cli_builds_shows_commits_and_deletes() {
        let mut s = Session::empty();
        for line in [
            "set system hostname gw",
            "set vpn ipsec site local 203.0.113.1",
            "set vpn ipsec site remote 198.51.100.1",
            "set vpn ipsec site local-subnet 10.0.0.0/24",
            "set vpn ipsec site remote-subnet 10.1.0.0/24",
            "set vpn ipsec site psk super-secret-key",
            "set vpn ipsec site start-action trap",
        ] {
            run(&mut s, line).unwrap();
        }
        // The show block round-trips the connection + its fields.
        let shown = s.show_only("vpn");
        assert!(shown.contains("vpn {"), "got:\n{shown}");
        assert!(shown.contains("ipsec site {"), "got:\n{shown}");
        assert!(shown.contains("local 203.0.113.1"), "got:\n{shown}");
        assert!(shown.contains("remote-subnet 10.1.0.0/24"), "got:\n{shown}");
        assert!(shown.contains("start-action trap"), "got:\n{shown}");

        let a = s.commit().expect("valid ipsec commits");
        assert_eq!(a.vpn.ipsec.len(), 1);
        let c = &a.vpn.ipsec[0];
        assert_eq!(c.name, "site");
        assert_eq!(c.local, "203.0.113.1");
        assert_eq!(c.remote_subnet.as_deref(), Some("10.1.0.0/24"));
        assert_eq!(c.psk, "super-secret-key");
        assert_eq!(c.start_action.as_deref(), Some("trap"));

        // Deleting an optional field, then the whole connection.
        run(&mut s, "delete vpn ipsec site start-action").unwrap();
        let b = s.commit().expect("still valid after field delete");
        assert!(b.vpn.ipsec[0].start_action.is_none());
        run(&mut s, "delete vpn ipsec site").unwrap();
        let d = s.commit().expect("still valid after connection delete");
        assert!(d.vpn.ipsec.is_empty());
    }

    #[test]
    fn ipsec_requires_a_psk_and_valid_endpoints() {
        let mut s = Session::empty();
        run(&mut s, "set system hostname gw").unwrap();
        run(&mut s, "set vpn ipsec site local 203.0.113.1").unwrap();
        run(&mut s, "set vpn ipsec site remote 198.51.100.1").unwrap();
        run(&mut s, "set vpn ipsec site local-subnet 10.0.0.0/24").unwrap();
        run(&mut s, "set vpn ipsec site remote-subnet 10.1.0.0/24").unwrap();
        // No psk yet → commit-time validation rejects it.
        let err = s.commit().unwrap_err().to_string();
        assert!(err.contains("psk is required"), "got: {err}");
        // A bad endpoint is rejected at set time.
        let bad = run(&mut s, "set vpn ipsec site remote not-an-ip").unwrap_err();
        assert!(bad.to_string().contains("IPv4"), "got: {bad}");
    }

    #[test]
    fn pki_cli_builds_shows_commits_and_deletes() {
        let mut s = Session::empty();
        for line in [
            "set system hostname gw",
            "set pki ca corp common-name corp.example.com",
            "set pki ca corp organization Example",
            "set pki ca corp key-type ec",
            "set pki certificate vpn-server ca corp",
            "set pki certificate vpn-server common-name vpn.example.com",
            "set pki certificate vpn-server subject-alt-name DNS:vpn.example.com",
            "set pki certificate vpn-server usage server",
            "set pki acme email admin@example.com",
            "set pki acme challenge http-01",
            "set pki acme agree-tos true",
        ] {
            run(&mut s, line).unwrap();
        }
        // The show block round-trips the CA, cert and ACME account.
        let shown = s.show_only("pki");
        assert!(shown.contains("pki {"), "got:\n{shown}");
        assert!(shown.contains("ca corp {"), "got:\n{shown}");
        assert!(shown.contains("certificate vpn-server {"), "got:\n{shown}");
        assert!(
            shown.contains("subject-alt-name DNS:vpn.example.com"),
            "got:\n{shown}"
        );
        assert!(shown.contains("acme {"), "got:\n{shown}");

        let a = s.commit().expect("valid pki commits");
        assert_eq!(a.pki.cas.len(), 1);
        assert_eq!(a.pki.cas[0].common_name, "corp.example.com");
        assert_eq!(a.pki.certificates.len(), 1);
        assert_eq!(a.pki.certificates[0].ca, "corp");
        assert_eq!(
            a.pki.acme.as_ref().map(|c| c.email.as_str()),
            Some("admin@example.com")
        );

        // Delete an optional field, one SAN, then the whole objects.
        run(&mut s, "delete pki certificate vpn-server usage").unwrap();
        let b = s.commit().expect("still valid after field delete");
        assert!(b.pki.certificates[0].usage.is_none());
        run(&mut s, "delete pki acme").unwrap();
        run(&mut s, "delete pki certificate vpn-server").unwrap();
        run(&mut s, "delete pki ca corp").unwrap();
        let d = s.commit().expect("still valid after object deletes");
        assert!(d.pki.is_empty());
    }

    #[test]
    fn reverse_proxy_cli_builds_shows_commits_and_roundtrips() {
        let mut s = Session::empty();
        for line in [
            "set system hostname gw",
            "set pki ca corp common-name corp.example.com",
            "set pki certificate web-cert ca corp",
            "set pki certificate web-cert common-name web.example.com",
            "set services reverse-proxy web port 443",
            "set services reverse-proxy web certificate web-cert",
            "set services reverse-proxy web backends 10.0.0.10:8080,10.0.0.11:8080",
            // A second frontend on a different port exercises the keyed list.
            "set services reverse-proxy api port 8443",
            "set services reverse-proxy api mode tcp",
            "set services reverse-proxy api backends 10.0.0.20:9000",
        ] {
            run(&mut s, line).unwrap();
        }
        // show nests both frontends under services, name-ordered (api before web).
        let shown = s.show_only("services");
        assert!(shown.contains("reverse-proxy api {"), "got:\n{shown}");
        assert!(shown.contains("reverse-proxy web {"), "got:\n{shown}");
        assert!(
            shown.find("reverse-proxy api {") < shown.find("reverse-proxy web {"),
            "frontends should be name-ordered:\n{shown}"
        );
        assert!(shown.contains("certificate web-cert"), "got:\n{shown}");
        assert!(shown.contains("backends 10.0.0.10:8080"), "got:\n{shown}");
        assert!(shown.contains("backends 10.0.0.11:8080"), "got:\n{shown}");

        let a = s.commit().expect("valid reverse-proxy commits");
        assert_eq!(a.services.reverse_proxy.len(), 2);
        assert_eq!(a.services.reverse_proxy[0].name, "api");
        assert_eq!(a.services.reverse_proxy[0].port(), 8443);
        assert_eq!(
            a.services.reverse_proxy[0].mode,
            crate::config::ProxyMode::Tcp
        );
        assert_eq!(a.services.reverse_proxy[1].name, "web");
        assert_eq!(a.services.reverse_proxy[1].port(), 443);
        assert_eq!(
            a.services.reverse_proxy[1].certificate.as_deref(),
            Some("web-cert")
        );
        assert_eq!(a.services.reverse_proxy[1].backends.len(), 2);

        // from_appliance ∘ materialize is the identity on the frontends.
        let round = Session {
            draft: Draft::from_appliance(&a),
            path: PathBuf::from("/dev/null"),
            dirty: false,
            seen_running: None,
            admission_baseline: super::AdmissionBaseline::Detached,
        };
        let b = round.materialize().expect("re-materialises");
        assert_eq!(
            a.services.reverse_proxy.len(),
            b.services.reverse_proxy.len()
        );
        assert_eq!(
            a.services.reverse_proxy[1].name,
            b.services.reverse_proxy[1].name
        );
        assert_eq!(
            a.services.reverse_proxy[1].backends,
            b.services.reverse_proxy[1].backends
        );
        assert_eq!(
            a.services.reverse_proxy[1].certificate,
            b.services.reverse_proxy[1].certificate
        );
    }

    #[test]
    fn reverse_proxy_backends_append_and_remove() {
        let mut s = Session::empty();
        for line in [
            "set system hostname gw",
            "set services reverse-proxy web backends 10.0.0.10:80",
            "set services reverse-proxy web backends 10.0.0.11:80,10.0.0.12:80",
            // A duplicate is deduped by append_csv, not appended twice.
            "set services reverse-proxy web backends 10.0.0.10:80",
        ] {
            run(&mut s, line).unwrap();
        }
        // No certificate ⇒ plain-HTTP frontend, which is still valid.
        let a = s.commit().expect("plain-HTTP proxy is valid");
        assert_eq!(
            a.services.reverse_proxy[0].backends,
            ["10.0.0.10:80", "10.0.0.11:80", "10.0.0.12:80"]
        );

        run(
            &mut s,
            "delete services reverse-proxy web backends 10.0.0.11:80",
        )
        .unwrap();
        let b = s.commit().expect("still valid after backend remove");
        assert_eq!(
            b.services.reverse_proxy[0].backends,
            ["10.0.0.10:80", "10.0.0.12:80"]
        );

        let err = run(
            &mut s,
            "delete services reverse-proxy web backends 9.9.9.9:80",
        )
        .unwrap_err();
        assert!(err.to_string().contains("no backend"), "got: {err}");
    }

    #[test]
    fn reverse_proxy_delete_frontend_and_field() {
        let mut s = Session::empty();
        for line in [
            "set system hostname gw",
            "set services reverse-proxy web port 8080",
            "set services reverse-proxy web backends 10.0.0.10:80",
        ] {
            run(&mut s, line).unwrap();
        }
        // Reset the port field back to the 443 default.
        run(&mut s, "delete services reverse-proxy web port").unwrap();
        let a = s.commit().expect("valid after field delete");
        assert!(a.services.reverse_proxy[0].port.is_none());
        assert_eq!(a.services.reverse_proxy[0].port(), 443);

        // Delete the whole frontend — services empties out.
        run(&mut s, "delete services reverse-proxy web").unwrap();
        let b = s.commit().expect("valid after frontend delete");
        assert!(b.services.reverse_proxy.is_empty());

        // Deleting an absent frontend errors.
        let err = run(&mut s, "delete services reverse-proxy web").unwrap_err();
        assert!(
            err.to_string().contains("no reverse-proxy frontend"),
            "got: {err}"
        );
    }

    #[test]
    fn pki_rejects_cert_with_unknown_ca_and_bad_san() {
        let mut s = Session::empty();
        run(&mut s, "set system hostname gw").unwrap();
        run(&mut s, "set pki certificate leaf ca ghost").unwrap();
        run(
            &mut s,
            "set pki certificate leaf common-name leaf.example.com",
        )
        .unwrap();
        // The CA is undeclared → commit-time validation rejects it.
        let err = s.commit().unwrap_err().to_string();
        assert!(err.contains("unknown ca"), "got: {err}");
        // A malformed SAN is rejected at set time.
        let bad = run(
            &mut s,
            "set pki certificate leaf subject-alt-name vpn.example.com",
        )
        .unwrap_err();
        assert!(bad.to_string().contains("DNS:<host>"), "got: {bad}");
    }

    #[test]
    fn commit_reports_missing_required_fields() {
        let mut s = Session::empty();
        run(&mut s, "set interface wan0 zone wan").unwrap();
        // No hostname, and wan0 has no address yet.
        let err = s.commit().unwrap_err().to_string();
        assert!(err.contains("hostname"), "got: {err}");
    }

    #[test]
    fn delete_removes_nodes_and_fields() {
        let mut s = Session::empty();
        run(&mut s, "set system hostname fw1").unwrap();
        run(&mut s, "set interface wan0 zone wan").unwrap();
        run(&mut s, "set interface wan0 address dhcp").unwrap();
        run(&mut s, "delete interface wan0 address").unwrap();
        assert!(s.commit().is_ok()); // address is optional (unconfigured NIC)
        run(&mut s, "delete interface wan0").unwrap();
        run(&mut s, "set system hostname fw1").unwrap();
        assert!(s.commit().is_ok()); // no interfaces, just a hostname
        // Deleting something absent is an error.
        assert!(run(&mut s, "delete firewall rule nope").is_err());
    }

    #[test]
    fn rejects_invalid_values() {
        let mut s = Session::empty();
        assert!(run(&mut s, "set interface x vlan notanumber").is_err());
        assert!(run(&mut s, "set interface x address 10.0.0.1/33").is_err());
        assert!(run(&mut s, "set firewall rule r port 70000").is_err());
        assert!(run(&mut s, "set bogus path here").is_err());
    }

    #[test]
    fn zones_and_vlans_set_and_commit() {
        let mut s = Session::empty();
        for line in [
            "set system hostname fw1",
            // per-zone ICMP: blocked on wan, allowed on iot's parent default
            "set firewall zone wan block-icmp true",
            // masquerade is NAT, its own category now
            "set nat source wan-masq zone wan",
            "set interface eth0 zone wan",
            "set interface eth0 address dhcp",
            "set interface eth1 zone lan",
            "set interface eth1 address 10.0.0.1/24",
            // a VLAN subinterface on eth1, in its own zone
            "set interface eth1.20 parent eth1",
            "set interface eth1.20 vlan 20",
            "set interface eth1.20 zone iot",
            "set interface eth1.20 address 10.0.20.1/24",
        ] {
            run(&mut s, line).unwrap();
        }
        let a = s.commit().expect("multi-zone + vlan config commits");
        assert_eq!(a.zones.get("wan").unwrap().block_icmp, Some(true));
        assert_eq!(a.nat.source.len(), 1);
        assert_eq!(a.nat.source[0].zone, "wan");
        let vlan = a.interfaces.iter().find(|i| i.name == "eth1.20").unwrap();
        assert_eq!(
            (vlan.parent.as_deref(), vlan.vlan),
            (Some("eth1"), Some(20))
        );
        assert_eq!(vlan.zone.as_deref(), Some("iot"));
        // zone_names offers every referenced/declared zone for completion.
        assert_eq!(s.zone_names(), ["iot", "lan", "wan"]);

        // A VLAN id out of range is rejected at commit.
        run(&mut s, "set interface bad parent eth1").unwrap();
        run(&mut s, "set interface bad vlan 9000").unwrap();
        assert!(s.commit().is_err());
    }

    #[test]
    fn vlan_parent_id_inferred_from_dotted_name() {
        let mut s = Session::empty();
        for line in [
            "set system hostname fw",
            "set interface eth0 zone lan",
            "set interface eth0 address 10.0.0.1/24",
            // Just the name + address — parent/vlan are inferred at commit.
            "set interface eth0.20 zone iot",
            "set interface eth0.20 address 10.0.20.1/24",
        ] {
            run(&mut s, line).unwrap();
        }
        let a = s.commit().expect("inferred vlan commits");
        let vlan = a.interfaces.iter().find(|i| i.name == "eth0.20").unwrap();
        assert_eq!(
            (vlan.parent.as_deref(), vlan.vlan),
            (Some("eth0"), Some(20))
        );
    }

    #[test]
    fn wireguard_cli_builds_shows_commits_and_deletes() {
        let key = "OK+2ftLGli1Dle9tRWx5Bj0eLc0X7KcInScVBpg+3lc=";
        let mut s = Session::empty();
        for line in [
            "set system hostname gw".to_string(),
            "set interface wg0 type wireguard".to_string(),
            "set interface wg0 zone vpn".to_string(),
            "set interface wg0 address 10.9.0.1/24".to_string(),
            "set nat source vpn-masq zone vpn".to_string(),
            format!("set vpn wireguard wg0 private-key {key}"),
            "set vpn wireguard wg0 listen-port 51820".to_string(),
            format!("set vpn wireguard wg0 peer {key} allowed-ips 10.9.0.2/32"),
            format!("set vpn wireguard wg0 peer {key} endpoint 203.0.113.9:51820"),
            format!("set vpn wireguard wg0 peer {key} keepalive 25"),
        ] {
            run(&mut s, &line).unwrap();
        }
        // The interface shows the type; the crypto shows under vpn.
        let iface = s.show_only("interface");
        assert!(iface.contains("type wireguard"), "got:\n{iface}");
        let vpn = s.show_only("vpn");
        assert!(vpn.contains("wireguard wg0 {"), "got:\n{vpn}");
        assert!(vpn.contains("listen-port 51820"), "got:\n{vpn}");
        assert!(vpn.contains(&format!("peer {key} {{")), "got:\n{vpn}");

        let a = s.commit().expect("valid wireguard commits");
        assert!(
            a.interfaces
                .iter()
                .any(|i| i.name == "wg0" && i.is_wireguard())
        );
        assert_eq!(a.vpn.wireguard.len(), 1);
        assert_eq!(a.vpn.wireguard[0].name, "wg0");
        assert_eq!(a.vpn.wireguard[0].peers.len(), 1);

        // A type=wireguard interface with no tunnel is rejected.
        run(&mut s, "set interface wg1 type wireguard").unwrap();
        assert!(s.commit().is_err());

        // Delete the orphan interface, then a peer, then the whole tunnel.
        run(&mut s, "delete interface wg1").unwrap();
        run(&mut s, &format!("delete vpn wireguard wg0 peer {key}")).unwrap();
        let b = s.commit().expect("still valid after peer delete");
        assert!(b.vpn.wireguard[0].peers.is_empty());
    }

    /// Seed a session with the PKI leaf + zoned interface an OpenConnect server
    /// needs to pass commit-time validation, so the OpenConnect tests only have
    /// to exercise their own surface.
    #[cfg(test)]
    fn openconnect_prereqs(s: &mut Session) {
        for line in [
            "set system hostname gw",
            "set pki ca corp common-name corp.example.com",
            "set pki certificate vpn-server ca corp",
            "set pki certificate vpn-server common-name vpn.example.com",
            "set interface eth1 zone vpn",
            "set interface eth1 address 10.99.0.1/24",
        ] {
            run(s, line).unwrap();
        }
    }

    #[test]
    fn openconnect_cli_builds_shows_commits_and_deletes() {
        let mut s = Session::empty();
        openconnect_prereqs(&mut s);
        for line in [
            "set vpn openconnect certificate vpn-server",
            "set vpn openconnect port 4443",
            "set vpn openconnect pool 10.99.0.0/24",
            "set vpn openconnect dns 10.99.0.1",
            "set vpn openconnect routes 10.0.0.0/8",
            "set vpn openconnect zone vpn",
            "set vpn openconnect user alice password s3cret",
        ] {
            run(&mut s, line).unwrap();
        }
        // The show block round-trips the server + its fields + the user.
        let shown = s.show_only("vpn");
        assert!(shown.contains("vpn {"), "got:\n{shown}");
        assert!(shown.contains("openconnect {"), "got:\n{shown}");
        assert!(shown.contains("certificate vpn-server"), "got:\n{shown}");
        assert!(shown.contains("port 4443"), "got:\n{shown}");
        assert!(shown.contains("pool 10.99.0.0/24"), "got:\n{shown}");
        assert!(shown.contains("dns 10.99.0.1"), "got:\n{shown}");
        assert!(shown.contains("routes 10.0.0.0/8"), "got:\n{shown}");
        assert!(shown.contains("zone vpn"), "got:\n{shown}");
        assert!(shown.contains("user alice {"), "got:\n{shown}");
        // Secrets render verbatim, matching wireguard private-key / ipsec psk.
        assert!(shown.contains("password s3cret"), "got:\n{shown}");

        let a = s.commit().expect("valid openconnect commits");
        let oc = a.vpn.openconnect.as_ref().expect("server present");
        assert_eq!(oc.certificate, "vpn-server");
        assert_eq!(oc.port(), 4443);
        assert_eq!(oc.pool, "10.99.0.0/24");
        assert_eq!(oc.dns, vec!["10.99.0.1".to_string()]);
        assert_eq!(oc.routes, vec!["10.0.0.0/8".to_string()]);
        assert_eq!(oc.zone.as_deref(), Some("vpn"));
        assert_eq!(oc.users.len(), 1);
        assert_eq!(oc.users[0].name, "alice");
        assert_eq!(oc.users[0].password, "s3cret");

        // `default-route` and an explicit `routes` list are mutually exclusive —
        // drop the routes first, then full-tunnel commits.
        run(&mut s, "delete vpn openconnect routes").unwrap();
        run(&mut s, "set vpn openconnect default-route true").unwrap();
        let b = s.commit().expect("full-tunnel commits");
        assert!(b.vpn.openconnect.as_ref().unwrap().default_route);

        // Reset an optional field, then delete the whole server.
        run(&mut s, "delete vpn openconnect port").unwrap();
        let c = s.commit().expect("still valid after field delete");
        assert!(c.vpn.openconnect.as_ref().unwrap().port.is_none());
        run(&mut s, "delete vpn openconnect").unwrap();
        let d = s.commit().expect("still valid after server delete");
        assert!(d.vpn.openconnect.is_none());
    }

    #[test]
    fn openconnect_dns_and_routes_append_and_remove() {
        let mut s = Session::empty();
        openconnect_prereqs(&mut s);
        run(&mut s, "set vpn openconnect certificate vpn-server").unwrap();
        run(&mut s, "set vpn openconnect pool 10.99.0.0/24").unwrap();
        run(&mut s, "set vpn openconnect user bob password pw").unwrap();
        // Append with dedup: a CSV plus a repeat of an existing entry.
        run(&mut s, "set vpn openconnect dns 10.99.0.1,10.99.0.2").unwrap();
        run(&mut s, "set vpn openconnect dns 10.99.0.1").unwrap();
        run(
            &mut s,
            "set vpn openconnect routes 10.0.0.0/8,172.16.0.0/12",
        )
        .unwrap();
        let a = s.commit().expect("commits");
        let oc = a.vpn.openconnect.as_ref().unwrap();
        assert_eq!(
            oc.dns,
            vec!["10.99.0.1".to_string(), "10.99.0.2".to_string()]
        );
        assert_eq!(
            oc.routes,
            vec!["10.0.0.0/8".to_string(), "172.16.0.0/12".to_string()]
        );

        // Per-item removal drops one entry, leaving the rest.
        run(&mut s, "delete vpn openconnect dns 10.99.0.1").unwrap();
        run(&mut s, "delete vpn openconnect routes 10.0.0.0/8").unwrap();
        let b = s.commit().expect("still valid after item removal");
        let oc = b.vpn.openconnect.as_ref().unwrap();
        assert_eq!(oc.dns, vec!["10.99.0.2".to_string()]);
        assert_eq!(oc.routes, vec!["172.16.0.0/12".to_string()]);

        // Removing an absent item is an error.
        let err = run(&mut s, "delete vpn openconnect dns 8.8.8.8").unwrap_err();
        assert!(err.to_string().contains("no dns"), "got: {err}");
    }

    #[test]
    fn openconnect_users_add_and_delete() {
        let mut s = Session::empty();
        openconnect_prereqs(&mut s);
        run(&mut s, "set vpn openconnect certificate vpn-server").unwrap();
        run(&mut s, "set vpn openconnect pool 10.99.0.0/24").unwrap();
        run(&mut s, "set vpn openconnect user alice password a").unwrap();
        run(&mut s, "set vpn openconnect user bob password b").unwrap();
        let a = s.commit().expect("two users commit");
        assert_eq!(a.vpn.openconnect.as_ref().unwrap().users.len(), 2);

        // Deleting one user leaves the other (a server must keep ≥1 user).
        run(&mut s, "delete vpn openconnect user alice").unwrap();
        let b = s.commit().expect("still valid with one user");
        let users = &b.vpn.openconnect.as_ref().unwrap().users;
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].name, "bob");

        // Deleting the last user leaves a server that can accept no one.
        run(&mut s, "delete vpn openconnect user bob").unwrap();
        let err = s.commit().unwrap_err().to_string();
        assert!(err.contains("at least one user"), "got: {err}");

        // Deleting an absent user is an error.
        let err = run(&mut s, "delete vpn openconnect user ghost").unwrap_err();
        assert!(err.to_string().contains("no user"), "got: {err}");
    }

    #[test]
    fn openconnect_materialize_round_trips() {
        let mut s = Session::empty();
        openconnect_prereqs(&mut s);
        for line in [
            "set vpn openconnect certificate vpn-server",
            "set vpn openconnect port 443",
            "set vpn openconnect pool 10.99.0.0/24",
            "set vpn openconnect dns 10.99.0.1,10.99.0.2",
            "set vpn openconnect routes 10.0.0.0/8",
            "set vpn openconnect zone vpn",
            "set vpn openconnect disabled true",
            "set vpn openconnect user alice password a",
            "set vpn openconnect user bob password b",
        ] {
            run(&mut s, line).unwrap();
        }
        let a = s.commit().expect("commits");
        // from_appliance ∘ materialize is the identity on the server.
        let round = Session {
            draft: Draft::from_appliance(&a),
            path: PathBuf::from("/dev/null"),
            dirty: false,
            seen_running: None,
            admission_baseline: super::AdmissionBaseline::Detached,
        };
        let b = round.materialize().expect("re-materialises");
        let (oc0, oc1) = (
            a.vpn.openconnect.as_ref().unwrap(),
            b.vpn.openconnect.as_ref().unwrap(),
        );
        assert_eq!(oc0.disabled, oc1.disabled);
        assert_eq!(oc0.port, oc1.port);
        assert_eq!(oc0.certificate, oc1.certificate);
        assert_eq!(oc0.pool, oc1.pool);
        assert_eq!(oc0.dns, oc1.dns);
        assert_eq!(oc0.routes, oc1.routes);
        assert_eq!(oc0.default_route, oc1.default_route);
        assert_eq!(oc0.zone, oc1.zone);
        let names0: Vec<_> = oc0.users.iter().map(|u| &u.name).collect();
        let names1: Vec<_> = oc1.users.iter().map(|u| &u.name).collect();
        assert_eq!(names0, names1);
    }

    #[test]
    fn bridge_members_set_on_device_and_delete() {
        let mut s = Session::empty();
        for line in [
            "set system hostname fw",
            "set interface br0 type bridge",
            "set interface br0 zone lan",
            "set interface br0 address 10.0.0.1/24",
            "set interface br0 member eth1",
            "set interface br0 member eth2",
            "set interface eth1",
            "set interface eth2",
        ] {
            run(&mut s, line).unwrap();
        }
        let shown = s.show_only("interface");
        assert!(shown.contains("member eth1"), "got:\n{shown}");
        assert!(shown.contains("member eth2"), "got:\n{shown}");
        let a = s.commit().expect("bridge with members commits");
        let br = a.interfaces.iter().find(|i| i.name == "br0").unwrap();
        assert_eq!(br.members, vec!["eth1".to_string(), "eth2".to_string()]);

        // Remove one member; the other survives.
        run(&mut s, "delete interface br0 member eth1").unwrap();
        let b = s.commit().unwrap();
        let br = b.interfaces.iter().find(|i| i.name == "br0").unwrap();
        assert_eq!(br.members, vec!["eth2".to_string()]);

        // `member` on a non-device interface is rejected at commit.
        run(&mut s, "set interface eth2 member eth1").unwrap();
        assert!(s.commit().is_err());
    }

    #[test]
    fn vlan_aware_bridge_ports_set_and_commit() {
        let mut s = Session::empty();
        for line in [
            "set system hostname fw",
            "set interface br0 type bridge",
            "set interface br0 vlan-aware true",
            "set interface br0 zone lan",
            "set interface br0 address 10.0.0.1/24",
            "set interface br0 member eth1",
            "set interface eth1 vlan-tagged 10,20",
            "set interface eth1 vlan-untagged 1",
        ] {
            run(&mut s, line).unwrap();
        }
        let shown = s.show_only("interface");
        assert!(shown.contains("vlan-aware true"), "got:\n{shown}");
        assert!(shown.contains("vlan-tagged 10,20"), "got:\n{shown}");
        assert!(shown.contains("vlan-untagged 1"), "got:\n{shown}");
        let a = s.commit().expect("vlan-aware bridge commits");
        let eth1 = a.interfaces.iter().find(|i| i.name == "eth1").unwrap();
        assert_eq!(eth1.vlan_tagged, vec![10u16, 20u16]);
        assert_eq!(eth1.vlan_untagged, Some(1));

        // vlan-tagged on a port outside a vlan-aware bridge is rejected.
        run(&mut s, "set interface eth3 vlan-tagged 10").unwrap();
        assert!(s.commit().is_err());
    }

    #[test]
    fn macvlan_interface_set_show_commit_roundtrip() {
        let mut s = Session::empty();
        for line in [
            "set system hostname fw",
            // The parent NIC must be a declared interface for validate() to pass.
            "set interface eth0 zone wan",
            "set interface mv0 type macvlan",
            "set interface mv0 parent eth0",
            "set interface mv0 macvlan-mode bridge",
            "set interface mv0 zone lan",
            "set interface mv0 address 10.20.0.1/24",
        ] {
            run(&mut s, line).unwrap();
        }
        let shown = s.show_only("interface");
        assert!(shown.contains("type macvlan"), "got:\n{shown}");
        assert!(shown.contains("parent eth0"), "got:\n{shown}");
        assert!(shown.contains("macvlan-mode bridge"), "got:\n{shown}");

        let a = s.commit().expect("macvlan interface commits");
        let mv0 = a.interfaces.iter().find(|i| i.name == "mv0").unwrap();
        assert_eq!(mv0.if_type, Some(IfaceType::Macvlan));
        assert_eq!(mv0.macvlan_mode.as_deref(), Some("bridge"));
        assert_eq!(mv0.parent.as_deref(), Some("eth0"));

        // from_appliance ∘ materialize is the identity on the macvlan fields.
        let round = Session {
            draft: Draft::from_appliance(&a),
            path: PathBuf::from("/dev/null"),
            dirty: false,
            seen_running: None,
            admission_baseline: super::AdmissionBaseline::Detached,
        };
        let b = round.materialize().expect("re-materialises");
        let mv0b = b.interfaces.iter().find(|i| i.name == "mv0").unwrap();
        assert_eq!(mv0b.if_type, Some(IfaceType::Macvlan));
        assert_eq!(mv0b.macvlan_mode.as_deref(), Some("bridge"));
        assert_eq!(mv0b.parent.as_deref(), Some("eth0"));

        // A macvlan-mode value outside the set is rejected at set-time.
        assert!(run(&mut s, "set interface mv0 macvlan-mode bogus").is_err());
    }

    #[test]
    fn macsec_link_set_show_commits_and_validates() {
        let mut s = Session::empty();
        for line in [
            "set system hostname fw",
            "set interface eth0 zone wan",
            "set interface eth0 mac 02:00:00:00:00:01",
            "set interface sec0 type macsec",
            "set interface sec0 parent eth0",
            "set interface sec0 macsec-key 00112233445566778899aabbccddeeff",
            "set interface sec0 macsec-peer 52:54:00:12:02:02",
            "set interface sec0 zone lan",
            "set interface sec0 address 10.9.0.1/24",
        ] {
            run(&mut s, line).unwrap();
        }
        let shown = s.show_only("interface");
        assert!(shown.contains("type macsec"), "got:\n{shown}");
        assert!(shown.contains("macsec-key 00112233"), "got:\n{shown}");
        assert!(
            shown.contains("macsec-peer 52:54:00:12:02:02"),
            "got:\n{shown}"
        );

        let a = s.commit().expect("macsec interface commits");
        let sec = a.interfaces.iter().find(|i| i.name == "sec0").unwrap();
        assert_eq!(sec.if_type, Some(IfaceType::Macsec));
        assert_eq!(sec.macsec_peer.as_deref(), Some("52:54:00:12:02:02"));

        // Bad key length is rejected at commit; key/peer without the macsec type too.
        run(&mut s, "set interface sec0 macsec-key deadbeef").unwrap();
        assert!(s.commit().is_err(), "a short key must be rejected");
        run(
            &mut s,
            "set interface sec0 macsec-key 00112233445566778899aabbccddeeff",
        )
        .unwrap();
        // A non-hex key is rejected already at set-time.
        assert!(run(&mut s, "set interface sec0 macsec-key nothex!!").is_err());
    }

    #[test]
    fn qinq_stack_set_show_commit() {
        let mut s = Session::empty();
        for line in [
            "set system hostname fw",
            "set interface eth0 zone wan",
            // S-VLAN: an 802.1ad service tag riding the physical NIC.
            "set interface svlan parent eth0",
            "set interface svlan vlan 100",
            "set interface svlan vlan-protocol 802.1ad",
            // C-VLAN: a plain 802.1q customer tag stacked on the S-VLAN → QinQ.
            "set interface cvlan parent svlan",
            "set interface cvlan vlan 200",
            "set interface cvlan zone lan",
            "set interface cvlan address 10.30.0.1/24",
        ] {
            run(&mut s, line).unwrap();
        }
        let shown = s.show_only("interface");
        assert!(shown.contains("vlan-protocol 802.1ad"), "got:\n{shown}");

        let a = s.commit().expect("QinQ stack commits");
        let svlan = a.interfaces.iter().find(|i| i.name == "svlan").unwrap();
        assert_eq!(svlan.vlan_protocol.as_deref(), Some("802.1ad"));
        assert_eq!(svlan.vlan, Some(100));
        let cvlan = a.interfaces.iter().find(|i| i.name == "cvlan").unwrap();
        assert_eq!(cvlan.parent.as_deref(), Some("svlan"));
        assert_eq!(cvlan.vlan, Some(200));

        // vlan-protocol only accepts 802.1q / 802.1ad.
        assert!(run(&mut s, "set interface svlan vlan-protocol 802.1x").is_err());
    }

    #[test]
    fn macvlan_and_qinq_fields_delete() {
        let mut s = Session::empty();
        for line in [
            "set system hostname fw",
            "set interface eth0 zone wan",
            "set interface mv0 type macvlan",
            "set interface mv0 parent eth0",
            "set interface mv0 macvlan-mode vepa",
            "set interface svlan parent eth0",
            "set interface svlan vlan 100",
            "set interface svlan vlan-protocol 802.1ad",
        ] {
            run(&mut s, line).unwrap();
        }
        assert!(s.show_only("interface").contains("macvlan-mode vepa"));
        assert!(s.show_only("interface").contains("vlan-protocol 802.1ad"));

        run(&mut s, "delete interface mv0 macvlan-mode").unwrap();
        run(&mut s, "delete interface svlan vlan-protocol").unwrap();
        let shown = s.show_only("interface");
        assert!(!shown.contains("macvlan-mode"), "got:\n{shown}");
        assert!(!shown.contains("vlan-protocol"), "got:\n{shown}");
    }

    #[test]
    fn compare_diffs_candidate_against_saved() {
        let dir = std::env::temp_dir().join(format!("sentinel-cmp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a.toml");

        // Seed and save a baseline config.
        let mut s = Session::load(&path).unwrap();
        run(&mut s, "set system hostname fw1").unwrap();
        s.save(None).unwrap();

        // Reload: no edits yet ⇒ no diff.
        let mut s = Session::load(&path).unwrap();
        assert!(s.compare().unwrap().is_empty(), "fresh load has no changes");

        // Edit the hostname ⇒ a -/+ pair.
        run(&mut s, "set system hostname fw2").unwrap();
        let diff = s.compare().unwrap();
        assert!(diff.contains("-    hostname fw1"), "got:\n{diff}");
        assert!(diff.contains("+    hostname fw2"), "got:\n{diff}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compare_against_archived_revisions() {
        let dir = std::env::temp_dir().join(format!("sentinel-cmprev-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a.toml");

        // Two saved revisions: h1 then h2. Each `save` archives one.
        let mut s = Session::load(&path).unwrap();
        run(&mut s, "set system hostname h1").unwrap();
        s.save(None).unwrap();
        run(&mut s, "set system hostname h2").unwrap();
        s.save(None).unwrap();

        // Reload so the candidate is the saved config (how `compare` is really
        // used — a fresh session, then diff against history). The candidate is h2
        // and revision 0 is the just-saved h2 → no diff; revision 1 is h1.
        let s = Session::load(&path).unwrap();
        assert!(
            s.compare_revision(0).unwrap().is_empty(),
            "candidate matches newest revision"
        );
        let d = s.compare_revision(1).unwrap();
        assert!(
            d.contains("h1") && d.contains("h2"),
            "candidate vs older revision:\n{d}"
        );
        // revision 1 (h1) vs revision 0 (h2).
        let d2 = s.compare_revisions(1, 0).unwrap();
        assert!(d2.contains("-    hostname h1"), "got:\n{d2}");
        assert!(d2.contains("+    hostname h2"), "got:\n{d2}");
        // An out-of-range revision errors.
        assert!(s.compare_revision(9).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn source_validation_is_set_per_zone_and_inherits_the_global() {
        let mut s = Session::empty();
        run(&mut s, "set system hostname fw1").unwrap();
        run(&mut s, "set interface eth0 zone wan").unwrap();
        run(&mut s, "set interface eth1 zone lan").unwrap();

        // The realistic posture: validate at the edge, leave the inside alone.
        run(&mut s, "set firewall zone wan source-validation strict").unwrap();
        assert!(
            s.show().contains("source-validation strict"),
            "got:\n{}",
            s.show()
        );
        let a = s.commit().unwrap();
        assert_eq!(
            a.zone_posture("wan").source_validation,
            SourceValidation::Strict
        );
        assert_eq!(
            a.zone_posture("lan").source_validation,
            SourceValidation::Disable,
            "a zone that was never asked to validate must not start"
        );

        // A global default is inherited by a zone with no override of its own,
        // and the zone's own value still wins.
        run(&mut s, "set firewall global source-validation loose").unwrap();
        let a = s.commit().unwrap();
        assert_eq!(
            a.zone_posture("lan").source_validation,
            SourceValidation::Loose
        );
        assert_eq!(
            a.zone_posture("wan").source_validation,
            SourceValidation::Strict
        );

        // It survives the TOML round-trip, so a reboot keeps validating.
        let toml = a.to_toml().unwrap();
        let back = Appliance::from_toml(&toml).unwrap();
        assert_eq!(
            back.zone_posture("wan").source_validation,
            SourceValidation::Strict
        );

        // Deleting the zone override falls back to the global one.
        run(&mut s, "delete firewall zone wan source-validation").unwrap();
        assert_eq!(
            s.commit().unwrap().zone_posture("wan").source_validation,
            SourceValidation::Loose
        );

        // A typo is refused rather than quietly leaving the zone unvalidated.
        assert!(run(&mut s, "set firewall zone wan source-validation rpf").is_err());
    }

    #[test]
    fn strict_source_validation_warns_about_a_second_uplink() {
        let mut s = Session::empty();
        run(&mut s, "set system hostname fw1").unwrap();
        run(&mut s, "set interface eth0 zone wan").unwrap();
        run(&mut s, "set firewall zone wan source-validation strict").unwrap();
        assert!(
            s.commit().unwrap().warnings().is_empty(),
            "one uplink is the case strict is for"
        );

        run(&mut s, "set interface eth2 zone wan").unwrap();
        run(&mut s, "set multiwan uplink eth0 priority 1").unwrap();
        run(&mut s, "set multiwan uplink eth2 priority 2").unwrap();
        let warns = s.commit().unwrap().warnings();
        assert!(
            warns.iter().any(|w| w.contains("source-validation strict")),
            "a second uplink makes strict drop return traffic; got: {warns:?}"
        );
    }

    #[test]
    fn fail_closed_grammar_sets_shows_commits_and_deletes() {
        let mut s = Session::empty();
        run(&mut s, "set system hostname fw1").unwrap();

        // Turning it on reaches the committed appliance and is visible in `show`.
        run(&mut s, "set firewall global fail-closed true").unwrap();
        assert!(s.show().contains("fail-closed true"), "got:\n{}", s.show());
        assert!(s.commit().unwrap().firewall.fail_closed);

        // It survives a config round-trip through TOML, so a reboot keeps it.
        let toml = s.commit().unwrap().to_toml().unwrap();
        assert!(Appliance::from_toml(&toml).unwrap().firewall.fail_closed);

        // Explicitly off is honoured, not silently defaulted.
        run(&mut s, "set firewall global fail-closed false").unwrap();
        assert!(!s.commit().unwrap().firewall.fail_closed);

        // Deleting the field unsets it: back to the fail-open default, and gone
        // from `show`.
        run(&mut s, "delete firewall global fail-closed").unwrap();
        assert!(!s.show().contains("fail-closed"), "got:\n{}", s.show());
        assert!(!s.commit().unwrap().firewall.fail_closed);

        // Only a boolean is accepted.
        assert!(run(&mut s, "set firewall global fail-closed maybe").is_err());
    }

    #[test]
    fn firewall_settings_set_delete_and_materialize() {
        let mut s = Session::empty();
        run(&mut s, "set system hostname fw1").unwrap();
        run(&mut s, "set firewall global stateful false").unwrap();
        run(&mut s, "set firewall global block-icmp true").unwrap();
        run(&mut s, "set firewall global block 10.6.6.0/24").unwrap();
        run(&mut s, "set firewall global block 192.0.2.5").unwrap();
        // Adding a duplicate is a no-op, not a second entry.
        run(&mut s, "set firewall global block 192.0.2.5").unwrap();

        let a = s.commit().expect("valid firewall config commits");
        assert!(!a.firewall.stateful);
        assert!(a.firewall.block_icmp);
        assert_eq!(a.firewall.blocklist, ["10.6.6.0/24", "192.0.2.5"]);
        // Unset, fail-closed stays off: the data plane keeps passing what it
        // cannot parse, which is the safe default for a router.
        assert!(!a.firewall.fail_closed);

        // `show` nests everything under one firewall { global { … } } block.
        let shown = s.show();
        assert!(shown.contains("firewall {"), "got:\n{shown}");
        assert!(shown.contains("global {"), "got:\n{shown}");
        assert!(shown.contains("stateful false"));
        assert!(shown.contains("block 10.6.6.0/24"));

        // Delete a blocklist entry; removing an absent one errors.
        run(&mut s, "delete firewall global block 10.6.6.0/24").unwrap();
        assert!(run(&mut s, "delete firewall global block 10.6.6.0/24").is_err());
        let a = s.commit().unwrap();
        assert_eq!(a.firewall.blocklist, ["192.0.2.5"]);

        // A bad blocklist entry is rejected at set time.
        assert!(run(&mut s, "set firewall global block not-an-ip").is_err());
        assert!(run(&mut s, "set firewall global stateful maybe").is_err());
    }

    #[test]
    fn nat_source_and_destination_set_render_and_materialize() {
        let mut s = Session::empty();
        for line in [
            "set system hostname fw1",
            "set interface wan0 zone wan",
            "set interface wan0 address dhcp",
            "set interface lan0 zone lan",
            "set interface lan0 address 10.0.0.1/24",
            // SNAT (masquerade) is `nat source`, DNAT (port-forward) is `nat destination`.
            "set nat source wan-masq zone wan",
            "set nat destination web zone wan",
            "set nat destination web proto tcp",
            "set nat destination web port 443",
            "set nat destination web to 10.0.0.10:8443",
        ] {
            run(&mut s, line).unwrap();
        }

        // `show` renders NAT as its own top-level node, not under firewall.
        let shown = s.show();
        assert!(shown.contains("nat {"), "got:\n{shown}");
        assert!(shown.contains("source wan-masq {"), "got:\n{shown}");
        assert!(shown.contains("destination web {"), "got:\n{shown}");
        assert!(!shown.contains("port-forward"), "got:\n{shown}");

        let a = s.commit().expect("nat config commits");
        assert_eq!(a.nat.source.len(), 1);
        assert_eq!(
            (a.nat.source[0].name.as_str(), a.nat.source[0].zone.as_str()),
            ("wan-masq", "wan")
        );
        assert_eq!(a.nat.destination.len(), 1);
        let d = &a.nat.destination[0];
        assert_eq!(
            (d.zone.as_str(), d.port, d.to.as_str()),
            ("wan", 443, "10.0.0.10:8443")
        );

        // Completion name helpers see the new rules.
        assert_eq!(s.nat_source_names(), ["wan-masq"]);
        assert_eq!(s.nat_destination_names(), ["web"]);

        // Hairpin (NAT reflection) is an optional flag on a destination rule: it
        // sets, renders in `show`, commits, and clears.
        run(&mut s, "set nat destination web hairpin true").unwrap();
        assert!(s.show().contains("hairpin true"), "got:\n{}", s.show());
        assert!(s.commit().unwrap().nat.destination[0].hairpin);
        run(&mut s, "delete nat destination web hairpin").unwrap();
        assert!(!s.show().contains("hairpin"), "got:\n{}", s.show());
        assert!(!s.commit().unwrap().nat.destination[0].hairpin);

        // Delete a field, then a whole rule; deleting an absent one errors.
        run(&mut s, "delete nat destination web port").unwrap();
        assert!(s.commit().is_err(), "port is required on a destination NAT");
        run(&mut s, "set nat destination web port 443").unwrap();
        run(&mut s, "delete nat source wan-masq").unwrap();
        assert!(s.commit().is_ok());
        assert!(run(&mut s, "delete nat destination nope").is_err());
    }

    #[test]
    fn per_object_polish_sets_shows_commits_and_round_trips() {
        let mut s = Session::empty();
        for line in [
            "set system hostname fw1",
            // Interface description + administrative disable.
            "set interface wan0 zone wan",
            "set interface wan0 address dhcp",
            "set interface lan0 zone lan",
            "set interface lan0 address 10.0.0.1/24",
            "set interface lan0 description office LAN uplink",
            "set interface dmz0 zone dmz",
            "set interface dmz0 disabled true",
            // DHCP server with the new options + a one-line static reservation.
            "set interface lan0 dhcp-server pool-offset 100",
            "set interface lan0 dhcp-server pool-size 100",
            "set interface lan0 dhcp-server dns 10.0.0.1",
            "set interface lan0 dhcp-server lease-time 12h",
            "set interface lan0 dhcp-server default-router 10.0.0.254",
            "set interface lan0 dhcp-server domain lan.example",
            "set interface lan0 dhcp-server static-mapping printer mac 52:54:00:12:34:56 ip 10.0.0.20",
            // Zone description + rule description/disabled.
            "set firewall zone lan description trusted inside",
            "set firewall rule web description inbound https",
            "set firewall rule web from wan",
            "set firewall rule web to lan",
            "set firewall rule web action accept",
            "set firewall rule web proto tcp",
            "set firewall rule web port 443",
            "set firewall rule parked from wan",
            "set firewall rule parked action accept",
            "set firewall rule parked disabled true",
            // NAT description + disable on both source and destination.
            "set nat source wan-masq zone wan",
            "set nat source wan-masq description egress masquerade",
            "set nat destination fwd zone wan",
            "set nat destination fwd proto tcp",
            "set nat destination fwd port 443",
            "set nat destination fwd to 10.0.0.10:8443",
            "set nat destination fwd description park me",
            "set nat destination fwd disabled true",
            // DNS resolver tuning.
            "set services dns upstream 9.9.9.9",
            "set services dns serve-on lan0",
            "set services dns cache-size 1000",
            "set services dns local-domain lan.example",
        ] {
            run(&mut s, line).unwrap();
        }

        // `show` renders every new leaf.
        let shown = s.show();
        for needle in [
            "description office LAN uplink",
            "disabled true",
            "lease-time 43200", // 12h resolved to seconds
            "default-router 10.0.0.254",
            "domain lan.example",
            "static-mapping printer {",
            "mac 52:54:00:12:34:56",
            "ip 10.0.0.20",
            "description trusted inside",
            "description inbound https",
            "description egress masquerade",
            "cache-size 1000",
            "local-domain lan.example",
        ] {
            assert!(shown.contains(needle), "show missing {needle:?}:\n{shown}");
        }

        // It materializes into a validated Appliance carrying every field.
        let a = s.commit().expect("per-object polish commits");
        let lan = a.interfaces.iter().find(|i| i.name == "lan0").unwrap();
        assert_eq!(lan.description.as_deref(), Some("office LAN uplink"));
        assert!(!lan.disabled);
        let dmz = a.interfaces.iter().find(|i| i.name == "dmz0").unwrap();
        assert!(dmz.disabled);
        let dhcp = lan.dhcp_server.as_ref().unwrap();
        assert_eq!(dhcp.lease_time, Some(43_200));
        assert_eq!(dhcp.default_router.as_deref(), Some("10.0.0.254"));
        assert_eq!(dhcp.domain.as_deref(), Some("lan.example"));
        assert_eq!(dhcp.static_mappings.len(), 1);
        assert_eq!(
            (
                dhcp.static_mappings[0].mac.as_str(),
                dhcp.static_mappings[0].ip.as_str()
            ),
            ("52:54:00:12:34:56", "10.0.0.20")
        );
        assert_eq!(
            a.zones.get("lan").and_then(|z| z.description.as_deref()),
            Some("trusted inside")
        );
        let web = a.rules.iter().find(|r| r.name == "web").unwrap();
        assert_eq!(web.description.as_deref(), Some("inbound https"));
        let parked = a.rules.iter().find(|r| r.name == "parked").unwrap();
        assert!(parked.disabled);
        assert_eq!(
            a.nat.source[0].description.as_deref(),
            Some("egress masquerade")
        );
        assert!(a.nat.destination[0].disabled);
        assert_eq!(a.services.dns.cache_size, Some(1000));
        assert_eq!(a.services.dns.local_domain.as_deref(), Some("lan.example"));

        // Full round-trip: reload the committed Appliance into a fresh draft and
        // re-render — every field survives from_appliance → render.
        let round = render_appliance(&a);
        for needle in [
            "description office LAN uplink",
            "disabled true",
            "lease-time 43200",
            "default-router 10.0.0.254",
            "static-mapping printer {",
            "mac 52:54:00:12:34:56",
            "description trusted inside",
            "description inbound https",
            "cache-size 1000",
            "local-domain lan.example",
        ] {
            assert!(
                round.contains(needle),
                "round-trip missing {needle:?}:\n{round}"
            );
        }

        // Deleting a single static reservation, then a description field.
        run(
            &mut s,
            "delete interface lan0 dhcp-server static-mapping printer",
        )
        .unwrap();
        assert!(!s.show().contains("static-mapping printer"));
        run(&mut s, "delete interface lan0 description").unwrap();
        assert!(!s.show().contains("description office LAN uplink"));
    }

    #[test]
    fn lease_time_rejects_zero_and_unknown_units() {
        let mut s = Session::empty();
        run(&mut s, "set interface lan0 zone lan").unwrap();
        // A bare zero, an unknown unit, and a compound that resolves to zero.
        assert!(run(&mut s, "set interface lan0 dhcp-server lease-time 0").is_err());
        assert!(run(&mut s, "set interface lan0 dhcp-server lease-time 5y").is_err());
        // A valid compound resolves to seconds.
        run(&mut s, "set interface lan0 dhcp-server lease-time 1h30m").unwrap();
        assert!(s.show().contains("lease-time 5400"), "got:\n{}", s.show());
    }

    #[test]
    fn lease_time_overflow_is_refused_without_mutating_the_candidate() {
        let mut s = Session::empty();
        for family in ["dhcp-server", "router-advert dhcp6-pool"] {
            let command = format!("set interface lan0 {family} lease-time");
            run(&mut s, &format!("{command} 1h")).unwrap();
            let before = s.show();
            for value in [
                "99999999999999999999h",   // decimal parse overflow
                "18446744073709551615h",   // multiplication overflow
                "18446744073709551615s1s", // addition overflow
                "4294967296s",             // valid u64 but not u32
                "99999999999999999999",    // bare integer overflow
            ] {
                assert!(run(&mut s, &format!("{command} {value}")).is_err());
                assert_eq!(s.show(), before, "candidate changed on {value}");
            }
        }
        assert_eq!(parse_duration_secs("4294967295s").unwrap(), u32::MAX);
    }

    #[test]
    fn static_mapping_ip_must_be_inside_the_server_subnet() {
        let mut s = Session::empty();
        run(&mut s, "set system hostname fw").unwrap();
        run(&mut s, "set interface lan0 zone lan").unwrap();
        run(&mut s, "set interface lan0 address 10.0.0.1/24").unwrap();
        run(&mut s, "set interface lan0 dhcp-server pool-size 50").unwrap();
        // An address outside 10.0.0.0/24 can never be handed out ⇒ rejected.
        run(
            &mut s,
            "set interface lan0 dhcp-server static-mapping bad mac 52:54:00:aa:bb:cc ip 10.9.9.9",
        )
        .unwrap();
        assert!(s.commit().is_err(), "out-of-subnet reservation must fail");
    }

    #[test]
    fn pppoe_client_sets_renders_and_commits() {
        let mut s = Session::empty();
        run(&mut s, "set system hostname fw1").unwrap();
        run(&mut s, "set interface eth0 zone wan").unwrap();
        run(&mut s, "set interface ppp0 type pppoe").unwrap();
        run(&mut s, "set interface ppp0 parent eth0").unwrap();
        run(&mut s, "set interface ppp0 zone wan").unwrap();
        run(&mut s, "set interface ppp0 pppoe username user@isp.de").unwrap();
        run(&mut s, "set interface ppp0 pppoe password s3cret").unwrap();
        run(&mut s, "set interface ppp0 pppoe service-name internet").unwrap();
        run(&mut s, "set interface ppp0 pppoe mru 1492").unwrap();

        // The config view renders the pppoe sub-block round-trippably.
        let shown = s.show();
        assert!(shown.contains("interface ppp0"), "got:\n{shown}");
        assert!(shown.contains("type pppoe"), "got:\n{shown}");
        assert!(shown.contains("pppoe {"), "got:\n{shown}");
        assert!(shown.contains("username user@isp.de"), "got:\n{shown}");
        assert!(shown.contains("password s3cret"), "got:\n{shown}");
        assert!(shown.contains("service-name internet"), "got:\n{shown}");
        assert!(shown.contains("mru 1492"), "got:\n{shown}");

        // It validates + materializes into an Appliance.
        let a = s.commit().expect("pppoe config commits");
        let ppp = a.interfaces.iter().find(|i| i.name == "ppp0").unwrap();
        assert!(ppp.is_pppoe());
        let p = ppp.pppoe.as_ref().unwrap();
        assert_eq!(p.username, "user@isp.de");
        assert_eq!(p.password, "s3cret");
        assert_eq!(p.service_name.as_deref(), Some("internet"));
        assert_eq!(p.mru, Some(1492));

        // Deleting a single pppoe field, then the whole client.
        run(&mut s, "delete interface ppp0 pppoe mru").unwrap();
        assert!(!s.show().contains("mru 1492"));
        run(&mut s, "delete interface ppp0 pppoe").unwrap();
        assert!(!s.show().contains("pppoe {"));
    }

    #[test]
    fn gre_tunnel_sets_renders_commits_and_deletes() {
        let mut s = Session::empty();
        run(&mut s, "set system hostname fw1").unwrap();
        run(&mut s, "set interface eth0 address 10.0.0.1/24").unwrap();
        run(&mut s, "set interface tun0 type gre").unwrap();
        run(&mut s, "set interface tun0 local 10.0.0.1").unwrap();
        run(&mut s, "set interface tun0 remote 10.0.0.2").unwrap();
        run(&mut s, "set interface tun0 address 172.16.0.1/30").unwrap();
        run(&mut s, "set interface tun0 zone vpn").unwrap();
        run(&mut s, "set interface tun0 key 42").unwrap();
        run(&mut s, "set interface tun0 ttl 64").unwrap();

        // The config view renders the tunnel scalars round-trippably.
        let shown = s.show();
        assert!(shown.contains("interface tun0"), "got:\n{shown}");
        assert!(shown.contains("type gre"), "got:\n{shown}");
        assert!(shown.contains("local 10.0.0.1"), "got:\n{shown}");
        assert!(shown.contains("remote 10.0.0.2"), "got:\n{shown}");
        assert!(shown.contains("key 42"), "got:\n{shown}");
        assert!(shown.contains("ttl 64"), "got:\n{shown}");

        // It validates + materializes into an Appliance.
        let a = s.commit().expect("gre tunnel config commits");
        let gre = a.interfaces.iter().find(|i| i.name == "tun0").unwrap();
        assert!(gre.is_tunnel());
        assert_eq!(gre.local.as_deref(), Some("10.0.0.1"));
        assert_eq!(gre.remote.as_deref(), Some("10.0.0.2"));
        assert_eq!(gre.tunnel_key, Some(42));
        assert_eq!(gre.ttl, Some(64));

        // A bogus endpoint is rejected at set time; a key on ipip at commit time.
        assert!(run(&mut s, "set interface tun0 remote not-an-ip").is_err());
        // Deleting the key drops it from the view.
        run(&mut s, "delete interface tun0 key").unwrap();
        assert!(!s.show().contains("key 42"));
    }

    /// `set … qos bandwidth` alone used to be refused at commit; with cake as
    /// the default discipline it shapes, and `show` names the discipline that
    /// takes effect.
    #[test]
    fn qos_bandwidth_alone_commits_as_cake() {
        let mut s = Session::empty();
        run(&mut s, "set system hostname fw1").unwrap();
        run(&mut s, "set interface eth2 address dhcp").unwrap();
        run(&mut s, "set interface eth2 qos bandwidth 200mbit").unwrap();
        assert!(s.show().contains("discipline cake"), "got:\n{}", s.show());
        let a = s.commit().expect("bandwidth alone commits");
        let q = a
            .interfaces
            .iter()
            .find(|i| i.name == "eth2")
            .unwrap()
            .qos
            .as_ref()
            .unwrap();
        assert!(q.is_cake());
        assert_eq!(q.bandwidth.as_deref(), Some("200mbit"));
    }

    #[test]
    fn qos_sets_renders_commits_and_deletes() {
        let mut s = Session::empty();
        run(&mut s, "set system hostname fw1").unwrap();
        run(&mut s, "set interface eth0 address 10.0.0.1/24").unwrap();
        run(&mut s, "set interface eth0 qos discipline cake").unwrap();
        run(&mut s, "set interface eth0 qos bandwidth 100mbit").unwrap();
        run(&mut s, "set interface eth0 qos rtt internet").unwrap();
        run(&mut s, "set interface eth0 qos nat true").unwrap();
        run(&mut s, "set interface eth0 qos diffserv diffserv4").unwrap();

        let shown = s.show();
        assert!(shown.contains("qos {"), "got:\n{shown}");
        assert!(shown.contains("discipline cake"), "got:\n{shown}");
        assert!(shown.contains("bandwidth 100mbit"), "got:\n{shown}");
        assert!(shown.contains("rtt internet"), "got:\n{shown}");
        assert!(shown.contains("nat true"), "got:\n{shown}");
        assert!(shown.contains("diffserv diffserv4"), "got:\n{shown}");

        let a = s.commit().expect("qos config commits");
        let q = a
            .interfaces
            .iter()
            .find(|i| i.name == "eth0")
            .unwrap()
            .qos
            .as_ref()
            .unwrap();
        assert!(q.is_cake());
        assert_eq!(q.bandwidth.as_deref(), Some("100mbit"));
        assert!(q.nat);

        // A cake knob is rejected under fq_codel — reload, switch, expect a
        // commit error (cross-discipline knob).
        run(&mut s, "set interface eth0 qos discipline fq_codel").unwrap();
        assert!(
            s.commit().is_err(),
            "bandwidth is a cake knob; must fail on fq_codel"
        );

        // Deleting one field, then the whole block.
        run(&mut s, "delete interface eth0 qos bandwidth").unwrap();
        run(&mut s, "delete interface eth0 qos nat").unwrap();
        run(&mut s, "delete interface eth0 qos diffserv").unwrap();
        run(&mut s, "delete interface eth0 qos rtt").unwrap();
        assert!(s.commit().is_ok(), "fq_codel with no cake knobs commits");
        run(&mut s, "delete interface eth0 qos").unwrap();
        assert!(!s.show().contains("qos {"));
    }

    #[test]
    fn show_renders_partial_drafts() {
        let mut s = Session::empty();
        run(&mut s, "set system hostname fw1").unwrap();
        run(&mut s, "set interface wan0 zone wan").unwrap();
        let shown = s.show();
        assert!(shown.contains("hostname fw1"));
        assert!(shown.contains("interface wan0"));
        assert!(shown.contains("zone wan"));
    }

    #[test]
    fn bgp_full_neighbor_and_filter_set_show_commit_round_trip() {
        let mut s = Session::empty();
        for line in [
            "set system hostname r1",
            "set protocols router-id 10.0.0.1",
            "set protocols bgp local-as 65001",
            "set protocols bgp hold-time 90",
            "set protocols bgp confederation id 65000",
            "set protocols bgp confederation member 65002",
            "set protocols bgp community 65001:100",
            "set protocols bgp multipath 4",
            "set protocols bgp ebgp-require-policy true",
            "set protocols bgp rpki reject-invalid true",
            "set protocols bgp rpki rtr 10.0.0.9:3323",
            "set protocols bgp aggregate 10.11.0.0/16 summary-only true",
            "set protocols bgp roa 10.11.0.0/16 origin-as 65001",
            "set protocols bgp roa 10.11.0.0/16 max-length 24",
            "set protocols bgp neighbor 10.10.0.2 remote-as 65002",
            "set protocols bgp neighbor 10.10.0.2 passive true",
            "set protocols bgp neighbor 10.10.0.2 route-reflector-client true",
            "set protocols bgp neighbor 10.10.0.2 ttl-security 1",
            "set protocols bgp neighbor 10.10.0.2 password s3cret",
            "set protocols bgp neighbor 10.10.0.2 max-prefix 1000",
            "set protocols bgp neighbor 10.10.0.2 role customer",
            "set protocols bgp neighbor 10.10.0.2 import from-peer",
            "set protocols bgp neighbor 10.10.0.2 export to-peer",
            "set protocols bgp neighbor 10.10.0.2 bfd true",
            "set protocols bgp neighbor 10.10.0.2 bfd-auth-type meticulous-sha1",
            "set protocols bgp neighbor 10.10.0.2 bfd-auth-key bfd-s3cret",
            "set protocols bgp neighbor 10.10.0.2 bfd-multihop true",
            "set protocols bgp neighbor 10.10.0.2 bfd-min-ttl 250",
            "set policy route-map from-peer default deny",
            "set policy route-map from-peer rule 10 match prefix 10.0.0.0/8+",
            "set policy route-map from-peer rule 10 set metric 100",
            "set policy route-map from-peer rule 10 set community 65001:200",
            "set policy route-map from-peer rule 10 action permit",
            "set policy route-map to-peer default permit",
        ] {
            run(&mut s, line).unwrap();
        }

        // `show` renders nested neighbor + route-map blocks.
        let shown = s.show();
        assert!(shown.contains("neighbor 10.10.0.2 {"), "got:\n{shown}");
        assert!(
            shown.contains("route-reflector-client true"),
            "got:\n{shown}"
        );
        assert!(shown.contains("import from-peer"), "got:\n{shown}");
        assert!(shown.contains("route-map from-peer {"), "got:\n{shown}");
        assert!(shown.contains("rule 10 {"), "got:\n{shown}");
        // permit/deny render, not the stored accept/reject.
        assert!(shown.contains("action permit"), "got:\n{shown}");
        assert!(shown.contains("default deny"), "got:\n{shown}");

        // It materializes into a validated Appliance carrying every field.
        let a = s.commit().expect("full bgp + route-map config commits");
        let bgp = a.protocols.bgp.as_ref().unwrap();
        assert_eq!(bgp.hold_time, Some(90));
        assert_eq!(bgp.confederation_id, Some(65000));
        assert_eq!(bgp.aggregate[0].prefix, "10.11.0.0/16");
        assert!(bgp.aggregate[0].summary_only);
        assert_eq!(bgp.roa[0].origin_as, 65001);
        assert_eq!(bgp.rtr.as_ref().unwrap().server, "10.0.0.9:3323");
        let n = &bgp.neighbors[0];
        assert!(n.passive && n.route_reflector_client && n.bfd);
        assert_eq!((n.bfd_multihop, n.bfd_min_ttl), (Some(true), Some(250)));
        assert_eq!(n.password.as_deref(), Some("s3cret"));
        assert_eq!(n.role.as_deref(), Some("customer"));
        assert_eq!(n.import.as_deref(), Some("from-peer"));
        assert_eq!(a.policy.route_maps.len(), 2);
        // permit/deny stored as accept/reject.
        assert_eq!(a.policy.route_maps[0].default.as_deref(), Some("reject"));
        assert_eq!(a.policy.route_maps[0].rules[0].action, "accept");

        // Re-loading the drafted config reproduces the same routing view (rule
        // numbers are preserved by their explicit `seq`).
        let reloaded = render_appliance(&a);
        assert!(
            reloaded.contains("neighbor 10.10.0.2 {"),
            "got:\n{reloaded}"
        );
        assert!(reloaded.contains("password s3cret"), "got:\n{reloaded}");
        assert!(
            reloaded.contains("rpki rtr 10.0.0.9:3323"),
            "got:\n{reloaded}"
        );
        assert!(
            reloaded.contains("route-map from-peer {"),
            "got:\n{reloaded}"
        );
        assert!(reloaded.contains("community 65001:200"), "got:\n{reloaded}");
        // The materialized config re-parses + re-validates from its own TOML.
        Appliance::from_toml(&a.to_toml().unwrap()).expect("re-parses");

        // Deleting a neighbour field and a route-map rule works.
        run(&mut s, "delete protocols bgp neighbor 10.10.0.2 passive").unwrap();
        assert!(!s.show().contains("passive true"));
        run(&mut s, "delete policy route-map from-peer rule 10").unwrap();
        assert!(!s.show().contains("rule 10 {"));
        assert!(run(&mut s, "delete policy route-map nope").is_err());
    }

    #[test]
    fn policy_prefix_list_and_route_map_round_trip() {
        let mut s = Session::empty();
        for line in [
            "set system hostname r1",
            // A prefix-list with two ge/le-bounded entries.
            "set policy prefix-list LAN rule 10 prefix 10.0.0.0/8",
            "set policy prefix-list LAN rule 10 le 24",
            "set policy prefix-list LAN rule 20 prefix 192.168.0.0/16",
            "set policy prefix-list LAN rule 20 ge 24",
            "set policy prefix-list LAN rule 20 le 30",
            // A route-map: rule 10 permits LAN prefixes and rewrites attributes;
            // rule 20 denies everything else.
            "set policy route-map IMPORT default deny",
            "set policy route-map IMPORT rule 10 action permit",
            "set policy route-map IMPORT rule 10 match prefix-list LAN",
            "set policy route-map IMPORT rule 10 set metric 100",
            "set policy route-map IMPORT rule 10 set community 65001:100",
            "set policy route-map IMPORT rule 20 action deny",
        ] {
            run(&mut s, line).unwrap();
        }

        // `show` renders the top-level policy block with match/set grouping.
        let shown = s.show();
        assert!(shown.contains("policy {"), "got:\n{shown}");
        assert!(shown.contains("prefix-list LAN {"), "got:\n{shown}");
        assert!(shown.contains("le 24"), "got:\n{shown}");
        assert!(shown.contains("route-map IMPORT {"), "got:\n{shown}");
        assert!(shown.contains("match {"), "got:\n{shown}");
        assert!(shown.contains("prefix-list LAN"), "got:\n{shown}");
        assert!(shown.contains("set {"), "got:\n{shown}");
        assert!(shown.contains("community 65001:100"), "got:\n{shown}");
        assert!(shown.contains("action permit"), "got:\n{shown}");

        // Materialize: policy is a top-level node; permit/deny stored as
        // accept/reject; the prefix-list keeps its seq/bounds.
        let a = s.commit().expect("policy config commits");
        assert_eq!(a.policy.prefix_lists.len(), 1);
        assert_eq!(a.policy.prefix_lists[0].entries.len(), 2);
        assert_eq!(a.policy.prefix_lists[0].entries[1].seq, 20);
        assert_eq!(a.policy.prefix_lists[0].entries[1].ge, Some(24));
        assert_eq!(a.policy.route_maps.len(), 1);
        let rm = &a.policy.route_maps[0];
        assert_eq!(rm.default.as_deref(), Some("reject"));
        assert_eq!(rm.rules[0].seq, 10);
        assert_eq!(rm.rules[0].action, "accept");
        assert_eq!(rm.rules[0].match_prefix_list.as_deref(), Some("LAN"));
        assert_eq!(rm.rules[0].set_metric, Some(100));
        assert_eq!(rm.rules[1].action, "reject");

        // from_appliance ∘ materialize is the identity on the policy node.
        let round = Session {
            draft: Draft::from_appliance(&a),
            path: PathBuf::from("/dev/null"),
            dirty: false,
            seen_running: None,
            admission_baseline: super::AdmissionBaseline::Detached,
        };
        let b = round.materialize().expect("re-materialises");
        assert_eq!(b.policy.prefix_lists.len(), 1);
        assert_eq!(b.policy.prefix_lists[0].entries[1].le, Some(30));
        assert_eq!(b.policy.route_maps[0].rules[0].set_metric, Some(100));
        assert_eq!(b.policy.route_maps[0].rules[1].action, "reject");
        // And it re-parses + re-validates from its own TOML.
        Appliance::from_toml(&a.to_toml().unwrap()).expect("re-parses");
    }

    #[test]
    fn policy_append_and_per_item_remove() {
        let mut s = Session::empty();
        for line in [
            "set system hostname r1",
            "set policy route-map M default permit",
            "set policy route-map M rule 10 action permit",
            "set policy route-map M rule 10 match prefix 10.0.0.0/8",
            "set policy route-map M rule 10 match prefix 172.16.0.0/12",
            "set policy route-map M rule 10 set add-community 65001:1",
            "set policy route-map M rule 10 set add-community 65001:2",
        ] {
            run(&mut s, line).unwrap();
        }
        let a = s.commit().expect("commits");
        let r = &a.policy.route_maps[0].rules[0];
        assert_eq!(r.prefix.len(), 2);
        assert_eq!(r.add_community.len(), 2);

        // A per-item remove drops just the named entry, leaving the rest.
        run(
            &mut s,
            "delete policy route-map M rule 10 match prefix 10.0.0.0/8",
        )
        .unwrap();
        run(
            &mut s,
            "delete policy route-map M rule 10 set add-community 65001:1",
        )
        .unwrap();
        let a = s.commit().expect("commits");
        let r = &a.policy.route_maps[0].rules[0];
        assert_eq!(r.prefix, ["172.16.0.0/12"]);
        assert_eq!(r.add_community, ["65001:2"]);
        // Removing an absent item is an error.
        assert!(
            run(
                &mut s,
                "delete policy route-map M rule 10 match prefix 8.8.8.8/32"
            )
            .is_err()
        );
    }

    #[test]
    fn policy_delete_rule_and_whole_object() {
        let mut s = Session::empty();
        for line in [
            "set system hostname r1",
            "set policy prefix-list PL rule 10 prefix 10.0.0.0/8",
            "set policy route-map M rule 10 action permit",
            "set policy route-map M rule 20 action deny",
        ] {
            run(&mut s, line).unwrap();
        }
        // Delete a single route-map rule.
        run(&mut s, "delete policy route-map M rule 20").unwrap();
        assert_eq!(s.commit().unwrap().policy.route_maps[0].rules.len(), 1);
        // Delete a whole prefix-list and a whole route-map.
        run(&mut s, "delete policy prefix-list PL").unwrap();
        run(&mut s, "delete policy route-map M").unwrap();
        let a = s.commit().unwrap();
        assert!(a.policy.is_empty());
        assert!(run(&mut s, "delete policy prefix-list PL").is_err());
    }

    #[test]
    fn policy_permit_deny_maps_to_accept_reject() {
        let mut s = Session::empty();
        run(&mut s, "set system hostname r1").unwrap();
        run(&mut s, "set policy route-map M default permit").unwrap();
        run(&mut s, "set policy route-map M rule 10 action deny").unwrap();
        // Commit stores accept/reject.
        let a = s.commit().unwrap();
        assert_eq!(a.policy.route_maps[0].default.as_deref(), Some("accept"));
        assert_eq!(a.policy.route_maps[0].rules[0].action, "reject");
        // Show renders permit/deny, never accept/reject.
        let shown = s.show();
        assert!(shown.contains("default permit"), "got:\n{shown}");
        assert!(shown.contains("action deny"), "got:\n{shown}");
        assert!(!shown.contains("accept"), "got:\n{shown}");
        assert!(!shown.contains("reject"), "got:\n{shown}");
    }

    #[test]
    fn igp_full_surface_set_show_commit_round_trip() {
        let mut s = Session::empty();
        for line in [
            "set system hostname r1",
            "set protocols router-id 10.0.0.1",
            // VRFs first, so per-protocol / static references resolve.
            "set protocols vrf blue table 100",
            "set protocols vrf blue rd 65000:1",
            "set protocols vrf blue interface eth3",
            "set protocols vrf blue import from-peer",
            "set protocols vrf blue export from-peer",
            "set policy route-map from-peer default deny",
            "set protocols static 10.9.0.0/24 via 10.0.0.2",
            "set protocols static 10.9.0.0/24 vrf blue",
            // OSPFv2 full surface.
            "set protocols ospf interface eth0",
            "set protocols ospf interface eth1 area 0.0.0.1",
            "set protocols ospf area 0.0.0.0",
            "set protocols ospf router-priority 5",
            "set protocols ospf cost 15",
            "set protocols ospf network-type point-to-point",
            "set protocols ospf passive-interface eth2",
            "set protocols ospf redistribute static",
            "set protocols ospf redistribute-metric 40",
            "set protocols ospf stub-area 0.0.0.2",
            "set protocols ospf stub-default-cost 5",
            "set protocols ospf nssa-area 0.0.0.3",
            "set protocols ospf totally-stubby-area 0.0.0.4",
            "set protocols ospf totally-nssa-area 0.0.0.5",
            "set protocols ospf nssa-default-area 0.0.0.6",
            "set protocols ospf auth-type md5",
            "set protocols ospf auth-key s3cret",
            "set protocols ospf auth-key-id 7",
            "set protocols ospf auth-replay-protection true",
            "set protocols ospf hello-interval 5",
            "set protocols ospf dead-interval 20",
            "set protocols ospf graceful-restart true",
            "set protocols ospf graceful-restart-period 90",
            "set protocols ospf bfd true",
            "set protocols ospf vrf blue",
            // OSPFv3.
            "set protocols ospf3 interface eth0",
            "set protocols ospf3 interface eth1 area 0.0.0.1",
            "set protocols ospf3 router-priority 3",
            "set protocols ospf3 instance-id 2",
            "set protocols ospf3 redistribute static",
            "set protocols ospf3 redistribute-metric 30",
            "set protocols ospf3 bfd true",
            // RIP + RIPng + Babel.
            "set protocols rip interface eth0",
            "set protocols rip bfd true",
            "set protocols rip vrf blue",
            "set protocols ripng interface eth0",
            "set protocols babel interface eth0",
            "set protocols babel network 2001:db8::/64",
            "set protocols babel router-id 10.0.0.1",
            "set protocols babel bfd true",
            "set protocols babel vrf blue",
            // IS-IS.
            "set protocols isis interface eth0",
            "set protocols isis system-id 1921.6800.1001",
            "set protocols isis area 49.0001",
            "set protocols isis level 1-2",
            "set protocols isis priority 100",
            "set protocols isis metric 20",
            "set protocols isis hello-interval 3",
            "set protocols isis l2-to-l1-leaking true",
            "set protocols isis auth-type hmac-sha256",
            "set protocols isis auth-key isissecret",
            "set protocols isis auth-key-id 7",
            "set protocols isis bfd true",
            "set protocols isis vrf blue",
            // BGP vrf.
            "set protocols bgp local-as 65001",
            "set protocols bgp vrf blue",
            // VRRP full.
            "set protocols vrrp v1 interface eth0",
            "set protocols vrrp v1 vrid 10",
            "set protocols vrrp v1 priority 200",
            "set protocols vrrp v1 advert-interval 500",
            "set protocols vrrp v1 preempt false",
            "set protocols vrrp v1 prefix-length 24",
            "set protocols vrrp v1 track-interface eth1",
            "set protocols vrrp v1 priority-decrement 30",
            "set protocols vrrp v1 virtual-address 10.0.0.254",
            // BFD global.
            "set protocols bfd min-tx 250",
            "set protocols bfd min-rx 250",
            "set protocols bfd detect-mult 4",
            "set protocols bfd auth-type meticulous-sha1",
            "set protocols bfd auth-key-id 1",
            "set protocols bfd auth-key bfdsecret",
            "set protocols bfd echo true",
            "set protocols bfd echo-interval 100",
            "set protocols bfd multihop min-tx 2000",
            "set protocols bfd multihop min-rx 1500",
            "set protocols bfd multihop detect-mult 5",
            // Multicast.
            "set protocols multicast enabled true",
            "set protocols multicast mld true",
            "set protocols multicast robustness 2",
            "set protocols multicast query-interval 30",
            "set protocols multicast interface lan0 role querier",
            "set protocols multicast interface wan0 role upstream",
            "set protocols multicast interface wan0 igmp-version 3",
            "set protocols multicast interface lan1 role downstream",
            // Global export / import filters.
            "set protocols export kernel from-peer",
            "set protocols export bgp from-peer",
            "set protocols import static from-peer",
            "set protocols import connected from-peer",
        ] {
            run(&mut s, line).unwrap();
        }

        let shown = s.show();
        for needle in [
            "interface eth1 {\n            area 0.0.0.1\n",
            "router-priority 5",
            "passive-interface eth2",
            "stub-area 0.0.0.2",
            "auth-type md5",
            "hello-interval 5",
            "graceful-restart true",
            "instance-id 2",
            "l2-to-l1-leaking true",
            "advert-interval 500",
            "preempt false",
            "track-interface eth1",
            "bfd {",
            "multicast {",
            "role upstream",
            "vrf blue {",
            "table 100",
            "export {",
            "import static from-peer",
        ] {
            assert!(shown.contains(needle), "missing {needle:?} in:\n{shown}");
        }

        // Materializes into a validated Appliance carrying the new fields.
        let a = s.commit().expect("full IGP config commits");
        let p = &a.protocols;
        let ospf = p.ospf.as_ref().unwrap();
        assert_eq!(ospf.router_priority, Some(5));
        assert_eq!(ospf.interface[0].area.as_deref(), Some("0.0.0.1"));
        assert_eq!(ospf.stub_areas, ["0.0.0.2"]);
        assert_eq!(ospf.auth_type.as_deref(), Some("md5"));
        assert!(ospf.graceful_restart && ospf.bfd);
        assert_eq!(ospf.vrf.as_deref(), Some("blue"));
        assert_eq!(p.ospf3.as_ref().unwrap().instance_id, Some(2));
        assert!(p.rip.as_ref().unwrap().bfd);
        let babel = p.babel.as_ref().unwrap();
        assert_eq!(babel.network, ["2001:db8::/64"]);
        assert_eq!(babel.router_id.as_deref(), Some("10.0.0.1"));
        let isis = p.isis.as_ref().unwrap();
        assert_eq!(isis.priority, Some(100));
        assert!(isis.l2_to_l1_leaking);
        let v = &p.vrrp[0];
        assert_eq!(v.advert_interval, Some(500));
        assert_eq!(v.preempt, Some(false));
        assert_eq!(v.track_interfaces, ["eth1"]);
        assert_eq!(p.bgp.as_ref().unwrap().vrf.as_deref(), Some("blue"));
        let bfd = p.bfd.as_ref().unwrap();
        assert_eq!(bfd.min_tx, Some(250));
        assert!(bfd.echo);
        let multihop = BfdMultihop {
            min_tx: Some(2000),
            min_rx: Some(1500),
            detect_mult: Some(5),
        };
        assert_eq!(bfd.multihop.as_ref(), Some(&multihop));
        let mc = p.multicast.as_ref().unwrap();
        assert!(mc.enabled);
        assert_eq!(mc.interfaces.len(), 3);
        assert_eq!(mc.interfaces[1].role.as_deref(), Some("upstream"));
        assert_eq!(p.vrfs[0].table, 100);
        assert_eq!(p.vrfs[0].import.as_deref(), Some("from-peer"));
        assert_eq!(p.statics[0].vrf.as_deref(), Some("blue"));
        assert_eq!(
            p.export.as_ref().unwrap().kernel.as_deref(),
            Some("from-peer")
        );
        assert_eq!(
            p.import.get("static").map(String::as_str),
            Some("from-peer")
        );

        // Full round-trip: the materialized config re-parses + re-validates, and
        // reloading it renders the same view.
        let toml = a.to_toml().unwrap();
        let a2 = Appliance::from_toml(&toml).expect("re-parses");
        a2.validate().expect("re-validates");
        let reloaded = render_appliance(&a2);
        for needle in [
            "interface eth1 {\n            area 0.0.0.1\n",
            "auth-type md5",
            "instance-id 2",
            "l2-to-l1-leaking true",
            "advert-interval 500",
            "multicast {",
            "vrf blue {",
        ] {
            assert!(
                reloaded.contains(needle),
                "reload missing {needle:?} in:\n{reloaded}"
            );
        }

        // One interface goes, with its area; the others stay.
        for proto in ["ospf", "ospf3"] {
            let delete = |name: &str| format!("delete protocols {proto} interface {name}");
            assert!(run(&mut s, &delete("eth9")).is_err());
            assert!(run(&mut s, &delete("eth9 area")).is_err());
            run(
                &mut s,
                &format!("set protocols {proto} interface eth7,eth8"),
            )
            .unwrap();
            run(&mut s, &delete("eth7")).unwrap();
            // Without its own area it stays in the protocol.
            run(&mut s, &delete("eth1 area")).unwrap();
            assert!(run(&mut s, &delete("eth1 area")).is_err());
            run(&mut s, &delete("eth1")).unwrap();
            run(
                &mut s,
                &format!("set protocols {proto} interface eth1 area 0.0.0.1"),
            )
            .unwrap();
            run(&mut s, &delete("eth1")).unwrap();
            let p = s.commit().unwrap().protocols;
            let (listed, own) = match proto {
                "ospf" => p.ospf.map(|o| (o.interfaces, o.interface)).unwrap(),
                _ => p.ospf3.map(|o| (o.interfaces, o.interface)).unwrap(),
            };
            assert!(listed.contains(&"eth8".to_string()), "{listed:?}");
            assert!(!listed.contains(&"eth7".to_string()), "{listed:?}");
            assert!(own.is_empty(), "{own:?}");
        }

        // Deletes work for a representative set of new fields.
        run(&mut s, "delete protocols ospf graceful-restart").unwrap();
        assert!(!s.show().contains("graceful-restart true"));
        run(&mut s, "delete protocols bfd").unwrap();
        assert!(!s.show().contains("bfd {"));
        run(&mut s, "delete protocols multicast interface wan0").unwrap();
        assert!(!s.show().contains("interface wan0"));
        run(&mut s, "delete protocols vrf blue interface").unwrap();
        run(&mut s, "delete protocols import static").unwrap();
        assert!(!s.show().contains("import static from-peer"));
    }

    #[test]
    fn the_metrics_history_can_be_switched_off_again() {
        for delete in ["delete system metrics enable", "delete system metrics"] {
            let mut s = Session::empty();
            run(&mut s, "set system metrics enable true").unwrap();
            assert!(s.show().contains("metrics {"));
            run(&mut s, delete).unwrap();
            assert!(!s.show().contains("metrics {"), "{delete}");
        }
    }

    #[test]
    fn a_bgp_session_can_outlive_a_short_link_failure() {
        let setting = "fast-external-failover";
        let mut s = Session::empty();
        for command in [
            "set system hostname r1",
            "set protocols router-id 10.0.0.1",
            "set protocols bgp local-as 65001",
        ] {
            run(&mut s, command).unwrap();
        }
        assert!(run(&mut s, "set protocols bgp fast-external-failover maybe").is_err());
        for value in [false, true] {
            let line = format!("{setting} {value}");
            run(&mut s, &format!("set protocols bgp {line}")).unwrap();
            let a = s.commit().unwrap();
            let reloaded = Appliance::from_toml(&a.to_toml().unwrap()).unwrap();
            let shown = render_appliance(&reloaded);
            assert!(shown.contains(&line), "missing {line:?} in:\n{shown}");
        }
        run(&mut s, "delete protocols bgp fast-external-failover").unwrap();
        let shown = render_appliance(&s.commit().unwrap());
        assert!(!shown.contains(setting), "{shown}");
    }

    #[test]
    fn the_babel_limits_survive_a_round_trip() {
        const LIMITS: [&str; 3] = ["max-neighbors", "max-routes", "max-routes-per-neighbor"];
        let mut s = Session::empty();
        for command in [
            "set system hostname r1",
            "set interface eth1 zone lan",
            "set protocols router-id 10.0.0.1",
            "set protocols babel interface eth1",
        ] {
            run(&mut s, command).unwrap();
        }
        for limit in LIMITS {
            for refused in ["0", "-1", "4294967296", "many"] {
                let command = format!("set protocols babel {limit} {refused}");
                assert!(run(&mut s, &command).is_err(), "{command}");
            }
            for proto in ["rip", "ripng"] {
                let command = format!("set protocols {proto} {limit} 10");
                assert!(run(&mut s, &command).is_err(), "{command}");
            }
            for accepted in ["1", "4294967295"] {
                run(&mut s, &format!("set protocols babel {limit} {accepted}")).unwrap();
            }
        }
        let a = s.commit().unwrap();
        let reloaded = Appliance::from_toml(&a.to_toml().unwrap()).unwrap();
        let shown = render_appliance(&reloaded);
        for limit in LIMITS {
            let line = format!("{limit} 4294967295\n");
            assert!(shown.contains(&line), "missing {line:?} in:\n{shown}");
            run(&mut s, &format!("delete protocols babel {limit}")).unwrap();
        }
        let shown = render_appliance(&s.commit().unwrap());
        assert!(!shown.contains("max-"), "{shown}");
        assert!(shown.contains("interface eth1"), "{shown}");
    }

    #[test]
    fn the_newer_ospf_and_babel_settings_survive_a_round_trip() {
        let mut s = Session::empty();
        for command in [
            "set system hostname r1",
            "set interface eth1 zone lan",
            "set interface eth2 zone lan",
            "set protocols router-id 10.0.0.1",
            "set protocols ospf interface eth1",
            "set protocols ospf mtu-ignore true",
            "set protocols ospf secondary-subnets false",
            "set protocols ospf3 interface eth1",
            "set protocols ospf3 mtu-ignore true",
            "set protocols babel interface eth1",
            "set protocols babel interface eth1 rxcost 512",
            "set protocols babel interface eth2 rxcost 96",
        ] {
            run(&mut s, command).unwrap();
        }
        for refused in ["0", "65535", "70000", "fast"] {
            let command = format!("set protocols babel interface eth1 rxcost {refused}");
            assert!(run(&mut s, &command).is_err(), "{command}");
        }
        assert!(run(&mut s, "set protocols rip interface eth1 rxcost 96").is_err());
        assert!(run(&mut s, "set protocols ospf3 secondary-subnets false").is_err());

        let a = s.commit().unwrap();
        assert!(a.protocols.ospf.as_ref().unwrap().mtu_ignore);
        assert!(a.protocols.ospf3.as_ref().unwrap().mtu_ignore);
        let reloaded = Appliance::from_toml(&a.to_toml().unwrap()).unwrap();
        let shown = render_appliance(&reloaded);
        assert_eq!(shown.matches("mtu-ignore true").count(), 2, "{shown}");
        // A block, because the console reads the first word of a line as the
        // setting and the rest as its value.
        let commands = flatten_pairs(&shown);
        for (name, cost) in [("eth1", "512"), ("eth2", "96")] {
            let path = format!("protocols babel interface {name} rxcost");
            assert!(commands.contains(&(path, cost.to_string())), "{commands:?}");
        }
        assert!(shown.contains("secondary-subnets false"), "{shown}");

        // Without its cost, Babel still runs on eth2; then no longer.
        run(&mut s, "delete protocols babel interface eth2 rxcost").unwrap();
        assert!(run(&mut s, "delete protocols babel interface eth2 rxcost").is_err());
        let babel = s.commit().unwrap().protocols.babel.unwrap();
        assert_eq!(babel.interfaces, ["eth1", "eth2"]);
        assert_eq!(babel.interface.len(), 1);
        run(&mut s, "delete protocols babel interface eth2").unwrap();
        run(&mut s, "delete protocols babel interface eth1").unwrap();
        assert!(run(&mut s, "delete protocols babel interface eth1").is_err());
        run(&mut s, "delete protocols ospf mtu-ignore").unwrap();
        run(&mut s, "delete protocols ospf3 mtu-ignore").unwrap();
        run(&mut s, "delete protocols ospf secondary-subnets").unwrap();
        let a = s.commit().unwrap();
        assert!(a.protocols.babel.is_none());
        let ospf = a.protocols.ospf.unwrap();
        assert!(!ospf.mtu_ignore && ospf.secondary_subnets.is_none());
        assert!(!a.protocols.ospf3.unwrap().mtu_ignore);
    }

    #[test]
    fn ripng_rejects_unsupported_extras_via_grammar() {
        let mut s = Session::empty();
        run(&mut s, "set system hostname r1").unwrap();
        // The grammar offers no `bfd` / `vrf` / `network` / `router-id` on ripng.
        assert!(run(&mut s, "set protocols ripng bfd true").is_err());
        assert!(run(&mut s, "set protocols ripng vrf blue").is_err());
        assert!(run(&mut s, "set protocols ripng network 10.0.0.0/8").is_err());
    }

    #[test]
    fn update_public_pem_is_one_replayable_leaf_for_default_and_named_channels() {
        let pem = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n-----END PUBLIC KEY-----\n";
        let mut session = Session::empty();
        for command in [
            "set system hostname key-test",
            "set update url https://updates.example.com/default",
            "set update channel business",
            "set update channel business url https://updates.example.com/business",
        ] {
            run(&mut session, command).unwrap();
        }
        for prefix in [
            "set update public-key ",
            "set update channel business public-key ",
        ] {
            run(
                &mut session,
                &(prefix.to_string() + &pem.replace('\n', " ")),
            )
            .unwrap();
        }
        let shown = session.show_only("update");
        let commands = super::flatten_config(&shown);
        assert_eq!(
            commands
                .iter()
                .filter(|line| line.contains("-----BEGIN PUBLIC KEY-----"))
                .count(),
            2
        );
        assert!(commands.iter().all(|line| !line.contains('\n')));
        let mut replayed = Session::empty();
        run(&mut replayed, "set system hostname key-test").unwrap();
        for command in commands {
            run_cli_tokens(&mut replayed, &command).unwrap();
        }
        for appliance in [session.commit().unwrap(), replayed.commit().unwrap()] {
            let update = appliance.update.unwrap();
            assert_eq!(update.public_key.as_deref(), Some(pem));
            assert_eq!(update.channels[0].public_key.as_deref(), Some(pem));
            assert_eq!(update.channel.as_deref(), Some("business"));
        }
    }

    #[test]
    fn invalid_update_key_set_does_not_replace_or_create_a_pin() {
        let mut session = Session::empty();
        run(
            &mut session,
            "set update public-key file:/etc/sentinel/release.pem",
        )
        .unwrap();
        let before = session.show_only("update");
        for command in [
            "set update public-key -----BEGIN PRIVATE KEY----- secret -----END PRIVATE KEY-----",
            "set update channel new-name public-key -----BEGIN PUBLIC KEY----- junk -----END PUBLIC KEY-----",
        ] {
            assert!(run(&mut session, command).is_err());
            assert_eq!(session.show_only("update"), before);
        }
    }

    #[test]
    fn update_key_file_paths_keep_spaces_quotes_and_backslashes_on_export_and_replay() {
        for key in [
            "file:/etc/sentinel/releases/clé  publique.pem ",
            "file:/etc/sentinel/key with \\\"quotes\\\".pem",
        ] {
            let mut original = Session::empty();
            for command in [
                "set system hostname file-key-test",
                "set update url https://updates.example.com/default",
                "set update channel business url https://updates.example.com/business",
            ] {
                run(&mut original, command).unwrap();
            }
            for prefix in [
                "set update public-key ",
                "set update channel business public-key ",
            ] {
                run_cli_tokens(
                    &mut original,
                    &(prefix.to_string() + &crate::update_key::cli_value(key)),
                )
                .unwrap();
            }
            let mut replayed = Session::empty();
            run(&mut replayed, "set system hostname file-key-test").unwrap();
            for command in flatten_config(&original.show_only("update")) {
                assert!(!command.contains('\n'));
                run_cli_tokens(&mut replayed, &command).unwrap();
            }
            for appliance in [original.commit().unwrap(), replayed.commit().unwrap()] {
                let update = appliance.update.unwrap();
                assert_eq!(update.public_key.as_deref(), Some(key));
                assert_eq!(update.channels[0].public_key.as_deref(), Some(key));
            }
        }
    }

    #[test]
    fn update_channel_builds_shows_commits_and_round_trips() {
        let mut s = Session::empty();
        run(&mut s, "set system hostname box").unwrap();
        run(
            &mut s,
            "set update url https://updates.velstra.example/sentinel",
        )
        .unwrap();
        run(
            &mut s,
            "set update public-key file:/etc/sentinel/release.pem",
        )
        .unwrap();

        // The show block round-trips the channel + its fields.
        let shown = s.show_only("update");
        assert!(shown.contains("update {"), "got:\n{shown}");
        assert!(
            shown.contains("url https://updates.velstra.example/sentinel"),
            "got:\n{shown}"
        );
        assert!(
            shown.contains("public-key file:/etc/sentinel/release.pem"),
            "got:\n{shown}"
        );

        let a = s.commit().expect("valid update channel commits");
        let up = a.update.as_ref().expect("channel present");
        assert_eq!(
            up.url.as_deref(),
            Some("https://updates.velstra.example/sentinel")
        );
        assert_eq!(
            up.public_key.as_deref(),
            Some("file:/etc/sentinel/release.pem")
        );
        // The legacy bare pair resolves as the unnamed default channel — the
        // back-compat promise a fielded box relies on.
        let active = up.active().expect("the bare url is a channel");
        assert_eq!(active.name, None);
        assert_eq!(active.label(), "default");
        assert_eq!(active.url, "https://updates.velstra.example/sentinel");
        assert_eq!(active.subscription_key, None);

        // A fresh session seeded from the committed appliance shows the same.
        let reloaded = Session {
            draft: Draft::from_appliance(&a),
            path: PathBuf::from("/dev/null"),
            dirty: false,
            seen_running: None,
            admission_baseline: super::AdmissionBaseline::Detached,
        }
        .show_only("update");
        assert!(
            reloaded.contains("url https://updates.velstra.example/sentinel"),
            "reload:\n{reloaded}"
        );
        assert!(
            reloaded.contains("public-key file:/etc/sentinel/release.pem"),
            "reload:\n{reloaded}"
        );
    }

    #[test]
    fn update_channel_delete_field_and_whole_block() {
        let mut s = Session::empty();
        run(&mut s, "set system hostname box").unwrap();
        run(&mut s, "set update url https://u.example/ch").unwrap();
        run(&mut s, "set update public-key file:/etc/k.pem").unwrap();

        // Clearing a required field leaves the block dangling — commit then fails
        // fast with the config-layer "required" message rather than dropping it.
        run(&mut s, "delete update public-key").unwrap();
        let err = s.commit().unwrap_err().to_string();
        assert!(err.contains("public-key is required"), "got: {err}");

        // Restoring it commits again.
        run(&mut s, "set update public-key file:/etc/k.pem").unwrap();
        s.commit().expect("valid again after restore");

        // Deleting the whole block removes it entirely (a config with no channel
        // is valid).
        run(&mut s, "delete update").unwrap();
        let a = s.commit().expect("valid with no channel");
        assert!(a.update.is_none());
        assert!(!s.show().contains("update {"));

        // Deleting a field of an absent channel is an error.
        let err = run(&mut s, "delete update url").unwrap_err().to_string();
        assert!(err.contains("no update channel"), "got: {err}");
    }

    #[test]
    fn update_channel_materialize_round_trips() {
        let mut s = Session::empty();
        run(&mut s, "set system hostname box").unwrap();
        run(&mut s, "set update url file:///srv/mirror/sentinel").unwrap();
        run(&mut s, "set update public-key file:/etc/sentinel/k.pem").unwrap();

        let a = s.commit().expect("valid update channel commits");
        // from_appliance ∘ materialize is the identity on the channel.
        let round = Session {
            draft: Draft::from_appliance(&a),
            path: PathBuf::from("/dev/null"),
            dirty: false,
            seen_running: None,
            admission_baseline: super::AdmissionBaseline::Detached,
        };
        let b = round.materialize().expect("re-materialises");
        assert_eq!(
            a.update.as_ref().unwrap().url,
            b.update.as_ref().unwrap().url
        );
        assert_eq!(
            a.update.as_ref().unwrap().public_key,
            b.update.as_ref().unwrap().public_key
        );
    }

    /// `show configuration` withholds the subscription key; the replayable
    /// form still carries it.
    ///
    /// Both halves matter and they pull in opposite directions. An operator's
    /// view lands in tickets and scrollback, so it must not carry a vendor
    /// entitlement. A restore that produced an appliance with no subscription
    /// would be a silent downgrade — so `show configuration commands`, the form
    /// meant to be copied, keeps the real value.
    #[test]
    fn the_reading_view_withholds_the_subscription_key_and_the_replay_view_keeps_it() {
        let mut s = Session::empty();
        run(&mut s, "set system hostname box").unwrap();
        run(
            &mut s,
            "set update channel ent url https://updates.example/ent",
        )
        .unwrap();
        run(&mut s, "set update channel ent public-key file:/etc/e.pem").unwrap();
        run(
            &mut s,
            "set update channel ent subscription-key velstra-ent-11aa22bb",
        )
        .unwrap();
        let a = s.commit().expect("commits");

        let reading = render_appliance_for_reading(&a);
        assert!(
            !reading.contains("velstra-ent-11aa22bb"),
            "the key is in the view an operator reads:\n{reading}"
        );
        // Still shown as a field: "a key is configured" and "no key is
        // configured" are different facts about an appliance.
        assert!(
            reading.contains(&format!("subscription-key {KEY_NOT_SHOWN}")),
            "the reading view does not say a key is configured at all:\n{reading}"
        );

        let replayable = render_appliance(&a);
        assert!(
            replayable.contains("subscription-key velstra-ent-11aa22bb"),
            "the replayable form lost the key, so a restore would silently \
             produce an appliance with no subscription:\n{replayable}"
        );
        assert!(
            flatten_config(&replayable)
                .iter()
                .any(|l| l == "set update channel ent subscription-key velstra-ent-11aa22bb"),
            "the commands form lost the key"
        );
    }

    /// Replaying the reading view stops on the key rather than installing the
    /// marker as the entitlement.
    ///
    /// This is the PPPoE-password lesson applied: a mask the CLI accepts is not
    /// a redaction but a value, and the last one set every subscriber's
    /// password to four asterisks in silence. This marker cannot be set.
    #[test]
    fn the_marker_is_refused_rather_than_installed_as_a_key() {
        let mut s = Session::empty();
        run(&mut s, "set system hostname box").unwrap();
        run(
            &mut s,
            "set update channel ent url https://updates.example/ent",
        )
        .unwrap();
        run(&mut s, "set update channel ent public-key file:/etc/e.pem").unwrap();
        let e = run(
            &mut s,
            &format!("set update channel ent subscription-key {KEY_NOT_SHOWN}"),
        )
        .expect_err("the marker was accepted as a key");
        let said = e.to_string();
        assert!(
            said.contains("show configuration commands"),
            "the refusal does not say where the real key can be found: {said}"
        );

        // And nothing was stored: a refused command leaves no half-set field.
        let a = s.commit().expect("commits");
        let key = a
            .update
            .as_ref()
            .and_then(|u| u.channels.iter().find(|c| c.name == "ent"))
            .and_then(|c| c.subscription_key.clone());
        assert_eq!(key, None, "the refused marker was stored anyway");
    }

    /// Named channels: build two, select one, commit, and prove the selection
    /// resolves to that channel's OWN url/key/entitlement — per-channel trust
    /// is the design, and this is where it either holds or does not.
    #[test]
    fn named_update_channels_build_select_commit_and_round_trip() {
        let mut s = Session::empty();
        run(&mut s, "set system hostname box").unwrap();
        run(
            &mut s,
            "set update channel community url https://updates.velstra.example/community",
        )
        .unwrap();
        run(
            &mut s,
            "set update channel community public-key file:/etc/sentinel/community.pem",
        )
        .unwrap();
        run(
            &mut s,
            "set update channel enterprise url https://updates.velstra.example/enterprise",
        )
        .unwrap();
        run(
            &mut s,
            "set update channel enterprise public-key file:/etc/sentinel/enterprise.pem",
        )
        .unwrap();
        run(
            &mut s,
            "set update channel enterprise subscription-key velstra-ent-11aa22bb",
        )
        .unwrap();
        // Bare `set update channel <name>` selects the active channel.
        run(&mut s, "set update channel enterprise").unwrap();

        // Shown as blocks per channel + one selection line.
        let shown = s.show_only("update");
        assert!(shown.contains("channel enterprise {"), "got:\n{shown}");
        assert!(shown.contains("channel community {"), "got:\n{shown}");
        assert!(shown.contains("    channel enterprise\n"), "got:\n{shown}");

        let a = s
            .commit()
            .expect("two complete channels + a selection commit");
        let up = a.update.as_ref().unwrap();
        assert_eq!(up.channel.as_deref(), Some("enterprise"));
        assert_eq!(up.channels.len(), 2);

        let active = up.active().expect("the selection resolves");
        assert_eq!(active.name.as_deref(), Some("enterprise"));
        assert_eq!(active.url, "https://updates.velstra.example/enterprise");
        assert_eq!(active.public_key, "file:/etc/sentinel/enterprise.pem");
        assert_eq!(
            active.subscription_key.as_deref(),
            Some("velstra-ent-11aa22bb")
        );

        // from_appliance ∘ materialize is the identity on the channels too.
        let round = Session {
            draft: Draft::from_appliance(&a),
            path: PathBuf::from("/dev/null"),
            dirty: false,
            seen_running: None,
            admission_baseline: super::AdmissionBaseline::Detached,
        };
        let b = round.materialize().expect("re-materialises");
        let bu = b.update.as_ref().unwrap();
        assert_eq!(bu.channel.as_deref(), Some("enterprise"));
        assert_eq!(bu.channels.len(), 2);
        assert_eq!(
            bu.channels[1].subscription_key.as_deref(),
            Some("velstra-ent-11aa22bb")
        );
    }

    /// The validations that keep a channel honest at commit time: no URL, a
    /// dangling selection, a plain-http URL, a duplicate name — each refused
    /// with the fix in the sentence.
    #[test]
    fn named_update_channel_validation_refuses_the_broken_shapes() {
        // A channel without a URL.
        let mut s = Session::empty();
        run(&mut s, "set system hostname box").unwrap();
        run(
            &mut s,
            "set update channel ent public-key file:/etc/sentinel/e.pem",
        )
        .unwrap();
        let err = s.commit().unwrap_err().to_string();
        assert!(err.contains("url is required"), "got: {err}");

        // A selection that names no defined channel. (Only the selection is
        // set — the entry it auto-created is deleted again.)
        let mut s = Session::empty();
        run(&mut s, "set system hostname box").unwrap();
        run(&mut s, "set update channel ghost").unwrap();
        run(&mut s, "delete update channel ghost").unwrap();
        let err = s.commit().unwrap_err().to_string();
        assert!(err.contains("selected but not defined"), "got: {err}");

        // A non-HTTPS channel URL (file:// stays allowed for air-gapped use).
        let mut s = Session::empty();
        run(&mut s, "set system hostname box").unwrap();
        run(
            &mut s,
            "set update channel ent url http://updates.example/e",
        )
        .unwrap();
        run(
            &mut s,
            "set update channel ent public-key file:/etc/sentinel/e.pem",
        )
        .unwrap();
        let err = s.commit().unwrap_err().to_string();
        assert!(err.contains("https:// or file://"), "got: {err}");

        // A channel named like a field could never be addressed again.
        let mut s = Session::empty();
        let err = run(&mut s, "set update channel url")
            .unwrap_err()
            .to_string();
        assert!(err.contains("field name"), "got: {err}");
    }

    /// Deleting: a field, a channel, the selection — each arm on its own, and
    /// deleting the ACTIVE channel leaves the dangling selection for commit to
    /// refuse rather than silently re-pointing updates.
    #[test]
    fn named_update_channel_delete_arms() {
        let mut s = Session::empty();
        run(&mut s, "set system hostname box").unwrap();
        run(&mut s, "set update channel ent url https://u.example/e").unwrap();
        run(&mut s, "set update channel ent public-key file:/etc/e.pem").unwrap();
        run(&mut s, "set update channel ent subscription-key k-1234abcd").unwrap();
        run(&mut s, "set update channel ent").unwrap();
        s.commit().expect("a complete selected channel commits");

        // Clearing the entitlement alone: the channel stays, now unauthenticated.
        run(&mut s, "delete update channel ent subscription-key").unwrap();
        let a = s.commit().expect("a channel without a key is fine");
        assert_eq!(
            a.update.as_ref().unwrap().channels[0].subscription_key,
            None
        );

        // Clearing the selection: channels stay defined, none is active.
        run(&mut s, "delete update channel").unwrap();
        let a = s
            .commit()
            .expect("defined-but-unselected is a valid config");
        assert_eq!(a.update.as_ref().unwrap().channel, None);
        let err = a.update.as_ref().unwrap().active().unwrap_err().to_string();
        assert!(err.contains("no channel selected"), "got: {err}");

        // Deleting the active channel leaves the selection dangling — commit
        // says so instead of guessing a replacement.
        run(&mut s, "set update channel ent").unwrap();
        run(&mut s, "delete update channel ent").unwrap();
        let err = s.commit().unwrap_err().to_string();
        assert!(err.contains("selected but not defined"), "got: {err}");

        // Clearing the dangling selection makes the config valid again…
        run(&mut s, "delete update channel").unwrap();
        s.commit().expect("no channels, no selection — valid");

        // …and unknown names / an unset selection are refusals, not no-ops.
        let err = run(&mut s, "delete update channel ghost")
            .unwrap_err()
            .to_string();
        assert!(err.contains("no update channel"), "got: {err}");
        let err = run(&mut s, "delete update channel")
            .unwrap_err()
            .to_string();
        assert!(err.contains("no update channel selected"), "got: {err}");
    }
}
