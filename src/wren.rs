//! Compile the appliance's `[protocols]` config into the TOML the Wren routing
//! daemon loads (`/run/sentinel/wren.toml`).
//!
//! The appliance config ([`crate::config::Protocols`]) is already shaped after
//! Wren's schema, so this is a thin translation: it adds Wren's per-protocol
//! `enabled = true` flag and resolves the BGP router-id fallback to the global
//! `[protocols] router-id`. Serialized field order keeps the top-level scalar
//! (`router-id`) before the `[[static]]` / `[bgp]` tables, as TOML requires.

use crate::config::{Appliance, StaticRoute};
use serde::Serialize;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

/// The Wren daemon's top-level config, serialized to `/run/sentinel/wren.toml`.
#[derive(Debug, Serialize)]
pub struct WrenConfig {
    #[serde(rename = "router-id", skip_serializing_if = "Option::is_none")]
    router_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ha: Option<crate::ha::RoutingHa>,
    #[serde(rename = "static", skip_serializing_if = "Vec::is_empty")]
    statics: Vec<WrenStatic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ospf: Option<WrenOspf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ospf3: Option<WrenOspf3>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rip: Option<WrenRip>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ripng: Option<WrenRip>,
    #[serde(skip_serializing_if = "Option::is_none")]
    babel: Option<WrenRip>,
    #[serde(skip_serializing_if = "Option::is_none")]
    isis: Option<WrenIsis>,
    #[serde(skip_serializing_if = "Option::is_none")]
    spb: Option<WrenSpb>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bgp: Option<WrenBgp>,
    #[serde(rename = "vrrp", skip_serializing_if = "Vec::is_empty")]
    vrrp: Vec<WrenVrrp>,
    #[serde(rename = "vrf", skip_serializing_if = "Vec::is_empty")]
    vrfs: Vec<WrenVrf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bfd: Option<WrenBfd>,
    #[serde(skip_serializing_if = "Option::is_none")]
    multicast: Option<WrenMulticast>,
    #[serde(rename = "filter", skip_serializing_if = "Vec::is_empty")]
    filters: Vec<WrenFilter>,
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    import: std::collections::BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    export: Option<WrenExport>,
}

#[derive(Debug, Serialize)]
struct WrenStatic {
    prefix: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    via: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dev: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    metric: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vrf: Option<String>,
    /// A route that discards what it matches. Wren installs it as the kernel's
    /// own blackhole type — a route with no next-hop is exactly that.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    blackhole: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    distance: Option<u32>,
}

#[derive(Debug, Serialize)]
struct WrenBgp {
    enabled: bool,
    #[serde(rename = "local-as")]
    local_as: u32,
    #[serde(rename = "router-id", skip_serializing_if = "Option::is_none")]
    router_id: Option<String>,
    #[serde(rename = "hold-time", skip_serializing_if = "Option::is_none")]
    hold_time: Option<u16>,
    #[serde(rename = "cluster-id", skip_serializing_if = "Option::is_none")]
    cluster_id: Option<String>,
    #[serde(rename = "confederation-id", skip_serializing_if = "Option::is_none")]
    confederation_id: Option<u32>,
    #[serde(
        rename = "confederation-members",
        skip_serializing_if = "Vec::is_empty"
    )]
    confederation_members: Vec<u32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    community: Vec<String>,
    #[serde(rename = "large-community", skip_serializing_if = "Vec::is_empty")]
    large_community: Vec<String>,
    #[serde(rename = "ext-community", skip_serializing_if = "Vec::is_empty")]
    ext_community: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    network: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    redistribute: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    multipath: Option<usize>,
    #[serde(
        rename = "rpki-reject-invalid",
        skip_serializing_if = "std::ops::Not::not"
    )]
    rpki_reject_invalid: bool,
    // Always written, both ways. Wren's own default for a missing key is `true`
    // (RFC 8212 default-deny), Sentinel's is `false` (permit-all unless the operator
    // says otherwise), so leaving the key out when it is false would silently hand
    // the decision to Wren and no eBGP route would be exchanged.
    #[serde(rename = "ebgp-require-policy")]
    ebgp_require_policy: bool,
    #[serde(
        rename = "fast-external-failover",
        skip_serializing_if = "Option::is_none"
    )]
    fast_external_failover: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vrf: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rtr: Option<WrenRtr>,
    // A plain sub-table: after the scalars of `[bgp]`, before the arrays of
    // tables below, because the serializer will not write a table after an array
    // of them.
    #[serde(skip_serializing_if = "Option::is_none")]
    evpn: Option<WrenEvpn>,
    #[serde(rename = "aggregate", skip_serializing_if = "Vec::is_empty")]
    aggregate: Vec<WrenAggregate>,
    #[serde(rename = "roa", skip_serializing_if = "Vec::is_empty")]
    roa: Vec<WrenRoa>,
    #[serde(rename = "neighbor", skip_serializing_if = "Vec::is_empty")]
    neighbors: Vec<WrenNeighbor>,
}

#[derive(Debug, Serialize)]
struct WrenRtr {
    server: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh: Option<u32>,
}

#[derive(Debug, Serialize)]
struct WrenAggregate {
    prefix: String,
    #[serde(rename = "summary-only", skip_serializing_if = "std::ops::Not::not")]
    summary_only: bool,
}

#[derive(Debug, Serialize)]
struct WrenRoa {
    prefix: String,
    #[serde(rename = "max-length", skip_serializing_if = "Option::is_none")]
    max_length: Option<u8>,
    #[serde(rename = "origin-as")]
    origin_as: u32,
}

#[derive(Debug, Serialize)]
struct WrenNeighbor {
    address: String,
    #[serde(rename = "remote-as")]
    remote_as: u32,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    passive: bool,
    #[serde(
        rename = "route-reflector-client",
        skip_serializing_if = "std::ops::Not::not"
    )]
    route_reflector_client: bool,
    #[serde(rename = "ttl-security", skip_serializing_if = "Option::is_none")]
    ttl_security: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<String>,
    #[serde(rename = "ao-key", skip_serializing_if = "Option::is_none")]
    ao_key: Option<String>,
    #[serde(rename = "ao-key-id", skip_serializing_if = "Option::is_none")]
    ao_key_id: Option<u8>,
    #[serde(rename = "max-prefix", skip_serializing_if = "Option::is_none")]
    max_prefix: Option<u32>,
    #[serde(
        rename = "default-originate",
        skip_serializing_if = "std::ops::Not::not"
    )]
    default_originate: bool,
    #[serde(rename = "add-path", skip_serializing_if = "std::ops::Not::not")]
    add_path: bool,
    #[serde(
        rename = "extended-nexthop",
        skip_serializing_if = "std::ops::Not::not"
    )]
    extended_nexthop: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    evpn: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    flowspec: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    srpolicy: bool,
    #[serde(rename = "link-state", skip_serializing_if = "std::ops::Not::not")]
    link_state: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    import: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    export: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    role: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    bfd: bool,
    #[serde(rename = "bfd-auth-type", skip_serializing_if = "Option::is_none")]
    bfd_auth_type: Option<String>,
    #[serde(rename = "bfd-auth-key-id", skip_serializing_if = "Option::is_none")]
    bfd_auth_key_id: Option<u8>,
    #[serde(rename = "bfd-auth-key", skip_serializing_if = "Option::is_none")]
    bfd_auth_key: Option<String>,
    #[serde(rename = "bfd-multihop", skip_serializing_if = "Option::is_none")]
    bfd_multihop: Option<bool>,
    #[serde(rename = "bfd-min-ttl", skip_serializing_if = "Option::is_none")]
    bfd_min_ttl: Option<u8>,
    #[serde(rename = "local-as", skip_serializing_if = "Option::is_none")]
    local_as: Option<u32>,
    #[serde(rename = "update-source", skip_serializing_if = "Option::is_none")]
    update_source: Option<String>,
    #[serde(rename = "ebgp-multihop", skip_serializing_if = "Option::is_none")]
    ebgp_multihop: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    shutdown: bool,
    #[serde(rename = "hold-time", skip_serializing_if = "Option::is_none")]
    hold_time: Option<u16>,
}

#[derive(Debug, Serialize)]
struct WrenFilter {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    default: Option<String>,
    #[serde(rename = "rule", skip_serializing_if = "Vec::is_empty")]
    rules: Vec<WrenFilterRule>,
}

#[derive(Debug, Serialize)]
struct WrenFilterRule {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    prefix: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    protocol: Option<String>,
    #[serde(rename = "metric-le", skip_serializing_if = "Option::is_none")]
    metric_le: Option<u32>,
    #[serde(rename = "metric-ge", skip_serializing_if = "Option::is_none")]
    metric_ge: Option<u32>,
    #[serde(rename = "set-metric", skip_serializing_if = "Option::is_none")]
    set_metric: Option<u32>,
    #[serde(rename = "add-metric", skip_serializing_if = "Option::is_none")]
    add_metric: Option<i64>,
    #[serde(rename = "set-preference", skip_serializing_if = "Option::is_none")]
    set_preference: Option<u32>,
    #[serde(rename = "set-next-hop", skip_serializing_if = "Option::is_none")]
    set_next_hop: Option<String>,
    #[serde(rename = "set-community", skip_serializing_if = "Option::is_none")]
    set_community: Option<Vec<String>>,
    #[serde(rename = "add-community", skip_serializing_if = "Vec::is_empty")]
    add_community: Vec<String>,
    #[serde(
        rename = "set-large-community",
        skip_serializing_if = "Option::is_none"
    )]
    set_large_community: Option<Vec<String>>,
    #[serde(rename = "add-large-community", skip_serializing_if = "Vec::is_empty")]
    add_large_community: Vec<String>,
    #[serde(rename = "set-ext-community", skip_serializing_if = "Option::is_none")]
    set_ext_community: Option<Vec<String>>,
    #[serde(rename = "add-ext-community", skip_serializing_if = "Vec::is_empty")]
    add_ext_community: Vec<String>,
    action: String,
}

#[derive(Debug, Serialize)]
struct WrenOspf {
    enabled: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    interfaces: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    area: Option<String>,
    #[serde(rename = "router-priority", skip_serializing_if = "Option::is_none")]
    router_priority: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cost: Option<u16>,
    #[serde(rename = "network-type", skip_serializing_if = "Option::is_none")]
    network_type: Option<String>,
    #[serde(rename = "passive-interfaces", skip_serializing_if = "Vec::is_empty")]
    passive_interfaces: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    redistribute: Vec<String>,
    #[serde(
        rename = "redistribute-metric",
        skip_serializing_if = "Option::is_none"
    )]
    redistribute_metric: Option<u32>,
    #[serde(rename = "stub-areas", skip_serializing_if = "Vec::is_empty")]
    stub_areas: Vec<String>,
    #[serde(rename = "stub-default-cost", skip_serializing_if = "Option::is_none")]
    stub_default_cost: Option<u32>,
    #[serde(rename = "nssa-areas", skip_serializing_if = "Vec::is_empty")]
    nssa_areas: Vec<String>,
    #[serde(rename = "totally-stubby-areas", skip_serializing_if = "Vec::is_empty")]
    totally_stubby_areas: Vec<String>,
    #[serde(rename = "totally-nssa-areas", skip_serializing_if = "Vec::is_empty")]
    totally_nssa_areas: Vec<String>,
    #[serde(rename = "nssa-default-areas", skip_serializing_if = "Vec::is_empty")]
    nssa_default_areas: Vec<String>,
    #[serde(rename = "auth-type", skip_serializing_if = "Option::is_none")]
    auth_type: Option<String>,
    #[serde(rename = "auth-key", skip_serializing_if = "Option::is_none")]
    auth_key: Option<String>,
    #[serde(rename = "auth-key-id", skip_serializing_if = "Option::is_none")]
    auth_key_id: Option<u8>,
    #[serde(
        rename = "auth-replay-protection",
        skip_serializing_if = "Option::is_none"
    )]
    auth_replay_protection: Option<bool>,
    #[serde(rename = "hello-interval", skip_serializing_if = "Option::is_none")]
    hello_interval: Option<u16>,
    #[serde(rename = "dead-interval", skip_serializing_if = "Option::is_none")]
    dead_interval: Option<u32>,
    #[serde(
        rename = "graceful-restart",
        skip_serializing_if = "std::ops::Not::not"
    )]
    graceful_restart: bool,
    #[serde(
        rename = "graceful-restart-period",
        skip_serializing_if = "Option::is_none"
    )]
    graceful_restart_period: Option<u32>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    bfd: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    vrf: Option<String>,
    // Array-of-tables — must serialize after every scalar field of `[ospf]`.
    #[serde(rename = "secondary-subnets", skip_serializing_if = "Option::is_none")]
    secondary_subnets: Option<bool>,
    #[serde(rename = "mtu-ignore", skip_serializing_if = "std::ops::Not::not")]
    mtu_ignore: bool,
    #[serde(rename = "interface", skip_serializing_if = "Vec::is_empty")]
    interface: Vec<WrenOspfInterface>,
}

#[derive(Debug, Serialize)]
struct WrenOspfInterface {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    area: Option<String>,
}

#[derive(Debug, Serialize)]
struct WrenOspf3 {
    enabled: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    interfaces: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    area: Option<String>,
    #[serde(rename = "router-priority", skip_serializing_if = "Option::is_none")]
    router_priority: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cost: Option<u16>,
    #[serde(rename = "network-type", skip_serializing_if = "Option::is_none")]
    network_type: Option<String>,
    #[serde(rename = "instance-id", skip_serializing_if = "Option::is_none")]
    instance_id: Option<u8>,
    /// OSPFv3 only redistributes static externals (a bool in wren's schema).
    #[serde(
        rename = "redistribute-static",
        skip_serializing_if = "std::ops::Not::not"
    )]
    redistribute_static: bool,
    /// Appliance `[protocols.ospf3] redistribute` sources that wren's OSPFv3 has
    /// no field for. Wren's `Ospf3` (deny_unknown_fields) exposes ONLY
    /// `redistribute-static` — there is no `redistribute` array like OSPFv2 has —
    /// so `"static"` is the sole representable source. Any other source is
    /// captured here at compile time and rejected by [`WrenConfig::to_toml`],
    /// rather than silently dropped. Never serialized (wren would reject the key).
    #[serde(skip)]
    redistribute_unsupported: Vec<String>,
    #[serde(
        rename = "redistribute-metric",
        skip_serializing_if = "Option::is_none"
    )]
    redistribute_metric: Option<u32>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    bfd: bool,
    // Array-of-tables — must serialize after every scalar field of `[ospf3]`.
    #[serde(rename = "mtu-ignore", skip_serializing_if = "std::ops::Not::not")]
    mtu_ignore: bool,
    #[serde(rename = "interface", skip_serializing_if = "Vec::is_empty")]
    interface: Vec<WrenOspfInterface>,
}

#[derive(Debug, Serialize)]
struct WrenRip {
    enabled: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    interfaces: Vec<String>,
    /// Babel only (RIP/RIPng ignore these — populated only for the babel table).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    network: Vec<String>,
    #[serde(rename = "router-id", skip_serializing_if = "Option::is_none")]
    router_id: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    redistribute: Vec<String>,
    #[serde(
        rename = "redistribute-metric",
        skip_serializing_if = "Option::is_none"
    )]
    redistribute_metric: Option<u32>,
    /// RIP and Babel only (RIPng's schema has no `bfd`/`vrf`).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    bfd: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    vrf: Option<String>,
    /// Babel only, as are the interfaces below.
    #[serde(rename = "max-neighbors", skip_serializing_if = "Option::is_none")]
    max_neighbors: Option<u32>,
    #[serde(rename = "max-routes", skip_serializing_if = "Option::is_none")]
    max_routes: Option<u32>,
    #[serde(
        rename = "max-routes-per-neighbor",
        skip_serializing_if = "Option::is_none"
    )]
    max_routes_per_neighbor: Option<u32>,
    #[serde(rename = "interface", skip_serializing_if = "Vec::is_empty")]
    interface: Vec<crate::config::BabelInterface>,
}

#[derive(Debug, Serialize)]
struct WrenIsis {
    enabled: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    interfaces: Vec<String>,
    #[serde(rename = "system-id", skip_serializing_if = "Option::is_none")]
    system_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    area: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    level: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    priority: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    metric: Option<u32>,
    #[serde(rename = "hello-interval", skip_serializing_if = "Option::is_none")]
    hello_interval: Option<u64>,
    #[serde(rename = "network-type", skip_serializing_if = "Option::is_none")]
    network_type: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    redistribute: Vec<String>,
    #[serde(
        rename = "redistribute-metric",
        skip_serializing_if = "Option::is_none"
    )]
    redistribute_metric: Option<u32>,
    #[serde(
        rename = "l2-to-l1-leaking",
        skip_serializing_if = "std::ops::Not::not"
    )]
    l2_to_l1_leaking: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    bfd: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    vrf: Option<String>,
    #[serde(rename = "auth-type", skip_serializing_if = "Option::is_none")]
    auth_type: Option<String>,
    #[serde(rename = "auth-key", skip_serializing_if = "Option::is_none")]
    auth_key: Option<String>,
    #[serde(rename = "auth-key-id", skip_serializing_if = "Option::is_none")]
    auth_key_id: Option<u16>,
}

/// `[spb]` — Shortest Path Bridging, the daemon's own IS-IS instance on the
/// bridge's network-to-network ports. The appliance's `[protocols.spb]` has
/// the same keys; what is added here is `enabled` and the System ID resolved
/// from the first port when it is not written ([`crate::spb::system_id`]).
#[derive(Debug, Serialize)]
struct WrenSpb {
    enabled: bool,
    /// `None` only when nothing names one; [`WrenConfig::to_toml`] refuses
    /// that rather than hand the daemon a table it rejects.
    #[serde(rename = "system-id", skip_serializing_if = "Option::is_none")]
    system_id: Option<String>,
    #[serde(rename = "bridge-priority", skip_serializing_if = "Option::is_none")]
    bridge_priority: Option<u16>,
    #[serde(rename = "sp-source-id", skip_serializing_if = "Option::is_none")]
    sp_source_id: Option<crate::config::AutoOr<u32>>,
    #[serde(rename = "mt-id", skip_serializing_if = "Option::is_none")]
    mt_id: Option<u16>,
    #[serde(rename = "mcid-name", skip_serializing_if = "Option::is_none")]
    mcid_name: Option<String>,
    #[serde(rename = "mcid-revision", skip_serializing_if = "Option::is_none")]
    mcid_revision: Option<u16>,
    #[serde(rename = "spvid-pool", skip_serializing_if = "Option::is_none")]
    spvid_pool: Option<String>,
    #[serde(rename = "mcid-check", skip_serializing_if = "Option::is_none")]
    mcid_check: Option<String>,
    #[serde(rename = "digest-convention", skip_serializing_if = "Option::is_none")]
    digest_convention: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    area: Option<String>,
    #[serde(rename = "hello-interval", skip_serializing_if = "Option::is_none")]
    hello_interval: Option<u16>,
    #[serde(rename = "hello-multiplier", skip_serializing_if = "Option::is_none")]
    hello_multiplier: Option<u16>,
    #[serde(rename = "max-lsps", skip_serializing_if = "Option::is_none")]
    max_lsps: Option<u32>,
    #[serde(rename = "auth-type", skip_serializing_if = "Option::is_none")]
    auth_type: Option<String>,
    #[serde(rename = "auth-key", skip_serializing_if = "Option::is_none")]
    auth_key: Option<String>,
    #[serde(rename = "auth-key-id", skip_serializing_if = "Option::is_none")]
    auth_key_id: Option<u16>,
    #[serde(rename = "interface", skip_serializing_if = "Vec::is_empty")]
    interfaces: Vec<WrenSpbInterface>,
    #[serde(rename = "bvid", skip_serializing_if = "Vec::is_empty")]
    bvids: Vec<WrenSpbBvid>,
    #[serde(rename = "service", skip_serializing_if = "Vec::is_empty")]
    services: Vec<WrenSpbService>,
    #[serde(rename = "spbv-mac", skip_serializing_if = "Vec::is_empty")]
    spbv_macs: Vec<WrenSpbvMac>,
}

#[derive(Debug, Serialize)]
struct WrenSpbInterface {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    metric: Option<u32>,
    #[serde(rename = "port-id", skip_serializing_if = "Option::is_none")]
    port_id: Option<u16>,
}

#[derive(Debug, Serialize)]
struct WrenSpbBvid {
    vid: u16,
    /// Validated to `spbm` or `spbv` before anything is rendered.
    #[serde(skip_serializing_if = "Option::is_none")]
    mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ect: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    spvid: Option<crate::config::AutoOr<u16>>,
}

#[derive(Debug, Serialize)]
struct WrenSpbService {
    isid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    bvid: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    transmit: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    receive: Option<bool>,
}

#[derive(Debug, Serialize)]
struct WrenSpbvMac {
    #[serde(skip_serializing_if = "Option::is_none")]
    vid: Option<u16>,
    mac: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    transmit: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    receive: Option<bool>,
}

#[derive(Debug, Serialize)]
struct WrenVrrp {
    interface: String,
    vrid: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    priority: Option<u8>,
    #[serde(rename = "advert-interval", skip_serializing_if = "Option::is_none")]
    advert_interval: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    preempt: Option<bool>,
    #[serde(rename = "prefix-length", skip_serializing_if = "Option::is_none")]
    prefix_length: Option<u8>,
    #[serde(rename = "track-interface", skip_serializing_if = "Vec::is_empty")]
    track_interfaces: Vec<String>,
    #[serde(rename = "priority-decrement", skip_serializing_if = "Option::is_none")]
    priority_decrement: Option<u8>,
    #[serde(rename = "virtual-address", skip_serializing_if = "Vec::is_empty")]
    virtual_address: Vec<String>,
    #[serde(rename = "address-interface", skip_serializing_if = "Option::is_none")]
    address_interface: Option<String>,
}

#[derive(Debug, Serialize)]
struct WrenBfd {
    #[serde(rename = "min-tx", skip_serializing_if = "Option::is_none")]
    min_tx: Option<u32>,
    #[serde(rename = "min-rx", skip_serializing_if = "Option::is_none")]
    min_rx: Option<u32>,
    #[serde(rename = "detect-mult", skip_serializing_if = "Option::is_none")]
    detect_mult: Option<u8>,
    #[serde(rename = "auth-type", skip_serializing_if = "Option::is_none")]
    auth_type: Option<String>,
    #[serde(rename = "auth-key-id", skip_serializing_if = "Option::is_none")]
    auth_key_id: Option<u8>,
    #[serde(rename = "auth-key", skip_serializing_if = "Option::is_none")]
    auth_key: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    echo: bool,
    #[serde(rename = "echo-interval", skip_serializing_if = "Option::is_none")]
    echo_interval: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    multihop: Option<crate::config::BfdMultihop>,
}

/// `[bgp.evpn]` — what the routing daemon needs to carry the overlay's control
/// plane: this box's VTEP identity, the layer-2 instances it takes part in, and
/// the layer-3 tenants it routes between.
#[derive(Debug, Serialize)]
struct WrenEvpn {
    #[serde(rename = "vtep-ip")]
    vtep_ip: String,
    #[serde(rename = "srv6-locator", skip_serializing_if = "Option::is_none")]
    srv6_locator: Option<String>,
    // Arrays of tables serialize last, after every scalar of `[bgp.evpn]`.
    #[serde(rename = "instance", skip_serializing_if = "Vec::is_empty")]
    instances: Vec<WrenEvpnInstance>,
    #[serde(rename = "ip-vrf", skip_serializing_if = "Vec::is_empty")]
    ip_vrfs: Vec<WrenEvpnIpVrf>,
}

#[derive(Debug, Serialize)]
struct WrenEvpnInstance {
    evi: u16,
    vni: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    rd: Option<String>,
    #[serde(rename = "rt-import", skip_serializing_if = "Vec::is_empty")]
    rt_import: Vec<String>,
    #[serde(rename = "rt-export", skip_serializing_if = "Vec::is_empty")]
    rt_export: Vec<String>,
    #[serde(rename = "advertise-mac", skip_serializing_if = "Vec::is_empty")]
    advertise_mac: Vec<String>,
}

#[derive(Debug, Serialize)]
struct WrenEvpnIpVrf {
    name: String,
    #[serde(rename = "l3-vni")]
    l3_vni: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    rd: Option<String>,
    #[serde(rename = "rt-import", skip_serializing_if = "Vec::is_empty")]
    rt_import: Vec<String>,
    #[serde(rename = "rt-export", skip_serializing_if = "Vec::is_empty")]
    rt_export: Vec<String>,
    #[serde(rename = "advertise-prefix", skip_serializing_if = "Vec::is_empty")]
    advertise_prefix: Vec<String>,
    #[serde(rename = "router-mac", skip_serializing_if = "Option::is_none")]
    router_mac: Option<String>,
}

#[derive(Debug, Serialize)]
struct WrenMulticast {
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    igmp: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mld: Option<bool>,
    #[serde(rename = "igmp-version", skip_serializing_if = "Option::is_none")]
    igmp_version: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    robustness: Option<u8>,
    #[serde(rename = "query-interval", skip_serializing_if = "Option::is_none")]
    query_interval: Option<u32>,
    #[serde(
        rename = "query-response-interval",
        skip_serializing_if = "Option::is_none"
    )]
    query_response_interval: Option<u32>,
    // A plain sub-table: after the scalars, before the array-of-tables below —
    // once `[[multicast.interface]]` has been emitted, a `[multicast.pim]` that
    // followed would still parse, but the serializer will not write a table
    // after an array of them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pim: Option<WrenPim>,
    // Array-of-tables — must serialize after every scalar field of `[multicast]`.
    #[serde(rename = "interface", skip_serializing_if = "Vec::is_empty")]
    interfaces: Vec<WrenMulticastInterface>,
}

/// `[multicast.pim]` — PIM-SM with a static rendezvous point.
#[derive(Debug, Serialize)]
struct WrenPim {
    enabled: bool,
    #[serde(rename = "rp-address", skip_serializing_if = "Option::is_none")]
    rp_address: Option<String>,
    #[serde(rename = "hello-interval", skip_serializing_if = "Option::is_none")]
    hello_interval: Option<u16>,
    #[serde(rename = "spt-threshold", skip_serializing_if = "Option::is_none")]
    spt_threshold: Option<u32>,
    #[serde(rename = "interface", skip_serializing_if = "Vec::is_empty")]
    interfaces: Vec<String>,
}

#[derive(Debug, Serialize)]
struct WrenMulticastInterface {
    name: String,
    role: String,
    #[serde(rename = "igmp-version", skip_serializing_if = "Option::is_none")]
    igmp_version: Option<u8>,
}

#[derive(Debug, Serialize)]
struct WrenVrf {
    name: String,
    table: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    rd: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    interfaces: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    import: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    export: Option<String>,
}

#[derive(Debug, Serialize)]
struct WrenExport {
    #[serde(skip_serializing_if = "Option::is_none")]
    kernel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bgp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ospf: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ripng: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    babel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    isis: Option<String>,
}

impl WrenConfig {
    /// Render as the TOML the Wren daemon loads with `--config`.
    pub fn to_toml(&self) -> anyhow::Result<String> {
        use anyhow::Context;
        // OSPFv3 externals are static-only in wren (its `Ospf3` has just
        // `redistribute-static`, no `redistribute` array). A source we could not
        // map to a wren field must fail loudly here — never silently vanish.
        if let Some(o) = &self.ospf3
            && !o.redistribute_unsupported.is_empty()
        {
            anyhow::bail!(
                "wren OSPFv3 can only redistribute static routes (supported set: [\"static\"]); \
                     `[protocols.ospf3] redistribute` names {:?}, which have no OSPFv3 field in the \
                     wren daemon — drop them (OSPFv3 externals are static-only) or redistribute those \
                     sources via OSPFv2/another protocol",
                o.redistribute_unsupported
            );
        }
        if let Some(spb) = &self.spb
            && spb.system_id.is_none()
        {
            anyhow::bail!("{}", crate::spb::NO_SYSTEM_ID);
        }
        toml::to_string_pretty(self).context("serializing the wren config")
    }
}

/// Metric of a static IPv4 default route beside multi-WAN. The multi-WAN daemon
/// owns the default route without a metric in the main table. Wren would write a
/// static one to that same place, and put it back every time multi-WAN replaced
/// it. With a metric it stays behind multi-WAN's route, also behind those of
/// DHCP leases, and is used while no uplink has a link.
const MULTIWAN_STATIC_DEFAULT_METRIC: u32 = 4000;

/// Whether `route` is an IPv4 default route in the main table.
fn is_main_v4_default(route: &StaticRoute) -> bool {
    let is_v4_default = route
        .prefix
        .split_once('/')
        .is_some_and(|(addr, len)| addr.parse::<Ipv4Addr>().is_ok() && len.parse() == Ok(0u8));
    is_v4_default && route.vrf.is_none()
}

/// Whether `route` would take the place of multi-WAN's default route: an IPv4
/// default in the main table without a metric of its own.
fn collides_with_multiwan(appliance: &Appliance, route: &StaticRoute) -> bool {
    !appliance.multiwan.uplinks.is_empty()
        && is_main_v4_default(route)
        && route.metric.unwrap_or(0) == 0
}

/// The metric wren gets for a static route: the configured one, except beside
/// multi-WAN ([`collides_with_multiwan`]).
fn static_metric(appliance: &Appliance, route: &StaticRoute) -> Option<u32> {
    if collides_with_multiwan(appliance, route) {
        Some(MULTIWAN_STATIC_DEFAULT_METRIC)
    } else {
        route.metric
    }
}

/// Where a static route leads, as a message names it.
fn static_target(route: &StaticRoute) -> String {
    match (&route.via, &route.dev) {
        (Some(via), Some(dev)) => format!("via {via} dev {dev}"),
        (Some(via), None) => format!("via {via}"),
        (None, Some(dev)) => format!("dev {dev}"),
        (None, None) => "blackhole".to_owned(),
    }
}

/// Says at commit which static routes have no effect. Wren holds one static route per
/// prefix and routing table, and each replaces the one before it, whatever their
/// metrics and distances. A saved configuration has to keep loading, so this is not
/// refused.
pub(crate) fn replaced_static_warnings(appliance: &Appliance) -> Vec<String> {
    let mut routes: BTreeMap<_, Vec<&StaticRoute>> = BTreeMap::new();
    for route in &appliance.protocols.statics {
        let network = crate::compile::network_of(&route.prefix);
        let network = network.unwrap_or_else(|| route.prefix.clone());
        routes.entry((&route.vrf, network)).or_default().push(route);
    }
    let mut warnings = Vec::new();
    for ((vrf, network), routes) in routes {
        let [_, .., last] = routes.as_slice() else {
            continue;
        };
        // [`multiwan_default_warning`] says what happens to this one.
        if collides_with_multiwan(appliance, last) {
            continue;
        }
        let in_vrf = vrf.as_ref().map(|v| format!(" in vrf {v}"));
        let target = static_target(last);
        warnings.push(format!(
            "protocols static {network}{}: of the {} routes to this prefix only the last one \
             ({target}) is used. Metric and distance do not make the others a fallback, so \
             nothing takes over when it fails. Delete the prefix and set the route you want \
             once; for a failover between uplinks use multi-WAN",
            in_vrf.unwrap_or_default(),
            routes.len(),
        ));
    }
    warnings
}

/// Says at commit what multi-WAN does to a static default route.
pub(crate) fn multiwan_default_warning(appliance: &Appliance) -> Option<String> {
    let defaults = appliance.protocols.statics.iter();
    let defaults: Vec<_> = defaults.filter(|r| is_main_v4_default(r)).collect();
    // Of several, the last one is used.
    let route = defaults
        .last()
        .filter(|r| collides_with_multiwan(appliance, r))?;
    let others = match defaults.len() {
        1 => "",
        2 => ". The other static default route is not used at all",
        _ => ". The other static default routes are not used at all",
    };
    let effect = if route.blackhole {
        "discards"
    } else {
        "carries"
    };
    Some(format!(
        "protocols static {} ({}): multi-WAN sets the IPv4 default route, so this one is \
         installed with metric {MULTIWAN_STATIC_DEFAULT_METRIC} and {effect} traffic only while \
         no uplink has a link{others}. A metric of your own orders it among the fallbacks, always behind \
         multi-WAN; the check targets and priorities of the uplinks decide where traffic goes",
        route.prefix,
        static_target(route),
    ))
}

/// Whether the routing daemon is given any static route.
pub(crate) fn has_static_routes(appliance: &Appliance) -> bool {
    !compile_wren(appliance).statics.is_empty()
}

/// Compile the appliance's routing config into a Wren config. The BGP router-id
/// falls back to the global `[protocols] router-id` when unset.
pub fn compile_wren(appliance: &Appliance) -> WrenConfig {
    let p = &appliance.protocols;

    let statics = p
        .statics
        .iter()
        .map(|s| WrenStatic {
            prefix: s.prefix.clone(),
            via: s.via.clone(),
            dev: s.dev.clone(),
            metric: static_metric(appliance, s),
            vrf: s.vrf.clone(),
            blackhole: s.blackhole,
            distance: s.distance,
        })
        .collect();

    let bgp = p.bgp.as_ref().map(|b| WrenBgp {
        enabled: true,
        local_as: b.local_as,
        router_id: b.router_id.clone().or_else(|| p.router_id.clone()),
        hold_time: b.hold_time,
        cluster_id: b.cluster_id.clone(),
        confederation_id: b.confederation_id,
        confederation_members: b.confederation_members.clone(),
        community: b.community.clone(),
        large_community: b.large_community.clone(),
        ext_community: b.ext_community.clone(),
        network: b.network.clone(),
        redistribute: b.redistribute.clone(),
        multipath: b.multipath,
        rpki_reject_invalid: b.rpki_reject_invalid,
        ebgp_require_policy: b.ebgp_require_policy,
        fast_external_failover: b.fast_external_failover,
        vrf: b.vrf.clone(),
        rtr: b.rtr.as_ref().map(|r| WrenRtr {
            server: r.server.clone(),
            refresh: r.refresh,
        }),
        // EVPN rides under BGP because that is where its routes live. The
        // appliance keeps it as its own section — one VTEP identity feeding both
        // lower halves — and it is folded in here.
        evpn: (!appliance.evpn.is_empty()).then(|| {
            let e = &appliance.evpn;
            WrenEvpn {
                vtep_ip: e.vtep_ip.clone().unwrap_or_default(),
                srv6_locator: e.srv6_locator.clone(),
                instances: e
                    .instances
                    .iter()
                    .map(|i| WrenEvpnInstance {
                        evi: i.evi,
                        vni: i.vni,
                        rd: i.rd.clone(),
                        rt_import: i.rt_import.clone(),
                        rt_export: i.rt_export.clone(),
                        advertise_mac: i.advertise_mac.clone(),
                    })
                    .collect(),
                ip_vrfs: e
                    .ip_vrfs
                    .iter()
                    .map(|v| WrenEvpnIpVrf {
                        name: v.name.clone(),
                        l3_vni: v.l3_vni,
                        rd: v.rd.clone(),
                        rt_import: v.rt_import.clone(),
                        rt_export: v.rt_export.clone(),
                        advertise_prefix: v.advertise_prefix.clone(),
                        router_mac: v.router_mac.clone(),
                    })
                    .collect(),
            }
        }),
        aggregate: b
            .aggregate
            .iter()
            .map(|a| WrenAggregate {
                prefix: a.prefix.clone(),
                summary_only: a.summary_only,
            })
            .collect(),
        roa: b
            .roa
            .iter()
            .map(|r| WrenRoa {
                prefix: r.prefix.clone(),
                max_length: r.max_length,
                origin_as: r.origin_as,
            })
            .collect(),
        neighbors: b.neighbors.iter().map(compile_neighbor).collect(),
    });

    // VyOS `[policy]`: route-maps (`[[policy.route-map]]`) compile to wren's
    // top-level `[[filter]]`. A route-map rule's `match prefix-list <name>` expands
    // that list's entries into the rule's wren `prefix` patterns (ORed with any
    // inline patterns), so build the name→list map once for `compile_filter`.
    let prefix_lists: std::collections::BTreeMap<&str, &crate::config::PrefixList> = appliance
        .policy
        .prefix_lists
        .iter()
        .map(|pl| (pl.name.as_str(), pl))
        .collect();
    let filters = appliance
        .policy
        .route_maps
        .iter()
        .map(|rm| compile_filter(rm, &prefix_lists))
        .collect();

    let ospf_interfaces = |ifs: &[crate::config::OspfInterface]| {
        ifs.iter()
            .map(|i| WrenOspfInterface {
                name: i.name.clone(),
                area: i.area.clone(),
            })
            .collect::<Vec<_>>()
    };
    let ospf = p.ospf.as_ref().map(|o| WrenOspf {
        enabled: true,
        interfaces: o.interfaces.clone(),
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
        bfd: o.bfd,
        vrf: o.vrf.clone(),
        secondary_subnets: o.secondary_subnets,
        mtu_ignore: o.mtu_ignore,
        interface: ospf_interfaces(&o.interface),
    });

    let ospf3 = p.ospf3.as_ref().map(|o| WrenOspf3 {
        enabled: true,
        interfaces: o.interfaces.clone(),
        area: o.area.clone(),
        router_priority: o.router_priority,
        cost: o.cost,
        network_type: o.network_type.clone(),
        instance_id: o.instance_id,
        // OSPFv3 only redistributes static externals (bool in wren's schema); any
        // other configured source has no wren OSPFv3 field, so record it for the
        // render-time rejection in `to_toml` instead of dropping it silently.
        redistribute_static: o.redistribute.iter().any(|s| s == "static"),
        redistribute_unsupported: o
            .redistribute
            .iter()
            .filter(|s| s.as_str() != "static")
            .cloned()
            .collect(),
        redistribute_metric: o.redistribute_metric,
        bfd: o.bfd,
        mtu_ignore: o.mtu_ignore,
        interface: ospf_interfaces(&o.interface),
    });

    // RIP, RIPng and Babel share the appliance `Rip` shape, but Wren's RIPng
    // accepts none of the extras and only Babel takes `network`/`router-id` — so
    // each protocol emits just the fields its Wren schema has.
    let rip = p.rip.as_ref().map(|r| WrenRip {
        enabled: true,
        interfaces: r.interfaces.clone(),
        network: Vec::new(),
        router_id: None,
        redistribute: r.redistribute.clone(),
        redistribute_metric: r.redistribute_metric,
        bfd: r.bfd,
        vrf: r.vrf.clone(),
        max_neighbors: None,
        max_routes: None,
        max_routes_per_neighbor: None,
        interface: Vec::new(),
    });
    let ripng = p.ripng.as_ref().map(|r| WrenRip {
        enabled: true,
        interfaces: r.interfaces.clone(),
        network: Vec::new(),
        router_id: None,
        redistribute: r.redistribute.clone(),
        redistribute_metric: r.redistribute_metric,
        bfd: false,
        vrf: None,
        max_neighbors: None,
        max_routes: None,
        max_routes_per_neighbor: None,
        interface: Vec::new(),
    });
    let babel = p.babel.as_ref().map(|r| WrenRip {
        enabled: true,
        interfaces: r.interfaces.clone(),
        network: r.network.clone(),
        router_id: r.router_id.clone(),
        redistribute: r.redistribute.clone(),
        redistribute_metric: r.redistribute_metric,
        bfd: r.bfd,
        vrf: r.vrf.clone(),
        max_neighbors: r.max_neighbors,
        max_routes: r.max_routes,
        max_routes_per_neighbor: r.max_routes_per_neighbor,
        interface: r.interface.clone(),
    });

    let isis = p.isis.as_ref().map(|i| WrenIsis {
        enabled: true,
        interfaces: i.interfaces.clone(),
        system_id: i.system_id.clone(),
        area: i.area.clone(),
        // The appliance grammar speaks IOS-style levels ("1" | "2" | "1-2");
        // wren's schema wants "l1" | "l2" | "l1l2". Translate here so the
        // operator spelling never leaks into the daemon config.
        level: i.level.as_deref().map(|l| {
            match l {
                "1" => "l1",
                "2" => "l2",
                "1-2" => "l1l2",
                other => other, // already a wren spelling ("l1", "l2", "l1l2")
            }
            .to_string()
        }),
        priority: i.priority,
        metric: i.metric,
        hello_interval: i.hello_interval,
        network_type: i.network_type.clone(),
        redistribute: i.redistribute.clone(),
        redistribute_metric: i.redistribute_metric,
        l2_to_l1_leaking: i.l2_to_l1_leaking,
        bfd: i.bfd,
        vrf: i.vrf.clone(),
        // The authentication keys pass through verbatim — unlike `level`, the
        // appliance and the daemon spell these the same.
        auth_type: i.auth_type.clone(),
        auth_key: i.auth_key.clone(),
        auth_key_id: i.auth_key_id,
    });

    let vrrp = p
        .vrrp
        .iter()
        .map(|v| WrenVrrp {
            interface: v.interface.clone(),
            vrid: v.vrid,
            priority: v.priority,
            advert_interval: v.advert_interval,
            preempt: v.preempt,
            prefix_length: v.prefix_length,
            track_interfaces: v.track_interfaces.clone(),
            priority_decrement: v.priority_decrement,
            virtual_address: v.virtual_address.clone(),
            address_interface: v.address_interface.clone(),
        })
        .collect();

    let vrfs = p
        .vrfs
        .iter()
        .map(|v| WrenVrf {
            name: v.name.clone(),
            table: v.table,
            rd: v.rd.clone(),
            interfaces: v.interfaces.clone(),
            import: v.import.clone(),
            export: v.export.clone(),
        })
        .collect();

    let bfd = p.bfd.as_ref().map(|b| {
        let key = crate::bfd::rendered_key(b);
        WrenBfd {
            min_tx: b.min_tx,
            min_rx: b.min_rx,
            detect_mult: b.detect_mult,
            auth_type: key.auth_type,
            auth_key_id: key.id,
            auth_key: key.secret,
            echo: b.echo,
            echo_interval: b.echo_interval,
            multihop: b.multihop.clone(),
        }
    });

    let multicast = p.multicast.as_ref().map(|m| WrenMulticast {
        enabled: m.enabled,
        igmp: m.igmp,
        mld: m.mld,
        igmp_version: m.igmp_version,
        robustness: m.robustness,
        query_interval: m.query_interval,
        query_response_interval: m.query_response_interval,
        pim: m.pim.as_ref().map(|p| WrenPim {
            enabled: p.enabled,
            rp_address: p.rp_address.clone(),
            hello_interval: p.hello_interval,
            spt_threshold: p.spt_threshold,
            interfaces: p.interfaces.clone(),
        }),
        interfaces: m
            .interfaces
            .iter()
            .map(|i| WrenMulticastInterface {
                name: i.name.clone(),
                role: i.role.clone().unwrap_or_else(|| "querier".to_string()),
                igmp_version: i.igmp_version,
            })
            .collect(),
    });

    let spb = p.spb.as_ref().map(|s| compile_spb(appliance, s));

    let export = p.export.as_ref().map(|e| WrenExport {
        kernel: e.kernel.clone(),
        bgp: e.bgp.clone(),
        ospf: e.ospf.clone(),
        rip: e.rip.clone(),
        ripng: e.ripng.clone(),
        babel: e.babel.clone(),
        isis: e.isis.clone(),
    });

    WrenConfig {
        ha: crate::ha::routing(appliance),
        router_id: p.router_id.clone(),
        statics,
        ospf,
        ospf3,
        rip,
        ripng,
        babel,
        isis,
        spb,
        bgp,
        vrrp: if appliance.system.ha.as_ref().is_some_and(|h| !h.enabled) {
            Vec::new()
        } else {
            vrrp
        },
        vrfs,
        bfd,
        multicast,
        filters,
        import: p.import.clone(),
        export,
    }
}

/// Translate `[protocols.spb]` into the daemon's `[spb]`: a field copy, plus
/// the System ID resolved from the first port when it is not written.
fn compile_spb(appliance: &Appliance, s: &crate::config::Spb) -> WrenSpb {
    WrenSpb {
        enabled: true,
        system_id: crate::spb::system_id(appliance),
        bridge_priority: s.bridge_priority,
        sp_source_id: s.sp_source_id,
        mt_id: s.mt_id,
        mcid_name: s.mcid_name.clone(),
        mcid_revision: s.mcid_revision,
        spvid_pool: s.spvid_pool.clone(),
        mcid_check: s.mcid_check.clone(),
        digest_convention: s.digest_convention.clone(),
        area: s.area.clone(),
        hello_interval: s.hello_interval,
        hello_multiplier: s.hello_multiplier,
        max_lsps: s.max_lsps,
        auth_type: s.auth_type.clone(),
        auth_key: s.auth_key.clone(),
        auth_key_id: s.auth_key_id,
        interfaces: s
            .interfaces
            .iter()
            .map(|i| WrenSpbInterface {
                name: i.name.clone(),
                metric: i.metric,
                port_id: i.port_id,
            })
            .collect(),
        bvids: s
            .bvids
            .iter()
            .map(|b| WrenSpbBvid {
                vid: b.vid,
                mode: b.mode.clone(),
                ect: b.ect,
                spvid: b.spvid,
            })
            .collect(),
        services: s
            .services
            .iter()
            .map(|v| WrenSpbService {
                isid: v.isid,
                bvid: v.bvid,
                transmit: v.transmit,
                receive: v.receive,
            })
            .collect(),
        spbv_macs: s
            .spbv_macs
            .iter()
            .map(|m| WrenSpbvMac {
                vid: m.vid,
                mac: m.mac.clone(),
                transmit: m.transmit,
                receive: m.receive,
            })
            .collect(),
    }
}

/// Translate one appliance BGP neighbour into its Wren form (a thin field copy —
/// the appliance model is already shaped after Wren's schema).
fn compile_neighbor(n: &crate::config::BgpNeighbor) -> WrenNeighbor {
    let bfd_key = crate::bfd::rendered_neighbor_key(n);
    WrenNeighbor {
        address: n.address.clone(),
        remote_as: n.remote_as,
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
        bfd_auth_type: bfd_key.auth_type,
        bfd_auth_key_id: bfd_key.id,
        bfd_auth_key: bfd_key.secret,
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

/// Translate one appliance route-map (`[[policy.route-map]]`) into its Wren
/// `[[filter]]` form. Rules emit in ascending `seq` order (stable for equal seqs,
/// so they keep file order); each rule's wren `prefix` patterns are its inline
/// patterns plus, when it names `match prefix-list <name>`, that list's entries
/// expanded to wren prefix-pattern strings. `seq` and `match-prefix-list` are
/// sentinel-only — they are consumed here, never sent to wren. The action string
/// ("accept"/"reject", or the CLI's "permit"/"deny") passes through unchanged;
/// wren's filter parser accepts both spellings.
fn compile_filter(
    f: &crate::config::Filter,
    prefix_lists: &std::collections::BTreeMap<&str, &crate::config::PrefixList>,
) -> WrenFilter {
    let mut rules: Vec<&crate::config::FilterRule> = f.rules.iter().collect();
    rules.sort_by_key(|r| r.seq);
    WrenFilter {
        name: f.name.clone(),
        default: f.default.clone(),
        rules: rules
            .into_iter()
            .map(|r| {
                let mut prefix = r.prefix.clone();
                if let Some(list_name) = &r.match_prefix_list
                    && let Some(pl) = prefix_lists.get(list_name.as_str())
                {
                    prefix.extend(pl.entries.iter().map(expand_prefix_entry));
                }
                WrenFilterRule {
                    prefix,
                    protocol: r.protocol.clone(),
                    metric_le: r.metric_le,
                    metric_ge: r.metric_ge,
                    set_metric: r.set_metric,
                    add_metric: r.add_metric,
                    set_preference: r.set_preference,
                    set_next_hop: r.set_next_hop.clone(),
                    set_community: r.set_community.clone(),
                    add_community: r.add_community.clone(),
                    set_large_community: r.set_large_community.clone(),
                    add_large_community: r.add_large_community.clone(),
                    set_ext_community: r.set_ext_community.clone(),
                    add_ext_community: r.add_ext_community.clone(),
                    action: r.action.clone(),
                }
            })
            .collect(),
    }
}

/// Expand one prefix-list entry (`[[policy.prefix-list.rule]]`) into a single Wren
/// `PrefixPattern` string. With neither `ge` nor `le` it is an exact match
/// (`addr/len`); with either bound present it emits wren's range form
/// `addr/len{min,max}`, where an unset `ge` defaults to the prefix's own length
/// and an unset `le` to the address-family max (32 for IPv4, 128 for IPv6). Wren
/// clamps the window to `[network.len(), network.max_len()]` on parse, so these
/// defaults are exact-length and family-max respectively.
fn expand_prefix_entry(e: &crate::config::PrefixEntry) -> String {
    if e.ge.is_none() && e.le.is_none() {
        return e.prefix.clone();
    }
    let maxlen: u8 = if e.prefix.contains(':') { 128 } else { 32 };
    let plen = e
        .prefix
        .split_once('/')
        .and_then(|(_, l)| l.parse::<u8>().ok())
        .unwrap_or(maxlen);
    let min = e.ge.unwrap_or(plen);
    let max = e.le.unwrap_or(maxlen);
    format!("{}{{{min},{max}}}", e.prefix)
}

/// What a commit from `before` to `after` does to the routing daemon, when it
/// is more than a reload. Wren's SIGHUP applies static routes without
/// disturbing adjacencies; any other routing change restarts it
/// ([`crate::system::reload_compiled`] decides, from the same two compiled
/// documents, and this asks it the same question rather than a second one).
/// `None` when the routing configuration is unchanged or only static routes
/// change.
pub(crate) fn restart_warning(before: &Appliance, after: &Appliance) -> Option<String> {
    let before = compile_wren(before).to_toml().ok()?;
    let after_doc = compile_wren(after).to_toml().ok()?;
    if crate::system::static_routes_only_changed(Some(before.as_bytes()), after_doc.as_bytes()) {
        return None;
    }
    let ha = after.system.ha.as_ref().is_some_and(|h| h.enabled);
    Some(format!(
        "this changes routing beyond static routes, so wren is restarted: routing sessions \
         (BGP, OSPF, BFD …) are reset and their routes are withdrawn briefly{}",
        if ha {
            ", and the HA master hands over while wren is down"
        } else {
            ""
        }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Appliance;

    #[test]
    fn a_routing_change_beyond_statics_warns_that_wren_restarts() {
        let base = |extra: &str| {
            Appliance::from_toml(&format!(
                "[system]\nhostname = \"fw\"\n[[interface]]\nname = \"eth0\"\n\
                 zone = \"wan\"\naddress = \"192.0.2.1/24\"\n{extra}"
            ))
            .unwrap()
        };
        let plain = base("");
        let statics = base("[[protocols.static]]\nprefix = \"10.9.0.0/16\"\nvia = \"192.0.2.9\"\n");
        let bgp = base(
            "[protocols]\nrouter-id = \"192.0.2.1\"\n[protocols.bgp]\nlocal-as = 65001\n\
             [[protocols.bgp.neighbor]]\naddress = \"192.0.2.2\"\nremote-as = 65002\n",
        );
        assert_eq!(restart_warning(&plain, &plain), None);
        assert_eq!(
            restart_warning(&plain, &statics),
            None,
            "a static route is a reload"
        );
        let w = restart_warning(&plain, &bgp).expect("BGP restarts wren");
        assert!(
            w.contains("wren is restarted") && w.contains("withdrawn"),
            "{w}"
        );
        assert!(!w.contains("HA master"), "{w}");
    }

    #[test]
    fn bgp_compiles_with_enabled_and_router_id_fallback() {
        let toml = r#"
[system]
hostname = "r1"
[protocols]
router-id = "10.0.0.1"
[protocols.bgp]
local-as = 65001
network = ["10.11.0.0/24"]
redistribute = ["static"]
[[protocols.bgp.neighbor]]
address = "10.10.0.2"
remote-as = 65002
"#;
        let appliance = Appliance::from_toml(toml).unwrap();
        let out = compile_wren(&appliance).to_toml().unwrap();
        assert!(out.contains("router-id = \"10.0.0.1\""), "{out}");
        assert!(out.contains("enabled = true"), "{out}");
        assert!(out.contains("local-as = 65001"), "{out}");
        assert!(out.contains("remote-as = 65002"), "{out}");
        assert!(out.contains("[[bgp.neighbor]]"), "{out}");
        // The BGP router-id falls back to the global protocols router-id.
        let bgp_section = out.split("[bgp]").nth(1).unwrap();
        assert!(bgp_section.contains("router-id = \"10.0.0.1\""), "{out}");
    }

    #[test]
    fn ospf_compiles_with_enabled_and_fields() {
        let toml = r#"
[system]
hostname = "r1"
[protocols]
router-id = "10.0.0.1"
[protocols.ospf]
interfaces = ["eth1"]
area = "0.0.0.0"
network-type = "point-to-point"
redistribute = ["static"]
"#;
        let appliance = Appliance::from_toml(toml).unwrap();
        let out = compile_wren(&appliance).to_toml().unwrap();
        assert!(out.contains("[ospf]"), "{out}");
        let ospf = out.split("[ospf]").nth(1).unwrap();
        assert!(ospf.contains("enabled = true"), "{out}");
        assert!(ospf.contains("area = \"0.0.0.0\""), "{out}");
        assert!(ospf.contains("network-type = \"point-to-point\""), "{out}");
        assert!(ospf.contains("\"eth1\""), "{out}");
    }

    #[test]
    fn all_igps_and_vrrp_compile() {
        let toml = r#"
[system]
hostname = "r1"
[protocols]
router-id = "10.0.0.1"
[protocols.ospf3]
interfaces = ["eth1"]
redistribute = ["static"]
[protocols.rip]
interfaces = ["eth1"]
redistribute = ["connected"]
[protocols.ripng]
interfaces = ["eth1"]
[protocols.babel]
interfaces = ["eth1"]
[protocols.isis]
interfaces = ["eth1"]
system-id = "0000.0000.0001"
area = "49.0001"
level = "2"
[[protocols.vrrp]]
name = "gw"
interface = "eth1"
vrid = 10
priority = 200
virtual-address = ["10.0.0.254"]
"#;
        let appliance = Appliance::from_toml(toml).unwrap();
        let out = compile_wren(&appliance).to_toml().unwrap();
        assert!(out.contains("[ospf3]"), "{out}");
        assert!(out.contains("redistribute-static = true"), "{out}");
        assert!(out.contains("[rip]"), "{out}");
        assert!(out.contains("[ripng]"), "{out}");
        assert!(out.contains("[babel]"), "{out}");
        assert!(out.contains("[isis]"), "{out}");
        assert!(out.contains("system-id = \"0000.0000.0001\""), "{out}");
        assert!(out.contains("[[vrrp]]"), "{out}");
        assert!(out.contains("vrid = 10"), "{out}");
        // Every enabled protocol carries `enabled = true`.
        assert_eq!(out.matches("enabled = true").count(), 5, "{out}");
    }

    #[test]
    fn isis_authentication_reaches_the_daemon_config() {
        // The appliance and the daemon spell these keys identically, so the risk here
        // is not translation but a field silently dropped on the way through — which
        // would leave IS-IS running unauthenticated while `show` claims otherwise.
        let toml = r#"
[system]
hostname = "r1"
[protocols]
[protocols.isis]
interfaces = ["eth1"]
system-id = "0000.0000.0001"
auth-type = "hmac-sha256"
auth-key = "s3cr3t"
auth-key-id = 7
"#;
        let appliance = Appliance::from_toml(toml).unwrap();
        let out = compile_wren(&appliance).to_toml().unwrap();
        assert!(out.contains("auth-type = \"hmac-sha256\""), "{out}");
        assert!(out.contains("auth-key = \"s3cr3t\""), "{out}");
        assert!(out.contains("auth-key-id = 7"), "{out}");

        // RFC 5304 has no Key ID, and an instance without authentication must not
        // grow the keys at all (wren rejects an auth-type it cannot satisfy).
        let md5 = r#"
[system]
hostname = "r1"
[protocols]
[protocols.isis]
interfaces = ["eth1"]
auth-type = "hmac-md5"
auth-key = "s3cr3t"
"#;
        let out = compile_wren(&Appliance::from_toml(md5).unwrap())
            .to_toml()
            .unwrap();
        assert!(out.contains("auth-type = \"hmac-md5\""), "{out}");
        assert!(!out.contains("auth-key-id"), "{out}");

        let plain = r#"
[system]
hostname = "r1"
[protocols]
[protocols.isis]
interfaces = ["eth1"]
"#;
        let out = compile_wren(&Appliance::from_toml(plain).unwrap())
            .to_toml()
            .unwrap();
        assert!(out.contains("[isis]"), "{out}");
        assert!(!out.contains("auth-"), "{out}");
    }

    #[test]
    fn full_igp_surface_emits_wren_spellings() {
        let toml = r#"
[system]
hostname = "r1"
[protocols]
router-id = "10.0.0.1"
import = { bgp = "f1", ospf = "f1" }
[[policy.route-map]]
name = "f1"
default = "accept"
[[protocols.vrf]]
name = "blue"
table = 100
rd = "65000:1"
interfaces = ["eth3"]
import = "f1"
export = "f1"
[[protocols.static]]
prefix = "10.9.0.0/24"
via = "10.0.0.2"
vrf = "blue"
[protocols.export]
kernel = "f1"
bgp = "f1"
[protocols.ospf]
interfaces = ["eth0"]
area = "0.0.0.0"
router-priority = 5
passive-interfaces = ["eth2"]
redistribute = ["static"]
redistribute-metric = 40
stub-areas = ["0.0.0.2"]
stub-default-cost = 5
nssa-default-areas = ["0.0.0.6"]
auth-type = "md5"
auth-key = "s3cret"
auth-key-id = 7
auth-replay-protection = true
hello-interval = 5
dead-interval = 20
graceful-restart = true
graceful-restart-period = 90
bfd = true
vrf = "blue"
[[protocols.ospf.interface]]
name = "eth1"
area = "0.0.0.1"
[protocols.ospf3]
interfaces = ["eth0"]
router-priority = 3
instance-id = 2
redistribute = ["static"]
redistribute-metric = 30
bfd = true
[[protocols.ospf3.interface]]
name = "eth1"
area = "0.0.0.1"
[protocols.rip]
interfaces = ["eth0"]
bfd = true
vrf = "blue"
[protocols.ripng]
interfaces = ["eth0"]
[protocols.babel]
interfaces = ["eth0"]
network = ["2001:db8::/64"]
router-id = "10.0.0.1"
bfd = true
vrf = "blue"
[protocols.isis]
interfaces = ["eth0"]
system-id = "1921.6800.1001"
level = "2"
priority = 100
metric = 20
hello-interval = 3
l2-to-l1-leaking = true
bfd = true
vrf = "blue"
[protocols.bfd]
min-tx = 250
min-rx = 250
detect-mult = 4
auth-type = "meticulous-sha1"
auth-key-id = 1
auth-key = "bfdsecret"
echo = true
echo-interval = 100
[protocols.multicast]
enabled = true
mld = true
robustness = 2
query-interval = 30
[[protocols.multicast.interface]]
name = "lan0"
role = "querier"
[[protocols.multicast.interface]]
name = "wan0"
role = "upstream"
igmp-version = 3
[[protocols.vrrp]]
name = "v1"
interface = "eth0"
vrid = 10
priority = 200
advert-interval = 500
preempt = false
prefix-length = 24
track-interface = ["eth1"]
priority-decrement = 30
virtual-address = ["10.0.0.254"]
"#;
        let appliance = Appliance::from_toml(toml).unwrap();
        appliance.validate().expect("valid appliance");
        let out = compile_wren(&appliance).to_toml().unwrap();
        for needle in [
            // OSPFv2.
            "[[ospf.interface]]",
            "router-priority = 5",
            "passive-interfaces = [\"eth2\"]",
            "redistribute-metric = 40",
            "stub-areas = [\"0.0.0.2\"]",
            "stub-default-cost = 5",
            "nssa-default-areas = [\"0.0.0.6\"]",
            "auth-type = \"md5\"",
            "auth-replay-protection = true",
            "hello-interval = 5",
            "dead-interval = 20",
            "graceful-restart = true",
            "graceful-restart-period = 90",
            // OSPFv3.
            "[[ospf3.interface]]",
            "instance-id = 2",
            // Babel-only network/router-id + rip/babel bfd.
            "network = [\"2001:db8::/64\"]",
            // IS-IS. The IOS-style level "2" translates to wren's "l2".
            "level = \"l2\"",
            "l2-to-l1-leaking = true",
            // VRRP.
            "advert-interval = 500",
            "preempt = false",
            "prefix-length = 24",
            "track-interface = [\"eth1\"]",
            "priority-decrement = 30",
            // Global BFD.
            "[bfd]",
            "min-tx = 250",
            "detect-mult = 4",
            "echo = true",
            // Multicast.
            "[multicast]",
            "[[multicast.interface]]",
            "role = \"upstream\"",
            // VRF + static vrf + export + import.
            "[[vrf]]",
            "table = 100",
            "rd = \"65000:1\"",
            "vrf = \"blue\"",
            "[export]",
            "kernel = \"f1\"",
            "[import]",
        ] {
            assert!(out.contains(needle), "missing {needle:?} in:\n{out}");
        }
        // RIPng must NOT carry the RIP/Babel-only extras (Wren's Ripng rejects them).
        let ripng = out
            .split("[ripng]")
            .nth(1)
            .unwrap()
            .split("[babel]")
            .next()
            .unwrap();
        assert!(!ripng.contains("bfd"), "ripng must not emit bfd:\n{ripng}");
        assert!(!ripng.contains("vrf"), "ripng must not emit vrf:\n{ripng}");
    }

    #[test]
    fn the_newer_ospf_and_babel_keys_are_rendered_only_when_set() {
        let plain = r#"
[system]
hostname = "r1"
[protocols]
router-id = "10.0.0.1"
[protocols.ospf]
interfaces = ["eth1"]
[protocols.ospf3]
interfaces = ["eth1"]
[protocols.babel]
interfaces = ["eth1"]
"#;
        let out = compile_wren(&Appliance::from_toml(plain).unwrap());
        let out = out.to_toml().unwrap();
        assert!(!out.contains("mtu-ignore"), "{out}");
        assert!(!out.contains("secondary-subnets"), "{out}");
        assert!(!out.contains("[[babel.interface]]"), "{out}");

        let set = plain
            .replace(
                "[protocols.ospf]",
                "[protocols.ospf]\nmtu-ignore = true\nsecondary-subnets = false",
            )
            .replace("[protocols.ospf3]", "[protocols.ospf3]\nmtu-ignore = true")
            + "[[protocols.babel.interface]]\nname = \"eth2\"\nrxcost = 96\n";
        let out = compile_wren(&Appliance::from_toml(&set).unwrap());
        let out = out.to_toml().unwrap();
        assert_eq!(out.matches("mtu-ignore = true").count(), 2, "{out}");
        assert!(out.contains("secondary-subnets = false"), "{out}");
        let babel = "[[babel.interface]]\nname = \"eth2\"\nrxcost = 96";
        assert!(out.contains(babel), "{out}");

        for (from, to) in [
            ("rxcost = 96", "rxcost = 0"),
            ("rxcost = 96", "rxcost = 65535"),
            (
                "[[protocols.babel.interface]]",
                "[[protocols.rip.interface]]",
            ),
        ] {
            let refused = Appliance::from_toml(&set.replace(from, to));
            assert!(refused.and_then(|a| a.validate()).is_err(), "{to}");
        }
    }

    #[test]
    fn fast_external_failover_is_rendered_only_when_set() {
        let render = |more: &str| {
            let text =
                format!("[system]\nhostname = \"r1\"\n[protocols.bgp]\nlocal-as = 65001\n{more}");
            let a = Appliance::from_toml(&text).unwrap();
            compile_wren(&a).to_toml().unwrap()
        };
        assert!(!render("").contains("fast-external-failover"));
        for line in [
            "fast-external-failover = false",
            "fast-external-failover = true",
        ] {
            let out = render(line);
            assert!(out.contains(line), "{out}");
        }
    }

    #[test]
    fn the_babel_limits_are_rendered_only_when_set() {
        let section = |proto: &str, more: &str| {
            format!(
                "[system]\nhostname = \"r1\"\n[protocols]\nrouter-id = \"10.0.0.1\"\n\
                 [protocols.{proto}]\ninterfaces = [\"eth1\"]\n{more}\n"
            )
        };
        let plain = Appliance::from_toml(&section("babel", "")).unwrap();
        let out = compile_wren(&plain).to_toml().unwrap();
        assert!(!out.contains("max-"), "{out}");
        for limit in ["max-neighbors", "max-routes", "max-routes-per-neighbor"] {
            let line = format!("{limit} = 20");
            let a = Appliance::from_toml(&section("babel", &line)).unwrap();
            a.validate().unwrap();
            let out = compile_wren(&a).to_toml().unwrap();
            assert!(out.contains(&format!("\n{line}\n")), "{out}");
            // The routing daemon does not start with a limit of zero, and only Babel has them.
            for refused in [
                section("babel", &format!("{limit} = 0")),
                section("rip", &line),
                section("ripng", &line),
            ] {
                let a = Appliance::from_toml(&refused);
                assert!(a.and_then(|a| a.validate()).is_err(), "{refused}");
            }
        }
    }

    #[test]
    fn ospf3_redistribute_static_only_and_rejects_unsupported() {
        // `static` is the one source wren's OSPFv3 can represent → renders fine.
        let ok = r#"
[system]
hostname = "r1"
[protocols.ospf3]
interfaces = ["eth1"]
redistribute = ["static"]
"#;
        let appliance = Appliance::from_toml(ok).unwrap();
        let out = compile_wren(&appliance).to_toml().unwrap();
        assert!(out.contains("redistribute-static = true"), "{out}");

        // Any other source has no wren OSPFv3 field. Reading such a
        // configuration fails: a commit persists before it applies, so a setting
        // the renderer cannot represent must be refused while the operator is
        // still there to hear it — not at the apply that follows the save.
        let bad = r#"
[system]
hostname = "r1"
[protocols.ospf3]
interfaces = ["eth1"]
redistribute = ["static", "connected", "bgp"]
"#;
        let refused = Appliance::from_toml(bad).unwrap_err().to_string();
        assert!(
            refused.contains("connected"),
            "an unrenderable ospf3 redistribute was accepted: {refused}"
        );

        // And the render itself refuses it, naming the supported set — which is
        // what the check above leans on, so it is asserted directly rather than
        // only through it.
        let mut appliance = Appliance::from_toml(ok).unwrap();
        appliance
            .protocols
            .ospf3
            .as_mut()
            .expect("ospf3 is configured")
            .redistribute = vec!["static".into(), "connected".into(), "bgp".into()];
        let cfg = compile_wren(&appliance);
        // `static` still maps to the bool...
        assert!(cfg.ospf3.as_ref().unwrap().redistribute_static);
        // ...but the unrepresentable sources are captured and rejected on render.
        let err = cfg.to_toml().unwrap_err().to_string();
        assert!(err.contains("connected"), "{err}");
        assert!(err.contains("bgp"), "{err}");
        assert!(err.contains("[\"static\"]"), "{err}");
        assert!(
            !err.contains("\"static\","),
            "static is not unsupported: {err}"
        );
    }

    #[test]
    fn static_route_compiles() {
        let toml = r#"
[system]
hostname = "r1"
[protocols]
[[protocols.static]]
prefix = "0.0.0.0/0"
via = "192.168.1.254"
"#;
        let appliance = Appliance::from_toml(toml).unwrap();
        let out = compile_wren(&appliance).to_toml().unwrap();
        assert!(out.contains("[[static]]"), "{out}");
        assert!(out.contains("prefix = \"0.0.0.0/0\""), "{out}");
        assert!(out.contains("via = \"192.168.1.254\""), "{out}");
    }

    /// The compiled static routes and the multi-WAN warning of a box with
    /// `uplinks` uplinks and one static `route`.
    fn static_beside_multiwan(uplinks: usize, route: &str) -> (WrenStatic, Option<String>) {
        let uplinks: String = (0..uplinks)
            .map(|n| format!("[[multiwan.uplink]]\ninterface = \"eth{n}\"\n"))
            .collect();
        let toml = format!(
            "[system]\nhostname = \"r1\"\n\
             [[interface]]\nname = \"eth0\"\naddress = \"192.0.2.2/24\"\n\
             [[interface]]\nname = \"eth1\"\naddress = \"198.51.100.2/24\"\n\
             {uplinks}[[protocols.vrf]]\nname = \"blue\"\ntable = 100\n\
             [[protocols.static]]\n{route}\n"
        );
        let appliance = Appliance::from_toml(&toml).unwrap();
        let warning = multiwan_default_warning(&appliance);
        assert_eq!(
            appliance
                .warnings()
                .iter()
                .any(|w| w.contains("metric 4000")),
            warning.is_some()
        );
        (compile_wren(&appliance).statics.remove(0), warning)
    }

    #[test]
    fn a_static_default_leaves_the_place_of_the_multiwan_route() {
        // As the setup wizard writes it, and the other ways to say the same.
        for route in [
            "prefix = \"0.0.0.0/0\"\nvia = \"192.0.2.1\"",
            "prefix = \"0.0.0.0/0\"\nvia = \"192.0.2.1\"\nmetric = 0",
            "prefix = \"0.0.0.0/0\"\nvia = \"192.0.2.1\"\ndistance = 200",
            "prefix = \"0.0.0.0/0\"\nblackhole = true",
        ] {
            let (compiled, warning) = static_beside_multiwan(2, route);
            assert_eq!(compiled.metric, Some(4000), "{route}");
            let warning = warning.unwrap();
            assert!(warning.contains("static 0.0.0.0/0"), "{warning}");
            assert_eq!(
                warning.contains("discards traffic"),
                compiled.blackhole,
                "{warning}"
            );
            // Without an uplink nothing else sets the default route.
            let (compiled, warning) = static_beside_multiwan(0, route);
            assert_ne!(compiled.metric, Some(4000), "{route}");
            assert_eq!(warning, None, "{route}");
        }
    }

    #[test]
    fn warns_that_only_the_last_static_route_for_a_prefix_counts() {
        let warnings = |routes: &[&str]| {
            let routes: String = routes
                .iter()
                .map(|r| format!("[[protocols.static]]\n{r}\n"))
                .collect();
            let appliance = Appliance::from_toml(&format!(
                "[system]\nhostname = \"r1\"\n\
                 [[interface]]\nname = \"eth0\"\naddress = \"192.0.2.2/24\"\n\
                 [[protocols.vrf]]\nname = \"blue\"\ntable = 100\n{routes}"
            ))
            .unwrap();
            let warnings = replaced_static_warnings(&appliance);
            for warning in &warnings {
                assert!(appliance.warnings().contains(warning), "{warning}");
            }
            warnings
        };
        let first = "prefix = \"0.0.0.0/0\"\nvia = \"192.0.2.1\"\nmetric = 10";
        let last = "prefix = \"0.0.0.0/0\"\nvia = \"198.51.100.1\"\nmetric = 20";
        let other = "prefix = \"10.0.0.0/8\"\ndev = \"eth0\"";

        let found = warnings(&[first, other, last]);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("static 0.0.0.0/0"), "{found:?}");
        assert!(
            found[0].contains("the last one (via 198.51.100.1)"),
            "{found:?}"
        );
        assert!(found[0].contains("multi-WAN"), "{found:?}");
        // Wren ignores the host bits, and equal routes are no different.
        let found = warnings(&["prefix = \"10.1.2.3/8\"\nblackhole = true", other, other]);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("3 routes"), "{found:?}");
        assert!(found[0].contains("the last one (dev eth0)"), "{found:?}");
        // Two routes over one gateway address can differ only in the interface.
        let over = |dev| format!("prefix = \"0.0.0.0/0\"\nvia = \"192.0.2.1\"\ndev = \"{dev}\"");
        let found = warnings(&[&over("eth1"), &over("eth0")]);
        assert!(
            found[0].contains("the last one (via 192.0.2.1 dev eth0)"),
            "{found:?}"
        );
        // The same prefix in another routing table is another route.
        let blue = format!("{last}\nvrf = \"blue\"");
        assert_eq!(warnings(&[first, &blue, other]), Vec::<String>::new());
        let found = warnings(&[first, &blue, &blue]);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("in vrf blue"), "{found:?}");
    }

    #[test]
    fn multiwan_alone_warns_about_the_default_it_replaces() {
        let replaced = |uplinks: &str, metric: &str| {
            let route =
                |via| format!("[[protocols.static]]\nprefix = \"0.0.0.0/0\"\nvia = \"{via}\"\n");
            let appliance = Appliance::from_toml(&format!(
                "[system]\nhostname = \"r1\"\n\
                 [[interface]]\nname = \"eth0\"\naddress = \"192.0.2.2/24\"\n\
                 {uplinks}{}{metric}{}{metric}",
                route("192.0.2.1"),
                route("192.0.2.254"),
            ))
            .unwrap();
            let multiwan = multiwan_default_warning(&appliance).is_some();
            (multiwan, replaced_static_warnings(&appliance).len())
        };
        let uplink = "[[multiwan.uplink]]\ninterface = \"eth0\"\n";
        assert_eq!(replaced(uplink, ""), (true, 0));
        // Multi-WAN says nothing about these.
        assert_eq!(replaced(uplink, "metric = 50\n"), (false, 1));
        assert_eq!(replaced("", ""), (false, 1));
    }

    #[test]
    fn of_several_defaults_the_one_that_is_used_decides_the_warning() {
        let warnings = |first: &str, last: &str| {
            let route = "[[protocols.static]]\nprefix = \"0.0.0.0/0\"\n";
            let appliance = Appliance::from_toml(&format!(
                "[system]\nhostname = \"r1\"\n\
                 [[interface]]\nname = \"eth0\"\naddress = \"192.0.2.2/24\"\n\
                 [[multiwan.uplink]]\ninterface = \"eth0\"\n\
                 {route}{first}\n{route}{last}\n",
            ))
            .unwrap();
            let replaced = replaced_static_warnings(&appliance);
            (multiwan_default_warning(&appliance), replaced)
        };
        let (via, own) = ("via = \"192.0.2.1\"", "via = \"192.0.2.9\"\nmetric = 50");
        let (multiwan, replaced) = warnings("blackhole = true", via);
        let multiwan = multiwan.unwrap();
        assert!(multiwan.contains("carries traffic"));
        // It says which one, and what becomes of the other.
        assert!(
            multiwan.contains("0.0.0.0/0 (via 192.0.2.1): "),
            "{multiwan}"
        );
        assert!(multiwan.contains("The other static default route is not used"));
        assert!(replaced.is_empty(), "{replaced:?}");
        let (multiwan, replaced) = warnings(via, "blackhole = true");
        assert!(multiwan.unwrap().contains("discards traffic"));
        assert!(replaced.is_empty(), "{replaced:?}");
        // The metric of its own keeps this one out of multi-WAN's place.
        let (multiwan, replaced) = warnings(via, own);
        assert_eq!(multiwan, None);
        assert_eq!(replaced.len(), 1, "{replaced:?}");
        assert!(replaced[0].contains("via 192.0.2.9"), "{replaced:?}");
        assert_eq!(warnings(own, via).1, Vec::<String>::new());
    }

    #[test]
    fn other_static_routes_keep_their_metric_beside_multiwan() {
        for (route, metric) in [
            (
                "prefix = \"0.0.0.0/0\"\nvia = \"192.0.2.1\"\nmetric = 50",
                Some(50),
            ),
            (
                "prefix = \"0.0.0.0/0\"\nvia = \"192.0.2.1\"\nvrf = \"blue\"",
                None,
            ),
            ("prefix = \"::/0\"\nvia = \"2001:db8::1\"", None),
            ("prefix = \"0.0.0.0/1\"\nvia = \"192.0.2.1\"", None),
        ] {
            let (compiled, warning) = static_beside_multiwan(2, route);
            assert_eq!(compiled.metric, metric, "{route}");
            assert_eq!(warning, None, "{route}");
        }
    }

    #[test]
    fn empty_protocols_yields_empty_config() {
        let toml = r#"
[system]
hostname = "r1"
"#;
        let appliance = Appliance::from_toml(toml).unwrap();
        let out = compile_wren(&appliance).to_toml().unwrap();
        assert!(!out.contains("[bgp]"), "{out}");
        assert!(!out.contains("router-id"), "{out}");
    }

    #[test]
    fn full_neighbor_emits_every_field_with_wren_spelling() {
        let toml = r#"
[system]
hostname = "r1"
[protocols]
router-id = "10.0.0.1"
[protocols.bgp]
local-as = 65001
[[protocols.bgp.neighbor]]
address = "10.10.0.2"
remote-as = 65002
passive = true
route-reflector-client = true
ttl-security = 1
password = "s3cret"
max-prefix = 1000
default-originate = true
add-path = true
extended-nexthop = true
evpn = true
flowspec = true
srpolicy = true
link-state = true
import = "in"
export = "out"
role = "customer"
bfd = true
bfd-auth-type = "meticulous-sha1"
bfd-auth-key-id = 7
bfd-auth-key = "k"
local-as = 65099
update-source = "10.10.0.11"
description = "R2 transit uplink"
shutdown = true
hold-time = 30
[[protocols.bgp.neighbor]]
address = "10.10.0.3"
remote-as = 65003
ebgp-multihop = 4
[[policy.route-map]]
name = "in"
[[policy.route-map]]
name = "out"
"#;
        let appliance = Appliance::from_toml(toml).unwrap();
        let out = compile_wren(&appliance).to_toml().unwrap();
        // Every per-neighbor field appears with wren's exact TOML spelling.
        for needle in [
            "passive = true",
            "route-reflector-client = true",
            "ttl-security = 1",
            "password = \"s3cret\"",
            "max-prefix = 1000",
            "default-originate = true",
            "add-path = true",
            "extended-nexthop = true",
            "evpn = true",
            "flowspec = true",
            "srpolicy = true",
            "link-state = true",
            "import = \"in\"",
            "export = \"out\"",
            "role = \"customer\"",
            "bfd = true",
            "bfd-auth-type = \"meticulous-sha1\"",
            "bfd-auth-key-id = 7",
            "bfd-auth-key = \"k\"",
            "local-as = 65099",
            "update-source = \"10.10.0.11\"",
            "ebgp-multihop = 4",
            "description = \"R2 transit uplink\"",
            "shutdown = true",
            "hold-time = 30",
        ] {
            assert!(out.contains(needle), "missing {needle:?} in:\n{out}");
        }
    }

    #[test]
    fn filters_compile_to_top_level_filter_blocks() {
        let toml = r#"
[system]
hostname = "r1"
[protocols]
[[policy.route-map]]
name = "peer-in"
default = "reject"
[[policy.route-map.rule]]
prefix = ["10.0.0.0/8+", "192.168.0.0/16"]
protocol = "bgp"
metric-le = 100
set-metric = 50
set-community = ["65001:100"]
add-large-community = ["65001:1:2"]
action = "accept"
"#;
        let appliance = Appliance::from_toml(toml).unwrap();
        let out = compile_wren(&appliance).to_toml().unwrap();
        assert!(out.contains("[[filter]]"), "{out}");
        assert!(out.contains("name = \"peer-in\""), "{out}");
        assert!(out.contains("default = \"reject\""), "{out}");
        assert!(out.contains("[[filter.rule]]"), "{out}");
        assert!(out.contains("metric-le = 100"), "{out}");
        assert!(out.contains("set-metric = 50"), "{out}");
        assert!(out.contains("set-community = [\"65001:100\"]"), "{out}");
        assert!(
            out.contains("add-large-community = [\"65001:1:2\"]"),
            "{out}"
        );
        assert!(out.contains("action = \"accept\""), "{out}");
    }

    #[test]
    fn prefix_entry_expands_to_wren_pattern_syntax() {
        use crate::config::PrefixEntry;
        let entry = |prefix: &str, ge: Option<u8>, le: Option<u8>| PrefixEntry {
            seq: 0,
            prefix: prefix.to_string(),
            ge,
            le,
        };
        // No bounds → exact match: the bare prefix (BIRD `prefix`).
        assert_eq!(
            expand_prefix_entry(&entry("10.0.0.0/8", None, None)),
            "10.0.0.0/8"
        );
        // `le` only → `ge` defaults to the prefix's own length.
        assert_eq!(
            expand_prefix_entry(&entry("10.0.0.0/8", None, Some(24))),
            "10.0.0.0/8{8,24}"
        );
        // `ge` only → `le` defaults to the IPv4 family max (32).
        assert_eq!(
            expand_prefix_entry(&entry("10.0.0.0/8", Some(16), None)),
            "10.0.0.0/8{16,32}"
        );
        // Both bounds present.
        assert_eq!(
            expand_prefix_entry(&entry("192.168.0.0/16", Some(24), Some(28))),
            "192.168.0.0/16{24,28}"
        );
        // IPv6 `le` default is 128.
        assert_eq!(
            expand_prefix_entry(&entry("2001:db8::/32", Some(48), None)),
            "2001:db8::/32{48,128}"
        );
    }

    #[test]
    fn route_map_expands_prefix_list_and_orders_by_seq() {
        // A route-map rule with `match prefix-list` gets that list's entries ORed
        // into its wren `prefix`, alongside any inline patterns; rules emit in
        // ascending `seq`; the neighbour `export` still names the route-map.
        let toml = r#"
[system]
hostname = "r1"
[protocols]
[protocols.bgp]
local-as = 65001
[[protocols.bgp.neighbor]]
address = "10.10.0.2"
remote-as = 65002
export = "to-peer"
[[policy.prefix-list]]
name = "LAN"
[[policy.prefix-list.rule]]
seq = 10
prefix = "10.0.0.0/8"
le = 24
[[policy.prefix-list.rule]]
seq = 20
prefix = "192.168.0.0/16"
[[policy.route-map]]
name = "to-peer"
default = "reject"
[[policy.route-map.rule]]
seq = 20
action = "reject"
[[policy.route-map.rule]]
seq = 10
action = "accept"
match-prefix-list = "LAN"
prefix = ["172.16.0.0/12+"]
set-metric = 100
"#;
        let appliance = Appliance::from_toml(toml).unwrap();
        appliance.validate().expect("valid appliance");
        let out = compile_wren(&appliance).to_toml().unwrap();
        // The route-map compiled to a top-level wren filter keeping its name.
        assert!(out.contains("[[filter]]"), "{out}");
        assert!(out.contains("name = \"to-peer\""), "{out}");
        assert!(out.contains("default = \"reject\""), "{out}");
        // The neighbour export still references the route-map by name (unchanged).
        assert!(out.contains("export = \"to-peer\""), "{out}");
        // The accepting rule's prefix is the union of its inline pattern and LAN's
        // entries expanded to wren PrefixPattern strings: the inline
        // `172.16.0.0/12+`, LAN seq 10 `10.0.0.0/8{8,24}` (le 24), and LAN seq 20
        // `192.168.0.0/16` (exact, no ge/le).
        let filter = out.split("[[filter]]").nth(1).unwrap();
        assert!(filter.contains("172.16.0.0/12+"), "{out}");
        assert!(filter.contains("10.0.0.0/8{8,24}"), "{out}");
        assert!(filter.contains("192.168.0.0/16"), "{out}");
        assert!(filter.contains("set-metric = 100"), "{out}");
        // Rules emit in ascending seq order: seq 10 accept before seq 20 reject.
        let accept_at = out.find("action = \"accept\"").expect("accept rule");
        let reject_at = out.find("action = \"reject\"").expect("reject rule");
        assert!(
            accept_at < reject_at,
            "seq 10 (accept) must precede seq 20 (reject):\n{out}"
        );
    }

    #[test]
    fn rpki_confederation_and_aggregate_compile() {
        let toml = r#"
[system]
hostname = "r1"
[protocols]
router-id = "10.0.0.1"
[protocols.bgp]
local-as = 65001
hold-time = 90
cluster-id = "10.0.0.1"
confederation-id = 65000
confederation-members = [65002, 65003]
community = ["65001:100"]
multipath = 4
rpki-reject-invalid = true
ebgp-require-policy = true
[protocols.bgp.rtr]
server = "10.0.0.9:3323"
refresh = 300
[[protocols.bgp.aggregate]]
prefix = "10.0.0.0/8"
summary-only = true
[[protocols.bgp.roa]]
prefix = "10.0.0.0/8"
max-length = 24
origin-as = 65001
"#;
        let appliance = Appliance::from_toml(toml).unwrap();
        let out = compile_wren(&appliance).to_toml().unwrap();
        assert!(out.contains("hold-time = 90"), "{out}");
        assert!(out.contains("cluster-id = \"10.0.0.1\""), "{out}");
        assert!(out.contains("confederation-id = 65000"), "{out}");
        assert!(out.contains("confederation-members = ["), "{out}");
        assert!(out.contains("65002") && out.contains("65003"), "{out}");
        assert!(out.contains("multipath = 4"), "{out}");
        assert!(out.contains("rpki-reject-invalid = true"), "{out}");
        assert!(out.contains("ebgp-require-policy = true"), "{out}");
        // And the permit-all default is spelled out too, never left to Wren's own
        // (opposite) default for a missing key.
        let plain = Appliance::from_toml(
            "[system]\nhostname = \"r1\"\n[protocols]\nrouter-id = \"10.0.0.1\"\n[protocols.bgp]\nlocal-as = 65001\n",
        )
        .unwrap();
        let plain_out = compile_wren(&plain).to_toml().unwrap();
        assert!(
            plain_out.contains("ebgp-require-policy = false"),
            "{plain_out}"
        );
        assert!(out.contains("[bgp.rtr]"), "{out}");
        assert!(out.contains("server = \"10.0.0.9:3323\""), "{out}");
        assert!(out.contains("[[bgp.aggregate]]"), "{out}");
        assert!(out.contains("summary-only = true"), "{out}");
        assert!(out.contains("[[bgp.roa]]"), "{out}");
        assert!(out.contains("origin-as = 65001"), "{out}");
    }
}
