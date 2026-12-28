# Routing protocols

```text
set protocols static 192.168.50.0/24 via 10.0.0.254
set protocols bgp local-as 65001
set protocols bgp router-id 10.0.0.1
set protocols bgp network 10.0.0.0/24
set protocols bgp neighbor 10.0.0.2 remote-as 65002
compare
commit-confirm 2
```

```mermaid
flowchart LR
  cand[Candidate:<br/>set protocols ...] -->|commit| wren[Wren]
  peer([Peer routers]) <-->|BGP, OSPF, ...| wren
  wren -->|best routes| fib[(Kernel FIB)]
  fib --> show[sentinel show ip route]
```

Reach the directly attached peer first, then bring up the session. Review import and export policy before advertising production prefixes.

## Qualification status

Sentinel is under development, not a qualified production release.

| Scope | Protocols |
|---|---|
| Core routing qualification | static routes, base BGP, OSPFv2, BFD, VRRP |
| **Experimental** | OSPFv3, RIP/RIPng, Babel, IS-IS, multicast, EVPN, shortest path bridging, extended BGP address families/features |

Core scope does not mean every option or peer combination has passed, and acceptance or a Wren-to-Wren adjacency is not third-party interoperability certification. The [test inventory](../reference/tests.md) reproduces specific checks. HA pairing is also experimental, with [failure-mode limits](ha.md); ordinary VRRP is not split-brain fencing.

> **Warning:**
>
> - The IGMP/MLD proxy signals membership, but its forwarding-cache hook is not implemented: do not rely on it to deliver multicast data between interfaces.
> - PIM `spt-threshold` is accepted but drives no runtime source-tree threshold: do not use it for traffic engineering.
> - Shortest path bridging is experimental (see [below](#spb)).

## Static routes

The next hop must be reachable on the chosen link.

```text
set protocols static 192.168.50.0/24 via 10.0.0.254
set protocols static 2001:db8:50::/48 via 2001:db8:0:1::254
```

There is one static route per prefix and VRF. If a configuration holds several
for the same prefix, the last one is used, whatever their metrics and distances,
and a commit warns about it. In the CLI this happens when the same network is
written in two ways, such as `10.0.0.0/8` and `10.1.2.3/8`. A second one with a higher
metric is not a backup: use [multi-WAN](multiwan.md) for a failover between
uplinks. `distance` ranks a static route against routes to the same prefix from
other protocols.

Routes belong in the configuration. Wren owns every kernel route tagged with a
protocol it uses (`static`, `bgp`, `ospf`, `rip`, `isis`, `babel`) and removes
any it did not install at its next reconcile, so a route added by hand with
`ip route add ... proto static` disappears. A route added outside the
configuration must carry another protocol, such as the default `boot`.

## BGP

Match AS numbers with the peer; exchange only explicitly selected prefixes and policies (example at the top).

### A policy for every eBGP neighbour {#bgp-policy}

With `set protocols bgp ebgp-require-policy true` (off by default), an eBGP neighbour exchanges routes only in a direction that has a policy: `import` for what this box takes, `export` for what it sends. This counts for every address family of the session, so also for EVPN, FlowSpec, SR Policy and BGP-LS. iBGP neighbours and members of the same confederation need none.

One policy per direction is enough for all families, and it matches unicast routes only. A route-map without a rule that denies by default therefore keeps unicast routes out and lets the other families pass:

```text
set policy route-map no-unicast default deny
set protocols bgp neighbor 192.0.2.2 import no-unicast
set protocols bgp neighbor 192.0.2.2 export no-unicast
```

A route-map that names a few unicast prefixes lets every route of the other families pass, too. To keep a family from a neighbour, do not switch it on there.

`commit` warns about a neighbour that carries such a family and lacks a policy. `show ip bgp neighbors` counts the routes not taken for that reason as `policy-denied`.

### When the link to a neighbour goes down {#fast-external-failover}

The session with a directly connected eBGP neighbour ends at once, and its routes go. If there is no other path anyway, the session can wait for the link instead:

```text
set protocols bgp fast-external-failover false      # default: true
```

It then survives an interruption that is shorter than the hold time, if the neighbour keeps it as well. A neighbour that is really gone is only noticed when the hold time ends, or by BFD.

## OSPF (v2) & OSPFv3 (IPv6)

Area, timers and network type must match on both ends.

```text
set protocols ospf interface eth1 area 0.0.0.0
set protocols ospf network-type point-to-point
set protocols ospf redistribute static

set protocols ospf3 interface eth1 area 0.0.0.0     # IPv6
```

`delete protocols ospf interface eth1` takes OSPF off one interface. `delete protocols ospf interface eth1 area` keeps it there, in the area of `set protocols ospf area`.

Of an interface with addresses in several subnets, OSPFv2 forms adjacencies in the first and advertises all of them, on a passive interface too. `set protocols ospf secondary-subnets false` advertises only the first. Another protocol on that interface, such as Babel, still announces them.

If a neighbour stays in ExStart or Exchange, compare the MTU of both ends: a router accepts no neighbour whose interface MTU is larger than its own. Set the same MTU. Where that is not possible, `set protocols ospf mtu-ignore true` (also under `ospf3`) on the router with the smaller MTU accepts the neighbour. It applies to every OSPF interface, and packets larger than the MTU can still be lost.

### A link that comes up late {#late-links}

A routing protocol does not need all its links when the routing daemon starts. It runs
on those that are ready and takes in another one when it has a carrier and an address,
also a link that does not exist yet and a PPPoE line that dials in anew. Other links and
their neighbours are not affected. `show ip ospf interfaces` lists the links OSPF uses.

A link that goes down takes its neighbours and routes with it at once. One that keeps
going down is held back for up to 30 seconds before it is used again.

## RIP / RIPng / Babel / IS-IS

Limit it to the intended interfaces. Babel on a transit link:

```text
set protocols babel interface eth1
set protocols babel network 10.0.0.0/24
set protocols babel interface eth2 rxcost 512       # avoid this link
```

`rxcost` is what it costs to receive on that interface, 1 to 65534, by default 256. The neighbours use it for the way towards this box; for the other direction, set it on the neighbour.

Babel here has no authentication: run it only on links whose neighbours you trust. Limits keep a faulty neighbour from exhausting the box. What goes beyond them is ignored and logged:

```text
set protocols babel max-neighbors 1024              # on all interfaces together
set protocols babel max-routes 400000               # of all neighbours together
set protocols babel max-routes-per-neighbor 100000
```

These are the defaults. In a small network, lower `max-routes-per-neighbor`.

## VRRP (first-hop redundancy) {#vrrp}

Same VRID and virtual address on both members, distinct priorities. Witness-backed HA has additional authority requirements.

```text
set protocols vrrp lan-vip interface eth1
set protocols vrrp lan-vip vrid 20
set protocols vrrp lan-vip priority 200         # 100 on the backup
set protocols vrrp lan-vip virtual-address 10.0.0.1
set protocols vrrp lan-vip prefix-length 24
```

## BFD

Match the session on both ends; confirm its state before coupling it to route withdrawal.

```text
set protocols bgp neighbor 10.0.0.2 bfd true

set firewall rule bfd-wan from wan
set firewall rule bfd-wan proto udp
set firewall rule bfd-wan port 3784
set firewall rule bfd-wan source 10.0.0.2/32
set firewall rule bfd-wan action accept
```

**BFD needs a firewall rule** in a zone that drops by default. The neighbour sends its BFD packets from a port of its own, so they are not the answer to ours, and connection tracking does not admit them. Without the rule the session stays Down while the routing protocol runs, and a failure is noticed only by that protocol's own timers. `commit` names the zone and prints the lines to set; it opens nothing by itself. It stays silent where it cannot tell, for example on a link with DHCP. With `echo true`, UDP 3785 needs a rule as well.

The rule names the neighbour as its source: a BGP neighbour by its address, the neighbours of an IGP by the subnet of the link, or by `fe80::/10` for OSPFv3 and Babel. For IS-IS it is the subnet as well, and `fe80::/10` on a link without an IPv4 address; BFD goes to the first IPv4 address the neighbour announces, so if that lies outside the subnet, name it instead. A rule names one address end, so it also lets that source through to port 3784 of a host behind this box. Everybody else stays out of both.

BGP itself needs TCP 179 on the end that accepts the connection. The end that opens it gets the answers without a rule, so BGP can be up while BFD is not. With `passive true` an end opens no connection and always needs the rule.

**Keys.** `auth-type` and `auth-key` belong together, under `protocols bfd` for all sessions or as `bfd-auth-type` and `bfd-auth-key` on a BGP neighbour. `commit` refuses one without the other, an empty key, and a key over 16 bytes with the type `simple`. A configuration saved by an earlier version that holds such a key still boots: BFD runs without that key, as it did before, and `show system` names it.

**A neighbour several hops away.** BFD then runs multihop (RFC 5883), on UDP 4784 instead of 3784, and the rule above has to name that port. If the neighbour can arrive in more than one zone, `commit` names them all and leaves the choice to you.

```text
set protocols bgp neighbor 192.0.2.9 bfd true
set protocols bgp neighbor 192.0.2.9 bfd-auth-type meticulous-sha1
set protocols bgp neighbor 192.0.2.9 bfd-auth-key <secret>
set protocols bgp neighbor 192.0.2.9 bfd-min-ttl 253      # at most 3 hops
```

- Which kind a session is follows from BGP: multihop for iBGP, and for eBGP with `ebgp-multihop` or `ttl-security` above 1, unless the neighbour is on a connected network. `bfd-multihop true` or `false` overrides that. Both ends have to agree.
- Set a key. Without one, whoever can send with the neighbour's address can take the session down, and `commit` warns about it. `bfd-min-ttl` only keeps out senders that are further away; it presumes that the neighbour sends with a TTL of 255.
- `protocols bfd multihop` has a `min-tx`, `min-rx` (1000 ms) and `detect-mult` (3) of its own. They are slower than for single-hop, so that an IGP on the way can find another path first. They take effect when the routing daemon starts.

> **Upgrading:** an iBGP session between loopback addresses used UDP 3784 before and uses 4784 now. Upgrade both ends together and change their firewall rules, or set `bfd-multihop false` until both are done. While the ends differ, BFD stays Down and BGP keeps running on its hold time.

## VRFs, multicast & policy

Use a VRF when address space overlaps; prefix lists and route maps control redistribution and advertisements.

## Routes that go nowhere

```text
set protocols static 203.0.113.0/24 blackhole true
set protocols static 203.0.113.0/24 distance 254
```

## Policy routing

```text
set policy route guests-out source 10.9.0.0/24
set policy route guests-out table 100
```

## Sending a route somewhere else

```text
set policy route-map to-transit rule 10 set next-hop 2001:db8::1
```

## What may be redistributed

Limit redistribution to the configured source protocols and filters.

## Multicast and VRFs

```text
set protocols multicast enabled true
set protocols multicast igmp true
set protocols multicast interface eth0 role downstream

set protocols vrf tenant-a table 100
set protocols vrf tenant-a interface eth1

show multicast          # the kernel's forwarding cache
show vrf                # the instances that are running
```

### Between segments: PIM-SM

Experimental, on a separate kernel multicast-routing path; it does not complete the proxy's data forwarding. Test real sender-to-receiver delivery, not only a commit or `show multicast`.

```text
set protocols multicast interface eth0 role querier
set protocols multicast interface eth1 role upstream
set protocols multicast pim enabled true
set protocols multicast pim rp-address 10.0.0.9
set protocols multicast pim interface eth0
set protocols multicast pim interface eth1
```

## BGP: aggregates, authorisations, confederation, RPKI

```text
set protocols bgp aggregate 10.0.0.0/8 summary-only true
set protocols bgp roa 192.0.2.0/24 origin-as 64500
set protocols bgp confederation id 65000
set protocols bgp rpki rtr 192.0.2.1:3323
```

## EVPN: one tenant network across several boxes

> **No traffic between the boxes yet.** Sentinel exchanges the EVPN routes with its BGP neighbours, but its
> firewall, which has to send and receive the tunnel traffic, does not get them. A host behind one box does not
> reach a host behind another one, although `wren show evpn` lists the routes. The same holds for the networks of
> an `ip-vrf` and for SRv6. `commit` warns about it. To connect the networks of two sites, use a [routed VPN](vpn.md), for example WireGuard.

The settings below configure the exchange of the routes and the tunnel.

```text
set protocols bgp local-as 65001
set protocols bgp neighbor 10.0.0.2 remote-as 65001
set protocols bgp neighbor 10.0.0.2 evpn true

set evpn vtep-ip 10.0.0.1
set evpn underlay-interface eth0
set evpn encapsulation vxlan

set evpn instance tenant-a evi 100
set evpn instance tenant-a vni 10100
set evpn instance tenant-a rt-import rt:65001:100
set evpn instance tenant-a rt-export rt:65001:100
set evpn instance tenant-a interface eth1
```

```mermaid
flowchart LR
  subgraph A [Box A]
    pa[Tenant port eth1] --- ia[instance tenant-a<br/>VNI 10100]
  end
  subgraph B [Box B]
    ib[instance tenant-a<br/>VNI 10100] --- pb[Tenant port]
  end
  ia <-->|BGP EVPN routes| ib
  ia <-.->|VXLAN over underlay| ib
```

### Segments and tenants

An `instance` is a layer-2 segment: a VNI, its route targets and its local ports. An `ip-vrf` adds routed (type-5) tenant prefixes:

```text
set protocols vrf blue table 100
set evpn ip-vrf blue l3-vni 10999
set evpn ip-vrf blue advertise-prefix 10.20.0.0/24
set evpn ip-vrf blue router-mac 02:00:00:00:00:01
```

### Links that take tunnel packets

The box unwraps tunnel packets on the `underlay-interface` and on every other interface in its zone, except the ports of an `instance`. A second internet uplink or a server VLAN in that zone takes them too; put it into a zone of its own if it should not. On any other interface they are dropped, and so they are on an `underlay-interface` without a zone. If the packets of a peer can also arrive on an uplink in another zone, for example because the way back differs, name it. It needs a zone:

```text
set evpn additional-underlay-interface eth2
```

> **Only networks between your own machines belong there.** Whoever can send from a peer's address on one of these links can put frames into any segment, whatever the firewall rules say. Keep guests and clients on an interface that is no underlay. `commit` names all of these links if there is more than one, and warns when one of them has a DHCP server or relay, router advertisements, the captive portal, the PPPoE server or a wireless network.

If such packets are dropped, the journal of `velstra.service` has a warning that begins with `tunnel packets of a peer arrive on eth2 and are dropped as untrusted`. The `underlay_ifaces` it speaks of is the list that Sentinel writes from the two settings; do not edit it.

### Firewall rules for tunnel traffic

Traffic that arrives through the tunnel enters by the underlay zone. A rule on the tenant zone reaches it only with `direction out` or `both`; without a direction it covers what the local tenant port sends. See [rule directions](firewall.md).

### What is refused, and why

- no BGP router;
- a route target that is not `rt:asn:value` (such as the bare `65001:100`);
- a tenant port that is also the underlay, or a further one;
- a further underlay without a zone;
- two segments sharing a VNI, or an `ip-vrf` whose `l3-vni` collides with one;
- an `ip-vrf` naming a VRF that does not exist.

<details><summary>Why each is refused</summary>

| Refused | Why |
|---|---|
| No BGP router | EVPN's control plane *is* BGP; without one the overlay would carry frames toward peers nobody ever announced. |
| A route target that is not `rt:asn:value` | The routing daemon refuses it; accepting it would commit a configuration that does not start. |
| A tenant port that is also the underlay | An interface cannot be both inside and outside the tunnel. |
| A further underlay without a zone | The firewall does not run on it, and it is the firewall that unwraps the packets. |
| A shared VNI | The VNI is the data plane's segment id; sharing it puts two tenants on one wire. |
| A missing VRF | A type-5 route is imported into a routing table, which has to exist for the routes to land. |

</details>

To make this box known to a Velstra fabric controller as a fabric host, so the controller's hosts can reach what EVPN learns behind it, see [Register with a fabric controller](../operations/fabric.md).

## Shortest path bridging (IEEE 802.1aq) {#spb}

Experimental. The routing daemon runs SPB as its own IS-IS instance on the bridge's network-to-network ports, floods the bridges and services it learns, and computes shortest-path trees: SPBM (MAC-in-MAC, 802.1ah) on B-VIDs and SPBV (Q-in-Q, 802.1ad) on Base VIDs. The result is a forwarding database you can read with `show spb fdb`. The data plane follows it and carries customer frames between the ports you attach, on an image whose agent supports SPB. An image whose routing daemon predates SPB refuses `protocols spb` at commit; one whose agent predates it runs the control plane only, forwards nothing, and refuses attachments.

```text
set interface eth1 hw-id 52:54:00:00:01:01
set interface eth1 mtu 1522
set interface eth2 mtu 1522
set protocols spb interface eth1
set protocols spb interface eth2 metric 20

set protocols spb bvid 4051 mode spbm
set protocols spb bvid 4052 mode spbm
set protocols spb bvid 4052 ect 2
set protocols spb service 10000 bvid 4051

set protocols spb spvid-pool 101-199
set protocols spb bvid 100 mode spbv
set protocols spb bvid 100 spvid 101
set protocols spb spbv-mac 01:00:5e:00:00:01 vid 100
```

A customer joins a service through an **attachment**: a port, or one VLAN on it. A port-based attachment carries every frame of the port that no VLAN attachment claims; a VLAN attachment carries that VLAN's frames and removes the tag. An SPBV Base VID takes edge ports the same way, untagged or on one VLAN:

```text
set interface eth3
set protocols spb service 10000 attachment eth3            # the whole port
set protocols spb service 20000 attachment eth3 vid 300    # VLAN 300 of it
set interface eth4
set protocols spb bvid 100 attachment eth4                 # an SPBV edge port
```

Every SPB port, backbone or customer, carries bridged frames only: it has no `zone`, no address and no firewall policy applies to it. The data plane runs only with at least one zoned interface, such as a management port, which it attaches its firewall to; commit refuses SPB without one. A bridge that only transits has no attachments; it still needs its backbone ports and B-VIDs. Sentinel puts every SPB port in promiscuous mode, because each receives frames addressed to other stations: customer MACs, and the far bridges' B-MACs. The agent takes a change to its SPB table only when it starts, so a commit that changes the ports or attachments restarts it instead of reloading it. Until the routing daemon has handed it a first forwarding database, the data plane drops SPB frames rather than flooding them.

An SPB port is not a way into the bridge. Frames the data plane does not bridge, such as untagged frames on a backbone port or a customer VLAN that no attachment claims, go to the host's network stack, and Linux answers a packet for any of its addresses on whichever link it arrives. Without more, a customer could reach the management address, SSH and the console through the port they were given, with no firewall in the way, because an SPB port has no zone. So Sentinel gives the bridge no presence of its own on an SPB port:

- Commit refuses an address, `address6`, DHCP, `pd-from`, `bind-address`, a DHCP server, router advertisements or PPPoE on an SPB port, and a VLAN, MACVLAN or MACsec link stacked on it, or an SPB port as a bridge or bond member.
- The port has no IPv6 (`disable_ipv6`, no link-local address, no router advertisements), no forwarding, strict reverse-path filtering, and `arp_ignore = 8`, so it answers no ARP.
- The nftables table `sentinel_spb_isolation` drops IPv4, IPv6 and ARP arriving on an SPB port, or leaving through one, at the host's input, forward and output hooks. It exists only while SPB is configured and filters nothing else. It is the layer that also closes the cases the kernel settings leave open, such as a broadcast with source 0.0.0.0, which skips reverse-path filtering. It sits after the point where the routing daemon's IS-IS sockets and the agent's SPB programs see frames, so neither is affected. If it cannot be installed, the commit fails rather than leaving a port open. At boot, the failure does not take the management network down with it: the boot continues with the SPB ports held down, and `show spb` prints the reason until a commit installs the table.

A port taken out of SPB is an ordinary port again at the same commit: it gets back the kernel parameters a newly created link has, then whatever its own interface settings say, and the isolation table no longer lists it.

The `spb` VM check probes this from a station on a backbone port and from a customer on a customer port, untagged and on an unclaimed VLAN. It tries ping, ARP and every listening TCP port of the bridge, at its management IPv4 and IPv6 addresses and the port's link-local address, and requires that none answers.

The data plane's forwarding tables have fixed sizes, set when the agent starts: `unicast-entries` (SPBM B-MACs per B-VID plus SPBV customer MACs, default 16384), `multicast-entries` (SPBM trees, one per source bridge and I-SID, plus SPBV group trees, default 16384) and `learned-macs` (customer MACs learned at this bridge, default 8192). Entries that do not fit are not programmed, and the agent names them in its log. Raise them for a large region:

```text
set protocols spb unicast-entries 65536
set protocols spb learned-macs 32768
```

A bridge is known to its region by its **System ID**, its nodal B-MAC. Set it with `set protocols spb system-id 0200.5e00.0001`, or leave it unset: it is then the address of the SPB interface whose name sorts first, its `mac` if one is set, else its `hw-id`. Both are part of the configuration, so the System ID does not change when the kernel names the NICs in another order, or when the interfaces are listed in another order. It does change when that port is deleted, renamed or given another address, and the region then sees a new bridge. While it is derived, every commit warns and prints the `set protocols spb system-id` line that pins it. `sp-source-id` defaults to the low 20 bits of the System ID and must be unique in the region; see [the region](#spb-region) for `auto`.

### The region: MCID, SPVID pool and automatic identifiers {#spb-region}

The bridges of a region must allocate VIDs in the same way. Each sends a summary of its allocation in its Hellos, the MST Configuration Identifier (MCID, IEEE 802.1Q §13.8): a name, a revision and a digest over the configured VIDs and the SPVID pool. A link whose two ends send different MCIDs stays **SPB operationally down**: the adjacency is up, but no tree uses the link.

```text
set protocols spb mcid-name Campus North      # default: IEEE802.1 SPB Default
set protocols spb mcid-revision 1             # default: 0
set protocols spb spvid-pool 101-199          # VIDs and ranges: 101-105,3600-3999
set protocols spb bvid 100 spvid auto
set protocols spb sp-source-id auto
```

- `mcid-name` (at most 32 bytes) and `mcid-revision` must be the same on every bridge.
- `spvid-pool` lists the VIDs that SPVIDs are drawn from. It must be the same on every bridge, contain every configured `spvid`, and contain no configured `bvid`. Unset, it is 3600–3999 less the configured VIDs when an SPBV Base VID is configured, and empty otherwise. An `spvid` outside the default pool is still accepted, so older configurations keep loading, and every commit warns until a pool contains it.
- `bvid <vid> spvid auto` and `sp-source-id auto` let the routing daemon choose a value no other bridge advertises, once it has the region's database. `show spb` prints the value with `(auto)`. An allocated value can change when two networks are joined; configure a value that has to stay.
- `mcid-check ignore` stops comparing MCIDs. It is not conformant: a neighbour with another VID allocation can then share traffic with this bridge, which can duplicate or lose frames. `strict` is the default.
- `digest-convention` says what waits after a topology change until the neighbour has computed the same topology (IEEE 802.1Q §28.4.3): multicast and unicast (`loop-free-both`, the default), only multicast (`loop-free-mcast-only`), or nothing (`off`), which allows transient loops.

`show spb adjacency` prints `spb-oper up`, or `spb-oper down` with the reason, for each neighbour, and whether the topology digests match. `show spb` prints the MCID, the pool, and how many forwarding entries are withheld right now. In a settled region that is 0.

**Changing a region.** Adding or removing a `bvid`, changing its `mode`, and changing `spvid-pool`, `mcid-name` or `mcid-revision` all change the MCID. A bridge with the new one is cut off from every neighbour that still has the old one, so make such a change on all bridges in one maintenance window.

**Upgrading an SPB region.** Earlier images run a routing daemon that sends an all-zero MCID. Between an upgraded and a not yet upgraded bridge the MCIDs differ, so the link stays SPB operationally down and a rolling upgrade splits the region. Upgrade all bridges together, or set `mcid-check ignore` on each bridge as soon as it is upgraded and delete it on all of them when the last one is done. A neighbour that sends no topology digest, as those images do, is not waited for: nothing is held back on the link to it.

Two B-VIDs with different ECT algorithms (`ect 1` is `00-80-C2-01`, lowest path ID; `ect 2` is `00-80-C2-02`, highest) split equal-cost paths between them. A service is one I-SID on one SPBM B-VID; `transmit false` or `receive false` makes this bridge a receiver or a sender only. Authentication uses the IS-IS schemes: `set protocols spb auth-type hmac-sha256` and `auth-key`.

```sh
sentinel show spb                    # instance, VIDs, counts, computation issues
sentinel show spb adjacency          # ports, neighbours, refused Hellos
sentinel show spb database           # the SPB link-state database
sentinel show spb fdb [unicast|multicast|spbv]
sentinel show spb path 0200.5e00.0003 [ect 2]
```

### What is refused, and why

Every rule the routing daemon applies to its `[spb]` table is checked at commit, with the CLI path in the message. A table the daemon refuses would take every routing protocol down at the next reload, not only SPB. Beyond the daemon's own ranges, these are refused:

- an SPB port that is also an IS-IS interface;
- an SPB port that is not a declared interface, that is not a physical port (a bridge, bond, VLAN, tunnel or other virtual device), that has a zone, an address or any other layer-3 setting, that carries a stacked link, or that is a bridge or bond member;
- SPB with no enabled zoned interface;
- an attachment on a backbone port, two attachments for one port and VLAN, more than eight attachments on one service or Base VID, more than 4096 attachments, or more than 512 SPB ports;
- a table size out of range: 1–1048576 for `unicast-entries` and `multicast-entries`, 1–262144 for `learned-macs`;
- where the data plane forwards SPB, a backbone port whose MTU has no room for the backbone header: 22 bytes for SPBM, 4 for SPBV only, on top of the largest customer port's MTU (1500 unless set);
- no System ID, and nothing to derive one from;
- an `spvid-pool` that contains a configured `bvid` or lacks a configured `spvid`, and `spvid auto` with an empty pool;
- an `mcid-name` longer than 32 bytes, or one with control characters, leading, trailing or repeated spaces, or with `"`, `#`, `{`, `}` or `\`;
- a service on an SPBV Base VID, or an SPBV address on an SPBM B-VID;
- SPB on an HA pair or with config-sync peers;
- SPB on an image whose routing daemon predates it, and the region settings on one whose daemon predates those.

<details><summary>Why each is refused</summary>

| Refused | Why |
|---|---|
| A port shared with IS-IS | Both instances would open an IS-IS socket on it and read each other's PDUs. |
| An undeclared port | The System ID is derived from the port's configured address, and a port nobody declared has none. |
| A zoned port | A zone makes it a firewall port, and the data plane hands an SPB port to its bridging classifier alone. |
| A virtual device | The data plane hooks the port itself; a bridge, bond, VLAN or tunnel device carries frames the host stack built, or will read, before the SPB programs see them. |
| An address or other layer-3 setting, a stacked link, or bridge or bond membership | The bridge has no presence of its own on an SPB port, so the port is not a way into the bridge (see above). |
| No zoned interface | The agent attaches its firewall to a zoned link. Without one it falls back to the image's build-time choice, which may be an SPB port. |
| A shared port and VLAN, or too many attachments or ports | A frame enters one service; the data plane holds eight local ports per service, 4096 attachments and 512 ports. |
| A table size out of range | The learned-MAC table is allocated in full when the agent starts, so a typo must not ask the kernel for gigabytes. |
| A backbone MTU without room for the header | Every full-size customer frame would be dropped on the backbone link. |
| No System ID | The daemon needs one; a bridge without an identity cannot take part in a region. |
| A pool that contains a `bvid` or lacks an `spvid` | A VID is a B-VID, a Base VID or a pool VID, never two (IEEE 802.1Q §27.11), and every SPVID comes from the pool (§12.25.4.1.2). |
| Such an `mcid-name` | The MCID has 32 bytes for the name. Bridges compare it byte for byte, and the CLI could not give the others back exactly. |
| A service or address on the wrong kind of VID | An I-SID travels inside 802.1ah frames on a B-VID; an SPBV address belongs to a Base VID's SPVID trees. |
| An HA pair or config-sync peers | The other members would receive this bridge's System ID, and an SPB region cannot hold two bridges with one identity. |
| An older routing daemon, or attachments or table sizes on an older agent | Each refuses a table it does not know, and with it the whole file. An older agent alone leaves the bridge's control plane running. |

</details>

A service is keyed by its I-SID and an SPBV address by its MAC, so one I-SID cannot be carried on two B-VIDs of the same bridge. An attachment is keyed by its port, so within one service a port is attached once: whole, or with one of its VLANs.

## Check the result

```sh
sentinel show ip bgp summary
sentinel show ip route
sentinel show ipv6 route
```

A healthy session does not mean the import policy accepted the route: check the learned prefix and next hop too.
