# Sentinel 1.1.0 release notes

**1.1.0 closes ways past the firewall rules, some of which every earlier version has. Upgrade
soon.**

1.1.0 brings new functions and changes some defaults, so read the steps below before you
upgrade. New are shortest path bridging (experimental), zones for VPN clients and PPPoE
subscribers, multihop BFD for BGP and the registration with a fabric controller. A commit
now keeps a static route that cannot be used yet, and names it. The routing daemon is wren
0.7.0.

Everything that changed is listed in the
[changelog](https://github.com/Velstra/sentinel/blob/main/CHANGELOG.md); this page
says what an operator has to know **before** upgrading.

## Before you upgrade

- **VPN clients and PPPoE subscribers are now filtered, and may reach nothing until you
  allow it.** In 1.0 no zone and no default action applied to the clients of
  `vpn openconnect` and the subscribers of `services pppoe-server`: whoever could log in
  reached everything. Now the zone of the server applies, and without one the default
  action of the firewall. If that is `drop`, they can still log in after the upgrade but
  reach nothing, the appliance included.

  To see whether this concerns you:

  ```sh
  sentinel show configuration commands \
    | grep -E 'vpn openconnect (zone|pool|disabled)|services pppoe-server interface|global default-action'
  ```

  It does if one of the two servers is there. **Before you upgrade, make sure that you can
  reach the box another way than through this VPN** (the LAN, a console). Prepare the rules
  as far as 1.0.9 lets you, and set what is missing right after the upgrade.

  For the VPN you can do it on 1.0.9. A zone needs an interface there, so give it a dummy
  one, which you can delete after the upgrade:

  ```text
  set interface vpnzone type dummy
  set interface vpnzone zone vpn
  set vpn openconnect zone vpn
  set firewall rule vpn-web from vpn
  set firewall rule vpn-web proto tcp
  set firewall rule vpn-web port 443
  set firewall rule vpn-web action accept
  commit
  save
  ```

  The rules take effect with the upgrade. If `vpn openconnect zone` is set already, look at
  the rules and the default action of that zone: they had no effect on the clients so far.

  The PPPoE server has no `zone` in 1.0.9. Set it right after the upgrade, with its rules:

  ```text
  set services pppoe-server zone subscribers
  set firewall zone subscribers default-action accept
  commit
  save
  ```

  That lets the subscribers reach everything, as before; rules are the better choice.
  `commit` says when the people of one of the servers reach nothing, or everything.

- **The PPPoE server takes at most 512 sessions, and their links have new names.**
  `max-sessions` above 512 boots as 512 and is refused at the next `commit`. The links are
  called `sub0`, `sub1` and so on instead of `ppp0`; change monitoring that names them. An
  interface called `sub<number>` or `vpn0<number>` needs another name if the server that
  uses these names runs.

- **A PPPoE server needs more CPU for the same traffic**, because its subscribers are filtered
  now. Where the CPU is the limit, expect up to about two fifths less throughput (measured
  on a virtual machine with one CPU; there is no number for real hardware).

- **IPv6 is off on the links of VPN clients and PPPoE subscribers.** Neither server ever gave
  anybody an IPv6 address to use, and the PPPoE server no longer negotiates IPv6. What was
  there is the appliance's link-local address on each link, which reached nothing behind it.
  If something on the other side uses that address, such as monitoring, use the server's IPv4
  address instead: `local-address` for PPPoE, the first address of `pool` for the VPN.

- **A VPN client or PPPoE subscriber can send only from the address of its session.** A
  network behind one has to be translated to that address there. For a PPPoE subscriber a
  static route `via` its fixed `address` does it too. Other packets are dropped and counted
  as `dropped_spoofed` in `sentinel show firewall statistics`.

- **Certificates without a subject alternative name need a new issue.** Sentinel no
  longer connects to a server whose certificate names its host only in the common
  name. This concerns HTTPS servers of your own that the box contacts: the fleet
  controller, webhooks, address lists, an update mirror and dynamic DNS. To check one:

  ```sh
  openssl s_client -connect mirror.example.com:443 </dev/null 2>/dev/null \
    | openssl x509 -noout -ext subjectAltName
  ```

  If the host is missing in the answer, issue the certificate again with the name.
  A certificate of Sentinel's own CA (`pki certificate`) is not issued again by the
  upgrade. If it has no `subject-alt-name`, set up one under a new name and use that:

  ```text
  set pki certificate vpn-2027 ca lab-ca
  set pki certificate vpn-2027 common-name vpn.example.com
  set pki certificate vpn-2027 usage server
  ```

- **BGP with `ebgp-require-policy true`: every eBGP neighbour needs a policy in both
  directions, for all its address families.** So far this held for unicast routes. It now
  holds for EVPN, FlowSpec, SR Policy and BGP-LS as well. Nothing changes without
  `ebgp-require-policy`, which is off by default, and for iBGP neighbours.

  What a neighbour without a policy loses, while its session stays up:
  - without `import`, the box takes none of its routes. With `flowspec-enforce`, the
    drop rules it announces no longer filter anything here.
  - without `export`, it gets none from this box: no EVPN routes, no FlowSpec rules, no SR
    policies and no topology (BGP-LS).

  To see before the upgrade whether this concerns you:

  ```sh
  sentinel show configuration commands \
    | grep -E 'ebgp-require-policy|bgp neighbor .* (remote-as|evpn|flowspec|srpolicy|link-state|import|export) '
  ```

  It does if `ebgp-require-policy true` is there, and a neighbour with another `remote-as`
  has `evpn`, `flowspec`, `srpolicy` or `link-state` but not both `import` and `export`.
  Give it the missing ones before the upgrade. If it is to exchange no unicast routes:

  ```text
  set policy route-map no-unicast default deny
  set protocols bgp neighbor 192.0.2.2 import no-unicast
  set protocols bgp neighbor 192.0.2.2 export no-unicast
  commit
  save
  ```

  One policy per direction is enough for all families, and it matches unicast routes only.
  A route-map for a few unicast prefixes therefore lets all routes of the other families
  pass. After the upgrade, `commit` names the neighbours that lack a policy, and
  `sentinel show ip bgp neighbors` counts the routes not taken as `policy-denied`.

- **Routers that need to be upgraded together:** both ends of a BGP session with an
  `ao-key`, of one with both `add-path` and `extended-nexthop`, of an iBGP session
  between loopback addresses with BFD and of an OSPF link whose MTU is not 1500, all wren
  routers of an OSPF NSSA, and all routers that speak Babel, from one end of the network to
  the other. The changelog of
  [wren 0.7.0](https://github.com/Velstra/wren/blob/main/CHANGELOG.md) has the order,
  and the networks that OSPF, RIP, Babel and IS-IS advertise differently.

- **OSPF uses all parallel links to the same router.** Of several such links with the same
  cost, 1.0.9 used only one. Now they all carry traffic. `cost` applies to every OSPF
  interface, so a link cannot be kept as a backup. To take one out of use after the upgrade,
  use `delete protocols ospf interface <if>`, or `ospf3` for OSPFv3.

- **A router in several OSPF areas needs an interface in area `0.0.0.0`.** Without one it
  stops announcing the default route into stub areas and NSSAs, and hosts there can lose
  their way out. It also stops passing the external routes of an NSSA on to other areas. To
  see whether this concerns you:

  ```sh
  sentinel show configuration commands | grep -E 'protocols ospf (interface|area) '
  ```

  It does if the interfaces are in more than one area and none is in `0.0.0.0`. An interface
  without an area of its own is in that of `protocols ospf area`, or in `0.0.0.0` if that is
  not set. Before the upgrade, connect the router to the routers in area `0.0.0.0`. If there
  are none, an interface of `type dummy` with an address and a zone is enough:
  `set protocols ospf interface <if> area 0.0.0.0`.

- **IS-IS: a level-1 router in a network with a single area loses the default route** it got
  from a level-1-2 router. If it needs one, set a static default route and
  `protocols isis redistribute static` on the router that leads out. A level-1 router with a
  DHCP uplink may now take its default route from IS-IS instead; to keep the one from DHCP
  (IPv4), give it a metric below that of IS-IS, which is 10 for one link by default:
  `set interface <if> dhcp default-route-distance 5`.

- **A VLAN on a bond, both with a zone, but not the same one:** give both the same zone
  before the upgrade if 1.0.9 warns about it at `commit`. 1.1.0 still boots such a
  configuration and names the VLAN in `sentinel show system`, but refuses every commit
  until the zones are the same.

- **A BFD key that cannot be used stops every later commit.** That is a type without a key,
  a key or key id without a type, an empty key, or a `simple` key over 16 bytes, under
  `protocols bfd` or on a BGP neighbour. Such a configuration still boots, and BFD runs
  without that key, as before. `sentinel show system` names the setting. In an HA pair, fix
  it before the upgrade: an upgraded member does not take it from the other one.

- **The firewall agent takes about one second longer to start** than in 1.0.9 (median,
  measured on one virtual processor).

## Known limitations

**Firewall and zones**

- **A bond with a card on which the firewall runs in generic mode** (virtio without mergeable
  receive buffers, `hv_netvsc`, `vmxnet3`): if such a card joins later, its traffic can pass
  unfiltered for up to two seconds. Have all cards in the bond before it goes up. Port forwards
  to hosts in a VLAN on such a bond may not work; put these hosts on an interface of their own.
- **A zone for a link that is already up, in an HA pair with `system conntrack-sync`:** by the
  source, the other member can hand back a connection that the new zone refuses. Add a rule
  with `action drop` for its port in the zone where the connection comes in. If an accept rule
  there names an address, the drop rule has to name one at least as narrow.
- **A connection of a newly blocked address can go on** after a reboot, or when a zone is
  removed or renamed, if the inside still sends on it. Add a route that discards the traffic to
  the address, see the [handbook](handbook/firewall.md#blocking-by-country-geoip).
- **NAT and load balancing under heavy load,** by the source: when an entry of the connection
  table is replaced, a single packet can go to the inside address of another connection. No
  connection is opened by that. It is most likely when the table is full: watch `CONNTRACK` in
  `show firewall capacity`, which warns from 80 % on.
- **An interface without a zone is not filtered.** If you take the zone away from a running
  interface, the global default action judges it until the data plane or the box restarts, and
  nothing after that. Give it another zone instead, or disable the interface.
- **A zone's `default-action` and `block-icmp` judge what arrives through the zone, not what
  other zones send to it.** To protect a zone, close the zones that send, or refuse a single
  service at the zone with a rule that has `direction out`, a `proto` and, for TCP and UDP, a
  port.
- **A bridge with a zone and a VLAN on it in another zone:** both zones judge the traffic. A
  connection from the VLAN needs an accept rule in each of them.
- **The SYN proxy (`firewall syn-protect`) works for IPv4 only.** IPv6 connections to a
  protected port are not proxied, and `config check` names the zones where that applies.

**EVPN and shortest path bridging**

- **EVPN does not carry traffic between boxes yet**, nor do `evpn ip-vrf` and SRv6. `commit`
  warns about it. Connect two sites with a routed VPN, for example WireGuard. See the
  [handbook](handbook/routing.md#evpn-one-tenant-network-across-several-boxes).
- **A commit that creates a VLAN and names it as `evpn underlay-interface` is refused** with
  "No such file or directory". Commit the VLAN first, then the EVPN settings.
- **Shortest path bridging is experimental**, and `commit` refuses it on an HA pair and with
  config-sync peers. See the [handbook](handbook/routing.md#spb).

**HA pairs**

- **With a witness: members and witness need guaranteed CPU time, and the witness a disk that
  does not stall.** A member that cannot renew its lease within a second hands over its
  addresses. The witness writes every change of ownership to its disk before it answers. If that
  disk stalls for longer than about a quarter of a second, a takeover can take about 3 seconds
  instead of 1.5, or the new active member can briefly lose its lease. Put the witness on a fast
  disk that no other workload keeps busy. If wren logs that a witness exchange is "close to or
  beyond its I/O budget", raise `lease-ms` and `io-timeout-ms` under `system ha` on both
  members, and `lease-ms` under `system ha-witness`.
- **With a witness, two failures at once:** if a member loses its link to the witness just when
  the owner of the addresses fails, nobody holds the addresses until the witness has heard
  nothing from the owner for `peer-silence-ms` (10 seconds by default). The remaining member
  then takes over without the open connections. Give each member a path to the witness that does
  not fail together with the other member.
- **Without a witness (two-node mode):** while the other member is down, a member drops its
  addresses and takes them back whenever its firewall agent or wren stalls for more than about
  170 ms. Use a witness where the host is loaded or commits are heavy. See the
  [handbook](handbook/ha.md#verify-policy-identity-and-traffic).

**Routing**

- **`redistribute connected` covers only the networks of interfaces on which RIP, RIPng, Babel
  or IS-IS runs.** For other networks, use `set protocols bgp network <prefix>` in BGP, which
  announces it whether or not the interface is up, or make the interface passive in OSPFv2
  (`set protocols ospf passive-interface <if>`).
- **A Sentinel in several OSPF areas passes traffic between them only if one of its interfaces
  is in area `0.0.0.0`.** Connect every area to that one directly: virtual links are not
  supported.
- **Sentinel has no setting for OSPFv3 authentication.** Run OSPFv3 only on links whose routers
  you trust. The 1.0.9 notes named `hmac-sha256` for it; that was wrong.
- **If a BIRD designated router fails on a LAN with FRR and Sentinel**, check the OSPFv3 routes.
  If some are missing, restart wren on one Sentinel.
- **When a BIRD designated router restarts gracefully**, OSPFv2 routes over that LAN can be
  missing until its grace period is over. Plan such a restart for a quiet time.
- **BGP graceful restart does not outlast a failed link.** If the link to a directly connected
  eBGP neighbour goes down while it restarts, its routes are removed at once. If they are to
  stay, set `protocols bgp fast-external-failover false`; a failed link is then noticed only
  when the hold time ends, or by BFD.
- **IS-IS and Babel are experimental.** Test the routes and a link failure in your network
  before you rely on them. IS-IS needs 1.1.0 on every Sentinel of the network. Babel has no
  authentication, so run it only on links whose neighbours you trust. After a restart of an FRR
  neighbour, its Babel routes can stay away for up to three minutes.
- **PIM is experimental.** Test that multicast really arrives, not only that the commit
  succeeds.

**VPN**

- **When many OpenConnect clients disconnect in the same moment, all traffic through the box
  can pause briefly.** Measured on a virtual machine: with 64 clients in 7 of 8 tries, for 0.9
  seconds at the longest; with 24 or 8 clients it was not seen. On a slower or busier machine
  it can take longer.
