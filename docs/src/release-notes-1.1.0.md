# Sentinel 1.1.0 release notes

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
  between loopback addresses with BFD, of an OSPF link whose MTU is not 1500 and of an
  OSPFv3 link with authentication, all wren routers of an OSPF NSSA, and all routers
  that speak Babel, from one end of the network to the other. The changelog of
  [wren 0.7.0](https://github.com/Velstra/wren/blob/main/CHANGELOG.md) has the order,
  and the networks that OSPF, RIP, Babel and IS-IS advertise differently.

- **A VLAN on a bond, both with a zone, but not the same one:** give both the same zone
  before the upgrade if 1.0.9 warns about it at `commit`. 1.1.0 still boots such a
  configuration and names the VLAN in `sentinel show system`, but refuses every commit
  until the zones are the same.

- **A BFD key that cannot be used stops every later commit.** That is a type without a key,
  a key or key id without a type, an empty key, or a `simple` key over 16 bytes, under
  `protocols bfd` or on a BGP neighbour. Such a configuration still boots, and BFD runs
  without that key, as before. `sentinel show system` names the setting. In an HA pair, fix
  it before the upgrade: an upgraded member does not take it from the other one.

## Known limitations

- **EVPN does not carry traffic between boxes yet.** `commit` warns about it. See the
  [handbook](handbook/routing.md#evpn-one-tenant-network-across-several-boxes).

- **Shortest path bridging is experimental**, and `commit` refuses it on an HA pair and with
  config-sync peers. See the [handbook](handbook/routing.md#spb).
- **PIM is experimental.** Test that multicast really arrives, not only that the commit
  succeeds.
