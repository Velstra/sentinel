# Sentinel 1.1.0 release notes

<!-- Draft. Add one paragraph: what kind of release this is. -->

Everything that changed is listed in the
[changelog](https://github.com/Velstra/sentinel/blob/main/CHANGELOG.md); this page
says what an operator has to know **before** upgrading.

## Before you upgrade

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

<!-- Open: the other steps of 1.1.0. -->

## Known limitations

- **EVPN does not carry traffic between boxes yet.** `commit` warns about it. See the
  [handbook](handbook/routing.md#evpn-one-tenant-network-across-several-boxes).

<!-- Open: the other limits of 1.1.0. -->
