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

- **BGP with `ebgp-require-policy true`: an eBGP neighbour needs an `import` and an
  `export` filter for every address family.** Without them, EVPN, FlowSpec, SR Policy
  and BGP-LS routes are neither taken nor sent, as unicast routes already were. One
  filter per direction counts for all families. Filters judge unicast routes only: one
  that rejects everything keeps unicast out and lets the other families pass, and one
  that names only unicast prefixes lets all other negotiated families pass unfiltered.
  Without `ebgp-require-policy`, nothing changes.

- **Routers that need to be upgraded together:** both ends of a BGP session with an
  `ao-key`, of an iBGP session between loopback addresses with BFD, of an OSPF link
  whose MTU is not 1500 and of an OSPFv3 link with authentication, and all wren routers
  of an OSPF NSSA. The changelog of
  [wren 0.7.0](https://github.com/Velstra/wren/blob/main/CHANGELOG.md) has the order,
  and the networks that OSPF, RIP, Babel and IS-IS advertise differently.

<!-- Open: the other steps of 1.1.0. -->

## Known limitations

- **EVPN does not carry traffic between boxes yet.** See the
  [handbook](handbook/routing.md#evpn-one-tenant-network-across-several-boxes).

<!-- Open: the other limits of 1.1.0. -->
