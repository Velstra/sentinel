# Sentinel 1.0.1 release notes

Sentinel 1.0.1 is a maintenance release of 1.0. Everything that changed is
listed in the
[changelog](https://github.com/Velstra/sentinel/blob/main/CHANGELOG.md); this page
says what an operator has to know **before** upgrading.

## Known limitations

- **HA state sync and the witness exchange are not encrypted.** Configuration
  sync runs over TLS. The connection state sync (VCS2) and the witness and
  lease exchange are mutually authenticated, and every frame carries an
  HMAC-SHA256 tag, but they travel in the clear: flow tuples, NAT bindings,
  SYN-proxy state and WireGuard peer endpoints can be read on the path. Run
  them only over a dedicated cable or VLAN, or inside a tunnel such as
  WireGuard ([HA handbook](handbook/ha.md#the-ha-link-is-authenticated-not-encrypted)).
- **A commit that changes the data plane briefly stops traffic.** Every such
  commit closes the configuration gate on each member that applies it. While
  the gate is closed, every attached link drops all packets: forwarded traffic,
  ARP and neighbour discovery, and the member's own BGP, VRRP and WireGuard
  traffic. That lasts milliseconds for an ordinary change (about 20–30 ms for
  up to 4,500 changed rule entries in our tests) and, by estimate, a few tenths
  of a second for a change to an address set with tens of thousands of
  prefixes. TCP recovers by retransmission. A WireGuard handshake lost in the
  window is retried after 5 s
  ([HA handbook](handbook/ha.md#configuration-writes-on-either-member)).
