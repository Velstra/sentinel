# Sentinel 1.0.1 release notes

## Firewall: `to <zone>` fails closed

The external audit of 2026-11-27 (P0-2) showed that `to <zone>` could make an
**accept** reach every zone. The data plane matches one address end per rule, so
the compiler turns `to <zone>` into a destination match on that zone's static
subnets. Where it could not, 1.0.0 printed a warning and compiled the rule toward
every destination. Live, `from dmz to wan proto tcp port 8080 action accept`
with WAN on DHCP let the DMZ reach a LAN server.

1.0.1 refuses such an accept in `config check`, `commit`, the API and config-sync,
and names what to write instead:

- an accept naming `to` and `source` or `source-group`, `to firewall` included;
- an accept naming `to` a zone without a static address (DHCP, PPPoE, none);
- an accept without `proto` (a zone default) naming `to`;
- a `source-mac-group` accept naming `to`, `destination` or `destination-group`.

Unchanged: a drop/reject that these cases widen still applies toward every zone,
which denies more than written, so it stays a warning. A narrowed accept also
stays a warning: `to wan` on a static uplink matches only the WAN segment.
Admission already refuses new deny rules toward a zone (1.0.0). Two drop/reject
rules that share a data-plane key and differ only in `family` or `direction` are
now enforced as one entry covering both. Before, the second one's scope fell to
the zone default.

### Before you upgrade

Run the 1.0.1 CLI against the saved configuration off-box:
`sentinel config check appliance.toml`. Each refusal names the rule and the
replacement (see [the destination zone](handbook/firewall.md#the-destination-zone)).
Rewrite them as follows. A destination exclusion only wins when its prefix is at
least as long as the rule's source prefix: equal lengths go to the stricter
rule, and a longer source prefix wins.

| Refused rule | Rewrite |
|---|---|
| `from Z to Y` plus `source S` (`Y` is not this box) | keep `to Y` and drop `source`, which admits all of `Z` toward `Y`'s subnets; or keep `source S` without `to` and add, for the same port, a drop rule with `destination` set to each other zone's subnet |
| `from wan source S to firewall port 22` (management) | two rules: `from wan source S proto tcp port 22 accept`, plus `from wan destination <subnet> proto tcp port 22 drop` for each internal subnet |
| `from Z to Y` where `Y` has no static address | drop `to`, then add a drop rule for the same port with `destination` set to each subnet that must stay closed |
| `from Z to Y accept` without `proto` | drop `to` (the zone default reaches every zone), or replace it with per-port rules |
| a `source-mac-group` accept with `to`/`destination` | remove them |

### A box that boots 1.0.1 with such a rule saved

The box boots **exactly as 1.0.0 enforced the rule**. The compiler never
honoured the `to` it could not enforce, so the boot drops that `to` and the
compiled policy stays byte-identical. No connectivity is lost (management
included), nothing is admitted that 1.0.0 did not admit, and an HA pair
upgrades warm. A LAN that reaches the Internet through `from lan to wan
accept`, or through `from lan to wan proto tcp port 443 accept` with WAN on
DHCP, keeps working after the update. No refused accept is left out at boot,
whether it is a management rule or not. Only `commit` and `config check`
refuse it. Until the rule is fixed, 1.0.1 warns about it in every place
an operator looks:

- an `error:` line per rule in the boot journal (`journalctl -b -u sentinel-boot`);
- `sentinel show system` and the `configure` banner:
  `SAVED RULES THIS VERSION REFUSES: …`;
- `boot_warnings` in `GET /api/v1/status`, for a signed-in caller.

A `configure` session shows those rules as written. Any `commit` is refused
until each one is fixed or deleted, and `save` refuses to keep them in their
booted form. Once a session commit has gone through, the warning clears.

### Residual exposure (1.0.0, and 1.0.1 until such a rule is fixed)

These enabled `accept` rules with proto and port, in traffic arriving through
the `from` zone, admit the following on that protocol and port. More specific
deny rules still win; port-forwards are unaffected.

- `to <zone>` together with `source`/`source-group`: that source is admitted
  toward **every destination behind the box and the box itself**, not only
  toward the named zone. This includes `to firewall`: a management rule such
  as `from wan source S to firewall port 22` also admits S to port 22 on every
  host behind the box.
- `to <zone>` where the zone has no static address (DHCP, PPPoE, none): the
  **whole `from` zone** is admitted toward every destination. Example: with WAN
  on DHCP, `from dmz to wan port 8080` admits the DMZ to port 8080 on the LAN.
- an accept without `proto` naming `to`: the `from` zone's default is accept
  toward **every zone**, not only the named one.
- a `source-mac-group` accept naming `to`/`destination`: the device is admitted
  toward every destination.

Separately, in 1.0.0 two drop/reject rules on the same data-plane key that
differ only in `family` or `direction` enforced just one rule's scope; the
other's fell to the zone default. 1.0.1 enforces both scopes in one entry,
for saved configurations as well. The compiled policy of such a configuration
changes, so it cannot upgrade an HA pair warm. Among the 151 configurations
checked, none is affected.

An HA member running 1.0.1 refuses a synced configuration from a 1.0.0 peer
that holds such a rule. Fix the rules on the 1.0.0 member before the rolling
upgrade.

## Upgrade compatibility: the compiled policy is unchanged

`compile/upgrade_identity_tests.rs` compiles every configuration found in the
1.0.0 tree: 151 from the examples, the docs, the NixOS checks and the unit-test
fixtures. 11 of them are now refused at commit. The test compares each result
with what 1.0.0 compiled, through the boot path and, while still valid, through
the strict path. All are byte-identical. The HA policy fingerprint, which a
standby compares before it imports connection state, is computed from that
document.

## Routing: a warning before wren restarts

Wren applies static-route changes on a reload. Any other routing change
restarts it, which resets BGP/OSPF/BFD sessions and briefly withdraws their
routes; on an HA pair the master also hands over. `compare` and `commit`, on
the CLI and in the console, now print a warning when a change does this.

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
