# Sentinel 1.0.1 release notes

Sentinel 1.0.1 is a maintenance and security release of 1.0. It closes the
findings of the external production-readiness audit of 2026-11-27 that a
fail-closed check or a small fix can close (identifiers `P0-…` and `§…` are the
audit's), moves the appliance to the Linux 6.18 longterm kernel, and ships the
glibc, kernel and other backports in every part of the image. Redesigns the
audit asked for are planned for 1.1 (see [Known limitations](#known-limitations)).
Everything that changed is listed in the
[changelog](https://github.com/Velstra/sentinel/blob/main/CHANGELOG.md); this page
says what an operator has to know **before** upgrading.

## Before you upgrade

1. **Check the saved configuration with the 1.0.1 CLI first**, off-box:
   `sentinel config check appliance.toml`. 1.0.1 refuses two things 1.0.0
   accepted: firewall accepts whose `to <zone>` 1.0.0 widened toward every zone
   ([below](#firewall-to-zone-fails-closed)), and secrets saved as the
   redaction marker `__redacted__` ([below](#secrets-in-the-api-and-the-console)).
   The box boots with either one saved ([the rule](#a-saved-configuration-101-refuses-still-boots)),
   but no `commit` goes through until each is fixed.
2. **HA pairs: fix refused rules on the 1.0.0 member first.** A 1.0.1 member
   refuses a synced configuration from a 1.0.0 peer that holds such a rule.
   Fix the rules on the member that still runs 1.0.0, let it sync, then do the
   rolling upgrade. The compiled policy is unchanged otherwise, so the pair
   upgrades warm ([upgrade compatibility](#upgrade-compatibility-the-compiled-policy-is-unchanged)).
3. **Rotate secrets 1.0.0 may have exposed.**
   - A secret that a 1.0.0 `PUT /api/v1/config` stored as `__redacted__` (an
     SNMP community, a PPPoE or OpenConnect password) was a publicly known
     value: set it again, and change it on the other side too.
   - A WireGuard pre-shared key or TOTP seed made with `generate` through the
     1.0.0 console or API is in the API's journal (`journalctl -u sentinel-api`).
   - 1.0.0 showed every read-write account the other accounts' password hashes
     and TOTP seeds, and every VPN, AAA and routing key. Where read-write
     accounts are not all trusted with those, rotate them.
4. **Accept the management certificate once more in the browser.** The
   automatic certificate is reissued at the first start, with the same key
   ([below](#management-certificate)).
5. **HA with a witness: upgrade the witness too.** The default witness-mode
   lease is now one second ([below](#ha-a-sole-member-keeps-its-vips)); a
   member honours the shorter of its own and the witness's lease.
6. **Keep console or out-of-band access for the first boot**, as for every
   update. A NIC bound by `hw-id` now takes its configured name at boot
   ([below](#interfaces-hw-id-names-at-boot)); if a 1.0.0 box came up with
   its addresses on the wrong cards, 1.0.1 moves them to the cards the
   configuration names.

## A saved configuration 1.0.1 refuses still boots

Where 1.0.1 refuses something 1.0.0 saved, the box still **boots and runs as
1.0.0 did**, and says so until it is fixed. Only `commit`, `save` and
`config check` refuse it. This holds for a refused firewall accept (P0-2) and
for a secret saved as the redaction marker (P0-5a). The warning is in the boot
journal (`journalctl -b -u sentinel-boot`), on the console at boot, in
`sentinel show system` and the `configure` banner, in `sentinel config check`,
in `boot_warnings` of `GET /api/v1/status` and on the web console's dashboard.
Once a commit with the fixes has gone through, the warning clears.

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

### Rewrite refused rules before you upgrade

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
- `boot_warnings` in `GET /api/v1/status`, for a signed-in caller, and the
  web console's dashboard.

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
upgrade ([before you upgrade](#before-you-upgrade)).

## Secrets in the API and the console

- **A read-then-write keeps the secrets** (P0-5a). `GET /api/v1/config` returns
  every secret as `__redacted__`, and 1.0.0's `PUT /api/v1/config` stored that
  word as the new secret. Every write door now reads the marker as "keep the
  secret that is there" (list entries are matched by name, address, server or
  public key). A marker with no secret behind it is refused with its path, and
  no commit is admitted while any secret reads as the marker. A box that 1.0.0
  saved that way boots and runs on it, names the secret
  ([the rule above](#a-saved-configuration-101-refuses-still-boots)) and needs
  it set again before the next commit.
- **Accounts see no secrets** (P0-5b). Every account, local or from RADIUS,
  TACACS+ or LDAP, now reads every secret as `__redacted__` in the
  configuration document, `show configuration` and the console. Only the
  machine credential reads cleartext. Editing is unaffected.
- **A generated secret is shown once.** A WireGuard pre-shared key or TOTP seed
  made with `generate` is returned once, in the response of the commit that
  made it: the console shows it with a "copy now" note and the CLI prints it.
  No later read shows it, and the API no longer writes it into its journal.
  A key generated through the console can no longer be read back over the API
  later: copy it when it is shown.
- **LDAP sign-in race** (P0-5c). Concurrent LDAP sign-ins shared one
  bind-password file, so a sign-in with a wrong password could bind with
  another sign-in's correct one. Each bind now has its own exclusive 0600 file.

## IPS auto-block

With `block-on-alert` on, a forged alert source could blackhole the default
gateway, a DNS upstream, a BGP or HA peer or the box itself (§4.4). Hosts the
configuration names are never blocked automatically, at most 30 new blocks are
taken a minute, and every block still expires after `block-duration`. Blocking
remains opt-in. Management networks you connect from, and hosts reached by
name, still belong in `never-block`
([services handbook](handbook/services.md)).

## Interfaces: `hw-id` names at boot

A NIC bound by `hw-id` now takes its configured name on every boot, before the
network starts (P0-1). 1.0.0 renamed nothing: on a Q35/UEFI cloud with
predictable names the boot failed health and was retried until the image's
tries were spent, and with kernel `eth*` names whose bindings swap, it came up
healthy with the addresses on the wrong cards. A failed rename undoes every
rename of that boot. Two interfaces with the same `hw-id` are refused. A
commit still does not rename a NIC that is up; the rename happens at the next
boot ([interfaces handbook](handbook/interfaces.md)).

A boot that fails health only because a configured NIC is absent is no longer
retried when there is no other blessed image to fall back to. The box stays
up, unblessed, and says on the console what to fix.

## First boot from a local config drive

An unseeded box now imports its first configuration from a local seed medium
(§2.3): `appliance.toml` from a NoCloud seed (label `cidata`), or from an
OpenStack config drive (`config-2`) an appliance document, else the SSH keys
and hostname of `meta_data.json`, which gives a minimal box reachable over SSH.
No metadata service is contacted, a refused document is never partly applied,
and a saved configuration is never replaced
([building images](building/images.md#provision-the-first-boot-from-a-config-drive)).
The NixOS option `services.velstra.importDatasource = false` turns it off.

The installer's wizard now saves the configuration it seeds crash-safe, with
mode 0640 root:wheel, and reads it back. 1.0.0 wrote it world-readable (0644),
password hash included. On a box installed with 1.0.0, check that
`/var/lib/sentinel/appliance.toml` is not world-readable
(`chmod 0640 /var/lib/sentinel/appliance.toml` if it is).

## Management certificate

A new automatic management certificate is ECDSA P-256 and valid for 397 days.
1.0.0 minted RSA-2048 for ten years, which browsers refuse as
`ERR_CERT_VALIDITY_TOO_LONG`. An existing automatic certificate is **reissued
at the first start of 1.0.1 with the same key**, so config-sync pins stay
valid, but a browser exception for the old certificate has to be accepted once
more. A running API renews it 30 days before it expires, without a restart;
`systemctl reload sentinel-api` renews it now and fails when renewal fails.
Operator certificates are never replaced.

## Service hardening

- The long-running services (`sentinel-api`, `link-watch`, `ha-watch`,
  `ids-watch`, SNMP, IDS, broadcast relay, captive portal, NAT-PMP, remote
  syslog, mDNS, DHCP relay and DHCPv6, DNS64, dynamic DNS, ACME) ran as root
  with every capability. Each now has a capability bounding set limited to
  what it uses, `NoNewPrivileges` and a read-only view of the system.
  `sentinel-api` keeps what configuration apply needs, pending a privileged
  helper (1.1).
- `haproxy -c` never ran under the API or the boot service, because the binary
  was not pinned, so a reverse-proxy reload went ahead unchecked. It is pinned,
  and a reload nothing could validate is refused. `getent`, `dmsetup` and
  `swapoff` are pinned too.
- Management-transaction recovery no longer starts a unit every second
  (86,400 a day, §5.1): the transaction journal starts it.
  HA config-sync delivery no longer starts a unit every second while a peer
  is away: one worker retries until the outbox is empty. A configuration
  warning, such as IDS `block-on-alert` without `never-block`, is logged once
  per configuration instead of every two seconds.

## Image, kernel and CVE gate

- **Linux 6.18.65**, the other longterm series (kernel.org end of life
  December 2028), replaces 6.12.118. Against the kernel CNA's records it has
  92 open CVEs that reach the shipped configuration, where 6.12.119 has 133.
  The kernel leaves out subsystems the appliance never uses and whose code
  carried open High/Critical CVEs: the NFS server, ksmbd, the SMB client,
  F2FS, Bluetooth, KVM, I3C, InfiniBand and the Intel Xe GPU driver.
- **The backports reach every part of the image.** `getent` and the locale
  archive are rebuilt from glibc 2.42-113. The initrd inside the signed UKI
  and the installer ISO now carry the same backports and kernel as the system:
  1.0.0's UKI initrd still ran glibc 2.42-103 and krb5 1.22.2, and its ISO
  booted Linux 6.18.63 with 15 packages below the security floor.
  `checks.initrd-security-floor` and `checks.iso-security-floor` hold them to
  the floor, and `checks.iso-boot` boots the shipped ISO file.
- The signed disk image references no store path outside itself.
- The release CVE gate credits a patch only to the store paths it was built
  into (1.0.0 credited glibc 2.42-113's patches to `glibc-locales-2.42-103`),
  blocks a High/Critical match without a fix until a reviewed waiver records
  the decision, and fetches and verifies vulnix's NVD data itself: in 1.0.0 a
  vulnix that failed without output counted as no findings
  ([vulnerability scan](building/vulnerability-scan.md)).
- The data plane verifies its eBPF programs on several threads at start-up
  (fabric 2e515a8), which shortens every agent (re)start on 6.18.

## HA: a sole member keeps its VIPs

With 1.0.0's witness-mode defaults (a 250 ms lease, an 80 ms exchange budget),
a member whose partner was down dropped its VIPs and took them again under a
new term whenever its data plane, routing daemon or host stalled for more than
about 170 ms, so a loaded box flapped every few seconds while it was the only
member. The default witness-mode lease is now 1000 ms with a 250 ms exchange
budget. A takeover after a member dies therefore takes up to about a second
longer. Explicit `lease-ms` and `io-timeout-ms` values are kept;
`lease-ms 250` and `io-timeout-ms 80` restore the old timing. Two-node mode
keeps 250/80 (see [Known limitations](#known-limitations);
[HA handbook](handbook/ha.md)).

Witness mode: after the witness returns from an outage, the members take
ownership up to 0.75 s later than in 1.0.0 (the witness waits out the longer
1000 ms lease before its first grant); during a witness outage they keep
forwarding 0.75 s longer. A witness outage over a second costs the same as
before.

## Routing: a warning before wren restarts

Wren applies static-route changes on a reload. Any other routing change
restarts it, which resets BGP/OSPF/BFD sessions and briefly withdraws their
routes; on an HA pair the master also hands over. `compare` and `commit`, on
the CLI and in the console, now print a warning when a change does this.

## Upgrade compatibility: the compiled policy is unchanged

`compile/upgrade_identity_tests.rs` compiles every configuration found in the
1.0.0 tree: 151 from the examples, the docs, the NixOS checks and the unit-test
fixtures. 11 of them are now refused at commit. The test compares each result
with what 1.0.0 compiled, through the boot path and, while still valid, through
the strict path. All are byte-identical. The HA policy fingerprint, which a
standby compares before it imports connection state, is computed from that
document.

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
- **Destination-zone rules are fail-closed, not complete.** The data plane
  matches one address end per rule, so a rule cannot yet say "from this
  source to that zone"; 1.0.1 refuses what it would widen. True 5-tuple and
  egress-zone rules are planned for 1.1.
- **Any routing change but a static route restarts wren**, which resets
  BGP, OSPF and BFD sessions (1.0.1 warns before it). A hitless reload is
  planned for 1.1.
- **IPS auto-block cannot tell a forged source from a real one.** It protects
  the hosts the configuration names and is rate-limited; blocking only
  sources of established connections is not possible from Suricata's alert
  records.
- **Two-node HA (no witness) still drops the VIPs of a sole member on a
  stall** of its agent or routing daemon over about 170 ms: its lease cannot
  grow inside the two-node timing budget. Use witness mode where HA must ride
  out a loaded host; the fix is planned for 1.1.
- `sentinel-api` still runs with broad privileges for configuration apply;
  the privileged-helper split is planned for 1.1.
- Serial-console setup of an unseeded box (no config drive, no seed) is not
  available yet.
- The base is NixOS 26.05; the move to NixOS 26.11 is planned as 1.0.2.
