# Changelog

## [Unreleased]

## [1.1.1] — 2027-01-03

See the [1.1.1 release notes](docs/src/release-notes-1.1.1.md) for what to do before upgrading.

### Fixed

- A bond with a zone is closed until the firewall holds it. `sentinel show
  interfaces` names a bond that waits. After a boot, IPv4 over the bond starts one
  to two seconds after the bond is up.
- A disabled bond is closed, and its member cards stay down.
- The firewall starts on a high-availability member that has a bond.
- A commit that changes a bond and adds a card to it puts the card in the bond.

### Security

- **OpenSSL 3.5.9 with the six CVE fixes that wait for 3.5.11.**
  CVE-2026-120664, CVE-2026-95690, CVE-2026-133887, CVE-2026-72896,
  CVE-2026-107495 and CVE-2026-136763 are applied to the pinned 3.5.9, one
  patch per CVE from the OpenSSL 3.5 branch. 3.5.11 is not released yet.
- **SQLite 3.54.1 with the upstream fix for CVE-2026-159452**, a flaw in full-text
  search (FTS5). Nothing in the image uses full-text search.
- **Multipath TCP is off by default** (`net.mptcp.enabled = 0`) on the appliance
  and in the installer. Nothing in Sentinel uses it.

### Release pipeline

- **The image CVE gate's kernel baseline names five more matches for 6.18.71**,
  four in amdgpu and SMB Direct, which the appliance kernel does not build,
  and one in MPTCP, which has no 6.18 fix yet and is off by default. The waiver
  for CVE-2021-26720 (avahi) is gone: no finding carries it any more.

## [1.1.0] — 2026-12-29

See the [1.1.0 release notes](docs/src/release-notes-1.1.0.md) for what to do before upgrading.

### Added

- **Shortest path bridging (IEEE 802.1aq), experimental** (`protocols spb`).
  A bridge runs SPB as its own IS-IS instance: backbone ports
  (`interface <if> metric|port-id`), SPBM B-VIDs and SPBV Base VIDs
  (`bvid <vid> mode spbm|spbv`, `ect`, `spvid`), I-SID services
  (`service <isid> bvid|transmit|receive`), SPBV addresses
  (`spbv-mac <mac> vid`), identity and timers (`system-id`,
  `bridge-priority`, `sp-source-id`, `mt-id`, `area`, `hello-interval`,
  `hello-multiplier`, `max-lsps`) and the IS-IS authentication schemes
  (`auth-type`, `auth-key`, `auth-key-id`). The System ID defaults to the
  `mac`, else the `hw-id`, of the SPB port whose name sorts first, and every
  commit warns until it is pinned. Customer ports, whole or one
  VLAN, join a service or an SPBV Base VID with `attachment <if> [vid <n>]`.
  `unicast-entries`, `multicast-entries` and `learned-macs` size the data
  plane's forwarding tables.
  `sentinel show spb [adjacency|database|fdb|path]` and the console's
  Routing → SPB page show the bridge. Commit refuses everything the routing
  daemon and the agent would refuse, under the CLI's names, plus an SPB port
  that is an IS-IS interface, undeclared or in a zone, a backbone port whose
  MTU has no room for the backbone header (22 bytes for SPBM, 4 for SPBV),
  and SPB on an HA pair or with config-sync peers (members would share one
  System ID), and SPB without a zoned interface for the agent's firewall.
  SPB ports run promiscuous, since they receive frames for other stations'
  addresses. An SPB port is no way into the bridge: commit refuses
  addresses and every other layer-3 setting on it, it has no IPv6 and
  answers no ARP, and the nftables table `sentinel_spb_isolation` drops IP
  and ARP on it at the host's input, forward and output hooks. If that
  table cannot be installed, a commit fails; a boot continues with the SPB
  ports held down and `show spb` says why. A port taken out of SPB gets a
  fresh link's kernel parameters back at once. An SPB port must be a
  physical port, not a bridge, bond, VLAN or tunnel device. Without
  these, a customer could reach SSH and the console through an SPB port,
  which has no zone and so no firewall. The feature lists of the pinned
  wren and agent are compiled into the binary as well as set by the
  wrapper, so a sentinel run without its wrapper still refuses SPB on an
  image that cannot run it. An image
  whose routing daemon predates SPB refuses `protocols spb`; one whose agent
  predates it runs the control plane only and refuses attachments and table
  sizes.
  The fabric pin moves to c9ebfac.

- **SPB region settings and the agreement protocol** (`protocols spb`).
  - `mcid-name`, `mcid-revision` and `spvid-pool` describe the SPT region and
    must be the same on every bridge. A link to a bridge that sends another
    MCID stays SPB operationally down; `mcid-check ignore` stops the
    comparison.
  - `digest-convention` selects what waits after a topology change until the
    neighbour has computed the same topology, so that no transient loop
    forms: multicast and unicast (`loop-free-both`, the default), only
    multicast (`loop-free-mcast-only`), or nothing (`off`).
  - `sp-source-id auto` and `bvid <vid> spvid auto` let the routing daemon
    allocate the value.
  - Unset options render nothing, and saved configurations keep loading. An
    `spvid` outside the default pool (3600–3999) is accepted with a warning
    at every commit.
  - **Upgrading a region:** an earlier wren sends an all-zero MCID, so a link
    between an upgraded and a not yet upgraded bridge stays SPB operationally
    down unless `mcid-check ignore` is set on the upgraded one until the last
    bridge is done. A neighbour that sends no topology digest is not held
    back.
  - An image whose routing daemon knows SPB but not these options refuses
    them at commit.

- **Register with a fabric controller as a fabric host** (`[fabric]`,
  Velstra/sentinel#2). A fabric controller programs an EVPN-learned MAC only
  when its VTEP is a host it knows. The appliance now registers itself
  (`AddHost`) over mutual TLS: the VTEP address, underlay link and
  encapsulation come from `[evpn]`, and the underlay MAC is read from the
  link before each attempt. Registration runs in `sentinel-fabric.service`,
  never on the commit path. It retries an unreachable controller with
  backoff (5 s to 300 s), asks again every 300 s after a refusal, registers
  again at once when what it sends changes, and re-registers every
  `reassert-interval` (default 600 s) so a controller that restarted without
  persistence learns the host back. `sentinel show fabric` and the console's
  EVPN page show the state, the last success and the last error. Commit
  warns about an identity file the service could not use. Endpoints must be
  `https://`. An SRv6 EVPN transport is refused for now, and so is a VTEP
  that is a VRRP virtual address: each HA member registers its own host and
  needs a VTEP of its own. `[fabric]` stays on each HA member and is out of
  a fleet controller's reach. Taking configuration from the controller
  (`WatchConfig`) is not part of this, by maintainer decision:
  controller-driven changes stay with fleet management. Deleting `[fabric]`
  does not remove the host from the controller.

- **A refused first-boot seed says why on the console.** A document on a
  NoCloud seed or a config drive that failed validation left the box on the
  first-boot setup, which only said that there was no configuration; the
  reason was in the journal, out of reach on a box without a network. The
  setup, the login prompt and `sentinel show system` now give the device, the
  file and the error, also for a document that is not valid TOML or cannot be
  read, and for user data that was passed over when the metadata did not
  configure the box. The login prompt, which anyone can read, leaves out
  every configured value. The message stays until a configuration is committed.
  It never carries a secret, and neither does the journal any more: a TOML
  error used to log the line it was on, which could hold a key or a password.

- **OSPF with a neighbour of a larger MTU** (`protocols ospf mtu-ignore`, also
  under `ospf3`), for the router with the smaller MTU. Without it, such an
  adjacency stays in ExStart or Exchange.
- **OSPFv2 can keep the further subnets of an interface to itself**
  (`protocols ospf secondary-subnets false`). By default it advertises all.
- **A cost per Babel link** (`protocols babel interface <if> rxcost <n>`, default
  256). The console has it under Routing → Babel → Link costs.
- **`delete protocols babel interface <if>`** takes one interface out of the list.
- **Limits for Babel** (`protocols babel max-neighbors`, `max-routes` and
  `max-routes-per-neighbor`, default 1024, 400000 and 100000). What goes beyond
  them is ignored and logged.
- **A BGP session can outlive a short link failure**
  (`protocols bgp fast-external-failover false`). By default, the session with a
  directly connected eBGP neighbour ends when its link goes down.

- **Multihop BFD (RFC 5883) for BGP neighbours behind other routers.**
  `protocols bgp neighbor <ip> bfd-multihop` and `bfd-min-ttl`, and the timing
  under `protocols bfd multihop` (`min-tx`, `min-rx`, `detect-mult`). Without
  `bfd-multihop` the kind follows from the BGP session. Commit warns about a
  multihop session without a key, and names UDP 4784 in the firewall lines that
  it prints for one.

- **Further links for EVPN tunnel packets** (`evpn additional-underlay-interface <if>`).
  The box unwraps them on the `underlay-interface` and on the ones named here,
  and drops them everywhere else, also in the zone of the underlay. Name only
  networks between your own machines: whoever can send from a peer's address
  there can put frames into any segment. `commit` warns when such a link has
  clients, and refuses the port of an instance and an interface without a zone.

### Changed

- **The firewall filters VPN clients and PPPoE subscribers.** The zone of
  `vpn openconnect`, and the new `zone` of `services pppoe-server`, apply to
  what the people send who log in there. The zone needs no interface of its
  own, and a rule `to` it means their addresses. Without a zone the default
  action of the firewall holds: **with `drop` they reach nothing after the
  upgrade until a zone and rules accept it.** `commit` says so; the
  [1.1.0 release notes](docs/src/release-notes-1.1.0.md#before-you-upgrade) say
  how to prepare. A session starts only once the firewall is active on its link,
  and is refused while the firewall does not run. A client can send only from
  the address of its session, whatever `source-validation` its zone has.
- **The PPPoE server takes at most 512 sessions**, and their links are called
  `sub0`, `sub1` and so on instead of `ppp0`.
- **A login brings the box no address of its own any more.** The links of VPN
  clients and PPPoE subscribers had a random link-local IPv6 address each. Now
  they have only the server's address, which the firewall knows before the first
  login. IPv6 is off on them, and the PPPoE server no longer negotiates it;
  neither server ever gave anybody an IPv6 address to use.
- **The OpenConnect server is ocserv 1.6.1**, from 1.4.1. A `pool` with a /31
  gives one client an address now; the server has the first of the two.
- **What a VPN client talks to runs without privileges**: as the user
  `sentinel-ocserv`, with no capability and only the system calls that serving
  a client takes. No login may have that name.
- **`commit` warns before the rules `to` a local zone fill the firewall's
  tables.** Each takes an entry for every address of the box. Too many are
  refused, as before; now a commit also says when fewer than eight more
  addresses would fit.
- **The handbook says which way a zone's default works.** `default-action` and
  `block-icmp` judge what arrives through the zone, not what other zones send
  to it.
- **`commit` no longer recommends the zone default for a refused drop rule with
  `direction out` or `both`.** It names what the rule needs, and the zones to
  close instead.
- **iBGP between loopback addresses uses multihop BFD**, on UDP 4784 instead of
  3784. Upgrade both ends together and change their firewall rules, or set
  `bfd-multihop false` on the neighbour. While the ends differ, BFD stays Down
  and BGP keeps running on its hold time.
- **A server certificate of the local CA without `subject-alt-name` carries its
  common name as one**, if that is a host name or an address. Clients look for
  the host there. A certificate that exists is kept as it is; see the
  [1.1.0 release notes](docs/src/release-notes-1.1.0.md#before-you-upgrade).
- **A server certificate that names its host only in the common name is refused**
  where the box fetches something over HTTPS (curl 8.24.0). Issue it again with a
  subject alternative name before the upgrade; the same notes say how.
- **The routing daemon takes a late or replaced link itself.** A link that gets
  its carrier or address after the start, one that does not exist yet, a PPPoE
  line that dials in anew and a link that a commit makes anew come into use
  without a restart, so the other neighbours and sessions stay. On an HA pair
  the virtual addresses stay where they are. `sentinel-routing-watch` is gone.
- **The routing daemon is wren 0.7.0.** What changes on the wire is in its
  [changelog](https://github.com/Velstra/wren/blob/main/CHANGELOG.md), what to do
  first in the [1.1.0 release notes](docs/src/release-notes-1.1.0.md#before-you-upgrade).
- **The handbook says that EVPN carries no traffic between boxes yet**, and
  `commit` warns about it when an `instance` or `ip-vrf` is configured.
- **The handbook says when a connection of a newly blocked address can go on.**
- **A VLAN whose zone cannot be enforced on its bond is refused because of a
  card as well.** The firewall does not run in the driver of the bond if a member
  is a virtio card without mergeable receive buffers, a `hv_netvsc` or `vmxnet3`
  card, or one whose driver has no native XDP. The zone of the bond then judges
  the traffic of a VLAN first, so a commit with different zones there is refused,
  or undone if only the firewall can tell. A member that is not there yet is
  judged when it appears.
  **Upgrading:** a saved configuration like that still boots, with a message in
  the journal or in `show system` and `configure`.
- **With `ebgp-require-policy true`, an eBGP neighbour needs an `import` and an
  `export` policy for EVPN, FlowSpec, SR Policy and BGP-LS as well.** Without
  one, no route of these families passes in that direction. `commit` names the
  neighbours. See the [1.1.0 release notes](docs/src/release-notes-1.1.0.md#before-you-upgrade).
- **A commit with a static route that cannot be used is kept, and names the route.**
  With an uplink out of order, a commit that added or changed a static route over
  it waited 30 seconds and was rolled back. Now the CLI prints a warning with the
  route and the reason, and the console shows it next to "Keep change". The route
  is added as soon as its next hop can be reached. A mistyped next hop gives the
  same warning. While a static route is missing it is not redistributed, and a
  learned route for the same destination is used. The warning is also in the
  journal, and a peer that receives the configuration by config-sync reports its own
  missing routes to the sender's journal.
- **A rolled-back commit keeps routing sessions where it can.** If nothing but static
  routes differs, the rollback reloads the routing daemon. If other routing settings
  or interfaces differ, it restarts it. If the reload fails, it restarts it once and
  says so; the same holds when `commit-confirm` reverts. If the routing daemon is not
  running after a rollback, the error message says so.
- Contributions now use the Developer Certificate of Origin (DCO) instead of
  a CLA: sign off each commit with `git commit -s`. The draft `CLA.md` and its
  workflow are removed; a `DCO` check verifies sign-offs on pull requests.
- **`commit` refuses a BFD key that cannot be used**, under `protocols bfd` and on
  a BGP neighbour: a type without a key, a key or key id without a type, an
  empty key, and a `simple` key over 16 bytes. A saved configuration that holds
  one still boots. BFD then runs without that key, as before, and `show system`
  and the journal name the setting. Until the key is fixed, every change is
  refused. In an HA pair an upgraded member does not take a synchronized
  configuration that holds such a key: fix it on the member that sends it,
  best before the upgrade.

- **Component updates.** nixpkgs moves to nixos-26.11 of 2026-12-27: HAProxy
  3.5.2 and wpa_supplicant 2.12.2. Newer than nixpkgs: Suricata 8.0.9 and
  Unbound 1.26.3. dnsmasq, tayga, lldpd, Net-SNMP and dnsproxy keep their
  versions and get fixes upstream made after them. Linux stays at 6.18.71, the
  newest 6.18 longterm release.

### Fixed

- **Console: "New" for a virtual router group no longer misses a click.** The HA
  page made the button live before it had drawn the forms above it, which then
  moved it. It now draws them first.
- **Console: a form in use is no longer emptied when a page finishes loading**,
  on any page. What was typed stays until it is staged; "Reload this page" at the
  top brings the saved settings back.
- **`services dns dnssec yes` can be committed with a LAN resolver.** dnsmasq had
  no trust anchor and refused to start, so every such commit failed and was
  rolled back. It now uses the root keys it ships. A `cache-size` below 150,
  with which it does not start either, counts as 150 while DNSSEC is on. A box
  that boots with an old clock still resolves names and finds its time servers;
  with `secure-upstream` names resolve once it has the time.
- **Rules with a schedule keep to it after a reboot.** The timer that opens and
  closes them ran only after a commit, so after a reboot they stayed as they were
  at boot, and the boot judged their windows in UTC instead of the configured
  time zone. The timers that refresh domain and feed groups, check VPN user
  groups against the open sessions and record metrics did not run after a reboot
  either.
- **The appliance's own DNS lookups use the configured upstreams after a reboot
  too.** Its resolver starts before the configuration is applied and was not told
  about it, so until the next commit that changed the DNS settings it asked the
  public servers it has built in, without DNSSEC. Clients on the LAN were not
  affected.
- **Console: settings with a name of several words were shown as unset** and
  could not be cleared: BGP confederation and RPKI, PIM, route filters, serial
  console and history, and on an interface the settings under `offload`,
  `ethernet`, `ip`, `ipv6`, `dhcp` and others.
- **Console: OSPF and OSPFv3 interfaces with an area of their own**
  (`protocols ospf interface <if> area <id>`) are ticked in the list of
  interfaces and keep their area when the list is changed. The list showed the
  words `area` and `0.0.0.1` as interfaces, and a change staged them as such and
  dropped the area. `delete protocols ospf interface <if>` (also under `ospf3`)
  takes one interface out, and `delete … interface <if> area` returns it to the
  area of the section.
- **`delete system metrics enable`** works; it was offered and refused.
- **The CLI help of the HA timers names the defaults of each mode**: `lease-ms`
  is 1000 ms with a witness and 250 ms in two-node mode, `io-timeout-ms` 250 ms
  and 80 ms.
- **An update stays when the saved configuration holds something this version
  refuses at commit**, for example a BFD key that cannot be used. The box runs
  such a file as the boot always did, and the update was undone although
  everything worked. What the boot left out or replaced is named by
  `show system`, the console, the journal and once by the alert targets. An
  update is still undone if the file does not load or holds a setting the image
  does not know; the message names the setting.
- **Until the first commit after such a boot**, the firewall refresh, alerts,
  the health view, the update channel, telemetry, fleet check-in and a change
  with confirmation from the console refused the saved file. They read it as the
  boot applied it.
- **Routing daemon fixes from the new wren pin.**
  - IS-IS and SPB: a PSNP that acknowledges an LSP no longer makes the
    router send that LSP again. Two routers on a point-to-point link could
    resend the same LSPs to each other without end (ISO 10589 §7.3.15.2).
  - IS-IS and SPB: a database described in several CSNPs is split into
    ranges that no longer overlap, so no CSNP covers an LSP it does not list.
  - SPB: when two bridges claim one SPSourceID or SPVID, the bridge with the
    least Bridge ID keeps it (IEEE 802.1Q §27.10), and `show spb` names both.
  - IS-IS and SPB: after a restart of the routing daemon, which every routing
    commit causes, neighbours could keep the old LSP until its next refresh
    (up to 15 minutes). They now take the new one at once.
  - HA with a witness: a healthy member that restarted no longer stays fenced
    because the other one lost its data links or its agent but still talks to
    the witness. It takes over with an empty connection table after 10 s
    (`peer-silence-ms`). Update the witness together with both members.
  - HA with a witness: a commit that takes longer to apply than the lease no
    longer fences both members when the standby holds no state.
- **A boot stage that hangs no longer takes the console with it.**
  `sentinel-boot` had no time limit, and every login prompt, the network and
  the health check of a new image wait for it. It is now ended after ten
  minutes: the consoles get a login prompt, and an image on trial fails its
  health check and falls back to the other image.
- **A commit no longer gives up while the firewall agent is still loading.** On
  slow hardware the agent can need more than 15 seconds after a restart, and the
  commit was rolled back. It now waits up to 90 seconds as long as the same agent
  process runs, and says so after 15. If the agent has died, it still gives up as
  before.

## [1.0.9]

See the [1.0.9 release notes](docs/src/release-notes-1.0.9.md) for what to do first and before upgrading.

### Security

This release closes security faults of 1.0.0 to 1.0.8: a zone without effect on
some virtual network cards, links, VLANs and bonds with a zone that were not
filtered at times, untagged IPv6 on ports that only carry VLANs and that nothing
else in the configuration names, connections of listed addresses that went on,
TCP-AO keys whose last four characters did not count, and updates that were
refused after one was undone. The release notes say for each what was possible,
who is affected and what to check. They also list what is still open. The entries
below say what changed.

### Fixed

- **A zone holds on virtio cards without mergeable receive buffers.** On cards
  whose host does not offer them, and on bonds with such a card, the firewall was
  attached but saw no packets. It now runs in generic mode there, and on the cards
  of Hyper-V (`hv_netvsc`) and VMware (`vmxnet3`). The release notes have a command
  that shows whether a box was affected. **Upgrading:** on such a card the zone
  applies for the first time. Make sure before the update that it accepts your own
  access. A bond with such a card and the VLANs on it need the same zone.
- **An update that was undone no longer blocks the next one.** After the new
  image had used up its boot tries and the box was back on the previous one,
  every further update was refused, on the command line and in the console,
  because the failed image was still taken for the next to boot.
- **A tick list in the console keeps every entry.** Staging a form could drop
  entries its lists did not offer, even if nothing else was changed, and could
  change the order of the uplinks in a multi-WAN policy. The release notes name
  the lists and what to check. Such an entry is now listed and ticked, an
  interface or account that does not exist is marked as not declared, an
  unchanged list stays as it is, and the witness members are typed as addresses.
- **Console: `Apply` could stop working until the page was reloaded** when two
  applies overlapped, and on the dashboard it could be pressed again while one
  was still running.
- **An update stays on a box with a filled DNS, feed or VPN user group.** The
  check that makes an updated image permanent compares the running firewall with
  the saved configuration. It left out the addresses such a group is filled
  with at run time, so a healthy box failed it: the new image was given up after
  its boot tries, and the console refused to start an update. The runtime file
  now says which addresses it was rendered with, and the check uses those.
- **The console handles every secret setting alike.** Which settings are secrets
  now comes from the same list that read-only accounts are served by. Lists say
  "set", forms use a password field, and the review of a change shows dots. A
  form saved without touching such a field leaves it as it is.
- **Multi-WAN sets the default route after a boot.** The daemon starts
  before the uplinks have an address. It tried to set the default route once
  at that moment, discarded the error and did not try again until an uplink
  changed its state, so a box with healthy uplinks came up without a default
  route. The route is now set as soon as one uplink has a carrier, an address
  and a gateway, compared with the uplinks at least every five seconds and put
  back when it is missing. That also covers a boot with one cable out, a boot
  with no cable at all, and both cables out with one coming back: with no
  uplink up, one that has a link is used at once instead of after its `check
  rise`. An uplink that loses its carrier is left at once instead of after
  `check fail` checks, with or without health-check targets. The daemon logs
  every change and every route or rule the kernel refuses, and `show multiwan`
  lists every uplink, not only those probed in the last round.
- **Multi-WAN holds a failover beside a static default route.** On a box with
  multi-WAN and a static `0.0.0.0/0` without a metric (the setup wizard writes
  one for a WAN with a static address), both claimed the same place in the
  kernel, and the static route was written back every 15 seconds. A failover
  did not last: the default route returned to the uplink that had failed its
  check. Multi-WAN now decides, and the static route is a fallback, used only
  while no uplink has a link. The same goes for a `blackhole` for `0.0.0.0/0`:
  it discards traffic only while no uplink has a link. Such a route is
  installed with metric 4000, and a commit says so. A metric above 0 that you
  set stays and orders the route among the fallbacks; any metric stays behind
  multi-WAN. IPv6 routes, routes in a VRF and `show configuration` do not
  change. **Upgrading:** set check targets and priorities for the uplinks
  before the update, because a static default route without a metric no longer
  overrides them. Without check targets multi-WAN follows the priority, also
  onto an uplink that has a link but no internet, where 1.0.8 in effect
  followed the static route. Remote access to the box can be lost that way.
- **`commit-confirm` also goes back when an uplink is down.** If the
  configuration it returns to differs in static routes only and one of them
  needs an uplink that is down, the routing daemon refuses the reload. The box
  then stayed on the configuration that was not confirmed. The routing daemon
  is now restarted once in that case and takes the rest of the configuration;
  the route returns with the uplink. The journal says so. The same holds for a
  change in the console that is not confirmed.
- **OSPF finds its neighbours again after a link is replaced.** Some changes
  delete a link and make it anew under the same name: the id or the parent of
  a VLAN, the options of a bond or a bridge, the endpoints of a tunnel. The
  routing daemon stayed on the deleted link, and OSPF on it did not come back
  until the next restart. If a routing protocol names such a link, the commit
  now waits up to ten seconds for its addresses, restarts the routing daemon
  once and says so, also when the commit fails and the box goes back. All
  neighbours and sessions are gone for a moment.
- **OSPF, RIP, Babel and IS-IS come up on a link that is late.** They look for
  their interfaces when the routing daemon starts. A link without a carrier or
  address at that moment was left out until the next restart, and one that did
  not exist yet, such as a PPPoE line, ended the protocol on every interface.
  After a power cut a switch that boots slower than the box was enough. The
  same happened to a PPPoE line that dialled in anew. The routing daemon is now
  restarted when such a link has been usable for a few seconds; several at a
  time share one restart. All neighbours and sessions are gone for a moment
  then, so the same link causes at most one restart in ten minutes. It never
  happens during a commit or while `commit-confirm` waits. The journal of
  `sentinel-routing-watch` and `show system` name the link.
- **A bond notices a dead member without `mii-interval`.** An active-backup
  bond has no link monitoring in the kernel unless somebody asks for it, and
  the appliance did not: with the cable of the active member out, the bond
  kept sending into it. The links are now checked every 100 ms unless
  `mii-interval` says otherwise; `0` switches the check off. LACP bonds
  already had that interval from the kernel. A bond with `arp-interval` keeps
  its ARP monitoring alone: the kernel accepts only one of the two, and the
  handbook's example, which set both, gave no bond at all.
- **A commit warns about static routes that have no effect.** Wren holds one
  static route per prefix and VRF, and the last one in the configuration
  replaces the others, whatever their metrics and distances. A second default
  route with a higher metric looked like a backup and never took over. The
  configuration still loads. For a failover between uplinks use multi-WAN.
- **A PPPoE line with a zone waits for the firewall.** It is dialled once the
  firewall runs, and logs in only when the firewall is active on it, as other
  links with a zone do. If that takes longer than 20 seconds, the session is
  ended without a login at the provider and dialled again after a pause, which
  grows from 5 seconds to 5 minutes. The journal of
  `sentinel-pppoe@<interface>` and `show interfaces` say what a line waits for.
  **Upgrading:** such a line stays down while the firewall service
  (`velstra.service`) does not run. Setting or removing the zone of a PPPoE
  interface dials the line again once.
- **Wi-Fi and cellular links with a zone wait for the firewall.** They stay down
  until the firewall is active on them, as other links with a zone do, and so
  do the access point, the station and the modem connection. A card or a modem
  that is unplugged and returns waits again. `show interfaces` and the journal
  of the link's unit say what it waits for.
  **Upgrading:** Wi-Fi is off while the firewall service (`velstra.service`)
  does not run. Setting or removing the zone restarts the radio once.
- **A disabled Wi-Fi or cellular interface is off.** Its access point, station
  or modem connection went on running.
- **The zone of a VLAN judges its traffic on cards that take the tags off.** On
  such a card the zone of the parent did. Sentinel now switches `rxvlan` off on a
  card that has a zone and carries VLANs, and on the members of such a bond, also
  when a card was unplugged and returns. If a card cannot switch it off, the
  commit and the boot say so and name the VLANs. `offload rxvlan true` keeps it
  on, with a warning.
  **Upgrading:** rules, blocks and masquerading of the zone of the card or bond
  no longer apply to a VLAN in another zone. Copy what should hold for the VLAN
  to its zone before the update. Global blocks still hold.
- **A commit checks that the firewall is active on every link with a zone.** The
  firewall could not follow some changes on a link that was up, for example a
  zone for a trunk whose VLAN already had one, and the commit still reported
  success. That zone now takes effect. Where the firewall does not become active
  on a link, the commit fails, names the link and the reason, and puts the
  previous configuration back. A link that is absent or down fails nothing.
  While the firewall is busy the commit waits up to a minute; if that was not
  enough, it fails and says so.
  It fails as well if a NIC joins a bridge and still has the packet filter of the
  zone it had before.
- **A line that is down does not send an update back.** The check after the first
  boot of a new image accepts a PPPoE line without a session and a radio or modem
  that is down. A link that is there without its packet filter still fails it.
- **A box holds its links on every configuration that it boots.** When the
  firewall stops, a link with a zone goes down also if the saved file has a
  setting or a rule that only the boot accepts and nothing was committed since.
- **A link that only carries others has no IPv6 of its own.** That is a trunk
  port, a bridge or the port below a PPPoE line that has no zone and no address
  and that no routing protocol or service uses. The VLANs on it keep their IPv6.
  Where IPv6 has to stay on without a zone, the commit warns and says what to do.
  `set system sysctl net.ipv6.conf.<interface>.disable_ipv6 value 0` keeps it on.
- **A port that leaves a bond is set down first.** It comes up again on its own
  settings, with a zone once the firewall is active on it.
- **A VLAN whose zone cannot be enforced on its bond is refused.** On bonds of
  mode `balance-tlb`, `balance-alb` and `broadcast`, and with `hash-policy
  vlan+srcmac`, the zone of the bond judges the traffic of a VLAN first.
  **Upgrading:** a saved configuration with different zones there still boots,
  with a message in the journal, in `show system` and in `configure`. The next
  commit asks for another bond mode or the same zone.
- **Routing and data plane fixes.** Wren moves to 810c47d and Fabric to 597541f,
  both on their release/0.5 branches; their versions stay 0.5.0. Among them: an
  address on the blocklist can no longer go on with a connection it had opened
  before, with one exception, and the whole TCP-AO key counts. The 1.0.9 release
  notes say what changes for you.

### Changed

- **`commit` says which firewall rule BFD needs.** The neighbour sends its BFD
  packets from a port of its own to UDP 3784, so in a zone that drops by default
  BFD needs a rule, as every other service does. Without one the session stays
  Down while the routing protocol runs, and a failure is noticed only by that
  protocol's timers. `commit`, `config check` and the console now name the zone
  and the neighbours and print the lines to set, with the neighbours as the only
  source. The same goes for TCP 179 of a BGP neighbour with `passive true`.
  Nothing is opened by itself, and nothing changes for a session that is up.
- **Security updates.** Linux 6.18.71, curl 8.24.0 and HAProxy 3.5.1, and fixes
  for sudo and SQLite that are in no release of theirs yet. curl 8.24.0 as
  released refuses a server certificate that names its host only in the Common
  Name; the 1.0 line still accepts one.

### Known limitations

The release notes list all of them, the open security-relevant points first.

- The zone of `vpn openconnect` and the default action of the firewall do not
  apply to what the VPN clients send. The same goes for the subscribers of
  `services pppoe-server`. A commit says so. Rules with `direction out` on the
  zone they go to do apply: they close the ports they name on the hosts behind
  the appliance, not the services of the appliance itself.
- EVPN exchanges routes, but does not carry traffic between boxes yet
  (1.0.0 to 1.0.9).

## [1.0.8]

See the [1.0.8 release notes](docs/src/release-notes-1.0.8.md) for what to do before upgrading.

### Security

- **Local accounts can no longer read routing keys from the compiled
  daemon tables** (1.0.0 to 1.0.7). `/run/sentinel/wren.toml` and
  `/run/sentinel/velstra.toml` were written with the process umask, 0644
  root:root, at boot and at every commit. `wren.toml` carries the OSPF,
  IS-IS, BGP and BFD keys in clear and `velstra.toml` the conntrack-sync
  secret of an HA pair, which the console and the API withhold from
  read-only accounts; any local account, a read-only one included, could
  read them from these files. Both tables are now written 0640 root:wheel,
  the mode of the saved configuration they are compiled from, and the
  temporary file beside each table is created fresh, without following a
  link, before it is renamed over the table. On a box where accounts outside
  `wheel` can log in, consider changing those keys after the upgrade.

- **Unbound with the 1.26.3 security fixes; three more glibc 2.44 branch
  fixes.** nixos-26.11 still ships Unbound 1.26.2. The four patches NLnet
  Labs published for 1.26.2 with the 1.26.3 advisories are applied to it:
  a crafted answer from an authoritative server could crash the DNS64
  resolver (CVE-2026-129515); CVE-2026-131913, CVE-2026-133557 and
  CVE-2026-133569 are in the DNS-over-QUIC listener, which Sentinel's
  Unbound does not build. glibc 2.44-95 gains the release/2.44 branch fixes
  for CVE-2026-136270 (`OUTPUT_CHARSET` reaching setuid programs),
  CVE-2026-146837 (`catopen` following a `LANG` that names a path) and
  CVE-2026-146838 (`MB_CUR_MAX` of CP1255 and CP1258). The image CVE gate
  waives CVE-2026-149763 and CVE-2026-150135 in `sudo_logsrvd`, the sudo log
  server, which has no fixed release and never runs on the appliance, and no
  longer carries three perl waivers that match nothing.

### Fixed

- **IS-IS no longer stops after a link flap.** On wren 0.5.0 one link
  going down ended the IS-IS receiver, and the instance stopped answering
  until wren was restarted. Purged LSPs are no longer requested or kept
  alive between routers. Wren moves to 957caf6 on its release/0.5 branch;
  its version stays 0.5.0.

## [1.0.7]

See the [1.0.7 release notes](docs/src/release-notes-1.0.7.md) for what to do before upgrading.

### Security

- **VPN user groups follow sessions as they start and end** (1.0.0 to
  1.0.6). A `user-group` was resolved only when a configuration was applied,
  so a member who connected was not admitted until the next commit, and a
  member who disconnected kept the grant on an address the OpenConnect pool
  would hand to the next user. ocserv now runs `sentinel identity-event` as
  its connect and disconnect script. A connecting session gets its tunnel only
  after its address carries that user's groups and nobody else's; if the
  firewall cannot be updated, the session is refused. A
  `sentinel-identity.timer` re-checks every 30 seconds against occtl while a
  user group exists, and again whenever ocserv stops, so a missed disconnect
  or a restart is corrected. If occtl cannot be asked, user groups match
  nobody. occtl queries now time out after 10 seconds instead of holding a
  commit. Upgrading restarts the OpenConnect server once, which disconnects
  connected clients, because its configuration gains the two scripts.
- **Linux 6.18.68; lego, dnsproxy and captree built with Go 1.27.5.**
  nixpkgs moves to the nixos-26.11 head of 2026-12-15, which ships Linux
  6.18.68: it fixes CVE-2026-80725 (Critical), CVE-2026-89805 and
  CVE-2026-98376. `nix/kernel.nix` now takes the kernel from nixpkgs instead
  of overriding the source and pins its version to 6.18.68; the security
  floor requires it. The Go programs the image ships, the ACME client
  (lego), the encrypted-DNS forwarder (dnsproxy) and libcap's `captree`, are
  now compiled with Go 1.27.5, and lego and dnsproxy with golang.org/x/net
  0.64.0 (lego also x/crypto 0.60.0). This fixes GO-2026-7037, GO-2026-7038,
  GO-2026-7051 and GO-2026-7052, denial of service through excessive CPU or
  memory use. nixpkgs still ships Go 1.27.4; only these three programs are
  built with the newer one.

### Added

- **First-boot setup on the console of an unseeded image.** The raw and
  QCOW2 images have no account and no address, so a box booted from them
  without a seed medium ended at a login prompt nobody could use. Such a box
  now shows a short setup on its screen (`tty1`) and serial console (`ttyS0`):
  an administrator and password, the management interface (listed with MAC
  and link state) and its address, by DHCP or static. It saves what the
  installer writes for the same answers, a zone `mgmt` that admits SSH and the
  web console (HTTPS, port 8443) from that zone only, and prints the URL and
  the certificate's SHA-256 fingerprint. It runs only while the saved
  configuration is still the factory default, so a seeded, imported,
  installed or configured box never shows it, and it never runs again once
  it has saved. Nothing is written until the operator confirms; Ctrl-C starts
  again. The first console to confirm wins and the other returns to its login
  prompt. Image builders can turn it off with
  `services.velstra.consoleSetup.enable = false`. The release boot gate now
  accepts the setup on the serial console as the console's prompt.

### Fixed

- **The Community web console no longer shows subscription controls**
  (1.0.0 to 1.0.6). Subscriptions exist only in the Enterprise edition, yet
  the Community console's System page showed a Subscription card, a
  "Subscriptions gate updates" note, a Subscription key field on every update
  channel and "subscription" in the active channel's hint, and the settings
  search listed the key. The Community console now shows the update channels
  with their URL and signing key only. The Enterprise console is unchanged,
  and the CLI still accepts `update channel <name> subscription-key` in both
  editions, so saved configurations keep loading.
- **The management API no longer fails its first start after a reboot when
  the web console listens on a static address** (1.0.0 to 1.0.6). The API
  is started before networkd configures that address: a zoned link is held
  down until the data plane has hooked it and only then gets its addresses.
  The bind failed ("serving the management API over HTTPS"), and systemd
  started the API again five seconds later, so every boot logged a failure.
  The API now waits up to 60 seconds for its listen address and tells
  systemd it is ready only once it listens. Until then `sentinel-api` is
  activating, not active, so boot health does not count a waiting API as
  serving. An address the box never holds still fails the start, and a
  `commit` that sets one now prints a warning about `sentinel-api.service`
  after that wait instead of returning silently.

## [1.0.6]

See the [1.0.6 release notes](docs/src/release-notes-1.0.6.md) for what to do before upgrading.

### Security

- **Secret prompts turn echo off before they are shown, not after** (1.0.0
  to 1.0.5). The installer's password and disk-passphrase prompts, `sentinel
  install --encrypt` and the HA pair-token prompt printed the prompt first and
  only then turned off terminal echo, so an answer that arrived in between
  (typed ahead, pasted, or sent by a script the moment the prompt appeared)
  was echoed in clear onto the console and its scrollback. Echo now goes off
  first, as getpass(3) does it, and the terminal is restored on every path out,
  including a failed prompt or read. If echo cannot be turned off on a
  terminal, the prompt now refuses instead of reading the secret in clear.

- **NixOS 26.11** (nixos-26.05 support ends 2026-12-31). nixpkgs moves to
  the nixos-26.11 head of 2026-12-05 (`c8885d2`). Security backports the new
  package set already contains are dropped. glibc carries the 2.44 stable
  branch up to 2.44-95 (four CVE fixes), and the security floor requires it.
  Kept for compatibility with saved 1.0 configurations: lego stays at 4.35.2,
  because lego 5 changes the command line and the state layout the boxes'
  ACME state was written with, and strongSwan is built with IKEv1, which 6.1
  leaves out upstream and `ike-version 1` connections need. On RAID1
  installs, which keep two ESPs and mount neither at `/boot`, systemd-boot's
  random-seed step is now skipped instead of failing on every boot.
- **serde_json 1.0.157** (RUSTSEC-2026-0649, -0650 and -0659). Sentinel and
  the fabric agent it builds both had 1.0.150. The fabric pin moves to its
  main, which since the previous pin carries only that bump (fabric PR #72).
- **Linux 6.18.67**, which fixes 68 CVEs the release scan found in 6.18.66.
  `nix/kernel.nix` builds the pinned 6.18 recipe from kernel.org's 6.18.67
  source, the release nixos-26.11 carries too, and the kernel floor requires
  it.
- **OpenSSL 3.5.9 with the fixes of 3.5.10.** The thirteen CVEs 3.5.10 fixes
  are applied to the pinned 3.5.9, one patch per CVE from the OpenSSL 3.5
  branch (`nix/security-patches/openssl-3.5.9-CVE-*.patch`); 3.5.10 itself
  cannot replace 3.5.9 in the closure, whose store paths keep their length.
- **CPython 3.14.10 with the fix for CVE-2026-119170** (gh-160923), which
  only 3.14.11 has.

### Fixed

- **A commit-confirm rollback no longer fails on a box with service
  secrets** (1.0.0 to 1.0.5). The automatic and the manual rollback run as
  root under systemd, where `sudo` is not on the PATH, yet secret installs
  (SNMP, IPsec, PPPoE, alert mail, RADIUS/TACACS+, OpenConnect, DDNS) still
  went through `sudo`. The rollback stopped with MIXED STATE, and retrying it
  failed the same way. Root now runs these steps directly.
- **First-boot user data that starts with a `#` comment is imported**
  (1.0.0 to 1.0.5). Any OpenStack `user_data` starting with `#` was taken for
  cloud-init input and ignored, including `examples/cloud-first-boot.toml`
  and the output of `sentinel config init`, so the box stayed on the factory
  default. Only cloud-init's own markers (`#cloud-config`, `#!`, `#include`,
  `#cloud-boothook`, `#upstart-job`, `#part-handler`, `## template:`,
  `Content-Type:`) are ignored now. `sentinel config init` also names the
  right command, `sentinel apply`.
- **A reconnect to a server still in TIME_WAIT no longer hangs** (1.0.0 to
  1.0.5). A server that still holds a connection's address pair in TIME_WAIT
  answers a new SYN on it with a bare ACK; the client answers that with a
  reset, which clears the TIME_WAIT, and its next SYN connects. The data plane
  dropped that ACK as invalid, so the connect hung until the TIME_WAIT expired
  (60 s on Linux): seen after reboots, failovers and NAT port reuse. The ACK
  now passes without changing the connection state, as netfilter does
  (fabric PR #71).
- **Installing onto a disk no longer stops the running medium's `/usr`
  verity service** (1.0.0 to 1.0.5). The target receives the medium's own
  partition identities; when the kernel re-read the target's partition table,
  systemd took a briefly removed partition for the medium's and stopped
  `systemd-veritysetup@usr.service`. The installer now locks the target disk
  against udev's re-read and keeps those partitions open while it writes the
  table, so they are never removed.
- **`show bfd peers` shows the BFD sessions** (1.0.0 to 1.0.5). The routing
  daemon has one BFD view, the session table, and refused `show bfd peers`, the
  spelling other routers use, as an unknown command. `show bfd`, `show bfd
  sessions` and `show bfd peers` now all show it, and completion offers both
  words after `run show bfd`.
- **A read-only account no longer sees the alert webhook URLs** (1.0.0 to
  1.0.5). The API and every `show` redacted SNMP communities, routing keys and
  the other secrets for accounts, but returned `[services.alerts] webhook` in
  clear, and an incoming-webhook URL carries the token that lets anyone post
  as the box. Each URL now reads as `__redacted__`. A document written back
  keeps the stored URLs when it sends all their markers, in order, optionally
  followed by new URLs; any other mix of markers and URLs is refused, because
  the markers cannot say which URL was removed or moved, and the client has
  to send every URL instead.
  The console edits such a list by difference: the URLs it cannot read stay
  as they are, typed URLs are added, and clearing the field removes them all;
  picking out one hidden URL is refused at the field, which says so, instead
  of staging a write the box refuses.
  A failed delivery, and a refused webhook in a configuration, are named by
  the webhook's scheme and host only, no longer by the whole URL.
- **An IPS alert can no longer block the uplink's DHCP or PPPoE gateway**
  (1.0.0 to 1.0.5). Automatic blocking already spared every peer the
  configuration names, but a gateway learned at run time over DHCP or PPPoE is
  in no configuration, so one alert with a forged source address could cut the
  uplink for the block period. The watcher now reads the next hops of every
  default route (IPv4 and IPv6, every table, the peer of a point-to-point
  uplink) when it starts and then at most every 10 seconds, only for an
  address it is about to block, and never blocks one of them. A read that
  hangs is stopped after 2 seconds, a failed read keeps the next hops last
  read, and until the routes have been read once nothing is blocked.
- **Off-box config archives keep one group, and two unit tests pass on
  developer hosts** (1.0.0 to 1.0.5). Saving a configuration as an ordinary
  user handed the revision archive to `wheel` whenever that user was in it,
  while the revisions written into it kept the user's own group; on the
  appliance, where root writes it, nothing changes. The automatic-TLS test
  compared the certificate lifetime to the second, which OpenSSL 4 decides the
  other way when mint and check fall in the same second; it now allows a
  minute of slack.
- **A QoS `bandwidth` with no `discipline` shapes with cake** (1.0.0 to
  1.0.5). `set interface … qos bandwidth 200mbit` without a discipline was
  refused at commit, and an operator who missed that refusal saw the link stay
  unshaped. Cake, the only discipline with a shaper, is now the default, in
  the CLI as in a saved `[interface.qos]` block, and `show` names the
  discipline that takes effect. An fq_codel knob with no discipline is still
  refused, now with a hint to set `discipline fq_codel`.
- **Re-installing onto a disk an earlier install wrote no longer unmounts
  the running box's state.** Every installed disk carries the state
  partition's label, `data`, and the box mounts its state by that label. With
  two such disks the label's link could point at the other one; rewriting that
  disk then removed the device under the link, and systemd stopped
  `/var/lib/sentinel` with every service that needs it, SSH included. At boot
  the same tie could mount the other disk's state. The tie exists since 1.0.0;
  systemd 262 on the new base settles it towards the newer disk, which made it
  show. A udev rule now gives the box's own state, the data partition on the
  disk it booted from or its unlocked encrypted volume, precedence over any
  other disk carrying the label.
- **`show dhcp leases` lists the addresses the DHCP server handed out**
  (1.0.0 to 1.0.5). It read networkd's state directories but never the
  per-interface subdirectory networkd keeps its server leases in, so it said
  "no DHCP leases" while clients held addresses. What it did print was the
  box's own lease as a DHCP client, a file systemd 262 no longer writes. It
  now asks networkd and lists interface, address, MAC, client hostname and
  expiry (`reserved` for a static lease); the console's DHCP page shows the
  same. DHCPv6 leases (dnsmasq) are listed as before.

### Tested

- `checks.install-partuuid-collision` installs onto three blank disks and
  re-installs onto them, and asserts that no partition carrying the medium's
  identity is removed and that the verity service keeps running.
  `checks.conntrack-reuse` reproduces the TIME_WAIT answer deterministically
  and asserts it reaches the client.

- The installer checks that type a password or passphrase
  (`checks.install-wizard-ssh-key`, `checks.wizard` and
  `checks.wizard-encrypted`) now also assert that the terminal has stopped
  echoing by the time the secret prompt is visible, and still answer at once.
  A pty unit test answers the instant the prompt is flushed and fails on the
  old order.

- `checks.state-growth-install` re-installs onto the disk it installed before
  and asserts the running box keeps its state mounted.

- `checks.dhcp` asserts that `show dhcp leases` names the client's address,
  MAC and hostname.

- The full VM suite ran on the new base. The checks it failed were fixed and
  re-run together with every install, boot, state and DHCP check. The whole
  suite (245 checks) then passed again with Linux 6.18.67 and the OpenSSL and
  CPython fixes.

### Release pipeline

- **The image CVE gate judges a release run against the scanner data of its
  start.** The plan job snapshots grype's current database (the archive the
  listing names, checked against its SHA-256) and the NVD feeds
  (`scripts/scanner_snapshot.py`). Every build attempt imports exactly that
  database, fetched by artifact ID and digest, instead of running `grype db
  update` hours into the run, so a database published while the image builds
  no longer adds untriaged findings midway. grype's auto-update is off
  throughout the gate, with or without a snapshot, and `verdict.json` records
  the judged database under `grype-db`. A snapshot older than grype's 120-hour
  limit is refused, and the run has to start over.
  The release workflow requires the snapshot: the gate refuses to judge
  without one rather than fall back to whatever database the runner has.
  Waivers and the kernel baseline are judged on the day the gate runs, never
  earlier than the snapshot's, so a waiver that expired before a re-attempt
  is no longer honoured (`waivers-judged-on` in the verdict).
- **Every CVE waiver was reviewed again for 1.0.6.** The kernel baseline names
  exactly the unresolved kernel matches of 6.18.67 (15 open without a 6.18
  fix, 26 not built, 18 without a CNA record, 46 fixed on the branch). glibc
  CVE-2026-5435 is not fixed upstream; the earlier waiver had taken the
  advisory's text in the branch patch for a fix. It is waived because no
  program in the image imports the affected functions. expat CVE-2026-141595
  and CVE-2026-141596 have no release and are waived because only
  root-owned configuration reaches expat. Seven waivers that matched nothing
  any more are removed.
- **A scanner download whose connection drops is retried.** The grype
  database and NVD feed downloads retried timeouts and refused connections,
  but not a connection cut short mid-transfer (`IncompleteRead`), which ended
  the plan job.
- **The exact-disk boot gate reads the Secure Boot variables where the VM
  keeps them.** nixos-26.11's test driver gives every VM its own vars file and
  overrides the one the gate named, so the gate failed after the first boot
  and no release could pass `package`.

## [1.0.5]

See the [1.0.5 release notes](docs/src/release-notes-1.0.5.md) for what to do before upgrading.

### Release pipeline

- **"Re-run failed jobs" can reach signing again.** In the re-run of a
  failed regression, GitHub listed the skipped `cache-build` anew and skipped
  it again (1.0.4, run 47507907153). The re-run policy
  (`scripts/release_attempts.py`) took that for a skipped job running again
  and refused the attempt at `sign` ("cache-build was skipped in attempt 1;
  only a failed job may run again"), so the documented re-run path could not
  finish a release; it took a new run.
  A job that was skipped and is only skipped again, with no runner, now keeps
  its state. A skipped job that actually runs in a later attempt is still
  refused, unless it is a release job running for the first time.

## [1.0.4]

**Not released; its changes ship in 1.0.5.** Each 1.0.4 release run stopped
at a different timing-sensitive regression check, the re-run path was refused
before signing, and the tag was never published.

### Security

- **nsncd is built with the `time` crate 0.3.47** (was 0.3.36, through
  slog-term): CVE-2026-25727, stack exhaustion when parsing RFC 2822 dates,
  fixed in 0.3.47. nsncd answers the appliance's NSS lookups in place of
  glibc's nscd; upstream nsncd (1.6.0 included) and nixos-26.05 still lock
  0.3.36. The fix is a Cargo.lock change only, and nsncd stays at 1.5.3.
- **expat CVE-2026-137992 has a reviewed waiver** (High, quadratic CPU time
  from repeated ATTLIST declarations; no released fix, 2.11.0 is still
  affected). No program on the appliance parses XML from the network: expat's
  users there read only root-owned configuration. The waiver expires
  2027-03-05; the first expat release with the fix replaces it.
- The release CVE gate's kernel baseline is the per-CVE CNA triage of 6.18.66
  again, redone with the corrected triage tool and checked against the built
  kernel: of the 100 High/Critical kernel matches, 50 are fixed on 6.18.y,
  23 are in code the kernel does not build, 9 affect 6.18 with no 6.18.y fix
  yet and 18 have no kernel.org CNA record. The stale CVE-2026-1584 waiver
  (gnutls) is removed.

## [1.0.3]

**Not released; its changes ship in 1.0.4.** The 1.0.3 release run stopped
at its image CVE gate, and the tag was never published.

See the [1.0.3 release notes](docs/src/release-notes-1.0.3.md) for what to do before upgrading.

### Security

- **Kernel modules nothing uses are left out** (1.0.2 kernel triage). SCTP
  sockets, MPLS forwarding, OCFS2, JFS and AFS, amdgpu, the AMD NPU, CXL, the
  Microchip ZL3073x DPLL, PMBus, Intel uncore perf, Meta's fbnic, USB gadget
  FunctionFS, ACPI error injection and Intel SST/SOF audio are no longer
  built. SCTP is still forwarded, tracked and masqueraded. This removes the
  code of 20 kernel CVEs, among them CVE-2026-74752 (Critical, SCTP) and nine
  High. ext4, erofs, XFS, Btrfs, NVMe, VLAN, bonding, stmmac, the Wangxun NICs,
  wireless, the QLogic FC driver and 9p stay. `nix/kernel-config.json` names
  every removed option and `checks.image-security-floor` keeps them out.
- **glibc 2.42-118**, the release/2.42 branch head (was 2.42-113): adds the
  fixes for CVE-2026-124024 (IBM1390/IBM1399 iconv over-read) and
  CVE-2026-126765 (glob double free after an allocation failure). The fixes
  2.42-113 carried stay; the security floor requires 2.42-118. CVE-2026-122054
  (BIG5-HKSCS) was fixed in glibc 2.32 and does not affect 2.42.
  CVE-2026-121757 (CP949 with `//IGNORE`) has no upstream fix yet.
- **GNU tar and GNU patch are no longer in the image.** They came only through
  NixOS' default system packages; nothing on the appliance runs either. This
  removes CVE-2026-5704, CVE-2026-18477 and CVE-2026-18508 (tar 1.35) and
  CVE-2026-56288 and CVE-2026-56289 (patch 2.8).
- **`ws` 8.23.1 in the console's test toolchain** (was 8.22.0;
  GHSA-37g9-w4hg-h9qr, memory exhaustion through unbounded automatic pong
  replies, fixed in 8.23.0). A development dependency of jsdom that only the
  console's unit tests load; the image and the shipped console assets never
  contained it, and the assets are byte-identical.

### Tested

- **`checks.ssh-persistence` no longer fails about every second run.** Its
  delayed data mount waited for a test service ordered after `basic.target`,
  while `sentinel-apply-recovery.path` (since 1.0.1) requires that mount
  before `paths.target`: an ordering cycle, which systemd breaks by dropping
  an arbitrary job. When it dropped the delay, the mount and sshd never came
  up. The delay now runs before `basic.target`, and the check refuses any
  ordering cycle on every boot. The appliance itself has no such cycle.
- **`checks.install-boot-*` and `checks.state-growth-install` no longer race
  the ESP automount.** The installer clones the mounted source ESP, whose FAT
  dirty flag Linux clears when the idle `/boot` automount expires; on a slow
  host that happened mid-install, and the partition comparison failed on that
  one byte. The checks now hold the source ESP mounted from before the
  install until every partition is compared, and still compare each one byte
  for byte.
- `checks.tcp-reset-validation` and `checks.ota-mutation` no longer fail on a
  loaded host where a driver-side wait or a probe's hang guard was tighter than
  the work it waits for (7 s for an endpoint report, 10 s for a CLI commit that
  reloads the agent). The bounds the checks prove are unchanged: the
  endpoint's own 2 s echo timeout, and the explicit 5 s and 1.5 s assertions.

### Release pipeline

- `ssh-persistence` is no longer one of the timing-sensitive checks that run
  on GitHub-hosted runners (now 22). Its failures on the self-hosted runners
  were the ordering cycle above, not a timing bound.

### Changed

- **GitHub releases carry the release notes.** The published release text now
  starts with `docs/src/release-notes-X.Y.Z.md` from the tagged source, links
  pointed at the tag, followed by the artifact and provenance statements that
  used to be the whole text. 1.0.0 to 1.0.2 were edited to the same form.

## [1.0.2]

See the [1.0.2 release notes](docs/src/release-notes-1.0.2.md). Nothing in the
configuration, the compiled policy or the HA protocol changes; a 1.0.1
configuration loads unchanged.

### Security

- **NixOS 26.05 as of 2026-12-01.** nixpkgs moves from `f684076`
  (2026-11-16) to `8c5f4a7`, the current nixos-26.05 head, so the release's
  21-day input-freshness check passes again. The 18 security backports of
  1.0.1 still apply to this package set and still ship.
  In the system closure only BIND moves besides the kernel (9.20.30 →
  9.20.31). NixOS 26.11, planned for 1.0.2, follows in the next release, after its
  stable release and before 26.05 support ends.
- **Linux 6.18.66**, the newest 6.18 longterm release (was 6.18.65). The
  package set carries it, so the kernel is built from its own source again; the
  trimmed configuration is unchanged. The security floor requires 6.18.66.
- The release CVE gate's kernel baseline is the per-CVE CNA triage of 6.18.66.

### Fixed

- **Update jobs: a job just created is no longer answered 404.** The API
  answered a job lookup from an observation cached for up to 5 s, so a job the
  CLI or another request had just created read as "not retained on this
  appliance" for about half a second. A lookup now answers 503 with
  `Retry-After` until an observation that began after the first miss has been
  collected; an id that never existed still ends in 404.
  `checks.update-job-observation` covers it on the signed image.
- **`sentinel system status` with an uncomparable running release.** A
  missing or malformed `IMAGE_VERSION` (for example `latest`) made `status`
  and the API's update observation fail; it now reports
  `unavailable = "unsupported-runtime"` with no check or stage offered.
- The console's `ui/package.json` and the `sentinel-ui` build named version
  1.0.0; they now follow the release version.
- **Five quick commits no longer leave IDS blocking or the broadcast relay
  off.** Every commit restarted `sentinel-ids-watch` and
  `sentinel-broadcast-relay`, so five commits within ten seconds tripped
  systemd's start limit and left them failed until the next commit. The alert
  watcher now restarts only when its own settings or the detector changed, and
  neither unit has a start limit.

### Release pipeline

- GitHub API reads are retried after transport failures (HTTP/2 stream
  errors, connection resets, EOF, TLS/I-O timeouts, 502/503/504) as well as
  after a 5xx; any other answer still fails closed and writes are never
  repeated (run 46481769253 died on one such error).
- Releases are dispatched, signed and published from `main` or from a
  maintenance branch `release/MAJOR.MINOR`, which releases only its own series
  (`release/1.0` publishes 1.0.z). Public CI and the documentation build also
  run on `release/**` pushes.
- Publication requires the maintainer's annotated, signed release tag on the
  qualified commit; the workflow never creates a tag.
- Approvals: signing keeps a reviewer and the 30-minute wait timer;
  attestation has no reviewer and no timer, and every branch that may enter it
  must be protected (no deletion, no force push, reviewed pull requests);
  publication needs a reviewer and no timer.
- `__pycache__` and `*.pyc` are filtered out of the flake sources and CI sets
  `PYTHONDONTWRITEBYTECODE`, so a checkout no longer changes the derivations.
- CI builds the appliance kernel (and the fabric/wren, haproxy, rsyslog and
  libxcrypt builds) once per branch and shares it through a signed GitHub
  Actions cache; correctness never depends on it. The cache stays off until
  its public key `nix/ci-cache.pub` is committed.
- 23 timing-sensitive regression checks always run on GitHub-hosted runners,
  even when the other regressions run on self-hosted runners.

## [1.0.1]

See the [1.0.1 release notes](docs/src/release-notes-1.0.1.md) for what to do before upgrading.

### Upgrade warnings

- **Witness HA leases for one second.** The default witness-mode lease is now
  1000 ms with a 250 ms exchange budget (was 250/80). A sole member no longer
  drops and re-takes its VIPs on a stall over about 170 ms; a takeover after a
  member dies waits for up to that second longer. Upgrade the witness too (a
  member honours the shorter of the two leases), or keep the old behaviour with
  explicit `lease-ms 250` / `io-timeout-ms 80`. Explicit values are unchanged;
  two-node mode keeps 250/80.
  Witness mode: after the witness returns from an outage, the members take
  ownership up to 0.75 s later than in 1.0.0 (the witness waits out the
  longer 1000 ms lease before its first grant); during a witness outage they
  keep forwarding 0.75 s longer. A witness outage over a second costs the
  same as before.
- **Known limit, two-node HA:** a member whose peer is down still drops and
  re-takes its VIPs on an agent or routing-daemon stall over about 170 ms (its
  lease cannot grow inside the two-node timing budget). Use witness mode for HA
  that must ride out a loaded host; the fix is planned for 1.1.

### Security

- **Firewall: `to <zone>` fails closed** (audit 2026-11-27, P0-2). An accept that
  the compiler would have widened toward every zone is refused instead of
  warned about: `to` beside `source`/`source-group` (`to firewall` included), `to`
  a zone with no static address (DHCP, PPPoE), `to` on a rule without `proto`,
  and a destination on a `source-mac-group` accept. With WAN on DHCP,
  `from dmz to wan … accept` had let the DMZ reach the LAN. A saved
  configuration holding such a rule still boots exactly as 1.0.0 enforced it.
  The compiled policy is byte-identical, so no connectivity is lost and HA
  upgrades stay warm. The boot journal, `show system`, the `configure` banner
  and `/api/v1/status` name each such rule, and `commit`/`save` refuse it until
  it is fixed. Two drop/reject rules on one data-plane key now keep both
  `family`/`direction` scopes. See the
  [1.0.1 release notes](docs/src/release-notes-1.0.1.md), including the
  residual exposure.
- `compare` and `commit` warn when a routing change restarts wren rather than
  reloading it.
- `set rule …` and `delete rule …` now point to `firewall rule`.

- **Service privileges.** The long-running services (`sentinel-api`,
  `link-watch`, `ha-watch`, `ids-watch`, SNMP, IDS, broadcast relay, captive
  portal, NAT-PMP, remote syslog, mDNS, DHCP relay/DHCPv6, DNS64, dynamic DNS,
  ACME) ran as root with every capability. Each now has a capability bounding
  set limited to what it uses, `NoNewPrivileges`, and a read-only view of the
  system; `checks.service-privileges` reads the live processes and pins it.
  `sentinel-api` keeps what configuration apply needs (a deny list), pending
  the privileged-helper split.
- **Management certificate.** A new automatic certificate is ECDSA P-256 and
  valid for 397 days (it was RSA-2048 for ten years, which browsers refuse as
  `ERR_CERT_VALIDITY_TOO_LONG`). An existing one is reissued at the first start
  with the same key, so config-sync pins stay valid, but a browser exception for
  the old certificate has to be accepted once more. A running API renews it 30
  days before expiry without a restart; `systemctl reload sentinel-api` renews
  now and fails when renewal fails. Operator certificates are never replaced.
- **Reverse proxy.** `haproxy -c` never ran under the API or the boot service
  (the binary was not pinned), so a reload went ahead unchecked. It is pinned,
  and a validator that cannot run now refuses the reload.
- **Secrets survive a read-then-write.** `GET /api/v1/config` returns every
  secret as `__redacted__`; `PUT /api/v1/config` stored that word as the new
  secret. Every write door now reads the marker as "keep the secret that is
  there" (list entries matched by name, address, server or public key), a
  marker with no secret behind it is refused with its path, and no commit is
  admitted while any secret reads as the marker — including one 1.0.0 already
  saved. Such a box still boots and runs on it; the boot journal and console,
  `sentinel config check` and the web console name the secret, and the next
  commit must set it again (P0-5a). A secret 1.0.0 replaced with the marker
  was a publicly known value: rotate it on the other side too (an SNMP
  poller, a PPPoE or OpenConnect user).
- **Accounts see no secrets.** Read-write accounts (local, RADIUS, TACACS+,
  LDAP) were shown every secret except the machine credential — other
  administrators' TOTP seeds and password hashes, VPN, AAA and routing keys —
  in the configuration document, `show configuration` and the console. Every
  account now reads every secret as `__redacted__`; only the machine
  credential sees cleartext. Editing is unaffected (P0-5b).
- **A generated secret is shown once.** A WireGuard pre-shared key or TOTP
  seed made with `generate` is returned once, in the response of the commit
  that made it (the console shows it with a "copy now" note; the CLI prints
  it), and never again — no later read shows it. It is no longer printed into
  the API's journal; a key generated through the 1.0.0 console or API is in
  that journal (`journalctl -u sentinel-api`) and should be rotated. The TOML
  editor's note now says secrets read as `__redacted__`.
- **LDAP sign-in race.** Concurrent LDAP sign-ins shared one bind-password
  file, so a sign-in with a wrong password could bind with another sign-in's
  correct one. Each bind now has its own exclusive 0600 file (P0-5c).
- **IPS auto-block cannot be aimed at your own peers.** With `block-on-alert`
  on, a forged alert source could blackhole the default gateway, a DNS
  upstream, a BGP/HA peer or the box itself. Hosts the configuration names are
  never blocked automatically, and at most 30 new blocks are taken a minute.
  Blocking remains opt-in (§4.4).
- **Installer.** The wizard saved the configuration it seeds with a plain
  write, world-readable (0644) with the administrator's password hash, and a
  power cut could leave it empty. It is now written crash-safe, 0640
  root:wheel, and read back.
- **Image backports everywhere.** The UKI's initrd and the installer ISO carry
  the system's backports and kernel: 1.0.0's initrd still ran glibc 2.42-103
  and krb5 1.22.2, and its ISO Linux 6.18.63 with 15 packages below the
  security floor. `checks.initrd-security-floor`, `checks.iso-security-floor`
  and `checks.iso-boot` (boots the shipped ISO file) hold them to it.
  `getent` and the locale archive are rebuilt from glibc 2.42-113, and the
  signed disk image references nothing outside itself.
- **Release CVE gate.** A patch is credited only to the store paths built with
  it (1.0.0 credited glibc 2.42-113's to `glibc-locales-2.42-103`); a
  High/Critical match without a fix blocks until a reviewed waiver records
  the decision (28 are proposed for 1.0.1, unreviewed); the gate fetches and
  verifies vulnix's NVD feeds itself, and a vulnix exit 2 without output is a
  failure, not "no findings".

### Fixed

- Management-transaction recovery no longer starts a unit every second
  (86,400 a day): the transaction journal activates it. Only giving up ends a
  watch over a waiting transaction; a watcher that dies or ends while one
  waits is started again.
- HA config-sync delivery no longer starts a unit every second while a peer
  is away: one worker retries until the outbox is empty.
- A configuration warning (such as IDS `block-on-alert` without
  `never-block`) is logged once per configuration, not every two seconds.
- `lookup` PTR answers and the installer's release of swap and device-mapper
  holders no longer depend on the caller's `PATH`.
- Saving a configuration into a directory you own as a non-root user no longer
  fails when you are not in `wheel` (or in a rootless sandbox).
- **`hw-id` renames at boot.** A NIC bound by `hw-id` now takes its
  configured name on every boot, on Q35/UEFI clouds with predictable names
  and where the binding swaps names. Before, nothing was renamed: the boot
  failed health and was retried until the image's tries were spent, or, with
  kernel `eth*` names, came up healthy with the addresses on the wrong cards
  (audit 2026-11-27 P0-1). Two interfaces with the same `hw-id` are refused.
- **No pointless reboots for a missing NIC.** A boot that fails health only
  because a configured NIC is absent is no longer retried when there is no
  other blessed image to fall back to.
- Feed and domain groups are fetched before the configuration lock is taken,
  not while holding it: a slow publisher or name server no longer stalls every
  other configuration transaction (§5.5).
- The web console's dashboard shows the saved rules a boot ran as the
  previous version enforced them (`boot_warnings` of `GET /api/v1/status`),
  above the collapsible diagnostics; a commit that fixes them clears it.
- `seed-image` and the state partition's growth read the GPT in the disk's
  logical sector size; a 4Kn disk was misread as having no GPT.
- The release build's watched child closes its pipes, and a child that has
  exited counts as ended even while it is a zombie (as PID 1 in a sandbox,
  nothing reaps it).

### Changed

- The appliance kernel is Linux 6.18 (6.18.65), the other longterm series
  (kernel.org end of life Dec 2028, like 6.12); 1.0.0 shipped 6.12.118. Against
  the kernel CNA's records 6.18.65 has 92 open CVEs that reach the shipped
  configuration, 6.12.119 has 133, and Grype's version matching drops from 543
  kernel matches to 268. `checks.ebpf-verifier-6-18` now verifies the image's
  own kernel; `checks.ebpf-verifier-6-12` keeps the data plane loading on
  nixpkgs' 6.12 for hosts that still run it. The security floor requires
  linux >= 6.18.65.
- The kernel leaves out subsystems the appliance never uses and whose code
  carried open High/Critical CVEs: the NFS server, ksmbd, the SMB client, F2FS,
  Bluetooth, KVM, I3C, InfiniBand and the Intel Xe GPU driver.
  `checks.image-security-floor` holds the generated configuration to
  `nix/kernel-config.json`, which also lists what must stay (9p for the test
  VMs, nftables, cfg80211, mt76, md, KVM guest support, BPF, the Intel IOMMU).
- Linux 6.6 is no longer a verified kernel: `checks.ebpf-verifier-6-6` is
  removed. The release's required checks name 6.18 (the appliance kernel)
  and 6.12 from one list, `VERIFIED_KERNELS` in
  `scripts/community_release.py`, and a test holds the public CI kernel
  matrix to the same list.
- The release CVE gate's kernel baseline is the per-CVE CNA triage of
  6.18.65 (`scripts/cve-waivers.json`): of the 97 High/Critical kernel matches
  on the 1.0.1 image, 44 are fixed on 6.18.y, 34 affect 6.18 with no 6.18.y
  fix yet (CVE-2026-74533 among them, in Bluetooth, and CVE-2026-99472 in KVM
  and CVE-2026-99792 in ksmbd, which the kernel no longer builds) and 19 have
  no kernel.org CNA record. It needs the owner's review
  before a release.
- The release's exact-disk boot gate proves Secure Boot from the firmware
  vars each boot runs under (on, user mode, release keys enrolled), checked
  before and after every boot, plus a negative control once per package job:
  the same disk with every UKI unsigned must be refused under those vars.
  Linux 6.18's EFI stub no longer prints "UEFI Secure Boot is enabled", which
  the gate used to require.
- The data plane is fabric 2e515a8: the agent verifies its eBPF programs on
  several threads at start-up, which shortens every agent (re)start. On 6.18
  the verifier does more work for the same object than on 6.12, and a serial
  load made HA pairing and the IPsec restart checks run past their limits.
- Tests that existed but that no check or workflow ran now run: 14 VM tests
  (commit-confirm and its crash and boot cases, HA rejoin, management ingress
  and bind, SSH listen at boot, RADIUS interop, NAT admission collision),
  three kernel fragment tests, the layout, react, health and HA-mode console
  suites (21 new flake checks), and two Python suites in CI. Their stale
  fixtures are repaired; tests stale against the current data plane are
  quarantined with the reason. `checks.test-registry` fails on any test
  definition no gate reaches.
- The CLA workflow runs only when the repository variable `CLA_ENFORCED` is
  set; it failed at set-up on every pull request.
- The HA handbook says which HA channels are encrypted (configuration sync)
  and which are only authenticated (state sync, witness), and that a commit
  that changes the data plane briefly stops traffic.

### Added

- **First-boot import from a local config drive.** An unseeded box reads
  `appliance.toml` from a NoCloud seed (`cidata`), or an appliance document,
  the SSH keys and the hostname from an OpenStack config drive (`config-2`),
  and becomes reachable over SSH (audit 2026-11-27 §2.3). No metadata service
  is contacted, and a saved configuration is never replaced.

## [1.0.0]

The first release with a stable configuration language. The release date is
the date of the signed `v1.0.0` tag. It follows 0.4.2 and supersedes the 1.0.0
candidate of 2026-10-26, which was never released. The independent release
audit of 2026-11-18/19 (run 8b6181) found blocking issues in both editions;
every finding cited below was fixed, or is listed as a known limitation in the
[release notes](docs/src/release-notes-1.0.0.md).

### Upgrade warnings

Read the [release notes](docs/src/release-notes-1.0.0.md) before upgrading.

- **HA pairs are not upgraded hitlessly.** Stable zone identifiers (DP-13) and
  ingress-only direction-less rules (DP-15) change the shared-policy digest:
  while the members run different versions the standby is not ready and
  conntrack sync refuses its sessions, so the switch-over is one outage with
  connection loss per upgrade, and the first commit afterwards reloads the
  data plane once with fresh state. Upgrade the standby, fail over to it, then
  upgrade the old primary; never fail back onto a member that is not yet
  upgraded, because masqueraded connections a 1.0 member owns do not survive
  a takeover by a pre-1.0 peer.
- **IPv4 options:** TCP and UDP whose IPv4 header carries options are dropped
  on stateful zones (DP-34).
- **New refusals:** port forwards and load balancers other than
  `tcp`/`udp`/`tcp_udp` (DP-18), data-plane capacity (DP-17, DP-29, PERF-03),
  inert or over-qualified proto-less accepts (DP-14), control characters and
  malformed daemon-bound fields (CTRL-08 and others), weak config-sync secrets
  (CTRL-01). A saved file that fails validation at the first boot of 1.0.0
  fails that trial boot, and the update falls back to the previous image.
- **Changed matching:** a rule without `direction` is ingress-only, and
  blocklists and GeoIP name sources only, so they no longer stop the inside
  reaching a listed address (DP-15); `syn-protect` proxies a port only on the
  zones that admit it (DP-31); IPv4 rules no longer match IPv6 (DP-11);
  `block-icmp` refuses new inbound ICMP only and never neighbour discovery
  (DP-10).
- **Update channels:** signed channel metadata must carry a freshness policy
  (sequence, at most 14 days of validity); local proofs without a release
  version need `--allow-downgrade` (CTRL-26). `save` never confirms a pending
  `commit-confirm`.
- **Credentials:** the config-sync secret is no longer an API bearer, and the
  API token file is re-minted if it held the secret (CTRL-01, CTRL-07); config
  sync no longer carries accounts, AAA, update, SSH or console settings
  (CTRL-09, CTRL-10); `save` refuses uncommitted edits (CTRL-14).

### Data plane (Fabric)

- Masqueraded TCP no longer freezes about a second into a transfer (DP-02,
  PERF-01).
- RSTs are validated against the tracked sequence window; XMAS, NULL, FIN-only
  and out-of-state packets are dropped on stateful zones; retransmitted
  SYN-ACKs, tuple reuse and half-closed connections are tolerated (DP-03,
  DP-25, DP-37). Non-SYN TCP no longer creates NAT state (DP-08).
- Masquerade no longer leaks private sources: GRE, ESP, SCTP and 6in4 are
  translated, AH, ICMP timestamp and ICMP with options are dropped at WAN
  egress (DP-04). IPv4 fragments are translated through NAT (DP-05).
- Connection tables are sized from memory with a floor of 16,384 and a
  reclaimer frees expired state, removing the ~16,250-connection ceiling and
  the eviction of live flows (DP-06, DP-07). The agent returns freed
  memory after a reconfigure (PERF-04).
- ICMPv6 neighbour discovery and MLD always pass; `block-icmp` refuses new
  inbound ICMP only; RELATED ICMP errors, including IPv6 packet-too-big, are
  delivered (DP-10, DP-21).
- An IPv4 rule on `0.0.0.0/…` no longer applies to IPv6 (DP-11). MAC-group
  rules and per-rule rate limits enforce on IPv6 too (DP-19, DP-20).
- Under fail-closed, non-IP EtherTypes outside an allow-list are dropped
  (DP-22).
- Hairpin NAT rewrites the client port (DP-23); concurrent NAT claims no longer
  overwrite each other (DP-24). Each new masqueraded connection examines a
  fixed window of 128 ports, so masquerade no longer collapses to a few
  hundred new connections per second after one ICMP echo or port-forward
  (DP-26, PERF-02; `checks.nat-cps`, 2 x 20,000 opens at 2,000/s). The
  remaining ceiling is about 31,000 concurrent connections to one remote
  ip:port per public address, counted in `egress_nat_no_candidate`.
- Zone and global blocklists and GeoIP countries name sources only: the inside
  can reach a listed address and receive its answers, and whatever a listed
  address starts is refused (DP-15; `checks.blocklist-direction`).
- `syn-protect` proxies a port only on the zones that admit it (an accept
  rule, a port-forward or a load balancer); outbound connections from other
  zones to that port are no longer proxied (DP-31). IPv6 SYNs are MSS-clamped
  like IPv4, and ICMPv6 errors about connections behind NPTv6 or quoting
  extension headers reach the host (`checks.v6-mss-npt-related`).
- `velstra verify-ebpf`, and so the `ebpf-verifier` checks, refuse a program
  that needs more than 700,000 verifier instructions.
- An agent restart keeps hooks, tail-call tables and state pinned, so it
  neither fails open nor drops NAT sessions (DP-12, DP-27). A reconfigure
  rewrites only the entries that changed, so a commit no longer stalls traffic
  in proportion to the configuration size (DP-28).
- A torn netlink dump no longer blocks the data plane (DP-32); a truncated TCP
  header at a reject rule is dropped (DP-33); TCP and UDP with IPv4 options
  are refused on stateful zones (DP-34); IPv6 UDP reject sends ICMPv6
  port-unreachable (DP-35); raw-IP links are no longer parsed as Ethernet
  (DP-36); `expire-state` no longer gates the data plane (DP-41); a zero UDP
  checksum is written as 0xFFFF after NAT (DP-42); the MSS clamp writes a
  correct TCP checksum (DP-09); reject sends a valid TCP RST (EDGE-02).
- The pinned agent carries no known Rust advisories (STATIC-02); Fabric gained
  a supply-chain policy and pins its aya revision (STATIC-05).

### Firewall compilation and validation

- `to firewall` is compiled symbolically, so the agent matches the box's live
  addresses, DHCP and SLAAC leases and held VRRP addresses: DHCP management no
  longer locks itself out (DP-16, HA-01, PROV-03). `sentinel trace` on the box
  judges `to firewall` against the same live addresses.
- Zone policy identifiers are stable hashes, not alphabetical ranks (DP-13).
  Rules without `direction` compile as ingress rules (DP-15).
- `config check`, `commit`, `save`, the boot apply and the periodic refresh
  check every data-plane capacity the agent enforces — rule tries, MAC rules,
  rate-limited rules, the per-zone copies of the global blocklist, forwards,
  services, backends, SYN proxy entries (DP-17, DP-29, PERF-03) — and run the
  image's own agent validator on the compiled configuration before anything
  live changes (DP-01 class).
- Port forwards and load balancers accept only `tcp`, `udp` and `tcp_udp`
  (DP-18). A proto-less accept that cannot be enforced as written is refused
  (DP-14). Two rules on one key hold the stricter verdict, as `trace` reports
  (DP-30).
- `config check` names the zones a SYN-protected port is proxied on, says when
  no zone admits it (then it is proxied everywhere), and names the zones where
  it is reachable over IPv6 without the proxy (DP-31, DP-35); `commit` warns
  about hairpin on a DHCP or PPPoE WAN (DP-39); time-based rules are re-evaluated after a clock or
  time-zone change (DP-40); handbook examples and the GeoIP budget match the
  code (DP-43, IMG-10).

### Configuration, commit and boot

- A saved configuration the data plane refuses no longer boots the box dark:
  boot falls back to the last-known-good configuration or a management-only
  reduction, and says so in the journal, the console, `show system` and the
  configure banner (DP-01, PERF-06).
- `rollback N` becomes the running configuration (CTRL-04); `save` writes the
  committed running configuration and refuses uncommitted edits (CTRL-14); a
  commit interrupted by a signal, I/O error or panic finishes or rolls back
  (CTRL-15); runtime files are replaced atomically (CTRL-20); routing reloads
  after addresses are set at boot (CTRL-19).
- One validator for the CLI, the API document path and config sync, with
  control characters refused everywhere (CTRL-08); daemon-bound fields are
  shape-checked, closing command and directive injection through dynamic DNS,
  the SSH log level, Wi-Fi, DHCP options, chrony, bonding and PPPoE
  (CTRL-02, CTRL-03, CTRL-12, CTRL-13, CTRL-16, CTRL-17, CTRL-18, CTRL-29). A
  saved file with such a value still boots, with that setting switched off.
- An operator's on-box `configure` session escalates once instead of once per
  privileged step: an unchanged commit as `admin` took 21-31 s with 76 sudo
  round trips; it now takes 4.6 s against 4.0 s as root
  (`checks.commit-latency`).
- The read-write admin reads the protected saved configuration without sudo
  (PROV-05).
- Found in qualification: an escalated `configure` session judged "the account
  running this commit" by its effective uid (root), so an operator could
  delete and retire their own account; it now uses the sudo-authenticated
  operator. A commit that creates the agent's uplink (a new VLAN, for example)
  keeps the old uplink until the link exists. Runtime directories are
  traversable whatever the umask, so PPPoE and BNG start under umask 077.

### Management plane and API

- The config-sync secret is a scoped peer credential, not a full-access token;
  weak secrets are refused, `sentinel ha secret generate` makes one, and HA
  proofs, sign-in and bearer failures are rate-limited per source (CTRL-01,
  CTRL-07, CTRL-27).
- Per-source, per-network and total connection caps with header and body
  deadlines stop a slowloris from taking down the API, console and sync
  (CTRL-05); HA pairing no longer blocks the API runtime (CTRL-06).
- The commit-confirm timer forwards only an environment allow-list (CTRL-21);
  `show`/`clear` words are validated and `lookup` is bounded (CTRL-28);
  sessions are bounded under clock jumps and HSTS is sent (CTRL-29).

### HA and config sync

- The standby becomes ready: the readiness digest no longer contains
  member-local addresses (HA-02, HA-03); a stale standby goes cold after 5 s,
  so killing the active member's agent fails over instead of leaving both
  members backup (HA-04); conntrack sync replicates sessions again.
- A config-sync peer can no longer manage the receiving member: accounts,
  groups, AAA, update, SSH and console stay local, and sender-local addresses
  are not copied (CTRL-09, CTRL-10). A commit on the backup member warns.
- Wren no longer withdraws a healthy owner's addresses after a slow witness
  exchange (pinned Wren ba95bca).
- WireGuard through an HA pair follows a takeover in about a second, also when
  the new owner was VM-paused: its wall clock lagged, and the remote peers
  dropped its handshakes as replays until the lag had passed (6 s to beyond
  15 s measured). The owner now replicates its clock to standbys that
  announce support, and a member that takes over steps its clock forward to
  its predecessor's after taking the VIPs and before reconfiguring WireGuard.
  The socket-activated `wren-ha-clock-step` helper takes the step; it holds
  only `CAP_SYS_TIME`, and Wren keeps `ProtectClock` and no clock capability.
  The step is forward-only and logged: at most 10 minutes, at most 60 seconds
  between two NTP-synchronised clocks, never by an NTP-synchronised member
  from an unsynchronised peer, and at most 10 minutes in total per boot. The
  helper reads the predecessor's clock from where the agent publishes it,
  outside Wren's reach. A refused step is reported by
  `sentinel show health` (`ha-clock-behind-peer`) until NTP resolves it.
  Checked by `checks.ha-wireguard-failover`.
- A recovering higher-priority member no longer preempts a takeover that is
  still in progress. After the owner's Wren was killed, its restarted
  coordinator took the pair back 3 to 4 s after the fault; a WireGuard
  takeover still waiting for a handshake retry lost the pair before it
  forwarded, so one fault cost two handovers (3.95 s of outage). The
  witness now lets a member preempt only after the owner has held its
  authority for 10 s (Wren `PREEMPT_HOLD_MS`). Checked by the witness
  failover checks, which assert the hold.
- A takeover no longer closes the new owner's configuration gate. Every VRRP
  virtual address is now emitted to the agent (`virtual_addresses`) and counts
  as a local destination on both members whether or not the member holds it.
  Taking the VIPs then changes no `to firewall` rule, and the agent only adds
  the address for its own sockets. Before, the takeover rewrote the rule set
  with the gate closed: the new owner dropped 1 to 6 forwarded packets, and
  could lose its own first witness renewals and with them, rarely, its fresh
  lease (seen as a 0.13 to 0.35 s VIP gap within 3 s of a takeover). Checked in
  `checks.ha-witness-failover`, `checks.ha-wireguard-failover`,
  `checks.ha-witness-synproxy-failover`, `checks.ha-failover` (plain VRRP) and
  `checks.ha-two-node-flow`, which count the agent's gate closures from just
  before each fault to 3 s after promotion. A VIP whose prefix length the
  interface does not already carry (a `/32` VIP, or one outside its subnets)
  still takes the rewrite.
- With a lease, an owner now holds its VIPs on the lease alone. Wren renews
  the lease only while the data-plane agent's report is fresh (100 ms) and
  eligible. A stalled or ineligible agent therefore gives up the VIPs when the
  lease ends, at most about 0.45 s after it stops. One late report no longer
  withdraws them: before, Wren withdrew the VIPs at the first stale report.
  The leased failover checks
  (`checks.ha-witness-failover`, `checks.ha-wireguard-failover`,
  `checks.ha-witness-synproxy-failover`, `checks.ha-masquerade-failover`,
  `checks.ha-log-stall`) stop the owner's agent. Inside the owner they time
  how long until both VIPs are gone. They also assert that the standby takes
  over and keeps the VIPs for 3 s.

### Updates and boot trust

- No slot can be written during an unblessed trial boot (CTRL-11); an
  interrupted first freshness check no longer refuses updates forever
  (CTRL-23); a new channel label inherits the key pin and sequence floor
  (CTRL-24); `sha256:` digests are accepted consistently (CTRL-25); an
  unversioned local proof needs `--allow-downgrade` and raw-signature copies are
  bounded (CTRL-26); a prior boot's retry time no longer defers recovery
  (CTRL-22).

### Image and supply chain

- DP-34: IPv4 packets with options are refused on stateful zones (TCP and
  UDP whose IPv4 header carries options cannot be tracked or translated).
- IMG-02: imported `$1$`/`$5$`/`$6$` hashes now work over SSH as well as the
  API; the shipped libcrypt also verifies md5crypt and sha256crypt (new
  passwords stay yescrypt). Checked by `checks.legacy-hash-login`.
- IMG-03: no enrollment payloads ship for the per-build development keys;
  systemd-boot and the UKI are signed after the image is assembled, so
  `.#sentinel-image-unsigned` and its usrhash are the attestation target;
  signatures use a fixed signing time.
- IMG-04: nixpkgs advanced to nixos-26.05 2026-11-16 (curl 8.23.0, OpenSSH
  10.6p2, zlib CVE-2026-85091, Linux 6.12.117, ...); libcap 2.78, the
  Net-SNMP SMUX fix, Suricata 8.0.7, SQLite 3.54.1, lego/dnsproxy with current
  golang.org/x and gRPC modules and a Linux-PAM without Berkeley DB are
  backported into the shipped closure without rebuilding nixpkgs; HAProxy is
  3.4.1. The eBPF object keeps its own pinned
  toolchain (`nixpkgs-ebpf`), so a userspace bump no longer moves `ebpfHash`.
  The gate's remaining 21 findings and 171 kernel matches have PROPOSED,
  unreviewed waivers in `scripts/cve-waivers.json`; the gate fails until a
  person reviews them.
- Release CVE review: the image ships Linux 6.12.119 (the pin's recipe at the
  newer 6.12.y source, `nix/kernel.nix`), HAProxy 3.4.8, glibc 2.42-113 (the
  release/2.42 branch head), gzip 1.15, krb5 1.22.3 and hostapd 2.12, and
  patched GLib (CVE-2026-58016) and sudo (CVE-2026-35535); cyrus-sasl is
  built without SRP; lego, dnsproxy and libcap's captree are built with Go
  1.26.11. Backports also rewrite bare store hashes after whole base names,
  which GLib's own binaries require. `checks.image-security-floor`
  fails the build when the image closure falls below a recorded version
  floor, when a backport did not replace the package it backports, or when
  the `sqlite3` shell or `ocspcheck` ships.
- IMG-05: an image-level CVE gate with a maintained Nix-to-NVD CPE table
  (`scripts/nix_cpe_map.json`), the kernel cataloger and vulnix as a second
  source; it fails when a critical package cannot be matched.
- IMG-06: rsyslog is built with only the modules Sentinel renders; no
  compiler, binutils or -dev output ships (`checks.image-closure`).
- IMG-07: `sentinel-boot-late` waits only for the links Sentinel configured.
- IMG-08 / EDGE-03: charon stays off without an IPsec configuration
  (already on the candidate, now asserted at boot); pkexec is no longer setuid.
- IMG-11 / STATIC-04: the image names its release (`IMAGE_VERSION`, raw file
  name), the agent's store name carries its crate version, ESP files no longer
  date from 2098, and `sentinel --version`, `show version` and the OpenAPI
  info report the source revision.
- IMG-12: the unprivileged-user-namespace builder prerequisite is documented.
- STATIC-03: the changelog, README, SECURITY.md and operator guide describe
  the release as it is.
- STATIC-07 / STATIC-08: the console browser suite resolves the pinned password
  helper (or stops with a clear message) and removes its Chromium profiles on
  every exit path.
- STATIC-09: a licensing and corresponding-source note for distributors.
- STATIC-10: CI fails when nixpkgs is older than 21 days or an input floats.
- STATIC-11: the exported modules set no password and no autologin; only the
  development VM (`nix run .#vm`) has its known console login.
- PROV-01: `nix run .#seed-image` seeds a raw image's data partition for a
  cloud import, refusing configurations with no way in.
- PROV-02 / HA-00: the data filesystem is checked and grown offline before its
  check and mount, and a failed grow no longer fails the boot.
- PROV-04: `sentinel config check` warns for zoned NICs without `hw-id`.
- Found in qualification: the ESP is mounted `noatime`, so read-only update
  checks no longer write the boot partition; an encrypted install opens the
  target's volume under its own mapper name, so installing onto a second disk
  no longer unmounts the running box's own state; the full-screen installer
  no longer exits on a serial console that does not answer cursor queries.
- Community release workflow: opt-in single-operator approval mode
  (`RELEASE_SINGLE_OPERATOR`).

### Release 1.0.0 datapath

- DP-15: zone and global blocklists and GeoIP countries name sources only.
  The LAN can reach a listed address and receive its answers; whatever a
  listed address starts is still refused. There is no outbound blocklist.
  Checked by `checks.blocklist-direction`.
- DP-31: `syn-protect` proxies a port only on the zones that admit it (an
  accept rule, a port-forward or a load balancer). Outbound connections from
  other zones to that port are no longer proxied. A port no zone admits that
  way stays proxied everywhere, and `config check` says so.
- Known limitation: IPv6 is not SYN-proxied in 1.0; the SYN proxy protects
  IPv4 only. `config check` names every zone where a protected port is
  reachable over IPv6. The IPv6 proxy is planned for 1.1
  (`docs/design/dp35-ipv6-synproxy.md`).
- IPv6 SYNs are MSS-clamped like IPv4 (PPPoE included). ICMPv6 errors about
  connections behind NPTv6, or quoting extension headers, now reach the host.
  Checked by `checks.v6-mss-npt-related`.
- `velstra verify-ebpf` (and so the `ebpf-verifier` checks) refuses a program
  that uses more than 700,000 verifier instructions.
- PERF-02: masquerade no longer collapses to a few hundred new connections per
  second after one ICMP echo or port-forward. Each new connection examines a
  fixed window of 128 ports, whatever the box has seen before. The handbook
  states the remaining ceiling: about 31,000 concurrent connections to one
  remote ip:port per public address, with refusals counted in
  `egress_nat_no_candidate`. Checked by `checks.nat-cps` (2 x 20,000 opens at
  2000/s) and `checks.nat-domain-cgnat`.
- Known limitation, documented (HA rolling upgrade): masqueraded connections
  that a 1.0 member owns do not survive a takeover by a pre-1.0 peer. The
  older allocator cannot find their ports. This is unchanged by PERF-02.
  Upgrade the standby, fail over to it, then upgrade the old primary, and
  never fail back onto a peer that is not yet upgraded. The 1.0 readiness
  digest change (DP-13/DP-15) already makes the 0.4 to 1.0 upgrade
  non-hitless.
- Known limitation, documented: a NIC that strips VLAN tags in hardware makes
  the parent's zone judge VLAN traffic under native XDP (DP-22); turn
  `offload rxvlan` off on such a parent.

### Release verification

Every `checks.x86_64-linux.*` check (207) is run under KVM, with Fabric and
Wren built from clean source archives, and the release is not tagged unless
each one passes or is listed here with its reason. Result (2026-11-22/23):

- The full run covered the 206 checks of the time: 202 passed on every run.
  `checks.ha-bound-unit` (the 207th) came with the HA changes below and passed
  in every later run. Two failures were defects in test fixtures, fixed
  before release: `checks.ipsec-route-ownership` planted its foreign route
  with Wren's own `static` protocol, and
  `checks.observe-readonly` expected the SYN-proxy table at half its size.
  `checks.ha-witness-synproxy-failover` failed 2 of 5 runs on takeover timing,
  which the HA changes in this release address. `checks.source-cohort`
  compares the `flake.lock` pins with the sources, so it runs on the re-pinned
  release commit.
- After the HA changes, 47 checks were run again and all passed: agent
  lifecycle and configuration, forwarding, image, console, API, every routing
  protocol, and the verifier on every kernel. The host test suites of Fabric
  and Wren passed too. The HA checks then ran one at a time on idle builders.
  On the release trees, 34 of 35 runs passed:

  | check | passed |
  |---|---|
  | `ha-witness-synproxy-failover` | 8 of 8 |
  | `ha-witness-failover` | 5 of 5 |
  | `ha-wireguard-failover` | 4 of 5 |
  | `ha-failover`, `ha-synproxy-failover` | 3 of 3 each |
  | `ha-napt-mixed-version`, `ha-log-stall` | 3 of 3 each |
  | `ha-pair`, `ha-two-node`, `ha-two-node-flow` | 1 of 1 each |

  The one failure released a stalled agent's VIPs after 0.507 s, against the
  0.505 s bound of the time. That bound has since been derived term by term
  and is 0.54 s.
- HA takeover, from the client's own capture: the time from the outage start
  to the new owner's first frame, against its design.

  | fault | measured | design |
  |---|---|---|
  | agent crash | 0.43–0.47 s | 0.675 s |
  | Wren crash | 0.21–0.28 s | 0.32 s |
  | owner VM paused | 0.32–0.42 s | 0.47 s |

- The data plane loads under the verifier on kernels 6.6, 6.12, 6.18 and the
  CI runner's 7.0. The largest program per kernel, against the
  700,000-instruction budget of `velstra verify-ebpf`:

  | kernel | program | instructions |
  |---|---|---|
  | 6.6 | `velstra_egress_v6` | 486,883 |
  | 6.12 | `velstra_egress_v6` | 478,284 |
  | 6.18 | `velstra_egress_v6` | 505,079 |
  | 7.0 | `velstra_v4_state` | 309,389 |

  On 7.0 all 24 programs verify, and the IPv4 handoff probe passes 54 of 54.
- After that, the release trees changed only in documentation and test bounds.
  On the final trees these all pass: the `velstra-ebpf` build against the
  pinned `ebpfHash`, `checks.ebpf-verifier-6-12`, `checks.ha-bound-unit`,
  `checks.commit` and the documentation build. Every check evaluates.
  `checks.source-cohort` is the exception, since it needs the re-pinned
  `flake.lock`.

Defects found by qualification and fixed before release, beyond the audit
findings above:

- An update fence missed a same-size rewrite of a protected file within one
  kernel timestamp tick (pre-6.13 kernels stamp writes from the coarse
  clock); a fence now records a file's stamp only once that tick has passed.
- The once-a-second recovery timer held the configuration locks even with
  nothing to recover, so an update check or the API's update admission could
  be refused as busy at random; an idle tick no longer locks.
- An escalated `configure` session let an operator retire their own account;
  installing onto a second disk could unmount the running box's state; the
  full-screen installer exited on a serial console; read-only update checks
  wrote the boot partition (see the sections above).

### Earlier work in this release

#### From the 2026-10-26 candidate to the audit

Summarised from the commit history between the 1.0.0 candidate date and the
start of the remediation (102 commits); see `git log` for detail.

- **Platform:** the appliance base moved to NixOS 26.05 with the Linux 6.12 LTS
  kernel, verified against the 6.6, 6.12 and 6.18 eBPF verifiers. Fabric and
  Wren are pinned to a single reviewed source cohort, with a legacy HA
  allocator retained only as a test fixture.
- **Updates:** durable, guarded OTA image-update jobs, the native update
  provider, boot-identity validation of counted UKI names, bounded signed
  downloads, validated update URLs, and an operational update console.
- **Configuration and apply:** atomic configuration permissions under a
  restrictive umask, concurrency-safe locks and group lookups, live firewall
  intent preserved across periodic refresh, commit-confirm and rollback
  publishing the running intent, transactional provisioning and uplink
  rollback, and CLI failures propagated as exit status.
- **HA and config sync:** config sync fenced durably before policy application
  and authorized before acknowledgement; optional witness grants and two-node
  pairing documented; HA continuity checks kept in the mandatory release floor.
- **Management plane:** hardened admission authentication, authoritative
  privileged command results, clustered management and system health, and
  atomic HTTP 400 refusals attributed in the console without replay.
- **Release engineering:** a Community release workflow that qualifies and
  signs image bundles, a source SBOM with coverage checks, source and runtime
  artifact policies, rejection of bootable artifacts anywhere in history, and
  the real yescrypt helper in CI.
- **Security fixes:** the findings of the 2026-10-26 security audit, the
  Fabric XDP control-plane and malformed-packet fix, and the Rustix xattr
  advisory in Sentinel and the pinned Fabric build.
- **Documentation:** the operator manual rewritten around tested deployment
  tasks, focused setup guides, branding, contribution templates and private
  security reporting.

#### The 2026-10-26 candidate

This was written for a 1.0.0 release on 2026-10-26. That release was not
tagged or published; it is kept as the record of what the candidate
contained at that date.

#### Added

- Optional declarative fleet management with provisioned mTLS identity,
  independent Ed25519 command signatures, challenge/target binding and durable
  replay protection. Signed revisions use the existing validation, CAS,
  independent apply worker and explicit commit-confirm recovery engine.
- Fleet telemetry requests, member-local enrollment across HA synchronization,
  and a shared-form enrollment/disconnect workflow in the embedded console.
- Verified network samples and an account-preserving CLI batch, a QEMU/Proxmox
  quickstart, and pinned QEMU firmware for the installer workflow.

#### Fixed

- DHCP WAN acquisition and address replacement refresh Fabric's live SNAT
  targets without restarting the agent or clearing established connection state.
- Enrollment rotation rejects late telemetry acknowledgements as well as late
  signed commands, preserving the new identity's replay-protection state.

#### Release verification

- Rust formatting, check, warning-free clippy and workspace tests; full browser
  console/field coverage; real mTLS, network, HA and recovery VM regressions.
- Appliance disk image and installer ISO builds and installer/verified-boot
  checks. Deployment-specific hardware and firmware trust remain operator-owned.


#### Added

- **The firewall log is searchable, and reaches back further than fifty lines.**
  `show firewall log` took no arguments and printed the last fifty lines, which
  is not enough to answer "what happened at nine this morning". It now takes a
  depth (up to 5000 lines) or a period — `since 15m|1h|6h|24h|7d` — both bounded
  here rather than passed through, because those words reach `journalctl`. The
  console gets the same under **Policy → Firewall log**: one row per refusal,
  marked by verdict, with the time, the source and what it was carrying, and the
  reason; a search box that narrows what is already on screen; and **Every line**
  for the journal unparsed. A row's **Explain** opens the packet trace with that line's numbers
  filled in — the log records the counter that was bumped, not the rule that
  decided, so the tracer is the honest way from a line to a rule. The old
  read-only *Firewall → Recent log* panel is gone; this replaces it.

#### Fixed

- **The packet trace and the packet capture no longer cover their own answer.**
  Both put their query form in a `.card.addpanel`, which the console styles as a
  drawer fixed to the right edge — the right 44rem of the page, on top of
  whatever is under it. For an add-form that is opened and closed again that is
  the point; for a form that is always open it meant the trace walk and the
  capture output were read through a panel sitting on them. Both are now cards
  in the page, with their fields on the same mask grid every other form uses.
- **`checks.update` updates from a different image, as a real update does.**
  It re-sealed the booted medium into the other slot, which `sentinel update`
  has refused since the identical-image guard (two partitions with one
  PARTUUID, an initrd that hangs instead of rolling back) — so the check had
  been red since then. It now builds a donor image (the same appliance plus one
  marker file, hence a different root hash and different GUIDs), attaches it as
  a second disk, asserts the refusal of the identical image, updates from the
  donor, and after the reboot proves by the marker that slot B is what booted.
- **The medium an update was read from must be unplugged before the reboot.**
  The check above found it: slot B is given the source's partition GUIDs (that
  is how the initrd finds it), and a medium still attached at boot answers to
  the same GUIDs — systemd took the *donor's* store partition for `/usr`.
  `sentinel update` from a block device now says so when it finishes, and the
  check blanks the donor before rebooting.
- **`checks.ospfinterop` explains a missed route.** On a timeout it now prints
  both link-state databases, Wren's neighbours and routes and FRR's routing
  table, so a route that never crossed is told apart from an LSA that never
  arrived.
- **Apply says that it is applying.** The button and the pending-changes
  badge show the work while the batch runs — the verb in the present tense, a
  spinner, a pulsing badge — and go back to themselves when the appliance has
  answered. A button that went quiet for the second an apply takes read as a
  button that did nothing, which is when somebody presses it again.
- **A read-only account can no longer stage a change it could never apply.**
  New/Edit/Delete were gated once per view, but every list redraws itself
  after each fetch, and a row's Edit and Delete drawn after the gate ran were
  live — so a read-only operator could stage "delete firewall rule web-in" and
  then sit with a pending change whose Apply *and* Discard were disabled. The
  gate now re-runs whenever the page redraws, and `stage()` itself refuses a
  read-only account with the sentence the buttons carry. Covered by the
  console suite's read-only test.
- **The console has a tab icon.** Browsers ask for `/favicon.ico` on every
  load whether the page names one or not, and every load answered 404 into
  the API log and the browser console. Served as a 96-byte PNG from the API;
  the page itself stays self-contained.
- **`ebgp-require-policy = false` reaches Wren.** The compiled `wren.toml` only
  carried the key when it was `true`. Wren now defaults a missing key to `true`
  (RFC 8212 default-deny), so an appliance that never touched the setting — the
  documented permit-all default — handed the decision to Wren and exchanged no
  eBGP routes at all. The key is written both ways now; `checks.bgp` is the
  proof, run against the current Wren.

#### Added

- **The appliance reports up.** `sentinel report --controller <url>` hands a
  Velstra controller what this box is carrying — per-link rx/tx, the data
  plane's own counters, the rules that are carrying traffic, and the session
  count — as one `ReportStats` call over the wire types the `ports` query
  already used. `--dry-run` prints the list instead of sending it, and
  `--node` names the box to the controller (its hostname otherwise).

  Only observations go: what the links carried, what the firewall did. Nothing
  about the configuration, and nothing comes back — an appliance that took
  configuration from a controller would have two writers for the one document
  it reconciles to. A box whose configuration cannot be read still reports its
  links and its data plane, which is when a controller most wants them.
- **The API describes itself.** `GET /api/v1/openapi.json` (and `sentinel api
  --openapi`) is the management API as OpenAPI 3.1 — every route, its
  parameters, bodies and answers — for a client generator, a Terraform
  provider or an IDE. Open like `health`, because a client has to read it
  before it can know how to sign in. A unit test reads the routes out of the
  router and fails when one is served and not documented, or documented and
  not served. Velstra Cloud serves the same document at the same path.
- **A packet trace: ask before you send.** `sentinel trace --in lan0 tcp
  10.0.0.200 10.9.0.10 22` walks a packet through the configuration in the
  order the data plane takes it — the arriving link's zone, the blocklist,
  source validation, a port-forward's rewrite, the routing decision, the rule
  that wins and the ones that were looked at and passed over (with the
  reason), and the masquerade on the way out — and says what decided the
  verdict. Matching runs over the *compiled* rules, so the ranking is the one
  the eBPF program applies (a MAC verdict, then a link-scoped rule, then a
  typed ICMP rule, then the longest prefix, then the stricter action) and
  cannot drift from it. What the box only knows at runtime — an established
  flow, a learned route, which uplink is up — is named in the answer rather
  than guessed. The console has it under Policy → Packet trace, the API as
  `GET /api/v1/trace`, and `--json` prints the same walk as data.
- **Named update channels + subscriptions — the enterprise update channel.**
  The single `[update] url` grows into named channels
  (`set update channel <name> url|public-key|subscription-key …`, with the
  bare `set update channel <name>` selecting the active one), each signed by
  its **own** pinned Ed25519 key — the community/subscription split from
  LICENSING.md is a trust split, and trusting one channel must never mean
  trusting another. The old bare `url`/`public-key` pair keeps working
  unchanged as the unnamed default channel, so a fielded box loses nothing on
  upgrade. A channel's `subscription-key` is the entitlement, sent to the
  channel server as a bearer token; it is a secret — redacted by the read API,
  masked to its last four characters in `show subscription`, carried to curl
  via a 0600 header file rather than argv, and never logged. **An expired or
  rejected subscription never disables the appliance**: an HTTP 401/403 from
  the channel is answered with a refusal that names the channel and the fix,
  and the one and only consequence is that new images from that channel are
  unavailable — no nag, no phone-home, no degraded data plane; the promise is
  written where the refusal is built (`update::fetch`) and proven by the new
  `checks.updatesub` VM test, which drives a bearer-gated HTTPS channel server
  through the wrong-key refusal (configuration untouched) and the right-key
  install. `show subscription` (CLI and console) reports the channels, the
  active one, whether a key is set (masked), and the last check's outcome as
  recorded — expiry is reported as "not reported by the channel server",
  because no server contract for expiry exists yet and this box does not
  guess. The console's System page gains the channel list with an add panel
  beside the existing update mask.

- **TACACS+ authentication (RFC 8907), completing the admin-AAA trio.**
  `set system aaa tacacs <host> secret <s>` points the login path at a TACACS+
  server the way `radius` and `ldap` already could; the appliance speaks the
  ASCII authentication flow (START, GETPASS, CONTINUE, PASS/FAIL) over TCP 49
  with its own small codec, wire-pinned in tests the way the RADIUS one is.
  The rules that hold for the other two hold here: local accounts are tried
  first, so a box whose directory is unreachable stays enterable; a server
  that rejects has answered and a server that cannot be reached has not; the
  shared secret is redacted from the read API like every other secret; and the
  body obfuscation is called what the RFC calls it — obfuscation, not
  encryption — so the server belongs on a trusted segment. A refusal from a
  directory now names the protocol that refused (RADIUS, LDAP or TACACS+),
  because with three kinds of server configurable, "not accepted" alone sends
  an operator diffing three configs. Authorization and accounting are
  deliberately not implemented: an appliance login needs a yes or a no, and
  what an account may do is decided by its group. The web console gains a
  TACACS+ server list beside the RADIUS and LDAP ones, and a new
  `checks.aaa` VM test drives the flow against a real tac_plus server —
  including the wrong-password 401 and the directory-outage 503 staying
  distinct, and the local account still entering while the directory is down.

- **`delete system aaa …` now works.** The completion tables offered `delete`
  for the RADIUS and LDAP entries, but the delete grammar had no arms for
  them: every attempt ended in "unknown delete path". A server can now be
  removed by host, an optional field cleared, and a required field (a shared
  secret, an LDAP base-dn) answers with the delete that works instead —
  a server without its secret is not a server.

- **`show version` says which image is running, not just which version number
  somebody typed.** An A/B update that demonstrably replaced the running system
  — new slot, new dm-verity root hash, new store path for every binary —
  printed the identical two lines before and after, which on a box that updates
  A/B leaves its one identifying command unable to answer. It now prints the
  dm-verity root hash of the running `/usr` (the value the kernel is actually
  enforcing, so it changes if and only if the image does) with the slot backing
  it, and the Nix store path hash of each running binary underneath. Twelve hex
  characters is short enough to read over the phone. A boot with no verity —
  a VM, the installer medium, a dev build — says so plainly instead of printing
  a number that looks like an answer.

- **The appliance says when its clock cannot be trusted.** A box that boots
  years slow routes and filters exactly as usual while every log timestamp is
  wrong, every certificate expiry is judged against a date that has not
  happened, and every scheduled firewall rule opens its window on the wrong
  day. `show version` now carries a `clock:` line and `show status` repeats it
  while it is bad; the judgement is the kernel's own clock-discipline flag —
  the same signal `timedatectl` reports — and a reading that also looks
  implausible is quoted as corroboration, never as the reason. A commit
  carrying a time-based rule warns on the spot, and the timer that re-applies
  at each window boundary writes the same warning to the journal. Nothing is
  corrected automatically.

- **`commit` warns when it has just changed the way you reach the box and
  nothing has been saved.** A commit applies to the running system and a `save`
  writes the boot config, so a changed SSH key, login password, SSH daemon, web
  console or firewall decision on the management path is undone by the next
  reboot — and by the next commit, which reloads from the saved file. The
  warning names the paths that changed, says the next boot loads the saved
  configuration instead, and says `save` is what makes it stick. It is a
  warning, never a refusal. Which paths count is derived from the configuration
  model rather than listed, so a setting added under an account, an
  administration service or a management-port rule is covered the day it is
  added.

## [0.4.2] — 2026-08-02

A test fix; the appliance is unchanged.

### Fixed

- **`checks.api` asserted a section the console no longer has.** Its list of
  "every management section is reachable from the browser" still named
  `view-routes`, which stopped existing when routing became one section with a
  pane per protocol. The check was describing an older console and failed on a
  correct page. The panes are now asserted alongside the view, because a
  routing section can be present while every protocol inside it has gone —
  and a green check that guarantees less than it claims is worse than a red one.


## [0.4.1] — 2026-08-02

A build fix: 0.4.0 shipped with an `ebpfHash` that no longer described the data
plane it pins, so every `nixosTest` refused to build.

### Fixed

- **`ebpfHash` matches the pinned data plane again.** Repinning fabric to 0.4.0
  brought in the port-mapping commit, which changes `velstra-ebpf` — so the
  object's hash changed with it and the pin was left naming the old one. Every
  check that boots a VM failed with `hash mismatch in fixed-output derivation`;
  the appliance itself was never affected, because a build that cannot produce
  the object cannot produce a wrong one either.

  Worth writing down, because it will happen again: a **local** check does not
  catch this. Nix finds the old object already in the store under the old hash
  and never rebuilds, so the mismatch only appears on a cold store — which is
  what CI has and a workstation does not. Verify a repin by forcing the rebuild
  (put a deliberately wrong hash in and read the real one out of the error),
  not by watching a check go green.

## [0.4.0] — 2026-08-01

The release the appliance becomes usable without a terminal: a web console that
can drive every section the CLI has, accounts to drive it as, and a large part
of the remaining parity list — intrusion detection, a captive portal, GeoIP,
CGNAT, SYN protection, ACME, flow export and remote logging.

### Added

- **A web console.** Every section the CLI has is drivable from the page, and
  the page writes **CLI commands** rather than a configuration document — so
  there is one grammar, one validator and one audit trail, and a setting the
  console can reach is by construction a setting the appliance understands.
  Edits stage locally and are applied on a word from the operator; Validate
  checks the batch without committing it. The page fetches **nothing** from
  outside itself — no webfont, no CDN, no analytics — because an appliance is
  expected to work on an isolated network, and a console that renders as
  unstyled text during an incident is not a console. It is served from the
  appliance's own API and needs no build step.
- **Accounts and permission groups.** `[[system.group]]` writes a permission
  down once and accounts point at it, so nobody has to remember what a
  particular account may do. Two levels only, deliberately. A password is hashed
  by the appliance and only the hash is stored; `POST /api/v1/login` answers with
  that account's own token. Shell access and management access stay separate
  grants — an account with no group can log in to the box and reach nothing
  through the API. `show users` reports them from the saved configuration, which
  is the authority, rather than from the token directory, which is only secrets.
- **Intrusion detection and blocking (C11).** Suricata watches the wire; an
  alert can block its source through the eBPF blocklist — never through
  Suricata, so a detection engine failure cannot become a forwarding failure. A
  block has a deadline, an operator can lift one or all of them from the CLI,
  and `sni-block` refuses a server by the name it announces in TLS, blocking it
  as a *source* so its answers never return.
- **A captive portal (C20).** A guest zone holds every device until it logs in.
  Admission is keyed by MAC, so one decision covers both address families, and
  the appliance answers RFC 8910/8908 rather than intercepting traffic to
  announce itself — interception is what makes portals fight with HSTS.
- **NAT-PMP port mapping (C18).** A host on the inside can open an inbound port
  for a while. Third-party mapping is impossible rather than merely refused, and
  UPnP is declined on purpose.
- **Blocking by country (C15).** `dbip-country-lite` is extracted at build time
  and countries expand to ordinary CIDRs, so the datapath does not grow a GeoIP
  engine — only a larger blocklist.
- **Domain groups and rate limits (C15).** A firewall rule can match DNS names,
  with an on-disk cache so a failed lookup does not silently empty a blocking
  group; and a rule can carry a `limit`/`burst` token bucket.
- **SYN protection (C15).** `syn-protect` on a port completes the handshake with
  a cookie before the real connection is opened.
- **Deterministic CGNAT (C16).** A fixed block of WAN ports per internal address
  gives attribution without a translation log. `show nat cgnat` asks the agent,
  so there is one implementation of the answer rather than two.
- **Source validation (uRPF/BCP 38)** per zone, with the DHCP and link-local
  exemptions a real link needs.
- **Destination-end rules.** A rule may constrain its destination address as
  well as its source, and a rule's destination *zone* is now enforced.
- **ACME certificates (C19).** `ca = "acme"` really obtains certificates, in a
  timer rather than in the commit, verified against a real ACME server.
- **Load-balanced services (C22)**, configured from the CLI and reported by
  `show`.
- **Remote syslog (C12)** — the journal shipped to collectors as RFC 5424 — and
  **IPFIX flow export**, which sends **deltas** because a collector sums what it
  receives.
- **Alerts (C23).** A failed unit reaches a webhook or a mailbox. The event
  source is systemd itself rather than a grep over the journal, and the watched
  list is deliberately narrow.
- **A UDP broadcast relay (C18)** between segments, and **packet capture from
  the console**, within limits.
- **The data plane's fail-closed switch**, exposed in the CLI.
- **IS-IS authentication** in the CLI (cleartext, HMAC-MD5, HMAC-SHA-256).
- **The appliance answers what a value means.** `GET /api/v1/lookup/{kind}/…`
  resolves an AS number over RDAP and a name through the resolver the box
  already uses, cached, with reserved ranges answered without a request. It
  belongs on the appliance rather than in the browser: a console that asks a
  whois service directly hands the operator's network to a third party, and on
  an isolated box it would show nothing at all.
- **A warning for an addressed interface left without a zone** — the commonest
  way traffic ends up governed by nothing in particular.
- **HA conntrack sync (C9)** — `set system conntrack-sync`: mirror the eBPF
  conntrack table to peer firewalls (`listen` / `peer` / `interval`) so established
  NAT'd connections survive a VRRP failover instead of being dropped. `peer` is
  repeatable, so it scales past a pair to an **N-node full mesh** (matching VRRP's
  and config-sync's own N-node support). Completes the HA triad: VRRP (virtual IP)
  + config-sync (running config) + conntrack-sync (connection state). The
  `checks.conntracksync` nixosTest proves a masquerading master pushing its flow
  table to **two** backups, both applying it into their own conntrack map, end to
  end in the eBPF datapath. Docs: a new HA-conntrack-sync handbook section and a
  three-node HA-cluster example.
- **DHCPv6 relay (C18)** — `set services dhcp-relay server6 <ip|ff05::1:3>`: the
  IPv6 sibling of the DHCP relay, on the same in-image dnsmasq `--dhcp-relay`
  engine. A link can relay IPv4, IPv6 or both (each family needs a static address
  of its own — the v6 relay stamps the interface's `address6`). `checks.dhcprelay6`
  nixosTest proves a client on a server-less segment obtaining a lease from a
  far-segment DHCPv6 pool through the relay.

### Fixed

- **PPPoE and SNMP configuration injection is rejected**, and staged secrets are
  written `0600` — config-sync's secret included. An IPv6 peer is bracketed, and
  a protocol unwrap is guarded.
- **A service claims the router-NAT namespace**, so a port forward's reply is
  not lost to a policy-scoped conntrack miss.
- **`show configuration` was dropping settings it owns** — permission grants, the
  captive portal, port mapping, IS-IS authentication and the CGNAT leaves were
  all settable and none of them came back out, so a saved configuration quietly
  lost them. A certificate subject may now contain a space.
- **Every `show` reads the configuration the API was pointed at**, so a console
  serving one file while a `show` beside it reads another is no longer possible.
- **`syn-protect` is offered where it is looked for** in the CLI.
- **Three console defects that each looked like the console working:** Validate
  cleared what it had just validated so the change could no longer be applied; a
  batch whose first command would be refused applied the rest anyway; and a
  failed read left an empty page indistinguishable from an empty configuration.

### Changed
- **Repin fabric for the SRv6 L2 data plane (B9).** The appliance's eBPF object
  now carries the full SRv6 `End.DT2U` L2 path — headend encap (`SRV6_CONFIG` +
  `SRV6_FDB`, `srv6_encap`) *and* endpoint decap (`SRV6_LOCAL_SIDS`, `srv6_decap`)
  — alongside the existing VXLAN/Geneve overlay, so two fabric hosts bridge an L2
  tenant over SRv6 end to end. `ebpfHash` bumped to match the rebuilt object;
  verifier acceptance is confirmed by the nixosTest suite loading it (`checks.nat`
  boots and NATs green with the SRv6-enabled object). SRv6 is a fabric-level
  primitive with no Sentinel CLI surface yet.

### Tested

- **The console is driven in a real browser.** `tests/console/` clicks its way
  through every rail entry, every create panel and every mask, and `checks.console`
  runs it in the build sandbox — no VM, because loopback and `--no-apply` are
  enough. Three failure modes that pass every static check and every unit test
  live here: a function that was never written, an element a redesign removed,
  and a command the appliance answers with "unknown set path". It found that 19
  of 22 create panels staged a path the CLI refuses.
- **Per-protocol routing VM checks for RIPng, Babel and IS-IS** — two-appliance
  `nixosTest`s (`checks.ripng` / `checks.babel` / `checks.isis`) that form an
  adjacency over the real Velstra datapath and verify each node learns and installs
  the other's redistributed prefix, closing the standing per-protocol coverage gap
  (RIP/OSPFv2/OSPFv3/BGP/BFD/VRRP already had one). IS-IS also confirms Velstra's
  XDP passes its L2 (non-IP) frames. The Babel check surfaced a real requirement —
  Babel needs a unique per-node `router-id` (it keys route origins on it, RFC 8966
  §3.5); the docs/examples set one.

## [0.3.2] — 2026-07-12

## [0.3.1] — 2026-07-12

## [0.3.0] — 2026-07-11

Completes NAT and the interface-type matrix, adds time-based firewall rules and a
stateful DHCPv6 server, and brings high availability to the appliance: CLI-
configurable SSH with per-user logins, and config sync across an HA pair. Ships
with a complete CLI handbook. Each slice ships with a `nixosTest` that loads the
real config (and, where it touches the datapath, the real eBPF) in a sandboxed VM.

### Firewall & NAT

- **Hairpin NAT (NAT reflection)** — the eBPF-datapath piece deferred in 0.2.0:
  reach a port-forwarded service via its public IP from inside
  (`nat destination … hairpin`).
- **NPTv6 / NAT66** (RFC 6296) — stateless, checksum-neutral IPv6 prefix
  translation (`nat npt66`).
- **Time-based firewall rules** — a rule may carry a weekly local-time schedule
  (`rule … schedule days/start/end`) and is only in force while its window is
  open; a systemd timer re-applies at the boundaries.

### Interfaces

- **MACsec (802.1AE)** encrypted point-to-point links and **L2TPv3** Ethernet
  pseudowires, completing the VyOS interface-type parity list.

### Services

- **Stateful DHCPv6 server** (`interface … router-advert dhcp6-pool`).
- Dynamic-DNS PATH fix (`ddclient` gets iproute2 + util-linux); end-to-end mDNS
  reflector and DHCP-relay VM tests.

### High availability & management

- **SSH management, CLI-configurable** — `services ssh` (daemon port / listen /
  password-auth, key-only by default) and `system login <user>` (per-user SSH
  keys + crypt(3) hashed passwords, VyOS-style; accounts created at commit via
  `mutableUsers`).
- **HA config sync** — `system config-sync` pushes the running config to peer
  firewalls on every commit, over the existing REST API (shared bearer secret,
  loop-safe).
- **VRRP, BFD and OSPFv3** are now covered by end-to-end 2-node `nixosTest`s
  (VRRP virtual-IP failover, BFD sub-second fast-detection, OSPFv3 IPv6 adjacency)
  — including a fix to the wren daemon so graceful shutdown (and thus a clean VRRP
  hand-off) runs under `systemctl stop`, not just Ctrl-C.

### Documentation

- A complete **CLI handbook** in the mdBook — every command by section, with
  worked examples and four full example configurations, auto-published to GitHub
  Pages.

## [0.2.0] — 2026-07-07

A large release. Sentinel gains a coherent VyOS/JunOS-style configuration
shell, the full per-object routing surface, an on-box PKI, a REST management
API, NAT64/DNS64, and a reboot-persistence fix — all still driving the one
declarative config model.

### Added

- **A single-paradigm configuration shell (pure VyOS/JunOS).** The config is a
  tree and every command names a path in it: `set` / `delete` / `show` /
  `edit` (+ `up` / `top` / `exit`), with the transactional `commit` /
  `commit-confirm` / `save` / `rollback` / `compare` lifecycle. Every line
  means exactly one thing — there is no implicit `set`, no bare-path context
  shorthand, and no absolute-path mode switching. The edit context renders as
  its own `[edit …]` banner line above a short prompt, and a `*` in the prompt
  marks uncommitted edits. Per-object configuration throughout (interfaces,
  rules, NAT, zones, neighbors, areas).
- **A readable CLI presentation layer.** Grouped, aligned, coloured `help`
  (with `help <command>` details and examples), contextual Tab/`?` completion
  with per-keyword descriptions, colour-coded errors/warnings/success (TTY
  only, `NO_COLOR` respected), and did-you-mean guidance — mistyped commands,
  retired spellings (`no`/`do`/`end`), and bare config paths all point at the
  correct VyOS spelling.
- **Value hints everywhere (vtysh style).** Every value position shows what to
  type: `<A.B.C.D>`, `<X:X::X:X>`, `<A.B.C.D/M>`, `<1-65535>`, `<1-4094>`,
  `<xx:xx:xx:xx:xx:xx>`, `<host:port>`, … as display-only completion entries
  (Tab never inserts them) plus a dimmed inline ghost hint at single-value
  positions. Live names are offered wherever a value references something that
  exists: interfaces, zones, rules, NAT rules, groups, route filters, VRFs,
  IPsec connections, PKI CAs/certificates, WireGuard tunnels. The completion
  list is typographically layered (bold keywords, italic hints, dim
  descriptions) and the command word highlights green/red as you type.
- **C14 — MACVLAN + QinQ.** `type = macvlan` (a pseudo-NIC with its own MAC on
  a parent, `macvlan-mode`), and `vlan-protocol 802.1ad` on a VLAN subinterface
  for 802.1ad QinQ (stack a C-tag VLAN on an S-tag VLAN) — rendered as networkd
  netdevs.
- **L2 done right: bridge/bond members and 802.1Q on the device.** Membership
  now lives on the bridge/bond itself — `set interface br0 member eth1`
  (repeatable, per-member delete); the old per-NIC `master` field is gone. A
  bridge can be `vlan-aware` with per-port `vlan-tagged <ids>` and
  `vlan-untagged <pvid>` (rendered as networkd `VLANFiltering=` +
  `[BridgeVLAN]`). A VLAN subinterface named `<parent>.<id>` infers `parent`
  and `vlan` from its name at commit.
- **WireGuard moved under `vpn`.** `set interface wg0 type wireguard` creates
  the interface (address/zone as usual); keys and peers live at
  `set vpn wireguard wg0 private-key|listen-port|peer <pubkey> …` next to
  IPsec — cross-checked both ways at commit.
- **Config-model audit fixes.** `firewall rule … to <zone>` is now optional
  and draws an explicit commit warning (the datapath does not enforce the
  destination zone yet — rules apply from their source zone); broad
  drop/reject rules are rejected with the working alternative named. List
  fields (BGP communities/networks, IGP interface/redistribute lists, group
  members, service upstreams, VRRP addresses, …) gained per-item add/remove
  instead of replace-on-set. Dozens of new validations: injection-shaped
  characters in SNMP/dyndns/DNS free-text (also rejected again at render
  time), VRF table ranges + collision with multi-WAN policy tables,
  OSPF/IS-IS `dead > hello`, BFD/VRRP/ROA ranges, DHCP pools inside the
  interface subnet, IPsec PSK length, NAT port 0, `protocols import` keyed to
  the routing daemon's actual protocol set. Multi-WAN health checks honour
  per-uplink intervals; a disabled PPPoE interface tears its session down;
  OSPFv3 `redistribute` values the daemon can't express error instead of
  silently vanishing.
- **Full per-neighbour BGP.** Every wren neighbor field is now reachable:
  `local-as`, `update-source`, `ebgp-multihop`, `description`, `shutdown`,
  `hold-time`, and more; route-maps, communities,
  RPKI, confederation, and aggregate-address.
- **Routing policy (`policy`).** VyOS-style `set policy prefix-list` +
  `set policy route-map` with explicit `match` / `set` clauses and
  `match prefix-list`, replacing `[[protocols.filter]]`; route-maps are
  referenced by BGP neighbours, VRFs and redistribution.
- **Per-object IGP + routing surface.** OSPFv2 / OSPFv3 (areas, auth, timers,
  stub/NSSA), IS-IS, RIP / RIPng, Babel, VRRP with interface/route tracking,
  global BFD, multicast (IGMP/MLD), VRFs, and per-protocol redistribution
  filters.
- **C18 — services parity.** LLDP, read-only SNMP, Wake-on-LAN, mDNS repeater,
  dynamic DNS, and DHCP relay.
- **C17 — OpenConnect VPN server.** An AnyConnect-compatible TLS road-warrior
  VPN (`set vpn openconnect …`, served by ocserv): client address pool, pushed
  DNS/routes or full-tunnel, password auth, TLS identity from the on-box PKI —
  the client-VPN modality alongside site-to-site IPsec and peer WireGuard.
- **C19 — PKI + ACME.** An on-box certificate authority with leaf issuance
  (runtime, idempotent, private keys mode `0600`) plus ACME / Let's Encrypt
  account configuration.
- **C12 — REST management API.** `sentinel api`: a bearer-token REST server
  over the *same* config model the CLI edits. `GET`/`PUT /api/v1/config` run the
  exact parse → live-apply → persist path a CLI `commit` takes; `GET
  /api/v1/status` and `/api/v1/show/*` proxy the operational `show` data. No
  UI-vs-CLI config drift.
- **C10 — NAT64 / DNS64.** tayga (NAT64) + unbound (DNS64) for IPv6-only
  networks reaching IPv4 destinations, with a documented no-ALG stance.
  (Hairpin NAT is deferred — it needs the eBPF datapath.)
- **C13 — signed update channel.** `[update]` pins a channel URL + an Ed25519
  release-signing key; `sentinel update check`/`install` fetch a signed
  manifest, verify its detached signature against the pinned key and the image's
  SHA-256 before ever writing an A/B slot — the authenticity gate in front of
  the existing verified-boot slot switch.
- **Per-object polish.** Description and `disabled` on interfaces, firewall
  rules, NAT rules, and zones; DHCP static mappings plus lease / domain /
  router / DNS options; DNS cache-size and local-domain tunables.
- **Integration tests.** Per-protocol routing nixosTests (OSPFv3, IS-IS,
  RIPng, Babel, VRRP, BFD) alongside the existing BGP/OSPF/RIP checks, plus
  new `api`, `pki`, `nat64`, `lldp`, `snmp`, and `dhcp-relay` VM tests and
  interface/service tunable coverage.

### Changed

- **Explicit `ApplyMode { Live, Boot }`** through the config-apply pipeline, so
  boot-time reconciliation and live `commit` share one code path with distinct,
  intentional behaviour.

### Fixed

- **Reboot persistence.** Saved config now fully survives a reboot: fixed a
  boot-time deadlock and the missing runtime re-apply that could leave a
  rebooted appliance short of its saved state.

## [0.1.0] — 2026-07-05

First tagged release of the Sentinel immutable firewall/router appliance.

### Included
- Named zones + per-zone posture, VLANs, firewall (address/port groups,
  port ranges, per-rule log, source-CIDR, reject), NAT (masquerade + DNAT
  port-forwards).
- WireGuard (C1); DHCPv4 + RA/SLAAC + DNS (dnsmasq: forwarding, host-
  overrides, blocklists) + NTP (C7); dual-stack IPv6 + DHCPv6-PD.
- Bridges + bonding, per-interface MTU/MAC (C14 part); full routing CLI
  (BGP/OSPF/OSPFv3/IS-IS/RIP/RIPng/Babel/VRRP/static).
- **PPPoE client + TCP-MSS clamping (C5)** — real WAN uplinks.
- **QoS / traffic shaping (C8)** — per-interface CAKE / fq_codel.
- **C22 — L7 reverse proxy / load balancer.** `services reverse-proxy <name>`
  terminates TLS on a listen port using an on-box PKI certificate and forwards
  to one or more backends round-robin (HAProxy) — HTTP-aware routing + TLS
  termination on top of the datapath's L4 path.
- Verified boot / A-B / secure boot / atomic commit with commit-confirm,
  config archive, rollback-N, diff (C21).

### Not yet included (roadmap)
- IPsec (C2), multi-WAN (C6), stateful HA (C9), IDS/IPS (C11), REST/Web UI
  + AAA (C12), signed update channel (C13), PKI/ACME (C19), and the rest of
  the C-track parity list.

[0.2.0]: https://github.com/Velstra/sentinel/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Velstra/sentinel/releases/tag/v0.1.0
