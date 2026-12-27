# Sentinel 1.0.9 release notes

Sentinel 1.0.9 closes security faults of 1.0.0 to 1.0.8 in the firewall, the console and the routing. It
also repairs OSPF on LANs with several routers, multi-WAN and updates that were undone. These notes say
what was possible before, who is affected and what to check. Seven security-relevant points are still open;
they stand first under Known limitations. *By the source* means here: found by reading the code, not seen
in a test.

The configuration language does not change. Everything that changed is listed in the
[changelog](https://github.com/Velstra/sentinel/blob/release/1.0/CHANGELOG.md).

## What to do first

**Update soon** if one of these holds for your appliance:

- It runs as a virtual machine. On some virtual network cards a zone had no effect at all, and nothing
  reported it. The first entry under Security has a command that shows whether yours are affected.
- It dials in with PPPoE, or uses Wi-Fi or a cellular modem, and that link has a zone. The side towards the
  provider was not filtered at times (Wi-Fi and cellular: by the source).
- A VLAN and the port, bridge or bond it runs on both have a zone, or a bond has a zone. A zone could have no
  effect.
- A port, a bridge or the port below a PPPoE line has no zone and no address and carries VLANs or the line. The
  untagged network on it could reach the appliance over IPv6 (by the source). In some cases it still can after
  the update, see IPv6 without a VLAN tag in the next section.
- You rely on `block`, `geoip-block` or the blocks of the intrusion detection to end connections.

**The update alone does not help** with VPN clients and PPPoE subscribers. If you run `vpn openconnect` or
`services pppoe-server`, whoever can log in reaches every zone and the appliance itself, also when the zone or
the default action says `drop`. This holds for 1.0.9 too. Check today who has an account, and remove the ones
you do not need. Rules with `direction out` can close services on the hosts behind the appliance, but not the
services of the appliance itself; see the first entry under Known limitations.

Read the next section before you start the update. A virtual machine, or a box with a VLAN in a zone of its own,
multi-WAN, BGP with `ao-key`, or an update that was undone can need a step beforehand.

## Before you upgrade

**`commit` and `save` every change you make for the steps below, before you update.** The update restarts
the box with the saved configuration; what is not saved is lost.

- **Check the saved configuration first.** Run this on the version that is running now, as `admin`,
  without `sudo`:

  ```sh
  sentinel config check /var/lib/sentinel/appliance.toml
  ```

  If it ends with `Error:`, correct the setting it names, `commit`, `save`, and run the check again
  until no error is left. Then update. Otherwise the update does not stay: 1.0.9 starts, refuses the
  saved configuration and restarts. After three such starts the box returns to the old version by
  itself, with the configuration unchanged. Plan for no service until then: in a test VM it took a
  little over three minutes, on hardware that starts more slowly it takes longer.

  The known case are `accept` rules written with 1.0.0 or older that
  - have a `source`, a `destination` or a `to`, but no `proto`,
  - have a `to` with a zone that has no static address (DHCP or PPPoE), for example
    `from lan to wan` with a WAN on DHCP,
  - have both a `to` and a `source`.

  **If the box still runs 1.0.0:** that version only warns about the rules with `to`, and the check
  ends without an error. There, also correct each rule for which a warning says that `to <zone>`
  "cannot be enforced", "is not enforced" or "does not narrow a broad rule". Versions before 1.0.0
  say nothing about any of these rules; go through the `accept` rules by hand there. The release
  notes of 1.0.1 show what to write instead.
- **If an earlier update was undone, the box refuses the next one.** This holds for 1.0.0 to 1.0.8:
  once an update has failed its three starts and the box has returned to the old version, that
  version refuses every further update, also the one to 1.0.9. Nothing is written; the box keeps
  running. A box that already runs 1.0.9 no longer does this.

  **Are you affected?** The update, `sudo sentinel update <image> --commit` or, from the update channel,
  `sudo sentinel update install --commit`, ends with this message:

  ```text
  Error: The current image must be permanently assessed, healthy and the next default before staging
  an update. The running entry sentinel-a.efi is blessed; the next default is sentinel-b+0-3.efi. …
  ```

  What counts is the `+0-3` in the name of the next default: no tries left, three used. `a` and `b` can
  be the other way round. If the message names something else, this is not your case; leave the file
  below as it is.

  Expect this on a box with a DNS group, a feed group or a VPN user group that holds addresses: up to
  1.0.8 the check after an update rejected such a box, so its last update was probably undone. 1.0.9
  accepts these groups. In every other case, first find out why the update was undone, or the next
  one fails as well; the point above shows how to check the configuration.

  **What to do:** as `admin`, look at the boot entries:

  ```sh
  sudo bootctl list --no-pager | grep -E 'title:|tries:'
  ```

  `(selected)` marks the version that is running, `(default)` the one the box counts as next. On an
  affected box, `(default)` stands at the entry with `tries: 0 left`. Remove the line that points there:

  ```sh
  sudo sed -i '/^preferred /d' /boot/loader/loader.conf
  ```

  Then run the first command again. `(default)` and `(selected)` now have to stand at the same entry, the
  running version. After that, the update command works as usual. It writes the line anew, so
  there is nothing to put back.

  Remove only the line that starts with `preferred`, and do not change the one that starts with
  `default`. A slip in the `preferred` line does not keep the box from starting: with a misspelt or
  missing line, and even with an empty or missing file, it started the old version. But do not enter
  the name of a slot in the `default` line: the boot loader does not look at the remaining tries there
  and could start the failed version again and again.
- **VLANs with a zone of their own: the zone of the port below no longer applies to them.** This
  concerns network cards, and bonds of them, that have a zone and carry a VLAN in another zone. With
  1.0.9 only the zone of the VLAN decides about its traffic. Traffic that only the zone of the port
  refused passes after the update if the zone of the VLAN accepts it.
  - *Into the VLAN:* rules of the port's zone with `direction out` or `both` no longer apply, and
    neither does its masquerading.
  - *Out of the VLAN:* the rules, the default action and the `block` and `geoip-block` entries of the
    port's zone no longer apply. In 1.0.8 they did on cards that take the VLAN tags off.

  Global `block` and `geoip-block` entries and addresses that the IDS blocks still hold for every
  VLAN.

  **Are you affected?** Look at `sentinel show configuration`: is there an interface with a `zone`,
  and a VLAN on it with a different one? If all of them have the same zone, nothing changes. For the
  way out of the VLAN, run `ethtool -k eth2 | grep rx-vlan-offload` before the update, with the name of
  your port, or of each member of the bond. `on` means that the card takes the tags off.

  **What to do:** before the update, copy what should hold for the VLAN from the zone of the port to the
  zone of the VLAN: rules that drop or reject, `block` and `geoip-block` entries, and masquerading. If the
  zone of the port refuses by default, also go through what the zone of the VLAN accepts: that alone counts
  now. With masquerading, the hosts in the VLAN then see the address the box has on the VLAN, no longer the
  one it has on the port.

  On a bridge, and on a card with `offload rxvlan true`, both zones still apply, as in 1.0.8. The same
  goes for a card that cannot keep the tags; a commit warns about it and names the VLANs.
- **A port or a bridge that got its zone while it was up, after a VLAN on it had one.** In 1.0.8 that zone may
  have had no effect although the commit reported success, see Security. After the update it applies, on a
  bridge to its VLANs as well. Before the update, make sure that the zone accepts what these networks and your
  own access to the box need, or they are cut off.
- **A VLAN in another zone than its bond, on some bonds.** This concerns the modes `balance-tlb`,
  `balance-alb` and `broadcast`, and the hash policy `vlan+srcmac`. The zone of the bond judges the traffic
  of the VLAN first there. The saved configuration still boots, but the next commit is refused until the
  bond has another mode or both have the same zone. Change it before the update, so that no urgent commit
  has to wait for it.
- **Multi-WAN with a static default route without a metric** (the setup wizard writes one for a
  WAN with a static address): set check targets and priorities for the uplinks first. Multi-WAN
  now decides which uplink is used, and the static route is only a fallback. Without check
  targets it follows the priority, also onto an uplink that has a link but no internet. Remote
  access to the box can be lost that way.
- **BGP with `ao-key` (TCP-AO): update both ends together.** Between 1.0.9 and an older version
  the session stays down. Compare the keys first: two keys that differ only in their last four
  characters used to work and no longer do, and the log does not say why. Sessions with a
  `password` (TCP-MD5) are not affected.
- **BGP neighbours that send IPv6 routes without announcing IPv6:** such routes are no longer taken. Correct
  the neighbour before the update.
- **PPPoE, Wi-Fi and cellular links with a zone** now stay down while the firewall service (`velstra.service`)
  does not run. If you reach the box over such a link, have another way in.
- **On some virtual network cards the zone applies for the first time.** Run the check in the first entry
  under Security. On a card that it shows as affected, and on a bond with such a card, the zone had no effect
  until now. From 1.0.9 on it drops what it does not accept, your own access over SSH or the web console
  included. Before the update, make sure that the zone accepts your access and what the networks behind it
  need, or you lock yourself out; the entry under Security has an example of such a rule. The same happens as
  soon as you switch the buffers on at the host.
  - *These cards use a slower path from now on:* on virtio cards without mergeable receive buffers, on
    Hyper-V and Azure cards (`hv_netvsc`) and on VMware cards (`vmxnet3`) the firewall now runs in generic
    mode, not in the driver. The box may forward less there than before, and by the source the entry Slow TCP
    under Known limitations can apply to these cards too. For virtio, switch the mergeable receive buffers on
    at the host (QEMU: `mrg_rxbuf=on`); the firewall then runs in the driver.
  - *A bond with such a card, and a VLAN on it in another zone:* after the update the zone of the bond judges
    the traffic of the VLAN first. What it refuses is dropped, even if the zone of the VLAN accepts it. A
    commit warns about it, but goes through. Before the update, give both the same zone. The entry about
    bonds under Known limitations says what else changes there.
- **IPv6 without a VLAN tag on a port that carries VLANs.** If such a port has no zone and no
  address, and no routing protocol, service or other setting names it, 1.0.9 switches IPv6 off on it. The same
  goes for a bridge and for the port below a PPPoE line. The VLANs keep their IPv6.
  - *IPv6 can stay on:* if something names the port, or `system sysctl` keeps IPv6 on, the untagged network
    still reaches the box unfiltered. A commit warns about it. Give the port a zone then.
  - *The untagged network needs IPv6:* give the port a zone and an address; then your rules decide.

  Do both **after** the update. In 1.0.8 the new zone of a port that is up may not take effect, or may judge
  its VLANs as well, see Security. Until then that network has no IPv6 through the box if IPv6 was switched
  off; if you reach the box only that way, prepare another way in. The zone of a bridge also judges the
  traffic of its VLANs, before and after the update: it needs the accept rules of their zones too, or they
  are cut off. `save` afterwards.
- **Firewall rules with a DNS group, a feed group or a VPN user group:** the console of 1.0.8 refuses
  to start the update. Update on the command line instead, with `sudo sentinel update <image> --commit` or
  `sudo sentinel update install --commit`; the rule can stay.
- **If the console refuses the first Apply after an update,** run `commit` once on the command line.
  This can happen when the saved configuration holds a value the new version refuses. If `commit`
  names a setting, correct it first.
- **PPPoE: update while the line is up.** While a PPPoE line has no session, 1.0.8 refuses to
  stage an update from the web console or with `sentinel system update stage`. Nothing is written
  then. If the line is down at the first start of 1.0.9, the update stays.
- **Sentinels that run OSPF with each other:** update all of them to 1.0.9 before the first one
  gets 1.1.0. Update one at a time. On a LAN with three or more OSPF routers, wait about two
  minutes after each restart and check that the updated Sentinel and the others have the OSPFv2
  routes to each other's networks. A Sentinel that still runs 1.0.8 can miss some. They come back
  at the latest when the last Sentinel is updated.
- **After the update to 1.0.9** the OSPF faults listed under *Fixed* are gone without a restart of
  the whole network.

## Security

These faults are closed in 1.0.9; where a rest remains, the entry says so. They are in 1.0.0 to 1.0.8,
unless an entry says otherwise. The tests ran on 1.0.8 or its components; what is said about older versions
comes from their source.

**Links and zones**

- **A zone had no effect on some virtual network cards.** This concerns virtio cards whose host does not offer
  mergeable receive buffers. The firewall was attached to such a card and reported itself as active, but did not
  see its packets. What the zone should have refused reached the appliance and the networks behind it. The same
  holds for a bond with such a card. A VLAN with a zone of its own on the card was filtered, and so was a bridge
  over it. Whether a card is affected depends on the host and its settings. QEMU offers the buffers unless they
  are switched off, but do not rely on the name of the product: check every virtual machine.

  *Check:* run this on the box, as `admin`. It works before the update and changes nothing:

  ```sh
  for d in /sys/class/net/*/device; do
    echo $(basename ${d%/device}) $(basename $(readlink $d/driver)) $(cut -c16 $d/features 2>/dev/null)
  done
  ```

  It prints one line for each network card, with its driver:
  - `virtio_net 0`: the host does not offer the buffers. Take the card as unfiltered.
  - `virtio_net 1`: not affected.
  - `hv_netvsc` (Hyper-V, Azure), with any number or none: by the source, traffic could pass the firewall if
    the host passes a virtual function through. 1.0.9 treats these cards like the first ones.
  - `vmxnet3` (VMware), with any number or none: there, by the source, the driver does not handle every packet
    correctly with the firewall in it. 1.0.9 runs the firewall in generic mode on these cards as well.
  - Any other driver: we know of no such fault there.

  If a card is affected, look at the logs of the appliance and of the hosts behind it for connections that its
  zone should have refused.

  *Until the update:* switch the buffers on at the host and start the virtual machine anew. The zone applies
  from then on, so first add the rule of step 1 below. For a card that carries VLANs or belongs to a bond, this
  is the only way. If you cannot change the host, any other virtio card can go into a bridge that gets its zone
  and its address. The zone applies as soon as you `commit`. Work on the console of the virtual machine, not
  over the network. The example is for `eth1` in the zone `wan`; all addresses in it are examples to replace
  with your own.

  1. Accept your own access in the zone, here SSH from `198.51.100.10`:

     ```text
     set firewall rule my-access from wan
     set firewall rule my-access source 198.51.100.10/32
     set firewall rule my-access proto tcp
     set firewall rule my-access port 22
     set firewall rule my-access action accept
     commit
     save
     ```

     Add rules for everything else that has to come in over the card.
  2. `ip addr show eth1` shows the MAC address of the card, behind `link/ether`, and its addresses. The
     bridge gets the same ones:

     ```text
     set interface br0 type bridge
     set interface br0 member eth1
     set interface br0 mac 52:54:00:12:34:56
     set interface br0 zone wan
     set interface br0 address 192.0.2.2/24
     delete interface eth1 zone
     delete interface eth1 address
     commit
     ```

     The commit warns that there is no interface `br0` yet. In a test the box could be reached again after
     about 15 seconds.
  3. Check your access from outside, and only then `save`. If you cannot reach the box, do not save: restart it,
     and it comes back with the saved configuration. Do not rely on `commit-confirm` for this change: in a test
     with 1.0.8 the way back failed, and the bridge stayed until the restart.

  Whatever else is set on `eth1` or names it has to move to `br0` in the same commit: IPv6 addresses, the DHCP
  server, router advertisements, routing protocols, multi-WAN. The test had one fixed IPv4 address and a
  static default route; a bridge that gets its address by DHCP is not tested. If the zone has
  `source-validation`, TCP can get very slow over the bridge; see Slow TCP under Known limitations.

  From 1.0.9 on the firewall runs in generic mode on such cards and sees every packet. One rest remains: a bond
  that had only other cards until then lets the traffic of such a card through unfiltered for up to two
  seconds when the card joins, until the firewall has changed the mode of the bond.
- **A PPPoE line with a zone was open for up to two seconds after each dial-in.** Until the firewall was active
  on the new link, everything could pass, to the appliance and to the networks behind it. By the source,
  the same held for Wi-Fi and cellular links with a zone. Such links now carry traffic only once the
  firewall is active on them. *Check:* the logs of services on the appliance and of hosts with
  public addresses, for connections from the internet that you do not expect.
- **After many dial-ins, UDP from the provider's side reached the appliance unfiltered.** Every dial-in takes a
  new interface number. From number 256 on this lasted until the next reboot. If the
  firewall service was then started anew, everything could be open. *Check:* before the update,
  `ip link` shows the number in front of the name of the PPPoE link; from 256 on, look at the same logs.
- **A port or a bridge could stay without a filter although the commit reported success.** This happened when
  it was up and got its zone after a VLAN on it had one. A commit now checks that the firewall is
  active on every link with a zone, and fails if it is not. *Check:* which networks could reach each
  other, and what the zone of the port or bridge should have refused. After the update that zone applies, on a
  bridge to its VLANs as well: make sure beforehand that it accepts what they need.
- **The zone of the port judged the traffic of a VLAN, not the VLAN's own zone,** on network cards that take
  the VLAN tags off. Now the zone of the VLAN alone decides, except on a bridge, with `offload rxvlan true`
  or on a card that cannot keep the tags. *Check:* what the zone of the VLAN should have refused. Read the
  entry on VLANs under Before you upgrade.
- **The zone of a bond had no effect** when the bond ran in native XDP mode. The global policy applied
  instead; with a global `accept` the bond was open. By the source, the standby member of an HA pair
  may have forwarded traffic there. *Check:* what the zone of the bond should have refused.
- **Untagged IPv6 passed ports that only carry VLANs or a PPPoE line,** by the source. If such a port or a
  bridge had no zone and no address, whoever was on its untagged network could reach the appliance over
  IPv6, and networks behind it. Such a link has no IPv6 of its own any more, unless something else in the
  configuration names it or keeps IPv6 on. Then it is still open until it has a zone; a commit warns about
  it, see Before you upgrade. *Check:* which devices are on that
  network.
- **A network card that joined a bridge kept the filter of its old zone,** so that zone judged its traffic
  first. A port that left an LACP bond while it was up let up to 24 packets past the firewall in a test.
- **Links could stay up unfiltered when the firewall stopped,** by the source. This needed a saved
  configuration with a setting that only the boot accepts. The links now go down in that case as well.
- **A disabled Wi-Fi or cellular interface went on running,** by the source. *Check:* whether an access point
  that you had switched off was still in use.

**Blocklist and intrusion detection**

- **An address on the blocklist could go on with a connection it had opened before.** This concerns `block`,
  `geoip-block` and the blocks of the intrusion detection. It was seen with UDP at a high rate in both
  directions, not at 100 packets per second and not with TCP. *Check:* what a listed address did after it was
  listed. After the update a limit remains, see What the blocklist stops under Known limitations.
- **Saving a form in the console could take interfaces out of the intrusion detection.** Staging a form with
  a tick list could remove entries the list did not offer, and could change the order of the uplinks in a
  multi-WAN policy. Affected were interface lists of the routing protocols, VRFs, VRRP tracking, IDS and
  interface groups, accounts in user groups, some redistribution sources and the members of the HA witness.
  *Check:* the interfaces of the intrusion detection, the HA witness and the multi-WAN policies, if you
  saved them in the console before. Until the update, change these settings on the command line, or look for
  a `delete` you did not intend among the staged commands before you press Apply.

**Routing**

- **The last four characters of a TCP-AO key (`ao-key`) did not count.** A BGP neighbour with a key that
  differed only there was accepted. A key of four characters or fewer was as good as none, because only its
  length counted. *Check:* the length of your keys, and set new ones where they are short. Both ends have to
  be updated together, see Before you upgrade.
- **A BGP neighbour without `flowspec` could still send rules that block traffic,** by the source, if
  `flowspec-enforce` is on. Rules are now taken only from a neighbour with which FlowSpec was negotiated.
- **Routes of a VRF could be announced from another routing table,** by the source of 1.0.8; older versions
  were not checked. This concerns redistribution on a box with VRFs. *Check:* which networks your neighbours
  learned from the box.
- **A recorded BFD packet could be accepted again after a restart,** by the source, although BFD has a key.
- **A BGP neighbour that stopped reading could hold up BGP with all others,** by the source.

**Updates and console**

- **After one update that was undone, the box refused all others,** security fixes included. If this is your
  case, 1.0.8 needs a step by hand first, see Before you upgrade.
- **The console showed the key of the HA witness and the SNMP community in plain text,** by the source, to
  accounts that may read them. Forms, lists and the review of a change now hide every secret. The raw
  output pane and the document editor still show what the signed-in account may read. *Check:* change both if
  somebody else could have seen the screen.

**Components of the image**

- Linux 6.18.71, curl 8.24.0 and HAProxy 3.5.1 bring their security fixes. sudo and SQLite get fixes that are
  not in a release of theirs yet. curl still accepts a server certificate that names its host only in the
  Common Name.

## Fixed

- With more than about 120,000 routes in the kernel, of any program, wren no longer changed the
  kernel table: new routes were missing, withdrawn ones stayed, and after a crash wren did not
  start again. Tested now with 200,000 routes; larger tables load slowly.
- A commit that restarts the routing is quick again with many routes. In a test, Wren answered
  0.3 seconds after a restart with 5,000 iBGP routes and 0.8 seconds after one with 20,000. In 1.0.8
  it took 63 seconds with 5,000, and with 20,000 there was no answer after 200 seconds. From about
  2,600 IPv4 routes with metric 0, a change of the routing in 1.0.8 can take longer than the 15
  seconds Sentinel waits, and the commit is then rolled back. Static routes without a metric and
  iBGP routes that start in your own AS have metric 0.
- On a network card that leaves the VLAN tags on, no TCP connection from the box or from another
  network into a VLAN came about if the port had a zone as well as the VLAN. If the zone of the port
  masqueraded, no answers came through between the VLAN and other networks at all. Both work now.
- OSPF, RIP, RIPng, Babel and IS-IS now also come up on a link that appears only after the routing
  has started, for example because a switch boots slower than the box: Sentinel restarts the routing
  once for it, and if that is the active member of an HA pair, the pair can hand its addresses over
  and back for that.
- OSPFv2 and OSPFv3: when several routers started at the same time, for example after a power cut,
  a route could be missing on one of them for up to 30 minutes, although all neighbours were Full.
- OSPFv2 on a LAN: with some router IDs no adjacency came up, for example when the router IDs of
  both Sentinels were higher than their addresses on that LAN. No routes were exchanged then.
- OSPFv3 on a LAN with Sentinel as designated router: routers that are neither designated nor
  backup had no routes to each other's networks.
- OSPFv2 on a LAN with three or more routers: after the restart of the backup designated router its
  routes could stay missing, until Wren was restarted on another router. Sentinel now notices when
  a neighbour takes or gives up a role on the LAN, or changes its priority.
  When FRR as the designated router announces a planned restart (graceful restart), usually no route
  is touched. With a short dead interval some routes can be gone for a few seconds. With BIRD as the
  designated router, routes can be missing until its grace period is over. A router that does not come
  back is replaced once it has been silent for the dead interval, and otherwise after the time it has
  announced, after two minutes at the latest.
- OSPFv2 on a LAN, also with only two Sentinels: when they could not reach each other for longer than
  the dead interval, for example because a switch failed, two of them could stay designated router
  afterwards, and routes over that LAN stayed missing.
- OSPFv2: after a redistributed route had been withdrawn, a neighbour that was lost, for example
  through a link failure, did not become Full again, and no routes were exchanged with it.
- OSPFv3: after a restart of Wren, for example through a commit that changes a routing protocol,
  the routes to this Sentinel could stay missing on its neighbours.
- With an IPv6 static route set to `blackhole`, Wren did not start again after it had stopped. No
  routing protocol ran then.

## Changed behaviour of BGP

- A BGP neighbour that falls more than 65,536 changes behind is reset and gets the whole
  table again. Before, updates were left out as soon as more than 256 were waiting, and the
  neighbour kept an incomplete table. After such a reset the neighbour waits 5 seconds for its
  next session, and longer each further time, up to 5 minutes. In a test, a neighbour that took
  only 3,000 bytes per second had a table of 100,000 routes complete after about 33 minutes, with
  one reset. Other neighbours are not held up.
- With FRR's default BFD timers, a session could drop up to five times in about 25 seconds after
  a restart of the FRR side. This is fixed.

## Known limitations

**Security-relevant points that are still open** (new in 1.0.9 is only the one about bonds, in part)

- **VPN clients and PPPoE subscribers reach every zone and the appliance itself.** The zone of `vpn openconnect`
  and the default action of the firewall do not apply to what the clients of the VPN and the subscribers of
  `services pppoe-server` send. A commit says so. Only somebody with a login can use this.
  Rules with `direction out` on the zone they go to do apply: they close the ports they name on the hosts
  behind the appliance, not the services of the appliance itself. Give accounts only to people who may reach
  all of it, and switch the server off if you do not need it.
- **Port forwards into a VLAN with a zone of its own:** this concerns a port forward of the zone of a
  bridge, or of a port that hides the VLAN tags (`offload rxvlan true`, some cards, a veth), to a target
  in the zone of a VLAN on it. Hosts of that VLAN that use the forwarded address reach the target even
  if the default action of the VLAN's zone refuses it. If they should not, add a rule with `action drop`
  in the VLAN's zone for the target's single address, its protocol and port. Leave its `direction`
  unset: with `both` or `out` it would cut the port forward for everybody. Such a rule comes before the
  state of a connection; only an accept rule with a longer prefix would win over it.
- **Bonds with a card on which the firewall runs in generic mode:** virtio without mergeable receive buffers,
  `hv_netvsc` and `vmxnet3`, see the first entry under Security.
  - *A VLAN on the bond in another zone* (new in 1.0.9): the firewall does not see the VLAN tags there. The zone
    of the bond judges the traffic of the VLAN first and drops what it refuses. By the source, what the bond
    forwards itself, for a port forward or a load balancer, can go on without the zone of the VLAN being asked.
    Give the VLAN and the bond the same zone. `sentinel agent-query hooks` shows a warning for such a bond.
  - *Port forwards for hosts in a VLAN on the bond* (new in 1.0.9) did not work in a test, also with the same
    zone for both.
  - *A card that joins later:* for up to two seconds its traffic passes unfiltered if the bond had only other
    cards until then.
- **A zone for a link that is already up:** connections that ran through the link before can go on, also if
  the zone refuses them. New ones are judged by the zone. Give a link its zone before it goes up; if it is
  up already, `save` and reboot after the commit. Or, for each service, add a rule with `action drop` in the
  zone where the connection comes in, for the port it was opened to. If an accept rule there names an
  address, the drop rule has to name one at least as narrow. Nothing more then comes in over that
  connection; what the inside sends by itself still goes out. By the source, with `system conntrack-sync`
  the other member of an HA pair can hand such a connection back after the reboot; use the rule there.
- **What the blocklist stops:** an address that is put on the blocklist (`block` on a zone or under
  `firewall global`) can no longer go on with a connection it opened, and it cannot open a new one. There is
  one exception, also where the handbook says "at once". If the inside still sends, such a connection can go
  on when a zone is removed or renamed and, by the source, after a reboot. The route below is meant to
  prevent that. The blocklist looks at what comes in from the address, so answers to connections that the
  inside opens still pass. To stop the traffic to the address as well, add a route that discards it; an
  example for one address:

  ```text
  set firewall zone wan block 203.0.113.66
  set protocols static 203.0.113.66/32 blackhole true
  commit
  save
  ```

  For IPv6 use `/128`, but only from 1.0.9 on: in 1.0.8 the commit fails and Wren, the routing service,
  stops; a reboot brings the saved configuration back. With the route, connections from the inside to the
  address stop too. Traffic that a policy route or a multi-WAN policy sends another way does not use this
  route. A firewall rule can do the same for single services only, because TCP and UDP rules need a port.
- **NAT and load balancing under heavy load,** by the source: when an entry of the connection table is
  replaced, a single packet can go to the inside address of another connection. No connection is opened by
  that. It is most likely when the table is full: watch `CONNTRACK` in `show firewall capacity`, which warns
  from 80 % on.
- **An interface without a zone is not filtered,** by the source. If you take the zone away from a running
  interface, the global default action judges it until the data plane or the box restarts, and nothing after
  that. Give it another zone instead, or disable the interface.

**Firewall and zones**

- **A zone's `default-action` and `block-icmp` judge what arrives through the zone, not what other
  zones send to it.** To protect a zone, close the zones that send and accept what they need. A
  single service can be refused at the zone itself, with a rule that has `direction out`, a `proto`
  and, for TCP and UDP, a port.
- **A bridge with a zone and a VLAN on it in another zone:** both zones judge the traffic. A
  connection that comes from the VLAN needs an accept rule in the zone of the VLAN and in the
  zone of the bridge, and `direction out` rules of both zones apply to what goes to the VLAN.
- **New in this version:** if a veth carries a VLAN, both have a zone, `rx-vlan-offload` is off on the
  firewall's side and the peer hands over the VLAN tag beside the frame, replies to connections into the
  VLAN are dropped unless the zone of the veth accepts them. Sentinel switches `rx-vlan-offload` off
  itself on a port with a zone that carries VLANs. Turn the offload off at the peer as well, with
  `ethtool -K <peer> txvlan off`.
- **Slow TCP on interfaces without native XDP** (the same in 1.0.8): when the network card merges TCP
  segments (GRO), forwarded TCP over IPv4 can become very slow or stall on such an interface if its zone has
  `source-validation`, strict or loose. The counter for spoofed packets then goes up although nobody forges
  anything.

  This concerns network cards whose driver has no native XDP or on which 1.0.9 does not use it (see Before you
  upgrade), bridges, and bonds in balance-tlb, balance-alb or broadcast mode, in 802.3ad or balance-xor mode
  with the vlan+srcmac hash policy, or with a member that is such a card. Switch GRO off on the network card,
  or on every port of a bond:

  ```text
  set interface eth1 offload gro false
  commit
  save
  ```

  To switch it on again, set it to `true`; deleting the setting leaves GRO off.

  That helps only where the card itself merges the segments. In a virtual machine they often arrive merged,
  from the host or from other virtual machines on it: over a bridge on a virtio card, with `source-validation
  strict`, TCP stayed at a few Mbit/s in a test, with GRO on and off. If TCP is slow in a zone with source
  validation there, turn that off (it is off by default); the zone then no longer checks for forged source
  addresses.

  ```text
  set firewall zone lan source-validation disable
  commit
  save
  ```
- **Source validation and IPv6:** do not use `source-validation`, strict or loose, in a zone with
  IPv6 hosts. They lose IPv6 to the firewall and through it within about a minute, also if their
  gateway comes from router advertisements. The firewall drops their neighbour discovery from global
  addresses. It is off by default. Turning source validation off for the zone avoids it.

**EVPN**

- **EVPN does not carry traffic between boxes yet** (1.0.0 to 1.0.9). Sentinel exchanges the EVPN routes
  with its BGP neighbours, but the firewall, which would have to send and receive the traffic, does not get
  them. So nothing from a port of an `evpn instance` reaches another box, although `wren show evpn` lists
  the routes. The networks of an `evpn ip-vrf` are exchanged as well and do not become usable routes. By the
  source, the same holds for SRv6. The handbook describes EVPN as working; that is wrong. To connect the
  networks of two sites, use a routed VPN, for example WireGuard.
- **A commit that creates a VLAN and names it as `evpn underlay-interface` is refused** with "No such file
  or directory". The previous configuration, the firewall included, stays in force. Commit the VLAN first,
  then the EVPN settings.

**HA pairs**

- **HA pairs with a witness, when members or witness run as VMs:** they need their CPU time
  guaranteed, because a member that cannot renew its lease within a second hands over its addresses;
  if wren logs that a witness exchange is "close to or beyond its I/O budget", raise `lease-ms` and
  `io-timeout-ms` under `system ha` on both members, and `lease-ms` under `system ha-witness`.
- **The witness needs a disk without long write stalls:** before it hands the addresses to another
  member it writes that to its disk, and it answers only then. On a disk that stalls, a takeover can
  take some seconds longer.
- **HA pairs with a witness, two failures at once** (1.0.8 as well): if a member loses its link to the
  witness just when the owner of the addresses fails, nobody holds the addresses until the witness has
  heard nothing from the failed owner for `peer-silence-ms` (10 seconds by default). The remaining
  member then takes over by itself, without the connections that were open. Give each member a path to
  the witness that does not fail together with the other member.

**Console and API**

- **Console:** some settings with names of several words, such as `rpki reject-invalid`,
  `import static` or `offload gro`, look unset although they are set. `show configuration` shows what
  is in force. Saving such a form does not change them. This is fixed in the next version.
- **With a static listen address, the management API fails its first start after a reboot** and
  comes up on its automatic restart about five seconds later; nothing needs to be done
  ([#160](https://github.com/Velstra/sentinel/issues/160)).

**Static routes**

- A static route that cannot be installed, for example because its uplink has no link, is still
  announced to other routers when static routes are redistributed, and a learned route for the
  same destination is not used in its place.
- A commit that adds or changes a static route over an uplink without a link waits 30 seconds
  and is then rolled back. Make the change when the link is up.
- A static route with several paths is refused as a whole while one of them does not work. It
  stays `pending` until all of them do.
- After a short link failure, and for a static route that was refused, it can take up to 15
  seconds until the routes are back.

**Redistribution of connected networks**

- `connected` stands for the networks of the interfaces on which RIP, RIPng, Babel or IS-IS runs.
  Such a network stays announced to other routers when its interface goes down, loses its cable
  or its address, or is deleted. This was seen with BGP, OSPFv2, IS-IS, Babel, RIP and RIPng as
  the announcing protocol. To end the announcement, take the interface out of RIP, RIPng, Babel
  or IS-IS and commit.

**OSPFv2 and OSPFv3**

- OSPFv3 with `hmac-sha256` works only between Sentinels. With FRR or BIRD no adjacency forms.
  This is fixed in the next version.
- On a link with an MTU above 1500 no adjacency forms with other routers. Set 1500 on both ends.
- OSPFv2 with MD5 may not form an adjacency with FRR after a start.
- On a LAN with several OSPFv3 routers, Sentinel does not notice when a neighbour that is already
  up becomes or stops being the designated router or its backup, or changes its priority.
  Usually it then only has no adjacency with the backup and keeps its routes. If the designated
  router gives up its role while it stays up, for example because its priority is lowered, the
  routes over that LAN can be missing until a neighbour on it goes down or comes up. Do not
  lower the priority of the designated router while it is running. If it has happened, stop OSPF
  on one of the other routers of that LAN for longer than the dead interval, then start it again.
  If a BIRD designated router fails, Sentinel takes over and FRR is on the same LAN, the OSPFv3
  routes between Sentinel and FRR can stay away. A restart of Wren on one of the Sentinels brings
  them back. This is fixed in the next version.
- An address on `lo` is not announced, and OSPFv2 announces `127.0.0.0/8` instead. Use a dummy
  interface.
- External routes with a forwarding address, those of an NSSA included, are ignored.
- With several OSPF areas, routes can be missing. As a border router, Sentinel does not announce
  the networks of one area in another unless one of the two is area 0, and networks behind
  another border router do not reach its areas either. A route that a router redistributes in one
  area often cannot be used in the others. If one of two border routers loses its link into an
  area, the way over the other one is not always found. Put all routers into one area. This is
  fixed in the next version.
- Of two parallel links to the same router only one is used.
- Of two external networks with the same address and different prefix lengths only one is
  announced.

**BGP**

- When a BGP neighbour restarts, its routes should stay in use until it is back (graceful
  restart). With FRR this works only for IPv4: the IPv6 routes of an IPv6 session are removed.
  With BIRD, IPv4 and IPv6 routes are removed. They return when the neighbour is back. This is
  fixed in the next version.
- A BGP session that negotiated only IPv6 also gets IPv4 routes. FRR ignores them and logs each
  one.

**IS-IS and Babel**

- **IS-IS is not usable in most networks in 1.0.x.** The adjacency comes up, but routes do not
  reach the kernel. Use OSPF or BGP instead. A fix comes with a later release.
- **Babel** with FRR or BIRD: routes can be missing when IPv4 and IPv6 are used together, stay after they
  were withdrawn, or not return after a link failure.
