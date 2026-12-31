# Interfaces and addressing

<a id="interfaces"></a>

A DHCP WAN and a statically addressed LAN:

```text
set interface eth0 zone wan
set interface eth0 address dhcp
set interface eth1 zone lan
set interface eth1 address 10.0.0.1/24
set interface eth1 address6 2001:db8:0:1::1/64
```

Set addresses and zones on the discovered device names (`sentinel show interfaces`). Keep the serial console or a separately connected management port available before moving a live link into a zone.

## Bind physical identity before assigning zones

Predictable names can change after device replacement, firmware changes or VM hot-plug; a new device that inherits a name must not silently inherit a trust decision. Match the NIC's permanent MAC and cable role (`sentinel show interfaces`, `ip -details link show`), then pin each physical role:

```text
set interface wan0 hw-id 52:54:00:10:00:01
set interface wan0 zone wan
set interface wan0 address dhcp
```

`hw-id` pins the name to the NIC with that permanent MAC. It is **not** MAC cloning. Every boot renames each bound NIC before the network starts, whatever the kernel or udev called it. It also swaps names between NICs, for example `eth0` and `eth1`. A NIC that held a configured name without being bound keeps a name derived from its MAC (`nic525400100001`). A NIC that appears later is renamed when it appears. A commit does not rename a NIC that is already up; the rename happens at the next boot. Two interfaces with the same `hw-id` are refused. Keep console access and verify the binding after a controlled reboot before relying on it.

> **Warning:** bind the management NIC separately on each HA member. Do not copy the primary's physical MAC bindings to the secondary.

## Common fields

Inspect the discovered NIC names before assigning zones, addresses or MTU. The example at the top of this page sets the common fields for a DHCP WAN and a static LAN.

## Zoned links stay down until the firewall has them

```mermaid
stateDiagram-v2
  [*] --> Held: zoned link appears
  Held --> Up: data plane attaches
```

Sentinel holds a zoned data interface down until the data plane attaches; `sentinel show interfaces` gives the reason. Restore the data plane from the serial console or an independent management path before treating a held port as a cabling problem.

The members of a bond are up while the bond is held, so LACP can negotiate. The bond, and the VLANs on it, are closed by an nftables table named `sentinel_bond_hold`. The table keeps the names of the member cards while the bond is in use: a card in a bond receives nothing under its own name. A bond that is up and still closed is named in `show interfaces`. If a boot, or the return to an earlier configuration, cannot install the table, the bond gets no members; `show interfaces` says so, and the next commit tries again. A commit that needs the table and cannot install it is refused.

A disabled bond has no members: its cards stay down until the bond is enabled, and the table closes it as well.

The same holds for Wi-Fi and cellular links. The access point, the station or the modem connection starts once the firewall is active on the link, and again when the card or modem was unplugged and returns. Keep a wired way in: without the data plane there is no Wi-Fi.

### Keep a way in that does not depend on the data plane

Keep a local or serial console, or a physically independent management interface, while changing data-plane attachment.

An unzoned management interface is outside the zoned dataplane hold, not an automatic security boundary. Bind SSH and the console to its tested address and isolate the network. A local listen address does not restrict ingress: Linux can route traffic from another interface to it. Verify explicit management ACLs from every untrusted segment, including on the standby; see [management ingress](system.md#ssh-daemon).

## VLANs (802.1Q / QinQ)

A name such as `eth1.20` infers the parent and VLAN. Set the protocol explicitly for an 802.1ad service tag.

```text
set interface eth1.20 zone iot          # infers parent eth1, vlan 20
set interface eth1.20 address 10.0.20.1/24
```

The parent needs no zone and no address of its own. Without them, and if no routing protocol or service uses it, Sentinel switches IPv6 off on it, so what arrives without a tag goes nowhere. The VLANs keep their IPv6. The same goes for a bridge and for the port below a PPPoE line. As soon as the parent has an address, give it a zone: a link without one is not filtered. `set system sysctl net.ipv6.conf.eth1.disable_ipv6 value 0` keeps IPv6 on without a zone; the commit warns about it.

The zone of a port judges only what arrives without a tag. The zone of a **bridge** judges the traffic of its VLANs as well: with both in a zone, a connection from the VLAN needs a rule in each.

## Virtual interface types

Set the `type` and its parent or members. Build bridges, bonds, tagged interfaces and tunnels one end-to-end hop at a time.

### Bridges & bonds

A bridge joins L2 ports; a bond groups physical links into one logical interface (configure the switch to match its mode).

```text
set interface br0 type bridge
set interface br0 member eth1
set interface br0 member eth2
set interface br0 zone lan
set interface br0 address 10.0.0.1/24

set interface bond0 type bond
set interface bond0 bond-mode 802.3ad      # or active-backup, balance-rr, …
set interface bond0 member eth3
set interface bond0 member eth4
```

### Tunnels

Local and remote endpoints plus the tunnel link's address. Check underlay reachability first.

```text
set interface gre1 type gre
set interface gre1 local 203.0.113.1
set interface gre1 remote 198.51.100.1
set interface gre1 key 42                  # gre/gretap only
set interface gre1 zone tunnel
set interface gre1 address 10.255.0.1/30
```

## PPPoE (VDSL / fibre)

The session runs over a physical parent with the ISP-assigned credentials; put zone and address on the appropriate logical interface.

```text
set interface ppp0 type pppoe
set interface ppp0 parent eth0             # the raw NIC the session runs over
set interface ppp0 zone wan
set interface ppp0 pppoe username user@isp
set interface ppp0 pppoe password <isp-password>
set interface ppp0 mtu 1492
```

A PPPoE line with a zone is dialled once the firewall runs, and logs in at the provider only when the firewall is active on the new device. If that takes longer than 20 seconds, the session is ended without a login and dialled again after a pause: 5 seconds at first, twice as long after every further try, 5 minutes at most. A commit that changes the line, or a restart of its unit (`systemctl restart sentinel-pppoe@<interface>`), starts at once; after any other commit the pause runs out first. While `velstra.service` does not run, the line is not dialled and stays down. `show interfaces` names a line that waits. The journal says what a line waits for (`journalctl -u sentinel-pppoe@ppp0`). Setting or removing the zone dials the line again once.

## PPPoE server (access concentrator)

The appliance can also be the other end: subscribers dial in on one of its links, log in and get an address.

```text
set services pppoe-server interface eth3              # the link the subscribers are on
set services pppoe-server local-address 10.90.0.1     # their gateway
set services pppoe-server pool-start 10.90.0.100      # the first address given out
set services pppoe-server max-sessions 100            # 64 if not set, at most 512
set services pppoe-server zone subscribers
set services pppoe-server user alice password <secret>
```

The subscribers are in the zone of the server, not in the zone of `eth3`, and rules with `from subscribers` say what they reach. The zone needs no interface of its own. A rule with `to subscribers` means the addresses from `pool-start` on, as many as `max-sessions`, and the fixed addresses of users.

**Without `zone`, the default action of the firewall holds for the subscribers.** If it is `drop` or `reject`, they can log in but reach nothing, the appliance included. If it is `accept`, they reach everything. `commit` names both cases, and a zone that refuses by default while no rule accepts anything from it.

A session starts only once the firewall is active on its link. Until then the subscriber's router shows the line as still dialling, usually for a second or two, and for up to about ten if many dial in at the same moment, for example after a power cut. If that takes longer than 20 seconds, or while `velstra.service` does not run, it is ended before the login, and the journal says why (`journalctl -t pppd`). Only on a box where no interface has a zone, so that no firewall runs at all, are the subscribers not filtered; `commit` says so.

`sentinel trace --in sub0 tcp 10.90.0.100 10.0.0.5 443` says what the rules do with a subscriber's packet. The links are called `sub0`, `sub1` and so on; no interface may have one of these names.

Where the firewall runs, a subscriber can send only from the address of its session, whatever `source-validation` its zone has. What comes from any other source is dropped and counted as `dropped_spoofed`. This needs routing, which is on unless `system sysctl net.ipv4.ip_forward` switches it off.

A network behind a subscriber has to be translated to that address there, or routed: give the subscriber a fixed `address`, and the network a static route to it. A rule for connections into that network names it with `destination`, because `to subscribers` covers only the addresses of the sessions:

```text
set services pppoe-server user alice address 10.90.0.50
set protocols static 192.168.77.0/24 via 10.90.0.50
set firewall rule to-alice from lan
set firewall rule to-alice destination 192.168.77.0/24
set firewall rule to-alice proto tcp
set firewall rule to-alice port 443
set firewall rule to-alice action accept
```

Subscribers get IPv4 only. The server does not negotiate IPv6 and the links have no IPv6 address. Where the firewall runs, IPv6 packets from a subscriber are dropped.

## IPv6 addressing & prefix delegation

Request a delegated prefix upstream, carve a downstream subnet, and check the advertised prefix on a LAN client.

```text
set interface wan0 address6 dhcp
set interface wan0 pd-from wan0            # request a prefix on the WAN
set interface eth1 pd-from wan0            # …carve a /64 for the LAN
set interface eth1 pd-subnet 1
```

## Serving the LAN: DHCP & Router Advertisements

DHCP pool and router advertisements on the LAN interface. Keep the appliance's own address outside the dynamic pool.

```text
set interface eth1 dhcp-server enable
set interface eth1 dhcp-server pool-offset 100
set interface eth1 dhcp-server pool-size 100
set interface eth1 dhcp-server dns 10.0.0.1
set interface eth1 dhcp-server static-mapping printer mac 52:54:00:aa:bb:cc ip 10.0.0.5

set interface eth1 router-advert enable
set interface eth1 router-advert prefix 2001:db8:0:1::/64
```

## Egress QoS (bufferbloat)

Set the shaper bandwidth from the measured uplink rate, and compare latency under background traffic before and after enabling CAKE.

```text
set interface wan0 qos discipline cake
set interface wan0 qos bandwidth 100mbit
set interface wan0 qos rtt internet
```

## MACsec

Parent, peer identity and matching keys on both ends, with unique keys from the site's credential procedure. Tab completion under `set interface <name>` lists the required MACsec fields.

## Clamping TCP MSS

An explicit MSS, or path-MTU mode, on an encapsulated path. Test large TCP transfers, not only small probes.

```text
set interface tun0 mss 1360
set interface tun0 mss pmtu
```

## Offload

Check the NIC driver's capabilities first and the active state after applying.

```text
set interface eth0 offload gro true
set interface eth0 offload rxhash true
```

## Router advertisements

Configure the advertised prefix, preference and lifetimes on the downstream link.

```text
set interface eth0 router-advert enable
set interface eth0 router-advert prefix 2001:db8:1::/64
set interface eth0 router-advert managed true
set interface eth0 router-advert dhcp6-pool start 2001:db8:1::1000
set interface eth0 router-advert dhcp6-pool end   2001:db8:1::2000
```

## DHCP reservations

A stable client MAC gets a reserved address; confirm the client renews the intended lease.

```text
set interface eth0 dhcp-server static-mapping printer mac 00:11:22:33:44:55
set interface eth0 dhcp-server static-mapping printer ip 10.0.0.9
```

## NIC hardware

Only settings the NIC and driver support; check the resulting link settings.

```text
set interface eth3 ethernet speed 1000
set interface eth3 ethernet duplex full
set interface eth3 ethernet rx-ring 4096
set interface eth3 ethernet tx-ring 4096
set interface eth3 ethernet rx-usecs 50
set interface eth3 ethernet adaptive-tx true
```

## Bridge detail

Configure the bridge and member-specific VLAN behaviour together. Confirm tagged and untagged endpoints reach the expected segment.

```text
set interface br0 bridge stp true
set interface br0 bridge priority 4096
set interface br0 bridge hello-time 2
set interface br0 bridge max-age 20
set interface br0 bridge forward-delay 15
set interface br0 bridge ageing-time 300
set interface br0 bridge igmp-snooping true
set interface br0 bridge igmp-querier true
```

### As a port of a bridge

Per-port settings go on the member; the L3 address stays on the bridge.

```text
set interface eth5 bridge-port cost 100
set interface eth5 bridge-port priority 32
set interface eth5 bridge-port learning false
```

## Bond detail

Match LACP or static bond parameters on the appliance and the switch.

```text
set interface bond0 bond hash-policy layer3+4
set interface bond0 bond lacp-rate fast
set interface bond0 bond min-links 2
set interface bond0 bond primary eth3
```

A bond checks the carrier of its members every 100 ms, so a member that loses its cable is taken out of use. `mii-interval` sets another interval in milliseconds, and `0` turns the checks off.

```text
set interface bond0 bond mii-interval 250
```

A static or active-backup bond can probe an address behind the switch instead, which also notices a link that is up and carries nothing. Use one or the other: a bond with both `mii-interval` and `arp-interval` is not created.

```text
set interface bond0 bond arp-interval 2000
set interface bond0 bond arp-target 10.0.0.1
```

A VLAN on a bond can have a zone of its own only if the firewall runs in the driver of the bond. Otherwise the zone of the bond judges the traffic of the VLAN first, and `commit` asks for the same zone on both. That is so for:

- the modes `balance-tlb`, `balance-alb` and `broadcast`, and `hash-policy vlan+srcmac`;
- a member that is a virtio card without mergeable receive buffers (QEMU: `mrg_rxbuf=off`), a Hyper-V or Azure card (`hv_netvsc`) or a VMware card (`vmxnet3`);
- a member whose driver has no native XDP. Only the firewall finds that out, so such a commit is applied and then undone.

If you replace such a card, commit the new members with the same zone on both, save and reboot. Then the VLAN can get its own zone.

## Cellular (`wwan`)

The carrier's APN and IP type. Test with a management path independent of the cellular link.

```text
set interface wwan0 type wwan
set interface wwan0 zone wan
set interface wwan0 address dhcp
set interface wwan0 wwan apn internet
set interface wwan0 wwan ip-type ipv4v6
```

### What is not verified here

Stubbed modem tests validate configuration rendering only. Check registration, carrier addressing and reconnection with the actual modem.

## Wireless

Radio role and local regulatory settings. Validate with the physical adapter and intended client.

```text
set interface wlan0 type wireless
set interface wlan0 zone lan
set interface wlan0 address 10.0.10.1/24
set interface wlan0 wireless mode access-point
set interface wlan0 wireless ssid velstra
set interface wlan0 wireless country DE
set interface wlan0 wireless channel 6
set interface wlan0 wireless band n
set interface wlan0 wireless wpa mode wpa2+wpa3
set interface wlan0 wireless wpa passphrase <pre-shared-key>
```

### What is not here

Radio settings depend on hardware, firmware, driver and regulatory support. A rendered configuration does not validate RF behavior.

## Route-based IPsec (`vti`)

Pair the VTI with its IPsec connection, then route the protected subnet over it ([VPN recipe](vpn.md#route-based-tunnels-vti)).

```text
set interface vti0 type vti
set interface vti0 vti-key 42
set interface vti0 zone vpn
set interface vti0 address 10.255.0.1/30
set interface vti0 mss pmtu
```

## Per-link IPv4 and IPv6 behaviour

Family-specific settings per interface. Check both addresses and the effective routes afterwards.

```text
set interface eth0 ip disable-forwarding true
set interface eth0 ip proxy-arp true
set interface eth0 ip arp-cache-timeout 30
set interface eth0 ipv6 disable-forwarding true
set interface eth0 ipv6 no-link-local true
set interface eth0 ipv6 dad-transmits 2
set interface eth0 ipv6 accept-dad 2
```

### The ARP block

Only where the link topology requires it; check neighbour resolution from both sides.

```text
set interface eth0 ip arp-filter true      # only answer for an address on this link
set interface eth0 ip arp-ignore true      # the reply half of the same rule
set interface eth0 ip arp-announce true    # source from an address on the target's subnet
set interface eth0 ip arp-accept true      # learn from gratuitous ARP (faster failover)
```

## DHCP client options

Set on the interface that requests the lease; check the values the server actually returns.

```text
set interface wan0 address dhcp
set interface wan0 dhcp client-id mac
set interface wan0 dhcp host-name fw
set interface wan0 dhcp vendor-class-id sentinel
set interface wan0 dhcp user-class residential
set interface wan0 dhcp no-default-route true
set interface wan0 dhcp default-route-distance 210
set interface wan0 dhcp reject 192.0.2.9
```

## Port mirroring

Name source and monitor ports explicitly; the monitor should receive the traffic without disturbing forwarding.

```text
set interface eth1 mirror-ingress mon0
set interface eth1 mirror-egress mon0
```

## Check the result

```sh
sentinel show interfaces
sentinel show ipv6 route
```

Match the observed names, addresses and link states to your intended topology. Verify tagging on both ends before changing a trunk.
