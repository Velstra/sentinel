# Multi-WAN and traffic steering

<a id="multi-wan--updates"></a>

Declare each WAN interface, gateway and health target, then choose how the router selects a path. Use targets reachable independently through each uplink.

## Multi-WAN

This example gives a DHCP uplink priority over a statically addressed backup. Both interfaces must already have the intended zones and outbound NAT.

```text
set multiwan mode failover
set multiwan uplink eth0 priority 10
set multiwan uplink eth0 gateway dhcp
set multiwan uplink eth0 check target 1.1.1.1
set multiwan uplink eth1 priority 20
set multiwan uplink eth1 gateway 192.0.2.1
set multiwan uplink eth1 check target 9.9.9.9
```

```mermaid
flowchart LR
  chk{eth0 health<br/>check 1.1.1.1} -->|passing| p10[Use eth0<br/>priority 10]
  chk -->|failing| p20[Use eth1<br/>priority 20]
```

The default route follows the uplinks. It is set as soon as one uplink has a carrier, an address and a gateway, also when that happens long after boot, and it is put back within five seconds if something else removes it. An uplink that loses its carrier is left at once; one whose check fails is left after `check fail` failures. Either way it is preferred again after `check rise` good checks. While no uplink passes its check, one that still has a link keeps the default route.

A static `0.0.0.0/0` beside multi-WAN is a fallback, used only while no uplink has a link (a carrier, an address and a gateway); a `blackhole` for `0.0.0.0/0` discards traffic only then. Without a metric of its own it is installed with metric 4000, and a commit says so. A metric above 0 stays as you set it and orders the route among the fallbacks; any metric stays behind multi-WAN. To steer the traffic, set check targets and priorities on the uplinks: without targets an uplink that has a link but no internet counts as good. A default route learned by OSPF or from a BGP neighbour in another AS has a metric and is a fallback too. Do not accept one that a BGP neighbour in your own AS originates itself: it has no metric, claims the same place in the routing table, and the default route changes back and forth.

Multi-WAN manages IPv4 only. IPv6 default routes come from router advertisements or static routes.

`journalctl -u sentinel-multiwan` shows each change of an uplink and of the default route, and why an uplink cannot be used.

## Software updates

Update channels are a separate lifecycle. See [review and stage an appliance update](../operations/update.md) to check trust, inspect a specific offer and verify the new boot slot.

## SD-WAN: steering, not just failover

A steering policy matches traffic and tries uplinks in preference order. Link-health thresholds can distinguish a reachable link from one that meets the latency and loss budget.

### Out of SLA is not the same as down

Configure latency, jitter or loss thresholds on the intended uplink. Check measured samples as well as basic reachability.

```text
set multiwan uplink eth1 check target 9.9.9.9
set multiwan uplink eth1 check latency 80
set multiwan uplink eth1 check loss 2
```

### Steering policies

Match a traffic class and specify the uplinks in the order it should try. Check the behavior of strict mode before applying.

```text
set multiwan policy voip proto udp
set multiwan policy voip destination-port 5060
set multiwan policy voip uplink eth1,eth2
set multiwan policy voip strict true
```

### Seeing it

Inspect the selected uplink and the recent health observations for each configured policy.

```text
show multiwan
```

## Check the result

```sh
sentinel show multiwan
sentinel show ip route
```

Check the preferred uplink, its recent measurements and the selected route. Test one policy in a lab before introducing an SLA threshold.
