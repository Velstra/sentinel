# Register with a fabric controller

With `[fabric]`, the appliance registers itself as a host (a VTEP) with a Velstra fabric controller. The controller then programs the MACs EVPN learns behind this box into its own hosts. Without a registration it skips them, because it uses a known host's underlay MAC as the next hop.

Registration is the only thing exchanged. The controller never configures this box, and nothing here makes it a second source of configuration: controller-driven changes go through [fleet management](fleet.md) and its commit-confirm.

## What is registered

The registration is taken from `[evpn]`, so nothing is configured twice:

| Registered | Taken from |
|---|---|
| Host id | `fabric host-id` |
| VTEP address | `evpn vtep-ip` |
| Underlay link | `evpn underlay-interface` |
| Underlay MAC | the link itself, read again before every attempt |
| Encapsulation | `evpn encapsulation` (VXLAN when unset, or Geneve) |
| UDP port, MTU | `evpn udp-port`, `evpn mtu` (the controller's defaults when unset) |

An SRv6 EVPN transport (`evpn srv6-locator`) cannot be registered yet, and commit refuses `[fabric]` beside it. A fabric controller derives an SRv6 host's source address and SIDs from its locator, while this box sends from `srv6-source`.

## Provision the identity

The controller authorizes a registration by the client certificate: when it enforces mTLS (`--client-ca`), a node may register only the host whose id equals its certificate's Common Name. Issue a client certificate with CN equal to the host id, from the CA the controller trusts for clients.

Put the files on the appliance, root-owned, with the private key readable by root only:

```sh
install -d -m700 /var/lib/sentinel/fabric
install -m600 client.key /var/lib/sentinel/fabric/client.key
install -m644 client.pem controller-ca.pem /var/lib/sentinel/fabric/
```

A client key that others can read is not used. Commit warns about a missing, unreadable or readable-by-others identity file but does not refuse it, so the files can be provisioned after the configuration; until they are fixed, the status names the file at fault.

## Configure

```text
set evpn vtep-ip 192.0.2.1
set evpn underlay-interface eth1

set fabric controller https://192.0.2.10:50052
set fabric controller https://192.0.2.11:50052
set fabric host-id edge-a
set fabric ca-certificate /var/lib/sentinel/fabric/controller-ca.pem
set fabric client-certificate /var/lib/sentinel/fabric/client.pem
set fabric client-key /var/lib/sentinel/fabric/client.key
commit
```

The same section in the configuration file:

```toml
[fabric]
controller = ["https://192.0.2.10:50052", "https://192.0.2.11:50052"]
host-id = "edge-a"
ca-certificate = "/var/lib/sentinel/fabric/controller-ca.pem"
client-certificate = "/var/lib/sentinel/fabric/client.pem"
client-key = "/var/lib/sentinel/fabric/client.key"
# server-name = "controller.example.com"
# reassert-interval = 600
```

| Setting | Meaning |
|---|---|
| `controller` | The controller's orchestrator (admin) endpoints, `https://host:port`, 1–8, tried in order. List every member of a controller cluster: a follower refuses the write and the next one is asked. Repeat `set` to add one; `delete fabric controller <url>` removes one. |
| `host-id` | This box's fabric host id: 1–128 letters, digits, dots, underscores or hyphens. |
| `ca-certificate` | The CA that signed the controller's certificate. |
| `client-certificate`, `client-key` | This box's client identity. All three files are required. |
| `server-name` | The name to check the controller's certificate against, when the endpoint is an address the certificate does not carry. |
| `reassert-interval` | Seconds between re-registrations once registered: 10–86400, default 600. |

Plain `http://` endpoints are refused. Without TLS the controller cannot tell who is registering, and anyone on the path could register this VTEP under another identity.

In the web console the same settings are under **EVPN → Fabric controller**, with the current status beneath them.

## When registration happens

A commit never contacts the controller. It writes what to register to `/run/sentinel/fabric.json` and starts or restarts `sentinel-fabric.service`. A controller that is down does not slow or block a commit, and does not delay boot.

The service then:

- registers at once, and again whenever what it would register changes (a new underlay MAC, an encapsulation change);
- retries an unreachable controller after 5 s, doubling to at most 300 s, each delay varied by up to 20 %;
- asks again every 300 s after a refusal (a certificate for another host id, a registration the controller rejects);
- registers again every `reassert-interval` once registered. A controller without persistent storage forgets its hosts when it restarts; this is how it learns this one back. Registering again is harmless: the controller replaces a host by id.

Each attempt is bounded at 10 s per endpoint.

## Check the status

```sh
sentinel show fabric
journalctl -u sentinel-fabric.service
```

```text
host-id:      edge-a
controller:   https://192.0.2.10:50052, https://192.0.2.11:50052
state:        registered
registers:    vtep 192.0.2.1, underlay eth1 (52:54:00:12:34:56), vxlan
accepted by:  https://192.0.2.10:50052
last success: 2026-12-17 10:00:00 UTC (35 s ago)
last attempt: 2026-12-17 10:00:00 UTC (35 s ago)
next attempt: in 565 s
```

| State | Meaning |
|---|---|
| `starting` | No attempt has been made yet. |
| `registered` | The controller accepted the last attempt. |
| `retrying` | No controller could be reached, the TLS handshake failed, or a local file or the underlay MAC could not be read. `last error` says which. |
| `refused` | A controller answered and refused: the certificate's CN is not the host id, or the controller rejected what was sent. |

`sentinel fabric-register --once` makes one attempt immediately and exits non-zero unless it registered.

## Removing it

`delete fabric` stops the service and removes its status. It does not remove the host from the controller: the host belongs to the controller's operator, and the controller refuses to remove a host that still has ports bound to it. Remove it there (`DELETE /v1/hosts/<id>` on the controller's REST gateway) once nothing uses it.

## High availability and config-sync

`[fabric]` belongs to each member. Config-sync and HA pairing never carry it from one member to the other, and a fleet controller cannot change it. Give each member its own host id and certificate.

Each member also needs a VTEP of its own: with `[fabric]`, `evpn vtep-ip` must be an address of that member, not a VRRP virtual address. Commit refuses a `vtep-ip` that any `protocols vrrp` group lists as a `virtual-address`, and a saved configuration that has one boots with registration switched off.

<details><summary>Why a shared VTEP is refused</summary>

Each member registers under its own host id, whichever member is active. With a shared VTEP address the controller accepts both registrations and then holds two hosts with one VTEP. To send toward that VTEP it borrows the underlay MAC of whichever of the two it finds first, regardless of which member holds the address, so overlay traffic can go to the standby. A shared VTEP is not supported yet.

</details>

## Current limitations

- **SRv6:** an EVPN SRv6 transport (`evpn srv6-locator`) cannot be registered; commit refuses `[fabric]` beside it.
- **Shared VTEP on an HA pair:** each member needs its own VTEP address (see above).
- **Removal:** `delete fabric` stops registering but leaves the host on the controller; the controller's operator removes it.
- **Configuration from the controller:** not taken. Registration is the only exchange; use [fleet management](fleet.md) for centrally driven changes.
