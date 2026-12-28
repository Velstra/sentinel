# VPN and certificates

<a id="vpn--pki"></a>

A site-to-site IKEv2 tunnel between `10.0.0.0/24` and `10.1.0.0/24`:

```text
set vpn ipsec branch local 203.0.113.1
set vpn ipsec branch remote 198.51.100.1
set vpn ipsec branch local-subnet 10.0.0.0/24
set vpn ipsec branch remote-subnet 10.1.0.0/24
set vpn ipsec branch psk <pre-shared-key>
compare
commit-confirm 2
```

Assign addresses, routing policy and firewall zones explicitly: a successful handshake alone does not establish forwarding to a protected subnet.

## Which VPNs this appliance carries, and which it will not

| Use case | Choose |
|---|---|
| a key-based peer | [WireGuard](#wireguard) |
| IPsec interoperability | [IKEv2](#ipsec-site-to-site-ikev2), policy- or [route-based](#route-based-tunnels-vti) |
| a compatible TLS remote-access client | [OpenConnect](#openconnect-road-warrior) |

## IPsec (site-to-site, IKEv2)

Match the two IKEv2 endpoints and the protected subnets at both ends (the example above). Provision independent site credentials through an approved local process.

### Route-based tunnels (VTI)

```mermaid
flowchart LR
  lan([LAN host]) --> rt[static route<br/>10.1.0.0/24 dev vti0]
  rt --> vti[vti0<br/>vti-key 42]
  vti --> sa[IPsec branch] -->|encrypted| peer([198.51.100.1])
```

Bind a VTI to its IPsec tunnel, then route the remote networks over the VTI.

```text
set interface vti0 type vti
set interface vti0 vti-key 42
set interface vti0 zone vpn
set interface vti0 address 10.255.0.1/30
set interface vti0 mss pmtu

set vpn ipsec branch local 203.0.113.1
set vpn ipsec branch remote 198.51.100.1
set vpn ipsec branch psk <pre-shared-key>
set vpn ipsec branch vti vti0

set protocols static 10.1.0.0/24 dev vti0
```

## WireGuard

The interface, its tunnel address, and each peer's public key and allowed prefixes. The peer endpoint must be reachable through the underlay.

```text
set interface wg0 type wireguard
set interface wg0 zone vpn
set interface wg0 address 10.9.0.1/24
set vpn wireguard wg0 private-key generate
set vpn wireguard wg0 listen-port 51820
set vpn wireguard wg0 peer <peer-pubkey> allowed-ips 10.9.0.2/32
set vpn wireguard wg0 peer <peer-pubkey> endpoint peer.example.com:51820
set vpn wireguard wg0 peer <peer-pubkey> keepalive 25
```

## OpenConnect (road-warrior)

The server certificate, client address pool, DNS and permitted routes. Give each user a separate credential.

```text
set vpn openconnect certificate vpn-cert
set vpn openconnect pool 10.99.0.0/24
set vpn openconnect dns 10.0.0.1
set vpn openconnect routes 10.0.0.0/24
set vpn openconnect zone vpn
set vpn openconnect user alice password <secret>
```

The clients are in the firewall zone `vpn` here, and rules with `from vpn` say what they reach. The zone needs no interface of its own. This lets them use HTTPS on the hosts of the LAN and resolve names at the appliance:

```text
set firewall rule vpn-web from vpn
set firewall rule vpn-web to lan
set firewall rule vpn-web proto tcp
set firewall rule vpn-web port 443
set firewall rule vpn-web action accept
set firewall rule vpn-dns from vpn
set firewall rule vpn-dns to firewall
set firewall rule vpn-dns proto udp
set firewall rule vpn-dns port 53
set firewall rule vpn-dns action accept
set firewall zone firewall local true
```

`sentinel trace --in vpn00 tcp 10.99.0.10 10.0.0.5 443` says what the rules do with a client's packet. To allow one group of users more than the others, see [user groups](firewall.md). A rule with `to vpn` means the addresses of `pool`.

**Without `zone`, the default action of the firewall holds for the clients.** If it is `drop` or `reject`, they can log in but reach nothing, the appliance included. If it is `accept`, they reach everything. `commit` names both cases, and a zone that refuses by default while no rule accepts anything from it.

A client gets its tunnel only once the firewall is active on it. Until then its user has entered the password already and sees the client still connecting, usually for a second or two, and for up to about ten if many log in at the same moment. There is nothing to do but wait; the tunnel then works at once. While `velstra.service` does not run, or after 20 seconds without success, the login is refused, and `journalctl -u ocserv` says why. Only on a box where no interface has a zone, so that no firewall runs at all, are the clients not filtered; `commit` says so.

A client can send only from the address of its session, whatever `source-validation` its zone has. A network behind a client has to be translated to that address on the client, or needs a static route through the link of the session. What comes from any other source is dropped and counted as `dropped_spoofed`. This needs routing, which is on unless `system sysctl net.ipv4.ip_forward` switches it off. Clients get IPv4 only, and IPv6 packets from them are dropped.

At most 128 clients can be connected at once. Their links are called `vpn00` to `vpn0127`; no interface may have one of these names.

## PKI

A local CA and a certificate with the intended subject, alternate names and usage. Review issuance and expiry with `sentinel show pki`. For a public ACME service, use the separately documented ACME path.

```text
set pki ca lab-ca common-name "Lab CA"
set pki certificate vpn-cert ca lab-ca
set pki certificate vpn-cert common-name vpn.example.com
set pki certificate vpn-cert subject-alt-name DNS:vpn.example.com
set pki certificate vpn-cert usage server
```

### ACME issuance

The challenge host must be reachable; check the certificate's names and expiry after issuance. For an internal CA, distribute the issuing CA through your own trust policy.

```text
set firewall rule acme-challenge from wan
set firewall rule acme-challenge action accept
set firewall rule acme-challenge proto tcp
set firewall rule acme-challenge port 80
```

## Check the result

```sh
sentinel show vpn ipsec sas
sentinel show pki
sentinel show ip route
```

For IPsec, check the active security associations and reach the remote subnet from an authorized client. Check certificate expiry for TLS-based services.
