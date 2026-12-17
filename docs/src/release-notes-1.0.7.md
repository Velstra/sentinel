# Sentinel 1.0.7 release notes

Sentinel 1.0.7 is a maintenance release of 1.0. It makes the released disk
images usable without an installer or a seed medium: a box that boots with no
configuration offers a short setup on its local console. It also fixes VPN
user groups, which followed a session only at the next commit, removes
Enterprise-only subscription controls from the Community console, and moves
to Linux 6.18.68 and Go 1.27.5 for security fixes.

The configuration language does not change. Everything that changed is listed
in the [changelog](https://github.com/Velstra/sentinel/blob/release/1.0/CHANGELOG.md);
this page says what an operator has to know **before** upgrading.

## Before you upgrade

Nothing to prepare beyond what [1.0.1](release-notes-1.0.1.md#before-you-upgrade)
asked for when you come from 1.0.0. From 1.0.1 or later, stage and boot the
update as usual. One thing to know:

- **Boxes running an OpenConnect VPN restart its server once** while the
  update applies, which disconnects connected clients: its configuration gains
  the session start and end scripts.

## New

- **First-boot setup on the local console.** The raw and QCOW2 images can
  now be set up from their console, with no installer and no seed medium. A
  box that boots with no saved configuration shows a short setup on its screen
  and serial console instead of a login prompt nobody can use. It asks for an
  administrator and password, the management network interface (listed with
  MAC address and link state), and its address, by DHCP or static. On
  confirmation it saves what the installer would: the administrator, and a
  management zone that admits SSH and the web console (HTTPS, port 8443) from
  that zone only. It then shows the URL to open and the SHA-256 fingerprint of
  the console's certificate. Nothing is saved, and the box is not reachable on
  the network, until you confirm; Ctrl-C starts over. The first console to
  finish wins and the other returns to a login prompt. A seeded, installed or
  already configured box never shows the setup, and it never appears again
  once a configuration is saved.

## Security

- **VPN user groups follow sessions as they start and end** (1.0.0 to
  1.0.6). A member who connected was admitted only after the next commit, and
  a member who disconnected kept the grant on an address the OpenConnect pool
  hands to the next user. ocserv now updates the firewall when a session
  starts and ends; a session gets its tunnel only once its address carries
  that user's groups and nobody else's, and is refused if the firewall cannot
  be updated. A 30-second re-check against occtl corrects a missed disconnect
  or a restart; if occtl cannot be asked, user groups match nobody.
- **Linux 6.18.68.** nixpkgs moves to the nixos-26.11 head of 2026-12-15,
  which ships Linux 6.18.68. It fixes CVE-2026-80725 (Critical),
  CVE-2026-89805 and CVE-2026-98376.
- **The Go programs are built with Go 1.27.5.** The ACME client (lego), the
  encrypted-DNS forwarder (dnsproxy) and libcap's `captree` were built with
  Go 1.27.4, and lego and dnsproxy with golang.org/x/net 0.63.0, where
  crafted input (HTTP headers, JSON, long hostnames, a backend's trailers)
  could cause excessive CPU or memory use (GO-2026-7037, GO-2026-7038,
  GO-2026-7051, GO-2026-7052). They now use Go 1.27.5, and lego and dnsproxy
  golang.org/x/net 0.64.0.

## Fixed

- **The Community web console no longer shows subscription controls.**
  Subscriptions exist only in the Enterprise edition. The Community console
  shows update channels with their URL and signing key only; saved
  configurations that carry a subscription key keep loading.
- **The handbook no longer names one release in its introduction.**

## Known limitations

- **With a static listen address, the management API fails its first start
  after a reboot** and comes up on its automatic restart about five seconds
  later; nothing needs to be done
  ([#160](https://github.com/Velstra/sentinel/issues/160)).
