# Sentinel 1.0.8 release notes

Sentinel 1.0.8 is a security maintenance release of 1.0. It stops local
accounts from reading the routing protocols' keys from the compiled daemon
tables, and patches Unbound and glibc for the advisories published since
1.0.7. It also keeps IS-IS running after a link flap.

The configuration language does not change. Everything that changed is listed
in the [changelog](https://github.com/Velstra/sentinel/blob/release/1.0/CHANGELOG.md);
this page says what an operator has to know **before** upgrading.

## Before you upgrade

Nothing to prepare beyond what [1.0.1](release-notes-1.0.1.md#before-you-upgrade)
asked for when you come from 1.0.0. From 1.0.1 or later, stage and boot the
update as usual. One thing to consider:

- **If accounts outside `wheel` can log in to the box** (read-only
  operators, or any local account), they could read the OSPF, IS-IS, BGP and
  BFD keys and an HA pair's conntrack-sync secret up to 1.0.7 (see Security).
  Consider changing those keys after the upgrade.

## Security

- **Local accounts can no longer read routing keys from the compiled daemon
  tables** (1.0.0 to 1.0.7). `/run/sentinel/wren.toml` and
  `/run/sentinel/velstra.toml` were readable by every local account, 0644
  root:root, although the console and the API withhold the keys they carry
  from read-only accounts: `wren.toml` holds the OSPF, IS-IS, BGP and BFD
  keys in clear and `velstra.toml` the conntrack-sync secret of an HA pair.
  Both are now written 0640 root:wheel, like the saved configuration, at boot
  and at every commit.
- **Unbound with the 1.26.3 security fixes.** The DNS64 resolver (on when
  NAT64 has DNS64 enabled) could be crashed by a crafted answer from an
  authoritative server (CVE-2026-129515).
  The three DNS-over-QUIC advisories of the same release (CVE-2026-131913,
  CVE-2026-133557, CVE-2026-133569) do not affect Sentinel, whose Unbound is
  built without DNS-over-QUIC; their fixes are applied all the same.
  nixos-26.11 still ships 1.26.2, so the four patches NLnet Labs published
  with the advisories are applied to it.
- **glibc with three more fixes from the 2.44 branch:** the `OUTPUT_CHARSET`
  variable no longer reaches setuid programs (CVE-2026-136270), `catopen`
  ignores a `LANG` that names a path (CVE-2026-146837), and `MB_CUR_MAX` is
  right for the CP1255 and CP1258 charsets (CVE-2026-146838).
- Two advisories in `sudo_logsrvd` (CVE-2026-149763, CVE-2026-150135), the
  sudo log server, have no fixed release yet. The server ships with the sudo
  package but never runs on Sentinel; sudo itself is not affected.

## Fixed

- **IS-IS no longer stops after a link flap.** One link going down ended
  the routing daemon's IS-IS receiver, and the instance stopped answering
  until wren was restarted (or the box rebooted). It now keeps receiving
  across link flaps, and receive errors no longer stop it. Purged LSPs are
  no longer requested or kept alive between routers.

## Known limitations

- **With a static listen address, the management API fails its first start
  after a reboot** and comes up on its automatic restart about five seconds
  later; nothing needs to be done
  ([#160](https://github.com/Velstra/sentinel/issues/160)).
