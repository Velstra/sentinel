# Sentinel 1.0.6 release notes

Sentinel 1.0.6 is a maintenance release of 1.0. It moves the appliance to
NixOS 26.11, because NixOS 26.05 receives no security updates after
2026-12-31, and it fixes the findings of an external review of 1.0.4: a
commit-confirm rollback that failed on boxes with service secrets, first-boot
user data that was ignored, alert webhook URLs shown to read-only accounts,
and IPS blocks that could cut the uplink's gateway. It also fixes a hanging
reconnect to servers in TIME_WAIT, two installer defects that could stop
services of the running box, and `show dhcp leases`, which never listed the
leases the DHCP server handed out.

The configuration language does not change. Every configuration of the
compatibility corpus (the examples, the documentation and the test
configurations) shows byte-identically in `show configuration` under 1.0.5
and 1.0.6 and compiles to the same data-plane policy, so an HA pair upgrades
warm, one member after the other. One API behaviour changes on purpose; read
[Before you upgrade](#before-you-upgrade). Everything that changed is listed
in the [changelog](https://github.com/Velstra/sentinel/blob/release/1.0/CHANGELOG.md).

## Before you upgrade

Nothing to prepare beyond what [1.0.1](release-notes-1.0.1.md#before-you-upgrade)
asked for when you come from 1.0.0. From 1.0.1 or later, stage and boot the
update as usual. One change can matter to API clients:

- **Read-only accounts see alert webhook URLs as `__redacted__`.** A client
  that reads the configuration with such an account and writes it back
  unchanged keeps working: the stored URLs stay when all their markers are
  sent back in order. A client that edits single entries of a redacted
  webhook list is refused and has to use an account that may read secrets.

## Security

- **NixOS 26.11.** nixpkgs moves to the nixos-26.11 head of 2026-12-05.
  glibc carries the 2.44 stable branch up to 2.44-95 (four CVE fixes), and the
  image's security floor requires it. Security backports the new package set
  already contains are dropped; the others stay, each pinned to the exact
  version it was written for.
  For compatibility with saved 1.0 configurations, lego stays at 4.35.2
  (lego 5 changes the command line and the ACME state layout) and strongSwan
  keeps IKEv1, which upstream 6.1 leaves out and `ike-version 1` connections
  need.
- **Linux 6.18.67**, which fixes 68 CVEs the release scan found in 6.18.66;
  nixos-26.11 carries it too, and the security floor requires it.
- **OpenSSL 3.5.9 with the fixes of 3.5.10**: the thirteen CVEs 3.5.10
  fixes, each as its own patch from the OpenSSL 3.5 branch.
- **CPython 3.14.10 with the fix for CVE-2026-119170** (gh-160923).
- **serde_json 1.0.157** in Sentinel and in the data-plane agent
  (RUSTSEC-2026-0649, -0650 and -0659).
- **Secret prompts turn echo off before they are shown.** The installer's
  password and disk-passphrase prompts, `sentinel install --encrypt` and the
  HA pair-token prompt could echo an answer typed or pasted ahead onto the
  console and its scrollback.
- **Read-only accounts no longer see alert webhook URLs**, which carry the
  token that lets anyone post as the box. Failed deliveries and refused
  webhooks are logged by scheme and host only.
- **An IPS alert can no longer block the uplink's gateway.** A gateway learned
  over DHCP or PPPoE is in no configuration, so one alert with a forged source
  address could cut the uplink for the block period. Automatic blocking now
  spares every default-route next hop, and blocks nothing until it has read
  them.

## Fixed

- **A commit-confirm rollback no longer fails on a box with service
  secrets** (SNMP, IPsec, PPPoE, alert mail, RADIUS/TACACS+, OpenConnect,
  DDNS). It stopped with MIXED STATE, and retrying it failed the same way.
- **First-boot user data that starts with a `#` comment is imported.** Such
  OpenStack `user_data`, including `examples/cloud-first-boot.toml` and the
  output of `sentinel config init`, was taken for cloud-init input and the box
  stayed on the factory default.
- **A reconnect to a server still in TIME_WAIT no longer hangs** for up to
  60 s; seen after reboots, failovers and NAT port reuse.
- **Installing onto a disk no longer stops the installer medium's `/usr`
  verity service**, and **re-installing onto a disk an earlier install wrote
  no longer unmounts the running box's state** (and SSH with it). The second
  tie existed since 1.0.0 and showed with the new base.
- **`show dhcp leases` lists the DHCP server's leases**: interface, address,
  MAC, client hostname and expiry, and the console's DHCP page shows the same.
- **`show bfd peers`** shows the BFD session table.
- **A QoS `bandwidth` without a `discipline` shapes with cake** instead of
  being refused at commit; `show` names the discipline that takes effect.
- **RAID1 installs** no longer fail systemd-boot's random-seed step on every
  boot.

## Tested

- The full VM suite (245 checks) passed on the release tree. New checks
  cover the installer's partition identities, the TIME_WAIT answer, the
  re-install onto a used disk and the DHCP server's leases.
- The installer checks that type secrets assert that echo is off by the time
  the prompt is visible.
- Several checks that failed on loaded hosts (auth-bounds, fleet, HA
  failover and pairing, NAT capacity, LUKS unlock, agent restart and
  reconfigure) were made reliable; the bounds they prove are unchanged.

## Release pipeline

- The image CVE gate judges a release run against one snapshot of the
  scanner data taken at the run's start, and refuses to judge without it.
  Waivers are judged on the day the gate runs.
- Every CVE waiver was reviewed again for 1.0.6, and the kernel baseline names
  exactly the unresolved kernel matches of 6.18.67. glibc CVE-2026-5435 is
  not fixed upstream; it is waived because no program on the image uses the
  affected functions.
- A scanner download whose connection drops is retried, and the exact-disk
  boot gate reads the Secure Boot variables where NixOS 26.11's test driver
  keeps them.

## Known limitations

The [1.0.1 known limitations](release-notes-1.0.1.md#known-limitations) still
apply. lego stays at 4.35.2 for compatibility with the boxes' ACME state;
lego 5 follows with 1.1.

Three CVEs have no upstream fix yet and are waived after review until
2027-03-13: glibc CVE-2026-5435, in libresolv's deprecated record-printing
functions, which no program in the image uses, and expat CVE-2026-141595 and
CVE-2026-141596, where only root-owned configuration reaches expat. 15 kernel
CVEs in built code have no 6.18 stable fix yet; the kernel baseline lists each
of them, and a release after 2027-01-12 has to review them again.
