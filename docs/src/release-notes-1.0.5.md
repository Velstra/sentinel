# Sentinel 1.0.5 release notes

Sentinel 1.0.5 is a security maintenance release of 1.0. It carries everything
that was prepared for 1.0.4: it leaves out kernel modules the appliance never
uses that carry open CVEs, moves glibc to the 2.42 branch head, rebuilds nsncd
with a fixed `time` crate, and removes GNU tar and GNU patch from the image. It
also makes four regression checks reliable. The image is built from the same
sources as 1.0.4; only the version and the release pipeline differ. Nothing in
the configuration language, the compiled policy or the HA protocol changes, so
a 1.0.2 configuration loads unchanged and an HA pair upgrades warm, one member
after the other. Everything that changed is listed in the
[changelog](https://github.com/Velstra/sentinel/blob/release/1.0/CHANGELOG.md).

1.0.3 and 1.0.4 were tagged but never released. 1.0.3's release run stopped at
the image CVE gate after the vulnerability database gained new entries
overnight. 1.0.4's release runs each stopped at a different timing-sensitive
regression check, and the documented "Re-run failed jobs" path was refused
before signing (see Release pipeline below). All of their changes ship in
1.0.5.

## Before you upgrade

Nothing to prepare beyond what [1.0.1](release-notes-1.0.1.md#before-you-upgrade)
asked for when you come from 1.0.0. From 1.0.1 or 1.0.2, stage and boot the
update as usual.

If you load one of the removed kernel modules by hand (see below), for example
SCTP sockets for a local SCTP service or an amdgpu console, it is no longer
there. Forwarding, tracking and masquerading SCTP traffic through the firewall
is unaffected.

## Security

- **Kernel modules nothing uses are left out.** SCTP sockets, MPLS
  forwarding, OCFS2, JFS and AFS, amdgpu, the AMD NPU, CXL, the Microchip
  ZL3073x DPLL, PMBus, Intel uncore perf, Meta's fbnic, USB gadget FunctionFS,
  ACPI error injection and Intel SST/SOF audio are no longer built. This
  removes the code of 20 kernel CVEs that have no fix on 6.18 yet, among them
  CVE-2026-74752 (Critical, SCTP) and nine High. SCTP is still forwarded,
  tracked and masqueraded. ext4, erofs, XFS, Btrfs, NVMe, VLAN, bonding,
  stmmac, the Wangxun NICs, wireless, the QLogic FC driver and 9p stay.
  `nix/kernel-config.json` names every removed option, and
  `checks.image-security-floor` keeps them out.
- **glibc 2.42-118**, the release/2.42 branch head (was 2.42-113). It adds the
  fixes for CVE-2026-124024 (IBM1390/IBM1399 iconv over-read) and
  CVE-2026-126765 (glob double free after an allocation failure); the fixes
  2.42-113 carried stay. CVE-2026-121757 (CP949 with `//IGNORE`) has no
  upstream fix yet.
- **nsncd is built with the `time` crate 0.3.47** (was 0.3.36,
  CVE-2026-25727). Upstream nsncd still locks the old version, so the image
  carries a patched lockfile; name-service caching is unchanged.
- **GNU tar and GNU patch are no longer in the image.** They came only through
  NixOS' default system packages, and nothing on the appliance runs either.
  This removes three tar and two patch CVEs whose fixes are not yet released
  upstream.
- **expat CVE-2026-137992** (High) has no fixed release yet. Nothing on the
  appliance parses XML received from the network: expat is used by D-Bus,
  polkit and fontconfig for root-owned configuration and by the mDNS
  reflector's daemon. The release CVE gate carries a reviewed waiver for it
  that expires on 2027-03-05.
- The kernel stays at **Linux 6.18.66**, the newest 6.18 longterm release.
  6.18.67 carries fixes for further CVEs and follows in a later release. The
  CVE gate's kernel baseline was re-triaged with a corrected tool; every
  remaining open kernel CVE is listed with its reason in
  `scripts/cve-waivers.json`.

## Tested

- `checks.ssh-persistence` failed about every second run: its test-only
  delayed data mount formed a systemd ordering cycle with the recovery path
  unit. The check now refuses any ordering cycle on every boot. The appliance
  itself never had the cycle.
- The install checks (`install-boot-*`, `state-growth-install`) compared the
  boot partitions while the ESP automount could expire mid-install, and failed
  on the FAT dirty flag. They now hold the source ESP mounted until every
  partition is compared, still byte for byte.
- `checks.tcp-reset-validation` and `checks.ota-mutation` no longer fail on a
  loaded host; the bounds they prove are unchanged.
- The console's test toolchain moves to `ws` 8.23.1 (GHSA-37g9-w4hg-h9qr). It
  never shipped in the image, and the console assets are byte-identical.

## Release pipeline

- **"Re-run failed jobs" can reach signing again.** The re-run policy took
  a skipped job that GitHub listed again, still skipped, for a job running
  again and refused the attempt at signing, so a release whose run met one
  failed check needed a new run. A job that is only skipped again now keeps
  its state; everything else the policy refused is still refused.
- The GitHub release text now starts with these release notes, followed by
  the artifact and provenance statements. 1.0.0 to 1.0.2 were edited to the
  same form.
- `ssh-persistence` runs on the self-hosted runners again: its failures were
  the ordering cycle, not a timing bound.

## Known limitations

The [1.0.1 known limitations](release-notes-1.0.1.md#known-limitations) still
apply. 1.0.5 stays on NixOS 26.05, which still receives security updates; the
move to NixOS 26.11 follows after 26.11's stable release and before 26.05
support ends.
