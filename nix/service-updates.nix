# Network services that are newer than the nixpkgs pin.
#
# An ordinary overlay, for packages nothing else in the closure is built
# with: the image, the installer and every check get the same build, and a
# version of another length is no problem. A library many packages link goes
# into nix/security-backports.nix instead, which rewrites the closure rather
# than rebuilding it.
#
# Remove an entry when the pin carries the version: each one asserts the pin's
# version, so a bump fails evaluation here instead of silently keeping an old
# build or dropping a fix.
final: prev:
let
  inherit (prev) lib;
  pinned = name: version: lib.assertMsg (prev.${name}.version == version)
    "nix/service-updates.nix: the pin's ${name} is ${prev.${name}.version}, not ${version}; review its entry";
  patchesIn = dir: map (name: dir + "/${name}")
    (lib.filter (lib.hasSuffix ".patch") (lib.attrNames (builtins.readDir dir)));
in
{
  # 8.0.8 and 8.0.9: upstream's security fixes for the FTP, SIP, TFTP, SMTP
  # and HTTP/2 parsers, stream reassembly and rule bypasses.
  suricata = assert pinned "suricata" "8.0.7";
    prev.suricata.overrideAttrs {
      version = "8.0.9";
      src = final.fetchurl {
        url = "https://www.openinfosecfoundation.org/download/suricata-8.0.9.tar.gz";
        hash = "sha256-/PTxInjM4GcGM7kcndh7c9GTnNyGoIVy4PdjLVbc9Rg=";
      };
    };

  # GHSA-jw75-v248-rq8f and GHSA-gpxq-j6rf-wcw5, fixed in 0.9.7. Only the two
  # fixes (upstream 3e47179 and 9c97c0e, without the hunk for the test
  # script): 0.9.7 also makes the translator multi-queue.
  tayga = assert pinned "tayga" "0.9.6";
    prev.tayga.overrideAttrs (old: {
      patches = (old.patches or [ ]) ++ patchesIn ./service-patches/tayga-0.9.6;
    });

  # A use after free when the lower interface of a VLAN is removed (upstream
  # 3f73ef9, not in a release yet; without its NEWS hunk).
  lldpd = assert pinned "lldpd" "1.0.23";
    prev.lldpd.overrideAttrs (old: {
      patches = (old.patches or [ ]) ++ patchesIn ./service-patches/lldpd-1.0.23;
    });

  # 2.93 is the newest release; its fixes are only in upstream's git. This is
  # every commit there up to 952fc4a (2026-12-12) that repairs memory handling
  # or DNSSEC validation, in upstream's order and without the CHANGELOG hunks.
  # Each file names its commit; the full message is there. Left out: features,
  # speed, portability and smaller bugs, and cc32bce (connected sockets to the
  # upstream servers) with its follow-ups 6aee2a4, d1bf2bf and 457b402. Also
  # 91a02a1, which drops the root key 20326: IANA's root-anchors.xml, read on
  # 2026-12-28, lists 20326 and 38696 as valid, neither with an end date.
  # The whole set goes with the first release that contains 952fc4a.
  dnsmasq = assert pinned "dnsmasq" "2.93";
    prev.dnsmasq.overrideAttrs (old: {
      patches = (old.patches or [ ]) ++ patchesIn ./service-patches/dnsmasq-2.93;
    });
}
