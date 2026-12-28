# Exports groups of checks that need no VM as one check each: `host-checks`,
# and `security-floors` for the ones that read the built image and the ISO.
#
# A release runs every exported check as one job of a workflow matrix, and
# GitHub allows 256 jobs in a matrix. The VM checks need a job each, so that a
# red one can be read and repeated by itself. These do not.
#
# A bundle builds every member and fails if one of them fails; the log
# names the member's derivation (`sentinel-boot-health-unit`). A single member:
#   nix build .#checks.x86_64-linux.host-checks.boothealth-unit -L
#
# A member name that the flake does not define is an evaluation error, so a
# renamed or removed check cannot drop out of a bundle unnoticed.
{ lib, linkFarm }:
bundles: checks:
let
  bundle = name: members:
    # The members are also attributes of the bundle, next to what
    # scripts/community_release.py uses to make a build belong to one run: the
    # change it asks for goes to every member, or an earlier result would do.
    lib.extendDerivation true
      (members // {
        members = lib.attrNames members;
        overrideTestDerivation = change:
          bundle name (lib.mapAttrs (_: member: member.overrideAttrs change) members);
      })
      (linkFarm "sentinel-${name}" members);
  member = name:
    checks.${name} or (throw "nix/host-checks.nix: the flake defines no check named ${name}");
in
builtins.removeAttrs checks (lib.concatLists (lib.attrValues bundles))
// lib.mapAttrs (name: members: bundle name (lib.genAttrs members member)) bundles
