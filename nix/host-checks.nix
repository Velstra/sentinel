# Exports the small checks that need no VM as one check, `host-checks`.
#
# A release runs every exported check as one job of a workflow matrix, and
# GitHub allows 256 jobs in a matrix. The VM checks need a job each, so that a
# red one can be read and repeated by itself. These do not.
#
# `host-checks` builds every member and fails if one of them fails; the log
# names the member's derivation (`sentinel-boot-health-unit`). A single member:
#   nix build .#checks.x86_64-linux.host-checks.boothealth-unit -L
#
# A member name that the flake does not define is an evaluation error, so a
# renamed or removed check cannot drop out of the bundle unnoticed.
{ lib, linkFarm }:
memberNames: checks:
let
  bundle = members:
    # The members are also attributes of the bundle, next to what
    # scripts/community_release.py uses to make a build belong to one run: the
    # change it asks for goes to every member, or an earlier result would do.
    lib.extendDerivation true
      (members // {
        members = lib.attrNames members;
        overrideTestDerivation = change:
          bundle (lib.mapAttrs (_: member: member.overrideAttrs change) members);
      })
      (linkFarm "sentinel-host-checks" members);
in
builtins.removeAttrs checks memberNames // {
  host-checks = bundle (lib.genAttrs memberNames (name:
    checks.${name} or (throw "nix/host-checks.nix: the flake defines no check named ${name}")));
}
