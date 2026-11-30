# The security backports (nix/security-backports.nix), applied to the initrd.
#
# system.replaceDependencies rewrites the system closure but leaves the
# initrd alone (nixpkgs lists it in cutoffPackages): make-initrd-ng copies
# single files out of store paths into an archive, where no store-path
# rewrite reaches them. The 1.0.0 UKI and installer initrds therefore still
# ran glibc 2.42-103 (and the pin's krb5, libxcrypt and Linux-PAM) under a
# patched system.
#
# This runs the same replacement list over make-initrd-ng's staging tree
# before it is archived (scripts/backport_initrd.py): each replaced path
# keeps exactly the files the initrd picked, taken from the backport, and
# every reference is rewritten as nix/replace-direct-dependencies.nix
# rewrites the system (whole base name, then bare hash). A file the backport
# lacks, or a needed library that goes missing, fails the build.
#
# An overlay on makeInitrdNG, so it covers every initrd the configuration
# builds (the UKI's and the installer ISO's). Imported by the image and ISO
# configurations only: runNixOSTest nodes get a read-only package set.
# checks.image-security-floor and checks.iso-security-floor read the
# archives that ship and hold them to the floors.
{ config, lib, pkgs, ... }:
let
  # The line of make-initrd-ng.nix after which the staging tree is complete.
  staged = ''make-initrd-ng <(echo "$contentsJSON") ./root'' + "\n";
  replacements = pkgs.writeText "initrd-security-backports.json" (builtins.toJSON (map (r: {
    # Only the name of the replaced path is needed, never its contents.
    old = builtins.unsafeDiscardStringContext "${r.oldDependency}";
    new = "${r.newDependency}";
  }) config.system.replaceDependencies.replacements));
  backport = initrd:
    assert lib.assertMsg (lib.hasInfix staged initrd.buildCommand)
      "make-initrd-ng's build script changed: re-check nix/initrd-backports.nix";
    initrd.overrideAttrs (old: {
      nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.buildPackages.python3 ];
      buildCommand = builtins.replaceStrings [ staged ] [
        (staged + "python3 -I -B ${../scripts/backport_initrd.py} ./root ${replacements}\n")
      ] old.buildCommand;
    });
in
{
  config = lib.mkIf config.velstra.securityBackports.enable {
    nixpkgs.overlays = [ (_final: prev: { makeInitrdNG = args: backport (prev.makeInitrdNG args); }) ];
  };
}
