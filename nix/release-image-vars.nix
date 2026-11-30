# The firmware variable store the exact-disk gate boots under: OVMF's
# Secure Boot build, the release PK/KEK/db enrolled, user mode, Secure Boot
# on. nix/release-image-boot.nix and its negative control
# nix/release-image-refusal.nix share it.
{ pkgs, publicPk, publicKek, publicDb }:
let guid = "a5a5a5a5-1234-5678-9abc-def012345678";
in pkgs.runCommand "release-ovmf-vars.fd"
  { nativeBuildInputs = [ pkgs.python3Packages.virt-firmware ]; } ''
  virt-fw-vars \
    --input ${(pkgs.OVMF.override { secureBoot = true; }).fd}/FV/OVMF_VARS.fd \
    --output $out \
    --set-pk ${guid} ${publicPk} \
    --add-kek ${guid} ${publicKek} \
    --add-db ${guid} ${publicDb} \
    --secure-boot
''
