# The appliance kernel: nixpkgs' own linux_6_18 recipe (configuration,
# patches, toolchain) at a newer 6.18.y stable release than the pin carries,
# with the subsystems the appliance never uses left out.
#
# Only the source moves. Advancing the whole nixpkgs pin for a kernel release
# would also move the userspace package set (meson, LLVM, ... between the pin
# and the nixos-26.05 head), and the kernel recipe itself is unchanged there:
# that branch differs only in kernels-org.json. Every check that boots "the
# 6.18 kernel" (ebpf-verifier-6-18, the agent restart tests) runs this one,
# through the overlay in flake.nix and the appliance module's
# boot.kernelPackages. 6.18 is a longterm series (kernel.org EOL Dec 2028,
# like 6.12) with about half of 6.12's open CNA CVEs at 6.18.65.
#
# When the pin reaches the version below, drop the source override but keep
# the configuration. The assertion names the pin's version, so a pin bump
# fails evaluation here instead of silently keeping or dropping the override.
pkgs:
let
  inherit (pkgs) lib;
  inherit (lib.kernel) no unset;
  version = "6.18.65";
  base = pkgs.linux_6_18;
  # Dropped after the 1.0.0 CVE triage: no Sentinel feature or check uses
  # them, and their code carried open High/Critical CVEs (nix/kernel-config.json
  # names each; checks.image-security-floor proves they stay out). Options
  # nixpkgs' common config sets below a dropped one are unset with it, or the
  # config generator would refuse them as unused. 9p, netfs, nftables,
  # cfg80211, mt76, md and KVM_GUEST stay: the image or its checks need them.
  trimmed = lib.mapAttrs (_: lib.mkForce) {
    NFSD = no;
    NFSD_V3_ACL = unset;
    NFSD_V4 = unset;
    NFSD_V4_SECURITY_LABEL = unset;
    NFS_LOCALIO = unset; # needs NFSD
    SMB_SERVER = no;
    CIFS = no;
    CIFS_XATTR = unset;
    CIFS_POSIX = unset;
    CIFS_FSCACHE = unset;
    CIFS_UPCALL = unset;
    CIFS_DFS_UPCALL = unset;
    F2FS_FS = no;
    F2FS_FS_SECURITY = unset;
    F2FS_FS_COMPRESSION = unset;
    BT = no;
    BT_HCIBTUSB_AUTOSUSPEND = unset;
    BT_HCIBTUSB_MTK = unset;
    BT_HCIUART = unset;
    BT_HCIUART_BCM = unset;
    BT_HCIUART_BCSP = unset;
    BT_HCIUART_H4 = unset;
    BT_HCIUART_LL = unset;
    BT_HCIUART_QCA = unset;
    BT_HCIUART_SERDEV = unset;
    BT_QCA = unset;
    BT_RFCOMM_TTY = unset;
    NVIDIA_SHIELD_FF = unset; # depends on BT
    KVM = no;
    KVM_AMD_SEV = unset;
    KVM_ASYNC_PF = unset;
    KVM_GENERIC_DIRTYLOG_READ_PROTECT = unset;
    KVM_MMIO = unset;
    KVM_VFIO = unset;
    X86_SGX_KVM = unset;
    DRM_I915_GVT = unset; # GPU virtualisation for KVM guests
    DRM_I915_GVT_KVMGT = unset;
    I3C = no;
    INFINIBAND = no;
    INFINIBAND_IPOIB = unset;
    INFINIBAND_IPOIB_CM = unset;
    DRM_XE = no;
  };
  kernel = base.override {
    argsOverride = {
      structuredExtraConfig = trimmed;
    } // lib.optionalAttrs (base.version != version) {
      inherit version;
      modDirVersion = version;
      # kernel.org, 2026-11-23 (linux-6.18.65.tar.xz, sha256 checked against
      # kernel.org's sha256sums.asc).
      src = pkgs.fetchurl {
        url = "mirror://kernel/linux/kernel/v6.x/linux-${version}.tar.xz";
        hash = "sha256:07c0jpy8rb6iz2bxwiqnv9xf5z33czlgjahfb85wb7ghavwhc9n9";
      };
    };
  } // { velstraApplianceKernel = true; };
in
assert lib.elem base.version [ "6.18.63" version ];
# Called with the flake's package set (the overlay has already put this kernel
# in place of linux_6_18), return it as it is. Overriding it again would
# replace argsOverride and silently fall back to the pin's 6.18.63 source,
# so nixosTest nodes would boot a sibling build instead of the image kernel
# (checks.image-security-floor compares the two).
pkgs.linuxPackagesFor (if base.velstraApplianceKernel or false then base else kernel)
