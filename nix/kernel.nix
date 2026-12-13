# The appliance kernel: nixpkgs' own linux_6_18 (configuration, patches,
# toolchain, source) with the subsystems the appliance never uses left out.
#
# Every check that boots "the 6.18 kernel" (ebpf-verifier-6-18, the agent
# restart tests) runs this one, through the overlay in flake.nix and the
# appliance module's boot.kernelPackages. 6.18 is a longterm series
# (kernel.org EOL Dec 2028, like 6.12).
#
# 1.0.6 builds this recipe from a newer 6.18.y source than its pin carries
# (6.18.67 over 6.18.66; nixos-26.11 has 6.18.67 since 2026-12-12), as 1.0.1
# did (6.18.65 over 6.18.63). The hash is kernel.org's sha256sums.asc entry.
# Drop `version`, `modDirVersion` and `src` from argsOverride again once the
# pin carries the release. The assertion names the pin's version, so a pin
# bump fails evaluation here instead of silently changing the shipped kernel.
pkgs:
let
  inherit (pkgs) lib;
  inherit (lib.kernel) no unset;
  pinVersion = "6.18.66";
  version = "6.18.67";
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
    # Dropped for 1.0.3 after the 1.0.2 triage, by the same rule: modules whose
    # code carried open kernel CVEs and that no feature, check, supported NIC or
    # boot disk loads. Sentinel forwards and masquerades SCTP but opens no SCTP
    # socket; wren shows MPLS labels but installs no MPLS route; the data
    # partition is ext4 and the store erofs, so OCFS2, JFS and AFS go; the
    # console uses simpledrm/efifb, as for DRM_XE. ext4, erofs, XFS, Btrfs,
    # NVMe, VLAN, bonding, stmmac, the Wangxun NICs, mac80211 and the QLogic FC
    # HBA driver stay although their code carries open CVEs too (XFS and Btrfs
    # so an operator can still read a common Linux disk on the box).
    IP_SCTP = no;
    MPLS_ROUTING = no;
    AFS_FS = no;
    OCFS2_FS = no;
    JFS_FS = no;
    DRM_AMDGPU = no;
    DRM_AMDGPU_SI = unset;
    DRM_AMDGPU_CIK = unset;
    DRM_AMDGPU_USERPTR = unset;
    DRM_AMD_ACP = unset;
    DRM_AMD_DC_FP = unset;
    DRM_AMD_DC_SI = unset;
    DRM_AMD_ISP = unset;
    DRM_AMD_SECURE_DISPLAY = unset;
    HSA_AMD = unset;
    HSA_AMD_P2P = unset;
    DRM_ACCEL_AMDXDNA = no; # AMD NPU
    CXL_BUS = no; # CXL memory expanders
    ZL3073X_I2C = no; # a stand-alone DPLL chip; the NICs' own DPLL support stays
    ZL3073X_SPI = no;
    PMBUS = no; # PSU/VRM telemetry over I2C
    PERF_EVENTS_INTEL_UNCORE = no;
    FBNIC = no; # Meta's in-house NIC, not sold
    USB_FUNCTIONFS = no; # USB device (gadget) mode
    ACPI_APEI_EINJ = no; # firmware error injection, a test facility
    # Intel SoC/SoundWire audio, the only selector of SND_SOC_SDCA.
    SND_SOC_INTEL_SST_TOPLEVEL = no;
    SND_SOC_SOF_INTEL_TOPLEVEL = no;
    SND_SOC_INTEL_SOUNDWIRE_SOF_MACH = unset;
    SND_SOC_INTEL_USER_FRIENDLY_LONG_NAMES = unset;
    SND_SOC_SOF_APOLLOLAKE = unset;
    SND_SOC_SOF_CANNONLAKE = unset;
    SND_SOC_SOF_COFFEELAKE = unset;
    SND_SOC_SOF_COMETLAKE = unset;
    SND_SOC_SOF_ELKHARTLAKE = unset;
    SND_SOC_SOF_GEMINILAKE = unset;
    SND_SOC_SOF_HDA_AUDIO_CODEC = unset;
    SND_SOC_SOF_HDA_LINK = unset;
    SND_SOC_SOF_ICELAKE = unset;
    SND_SOC_SOF_JASPERLAKE = unset;
    SND_SOC_SOF_MERRIFIELD = unset;
    SND_SOC_SOF_TIGERLAKE = unset;
  };
  kernel = base.override {
    argsOverride = {
      inherit version;
      modDirVersion = version;
      src = pkgs.fetchurl {
        url = "mirror://kernel/linux/kernel/v6.x/linux-${version}.tar.xz";
        # sha256 5101aecb9198c8153f6915b5f5186333b8e5f01b7f19ae465f39c14dc3a0a54c
        hash = "sha256:0k55l31lvh9rbx3aw6bz3gqfbf1kcccgbd8md4zibj4qj75sw0ai";
      };
      structuredExtraConfig = trimmed;
    };
  } // { velstraApplianceKernel = true; };
in
# The pin check applies to the pin's own kernel; called again with the
# flake's package set, base is already this kernel (see below).
assert (base.velstraApplianceKernel or false) || base.version == pinVersion;
# Called with the flake's package set (the overlay has already put this kernel
# in place of linux_6_18), return it as it is. Overriding it again would
# replace argsOverride (in 1.0.1 it silently fell back to the pin's source),
# so nixosTest nodes would boot a sibling build instead of the image kernel
# (checks.image-security-floor compares the two).
pkgs.linuxPackagesFor (if base.velstraApplianceKernel or false then base else kernel)
