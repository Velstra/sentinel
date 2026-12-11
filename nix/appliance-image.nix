# Verified-boot appliance image with A/B update slots — the shared factory.
#
# The Nix store ships on a **dm-verity-protected** partition whose roothash is
# baked into a Unified Kernel Image (UKI) — the kernel mounts `/nix/store` only
# if it matches. Root is a volatile tmpfs; the one writable partition holds the
# editable state.
#
# **A/B:** there are TWO store-slot partition pairs. The image is built into
# slot A (populated, typed verity); slot B is reserved space (generic type)
# that the product's updater fills with a new image and re-types to verity.
# systemd-boot manages the two slots' UKIs in /EFI/Linux with automatic boot
# assessment (boot counting): a freshly-updated slot boots with `+3` tries; a
# clean boot is blessed permanent; if it fails 3×, systemd-boot rolls back to
# the other slot.
#
# This module is the PRODUCT-NEUTRAL machinery, exposed by the Sentinel flake
# as `nixosModules.applianceImage` so sibling appliances (the Velstra Cloud
# compute node) build with the same factory. Everything Sentinel-specific is an
# option under `velstra.appliance.*` whose DEFAULT is Sentinel's historical
# value — Sentinel imports this via nix/image.nix untouched and builds the same
# image it always did, while another product overrides the identity options.
#
# What is NOT parametrised, on purpose (the honest boundary):
#   - the partition ORDER and numbers (ESP=1, verity-A=2, store-A=3,
#     verity-B=4, store-B=5, data=6) and the labels `store-verity-b`,
#     `store-b`, `data` — every installer/updater built against this factory
#     hardcodes those, and two products whose disks disagree about partition 6
#     would need two installers anyway;
#   - the boot-counting policy (3 tries) and the systemd-boot loader flow;
#   - the demo Secure Boot key material shape (self-signed PK/KEK/db —
#     a real deployment overrides the keys, not the shape).
{
  config,
  lib,
  pkgs,
  modulesPath,
  utils,
  ...
}:
let
  cfg = config.velstra.appliance;
  inherit (config.image.repart.verityStore) partitionIds;
  efiArch = config.nixpkgs.hostPlatform.efiArch;
  sdBoot = "${pkgs.systemd}/lib/systemd/boot/efi/systemd-boot${efiArch}.efi";
  # A hard per-slot `default` in systemd-boot 260 ignores exhausted boot tries.
  # Prefer A while it is bootable; the broad default retains healthy fallback.
  # Globs keep matching after bless strips +N. Updates move only the preference.
  loaderConf = pkgs.writeText "loader.conf" ''
    timeout 3
    preferred ${cfg.slotPrefix}-a*
    default ${cfg.slotPrefix}-*
    editor no
    auto-entries no
    auto-firmware no
  '';
  # GPT type GUIDs for the verity store pair (x86-64), used to re-type slot B.
  usrType = "8484680c-9521-48c6-9c11-b0720656f69e";
  usrVerityType = "77ff5f63-e7b6-4633-acf4-1565b864c0e6";

  # --- Secure Boot ---------------------------------------------------------
  # Self-signed DEVELOPMENT PK/KEK/db keys, generated per builder at build time.
  # Their private halves sit in that builder's world-readable store, so they are
  # no trust root and no enrollment payload for them ships unless
  # `secureBoot.developmentEnrollment` asks for it (IMG-03). A release is
  # re-signed outside the store with the release identity
  # (scripts/community_release.py sign); attest a build by its UNSIGNED image
  # (`system.build.image`) and its usrhash, which do not depend on these keys.
  #
  # Every signature is made at one fixed time, so the same keys give the same
  # signatures (sbsign embeds the signing time). mtools still stamps the FAT
  # directory entries it rewrites with build-time values, so a rebuild of the
  # signed image differs in a few ESP timestamp bytes: attest the unsigned one.
  signingTime = "2025-01-01 00:00:00";
  faketime = "TZ=UTC ${pkgs.libfaketime}/bin/faketime '${signingTime}'";
  sbKeys = pkgs.runCommand "${cfg.slotPrefix}-sb-keys" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir -p $out
    for k in PK KEK db; do
      ${faketime} openssl req -new -x509 -newkey rsa:2048 -nodes -days 7300 -sha256 \
        -subj "/CN=${cfg.secureBootCommonName} $k/" \
        -keyout $out/$k.key -out $out/$k.crt
    done
  '';
  # PK/KEK/db enrollment payloads for the development keys (opt-in only).
  sbGuid = "a5a5a5a5-1234-5678-9abc-def012345678";
  sbAuth = pkgs.runCommand "${cfg.slotPrefix}-sb-auth" { nativeBuildInputs = [ pkgs.efitools ]; } ''
    mkdir -p $out
    cert-to-efi-sig-list -g ${sbGuid} ${sbKeys}/PK.crt  PK.esl
    cert-to-efi-sig-list -g ${sbGuid} ${sbKeys}/KEK.crt KEK.esl
    cert-to-efi-sig-list -g ${sbGuid} ${sbKeys}/db.crt  db.esl
    ${faketime} sign-efi-sig-list -g ${sbGuid} -k ${sbKeys}/PK.key  -c ${sbKeys}/PK.crt  PK  PK.esl  $out/PK.auth
    ${faketime} sign-efi-sig-list -g ${sbGuid} -k ${sbKeys}/PK.key  -c ${sbKeys}/PK.crt  KEK KEK.esl $out/KEK.auth
    ${faketime} sign-efi-sig-list -g ${sbGuid} -k ${sbKeys}/KEK.key -c ${sbKeys}/KEK.crt db  db.esl  $out/db.auth
  '';
  # Kept in the ESP so a release signer has the directory to install its own
  # enrollment payloads into, and so an operator finds out why there are none.
  sbKeysReadme = pkgs.writeText "README.txt" ''
    This image was signed with per-build DEVELOPMENT Secure Boot keys.
    Their private keys are not secret, so no enrollment payload is provided
    for them. Enroll the payloads published with a signed release instead.
  '';
  # Files in the ESP that carry an Authenticode signature (both sd-boot copies).
  sdBootTargets = [ "/EFI/BOOT/BOOT${lib.toUpper efiArch}.EFI" "/EFI/systemd/systemd-boot${efiArch}.efi" ];
  # The slot-A UKI's filename in the ESP, e.g. `sentinel-a+3.efi`.
  ukiFile = "${config.boot.uki.name}+${toString config.boot.uki.tries}.efi";
in
{
  imports = [ "${modulesPath}/image/repart.nix" ];

  options.velstra.appliance = {
    productName = lib.mkOption {
      type = lib.types.str;
      default = "Velstra Sentinel";
      description = "Human name shown in the boot menu and os-release PRETTY_NAME/NAME.";
    };
    osId = lib.mkOption {
      type = lib.types.str;
      default = "velstra-sentinel";
      description = "Machine identity: os-release ID, system.image.id and the repart image name.";
    };
    slotPrefix = lib.mkOption {
      type = lib.types.str;
      default = "sentinel";
      description = ''
        Prefix for the A/B boot slot names: the UKIs are <prefix>-a / <prefix>-b
        and the loader defaults to <prefix>-a*. The product's installer and
        updater must agree on this string.
      '';
    };
    defaultHostname = lib.mkOption {
      type = lib.types.str;
      default = "sentinel";
      description = "os-release DEFAULT_HOSTNAME (what a box is called before it is configured).";
    };
    ansiColor = lib.mkOption {
      type = lib.types.str;
      default = "0;36";
      description = "os-release ANSI_COLOR.";
    };
    imageVersion = lib.mkOption {
      type = lib.types.str;
      default = "1";
      description = "system.image.version / os-release IMAGE_VERSION.";
    };
    stateDir = lib.mkOption {
      type = lib.types.path;
      default = "/var/lib/sentinel";
      description = "Mount point of the one writable, persistent partition (LABEL=data).";
    };
    unlockUnit = lib.mkOption {
      type = lib.types.str;
      default = "sentinel-unlock.service";
      description = ''
        The unit that opens the LUKS volume on an encrypted install (a no-op on
        a plaintext one). The stateDir mount Requires + is ordered After it.
        The consuming product must define this service.
      '';
    };
    stateDirServices = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ "sentinel-boot" ];
      description = ''
        Services (unit names without .service) that seed or read the editable
        state — ordered after the stateDir mount so their writes land on
        persistent storage, not the tmpfs root.
      '';
    };
    slotTypesEnvFile = lib.mkOption {
      type = lib.types.str;
      default = "sentinel/slot-types.env";
      description = "Path under /etc for the slot GPT-type reference file.";
    };
    espSize = lib.mkOption {
      type = lib.types.str;
      default = "128M";
      description = "ESP SizeMinBytes.";
    };
    storeSize = lib.mkOption {
      type = lib.types.str;
      default = "2560M";
      description = ''
        Store slot size (both slots — slot B is reserved at exactly this size).
        Must fit the product's closure; on overflow `systemd-repart` names the
        partition and the shortfall (`nix log` on the failing derivation — the
        build's own tail truncates the line away).
      '';
    };
    veritySize = lib.mkOption {
      type = lib.types.str;
      default = "192M";
      description = ''
        Verity hash-tree slot size (both slots). A fixed fraction of the store
        it covers — raise it together with storeSize, or the "doesn't fit"
        merely moves one partition along.
      '';
    };
    dataSize = lib.mkOption {
      type = lib.types.str;
      default = "128M";
      description = "Data partition floor in the built image (grown on install or first direct-image boot).";
    };
    secureBootCommonName = lib.mkOption {
      type = lib.types.str;
      default = "Velstra Sentinel Secure Boot";
      description = "CN prefix of the generated demo Secure Boot keys.";
    };
    secureBoot.developmentEnrollment = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Ship PK/KEK/db enrollment payloads for the per-build development keys
        under /loader/keys/<slotPrefix>. Off: those private keys are readable in
        the builder's store, so enrolling them trusts anyone with that store.
        Enable only for a lab that enrolls a key it generated itself.
      '';
    };
  };

  config = {
    assertions = [ {
      assertion = lib.versionAtLeast pkgs.systemd.version "260";
      message = "The appliance A/B boot-selection policy requires systemd-boot 260 or newer.";
    } ];
    # systemd-boot is baked into the ESP offline (it can't be `bootctl install`ed
    # in a repart build), so keep the imperative NixOS installers off. Don't touch
    # EFI NVRAM — the appliance is immutable.
    boot.loader.grub.enable = lib.mkForce false;
    boot.loader.systemd-boot.enable = lib.mkForce false;
    boot.loader.efi.canTouchEfiVariables = lib.mkForce false;
    # Image builds cannot detect the eventual hypervisor's disk transport.
    # Carry virtio drivers so cloud boot volumes are visible before mounting
    # the verified store and persistent data partition.
    boot.initrd.availableKernelModules = [
      "virtio_pci"
      "virtio_blk"
      "virtio_scsi"
      "virtio_net"
    ];

    # The slot-A UKI is `<prefix>-a+3.efi` (3 boot tries before it's deemed bad).
    # The name in the installed system's boot menu. systemd-boot shows a UKI's
    # PRETTY_NAME, which NixOS builds from these — left alone it reads "NixOS
    # 25.05", which says nothing about the appliance that was installed.
    #
    # A notch weaker than mkForce: the VM test framework pins some of these with
    # mkForce, and two definitions of equal strength are a conflict rather than an
    # override.
    system.nixos.distroName = lib.mkOverride 60 cfg.productName;
    system.nixos.distroId = lib.mkOverride 60 cfg.osId;

    # NixOS composes PRETTY_NAME as "<name> <release> (<codeName>)" and both of
    # the latter are read-only, so setting the name alone still leaves the boot
    # menu reading "<name> 25.05 (Warbler)". This is the appliance's own
    # identity file; IMAGE_ID and IMAGE_VERSION are kept because the A/B update
    # machinery reads them.
    environment.etc."os-release".text = lib.mkForce ''
      NAME="${cfg.productName}"
      ID=${cfg.osId}
      ID_LIKE=nixos
      PRETTY_NAME="${cfg.productName}"
      ANSI_COLOR="${cfg.ansiColor}"
      IMAGE_ID=${config.system.image.id}
      IMAGE_VERSION=${toString config.system.image.version}
      VERSION_ID=${toString config.system.image.version}
      DEFAULT_HOSTNAME=${cfg.defaultHostname}
    '';

    boot.uki.name = "${cfg.slotPrefix}-a";
    boot.uki.version = lib.mkForce null; # no `_<version>` infix; keep the name clean
    boot.uki.tries = 3;
    # Secure Boot: the systemd-boot binary is signed in the ESP `contents` below;
    # the roothash UKI is signed post-build (the verityStore rebuilds the UKI with
    # an internal ukify call we can't hand a signtool to, and ukify+systemd-sbsign
    # can't verify the inner kernel — so we sbsign the finished UKI in the ESP via
    # mtools in `system.build.finalImageSigned`).

    # Expose the Secure Boot keys so a test can build a firmware vars file with
    # them enrolled (and an operator can find them).
    system.build.applianceSbKeys = sbKeys;

    # The shipped, Secure-Boot-ready image: the verity image with its UKI signed
    # by the db key in place. Signing doesn't touch the embedded roothash/cmdline,
    # and boot-counting only renames the file, so the signature stays valid.
    system.build.finalImageSigned =
      pkgs.runCommand "${cfg.osId}-signed"
        {
          # A disk image carries its own store. Nix's reference scan still
          # finds store hashes in its bytes (the initrd's directory names
          # inside the UKI) and made the image "depend" on unpatched builds
          # it never uses: the installer ISO, which bundles this image,
          # shipped glibc 2.42-103 through them.
          __structuredAttrs = true;
          unsafeDiscardReferences.out = true;
          nativeBuildInputs = [
            pkgs.mtools
            pkgs.sbsigntool
            pkgs.util-linux
          ];
        }
        ''
          mkdir -p "$(dirname "$out/${config.image.filePath}")"
          img="$out/${config.image.filePath}"
          cp ${config.system.build.image}/${config.image.filePath} "$img"
          chmod +w "$img"
          # ESP is the first partition; mtools addresses it at its byte offset.
          start=$(sfdisk -d "$img" | grep 'name="esp"' | grep -oE 'start=[[:space:]]*[0-9]+' | grep -oE '[0-9]+')
          esp="$img@@$(( start * 512 ))"
          # Sign systemd-boot and the UKI here, not inside the repart build: the
          # unsigned image then does not depend on this builder's keys.
          for item in ${lib.escapeShellArgs sdBootTargets} "/EFI/Linux/${ukiFile}"; do
            mcopy -i "$esp" "::$item" pe.efi
            ${faketime} sbsign --key ${sbKeys}/db.key --cert ${sbKeys}/db.crt --output pe.signed.efi pe.efi
            sbverify --cert ${sbKeys}/db.crt pe.signed.efi
            mcopy -o -i "$esp" pe.signed.efi "::$item"
            rm pe.efi pe.signed.efi
          done
          # Store files have mtime 1 (1970), which FAT cannot hold and mtools
          # wrapped to 2098 (IMG-11). Give every ESP file the signing time.
          mkdir esp
          mcopy -s -n -i "$esp" "::/*" esp/
          find esp -exec touch -h -d '${signingTime}Z' {} +
          (cd esp && find . -type f | sort) | while read -r file; do
            mcopy -m -o -i "$esp" "esp/$file" "::''${file#.}"
          done
        '';
    system.build.unsignedImage = config.system.build.image;

    # NixOS 26.05 already installs boot-complete.target and bless-boot when
    # systemd has bootloader support. Add only the optional health gate;
    # duplicating the built-in units breaks system-units construction.
    systemd.additionalUpstreamSystemUnits = [
      "systemd-boot-check-no-failures.service"
    ];

    system.image.id = cfg.osId;
    system.image.version = cfg.imageVersion;

    fileSystems = {
      # Volatile root.
      "/" = lib.mkForce {
        fsType = "tmpfs";
        options = [ "mode=0755" ];
      };
      # The real /nix/store lives on the dm-verity-protected /usr partition;
      # bind it into place. (The pinned verityStore module leaves this to the
      # consumer — without it the initrd's find-nixos-closure can't see the store
      # on the tmpfs root and drops to emergency mode.)
      "/nix/store" = {
        device = "/usr/nix/store";
        fsType = "none";
        options = [ "bind" ];
        neededForBoot = true;
      };
      # The one writable, persistent partition: the editable appliance state.
      # Addressed by ext4 LABEL=data so the same mount works for the image, a
      # single-disk install, and an installer-built mdadm RAID array.
      ${cfg.stateDir} = {
        device = "/dev/disk/by-label/data";
        fsType = "ext4";
        options = [
          "rw"
          "nofail"
          # Direct RAW/QCOW2 imports skip the installer. Grow the verified
          # existing partition and then its ext4, both BEFORE mounting and
          # without formatting it. Installer-managed LUKS/RAID members are not
          # resized. No x-systemd.growfs: an online resize raced the first
          # writers on the freshly mounted filesystem (PROV-02).
          "x-systemd.requires=${cfg.slotPrefix}-state-grow.service"
          # On an ENCRYPTED install the LABEL=data ext4 lives inside a LUKS volume,
          # so it does not exist until the unlock unit has opened it.
          # `x-systemd.requires=` makes this mount Require + After that service. On a
          # plaintext install the service is a harmless no-op (exit 0) and the mount
          # proceeds as before, so the same option is correct for both.
          "x-systemd.requires=${cfg.unlockUnit}"
        ];
      };
    };

    # The ESP (mounted by systemd-gpt-auto-generator) is FAT, which keeps a
    # per-file access date. With the generator's default `relatime` the first
    # read of a file on any day rewrites its directory entry, so a read-only
    # operation such as `bootctl list` (every update check and refusal runs
    # it) wrote the boot partition, where FAT has no journal to survive a
    # power cut mid-write. Nothing reads those dates. Same options as the
    # generator's, with `noatime` instead of `relatime`.
    systemd.units."boot.mount" = {
      overrideStrategy = "asDropin";
      text = ''
        [Mount]
        Options=fmask=0177,dmask=0077,noexec,nosuid,nodev,nosymfollow,noatime
      '';
    };

    # A host-only native mount unit: an fstab x-systemd.requires= service
    # dependency is also parsed by initrd-fs, where this host service does not
    # exist. Do not pull host state preparation into the verity initrd.
    systemd.mounts = [ {
      what = "${cfg.stateDir}/log";
      where = "/var/log";
      type = "none";
      options = "bind";
      wantedBy = [ "local-fs.target" ];
      before = [ "local-fs.target" ];
      after = [ "${cfg.slotPrefix}-journal-prepare.service" ];
      requires = [ "${cfg.slotPrefix}-journal-prepare.service" ];
      unitConfig = {
        DefaultDependencies = false;
        RequiresMountsFor = cfg.stateDir;
      };
    } ];

    services.journald.settings.Journal = {
      Storage = "persistent";
      SystemMaxUse = "128M";
      SystemKeepFree = "256M";
      RuntimeMaxUse = "32M";
      MaxRetentionSec = "14day";
    };

    # A volatile root starts without the traditional /var/run compatibility
    # link. NSS and DHCP clients still use that path; systemd's managed runtime
    # directories live under /run. Create only an absent link, never replace an
    # existing customer directory. This also applies to product-neutral images
    # that do not import Sentinel's account/network reconciliation.
    systemd.tmpfiles.rules = [ "L /var/run - - - - ../run" ];
    # Account activation can start NSS before the regular tmpfiles pass. Make
    # the same compatibility link available before those early lookups too.
    system.activationScripts.appliance-var-run = {
      deps = [ "specialfs" ];
      text = ''
        if ! test -e /var/run && ! test -L /var/run; then
          ${pkgs.coreutils}/bin/mkdir -p /var
          ${pkgs.coreutils}/bin/ln -s ../run /var/run
        fi
      '';
    };
    system.activationScripts.users.deps = [ "appliance-var-run" ];

    # mdadm RAID support, so a RAID install assembles its data array at boot.
    boot.swraid.enable = true;
    # mdmon requires an event sink. Keep array failures visible in the journal
    # even on appliances without a local mail transport.
    boot.swraid.mdadmConf = "PROGRAM ${pkgs.util-linux}/bin/logger\n";

    # The updater mounts the ESP (vfat) to install the new slot's UKI.
    boot.supportedFilesystems.vfat = true;

    # The product's state-seeding services read + write the editable state —
    # order them after the data partition is mounted so the seed lands on
    # persistent storage, not tmpfs.
    systemd.services = lib.genAttrs cfg.stateDirServices (_: {
      unitConfig.RequiresMountsFor = [ cfg.stateDir ];
    }) // {
      # NixOS 26.11 points bootctl's random-seed step at efiSysMountPoint
      # instead of letting it find the ESP. The ESP is mounted there by
      # gpt-auto on a single disk, but not on an installed RAID1 (two ESPs,
      # kept in step by the installer), where the step then failed every boot.
      systemd-boot-random-seed.unitConfig.ConditionPathIsMountPoint =
        config.boot.loader.efi.efiSysMountPoint;
      # Tmpfiles runs too late to prepare the source of a local-fs bind mount.
      "${cfg.slotPrefix}-journal-prepare" = {
        unitConfig = {
          DefaultDependencies = false;
          RequiresMountsFor = cfg.stateDir;
        };
        before = [ "var-log.mount" ];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = "${pkgs.coreutils}/bin/install -d -m 0755 ${cfg.stateDir}/log";
        };
      };
      "${cfg.slotPrefix}-state-grow" = {
        description = "Grow only the verified appliance data partition";
        wantedBy = [ "local-fs.target" ];
        after = [ "local-fs-pre.target" ];
        before = [
          "local-fs.target"
          "${utils.escapeSystemdPath cfg.stateDir}.mount"
          # The mount's own check must not read the filesystem while the
          # partition under it is being resized and the filesystem grown.
          "systemd-fsck@${utils.escapeSystemdPath "/dev/disk/by-label/data"}.service"
          cfg.unlockUnit
        ];
        unitConfig = {
          DefaultDependencies = false;
          RequiresMountsFor = [ "/usr" ];
        };
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          # Covers the offline e2fsck + resize2fs of a large first-boot disk.
          TimeoutStartSec = "300s";
          UMask = "0077";
          NoNewPrivileges = true;
          ProtectHome = true;
          ProtectSystem = "strict";
          ReadWritePaths = [ "/run" ];
          # Do not isolate /dev: the helper checks the real mapper/sysfs
          # ancestry and must see the actual block device, not a private /dev.
          ExecStart = "${pkgs.python3}/bin/python3 -I ${./grow-state.py} --apply"
            + " --sfdisk ${pkgs.util-linux}/bin/sfdisk"
            + " --blkid ${pkgs.util-linux}/bin/blkid"
            + " --repart ${pkgs.systemd}/bin/systemd-repart"
            + " --udevadm ${pkgs.systemd}/bin/udevadm"
            + " --e2fsck ${pkgs.e2fsprogs}/bin/e2fsck"
            + " --resize2fs ${pkgs.e2fsprogs}/bin/resize2fs";
        };
      };
    };

    # Read-only /usr: skip the /usr/bin/env activation step (nixpkgs' verity
    # appliance pattern).
    system.activationScripts.usrbinenv = lib.mkForce "";

    image.repart = {
      # NixOS 26.11: the repart module only builds an image when enabled.
      enable = true;
      name = cfg.osId;
      # OVMF/UEFI needs a 512-byte sector size, not systemd-repart's default 4096.
      sectorSize = 512;
      # Label the ext4 data partition `data` (mounted by fs-label everywhere).
      mkfsOptions.ext4 = [
        "-L"
        "data"
      ];
      # Repart otherwise inherits the 512-byte disk sector size for EROFS.
      # Older libblkid versions misvalidate checksums for sub-1KiB EROFS
      # blocks, leaving a valid verity mapper stuck at SYSTEMD_READY=0.
      # 4KiB filesystem blocks retain verity/CRC checks and work on 512-byte ESP disks.
      mkfsOptions.erofs = [ "-b" "4096" ];
      verityStore.enable = true;
      # ukiPath defaults to /EFI/Linux/${ukiFile} — the BLS Type 2 location
      # systemd-boot auto-discovers.
      partitions = {
        ${partitionIds.esp} = {
          repartConfig = {
            Type = "esp";
            Format = "vfat";
            SizeMinBytes = cfg.espSize;
          };
          # Bake the UNSIGNED systemd-boot + its config into the ESP (the
          # verityStore module injects the slot-A UKI on top via
          # finalPartitions); finalImageSigned signs both afterwards.
          contents = {
            "/EFI/BOOT/BOOT${lib.toUpper efiArch}.EFI".source = sdBoot;
            "/EFI/systemd/systemd-boot${efiArch}.efi".source = sdBoot;
            "/loader/loader.conf".source = loaderConf;
            "/loader/keys/${cfg.slotPrefix}/README.txt".source = sbKeysReadme;
          } // lib.optionalAttrs cfg.secureBoot.developmentEnrollment {
            "/loader/keys/${cfg.slotPrefix}/PK.auth".source = "${sbAuth}/PK.auth";
            "/loader/keys/${cfg.slotPrefix}/KEK.auth".source = "${sbAuth}/KEK.auth";
            "/loader/keys/${cfg.slotPrefix}/db.auth".source = "${sbAuth}/db.auth";
          };
        };
        # Slot A (verity), sized to fit the closure + its hash tree. The module
        # marks these `Minimize`; auto image-sizing then leaves them at 4K, so set
        # explicit floors (see the storeSize/veritySize option descriptions for
        # what happens when the closure outgrows them).
        ${partitionIds.store}.repartConfig.SizeMinBytes = cfg.storeSize;
        ${partitionIds.store-verity}.repartConfig.SizeMinBytes = cfg.veritySize;
        # Slot B: reserved space, typed generic so the build's roothash extraction
        # only matches slot A. The updater fills these and re-types them to
        # the verity GUIDs above.
        "30-store-verity-b".repartConfig = {
          Type = "linux-generic";
          Label = "store-verity-b";
          SizeMinBytes = cfg.veritySize;
          SizeMaxBytes = cfg.veritySize;
        };
        "40-store-b".repartConfig = {
          Type = "linux-generic";
          Label = "store-b";
          SizeMinBytes = cfg.storeSize;
          SizeMaxBytes = cfg.storeSize;
        };
        # Persistent state partition (after both slots).
        "50-data".repartConfig = {
          Type = "linux-generic";
          Format = "ext4";
          Label = "data";
          SizeMinBytes = cfg.dataSize;
        };
      };
    };

    # Expose the verity GPT type GUIDs to the running system (a reference for
    # the updater that re-types slot B — the Sentinel updater carries them as
    # consts and does not read this file, but an operator debugging a half-
    # written slot B will want them on the box).
    environment.etc.${cfg.slotTypesEnvFile}.text = ''
      SENTINEL_USR_TYPE=${usrType}
      SENTINEL_USR_VERITY_TYPE=${usrVerityType}
    '';
  };
}
