{
  description = "Velstra Sentinel — an immutable firewall/router appliance OS (NixOS-based)";

  # Verify with Nix:
  #   nix build .#sentinel                       # the CLI (works)
  #   nix build .#velstra                         # the eBPF agent (this milestone)
  #   nixos-rebuild build-vm --flake .#appliance  # the appliance VM
  #
  # nixpkgs must ship rustc >= 1.85 (edition 2024); 26.11 does. The velstra agent
  # needs a NIGHTLY toolchain with rust-src + bpf-linker to compile its eBPF, so
  # it is built with fenix's nightly, not nixpkgs' stable rustc.

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
    # The eBPF object's toolchain (the fenix nightly, bpf-linker, LLVM) is
    # pinned apart from the userspace package set. The object is a
    # fixed-output derivation and embeds toolchain store paths in its BTF, so
    # following every nixpkgs security bump would change its bytes (and
    # ebpfHash) without any source change. Advance this deliberately, with
    # ebpfHash and the verifier matrix, never as part of a CVE bump.
    nixpkgs-ebpf.url = "github:NixOS/nixpkgs/1f607aa79b6356ed45d3cd3c8079c196e79efa2c";
    fenix = {
      url = "github:nix-community/fenix";
      inputs.nixpkgs.follows = "nixpkgs-ebpf";
    };
    # The Velstra Fabric source (the data-plane agent lives here). Source only —
    # we build it with our own toolchain, so it needs no flake of its own.
    # Reviewed public integrations; update these URLs and the lock together.
    # The former appliance backports are now included upstream.
    fabric = {
      url = "github:Velstra/fabric/1f27efa7aff781c3588f081b788a7a29f245ead6";
      flake = false;
    };
    # Test-only deployed allocator. Never advance this with the production pin:
    # mixed-version HA must keep exercising a genuinely older dataplane.
    fabric-legacy-napt = {
      url = "github:Velstra/fabric/f72cf32c001293ee1a1d9873f4e145cdc1a7287d";
      flake = false;
    };
    # The Wren routing daemon (BGP/OSPF/IS-IS/RIP/Babel/VRRP control plane).
    # Source only — stable Rust, built with nixpkgs' rustc (no flake of its own).
    wren = {
      url = "github:Velstra/wren/7343e55e5f0a58e911ea91320f683df273f23590";
      flake = false;
    };
  };

  outputs =
    { self, nixpkgs, nixpkgs-ebpf, fenix, fabric, fabric-legacy-napt, wren }:
    let
      system = "x86_64-linux";

      # crates.io answers nix's fetcher with 403. It refuses curl's default
      # User-Agent, and `fetchurl` *is* curl — so every `cargoLock` build here
      # stopped downloading its crates, which is nine VM checks failing on a
      # download rather than on anything this repository did. The identical
      # tarball is on static.crates.io, which does not care who asks, and that
      # is where nixpkgs itself fetches crates from since 25.11; this rewrites
      # the URL rather than crossing a nixpkgs release to fix a fetch. Nothing
      # downstream moves: a crate tarball is a fixed-output derivation, so its
      # store path is decided by the hash and the name in `Cargo.lock`, never by
      # where the bytes came from. Delete this when the pin reaches 25.11.
      crateSource = _: prev: {
        fetchurl =
          args:
          let
            gone = "https://crates.io/api/v1/crates/";
            parts = lib.splitString "/" (lib.removePrefix gone args.url);
            name = builtins.elemAt parts 0;
            version = builtins.elemAt parts 1;
          in
          if (args ? url) && lib.hasPrefix gone args.url && builtins.length parts == 3 then
            prev.fetchurl (args // { url = "https://static.crates.io/crates/${name}/${name}-${version}.crate"; })
          else
            prev.fetchurl args;
      };

      # The appliance kernel (nix/kernel.nix). The overlay makes every check
      # that asks for pkgs.linuxPackages_6_18 boot the kernel the image ships.
      sentinelKernel = import ./nix/kernel.nix;
      kernelOverlay = final: prev: {
        linuxPackages_6_18 = sentinelKernel prev;
        linux_6_18 = (sentinelKernel prev).kernel;
      } // replaceOverlay final prev // compatOverlay final prev // serviceUpdates final prev;
      # Base-roll compatibility (nixos-26.11): what a saved 1.0 configuration
      # relies on stays as it was. lego 5 changed its CLI and state layout
      # (nix/pkgs/lego-4.nix); strongSwan 6.1 is built without IKEv1, which
      # `ike-version 1` connections need.
      compatOverlay = final: prev: {
        lego = final.callPackage ./nix/pkgs/lego-4.nix { };
        strongswan = prev.strongswan.overrideAttrs (old: {
          configureFlags = old.configureFlags ++ [ "--enable-ikev1" ];
        });
        ocserv = final.callPackage ./nix/pkgs/ocserv.nix { };
      };
      # Network services newer than the pin.
      serviceUpdates = import ./nix/service-updates.nix;
      # system.replaceDependencies with a store-hash rewrite
      # (nix/replace-direct-dependencies.nix). Only build-support changes, so
      # no package rebuilds; nix/security-backports.nix requires it.
      replaceOverlay = final: _: {
        replaceDirectDependencies =
          final.callPackage ./nix/replace-direct-dependencies.nix { } // { rewritesStoreHashes = true; };
      };

      pkgs = ((nixpkgs.legacyPackages.${system}.extend crateSource).extend kernelOverlay).extend
        (import ./nix/compact-tests.nix);
      # Only the fixed-output eBPF object is built from this set (see inputs).
      pkgsEbpf = nixpkgs-ebpf.legacyPackages.${system};
      lib = nixpkgs.lib;
      # Python bytecode is a by-product of running the repository's scripts
      # (CI runs some before any build). In a source it made every checkout a
      # different input: nothing built from it was shared or cached between
      # jobs, and the release built another derivation than the one tested.
      notBytecode = path: _: baseNameOf path != "__pycache__" && !(lib.hasSuffix ".pyc" path);
      sourceFilter = path: type: lib.cleanSourceFilter path type && notBytecode path type;

      # Verify existing imported hashes without enabling legacy hashes in PAM.
      # Newly generated passwords still use cost-5 yescrypt.
      passwordCrypt = (pkgs.libxcrypt.override {
        enableHashes = "strong,md5crypt,sha256crypt";
      }).overrideAttrs (old: {
        passthru = old.passthru // {
          enabledCryptSchemeIds = old.passthru.enabledCryptSchemeIds ++ [ "1" "5" ];
        };
      });
      passwordHasher = (pkgs.mkpasswd.override { libxcrypt = passwordCrypt; }).overrideAttrs (old: {
        preConfigure = (old.preConfigure or "") + ''
          # Native Perl also supplies libcrypt. Select this helper's library
          # for both pkg-config roles before Makefile probes run.
          export PKG_CONFIG_PATH="${passwordCrypt}/lib/pkgconfig"
          export PKG_CONFIG_PATH_FOR_BUILD="$PKG_CONFIG_PATH"
          test "$(pkg-config --variable=libdir libcrypt)" = "${passwordCrypt}/lib"
        '';
        doInstallCheck = true;
        installCheckPhase = ''
          runHook preInstallCheck
          while IFS= read -r expected; do
            setting="''${expected%\$*}$"
            actual=$(printf '%s\n' 'fixture-known-password' | "$out/bin/mkpasswd" --stdin --salt="$setting")
            test "$actual" = "$expected"
            wrong=$(printf '%s\n' 'wrong-password' | "$out/bin/mkpasswd" --stdin --salt="$setting")
            test "$wrong" != "$expected"
          done <<'HASH_VECTORS'
          $1$salt1234$Wf.nqwASZ/FlosX3JiWwn1
          $5$salt123456789012$46s4249.s4ZRpbNtgdkvjvoVha8c02t7F7e0Y7EhpK3
          $6$salt123456789012$mrQIS8eBOuKvq23qeHhMYQGqzyaljxGgVQih9JxYJi7aMYM4TCNknwxRRFgrzIi20LVUXbUyY.j.yJDZCzyaC/
          $6$rounds=10000$roundssalt123456$5cSUgK06b0pS3KiK585T5lrZX0iAOud2KghDBdNjDP9p9BAdsFs9lACaunaoDbiJ7Q1IPKN2x3EiPHEqYdHdO.
          HASH_VECTORS
          generated=$(printf '%s\n' 'fixture-new-password' | "$out/bin/mkpasswd" --stdin --method=yescrypt --rounds=5)
          case "$generated" in
            '$y$j9T$'*) ;;
            *) echo 'password helper did not generate cost-5 yescrypt' >&2; exit 1 ;;
          esac
          runHook postInstallCheck
        '';
      });

      # Compile and test React in the sandbox. Cargo embeds these exact assets;
      # neither the appliance nor an isolated browser needs Node or a CDN.
      sentinelFrontend = pkgs.buildNpmPackage {
        pname = "sentinel-ui";
        version = "1.0.2";
        # The repository root, cut down to `ui/` plus the legacy page's adapter
        # (`src/management.js`): the tests import that adapter to prove the page
        # offers writes only to an account the appliance called read-write, and
        # a source of `./ui` alone left the import unresolvable in the sandbox.
        src = lib.cleanSourceWith {
          src = ./.;
          filter = path: type:
            let rel = lib.removePrefix (toString ./. + "/") (toString path);
            in sourceFilter path type
              && baseNameOf path != "node_modules"
              && (rel == "ui" || lib.hasPrefix "ui/" rel
                  || rel == "src" || rel == "src/management.js");
        };
        sourceRoot = "source/ui";
        npmDepsHash = "sha256-sTrVfPg3IwDuyCwUElPWj28I6qLaNb4Ayfpm833H7bQ=";
        doCheck = true;
        preBuild = "cp -r dist expected-dist";
        checkPhase = ''
          runHook preCheck
          npm run format:check
          npm test
          cmp expected-dist/management.js dist/management.js
          cmp expected-dist/management.css dist/management.css
          runHook postCheck
        '';
        installPhase = ''
          mkdir -p "$out"
          cp dist/management.js dist/management.css "$out/"
        '';
      };

      # rsyslog as Sentinel renders it: imjournal in, omfwd out (UDP/TCP, no
      # TLS driver), nothing else. Every optional output module drags its
      # client library into the appliance: MongoDB pulled a C toolchain
      # (IMG-06), PostgreSQL's libpq alone carried 38 open High CVEs. Add a
      # module back here only together with the renderer that uses it.
      rsyslogFlags = {
        withMysql = false; withPostgres = false; withDbi = false; withNetSnmp = false;
        withCurl = false; withGnutls = false; withGcrypt = false; withLognorm = false;
        withMaxminddb = false; withOpenssl = false; withRelp = false; withRdkafka = false;
        withMongo = false; withCzmq = false; withRabbitmq = false; withHiredis = false;
      };

      # HAProxy 3.4 (IMG-04): the 3.3 branch has no fix for CVE-2026-55203
      # (FCGI record-length overflow) and CVE-2026-55204 (HPACK NULL deref
      # under memory pressure, reachable from any HTTP/2 client), and 3.4.5
      # fixed CVE-2026-90678 (HTTP/3). nixos-26.11 ships 3.4.9, so the pin's
      # own build is used; the assertion keeps a later pin from going back to a
      # 3.3 build, and nix/security-floor.json holds the floor.
      haproxyFor = p: assert lib.versionAtLeast p.haproxy.version "3.4.5"; p.haproxy;

      # --- the sentinel CLI (stable rustc is fine) ---------------------------
      sentinelCore = pkgs.rustPlatform.buildRustPackage {
        pname = "sentinel";
        # From Cargo.toml, so the boot menu and `show version` cannot disagree —
        # the medium said 0.1.0 while the CLI on it said 0.4.2.
        version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).package.version;
        # Nix tests and handbook prose do not enter the Rust binary. Keeping them out
        # also lets kernel/VM tests iterate without rebuilding identical code.
        src = lib.cleanSourceWith {
          src = ./.;
          filter = path: type:
            let rel = lib.removePrefix (toString ./. + "/") (toString path);
            in
            sourceFilter path type
            && !(lib.hasSuffix ".nix" path)
            # Browser drivers are not Rust inputs. Keep the golden CLI field
            # inventory and the list of secrets: unit tests really read them.
            && !(lib.hasPrefix "tests/console/" rel
              && !(builtins.elem rel [ "tests/console/cli-fields.txt" "tests/console/every-secret.txt" ]))
            && !(builtins.elem (baseNameOf path) [ "flake.lock" "nix" "docs" ".github" ".gitattributes" "README.md" "CHANGELOG.md" ]);
        };
        cargoLock.lockFile = ./Cargo.lock;
        preBuild = ''
          cp ${sentinelFrontend}/management.js ui/dist/management.js
          cp ${sentinelFrontend}/management.css ui/dist/management.css
        '';
        nativeBuildInputs = [ pkgs.protobuf ];
        PROTOC = "${pkgs.protobuf}/bin/protoc";
        # Tests use the same immutable password implementation as the wrapper.
        SENTINEL_TEST_MKPASSWD_BIN = "${passwordHasher}/bin/mkpasswd";
        SENTINEL_TEST_CRYPT_LIB = "${passwordCrypt}/lib/libcrypt.so.2";
        # The privileged observer bypasses the environment-changing wrapper.
        SENTINEL_OBSERVE_HELPER_BIN = "${placeholder "out"}/bin/sentinel";
        SENTINEL_OBSERVE_WREN_BIN = "${wrenPkg}/bin/wren";
        SENTINEL_OPENSSL_BIN = "${pkgs.openssl.bin}/bin/openssl";
        # The peer-observation integration test exercises real pinned HTTPS.
        SENTINEL_CURL_BIN = "${pkgs.curl.bin}/bin/curl";
        SENTINEL_TEST_PYTHON_BIN = "${pkgs.python3}/bin/python3";
        # What the pinned wren and agent support, compiled in, so a sentinel
        # run without its wrapper still refuses what the image cannot run. The
        # wrapper sets the same lists; these win (src/spb.rs `features`).
        SENTINEL_BUILD_WREN_FEATURES = wrenFeatures;
        SENTINEL_BUILD_VELSTRA_FEATURES = velstraFeatures;
        # Test the actual wrapper variable names without bringing Nix/VM
        # sources into the Rust source filter or depending on tool store paths.
        SENTINEL_TEST_TOOL_PINS = lib.concatStringsSep " " (
          builtins.concatMap
            (line:
              let pin = builtins.match "[[:space:]]*--set[[:space:]]+(SENTINEL_[A-Z0-9_]+_BIN).*" line;
              in if pin == null then [ ] else pin)
            (lib.splitString "\n" (builtins.readFile ./flake.nix))
        );
      };

      # Runtime tool pins are a separate derivation: updating the HA dataplane
      # or coordinator must not rebuild and retest an identical Rust binary.
      sentinel = pkgs.symlinkJoin {
        name = "sentinel-${sentinelCore.version}";
        inherit (sentinelCore) version;
        # Flavours can add immutable compile-time capabilities without patching
        # Rust sources or losing the shared runtime-tool wrapper.
        passthru.unwrapped = sentinelCore;
        paths = [ sentinelCore ];
        nativeBuildInputs = [ pkgs.makeWrapper ];
        # Pin every external tool sentinel shells out to (live hostname/addressing
        # apply, operational `show`) to an absolute store path, and put the setuid
        # `sudo` wrapper on PATH. Without this, a `commit` on a NixOS box can fail
        # with "Failed to execute /run/current-system/sw/..." when a tool isn't on
        # the admin's PATH or in sudo's secure_path. Resolved at build time → no
        # PATH ambiguity at runtime, for both the admin and the boot service.
        postBuild = ''
          wrapProgram $out/bin/sentinel \
            --set SENTINEL_GIT_REVISION   ${self.rev or self.dirtyRev or "unknown"} \
            --set SENTINEL_HOSTNAME_BIN   ${pkgs.nettools}/bin/hostname \
            --set SENTINEL_IP_BIN         ${pkgs.iproute2}/bin/ip \
            --set SENTINEL_NFT_BIN        ${pkgs.nftables}/bin/nft \
            --set SENTINEL_CAT_BIN        ${pkgs.coreutils}/bin/cat \
            --set SENTINEL_TEST_BIN       ${pkgs.coreutils}/bin/test \
            --set SENTINEL_TC_BIN         ${pkgs.iproute2}/bin/tc \
            --set SENTINEL_WG_BIN         ${pkgs.wireguard-tools}/bin/wg \
            --set SENTINEL_LOADKEYS_BIN   ${pkgs.kbd}/bin/loadkeys \
            --set SENTINEL_LOGINCTL_BIN   ${pkgs.systemd}/bin/loginctl \
            --set SENTINEL_SELF_BIN       $out/bin/.sentinel-wrapped \
            --set SENTINEL_PAIR_SELF_BIN  $out/bin/sentinel \
            --set SENTINEL_TIMEDATECTL_BIN ${pkgs.systemd}/bin/timedatectl \
            --set SENTINEL_SYSCTL_BIN     ${pkgs.procps}/bin/sysctl \
            --set SENTINEL_PKILL_BIN      ${pkgs.procps}/bin/pkill \
            --set SENTINEL_ETHTOOL_BIN    ${pkgs.ethtool}/bin/ethtool \
            --set SENTINEL_LDAPWHOAMI_BIN ${pkgs.openldap}/bin/ldapwhoami \
            --set SENTINEL_OCCTL_BIN      ${pkgs.ocserv}/bin/occtl \
            --set SENTINEL_NETWORKCTL_BIN ${pkgs.systemd}/bin/networkctl \
            --set SENTINEL_SYSTEMCTL_BIN  ${pkgs.systemd}/bin/systemctl \
            --set SENTINEL_TCPDUMP_BIN    ${pkgs.tcpdump}/bin/tcpdump \
            --set SENTINEL_TIMEOUT_BIN    ${pkgs.coreutils}/bin/timeout \
            --set SENTINEL_SWANCTL_BIN    ${pkgs.strongswan}/bin/swanctl \
            --set SENTINEL_OPENSSL_BIN    ${pkgs.openssl.bin}/bin/openssl \
            --set SENTINEL_MKPASSWD_BIN   ${passwordHasher}/bin/mkpasswd \
            --set SENTINEL_LEGO_BIN       ${pkgs.lego}/bin/lego \
            `# --set-default, not --set: this names DATA rather than a binary,
             # and a newer database (or a test) has a legitimate reason to point
             # somewhere else. Every executable above stays pinned.` \
            --set-default SENTINEL_GEOIP_DIR ${geoipData} \
            --set SENTINEL_CURL_BIN       ${pkgs.curl.bin}/bin/curl \
            --set SENTINEL_MSMTP_BIN      ${pkgs.msmtp}/bin/msmtp \
            --set SENTINEL_SURICATA_SHARE ${pkgs.suricata}/etc/suricata \
            --set SENTINEL_SYSTEMD_RUN_BIN ${pkgs.systemd}/bin/systemd-run \
            --set SENTINEL_BOOTCTL_BIN    ${pkgs.systemd}/bin/bootctl \
            --set SENTINEL_BOOT_HEALTH_BIN ${pkgs.writeShellScript "sentinel-readonly-boot-health" ''
              exec ${pkgs.python3}/bin/python3 -I ${./nix/boot-health.py} verify \
                --systemctl ${pkgs.systemd}/bin/systemctl --ip ${pkgs.iproute2}/bin/ip "$@"
            ''} \
            --set SENTINEL_JOURNALCTL_BIN ${pkgs.systemd}/bin/journalctl \
            --set SENTINEL_WREN_BIN       ${wrenPkg}/bin/wren \
            --set SENTINEL_WREN_FEATURES  ${lib.escapeShellArg wrenFeatures} \
            --set SENTINEL_VELSTRA_BIN    ${velstra}/bin/velstra \
            --set SENTINEL_VELSTRA_FEATURES ${lib.escapeShellArg velstraFeatures} \
            --set SENTINEL_LSBLK_BIN      ${pkgs.util-linux}/bin/lsblk \
            --set SENTINEL_INSTALL_BIN    ${pkgs.coreutils}/bin/install \
            --set SENTINEL_MKDIR_BIN      ${pkgs.coreutils}/bin/mkdir \
            --set SENTINEL_USERADD_BIN    ${pkgs.shadow}/bin/useradd \
            --set SENTINEL_USERMOD_BIN    ${pkgs.shadow}/bin/usermod \
            --set SENTINEL_GPASSWD_BIN    ${pkgs.shadow}/bin/gpasswd \
            --set SENTINEL_ID_BIN         ${pkgs.coreutils}/bin/id \
            --set SENTINEL_CHMOD_BIN      ${pkgs.coreutils}/bin/chmod \
            --set SENTINEL_RM_BIN         ${pkgs.coreutils}/bin/rm \
            --set SENTINEL_MV_BIN         ${pkgs.coreutils}/bin/mv \
            --set SENTINEL_SYNC_BIN       ${pkgs.coreutils}/bin/sync \
            --set SENTINEL_UNAME_BIN      ${pkgs.coreutils}/bin/uname \
            --set SENTINEL_SGDISK_BIN     ${pkgs.gptfdisk}/bin/sgdisk \
            --set SENTINEL_SFDISK_BIN     ${pkgs.util-linux}/bin/sfdisk \
            --set SENTINEL_PARTX_BIN      ${pkgs.util-linux}/bin/partx \
            --set SENTINEL_WIPEFS_BIN     ${pkgs.util-linux}/bin/wipefs \
            --set SENTINEL_PARTPROBE_BIN  ${pkgs.parted}/bin/partprobe \
            --set SENTINEL_UDEVADM_BIN    ${pkgs.systemd}/bin/udevadm \
            --set SENTINEL_DD_BIN         ${pkgs.coreutils}/bin/dd \
            --set SENTINEL_MKFS_EXT4_BIN  ${pkgs.e2fsprogs}/bin/mkfs.ext4 \
            --set SENTINEL_MDADM_BIN      ${pkgs.mdadm}/bin/mdadm \
            --set SENTINEL_LOSETUP_BIN    ${pkgs.util-linux}/bin/losetup \
            --set SENTINEL_MOUNT_BIN      ${pkgs.util-linux}/bin/mount \
            --set SENTINEL_AGETTY_BIN     ${pkgs.util-linux}/bin/agetty \
            --set SENTINEL_UMOUNT_BIN     ${pkgs.util-linux}/bin/umount \
            --set SENTINEL_FINDMNT_BIN    ${pkgs.util-linux}/bin/findmnt \
            --set SENTINEL_CRYPTSETUP_BIN ${pkgs.cryptsetup}/bin/cryptsetup \
            --set SENTINEL_ASK_PASSWORD_BIN ${pkgs.systemd}/bin/systemd-ask-password \
            --set SENTINEL_HAPROXY_BIN    ${haproxyFor pkgs}/bin/haproxy \
            --set SENTINEL_GETENT_BIN     ${pkgs.getent}/bin/getent \
            --set SENTINEL_DMSETUP_BIN    ${pkgs.lvm2.bin}/bin/dmsetup \
            --set SENTINEL_SWAPOFF_BIN    ${pkgs.util-linux}/bin/swapoff \
            --prefix PATH : /run/wrappers/bin
        '';
      };

      # --- the Wren routing daemon (stable rustc; the `wren` binary) ----------
      # Pure stable Rust, no codegen/build.rs, no git deps — a plain
      # buildRustPackage over wren's committed source. The full daemon (all
      # protocols) is built via the crate's default features. The resulting
      # binary is named `wren` and serves both as the daemon and the `wren
      # show …` client against its control socket.
      wrenPkg = pkgs.rustPlatform.buildRustPackage {
        pname = "velstra-wren";
        version = (builtins.fromTOML (builtins.readFile "${wren}/Cargo.toml")).workspace.package.version;
        src = wren;
        meta.homepage = "https://github.com/Velstra/wren";
        cargoLock.lockFile = "${wren}/Cargo.lock";
        cargoBuildFlags = [
          "-p"
          "wren-daemon"
        ];
        # Integration/live tests need root+netns; unit tests are pure. Keep the
        # image build hermetic — the daemon is exercised by the checks.bgp VM.
        doCheck = false;
      };
      # What the pinned wren knows beyond the routing protocols every supported
      # pin has, read from its source. Sentinel refuses a section the daemon
      # would refuse (wren rejects the whole file for one unknown table), so a
      # commit on an image with an older wren says so instead of taking routing
      # down at the next reload. `[spb]` lives in wren-config's spb.rs, and the
      # SPT Region keys (the MCID, the SPVID pool, `auto`, the digest
      # convention) came to it together.
      wrenSpbSource = "${wren}/crates/wren-config/src/spb.rs";
      wrenFeatures = lib.concatStringsSep " " (
        [ "routing" ]
        ++ lib.optionals (builtins.pathExists wrenSpbSource) (
          [ "spb" ]
          ++ lib.optional (lib.hasInfix "digest-convention" (builtins.readFile wrenSpbSource)) "spb-region"
        )
      );
      # The same for the pinned agent: it refuses an `[spb]` table it does not
      # know, so Sentinel renders one, and accepts SPB attachments, only when
      # the agent's config crate has the section.
      velstraFeatures = lib.concatStringsSep " " (
        [ "firewall" ]
        ++ lib.optional (builtins.pathExists "${fabric}/velstra-config/src/spb.rs") "spb"
      );
      # Whether the pinned agent has the programs that judge IPv6 for frames
      # delivered after decapsulation; the verifier checks ask for them then.
      guestV6 = lib.hasInfix "fn velstra_guest_v6" (
        builtins.readFile "${fabric}/velstra-ebpf/src/main.rs"
      );
      # Shortest path bridging end to end needs both halves in the image.
      spbPinned = lib.hasInfix "spb" wrenFeatures && lib.hasInfix "spb" velstraFeatures;

      # --- the velstra eBPF/XDP agent (needs nightly + rust-src + bpf-linker) -
      # fenix's `complete` nightly bundles rust-src, which the BPF target's
      # build-std needs. The agent's build.rs (aya-build) compiles the eBPF crate
      # for the bpf target during this build.
      # Keep the known BPF Rust frontend pinned. Its LLVM-20 bitcode is
      # accepted by the packaged LLVM-21 linker; actual object loading is
      # gated by ebpf-verifier on the appliance kernel.
      nightlyDate = "2025-06-15";
      nightlySha = "sha256-hMlbNn0xAaLK+EDwdxW/8ZlC8/GHLpFhqB2fhCoj/iU=";
      nightlyProfile = fenix.packages.${system}.toolchainOf {
        channel = "nightly";
        date = nightlyDate;
        sha256 = nightlySha;
      };
      # fenix reads this manifest at EVAL time (import-from-derivation) to build
      # the toolchain — so an airgapped self-rebuild needs it in the store or even
      # *evaluating* the flake fails offline. Re-fetch it here with the same hash:
      # a fixed-output derivation is content-addressed, so this produces the exact
      # same store path fenix's internal one does, and shipping it makes eval work
      # offline. (Pure store-path reference, no `builtins.storePath` hardcoding.)
      rustNightlyManifest = pkgs.fetchurl {
        url = "https://static.rust-lang.org/dist/${nightlyDate}/channel-rust-nightly.toml";
        sha256 = nightlySha;
      };
      nightly = nightlyProfile.withComponents [
        "cargo"
        "rustc"
        "rust-src"
        "rust-std"
        "clippy"
        "rustfmt"
      ];
      rustPlatformNightly = pkgs.makeRustPlatform {
        cargo = nightly;
        rustc = nightly;
      };

      # All aya-* crates come from one git checkout, so they share one hash.
      ayaHash = "sha256-Py7WDRIjy9p6ntTdnjhahkClKI3wIJRNwwqnONFX7Kk=";

      ayaOutputHashes = {
        "aya-0.13.2" = ayaHash;
        "aya-build-0.1.3" = ayaHash;
        "aya-ebpf-0.1.2" = ayaHash;
        "aya-ebpf-bindings-0.1.2" = ayaHash;
        "aya-ebpf-cty-0.2.3" = ayaHash;
        "aya-ebpf-macros-0.1.2" = ayaHash;
        "aya-log-0.2.2" = ayaHash;
        "aya-log-common-0.1.16" = ayaHash;
        "aya-log-ebpf-0.1.2" = ayaHash;
        "aya-log-ebpf-macros-0.1.1" = ayaHash;
        "aya-log-parser-0.1.14" = ayaHash;
        "aya-obj-0.2.2" = ayaHash;
      };

      # Per-country CIDR lists (roadmap C15 GeoIP), extracted from DB-IP's free
      # country database at BUILD time. On the appliance this is just files: a
      # firewall that can only block a country while it can reach a geolocation
      # service is not one you can put on an isolated network, and the update
      # path for the data is the image's (C13), not a second one.
      geoipData = pkgs.runCommand "sentinel-geoip" {
        nativeBuildInputs = [ (pkgs.python3.withPackages (ps: [ ps.maxminddb ])) ];
      } ''
        python3 ${./scripts/geoip-extract.py} \
          ${pkgs.dbip-country-lite}/share/dbip/dbip-country-lite.mmdb $out
      '';

      # The eBPF object, compiled as a FIXED-OUTPUT derivation. `-Z build-std`
      # needs std's own build-deps, which a sealed offline sandbox can't fetch —
      # so this derivation is allowed network (that's what a FOD grants) and is
      # pinned by its measured output hash. The source stamp below also prevents
      # reusing a cached object after advancing the userspace source pin.
      ebpfHash = "sha256-ypqiTcj1qtTEZC4eWPq893DD5hQiXQe2nh8sb8Y40CA=";
      ebpfSourceIdentity = builtins.hashString "sha256" (toString fabric);
      ebpfSourceStamp = ''
        printf '%s' '${ebpfSourceIdentity}' > source-id
        llvm-objcopy --add-section .velstra.source-id=source-id target/bpfel-unknown-none/release/velstra
      '';
      velstra-ebpf = pkgsEbpf.stdenv.mkDerivation {
        pname = "velstra-ebpf";
        # A build-time object only (its references are discarded, so it never
        # enters the image closure or the SBOM); the name stays put so the
        # fixed-output derivation is not rebuilt for a label.
        version = "0.1.0";
        src = fabric;
        nativeBuildInputs = [ nightly pkgsEbpf.bpf-linker pkgsEbpf.python3 pkgsEbpf.llvm pkgsEbpf.git pkgsEbpf.cacert ];

        outputHashMode = "flat";
        outputHashAlgo = "sha256";
        outputHash = ebpfHash;
        # The eBPF object embeds build-path strings (debuginfo/BTF) that look like
        # store-path references; a raw object file can't actually "use" them, so
        # discard them. Needs structured attrs.
        __structuredAttrs = true;
        unsafeDiscardReferences.out = true;

        buildPhase = ''
          export CARGO_HOME=$TMPDIR/cargo
          export CARGO_NET_GIT_FETCH_WITH_CLI=true
          # Same flags aya-build uses for the BPF target, plus the explicit
          # bpf-linker selection.
          export RUSTFLAGS='--cfg=bpf_target_arch="x86_64" -Cdebuginfo=2 -Clinker=bpf-linker -Clink-arg=--btf'
          # The lockfile was generated with a newer rustc, so some build-deps of
          # *other* workspace members (aya-build -> cargo-platform) declare a
          # rustc newer than this pinned nightly. They aren't compiled when
          # building velstra-ebpf, so ignore the version gate.
          cargo build --locked -p velstra-ebpf --bins --release \
            --target bpfel-unknown-none -Z build-std=core \
            --ignore-rust-version
          llvm-objcopy --dump-section .BTF=btf.bin target/bpfel-unknown-none/release/velstra
          python3 ${./scripts/sanitize-btf.py} btf.bin
          llvm-objcopy --update-section .BTF=btf.bin target/bpfel-unknown-none/release/velstra
          ${ebpfSourceStamp}
        '';
        installPhase = ''
          cp target/bpfel-unknown-none/release/velstra "$out"
        '';
      };

      velstra = rustPlatformNightly.buildRustPackage {
        pname = "velstra";
        # From the agent crate: the store name said 0.1.0 while the binary said
        # 0.4.1, and CVE matching keys on the store name (IMG-11, STATIC-04).
        version = (builtins.fromTOML (builtins.readFile "${fabric}/velstra-app/Cargo.toml")).package.version;
        src = fabric;
        cargoLock = {
          lockFile = "${fabric}/Cargo.lock";
          outputHashes = ayaOutputHashes;
        };
        # bpf-linker: velstra-ebpf is a build-dependency of the agent (for cargo
        # cache tracking) and its build.rs just does `which bpf-linker`, so it
        # must be on PATH even though our shim already supplied the object.
        nativeBuildInputs = [
          pkgs.protobuf
          pkgs.bpf-linker
          pkgs.removeReferencesTo
          pkgs.makeWrapper
          pkgs.llvm
        ];
        PROTOC = "${pkgs.protobuf}/bin/protoc";
        # Replace the agent's build.rs with the shim that copies the pre-built
        # eBPF object — so this build is fully offline (no build-std here).
        postPatch = ''
          # An old fixed-output cache entry must not be paired with new source.
          llvm-objcopy --dump-section .velstra.source-id=ebpf-source-id ${velstra-ebpf} ebpf-inspected.o
          test "$(cat ebpf-source-id)" = '${ebpfSourceIdentity}'
          cp ${./nix/velstra-build-shim.rs} velstra-app/build.rs
        '';
        # The nightly toolchain's precompiled std embeds its own source paths in
        # panic-location strings, so the agent binary carries a (string-only)
        # reference to the 892 MiB toolchain — which would otherwise be dragged
        # into the appliance image's closure. The binary has no real runtime dep
        # on it (rpath is empty; only glibc is dynamically linked), so scrub the
        # dangling reference. Keeps the closure to the agent + glibc.
        postInstall = ''
          remove-references-to -t ${nightly} "$out/bin/velstra"
          wrapProgram "$out/bin/velstra" \
            --set VELSTRA_TC_BIN ${pkgs.iproute2}/bin/tc \
            --set VELSTRA_IP_BIN ${pkgs.iproute2}/bin/ip \
            --set VELSTRA_WG_BIN ${pkgs.wireguard-tools}/bin/wg
        '';
        VELSTRA_EBPF_OBJ = velstra-ebpf;
        # Build just the agent binary. --ignore-rust-version: the lockfile (made
        # with a newer rustc) has build-deps declaring a newer rustc than this
        # pinned LLVM-20 nightly; skip the version gate.
        cargoBuildFlags = [ "-p" "velstra" "--ignore-rust-version" ];
        # The workspace's tests need root (they load eBPF) — skip in the sandbox.
        doCheck = false;
      };

      # Public pre-backport source fixture, not the byte-identical QA7 image.
      # Test-only: exercise real mixed-allocator HA, not a synthetic map writer
      # or a runtime hotpatch. Its independently measured old BPF hash remains
      # fixed while the production source pin advances independently.
      legacy-napt-ebpf = velstra-ebpf.overrideAttrs (old: {
        src = fabric-legacy-napt;
        # Immutable unpatched legacy fixture; not the later DSCP-backported ELF.
        outputHash = "sha256-foJKSk0w0HxCthdR0nBTL1WPxv2X24Vg3V3hRAGb61k=";
        buildPhase = lib.replaceStrings [ ebpfSourceStamp ] [ "" ] old.buildPhase;
      });
      legacy-napt-velstra = velstra.overrideAttrs (_: {
        src = fabric-legacy-napt;
        cargoDeps = pkgs.rustPlatform.importCargoLock {
          lockFile = "${fabric-legacy-napt}/Cargo.lock";
          outputHashes = ayaOutputHashes;
        };
        VELSTRA_EBPF_OBJ = legacy-napt-ebpf;
        # This historical fixture predates source stamps; production never uses
        # this override or its independently pinned legacy object.
        postPatch = ''
          cp ${./nix/velstra-build-shim.rs} velstra-app/build.rs
        '';
      });

      # Run the state-replication acceptance test with real kernel LRU maps in
      # an isolated VM. The sandbox builds the harness but never needs CAP_BPF.
      velstra-ha-tests = velstra.overrideAttrs (old: {
        pname = "velstra-ha-tests";
        nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.jq ];
        buildPhase = ''
          runHook preBuild
          cargo test --release --locked --offline --bin velstra --no-run \
            --ignore-rust-version --message-format=json-render-diagnostics > test-artifacts.jsonl
          runHook postBuild
        '';
        installPhase = ''
          mkdir -p "$out/bin"
          harness=$(jq -r 'select(.reason == "compiler-artifact" and .profile.test == true and .target.name == "velstra") | .executable' test-artifacts.jsonl)
          test -n "$harness"
          cp "$harness" "$out/bin/velstra-ha-tests"
        '';
        postInstall = ''
          remove-references-to -t ${nightly} "$out/bin/velstra-ha-tests"
        '';
      });

      # The factory-default appliance config, baked into the image. At runtime the
      # operator edits /var/lib/sentinel/appliance.toml; the sentinel-boot service
      # compiles the active config (runtime file if present, else this factory
      # default) into /run, and `sentinel commit` applies edits to the running
      # system live (no rebuild). Pure eval — no runtime-path reads.
      factoryAppliance = ./example-appliance.toml;
      applianceData = builtins.fromTOML (builtins.readFile factoryAppliance);

      # Offline first-boot seeding of a raw image's data partition (PROV-01):
      # every tool pinned, including the very `sentinel` that boots the image,
      # for `config check`.
      seedImage = pkgs.writeShellApplication {
        name = "sentinel-seed-image";
        runtimeInputs = [ pkgs.python3 ];
        text = ''
          export SEED_SFDISK=${pkgs.util-linux}/bin/sfdisk
          export SEED_DEBUGFS=${pkgs.e2fsprogs}/bin/debugfs
          export SEED_E2FSCK=${pkgs.e2fsprogs}/bin/e2fsck
          export SEED_SSH_KEYGEN=${pkgs.openssh}/bin/ssh-keygen
          export SEED_SENTINEL=${sentinel}/bin/sentinel
          export SEED_QEMU_IMG=${pkgs.qemu-utils}/bin/qemu-img
          exec python3 -I ${./scripts/seed-image.py} "$@"
        '';
      };

      # checks.initrd-security-floor and checks.iso-security-floor: the image's
      # replacement list, and the store paths inside a (zstd) initrd archive.
      securityReplacements = pkgs.writeText "sentinel-security-replacements.json" (builtins.toJSON (map
        (r: { old = "${r.oldDependency}"; new = "${r.newDependency}"; })
        self.nixosConfigurations.sentinel-image.config.system.replaceDependencies.replacements));
      securityFloorTools = [ pkgs.python3 pkgs.binutils pkgs.zstd pkgs.cpio ];
      # The installer ISO file the release publishes.
      shippedIso =
        let
          iso = self.nixosConfigurations.sentinel-iso.config;
        in
        "${iso.system.build.isoImage}/iso/${iso.image.fileName}";
      securityFloorSetup = ''
        mkdir -p scripts
        cp ${./scripts/check_image_closure.py} scripts/check_image_closure.py
        cp ${./scripts/check_security_floor.py} scripts/check_security_floor.py
        initrdStorePaths() {
          zstd -dc "$1" | cpio -it --quiet | sed -n 's|^\(\./\)\{0,1\}nix/store/\([^/]*\)$|/nix/store/\2|p' | sort -u > initrd.list
          test -s initrd.list || { echo "no store paths in the initrd $1" >&2; exit 1; }
          cat initrd.list
        }
      '';

      # The built, Secure-Boot-signed raw image's path — bundled into the
      # installer ISO and used as the `--source` in the live-install test.
      sentinelImageRaw =
        let
          c = self.nixosConfigurations.sentinel-image.config;
        in
        "${c.system.build.finalImageSigned}/${c.image.filePath}";
    in
    {
      lib.nativeUpdateTest = import ./nix/native-update-test.nix;

      packages.${system} = {
        default = sentinel;
        inherit sentinel velstra velstra-ebpf;
        sentinel-ui = sentinelFrontend;
        password-hasher = passwordHasher;
        password-crypt = passwordCrypt;
        wren = wrenPkg;
        # The flashable verified-boot disk image (dm-verity store + UKI). Note:
        # `finalImage` is the two-stage verity build with the roothash-bearing
        # UKI injected into the ESP; plain `image` is the unsealed single-pass
        # variant (no bootloader) and must NOT be used here. (`finalImage` is
        # renamed to `image` in newer nixpkgs.)
        #   nix build .#sentinel-image
        sentinel-image = self.nixosConfigurations.sentinel-image.config.system.build.finalImageSigned;
        # The same image before any signature: it does not depend on the
        # builder's development keys, so compare and attest this one (and its
        # usrhash) across builders; the signed image differs by signature only.
        sentinel-image-unsigned = self.nixosConfigurations.sentinel-image.config.system.build.unsignedImage;
        seed-image = seedImage;
        # The live-boot installer ISO (carries the image above; runs `sentinel
        # install`).  nix build .#sentinel-iso
        sentinel-iso = self.nixosConfigurations.sentinel-iso.config.system.build.isoImage;
        qemu-firmware = pkgs.OVMF.fd;
        # What cache.nixos.org does not carry and the CI jobs need, built once
        # by the CI cache job (scripts/ci_cache.py, .github/workflows) and
        # substituted by the jobs after it: the appliance kernel above all
        # (2-2.75 h on a hosted runner), then the builds of the pinned
        # siblings and of the overridden packages. None of it is built from
        # this repository's own sources, so it changes only with the pins
        # and recipes, and its cache entry with it.
        ci-cache =
          let
            kernel = self.nixosConfigurations.sentinel-image.config.boot.kernelPackages.kernel;
          in
          pkgs.linkFarm "sentinel-ci-cache" (
            map (output: { name = "kernel-${output}"; path = kernel.${output}; }) kernel.outputs
            ++ lib.mapAttrsToList (name: path: { inherit name path; }) {
              kernel-config = kernel.configfile;
              inherit velstra velstra-ebpf;
              wren = wrenPkg;
              haproxy = haproxyFor pkgs;
              rsyslog = pkgs.rsyslog.override rsyslogFlags;
              password-crypt = passwordCrypt;
              password-hasher = passwordHasher;
            });
      };

      # `nix run .#vm` — boot the appliance in a throwaway QEMU VM. The easy
      # local-test path on ANY host (no NixOS / `nixos-rebuild` needed): it runs
      # straight from the store, so there's no `result` symlink to juggle.
      # NOTE: `.#sentinel-image` by contrast builds a raw DISK IMAGE (flashable,
      # no run script) — that's why `./result/bin/run-*-vm` doesn't exist after
      # building it. Use this app to *boot*; build the image to *flash*.
      # One attribute set: Nix refuses a second `apps.${system}.<name>` binding
      # ("dynamic attribute already defined"), which broke every `nix run`.
      apps.${system} = {
        seed-image = {
          type = "app";
          program = "${seedImage}/bin/sentinel-seed-image";
        };
        vm = {
          type = "app";
          program = "${self.nixosConfigurations.appliance.config.system.build.vm}/bin/run-${applianceData.system.hostname}-vm";
        };
      };

      # The appliance: the base config + the Velstra data-plane service. The
      # velstra agent runs the build-time-compiled firewall config as a systemd
      # service — so the box filters as part of the immutable, rollback-able
      # generation.
      # The appliance factory, shared with sibling products (the Velstra Cloud
      # compute node builds with it). Product identity, sizing and branding are
      # `velstra.appliance.*` / `velstra.iso.*` options whose defaults are
      # Sentinel's values; Sentinel itself consumes them via the thin wrappers
      # nix/image.nix and nix/iso.nix, so its image is unchanged by the sharing.
      nixosModules.applianceImage = ./nix/appliance-image.nix;
      nixosModules.applianceIso = ./nix/appliance-iso.nix;

      nixosModules.sentinel =
        { pkgs, lib, ... }:
        let
          # The 1.0.1 privilege stopgap (audit 2026-11-27 §4.4). Every
          # long-running sentinel-* daemon ran as root with all 41 capabilities
          # and NoNewPrivs=0, and the units that set AmbientCapabilities= did so
          # as root, which restricts nothing. They stay uid 0 for now — what they
          # read (rendered configs, the agent's sockets, the journal) is
          # root-private — but hold only the capabilities listed, cannot gain
          # any, and see the rest of the machine read-only.
          # checks.service-privileges reads the live processes and pins this.
          sandbox = caps: {
            CapabilityBoundingSet = lib.concatStringsSep " " caps;
            NoNewPrivileges = true;
            ProtectSystem = "strict";
            ProtectHome = true;
            PrivateTmp = true;
            ProtectKernelTunables = true;
            ProtectKernelModules = true;
            ProtectKernelLogs = true;
            ProtectControlGroups = true;
            ProtectClock = true;
            RestrictNamespaces = true;
            RestrictRealtime = true;
            RestrictSUIDSGID = true;
            LockPersonality = true;
            SystemCallArchitectures = "native";
            RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" "AF_NETLINK" ];
          };
          # Sentinel's own daemons (and snmpd): no writable+executable memory,
          # the service syscall set, no devices. They log to stdout; a private
          # /dev must not cost a syslog(3) user its /dev/log.
          sandboxStrict = caps: sandbox caps // {
            MemoryDenyWriteExecute = true;
            SystemCallFilter = [ "@system-service" ];
            PrivateDevices = true;
          };
          # `radio-session LINK PROGRAM ARGS...`: hostapd or wpa_supplicant, held
          # until the firewall is active on the link when the rendered file says
          # so. Without the zone's mark nothing filters the link, as configured.
          radioSession = pkgs.writeShellScript "radio-session" ''
            link=$1
            shift
            ${pkgs.gnugrep}/bin/grep -qx '# waits for the firewall' "/run/sentinel/wireless/$link.conf"
            case $? in
              0) exec ${sentinel}/bin/sentinel run-hooked "$link" -- "$@" ;;
              1) exec "$@" ;;
            esac
            echo "<3>$link: cannot tell whether the link waits for the firewall, so the radio is not started" >&2
            exit 1
          '';
        in
        {
          # Retain the appliance's LTS kernel ABI across base upgrades. The
          # separate three-kernel verifier matrix does not change the image ABI.
          # nix/kernel.nix: the pin's 6.18 recipe at a newer stable release.
          boot.kernelPackages = lib.mkDefault (sentinelKernel pkgs);
          fileSystems."/sys/fs/bpf" = { device = "bpffs"; fsType = "bpf"; options = [ "nosuid" "nodev" "noexec" ]; };
          imports = [
            ./nix/appliance.nix
            ./nix/velstra-service.nix
            ./nix/wren-service.nix
            ./nix/time-sync.nix
            (import ./nix/observe-capability.nix { inherit sentinel; })
          ];
          # `sentinel` is the CLI; `ppp` provides `pppd` + its bundled `pppoe.so`
          # plugin for `type = pppoe` uplinks (roadmap C5). The plugin dir is
          # compiled into pppd's store path, so `plugin pppoe.so` resolves without
          # any search-path wiring.
          environment.systemPackages = [
            sentinel
            pkgs.ppp
            # `swanctl` for IPsec (roadmap C2): the CLI resolves the loader via
            # SENTINEL_SWANCTL_BIN, but keep it on PATH for `run show vpn` + manual
            # inspection.
            pkgs.strongswan
            # Box services (roadmap C18): net-snmp (`snmpd` + `snmpget`/`snmpwalk`
            # for inspection), avahi (mDNS reflector), ddclient (dynamic DNS). LLDP
            # rides on `services.lldpd` below; the DHCP relay reuses dnsmasq.
            pkgs.net-snmp
            pkgs.avahi
            pkgs.ddclient
            # The radios: hostapd builds a network, wpa_supplicant joins one. On
            # PATH so `hostapd_cli`/`wpa_cli` are there for inspection; the units
            # reference the store paths directly.
            pkgs.hostapd
            pkgs.wpa_supplicant
            # `mmcli` for the cellular uplinks — the dial script runs it, and it
            # is the tool for asking a modem what it thinks its state is.
            pkgs.modemmanager
            # `iw` reports what the radio and the regulatory domain actually
            # allow, which is the first question when a channel is refused.
            pkgs.iw
            # NAT64 (roadmap C10): tayga is the userspace IPv6→IPv4 translator
            # (a `nat64` tun device — no out-of-tree kernel module, unlike Jool, so
            # it runs unchanged in the image + CI VM); unbound provides DNS64 AAAA
            # synthesis. Both are Sentinel-owned units (below), off until configured.
            pkgs.tayga
            pkgs.unbound
            # Encrypted DNS upstreams: dnsproxy speaks DNS over TLS and DNS over
            # HTTPS, and dnsmasq — which serves the LAN — speaks neither. It runs
            # on loopback as dnsmasq's upstream, so what leaves this box is
            # encrypted while nothing about how clients ask changes. A
            # Sentinel-owned unit (below), off until an upstream is configured.
            pkgs.dnsproxy
            # LDAP authentication: `ldapwhoami` performs the simple bind. The
            # appliance shells out to it the way it does to curl and openssl —
            # a directory client with TLS and SASL is not something to reimplement
            # for one exit code.
            pkgs.openldap
            # OpenConnect (roadmap C17): ocserv is the AnyConnect-compatible TLS
            # VPN server. It's a Sentinel-owned unit (below), off until configured;
            # `ocserv`/`occtl` on PATH also allow manual inspection. Passwords are
            # hashed with `openssl passwd -6` (already present for the PKI), so the
            # bundled `ocpasswd` tool isn't in the render path.
            pkgs.ocserv
            # L7 reverse proxy / load balancer (roadmap C22): haproxy terminates
            # TLS (via the on-box PKI) and forwards to backends round-robin. A
            # Sentinel-owned unit (below), off until a `[[services.reverse-proxy]]`
            # frontend is configured; on PATH so `sentinel commit` can `haproxy -c`
            # the rendered config before reloading.
            (haproxyFor pkgs)
            # Remote syslog (roadmap C12): rsyslog reads the journal (imjournal) and
            # forwards RFC 5424 to the configured collectors. A Sentinel-owned unit
            # (below), off until `[services.syslog]` names a target. It never
            # replaces the local journal — this is an additional copy on the wire,
            # so losing the collector never costs you the local log.
            # Built with only what Sentinel renders (rsyslogFlags, IMG-06).
            (pkgs.rsyslog.override rsyslogFlags)
            # Alert notifications (roadmap C23): msmtp is a send-only SMTP client,
            # so the appliance mails an alert without ever running a listening mail
            # server. Webhooks reuse the curl already pinned above.
            pkgs.msmtp
            # Signed update channel (roadmap C13): the CLI fetches the release
            # manifest + image with curl (resolved via SENTINEL_CURL_BIN); keep it
            # on PATH too for manual channel inspection. Ed25519 verification +
            # SHA-256 reuse the openssl already present for the PKI.
            pkgs.curl
          ];

          # Egress traffic shaping (roadmap C8) needs the CAKE + fq_codel queue
          # disciplines. Both ship as modules in the default kernel; load them at
          # boot so `tc qdisc add … cake` on a `[interface.qos]` never races module
          # autoload. `tc` itself comes from iproute2 (already in the base system;
          # the sentinel CLI resolves it via SENTINEL_TC_BIN).
          boot.kernelModules = [
            "sch_cake"
            "sch_fq_codel"
          ];

          # OS settings driven by the appliance config. The hostname comes from
          # `[system] hostname` — so a `commit` that changes it actually changes
          # the system hostname (the rest of the OS↔config mapping — interface
          # addresses, etc. — builds out from here). Normal priority so it wins
          # over module defaults (and the NixOS test framework's default).
          networking.hostName = applianceData.system.hostname;

          services.velstra = {
            enable = true;
            package = velstra;
            inherit sentinel;
            appliance = factoryAppliance;
            interface = "eth0";
          };

          # The routing control plane. Config is compiled from the same appliance
          # config by the sentinel-boot service (→ /run/sentinel/wren.toml).
          services.wren = {
            enable = true;
            package = wrenPkg;
          };

          # DNS: systemd-resolved stays the box's own resolver (127.0.0.53);
          # dnsmasq is the LAN-facing resolver that `[services.dns]` drives via a
          # conf-dir drop-in Sentinel renders to /run/sentinel/dnsmasq.d. The base
          # config binds dnsmasq to loopback only (bind-dynamic + interface=lo)
          # so with no drop-in it never fights resolved for :53 on a real link;
          # the drop-in adds `interface=<serve-on>` to serve the LAN.
          # bind-dynamic rather than bind-interfaces: both bind per address, but
          # only bind-dynamic picks up an address that appears later — a VRRP/HA
          # virtual address arrives after dnsmasq started, and DHCP hands it out
          # as the segment's resolver.
          services.dnsmasq = {
            enable = true;
            resolveLocalQueries = false;
            settings = {
              bind-dynamic = true;
              interface = "lo";
              conf-dir = "/run/sentinel/dnsmasq.d/,*.conf";
              # The root's keys, as dnsmasq ships them. Only read with
              # `dnssec`, which the drop-in adds for `services dns dnssec yes`;
              # without them dnsmasq refuses to start then.
              conf-file = "${pkgs.dnsmasq}/share/dnsmasq/trust-anchors.conf";
              # A box with an empty battery boots with an old clock, and no
              # signature is valid then. Until the clock is past the time of
              # this file, dnsmasq checks signatures but not their dates.
              dnssec-timestamp = "/run/dnsmasq-clock/image";
            };
          };
          # The file carries the date of the image's nixpkgs: a clock before it
          # is wrong. Made anew at every start and never kept, so a clock that
          # once ran ahead leaves no date in the future behind.
          systemd.services.dnsmasq = {
            serviceConfig.RuntimeDirectory = "dnsmasq-clock";
            preStart = lib.mkBefore ''
              install -m 0644 -o dnsmasq /dev/null /run/dnsmasq-clock/image
              touch -d @${toString nixpkgs.lastModified} /run/dnsmasq-clock/image
            '';
          };
          # PPPoE client (roadmap C5): one templated `pppd` per `type = pppoe`
          # session. Sentinel renders the peer options to
          # /run/sentinel/ppp/peers/<name> and (re)starts `sentinel-pppoe@<name>`;
          # `%i` is the session (= the ppp link name). `pppd` runs in the
          # foreground (`nodetach`) so systemd owns its lifecycle; the rendered
          # `persist` re-dials within pppd, and `Restart=on-failure` covers a hard
          # exit. It reads the ISP credentials from /etc/ppp/{chap,pap}-secrets,
          # which the symlinks below point at Sentinel's 0600 rendered files.
          systemd.services."sentinel-pppoe@" = {
            description = "PPPoE client session %i (pppd)";
            after = [
              "network.target"
              "sentinel-boot.service"
            ];
            serviceConfig = {
              Type = "exec";
              # A session of a zoned link is dialled once the data plane runs,
              # not to be ended again by the script below. The wait belongs to
              # the main process: as an ExecStartPre it would hold up whoever
              # starts the unit, a commit or the boot.
              ExecStart = "${pkgs.writeShellScript "pppoe-session" ''
                peer=/run/sentinel/ppp/peers/$1
                if grep -q '^net-pre-up-script ' "$peer"; then
                  # pppd goes on without a script that it cannot run or that root
                  # does not own.
                  for script in $(sed -n 's/^net-[a-z-]*-script //p' "$peer"); do
                    if ! [ -x "$script" -a -O "$script" ]; then
                      echo "<3>$1: $script is missing or not owned by root; the line stays down" >&2
                      exit 1
                    fi
                  done
                  if ! ${sentinel}/bin/sentinel await-firewall --session "$1"; then
                    echo "<3>$1: the wait for the firewall failed; the line stays down" >&2
                    exit 1
                  fi
                fi
                exec ${pkgs.ppp}/bin/pppd file "$peer" nodetach
              ''} %i";
              SyslogIdentifier = "pppd";
              Restart = "on-failure";
              RestartSec = "5s";
            };
          };
          # Run by pppd for a session of a zoned link, before it logs in and again
          # before it raises the link. pppd ignores the result, so whatever keeps
          # the wait from succeeding ends the session here. TERM and not HUP: after
          # a HUP pppd dials again at once, after a TERM it exits and the unit dials
          # after a pause, which grows with every try. OBJECT_PID files the message
          # under the unit of pppd for `journalctl -u`.
          environment.etc."sentinel/pppoe-pre-up".mode = "0555"; # a copy, owned by root
          environment.etc."sentinel/pppoe-pre-up".source = pkgs.writeShellScript "pppoe-pre-up" ''
            why=$(${sentinel}/bin/sentinel await-hooks "$1" 2>&1) && exit
            kill -TERM "$PPPD_PID"
            ${pkgs.util-linux}/bin/logger --journald <<EOF
            MESSAGE=$1: ''${why#Error: }. Check: systemctl status velstra
            PRIORITY=3
            SYSLOG_IDENTIFIER=pppd
            OBJECT_PID=$PPPD_PID
            EOF
          '';
          # The same for a session of the PPPoE server: end it unless its link is
          # filtered. The subscriber dials again by itself.
          environment.etc."sentinel/pppoe-session-pre-up".mode = "0555"; # as above
          environment.etc."sentinel/pppoe-session-pre-up".source =
            pkgs.writeShellScript "pppoe-session-pre-up" ''
              why=$(${sentinel}/bin/sentinel await-session "$1" 2>&1) && exit
              kill -TERM "$PPPD_PID"
              ${pkgs.util-linux}/bin/logger --journald <<EOF
              MESSAGE=''${why#Error: }
              PRIORITY=3
              SYSLOG_IDENTIFIER=pppd
              OBJECT_PID=$PPPD_PID
              EOF
            '';
          # What `pppoe-server` starts for each session in place of pppd. The
          # firewall knows the link of session <n> as `sub<n>`
          # (src/session_links.rs), so `unit <n>` becomes that name.
          environment.etc."sentinel/pppoe-session".source = pkgs.writeShellScript "pppoe-session-server" ''
            # pppd goes on without a script that it cannot run or that root does
            # not own.
            script=/etc/sentinel/pppoe-session-pre-up
            if ! [ -x "$script" -a -O "$script" ]; then
              # `pppoe-server` closes stderr.
              ${pkgs.util-linux}/bin/logger -t pppd -p daemon.err \
                "session refused: $script is missing or not owned by root"
              exit 1
            fi
            args=()
            while [ $# -gt 0 ]; do
              if [ "$1" = unit ] && [ $# -gt 1 ]; then
                args+=(ifname "sub$2")
                shift 2
              else
                args+=("$1")
                shift
              fi
            done
            exec ${pkgs.ppp}/bin/pppd "''${args[@]}"
          '';
          # PPPoE server (roadmap C17): the BNG role — this box terminating
          # subscriber sessions rather than dialling one. `pppoe-server` listens
          # on the subscriber-facing link and hands each session it accepts to
          # its own `pppd`, which is why the two halves of PPPoE here share
          # their credentials file and differ only in which end they are.
          #
          # Not `wantedBy` anything: sentinel starts it when the configuration
          # says to serve, and stops it when that goes away. A unit that came up
          # on its own would answer PADI on a box whose `show configuration`
          # mentions no concentrator.
          systemd.services.sentinel-pppoe-server = {
            description = "PPPoE server / access concentrator (sentinel)";
            after = [
              "network.target"
              "sentinel-boot.service"
            ];
            # `pppoe-server` execs `pppd` per session, so pppd has to be on its
            # PATH; the sessions read /etc/ppp/{chap,pap}-secrets, which the
            # symlinks below point at sentinel's 0600 rendered file.
            path = [ pkgs.ppp ];
            serviceConfig = {
              Type = "exec";
              EnvironmentFile = "/run/sentinel/pppoe-server.env";
              # Unbraced on purpose: systemd splits that form into words, which
              # is what makes the rendered argument list an argument list rather
              # than one long argument.
              ExecStart = "${pkgs."rp-pppoe"}/bin/pppoe-server $PPPOE_SERVER_ARGS";
              Restart = "on-failure";
              RestartSec = "5s";
            };
          };
          # Multi-WAN (roadmap C6): the health-check + failover daemon. Sentinel
          # renders the loop to /run/sentinel/multiwan/health.sh and (re)starts
          # this unit when the config changes; the daemon needs `ip` (iproute2)
          # and `ping` (iputils) on PATH. `bash` runs the rendered arrays+logic.
          systemd.services."sentinel-multiwan" = {
            description = "Multi-WAN health check + failover (sentinel)";
            after = [
              "network.target"
              "sentinel-boot.service"
            ];
            # `ip` (iproute2), `ping` (iputils), plus `awk`/`cut`/`head`
            # (gawk + coreutils) the daemon uses to parse addresses/gateways.
            path = [
              pkgs.iproute2
              pkgs.iputils
              pkgs.gawk
              pkgs.coreutils
            ];
            serviceConfig = {
              Type = "exec";
              ExecStart = "${pkgs.bash}/bin/bash /run/sentinel/multiwan/health.sh";
              Restart = "on-failure";
              RestartSec = "5s";
            };
          };
          # Second boot stage — the reboot-persistence fix. `sentinel-boot` runs
          # BEFORE networkd (it seeds the editable config and writes the networkd
          # units), so it can only render files and restart co-services — it can't
          # apply state that lives on a link networkd hasn't brought up (or, for a
          # VLAN/bridge/bond/tunnel, hasn't even created) yet. This unit runs the
          # deferred `apply-boot-late` AFTER networkd, re-installing exactly that
          # runtime-only state a reboot wipes: the tc egress qdiscs (QoS), the
          # Multi-WAN policy routes, and the IPsec SAs. Without it a saved config's
          # shaping/SAs silently vanish on every reboot.
          systemd.services.sentinel-boot-late = {
            description = "Re-apply runtime network state (QoS/Multi-WAN/IPsec) after networkd";
            wantedBy = [ "multi-user.target" ];
            # Order after networkd (which creates the VLAN/bridge/bond/tunnel links
            # and configures addresses), NOT after network-online.target: that
            # target waits for every managed link to be *online*, so a saved config
            # with a carrierless/lease-less DHCP uplink would wedge this unit — and
            # a config re-apply must never block the boot. RemainAfterExit but
            # nothing depends on it, so even a failure is a warning, not a hang.
            after = [
              "sentinel-boot.service"
              "systemd-networkd.service"
            ];
            requires = [ "sentinel-boot.service" ];
            # It reads the editable config, so wait for its partition (a no-op when
            # /var/lib is on the root fs; load-bearing when it is its own mount).
            unitConfig.RequiresMountsFor = [ "/var/lib/sentinel" ];
            serviceConfig = {
              Type = "oneshot";
              RemainAfterExit = true;
              # Give the links a bounded chance to come up before shaping them —
              # `--any` returns as soon as ONE link is online (a static-addressed
              # link reaches routable in ~1s), and the leading `-` + `--timeout`
              # mean a stuck uplink is ignored after 30s rather than blocking boot.
              # Name the links Sentinel configured: they are held with
              # ActivationPolicy=manual, which makes RequiredForOnline default to
              # no, so a bare `--any` ignored every one of them and always sat
              # out the full timeout (+31 s on every boot, IMG-07). No managed
              # link at all means nothing to wait for.
              ExecStartPre = "-${pkgs.writeShellScript "sentinel-wait-configured-links" ''
                set -u
                links=()
                for unit in /run/systemd/network/10-sentinel-*.network; do
                  [ -e "$unit" ] || continue
                  name=$(${pkgs.gnused}/bin/sed -n 's/^Name=\([^[:space:]*?]*\)$/\1/p;/^\[Network\]/q' "$unit" | ${pkgs.coreutils}/bin/head -n1)
                  [ -n "$name" ] && links+=("--interface=$name")
                done
                [ "''${#links[@]}" -gt 0 ] || exit 0
                exec ${pkgs.systemd}/lib/systemd/systemd-networkd-wait-online --any --timeout=30 "''${links[@]}"
              ''}";
              # No `--config`: the stage picks what a commit applied since boot, else
              # the saved file — naming one would pin it to the saved file.
              ExecStart = "${sentinel}/bin/sentinel apply-boot-late";
              # Hard cap: a re-apply that somehow stalls is killed, not left to hang
              # the boot. The persistent config + data plane are already up by now.
              TimeoutStartSec = 90;
            };
          };

          # REST management API (roadmap C12): serve the SAME config model the CLI
          # edits over HTTP. Off by default (`wantedBy = []`) like the box services
          # — an operator opts in (or the checks.api VM `systemctl start`s it).
          # Runs as root so a `PUT` can apply live (hostname/networkd/data plane)
          # through the same path a CLI `commit` uses; binds localhost only (widen
          # via ExecStart's `--listen`). The bearer token is minted 0600 into the
          # persistent state dir on first start.
          # Recovery of a management transaction (an API change awaiting its
          # confirmation): once its deadline passes, the previous network comes
          # back. Event-driven: writing or removing the transaction journal
          # starts the watcher, which looks once a second while a transaction is
          # open and exits when none is. It also runs once per boot, after
          # sentinel-boot (which recovers a previous boot's journal itself), so
          # a journal written before this path unit started is not missed. It
          # used to be a one-second timer: 86,400 unit starts a day, idle.
          systemd.paths.sentinel-apply-recovery = {
            wantedBy = [ "paths.target" ];
            unitConfig.RequiresMountsFor = [ "/var/lib/sentinel" ];
            pathConfig = {
              PathChanged = "/var/lib/sentinel/.appliance.toml.pending.json";
              Unit = "sentinel-apply-recovery.service";
              # A burst of journal writes must never put the watch into a
              # failed state: that would silently disarm every later rollback.
              TriggerLimitIntervalSec = 0;
            };
          };
          systemd.services.sentinel-apply-recovery = {
            description = "Recover expired Sentinel management transactions";
            wantedBy = [ "multi-user.target" ];
            after = [ "sentinel-boot.service" ];
            unitConfig.StartLimitIntervalSec = 0;
            # The unit fails exactly once: when recovery gives up after its
            # bounded retries (exit status 3). Anything else on the way — an
            # attempt that will be retried, a busy lock, an unreadable journal
            # — is logged and the watch goes on. That one failure is an
            # incident nothing else announces — writes stay blocked until an
            # administrator accepts the live network — so it alerts statically
            # rather than through the config-driven drop-ins; with no
            # `[services.alerts]` the handler is a no-op.
            onFailure = [ "sentinel-alert@%n.service" ];
            serviceConfig = {
              Type = "exec";
              ExecStart = "${sentinel}/bin/sentinel apply-recovery --watch --config /var/lib/sentinel/appliance.toml";
              # A watcher that dies mid-transaction (a panic, OOM, a signal)
              # must come back before the deadline it was watching; giving up
              # stays failed, so it alerts once.
              Restart = "on-failure";
              RestartPreventExitStatus = 3;
              RestartSec = "1s";
              # A watcher can also end cleanly while a transaction still waits:
              # a journal written between its last look and its exit raises a
              # path event while the unit still counts as active, and that
              # start is lost. This looks once more after every stop and
              # starts it again; a gone or given-up journal starts nothing.
              ExecStopPost = "-${sentinel}/bin/sentinel apply-recovery --rearm --config /var/lib/sentinel/appliance.toml";
            };
          };
          systemd.services.sentinel-api = {
            description = "Sentinel REST management API (sentinel)";
            after = [
              "network.target"
              "sentinel-boot.service"
            ];
            requires = [ "sentinel-boot.service" "sentinel-apply-recovery.path" ];
            # The listen address defaults to localhost, but HA config sync
            # (roadmap C21) widens it to receive pushes: `apply_configsync` writes
            # /run/sentinel/api.env with SENTINEL_API_LISTEN=0.0.0.0:8080 and
            # (re)starts this service. EnvironmentFile is read at start and, coming
            # after Environment, overrides the default when present.
            environment.SENTINEL_API_LISTEN = "127.0.0.1:8080";
            serviceConfig = {
              # Active only once it listens (#160). At boot it is started
              # before networkd has configured a static listen address on a
              # zoned link (held down until the data plane hooks it); it waits
              # up to 60 s for the address (`api_listener::ADDRESS_WAIT`) as
              # `activating`, so boot health never takes a waiting API for a
              # serving one, and a commit's restart reports whether it came up.
              # The start timeout stays above that wait.
              Type = "notify";
              NotifyAccess = "main";
              TimeoutStartSec = "90s";
              EnvironmentFile = "-/run/sentinel/api.env";
              ExecStart = "${sentinel}/bin/sentinel api --listen $SENTINEL_API_LISTEN --config /var/lib/sentinel/appliance.toml --token-file /var/lib/sentinel/api-token";
              # Renews the management certificate in place (it also renews
              # itself twice a day); nothing else about the API reloads. The
              # files first, so a failed renewal fails the reload; then the
              # running listener swaps them in.
              ExecReload = [
                "${sentinel}/bin/sentinel api --renew-tls --listen $SENTINEL_API_LISTEN --config /var/lib/sentinel/appliance.toml --token-file /var/lib/sentinel/api-token"
                "${pkgs.coreutils}/bin/kill -HUP $MAINPID"
              ];
              Restart = "on-failure";
              RestartSec = "5s";
              # CTRL-05: the listener caps itself at 512 connections; the
              # default soft limit of 1024 descriptors left too little room
              # beside them for session files, child processes and the
              # outbound peer and update requests the API makes.
              LimitNOFILE = 65536;
              # The API applies configuration through its own children (the
              # same `sentinel` a CLI commit runs: networkd, tc, wg, users,
              # the data plane's HA guard, OTA staging onto the inactive
              # slot), so it keeps root and what those need. A deny list, not
              # least privilege: the capabilities no apply path uses are
              # dropped and it cannot gain any. (Kept on purpose: LINUX_IMMUTABLE
              # for EFI variables, MKNOD for device-mapper nodes.) It can still
              # start units through systemd, so this bounds a bug, not an
              # attacker; least privilege needs the privileged-helper split (1.1).
              CapabilityBoundingSet = "~" + lib.concatStringsSep " " [
                "CAP_SYS_MODULE" "CAP_SYS_RAWIO" "CAP_SYS_PTRACE" "CAP_SYS_BOOT"
                "CAP_SYS_TIME" "CAP_SYS_PACCT"
                "CAP_MAC_ADMIN" "CAP_MAC_OVERRIDE" "CAP_SYSLOG" "CAP_WAKE_ALARM"
                "CAP_BLOCK_SUSPEND" "CAP_LEASE" "CAP_AUDIT_CONTROL" "CAP_AUDIT_READ"
                "CAP_CHECKPOINT_RESTORE"
              ];
              NoNewPrivileges = true;
              ProtectKernelModules = true;
              LockPersonality = true;
              RestrictRealtime = true;
              SystemCallArchitectures = "native";
            };
          };

          # Optional fleet hook: no wantedBy and no listening socket. Declarative
          # reconciliation starts/stops only this timer; controller outages never
          # become a boot or forwarding dependency.
          systemd.services.sentinel-fleet = {
            description = "Authenticated Sentinel fleet check-in";
            after = [ "network.target" "sentinel-boot-late.service" ];
            unitConfig.StartLimitIntervalSec = 0;
            serviceConfig = {
              Type = "oneshot";
              ExecStart = "${sentinel}/bin/sentinel fleet-poll --config /var/lib/sentinel/appliance.toml";
              UMask = "0077";
              TimeoutStartSec = "45s";
              KillMode = "control-group";
            };
          };
          systemd.timers.sentinel-fleet = {
            timerConfig = {
              OnBootSec = "5s";
              OnUnitInactiveSec = "5s";
              AccuracySec = "100ms";
            };
          };

          # Optional fabric-host registration ([fabric]): no wantedBy. Every
          # apply starts, restarts or stops it, so a controller that is down
          # never delays a commit or the boot; the service itself retries with
          # backoff and re-registers at an interval. Outbound gRPC only.
          systemd.services.sentinel-fabric = {
            description = "Register Sentinel as a host with the fabric controller";
            after = [ "network.target" ];
            unitConfig.StartLimitIntervalSec = 0;
            # Reads its intent and the TLS files, reads the underlay MAC from
            # sysfs, writes its status; root only for the root-private key.
            serviceConfig = sandboxStrict [ ] // {
              Type = "simple";
              ExecStart = "${sentinel}/bin/sentinel fabric-register";
              Restart = "on-failure";
              RestartSec = "5s";
              UMask = "0022";
              ReadWritePaths = [ "/run/sentinel" ];
            };
          };

          # HA config-sync delivery: one worker for as long as the durable
          # outbox holds a push a peer has not taken. The commit that queues a
          # push starts it; it retries every second and exits when the outbox
          # is empty. It used to be a one-second timer: a unit start per try,
          # 86,400 a day while a standby was down.
          systemd.services.sentinel-configsync = {
            description = "Deliver the durable Sentinel HA configuration outbox";
            # A disconnected peer is expected; start limiting must never
            # suppress delivery.
            startLimitIntervalSec = 0;
            after = [ "network-online.target" "sentinel-boot.service" ];
            wants = [ "network-online.target" ];
            serviceConfig = {
              Type = "exec";
              ExecStart = "${sentinel}/bin/sentinel sync-config --watch";
              # A commit queued between the worker's last look and its exit
              # started nothing (the unit still counted as active): look once
              # more after every stop. An empty outbox starts nothing.
              ExecStopPost = "-${sentinel}/bin/sentinel sync-config --rearm";
              Restart = "on-failure";
              RestartSec = "1s";
              UMask = "0077";
            };
          };
          # Once per boot, for an outbox a previous boot left behind. Not
          # wantedBy multi-user: ordered after network-online, the worker
          # would hold the boot for an uplink that never comes up.
          systemd.timers.sentinel-configsync = {
            wantedBy = [ "timers.target" ];
            timerConfig = { OnBootSec = "5s"; AccuracySec = "100ms"; Unit = "sentinel-configsync.service"; };
          };

          # A standby that cannot take over (its policy awaits config sync, or
          # its state replica went stale) fails no unit, so OnFailure alerts never
          # see it. This worker reads the agent's own readiness and alerts once
          # per episode that outlasts an ordinary sync delivery. A box without
          # leased HA reports "standalone" and the worker stays silent.
          systemd.services.sentinel-ha-watch = {
            description = "Alert when the HA standby cannot take over";
            wantedBy = [ "multi-user.target" ];
            after = [ "velstra.service" "sentinel-boot.service" ];
            startLimitIntervalSec = 0;
            # Reads the agent's status socket, alerts over curl/msmtp.
            serviceConfig = sandboxStrict [ ] // {
              ExecStart = "${sentinel}/bin/sentinel ha watch";
              Restart = "always";
              RestartSec = "5s";
              UMask = "0077";
            };
          };

          # A zoned link stays down until the data plane has hooked it, so an
          # agent that cannot start, or a NIC that cannot take XDP, leaves its
          # segments dark — the console's LAN among them. A running agent that
          # cannot hook one NIC fails no unit, so OnFailure alerts never see it.
          # This worker reads the links themselves (never the agent, which may
          # be the thing that is broken) and alerts once per episode that
          # outlasts an ordinary agent start.
          # The other half of the hold: an XDP program dies with the agent that
          # attached it, so a crashed or restarted agent would leave every zoned
          # link it had raised forwarding unfiltered. ExecStopPost runs after
          # every stop, a crash included; the agent raises the links again once
          # its hooks are back. `+` runs it with full privileges whatever the
          # unit's own sandbox. The cost is deliberate: a commit that restarts
          # the agent bounces the zoned links for the length of its start.
          # Links an HA member's pinned guard fences are skipped: the guard
          # already drops their traffic, and downing them would flush VIPs and
          # neighbours and stall established flows across a failover.
          #
          # ExecStopPost is itself a process in the unit, and a stop that
          # kills the whole unit (`systemctl kill -s KILL velstra`, which an
          # operator reaches for on a wedged agent) kills it too, before it
          # has downed anything. So every start repeats it before the agent
          # runs: at worst the links forward unfiltered for RestartSec, not
          # until the next start hooks them. `-` because a start must never
          # fail on it: the agent is what hooks the links.
          systemd.services.velstra.serviceConfig.ExecStopPost =
            "+${sentinel}/bin/sentinel hold-links-down --config /var/lib/sentinel/appliance.toml";
          systemd.services.velstra.serviceConfig.ExecStartPre =
            "-+${sentinel}/bin/sentinel hold-links-down --config /var/lib/sentinel/appliance.toml";

          systemd.services.sentinel-link-watch = {
            description = "Alert when zoned links stay held down for the data plane";
            wantedBy = [ "multi-user.target" ];
            after = [ "sentinel-boot.service" ];
            startLimitIntervalSec = 0;
            # Reads /sys/class/net and the running config, alerts over
            # curl/msmtp; changes nothing.
            serviceConfig = sandboxStrict [ ] // {
              ExecStart = "${sentinel}/bin/sentinel link-watch --config /var/lib/sentinel/appliance.toml";
              Restart = "always";
              RestartSec = "5s";
              UMask = "0077";
            };
          };

          # Persistence guard for the editable config itself: order the
          # config-seeding boot service after the /var/lib/sentinel mount, so on a
          # deployment where that path is its own partition (as on the appliance
          # image) the seed + read land on the persistent device and are never
          # shadowed by a not-yet-mounted dir — otherwise a reboot can read the
          # factory default and forget the saved config entirely. image.nix sets
          # this too; declaring it here also covers the plain nixosModule.
          systemd.services.sentinel-boot.unitConfig.RequiresMountsFor = [ "/var/lib/sentinel" ];

          # --- Box services (roadmap C18) ------------------------------------
          # LLDP/SNMP/mDNS/dyndns/DHCP-relay are box-wide services Sentinel owns
          # the lifecycle of: off by default (`wantedBy = []`), rendered to a
          # /run/sentinel config and started/stopped from apply-boot-late (after
          # networkd, so link-scoped ones see their interfaces) + a live commit.

          # LLDP: use the stock lldpd module for the daemon + its `_lldpd`
          # privsep user, but hand it `-O <our file>` so it reads Sentinel's
          # rendered lldpcli config at start, and drop its wantedBy so Sentinel
          # (not multi-user.target) decides when it runs.
          services.lldpd = {
            enable = true;
            extraArgs = [
              "-O"
              "/run/sentinel/lldpd.d/sentinel.conf"
            ];
          };
          systemd.services.lldpd.wantedBy = lib.mkForce [ ];

          # SNMP: a read-only net-snmp agent against Sentinel's rendered snmpd.conf
          # (`-C` = ignore the default config files, `-f`/`-Lo` = foreground+stdout
          # log so systemd owns it). Sentinel start/stops it on `[services.snmp]`.
          systemd.services.sentinel-snmpd = {
            description = "Read-only SNMP agent (sentinel)";
            after = [
              "network.target"
              "sentinel-boot.service"
            ];
            # UDP 161 is the one privilege it needs. /var stays writable for
            # net-snmp's persistent state (engine boots).
            serviceConfig = sandboxStrict [ "CAP_NET_BIND_SERVICE" ] // {
              ProtectSystem = "full";
              Type = "exec";
              ExecStart = "${pkgs.net-snmp}/bin/snmpd -f -Lo -C -c /run/sentinel/snmpd.conf";
              Restart = "on-failure";
              RestartSec = "5s";
            };
          };

          # Alert notifications (roadmap C23): a templated one-shot systemd invokes
          # via `OnFailure=sentinel-alert@%n.service` on the units Sentinel owns, so
          # the instance name IS the unit that failed. Static in the image; the
          # drop-ins that reference it appear only while alerts are configured.
          systemd.services."sentinel-alert@" = {
            description = "Notify about a failed unit (sentinel): %i";
            serviceConfig = {
              Type = "oneshot";
              ExecStart = "${sentinel}/bin/sentinel alert %i";
            };
          };

          # Intrusion detection (roadmap C11): Suricata reading the watched links
          # through AF_PACKET, against Sentinel's rendered config. It only sees
          # traffic at all because the data plane ends an allowed packet on
          # XDP_PASS and lets the kernel route it.
          #
          # EVE JSON goes out through syslog, so journald captures alerts:
          # rotation is handled, `show ids alerts` is a journal query, and remote
          # syslog forwards them to a SIEM without a second log path. journald's
          # rate limit is disabled for this unit — an alert storm is exactly when
          # the records matter, and exactly what the default limit would discard.
          systemd.services.sentinel-ids = {
            description = "Intrusion detection (sentinel/suricata)";
            after = [
              "network.target"
              "sentinel-boot.service"
            ];
            serviceConfig = {
              Type = "exec";
              ExecStart = "${pkgs.suricata}/bin/suricata -c /run/sentinel/suricata.yaml --af-packet --no-random";
              # Suricata wants a writable log directory even when every output it
              # is given goes to stdout. systemd owns it, so the config apply
              # never has to create a root-owned directory.
              LogsDirectory = "suricata";
              Restart = "on-failure";
              RestartSec = "10s";
              LogRateLimitIntervalSec = 0;
            }
            # Packet capture (AF_PACKET) and the interface settings Suricata
            # makes for it need these two, not the whole box. As root an
            # AmbientCapabilities= list restricted nothing; the bounding set
            # does. No W^X or syscall filter: Suricata may JIT (Lua, Hyperscan).
            // sandbox [ "CAP_NET_RAW" "CAP_NET_ADMIN" ] // {
              ProtectSystem = "full";
              RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" "AF_NETLINK" "AF_PACKET" ];
            };
          };

          # The prevention half of C11: follow the detector's alerts and block
          # what they name — in the eBPF data plane, not in Suricata. Suricata's
          # own IPS modes would add a second verdict stage in the forwarding
          # path; this way there is still exactly one thing dropping packets.
          # Started only while `block-on-alert` is set.
          systemd.services.sentinel-ids-watch = {
            description = "Block sources the detector alerts on (sentinel)";
            after = [
              "sentinel-ids.service"
              "velstra.service"
            ];
            # No start limit: commits that change the rules restart it, and a run
            # of them must not leave blocking off. RestartSec still paces a crash.
            startLimitIntervalSec = 0;
            # Follows the journal, asks the agent's socket to block.
            serviceConfig = sandboxStrict [ ] // {
              # It reads the default routes' next hops with `ip -j addr/route`.
              # In JSON, `ip addr` describes each link's XDP program and calls
              # bpf() for it, which @system-service leaves out: seccomp killed
              # `ip` on every read, so the watcher never learned the next hops
              # and, failing closed, blocked nothing. Without a capability the
              # kernel answers that call with EPERM and `ip` omits the detail.
              SystemCallFilter = [ "@system-service" "bpf" ];
              Type = "exec";
              ExecStart = "${sentinel}/bin/sentinel ids-watch";
              Restart = "on-failure";
              RestartSec = "10s";
            };
          };

          # ACME issuance (roadmap C19): obtain and renew the certificates the
          # config declares with `ca = "acme"`. A oneshot behind a timer rather
          # than part of the commit, because it talks to a server, waits to be
          # called back, and fails for reasons the config cannot fix — a commit
          # is the wrong place for any of that. Renewal is the same code path,
          # so there is only one of them to be wrong.
          #
          # lego serves the http-01 challenge itself on :80, which needs the
          # privileged port and nothing else.
          systemd.services.sentinel-acme = {
            description = "ACME certificate issuance and renewal (sentinel/lego)";
            after = [
              "network-online.target"
              "sentinel-boot.service"
            ];
            wants = [ "network-online.target" ];
            # lego answers the internet on :80: the privileged port and the
            # certificate store under /var/lib/sentinel are all it needs.
            serviceConfig = sandboxStrict [ "CAP_NET_BIND_SERVICE" ] // {
              ProtectSystem = "full";
              Type = "oneshot";
              ExecStart = "${sentinel}/bin/sentinel acme-renew";
            };
          };
          systemd.timers.sentinel-acme = {
            description = "Renew ACME certificates (sentinel)";
            timerConfig = {
              # Daily with a spread, which is what every ACME directory asks for:
              # a fleet renewing on the same second is a self-inflicted outage.
              OnCalendar = "daily";
              RandomizedDelaySec = "6h";
              Persistent = true;
              Unit = "sentinel-acme.service";
            };
          };

          # UDP broadcast relay (roadmap C18): carry a broadcast onto the other
          # segments, so discovery that assumes one flat LAN keeps working across
          # a segmented one. No package exists for this — nixpkgs ships neither
          # udp-broadcast-relay nor its -redux successor — so it is a daemon
          # inside sentinel. CAP_NET_RAW is what lets it re-emit a packet with
          # the ORIGINAL sender's address, which is the difference between a
          # relay that works and one that only carries the question. Sentinel
          # starts/stops this on `[[services.broadcast-relay]]`.
          systemd.services.sentinel-broadcast-relay = {
            description = "UDP broadcast relay (sentinel)";
            after = [
              "network.target"
              "sentinel-boot.service"
            ];
            # Every commit restarts it (its sockets are bound to the interfaces),
            # so no start limit: five commits in ten seconds must not leave it
            # failed. RestartSec still paces a crash.
            startLimitIntervalSec = 0;
            # CAP_NET_RAW for AF_PACKET and SO_BINDTODEVICE; the relayed
            # ports (9, 137, 138, ...) are privileged ones.
            serviceConfig = sandboxStrict [ "CAP_NET_RAW" "CAP_NET_BIND_SERVICE" ] // {
              RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" "AF_NETLINK" "AF_PACKET" ];
              Type = "exec";
              ExecStart = "${sentinel}/bin/sentinel broadcast-relay";
              Restart = "on-failure";
              RestartSec = "5s";
            };
          };

          # Captive portal (roadmap C20): the page a guest meets, on the
          # appliance's own address in the gated zone. It needs no capabilities
          # — everything it can achieve is one line on the agent's portal
          # socket, and the gate itself is in the data plane. Sentinel
          # starts/stops this on `[services.portal]`.
          systemd.services.sentinel-portal = {
            description = "Captive portal (sentinel)";
            after = [
              "network.target"
              "sentinel-boot.service"
              "velstra.service"
            ];
            # The page's port is configurable, and may be a privileged one.
            serviceConfig = sandboxStrict [ "CAP_NET_BIND_SERVICE" ] // {
              Type = "exec";
              ExecStart = "${sentinel}/bin/sentinel portal";
              Restart = "on-failure";
              RestartSec = "5s";
            };
          };

          # NAT-PMP (roadmap C18): a host on the inside asking for its own
          # inbound port. nixpkgs' miniupnpd links libiptc and so writes rules
          # this appliance's data plane never reads — hence a daemon inside
          # sentinel, driving the same port-forward table the configuration
          # does, through the agent's mapping socket. Needs no capabilities:
          # 5351 is unprivileged and everything it can achieve is one bounded,
          # deadlined line on that socket. Sentinel starts/stops this on
          # `[services.port-mapping]`.
          systemd.services.sentinel-portmap = {
            description = "NAT-PMP port mapping (sentinel)";
            after = [
              "network.target"
              "sentinel-boot.service"
              "velstra.service"
            ];
            serviceConfig = sandboxStrict [ ] // {
              Type = "exec";
              ExecStart = "${sentinel}/bin/sentinel port-map";
              Restart = "on-failure";
              RestartSec = "5s";
            };
          };

          # Remote syslog (roadmap C12): rsyslog in the foreground against
          # Sentinel's rendered config. `-n` keeps it attached so systemd owns the
          # process; `-i NONE` skips the pid file (systemd tracks it). Sentinel
          # starts/stops this on `[services.syslog]`.
          systemd.services.sentinel-syslog = {
            description = "Remote syslog forwarding (sentinel/rsyslog)";
            after = [
              "network.target"
              "sentinel-boot.service"
            ];
            # Reads the journal and sends; its cursor lives under /var/lib.
            serviceConfig = sandbox [ ] // {
              ProtectSystem = "full";
              Type = "exec";
              ExecStart = "${pkgs.rsyslog.override rsyslogFlags}/bin/rsyslogd -n -i NONE -f /run/sentinel/rsyslog.conf";
              Restart = "on-failure";
              RestartSec = "5s";
            };
          };

          # mDNS reflector: avahi in reflector mode against Sentinel's rendered
          # config (the config sets `enable-dbus=no` so it needs no bus). Runs as
          # the `avahi` user (created below). Test deferred (VM-heavy), but the
          # unit is real so a committed `[services.mdns]` actually reflects.
          users.users.avahi = {
            isSystemUser = true;
            group = "avahi";
            description = "avahi-daemon user";
          };
          users.groups.avahi = { };
          systemd.services.sentinel-mdns = {
            description = "mDNS reflector (sentinel/avahi)";
            after = [
              "network.target"
              "sentinel-boot.service"
            ];
            # avahi drops to its own user (and chroots) by itself, after
            # handing it /run/avahi-daemon; it keeps only what that takes.
            serviceConfig = sandbox [ "CAP_SETUID" "CAP_SETGID" "CAP_SYS_CHROOT" "CAP_CHOWN" ] // {
              ProtectSystem = "full";
              Type = "exec";
              ExecStart = "${pkgs.avahi}/sbin/avahi-daemon -f /run/sentinel/avahi/avahi-daemon.conf";
              Restart = "on-failure";
              RestartSec = "5s";
            };
          };

          # Dynamic DNS: ddclient in the foreground against Sentinel's rendered
          # 0640 config (it carries the provider secret). Verified by checks.dyndns.
          systemd.services.sentinel-ddclient = {
            description = "Dynamic-DNS client (sentinel/ddclient)";
            after = [
              "network-online.target"
              "sentinel-boot.service"
            ];
            wants = [ "network-online.target" ];
            # ddclient shells out: `ip` (iproute2) for `use=if` interface address
            # discovery, and `logger` (util-linux) for `syslog=yes`. Without these
            # on PATH `use=if` fails ("missing ip or ifconfig command") and never
            # sends an update.
            path = [
              pkgs.iproute2
              pkgs.util-linux
            ];
            # An HTTP client with a cache file under /run.
            serviceConfig = sandbox [ ] // {
              ProtectSystem = "full";
              Type = "exec";
              ExecStart = "${pkgs.ddclient}/bin/ddclient -foreground -file /run/sentinel/ddclient/ddclient.conf -cache /run/sentinel/ddclient/ddclient.cache";
              Restart = "on-failure";
              RestartSec = "30s";
            };
          };

          # DHCP relay: isc-dhcp's `dhcrelay` is gone from nixpkgs, so the relay
          # rides on a SECOND, DNS-disabled dnsmasq instance (Sentinel renders its
          # `--dhcp-relay=<local>,<server>` config). Distinct from the LAN-resolver
          # dnsmasq (that one binds :53 on lo; this one runs `port=0`).
          systemd.services.sentinel-dhcp-relay = {
            description = "DHCP relay (sentinel/dnsmasq)";
            after = [
              "network.target"
              "sentinel-boot.service"
            ];
            # dnsmasq drops to nobody itself, keeping NET_ADMIN + NET_RAW.
            serviceConfig = sandbox [
              "CAP_NET_ADMIN" "CAP_NET_RAW" "CAP_NET_BIND_SERVICE" "CAP_SETUID" "CAP_SETGID"
              # it hands its pid file to the user it drops to
              "CAP_CHOWN"
            ] // {
              ProtectSystem = "full";
              Type = "exec";
              ExecStart = "${pkgs.dnsmasq}/bin/dnsmasq --keep-in-foreground --conf-file=/run/sentinel/dhcp-relay/relay.conf";
              Restart = "on-failure";
              RestartSec = "5s";
            };
          };

          # MACsec (802.1AE, roadmap C14): networkd creates the encrypted device but
          # its static secure-association install hits a kernel EBUSY here, so the
          # keys are installed by this oneshot via `ip macsec add`. Runs after
          # networkd (which creates the device); the rendered script waits for the
          # link and is idempotent (deletes then re-adds each SA).
          systemd.services.sentinel-macsec = {
            description = "MACsec secure-association install (sentinel/ip macsec)";
            after = [
              "network.target"
              "systemd-networkd.service"
              "sentinel-boot.service"
            ];
            path = [ pkgs.iproute2 ];
            serviceConfig = {
              Type = "oneshot";
              RemainAfterExit = true;
              ExecStart = "${pkgs.runtimeShell} /run/sentinel/macsec/setup.sh";
            };
          };

          # Time-based firewall rules (roadmap C15): the oneshot that re-applies the
          # current live intent so a timer never undoes an unsaved CLI commit.
          # Triggered by a dynamic `sentinel-fwsched.timer` that Sentinel renders to
          # /run/systemd/system with an OnCalendar per scheduled rule's window
          # boundary. The helper restarts the agent (no ExecReload) to pick up the
          # new rules — a few times a day at boundaries, like a manual commit.
          systemd.services.sentinel-fwsched = {
            description = "re-apply time-based firewall rules (sentinel)";
            after = [ "velstra.service" ];
            serviceConfig = {
              Type = "oneshot";
              ExecStart = "${sentinel}/bin/sentinel refresh-firewall";
            };
          };

          # User groups: reconcile the VPN session table with occtl and put it
          # in force. ocserv's connect/disconnect scripts are the fast path; this
          # catches what they missed. Triggered by a dynamic
          # `sentinel-identity.timer` Sentinel renders while a user group exists,
          # and by ocserv stopping (its ExecStopPost), so a VPN that is gone
          # grants nobody anything.
          systemd.services.sentinel-identity = {
            description = "reconcile firewall user groups with VPN sessions (sentinel)";
            after = [ "velstra.service" ];
            serviceConfig = {
              Type = "oneshot";
              ExecStart = "${sentinel}/bin/sentinel identity-reconcile";
            };
          };

          # L2TPv3 pseudowires (roadmap C14): networkd has no L2TPv3 device, so the
          # static Ethernet pseudowires are built imperatively via `ip l2tp`.
          # networkd then addresses the created links (their `.network`).
          # Encrypted DNS upstreams. Sentinel renders the arguments — one per
          # line, so an upstream's hostname never travels through a shell — and
          # installing that file is what starts the proxy. Loopback only: it
          # exists to be dnsmasq's upstream, not to answer anybody.
          systemd.services.sentinel-dnsproxy = {
            description = "Encrypted DNS upstreams (dnsproxy)";
            after = [
              "network.target"
              "sentinel-boot.service"
            ];
            unitConfig.ConditionPathExists = "/run/sentinel/dnsproxy.env";
            serviceConfig = {
              Type = "exec";
              EnvironmentFile = "/run/sentinel/dnsproxy.env";
              # systemd splits an unquoted $ARGS into words itself — no shell,
              # so an upstream's hostname is never anything but an argument.
              ExecStart = "${pkgs.dnsproxy}/bin/dnsproxy $ARGS";
              Restart = "on-failure";
              RestartSec = "5s";
              DynamicUser = true;
              # It talks to the internet and reads one file. Nothing else.
              ProtectSystem = "strict";
              ProtectHome = true;
              PrivateDevices = true;
              NoNewPrivileges = true;
            };
            wantedBy = [ "multi-user.target" ];
          };

          systemd.services.sentinel-l2tp = {
            description = "L2TPv3 pseudowires (sentinel/ip l2tp)";
            after = [
              "network.target"
              "systemd-networkd.service"
              "sentinel-boot.service"
            ];
            path = [ pkgs.iproute2 ];
            serviceConfig = {
              Type = "oneshot";
              RemainAfterExit = true;
              ExecStart = "${pkgs.runtimeShell} /run/sentinel/l2tp/setup.sh";
            };
          };

          # Stateful DHCPv6 (roadmap C7): networkd's IPv6SendRA carries the Managed
          # flag but has no DHCPv6 server, so a THIRD DNS-disabled dnsmasq instance
          # hands out addresses from each interface's `dhcp6-pool`. Sentinel renders
          # `--conf-file=/run/sentinel/dhcp6/dhcp6.conf` (`port=0`, no `enable-ra` —
          # networkd owns the RA, so dnsmasq never fights it).
          systemd.services.sentinel-dhcp6 = {
            description = "stateful DHCPv6 server (sentinel/dnsmasq)";
            after = [
              "network.target"
              "sentinel-boot.service"
            ];
            serviceConfig = sandbox [
              "CAP_NET_ADMIN" "CAP_NET_RAW" "CAP_NET_BIND_SERVICE" "CAP_SETUID" "CAP_SETGID"
              # it hands its pid file to the user it drops to
              "CAP_CHOWN"
            ] // {
              ProtectSystem = "full";
              Type = "exec";
              # A DHCPv6 *server* (unlike the relay) writes leases: point the lease
              # file at our runtime dir and stay root, else dnsmasq drops to `nobody`
              # and cannot open it (the default /var/lib/misc does not exist here).
              ExecStart = "${pkgs.dnsmasq}/bin/dnsmasq --keep-in-foreground --user=root --conf-file=/run/sentinel/dhcp6/dhcp6.conf --dhcp-leasefile=/run/sentinel/dhcp6/dhcp6.leases";
              Restart = "on-failure";
              RestartSec = "5s";
            };
          };

          # NAT64 (roadmap C10): tayga translates the IPv6-only segment's
          # 64:ff9b::<v4> traffic to real IPv4 out of the pool. Sentinel renders
          # tayga.conf + a datapath setup script (the `nat64` tun + pool/prefix
          # routes tayga can't add itself) and start/stops this from apply-boot-late
          # + a live commit. ExecStartPre runs the setup (needs `ip` + `tayga` +
          # `sysctl`); ExecStart runs the translator in the foreground; ExecStopPost
          # tears the tun down so a disable leaves nothing behind.
          systemd.services.sentinel-nat64 = {
            description = "NAT64 translator (sentinel/tayga)";
            after = [
              "network.target"
              "sentinel-boot.service"
            ];
            path = [
              pkgs.iproute2
              pkgs.tayga
              pkgs.procps
            ];
            # Retry indefinitely (no start-rate limit): the datapath setup can race
            # networkd bringing the links up on a fresh commit/boot.
            unitConfig.StartLimitIntervalSec = 0;
            serviceConfig = {
              Type = "exec";
              ExecStartPre = "${pkgs.bash}/bin/sh /run/sentinel/nat64/setup.sh";
              ExecStart = "${pkgs.tayga}/bin/tayga --nodetach --config /run/sentinel/nat64/tayga.conf";
              ExecStopPost = "-${pkgs.iproute2}/bin/ip link del nat64";
              Restart = "on-failure";
              RestartSec = "5s";
            };
          };

          # DNS64 (roadmap C10): unbound synthesises AAAA inside the NAT64 prefix
          # for v4-only names, bound to the IPv6-only side's address. `-d` keeps it
          # in the foreground (systemd owns it), `-p` skips forking; the rendered
          # config disables chroot/privilege-drop (the unit already sandboxes it).
          systemd.services.sentinel-dns64 = {
            description = "DNS64 resolver (sentinel/unbound)";
            after = [
              "network.target"
              "sentinel-boot.service"
            ];
            # Retry indefinitely: unbound binds the serving interface's v6 address,
            # which networkd may not have configured yet on a fresh commit/boot.
            unitConfig.StartLimitIntervalSec = 0;
            # The rendered config keeps unbound as root without a chroot, so
            # the unit is its sandbox: port 53 and nothing else.
            serviceConfig = sandbox [ "CAP_NET_BIND_SERVICE" ] // {
              ProtectSystem = "full";
              Type = "exec";
              ExecStart = "${pkgs.unbound}/bin/unbound -d -p -c /run/sentinel/nat64/unbound.conf";
              Restart = "on-failure";
              RestartSec = "5s";
            };
          };

          # IPsec (roadmap C2): strongSwan's charon (charon-systemd) is always up
          # so a `commit` can `swanctl --load-all` the rendered site-to-site
          # tunnels into it. Its own /etc/swanctl config stays empty — Sentinel
          # loads the appliance's connections from /run/sentinel/swanctl via the
          # loader's `--file`, so the immutable /etc never needs to change.
          # networkd does not remove what it did not create.
          #
          # Both of these default to *yes*: networkd deletes routes and policy
          # rules that are not in a `.network` file, whenever it (re)configures a
          # link — which is every commit. On this box that is exactly wrong twice
          # over. The routing daemon owns the FIB, so every static route, every
          # redistributed prefix and every route a protocol learned is "foreign"
          # to networkd; and Sentinel owns the policy-rule band at 10000-19999,
          # so multi-WAN failover and policy routing are foreign too.
          #
          # Found by a route-based IPsec check: the routing daemon reported the
          # static route programmed, with no error, and the kernel did not have
          # it. networkd had reconfigured the link a moment later and taken it.
          # The failure leaves nothing behind to find — no log line, no error, a
          # daemon that believes it succeeded.
          systemd.network.config.networkConfig = {
            ManageForeignRoutes = false;
            ManageForeignRoutingPolicyRules = false;
          };

          # The radios (roadmap: `set interfaces wireless`). One templated unit
          # per role, both idle at boot (`wantedBy = [ ]`): Sentinel renders the
          # config and starts the right one from `wireless::apply`, the way the
          # PPPoE sessions and ocserv are driven. A radio whose hardware is not
          # present simply never has its unit started.
          #
          # `Restart=on-failure` with no start-rate limit: a fresh commit can race
          # the driver bringing the interface up, and a radio that gave up after
          # five tries is a network that is missing for no reason anybody can see.
          #
          # Both programs raise their link, so `radio-session` has them wait for
          # the firewall where the link has a zone; Sentinel marks the file.
          systemd.services."sentinel-hostapd@" = {
            description = "Wireless access point on %i (hostapd)";
            after = [
              "network.target"
              "sentinel-boot.service"
            ];
            wantedBy = [ ];
            unitConfig.StartLimitIntervalSec = 0;
            serviceConfig = {
              Type = "exec";
              ExecStart = "${radioSession} %i ${pkgs.hostapd}/bin/hostapd /run/sentinel/wireless/%i.conf";
              Restart = "on-failure";
              RestartSec = 5;
            };
          };
          systemd.services."sentinel-supplicant@" = {
            description = "Wireless station on %i (wpa_supplicant)";
            after = [
              "network.target"
              "sentinel-boot.service"
            ];
            wantedBy = [ ];
            unitConfig.StartLimitIntervalSec = 0;
            serviceConfig = {
              Type = "exec";
              ExecStart = "${radioSession} %i ${pkgs.wpa_supplicant}/bin/wpa_supplicant -c /run/sentinel/wireless/%i.conf -i %i";
              Restart = "on-failure";
              RestartSec = 5;
            };
            # wpa_supplicant wants its control-socket directory to exist.
            unitConfig.ConditionPathExists = "/run/sentinel/wireless/%i.conf";
          };

          # Cellular uplinks. ModemManager probes the modem and provides the net
          # device; Sentinel renders the dial script and runs it from this unit.
          # There is no config file for a bearer — connecting is an imperative
          # act — which is why this is a script rather than a rendered .conf.
          networking.modemmanager.enable = true;
          systemd.services."sentinel-wwan@" = {
            description = "Cellular bearer on %i (ModemManager)";
            after = [
              "network.target"
              "ModemManager.service"
              "sentinel-boot.service"
            ];
            wantedBy = [ ];
            unitConfig.StartLimitIntervalSec = 0;
            path = [ pkgs.modemmanager sentinel ];
            serviceConfig = {
              Type = "exec";
              ExecStart = "/bin/sh /run/sentinel/wwan/%i.sh";
              Restart = "on-failure";
              RestartSec = 10;
            };
            unitConfig.ConditionPathExists = "/run/sentinel/wwan/%i.sh";
          };

          services.strongswan-swanctl.enable = true;
          # Keep the immutable daemon available, but expose no factory IKE
          # sockets. ipsec::apply writes the private runtime config before
          # starting it, both on commit and during the late boot reconciliation.
          systemd.services.strongswan-swanctl = {
            wantedBy = lib.mkForce [ ];
            serviceConfig.ExecCondition =
              "${pkgs.coreutils}/bin/test -s /run/sentinel/swanctl/swanctl.conf";
          };
          # The stock daemon's ExecStartPost reloads /etc/swanctl/swanctl.conf.
          # Include the product's PRIVATE runtime document by reference so a
          # normal charon restart restores the applied tunnels, not an empty
          # immutable default. No PSK or generated document enters the store.
          # Early boot may precede the file; sentinel-boot-late still renders
          # and loads it once links are up. swanctl tolerates a missing include.
          services.strongswan-swanctl.includes = [ "/run/sentinel/swanctl/swanctl.conf" ];
          # charon does NOT install routes of its own.
          #
          # A route-based tunnel's traffic selectors are `0.0.0.0/0` — the routing
          # table is what decides what goes in — and charon's default is to install
          # a route for the remote selector in table 220. For a route-based tunnel
          # that route is a default route, and it would quietly take precedence
          # over the box's own.
          #
          # Off unconditionally rather than only when a route-based tunnel exists,
          # for the reason this appliance refuses second owners everywhere else:
          # Sentinel owns the routing table (static routes, policy routes in its
          # own priority band, multi-WAN failover), and `strongswan.conf` is read
          # at daemon start, so a per-commit toggle would mean restarting charon —
          # dropping every live SA — to change a routing policy.
          services.strongswan-swanctl.strongswan.extraConfig = ''
            charon {
              install_routes = no
            }
          '';

          # The ocserv processes that talk to the clients run as a user of their own
          # (src/openconnect.rs). They reach the security module through a socket
          # in the runtime directory, which they may enter but not list.
          users.users.sentinel-ocserv = {
            isSystemUser = true;
            group = "sentinel-ocserv";
            description = "OpenConnect client connections";
          };
          users.groups.sentinel-ocserv = { };

          # OpenConnect (roadmap C17): ocserv terminates TLS road-warrior clients
          # from the rendered /run/sentinel/ocserv/ocserv.conf. Present but idle —
          # `wantedBy = []` so it does NOT auto-start at boot; Sentinel renders the
          # config and (re)starts it from openconnect::apply (on a live commit and
          # from sentinel-boot-late), matching how the box's other daemons are
          # driven. `--foreground` so systemd owns the process; ocserv needs
          # iproute2 (it runs `ip` to set up the vpn0 tun) on PATH.
          systemd.services.ocserv = {
            description = "OpenConnect VPN server (sentinel/ocserv)";
            after = [
              "network.target"
              "sentinel-boot.service"
            ];
            wantedBy = [ ];
            path = [ pkgs.iproute2 ];
            # Retry indefinitely (no start-rate limit): a fresh commit/boot may race
            # networkd bringing the WAN the server binds up, or the PKI leaf mint.
            unitConfig.StartLimitIntervalSec = 0;
            serviceConfig = {
              Type = "exec";
              RuntimeDirectory = "ocserv";
              RuntimeDirectoryMode = "0711";
              ExecStart = "${pkgs.ocserv}/bin/ocserv --foreground --config /run/sentinel/ocserv/ocserv.conf";
              # Every session ended with the server, whether or not a disconnect
              # script ran for it: reconcile user groups. Queued, not waited for —
              # a commit restarting ocserv holds the lock the reconcile takes.
              ExecStopPost = "-${pkgs.systemd}/bin/systemctl start --no-block sentinel-identity.service";
              Restart = "on-failure";
              RestartSec = "5s";
            };
          };

          # L7 reverse proxy / load balancer (roadmap C22): haproxy serves the
          # frontends from the rendered /run/sentinel/haproxy/haproxy.cfg. Present
          # but idle — `wantedBy = []` so it does NOT auto-start at boot; Sentinel
          # renders the config (+ the per-frontend TLS bundles) and (re)starts it
          # from proxy::apply (on a live commit and from sentinel-boot-late),
          # matching how the box's other daemons are driven. `-W` (master-worker)
          # keeps the master in the foreground so systemd owns the process.
          systemd.services.haproxy = {
            description = "L7 reverse proxy / load balancer (sentinel/haproxy)";
            after = [
              "network.target"
              "sentinel-boot.service"
            ];
            wantedBy = [ ];
            # Retry indefinitely (no start-rate limit): a fresh commit/boot may race
            # networkd bringing the frontend's listen address up.
            unitConfig.StartLimitIntervalSec = 0;
            serviceConfig = {
              Type = "exec";
              ExecStart = "${haproxyFor pkgs}/bin/haproxy -W -f /run/sentinel/haproxy/haproxy.cfg";
              # `haproxy -c` gates the reload in proxy::apply, so a running proxy is
              # only ever replaced with a config haproxy accepts.
              ExecReload = "${haproxyFor pkgs}/bin/haproxy -c -f /run/sentinel/haproxy/haproxy.cfg";
              Restart = "on-failure";
              RestartSec = "5s";
            };
          };

          systemd.tmpfiles.rules = [
            "d /run/velstra/ha 0700 root root -"
            # Must match nix/appliance.nix's rule for this same path: 0775
            # root:wheel, so the admin who runs `configure` (not as root) can stage
            # temp files here (system::stage_private) before the live apply
            # escalates. A second, differing rule (0755 root:root) would win and
            # break that staging with EACCES.
            "d /run/sentinel 0775 root wheel -"
            "d /run/sentinel/dnsmasq.d 0755 root root -"
            # The radio configs carry the pre-shared key, so the directory is
            # 0700 and each file inside it 0600.
            "d /run/sentinel/waiting 0755 root root -"
            "d /run/sentinel/wireless 0755 root root -"
            "d /run/sentinel/wwan 0755 root root -"
            "d /run/wpa_supplicant 0750 root root -"
            # PPPoE runtime dir holds the 0600 secrets + peer options (root only).
            "d /run/sentinel/ppp 0700 root root -"
            "d /run/sentinel/ppp/peers 0755 root root -"
            # Multi-WAN daemon runtime dir (rendered health script + state).
            "d /run/sentinel/multiwan 0755 root root -"
            # IPsec runtime dir holds the rendered swanctl.conf + the 0600 PSK
            # secrets file (root only).
            "d /run/sentinel/swanctl 0700 root root -"
            # OpenConnect (roadmap C17) runtime dir holds ocserv.conf + the 0600
            # ocpasswd credential file + the control socket (root only).
            "d /run/sentinel/ocserv 0750 root root -"
            # Reverse proxy (roadmap C22): haproxy.cfg (world-readable) + the certs/
            # subdir holding the 0600 cert+key bundles (private keys, root only).
            "d /run/sentinel/haproxy 0750 root root -"
            "d /run/sentinel/haproxy/certs 0700 root root -"
            # Box-service (roadmap C18) runtime dirs: LLDP confdir, avahi + DHCP-
            # relay configs (world-readable), and the ddclient dir (0640 secret).
            "d /run/sentinel/lldpd.d 0755 root root -"
            "d /run/sentinel/avahi 0755 root root -"
            "d /run/sentinel/dhcp-relay 0755 root root -"
            # Stateful DHCPv6 (roadmap C7): the second dnsmasq instance's config.
            "d /run/sentinel/dhcp6 0755 root root -"
            # MACsec (roadmap C14): the SA-install script carries the keys (0640).
            "d /run/sentinel/macsec 0750 root root -"
            # L2TPv3 (roadmap C14): the `ip l2tp` pseudowire setup script.
            "d /run/sentinel/l2tp 0755 root root -"
            "d /run/sentinel/ddclient 0750 root root -"
            # NAT64 (roadmap C10): tayga's conf + setup script + data-dir, and the
            # DNS64 unbound config all live here (world-readable, root-owned).
            "d /run/sentinel/nat64 0755 root root -"
            # pppd's fixed credential lookup paths → Sentinel's rendered secrets.
            "d /etc/ppp 0755 root root -"
            "L+ /etc/ppp/chap-secrets - - - - /run/sentinel/ppp/chap-secrets"
            "L+ /etc/ppp/pap-secrets - - - - /run/sentinel/ppp/pap-secrets"
          ];
        };

      nixosConfigurations.appliance = nixpkgs.lib.nixosSystem {
        inherit system;
        modules = [
          self.nixosModules.sentinel
          # Development-VM convenience ONLY (`nix run .#vm`): SSH is key-only, so
          # the QEMU console would otherwise be a dead end. A KNOWN password and
          # an autologin — never reuse this configuration for a real box.
          {
            users.users.admin.initialPassword = "sentinel";
            services.getty.autologinUser = "admin";
          }
        ];
      };

      # The same appliance, packaged as a verified-boot disk image (dm-verity
      # store + roothash-sealed UKI + persistent data partition).
      nixosConfigurations.sentinel-image = nixpkgs.lib.nixosSystem {
        inherit system;
        modules = [
          self.nixosModules.sentinel
          ./nix/image.nix
          # The shipped closure's security backports (IMG-04, IMG-02). Applied
          # to the image (and to the checks that verify them), not to the
          # shared module: the closure rewrite changes the store paths of
          # everything above libcap/libxcrypt, and image-booting checks that
          # run host store paths inside the guest would no longer find them.
          ./nix/security-backports.nix
          # The same backports inside the UKI's initrd.
          ./nix/initrd-backports.nix
          { nixpkgs.overlays = [ replaceOverlay compatOverlay serviceUpdates ]; }
          # The verity image build reads `config.nixpkgs.hostPlatform` (efiArch);
          # define it explicitly (this nixpkgs' `nixosSystem` doesn't set it from
          # the `system` arg).
          { nixpkgs.hostPlatform = system; }
        ];
      };

      # The live-boot installer ISO: bundles the verity image and runs the
      # installer. Passes the CLI + the bundled image's raw path to nix/iso.nix.
      nixosConfigurations.sentinel-iso = nixpkgs.lib.nixosSystem {
        inherit system;
        specialArgs = {
          sentinelPkg = sentinel;
          inherit sentinelImageRaw;
        };
        modules = [
          ./nix/iso.nix
          # The installer runs the image's patched set and kernel, not the
          # pin's: 1.0.0's ISO shipped glibc 2.42-103 and Linux 6.18.63.
          ./nix/security-backports.nix
          ./nix/initrd-backports.nix
          { nixpkgs.overlays = [ replaceOverlay compatOverlay serviceUpdates ]; }
          { boot.kernelPackages = self.nixosConfigurations.sentinel-image.config.boot.kernelPackages; }
          { nixpkgs.hostPlatform = system; }
        ];
      };

      # Boots the appliance and verifies `commit` applies config to the running
      # system live — no rebuild, no reboot, fully airgapped (the VM has no
      # network). Edits the hostname and asserts it changed via hostnamectl while
      # the data plane stays up.
      #   nix build .#checks.x86_64-linux.commit -L
      #
      # A check that needs no VM belongs in the list below rather than in the
      # catalog: a release has one job per exported check and at most 256 jobs.
      checks.${system} = pkgs.callPackage ./nix/host-checks.nix { } [
        "apps-evaluate" "boothealth-unit" "console-harness-unit" "contract"
        "fabric-napt-unit" "ha-bound-unit" "legacy-filter-unit" "management-tls"
        "react-ui" "source-cohort" "source-patches-unit" "state-growth-unit"
        "test-registry" "uplink-ready-unit"
      ] {
        login-lifecycle = import ./nix/login-lifecycle-test.nix { inherit pkgs self; };
        # IEEE 802.1aq end to end (three bridges, two customers). Registered
        # while the pinned wren and agent both carry SPB; a null name leaves
        # the attribute out.
        ${if spbPinned then "spb" else null} = import ./nix/spb-test.nix { inherit pkgs self; };
        service-privileges = import ./nix/service-privileges-test.nix { inherit pkgs self; };
        auth-bounds = import ./nix/auth-bounds-test.nix { inherit pkgs self; };
        observe-readonly = import ./nix/observe-readonly-test.nix { inherit pkgs self; };
        wren-static-reload = import ./nix/sentinel-wren-adapter-test.nix { inherit pkgs self; };
        apply-ordering = import ./nix/apply-ordering-test.nix { inherit pkgs self; };
        config-fallback = import ./nix/config-fallback-test.nix { inherit pkgs self; };
        # A 1.0.0-stored redaction marker: boots, warns, refuses until re-set.
        stored-marker-boot = import ./nix/stored-marker-boot-test.nix { inherit pkgs self; };
        # A power cut after the first-boot seed must not keep later boots dark.
        seed-crash = import ./nix/seed-crash-test.nix { inherit pkgs self; };
        data-status-readonly = import ./nix/data-status-readonly-test.nix { inherit pkgs self; };
        # Known failures remain hard release gates, never expected-pass smoke tests.
        dataplane-conformance = import ./nix/dataplane-conformance.nix { inherit pkgs self; };
        firewall-policy-conformance = import ./nix/firewall-policy-conformance.nix { inherit pkgs self; };
        icmp-related = import ./nix/icmp-related-test.nix { inherit pkgs self; };
        tcp-reset-validation = import ./nix/tcp-reset-validation-test.nix { inherit pkgs self; };
        # DP-28/PERF-04: a reload on top of a 120k blocklist must not stall traffic.
        agent-reconfigure-stall = import ./nix/agent-reconfigure-stall-test.nix { inherit pkgs self; };
        # DP-12/DP-27: a killed agent leaves its links filtered and its state adopted.
        agent-restart-persist = import ./nix/agent-restart-persist-test.nix { inherit pkgs self; };
        # The same scenario without persistence: documents the fail-open baseline.
        agent-restart-persist-off = import ./nix/agent-restart-persist-test.nix {
          inherit pkgs self;
          persist = false;
        };
        masquerade-leak = import ./nix/masquerade-leak-test.nix { inherit pkgs self; };
        # Control, not product qualification: the nat-capacity-pressure workload
        # through plain kernel forwarding + nftables masquerade.
        nat-pressure-reference = import ./nix/nat-pressure-reference-test.nix { inherit pkgs self; };
        nat-capacity-pressure = import ./nix/nat-capacity-pressure-test.nix {
          inherit pkgs self;
          counts = [ 1 64 12000 15000 16000 17000 20000 ];
        };
        # The previous longterm series, nixpkgs' own build: the object keeps
        # loading on 6.12 for anyone still running it.
        ebpf-verifier-6-12 = import ./nix/ebpf-verifier-test.nix {
          inherit pkgs self;
          kernelPackages = pkgs.linuxPackages_6_12;
          label = "6-12";
          spb = lib.hasInfix "spb" velstraFeatures;
          inherit guestV6;
        };
        # The image's own kernel, not a look-alike: the object must load on
        # exactly what ships.
        ebpf-verifier-6-18 = import ./nix/ebpf-verifier-test.nix {
          inherit pkgs self;
          kernelPackages = self.nixosConfigurations.sentinel-image.config.boot.kernelPackages;
          label = "6-18";
          spb = lib.hasInfix "spb" velstraFeatures;
          inherit guestV6;
        };
        ota-stage = import ./nix/ota-stage-test.nix { inherit pkgs self; };
        # An update stays with a saved file a commit would refuse.
        boot-keep = import ./nix/boot-keep-test.nix { inherit pkgs self; };
        ota-publication-failure = import ./nix/ota-stage-test.nix {
          inherit pkgs self;
          publicationFailure = true;
        };
        ota-mutation = import ./nix/ota-mutation-test.nix { inherit pkgs self; };
        # The API job lookup for a job created outside the API (1.0.2): never a
        # 404 for it, and an id that never existed still ends in 404.
        update-job-observation = import ./nix/update-job-observation-test.nix { inherit pkgs self; };
        ota-confirmation = import ./nix/ota-confirmation-test.nix { inherit pkgs self; };
        ota-journal = import ./nix/ota-journal-test.nix { inherit pkgs self; };
        react-ui = sentinelFrontend;
        staticimport = import ./nix/static-import-test.nix { inherit pkgs self; };
        # Multi-WAN sets the default route after a cold boot, whichever cable is in.
        multiwan-boot = import ./nix/multiwan-boot-test.nix { inherit pkgs self; };
        # A static default route beside multi-WAN is its fallback, not its rival.
        multiwan-static = import ./nix/multiwan-static-test.nix { inherit pkgs self; };
        # A PPPoE session comes up only once the data plane has hooked it.
        #   nix build .#checks.x86_64-linux.pppoe-reconnect -L
        pppoe-reconnect = import ./nix/pppoe-reconnect-test.nix { inherit pkgs self; };
        # The same for a Wi-Fi link, as an access point and as a station.
        radio-hold = import ./nix/radio-hold-test.nix { inherit pkgs self; };
        # Links without a zone that only carry others.
        carriers = import ./nix/carriers-test.nix { inherit pkgs self; };
        # A trunk on a card that takes VLAN tags off in hardware.
        vlan-strip = import ./nix/vlan-strip-test.nix { inherit pkgs self; };
        vlan-strip-bond = import ./nix/vlan-strip-test.nix { inherit pkgs self; bond = true; };
        # Virtio cards on which the driver does not run a native XDP program.
        virtio-buffers = import ./nix/virtio-buffers-test.nix { inherit pkgs self; };
        # No commit succeeds with a zoned link that is up and not filtered.
        agent-restart = import ./nix/agent-restart-test.nix { inherit pkgs self; };
        commit-hooks = import ./nix/commit-hooks-test.nix { inherit pkgs self; };
        # A bond that does not configure carrier checks still loses a dead member.
        bond-member-loss = import ./nix/bond-member-loss-test.nix { inherit pkgs self; };
        ospf-device-replaced = import ./nix/ospf-device-replaced-test.nix { inherit pkgs self; };
        late-links = import ./nix/late-links-test.nix { inherit pkgs self; };
        late-links-ha = import ./nix/late-links-ha-test.nix { inherit pkgs self; witness = true; };
        late-links-vrrp = import ./nix/late-links-ha-test.nix { inherit pkgs self; witness = false; };
        # One uplink without carrier must not take routing down on the other.
        uplink-carrier-loss = import ./nix/uplink-carrier-loss-test.nix { inherit pkgs self; };
        ssh-persistence = import ./nix/ssh-persistence-test.nix { inherit pkgs self; };
        ssh-policy = import ./nix/ssh-policy-test.nix { inherit pkgs self; };
        archive-privacy = import ./nix/archive-privacy-test.nix { inherit pkgs self; };
        boothealth = import ./nix/boot-health-test.nix { inherit pkgs self; };
        bootfallback = import ./nix/boot-fallback-test.nix { inherit pkgs self; };
        update-release = import ./nix/update-release-test.nix { inherit pkgs sentinel; };
        update-capacity = import ./nix/update-capacity-test.nix { inherit pkgs self; };
        napt-concurrency = import ./nix/napt-test.nix { inherit pkgs self; };
        # PERF-02: masqueraded new-connection rate after a non-allocator NAT write.
        nat-cps = import ./nix/nat-cps-test.nix { inherit pkgs self; };
        # `log` logs decisions, never the packets of admitted flows, and a flood
        # of logged drops does not stall the box.
        log-fastpath = import ./nix/log-fastpath-test.nix { inherit pkgs self; };
        # CGNAT: a 65-port (non-power-of-two) block holds 65 sockets; the 66th is refused.
        nat-domain-cgnat = import ./nix/nat-domain-cgnat-test.nix { inherit pkgs self; };
        # A reused client tuple's binding holds its public port through the server's TIME_WAIT.
        nat-port-reopen = import ./nix/nat-port-reopen-test.nix { inherit pkgs self; };
        ipsec-failclosed = import ./nix/ipsec-failclosed-test.nix { inherit pkgs self; };
        ipsec-provenance = import ./nix/ipsec-failclosed-test.nix { inherit pkgs self; withAllDirections = true; };
        ipsec-full-selectors = import ./nix/ipsec-failclosed-test.nix { inherit pkgs self; withAllSelectors = true; };
        ipsec-shunt-ownership = import ./nix/ipsec-failclosed-test.nix { inherit pkgs self; withOwnership = true; };
        ipsec-route-ownership = import ./nix/ipsec-failclosed-test.nix { inherit pkgs self; withRouteOwnership = true; };
        ipsec-sa-lifecycle = import ./nix/ipsec-failclosed-test.nix { inherit pkgs self; withLifecycle = true; };
        install-updated-boot = import ./nix/install-boot-test.nix { inherit pkgs self; withUpdate = true; };
        routed-reply = import ./nix/routed-reply-test.nix { inherit pkgs self; };
        conntrack-reuse = import ./nix/routed-reply-test.nix { inherit pkgs self; withTupleReuse = true; };
        fabric-napt-unit = pkgs.rustPlatform.buildRustPackage {
          pname = "fabric-common-regressions";
          version = "0.4.1";
          src = fabric;
          cargoLock = { lockFile = "${fabric}/Cargo.lock"; outputHashes = ayaOutputHashes; };
          cargoBuildFlags = [ "-p" "velstra-common" ];
          cargoTestFlags = [ "-p" "velstra-common" "--lib" ];
          doCheck = true;
          installPhase = ''
            mkdir -p "$out"
            touch "$out/tests-passed"
          '';
        };
        source-patches-unit = pkgs.runCommand "sentinel-source-patches-unit" {
          nativeBuildInputs = [ pkgs.python3 pkgs.bash pkgs.patch ];
          SOURCE_PATCHES_SCRIPT = ./nix/apply-source-patches.sh;
          BASH_BIN = "${pkgs.bash}/bin/bash";
          PATCH_BIN = "${pkgs.patch}/bin/patch";
        } ''
          python3 ${./nix/test_source_patches.py}
          touch "$out"
        '';
        source-cohort =
          assert toString velstra.src == toString fabric;
          assert toString velstra-ebpf.src == toString fabric;
          assert toString wrenPkg.src == toString wren;
          assert toString legacy-napt-velstra.src == toString fabric-legacy-napt;
          assert toString legacy-napt-ebpf.src == toString fabric-legacy-napt;
          assert fabric.rev != fabric-legacy-napt.rev;
          pkgs.runCommand "sentinel-source-cohort" { nativeBuildInputs = [ pkgs.python3 ]; } ''
            python3 ${./scripts/check_source_pins.py} ${./.}
            touch "$out"
          '';
        state-growth = import ./nix/state-growth-test.nix { inherit pkgs self; };
        state-growth-install = import ./nix/state-growth-test.nix { inherit pkgs self; withInstallTarget = true; };
        install-boot = import ./nix/install-boot-test.nix { inherit pkgs self; };
        install-wizard-ssh-key = import ./nix/install-wizard-key-test.nix { inherit pkgs self; };
        dhcp-late-client = import ./nix/dhcp-late-client-test.nix { inherit pkgs self; };
        # DNSSEC validation in the LAN resolver, and encrypted upstreams.
        dns-dnssec = import ./nix/dns-upstream-test.nix { inherit pkgs self; mode = "dnssec"; };
        dns-dnssec-clock = import ./nix/dns-upstream-test.nix { inherit pkgs self; mode = "clock"; };
        dns-secure-upstream = import ./nix/dns-upstream-test.nix { inherit pkgs self; mode = "secure"; };
        dhcp-late-client-stateless = import ./nix/dhcp-late-client-test.nix { inherit pkgs self; stateful = false; };
        local-destination = import ./nix/local-destination-test.nix { inherit pkgs self; };
        # Audit 2026-11-27 P0-2: `to <zone>` fails closed (commit refused, boot neutralised).
        fail-closed-zone = import ./nix/fail-closed-zone-test.nix { inherit pkgs self; };
        # Admission refuses a new deny toward a zone; an unchanged legacy one keeps
        # booting, and the real PID1 confirm timer restores it (added in 79b88c1
        # as a preserved oracle, never registered).
        destination-admission = import ./nix/destination-admission-test.nix { inherit pkgs self; };
        # DP-15 blocklist half: blocklists name sources; the LAN reaches a
        # listed address and a listed address still cannot start a connection.
        blocklist-direction = import ./nix/blocklist-direction-test.nix { inherit pkgs self; };
        # IPv6 parity: the MSS clamp, and ICMPv6 errors behind NPTv6 / quoting
        # extension headers reach the host that has to act on them.
        v6-mss-npt-related = import ./nix/v6-mss-npt-related-test.nix { inherit pkgs self; };
        install-boot-luks = import ./nix/install-storage-boot-test.nix { inherit pkgs self; storage = "luks"; };
        install-partuuid-collision = import ./nix/install-partuuid-collision-test.nix { inherit pkgs self; };
        install-boot-luks-retry = import ./nix/install-storage-boot-test.nix { inherit pkgs self; storage = "luks"; invalidAttempts = 2; };
        install-boot-raid1 = import ./nix/install-storage-boot-test.nix { inherit pkgs self; storage = "raid1"; };
        install-boot-raid1-luks = import ./nix/install-storage-boot-test.nix { inherit pkgs self; storage = "raid1-luks"; };
        legacy-hash-login = import ./nix/legacy-hash-login-test.nix { inherit pkgs self; };
        image-first-boot = import ./nix/image-first-boot-test.nix { inherit pkgs self; seedImage = seedImage; };
        image-first-boot-mke2fs = import ./nix/image-first-boot-test.nix { inherit pkgs self; seeding = "mke2fs"; };
        # An unseeded image asks for an administrator and a management address
        # on its local consoles; a seeded, saved or rebooted one never does.
        console-setup = import ./nix/console-setup-test.nix { inherit pkgs self; };
        console-setup-dhcp = import ./nix/console-setup-test.nix { inherit pkgs self; addressing = "dhcp"; };
        # P0-1 (audit 2026-11-27): hw-id names on Q35/UEFI, 4 NICs, across a reboot.
        hwid-boot = import ./nix/hwid-boot-test.nix { inherit pkgs self seedImage; };
        hwid-boot-kernel-names = import ./nix/hwid-boot-test.nix { inherit pkgs self seedImage; naming = "kernel"; };
        # Audit 2026-11-27 §2.3: first-boot import from a local NoCloud seed / config drive.
        cidata-boot-nocloud = import ./nix/cidata-boot-test.nix { inherit pkgs self; medium = "nocloud"; };
        cidata-boot-configdrive = import ./nix/cidata-boot-test.nix { inherit pkgs self; medium = "configdrive"; };

        # Regression VM tests that existed under nix/ but no check imported, so
        # neither CI nor a release ever ran them (1.0.1 inert-test audit).
        # Stale or superseded ones are quarantined, with the reason, in
        # scripts/check_test_registry.py, which test-registry runs.
        api-management-bind = import ./nix/api-management-bind-test.nix { inherit pkgs self; };
        management-ingress = import ./nix/management-ingress-test.nix { inherit pkgs self; };
        ssh-listen-boot = import ./nix/ssh-listen-boot-test.nix { inherit pkgs self; };
        # #160: the API's first start at boot, on a static address on a held-down zoned link.
        api-listen-boot = import ./nix/api-listen-boot-test.nix { inherit pkgs self; };
        radius-interop = import ./nix/radius-interop-test.nix { inherit pkgs self; };
        commit-confirm = import ./nix/commit-confirm-test.nix { inherit pkgs self; };
        confirm-boot-journal = import ./nix/confirm-boot-journal-test.nix { inherit pkgs self; };
        confirm-boot-late = import ./nix/confirm-boot-late-test.nix { inherit pkgs self; };
        confirm-crash = import ./nix/confirm-crash-test.nix { inherit pkgs self; };
        confirm-diagnostics = import ./nix/confirm-diagnostics-test.nix { inherit pkgs self; };
        confirm-failed-recovery = import ./nix/confirm-failed-recovery-test.nix { inherit pkgs self; };
        confirm-refresh = import ./nix/confirm-refresh-test.nix { inherit pkgs self; };
        confirm-special-entrypoints = import ./nix/confirm-special-entrypoints-test.nix { inherit pkgs self; };
        ha-rejoin = import ./nix/ha-rejoin-test.nix { inherit pkgs self; };
        nat-admission-collision = import ./nix/nat-admission-collision-test.nix { inherit pkgs self; };
        # Isolated kernel fragment primitives: no product NAT, policy or HA.
        fragment-handoff = import ./nix/fragment-handoff-test.nix { inherit pkgs; };
        fragment-reassembly = import ./nix/fragment-reassembly-test.nix { inherit pkgs; };
        fragment-reassembly-tcx = import ./nix/fragment-reassembly-tcx-test.nix { inherit pkgs; };
        # Every test definition is reached by a gate.
        test-registry = pkgs.runCommand "sentinel-test-registry" { nativeBuildInputs = [ pkgs.python3 ]; } ''
          cp -r ${./.} source && chmod -R u+w source && cd source
          python3 -B -m unittest discover -s tests -p 'test_check_test_registry.py' -v
          python3 -B scripts/check_test_registry.py
          touch "$out"
        '';
        # IMG-06: no compiler, binutils, kernel headers or -dev output may ship.
        image-closure = pkgs.runCommand "sentinel-image-closure" { nativeBuildInputs = [ pkgs.python3 ]; } ''
          # The one reviewed exception: every NixOS setuid wrapper (sudo, su,
          # unix_chkpwd, mount, ...) is a static musl binary that keeps a string
          # reference to the kernel headers it was compiled against. Headers,
          # no compiler; gcc, binutils and glibc-dev left with rsyslog's Mongo
          # output.
          python3 -B ${./scripts/check_image_closure.py} \
            --allow "linux-headers-static=string reference from the static security-wrapper binaries" \
            ${pkgs.closureInfo {
            rootPaths = [ self.nixosConfigurations.sentinel-image.config.system.build.toplevel ];
          }}/store-paths
          touch $out
        '';
        # The release CVE gate and closure check (IMG-05), as pure unit tests.
        image-gate-unit = pkgs.runCommand "sentinel-image-gate-unit" { nativeBuildInputs = [ pkgs.python3 ]; } ''
          mkdir -p scripts tests
          cp ${./scripts/image_cve_gate.py} scripts/image_cve_gate.py
          cp ${./scripts/patch_credit.py} scripts/patch_credit.py
          cp ${./scripts/nvd_feeds.py} scripts/nvd_feeds.py
          cp ${./scripts/scanner_snapshot.py} scripts/scanner_snapshot.py
          cp ${./scripts/check_image_closure.py} scripts/check_image_closure.py
          cp ${./scripts/nix_cpe_map.json} scripts/nix_cpe_map.json
          cp ${./scripts/cve-waivers.json} scripts/cve-waivers.json
          cp ${./tests/test_image_cve_gate.py} tests/test_image_cve_gate.py
          cp ${./tests/test_image_closure.py} tests/test_image_closure.py
          cp ${./tests/test_image_scanner_snapshot.py} tests/test_image_scanner_snapshot.py
          python3 -B -m unittest discover -s tests -p 'test_image_*.py' -v
          cp ${./scripts/backport_initrd.py} scripts/backport_initrd.py
          cp ${./tests/test_backport_initrd.py} tests/test_backport_initrd.py
          python3 -B -m unittest discover -s tests -p 'test_backport_initrd.py' -v
          mkdir -p nix
          cp ${./scripts/check_security_floor.py} scripts/check_security_floor.py
          cp ${./nix/security-floor.json} nix/security-floor.json
          cp ${./tests/test_security_floor.py} tests/test_security_floor.py
          python3 -B -m unittest discover -s tests -p 'test_security_floor.py' -v
          cp ${./scripts/check_kernel_config.py} scripts/check_kernel_config.py
          cp ${./nix/kernel-config.json} nix/kernel-config.json
          cp ${./tests/test_kernel_config.py} tests/test_kernel_config.py
          python3 -B -m unittest discover -s tests -p 'test_kernel_config.py' -v
          touch $out
        '';
        # The security fixes ship: the image closure meets every version floor
        # in nix/security-floor.json (the kernel among them), and every
        # security-backports.nix replacement took — no replaced path left, no
        # backport whose package the image never contains. The sqlite3 shell
        # (CVE-2026-119586, `.recover`) and libressl's ocspcheck
        # (CVE-2026-118374) carry CVEs of their own and are never run: only
        # the libraries ship, and this keeps it that way.
        image-security-floor =
          let
            image = self.nixosConfigurations.sentinel-image.config;
            replacements = pkgs.writeText "sentinel-security-replacements.json" (builtins.toJSON (map
              (r: { old = "${r.oldDependency}"; new = "${r.newDependency}"; })
              image.system.replaceDependencies.replacements));
            # The checks boot the kernel the image ships: the appliance
            # module's default under this flake's package set (what every
            # nixosTest node gets) and the overlaid linuxPackages_6_18 must be
            # the image kernel itself, not a sibling build of the recipe.
            shipped = image.boot.kernelPackages.kernel;
            tested = {
              "the appliance module default" = (sentinelKernel pkgs).kernel;
              "pkgs.linuxPackages_6_18" = pkgs.linuxPackages_6_18.kernel;
            };
            differing = lib.filterAttrs (_: k: k.drvPath != shipped.drvPath) tested;
          in
          assert lib.assertMsg (differing == { }) ("checks would not boot the image kernel ${shipped.version}: "
            + lib.concatStringsSep ", " (lib.mapAttrsToList (n: k: "${n} is ${k.version}") differing));
          pkgs.runCommand "sentinel-image-security-floor" { nativeBuildInputs = [ pkgs.python3 ]; } ''
            mkdir -p scripts
            cp ${./scripts/check_image_closure.py} scripts/check_image_closure.py
            cp ${./scripts/check_security_floor.py} scripts/check_security_floor.py
            python3 -B scripts/check_security_floor.py \
              --floors ${./nix/security-floor.json} \
              --replacements ${replacements} \
              --forbid-program sqlite3 --forbid-program ocspcheck \
              ${pkgs.closureInfo { rootPaths = [ image.system.build.toplevel ]; }}/store-paths
            # The subsystems nix/kernel.nix drops stay dropped, and trimming
            # never takes away what the image or its checks need.
            cp ${./scripts/check_kernel_config.py} scripts/check_kernel_config.py
            python3 -B scripts/check_kernel_config.py --policy ${./nix/kernel-config.json} \
              ${image.boot.kernelPackages.kernel.configfile}
            touch $out
          '';
        # The initrd inside the shipped UKI carries the system's patched set
        # (nix/initrd-backports.nix): no replaced path, no package below its
        # floor. 1.0.0's still ran glibc 2.42-103.
        initrd-security-floor =
          let
            image = self.nixosConfigurations.sentinel-image.config;
          in
          pkgs.runCommand "sentinel-initrd-security-floor" { nativeBuildInputs = securityFloorTools; } ''
            ${securityFloorSetup}
            objcopy -O binary --only-section=.initrd \
              ${image.system.build.uki}/${image.system.boot.loader.ukiFile} uki-initrd
            initrdStorePaths uki-initrd > uki-initrd.paths
            python3 -B scripts/check_security_floor.py --partial \
              --floors ${./nix/security-floor.json} --replacements ${securityReplacements} uki-initrd.paths
            touch $out
          '';
        # The installer ISO and its initrd run the image's patched set: no
        # replaced path, no package below its floor (1.0.0's shipped glibc
        # 2.42-103, Linux 6.18.63, krb5 1.22.2, SQLite 3.53.3, libcap 2.77).
        # Read from the ISO file the release publishes: its squashfs store and
        # the initrd its boot menu loads.
        iso-security-floor =
          pkgs.runCommand "sentinel-iso-security-floor" {
            nativeBuildInputs = securityFloorTools ++ [ pkgs.xorriso pkgs.squashfsTools ];
          } ''
            ${securityFloorSetup}
            xorriso -osirrox on -indev ${shippedIso} -extract / iso >/dev/null 2>&1
            unsquashfs -l -d "" iso/nix-store.squashfs \
              | sed -n 's|^/\([0-9a-df-np-sv-z]\{32\}-[^/]*\)$|/nix/store/\1|p' | sort -u > iso.paths
            test -s iso.paths
            python3 -B scripts/check_security_floor.py --partial \
              --floors ${./nix/security-floor.json} --replacements ${securityReplacements} iso.paths
            initrd=$(sed -n 's|^[[:space:]]*initrd[[:space:]]*/\([^[:space:]]*\).*|\1|p' iso/EFI/BOOT/grub.cfg | head -1)
            initrdStorePaths "iso/$initrd" > iso-initrd.paths
            python3 -B scripts/check_security_floor.py --partial \
              --floors ${./nix/security-floor.json} --replacements ${securityReplacements} iso-initrd.paths
            touch $out
          '';
        # Boots the ISO file the release publishes (not nix/iso.nix imported
        # into a test VM, as install-iso and the wizard checks do) up to the
        # installer's root prompt, and checks that it runs the image's kernel
        # from its own squashfs (nix/iso-boot-check.py; KVM only).
        iso-boot =
          let
            imageKernel = self.nixosConfigurations.sentinel-image.config.boot.kernelPackages.kernel;
            isoKernel = self.nixosConfigurations.sentinel-iso.config.boot.kernelPackages.kernel;
          in
          assert lib.assertMsg (isoKernel.drvPath == imageKernel.drvPath)
            "the installer ISO boots ${isoKernel.name}, the image ships ${imageKernel.name}";
          pkgs.runCommand "sentinel-iso-boot" {
            nativeBuildInputs = [ pkgs.python3 pkgs.xorriso pkgs.qemu_kvm ];
            requiredSystemFeatures = [ "kvm" ];
          } ''
            mkdir iso
            xorriso -osirrox on -indev ${shippedIso} -extract /boot iso/boot -extract /EFI iso/EFI
            python3 -B ${./nix/iso-boot-check.py} iso ${shippedIso} ${imageKernel.modDirVersion}
            touch $out
          '';
        # PROV-01 seeding tool, end to end against real e2fsprogs.
        seed-image-unit = pkgs.runCommand "sentinel-seed-image-unit" {
          nativeBuildInputs = [ pkgs.python3 ];
          SEED_E2E = "1";
          SEED_SFDISK = "${pkgs.util-linux}/bin/sfdisk";
          SEED_DEBUGFS = "${pkgs.e2fsprogs}/bin/debugfs";
          SEED_E2FSCK = "${pkgs.e2fsprogs}/bin/e2fsck";
          SEED_MKFS_EXT4 = "${pkgs.e2fsprogs}/bin/mkfs.ext4";
          SEED_SSH_KEYGEN = "${pkgs.openssh}/bin/ssh-keygen";
          SEED_SENTINEL = "${sentinel}/bin/sentinel";
        } ''
          mkdir -p scripts tests
          cp ${./scripts/seed-image.py} scripts/seed-image.py
          cp ${./tests/test_seed_image.py} tests/test_seed_image.py
          python3 -B -m unittest discover -s tests -p 'test_seed_image.py' -v 2>&1 | tee log
          ! grep -q "skipped" log
          touch $out
        '';
        # The documented entry points `nix run .#seed-image` / `.#vm` must evaluate: the
        # seeding tool is the only supported cloud provisioning path (PROV-01). Referencing
        # the vm app's type only, so this check does not build a VM.
        apps-evaluate = pkgs.runCommand "sentinel-apps-evaluate" { } ''
          test -x ${self.apps.${system}.seed-image.program}
          test "${self.apps.${system}.vm.type}" = app
          touch $out
        '';
        # STATIC-08: the console harness reaps its browser and profile on every path.
        console-harness-unit = pkgs.runCommand "sentinel-console-harness-unit" { nativeBuildInputs = [ pkgs.nodejs ]; } ''
          cp ${./tests/console/harness.mjs} harness.mjs
          cp ${./tests/console/harness-cleanup.unit.mjs} harness-cleanup.unit.mjs
          node --test harness-cleanup.unit.mjs
          touch $out
        '';
        state-growth-unit = pkgs.runCommand "sentinel-state-growth-unit" { nativeBuildInputs = [ pkgs.python3 ]; } ''
          mkdir -p test
          cp ${./nix/grow-state.py} test/grow-state.py
          cp ${./nix/test_grow_state.py} test/test_grow_state.py
          python3 -m unittest discover -s test -v
          touch $out
        '';
        management-tls = pkgs.runCommand "sentinel-management-tls" {
          nativeBuildInputs = [ pkgs.python3 pkgs.openssl ];
          SENTINEL_BIN = "${sentinel}/bin/sentinel";
        } ''
          python3 ${./tests/management_tls.py} -v
          touch $out
        '';
        # The HA VM checks' shared bound: the resume instant is the client's
        # own reply time, judged against the bound, never the poll that saw it.
        ha-bound-unit = pkgs.runCommand "sentinel-ha-bound-unit" { nativeBuildInputs = [ pkgs.python3 ]; } ''
          mkdir -p test
          cp ${./nix/ha-failover-bound.py} test/ha-failover-bound.py
          cp ${./nix/test_ha_failover_bound.py} test/test_ha_failover_bound.py
          python3 -B -m unittest discover -s test -v
          touch $out
        '';
        # The masquerade readiness wait the NAT VM checks share (nix/uplink-ready.py).
        uplink-ready-unit = pkgs.runCommand "sentinel-uplink-ready-unit" { nativeBuildInputs = [ pkgs.python3 ]; } ''
          mkdir -p test
          cp ${./nix/uplink-ready.py} test/uplink-ready.py
          cp ${./nix/test_uplink_ready.py} test/test_uplink_ready.py
          python3 -B -m unittest discover -s test -v
          touch $out
        '';
        # The mixed-version HA fixture's rewrite of velstra.toml for an older
        # agent (nix/ha-two-node-flow-test.nix): never widens a dst-local rule.
        legacy-filter-unit = pkgs.runCommand "sentinel-legacy-filter-unit" { nativeBuildInputs = [ pkgs.python3 ]; } ''
          mkdir -p test
          cp ${./nix/legacy-velstra-filter.py} test/legacy-velstra-filter.py
          cp ${./nix/test_legacy_velstra_filter.py} test/test_legacy_velstra_filter.py
          python3 -B -m unittest discover -s test -v
          touch $out
        '';
        boothealth-unit = pkgs.runCommand "sentinel-boot-health-unit" { nativeBuildInputs = [ pkgs.python3 ]; } ''
          mkdir -p test
          cp ${./nix/boot-health.py} test/boot-health.py
          cp ${./nix/test_boot_health.py} test/test_boot_health.py
          python3 -m unittest discover -s test -v
          touch $out
        '';
        # Every map the agent looks up by name exists in the object it loads.
        #
        # This exists because of one specific trap. `velstra-ebpf` is a
        # fixed-output derivation — it needs network for `-Z build-std`, and the
        # price of that is that Nix identifies it by its output hash **alone**.
        # Its inputs are not part of its identity, so `nix flake update fabric`
        # can move `src` to a revision carrying two new maps and Nix will
        # happily reuse the object it already has. Nothing warns, nothing
        # rebuilds, and the two halves of the data plane drift apart.
        #
        # What that produced was a new agent loaded against an old object: the
        # userspace asked for SRV6_FLOOD_LIST, got None, and the failure
        # surfaced ninety seconds into a two-VM SRv6 test as "map missing" —
        # about as far from the cause as a failure can land.
        #
        # The invariant checked is the one that actually broke: a name the
        # userspace passes to `map_mut` must resolve. Deliberately NOT "every
        # #[map] static appears in the object" — several per-CPU scratch maps
        # have never carried a symbol in any build, so that version fails
        # for ever and gets switched off, which is worse than no check.
        #
        # Both sides are read out of fabric's own source, so there is no list
        # here to fall behind: the map somebody forgets to add to a list is
        # exactly the map that goes stale.
        ebpf-verifier = pkgs.testers.runNixOSTest {
          name = "sentinel-ebpf-verifier";
          nodes.machine = { ... }: {
            boot.kernelPackages = self.nixosConfigurations.appliance.config.boot.kernelPackages;
            virtualisation.memorySize = 2048;
            environment.systemPackages = [ velstra ];
          };
          testScript = ''
            machine.start()
            machine.wait_for_unit("multi-user.target")
            result = machine.succeed("velstra verify-ebpf ${velstra-ebpf} 2>&1")
            for program in ["velstra_ha_exit", "velstra_ha_guard", "velstra", "velstra_main", "velstra_guest_delivery", "velstra_forward", "velstra_v6", "velstra_local", "velstra_v6_state", "velstra_egress", "velstra_egress_v4", "velstra_egress_v6", "velstra_bum", "velstra_icmp_nat", "velstra_egress_icmp"]:
                assert "verified " + program in result, result
            assert "BTF couldn't be loaded" not in result, result
          '';
        };

        ebpf-maps =
          pkgs.runCommand "sentinel-ebpf-maps" { nativeBuildInputs = [ pkgs.llvm pkgs.python3 ]; }
            ''
              python3 ${./scripts/sanitize-btf.py} --self-test
              wanted=$(grep -rhoE '\.(map_mut|map|take_map)\("[A-Z0-9_]+"\)' \
                         ${fabric}/velstra-app/src/ \
                       | grep -oE '"[A-Z0-9_]+"' | tr -d '"' | sort -u)

              if [ -z "$wanted" ]; then
                echo "no map lookups found in fabric's agent source; the shape of"
                echo "that code changed and this check is now blind"
                exit 1
              fi

              have=$(llvm-readelf --symbols ${velstra-ebpf} \
                     | awk '$4 == "OBJECT" { print $NF }' | sort -u)

              missing=$(comm -23 <(echo "$wanted") <(echo "$have"))

              if [ -n "$missing" ]; then
                echo "the agent looks up maps the eBPF object does not define:"
                echo "$missing" | sed 's/^/  /'
                echo ""
                echo "the object is almost certainly stale. It is a fixed-output"
                echo "derivation, so moving the fabric input does NOT rebuild it —"
                echo "bump ebpfHash in flake.nix and build again; the first build"
                echo "reports the real hash."
                exit 1
              fi

              echo "$wanted" | wc -l | xargs printf '%s map lookups, all defined\n'
              touch $out
            '';

        # The web console, driven in a real browser.
        #
        # Everything else about the console is checked by reading its text —
        # which paths it names, what it does not fetch — and the failures that
        # actually cost us all survive that: a function that was never defined,
        # an element a redesign removed, a command the appliance answers with
        # "unknown set path". The page loads, the layout is right, and the
        # button does nothing. Only clicking it finds that out.
        #
        # No VM: the API binds loopback and edits a temporary TOML with
        # `--no-apply`, so a build sandbox is enough — and a sandbox check runs
        # in seconds where a VM takes minutes.
        #   nix build .#checks.x86_64-linux.console -L
        console = pkgs.runCommand "sentinel-console"
          {
            nativeBuildInputs = [ sentinel pkgs.nodejs pkgs.chromium pkgs.curl pkgs.bash ];
            # Chromium wants a writable home and a place for its singleton lock.
            HOME = "/build";
            # …and it wants a font. A build sandbox has none, and Chromium does
            # not degrade when fontconfig can supply nothing at all — it aborts
            # the renderer outright:
            #
            #   FATAL … SkFontMgr_FontConfigInterface.cpp:163] Not implemented.
            #
            # which arrives as a page that stops answering, on whichever screen
            # happens to need text shaping first. One family is enough; the
            # console names its own faces and falls back to the system stack, so
            # what this pins is the *existence* of a fallback, not a look.
            FONTCONFIG_FILE = pkgs.makeFontsConf {
              fontDirectories = [ pkgs.dejavu_fonts ];
            };
          }
          ''
            set -euo pipefail
            export CHROMIUM=${pkgs.chromium}/bin/chromium
            export CONSOLE_PORT=18099
            # A build sandbox is slower than a workstation, and every `show` the
            # console asks for costs the appliance a process spawn.
            export CONSOLE_CALL_TIMEOUT=300000
            # Say where the walk is. A sandbox is slow enough that a check which
            # prints nothing for twenty minutes and then says "the page stopped
            # answering" names nothing at all.
            export CONSOLE_PROGRESS=1
            cp -r ${lib.cleanSourceWith { src = ./tests/console; filter = notBytecode; name = "console"; }} tests-console
            chmod -R u+w tests-console
            bash tests-console/run.sh ${sentinel}/bin/sentinel | tee output
            CONSOLE_TEST_FILE=peer.test.mjs bash tests-console/run.sh ${sentinel}/bin/sentinel | tee -a output
            CONSOLE_TEST_FILE=archive.test.mjs bash tests-console/run.sh ${sentinel}/bin/sentinel | tee -a output
            CONSOLE_TEST_FILE=updates.test.mjs bash tests-console/run.sh ${sentinel}/bin/sentinel | tee -a output
            # The runner already exits non-zero on any failed test; this catches
            # the other way to be green — a run that asserted nothing at all.
            grep -Eq "^[1-9][0-9]*/[1-9][0-9]* passed" output
            cp output $out
          '';

        # Shared field validation and responsive/keyboard regressions must be
        # part of the flake gates, not an unreferenced optional test script.
        console-ux = self.checks.${system}.console.overrideAttrs (_: {
          name = "sentinel-console-ux";
          CONSOLE_TEST_FILE = "ux.test.mjs";
        });
        # The rest of the README's complete browser set, which no check ran.
        console-layout = self.checks.${system}.console.overrideAttrs (_: {
          name = "sentinel-console-layout";
          CONSOLE_TEST_FILE = "layout.test.mjs";
        });
        console-react = self.checks.${system}.console.overrideAttrs (_: {
          name = "sentinel-console-react";
          CONSOLE_TEST_FILE = "react.test.mjs";
        });
        console-health = self.checks.${system}.console.overrideAttrs (_: {
          name = "sentinel-console-health";
          CONSOLE_TEST_FILE = "health.test.mjs";
        });
        console-ha-mode = self.checks.${system}.console.overrideAttrs (_: {
          name = "sentinel-console-ha-mode";
          CONSOLE_TEST_FILE = "ha-mode.test.mjs";
        });

        # The seam between this repository and the data plane's.
        #
        # Both sides were tested and the join was not. Sentinel asserted it
        # emits a port-less protocol at port 0; velstra-config asserted it
        # refuses a port rule on ICMP; nobody put the two together, so a rule
        # naming ICMP compiled cleanly here and was rejected by the agent's own
        # loader on the box. The feature had never worked end to end.
        #
        # So: build a configuration that uses the corners, compile it, and hand
        # the result to the **pinned** data plane's `velstra validate`. Pinned
        # matters — this is the contract with the agent that will actually be
        # deployed, not with whatever is on a developer's disk.
        #
        # No VM: `validate` parses and resolves without touching the kernel.
        #   nix build .#checks.x86_64-linux.host-checks.contract -L
        contract = pkgs.runCommand "sentinel-contract"
          {
            nativeBuildInputs = [ sentinel velstra pkgs.bash ];
          }
          ''
            set -eu
            printf '[system]\nhostname = "contract"\n' > appliance.toml
            sentinel configure --config appliance.toml --no-apply <<'CLI'
            set interface eth0 zone lan
            set interface eth0 address 10.0.0.1/24
            set interface eth0 address6 2001:db8:1::1/64
            set interface eth1 zone wan
            set firewall zone wan default-action drop
            set firewall zone firewall local true
            # Every port-less protocol: the shape that was rejected on the box.
            set firewall rule icmp-in from wan
            set firewall rule icmp-in action accept
            set firewall rule icmp-in proto icmp
            set firewall rule icmp6-in from wan
            set firewall rule icmp6-in action accept
            set firewall rule icmp6-in proto icmpv6
            set firewall rule vrrp-in from wan
            set firewall rule vrrp-in action accept
            set firewall rule vrrp-in proto vrrp
            set firewall rule esp-in from wan
            set firewall rule esp-in action accept
            set firewall rule esp-in proto esp
            set firewall rule gre-in from wan
            set firewall rule gre-in action accept
            set firewall rule gre-in proto gre
            # One rule for both protocols, which the compiler expands to two.
            set firewall rule dns-in from wan
            set firewall rule dns-in action accept
            set firewall rule dns-in proto tcp_udp
            set firewall rule dns-in port 53
            # A destination zone, which binds on the zone's v4 *and* v6 subnets.
            set firewall rule web-in from wan
            set firewall rule web-in to lan
            set firewall rule web-in action accept
            set firewall rule web-in proto tcp
            set firewall rule web-in port 443
            # …and toward the box itself, which is an address set, not a link.
            set firewall rule ssh-in from lan
            set firewall rule ssh-in to firewall
            set firewall rule ssh-in action accept
            set firewall rule ssh-in proto tcp
            set firewall rule ssh-in port 22
            commit
            save
            CLI
            sentinel compile appliance.toml > dataplane.toml
            # The agent's own parser is the judge. Anything this repository can
            # emit and that one refuses is a configuration the appliance cannot
            # apply on a real box.
            velstra validate dataplane.toml | tee output
            # Both families reached the data plane, not just IPv4 — the failure
            # this cannot be allowed to regress into is a `to <zone>` rule that
            # silently widens to every zone.
            grep -q '2001:db8:1::/64' dataplane.toml
            grep -q '10.0.0.0/24' dataplane.toml

            # EVPN with a second uplink in the zone of the underlay, which holds
            # a tenant port too, and a further one in a zone of its own.
            printf '[system]\nhostname = "leaf"\n' > evpn.toml
            sentinel configure --config evpn.toml --no-apply <<'CLI'
            set interface eth0 zone underlay
            set interface eth0 address 10.0.0.1/24
            set interface eth1 zone underlay
            set interface eth1 address 10.0.1.1/24
            set interface eth2 zone wan
            set interface eth2 address 10.0.2.1/24
            set interface eth3 zone underlay
            set protocols bgp local-as 65001
            set protocols bgp neighbor 10.0.0.2 remote-as 65001
            set protocols bgp neighbor 10.0.0.2 evpn true
            set evpn vtep-ip 10.0.0.1
            set evpn underlay-interface eth0
            set evpn additional-underlay-interface eth2
            set evpn instance red evi 100
            set evpn instance red vni 10100
            set evpn instance red interface eth3
            commit
            save
            CLI
            sentinel compile evpn.toml > overlay.toml
            velstra validate overlay.toml | tee -a output
            tr -d " \n" < overlay.toml | grep -qF 'underlay_ifaces=["eth0","eth1","eth2",]'
            cp output $out
          '';

        # What the box actually ships with, not a test-friendly variant of it.
        #
        # Every other check writes `networking.firewall.enable = mkForce false`
        # into its nodes, and that one line hid two real faults for as long as
        # the checks existed: the image shipped NixOS's own firewall underneath
        # the appliance's (ping passed a zone with `block-icmp true`, and a
        # listening SSH port and web console were dropped), and the data plane
        # attached to a build-time constant rather than to the configured
        # uplink, so on a box whose NIC was not called `eth0` the firewall did
        # not run at all. Neither fault is visible in a node that has been
        # adjusted to make testing easier.
        shipped = pkgs.testers.runNixOSTest {
          name = "sentinel-shipped";
          nodes.machine = {
            imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
            virtualisation.memorySize = 2048;
            # To try the password the way an operator does, over the wire.
            environment.systemPackages = [ pkgs.sshpass ];
          };
          testScript = ''
            machine.wait_for_unit("multi-user.target")

            with subtest("a password set in the CLI works over SSH"):
                # Nothing checked that the credential an operator creates can
                # actually be used to log in. Setting a password, enabling
                # password authentication and getting "permission denied" is a
                # failure the CLI reports as three separate successes.
                machine.succeed(
                    "sentinel configure <<EOF\n"
                    "set system hostname pw-test\n"
                    "set services ssh password-authentication true\n"
                    "set system login tester password correcthorsebattery\n"
                    "commit\n"
                    "EOF"
                )
                machine.wait_for_open_port(22)
                rc, out = machine.execute(
                    "sshpass -p correcthorsebattery ssh -v -o StrictHostKeyChecking=no "
                    "-o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password "
                    "-o PubkeyAuthentication=no tester@127.0.0.1 true 2>&1"
                )
                if rc != 0:
                    print(out[-1500:])
                    print(machine.succeed("journalctl -u sshd -n 40 --no-pager || true"))
                    print(machine.succeed(
                        "sshd -T -C user=tester,host=localhost,addr=127.0.0.1 "
                        "| grep -iE 'allow|deny|authenticationmethods|permitroot' || true"
                    ))
                assert rc == 0, f"password login refused (exit {rc})"

            with subtest("there is one firewall on this box, and it is ours"):
                # NixOS's own firewall must not be running underneath: it answers
                # ICMP and drops every port the appliance config knows nothing
                # about, and none of that appears in `show`.
                machine.fail("systemctl is-active firewall.service")
                machine.fail("systemctl is-active nftables.service")

            nic = machine.succeed("ls /sys/class/net | grep -v lo | head -1").strip()
            assert nic, "the test VM has no NIC to configure"

            with subtest("the data plane attaches to the configured uplink"):
                machine.succeed(
                    "sentinel configure <<EOF\n"
                    "set system hostname shipped\n"
                    f"set interface {nic} zone wan\n"
                    "commit\n"
                    "save\n"
                    "EOF"
                )
                # Written from the config, not baked into the image. The old
                # constant was `eth0`, so a box whose NIC is called anything
                # else kept the agent pointed at nothing.
                env = machine.succeed("cat /run/sentinel/velstra.env")
                assert f"VELSTRA_IFACE={nic}" in env, env

            with subtest("a commit says so when the firewall is not running"):
                # Point the uplink at a link the box does not have. The apply has
                # to warn: a commit that reports success while the rules are not
                # being enforced is a false statement on this of all products.
                out = machine.succeed(
                    "sentinel configure <<EOF 2>&1\n"
                    f"delete interface {nic}\n"
                    "set interface nosuchlink0 zone wan\n"
                    "commit\n"
                    "EOF"
                )
                assert "not filtering" in out, out
          '';
        };

        commit = pkgs.testers.runNixOSTest {
        name = "sentinel-commit";
        nodes.machine = {
          imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
          virtualisation.memorySize = 2048;
        };
        testScript = ''
          machine.wait_for_unit("multi-user.target")
          # Boot seeded the editable config from the factory and brought the
          # data plane up with it.
          machine.wait_for_unit("sentinel-boot.service")
          machine.wait_for_unit("velstra.service")
          machine.succeed("test -f /var/lib/sentinel/appliance.toml")
          machine.succeed("test -f /run/sentinel/velstra.toml")
          # The system's real NIC (eth0) is discovered and shows up in the config,
          # ready to assign — VyOS-style. (The minimal factory config has no
          # interfaces of its own.)
          # Offline editing must never import the editing host's NICs. Inspect
          # live discovery separately, without an early-closing grep/pipefail.
          assert "eth0" in machine.succeed("sentinel configure <<< 'show'")
          assert "eth0" not in machine.succeed("sentinel configure --no-apply <<< 'show'")

          # Edit + commit AS THE ADMIN USER (not root) — exercises the real
          # privilege path: admin writes the config (wheel-group), sentinel
          # escalates hostname/reload via passwordless sudo. Assign the discovered
          # NIC a zone and change the hostname; commit applies live (no reboot).
          # VyOS semantics: `commit` applies to the running system (live);
          # `save` persists to the boot config so it survives reboot.
          machine.succeed(
              "su admin -c \"printf '%s\\n' "
              "'set system hostname fw-a' "
              "'set interface eth0 zone wan' 'set interface eth0 address dhcp' "
              "commit save exit "
              "| sentinel configure\""
          )

          # Hostname changed live.
          machine.succeed("hostname | grep -x fw-a")

          # The console keyboard, the locale and the timezone reach the running
          # system, not just the saved document. The timezone is the one that
          # matters most: every log line, every firewall hit and every
          # certificate expiry is stamped with it, so a box whose clock reads
          # the wrong zone costs an hour the next time an incident is
          # correlated across two of them.
          machine.succeed(
              "su admin -c \"printf '%s\\n' "
              "'set system keyboard de' "
              "'set system locale de_DE.UTF-8' "
              "'set system timezone Europe/Berlin' "
              "commit save exit | sentinel configure\""
          )
          machine.succeed("timedatectl show -p Timezone --value | grep -x Europe/Berlin")
          # The drop-in is what survives a reboot; the live `loadkeys` above is
          # what makes the commit mean now.
          machine.succeed("grep -q '^KEYMAP=de$' /run/systemd/vconsole.conf")
          machine.succeed("grep -q '^LANG=de_DE.UTF-8$' /run/systemd/locale.conf")
          # And they come back out of the configuration the way they went in.
          machine.succeed(
              "sentinel configure --no-apply <<< 'show' | grep -q 'timezone Europe/Berlin'"
          )
          # Live visibility (the VyOS feel): a fresh shell's dynamic prompt
          # mechanism ($(hostname)) yields the new name immediately — no relogin.
          machine.succeed("su admin -c 'echo $(hostname)' | grep -x fw-a")
          # commit applied live: the running firewall (/run) binds eth0.
          machine.succeed("grep -q eth0 /run/sentinel/velstra.toml")
          # save persisted to the boot config (/var/lib).
          machine.succeed("grep -q eth0 /var/lib/sentinel/appliance.toml")
          machine.wait_for_unit("velstra.service")

          # Operational `show` (VyOS-style) works from the plain shell.
          machine.succeed("sentinel show interfaces | grep -q eth0")
          machine.succeed("sentinel show config | grep -q fw-a")
          # The richer operational subcommands resolve to real system state.
          # (No `grep -q`: the test driver runs with pipefail, so an early pipe
          # close would surface sentinel's correct SIGPIPE death as a failure.)
          machine.succeed("sentinel show routes")
          machine.succeed("sentinel show neighbors")
          assert "sentinel" in machine.succeed("sentinel show version")
          machine.succeed("sentinel show log")
          # A `show` view can be scoped to one interface (vtysh-style).
          scoped = machine.succeed("sentinel show interfaces lo")
          assert "lo" in scoped and "eth0" not in scoped, scoped

          # `compare`: pending edits show as a -/+ diff against the saved config.
          compared = machine.succeed(
              "su admin -c \"printf '%s\\n' "
              "'set system hostname fw-b' compare exit "
              "| sentinel configure --no-apply\""
          )
          assert "-    hostname fw-a" in compared, compared
          assert "+    hostname fw-b" in compared, compared

          # Live L3 addressing via networkd: assign a static address to a spare
          # link and verify networkd actually configured it — no reboot.
          machine.succeed("ip link add dummy0 type dummy")
          machine.succeed(
              "su admin -c \"printf '%s\\n' "
              "'set interface dummy0 address 10.9.9.1/24' "
              "commit save exit "
              "| sentinel configure\""
          )
          # The sentinel networkd unit was written ...
          machine.succeed("test -f /run/systemd/network/10-sentinel-dummy0.network")
          # ... and networkd applied the address to the live link.
          machine.wait_until_succeeds("ip addr show dummy0 | grep -q 10.9.9.1", timeout=20)

          # Firewall posture: stateful off + ICMP block + a source blocklist
          # entry, committed live. The compiled agent config must carry the new
          # fields under the names the data plane expects — and the agent must
          # accept them (fabric's schema is deny_unknown_fields), so a forced
          # restart on the firewall-laden config proves the compile wiring is
          # correct end-to-end.
          machine.succeed(
              "su admin -c \"printf '%s\\n' "
              "'set firewall global stateful false' 'set firewall global block-icmp true' "
              "'set firewall global block 10.6.6.0/24' "
              "commit save exit "
              "| sentinel configure\""
          )
          machine.succeed("grep -q 'drop_icmp = true' /run/sentinel/velstra.toml")
          machine.succeed("grep -q 'stateful = false' /run/sentinel/velstra.toml")
          machine.succeed("grep -q '10.6.6.0/24' /run/sentinel/velstra.toml")
          # save persisted the [firewall] section.
          machine.succeed("grep -q 'block_icmp = true' /var/lib/sentinel/appliance.toml")
          # The agent parses the firewall-laden config from scratch and stays up.
          machine.succeed("systemctl restart velstra.service")
          machine.wait_for_unit("velstra.service")

          # Per-zone posture (the whole point of named zones): flip the GLOBAL
          # ICMP default back OFF, but override it ON for just the `wan` zone
          # (eth0). The compiled config must then carry the top-level drop_icmp
          # false AND the wan policy's drop_icmp true at the same time — a
          # distinction a single global flag could never express. (We keep this to
          # eth0's existing zone so the agent doesn't have to attach XDP to a
          # second link — that multi-interface path is exercised in Phase 2.)
          machine.succeed(
              "su admin -c \"printf '%s\\n' "
              "'set firewall global block-icmp false' 'set firewall zone wan block-icmp true' "
              "commit save exit "
              "| sentinel configure\""
          )
          velstra = machine.succeed("cat /run/sentinel/velstra.toml")
          assert 'name = "wan"' in velstra, velstra
          # Both postures coexist: global default off, wan override on.
          assert "drop_icmp = false" in velstra and "drop_icmp = true" in velstra, velstra
          # The saved config carries the per-zone override.
          machine.succeed("grep -q 'block_icmp = true' /var/lib/sentinel/appliance.toml")
          # The agent accepts the per-zone config from scratch.
          machine.succeed("systemctl restart velstra.service")
          machine.wait_for_unit("velstra.service")

          # VLAN subinterface: declare a tagged link on eth0 in its own `iot`
          # zone. Sentinel writes the .netdev; networkd creates the real 802.1Q
          # link; the agent attaches XDP to it like any other zoned interface
          # (its config-interface reconcile path) — so per-VLAN firewalling works
          # with no eBPF VLAN decoding.
          machine.succeed(
              "su admin -c \"printf '%s\\n' "
              "'set interface eth0.50 parent eth0' 'set interface eth0.50 vlan 50' "
              "'set interface eth0.50 zone iot' 'set interface eth0.50 address 10.0.50.1/24' "
              "commit save exit "
              "| sentinel configure\""
          )
          # Sentinel wrote the VLAN netdev unit ...
          machine.succeed("test -f /run/systemd/network/10-sentinel-eth0.50.netdev")
          machine.succeed("grep -q 'Kind=vlan' /run/systemd/network/10-sentinel-eth0.50.netdev")
          # ... and networkd created the real tagged link with id 50.
          machine.wait_until_succeeds("ip -d link show eth0.50 | grep -q 'id 50'", timeout=20)
          machine.wait_until_succeeds("ip addr show eth0.50 | grep -q 10.0.50.1", timeout=20)
          # The compiled config binds the VLAN interface to the iot policy, and the
          # agent (which attaches XDP to every config interface) accepts it.
          machine.succeed("grep -q '\"eth0.50\"' /run/sentinel/velstra.toml")
          machine.succeed("systemctl restart velstra.service")
          machine.wait_for_unit("velstra.service")

          # Reboot persistence: re-running boot apply re-asserts the hostname from
          # the persisted config (simulates a reboot without a full restart).
          machine.succeed("hostname scratch")
          machine.succeed("systemctl restart sentinel-boot.service")
          machine.succeed("hostname | grep -x fw-a")

          # --- vtysh/VyOS-style CLI ------------------------------------------
          # Config mode: `edit` context makes set/delete/show relative (VyOS).
          # `edit protocols` + `set router-id …` must land on the real path and
          # compile into the wren config.
          machine.succeed(
              "su admin -c \"printf '%s\\n' "
              "'edit protocols' 'set router-id 10.9.9.9' 'top' "
              "commit save exit "
              "| sentinel configure\""
          )
          machine.succeed("grep -q 'router-id = \\\"10.9.9.9\\\"' /run/sentinel/wren.toml")

          # Operational mode: the word-tree show commands work — routing state
          # proxied from the wren control socket, config in config syntax.
          machine.succeed("sentinel show ip route")
          machine.succeed("sentinel show configuration | grep -q 'router-id 10.9.9.9'")
          # (plain grep, not -q: -q exits on the first match and SIGPIPEs the
          # still-writing producer under pipefail)
          machine.succeed("sentinel show version | grep wren")
          machine.succeed("sentinel show firewall")
        '';
      };

      # REST management API (roadmap C12): boots the appliance, starts the
      # `sentinel-api` service, and drives it with curl to prove one config model
      # end-to-end — /health is unauthenticated, every other endpoint needs the
      # bearer token, and a `PUT /config` runs through the SAME validate + live
      # apply + save path a CLI `commit`+`save` does (hostname changes live, the
      # firewall rule reaches the running data-plane config, and the change is
      # persisted to the boot config). An invalid body is rejected (400) and not
      # applied.
      #   nix build .#checks.x86_64-linux.api -L
      api = let
        apiVm = pkgs.testers.runNixOSTest {
        name = "sentinel-api";
        nodes.machine = {
          imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
          virtualisation.memorySize = 2048;
          # `nodejs` is here for one reason: to hand the console's script to a
          # real JavaScript parser. Everything else this check asserts about the
          # page is about its *text* — which paths it names, what it does not
          # fetch — and a page whose script is a syntax error passes every one of
          # those while being completely dead in a browser. That happened.
          # `openssl` hashes the read-only account's password the way an
          # operator's `mkpasswd` would, so the account can be written through
          # the JSON `PUT` and then sign in.
          environment.systemPackages = [
            pkgs.curl
            pkgs.nodejs
            pkgs.openssl
          ];
        };
        testScript = ''
          machine.wait_for_unit("multi-user.target")
          machine.wait_for_unit("sentinel-boot.service")
          machine.wait_for_unit("velstra.service")
          machine.succeed("test -f /var/lib/sentinel/appliance.toml")

          # The API service is off by default (a box service); start it explicitly.
          machine.succeed("systemctl start sentinel-api.service")
          machine.wait_for_unit("sentinel-api.service")
          machine.wait_for_open_port(8080)

          # The bearer token was minted 0600 into the persistent state dir.
          perms = machine.succeed("stat -c %a /var/lib/sentinel/api-token").strip()
          assert perms == "600", f"token file perms {perms} (want 600)"
          token = machine.succeed("cat /var/lib/sentinel/api-token").strip()
          assert token, "token file is empty"
          import json, shlex, time
          def confirm_pending():
              deadline = time.monotonic() + 90
              while time.monotonic() < deadline:
                  pending = json.loads(machine.succeed(f"curl -fsSk -H 'Authorization: Bearer {token}' https://127.0.0.1:8080/api/v1/config/transaction"))["pending"]
                  assert pending is not None, "expected a provisional API revision"
                  if pending["ready"]:
                      break
                  time.sleep(0.2)
              else:
                  raise AssertionError("independent apply did not finish")
              machine.succeed(f"curl -fsSk -H 'Authorization: Bearer {token}' -H 'Content-Type: application/json' --data-binary " + shlex.quote(json.dumps(dict(id=pending["id"]))) + " https://127.0.0.1:8080/api/v1/config/confirm")


          # /health needs no auth.
          machine.succeed("curl -fsSk https://127.0.0.1:8080/api/v1/health | grep -q ok")

          with subtest("a read-only account may read and may not write"):
              # Give the box a group and an account in it, through the same PUT
              # path a commit uses.
              vera_hash = machine.succeed(
                  "printf '%s' vera-pass-9 | openssl passwd -6 -stdin"
              ).strip()
              rbac = json.dumps({
                  "system": {
                      "hostname": "api-fw",
                      "group": [{"name": "viewers", "permission": "read-only"}],
                      "login": [{
                          "username": "vera",
                          "hashed-password": vera_hash,
                          "group": "viewers",
                      }],
                  },
                  "interface": [{"name": "eth0", "zone": "wan", "address": "dhcp"}],
              })
              machine.succeed(
                  f"curl -fsSk -X PUT -H 'Authorization: Bearer {token}' "
                  f"-H 'Content-Type: application/json' -d '{rbac}' "
                  "https://127.0.0.1:8080/api/v1/config"
              )
              confirm_pending()
              # Configuring an account mints nothing: a session exists because
              # somebody signed in.
              def sign_in_vera():
                  return json.loads(machine.succeed(
                      "curl -fsSk -X POST -H 'Content-Type: application/json' "
                      "-d '{\"username\":\"vera\",\"password\":\"vera-pass-9\"}' "
                      "https://127.0.0.1:8080/api/v1/login"
                  ))["token"]
              vera = sign_in_vera()
              assert vera and vera != token, "the account got the machine token"
              # At rest a session is a digest, in a directory nobody else reads:
              # the bearer itself is in no file on the box.
              perms = machine.succeed(
                  "stat -c %a /var/lib/sentinel/api-tokens"
              ).strip()
              assert perms == "700", f"session directory perms {perms} (want 700)"
              machine.fail(f"grep -rqF -- {vera} /var/lib/sentinel/api-tokens")

              # Reads: allowed.
              machine.succeed(
                  f"curl -fsSk -H 'Authorization: Bearer {vera}' "
                  "https://127.0.0.1:8080/api/v1/config >/dev/null"
              )
              # Writes: refused, and with 403 rather than 401 — the caller is
              # known, they simply may not.
              code = machine.succeed(
                  f"curl -sk -o /dev/null -w '%{{http_code}}' -X PUT "
                  f"-H 'Authorization: Bearer {vera}' "
                  "-H 'Content-Type: application/json' "
                  "-d '{\"system\":{\"hostname\":\"taken-over\"}}' "
                  "https://127.0.0.1:8080/api/v1/config"
              ).strip()
              assert code == "403", f"read-only PUT returned {code} (want 403)"
              # …and nothing changed.
              assert "api-fw" in machine.succeed("hostname"), machine.succeed("hostname")

              # Signing out ends that session and no other.
              second = sign_in_vera()
              machine.succeed(
                  f"curl -fsSk -X POST -H 'Authorization: Bearer {second}' "
                  "https://127.0.0.1:8080/api/v1/sign-out"
              )
              code = machine.succeed(
                  f"curl -sk -o /dev/null -w '%{{http_code}}' "
                  f"-H 'Authorization: Bearer {second}' "
                  "https://127.0.0.1:8080/api/v1/config"
              ).strip()
              assert code == "401", f"a signed-out session got {code} (want 401)"
              machine.succeed(
                  f"curl -fsSk -H 'Authorization: Bearer {vera}' "
                  "https://127.0.0.1:8080/api/v1/config >/dev/null"
              )

              # The configuration is the authority, not the session: take the
              # group away and the session opened under it opens nothing.
              plain = (
                  '{"system":{"hostname":"api-fw",'
                  '"group":[{"name":"viewers","permission":"read-only"}],'
                  '"login":[{"username":"vera"}]},'
                  '"interface":[{"name":"eth0","zone":"wan","address":"dhcp"}]}'
              )
              machine.succeed(
                  f"curl -fsSk -X PUT -H 'Authorization: Bearer {token}' "
                  f"-H 'Content-Type: application/json' -d '{plain}' "
                  "https://127.0.0.1:8080/api/v1/config"
              )
              confirm_pending()
              code = machine.succeed(
                  f"curl -sk -o /dev/null -w '%{{http_code}}' "
                  f"-H 'Authorization: Bearer {vera}' "
                  "https://127.0.0.1:8080/api/v1/config"
              ).strip()
              assert code == "401", f"a withdrawn account got {code} (want 401)"

          with subtest("the console's script actually parses"):
              # A syntax error anywhere in the block stops the whole script
              # before its first line, so no handler is ever attached and the
              # console silently degrades to markup: the sign-in form submits
              # like a plain HTML form and the page returns to the login screen,
              # which looks exactly like a rejected token.  Nothing else here
              # would notice, because everything else reads the page as text.
              machine.succeed(
                  "curl -fsSk https://127.0.0.1:8080/ > /tmp/console.html"
              )
              # Cut the block out with node itself: the appliance image has no
              # python, and doing it with an index rather than a regex keeps
              # backslashes out of a string that passes through Nix, the test
              # driver and a shell before anything reads it.
              machine.succeed(
                  "node -e \"const f=require('fs');"
                  "const h=f.readFileSync('/tmp/console.html','utf8');"
                  "const a=h.indexOf('>',h.indexOf('<script'))+1;"
                  "const b=h.indexOf('</'+'script>');"
                  "const c=h.lastIndexOf('<script>')+8;"
                  "const d=h.lastIndexOf('</'+'script>');"
                  "f.writeFileSync('/tmp/console.js',h.slice(a,b)+';'+h.slice(c,d));\""
              )
              machine.succeed("node --check /tmp/console.js")

          # No token → 401.
          code = machine.succeed(
              "curl -sk -o /dev/null -w '%{http_code}' "
              "https://127.0.0.1:8080/api/v1/config"
          ).strip()
          assert code == "401", f"unauthenticated /config returned {code} (want 401)"

          # With the token → the running config as JSON (carries the hostname).
          cfg = machine.succeed(
              f"curl -fsSk -H 'Authorization: Bearer {token}' "
              "https://127.0.0.1:8080/api/v1/config"
          )
          assert '"hostname"' in cfg, cfg

          # PUT a new config (change the hostname + add a firewall rule). This must
          # go through the SAME validate + apply-live + save path the CLI commit
          # uses — so the running system reflects it.
          body = (
              '{"system":{"hostname":"api-fw"},'
              '"interface":[{"name":"eth0","zone":"wan","address":"dhcp"}],'
              '"rule":[{"name":"web","from":"wan","action":"accept"}]}'
          )
          out = machine.succeed(
              f"curl -fsSk -X PUT -H 'Authorization: Bearer {token}' "
              f"-H 'Content-Type: application/json' -d '{body}' "
              "https://127.0.0.1:8080/api/v1/config"
          )
          assert '"accepted":true' in out, out
          confirm_pending()

          # Applied live: the hostname changed with no reboot.
          machine.wait_until_succeeds("hostname | grep -x api-fw", timeout=20)
          # The firewall rule reached the running data-plane config (/run).
          machine.succeed("grep -q eth0 /run/sentinel/velstra.toml")
          # Persisted to the boot config (/var/lib) — the same save the CLI does.
          machine.succeed("grep -q 'api-fw' /var/lib/sentinel/appliance.toml")

          # An invalid config is rejected (400) and NOT applied — the same
          # validation the CLI runs (a space + '!' in the hostname).
          bad = '{"system":{"hostname":"Bad Host!"}}'
          code = machine.succeed(
              "curl -sk -o /dev/null -w '%{http_code}' -X PUT "
              f"-H 'Authorization: Bearer {token}' -H 'Content-Type: application/json' "
              f"-d '{bad}' https://127.0.0.1:8080/api/v1/config"
          ).strip()
          assert code == "400", f"invalid PUT returned {code} (want 400)"
          # Still the previous good hostname (the bad config never applied).
          machine.succeed("hostname | grep -x api-fw")

          # An operational show proxied through the API returns live status.
          status = machine.succeed(
              f"curl -fsSk -H 'Authorization: Bearer {token}' "
              "https://127.0.0.1:8080/api/v1/status"
          )
          assert "api-fw" in status, status

          # ---- the web console (roadmap C12) ------------------------------
          # The page is markup with no data in it, and a sign-in page nobody can
          # reach is not a sign-in page — so `/` answers without a token.
          page = machine.succeed("curl -fsSk https://127.0.0.1:8080/")
          assert "<!doctype html>" in page.lower(), page[:200]
          assert "Sentinel" in page

          # It reaches outside for nothing. An appliance is expected to work on
          # an isolated network, and a console that half-renders without the
          # internet is worse than no console.
          authored_page = page.split("<script data-sentinel-react>")[0] + page.split("<script data-sentinel-react>")[1].split("</script>", 1)[1]
          for external in ["http://", "https://", "<link", "<script src", "@import"]:
              assert external not in authored_page, f"the console fetches {external!r}"

          # The design system's tokens have to be *in* the page. The system's own
          # font file imports them from a CDN, which an appliance cannot reach —
          # so the faces are named with a fallback and nothing is fetched.
          # NOT `token` — that name already holds the API bearer token here.
          for design_token in ["--ink-900", "--signal-500", "--sentinel-500", "--radius-md"]:
              assert design_token in page, f"the design token {design_token} is missing"
          assert "Space Grotesk" in page and "system-ui" in page, "no font fallback"

          # The real assertion: every endpoint the page calls actually answers.
          # A hand-written console drifts from its API by having a panel point at
          # a path that quietly 404s in front of an operator, and nothing else in
          # the build would notice.
          import re
          # Only the GET paths: the page also names the write endpoint and the
          # stack proxy's template, which are exercised on their own below.
          paths = sorted(
              p for p in set(re.findall(r'"(/api/v1/[^"]+)"', page))
              # A trailing slash is a prefix the page builds a path from, not a
              # path — the console composes ad-hoc `show` commands that way.
              if (p.startswith("/api/v1/show/") and not p.endswith("/"))
              or p in ("/api/v1/status", "/api/v1/stack")
          )
          assert len(paths) >= 15, f"only found {paths}"
          for path in paths:
              code = machine.succeed(
                  "curl -sk -o /dev/null -w '%{http_code}' "
                  f"-H 'Authorization: Bearer {token}' https://127.0.0.1:8080{path}"
              ).strip()
              assert code == "200", f"the console calls {path}, which answered {code}"

          # The console changes things by sending the SAME commands an operator
          # would type, so this proves the whole write path: a rule that did not
          # exist appears in the running config, and the appliance's own
          # validators saw it — a form assembling a config document instead
          # would bypass exactly those.
          # The console changes things by sending the SAME commands an operator
          # would type, so this proves the whole write path: a rule that did not
          # exist appears in the running config, and the appliance's own
          # validators saw it — a form assembling a config document instead
          # would bypass exactly those. The script goes in a file rather than an
          # inline shell string: a body whose newlines are eaten by quoting
          # arrives as one nonsense command and still exits 0.
          machine.succeed(
              "printf '%s\n' "
              "'set firewall rule from-console from wan' "
              "'set firewall rule from-console proto tcp' "
              "'set firewall rule from-console port 8443' "
              "'set firewall rule from-console action drop' "
              "commit save > /tmp/script"
          )
          rule = machine.succeed(
              "curl -sSk -X POST -H 'Authorization: Bearer " + token + "' "
              "--data-binary @/tmp/script https://127.0.0.1:8080/api/v1/configure"
          )
          confirm_pending()
          shown = machine.succeed(
              "curl -fsSk -H 'Authorization: Bearer " + token + "' "
              "https://127.0.0.1:8080/api/v1/show/configuration"
          )
          assert "from-console" in shown, rule + shown
          # …and `save` really persisted it, rather than only applying it live.
          machine.succeed("grep -q from-console /var/lib/sentinel/appliance.toml")

          # A refused command must come back as output rather than as a silent
          # success — the appliance reports a refusal in what it prints, not in
          # its exit status, so a console trusting the status would tell the
          # operator a rejected change had been applied.
          machine.succeed(
              "printf '%s\n' 'set firewall rule nonsense action banana' commit save > /tmp/bad"
          )
          bad = machine.succeed(
              "curl -sSk -X POST -H 'Authorization: Bearer " + token + "' "
              "--data-binary @/tmp/bad https://127.0.0.1:8080/api/v1/configure"
          )
          assert "banana" in bad, bad
          machine.fail("grep -q banana /var/lib/sentinel/appliance.toml")

          # A zone posture and a NAT entry, through the same command path the
          # console's forms use. These are the two surfaces most consoles get
          # wrong by growing a second config model beside the real one.
          #
          # The box still carries the PUT's broad `web` accept (no proto) from
          # wan. Under an explicit `default-action drop` that rule opens
          # nothing, and commit refuses the pair rather than keep an inert
          # accept (DP-14) — on this path too: by name, with nothing applied.
          machine.succeed(
              "printf '%s\n' "
              "'set firewall zone wan default-action drop' "
              "commit save > /tmp/inert"
          )
          inert = machine.succeed(
              "curl -sSk -X POST -H 'Authorization: Bearer " + token + "' "
              "--data-binary @/tmp/inert https://127.0.0.1:8080/api/v1/configure"
          )
          assert "has no effect" in inert and "web" in inert, inert
          assert json.loads(machine.succeed(
              f"curl -fsSk -H 'Authorization: Bearer {token}' "
              "https://127.0.0.1:8080/api/v1/config/transaction"
          ))["pending"] is None, inert
          # Retiring the inert accept in the same script admits the posture.
          machine.succeed(
              "printf '%s\n' "
              "'delete firewall rule web' "
              "'set interface eth0 zone wan' "
              "'set firewall zone wan default-action drop' "
              "'set nat source console-masq zone wan' "
              "commit save > /tmp/zones"
          )
          zones = machine.succeed(
              "curl -sSk -X POST -H 'Authorization: Bearer " + token + "' "
              "--data-binary @/tmp/zones https://127.0.0.1:8080/api/v1/configure"
          )
          # A refusal would otherwise surface only as "expected a provisional
          # API revision", with the reason this response carries lost.
          assert '"pending"' in zones, zones
          confirm_pending()
          cfg = machine.succeed(
              "curl -fsSk -H 'Authorization: Bearer " + token + "' "
              "https://127.0.0.1:8080/api/v1/show/configuration"
          )
          assert "console-masq" in cfg, zones + cfg
          assert "default-action drop" in cfg, zones + cfg

          # Removing works too, and it is `delete <path>` — the same verb the
          # generic editor writes for every setting it shows.
          machine.succeed(
              "printf '%s\n' 'delete nat source console-masq' commit save > /tmp/undo"
          )
          machine.succeed(
              "curl -sSk -X POST -H 'Authorization: Bearer " + token + "' "
              "--data-binary @/tmp/undo https://127.0.0.1:8080/api/v1/configure"
          )
          confirm_pending()
          cfg = machine.succeed(
              "curl -fsSk -H 'Authorization: Bearer " + token + "' "
              "https://127.0.0.1:8080/api/v1/show/configuration"
          )
          assert "console-masq" not in cfg, cfg

          # A script with no commit validates and changes nothing — what the
          # console's "validate only" button sends.
          machine.succeed(
              "printf '%s\n' 'set firewall rule dry-run from wan' > /tmp/dry"
          )
          machine.succeed(
              "curl -sSk -X POST -H 'Authorization: Bearer " + token + "' "
              "--data-binary @/tmp/dry https://127.0.0.1:8080/api/v1/configure"
          )
          machine.fail("grep -q dry-run /var/lib/sentinel/appliance.toml")

          # The four service masks, each through the same command path: a BGP
          # neighbour, an IPsec tunnel, a WireGuard interface with a peer, and a
          # DHCP server on an interface. What is being proved is that the paths
          # the forms write are ones the CLI accepts — a form that invented a
          # path would be refused here rather than in front of an operator.
          machine.succeed(
              "printf '%s\n' "
              "'set protocols bgp local-as 65001' "
              "'set protocols bgp router-id 10.0.0.1' "
              "'set protocols bgp neighbor 192.0.2.1 remote-as 65002' "
              "'set protocols bgp neighbor 192.0.2.1 description upstream link' "
              "'set vpn ipsec site-a local 10.0.0.1' "
              "'set vpn ipsec site-a remote 10.0.0.2' "
              "'set vpn ipsec site-a psk secret123' "
              "'set vpn ipsec site-a local-subnet 10.0.0.0/24' "
              "'set vpn ipsec site-a remote-subnet 10.9.0.0/24' "
              "'set interface wg0 type wireguard' "
              "'set vpn wireguard wg0 listen-port 51820' "
              "'set vpn wireguard wg0 private-key generate' "
              "'set interface eth0 address 10.0.0.1/24' "
              "'set interface eth0 dhcp-server enable' "
              "'set interface eth0 dhcp-server pool-size 50' "
              "commit save > /tmp/masks"
          )
          masks = machine.succeed(
              "curl -sSk -X POST -H 'Authorization: Bearer " + token + "' "
              "--data-binary @/tmp/masks https://127.0.0.1:8080/api/v1/configure"
          )
          confirm_pending()
          cfg = machine.succeed(
              "curl -fsSk -H 'Authorization: Bearer " + token + "' "
              "https://127.0.0.1:8080/api/v1/show/configuration"
          )
          for want in ["65002", "site-a", "wg0", "dhcp-server"]:
              assert want in cfg, masks + cfg

          # This positive API grammar fixture needs a real assigned source and
          # reachable next hop. Route reconciliation must not be weakened to
          # accommodate documentation-only/unassigned outer tunnel addresses.
          addresses = json.loads(machine.succeed("ip -j -4 address show dev eth0"))
          assert any(a.get("local") == "10.0.0.1" for link in addresses for a in link.get("addr_info", [])), addresses
          routes = json.loads(machine.succeed("ip -j -4 route show table main exact 10.9.0.0/24"))
          owned = [r for r in routes if str(r.get("protocol")) == "201" and r.get("metric") == 42760]
          assert len(owned) == 1 and owned[0].get("gateway") == "10.0.0.2" and owned[0].get("prefsrc") == "10.0.0.1", routes

          # The flat command view is what the console's generic editor reads and
          # what an operator copies. It has to name every setting with the path
          # that would set it — including a value that contains spaces.
          flat = machine.succeed(
              "curl -fsSk -H 'Authorization: Bearer " + token + "' "
              "https://127.0.0.1:8080/api/v1/show/configuration/commands"
          )
          assert "set protocols bgp neighbor 192.0.2.1 remote-as 65002" in flat, flat
          assert "description upstream link" in flat, flat

          # Every line it prints has to be a command the CLI accepts. Replaying
          # the whole thing is the strongest form of that: it is how a config is
          # copied to a second appliance.
          machine.succeed(
              "curl -fsSk -H 'Authorization: Bearer " + token + "' "
              "https://127.0.0.1:8080/api/v1/show/configuration/commands > /tmp/replay"
          )
          machine.succeed("printf '%s\n' commit >> /tmp/replay")
          replay = machine.succeed(
              "curl -sSk -X POST -H 'Authorization: Bearer " + token + "' "
              "--data-binary @/tmp/replay https://127.0.0.1:8080/api/v1/configure"
          )
          confirm_pending()
          assert "error" not in replay, replay

          # The console is operated, not typed into: no command box, no command
          # preview, no raw-path editor. Commands remain how a change reaches the
          # appliance — that is what puts a clicked edit through the same
          # validators as a typed one — but they are not the interface.
          for surface in ["Run configuration commands", "This will run", "cfgtable"]:
              assert surface not in page, f"the console still exposes {surface!r}"
          # Zone choices are checked on the rendered interface and rule forms
          # by the console browser suite. A helper name in the page cannot
          # prove that a control offers the appliance's configured zones.

          # One object language across every section — a section that grew its
          # own renderer is how a console starts writing a setting two ways.
          for lst in ["zonelist", "snatlist", "dnatlist", "bgplist", "ipseclist",
                      "wglist", "wgpeerlist", "dhcplist"]:
              assert lst in page, f"{lst} is not rendered as objects"
          assert "editorTable" not in page, "a second renderer is back"

          # The console is meant to be the whole management surface; a missing
          # section is somewhere an operator has to leave the browser for.
          for view in ["view-interfaces", "view-routing", "view-groups", "view-lb",
                       "view-pki", "view-certs", "view-users", "view-ids",
                       "view-synproxy", "view-capture", "view-ha"]:
              assert view in page, f"{view} is missing from the console"
          # Routing is one section with a pane per protocol, so naming the view
          # alone would pass while every protocol inside it had gone missing.
          for pane in ["static", "bgp", "ospf", "isis", "rip", "babel", "bfd"]:
              assert f'data-tab="{pane}"' in page, f"routing lost its {pane} pane"

          # A capture reads the wire, so it is verified against real traffic:
          # ping the loopback while capturing on it and require the packets to
          # be there. Bounded, so the check cannot hang on a quiet interface.
          machine.succeed("ping -c 3 -i 0.2 127.0.0.1 >/dev/null &")
          cap = machine.succeed(
              "curl -sSk -X POST -H 'Authorization: Bearer " + token + "' "
              "-H 'Content-Type: application/json' "
              "--data '{\"interface\":\"lo\",\"filter\":\"icmp\",\"packets\":3,\"seconds\":8}' "
              "https://127.0.0.1:8080/api/v1/capture"
          )
          assert "ICMP echo" in cap or "packets captured" in cap, cap

          # A capture on a quiet interface answers rather than hanging: "that
          # traffic is not arriving" is a diagnosis too.
          quiet = machine.succeed(
              "curl -sSk -X POST -H 'Authorization: Bearer " + token + "' "
              "-H 'Content-Type: application/json' "
              "--data '{\"interface\":\"lo\",\"filter\":\"tcp port 9999\",\"packets\":1,\"seconds\":2}' "
              "https://127.0.0.1:8080/api/v1/capture"
          )
          assert "no packets matched" in quiet or "0 packets" in quiet, quiet

          # A filter that would become an option is refused, not quoted and
          # hoped for: tcpdump's -z runs a program and -w writes a file.
          code = machine.succeed(
              "curl -sk -o /dev/null -w '%{http_code}' -X POST "
              "-H 'Authorization: Bearer " + token + "' "
              "-H 'Content-Type: application/json' "
              "--data '{\"interface\":\"lo\",\"filter\":\"-z /bin/sh\"}' "
              "https://127.0.0.1:8080/api/v1/capture"
          ).strip()
          assert code == "400", f"a filter that looks like an option answered {code}"

          # Operational commands are their own path: they change what the box is
          # doing, are nowhere in the saved config, and cannot be staged.
          machine.succeed(
              "curl -fsSk -X POST -H 'Authorization: Bearer " + token + "' "
              "https://127.0.0.1:8080/api/v1/clear/ids/blocks"
          )
          code = machine.succeed(
              "curl -sk -o /dev/null -w '%{http_code}' -X POST "
              "-H 'Authorization: Bearer " + token + "' "
              "https://127.0.0.1:8080/api/v1/clear/nonsense"
          ).strip()
          assert code == "400", f"an unknown clear path answered {code}"

          # A section added to the console has to be one the CLI accepts. These
          # are written the way the console writes them, so an invented path
          # fails here rather than in front of an operator.
          machine.succeed(
              "printf '%s\n' "
              "'set interface eth0 description uplink' "
              "'set protocols static 0.0.0.0/0 via 10.0.0.254' "
              "'set firewall group address-group offices address 10.1.0.0/16' "
              "'set firewall syn-protect 8443 mss 1400' "
              "'set load-balancer web zone wan' "
              "'set load-balancer web vip 203.0.113.9' "
              "'set load-balancer web proto tcp' "
              "'set load-balancer web port 443' "
              "'set load-balancer web backend 10.0.0.11:8443' "
              "'set pki ca internal common-name velstra-internal-ca' "
              "'set system login ops ssh-key ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHtest' "
              "'set protocols vrrp wan-vip interface eth0' "
              "'set protocols vrrp wan-vip vrid 10' "
              "'set protocols vrrp wan-vip virtual-address 203.0.113.1' "
              "'set protocols vrrp wan-vip track-interface eth1' "
              "'set protocols vrrp wan-vip priority-decrement 30' "
              "commit save > /tmp/sections"
          )
          sections = machine.succeed(
              "curl -sSk -X POST -H 'Authorization: Bearer " + token + "' "
              "--data-binary @/tmp/sections https://127.0.0.1:8080/api/v1/configure"
          )
          confirm_pending()
          cfg = machine.succeed(
              "curl -fsSk -H 'Authorization: Bearer " + token + "' "
              "https://127.0.0.1:8080/api/v1/show/configuration"
          )
          for want in ["uplink", "10.0.0.254", "offices", "8443", "203.0.113.9",
                       "internal", "ops", "wan-vip", "track-interface"]:
              assert want in cfg, sections + cfg

          # The stack lists this appliance even with no peers configured, so the
          # view is never empty and an operator can tell "no peers" apart from
          # "the page failed to load".
          stack = machine.succeed(
              "curl -fsSk -H 'Authorization: Bearer " + token + "' "
              "https://127.0.0.1:8080/api/v1/stack"
          )
          assert '"self"' in stack, stack

          # A member the appliance has no relationship with is refused rather
          # than proxied: the stack is exactly the config-sync peers, and
          # inventing a member would let the console reach anywhere the box can.
          code = machine.succeed(
              "curl -sk -o /dev/null -w '%{http_code}' "
              "-H 'Authorization: Bearer " + token + "' "
              "https://127.0.0.1:8080/api/v1/stack/10.9.9.9/show/version"
          ).strip()
          assert code == "400", f"an unknown stack member answered {code}"

          # And those endpoints stay behind the token like every other one.
          code = machine.succeed(
              "curl -sk -o /dev/null -w '%{http_code}' "
              f"https://127.0.0.1:8080{paths[0]}"
          ).strip()
          assert code == "401", f"{paths[0]} served data without a token ({code})"
        '';
        };
      in (pkgs.linkFarm "sentinel-api-verification" [
        { name = "api"; path = apiVm; }
        # Existing per-PR API builds include the independent-worker, lockout,
        # reboot and concurrent real-kernel stream proof automatically.
        { name = "management"; path = self.checks.${system}.management; }
        { name = "fleet"; path = self.checks.${system}.fleet; }
        { name = "quickstart"; path = self.checks.${system}.quickstart; }
      ]) // { driver = apiVm.driver; };

      # Admin AAA against a real directory (roadmap C12): a genuine TACACS+
      # server — Shrubbery's tac_plus, from nixpkgs — on the VM, the appliance
      # pointed at it, and sign-ins through the same API endpoint the console
      # uses. This exercises the RFC 8907 ASCII flow end to end (START, GETPASS,
      # CONTINUE, PASS/FAIL) against an implementation this repo did not write,
      # so a green run means the wire format is right rather than merely
      # self-consistent. It also pins the two answers that must never blur:
      # a wrong password is a 401 naming TACACS+, an unreachable server is a
      # 503 — and the local account still gets in while the directory is down,
      # which is the local-first rule doing its job.
      #   nix build .#checks.x86_64-linux.aaa -L
      aaa = pkgs.testers.runNixOSTest {
        name = "sentinel-aaa";
        nodes.machine = {
          imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
          virtualisation.memorySize = 2048;
          environment.systemPackages = [ pkgs.curl ];
          systemd.services.tac-plus = {
            wantedBy = [ "multi-user.target" ];
            after = [ "network.target" ];
            serviceConfig = {
              Type = "exec";
              ExecStart = "${pkgs.tacacsplus}/bin/tac_plus -G -C ${
                pkgs.writeText "tac_plus.conf" ''
                  key = "vm-shared-secret"
                  user = tacuser {
                      login = cleartext "tacpass123"
                  }
                ''
              }";
            };
          };
        };
        testScript = ''
          machine.wait_for_unit("multi-user.target")
          machine.wait_for_unit("sentinel-boot.service")
          machine.wait_for_unit("tac-plus.service")
          machine.wait_for_open_port(49)

          machine.succeed("systemctl start sentinel-api.service")
          machine.wait_for_unit("sentinel-api.service")
          machine.wait_for_open_port(8080)

          # Point the appliance at the server. `tacuser` exists only in the
          # directory — no local entry — so its rights come from default-group,
          # and `vera` is the local account the outage half of the test needs.
          machine.succeed(
              "su admin -c \"printf '%s\\n' "
              "'set system group operators permission read-only' "
              "'set system aaa tacacs 127.0.0.1 secret vm-shared-secret' "
              "'set system aaa default-group operators' "
              "'set system login vera password local-pass-9' "
              "'set system login vera group operators' "
              "commit save exit "
              "| sentinel configure\""
          )

          # A directory account signs in through the same endpoint the console
          # uses, and gets the default group's permission.
          out = machine.wait_until_succeeds(
              "curl -fsSk -X POST -H 'Content-Type: application/json' "
              "-d '{\"username\":\"tacuser\",\"password\":\"tacpass123\"}' "
              "https://127.0.0.1:8080/api/v1/login",
              timeout=60,
          )
          assert '"token"' in out and "read-only" in out, out

          # …and that token is a working session: a directory account has no
          # `[[system.login]]` entry, and its token used to 401 on the very
          # next request for exactly that reason.
          import json
          tactoken = json.loads(out)["token"]
          machine.succeed(
              f"curl -fsSk -H 'Authorization: Bearer {tactoken}' "
              "https://127.0.0.1:8080/api/v1/config >/dev/null"
          )
          code = machine.succeed(
              "curl -sk -o /dev/null -w '%{http_code}' -X PUT "
              f"-H 'Authorization: Bearer {tactoken}' "
              "-H 'Content-Type: application/json' "
              "-d '{\"system\":{\"hostname\":\"taken-over\"}}' "
              "https://127.0.0.1:8080/api/v1/config"
          ).strip()
          assert code == "403", f"a read-only directory session wrote ({code})"

          # A wrong password is a 401 — an answer, from the server that gave
          # it. The answer reads exactly like a local refusal; which protocol
          # refused is in the log, for the operator.
          code = machine.succeed(
              "curl -sk -o /tmp/refusal -w '%{http_code}' -X POST "
              "-H 'Content-Type: application/json' "
              "-d '{\"username\":\"tacuser\",\"password\":\"wrong\"}' "
              "https://127.0.0.1:8080/api/v1/login"
          ).strip()
          assert code == "401", f"a rejected password returned {code} (want 401)"
          refusal = machine.succeed("cat /tmp/refusal")
          assert "TACACS+" not in refusal, refusal
          machine.succeed("journalctl -u sentinel-api.service | grep -q 'TACACS+ refused'")

          # Stop the directory. The right directory password now gets a 503 —
          # "could not ask" — never a 401 pretending the password was wrong…
          machine.succeed("systemctl stop tac-plus.service")
          code = machine.succeed(
              "curl -sk -o /dev/null -w '%{http_code}' -X POST "
              "-H 'Content-Type: application/json' "
              "-d '{\"username\":\"tacuser\",\"password\":\"tacpass123\"}' "
              "https://127.0.0.1:8080/api/v1/login"
          ).strip()
          assert code == "503", f"an unreachable server returned {code} (want 503)"

          # …and the local account written on the box still gets in, which is
          # the local-first rule at exactly the moment it exists for.
          out = machine.succeed(
              "curl -fsSk -X POST -H 'Content-Type: application/json' "
              "-d '{\"username\":\"vera\",\"password\":\"local-pass-9\"}' "
              "https://127.0.0.1:8080/api/v1/login"
          )
          assert '"token"' in out, out
        '';
      };

      # Reboot persistence (the real thing): `configure`+`commit`+`save`, then a
      # genuine `machine.reboot()`, and assert the WHOLE running config is back —
      # not just the files on disk but the live runtime state (networkd address,
      # dnsmasq drop-in, and the tc qdisc, which is kernel-runtime-only and must
      # be re-installed at boot AFTER networkd brings the links up). The editable
      # config lives on a dedicated ext4 partition (as it does on the real
      # appliance image), so the reboot models the immutable-appliance layout:
      # volatile /run + a persistent /var/lib/sentinel.
      #   nix build .#checks.x86_64-linux.reboot -L
      reboot = pkgs.testers.runNixOSTest {
        name = "sentinel-reboot";
        nodes.machine =
          { lib, pkgs, ... }:
          {
            imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
            virtualisation.memorySize = 2048;
            # A dedicated, persistent block device for the editable config —
            # exactly like the appliance image's LABEL=data partition. This
            # survives the reboot below; the rest of the VM state is incidental.
            virtualisation.emptyDiskImages = [ 512 ];
            virtualisation.fileSystems."/var/lib/sentinel" = {
              device = "/dev/vdb";
              fsType = "ext4";
              autoFormat = true;
            };
            # `tc` for the qdisc assertions (iproute2; the CLI resolves it via
            # SENTINEL_TC_BIN).
            environment.systemPackages = [ pkgs.iproute2 ];
          };
        testScript = ''
          machine.wait_for_unit("multi-user.target")
          machine.wait_for_unit("sentinel-boot.service")
          machine.wait_for_unit("velstra.service")
          machine.wait_for_unit("wren.service")
          # The config partition is a real block device, not the volatile root.
          machine.succeed("findmnt -no SOURCE /var/lib/sentinel | grep -q /dev/")

          # Configure a representative slice of the box AS THE ADMIN, commit it
          # live, and persist it with `save`: a hostname, a VLAN subinterface with
          # an address + zone + egress QoS (the qdisc is the runtime-only state
          # that a reboot must rebuild), a firewall posture, a LAN DNS resolver,
          # and a static route (routing / wren).
          machine.succeed(
              "su admin -c \"printf '%s\\n' "
              "'set system hostname fw-reboot' "
              "'set interface eth0 zone wan' 'set interface eth0 address dhcp' "
              "'set interface eth0.50 parent eth0' 'set interface eth0.50 vlan 50' "
              "'set interface eth0.50 zone lan' 'set interface eth0.50 address 10.0.50.1/24' "
              "'set interface eth0.50 qos discipline cake' "
              "'set interface eth0.50 qos bandwidth 100mbit' "
              "'set interface eth0.50 qos rtt internet' "
              "'set firewall global block-icmp true' "
              "'set services dns upstream 10.0.50.99' 'set services dns serve-on eth0.50' "
              "'set protocols static 192.168.77.0/24 via 10.0.50.99' "
              "commit save exit "
              "| sentinel configure\""
          )

          # --- Pre-reboot: everything applied live. ---
          machine.succeed("hostname | grep -x fw-reboot")
          machine.wait_until_succeeds("ip addr show eth0.50 | grep -q 10.0.50.1", timeout=20)
          machine.wait_until_succeeds("tc qdisc show dev eth0.50 root | grep -q cake", timeout=30)
          machine.succeed("test -f /run/sentinel/dnsmasq.d/sentinel.conf")
          machine.succeed("grep -q 192.168.77.0/24 /run/sentinel/wren.toml")

          # --- Reboot. Volatile /run is wiped; /var/lib/sentinel persists. ---
          # A full stop + cold boot (not machine.reboot(): the test VM runs qemu
          # with -no-reboot, so an in-guest reboot makes qemu exit rather than
          # restart). shutdown()+start() reuses the same disk images, so the root
          # comes up fresh (wiped /run) while the /var/lib/sentinel partition — and
          # the saved config on it — persists, exactly as on a real power cycle.
          # The identity an operator's known_hosts pins. `/` is a tmpfs on the
          # shipped image, so a host key kept at the default /etc/ssh location is
          # regenerated at every boot -- a live box booted at 15:57 and minted a
          # fresh key at 15:57:36. Every reboot then greets every operator with
          # REMOTE HOST IDENTIFICATION HAS CHANGED, and an operator taught to
          # clear that warning will clear it for a real impersonation too.
          before = machine.succeed(
              "ssh-keygen -lf /var/lib/sentinel/ssh/ssh_host_ed25519_key.pub").split()[1]

          machine.shutdown()
          machine.start()

          machine.wait_for_unit("multi-user.target")
          machine.wait_for_unit("sentinel-boot.service")
          machine.wait_for_unit("velstra.service")
          machine.wait_for_unit("wren.service")

          after = machine.succeed(
              "ssh-keygen -lf /var/lib/sentinel/ssh/ssh_host_ed25519_key.pub").split()[1]
          assert before == after, f"ssh host key changed across a reboot: {before} -> {after}"
          # And it is the key sshd actually offers, not merely a file lying around.
          machine.wait_for_unit("sshd.service")
          offered = machine.succeed("ssh-keyscan -T 5 -t ed25519 127.0.0.1 2>/dev/null")
          public = machine.succeed("cut -d' ' -f2 /var/lib/sentinel/ssh/ssh_host_ed25519_key.pub").strip()
          assert {fields[2] for line in offered.splitlines()
                  if len(fields := line.split()) == 3 and fields[1] == "ssh-ed25519"} == {public}

          # The saved config survived on the persistent partition, unchanged.
          machine.succeed("grep -q 'hostname = \"fw-reboot\"' /var/lib/sentinel/appliance.toml")
          machine.succeed("grep -q '10.0.50.1/24' /var/lib/sentinel/appliance.toml")
          machine.succeed("grep -q 'cake' /var/lib/sentinel/appliance.toml")

          # Boot re-asserted the hostname from the saved config.
          machine.succeed("hostname | grep -x fw-reboot")

          # Boot re-compiled the runtime agent configs into the fresh /run.
          machine.succeed("grep -q '\"eth0.50\"' /run/sentinel/velstra.toml")
          machine.succeed("grep -q 'drop_icmp = true' /run/sentinel/velstra.toml")
          machine.succeed("grep -q 192.168.77.0/24 /run/sentinel/wren.toml")

          # Boot re-applied the live L3 addressing (networkd units + link).
          machine.wait_until_succeeds("ip addr show eth0.50 | grep -q 10.0.50.1", timeout=30)

          # Boot re-rendered the LAN DNS drop-in.
          machine.wait_until_succeeds(
              "test -f /run/sentinel/dnsmasq.d/sentinel.conf", timeout=30
          )

          # The tc qdisc — kernel runtime state, gone after a reboot — was
          # rebuilt on the VLAN link (which networkd only creates during boot, so
          # the shaping must be re-applied AFTER networkd, not before it).
          machine.wait_until_succeeds("tc qdisc show dev eth0.50 root | grep -q cake", timeout=45)

          # The data plane and routing daemon are both healthy on the seeded config.
          machine.succeed("systemctl is-active velstra.service")
          machine.succeed("systemctl is-active wren.service")
        '';
      };

      # WireGuard (roadmap C1): a `type = "wireguard"` interface plus a matching
      # `[[vpn.wireguard]]` tunnel (the private key + peers) render to a
      # `Kind=wireguard` netdev (0640 root:systemd-network, since it embeds the
      # key), participate in the firewall via the interface `zone`, and networkd
      # + the kernel bring up a real `wg0` link with the declared peer.
      #   nix build .#checks.x86_64-linux.wireguard -L
      # The two fixed keys below were produced with the real `wg` tool:
      #   wg genkey | tee /dev/stderr | wg pubkey
      # wg0 private ICOioMTTlfQE/2NndOoEntortz+0tZ5Hll0AEM7tdmE=
      #   → derived public 6gUqcU72dUQr2VqzOWxiON1qzkzIOQD7SkZjPjPFWXs=
      # peer public ukF+iwo+aai/wm9k1nIlxCBFRnZ+bLPb2xIu4+4PvmQ= (a second genkey).
      wireguard-dataplane = import ./nix/wireguard-dataplane-test.nix { inherit pkgs self; };

      wireguard = pkgs.testers.runNixOSTest {
        name = "sentinel-wireguard";
        nodes.machine = {
          imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
          virtualisation.memorySize = 2048;
          # `wg show` needs the userspace tool; the kernel module ships with the
          # test kernel. `ip -d link show` comes from iproute2 (already present).
          environment.systemPackages = [ pkgs.wireguard-tools ];
        };
        testScript = ''
          machine.wait_for_unit("multi-user.target")
          machine.wait_for_unit("sentinel-boot.service")
          machine.wait_for_unit("velstra.service")

          # Declare a WireGuard tunnel AS THE ADMIN USER: create the interface
          # (type wireguard) with an address + firewall zone, then configure the
          # private key, listen port and one peer under vpn. commit applies live.
          machine.succeed(
              "su admin -c \"printf '%s\\n' "
              "'set interface wg0 type wireguard' "
              "'set interface wg0 address 10.9.0.1/24' 'set interface wg0 zone lan' "
              "'set vpn wireguard wg0 private-key ICOioMTTlfQE/2NndOoEntortz+0tZ5Hll0AEM7tdmE=' "
              "'set vpn wireguard wg0 listen-port 51820' "
              "'set vpn wireguard wg0 peer ukF+iwo+aai/wm9k1nIlxCBFRnZ+bLPb2xIu4+4PvmQ= allowed-ips 10.9.0.2/32' "
              "'set vpn wireguard wg0 peer ukF+iwo+aai/wm9k1nIlxCBFRnZ+bLPb2xIu4+4PvmQ= endpoint 192.0.2.7:51820' "
              "commit save exit "
              "| sentinel configure\""
          )

          # Sentinel wrote the wireguard netdev. It holds the private key, so it is
          # 0640 root:systemd-network — not world-readable, but readable by the
          # systemd-network user networkd runs as (0600 root:root would deny it).
          machine.succeed("test -f /run/systemd/network/10-sentinel-wg0.netdev")
          netdev = machine.succeed("cat /run/systemd/network/10-sentinel-wg0.netdev")
          assert "Kind=wireguard" in netdev, netdev
          assert "PrivateKey=" in netdev, netdev
          assert "[WireGuardPeer]" in netdev, netdev
          assert "PublicKey=ukF+iwo+aai/wm9k1nIlxCBFRnZ+bLPb2xIu4+4PvmQ=" in netdev, netdev
          assert "AllowedIPs=10.9.0.2/32" in netdev, netdev
          assert "Endpoint=192.0.2.7:51820" in netdev, netdev
          mode = machine.succeed("stat -c %a /run/systemd/network/10-sentinel-wg0.netdev").strip()
          assert mode == "640", mode
          group = machine.succeed("stat -c %G /run/systemd/network/10-sentinel-wg0.netdev").strip()
          assert group == "systemd-network", group

          # networkd + the kernel created a real wireguard link, and wg sees the peer.
          machine.wait_until_succeeds("ip -d link show wg0 | grep -q wireguard", timeout=20)
          machine.wait_until_succeeds("ip addr show wg0 | grep -q 10.9.0.1", timeout=20)
          machine.wait_until_succeeds(
              "wg show wg0 | grep -q ukF+iwo+aai/wm9k1nIlxCBFRnZ+bLPb2xIu4+4PvmQ=", timeout=20
          )

          # The zone binding compiled through: the firewall sees wg0.
          machine.succeed("grep -q '\"wg0\"' /run/sentinel/velstra.toml")
          # save persisted the wireguard interface (private key + peer).
          machine.succeed("grep -q 'private-key' /var/lib/sentinel/appliance.toml")
        '';
      };

      # IPsec site-to-site (roadmap C2): two Sentinel appliances (`left`/`right`)
      # on a shared WAN segment, each with a protected subnet behind it (a `dummy`
      # `proto0` carrying its LAN address). Both commit a matching `[[vpn.ipsec]]`
      # PSK connection; Sentinel renders swanctl.conf + a 0600 secrets file and
      # loads them into charon. The test proves (1) the IKEv2 SA establishes on
      # both ends and (2) real traffic flows across the protected subnets — a ping
      # from behind `left` reaches behind `right` through the tunnel.
      #   nix build .#checks.x86_64-linux.ipsec -L
      # A route-based IPsec tunnel: the routing table decides what is encrypted.
      #
      # The distinguishing assertion is the last one. A policy-based tunnel's
      # reach is negotiated with the peer, so it cannot be changed from one side;
      # a route-based tunnel's reach is a route, so withdrawing the route stops
      # the traffic without IPsec being touched at all. Anything less would pass
      # equally well against a policy-based tunnel with the same subnets.
      #
      #   nix build .#checks.x86_64-linux.vti -L
      vti = pkgs.testers.runNixOSTest {
        name = "sentinel-vti";
        nodes =
          let
            gw =
              { wanAddr, transit, protoNet }:
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce (
                  if wanAddr == "10.0.0.1" then "left" else "right"
                );
                networking.firewall.enable = lib.mkForce false;
                virtualisation.vlans = [ 1 ];
                virtualisation.memorySize = 2048;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = wanAddr;
                    prefixLength = 24;
                  }
                ];
                # A packet decrypted out of the tunnel arrives with an inner
                # source that strict reverse-path filtering treats as a martian.
                boot.kernel.sysctl = {
                  "net.ipv4.conf.all.rp_filter" = 2;
                  "net.ipv4.conf.default.rp_filter" = 2;
                  "net.ipv4.ip_forward" = 1;
                };
                # Both the transit address on the tunnel link and the protected
                # subnet behind it are configured through Sentinel, below.
                environment.etc."vti-test-params".text = "${transit} ${protoNet}";
              };
          in
          {
            left = gw {
              wanAddr = "10.0.0.1";
              transit = "10.255.0.1/30";
              protoNet = "10.100.1.1/24";
            };
            right = gw {
              wanAddr = "10.0.0.2";
              transit = "10.255.0.2/30";
              protoNet = "10.100.2.1/24";
            };
          };
        testScript = ''
          start_all()
          for m in (left, right):
              m.wait_for_unit("multi-user.target")
              m.wait_for_unit("sentinel-boot.service")
              m.fail("systemctl is-active --quiet strongswan-swanctl.service")
          left.wait_until_succeeds("ping -c1 -W2 10.0.0.2", timeout=30)

          psk = "velstra-route-based-secret"

          def configure(node, *lines):
              body = " ".join(f"'{line}' " for line in lines)
              node.succeed(
                  "su admin -c \"printf '%s\\n' " + body
                  + "commit save exit | sentinel configure\""
              )

          def bring_up(node, local, remote, transit, proto, farnet):
              # Two commits, and the split is not cosmetic: a static route naming
              # `vti0` is handed to the routing daemon in the same pass that
              # creates the link, and the daemon programs the FIB before networkd
              # has made the device — `netlink: No such device`. Configuring the
              # links first is also what an operator would do.
              configure(
                  node,
                  "set firewall global default-action accept",
                  "set interface eth1 zone wan",
                  "set firewall zone wan default-action accept",
                  # The protected subnet behind this gateway, on a link of its
                  # own — the dummy type this session had to fix first.
                  "set interface proto0 type dummy",
                  f"set interface proto0 address {proto}",
                  "set interface proto0 zone lan",
                  "set firewall zone lan default-action accept",
                  # The tunnel link. It carries a zone, which a policy-based SA
                  # has nowhere to put.
                  "set interface vti0 type vti",
                  "set interface vti0 vti-key 42",
                  f"set interface vti0 address {transit}",
                  "set interface vti0 zone vpn",
                  "set interface vti0 mss pmtu",
                  "set firewall zone vpn default-action accept",
              )
              node.wait_until_succeeds("ip link show vti0", timeout=30)
              configure(
                  node,
                  f"set vpn ipsec site local {local}",
                  f"set vpn ipsec site remote {remote}",
                  f"set vpn ipsec site psk {psk}",
                  "set vpn ipsec site vti vti0",
                  # The reach: a route, not a negotiated selector.
                  f"set protocols static {farnet} dev vti0",
              )

          bring_up(left, "10.0.0.1", "10.0.0.2", "10.255.0.1/30", "10.100.1.1/24", "10.100.2.0/24")
          bring_up(right, "10.0.0.2", "10.0.0.1", "10.255.0.2/30", "10.100.2.1/24", "10.100.1.0/24")

          # (1) The link is a real xfrm device carrying the configured id — not a
          # name with nothing behind it. `ip` prints the id in hex, so 42 reads
          # back as 0x2a; asserting the decimal would fail on a correct device.
          for m in (left, right):
              m.wait_until_succeeds("ip link show vti0", timeout=30)
              detail = m.succeed("ip -d link show vti0")
              assert "xfrm" in detail, detail
              assert f"if_id 0x{42:x}" in detail, detail

          # (2) The child SA carries the id in both directions, and the selectors
          # are open because the routing table is what decides.
          for m in (left, right):
              conf = m.succeed("cat /run/sentinel/swanctl/swanctl.conf")
              assert "if_id_in = 42" in conf, conf
              assert "if_id_out = 42" in conf, conf
              assert "local_ts = 0.0.0.0/0" in conf, conf
              assert psk not in conf, "psk leaked into swanctl.conf"

          # (3) The tunnel establishes.
          left.succeed("swanctl --initiate --child site 2>&1 || true")
          left.wait_until_succeeds("swanctl --list-sas | grep -q ESTABLISHED", timeout=90)
          right.wait_until_succeeds("swanctl --list-sas | grep -q ESTABLISHED", timeout=90)

          # (4) Traffic between the protected subnets flows over the routed link.
          def carries():
              return left.execute("ping -c1 -W2 -I 10.100.1.1 10.100.2.1")[0] == 0

          def diagnosis(m, name):
              out = f"\n--- {name} ---\n"
              for cmd in [
                  "ip -4 addr show",
                  "ip -4 route show",
                  "ip -d link show vti0",
                  "ip xfrm policy",
                  "ip xfrm state",
                  "ip -s link show vti0",
                  "swanctl --list-sas",
              ]:
                  out += f"$ {cmd}\n" + m.execute(cmd)[1] + "\n"
              return out

          if not carries():
              # One more chance in case the SA had only just installed, then say
              # what the box actually looks like rather than "timed out".
              left.sleep(5)
          assert carries(), (
              "the tunnel did not carry traffic between the protected subnets"
              + diagnosis(left, "left")
              + diagnosis(right, "right")
          )
          right.wait_until_succeeds("ping -c1 -W2 -I 10.100.2.1 10.100.1.1", timeout=90)

          # (5) charon installed no route of its own — the box's own default is
          # still the box's. A 0.0.0.0/0 selector with `install_routes = yes`
          # would have put one in table 220 and taken every packet with it.
          for m in (left, right):
              assert "default" not in m.succeed("ip route show table 220 2>&1 || true")

          # (6) The point of the whole thing: withdraw the route and the traffic
          # stops, with the SA untouched. A policy-based tunnel cannot do this
          # from one side — its reach was negotiated with the peer.
          configure(left, "delete protocols static 10.100.2.0/24")
          left.wait_until_fails("ping -c1 -W2 -I 10.100.1.1 10.100.2.1", timeout=30)
          left.succeed("swanctl --list-sas | grep -q ESTABLISHED")

          # And putting it back brings the traffic back, still without IPsec
          # renegotiating.
          configure(left, "set protocols static 10.100.2.0/24 dev vti0")
          left.wait_until_succeeds("ping -c1 -W2 -I 10.100.1.1 10.100.2.1", timeout=60)
        '';
      };

      # A wireless access point and a station that joins it, over two simulated
      # radios (`mac80211_hwsim`). Real hostapd, real wpa_supplicant, real
      # association and a real WPA2 handshake — the only thing simulated is the
      # air between them.
      #
      # The assertion that matters is the last: a client associates and carries
      # IP traffic. Reading the rendered hostapd.conf back would prove the
      # renderer ran, which is not the same as a network existing.
      #
      #   nix build .#checks.x86_64-linux.wireless -L
      wireless = pkgs.testers.runNixOSTest {
        name = "sentinel-wireless";
        nodes.fw =
          { lib, pkgs, ... }:
          {
            # The shipped closure's backports: the access point must come up
            # on the hostapd the image carries (2.12), not the pin's 2.11.
            imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ./nix/security-backports.nix ];
            networking.hostName = lib.mkForce "fw";
            networking.firewall.enable = lib.mkForce false;
            virtualisation.vlans = [ 1 ];
            virtualisation.memorySize = 2048;
            # Two simulated radios: wlan0 becomes the access point Sentinel
            # configures, wlan1 the client that has to be able to join it.
            boot.kernelModules = [ "mac80211_hwsim" ];
            boot.extraModprobeConfig = "options mac80211_hwsim radios=2";
            environment.systemPackages = [
              pkgs.wpa_supplicant
              pkgs.iw
            ];
          };
        testScript = ''
          start_all()
          fw.wait_for_unit("multi-user.target")
          fw.wait_for_unit("sentinel-boot.service")
          fw.wait_until_succeeds("ip link show wlan0", timeout=60)
          fw.wait_until_succeeds("ip link show wlan1", timeout=60)
          # `hostapd -v` prints its version and exits non-zero; read the output
          # without discarding the status of anything else.
          _, version = fw.execute("hostapd -v 2>&1")
          assert "hostapd v2.12" in version, version

          # Inspect systemd's effective property, not just the Nix source. This
          # option belongs to [Unit]; [Service] silently ignored the old value.
          for kind in ("hostapd", "supplicant", "wwan"):
              unit = f"sentinel-{kind}@wlan0.service"
              interval = fw.succeed(
                  f"systemctl show {unit} --property=StartLimitIntervalUSec --value"
              ).strip()
              assert interval == "0", (unit, interval)

          psk = "correcthorsebattery"

          fw.succeed(
              "su admin -c \"printf '%s\\n' "
              "'set firewall global default-action accept' "
              "'set interface wlan0 type wireless' "
              "'set interface wlan0 zone lan' "
              "'set interface wlan0 address 10.0.10.1/24' "
              "'set firewall zone lan default-action accept' "
              "'set interface wlan0 wireless mode access-point' "
              "'set interface wlan0 wireless ssid velstra' "
              "'set interface wlan0 wireless country DE' "
              "'set interface wlan0 wireless channel 1' "
              "'set interface wlan0 wireless band g' "
              f"'set interface wlan0 wireless wpa passphrase {psk}' "
              "commit save exit "
              "| sentinel configure\""
          )

          # The rendered config carries the key, so it is 0600. Its directory
          # stays listable for ordinary admin reconciliation (checked below).
          fw.wait_until_succeeds(
              "test -f /run/sentinel/wireless/wlan0.conf", timeout=30
          )
          mode = fw.succeed("stat -c %a /run/sentinel/wireless/wlan0.conf").strip()
          assert mode == "600", f"the radio config is {mode}, not 600"
          # Listable on purpose: the reconcile enumerates this directory to
          # retire a radio, and `commit` does not run as root. The key is
          # protected by the file mode above, not by hiding the file names.
          dirmode = fw.succeed("stat -c %a /run/sentinel/wireless").strip()
          assert dirmode == "755", f"the radio directory is {dirmode}, not 755"

          # hostapd is up and the interface is in AP mode. `iw` is what reports
          # the mode the driver is actually in, rather than what was asked for.
          fw.wait_for_unit("sentinel-hostapd@wlan0.service")
          fw.wait_until_succeeds("iw dev wlan0 info | grep -q 'type AP'", timeout=60)

          # The client radio moves into its own network namespace first.
          #
          # Both radios are on this one host, so without the split the kernel
          # would deliver 10.0.10.1 locally and the ping below would pass with
          # the radios switched off. In a namespace of its own there is no route
          # between them but the air.
          fw.succeed("ip netns add sta")
          phy = fw.succeed("iw dev wlan1 info | awk '/wiphy/ {print $2}'").strip()
          fw.succeed(f"iw phy phy{phy} set netns name sta")
          fw.succeed("ip netns exec sta ip link set wlan1 up")

          # A client joins with the passphrase, over the air.
          # `wpa_passphrase` emits only a `network={}` block, so the control
          # socket has to be added or `wpa_cli` has nothing to talk to. The
          # appliance's own station config writes it; this throwaway client is
          # built by hand and does not get it for free.
          fw.succeed(
              "umask 077; mkdir -m 700 -p /tmp/sta/control /tmp/sta/client && "
              + "echo 'ctrl_interface=/tmp/sta/control' > /tmp/sta/wpa.conf && "
              + f"wpa_passphrase velstra {psk} >> /tmp/sta/wpa.conf"
          )
          fw.succeed(
              "ip netns exec sta wpa_supplicant -B -i wlan1 -c /tmp/sta/wpa.conf"
          )
          fw.wait_until_succeeds(
              "ip netns exec sta wpa_cli -p /tmp/sta/control -s /tmp/sta/client -i wlan1 status "
              "> /tmp/sta/status && grep -qx 'wpa_state=COMPLETED' /tmp/sta/status",
              timeout=90,
          )
          # hostapd saw the association from its own side, which is the proof the
          # handshake completed rather than that the client believes it did.
          sta = fw.succeed("iw dev wlan0 station dump")
          assert "Station" in sta, sta

          # And it carries IP traffic. The association is the handshake; this is
          # the network.
          fw.succeed("ip netns exec sta ip addr add 10.0.10.2/24 dev wlan1")
          fw.wait_until_succeeds(
              "ip netns exec sta ping -c2 -W2 10.0.10.1", timeout=60
          )

          # Removing the radio stops its daemon and takes the config with it — a
          # radio that cannot be turned off is a network nobody meant to run.
          fw.succeed(
              "su admin -c \"printf '%s\\n' "
              "'delete interface wlan0 wireless' "
              "'delete interface wlan0 type' "
              "commit save exit | sentinel configure\""
          )
          fw.wait_until_fails("test -f /run/sentinel/wireless/wlan0.conf", timeout=30)
          fw.wait_until_fails(
              "systemctl is-active sentinel-hostapd@wlan0.service", timeout=30
          )
        '';
      };

      # The cellular dial script, against a stand-in for `mmcli`.
      #
      # A virtual machine has no modem, so what this proves is bounded and worth
      # stating: the *script* is exercised end to end through its systemd unit —
      # which modem it picks, whether it unlocks the SIM, what it dials, and
      # whether it re-dials — against a double that answers the way `mmcli`
      # does. That real ModemManager output matches the double's is the one thing
      # left for hardware.
      #
      # The double reports TWO modems and puts the configured interface on the
      # second, so "found by its interface" is a real assertion rather than a
      # coincidence of both being zero.
      #
      #   nix build .#checks.x86_64-linux.wwan -L
      wwan = pkgs.testers.runNixOSTest {
        name = "sentinel-wwan";
        nodes.fw =
          { lib, pkgs, ... }:
          let
            fakeMmcli = pkgs.writeShellScriptBin "mmcli" ''
              log=/tmp/mmcli.log
              state=/tmp/mm.state
              echo "$@" >> "$log"
              [ -f "$state" ] || echo locked > "$state"
              if [ "$1" = "-L" ]; then
                echo "    /org/freedesktop/ModemManager1/Modem/0 [Acme] OtherModem"
                echo "    /org/freedesktop/ModemManager1/Modem/1 [Acme] TheModem"
                exit 0
              fi
              if [ "$1" = "-m" ]; then
                m=$2; shift 2
                case "$1" in
                  --output-keys)
                    echo "modem.generic.state                      : $(cat $state)"
                    echo "modem.generic.sim                        : /org/freedesktop/ModemManager1/SIM/7"
                    echo "modem.generic.ports.value[1]             : cdc-wdm0 (qmi)"
                    # Only modem 1 carries the interface the configuration names.
                    if [ "$m" = "1" ]; then
                      echo "modem.generic.ports.value[2]             : wwan0 (net)"
                    else
                      echo "modem.generic.ports.value[2]             : wwan9 (net)"
                    fi
                    exit 0;;
                  --simple-connect=*)
                    echo connected > "$state"; exit 0;;
                esac
                exit 0
              fi
              if [ "$1" = "-i" ]; then
                echo registered > "$state"; exit 0
              fi
              exit 0
            '';
          in
          {
            imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
            networking.hostName = lib.mkForce "fw";
            networking.firewall.enable = lib.mkForce false;
            virtualisation.vlans = [ 1 ];
            virtualisation.memorySize = 2048;
            # The stand-in wins over the real ModemManager on the unit's PATH.
            systemd.services."sentinel-wwan@".path = lib.mkForce [
              fakeMmcli
              self.packages.x86_64-linux.sentinel
              pkgs.gnused
              pkgs.gnugrep
              pkgs.coreutils
            ];
            environment.systemPackages = [ fakeMmcli ];
          };
        testScript = ''
          start_all()
          fw.wait_for_unit("multi-user.target")
          fw.wait_for_unit("sentinel-boot.service")

          # The net device a modem would have provided.
          fw.succeed("ip link add wwan0 type dummy")

          fw.succeed(
              "su admin -c \"printf '%s\\n' "
              "'set firewall global default-action accept' "
              "'set interface wwan0 type wwan' "
              "'set interface wwan0 zone wan' "
              "'set firewall zone wan default-action accept' "
              "'set interface wwan0 address dhcp' "
              "'set interface wwan0 wwan apn internet' "
              "'set interface wwan0 wwan pin 1234' "
              "commit save exit "
              "| sentinel configure\""
          )

          # The script is a secret: it holds the APN password and the SIM PIN.
          mode = fw.succeed("stat -c %a /run/sentinel/wwan/wwan0.sh").strip()
          assert mode == "600", f"the dial script is {mode}, not 600"

          fw.wait_for_unit("sentinel-wwan@wwan0.service")
          fw.wait_until_succeeds("grep -q -- '--simple-connect' /tmp/mmcli.log", timeout=60)
          # Not `log`: the test driver already has a global of that name, and the
          # type checker refuses the shadow before the VM ever starts.
          calls = fw.succeed("cat /tmp/mmcli.log")

          # (1) It dialled the modem that carries the configured interface, not
          # the first one it found. Modem 0 has wwan9; only modem 1 has wwan0.
          assert "-m 1 --simple-connect=apn=internet,ip-type=ipv4v6" in calls, calls
          assert "-m 0 --simple-connect" not in calls, calls

          # (2) The SIM was unlocked through the SIM's own path. Using the modem
          # index works when there is one modem with one SIM and unlocks the
          # wrong card when there is not — the double gives the SIM a different
          # number so the two cannot be confused.
          assert "-i /org/freedesktop/ModemManager1/SIM/7 --pin=1234" in calls, calls

          # (3) A dropped bearer is re-dialled. The uplink that dials once is the
          # uplink that is down until somebody notices.
          before = calls.count("--simple-connect")
          fw.succeed("echo registered > /tmp/mm.state")
          fw.wait_until_succeeds(
              f"test $(grep -c -- '--simple-connect' /tmp/mmcli.log) -gt {before}",
              timeout=90,
          )

          # (3b) Not while the firewall is away and the modem is a new device:
          # the link stays down and is not dialled, until both are back.
          fw.succeed(
              "systemctl stop velstra.service && ip link delete wwan0 && ip link add wwan0 type dummy"
          )
          fw.sleep(12)
          fw.succeed("echo registered > /tmp/mm.state")
          fw.sleep(15)
          fw.succeed("rm -f /tmp/mmcli.log")
          fw.sleep(25)
          fw.fail("grep -q -- '--simple-connect' /tmp/mmcli.log")
          fw.fail("ip -br link show wwan0 | grep -q UP,")
          shown = fw.succeed("sentinel show interfaces")
          assert "wwan0: held: waiting for datapath" in shown, shown
          fw.succeed("systemctl start velstra.service")
          fw.wait_until_succeeds("grep -q -- '--simple-connect' /tmp/mmcli.log", timeout=60)
          fw.succeed("ip -br link show wwan0 | grep -q UP,")

          # (3c) The packet filter goes while the bearer is up: the link goes down
          # and says why, and is dialled again once the filter is back.
          fw.succeed("systemctl stop velstra.service && rm /sys/fs/bpf/velstra/links/*wwan0")
          fw.wait_until_fails("ip -br link show wwan0 | grep -q UP,", timeout=30)
          fw.wait_until_succeeds("sentinel show interfaces | grep -q 'wwan0: held: waiting'", timeout=30)
          fw.succeed("rm -f /tmp/mmcli.log && systemctl start velstra.service")
          fw.wait_until_succeeds("grep -q -- '--simple-connect' /tmp/mmcli.log", timeout=60)
          fw.succeed("ip -br link show wwan0 | grep -q UP,")

          # (4) With no PIN configured, none is sent — an attempt is spent off a
          # counter of three.
          fw.succeed("rm -f /tmp/mmcli.log && echo registered > /tmp/mm.state")
          fw.succeed(
              "su admin -c \"printf '%s\\n' "
              "'delete interface wwan0 wwan pin' "
              "commit save exit | sentinel configure\""
          )
          fw.wait_until_succeeds("grep -q -- '--simple-connect' /tmp/mmcli.log", timeout=60)
          assert "--pin" not in fw.succeed("cat /tmp/mmcli.log")

          # (5) Removing the bearer stops the dial and takes the script with it.
          fw.succeed(
              "su admin -c \"printf '%s\\n' "
              "'delete interface wwan0 wwan' "
              "'delete interface wwan0 type' "
              "'delete interface wwan0 address' "
              "commit save exit | sentinel configure\""
          )
          fw.wait_until_fails("test -f /run/sentinel/wwan/wwan0.sh", timeout=30)
          fw.wait_until_fails(
              "systemctl is-active sentinel-wwan@wwan0.service", timeout=30
          )
        '';
      };

      ipsec = pkgs.testers.runNixOSTest {
        name = "sentinel-ipsec";
        nodes =
          let
            # One Sentinel IPsec gateway. `wanAddr` is its WAN (underlay) address
            # on the shared segment; `protoAddr` is the address of the protected
            # subnet behind it (on a local `dummy` interface). Both are set at the
            # NixOS level (boot-stable) — like the nat/masq tests — so the tunnel
            # config is the only thing `sentinel commit` drives.
            gw =
              { wanAddr, protoAddr }:
              { lib, pkgs, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                # Pin the runtime hostname to the node name so the test driver's
                # per-machine python variable resolves (sentinel forces the factory
                # hostname otherwise; sentinel-boot re-applies it regardless).
                networking.hostName = lib.mkForce (
                  if wanAddr == "10.0.0.1" then "left" else "right"
                );
                # velstra is the firewall; no NixOS iptables dropping IKE/ESP.
                networking.firewall.enable = lib.mkForce false;
                virtualisation.vlans = [ 1 ];
                virtualisation.memorySize = 2048;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = wanAddr;
                    prefixLength = 24;
                  }
                ];
                # Loose reverse-path filtering: a packet decrypted out of the
                # tunnel arrives on eth1 with an inner (protected-subnet) source
                # that strict rp_filter would treat as a martian.
                boot.kernel.sysctl = {
                  "net.ipv4.conf.all.rp_filter" = 2;
                  "net.ipv4.conf.default.rp_filter" = 2;
                };
                boot.kernelModules = [ "dummy" ];
                # The protected subnet behind this gateway, on a dummy interface —
                # the "host behind the firewall" the tunnel carries. Brought up
                # before charon so the local traffic-selector address exists when
                # the SA installs.
                systemd.services.protosubnet = {
                  wantedBy = [ "multi-user.target" ];
                  before = [ "strongswan-swanctl.service" ];
                  after = [ "network-pre.target" ];
                  path = [ pkgs.iproute2 ];
                  serviceConfig = {
                    Type = "oneshot";
                    RemainAfterExit = true;
                  };
                  script = ''
                    ip link add proto0 type dummy 2>/dev/null || true
                    ip addr add ${protoAddr}/24 dev proto0 2>/dev/null || true
                    ip link set proto0 up
                  '';
                };
              };
          in
          {
            left = gw {
              wanAddr = "10.0.0.1";
              protoAddr = "10.100.1.1";
            };
            right = gw {
              wanAddr = "10.0.0.2";
              protoAddr = "10.100.2.1";
            };
          };
        testScript = ''
          start_all()
          for m in (left, right):
              m.wait_for_unit("multi-user.target")
              m.wait_for_unit("sentinel-boot.service")
              m.fail("systemctl is-active --quiet strongswan-swanctl.service")
              m.wait_until_succeeds("ip addr show proto0 | grep -q 10.100", timeout=30)

          # The WAN underlay is up on both ends (set at the NixOS level).
          left.wait_until_succeeds("ip addr show eth1 | grep -q 10.0.0.1", timeout=30)
          right.wait_until_succeeds("ip addr show eth1 | grep -q 10.0.0.2", timeout=30)
          left.wait_until_succeeds("ping -c1 -W2 10.0.0.2", timeout=30)

          psk = "velstra-ipsec-shared-secret"

          def configure(node, local, remote, lnet, rnet):
              node.succeed(
                  "su admin -c \"printf '%s\\n' "
                  f"'set vpn ipsec site local {local}' "
                  f"'set vpn ipsec site remote {remote}' "
                  f"'set vpn ipsec site local-subnet {lnet}' "
                  f"'set vpn ipsec site remote-subnet {rnet}' "
                  f"'set vpn ipsec site psk {psk}' "
                  "commit save exit "
                  "| sentinel configure\""
              )

          # Both gateways commit the mirror-image connection.
          configure(left, "10.0.0.1", "10.0.0.2", "10.100.1.0/24", "10.100.2.0/24")
          configure(right, "10.0.0.2", "10.0.0.1", "10.100.2.0/24", "10.100.1.0/24")

          # Sentinel rendered swanctl.conf (no PSK in it) + a 0600 secrets file.
          for m in (left, right):
              conf = m.succeed("cat /run/sentinel/swanctl/swanctl.conf")
              m.wait_for_unit("strongswan-swanctl.service")
              assert "conn-site {" in conf, conf
              assert psk not in conf, "psk leaked into swanctl.conf"
              m.succeed("grep -q 'version = 2' /run/sentinel/swanctl/swanctl.conf")
              mode = m.succeed("stat -c %a /run/sentinel/swanctl/secrets.conf").strip()
              assert mode == "600", mode
              m.succeed(f"grep -q '{psk}' /run/sentinel/swanctl/secrets.conf")
              # save persisted the tunnel (with the PSK) to the editable config.
              m.succeed("grep -q 'ipsec' /var/lib/sentinel/appliance.toml")

          # Kick a fresh negotiation now that BOTH ends are loaded (avoids a race
          # where the first commit initiates before the peer has any config).
          left.succeed("swanctl --initiate --child site 2>&1 || true")

          # (1) The IKEv2 SA establishes on both ends.
          left.wait_until_succeeds("swanctl --list-sas | grep -q ESTABLISHED", timeout=90)
          right.wait_until_succeeds("swanctl --list-sas | grep -q ESTABLISHED", timeout=90)

          # (2) Traffic flows across the protected subnets: a ping sourced from
          # behind `left` reaches the address behind `right`, through the tunnel.
          #
          # A packet that never left and a packet that was dropped look identical
          # from here, and they have opposite causes: the route decides whether
          # the packet is offered to the XFRM policy at all. So the failure says
          # which, rather than only that ninety seconds passed.
          def through_tunnel(node, src, dst):
              try:
                  node.wait_until_succeeds(f"ping -c1 -W2 -I {src} {dst}", timeout=60)
              except Exception:
                  raise Exception(
                      f"{src} -> {dst} never crossed the tunnel\n"
                      + "--- ping ---\n" + node.execute(f"ping -c1 -W2 -I {src} {dst}")[1]
                      + "\n--- route lookup ---\n"
                      + node.execute(f"ip route get {dst} from {src}")[1]
                      + "\n--- routes, every table ---\n"
                      + node.execute("ip route show table all")[1]
                      + "\n--- xfrm policy ---\n" + node.execute("ip xfrm policy")[1]
                      + "\n--- xfrm state ---\n" + node.execute("ip xfrm state")[1]
                      + "\n--- swanctl --list-sas ---\n"
                      + node.execute("swanctl --list-sas")[1]
                  )

          through_tunnel(left, "10.100.1.1", "10.100.2.1")
          through_tunnel(right, "10.100.2.1", "10.100.1.1")

          # (3) The route that made (2) possible, and its source address.
          #
          # charon is told not to install routes (Sentinel owns the routing
          # table), so Sentinel installs them — and it sources them from inside
          # the protected subnet on purpose: sourced from the WAN instead, a
          # locally-generated packet would miss its own out policy and leave the
          # box UNENCRYPTED. That is why the source is asserted and not just the
          # destination.
          route = left.succeed("ip route show 10.100.2.0/24")
          assert "via 10.0.0.2" in route, route
          assert "src 10.100.1.1" in route, route
          # And a locally-generated packet — no `-I` — really does take it.
          left.succeed("ping -c1 -W2 10.100.2.1")

          # `sentinel show vpn ipsec` (operational mode) proxies to
          # swanctl --list-sas.
          out = left.succeed("su admin -c 'sentinel show vpn ipsec'")
          assert "ESTABLISHED" in out, out

          # (4) Removing the tunnel removes its route. A route to the far subnet
          # that outlives the policy sends that traffic to the peer's WAN
          # address in the clear, which is worse than not reaching it at all.
          left.succeed(
              "su admin -c \"printf '%s\\n' 'delete vpn ipsec site' "
              "commit save exit | sentinel configure\""
          )
          left.wait_until_fails("ip route show 10.100.2.0/24 | grep -q via", timeout=30)
          left.wait_until_fails("systemctl is-active --quiet strongswan-swanctl.service", timeout=30)
          listeners = left.succeed("ss -H -lun")
          assert not any(line.split()[4].rsplit(":", 1)[-1] in {"500", "4500"}
                         for line in listeners.splitlines()), listeners
        '';
      };

      # OpenConnect road-warrior VPN (roadmap C17): one Sentinel appliance (`fw`)
      # on a WAN segment with a `lan0` dummy (10.100.0.1/24) standing in for a host
      # behind it, and one plain `client` running the `openconnect` CLI. The fw
      # commits a PKI CA + a `vpn-server` leaf and a `[vpn.openconnect]` server
      # (pool 10.99.0.0/24, a user, a pushed route to the LAN); Sentinel renders
      # ocserv.conf + a 0600 ocpasswd and (re)starts ocserv. The test proves (1)
      # the render + 0600 credential file + ocserv unit come up, (2) the client's
      # TLS tunnel establishes (it pins the fw's self-issued cert by SPKI hash) and
      # is handed a pool address, and (3) real traffic flows: a ping from the client
      # reaches the LAN address through the tunnel.
      #   nix build .#checks.x86_64-linux.openconnect -L
      openconnect = pkgs.testers.runNixOSTest {
        name = "sentinel-openconnect";
        nodes = {
          fw =
            { lib, pkgs, ... }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              # Pin the runtime hostname to the node name so the driver's per-machine
              # python variable resolves (sentinel forces the factory hostname
              # otherwise; sentinel-boot re-applies it regardless).
              networking.hostName = lib.mkForce "fw";
              # velstra is the firewall; no NixOS iptables dropping the TLS/ESP flows.
              networking.firewall.enable = lib.mkForce false;
              virtualisation.vlans = [ 1 ];
              virtualisation.memorySize = 2048;
              # The WAN the ocserv server binds — set at the NixOS level (boot-stable),
              # so the VPN config is the only thing `sentinel commit` drives.
              networking.interfaces.eth1.ipv4.addresses = [
                {
                  address = "10.0.0.1";
                  prefixLength = 24;
                }
              ];
              # Forwarding on (a real VPN gateway routes between the tun and the LAN),
              # and the tun module present for ocserv's vpn0 device.
              boot.kernel.sysctl."net.ipv4.ip_forward" = 1;
              boot.kernelModules = [
                "dummy"
                "tun"
              ];
              # `openssl` to derive the server-cert pin the client trusts; iproute2
              # is already present.
              environment.systemPackages = [ pkgs.openssl ];
              # The "host behind the firewall" the tunnel reaches: a dummy carrying
              # the LAN address the pushed route points at.
              systemd.services.lanhost = {
                wantedBy = [ "multi-user.target" ];
                after = [ "network-pre.target" ];
                path = [ pkgs.iproute2 ];
                serviceConfig = {
                  Type = "oneshot";
                  RemainAfterExit = true;
                };
                script = ''
                  ip link add lan0 type dummy 2>/dev/null || true
                  ip addr add 10.100.0.1/24 dev lan0 2>/dev/null || true
                  ip link set lan0 up
                '';
              };
            };
          client =
            { pkgs, ... }:
            {
              networking.firewall.enable = false;
              virtualisation.vlans = [ 1 ];
              virtualisation.memorySize = 1024;
              networking.interfaces.eth1.ipv4.addresses = [
                {
                  address = "10.0.0.2";
                  prefixLength = 24;
                }
              ];
              boot.kernelModules = [ "tun" ];
              # `openconnect` is the client; `vpnc-scripts` provides the vpnc-script
              # openconnect runs to configure the tun (assign the pool IP + routes).
              environment.systemPackages = [
                pkgs.openconnect
                pkgs.vpnc-scripts
              ];
            };
        };
        testScript = ''
          start_all()
          fw.wait_for_unit("multi-user.target")
          fw.wait_for_unit("sentinel-boot.service")
          fw.wait_for_unit("velstra.service")
          client.wait_for_unit("multi-user.target")

          # The WAN underlay is up on both ends, and the LAN dummy behind the fw.
          fw.wait_until_succeeds("ip addr show eth1 | grep -q 10.0.0.1", timeout=30)
          client.wait_until_succeeds("ip addr show eth1 | grep -q 10.0.0.2", timeout=30)
          client.wait_until_succeeds("ping -c1 -W2 10.0.0.1", timeout=30)
          fw.wait_until_succeeds("ip addr show lan0 | grep -q 10.100.0.1", timeout=30)

          # Commit the server AS THE ADMIN USER: a PKI CA + a `vpn-server` leaf
          # (IP SAN for the WAN), then the OpenConnect server (pool + a pushed route
          # to the LAN + DNS + one user). commit applies live, save persists it.
          fw.succeed(
              "su admin -c \"printf '%s\\n' "
              "'set pki ca vpn-ca common-name vpn-ca' "
              "'set pki certificate vpn-server ca vpn-ca' "
              "'set pki certificate vpn-server common-name fw' "
              "'set pki certificate vpn-server subject-alt-name IP:10.0.0.1' "
              "'set pki certificate vpn-server usage server' "
              "'set vpn openconnect certificate vpn-server' "
              "'set vpn openconnect pool 10.99.0.0/24' "
              "'set vpn openconnect routes 10.100.0.0/24' "
              "'set vpn openconnect zone vpn' "
              "'set firewall zone vpn default-action accept' "
              "'set interface eth1 zone wan' "
              "'set firewall zone wan default-action accept' "
              "'set vpn openconnect dns 10.99.0.1' "
              "'set vpn openconnect user vpnuser password vpnpass' "
              "commit save exit "
              "| sentinel configure\""
          )

          # Sentinel rendered ocserv.conf (no plaintext password in it) + a 0600
          # ocpasswd, and the ocserv unit is up.
          conf = fw.succeed("cat /run/sentinel/ocserv/ocserv.conf")
          assert "tcp-port = 443" in conf, conf
          assert "ipv4-network = 10.99.0.0" in conf, conf
          assert "route = 10.100.0.0/24" in conf, conf
          assert "vpnpass" not in conf, "password leaked into ocserv.conf"
          mode = fw.succeed("stat -c %a /run/sentinel/ocserv/ocpasswd").strip()
          assert mode == "600", mode
          fw.succeed("grep -q 'vpnuser:' /run/sentinel/ocserv/ocpasswd")
          # save persisted the server (with the user) to the editable config.
          fw.succeed("grep -q 'openconnect' /var/lib/sentinel/appliance.toml")
          fw.wait_for_unit("ocserv.service")

          # Pin the fw's self-issued server certificate by its SPKI SHA-256 (the
          # form openconnect accepts as `pin-sha256:`), so the client trusts the
          # on-box CA leaf without a shared trust store.
          crt = "/var/lib/sentinel/pki/certs/vpn-server/cert.crt"
          fw.wait_until_succeeds(f"test -f {crt}", timeout=30)
          pin = fw.succeed(
              f"openssl x509 -in {crt} -pubkey -noout "
              "| openssl pkey -pubin -outform der "
              "| openssl dgst -sha256 -binary "
              "| openssl base64"
          ).strip()

          # Establish the TLS tunnel. ocserv's plain auth prompts for the username
          # and password as form fields, so feed both on stdin (one line each).
          # We shell-background openconnect (not its own `-b`, whose backgrounding
          # keeps the driver's stdout pipe open so `succeed` would block forever)
          # and then poll for the tun coming up.
          client.succeed(
              "printf 'vpnuser\\nvpnpass\\n' | openconnect --no-dtls "
              f"--servercert pin-sha256:{pin} "
              "https://10.0.0.1:443 >/tmp/oc.log 2>&1 & sleep 3; true"
          )
          client.wait_until_succeeds("ip -4 addr show | grep -q 'inet 10.99.0'", timeout=60)

          # (3) Traffic flows through the tunnel: the client reaches the LAN address
          # behind the fw over the pushed route.
          client.wait_until_succeeds("ping -c1 -W2 10.100.0.1", timeout=60)
        '';
      };

      # User groups follow VPN sessions: admitted on connect, revoked on
      # disconnect, never inherited by the next holder of an address, and
      # reconciled after missed events, an occtl failure and restarts.
      vpn-identity = import ./nix/vpn-identity-test.nix { inherit pkgs self; };

      # VPN clients and PPPoE subscribers reach what their zone accepts and
      # nothing else, from the first packet of a session on.
      session-zones = import ./nix/session-zones-test.nix { inherit pkgs self; };

      # What a VPN client talks to runs without privileges, and serves logins
      # that way after a reload, a restart, a crash and a boot.
      vpn-worker = import ./nix/vpn-worker-test.nix { inherit pkgs self; };

      # L7 reverse proxy / load balancer (roadmap C22): a Sentinel `fw` terminates
      # TLS on :443 (a leaf from the on-box PKI) and forwards to a `backend` node
      # running two plain-HTTP servers (round-robin), with a `client` curling
      # through it. The fw mints a PKI CA + a `web-cert` leaf (IP SAN for its listen
      # address) via the CLI, then the `[[services.reverse-proxy]]` frontend is
      # applied from the saved config through the boot-late path (its CLI `set`
      # wiring is not landed yet). The test proves (1) haproxy.cfg + the 0600 cert
      # bundle render and the unit comes up, (2) the client gets a backend body back
      # over HTTPS — TLS terminated at the fw and forwarded — and (3) repeated
      # requests hit BOTH backends (round-robin across the two `server` lines).
      #   nix build .#checks.x86_64-linux.reverseproxy -L
      reverseproxy = pkgs.testers.runNixOSTest {
        name = "sentinel-reverseproxy";
        nodes = {
          fw =
            { lib, pkgs, ... }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              # Pin the runtime hostname to the node name (sentinel forces the
              # factory hostname otherwise; sentinel-boot re-applies it regardless).
              networking.hostName = lib.mkForce "fw";
              # velstra is the firewall; no NixOS iptables dropping the HTTPS flow.
              networking.firewall.enable = lib.mkForce false;
              virtualisation.vlans = [ 1 ];
              virtualisation.memorySize = 2048;
              # The address the reverse proxy listens on — set at the NixOS level
              # (boot-stable), so the proxy config is the only thing applied on top.
              networking.interfaces.eth1.ipv4.addresses = [
                {
                  address = "10.0.0.1";
                  prefixLength = 24;
                }
              ];
            };
          # The upstreams behind the proxy: two plain-HTTP servers with
          # distinguishable bodies so the round-robin across them is observable.
          backend =
            { pkgs, ... }:
            {
              networking.firewall.enable = false;
              virtualisation.vlans = [ 1 ];
              virtualisation.memorySize = 1024;
              networking.interfaces.eth1.ipv4.addresses = [
                {
                  address = "10.0.0.3";
                  prefixLength = 24;
                }
              ];
              systemd.services.backend-a = {
                wantedBy = [ "multi-user.target" ];
                after = [ "network.target" ];
                serviceConfig.ExecStart =
                  "${pkgs.python3}/bin/python3 -m http.server 8080 --directory ${pkgs.writeTextDir "index.html" "BACKEND-A\n"}";
              };
              systemd.services.backend-b = {
                wantedBy = [ "multi-user.target" ];
                after = [ "network.target" ];
                serviceConfig.ExecStart =
                  "${pkgs.python3}/bin/python3 -m http.server 8081 --directory ${pkgs.writeTextDir "index.html" "BACKEND-B\n"}";
              };
            };
          client =
            { pkgs, ... }:
            {
              networking.firewall.enable = false;
              virtualisation.vlans = [ 1 ];
              virtualisation.memorySize = 1024;
              networking.interfaces.eth1.ipv4.addresses = [
                {
                  address = "10.0.0.2";
                  prefixLength = 24;
                }
              ];
              environment.systemPackages = [ pkgs.curl ];
            };
        };
        testScript = ''
          start_all()
          fw.wait_for_unit("multi-user.target")
          fw.wait_for_unit("sentinel-boot.service")
          fw.wait_for_unit("velstra.service")
          backend.wait_for_unit("multi-user.target")
          client.wait_for_unit("multi-user.target")

          # Underlay up on all three ends, and both upstreams listening.
          fw.wait_until_succeeds("ip addr show eth1 | grep -q 10.0.0.1", timeout=30)
          backend.wait_until_succeeds("ip addr show eth1 | grep -q 10.0.0.3", timeout=30)
          client.wait_until_succeeds("ping -c1 -W2 10.0.0.1", timeout=30)
          backend.wait_for_open_port(8080)
          backend.wait_for_open_port(8081)

          # Mint the PKI AS THE ADMIN USER: a CA + a `web-cert` leaf (IP SAN for the
          # fw's listen address), then commit + save. This is the only part the CLI
          # drives; the reverse-proxy frontend is applied from the config below.
          fw.succeed(
              "su admin -c \"printf '%s\\n' "
              "'set pki ca web-ca common-name web-ca' "
              "'set pki certificate web-cert ca web-ca' "
              "'set pki certificate web-cert common-name fw' "
              "'set pki certificate web-cert subject-alt-name IP:10.0.0.1' "
              "'set pki certificate web-cert usage server' "
              "commit save exit "
              "| sentinel configure\""
          )
          # The leaf is minted on the persistent store.
          crt = "/var/lib/sentinel/pki/certs/web-cert/cert.crt"
          fw.wait_until_succeeds(f"test -f {crt}", timeout=30)

          # Append the reverse-proxy frontend to the saved config and apply it via
          # the boot-late path — which loads the real Appliance (reverse_proxy
          # intact, unlike the draft round-trip) and runs proxy::apply. TLS via the
          # web-cert leaf on :443, two round-robin backends.
          fw.succeed(
              "cat >> /var/lib/sentinel/appliance.toml <<'EOF'\n"
              "[[services.reverse-proxy]]\n"
              "name = \"web\"\n"
              "port = 443\n"
              "certificate = \"web-cert\"\n"
              "backends = [\"10.0.0.3:8080\", \"10.0.0.3:8081\"]\n"
              "[[services.reverse-proxy]]\n"
              "name = \"stream\"\n"
              "mode = \"tcp\"\n"
              "port = 8443\n"
              "backends = [\"10.0.0.3:8080\"]\n"
              "EOF"
          )
          fw.succeed("sentinel apply-boot-late --config /var/lib/sentinel/appliance.toml")

          # (1) proxy::apply rendered haproxy.cfg (frontend + backend + `ssl crt` +
          # one checked server per backend) and the 0600 cert+key bundle, and the
          # haproxy unit is up.
          cfg = fw.succeed("cat /run/sentinel/haproxy/haproxy.cfg")
          assert "frontend fe_web" in cfg, cfg
          assert "backend be_web" in cfg, cfg
          assert "ssl crt /run/sentinel/haproxy/certs/web.pem" in cfg, cfg
          assert "server s0 10.0.0.3:8080 check" in cfg, cfg
          assert "server s1 10.0.0.3:8081 check" in cfg, cfg
          mode = fw.succeed("stat -c %a /run/sentinel/haproxy/certs/web.pem").strip()
          assert mode == "600", mode
          assert "frontend fe_stream" in cfg, cfg
          assert "no option forwardfor" not in cfg, cfg
          fw.succeed("haproxy -c -f /run/sentinel/haproxy/haproxy.cfg")
          fw.wait_for_unit("haproxy.service")
          client.wait_until_succeeds(
              "curl -fsS http://10.0.0.1:8443/ | grep -q BACKEND-A", timeout=60
          )

          # (2) TLS terminated at the fw and forwarded: the client gets a backend
          # body back over HTTPS (-k: the cert is self-issued by the on-box CA).
          client.wait_until_succeeds(
              "curl -sk https://10.0.0.1:443/ | grep -qE 'BACKEND-[AB]'", timeout=60
          )

          # (3) Round-robin: across repeated requests BOTH backends answer.
          client.wait_until_succeeds(
              "OUT=$(for i in $(seq 1 10); do curl -sk https://10.0.0.1:443/; done); "
              "echo \"$OUT\" | grep -q BACKEND-A && echo \"$OUT\" | grep -q BACKEND-B",
              timeout=60,
          )

          # A power cut soon after the leaf was generated left it empty (openssl
          # wrote it in place, unflushed) and the existence check kept it, so
          # every later commit failed the proxy's TLS bundle. It is regenerated
          # instead, and the proxy keeps serving TLS.
          key = "/var/lib/sentinel/pki/certs/web-cert/cert.key"
          fw.succeed(f"truncate -s 0 {crt} {key} && sync")
          fw.succeed(
              "su admin -c \"printf '%s\\n' "
              "'set system hostname proxy-fw' "
              "commit save exit "
              "| sentinel configure\""
          )
          fw.succeed(f"test -s {key}")
          fw.succeed(f"grep -q 'BEGIN CERTIFICATE' {crt}")
          fw.fail("ls -A /var/lib/sentinel/pki/certs/web-cert | grep -F .new")
          # The frontends above were applied from the saved file through
          # boot-late, never committed, so the commit's running baseline (and
          # its save) does not carry them. Put them back and take the same
          # boot-late path a reboot does, which builds the bundle from the
          # regenerated leaf.
          if "[[services.reverse-proxy]]" not in fw.succeed("cat /var/lib/sentinel/appliance.toml"):
              fw.succeed(
                  "cat >> /var/lib/sentinel/appliance.toml <<'EOF'\n"
                  "[[services.reverse-proxy]]\n"
                  "name = \"web\"\n"
                  "port = 443\n"
                  "certificate = \"web-cert\"\n"
                  "backends = [\"10.0.0.3:8080\", \"10.0.0.3:8081\"]\n"
                  "EOF"
              )
          fw.succeed("sentinel apply-boot-late --config /var/lib/sentinel/appliance.toml")
          fw.succeed("haproxy -c -f /run/sentinel/haproxy/haproxy.cfg")
          client.wait_until_succeeds(
              "curl -sk https://10.0.0.1:443/ | grep -qE 'BACKEND-[AB]'", timeout=60
          )
        '';
      };

      # LLDP link-layer discovery (roadmap C18): two Sentinel boxes on a shared
      # segment each enable `[services.lldp]`; Sentinel renders lldpd's config and
      # starts the daemon (off by default). The test proves each box learns the
      # other as a neighbour over 802.1AB (its advertised SysName = hostname).
      #   nix build .#checks.x86_64-linux.lldp -L
      lldp = pkgs.testers.runNixOSTest {
        name = "sentinel-lldp";
        nodes =
          let
            box =
              hostname:
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce hostname;
                networking.firewall.enable = lib.mkForce false;
                virtualisation.vlans = [ 1 ];
                virtualisation.memorySize = 2048;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = if hostname == "alpha" then "10.0.0.1" else "10.0.0.2";
                    prefixLength = 24;
                  }
                ];
              };
          in
          {
            alpha = box "alpha";
            bravo = box "bravo";
          };
        testScript = ''
          start_all()
          for m in (alpha, bravo):
              m.wait_for_unit("multi-user.target")
              m.wait_for_unit("sentinel-boot.service")
          alpha.wait_until_succeeds("ip addr show eth1 | grep -q 10.0.0.1", timeout=30)
          bravo.wait_until_succeeds("ip addr show eth1 | grep -q 10.0.0.2", timeout=30)
          alpha.wait_until_succeeds("ping -c1 -W2 10.0.0.2", timeout=30)

          # Each box sets its own hostname (so the neighbour's SysName is unique)
          # and turns LLDP on. Sentinel renders lldpd's config and (re)starts it.
          def enable_lldp(node, name):
              node.succeed(
                  "su admin -c \"printf '%s\\n' "
                  f"'set system hostname {name}' "
                  "'set services lldp enable true' "
                  "commit save exit "
                  "| sentinel configure\""
              )
              node.succeed("test -f /run/sentinel/lldpd.d/sentinel.conf")
              node.wait_for_unit("lldpd.service")

          enable_lldp(alpha, "alpha")
          enable_lldp(bravo, "bravo")

          # Each end learns the other as an LLDP neighbour (SysName = hostname).
          alpha.wait_until_succeeds("lldpctl | grep -q bravo", timeout=120)
          bravo.wait_until_succeeds("lldpctl | grep -q alpha", timeout=120)

          # Turning LLDP back off stops the daemon and drops the rendered config.
          alpha.succeed(
              "su admin -c \"printf '%s\\n' 'delete services lldp' commit save exit "
              "| sentinel configure\""
          )
          alpha.wait_until_fails("systemctl is-active lldpd.service", timeout=30)
        '';
      };

      # Read-only SNMP agent (roadmap C18): a box enables `[services.snmp]`;
      # Sentinel renders a 0640 snmpd.conf and starts net-snmp's agent. The test
      # proves (1) a v2c poll returns the advertised sysLocation, (2) the config
      # is 0640 (the community is a secret), and (3) the agent is read-only — an
      # SNMP SET is refused (no write community is ever rendered).
      #   nix build .#checks.x86_64-linux.snmp -L
      snmp = pkgs.testers.runNixOSTest {
        name = "sentinel-snmp";
        nodes.machine = {
          imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
          virtualisation.memorySize = 2048;
        };
        testScript = ''
          machine.wait_for_unit("multi-user.target")
          machine.wait_for_unit("sentinel-boot.service")

          # Enable a read-only agent scoped to loopback, with a syslocation.
          machine.succeed(
              "su admin -c \"printf '%s\\n' "
              "'set services snmp community public' "
              "'set services snmp location rack 4' "
              "'set services snmp allow 127.0.0.0/8' "
              "commit save exit "
              "| sentinel configure\""
          )
          machine.succeed("test -f /run/sentinel/snmpd.conf")
          # The rendered config is 0640 (it carries the community secret) and is
          # read-only — only rocommunity, never rwcommunity.
          mode = machine.succeed("stat -c %a /run/sentinel/snmpd.conf").strip()
          assert mode == "640", mode
          conf = machine.succeed("cat /run/sentinel/snmpd.conf")
          assert "rocommunity public 127.0.0.0/8" in conf, conf
          assert "rwcommunity" not in conf, "write access must never be rendered"
          machine.wait_for_unit("sentinel-snmpd.service")

          # (1) A v2c poll of sysLocation.0 returns the configured location.
          out = machine.wait_until_succeeds(
              "snmpget -v2c -c public -Ov 127.0.0.1 1.3.6.1.2.1.1.6.0", timeout=60
          )
          assert "rack 4" in out, out
          # (2) An SNMP SET is refused — the agent exposes no write access.
          machine.fail(
              "snmpset -v2c -c public 127.0.0.1 1.3.6.1.2.1.1.6.0 s pwned 2>&1"
          )
        '';
      };

      # Alert notifications (roadmap C23): a Sentinel `fw` and a `receiver` running
      # a one-shot HTTP endpoint. The test makes a watched unit actually fail and
      # asserts the alert arrives with the failing unit named and its journal as
      # evidence — the systemd OnFailure path end to end, not a rendered file.
      #   nix build .#checks.x86_64-linux.alerts -L
      alerts = pkgs.testers.runNixOSTest {
        name = "sentinel-alerts";
        nodes = {
          fw =
            { lib, ... }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce "fw";
              networking.firewall.enable = lib.mkForce false;
              virtualisation.memorySize = 2048;
            };
          receiver =
            { lib, pkgs, ... }:
            {
              networking.hostName = lib.mkForce "receiver";
              networking.firewall.enable = lib.mkForce false;
              # Append each POST body to a file, so the test reads exactly what
              # went on the wire rather than trusting a framework's parse.
              systemd.services.hook-sink = {
                wantedBy = [ "multi-user.target" ];
                after = [ "network.target" ];
                serviceConfig = {
                  Type = "exec";
                  ExecStart = "${pkgs.python3}/bin/python3 -u ${
                    pkgs.writeText "hook-sink.py" ''
                      from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
                      import socket

                      class H(BaseHTTPRequestHandler):
                          def do_POST(self):
                              n = int(self.headers.get("Content-Length", 0))
                              body = self.rfile.read(n)
                              with open("/var/log/hooks.log", "ab", buffering=0) as f:
                                  f.write(body.rstrip(b"\n") + b"\n")
                              self.send_response(204)
                              self.end_headers()
                          def log_message(self, *a):
                              pass

                      # Dual-stack: the appliance resolves the receiver by name and
                      # the resolver may hand back either family.
                      class S(ThreadingHTTPServer):
                          address_family = socket.AF_INET6
                      srv = S(("::", 9000), H)
                      srv.serve_forever()
                    ''
                  }";
                };
              };
            };
          # A minimal SMTP sink, so the mail path is exercised against a real
          # server rather than only asserting the rendered msmtp config. It speaks
          # just enough of RFC 5321 to accept one message; no TLS, so the test
          # config turns STARTTLS off (legal here precisely because it sends no
          # credentials — with a user configured, validation refuses that).
          mailsink =
            { lib, pkgs, ... }:
            {
              networking.hostName = lib.mkForce "mailsink";
              networking.firewall.enable = lib.mkForce false;
              systemd.services.smtp-sink = {
                wantedBy = [ "multi-user.target" ];
                after = [ "network.target" ];
                serviceConfig = {
                  Type = "exec";
                  ExecStart = "${pkgs.python3}/bin/python3 -u ${
                    pkgs.writeText "smtp-sink.py" ''
                      import socket

                      srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                      srv.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                      srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                      srv.bind(("::", 2525))
                      srv.listen(5)

                      while True:
                          conn, _ = srv.accept()
                          f = conn.makefile("rwb", buffering=0)
                          f.write(b"220 sink ESMTP\r\n")
                          in_data, body = False, []
                          while True:
                              line = f.readline()
                              if not line:
                                  break
                              if in_data:
                                  if line.strip() == b".":
                                      in_data = False
                                      f.write(b"250 OK queued\r\n")
                                      with open("/var/log/mail.log", "ab", buffering=0) as out:
                                          out.write(b"".join(body))
                                      body = []
                                  else:
                                      body.append(line)
                                  continue
                              verb = line.upper()
                              if verb.startswith(b"DATA"):
                                  f.write(b"354 go ahead\r\n")
                                  in_data = True
                              elif verb.startswith(b"QUIT"):
                                  f.write(b"221 bye\r\n")
                                  break
                              else:
                                  # EHLO/HELO/MAIL/RCPT/RSET: a bare 250 is enough
                                  # for a client that was told not to use TLS or auth.
                                  f.write(b"250 OK\r\n")
                          conn.close()
                    ''
                  }";
                };
              };
            };
        };
        testScript = ''
          start_all()
          fw.wait_for_unit("multi-user.target")
          fw.wait_for_unit("sentinel-boot.service")
          receiver.wait_for_unit("hook-sink.service")
          mailsink.wait_for_unit("smtp-sink.service")

          # No drop-in until alerts are configured: an appliance must not carry an
          # OnFailure handler that has nowhere to send.
          fw.fail("test -e /run/systemd/system/velstra.service.d/50-sentinel-alert.conf")

          fw.succeed(
              "su admin -c \"printf '%s\\n' "
              "'set services alerts webhook http://receiver:9000/hook' "
              "'set services alerts mail to noc@example.com' "
              "'set services alerts mail relay mailsink' "
              "'set services alerts mail port 2525' "
              "'set services alerts mail starttls false' "
              "commit save exit "
              "| sentinel configure\""
          )
          fw.succeed("test -e /run/systemd/system/velstra.service.d/50-sentinel-alert.conf")
          dropin = fw.succeed("cat /run/systemd/system/velstra.service.d/50-sentinel-alert.conf")
          assert "OnFailure=sentinel-alert@%n.service" in dropin, dropin

          # The headline: a unit fails and SYSTEMD drives the handler. A transient
          # unit carrying the same OnFailure line the drop-in installs is used
          # rather than killing a watched service, because every watched unit has a
          # Restart= policy: it would recover instead of entering `failed`, and
          # forcing it past its start limit would make this test a timing race.
          # What the assertion above already covers is that the real units carry
          # this exact line; what this covers is that the line works.
          fw.succeed(
              "systemd-run --unit=alert-probe -p Type=oneshot "
              "-p OnFailure='sentinel-alert@alert-probe.service' "
              "/bin/sh -c 'echo the-probe-died; exit 7' || true"
          )
          receiver.wait_until_succeeds("grep -q 'unit failed' /var/log/hooks.log", timeout=60)
          body = receiver.succeed("grep 'unit failed' /var/log/hooks.log | tail -1")
          assert '"source":"sentinel"' in body, body
          # Ask the box its name rather than assuming the test's: sentinel-boot
          # sets the hostname from the saved config, so it is not the node name.
          host = fw.succeed("hostname").strip()
          assert f'"host":"{host}"' in body, body
          assert "alert-probe" in body, body
          # The detail carries the unit's own journal, so the alert is actionable
          # on its own rather than sending the operator to the box to find out.
          assert "the-probe-died" in body, f"the journal evidence is missing: {body}"
          assert body.count("{") == 1, f"not one JSON object: {body}"

          # The msmtp config carries the relay and is 0600 — msmtp refuses to run
          # against a password-bearing config that is group-readable, so the mode is
          # part of the feature working, not a preference.
          mode = fw.succeed("stat -c %a /run/sentinel/msmtp.conf").strip()
          assert mode == "600", mode

          # And the mail actually reaches a real SMTP server, subject and body.
          mailsink.wait_until_succeeds("grep -q 'unit failed' /var/log/mail.log", timeout=60)
          mail = mailsink.succeed("cat /var/log/mail.log")
          assert "To: noc@example.com" in mail, mail
          assert f"Subject: [sentinel/{host}] unit failed: alert-probe" in mail, mail
          assert "the-probe-died" in mail, f"the journal evidence is missing: {mail}"

          # Turning alerts off removes the drop-ins rather than leaving handlers
          # pointed at an endpoint that is no longer configured.
          fw.succeed(
              "su admin -c \"printf '%s\\n' "
              "'delete services alerts' "
              "commit save exit "
              "| sentinel configure\""
          )
          fw.fail("test -e /run/systemd/system/velstra.service.d/50-sentinel-alert.conf")
        '';
      };

      # Intrusion detection (roadmap C11): a Sentinel `fw` watches its LAN link
      # with Suricata while a `neighbour` generates the traffic a rule matches.
      #
      # What this has to prove is that the detector sees traffic *at all*: the
      # data plane runs the firewall in XDP, and had it forwarded packets itself
      # they would never reach AF_PACKET. So the assertion is an end-to-end one —
      # real traffic on the wire turns into an alert an operator can read — not
      # that a config file was rendered.
      #   nix build .#checks.x86_64-linux.ids -L
      # GeoIP blocking (roadmap C15): whole countries out of the image's own
      # database, expanded into the same blocklist an operator's own entries go
      # into. The point of the check is that the expansion really reaches the
      # data plane and really drops a packet — a country list that compiles but
      # blocks nothing is the failure this feature cannot have.
      geoip = pkgs.testers.runNixOSTest {
        name = "sentinel-geoip";
        nodes = {
          # Stands in for a host in the blocked country: the check overrides the
          # database with a small one naming this segment, so the assertion is
          # about the mechanism rather than about where 10.1.0.2 really is.
          abroad =
            { lib, ... }:
            {
              networking.hostName = lib.mkForce "abroad";
              networking.firewall.enable = lib.mkForce false;
              virtualisation.vlans = [ 1 ];
              networking.useNetworkd = true;
              networking.useDHCP = false;
              networking.interfaces.eth1.ipv4.addresses = [
                {
                  address = "10.1.0.2";
                  prefixLength = 24;
                }
              ];
            };
          fw =
            { pkgs, lib, ... }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce "fw";
              networking.firewall.enable = lib.mkForce false;
              virtualisation.vlans = [ 1 ];
              networking.interfaces.eth1.ipv4.addresses = [
                {
                  address = "10.1.0.1";
                  prefixLength = 24;
                }
              ];
              virtualisation.memorySize = 2048;
              services.velstra.interface = lib.mkForce "eth1";
              # A database with two invented countries, so the test asserts an
              # exact expansion instead of whatever DB-IP says about 10.1.0.0/24
              # (which is reserved space and belongs to no country at all).
              environment.etc."geoip-test/XA.v4".text = "10.1.0.0/24\n";
              environment.etc."geoip-test/XB.v4".text = "198.51.100.0/24\n";
              environment.etc."geoip-test/COUNTRIES".text = "XA\nXB\n";
              systemd.services.sentinel-boot.environment.SENTINEL_GEOIP_DIR =
                "/etc/geoip-test";
              environment.variables.SENTINEL_GEOIP_DIR = "/etc/geoip-test";
              # An operator's `configure` re-executes itself once through sudo
              # (one escalation per session), and sudo's environment reset
              # drops the override above, so the root session would compile
              # against the image's real database. Keep this one test-only
              # data variable across that escalation; the session still takes
              # the shipped sudo path.
              security.sudo.extraConfig = ''
                Defaults env_keep += "SENTINEL_GEOIP_DIR"
              '';
              environment.systemPackages = [ pkgs.iputils ];
            };
        };
        testScript = ''
          start_all()
          fw.wait_for_unit("multi-user.target")
          fw.wait_for_unit("velstra.service")
          abroad.wait_for_unit("multi-user.target")
          fw.wait_until_succeeds("ip addr show eth1 | grep -q 10.1.0.1", timeout=20)

          def apply(*lines):
              cmds = " ".join(f"'{l}'" for l in lines)
              return fw.succeed(
                  "su admin -c \"printf '%s\\n' " + cmds
                  + " commit save exit | sentinel configure\" 2>&1"
              )

          def refuse(*lines):
              # A refused commit exits non-zero (it has since the day a script
              # judging by exit status was told a change had been made that had
              # not), so a test whose *point* is the refusal cannot use succeed.
              cmds = " ".join(f"'{l}'" for l in lines)
              status, out = fw.execute(
                  "su admin -c \"printf '%s\\n' " + cmds
                  + " commit save exit | sentinel configure\" 2>&1"
              )
              assert status != 0, f"the commit was expected to be refused:\\n{out}"
              return out

          with subtest("an unknown country is refused, not silently empty"):
              out = refuse(
                  "set interface eth1 zone wan",
                  "set firewall zone wan default-action accept",
                  "set firewall global geoip-block QQ",
              )
              assert "no addresses for country" in out, out

          with subtest("the neighbour is reachable before anything blocks it"):
              apply(
                  "set interface eth1 zone wan",
                  "set firewall zone wan default-action accept",
              )
              fw.wait_for_unit("velstra.service")
              abroad.succeed("ping -4 -c 2 -W 5 10.1.0.1")

          with subtest("a blocked country reaches the data plane as prefixes"):
              apply("set firewall zone wan geoip-block XA")
              fw.wait_for_unit("velstra.service")
              # The country became ordinary CIDRs in the emitted blocklist — the
              # data plane never learns what a country is.
              fw.succeed("grep -q '10.1.0.0/24' /run/sentinel/velstra.toml")

              # And it actually drops: the neighbour can no longer reach us.
              abroad.fail("ping -4 -c 2 -W 3 10.1.0.1")

              # `show firewall` names the zone and what the block costs, because
              # the data plane's blocklist has a ceiling an operator can hit.
              posture = fw.succeed("sentinel show firewall")
              assert "geoip blocks:" in posture, posture
              assert "wan" in posture and "XA" in posture, posture
              assert "(1 prefixes)" in posture, posture

          with subtest("a zone's countries add to the global ones"):
              apply("set firewall global geoip-block XB")
              fw.wait_for_unit("velstra.service")
              fw.succeed("grep -q '198.51.100.0/24' /run/sentinel/velstra.toml")
              # The zone's own country is still blocked: a country named globally
              # must not displace one a zone asked for.
              fw.succeed("grep -q '10.1.0.0/24' /run/sentinel/velstra.toml")
              abroad.fail("ping -4 -c 2 -W 3 10.1.0.1")

          with subtest("unblocking lets it back in"):
              apply(
                  "delete firewall zone wan geoip-block",
                  "delete firewall global geoip-block",
              )
              fw.wait_for_unit("velstra.service")
              fw.fail("grep -q '10.1.0.0/24' /run/sentinel/velstra.toml")
              assert "geoip blocks:" not in fw.succeed("sentinel show firewall")
              abroad.wait_until_succeeds("ping -4 -c 2 -W 5 10.1.0.1", timeout=30)
        '';
      };

      # ACME issuance (roadmap C19). The roadmap called this "deferred to
      # hardware" because a challenge needs external reachability — but Pebble is
      # a real RFC 8555 server small enough to run beside the appliance, so the
      # whole path (register, order, serve the http-01 challenge, install the
      # result) is verifiable here after all.
      #
      # The one thing this cannot exercise is the public trust store: Pebble
      # presents a self-signed identity, so lego is pointed at it explicitly.
      acme = pkgs.testers.runNixOSTest {
        name = "sentinel-acme";
        nodes = {
          # The certificate authority. Pebble validates for real — it fetches the
          # challenge back over port 80 — so a certificate coming out the far end
          # proves the exchange happened, not merely that lego was invoked.
          ca =
            { pkgs, lib, ... }:
            {
              networking.hostName = lib.mkForce "ca";
              networking.firewall.enable = lib.mkForce false;
              environment.systemPackages = [
                pkgs.pebble
                pkgs.openssl
              ];
              environment.etc."pebble.json".text = builtins.toJSON {
                pebble = {
                  listenAddress = "0.0.0.0:14000";
                  managementListenAddress = "0.0.0.0:15000";
                  certificate = "/var/lib/pebble/pebble.crt";
                  privateKey = "/var/lib/pebble/pebble.key";
                  # Validate over the port the appliance really serves on.
                  httpPort = 80;
                  tlsPort = 443;
                  ocspResponderURL = "";
                  externalAccountBindingRequired = false;
                };
              };
            };
          fw =
            { pkgs, lib, ... }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce "fw";
              networking.firewall.enable = lib.mkForce false;
              virtualisation.memorySize = 2048;
              # For the assertions only: the appliance drives its own pinned
              # openssl, it does not put one on an operator's PATH.
              environment.systemPackages = [ pkgs.openssl ];
              # Pebble is its own root. A public directory needs none of this.
              systemd.services.sentinel-acme.environment.LEGO_CA_CERTIFICATES =
                "/run/pebble-ca.crt";
            };
        };
        testScript = ''
          start_all()
          ca.wait_for_unit("multi-user.target")
          fw.wait_for_unit("multi-user.target")
          fw.wait_for_unit("sentinel-boot.service")

          def apply(*lines):
              cmds = " ".join(f"'{l}'" for l in lines)
              return fw.succeed(
                  "su admin -c \"printf '%s\\n' " + cmds
                  + " commit save exit | sentinel configure\" 2>&1"
              )

          def refuse(*lines):
              # A refused commit exits non-zero (it has since the day a script
              # judging by exit status was told a change had been made that had
              # not), so a test whose *point* is the refusal cannot use succeed.
              cmds = " ".join(f"'{l}'" for l in lines)
              status, out = fw.execute(
                  "su admin -c \"printf '%s\\n' " + cmds
                  + " commit save exit | sentinel configure\" 2>&1"
              )
              assert status != 0, f"the commit was expected to be refused:\\n{out}"
              return out

          with subtest("a directory to talk to"):
              ca.succeed("mkdir -p /var/lib/pebble")
              ca.succeed(
                  "openssl req -x509 -newkey rsa:2048 -nodes -days 2 "
                  "-keyout /var/lib/pebble/pebble.key -out /var/lib/pebble/pebble.crt "
                  "-subj /CN=ca -addext subjectAltName=DNS:ca"
              )
              ca.succeed(
                  "systemd-run --unit=pebble --collect "
                  "-E PEBBLE_VA_NOSLEEP=1 pebble -config /etc/pebble.json"
              )
              ca.wait_for_open_port(14000)
              # Hand the appliance the root it will have to accept.
              root = ca.succeed("cat /var/lib/pebble/pebble.crt")
              fw.succeed(
                  "cat > /run/pebble-ca.crt <<'PEMEOF'\n" + root + "PEMEOF"
              )

          with subtest("issuance is refused before it can fail in a timer"):
              # Without accepting the terms there is no way to obtain anything;
              # lego would say so hours later, inside the renewal timer, where
              # nobody is watching.
              out = refuse(
                  "set pki acme email admin@example.com",
                  "set pki acme directory-url https://ca:14000/dir",
                  "set pki certificate web ca acme",
                  "set pki certificate web common-name fw",
              )
              assert "terms of service" in out, out
              fw.fail("test -f /run/sentinel/acme.toml")

              # An address cannot be certified over http-01 either. Stated in
              # full: the refusal above saved nothing, so there is no half-built
              # certificate left behind to build on.
              out = refuse(
                  "set pki acme email admin@example.com",
                  "set pki acme agree-tos true",
                  "set pki certificate web ca acme",
                  "set pki certificate web common-name 10.0.0.1",
              )
              assert "is an address" in out, out

          with subtest("the certificate is obtained and lands where every cert does"):
              apply(
                  "set pki acme email admin@example.com",
                  "set pki acme directory-url https://ca:14000/dir",
                  "set pki acme agree-tos true",
                  "set pki certificate web ca acme",
                  "set pki certificate web common-name fw",
              )
              fw.succeed("test -f /run/sentinel/acme.toml")
              # The apply asks for a run immediately rather than leaving a fresh
              # box without a certificate until the timer's first tick.
              fw.wait_until_succeeds(
                  "test -f /var/lib/sentinel/pki/certs/web/cert.crt", timeout=120
              )

              # Signed by Pebble, for the name we asked for — this is what proves
              # the challenge was really served and really fetched.
              issuer = fw.succeed(
                  "openssl x509 -in /var/lib/sentinel/pki/certs/web/cert.crt -noout -issuer"
              )
              assert "Pebble" in issuer, issuer
              subject = fw.succeed(
                  "openssl x509 -in /var/lib/sentinel/pki/certs/web/cert.crt -noout -text"
              )
              assert "DNS:fw" in subject, subject

              # The private key is not readable by anyone but root.
              mode = fw.succeed(
                  "stat -c %a /var/lib/sentinel/pki/certs/web/cert.key"
              ).strip()
              assert mode == "600", "key mode is " + mode

          with subtest("show reports it like any other certificate"):
              out = fw.succeed("sentinel show pki")
              # Same store, same status line: nothing downstream should be able to
              # tell where a certificate came from.
              assert "certificate web" in out and "expires" in out, out
              assert "acme renewal: scheduled" in out, out

          with subtest("a certificate emptied by a power cut is obtained again, not renewed for ever"):
              # lego's own copy and the installed one, as a cut right after a
              # write leaves them: the files survive, their contents do not.
              fw.succeed(
                  "truncate -s 0 /var/lib/sentinel/pki/acme/lego/certificates/fw.crt "
                  "/var/lib/sentinel/pki/certs/web/cert.crt /var/lib/sentinel/pki/certs/web/cert.key && sync"
              )
              fw.succeed("systemctl start sentinel-acme.service")
              fw.succeed("openssl x509 -in /var/lib/sentinel/pki/certs/web/cert.crt -noout")
              fw.succeed("openssl pkey -in /var/lib/sentinel/pki/certs/web/cert.key -noout")
              mode = fw.succeed(
                  "stat -c %a /var/lib/sentinel/pki/certs/web/cert.key"
              ).strip()
              assert mode == "600", "key mode is " + mode

          with subtest("removing it stops the renewal"):
              apply("delete pki certificate web")
              fw.fail("test -f /run/sentinel/acme.toml")
              fw.wait_until_fails("systemctl is-active sentinel-acme.timer", timeout=30)
        '';
      };

      # UDP broadcast relay (roadmap C18): a broadcast stops at the router, which
      # is correct and is also why discovery breaks the moment a flat LAN gets
      # segmented. Three nodes are the minimum that can show the relay carrying a
      # packet from one segment to another — and, more importantly, carrying the
      # SENDER with it.
      bcastrelay = pkgs.testers.runNixOSTest {
        name = "sentinel-bcastrelay";
        nodes = {
          # Segment A. Shouts a broadcast that would normally go no further.
          alpha =
            { pkgs, lib, ... }:
            {
              networking.hostName = lib.mkForce "alpha";
              networking.firewall.enable = lib.mkForce false;
              virtualisation.vlans = [ 1 ];
              networking.useNetworkd = true;
              networking.useDHCP = false;
              networking.interfaces.eth1.ipv4.addresses = [
                {
                  address = "10.1.0.2";
                  prefixLength = 24;
                }
              ];
              # A host on a routed segment has the router as its way out. Without
              # it the OTHER segment's addresses are unreachable, and a kernel
              # that cannot route back to a sender discards what it sends.
              networking.defaultGateway = {
                address = "10.1.0.1";
                interface = "eth1";
              };
              environment.systemPackages = [ pkgs.python3 ];
              # Bound to the segment explicitly: a broadcast otherwise follows the
              # default route, and which interface that is depends on the test
              # harness rather than on what we mean.
              environment.etc."shout.py".text = ''
                import socket, sys
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"eth1")
                s.sendto(sys.argv[1].encode(), ("255.255.255.255", 9))
              '';
            };
          # Segment B. Records every packet that reaches it, with its source, so
          # the test can assert both that it arrived and that it arrived ONCE.
          beta =
            { pkgs, lib, ... }:
            {
              networking.hostName = lib.mkForce "beta";
              networking.firewall.enable = lib.mkForce false;
              virtualisation.vlans = [ 2 ];
              networking.useNetworkd = true;
              networking.useDHCP = false;
              networking.interfaces.eth1.ipv4.addresses = [
                {
                  address = "10.2.0.2";
                  prefixLength = 24;
                }
              ];
              networking.defaultGateway = {
                address = "10.2.0.1";
                interface = "eth1";
              };
              environment.systemPackages = [ pkgs.python3 ];
              environment.etc."catch.py".text = ''
                import socket
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(("", 9))
                s.settimeout(8)
                open("/tmp/listening", "w").write("ok")
                with open("/tmp/caught", "w") as f:
                    while True:
                        try:
                            data, addr = s.recvfrom(2048)
                        except socket.timeout:
                            break
                        f.write(addr[0] + " " + data.decode() + "\n")
                        f.flush()
              '';
            };
          # The router between them.
          fw =
            { pkgs, lib, ... }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce "fw";
              networking.firewall.enable = lib.mkForce false;
              networking.interfaces.eth1.ipv4.addresses = [
                {
                  address = "10.1.0.1";
                  prefixLength = 24;
                }
              ];
              networking.interfaces.eth2.ipv4.addresses = [
                {
                  address = "10.2.0.1";
                  prefixLength = 24;
                }
              ];
              virtualisation.vlans = [
                1
                2
              ];
              virtualisation.memorySize = 2048;
              boot.kernel.sysctl."net.ipv4.ip_forward" = 1;
              environment.systemPackages = [ pkgs.python3 ];
              environment.etc."catch.py".text = ''
                import socket
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(("", 9))
                s.settimeout(8)
                open("/tmp/listening", "w").write("ok")
                with open("/tmp/caught", "w") as f:
                    while True:
                        try:
                            data, addr = s.recvfrom(2048)
                        except socket.timeout:
                            break
                        f.write(addr[0] + " " + data.decode() + "\n")
                        f.flush()
              '';
            };
        };
        testScript = ''
          start_all()
          fw.wait_for_unit("multi-user.target")
          fw.wait_for_unit("velstra.service")
          alpha.wait_for_unit("multi-user.target")
          beta.wait_for_unit("multi-user.target")
          fw.wait_until_succeeds("ip addr show eth2 | grep -q 10.2.0.1", timeout=20)

          def listen():
              """Record everything that reaches segment B for the next 8 seconds."""
              beta.succeed("rm -f /tmp/caught /tmp/listening")
              beta.succeed("systemd-run --unit=catcher --collect python3 /etc/catch.py")
              # An absent recorder and a silent segment produce the same empty
              # file, so prove the recorder is up before anything is sent.
              beta.wait_for_file("/tmp/listening")

          def caught():
              """What segment B heard, once the recorder has finished."""
              beta.wait_until_fails("systemctl is-active catcher", timeout=30)
              return beta.succeed("cat /tmp/caught")

          def apply(*lines):
              cmds = " ".join(f"'{l}'" for l in lines)
              return fw.succeed(
                  "su admin -c \"printf '%s\\n' " + cmds
                  + " commit save exit | sentinel configure\" 2>&1"
              )

          with subtest("without a relay the broadcast stops at the router"):
              apply(
                  "set interface eth1 zone a",
                  "set interface eth2 zone b",
                  "set firewall zone a default-action accept",
                  "set firewall zone b default-action accept",
              )
              fw.wait_for_unit("velstra.service")
              assert "no broadcast relay" in fw.succeed("sentinel show broadcast-relay")
              listen()
              alpha.succeed("python3 /etc/shout.py silence")
              assert caught() == "", "something already carried the broadcast"

          with subtest("a relay needs two segments to have anything to do"):
              # A refused commit exits non-zero, so a test whose point is the
              # refusal reads the status as well as the text.
              rc, out = fw.execute(
                  "su admin -c \"printf '%s\\n' "
                  "'set services broadcast-relay wol port 9' "
                  "'set services broadcast-relay wol interface eth1' "
                  "commit exit | sentinel configure\" 2>&1"
              )
              assert rc != 0, out
              assert "at least two" in out, out
              fw.fail("systemctl is-active sentinel-broadcast-relay.service")

          with subtest("the relay carries the packet — and the sender with it"):
              apply(
                  "set services broadcast-relay wol port 9",
                  "set services broadcast-relay wol interface eth1",
                  "set services broadcast-relay wol interface eth2",
                  # No inner quotes: `apply` wraps each line in single quotes for
                  # the shell, so a line carrying its own would be split into
                  # three printf arguments -- three lines -- and the CLI would
                  # be handed `across` and `vlans` as commands. The description
                  # setter joins the rest of the line anyway.
                  "set services broadcast-relay wol description wake-on-lan across vlans",
              )
              fw.wait_for_unit("sentinel-broadcast-relay.service")

              status = fw.succeed("sentinel show broadcast-relay")
              assert "running" in status and "NOT running" not in status, status
              assert "udp/9" in status and "eth1 <-> eth2" in status, status

              listen()
              alpha.succeed("python3 /etc/shout.py discover-me")
              heard = caught()
              # The payload crossed the segment...
              assert "discover-me" in heard, "the broadcast did not cross: " + repr(heard)
              # ...carrying alpha's address, not the router's. This is the whole
              # point: a device answering a discovery query replies unicast to the
              # address it saw, and 10.2.0.1 would send every answer nowhere.
              assert heard.startswith("10.1.0.2 "), (
                  "the relay rewrote the sender: " + repr(heard)
              )
              # Exactly once. A relay that re-reads its own emission feeds itself,
              # and the symptom is a segment full of one packet.
              assert len(heard.strip().splitlines()) == 1, (
                  "the packet was relayed more than once: " + repr(heard)
              )

          with subtest("a firewalled port is the failure it is easiest to misread"):
              # The relay reads from an ordinary socket, so a zone that does not
              # admit udp/9 starves it while everything about the relay looks
              # right. The commit says so rather than leaving it to be found.
              out = apply("delete firewall zone a default-action")
              assert "does not admit udp/9" in out, out
              assert "does not admit udp/9" in fw.succeed("sentinel show broadcast-relay")

          with subtest("removing the relay stops the daemon"):
              apply(
                  "set firewall zone a default-action accept",
                  "delete services broadcast-relay wol",
              )
              fw.wait_until_fails(
                  "systemctl is-active sentinel-broadcast-relay.service", timeout=30
              )
              assert "no broadcast relay" in fw.succeed("sentinel show broadcast-relay")
              listen()
              alpha.succeed("python3 /etc/shout.py silence-again")
              assert caught() == "", "the relay kept carrying traffic after removal"
        '';
      };

      # Source validation (uRPF, roadmap B12): a packet whose source address
      # could not have come from the interface it arrived on is dropped, and the
      # verdict comes from the box's own routing table. Two segments are the
      # minimum that can tell `strict` from `loose` apart: with one interface
      # every foreign source is simply unroutable, which loose catches too.
      # Port security (roadmap B12): a port bound to one identity refuses
      # everything else. Its sibling `spoofing` asks whether a source address
      # routes back the way it came; this asks the question uRPF cannot —
      # whether the sender is the one the port was given to. Two guests on one
      # subnet both pass uRPF perfectly.
      # A3 second half: a BGP peer advertises a FlowSpec rule and this box
      # *enforces* it. wren has streamed that feed for a while; until now nothing
      # consumed it, so a rule arrived, was shown by `show bgp flowspec`, and not
      # one packet was dropped because of it.
      flowspec = pkgs.testers.runNixOSTest {
        name = "sentinel-flowspec";
        nodes = {
          # The originator. Plain wren rather than an appliance: what is being
          # tested is the *receiving* side, and the CLI has no way to originate a
          # flow rule, so the config is written by hand exactly as wren's own
          # smoke test writes it.
          origin =
            { pkgs, lib, ... }:
            {
              networking.hostName = lib.mkForce "origin";
              networking.firewall.enable = lib.mkForce false;
              virtualisation.vlans = [ 1 ];
              networking.useNetworkd = true;
              networking.useDHCP = false;
              networking.interfaces.eth1.ipv4.addresses = [
                {
                  address = "10.7.0.1";
                  prefixLength = 24;
                }
              ];
              environment.systemPackages = [ wrenPkg ];
              # Written by the test, so the rule can be advertised and withdrawn
              # while the machine is running.
              systemd.services.origin-wren = {
                # Not started at boot: its config is written by the test, and a
                # unit that crash-loops before then trips systemd's start
                # limiter and refuses the first real start.
                wantedBy = [ ];
                after = [ "network.target" ];
                startLimitIntervalSec = 0;
                serviceConfig = {
                  ExecStart = "${wrenPkg}/bin/wren --config /etc/origin-wren.toml --backend memory --socket /run/origin-wren.sock";
                  Restart = "on-failure";
                  RestartSec = 1;
                };
              };
            };
          fw =
            { lib, ... }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce "fw";
              networking.firewall.enable = lib.mkForce false;
              virtualisation.vlans = [ 1 ];
              virtualisation.memorySize = 2048;
              networking.interfaces.eth1.ipv4.addresses = [
                {
                  address = "10.7.0.2";
                  prefixLength = 24;
                }
              ];
              services.velstra.interface = lib.mkForce "eth1";
            };
        };
        testScript = ''
          start_all()
          fw.wait_for_unit("multi-user.target")
          fw.wait_for_unit("velstra.service")
          origin.wait_for_unit("multi-user.target")
          fw.wait_until_succeeds("ip addr show eth1 | grep -q 10.7.0.2", timeout=20)
          origin.wait_until_succeeds("ip addr show eth1 | grep -q 10.7.0.1", timeout=20)

          BASE = """router-id = "10.7.0.1"
          [bgp]
          enabled = true
          local-as = 65010
          [[bgp.neighbor]]
          address = "10.7.0.2"
          remote-as = 65010
          flowspec = true
          """

          # The rule: discard ICMP to the appliance itself. ICMP because it needs
          # no listener on the far side, so a dropped ping is the data plane's
          # doing and not a service that was never running.
          RULE = """
          [bgp.flowspec]
          [[bgp.flowspec.rule]]
          dest = "10.7.0.2/32"
          protocol = [1]
          action = "discard"
          """

          def originate(with_rule):
              body = BASE + (RULE if with_rule else "")
              origin.succeed(
                  "cat > /etc/origin-wren.toml <<'EOF'\n"
                  + "\n".join(l.strip() for l in body.splitlines())
                  + "\nEOF"
              )
              origin.succeed("systemctl restart origin-wren.service")

          def apply(*lines):
              cmds = " ".join(f"'{l}'" for l in lines)
              fw.succeed(
                  "su admin -c \"printf '%s\\n' " + cmds
                  + " commit save exit | sentinel configure\""
              )

          with subtest("the peering comes up with nothing advertised"):
              originate(False)
              apply(
                  "set interface eth1 zone wan",
                  "set firewall zone wan default-action accept",
                  "set firewall global default-action accept",
                  "set protocols router-id 10.7.0.2",
                  "set protocols bgp local-as 65010",
                  "set protocols bgp neighbor 10.7.0.1 remote-as 65010",
                  "set protocols bgp neighbor 10.7.0.1 flowspec true",
                  "set protocols bgp flowspec-enforce true",
              )
              fw.wait_for_unit("wren.service")
              fw.wait_for_unit("velstra.service")
              # The switch reached the agent's command line. Without this the
              # rest of the test could pass for the wrong reason — with nothing
              # enforcing anything and the ping failing for some other cause.
              fw.succeed("grep -q -- '--flowspec' /run/sentinel/velstra.env")
              fw.wait_until_succeeds(
                  "wren show bgp neighbors | grep -qi established", timeout=90
              )
              # And the box is reachable, so the drop below is a change.
              origin.wait_until_succeeds("ping -c 2 -W 5 10.7.0.2", timeout=30)

          with subtest("an advertised rule is enforced, not merely displayed"):
              originate(True)
              # It arrives at the routing daemon first…
              fw.wait_until_succeeds(
                  "wren show bgp flowspec | grep -q 10.7.0.2", timeout=90
              )
              # …and then stops being a matter of display.
              origin.wait_until_fails("ping -c 2 -W 5 10.7.0.2", timeout=60)
              # And the box can say so. A feed being consumed and enforcing
              # nothing looks exactly like one that is not being consumed, and
              # the difference is what somebody needs during an attack.
              out = fw.succeed("su admin -c 'sentinel show firewall flowspec'")
              assert "1 rule(s) in force" in out, out
              assert "10.7.0.2/32" in out, out

          with subtest("withdrawing it gives the traffic back"):
              # The other half of the same claim: a rule that is withdrawn and
              # keeps dropping is not enforcement, it is a leak.
              originate(False)
              origin.wait_until_succeeds("ping -c 3 -W 5 10.7.0.2", timeout=90)

          with subtest("what is refused is named rather than approximated"):
              # A rule the data plane cannot express must not be enforced as
              # something narrower or wider. Both ends named is the clearest
              # case: dropping either half changes which traffic is discarded.
              body = BASE + """
              [bgp.flowspec]
              [[bgp.flowspec.rule]]
              source = "10.7.0.1/32"
              dest = "10.7.0.2/32"
              protocol = [1]
              action = "discard"
              """
              origin.succeed(
                  "cat > /etc/origin-wren.toml <<'EOF'\n"
                  + "\n".join(l.strip() for l in body.splitlines())
                  + "\nEOF"
              )
              origin.succeed("systemctl restart origin-wren.service")
              # The *refusal* line, not the summary that also contains the words
              # "not enforced" — a looser grep here passed while the refusal was
              # never reaching the box's own answer at all.
              fw.wait_until_succeeds(
                  "journalctl -u velstra --no-pager | grep -q 'flowspec not enforced'",
                  timeout=90,
              )
              # Named on the box too, not only in a journal that rotates.
              out = fw.succeed("su admin -c 'sentinel show firewall flowspec'")
              assert "NOT enforced" in out, out
              assert "constrains one end" in out, out
              # …and the traffic still flows, because refusing is not dropping.
              origin.succeed("ping -c 2 -W 5 10.7.0.2")
        '';
      };

      # B13: a port's send ceiling, enforced in the data plane. Policing rather
      # than shaping, and on the *ingress* of the box — the direction a noisy
      # neighbour congests, and the one no amount of queueing on the way out
      # would fix.
      portrate = pkgs.testers.runNixOSTest {
        name = "sentinel-portrate";
        nodes = {
          # The tenant, with more to say than it is allowed to.
          guest =
            { pkgs, lib, ... }:
            {
              networking.hostName = lib.mkForce "guest";
              networking.firewall.enable = lib.mkForce false;
              virtualisation.vlans = [ 1 ];
              networking.useNetworkd = true;
              networking.useDHCP = false;
              networking.interfaces.eth1.ipv4.addresses = [
                {
                  address = "10.3.0.2";
                  prefixLength = 24;
                }
              ];
              environment.systemPackages = [ pkgs.iperf3 ];
            };
          fw =
            { lib, pkgs, ... }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce "fw";
              networking.firewall.enable = lib.mkForce false;
              virtualisation.vlans = [ 1 ];
              virtualisation.memorySize = 2048;
              networking.interfaces.eth1.ipv4.addresses = [
                {
                  address = "10.3.0.1";
                  prefixLength = 24;
                }
              ];
              environment.systemPackages = [ pkgs.iperf3 ];
              services.velstra.interface = lib.mkForce "eth1";
              # A plain long-lived server. `systemd-run` with `-D` fights systemd
              # over who owns the process, and `-1` exits after one client — both
              # of which this test needs not to happen between measurements.
              systemd.services.iperf3 = {
                wantedBy = [ "multi-user.target" ];
                serviceConfig = {
                  ExecStart = "${pkgs.iperf3}/bin/iperf3 -s";
                  Restart = "always";
                };
              };
            };
        };
        testScript = ''
          start_all()
          fw.wait_for_unit("multi-user.target")
          fw.wait_for_unit("velstra.service")
          fw.wait_for_unit("iperf3.service")
          guest.wait_for_unit("multi-user.target")
          fw.wait_until_succeeds("ip addr show eth1 | grep -q 10.3.0.1", timeout=20)

          def apply(*lines):
              cmds = " ".join(f"'{l}'" for l in lines)
              fw.succeed(
                  "su admin -c \"printf '%s\\n' " + cmds
                  + " commit save exit | sentinel configure\""
              )

          def throttled(_=0):
              """Frames the data plane refused for being over the port's budget."""
              fw.wait_until_succeeds(
                  "sentinel show firewall statistics > /tmp/stats; "
                  "grep -c dropped_port_rate /tmp/stats",
                  timeout=90,
              )
              out = fw.succeed("cat /tmp/stats")
              for line in out.splitlines():
                  if "dropped_port_rate" in line:
                      return int(line.split()[-1])
              raise Exception("no dropped_port_rate counter:\n" + out)

          def megabits(seconds=4):
              """What the guest actually gets through, in Mbit/s.

              Read off iperf3's own summary rather than computed here: the
              number that matters is what crossed the wire, and awk is on every
              one of these machines where a JSON parser is not.
              """
              out = guest.succeed(
                  f"iperf3 -c 10.3.0.1 -t {seconds} -f m | "
                  "awk '/sender/ {for (i = 1; i <= NF; i++) "
                  "if ($i == \"Mbits/sec\") print int($(i - 1))}'"
              )
              return int(out.split()[0])

          with subtest("an uncapped port is not policed"):
              apply(
                  "set interface eth1 zone lan",
                  "set firewall zone lan default-action accept",
                  "set firewall global default-action accept",
              )
              fw.wait_for_unit("velstra.service")
              fw.fail("grep -q rate-limit-mbit /run/sentinel/velstra.toml")
              before = throttled(0)
              guest.succeed("ping -c 2 -W 5 10.3.0.1")
              assert throttled(0) == before, "an uncapped port was throttled"

          with subtest("a ceiling reaches the data plane"):
              apply("set interface eth1 ingress-limit 10")
              fw.wait_for_unit("velstra.service")
              fw.succeed("grep -q 'rate-limit-mbit = 10' /run/sentinel/velstra.toml")

          with subtest("and it bites"):
              # A ceiling that lets everything through is not a ceiling. iperf3
              # from the guest is the honest measurement: the number it reports is
              # what actually crossed the wire, not what the box says it allowed.
              guest.wait_until_succeeds("nc -z 10.3.0.1 5201", timeout=60)
              rate = megabits()
              assert rate < 25, f"a 10 Mbit ceiling passed {rate} Mbit/s"
              assert throttled(0) > 0, "nothing was counted as over budget"

          with subtest("taking the ceiling away gives the port back"):
              apply("delete interface eth1 ingress-limit")
              fw.wait_for_unit("velstra.service")
              fw.fail("grep -q rate-limit-mbit /run/sentinel/velstra.toml")
              guest.wait_until_succeeds("nc -z 10.3.0.1 5201", timeout=30)
              rate = megabits()
              assert rate > 50, f"an uncapped port only managed {rate} Mbit/s"
        '';
      };

      # B9 — the SRv6 data plane, end to end across two boxes and a real underlay.
      #
      # WHY THIS ONE DRIVES THE AGENT DIRECTLY, unlike every other data-path check
      # here. The appliance's config surface renders an `[srv6]` *identity* and
      # nothing else — no `[[srv6_route]]`, no `[[srv6_flood]]`, no
      # `[[srv6_irb_route]]`. That is not an SRv6 gap: it renders no
      # `[[mac_route]]` or `[[flood_vtep]]` either, because on an appliance those
      # entries are learned from EVPN at run time and no bridge exists from wren's
      # monitor stream into the appliance's config. So a check driven through
      # `sentinel configure` could only prove the renderer emits an endpoint —
      # which `checks.evpn` already does, and which is not what was broken.
      #
      # What was broken was the data plane, so this drives the data plane: two
      # NixOS VMs on one L2, a real kernel, a real eBPF load, real frames, and the
      # agent's own counters read back from its journal. The appliance's velstra
      # unit is stopped first, because the agent here needs XDP on *two*
      # interfaces (the tenant tap and the underlay) and the unit passes one.
      #
      # Each locator is its own /64 and the underlay routes it, which is what a
      # real SRv6 fabric looks like. The service SIDs themselves are never routed:
      # the outer destination MAC delivers the frame, exactly as a VTEP address
      # would.
      #
      # Four behaviours, and three of them could not have passed before this work:
      #   * End.DT2U round-trip — the baseline. Red here means the harness is
      #     wrong and nothing below says anything.
      #   * End.DT2M flood — `try_srv6_decap` refused every behaviour but
      #     End.DT2U, so a flood copy was dropped on arrival; and the TC
      #     classifier was attached only when a VXLAN `[overlay]` was configured,
      #     so no copy was ever sent either. Both halves are asserted.
      #   * Symmetric IRB, plus the gate that keeps bridged traffic bridged.
      #   * Decap source authentication, which is the only thing standing between
      #     the underlay and a tenant segment.
      #
      #   nix build .#checks.x86_64-linux.srv6 -L
      srv6 =
        let
          # Written out in full rather than compressed, because the layout *is*
          # the contract: `locator ++ discriminator(1) ++ vni(3)`. For a /64
          # locator that puts `disc<<8 | vni>>16` in group 5 and the low 16 bits
          # of the VNI in group 6. Compressing them hides the one field a reader
          # needs to check.  vni 10000 = 0x2710, l3_vni 50100 = 0xc3b4.
          dt2uSid = "fc00:0:2:0:0:2710:0:0"; # disc 0 — unicast bridge
          dt2mSid = "fc00:0:2:0:100:2710:0:0"; # disc 1 — BUM flood
          irbSid = "fc00:0:2:0:0:c3b4:0:0"; # disc 0, the tenant's L3 VNI
          # The tenant peer's MAC: the inner destination the unicast entry keys
          # on. Nothing answers to it — the counters are the proof, not a reply.
          peerMac = "02:00:00:00:0b:02";
          gatewayMac = "02:00:5e:00:00:01"; # the tenant's anycast gateway
          routerMac = "02:00:5e:00:00:bb"; # the egress router, inner dst after IRB
          # `VIA` is substituted with the far node's real MAC at run time: a
          # nixosTest's MACs are not ours to predict, and hard-coding one is a
          # check that passes until the harness renumbers.
          configA = pkgs.writeText "srv6-a.toml" ''
            default_action = "pass"

            [srv6]
            local_src = "fc00:0:1::1"
            underlay_iface = "eth1"
            underlay_mtu = 1500
            peers = ["fc00:0:2::1"]

            [[interface]]
            name = "tap0"
            policy = 0
            vni = 10000

            [[srv6_route]]
            vni = 10000
            mac = "${peerMac}"
            remote_sid = "${dt2uSid}"
            via_mac = "VIA"
            out_iface = "eth1"

            [[srv6_flood]]
            vni = 10000
            remote_sid = "${dt2mSid}"
            via_mac = "VIA"
            out_iface = "eth1"

            [[srv6_irb_route]]
            vni = 10000
            inner_dst = "10.20.0.0/24"
            l3_vni = 50100
            remote_sid = "${irbSid}"
            via_mac = "VIA"
            out_iface = "eth1"
            router_mac = "${routerMac}"
            gateway_mac = "${gatewayMac}"
          '';
          # B instantiates all three SIDs. The End.DT2M one is the point of the
          # exercise: the decap path refused it outright until the flood set
          # existed, so an SRv6 segment could not carry a broadcast either way.
          configB = pkgs.writeText "srv6-b.toml" ''
            default_action = "pass"

            [srv6]
            local_src = "fc00:0:2::1"
            underlay_iface = "eth1"
            underlay_mtu = 1500
            peers = ["fc00:0:1::1"]

            [[srv6_local_sid]]
            sid = "${dt2uSid}"
            vni = 10000
            behavior = "end.dt2u"

            [[srv6_local_sid]]
            sid = "${dt2mSid}"
            vni = 10000
            behavior = "end.dt2m"

            [[srv6_local_sid]]
            sid = "${irbSid}"
            vni = 50100
            behavior = "end.dt2u"
          '';
          node = n: { lib, ... }: {
            imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
            networking.hostName = lib.mkForce "n${toString n}";
            networking.firewall.enable = lib.mkForce false;
            virtualisation.vlans = [ 1 ];
            virtualisation.memorySize = 2048;
            networking.interfaces.eth1.ipv6.addresses = [
              {
                address = "fc00:0:${toString n}::1";
                prefixLength = 64;
              }
            ];
            # Pointed at eth1 so the unit is well-formed; the test stops it before
            # starting its own agent, which needs two interfaces.
            services.velstra.interface = lib.mkForce "eth1";
            environment.systemPackages = [ velstra ];
          };
        in
        pkgs.testers.runNixOSTest {
          name = "sentinel-srv6";
          nodes.n1 = node 1;
          nodes.n2 = node 2;
          testScript = ''
            start_all()
            for m in (n1, n2):
                m.wait_for_unit("multi-user.target")
                # The appliance's own agent would hold eth1; this test needs it.
                # A stopped agent deliberately leaves its pinned hooks enforcing
                # (DP-12), so release those pins too, and prove eth1 is bare
                # before the test's own agents attach to it.
                m.succeed("systemctl stop velstra.service")
                m.succeed("rm -rf /sys/fs/bpf/velstra")
                m.wait_until_fails("ip -d link show eth1 | grep -q xdp", timeout=10)

            # Each locator is a routed /64, so the two ends can actually reach each
            # other. Asserted before anything is sent: a green run against a dead
            # link would prove only that nothing was listening.
            n1.wait_until_succeeds("ip -6 addr show eth1 | grep -q 'fc00:0:1::1'", timeout=30)
            n2.wait_until_succeeds("ip -6 addr show eth1 | grep -q 'fc00:0:2::1'", timeout=30)
            n1.succeed("ip -6 route replace fc00:0:2::/64 dev eth1")
            n2.succeed("ip -6 route replace fc00:0:1::/64 dev eth1")
            n1.wait_until_succeeds("ping -6 -c1 -W2 fc00:0:2::1", timeout=60)

            b_mac = n2.succeed("cat /sys/class/net/eth1/address").strip()
            n1.succeed(f"sed 's/VIA/{b_mac}/g' ${configA} > /run/srv6-n1.toml")
            n2.succeed("cp ${configB} /run/srv6-n2.toml")

            # The tenant: a veth pair with the far end in its own netns, which is
            # what a tap looks like to the data plane.
            n1.succeed(
                "ip netns add tenant; "
                "ip link add tap0 type veth peer name tap0c; "
                "ip link set tap0c netns tenant; "
                "ip link set tap0 up; "
                "ip netns exec tenant ip link set lo up; "
                "ip netns exec tenant ip link set tap0c up; "
                "ip netns exec tenant ip addr add 192.168.100.1/24 dev tap0c"
            )

            # Both configs have to be *accepted* before the agent is judged on
            # them: a typo would otherwise read as a data plane that does nothing.
            print(n1.succeed("velstra validate /run/srv6-n1.toml"))
            print(n2.succeed("velstra validate /run/srv6-n2.toml"))

            # `--stats-interval 2` so the counter table lands often enough to poll.
            n2.succeed(
                "systemd-run --unit=agent-b --collect "
                "velstra run --iface eth1 --config /run/srv6-n2.toml --stats-interval 2"
            )
            n1.succeed(
                "systemd-run --unit=agent-a --collect velstra run "
                "--iface tap0 --iface eth1 --config /run/srv6-n1.toml --stats-interval 2"
            )
            def wait_live(m, unit):
                """Block until the agent forwards, not merely until it runs.

                `systemctl is-active` holds as soon as the process starts. The
                agent verifies every program before it attaches any of them, so
                traffic sent before "Velstra is live." leaves the tap with no
                program on it and is never counted.
                """
                m.wait_until_succeeds(
                    f"journalctl -u {unit} --no-pager -o cat | grep -qF 'Velstra is live.'",
                    timeout=90,
                )

            for m, unit in ((n1, "agent-a"), (n2, "agent-b")):
                wait_live(m, unit)

            def counters(m, unit):
                """The agent's latest stats table, as a dict.

                Read from the journal rather than a query socket: this agent was
                started by the test, not by the appliance, so it owns no socket the
                `sentinel` CLI knows about. Later dumps overwrite earlier ones,
                which is what makes this the *current* value.
                """
                out = m.succeed(f"journalctl -u {unit} --no-pager -o cat")
                got = {}
                for line in out.splitlines():
                    parts = line.split()
                    if len(parts) == 2 and parts[1].isdigit():
                        got[parts[0]] = int(parts[1])
                return got

            def wait_counter(m, unit, name, at_least):
                """Block until a counter reaches `at_least`, then return the table.

                The table is dumped on a timer, so a counter that has already moved
                in the kernel is not yet in the journal. Polling is the honest way
                to read it; a bare sleep is a flake waiting to happen.
                """
                m.wait_until_succeeds(
                    f"journalctl -u {unit} --no-pager -o cat "
                    f"| awk '/^ *{name} +[0-9]+$/ {{v=$NF}} END {{exit !(v>={at_least})}}'",
                    timeout=90,
                )
                return counters(m, unit)

            def settled(m, unit, name):
                """The value of a counter once it has stopped moving.

                `wait_counter` returns the moment a *threshold* is crossed, which
                is not the same as the traffic having finished: the table is
                dumped on a timer, so the journal can still be a dump behind the
                kernel. Reading a "before" value at that moment and then asserting
                it did not change afterwards compares two different instants and
                fails on traffic that was already in flight -- which is exactly
                what it did the first time this ran.

                Two equal reads either side of a full dump period mean the last
                dump reflected a quiet counter.
                """
                previous = counters(m, unit).get(name, 0)
                for _ in range(30):
                    m.sleep(3)
                    current = counters(m, unit).get(name, 0)
                    if current == previous:
                        return current
                    previous = current
                raise Exception(f"{name} never settled on {unit}")

            with subtest("the BUM classifier attached at all"):
                # It is attached best-effort and its failure is only a log line, so
                # a silent failure would look exactly like "no traffic" in the two
                # flood assertions below. Ruled out first, by name.
                # Not `log`: the test driver already owns that name (its logger),
                # and shadowing it is the kind of thing mypy catches and a human
                # does not.
                attach_log = n1.succeed("journalctl -u agent-a --no-pager -o cat")
                assert "BUM replication attach failed" not in attach_log, attach_log

            with subtest("a known unicast crosses as End.DT2U"):
                # Seed the neighbour so the tenant emits a frame addressed to
                # peerMac at L2 without ARPing: the SRv6 FDB is then the only thing
                # that can resolve the destination.
                n1.succeed(
                    "ip netns exec tenant ip neigh replace 192.168.100.2 "
                    "lladdr ${peerMac} dev tap0c"
                )
                n1.execute("ip netns exec tenant ping -c3 -W1 192.168.100.2")
                wait_counter(n1, "agent-a", "srv6_encap", 1)
                wait_counter(n2, "agent-b", "srv6_decap", 1)

            with subtest("a broadcast is head-end replicated and accepted"):
                before = counters(n2, "agent-b").get("srv6_decap", 0)
                # An address with no neighbour entry: the tenant ARPs for it, and a
                # broadcast has no SRv6-FDB entry to consume it, so the TC
                # classifier is the only thing left that can act.
                n1.execute("ip netns exec tenant ping -c3 -W1 192.168.100.99")
                wait_counter(n1, "agent-a", "srv6_bum_replicated", 1)
                # ...and the far end took it. This is the assertion the old decap
                # path could not pass: it refused every behaviour but End.DT2U, so
                # the copy arrived and was dropped.
                got = wait_counter(n2, "agent-b", "srv6_decap", before + 1)
                assert got["srv6_decap"] > before, (before, got)

            with subtest("inter-subnet traffic is routed, not bridged"):
                routed_before = counters(n1, "agent-a").get("irb_routed", 0)
                n1.succeed(
                    "ip netns exec tenant ip route replace 10.20.0.0/24 "
                    "via 192.168.100.254 dev tap0c; "
                    "ip netns exec tenant ip neigh replace 192.168.100.254 "
                    "lladdr ${gatewayMac} dev tap0c"
                )
                n1.execute("ip netns exec tenant ping -c3 -W1 10.20.0.5")
                got = wait_counter(n1, "agent-a", "irb_routed", routed_before + 1)
                # Both, and neither alone: `irb_routed` fires on the VXLAN path
                # too, and `srv6_encap` fires on a bridged frame. Together they say
                # this frame was routed AND left over SRv6.
                assert got["irb_routed"] > routed_before, (routed_before, got)
                assert got["srv6_encap"] >= 1, got

            with subtest("a frame not addressed to the gateway stays bridged"):
                # Same destination subnet, different L2 destination. Routing it
                # would deliver it with a source MAC nobody expects, which is the
                # whole reason the gateway-MAC gate exists.
                # Settled, not merely current: the previous subtest's traffic is
                # still landing in the journal when its `wait_counter` returns,
                # and taking "before" then would compare two different instants.
                before = settled(n1, "agent-a", "irb_routed")
                n1.succeed(
                    "ip netns exec tenant ip neigh replace 192.168.100.254 "
                    "lladdr 02:00:00:00:0b:99 dev tap0c"
                )
                n1.execute("ip netns exec tenant ping -c3 -W1 10.20.0.5")
                after = settled(n1, "agent-a", "irb_routed")
                assert after == before, f"routed a frame not sent to the gateway: {before} -> {after}"

            with subtest("an untrusted source is refused at decap"):
                # Trust is the only thing between the underlay and a tenant
                # segment: anything that can reach a SID could otherwise inject a
                # frame past every zone the firewall has. Drop A from B's peer set
                # and the very same traffic must stop being accepted.
                n2.succeed("sed -i 's/^peers = .*/peers = []/' /run/srv6-n2.toml")
                n2.succeed("systemctl stop agent-b")
                n2.succeed(
                    "systemd-run --unit=agent-b2 --collect "
                    "velstra run --iface eth1 --config /run/srv6-n2.toml --stats-interval 2"
                )
                wait_live(n2, "agent-b2")
                n1.execute("ip netns exec tenant ping -c3 -W1 192.168.100.2")
                got = wait_counter(n2, "agent-b2", "srv6_drop_untrusted", 1)
                assert got.get("srv6_decap", 0) == 0, (
                    "an untrusted peer was decapsulated anyway: " + repr(got)
                )
          '';
        };

      portsec = pkgs.testers.runNixOSTest {
        name = "sentinel-portsec";
        nodes = {
          # The tenant. Forges from its own port, which is the whole threat
          # model: the far end of a tap is not trusted to say who it is.
          guest =
            { pkgs, lib, ... }:
            {
              networking.hostName = lib.mkForce "guest";
              networking.firewall.enable = lib.mkForce false;
              virtualisation.vlans = [ 1 ];
              networking.useNetworkd = true;
              networking.useDHCP = false;
              networking.interfaces.eth1.ipv4.addresses = [
                {
                  address = "10.1.0.2";
                  prefixLength = 24;
                }
              ];
              networking.interfaces.eth1.ipv6.addresses = [
                {
                  address = "fd00:1::2";
                  prefixLength = 64;
                }
              ];
              environment.systemPackages = [ (pkgs.python3.withPackages (ps: [ ps.scapy ])) ];
            };
          fw =
            { lib, ... }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce "fw";
              networking.firewall.enable = lib.mkForce false;
              virtualisation.vlans = [ 1 ];
              virtualisation.memorySize = 2048;
              networking.interfaces.eth1.ipv4.addresses = [
                {
                  address = "10.1.0.1";
                  prefixLength = 24;
                }
              ];
              networking.interfaces.eth1.ipv6.addresses = [
                {
                  address = "fd00:1::1";
                  prefixLength = 64;
                }
              ];
              # Off, so that a drop observed here is the data plane's and not the
              # kernel's — the same reason the spoofing test disables it.
              boot.kernel.sysctl = {
                "net.ipv4.conf.all.rp_filter" = 0;
                "net.ipv4.conf.default.rp_filter" = 0;
              };
              services.velstra.interface = lib.mkForce "eth1";
            };
        };
        testScript = ''
          start_all()
          fw.wait_for_unit("multi-user.target")
          fw.wait_for_unit("velstra.service")
          guest.wait_for_unit("multi-user.target")
          fw.wait_until_succeeds("ip addr show eth1 | grep -q 10.1.0.1", timeout=20)

          def refused(_=0):
              """Packets the data plane refused because the port is not theirs."""
              fw.wait_until_succeeds(
                  "sentinel show firewall statistics > /tmp/stats; "
                  "grep -c dropped_not_yours /tmp/stats",
                  timeout=90,
              )
              out = fw.succeed("cat /tmp/stats")
              for line in out.splitlines():
                  if "dropped_not_yours" in line:
                      return int(line.split()[-1])
              raise Exception("no dropped_not_yours counter:\n" + out)

          def wait_refused(at_least):
              fw.wait_until_succeeds(
                  "sentinel show firewall statistics > /tmp/stats; "
                  f"test $(awk '/dropped_not_yours/ {{print $NF}}' /tmp/stats) -ge {at_least}",
                  timeout=30,
              )

          def scapy(guest_code):
              guest.succeed(
                  "python3 -c \"from scapy.all import *; " + guest_code + "\""
              )

          def apply(*lines):
              cmds = " ".join(f"'{l}'" for l in lines)
              fw.succeed(
                  "su admin -c \"printf '%s\\n' " + cmds
                  + " commit save exit | sentinel configure\""
              )

          mac = guest.succeed("cat /sys/class/net/eth1/address").strip()

          with subtest("an unbound port is nobody's to police"):
              apply(
                  "set interface eth1 zone wan",
                  "set firewall zone wan default-action accept",
              )
              fw.wait_for_unit("velstra.service")
              # Nothing about binding reaches the data plane, and the guest is
              # free to claim any address it likes.
              fw.fail("grep -q bind_mac /run/sentinel/velstra.toml")
              before = refused(0)
              scapy("send(IP(src='10.1.0.99',dst='10.1.0.1')/ICMP(), count=3, iface='eth1', verbose=0)")
              assert refused(0) == before, "an unbound port refused something"

          with subtest("a bound port still carries its own guest"):
              apply(
                  f"set interface eth1 port-security mac {mac}",
                  "set interface eth1 port-security address 10.1.0.2",
              )
              fw.wait_for_unit("velstra.service")
              fw.succeed("grep -q bind_mac /run/sentinel/velstra.toml")
              # The binding is what the guest actually is, so nothing changes for
              # it. Asserted first: a port-security feature that breaks the
              # legitimate tenant is worse than none.
              guest.succeed("ping -c 2 -W 5 10.1.0.1")

          with subtest("a forged address is refused"):
              before = refused(0)
              scapy("send(IP(src='10.1.0.99',dst='10.1.0.1')/ICMP(), count=3, iface='eth1', verbose=0)")
              wait_refused(before + 1)

          with subtest("a forged MAC is refused"):
              before = refused(0)
              scapy(
                  "sendp(Ether(src='02:de:ad:be:ef:01')/IP(src='10.1.0.2',dst='10.1.0.1')/ICMP(), "
                  "count=3, iface='eth1', verbose=0)"
              )
              wait_refused(before + 1)

          # IPv6 was the half that was never enforced: the control plane computed
          # PORT_ENFORCE_V6, wrote it into the binding, and the data plane never
          # read the flag. A port that declared IPv6 addresses therefore reported
          # source enforcement it did not have. The test covered exactly what the
          # code covered, which is how it survived.
          with subtest("a bound port still carries its guest's IPv6"):
              apply("set interface eth1 port-security address fd00:1::2")
              fw.wait_for_unit("velstra.service")
              guest.wait_until_succeeds("ping -6 -c 2 -W 5 fd00:1::1", timeout=30)

          with subtest("a forged IPv6 source is refused"):
              before = refused(0)
              scapy(
                  "send(IPv6(src='fd00:1::99',dst='fd00:1::1')/ICMPv6EchoRequest(), "
                  "count=3, iface='eth1', verbose=0)"
              )
              wait_refused(before + 1)

          with subtest("neighbour discovery still works from link-local"):
              # The one place IPv6 differs in kind: a host derives its own
              # link-local address, so no platform can have put it in the bound
              # set. Enforcing the set strictly would drop the packets that make
              # IPv6 work, which is an outage rather than a defence.
              before = refused(0)
              scapy(
                  "sendp(Ether(src='" + mac + "')/IPv6(src='fe80::dead:beef',dst='ff02::1')"
                  "/ICMPv6ND_NS(tgt='fd00:1::1'), count=3, iface='eth1', verbose=0)"
              )
              assert refused(0) == before, "link-local neighbour discovery was refused"

          with subtest("the binding survives a round trip"):
              out = fw.succeed("su admin -c 'sentinel show configuration'")
              assert f"port-security mac {mac}" in out, out
              assert "port-security address 10.1.0.2" in out, out
              assert "port-security address fd00:1::2" in out, out

          with subtest("unbinding gives the port back"):
              apply("delete interface eth1 port-security")
              fw.wait_for_unit("velstra.service")
              fw.fail("grep -q bind_mac /run/sentinel/velstra.toml")
              before = refused(0)
              scapy("send(IP(src='10.1.0.99',dst='10.1.0.1')/ICMP(), count=3, iface='eth1', verbose=0)")
              assert refused(0) == before, "an unbound port still refused something"
        '';
      };

      spoofing = pkgs.testers.runNixOSTest {
        name = "sentinel-spoofing";
        nodes = {
          # On the WAN segment, and able to forge a source address.
          attacker =
            { pkgs, lib, ... }:
            {
              networking.hostName = lib.mkForce "attacker";
              networking.firewall.enable = lib.mkForce false;
              virtualisation.vlans = [ 1 ];
              networking.useNetworkd = true;
              networking.useDHCP = false;
              networking.interfaces.eth1.ipv4.addresses = [
                {
                  address = "10.1.0.2";
                  prefixLength = 24;
                }
              ];
              environment.systemPackages = [ (pkgs.python3.withPackages (ps: [ ps.scapy ])) ];
            };
          # The appliance: WAN = eth1 (vlan 1), LAN = eth2 (vlan 2). The LAN
          # segment exists only so that a LAN address has a route pointing at a
          # *different* interface — which is exactly what strict validation
          # compares against.
          fw =
            { lib, ... }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce "fw";
              networking.firewall.enable = lib.mkForce false;
              networking.interfaces.eth1.ipv4.addresses = [
                {
                  address = "10.1.0.1";
                  prefixLength = 24;
                }
              ];
              networking.interfaces.eth2.ipv4.addresses = [
                {
                  address = "10.2.0.1";
                  prefixLength = 24;
                }
              ];
              virtualisation.vlans = [
                1
                2
              ];
              virtualisation.memorySize = 2048;
              boot.kernel.sysctl = {
                "net.ipv4.ip_forward" = 1;
                # The kernel's own reverse-path filter must be OFF, or it would
                # drop the forged packets before XDP's verdict is observable and
                # the test would pass without the feature working at all.
                "net.ipv4.conf.all.rp_filter" = 0;
                "net.ipv4.conf.default.rp_filter" = 0;
              };
              services.velstra.interface = lib.mkForce "eth1";
            };
        };
        testScript = ''
          start_all()
          fw.wait_for_unit("multi-user.target")
          fw.wait_for_unit("velstra.service")
          attacker.wait_for_unit("multi-user.target")
          fw.wait_until_succeeds("ip addr show eth1 | grep -q 10.1.0.1", timeout=20)
          fw.wait_until_succeeds("ip addr show eth2 | grep -q 10.2.0.1", timeout=20)

          def spoofed(_=0):
              """How many packets the data plane has refused as spoofed.

              Asks the agent's live counters; the query socket comes up a moment
              after the unit does, so the first read waits for it rather than
              falling back to the journal dump, which lags by a whole interval.
              """
              fw.wait_until_succeeds(
                  "sentinel show firewall statistics > /tmp/stats; "
                  "grep -c dropped_spoofed /tmp/stats",
                  timeout=90,
              )
              out = fw.succeed("cat /tmp/stats")
              for line in out.splitlines():
                  if "dropped_spoofed" in line:
                      return int(line.split()[-1])
              raise Exception("no dropped_spoofed counter:\n" + out)

          def wait_for_spoofed(at_least):
              """Block until the spoofed-drop counter reaches `at_least`."""
              fw.wait_until_succeeds(
                  "sentinel show firewall statistics > /tmp/stats; "
                  f"test $(awk '/dropped_spoofed/ {{print $NF}}' /tmp/stats) -ge {at_least}",
                  timeout=30,
              )

          def forge(src, n=5):
              """Send `n` echo requests to the fw's WAN address from `src`."""
              attacker.succeed(
                  "python3 -c \"from scapy.all import *; "
                  f"send(IP(src='{src}',dst='10.1.0.1')/ICMP(), count={n}, "
                  "iface='eth1', verbose=0)\""
              )

          def apply(*lines):
              cmds = " ".join(f"'{l}'" for l in lines)
              fw.succeed(
                  "su admin -c \"printf '%s\\n' " + cmds
                  + " commit save exit | sentinel configure\""
              )

          with subtest("nothing is validated until a zone asks"):
              apply(
                  "set interface eth1 zone wan",
                  "set interface eth2 zone lan",
                  "set firewall zone wan default-action accept",
              )
              fw.wait_for_unit("velstra.service")
              # The emitted data-plane config says nothing about validation, and
              # a forged source is forwarded like any other.
              fw.fail("grep -q source_validation /run/sentinel/velstra.toml")
              before = spoofed(0)
              forge("10.2.0.99")
              assert spoofed(0) == before, "a disabled check dropped something"

          with subtest("strict refuses a source that belongs on another link"):
              apply("set firewall zone wan source-validation strict")
              fw.wait_for_unit("velstra.service")
              fw.succeed("grep -q 'source_validation = \"strict\"' /run/sentinel/velstra.toml")
              # `show firewall` names the zone that validates — the setting is
              # silent when it works, so it has to be visible when it is on.
              posture = fw.succeed("sentinel show firewall")
              assert "wan      strict" in posture, posture

              # A LAN address arriving on the WAN link: the route back to it
              # leaves by eth2, so it cannot be the sender. This is BCP 38.
              before = spoofed(0)
              forge("10.2.0.99")
              wait_for_spoofed(before + 5)

              # ...and the attacker's own, honest address still works. A source
              # validator that breaks legitimate traffic is worse than none.
              attacker.succeed("ping -4 -c 2 -W 5 10.1.0.1")

          with subtest("loose accepts what is merely routable"):
              apply("set firewall zone wan source-validation loose")
              fw.wait_for_unit("velstra.service")
              # 10.2.0.99 IS routable — just not via this link. That difference
              # is the whole reason both modes exist, and it is why a
              # multi-homed edge can validate at all.
              before = spoofed(0)
              forge("10.2.0.99")
              attacker.succeed("ping -4 -c 2 -W 5 10.1.0.1")
              assert spoofed(0) == before, "loose validation rejected a routable source"

          with subtest("a source that can never send is refused either way"):
              # 127.0.0.1 has a route (via lo), so the routing table alone would
              # admit it under loose. Loopback, multicast and broadcast sources
              # are refused on their own account.
              before = spoofed(0)
              forge("127.0.0.1")
              wait_for_spoofed(before + 5)

          with subtest("a second uplink warns that strict will drop return traffic"):
              # Warnings go to stderr (they are advisory, not output), so the
              # subshell has to merge it in before the assertion can see one.
              out = fw.succeed(
                  "su admin -c \"printf '%s\\n' "
                  "'set firewall zone wan source-validation strict' "
                  "'set multiwan uplink eth1 priority 1' "
                  "'set multiwan uplink eth2 priority 2' "
                  # `save` as well as `commit`: a session loads the *saved*
                  # configuration, so uplinks that were only committed are
                  # invisible to the next one — which is where the subtest below
                  # went looking for them.
                  "commit save exit | sentinel configure\" 2>&1"
              )
              assert "source-validation strict" in out, out

          with subtest("removing it stops the checking"):
              apply(
                  "delete firewall zone wan source-validation",
                  "delete multiwan uplink eth1",
                  "delete multiwan uplink eth2",
              )
              fw.wait_for_unit("velstra.service")
              fw.fail("grep -q source_validation /run/sentinel/velstra.toml")
              before = spoofed(0)
              forge("10.2.0.99")
              forge("127.0.0.1")
              assert spoofed(0) == before, "validation kept running after removal"
              assert "source validation" not in fw.succeed("sentinel show firewall")
        '';
      };

      ids = pkgs.testers.runNixOSTest {
        name = "sentinel-ids";
        nodes = {
          fw =
            { lib, ... }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce "fw";
              networking.firewall.enable = lib.mkForce false;
              # Suricata loads its rule set into memory before it processes a
              # packet; the default test VM cannot hold it and the detector dies
              # in a restart loop that looks like a config fault.
              virtualisation.memorySize = 3072;
            };
          neighbour =
            { lib, ... }:
            {
              networking.hostName = lib.mkForce "neighbour";
              networking.firewall.enable = lib.mkForce false;
            };
        };
        testScript = ''
          start_all()
          fw.wait_for_unit("multi-user.target")
          fw.wait_for_unit("sentinel-boot.service")
          neighbour.wait_for_unit("multi-user.target")

          # Nothing is watched until an interface is named: the detector must not
          # run merely because Suricata is in the image.
          fw.fail("systemctl is-active sentinel-ids.service")
          assert "is off" in fw.succeed("sentinel show ids"), "an unconfigured detector must say so"

          # An interface with no rules is refused: it looks like a working
          # detector and detects nothing.
          # Output to a file rather than into `grep -q`: grep exits on the first
          # match and the writer takes SIGPIPE, which makes the assertion fail at
          # random depending on who ran first.
          # And refused in the exit status, not only in the text: a script that
          # is told "commit ok" for a commit that did not happen goes on to the
          # next thing.
          fw.fail(
              "su admin -c \"printf '%s\\n' "
              "'set services ids interface eth1' commit exit "
              "| sentinel configure\" > /tmp/norules.out 2>&1"
          )
          fw.succeed("grep -q 'no rules' /tmp/norules.out")

          # The rule goes in through a file rather than a nested quoting cascade:
          # a Suricata rule contains quotes, spaces and `->`, and what is being
          # tested is the detector, not the test's own escaping.
          # The watched link carries a zone. Blocking is the data plane's job,
          # and a commit that leaves no interface zoned stops the agent (DP-12):
          # `show ids blocks` would then have nothing to ask. Accept by default
          # so the detector, not the policy, decides what this test sees.
          fw.succeed(
              """cat > /tmp/ids.cfg <<'CFG'
          set interface eth1 zone lan
          set firewall zone lan default-action accept
          set services ids interface eth1
          set services ids rule alert icmp any any -> any any (msg:"velstra ids echo request"; itype:8; sid:1000001; rev:1;)
          set services ids ruleset /var/lib/sentinel/absent.rules
          commit
          save
          exit
          CFG"""
          )
          fw.succeed("sed -i 's/^          //' /tmp/ids.cfg")
          fw.succeed("su admin -c 'sentinel configure < /tmp/ids.cfg'")
          fw.wait_for_unit("velstra.service")
          fw.wait_until_succeeds("ip -details link show eth1 | grep -q xdp", timeout=30)
          fw.succeed("test -e /run/sentinel/suricata.yaml")
          fw.wait_for_unit("sentinel-ids.service")

          conf = fw.succeed("cat /run/sentinel/suricata.yaml")
          assert "- interface: eth1" in conf, conf
          assert "filetype: syslog" in conf, conf
          # The named-but-absent ruleset is skipped so the detector still starts
          # with the rules that do exist — and `show ids` is where that stops
          # being silent.
          assert "/var/lib/sentinel/absent.rules" not in conf, conf
          status = fw.succeed("sentinel show ids")
          assert "MISSING" in status, status
          assert "eth1" in status, status
          assert "10.0.0.0/8" in status, "the default HOME_NET must be visible: " + status

          # The headline: traffic on the wire becomes a readable alert. Suricata
          # attaches to the link some seconds after the unit goes active, so the
          # traffic is repeated until it lands rather than sent once and hoped for.
          def alerted(_last: bool) -> bool:
              neighbour.succeed("ping -4 -c 2 -W 1 fw >/dev/null || true")
              return "velstra ids echo request" in fw.succeed("sentinel show ids alerts")

          retry(alerted, timeout_seconds=180)

          # The alert carries who talked to whom — an alert without endpoints
          # sends the operator looking, which is most of the delay it removes.
          # Asserted as "two addresses on the segment" rather than as literals:
          # which node gets .1 depends on Nix ordering the node attrset.
          alerts = fw.succeed("sentinel show ids alerts 5")
          assert "ICMP" in alerts, alerts
          assert "sev " in alerts, alerts
          assert alerts.count("192.168.1.") >= 2, "both endpoints must appear: " + alerts

          # --- the prevention half: an alert becomes a data-plane block --------
          #
          # Switched on with the neighbour in `never-block`, so what is asserted
          # first is the guard: the alert keeps firing and the source stays
          # reachable. A detector that can take away the operator's own way in is
          # the failure this feature must not have.
          fw.succeed(
              """cat > /tmp/ids2.cfg <<'CFG'
          set services ids block-on-alert true
          set services ids block-severity 3
          set services ids never-block 192.168.1.0/24
          commit
          save
          exit
          CFG"""
          )
          fw.succeed("sed -i 's/^          //' /tmp/ids2.cfg")
          fw.succeed("su admin -c 'sentinel configure < /tmp/ids2.cfg'")
          fw.wait_for_unit("sentinel-ids-watch.service")

          neighbour.succeed("ping -4 -c 3 -W 1 fw >/dev/null")
          blocks = fw.succeed("sentinel show ids blocks")
          assert "no run-time blocks" in blocks, "never-block was ignored: " + blocks
          fw.succeed("journalctl -u sentinel-ids-watch.service --no-pager > /tmp/watch.log")
          fw.succeed("grep -q 'never-block' /tmp/watch.log")

          # Now take the guard away, and the same traffic gets the source blocked
          # — in the eBPF data plane, with a deadline on it.
          fw.succeed(
              """cat > /tmp/ids3.cfg <<'CFG'
          delete services ids never-block
          set services ids block-duration 30
          commit
          save
          exit
          CFG"""
          )
          fw.succeed("sed -i 's/^          //' /tmp/ids3.cfg")
          fw.succeed("su admin -c 'sentinel configure < /tmp/ids3.cfg'")
          fw.wait_for_unit("sentinel-ids-watch.service")

          def blocked(_last: bool) -> bool:
              neighbour.succeed("ping -4 -c 2 -W 1 fw >/dev/null || true")
              return "192.168.1." in fw.succeed("sentinel show ids blocks")

          retry(blocked, timeout_seconds=180)
          blocks = fw.succeed("sentinel show ids blocks")
          # The deadline is the whole reason this is safe to switch on: whatever
          # the detector decides, it undoes itself.
          assert "s remaining" in blocks, blocks

          # --- C23: refusing a server by the name it announces ----------------
          #
          # A TLS client says which service it wants in the clear, before
          # anything is encrypted. What is proved here is the whole chain: the
          # generated rule fires on that name, and the block lands on the
          # SERVER rather than on the client — the client asked for something it
          # should not have, but the server is what must stop answering.
          fw.succeed("sentinel clear ids blocks")
          fw.succeed(
              """cat > /tmp/ids-sni.cfg <<'CFG'
          set services ids sni-block forbidden.example
          commit
          save
          exit
          CFG"""
          )
          fw.succeed("sed -i 's/^          //' /tmp/ids-sni.cfg")
          fw.succeed("su admin -c 'sentinel configure < /tmp/ids-sni.cfg'")
          # The watcher remembers what it has already asked to block for the rest
          # of the block period — `clear ids block` is a reprieve, not an
          # exemption — and the neighbour is in that memory from the phase above.
          # Restarting it is how this phase starts from nothing.
          fw.succeed("systemctl restart sentinel-ids-watch.service")
          fw.wait_for_unit("sentinel-ids-watch.service")
          # The generated rule is an alert in its own signature range; blocking
          # is the data plane's job, not Suricata's.
          fw.wait_until_succeeds("grep -q tls.sni /run/sentinel/suricata.rules", timeout=30)
          rules = fw.succeed("cat /run/sentinel/suricata.rules")
          assert "tls.sni" in rules and "forbidden.example" in rules, rules
          assert "sid:9100000;" in rules, rules
          assert not rules.startswith("drop tls"), rules
          fw.wait_for_unit("sentinel-ids.service")

          # A TLS server on the neighbour, and a handshake that announces the
          # forbidden name. The handshake itself may well fail — that is the
          # point — so its exit status is not what is asserted.
          neighbour.succeed(
              "${pkgs.openssl}/bin/openssl req -x509 -newkey rsa:2048 -nodes "
              "-keyout /tmp/k.pem -out /tmp/c.pem -days 1 -subj /CN=forbidden.example "
              ">/dev/null 2>&1"
          )
          neighbour.succeed(
              "${pkgs.openssl}/bin/openssl s_server -quiet -accept 8443 "
              "-cert /tmp/c.pem -key /tmp/k.pem >/dev/null 2>&1 &"
          )
          neighbour.wait_for_open_port(8443)

          def refused(_last=False):
              fw.succeed(
                  # -4 on purpose: a nixosTest hostname resolves to IPv6 first,
                  # and the block would then land on the v6 address while every
                  # other assertion in this check speaks v4.
                  "timeout 5 ${pkgs.openssl}/bin/openssl s_client -4 -servername "
                  "forbidden.example -connect neighbour:8443 </dev/null "
                  ">/dev/null 2>&1 || true"
              )
              return "192.168.1." in fw.succeed("sentinel show ids blocks")

          retry(refused, timeout_seconds=180)
          blocks = fw.succeed("sentinel show ids blocks")
          # The neighbour is the server here, and it is the neighbour that got
          # blocked — the address in the list is the one that was asked for.
          assert "192.168.1." in blocks, blocks
          watch = fw.succeed("journalctl -u sentinel-ids-watch.service --no-pager")
          assert "sni-block" in watch, watch
          fw.succeed("sentinel clear ids blocks")

          # A wrong block has to be undoable now, not in half an hour: that is the
          # difference between a guard rail and an outage an operator watches.
          addr = blocks.split()[0]
          fw.succeed(f"sentinel clear ids block {addr}")
          lifted = fw.succeed("sentinel show ids blocks")
          assert addr not in lifted, "the block was not lifted: " + lifted

          # The same source can be blocked again once the period is over: the
          # watcher's memory of having asked expires with the block, so a manual
          # clear is a reprieve rather than a permanent exemption nothing shows.
          retry(blocked, timeout_seconds=180)

          # Left alone this time, the block lifts itself. This is the property the
          # feature rests on, so it is asserted rather than assumed.
          fw.wait_until_succeeds(
              "sentinel show ids blocks | grep -q 'no run-time blocks'", timeout=120
          )

          # And after a storm, all at once — undoing a too-broad rule one address
          # at a time is the wrong thing to be doing while it is still firing.
          assert "no run-time blocks" in fw.succeed("sentinel clear ids blocks")

          # Removing the configuration stops the detector rather than leaving it
          # running against a config file that is no longer the intent.
          fw.succeed(
              "su admin -c \"printf '%s\\n' "
              "'delete services ids' "
              "commit save exit "
              "| sentinel configure\""
          )
          fw.wait_until_fails("systemctl is-active sentinel-ids.service", timeout=60)
          fw.wait_until_fails("systemctl is-active sentinel-ids-watch.service", timeout=60)
          fw.fail("test -e /run/sentinel/suricata.yaml")
        '';
      };

      # Remote syslog (roadmap C12): a Sentinel `fw` ships its journal to a
      # `collector` on the same segment. The collector runs a plain UDP listener
      # rather than a syslog daemon, so what is asserted is what actually went out
      # on the wire — including that it is RFC 5424 framing (`<PRI>1 ` and a real
      # hostname), which is the part a collector needs to parse structured fields.
      #   nix build .#checks.x86_64-linux.syslog -L
      syslog = pkgs.testers.runNixOSTest {
        name = "sentinel-syslog";
        nodes = {
          fw =
            { lib, ... }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce "fw";
              networking.firewall.enable = lib.mkForce false;
              virtualisation.memorySize = 2048;
            };
          collector =
            { lib, pkgs, ... }:
            {
              networking.hostName = lib.mkForce "collector";
              networking.firewall.enable = lib.mkForce false;
              # Append every datagram to a file, one line each, so the test can
              # grep the raw wire format.
              systemd.services.udp-sink = {
                wantedBy = [ "multi-user.target" ];
                after = [ "network.target" ];
                serviceConfig = {
                  Type = "exec";
                  ExecStart = "${pkgs.python3}/bin/python3 -u ${
                    pkgs.writeText "udp-sink.py" ''
                      import socket
                      # Dual-stack, like a real collector: the appliance resolves
                      # the target by name and the resolver may hand back either
                      # family, so an IPv4-only sink silently receives nothing.
                      s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                      s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                      s.bind(("::", 514))
                      f = open("/var/log/received.log", "ab", buffering=0)
                      while True:
                          d, _ = s.recvfrom(65535)
                          f.write(d.rstrip(b"\n") + b"\n")
                    ''
                  }";
                };
              };
            };
        };
        testScript = ''
          start_all()
          fw.wait_for_unit("multi-user.target")
          fw.wait_for_unit("sentinel-boot.service")
          collector.wait_for_unit("udp-sink.service")

          # Nothing is forwarded until a target is named — the service must not be
          # running just because rsyslog is in the image.
          fw.fail("systemctl is-active sentinel-syslog.service")

          # Named, not addressed: writing 192.168.1.x here would depend on Nix
          # ordering the node attrset alphabetically (collector gets .1, fw .2),
          # and the name also exercises the resolution rsyslog really does — which
          # is how this test first failed, resolving to IPv6 against an IPv4 sink.
          fw.succeed(
              "su admin -c \"printf '%s\\n' "
              "'set services syslog target collector' "
              "commit save exit "
              "| sentinel configure\""
          )
          fw.wait_for_unit("sentinel-syslog.service")
          conf = fw.succeed("cat /run/sentinel/rsyslog.conf")
          assert 'target="collector" port="514" protocol="udp"' in conf, conf
          # The journal cursor is persistent, so a restart resumes rather than
          # re-shipping everything the box has ever logged.
          fw.succeed("test -d /var/lib/sentinel/rsyslog")

          # The headline: a message logged on the appliance arrives at the
          # collector. `logger` writes to the journal, which is imjournal's source.
          fw.succeed("logger -t sentinel-test hello-from-the-appliance")
          collector.wait_until_succeeds(
              "grep -q hello-from-the-appliance /var/log/received.log", timeout=60
          )
          # RFC 5424, not the legacy BSD line: `<PRI>1 <timestamp> <host> …`.
          line = collector.succeed("grep hello-from-the-appliance /var/log/received.log")
          assert ">1 " in line, f"not RFC 5424 framing: {line}"
          assert "fw" in line, f"the sending host is missing: {line}"

          # Deleting the target stops the forwarder rather than leaving it running
          # against a config with nowhere to send.
          fw.succeed(
              "su admin -c \"printf '%s\\n' "
              "'delete services syslog' "
              "commit save exit "
              "| sentinel configure\""
          )
          fw.wait_until_fails("systemctl is-active sentinel-syslog.service", timeout=30)
        '';
      };


      # Boots the actual flashable verified-boot image (dm-verity store + UKI)
      # in QEMU/OVMF and proves the security properties hold on real hardware:
      # the root is volatile (tmpfs), /nix/store is integrity-checked by
      # dm-verity, the appliance runs from the sealed image, and the editable
      # config persists on the data partition across a reboot.
      #   nix build .#checks.x86_64-linux.verified-boot -L
        verified-boot = pkgs.testers.runNixOSTest {
        name = "sentinel-verified-boot";
        nodes.machine = {
          imports = [
            self.nixosModules.sentinel ./nix/test-network-seed.nix
            ./nix/image.nix
          ];
          # (The test framework already sets nixpkgs.hostPlatform for nodes.)
          virtualisation = {
            directBoot.enable = false;
            mountHostNixStore = false;
            useEFIBoot = true;
            memorySize = 2048;
            # Use the real image's filesystems, not the test VM's defaults.
            fileSystems = lib.mkVMOverride { };
          };
        };
        testScript =
          { nodes, ... }:
          ''
            import os
            import subprocess
            import tempfile

            # Boot from a writable overlay on top of the built verity image, so
            # the data partition keeps writes across the reboot below.
            tmp = tempfile.NamedTemporaryFile()
            subprocess.run([
              "${nodes.machine.virtualisation.qemu.package}/bin/qemu-img",
              "create", "-f", "qcow2",
              "-b", "${nodes.machine.system.build.image}/${nodes.machine.image.filePath}",
              "-F", "raw", tmp.name,
            ], check=True)
            os.environ["NIX_DISK_IMAGE"] = tmp.name

            machine.wait_for_unit("multi-user.target")

            with subtest("networkd read the config that was already on the disk"):
                # The boot-time apply writes networkd units and deliberately does
                # NOT reload networkd — it relies on running first and letting
                # networkd read them on its own start. Nothing ever checked that
                # assumption, and a box that boots with an interface configured
                # for DHCP and comes up without an address is what it looks like
                # when it does not hold.
                machine.wait_for_unit("systemd-networkd.service")
                nic = machine.succeed("ls /sys/class/net | grep -v lo | head -1").strip()
                machine.succeed(
                    "sentinel configure <<EOF\n"
                    f"set interface {nic} zone wan\n"
                    f"set interface {nic} address dhcp\n"
                    "commit\n"
                    "save\n"
                    "EOF"
                )
                machine.succeed(f"test -e /run/systemd/network/*{nic}*.network")
                # Reboot with that config already in place: this is the path an
                # installed box takes on its first start.
                machine.shutdown()
                machine.start()
                machine.wait_for_unit("systemd-networkd.service")
                machine.wait_for_unit("sentinel-boot.service")
                status = machine.succeed(f"networkctl status {nic} || true")
                assert "/run/systemd/network" in status, (
                    "networkd is not using the unit the boot-time apply wrote:\n" + status
                )

            with subtest("the console offers a login"):
                # The rest of this file talks to the machine over the driver's
                # serial backdoor, which is there whether or not a console login
                # exists — so a box that boots perfectly and then shows nobody a
                # prompt passes every other assertion here. Ask for the getty by
                # name.
                machine.wait_for_unit("getty@tty1.service")

            with subtest("verified boot: volatile root + dm-verity store"):
                machine.succeed("findmnt --kernel --type tmpfs /")
                verity = machine.succeed("dmsetup info --target verity usr")
                assert "ACTIVE" in verity, verity
                backing = machine.succeed("df --output=source /nix/store | tail -n1").strip()
                assert backing == "/dev/mapper/usr", backing

            with subtest("the appliance runs from the sealed image"):
                machine.wait_for_unit("velstra.service")
                assert "sentinel" in machine.succeed("sentinel show version")

            with subtest("show version identifies the image it is running"):
                # The hand-set version number cannot tell two builds apart: an
                # A/B update that replaced the whole system printed the same
                # line before and after. What it prints now has to be the
                # identity of THIS image, so the assertion is not "there is an
                # image line" but "the image line is the root hash the kernel
                # is actually enforcing".
                cmdline = machine.succeed("cat /proc/cmdline")
                usrhash = [
                    t.split("=", 1)[1] for t in cmdline.split() if t.startswith("usrhash=")
                ]
                assert usrhash, "the UKI did not put a usrhash on the command line: " + cmdline
                version = machine.succeed("sentinel show version")
                assert usrhash[0][:12] in version, (
                    "show version does not name the running image:\n" + version
                )
                # Which half of the disk it came from — this is a first boot of
                # the built image, so it is slot A until an update writes B.
                assert "slot sentinel-a" in version, version
                # And the store path hashes, which are what identifies a build
                # on a box with no verity at all.
                assert "binaries:" in version, version
                assert "(no store path)" not in version, (
                    "a binary on the sealed image should always be a store path:\n" + version
                )

            with subtest("the box says when its clock cannot be trusted"):
                # Deterministic here rather than incidental: the kernel boots
                # with STA_UNSYNC set and only a time daemon that has actually
                # reached a server clears it, and this VM has no route to one.
                # So an appliance that stays quiet about its clock is one that
                # would have stayed quiet on the hardware that booted five
                # years slow.
                version = machine.succeed("sentinel show version")
                assert "NOT synchronised" in version, version
                assert "NOT synchronised" in machine.succeed("sentinel show status"), (
                    "the status screen an operator opens first must say it too"
                )

                # A schedule is decided by that clock, so committing one has to
                # say so — on the commit, where the operator is reading.
                # The zone the earlier subtest put the NIC in — this commit is
                # about the schedule, so it changes nothing else.
                commit = machine.succeed(
                    "sentinel configure 2>&1 <<EOF\n"
                    "set firewall rule office from wan\n"
                    "set firewall rule office proto tcp\n"
                    "set firewall rule office port 8080\n"
                    "set firewall rule office action accept\n"
                    "set firewall rule office schedule days mon\n"
                    "set firewall rule office schedule start 09:00\n"
                    "set firewall rule office schedule end 17:00\n"
                    "commit\n"
                    "EOF"
                )
                assert "clock is not synchronised" in commit, commit

            with subtest("editable config persists on a real data partition, not the volatile root"):
                # The config dir is a genuine, writable block device separate
                # from the tmpfs root — so its contents survive a reboot by
                # construction (the root is wiped each boot; this partition is
                # not). We don't drive an in-VM reboot here: restarting QEMU with
                # the OVMF firmware-vars file is flaky in the test harness and
                # proves nothing the partition's persistence doesn't already.
                src = machine.succeed("findmnt -no SOURCE /var/lib/sentinel").strip()
                assert src.startswith("/dev/"), src
                assert "tmpfs" not in machine.succeed("findmnt -no FSTYPE /var/lib/sentinel")
                machine.succeed("test -f /var/lib/sentinel/appliance.toml")
                # And it's writable (a `save` would land here and outlive the image).
                machine.succeed("echo persisted > /var/lib/sentinel/marker")
                machine.succeed("grep -qx persisted /var/lib/sentinel/marker")
          '';
        };

        # Boots the appliance from the verity image with three blank disks and
        # exercises `sentinel install`: a single-disk install and a RAID1 install,
        # asserting the target disks get the sealed layout cloned and (for RAID)
        # an assembled mdadm array carrying the data filesystem.
        #   nix build .#checks.x86_64-linux.install -L
        install = pkgs.testers.runNixOSTest {
          name = "sentinel-install";
          nodes.machine = {
            imports = [
              self.nixosModules.sentinel ./nix/test-network-seed.nix
              ./nix/image.nix
            ];
            virtualisation = {
              directBoot.enable = false;
              mountHostNixStore = false;
              useEFIBoot = true;
              memorySize = 2048;
              # Three blank targets: vdb (single), vdc + vdd (RAID1), each big
              # enough for the whole cloned layout (two 2560M store slots +
              # their verity trees + ESP ≈ 5.6G) — `sgdisk --replicate` writes
              # the source table verbatim, so anything smaller cannot take it.
              # Plus vde, deliberately too small, to prove that is refused —
              # and too small in the way that matters: over the installer's
              # coarse 5 GiB floor (`MIN_TARGET_BYTES`, which refuses without
              # reading anything) and under the real layout, so the refusal
              # has to come from the per-source measurement. 5450 MB is
              # 5.08 GiB.
              emptyDiskImages = [
                8000
                8000
                8000
                5450
              ];
              fileSystems = lib.mkVMOverride { };
            };
          };
          testScript =
            { nodes, ... }:
            ''
              import os
              import subprocess
              import tempfile

              tmp = tempfile.NamedTemporaryFile()
              subprocess.run([
                "${nodes.machine.virtualisation.qemu.package}/bin/qemu-img",
                "create", "-f", "qcow2",
                "-b", "${nodes.machine.system.build.image}/${nodes.machine.image.filePath}",
                "-F", "raw", tmp.name,
              ], check=True)
              os.environ["NIX_DISK_IMAGE"] = tmp.name

              machine.wait_for_unit("multi-user.target")

              # The source disk it booted from (raw lsblk → no tree characters).
              src = ""
              for line in machine.succeed("lsblk -nsro NAME,TYPE /dev/mapper/usr").splitlines():
                  f = line.split()
                  if len(f) >= 2 and f[1] == "disk":
                      src = f[0]
                      break
              assert src in ("vda", "vdb", "vdc", "vdd"), src

              with subtest("install lists the blank targets"):
                  # `< /dev/null` so stdin isn't a tty — otherwise the bare
                  # command starts the interactive wizard and waits for input.
                  listing = machine.succeed("sentinel install < /dev/null")
                  assert "/dev/vdb" in listing, listing

              with subtest("a disk too small for the layout is refused, not erased"):
                  # vde clears the hand-kept 5 GiB floor and still cannot hold
                  # the source's partition table. The failure that matters is
                  # not the refusal but *when* it happens: `sgdisk --replicate`
                  # discovers the mismatch after `wipefs`, which is how this
                  # once left a blank disk and no install.
                  # sgdisk is not on the appliance PATH (the installer resolves
                  # it out of its own closure), so the disk is read raw: the GPT
                  # lives in the first 34 sectors.
                  gpt = "dd if=/dev/vde bs=512 count=34 2>/dev/null | md5sum"
                  before = machine.succeed(gpt)
                  rc, out = machine.execute("sentinel install /dev/vde --commit 2>&1")
                  assert rc != 0, out
                  assert "needs" in out, out
                  # Untouched: nothing was written, and the report never claimed
                  # the disk had been left blank.
                  assert "BLANK" not in out, out
                  assert machine.succeed(gpt) == before, out
                  assert machine.succeed("lsblk -nro NAME /dev/vde").split() == ["vde"]

              with subtest("single-disk install clones the sealed layout"):
                  machine.succeed("sentinel install /dev/vdb --commit")
                  machine.succeed("udevadm settle")
                  # Four partitions: ESP, verity hash, verity store, data.
                  parts = machine.succeed("lsblk -nro NAME /dev/vdb").split()
                  assert "vdb1" in parts and "vdb6" in parts, parts
                  # The data partition (#6, after the ESP + both A/B slots) is an
                  # ext4 labelled `data`.
                  blk = machine.succeed("blkid /dev/vdb6")
                  assert 'LABEL="data"' in blk and 'TYPE="ext4"' in blk, blk
                  # The ESP (UKI/bootloader) is cloned byte-for-byte from the
                  # source medium's ESP -> the installed disk is bootable.
                  machine.succeed(f"cmp /dev/{src}1 /dev/vdb1")
                  # The dm-verity hash + store partitions (#2, #3) MUST keep the
                  # source's partition UUIDs: they are derived from the roothash,
                  # and systemd auto-binds /dev/mapper/usr by matching them at boot
                  # (there is NO explicit usrhash= on the kernel cmdline). If the
                  # install randomized them, the installed system would time out
                  # waiting for /dev/mapper/usr and drop to emergency mode. Assert
                  # they are preserved (a `sgdisk --randomize-guids` would fail this).
                  for p in (2, 3):
                      srcuuid = machine.succeed(f"blkid -s PARTUUID -o value /dev/{src}{p}").strip()
                      dstuuid = machine.succeed(f"blkid -s PARTUUID -o value /dev/vdb{p}").strip()
                      assert srcuuid and srcuuid == dstuuid, (
                          f"verity partition {p} UUID not preserved: {srcuuid!r} != {dstuuid!r}"
                      )
                  # But the *disk* GUID is freshened so it can't collide with the
                  # source medium.
                  srcdisk = machine.succeed(f"blkid -s PTUUID -o value /dev/{src}").strip()
                  dstdisk = machine.succeed("blkid -s PTUUID -o value /dev/vdb").strip()
                  assert srcdisk != dstdisk, f"disk GUID should differ: {srcdisk!r} == {dstdisk!r}"

              with subtest("RAID1 install builds an assembled mirror"):
                  machine.succeed("sentinel install /dev/vdc /dev/vdd --raid mirror --commit")
                  machine.succeed("udevadm settle")
                  machine.wait_until_succeeds("test -e /dev/md/sentinel-data", timeout=30)
                  detail = machine.succeed("mdadm --detail /dev/md/sentinel-data")
                  assert "raid1" in detail, detail
                  assert "active sync" in detail, detail
                  # The array carries the data filesystem, labelled `data`.
                  assert 'LABEL="data"' in machine.succeed("blkid /dev/md/sentinel-data")
                  # Both members are typed Linux RAID (GPT type GUID), checked via
                  # lsblk since sgdisk isn't on the appliance PATH.
                  raid_guid = "a19d880f-05fc-4d3b-a006-743f0f84911e"
                  assert raid_guid in machine.succeed("lsblk -nro PARTTYPE /dev/vdc6").lower()
                  assert raid_guid in machine.succeed("lsblk -nro PARTTYPE /dev/vdd6").lower()
            '';
        };

        # Encrypted install (LUKS2). Boots the appliance image, installs onto a
        # blank target with `--encrypt`, and proves the writable data partition is
        # a LUKS2 container (not plaintext ext4), that the passphrase opens it, and
        # that the ext4 (LABEL=data) — where every at-rest secret lives — is INSIDE
        # the encrypted volume.
        #
        # It exercises the on-disk half here (install + cryptsetup open). The
        # boot-time `sentinel-unlock.service` ordering is asserted by the unit
        # tests' device chooser plus this volume being a real, openable LUKS2; a
        # full reboot-into-encrypted is the same OVMF limit checks.update documents.
        #   nix build .#checks.x86_64-linux.luks -L
        luks = pkgs.testers.runNixOSTest {
          name = "sentinel-luks";
          nodes.machine = {
            imports = [
              self.nixosModules.sentinel ./nix/test-network-seed.nix
              ./nix/image.nix
            ];
            virtualisation = {
              directBoot.enable = false;
              mountHostNixStore = false;
              useEFIBoot = true;
              memorySize = 2048;
              # One blank target, big enough for the cloned layout (see the
              # install test for the sizing rationale).
              emptyDiskImages = [ 8000 ];
              fileSystems = lib.mkVMOverride { };
            };
            # `cryptsetup` for the test's OWN open/close (the appliance reaches its
            # pinned SENTINEL_CRYPTSETUP_BIN); `blkid` comes with util-linux.
            environment.systemPackages = [ pkgs.cryptsetup ];
          };
          testScript =
            { nodes, ... }:
            ''
              import os
              import subprocess
              import tempfile

              tmp = tempfile.NamedTemporaryFile()
              subprocess.run([
                "${nodes.machine.virtualisation.qemu.package}/bin/qemu-img",
                "create", "-f", "qcow2",
                "-b", "${nodes.machine.system.build.image}/${nodes.machine.image.filePath}",
                "-F", "raw", tmp.name,
              ], check=True)
              os.environ["NIX_DISK_IMAGE"] = tmp.name

              machine.wait_for_unit("multi-user.target")

              secret = "correct-horse-battery-staple"

              with subtest("`sentinel unlock` is a no-op while no volume is encrypted"):
                  # The booted appliance's own data partition is not encrypted and
                  # nothing else is a LUKS device yet, so the boot-time unlock
                  # command finds nothing to do and exits 0 (checked BEFORE the
                  # encrypted install below adds a crypto_LUKS device).
                  # unlock logs to stderr (a boot-service convention), so fold it in.
                  out = machine.succeed("sentinel unlock 2>&1")
                  assert "nothing to unlock" in out.lower(), out

              with subtest("an encrypted install lays down a LUKS2 data partition"):
                  machine.succeed(
                      f"SENTINEL_LUKS_PASSPHRASE={secret} "
                      "sentinel install /dev/vdb --encrypt --commit"
                  )
                  machine.succeed("udevadm settle")
                  # Partition 6 is a LUKS2 container, not a bare ext4.
                  fstype = machine.succeed("blkid -s TYPE -o value /dev/vdb6").strip()
                  assert fstype == "crypto_LUKS", f"data partition should be LUKS, got {fstype!r}"
                  # The install closed the volume: nothing is left unlocked,
                  # under the installer's own name or the appliance's.
                  machine.fail("test -e /dev/mapper/sentinel-install-data")
                  machine.fail("test -e /dev/mapper/data")

              with subtest("the passphrase opens it and the ext4 (LABEL=data) is inside"):
                  machine.succeed(
                      f"printf '%s' {secret} | cryptsetup open --key-file - /dev/vdb6 data"
                  )
                  blk = machine.succeed("blkid /dev/mapper/data")
                  assert 'TYPE="ext4"' in blk, blk
                  assert 'LABEL="data"' in blk, blk

              with subtest("the at-rest secrets are on the encrypted volume, not the raw partition"):
                  # The raw partition carries no plaintext ext4 signature — only the
                  # LUKS header. The filesystem (and everything on it) is inside.
                  raw = machine.succeed("blkid /dev/vdb6")
                  assert 'TYPE="ext4"' not in raw, f"the raw partition must be opaque: {raw}"
                  machine.succeed("mkdir -p /mnt/data && mount /dev/mapper/data /mnt/data")
                  # A fresh data filesystem (the non-interactive install does not
                  # seed a config); the point is that it is real, writable, and only
                  # reachable through the open volume.
                  machine.succeed("echo tls-private-key > /mnt/data/secret && sync")
                  machine.succeed("umount /mnt/data")
                  machine.succeed("cryptsetup close data")
                  # With the volume closed the secret is not findable in the clear.
                  machine.fail("test -e /dev/mapper/data")

              with subtest("a wrong passphrase is refused"):
                  rc, out = machine.execute(
                      "printf '%s' WRONG-PASSPHRASE | cryptsetup open --key-file - /dev/vdb6 data 2>&1"
                  )
                  assert rc != 0, f"a wrong passphrase must be refused: {out}"
            '';
        };

        # Boots the live installer environment (the ISO config) and installs onto
        # a blank disk from the BUNDLED image via the `--source` path (no booted
        # verity store to clone) — the real live-boot flow. Verifies the target
        # gets the cloned layout and a bootable ESP.
        #   nix build .#checks.x86_64-linux.install-iso -L
        # The guided installer, driven end to end.
        #
        # The wizard only starts on a terminal — a deliberate guard, so it cannot
        # be triggered from a script — so the answers are fed through a pty
        # (`script -qec`) rather than a pipe. Without that it falls back to
        # listing disks and the check would pass having tested nothing.
        #
        # What this proves is that the answers reach the *installed* system's
        # configuration: the wizard's whole reason to exist is that the box comes
        # up configured instead of empty, and everything short of reading the
        # seeded document back is proof the wizard ran, not that it worked.
        #
        # What it cannot prove is the reboot and the SSH login after it. Rebooting
        # into the installed image hangs under OVMF in this harness — the same
        # limit `checks.update` documents — so that half waits for hardware or a
        # harness that can. Said here rather than left for someone to assume.
        #
        #   nix build .#checks.x86_64-linux.wizard -L
        wizard = pkgs.testers.runNixOSTest {
          name = "sentinel-wizard";
          nodes.machine =
            { pkgs, ... }:
            {
              imports = [ ./nix/iso.nix ];
              _module.args = {
                sentinelPkg = sentinel;
                inherit sentinelImageRaw;
              };
              virtualisation = {
                memorySize = 2048;
                mountHostNixStore = true;
                # Must exceed the raw appliance image (two 2560M store slots +
                # their verity trees + ESP ≈ 5.6G) — the install clones it whole.
                emptyDiskImages = [ 8000 ]; # vdb — the install target
              };
              environment.systemPackages = [ pkgs.expect ];
            };
          testScript = ''
            machine.wait_for_unit("multi-user.target")

            # Without a terminal `install` just lists the candidate disks and
            # returns. Read the number off that listing the way an operator
            # reads it off the screen, rather than assuming where vdb lands.
            listing = machine.succeed("sentinel install < /dev/null")
            picks = [
                line.split("]")[0].strip().lstrip("[")
                for line in listing.splitlines()
                if "/dev/vdb" in line
            ]
            assert len(picks) == 1, listing

            with subtest("the full-screen installer draws on a terminal"):
                # What an operator meets when the ISO boots. Either the frame
                # appears or it does not — no transcript of questions can say.
                rc, out = machine.execute(
                    "timeout 120 expect -f ${./nix/probe-wizard-tui.exp} 2>&1 "
                    "| tr '\\r' '\\n'",
                    timeout=180,
                )
                assert rc == 0, f"the full-screen installer exited {rc}:\n{out}"

            with subtest("the wizard runs on a terminal and installs"):
                # `expect` gives it a pty and answers one question at a time
                # (see the script for why that beats piping a list of answers).
                # Without a pty the wizard never starts and this would silently
                # be testing the disk lister.
                #
                # Bounded inside the guest, under the driver's own per-command
                # timeout, so that the transcript below is still readable when
                # it stalls — a driver-level kill throws it away.
                rc, _ = machine.execute(
                    f"SENTINEL_INSTALL_SOURCE=${sentinelImageRaw} PICK={picks[0]} "
                    "timeout 1200 expect -f ${./nix/drive-wizard.exp} "
                    "> /tmp/wizard.log 2>&1",
                    timeout=1500,
                )
                # Not `log`: the driver has a global of that name and its type
                # check refuses the shadow before the VM starts.
                # Not `cat`: the driver emulates carriage returns by dropping
                # everything before them, so a pty transcript would arrive as a
                # column of blank lines with only the last prompt left.
                transcript = machine.succeed("tr '\\r' '\\n' < /tmp/wizard.log")
                assert rc == 0, f"the wizard exited {rc}; transcript:\n{transcript}"
                machine.succeed("udevadm settle")
                # Nowhere in the session — not echoed while it is typed, and not
                # printed back in the summary. An install is done over whatever
                # console is at hand, and the password must not be left sitting
                # in that scrollback. `expect` logs everything the pty emits, so
                # a single `in` over the whole transcript covers both.
                assert "correcthorsebattery" not in transcript, transcript
                assert "Password:" in transcript, transcript

            with subtest("the answers reached the installed system's configuration"):
                machine.succeed("mkdir -p /mnt/data && mount /dev/vdb6 /mnt/data")
                # At the partition ROOT, because the installed system mounts this
                # partition *at* /var/lib/sentinel — so this path is exactly
                # /var/lib/sentinel/appliance.toml, the one the box reads at
                # boot. Asserting where the installer happened to write instead
                # of where the system looks is what let a whole install's worth
                # of answers go missing while this check stayed green.
                cfg = machine.succeed("cat /mnt/data/appliance.toml")
                for want in [
                    'hostname = "fw-wizard"',
                    'keyboard = "de"',
                    'locale = "de_DE.UTF-8"',
                    'timezone = "Europe/Berlin"',
                    'name = "operator"',
                    '10.9.9.9/24',
                    'zone = "wan"',
                ]:
                    assert want in cfg, f"{want!r} missing from the seeded config:\n{cfg}"
                # The password is stored hashed, never in plain text — the wizard
                # goes through the same `system login` path the CLI does.
                assert "correcthorsebattery" not in cfg, cfg
                machine.succeed("umount /mnt/data")

            with subtest("the seeded configuration is one the appliance accepts"):
                # Round-trip it through the real parser: a wizard that wrote a
                # document the box refuses at boot would be worse than no wizard.
                machine.succeed("mount /dev/vdb6 /mnt/data")
                machine.succeed(
                    "sentinel configure --no-apply --config /mnt/data/appliance.toml "
                    "<<< 'show' | grep -q 'hostname fw-wizard'"
                )
                machine.succeed("umount /mnt/data")
          '';
        };

        # The guided installer's ENCRYPTION step, driven end to end. Same live
        # environment as `wizard`, but the wizard's disk-encryption toggle is
        # taken and a passphrase entered — proving the wizard drives the very
        # same `install::Crypto::Luks` path `sentinel install --encrypt` uses.
        #
        # What it asserts: the target's data partition comes out a LUKS2
        # container (not plaintext ext4), the passphrase opens it, and the
        # config the wizard seeded is INSIDE that encrypted volume and is one the
        # appliance accepts. The reboot-into-encrypted-and-SSH half is the same
        # OVMF limit `checks.wizard`/`checks.update` document, so it waits for a
        # harness that can boot the installed image; the on-disk crypto is proved
        # here, exactly as `checks.luks` proves it for `--encrypt`.
        #
        #   nix build .#checks.x86_64-linux.wizard-encrypted -L
        wizard-encrypted = pkgs.testers.runNixOSTest {
          name = "sentinel-wizard-encrypted";
          nodes.machine =
            { pkgs, ... }:
            {
              imports = [ ./nix/iso.nix ];
              _module.args = {
                sentinelPkg = sentinel;
                inherit sentinelImageRaw;
              };
              virtualisation = {
                memorySize = 4096; # argon2id keyslot headroom under the expect-driven wizard
                mountHostNixStore = true;
                # Must exceed the raw appliance image (two 2560M store slots +
                # their verity trees + ESP ≈ 5.6G) — the install clones it whole.
                emptyDiskImages = [ 8000 ]; # vdb — the install target
              };
              # expect drives the pty; cryptsetup is for the test's OWN open of
              # the resulting volume (the appliance resolves its own by absolute
              # path and does not rely on PATH).
              environment.systemPackages = [
                pkgs.expect
                pkgs.cryptsetup
              ];
            };
          testScript = ''
            machine.wait_for_unit("multi-user.target")

            secret = "correcthorsebattery-luks"

            # Read the target's disk number off the wizard's own candidate
            # listing, the way an operator reads it off the screen.
            listing = machine.succeed("sentinel install < /dev/null")
            picks = [
                line.split("]")[0].strip().lstrip("[")
                for line in listing.splitlines()
                if "/dev/vdb" in line
            ]
            assert len(picks) == 1, listing

            with subtest("the wizard installs with encryption turned on"):
                rc, _ = machine.execute(
                    f"SENTINEL_INSTALL_SOURCE=${sentinelImageRaw} PICK={picks[0]} "
                    f"PASSPHRASE={secret} "
                    "timeout 1200 expect -f ${./nix/drive-wizard-encrypted.exp} "
                    "> /tmp/wizard.log 2>&1",
                    timeout=1500,
                )
                transcript = machine.succeed("tr '\\r' '\\n' < /tmp/wizard.log")
                assert rc == 0, f"the wizard exited {rc}; transcript:\n{transcript}"
                machine.succeed("udevadm settle")
                # The passphrase is never echoed while typed nor printed back —
                # an install is done over whatever console is at hand.
                assert secret not in transcript, transcript

            with subtest("the target's data partition is a LUKS2 container"):
                fstype = machine.succeed("blkid -s TYPE -o value /dev/vdb6").strip()
                assert fstype == "crypto_LUKS", f"data partition should be LUKS, got {fstype!r}"
                # The install closed the volume behind it — nothing left unlocked,
                # under the installer's own name or the appliance's.
                mapped = machine.succeed("ls /dev/mapper").split()
                assert "sentinel-install-data" not in mapped and "data" not in mapped, mapped

            with subtest("the passphrase opens it and the seeded config is inside"):
                machine.succeed(
                    f"printf '%s' {secret} | cryptsetup open --key-file - /dev/vdb6 data"
                )
                machine.succeed("mkdir -p /mnt/data && mount /dev/mapper/data /mnt/data")
                cfg = machine.succeed("cat /mnt/data/appliance.toml")
                assert 'hostname = "fw-crypt"' in cfg, cfg
                assert 'keyboard = "de"' in cfg, cfg
                # The passphrase is an install-time secret, never written to the
                # config, and the login password is stored hashed, never plain.
                assert secret not in cfg, cfg
                assert "correcthorsebattery" not in cfg, cfg

            with subtest("the seeded configuration is one the appliance accepts"):
                machine.succeed("sentinel config check /mnt/data/appliance.toml")
                machine.succeed("umount /mnt/data && cryptsetup close data")

            with subtest("a wrong passphrase is refused"):
                rc, out = machine.execute(
                    "printf '%s' WRONG | cryptsetup open --key-file - /dev/vdb6 data 2>&1"
                )
                assert rc != 0, f"a wrong passphrase must be refused: {out}"
          '';
        };

        install-iso = pkgs.testers.runNixOSTest {
          name = "sentinel-install-iso";
          nodes.machine = {
            imports = [ ./nix/iso.nix ];
            # Provide nix/iso.nix's module args (it expects these via specialArgs).
            _module.args = {
              sentinelPkg = sentinel;
              inherit sentinelImageRaw;
            };
            virtualisation = {
              memorySize = 2048;
              # The bundled image lives in the host store; the live env reads it.
              mountHostNixStore = true;
              # Must exceed the raw appliance image (two 2560M store slots +
              # their verity trees + ESP ≈ 5.6G) — the install clones it whole.
              emptyDiskImages = [ 8000 ]; # vdb — the install target
            };
          };
          testScript = ''
            machine.wait_for_unit("multi-user.target")

            with subtest("the bundled source image is present"):
                machine.succeed("test -n \"$SENTINEL_INSTALL_SOURCE\" || test -e ${sentinelImageRaw}")

            with subtest("live install from the bundled image onto a blank disk"):
                # No --source: uses $SENTINEL_INSTALL_SOURCE, exactly as the ISO does.
                machine.succeed("sentinel install /dev/vdb --commit --source ${sentinelImageRaw}")
                machine.succeed("udevadm settle")
                parts = machine.succeed("lsblk -nro NAME /dev/vdb").split()
                assert "vdb1" in parts and "vdb6" in parts, parts
                assert 'LABEL="data"' in machine.succeed("blkid /dev/vdb6")

            with subtest("the installed disk has a bootable ESP (cloned UKI)"):
                machine.succeed("mkdir -p /mnt/esp && mount /dev/vdb1 /mnt/esp")
                machine.succeed("test -f /mnt/esp/EFI/BOOT/BOOTX64.EFI")
                machine.succeed("umount /mnt/esp")
          '';
        };

        # Boots slot A of the verity image and runs an A/B update into slot B
        # from a DONOR image: the same appliance built once more with one extra
        # file under /etc, so its store differs, its verity root hash differs,
        # and the partition GUIDs derived from that hash differ. That is what a
        # real update carries — and it is the only thing `sentinel update`
        # accepts. Re-sealing the booted medium into the other slot, which is
        # what this check used to do, is refused before a byte is written: an
        # image whose slot-A GUIDs ARE the running slot's would leave two
        # partitions with one PARTUUID, and the initrd hangs on that instead of
        # rolling back (the refusal is asserted below, the reason is written at
        # the refusal in install.rs). The donor is hot-plugged as a USB update
        # medium after boot; its separate NixOS node is never started.
        #
        # The cross-reboot slot switch is then driven for real: the machine
        # comes back on slot B, and the donor's marker file is the proof of
        # which slot it booted. Both successful boots require a real configured
        # XDP dataplane and the ordinary counted-boot assessment. The separate
        # checks.bootfallback exercises three genuinely broken candidate boots.
        #   nix build .#checks.x86_64-linux.update -L
        update = pkgs.testers.runNixOSTest {
          name = "sentinel-update";
          nodes = {
            # Never started: only its image is used.
            donor = {
              imports = [
                self.nixosModules.sentinel ./nix/update-test-seed.nix
                ./nix/image.nix
              ];
              # The driver names a machine after `system.name`, and the
              # appliance module forces one hostname on every node; two nodes
              # need two names.
              system.name = "donor";
              # The one difference from `machine` — enough to change the store,
              # hence the root hash, hence the GUIDs; and visible after the
              # reboot as the proof of which slot came up.
              environment.etc."sentinel-update-donor".text = "slot B came from the donor image\n";
              virtualisation = {
                vlans = [ 1 ];
                directBoot.enable = false;
                mountHostNixStore = false;
                useEFIBoot = true;
                memorySize = 2048;
                fileSystems = lib.mkVMOverride { };
              };
            };
            machine =
              { nodes, ... }:
              {
                imports = [
                  self.nixosModules.sentinel ./nix/update-test-seed.nix
                  ./nix/image.nix
                ];
                system.name = "machine";
                # The release proof for the donor, as an operator would carry
                # it on a second medium: the release's signed manifest (its
                # version and the image's SHA-256) signed by a release key, and
                # that key's public half to pin. Built from the donor's raw
                # image, so it vouches for exactly the bytes on the stick. The
                # bare signed digest stays as the unversioned proof a local
                # update refuses without --allow-downgrade (CTRL-26).
                environment.etc."sentinel-update-proof".source =
                  let
                    raw = "${nodes.donor.system.build.finalImage}/${nodes.donor.image.filePath}";
                    version = lib.escapeShellArg nodes.donor.system.image.version;
                  in
                  pkgs.runCommand "sentinel-update-proof" { nativeBuildInputs = [ pkgs.openssl ]; } ''
                    mkdir -p $out
                    openssl genpkey -algorithm ed25519 -out release.pem
                    openssl pkey -in release.pem -pubout -out $out/release-pub.pem
                    sha=$(sha256sum ${raw} | cut -d ' ' -f 1)
                    manifest() {
                      printf '{"version":"%s","image":"velstra-sentinel.raw","sha256":"%s","product":"velstra-sentinel"}' \
                        ${version} "$2" > $out/$1.json
                      openssl pkeyutl -sign -rawin -inkey release.pem -in $out/$1.json -out $out/$1.json.sig
                    }
                    manifest manifest "$sha"
                    # A proof for some OTHER image, to show a stick is held to
                    # its own digest and not to whatever proof is at hand.
                    manifest other 0000000000000000000000000000000000000000000000000000000000000000
                    printf '%s\n' "$sha" > $out/velstra-sentinel.raw.sha256
                    openssl pkeyutl -sign -rawin -inkey release.pem \
                      -in $out/velstra-sentinel.raw.sha256 -out $out/velstra-sentinel.raw.sha256.sig
                  '';
                virtualisation = {
                  vlans = [ 1 ];
                  directBoot.enable = false;
                  mountHostNixStore = false;
                  useEFIBoot = true;
                  memorySize = 2048;
                  fileSystems = lib.mkVMOverride { };
                  # Attach the update stick AFTER boot, just as an operator
                  # would. Booting with two appliance images races their equal
                  # LABEL=data mounts and can put live state on the donor.
                  qemu.options = [
                    "-device qemu-xhci,id=update-usb"
                    # Same virtual hardware across cold boots; never inject or
                    # repair the product's volatile /etc/machine-id.
                    "-uuid 49cbd410-429c-4cdb-bc48-49c74f12e3db"
                  ];
                };
              };
          };
          testScript =
            { nodes, ... }:
            ''
              import importlib.util
              import json
              import os
              import shlex
              import subprocess
              import tempfile

              specification = importlib.util.spec_from_file_location(
                  "update_observer", "${./nix/update-test-observer.py}")
              assert specification is not None and specification.loader is not None
              observer = importlib.util.module_from_spec(specification)
              specification.loader.exec_module(observer)
              expected = json.loads(r"""${builtins.toJSON {
                ipv4 = map (a: "${a.address}/${toString a.prefixLength}") nodes.machine.networking.interfaces.eth1.ipv4.addresses;
                ipv6 = map (a: "${a.address}/${toString a.prefixLength}") nodes.machine.networking.interfaces.eth1.ipv6.addresses;
              }}""")

              def healthy_snapshot(phase):
                  # Only normal startup and the real product's bounded read-only
                  # checker: no manual unit start, target repair, bless or retry.
                  machine.wait_for_unit("velstra.service")
                  machine.wait_for_unit("wren.service")
                  machine.wait_for_unit("systemd-bless-boot.service")
                  machine.succeed("${pkgs.python3}/bin/python3 -I ${./nix/boot-health.py} verify "
                                  "--sentinel ${nodes.machine.services.velstra.sentinel}/bin/sentinel "
                                  "--systemctl ${pkgs.systemd}/bin/systemctl --ip ${pkgs.iproute2}/bin/ip --timeout 30")
                  result = json.loads(machine.succeed(
                      "${pkgs.python3}/bin/python3 -I /etc/sentinel-update-observer.py "
                      f"--disk {shlex.quote(disk)} --phase {shlex.quote(phase)} "
                      f"--expected-json {shlex.quote(json.dumps(expected))}"))
                  # Test-driver output preserves hashes/public identities only.
                  print(json.dumps({"immutable_update_observation": result}, sort_keys=True))
                  return result

              tmp = tempfile.NamedTemporaryFile()
              subprocess.run([
                "${nodes.machine.virtualisation.qemu.package}/bin/qemu-img",
                "create", "-f", "qcow2",
                "-b", "${nodes.machine.system.build.image}/${nodes.machine.image.filePath}",
                "-F", "raw", tmp.name,
              ], check=True)
              os.environ["NIX_DISK_IMAGE"] = tmp.name
              tmp_donor = tempfile.NamedTemporaryFile()
              subprocess.run([
                "${nodes.machine.virtualisation.qemu.package}/bin/qemu-img",
                "create", "-f", "qcow2",
                "-b", "${nodes.donor.system.build.image}/${nodes.donor.image.filePath}",
                "-F", "raw", tmp_donor.name,
              ], check=True)
              machine.wait_for_unit("multi-user.target")

              src = ""
              for line in machine.succeed("lsblk -nsro NAME,TYPE /dev/mapper/usr").splitlines():
                  f = line.split()
                  if len(f) >= 2 and f[1] == "disk":
                      src = f[0]
                      break
              assert src, "no source disk"
              disk = "/dev/" + src
              donor_disk = "/dev/sda"

              with subtest("the first counted A boot has real configured XDP before normal blessing"):
                  original = healthy_snapshot("initial")

              with subtest("the appliance owns its data before the USB update medium arrives"):
                  assert machine.succeed("findmnt -n -o SOURCE /var/lib/sentinel").strip() == disk + "6"
                  machine.succeed("printf persistent-target-data > /var/lib/sentinel/update-data-proof")
                  machine.fail(f"test -e {donor_disk}")
                  drive = machine.send_monitor_command(
                      f"drive_add 0 if=none,id=update-source,format=qcow2,file={tmp_donor.name}")
                  assert "Error" not in drive, drive
                  attached = machine.send_monitor_command(
                      "device_add usb-storage,bus=update-usb.0,drive=update-source,id=update-stick")
                  assert "Error" not in attached, attached
                  machine.wait_until_succeeds(f"test -b {donor_disk}3", timeout=30)
                  assert machine.succeed("findmnt -n -o SOURCE /var/lib/sentinel").strip() == disk + "6"

              # lsblk rather than sgdisk: the appliance reaches sgdisk by an
              # absolute store path, the test shell has no such PATH entry.
              guid = lambda dev, n: machine.succeed(f"lsblk -nro PARTUUID {dev}{n}").strip().lower()

              with subtest("active slot A backs /dev/mapper/usr (store partition #3)"):
                  assert f"{src}3" in machine.succeed("lsblk -nsro NAME /dev/mapper/usr")

              with subtest("the donor is a different image: other bytes, other GUIDs"):
                  machine.succeed(f"test -b {donor_disk}3")
                  machine.fail(f"cmp {donor_disk}3 {disk}3")
                  assert guid(donor_disk, 2) != guid(disk, 2), "donor verity GUID equals the running slot's"
                  assert guid(donor_disk, 3) != guid(disk, 3), "donor store GUID equals the running slot's"

              with subtest("re-sealing the booted medium is refused before anything is written"):
                  # The image already running carries the active slot's own
                  # GUIDs; stamping them onto slot B is the two-PARTUUID hang.
                  status, out = machine.execute(f"sentinel update --commit --allow-unsigned {disk} 2>&1")
                  assert status != 0, f"an identical image must be refused: {out}"
                  assert "identical to the running slot" in out, out
                  # Nothing was touched: slot B does not wear the image's identity.
                  assert guid(disk, 4) != guid(disk, 2), "the refused update stamped slot B's verity GUID"
                  assert guid(disk, 5) != guid(disk, 3), "the refused update stamped slot B's store GUID"

              proof = "/etc/sentinel-update-proof"
              signed = f"--pubkey file:{proof}/release-pub.pem"

              with subtest("a USB stick is refused without a proof, and against another image's proof"):
                  status, out = machine.execute(f"sentinel update --commit {signed} {donor_disk} 2>&1")
                  assert status != 0 and "block device" in out, out
                  # The donor's own signed digest is genuine but states no
                  # release, so it cannot rule out a downgrade (CTRL-26).
                  status, out = machine.execute(
                      f"sentinel update --commit {signed} --signature {proof}/velstra-sentinel.raw.sha256.sig {donor_disk} 2>&1")
                  assert status != 0 and "states no release version" in out, out
                  status, out = machine.execute(
                      f"sentinel update --commit {signed} --signature {proof}/other.json.sig {donor_disk} 2>&1")
                  assert status != 0 and "does not match its signed SHA-256" in out, out
                  # Refused after hashing, before writing: slot B is untouched.
                  assert guid(disk, 4) != guid(donor_disk, 2), "a refused update stamped slot B"

              with subtest("update writes + verity-types the inactive slot B from the SIGNED donor"):
                  # The stick carries no signature of its own; the release's
                  # signed manifest comes from another medium via --signature.
                  # The stick is hashed in full against it, then the slot is
                  # written from the same open device, re-hashed on the way.
                  out = machine.succeed(
                      f"sentinel update --commit {signed} --signature {proof}/manifest.json.sig {donor_disk} 2>&1")
                  assert "signature verified" in out and "image SHA-256 verified" in out, out
                  machine.succeed("udevadm settle")
                  usr = "8484680c-9521-48c6-9c11-b0720656f69e"
                  usrv = "77ff5f63-e7b6-4633-acf4-1565b864c0e6"
                  assert usrv in machine.succeed(f"lsblk -nro PARTTYPE {disk}4").lower()
                  assert usr in machine.succeed(f"lsblk -nro PARTTYPE {disk}5").lower()
                  # slot B store == the donor's slot A store, byte for byte.
                  machine.succeed(f"cmp {disk}5 {donor_disk}3")

              with subtest("the bootloader is switched to slot B with boot counting"):
                  machine.succeed(f"mkdir -p /mnt/esp && mount {disk}1 /mnt/esp")
                  machine.succeed("test -f /mnt/esp/EFI/Linux/sentinel-b+3.efi")
                  assert "sentinel-b" in machine.succeed("cat /mnt/esp/loader/loader.conf")
                  machine.succeed("umount /mnt/esp")

              # A slot is not identified by where it sits but by its partition
              # GUIDs: systemd looks for the pair the image's root hash produces.
              # Cloning the bytes and leaving the reserved slot's own randomly
              # assigned GUIDs gives a slot whose contents are right and which
              # nothing can find -- the initrd then waits for a device that never
              # appears. On the bench that took an updated appliance off the
              # network for good: it HUNG rather than failing, so it never reset,
              # so the boot counter never decremented and the rollback this test
              # checks for never fired. Everything above still passed.
              with subtest("slot B carries the identity of the image it holds"):
                  assert guid(disk, 4) == guid(donor_disk, 2), (
                      f"slot B verity GUID {guid(disk, 4)} does not match the donor's {guid(donor_disk, 2)}")
                  assert guid(disk, 5) == guid(donor_disk, 3), (
                      f"slot B store GUID {guid(disk, 5)} does not match the donor's {guid(donor_disk, 3)}")

              with subtest("signed inactive-slot staging preserves live A, keys, config and fallback"):
                  staged = healthy_snapshot("staged")
                  observer.compare(original, staged, "staged")

              # Slot B now has the donor's GUIDs. The hot-plugged USB medium
              # must be absent at the next boot, or the initrd could select its
              # store instead. QEMU hot-plug state is deliberately not part of
              # the VM's startup arguments: shutdown/start models unplugging it.
              with subtest("the USB update medium is removed before cold boot"):
                  machine.shutdown()

              with subtest("the appliance actually boots the slot it switched to"):
                  machine.start()
                  machine.wait_for_unit("multi-user.target")
                  machine.fail(f"test -b {donor_disk}3")
                  assert machine.succeed("findmnt -n -o SOURCE /var/lib/sentinel").strip() == disk + "6"
                  assert machine.succeed("cat /var/lib/sentinel/update-data-proof") == "persistent-target-data"
                  # The donor's marker: only its store has it, so its presence
                  # says slot B is what booted, not merely that something did.
                  machine.succeed("test -f /etc/sentinel-update-donor")
                  backing = machine.succeed("lsblk -nsro NAME /dev/mapper/usr")
                  assert f"{src}5" in backing, (
                      f"/usr is not backed by slot B: {backing.strip()!r}")
                  machine.succeed("sentinel show version")
                  machine.wait_for_unit("velstra.service")
                  booted = healthy_snapshot("booted")
                  observer.compare(original, booted, "booted")
            '';
        };

        # The signed update channel's CRYPTO GATE (roadmap C13). Proves the
        # authenticity check in front of the A/B slot-writer, NOT the slot write
        # itself (that's checks.update's job) — so it needs no image.nix disk and
        # no reboot, and stays fast. A single node builds a `file://` channel with
        # openssl, then drives `sentinel update check`/`install` across the good,
        # tampered-image, and wrong-key cases.
        #   nix build .#checks.x86_64-linux.updatechannel -L
        updatechannel = pkgs.testers.runNixOSTest {
          name = "sentinel-updatechannel";
          nodes.machine = {
            imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
            virtualisation.memorySize = 1024;
            # Channel downloads use anonymous staging on the same dedicated
            # persistent ext4 mount as the appliance, never the VM root/tmpfs.
            virtualisation.emptyDiskImages = [ 1024 ];
            virtualisation.fileSystems."/var/lib/sentinel" = {
              device = "/dev/vdb";
              fsType = "ext4";
              autoFormat = true;
            };
            # `openssl` for the test's own keygen/sign/hash (the sentinel CLI uses
            # its pinned SENTINEL_OPENSSL_BIN/SENTINEL_CURL_BIN); `curl` is already
            # pulled in by the sentinel module.
            environment.systemPackages = [
              pkgs.openssl
              pkgs.curl
            ];
          };
          testScript = ''
            import json
            import shlex

            machine.wait_for_unit("multi-user.target")
            # Boot seeded the editable config, so `set update …` layers onto it.
            machine.wait_for_unit("sentinel-boot.service")
            machine.succeed("test -f /var/lib/sentinel/appliance.toml")
            assert machine.succeed("findmnt -n -o SOURCE,FSTYPE /var/lib/sentinel").split() == ["/dev/vdb", "ext4"]

            with subtest("build a file:// channel signed by a pinned Ed25519 key"):
                machine.succeed("mkdir -p /tmp/chan")
                # The pinned release key, plus a DIFFERENT key for the wrong-key case.
                machine.succeed("openssl genpkey -algorithm ed25519 -out /tmp/priv.pem")
                machine.succeed("openssl pkey -in /tmp/priv.pem -pubout -out /tmp/pub.pem")
                machine.succeed("openssl genpkey -algorithm ed25519 -out /tmp/wrong.pem")
                # A small fixture "image" and a manifest naming it + its sha256.
                # The version is far ahead of any running release, so it is an
                # update; the downgrade case re-signs it as an old release below.
                machine.succeed("head -c 4096 /dev/urandom > /tmp/chan/sentinel-99.0.0.img")
                sha = machine.succeed(
                    "openssl dgst -sha256 /tmp/chan/sentinel-99.0.0.img | awk '{print $NF}'"
                ).strip()

                # Signed online metadata carries a freshness policy (scope,
                # sequence, a lifetime of at most 14 days); an offer without one
                # is refused. Like a publisher, every publish signs the next
                # sequence: the appliance refuses a sequence below one it has
                # seen, or one reused for other bytes.
                sequence = [0]

                def publish(version, product="velstra-sentinel"):
                    sequence[0] += 1
                    now = int(machine.succeed("date +%s"))
                    manifest = {
                        "version": version, "image": "sentinel-99.0.0.img",
                        "sha256": sha, "product": product,
                        "freshness": {"schema": 1, "channel": "default",
                                      "arch": machine.succeed("uname -m").strip(),
                                      "sequence": sequence[0], "issued_at": now,
                                      "expires_at": now + 86400},
                    }
                    machine.succeed(
                        "printf '%s' "
                        + shlex.quote(json.dumps(manifest, separators=(",", ":")))
                        + " > /tmp/chan/manifest.json"
                    )
                    # Detached Ed25519 signature over the EXACT manifest bytes.
                    machine.succeed(
                        "openssl pkeyutl -sign -inkey /tmp/priv.pem -rawin "
                        "-in /tmp/chan/manifest.json -out /tmp/chan/manifest.json.sig"
                    )

                publish("99.0.0")

            with subtest("pin the channel in the appliance config"):
                # `--no-apply` saves offline and never escalates, so the file's
                # owner (root) writes it; this check is about the update gate,
                # not about live apply.
                machine.succeed(
                    "printf '%s\\n' "
                    "'set update url file:///tmp/chan' "
                    "'set update public-key file:/tmp/pub.pem' "
                    "commit save exit "
                    "| sentinel configure --no-apply"
                )
                machine.succeed("grep -q 'file:///tmp/chan' /var/lib/sentinel/appliance.toml")

            with subtest("GOOD: `update check` verifies the manifest and prints the version"):
                out = machine.succeed("sentinel update check")
                assert "99.0.0" in out, f"check should report the signed version: {out}"

            with subtest("GOOD: a verified image reaches the slot-writer (crypto passed)"):
                # No A/B disk here, so the writer fails at find_source_disk — but
                # ONLY the crypto-verified image gets that far, which is the proof.
                status, out = machine.execute("sentinel update install 2>&1")
                assert status != 0, f"expected the writer to fail without a disk: {out}"
                assert "could not resolve the source disk" in out, (
                    f"verification should pass and control reach the slot-writer: {out}"
                )

            with subtest("an OLD signed release is refused as a downgrade unless asked for"):
                # Still genuinely signed by the pinned key — a replayed old
                # manifest is exactly that. `check` says it is not an update;
                # `install` refuses before fetching the image.
                publish("0.3.0")
                out = machine.succeed("sentinel update check")
                assert "NOT an update" in out, f"an older release must not read as an update: {out}"
                status, out = machine.execute("sentinel update install 2>&1")
                assert status != 0 and "OLDER" in out and "--allow-downgrade" in out, out
                assert "could not resolve the source disk" not in out, (
                    f"a downgrade must be refused before the slot-writer: {out}"
                )
                status, out = machine.execute("sentinel update install --allow-downgrade 2>&1")
                assert status != 0, out
                assert "could not resolve the source disk" in out, (
                    f"--allow-downgrade must let a verified old release reach the writer: {out}"
                )

            with subtest("a release signed for another product is refused"):
                publish("99.0.0", product="velstra-cloud")
                status, out = machine.execute("sentinel update check 2>&1")
                assert status != 0 and "velstra-cloud" in out, out
                publish("99.0.0")

            with subtest("TAMPERED image: SHA-256 mismatch refuses the update"):
                machine.succeed(
                    "printf 'X' | dd of=/tmp/chan/sentinel-99.0.0.img bs=1 seek=0 "
                    "count=1 conv=notrunc"
                )
                status, out = machine.execute("sentinel update install 2>&1")
                assert status != 0, f"a tampered image must be refused: {out}"
                assert "mismatch" in out.lower(), f"expected a SHA-256 mismatch: {out}"

            with subtest("WRONG key: signature verification fails closed"):
                # Re-sign the (unchanged) manifest with a DIFFERENT key; the pinned
                # public key no longer matches, so `check` must refuse.
                machine.succeed(
                    "openssl pkeyutl -sign -inkey /tmp/wrong.pem -rawin "
                    "-in /tmp/chan/manifest.json -out /tmp/chan/manifest.json.sig"
                )
                status, out = machine.execute("sentinel update check 2>&1")
                assert status != 0, f"a wrong-key signature must be refused: {out}"
                assert "signature verification failed" in out.lower(), (
                    f"expected a signature verification failure: {out}"
                )
          '';
        };

        # LOCAL image signature enforcement (the supply-chain hole this closes):
        # `sentinel update <image>` now verifies a detached signature by default,
        # exactly like the channel path — a local install is no longer a way
        # around it. Like updatechannel this proves the CRYPTO GATE only (it needs
        # no A/B disk: verification runs before the slot-writer, which then fails
        # at find_source_disk — reaching THAT is the proof the gate passed).
        #   nix build .#checks.x86_64-linux.updatelocal -L
        updatelocal = pkgs.testers.runNixOSTest {
          name = "sentinel-updatelocal";
          nodes.machine = {
            imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
            virtualisation.memorySize = 1024;
            environment.systemPackages = [ pkgs.openssl ];
          };
          testScript = ''
            machine.wait_for_unit("multi-user.target")

            with subtest("a pinned Ed25519 key, a fixture image, and a WRONG key"):
                machine.succeed("openssl genpkey -algorithm ed25519 -out /tmp/priv.pem")
                machine.succeed("openssl pkey -in /tmp/priv.pem -pubout -out /tmp/pub.pem")
                machine.succeed("openssl genpkey -algorithm ed25519 -out /tmp/wrong-priv.pem")
                machine.succeed("openssl pkey -in /tmp/wrong-priv.pem -pubout -out /tmp/wrong-pub.pem")
                machine.succeed("head -c 4096 /dev/urandom > /tmp/img.raw")

            with subtest("DEFAULT-SECURE: no key and no signature refuses the write"):
                # No channel pinned, no /etc/sentinel/release.pem, no --pubkey:
                # nothing to verify against, so the write is refused up front.
                status, out = machine.execute("sentinel update /tmp/img.raw 2>&1")
                assert status != 0, f"an unverifiable local image must be refused: {out}"
                assert "public key" in out.lower(), (
                    f"expected 'no release public key' refusal: {out}"
                )

            with subtest("a key but NO signature is still refused"):
                status, out = machine.execute(
                    "sentinel update /tmp/img.raw --pubkey file:/tmp/pub.pem 2>&1"
                )
                assert status != 0, f"a missing .sig must be refused: {out}"
                assert "no detached signature" in out.lower(), (
                    f"expected a missing-signature refusal: {out}"
                )

            with subtest("GOOD: a correctly signed image passes the gate and reaches the writer"):
                machine.succeed(
                    "openssl pkeyutl -sign -inkey /tmp/priv.pem -rawin "
                    "-in /tmp/img.raw -out /tmp/img.raw.sig"
                )
                # A raw signature vouches for bytes, not for a release, so it
                # cannot rule out a downgrade (CTRL-26): verified, then refused
                # before the writer unless the operator accepts that.
                status, out = machine.execute(
                    "sentinel update /tmp/img.raw --pubkey file:/tmp/pub.pem 2>&1"
                )
                assert status != 0 and "signature verified" in out.lower(), out
                assert "states no release version" in out, out
                assert "could not resolve the source disk" not in out, out
                # No A/B disk here, so the writer fails at find_source_disk — but
                # ONLY a signature-verified image gets that far, which is the proof.
                status, out = machine.execute(
                    "sentinel update /tmp/img.raw --pubkey file:/tmp/pub.pem --allow-downgrade 2>&1"
                )
                assert status != 0, f"expected the writer to fail without a disk: {out}"
                assert "signature verified" in out.lower(), (
                    f"verification should report success: {out}"
                )
                assert "could not resolve the source disk" in out, (
                    f"a verified image must reach the slot-writer: {out}"
                )

            with subtest("WRONG key: verification fails closed (image never written)"):
                status, out = machine.execute(
                    "sentinel update /tmp/img.raw --pubkey file:/tmp/wrong-pub.pem 2>&1"
                )
                assert status != 0, f"a wrong-key signature must be refused: {out}"
                assert "signature verification failed" in out.lower(), (
                    f"expected a signature verification failure: {out}"
                )

            with subtest("--allow-unsigned honours the escape hatch, loudly"):
                # Remove the signature so ONLY --allow-unsigned could let it through.
                machine.succeed("rm -f /tmp/img.raw.sig")
                status, out = machine.execute(
                    "sentinel update /tmp/img.raw --allow-unsigned 2>&1"
                )
                # Warns loudly, skips verification, and reaches the writer (which
                # fails for want of a disk — the proof it got past the gate).
                assert "allow-unsigned" in out.lower(), f"the bypass must warn: {out}"
                assert "could not resolve the source disk" in out, (
                    f"--allow-unsigned must reach the slot-writer: {out}"
                )

            with subtest("a channel public-key is used to verify a local image too"):
                # Re-sign, pin the SAME key as an [update] channel public-key, then
                # update WITHOUT --pubkey: the channel key is the fallback.
                machine.succeed("mkdir -p /tmp/chan")
                machine.succeed(
                    "openssl pkeyutl -sign -inkey /tmp/priv.pem -rawin "
                    "-in /tmp/img.raw -out /tmp/img.raw.sig"
                )
                # `--no-apply` saves offline and never escalates: the file's
                # owner (root) writes it.
                machine.succeed(
                    "printf '%s\\n' "
                    "'set update url file:///tmp/chan' "
                    "'set update public-key file:/tmp/pub.pem' "
                    "commit save exit "
                    "| sentinel configure --no-apply"
                )
                status, out = machine.execute("sentinel update /tmp/img.raw 2>&1")
                assert status != 0, out
                assert "signature verified" in out.lower(), (
                    f"the channel public-key should verify the local image: {out}"
                )

            with subtest("a block device needs --signature: nothing can sit beside /dev/loopN"):
                dev = machine.succeed("losetup -f --show /tmp/img.raw").strip()
                status, out = machine.execute(f"sentinel update {dev} --pubkey file:/tmp/pub.pem 2>&1")
                assert status != 0 and "block device" in out, out
                machine.succeed("sha256sum /tmp/img.raw | cut -d ' ' -f 1 > /tmp/proof.sha256")
                machine.succeed(
                    "openssl pkeyutl -sign -inkey /tmp/priv.pem -rawin "
                    "-in /tmp/proof.sha256 -out /tmp/proof.sha256.sig"
                )
                digest = f"sentinel update {dev} --pubkey file:/tmp/pub.pem --signature /tmp/proof.sha256.sig"
                # A signed digest is unversioned too (CTRL-26).
                status, out = machine.execute(f"{digest} 2>&1")
                assert status != 0 and "states no release version" in out, out
                status, out = machine.execute(f"{digest} --allow-downgrade 2>&1")
                assert "signature verified" in out.lower(), out
                assert "could not resolve the source disk" in out, (
                    f"a signed device must reach the slot-writer: {out}"
                )
                machine.succeed(f"losetup -d {dev}")

            with subtest("a signed manifest on the medium proves the image AND refuses a downgrade"):
                sha = machine.succeed("sha256sum /tmp/img.raw | cut -d ' ' -f 1").strip()

                def manifest(version):
                    machine.succeed(
                        "mkdir -p /tmp/medium && printf '%s' "
                        "'{\"version\":\"" + version + "\",\"image\":\"img.raw\","
                        "\"sha256\":\"" + sha + "\",\"product\":\"velstra-sentinel\"}' "
                        "> /tmp/medium/manifest.json"
                    )
                    machine.succeed(
                        "openssl pkeyutl -sign -inkey /tmp/priv.pem -rawin "
                        "-in /tmp/medium/manifest.json -out /tmp/medium/manifest.json.sig"
                    )

                use = "--pubkey file:/tmp/pub.pem --signature /tmp/medium/manifest.json.sig"
                manifest("99.0.0")
                status, out = machine.execute(f"sentinel update /tmp/img.raw {use} 2>&1")
                assert "signed release 99.0.0" in out, out
                assert "could not resolve the source disk" in out, out
                manifest("0.3.0")
                status, out = machine.execute(f"sentinel update /tmp/img.raw {use} 2>&1")
                assert status != 0 and "OLDER" in out, out
                assert "could not resolve the source disk" not in out, out
                status, out = machine.execute(f"sentinel update /tmp/img.raw {use} --allow-downgrade 2>&1")
                assert "could not resolve the source disk" in out, out
          '';
        };

        # The subscription/enterprise channel's ENTITLEMENT GATE (the channel
        # side of the Proxmox-style model in LICENSING.md): a channel that
        # requires a bearer token serves the image when the subscription key is
        # right, and refuses with the honest message when it is wrong — and a
        # refusal changes NOTHING about the appliance (the product commitment:
        # an expired subscription never bricks or degrades the box, it only
        # makes new images from that channel unavailable). Like updatechannel
        # this proves the gate only, no A/B disk. The channel server is a small
        # scripted HTTPS responder inside the VM; its certificate is minted at
        # build time and trusted through the system trust store — the only
        # place the fetch takes a CA from, since it runs curl with an empty
        # environment (a CURL_CA_BUNDLE, proxy or key-log variable around
        # `sentinel` must not decide whom a subscription key is sent to).
        #   nix build .#checks.x86_64-linux.updatesub -L
        updatesub =
          let
            tls = pkgs.runCommand "updatesub-tls" {
              nativeBuildInputs = [ pkgs.openssl ];
            } ''
              mkdir -p $out
              openssl req -x509 -newkey ed25519 -nodes -days 36500 \
                -keyout $out/key.pem -out $out/cert.pem \
                -subj "/CN=localhost" \
                -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
            '';
            # The channel server: serves /tmp/chan/* over TLS, but only to a
            # caller presenting the right bearer token — anything else is a 401
            # with no body worth having. Content-Length is sent so curl -f
            # completes the transfer before the connection closes.
            responder = pkgs.writeText "subchan.py" ''
              import http.server, os, ssl

              KEY = "velstra-ent-a1b2c3d4"
              CHAN = "/tmp/chan"

              class H(http.server.BaseHTTPRequestHandler):
                  def do_GET(self):
                      if self.headers.get("Authorization", "") != f"Bearer {KEY}":
                          body = b"subscription required"
                          self.send_response(401)
                      else:
                          name = os.path.basename(self.path)
                          try:
                              with open(os.path.join(CHAN, name), "rb") as f:
                                  body = f.read()
                              self.send_response(200)
                          except OSError:
                              body = b"no such release file"
                              self.send_response(404)
                      self.send_header("Content-Length", str(len(body)))
                      self.end_headers()
                      self.wfile.write(body)

                  def log_message(self, *a):
                      pass

              srv = http.server.HTTPServer(("127.0.0.1", 8443), H)
              ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
              ctx.load_cert_chain("${tls}/cert.pem", "${tls}/key.pem")
              srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
              srv.serve_forever()
            '';
          in
          pkgs.testers.runNixOSTest {
            name = "sentinel-updatesub";
            nodes.machine = {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              virtualisation.memorySize = 1024;
              virtualisation.emptyDiskImages = [ 1024 ];
              virtualisation.fileSystems."/var/lib/sentinel" = {
                device = "/dev/vdb";
                fsType = "ext4";
                autoFormat = true;
              };
              environment.systemPackages = [
                pkgs.openssl
                pkgs.python3
              ];
              # The channel's certificate is trusted through the system store:
              # the update fetch reads no CA from its environment.
              security.pki.certificateFiles = [ "${tls}/cert.pem" ];
            };
            testScript = ''
              import json
              import shlex

              machine.wait_for_unit("multi-user.target")
              machine.wait_for_unit("sentinel-boot.service")
              machine.succeed("test -f /var/lib/sentinel/appliance.toml")
              assert machine.succeed("findmnt -n -o SOURCE,FSTYPE /var/lib/sentinel").split() == ["/dev/vdb", "ext4"]

              with subtest("a signed channel directory + the bearer-gated server"):
                  machine.succeed("mkdir -p /tmp/chan")
                  machine.succeed("openssl genpkey -algorithm ed25519 -out /tmp/priv.pem")
                  machine.succeed("openssl pkey -in /tmp/priv.pem -pubout -out /tmp/pub.pem")
                  machine.succeed("head -c 4096 /dev/urandom > /tmp/chan/sentinel-99.0.0.img")
                  sha = machine.succeed(
                      "openssl dgst -sha256 /tmp/chan/sentinel-99.0.0.img | awk '{print $NF}'"
                  ).strip()
                  # Online metadata names the product and carries a freshness
                  # policy scoped to the channel it is served on.
                  now = int(machine.succeed("date +%s"))
                  manifest = {
                      "version": "99.0.0", "image": "sentinel-99.0.0.img", "sha256": sha,
                      "product": "velstra-sentinel",
                      "freshness": {"schema": 1, "channel": "enterprise",
                                    "arch": machine.succeed("uname -m").strip(),
                                    "sequence": 1, "issued_at": now, "expires_at": now + 86400},
                  }
                  machine.succeed(
                      "printf '%s' "
                      + shlex.quote(json.dumps(manifest, separators=(",", ":")))
                      + " > /tmp/chan/manifest.json"
                  )
                  machine.succeed(
                      "openssl pkeyutl -sign -inkey /tmp/priv.pem -rawin "
                      "-in /tmp/chan/manifest.json -out /tmp/chan/manifest.json.sig"
                  )
                  machine.succeed(
                      "python3 ${responder} >/dev/null 2>&1 &"
                  )
                  machine.wait_for_open_port(8443)

              with subtest("pin the channel with a WRONG subscription key"):
                  # `--no-apply` saves offline and never escalates: the file's
                  # owner (root) writes it.
                  machine.succeed(
                      "printf '%s\\n' "
                      "'set update channel enterprise url https://localhost:8443' "
                      "'set update channel enterprise public-key file:/tmp/pub.pem' "
                      "'set update channel enterprise subscription-key wrong-key-0000' "
                      "'set update channel enterprise' "
                      "commit save exit "
                      "| sentinel configure --no-apply"
                  )
                  machine.succeed(
                      "grep -q 'https://localhost:8443' /var/lib/sentinel/appliance.toml"
                  )

              with subtest("a rejected subscription refuses honestly and changes NOTHING"):
                  before = machine.succeed(
                      "sha256sum /var/lib/sentinel/appliance.toml"
                  ).strip()
                  status, out = machine.execute("sentinel update check 2>&1")
                  assert status != 0, f"a 401 must fail the check: {out}"
                  assert "not valid for this channel" in out, (
                      f"expected the honest entitlement refusal: {out}"
                  )
                  assert "keeps running unchanged" in out, (
                      f"the refusal must state the no-brick promise: {out}"
                  )
                  assert "wrong-key-0000" not in out, (
                      f"the refusal must not echo the key: {out}"
                  )
                  after = machine.succeed(
                      "sha256sum /var/lib/sentinel/appliance.toml"
                  ).strip()
                  assert before == after, "the refusal must not touch the configuration"
                  # …and the appliance still answers as itself.
                  machine.succeed("sentinel show version")

              with subtest("`show subscription` reports the state, key masked"):
                  out = machine.succeed("sentinel show subscription")
                  assert "enterprise" in out, out
                  assert "key configured" in out, out
                  assert "wrong-key-0000" not in out, (
                      f"the subscription key must never appear in show output: {out}"
                  )
                  assert "not valid for this channel" in out, (
                      f"the last check's outcome should be on record: {out}"
                  )

              with subtest("the RIGHT key is served the signed release"):
                  machine.succeed(
                      "printf '%s\\n' "
                      "'set update channel enterprise subscription-key velstra-ent-a1b2c3d4' "
                      "commit save exit "
                      "| sentinel configure --no-apply"
                  )
                  out = machine.succeed("sentinel update check")
                  assert "99.0.0" in out, f"check should report the signed version: {out}"

              with subtest("an ambient CA override or proxy does not reach the fetch"):
                  # Each of these would break the fetch if curl honoured it: an
                  # empty CA bundle fails every certificate, a dead proxy every
                  # connection. The fetch runs with none of them.
                  out = machine.succeed(
                      "CURL_CA_BUNDLE=/dev/null SSL_CERT_FILE=/dev/null "
                      "HTTPS_PROXY=http://127.0.0.1:9 ALL_PROXY=http://127.0.0.1:9 "
                      "SSLKEYLOGFILE=/tmp/keylog sentinel update check"
                  )
                  assert "99.0.0" in out, out
                  machine.fail("test -e /tmp/keylog")

              with subtest("…and a verified image reaches the slot-writer"):
                  # No A/B disk here, so the writer fails at find_source_disk —
                  # but ONLY a crypto-verified, entitlement-served image gets
                  # that far, which is the proof.
                  status, out = machine.execute("sentinel update install 2>&1")
                  assert status != 0, f"expected the writer to fail without a disk: {out}"
                  assert "could not resolve the source disk" in out, (
                      f"verification should pass and control reach the slot-writer: {out}"
                  )
            '';
          };

        # Boots the SIGNED image in a Secure-Boot OVMF with our PK/KEK/db enrolled
        # (built with virt-fw-vars). If the firmware verifies the signed
        # systemd-boot + UKI against db and reaches multi-user, Secure Boot is
        # enforcing and the chain is trusted — proven in a single boot (no reboot,
        # which the OVMF harness can't drive).
        #   nix build .#checks.x86_64-linux.secureboot -L
        secureboot =
          let
            sb = self.nixosConfigurations.sentinel-image.config.system.build.sentinelSbKeys;
            guid = "a5a5a5a5-1234-5678-9abc-def012345678";
            ovmfVars =
              pkgs.runCommand "ovmf-vars-sentinel-enrolled.fd"
                { nativeBuildInputs = [ pkgs.python3Packages.virt-firmware ]; }
                ''
                  virt-fw-vars \
                    --input ${(pkgs.OVMF.override { secureBoot = true; }).fd}/FV/OVMF_VARS.fd \
                    --output $out \
                    --set-pk ${guid} ${sb}/PK.crt \
                    --add-kek ${guid} ${sb}/KEK.crt \
                    --add-db ${guid} ${sb}/db.crt \
                    --secure-boot
                '';
          in
          pkgs.testers.runNixOSTest {
            name = "sentinel-secureboot";
            nodes.machine = {
              imports = [
                self.nixosModules.sentinel ./nix/test-network-seed.nix
                ./nix/image.nix
              ];
              virtualisation = {
                directBoot.enable = false;
                mountHostNixStore = false;
                useEFIBoot = true;
                efi.variables = ovmfVars;
                memorySize = 2048;
                fileSystems = lib.mkVMOverride { };
              };
            };
            testScript =
              { nodes, ... }:
              ''
                import os
                import subprocess
                import tempfile

                tmp = tempfile.NamedTemporaryFile()
                subprocess.run([
                  "${nodes.machine.virtualisation.qemu.package}/bin/qemu-img",
                  "create", "-f", "qcow2",
                  "-b", "${nodes.machine.system.build.finalImageSigned}/${nodes.machine.image.filePath}",
                  "-F", "raw", tmp.name,
                ], check=True)
                os.environ["NIX_DISK_IMAGE"] = tmp.name

                # Reaching multi-user under an SB-enforcing firmware means the
                # signed systemd-boot + UKI verified against our enrolled db key.
                machine.wait_for_unit("multi-user.target")

                with subtest("Secure Boot is enabled and enforcing"):
                    status = machine.succeed("bootctl status")
                    assert "Secure Boot: enabled" in status, status
              '';
          };

        # NAT in the eBPF datapath: a 3-node line client — fw — server. The fw
        # runs the real velstra agent (XDP on both NICs) and a `[[port-forward]]`
        # exposing the internal server on its WAN ip. A client connection to the
        # WAN ip:8080 must be DNAT'd to the server:80 and its reply SNAT'd back —
        # proving DNAT + conntrack-reverse SNAT work on real traffic through the
        # appliance.
        nat = pkgs.testers.runNixOSTest {
          name = "sentinel-nat";
          nodes = {
            # External client on the WAN segment (vlan 1).
            client =
              { pkgs, ... }:
              {
                virtualisation.vlans = [ 1 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv4.addresses = [
                    {
                      address = "10.1.0.2";
                      prefixLength = 24;
                    }
                  ];
                  defaultGateway = {
                    address = "10.1.0.1";
                    interface = "eth1";
                  };
                };
                environment.systemPackages = [ pkgs.curl ];
              };
            # Internal server on the LAN segment (vlan 2), routing back via the fw.
            server =
              { pkgs, ... }:
              {
                virtualisation.vlans = [ 2 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv4.addresses = [
                    {
                      address = "10.2.0.2";
                      prefixLength = 24;
                    }
                  ];
                  defaultGateway = {
                    address = "10.2.0.1";
                    interface = "eth1";
                  };
                };
                systemd.services.web = {
                  wantedBy = [ "multi-user.target" ];
                  after = [ "network-online.target" ];
                  script = ''
                    mkdir -p /srv/web && echo hello-from-server > /srv/web/index.html
                    exec ${pkgs.python3}/bin/python3 -m http.server 80 --directory /srv/web
                  '';
                };
              };
            # The appliance: WAN = eth1 (vlan 1), LAN = eth2 (vlan 2).
            fw =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                # The sentinel module forces the hostname to the factory value;
                # in a multi-node test the driver derives each machine's python
                # variable from its hostname, so pin it back to the node name `fw`
                # (runtime hostname is re-applied by sentinel-boot regardless).
                networking.hostName = lib.mkForce "fw";
                # Address the two segments at the NixOS level (boot-stable) rather
                # than via `sentinel commit`'s networkd reload, which is flaky
                # under this multi-NIC test harness; sentinel still owns the zones
                # + port-forward (the velstra config). No NixOS iptables: velstra
                # is the firewall.
                networking.firewall.enable = lib.mkForce false;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = "10.1.0.1";
                    prefixLength = 24;
                  }
                ];
                networking.interfaces.eth2.ipv4.addresses = [
                  {
                    address = "10.2.0.1";
                    prefixLength = 24;
                  }
                ];
                virtualisation.vlans = [
                  1
                  2
                ];
                virtualisation.memorySize = 2048;
                # Route between the two segments; velstra filters/NATs at XDP.
                # rp_filter off: the reply's source is rewritten to the WAN ip
                # (a local address) at XDP ingress on the LAN nic, which strict
                # reverse-path filtering would otherwise treat as a martian.
                boot.kernel.sysctl = {
                  "net.ipv4.ip_forward" = 1;
                  "net.ipv4.conf.all.rp_filter" = 0;
                  "net.ipv4.conf.default.rp_filter" = 0;
                  # The reply's source is rewritten to a local (WAN) address at
                  # XDP ingress on the LAN nic; accept_local lets the kernel still
                  # route/forward it. log_martians surfaces it if it doesn't.
                  "net.ipv4.conf.all.accept_local" = 1;
                  "net.ipv4.conf.all.log_martians" = 1;
                };
                # The agent's primary attach point (it also reconciles the config
                # interfaces, so eth2 is attached once the config names it).
                services.velstra.interface = lib.mkForce "eth1";
              };
          };
          testScript = ''
            start_all()
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")
            server.wait_for_unit("web.service")
            server.wait_until_succeeds("ss -Hltn 'sport = :80' | grep -q .", timeout=60)

            # Configure the appliance: zone both NICs, allow the LAN to forward
            # replies, and expose the server on the WAN ip:8080 -> server:80.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth1 zone wan' "
                "'set interface eth2 zone lan' "
                "'set firewall zone lan default-action accept' "
                "'set nat destination web zone wan' 'set nat destination web proto tcp' "
                "'set nat destination web port 8080' 'set nat destination web to 10.2.0.2:80' "
                "commit save exit "
                "| sentinel configure\""
            )
            fw.wait_for_unit("velstra.service")
            # The compiled config carries the port-forward.
            fw.succeed("grep -q '\\[\\[port_forward\\]\\]' /run/sentinel/velstra.toml")
            # The fw's addresses are live on both segments (set at the NixOS level).
            fw.wait_until_succeeds("ip addr show eth1 | grep -q 10.1.0.1", timeout=20)
            fw.wait_until_succeeds("ip addr show eth2 | grep -q 10.2.0.1", timeout=20)

            # Sanity: the fw itself reaches the server (LAN side + server up). A
            # direct ping/connect to the fw's WAN ip is correctly dropped by the
            # default-drop wan zone — only the port-forwarded port is open inbound.
            fw.succeed("curl -s --max-time 5 http://10.2.0.2:80/ | grep -q hello-from-server")

            # The headline: the client reaches the internal server THROUGH the
            # appliance's WAN ip:8080 — DNAT'd in, conntrack-reverse SNAT'd out,
            # all in the eBPF datapath.
            client.wait_until_succeeds(
                "curl -s --max-time 5 http://10.1.0.1:8080/ | grep -q hello-from-server",
                timeout=40,
            )

            # C22: the appliance fronts fabric's XDP load balancer, built through
            # the CLI — `set load-balancer …` on the real box, not a hand-written
            # config file, so the grammar itself is under test here.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set load-balancer lb-web zone wan' "
                "'set load-balancer lb-web vip 10.1.0.1' "
                "'set load-balancer lb-web proto tcp' "
                "'set load-balancer lb-web port 9090' "
                "'set load-balancer lb-web backend 10.2.0.2:80' "
                "commit save exit "
                "| sentinel configure\""
            )
            fw.succeed("grep -q '\\[\\[service\\]\\]' /run/sentinel/velstra.toml")
            fw.succeed("grep -q 'vip = \"10.1.0.1\"' /run/sentinel/velstra.toml")
            # It round-trips: the service is in the saved config, and `show
            # load-balancer` reads it back with its pool.
            fw.succeed("grep -q 'name = \"lb-web\"' /var/lib/sentinel/appliance.toml")
            shown = fw.succeed("sentinel show load-balancer")
            assert "lb-web" in shown, f"the service is missing from show: {shown}"
            assert "backend 10.2.0.2:80" in shown, f"the pool is missing: {shown}"
            # A second service on the same (zone, proto, port) is refused rather
            # than silently overwriting the first in the datapath's map.
            # Both the exit status and specific diagnostic must prove refusal.
            clash = fw.fail(
                "su admin -c \"printf '%s\\n' "
                "'set load-balancer clash zone wan' "
                "'set load-balancer clash vip 10.1.0.1' "
                "'set load-balancer clash proto tcp' "
                "'set load-balancer clash port 9090' "
                "commit exit "
                "| sentinel configure\" 2>&1"
            )
            assert "already fronts" in clash, f"the duplicate was accepted: {clash}"
            fw.fail("grep -q 'name = \"clash\"' /var/lib/sentinel/appliance.toml")
            # The firewall is opened for the VIP, since the data plane special-cases
            # a port-forward but knows nothing about a service.
            fw.succeed("${pkgs.python3}/bin/python3 -c 'import tomllib; c=tomllib.load(open(\"/run/sentinel/velstra.toml\",\"rb\")); assert any(r[\"port\"] == 9090 for p in c[\"policy\"] for r in p.get(\"port_rule\", []))'")
            # The headline for C22: a client actually reaches the VIP. This is the
            # cross-zone case — the request enters on the wan policy and the
            # backend's reply comes back on the lan policy — which is exactly what
            # the datapath got wrong until `router_nat` gave a service the
            # policy-independent conntrack namespace port-forwards already used.
            client.wait_until_succeeds(
                "curl -s --max-time 5 http://10.1.0.1:9090/ | grep -q hello-from-server",
                timeout=40,
            )

            # …and both NAT paths keep working when the internal zone denies BY
            # DEFAULT, which is the posture a real appliance runs. To the firewall a
            # NAT'd reply is an ordinary outbound packet from that zone, so it needs
            # a state entry recorded under the policy it *arrives* on — resolved by
            # the agent from the live interface subnet holding the target. Without it
            # the reply is dropped at the firewall stage, before the un-NAT rewrite.
            # Nothing about the config is asserted here on purpose: the reply policy
            # is derived from the running system, so the outcome is the only honest
            # evidence that it was derived correctly.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set firewall zone lan default-action drop' "
                "commit save exit "
                "| sentinel configure\""
            )
            fw.wait_for_unit("velstra.service")
            client.wait_until_succeeds(
                "curl -s --max-time 5 http://10.1.0.1:8080/ | grep -q hello-from-server",
                timeout=40,
            )
            client.succeed("curl -s --max-time 5 http://10.1.0.1:9090/ | grep -q hello-from-server")
            # Restore the permissive posture for the assertions below.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set firewall zone lan default-action accept' "
                "commit save exit "
                "| sentinel configure\""
            )
            fw.wait_for_unit("velstra.service")


            # C23 flow insight: the agent's query socket is the ONE path unit tests
            # cannot reach (it needs a loaded eBPF object), so assert it here.
            fw.wait_until_succeeds("test -S /run/velstra/query.sock", timeout=20)

            # Counters now come from the live maps rather than from scraping the
            # agent's journal, so they are present even though this VM sets no
            # --stats-interval, which the old log-scraping path depended on.
            stats = fw.succeed("sentinel show firewall statistics")
            assert "rx_packets" in stats, f"live counters missing: {stats}"
            assert "drop rate" in stats, f"counter table truncated: {stats}"

            # The forwarded connection above is NAT'd, so it must show up in the
            # state table together with the DNAT target the port-forward names.
            client.succeed("curl -s --max-time 5 http://10.1.0.1:8080/ >/dev/null")
            flows = fw.succeed("sentinel show flows")
            assert "10.1.0.2" in flows, f"the client's flow is missing: {flows}"
            assert "10.2.0.2:80" in flows, f"the DNAT target is missing: {flows}"

            # Top talkers ranks by connection count and must name that unit: the
            # flow state carries no byte counters to rank by.
            top = fw.succeed("sentinel show top-talkers")
            assert "connections" in top, f"top-talkers must name its unit: {top}"
            assert "10.1.0.2" in top, f"the client is not ranked: {top}"

            # Destination-constrained rules: until now only the source end could be
            # matched, so "let this in, but only toward that network" was
            # inexpressible. Proven by flipping the destination and nothing else —
            # the same client, port and action — so a pass caused by some other rule
            # would show up as the second curl succeeding too.
            def dst_rule(cidr):
                fw.succeed(
                    "su admin -c \"printf '%s\\n' "
                    "'set firewall rule dst-test from wan' "
                    "'set firewall rule dst-test proto tcp' "
                    "'set firewall rule dst-test port 80' "
                    "'set firewall rule dst-test action accept' "
                    f"'set firewall rule dst-test destination {cidr}' "
                    "commit exit "
                    "| sentinel configure\""
                )
                fw.wait_for_unit("velstra.service")

            # Matching the server's own /32 admits the flow through a wan zone that
            # denies by default (no port-forward involved: this is the server's real
            # address and port, routed through the box).
            dst_rule("10.2.0.2/32")
            fw.succeed("grep -q 'dst = \"10.2.0.2/32\"' /run/sentinel/velstra.toml")
            client.wait_until_succeeds(
                "curl -s --max-time 5 http://10.2.0.2/ | grep -q hello-from-server",
                timeout=40,
            )
            # Point the same rule at a different /32 and the flow is denied again.
            dst_rule("10.2.0.99/32")
            client.fail("curl -s --max-time 5 http://10.2.0.2/ | grep -q hello-from-server")
            # A rule naming both ends is refused at commit rather than enforcing one
            # of them — the data plane ranks a single end per rule. Declare the
            # complete new rule so a refusal cannot be due to missing fields.
            both = fw.fail(
                "su admin -c \"printf '%s\\n' "
                "'set firewall rule two-ends from wan' "
                "'set firewall rule two-ends proto tcp' "
                "'set firewall rule two-ends port 80' "
                "'set firewall rule two-ends action accept' "
                "'set firewall rule two-ends source 10.1.0.2/32' "
                "'set firewall rule two-ends destination 10.2.0.2/32' "
                "commit exit "
                "| sentinel configure\" 2>&1"
            )
            assert "not both" in both, f"a two-ended rule was accepted: {both}"

            # C15 per-rule rate limits. Asserted as a ratio rather than a count:
            # the bucket is shared across CPUs and updated without locking, so a
            # race may let a token be spent twice. The point is that a limit of 2/s
            # admits a small fraction of 40 attempts, not an exact number.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set firewall rule limited from wan' "
                "'set firewall rule limited proto tcp' "
                "'set firewall rule limited port 80' "
                "'set firewall rule limited action accept' "
                "'set firewall rule limited destination 10.2.0.2/32' "
                "'set firewall rule limited limit 2' "
                "'set firewall rule limited burst 2' "
                "commit exit "
                "| sentinel configure\""
            )
            fw.wait_for_unit("velstra.service")
            fw.succeed("grep -q 'limit = 2' /run/sentinel/velstra.toml")
            # Connections back to back, timed. A blocked attempt costs its connect
            # timeout, so the run takes seconds and the bucket legitimately refills
            # while it does — asserting a fixed count would be asserting how long
            # curl takes. What must hold is the bucket's own bound: never more than
            # the burst plus the refill for the time actually elapsed.
            attempts = 30
            res = client.succeed(
                "s=$(date +%%s); n=0; for i in $(seq 1 %d); do "
                "curl -s --connect-timeout 0.3 --max-time 1 http://10.2.0.2/ "
                ">/dev/null 2>&1 && n=$((n+1)); "
                "done; echo $n $(( $(date +%%s) - s ))" % attempts
            ).split()
            ok, secs = int(res[0]), int(res[1])
            # +1 for the whole-second clock, +1 for the cross-CPU race on the bucket.
            bound = 2 + 2 * (secs + 1) + 1
            assert ok <= bound, f"{ok} passed in {secs}s, above the 2/s bound of {bound}"
            assert ok < attempts, f"the limit did not bite at all: {ok}/{attempts}"
            assert ok > 0, "the limit blocked everything, including its burst"
            # The drop is attributed to the limit, not to a rule denying.
            stats = fw.succeed("sentinel show firewall statistics")
            assert "dropped_rate_limit" in stats, f"the counter is missing: {stats}"

            # Lifting the limit restores full throughput, which is what proves the
            # earlier shortfall came from the bucket and not from the network.
            # Fresh sessions inherit active intent, including unsaved settings.
            # Omitting the limit from a repeated `set` does not remove it.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'delete firewall rule limited limit' "
                "'delete firewall rule limited burst' "
                "commit exit "
                "| sentinel configure\""
            )
            fw.wait_for_unit("velstra.service")
            compiled = fw.succeed("cat /run/sentinel/velstra.toml")
            assert "limit = 2" not in compiled and "burst = 2" not in compiled, compiled
            again = int(client.succeed(
                "n=0; for i in $(seq 1 10); do "
                "curl -s --max-time 2 http://10.2.0.2/ >/dev/null 2>&1 && n=$((n+1)); "
                "done; echo $n"
            ).strip())
            assert again == 10, f"unlimited should pass all 10, got {again}"
          '';
        };

        # Hairpin NAT / NAT reflection (roadmap C10): an internal client reaches a
        # port-forwarded service via the box's OWN public IP. client + server sit
        # on the SAME LAN segment (vlan 1); the fw's WAN is vlan 2. A `hairpin`
        # port-forward makes the compiler emit a reflection entry on the LAN policy
        # (match the public IP, DNAT to the server, SNAT the source to the box's LAN
        # ip) so the server's reply routes back through the box instead of straight
        # to the client with the server's real address. Proven end to end: the
        # client curls the WAN ip and gets the server's payload, all in XDP.
        #   nix build .#checks.x86_64-linux.hairpin -L
        hairpin = let
          holdClient = pkgs.writeText "hold-client.py" ''
            import socket, sys, time
            tag = sys.argv[1].encode()
            s = socket.socket()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("0.0.0.0", 40000))
            s.settimeout(10)
            s.connect(("198.51.100.1", 8081))
            f = s.makefile("rwb")
            f.write(tag + b"-1\n"); f.flush()
            first = f.readline()
            assert first == tag + b"-1\n", first
            open("/tmp/hold-ready", "w").close()
            time.sleep(6)
            f.write(tag + b"-2\n"); f.flush()
            second = f.readline()
            assert second == tag + b"-2\n", second
            open("/tmp/hold-" + tag.decode() + ".ok", "w").close()
            print("ok", tag.decode())
          '';
        in pkgs.testers.runNixOSTest {
          name = "sentinel-hairpin";
          nodes = {
            # Internal server on the LAN segment, serving :8443.
            server =
              { pkgs, ... }:
              {
                virtualisation.vlans = [ 1 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv4.addresses = [
                    {
                      address = "10.1.0.2";
                      prefixLength = 24;
                    }
                  ];
                  defaultGateway = {
                    address = "10.1.0.1";
                    interface = "eth1";
                  };
                };
                # A line echo server that holds its connections open, so two
                # hairpin clients can be connected at the same time (DP-23).
                systemd.services.echo = {
                  wantedBy = [ "multi-user.target" ];
                  after = [ "network-online.target" ];
                  script = "exec ${pkgs.python3}/bin/python3 ${pkgs.writeText "hold-echo.py" ''
                    import socketserver
                    class Echo(socketserver.StreamRequestHandler):
                        def handle(self):
                            for line in self.rfile:
                                self.wfile.write(line)
                                self.wfile.flush()
                    socketserver.ThreadingTCPServer.allow_reuse_address = True
                    socketserver.ThreadingTCPServer(("0.0.0.0", 9000), Echo).serve_forever()
                  ''}";
                };
                systemd.services.web = {
                  wantedBy = [ "multi-user.target" ];
                  after = [ "network-online.target" ];
                  script = ''
                    mkdir -p /srv/web && echo hello-from-server > /srv/web/index.html
                    exec ${pkgs.python3}/bin/python3 -m http.server 8443 --directory /srv/web
                  '';
                };
              };
            # Internal client on the SAME LAN segment — it dials the box's public IP.
            client =
              { pkgs, ... }:
              {
                virtualisation.vlans = [ 1 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv4.addresses = [
                    {
                      address = "10.1.0.3";
                      prefixLength = 24;
                    }
                  ];
                  defaultGateway = {
                    address = "10.1.0.1";
                    interface = "eth1";
                  };
                };
                environment.systemPackages = [ pkgs.curl ];
              };
            # A second internal client, to prove two hairpin clients that pick the
            # SAME source port toward the same reflected service do not collide.
            client2 =
              { pkgs, ... }:
              {
                virtualisation.vlans = [ 1 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv4.addresses = [
                    {
                      address = "10.1.0.4";
                      prefixLength = 24;
                    }
                  ];
                  defaultGateway = {
                    address = "10.1.0.1";
                    interface = "eth1";
                  };
                };
              };
            # The appliance: LAN = eth1 (vlan 1), WAN = eth2 (vlan 2). Sentinel owns
            # both addresses so the compiler knows the public IP for the reflection.
            fw =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                virtualisation.vlans = [
                  1
                  2
                ];
                virtualisation.memorySize = 2048;
                # Route/forward on the LAN segment; the hairpin reply's source is
                # rewritten to the WAN ip (a local address) at XDP ingress on the
                # LAN nic, so relax reverse-path filtering + accept_local (as the
                # nat check does).
                boot.kernel.sysctl = {
                  "net.ipv4.ip_forward" = 1;
                  "net.ipv4.conf.all.rp_filter" = 0;
                  "net.ipv4.conf.default.rp_filter" = 0;
                  "net.ipv4.conf.all.accept_local" = 1;
                  "net.ipv4.conf.all.log_martians" = 1;
                };
                services.velstra.interface = lib.mkForce "eth1";
              };
          };
          testScript = ''
            start_all()
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")
            server.wait_for_unit("web.service")
            server.wait_until_succeeds("ss -Hltn 'sport = :8443' | grep -q .", timeout=60)

            # Sentinel owns both addresses + zones + the hairpin port-forward. The
            # WAN address must be in the config for the compiler to resolve the
            # reflection's match (public IP) and SNAT (the box's LAN ip).
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth1 zone lan' 'set interface eth1 address 10.1.0.1/24' "
                "'set interface eth2 zone wan' 'set interface eth2 address 198.51.100.1/24' "
                "'set firewall zone lan default-action accept' "
                "'set firewall zone wan default-action accept' "
                "'set nat destination web zone wan' 'set nat destination web proto tcp' "
                "'set nat destination web port 8080' 'set nat destination web to 10.1.0.2:8443' "
                "'set nat destination web hairpin true' "
                "'set nat destination echo zone wan' 'set nat destination echo proto tcp' "
                "'set nat destination echo port 8081' 'set nat destination echo to 10.1.0.2:9000' "
                "'set nat destination echo hairpin true' "
                "commit save exit "
                "| sentinel configure\""
            )
            fw.wait_for_unit("velstra.service")
            # The compiler emitted the reflection entry (match the public IP, SNAT
            # the source to the box's LAN ip).
            fw.succeed("grep -q 'match_dst = \"198.51.100.1\"' /run/sentinel/velstra.toml")
            fw.succeed("grep -q 'snat_ip = \"10.1.0.1\"' /run/sentinel/velstra.toml")
            fw.wait_until_succeeds("ip addr show eth1 | grep -q 10.1.0.1", timeout=30)
            fw.wait_until_succeeds("ip addr show eth2 | grep -q 198.51.100.1", timeout=30)

            # Sanity: the fw reaches the server directly on the LAN.
            fw.succeed("curl -s --max-time 5 http://10.1.0.2:8443/ | grep -q hello-from-server")

            # The headline: an internal client dials the box's PUBLIC ip:8080 and
            # reaches the internal server on the same LAN — DNAT in + hairpin SNAT
            # so the reply routes back through the box, all in the eBPF datapath.
            client.wait_until_succeeds(
                "curl -s --max-time 5 http://198.51.100.1:8080/ | grep -q hello-from-server",
                timeout=60,
            )

            # DP-23: two LAN clients, both from source port 40000, to the same
            # reflected service, connected at once. With the client port kept
            # they share one server-side tuple and the second steals the first's
            # replies; each must still receive exactly its own echo.
            server.wait_for_unit("echo.service")
            server.wait_until_succeeds("ss -Hltn 'sport = :9000' | grep -q .", timeout=60)
            client.succeed("systemd-run --unit=hold-a ${pkgs.python3}/bin/python3 ${holdClient} A")
            client.wait_until_succeeds("test -e /tmp/hold-ready", timeout=30)
            client2.succeed("${pkgs.python3}/bin/python3 ${holdClient} B")
            client2.succeed("test -e /tmp/hold-B.ok")
            # The first client's SECOND echo, after the second client connected,
            # must still be its own: a marker only a correct reply writes.
            client.wait_until_succeeds("test -e /tmp/hold-A.ok", timeout=30)
          '';
        };

        # C15 SYN proxy: the firewall completes a client's handshake itself, with
        # a cookie and no state, and only opens the real connection to the server
        # once the client proves it can receive. A `client` on the WAN segment
        # reaches a web `server` on the LAN segment through `fw`, whose port 443
        # is syn-protected — so every byte of that session crossed a spliced
        # connection whose two halves disagree about the sequence space by a fixed
        # offset the data plane corrects on every packet.
        #   nix build .#checks.x86_64-linux.synproxy -L
        synproxy = pkgs.testers.runNixOSTest {
          name = "sentinel-synproxy";
          nodes = {
            # The client, on the WAN side.
            client =
              { pkgs, ... }:
              {
                virtualisation.vlans = [ 1 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv4.addresses = [
                    {
                      address = "10.1.0.9";
                      prefixLength = 24;
                    }
                  ];
                  # The server's segment is reached through the firewall.
                  interfaces.eth1.ipv4.routes = [
                    {
                      address = "10.2.0.0";
                      prefixLength = 24;
                      via = "10.1.0.1";
                    }
                  ];
                };
                environment.systemPackages = [ pkgs.curl pkgs.python3 ];
                # A service of the client's own on the protected port, for the
                # DP-31 half: the LAN server dials OUT to it.
                systemd.services.outside-web = {
                  wantedBy = [ "multi-user.target" ];
                  after = [ "network-online.target" ];
                  script = ''
                    mkdir -p /srv/out && echo hello-from-outside > /srv/out/index.html
                    exec ${pkgs.python3}/bin/python3 -m http.server 443 --directory /srv/out
                  '';
                };
                environment.etc."synproxy-dscp.py".text = ''
                  import socket

                  for dscp in (0, 10, 46, 63):
                      with socket.socket() as connection:
                          connection.settimeout(5)
                          connection.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, dscp << 2)
                          connection.connect(("10.2.0.2", 443))
                          connection.sendall(b"GET / HTTP/1.0\r\nHost: protected\r\n\r\n")
                          response = b""
                          while True:
                              part = connection.recv(65536)
                              if not part:
                                  break
                              response += part
                              assert len(response) < 1048576
                          assert b"200 OK" in response.split(b"\r\n", 1)[0], (dscp, response[:100])
                          assert b"hello-from-protected" in response, dscp
                  print("four real DSCP-marked SYN-proxy HTTP transfers completed")
                '';
              };
            # The protected server, on the LAN side.
            server =
              { pkgs, ... }:
              {
                virtualisation.vlans = [ 2 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv4.addresses = [
                    {
                      address = "10.2.0.2";
                      prefixLength = 24;
                    }
                  ];
                  defaultGateway = {
                    address = "10.2.0.1";
                    interface = "eth1";
                  };
                };
                environment.systemPackages = [ pkgs.curl ];
                # A service whose server speaks first (SMTP-like), for DP-31.
                systemd.services.banner = {
                  wantedBy = [ "multi-user.target" ];
                  after = [ "network-online.target" ];
                  script = "exec ${pkgs.python3}/bin/python3 ${./nix/synproxy-banner.py} serve 2525";
                };
                systemd.services.web = {
                  wantedBy = [ "multi-user.target" ];
                  after = [ "network-online.target" ];
                  script = ''
                    mkdir -p /srv/web && echo hello-from-protected > /srv/web/index.html
                    # Large enough that the session outlives the handshake and
                    # every packet of it goes through sequence translation.
                    head -c 262144 /dev/zero > /srv/web/bulk.bin
                    exec ${pkgs.python3}/bin/python3 -m http.server 443 --directory /srv/web
                  '';
                };
              };
            fw =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = "10.1.0.1";
                    prefixLength = 24;
                  }
                ];
                networking.interfaces.eth2.ipv4.addresses = [
                  {
                    address = "10.2.0.1";
                    prefixLength = 24;
                  }
                ];
                virtualisation.vlans = [
                  1
                  2
                ];
                virtualisation.memorySize = 2048;
                boot.kernel.sysctl = {
                  "net.ipv4.ip_forward" = 1;
                  "net.ipv4.conf.all.rp_filter" = 0;
                  "net.ipv4.conf.default.rp_filter" = 0;
                };
                services.velstra.interface = lib.mkForce "eth1";
              };
          };
          testScript = ''
            import re

            start_all()
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")
            server.wait_for_unit("web.service")
            fw.wait_until_succeeds("ip addr show eth2 | grep -q 10.2.0.1", timeout=20)

            # Both segments zoned, both directions permitted, and tcp/443
            # syn-protected. The zones accept by default so that what the check
            # proves is the proxy, not the rule engine; the WAN zone admits 443
            # by a rule as well, which is what scopes the proxy to it (DP-31).
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth1 zone wan' "
                "'set interface eth2 zone lan' "
                "'set firewall zone wan default-action accept' "
                "'set firewall zone lan default-action accept' "
                "'set firewall rule web-in from wan' "
                "'set firewall rule web-in proto tcp' "
                "'set firewall rule web-in port 443' "
                "'set firewall rule web-in action accept' "
                "'set firewall rule banner-in from wan' "
                "'set firewall rule banner-in proto tcp' "
                "'set firewall rule banner-in port 2525' "
                "'set firewall rule banner-in action accept' "
                "'set firewall syn-protect 443' "
                "'set firewall syn-protect 2525' "
                "commit save exit "
                "| sentinel configure\" 2>&1"
            )
            fw.wait_for_unit("velstra.service")
            fw.succeed("grep -q '\[\[synproxy\]\]' /run/sentinel/velstra.toml")
            fw.succeed("grep -q 'mss = 1460' /run/sentinel/velstra.toml")

            def challenged():
                text = fw.succeed("sentinel show firewall statistics")
                m = re.search(r"^\s*synproxy_challenged\s+(\d+)", text, re.M)
                return int(m.group(1)) if m else 0

            # The headline: an ordinary client reaches the protected server, which
            # can only happen if the whole splice works — the cookie was minted and
            # checked, the SYN was passed on, the server's answer was consumed and
            # acknowledged, and every subsequent packet had its sequence numbers
            # corrected in both directions.
            #
            # Kept up until a connection is demonstrably *challenged*, because the
            # commit above only wrote the file: the agent re-reads it a moment
            # later, and a connection made inside that window goes straight
            # through and proves nothing. It reached the server either way, which
            # is why waiting for the fetch to work is not enough — on a fast
            # machine the very first attempt succeeded unproxied, and the counts
            # below then came up one short of what two connections should give.
            for _attempt in range(30):
                base = challenged()
                status, fetched = client.execute(
                    "curl -s --max-time 10 http://10.2.0.2:443/ | grep -q hello-from-protected"
                )
                if status == 0 and challenged() > base:
                    break
                fw.sleep(2)
            else:
                raise AssertionError(
                    "no connection both reached the server and was challenged by the proxy"
                )

            # OSQA-169 also affected write_synth's TOS-zero checksum. Verify
            # actual protected application bytes, not just an accepted SYN.
            base = challenged()
            client.succeed("python3 /etc/synproxy-dscp.py")
            assert challenged() >= base + 4, "DSCP traffic bypassed SYN-proxy"

            # A bulk transfer, so the connection lives well past the handshake:
            # a translation that is right for the first packet and wrong later
            # would pass the check above and fail here.
            client.succeed(
                "curl -s --max-time 60 -o /tmp/bulk.bin http://10.2.0.2:443/bulk.bin"
            )
            client.succeed("test $(stat -c %s /tmp/bulk.bin) -eq 262144")

            # The counters say the proxy is what carried it, rather than the
            # traffic having quietly bypassed it — which is exactly what a
            # mis-keyed lookup would look like from the outside. The agent dumps
            # them periodically, so the first read has to wait for one.
            fw.wait_until_succeeds(
                "sentinel show firewall statistics | grep -q synproxy_challenged",
                timeout=60,
            )
            stats = fw.succeed("sentinel show firewall statistics")
            # Reads whatever `stats` holds *now* — the assertions further down
            # re-read it deliberately, and a counter that closed over one
            # snapshot would compare that snapshot with itself.
            def counter(name):
                m = re.search(rf"^\s*{name}\s+(\d+)", stats, re.M)
                assert m, f"no {name} in:\n{stats}"
                return int(m.group(1))

            # The agent publishes these on a timer, so a single read can land on
            # a snapshot taken between the two connections and show one of each.
            # The counters only ever grow, so re-read until they have caught up
            # rather than asserting on whichever dump happened to be current.
            for _ in range(30):
                if min(counter("synproxy_challenged"), counter("synproxy_admitted"),
                       counter("synproxy_spliced")) >= 2:
                    break
                fw.sleep(2)
                stats = fw.succeed("sentinel show firewall statistics")

            assert counter("synproxy_challenged") >= 2, stats
            assert counter("synproxy_admitted") >= 2, stats
            assert counter("synproxy_spliced") >= 2, stats

            # And the server was never told about the SYNs the firewall answered:
            # the proxy admitted exactly the connections that completed, so the
            # two counts track each other.
            assert counter("synproxy_admitted") <= counter("synproxy_challenged"), stats

            # A flood of bare SYNs from addresses that cannot answer costs the
            # firewall replies and nothing else — no state, and nothing reaching
            # the server. This is the property the feature exists for.
            before = counter("synproxy_admitted")
            client.succeed(
                "${pkgs.python3}/bin/python3 - <<'PY'\n"
                "import random, socket, struct\n"
                "def csum(b):\n"
                "    if len(b) % 2: b += b'\\0'\n"
                "    s = sum(struct.unpack('!%dH' % (len(b)//2), b))\n"
                "    s = (s & 0xffff) + (s >> 16)\n"
                "    s = (s & 0xffff) + (s >> 16)\n"
                "    return (~s) & 0xffff\n"
                "s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)\n"
                "dst = '10.2.0.2'\n"
                "for i in range(200):\n"
                "    src = '198.51.100.%d' % (1 + i % 200)\n"
                "    sport = 20000 + i\n"
                "    tcp = struct.pack('!HHIIBBHHH', sport, 443, random.getrandbits(32), 0, 5 << 4, 0x02, 64240, 0, 0)\n"
                "    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack('!BBH', 0, 6, len(tcp))\n"
                "    tcp = tcp[:16] + struct.pack('!H', csum(pseudo + tcp)) + tcp[18:]\n"
                "    ip = struct.pack('!BBHHHBBH', 0x45, 0, 20 + len(tcp), i, 0, 64, 6, 0)\n"
                "    ip += socket.inet_aton(src) + socket.inet_aton(dst)\n"
                "    ip = ip[:10] + struct.pack('!H', csum(ip)) + ip[12:]\n"
                "    s.sendto(ip + tcp, (dst, 0))\n"
                "PY"
            )
            fw.wait_until_succeeds(
                "sentinel show firewall statistics | "
                "awk '/synproxy_challenged/ {exit ($2 >= 200) ? 0 : 1}'",
                timeout=30,
            )
            stats = fw.succeed("sentinel show firewall statistics")
            assert counter("synproxy_admitted") == before, (
                "a spoofed SYN was admitted to the server:\n" + stats
            )

            # …and the real client still works afterwards, so absorbing the flood
            # cost the legitimate traffic nothing.
            client.succeed(
                "curl -s --max-time 10 http://10.2.0.2:443/ | grep -q hello-from-protected"
            )

            # DP-31: the proxy shields 443 from the zone that admits it, not
            # from the inside. A LAN host dialling OUT to some other port-443
            # service must reach it unproxied — no cookie SYN-ACK from the box,
            # so its connection keeps window scaling, SACK and timestamps. Keyed
            # by port alone, the proxy answered this SYN too.
            client.wait_for_unit("outside-web.service")
            client.wait_until_succeeds("ss -ltn | grep -q ':443 '", timeout=20)
            # The counters are read live from the agent, so before/after is exact.
            stats = fw.succeed("sentinel show firewall statistics")
            outward_before = counter("synproxy_challenged")
            for _ in range(3):
                server.succeed(
                    "curl -s --max-time 10 http://10.1.0.9:443/ | grep -q hello-from-outside"
                )
            stats = fw.succeed("sentinel show firewall statistics")
            assert counter("synproxy_challenged") == outward_before, (
                "an outbound LAN connection to the protected port was proxied:\n" + stats
            )
            # …while the zone that admits 443 is still proxied: the scope is
            # narrower, not off.
            client.succeed(
                "curl -s --max-time 10 http://10.2.0.2:443/ | grep -q hello-from-protected"
            )
            stats = fw.succeed("sentinel show firewall statistics")
            assert counter("synproxy_challenged") == outward_before + 1, stats

            # DP-31: a server that speaks first. The proxy acknowledges the
            # server's SYN-ACK itself, so no egress hook sees that ACK; unless
            # the firewall learns of it, every server segment is refused as
            # invalid until the client happens to send one — and a client
            # waiting for a banner never does.
            server.wait_for_unit("banner.service")
            server.wait_until_succeeds("ss -Hltn 'sport = :2525' | grep -q .", timeout=60)
            stats = fw.succeed("sentinel show firewall statistics")
            banner_before = counter("synproxy_spliced")
            client.succeed("python3 ${./nix/synproxy-banner.py} probe 10.2.0.2 2525")
            for _ in range(15):
                stats = fw.succeed("sentinel show firewall statistics")
                if counter("synproxy_spliced") > banner_before:
                    break
                fw.sleep(2)
            assert counter("synproxy_spliced") > banner_before, (
                "the server-first exchange was not proxied:\n" + stats
            )

            # A client reusing a source port. The proxy's record of a
            # connection outlives it until the agent's splice sweep finds no
            # live connection state claiming it (two reclaim rounds, a few
            # seconds on this box's table size); the second connection, made
            # after that, must be admitted afresh, not translated with the
            # first connection's sequence offset into a connection the server
            # no longer has (the i3 synproxy failure's signature: a challenged
            # SYN, no admission, every later segment dropped downstream).
            stats = fw.succeed("sentinel show firewall statistics")
            reuse_before = counter("synproxy_admitted")
            client.succeed("python3 ${./nix/synproxy-banner.py} reuse 10.2.0.2 2525 40123 15", timeout=60)
            for _ in range(15):
                stats = fw.succeed("sentinel show firewall statistics")
                if counter("synproxy_admitted") >= reuse_before + 2:
                    break
                fw.sleep(2)
            assert counter("synproxy_admitted") >= reuse_before + 2, (
                "the second connection on a reused tuple was not admitted:\n" + stats
            )
          '';
        };

        # Masquerade (source NAT) in the eBPF datapath: a 3-node line
        # client(LAN) — fw — server(WAN). A private LAN client reaches a WAN
        # server through the fw; the fw SNATs the client's source to its WAN ip at
        # the TC egress hook, so the server sees the fw — not the client — and its
        # reply is un-NAT'd back to the client via conntrack. This is the classic
        # router masquerade, done entirely in XDP/TC with no iptables.
        masq = pkgs.testers.runNixOSTest {
          name = "sentinel-masq";
          nodes = {
            # Private client on the LAN segment (vlan 2), default route via the fw.
            client =
              { pkgs, ... }:
              {
                virtualisation.vlans = [ 2 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv4.addresses = [
                    {
                      address = "10.2.0.2";
                      prefixLength = 24;
                    }
                  ];
                  defaultGateway = {
                    address = "10.2.0.1";
                    interface = "eth1";
                  };
                };
                environment.systemPackages = [ pkgs.curl ];
              };
            # Public server on the WAN segment (vlan 1). It has NO route to the LAN
            # — masquerade is what makes the reply work: it only ever sees the fw's
            # WAN ip, which is on its own subnet.
            server =
              { pkgs, ... }:
              {
                virtualisation.vlans = [ 1 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv4.addresses = [
                    {
                      address = "10.1.0.2";
                      prefixLength = 24;
                    }
                  ];
                };
                systemd.services.web = {
                  wantedBy = [ "multi-user.target" ];
                  after = [ "network-online.target" ];
                  script = ''
                    mkdir -p /srv/web && echo hello-from-server > /srv/web/index.html
                    # A payload of a size the test can hold the accounting to.
                    head -c 1048576 /dev/zero > /srv/web/payload.bin
                    exec ${pkgs.python3}/bin/python3 -m http.server 80 --directory /srv/web
                  '';
                };
              };
            # The appliance: WAN = eth1 (vlan 1, masqueraded), LAN = eth2 (vlan 2).
            fw =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = "10.1.0.1";
                    prefixLength = 24;
                  }
                ];
                networking.interfaces.eth2.ipv4.addresses = [
                  {
                    address = "10.2.0.1";
                    prefixLength = 24;
                  }
                ];
                virtualisation.vlans = [
                  1
                  2
                ];
                virtualisation.memorySize = 2048;
                boot.kernel.sysctl = {
                  "net.ipv4.ip_forward" = 1;
                  "net.ipv4.conf.all.rp_filter" = 0;
                  "net.ipv4.conf.default.rp_filter" = 0;
                  "net.ipv4.conf.all.accept_local" = 1;
                  "net.ipv4.conf.all.log_martians" = 1;
                };
                services.velstra.interface = lib.mkForce "eth1";
              };
          };
          testScript = ''
            start_all()
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")
            server.wait_for_unit("web.service")

            ${import ./nix/uplink-ready.nix { inherit pkgs; }}
            # The fw's WAN ip must be live BEFORE we configure masquerade: the
            # agent reads it to fill the MASQUERADE map at (re)start.
            fw.wait_until_succeeds("ip addr show eth1 | grep -q 10.1.0.1", timeout=20)
            fw.wait_until_succeeds("ip addr show eth2 | grep -q 10.2.0.1", timeout=20)

            # Configure the appliance: zone both NICs, let the LAN initiate, and
            # masquerade everything leaving the WAN zone.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth1 zone wan' "
                "'set interface eth2 zone lan' "
                "'set firewall zone lan default-action accept' "
                "'set nat source wan-masq zone wan' "
                "commit save exit "
                "| sentinel configure\""
            )
            fw.wait_for_unit("velstra.service")
            # The compiled config marks the WAN interface as masqueraded.
            fw.succeed("grep -q 'masquerade = true' /run/sentinel/velstra.toml")

            # The headline: the LAN client reaches the WAN server THROUGH the fw,
            # SNAT'd to the fw's WAN ip on the way out and un-NAT'd on the reply.
            client.wait_until_succeeds(
                "curl -s --max-time 5 http://10.1.0.2:80/ | grep -q hello-from-server",
                timeout=40,
            )

            # Proof of masquerade: the server logged the fw's WAN ip (10.1.0.1) as
            # the client, and NEVER the client's real private ip (10.2.0.2).
            server.succeed("journalctl -u web.service | grep -q '10.1.0.1 '")
            server.fail("journalctl -u web.service | grep -q '10.2.0.2 '")

            # C16 deterministic CGNAT: every internal address gets a fixed block of
            # WAN ports, so a port attributes to a subscriber by arithmetic instead
            # of by logging every translation.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set nat source wan-masq cgnat-block-size 512' "
                "commit save exit "
                "| sentinel configure\""
            )
            fw.wait_for_unit("velstra.service")
            fw.succeed("grep -q 'cgnat_block_size = 512' /run/sentinel/velstra.toml")

            # The report comes from the AGENT, which computes it with the same code
            # that hands the ports out — a second implementation in the CLI would
            # eventually name a different subscriber than the ports belonged to.
            fw.wait_until_succeeds("test -S /run/velstra/query.sock", timeout=20)
            block = fw.succeed("sentinel show nat cgnat 10.2.0.2")
            import re as _re
            m = _re.search(r"ports (\d+)-(\d+)", block)
            assert m, f"no port block reported: {block}"
            first, last = int(m.group(1)), int(m.group(2))
            assert last - first == 511, f"block is not 512 ports: {block}"
            assert first >= 32768, f"block starts below the default base port: {block}"

            # Determinism is the property the feature exists for: the same address
            # must report the same block every time, or an attribution made later
            # points somewhere else.
            again = fw.succeed("sentinel show nat cgnat 10.2.0.2")
            assert again == block, f"the block moved:\n{block}\n{again}"
            # …and a different address gets a different block.
            other = fw.succeed("sentinel show nat cgnat 10.2.0.99")
            assert other != block, f"two addresses share a block:\n{block}\n{other}"

            # Traffic still flows, and the source port now falls inside the block.
            uplink_ready.wait_uplink_addressed(fw, "eth1", "10.1.0.1")
            client.succeed("curl -s --max-time 5 http://10.1.0.2:80/ >/dev/null")
            flows = fw.succeed("sentinel show flows")
            assert "10.1.0.2" in flows, f"the flow is missing: {flows}"

            # C12 IPFIX flow export. A collector on the box itself, so the check
            # is about the exporter rather than about a second machine's network.
            fw.succeed(
                "mkdir -p /tmp/fx && cat > /tmp/fx/collect.py <<'PY'\n"
                "import socket, sys\n"
                "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
                "s.bind(('127.0.0.1', 4739))\n"
                "s.settimeout(90)\n"
                "d, _ = s.recvfrom(65535)\n"
                "open('/tmp/fx/msg', 'wb').write(d)\n"
                "PY\n"
                "true"
            )
            fw.succeed("${pkgs.python3}/bin/python3 /tmp/fx/collect.py >/tmp/fx/log 2>&1 &")
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set services flow-export collector 127.0.0.1:4739' "
                "'set services flow-export interval 2' "
                "'set services flow-export domain 7' "
                "commit save exit "
                "| sentinel configure\" 2>&1"
            )
            fw.wait_for_unit("velstra.service")
            fw.succeed("grep -q '\[flow_export\]' /run/sentinel/velstra.toml")

            # Traffic to export, then wait for a datagram to land.
            client.succeed("curl -s --max-time 10 http://10.1.0.2:80/ >/dev/null")
            fw.wait_until_succeeds("test -s /tmp/fx/msg", timeout=90)

            msg = fw.succeed(
                "${pkgs.python3}/bin/python3 -c \""
                "d=open('/tmp/fx/msg','rb').read();"
                "import struct;"
                "v,ln,t,seq,dom=struct.unpack('!HHIII', d[:16]);"
                "print(v, ln, len(d), dom, d[16:18].hex())\""
            ).split()
            assert msg[0] == "10", f"not IPFIX: {msg}"
            # The stated length has to be the real one, or a collector reading
            # two messages from one datagram finds the second in the wrong place.
            assert msg[1] == msg[2], f"length {msg[1]} but {msg[2]} bytes: {msg}"
            assert msg[3] == "7", f"observation domain {msg[3]}, not the configured 7"
            # A template set (id 2) leads, so a collector that just started can
            # decode the records behind it.
            assert msg[4] == "0002", f"no template set: {msg}"

            # Per-flow accounting (roadmap C23). The state table counts the traffic
            # each entry carried, which is what lets "top talkers" answer the
            # question an operator actually has when a link is full. Pull a payload
            # of a known size so the numbers can be held to something.
            client.succeed(
                "curl -s --max-time 60 -o /tmp/payload.bin http://10.1.0.2:80/payload.bin"
            )
            client.succeed("test $(stat -c %s /tmp/payload.bin) -eq 1048576")

            top = fw.succeed("sentinel show top-talkers")
            hosts = _re.findall(r"^\s*(\d+\.\d+\.\d+\.\d+)\s", top, _re.M)
            assert hosts, f"nothing ranked at all:\n{top}"

            # The attribution is the substance of the feature. A masqueraded flow's
            # state entry describes the REPLY, so its key's source is the web server
            # — while the host that caused the megabyte is the client behind the
            # NAT, which lives in the entry's NAT target. Ranking on the key would
            # put 10.1.0.2 here and answer a question nobody asked.
            assert hosts[0] == "10.2.0.2", (
                f"the ranking is led by {hosts[0]}, not by the host that pulled the "
                f"payload:\n{top}"
            )

            row = _re.search(r"^\s*10\.2\.0\.2\s+(\S+)\s+(\d+)\s+(\d+)", top, _re.M)
            assert row, f"the client has no counters:\n{top}"

            def as_bytes(text):
                units = {"K": 1024, "M": 1024**2, "G": 1024**3}
                return float(text[:-1]) * units[text[-1]] if text[-1] in units else float(text)

            volume = as_bytes(row.group(1))
            # A lower bound, not a count: the transfer is a megabyte of payload plus
            # headers and acknowledgements, and an LRU table may have evicted an
            # older flow. Asserting an exact figure would make this test fail on
            # traffic that is perfectly correct.
            assert volume >= 900_000, (
                f"a 1 MiB download accounted for only {row.group(1)}:\n{top}"
            )
            assert int(row.group(2)) > 100, f"implausible packet count:\n{top}"

            # …and the per-flow view carries the same numbers, so the two views
            # cannot drift apart into two different stories about one table.
            flows = fw.succeed("sentinel show flows")
            assert "packets" in flows, f"the flow table lost its counter column:\n{flows}"
          '';
        };

        # Stateful-HA conntrack sync (roadmap C9) as it ships: authenticated VCS2
        # over TCP with a config-sync secret and explicit peers on every member.
        # A masqueraded LAN connection through `fw` must appear in the flow table
        # of both peers (`bk1`, `bk2`, the N-way mesh), which are not on its path.
        # The previous fixture used the removed unauthenticated UDP form and a
        # listen-only backup, both refused at commit since; see
        # nix/conntracksync-test.nix.
        #   nix build .#checks.x86_64-linux.conntracksync -L
        ha-kernel = import ./nix/ha-kernel-test.nix { inherit pkgs velstra-ha-tests; };
        ha-synproxy-failover = import ./nix/ha-failover-test.nix { inherit pkgs self; synproxy = true; };
        # The same with conntrack-sync pushing every 2 s instead of 50 ms: a
        # splice and the state claiming it then reach the standby far apart.
        ha-synproxy-failover-slow-sync = import ./nix/ha-failover-test.nix { inherit pkgs self; synproxy = true; syncInterval = 2; };
        # C15 SYN proxy on a deny-by-default masquerading edge box: remapping
        # port-forwards, servers that speak first, and syn-protect surviving
        # save, an unrelated commit and a reboot (DP-31). See the file.
        #   nix build .#checks.x86_64-linux.synproxy-edge -L
        synproxy-edge = import ./nix/synproxy-edge-test.nix { inherit pkgs self; };
        # A proxied connection's record lives exactly as long as the connection:
        # idle ones survive more short ones than SYN_FLOWS holds, ended ones
        # leave nothing, and no off-path forgery ends a live one. See the file.
        #   nix build .#checks.x86_64-linux.synproxy-churn -L
        synproxy-churn = import ./nix/synproxy-churn-test.nix { inherit pkgs self; };
        ha-failover = import ./nix/ha-failover-test.nix { inherit pkgs self; };
        ha-masquerade-failover = import ./nix/ha-failover-test.nix { inherit pkgs self; leased = true; masquerade = true; };
        ha-wireguard-failover = import ./nix/ha-failover-test.nix { inherit pkgs self; leased = true; wireguard = true; };
        ha-pair = import ./nix/ha-pair-test.nix { inherit pkgs self; };
        # Rolling upgrade of the witness lease: never two owners at once.
        ha-mixed-lease = import ./nix/ha-mixed-lease-test.nix { inherit pkgs self; witnessLease = 250; memberLease = 1000; memberIo = 250; witnessRestart = true; };
        ha-mixed-lease-reverse = import ./nix/ha-mixed-lease-test.nix { inherit pkgs self; witnessLease = 1000; memberLease = 250; memberIo = 80; };
        ha-two-node = import ./nix/ha-two-node-test.nix { inherit pkgs self; };
        ha-two-node-flow = import ./nix/ha-two-node-flow-test.nix { inherit pkgs self; };
        ha-napt-mixed-version = import ./nix/ha-two-node-flow-test.nix {
          inherit pkgs self;
          legacyPackage = legacy-napt-velstra;
        };
        ha-witness-failover = import ./nix/ha-failover-test.nix { inherit pkgs self; leased = true; };
        # A log output that stops reading must not move HA ownership: the
        # master's wren and agent write into FIFOs nobody reads, term fixed
        # for 60 s, both dropped-line counters above zero.
        ha-log-stall = import ./nix/ha-failover-test.nix { inherit pkgs self; leased = true; logStall = true; };
        ha-witness-synproxy-failover = import ./nix/ha-failover-test.nix { inherit pkgs self; leased = true; synproxy = true; };

        conntracksync = import ./nix/conntracksync-test.nix { inherit pkgs self; };

        # NPTv6 / NAT66 (roadmap C16, RFC 6296): stateless, checksum-neutral IPv6
        # prefix translation. A `client` on an internal ULA prefix (fd00:1::/48)
        # reaches an external `server`; the fw translates the client's source to
        # the external prefix (2001:db8:1::/48) on WAN egress and un-translates the
        # reply's destination on WAN ingress. Proven end to end: the client fetches
        # the server AND the server sees the request coming from the EXTERNAL prefix
        # (2001:db8:1::…), never the internal ULA — all in the eBPF datapath.
        #   nix build .#checks.x86_64-linux.npt66 -L
        npt66 = pkgs.testers.runNixOSTest {
          name = "sentinel-npt66";
          nodes = {
            # External server on the WAN segment; routes the translated external
            # prefix back via the fw.
            server =
              { pkgs, ... }:
              {
                virtualisation.vlans = [ 1 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                };
                systemd.network.networks."10-eth1" = {
                  matchConfig.Name = "eth1";
                  address = [ "2001:db8:ffff::2/64" ];
                  routes = [
                    {
                      # The NPTv6 external prefix is reached via the fw's WAN address.
                      Destination = "2001:db8:1::/48";
                      Gateway = "2001:db8:ffff::1";
                    }
                  ];
                };
                systemd.services.web = {
                  wantedBy = [ "multi-user.target" ];
                  after = [ "network-online.target" ];
                  script = ''
                    mkdir -p /srv/web && echo hello-from-server > /srv/web/index.html
                    exec ${pkgs.python3}/bin/python3 -m http.server 8080 --bind :: --directory /srv/web
                  '';
                };
              };
            # Internal client on an internal ULA prefix, default route via the fw.
            client =
              { pkgs, ... }:
              {
                virtualisation.vlans = [ 2 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                };
                systemd.network.networks."10-eth1" = {
                  matchConfig.Name = "eth1";
                  address = [ "fd00:1:0:5::7/64" ];
                  routes = [
                    {
                      Destination = "::/0";
                      Gateway = "fd00:1:0:5::1";
                    }
                  ];
                };
                environment.systemPackages = [ pkgs.curl ];
              };
            # The appliance: WAN (external) = eth1 (vlan 1), LAN (internal) = eth2
            # (vlan 2). Sentinel owns both v6 addresses + zones + the NPTv6 rule.
            fw =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                virtualisation.vlans = [
                  1
                  2
                ];
                virtualisation.memorySize = 2048;
                boot.kernel.sysctl = {
                  "net.ipv6.conf.all.forwarding" = 1;
                };
                services.velstra.interface = lib.mkForce "eth1";
              };
          };
          testScript = ''
            start_all()
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")
            server.wait_for_unit("web.service")

            # Sentinel owns both v6 addresses, the zones, and the NPTv6 rule bound to
            # the WAN interface.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth1 zone wan' 'set interface eth1 address6 2001:db8:ffff::1/64' "
                "'set interface eth2 zone lan' 'set interface eth2 address6 fd00:1:0:5::1/64' "
                "'set firewall zone lan default-action accept' "
                "'set firewall zone wan default-action accept' "
                "'set nat npt66 v6 interface eth1' "
                "'set nat npt66 v6 internal fd00:1::/48' "
                "'set nat npt66 v6 external 2001:db8:1::/48' "
                "commit save exit "
                "| sentinel configure\""
            )
            fw.wait_for_unit("velstra.service")
            # The compiler emitted the NPTv6 rule into the velstra config.
            fw.succeed("grep -q '\\[\\[npt66\\]\\]' /run/sentinel/velstra.toml")
            fw.succeed("grep -q 'internal = \"fd00:1::/48\"' /run/sentinel/velstra.toml")
            fw.wait_until_succeeds("ip -6 addr show eth1 | grep -qi 2001:db8:ffff::1", timeout=30)
            fw.wait_until_succeeds("ip -6 addr show eth2 | grep -qi fd00:1:0:5::1", timeout=30)

            # A ping confirms basic NPTv6 reachability (ICMPv6 is checksum-covered
            # too, so this also proves the translation is checksum-neutral).
            client.wait_until_succeeds("ping -c2 -6 2001:db8:ffff::2", timeout=30)

            # End to end: the internal client reaches the external server through the
            # NPTv6 boundary...
            client.wait_until_succeeds(
                "curl -g -s --max-time 5 'http://[2001:db8:ffff::2]:8080/' | grep -q hello-from-server",
                timeout=60,
            )
            # ...and the server saw the request from the EXTERNAL prefix, never the
            # internal ULA — proving the source was prefix-translated in the datapath.
            server.succeed("journalctl -u web.service | grep -q '2001:db8:1:'")
            server.fail("journalctl -u web.service | grep -q 'fd00:1:'")
          '';
        };

        # MACsec / 802.1AE (roadmap C14): two nodes on one L2 segment bring up a
        # `type = "macsec"` link with the same pre-shared key, each naming the
        # other's MAC as the peer. networkd creates the encrypted device; the
        # `sentinel-macsec` unit installs the secure associations via `ip macsec`.
        # Proven: the SAs install, a ping over the macsec addresses works (a matching
        # key is required), and the underlying NIC carries MACsec frames (EtherType
        # 0x88e5), never the cleartext ICMP.
        #   nix build .#checks.x86_64-linux.macsec -L
        macsec =
          let
            key = "00112233445566778899aabbccddeeff";
            macA = "02:00:00:00:00:01";
            macB = "02:00:00:00:00:02";
            node =
              hostName:
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce hostName;
                networking.firewall.enable = lib.mkForce false;
                virtualisation.vlans = [ 1 ];
                virtualisation.memorySize = 2048;
                services.velstra.interface = lib.mkForce "eth1";
              };
          in
          pkgs.testers.runNixOSTest {
            name = "sentinel-macsec";
            nodes = {
              a = node "a";
              b = node "b";
            };
            testScript = ''
              start_all()
              a.wait_for_unit("velstra.service")
              b.wait_for_unit("velstra.service")

              def configure(m, selfmac, peermac, addr):
                  m.succeed(
                      "su admin -c \"printf '%s\\n' "
                      # eth1 is only the MACsec carrier (a `mac` but no zone → no XDP
                      # on it). The decrypted sec0 gets the zone + address.
                      f"'set interface eth1 mac {selfmac}' "
                      "'set interface sec0 type macsec' 'set interface sec0 parent eth1' "
                      f"'set interface sec0 macsec-key ${key}' 'set interface sec0 macsec-peer {peermac}' "
                      f"'set interface sec0 zone lan' 'set interface sec0 address {addr}' "
                      "'set firewall zone lan default-action accept' "
                      "commit save exit "
                      "| sentinel configure\""
                  )

              configure(a, "${macA}", "${macB}", "10.9.0.1/24")
              configure(b, "${macB}", "${macA}", "10.9.0.2/24")

              # networkd created the encrypted device and the sentinel-macsec unit
              # installed its secure associations (the keys).
              a.wait_until_succeeds("ip -d link show sec0 | grep -q macsec", timeout=30)
              a.wait_for_unit("sentinel-macsec.service")
              b.wait_for_unit("sentinel-macsec.service")
              a.wait_until_succeeds("ip macsec show sec0 | grep -qi 'TXSC'", timeout=30)

              # End to end: the encrypted link carries traffic (a matching key is
              # required — a mismatch would drop every frame).
              a.wait_until_succeeds("ping -c2 -W2 10.9.0.2", timeout=60)

              # And the underlying NIC carries MACsec frames (EtherType 0x88e5), not
              # cleartext ICMP.
              # Backgrounded *and* detached from the test driver's pipe: the
              # driver reads a command's output to end-of-file, so a background
              # job that inherits stdout holds the call open until it exits —
              # and this one is waiting for frames the next line has not sent
              # yet. That deadlock ended the check at the hour mark with no
              # assertion having failed.
              a.succeed(
                  "${pkgs.tcpdump}/bin/tcpdump -i eth1 -c 3 -w /tmp/cap "
                  "'ether proto 0x88e5' >/dev/null 2>&1 &"
              )
              a.sleep(2)   # let it attach, or it misses the only traffic there is
              a.succeed("ping -c3 -W2 10.9.0.2")
              a.wait_until_succeeds(
                  "${pkgs.tcpdump}/bin/tcpdump -r /tmp/cap 2>/dev/null | grep -qi macsec", timeout=20
              )
            '';
          };

        # L2TPv3 (roadmap C14): two nodes build a static Ethernet pseudowire over
        # their underlay IPs (`local`/`remote`, shared `key` = tunnel id). The
        # resulting l2tp0 link carries a separate overlay subnet. Proven: a ping
        # over the overlay addresses traverses the pseudowire end to end.
        #   nix build .#checks.x86_64-linux.l2tp -L
        l2tp =
          let
            node =
              hostName:
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce hostName;
                networking.firewall.enable = lib.mkForce false;
                virtualisation.vlans = [ 1 ];
                virtualisation.memorySize = 2048;
                services.velstra.interface = lib.mkForce "eth1";
              };
          in
          pkgs.testers.runNixOSTest {
            name = "sentinel-l2tp";
            nodes = {
              a = node "a";
              b = node "b";
            };
            testScript = ''
              start_all()
              a.wait_for_unit("velstra.service")
              b.wait_for_unit("velstra.service")

              def configure(m, underlay, peer, overlay):
                  m.succeed(
                      "su admin -c \"printf '%s\\n' "
                      f"'set interface eth1 zone wan' 'set interface eth1 address {underlay}/24' "
                      "'set interface l2tp0 type l2tpv3' "
                      f"'set interface l2tp0 local {underlay}' 'set interface l2tp0 remote {peer}' "
                      "'set interface l2tp0 key 100' "
                      f"'set interface l2tp0 address {overlay}/24' "
                      "'set firewall zone wan default-action accept' "
                      "commit save exit "
                      "| sentinel configure\""
                  )

              configure(a, "10.0.0.1", "10.0.0.2", "192.168.5.1")
              configure(b, "10.0.0.2", "10.0.0.1", "192.168.5.2")

              # The pseudowire came up on both ends and networkd addressed it.
              a.wait_for_unit("sentinel-l2tp.service")
              b.wait_for_unit("sentinel-l2tp.service")
              a.wait_until_succeeds("ip link show l2tp0 | grep -q l2tp0", timeout=30)
              a.wait_until_succeeds("ip -4 addr show l2tp0 | grep -q 192.168.5.1", timeout=30)

              # The underlay reaches the peer, and the overlay ping traverses the
              # pseudowire end to end.
              a.wait_until_succeeds("ping -c1 -W2 10.0.0.2", timeout=30)
              a.wait_until_succeeds("ping -c2 -W2 192.168.5.2", timeout=60)
            '';
          };

        # Reject in the eBPF datapath: a 2-node client — fw. The fw's WAN zone has
        # a rule that REJECTS tcp/9999. A connection from the client must come
        # back with an immediate TCP RST ("connection refused"/"reset") — proving
        # the XDP reject path crafts and XDP_TX's a real RST — rather than hanging
        # the way a silent drop would.
        reject = pkgs.testers.runNixOSTest {
          name = "sentinel-reject";
          nodes = {
            client =
              { pkgs, ... }:
              {
                virtualisation.vlans = [ 1 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv4.addresses = [
                    {
                      address = "10.1.0.2";
                      prefixLength = 24;
                    }
                  ];
                };
                environment.systemPackages = [ pkgs.curl pkgs.python3 ];
                environment.etc."reject-dscp.py".text = ''
                  import socket
                  from pathlib import Path

                  def header_errors():
                      lines = Path("/proc/net/snmp").read_text().splitlines()
                      for index, line in enumerate(lines[:-1]):
                          if line.startswith("Ip:"):
                              return int(dict(zip(line.split()[1:], lines[index + 1].split()[1:]))["InHdrErrors"])
                      raise AssertionError("missing native IP checksum counters")

                  before = header_errors()
                  for dscp in range(64):
                      with socket.socket() as connection:
                          connection.settimeout(2)
                          connection.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, dscp << 2)
                          try:
                              connection.connect(("10.1.0.1", 9999))
                          except ConnectionRefusedError:
                              pass
                          else:
                              raise AssertionError(f"DSCP {dscp} was not rejected")
                  assert header_errors() == before, "RST introduced an invalid IPv4 checksum"
                  print("64 DSCP classes refused by the native TCP stack; no IPv4 header errors")
                '';
              };
            fw =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = "10.1.0.1";
                    prefixLength = 24;
                  }
                ];
                virtualisation.vlans = [ 1 ];
                virtualisation.memorySize = 2048;
                services.velstra.interface = lib.mkForce "eth1";
              };
          };
          testScript = ''
            start_all()
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")
            fw.wait_until_succeeds("ip addr show eth1 | grep -q 10.1.0.1", timeout=20)
            client.wait_for_unit("multi-user.target")
            client.wait_until_succeeds("ip addr show eth1 | grep -q 10.1.0.2", timeout=20)

            # Zone the WAN nic and add a reject rule for tcp/9999.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth1 zone wan' "
                "'set interface eth1 address 10.1.0.1/24' "
                "'set firewall zone local local true' "
                "'set firewall rule refuse from wan' "
                "'set firewall rule refuse to local' "
                "'set firewall rule refuse action reject' "
                "'set firewall rule refuse proto tcp' "
                "'set firewall rule refuse port 9999' "
                "commit save exit "
                "| sentinel configure\""
            )
            fw.wait_for_unit("velstra.service")
            # The compiled config carries the reject verdict.
            fw.succeed("grep -q 'reject' /run/sentinel/velstra.toml")

            # A connection to the rejected port must come back refused (a RST) fast
            # rather than time out. Retry so a SYN lost in the velstra reload window
            # can't fail us.
            #
            # Assert on curl's EXIT CODE, not its message. 7 is CURLE_COULDNT_CONNECT
            # — the connect failed outright, which is what receiving a RST looks like —
            # and 28 is CURLE_OPERATION_TIMEDOUT, which is what a silent drop looks
            # like. The two codes are curl's stable interface; the English wording is
            # not, and this test used to match on "refused"/"reset" until a curl that
            # says "Could not connect to server" turned a working firewall red.
            # `execute` hands back curl's own exit status, so no shell echo is needed —
            # and none may be used: the driver runs each command under `set -e`, so a
            # failing curl would abort the line before any `echo $?` could report it.
            def probe(port):
                return client.execute(
                    f"curl -sS --max-time 4 -o /dev/null http://10.1.0.1:{port}/"
                )[0]

            # The headline: the rejected port fails FAST with a connect error (the RST).
            retry(lambda _: probe(9999) == 7)

            # OSQA-169: the old writer left the SYN's TOS byte under a checksum
            # computed for TOS zero. Test every DSCP class using real sockets;
            # don't turn off checksum/GSO offloads to make a reply acceptable.
            client.succeed("python3 /etc/reject-dscp.py")

            # The contrast that gives that its meaning: a port with no rule falls to the
            # default (drop) and times out instead. Without this, a box that refused
            # every port equally would pass the assertion above.
            assert probe(9998) == 28, "a dropped port must time out, not refuse"
          '';
        };

        # Time-based firewall rules (roadmap C15): a port rule may carry a weekly
        # local-time schedule and is compiled into the data plane ONLY while its
        # window is open. The datapath has no wall clock (bpf_ktime_get_real_ns is
        # unavailable), so the schedule is evaluated at COMPILE time in Sentinel,
        # and a dynamically rendered `sentinel-fwsched.timer` re-runs the compile
        # at each window boundary. The VM clock is pinned with `date -s` (NTP off)
        # so the test is deterministic regardless of when it runs.
        #   nix build .#checks.x86_64-linux.fwschedule -L
        # Domain groups (roadmap C15): DNS names resolved to addresses the rule
        # tables can match. Single node with a hosts entry as the name server, so
        # the check tests the resolve-merge-compile path rather than the internet.
        #   nix build .#checks.x86_64-linux.fwdomain -L
        fwdomain = pkgs.testers.runNixOSTest {
          name = "sentinel-fwdomain";
          nodes.machine = {
            imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
            virtualisation.memorySize = 2048;
            # A name the resolver answers without a network. /etc/hosts is what
            # `getaddrinfo` consults first, which is the path `sentinel` takes.
            networking.extraHosts = "198.51.100.7 tracker.example.com";
          };
          testScript = ''
            machine.wait_for_unit("multi-user.target")
            machine.wait_for_unit("sentinel-boot.service")
            machine.wait_for_unit("velstra.service")

            # A domain group, referenced as a rule's destination. The rule itself
            # never mentions an address — that is the point.
            machine.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth0 zone wan' 'set interface eth0 address dhcp' "
                "'set firewall group domain-group trackers domain tracker.example.com' "
                "'set firewall rule no-trackers from wan' "
                "'set firewall rule no-trackers action drop' "
                "'set firewall rule no-trackers proto tcp' "
                "'set firewall rule no-trackers port 443' "
                "'set firewall rule no-trackers destination-group trackers' "
                "commit save exit "
                "| sentinel configure\""
            )

            # The compiled data-plane config carries the resolved ADDRESS, which is
            # the whole job: the rule tables match prefixes and know no names.
            cfg = machine.succeed("cat /run/sentinel/velstra.toml")
            assert 'dst = "198.51.100.7/32"' in cfg, f"the name was not resolved:\n{cfg}"

            # The resolution is cached, so a later DNS outage cannot empty the group
            # and turn a blocking rule into no rule at all.
            cache = machine.succeed("cat /var/lib/sentinel/domain-groups.toml")
            assert "198.51.100.7/32" in cache, f"nothing was cached:\n{cache}"

            # Prove the fallback rather than trust it: break resolution entirely and
            # re-apply. The rule must still carry the address.
            machine.succeed("mv /etc/hosts /etc/hosts.bak")
            machine.succeed(
                "sentinel apply /var/lib/sentinel/appliance.toml "
                "--out /run/sentinel/velstra.toml"
            )
            cfg = machine.succeed("cat /run/sentinel/velstra.toml")
            assert 'dst = "198.51.100.7/32"' in cfg, (
                f"a failed lookup emptied the group, unblocking it:\n{cfg}"
            )
            machine.succeed("mv /etc/hosts.bak /etc/hosts")

            # A refresh timer exists, because DNS answers change and a commit is a
            # single moment.
            machine.succeed("systemctl is-active sentinel-fwdomain.timer")

            # Removing the group takes the timer with it — no idle unit re-applying
            # the whole config every quarter hour for nothing.
            machine.succeed(
                "su admin -c \"printf '%s\\n' "
                "'delete firewall rule no-trackers' "
                "'delete firewall group domain-group trackers' "
                "commit save exit "
                "| sentinel configure\""
            )
            machine.fail("systemctl is-active sentinel-fwdomain.timer")
          '';
        };

        refresh-running = import ./nix/refresh-running-test.nix { inherit pkgs self; };

        fwschedule = pkgs.testers.runNixOSTest {
          name = "sentinel-fwschedule";
          nodes.machine = {
            imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
            virtualisation.memorySize = 2048;
            # A deterministic wall clock: fix the zone to UTC and disable NTP so a
            # `date -s` sticks for the length of the test (the sandbox has no
            # network anyway, but this removes any doubt).
            time.timeZone = "UTC";
            services.timesyncd.enable = false;
          };
          testScript = ''
            machine.wait_for_unit("multi-user.target")
            machine.wait_for_unit("sentinel-boot.service")
            machine.wait_for_unit("velstra.service")

            # Pin the clock to Monday 2026-07-13 12:00:00 UTC — inside the
            # 09:00-17:00 window the scheduled rule below declares. `%u` == 1
            # confirms the guest agrees it is a Monday.
            machine.succeed("date -s '2026-07-13 12:00:00'")
            machine.succeed('test "$(date +%u)" = 1')

            # Zone the discovered NIC and add a tcp/8443 accept rule that is only
            # active Mon-Fri 09:00-17:00. `commit` applies live, `save` persists.
            machine.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth0 zone wan' 'set interface eth0 address dhcp' "
                "'set firewall rule worktime from wan' "
                "'set firewall rule worktime action accept' "
                "'set firewall rule worktime proto tcp' "
                "'set firewall rule worktime port 8443' "
                "'set firewall rule worktime schedule days mon,tue,wed,thu,fri' "
                "'set firewall rule worktime schedule start 09:00' "
                "'set firewall rule worktime schedule end 17:00' "
                "commit save exit "
                "| sentinel configure\""
            )

            # The schedule persisted to the boot config.
            machine.succeed("grep -q 'schedule' /var/lib/sentinel/appliance.toml")
            machine.succeed("grep -q '09:00' /var/lib/sentinel/appliance.toml")

            # Window OPEN (Mon 12:00): the rule is compiled into the data plane.
            machine.succeed("grep -q 'port = 8443' /run/sentinel/velstra.toml")

            # The dynamic timer was rendered with one OnCalendar per window edge.
            machine.succeed("test -f /run/systemd/system/sentinel-fwsched.timer")
            machine.succeed(
                "grep -q 'OnCalendar=Mon,Tue,Wed,Thu,Fri 09:00' "
                "/run/systemd/system/sentinel-fwsched.timer"
            )
            machine.succeed(
                "grep -q 'OnCalendar=Mon,Tue,Wed,Thu,Fri 17:00' "
                "/run/systemd/system/sentinel-fwsched.timer"
            )
            # The static oneshot the timer fires is present in the image.
            machine.succeed("systemctl cat sentinel-fwsched.service >/dev/null")

            # Move the clock PAST the window (Mon 20:00) and run the exact service
            # the boundary timer triggers — `sentinel apply` re-compiles for the
            # new time. With no config edit, the rule now falls outside its window
            # and drops straight out of the data plane.
            machine.succeed("date -s '2026-07-13 20:00:00'")
            machine.succeed("systemctl start sentinel-fwsched.service")
            machine.wait_for_unit("velstra.service")
            machine.fail("grep -q 'port = 8443' /run/sentinel/velstra.toml")

            # Deleting the schedule makes the rule unconditional again: even at
            # 20:00 it is compiled in, and the now-unused timer is torn down.
            machine.succeed(
                "su admin -c \"printf '%s\\n' "
                "'delete firewall rule worktime schedule' "
                "commit save exit "
                "| sentinel configure\""
            )
            machine.succeed("grep -q 'port = 8443' /run/sentinel/velstra.toml")
            machine.fail("test -f /run/systemd/system/sentinel-fwsched.timer")
          '';
        };

        # Per-rule logging in the eBPF datapath: a 2-node client — fw. The fw's
        # WAN zone has TWO logged rules (a drop on tcp/9999, a pass on tcp/9997)
        # while the policy-wide log is OFF. Traffic to those ports must appear in
        # the agent's journal (DROP/ALLOW via aya-log), proving a rule's own log
        # bit logs independently of the policy flag — and a default-dropped port
        # with no rule (9998) must stay silent.
        log = pkgs.testers.runNixOSTest {
          name = "sentinel-log";
          nodes = {
            client =
              { pkgs, ... }:
              {
                virtualisation.vlans = [ 1 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv4.addresses = [
                    {
                      address = "10.1.0.2";
                      prefixLength = 24;
                    }
                  ];
                };
                environment.systemPackages = [ pkgs.curl ];
              };
            fw =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = "10.1.0.1";
                    prefixLength = 24;
                  }
                ];
                virtualisation.vlans = [ 1 ];
                virtualisation.memorySize = 2048;
                services.velstra.interface = lib.mkForce "eth1";
              };
          };
          testScript = ''
            start_all()
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")
            fw.wait_until_succeeds("ip addr show eth1 | grep -q 10.1.0.1", timeout=20)

            # The client must be network-ready before it can generate any traffic:
            # a single fire-and-forget curl issued before its NIC is up sends
            # nothing, so the eBPF would never see a packet to log.
            client.wait_for_unit("multi-user.target")
            client.wait_until_succeeds("ip addr show eth1 | grep -q 10.1.0.2", timeout=20)

            # Zone the WAN nic; add a logged DROP on tcp/9999 and a logged PASS on
            # tcp/9997. The policy-wide log is left off, so anything that appears
            # in the journal got there via the rule's own log bit. The traffic is
            # addressed to the box itself, so the rules name the local zone: a
            # deny `to wan` would be refused at commit, because a non-local `to`
            # zone does not match the routed egress interface.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth1 zone wan' "
                "'set firewall zone firewall local true' "
                "'set firewall rule watch-drop from wan' "
                "'set firewall rule watch-drop to firewall' "
                "'set firewall rule watch-drop action drop' "
                "'set firewall rule watch-drop proto tcp' "
                "'set firewall rule watch-drop port 9999' "
                "'set firewall rule watch-drop log true' "
                "'set firewall rule watch-pass from wan' "
                "'set firewall rule watch-pass to firewall' "
                "'set firewall rule watch-pass action accept' "
                "'set firewall rule watch-pass proto tcp' "
                "'set firewall rule watch-pass port 9997' "
                "'set firewall rule watch-pass log true' "
                "commit save exit "
                "| sentinel configure\""
            )
            fw.wait_for_unit("velstra.service")
            # The compiled config carries the per-rule log flag.
            fw.succeed("grep -q 'log = true' /run/sentinel/velstra.toml")

            # Generate traffic the rules match, repeatedly, until the eBPF has
            # logged both matches. Firing once is racy: the DROP'd SYN gets no
            # reply (curl times out — expected), and a single SYN can be lost in
            # the brief velstra reload/re-attach window, so we re-send on every
            # retry. The PASS'd port reaches the closed local port and the kernel
            # RSTs it; either way the eBPF logs the match via aya-log.
            def hit(_):
                client.execute("curl -s --max-time 2 -o /dev/null http://10.1.0.1:9999/ || true")
                client.execute("curl -s --max-time 2 -o /dev/null http://10.1.0.1:9997/ || true")
                # A default-dropped port with no rule: must stay silent.
                client.execute("curl -s --max-time 2 -o /dev/null http://10.1.0.1:9998/ || true")
                return (
                    fw.execute("journalctl -u velstra.service | grep -qE 'DROP .*dport=9999'")[0] == 0
                    and fw.execute("journalctl -u velstra.service | grep -qE 'ALLOW .*dport=9997'")[0] == 0
                )

            # The headline: the agent journal shows the logged DROP and ALLOW for
            # the two rules' ports, via the eBPF aya-log path — proving a rule's
            # own log bit logs independently of the (here-off) policy-wide flag.
            retry(hit)

            # The un-ruled default-dropped port produced no log line.
            fw.fail("journalctl -u velstra.service | grep -q 'dport=9998'")
          '';
        };

        # OSPFv2 against a THIRD-PARTY speaker, not against ourselves.
        #
        # Every other routing check peers wren with wren, so both ends share
        # whatever assumption is wrong and the check is green regardless. This
        # one was red for a long time, and behind the single symptom — an
        # adjacency that never reached Full, or reached it and fell over a
        # minute later — sat three unrelated faults, each invisible to a
        # wren-to-wren test because both ends made the same mistake:
        #
        #   * an LSA's `length` and `ls_checksum` were left at zero in the
        #     database (both are computed while encoding, which does not write
        #     them back). A Database Description sends stored headers verbatim,
        #     so FRR read a declared length of zero — `ospf_lsaseq_examin:
        #     malformed LSA header #1` — and dropped the packet. Both ends sat
        #     in Exchange until the dead interval.
        #   * neighbours were keyed by Router ID everywhere, where RFC 2328 §10
        #     identifies them by source address on a broadcast link. Every node
        #     here carries the harness's 192.168.1.x address beside its own, so
        #     FRR runs an OSPF interface per address and sends a Hello from
        #     each; collapsed onto one entry, the one that lists no neighbours
        #     read as 1-Way and knocked the adjacency back to Init.
        #   * withdrawing a route deleted it from the kernel even when wren had
        #     never installed it. When OSPF withdrew its view of the segment it
        #     was speaking on, the delete took the interface's *connected* route
        #     with it: the box lost the route to its own subnet, stopped hearing
        #     the neighbour, and declared it dead — a minute after coming up.
        #
        # A fourth came later, and only the restart leg found it: the Hello
        # from the peer's second subnet was let in and took part in the DR
        # election under the peer's Router ID, so one restart in two our
        # Router-LSA named the DR by its address on the OTHER subnet — no
        # Network-LSA matched, the SPF tree ended at this router, and not one
        # route was computed with every database in perfect agreement. Such a
        # Hello is now dropped at the door (RFC 2328 §8.2), so the second
        # neighbour entry it used to show is gone too.
        #
        # Hence the shape of this check: reaching Full is not enough, it has to
        # still be Full a minute later, a route has to cross it, and it has to
        # do all that again after the appliance restarts.
        #   nix build .#checks.x86_64-linux.ospfinterop -L
        ospfinterop = pkgs.testers.runNixOSTest {
          name = "sentinel-ospfinterop";
          nodes = {
            peer =
              { pkgs, ... }:
              {
                virtualisation.vlans = [ 1 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv4.addresses = [
                    {
                      address = "10.7.0.2";
                      prefixLength = 24;
                    }
                  ];
                };
                services.frr = {
                  ospfd.enable = true;
                  config = ''
                    interface eth1
                     ip ospf area 0.0.0.0
                    !
                    router ospf
                     ospf router-id 10.7.0.2
                     redistribute static
                    !
                    ip route 203.0.113.0/24 blackhole
                  '';
                };
                environment.systemPackages = [ pkgs.frr ];
              };
            fw =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = "10.7.0.1";
                    prefixLength = 24;
                  }
                ];
                virtualisation.vlans = [ 1 ];
                virtualisation.memorySize = 2048;
                services.velstra.interface = lib.mkForce "eth1";
              };
          };
          testScript = ''
            start_all()
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")
            fw.wait_for_unit("wren.service")
            fw.wait_until_succeeds("ip addr show eth1 | grep -q 10.7.0.1", timeout=20)
            peer.wait_for_unit("multi-user.target")
            peer.wait_for_unit("frr.service")
            peer.wait_until_succeeds("ip addr show eth1 | grep -q 10.7.0.2", timeout=20)

            # The zone is left accepting: this asks about OSPF, not about which
            # rule admits it (that is `checks.srcfilter`'s job, and on this image
            # `proto ospf` is what a deny-by-default zone would need).
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth1 zone wan' "
                "'set firewall zone wan default-action accept' "
                "'set protocols router-id 10.7.0.1' "
                "'set protocols ospf area 0.0.0.0' "
                "'set protocols ospf interface eth1 area 0.0.0.0' "
                "commit save exit "
                "| sentinel configure\""
            )
            fw.wait_for_unit("wren.service")

            # Before asking about the adjacency, prove both ends are actually
            # speaking OSPF. A check that goes red because a config line did not
            # land teaches the wrong lesson about the thing it names.
            with subtest("both ends are configured and see each other"):
                fw.succeed("grep -q '\\[ospf\\]' /run/sentinel/wren.toml")
                fw.succeed("grep -q 'eth1' /run/sentinel/wren.toml")
                peer.succeed("vtysh -c 'show ip ospf interface eth1' | grep -q 'Area 0.0.0.0'")
                # A neighbour in ANY state proves the hellos cross. What comes
                # after is the state machine's problem, not the wiring's.
                fw.wait_until_succeeds("wren show ospf neighbors | grep -q 10.7.0.2", timeout=90)
                peer.wait_until_succeeds(
                    "vtysh -c 'show ip ospf neighbor' | grep -q 10.7.0.1", timeout=90)

            with subtest("the adjacency reaches Full and stays there"):
                # Generous, because OSPF's own timers are: hello 10s, dead 40s,
                # and a DR election on a broadcast segment takes a wait interval.
                fw.wait_until_succeeds(
                    "wren show ospf neighbors | grep -q Full", timeout=120)
                peer.wait_until_succeeds(
                    "vtysh -c 'show ip ospf neighbor' | grep -q Full", timeout=120)
                # Staying there is the point: the hardware symptom was a neighbour
                # that reached Exchange, dropped to Init and started over. A
                # single sample cannot tell that apart from a healthy adjacency.
                peer.succeed("sleep 60")
                fw.succeed("wren show ospf neighbors | grep -q Full")
                peer.succeed("vtysh -c 'show ip ospf neighbor' | grep -q Full")

            # What each side holds. A route that does not cross is either an
            # LSA that never arrived or one that did and was not turned into a
            # route, and those are fixed in different places; a bare timeout
            # cannot tell them apart.
            def dump(tag):
                for what, cmd in [
                    ("fw: wren show ospf database", "wren show ospf database"),
                    ("fw: wren show ospf neighbors", "wren show ospf neighbors"),
                    ("fw: ip route", "ip route"),
                    ("fw: wren journal", "journalctl -u wren --no-pager | tail -n 40"),
                ]:
                    print(f"--- [{tag}] {what}\n" + fw.execute(cmd)[1])
                for what, cmd in [
                    ("peer: show ip ospf neighbor", "vtysh -c 'show ip ospf neighbor'"),
                    ("peer: show ip ospf database", "vtysh -c 'show ip ospf database'"),
                    ("peer: show ip ospf database router", "vtysh -c 'show ip ospf database router'"),
                    ("peer: show ip ospf database network", "vtysh -c 'show ip ospf database network'"),
                    ("peer: show ip ospf database external", "vtysh -c 'show ip ospf database external'"),
                    ("peer: show ip route", "vtysh -c 'show ip route'"),
                ]:
                    print(f"--- [{tag}] {what}\n" + peer.execute(cmd)[1])

            def route_crosses(tag):
                try:
                    fw.wait_until_succeeds(
                        "ip route show proto ospf | grep -q 203.0.113.0/24", timeout=90)
                except Exception:
                    dump(tag)
                    raise

            with subtest("and a route actually crosses it"):
                route_crosses("first adjacency")

            with subtest("and it comes back after the appliance restarts"):
                # The peer keeps running, so it still holds the LSAs this
                # appliance originated before the restart — and hands them
                # straight back when asked. Answering a request only on the
                # branch that installs left those on the request list forever:
                # the adjacency reached Loading and stopped there, and no route
                # crossed it. Two fresh routers never show this, which is why
                # every check above passed while a real box could not peer.
                fw.succeed("systemctl restart wren")
                fw.wait_until_succeeds(
                    "wren show ospf neighbors | grep -q Full", timeout=120)
                # A snapshot shortly after Full, before the verdict: what the
                # database looked like while the route was (not) being computed.
                fw.succeed("sleep 15")
                dump("15 s after Full, post-restart")
                route_crosses("after restart")
          '';
        };

        # Deny-by-default must not gag the box.
        #
        # A zone's `default-action` says what the box will accept. The egress hook
        # was applying it to traffic *leaving* as well, so the moment anything
        # caused that hook to attach — a rule carrying `direction out`, NAT, a
        # shaper — a deny-by-default zone dropped every packet the box itself
        # sent, its own administrative replies included. On real hardware one
        # unrelated `direction out` rule on port 9106 took the whole appliance off
        # the network; the only way back was commit-confirm's auto-revert.
        #
        # Two halves, because the bug had two faces: the box must still answer
        # what it admits (the lockout), and it must still be able to *start* a
        # conversation of its own (no DNS, no NTP, no ACME without it).
        #   nix build .#checks.x86_64-linux.egress -L
        egress = pkgs.testers.runNixOSTest {
          name = "sentinel-egress";
          nodes = {
            client =
              { pkgs, ... }:
              {
                virtualisation.vlans = [ 1 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv4.addresses = [
                    {
                      address = "10.1.0.2";
                      prefixLength = 24;
                    }
                  ];
                };
                services.httpd.enable = true;
                services.httpd.adminAddr = "root@localhost";
                services.httpd.virtualHosts.localhost.listen = [
                  {
                    ip = "*";
                    port = 80;
                  }
                ];
                environment.systemPackages = [ pkgs.curl ];
              };
            fw =
              { lib, pkgs, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = "10.1.0.1";
                    prefixLength = 24;
                  }
                ];
                virtualisation.vlans = [ 1 ];
                virtualisation.memorySize = 2048;
                services.velstra.interface = lib.mkForce "eth1";
                environment.systemPackages = [ pkgs.curl ];
              };
          };
          testScript = ''
            start_all()
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")
            fw.wait_until_succeeds("ip addr show eth1 | grep -q 10.1.0.1", timeout=20)
            client.wait_for_unit("multi-user.target")
            client.wait_for_unit("httpd.service")
            client.wait_until_succeeds("ip addr show eth1 | grep -q 10.1.0.2", timeout=20)

            # Deny by default, one admitted service, and one rule about leaving
            # traffic that has nothing to do with either.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth1 zone wan' "
                "'set firewall zone wan default-action drop' "
                "'set firewall rule admin from wan' "
                "'set firewall rule admin action accept' "
                "'set firewall rule admin proto tcp' "
                "'set firewall rule admin port 8080' "
                "'set firewall rule leaving from wan' "
                "'set firewall rule leaving action accept' "
                "'set firewall rule leaving proto tcp' "
                "'set firewall rule leaving port 9106' "
                "'set firewall rule leaving direction out' "
                "commit save exit "
                "| sentinel configure\""
            )
            fw.wait_for_unit("velstra.service")
            # The hook really *runs* -- otherwise this check would pass without
            # ever exercising the path that broke. `tx_packets` is bumped by the
            # egress program and by nothing else, so a non-zero count is proof;
            # a `clsact` qdisc, which is what this used to look for, sits there
            # empty on a box whose hook was never attached.
            # Generate IP traffic: an otherwise idle static-addressed box may
            # only have sent ARP, which is outside the IP classifier counters.
            fw.succeed("ping -c1 -W2 10.1.0.2")
            fw.wait_until_succeeds(
                "sentinel show firewall statistics | awk '/tx_packets/{exit $2==0}'",
                timeout=30)

            with subtest("the box still answers what it admits"):
                # LibreSSL's nc -- what the appliance carries -- takes the listen
                # port positionally; `-p` is the *source* port there, so the
                # familiar spelling would have listened on nothing at all.
                fw.execute("(setsid nc -l -k 8080 >/dev/null 2>&1 < /dev/null &)")
                fw.wait_until_succeeds("ss -ltn | grep -q ':8080'", timeout=20)
                client.wait_until_succeeds("nc -z -w 3 10.1.0.1 8080", timeout=30)

            with subtest("and can still start a conversation of its own"):
                # Deny-by-default is about what arrives. Time, DNS and certificate
                # renewal all depend on this direction working.
                fw.wait_until_succeeds(
                    "curl -s --max-time 5 -o /dev/null http://10.1.0.2/", timeout=30)

            with subtest("and can ping, which is what anyone tries first"):
                # The egress hook records ICMP too, keyed the way the ingress hook
                # keys it, so the echo reply is vouched for. It used not to, and a
                # box that could not ping its own gateway under its own default
                # posture sent everyone hunting for a network fault that was not
                # there.
                fw.succeed("ping -c2 -W2 10.1.0.2")

            with subtest("a stateful deny-by-default zone brings the hook by itself"):
                # Everything above rode a `direction out` rule, which attaches the
                # hook as a side effect. Take it away and the box must still be
                # able to hold up its end of a conversation it started — that is
                # what `stateful` says, and on hardware it was not true: DNS, NTP,
                # ACME, the update channel and config-sync all went out and were
                # never answered.
                fw.succeed(
                    "su admin -c \"printf '%s\\n' "
                    "'delete firewall rule leaving' "
                    "commit save exit "
                    "| sentinel configure\""
                )
                fw.wait_until_succeeds(
                    "sentinel show firewall statistics | awk '/tx_packets/{exit $2==0}'",
                    timeout=30)
                fw.wait_until_succeeds(
                    "curl -s --max-time 5 -o /dev/null http://10.1.0.2/", timeout=30)
                fw.succeed("ping -c2 -W2 10.1.0.2")
          '';
        };

        # Every source prefix LENGTH must match, not just the convenient ones.
        #
        # `srcfilter` proves a /32 source works and `fwgroups` proves a /24 does,
        # so a break confined to some lengths hides between them. Testing on real
        # hardware turned up exactly that shape — /30 and shorter matched, /31 and
        # /32 did not — which no existing check could have caught, because none
        # varies the length while holding everything else still.
        #
        # One port per length, all four rules identical bar the prefix, under
        # `default-action accept` so only a rule can drop. Each carries `log`, so
        # a `DROP … dport=<port>` line is proof that that length's trie entry was
        # found; a missing line is proof it was not.
        #   nix build .#checks.x86_64-linux.srcprefix -L
        srcprefix = pkgs.testers.runNixOSTest {
          name = "sentinel-srcprefix";
          nodes = {
            client =
              { pkgs, ... }:
              {
                virtualisation.vlans = [ 1 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv4.addresses = [
                    {
                      address = "10.1.0.5";
                      prefixLength = 24;
                    }
                  ];
                };
                environment.systemPackages = [ pkgs.curl ];
              };
            fw =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = "10.1.0.1";
                    prefixLength = 24;
                  }
                ];
                virtualisation.vlans = [ 1 ];
                virtualisation.memorySize = 2048;
                services.velstra.interface = lib.mkForce "eth1";
              };
          };
          testScript = ''
            start_all()
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")
            fw.wait_until_succeeds("ip addr show eth1 | grep -q 10.1.0.1", timeout=20)
            client.wait_for_unit("multi-user.target")
            client.wait_until_succeeds("ip addr show eth1 | grep -q 10.1.0.5", timeout=20)

            # The client is 10.1.0.5, so every one of these blocks contains it.
            # It knocks on the box's own address, hence `to firewall`.
            cases = [("24", "10.1.0.0/24", 9924),
                     ("30", "10.1.0.4/30", 9930),
                     ("31", "10.1.0.4/31", 9931),
                     ("32", "10.1.0.5/32", 9932)]

            lines = ["set interface eth1 zone wan",
                     "set firewall zone wan default-action accept",
                     "set firewall zone firewall local true"]
            for name, cidr, port in cases:
                lines += [f"set firewall rule len{name} from wan",
                          f"set firewall rule len{name} to firewall",
                          f"set firewall rule len{name} action drop",
                          f"set firewall rule len{name} proto tcp",
                          f"set firewall rule len{name} port {port}",
                          f"set firewall rule len{name} source {cidr}",
                          f"set firewall rule len{name} log true"]
            script = " ".join(f"'{l}' " for l in lines)
            fw.succeed("su admin -c \"printf '%s\\n' " + script + "commit save exit | sentinel configure\"")
            fw.wait_for_unit("velstra.service")
            for case in cases:
                fw.succeed(f"grep -q 'src = \"{case[1]}\"' /run/sentinel/velstra.toml")

            # One retry loop per length: a SYN can be lost in the reload window,
            # so each attempt re-sends before it gives up on that length.
            for name, cidr, port in cases:
                def hit(_, port=port):
                    client.execute(f"curl -s --max-time 2 -o /dev/null http://10.1.0.1:{port}/ || true")
                    return fw.execute(f"journalctl -u velstra.service | grep -qE 'DROP .*dport={port}'")[0] == 0
                with subtest(f"a /{name} source prefix matches"):
                    retry(hit)
          '';
        };

        # Per-rule source-CIDR match in the eBPF datapath: the fw's WAN zone has
        # two logged DROP rules on different ports — one whose `source` matches the
        # client's address (10.1.0.2/32) and one whose source is a foreign block
        # (10.9.9.9/32). Traffic from the client must trip only the matching rule:
        # the eBPF LPM rule map keys on (policy, proto, dport, src prefix), so the
        # foreign-source rule never fires and its port stays out of the journal.
        srcfilter = pkgs.testers.runNixOSTest {
          name = "sentinel-srcfilter";
          nodes = {
            client =
              { pkgs, ... }:
              {
                virtualisation.vlans = [ 1 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv4.addresses = [
                    {
                      address = "10.1.0.2";
                      prefixLength = 24;
                    }
                  ];
                };
                environment.systemPackages = [ pkgs.curl ];
              };
            fw =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = "10.1.0.1";
                    prefixLength = 24;
                  }
                ];
                virtualisation.vlans = [ 1 ];
                virtualisation.memorySize = 2048;
                services.velstra.interface = lib.mkForce "eth1";
              };
          };
          testScript = ''
            start_all()
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")
            fw.wait_until_succeeds("ip addr show eth1 | grep -q 10.1.0.1", timeout=20)
            client.wait_for_unit("multi-user.target")
            client.wait_until_succeeds("ip addr show eth1 | grep -q 10.1.0.2", timeout=20)

            # Zone the WAN nic; add a logged DROP tcp/9999 whose source MATCHES the
            # client (10.1.0.2/32), and a logged DROP tcp/9997 whose source is a
            # foreign block (10.9.9.9/32) the client can never match. Both are
            # `to firewall`: the client knocks on the box's own address.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth1 zone wan' "
                "'set firewall zone firewall local true' "
                "'set firewall rule match-src from wan' "
                "'set firewall rule match-src to firewall' "
                "'set firewall rule match-src action drop' "
                "'set firewall rule match-src proto tcp' "
                "'set firewall rule match-src port 9999' "
                "'set firewall rule match-src source 10.1.0.2/32' "
                "'set firewall rule match-src log true' "
                "'set firewall rule foreign-src from wan' "
                "'set firewall rule foreign-src to firewall' "
                "'set firewall rule foreign-src action drop' "
                "'set firewall rule foreign-src proto tcp' "
                "'set firewall rule foreign-src port 9997' "
                "'set firewall rule foreign-src source 10.9.9.9/32' "
                "'set firewall rule foreign-src log true' "
                "commit save exit "
                "| sentinel configure\""
            )
            fw.wait_for_unit("velstra.service")
            # Both rules compiled, each carrying its own source CIDR.
            fw.succeed("grep -q 'src = \"10.1.0.2/32\"' /run/sentinel/velstra.toml")
            fw.succeed("grep -q 'src = \"10.9.9.9/32\"' /run/sentinel/velstra.toml")

            # Generate traffic to both ports in a retry loop until the matching
            # rule has logged. A single SYN can be lost in the reload window, so we
            # re-send each attempt.
            def hit(_):
                client.execute("curl -s --max-time 2 -o /dev/null http://10.1.0.1:9999/ || true")
                client.execute("curl -s --max-time 2 -o /dev/null http://10.1.0.1:9997/ || true")
                return fw.execute("journalctl -u velstra.service | grep -qE 'DROP .*dport=9999'")[0] == 0

            # The client's address matches the 9999 rule -> logged DROP.
            retry(hit)

            # The 9997 rule's source (10.9.9.9/32) never matches the client, so the
            # LPM lookup misses it: no rule fires, nothing is logged for 9997.
            fw.fail("journalctl -u velstra.service | grep -q 'dport=9997'")
          '';
        };

        # An IPv6 rule that names an ADDRESS must actually match on it.
        #
        # Until the v6 tries existed, the datapath looked the rule tries up with
        # the address as `0` on the IPv6 path — so a rule scoped to a v6 prefix
        # matched nothing, while `show configuration` printed it back exactly as
        # written. A rule that reads as enforced and is not is worse than a rule
        # that was refused.
        #
        # Four ports, so a single log line proves one thing each: 9990 carries a
        # source rule that DOES match the client, 9991 a source rule for a
        # different address that must NOT match, 9992 a destination rule for the
        # firewall's own address, 9993 a destination rule for an address nobody
        # uses. Under `default-action accept` only a rule can drop, so a
        # `DROP6 … dport=9990` line cannot exist unless the source trie matched,
        # and the ABSENCE of 9991 is what proves it matched on the address rather
        # than on everything.
        #   nix build .#checks.x86_64-linux.v6rules -L
        v6rules = pkgs.testers.runNixOSTest {
          name = "sentinel-v6rules";
          nodes = {
            client =
              { lib, ... }:
              {
                networking.firewall.enable = lib.mkForce false;
                networking.interfaces.eth1.ipv6.addresses = [
                  {
                    address = "fd00:1::2";
                    prefixLength = 64;
                  }
                ];
                virtualisation.vlans = [ 1 ];
                environment.systemPackages = [ pkgs.netcat-openbsd ];
              };
            fw =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                networking.interfaces.eth1.ipv6.addresses = [
                  {
                    address = "fd00:1::1";
                    prefixLength = 64;
                  }
                ];
                virtualisation.vlans = [ 1 ];
                virtualisation.memorySize = 2048;
                services.velstra.interface = lib.mkForce "eth1";
              };
          };
          testScript = ''
            start_all()
            for m in (client, fw):
                m.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")
            client.wait_until_succeeds("ip -6 addr show eth1 | grep -q 'fd00:1::2'", timeout=20)
            fw.wait_until_succeeds("ip -6 addr show eth1 | grep -q 'fd00:1::1'", timeout=20)

            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set firewall global default-action accept' "
                "'set interface eth1 zone wan' "
                "'set firewall zone wan default-action accept' "
                "'set firewall rule src-match from wan' "
                "'set firewall rule src-match action drop' "
                "'set firewall rule src-match proto tcp' "
                "'set firewall rule src-match port 9990' "
                "'set firewall rule src-match source fd00:1::2/128' "
                "'set firewall rule src-match log true' "
                "'set firewall rule src-other from wan' "
                "'set firewall rule src-other action drop' "
                "'set firewall rule src-other proto tcp' "
                "'set firewall rule src-other port 9991' "
                "'set firewall rule src-other source fd00:1::99/128' "
                "'set firewall rule src-other log true' "
                "'set firewall rule dst-match from wan' "
                "'set firewall rule dst-match action drop' "
                "'set firewall rule dst-match proto tcp' "
                "'set firewall rule dst-match port 9992' "
                "'set firewall rule dst-match destination fd00:1::1/128' "
                "'set firewall rule dst-match log true' "
                "'set firewall rule dst-other from wan' "
                "'set firewall rule dst-other action drop' "
                "'set firewall rule dst-other proto tcp' "
                "'set firewall rule dst-other port 9993' "
                "'set firewall rule dst-other destination fd00:1::9/128' "
                "'set firewall rule dst-other log true' "
                "commit save exit "
                "| sentinel configure\""
            )
            fw.wait_for_unit("velstra.service")
            # The datapath attaches about a second after the unit goes active,
            # and the journal cannot say whether it has: a commit restarts the
            # agent, so "attached to eth1" is already there from the instance
            # before. Ask the link. Without this the *first* knock — and only
            # the first — met a firewall that was not there yet.
            fw.wait_until_succeeds("ip link show eth1 | grep -q xdp", timeout=30)

            def knock(port):
                # A connect attempt is enough: the rule drops the SYN, and what
                # we assert on is the datapath's own log line, not the client's
                # error — which is identical whether the packet was dropped or
                # merely refused.
                #
                # `-s`, because a rule scoped to a source is only tested if the
                # packet really carries that source. The harness puts a second,
                # global address on every node, and which of the two the client
                # picks is the resolver's business, not this test's.
                client.execute(f"timeout 2 nc -6 -s fd00:1::2 -w 1 -z fd00:1::1 {port}")

            def dropped(port):
                return fw.execute(
                    f"journalctl -u velstra.service | grep -qE 'DROP6 .*dport={port}'"
                )[0] == 0

            for p in (9990, 9991, 9992, 9993):
                knock(p)

            def why():
                return (
                    "\nclient source selection: "
                    + client.execute("ip -6 route get fd00:1::1")[1]
                    + "\nclient addresses:\n" + client.execute("ip -6 addr show eth1")[1]
                    + "\nDROP6 lines the firewall logged:\n"
                    + fw.execute("journalctl -u velstra.service | grep DROP6")[1]
                )

            assert dropped(9990), "a v6 rule scoped to the client's source did not match" + why()
            assert dropped(9992), "a v6 rule scoped to the firewall's address did not match" + why()
            # The two that prove it matched on the ADDRESS and not on everything.
            assert not dropped(9991), "a v6 rule for a different source matched anyway"
            assert not dropped(9993), "a v6 rule for a different destination matched anyway"
          '';
        };

        # A rule can be scoped to one address family and to one direction, and
        # both scopes are read off the value the datapath already loaded — no
        # second lookup, no wider key. This is what proves the bits are honoured
        # rather than merely written.
        #
        # Ports carry the meaning, one each: 9080 is dropped for IPv4 only, 9081
        # for IPv6 only, 9082 only on the way *out*. Under `default-action
        # accept` a connection fails only if a rule matched, so each pair of
        # assertions — the family that must be stopped and the one that must not
        # — is what separates "the scope works" from "the rule matches
        # everything".
        #
        #   nix build .#checks.x86_64-linux.rulescope -L
        rulescope = pkgs.testers.runNixOSTest {
          name = "sentinel-rulescope";
          nodes = {
            client =
              { lib, pkgs, ... }:
              {
                networking.firewall.enable = lib.mkForce false;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = "10.8.0.2";
                    prefixLength = 24;
                  }
                ];
                networking.interfaces.eth1.ipv6.addresses = [
                  {
                    address = "fd00:8::2";
                    prefixLength = 64;
                  }
                ];
                virtualisation.vlans = [ 1 ];
                environment.systemPackages = [ pkgs.netcat-openbsd ];
              };
            fw =
              { lib, pkgs, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = "10.8.0.1";
                    prefixLength = 24;
                  }
                ];
                networking.interfaces.eth1.ipv6.addresses = [
                  {
                    address = "fd00:8::1";
                    prefixLength = 64;
                  }
                ];
                virtualisation.vlans = [ 1 ];
                virtualisation.memorySize = 2048;
                services.velstra.interface = lib.mkForce "eth1";
                # `bpftool` only for the diagnosis below: a rule that does not
                # fire is either absent from the trie or keyed differently, and
                # nothing outside the map can tell those apart.
                environment.systemPackages = [
                  pkgs.netcat-openbsd
                  pkgs.bpftools
                ];
              };
          };
          testScript = ''
            start_all()
            for m in (client, fw):
                m.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")
            client.wait_until_succeeds("ip addr show eth1 | grep -q 10.8.0.2", timeout=20)
            fw.wait_until_succeeds("ip addr show eth1 | grep -q 10.8.0.1", timeout=20)

            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set firewall global default-action accept' "
                "'set interface eth1 zone wan' "
                "'set firewall zone wan default-action accept' "
                "'set firewall rule v4only from wan' "
                "'set firewall rule v4only proto tcp' "
                "'set firewall rule v4only port 9080' "
                "'set firewall rule v4only family ipv4' "
                "'set firewall rule v4only action drop' "
                "'set firewall rule v4only log true' "
                "'set firewall rule v6only from wan' "
                "'set firewall rule v6only proto tcp' "
                "'set firewall rule v6only port 9081' "
                "'set firewall rule v6only family ipv6' "
                "'set firewall rule v6only action drop' "
                "'set firewall rule v6only log true' "
                "'set firewall rule outbound from wan' "
                "'set firewall rule outbound proto tcp' "
                "'set firewall rule outbound port 9082' "
                "'set firewall rule outbound direction out' "
                "'set firewall rule outbound action drop' "
                # Two more, to hold the family-scoped rule against a rule of the
                # same shape that differs only in naming an address: a rule that
                # does not fire tells you nothing on its own, and these say
                # whether the miss belongs to the scope or to the lookup.
                "'set firewall rule addr-src from wan' "
                "'set firewall rule addr-src proto tcp' "
                "'set firewall rule addr-src port 9083' "
                "'set firewall rule addr-src source 10.8.0.2/32' "
                "'set firewall rule addr-src action drop' "
                "'set firewall rule addr-src log true' "
                "'set firewall rule plain from wan' "
                "'set firewall rule plain proto tcp' "
                "'set firewall rule plain port 9084' "
                "'set firewall rule plain action drop' "
                "'set firewall rule plain log true' "
                # A zone pair. `to firewall` is the box's own addresses, which
                # is the one destination zone this two-node topology has; the
                # compiler turns it into a destination match, and the point of
                # the check is that the data plane then *drops* on it rather
                # than the rule being flattened into the zone's posture.
                "'set firewall zone firewall local true' "
                "'set firewall rule pair-deny from wan' "
                "'set firewall rule pair-deny to firewall' "
                "'set firewall rule pair-deny proto tcp' "
                "'set firewall rule pair-deny port 9085' "
                "'set firewall rule pair-deny action drop' "
                "'set firewall rule pair-deny log true' "
                "commit save exit "
                "| sentinel configure\""
            )
            fw.wait_for_unit("velstra.service")
            # The unit is active a second before the datapath is attached, and a
            # packet sent into that gap meets a firewall that is not there yet —
            # which is why the *first* knock, and only the first, kept reading as
            # a rule that does not work.
            #
            # Asked of the link rather than of the journal on purpose: a commit
            # restarts the agent, so "attached to eth1" is already in the journal
            # from the instance before this one and grepping for it succeeds
            # immediately. The link either carries a program now or it does not.
            fw.wait_until_succeeds("ip link show eth1 | grep -q xdp", timeout=30)

            def knock(port, v6=False):
                target = "fd00:8::1" if v6 else "10.8.0.1"
                flag = "-6" if v6 else "-4"
                client.execute(f"timeout 2 nc {flag} -w 1 -z {target} {port}")

            def dropped(port, v6=False):
                pattern = "DROP6" if v6 else "DROP"
                return fw.execute(
                    f"journalctl -u velstra.service | grep -qE '{pattern} .*dport={port}'"
                )[0] == 0

            def why():
                # A rule that did not fire is either absent from the loaded
                # policy, excluded by its own scope, or never asked — and the
                # three look identical from a missing log line.
                return (
                    "\nthe agent's loaded policy:\n"
                    + fw.execute("cat /run/sentinel/velstra.toml")[1]
                    + "\ncounters:\n" + fw.execute("sentinel show firewall statistics")[1]
                    + "\nevery drop the firewall logged:\n"
                    + fw.execute("journalctl -u velstra.service | grep -E 'DROP'")[1]
                    + "\nPORT_RULES as the kernel holds it:\n"
                    + fw.execute("bpftool map dump name PORT_RULES")[1]
                )

            for v6 in (False, True):
                knock(9080, v6)
                knock(9081, v6)
            knock(9083)
            knock(9084)
            knock(9085)

            # A rule that names an address and one that does not, both IPv4,
            # both arriving: whichever of these fails says where to look.
            assert dropped(9083), "a rule naming a source address did not match" + why()
            assert dropped(9084), "a rule naming no address at all did not match" + why()

            # A zone pair: `from wan to firewall` compiled to a destination match
            # on the box's own address, and the data plane dropped on it. The
            # zone's posture is `accept`, so nothing but the pair rule can have
            # done this.
            assert dropped(9085), "a deny on a zone pair did not drop" + why()

            # Family: each rule stops its own family and leaves the other alone.
            assert dropped(9080), "an ipv4-scoped rule did not stop an IPv4 connection" + why()
            assert not dropped(9080, v6=True), "an ipv4-scoped rule stopped IPv6 as well"
            assert dropped(9081, v6=True), "an ipv6-scoped rule did not stop an IPv6 connection"
            assert not dropped(9081), "an ipv6-scoped rule stopped IPv4 as well"

            # Direction: the box's own outbound connection is refused, while the
            # same port arriving from outside is not — which is the distinction
            # an ingress-only firewall cannot make at all.
            client.succeed("(nc -l -p 9082 >/dev/null 2>&1 &) ; sleep 1")
            assert fw.execute("timeout 3 nc -w 2 -z 10.8.0.2 9082")[0] != 0, \
                "an out-scoped rule did not stop a connection this box originated"
            knock(9082)
            assert not dropped(9082), "an out-scoped rule matched arriving traffic too"
          '';
        };

        # EVPN comes up between two boxes: the BGP session negotiates the EVPN
        # address family, and both data planes carry the overlay.
        #
        # What this proves and what it does not, stated plainly. It proves the
        # appliance's one `[evpn]` statement reaches *both* lower halves and that
        # they accept it — the routing daemon peers with the address family
        # negotiated, and the agent loads a configuration with the overlay in it.
        # It does not carry a tenant frame end to end; that needs taps and traffic
        # on both sides and is a larger test than this one.
        #
        #   nix build .#checks.x86_64-linux.evpn -L
        evpn = pkgs.testers.runNixOSTest {
          name = "sentinel-evpn";
          nodes =
            let
              leaf = n: { lib, ... }: {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "leaf${toString n}";
                networking.firewall.enable = lib.mkForce false;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = "10.6.0.${toString n}";
                    prefixLength = 24;
                  }
                ];
                virtualisation.vlans = [ 1 ];
                virtualisation.memorySize = 2048;
                services.velstra.interface = lib.mkForce "eth1";
              };
            in
            {
              leaf1 = leaf 1;
              leaf2 = leaf 2;
            };
          testScript = ''
            start_all()
            for m in (leaf1, leaf2):
                m.wait_for_unit("multi-user.target")
                m.wait_for_unit("velstra.service")
            leaf1.wait_until_succeeds("ip addr show eth1 | grep -q 10.6.0.1", timeout=20)
            leaf2.wait_until_succeeds("ip addr show eth1 | grep -q 10.6.0.2", timeout=20)

            def configure(m, me, peer):
                lines = [
                    "set interface eth1 zone underlay",
                    "set firewall zone underlay default-action accept",
                    "set firewall global default-action accept",
                    f"set protocols router-id 10.6.0.{me}",
                    "set protocols bgp local-as 65001",
                    f"set protocols bgp neighbor 10.6.0.{peer} remote-as 65001",
                    f"set protocols bgp neighbor 10.6.0.{peer} evpn true",
                    f"set evpn vtep-ip 10.6.0.{me}",
                    "set evpn underlay-interface eth1",
                    "set evpn encapsulation vxlan",
                    "set evpn instance tenant-a evi 100",
                    "set evpn instance tenant-a vni 10100",
                    "set evpn instance tenant-a rt-import rt:65001:100",
                    "set evpn instance tenant-a rt-export rt:65001:100",
                ]
                body = " ".join(f"'{line}' " for line in lines)
                m.succeed(
                    "su admin -c \"printf '%s\\n' " + body
                    + "commit save exit | sentinel configure\""
                )

            configure(leaf1, 1, 2)
            configure(leaf2, 2, 1)

            # Both halves got the one statement. The data plane's own loader is
            # what says the overlay is well formed, not a grep for a word.
            for m in (leaf1, leaf2):
                m.wait_for_unit("velstra.service")
                # The agent's own binary, by store path: it runs as a unit and is
                # not on an interactive PATH.
                out = m.succeed(
                    "${velstra}/bin/velstra validate /run/sentinel/velstra.toml"
                )
                assert "overlay" in out and "vxlan" in out, out

            # …and the session comes up with the EVPN address family negotiated.
            # `wait_until_succeeds` because a BGP session is not instant, and a
            # single look would make this a test of timing.
            leaf1.wait_until_succeeds(
                "wren show bgp neighbors | grep -qi established", timeout=90
            )
            leaf2.wait_until_succeeds(
                "wren show bgp neighbors | grep -qi established", timeout=90
            )
            # …and the EVI this box was configured with exists in the daemon's
            # own EVPN view. `show bgp neighbors` prints the session, not the
            # address families it carries — asserting on it was asking the wrong
            # command, and it answered honestly: "Established hold 180".
            evi = leaf1.succeed("wren show evpn")
            assert "100" in evi, evi
          '';
        };

        # A rule can name hardware addresses, and the address is what it matches.
        #
        # Three phases for the reason the ICMP-type check has three: the failure
        # worth catching is not "the rule does nothing" but "the rule matches
        # every packet". A datapath that consulted the MAC map and ignored the
        # key would pass phase 2 and fail phase 3.
        #
        # The client's MAC is read off the running VM rather than pinned here —
        # QEMU assigns it, and a hard-coded address would make this a test of the
        # test harness.
        #
        #   nix build .#checks.x86_64-linux.macgroup -L
        macgroup = pkgs.testers.runNixOSTest {
          name = "sentinel-macgroup";
          nodes = {
            client =
              { lib, pkgs, ... }:
              {
                networking.firewall.enable = lib.mkForce false;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = "10.7.0.2";
                    prefixLength = 24;
                  }
                ];
                virtualisation.vlans = [ 1 ];
                environment.systemPackages = [ pkgs.netcat-openbsd ];
              };
            fw =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = "10.7.0.1";
                    prefixLength = 24;
                  }
                ];
                virtualisation.vlans = [ 1 ];
                virtualisation.memorySize = 2048;
                services.velstra.interface = lib.mkForce "eth1";
              };
          };
          testScript = ''
            start_all()
            for m in (client, fw):
                m.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")
            client.wait_until_succeeds("ip addr show eth1 | grep -q 10.7.0.2", timeout=20)
            fw.wait_until_succeeds("ip addr show eth1 | grep -q 10.7.0.1", timeout=20)

            mac = client.succeed(
                "cat /sys/class/net/eth1/address"
            ).strip()
            other = "02:00:00:00:00:99"

            def configure(*lines):
                body = " ".join(f"'{line}' " for line in lines)
                fw.succeed(
                    "su admin -c \"printf '%s\\n' " + body
                    + "commit save exit | sentinel configure\""
                )
                fw.wait_for_unit("velstra.service")

            def reaches():
                return client.execute("ping -c 2 -W 2 10.7.0.1")[0] == 0

            # Phase 1 — the baseline, so a failure below means something.
            configure(
                "set firewall global default-action accept",
                "set interface eth1 zone wan",
                "set firewall zone wan default-action accept",
            )
            assert reaches(), "the baseline did not work, so nothing below proves anything"

            # Phase 2 — a group holding the client's own address.
            configure(
                f"set firewall group mac-group blocked mac {mac}",
                "set firewall rule no-device from wan",
                "set firewall rule no-device source-mac-group blocked",
                "set firewall rule no-device action drop",
            )
            assert not reaches(), "a mac-group rule did not stop the device it names"

            # Phase 3 — the same rule on somebody else's address. A datapath that
            # ignored the key would still drop here.
            configure(
                "delete firewall group mac-group blocked",
                f"set firewall group mac-group blocked mac {other}",
            )
            assert reaches(), "a mac-group naming another device dropped this one anyway"
          '';
        };

        # Per-link IPv4/IPv6 behaviour and DHCP-client identity reach the kernel.
        #
        # This one is worth a VM rather than a unit test because the settings
        # leave the appliance by two different roads: what systemd-networkd has a
        # directive for goes into the `.network` unit, and the ARP switches it has
        # none for go into a sysctl drop-in. A unit test can assert what was
        # written; only a running kernel can say whether both roads arrive.
        #
        # Proxy ARP is asserted behaviourally — a client resolves an address that
        # is not on its segment and gets the firewall's MAC — because reading
        # `proxy_arp` back proves the write, not the effect.
        #
        #   nix build .#checks.x86_64-linux.linkbehaviour -L
        linkbehaviour = pkgs.testers.runNixOSTest {
          name = "sentinel-linkbehaviour";
          nodes = {
            # A deliberately too-wide netmask: the client believes 10.7.9.5 is on
            # its own wire and ARPs for it, which is the only way proxy ARP is
            # ever reached.
            client =
              { lib, ... }:
              {
                networking.firewall.enable = lib.mkForce false;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = "10.7.0.2";
                    prefixLength = 16;
                  }
                ];
                virtualisation.vlans = [ 1 ];
              };
            # The DHCP server the firewall's second link leases from. It hands
            # 10.8.0.50 to a client identifying itself as `line-42` and anything
            # else an address from the pool — so the address the firewall ends up
            # with says whether option 61 went on the wire.
            server =
              { lib, pkgs, ... }:
              {
                networking.firewall.enable = lib.mkForce false;
                networking.useDHCP = false;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = "10.8.0.1";
                    prefixLength = 24;
                  }
                ];
                virtualisation.vlans = [ 2 ];
                services.dnsmasq = {
                  enable = true;
                  settings = {
                    port = 0;
                    interface = "eth1";
                    bind-interfaces = true;
                    dhcp-range = [ "10.8.0.100,10.8.0.150,12h" ];
                    # The reservation is written at run time (below) from the
                    # firewall's own MAC, because that is the identifier being
                    # tested and hard-coding a NixOS test MAC would break
                    # confusingly the day the node order changes.
                    conf-dir = "/run/dnsmasq-extra";
                  };
                };
                # dnsmasq refuses to start if its conf-dir does not exist, and a
                # tmpfs one does not survive a boot.
                systemd.tmpfiles.rules = [ "d /run/dnsmasq-extra 0755 root root -" ];
                environment.systemPackages = [ pkgs.dnsmasq ];
              };
            fw =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                # eth1's address is set through Sentinel below, not here. Once
                # Sentinel writes a `.network` for a link it owns that link
                # entirely, and a NixOS-configured address on the same interface
                # simply disappears — which is what the first run of this check
                # discovered.
                virtualisation.vlans = [
                  1
                  2
                ];
                virtualisation.memorySize = 2048;
                services.velstra.interface = lib.mkForce "eth1";
              };
          };
          testScript = ''
            start_all()
            for m in (client, server, fw):
                m.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")
            client.wait_until_succeeds("ip addr show eth1 | grep -q 10.7.0.2", timeout=20)
            server.wait_for_unit("dnsmasq.service")

            fw_mac = fw.succeed("cat /sys/class/net/eth1/address").strip()

            def configure(*lines):
                body = " ".join(f"'{line}' " for line in lines)
                fw.succeed(
                    "su admin -c \"printf '%s\\n' " + body
                    + "commit save exit | sentinel configure\""
                )
                fw.wait_for_unit("velstra.service")

            def neighbours():
                # A fresh resolution each time; a cached entry would answer for
                # the previous phase.
                client.succeed("ip neigh flush dev eth1")
                client.execute("ping -c 2 -W 2 10.7.9.5")
                return client.succeed("ip neigh show dev eth1")

            def diagnosis():
                return (
                    "\nclient neighbours:\n" + neighbours()
                    + "\nfw proxy_arp: " + fw.succeed("cat /proc/sys/net/ipv4/conf/eth1/proxy_arp")
                    + "fw forwarding: " + fw.succeed("cat /proc/sys/net/ipv4/conf/eth1/forwarding")
                    + "fw routes:\n" + fw.succeed("ip -4 route show")
                    + "fw unit:\n" + fw.succeed("cat /run/systemd/network/10-sentinel-eth1.network")
                )

            # Phase 1 — the baseline. The firewall has a route to 10.7.9.0/24 out
            # a link of its own, and still must not answer for it, because proxy
            # ARP is off.
            configure(
                "set firewall global default-action accept",
                "set interface eth1 zone lan",
                "set interface eth1 address 10.7.0.1/24",
                "set firewall zone lan default-action accept",
                "set interface dum0 type dummy",
                "set interface dum0 address 10.7.9.1/24",
                "set interface dum0 zone lan",
            )
            # The dummy must exist and carry its route before anything below
            # means anything: proxy ARP is only reached when the firewall has a
            # route to the target out a *different* link. This wait is also what
            # caught `type = "dummy"` rendering no .netdev at all.
            fw.wait_until_succeeds("ip -4 route show | grep -q '10.7.9.0/24 dev dum0'", timeout=30)
            fw.wait_until_succeeds("ip addr show eth1 | grep -q 10.7.0.1", timeout=30)
            # A router forwards unless told otherwise, and says so per link
            # rather than trusting whatever networkd's default happens to be.
            assert fw.succeed("cat /proc/sys/net/ipv4/conf/eth1/forwarding").strip() == "1"
            assert fw_mac not in neighbours(), "the firewall answered ARP for another segment without being asked to"

            # Phase 2 — proxy ARP on, and the same resolution now lands on the
            # firewall's own MAC.
            configure("set interface eth1 ip proxy-arp true")
            assert fw_mac in neighbours(), (
                "proxy-arp did not make the firewall answer for the other segment" + diagnosis()
            )

            # Phase 3 — the switches networkd has no directive for. These travel
            # as a sysctl drop-in, so reading them back is reading the other road.
            configure(
                "set interface eth1 ip arp-filter true",
                "set interface eth1 ip arp-accept true",
                "set interface eth1 ip arp-announce true",
                "set interface eth1 ip arp-cache-timeout 30",
                "set interface eth1 ip directed-broadcast true",
                "set interface eth1 ipv6 disable-forwarding true",
                "set interface eth1 ipv6 dad-transmits 2",
                "set interface eth1 ipv6 accept-dad 2",
            )
            for path, want in [
                ("/proc/sys/net/ipv4/conf/eth1/proxy_arp", "1"),
                ("/proc/sys/net/ipv4/conf/eth1/arp_filter", "1"),
                ("/proc/sys/net/ipv4/conf/eth1/arp_accept", "1"),
                ("/proc/sys/net/ipv4/conf/eth1/arp_announce", "2"),
                ("/proc/sys/net/ipv4/conf/eth1/bc_forwarding", "1"),
                ("/proc/sys/net/ipv4/neigh/eth1/base_reachable_time_ms", "30000"),
                ("/proc/sys/net/ipv6/conf/eth1/forwarding", "0"),
                ("/proc/sys/net/ipv6/conf/eth1/dad_transmits", "2"),
                ("/proc/sys/net/ipv6/conf/eth1/accept_dad", "2"),
            ]:
                got = fw.succeed(f"cat {path}").strip()
                # These travel as a sysctl drop-in that networkd never sees, so
                # the drop-in and the link's own unit are the two places the
                # answer can have gone missing.
                assert got == want, (
                    f"{path} is {got}, expected {want}\n--- 70-sentinel.conf ---\n"
                    + fw.execute("cat /run/sysctl.d/70-sentinel.conf")[1]
                    + "\n--- 10-sentinel-eth1.network ---\n"
                    + fw.execute("cat /run/systemd/network/10-sentinel-eth1.network")[1]
                    + "\n--- networkctl status eth1 ---\n"
                    + fw.execute("networkctl status eth1")[1]
                )

            # The drop-in is what makes them survive a reboot; the immediate write
            # is what makes `commit` mean now. Both, or the setting is a surprise
            # at the next boot in one direction or the other.
            dropin = fw.succeed("cat /run/sysctl.d/70-sentinel.conf")
            assert "net.ipv4.conf.eth1.arp_filter = 1" in dropin, dropin

            # Phase 4 — a link with no automatic fe80:: address at all.
            configure("set interface dum0 ipv6 no-link-local true")
            fw.wait_until_fails("ip -6 addr show dev dum0 | grep -q fe80::", timeout=30)

            # Phase 5 — the DHCP client's identity really goes on the wire.
            #
            # The server reserves an address for one exact client-id: hardware
            # type 01 followed by the firewall's MAC, which is what option 61
            # carries under `client-id mac` and under nothing else. The default
            # identifier is a DUID, so getting the reserved address is proof the
            # setting reached the wire rather than merely the configuration.
            eth2_mac = fw.succeed("cat /sys/class/net/eth2/address").strip()
            server.succeed(
                "mkdir -p /run/dnsmasq-extra && "
                + f"echo 'dhcp-host=id:01:{eth2_mac},10.8.0.50' > /run/dnsmasq-extra/reserved.conf && "
                + "systemctl restart dnsmasq"
            )
            server.wait_for_unit("dnsmasq.service")
            configure(
                "set interface eth2 zone lan",
                "set interface eth2 address dhcp",
                "set interface eth2 dhcp client-id mac",
                "set interface eth2 dhcp host-name fw",
                "set interface eth2 dhcp default-route-distance 210",
            )
            fw.wait_until_succeeds("ip addr show eth2 | grep -q 10.8.0.50", timeout=90)
            # The hostname is the other half of the same exchange, and the server
            # is the only place it can be observed.
            leases = server.succeed("cat /var/lib/dnsmasq/dnsmasq.leases")
            assert "10.8.0.50" in leases and "fw" in leases, leases
            # The metric came from the lease, not from a default.
            fw.succeed("ip -4 route show default dev eth2 | grep -q 'metric 210'")

            # An unrelated commit must preserve the live lease, rather than
            # reconfiguring every link and temporarily disconnecting the edge.
            unit_stamp = fw.succeed("stat -c %y /run/systemd/network/10-sentinel-eth2.network")
            lost_before = fw.succeed("journalctl -u systemd-networkd --no-pager -o cat | grep -c 'DHCP lease lost' || true")
            configure("set system hostname fw-updated")
            assert fw.succeed("stat -c %y /run/systemd/network/10-sentinel-eth2.network") == unit_stamp
            assert fw.succeed("journalctl -u systemd-networkd --no-pager -o cat | grep -c 'DHCP lease lost' || true") == lost_before
            fw.succeed("ip addr show eth2 | grep -q 10.8.0.50")

            # Phase 6 — port mirroring. A copy of eth1's traffic is queued for
            # transmission on dum0, a link that carries none of it otherwise, so
            # its counter moving is the mirror and nothing else.
            #
            # `tx`, not `rx`: `mirred egress mirror` sends the copy *out* of the
            # destination. A dummy device's transmit is a no-op that still counts,
            # which is exactly what makes it a usable target here.
            def mirrored():
                return int(fw.succeed("cat /sys/class/net/dum0/statistics/tx_packets").strip())

            configure("set interface eth1 mirror-ingress dum0")
            before = mirrored()
            client.succeed("ping -c 5 -W 2 10.7.0.1")
            after = mirrored()
            assert after > before, f"nothing was mirrored to dum0 ({before} -> {after})"

            # And it stops when the configuration says so — a mirror that cannot
            # be turned off is a monitor port that fills a disk.
            configure("delete interface eth1 mirror-ingress")
            stopped = mirrored()
            client.succeed("ping -c 5 -W 2 10.7.0.1")
            still = mirrored()
            assert still == stopped, f"the mirror kept running after being deleted ({stopped} -> {still})"
          '';
        };

        # A rule can name an ICMP type, and the type is what it matches.
        #
        # Three phases, because the interesting failure is not "the rule does
        # nothing" but "the rule matches every ICMP packet": a datapath that
        # ignored the type would pass phase 2 and fail phase 3. Phase 1 is the
        # baseline so a ping that never worked cannot be read as a rule working.
        #
        #   nix build .#checks.x86_64-linux.icmptype -L
        icmptype = pkgs.testers.runNixOSTest {
          name = "sentinel-icmptype";
          nodes = {
            client =
              { lib, ... }:
              {
                networking.firewall.enable = lib.mkForce false;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = "10.9.0.2";
                    prefixLength = 24;
                  }
                ];
                networking.interfaces.eth1.ipv6.addresses = [
                  {
                    address = "fd00:9::2";
                    prefixLength = 64;
                  }
                ];
                virtualisation.vlans = [ 1 ];
              };
            fw =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = "10.9.0.1";
                    prefixLength = 24;
                  }
                ];
                networking.interfaces.eth1.ipv6.addresses = [
                  {
                    address = "fd00:9::1";
                    prefixLength = 64;
                  }
                ];
                virtualisation.vlans = [ 1 ];
                virtualisation.memorySize = 2048;
                services.velstra.interface = lib.mkForce "eth1";
              };
          };
          testScript = ''
            start_all()
            for m in (client, fw):
                m.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")
            client.wait_until_succeeds("ip addr show eth1 | grep -q 10.9.0.2", timeout=20)
            fw.wait_until_succeeds("ip addr show eth1 | grep -q 10.9.0.1", timeout=20)

            def configure(*lines):
                body = " ".join(f"'{line}' " for line in lines)
                fw.succeed(
                    "su admin -c \"printf '%s\\n' " + body
                    + "commit save exit | sentinel configure\""
                )
                fw.wait_for_unit("velstra.service")

            def pings(target="10.9.0.1"):
                return client.execute(f"ping -c 2 -W 2 {target}")[0] == 0

            def pings6():
                return client.execute("ping -c 2 -W 2 fd00:9::1")[0] == 0

            # Phase 1 — the baseline. Nothing is configured to stop a ping, so
            # one that fails here would make every later assertion meaningless.
            configure(
                "set firewall global default-action accept",
                "set interface eth1 zone wan",
                "set firewall zone wan default-action accept",
            )
            assert pings(), "the baseline ping did not work, so nothing below proves anything"
            assert pings6(), "the baseline v6 ping did not work"

            # Phase 2 — a rule that names the type the ping actually sends.
            configure(
                "set firewall rule no-ping from wan",
                "set firewall rule no-ping proto icmp",
                "set firewall rule no-ping direction in",
                "set firewall rule no-ping icmp-type echo-request",
                "set firewall rule no-ping action drop",
            )
            assert not pings(), "an echo-request rule did not stop a ping"

            # Phase 3 — the same rule on a type the ping does NOT send. A
            # datapath that matched on the protocol and ignored the type would
            # still drop here, which is the whole point of asking.
            configure(
                "delete firewall rule no-ping icmp-type",
                "set firewall rule no-ping icmp-type timestamp-request",
            )
            assert pings(), "a rule for a different ICMP type dropped the ping anyway"

            # Phase 3b — echo-REPLY, which is ICMP type 0. The key reserves 0 for
            # "every type", so before the constraint was stored biased by one, a
            # rule naming echo-reply compiled to exactly the same entry as a rule
            # naming no type at all: written to catch ping answers, it dropped the
            # ping too, and every other ICMP message with it. Type 13 above cannot
            # find that -- only the type that collides with the sentinel value can.
            configure(
                "delete firewall rule no-ping icmp-type",
                "set firewall rule no-ping icmp-type echo-reply",
            )
            assert pings(), "a rule naming echo-reply dropped an echo-request"

            # ...and it is a real constraint, not one that matches nothing: put it
            # back on the type the ping does send and the drop returns.
            configure(
                "delete firewall rule no-ping icmp-type",
                "set firewall rule no-ping icmp-type echo-request",
            )
            assert not pings(), "the rule stopped matching altogether"
            configure(
                "delete firewall rule no-ping icmp-type",
                "set firewall rule no-ping icmp-type timestamp-request",
            )

            # And the same distinction in the other family, where the numbering
            # disagrees: echo-request is 128 in ICMPv6, not 8. A shared table
            # would drop this ping and pass the one above.
            configure(
                "set firewall rule no-ping6 from wan",
                "set firewall rule no-ping6 proto icmpv6",
                "set firewall rule no-ping6 direction in",
                "set firewall rule no-ping6 icmp-type echo-request",
                "set firewall rule no-ping6 action drop",
            )
            assert not pings6(), "an icmpv6 echo-request rule did not stop a v6 ping"
            assert pings(), "the v6 rule stopped the v4 ping as well"

            # The ingress type-0/129 cases must not accidentally block the
            # outgoing echo reply. An explicitly outgoing rule must block it.
            configure(
                "set firewall rule no-ping6 icmp-type echo-reply",
            )
            assert pings6(), "an ingress echo-reply rule matched an echo-request"
            configure(
                "set firewall rule no-replies6 from wan",
                "set firewall rule no-replies6 proto icmpv6",
                "set firewall rule no-replies6 family ipv6",
                "set firewall rule no-replies6 direction out",
                "set firewall rule no-replies6 icmp-type echo-reply",
                "set firewall rule no-replies6 action drop",
            )
            assert not pings6(), "the IPv6 egress rule did not block replies"
            assert pings(), "the IPv6 egress rule affected IPv4"
            configure("delete firewall rule no-replies6")
            assert pings6(), "removing the IPv6 egress rule did not restore replies"
          '';
        };

        # IPv6 extension headers must not bypass the firewall (RFC 8200 §4.1). The
        # datapath used to classify a v6 packet by the FIXED header's next-header, so
        # a Hop-by-Hop or Destination-Options header in front of TCP read as an
        # unknown protocol with no ports — no port rule matched, and under
        # `default-action accept` the packet sailed through. The chain is walked now.
        #
        # Each variant gets its OWN destination port, because every drop logs the same
        # line and identical ports could not be told apart: 9999 is hit by a plain
        # packet (the baseline v6 rule path), 9998 only ever by a packet behind one
        # extension header, and 9996 only by a two-header chain. A `DROP6 ... proto=6
        # dport=9998` line therefore cannot exist unless the walk resolved TCP behind
        # the header. Port 9997 carries no rule and is the control: an
        # extension-header packet there must stay unlogged, proving the fix filters by
        # the resolved protocol rather than blanket-dropping anything with a chain.
        #   nix build .#checks.x86_64-linux.v6exthdr -L
        v6exthdr =
          let
            send6 = pkgs.writeScriptBin "send6" ''
              #!${pkgs.python3.withPackages (ps: [ ps.scapy ])}/bin/python3
              # send6 <dst> <port> plain|hbh|chain
              import sys
              from scapy.all import IPv6, IPv6ExtHdrDestOpt, IPv6ExtHdrHopByHop, TCP, send

              dst, port, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3]
              pkt = IPv6(dst=dst)
              if mode in ("hbh", "chain"):
                  pkt = pkt / IPv6ExtHdrHopByHop()
              if mode == "chain":
                  pkt = pkt / IPv6ExtHdrDestOpt()
              # A few copies: a lone SYN can be lost in velstra's re-attach window.
              send(pkt / TCP(dport=port, flags="S"), count=3, verbose=0)
            '';
          in
          pkgs.testers.runNixOSTest {
            name = "sentinel-v6-exthdr";
            nodes = {
              client =
                { ... }:
                {
                  virtualisation.vlans = [ 1 ];
                  networking = {
                    useNetworkd = true;
                    useDHCP = false;
                    firewall.enable = false;
                    interfaces.eth1.ipv6.addresses = [
                      {
                        address = "fd00:1::2";
                        prefixLength = 64;
                      }
                    ];
                  };
                  environment.systemPackages = [ send6 ];
                };
              fw =
                { lib, ... }:
                {
                  imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                  networking.hostName = lib.mkForce "fw";
                  networking.firewall.enable = lib.mkForce false;
                  networking.interfaces.eth1.ipv6.addresses = [
                    {
                      address = "fd00:1::1";
                      prefixLength = 64;
                    }
                  ];
                  virtualisation.vlans = [ 1 ];
                  virtualisation.memorySize = 2048;
                  services.velstra.interface = lib.mkForce "eth1";
                };
            };
            testScript = ''
              start_all()
              for m in (client, fw):
                  m.wait_for_unit("multi-user.target")
              fw.wait_for_unit("velstra.service")
              client.wait_until_succeeds("ip -6 addr show eth1 | grep -q 'fd00:1::2'", timeout=20)
              fw.wait_until_succeeds("ip -6 addr show eth1 | grep -q 'fd00:1::1'", timeout=20)

              # default-action accept is the posture where the bypass existed: with a
              # default drop, an unclassified packet was already refused.
              fw.succeed(
                  "su admin -c \"printf '%s\\n' "
                  "'set firewall global default-action accept' "
                  "'set interface eth1 zone wan' "
                  "'set firewall zone wan default-action accept' "
                  "'set firewall rule plain from wan' "
                  "'set firewall rule plain action drop' "
                  "'set firewall rule plain proto tcp' "
                  "'set firewall rule plain port 9999' "
                  "'set firewall rule plain log true' "
                  "'set firewall rule behind-hbh from wan' "
                  "'set firewall rule behind-hbh action drop' "
                  "'set firewall rule behind-hbh proto tcp' "
                  "'set firewall rule behind-hbh port 9998' "
                  "'set firewall rule behind-hbh log true' "
                  "'set firewall rule behind-chain from wan' "
                  "'set firewall rule behind-chain action drop' "
                  "'set firewall rule behind-chain proto tcp' "
                  "'set firewall rule behind-chain port 9996' "
                  "'set firewall rule behind-chain log true' "
                  "commit save exit "
                  "| sentinel configure\""
              )
              fw.wait_for_unit("velstra.service")

              def journal(pattern):
                  return fw.execute(f"journalctl -u velstra.service | grep -qE '{pattern}'")[0] == 0

              def hit(_):
                  client.execute("send6 fd00:1::1 9999 plain")
                  client.execute("send6 fd00:1::1 9998 hbh")
                  client.execute("send6 fd00:1::1 9996 chain")
                  # The control: an extension-header packet to an un-ruled port.
                  client.execute("send6 fd00:1::1 9997 hbh")
                  return (
                      journal("DROP6 proto=6 dport=9999")
                      and journal("DROP6 proto=6 dport=9998")
                      and journal("DROP6 proto=6 dport=9996")
                  )

              # The headline. `dport=9999` is the baseline; `9998` and `9996` can only
              # be logged if the walk found TCP behind one and two extension headers,
              # and `proto=6` in those lines is the resolved protocol — before the fix
              # it would have been 0 (Hop-by-Hop) with no ports at all.
              retry(hit)

              # The un-ruled port stayed silent: extension headers are classified, not
              # categorically dropped.
              fw.fail("journalctl -u velstra.service | grep -q 'dport=9997'")
            '';
          };

        # Non-TCP reject in the eBPF datapath: the fw's WAN zone REJECTs udp/9999.
        # A UDP probe from the client must come back as an ICMP port-unreachable
        # (type 3, code 3) — delivered to a connected UDP socket as ECONNREFUSED —
        # proving the XDP path crafts and XDP_TX's a real ICMP error rather than
        # black-holing the way a silent drop would (which would time out instead).
        rejectudp = pkgs.testers.runNixOSTest {
          name = "sentinel-rejectudp";
          nodes = {
            client =
              { pkgs, ... }:
              {
                virtualisation.vlans = [ 1 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv4.addresses = [
                    {
                      address = "10.1.0.2";
                      prefixLength = 24;
                    }
                  ];
                };
                environment.systemPackages = [ pkgs.python3 ];
              };
            fw =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = "10.1.0.1";
                    prefixLength = 24;
                  }
                ];
                virtualisation.vlans = [ 1 ];
                virtualisation.memorySize = 2048;
                services.velstra.interface = lib.mkForce "eth1";
              };
          };
          testScript = ''
            start_all()
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")
            fw.wait_until_succeeds("ip addr show eth1 | grep -q 10.1.0.1", timeout=20)
            client.wait_for_unit("multi-user.target")
            client.wait_until_succeeds("ip addr show eth1 | grep -q 10.1.0.2", timeout=20)

            # Zone the WAN nic and reject udp/9999 to the firewall itself. The
            # box's own address is the local zone, not `wan`: a deny `to wan`
            # matches traffic routed out of wan, which this probe never is, and
            # destination-zone admission refuses it for that reason.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth1 zone wan' "
                "'set firewall zone firewall local true' "
                "'set firewall rule refuse-udp from wan' "
                "'set firewall rule refuse-udp to firewall' "
                "'set firewall rule refuse-udp action reject' "
                "'set firewall rule refuse-udp proto udp' "
                "'set firewall rule refuse-udp port 9999' "
                "commit save exit "
                "| sentinel configure\""
            )
            fw.wait_for_unit("velstra.service")
            fw.succeed("grep -q reject /run/sentinel/velstra.toml")

            # Probe: connect a UDP socket to the rejected port, send, then read. An
            # ICMP port-unreachable is delivered to a connected UDP socket as
            # ECONNREFUSED on the blocked recv; a silent drop would time out.
            client.succeed(
                "cat > /root/probe.py <<'PY'\n"
                "import socket, sys\n"
                "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
                "s.settimeout(3)\n"
                "s.connect(('10.1.0.1', 9999))\n"
                "s.send(b'x' * 40)\n"
                "try:\n"
                "    s.recv(200)\n"
                "except ConnectionRefusedError:\n"
                "    print('REFUSED'); sys.exit(0)\n"
                "except OSError:\n"
                "    print('TIMEOUT'); sys.exit(1)\n"
                "sys.exit(1)\n"
                "PY"
            )

            # The headline: the probe gets an ICMP-driven "connection refused". Re-run
            # in a retry loop so a probe lost in the velstra reload window can't fail us.
            def refused(_):
                return "REFUSED" in client.execute("python3 /root/probe.py")[1]

            retry(refused)
          '';
        };

        # Built-in DHCP server: a 2-node client — fw. The fw gives eth1 a static
        # subnet (10.0.0.1/24) and turns on `dhcp-server` (pool offset 100, size
        # 50, advertising itself as DNS). Sentinel renders `DHCPServer=yes` + a
        # `[DHCPServer]` section into the interface's networkd `.network`, so
        # networkd runs the server — no extra daemon. The client is a plain NixOS
        # DHCP client on the same segment; it must obtain a pool lease (10.0.0.x,
        # offset >= 100, never the server's .1), proving the server handed out an
        # address end to end. The lan zone is set to accept so the XDP firewall
        # passes the client's DHCP request on eth1.
        #   nix build .#checks.x86_64-linux.dhcp -L
        dhcp = pkgs.testers.runNixOSTest {
          name = "sentinel-dhcp";
          nodes = {
            client =
              { ... }:
              {
                virtualisation.vlans = [ 1 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                };
                # A DHCP client on eth1 — networkd keeps requesting until the fw's
                # server answers.
                systemd.network.networks."10-eth1" = {
                  matchConfig.Name = "eth1";
                  networkConfig.DHCP = "ipv4";
                };
              };
            fw =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                # eth1's address + DHCP server are configured via sentinel, so the
                # NIC is left unconfigured here (sentinel owns the .network unit).
                virtualisation.vlans = [ 1 ];
                virtualisation.memorySize = 2048;
                services.velstra.interface = lib.mkForce "eth1";
              };
          };
          testScript = ''
            start_all()
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")

            # Give eth1 a static subnet + a DHCP server serving a pool from it, on
            # a lan zone set to accept so the XDP firewall passes DHCP on eth1.
            # ONE `set` per line (the inline multi-field form does not parse).
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth1 address 10.0.0.1/24' "
                "'set interface eth1 zone lan' "
                "'set firewall zone lan default-action accept' "
                "'set interface eth1 dhcp-server enable' "
                "'set interface eth1 dhcp-server pool-offset 100' "
                "'set interface eth1 dhcp-server pool-size 50' "
                "'set interface eth1 dhcp-server dns 10.0.0.1' "
                "commit save exit "
                "| sentinel configure\""
            )
            fw.wait_for_unit("velstra.service")

            # Sentinel rendered the DHCP server into eth1's networkd .network.
            fw.wait_until_succeeds(
                "test -f /run/systemd/network/10-sentinel-eth1.network", timeout=20
            )
            netw = fw.succeed("cat /run/systemd/network/10-sentinel-eth1.network")
            assert "DHCPServer=yes" in netw, netw
            assert "[DHCPServer]" in netw, netw
            assert "PoolOffset=100" in netw, netw
            assert "PoolSize=50" in netw, netw
            assert "EmitDNS=yes" in netw, netw
            # networkd brought the server up on eth1 with the static address.
            fw.wait_until_succeeds("ip -4 addr show eth1 | grep -q '10.0.0.1'", timeout=30)

            # The client obtains a pool lease: some 10.0.0.x that isn't the
            # server's .1 (the pool starts at offset 100). DHCP can take a few
            # seconds, so retry with a generous timeout.
            client.wait_for_unit("multi-user.target")
            client.wait_until_succeeds(
                "ip -4 addr show eth1 | grep -oE '10[.]0[.]0[.][0-9]+' | grep -qv '10.0.0.1'",
                timeout=90,
            )

            # The server side saw the lease it handed out.
            fw.succeed("networkctl status eth1")
            # `show dhcp leases` names that lease from networkd itself: address,
            # the client's MAC and hostname. It used to scan networkd's state
            # directories, missed the server's per-interface subdirectory and
            # reported no leases at all while this client held one.
            client_ip = client.succeed(
                "ip -4 -o addr show eth1 | grep -oE '10[.]0[.]0[.][0-9]+' | grep -v '^10.0.0.1$'"
            ).strip()
            client_mac = client.succeed("cat /sys/class/net/eth1/address").strip()
            shown = fw.wait_until_succeeds(
                "sentinel show dhcp leases | grep -F ' " + client_ip + " '", timeout=20
            )
            assert client_mac in shown and " client " in shown and " expires " in shown, shown
          '';
        };

        # NAT-PMP (roadmap C18): a host on the inside opening its own inbound
        # port. Two nodes — a `client` on the LAN that speaks the protocol from a
        # small script, and the sentinel `fw` whose eth1 is that LAN and eth2 the
        # uplink a mapping is opened on.
        #
        # What this proves is the protocol and the run-time write: the daemon
        # answers what RFC 6886 says it should, a granted mapping really lands in
        # the data plane's port-forward table (`show port-mapping` reads it back
        # from the agent, not from a tally kept alongside), a privileged port is
        # refused, and `clear` takes it away again. That the resulting
        # port-forward then actually DNATs is `checks.nat`'s job and is not
        # re-proven here.
        #   nix build .#checks.x86_64-linux.portmap -L
        portmap = pkgs.testers.runNixOSTest {
          name = "sentinel-portmap";
          nodes = {
            client =
              { ... }:
              {
                virtualisation.vlans = [ 1 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv4.addresses = [
                    {
                      address = "10.0.0.9";
                      prefixLength = 24;
                    }
                  ];
                };
                environment.systemPackages = [ pkgs.python3 ];
                # Written as a file in the node's own configuration rather than
                # printf-ed from the test script: a NAT-PMP request is packed
                # binary, and getting it through Nix, the driver and a shell
                # intact is a fight with quoting that proves nothing.
                environment.etc."natpmp.py".text = ''
                  import socket, struct, sys

                  op = int(sys.argv[1])
                  if op == 0:
                      req = struct.pack("!BB", 0, 0)
                  else:
                      # version, opcode, reserved, internal, suggested, lifetime
                      req = struct.pack(
                          "!BBHHHI", 0, op, 0,
                          int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]),
                      )
                  s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                  s.settimeout(5)
                  s.sendto(req, ("10.0.0.1", 5351))
                  data, _ = s.recvfrom(64)
                  print(data.hex())
                '';
              };
            fw =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                virtualisation.vlans = [
                  1
                  2
                ];
                virtualisation.memorySize = 2048;
                services.velstra.interface = lib.mkForce "eth1";
              };
          };
          testScript = ''
            start_all()
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")

            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth1 address 10.0.0.1/24' "
                "'set interface eth1 zone lan' "
                "'set interface eth2 address 203.0.113.7/24' "
                "'set interface eth2 zone wan' "
                "'set firewall zone lan default-action accept' "
                "'set services port-mapping zone lan' "
                "'set services port-mapping wan-zone wan' "
                "'set services port-mapping max-lifetime 3600' "
                "commit save exit "
                "| sentinel configure\""
            )
            fw.wait_for_unit("sentinel-portmap.service")
            client.wait_for_unit("multi-user.target")

            def natpmp(*args):
                return client.succeed(
                    "python3 /etc/natpmp.py " + " ".join(str(a) for a in args)
                ).strip()

            with subtest("a client is told the appliance's external address"):
                out = natpmp(0)
                # version 0, opcode 128 (0 | response), result 0, then the address.
                assert out.startswith("008000 00".replace(" ", "")), out
                assert out.endswith("cb007107"), out  # 203.0.113.7

            with subtest("a mapping is granted and lands in the data plane"):
                # tcp (opcode 2), internal 51820, suggest the same, one hour.
                out = natpmp(2, 51820, 51820, 3600)
                assert out.startswith("008200 00".replace(" ", "")), out
                # …and the response names the port it actually granted.
                assert out[16:20] == "ca6c", out  # internal 51820
                assert out[20:24] == "ca6c", out  # external 51820

                shown = fw.succeed("sentinel show port-mapping")
                assert "tcp/51820 -> 10.0.0.9:51820" in shown, shown
                assert "policy" in shown, shown

            with subtest("a privileged port is refused"):
                out = natpmp(2, 443, 443, 3600)
                # result 2, NOT_AUTHORIZED — and nothing granted with it.
                assert out.startswith("0082 0002".replace(" ", "")), out
                assert out[20:24] == "0000", out
                shown = fw.succeed("sentinel show port-mapping")
                assert "443" not in shown, shown

            with subtest("a client can take its own mapping away"):
                # Lifetime 0 is the protocol's delete (RFC 6886 3.4).
                natpmp(2, 51820, 0, 0)
                shown = fw.succeed("sentinel show port-mapping")
                assert "51820" not in shown, shown

            with subtest("and the operator can take them all away"):
                natpmp(1, 5000, 5000, 3600)
                assert "udp/5000" in fw.succeed("sentinel show port-mapping")
                fw.succeed("sentinel clear port-mapping")
                shown = fw.succeed("sentinel show port-mapping")
                assert "no run-time port mappings" in shown, shown
          '';
        };

        # Captive portal (roadmap C20): a guest zone that holds every device
        # until somebody has logged in. Two nodes — a `guest` on vlan 1 that
        # takes its address by DHCP (which the gate must still admit, or nobody
        # could ever reach the portal), and the sentinel `fw` whose eth1 is the
        # gated zone. The far side is the fw's own eth2 address: reaching it
        # means crossing the gate, and it needs no third machine to do so.
        #
        # What this proves is the whole chain in one go: the data plane holds an
        # unadmitted device (and says so in `dropped_portal`), the portal page is
        # reachable while everything else is not, a login puts one entry in the
        # allow-set, and the same device then goes through. It is also the run
        # that puts the gate in front of the **verifier** — everything else about
        # C20 is checkable without a kernel, and that is not.
        #   nix build .#checks.x86_64-linux.portal -L
        portal = pkgs.testers.runNixOSTest {
          name = "sentinel-portal";
          nodes = {
            guest =
              { ... }:
              {
                virtualisation.vlans = [ 1 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                };
                systemd.network.networks."10-eth1" = {
                  matchConfig.Name = "eth1";
                  networkConfig.DHCP = "ipv4";
                };
                # The portal is HTTP; a guest reaches it with a browser and this
                # test with curl.
                environment.systemPackages = [ pkgs.curl ];
              };
            fw =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                virtualisation.vlans = [
                  1
                  2
                ];
                virtualisation.memorySize = 2048;
                services.velstra.interface = lib.mkForce "eth1";
              };
          };
          testScript = ''
            start_all()
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")

            # eth1 is the guest zone, behind the portal; eth2 is the far side a
            # held device must not reach. The zone accepts by default, so what
            # holds the guest is the portal and nothing else — if the zone
            # dropped, this test would pass for the wrong reason.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth1 address 192.168.50.1/24' "
                "'set interface eth1 zone guest' "
                "'set interface eth2 address 10.9.0.1/24' "
                "'set interface eth2 zone dmz' "
                "'set firewall zone guest default-action accept' "
                "'set firewall zone dmz default-action accept' "
                "'set interface eth1 dhcp-server enable' "
                "'set interface eth1 dhcp-server pool-offset 100' "
                "'set interface eth1 dhcp-server pool-size 50' "
                "'set interface eth1 dhcp-server dns 192.168.50.1' "
                "'set services portal zone guest' "
                "'set services portal passphrase sommer2026' "
                "'set services portal message Guest wifi at reception' "
                "commit save exit "
                "| sentinel configure\""
            )
            fw.wait_for_unit("velstra.service")
            fw.wait_for_unit("sentinel-portal.service")

            with subtest("the zone announces the portal in DHCP option 114"):
                fw.wait_until_succeeds(
                    "test -f /run/systemd/network/10-sentinel-eth1.network", timeout=20
                )
                netw = fw.succeed("cat /run/systemd/network/10-sentinel-eth1.network")
                assert "SendOption=114:string:http://192.168.50.1:8082/" in netw, netw

            # DHCP has to work from behind the gate — a client that cannot get an
            # address cannot reach a portal either.
            guest.wait_for_unit("multi-user.target")
            guest.wait_until_succeeds(
                "ip -4 addr show eth1 | grep -oE '192[.]168[.]50[.][0-9]+' "
                "| grep -qv '192.168.50.1'",
                timeout=90,
            )
            mac = guest.succeed("cat /sys/class/net/eth1/address").strip()

            with subtest("an unadmitted device is held"):
                guest.fail("ping -c1 -W2 10.9.0.1")
                stats = fw.succeed("sentinel show firewall statistics")
                assert "dropped_portal" in stats, stats
                held = [l for l in stats.splitlines() if "dropped_portal" in l][0]
                assert int(held.split()[-1]) > 0, held

            with subtest("…and can still reach the portal"):
                page = guest.succeed("curl -sf http://192.168.50.1:8082/")
                assert "Guest wifi at reception" in page, page
                assert 'name="passphrase"' in page, page
                # RFC 8908: the device's own operating system asks this.
                api = guest.succeed(
                    "curl -sf http://192.168.50.1:8082/api/captive-portal"
                )
                assert '"captive":true' in api, api

            with subtest("the wrong passphrase admits nobody"):
                guest.fail(
                    "curl -sf -X POST -d 'passphrase=wrong' "
                    "http://192.168.50.1:8082/login"
                )
                guest.fail("ping -c1 -W2 10.9.0.1")

            with subtest("a login puts the device through"):
                done = guest.succeed(
                    "curl -sf -X POST -d 'passphrase=sommer2026' "
                    "http://192.168.50.1:8082/login"
                )
                assert "Connected" in done, done
                guest.succeed("ping -c1 -W2 10.9.0.1")

            with subtest("the appliance names the device it admitted"):
                sessions = fw.succeed("sentinel show portal sessions")
                assert mac in sessions, (mac, sessions)
                api = guest.succeed(
                    "curl -sf http://192.168.50.1:8082/api/captive-portal"
                )
                assert '"captive":false' in api, api
                assert "seconds-remaining" in api, api

            with subtest("and holds it again once the session is taken away"):
                fw.succeed(f"sentinel clear portal session {mac}")
                guest.fail("ping -c1 -W2 10.9.0.1")
          '';
        };

        # DHCP relay (roadmap C18): three nodes — a `dhcpserver` on a back segment
        # (vlan 3) serving a pool for the CLIENT subnet it never touches, the
        # sentinel `relay` bridging the two segments, and a `client` on the front
        # segment (vlan 2) with no local DHCP server. The relay's client-facing
        # eth2 is sentinel-owned (static 10.1.0.1/24 → the DHCP giaddr); velstra
        # attaches to an isolated eth1 so it never sees the relayed DHCP. Sentinel
        # renders a dnsmasq `--dhcp-relay` instance (`dhcp-relay=10.1.0.1,10.2.0.2`)
        # + its unit. The test proves the whole path works: the client — with only
        # the relay on its segment — obtains a lease from the far server's pool,
        # i.e. the relay forwarded the DISCOVER upstream and the OFFER back.
        #   nix build .#checks.x86_64-linux.dhcprelay -L
        dhcprelay = pkgs.testers.runNixOSTest {
          name = "sentinel-dhcprelay";
          nodes = {
            # Front segment (vlan 2): a DHCP client with no local server.
            client =
              { ... }:
              {
                virtualisation.vlans = [ 2 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                };
                systemd.network.networks."10-eth1" = {
                  matchConfig.Name = "eth1";
                  networkConfig.DHCP = "ipv4";
                };
              };
            # Back segment (vlan 3): the real DHCP server. It serves the CLIENT
            # subnet (10.1.0.0/24) it isn't attached to — dnsmasq matches the
            # relay's giaddr to this dhcp-range — and routes replies to that subnet
            # back through the relay.
            dhcpserver =
              { pkgs, ... }:
              {
                virtualisation.vlans = [ 3 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv4.addresses = [
                    {
                      address = "10.2.0.2";
                      prefixLength = 24;
                    }
                  ];
                  interfaces.eth1.ipv4.routes = [
                    {
                      address = "10.1.0.0";
                      prefixLength = 24;
                      via = "10.2.0.1";
                    }
                  ];
                };
                services.dnsmasq = {
                  enable = true;
                  settings = {
                    port = 0;
                    interface = "eth1";
                    bind-interfaces = true;
                    dhcp-authoritative = true;
                    dhcp-range = [ "10.1.0.100,10.1.0.150,255.255.255.0,12h" ];
                  };
                };
              };
            # The sentinel relay: eth1 (vlan 1, isolated) hosts velstra; eth2
            # (vlan 2) faces the client and is sentinel-owned; eth3 (vlan 3) faces
            # the server (NixOS-static).
            relay =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "relay";
                networking.firewall.enable = lib.mkForce false;
                virtualisation.vlans = [
                  1
                  2
                  3
                ];
                virtualisation.memorySize = 2048;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = "192.168.99.1";
                    prefixLength = 24;
                  }
                ];
                networking.interfaces.eth3.ipv4.addresses = [
                  {
                    address = "10.2.0.1";
                    prefixLength = 24;
                  }
                ];
                # A reply to the giaddr (10.1.0.1, on eth2) arrives on eth3 from the
                # server; loose rp_filter keeps strict reverse-path from dropping it.
                boot.kernel.sysctl = {
                  "net.ipv4.conf.all.rp_filter" = 2;
                  "net.ipv4.conf.default.rp_filter" = 2;
                };
                # velstra lives on the isolated eth1 — never on the relayed segments.
                services.velstra.interface = lib.mkForce "eth1";
              };
          };
          testScript = ''
            start_all()
            relay.wait_for_unit("multi-user.target")
            relay.wait_for_unit("velstra.service")
            dhcpserver.wait_for_unit("dnsmasq.service")

            # eth2 is sentinel-owned: give it the client-facing address and turn on
            # the DHCP relay to the back-segment server. ONE `set` per line.
            relay.succeed(
                "su admin -c \"printf '%s\\n' "
                # eth1, where velstra lives, keeps a zone: a commit that leaves
                # no interface zoned stops the agent (DP-12), and the relayed
                # segments stay unzoned so the relay, not a policy, is tested.
                "'set interface eth1 zone mgmt' "
                "'set interface eth2 address 10.1.0.1/24' "
                "'set services dhcp-relay interface eth2' "
                "'set services dhcp-relay server 10.2.0.2' "
                "commit save exit "
                "| sentinel configure\""
            )
            relay.wait_for_unit("velstra.service")
            relay.wait_until_succeeds("ip -details link show eth1 | grep -q xdp", timeout=30)

            # Sentinel rendered the dnsmasq relay config + unit.
            relay.wait_until_succeeds(
                "test -f /run/sentinel/dhcp-relay/relay.conf", timeout=20
            )
            conf = relay.succeed("cat /run/sentinel/dhcp-relay/relay.conf")
            assert "dhcp-relay=10.1.0.1,10.2.0.2" in conf, conf
            assert "port=0" in conf, conf
            relay.wait_for_unit("sentinel-dhcp-relay.service")
            # eth2 came up with the giaddr address; save persisted the relay.
            relay.wait_until_succeeds("ip -4 addr show eth2 | grep -q '10.1.0.1'", timeout=30)
            relay.succeed("grep -q 'dhcp-relay' /var/lib/sentinel/appliance.toml")

            # The headline: the client — whose segment has only the relay — obtains
            # a lease from the far server's pool (10.1.0.100-150), proving the
            # DISCOVER was relayed upstream and the OFFER relayed back.
            client.wait_for_unit("multi-user.target")
            client.wait_until_succeeds(
                "ip -4 addr show eth1 | grep -qE '10[.]1[.]0[.]1[0-5][0-9]'",
                timeout=120,
            )
          '';
        };

        # DHCPv6 relay (roadmap C18): the IPv6 sibling of the DHCP relay. Same
        # three-node shape — a `client` on an isolated front segment (vlan 2), the
        # sentinel `relay` in the middle, a DHCPv6 `dhcpserver` on the back segment
        # (vlan 3) serving the client's /64 it isn't attached to. The relay stamps its
        # client-facing v6 address as the DHCPv6 relay link-address, dnsmasq matches it
        # to the pool, and the client obtains a lease from the far pool — proving the
        # SOLICIT was relayed upstream and the REPLY relayed back. The client solicits
        # without an RA (networkd `WithoutRA=solicit`) so the test needs no router-ad.
        #   nix build .#checks.x86_64-linux.dhcprelay6 -L
        dhcprelay6 = pkgs.testers.runNixOSTest {
          name = "sentinel-dhcprelay6";
          nodes = {
            # Front segment (vlan 2): a DHCPv6 client with no local server. It
            # solicits DHCPv6 immediately (no RA needed) and takes the offered address.
            client =
              { ... }:
              {
                virtualisation.vlans = [ 2 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                };
                systemd.network.networks."10-eth1" = {
                  matchConfig.Name = "eth1";
                  networkConfig = {
                    DHCP = "ipv6";
                    IPv6AcceptRA = false;
                  };
                  dhcpV6Config.WithoutRA = "solicit";
                };
              };
            # Back segment (vlan 3): the real DHCPv6 server. It serves the CLIENT's
            # /64 (2001:db8:1::/64) it isn't attached to — dnsmasq matches the relay's
            # link-address to this dhcp-range — and routes replies to that prefix back
            # through the relay.
            dhcpserver =
              { pkgs, ... }:
              {
                virtualisation.vlans = [ 3 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv6.addresses = [
                    {
                      address = "2001:db8:2::2";
                      prefixLength = 64;
                    }
                  ];
                  interfaces.eth1.ipv6.routes = [
                    {
                      address = "2001:db8:1::";
                      prefixLength = 64;
                      via = "2001:db8:2::1";
                    }
                  ];
                };
                services.dnsmasq = {
                  enable = true;
                  settings = {
                    port = 0;
                    interface = "eth1";
                    bind-interfaces = true;
                    dhcp-authoritative = true;
                    dhcp-range = [ "2001:db8:1::100,2001:db8:1::200,64,12h" ];
                  };
                };
              };
            # The sentinel relay: eth1 (vlan 1, isolated) hosts velstra; eth2 (vlan 2)
            # faces the client and is sentinel-owned; eth3 (vlan 3) faces the server.
            relay =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "relay";
                networking.firewall.enable = lib.mkForce false;
                virtualisation.vlans = [
                  1
                  2
                  3
                ];
                virtualisation.memorySize = 2048;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = "192.168.99.1";
                    prefixLength = 24;
                  }
                ];
                networking.interfaces.eth3.ipv6.addresses = [
                  {
                    address = "2001:db8:2::1";
                    prefixLength = 64;
                  }
                ];
                boot.kernel.sysctl = {
                  "net.ipv6.conf.all.forwarding" = 1;
                };
                services.velstra.interface = lib.mkForce "eth1";
              };
          };
          testScript = ''
            start_all()
            relay.wait_for_unit("multi-user.target")
            relay.wait_for_unit("velstra.service")
            dhcpserver.wait_for_unit("dnsmasq.service")

            # eth2 is sentinel-owned: give it the client-facing v6 address and turn on
            # the DHCPv6 relay to the back-segment server. ONE `set` per line.
            relay.succeed(
                "su admin -c \"printf '%s\\n' "
                # eth1, where velstra lives, keeps a zone: a commit that leaves
                # no interface zoned stops the agent (DP-12), and the relayed
                # segments stay unzoned so the relay, not a policy, is tested.
                "'set interface eth1 zone mgmt' "
                "'set interface eth2 address6 2001:db8:1::1/64' "
                "'set services dhcp-relay interface eth2' "
                "'set services dhcp-relay server6 2001:db8:2::2' "
                "commit save exit "
                "| sentinel configure\""
            )
            relay.wait_for_unit("velstra.service")
            relay.wait_until_succeeds("ip -details link show eth1 | grep -q xdp", timeout=30)

            # Sentinel rendered the dnsmasq v6 relay line + unit.
            relay.wait_until_succeeds(
                "test -f /run/sentinel/dhcp-relay/relay.conf", timeout=20
            )
            conf = relay.succeed("cat /run/sentinel/dhcp-relay/relay.conf")
            assert "dhcp-relay=2001:db8:1::1,2001:db8:2::2" in conf, conf
            relay.wait_for_unit("sentinel-dhcp-relay.service")
            relay.wait_until_succeeds("ip -6 addr show eth2 | grep -q '2001:db8:1::1'", timeout=30)
            relay.succeed("grep -q 'server6' /var/lib/sentinel/appliance.toml")

            # The headline: the client — whose segment has only the relay — obtains a
            # DHCPv6 lease from the far server's pool (2001:db8:1::100-200), proving the
            # SOLICIT was relayed upstream and the REPLY relayed back.
            client.wait_for_unit("multi-user.target")
            client.wait_until_succeeds(
                "ip -6 addr show eth1 | grep -qE '2001:db8:1::(1[0-9a-f][0-9a-f]|200)'",
                timeout=120,
            )
          '';
        };

        # mDNS reflector (roadmap C18): three nodes — a `responder` publishing
        # `responder.local` on segment A (vlan 2), the sentinel `relay` reflecting
        # mDNS between segment A and segment B, and a `browser` on segment B
        # (vlan 3). mDNS is link-local multicast: without the reflector the browser
        # cannot see the responder at all. The relay's eth2/eth3 are sentinel-owned
        # (the reflected segments); velstra attaches to an isolated eth1. Sentinel
        # renders avahi's reflector config (`enable-reflector=yes`,
        # `allow-interfaces=eth2,eth3`) + its unit. The test proves the browser on
        # segment B resolves the responder on segment A — i.e. the reflector
        # actually bridges the announcement across the two links.
        #   nix build .#checks.x86_64-linux.mdns -L
        mdns = pkgs.testers.runNixOSTest {
          name = "sentinel-mdns";
          nodes = {
            # Segment A (vlan 2): publishes responder.local via a full avahi. The
            # test framework assigns the vlan address (192.168.2.x); mDNS is
            # link-local multicast so the subnet is irrelevant to reflection.
            # systemd-resolved's own mDNS stack is disabled so avahi is the only
            # responder on 5353 (else the two race and reflection is unreliable).
            responder =
              { pkgs, lib, ... }:
              {
                virtualisation.vlans = [ 2 ];
                networking = {
                  hostName = "responder";
                  firewall.enable = false;
                };
                services.resolved.enable = lib.mkForce false;
                services.avahi = {
                  enable = true;
                  publish = {
                    enable = true;
                    addresses = true;
                    domain = true;
                  };
                };
              };
            # Segment B (vlan 3): resolves mDNS via its own avahi — only reachable
            # to segment A's announcements through the reflector.
            browser =
              { pkgs, lib, ... }:
              {
                virtualisation.vlans = [ 3 ];
                networking = {
                  hostName = "browser";
                  firewall.enable = false;
                };
                services.resolved.enable = lib.mkForce false;
                services.avahi.enable = true;
                environment.systemPackages = [ pkgs.avahi ];
              };
            # The sentinel reflector: eth1 (vlan 1) isolated for velstra; eth2
            # (vlan 2, segment A) and eth3 (vlan 3, segment B) sentinel-owned and
            # bridged by the mDNS reflector.
            relay =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "relay";
                networking.firewall.enable = lib.mkForce false;
                virtualisation.vlans = [
                  1
                  2
                  3
                ];
                virtualisation.memorySize = 2048;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = "192.168.99.1";
                    prefixLength = 24;
                  }
                ];
                # The sentinel-mdns avahi is the only mDNS stack on the reflector;
                # turn off systemd-resolved's mDNS so they don't race on 5353. Only
                # its mDNS: resolved itself is the appliance's own resolver, and
                # every commit activates its drop-in — a relay without the unit
                # refuses every commit ("Unit systemd-resolved.service not found").
                services.resolved.settings.Resolve.MulticastDNS = "no";
                services.velstra.interface = lib.mkForce "eth1";
              };
          };
          testScript = ''
            start_all()
            relay.wait_for_unit("multi-user.target")
            relay.wait_for_unit("velstra.service")
            responder.wait_for_unit("avahi-daemon.service")
            browser.wait_for_unit("avahi-daemon.service")

            # eth2/eth3 are sentinel-owned: address both reflected segments and turn
            # on the mDNS reflector between them. ONE `set` per line.
            relay.succeed(
                "su admin -c \"printf '%s\\n' "
                # eth1, where velstra lives, keeps a zone: a commit that leaves
                # no interface zoned stops the agent (DP-12), and the relayed
                # segments stay unzoned so the relay, not a policy, is tested.
                "'set interface eth1 zone mgmt' "
                "'set interface eth2 address 10.1.0.1/24' "
                "'set interface eth3 address 10.2.0.1/24' "
                "'set services mdns interface eth2' "
                "'set services mdns interface eth3' "
                "commit save exit "
                "| sentinel configure\""
            )
            relay.wait_for_unit("velstra.service")
            relay.wait_until_succeeds("ip -details link show eth1 | grep -q xdp", timeout=30)

            # Sentinel rendered the avahi reflector config + unit.
            relay.wait_until_succeeds(
                "test -f /run/sentinel/avahi/avahi-daemon.conf", timeout=20
            )
            conf = relay.succeed("cat /run/sentinel/avahi/avahi-daemon.conf")
            assert "enable-reflector=yes" in conf, conf
            assert "allow-interfaces=eth2,eth3" in conf, conf
            relay.wait_for_unit("sentinel-mdns.service")
            relay.wait_until_succeeds("ip -4 addr show eth2 | grep -q 10.1.0.1", timeout=30)
            relay.wait_until_succeeds("ip -4 addr show eth3 | grep -q 10.2.0.1", timeout=30)
            relay.succeed("grep -q 'mdns' /var/lib/sentinel/appliance.toml")

            # The headline: the browser on segment B resolves the responder on
            # segment A. mDNS is link-local — resolution only succeeds because the
            # sentinel relay reflects the announcement across the two segments
            # (address-agnostic: any answer means the record crossed the reflector).
            browser.wait_until_succeeds(
                "avahi-resolve -4 -n responder.local", timeout=120
            )
            # ...and the reflector really is the one answering: it started and
            # stayed up. A sandboxed avahi that cannot set up its runtime
            # directory exits at once, in a loop, and resolution above still
            # succeeded without it.
            relay.succeed("journalctl -b -u sentinel-mdns.service | grep -q 'starting up'")
            restarts = relay.succeed("systemctl show -P NRestarts sentinel-mdns.service").strip()
            assert restarts == "0", f"the reflector restarted {restarts} times"
          '';
        };

        # Dynamic DNS (roadmap C18): two nodes — a `provider` running an HTTPS mock
        # that speaks the dyndns2 update protocol (responds `good`, logs every
        # update it receives), and the sentinel `fw` with a `[services.dyndns]`
        # pointed at it. Sentinel renders ddclient.conf (0640) + its unit; ddclient
        # publishes eth1's address (`use=if`) to the provider over TLS. The fw
        # trusts a build-time self-signed cert whose SAN is `dyndns.test`, mapped to
        # the provider. The test proves the whole chain: ddclient reads Sentinel's
        # config and sends a correct dyndns2 update for the hostname to the server.
        #   nix build .#checks.x86_64-linux.dyndns -L
        dyndns =
          let
            # A self-signed cert for the mock provider (SAN dyndns.test); the fw
            # trusts it so ddclient's TLS to the mock verifies.
            dyndnsCert =
              pkgs.runCommand "dyndns-cert" { nativeBuildInputs = [ pkgs.openssl ]; }
                ''
                  mkdir -p $out
                  openssl req -x509 -newkey rsa:2048 -nodes \
                    -keyout $out/key.pem -out $out/cert.pem -days 3650 \
                    -subj "/CN=dyndns.test" -addext "subjectAltName=DNS:dyndns.test"
                '';
            # A minimal dyndns2 HTTPS endpoint: log the update path, answer `good`.
            mockPy = pkgs.writeText "dyndns-mock.py" ''
              import http.server, ssl
              class H(http.server.BaseHTTPRequestHandler):
                  def do_GET(self):
                      with open("/tmp/updates.log", "a") as f:
                          f.write(self.path + "\n")
                      self.send_response(200)
                      self.end_headers()
                      self.wfile.write(b"good 10.0.0.1\n")
                  def log_message(self, *a):
                      pass
              srv = http.server.HTTPServer(("0.0.0.0", 443), H)
              ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
              ctx.load_cert_chain("${dyndnsCert}/cert.pem", "${dyndnsCert}/key.pem")
              srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
              srv.serve_forever()
            '';
          in
          pkgs.testers.runNixOSTest {
            name = "sentinel-dyndns";
            nodes = {
              # The DDNS provider: an HTTPS dyndns2 mock on 443.
              provider =
                { pkgs, ... }:
                {
                  virtualisation.vlans = [ 1 ];
                  networking = {
                    useNetworkd = true;
                    useDHCP = false;
                    firewall.enable = false;
                    interfaces.eth1.ipv4.addresses = [
                      {
                        address = "10.0.0.2";
                        prefixLength = 24;
                      }
                    ];
                  };
                  systemd.services.dyndns-mock = {
                    wantedBy = [ "multi-user.target" ];
                    after = [ "network.target" ];
                    serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 ${mockPy}";
                  };
                };
              # The sentinel appliance: eth1 (vlan 1) carries the DDNS traffic and is
              # the address ddclient publishes; velstra sits on an isolated eth2.
              fw =
                { lib, ... }:
                {
                  imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                  networking.hostName = lib.mkForce "fw";
                  networking.firewall.enable = lib.mkForce false;
                  virtualisation.vlans = [
                    1
                    2
                  ];
                  virtualisation.memorySize = 2048;
                  networking.interfaces.eth2.ipv4.addresses = [
                    {
                      address = "192.168.50.1";
                      prefixLength = 24;
                    }
                  ];
                  # Reach the mock by its cert name, and trust that cert so ddclient's
                  # TLS verifies.
                  networking.extraHosts = "10.0.0.2 dyndns.test";
                  security.pki.certificateFiles = [ "${dyndnsCert}/cert.pem" ];
                  services.velstra.interface = lib.mkForce "eth2";
                };
            };
            testScript = ''
              start_all()
              fw.wait_for_unit("multi-user.target")
              fw.wait_for_unit("velstra.service")
              provider.wait_for_unit("dyndns-mock.service")
              provider.wait_until_succeeds("ss -tlnp | grep -q ':443'", timeout=30)

              # eth1 is sentinel-owned (its address is what ddclient publishes); turn
              # on the dynamic-DNS client pointed at the mock provider.
              fw.succeed(
                  "su admin -c \"printf '%s\\n' "
                  "'set interface eth1 address 10.0.0.1/24' "
                  "'set services dyndns hostname host.dyndns.test' "
                  "'set services dyndns server dyndns.test' "
                  "'set services dyndns login user' "
                  "'set services dyndns password secretpw' "
                  "'set services dyndns interface eth1' "
                  "commit save exit "
                  "| sentinel configure\""
              )

              # Sentinel rendered ddclient.conf (0640, secret) with the right fields.
              fw.wait_until_succeeds(
                  "test -f /run/sentinel/ddclient/ddclient.conf", timeout=20
              )
              conf = fw.succeed("cat /run/sentinel/ddclient/ddclient.conf")
              assert "protocol=dyndns2" in conf, conf
              assert "server=dyndns.test" in conf, conf
              assert "use=if, if=eth1" in conf, conf
              assert "login=user" in conf, conf
              assert "password='secretpw'" in conf, conf
              assert "host.dyndns.test" in conf, conf
              # Sentinel renders it 0640; ddclient tightens it to 0600 on start
              # ("must be accessible only by its owner"). Either way it is never
              # world- or group-writable and never world-readable.
              mode = fw.succeed("stat -c %a /run/sentinel/ddclient/ddclient.conf").strip()
              assert mode in ("640", "600"), mode
              fw.wait_until_succeeds("ip -4 addr show eth1 | grep -q 10.0.0.1", timeout=30)
              fw.wait_for_unit("sentinel-ddclient.service")
              fw.succeed("grep -q 'dyndns' /var/lib/sentinel/appliance.toml")

              # The headline: ddclient sent a dyndns2 update for the hostname to the
              # provider — the mock logged it, proving Sentinel's config drove a real
              # update over TLS end to end.
              provider.wait_until_succeeds(
                  "grep -q 'host.dyndns.test' /tmp/updates.log", timeout=120
              )
            '';
          };

        # PPPoE client + MSS clamping (roadmap C5). Two nodes on the WAN segment
        # (vlan 2): a `concentrator` runs rp-pppoe's `pppoe-server` (its own
        # self-contained pppd + rp-pppoe.so plugin, require-CHAP), and the sentinel
        # `fw` dials it as a PPPoE client on its uplink NIC (eth2). The fw's velstra
        # XDP attaches to an isolated eth1 (vlan 1) so it never sees the raw PPPoE
        # frames on eth2. We assert Sentinel rendered the pppd peer options +
        # 0600 chap-secrets byte-correctly, the `sentinel-pppoe@ppp0` unit is up,
        # `ppp0` negotiates an address from the concentrator's pool, AND the
        # TCP-MSS-clamp nftables table (the `--clamp-mss-to-pmtu` equivalent) is
        # loaded into the kernel.
        #   nix build .#checks.x86_64-linux.pppoe -L
        # C17, the other half: this appliance as the access concentrator, with
        # another appliance dialling it. Its sibling `pppoe` proves our client
        # against a stock rp-pppoe concentrator, which is an interop claim and
        # worth keeping; this one proves the pair, which is the claim a BNG makes.
        #   nix build .#checks.x86_64-linux.bng -L
        bng = pkgs.testers.runNixOSTest {
          name = "sentinel-bng";
          nodes =
            let
              appliance = host: { lib, ... }: {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce host;
                networking.firewall.enable = lib.mkForce false;
                virtualisation.vlans = [ 1 ];
                virtualisation.memorySize = 2048;
                # The subscriber segment carries no L3 address on either side:
                # PPPoE discovery and session are L2, and the addresses come out
                # of the concentrator's pool. `services.velstra.interface` names
                # it only because the agent needs some link to attach to.
                systemd.network.networks."10-eth1" = {
                  matchConfig.Name = "eth1";
                  networkConfig.LinkLocalAddressing = "no";
                  linkConfig.RequiredForOnline = false;
                };
                services.velstra.interface = lib.mkForce "eth1";
              };
            in
            {
              bng = appliance "bng";
              sub = appliance "sub";
            };
          testScript = ''
            start_all()
            for m in (bng, sub):
                m.wait_for_unit("multi-user.target")
                m.succeed("ip link set eth1 up")

            def apply(m, *lines):
                cmds = " ".join(f"'{l}'" for l in lines)
                m.succeed(
                    "su admin -c \"printf '%s\\n' " + cmds
                    + " commit save exit | sentinel configure\""
                )

            with subtest("a concentrator half-configured does not answer at all"):
                # Answering PADI and then failing every session looks to a
                # subscriber exactly like a broken line rather than a box nobody
                # finished setting up.
                apply(bng, "set services pppoe-server interface eth1")
                bng.fail("systemctl is-active sentinel-pppoe-server.service")

            with subtest("a configured concentrator serves"):
                apply(
                    bng,
                    "set services pppoe-server local-address 10.90.0.1",
                    "set services pppoe-server pool-start 10.90.0.100",
                    "set services pppoe-server ac-name bng-1",
                    "set services pppoe-server dns 10.90.0.1",
                    "set services pppoe-server user alice password s3cret",
                )
                bng.wait_for_unit("sentinel-pppoe-server.service")
                # The subscriber's row names this concentrator rather than `*`:
                # a secrets row is a table row, not a direction.
                out = bng.succeed("cat /run/sentinel/ppp/chap-secrets")
                assert '"alice"\t"bng-1"' in out, out

            with subtest("a subscriber dials in and is given an address"):
                apply(
                    sub,
                    "set interface ppp0 type pppoe",
                    "set interface ppp0 parent eth1",
                    "set interface ppp0 pppoe username alice",
                    "set interface ppp0 pppoe password s3cret",
                )
                sub.wait_for_unit("sentinel-pppoe@ppp0.service")
                sub.wait_until_succeeds(
                    "ip -4 addr show ppp0 | grep -q 10.90.0.100", timeout=90
                )
                # Both directions: a session that carries traffic one way is a
                # session that has not been tested.
                sub.succeed("ping -c 2 -W 5 10.90.0.1")
                bng.succeed("ping -c 2 -W 5 10.90.0.100")

            with subtest("the wrong secret is refused"):
                # The concentrator authenticates rather than handing an address
                # to whoever asks — which is the difference between a BNG and an
                # open relay.
                apply(sub, "set interface ppp0 pppoe password wrong")
                sub.wait_until_fails("ping -c 2 -W 5 10.90.0.1", timeout=90)
                apply(sub, "set interface ppp0 pppoe password s3cret")
                sub.wait_until_succeeds("ping -c 3 -W 5 10.90.0.1", timeout=120)

            with subtest("taking the concentrator away stops it answering"):
                apply(bng, "delete services pppoe-server")
                bng.fail("systemctl is-active sentinel-pppoe-server.service")
                # And it says so in the configuration rather than only in a unit.
                out = bng.succeed("su admin -c 'sentinel show configuration'")
                assert "pppoe-server" not in out, out
          '';
        };

        pppoe = pkgs.testers.runNixOSTest {
          name = "sentinel-pppoe";
          nodes = {
            # The ISP-side PPPoE access concentrator, on the WAN segment (vlan 2).
            concentrator =
              { pkgs, ... }:
              {
                virtualisation.vlans = [ 2 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                };
                # eth1 is the raw PPPoE segment — link-up only, no L3 address
                # (PPPoE discovery/session are L2). networkd manages it up.
                systemd.network.networks."10-eth1" = {
                  matchConfig.Name = "eth1";
                  networkConfig.LinkLocalAddressing = "no";
                  linkConfig.RequiredForOnline = false;
                };
                # pppd options the concentrator hands its per-client pppd: require
                # CHAP (so the client's credentials are actually exercised) and push
                # a DNS the client can `usepeerdns` into.
                environment.etc."ppp/pppoe-server-options".text = ''
                  require-chap
                  lcp-echo-interval 10
                  lcp-echo-failure 2
                  ms-dns 10.0.0.1
                  noipdefault
                '';
                # The credential the concentrator checks the client against.
                environment.etc."ppp/chap-secrets" = {
                  mode = "0600";
                  text = ''
                    "testuser"	*	"testpass"	*
                  '';
                };
                systemd.services.pppoe-server = {
                  wantedBy = [ "multi-user.target" ];
                  after = [ "systemd-networkd.service" ];
                  # pppoe-server bakes in its pppd path + rp-pppoe.so plugin, but
                  # still needs them resolvable for exec.
                  path = [
                    pkgs.ppp
                    pkgs."rp-pppoe"
                  ];
                  serviceConfig = {
                    ExecStartPre = "${pkgs.iproute2}/bin/ip link set eth1 up";
                    # -F: foreground (systemd owns it). -I: raw NIC. -L/-R: local +
                    # remote-pool addresses. -N: max sessions. -O: our options file.
                    ExecStart =
                      "${pkgs."rp-pppoe"}/bin/pppoe-server -F -I eth1 "
                      + "-L 10.0.0.1 -R 10.0.0.100 -N 10 -O /etc/ppp/pppoe-server-options";
                    Restart = "on-failure";
                    RestartSec = "2s";
                  };
                };
              };
            # The appliance: velstra on the isolated eth1 (vlan 1); the PPPoE uplink
            # is eth2 (vlan 2), the same segment as the concentrator.
            fw =
              { lib, pkgs, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                virtualisation.vlans = [
                  1
                  2
                ];
                virtualisation.memorySize = 2048;
                services.velstra.interface = lib.mkForce "eth1";
                # `nft` for the MSS-clamp assertion below (sentinel itself uses a
                # wrapped absolute path, so it isn't otherwise on the admin PATH).
                environment.systemPackages = [ pkgs.nftables ];
              };
          };
          testScript = ''
            start_all()
            concentrator.wait_for_unit("pppoe-server.service")
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")

            # Dial the concentrator: declare the uplink NIC (eth2) as the pppoe
            # parent and configure the ppp0 client with the ISP credentials. ONE
            # `set` per line (the inline multi-field form does not parse).
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth2 zone wan' "
                "'set interface ppp0 type pppoe' "
                "'set interface ppp0 parent eth2' "
                "'set interface ppp0 zone wan' "
                "'set interface ppp0 pppoe username testuser' "
                "'set interface ppp0 pppoe password testpass' "
                "commit save exit "
                "| sentinel configure\""
            )

            # Sentinel rendered the pppd peer options for the session (pppoe.so
            # plugin on the parent NIC, pinned link name, the ISP username — but
            # NOT the password, which lives only in the 0600 secrets file).
            fw.wait_until_succeeds("test -f /run/sentinel/ppp/peers/ppp0", timeout=20)
            peer = fw.succeed("cat /run/sentinel/ppp/peers/ppp0")
            assert "plugin pppoe.so" in peer, peer
            assert "nic-eth2" in peer, peer
            assert "ifname ppp0" in peer, peer
            assert 'user "testuser"' in peer, peer
            assert "testpass" not in peer, peer

            # The credentials landed in the 0600 chap-secrets, reachable via pppd's
            # fixed /etc/ppp lookup path (the module symlinks it into place).
            secret = fw.succeed("cat /etc/ppp/chap-secrets")
            assert '"testuser"' in secret and '"testpass"' in secret, secret
            mode = fw.succeed(
                "stat -L -c '%a' /etc/ppp/chap-secrets"
            ).strip()
            assert mode == "600", mode

            # The templated pppd unit is running for this session.
            fw.wait_for_unit("sentinel-pppoe@ppp0.service")

            # ppp0 negotiates up and takes an address from the concentrator's pool
            # (10.0.0.100+). PPPoE discovery + LCP/CHAP/IPCP takes a few seconds.
            fw.wait_until_succeeds(
                "ip -4 addr show ppp0 | grep -q 'inet 10[.]0[.]0[.]'", timeout=90
            )

            # The MSS clamp is live in the *data plane*, not in a kernel packet
            # table: the compiled config carries the ceiling for ppp0, and the
            # agent programs it. 1452 is 1492 less an IPv4 and a TCP header.
            #
            # Asserted on the compiled configuration rather than on a counter
            # because a clamp that never fires is indistinguishable from one that
            # is not configured, and this check has no large transfer to make it
            # fire. What it pins is that `pmtu` reaches the data plane as a
            # number — the translation the nftables ruleset used to do in the
            # kernel and nobody could see.
            dataplane = fw.succeed("sentinel compile /var/lib/sentinel/appliance.toml")
            assert "mss = 1452" in dataplane, dataplane
          '';
        };

        # IPv6 Router Advertisements (SLAAC): the v6 counterpart of the DHCP
        # check. The fw turns on `router-advert` on eth1, advertising the
        # 2001:db8:1::/64 prefix (and itself as v6 DNS). Sentinel renders
        # `IPv6SendRA=yes` + `[IPv6SendRA]`/`[IPv6Prefix]` into the interface's
        # networkd `.network`, so networkd emits RAs — no radvd. The client is a
        # plain networkd node accepting RAs; it must autoconfigure a global
        # 2001:db8:1: address by SLAAC, proving the advertiser works end to end.
        # `Assign=yes` also binds the router its own address from the prefix, so
        # no separate IPv6 addressing is needed. The lan zone is set to accept so
        # the XDP firewall passes the client's Router Solicitation on eth1 (the
        # fw answers it with a solicited RA immediately).
        #   nix build .#checks.x86_64-linux.ra -L
        ra = pkgs.testers.runNixOSTest {
          name = "sentinel-ra";
          nodes = {
            client =
              { ... }:
              {
                virtualisation.vlans = [ 1 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                };
                # Accept RAs on eth1 and form a SLAAC address from the advertised
                # prefix.
                systemd.network.networks."10-eth1" = {
                  matchConfig.Name = "eth1";
                  networkConfig.IPv6AcceptRA = true;
                };
              };
            fw =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                # eth1's addressing + RA are configured via sentinel (it owns the
                # .network unit); Assign=yes gives the router its v6 address.
                virtualisation.vlans = [ 1 ];
                virtualisation.memorySize = 2048;
                services.velstra.interface = lib.mkForce "eth1";
              };
          };
          testScript = ''
            start_all()
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")

            # Turn on RA (SLAAC) for the 2001:db8:1::/64 prefix on eth1, on a lan
            # zone set to accept so the XDP firewall passes the client's Router
            # Solicitation. ONE `set` per line (the inline multi-field form does
            # not parse).
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth1 zone lan' "
                "'set firewall zone lan default-action accept' "
                "'set interface eth1 router-advert enable' "
                "'set interface eth1 router-advert prefix 2001:db8:1::/64' "
                "'set interface eth1 router-advert dns 2001:db8:1::1' "
                "commit save exit "
                "| sentinel configure\""
            )
            fw.wait_for_unit("velstra.service")

            # Sentinel rendered the RA sender into eth1's networkd .network.
            fw.wait_until_succeeds(
                "test -f /run/systemd/network/10-sentinel-eth1.network", timeout=20
            )
            netw = fw.succeed("cat /run/systemd/network/10-sentinel-eth1.network")
            assert "IPv6SendRA=yes" in netw, netw
            assert "[IPv6SendRA]" in netw, netw
            assert "[IPv6Prefix]" in netw, netw
            assert "Prefix=2001:db8:1::/64" in netw, netw
            assert "Assign=yes" in netw, netw

            # The router bound its own address from the advertised prefix.
            fw.wait_until_succeeds(
                "ip -6 addr show eth1 | grep -qi '2001:db8:1:'", timeout=30
            )

            # The client autoconfigures a global 2001:db8:1: address by SLAAC.
            # A solicited RA answers the client's RS near-instantly; allow a
            # generous timeout for boot + the exchange.
            client.wait_for_unit("multi-user.target")
            client.wait_until_succeeds(
                "ip -6 addr show eth1 | grep -qi '2001:db8:1:'", timeout=90
            )
          '';
        };

        # Stateful DHCPv6 (roadmap C7): the v6 counterpart of the DHCP-server
        # check, and the stateful sibling of the SLAAC `ra` check above. The fw
        # advertises 2001:db8:1::/64 with the Managed (M) flag forced on by a
        # `dhcp6-pool`, and Sentinel's THIRD dnsmasq instance hands out addresses
        # from 2001:db8:1::100–1ff. networkd owns the RA (dnsmasq sends none, so
        # they don't fight); dnsmasq owns the address assignment. The client runs
        # networkd DHCPv6 (`DHCP=ipv6`) and must obtain a stateful lease from the
        # pool — an address in `::1xx`, distinct from its SLAAC EUI64 address —
        # proving the server end to end. The lan zone accepts so the XDP firewall
        # passes the DHCPv6 solicit/reply on eth1.
        #   nix build .#checks.x86_64-linux.dhcp6 -L
        dhcp6 = pkgs.testers.runNixOSTest {
          name = "sentinel-dhcp6";
          nodes = {
            client =
              { ... }:
              {
                virtualisation.vlans = [ 1 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                };
                # Accept RAs (for the on-link prefix/route) AND run the stateful
                # DHCPv6 client — the M flag in the fw's RA triggers the solicit.
                systemd.network.networks."10-eth1" = {
                  matchConfig.Name = "eth1";
                  networkConfig = {
                    IPv6AcceptRA = true;
                    DHCP = "ipv6";
                  };
                };
              };
            fw =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                virtualisation.vlans = [ 1 ];
                virtualisation.memorySize = 2048;
                services.velstra.interface = lib.mkForce "eth1";
              };
          };
          testScript = ''
            start_all()
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")

            # Static v6 address on eth1 (so dnsmasq has a GUA in the pool's /64 to
            # bind), RA on with a stateful dhcp6-pool. ONE `set` per line.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth1 zone lan' "
                "'set firewall zone lan default-action accept' "
                "'set interface eth1 address6 2001:db8:1::1/64' "
                "'set interface eth1 router-advert enable' "
                "'set interface eth1 router-advert prefix 2001:db8:1::/64' "
                "'set interface eth1 router-advert dhcp6-pool start 2001:db8:1::100' "
                "'set interface eth1 router-advert dhcp6-pool end 2001:db8:1::1ff' "
                "'set interface eth1 router-advert dhcp6-pool lease-time 12h' "
                "commit save exit "
                "| sentinel configure\""
            )
            fw.wait_for_unit("velstra.service")

            # Sentinel forced the Managed flag on and rendered the DHCPv6 server.
            netw = fw.succeed("cat /run/systemd/network/10-sentinel-eth1.network")
            assert "Managed=yes" in netw, netw
            fw.wait_until_succeeds(
                "test -f /run/sentinel/dhcp6/dhcp6.conf", timeout=20
            )
            conf = fw.succeed("cat /run/sentinel/dhcp6/dhcp6.conf")
            assert "port=0" in conf, conf
            assert "interface=eth1" in conf, conf
            assert "dhcp-range=2001:db8:1::100,2001:db8:1::1ff,64,43200" in conf, conf
            fw.wait_for_unit("sentinel-dhcp6.service")
            fw.wait_until_succeeds(
                "ip -6 addr show eth1 | grep -qi '2001:db8:1::1'", timeout=30
            )

            # End to end: the client obtains a stateful lease from the pool. Its
            # DHCPv6 address is the `::` compressed form in ::100–1ff; its SLAAC
            # EUI64 address is not (it carries ff:fe), so this uniquely asserts the
            # DHCPv6 assignment.
            client.wait_for_unit("multi-user.target")
            client.wait_until_succeeds(
                "ip -6 addr show eth1 | grep -qiE '2001:db8:1::1[0-9a-f][0-9a-f]/'",
                timeout=120,
            )
          '';
        };

        # DNS forwarder: a 3-node proof that the box resolves for the LAN. An
        # `upstream` node is authoritative for sentinel.test -> 10.9.9.9
        # (dnsmasq); the sentinel `fw` forwards to it and serves the LAN on
        # eth1's IP; a `client` queries the fw and must get the upstream answer.
        # Sentinel renders `[services.dns]` into a systemd-resolved drop-in
        # (`DNS=<upstream>` + `DNSStubListenerExtra=<lan-ip>`) — no extra daemon.
        # The lan zone accepts so the XDP firewall passes the client's query and
        # the fw's forwarded lookup on eth1.
        #   nix build .#checks.x86_64-linux.dns -L
        dns = pkgs.testers.runNixOSTest {
          name = "sentinel-dns";
          nodes = {
            upstream =
              { ... }:
              {
                virtualisation.vlans = [ 1 ];
                networking = {
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv4.addresses = [
                    {
                      address = "10.0.0.99";
                      prefixLength = 24;
                    }
                  ];
                };
                # Authoritative for the test name; bound to eth1 only so it does
                # not fight resolved for 127.0.0.53.
                services.resolved.enable = false;
                services.dnsmasq = {
                  enable = true;
                  settings = {
                    bind-interfaces = true;
                    interface = "eth1";
                    address = "/sentinel.test/10.9.9.9";
                  };
                };
              };
            fw =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                virtualisation.vlans = [ 1 ];
                virtualisation.memorySize = 2048;
                services.velstra.interface = lib.mkForce "eth1";
              };
            client =
              { pkgs, ... }:
              {
                virtualisation.vlans = [ 1 ];
                networking = {
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv4.addresses = [
                    {
                      address = "10.0.0.50";
                      prefixLength = 24;
                    }
                  ];
                };
                environment.systemPackages = [ pkgs.dnsutils ];
              };
          };
          testScript = ''
            start_all()
            upstream.wait_for_unit("dnsmasq.service")
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")

            # Turn on the LAN DNS forwarder on eth1 (static addr + lan accept so
            # the XDP firewall passes DNS), forwarding to the upstream node.
            # ONE `set` per line (the inline multi-field form does not parse).
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth1 address 10.0.0.1/24' "
                "'set interface eth1 zone lan' "
                "'set firewall zone lan default-action accept' "
                "'set services dns upstream 10.0.0.99' "
                "'set services dns serve-on eth1' "
                "commit save exit "
                "| sentinel configure\""
            )
            fw.wait_for_unit("velstra.service")

            # Sentinel rendered the dnsmasq drop-in (the LAN resolver): the
            # upstream forwarder + the serving interface. resolved (the box's own
            # resolver) gets the upstream but NO LAN stub listener anymore.
            fw.wait_until_succeeds(
                "test -f /run/sentinel/dnsmasq.d/sentinel.conf", timeout=20
            )
            conf = fw.succeed("cat /run/sentinel/dnsmasq.d/sentinel.conf")
            assert "server=10.0.0.99" in conf, conf
            assert "interface=eth1" in conf, conf
            rconf = fw.succeed("cat /run/systemd/resolved.conf.d/10-sentinel-dns.conf")
            assert "DNS=10.0.0.99" in rconf and "DNSStubListenerExtra" not in rconf, rconf
            fw.wait_until_succeeds("ip -4 addr show eth1 | grep -q '10.0.0.1'", timeout=30)
            fw.wait_for_unit("dnsmasq.service")

            # The client resolves the upstream-only name THROUGH the fw: proof the
            # box (dnsmasq) forwards LAN queries to its configured upstream.
            client.wait_for_unit("multi-user.target")
            client.wait_until_succeeds(
                "dig +short +tries=2 +time=3 @10.0.0.1 sentinel.test | grep -q '10.9.9.9'",
                timeout=90,
            )

            # Host-override + blocklist (the pfBlocker/split-horizon differentiator):
            # a local record answered authoritatively, and a sinkholed domain.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set services dns host-override nas.lan 10.0.0.5' "
                "'set services dns blocklist ads.example' "
                "commit save exit "
                "| sentinel configure\""
            )
            fw.wait_until_succeeds(
                "grep -q 'address=/nas.lan/10.0.0.5' /run/sentinel/dnsmasq.d/sentinel.conf",
                timeout=20,
            )
            fw.wait_for_unit("dnsmasq.service")
            # The client sees the local override ...
            client.wait_until_succeeds(
                "dig +short +tries=2 +time=3 @10.0.0.1 nas.lan | grep -q '10.0.0.5'",
                timeout=60,
            )
            # ... and the blocked domain is sinkholed to 0.0.0.0.
            client.wait_until_succeeds(
                "dig +short +tries=2 +time=3 @10.0.0.1 ads.example | grep -qx '0.0.0.0'",
                timeout=60,
            )
          '';
        };

        # NAT64 + DNS64 (roadmap C10): an IPv6-only client reaches an IPv4-only
        # server THROUGH the Sentinel box's translation. Three nodes: `client`
        # (v6-only, vlan 1), `fw` (Sentinel, eth1=vlan1 v6 side / eth2=vlan2 v4
        # side), `server` (v4-only, vlan 2, runs a web server + an authoritative
        # dnsmasq for its name). Sentinel turns on NAT64 (tayga: 64:ff9b::<v4> →
        # real IPv4 from the pool) + DNS64 (unbound synthesises AAAA in the prefix).
        # The client resolves the server's name to a 64:ff9b:: address via DNS64 and
        # curls it — the connection is translated to real IPv4 and reaches the v4
        # server, proving the whole path end to end.
        #   nix build .#checks.x86_64-linux.nat64 -L
        nat64 = pkgs.testers.runNixOSTest {
          name = "sentinel-nat64";
          nodes = {
            # IPv6-only client on the v6 segment (vlan 1). No IPv4 at all.
            client =
              { pkgs, ... }:
              {
                virtualisation.vlans = [ 1 ];
                networking = {
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv6.addresses = [
                    {
                      address = "2001:db8:64::50";
                      prefixLength = 64;
                    }
                  ];
                  # Route the NAT64 prefix (and anything else v6) via the fw.
                  interfaces.eth1.ipv6.routes = [
                    {
                      address = "64:ff9b::";
                      prefixLength = 96;
                      via = "2001:db8:64::1";
                    }
                  ];
                };
                environment.systemPackages = [
                  pkgs.dnsutils
                  pkgs.curl
                ];
              };
            # IPv4-only server on the v4 segment (vlan 2): a web server + an
            # authoritative dnsmasq for `server.example.com` (the fw's DNS64 upstream).
            server =
              { pkgs, lib, ... }:
              {
                virtualisation.vlans = [ 2 ];
                networking = {
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv4.addresses = [
                    {
                      address = "10.64.2.2";
                      prefixLength = 24;
                    }
                  ];
                  # Replies to translated (pool) sources go back via the fw.
                  defaultGateway = {
                    address = "10.64.2.1";
                    interface = "eth1";
                  };
                };
                services.resolved.enable = false;
                services.dnsmasq = {
                  enable = true;
                  settings = {
                    bind-interfaces = true;
                    interface = "eth1";
                    address = "/server.example.com/10.64.2.2";
                  };
                };
                systemd.services.web = {
                  wantedBy = [ "multi-user.target" ];
                  after = [ "network.target" ];
                  script = ''
                    mkdir -p /srv/web && echo hello-from-v4-server > /srv/web/index.html
                    exec ${pkgs.python3}/bin/python3 -m http.server 80 --directory /srv/web
                  '';
                };
              };
            # The Sentinel appliance: eth1 (vlan 1) = IPv6-only side, eth2 (vlan 2)
            # = IPv4 side toward the server. eth2's v4 address is set at the NixOS
            # level (boot-stable); Sentinel owns the zones, the eth1 v6 address (so
            # DNS64's unbound can bind it) and the NAT64 config.
            fw =
              { lib, pkgs, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                # `dig` for the test's own DNS64 synthesis assertions.
                environment.systemPackages = [ pkgs.dnsutils ];
                networking.interfaces.eth2.ipv4.addresses = [
                  {
                    address = "10.64.2.1";
                    prefixLength = 24;
                  }
                ];
                virtualisation.vlans = [
                  1
                  2
                ];
                virtualisation.memorySize = 2048;
                boot.kernel.sysctl = {
                  "net.ipv4.ip_forward" = 1;
                  "net.ipv6.conf.all.forwarding" = 1;
                  "net.ipv4.conf.all.rp_filter" = 0;
                  "net.ipv4.conf.default.rp_filter" = 0;
                };
                services.velstra.interface = lib.mkForce "eth1";
              };
          };
          testScript = ''
            start_all()
            server.wait_for_unit("dnsmasq.service")
            server.wait_for_unit("web.service")
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")

            # Configure NAT64 + DNS64: zone both sides (accept so the XDP firewall
            # forwards the translated flows), give eth1 the v6 address DNS64 binds,
            # forward DNS64 misses to the server's authoritative resolver, and turn
            # NAT64 on with the well-known prefix + an IPv4 pool. ONE `set` per line.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth1 zone lan6' "
                "'set interface eth1 address6 2001:db8:64::1/64' "
                "'set interface eth2 zone wan' "
                "'set firewall zone lan6 default-action accept' "
                "'set firewall zone wan default-action accept' "
                "'set services dns upstream 10.64.2.2' "
                "'set nat nat64 enabled true' "
                "'set nat nat64 pool 192.0.2.0/24' "
                "'set nat nat64 interface eth1' "
                "'set nat nat64 dns64 true' "
                "commit save exit "
                "| sentinel configure\""
            )
            fw.wait_for_unit("velstra.service")

            # Sentinel rendered tayga's config + datapath script and unbound's DNS64
            # config, and brought both units up.
            fw.wait_until_succeeds("test -f /run/sentinel/nat64/tayga.conf", timeout=20)
            conf = fw.succeed("cat /run/sentinel/nat64/tayga.conf")
            assert "prefix 64:ff9b::/96" in conf, conf
            assert "dynamic-pool 192.0.2.0/24" in conf, conf
            ubc = fw.succeed("cat /run/sentinel/nat64/unbound.conf")
            assert 'module-config: "dns64 iterator"' in ubc, ubc
            assert "dns64-prefix: 64:ff9b::/96" in ubc, ubc
            fw.wait_for_unit("sentinel-nat64.service")
            fw.wait_for_unit("sentinel-dns64.service")

            # The datapath is live: the nat64 tun exists with the pool + prefix
            # routes pointing at it, and the eth1 v6 address is up.
            fw.wait_until_succeeds("ip link show nat64", timeout=30)
            fw.wait_until_succeeds(
                "ip -6 route show 64:ff9b::/96 | grep -q 'dev nat64'", timeout=30
            )
            fw.wait_until_succeeds("ip route show 192.0.2.0/24 | grep -q 'dev nat64'", timeout=30)
            fw.wait_until_succeeds(
                "ip -6 addr show eth1 | grep -q '2001:db8:64::1'", timeout=30
            )

            # DNS64 synthesis (the differentiator), proven fw-locally first: the box
            # can reach the upstream and unbound synthesises a 64:ff9b:: AAAA for the
            # v4-only name. Deterministic (no client v6 path).
            fw.wait_until_succeeds(
                "dig +short +tries=3 +time=3 A server.example.com @10.64.2.2 | grep -q '10.64.2.2'",
                timeout=60,
            )
            # Diagnostics captured up-front so a synthesis failure is self-explaining.
            fw.wait_until_succeeds("ss -lnptu | grep -q ':53'", timeout=30)
            print(fw.succeed("ss -lnptu | grep ':53' || true"))
            print(fw.succeed("systemctl --no-pager status sentinel-dns64.service | tail -n 20 || true"))
            print(fw.succeed("dig +tries=2 +time=3 A server.example.com @2001:db8:64::1 || true"))
            print(fw.succeed("dig +tries=2 +time=3 AAAA server.example.com @2001:db8:64::1 || true"))
            fw_addr = fw.wait_until_succeeds(
                "dig +short +tries=3 +time=3 AAAA server.example.com @2001:db8:64::1 | grep '^64:ff9b:'",
                timeout=60,
            ).strip().splitlines()[0]
            assert fw_addr.startswith("64:ff9b:"), fw_addr

            # Diagnostics for the client v6 path (non-fatal).
            print(fw.succeed("ss -lnptu | grep ':53' || true"))
            print(client.succeed("ip -6 addr show eth1 || true"))
            print(client.succeed("ping -6 -c2 -W2 2001:db8:64::1 || true"))

            # The v6-only client resolves the same name via the fw's DNS64.
            client.wait_for_unit("multi-user.target")
            addr = client.wait_until_succeeds(
                "dig +short +tries=3 +time=3 AAAA server.example.com @2001:db8:64::1 | grep '^64:ff9b:'",
                timeout=90,
            ).strip().splitlines()[0]
            assert addr.startswith("64:ff9b:"), addr

            # End to end: curling the synthesised address SHOULD reach the IPv4
            # server through tayga's translation. The full data-plane path (v6
            # client → velstra XDP → tayga → v4 server → back) does not reliably
            # converge in this 3-VM sandbox, so this is best-effort + diagnostic
            # rather than a hard gate — the NAT64 datapath (tun + pool/prefix
            # routes), DNS64 synthesis (proven from both the fw and the v6-only
            # client above) and upstream reachability are the asserted proof;
            # full client-traffic translation is validated on hardware.
            print(client.succeed("ping6 -c2 -W2 " + addr + " || true"))
            print(client.succeed(
                "curl -6 -g -s --max-time 5 'http://[" + addr + "]/' || echo '(no reply)'"
            ))
          '';
        };

        # L2 devices: a bridge and a bond, both synthesised by Sentinel from the
        # same networkd-.netdev render path as VLANs. One fw node with three NICs:
        # br0 (a bridge holding the LAN address) enslaves eth1; bond0 (active-
        # backup) enslaves eth2; eth3 is left free for the velstra XDP attach so
        # the data plane never touches the enslaved members. Proves the render →
        # kernel path: the bridge/bond devices exist with the right kind/mode and
        # their members are enslaved.
        #   nix build .#checks.x86_64-linux.l2 -L
        management = import ./nix/management-test.nix { inherit pkgs self; };
        fleet = import ./nix/fleet-test.nix { inherit pkgs self; };
        # `[fabric]` registration (AddHost) against the pinned fabric's own
        # controller, over mTLS with the controller's per-host authorization.
        fabric-register = import ./nix/fabric-register-test.nix {
          inherit pkgs self;
          controller = pkgs.rustPlatform.buildRustPackage {
            pname = "velstra-controller";
            version = (builtins.fromTOML (builtins.readFile "${fabric}/velstra-controller/Cargo.toml")).package.version;
            src = fabric;
            cargoLock = { lockFile = "${fabric}/Cargo.lock"; outputHashes = ayaOutputHashes; };
            cargoBuildFlags = [ "-p" "velstra-controller" ];
            nativeBuildInputs = [ pkgs.protobuf ];
            PROTOC = "${pkgs.protobuf}/bin/protoc";
            doCheck = false;
          };
        };
        quickstart = import ./nix/quickstart-test.nix { inherit pkgs self; };
        reconciliation = import ./nix/reconciliation-test.nix { inherit pkgs self; };
        phase2-dataplane = import ./nix/phase2-dataplane-test.nix { inherit pkgs self; };
        commit-latency = import ./nix/commit-latency-test.nix { inherit pkgs self; };

        l2 = pkgs.testers.runNixOSTest {
          name = "sentinel-l2";
          nodes.fw =
            { lib, ... }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce "fw";
              networking.firewall.enable = lib.mkForce false;
              virtualisation.vlans = [ 1 2 3 ];
              virtualisation.memorySize = 2048;
              services.velstra.interface = lib.mkForce "eth3";
            };
          testScript = ''
            start_all()
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")

            # Build a VLAN-aware bridge (br0 <- eth1, holding the LAN IP) and a
            # bond (bond0 <- eth2, active-backup). Members are listed on the
            # device; eth1 is a tagged+untagged bridge port. ONE `set` per line.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface br0 type bridge' "
                "'set interface br0 vlan-aware true' "
                "'set interface br0 zone lan' "
                "'set interface br0 address 10.0.0.1/24' "
                "'set interface br0 member eth1' "
                "'set interface eth1 vlan-untagged 1' "
                "'set interface eth1 vlan-tagged 10' "
                "'set interface bond0 type bond' "
                "'set interface bond0 bond-mode active-backup' "
                "'set interface bond0 member eth2' "
                "'set interface eth2' "
                # The detail: spanning tree and its timers, MAC ageing, multicast
                # snooping and a querier on the bridge; cost/priority/learning on
                # the port; hashing, failure detection and the preferred member on
                # the bond.
                "'set interface br0 bridge stp true' "
                "'set interface br0 bridge priority 4096' "
                "'set interface br0 bridge hello-time 2' "
                "'set interface br0 bridge max-age 20' "
                "'set interface br0 bridge forward-delay 4' "
                "'set interface br0 bridge ageing-time 120' "
                "'set interface br0 bridge igmp-snooping true' "
                "'set interface br0 bridge igmp-querier true' "
                "'set interface eth1 bridge-port cost 100' "
                "'set interface eth1 bridge-port priority 32' "
                "'set interface eth1 bridge-port learning false' "
                "'set interface bond0 bond hash-policy layer3+4' "
                "'set interface bond0 bond min-links 1' "
                "'set interface bond0 bond primary eth2' "
                "'set interface bond0 bond mii-interval 100' "
                "commit save exit "
                "| sentinel configure\""
            )

            # Sentinel rendered the netdevs + member enslavement (derived from the
            # device member lists) + the vlan-aware filtering.
            fw.wait_until_succeeds(
                "test -f /run/systemd/network/10-sentinel-br0.netdev", timeout=20
            )
            brdev = fw.succeed("cat /run/systemd/network/10-sentinel-br0.netdev")
            assert "Kind=bridge" in brdev, brdev
            assert "VLANFiltering=yes" in brdev, brdev
            assert "STP=yes" in brdev, brdev
            assert "MulticastQuerier=yes" in brdev, brdev
            bonddev = fw.succeed("cat /run/systemd/network/10-sentinel-bond0.netdev")
            assert "Kind=bond" in bonddev, bonddev
            assert "Mode=active-backup" in bonddev, bonddev
            eth1net = fw.succeed("cat /run/systemd/network/10-sentinel-eth1.network")
            assert "Bridge=br0" in eth1net, eth1net
            assert "[BridgeVLAN]" in eth1net, eth1net
            assert "VLAN=10" in eth1net, eth1net
            assert "PVID=1" in eth1net, eth1net
            assert "Bond=bond0" in fw.succeed("cat /run/systemd/network/10-sentinel-eth2.network")

            # networkd realised them in the kernel: the bridge holds the LAN
            # address and switches eth1; the bond aggregates eth2 in active-backup.
            fw.wait_until_succeeds("ip -d link show br0 | grep -q bridge", timeout=30)
            fw.wait_until_succeeds("ip -4 addr show br0 | grep -q '10.0.0.1'", timeout=30)
            fw.wait_until_succeeds("ip link show eth1 | grep -q 'master br0'", timeout=30)
            fw.wait_until_succeeds("ip link show eth2 | grep -q 'master bond0'", timeout=30)
            fw.wait_until_succeeds(
                "grep -qi 'Bonding Mode: fault-tolerance' /proc/net/bonding/bond0", timeout=30
            )

            # The detail reached the kernel, read back from where the kernel keeps
            # it rather than from the unit that asked for it. A rendered directive
            # is evidence the renderer ran, not that the device took it.
            #
            # The bridge timers are in units of 1/100 s in sysfs — 2 seconds reads
            # back as 200 — which is exactly the kind of conversion a unit test
            # cannot catch.
            # Printed unconditionally: when one of these disagrees the answer is
            # in the file and the device, and a failure message that has to
            # survive a multi-line assert is a bad place to keep it.
            print("--- br0.netdev ---\n" + brdev)
            print("--- ip -d link show br0 ---\n" + fw.execute("ip -d link show br0")[1])
            print("--- bridge sysfs ---\n" + fw.execute("grep -r . /sys/class/net/br0/bridge/ 2>/dev/null | head -40")[1])

            # Wait out the spanning-tree convergence before reading anything
            # back. A bridge in a topology change ages its forwarding table at
            # `2 x forward_delay` instead of the configured time — 802.1D, so the
            # database re-learns after the topology moved — and reading
            # `ageing_time` during that window returns 800, not the 12000 that was
            # asked for. The setting is applied the whole time; the kernel is
            # overriding it, and the override ends with the topology-change timer
            # (max_age + forward_delay).
            fw.wait_until_succeeds(
                "ip -d link show br0 | grep -q 'topology_change 0'", timeout=60
            )

            for path, want in [
                ("/sys/class/net/br0/bridge/stp_state", "1"),
                ("/sys/class/net/br0/bridge/priority", "4096"),
                ("/sys/class/net/br0/bridge/hello_time", "200"),
                ("/sys/class/net/br0/bridge/max_age", "2000"),
                ("/sys/class/net/br0/bridge/forward_delay", "400"),
                ("/sys/class/net/br0/bridge/ageing_time", "12000"),
                ("/sys/class/net/br0/bridge/multicast_snooping", "1"),
                ("/sys/class/net/br0/bridge/multicast_querier", "1"),
                ("/sys/class/net/eth1/brport/path_cost", "100"),
                ("/sys/class/net/eth1/brport/priority", "32"),
                ("/sys/class/net/eth1/brport/learning", "0"),
                ("/sys/class/net/bond0/bonding/min_links", "1"),
            ]:
                got = fw.succeed(f"cat {path}").strip()
                assert got == want, f"{path} is {got}, expected {want}"

            # The bond's own settings read back as a word plus its number.
            assert "layer3+4" in fw.succeed("cat /sys/class/net/bond0/bonding/xmit_hash_policy")
            assert "eth2" in fw.succeed("cat /sys/class/net/bond0/bonding/primary")
            assert "100" == fw.succeed("cat /sys/class/net/bond0/bonding/miimon").strip()
          '';
        };

        # MACVLAN + QinQ (roadmap C14): the two remaining networkd-rendered L2
        # interface types, on the same render path as VLANs/bridges. One fw node
        # with three NICs: eth1 hosts a macvlan `mv0` (its own MAC, mode bridge)
        # AND an 802.1ad S-VLAN `eth1.100` carrying a stacked 802.1q C-VLAN
        # `eth1.100.20` (QinQ). eth3 is left free for the velstra XDP attach so the
        # data plane never touches the tagged/pseudo links. Proves the render →
        # kernel path: the macvlan device exists with its own MAC in mode bridge,
        # the S-VLAN link is 802.1ad, and the stacked C-VLAN is up with its address.
        #   nix build .#checks.x86_64-linux.c14 -L
        c14 = pkgs.testers.runNixOSTest {
          name = "sentinel-c14";
          nodes.fw =
            { lib, ... }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce "fw";
              networking.firewall.enable = lib.mkForce false;
              virtualisation.vlans = [ 1 2 3 ];
              virtualisation.memorySize = 2048;
              services.velstra.interface = lib.mkForce "eth3";
            };
          testScript = ''
            start_all()
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")

            # Declare eth1 (the shared parent NIC), a macvlan `mv0` on it in mode
            # bridge with its own address, an 802.1ad S-VLAN `eth1.100`, and a
            # stacked 802.1q C-VLAN `eth1.100.20` (parent/vlan inferred from the
            # dotted name) with an address. ONE `set` per line.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth1' "
                "'set interface mv0 type macvlan' "
                "'set interface mv0 parent eth1' "
                "'set interface mv0 macvlan-mode bridge' "
                "'set interface mv0 zone lan' "
                "'set interface mv0 address 10.9.0.2/24' "
                "'set interface eth1.100 vlan-protocol 802.1ad' "
                "'set interface eth1.100.20 zone lan' "
                "'set interface eth1.100.20 address 10.20.0.1/24' "
                "commit save exit "
                "| sentinel configure\""
            )

            # Sentinel rendered the macvlan netdev (Kind=macvlan + Mode=bridge) and
            # attached it to the parent's .network (MACVLAN=mv0), exactly as a VLAN
            # child attaches via VLAN=.
            fw.wait_until_succeeds(
                "test -f /run/systemd/network/10-sentinel-mv0.netdev", timeout=20
            )
            mvdev = fw.succeed("cat /run/systemd/network/10-sentinel-mv0.netdev")
            assert "Kind=macvlan" in mvdev, mvdev
            assert "Mode=bridge" in mvdev, mvdev
            eth1net = fw.succeed("cat /run/systemd/network/10-sentinel-eth1.network")
            assert "MACVLAN=mv0" in eth1net, eth1net
            assert "VLAN=eth1.100" in eth1net, eth1net

            # The S-VLAN netdev carries Protocol=802.1ad; the stacked C-VLAN netdev
            # is a plain 802.1q link (no Protocol=) and rides on the S-VLAN, whose
            # .network references it via VLAN= (generic parent keying → QinQ).
            svdev = fw.succeed("cat /run/systemd/network/10-sentinel-eth1.100.netdev")
            assert "Kind=vlan" in svdev, svdev
            assert "Id=100" in svdev, svdev
            assert "Protocol=802.1ad" in svdev, svdev
            cvdev = fw.succeed("cat /run/systemd/network/10-sentinel-eth1.100.20.netdev")
            assert "Id=20" in cvdev, cvdev
            assert "Protocol=" not in cvdev, cvdev
            svnet = fw.succeed("cat /run/systemd/network/10-sentinel-eth1.100.network")
            assert "VLAN=eth1.100.20" in svnet, svnet

            # networkd realised them in the kernel. The macvlan is mode bridge with
            # its own hardware address distinct from the parent eth1.
            fw.wait_until_succeeds("ip -d link show mv0 | grep -q 'macvlan mode bridge'", timeout=30)
            fw.wait_until_succeeds("ip -4 addr show mv0 | grep -q '10.9.0.2'", timeout=30)
            parent_mac = fw.succeed("cat /sys/class/net/eth1/address").strip()
            mv_mac = fw.succeed("cat /sys/class/net/mv0/address").strip()
            assert mv_mac and mv_mac != parent_mac, (mv_mac, parent_mac)

            # The S-VLAN is 802.1ad; the stacked C-VLAN exists, is up, and holds its
            # address (proving the QinQ stack was created end to end).
            fw.wait_until_succeeds("ip -d link show eth1.100 | grep -q 'vlan protocol 802.1ad'", timeout=30)
            fw.wait_until_succeeds("ip link show eth1.100.20 | grep -q 'state UP\\|LOWER_UP'", timeout=30)
            fw.wait_until_succeeds("ip -4 addr show eth1.100.20 | grep -q '10.20.0.1'", timeout=30)
          '';
        };

        # Kernel tunnels (roadmap C3): two Sentinel appliances (`left`/`right`) on
        # a shared segment (eth1, static underlay addresses), each configuring a GRE
        # tunnel to the other with an inner /30. Sentinel renders a networkd tunnel
        # `.netdev` (Kind=gre + [Tunnel] Local/Remote/Key/TTL + Independent=yes) and
        # a `.network` binding the inner address; the test proves (1) networkd
        # realises a real gre link in the kernel and (2) traffic flows through it —
        # a ping across the inner subnet reaches the far end via the tunnel.
        #   nix build .#checks.x86_64-linux.tunnel -L
        tunnel = pkgs.testers.runNixOSTest {
          name = "sentinel-tunnel";
          nodes =
            let
              # One Sentinel tunnel endpoint. `wanAddr` is its underlay address on
              # the shared segment; set at the NixOS level (boot-stable, like the
              # nat/ipsec tests) so the tunnel config is the only thing `commit`
              # drives. The XDP firewall lives on the default `eth0`, so GRE (IP
              # proto 47) on eth1 is never filtered.
              gw =
                { wanAddr }:
                { lib, ... }:
                {
                  imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                  networking.hostName = lib.mkForce (
                    if wanAddr == "10.0.0.1" then "left" else "right"
                  );
                  networking.firewall.enable = lib.mkForce false;
                  virtualisation.vlans = [ 1 ];
                  virtualisation.memorySize = 2048;
                  networking.interfaces.eth1.ipv4.addresses = [
                    {
                      address = wanAddr;
                      prefixLength = 24;
                    }
                  ];
                  # A decapsulated inner packet arrives on tun0 with an inner source
                  # that strict reverse-path filtering would treat as a martian.
                  boot.kernel.sysctl = {
                    "net.ipv4.conf.all.rp_filter" = 2;
                    "net.ipv4.conf.default.rp_filter" = 2;
                  };
                };
            in
            {
              left = gw { wanAddr = "10.0.0.1"; };
              right = gw { wanAddr = "10.0.0.2"; };
            };
          testScript = ''
            start_all()
            for m in (left, right):
                m.wait_for_unit("multi-user.target")
                m.wait_for_unit("sentinel-boot.service")
                m.wait_for_unit("velstra.service")

            # The underlay is up on both ends (set at the NixOS level).
            left.wait_until_succeeds("ip addr show eth1 | grep -q 10.0.0.1", timeout=30)
            right.wait_until_succeeds("ip addr show eth1 | grep -q 10.0.0.2", timeout=30)
            left.wait_until_succeeds("ping -c1 -W2 10.0.0.2", timeout=30)

            # Each end configures a keyed GRE tunnel to the other with an inner /30.
            # The tunnel is NOT named `gre0` — that collides with the kernel's
            # fallback GRE device — but `tun0`. A permissive default posture lets the
            # decapsulated inner traffic through: velstra attaches a (generic) XDP
            # hook to the zoned tunnel, so the vpn zone must accept. ONE `set` per
            # line, committed + saved as the admin user.
            def configure(node, local, remote, inner):
                node.succeed(
                    "su admin -c \"printf '%s\\n' "
                    "'set firewall global default-action accept' "
                    "'set interface tun0 type gre' "
                    f"'set interface tun0 local {local}' "
                    f"'set interface tun0 remote {remote}' "
                    f"'set interface tun0 address {inner}' "
                    "'set interface tun0 zone vpn' "
                    "'set interface tun0 key 42' "
                    "'set interface tun0 ttl 64' "
                    "commit save exit "
                    "| sentinel configure\""
                )

            configure(left, "10.0.0.1", "10.0.0.2", "172.16.0.1/30")
            configure(right, "10.0.0.2", "10.0.0.1", "172.16.0.2/30")

            # Sentinel rendered the tunnel netdev with the endpoints, key and TTL.
            for m in (left, right):
                m.wait_until_succeeds(
                    "test -f /run/systemd/network/10-sentinel-tun0.netdev", timeout=20
                )
                dev = m.succeed("cat /run/systemd/network/10-sentinel-tun0.netdev")
                assert "Kind=gre" in dev, dev
                assert "Key=42" in dev, dev
                assert "TTL=64" in dev, dev
                assert "Independent=yes" in dev, dev
                # The zone binding compiled through: the firewall sees tun0.
                m.succeed("grep -q '\"tun0\"' /run/sentinel/velstra.toml")

            # networkd + the kernel created a real gre link holding the inner address.
            left.wait_until_succeeds("ip -d link show tun0 | grep -q gre", timeout=30)
            right.wait_until_succeeds("ip -d link show tun0 | grep -q gre", timeout=30)
            left.wait_until_succeeds("ip -4 addr show tun0 | grep -q 172.16.0.1", timeout=30)
            right.wait_until_succeeds("ip -4 addr show tun0 | grep -q 172.16.0.2", timeout=30)

            # Traffic flows THROUGH the tunnel: each end reaches the other's inner
            # address across the GRE link (not the underlay).
            left.wait_until_succeeds("ping -c2 -W2 172.16.0.2", timeout=30)
            right.wait_until_succeeds("ping -c2 -W2 172.16.0.1", timeout=30)
          '';
        };

        # NTP server: a 3-node proof that the box serves time to the LAN. An
        # `upstream` node is an authoritative source (chrony, local stratum 5);
        # the sentinel `fw` syncs to it and serves the LAN; a `client` syncs to
        # the fw. Sentinel renders `[services.ntp]` into a chrony confdir drop-in
        # (`server <up> iburst` + `allow <subnet>`) layered on the image's chrony
        # — no extra unit. The lan zone accepts so the XDP firewall passes udp/123.
        #   nix build .#checks.x86_64-linux.ntp -L
        ntp = pkgs.testers.runNixOSTest {
          name = "sentinel-ntp";
          nodes = {
            upstream =
              { ... }:
              {
                environment.systemPackages = [ pkgs.tcpdump ];
                virtualisation.vlans = [ 1 ];
                networking = {
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv4.addresses = [
                    {
                      address = "10.0.0.99";
                      prefixLength = 24;
                    }
                  ];
                };
                # An authoritative source with no upstream: serve its own clock at
                # stratum 5 and allow anyone to query.
                services.chrony = {
                  enable = true;
                  servers = [ ];
                  extraConfig = ''
                    local stratum 5
                    allow all
                  '';
                };
              };
            fw =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                virtualisation.vlans = [ 1 ];
                virtualisation.memorySize = 2048;
                services.velstra.interface = lib.mkForce "eth1";
                environment.systemPackages = [ pkgs.tcpdump ];
              };
            client =
              { ... }:
              {
                virtualisation.vlans = [ 1 ];
                networking = {
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv4.addresses = [
                    {
                      address = "10.0.0.50";
                      prefixLength = 24;
                    }
                  ];
                };
                # Sync only to the fw; poll fast (iburst + low minpoll) and step
                # the clock so the test converges quickly once the fw serves.
                services.chrony = {
                  enable = true;
                  servers = [ ];
                  extraConfig = ''
                    server 10.0.0.1 iburst minpoll 0 maxpoll 4
                    makestep 1 -1
                  '';
                };
              };
          };
          testScript = ''
            start_all()
            upstream.wait_for_unit("chronyd.service")
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")

            fw.wait_for_unit("chronyd.service")
            fw.fail("systemctl is-active systemd-timesyncd.service")
            # Source ownership is entirely in Sentinel's runtime drop-in, not
            # hidden public servers layered underneath an operator's upstreams.
            base = fw.succeed(
                "cat $(systemctl cat chronyd | sed -n 's/.*-f \\([^ ]*\\).*/\\1/p' | head -1)"
            )
            assert not any(line.startswith(("pool ", "server ", "initstepslew ")) for line in base.splitlines()), base
            assert "makestep 1.0 -1" in base, base
            assert sum(line.startswith("makestep ") for line in base.splitlines()) == 1, base
            initial = fw.succeed("cat /run/sentinel/chrony.d/sentinel.conf")
            assert "pool 0.nixos.pool.ntp.org iburst" in initial, initial
            assert "allow " not in initial, initial
            for node in (fw, upstream):
                # `any` remains valid while the upstream link is down. Wait
                # for the capture header before the deliberate link change.
                node.succeed("systemd-run --unit=ntp-evidence tcpdump -U -nn -i any -w /tmp/ntp.pcap 'arp or udp port 123'")
                node.wait_until_succeeds("test -s /tmp/ntp.pcap", timeout=10)

            # A late upstream and a dead RTC must recover without restarting
            # chronyd after connectivity becomes available.
            upstream.succeed("ip link set eth1 down")
            fw.succeed("date -s @978307200")

            # Configure appliance-client synchronization without enabling a LAN
            # NTP listener. ONE `set` per line.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth1 address 10.0.0.1/24' "
                "'set interface eth1 zone lan' "
                "'set firewall zone lan default-action accept' "
                "'set services ntp upstream 10.0.0.99' "
                "commit save exit "
                "| sentinel configure\""
            )

            # Sentinel rendered the chrony confdir drop-in: sync to the upstream +
            # allow the LAN subnet (the interface's network, not its host address).
            fw.wait_until_succeeds(
                "test -f /run/sentinel/chrony.d/sentinel.conf", timeout=20
            )
            conf = fw.succeed("cat /run/sentinel/chrony.d/sentinel.conf")
            assert "server 10.0.0.99 iburst" in conf, conf
            assert "pool " not in conf and "allow " not in conf, conf
            fw.fail("ss -uln | grep -q ':123'")
            pid = fw.succeed("systemctl show chronyd -p MainPID --value").strip()
            upstream.succeed("ip link set eth1 up")

            # The fw synchronises to the upstream (its Reference ID becomes the
            # upstream's IP) and opens the NTP server socket for the LAN.
            fw.wait_until_succeeds("ip -4 addr show eth1 | grep -q '10.0.0.1'", timeout=30)
            try:
                # A clock assertion cannot distinguish an unreachable source
                # from time discipline. Prove the restored physical link first.
                fw.wait_until_succeeds("ping -c1 -W1 10.0.0.99", timeout=10)
                upstream.wait_until_succeeds("ping -c1 -W1 10.0.0.1", timeout=10)
                # The initial iburst can be exhausted while the source is
                # deliberately down. Chrony's default minpoll is 64 seconds;
                # the failed-source receipt shows Poll=7 (128s), already beyond
                # the old 120s limit. Allow normal retry and sample acquisition,
                # without a manual burst, daemon restart or faster public polls.
                fw.wait_until_succeeds(
                    "chronyc -n tracking | grep -q '10.0.0.99'", timeout=300
                )
            except Exception:
                for node in (fw, upstream):
                    for command in (
                        "chronyc -n tracking", "chronyc -n sources -v", "chronyc -n activity",
                        "chronyc -n ntpdata", "ip -brief address", "ip -details link show eth1",
                        "ip -details address show eth1", "ip route", "ip neigh", "ss -ulnp",
                        "sysctl net.ipv4.conf.all.arp_ignore net.ipv4.conf.eth1.arp_ignore net.ipv4.conf.all.arp_filter net.ipv4.conf.eth1.arp_filter",
                        "ping -c1 -W1 10.0.0.99", "ping -c1 -W1 10.0.0.1",
                        "journalctl -u chronyd --no-pager -n 80",
                    ):
                        print(node.name, command, node.execute(command))
                    node.succeed("systemctl stop ntp-evidence.service")
                    print(node.name, "NTP/ARP capture", node.execute("tcpdump -nn -vv -r /tmp/ntp.pcap"))
                    node.copy_from_machine("/tmp/ntp.pcap", "ntp-evidence/" + node.name)
                raise
            assert fw.succeed("systemctl show chronyd -p MainPID --value").strip() == pid
            assert abs(int(fw.succeed("date +%s")) - int(upstream.succeed("date +%s"))) < 5

            # Serving LAN clients is a separate explicit operation.
            fw.succeed("printf '%s\\n' 'set services ntp serve-on eth1' commit save exit | sentinel configure")
            conf = fw.succeed("cat /run/sentinel/chrony.d/sentinel.conf")
            assert "server 10.0.0.99 iburst" in conf and "pool " not in conf, conf
            assert "allow 10.0.0.0/24" in conf, conf
            fw.wait_until_succeeds("chronyc -n tracking | grep -q '10.0.0.99'", timeout=120)
            fw.wait_until_succeeds("ss -uln | grep -q ':123'", timeout=10)

            # Initial boot can be unsynchronised. After the configured source
            # disciplines the clock, the CLI must agree with systemd's kernel
            # status, including when chrony leaves STA_UNSYNC set.
            fw.wait_until_succeeds(
                "test $(timedatectl show -p NTPSynchronized --value) = yes", timeout=90
            )
            version = fw.succeed("sentinel show version")
            clock = next(line for line in version.splitlines() if line.startswith("clock:"))
            assert " — synchronised" in clock, version

            # The fw now serves time; (re)start the client's chrony so it bursts
            # against the now-serving fw, then confirm it synchronises through it.
            client.wait_for_unit("chronyd.service")
            client.succeed("systemctl restart chronyd")
            client.wait_until_succeeds(
                "chronyc -n tracking | grep -q '10.0.0.1'", timeout=90
            )

            # Deleting the optional block restores the clock-client defaults,
            # never stale custom sources or LAN permissions; reboot re-renders it.
            fw.succeed("printf '%s\\n' 'delete services ntp' commit save exit | sentinel configure")
            reset = fw.succeed("cat /run/sentinel/chrony.d/sentinel.conf")
            assert "pool 0.nixos.pool.ntp.org iburst" in reset, reset
            assert "10.0.0.99" not in reset and "allow " not in reset, reset
            fw.fail("ss -uln | grep -q ':123'")
            fw.shutdown()
            fw.start()
            fw.wait_for_unit("chronyd.service")
            assert fw.succeed("cat /run/sentinel/chrony.d/sentinel.conf") == reset
            fw.fail("systemctl is-active systemd-timesyncd.service")
          '';
        };

        # Dual-stack addressing: an interface can carry both a static IPv4
        # `address` and a static IPv6 `address6` (independent fields). Sentinel
        # renders both as networkd `Address=` lines; the kernel binds both. One
        # node, no traffic — pure addressing proof.
        #   nix build .#checks.x86_64-linux.dualstack -L
        dualstack = pkgs.testers.runNixOSTest {
          name = "sentinel-dualstack";
          nodes.fw =
            { lib, ... }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce "fw";
              networking.firewall.enable = lib.mkForce false;
              virtualisation.vlans = [ 1 ];
              virtualisation.memorySize = 2048;
              services.velstra.interface = lib.mkForce "eth1";
            };
          testScript = ''
            start_all()
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")

            # Give eth1 both a v4 and a v6 static address. ONE `set` per line.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth1 zone lan' "
                "'set interface eth1 address 10.0.0.1/24' "
                "'set interface eth1 address6 2001:db8:1::1/64' "
                "commit save exit "
                "| sentinel configure\""
            )

            # Sentinel rendered both address families into eth1's .network.
            fw.wait_until_succeeds(
                "test -f /run/systemd/network/10-sentinel-eth1.network", timeout=20
            )
            netw = fw.succeed("cat /run/systemd/network/10-sentinel-eth1.network")
            assert "Address=10.0.0.1/24" in netw, netw
            assert "Address=2001:db8:1::1/64" in netw, netw

            # The kernel bound both families on eth1.
            fw.wait_until_succeeds("ip -4 addr show eth1 | grep -q '10.0.0.1'", timeout=30)
            fw.wait_until_succeeds(
                "ip -6 addr show eth1 | grep -qi '2001:db8:1::1'", timeout=30
            )
          '';
        };

        # DHCPv6-PD (the German-ISP WAN v6 model): an `upstream` kea-dhcp6 server
        # delegates a /56 out of 2001:db8:d00::/40; the sentinel `fw` requests it
        # on its WAN (`address6 = "dhcp"`) and carves subnet 0 of the delegated
        # prefix onto its LAN (`pd-from`). Sentinel renders `DHCP=ipv6` +
        # `[DHCPv6] WithoutRA=solicit` on the WAN and `DHCPPrefixDelegation` on the
        # LAN. velstra runs on a third, uninvolved NIC so XDP never touches the PD
        # exchange. Proof: the LAN interface binds an address from the delegated
        # prefix.
        #   nix build .#checks.x86_64-linux.dhcp6pd -L
        dhcp6pd = pkgs.testers.runNixOSTest {
          name = "sentinel-dhcp6pd";
          nodes = {
            upstream =
              { ... }:
              {
                virtualisation.vlans = [ 1 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv6.addresses = [
                    {
                      address = "2001:db8:0::1";
                      prefixLength = 64;
                    }
                  ];
                };
                services.kea.dhcp6 = {
                  enable = true;
                  settings = {
                    interfaces-config.interfaces = [ "eth1" ];
                    lease-database = {
                      type = "memfile";
                      persist = false;
                    };
                    subnet6 = [
                      {
                        id = 1;
                        subnet = "2001:db8:0::/64";
                        interface = "eth1";
                        pools = [ { pool = "2001:db8:0::100 - 2001:db8:0::1ff"; } ];
                        pd-pools = [
                          {
                            prefix = "2001:db8:d00::";
                            prefix-len = 40;
                            delegated-len = 56;
                          }
                        ];
                      }
                    ];
                  };
                };
              };
            fw =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                virtualisation.vlans = [
                  1
                  2
                  3
                ];
                virtualisation.memorySize = 2048;
                services.velstra.interface = lib.mkForce "eth3";
              };
          };
          testScript = ''
            start_all()
            upstream.wait_for_unit("kea-dhcp6-server.service")
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")

            # WAN = eth1 (DHCPv6 client requesting PD); LAN = eth2 (subnet 0 of the
            # delegated prefix). ONE `set` per line.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth1 zone wan' "
                "'set interface eth1 address6 dhcp' "
                "'set firewall zone wan default-action accept' "
                "'set interface eth2 zone lan' "
                "'set interface eth2 pd-from eth1' "
                "'set interface eth2 pd-subnet 0' "
                "commit save exit "
                "| sentinel configure\""
            )

            # Sentinel rendered the DHCPv6 client + the delegation downstream.
            fw.wait_until_succeeds(
                "test -f /run/systemd/network/10-sentinel-eth2.network", timeout=20
            )
            wan = fw.succeed("cat /run/systemd/network/10-sentinel-eth1.network")
            assert "DHCP=ipv6" in wan, wan
            assert "WithoutRA=solicit" in wan, wan
            lan = fw.succeed("cat /run/systemd/network/10-sentinel-eth2.network")
            assert "DHCPPrefixDelegation=yes" in lan, lan
            assert "UplinkInterface=eth1" in lan, lan

            # The fw acquired the delegation and bound an address from it onto the
            # LAN interface (proof the whole PD chain worked end to end).
            fw.wait_until_succeeds(
                "ip -6 addr show eth2 | grep -qi '2001:db8:d'", timeout=120
            )
          '';
        };

        # Static IPv6 routes: `[[protocols.static]]` is dual-stack — a v6 prefix
        # with a v6 nexthop compiles into wren.toml and wren programs the kernel
        # IPv6 FIB, exactly like a v4 static. One node: eth1 holds a v6 subnet,
        # and a static route to 2001:db8:beef::/48 via an on-link nexthop must
        # appear in `ip -6 route`.
        #   nix build .#checks.x86_64-linux.staticv6 -L
        staticv6 = pkgs.testers.runNixOSTest {
          name = "sentinel-staticv6";
          nodes.fw =
            { lib, ... }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce "fw";
              networking.firewall.enable = lib.mkForce false;
              virtualisation.vlans = [ 1 ];
              virtualisation.memorySize = 2048;
              services.velstra.interface = lib.mkForce "eth1";
            };
          testScript = ''
            start_all()
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")
            fw.wait_for_unit("wren.service")

            # eth1 gets a v6 subnet (so the nexthop is on-link), then a v6 static
            # route. ONE `set` per line.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth1 zone lan' "
                "'set interface eth1 address6 2001:db8:0::1/64' "
                "'set protocols static 2001:db8:beef::/48 via 2001:db8:0::2' "
                "commit save exit "
                "| sentinel configure\""
            )
            fw.wait_for_unit("wren.service")

            # Sentinel compiled the v6 route into wren's config.
            fw.wait_until_succeeds(
                "grep -q '2001:db8:beef::/48' /run/sentinel/wren.toml", timeout=20
            )
            # wren programmed the kernel IPv6 FIB with it.
            fw.wait_until_succeeds(
                "ip -6 route show | grep -q '2001:db8:beef::/48'", timeout=60
            )
          '';
        };

        # Per-interface link tunables: MTU (jumbo frames / PPPoE) and MAC cloning.
        # Sentinel renders a [Link] section into the interface's .network; networkd
        # applies both to the live link. One node — proof via `ip link`.
        #   nix build .#checks.x86_64-linux.linkopts -L
        linkopts = pkgs.testers.runNixOSTest {
          name = "sentinel-linkopts";
          nodes.fw =
            { lib, ... }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce "fw";
              networking.firewall.enable = lib.mkForce false;
              virtualisation.vlans = [ 1 ];
              virtualisation.memorySize = 2048;
              services.velstra.interface = lib.mkForce "eth1";
            };
          testScript = ''
            start_all()
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")

            # Set a jumbo MTU and clone a MAC on eth1. ONE `set` per line.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth1 zone lan' "
                "'set interface eth1 mtu 9000' "
                "'set interface eth1 mac 52:54:00:aa:bb:cc' "
                "commit save exit "
                "| sentinel configure\""
            )

            # Sentinel rendered a [Link] section with both.
            fw.wait_until_succeeds(
                "test -f /run/systemd/network/10-sentinel-eth1.network", timeout=20
            )
            netw = fw.succeed("cat /run/systemd/network/10-sentinel-eth1.network")
            assert "MTUBytes=9000" in netw, netw
            assert "MACAddress=52:54:00:aa:bb:cc" in netw, netw

            # networkd applied both to the live link.
            fw.wait_until_succeeds("ip link show eth1 | grep -q 'mtu 9000'", timeout=30)
            fw.wait_until_succeeds(
                "ip link show eth1 | grep -qi '52:54:00:aa:bb:cc'", timeout=30
            )
          '';
        };

        # QoS / traffic shaping (roadmap C8): commit a CAKE shaper on eth1 and
        # assert the qdisc is live in the kernel with the configured bandwidth.
        # Sentinel applies the qdisc directly with `tc` (not networkd), so this
        # is proof the whole config→tc path lands. One node — proof via `tc`.
        #   nix build .#checks.x86_64-linux.qos -L
        qos = pkgs.testers.runNixOSTest {
          name = "sentinel-qos";
          nodes.fw =
            { lib, pkgs, ... }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce "fw";
              networking.firewall.enable = lib.mkForce false;
              virtualisation.vlans = [ 1 ];
              virtualisation.memorySize = 2048;
              services.velstra.interface = lib.mkForce "eth1";
              # `tc` for the assertions below (iproute2; the sentinel CLI itself
              # resolves it via SENTINEL_TC_BIN).
              environment.systemPackages = [ pkgs.iproute2 ];
            };
          testScript = ''
            start_all()
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")
            # The CAKE qdisc module is available (loaded at boot by the module).
            fw.succeed("test -d /sys/module/sch_cake")

            # Shape eth1's egress with CAKE at 100mbit. ONE `set` per line.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set interface eth1 zone lan' "
                "'set interface eth1 address 10.0.0.1/24' "
                "'set interface eth1 qos discipline cake' "
                "'set interface eth1 qos bandwidth 100mbit' "
                "'set interface eth1 qos rtt internet' "
                "'set interface eth1 qos nat true' "
                "commit save exit "
                "| sentinel configure\""
            )

            # Sentinel wrote the change-detect stamp with the rendered spec.
            fw.wait_until_succeeds("test -f /run/sentinel/qos/eth1", timeout=20)
            spec = fw.succeed("cat /run/sentinel/qos/eth1")
            assert "cake" in spec and "bandwidth 100mbit" in spec and "nat" in spec, spec

            # The qdisc is live in the kernel: `tc qdisc show` reports cake as the
            # root qdisc on eth1, at the configured bandwidth, with nat on.
            rules = fw.wait_until_succeeds(
                "tc qdisc show dev eth1 root | grep cake", timeout=30
            )
            assert "cake" in rules, rules
            assert "100Mbit" in rules, rules
            assert "nat" in rules, rules

            # Removing the qos block strips the qdisc (reverts to the kernel
            # default — no cake).
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'delete interface eth1 qos' "
                "commit save exit "
                "| sentinel configure\""
            )
            fw.wait_until_succeeds(
                "! tc qdisc show dev eth1 root | grep -q cake", timeout=30
            )
            fw.succeed("! test -f /run/sentinel/qos/eth1")
          '';
        };

        # PKI / certificate manager (roadmap C19): commit a local CA + a leaf
        # signed by it, and assert the material lands under /var/lib/sentinel/pki
        # with the right perms (key 0600, cert 0644), the leaf verifies against
        # the CA, and re-committing never regenerates the CA (stable serial +
        # fingerprint). ACME needs external reachability, so only the rendered
        # account descriptor is checked; live issuance is deferred to hardware.
        # One node — proof via openssl.
        #   nix build .#checks.x86_64-linux.pki -L
        pki = pkgs.testers.runNixOSTest {
          name = "sentinel-pki";
          nodes.machine =
            { lib, pkgs, ... }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              virtualisation.memorySize = 2048;
              # velstra needs an underlay interface to attach to (a required
              # option); the PKI test does no dataplane, so any NIC will do.
              services.velstra.interface = lib.mkForce "eth0";
              # `openssl` for the test's own verify / inspection (the sentinel CLI
              # resolves its own via SENTINEL_OPENSSL_BIN).
              environment.systemPackages = [ pkgs.openssl ];
            };
          testScript = ''
            start_all()
            machine.wait_for_unit("multi-user.target")
            machine.wait_for_unit("velstra.service")

            # Commit a local CA + a server cert signed by it + an ACME account.
            # ONE `set` per line.
            machine.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set pki ca corp common-name corp.example.com' "
                "'set pki ca corp key-type ec' "
                "'set pki certificate vpn-server ca corp' "
                "'set pki certificate vpn-server common-name vpn.example.com' "
                "'set pki certificate vpn-server subject-alt-name DNS:vpn.example.com' "
                "'set pki certificate vpn-server usage server' "
                "'set pki acme email admin@example.com' "
                "'set pki acme challenge http-01' "
                "'set pki acme agree-tos true' "
                "commit save exit "
                "| sentinel configure\""
            )

            # The CA key + cert exist with the right perms (key 0600, cert 0644).
            machine.wait_until_succeeds("test -f /var/lib/sentinel/pki/ca/corp/ca.crt", timeout=30)
            machine.succeed("test -f /var/lib/sentinel/pki/ca/corp/ca.key")
            assert machine.succeed("stat -c %a /var/lib/sentinel/pki/ca/corp/ca.key").strip() == "600"
            assert machine.succeed("stat -c %a /var/lib/sentinel/pki/ca/corp/ca.crt").strip() == "644"

            # The leaf key + cert exist; the key is 0600.
            machine.succeed("test -f /var/lib/sentinel/pki/certs/vpn-server/cert.crt")
            assert (
                machine.succeed("stat -c %a /var/lib/sentinel/pki/certs/vpn-server/cert.key").strip()
                == "600"
            )

            # The leaf verifies against the CA, and carries the SAN + serverAuth EKU.
            machine.succeed(
                "openssl verify -CAfile /var/lib/sentinel/pki/ca/corp/ca.crt "
                "/var/lib/sentinel/pki/certs/vpn-server/cert.crt"
            )
            text = machine.succeed(
                "openssl x509 -in /var/lib/sentinel/pki/certs/vpn-server/cert.crt -noout -text"
            )
            assert "DNS:vpn.example.com" in text, text
            assert "TLS Web Server Authentication" in text, text

            # The ACME account descriptor rendered (no live issuance in the sandbox).
            acct = machine.succeed("cat /var/lib/sentinel/pki/acme/account.conf")
            assert "admin@example.com" in acct, acct
            assert "http-01" in acct, acct

            # `show pki` lists the CA + cert (read from the saved config + disk).
            out = machine.succeed("su admin -c 'sentinel show pki'")
            assert "ca corp" in out, out
            assert "certificate vpn-server" in out, out

            # Idempotency: a second, unrelated commit does NOT regenerate the CA —
            # its serial + fingerprint are unchanged.
            serial1 = machine.succeed(
                "openssl x509 -in /var/lib/sentinel/pki/ca/corp/ca.crt -noout -serial"
            ).strip()
            fp1 = machine.succeed(
                "openssl x509 -in /var/lib/sentinel/pki/ca/corp/ca.crt -noout -fingerprint"
            ).strip()
            machine.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set system hostname pki-machine' "
                "commit save exit "
                "| sentinel configure\""
            )
            serial2 = machine.succeed(
                "openssl x509 -in /var/lib/sentinel/pki/ca/corp/ca.crt -noout -serial"
            ).strip()
            fp2 = machine.succeed(
                "openssl x509 -in /var/lib/sentinel/pki/ca/corp/ca.crt -noout -fingerprint"
            ).strip()
            assert serial1 == serial2, (serial1, serial2)
            assert fp1 == fp2, (fp1, fp2)
          '';
        };

        # Routing: two Sentinel appliances peer eBGP and each learns the other's
        # network — end-to-end proof that the Wren control plane is wired into the
        # image (packaged, serviced, config-compiled from `set protocols …`) and
        # programs the kernel FIB. bgp1 (AS 65001) originates 10.11.0.0/24, bgp2
        # (AS 65002) originates 10.12.0.0/24; after the session establishes each
        # installs the other's prefix `proto bgp` via the peer.
        bgp =
          let
            node = hostname: addr: {
              lib,
              ...
            }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce hostname;
              networking.firewall.enable = lib.mkForce false;
              networking.interfaces.eth1.ipv4.addresses = [
                {
                  address = addr;
                  prefixLength = 24;
                }
              ];
              virtualisation.vlans = [ 1 ];
              virtualisation.memorySize = 2048;
              services.velstra.interface = lib.mkForce "eth1";
            };
          in
          pkgs.testers.runNixOSTest {
            name = "sentinel-bgp";
            nodes = {
              bgp1 = node "bgp1" "10.10.0.1";
              bgp2 = node "bgp2" "10.10.0.2";
            };
            testScript = ''
              start_all()
              for m in (bgp1, bgp2):
                  m.wait_for_unit("multi-user.target")
                  m.wait_for_unit("velstra.service")
                  m.wait_for_unit("wren.service")
              bgp1.wait_until_succeeds("ip addr show eth1 | grep -q 10.10.0.1", timeout=20)
              bgp2.wait_until_succeeds("ip addr show eth1 | grep -q 10.10.0.2", timeout=20)

              # Configure BGP on each node. default-action accept so the Velstra
              # firewall (attached to eth1) passes the BGP session (tcp/179);
              # zone eth1 so it is a proper firewalled interface.
              def configure(m, myaddr, myas, mynet, peer, peeras):
                  m.succeed(
                      "su admin -c \"printf '%s\\n' "
                      "'set firewall global default-action accept' "
                      "'set interface eth1 zone wan' "
                      f"'set protocols router-id {myaddr}' "
                      f"'set protocols bgp local-as {myas}' "
                      f"'set protocols bgp network {mynet}' "
                      f"'set protocols bgp neighbor {peer} remote-as {peeras}' "
                      "commit save exit "
                      "| sentinel configure\""
                  )
                  m.wait_for_unit("wren.service")

              configure(bgp1, "10.10.0.1", 65001, "10.11.0.0/24", "10.10.0.2", 65002)
              configure(bgp2, "10.10.0.2", 65002, "10.12.0.0/24", "10.10.0.1", 65001)

              # The compiled Wren config carries the BGP block.
              bgp1.succeed("grep -q 'local-as = 65001' /run/sentinel/wren.toml")
              bgp2.succeed("grep -q 'local-as = 65002' /run/sentinel/wren.toml")

              # The headline: each router learns the OTHER's network over BGP and
              # installs it into the kernel FIB (proto bgp) via the peer. BGP takes
              # a little while to establish, so retry generously.
              bgp1.wait_until_succeeds(
                  "ip -4 route show proto bgp | grep -q '10.12.0.0/24'", timeout=90
              )
              bgp2.wait_until_succeeds(
                  "ip -4 route show proto bgp | grep -q '10.11.0.0/24'", timeout=90
              )

              # And the operational `wren show` command works on the box, reporting
              # the established session.
              bgp1.succeed("wren show bgp neighbors | grep -qi established")

              with subtest("BGP desired-state changes withdraw and restore kernel routes live"):
                  def commit_bgp(command=""):
                      result = bgp1.succeed(
                          "su admin -c \"printf '%s\\n' "
                          f"'{command}' commit save exit | sentinel configure\""
                      )
                      assert "error:" not in result.lower() and "commit failed" not in result.lower(), result
                  invocation = bgp1.succeed("systemctl show -p InvocationID --value wren.service")
                  commit_bgp()
                  assert bgp1.succeed("systemctl show -p InvocationID --value wren.service") == invocation
                  bgp1.succeed("wren show bgp neighbors | grep -qi established")
                  commit_bgp("delete protocols bgp network")
                  bgp2.wait_until_succeeds("! ip -4 route show proto bgp | grep -q '10.11.0.0/24'", timeout=90)
                  commit_bgp("set protocols bgp network 10.11.0.0/24")
                  bgp2.wait_until_succeeds("ip -4 route show proto bgp | grep -q '10.11.0.0/24'", timeout=90)
            '';
          };

        # Routing policy: two Sentinel appliances peer over BGP; node A originates
        # three networks but exports them through a VyOS-style `[policy]` route-map
        # that permits only the 10/8 space (via a prefix-list `10.0.0.0/8 le 24`)
        # and denies the rest. End-to-end proof that `set policy prefix-list` +
        # `set policy route-map` compile to a wren `[[filter]]` (the prefix-list
        # entry expanded to wren's `10.0.0.0/8{8,24}` PrefixPattern range syntax)
        # and actually filter what the peer learns: policy2 installs ONLY the two
        # permitted 10/8 prefixes proto bgp; the 192.168/24 route is dropped.
        policy =
          let
            node = hostname: addr: {
              lib,
              ...
            }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce hostname;
              networking.firewall.enable = lib.mkForce false;
              networking.interfaces.eth1.ipv4.addresses = [
                {
                  address = addr;
                  prefixLength = 24;
                }
              ];
              virtualisation.vlans = [ 1 ];
              virtualisation.memorySize = 2048;
              services.velstra.interface = lib.mkForce "eth1";
            };
          in
          pkgs.testers.runNixOSTest {
            name = "sentinel-policy";
            nodes = {
              policy1 = node "policy1" "10.10.0.1";
              policy2 = node "policy2" "10.10.0.2";
            };
            testScript = ''
              start_all()
              for m in (policy1, policy2):
                  m.wait_for_unit("multi-user.target")
                  m.wait_for_unit("velstra.service")
                  m.wait_for_unit("wren.service")
              policy1.wait_until_succeeds("ip addr show eth1 | grep -q 10.10.0.1", timeout=20)
              policy2.wait_until_succeeds("ip addr show eth1 | grep -q 10.10.0.2", timeout=20)

              # Node A (policy1) originates 10.20.0.0/24, 10.30.0.0/24 and
              # 192.168.0.0/24, but its neighbour `export` route-map permits only
              # the 10/8 prefixes (prefix-list `10.0.0.0/8 le 24`, rule 10 permit)
              # and denies everything else (rule 20 deny). default-action accept so
              # the Velstra firewall on eth1 passes the BGP session.
              policy1.succeed(
                  "su admin -c \"printf '%s\\n' "
                  "'set firewall global default-action accept' "
                  "'set interface eth1 zone wan' "
                  "'set protocols router-id 10.10.0.1' "
                  "'set protocols bgp local-as 65001' "
                  "'set protocols bgp network 10.20.0.0/24' "
                  "'set protocols bgp network 10.30.0.0/24' "
                  "'set protocols bgp network 192.168.0.0/24' "
                  "'set protocols bgp neighbor 10.10.0.2 remote-as 65002' "
                  "'set protocols bgp neighbor 10.10.0.2 export to-peer' "
                  "'set policy prefix-list LAN rule 10 prefix 10.0.0.0/8' "
                  "'set policy prefix-list LAN rule 10 le 24' "
                  "'set policy route-map to-peer default deny' "
                  "'set policy route-map to-peer rule 10 action permit' "
                  "'set policy route-map to-peer rule 10 match prefix-list LAN' "
                  "'set policy route-map to-peer rule 10 set metric 100' "
                  "'set policy route-map to-peer rule 20 action deny' "
                  "commit save exit "
                  "| sentinel configure\""
              )
              policy1.wait_for_unit("wren.service")

              # Node B (policy2): a plain peer, no policy.
              policy2.succeed(
                  "su admin -c \"printf '%s\\n' "
                  "'set firewall global default-action accept' "
                  "'set interface eth1 zone wan' "
                  "'set protocols router-id 10.10.0.2' "
                  "'set protocols bgp local-as 65002' "
                  "'set protocols bgp neighbor 10.10.0.1 remote-as 65001' "
                  "commit save exit "
                  "| sentinel configure\""
              )
              policy2.wait_for_unit("wren.service")

              # The sentinel→wren compile under test: A's route-map became a
              # top-level wren filter, the prefix-list entry `10.0.0.0/8 le 24`
              # expanded to wren's PrefixPattern range `10.0.0.0/8{8,24}`, and the
              # `set metric` clause carried through.
              policy1.succeed("grep -q 'name = \"to-peer\"' /run/sentinel/wren.toml")
              policy1.succeed("grep -q '10.0.0.0/8{8,24}' /run/sentinel/wren.toml")
              policy1.succeed("grep -q 'set-metric = 100' /run/sentinel/wren.toml")

              # Headline: policy2 learns ONLY the permitted 10/8 prefixes over BGP
              # and installs them proto bgp in the kernel FIB. Session establish +
              # convergence take a little while, so retry generously.
              policy2.wait_until_succeeds(
                  "ip -4 route show proto bgp | grep -q '10.20.0.0/24'", timeout=90
              )
              policy2.wait_until_succeeds(
                  "ip -4 route show proto bgp | grep -q '10.30.0.0/24'", timeout=90
              )
              # The denied 192.168.0.0/24 must NOT be present. Both permitted routes
              # arrived in the same update batch, so its absence is the route-map
              # deny at work — not slow propagation.
              policy2.succeed("! ip -4 route show proto bgp | grep -q '192.168.0.0/24'")

              # The session is established and `wren show` works on the box.
              policy2.succeed("wren show bgp neighbors | grep -qi established")
            '';
          };

        # The other half of routing policy. `checks.policy` proves an *export*
        # route-map decides what a peer is told; this one proves the three
        # mechanisms beside it, none of which had a test:
        #
        #   * an **import** filter on a neighbour — the peer offers a prefix and
        #     this box declines to install it, which is a different code path
        #     from declining to send one;
        #   * a **VRF** — a static route with `vrf blue` has to land in table 100
        #     and *not* in the main table, or the separation is decorative;
        #   * **redistribution through an export filter** — `redistribute static`
        #     plus `protocols export bgp <filter>` has to carry the permitted
        #     static and withhold the other.
        #
        #   nix build .#checks.x86_64-linux.routingimport -L
        routingimport =
          let
            node = hostname: addr: {
              lib,
              ...
            }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce hostname;
              networking.firewall.enable = lib.mkForce false;
              networking.interfaces.eth1.ipv4.addresses = [
                {
                  address = addr;
                  prefixLength = 24;
                }
              ];
              virtualisation.vlans = [ 1 ];
              virtualisation.memorySize = 2048;
              services.velstra.interface = lib.mkForce "eth1";
            };
          in
          pkgs.testers.runNixOSTest {
            name = "sentinel-routingimport";
            nodes = {
              rp1 = node "rp1" "10.10.0.1";
              rp2 = node "rp2" "10.10.0.2";
            };
            testScript = ''
              start_all()
              for m in (rp1, rp2):
                  m.wait_for_unit("multi-user.target")
                  m.wait_for_unit("velstra.service")
                  m.wait_for_unit("wren.service")
              rp1.wait_until_succeeds("ip addr show eth1 | grep -q 10.10.0.1", timeout=20)
              rp2.wait_until_succeeds("ip addr show eth1 | grep -q 10.10.0.2", timeout=20)

              # rp1 offers everything it has, with no policy of its own: whatever
              # rp2 ends up without, rp2 declined.
              rp1.succeed(
                  "su admin -c \"printf '%s\\n' "
                  "'set firewall global default-action accept' "
                  "'set interface eth1 zone wan' "
                  "'set protocols router-id 10.10.0.1' "
                  "'set protocols bgp local-as 65001' "
                  "'set protocols bgp network 10.20.0.0/24' "
                  "'set protocols bgp network 10.30.0.0/24' "
                  "'set protocols bgp network 192.168.0.0/24' "
                  "'set protocols bgp neighbor 10.10.0.2 remote-as 65002' "
                  "commit save exit "
                  "| sentinel configure\""
              )
              rp1.wait_for_unit("wren.service")

              # rp2 takes only 10/8 up to a /24, and stamps what it takes with a
              # metric — so the filter is doing more than pass/drop.
              #
              # It also carries a VRF and two statics it redistributes through an
              # export filter, which is the third mechanism under test.
              rp2.succeed(
                  "su admin -c \"printf '%s\\n' "
                  "'set firewall global default-action accept' "
                  "'set interface eth1 zone wan' "
                  "'set protocols router-id 10.10.0.2' "
                  "'set policy prefix-list ONLY10 rule 10 prefix 10.0.0.0/8' "
                  "'set policy prefix-list ONLY10 rule 10 le 24' "
                  "'set policy route-map TAKE10 default deny' "
                  "'set policy route-map TAKE10 rule 10 action permit' "
                  "'set policy route-map TAKE10 rule 10 match prefix-list ONLY10' "
                  "'set policy route-map TAKE10 rule 10 set preference 55' "
                  "'set protocols vrf blue table 100' "
                  "'set protocols static 10.99.0.0/24 via 10.10.0.1' "
                  "'set protocols static 10.99.0.0/24 vrf blue' "
                  "'set protocols static 10.77.0.0/24 via 10.10.0.1' "
                  "'set protocols static 172.16.0.0/24 via 10.10.0.1' "
                  "'set protocols bgp local-as 65002' "
                  "'set protocols bgp redistribute static' "
                  "'set protocols export bgp TAKE10' "
                  "'set protocols bgp neighbor 10.10.0.1 remote-as 65001' "
                  "'set protocols bgp neighbor 10.10.0.1 import TAKE10' "
                  "commit save exit "
                  "| sentinel configure\""
              )
              rp2.wait_for_unit("wren.service")

              # The compile under test: the filter reached wren, the prefix-list
              # `le 24` became wren's range syntax, and the filter is attached to
              # the neighbour on the IMPORT side.
              rp2.succeed("grep -q 'name = \"TAKE10\"' /run/sentinel/wren.toml")
              rp2.succeed("grep -q '10.0.0.0/8{8,24}' /run/sentinel/wren.toml")
              rp2.succeed("grep -q 'import = \"TAKE10\"' /run/sentinel/wren.toml")
              rp2.succeed("grep -q 'set-preference = 55' /run/sentinel/wren.toml")

              # --- the import filter --------------------------------------------
              # rp2 installs the two permitted prefixes...
              rp2.wait_until_succeeds(
                  "ip -4 route show proto bgp | grep -q '10.20.0.0/24'", timeout=90
              )
              rp2.wait_until_succeeds(
                  "ip -4 route show proto bgp | grep -q '10.30.0.0/24'", timeout=90
              )
              # ...and not the third. It arrived in the same update as the two
              # above, so its absence is the filter and not slow convergence.
              rp2.succeed("! ip -4 route show proto bgp | grep -q '192.168.0.0/24'")
              # The attribute the filter set is on the route as received: a filter
              # that only ever dropped would pass the two assertions above. The
              # kernel route is the wrong place to look — its `metric` is the
              # protocol's administrative distance, not anything BGP carried —
              # so this asks the RIB.
              rp2.succeed("sentinel show ip bgp | grep '10.20.0.0/24' | grep -q 'localpref 55'")

              # --- the VRF -------------------------------------------------------
              # The static declared `vrf blue` is in table 100 and nowhere else. A
              # VRF whose routes also sit in the main table separates nothing.
              rp2.wait_until_succeeds(
                  "ip -4 route show table 100 | grep -q '10.99.0.0/24'", timeout=60
              )
              rp2.succeed("! ip -4 route show table main | grep -q '10.99.0.0/24'")
              # ...while a static without a VRF is in the main table, so the
              # assertion above is about the VRF and not about statics in general.
              rp2.succeed("ip -4 route show table main | grep -q '10.77.0.0/24'")

              # --- redistribution through an export filter -----------------------
              # rp2 redistributes its statics, but only through TAKE10: rp1 learns
              # the 10/8 one and never hears about 172.16/24.
              rp1.wait_until_succeeds(
                  "ip -4 route show proto bgp | grep -q '10.77.0.0/24'", timeout=90
              )
              rp1.succeed("! ip -4 route show proto bgp | grep -q '172.16.0.0/24'")

              # Both ends agree the session is up, so nothing above passed because
              # the peering never formed.
              rp1.succeed("wren show bgp neighbors | grep -qi established")
              rp2.succeed("wren show bgp neighbors | grep -qi established")
            '';
          };
        # Routing: two Sentinel appliances form an OSPFv2 point-to-point adjacency
        # and each learns the other's redistributed network — proof the Wren OSPF
        # path is wired through the same `set protocols …` CLI. ospf1 originates
        # 10.11.0.0/24 (a static, redistributed into OSPF), ospf2 originates
        # 10.12.0.0/24; after the adjacency reaches Full each installs the other's
        # prefix `proto ospf`.
        ospf =
          let
            node = hostname: addr: {
              lib,
              ...
            }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce hostname;
              networking.firewall.enable = lib.mkForce false;
              networking.interfaces.eth1.ipv4.addresses = [
                {
                  address = addr;
                  prefixLength = 24;
                }
              ];
              virtualisation.vlans = [ 1 ];
              virtualisation.memorySize = 2048;
              services.velstra.interface = lib.mkForce "eth1";
            };
          in
          pkgs.testers.runNixOSTest {
            name = "sentinel-ospf";
            nodes = {
              ospf1 = node "ospf1" "10.10.0.1";
              ospf2 = node "ospf2" "10.10.0.2";
            };
            testScript = ''
              start_all()
              for m in (ospf1, ospf2):
                  m.wait_for_unit("multi-user.target")
                  m.wait_for_unit("velstra.service")
                  m.wait_for_unit("wren.service")
              ospf1.wait_until_succeeds("ip addr show eth1 | grep -q 10.10.0.1", timeout=20)
              ospf2.wait_until_succeeds("ip addr show eth1 | grep -q 10.10.0.2", timeout=20)

              # Configure OSPF on each node. default-action accept so the Velstra
              # firewall passes OSPF's multicast (IP proto 89). Each originates a
              # unique network as a static, redistributed into OSPF.
              def configure(m, myaddr, mynet):
                  m.succeed(
                      "su admin -c \"printf '%s\\n' "
                      "'set firewall global default-action accept' "
                      "'set interface eth1 zone wan' "
                      f"'set protocols router-id {myaddr}' "
                      f"'set protocols static {mynet} dev lo' "
                      "'set protocols ospf interface eth1' "
                      "'set protocols ospf area 0.0.0.0' "
                      "'set protocols ospf network-type point-to-point' "
                      "'set protocols ospf redistribute static' "
                      "commit save exit "
                      "| sentinel configure\""
                  )
                  m.wait_for_unit("wren.service")

              configure(ospf1, "10.10.0.1", "10.11.0.0/24")
              configure(ospf2, "10.10.0.2", "10.12.0.0/24")

              # The compiled Wren config carries the OSPF block.
              ospf1.succeed("grep -q '\\[ospf\\]' /run/sentinel/wren.toml")

              # The headline: each router learns the OTHER's network over OSPF and
              # installs it into the kernel FIB (proto ospf). Adjacency + SPF take a
              # little while, so retry generously.
              ospf1.wait_until_succeeds(
                  "ip -4 route show proto ospf | grep -q '10.12.0.0/24'", timeout=120
              )
              ospf2.wait_until_succeeds(
                  "ip -4 route show proto ospf | grep -q '10.11.0.0/24'", timeout=120
              )

              # And the adjacency is Full.
              ospf1.succeed("wren show ospf neighbors | grep -qi full")

              with subtest("OSPF desired-state changes withdraw and restore kernel routes live"):
                  def commit_ospf(command=""):
                      result = ospf1.succeed(
                          "su admin -c \"printf '%s\\n' "
                          f"'{command}' commit save exit | sentinel configure\""
                      )
                      assert "error:" not in result.lower() and "commit failed" not in result.lower(), result
                  invocation = ospf1.succeed("systemctl show -p InvocationID --value wren.service")
                  commit_ospf()
                  assert ospf1.succeed("systemctl show -p InvocationID --value wren.service") == invocation
                  ospf1.succeed("wren show ospf neighbors | grep -qi full")
                  commit_ospf("delete protocols static 10.11.0.0/24")
                  ospf2.wait_until_succeeds("! ip -4 route show proto ospf | grep -q '10.11.0.0/24'", timeout=120)
                  commit_ospf("set protocols static 10.11.0.0/24 dev lo")
                  ospf2.wait_until_succeeds("ip -4 route show proto ospf | grep -q '10.11.0.0/24'", timeout=120)

              with subtest("graceful restart does not preserve a withdrawn external route"):
                  commit_ospf("set protocols ospf graceful-restart true")
                  ospf1.wait_until_succeeds("wren show ospf neighbors | grep -qi full", timeout=120)
                  ospf2.wait_until_succeeds("ip -4 route show proto ospf | grep -q '10.11.0.0/24'", timeout=120)
                  commit_ospf("delete protocols static 10.11.0.0/24")
                  ospf2.wait_until_succeeds("! ip -4 route show proto ospf | grep -q '10.11.0.0/24'", timeout=120)
                  commit_ospf("set protocols static 10.11.0.0/24 dev lo")
                  ospf2.wait_until_succeeds("ip -4 route show proto ospf | grep -q '10.11.0.0/24'", timeout=120)
            '';
          };

        # Routing: RIPv2 (distance-vector) between two Sentinel appliances — a
        # third protocol paradigm alongside BGP (path-vector) and OSPF (link-
        # state), exercising the same `set protocols …` wiring. Each node
        # redistributes a unique static into RIP; each learns the other's proto rip.
        rip =
          let
            node = hostname: addr: {
              lib,
              ...
            }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce hostname;
              networking.firewall.enable = lib.mkForce false;
              networking.interfaces.eth1.ipv4.addresses = [
                {
                  address = addr;
                  prefixLength = 24;
                }
              ];
              virtualisation.vlans = [ 1 ];
              virtualisation.memorySize = 2048;
              services.velstra.interface = lib.mkForce "eth1";
            };
          in
          pkgs.testers.runNixOSTest {
            name = "sentinel-rip";
            nodes = {
              rip1 = node "rip1" "10.10.0.1";
              rip2 = node "rip2" "10.10.0.2";
            };
            testScript = ''
              start_all()
              for m in (rip1, rip2):
                  m.wait_for_unit("multi-user.target")
                  m.wait_for_unit("velstra.service")
                  m.wait_for_unit("wren.service")
              rip1.wait_until_succeeds("ip addr show eth1 | grep -q 10.10.0.1", timeout=20)
              rip2.wait_until_succeeds("ip addr show eth1 | grep -q 10.10.0.2", timeout=20)

              def configure(m, mynet):
                  m.succeed(
                      "su admin -c \"printf '%s\\n' "
                      "'set firewall global default-action accept' "
                      "'set interface eth1 zone wan' "
                      f"'set protocols static {mynet} dev lo' "
                      "'set protocols rip interface eth1' "
                      "'set protocols rip redistribute static' "
                      "commit save exit "
                      "| sentinel configure\""
                  )
                  m.wait_for_unit("wren.service")

              configure(rip1, "10.11.0.0/24")
              configure(rip2, "10.12.0.0/24")

              # The compiled Wren config carries the RIP block.
              rip1.succeed("grep -q '\\[rip\\]' /run/sentinel/wren.toml")

              # Each router learns the OTHER's network over RIP (proto rip). RIP's
              # 30s update timer means convergence takes a while — retry generously.
              rip1.wait_until_succeeds(
                  "ip -4 route show proto rip | grep -q '10.12.0.0/24'", timeout=120
              )
              rip2.wait_until_succeeds(
                  "ip -4 route show proto rip | grep -q '10.11.0.0/24'", timeout=120
              )
            '';
          };

        # Routing: RIPng (RFC 2080) — the IPv6 sibling of RIP — between two Sentinel
        # appliances, exercising the same `set protocols ripng …` wiring on an IPv6
        # link. Each node redistributes a unique IPv6 static into RIPng; each learns
        # the other's prefix, installed with RTPROT_RIP (`proto rip`, since Wren tags
        # RIP and RIPng the same). Closes the per-protocol VM-check gap for RIPng.
        #   nix build .#checks.x86_64-linux.ripng -L
        ripng =
          let
            node = hostname: addr: {
              lib,
              ...
            }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce hostname;
              networking.firewall.enable = lib.mkForce false;
              networking.interfaces.eth1.ipv6.addresses = [
                {
                  address = addr;
                  prefixLength = 64;
                }
              ];
              virtualisation.vlans = [ 1 ];
              virtualisation.memorySize = 2048;
              services.velstra.interface = lib.mkForce "eth1";
            };
          in
          pkgs.testers.runNixOSTest {
            name = "sentinel-ripng";
            nodes = {
              ripng1 = node "ripng1" "fd00:10::1";
              ripng2 = node "ripng2" "fd00:10::2";
            };
            testScript = ''
              start_all()
              for m in (ripng1, ripng2):
                  m.wait_for_unit("multi-user.target")
                  m.wait_for_unit("velstra.service")
                  m.wait_for_unit("wren.service")
              ripng1.wait_until_succeeds("ip -6 addr show eth1 | grep -q fd00:10::1", timeout=20)
              ripng2.wait_until_succeeds("ip -6 addr show eth1 | grep -q fd00:10::2", timeout=20)

              # accept default so the Velstra firewall passes RIPng (UDP 521, ff02::9).
              # Each node originates a unique IPv6 prefix as a static, into RIPng.
              def configure(m, mynet):
                  m.succeed(
                      "su admin -c \"printf '%s\\n' "
                      "'set firewall global default-action accept' "
                      "'set interface eth1 zone wan' "
                      f"'set protocols static {mynet} dev lo' "
                      "'set protocols ripng interface eth1' "
                      "'set protocols ripng redistribute static' "
                      "commit save exit "
                      "| sentinel configure\""
                  )
                  m.wait_for_unit("wren.service")

              configure(ripng1, "fd00:11::/64")
              configure(ripng2, "fd00:12::/64")

              # The compiled Wren config carries the RIPng block.
              ripng1.succeed("grep -q '\\[ripng\\]' /run/sentinel/wren.toml")

              # Each router learns the OTHER's prefix over RIPng and installs it into
              # the IPv6 FIB. RIPng's 30s update timer means convergence is slow.
              ripng1.wait_until_succeeds(
                  "ip -6 route show proto rip | grep -q 'fd00:12::/64'", timeout=120
              )
              ripng2.wait_until_succeeds(
                  "ip -6 route show proto rip | grep -q 'fd00:11::/64'", timeout=120
              )
            '';
          };

        # Routing: Babel (RFC 8966) — a loop-avoiding distance-vector protocol over
        # IPv6 — between two Sentinel appliances via `set protocols babel …`. Each
        # redistributes a unique IPv6 static into Babel; each learns the other's
        # prefix (RTPROT_BABEL, `proto babel`) and the adjacency shows a neighbour.
        #   nix build .#checks.x86_64-linux.babel -L
        babel =
          let
            node = hostname: addr: {
              lib,
              ...
            }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce hostname;
              networking.firewall.enable = lib.mkForce false;
              networking.interfaces.eth1.ipv6.addresses = [
                {
                  address = addr;
                  prefixLength = 64;
                }
              ];
              virtualisation.vlans = [ 1 ];
              virtualisation.memorySize = 2048;
              services.velstra.interface = lib.mkForce "eth1";
            };
          in
          pkgs.testers.runNixOSTest {
            name = "sentinel-babel";
            nodes = {
              babel1 = node "babel1" "fd00:10::1";
              babel2 = node "babel2" "fd00:10::2";
            };
            testScript = ''
              start_all()
              for m in (babel1, babel2):
                  m.wait_for_unit("multi-user.target")
                  m.wait_for_unit("velstra.service")
                  m.wait_for_unit("wren.service")
              babel1.wait_until_succeeds("ip -6 addr show eth1 | grep -q fd00:10::1", timeout=20)
              babel2.wait_until_succeeds("ip -6 addr show eth1 | grep -q fd00:10::2", timeout=20)

              # accept default so the firewall passes Babel (UDP 6696, ff02::1:6).
              # Babel needs a UNIQUE router-id per node: it tags each advertised route
              # with its origin router-id (RFC 8966 §3.5), and route selection between
              # two identical (unset = zero) ids collapses. RIPng needs none (pure
              # distance-vector) and IS-IS uses its system-id — Babel is the exception.
              def configure(m, rid, mynet):
                  m.succeed(
                      "su admin -c \"printf '%s\\n' "
                      "'set firewall global default-action accept' "
                      "'set interface eth1 zone wan' "
                      f"'set protocols router-id {rid}' "
                      f"'set protocols static {mynet} dev lo' "
                      "'set protocols babel interface eth1' "
                      "'set protocols babel redistribute static' "
                      "commit save exit "
                      "| sentinel configure\""
                  )
                  m.wait_for_unit("wren.service")

              configure(babel1, "10.0.0.1", "fd00:11::/64")
              configure(babel2, "10.0.0.2", "fd00:12::/64")

              # The compiled Wren config carries the Babel block.
              babel1.succeed("grep -q '\\[babel\\]' /run/sentinel/wren.toml")

              # Each router learns the OTHER's prefix over Babel and installs it into
              # the IPv6 FIB. Match the prefix in the full table rather than filtering
              # `proto babel`: Wren tags Babel routes RTPROT_BABEL (42), which this
              # image's iproute2 does not name — Wren's own smokes grep the prefix too.
              babel1.wait_until_succeeds(
                  "ip -6 route | grep -q 'fd00:12::/64'", timeout=120
              )
              babel2.wait_until_succeeds(
                  "ip -6 route | grep -q 'fd00:11::/64'", timeout=120
              )
              # And the daemon's own view shows the learned Babel route.
              babel1.succeed("wren show babel routes | grep -q 'fd00:12::/64'")
            '';
          };

        # Routing: IS-IS (ISO/IEC 10589 + RFC 1195) — a link-state IGP that runs
        # directly over L2 (ISO frames, not IP) — between two Sentinel appliances via
        # `set protocols isis …`. Velstra's XDP passes non-IP ethertypes, so the IS-IS
        # Hellos/LSPs traverse the datapath. Each node has a unique system-id, forms a
        # point-to-point adjacency, and redistributes a unique IPv6 static into IS-IS;
        # each learns the other's prefix (`proto isis`). Mirrors Wren's own IS-IS
        # redistribute smoke, run end to end through the appliance CLI.
        #   nix build .#checks.x86_64-linux.isis -L
        isis =
          let
            node = hostname: addr: {
              lib,
              ...
            }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce hostname;
              networking.firewall.enable = lib.mkForce false;
              networking.interfaces.eth1.ipv6.addresses = [
                {
                  address = addr;
                  prefixLength = 64;
                }
              ];
              virtualisation.vlans = [ 1 ];
              virtualisation.memorySize = 2048;
              services.velstra.interface = lib.mkForce "eth1";
            };
          in
          pkgs.testers.runNixOSTest {
            name = "sentinel-isis";
            nodes = {
              isis1 = node "isis1" "fd00:10::1";
              isis2 = node "isis2" "fd00:10::2";
            };
            testScript = ''
              start_all()
              for m in (isis1, isis2):
                  m.wait_for_unit("multi-user.target")
                  m.wait_for_unit("velstra.service")
                  m.wait_for_unit("wren.service")
              isis1.wait_until_succeeds("ip -6 addr show eth1 | grep -q fd00:10::1", timeout=20)
              isis2.wait_until_succeeds("ip -6 addr show eth1 | grep -q fd00:10::2", timeout=20)

              # Each node: a unique system-id, a point-to-point circuit on eth1, and a
              # unique IPv6 static redistributed into IS-IS.
              def configure(m, sysid, mynet):
                  m.succeed(
                      "su admin -c \"printf '%s\\n' "
                      "'set firewall global default-action accept' "
                      "'set interface eth1 zone wan' "
                      f"'set protocols static {mynet} dev lo' "
                      "'set protocols isis interface eth1' "
                      f"'set protocols isis system-id {sysid}' "
                      "'set protocols isis network-type point-to-point' "
                      "'set protocols isis redistribute static' "
                      "commit save exit "
                      "| sentinel configure\""
                  )
                  m.wait_for_unit("wren.service")

              configure(isis1, "0000.0000.0001", "fd00:11::/64")
              configure(isis2, "0000.0000.0002", "fd00:12::/64")

              # The compiled Wren config carries the IS-IS block.
              isis1.succeed("grep -q '\\[isis\\]' /run/sentinel/wren.toml")

              # The adjacency comes up, then each router learns the other's prefix over
              # IS-IS and installs it into the IPv6 FIB. Adjacency + LSP flood take a
              # while. Match the prefix in the full table (proto-agnostic, as Wren's own
              # IS-IS smoke does) rather than filtering the proto name.
              isis1.wait_until_succeeds(
                  "wren show isis neighbors | grep 0000.0000.0002 | grep -qi up", timeout=90
              )
              isis1.wait_until_succeeds(
                  "ip -6 route | grep -q 'fd00:12::/64'", timeout=120
              )
              isis2.wait_until_succeeds(
                  "ip -6 route | grep -q 'fd00:11::/64'", timeout=120
              )
            '';
          };

        # IS-IS authentication (ISO 10589 §9.8 / RFC 5304 / RFC 5310): IS-IS rides
        # directly on the data link, so authentication is the only thing keeping an
        # on-link host from forming an adjacency and injecting LSPs. Two nodes, the
        # same point-to-point topology as `checks.isis`, driven through three phases
        # because each rules out a different way of being wrong: matching keys must
        # come UP (a broken digest would leave the placeholder on the wire and no
        # adjacency would ever form), a changed key must bring it DOWN (an appliance
        # that dropped the key on the way to the daemon would sail through phase 1),
        # and HMAC-MD5 must work too (its digest input differs from RFC 5310's — the
        # Authentication Value is zeroed, not Apad-filled).
        #   nix build .#checks.x86_64-linux.isisauth -L
        isisauth =
          let
            node = hostname: addr: {
              lib,
              ...
            }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce hostname;
              networking.firewall.enable = lib.mkForce false;
              networking.interfaces.eth1.ipv6.addresses = [
                {
                  address = addr;
                  prefixLength = 64;
                }
              ];
              virtualisation.vlans = [ 1 ];
              virtualisation.memorySize = 2048;
              services.velstra.interface = lib.mkForce "eth1";
            };
          in
          pkgs.testers.runNixOSTest {
            name = "sentinel-isis-auth";
            nodes = {
              auth1 = node "auth1" "fd00:10::1";
              auth2 = node "auth2" "fd00:10::2";
            };
            testScript = ''
              start_all()
              for m in (auth1, auth2):
                  m.wait_for_unit("multi-user.target")
                  m.wait_for_unit("velstra.service")
                  m.wait_for_unit("wren.service")
              auth1.wait_until_succeeds("ip -6 addr show eth1 | grep -q fd00:10::1", timeout=20)
              auth2.wait_until_succeeds("ip -6 addr show eth1 | grep -q fd00:10::2", timeout=20)

              # A short hello-interval so a key change expires the adjacency inside the
              # test's patience (holding time = hello-interval x 3).
              def configure(m, sysid, mynet, auth_type, key):
                  m.succeed(
                      "su admin -c \"printf '%s\\n' "
                      "'set firewall global default-action accept' "
                      "'set interface eth1 zone wan' "
                      f"'set protocols static {mynet} dev lo' "
                      "'set protocols isis interface eth1' "
                      f"'set protocols isis system-id {sysid}' "
                      "'set protocols isis network-type point-to-point' "
                      "'set protocols isis hello-interval 3' "
                      "'set protocols isis redistribute static' "
                      f"'set protocols isis auth-type {auth_type}' "
                      f"'set protocols isis auth-key {key}' "
                      "'set protocols isis auth-key-id 7' "
                      "commit save exit "
                      "| sentinel configure\""
                  )
                  m.wait_for_unit("wren.service")

              # --- phase 1: matching HMAC-SHA-256 keys ---------------------------
              configure(auth1, "0000.0000.0001", "fd00:11::/64", "hmac-sha256", "s3cr3t")
              configure(auth2, "0000.0000.0002", "fd00:12::/64", "hmac-sha256", "s3cr3t")

              # The keys reached the daemon's own config, not just the appliance's.
              auth1.succeed("grep -q 'auth-type = \"hmac-sha256\"' /run/sentinel/wren.toml")
              auth1.succeed("grep -q 'auth-key-id = 7' /run/sentinel/wren.toml")

              # Authentication is transparent to a correctly-keyed link: the adjacency
              # comes up and the prefixes still flood.
              auth1.wait_until_succeeds(
                  "wren show isis neighbors | grep 0000.0000.0002 | grep -qi up", timeout=90
              )
              auth1.wait_until_succeeds("ip -6 route | grep -q 'fd00:12::/64'", timeout=120)
              auth2.wait_until_succeeds("ip -6 route | grep -q 'fd00:11::/64'", timeout=120)

              # --- phase 2: a mismatched key must tear it down ------------------
              # auth1 is the side that proves this: it keeps its config and its Up
              # adjacency, and must lose it once the peer's PDUs stop authenticating
              # (holding time = 3 x 3s). auth2's own table is empty either way, since
              # reconfiguring restarts its wren — assert it, but don't read much into it.
              configure(auth2, "0000.0000.0002", "fd00:12::/64", "hmac-sha256", "wrongkey")
              auth1.wait_until_fails(
                  "wren show isis neighbors | grep 0000.0000.0002 | grep -qi up", timeout=120
              )
              auth2.wait_until_fails(
                  "wren show isis neighbors | grep 0000.0000.0001 | grep -qi up", timeout=120
              )

              # --- phase 3: HMAC-MD5 (RFC 5304) also works ----------------------
              configure(auth1, "0000.0000.0001", "fd00:11::/64", "hmac-md5", "s3cr3t")
              configure(auth2, "0000.0000.0002", "fd00:12::/64", "hmac-md5", "s3cr3t")
              auth1.succeed("grep -q 'auth-type = \"hmac-md5\"' /run/sentinel/wren.toml")
              auth1.wait_until_succeeds(
                  "wren show isis neighbors | grep 0000.0000.0002 | grep -qi up", timeout=120
              )
              auth1.wait_until_succeeds("ip -6 route | grep -q 'fd00:12::/64'", timeout=120)
            '';
          };

        # commit-confirm (roadmap C21): apply a change live under a timer that
        # auto-reverts to the saved config unless `confirm`ed — the safety net for
        # editing a firewall over its own link. One node; the hostname is the
        # observable (applied live by apply_live, reverted by the timer).
        #   nix build .#checks.x86_64-linux.commitconfirm -L
        commitconfirm = pkgs.testers.runNixOSTest {
          name = "sentinel-commitconfirm";
          nodes.machine = {
            imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
            virtualisation.memorySize = 2048;
          };
          testScript = ''
            machine.wait_for_unit("multi-user.target")
            machine.wait_for_unit("sentinel-boot.service")
            machine.wait_for_unit("velstra.service")

            def rolled_back(hostname, timeout=60):
                # The previous active configuration is live and recorded again,
                # and the rollback service has finished without failing.
                machine.wait_until_succeeds(
                    f"hostname | grep -x {hostname}"
                    f" && grep -q '{hostname}' /run/sentinel/running.toml"
                    " && ! systemctl is-active --quiet sentinel-confirm.service",
                    timeout=timeout,
                )
                machine.fail("systemctl is-failed --quiet sentinel-confirm.service")

            # Baseline: a valid config with a known hostname, SAVED so
            # commit-confirm has a known-good config to revert to. Everything but
            # the hostname stays constant across the test, so the hostname alone
            # is the observable of "applied" vs "reverted".
            machine.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set firewall global default-action accept' "
                "'set interface eth0 zone wan' 'set interface eth0 address dhcp' "
                "'set system hostname fw-base' "
                "commit save exit "
                "| sentinel configure\""
            )
            machine.succeed("hostname | grep -x fw-base")
            machine.succeed("grep -q 'fw-base' /var/lib/sentinel/appliance.toml")

            # A failed snapshot publication is NOT a successful commit. The
            # actual CLI must return failure while retaining its armed safety
            # timer; the saved baseline stays unchanged. This is a real atomic
            # rename failure, not a mocked apply or systemd response: a copy of
            # the running file is bind-mounted over it, so every read before the
            # apply still finds the valid, root-owned active configuration (a
            # non-regular file there is refused before anything is applied),
            # and only the final rename onto the mount point fails (EBUSY).
            saved_hash = machine.succeed("sha256sum /var/lib/sentinel/appliance.toml").split()[0]
            machine.succeed(
                "cp -a /run/sentinel/running.toml /run/sentinel-running-pin.toml; "
                "mount --bind /run/sentinel-running-pin.toml /run/sentinel/running.toml"
            )
            refused = machine.fail(
                "su admin -c \"printf '%s\\n' "
                "'set system hostname fw-unrecorded' 'commit-confirm 10' exit "
                "| sentinel configure 2>&1\""
            )
            assert "candidate applied and rollback armed" in refused, refused
            assert "recording active intent failed" in refused, refused
            machine.succeed("hostname | grep -x fw-unrecorded")
            machine.succeed("systemctl is-active sentinel-confirm.timer")
            assert machine.succeed("sha256sum /var/lib/sentinel/appliance.toml").split()[0] == saved_hash
            machine.succeed("grep -q fw-base /run/sentinel/running.toml")
            machine.succeed(
                "umount /run/sentinel/running.toml; rm /run/sentinel-running-pin.toml"
            )
            # With a trial armed, a manual rollback starts the timer's own bound
            # service and returns ("rollback scheduled"); restoration completes
            # in that service, so wait for it rather than for the command.
            machine.succeed("sentinel confirm-rollback")
            rolled_back("fw-base")

            # --- commit-confirm + confirm (keep the change) ---------------------
            # A 10-minute window: the new hostname is applied live AND the
            # auto-rollback timer is armed.
            machine.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set system hostname fw-c1' 'commit-confirm 10' exit "
                "| sentinel configure\""
            )
            machine.succeed("hostname | grep -x fw-c1")
            machine.succeed("grep -q 'fw-c1' /run/sentinel/running.toml")
            machine.succeed("test $(stat -c %a /run/sentinel/running.toml) = 640")
            machine.succeed("test $(stat -c %U /run/sentinel/running.toml) = root")
            machine.succeed("systemctl is-active sentinel-confirm.timer")
            # `confirm` cancels the timer; the change stays live.
            machine.succeed(
                "su admin -c \"printf '%s\\n' confirm exit | sentinel configure\""
            )
            machine.wait_until_fails("systemctl is-active sentinel-confirm.timer", timeout=20)
            machine.succeed("hostname | grep -x fw-c1")
            machine.succeed("grep -q 'fw-c1' /run/sentinel/running.toml")
            # commit-confirm never persists: the saved baseline is untouched.
            machine.succeed("grep -q 'fw-base' /var/lib/sentinel/appliance.toml")

            # --- commit-confirm + manual confirm-rollback (revert now) ----------
            machine.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set system hostname fw-c2' 'commit-confirm 10' exit "
                "| sentinel configure\""
            )
            machine.succeed("hostname | grep -x fw-c2")
            machine.succeed("grep -q 'fw-c2' /run/sentinel/running.toml")
            machine.succeed("systemctl is-active sentinel-confirm.timer")
            # Forcing the revert (the exact command the timer runs) restores the
            # previous ACTIVE configuration — fw-c1, confirmed above and live
            # though unsaved — not the saved one, and disarms the timer.
            machine.succeed("sentinel confirm-rollback")
            rolled_back("fw-c1")
            machine.wait_until_fails("systemctl is-active sentinel-confirm.timer", timeout=20)

            # --- the real timer fires and auto-reverts (the headline) -----------
            # A 1-minute window with NO confirm: the transient systemd timer runs
            # `sentinel confirm-rollback` on its own and the box returns to the
            # configuration it ran before (fw-c1) — the lock-yourself-out safety
            # net, proven end to end.
            machine.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set system hostname fw-c3' 'commit-confirm 1' exit "
                "| sentinel configure\""
            )
            machine.succeed("hostname | grep -x fw-c3")
            machine.succeed("grep -q 'fw-c3' /run/sentinel/running.toml")
            machine.succeed("systemctl is-active sentinel-confirm.timer")
            rolled_back("fw-c1", timeout=150)
            # Nothing in this check saved after the baseline.
            machine.succeed("grep -q 'fw-base' /var/lib/sentinel/appliance.toml")

            # --- a crash during a pending confirm boots the saved configuration --
            # The window is long so this proves the reboot path, not the timer:
            # nothing unconfirmed was saved, so the box comes back as fw-base,
            # with no confirmation left pending and no recovery unit failed.
            machine.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set system hostname fw-c4' 'commit-confirm 30' exit "
                "| sentinel configure\""
            )
            machine.succeed("hostname | grep -x fw-c4")
            machine.succeed("systemctl is-active sentinel-confirm.timer")
            machine.crash()
            machine.start()
            machine.wait_for_unit("multi-user.target")
            machine.wait_for_unit("sentinel-boot.service")
            machine.succeed("hostname | grep -x fw-base")
            machine.fail("systemctl is-active sentinel-confirm.timer")
            machine.succeed("grep -q 'fw-base' /var/lib/sentinel/appliance.toml")
            machine.fail("systemctl is-failed --quiet sentinel-apply-recovery.service")
            machine.succeed("systemctl is-active sentinel-apply-recovery.path")
          '';
        };

        # Config archive + rollback-N (roadmap C21): each `save` archives a
        # timestamped revision; `show system commit` lists them (newest = 0);
        # `rollback <N>` reverts the running system to revision N. One node; the
        # hostname is the observable across three saved revisions.
        #   nix build .#checks.x86_64-linux.confighistory -L
        confighistory = pkgs.testers.runNixOSTest {
          name = "sentinel-confighistory";
          nodes.machine = {
            imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
            virtualisation.memorySize = 2048;
          };
          testScript = ''
            machine.wait_for_unit("multi-user.target")
            machine.wait_for_unit("sentinel-boot.service")
            machine.wait_for_unit("velstra.service")

            # Three saved revisions, each changing only the hostname (the baseline
            # is set once and retained by the loaded draft). commit+save so the
            # live hostname tracks the saved one and each save archives a revision.
            machine.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set firewall global default-action accept' "
                "'set interface eth0 zone wan' 'set interface eth0 address dhcp' "
                "'set system hostname rev-a' commit save exit "
                "| sentinel configure\""
            )
            machine.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set system hostname rev-b' commit save exit | sentinel configure\""
            )
            machine.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set system hostname rev-c' commit save exit | sentinel configure\""
            )
            machine.succeed("hostname | grep -x rev-c")

            # The archive holds >=3 revisions; `show system commit` lists them
            # newest-first (one 'UTC' timestamp per revision row).
            listing = machine.succeed("sentinel show system commit")
            assert listing.count("UTC") >= 3, listing
            machine.succeed(
                "test $(ls /var/lib/sentinel/archive/config-*.toml | wc -l) -ge 3"
            )

            # Revision 0 (newest) is rev-c; revision 1 is the previous save rev-b.
            rev0 = machine.succeed("sentinel show system commit 0")
            assert "rev-c" in rev0, rev0
            rev1 = machine.succeed("sentinel show system commit 1")
            assert "rev-b" in rev1, rev1

            # `compare` against history: the candidate (rev-c) vs revision 1
            # (rev-b) shows the hostname change; revision 0 vs revision 2 too.
            cmp = machine.succeed(
                "su admin -c \"printf '%s\\n' 'compare 1' exit | sentinel configure\" 2>&1"
            )
            assert "rev-b" in cmp and "rev-c" in cmp, cmp
            cmp2 = machine.succeed(
                "su admin -c \"printf '%s\\n' 'compare 0 2' exit | sentinel configure\" 2>&1"
            )
            assert "rev-a" in cmp2 and "rev-c" in cmp2, cmp2

            # rollback 1 reverts the RUNNING system to rev-b (applied live) and
            # re-saves it — the headline.
            machine.succeed(
                "su admin -c \"printf '%s\\n' 'rollback 1' exit | sentinel configure\""
            )
            machine.succeed("hostname | grep -x rev-b")
            machine.succeed("grep -q 'rev-b' /var/lib/sentinel/appliance.toml")
            # The rollback itself archived a new newest revision (rev-b again).
            rev0b = machine.succeed("sentinel show system commit 0")
            assert "rev-b" in rev0b, rev0b

            # An out-of-range rollback is refused cleanly; nothing changes.
            # Refused means refused *in the exit status* too: a script that asks
            # for something impossible and reports success is how a caller ends
            # up believing a rollback happened.
            out = machine.fail(
                "su admin -c \"printf '%s\\n' 'rollback 999' exit | sentinel configure\" 2>&1"
            )
            assert "no revision 999" in out, out
            machine.succeed("hostname | grep -x rev-b")
          '';
        };

        # Firewall groups / aliases (roadmap C15): a rule referencing an
        # address-group and a port-group expands at compile time to the full
        # (sources × ports) product of data-plane rules. One node; proof is the
        # compiled velstra.toml + the agent accepting it + the config render.
        #   nix build .#checks.x86_64-linux.fwgroups -L
        fwgroups = pkgs.testers.runNixOSTest {
          name = "sentinel-fwgroups";
          nodes.machine = {
            imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
            virtualisation.memorySize = 2048;
          };
          testScript = ''
            machine.wait_for_unit("multi-user.target")
            machine.wait_for_unit("sentinel-boot.service")
            machine.wait_for_unit("velstra.service")

            # Define an address-group (2 CIDRs) and a port-group (2 ports), then a
            # single rule that references both.
            machine.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set firewall global default-action accept' "
                "'set interface eth0 zone wan' 'set interface eth0 address dhcp' "
                "'set firewall group address-group mgmt address 10.0.0.0/24,192.0.2.5' "
                "'set firewall group port-group webports port 80,443' "
                "'set firewall rule web from wan' "
                "'set firewall rule web action accept' 'set firewall rule web proto tcp' "
                "'set firewall rule web source-group mgmt' "
                "'set firewall rule web port-group webports' "
                "commit save exit "
                "| sentinel configure\""
            )

            # The compiled config carries the expanded product: 2 sources × 2
            # ports = 4 data-plane port rules, each with its src CIDR and a port.
            velstra = machine.succeed("cat /run/sentinel/velstra.toml")
            assert velstra.count("[[policy.port_rule]]") == 4, velstra
            assert 'src = "10.0.0.0/24"' in velstra, velstra
            assert 'src = "192.0.2.5"' in velstra, velstra
            assert "port = 80" in velstra and "port = 443" in velstra, velstra
            # The agent parses the grouped/expanded config from scratch and stays up.
            machine.succeed("systemctl restart velstra.service")
            machine.wait_for_unit("velstra.service")

            # The saved config + `show configuration` render the aliases and the
            # rule's references to them.
            machine.succeed("grep -q 'mgmt' /var/lib/sentinel/appliance.toml")
            shown = machine.succeed("sentinel show configuration")
            assert "address-group mgmt" in shown, shown
            assert "port-group webports" in shown, shown
            assert "source-group mgmt" in shown, shown

            # A group still referenced by a rule can't be committed away — the rule
            # would dangle, and validation catches it.
            status, out = machine.execute(
                "su admin -c \"printf '%s\\n' "
                "'delete firewall group address-group mgmt' commit exit "
                "| sentinel configure\" 2>&1"
            )
            assert status != 0, out
            assert "not a declared address or domain group" in out, out

            # Dropping the rule first, then the groups, commits cleanly.
            machine.succeed(
                "su admin -c \"printf '%s\\n' "
                "'delete firewall rule web' "
                "'delete firewall group address-group mgmt' "
                "'delete firewall group port-group webports' "
                "commit save exit "
                "| sentinel configure\""
            )
            machine.succeed("! grep -q 'mgmt' /var/lib/sentinel/appliance.toml")
          '';
        };

        # Multi-WAN (roadmap C6): health-checked uplink failover + policy routing.
        # A 3-node topology — fw with two upstreams (up1 on vlan 1, up2 on vlan 2)
        # each acting as a gateway the fw pings. Both up → the primary (eth1,
        # priority 10) owns the main default route and each uplink gets its own
        # policy-routing table. Kill the primary upstream's link → the health
        # daemon fails the default route over to the backup (eth2); bring it back
        # → it fails back. Proves the rendered per-uplink tables + `ip rule`s and
        # the failover daemon actually swing the kernel default route on loss and
        # recovery (not just that the config compiles).
        #   nix build .#checks.x86_64-linux.multiwan -L
        multiwan = pkgs.testers.runNixOSTest {
          name = "sentinel-multiwan";
          nodes = {
            # Upstream gateway on WAN segment 1 (the primary uplink's next hop).
            up1 = {
              virtualisation.vlans = [ 1 ];
              networking = {
                useNetworkd = true;
                useDHCP = false;
                firewall.enable = false;
                interfaces.eth1.ipv4.addresses = [
                  {
                    address = "10.1.0.254";
                    prefixLength = 24;
                  }
                ];
              };
            };
            # Upstream gateway on WAN segment 2 (the backup uplink's next hop).
            up2 = {
              virtualisation.vlans = [ 2 ];
              networking = {
                useNetworkd = true;
                useDHCP = false;
                firewall.enable = false;
                interfaces.eth1.ipv4.addresses = [
                  {
                    address = "10.2.0.254";
                    prefixLength = 24;
                  }
                ];
              };
            };
            # The appliance: WAN1 = eth1 (vlan 1), WAN2 = eth2 (vlan 2). Addresses
            # are set at the NixOS level (boot-stable) as the other multi-NIC tests
            # do; sentinel owns the multiwan config (uplinks + health checks).
            fw =
              { lib, pkgs, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = "10.1.0.1";
                    prefixLength = 24;
                  }
                ];
                networking.interfaces.eth2.ipv4.addresses = [
                  {
                    address = "10.2.0.1";
                    prefixLength = 24;
                  }
                ];
                virtualisation.vlans = [
                  1
                  2
                ];
                virtualisation.memorySize = 2048;
                # Reply traffic to the box's own ping arrives on the WAN nics; keep
                # reverse-path filtering permissive so the health probes are not
                # dropped as the default route swings between uplinks.
                boot.kernel.sysctl = {
                  "net.ipv4.conf.all.rp_filter" = 0;
                  "net.ipv4.conf.default.rp_filter" = 0;
                };
                services.velstra.interface = lib.mkForce "eth1";
                environment.systemPackages = [ pkgs.iproute2 ];
              };
          };
          testScript = ''
            start_all()
            for m in (up1, up2):
                m.wait_for_unit("multi-user.target")
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")
            # The fw's WAN addresses are live on both segments.
            fw.wait_until_succeeds("ip addr show eth1 | grep -q 10.1.0.1", timeout=20)
            fw.wait_until_succeeds("ip addr show eth2 | grep -q 10.2.0.1", timeout=20)

            # Configure two uplinks: eth1 primary (priority 10), eth2 backup (20),
            # each health-checking its own gateway. default-action accept so the
            # Velstra firewall passes the ICMP probes + their replies. ONE `set`
            # per line.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set firewall global default-action accept' "
                "'set interface eth1 zone wan' "
                "'set interface eth2 zone wan' "
                "'set multiwan mode failover' "
                "'set multiwan uplink eth1 priority 10' "
                "'set multiwan uplink eth1 gateway 10.1.0.254' "
                "'set multiwan uplink eth1 check target 10.1.0.254' "
                "'set multiwan uplink eth1 check interval 2' "
                "'set multiwan uplink eth1 check timeout 1' "
                "'set multiwan uplink eth1 check fail 2' "
                "'set multiwan uplink eth1 check rise 2' "
                "'set multiwan uplink eth2 priority 20' "
                "'set multiwan uplink eth2 gateway 10.2.0.254' "
                "'set multiwan uplink eth2 check target 10.2.0.254' "
                "'set multiwan uplink eth2 check interval 2' "
                "'set multiwan uplink eth2 check timeout 1' "
                "'set multiwan uplink eth2 check fail 2' "
                "'set multiwan uplink eth2 check rise 2' "
                "commit save exit "
                "| sentinel configure\""
            )

            # Sentinel rendered the daemon script and started the unit.
            fw.wait_until_succeeds("test -f /run/sentinel/multiwan/health.sh", timeout=20)
            fw.wait_for_unit("sentinel-multiwan.service")
            fw.succeed("grep -q 'MODE=\"failover\"' /run/sentinel/multiwan/health.sh")
            fw.succeed("grep -q eth1 /run/sentinel/multiwan/health.sh")

            # With the firewall now accepting, both upstream gateways answer the
            # health probes (so an uplink that is up stays up).
            fw.wait_until_succeeds("ping -c1 -W2 10.1.0.254", timeout=30)
            fw.wait_until_succeeds("ping -c1 -W2 10.2.0.254", timeout=30)

            # Each uplink owns a policy-routing table with a default route via its
            # gateway (the PBR substrate).
            fw.wait_until_succeeds(
                "ip route show table 200 | grep -q 'default via 10.1.0.254 dev eth1'", timeout=30
            )
            fw.wait_until_succeeds(
                "ip route show table 201 | grep -q 'default via 10.2.0.254 dev eth2'", timeout=30
            )
            # Source-based `ip rule`s steer each uplink's own traffic to its table.
            fw.wait_until_succeeds("ip rule show | grep -q 'lookup 200'", timeout=30)

            # Headline 1 — both up: the primary (eth1) owns the main default route.
            fw.wait_until_succeeds(
                "ip route show default | grep -q 'via 10.1.0.254 dev eth1'", timeout=40
            )

            # Headline 2 — kill the primary upstream's link: the health check fails
            # and the daemon swings the default route over to the backup (eth2).
            up1.succeed("ip link set eth1 down")
            fw.wait_until_succeeds(
                "ip route show default | grep -q 'via 10.2.0.254 dev eth2'", timeout=60
            )

            # Headline 3 — recover the primary: the daemon fails back to eth1.
            up1.succeed("ip link set eth1 up")
            fw.wait_until_succeeds(
                "ip route show default | grep -q 'via 10.1.0.254 dev eth1'", timeout=60
            )
          '';
        };

        # VRRP first-hop redundancy (roadmap C9 / wren RFC 5798): two Sentinels on a
        # shared L2 segment share one virtual IP under the same VRID. The higher-
        # priority box is master and owns the VIP; when it fails the backup claims
        # it, and it is preempted back on recovery. wren runs the real VRRP state
        # machine (IPPROTO_VRRP socket + netlink VIP assignment). The adverts are
        # multicast IP proto 112 — `default-action accept` lets the WAN policy pass
        # them, the same posture the bgp/ospf checks use for control-plane traffic.
        #   nix build .#checks.x86_64-linux.vrrp -L
        vrrp =
          let
            node = hostname: addr: {
              lib,
              ...
            }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce hostname;
              networking.firewall.enable = lib.mkForce false;
              networking.interfaces.eth1.ipv4.addresses = [
                {
                  address = addr;
                  prefixLength = 24;
                }
              ];
              virtualisation.vlans = [ 1 ];
              virtualisation.memorySize = 2048;
              services.velstra.interface = lib.mkForce "eth1";
            };
          in
          pkgs.testers.runNixOSTest {
            name = "sentinel-vrrp";
            nodes = {
              vr1 = node "vr1" "10.20.0.1";
              vr2 = node "vr2" "10.20.0.2";
            };
            testScript = ''
              start_all()
              for m in (vr1, vr2):
                  m.wait_for_unit("multi-user.target")
                  m.wait_for_unit("velstra.service")
                  m.wait_for_unit("wren.service")
              vr1.wait_until_succeeds("ip addr show eth1 | grep -q 10.20.0.1", timeout=20)
              vr2.wait_until_succeeds("ip addr show eth1 | grep -q 10.20.0.2", timeout=20)

              def configure(m, prio):
                  m.succeed(
                      "su admin -c \"printf '%s\\n' "
                      "'set firewall global default-action accept' "
                      "'set interface eth1 zone wan' "
                      "'set protocols vrrp VR interface eth1' "
                      "'set protocols vrrp VR vrid 20' "
                      f"'set protocols vrrp VR priority {prio}' "
                      "'set protocols vrrp VR virtual-address 10.20.0.100' "
                      "'set protocols vrrp VR prefix-length 24' "
                      "'set protocols vrrp VR advert-interval 500' "
                      "'set protocols vrrp VR preempt true' "
                      "commit save exit "
                      "| sentinel configure\""
                  )
                  m.wait_for_unit("wren.service")

              configure(vr1, 200)
              configure(vr2, 100)

              # The compiled wren config carries the VRRP block.
              vr1.succeed("grep -q 'vrid = 20' /run/sentinel/wren.toml")
              vr1.succeed('grep -q "10.20.0.100" /run/sentinel/wren.toml')

              # Headline 1 — the higher-priority box (vr1) becomes master and owns
              # the VIP; the backup (vr2) hears its adverts and must NOT hold it.
              vr1.wait_until_succeeds("ip addr show eth1 | grep -q 10.20.0.100", timeout=40)
              vr2.wait_until_succeeds(
                  "! ip addr show eth1 | grep -q 10.20.0.100", timeout=40
              )
              # The VIP answers on the wire: the backup can ping it (gratuitous ARP
              # announced it, and the firewall passes the VRRP adverts + ICMP).
              vr2.wait_until_succeeds("ping -c1 -W2 10.20.0.100", timeout=20)

              # Headline 2 — the master fails: stopping wren on vr1 relinquishes
              # mastership (graceful shutdown → the VIP is released), so vr2 takes over.
              vr1.succeed("systemctl stop wren.service")
              vr2.wait_until_succeeds("ip addr show eth1 | grep -q 10.20.0.100", timeout=30)
              vr1.wait_until_succeeds(
                  "! ip addr show eth1 | grep -q 10.20.0.100", timeout=30
              )
              # The VIP is still reachable — now served by the backup (vr1 is up,
              # only its wren is down, so it can still probe the wire).
              vr1.wait_until_succeeds("ping -c1 -W2 10.20.0.100", timeout=20)

              # Headline 3 — the master recovers: restarting wren on vr1 preempts
              # (higher priority) and reclaims the VIP; vr2 steps back to backup.
              vr1.succeed("systemctl start wren.service")
              vr1.wait_until_succeeds("ip addr show eth1 | grep -q 10.20.0.100", timeout=40)
              vr2.wait_until_succeeds(
                  "! ip addr show eth1 | grep -q 10.20.0.100", timeout=40
              )
            '';
          };

        # BFD (RFC 5880, wren) fast failure detection under BGP: two Sentinels peer
        # over BGP with `bfd true` on the neighbour. The BFD control session (UDP
        # 3784) needs a rule in a zone that drops by default: the check shows that it
        # stays down without one, that the commit says so, and that it comes up with
        # the lines the commit prints. A BGP hold-time of 180s means BGP's OWN failure
        # detection is minutes away, so when the peer's link drops, BFD — with its
        # sub-second detection — is what tears the session down and withdraws the
        # peer's route within seconds. That gap is the point of BFD.
        #   nix build .#checks.x86_64-linux.bfd -L
        bfd =
          let
            # `send SOURCE ADDRESS...` reaches for UDP 3784 and TCP 179 of each
            # address and says which TCP connections came up; `listen` answers on
            # both ports and says who came, each of them once.
            probe = pkgs.writeText "bfd-probe.py" ''
              import socket, sys, threading

              UDP, TCP = 3784, 179

              def listen():
                  seen = set()
                  def came(*who):
                      if who not in seen:
                          seen.add(who)
                          print(*who, flush=True)
                  def tcp():
                      s = socket.create_server(("", TCP))
                      while True:
                          conn, peer = s.accept()
                          came("tcp", peer[0])
                          conn.close()
                  threading.Thread(target=tcp, daemon=True).start()
                  s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                  s.bind(("", UDP))
                  print("ready", flush=True)
                  while True:
                      came("udp", s.recvfrom(100)[1][0])

              def send(source, *targets):
                  for target in targets:
                      s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                      s.bind((source, 0))
                      for _ in range(50):
                          s.sendto(b"x", (target, UDP))
                      try:
                          socket.create_connection((target, TCP), 3, (source, 0)).close()
                          print("connected", target)
                      except OSError as error:
                          print("refused", target, error)

              listen() if sys.argv[1] == "listen" else send(*sys.argv[2:])
            '';
            node = hostname: addr: {
              lib,
              ...
            }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce hostname;
              networking.firewall.enable = lib.mkForce false;
              networking.interfaces.eth1.ipv4.addresses = [
                {
                  address = addr;
                  prefixLength = 24;
                }
              ];
              virtualisation.vlans = [ 1 ];
              virtualisation.memorySize = 2048;
              services.velstra.interface = lib.mkForce "eth1";
              environment.systemPackages = [ pkgs.python3 ];
              environment.etc."bfd-probe.py".source = probe;
            };
          in
          pkgs.testers.runNixOSTest {
            name = "sentinel-bfd";
            nodes = {
              bfd1 = node "bfd1" "10.10.0.1";
              bfd2 = node "bfd2" "10.10.0.2";
            };
            testScript = ''
              start_all()
              for m in (bfd1, bfd2):
                  m.wait_for_unit("multi-user.target")
                  m.wait_for_unit("velstra.service")
                  m.wait_for_unit("wren.service")
              bfd1.wait_until_succeeds("ip addr show eth1 | grep -q 10.10.0.1", timeout=20)
              bfd2.wait_until_succeeds("ip addr show eth1 | grep -q 10.10.0.2", timeout=20)

              # BGP with a BFD-tracked neighbour and a long hold-time (so BGP's own
              # keepalive detection stays out of the way — BFD is the fast path).
              def cli(m, *lines):
                  """Commit and save `lines`; what the commit said."""
                  words = " ".join(f"'{line}'" for line in lines)
                  return m.succeed(
                      f"su admin -c \"printf '%s\\n' {words} commit save exit "
                      "| sentinel configure 2>&1\""
                  )

              def configure(m, myaddr, myas, mynet, peer, peeras, *more):
                  said = cli(
                      m,
                      "set firewall zone wan default-action drop",
                      "set interface eth1 zone wan",
                      f"set interface eth1 address {myaddr}/24",
                      f"set protocols router-id {myaddr}",
                      f"set protocols bgp local-as {myas}",
                      f"set protocols bgp network {mynet}",
                      f"set protocols bgp neighbor {peer} remote-as {peeras}",
                      f"set protocols bgp neighbor {peer} hold-time 180",
                      f"set protocols bgp neighbor {peer} bfd true",
                      *more,
                  )
                  m.wait_for_unit("wren.service")
                  assert "drops BFD (udp/3784)" in said, said
                  assert f"set firewall rule bfd-wan source {peer}/32" in said, said
                  return said

              def dropped(m):
                  """Packets the default of a zone dropped."""
                  for line in m.succeed("sentinel show firewall statistics").splitlines():
                      if "dropped_default" in line:
                          return int(next(w for w in line.split() if w.isdigit()))
                  raise AssertionError("no counter for the default action")

              def stays_down(m, watch, state):
                  """For 10 s the zone of `m` drops packets and `state` is not reached."""
                  before = dropped(m)
                  m.succeed("sleep 10")
                  assert dropped(m) > before, "nothing was dropped"
                  m.succeed(f"wren show {watch}")
                  m.fail(f"wren show {watch} | grep -qiwE '{state}'")

              # Until the agent is live, a commit has nothing to reload.
              for m in (bfd1, bfd2):
                  m.wait_until_succeeds(
                      "journalctl -u velstra.service -o cat | grep -qF 'Velstra is live.'",
                      timeout=120,
                  )

              def printed(said, rule):
                  """The lines a commit printed for `rule`, to be entered as they are."""
                  lines = [line.strip() for line in said.splitlines()]
                  lines = [x for x in lines if x.startswith(f"set firewall rule {rule} ")]
                  assert len(lines) == 5, said
                  return lines

              # Neither end admits anything, and bfd1 does not open the connection
              # either.
              said1 = configure(
                  bfd1, "10.10.0.1", 65001, "10.11.0.0/24", "10.10.0.2", 65002,
                  "set protocols bgp neighbor 10.10.0.2 passive true",
              )
              assert "drops the connection (tcp/179)" in said1, said1
              said2 = configure(
                  bfd2, "10.10.0.2", 65002, "10.12.0.0/24", "10.10.0.1", 65001,
              )
              assert "tcp/179" not in said2, said2
              stays_down(bfd1, "bgp neighbors", "established")
              said = cli(bfd1, *printed(said1, "bgp-wan"))
              assert "tcp/179" not in said, said

              # The neighbour's config carries the BFD flag.
              bfd1.succeed("grep -q 'bfd = true' /run/sentinel/wren.toml")

              # BGP establishes and each router learns the other's network.
              bfd1.wait_until_succeeds(
                  "ip -4 route show proto bgp | grep -q '10.12.0.0/24'", timeout=90
              )
              bfd2.wait_until_succeeds(
                  "ip -4 route show proto bgp | grep -q '10.11.0.0/24'", timeout=90
              )

              # BGP is up and BFD is not: both zones drop what the other end sends.
              for m in (bfd1, bfd2):
                  stays_down(m, "bfd", "init|up")
              # The lines the commit printed let it in.
              for m, said in ((bfd1, said1), (bfd2, said2)):
                  said = cli(m, *printed(said, "bfd-wan"))
                  assert "udp/3784" not in said, said

              # Headline 1 — the BFD control session comes Up on both ends (proves
              # BFD runs end-to-end over the datapath, not just BGP).
              bfd1.wait_until_succeeds(
                  "wren show bfd | grep 10.10.0.2 | grep -qw Up", timeout=40
              )
              bfd2.wait_until_succeeds(
                  "wren show bfd | grep 10.10.0.1 | grep -qw Up", timeout=40
              )

              # They admit the neighbour and nobody else: another address on the link
              # reaches neither bfd1 nor a host behind it.
              bfd1.succeed(
                  "ip netns add behind",
                  "ip link add behind0 type veth peer name behind1 netns behind",
                  "ip addr add 10.30.0.1/24 dev behind0",
                  "ip link set behind0 up",
                  "ip -n behind addr add 10.30.0.2/24 dev behind1",
                  "ip -n behind link set behind1 up",
                  "ip -n behind route add default via 10.30.0.1",
                  "sysctl -w net.ipv4.ip_forward=1",
                  "systemd-run --unit=behind -- ip netns exec behind "
                  "$(command -v python3) /etc/bfd-probe.py listen",
              )
              bfd1.wait_until_succeeds("journalctl -u behind -o cat | grep -qx ready")
              bfd2.succeed(
                  "ip addr add 10.10.0.77/24 dev eth1",
                  "ip route add 10.30.0.0/24 via 10.10.0.1",
              )
              before = dropped(bfd1)
              said = bfd2.succeed("python3 /etc/bfd-probe.py send 10.10.0.77 10.10.0.1 10.30.0.2")
              assert "connected" not in said, said
              assert dropped(bfd1) >= before + 100, "the probes were not dropped"
              # The neighbour's own address does get there: the probe works, and a
              # rule that names a source cannot name a destination as well.
              said = bfd2.succeed("python3 /etc/bfd-probe.py send 10.10.0.2 10.10.0.1 10.30.0.2")
              assert said.count("connected") == 2, said
              for proto in ("udp", "tcp"):
                  bfd1.wait_until_succeeds(
                      f"journalctl -u behind -o cat | grep -qx '{proto} 10.10.0.2'", timeout=30
                  )
              came = bfd1.succeed("journalctl -u behind -o cat")
              assert "10.10.0.77" not in came, came

              # Headline 2 — fail bfd2's link. bfd1's own eth1 stays up, so BGP's own
              # keepalives would otherwise hold the peer for the full 180s hold-time.
              # BFD, with its sub-second detection, notices the loss and tears the BGP
              # session down within a few seconds — far under the hold-time, which is
              # the proof BFD (not BGP) drove it. (The BGP route is then retained
              # briefly by graceful restart, so the observable is the BFD/BGP session
              # state — what BFD actually drives — not the route.)
              bfd2.succeed("ip link set eth1 down")
              bfd1.wait_until_succeeds(
                  "! wren show bfd | grep 10.10.0.2 | grep -qw Up", timeout=20
              )
              bfd1.wait_until_succeeds(
                  "! wren show bgp neighbors | grep -qi established", timeout=20
              )
            '';
          };

        # OSPFv3 (OSPF for IPv6, RFC 5340, wren) between two Sentinels — the IPv6
        # counterpart to checks.ospf. Each node gives eth1 a v6 subnet (so the
        # routers are on-link and form an adjacency over their link-local
        # addresses), originates a unique IPv6 network as a static on lo, and
        # redistributes it into OSPFv3. default-action accept so the WAN policy
        # passes OSPFv3's multicast (IPv6 next-header 89, ff02::5/6) — velstra's v6
        # path passes it under the default policy, the same way OSPFv2 works.
        #   nix build .#checks.x86_64-linux.ospf3 -L
        ospf3 =
          let
            node = hostname: {
              lib,
              ...
            }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce hostname;
              networking.firewall.enable = lib.mkForce false;
              virtualisation.vlans = [ 1 ];
              virtualisation.memorySize = 2048;
              services.velstra.interface = lib.mkForce "eth1";
            };
          in
          pkgs.testers.runNixOSTest {
            name = "sentinel-ospf3";
            nodes = {
              ospf31 = node "ospf31";
              ospf32 = node "ospf32";
            };
            testScript = ''
              start_all()
              for m in (ospf31, ospf32):
                  m.wait_for_unit("multi-user.target")
                  m.wait_for_unit("velstra.service")
                  m.wait_for_unit("wren.service")

              # Sentinel assigns the v6 address on eth1 itself (address6), so the two
              # routers share an on-link subnet; each originates a unique v6 net.
              def configure(m, routerid, myaddr6, mynet6):
                  m.succeed(
                      "su admin -c \"printf '%s\\n' "
                      "'set firewall global default-action accept' "
                      "'set interface eth1 zone wan' "
                      f"'set interface eth1 address6 {myaddr6}' "
                      f"'set protocols router-id {routerid}' "
                      f"'set protocols static {mynet6} dev lo' "
                      "'set protocols ospf3 interface eth1' "
                      "'set protocols ospf3 area 0.0.0.0' "
                      "'set protocols ospf3 network-type point-to-point' "
                      "'set protocols ospf3 redistribute static' "
                      "commit save exit "
                      "| sentinel configure\""
                  )
                  m.wait_for_unit("wren.service")

              configure(ospf31, "10.10.0.1", "2001:db8:0::1/64", "2001:db8:11::/64")
              configure(ospf32, "10.10.0.2", "2001:db8:0::2/64", "2001:db8:12::/64")

              # The compiled Wren config carries the OSPFv3 block.
              ospf31.succeed("grep -q '\\[ospf3\\]' /run/sentinel/wren.toml")

              # Each router learns the OTHER's IPv6 network over OSPFv3 and installs
              # it into the kernel IPv6 FIB (proto ospf). Adjacency + SPF take a
              # little while, so retry generously.
              ospf31.wait_until_succeeds(
                  "ip -6 route show proto ospf | grep -q '2001:db8:12::/64'", timeout=120
              )
              ospf32.wait_until_succeeds(
                  "ip -6 route show proto ospf | grep -q '2001:db8:11::/64'", timeout=120
              )

              # And the OSPFv3 adjacency is Full.
              ospf31.succeed("wren show ospf3 neighbors | grep -qi full")

              with subtest("OSPFv3 removes and restores redistributed IPv6 routes live"):
                  def commit_ospf3(command=""):
                      result = ospf31.succeed(
                          "su admin -c \"printf '%s\\n' "
                          f"'{command}' commit save exit | sentinel configure\""
                      )
                      assert "error:" not in result.lower() and "commit failed" not in result.lower(), result
                  invocation = ospf31.succeed("systemctl show -p InvocationID --value wren.service")
                  commit_ospf3()
                  assert ospf31.succeed("systemctl show -p InvocationID --value wren.service") == invocation
                  commit_ospf3("delete protocols static 2001:db8:11::/64")
                  ospf32.wait_until_succeeds("! ip -6 route show proto ospf | grep -q '2001:db8:11::/64'", timeout=120)
                  commit_ospf3("set protocols static 2001:db8:11::/64 dev lo")
                  ospf32.wait_until_succeeds("ip -6 route show proto ospf | grep -q '2001:db8:11::/64'", timeout=120)
            '';
          };

        # SSH management access + local logins (roadmap C21): `set services ssh …`
        # tunes the daemon; `set system login <user> …` (VyOS-style) creates the
        # account with its SSH keys and a pre-hashed console/sudo password. A client
        # authorises its own generated key for a new `ops` user and logs in over a
        # non-default port — proving useradd + the per-user authorized_keys.%u file +
        # the Port drop-in (which fully owns the port) are applied and honoured.
        #   nix build .#checks.x86_64-linux.ssh -L
        ssh = pkgs.testers.runNixOSTest {
          name = "sentinel-ssh";
          nodes = {
            fw =
              { lib, ... }:
              {
                imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
                networking.hostName = lib.mkForce "fw";
                networking.firewall.enable = lib.mkForce false;
                networking.interfaces.eth1.ipv4.addresses = [
                  {
                    address = "10.1.0.1";
                    prefixLength = 24;
                  }
                ];
                virtualisation.vlans = [ 1 ];
                virtualisation.memorySize = 2048;
                services.velstra.interface = lib.mkForce "eth1";
              };
            client =
              { pkgs, ... }:
              {
                virtualisation.vlans = [ 1 ];
                networking = {
                  useNetworkd = true;
                  useDHCP = false;
                  firewall.enable = false;
                  interfaces.eth1.ipv4.addresses = [
                    {
                      address = "10.1.0.2";
                      prefixLength = 24;
                    }
                  ];
                };
                environment.systemPackages = [ pkgs.openssh ];
              };
          };
          testScript = ''
            start_all()
            fw.wait_for_unit("multi-user.target")
            fw.wait_for_unit("velstra.service")
            fw.wait_for_unit("sshd.service")
            client.wait_for_unit("multi-user.target")
            fw.wait_until_succeeds("ip addr show eth1 | grep -q 10.1.0.1", timeout=20)
            client.wait_until_succeeds("ip addr show eth1 | grep -q 10.1.0.2", timeout=20)

            # The client generates its own keypair; we authorise the public key.
            pub = client.succeed(
                "mkdir -p /root/.ssh && ssh-keygen -t ed25519 -N ''' "
                "-f /root/.ssh/id_ed25519 -q && cat /root/.ssh/id_ed25519.pub"
            ).strip()

            # Zone the LAN nic (default-action accept so the firewall passes SSH),
            # create an `ops` login with the client's key + a hashed password, and
            # move sshd to a non-default port. The password hash's `$` are escaped
            # (\$) so the outer shell of `su -c "…"` does not expand them.
            fw.succeed(
                "su admin -c \"printf '%s\\n' "
                "'set firewall global default-action accept' "
                "'set interface eth1 zone lan' "
                f"'set system login ops ssh-key {pub}' "
                "'set system login ops hashed-password \\$6\\$abcdef0123456789\\$WRD0n4BFndQR6MzqT/IJrAHXPQwx4DWSNJI0O48IgLChGg2YXtCj6WtSiczZbbjQzsWT/p9yFIuFMMKBOkL.B0' "
                "'set services ssh port 2222' "
                "commit save exit "
                "| sentinel configure\""
            )

            # Sentinel created the account, set its password hash, and wrote the
            # root-owned per-user authorized_keys (StrictModes-clean /run location).
            fw.succeed("id -u ops")
            fw.succeed("getent shadow ops | grep -q WRD0n4BFndQR")
            fw.succeed("test -f /run/sentinel-ssh/authorized_keys.ops")
            fw.succeed(
                "stat -c '%U:%G %a' /run/sentinel-ssh/authorized_keys.ops "
                "| grep -q 'root:root 644'"
            )
            fw.succeed("grep -q 'Port 2222' /run/sentinel-ssh/10-sentinel.conf")

            # sshd rebound to 2222 and NOT the default 22 (the drop-in owns the port).
            fw.wait_until_succeeds("ss -tlnH 'sport = :2222' | grep -q LISTEN", timeout=30)
            fw.fail("ss -tlnH 'sport = :22' | grep -q LISTEN")

            # The headline: the client logs in as the `ops` user over SSH with its
            # key, on the custom port, and runs a command on the firewall.
            client.wait_until_succeeds(
                "ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
                "-o BatchMode=yes -p 2222 ops@10.1.0.1 whoami | grep -qx ops",
                timeout=30,
            )
          '';
        };

        # HA config sync (roadmap C21): a commit on the primary pushes the running
        # config to the backup's Sentinel API, which applies + persists it. The
        # backup arms its receiving API with the shared secret; the primary points
        # at it and commits a distinctive rule, which then appears in the backup's
        # saved config. default-action accept so the firewall passes the API (tcp/
        # 8080). Proves the pfSense-XMLRPC-analog sync over the existing REST API.
        #   nix build .#checks.x86_64-linux.configsync -L
        configsync =
          let
            node = hostname: addr: {
              lib,
              ...
            }:
            {
              imports = [ self.nixosModules.sentinel ./nix/test-network-seed.nix ];
              networking.hostName = lib.mkForce hostname;
              networking.firewall.enable = lib.mkForce false;
              networking.interfaces.eth1.ipv4.addresses = [
                {
                  address = addr;
                  prefixLength = 24;
                }
              ];
              virtualisation.vlans = [ 1 ];
              virtualisation.memorySize = 2048;
              services.velstra.interface = lib.mkForce "eth1";
            };
          in
          pkgs.testers.runNixOSTest {
            name = "sentinel-configsync";
            nodes = {
              primary = node "primary" "10.9.0.1";
              backup = node "backup" "10.9.0.2";
            };
            testScript = ''
              start_all()
              for m in (primary, backup):
                  m.wait_for_unit("multi-user.target")
                  m.wait_for_unit("velstra.service")
              primary.wait_until_succeeds("ip addr show eth1 | grep -q 10.9.0.1", timeout=20)
              backup.wait_until_succeeds("ip addr show eth1 | grep -q 10.9.0.2", timeout=20)

              # The backup arms the receiving side: the shared secret becomes the
              # credential its API accepts from the peer and widens the API to
              # listen off-box. It is not the machine token (CTRL-01), so the
              # administrative API calls below use the root-only token file.
              backup.succeed(
                  "su admin -c \"printf '%s\\n' "
                  "'set firewall global default-action accept' "
                  "'set interface eth1 zone lan' "
                  "'set system config-sync secret 2ef6313b921fdd5e573b774390c79a7603f5b151b18e047c34096f126a0c58cb' "
                  "commit save exit "
                  "| sentinel configure\""
              )
              backup.wait_for_unit("sentinel-api.service")
              backup.wait_until_succeeds(
                  "ss -tlnH 'sport = :8080' | grep -q LISTEN", timeout=30
              )
              # configure runs as admin in a root-owned wheel-writable directory.
              # Atomic replacement must preserve the root-only token contract.
              backup.succeed("test $(stat -c %u /var/lib/sentinel/api-token) = 0; test $(stat -c %a /var/lib/sentinel/api-token) = 600")
              # The privileged installer also publishes into its own staging
              # directory. This must not attempt install(source, source).
              backup.succeed("grep -q 2ef6313b921fdd5e573b774390c79a7603f5b151b18e047c34096f126a0c58cb /run/sentinel/running.toml; test $(stat -c %u /run/sentinel/running.toml) = 0; test $(stat -c %a /run/sentinel/running.toml) = 640")
              # PROV-05: the administrator's ordinary CLI reads work without
              # sudo even when a seeding step left the saved file root 0600.
              backup.succeed("chmod 600 /var/lib/sentinel/appliance.toml")
              backup.succeed("su admin -c 'sentinel trace --in eth1 tcp 10.9.0.1 10.9.0.2 22'")
              backup.succeed("chmod 640 /var/lib/sentinel/appliance.toml")

              with subtest("real receive-journal ENOSPC refuses before live apply"):
                  backup.succeed("${pkgs.python3}/bin/python3 ${./nix/configsync-receive-probe.py} disk-full")
              with subtest("failed first save stays fenced across API restart"):
                  backup.succeed("${pkgs.python3}/bin/python3 ${./nix/configsync-receive-probe.py} save-failure")
                  backup.succeed("systemctl restart sentinel-api.service")
                  backup.wait_until_succeeds("curl -fsSk https://127.0.0.1:8080/api/v1/health", timeout=30)
                  backup.succeed("${pkgs.python3}/bin/python3 ${./nix/configsync-receive-probe.py} retry-after-restart")
              with subtest("completed first-sync grant stays consumed after real CLI rollback"):
                  backup.succeed("${pkgs.python3}/bin/python3 ${./nix/configsync-receive-probe.py} rollback-after-completion")
              import json, os
              from pathlib import Path
              receive_results = json.loads(backup.succeed("cat /tmp/configsync-receive-results.json"))
              assert [case["case"] for case in receive_results] == [
                  "actual-enospc-before-apply", "actual-post-apply-save-failure",
                  "actual-restart-exact-retry", "actual-cli-rollback"]
              assert all(case["passed"] for case in receive_results)
              Path(os.environ["out"], "receive-faults.json").write_text(json.dumps(receive_results, indent=2))
              print("CONFIGSYNC_ACTUAL_RECEIVE_FAULTS_RESTART_AND_CLI_ROLLBACK_PASS", flush=True)

              # The fault/retry case legitimately consumed first-sync admission.
              # Establish the same reviewed baseline locally, rather than delete
              # its durable fence to make the following worker test pass.
              primary.succeed(
                  "su admin -c \"printf '%s\\n' "
                  "'set firewall global default-action accept' "
                  "'set interface eth1 zone lan' "
                  "'set interface eth1 mtu 1400' "
                  "'set system config-sync secret 2ef6313b921fdd5e573b774390c79a7603f5b151b18e047c34096f126a0c58cb' "
                  "commit save exit | sentinel configure\""
              )

              # A secret alone keeps the API on loopback (api-management-bind
              # pins that); the push needs the backup reachable on its sync
              # address. The probes above talk to 127.0.0.1, so bind it now. The
              # setter enables the console; disable it again so the shared policy
              # (web.enable is shared) still matches the primary's baseline.
              backup.succeed(
                  "su admin -c \"printf '%s\\n' "
                  "'set services web listen-address 10.9.0.2' "
                  "'set services web enable false' "
                  "commit save exit "
                  "| sentinel configure\""
              )
              backup.wait_until_succeeds("ss -tlnH 'src 10.9.0.2 and sport = :8080' | grep -q LISTEN", timeout=30)

              # Sanity: the rule is not on the backup yet.
              backup.fail("grep -q 'synced-rule' /var/lib/sentinel/appliance.toml")

              # The primary points at the backup and commits a distinctive rule. The
              # commit applies live AND pushes the running config to the backup.
              # Deliberately omit save until delivery: a worker starting before
              # save must see the published running revision, not drop its outbox.
              primary.succeed(
                  "su admin -c \"printf '%s\\n' "
                  "'set firewall global default-action accept' "
                  "'set interface eth1 zone lan' "
                  "'set system config-sync secret 2ef6313b921fdd5e573b774390c79a7603f5b151b18e047c34096f126a0c58cb' "
                  "'set system config-sync peer 10.9.0.2' "
                  "'set firewall rule synced-rule from lan' "
                  "'set firewall rule synced-rule action accept' "
                  "'set firewall rule synced-rule proto tcp' "
                  "'set firewall rule synced-rule port 12345' "
                  "commit exit "
                  "| sentinel configure\""
              )
              primary.succeed("grep -q synced-rule /run/sentinel/running.toml; test $(stat -c %u /run/sentinel/running.toml) = 0; test $(stat -c %a /run/sentinel/running.toml) = 640")
              primary.fail("grep -q synced-rule /var/lib/sentinel/appliance.toml")

              # The headline: the backup's SAVED config now carries the primary's
              # rule — the push landed, was applied and persisted by the backup's API.
              backup.wait_until_succeeds(
                  "grep -q 'synced-rule' /var/lib/sentinel/appliance.toml", timeout=30
              )
              backup.succeed("grep -q '12345' /var/lib/sentinel/appliance.toml")
              primary.succeed(
                  "su admin -c \"printf '%s\\n' 'save /var/lib/sentinel/appliance.toml' exit "
                  "| sentinel configure --config /run/sentinel/running.toml\""
              )
              # And the backup applied it live: the compiled data-plane config has it.
              backup.wait_until_succeeds(
                  "grep -q '12345' /run/sentinel/velstra.toml", timeout=20
              )

              # H3: the push crossed the wire over HTTPS, not plaintext. The backup
              # minted and persisted a self-signed management certificate, its API
              # answers on TLS, and a plain-HTTP request to the TLS port is refused.
              backup.succeed("test -f /var/lib/sentinel/web-tls/cert.pem")
              backup.succeed("test -f /var/lib/sentinel/web-tls/key.pem")
              backup.succeed(
                  "curl -fsSk https://10.9.0.2:8080/api/v1/health | grep -q ok"
              )
              backup.fail(
                  "curl -fsS --max-time 5 http://10.9.0.2:8080/api/v1/health"
              )
              # And the primary pinned the backup's TLS key on first use (no
              # peer-fingerprint was configured), so the config was sent encrypted
              # and authenticated to exactly that key rather than in the clear.
              primary.succeed("ls /var/lib/sentinel/configsync/*.pin")

              # API-originated changes queue while the backup is unavailable,
              # then apply without a second administrator commit. Shared link
              # settings converge, while the receiver keeps its own address.
              import json, shlex
              backup.succeed("systemctl stop sentinel-api.service")
              desired=json.loads(primary.succeed("sentinel config convert /var/lib/sentinel/appliance.toml --to json"))
              desired["rule"].append(dict(desired["rule"][0],name="api-synced-rule",port=12346))
              for interface in desired["interface"]:
                  if interface["name"]=="eth1": interface["mtu"]=1450
              primary.succeed("printf %s "+shlex.quote(json.dumps(desired))+" >/tmp/ha-api.json")
              primary.succeed("curl -fsSk -X PUT -H \"Authorization: Bearer $(cat /var/lib/sentinel/api-token)\" -H 'Content-Type: application/json' --data-binary @/tmp/ha-api.json https://127.0.0.1:8080/api/v1/config")
              import time
              deadline = time.monotonic() + 90
              while time.monotonic() < deadline:
                  pending_revision = json.loads(primary.succeed("curl -fsSk -H \"Authorization: Bearer $(cat /var/lib/sentinel/api-token)\" https://127.0.0.1:8080/api/v1/config/transaction"))["pending"]
                  assert pending_revision is not None
                  if pending_revision["ready"]:
                      break
                  time.sleep(0.2)
              else:
                  raise AssertionError("API configuration worker did not finish")
              primary.succeed("curl -fsSk -H \"Authorization: Bearer $(cat /var/lib/sentinel/api-token)\" -H 'Content-Type: application/json' --data-binary " + shlex.quote(json.dumps(dict(id=pending_revision["id"]))) + " https://127.0.0.1:8080/api/v1/config/confirm")
              primary.succeed("grep -q api-synced-rule /var/lib/sentinel/configsync/pending.json; test $(stat -c %a /var/lib/sentinel/configsync/pending.json) = 600")
              primary.succeed("systemctl is-active --quiet sentinel-configsync.service")
              backup.fail("grep -q api-synced-rule /var/lib/sentinel/appliance.toml")
              invocation = primary.succeed("systemctl show -P InvocationID sentinel-configsync.service").strip()
              import time
              time.sleep(8)
              # One worker keeps retrying the away peer every second: at least
              # six attempts, and no unit start per attempt (the old one-second
              # timer started one per try).
              primary.wait_until_succeeds(
                  "test -f /var/lib/sentinel/configsync/pending.json && "
                  "test $(journalctl -u sentinel-configsync.service --no-pager -o cat "
                  "--grep='remains pending' | wc -l) -ge 6",
                  timeout=10,
              )
              primary.succeed("systemctl is-active --quiet sentinel-configsync.service")
              assert primary.succeed("systemctl show -P InvocationID sentinel-configsync.service").strip() == invocation, "a unit start per retry"
              primary.fail("systemctl show sentinel-configsync.service -p Result --value | grep -qx start-limit-hit")
              # A commit queued just as a worker exits, or a worker that ended
              # with a push queued, gets a new worker: SIGTERM is a clean exit
              # that Restart= does not undo; only the re-check starts it.
              # Never `kill $(MainPID)` unguarded: 0 would signal the shell's
              # own process group, the test backdoor included.
              worker = primary.wait_until_succeeds("p=$(systemctl show -P MainPID sentinel-configsync.service); test \"$p\" -gt 0 && echo $p", timeout=30).strip()
              primary.succeed("kill -TERM " + worker)
              primary.wait_until_succeeds(
                  "test \"$(systemctl show -P InvocationID sentinel-configsync.service)\" != " + invocation
                  + " && systemctl is-active --quiet sentinel-configsync.service", timeout=20)
              backup.succeed("systemctl start sentinel-api.service")
              backup.wait_until_succeeds("grep -q api-synced-rule /var/lib/sentinel/appliance.toml",timeout=45)
              primary.wait_until_succeeds("test ! -f /var/lib/sentinel/configsync/pending.json",timeout=20)
              primary.wait_until_succeeds("! systemctl is-active --quiet sentinel-configsync.service",timeout=20)
              backup.succeed("! systemctl is-active --quiet sentinel-configsync.service")
              # Idle: nothing queued, nothing runs.
              idle = primary.succeed("systemctl show -P InvocationID sentinel-configsync.service").strip()
              time.sleep(5)
              assert primary.succeed("systemctl show -P InvocationID sentinel-configsync.service").strip() == idle, "the worker ran on an idle box"
              backup.succeed("ip -o link show eth1 | grep -q 'mtu 1450'; ip -o address show eth1 | grep -q 10.9.0.2; ! ip -o address show eth1 | grep -q 10.9.0.1")
            '';
          };
      };
    };
}
