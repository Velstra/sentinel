# Runtime security fixes that the pinned nixpkgs does not carry yet (IMG-04,
# ENT-05), applied to the SHIPPED closure only: nixosConfigurations.sentinel-
# image imports this module, as do the checks that verify it.
#
# Overriding these packages in nixpkgs would rebuild everything built with
# them: zlib, libcap and libxcrypt sit under stdenv, and the enterprise overlay
# that did that planned 2538 derivations from source (IMG-13). Instead each
# fixed package is built once, against the ordinary package set, and
# `system.replaceDependencies` rewrites the references to the old store path
# throughout the system closure. The names keep their length (same pname, a
# same-length version), which that rewrite requires.
#
# Remove an entry when the nixpkgs pin carries the fix: every entry asserts
# the exact version it was written for, so a bump fails evaluation here
# instead of silently keeping or dropping a backport.
#
# Not covered: the initrd inside the UKI is assembled before this rewrite and
# keeps the original libraries. It runs before any network or account exists.
{ config, lib, pkgs, ... }:
let
  cfg = config.velstra.securityBackports;

  # Net-SNMP SMUX: unauthenticated peers could hold the agent (CVE-2026-89147).
  # Besides the CVE, three upstream fixes that are only in 5.10: a use after
  # free in the AgentX master (11c2c2092) and out-of-bounds reads in the
  # display hints (30532763d) and the VACM object ids (e96e212a1).
  net-snmp = assert pkgs.net-snmp.version == "5.9.5.2";
    pkgs.net-snmp.overrideAttrs (old: {
      patches = (old.patches or [ ]) ++ [
        ./security-patches/net-snmp-CVE-2026-89147.patch
        ./security-patches/net-snmp-agentx-use-after-free.patch
        ./security-patches/net-snmp-display-hint-bounds.patch
        ./security-patches/net-snmp-vacm-oid-bounds.patch
      ];
    });

  # Go dependencies of the ACME client and the encrypted-DNS forwarder. lego
  # 4.35.2 (kept for the 1.0 line, nix/pkgs/lego-4.nix) pins
  # golang.org/x/crypto 0.50.0, x/net 0.53.0, x/text 0.36.0, grpc 1.80.0 and
  # go-jose 4.1.4; its patch moves them to x/crypto 0.60.0, x/net 0.64.0,
  # x/text 0.44.0, grpc 1.85.0 and go-jose 4.1.9. dnsproxy 0.86.0 pins
  # x/crypto 0.54.0, x/net 0.57.0, x/text 0.40.0, grpc 1.82.0 and golibs
  # 0.35.13; its patch moves the first four to the same versions and golibs to
  # 0.35.22 (GHSA-8xv2-p3c9-j63f; 0.35.21 does not have the fix yet). Each
  # patch is the go.mod/go.sum change of `go get` to the newest releases plus
  # `go mod tidy`; no source file changes. The versions stay, so the store
  # names keep their length.
  #
  # Go 1.27.5. A Go program carries its own copy of the standard library, and
  # 1.27.4's has four High advisories (GO-2026-7037, GO-2026-7038,
  # GO-2026-7051, GO-2026-7052; fixed in 1.27.5) in the three Go programs the
  # image ships: lego, dnsproxy and libcap's captree. A dependency rewrite
  # cannot reach a statically linked library, so only those three are built
  # with this toolchain (the assertions below hold them to it); replacing Go
  # in the package set would rebuild every Go package. Drop it when the pin
  # ships 1.27.5; the version assertion fails evaluation then.
  go = assert pkgs.go_1_27.version == "1.27.4";
    pkgs.go_1_27.overrideAttrs {
      version = "1.27.5";
      src = pkgs.fetchurl {
        url = "https://go.dev/dl/go1.27.5.src.tar.gz";
        hash = "sha256-cri6xmlmaxpycG8HA7q/iTbzFhg6/UzcR5rbKlmzR3k=";
      };
    };
  buildGoModule = pkgs.buildGo127Module.override { inherit go; };
  goDeps = name: patch: hash: assert lib.elem pkgs.${name}.version [ "4.35.2" "0.86.0" ];
    (pkgs.${name}.override { inherit buildGoModule; }).overrideAttrs (old: {
      patches = (old.patches or [ ]) ++ [ patch ];
      vendorHash = hash;
    });
  lego = goDeps "lego" ./security-patches/lego-deps.patch "sha256-toVj414IjS99/MbBLqHn4jxIfFjNfSL5ph0RayHbCL8=";
  dnsproxy = goDeps "dnsproxy" ./security-patches/dnsproxy-deps.patch "sha256-5XrFyFg8bTPwFqMpE4wKR3d28azS4EPPl157/TlSflc=";

  # libcap builds captree with its `go` input; the C library and tools are the
  # pin's. Same version, so every output is replaced like for like.
  libcap = assert pkgs.libcap.version == "2.78";
    pkgs.libcap.override { inherit go; };

  # Linux-PAM without Berkeley DB: db 4.8 (15 High advisories, fixed only in
  # releases nixpkgs does not ship) is linked solely for pam_userdb, which no
  # PAM stack on the appliance uses. The module is simply not built.
  linux-pam = assert pkgs.linux-pam.version == "1.7.3";
    pkgs.linux-pam.overrideAttrs (old: {
      buildInputs = lib.filter (input: (input.pname or "") != "db") old.buildInputs;
    });

  # Berkeley DB 5.3.28 (the same 15 High advisories) is linked by exactly two
  # packages in the closure; OpenLDAP and GnuPG reach it only through
  # cyrus-sasl. iproute2 uses it for arpd alone (not run on the appliance) and
  # cyrus-sasl for the sasldb password store (no SASL database is configured:
  # LDAP binds are simple binds). Both are built without it, so arpd and the
  # sasldb plugin are not built and db leaves the closure.
  withoutDb = drv: lib.filter (input: (input.pname or "") != "db") drv.buildInputs;
  iproute2 = assert pkgs.iproute2.version == "7.3.0";
    pkgs.iproute2.overrideAttrs (old: { buildInputs = withoutDb old; });
  # SRP (CVE-2026-129483, server authentication bypass in the SRP plugin) is
  # off by upstream default; disabling it explicitly makes its absence a build
  # property, and the install check refuses a build that has the plugin.
  cyrus_sasl = assert pkgs.cyrus_sasl.version == "2.1.28";
    pkgs.cyrus_sasl.overrideAttrs (old: {
      buildInputs = withoutDb old;
      configureFlags = old.configureFlags ++ [ "--with-dblib=none" "--disable-srp" ];
      # stdenv sets nullglob: a pattern that matches nothing expands to
      # nothing, so test each match rather than `ls` the pattern. The PLAIN
      # plugin must be there, or this is looking in the wrong directory.
      postInstall = (old.postInstall or "") + ''
        test -e "$out/lib/sasl2/libplain.so"
        for plugin in "$out"/lib/sasl2/libsrp*; do
          echo "cyrus-sasl: the SRP plugin was built despite --disable-srp: $plugin" >&2
          exit 1
        done
      '';
    });

  # sudo: the mailer ran with the invoking user's group (CVE-2026-35535);
  # upstream 3e474c2, which also makes a failed uid/gid/groups change fatal.
  # Double free when a command under intercept or log_subcmds skips the
  # hello of the intercept library (CVE-2026-155025, upstream 508b567). A
  # failed SSSD query for the global Defaults was ignored, so they did not
  # apply (CVE-2026-155918, upstream 202323b and f18a2a7); the build has no
  # SSSD support, so of that fix only the part in sudoers.c is compiled. No
  # sudo release has either fix yet.
  sudo = assert pkgs.sudo.version == "1.9.17p2";
    pkgs.sudo.overrideAttrs (old: {
      patches = (old.patches or [ ]) ++ [
        ./security-patches/sudo-CVE-2026-35535.patch
        ./security-patches/sudo-CVE-2026-155025.patch
        ./security-patches/sudo-CVE-2026-155918.patch
      ];
    });

  # glibc: the pin is release/2.44/master at 2.44-79. The branch head 2.44-95
  # adds the ISO-2022-CN-EXT over-read (CVE-2026-121758, 625054f30f), glob
  # double free (CVE-2026-126765, 809fd7179d), IBM1390/IBM1399 encoder
  # over-read (CVE-2026-124024, 18d998ebe1) and UHC/CP949 decode error
  # (CVE-2026-121757, a19add984c) fixes, plus the branch's non-security
  # backports. The patch is
  # `git show --minimal --reverse glibc-2.44-79-g063fdd4c7e..glibc-2.44-95-ga19add984c
  # -- . ':!ADVISORIES'`, nixpkgs' own recipe for its 2.44-master.patch.
  # (`version` is passthru "2.44"; the store name carries the patch level.)
  # Replacing glibc needs the store-hash rewrite: see
  # nix/replace-direct-dependencies.nix.
  #
  # The branch head 2.44-109 adds three more fixes the scanners match: the
  # OUTPUT_CHARSET variable reaching setuid programs (CVE-2026-136270,
  # dbfe61f146 with its test d873791af3), catopen following a LANG with a
  # path in it (CVE-2026-146837, cea36da5af) and MB_CUR_MAX of the CP1255
  # and CP1258 charsets (CVE-2026-146838, 72f64a83d5). Their store name would
  # be one character longer, which the rewrite cannot take, so each fix is
  # applied on top of 2.44-95 as `git format-patch` wrote the branch commit,
  # without its NEWS hunk.
  glibcPatches = [ ./security-patches/glibc-2.44-95.patch ] ++ map (name: ./security-patches + "/${name}") [
    "glibc-2.44-95-CVE-2026-136270.patch"
    "glibc-2.44-95-CVE-2026-146838.patch"
    "glibc-2.44-95-CVE-2026-146837.patch"
  ];
  glibc = assert pkgs.glibc.name == "glibc-2.44-79";
    pkgs.glibc.overrideAttrs (old: {
      version = "2.44-95";
      patches = old.patches ++ glibcPatches;
    });
  # Two packages carry glibc's name and version without being glibc's own
  # outputs, so the glibc replacement alone left "2.42-103" in the image (12
  # High/Critical scanner matches each): `getent` (unixtools' wrapper around
  # glibc's getent, named getent-<libc name>) and the locale archive
  # (glibc-locales, built by glibc's recipe from its source). Both are
  # rebuilt from the backported glibc: the wrapper by nixpkgs' own unixtools
  # recipe with glibc as libc, the archive with the same 2.44-95 patch (the
  # branch delta does not touch localedata, so the archive's content is the
  # same; its identity is not; the CP1255/CP1258 charmap fix changes no
  # locale the image builds).
  unixtools = pkgs.callPackages "${pkgs.path}/pkgs/top-level/unixtools.nix" {
    pkgs = pkgs // { libc = glibc; };
  };
  getent = assert pkgs.getent.name == "getent-glibc-2.44-79"; unixtools.getent;
  glibcLocales = assert lib.hasSuffix "-2.44-79" config.i18n.glibcLocales.name;
    config.i18n.glibcLocales.overrideAttrs (old: {
      version = "2.44-95";
      patches = old.patches ++ glibcPatches;
    });

  # nsncd (the NSS lookup daemon the image runs instead of glibc's nscd) links
  # the `time` crate 0.3.36 through slog-term: CVE-2026-25727 (stack
  # exhaustion in RFC 2822 parsing), fixed in 0.3.47. Upstream v1.6.0 and
  # nixos-26.11 still lock 0.3.36. The patch is the Cargo.lock change of
  # `cargo update -p time --precise 0.3.47` (which also moves time-core,
  # time-macros, deranged, num-conv and serde); no source file changes, and
  # the version stays, so the store name keeps its length. overrideAttrs does
  # not recompute the vendored crates from a new cargoHash, so cargoDeps is
  # rebuilt here from the same patch.
  nsncd = assert pkgs.nsncd.version == "1.5.3";
    let patch = ./security-patches/nsncd-time-CVE-2026-25727.patch; in
    pkgs.nsncd.overrideAttrs (old: {
      patches = (old.patches or [ ]) ++ [ patch ];
      cargoDeps = pkgs.rustPlatform.fetchCargoVendor {
        inherit (old) src pname version;
        patches = [ patch ];
        hash = "sha256-si6MSF5ZRRyT0A0R4kB7YWqAfO8aE7H2ymF2Ziz8qqc=";
      };
    });

  # OpenSSL: the pin has 3.5.9. 3.5.10 fixes thirteen CVEs (all rated Low by
  # OpenSSL, nine High in NVD's scoring), but its store name is one character
  # longer, which the rewrite cannot take. The last six patches are the CVE
  # fixes on the branch for 3.5.11, which is not released. Each patch is the
  # openssl-3.5 branch commit(s) of one fix, as `git format-patch` wrote them,
  # with their tests; the changes to CHANGES.md are left out. They are listed
  # in branch order and the result is the same tree as `git am` of all of them
  # onto 3.5.9. CVE-2026-107495 needs CVE-2026-72896 before it.
  openssl = assert pkgs.openssl.version == "3.5.9";
    pkgs.openssl.overrideAttrs (old: {
      patches = (old.patches or [ ]) ++ map (name: ./security-patches + "/${name}") [
        "openssl-3.5.9-CVE-2026-88823.patch"
        "openssl-3.5.9-CVE-2026-88822.patch"
        "openssl-3.5.9-CVE-2026-107496.patch"
        "openssl-3.5.9-CVE-2026-95692.patch"
        "openssl-3.5.9-CVE-2026-95691.patch"
        "openssl-3.5.9-CVE-2026-107493.patch"
        "openssl-3.5.9-CVE-2026-35190.patch"
        "openssl-3.5.9-CVE-2026-124709.patch"
        "openssl-3.5.9-CVE-2026-121482.patch"
        "openssl-3.5.9-CVE-2026-107494.patch"
        "openssl-3.5.9-CVE-2026-84785.patch"
        "openssl-3.5.9-CVE-2026-84786.patch"
        "openssl-3.5.9-CVE-2026-120666.patch"
        "openssl-3.5.9-CVE-2026-120664.patch"
        "openssl-3.5.9-CVE-2026-95690.patch"
        "openssl-3.5.9-CVE-2026-133887.patch"
        "openssl-3.5.9-CVE-2026-72896.patch"
        "openssl-3.5.9-CVE-2026-107495.patch"
        "openssl-3.5.9-CVE-2026-136763.patch"
      ];
    });
  # Unbound (the DNS64 resolver; libunbound for GnuTLS' DANE): the pin has
  # 1.26.2. 1.26.3 is upstream's security release of 2026-12-09 (eleven CVEs);
  # the four High and Critical ones were single patches in 1.0.9. Same length,
  # so the store name keeps its length.
  unbound = assert pkgs.unbound.version == "1.26.2";
    pkgs.unbound.overrideAttrs {
      version = "1.26.3";
      src = pkgs.fetchFromGitHub {
        owner = "NLnetLabs";
        repo = "unbound";
        tag = "release-1.26.3";
        hash = "sha256-BX+5+lZGgFFhGVGW8hAvSjrpT2jc8yOwhlSSTfqjgB4=";
      };
    };

  # curl: the pin has 8.23.0. 8.24.0 fixes the fifteen High CVEs the image
  # gate found in it, and is what nixpkgs' staging-26.11 already carries: its
  # recipe with only the version and the source changed. Same length, so the
  # store name keeps its length. curl.se's sha256 is fc218681...ebe4b174, and
  # the signature is Daniel Stenberg's release key. With OpenSSL, 8.24.0
  # refuses a server certificate that names its host in the Common Name only
  # (no subjectAltName). The 1.0 line has a patch that keeps accepting it; the
  # release notes of 1.1.0 say what to do first.
  curl = assert pkgs.curl.version == "8.23.0";
    pkgs.curl.overrideAttrs (_: {
      version = "8.24.0";
      src = pkgs.fetchurl {
        urls = [
          "https://curl.se/download/curl-8.24.0.tar.xz"
          "https://github.com/curl/curl/releases/download/curl-8_24_0/curl-8.24.0.tar.xz"
        ];
        hash = "sha256-/CGGgXo5ZsyZVn2l1yhLzV7QU41lSmNPZm6+7uvksXQ=";
      };
    });

  # SQLite: three heap overflows in FTS5, one when prefix lists are merged
  # (CVE-2026-154740, upstream 2e21a28e8d), one in a NEAR query on a table
  # with 64 KiB pages (CVE-2026-154739, upstream 2f98790dd2) and one in a query
  # of one column (CVE-2026-159452, upstream fce5d43893), in every release
  # before 3.55.0. Each patch is the upstream commit without its fossil
  # manifest; the second changes lines of the first, so the order matters.
  # Of the test hunks one is left out: 3.54.1 already expects that result. The
  # third patch only sets the results of three tests on a corrupt database to
  # what upstream expects at that commit. The fix for CVE-2026-159452 needs the
  # one before it in the same function (upstream a5c32159d4); their test file is
  # newer than 3.54.1, so it holds only the tests of these two.
  # Instead of SQLite's whole suite (about a million tests; it once hung a
  # release run for hours) the build runs the six test files of the fixes.
  sqlite = assert pkgs.sqlite.version == "3.54.1";
    pkgs.sqlite.overrideAttrs (old: {
      patches = (old.patches or [ ]) ++ [
        ./security-patches/sqlite-3.54.1-CVE-2026-154740.patch
        ./security-patches/sqlite-3.54.1-CVE-2026-154739.patch
        ./security-patches/sqlite-3.54.1-fts5corrupt3-results.patch
        ./security-patches/sqlite-3.54.1-fts5-poslist-filter.patch
        ./security-patches/sqlite-3.54.1-CVE-2026-159452.patch
      ];
      checkPhase = ''
        runHook preCheck
        make testfixture
        for name in fts5corrupt3 fts5corrupt5 fts5corruptC fts5corruptD fts5secure fts5misc; do
          ./testfixture "ext/fts5/test/$name.test" | tee "$name.log"
          grep -Eq "^0 errors out of ([2-9]|[0-9]{2,}) tests" "$name.log"
        done
        runHook postCheck
      '';
    });

  # CPython 3.14.10 alone fetched FIPS-restricted digests for
  # usedforsecurity=True (CVE-2026-119170, gh-160923); the 3.14 branch commit
  # 7d9da9208f is the whole of 3.14.11's fix.
  python3 = assert pkgs.python3.version == "3.14.10";
    pkgs.python3.overrideAttrs (old: {
      patches = (old.patches or [ ]) ++ [ ./security-patches/python-3.14.10-CVE-2026-119170.patch ];
    });

  # IMG-02: the PAM side of imported password hashes. The management API
  # verifies $1$/$5$/$6$ with the pinned helper, but sshd, login and sudo go
  # through pam_unix and the system libcrypt, which nixpkgs builds with the
  # "strong" set only — an imported sha256crypt hash let its owner into the
  # API and not over SSH. Verification of the two legacy schemes is enabled;
  # new passwords are still hashed with yescrypt (login.defs, the helper).
  libxcrypt = assert pkgs.libxcrypt.version == "4.5.2";
    (pkgs.libxcrypt.override { enableHashes = "strong,md5crypt,sha256crypt"; }).overrideAttrs (old: {
      passthru = old.passthru // {
        enabledCryptSchemeIds = old.passthru.enabledCryptSchemeIds ++ [ "1" "5" ];
      };
    });

  # One replacement per output both sides have, documentation included: a
  # leftover libcap-2.77-man path is still a 2.77 to every scanner. Only dev
  # and pam outputs never reach the closure (they would just draw warnings).
  replace = old: new:
    map (output: { oldDependency = old.${output}; newDependency = new.${output}; })
      (lib.subtractLists [ "dev" "pam" ] (lib.intersectLists old.outputs new.outputs));
in
{
  options.velstra.securityBackports.enable = lib.mkOption {
    type = lib.types.bool;
    default = true;
    description = ''
      Rewrite the system closure to the backported Net-SNMP, libcap, lego,
      dnsproxy, Linux-PAM, libxcrypt, iproute2, cyrus-sasl, sudo, glibc,
      nsncd, OpenSSL, Unbound, CPython, curl and SQLite builds.
      Disable only to compare against the unpatched pin.
    '';
  };

  config = lib.mkIf cfg.enable {
    system.replaceDependencies.replacements =
      replace pkgs.net-snmp net-snmp
      ++ replace pkgs.libxcrypt libxcrypt
      ++ replace pkgs.libcap libcap
      ++ replace pkgs.lego lego
      ++ replace pkgs.dnsproxy dnsproxy
      ++ replace pkgs.linux-pam linux-pam
      ++ replace pkgs.iproute2 iproute2
      ++ replace pkgs.cyrus_sasl cyrus_sasl
      ++ replace pkgs.sudo sudo
      ++ replace pkgs.glibc glibc
      ++ replace pkgs.getent getent
      ++ replace config.i18n.glibcLocales glibcLocales
      ++ replace pkgs.nsncd nsncd
      ++ replace pkgs.openssl openssl
      ++ replace pkgs.unbound unbound
      ++ replace pkgs.python3 python3
      ++ replace pkgs.curl curl
      ++ replace pkgs.sqlite sqlite;
    system.build.securityBackports = {
      inherit net-snmp libxcrypt libcap lego dnsproxy linux-pam iproute2 cyrus_sasl sudo glibc getent
        glibcLocales nsncd openssl unbound python3 curl sqlite;
    };
    assertions = map (program: {
      assertion = program.passthru.go.version or null == go.version;
      message = "${program.name} is not built with the backported Go ${go.version}";
    }) [ lego dnsproxy ] ++ [ {
      assertion = lib.elem go libcap.nativeBuildInputs;
      message = "libcap's captree is not built with the backported Go ${go.version}";
    } {
      # The upstream base-name rewrite leaves GLib's original, and with it
      # the replaced glibc, in the closure (nix/replace-direct-dependencies.nix).
      assertion = pkgs.replaceDirectDependencies.rewritesStoreHashes or false;
      message = "security backports need the store-hash replaceDirectDependencies overlay (flake.nix replaceOverlay)";
    } {
      # pam_userdb is not built (see linux-pam above); a stack that names it
      # would fail closed at login, so refuse to build one instead.
      assertion = !lib.any (service: lib.hasInfix "pam_userdb" (service.text or ""))
        (lib.attrValues config.security.pam.services);
      message = "a PAM service uses pam_userdb, which the backported Linux-PAM does not build";
    } ];
  };
}
