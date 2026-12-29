# ocserv, newer than the pinned nixpkgs has it (1.4.1).
#
# It can go once the pin has 1.6.1 or later: back to `prev.ocserv` with the patch
# below, in flake.nix.
{
  lib,
  stdenv,
  fetchFromGitLab,
  meson,
  ninja,
  pkg-config,
  gperf,
  ronn,
  protobufc,
  gnutls,
  nettle,
  libev,
  libseccomp,
  libxcrypt,
  lz4,
  oath-toolkit,
  pam,
  readline,
}:

stdenv.mkDerivation (finalAttrs: {
  pname = "ocserv";
  version = "1.6.1";

  src = fetchFromGitLab {
    owner = "openconnect";
    repo = "ocserv";
    tag = finalAttrs.version;
    hash = "sha256-OthfOWjfPs/KLh6Tn04QgGq2ijiTl3unt4sBfFdlLnw=";
  };

  # No session has IPv6, and a login must not bring this box a new address
  # (src/session_links.rs).
  patches = [ ./ocserv-no-ipv6.patch ];

  strictDeps = true;
  nativeBuildInputs = [
    gperf
    meson
    ninja
    pkg-config
    protobufc
    ronn
  ];
  buildInputs = [
    gnutls
    libev
    libseccomp
    libxcrypt
    lz4
    nettle
    oath-toolkit
    pam
    protobufc
    readline
  ];

  # Named one by one, so that a missing library fails the build. Without
  # seccomp, `isolate-workers` would only log that it does nothing.
  mesonFlags = [
    (lib.mesonEnable "seccomp" true)
    (lib.mesonEnable "pam" true)
    (lib.mesonEnable "liboath" true)
    (lib.mesonEnable "lz4" true)
    # Nothing here configures these.
    (lib.mesonEnable "radius" false)
    (lib.mesonEnable "gssapi" false)
    (lib.mesonEnable "libnl" false)
    (lib.mesonEnable "maxmind" false)
    (lib.mesonEnable "systemd" false)
    (lib.mesonEnable "libwrap" false)
    (lib.mesonBool "tests" false)
  ];

  meta = {
    homepage = "https://gitlab.com/openconnect/ocserv";
    license = lib.licenses.gpl2Plus;
    description = "OpenConnect VPN server";
    platforms = lib.platforms.linux;
  };
})
