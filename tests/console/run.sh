#!/usr/bin/env bash
# Run the console's browser tests against a real appliance API.
#
#   tests/console/run.sh [path-to-sentinel-binary]
#
# Starts the API on a loopback port with a throwaway configuration and token,
# drives a headless browser against it, and tears everything down. `--no-apply`
# is what makes this safe to run on a workstation: the process edits its own
# temporary TOML and never touches the machine's network.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
bin=${1:-}

# Built, not merely found. Preferring an existing binary made this suite report
# on whatever was compiled last: two runs in a row said the console could not set
# a setting that had been added to it, because the page under test was the one
# from before the change. A cargo build that has nothing to do costs a second;
# a suite that quietly tests yesterday's binary costs an afternoon.
if [ -z "$bin" ]; then
  echo "building sentinel…" >&2
  (cd "$root" && cargo build -q)
  bin="$root/target/debug/sentinel"
fi

# Account passwords are hashed and checked by an external `mkpasswd`. The
# appliance's Nix wrapper pins it (SENTINEL_MKPASSWD_BIN); a cargo-built binary
# has no pin and, because the helper runs with a cleared environment, no PATH
# lookup either — every account test then fails with "no hash was stored". Pin
# one here, or stop before the suite starts and say how to get one.
if [ -z "${SENTINEL_MKPASSWD_BIN:-}" ]; then
  if [ "$(head -c 2 "$bin")" = "#!" ] && grep -q 'SENTINEL_MKPASSWD_BIN' "$bin"; then
    : # a Nix wrapper; it sets its own pinned helper
  elif helper=$(command -v mkpasswd); then
    export SENTINEL_MKPASSWD_BIN
    SENTINEL_MKPASSWD_BIN=$(readlink -f "$helper")
  else
    echo "no password helper: set SENTINEL_MKPASSWD_BIN to a yescrypt-capable mkpasswd," >&2
    echo "for example the pinned one:  nix build .#password-hasher --out-link result-password-hasher" >&2
    echo "                              export SENTINEL_MKPASSWD_BIN=\$PWD/result-password-hasher/bin/mkpasswd" >&2
    exit 2
  fi
fi
if [ -n "${SENTINEL_MKPASSWD_BIN:-}" ]; then
  probe=$(printf 'probe\n' | "$SENTINEL_MKPASSWD_BIN" --stdin --method=yescrypt --rounds=5 2>/dev/null || true)
  case "$probe" in
    '$y$'*) ;;
    *)
      echo "SENTINEL_MKPASSWD_BIN=$SENTINEL_MKPASSWD_BIN cannot generate yescrypt hashes;" >&2
      echo "use the pinned helper: nix build .#password-hasher" >&2
      exit 2 ;;
  esac
fi

# Preseeded machine credentials obey the API's private-file contract.
umask 077
work=$(mktemp -d)
port=${CONSOLE_PORT:-18099}
cleanup() {
  # A seed/build failure may happen before the API child exists. Never send
  # SIGTERM to PID0: that targets the caller's entire process group.
  if [[ ${api_pid:-} =~ ^[1-9][0-9]*$ ]]; then
    kill "$api_pid" 2>/dev/null || true
    wait "$api_pid" 2>/dev/null || true
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT

# A deterministic, private GeoIP fixture for form/API/CLI validation. These
# documentation prefixes are test data, not claims about country allocation.
# The raw development binary otherwise expects /etc/sentinel/geoip; never
# create host files or download a live database just to validate a form.
mkdir -m 700 "$work/geoip"
printf '198.51.100.0/24\n' > "$work/geoip/CN.v4"
printf '2001:db8:1::/48\n' > "$work/geoip/CN.v6"
printf '203.0.113.0/24\n' > "$work/geoip/RU.v4"
printf '2001:db8:2::/48\n' > "$work/geoip/RU.v6"
printf 'CN\nRU\n' > "$work/geoip/COUNTRIES"
export SENTINEL_GEOIP_DIR="$work/geoip"

# The API re-executes itself for operational views. Cargo may atomically replace
# a debug binary while this long browser walk is running; Linux then reports
# current_exe as "... (deleted)" and every configuration read falsely fails.
# Nix wrappers still execute their immutable store binary; native runs receive
# the same immutable lifetime here, independent of later workstation builds.
cp "$bin" "$work/sentinel"
chmod 700 "$work/sentinel"
bin="$work/sentinel"


# A small but real configuration: the masks have to show something, and an
# empty appliance would let a broken reader pass for a clean one.
cat > "$work/config.toml" <<'TOML'
[system]
hostname = "console-test"
TOML
echo "consoletoken" > "$work/token"

# Output kept, and a refusal is fatal. One line the appliance will not take
# aborts the whole script — so a seed that silently failed left an appliance
# with nothing on it, and every test that reads something read an empty box.
SENTINEL_CONFIG="$work/config.toml" "$bin" configure \
  --config "$work/config.toml" --no-apply > "$work/seed.log" 2>&1 <<'CLI'
set interface eth0 zone lan
set interface eth1 zone wan
set interface eth0 address 10.0.0.1/24
set firewall zone lan default-action accept
set firewall zone wan default-action drop
set firewall rule web-in from wan
set firewall rule web-in to lan
set firewall rule web-in action accept
set firewall rule web-in proto tcp
set firewall rule web-in port 443
set protocols ospf interface eth0
set protocols ospf area 0.0.0.0
set protocols bgp local-as 65001
set interface wg0 type wireguard
set vpn wireguard wg0 listen-port 51820
set vpn wireguard wg0 private-key AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
set services ssh port 22
# One of every object whose form only exists once the object does: a route map
# and a prefix list have settings of their own, and a DHCP server and a router
# advertisement have a row that can be turned off. On an appliance without them
# those masks are correctly absent — and a walk over that appliance reports them
# as things the console cannot do.
set interface eth0 address6 fd00:a::1/64
set interface eth0 dhcp-server enable
set interface eth0 router-advert enable
set policy prefix-list customers rule 10 prefix 10.0.0.0/8
set policy route-map to-transit rule 10 action permit
# The management plane serves TLS by default, and the harness below drives the
# console over plain http on loopback. `enable` is what keeps the section alive
# through `save` — without it the whole `[services.web]` table is dropped and the
# API comes back up on HTTPS, where every request in this suite fails at connect.
set services web enable true
set services web tls false
commit
save
CLI
if ! grep -q "commit ok" "$work/seed.log"; then
  echo "the seed configuration was refused — the tests would run on an empty appliance:" >&2
  cat "$work/seed.log" >&2
  exit 1
fi

# A shortest-path bridge, on two links of its own: SPB ports and attachments
# carry no zone and are not IS-IS interfaces, and the backbone port has room
# for the 22-byte backbone header. Seeded apart from the rest because an image
# whose routing daemon predates SPB refuses `protocols spb` on purpose
# (SENTINEL_WREN_FEATURES), and one whose agent predates it refuses customer
# attachments (SENTINEL_VELSTRA_FEATURES) — there those panes are left empty
# and the cases that commit them say they were skipped, rather than the whole
# suite running on an appliance the seed never reached. Any other refusal is
# still fatal. Only the suites that exercise the SPB page get the bridge: the
# peer suites add config-sync peers, which an SPB bridge refuses (they would
# share its System ID).
seed_spb() {
  SENTINEL_CONFIG="$work/config.toml" "$bin" configure \
    --config "$work/config.toml" --no-apply > "$work/seed-spb.log" 2>&1 <<'CLI' || true
set interface eth2 hw-id 52:54:00:00:01:02
set interface eth2 mtu 1522
set interface eth3 hw-id 52:54:00:00:01:03
set protocols spb system-id 0200.5e00.0001
set protocols spb interface eth2 metric 20
set protocols spb bvid 4051 mode spbm
set protocols spb service 10000 bvid 4051
set protocols spb bvid 100 mode spbv
set protocols spb bvid 100 spvid 101
set protocols spb spvid-pool 101-199
set protocols spb spbv-mac 01:00:5e:00:00:01 vid 100
commit
save
CLI
  export CONSOLE_SPB_ATTACH=0
  if grep -q "commit ok" "$work/seed-spb.log"; then
    export CONSOLE_SPB=1
    SENTINEL_CONFIG="$work/config.toml" "$bin" configure \
      --config "$work/config.toml" --no-apply > "$work/seed-spb-attach.log" 2>&1 <<'CLI' || true
set protocols spb service 10000 attachment eth3 vid 100
commit
save
CLI
    if grep -q "commit ok" "$work/seed-spb-attach.log"; then
      export CONSOLE_SPB_ATTACH=1
    elif grep -q "does not forward shortest path bridging" "$work/seed-spb-attach.log"; then
      echo "note: this image's agent has no SPB; the attachment cases are skipped" >&2
    else
      echo "the SPB attachment seed was refused:" >&2
      cat "$work/seed-spb-attach.log" >&2
      exit 1
    fi
  elif grep -q "does not support shortest path bridging" "$work/seed-spb.log"; then
    echo "note: this image's routing daemon has no SPB; the SPB cases are skipped" >&2
    export CONSOLE_SPB=0
  else
    echo "the SPB seed was refused:" >&2
    cat "$work/seed-spb.log" >&2
    exit 1
  fi
}
export CONSOLE_SPB=0 CONSOLE_SPB_ATTACH=0
case "${CONSOLE_TEST_FILE:-console.test.mjs}" in
  console.test.mjs | settings-index.mjs) seed_spb ;;
esac

# Relative document/token paths exercise process-boundary normalization too.
(cd "$work" && exec "$bin" api --listen "127.0.0.1:$port" --config config.toml \
  --token-file token --no-apply) >"$work/api.log" 2>&1 &
api_pid=$!

for _ in $(seq 40); do
  if curl -fsS -o /dev/null "http://127.0.0.1:$port/api/v1/health" 2>/dev/null; then break; fi
  sleep 0.25
done

echo "console tests against http://127.0.0.1:$port"
# The API's own log is what explains a test that could not reach it, so a
# failure prints it rather than leaving the reader with "connection refused".
if ! CONSOLE_URL="http://127.0.0.1:$port/" \
     CONSOLE_BINARY="$bin" \
     CONSOLE_TOKEN="consoletoken" \
     CONSOLE_CONFIG="$work/config.toml" \
     node "$here/${CONSOLE_TEST_FILE:-console.test.mjs}"; then
  echo "--- the appliance API said:" >&2
  tail -40 "$work/api.log" >&2 || true
  exit 1
fi
