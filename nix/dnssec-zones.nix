# A signed root zone of its own for the DNS checks, which have no internet:
# `good` is signed, `bad` is signed and one address was changed afterwards,
# `plain` is not signed and the root says so, `old` is signed with signatures
# that ended in 2021. The others are valid until 2090, so the check does not go
# stale, and from the day after `notBefore` (seconds since 1970) on.
# `anchor.conf` names the root's key the way dnsmasq wants it, `root.positive`
# the way systemd-resolved does. The same server answers DNS over TLS as `ns.plain`,
# with the certificate `tls.pem`, valid as long as the signatures. The keys protect nothing outside the checks.
{ runCommand, bind, openssl, writeText, notBefore ? 1767139200 }:
let
  zone = name: writeText "zone" ''
    $TTL 60
    @ IN SOA ns.plain. root.plain. 1 3600 600 86400 60
    @ IN NS ns.plain.
    ${name}
  '';
  address = zone ''
    www IN A 10.9.9.9
    _sip._tcp IN SRV 0 0 5060 www
    time IN A 10.0.0.99'';
  plain = zone ''
    www IN A 10.9.9.9
    ns IN A 10.0.0.99'';
  root = zone ''
    good. IN NS ns.plain.
    bad. IN NS ns.plain.
    old. IN NS ns.plain.
    plain. IN NS ns.plain.
    ns.plain. IN A 10.0.0.99'';
in
runCommand "dnssec-check-zones" { nativeBuildInputs = [ bind openssl ]; } ''
  mkdir -p $out keys
  from=$(date -u -d @$((${toString notBefore} + 86400)) +%Y%m%d%H%M%S)
  sign() { # ZONE FILE [FROM UNTIL], both in the past: signzone's own check is off
    dnssec-keygen -q -K keys -a ECDSAP256SHA256 -f KSK "$1" >/dev/null
    dnssec-keygen -q -K keys -a ECDSAP256SHA256 "$1" >/dev/null
    dnssec-signzone -q ''${3:+-P} -S -K keys -d . -s "''${3:-$from}" -e "''${4:-20900101000000}" \
      -o "$1" -f "$2.signed" "$2" >/dev/null
  }
  install -m 644 ${address} good; install -m 644 ${address} bad; install -m 644 ${address} old; install -m 644 ${root} root
  sign good. good
  sign bad. bad
  sign old. old 20200101000000 20210101000000
  cat dsset-good. dsset-bad. dsset-old. >> root
  sign . root
  grep -q '10\.9\.9\.9' bad.signed
  sed 's/10\.9\.9\.9/10.6.6.6/' bad.signed > $out/bad
  cp good.signed $out/good; cp old.signed $out/old; cp root.signed $out/root; install -m 644 ${plain} $out/plain
  awk '$4 == "DS" || $3 == "DS" { sub(/.*DS[ \t]+/, ""); h = $4 $5 $6; print "trust-anchor=.," $1 "," $2 "," $3 "," h }' \
    dsset-. > $out/anchor.conf
  test "$(wc -l < $out/anchor.conf)" = 1
  cp dsset-. $out/root.positive
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -not_before "''${from}Z" -not_after 20900101000000Z -subj /CN=ns.plain -addext subjectAltName=DNS:ns.plain \
    -keyout $out/tls.key -out $out/tls.pem 2>/dev/null
  cat > $out/named.conf <<EOF
  tls local { cert-file "$out/tls.pem"; key-file "$out/tls.key"; };
  options {
    directory "/tmp"; listen-on port 53 { any; };
    listen-on port 853 tls local { any; }; listen-on-v6 { none; };
    recursion yes; allow-query { any; }; allow-recursion { any; }; pid-file none;
    dnssec-validation no; session-keyfile none;
  };
  zone "." { type primary; file "$out/root"; };
  zone "good" { type primary; file "$out/good"; };
  zone "bad" { type primary; file "$out/bad"; };
  zone "old" { type primary; file "$out/old"; };
  zone "plain" { type primary; file "$out/plain"; };
  EOF
  named-checkconf -z $out/named.conf
''
