# The LAN resolver against an upstream that serves a signed DNS root of its
# own (nix/dnssec-zones.nix).
#
#   dnssec  `services dns dnssec yes`: the resolver runs with the trust anchor
#           the image ships, a signed name resolves, an altered one does not.
#           Answers are cached, those that say no included.
#   secure  `services dns secure-upstream`: names resolve over DNS over TLS,
#           the proxy outlives a reverse lookup with an incomplete name, and
#           DNSSEC validation works through it.
#   clock   DNSSEC on a box that boots with a clock so old that no signature is
#           valid yet: names resolve, altered ones do not, and the box finds
#           its time server by a signed name and gets the right time from it.
#   secure-clock  the same boot with an encrypted upstream, whose certificate is
#           not valid yet either: LAN names wait for the time, and resolve by
#           themselves once the box has it.
{ pkgs, self, mode }:
let
  clock = mode == "clock" || mode == "secure-clock";
  # An old clock is what systemd raises to the date of its own release, until
  # the kernel reads the hardware clock and sets it back. The signatures begin a
  # day after that date, so they are not valid yet with either.
  oldestClock = pkgs.lib.toInt (pkgs.lib.removePrefix "-Dtime-epoch=" (
    pkgs.lib.findFirst (pkgs.lib.hasPrefix "-Dtime-epoch=") (throw "systemd has no time-epoch")
      pkgs.systemd.mesonFlags));
  zones = pkgs.callPackage ./dnssec-zones.nix (pkgs.lib.optionalAttrs clock {
    notBefore = oldestClock;
  });
  address = ip: {
    useDHCP = false;
    firewall.enable = false;
    interfaces.eth1.ipv4.addresses = [ { address = ip; prefixLength = 24; } ];
  };
in
pkgs.testers.runNixOSTest {
  name = "sentinel-dns-${mode}";
  globalTimeout = 900;
  nodes = {
    upstream = {
      virtualisation.vlans = [ 1 ];
      networking = address "10.0.0.99";
      services.resolved.enable = false;
      systemd.services.signed-root = {
        wantedBy = [ "multi-user.target" ];
        wants = [ "network-online.target" ];
        after = [ "network-online.target" ];
        serviceConfig.PrivateTmp = true;
        serviceConfig.ExecStart = "${pkgs.bind}/bin/named -g -c ${zones}/named.conf";
      };
      # The time server, started by the check.
      services.chrony = {
        enable = clock;
        servers = [ ];
        extraConfig = ''
          local stratum 5
          allow all
        '';
      };
      systemd.services.chronyd.wantedBy = pkgs.lib.mkForce [ ];
    };
    fw = { lib, ... }: {
      # With the closure rewrite of the image, so the proxy is the shipped one.
      imports = [ self.nixosModules.sentinel ./test-network-seed.nix ./security-backports.nix ];
      networking.hostName = lib.mkForce "fw";
      networking.firewall.enable = lib.mkForce false;
      virtualisation.vlans = [ 1 ];
      virtualisation.memorySize = 2048;
      services.velstra.interface = lib.mkForce "eth1";
      security.pki.certificateFiles = [ "${zones}/tls.pem" ];
      # An empty battery: the hardware clock says 2001 at every start. The
      # kernel would take the host's time from KVM instead.
      virtualisation.qemu.options = lib.optional clock "-rtc base=2001-01-01T00:00:00";
      boot.kernelParams = lib.optional clock "no-kvmclock";
      # Both resolvers of the box trust the check's own root from the start.
      systemd.tmpfiles.rules = lib.optional clock
        "L+ /run/sentinel/dnsmasq.d/test-root.conf - - - - ${zones}/anchor.conf";
      environment.etc = lib.optionalAttrs clock {
        "dnssec-trust-anchors.d/root.positive".source = "${zones}/root.positive";
      };
    };
    client = {
      virtualisation.vlans = [ 1 ];
      networking = address "10.0.0.50";
      environment.systemPackages = [ pkgs.dnsutils ];
    };
  };
  testScript = ''
    MODE = "${mode}"
    ANCHOR = "${zones}/anchor.conf"

    start_all()
    upstream.wait_for_unit("signed-root.service")
    fw.wait_for_unit("multi-user.target")
    fw.wait_for_unit("velstra.service")
    client.wait_for_unit("multi-user.target")

    def configure(*lines):
        words = " ".join(f"'{line}'" for line in lines)
        status, out = fw.execute(
            f"su admin -c \"printf '%s\\n' {words} commit save exit | sentinel configure\" 2>&1"
        )
        print(out)
        assert status == 0, out

    def ask(query):
        """(rcode, flags, address) of one question to the appliance."""
        out = client.execute(f"dig +tries=1 +time=5 @10.0.0.1 {query}")[1]
        rcode, flags, found = "NO-ANSWER", [], None
        for line in out.splitlines():
            if "status:" in line:
                rcode = line.split("status: ")[1].split(",")[0]
            if line.startswith(";; flags:"):
                flags = line.split(":")[1].split(";")[0].split()
            if not line.startswith(";") and "\tA\t" in line:
                found = line.split()[-1]
        return rcode, flags, found

    def expect(query, wanted, seconds=60):
        """wanted(rcode, flags, address) holds within a minute."""
        last = None
        for _ in range(seconds):
            last = ask(query)
            if wanted(*last):
                return last
            client.sleep(1)
        raise AssertionError(f"{query}: {last}")

    def kept(zone):
        """Answers of every kind come from the cache once the upstream is gone."""
        short = "dig +tries=1 +time=3 +noall +comments +answer @10.0.0.1"
        kinds = {
            f"www.{zone} A": ("NOERROR", "10.9.9.9"),
            f"_sip._tcp.{zone} SRV": ("NOERROR", f"5060 www.{zone}."),
            f"absent.{zone} A": ("NXDOMAIN", ""),
            f"www.{zone} AAAA": ("NOERROR", ""),
        }
        def answers(query):
            out = client.execute(f"{short} {query}")[1]
            return f"status: {kinds[query][0]}," in out and kinds[query][1] in out
        for query in kinds:
            assert answers(query), f"{query} with the upstream there"
        upstream.succeed("systemctl stop signed-root.service")
        lost = [query for query in kinds if not answers(query)]
        # The control: what nobody asked before has no answer now.
        control = ask(f"unasked.{zone} A")
        upstream.succeed("systemctl start signed-root.service")
        assert lost == [], f"not cached: {lost}"
        assert control[0] not in ("NOERROR", "NXDOMAIN"), control
        expect(f"other.{zone} A", lambda r, f, a: r == "NXDOMAIN")

    def pid(unit):
        return fw.succeed(f"systemctl show -P MainPID {unit}").strip()

    BASE = [
        "set interface eth1 address 10.0.0.1/24",
        "set interface eth1 zone lan",
        "set firewall zone lan default-action accept",
        "set services dns upstream 10.0.0.99",
        "set services dns serve-on eth1",
    ]
    if MODE in ("clock", "secure-clock"):
        BASE += ["set services dns dnssec yes", "set services ntp upstream time.good"]
    if MODE == "secure-clock":
        BASE += ["set services dns secure-upstream tls://ns.plain"]
    configure(*BASE)
    fw.wait_for_unit("dnsmasq.service")
    if MODE != "secure-clock":
        expect("www.plain A", lambda r, f, a: a == "10.9.9.9")

    VALID_FROM = ${toString oldestClock} + 86400

    def now(machine):
        return int(machine.succeed("date +%s"))

    def boot_with_old_clock():
        fw.shutdown()
        fw.start()
        fw.wait_for_unit("multi-user.target")
        fw.wait_for_unit("dnsmasq.service")
        fw.wait_for_unit("chronyd.service")
        print("clock after the boot:", fw.succeed("date -u"))
        assert now(fw) < VALID_FROM < now(upstream)

    if MODE == "dnssec":
        # The control: nobody validates yet, so the altered address comes back.
        expect("www.bad A", lambda r, f, a: a == "10.6.6.6")

        with subtest("answers are cached, the negative ones too"):
            kept("good")

        with subtest("the resolver runs with validation on, at any cache size"):
            configure("set services dns dnssec yes", "set services dns cache-size 50")
            fw.succeed("grep -qx dnssec /run/sentinel/dnsmasq.d/sentinel.conf")
            # A local name needs no upstream: the resolver itself must answer.
            configure("set services dns host-override nas.lan 10.0.0.5")
            expect("nas.lan A", lambda r, f, a: a == "10.0.0.5")
            fw.succeed("systemctl is-active dnsmasq.service")

        with subtest("the shipped trust anchor does not accept a foreign root"):
            expect("www.good A", lambda r, f, a: r == "SERVFAIL" and a is None)

        with subtest("signed, altered and unsigned names"):
            fw.succeed(f"cp {ANCHOR} /run/sentinel/dnsmasq.d/test-root.conf")
            fw.succeed("systemctl restart dnsmasq.service")
            expect("www.good A +adflag", lambda r, f, a: a == "10.9.9.9" and "ad" in f)
            for _ in range(3):
                assert ask("www.bad A")[0] == "SERVFAIL"
                assert ask("www.bad A")[2] is None
            # Refused for its signature: it is there for who asks not to check.
            expect("www.bad A +cd", lambda r, f, a: a == "10.6.6.6")
            expect("www.plain A +adflag", lambda r, f, a: a == "10.9.9.9" and "ad" not in f)
            expect("nope.good A +adflag", lambda r, f, a: r == "NXDOMAIN" and "ad" in f)

        with subtest("validated answers are cached as well"):
            kept("good")
    elif MODE == "clock":
        boot_with_old_clock()

        with subtest("the box itself asks the configured upstream after a boot"):
            # resolved starts before Sentinel has written the upstreams.
            fw.wait_until_succeeds("resolvectl dns | grep -qx 'Global: 10.0.0.99'", timeout=30)

        with subtest("names resolve while no signature is valid yet"):
            expect("www.good A +adflag", lambda r, f, a: a == "10.9.9.9" and "ad" in f)
            assert ask("www.bad A")[0] == "SERVFAIL"
            assert ask("www.bad A")[2] is None
            # Its signatures ended long ago: nobody looks at their dates yet.
            expect("www.old A", lambda r, f, a: a == "10.9.9.9")
            assert now(fw) < VALID_FROM

        with subtest("the box finds its time server by a signed name"):
            # The control: for everybody else the box's own resolver validates.
            refused = fw.fail("resolvectl query --cache=no time.good 2>&1")
            assert "DNSSEC validation failed" in refused, refused
            upstream.succeed("systemctl start chronyd.service")
            fw.wait_until_succeeds(f"test $(date +%s) -gt {VALID_FROM}", timeout=300)
            assert abs(now(fw) - now(upstream)) < 5
            fw.succeed("resolvectl query --cache=no time.good")

        with subtest("with the right time the dates count"):
            expect("www.old A", lambda r, f, a: r == "SERVFAIL" and a is None)
            expect("www.good A +adflag", lambda r, f, a: a == "10.9.9.9" and "ad" in f)
            assert ask("www.bad A")[0] == "SERVFAIL"
            # Waited for: a line can reach the journal after the answers it explains.
            fw.wait_until_succeeds("journalctl -b -u dnsmasq.service | grep -q 'now checking DNSSEC signature timestamps'", timeout=30)
    elif MODE == "secure-clock":
        boot_with_old_clock()
        fw.wait_for_unit("sentinel-dnsproxy.service")

        with subtest("the certificate is not valid yet, so no name resolves"):
            for _ in range(5):
                assert ask("www.plain A")[2] is None
                client.sleep(2)
            fw.wait_until_succeeds("journalctl -b -u sentinel-dnsproxy.service | grep -q 'not yet valid'", timeout=30)
            assert now(fw) < VALID_FROM

        with subtest("the box gets the time, and names resolve by themselves"):
            started = {u: pid(u) for u in ("dnsmasq.service", "sentinel-dnsproxy.service")}
            upstream.succeed("systemctl start chronyd.service")
            fw.wait_until_succeeds(f"test $(date +%s) -gt {VALID_FROM}", timeout=300)
            expect("www.good A +adflag", lambda r, f, a: a == "10.9.9.9" and "ad" in f)
            expect("www.plain A", lambda r, f, a: a == "10.9.9.9")
            expect("www.old A", lambda r, f, a: r == "SERVFAIL" and a is None)
            assert started == {u: pid(u) for u in started}, "a service was restarted"
    else:
        with subtest("names resolve over DNS over TLS"):
            configure("set services dns secure-upstream tls://ns.plain")
            fw.wait_for_unit("sentinel-dnsproxy.service")
            fw.succeed("grep -qx 'server=127.0.0.1#5353' /run/sentinel/dnsmasq.d/sentinel.conf")
            fw.fail("grep -q 'server=10.0.0.99' /run/sentinel/dnsmasq.d/sentinel.conf")
            expect("www.good A", lambda r, f, a: a == "10.9.9.9")

        with subtest("the proxy listens with plain TCP, since MPTCP is off"):
            def mptcp_listeners():
                fw.wait_until_succeeds("ss -Htln 'sport = :5353' | grep -q 127.0.0.1", timeout=30)
                return fw.succeed("ss -HMln 'sport = :5353'").strip()

            assert fw.succeed("sysctl -n net.mptcp.enabled").strip() == "0"
            # Set before any service starts.
            fw.succeed("systemctl show -P Before systemd-sysctl.service | grep -qw sysinit.target")
            assert mptcp_listeners() == ""
            # The control: with the kernel's default the same proxy uses MPTCP.
            fw.succeed("sysctl -qw net.mptcp.enabled=1 && systemctl restart sentinel-dnsproxy.service")
            assert mptcp_listeners() != ""
            fw.succeed("sysctl -qw net.mptcp.enabled=0 && systemctl restart sentinel-dnsproxy.service")
            assert mptcp_listeners() == ""
            expect("www.good A", lambda r, f, a: a == "10.9.9.9")

        with subtest("an incomplete reverse name does not end the proxy"):
            before = pid("sentinel-dnsproxy.service")
            assert before != "0"
            answer = ask("00.ip6.arpa PTR")
            print("answer", answer)
            fw.sleep(2)
            print(fw.succeed("journalctl -b --no-pager -u sentinel-dnsproxy.service | tail -n 30"))
            assert pid("sentinel-dnsproxy.service") == before, "the proxy ended"
            fw.succeed("test \"$(systemctl show -P NRestarts sentinel-dnsproxy.service)\" = 0")
            assert answer[0] == "NXDOMAIN", answer
            assert ask("www.bad A")[2] == "10.6.6.6"

        with subtest("DNSSEC validation works through the proxy"):
            configure("set services dns dnssec yes")
            fw.succeed(f"cp {ANCHOR} /run/sentinel/dnsmasq.d/test-root.conf")
            fw.succeed("systemctl restart dnsmasq.service")
            fw.succeed("grep -qx 'server=127.0.0.1#5353' /run/sentinel/dnsmasq.d/sentinel.conf")
            expect("www.good A +adflag", lambda r, f, a: a == "10.9.9.9" and "ad" in f)
            expect("www.bad A", lambda r, f, a: r == "SERVFAIL" and a is None)
  '';
}
