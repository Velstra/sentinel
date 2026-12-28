# The LAN resolver against an upstream that serves a signed DNS root of its
# own (nix/dnssec-zones.nix).
#
#   dnssec  `services dns dnssec yes`: the resolver runs with the trust anchor
#           the image ships, a signed name resolves, an altered one does not.
#   secure  `services dns secure-upstream`: names resolve over DNS over TLS,
#           and the proxy outlives a reverse lookup with an incomplete name.
{ pkgs, self, mode }:
let
  zones = pkgs.callPackage ./dnssec-zones.nix { };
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

    def pid(unit):
        return fw.succeed(f"systemctl show -P MainPID {unit}").strip()

    BASE = [
        "set interface eth1 address 10.0.0.1/24",
        "set interface eth1 zone lan",
        "set firewall zone lan default-action accept",
        "set services dns upstream 10.0.0.99",
        "set services dns serve-on eth1",
    ]
    configure(*BASE)
    fw.wait_for_unit("dnsmasq.service")
    expect("www.plain A", lambda r, f, a: a == "10.9.9.9")

    if MODE == "dnssec":
        # The control: nobody validates yet, so the altered address comes back.
        expect("www.bad A", lambda r, f, a: a == "10.6.6.6")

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
    else:
        with subtest("names resolve over DNS over TLS"):
            configure("set services dns secure-upstream tls://ns.plain")
            fw.wait_for_unit("sentinel-dnsproxy.service")
            fw.succeed("grep -qx 'server=127.0.0.1#5353' /run/sentinel/dnsmasq.d/sentinel.conf")
            fw.fail("grep -q 'server=10.0.0.99' /run/sentinel/dnsmasq.d/sentinel.conf")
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
  '';
}
