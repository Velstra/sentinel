# The zone of the people who log in (src/session_links.rs): clients of
# `vpn openconnect` and subscribers of `services pppoe-server` reach what their
# zone accepts and nothing else, from the first packet of a session on.
#
# `one` and `two` log in to the appliance, over eth1 with OpenConnect and over
# eth2 with PPPoE. While they do, each of them sends a datagram every 10 ms to a
# port that is accepted and to one that is refused, on `lanhost` behind the
# appliance and on the appliance itself. Counters there see every packet that
# gets through, also one in the moment a session starts or the agent restarts.
#   nix build .#checks.x86_64-linux.session-zones -L
{ pkgs, self }:
let
  lib = pkgs.lib;
  accepted = "5354";
  refused = "5353";
  # Accepted from `two` only.
  staff = "5355";
  # Bound to the session's link, so it needs no route and sends as soon as the
  # link is up.
  sender = pkgs.writeText "sender.py" ''
    import socket, sys, time
    link, *hosts = sys.argv[1:]
    while True:
        for host in hosts:
            for port in (${accepted}, ${refused}):
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, link.encode())
                        s.sendto(b"x", (host, port))
                except OSError:
                    pass
        time.sleep(0.01)
  '';
  # One datagram from `source`, which need not be an address of this host. What is in
  # it can be given in hex.
  forge = pkgs.writeText "forge.py" ''
    import socket, struct, sys
    link, source, target, port, *data = sys.argv[1:]
    data = bytes.fromhex(data[0]) if data else b"forged"
    udp = struct.pack("!HHHH", 40000, int(port), 8 + len(data), 0) + data
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 0, 0, 0, 64, 17, 0,
                     socket.inet_aton(source), socket.inet_aton(target))
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, link.encode())
        s.sendto(ip + udp, (target, 0))
  '';
  # The same over IPv6, without an address of its own on the link.
  forge6 = pkgs.writeText "forge6.py" ''
    import socket, struct, sys
    link, source, target, port = sys.argv[1:]
    data = b"forged"
    ends = [socket.inet_pton(socket.AF_INET6, a) for a in (source, target)]
    head = struct.pack("!HHH", 40000, int(port), 8 + len(data))
    total = sum(struct.unpack("!16H", b"".join(ends))) + 8 + len(data) + 17
    total += sum(struct.unpack("!3H", head)) + sum(struct.unpack("!3H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    udp = head + struct.pack("!H", ~total & 0xFFFF) + data
    ip = struct.pack("!IHBB", 6 << 28, len(udp), 17, 64) + b"".join(ends)
    with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x86DD)) as s:
        s.sendto(ip + udp, (link, 0x86DD))
  '';
  tunnelScript = pkgs.writeShellScript "session-zones-tunnel" ''
    if [ "$reason" = connect ]; then
      ${pkgs.iproute2}/bin/ip addr add "$INTERNAL_IP4_ADDRESS/32" dev "$TUNDEV"
      ${pkgs.iproute2}/bin/ip link set dev "$TUNDEV" mtu "$INTERNAL_IP4_MTU" up
    fi
  '';
  web = port: {
    "web-${toString port}" = {
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      serviceConfig.ExecStart =
        "${pkgs.python3}/bin/python3 -m http.server ${toString port} --directory ${pkgs.writeTextDir "index.html" "OK\n"}";
    };
  };
  # Counts what arrives from the addresses of sessions.
  counters = {
    session-counters = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
      };
      script = ''
        ${pkgs.nftables}/bin/nft -f ${pkgs.writeText "counters.nft" ''
          table ip sessions {
            counter accepted { }
            counter refused { }
            counter forged { }
            chain input {
              type filter hook input priority filter;
              udp sport 40000 udp dport { ${accepted}, ${staff} } counter name forged
            }
            chain sessions {
              type filter hook input priority filter;
              ip saddr { 10.90.0.0/24, 10.99.0.0/24 } udp dport ${accepted} counter name accepted
              ip saddr { 10.90.0.0/24, 10.99.0.0/24 } udp dport ${refused} counter name refused
            }
          }
          table ip6 sessions {
            counter forged { }
            chain input {
              type filter hook prerouting priority raw;
              iifname { "vpn0*", "sub*" } counter name forged
            }
          }
        ''}
      '';
    };
  };
  person = host: {
    networking.firewall.enable = false;
    virtualisation.vlans = [ 1 3 ];
    virtualisation.memorySize = 768;
    networking.interfaces.eth1.ipv4.addresses = [{ address = "10.0.0.${host}"; prefixLength = 24; }];
    networking.interfaces.eth2.ipv4.addresses = lib.mkForce [ ];
    boot.kernelModules = [ "tun" "pppoe" ];
    environment.systemPackages = [ pkgs.openconnect pkgs.curl pkgs.procps pkgs.ppp pkgs.python3 pkgs.iperf3 ];
    systemd.services = web 7000 // web 7001;
  };
in
pkgs.testers.runNixOSTest {
  name = "sentinel-session-zones";
  globalTimeout = 1800;
  nodes = {
    fw = {
      imports = [ self.nixosModules.sentinel ./test-network-seed.nix ];
      networking.hostName = lib.mkForce "fw";
      networking.firewall.enable = lib.mkForce false;
      virtualisation.vlans = [ 1 2 3 ];
      virtualisation.memorySize = 2048;
      networking.interfaces.eth1.ipv4.addresses = [{ address = "10.0.0.1"; prefixLength = 24; }];
      networking.interfaces.eth2.ipv4.addresses = [{ address = "10.100.0.1"; prefixLength = 24; }];
      # PPPoE needs no address on the link the subscribers are on.
      networking.interfaces.eth3.ipv4.addresses = lib.mkForce [ ];
      systemd.network.networks."10-eth3" = {
        matchConfig.Name = "eth3";
        networkConfig.LinkLocalAddressing = "no";
        linkConfig.RequiredForOnline = false;
      };
      boot.kernel.sysctl."net.ipv4.ip_forward" = 1;
      boot.kernelModules = [ "tun" ];
      environment.systemPackages = [ pkgs.openssl pkgs.nftables pkgs.bpftools ];
      systemd.services = web 9090 // web 9091 // counters;
    };
    one = person "2";
    two = person "3";
    lanhost = {
      networking.firewall.enable = false;
      virtualisation.vlans = [ 2 ];
      virtualisation.memorySize = 768;
      networking.interfaces.eth1.ipv4.addresses = [{ address = "10.100.0.2"; prefixLength = 24; }];
      networking.defaultGateway = { address = "10.100.0.1"; interface = "eth1"; };
      environment.systemPackages = [ pkgs.nftables pkgs.curl pkgs.python3 ];
      systemd.services = web 8080 // web 8081 // counters // {
        iperf3 = {
          wantedBy = [ "multi-user.target" ];
          after = [ "network.target" ];
          serviceConfig.ExecStart = "${pkgs.iperf3}/bin/iperf3 -s";
        };
      };
    };
  };
  testScript = ''
    import json
    import re
    import shlex
    import time
    import tomllib

    start_all()
    fw.wait_for_unit("multi-user.target")
    for unit in ("sentinel-boot.service", "velstra.service", "session-counters.service"):
        fw.wait_for_unit(unit)
    for person in (one, two):
        person.wait_for_unit("web-7001.service")
        person.succeed("ip link set eth2 up")
        person.wait_until_succeeds("ping -c1 -W2 10.0.0.1", timeout=30)
    lanhost.wait_for_unit("web-8081.service")
    lanhost.wait_for_unit("session-counters.service")
    fw.succeed("ip link set eth3 up")
    fw.wait_until_succeeds("curl -fsS --max-time 2 http://10.100.0.2:8080/", timeout=60)

    def configure(*lines):
        script = ("printf '%s\\n' " + " ".join(shlex.quote(line) for line in lines)
                  + " commit save exit | sentinel configure 2>&1")
        output = fw.succeed("su admin -c " + shlex.quote(script))
        assert "commit ok" in output, output
        return output

    def rule(name, **fields):
        return [f"set firewall rule {name} {field.strip('_').replace('_', '-')} {value}" for field, value in fields.items()]

    configure(
        "set pki ca vpn-ca common-name vpn-ca",
        "set pki certificate vpn-server ca vpn-ca",
        "set pki certificate vpn-server common-name fw",
        "set pki certificate vpn-server subject-alt-name IP:10.0.0.1",
        "set pki certificate vpn-server usage server",
        "set interface eth1 zone wan",
        "set interface eth2 zone lan",
        "set firewall zone wan default-action accept",
        *rule("people-web", from_="people", proto="tcp", port="8080", action="accept"),
        *rule("people-box", from_="people", proto="tcp", port="9090", action="accept"),
        *rule("people-udp", from_="people", proto="udp", port="${accepted}", action="accept"),
        *rule("people-iperf", from_="people", proto="tcp", port="5201", action="accept"),
        "set firewall group user-group staff user two",
        *rule("staff-vpn", from_="people", source_group="staff", proto="udp", port="${staff}", action="accept"),
        *rule("staff-pppoe", from_="people", source="10.90.0.50/32", proto="udp", port="${staff}", action="accept"),
        *rule("to-people", from_="lan", to="people", proto="tcp", port="7000", action="accept"),
        "set vpn openconnect certificate vpn-server",
        "set vpn openconnect pool 10.99.0.0/24",
        "set vpn openconnect zone people",
        "set vpn openconnect user one password secret",
        "set vpn openconnect user two password secret",
        "set services pppoe-server interface eth3",
        "set services pppoe-server local-address 10.90.0.1",
        "set services pppoe-server pool-start 10.90.0.100",
        "set services pppoe-server max-sessions 2",
        "set services pppoe-server zone people",
        "set services pppoe-server user one password secret",
        "set services pppoe-server user two password secret",
        "set services pppoe-server user two address 10.90.0.50",
        "set services pppoe-server user three password secret",
    )
    fw.wait_for_unit("ocserv.service")
    fw.wait_for_unit("sentinel-pppoe-server.service")
    print(fw.succeed("sentinel show firewall zones 2>&1 || true"))
    # Every address a link gets from here on, also one it holds for a moment only.
    fw.succeed("ip -o monitor address >/tmp/addresses 2>&1 &")

    crt = "/var/lib/sentinel/pki/certs/vpn-server/cert.crt"
    fw.wait_until_succeeds(f"test -f {crt}", timeout=30)
    pin = fw.succeed(
        f"openssl x509 -in {crt} -pubkey -noout | openssl pkey -pubin -outform der "
        "| openssl dgst -sha256 -binary | openssl base64"
    ).strip()

    class OpenConnect:
        setting = "vpn openconnect"
        links = ["vpn00", "vpn01"]
        box = "10.99.0.1"
        program = "openconnect"

        def command(self, user, link):
            return (f"printf '{user}\\nsecret\\n' | openconnect --no-dtls --interface {link} "
                    f"--script ${tunnelScript} --servercert pin-sha256:{pin} https://10.0.0.1:443")

    class Pppoe:
        setting = "services pppoe-server"
        links = ["sub0", "sub1"]
        box = "10.90.0.1"
        program = "pppd"

        def command(self, user, link):
            return (f"pppd plugin pppoe.so nic-eth2 user {user} password secret noauth nodetach "
                    f"noipdefault nodefaultroute ifname {link}")

    def start(person, server, user=None, link="session"):
        """Dial, and send from the moment there is a link."""
        user = user or person.name
        if link == "session":
            person.succeed(f"python3 ${sender} session 10.100.0.2 {server.box} >/dev/null 2>&1 & echo $! >/tmp/sender")
        person.succeed(f"({server.command(user, link)}) >/tmp/{link}.log 2>&1 & sleep 1; true")

    def up(person, server, link="session"):
        try:
            person.wait_until_succeeds(f"ip -4 addr show dev {link} | grep -q 'inet '", timeout=60)
        except Exception:
            print(person.execute(f"cat /tmp/{link}.log")[1])
            print(fw.execute("journalctl -b -u ocserv -u sentinel-pppoe-server -t pppd --no-pager | tail -n 80")[1])
            raise
        # For the answers to connections from the other side.
        person.succeed(f"ip route replace 10.100.0.0/24 dev {link}")
        line = person.succeed(f"ip -4 -o addr show dev {link}")
        return line.split("inet ")[1].split()[0].split("/")[0]

    def dial(person, server):
        start(person, server)
        return up(person, server)

    def hang_up(person, server):
        person.execute(f"pkill -INT -x {server.program}")
        person.wait_until_fails(f"pgrep -x {server.program}", timeout=30)
        person.execute("kill $(cat /tmp/sender)")

    def gone(link):
        fw.wait_until_fails(f"ip link show {link}", timeout=60)

    def counted(machine, name):
        table = json.loads(machine.succeed(f"nft -j list counter ip sessions {name}"))
        return next(o["counter"]["packets"] for o in table["nftables"] if "counter" in o)

    def nothing_refused_got_through():
        got = {m.name: counted(m, "refused") for m in (fw, lanhost)}
        assert got == {"fw": 0, "lanhost": 0}, f"refused packets that got through: {got}"

    def accepted_ones_do(machines=None):
        for machine in machines or (fw, lanhost):
            before = counted(machine, "accepted")
            for _ in range(30):
                time.sleep(1)
                if counted(machine, "accepted") > before:
                    break
            else:
                raise Exception(f"{machine.name}: no accepted packet arrives, so the counters show nothing")

    def get(host, port):
        return f"curl -fsS --interface session --connect-timeout 3 --max-time 5 http://{host}:{port}/"

    def statistic(name):
        said = fw.wait_until_succeeds(f"sentinel show firewall statistics | grep -w {name}", timeout=60)
        return int(said.split()[-1])

    def spoofed():
        return statistic("dropped_spoofed")

    def forge(person, server, source):
        for target in ("10.100.0.2", server.box):
            for port in ("${accepted}", "${staff}"):
                person.succeed(f"for i in 1 2 3; do python3 ${forge} session {source} {target} {port}; done")

    def forged():
        return {m.name: counted(m, "forged") for m in (fw, lanhost)}

    def megabits(person, *options):
        said = person.succeed("iperf3 -J -t 5 -c 10.100.0.2 --bind-dev session " + " ".join(options), timeout=60)
        return json.loads(said)["end"]["sum_received"]["bits_per_second"] / 1e6

    def reaches_what_its_zone_accepts(person, server):
        person.wait_until_succeeds(get("10.100.0.2", 8080), timeout=30)
        person.succeed(get(server.box, 9090))
        person.fail(get("10.100.0.2", 8081))
        person.fail(get(server.box, 9091))

    for server in (OpenConnect(), Pppoe()):
        first, second = server.links

        with subtest(f"{server.setting}: a session has the rules of its zone from its first packet"):
            address = dial(one, server)
            fw.succeed(f"ip link show {first}")
            reaches_what_its_zone_accepts(one, server)
            accepted_ones_do()
            nothing_refused_got_through()

        with subtest(f"{server.setting}: a rule to the zone reaches the session"):
            lan = "curl -fsS --connect-timeout 3 --max-time 5"
            lanhost.succeed(f"{lan} http://{address}:7000/")
            lanhost.fail(f"{lan} http://{address}:7001/")

        with subtest(f"{server.setting}: the same for a second one next to it"):
            dial(two, server)
            fw.succeed(f"ip link show {second}")
            reaches_what_its_zone_accepts(two, server)
            reaches_what_its_zone_accepts(one, server)
            nothing_refused_got_through()
            for link in server.links:
                held = json.loads(fw.succeed(f"ip -j addr show dev {link}"))[0]["addr_info"]
                assert [a["local"] for a in held] == [server.box], held

        with subtest(f"{server.setting}: a session sends from its own address only"):
            held = {p.name: up(p, server) for p in (one, two)}
            before, refused = forged(), spoofed()
            # Of the other session, of the LAN, of the appliance, of nobody.
            sources = (held["two"], "10.100.0.7", server.box, "192.0.2.7")
            for source in sources:
                forge(one, server, source)
            fw.wait_until_succeeds(
                "test $(sentinel show firewall statistics | awk '/dropped_spoofed/ {print $NF}') "
                f"-ge {refused + 12 * len(sources)}",
                timeout=30,
            )
            assert forged() == before, f"{before}, then {forged()}"
            # The same packets are accepted from the session that has the address.
            forge(two, server, held["two"])
            for machine in (fw, lanhost):
                machine.wait_until_succeeds(
                    f"nft list counter ip sessions forged | grep -q 'packets {before[machine.name] + 6} '",
                    timeout=20,
                )

        if server.program == "pppd":
            with subtest("a network behind a subscriber, routed to its fixed address"):
                two.succeed("ip addr add 192.168.77.1/32 dev lo")
                there = "curl -fsS --connect-timeout 3 --max-time 5 http://192.168.77.1:7000/"
                lanhost.fail(there)
                configure(
                    "set protocols static 192.168.77.0/24 via 10.90.0.50",
                    *rule("to-network", from_="lan", destination="192.168.77.0/24", proto="tcp", port="7000", action="accept"),
                )
                lanhost.wait_until_succeeds(there, timeout=60)
                hang_up(two, server)
                gone(second)
                dial(two, server)
                lanhost.wait_until_succeeds(there, timeout=60)
                nothing_refused_got_through()

        with subtest(f"{server.setting}: no IPv6 from a session"):
            # Else the kernel does not answer the question where a source is.
            for family in ("ipv4", "ipv6"):
                assert fw.succeed(f"cat /proc/sys/net/{family}/conf/{first}/forwarding").strip() == "1"
            fw.succeed("ip -6 addr replace fd00:90::1/64 dev eth2 nodad")
            refused = spoofed()
            # The firewall does not look at the source of link-local ones.
            for source in ("fd00:90::7", "fe80::7"):
                one.succeed(f"for i in 1 2 3; do python3 ${forge6} session {source} fd00:90::1 ${accepted}; done")
            fw.wait_until_succeeds(
                "test $(sentinel show firewall statistics | awk '/dropped_spoofed/ {print $NF}') "
                f"-ge {refused + 3}",
                timeout=30,
            )
            assert fw.succeed(f"cat /proc/sys/net/ipv6/conf/{first}/disable_ipv6").strip() == "1"
            fw.succeed("nft list counter ip6 sessions forged | grep -q 'packets 0 '")
            fw.succeed("ip -6 addr del fd00:90::1/64 dev eth2")

        with subtest(f"{server.setting}: every packet of a transfer passes that check"):
            refused = spoofed()
            speed = {"up": megabits(one), "down": megabits(one, "-R")}
            print(f"SPEED {server.setting}: {speed}")
            # Not a measurement: a stalled transfer shows as next to nothing.
            assert min(speed.values()) > 2, speed
            assert spoofed() == refused, "packets of the transfer count as forged"

        with subtest(f"{server.setting}: a new session on a link name that was used before"):
            hang_up(one, server)
            gone(first)
            dial(one, server)
            fw.succeed(f"ip link show {first}")
            reaches_what_its_zone_accepts(one, server)
            nothing_refused_got_through()

        if server.program == "pppd":
            with subtest("a session over the limit is refused"):
                start(one, server, user="three", link="extra")
                time.sleep(30)
                one.fail("ip -4 addr show dev extra | grep -q 'inet '")
                one.execute("pkill -f 'ifname extra'")

        with subtest(f"{server.setting}: open sessions stay filtered over a restart of the agent"):
            fw.succeed("systemctl restart velstra.service")
            fw.wait_until_succeeds(f"sentinel await-session {first} && sentinel await-session {second}", timeout=90)
            reaches_what_its_zone_accepts(one, server)
            reaches_what_its_zone_accepts(two, server)
            nothing_refused_got_through()
        hang_up(one, server)
        hang_up(two, server)
        gone(first)
        gone(second)

        with subtest(f"{server.setting}: no session without the firewall"):
            fw.succeed("systemctl stop velstra.service")
            start(one, server)
            fw.wait_until_succeeds(
                f"journalctl -b --no-pager | grep -qF '{first}: session refused, the firewall is not active'",
                timeout=60,
            )
            hang_up(one, server)
            one.fail("ip -4 addr show dev session | grep -q 'inet '")
            nothing_refused_got_through()
            gone(first)
            fw.succeed("systemctl start velstra.service")
            fw.wait_until_succeeds("journalctl -b -u velstra --no-pager | tail -n 40 | grep -qF 'Velstra is live.'", timeout=90)
            dial(one, server)
            reaches_what_its_zone_accepts(one, server)
            hang_up(one, server)
            gone(first)

        with subtest(f"{server.setting}: without a zone the default action of the firewall holds"):
            said = configure(f"delete {server.setting} zone")
            assert f"{server.setting}: it has no zone" in said and "It is `drop`" in said, said
            dial(one, server)
            fw.succeed(f"sentinel await-session {first}")
            for host, port in (("10.100.0.2", 8080), (server.box, 9090)):
                one.fail(get(host, port))
            nothing_refused_got_through()
            hang_up(one, server)
            gone(first)
            said = configure(f"set {server.setting} zone people")
            assert "it has no zone" not in said, said

    with subtest("a login brings no address that the firewall did not know before"):
        config = tomllib.loads(fw.succeed("cat /run/sentinel/velstra.toml"))
        assert config["virtual_addresses"] == ["10.90.0.1", "10.99.0.1"], config["virtual_addresses"]
        seen = {}
        for line in fw.succeed("cat /tmp/addresses").splitlines():
            found = re.search(r"\d+: ((?:vpn0|sub)\d+)\s+inet6? ([^ /]+)", line)
            if found:
                seen.setdefault(found[1], set()).add(found[2])
        openconnect, pppoe = {"10.99.0.1"}, {"10.90.0.1"}
        assert seen == {"vpn00": openconnect, "vpn01": openconnect, "sub0": pppoe, "sub1": pppoe}, seen

    with subtest("on a box with EVPN, also without a zone"):
        configure(
            "delete vpn openconnect zone",
            "set protocols router-id 10.100.0.1",
            "set protocols bgp local-as 65001",
            "set evpn vtep-ip 10.100.0.1",
            "set evpn underlay-interface eth2",
            "set evpn encapsulation vxlan",
            "set evpn instance tenant evi 100",
            "set evpn instance tenant vni 10100",
            "set evpn instance tenant rt-import rt:65001:100",
            "set evpn instance tenant rt-export rt:65001:100",
        )
        server = OpenConnect()
        dial(one, server)
        fw.succeed(f"sentinel await-session {server.links[0]}")
        # The other box of the tunnel, as if it had announced an address.
        fw.succeed("bpftool map update name VTEP_PEERS key 10 100 0 2 value 1")
        # A packet of the tunnel, for a segment that is not here: whoever is believed
        # to be the other box is told apart by the counter it ends in.
        packet = "0800000000abcd00" + "ff" * 6 + "020000000001" + "0800" + "00" * 46
        def tunnel(machine, link):
            before = [statistic(f"overlay_drop_{why}") for why in ("vni", "untrusted")]
            machine.succeed(f"for i in 1 2 3; do python3 ${forge} {link} 10.100.0.2 10.100.0.1 4789 {packet}; done")
            time.sleep(8)
            after = [statistic(f"overlay_drop_{why}") for why in ("vni", "untrusted")]
            return [now - then for now, then in zip(after, before)]
        assert (got := tunnel(lanhost, "eth1")) == [3, 0], got
        assert (got := tunnel(one, "session")) == [0, 3], got
        assert statistic("overlay_decap") == 0
        hang_up(one, server)
        gone(server.links[0])
        configure("delete evpn", "delete protocols bgp", "set vpn openconnect zone people")

    with subtest("no PPPoE session if pppd would skip the script that waits"):
        script = "/etc/sentinel/pppoe-session-pre-up"
        fw.succeed(f"chown nobody {script}")
        start(one, Pppoe())
        fw.wait_until_succeeds(f"journalctl -b --no-pager | grep -qF '{script} is missing or not owned by root'", timeout=60)
        hang_up(one, Pppoe())
        fw.fail("ip -o link | grep -E ' sub[0-9]+:'")
        fw.succeed(f"chown root {script}")

    with subtest("the counters would have seen a packet that gets through"):
        configure(*rule("people-udp-too", from_="people", proto="udp", port="${refused}", action="accept"))
        server = Pppoe()
        dial(one, server)
        for machine in (fw, lanhost):
            machine.wait_until_succeeds(
                "nft list counter ip sessions refused | grep -q 'packets [1-9]'", timeout=60
            )
    print("SESSION_ZONES_PASS", flush=True)
  '';
}
