# A PPPoE line that reconnects gets a new network device each time, and that
# device may carry traffic only once the data plane has its programs on it.
#
# The concentrator sends two UDP ports into every session it has, a few hundred
# times a second: 9998, which a rule accepts, proves that the packets arrive,
# and 9999, which no rule accepts, must never arrive. Both go to the appliance
# over IPv4 and IPv6 and through it to a host on the LAN.
{ pkgs, self }:
let
  lib = pkgs.lib;
  python = "${pkgs.python3}/bin/python3";

  # Raw packets, so that sending needs no address and no route on the session.
  sender = pkgs.writeText "sender.py" ''
    import os, socket, struct, time

    def total(data):
        data += b"\0" * (len(data) % 2)
        value = sum(struct.unpack(f"!{len(data) // 2}H", data))
        while value >> 16:
            value = (value & 0xFFFF) + (value >> 16)
        return ~value & 0xFFFF

    def v4(destination, port):
        udp = struct.pack("!4H", 9000, port, 12, 0) + b"ping"
        head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0)
        head += socket.inet_aton("10.0.0.1") + socket.inet_aton(destination)
        return socket.htons(0x0800), head[:10] + struct.pack("!H", total(head)) + head[12:] + udp

    def v6(destination, port):
        ends = socket.inet_pton(socket.AF_INET6, "2001:db8:9::1") + socket.inet_pton(socket.AF_INET6, destination)
        udp = struct.pack("!4H", 9000, port, 12, 0) + b"ping"
        check = total(ends + struct.pack("!II", len(udp), 17) + udp) or 0xFFFF
        udp = udp[:6] + struct.pack("!H", check) + udp[8:]
        return socket.htons(0x86DD), struct.pack("!IHBB", 6 << 28, len(udp), 17, 64) + ends + udp

    packets = [
        packet
        for port in (9998, 9999)
        for packet in (v4("10.1.0.1", port), v4("10.1.0.2", port), v6("2001:db8:1::1", port), v6("2001:db8:1::2", port))
    ]
    raw = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM)
    while True:
        for link in os.listdir("/sys/class/net"):
            if link.startswith("ppp"):
                for protocol, packet in packets:
                    try:
                        raw.sendto(packet, (link, socket.ntohs(protocol)))
                    except OSError:
                        pass
        time.sleep(0.003)
  '';

  # One line per packet: time, port, address family.
  receiver = pkgs.writeText "receiver.py" ''
    import select, socket, time

    sockets = {}
    for port in (9998, 9999):
        for family, any_address in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
            s = socket.socket(family, socket.SOCK_DGRAM)
            if family == socket.AF_INET6:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            s.bind((any_address, port))
            sockets[s] = f"{port} {'v4' if family == socket.AF_INET else 'v6'}"
    # Appending, because the test empties the file in between.
    with open("/run/received", "a", buffering=1) as log:
        while True:
            for s in select.select(list(sockets), [], [])[0]:
                s.recv(100)
                log.write(f"{time.time():.3f} {sockets[s]}\n")
  '';
  service = script: {
    wantedBy = [ "multi-user.target" ];
    serviceConfig.ExecStart = "${python} ${script}";
  };
in
pkgs.testers.runNixOSTest {
  name = "sentinel-pppoe-reconnect";
  globalTimeout = 1500;
  nodes = {
    fw = {
      imports = [ self.nixosModules.sentinel ];
      virtualisation.vlans = [ 1 2 3 ];
      virtualisation.memorySize = 2048;
      networking.firewall.enable = lib.mkForce false;
      systemd.services.receiver = service receiver;
      services.velstra.interface = lib.mkForce "eth1";
      services.velstra.appliance = lib.mkForce ((pkgs.formats.toml { }).generate "pppoe-reconnect.toml" {
        system.hostname = "pppoe-reconnect";
        interface = [
          { name = "eth1"; zone = "lan"; address = "10.1.0.1/24"; address6 = "2001:db8:1::1/64"; }
          { name = "eth2"; }
          { name = "eth3"; zone = "lan"; address = "10.3.0.1/24"; }
          {
            name = "ppp0";
            type = "pppoe";
            parent = "eth2";
            zone = "wan";
            pppoe = { username = "testuser"; password = "testpass"; };
          }
        ];
        zone = { lan = { }; wan = { }; };
        firewall = { default_action = "drop"; stateful = true; };
        rule = [
          { name = "counted"; from = "wan"; proto = "udp"; port = "9998"; action = "accept"; }
        ];
      });
    };
    lan = {
      virtualisation.vlans = [ 1 ];
      virtualisation.memorySize = 512;
      networking.firewall.enable = false;
      networking.useDHCP = false;
      networking.interfaces.eth1.ipv4.addresses = [ { address = "10.1.0.2"; prefixLength = 24; } ];
      networking.interfaces.eth1.ipv6.addresses = [ { address = "2001:db8:1::2"; prefixLength = 64; } ];
      networking.defaultGateway = "10.1.0.1";
      systemd.services.receiver = service receiver;
    };
    concentrator = {
      virtualisation.vlans = [ 2 ];
      virtualisation.memorySize = 512;
      networking.firewall.enable = false;
      networking.useDHCP = false;
      environment.etc."ppp/pppoe-server-options".text = ''
        require-chap
        +ipv6
        lcp-echo-interval 10
        lcp-echo-failure 2
      '';
      environment.etc."ppp/chap-secrets" = {
        mode = "0600";
        text = ''"testuser" * "testpass" *'' + "\n";
      };
      systemd.services.sender = service sender;
      systemd.services.pppoe-server = {
        wantedBy = [ "multi-user.target" ];
        path = [ pkgs.ppp pkgs.rp-pppoe ];
        serviceConfig = {
          ExecStartPre = "${pkgs.iproute2}/bin/ip link set eth1 up";
          ExecStart =
            "${pkgs.rp-pppoe}/bin/pppoe-server -F -I eth1 -L 10.0.0.1 -R 10.0.0.100 -N 60 "
            + "-O /etc/ppp/pppoe-server-options";
        };
      };
    };
  };
  testScript = ''
    SESSION = "sentinel-pppoe@ppp0.service"
    REDIALS = 20
    EVERYWHERE = [(node, family) for node in (fw, lan) for family in ("v4", "v6")]
    problems = []

    def check(what):
        """Nothing that no rule accepts has arrived since the last look."""
        for node in (fw, lan):
            found = node.succeed("grep -a ' 9999 ' /run/received || true").splitlines()
            if found:
                problems.append(f"{what}: {len(found)} packets reached {node.name}, {found[0]} to {found[-1]}")
                print(problems[-1])
            node.succeed("truncate -s 0 /run/received")

    def dialled(timeout=90, before=""):
        """Wait for a ppp0 other than `before` with an address; the seconds it took."""
        return float(fw.succeed(
            "start=$(date +%s.%N); "
            f"until i=$(cat /sys/class/net/ppp0/ifindex 2>/dev/null) && [ \"$i\" != '{before}' ] "
            "&& ip -4 -o address show dev ppp0 2>/dev/null | grep -q 'inet 10[.]'; do sleep 0.05; done; "
            "echo \"$(date +%s.%N) - $start\" | ${pkgs.bc}/bin/bc",
            timeout=timeout,
        ))

    def answers():
        """Wait until the data plane is through with its start."""
        fw.wait_until_succeeds("sentinel agent-query status", timeout=60)

    def journal(node, options, text):
        """When the journal of this boot says `text`, in seconds."""
        lines = node.succeed(f"journalctl -b {options} -o short-unix --no-pager | grep '{text}' || true")
        return [float(line.split()[0]) for line in lines.splitlines()]

    def logins():
        return len(journal(concentrator, "", "Peer testuser authenticated with CHAP"))

    def truncate():
        for node in (fw, lan):
            node.succeed("truncate -s 0 /run/received")

    def hang_up():
        """End the session as a lost line does; pppd dials again by itself."""
        before = fw.succeed("cat /sys/class/net/ppp0/ifindex").strip()
        fw.succeed(f"systemctl kill --kill-whom=main -s HUP {SESSION}")
        return before

    start_all()
    for node in (concentrator, lan, fw):
        node.wait_for_unit("multi-user.target")
    fw.wait_for_unit("velstra.service")

    with subtest("the accepted port arrives everywhere, the other one nowhere"):
        dialled()
        # pppd goes on without a word if its script is missing.
        scripts = fw.succeed("sed -n 's/^net-.*-script //p' /run/sentinel/ppp/peers/ppp0").split()
        assert len(scripts) == 2, scripts
        for script in scripts:
            fw.succeed(f"test -x {script}")
        assert logins() > 0, "the log of the concentrator names no login"
        assert not journal(fw, "", "ordering cycle"), "the boot has an ordering cycle"
        for node, family in EVERYWHERE:
            node.wait_until_succeeds(f"grep -q ' 9998 {family}$' /run/received", timeout=60)
        check("first session")

    with subtest("reconnects"):
        times = []
        for number in range(REDIALS):
            times.append(dialled(before=hang_up()))
            for node, family in EVERYWHERE:
                node.wait_until_succeeds(f"grep -q ' 9998 {family}$' /run/received", timeout=30)
            check(f"reconnect {number + 1}")
        print("seconds to an address:", " ".join(f"{t:.1f}" for t in sorted(times)))
        link = fw.succeed("ip link show ppp0; ip -4 route show default")
        assert "mtu 1492" in link and "default" in link and "dev ppp0" in link, link

    with subtest("a zoned link somebody took down stays down when the line reconnects"):
        fw.succeed("ip link set eth3 down")
        dialled(before=hang_up())
        fw.sleep(5)
        state = fw.succeed("ip -br link show eth3")
        if "UP" in state:
            problems.append(f"the reconnect raised a link: {state}")
        fw.succeed("ip link set eth3 up")

    with subtest("the data plane is asked and reloaded over and over during a reconnect"):
        fw.succeed(
            "systemd-run -E PATH=$PATH --unit=asking bash -c 'while :; do sentinel agent-query reconcile-links; "
            "sentinel agent-query reload; done'"
        )
        dialled(before=hang_up())
        link = fw.succeed("cat /sys/class/net/ppp0/ifindex")
        fw.sleep(10)
        fw.succeed("systemctl stop asking.service; journalctl -u asking.service | grep ok >/dev/null")
        if fw.succeed("cat /sys/class/net/ppp0/ifindex") != link:
            problems.append("asking: the session did not last")
        fw.wait_until_succeeds("grep -q ' 9998 v4$' /run/received", timeout=30)
        check("asking")

    for late in (False, True):
        with subtest(f"the data plane restarts, reconnect {'during' if late else 'before'} it"):
            restart = "systemctl restart --no-block velstra.service"
            if late:
                # The script waits while no agent answers yet.
                fw.succeed(restart)
            before = hang_up()
            if not late:
                fw.succeed(restart)
            print("seconds to an address:", dialled(before=before))
            fw.wait_until_succeeds("grep -q ' 9998 v4$' /run/received", timeout=60)
            check("restart")
            answers()

    with subtest("a session from before an update is dialled again once"):
        fw.succeed(f"sed -i '/^net-.*-script /d' /run/sentinel/ppp/peers/ppp0; systemctl restart {SESSION}")
        dialled()
        for number, expected in ((1, True), (2, False)):
            before = fw.succeed("cat /sys/class/net/ppp0/ifindex").strip()
            took = float(fw.succeed(
                "start=$(date +%s.%N); "
                f"printf '%s\\n' 'set interface eth1 description run{number}' commit exit | sentinel configure >&2; "
                "echo \"$(date +%s.%N) - $start\" | ${pkgs.bc}/bin/bc"
            ))
            print("seconds for the commit:", took)
            fw.sleep(8)
            dialled()
            again = fw.succeed("cat /sys/class/net/ppp0/ifindex").strip() != before
            if again != expected:
                problems.append(f"commit {number}: dialled again: {again}")
        # The session without the script is the one under test above.
        truncate()

    fw.succeed("systemd-run -E PATH=$PATH --unit=links bash -c 'exec ip -o monitor link >/run/links'")

    def lose_line():
        """hang_up(), with a new log of the links."""
        fw.succeed("truncate -s 0 /run/links")
        return hang_up()

    def never_raised(what, before):
        """There were links after the lost one, number `before`, and none was up."""
        lines = fw.succeed("grep -a 'ppp0: <' /run/links").splitlines()
        later = [line for line in lines if f"{before}: ppp0:" not in line]
        assert later, f"{what}: no later link in the log"
        raised = [line for line in later if "UP" in line.split("<")[1].split(">")[0].split(",")]
        if raised:
            problems.append(f"{what}: ppp0 was raised: {raised[0]}")

    with subtest("a data plane that runs but does not hook the link"):
        fw.succeed(
            "cp /run/sentinel/velstra.toml /run/agent.toml; "
            "sed -i 's/\"ppp0\"/\"ppp9\"/' /run/sentinel/velstra.toml; sentinel agent-query reload | grep -q ok"
        )
        already = logins()
        lost = lose_line()
        fw.sleep(90)
        check("not hooked")
        if logins() != already:
            problems.append(f"not hooked: {logins() - already} logins at the provider")
        # As an operator, who may not read what only root may.
        shown = fw.succeed("su admin -c 'sentinel show interfaces'")
        if "ppp0: held: waiting for datapath" not in shown:
            problems.append(f"not hooked: show interfaces does not say so: {shown}")
        never_raised("not hooked", lost)
        gave_up = journal(fw, f"-u {SESSION}", "The line stays down until")
        calls = journal(fw, f"-u {SESSION}", "Using interface")
        pauses = [min((call - end for call in calls if call > end), default=None) for end in gave_up]
        print("seconds to the next call:", pauses)
        # The last try may still be open.
        pauses = [pause for pause in pauses if pause is not None]
        if len(pauses) < 2 or pauses[0] < 5 or pauses[1] < 10:
            problems.append(f"not hooked: seconds to the next call: {pauses}")
        fw.succeed("cp /run/agent.toml /run/sentinel/velstra.toml; sentinel agent-query reload | grep -q ok")
        print("seconds to an address:", dialled())
        fw.wait_until_succeeds("grep -q ' 9998 v4$' /run/received", timeout=60)
        check("hooked again")

    with subtest("without the data plane the line is not dialled"):
        fw.succeed("systemctl stop velstra.service")
        already = logins()
        waits = len(journal(fw, f"-u {SESSION}", "stays down until the firewall runs"))
        lost = lose_line()
        fw.wait_until_succeeds(
            f"[ $(journalctl -b -u {SESSION} | grep -c 'stays down until the firewall runs') -gt {waits} ]", timeout=90
        )
        # A start of the unit, as a commit or a boot does it: nobody waits.
        took = float(fw.succeed(
            f"start=$(date +%s.%N); systemctl restart {SESSION} >&2; "
            "echo \"$(date +%s.%N) - $start\" | ${pkgs.bc}/bin/bc"
        ))
        print("seconds for the start:", took)
        if took > 5:
            problems.append(f"no data plane: the start of the unit took {took:.1f} s")
        fw.sleep(40)
        if logins() != already:
            problems.append(f"no data plane: {logins() - already} logins at the provider")
        check("no data plane")
        never_raised("no data plane", lost)
        print(fw.succeed(f"journalctl -b -u {SESSION} --no-pager -n 40; cat /run/links"))
        fw.succeed("systemctl start velstra.service")
        print("seconds to an address after its start:", dialled())
        answers()
        fw.wait_until_succeeds("grep -q ' 9998 v4$' /run/received", timeout=60)
        check("data plane back")

    with subtest("a session whose script is missing is not dialled"):
        already = logins()
        fw.succeed(
            "cp -p /run/sentinel/ppp/peers/ppp0 /run/peer; "
            "sed -i 's#^net-init-script .*#net-init-script /etc/sentinel/gone#' /run/sentinel/ppp/peers/ppp0; "
            f"systemctl restart {SESSION}"
        )
        fw.sleep(15)
        if logins() != already:
            problems.append("missing script: the line was dialled")
        if not journal(fw, f"-u {SESSION}", "/etc/sentinel/gone is missing or not owned by root; the line stays down"):
            problems.append("missing script: the journal does not say so")
        fw.succeed(f"cp -p /run/peer /run/sentinel/ppp/peers/ppp0; systemctl restart {SESSION}")
        dialled()

    def configure(*lines):
        commands = " ".join(f"'{line}'" for line in (*lines, "commit", "exit"))
        fw.succeed(f"printf '%s\\n' {commands} | sentinel configure >&2")

    with subtest("a session without a zone does not wait for the data plane"):
        # What flows without a zone is no part of the next case.
        concentrator.succeed("systemctl stop sender.service")
        configure("delete firewall rule counted", "delete interface ppp0 zone")
        fw.succeed("systemctl stop velstra.service")
        print("seconds to an address without a zone:", dialled(before=hang_up(), timeout=30))
        fw.succeed("systemctl start velstra.service")
        answers()

    with subtest("a zone for a line that is up"):
        before = fw.succeed("cat /sys/class/net/ppp0/ifindex").strip()
        truncate()
        configure(
            "set interface ppp0 zone wan",
            "set firewall rule counted from wan", "set firewall rule counted proto udp",
            "set firewall rule counted port 9998", "set firewall rule counted action accept",
        )
        # Not earlier: until the commit the line had no filter.
        concentrator.succeed("systemctl start sender.service")
        dialled(before=before)
        fw.wait_until_succeeds("grep -q ' 9998 v4$' /run/received", timeout=60)
        fw.sleep(5)
        check("zone added")

    with subtest("a line whose name has a dot"):
        concentrator.succeed("systemctl stop sender.service")
        configure(
            "delete interface ppp0", "set interface ppp0.7 type pppoe", "set interface ppp0.7 parent eth2",
            "set interface ppp0.7 zone wan", "set interface ppp0.7 pppoe username testuser",
            "set interface ppp0.7 pppoe password testpass",
        )
        truncate()
        concentrator.succeed("systemctl start sender.service")
        fw.wait_until_succeeds("ip -4 -o address show dev ppp0.7 | grep -q 'inet 10[.]'", timeout=60)
        fw.wait_until_succeeds("grep -q ' 9998 v4$' /run/received", timeout=60)
        fw.sleep(5)
        check("name with a dot")

    assert not problems, "\n".join(problems)
  '';
}
