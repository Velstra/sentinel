# A network card that takes VLAN tags off (`rxvlan`), as a trunk: the parent has
# a zone that accepts everything, the VLAN on it one that accepts one port.
#
# With the tag gone, the data plane takes the VLAN's packets for the parent's and
# routes them to the LAN. So Sentinel has to switch `rxvlan` off, at the commit
# that adds the first VLAN and at the next boot. The emulated card (igb) takes the
# tags off as the real one does, and runs XDP in its driver.
#
# The host behind the trunk sends UDP to a host on the LAN all the time, without a
# tag and with one: 9998 is accepted from both zones, 9999 from the parent's only
# and 9997 from the VLAN's only. The host on the LAN also opens a connection to
# the one in the VLAN (TCP 9996). What leaves over the VLAN passes the hooks of
# both interfaces, and the answer has to be let in.
#
# With `bond` the parent is a bond. The setting belongs on its members then, and on
# one that joins later before it carries anything.
{ pkgs, self, bond ? false }:
let
  parent = if bond then "bond0" else "eth2";
  lib = pkgs.lib;
  python = "${pkgs.python3}/bin/python3";
  # A cable of its own between the two cards; the test network has virtio only.
  # The virtual functions of a card take two slots, 16 further on. The upper ones
  # have to be free of the USB controller of the machine (0x1d).
  card = id: slot: mac: [
    "-netdev socket,id=${id},mcast=230.0.0.1:12020,localaddr=127.0.0.1"
    "-device igb,netdev=${id},mac=${mac},addr=${slot}"
  ];

  sender = pkgs.writeText "sender.py" ''
    import socket, time

    flows = []
    for source in ("10.2.0.2", "10.20.0.2"):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((source, 0))
        flows += [(s, port) for port in (9997, 9998, 9999)]
    while True:
        for s, port in flows:
            try:
                s.sendto(b"ping", ("10.1.0.2", port))
            except OSError:
                pass
        time.sleep(0.01)
  '';
  receiver = pkgs.writeText "receiver.py" ''
    import select, socket

    sockets = {}
    for port in (9997, 9998, 9999):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("0.0.0.0", port))
        sockets[s] = port
    # Appending, because the test empties the file in between.
    with open("/run/received", "a", buffering=1) as log:
        while True:
            for s in select.select(list(sockets), [], [])[0]:
                log.write(f"{sockets[s]} {s.recvfrom(100)[1][0]}\n")
  '';
  answerer = pkgs.writeText "answerer.py" ''
    import socket

    server = socket.create_server(("0.0.0.0", 9996))
    while True:
        connection, _ = server.accept()
        with connection:
            connection.sendall(b"answer")
  '';
  caller = pkgs.writeText "caller.py" ''
    import socket

    with socket.create_connection(("10.20.0.2", 9996), timeout=10) as connection:
        assert connection.recv(100) == b"answer"
  '';
in
pkgs.testers.runNixOSTest {
  name = "sentinel-vlan-strip" + lib.optionalString bond "-bond";
  globalTimeout = 1200;
  nodes = {
    fw = {
      imports = [ self.nixosModules.sentinel ];
      virtualisation.vlans = [ 1 ];
      virtualisation.memorySize = 2048;
      virtualisation.qemu.options = card "trunk" "0x8" "52:54:00:20:00:01"
        ++ lib.optionals bond (card "second" "0xa" "52:54:00:20:00:03");
      networking.firewall.enable = lib.mkForce false;
      environment.systemPackages = [ pkgs.ethtool ];
      services.velstra.interface = lib.mkForce "eth1";
      services.velstra.appliance = lib.mkForce ((pkgs.formats.toml { }).generate "vlan-strip.toml" {
        system.hostname = "vlan-strip";
        interface = [
          { name = "eth1"; zone = "lan"; address = "10.1.0.1/24"; }
          ({ name = parent; zone = "trunk"; address = "10.2.0.1/24"; }
            // lib.optionalAttrs bond { type = "bond"; bond-mode = "active-backup"; member = [ "eth2" ]; })
        ] ++ lib.optionals bond [ { name = "eth2"; } { name = "eth3"; } ];
        zone = { lan = { }; trunk = { }; guests = { }; };
        firewall = { default_action = "drop"; stateful = true; };
        rule = [
          { name = "trunk"; from = "trunk"; proto = "udp"; port = "9998-9999"; action = "accept"; }
          { name = "lan"; from = "lan"; proto = "tcp"; port = 9996; action = "accept"; }
        ];
      });
    };
    lan = {
      virtualisation.vlans = [ 1 ];
      virtualisation.memorySize = 512;
      networking.firewall.enable = false;
      networking.useDHCP = false;
      networking.interfaces.eth1.ipv4.addresses = [ { address = "10.1.0.2"; prefixLength = 24; } ];
      networking.defaultGateway = "10.1.0.1";
      systemd.services.receiver = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig.ExecStart = "${python} ${receiver}";
      };
    };
    outside = {
      virtualisation.vlans = [ ];
      virtualisation.memorySize = 512;
      virtualisation.qemu.options = card "trunk" "0x8" "52:54:00:20:00:02";
      networking.firewall.enable = false;
      networking.useDHCP = false;
      systemd.services.answerer = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig.ExecStart = "${python} ${answerer}";
      };
      systemd.services.sender = {
        wantedBy = [ "multi-user.target" ];
        path = [ pkgs.iproute2 pkgs.gnugrep pkgs.coreutils ];
        # The card has no fixed name here; each network has its own way out.
        script = ''
          until link=$(grep -l 52:54:00:20:00:02 /sys/class/net/*/address); do sleep 0.2; done
          link=$(basename "$(dirname "$link")")
          ip link set "$link" up
          ip address add 10.2.0.2/24 dev "$link"
          ip link add link "$link" name tagged type vlan id 20
          ip address add 10.20.0.2/24 dev tagged
          ip link set tagged up
          ip rule add from 10.2.0.2 table 2
          ip rule add from 10.20.0.2 table 20
          ip route add 10.1.0.0/24 via 10.2.0.1 table 2
          ip route add 10.1.0.0/24 via 10.20.0.1 table 20
          exec ${python} ${sender}
        '';
      };
    };
  };
  testScript = ''
    TRUNK, GUESTS = "10.2.0.2", "10.20.0.2"
    PARENT, BOND = "${parent}", ${if bond then "True" else "False"}
    cards = ["eth2"]
    problems = []

    def arrives(port, source, timeout=90):
        lan.wait_until_succeeds(f"grep -qx '{port} {source}' /run/received", timeout=timeout)

    def count(port, source):
        return int(lan.succeed(f"grep -cx '{port} {source}' /run/received || true"))

    def strips():
        return [card for card in cards if "rx-vlan-offload: on" in fw.succeed(f"ethtool -k {card}")]

    def configure(*lines):
        commands = " ".join(f"'{line}'" for line in (*lines, "commit", "save", "exit"))
        out = fw.succeed(f"su admin -c \"printf '%s\\n' {commands} | sentinel configure\" 2>&1")
        print(out)
        return out

    def check(what):
        """The VLAN carries traffic both ways, and its own zone judges it."""
        lan.succeed(": > /run/received")
        arrives(9998, GUESTS)
        arrives(9999, TRUNK)
        fw.sleep(5)
        if found := count(9999, GUESTS):
            problems.append(f"{what}: {found} packets of the VLAN passed by the zone of the parent")
        if not count(9997, GUESTS):
            problems.append(f"{what}: the zone of the parent refused what the zone of the VLAN accepts")
        if lan.execute("${python} ${caller}")[0] != 0:
            problems.append(f"{what}: a connection from the LAN into the VLAN gets no answer")
        if found_on := strips():
            problems.append(f"{what}: {found_on} still take the tags off")

    start_all()
    for node in (fw, lan, outside):
        node.wait_for_unit("multi-user.target")

    with subtest("without a VLAN the card is left alone"):
        assert "driver: igb" in fw.succeed("ethtool -i eth2")
        arrives(9999, TRUNK)
        assert strips(), "the emulated card does not take tags off, this test proves nothing"
        mode = fw.succeed(f"ip -details link show {PARENT}")
        assert "xdp" in mode and "xdpgeneric" not in mode, mode

    with subtest("the commit that adds the first VLAN"):
        before = fw.succeed("cat /sys/class/net/eth2/carrier_down_count").strip()
        out = configure(
            f"set interface {PARENT}.20 zone guests", f"set interface {PARENT}.20 address 10.20.0.1/24",
            "set firewall rule guests from guests", "set firewall rule guests proto udp",
            "set firewall rule guests port 9997-9998", "set firewall rule guests action accept",
        )
        assert "rxvlan" not in out, out
        check("commit")
        after = fw.succeed("cat /sys/class/net/eth2/carrier_down_count").strip()
        print(f"RESULT carrier losses of the trunk at the switch: {int(after) - int(before)}")

    if not BOND:
        with subtest("the card goes and comes back"):
            fw.succeed(
                "device=$(basename $(readlink -f /sys/class/net/eth2/device)); "
                "driver=$(readlink -f /sys/class/net/eth2/device/driver); "
                "echo $device > $driver/unbind; sleep 1; echo $device > $driver/bind"
            )
            fw.wait_until_succeeds("test -e /sys/class/net/eth2.20", timeout=60)
            check("came back")

    if BOND:
        with subtest("a member that joins later"):
            fw.succeed(
                "systemd-run --unit=joining ${pkgs.bash}/bin/bash -c 'while :; do "
                "[ -e /sys/class/net/eth3/master ] && ${pkgs.ethtool}/bin/ethtool -k eth3 | ${pkgs.gnugrep}/bin/grep rx-vlan-off; "
                "done > /run/joined'"
            )
            lan.succeed(": > /run/received")
            out = configure("set interface bond0 member eth3")
            assert "commit ok" in out, out
            fw.wait_until_succeeds("test -s /run/joined", timeout=30)
            fw.succeed("systemctl stop joining.service")
            seen = fw.succeed("sort /run/joined | uniq -c")
            print("RESULT the setting of the new member since it joined:", seen)
            if "offload: on" in seen:
                problems.append(f"the new member took the tags off after it had joined: {seen}")
            cards.append("eth3")
            check("member joined")
            # Now it carries the traffic.
            fw.succeed("ip link set eth2 down")
            assert "eth3" in fw.succeed("cat /sys/class/net/bond0/bonding/active_slave")
            check("over the new member")
            fw.succeed("ip link set eth2 up")

    with subtest("after a boot"):
        fw.shutdown()
        lan.succeed(": > /run/received")
        fw.start()
        fw.wait_for_unit("multi-user.target")
        arrives(9998, GUESTS)
        if found := count(9999, GUESTS):
            problems.append(f"boot: {found} packets of the VLAN passed by the zone of the parent")
        check("boot")

    with subtest("a setting that keeps it on is followed, with a warning"):
        out = configure("set interface eth2 offload rxvlan true")
        assert "rxvlan true" in out and f"{PARENT}.20" in out, out
        assert strips(), "the setting was not followed"
        # The zone of the parent now judges the answers, so it has to know the connection.
        lan.wait_until_succeeds("${python} ${caller}", timeout=60)
        configure("delete interface eth2 offload rxvlan")
        check("setting removed")

    print("\n".join(problems))
    assert not problems, problems
  '';
}
