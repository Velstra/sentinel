# An interface that OSPF cannot use when the routing daemon starts: no carrier while the
# box boots, because the switch boots slower, or not there yet, as with a PPPoE line. OSPF
# has to come up when the interface does, and on the others meanwhile. A PPPoE line that
# dials in anew is a new device, and OSPF has to follow it. None of this restarts the daemon.
{ pkgs, self }:
let
  lib = pkgs.lib;
in
pkgs.testers.runNixOSTest {
  name = "sentinel-late-links";
  globalTimeout = 1500;
  nodes = {
    fw = {
      imports = [ self.nixosModules.sentinel ];
      virtualisation.vlans = [ 1 2 3 ];
      virtualisation.memorySize = 2048;
      networking.firewall.enable = lib.mkForce false;
      services.velstra.interface = lib.mkForce "eth1";
      services.velstra.appliance = lib.mkForce ((pkgs.formats.toml { }).generate "late-links.toml" {
        system.hostname = "late-links";
        interface = [
          { name = "eth1"; zone = "wan"; address = "192.0.2.2/24"; }
          { name = "eth2"; zone = "lan"; address = "198.51.100.2/24"; }
          { name = "eth3"; }
          { name = "ppp0"; type = "pppoe"; parent = "eth3"; zone = "wan"; pppoe = { username = "testuser"; password = "testpass"; }; }
          # Not there until somebody creates it.
          { name = "late0"; address = "203.0.113.2/24"; }
        ];
        firewall.default_action = "accept";
        protocols.router-id = "192.0.2.2";
      });
    };
    peer = {
      virtualisation.vlans = [ 2 3 ];
      networking.firewall.enable = false;
      networking.useDHCP = false;
      networking.interfaces.eth1.ipv4.addresses = lib.mkForce [ { address = "198.51.100.1"; prefixLength = 24; } ];
      environment.systemPackages = [ pkgs.tcpdump ];
      environment.etc."ppp/pppoe-server-options".text = "require-chap\nlcp-echo-interval 10\nlcp-echo-failure 2\n";
      environment.etc."ppp/chap-secrets" = { mode = "0600"; text = "\"testuser\" * \"testpass\" *\n"; };
      systemd.services.pppoe-server = {
        wantedBy = [ "multi-user.target" ];
        path = [ pkgs.ppp pkgs.rp-pppoe ];
        serviceConfig.ExecStartPre = "${pkgs.iproute2}/bin/ip link set eth2 up";
        serviceConfig.ExecStart = "${pkgs.rp-pppoe}/bin/pppoe-server -F -I eth2 -L 10.0.0.1 -R 10.0.0.100 -N 60 -O /etc/ppp/pppoe-server-options";
      };
      services.frr = {
        ospfd.enable = true;
        config = ''
          interface eth1
           ip ospf area 0.0.0.0
           ip ospf network point-to-point
          !
          router ospf
           ospf router-id 198.51.100.1
        '';
      };
    };
  };
  testScript = ''
    import shlex

    def configure(*lines):
        """Commits as people do, not as root."""
        script = "\n".join([*lines, "commit", "save", "exit"]) + "\n"
        output = fw.succeed("su admin -c " + shlex.quote("printf %s " + shlex.quote(script) + " | sentinel configure 2>&1"))
        assert "commit ok" in output, output

    def cable(plugged):
        fw.send_monitor_command("set_link virtio-net-pci.2 " + ("on" if plugged else "off"))

    def boot(plugged):
        fw.shutdown()
        fw.start()
        cable(plugged)
        fw.wait_for_unit("multi-user.target")
        fw.wait_for_unit("wren.service")

    def starts():
        log = "journalctl -b -u wren.service -o cat --no-pager | grep -c '^Started Wren routing daemon'"
        return int(fw.execute(log)[1])

    def is_adjacent():
        return "Full" in fw.execute("wren show ospf neighbors")[1]

    def adjacent(timeout):
        fw.wait_until_succeeds("wren show ospf neighbors | grep -q Full", timeout=timeout)
        peer.wait_until_succeeds("vtysh -c 'show ip ospf neighbor' | grep -q Full", timeout=timeout)

    def no_restart(count):
        fw.sleep(10)
        assert starts() == count, (starts(), count)

    def line():
        """The device of the PPPoE line, once it has an address."""
        fw.wait_until_succeeds("ip -4 -o address show dev ppp0 | grep -q 'inet 10[.]'", timeout=90)
        return fw.succeed("cat /sys/class/net/ppp0/ifindex").strip()

    def dial_in_anew():
        before = line()
        fw.succeed("systemctl kill --kill-whom=main -s HUP sentinel-pppoe@ppp0.service")
        fw.wait_until_succeeds(f"i=$(cat /sys/class/net/ppp0/ifindex) && [ $i != {before} ]", timeout=90)
        return line()

    def hellos(seconds):
        """How many the other end of the line gets, whatever device and address it has there."""
        dump = f"timeout {seconds} tcpdump -l -n -i any 'ip proto 89 and src net 10.0.0.0/24' 2>/dev/null | grep -c OSPF"
        return int(peer.execute(dump)[1])

    start_all()
    for node in (fw, peer):
        node.wait_for_unit("multi-user.target")
    fw.wait_for_unit("wren.service")
    OSPF = [
        "set protocols ospf area 0.0.0.0",
        "set protocols ospf network-type point-to-point",
        "set protocols ospf interface eth2 area 0.0.0.0",
    ]
    configure(*OSPF)
    adjacent(120)

    with subtest("a boot with every link ready"):
        boot(True)
        adjacent(120)
        no_restart(1)

    with subtest("no carrier while the box boots"):
        boot(False)
        fw.sleep(15)
        assert starts() == 1 and not is_adjacent()
        cable(True)
        adjacent(90)
        no_restart(1)

    with subtest("a link that flaps afterwards restarts nothing"):
        for _ in range(10):
            cable(False)
            fw.sleep(1)
            cable(True)
            fw.sleep(1)
        adjacent(90)
        no_restart(1)

    with subtest("a link that is held until the data plane filters it"):
        fw.succeed("systemctl stop velstra.service && rm /sys/fs/bpf/velstra/links/*eth2")
        count = starts() + 1
        fw.succeed("ip link set eth2 down && systemctl restart wren.service")
        # The journal can be behind.
        fw.wait_until_succeeds(f"[ $(journalctl -b -u wren.service -o cat --no-pager | grep -c '^Started Wren routing daemon') = {count} ]", timeout=30)
        fw.sleep(45)
        assert starts() == count and not is_adjacent()
        fw.succeed("systemctl start velstra.service")
        adjacent(90)
        no_restart(count)

    with subtest("an interface that is not there does not stop the others"):
        configure("set protocols ospf interface late0 area 0.0.0.0")
        boot(True)
        adjacent(120)
        fw.fail("wren show ospf interfaces | grep -w late0")
        fw.succeed("ip link add late0 type dummy")
        fw.wait_until_succeeds("wren show ospf interfaces | grep -w late0", timeout=90)
        adjacent(30)
        no_restart(1)

    with subtest("a PPPoE line that dials in anew"):
        line()
        configure("delete protocols ospf", *OSPF, "set protocols ospf interface ppp0 area 0.0.0.0")
        adjacent(90)
        count = starts()
        assert hellos(25) > 0
        dial_in_anew()
        fw.sleep(20)
        adjacent(90)
        no_restart(count)
        assert hellos(25) > 0

    with subtest("and does so again and again"):
        for _ in range(4):
            dial_in_anew()
            fw.sleep(12)
        adjacent(90)
        no_restart(count)
        assert hellos(25) > 0
'';
}
