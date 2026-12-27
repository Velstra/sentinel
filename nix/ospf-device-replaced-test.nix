# A commit can replace a virtual link: networkd changes neither the id of a VLAN nor the
# options of a bond or tunnel, so the device is deleted and made anew. The routing daemon's
# configuration stays the same, and OSPF and OSPFv3 must still find their
# neighbours again.
{ pkgs, self }:
let
  lib = pkgs.lib;
in
pkgs.testers.runNixOSTest {
  name = "sentinel-ospf-device-replaced";
  globalTimeout = 900;
  nodes = {
    fw = {
      imports = [ self.nixosModules.sentinel ];
      virtualisation.vlans = [ 1 ];
      virtualisation.memorySize = 2048;
      networking.firewall.enable = lib.mkForce false;
      services.velstra.interface = lib.mkForce "eth1";
      services.velstra.appliance = lib.mkForce ((pkgs.formats.toml { }).generate "ospf-device-replaced.toml" {
        system.hostname = "ospf-device-replaced";
        interface = [
          { name = "eth1"; zone = "wan"; address = "192.0.2.2/24"; }
          { name = "tenant0"; parent = "eth1"; vlan = 20; zone = "lan"; address = "198.51.100.2/24"; }
        ];
        firewall.default_action = "accept";
        protocols.router-id = "192.0.2.2";
      });
    };
    peer = {
      virtualisation.vlans = [ 1 ];
      networking.firewall.enable = false;
      networking.useDHCP = false;
      networking.vlans.tenant0 = { id = 20; interface = "eth1"; };
      networking.interfaces.tenant0.ipv4.addresses = [ { address = "198.51.100.1"; prefixLength = 24; } ];
      services.frr = {
        ospfd.enable = true;
        ospf6d.enable = true;
        config = ''
          interface tenant0
           ip ospf area 0.0.0.0
           ip ospf network point-to-point
           ipv6 ospf6 area 0.0.0.0
           ipv6 ospf6 network point-to-point
          !
          router ospf
           ospf router-id 198.51.100.1
          !
          router ospf6
           ospf6 router-id 198.51.100.1
        '';
      };
    };
  };
  testScript = ''
    import shlex

    def run(*lines):
        script = "\n".join([*lines, "commit", "save", "exit"]) + "\n"
        return fw.execute("printf %s " + shlex.quote(script) + " | sentinel configure 2>&1")[1]

    def configure(*lines):
        output = run(*lines)
        assert "commit ok" in output, output
        return output

    def starts():
        # Every start of the daemon, also one that a later start replaced.
        log = "journalctl -u wren.service -o cat --no-pager | grep -c '^Started Wren routing daemon'"
        return int(fw.execute(log)[1])

    def ifindex():
        return fw.succeed("cat /sys/class/net/tenant0/ifindex").strip()

    def adjacent(timeout):
        fw.wait_until_succeeds("ping -n -c1 -W1 198.51.100.1", timeout=30)
        fw.wait_until_succeeds("wren show ospf neighbors | grep -q Full", timeout=timeout)
        peer.wait_until_succeeds("vtysh -c 'show ip ospf neighbor' | grep -q Full", timeout=timeout)
        fw.wait_until_succeeds("wren show ospf3 neighbors | grep -qi full", timeout=timeout)
        peer.wait_until_succeeds("vtysh -c 'show ipv6 ospf6 neighbor' | grep -q Full", timeout=timeout)

    start_all()
    for node in (fw, peer):
        node.wait_for_unit("multi-user.target")
    fw.wait_for_unit("wren.service")
    peer.wait_for_unit("frr.service")
    configure(
        "set protocols ospf area 0.0.0.0",
        "set protocols ospf network-type point-to-point",
        "set protocols ospf interface tenant0 area 0.0.0.0",
        "set protocols ospf3 area 0.0.0.0",
        "set protocols ospf3 network-type point-to-point",
        "set protocols ospf3 interface tenant0",
    )
    adjacent(120)
    config = fw.succeed("sha256sum /run/sentinel/wren.toml")
    note = "routing is restarted because a link was made anew (tenant0)"
    count = starts()
    assert count > 0, "the starts of the daemon are not in its log"

    with subtest("a commit that leaves the link alone restarts nothing"):
        before = ifindex()
        output = configure("set interface eth1 description uplink")
        assert ifindex() == before
        assert note not in output, output
        assert starts() == count

    # There and back, so that the neighbour needs no change.
    for vlan in (30, 20):
        with subtest(f"the commit to VLAN {vlan} restarts routing once and says why"):
            before = ifindex()
            output = configure(f"set interface tenant0 vlan {vlan}")
            assert ifindex() != before, "the device was meant to be replaced"
            assert config == fw.succeed("sha256sum /run/sentinel/wren.toml")
            assert output.count(note) == 1, output
            count += 1
            assert starts() == count, (starts(), count)

    with subtest("a commit that fails after it made the link anew restarts routing once"):
        before = ifindex()
        output = run(
            "set interface tenant0 vlan 30", "set system sysctl net.ipv4.ip_forward value bogus"
        )
        assert "ROLLED BACK to the last-good running configuration" in output, output
        assert ifindex() != before, "the device was meant to be replaced"
        fw.succeed("ip -d link show tenant0 | grep -q 'id 20 '")
        assert output.count(note) == 1, output
        count += 1
        assert starts() == count, (starts(), count)

    with subtest("OSPF and OSPFv3 find their neighbours again"):
        # A neighbour that is gone is forgotten after 40 seconds.
        fw.sleep(50)
        print(fw.execute("wren show ospf neighbors; wren show ospf3 neighbors; ip -br address; journalctl -u wren -n 20 --no-pager")[1])
        adjacent(60)
  '';
}
