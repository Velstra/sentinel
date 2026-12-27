# A static default route beside multi-WAN. Both once took the place without a
# metric in the main table: the routing daemon put its route back every 15 s, and
# with it an uplink whose health check had failed.
#
# The static route is the one the setup wizard writes, via the gateway of the
# first uplink, and then one via a third gateway that is no uplink.
{ pkgs, self }:
let
  lib = pkgs.lib;
  # A gateway. All answer for the same "internet" address.
  gateway = { vlan, address }: {
    virtualisation.vlans = [ vlan ];
    virtualisation.memorySize = 512;
    networking.firewall.enable = false;
    networking.useDHCP = false;
    networking.interfaces.eth1.ipv4.addresses = [ { inherit address; prefixLength = 24; } ];
    networking.interfaces.lo.ipv4.addresses = [ { address = "203.0.113.1"; prefixLength = 32; } ];
  };
in
pkgs.testers.runNixOSTest {
  name = "sentinel-multiwan-static";
  globalTimeout = 900;
  nodes = {
    fw = {
      imports = [ self.nixosModules.sentinel ];
      virtualisation = {
        vlans = [ 1 2 3 ];
        memorySize = 2048;
        # The saved configuration survives the cold boot below.
        emptyDiskImages = [ 512 ];
        fileSystems."/var/lib/sentinel" = {
          device = "/dev/vdb";
          fsType = "ext4";
          autoFormat = true;
        };
      };
      networking.firewall.enable = lib.mkForce false;
      services.velstra.interface = lib.mkForce "eth1";
      services.velstra.appliance = lib.mkForce ((pkgs.formats.toml { }).generate "multiwan-static.toml" {
        system.hostname = "multiwan-static";
        interface = [
          { name = "eth1"; zone = "wan"; address = "192.0.2.2/24"; }
          { name = "eth2"; zone = "wan"; address = "198.51.100.2/24"; }
          { name = "eth3"; zone = "wan"; address = "10.0.3.2/24"; }
        ];
        firewall.default_action = "accept";
        protocols.static = [ { prefix = "0.0.0.0/0"; via = "192.0.2.1"; } ];
      });
    };
    primary = gateway { vlan = 1; address = "192.0.2.1"; };
    backup = gateway { vlan = 2; address = "198.51.100.1"; };
    third = gateway { vlan = 3; address = "10.0.3.1"; };
  };
  testScript = ''
    import shlex

    TARGET = "203.0.113.1"

    def configure(*lines):
        script = "\n".join([*lines, "commit", "save", "exit"]) + "\n"
        status, output = fw.execute("printf %s " + shlex.quote(script) + " | sentinel configure 2>&1")
        assert status == 0 and "commit ok" in output, output
        return output

    def defaults():
        return fw.succeed("ip -4 route show default").strip()

    def evidence():
        for command in (
            "ip -4 route show default; ip rule",
            "sentinel show multiwan",
            "grep -A6 static /run/sentinel/wren.toml",
            "journalctl -b -u sentinel-multiwan.service --no-pager -n 60",
        ):
            print(command, "\n", fw.execute(command)[1])

    def uses(device, timeout):
        """Traffic to the internet leaves through `device`."""
        try:
            fw.wait_until_succeeds(
                f"ip -4 route get {TARGET} | grep -q ' dev {device} ' && ping -n -c1 -W1 {TARGET}",
                timeout=timeout,
            )
        except Exception:
            evidence()
            raise

    def stays(device, seconds):
        """No look at the route in `seconds` finds another device, five looks a second."""
        # The driver sets `pipefail`, and a `grep -v` that finds nothing fails.
        other = fw.succeed(
            f"end=$(($(date +%s) + {seconds})); while [ $(date +%s) -lt $end ]; do "
            f"now=$(ip -4 route get {TARGET} 2>&1 | head -n1); "
            f"case \"$now\" in *' dev {device} '*) ;; *) echo \"$(date +%T.%N) $now\";; esac; "
            "sleep 0.2; done",
            timeout=seconds + 60,
        )
        if other:
            evidence()
        assert other == "", f"the default route left {device}:\n{other}"

    def cable(number, plugged):
        fw.send_monitor_command(f"set_link virtio-net-pci.{number} " + ("on" if plugged else "off"))

    start_all()
    for node in (primary, backup, third, fw):
        node.wait_for_unit("multi-user.target")

    with subtest("without multi-WAN the static route is the default route"):
        uses("eth1", 60)
        assert " metric " not in defaults(), defaults()

    with subtest("a commit that switches multi-WAN on says what happens to it"):
        output = configure(
            "set multiwan mode failover",
            *[line for nic, address in (("eth1", "192.0.2.1"), ("eth2", "198.51.100.1")) for line in (
                f"set multiwan uplink {nic} gateway {address}",
                f"set multiwan uplink {nic} check target {TARGET}",
                f"set multiwan uplink {nic} check interval 2",
                f"set multiwan uplink {nic} check timeout 1",
                f"set multiwan uplink {nic} check fail 2",
                f"set multiwan uplink {nic} check rise 2",
            )],
        )
        print(output)
        warned = "installed with metric 4000" in output
        uses("eth1", 30)

    # What a box does that was configured before an update: it only boots.
    fw.shutdown()
    fw.start()
    fw.wait_for_unit("multi-user.target")
    fw.wait_for_unit("sentinel-multiwan.service")
    # Both rivals are there before anything fails.
    try:
        fw.wait_until_succeeds("ip -4 route show default proto static | grep -q 192.0.2.1", timeout=90)
    except Exception:
        evidence()
        raise
    uses("eth1", 60)

    with subtest("the target of the first uplink dies with the cable in"):
        primary.succeed(f"ip address del {TARGET}/32 dev lo")
        uses("eth2", 30)
        stays("eth2", 60)
        primary.succeed(f"ip address add {TARGET}/32 dev lo")
        uses("eth1", 30)

    assert warned, "the commit said nothing about the static route"
    shown = fw.succeed("sentinel show configuration")
    assert "0.0.0.0/0" in shown and "4000" not in shown, shown

    with subtest("a static route via a third gateway waits for both uplinks to go"):
        configure("set protocols static 0.0.0.0/0 via 10.0.3.1")
        uses("eth1", 30)
        stays("eth1", 40)
        cable(1, False)
        uses("eth2", 15)
        cable(2, False)
        uses("eth3", 30)
        stays("eth3", 20)
        cable(2, True)
        uses("eth2", 30)
        cable(1, True)
        uses("eth1", 40)

    with subtest("without multi-WAN the static route takes its place again"):
        configure("delete multiwan")
        uses("eth3", 30)
        stays("eth3", 20)
        assert " metric " not in defaults() and len(defaults().splitlines()) == 1, defaults()
  '';
}
