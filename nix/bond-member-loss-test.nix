# A bond whose configuration does not mention carrier checks must still notice
# that a member lost its cable. Without a check interval the kernel keeps a dead
# member active, and an active-backup bond stops forwarding although its other
# member is fine.
#
# bond0 is active-backup with a peer on both segments, bond1 is LACP. The switch
# between the machines does not speak LACP, so bond1 only shows whether the loss
# of a member is seen.
{ pkgs, self }:
let
  lib = pkgs.lib;
in
pkgs.testers.runNixOSTest {
  name = "sentinel-bond-member-loss";
  globalTimeout = 900;
  nodes = {
    fw = {
      imports = [ self.nixosModules.sentinel ];
      virtualisation.vlans = [ 1 1 2 2 3 ];
      virtualisation.memorySize = 2048;
      networking.firewall.enable = lib.mkForce false;
      services.velstra.interface = lib.mkForce "eth5";
      services.velstra.appliance = lib.mkForce ((pkgs.formats.toml { }).generate "bond-member-loss.toml" {
        system.hostname = "bond-member-loss";
        interface = [
          { name = "eth5"; zone = "lan"; address = "10.0.3.1/24"; }
        ];
        firewall.default_action = "accept";
      });
    };
    peer = {
      virtualisation.vlans = [ 1 ];
      virtualisation.memorySize = 512;
      networking.firewall.enable = false;
      networking.useDHCP = false;
      networking.interfaces.eth1.ipv4.addresses = [ { address = "10.0.1.2"; prefixLength = 24; } ];
    };
  };
  testScript = ''
    import shlex

    def configure(*lines):
        script = "\n".join([*lines, "commit", "save", "exit"]) + "\n"
        status, output = fw.execute("printf %s " + shlex.quote(script) + " | sentinel configure 2>&1")
        assert status == 0 and "commit ok" in output, output

    def cable(number, plugged):
        fw.send_monitor_command(f"set_link virtio-net-pci.{number} " + ("on" if plugged else "off"))
        fw.wait_until_succeeds(f"test $(cat /sys/class/net/eth{number}/carrier) = {int(plugged)}", timeout=20)

    def member(bond, number, state):
        fw.wait_until_succeeds(
            f"grep -A1 '^Slave Interface: eth{number}$' /proc/net/bonding/{bond} | grep -q 'MII Status: {state}'",
            timeout=5,
        )

    start_all()
    peer.wait_for_unit("multi-user.target")
    fw.wait_for_unit("multi-user.target")
    fw.wait_for_unit("velstra.service")

    configure(
        *[f"set interface eth{number}" for number in (1, 2, 3, 4)],
        "set interface bond0 type bond",
        "set interface bond0 zone lan",
        "set interface bond0 address 10.0.1.1/24",
        "set interface bond0 member eth1",
        "set interface bond0 member eth2",
        "set interface bond1 type bond",
        "set interface bond1 bond-mode 802.3ad",
        "set interface bond1 member eth3",
        "set interface bond1 member eth4",
    )
    shown = fw.succeed("sentinel show configuration")
    assert "bond0" in shown and "mii-interval" not in shown, shown

    fw.wait_until_succeeds("ping -n -c1 -W1 10.0.1.2", timeout=60)
    for number in (1, 2):
        member("bond0", number, "up")
    for number in (3, 4):
        # LACP takes no member of unknown speed, and virtio does not know its own.
        fw.succeed(f"${pkgs.ethtool}/bin/ethtool -s eth{number} speed 1000 duplex full")
        member("bond1", number, "up")
    print(fw.succeed("grep -H . /sys/class/net/bond?/bonding/miimon /sys/class/net/bond?/bonding/mode"))

    with subtest("LACP: a member without carrier is taken out"):
        cable(3, False)
        member("bond1", 3, "down")
        cable(3, True)
        member("bond1", 3, "up")

    with subtest("active-backup: the other member takes over"):
        active = fw.succeed("cat /sys/class/net/bond0/bonding/active_slave").strip()
        number = int(active.removeprefix("eth"))
        cable(number, False)
        member("bond0", number, "down")
        fw.wait_until_succeeds("ping -n -c1 -W1 10.0.1.2", timeout=5)
        assert fw.succeed("cat /sys/class/net/bond0/bonding/active_slave").strip() != active
        cable(number, True)
        member("bond0", number, "up")
        fw.succeed("ping -n -c3 -W1 10.0.1.2")
  '';
}
