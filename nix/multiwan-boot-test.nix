# Multi-WAN across a cold boot. The daemon starts before the uplinks have an
# address, so the default route cannot be set at that moment and must follow as
# soon as one uplink can carry it: with every cable in, with one out, and with
# all of them out until later.
#
# eth1 gets its IPv4 address by DHCP and its IPv6 one from router
# advertisements, eth2 has static ones. Multi-WAN itself is IPv4 only; the IPv6
# default routes come from the advertisement and from a static route, and are
# checked because the operator loses both families with the cable.
#
# The carrier is taken in the hypervisor: an `ip link set down` in the guest is
# a different event.
{ pkgs, self }:
let
  lib = pkgs.lib;
  # An upstream router. Both answer for the same "internet" address, so the
  # health checks do not depend on which uplink a probe takes.
  upstream = { vlan, address, address6 }: {
    virtualisation.vlans = [ vlan ];
    virtualisation.memorySize = 512;
    networking.firewall.enable = false;
    networking.useDHCP = false;
    boot.kernel.sysctl."net.ipv6.conf.all.forwarding" = 1;
    networking.interfaces.eth1 = {
      ipv4.addresses = [ { inherit address; prefixLength = 24; } ];
      ipv6.addresses = [ { address = address6; prefixLength = 64; } ];
    };
    networking.interfaces.lo = {
      ipv4.addresses = [ { address = "203.0.113.1"; prefixLength = 32; } ];
      ipv6.addresses = [ { address = "2001:db8:113::1"; prefixLength = 128; } ];
    };
  };
in
pkgs.testers.runNixOSTest {
  name = "sentinel-multiwan-boot";
  globalTimeout = 1500;
  nodes = {
    fw = {
      imports = [ self.nixosModules.sentinel ];
      virtualisation = {
        vlans = [ 1 2 ];
        memorySize = 2048;
        # The saved configuration survives the cold boots below.
        emptyDiskImages = [ 512 ];
        fileSystems."/var/lib/sentinel" = {
          device = "/dev/vdb";
          fsType = "ext4";
          autoFormat = true;
        };
      };
      networking.firewall.enable = lib.mkForce false;
      services.velstra.interface = lib.mkForce "eth1";
      services.velstra.appliance = lib.mkForce ((pkgs.formats.toml { }).generate "multiwan-boot.toml" {
        system.hostname = "multiwan-boot";
        interface = [
          { name = "eth1"; zone = "wan"; address = "dhcp"; address6 = "auto"; }
          { name = "eth2"; zone = "wan"; address = "198.51.100.2/24"; address6 = "2001:db8:2::2/64"; }
        ];
        firewall.default_action = "accept";
      });
    };
    primary = {
      imports = [ (upstream { vlan = 1; address = "192.0.2.1"; address6 = "2001:db8:1::1"; }) ];
      services.dnsmasq = {
        enable = true;
        settings = {
          port = 0;
          interface = "eth1";
          bind-dynamic = true;
          enable-ra = true;
          ra-param = "eth1,10,60";
          dhcp-range = [ "192.0.2.100,192.0.2.150,1h" "2001:db8:1::,ra-only,64" ];
          dhcp-option = "option:router,192.0.2.1";
        };
      };
    };
    backup = upstream { vlan = 2; address = "198.51.100.1"; address6 = "2001:db8:2::1"; };
  };
  testScript = ''
    import shlex

    # An uplink is preferred again after `rise` good checks: 2 x 2 s, plus slack.
    RISE = 20
    PRIMARY, BACKUP = ("192.0.2.1", "eth1"), ("198.51.100.1", "eth2")

    def configure(*lines):
        script = "\n".join([*lines, "commit", "save", "exit"]) + "\n"
        status, output = fw.execute("printf %s " + shlex.quote(script) + " | sentinel configure 2>&1")
        assert status == 0 and "commit ok" in output, output

    def evidence():
        for command in (
            "ip -4 address; ip -4 route show table all | grep default; ip rule",
            "ip -6 route show default",
            "sentinel show multiwan",
            "journalctl -b -u sentinel-multiwan.service --no-pager -n 60",
        ):
            print(command, "\n", fw.execute(command)[1])

    def multiwan_default():
        """The default route multi-WAN owns: the one without a metric."""
        for line in fw.succeed("ip -4 route show default").splitlines():
            if " metric " not in line:
                return line
        return ""

    def default_via(uplink, timeout):
        gateway, device = uplink
        try:
            fw.wait_until_succeeds(
                "ip -4 route show default | grep -v ' metric ' "
                f"| grep -q '^default via {gateway} dev {device}'",
                timeout=timeout,
            )
        except Exception:
            evidence()
            raise

    def reaches(*targets, timeout=30):
        for target in targets:
            fw.wait_until_succeeds("ping -n -c1 -W1 " + target, timeout=timeout)

    def cable(number, plugged):
        fw.send_monitor_command(f"set_link virtio-net-pci.{number} " + ("on" if plugged else "off"))

    def cold_boot(*plugged):
        fw.shutdown()
        fw.start()
        for number in (1, 2):
            cable(number, number in plugged)
        fw.wait_for_unit("multi-user.target")
        fw.wait_for_unit("sentinel-multiwan.service")

    start_all()
    for node in (primary, backup, fw):
        node.wait_for_unit("multi-user.target")
    primary.wait_for_unit("dnsmasq.service")
    fw.wait_until_succeeds("ip -4 address show dev eth1 | grep -q 192.0.2.1[0-9][0-9]", timeout=60)

    configure(
        "set multiwan mode failover",
        "set multiwan uplink eth1 gateway dhcp",
        "set multiwan uplink eth2 gateway 198.51.100.1",
        "set protocols static ::/0 via 2001:db8:2::1",
    )
    default_via(PRIMARY, 30)

    # Without targets no check fails while the addresses are missing, so no uplink
    # changes its state later and gives the daemon a second chance.
    with subtest("cold boot with every cable in, twice"):
        for _ in range(2):
            cold_boot(1, 2)
            default_via(PRIMARY, 30)
            reaches("203.0.113.1", "2001:db8:113::1")

    with subtest("a default route that somebody removes comes back"):
        fw.succeed("ip -4 route del " + multiwan_default())
        default_via(PRIMARY, 10)

    configure(
        *[line for nic in ("eth1", "eth2") for line in (
            f"set multiwan uplink {nic} check target 203.0.113.1",
            f"set multiwan uplink {nic} check interval 2",
            f"set multiwan uplink {nic} check timeout 1",
            f"set multiwan uplink {nic} check fail 2",
            f"set multiwan uplink {nic} check rise 2",
        )],
    )
    default_via(PRIMARY, 30)

    with subtest("cold boot with every cable in, and targets to check"):
        cold_boot(1, 2)
        default_via(PRIMARY, 30)
        reaches("203.0.113.1", "2001:db8:113::1")

    with subtest("cold boot with the preferred cable out"):
        cold_boot(2)
        default_via(BACKUP, 15)
        reaches("203.0.113.1", "2001:db8:113::1")
        cable(1, True)
        default_via(PRIMARY, 30 + RISE)

    with subtest("cold boot with the second cable out"):
        cold_boot(1)
        default_via(PRIMARY, 30)
        reaches("203.0.113.1", "2001:db8:113::1", timeout=60)

    with subtest("cold boot with no cable, then one comes back"):
        cold_boot()
        fw.wait_until_succeeds("sentinel show multiwan | grep -q 'eth2 up=0'", timeout=60)
        assert multiwan_default() == "", evidence()
        cable(2, True)
        default_via(BACKUP, 15)
        reaches("203.0.113.1", "2001:db8:113::1")
        cable(1, True)
        default_via(PRIMARY, 30 + RISE)

    with subtest("both cables out while running, one back"):
        cable(1, False)
        default_via(BACKUP, 15)
        cable(2, False)
        fw.wait_until_succeeds("test -z \"$(ip -4 address show dev eth2 | grep 198.51.100.2)\"", timeout=30)
        cable(2, True)
        default_via(BACKUP, 15)
        reaches("203.0.113.1", "2001:db8:113::1")

    with subtest("the journal names what was missing"):
        journal = fw.succeed("journalctl -b -u sentinel-multiwan.service --no-pager")
        for line in ("uplink eth1: down, lost its carrier", "no uplink can carry a default route",
                     "default route: via 198.51.100.1 dev eth2"):
            assert line in journal, journal
  '';
}
