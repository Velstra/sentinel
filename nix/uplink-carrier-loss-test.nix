# An uplink loses its carrier (cable out, switch port down) while its interface
# stays up. The other uplink must keep routing, and the operator must still be
# able to change a route, restart the routing daemon and reboot the box.
#
# networkd takes the addresses of a port without carrier away. The kernel then
# drops the IPv4 routes through it, but keeps the IPv6 ones and marks them
# `linkdown`, so both families are configured and checked on their own.
#
# The carrier is taken in the hypervisor: an `ip link set down` in the guest is
# a different event and hides the defect.
{ pkgs, self }:
let
  lib = pkgs.lib;
  bird = "${pkgs.bird2}/bin/bird";
  # One upstream router per uplink. Both announce the same prefixes; the longer
  # AS path makes `backup` the second choice.
  upstream = { vlan, as, address, address6, own, own6, prepend }: {
    virtualisation.vlans = [ vlan ];
    virtualisation.memorySize = 512;
    networking.firewall.enable = false;
    networking.useDHCP = false;
    networking.interfaces.eth1 = {
      ipv4.addresses = [ { inherit address; prefixLength = 24; } ];
      ipv6.addresses = [ { address = address6; prefixLength = 64; } ];
    };
    networking.interfaces.lo = {
      ipv4.addresses = map (address: { inherit address; prefixLength = 32; }) (own ++ [ "198.18.0.1" ]);
      ipv6.addresses = map (address: { inherit address; prefixLength = 128; }) (own6 ++ [ "2001:db8:18::1" ]);
    };
    systemd.services.upstream-bgp = {
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      serviceConfig.ExecStart = "${bird} -f -s /run/upstream-bgp.ctl -c ${pkgs.writeText "upstream-bgp.conf" ''
        router id ${address};
        protocol device {}
        protocol static { ipv4; route 198.18.0.0/16 blackhole; }
        protocol static { ipv6; route 2001:db8:18::/48 blackhole; }
        template bgp fw {
          hold time 9;
          connect retry time 2;
          error wait time 1, 2;
        }
        protocol bgp fw4 from fw {
          local ${address} as ${toString as};
          neighbor ${lib.removeSuffix ".1" address}.2 as 65010;
          ipv4 { import all; export filter { ${prepend} accept; }; };
        }
        protocol bgp fw6 from fw {
          local ${address6} as ${toString as};
          neighbor ${lib.removeSuffix "::1" address6}::2 as 65010;
          ipv6 { import all; export filter { ${prepend} accept; }; };
        }
      ''}";
    };
  };
in
pkgs.testers.runNixOSTest {
  name = "sentinel-uplink-carrier-loss";
  globalTimeout = 1500;
  nodes = {
    fw = {
      imports = [ self.nixosModules.sentinel ];
      virtualisation = {
        vlans = [ 1 2 ];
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
      services.velstra.appliance = lib.mkForce ((pkgs.formats.toml { }).generate "uplink-carrier-loss.toml" {
        system.hostname = "uplink-carrier-loss";
        interface = [
          { name = "eth1"; zone = "wan"; address = "192.0.2.2/24"; address6 = "2001:db8:1::2/64"; }
          { name = "eth2"; zone = "wan"; address = "198.51.100.2/24"; address6 = "2001:db8:2::2/64"; }
        ];
        firewall.default_action = "accept";
        protocols.router-id = "192.0.2.2";
      });
    };
    primary = upstream {
      vlan = 1;
      as = 65001;
      address = "192.0.2.1";
      address6 = "2001:db8:1::1";
      own = [ "203.0.113.1" ];
      own6 = [ "2001:db8:113::1" ];
      prepend = "";
    };
    backup = upstream {
      vlan = 2;
      as = 65002;
      address = "198.51.100.1";
      address6 = "2001:db8:2::1";
      own = [ "203.0.114.1" "203.0.115.1" "203.0.116.1" "203.0.117.1" ];
      own6 = [ "2001:db8:114::1" ];
      prepend = "bgp_path.prepend(65002); bgp_path.prepend(65002);";
    };
  };
  testScript = ''
    import shlex

    # Longest pause between two of wren's own passes over the kernel routes.
    PASS = 15

    def try_configure(*lines):
        script = "\n".join([*lines, "commit", "save", "exit"]) + "\n"
        return fw.execute("printf %s " + shlex.quote(script) + " | sentinel configure 2>&1")

    def configure(*lines):
        status, output = try_configure(*lines)
        assert status == 0 and "commit ok" in output, output
        return output

    def reaches(*targets, timeout=30):
        for target in targets:
            fw.wait_until_succeeds("ping -n -c1 -W1 " + target, timeout=timeout)

    def cable(plugged):
        fw.send_monitor_command("set_link virtio-net-pci.1 " + ("on" if plugged else "off"))
        fw.wait_until_succeeds("test $(cat /sys/class/net/eth1/carrier) = " + ("1" if plugged else "0"), timeout=20)
        if not plugged:
            # The defects start once networkd has reacted and wren has looked at
            # the routes at least once.
            fw.wait_until_fails("ip -4 address show dev eth1 | grep -q 192.0.2.2", timeout=20)
            fw.succeed("test -n \"$(ip link show dev eth1 up)\"")
            fw.sleep(PASS + 3)

    def main_pid():
        return fw.succeed("systemctl show -P MainPID wren.service").strip()

    def wren_stays_up():
        fw.wait_for_unit("wren.service")
        before = main_pid()
        # A failing start is retried after two seconds.
        fw.sleep(6)
        assert before == main_pid() != "0", fw.succeed("journalctl -b -u wren.service -n 30 --no-pager")

    # Commits so far that restarted wren; each one has to change something.
    restarts: list[str] = []

    def cable_out_checks(healthy, route, target):
        """What an operator does with one uplink dead; `healthy` go over the other."""
        with subtest("the other uplink forwards and takes a new route"):
            reaches(*healthy)
            before = main_pid()
            configure(f"set protocols static {route} via 198.51.100.1")
            reaches(target, *healthy)
            assert before == main_pid(), "a static route is a reload, not a restart"
        with subtest("a commit that restarts wren"):
            before = main_pid()
            configure(f"set policy route-map unused rule {len(restarts) + 1} action accept")
            restarts.append(route)
            wren_stays_up()
            assert before != main_pid(), "this commit was meant to restart wren"
            reaches(target, *healthy)
        with subtest("wren restarts"):
            fw.succeed("systemctl restart wren.service")
            wren_stays_up()
            reaches(target, *healthy)

    def cold_boot(plugged):
        fw.shutdown()
        fw.start()
        fw.send_monitor_command("set_link virtio-net-pci.1 " + ("on" if plugged else "off"))
        fw.wait_for_unit("multi-user.target")

    start_all()
    for node in (fw, primary, backup):
        node.wait_for_unit("multi-user.target")
    fw.wait_for_unit("wren.service")

    configure(
        "set protocols static 203.0.113.0/24 via 192.0.2.1",
        "set protocols static 203.0.114.0/24 via 198.51.100.1",
    )
    reaches("203.0.113.1", "203.0.114.1")

    with subtest("static IPv4 routes"):
        cable(False)
        cable_out_checks(["203.0.114.1"], "203.0.115.0/24", "203.0.115.1")
        with subtest("a new route over the dead uplink"):
            # The commit is kept and names the route that has to wait.
            before = main_pid()
            output = configure("set protocols static 203.0.118.0/24 via 192.0.2.1")
            assert "static route 203.0.118.0/24 via 192.0.2.1 is not in use" in output, output
            assert before == main_pid()
            reaches("203.0.114.1", "203.0.115.1")
            fw.succeed("grep -F 203.0.118.0/24 /run/sentinel/wren.toml")
            # Still there and waiting for the cable.
            fw.succeed("grep -F 203.0.113.0/24 /run/sentinel/wren.toml")
        with subtest("commit-confirm goes back to a route over the dead uplink"):
            before = main_pid()
            script = "\n".join([
                "delete protocols static 203.0.113.0/24",
                "set protocols static 203.0.113.0/24 via 198.51.100.1",
                "commit-confirm 10", "exit",
            ]) + "\n"
            fw.succeed("printf %s " + shlex.quote(script) + " | sentinel configure 2>&1")
            fw.succeed("ip route show 203.0.113.0/24 | grep -F 198.51.100.1")
            # The route has to wait for the cable again. That is a reload, not a restart.
            fw.execute("sentinel confirm-rollback")
            fw.wait_until_succeeds("grep -F 192.0.2.1 /run/sentinel/wren.toml"
                " && ! systemctl is-active --quiet sentinel-confirm.service", timeout=120)
            fw.fail("systemctl is-failed --quiet sentinel-confirm.service")
            assert before == main_pid()
            fw.fail("ip route show 203.0.113.0/24 | grep -F 198.51.100.1")
            reaches("203.0.114.1", "203.0.115.1")
        with subtest("cold boot without the cable"):
            cold_boot(False)
            wren_stays_up()
            reaches("203.0.114.1", "203.0.115.1")
        with subtest("cable back"):
            cable(True)
            reaches("203.0.113.1", "203.0.114.1", timeout=PASS + 15)
            fw.succeed("ip route show 203.0.118.0/24 | grep -F 192.0.2.1")

    with subtest("a refused route is rolled back without a restart"):
        # Runs after the daemon has taken the route, and makes the reload fail.
        fw.succeed(
            "mkdir -p /run/systemd/system/wren.service.d",
            "printf '[Service]\\nExecReload=/bin/sh -c \"! grep -qF 203.0.119.0/24 /run/sentinel/wren.toml\"\\n' > /run/systemd/system/wren.service.d/refuse.conf",
            "systemctl daemon-reload",
        )
        before = main_pid()
        status, output = try_configure("set protocols static 203.0.119.0/24 via 192.0.2.1")
        assert status != 0 and "ROLLED BACK" in output, output
        assert before == main_pid()
        fw.fail("grep -F 203.0.119.0/24 /run/sentinel/wren.toml")
        reaches("203.0.113.1", "203.0.114.1")

    with subtest("a rollback that also puts an interface back restarts the daemon once"):
        # Protocols read their interfaces when they start.
        starts = "journalctl --no-pager -o cat -u wren.service | grep -c '^Started '"
        count = int(fw.succeed(starts))
        before = main_pid()
        status, output = try_configure(
            "set interface eth2 mtu 1400",
            "set protocols static 203.0.119.0/24 via 192.0.2.1",
        )
        assert status != 0 and "ROLLED BACK" in output, output
        assert "ROLLBACK INCOMPLETE" not in output, output
        assert before != main_pid()
        assert int(fw.succeed(starts)) == count + 1
        fw.fail("ip link show eth2 | grep -F 'mtu 1400'")
        reaches("203.0.113.1", "203.0.114.1")
        fw.succeed("rm /run/systemd/system/wren.service.d/refuse.conf", "systemctl daemon-reload")

    with subtest("static IPv6 routes"):
        configure(
            "set protocols static 2001:db8:113::/48 via 2001:db8:1::1",
            "set protocols static 2001:db8:114::/48 via 2001:db8:2::1",
        )
        reaches("2001:db8:113::1", "2001:db8:114::1")
        cable(False)
        # The state that made the route inventory fail. Without it this subtest
        # would prove nothing.
        fw.succeed("ip -6 route show 2001:db8:113::/48 | grep -q linkdown")
        cable_out_checks(["203.0.114.1", "2001:db8:114::1"], "203.0.116.0/24", "203.0.116.1")
        cable(True)
        reaches("203.0.113.1", "2001:db8:113::1", timeout=PASS + 15)

    with subtest("BGP moves both families to the other uplink"):
        configure(
            "delete protocols static 203.0.113.0/24",
            "delete protocols static 2001:db8:113::/48",
            "set policy route-map all default accept",
            "set protocols bgp local-as 65010",
            "set protocols bgp hold-time 9",
            *[line for peer, remote in (
                ("192.0.2.1", 65001), ("198.51.100.1", 65002),
                ("2001:db8:1::1", 65001), ("2001:db8:2::1", 65002),
            ) for line in (
                f"set protocols bgp neighbor {peer} remote-as {remote}",
                f"set protocols bgp neighbor {peer} import all",
                f"set protocols bgp neighbor {peer} export all",
            )],
        )
        fw.wait_until_succeeds("ip -4 route show 198.18.0.0/16 | grep -q 'dev eth1'", timeout=60)
        fw.wait_until_succeeds("ip -6 route show 2001:db8:18::/48 | grep -q 'dev eth1'", timeout=60)
        # Four sessions, so that the backup paths are known before the cut.
        fw.wait_until_succeeds("test $(sentinel show ip bgp summary | grep -c Established) = 4", timeout=60)
        cable(False)
        fw.wait_until_succeeds("ip -4 route show 198.18.0.0/16 | grep -q 'dev eth2'", timeout=PASS + 15)
        fw.wait_until_succeeds("ip -6 route show 2001:db8:18::/48 | grep -q 'dev eth2'", timeout=PASS + 15)
        cable_out_checks(["198.18.0.1", "2001:db8:18::1"], "203.0.117.0/24", "203.0.117.1")
        cable(True)
        fw.wait_until_succeeds("ip -4 route show 198.18.0.0/16 | grep -q 'dev eth1'", timeout=60)
        fw.wait_until_succeeds("ip -6 route show 2001:db8:18::/48 | grep -q 'dev eth1'", timeout=60)
        reaches("198.18.0.1", "2001:db8:18::1")
  '';
}
