# Shortest path bridging (IEEE 802.1aq) end to end through the appliance CLI:
# three Sentinel bridges in a line, two customer hosts on one I-SID at the
# ends, one bridge in the middle that only transits.
#
#   h1 ── eth2 [ a ] eth1 ── eth1 [ t ] eth2 ── eth1 [ c ] eth2 ── h2
#                 eth3          eth3              eth3
#                   └──────── management (zone mgmt) ───┘
#
# Each bridge's System ID comes from its first SPB port's `hw-id`; the
# management link is the agent's firewall port, the SPB ports are zoneless.
# The check proves the control plane (adjacencies, the FDB naming the far
# bridge), then the data plane: h1 reaches h2 through t, which has no customer
# of its own, and the frames on the backbone are 802.1ah (ethertype 0x88e7).
#
# Needs a wren and an agent that know SPB; the flake registers it only when
# both pins do.
#   nix build .#checks.x86_64-linux.spb -L
{ pkgs, self }:
let
  # The address the test driver's NICs get on each VLAN is 52:54:00:12:<vlan>:<node>;
  # the bridges name theirs by `hw-id` the way a real box does.
  bridge = { mgmt }: { lib, ... }: {
    imports = [ self.nixosModules.sentinel ./test-network-seed.nix ];
    virtualisation.memorySize = 2048;
    networking.firewall.enable = lib.mkForce false;
    networking.interfaces.eth3.ipv4.addresses = [{ address = mgmt; prefixLength = 24; }];
    services.velstra.interface = lib.mkForce "eth3";
    environment.systemPackages = [ pkgs.tcpdump ];
  };
  host = addr: { ... }: {
    virtualisation.vlans = [ (if addr == "198.51.100.1" then 20 else 21) ];
    networking = {
      useDHCP = false;
      firewall.enable = false;
      interfaces.eth1.ipv4.addresses = [{ address = addr; prefixLength = 24; }];
    };
  };
in
pkgs.testers.runNixOSTest {
  name = "sentinel-spb";
  nodes = {
    a = { ... }: { imports = [ (bridge { mgmt = "192.0.2.1"; }) ]; virtualisation.vlans = [ 10 20 30 ]; };
    t = { ... }: { imports = [ (bridge { mgmt = "192.0.2.2"; }) ]; virtualisation.vlans = [ 10 11 30 ]; };
    c = { ... }: { imports = [ (bridge { mgmt = "192.0.2.3"; }) ]; virtualisation.vlans = [ 11 21 30 ]; };
    h1 = host "198.51.100.1";
    h2 = host "198.51.100.2";
  };
  testScript = ''
    start_all()
    bridges = (a, t, c)
    for m in bridges:
        m.wait_for_unit("multi-user.target")
        m.wait_for_unit("velstra.service")
        m.wait_for_unit("wren.service")

    def configure(m, lines):
        script = " ".join(f"'{l}'" for l in lines)
        m.succeed(
            f"su admin -c \"printf '%s\\n' {script} commit save exit | sentinel configure\""
        )

    def mac(m, ifname):
        return m.succeed(f"cat /sys/class/net/{ifname}/address").strip()

    def bridge_lines(m, customer):
        lines = [
            "set firewall global default-action accept",
            "set interface eth3 zone mgmt",
            f"set interface eth1 hw-id {mac(m, 'eth1')}",
            f"set interface eth2 hw-id {mac(m, 'eth2')}",
            "set protocols spb interface eth1",
            "set protocols spb interface eth2",
            "set protocols spb hello-interval 1",
            "set protocols spb auth-type hmac-sha256",
            "set protocols spb auth-key spb-lab-key",
            "set protocols spb bvid 4051 mode spbm",
        ]
        if customer:
            # The customer port is the second one: out of the backbone, into
            # the service. The transit bridge is no member of the I-SID.
            lines.remove("set protocols spb interface eth2")
            lines += [
                "set protocols spb service 10000 bvid 4051",
                "set protocols spb service 10000 attachment eth2",
            ]
        return lines

    configure(a, bridge_lines(a, customer=True))
    configure(t, bridge_lines(t, customer=False))
    configure(c, bridge_lines(c, customer=True))

    # Both halves got their table, and the System ID is the first port's NIC.
    for m in bridges:
        m.succeed("grep -q '^\\[spb\\]' /run/sentinel/wren.toml")
        m.succeed("grep -q '^\\[spb\\]' /run/sentinel/velstra.toml")
        m.succeed(f"grep -q 'system-id = \"{mac(m, 'eth1')}\"' /run/sentinel/wren.toml")
    a.succeed("grep -q 'interface = \"eth2\"' /run/sentinel/velstra.toml")
    t.fail("grep -q '\\[\\[spb.service\\]\\]' /run/sentinel/velstra.toml")

    # Control plane: t has two neighbours, and a learns c's B-MAC on the B-VID.
    t.wait_until_succeeds("sentinel show spb adjacency | grep -ci up | grep -qx 2", timeout=120)
    c_bmac = mac(c, "eth1")
    a.wait_until_succeeds(f"sentinel show spb fdb unicast | grep -qi '{c_bmac}'", timeout=120)

    # Data plane: the two customers on I-SID 10000 reach each other across t.
    h1.wait_until_succeeds("ping -c1 -W1 198.51.100.2", timeout=120)
    h2.succeed("ping -c3 -W1 198.51.100.1")

    # And what crosses the backbone is MAC-in-MAC, not the customer frame.
    t.succeed("(timeout 30 tcpdump -c1 -ni eth1 'ether proto 0x88e7' >/tmp/backbone 2>&1 &)")
    h1.succeed("ping -c5 -i0.2 198.51.100.2")
    t.wait_until_succeeds("grep -q '1 packet captured' /tmp/backbone", timeout=40)
  '';
}
