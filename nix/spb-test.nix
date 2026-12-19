# Shortest path bridging (IEEE 802.1aq) end to end through the appliance CLI:
# three Sentinel bridges in a line, a customer host at each end, one bridge in
# the middle (core) that only transits. The same scenario as fabric's
# tests/e2e/spb.sh, but every table is rendered by Sentinel from `set` lines.
#
#   h1 ── eth2 [ a ] eth1 ── eth1 [ core ] eth2 ── eth1 [ c ] eth2 ── h2
#            eth3 ──────────────── eth3 ───────────────── eth3   (management)
#
# SPBM: the hosts' untagged frames join I-SID 10000 on B-VID 4051 (a
# port-based attachment). SPBV: their VLAN 7 joins Base VID 100, each bridge
# with its own SPVID (101, 102, 103). Each bridge's System ID comes from its
# first SPB port's `hw-id`; the management link is the agent's firewall port,
# and the SPB ports are zoneless with room for the 22-byte backbone header.
#
# Proves the control plane (adjacencies, the far bridge in the FDB), then the
# data plane: each host reaches the other in both services, core forwards without
# a customer of its own, and the backbone carries 802.1ah frames with B-VID
# 4051 and I-SID 10000, and SPBV frames with the ingress bridge's SPVID.
#
# Needs a wren and an agent that know SPB; the flake registers it only when
# both pins do.
#   nix build .#checks.x86_64-linux.spb -L
{ pkgs, self }:
let
  bridge = { mgmt, vlans }: { lib, ... }: {
    imports = [ self.nixosModules.sentinel ./test-network-seed.nix ];
    virtualisation.memorySize = 2048;
    virtualisation.vlans = vlans;
    networking.firewall.enable = lib.mkForce false;
    networking.interfaces.eth3.ipv4.addresses = [{ address = mgmt; prefixLength = 24; }];
    services.velstra.interface = lib.mkForce "eth3";
    environment.systemPackages = [ pkgs.tshark ];
  };
  host = { lan, addr, vaddr }: { ... }: {
    virtualisation.vlans = [ lan ];
    networking = {
      useDHCP = false;
      firewall.enable = false;
      interfaces.eth1.ipv4.addresses = [{ address = addr; prefixLength = 24; }];
      vlans.vlan7 = { id = 7; interface = "eth1"; };
      interfaces.vlan7.ipv4.addresses = [{ address = vaddr; prefixLength = 24; }];
    };
  };
in
pkgs.testers.runNixOSTest {
  name = "sentinel-spb";
  nodes = {
    a = bridge { mgmt = "203.0.113.1"; vlans = [ 10 20 30 ]; };
    core = bridge { mgmt = "203.0.113.2"; vlans = [ 10 11 30 ]; };
    c = bridge { mgmt = "203.0.113.3"; vlans = [ 11 21 30 ]; };
    h1 = host { lan = 20; addr = "192.0.2.1"; vaddr = "198.51.100.1"; };
    h2 = host { lan = 21; addr = "192.0.2.3"; vaddr = "198.51.100.3"; };
  };
  testScript = ''
    start_all()
    bridges = (a, core, c)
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

    def bridge_lines(m, spvid, customer):
        # Ports first, so the System ID is the first backbone port's NIC.
        backbone = ["eth1"] if customer else ["eth1", "eth2"]
        lines = [
            "set firewall global default-action accept",
            "set interface eth3 zone mgmt",
            f"set interface eth1 hw-id {mac(m, 'eth1')}",
            f"set interface eth2 hw-id {mac(m, 'eth2')}",
        ]
        for port in backbone:
            lines += [f"set interface {port} mtu 1600", f"set protocols spb interface {port}"]
        lines += [
            "set protocols spb hello-interval 1",
            "set protocols spb learned-macs 16384",
            "set protocols spb auth-type hmac-sha256",
            "set protocols spb auth-key spb-lab-key",
            "set protocols spb bvid 4051 mode spbm",
            "set protocols spb bvid 100 mode spbv",
            f"set protocols spb bvid 100 spvid {spvid}",
        ]
        if customer:
            lines += [
                "set protocols spb service 10000 bvid 4051",
                "set protocols spb service 10000 attachment eth2",
                "set protocols spb bvid 100 attachment eth2 vid 7",
            ]
        return lines

    configure(a, bridge_lines(a, 101, customer=True))
    configure(core, bridge_lines(core, 102, customer=False))
    configure(c, bridge_lines(c, 103, customer=True))

    # Both halves got their table, from the same section.
    for m in bridges:
        m.succeed("grep -q '^\\[spb\\]' /run/sentinel/wren.toml")
        m.succeed("grep -q '^\\[spb\\]' /run/sentinel/velstra.toml")
        m.succeed(f"grep -q 'system-id = \"{mac(m, 'eth1')}\"' /run/sentinel/wren.toml")
        m.succeed("grep -qx 'learned_macs = 16384' /run/sentinel/velstra.toml")
    a.succeed("grep -q 'interface = \"eth2\"' /run/sentinel/velstra.toml")
    core.fail("grep -q '\\[\\[spb.service\\]\\]' /run/sentinel/velstra.toml")

    # Control plane: core has two neighbours, a learns c's B-MAC on the B-VID.
    core.wait_until_succeeds("sentinel show spb adjacency | grep -ci up | grep -qx 2", timeout=120)
    a.wait_until_succeeds(f"sentinel show spb fdb unicast | grep -qi '{mac(c, 'eth1')}'", timeout=120)
    for m in bridges:
        m.wait_until_succeeds("journalctl -u velstra | grep -q 'spb: snapshot complete'", timeout=60)

    def capture(name):
        core.succeed(f"rm -f /tmp/{name}.pcap; (tshark -i eth1 -a duration:120 -w /tmp/{name}.pcap >/dev/null 2>&1 &)")
        core.wait_until_succeeds(f"test -s /tmp/{name}.pcap", timeout=10)

    def stop_capture():
        # Matched by process name: `pgrep -f` would find the shell running it.
        core.succeed("pkill -INT -x tshark")
        core.wait_until_succeeds("! pgrep -x tshark && ! pgrep -x dumpcap", timeout=20)

    def fields(name, display, *names):
        flags = " ".join(f"-e {n}" for n in names)
        return core.succeed(
            f"tshark -n -r /tmp/{name}.pcap -Y '{display}' -T fields -E separator=, "
            f"-E occurrence=f {flags} | sort -u"
        ).split()

    # SPBM: the hosts reach each other across core, inside I-SID 10000.
    capture("spbm")
    h1.wait_until_succeeds("ping -c1 -W1 192.0.2.3", timeout=120)
    h1.succeed("ping -c3 -i0.2 -W2 192.0.2.3")
    h2.succeed("ping -c3 -i0.2 -W2 192.0.2.1")
    stop_capture()
    got = fields("spbm", "ieee8021ah.isid", "ieee8021ad.id", "ieee8021ah.isid")
    assert got == ["4051,10000"], f"backbone frames read as {got}"

    # SPBV: VLAN 7 rides Base VID 100, tagged with its ingress bridge's SPVID.
    capture("spbv")
    h1.wait_until_succeeds("ping -c1 -W1 198.51.100.3", timeout=60)
    h2.succeed("ping -c3 -i0.2 -W2 198.51.100.1")
    stop_capture()
    got = fields("spbv", "icmp", "ieee8021ad.id")
    assert got == ["101", "103"], f"SPBV frames carry {got}"
  '';
}
