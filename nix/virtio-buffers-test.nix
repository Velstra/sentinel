# Virtio cards whose host offers no mergeable receive buffers. With an MTU above
# 1500, or with large packets from the host, the driver takes a native XDP program
# and never runs it. The data plane has to run in generic mode there.
#
# eth2 is such a card with a zone, and with a VLAN that has another one. eth3 has
# the buffers and is the member of a bond with a zone; eth4 has none and joins that
# bond later, which then has to leave native mode. From each of them one port is
# accepted and one is not, on the firewall and on a host behind it.
{ pkgs, self }:
let
  lib = pkgs.lib;
  python = "${pkgs.python3}/bin/python3";
  # A network of its own for each card; the usual test network has cards that work.
  card = port: slot: mac: buffers: [
    "-netdev socket,id=n${port},mcast=230.0.0.1:${port},localaddr=127.0.0.1"
    "-device virtio-net-pci,netdev=n${port},mac=${mac},addr=${slot},mrg_rxbuf=${buffers},host_mtu=9000"
  ];
  web = port: {
    wantedBy = [ "multi-user.target" ];
    serviceConfig.ExecStart = "${python} -m http.server ${toString port} --directory /var/empty";
  };
  servers = { web-accepted = web 8080; web-refused = web 8081; };
in
pkgs.testers.runNixOSTest {
  name = "sentinel-virtio-buffers";
  globalTimeout = 1200;
  nodes = {
    fw = {
      imports = [ self.nixosModules.sentinel ];
      virtualisation.vlans = [ 1 ];
      virtualisation.memorySize = 2048;
      virtualisation.qemu.options = card "12041" "0x8" "52:54:00:41:00:01" "off"
        ++ card "12042" "0xa" "52:54:00:42:00:01" "on"
        ++ card "12043" "0xc" "52:54:00:43:00:01" "off";
      networking.firewall.enable = lib.mkForce false;
      systemd.services = servers;
      services.velstra.interface = lib.mkForce "eth1";
      services.velstra.appliance = lib.mkForce ((pkgs.formats.toml { }).generate "virtio-buffers.toml" {
        system.hostname = "virtio-buffers";
        interface = [
          { name = "eth1"; zone = "lan"; address = "10.1.0.1/24"; }
          { name = "eth2"; zone = "card"; address = "10.41.0.1/24"; }
          { name = "eth2.20"; zone = "guests"; address = "10.20.0.1/24"; }
          { name = "eth3"; }
          { name = "eth4"; }
          { name = "bond0"; type = "bond"; bond-mode = "active-backup"; member = [ "eth3" ]; zone = "trunk"; address = "10.42.0.1/24"; }
        ];
        zone = { lan = { }; card = { }; guests = { }; trunk = { }; };
        firewall = { default_action = "drop"; stateful = true; };
        rule = map (zone: { name = "web-${zone}"; from = zone; proto = "tcp"; port = 8080; action = "accept"; })
          [ "card" "guests" "trunk" ];
      });
    };
    lan = {
      virtualisation.vlans = [ 1 ];
      virtualisation.memorySize = 512;
      networking.firewall.enable = false;
      networking.useDHCP = false;
      networking.interfaces.eth1.ipv4.addresses = lib.mkForce [ { address = "10.1.0.2"; prefixLength = 24; } ];
      networking.defaultGateway = "10.1.0.1";
      systemd.services = servers;
    };
    outside = {
      virtualisation.vlans = [ ];
      virtualisation.memorySize = 512;
      virtualisation.qemu.options = card "12041" "0x8" "52:54:00:41:00:02" "on"
        ++ card "12042" "0xa" "52:54:00:42:00:02" "on"
        ++ card "12043" "0xc" "52:54:00:43:00:02" "on";
      networking.firewall.enable = false;
      networking.useDHCP = false;
    };
  };
  testScript = ''
    problems = []

    def link(mac):
        return outside.succeed(f"basename $(dirname $(grep -l {mac} /sys/class/net/*/address))").strip()

    def space(name, mac, address, gateway, vlan=None):
        """The outside end of one card, in a namespace of its own."""
        card = link(mac)
        outside.succeed(f"ip netns add {name}; ip link set {card} netns {name}; ip -n {name} link set {card} up")
        ends = [(card, address, gateway)]
        if vlan:
            outside.succeed(f"ip -n {name} link add link {card} name tagged type vlan id 20; ip -n {name} link set tagged up")
            ends.append(("tagged", *vlan))
        for table, (dev, own, via) in enumerate(ends, 10):
            outside.succeed(
                f"ip -n {name} address add {own}/24 dev {dev}",
                f"ip -n {name} rule add from {own} table {table}",
                f"ip -n {name} route add 10.1.0.0/24 via {via} dev {dev} table {table}",
                f"ip -n {name} route add {via}/32 dev {dev} table {table}",
            )

    def passes(name, own, target, port):
        return outside.execute(
            f"ip netns exec {name} curl -s -o /dev/null --max-time 3 --interface {own} http://{target}:{port}/")[0] == 0

    WAYS = [
        ("the card", "plain", "10.41.0.2", "10.41.0.1"),
        ("a VLAN on it", "plain", "10.20.0.2", "10.20.0.1"),
        ("a bond over a good card", "bonded", "10.42.0.2", "10.42.0.1"),
    ]

    def judge(when, ways=WAYS):
        fw.wait_until_succeeds("sentinel agent-query status | grep -qx Ready", timeout=120)
        for what, name, own, box in ways:
            for target in (box, "10.1.0.2"):
                # The accepted port first: a dead link refuses everything as well.
                if not any(passes(name, own, target, 8080) for _ in range(10)):
                    problems.append(f"{when}: over {what} the accepted port of {target} is not reached")
                if passes(name, own, target, 8081):
                    problems.append(f"{when}: over {what} the refused port of {target} is open")
        print(f"RESULT {when}: {fw.succeed('sentinel agent-query hooks').strip()} {problems}")

    fw.start(allow_reboot=True)
    start_all()
    for machine in (fw, lan, outside):
        machine.wait_for_unit("multi-user.target")
    lan.wait_for_open_port(8081)
    # Without this the test shows nothing: bit 15 is VIRTIO_NET_F_MRG_RXBUF.
    for card, buffers in (("eth2", "0"), ("eth3", "1"), ("eth4", "0")):
        assert fw.succeed(f"cut -c16 /sys/class/net/{card}/device/features").strip() == buffers, card
    space("plain", "52:54:00:41:00:02", "10.41.0.2", "10.41.0.1", ("10.20.0.2", "10.20.0.1"))
    space("bonded", "52:54:00:42:00:02", "10.42.0.2", "10.42.0.1")
    space("late", "52:54:00:43:00:02", "10.42.0.2", "10.42.0.1")

    with subtest("at the first boot"):
        judge("first boot")

    # Otherwise the next step does not show that the bond leaves native mode.
    assert '"bond0":{"xdp":"native"}' in fw.succeed("sentinel agent-query hooks")

    with subtest("a card that joins the bond later, and is the only one left"):
        out = fw.succeed("printf '%s\\n' 'set interface bond0 member eth4' commit "
                         "'delete interface bond0 member eth3' commit save exit | sentinel configure 2>&1")
        assert out.count("commit ok") == 2, out
        judge("joined later", [("a bond over the late one", "late", "10.42.0.2", "10.42.0.1")])

    with subtest("after a reboot"):
        fw.reboot()
        fw.wait_for_unit("multi-user.target")
        judge("after a reboot", [*WAYS[:2], ("a bond over the late one", "late", "10.42.0.2", "10.42.0.1")])

    assert not problems, "\n".join(problems)
  '';
}
