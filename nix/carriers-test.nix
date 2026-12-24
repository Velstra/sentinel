# Links that only carry others: a trunk port and a bridge, each without a zone and
# with a VLAN that has one.
#
# The host on their segments sends IPv6 without a tag to the MAC of the link, for
# the firewall and for a host on the LAN. No zone judges that, so it must not get
# in, from the boot on, after the port went and came back, and after commits. With
# an address of its own the port has IPv6 again, which also shows that the packets
# of this test would arrive. The VLANs have IPv6 all the time.
{ pkgs, self }:
let
  lib = pkgs.lib;
  python = "${pkgs.python3}/bin/python3";
  receiver = pkgs.writeText "receiver.py" ''
    import socket

    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.bind(("::", 9998))
    with open("/run/received", "a", buffering=1) as log:
        while True:
            log.write(s.recvfrom(100)[0].decode() + "\n")
  '';
  # Every flow has a word of its own: the way it takes, and where it goes.
  sender = pkgs.writeText "sender.py" ''
    import socket, time

    flows = []
    for way, source in (("port", "fd00:92::2"), ("bridge", "fd00:93::2"),
                        ("port-vlan", "fd00:20::2"), ("bridge-vlan", "fd00:30::2")):
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        s.bind((source, 0))
        flows += [(s, f"{way} {to}".encode(), address)
                  for to, address in (("box", "fd00:1::1"), ("lan", "fd00:1::2"))]
    while True:
        for s, word, address in flows:
            try:
                s.sendto(word, (address, 9998))
            except OSError:
                pass
        time.sleep(0.02)
  '';
  receive = {
    wantedBy = [ "multi-user.target" ];
    serviceConfig = { ExecStart = "${python} ${receiver}"; Restart = "always"; };
  };
in
pkgs.testers.runNixOSTest {
  name = "sentinel-carriers";
  globalTimeout = 900;
  nodes = {
    fw = {
      imports = [ self.nixosModules.sentinel ];
      virtualisation.vlans = [ 1 2 3 ];
      virtualisation.memorySize = 2048;
      networking.firewall.enable = lib.mkForce false;
      systemd.services.receiver = receive;
      services.velstra.interface = lib.mkForce "eth1";
      services.velstra.appliance = lib.mkForce ((pkgs.formats.toml { }).generate "carriers.toml" {
        system.hostname = "carriers";
        interface = [
          { name = "eth1"; zone = "lan"; address6 = "fd00:1::1/64"; }
          { name = "eth2"; }
          { name = "eth2.20"; zone = "guests"; address6 = "fd00:20::1/64"; }
          { name = "eth3"; }
          { name = "br0"; type = "bridge"; member = [ "eth3" ]; }
          { name = "br0.30"; zone = "guests"; address6 = "fd00:30::1/64"; }
        ];
        zone = { lan = { }; guests = { }; };
        firewall = { default_action = "drop"; stateful = true; };
        rule = [
          { name = "guests"; from = "guests"; proto = "udp"; port = 9998; action = "accept"; }
        ];
      });
    };
    lan = {
      virtualisation.vlans = [ 1 ];
      virtualisation.memorySize = 512;
      networking.firewall.enable = false;
      networking.useDHCP = false;
      networking.interfaces.eth1.ipv6.addresses = [ { address = "fd00:1::2"; prefixLength = 64; } ];
      networking.defaultGateway6 = { address = "fd00:1::1"; interface = "eth1"; };
      systemd.services.receiver = receive;
    };
    outside = {
      virtualisation.vlans = [ 2 3 ];
      virtualisation.memorySize = 512;
      networking.firewall.enable = false;
      networking.useDHCP = false;
    };
  };
  testScript = ''
    CARRIERS = ("eth2", "br0")
    WORDS = [f"{way} {to}" for way in ("port", "bridge") for to in ("box", "lan")]
    problems = []

    def configure(*lines):
        commands = " ".join(f"'{line}'" for line in (*lines, "commit", "save", "exit"))
        out = fw.succeed(f"su admin -c \"printf '%s\\n' {commands} | sentinel configure\" 2>&1")
        print(out)
        assert "commit ok" in out, out
        return out

    def heard(word):
        node = fw if word.endswith("box") else lan
        return node.execute(f"grep -qx '{word}' /run/received")[0] == 0

    def check(what, allowed=()):
        """What arrives in five seconds, once the VLANs carry traffic."""
        for node in (fw, lan):
            node.succeed(": > /run/received")
            to = "box" if node is fw else "lan"
            for way in ("port", "bridge"):
                node.wait_until_succeeds(f"grep -qx '{way}-vlan {to}' /run/received", timeout=90)
        fw.sleep(5)
        off = {link: fw.succeed(f"cat /proc/sys/net/ipv6/conf/{link}/disable_ipv6").strip() for link in CARRIERS}
        found = [word for word in WORDS if heard(word)]
        print(f"RESULT {what}: IPv6 off: {off}, without a tag: {found}")
        for word in WORDS:
            if (word in found) != (word in allowed):
                problems.append(f"{what}: {word}: {'arrived' if word in found else 'did not arrive'}")

    start_all()
    for node in (fw, lan, outside):
        node.wait_for_unit("multi-user.target")
    macs = {link: fw.succeed(f"cat /sys/class/net/{link}/address").strip() for link in CARRIERS}

    def segment(link, carrier, net, tag, vlan):
        """Its own way out for each source, straight to the MAC of the carrier."""
        outside.succeed(
            f"ip link set {link} up",
            f"ip link add link {link} name tagged{tag} type vlan id {tag}",
            f"ip link set tagged{tag} up",
            f"ip address add {vlan}::2/64 dev tagged{tag} nodad",
            f"ip -6 route add default via {vlan}::1 dev tagged{tag} table {tag}",
            f"ip -6 rule add from {vlan}::2 table {tag}",
            f"ip address add {net}::2/64 dev {link} nodad",
            f"ip -6 route add default via {net}::1 dev {link} table 1{tag}",
            f"ip -6 rule add from {net}::2 table 1{tag}",
            f"ip neighbour replace {net}::1 lladdr {macs[carrier]} dev {link}",
        )

    segment("eth1", "eth2", "fd00:92", 20, "fd00:20")
    segment("eth2", "br0", "fd00:93", 30, "fd00:30")
    outside.succeed("systemd-run --unit=sender ${python} ${sender}")

    with subtest("after a boot"):
        check("boot")

    with subtest("the port goes and comes back"):
        fw.succeed(
            "device=$(basename $(readlink -f /sys/class/net/eth2/device)); "
            "driver=$(readlink -f /sys/class/net/eth2/device/driver); "
            "echo $device > $driver/unbind; sleep 1; echo $device > $driver/bind"
        )
        fw.wait_until_succeeds("test -e /sys/class/net/eth2.20", timeout=60)
        check("came back")

    with subtest("with an address the port has IPv6 again"):
        out = configure("set interface eth2 address6 fd00:92::1/64")
        assert "no zone assigned" in out, out
        check("address", allowed=("port box", "port lan"))

    with subtest("and without it no longer"):
        configure("delete interface eth2 address6")
        check("address removed")

    print("\n".join(problems))
    assert not problems, problems
  '';
}
