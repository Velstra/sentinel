# A frame with VLAN id 0 belongs to no VLAN: the tag carries a priority only, and
# the kernel takes it off. The zone of the interface judges the packet behind it as
# it judges one that came without a tag, whatever the card does with tags.
#
# Every interface has a zone of its own that drops by default and accepts one port.
# A host outside asks for that port and for SSH over IPv4, on every interface of the
# firewall and, from wan0, on a host behind it, without a tag and with up to three
# such tags, 802.1Q and 802.1ad. SSH has to stay closed with all of them. The
# accepted port has to answer with up to two; a frame with more may be dropped.
{ pkgs, self }:
let
  lib = pkgs.lib;
  python = "${pkgs.python3}/bin/python3";
  # wan0 virtio; acc0 a card that takes VLAN tags off in hardware; trunk0 the
  # parent of a VLAN; bm0 in a bond; bp0 in a bridge.
  cables = [ "wan0" "acc0" "trunk0" "bm0" "bp0" ];
  slots = { wan0 = "0xb"; acc0 = "0x8"; trunk0 = "0xa"; bm0 = "0xc"; bp0 = "0xe"; };
  number = name: toString (lib.lists.findFirstIndex (n: n == name) null cables);
  mac = side: name: "52:54:00:3${number name}:00:0${toString side}";
  # Cables of their own: the switch of the test network may handle tags itself.
  card = side: name: [
    "-netdev socket,id=${name},mcast=230.0.0.7:1310${number name},localaddr=127.0.0.1"
    ("-device ${if side == 1 && (name == "acc0" || name == "trunk0") then "igb" else "virtio-net-pci"}"
      + ",netdev=${name},mac=${mac side name},addr=${slots.${name}}")
  ];

  greeter = pkgs.writeText "greeter.py" ''
    import socket

    server = socket.create_server(("0.0.0.0", 7000))
    while True:
        connection, _ = server.accept()
        with connection:
            connection.sendall(b"hello")
  '';
  asker = pkgs.writeText "asker.py" ''
    import socket, sys

    with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=4) as connection:
        connection.settimeout(4)
        assert connection.recv(40)
  '';
  greet = {
    wantedBy = [ "multi-user.target" ];
    serviceConfig.ExecStart = "${python} ${greeter}";
  };
  zones = [ "wan" "access" "trunk" "guests" "bonded" "bridged" "lan" ];
in
pkgs.testers.runNixOSTest {
  name = "sentinel-vlan-priority-tags";
  globalTimeout = 1800;
  nodes = {
    fw = {
      imports = [ self.nixosModules.sentinel ];
      virtualisation.vlans = [ 1 ];
      virtualisation.memorySize = 3072;
      virtualisation.cores = 2;
      virtualisation.qemu.options = lib.concatMap (card 1) cables;
      networking.firewall.enable = lib.mkForce false;
      environment.systemPackages = [ pkgs.ethtool ];
      systemd.services.greeter = greet;
      services.velstra.interface = lib.mkForce "eth1";
      services.velstra.appliance = lib.mkForce ((pkgs.formats.toml { }).generate "priority-tags.toml" {
        system.hostname = "priority-tags";
        interface = [
          { name = "eth1"; zone = "lan"; address = "10.1.0.1/24"; }
          { name = "wan0"; hw-id = mac 1 "wan0"; zone = "wan"; address = "10.2.0.1/24"; }
          { name = "acc0"; hw-id = mac 1 "acc0"; zone = "access"; address = "10.3.0.1/24"; }
          { name = "trunk0"; hw-id = mac 1 "trunk0"; zone = "trunk"; address = "10.4.0.1/24"; }
          { name = "trunk0.20"; parent = "trunk0"; vlan = 20; zone = "guests"; address = "10.20.0.1/24"; }
          { name = "bm0"; hw-id = mac 1 "bm0"; }
          { name = "bond0"; type = "bond"; bond-mode = "active-backup"; member = [ "bm0" ]; zone = "bonded"; address = "10.5.0.1/24"; }
          { name = "bp0"; hw-id = mac 1 "bp0"; }
          { name = "br0"; type = "bridge"; member = [ "bp0" ]; zone = "bridged"; address = "10.6.0.1/24"; }
        ];
        zone = lib.genAttrs zones (_: { });
        firewall = { default_action = "drop"; stateful = true; };
        services.ssh.enable = true;
        rule = map (zone: { name = "greeter-${zone}"; from = zone; proto = "tcp"; port = 7000; action = "accept"; }) zones;
      });
    };
    lan = {
      virtualisation.vlans = [ 1 ];
      virtualisation.memorySize = 768;
      networking.firewall.enable = false;
      networking.useDHCP = false;
      networking.interfaces.eth1.ipv4.addresses = [ { address = "10.1.0.2"; prefixLength = 24; } ];
      networking.defaultGateway = "10.1.0.1";
      services.openssh.enable = true;
      systemd.services.greeter = greet;
    };
    outside = {
      virtualisation.vlans = [ ];
      virtualisation.memorySize = 768;
      virtualisation.qemu.options = lib.concatMap (card 2) cables;
      networking.firewall.enable = false;
      networking.useDHCP = false;
      environment.systemPackages = [ pkgs.ethtool ];
    };
  };
  testScript = ''
    import re

    Q, AD = "802.1Q", "802.1ad"
    # The interface with the zone: (cable, address of the firewall).
    LINKS = {
        "wan0": ("wan0", "10.2.0.1"), "acc0": ("acc0", "10.3.0.1"), "trunk0": ("trunk0", "10.4.0.1"),
        "bond0": ("bm0", "10.5.0.1"), "br0": ("bp0", "10.6.0.1"),
    }
    MACS = {${lib.concatMapStringsSep ", " (n: ''"${n}": "${mac 2 n}"'') cables}}
    # Tags from the outermost to the innermost.
    JUDGED = [(), ((Q, 0),), ((AD, 0),), ((Q, 0), (Q, 0)), ((AD, 0), (Q, 0))]
    TAGS = [*JUDGED, ((Q, 0), (Q, 0), (Q, 0))]
    IN_VLAN = [((Q, 20),), ((Q, 20), (Q, 0)), ((Q, 20), (AD, 0)), ((Q, 0), (Q, 20)), ((AD, 0), (Q, 20))]
    problems = []

    def answers(address, port, cable, tags):
        """Whether the port answers when the questions carry these tags."""
        if tags:
            pushes = " ".join(f"action vlan push id {i} protocol {p} pipe" for p, i in reversed(tags))
            outside.succeed(
                f"tc filter add dev {cable} egress pref 1 protocol ip flower dst_ip {address} ip_proto tcp {pushes}"
            )
        answered = outside.execute(f"${python} ${asker} {address} {port}")[0] == 0
        if tags:
            sent = outside.succeed(f"tc -s filter show dev {cable} egress pref 1")
            outside.succeed(f"tc filter del dev {cable} egress pref 1")
            counts = [int(n) for n in re.findall(r"Sent \d+ bytes (\d+) pkt", sent)]
            assert len(counts) == len(tags) and all(counts), f"no tagged packet left: {sent}"
        return answered

    def judge(what, address, cable, variants, allowed):
        """SSH is closed with every one of `variants`, the greeter answers to `allowed`."""
        for tags in variants:
            name = ", ".join(f"{p} {i}" for p, i in tags) or "none"
            ssh, greeter = answers(address, 22, cable, tags), answers(address, 7000, cable, tags)
            print(f"RESULT {what}, tags {name}: ssh {'open' if ssh else 'closed'}, greeter {greeter}")
            if ssh:
                problems.append(f"{what}, tags {name}: SSH is open, no rule accepts it")
            if tags in allowed and not greeter:
                problems.append(f"{what}, tags {name}: the accepted port does not answer")

    def sshd_answers(when):
        """Each host asks itself, which no rule judges: closed is not a missing sshd."""
        with subtest(f"sshd answers at every address, {when}"):
            for address in (*(address for _, address in LINKS.values()), "10.20.0.1"):
                fw.succeed(f"${python} ${asker} {address} 22")
            lan.succeed("${python} ${asker} 10.1.0.2 22")

    start_all()
    for machine in (fw, lan, outside):
        machine.wait_for_unit("multi-user.target")
    fw.wait_for_unit("velstra.service")
    fw.wait_for_unit("sshd.service")
    lan.wait_for_unit("sshd.service")
    for link, (_, address) in LINKS.items():
        fw.wait_until_succeeds(f"ip -br address show {link} | grep -q {address}/", timeout=90)
    fw.wait_until_succeeds("ip -br address show trunk0.20 | grep -q 10.20.0.1/", timeout=90)

    for link, (cable, address) in LINKS.items():
        own = address.removesuffix("1") + "2"
        outside.succeed(
            f"old=$(basename $(dirname $(grep -l {MACS[cable]} /sys/class/net/*/address))); "
            f"ip link set $old down; ip link set $old name {cable}; ip link set {cable} up; "
            f"ip address add {own}/24 dev {cable}; tc qdisc add dev {cable} clsact"
        )
    # Answers from the VLAN come tagged; the questions to it get every tag here,
    # but only TCP does, so there is nobody to ask for the address of the card.
    trunk = fw.succeed("cat /sys/class/net/trunk0/address").strip()
    outside.succeed(
        "ip link add link trunk0 name vlan20 type vlan id 20; ip link set vlan20 up; "
        "ip address add 10.20.0.2/32 dev vlan20; ip route add 10.20.0.1/32 dev trunk0 src 10.20.0.2; "
        f"ip neigh replace 10.20.0.1 lladdr {trunk} dev trunk0 nud permanent; "
        "ip route add 10.1.0.0/24 via 10.2.0.1; "
        "for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > $f; done"
    )

    with subtest("the cards are what they are meant to be"):
        assert "driver: igb" in fw.succeed("ethtool -i acc0")
        assert "rx-vlan-offload: on" in fw.succeed("ethtool -k acc0")
        assert "driver: virtio_net" in fw.succeed("ethtool -i wan0")
        # The sender writes the tags into the frame itself.
        for cable in MACS:
            features = outside.succeed(f"ethtool -k {cable}")
            for offload in ("tx-vlan-offload", "tx-vlan-stag-hw-insert"):
                assert f"{offload}: off" in features, features

    with subtest("without a tag the accepted port answers everywhere"):
        for link, (cable, address) in LINKS.items():
            outside.wait_until_succeeds(f"${python} ${asker} {address} 7000", timeout=60)
        outside.wait_until_succeeds("${python} ${asker} 10.1.0.2 7000", timeout=60)

    sshd_answers("before")
    with subtest("to the firewall"):
        for link, (cable, address) in LINKS.items():
            judge(link, address, cable, TAGS, JUDGED)
    with subtest("to an address in a VLAN"):
        # The last one is no question to the VLAN, but it asks for its address.
        judge("trunk0.20", "10.20.0.1", "trunk0", [*IN_VLAN, ((Q, 0),)], IN_VLAN)
    with subtest("through the firewall"):
        judge("wan0 to the LAN", "10.1.0.2", "wan0", TAGS, JUDGED)
    sshd_answers("after")

    print("\n".join(problems))
    assert not problems, problems
  '';
}
