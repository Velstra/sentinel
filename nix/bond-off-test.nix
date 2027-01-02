# What is switched off or taken out of the configuration lets nothing in: a bond
# with and without a zone, its members one by one, a bridge, a VLAN and a card. A
# bond that waits stays closed until it is deleted, and a card that leaves its bond
# works on its own. A member of a bond still gets the frames of ARP monitoring
# and LLDP. Going back to an earlier configuration without nft leaves a bond
# without members and everything else as it was.
#
# A neighbour sends all the time, to the address of the bond and to those of the
# cards, tagged and untagged, for the box itself and for a host behind it. The
# agent runs. The reverse path check is off where IPv4 comes in, so that it does
# not hide anything.
{ pkgs, self }:
let
  lib = pkgs.lib;
  python = "${pkgs.python3}/bin/python3";
  recorder = links: {
    description = "test recorder";
    wantedBy = [ "sysinit.target" ];
    before = [ "sysinit.target" "systemd-networkd.service" "sentinel-boot.service" ];
    unitConfig.DefaultDependencies = false;
    serviceConfig = {
      ExecStart = "${python} -u ${./bond-hold-rx.py} /run/hold-rx.jsonl" + lib.optionalString (links != "") " --links ${links}";
      Restart = "on-failure";
    };
  };
in
pkgs.testers.runNixOSTest {
  name = "sentinel-bond-off";
  globalTimeout = 2700;
  nodes = {
    fw = {
      imports = [ self.nixosModules.sentinel ];
      # eth1, eth2: the neighbour. eth3: LAN. eth4: no zone.
      virtualisation = { vlans = [ 1 1 3 4 ]; memorySize = 2048; };
      networking.firewall.enable = lib.mkForce false;
      networking.useDHCP = false;
      services.velstra.interface = lib.mkForce "eth3";
      services.velstra.appliance = lib.mkForce (pkgs.writeText "bond-off.toml" ''
        [system]
        hostname = "bond-off"
        [firewall]
        default_action = "drop"
        stateful = true
        [[interface]]
        name = "eth3"
        zone = "lan"
        address = "10.0.3.1/24"
        address6 = "fd00:3::1/64"
        [[interface]]
        name = "eth4"
        address = "10.0.4.1/24"
        address6 = "fd00:4::1/64"
      '');
      systemd.services.hold-rx = recorder "bond0,br0,eth1,eth2,eth1.20";
      environment.systemPackages = [ pkgs.iproute2 pkgs.nftables pkgs.procps ];
      # For a bond that stays closed although the firewall holds it.
      systemd.services.sentinel-bond-release.unitConfig.ConditionPathExists = "!/run/test-closed";
    };
    outside = {
      virtualisation = { vlans = [ 1 4 ]; memorySize = 512; };
      networking = {
        useDHCP = false;
        firewall.enable = false;
        interfaces.eth1.ipv4.addresses = [ { address = "10.0.1.2"; prefixLength = 24; } ];
        interfaces.eth2.ipv4.addresses = [ { address = "10.0.4.2"; prefixLength = 24; } ];
      };
      services.lldpd.enable = true;
    };
    lan = {
      virtualisation = { vlans = [ 3 ]; memorySize = 512; };
      networking = {
        useDHCP = false;
        firewall.enable = false;
        interfaces.eth1 = {
          ipv4.addresses = [ { address = "10.0.3.2"; prefixLength = 24; } ];
          ipv6.addresses = [ { address = "fd00:3::2"; prefixLength = 64; } ];
        };
        defaultGateway = { address = "10.0.3.1"; interface = "eth1"; };
        defaultGateway6 = { address = "fd00:3::1"; interface = "eth1"; };
      };
      systemd.services.hold-rx = recorder "";
    };
  };
  testScript = ''
    import hashlib, json, os, shlex
    from pathlib import Path

    ${import ./bond-hold-record.nix { inherit pkgs; }}
    MAC = "02:00:00:00:01:01"
    TARGETS = {
        "own": ("10.0.1.1", "fd00:1::1"),  # the box, on the address of the link
        "box": ("10.0.4.1", "fd00:4::1"),  # the box, on another address
        "lan": ("10.0.3.2", "fd00:3::2"),  # a host behind the box
    }
    receipt: dict = {}
    problems: list = []

    def configure(*lines, save=False, commit="commit", works=True, run="sentinel configure"):
        script = "\n".join([*lines, commit, *(["save"] if save else []), "exit"]) + "\n"
        status, output = fw.execute("printf %s " + shlex.quote(script) + f" | {run} 2>&1")
        applied = "commit ok" in output or "applied live" in output
        assert (status == 0 and applied) == works, output
        return output

    def expect(name, command, wanted=True, node=None):
        status, output = (node or fw).execute(command + " 2>&1")
        if (status == 0) != wanted:
            print("---", name, command, output)
            problems.append((name, command, output[-600:]))

    def link(name, *more):
        return [
            f"set interface {name}", *(f"set interface {name} {line}" for line in more),
            f"set interface {name} zone wan",
            f"set interface {name} address 10.0.1.1/24", f"set interface {name} address6 fd00:1::1/64",
            # A name with a dot is no part of the name of a setting.
            *([] if "." in name else [f"set system sysctl net.ipv4.conf.{name}.rp_filter value 0"]),
        ]

    ALLOW = [f"set firewall rule allowed {part}" for part in ("from wan", "proto udp", "port 7001", "action accept")]
    BOND = ["set interface eth1", "set interface eth2"] + link(
        "bond0", "type bond", "bond-mode balance-xor", f"mac {MAC}", "member eth1", "member eth2")

    def fw_now():
        return float(fw.succeed("date +%s.%N"))

    def arrived(since):
        found: dict = {}
        for node in (fw, lan):
            for stream, seen in record(node, since)["streams"].items():
                n, first, last = found.get(stream, (0, seen["first"], seen["last"]))
                found[stream] = (n + seen["rows"], min(first, seen["first"]), max(last, seen["last"]))
        return {name: [n, round(first - since, 3), round(last - since, 3)] for name, (n, first, last) in sorted(found.items())}

    def nothing(name, since, only=""):
        """No packet since `since`, or none of those the firewall refuses."""
        report = {key: value for key, value in arrived(since).items() if key.startswith(only)}
        receipt[name] = report
        print(f"=== {name}:", sum(value[0] for value in report.values()), "packets")
        for key, value in report.items():
            print("  ", key, value)
        if report:
            problems.append((name, report))

    def missing(name, since, sender):
        """What of the allowed port has not arrived at the host behind the box."""
        report = arrived(since)
        print(f"=== {name}: allowed from {sender} since {since}:", {key: value for key, value in report.items() if key.startswith("ok-")})
        return [want for want in (f"ok-{sender}-lan4", f"ok-{sender}-lan6") if want not in report]

    def flows(name, since, sender):
        """The allowed port arrives, so the frames do reach the box."""
        for want in missing(name, since, sender):
            problems.append((name, "the allowed port did not arrive, the test proves nothing", want))

    def usable(name, sender):
        fw.wait_until_succeeds(f"ip -o -4 address show dev {name} | grep -q 10.0.1.1/", timeout=60)
        fw.sleep(4)
        since = fw_now()
        fw.sleep(3)
        flows(name, since, sender)
        nothing(f"{name}: control", since, "no-")

    def off(name, *lines):
        """Commit `lines`, which switch `name` off or delete it."""
        since = fw_now()
        configure(*lines)
        done = fw_now()
        fw.sleep(10)
        nothing(f"{name}: during the commit", since, "no-")
        nothing(f"{name}: after the commit", done + 0.2)
        print(fw.succeed("ip -br link; ip -br address; nft list ruleset; sentinel show interfaces | tail -n 6"))

    start_all()
    for node in (fw, outside, lan):
        node.wait_for_unit("multi-user.target")
    fw.wait_for_unit("velstra.service")
    fw.wait_until_succeeds("journalctl -b -u velstra | grep -q 'Velstra is live'", timeout=180)

    configure(*BOND, *ALLOW, save=True)

    cards = {name: fw.succeed(f"cat /sys/class/net/{name}/bonding_slave/perm_hwaddr").strip() for name in ("eth1", "eth2")}
    print("cards", cards)
    outside.succeed("ip link add link eth1 name eth1.20 type vlan id 20 && ip link set eth1.20 up")
    senders = {"bond": ("eth1", MAC), "eth1": ("eth1", cards["eth1"]), "eth2": ("eth1", cards["eth2"]), "tag": ("eth1.20", cards["eth1"])}
    def send(sender):
        out, mac = senders[sender]
        outside.succeed(f"systemd-run --unit=tx-{sender} ${python} ${./bond-hold-tx.py} {out} {mac} /run/{sender}.json 50")

    for sender in senders:
        streams = [
            {"name": f"{prefix}-{sender}-{name}{family}", "src": src, "dst": dst, "port": port}
            for name, both in TARGETS.items()
            for family, src, dst in (("4", "10.0.1.2", both[0]), ("6", "fd00:1::2", both[1]))
            for prefix, port in (("no", 7000), ("ok", 7001))
        ]
        outside.succeed("printf %s " + shlex.quote(json.dumps(streams)) + f" > /run/{sender}.json")
        send(sender)

    with subtest("a bond with a zone"):
        usable("bond0", "bond")
        off("bond0 disabled", "set interface bond0 disabled true")

    def boot(name, only=""):
        """Save, boot, and nothing arrives, or nothing of what the firewall refuses."""
        since = fw_now()
        configure("set interface eth4 description saved", save=True)
        fw.shutdown()
        fw.start()
        fw.wait_for_unit("multi-user.target")
        fw.wait_until_succeeds("journalctl -b -u velstra | grep -q 'Velstra is live'", timeout=180)
        fw.sleep(10)
        nothing(f"{name}: boot", since, only)
        print(fw.succeed("ip -br link; nft list ruleset"))

    with subtest("the same by an administrator who is not root"):
        configure("delete interface bond0 disabled")
        usable("bond0", "bond")
        since = fw_now()
        output = configure("set interface bond0 disabled true", run="runuser -u admin -- bash -lc 'id -un; sentinel configure'")
        print(output)
        fw.sleep(5)
        expect("administrator", "nft list ruleset | grep '\"bond0\"'")
        nothing("administrator", since, "no-")

    with subtest("disabled while the agent does not run"):
        configure("delete interface bond0 disabled")
        usable("bond0", "bond")
        fw.succeed("systemctl stop velstra.service")
        since = fw_now()
        configure("set interface bond0 disabled true")
        done = fw_now()
        fw.sleep(8)
        # Its hooks stay when the agent stops, and with them the policy.
        nothing("bond0 disabled without the agent: during the commit", since, "no-")
        nothing("bond0 disabled without the agent", done + 0.2)
        expect("bond0 disabled without the agent", "nft list ruleset | grep '\"bond0\"'")

    with subtest("a boot with that bond"):
        boot("bond0 disabled")

    with subtest("it comes back"):
        since = fw_now()
        configure("delete interface bond0 disabled")
        usable("bond0", "bond")
        nothing("bond0 enabled", since, "no-")

    with subtest("its members, one by one"):
        since = fw_now()
        configure("set interface eth1 disabled true")
        fw.sleep(4)
        nothing("eth1 disabled", since, "no-")
        off("eth1 and eth2 disabled", "set interface eth2 disabled true")
        configure("delete interface eth1 disabled", "delete interface eth2 disabled")
        usable("bond0", "bond")

    with subtest("a card leaves the bond and has a zone of its own"):
        since = fw_now()
        configure("delete interface bond0 member eth2", "set interface eth2 zone wan",
                  "set system sysctl net.ipv4.conf.eth2.rp_filter value 0")
        fw.sleep(5)
        flows("eth2", since, "eth2")
        flows("bond0 without eth2", since, "bond")
        nothing("eth2 leaves", since, "no-")
        expect("eth2 leaves", "nft list ruleset | grep '\"eth2\"'", wanted=False)

    with subtest("the member still gets what is not for the IP stack: ARP monitoring and LLDP"):
        # One card, or the bond hears its own questions through the other.
        configure("delete interface eth2 zone", "set interface eth2 disabled true",
                  "set interface bond0 bond-mode active-backup", "set interface bond0 bond arp-interval 200",
                  "set interface bond0 bond arp-target 10.0.1.2", "set services lldp enable true")
        usable("bond0", "bond")
        expect("member", "nft list table inet sentinel_bond_hold | grep '\"eth1\"'")
        # Any frame counts as a sign of life, so only the answers of the target are left.
        outside.succeed("systemctl stop 'tx-*'")
        fw.sleep(5)
        seen = []
        for _ in range(10):
            seen.append(fw.succeed("grep -m1 'MII Status' /proc/net/bonding/bond0").strip())
            fw.sleep(1)
        print("ARP monitoring", seen)
        if set(seen) != {"MII Status: up"}:
            problems.append(("ARP monitoring", seen))
        outside.succeed("ip address del 10.0.1.2/24 dev eth1")
        fw.wait_until_succeeds("grep -m1 'MII Status' /proc/net/bonding/bond0 | grep -w down", timeout=30)
        outside.succeed("ip address add 10.0.1.2/24 dev eth1")
        fw.wait_until_succeeds("grep -m1 'MII Status' /proc/net/bonding/bond0 | grep -w up", timeout=30)
        fw.wait_until_succeeds("lldpcli -f keyvalue show neighbors ports eth1 | grep 'chassis.name=outside'", timeout=90)
        print(fw.succeed("lldpcli show neighbors summary; nft list table inet sentinel_bond_hold"))
        for sender in senders:
            send(sender)

    with subtest("a card that had a zone joins the bond after a boot"):
        configure("delete services lldp", "delete interface bond0 bond arp-interval", "delete interface bond0 bond arp-target",
                  "set interface bond0 bond-mode balance-xor")
        boot("eth2 disabled", "no-")
        configure("delete interface eth2 disabled", "set interface bond0 member eth2")
        usable("bond0", "bond")

    with subtest("without nft: what needs the table is refused, the rest is not"):
        fw.succeed("mount --bind ${pkgs.coreutils}/bin/false ${pkgs.nftables}/bin/nft")
        since = fw_now()
        index = fw.succeed("cat /sys/class/net/bond0/ifindex")
        output = configure("set interface bond0 bond mii-interval 200", works=False)
        print(output)
        assert "closing the bond bond0" in output and "INCOMPLETE" not in output, output
        configure("set interface eth4 description other")
        fw.sleep(3)
        expect("refused", f"test $(cat /sys/class/net/bond0/ifindex) = {index}")
        flows("refused", fw_now() - 2, "bond")
        nothing("refused", since, "no-")
        fw.wait_until_succeeds("umount ${pkgs.nftables}/bin/nft", timeout=10)  # busy while it runs

    with subtest("without nft: going back"):
        configure("set interface bond0 bond mii-interval 200", commit="commit-confirm 1")
        usable("bond0", "bond")
        fw.succeed("mount --bind ${pkgs.coreutils}/bin/false ${pkgs.nftables}/bin/nft")
        since = fw_now()
        fw.wait_until_succeeds("sentinel show interfaces | grep 'bond0: .*no members'", timeout=120)
        fw.sleep(8)
        print(fw.succeed("ip -br link; ip -br address; sentinel show interfaces | tail -n 4"))
        nothing("going back", since, "no-")
        nothing("gone back", fw_now() - 5)
        expect("gone back", "grep -q MIIMonitorSec=100 /run/systemd/network/10-sentinel-bond0.netdev")
        for card in ("eth1", "eth2"):
            expect("gone back", f"test -e /sys/class/net/{card}/master", wanted=False)
            expect("gone back", f"ip -br link show {card} | grep -w DOWN")
        expect("gone back", "ping -c 1 -W 2 10.0.4.1", node=outside)
        expect("gone back", "systemctl is-active velstra wren systemd-networkd")
        since = fw_now()
        configure("set interface eth4 description still-broken")
        fw.sleep(5)
        nothing("gone back, another commit", since)
        expect("gone back, another commit", "sentinel show interfaces | grep 'bond0: .*no members'")
        fw.wait_until_succeeds("umount ${pkgs.nftables}/bin/nft", timeout=10)  # busy while it runs
        since = fw_now()
        configure("set interface eth4 description repaired")
        usable("bond0", "bond")
        nothing("repaired", since, "no-")
        expect("repaired", "sentinel show interfaces | grep 'no members'", wanted=False)

    with subtest("a bond that waits is deleted"):
        fw.succeed("touch /run/test-closed")
        configure("set interface bond0 bond mii-interval 300")
        fw.wait_until_succeeds("ip -br link show bond0 | grep -w UP", timeout=60)
        fw.sleep(5)
        since = fw_now()
        fw.sleep(3)
        nothing("bond0 waits", since)
        noticed = missing("bond0 waits", since, "bond")
        if noticed != ["ok-bond-lan4", "ok-bond-lan6"]:
            problems.append(("bond0 waits", "the control does not notice a closed bond", noticed))
        expect("bond0 waits", "sentinel show interfaces | grep 'bond0: up, and lets nothing in'")
        configure("delete interface bond0", "delete firewall rule allowed", "set interface eth1 disabled true", "set interface eth2 disabled true")
        fw.sleep(5)
        nothing("bond0 deleted while it waits", since)
        expect("bond0 deleted while it waits", "nft list tables | grep sentinel_bond_hold", wanted=False)
        fw.succeed("rm /run/test-closed")
        configure("delete interface eth1 disabled", "delete interface eth2 disabled", *BOND, *ALLOW)
        usable("bond0", "bond")

    with subtest("a bond in use is deleted"):
        since = fw_now()
        configure("delete interface bond0", "delete firewall rule allowed", "set interface eth1 disabled true", "set interface eth2 disabled true")
        fw.sleep(5)
        nothing("bond0 deleted", since, "no-")

    with subtest("a bond without a zone"):
        configure("delete interface eth1 disabled", "delete interface eth2 disabled", *BOND, "delete interface bond0 zone")
        fw.sleep(3)
        expect("no zone", "nft list tables | grep sentinel_bond_hold", wanted=False)
        configure("set interface bond0 disabled true")
        done = fw_now()
        fw.sleep(8)
        nothing("bond0 without a zone, disabled", done + 0.2)
        boot("bond0 without a zone, disabled")
        configure("delete interface bond0", "set interface eth2 disabled true")

    with subtest("a bridge"):
        configure(*link("br0", "type bridge", f"mac {MAC}", "member eth1"), *ALLOW)
        usable("br0", "bond")
        off("br0 disabled", "set interface br0 disabled true")
        boot("br0 disabled")
        configure("delete interface br0", "delete firewall rule allowed")

    with subtest("a VLAN"):
        # Its card has no zone, so what comes without a tag is not refused.
        outside.succeed("systemctl stop tx-bond tx-eth1 tx-eth2")
        configure(*link("eth1.20", "parent eth1", "vlan 20"), *ALLOW)
        fw.succeed("sysctl -w net/ipv4/conf/eth1.20/rp_filter=0")
        usable("eth1.20", "tag")
        off("eth1.20 disabled", "set interface eth1.20 disabled true")
        boot("eth1.20 disabled")
        configure("delete interface eth1.20", "delete firewall rule allowed")

    with subtest("a card"):
        for sender in ("bond", "eth1", "eth2"):
            send(sender)
        configure(*link("eth1"), *ALLOW)
        usable("eth1", "eth1")
        off("eth1 disabled", "set interface eth1 disabled true")
        boot("eth1 disabled")

    Path(os.environ["out"], "bond-off.json").write_text(json.dumps(receipt, indent=2))
    print("problems:", json.dumps(problems, indent=2))
    assert not problems, problems
  '';
}
