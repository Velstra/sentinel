# A bond with a zone lets nothing in until the firewall holds it: at boot, when a
# commit creates it or makes it anew, and when the agent does not start. If the
# bond cannot be closed at boot, it gets no members.
#
# A neighbour sends all the time to a refused port of the box, on the bond's own
# address and on that of an interface without a zone, and to hosts behind the
# box. The recorder on the box starts before networkd. An allowed port proves
# that the same frames do arrive once the firewall is in force, and the counters
# of the closed bond that it does receive them. The reverse path check is off on
# the bond, so that only the table and the firewall decide.
{ pkgs, self, mode ? "balance-xor" }:
let
  lib = pkgs.lib;
  python = "${pkgs.python3}/bin/python3";
  lacp = mode == "802.3ad";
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
  # LACP takes no member of unknown speed.
  speed = lib.optionals lacp [ "-global virtio-net-pci.speed=1000" "-global virtio-net-pci.duplex=full" ];
  inside = net: {
    virtualisation = { vlans = [ net ]; memorySize = 512; };
    networking = {
      useDHCP = false;
      firewall.enable = false;
      interfaces.eth1 = {
        ipv4.addresses = [ { address = "10.0.${toString net}.2"; prefixLength = 24; } ];
        ipv6.addresses = [ { address = "fd00:${toString net}::2"; prefixLength = 64; } ];
      };
      defaultGateway = { address = "10.0.${toString net}.1"; interface = "eth1"; };
      defaultGateway6 = { address = "fd00:${toString net}::1"; interface = "eth1"; };
    };
    systemd.services.hold-rx = recorder "";
  };
in
pkgs.testers.runNixOSTest {
  name = "sentinel-bond-hold-${lib.replaceStrings [ "." ] [ "" ] mode}";
  globalTimeout = 2700;
  nodes = {
    fw = {
      imports = [ self.nixosModules.sentinel ];
      # eth1, eth2: the bond. eth3: LAN. eth4: no zone.
      virtualisation = {
        vlans = if lacp then [ 1 5 3 4 ] else [ 1 1 3 4 ];
        memorySize = 2048;
        qemu.options = speed;
      };
      networking.firewall.enable = lib.mkForce false;
      networking.useDHCP = false;
      services.velstra.interface = lib.mkForce "eth3";
      services.velstra.appliance = lib.mkForce (pkgs.writeText "bond-hold.toml" ''
        [system]
        hostname = "bond-hold"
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
      systemd.services.hold-rx = recorder "bond0,eth1,eth2,eth3,eth4";
      environment.systemPackages = [ pkgs.iproute2 pkgs.nftables pkgs.procps ];
      # For a boot without nft, until the file is gone and the mount undone.
      systemd.services.test-no-nft = {
        wantedBy = [ "sentinel-boot.service" ];
        before = [ "sentinel-boot.service" ];
        unitConfig.ConditionPathExists = "/var/lib/test-no-nft";
        serviceConfig = { Type = "oneshot"; RemainAfterExit = true; };
        script = "${pkgs.util-linux}/bin/mount --bind ${pkgs.coreutils}/bin/false ${pkgs.nftables}/bin/nft";
      };
      # For a boot without the agent.
      systemd.services.velstra.unitConfig.ConditionPathExists = "!/var/lib/test-no-agent";
    };
    outside = {
      virtualisation = {
        vlans = if lacp then [ 1 5 ] else [ 1 ];
        memorySize = 512;
        qemu.options = speed;
      };
      networking = {
        useDHCP = false;
        firewall.enable = false;
      } // lib.optionalAttrs lacp {
        bonds.up0 = { interfaces = [ "eth1" "eth2" ]; driverOptions = { mode = "802.3ad"; miimon = "100"; lacp_rate = "fast"; }; };
        interfaces = lib.genAttrs [ "eth1" "eth2" ] (_: { ipv4.addresses = lib.mkForce [ ]; ipv6.addresses = lib.mkForce [ ]; });
      };
    };
    lan = inside 3;
    oob = inside 4;
  };
  testScript = ''
    import json, os, shlex, time
    from pathlib import Path

    MODE = "${mode}"
    REFUSED, ALLOWED = 7000, 7001
    TARGETS = {
        "bond": ("10.0.1.1", "fd00:1::1"),   # the box, on the bond's own address
        "nozone": ("10.0.4.1", "fd00:4::1"), # the box, on the interface without a zone
        "lan": ("10.0.3.2", "fd00:3::2"),    # a host behind a zoned interface
        "oob": ("10.0.4.2", "fd00:4::2"),    # a host behind the interface without a zone
    }
    receipt: dict = {"mode": MODE, "scenarios": {}}
    problems: list = []

    def save_receipt():
        Path(os.environ["out"], "bond-hold.json").write_text(json.dumps(receipt, indent=2))

    def configure(*lines, save=True):
        script = "\n".join([*lines, "commit", *(["save"] if save else []), "exit"]) + "\n"
        status, output = fw.execute("printf %s " + shlex.quote(script) + " | sentinel configure 2>&1")
        assert status == 0 and "commit ok" in output, output
        return output

    BOND = [
        "set interface eth1", "set interface eth2",
        "set interface bond0 type bond", "set interface bond0 bond-mode " + MODE,
        "set interface bond0 zone wan",
        "set interface bond0 address 10.0.1.1/24", "set interface bond0 address6 fd00:1::1/64",
        "set interface bond0 member eth1", "set interface bond0 member eth2",
        "set firewall rule allowed from wan", "set firewall rule allowed proto udp",
        "set firewall rule allowed port 7001", "set firewall rule allowed action accept",
        "set system sysctl net.ipv4.conf.bond0.rp_filter value 0",
    ]

    def rows(node, since):
        found = []
        for line in node.succeed("cat /run/hold-rx.jsonl").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row["t"] >= since:
                found.append(row)
        return found

    def agent_lines(since):
        text = fw.succeed("journalctl -b -u velstra -o json --no-pager --output-fields=MESSAGE")
        lines = []
        for line in text.splitlines():
            entry = json.loads(line)
            stamp, message = int(entry["__REALTIME_TIMESTAMP"]) / 1e6, entry.get("MESSAGE", "")
            if stamp >= since and isinstance(message, str) and ("hooks attached" in message or "Velstra is live" in message):
                lines.append((round(stamp, 3), message))
        return lines

    def offsets():
        # Clock of each machine minus that of the driver; good to some 10 ms.
        found = {}
        for node in (fw, outside, lan, oob):
            before = time.time()
            stamp = float(node.succeed("date +%s.%N"))
            found[node.name] = round(stamp - (before + time.time()) / 2, 3)
        return found

    def judge(name, since, live, control=True, down=False):
        """What arrived since `since`, on any machine; times relative to `live` (fw clock)."""
        streams: dict = {}
        for node in (fw, lan, oob):
            for row in rows(node, since):
                if "stream" not in row:
                    continue
                entry = streams.setdefault(row["stream"] + "@" + node.name, {"seqs": set(), "first": row["t"], "last": row["t"]})
                entry["seqs"].add(row["seq"])
                entry["last"] = row["t"]
        report = {
            key: {"packets": len(e["seqs"]), "first_s": round(e["first"] - live, 3), "last_s": round(e["last"] - live, 3)}
            for key, e in sorted(streams.items())
        }
        timeline = [{"at_s": round(r["t"] - live, 3), "links": r["links"], "rx": r["rx"]} for r in rows(fw, since) if "links" in r]
        receipt["scenarios"][name] = {
            "arrived": report, "clock_offsets": offsets(), "timeline": timeline,
            "agent": [(round(t - live, 3), m) for t, m in agent_lines(since)],
        }
        save_receipt()
        print(f"=== {name} ({MODE}); seconds relative to the firewall in force")
        for key, entry in report.items():
            print("  ", key, entry)
        for when, message in receipt["scenarios"][name]["agent"]:
            print("   agent", when, message)
        for step in timeline:
            bond = step["links"].get("bond0")
            members = {k: (v["up"], v["master"], v["carrier"]) for k, v in step["links"].items() if k != "bond0"}
            print("   links", step["at_s"], "bond0", bond, "|", members, "rx", step["rx"])
        # What the bond has received from the first frame on until it is raised.
        held = []
        for step in timeline:
            if step["links"]["bond0"]["up"] is False:
                held.append(step)
            elif step["links"]["bond0"]["up"] and held:
                held.append(step)
                break
        received = [int(step["rx"]["bond0"] or 0) for step in held]
        receipt["scenarios"][name]["received_while_down"] = max(received, default=0) - min(received, default=0)
        receipt["scenarios"][name]["active_while_down"] = sorted({str(step["links"]["bond0"]["active"]) for step in held})
        print("   received while down", receipt["scenarios"][name]["received_while_down"], "active member", receipt["scenarios"][name]["active_while_down"])
        leaked = {key: entry for key, entry in report.items() if key.startswith("no-")}
        if leaked:
            problems.append((name, leaked))
        if down and receipt["scenarios"][name]["received_while_down"] < 20:
            problems.append((name, "the bond received nothing while it was down, the test proves nothing"))
        for want in () if not control else ("ok-bond4@fw", "ok-bond6@fw", "ok-lan4@lan", "ok-lan6@lan"):
            if want not in report:
                problems.append((name, "the allowed port did not arrive, the test proves nothing", want))

    def when_live(since, needle):
        for _ in range(180):
            hits = [t for t, m in agent_lines(since) if needle in m]
            if hits:
                return hits[-1]
            time.sleep(1)
        raise AssertionError("the agent never said: " + needle + "\n" + fw.execute("journalctl -b -u velstra --no-pager | tail -40")[1])

    def expect(name, node, command, wanted=True):
        status, output = node.execute(command + " 2>&1")
        if (status == 0) != wanted:
            problems.append((name, command, output[-600:]))

    def fw_now():
        return float(fw.succeed("date +%s.%N"))

    start_all()
    for node in (fw, outside, lan, oob):
        node.wait_for_unit("multi-user.target")
    fw.wait_for_unit("velstra.service")
    when_live(0, "Velstra is live")

    configure(*BOND)
    fw.wait_until_succeeds("ip -o -4 address show dev bond0 | grep -q 10.0.1.1/", timeout=60)
    mac = fw.succeed("cat /sys/class/net/bond0/address").strip()
    receipt["bond_mac"] = mac
    print(fw.succeed("cat /proc/net/bonding/bond0; sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.default.rp_filter net.ipv4.ip_forward net.ipv6.conf.all.forwarding; cat /run/systemd/network/10-sentinel-bond0.* /run/systemd/network/10-sentinel-eth1.network"))

    streams = []
    for name, (v4, v6) in TARGETS.items():
        for prefix, port in (("no", REFUSED), ("ok", ALLOWED)):
            streams.append({"name": f"{prefix}-{name}4", "src": "10.0.1.2", "dst": v4, "port": port})
            streams.append({"name": f"{prefix}-{name}6", "src": "fd00:1::2", "dst": v6, "port": port})
    outside.succeed("printf %s " + shlex.quote(json.dumps(streams)) + " > /run/streams.json")
    link = "up0" if MODE == "802.3ad" else "eth1"
    outside.succeed("systemd-run --unit=hold-tx ${python} ${./bond-hold-tx.py} " + f"{link} {mac} /run/streams.json 100")
    outside.wait_for_unit("hold-tx.service")

    with subtest("control: the firewall refuses one port and passes the other"):
        since = fw_now()
        fw.sleep(5)
        judge("steady", since, since)

    with subtest("boot with the saved configuration"):
        fw.shutdown()
        fw.start()
        fw.wait_for_unit("multi-user.target")
        live = when_live(0, "Velstra is live")
        fw.wait_until_succeeds("ip -o -4 address show dev bond0 | grep -q 10.0.1.1/", timeout=120)
        fw.sleep(5)
        judge("boot", rows(fw, 0)[0]["t"], live, down=True)
        expect("boot", fw, "nft list ruleset | grep '\"bond0\"'", wanted=False)
        # The members stay in the table: nothing arrives under their own names.
        expect("boot", fw, "nft list table inet sentinel_bond_hold | grep '\"eth1\", \"eth2\"'")
        expect("boot", fw, "sentinel show interfaces | grep -i held", wanted=False)

    with subtest("a commit creates the bond while the agent runs"):
        configure("delete firewall rule allowed", "delete interface bond0", save=False)
        fw.wait_until_fails("test -e /sys/class/net/bond0", timeout=60)
        fw.sleep(3)
        since = fw_now()
        configure(*BOND, save=False)
        live = when_live(since, "bond0")
        fw.wait_until_succeeds("ip -o -4 address show dev bond0 | grep -q 10.0.1.1/", timeout=60)
        fw.sleep(5)
        judge("commit-bond", since, live, down=True)

    with subtest("a commit makes the bond anew"):
        old = fw.succeed("cat /sys/class/net/bond0/ifindex").strip()
        since = fw_now()
        configure("set interface bond0 bond mii-interval 200", save=False)
        fw.wait_until_succeeds("ip -o -4 address show dev bond0 | grep -q 10.0.1.1/", timeout=60)
        live = when_live(since, "bond0")
        assert fw.succeed("cat /sys/class/net/bond0/ifindex").strip() != old
        fw.sleep(5)
        # With LACP the ports may still be negotiating while it is down.
        judge("commit-anew", since, live, down=MODE != "802.3ad")

    with subtest("the agent stops for a while and comes back"):
        since = fw_now()
        fw.succeed("systemctl stop velstra.service")
        fw.sleep(8)
        print(fw.succeed("ip -br link; ip -br address; ip route; ls /sys/fs/bpf/velstra/links 2>/dev/null || true"))
        started = fw_now()
        fw.succeed("systemctl start velstra.service")
        live = when_live(started, "Velstra is live")
        fw.wait_until_succeeds("ip -o -4 address show dev bond0 | grep -q 10.0.1.1/", timeout=60)
        fw.sleep(5)
        judge("agent-stopped", since, live)
        receipt["scenarios"]["agent-stopped"]["stopped_at_s"] = round(since - live, 3)
        print("   the agent was stopped at", round(since - live, 3))

    with subtest("boot, and the agent does not come up"):
        fw.succeed("touch /var/lib/test-no-agent; sync")
        fw.shutdown()
        fw.start()
        fw.wait_for_unit("multi-user.target")
        assert fw.execute("systemctl is-active velstra.service")[0] != 0
        # An operator's own rules and the death of the release unit change nothing.
        fw.succeed("nft add table inet own")
        fw.execute("systemctl kill -s KILL sentinel-bond-release.service")
        fw.sleep(35)
        changed = fw_now()
        print(fw.succeed("ip -br link; ip -br address; nft list ruleset; journalctl -b -u sentinel-bond-release --no-pager; sentinel show interfaces | tail -5; sysctl net.ipv4.conf.bond0.rp_filter"))
        judge("no-agent", rows(fw, 0)[0]["t"], changed, control=False, down=True)
        expect("no-agent", fw, "sentinel show interfaces | grep 'bond0: held'")
        expect("no-agent", fw, "journalctl -b -u sentinel-bond-release | grep 'bond0: still closed: it is down'")
        expect("no-agent", fw, "journalctl -b -u sentinel-link-watch | grep -E 'zoned links held down: .*bond0'")
        # The release unit loads the table anew when it starts, which clears the counters.
        # Only in this mode does a bond that is down go on receiving.
        counted = "" if MODE != "balance-xor" else " | grep -E 'counter packets [1-9]'"
        expect("no-agent", fw, "nft list table inet sentinel_bond_hold" + counted)
        expect("no-agent", fw, "nft list table inet own")
        expect("no-agent", oob, "ping -c 1 -W 2 10.0.4.1")
        fw.succeed("rm /var/lib/test-no-agent; systemctl start velstra.service")
        live = when_live(changed, "Velstra is live")
        fw.wait_until_succeeds("ip -o -4 address show dev bond0 | grep -q 10.0.1.1/", timeout=60)
        fw.sleep(5)
        judge("no-agent, then started", changed, live)

    with subtest("boot without nft: the bond has no members, and a commit repairs it"):
        fw.succeed("touch /var/lib/test-no-nft; sync")
        fw.shutdown()
        fw.start()
        fw.wait_for_unit("multi-user.target")
        live = when_live(0, "Velstra is live")
        fw.sleep(10)
        print(fw.succeed("ip -br link; sentinel show interfaces | tail -5; journalctl -b -u sentinel-boot --no-pager | grep -i bond || true"))
        judge("no-nft", rows(fw, 0)[0]["t"], live, control=False)
        for member in ("eth1", "eth2"):
            expect("no-nft", fw, f"test -e /sys/class/net/{member}/master", wanted=False)
            expect("no-nft", fw, f"ip -br link show {member} | grep -w DOWN")
        expect("no-nft", fw, "sentinel show interfaces | grep 'bond0: .*no members'")
        expect("no-nft", oob, "ping -c 1 -W 2 10.0.4.1")
        fw.succeed("rm /var/lib/test-no-nft")
        fw.wait_until_succeeds("umount ${pkgs.nftables}/bin/nft", timeout=10)  # busy while it runs
        since = fw_now()
        configure("set interface eth4 description repaired", save=False)
        fw.wait_until_succeeds("test -e /sys/class/net/eth1/master && test -e /sys/class/net/eth2/master", timeout=60)
        fw.sleep(5)
        judge("no-nft, then repaired", since, when_live(since, "bond0"))
        expect("no-nft, then repaired", fw, "sentinel show interfaces | grep 'no members'", wanted=False)

    with subtest("without a zone nothing closes the bond"):
        configure("delete firewall rule allowed", "delete interface bond0 zone", save=False)
        fw.sleep(3)
        expect("no-zone", fw, "nft list tables | grep sentinel_bond_hold", wanted=False)
        expect("no-zone", fw, "test -e /run/sentinel/bond-hold", wanted=False)

    print("problems:", json.dumps(problems, indent=2))
    assert not problems, problems
  '';
}
