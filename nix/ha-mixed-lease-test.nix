# Split brain across a rolling upgrade of the witness lease (1.0.0: 250 ms,
# 1.0.1: 1000 ms). The members and the witness are given different leases
# explicitly, which is what a pair half upgraded to 1.0.1 defaults runs, and
# the owner is cut off from the witness while it keeps running: it keeps
# rewriting its role, so only its lease deadline can fence it. The witness
# grants the standby once ITS lease runs out; a member's deadline must end
# before that (wren-ha `lease_deadline`: the grant's remaining time, cut to
# the member's own lease). Judged on the wire, from one clock: the client
# sends a SYN to each member's MAC every 10 ms and the server records which
# member forwarded each one. Two owners at once is an overlap of the two
# members' forwarding intervals.
#
#   witnessLease 250, memberLease 1000: 1.0.1 members, 1.0.0 witness; then the
#     witness restarts with 1000 (its upgrade) under the owner.
#   witnessLease 1000, memberLease 250: 1.0.0 members, 1.0.1 witness.
{ pkgs, self, witnessLease, memberLease, memberIo, witnessRestart ? false }:
let
  secret = "3495f763f76345f694398991ac86dc4f1b6c48ab2334e10f5b4a3ddd1fc4bd50";
  appliance = number: priority: (pkgs.formats.toml {}).generate "mixed-lease-appliance.toml" {
    system = {
      hostname = if number == "1" then "master" else "backup";
      config-sync = { inherit secret; peer = [ "10.3.0.${if number == "1" then "2" else "1"}:8080" ]; };
      conntrack-sync = {
        listen = "10.3.0.${number}:5429";
        peer = [ "10.3.0.${if number == "1" then "2" else "1"}:5429" ];
      };
      ha = {
        enabled = true; cluster = "vm-cluster-0123456789"; node = pkgs.lib.toInt number;
        witness = "10.3.0.3:5440"; sync-interface = "eth3"; inherit priority; preempt = true;
        lease-ms = memberLease; io-timeout-ms = memberIo;
      };
    };
    interface = [
      { name = "eth1"; zone = "wan"; address = "10.1.0.${number}/24"; }
      { name = "eth2"; zone = "lan"; address = "10.2.0.${number}/24"; }
      { name = "eth3"; zone = "sync"; address = "10.3.0.${number}/24"; }
    ];
    firewall = { default_action = "drop"; stateful = true; fail_closed = true; };
    zone = { wan.default_action = "drop"; lan.default_action = "drop"; sync.default_action = "accept"; firewall.local = true; };
    rule = [
      { name = "probe"; from = "lan"; proto = "tcp"; port = 8443; action = "accept"; }
      { name = "mgmt-api"; from = "wan"; to = "firewall"; proto = "tcp"; port = 8443; action = "accept"; }
    ];
    nat.source = [ { name = "shared-snat"; zone = "wan"; to = "10.1.0.100"; } ];
    protocols.vrrp = map (link: {
      name = link.name; interface = "eth3"; address-interface = link.interface;
      vrid = link.vrid; inherit priority; advert-interval = 100; preempt = true;
      prefix-length = 24; virtual-address = [ link.address ];
    }) [
      { name = "wan"; interface = "eth1"; vrid = 20; address = "10.1.0.100"; }
      { name = "lan"; interface = "eth2"; vrid = 21; address = "10.2.0.100"; }
    ];
  };
  quietConsole = { lib, ... }: {
    services.journald.settings.Journal.MaxLevelConsole = lib.mkForce "warning";
  };
  member = number: priority: { lib, ... }: {
    imports = [ self.nixosModules.sentinel quietConsole ];
    environment.systemPackages = [ pkgs.python3 pkgs.iproute2 ];
    virtualisation.vlans = [ 1 2 3 ];
    virtualisation.memorySize = 2048;
    virtualisation.cores = 2;
    networking.hostName = lib.mkForce (if number == "1" then "master" else "backup");
    networking.firewall.enable = lib.mkForce false;
    services.velstra.interface = lib.mkForce "eth1";
    services.velstra.appliance = lib.mkForce (appliance number priority);
  };
  # One SYN to each member's LAN MAC every 10 ms, as raw frames: no ARP, so
  # a member forwards a probe exactly when its own data plane owns.
  prober = pkgs.writeText "mixed-lease-prober.py" ''
    import os, socket, struct, sys, time
    macs = [bytes.fromhex(m.replace(":", "")) for m in sys.argv[1:3]]
    seconds = float(sys.argv[3])
    me = bytes.fromhex(open("/sys/class/net/eth1/address").read().strip().replace(":", ""))
    src = socket.inet_aton("10.2.0.10"); dst = socket.inet_aton("10.1.0.10")
    def checksum(data):
        if len(data) % 2:
            data += b"\0"
        total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
        while total >> 16:
            total = (total & 0xffff) + (total >> 16)
        return ~total & 0xffff
    def frame(mac, port, seq):
        tcp = struct.pack("!HHIIBBHHH", port, 8443, seq, 0, 5 << 4, 0x02, 64240, 0, 0)
        tcp = tcp[:16] + struct.pack("!H", checksum(src + dst + struct.pack("!BBH", 0, 6, len(tcp)) + tcp)) + tcp[18:]
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), seq & 0xffff, 0, 64, 6, 0, src, dst)
        ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
        return mac + me + b"\x08\x00" + ip + tcp
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind(("eth1", 0))
    open("/tmp/prober.ready", "w").write("1")
    end = time.monotonic() + seconds
    seq = 0
    while time.monotonic() < end and not os.path.exists("/tmp/prober.stop"):
        for index, mac in enumerate(macs):
            seq += 1
            # The source port names the MAC the probe was sent to.
            s.send(frame(mac, 20000 + index * 20000 + seq % 20000, seq))
        time.sleep(0.01)
  '';
in pkgs.testers.runNixOSTest {
  name = "sentinel-ha-mixed-lease-w${toString witnessLease}-m${toString memberLease}";
  nodes = {
    master = member "1" 200;
    backup = member "2" 100;
    witness = { lib, ... }: {
      networking.hostName = lib.mkForce "witness";
      imports = [ self.nixosModules.sentinel quietConsole ];
      virtualisation.vlans = [ 3 ]; virtualisation.memorySize = 1536;
      networking.firewall.enable = lib.mkForce false;
      services.velstra.interface = lib.mkForce "eth1";
      services.velstra.appliance = lib.mkForce ((pkgs.formats.toml {}).generate "mixed-lease-witness.toml" {
        system = { hostname = "witness"; ha-witness = {
          listen = "10.3.0.3:5440"; key = "ede32ebbc01f514a3c8bde6847eea86ad380a43132139a495002b91c52d0ac1a";
          cluster = "vm-cluster-0123456789"; member = [ "10.3.0.1" "10.3.0.2" ];
          lease-ms = witnessLease; peer-silence-ms = 20000; }; };
        interface = [ { name = "eth1"; address = "10.3.0.3/24"; zone = "control"; } ];
        firewall.default_action = "accept";
      });
    };
    client = {
      virtualisation.vlans = [ 2 ];
      networking.firewall.enable = false;
      networking.interfaces.eth1.ipv4.addresses = [ { address = "10.2.0.10"; prefixLength = 24; } ];
      environment.systemPackages = [ pkgs.python3 ];
    };
    server = {
      virtualisation.vlans = [ 1 ];
      networking.firewall.enable = false;
      networking.interfaces.eth1.ipv4.addresses = [ { address = "10.1.0.10"; prefixLength = 24; } ];
      environment.systemPackages = [ pkgs.tcpdump ];
    };
  };
  testScript = ''
    import hashlib, json, os, shlex, subprocess, time
    from pathlib import Path
    def py(script):
        return "${pkgs.python3}/bin/python3 -c " + shlex.quote(script)
    start_all()
    witness.wait_for_unit("sentinel-witness.service")
    for node in (master, backup, client, server):
        node.wait_for_unit("multi-user.target")
    for node in (master, backup):
        node.wait_for_unit("velstra.service")
        node.wait_for_unit("wren.service")
    master.wait_until_succeeds("ip -o address show eth2 | grep -q 10.2.0.100", timeout=60)
    caught_up = py('import json; a=json.load(open("/run/velstra/ha/agent.json")); r=json.load(open("/run/velstra/ha/role.json")); assert a["eligible"] and a["ready_term"]==r["authority"]["term"]>0 and a["policy"]==r["authority"]["policy"], (a,r["authority"])')
    backup.wait_until_succeeds(caught_up, timeout=60)
    # The configured leases reached both sides as given.
    import re
    for node in (master, backup):
        routed = node.succeed("cat /run/sentinel/wren.toml")
        assert re.search(r"lease[-_]ms\s*=\s*${toString memberLease}\b", routed), routed
    assert re.search(r"lease[-_]ms\W+${toString witnessLease}\b", witness.succeed("cat /run/sentinel/witness.json")), "witness lease"
    wan = {n.name: n.succeed("cat /sys/class/net/eth1/address").strip() for n in (master, backup)}
    lan = [n.succeed("cat /sys/class/net/eth2/address").strip() for n in (master, backup)]

    def forwarded(unit):
        """What the server received in the window of `unit`, as (time, member). The capture comes over
        the shared directory, not over the console, and every line of it has to
        name one of the two members."""
        server.succeed("journalctl --sync")
        lost = server.succeed(f"journalctl -u {unit} -o cat --no-pager | grep 'dropped by kernel' | tail -n 1").strip()
        assert lost == "0 packets dropped by kernel", "the capture is not complete: " + lost
        expected = server.succeed("sha256sum /tmp/forwarded.pcap").split()[0]
        server.copy_from_machine("/tmp/forwarded.pcap")
        local = Path(os.environ["out"], "forwarded.pcap")
        assert hashlib.sha256(local.read_bytes()).hexdigest() == expected, "the copy of the capture differs from the file"
        # Ends with an error when the file stops inside a packet.
        text = subprocess.run(["${pkgs.tcpdump}/bin/tcpdump", "-tt", "-e", "-n", "-r", str(local)],
                              check=True, stdout=subprocess.PIPE, text=True).stdout
        local.unlink()
        member_of = {mac: name for name, mac in wan.items()}
        rows = []
        for line in text.splitlines():
            when, mac = line.split()[:2]
            assert mac in member_of, "a forwarded probe from neither member: " + line
            rows.append((float(when), member_of[mac]))
        return rows

    def window(label, fault, heal=None, seconds=12):
        """Probe for `seconds`, inject `fault` after 2 s, and return each
        member's forwarding interval on the server's clock."""
        # A capture file per window: what the server received, on its clock.
        # And a unit per window, whose journal holds the lines of no other one.
        unit = "probe-capture-" + label.replace(" ", "-")
        server.succeed(f"rm -f /tmp/forwarded.pcap; systemd-run --unit={unit} --collect ${pkgs.tcpdump}/bin/tcpdump -p -U --immediate-mode -i eth1 -w /tmp/forwarded.pcap 'tcp dst port 8443 and tcp[tcpflags] & tcp-syn != 0'")
        server.wait_until_succeeds(f"journalctl -u {unit} --no-pager | grep -q 'listening on'", timeout=10)
        client.succeed("rm -f /tmp/prober.stop /tmp/prober.ready")
        client.succeed("systemd-run --unit=prober --collect ${pkgs.python3}/bin/python3 ${prober} " + " ".join(lan) + f" {seconds}")
        client.wait_for_file("/tmp/prober.ready")
        time.sleep(2)
        fault()
        time.sleep(seconds - 2)
        client.wait_until_fails("systemctl is-active prober", timeout=15)
        if heal:
            heal()
        time.sleep(1)
        server.succeed(f"systemctl stop {unit}")
        rows = forwarded(unit)
        intervals = {}
        for when, name in rows:
            first, last, count = intervals.get(name, (when, when, 0))
            intervals[name] = (min(first, when), max(last, when), count + 1)
        print(label, "forwarding intervals", json.dumps(intervals))
        assert rows, label + ": the server received no probe at all (the check would judge nothing)"
        return rows, intervals

    def one_owner(label, rows):
        """Never two owners: once the second forwarder appears, the first
        forwards nothing more (and the reverse for a later switch)."""
        switches = []
        previous = None
        for when, name in sorted(rows):
            if name != previous:
                switches.append((when, name))
                previous = name
        # Each owner's interval is one contiguous block: an A..B..A..B pattern
        # within 10 ms probes is two members forwarding at the same time.
        owners = [name for _, name in switches]
        assert len(owners) == len(set(owners)), (label + ": two members forwarded at once", switches[:12])
        return switches

    # Data-plane ownership, the thing the probes measure: the witness-granted
    # owner with a live lease and a data plane forwarding at that term. The VIP
    # on eth2 alone is not it.
    owns = py('import json,time; r=json.load(open("/run/velstra/ha/role.json")); a=json.load(open("/run/velstra/ha/agent.json")); assert r["authority"]["owner"]==r["node"] and r["deadline_ns"]>time.clock_gettime_ns(time.CLOCK_BOOTTIME) and a["forwarding_term"]==r["authority"]["term"]>0, (r, a)')
    stands_by = py('import json; a=json.load(open("/run/velstra/ha/agent.json")); assert a["forwarding_term"]==0, a')

    def master_owns(label):
        """Precondition of a window: the master owns (lease, data plane and
        VIP), the backup forwards nothing and holds no VIP, and both are caught
        up. Waited for right before each window: at start the pair can still
        be settling (the first grant may go to the backup, and the master only
        preempts after the witness's 10 s hold), and a handover before the
        fault would leave the check nothing to judge (#165)."""
        for node in (master, backup):
            node.wait_until_succeeds(caught_up, timeout=180)
        master.wait_until_succeeds(owns, timeout=120)
        master.wait_until_succeeds("ip -o address show eth2 | grep -q 10.2.0.100", timeout=30)
        backup.wait_until_succeeds(stands_by, timeout=30)
        backup.wait_until_succeeds("! ip -o address show eth2 | grep -q 10.2.0.100", timeout=30)
        print(label + ": precondition met: master owns the lease, data plane and 10.2.0.100; backup stands by")

    def owned_from_the_start(label, switches):
        """The master forwarded the window's first probes, i.e. still owned
        when the window opened. Asserted after the safety check, so a pair that
        moved before the fault fails as a precondition, never as a handover."""
        assert switches and switches[0][1] == "master", (
            label + ": precondition failed: the master did not own when the window opened "
            "(ownership moved before the fault was injected; the check cannot judge a handover)",
            switches[:12])

    partition = lambda: master.succeed("tc qdisc add dev eth3 root netem loss 100%")
    healed = lambda: master.succeed("tc qdisc del dev eth3 root")

    with subtest("the owner cut off from the witness is fenced before its standby is granted"):
        master_owns("partition")
        rows, intervals = window("partition", partition, healed)
        switches = one_owner("partition", rows)
        owned_from_the_start("partition", switches)
        # Positive control: the fault moved ownership, so the check judged a
        # real handover, not a quiet pair.
        assert [name for _, name in switches] == ["master", "backup"], switches
        gap = intervals["backup"][0] - intervals["master"][1]
        print(f"partition handover: master's last forward {gap:.3f} s before backup's first")
        assert gap > 0, gap

    ${pkgs.lib.optionalString witnessRestart ''
    with subtest("the witness restarting with the longer lease grants nobody early"):
        # Healed, the master imports the backup's state and, preempting, takes
        # back ownership after the witness's 10 s hold: let that settle first.
        master_owns("witness restart")
        restart = lambda: witness.succeed("printf '%s\\n' 'set system ha-witness lease-ms 1000' commit save exit | sentinel configure")
        rows, intervals = window("witness restart", restart)
        one_owner("witness restart", rows)
        assert rows, "nothing was forwarded around the witness restart"
    ''}
  '';
}
