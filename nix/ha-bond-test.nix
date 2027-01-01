# An HA pair whose WAN is a bond with a zone: the agents of both members start, the
# addresses move to the standby and back, and the bond of a member that boots lets
# nothing in until the firewall holds it.
#
# A neighbour sends to both members all the time, to a refused port and to an
# allowed one that proves that the frames arrive, and asks for the shared addresses
# every 20 ms.
{ pkgs, self }:
let
  lib = pkgs.lib;
  python = "${pkgs.python3}/bin/python3";
  secret = "3495f763f76345f694398991ac86dc4f1b6c48ab2334e10f5b4a3ddd1fc4bd50";
  cluster = "vm-cluster-0123456789";
  quietConsole.services.journald.settings.Journal.MaxLevelConsole = lib.mkForce "warning";
  appliance = node: priority: (pkgs.formats.toml { }).generate "bond-ha.toml" {
    system = {
      hostname = "member${toString node}";
      sysctl = { "net.ipv4.conf.bond0.rp_filter" = "0"; };
      config-sync = { inherit secret; peer = [ "10.3.0.${toString (3 - node)}:8080" ]; };
      conntrack-sync = { listen = "10.3.0.${toString node}:5429"; peer = [ "10.3.0.${toString (3 - node)}:5429" ]; };
      ha = { enabled = true; witness = "10.3.0.3:5440"; sync-interface = "eth4"; preempt = true; inherit cluster node priority; };
    };
    interface = [
      { name = "eth1"; } { name = "eth2"; }
      { name = "bond0"; type = "bond"; bond-mode = "balance-xor"; mac = "02:00:00:00:01:0${toString node}"; member = [ "eth1" "eth2" ]; zone = "wan"; address = "10.1.0.${toString node}/24"; address6 = "fd00:1::${toString node}/64"; }
      { name = "eth3"; zone = "lan"; address = "10.2.0.${toString node}/24"; }
      { name = "eth4"; zone = "sync"; address = "10.3.0.${toString node}/24"; }
      { name = "eth5"; address = "10.4.0.${toString node}/24"; address6 = "fd00:4::${toString node}/64"; }
    ];
    firewall = { default_action = "drop"; stateful = true; };
    zone.sync.default_action = "accept";
    rule = [ { name = "allowed"; from = "wan"; proto = "udp"; port = 7001; action = "accept"; } ];
    protocols.vrrp = map (l: {
      inherit (l) name vrid; interface = "eth4"; address-interface = l.link; inherit priority;
      advert-interval = 100; preempt = true; prefix-length = 24; virtual-address = [ l.address ];
    }) [
      { name = "wan"; vrid = 20; link = "bond0"; address = "10.1.0.100"; }
      { name = "lan"; vrid = 21; link = "eth3"; address = "10.2.0.100"; }
    ];
  };
  member = node: priority: {
    imports = [ self.nixosModules.sentinel quietConsole ];
    virtualisation = { vlans = [ 1 1 2 3 4 ]; memorySize = 2048; cores = 2; };
    networking.hostName = lib.mkForce "member${toString node}";
    networking.firewall.enable = lib.mkForce false;
    services.velstra.interface = lib.mkForce "eth3";
    services.velstra.appliance = lib.mkForce (appliance node priority);
    environment.systemPackages = [ pkgs.iproute2 pkgs.nftables ];
    systemd.services.hold-rx = {
      wantedBy = [ "sysinit.target" ];
      before = [ "sysinit.target" "systemd-networkd.service" "sentinel-boot.service" ];
      unitConfig.DefaultDependencies = false;
      serviceConfig.ExecStart = "${python} -u ${./bond-hold-rx.py} /run/hold-rx.jsonl --links bond0,eth1,eth2,eth3,eth5";
    };
  };
  # Asks for an address every 20 ms; every answer with its time and sender.
  ask = pkgs.writeText "ask.py" ''
    import select, socket, struct, sys, time
    link, mine, target = sys.argv[1:4]
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
    s.bind((link, 0x0806))
    mac = s.getsockname()[4]
    q = b"\xff" * 6 + mac + struct.pack("!HHHBBH", 0x0806, 1, 0x0800, 6, 4, 1)
    q += mac + socket.inet_aton(mine) + bytes(6) + socket.inet_aton(target)
    while True:
        s.send(q)
        until = time.monotonic() + 0.02
        while (left := until - time.monotonic()) > 0:
            if not select.select([s], [], [], left)[0]:
                break
            f = s.recv(100)
            if f[20:22] == b"\x00\x02" and f[28:32] == socket.inet_aton(target) and f[:6] == mac:
                print(round(time.monotonic(), 3), f[22:28].hex(), flush=True)
  '';
in
pkgs.testers.runNixOSTest {
  name = "sentinel-ha-bond";
  globalTimeout = 1500;
  nodes = {
    master = member 1 200;
    backup = member 2 100;
    outside = {
      virtualisation.vlans = [ 1 2 ];
      networking.firewall.enable = false;
      networking.interfaces.eth1.ipv4.addresses = lib.mkForce [ { address = "10.1.0.10"; prefixLength = 24; } ];
      networking.interfaces.eth2.ipv4.addresses = lib.mkForce [ { address = "10.2.0.10"; prefixLength = 24; } ];
    };
    witness = {
      imports = [ self.nixosModules.sentinel quietConsole ];
      virtualisation = { vlans = [ 3 ]; memorySize = 1536; };
      networking.hostName = lib.mkForce "witness";
      networking.firewall.enable = lib.mkForce false;
      services.velstra.interface = lib.mkForce "eth1";
      services.velstra.appliance = lib.mkForce ((pkgs.formats.toml { }).generate "witness.toml" {
        system = {
          hostname = "witness";
          ha-witness = {
            listen = "10.3.0.3:5440"; member = [ "10.3.0.1" "10.3.0.2" ]; inherit cluster;
            key = "ede32ebbc01f514a3c8bde6847eea86ad380a43132139a495002b91c52d0ac1a";
          };
        };
        interface = [ { name = "eth1"; address = "10.3.0.3/24"; zone = "control"; } ];
        firewall.default_action = "accept";
      });
    };
  };
  testScript = ''
    import json, os, shlex
    from pathlib import Path

    MEMBERS = ((1, master), (2, backup))
    problems: list = []
    receipt: dict = {}

    def owner():
        return [n for n, node in MEMBERS if "10.2.0.100/" in node.execute("ip -4 -o address show dev eth3")[1]]

    def ready(node):
        node.wait_for_unit("multi-user.target")
        node.wait_until_succeeds("journalctl -b -u velstra -o cat | grep -q 'Velstra is live'", timeout=120)
        node.wait_until_succeeds("grep -q '\"eligible\": *true' /run/velstra/ha/agent.json", timeout=120)

    def booted(label, node, owns):
        """What has arrived since the boot of `node`. A standby lets nothing in."""
        node.sleep(8)
        seen: dict = {}
        rx = []
        for line in node.succeed("cat /run/hold-rx.jsonl").splitlines():
            row = json.loads(line)
            if "stream" in row:
                seen[row["stream"]] = seen.get(row["stream"], 0) + 1
            elif "links" in row and row["links"]["bond0"]["up"] is False:
                rx.append(int(row["rx"]["bond0"] or 0))
        received = max(rx, default=0) - min(rx, default=0)
        receipt[label] = {"arrived": seen, "received_while_down": received}
        print("===", label, receipt[label])
        print(node.succeed("journalctl -b -u velstra -u sentinel-bond-release -o short-monotonic --no-pager | grep -E 'bond0|is live' | tail -n 8; ip -br link; nft list ruleset"))
        refused = {name: count for name, count in seen.items() if name.startswith("no-")}
        if refused:
            problems.append((label, refused))
        if received < 20:
            problems.append((label, "the bond received nothing while it was down, the test proves nothing"))
        for want in ("ok-bond4", "ok-bond6") if owns else ():
            if want not in seen:
                problems.append((label, "the allowed port did not arrive, the test proves nothing", want))
        if node.execute("nft list ruleset | grep '\"bond0\"'")[0] == 0:
            problems.append((label, "the bond is still closed"))

    def moved(label, since, node):
        """The addresses are answered for by `node`; the longest time without an answer."""
        mac = node.succeed("cat /sys/class/net/bond0/address").strip().replace(":", "")
        rows = [line.split() for line in outside.succeed("cat /run/ask-wan").splitlines()]
        times = [float(t) for t, _ in rows]
        first = max(0, sum(t < since for t in times) - 1)
        gap = max((b - a for a, b in zip(times[first:], times[first + 1:])), default=None)
        receipt[label] = {"longest_gap_s": gap, "answers": rows[-1][1]}
        print("===", label, receipt[label])
        if rows[-1][1] != mac or times[-1] < now() - 2:
            problems.append((label, "the new owner does not answer", rows[-1], mac))

    def now():
        return float(outside.succeed("cut -d' ' -f1 /proc/uptime"))

    start_all()
    witness.wait_for_unit("sentinel-witness.service")
    for _, node in MEMBERS:
        ready(node)
    outside.wait_for_unit("multi-user.target")
    retry(lambda _: owner() == [1], timeout_seconds=120)
    for n, node in MEMBERS:
        mac = node.succeed("cat /sys/class/net/bond0/address").strip()
        streams = [
            {"name": f"{prefix}-{where}{family}", "src": src, "dst": dst, "port": port}
            for prefix, port in (("no", 7000), ("ok", 7001))
            for where, family, src, dst in (
                ("bond", 4, "10.1.0.10", f"10.1.0.{n}"), ("bond", 6, "fd00:1::10", f"fd00:1::{n}"),
                ("nozone", 4, "10.1.0.10", f"10.4.0.{n}"), ("nozone", 6, "fd00:1::10", f"fd00:4::{n}"),
            )
        ]
        outside.succeed("printf %s " + shlex.quote(json.dumps(streams)) + f" > /run/streams{n}.json")
        outside.succeed(f"systemd-run --unit=tx{n} ${python} ${./bond-hold-tx.py} eth1 {mac} /run/streams{n}.json 100")
    outside.succeed("systemd-run --unit=ask-wan -p StandardOutput=file:/run/ask-wan ${python} -u ${ask} eth1 10.1.0.10 10.1.0.100")
    outside.sleep(5)

    with subtest("the standby boots"):
        backup.shutdown()
        backup.start()
        ready(backup)
        booted("the standby boots", backup, owns=False)
        assert owner() == [1], owner()

    with subtest("the first member fails and the standby takes over"):
        since = now()
        master.crash()
        retry(lambda _: "10.2.0.100/" in backup.execute("ip -4 -o address show dev eth3")[1], timeout_seconds=60)
        outside.sleep(5)
        moved("takeover", since, backup)

    with subtest("the first member comes back"):
        since = now()
        master.start()
        ready(master)
        retry(lambda _: owner() == [1], timeout_seconds=120)
        booted("the first member boots", master, owns=True)
        moved("return", since, master)

    Path(os.environ["out"], "ha-bond.json").write_text(json.dumps(receipt, indent=2))
    print("problems:", json.dumps(problems, indent=2))
    assert not problems, problems
  '';
}
