# legacyNode = 2 runs the reverse upgrade window (the current agent owns the
# flow, the older one takes over). That direction is a known, documented
# limitation (handbook "Mixed versions during an upgrade"): the older
# allocator cannot find the current one's binding, so it is not a wired
# check. Reproduce with an `ha-napt-mixed-version-reverse` entry in flake.nix
# beside `ha-napt-mixed-version`, passing `legacyNode = 2`; on fabric 0422e3a
# and 1f76ea4 alike the stream times out after takeover (WAN port 59268).
{ pkgs, self, legacyPackage ? null, legacyNode ? 1 }:
let
  # Test-only. On a real box Sentinel and the agent ship in one image (and an
  # A/B rollback boots both old); only this fixture pairs the CURRENT compiler
  # with an OLDER agent. The legacy agent refuses unknown keys, so it is handed
  # velstra.toml minus exactly the top-level tables named here, each introduced
  # after the legacy revision, and with every `dst-local` rule (DP-16) rewritten
  # into the per-address form the old agent understood — never just the key
  # removed, which would widen the rule to any destination. The list is
  # explicit on purpose: anything else the legacy agent rejects still
  # crash-loops it and fails this check. See nix/legacy-velstra-filter.py.
  legacyUnknownTables = [
    "state" # [state] persist/connections (agent stream, DP-12/DP-27)
  ];
  legacyFilter = ./legacy-velstra-filter.py;
  legacyAgent = if legacyPackage == null then null else pkgs.writeShellScriptBin "velstra" ''
    set -euo pipefail
    args=()
    while [ $# -gt 0 ]; do
      if [ "$1" = --config ]; then
        ${pkgs.iproute2}/bin/ip -j address show > /run/velstra/legacy-addresses.json
        ${pkgs.python3}/bin/python3 -I ${legacyFilter} "$2" /run/velstra/legacy-velstra.toml /run/velstra/legacy-addresses.json ${pkgs.lib.escapeShellArgs legacyUnknownTables}
        args+=(--config /run/velstra/legacy-velstra.toml)
        shift 2
      else
        args+=("$1")
        shift
      fi
    done
    exec ${legacyPackage}/bin/velstra "''${args[@]}"
  '';
  legacyPath = if legacyPackage == null then "" else toString legacyAgent;
  # The kernel series the legacy agent shipped with (see member below).
  legacyKernel = pkgs.linuxPackages_6_12;
  secret = "3fc09889bc23d47751124c1e3841bd6140e4a4759d174eb8922ae47746b67f1a";
  cluster = "two-node-flow-cluster-0123456789";
  appliance = node: (pkgs.formats.toml {}).generate "two-node-flow-member.toml" {
    system = {
      hostname = if node == 1 then "flow-primary" else "flow-secondary";
      config-sync = { inherit secret; peer = [ "10.3.0.${toString (3 - node)}:8080" ]; };
      conntrack-sync = {
        listen = "10.3.0.${toString node}:5429";
        peer = [ "10.3.0.${toString (3 - node)}:5429" ];
      };
      ha = {
        enabled = true;
        inherit cluster;
        inherit node;
        mode = "two-node";
        sync-interface = "eth3";
        heartbeat-listen = [ "10.3.0.${toString node}:5441" ];
        heartbeat-peer = [ "10.3.0.${toString (3 - node)}:5441" ];
        peer-timeout-ms = 1000;
        startup-delay-ms = 3000;
        priority = if node == 1 then 200 else 100;
        preempt = false;
      };
    };
    interface = [
      { name = "eth1"; zone = "wan"; address = "10.1.0.${toString node}/24"; }
      { name = "eth2"; zone = "lan"; address = "10.2.0.${toString node}/24"; }
      { name = "eth3"; zone = "control"; address = "10.3.0.${toString node}/24"; }
    ];
    firewall = { default_action = "drop"; stateful = true; fail_closed = true; };
    zone = {
      wan.default_action = "drop";
      lan.default_action = "drop";
      control.default_action = "accept";
    } // pkgs.lib.optionalAttrs (legacyPackage == null) {
      # Rules `to firewall` are what make a takeover's VIPs part of the
      # agent's local-destination set (see the gate check below). Not in the
      # mixed-version variant: its older agent can only hold such a rule
      # expanded to its own addresses, so its policy digest would differ from
      # the current agent's and state sync between them would be refused.
      firewall.local = true;
    };
    rule = [ { name = "single-echo"; from = "lan"; proto = "tcp"; port = 8443; action = "accept"; }
      # A constant-rate UDP probe measures the forwarding gap itself; a TCP
      # stream's retransmission backoff would add to whatever it measures.
      { name = "gap-probe"; from = "lan"; proto = "udp"; port = 8444; action = "accept"; } ]
      ++ pkgs.lib.optionals (legacyPackage == null)
      [ { name = "mgmt-ssh"; from = "lan"; to = "firewall"; proto = "tcp"; port = 22; action = "accept"; } ];
    nat.source = [ { name = "shared-snat"; zone = "wan"; to = "10.1.0.100"; } ];
    protocols.vrrp = map (vip: {
      inherit (vip) name vrid;
      interface = "eth3";
      address-interface = vip.interface;
      virtual-address = [ vip.address ];
      prefix-length = 24;
      priority = if node == 1 then 200 else 100;
      preempt = false;
    }) [
      { name = "wan"; interface = "eth1"; vrid = 20; address = "10.1.0.100"; }
      { name = "lan"; interface = "eth2"; vrid = 21; address = "10.2.0.100"; }
    ];
  };
  member = node: { lib, ... }: {
    imports = [ self.nixosModules.sentinel ];
    virtualisation.vlans = [ 1 2 3 ];
    virtualisation.memorySize = 2048;
    virtualisation.cores = 2;
    networking.firewall.enable = lib.mkForce false;
    services.velstra.interface = lib.mkForce "eth1";
    services.velstra.appliance = lib.mkForce (appliance node);
    services.velstra.package = lib.mkIf (node == legacyNode && legacyPackage != null)
      (lib.mkForce legacyAgent);
    # The old agent only ever runs with its own image's kernel: an upgrade
    # window pairs an old image (agent and 6.12 kernel) with a new one, and an
    # A/B rollback boots both old. Its object was verified for 6.12; on the
    # current image kernel (6.18) the verifier rejects velstra_egress_v6 at the
    # 1M-instruction limit, a combination no box can run.
    boot.kernelPackages = lib.mkIf (node == legacyNode && legacyPackage != null)
      (lib.mkForce legacyKernel);
    environment.systemPackages = [ pkgs.python3 pkgs.bpftools pkgs.tcpdump ];
    systemd.services.wren.environment.RUST_LOG = "wren::vrrp=debug";
    systemd.services.velstra.environment.RUST_LOG = "velstra::conntrack_sync=debug,velstra::ha=debug,velstra::firewall=info";
    # As in ha-failover-test.nix: the test driver forwards every journal line
    # synchronously to the serial console, and a backed-up console stalls the
    # agents' logging and with it HA timing. The journal itself keeps it all.
    services.journald.settings.Journal.MaxLevelConsole = lib.mkForce "warning";
  };
  echo = pkgs.writeText "two-node-single-connection-echo.py" ''
    import json, socket, threading

    def serve(connection):
        with connection, connection.makefile("rb") as reader:
            for line in reader:
                connection.sendall(line)

    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", 8443))
    listener.listen()
    with open("/tmp/accepted", "a", buffering=1) as accepted:
        while True:
            connection, peer = listener.accept()
            accepted.write(json.dumps({"host": peer[0], "port": peer[1]}) + "\n")
            threading.Thread(target=serve, args=(connection,), daemon=True).start()
  '';
  stream = pkgs.writeText "two-node-one-socket-stream.py" ''
    import json, os, socket, time

    def publish(status):
        with open("/tmp/stream-status.next", "w") as output:
            json.dump(status, output)
        os.replace("/tmp/stream-status.next", "/tmp/stream-status")

    # Exactly one connect call, fixed original tuple, no reconnect/retry path.
    connection = socket.socket()
    connection.settimeout(2.9)
    connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    connection.bind(("10.2.0.10", 41000))
    connection.connect(("10.1.0.10", 8443))
    status = {"count": 0, "maximum_gap": 0.0, "completed": False,
              "local": connection.getsockname(), "remote": connection.getpeername()}
    # One line per echoed reply, stamped with the client's own monotonic
    # clock: the forwarding gap across a fault is measured from these, inside
    # the guest, not from host-side command timing.
    replies = open("/tmp/stream-replies", "w", buffering=1)
    with connection, connection.makefile("rb") as reader:
        last = time.monotonic()
        while not os.path.exists("/tmp/stream-stop"):
            payload = (str(status["count"]) + "\n").encode()
            connection.sendall(payload)
            assert reader.readline() == payload, "single established TCP stream changed/reset"
            now = time.monotonic()
            status["maximum_gap"] = max(status["maximum_gap"], now - last)
            assert status["maximum_gap"] < 3.0, status
            last = now
            replies.write(f"{status['count']} {now:.6f}\n")
            status["count"] += 1
            publish(status)
            time.sleep(0.02)
    assert status["count"] >= 100, status
    status["completed"] = True
    publish(status)
  '';
  udpEcho = pkgs.writeText "two-node-udp-echo.py" ''
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 8444))
    while True:
        data, peer = s.recvfrom(64)
        s.sendto(data, peer)
  '';
  # Sends a datagram every 10 ms through the VIP and records, on the client's
  # own monotonic clock, when each echo returns.
  gapProbe = pkgs.writeText "two-node-gap-probe.py" ''
    import os, socket, time
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("10.2.0.10", 41002))
    s.setblocking(False)
    out = open("/tmp/udp-replies", "w", buffering=1)
    sequence = 0
    next_send = time.monotonic()
    while not os.path.exists("/tmp/udp-stop"):
        now = time.monotonic()
        if now >= next_send:
            s.sendto(str(sequence).encode(), ("10.1.0.10", 8444))
            sequence += 1
            next_send = now + 0.01
        try:
            while True:
                data, _ = s.recvfrom(64)
                out.write(f"{int(data)} {time.monotonic():.6f}\n")
        except BlockingIOError:
            pass
        time.sleep(0.001)
  '';
  oldMacProbe = pkgs.writeText "two-node-old-mac-syn.py" ''
    import socket, struct, sys, time

    def checksum(data):
        if len(data) % 2:
            data += b"\0"
        value = sum(struct.unpack("!" + "H" * (len(data) // 2), data))
        while value >> 16:
            value = (value & 65535) + (value >> 16)
        return (~value) & 65535

    source = socket.inet_aton("10.2.0.10")
    destination = socket.inet_aton("10.1.0.10")
    tcp = struct.pack("!HHIIBBHHH", 41001, 8443, 424242, 0, 5 << 4, 2, 4096, 0, 0)
    pseudo = source + destination + struct.pack("!BBH", 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 777, 0, 64, 6, 0, source, destination)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    mac = lambda text: bytes.fromhex(text.replace(":", ""))
    local_mac = open("/sys/class/net/eth1/address").read().strip()
    frame = mac(sys.argv[1]) + mac(local_mac) + b"\x08\x00" + ip + tcp
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800)) as packet:
        packet.bind(("eth1", 0))
        for _ in range(3):
            packet.send(frame)
            time.sleep(0.02)
  '';
in pkgs.testers.runNixOSTest {
  name = "sentinel-ha-two-node-established-snat-flow${pkgs.lib.optionalString (legacyPackage != null) "-mixed-version"}${pkgs.lib.optionalString (legacyPackage != null && legacyNode == 2) "-legacy-takes-over"}";
  nodes = {
    primary = member 1;
    secondary = member 2;
    client = {
      virtualisation.vlans = [ 2 ];
      virtualisation.memorySize = 512;
      networking.firewall.enable = false;
      networking.interfaces.eth1.ipv4.addresses = [ { address = "10.2.0.10"; prefixLength = 24; } ];
      networking.interfaces.eth1.ipv4.routes = [ { address = "10.1.0.0"; prefixLength = 24; via = "10.2.0.100"; } ];
      environment.systemPackages = [ pkgs.python3 pkgs.tcpdump ];
    };
    server = {
      virtualisation.vlans = [ 1 ];
      virtualisation.memorySize = 512;
      networking.firewall.enable = false;
      networking.interfaces.eth1.ipv4.addresses = [ { address = "10.1.0.10"; prefixLength = 24; } ];
      networking.interfaces.eth1.ipv4.routes = [ { address = "10.2.0.0"; prefixLength = 24; via = "10.1.0.100"; } ];
      environment.systemPackages = [ pkgs.python3 pkgs.tcpdump ];
      systemd.services.ha-flow-udp-echo = {
        wantedBy = [ "multi-user.target" ];
        after = [ "network.target" ];
        serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 ${udpEcho}";
      };
      systemd.services.ha-flow-echo = {
        wantedBy = [ "multi-user.target" ];
        after = [ "network.target" ];
        serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 ${echo}";
      };
    };
  };
  testScript = ''
    import json, re, shlex, time
    import importlib.util
    # The one failover bound every HA check uses; formula and measurements
    # are in nix/ha-failover-bound.py.
    ha_spec = importlib.util.spec_from_file_location("ha_failover_bound", "${./ha-failover-bound.py}")
    assert ha_spec is not None and ha_spec.loader is not None
    ha_bound = importlib.util.module_from_spec(ha_spec)
    ha_spec.loader.exec_module(ha_bound)
    ha_bound.ha_use_tcpdump("${pkgs.tcpdump}/bin/tcpdump")

    def py(source):
        return "${pkgs.python3}/bin/python3 -c " + shlex.quote(source)

    def status():
        return json.loads(client.succeed("cat /tmp/stream-status"))

    def progress(previous, amount, label):
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            client.succeed("systemctl is-active --quiet ha-flow-stream.service")
            current = status()
            assert current["maximum_gap"] < 3.0, (label, current)
            if current["count"] >= previous + amount:
                print(label, current)
                return current
            time.sleep(0.02)
        raise AssertionError("same established socket made no bounded progress: " + label)

    def probe_replies():
        return int(client.succeed("wc -l < /tmp/udp-replies").strip())

    def probe_gap(first):
        # Largest interval between consecutive UDP echoes from echo `first`
        # (the last one received before the fault) on: the forwarding outage
        # at 10 ms resolution.
        times = [float(line.split()[1]) for line in client.succeed("cat /tmp/udp-replies").splitlines()][first:]
        assert len(times) >= 2, times
        return max(b - a for a, b in zip(times, times[1:]))

    def reply_gap(first):
        # Largest interval between consecutive echoed replies from reply
        # `first` on: the last reply before the fault to the first after it.
        stamps = [tuple(map(float, line.split())) for line in client.succeed("cat /tmp/stream-replies").splitlines()]
        times = [t for count, t in stamps if count >= first]
        assert len(times) >= 2, stamps[-5:]
        return max(b - a for a, b in zip(times, times[1:]))

    def diagnostic():
        for node in ((primary, secondary) if primary_alive else (secondary,)):
            print(node.name, node.execute("ip -br address; ip -s neigh; timeout 3 sentinel show ha; timeout 3 sentinel show vrrp; timeout 3 sentinel show firewall flows; timeout 3 sentinel show firewall statistics; cat /run/velstra/ha/role.json /run/velstra/ha/agent.json; bpftool -j map dump pinned /sys/fs/bpf/velstra-ha/deadline; ss -tnlp; journalctl -u wren -u velstra --no-pager -n 100")[1])
        for node in (client, server):
            print(node.name, node.execute("ip route; ip -s neigh; cat /tmp/stream-status /tmp/accepted 2>/dev/null; journalctl -u ha-flow-stream -u ha-flow-echo --no-pager -n 40")[1])
            print(node.execute("systemctl stop ha-flow-packets; ${pkgs.tcpdump}/bin/tcpdump -nn -tt -e -S -r /tmp/flow.pcap 2>/dev/null | tail -n 100")[1])

    # The primary must own the pair before its peer exists. Booted together,
    # whichever member's agent comes up first promotes itself (a two-node
    # pair has no preemption), and a secondary that booted 3 s earlier once
    # took term 1 and failed the VIP wait below. Staged, the test decides
    # the owner, not the boot order.
    for node in (primary, client, server):
        node.start()
    primary.wait_for_unit("velstra.service")
    primary.wait_for_unit("wren.service")
    primary.wait_until_succeeds("ip -o address show eth1 | grep -q 10.1.0.100 && ip -o address show eth2 | grep -q 10.2.0.100", timeout=90)
    primary.wait_until_succeeds(py('import json; r=json.load(open("/run/velstra/ha/role.json")); assert r["authority"]["owner"]==1 and r["authority"]["term"]>0'), timeout=30)
    secondary.start()
    primary_alive = True
    try:
        # Exactly two HA appliances and two traffic endpoints: no witness or
        # arbitration service, hidden controller vote, or synthetic role writer.
        assert {node.name for node in machines} == {"primary", "secondary", "client", "server"}
        for node in (primary, secondary, client, server):
            node.wait_for_unit("multi-user.target")
        for node in (primary, secondary):
            node.wait_for_unit("velstra.service")
            node.wait_for_unit("wren.service")
            node.succeed("! systemctl is-active --quiet sentinel-witness.service")
            node.succeed(py('import tomllib; c=tomllib.load(open("/var/lib/sentinel/appliance.toml","rb")); h=c["system"]["ha"]; assert h["mode"]=="two-node" and not h.get("witness") and not c["system"].get("ha-witness"); assert h["peer-timeout-ms"]==1000; assert c["firewall"]["stateful"] and c["firewall"]["default_action"]=="drop"'))
            node.wait_until_succeeds("journalctl -u velstra --no-pager | grep -q 'authenticated TCP listening'", timeout=60)
        primary.wait_until_succeeds("ip -o address show eth1 | grep -q 10.1.0.100 && ip -o address show eth2 | grep -q 10.2.0.100", timeout=30)
        secondary.succeed("! ip -o address show eth1 | grep -q 10.1.0.100 && ! ip -o address show eth2 | grep -q 10.2.0.100")
        primary.wait_until_succeeds(py('import json,time; r=json.load(open("/run/velstra/ha/role.json")); a=json.load(open("/run/velstra/ha/agent.json")); assert r["authority"]["owner"]==1 and r["deadline_ns"]>time.clock_gettime_ns(time.CLOCK_BOOTTIME) and a["forwarding_term"]==r["authority"]["term"]>0'), timeout=15)
        old_mac = primary.succeed("cat /sys/class/net/eth2/address").strip()
        server.wait_for_unit("ha-flow-echo.service")
        for node in (client, server):
            node.succeed("systemd-run --unit=ha-flow-packets ${pkgs.tcpdump}/bin/tcpdump -p -U -w /tmp/flow.pcap -i eth1 tcp port 8443")
            node.wait_until_succeeds("journalctl -u ha-flow-packets --no-pager | grep -q 'listening on eth1'", timeout=5)
        ha_bound.ha_capture_start(client, "eth1", 8443)
        client.succeed("systemd-run --unit=ha-flow-stream ${pkgs.python3}/bin/python3 ${stream}")
        client.wait_until_succeeds("test -s /tmp/stream-status", timeout=8)
        baseline = progress(0, 50, "before fault")
        assert baseline["local"] == ["10.2.0.10", 41000] and baseline["remote"] == ["10.1.0.10", 8443], baseline
        accepted = [json.loads(line) for line in server.succeed("cat /tmp/accepted").splitlines()]
        assert len(accepted) == 1 and accepted[0]["host"] == "10.1.0.100", accepted
        translated = accepted[0]
        if ${if legacyPackage != null then "True" else "False"}:
            # Actual old agent/object on owner, current object on standby.
            # Keep Python indentation literal, not stripped by a nested Nix
            # indented string. No test-written NAT or replacement program.
            # legacyNode 1: the old agent owns the flow and the current one
            # takes over. legacyNode 2: the reverse, a fail-back onto a peer
            # not yet upgraded.
            old_node, new_node = (primary, secondary) if ${toString legacyNode} == 1 else (secondary, primary)
            old_command = old_node.succeed("systemctl show velstra.service -p ExecStart --value")
            new_command = new_node.succeed("systemctl show velstra.service -p ExecStart --value")
            assert "${legacyPath}/bin/velstra" in old_command, old_command
            assert "${self.packages.x86_64-linux.velstra}/bin/velstra" in new_command, new_command
            assert "${legacyPath}" != "${self.packages.x86_64-linux.velstra}"
            old_kernel = old_node.succeed("uname -r").strip()
            new_kernel = new_node.succeed("uname -r").strip()
            assert old_kernel == "${legacyKernel.kernel.modDirVersion}", old_kernel
            assert new_kernel != old_kernel, new_kernel
            if ${toString legacyNode} == 1:
                assert translated["port"] == 47009, translated
        owner = json.loads(primary.succeed("cat /run/velstra/ha/role.json"))["authority"]
        # A flow entry AND a fresh complete matching-generation snapshot must
        # already exist on the real standby before disrupting its owner.
        secondary.wait_until_succeeds("sentinel show firewall flows | grep '10.2.0.10:41000' | grep '10.1.0.10:8443' | grep -q tcp", timeout=15)
        secondary.wait_until_succeeds(py('import json,time; r=json.load(open("/run/velstra/ha/role.json")); a=json.load(open("/run/velstra/ha/agent.json")); assert a["eligible"] and a["ready_term"]==r["authority"]["term"]>0 and a["policy"]==r["authority"]["policy"] and a["forwarding_term"]==0 and time.clock_gettime_ns(time.CLOCK_BOOTTIME)-a["updated_ns"]<100_000_000'), timeout=15)
        server.wait_for_unit("ha-flow-udp-echo.service")
        client.succeed("systemd-run --unit=ha-flow-gap-probe ${pkgs.python3}/bin/python3 ${gapProbe}")
        client.wait_until_succeeds("test $(wc -l < /tmp/udp-replies) -ge 20", timeout=10)
        probe_before = probe_replies()
        before = status()["count"]
        # A takeover must never close the new owner's configuration gate
        # (the configured VIPs are local destinations on both members).
        # The agent logs every closure; count them from just before the
        # fault to 3 s after promotion.
        gate_count = "journalctl -u velstra -o cat --no-pager | grep -c 'configuration gate closed' || true"
        gate_before = int(secondary.succeed(gate_count).strip())
        anchor = ha_bound.ha_fault_anchor(client)
        started = time.monotonic()
        primary.succeed("systemctl kill --kill-who=main --signal=SIGSTOP wren.service")
        # Both VIPs and actual data-plane acknowledgement, not desired election
        # state alone. The 1500ms ceiling follows the real replica freshness
        # budget; the 1000ms peer timeout cannot satisfy a 1-second assertion.
        # Observe in one guest process instead of starting a Python interpreter
        # and crossing the driver channel on every failed poll. Keep the HOST
        # deadline measured from before SIGSTOP, including command/return costs:
        # this changes observation overhead, not the allowed failover budget.
        probe = "\n".join([
            "import json,time,subprocess",
            "deadline=time.monotonic()+1.5",
            "while time.monotonic()<deadline:",
            "    r=json.load(open('/run/velstra/ha/role.json'))",
            "    a=json.load(open('/run/velstra/ha/agent.json'))",
            "    if r['authority']['owner']==2 and a['forwarding_term']==r['authority']['term']>0 and r['vips_ready'] and r['deadline_ns']>time.clock_gettime_ns(time.CLOCK_BOOTTIME):",
            "        wan=subprocess.check_output(['ip','-o','address','show','eth1'],text=True)",
            "        lan=subprocess.check_output(['ip','-o','address','show','eth2'],text=True)",
            "        if '10.1.0.100/24' in wan and '10.2.0.100/24' in lan:",
            "            print(json.dumps({'role':r,'agent':a}))",
            "            break",
            "    time.sleep(0.005)",
            "else:",
            "    raise AssertionError('standby did not acknowledge forwarding and both VIPs')",
        ])
        code, observation = secondary.execute(py(probe))
        elapsed = time.monotonic() - started
        # Diagnostic only: host time includes driver command and return costs.
        print("promotion observation", observation, "host elapsed", elapsed)
        assert code == 0, observation
        promoted = time.monotonic()
        successor = json.loads(secondary.succeed("cat /run/velstra/ha/role.json"))["authority"]
        assert successor["term"] > owner["term"] and successor["policy"] == owner["policy"], (owner, successor)
        primary.succeed(py('import json,time; r=json.load(open("/run/velstra/ha/role.json")); assert r["authority"]["owner"]==1 and r["deadline_ns"]<time.clock_gettime_ns(time.CLOCK_BOOTTIME)'))
        # The paused process leaves its old VIPs behind; packet fencing must
        # work independently of userspace removing those addresses.
        primary.succeed("ip -o address show eth2 | grep -q 10.2.0.100")
        after = progress(before, 15, "after SIGSTOP and expired old kernel lease")
        # One second of echoes after the fault, so the outage is bracketed.
        client.wait_until_succeeds(f"test $(wc -l < /tmp/udp-replies) -ge {probe_before + 100}", timeout=10)
        client.succeed("touch /tmp/udp-stop")
        # The replica freshness budget, judged on the client's own clock: the
        # last probe echo before the fault to the first one after promotion.
        gap = probe_gap(probe_before - 1)
        stream_gap = reply_gap(before - 1)
        print(f"in-guest forwarding gap across warm promotion {gap:.3f}s (TCP stream gap {stream_gap:.3f}s incl. retransmission backoff; host elapsed {elapsed:.3f}s)")
        assert gap <= 1.5, f"warm two-node promotion exceeded replica budget: in-guest gap {gap:.3f}s"
        time.sleep(max(0.0, promoted + 3 - time.monotonic()))
        gate_after = int(secondary.succeed(gate_count).strip())
        if gate_after != gate_before:
            print(secondary.execute("journalctl -u velstra -o short-monotonic --no-pager | grep 'configuration gate closed' | tail -n 5")[1])
        assert gate_after == gate_before, ("the two-node takeover closed the new owner's configuration gate", gate_before, gate_after)
        print(f"two-node takeover: the new owner's configuration gate stayed open ({gate_after} closures before and after)")
        # (a) and (b) of the shared bound. Without a witness the standby
        # takes over only once the 1000 ms peer timeout has passed, on top of
        # the lease-run-out-relative takeover budget.
        ha_bound.ha_takeover(client, anchor, secondary.succeed("cat /sys/class/net/eth2/address").strip(),
                             "10.2.0.100", "10.1.0.10", 8443,
                             takeover_max=ha_bound.HA_TAKEOVER_MAX + ha_bound.HA_TWO_NODE_PEER_TIMEOUT)
        server.succeed("systemd-run --unit=old-mac-capture ${pkgs.tcpdump}/bin/tcpdump -p -U -w /tmp/old-mac.pcap -i eth1 'tcp src port 41001 and tcp dst port 8443'")
        server.wait_until_succeeds("journalctl -u old-mac-capture --no-pager | grep -q 'listening on eth1'", timeout=5)
        # Raw Ethernet targets the old MAC without changing the live stream's
        # neighbor table or creating a second accepted TCP connection.
        client.succeed("${pkgs.python3}/bin/python3 ${oldMacProbe} " + shlex.quote(old_mac))
        time.sleep(0.2)
        server.succeed("systemctl stop old-mac-capture")
        leaked = server.succeed("${pkgs.tcpdump}/bin/tcpdump -nn -r /tmp/old-mac.pcap 2>/dev/null")
        assert not leaked.strip(), "expired old-primary kernel guard leaked SYN: " + leaked
        before_crash = status()["count"]
        primary_alive = False
        primary.crash()
        after_crash = progress(before_crash, 50, "same socket after primary power loss")
        assert secondary.succeed("sentinel show ha").splitlines()[0] == "HA Master"
        client.succeed("touch /tmp/stream-stop")
        client.wait_until_succeeds(py('import json; assert json.load(open("/tmp/stream-status"))["completed"]'), timeout=5)
        final = status()
        assert final["count"] >= 100 and final["maximum_gap"] < 3.0, final
        client.succeed("test $(systemctl show ha-flow-stream.service -p ExecMainStatus --value) = 0")
        accepted_after = [json.loads(line) for line in server.succeed("cat /tmp/accepted").splitlines()]
        assert accepted_after == [translated], (translated, accepted_after)
        for node in (client, server):
            node.succeed("systemctl stop ha-flow-packets")
            resets = node.succeed("${pkgs.tcpdump}/bin/tcpdump -nn -r /tmp/flow.pcap 'tcp[13] & 4 != 0' 2>/dev/null")
            assert not resets.strip(), f"{node.name} observed TCP RST: {resets}"
        wire = server.succeed("${pkgs.tcpdump}/bin/tcpdump -nn -r /tmp/flow.pcap 'src host 10.1.0.100 and dst host 10.1.0.10 and tcp dst port 8443' 2>/dev/null")
        ports = {int(port) for port in re.findall(r"IP 10\.1\.0\.100\.(\d+) > 10\.1\.0\.10\.8443:", wire)}
        assert ports == {translated["port"]}, (ports, translated)
        print(f"two-node warm promotion: in-guest gap {gap:.3f}s, host elapsed {elapsed:.3f}s; unchanged SNAT tuple {translated}; one TCP socket; final {final}")
    except BaseException:
        # Do not let a stopped controller or a powered-off VM hide the original
        # assertion behind a diagnostic command that can no longer return.
        try:
            diagnostic()
        except Exception as error:
            print("diagnostic collection incomplete:", error)
        raise
  '';
}
