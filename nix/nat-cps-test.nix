{ pkgs, self, rate ? 1000, vcpus ? 2 }:
# PERF-02 / DP-06 (live, 2026-11-20): masqueraded new-connection setup collapsed
# to ~300-500 conn/s once any non-allocator NAT write (an ICMP echo through the
# masquerade, a port-forward publication) had marked the standalone NAPT
# search bound "unbounded": every new flow then scanned the whole 32768-port
# domain in softirq. This check reproduces that history first (one ping, one
# port-forwarded connection), then offers new connections at a fixed rate,
# twice, with long-lived connections echoing throughout.
#
# Floor: 1000 new connections/s, what the handbook promises for one address and
# one service, offered open-loop until 20,000 are opened per phase, every one of
# them completed, the firewall refusing nothing but what the server sends on a
# connection one end has reset (each refusal logged and attributed), and at most
# 10 % needing a SYN retransmission (the links between test VMs drop packets on
# their own; the receipt measures every hop). That is above the 300-500 of the
# live collapse, and a machine with four cores can offer it. `full-rate` offers
# 2000/s and wants 16 cores. Where the host cannot keep up, both phases are
# repeated, at most twice; then the check fails without a verdict. What the run
# says about the firewall counts in every attempt and fails at once.
# A cleanly closed binding holds its port for 120 s, so the second phase meets
# the first phase's bindings still in place (asserted), below the 80 % fill of
# one remote endpoint's 32768 ports at which the 128-probe window refuses
# nothing. A failure here is the allocator or a binding's lifetime, not port
# exhaustion.
let
  lib = pkgs.lib;
  sentinel = self;
  python = "${pkgs.python3}/bin/python3";
  seconds = 20000 / rate;
  held = 128;
in
pkgs.testers.runNixOSTest {
  name = "sentinel-nat-cps";
  globalTimeout = 900;
  nodes = {
    client = {
      virtualisation = { vlans = [ 2 ]; cores = vcpus; memorySize = 2048; };
      networking = {
        useNetworkd = true;
        useDHCP = false;
        firewall.enable = false;
        interfaces.eth1.ipv4.addresses = [ { address = "198.18.20.50"; prefixLength = 24; } ];
        defaultGateway = { address = "198.18.20.1"; interface = "eth1"; };
      };
      boot.kernel.sysctl."net.ipv4.ip_local_port_range" = "1024 65000";
      # The port-forward target: one inbound connection is enough to make
      # the datapath publish a destination-NAT entry. `after` alone does not
      # pull network-online.target in, so the bind could run before
      # 198.18.20.50 existed (EADDRNOTAVAIL); retry until the address is up.
      systemd.services.pf-target = {
        wantedBy = [ "multi-user.target" ];
        wants = [ "network-online.target" ];
        after = [ "network-online.target" ];
        unitConfig.StartLimitIntervalSec = 0;
        serviceConfig = { Restart = "on-failure"; RestartSec = 1; };
        script = ''
          mkdir -p /srv/pf && echo pf-target > /srv/pf/index.html
          exec ${python} -m http.server 8080 --bind 198.18.20.50 --directory /srv/pf
        '';
      };
    };
    backend = {
      virtualisation = { vlans = [ 1 ]; cores = vcpus; memorySize = 2048; };
      networking = {
        useNetworkd = true;
        useDHCP = false;
        firewall.enable = false;
        interfaces.eth1.ipv4.addresses = [ { address = "198.18.10.254"; prefixLength = 24; } ];
      };
      boot.kernel.sysctl = {
        "net.core.somaxconn" = 8192;
        "net.ipv4.tcp_max_syn_backlog" = 16384;
      };
      environment.systemPackages = [ pkgs.curl ];
      systemd.services.cps-peer = {
        wantedBy = [ "multi-user.target" ];
        after = [ "network-online.target" ];
        wants = [ "network-online.target" ];
        serviceConfig = {
          ExecStart = "${python} -u ${./nat-cps-backend.py} ${toString vcpus}";
          LimitNOFILE = 65536;
        };
      };
    };
    fw = {
      imports = [ sentinel.nixosModules.sentinel ];
      networking.hostName = lib.mkForce "fw";
      networking.firewall.enable = lib.mkForce false;
      boot.kernelPackages = sentinel.nixosConfigurations.appliance.config.boot.kernelPackages;
      virtualisation = { vlans = [ 1 2 ]; cores = 2; memorySize = 2048; };
      services.velstra = {
        interface = lib.mkForce "eth1";
        appliance = lib.mkForce (pkgs.writeText "nat-cps.toml" ''
          [system]
          hostname="fw"
          # Logs the packets the data plane refuses, and only those (a pass
          # is logged by a rule's own `log` alone): each refusal below is named
          # by its WAN port. Under this load it is also the regression guard
          # for the log flood, where `log` logged every reverse-NAT packet.
          [zone.wan]
          log=true
          [zone.lan]
          log=true
          default_action="accept"
          [[interface]]
          name="eth0"
          address="dhcp"
          zone="management"
          [[interface]]
          name="eth1"
          address="198.18.10.100/24"
          zone="wan"
          [[interface]]
          name="eth2"
          address="198.18.20.1/24"
          zone="lan"
          [[nat.source]]
          name="wan-masq"
          zone="wan"
          [[nat.destination]]
          name="pf"
          zone="wan"
          proto="tcp"
          port=8080
          to="198.18.20.50:8080"
        '');
      };
      environment.systemPackages = [ pkgs.iproute2 pkgs.bpftools ];
      # The agent holds back log lines beyond a budget. Here every refusal counts.
      systemd.services.velstra.environment = {
        VELSTRA_DATAPATH_LOG_BURST = "1000000";
        VELSTRA_DATAPATH_LOG_RATE = "1000000";
      };
    };
  };
  testScript = ''
    ${import ./uplink-ready.nix { inherit pkgs; }}
    import hashlib
    import importlib.util
    import json
    import os
    import re
    import time
    from pathlib import Path
    from typing import Any

    spec = importlib.util.spec_from_file_location("flows", "${./nat-cps-flows.py}")
    assert spec and spec.loader
    flows: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(flows)

    receipt: dict[str, Any] = {"rate": ${toString rate}, "seconds": ${toString seconds}, "held": ${toString held}, "phases": []}

    def preserve():
        Path(os.environ["out"], "nat-cps.json").write_text(json.dumps(receipt, indent=2))

    def stats():
        text = fw.succeed("sentinel show firewall statistics")
        return {n: int(v) for n, v in re.findall(r"^\s*([a-z_0-9]+)\s+(\d+)\s*$", text, re.M)}

    def delta(before, after):
        return {k: after.get(k, 0) - before.get(k, 0) for k in after if after.get(k, 0) != before.get(k, 0)}

    def egress_runtime():
        # bpf_stats attribute a tail-call chain to the program the hook ran.
        programs = json.loads(fw.succeed("bpftool -j prog show"))
        rows = [p for p in programs if p.get("name") == "velstra_egress"]
        assert rows, "velstra_egress is not loaded"
        return (sum(p.get("run_time_ns", 0) for p in rows), sum(p.get("run_cnt", 0) for p in rows))

    # Where a retransmitted SYN was lost, per phase: the server's listen
    # queues, the client's own retransmissions, every NIC and qdisc on the
    # path, and (in `counters`) every data-plane drop and NAT counter.
    SERVER_TCP = ["TcpExtListenOverflows", "TcpExtListenDrops", "TcpExtTCPReqQFullDrop",
                  "TcpExtTCPReqQFullDoCookies", "TcpExtSyncookiesSent", "TcpExtTCPBacklogDrop"]
    CLIENT_TCP = ["TcpRetransSegs", "TcpExtTCPSynRetrans", "TcpExtTCPTimeouts"]

    def nstat(machine, names):
        text = machine.succeed("nstat -saz " + " ".join(names))
        return {n: int(v) for n, v in re.findall(r"^([A-Za-z0-9]+)\s+(\d+)", text, re.M) if n in names}

    def link_drops(machine):
        drops = {}
        for link in json.loads(machine.succeed("ip -s -j link show")):
            stats64 = link.get("stats64", {})
            for way in ("rx", "tx"):
                drops[link["ifname"] + "_" + way + "_dropped"] = stats64.get(way, {}).get("dropped", 0)
                # Packet counts per hop: what one end sent and the next end
                # received tells which link of the test network lost it.
                drops[link["ifname"] + "_" + way + "_packets"] = stats64.get(way, {}).get("packets", 0)
        return drops

    def qdisc_drops(machine):
        return {q["dev"] + "_" + q["kind"] + "_" + q.get("handle", "") + "_drops": q.get("drops", 0)
                for q in json.loads(machine.succeed("tc -s -j qdisc show"))}

    def path_counters():
        return {"server_tcp": nstat(backend, SERVER_TCP), "client_tcp": nstat(client, CLIENT_TCP),
                "server_links": link_drops(backend), "client_links": link_drops(client),
                "fw_links": link_drops(fw), "fw_qdiscs": qdisc_drops(fw)}

    def path_delta(before, after):
        return {k: delta(before[k], after[k]) for k in after}

    # Each hop of the test network: what one end sent minus what the next
    # end received. "fw" rows are the firewall itself (received on one NIC,
    # not sent on the other); the rest are the links between VMs.
    HOPS = [
        ("client>fw", "client_links", "eth1_tx_packets", "fw_links", "eth2_rx_packets"),
        ("fw lan>wan", "fw_links", "eth2_rx_packets", "fw_links", "eth1_tx_packets"),
        ("fw>server", "fw_links", "eth1_tx_packets", "server_links", "eth1_rx_packets"),
        ("server>fw", "server_links", "eth1_tx_packets", "fw_links", "eth1_rx_packets"),
        ("fw wan>lan", "fw_links", "eth1_rx_packets", "fw_links", "eth2_tx_packets"),
        ("fw>client", "fw_links", "eth2_tx_packets", "client_links", "eth1_rx_packets"),
    ]

    def hop_loss(path):
        return {name: path[a].get(ak, 0) - path[b].get(bk, 0) for name, a, ak, b, bk in HOPS}

    # Every data-plane counter that means a packet was refused, by reason.
    DATAPLANE_DROPS = ["dropped_default", "dropped_blocklist", "dropped_rule", "dropped_icmp",
                       "malformed", "egress_dropped", "rejected", "dropped_rate_limit",
                       "dropped_spoofed", "dropped_not_yours", "dropped_port_rate", "dropped_portal",
                       "tcp_invalid_reset", "tcp_invalid_flags", "firewall_state_write_failed",
                       "synproxy_rejected", "forward_ttl_exceeded", "lb_no_backend"]
    NAT_DROPS = ["egress_nat_no_candidate", "egress_nat_claim_failed", "nat_claim_collision",
                 "egress_nat_fragment_dropped", "egress_nat_unsupported_dropped"]

    def journal_cursor():
        return fw.succeed("journalctl -u velstra -n0 --show-cursor").strip().split("cursor: ")[-1]

    def refusals(cursor):
        # The data plane's DROP lines since `cursor`: (source, proto, port, reason).
        text = fw.succeed("journalctl -u velstra --no-pager -o cat --after-cursor='" + cursor + "' | grep -E 'DROP[0-9]* ' || true")
        return [(m.group(1), int(m.group(2)), int(m.group(3)), m.group(4)) for m in
                re.finditer(r"DROP (\S+) proto=(\d+) dport=(\d+) reason=(\w+)", text)]

    def recorded(machine, name):
        # The file comes over the shared directory, not over the console.
        machine.succeed("systemctl stop " + name)
        expected = machine.succeed("sha256sum /tmp/" + name).split()[0]
        machine.copy_from_machine("/tmp/" + name)
        local = Path(os.environ["out"], name)
        data = local.read_bytes()
        local.unlink()
        assert hashlib.sha256(data).hexdigest() == expected, "capture incomplete: the copy differs from the file"
        return flows.parse(data.decode(), 9200)

    # The firewall's own one is behind its rules: it holds what they let pass.
    RECORDERS = [(backend, "at-server-", ""), (fw, "at-firewall-", ""), (client, "at-client-", " --ends")]

    def start_recorders(tag):
        for machine, place, ends in RECORDERS:
            name = place + tag
            machine.succeed(f"systemd-run --unit={name} -p Nice=-15 ${python} ${./tcp-recorder.py} /tmp/{name} eth1 9200{ends}")
            machine.wait_until_succeeds("test -s /tmp/" + name, timeout=10)

    SERVER, CLIENT = "198.18.10.254", "198.18.20.50"

    def per_port(refused):
        # What the firewall refused of the server, per WAN port and reason.
        count: dict[tuple[int, str], int] = {}
        for source, _, port, reason in refused:
            if source == SERVER:
                count[port, reason] = count.get((port, reason), 0) + 1
        return count

    def stop_recorders(tag):
        # The server's starts first and ends last, so that it holds every
        # packet of the server the firewall's one holds.
        return [recorded(machine, place + tag) for machine, place, _ in reversed(RECORDERS)][::-1]

    def clock(machine):
        return float(machine.succeed("date +%s.%N"))

    def napt_search_bound():
        out = fw.execute("bpftool -j map dump name NAPT_SEARCH")
        if out[0] != 0:
            return None
        rows = json.loads(out[1])
        return [r.get("value") or r.get("formatted", {}).get("value") for r in rows]

    start_all()
    # The NixOS test VMs boot with clocksource=acpi_pm. Under nested
    # virtualisation every read of it is an I/O-port exit costing tens of
    # microseconds, and the datapath reads the clock (bpf_ktime_get_ns)
    # several times per packet. A rate check on that clock measures the
    # emulated timer, not the datapath. No appliance runs on acpi_pm.
    for machine in [fw, client, backend]:
        machine.succeed("echo kvm-clock > /sys/devices/system/clocksource/clocksource0/current_clocksource")
    receipt["clocksource"] = fw.succeed("cat /sys/devices/system/clocksource/clocksource0/current_clocksource").strip()
    assert receipt["clocksource"] == "kvm-clock", receipt["clocksource"]
    fw.wait_for_unit("sentinel-boot.service")
    fw.wait_for_unit("velstra.service")
    backend.wait_for_unit("cps-peer.service")
    client.wait_for_unit("pf-target.service")
    fw.wait_until_succeeds("ip -4 address show eth1 | grep -q 198.18.10.100/24", timeout=30)
    fw.wait_until_succeeds("ip -4 address show eth2 | grep -q 198.18.20.1/24", timeout=30)
    for interface in ["eth1", "eth2"]:
        fw.wait_until_succeeds("ip -details link show " + interface + " | grep -q prog/xdp", timeout=60)
    uplink_ready.wait_uplink_addressed(fw, "eth1", "198.18.10.100")
    wan_index = int(fw.succeed("cat /sys/class/net/eth1/ifindex"))
    links = json.loads(fw.succeed("bpftool -j link show"))
    assert any(l.get("type") == "tcx" and l.get("ifindex") == wan_index
               and l.get("attach_type") == "tcx_egress" for l in links), links
    fw.succeed("sysctl -w kernel.bpf_stats_enabled=1")

    # The history the live box had: one ICMP echo through the masquerade and
    # one port-forwarded connection, each a NAT write outside the TCP/UDP
    # port allocator.
    client.wait_until_succeeds("ping -c1 -W1 198.18.10.254", timeout=60)
    backend.wait_until_succeeds("curl -sf --max-time 5 http://198.18.10.100:8080/ | grep -q pf-target", timeout=60)
    receipt["napt_search_after_history"] = napt_search_bound()
    preserve()

    client.succeed(
        "systemd-run --unit=cps-held -p LimitNOFILE=65536 ${python} ${./nat-cps-probe.py} hold"
        " --count ${toString held} --ready /tmp/held.ready --release /tmp/held.release --out /tmp/held.json"
    )
    client.wait_until_succeeds("test -s /tmp/held.ready", timeout=60)

    # A client socket the probe has closed retransmits its FIN at most this
    # many times (0 means the kernel's built-in 8).
    orphan_retries = int(client.succeed("sysctl -n net.ipv4.tcp_orphan_retries").strip()) or 8
    receipt["client_orphan_retries"] = orphan_retries
    receipt["server_listen"] = {
        "sysctl": backend.succeed("sysctl net.core.somaxconn net.ipv4.tcp_max_syn_backlog net.ipv4.tcp_syncookies").strip(),
        "sockets": backend.succeed("ss -ltn 'sport = :9200'").strip(),
    }
    def run_phase(phase, attempt):
        since = clock(backend)
        client_since, firewall_since = clock(client), clock(fw)
        cursor = journal_cursor()
        counters = stats()
        path = path_counters()
        runtime = egress_runtime()
        result = json.loads(client.succeed(
            "prlimit --nofile=65536 ${python} ${./nat-cps-probe.py} open"
            " --count ${toString (rate * seconds)} --rate ${toString rate} --processes ${toString vcpus} --timeout 5"
        ))
        after = egress_runtime()
        result["phase"] = phase
        result["attempt"] = attempt
        result["path"] = path_delta(path, path_counters())
        result["hop_loss"] = hop_loss(result["path"])
        # Late repeated server RSTs are still refused after the probe returns,
        # and the drop log trails the counters. Read both until the refusals
        # the counters hold match the ones logged, so the two describe the
        # same packets. The recording goes on and holds every
        # packet behind a counted refusal until now.
        for _ in range(40):
            refused = refusals(cursor)
            result["counters"] = delta(counters, stats())
            counted = sum(result["counters"].get(reason, 0) for reason in ("dropped_default", "dropped_rule"))
            if len(refused) == counted and result["counters"].get("egress_dropped", 0) == result["counters"].get("nat_opener_required", 0):
                break
            time.sleep(0.5)
        result["refusals"] = refused
        result["dataplane_drops"] = {k: result["counters"][k] for k in DATAPLANE_DROPS if result["counters"].get(k)}
        result["nat_drops"] = {k: result["counters"][k] for k in NAT_DROPS if result["counters"].get(k)}
        result["window"] = [since, clock(backend)]
        result["client_window"] = [client_since, clock(client)]
        result["firewall_window"] = [firewall_since, clock(fw)]
        runs = after[1] - runtime[1]
        result["egress_runs"] = runs
        result["egress_mean_ns"] = (after[0] - runtime[0]) // runs if runs else None
        result["napt_search"] = napt_search_bound()
        receipt["phases"].append(result)
        preserve()
        return result

    def show(result):
        print("attempt", result["attempt"], result["phase"].ljust(13), "  ".join(f"{k}={v}" for k, v in result["hop_loss"].items()),
              " slow-connects=" + str(result["retransmit_shaped_connects"]), " failures=" + json.dumps(result["failures"]),
              " dataplane-drops=" + json.dumps(result["dataplane_drops"]))
        because = result["refused_because"]
        print("  refusals by what had closed the connection:", because["because"], " logged=" + str(len(result["refusals"])),
              " at most=" + json.dumps(because["refusable"]), " client FINs lost before the WAN=" + str(result["fins_lost_before"]),
              " accepted but not matched=" + str(len(result["unmatched"])), result["unmatched"][:5])
        for port, found in because["unexplained"].items():
            print("  WAN port", port, "refused", found["refused"], "explained", found["explained"])
            for connection in found["connections"]:
                print("    connection ended at the firewall by", connection["reset"])
                for at in ("packets", "passed"):
                    for packet in connection[at]:
                        print("      " + ("at the server    " if at == "packets" else "past the firewall"), packet)

    def overloaded(result):
        # Connections that failed or came late while the links between the VMs
        # lost packets say nothing about the firewall, in either direction.
        link_loss = sum(max(lost, 0) for hop, lost in result["hop_loss"].items() if hop not in ("fw lan>wan", "fw wan>lan"))
        late = result["retransmit_shaped_connects"]
        if result["client_lag_p99_ms"] >= 250:
            return True  # the client could not offer the rate
        return bool(result["failures"] or late > result["offered"] // 10) and link_loss > result["offered"] // 20

    def check_firewall(result):
        # What load does not excuse. It holds in every attempt, before anybody
        # asks whether the host kept up.
        name = (result["attempt"], result["phase"])
        counters, because = result["counters"], result["refused_because"]
        assert result["nat_drops"] == {}, (name, result["nat_drops"])
        assert result["wan_ports_shared_by_client_ports"] == 0, (name, result)
        assert not result["failures"].get("untranslated"), (name, result["failures"])
        # Load alone raises two counters beside dropped_default: packets that
        # waited or were lost on a link and do not fit the state of their
        # connection (dropped_rule, bounded by the recordings), and
        # egress_dropped, see below.
        assert set(result["dataplane_drops"]) <= {"dropped_default", "dropped_rule", "egress_dropped"}, (name, result["dataplane_drops"])
        assert not because["unexplained"], (name, "refused without a reason", because["unexplained"])
        of_client = 0
        for source, proto, port, reason in result["refusals"]:
            of_client += source == CLIENT
            assert (source, proto) == (SERVER, 6) or (source, proto, port, reason) == (CLIENT, 6, 9200, "dropped_rule"), (name, source, proto, port, reason)
        assert of_client <= result["fins_lost_before"], (name, of_client, "packets of the client refused, lost FINs", result["fins_lost_before"])
        # A starved agent loses log lines: the kernel's buffer for them is
        # full. What is counted and not logged has to fit the recordings.
        at_most = {"dropped_default": because["refusable"]["dropped_default"],
                   "dropped_rule": because["refusable"]["dropped_rule"] + result["fins_lost_before"]}
        for reason, most in at_most.items():
            logged = sum(r[3] == reason for r in result["refusals"])
            assert logged <= counters.get(reason, 0) <= most, (name, reason, "logged", logged, "counted", counters.get(reason, 0), "at most", most)
        # A connection's closure seen from the LAN: the server's first RST ended
        # the binding, and when that RST is then lost on its way to the client,
        # the client retransmits its FIN into a binding that is gone. DP-08
        # refuses that rather than letting a non-opener allocate. Every egress
        # drop must be exactly that refusal, and only a flow a server RST
        # closed whose RST never reached the client can cause one, at most
        # once per FIN retransmission the client's kernel makes for a closed
        # socket. Such RSTs are among the flows the capture saw reset and
        # among the packets lost on the fw>client link. The egress drop is
        # not logged per flow, so it is bounded by those, not attributed.
        egress = counters.get("egress_dropped", 0)
        assert egress == counters.get("nat_opener_required", 0), (name, "an egress drop that is not a NAT opener refusal", counters)
        lost_resets = min(because["server_reset_ports"], max(result["hop_loss"]["fw>client"], 0))
        assert egress <= orphan_retries * lost_resets, (name, "more opener refusals than lost server RSTs explain", egress, orphan_retries, lost_resets)

    # A host that is busy with something else makes the run say nothing. Both
    # phases are then repeated, once every binding of the last attempt is gone
    # (120 s), so that each attempt meets the same table.
    ATTEMPTS = 3
    judged: list[dict[str, Any]] = []
    # One recording covers an attempt and the wait before it, so that the
    # opening of every connection that can still send is in it.
    earlier: list[Any] = [[] for _ in RECORDERS]
    start_recorders("1")
    for attempt in range(1, ATTEMPTS + 1):
        if attempt > 1:
            fw.sleep(125)
        measured = []
        for phase in ["first", "after-expiry"]:
            if phase == "after-expiry":
                # Past the 30 s firewall closing timeout and inside the server's
                # 60 s TIME_WAIT: the second phase meets the table the first one
                # left behind, with its reset bindings already expired and its
                # clean ones still held (120 s). Reused client tuples and
                # reissued public ports both happen here.
                fw.sleep(45)
            measured.append(run_phase(phase, attempt))
            if overloaded(measured[-1]):
                break
        recording = stop_recorders(str(attempt))
        if attempt < ATTEMPTS:
            start_recorders(str(attempt + 1))
        packets = [before + now for before, now in zip(earlier, recording)]
        earlier = recording
        at_server, at_firewall, at_client = packets
        for result in measured:
            result["refused_because"] = flows.explain(at_server, at_firewall, per_port(result["refusals"]), *result["window"])
            begin, end = result["firewall_window"]
            result["unmatched"] = [flows.describe(p) for p in result["refused_because"].pop("unmatched") if begin <= p["t"] <= end]
            begin, end = result["client_window"]
            result["fins_lost_before"] = flows.fins_lost_before([p for p in at_client if begin <= p["t"] <= end], at_firewall)
            show(result)
        preserve()
        for result in measured:
            check_firewall(result)
        if overloaded(measured[-1]):
            print("attempt", attempt, measured[-1]["phase"], "run overloaded, no verdict")
            continue
        judged = measured
        # The second phase is about the ports the first one still holds.
        held_ports = flows.ports_held(at_server, at_firewall, judged[1]["window"][0], 120)
        receipt["ports_held_by_first_phase"] = held_ports
        print("ports the first phase holds when the second begins:", held_ports)
        assert held_ports >= ${toString (rate * seconds)} // 2, held_ports
        break
    receipt["judged_attempt"] = attempt if judged else None
    preserve()
    assert judged, ("run overloaded, no verdict", ATTEMPTS, "attempts")

    client.succeed("touch /tmp/held.release")
    client.wait_until_succeeds("test -s /tmp/held.json", timeout=120)
    receipt["held_result"] = json.loads(client.succeed("cat /tmp/held.json"))
    preserve()
    print(json.dumps(receipt, indent=2))

    # A dead datapath under default-accept would pass a rate check for the
    # wrong reason: every completion must have been masqueraded.
    held_result = receipt["held_result"]
    assert held_result["held"] == ${toString held} and held_result["rounds"] >= 3, held_result
    assert not held_result["echo_failures"], held_result["echo_failures"][:5]
    for result in judged:
        name = result["phase"]
        assert result["client_lag_p99_ms"] < 250, (name, "client could not offer the rate; the check is invalid", result)
        assert result["counters"].get("egress_masqueraded", 0) >= result["offered"], (name, result["counters"])
        assert result["failures"] == {}, (name, result["failures"], result)
        assert result["completed"] == result["offered"], (name, result)
        # What the firewall owns. It forwards what it receives: received on
        # one NIC minus sent on the other is the few packets of sampling skew
        # between the two counter reads (and the odd ARP), not a loss, once
        # the refusals below are taken off their direction.
        egress = result["counters"].get("egress_dropped", 0)
        dropped = sum(result["dataplane_drops"].values()) - egress
        assert abs(result["hop_loss"]["fw lan>wan"] - egress) <= 4, (name, result["hop_loss"], egress)
        assert abs(result["hop_loss"]["fw wan>lan"] - dropped) <= 4, (name, result["hop_loss"], dropped)
        # Without overload a reset from either end is the one thing that makes
        # the firewall refuse a packet: it closes the flow there, and what the
        # server sends after it finds no state and falls to the WAN default
        # drop. The server resets a client retransmission that reaches it after
        # it has closed, mostly several times in quick succession; the client
        # resets a server retransmission likewise. Each one is in the log.
        assert set(result["dataplane_drops"]) <= {"dropped_default", "egress_dropped"}, (name, result["dataplane_drops"])
        assert len(result["refusals"]) == dropped, (name, "a refusal was not logged", result["refusals"], dropped)
        assert not result["unmatched"], (name, "the firewall's recording does not line up with the server's", result["unmatched"][:20])
        # A tripwire for the PERF-02 collapse, which left most new connections
        # retransmitting their SYN: 99.5 % of them never completed. The test
        # network's links between VMs lose packets on their own under this
        # open loop, and how many depends on the host: up to 276 connections
        # per phase needed a retransmission on an idle builder (up to 652
        # packets lost per hop), none on a quiet GitHub runner, and 758 on a
        # loaded one (2014 lost on one hop), each time with the firewall
        # forwarding everything it received. 10 % of the offered connections
        # (2000) is 2.6 times the worst of those and still five times below
        # "most"; the collapse itself also fails the completion asserts above.
        assert result["retransmit_shaped_connects"] <= result["offered"] // 10, (name, result["hop_loss"], result)
        assert result["completed_rate"] >= 0.95 * ${toString rate}, (name, result)

    # The attribution without any load: the last ACK of one end and its reset
    # are lost behind the firewall. Every refusal after that reset has to be
    # put down to the end that sent it.
    backend.succeed("systemctl stop cps-peer.service")
    backend.succeed("systemd-run --unit=order-server ${python} ${./nat-cps-order.py} serve")
    backend.wait_until_succeeds("ss -ltn 'sport = :9200' | grep -q 198.18.10.254:9200", timeout=30)
    nft = "${pkgs.nftables}/bin/nft"
    # One recording for all three: the ends of one order still send in the next.
    start_recorders("orders")
    orders = []
    for order, first, closed_by, at, rules in [
        ("nothing-lost", "client", None, backend, ""),
        ("clients-reset-lost", "client", "client", backend, "tcp dport 9200 tcp flags & (fin|syn|rst|psh|ack) == ack drop; tcp dport 9200 tcp flags & rst != 0 drop;"),
        ("servers-reset-lost", "server", "server", client, "tcp sport 9200 tcp flags & (fin|syn|rst|psh|ack) == ack drop; tcp sport 9200 tcp flags & rst != 0 drop;"),
    ]:
        at.succeed(nft + " 'table ip order { chain input { type filter hook input priority 0; " + rules + " }; }'")
        if closed_by:
            # Without TIME_WAIT an end forgets a connection with its last ACK.
            # The control keeps it: there a lost packet is only sent again.
            for end in (client, backend):
                end.succeed("sysctl -w net.ipv4.tcp_max_tw_buckets=0")
        since = clock(backend)
        cursor = journal_cursor()
        answered = int(client.succeed("${python} ${./nat-cps-order.py} connect " + first))
        fw.sleep(5)
        orders.append((order, closed_by, answered, per_port(refusals(cursor)), since, clock(backend)))
        at.succeed(nft + " delete table ip order")
    at_server, at_firewall, at_client = stop_recorders("orders")
    for order, closed_by, answered, counted, since, until in orders:
        opened = {p["port"] for p in at_server if p["flags"] & flows.SYN and since <= p["t"] <= until}
        here = {(port, reason): count for (port, reason), count in counted.items() if port in opened}
        because = flows.explain(at_server, at_firewall, here, since, until)["because"]
        print("forced order", order, "answered", answered, "refused", here, because)
        assert answered == len(opened) == 20, (order, answered, opened)
        assert len(here) == (20 if closed_by else 0), (order, here, {
            port: [flows.describe(p) for p in at_server + at_client if p["port"] == port] for port, _ in list(here)[:3]})
        assert because == {by: sum(here.values()) if by == closed_by else 0 for by in because}, (order, because)
        everything = flows.explain(at_server, at_firewall, counted, since, until)
        assert not everything["unexplained"], (order, everything["unexplained"])
    fw.succeed("systemctl is-active sentinel-boot.service velstra.service")
  '';
}
