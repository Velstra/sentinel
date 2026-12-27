# The restart for a late interface (checks.late-links) on an HA pair. On the active member
# it is a handover. A client asks for the virtual address every 50 ms and counts who
# answers: a port that comes up minutes after the boot may move it, but two members never
# answer at the same time, and the restart of one does not cause one on the other. With a
# `witness`, and with plain VRRP.
{ pkgs, self, witness }:
let
  lib = pkgs.lib;
  name = if witness then "ha" else "vrrp";
  secret = "3495f763f76345f694398991ac86dc4f1b6c48ab2334e10f5b4a3ddd1fc4bd50";
  cluster = "vm-cluster-0123456789";
  # Forwarding every journal line to the emulated console stalls a member past its lease.
  quietConsole = {
    services.journald.settings.Journal.MaxLevelConsole = lib.mkForce "warning";
  };
  appliance = node: priority: (pkgs.formats.toml { }).generate "late-links-ha.toml" {
    system = {
      hostname = "member${toString node}";
      config-sync = { inherit secret; } // lib.optionalAttrs witness { peer = [ "10.3.0.${toString (3 - node)}:8080" ]; };
      conntrack-sync = {
        listen = "10.3.0.${toString node}:5429";
        peer = [ "10.3.0.${toString (3 - node)}:5429" ];
      };
    } // lib.optionalAttrs witness {
      ha = {
        enabled = true;
        witness = "10.3.0.3:5440";
        sync-interface = "eth3";
        preempt = true;
        inherit cluster node priority;
      };
    };
    interface = [
      { name = "eth1"; zone = "wan"; address = "10.1.0.${toString node}/24"; }
      { name = "eth2"; zone = "lan"; address = "10.2.0.${toString node}/24"; }
      { name = "eth3"; zone = "sync"; address = "10.3.0.${toString node}/24"; }
      { name = "eth4"; zone = "core"; address = "10.4.0.${toString node}/24"; }
    ];
    firewall.default_action = "accept";
    protocols = {
      router-id = "10.4.0.${toString node}";
      ospf = {
        area = "0.0.0.0";
        interface = [ { name = "eth4"; area = "0.0.0.0"; } ];
      };
      vrrp = [ {
        name = "lan"; interface = "eth3"; address-interface = "eth2"; vrid = 21; inherit priority;
        # Nothing but the adverts tells two members of plain VRRP who owns the address: with
        # the interval of the witness mode, a VM that stalls for 0.4 s gives two owners.
        advert-interval = if witness then 100 else 1000;
        preempt = true; prefix-length = 24; virtual-address = [ "10.2.0.100" ];
      } ];
    };
  };
  member = node: priority: {
    imports = [ self.nixosModules.sentinel quietConsole ];
    virtualisation.vlans = [ 1 2 3 4 ];
    virtualisation.memorySize = 2048;
    virtualisation.cores = 2;
    networking.hostName = lib.mkForce "member${toString node}";
    networking.firewall.enable = lib.mkForce false;
    services.velstra.interface = lib.mkForce "eth1";
    services.velstra.appliance = lib.mkForce (appliance node priority);
  };
  # Prints one line of JSON when `seconds` are over: who answered, in turn, each with the
  # second and the time without an answer before it; the longest such time; and how often two
  # answered the same question.
  ask = pkgs.writeText "ask.py" ''
    import json, select, socket, struct, sys, time
    link, mine, target, seconds = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4])
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
    s.bind((link, 0x0806))
    mac = s.getsockname()[4]
    question = b"\xff" * 6 + mac + struct.pack("!HHHBBH", 0x0806, 1, 0x0800, 6, 4, 1)
    question += mac + socket.inet_aton(mine) + bytes(6) + socket.inet_aton(target)
    owners, twice, gap = [], 0, 0.0
    begin = time.monotonic()
    end = begin + seconds
    last = time.monotonic()
    while time.monotonic() < end:
        s.send(question)
        until, seen = time.monotonic() + 0.05, set()
        while (left := until - time.monotonic()) > 0:
            if not select.select([s], [], [], left)[0]:
                break
            frame = s.recv(100)
            if frame[20:22] == b"\x00\x02" and frame[28:32] == socket.inet_aton(target) and frame[:6] == mac:
                seen.add(frame[22:28].hex())
        now = time.monotonic()
        twice += len(seen) > 1
        for owner in seen:
            if not owners or owners[-1][0] != owner:
                owners.append([owner, round(now - begin, 1), round(now - last, 2)])
            gap, last = max(gap, now - last), now
    print(json.dumps({"owners": owners, "gap": round(max(gap, time.monotonic() - last), 2), "twice": twice}))
  '';
in
pkgs.testers.runNixOSTest {
  name = "sentinel-late-links-${name}";
  globalTimeout = 1500;
  nodes = {
    master = member 1 200;
    backup = member 2 100;
    client = {
      virtualisation.vlans = [ 2 4 ];
      networking.firewall.enable = false;
      networking.interfaces.eth1.ipv4.addresses = lib.mkForce [ { address = "10.2.0.10"; prefixLength = 24; } ];
      networking.interfaces.eth2.ipv4.addresses = lib.mkForce [ { address = "10.4.0.10"; prefixLength = 24; } ];
      services.frr = {
        ospfd.enable = true;
        config = ''
          interface eth2
           ip ospf area 0.0.0.0
          !
          router ospf
           ospf router-id 10.4.0.10
        '';
      };
    };
    witness = {
      environment.systemPackages = [ pkgs.tcpdump ];
      imports = [ self.nixosModules.sentinel quietConsole ];
      virtualisation.vlans = [ 3 ];
      virtualisation.memorySize = 1536;
      networking.hostName = lib.mkForce "witness";
      networking.firewall.enable = lib.mkForce false;
      services.velstra.interface = lib.mkForce "eth1";
      services.velstra.appliance = lib.mkForce ((pkgs.formats.toml { }).generate "witness.toml" {
        system = {
          hostname = "witness";
          # The key that `sentinel ha witness-key` derives for this pair.
          ha-witness = {
            listen = "10.3.0.3:5440";
            key = "ede32ebbc01f514a3c8bde6847eea86ad380a43132139a495002b91c52d0ac1a";
            member = [ "10.3.0.1" "10.3.0.2" ];
            inherit cluster;
          };
        };
        interface = [ { name = "eth1"; address = "10.3.0.3/24"; zone = "control"; } ];
        firewall.default_action = "accept";
      });
    };
  };
  testScript = ''
    import json

    # Questions that both members may answer while the address goes back. With plain VRRP the
    # member with the lower priority gives the address up when it hears the first advert of the
    # other, which has the address by then. Ten questions are half a second, half the time between
    # two adverts; two members that both keep the address would answer hundreds. A lease has one
    # holder at any time.
    overlap = ${if witness then "0" else "10"}

    def cable(node, plugged):
        node.send_monitor_command("set_link virtio-net-pci.4 " + ("on" if plugged else "off"))

    def starts(node):
        log = "journalctl -b -u wren.service -o cat --no-pager | grep -c '^Started Wren routing daemon'"
        return int(node.execute(log)[1])

    def owns(node):
        return "10.2.0.100/" in node.succeed("ip -4 -o address show dev eth2")

    def not_starved():
        """The first member gives its lease back when it restarts. It loses one only if it cannot renew it in time."""
        lost = "journalctl -b -u wren.service -o cat --no-pager | grep -a 'event.*Inactive.*authority_expired[^ ]*Some(true)'"
        assert master.execute(lost)[0] != 0, "the first member lost its lease: a withdrawal of its addresses says authority_expired. Check first whether the VMs had enough CPU, a lease lasts one second"

    def watch_address(what, seconds, act):
        client.succeed(f"systemd-run --unit ask --collect -p StandardOutput=truncate:/tmp/ask.json ${pkgs.python3}/bin/python3 ${ask} eth1 10.2.0.10 10.2.0.100 {seconds}")
        witness.succeed(f"systemd-run --unit adverts --collect -p StandardOutput=truncate:/tmp/adverts timeout {seconds} ${pkgs.tcpdump}/bin/tcpdump -tt -l -n -i eth1 'ip proto 112'")
        client.sleep(3)
        act()
        client.wait_until_fails("systemctl is-active ask", timeout=seconds + 30)
        seen = json.loads(client.succeed("cat /tmp/ask.json"))
        seen["owners"] = [[{macs[1]: "master", macs[2]: "backup"}[mac], *rest] for mac, *rest in seen["owners"]]
        witness.wait_until_fails("systemctl is-active adverts", timeout=30)
        # The senders in turn, and the longest time without an advert from anybody.
        lines = [line.split() for line in witness.succeed("cat /tmp/adverts").splitlines() if " IP " in line]
        times, senders = [float(line[0]) for line in lines], [line[2] for line in lines]
        seen["senders"] = [s for i, s in enumerate(senders) if i == 0 or senders[i - 1] != s]
        seen["silent"] = round(max((b - a for a, b in zip(times, times[1:])), default=-1), 2)
        print("SEEN", what, seen, "starts", starts(master), starts(backup))
        not_starved()
        return seen

    def boot():
        for node in (master, backup):
            node.start()
            cable(node, False)
        for node in (master, backup):
            node.wait_for_unit("wren.service")
        master.wait_until_succeeds("ip -4 -o address show dev eth2 | grep -F 10.2.0.100/", timeout=120)
        ${lib.optionalString witness ''
          backup.wait_until_succeeds("grep -q '\"eligible\": *true' /run/velstra/ha/agent.json", timeout=60)
        ''}
        # Until the pair is quiet.
        master.sleep(60)
        not_starved()
        assert owns(master) and not owns(backup)
        assert starts(master) == 1 and starts(backup) == 1

    def dump():
        for node in (master, backup):
            print(node.execute("journalctl -b -u wren -u sentinel-routing-watch -o short-monotonic --no-pager | tail -n 60; cat /run/velstra/ha/role.json; sentinel show system | head -8")[1])

    witness.start()
    client.start()
    witness.wait_for_unit("${if witness then "sentinel-witness.service" else "multi-user.target"}")
    client.wait_for_unit("multi-user.target")
    boot()
    macs = {n: node.succeed("cat /sys/class/net/eth2/address").strip().replace(":", "") for n, node in ((1, master), (2, backup))}

    with subtest("the port of the standby comes up"):
        seen = watch_address("standby", 60, lambda: cable(backup, True))
        dump()
        assert starts(master) == 1 and starts(backup) == 2 and seen["twice"] == 0
        assert [owner for owner, *_ in seen["owners"]] == ["master"]

    with subtest("the port of the active member comes up"):
        seen = watch_address("active", 90, lambda: cable(master, True))
        dump()
        assert starts(master) == 2 and starts(backup) == 2 and seen["twice"] <= overlap
        # There and back, because the first member has the higher priority and preempts. With a
        # witness the lease goes to whoever asks first after its end, and that can be the first
        # member again: its routing daemon is back before the lease of a second is over.
        there_and_back, kept = ["master", "backup", "master"], ["master"]
        owners = [owner for owner, *_ in seen["owners"]]
        assert owners[:3] == there_and_back or (${if witness then "True" else "False"} and owners == kept), f"the owners in turn: {owners}"
        assert seen["gap"] < 5
        master.wait_until_succeeds("wren show ospf neighbors | grep -q Full", timeout=120)

    with subtest("both ports come up at the same time"):
        for node in (master, backup):
            node.shutdown()
        boot()
        def both():
            cable(master, True)
            cable(backup, True)
        seen = watch_address("both", 90, both)
        dump()
        # With plain VRRP both may restart in the same second. Then nobody has the address
        # until the first member has listened for three adverts.
        assert starts(master) == 2 and starts(backup) == 2 and seen["twice"] <= overlap
        assert seen["owners"][-1][0] == "master" and seen["gap"] < 8
        master.wait_until_succeeds("wren show ospf neighbors | grep -q Full", timeout=120)
  '';
}
