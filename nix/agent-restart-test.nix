# A new agent process leaves no gap in the filter, also on a link whose name has
# a dot.
#
# A host sends to the LAN through `eth2.20` and through `eth3` all the time, to a
# port that the zone accepts and to one that it does not. While the agent is
# restarted or killed the first has to go on and the second must not arrive.
{ pkgs, self }:
let
  lib = pkgs.lib;
  python = "${pkgs.python3}/bin/python3";
  sender = pkgs.writeText "sender.py" ''
    import socket, time

    flows = []
    for source in ("10.20.0.2", "10.3.0.2"):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((source, 0))
        flows += [(s, port) for port in (9998, 9999)]
    while True:
        for s, port in flows:
            try:
                s.sendto(b"ping", ("10.1.0.2", port))
            except OSError:
                pass
        time.sleep(0.01)
  '';
  receiver = pkgs.writeText "receiver.py" ''
    import select, socket, time

    sockets = {}
    for port in (9998, 9999):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("0.0.0.0", port))
        sockets[s] = port
    with open("/run/received", "a", buffering=1) as log:
        while True:
            for s in select.select(list(sockets), [], [])[0]:
                log.write(f"{time.time():.3f} {sockets[s]} {s.recvfrom(100)[1][0]}\n")
  '';
  host = vlans: {
    networking.firewall.enable = false;
    networking.useDHCP = false;
    networking.interfaces = lib.mkForce { };
    virtualisation.vlans = vlans;
  };
in
pkgs.testers.runNixOSTest {
  name = "sentinel-agent-restart";
  globalTimeout = 1200;
  nodes = {
    fw = {
      imports = [ self.nixosModules.sentinel ];
      virtualisation.vlans = [ 1 2 3 ];
      virtualisation.memorySize = 2048;
      networking.firewall.enable = lib.mkForce false;
      networking.useDHCP = false;
      networking.interfaces = lib.mkForce { };
      services.velstra.interface = lib.mkForce "eth1";
      services.velstra.appliance = lib.mkForce ((pkgs.formats.toml { }).generate "agent-restart.toml" {
        system.hostname = "agent-restart";
        interface = [
          { name = "eth1"; zone = "lan"; address = "10.1.0.1/24"; }
          { name = "eth2"; }
          { name = "eth2.20"; zone = "guests"; address = "10.20.0.1/24"; }
          { name = "eth3"; zone = "guests"; address = "10.3.0.1/24"; }
        ];
        zone = { lan = { }; guests = { }; };
        firewall = { default_action = "drop"; stateful = true; };
        rule = [ { name = "in"; from = "guests"; proto = "udp"; port = 9998; action = "accept"; } ];
      });
    };
    guest = host [ 2 3 ];
    lan = host [ 1 ];
  };
  testScript = ''
    problems = []

    def received(start, end):
        """Per port and source the times of arrival."""
        flows = {}
        for line in lan.succeed("cat /run/received").splitlines():
            time, port, source = line.split()
            if start <= float(time) <= end:
                flows.setdefault((port, source), []).append(float(time))
        return flows

    def now():
        return float(lan.succeed("date +%s.%N"))

    def agent():
        return fw.succeed("systemctl show -P MainPID velstra.service").strip()

    def replaced(what, command):
        before, start = agent(), now()
        fw.succeed(command)
        fw.wait_until_succeeds(
            f"test $(systemctl show -P MainPID velstra.service) != {before} && sentinel agent-query status | grep -x Ready",
            timeout=120,
        )
        fw.sleep(5)
        assert agent() not in ("0", before)
        flows = received(start, end := now())
        for link, source in (("eth2.20", "10.20.0.2"), ("eth3", "10.3.0.2")):
            times = [start, *flows.get(("9998", source), []), end]
            silence = max(b - a for a, b in zip(times, times[1:]))
            let_in = len(flows.get(("9999", source), []))
            print(f"RESULT {what}, {link}: longest silence {silence:.2f} s, {let_in} packets that the zone refuses arrived")
            if silence > 1 or let_in:
                problems.append((what, link, silence, let_in))

    start_all()
    for node in (fw, guest, lan):
        node.wait_for_unit("multi-user.target")
    lan.succeed("ip link set eth1 up; ip addr add 10.1.0.2/24 dev eth1; ip route add default via 10.1.0.1; systemd-run --unit=receiver ${python} ${receiver}")
    guest.succeed(
        "ip link set eth1 up; ip link add link eth1 name tagged type vlan id 20; ip link set tagged up; ip link set eth2 up; "
        "ip addr add 10.20.0.2/24 dev tagged; ip addr add 10.3.0.2/24 dev eth2; "
        "ip route add 10.1.0.0/24 via 10.20.0.1 table 20; ip rule add from 10.20.0.2 table 20; "
        "ip route add 10.1.0.0/24 via 10.3.0.1 table 3; ip rule add from 10.3.0.2 table 3; "
        "systemd-run --unit=sender ${python} ${sender}"
    )
    for source in ("10.20.0.2", "10.3.0.2"):
        lan.wait_until_succeeds(f"grep -q '9998 {source}' /run/received", timeout=120)
    fw.sleep(10)
    # From here on every packet to 9999 is one too many.
    replaced("restart", "systemctl restart velstra.service")
    replaced("killed", "systemctl kill -s KILL velstra.service")
    print(fw.succeed("ls /sys/fs/bpf/velstra/links; journalctl -b -u velstra | grep -i 'pin\\|adopt' | tail -20 | cut -c1-200"))
    assert not problems, problems
  '';
}
