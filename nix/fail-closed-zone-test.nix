# Audit 2026-11-27, P0-2: a rule's `to <zone>` fails CLOSED.
#
# The live repro: WAN on DHCP, a LAN open by default, a DMZ closed by default.
# `from dmz to wan tcp 8080 accept` compiled to "any destination" (WAN has no
# static subnet), so the DMZ client reached the LAN server; `source` beside
# `to` dropped the zone and admitted the source toward every zone; a broad
# `from dmz to wan accept` opened the whole DMZ. Each commit must now be
# refused, the datapath must keep the DMZ out of the LAN, and the construct the
# refusal recommends must work. A saved configuration written by the previous
# release must boot exactly as it did (nothing cut, nothing new admitted), say
# so in the journal, `show system` and the `configure` banner, and the next
# commit and save must refuse it until it is fixed.
#
# Every probe collects into `problems` and the test fails once at the end, so
# a run on a tree without the fix reports every fail-open, not just the first.
{ pkgs, self }:
let
  listener = pkgs.writeText "qa-listen.py" ''
    import socket, sys, threading
    def serve(port):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", port))
        s.listen(64)
        while True:
            c, _ = s.accept()
            c.close()
    for p in sys.argv[1:]:
        threading.Thread(target=serve, args=(int(p),), daemon=True).start()
    threading.Event().wait()
  '';
  listen = "${pkgs.python3}/bin/python3 ${listener} 443 8080 8081";
  baseline = ''
    [system]
    hostname = "fail-closed-fw"
    [services.ssh]
    enable = true
    [firewall]
    default_action = "drop"
    stateful = true
    [zone.firewall]
    local = true
    [zone.lan]
    default_action = "accept"
    [[interface]]
    name = "eth1"
    zone = "wan"
    address = "dhcp"
    [[interface]]
    name = "eth2"
    zone = "lan"
    address = "10.240.10.1/24"
    [[interface]]
    name = "eth3"
    zone = "dmz"
    address = "10.240.20.1/24"
    [[rule]]
    name = "wan-dhcp"
    from = "wan"
    proto = "udp"
    port = 68
    action = "accept"
  '';
  # As the previous release saved it — every rule passed its validation — on
  # the typical small-office shape: the LAN is NOT open by default, it reaches
  # the Internet through `to wan` rules toward a DHCP uplink. Each of these
  # rules is refused by 1.0.1's commit; at boot each must work exactly as in
  # 1.0.0, or the update cuts the office off.
  legacy = pkgs.writeText "legacy-appliance.toml" (
    builtins.replaceStrings [ "[zone.lan]\ndefault_action = \"accept\"\n" ] [ "" ] baseline + ''
    [[rule]]
    name = "lan-https"
    from = "lan"
    to = "wan"
    proto = "tcp"
    port = 443
    action = "accept"
    [[rule]]
    name = "dmz-out"
    from = "dmz"
    to = "wan"
    action = "accept"
    [[rule]]
    name = "office-ssh"
    from = "wan"
    to = "firewall"
    source = "10.81.0.10"
    proto = "tcp"
    port = 22
    action = "accept"
  '');
  host = { vlan, address, gateway ? null }: { lib, ... }: {
    virtualisation.vlans = [ vlan ];
    virtualisation.memorySize = 512;
    networking.firewall.enable = false;
    networking.useDHCP = false;
    networking.interfaces.eth1.ipv4.addresses = [ { inherit address; prefixLength = 24; } ];
    networking.defaultGateway = lib.mkIf (gateway != null) { address = gateway; interface = "eth1"; };
    environment.systemPackages = [ pkgs.netcat-openbsd ];
    systemd.services.qa-listen = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig.ExecStart = listen;
    };
  };
in
pkgs.testers.runNixOSTest {
  name = "sentinel-fail-closed-zone";
  globalTimeout = 1500;
  nodes = {
    fw = { lib, ... }: {
      imports = [ self.nixosModules.sentinel ];
      virtualisation.vlans = [ 1 2 3 ];
      virtualisation.memorySize = 2048;
      networking.firewall.enable = lib.mkForce false;
      networking.useDHCP = false;
      services.velstra.interface = lib.mkForce "eth1";
      services.velstra.appliance = lib.mkForce (pkgs.writeText "fail-closed.toml" baseline);
      environment.systemPackages = [ pkgs.netcat-openbsd ];
    };
    # The "Internet": serves the WAN its DHCP lease and listens like a server.
    wan = { lib, ... }: {
      imports = [ (host { vlan = 1; address = "10.81.0.10"; }) ];
      systemd.services.qa-dhcp = {
        wantedBy = [ "multi-user.target" ];
        after = [ "network-online.target" ];
        serviceConfig.ExecStart = "${pkgs.dnsmasq}/bin/dnsmasq --no-daemon --user=root --port=0 --interface=eth1 --bind-dynamic --dhcp-range=10.81.0.100,10.81.0.100,255.255.255.0,3600s --dhcp-authoritative --dhcp-leasefile=/run/qa-dhcp.leases --log-dhcp --log-facility=-";
      };
    };
    lan = host { vlan = 2; address = "10.240.10.100"; gateway = "10.240.10.1"; };
    dmz = host { vlan = 3; address = "10.240.20.100"; gateway = "10.240.20.1"; };
  };
  testScript = ''
    import shlex
    LEASE, WAN, LAN = "10.81.0.100", "10.81.0.10", "10.240.10.100"
    SAVED, RUNNING = "/var/lib/sentinel/appliance.toml", "/run/sentinel/running.toml"
    problems = []

    def boot():
        fw.wait_for_unit("multi-user.target")
        fw.wait_for_unit("velstra.service")
        for link in ("eth1", "eth2", "eth3"):
            fw.wait_until_succeeds(f"ip -details link show {link} | grep -q xdp", timeout=90)
        fw.wait_until_succeeds(f"ip -o -4 address show dev eth1 | grep -q '{LEASE}/'", timeout=120)

    def configure(lines):
        payload = "\n".join(lines + ["exit"]) + "\n"
        return fw.execute("printf %s " + shlex.quote(payload) + " | sentinel configure 2>&1")

    def reaches(node, ip, port):
        return node.execute(f"nc -z -w 3 {ip} {port}")[0] == 0

    def why():
        return ("\ncompiled:\n" + fw.execute("cat /run/sentinel/velstra.toml")[1]
                + "\nagent:\n" + fw.execute("journalctl -u velstra --no-pager -n 30")[1])

    def commit_refused(name, lines, intended, leak, says):
        """Commit `lines`; it must be refused, saying `says`. On a tree that
        accepts it, wait until the rule's intended opening is live, then probe
        the leak."""
        status, out = configure(lines + ["commit"])
        refused = status != 0 and "commit ok" not in out
        if refused and says not in out:
            problems.append(f"{name}: refused without saying {says!r}: {out.strip()[-400:]}")
        print(f"[{name}] commit status={status} refused={refused}\n{out}", flush=True)
        if not refused:
            problems.append(f"{name}: commit ACCEPTED (status {status}): {out.strip()[-400:]}")
            node, ip, port = intended
            fw.sleep(1)
            node.wait_until_succeeds(f"nc -z -w 2 {ip} {port}", timeout=60)
        elif name in fw.succeed(f"cat {RUNNING} {SAVED} 2>/dev/null || true"):
            problems.append(f"{name}: refused, yet it reached the running/saved config")
        node, ip, port = leak
        if reaches(node, ip, port):
            problems.append(f"{name}: FAIL-OPEN — {node.name} reached {ip}:{port}" + why())
        if not refused:
            configure([f"delete firewall rule {name}", "commit"])

    start_all()
    for node in (wan, lan, dmz):
        node.wait_for_unit("qa-listen.service")
    boot()
    wan.succeed(f"ip route replace 10.240.0.0/16 via {LEASE}")

    with subtest("baseline: the datapath enforces the zone defaults"):
        lan.wait_until_succeeds(f"nc -z -w 2 {WAN} 8080", timeout=60)
        lan.succeed("ping -c 1 -W 2 10.240.20.100")
        assert not reaches(dmz, LAN, 8080), "DMZ reached the LAN with no rule" + why()
        assert not reaches(dmz, WAN, 8080), "DMZ reached WAN with no rule" + why()

    with subtest("P0-2 (a): an accept toward the DHCP WAN is refused"):
        commit_refused("dmz-web-out", [
            "set firewall rule dmz-web-out from dmz", "set firewall rule dmz-web-out to wan",
            "set firewall rule dmz-web-out proto tcp", "set firewall rule dmz-web-out port 8080",
            "set firewall rule dmz-web-out action accept",
        ], intended=(dmz, WAN, 8080), leak=(dmz, LAN, 8080), says="cannot be enforced")

    with subtest("P0-2 (b): source beside to is refused"):
        commit_refused("dmz-to-lan", [
            "set firewall rule dmz-to-lan from dmz", "set firewall rule dmz-to-lan to lan",
            "set firewall rule dmz-to-lan source 10.240.20.0/24",
            "set firewall rule dmz-to-lan proto tcp", "set firewall rule dmz-to-lan port 8081",
            "set firewall rule dmz-to-lan action accept",
        ], intended=(dmz, LAN, 8081), leak=(dmz, WAN, 8081), says="cannot be enforced together with `source`")

    with subtest("a broad accept naming a zone is refused"):
        commit_refused("dmz-out", [
            "set firewall rule dmz-out from dmz", "set firewall rule dmz-out to wan",
            "set firewall rule dmz-out action accept",
        ], intended=(dmz, WAN, 8081), leak=(dmz, LAN, 8081), says="cannot honour to")

    with subtest("the construct the refusal recommends is enforced"):
        status, out = configure([
            "set firewall rule dmz-web from dmz", "set firewall rule dmz-web proto tcp",
            "set firewall rule dmz-web port 8080", "set firewall rule dmz-web action accept",
            "set firewall rule dmz-not-lan from dmz",
            "set firewall rule dmz-not-lan destination 10.240.10.0/24",
            "set firewall rule dmz-not-lan proto tcp", "set firewall rule dmz-not-lan port 8080",
            "set firewall rule dmz-not-lan action drop",
            "commit",
        ])
        assert status == 0, out
        dmz.wait_until_succeeds(f"nc -z -w 2 {WAN} 8080", timeout=60)
        if reaches(dmz, LAN, 8080):
            problems.append("the recommended drop-by-destination did not keep the DMZ out" + why())
        status, out = configure(["delete firewall rule dmz-web", "delete firewall rule dmz-not-lan", "commit", "save"])
        assert status == 0, out

    with subtest("a saved config the previous release accepted boots as it did, and says so"):
        fw.succeed(f"cp ${legacy} {SAVED}")
        assert "[zone.lan]" not in fw.succeed(f"cat {SAVED}"), "the LAN must not be open by default here"
        status, out = fw.execute(f"sentinel config check {SAVED} 2>&1")
        print(f"config check: status={status}\n{out}", flush=True)
        if status == 0:
            problems.append("config check accepted the legacy rules: " + out.strip()[-300:])
        fw.shutdown()
        fw.start()
        boot()
        wan.succeed(f"ip route replace 10.240.0.0/16 via {LEASE}")
        journal = fw.succeed("journalctl -b -u sentinel-boot --no-pager")
        print(journal[-3000:], flush=True)
        # Nothing the box had is cut by the update: management from the office,
        # the LAN's HTTPS to the Internet through a DHCP uplink, and the DMZ's
        # zone default — each exactly as the previous release enforced it (the
        # compiled policy is byte-identical; see upgrade_identity_tests), the
        # openings included, until the operator fixes the rules.
        wan.wait_until_succeeds(
            f"timeout 5 bash -c 'exec 3<>/dev/tcp/{LEASE}/22; head -c 7 <&3' | grep -q SSH-2.0",
            timeout=60)
        lan.wait_until_succeeds(f"nc -z -w 2 {WAN} 443", timeout=60)
        dmz.wait_until_succeeds(f"nc -z -w 2 {WAN} 8080", timeout=60)
        if reaches(lan, WAN, 8080):
            problems.append("the boot admitted more than the previous release (LAN to WAN:8080)" + why())
        for rule in ("lan-https", "dmz-out", "office-ssh"):
            if rule not in journal:
                problems.append(f"the boot journal does not name {rule}")
        if "Booted as the previous version enforced it" not in journal:
            problems.append("the boot journal does not say the port rules booted as before")
        shown = fw.succeed("sentinel show system 2>&1")
        if "SAVED RULES THIS VERSION REFUSES" not in shown or "lan-https" not in shown:
            problems.append("`show system` does not say rules booted as before: " + shown[-400:])
        # The next commit forces the fix: the session shows each rule as written,
        # so a commit of the unchanged rules — with an unrelated edit — is refused.
        status, out = configure(["show firewall rule lan-https", "set system hostname still-legacy", "commit"])
        print(f"unrelated commit: status={status}\n{out}", flush=True)
        if "to wan" not in out:
            problems.append("the session does not show lan-https as written: " + out[-400:])
        if status == 0 and "commit ok" in out:
            problems.append("a commit passed with the refused rules unchanged")
        if "SAVED RULES THIS VERSION REFUSES" not in out:
            problems.append("the configure banner does not say rules booted as before")
        status, out = configure(["save"])
        if status == 0:
            problems.append("`save` kept the rules in their booted form: " + out[-300:])
        # Fixed as the refusals advise — here by dropping `to` on purpose, which
        # keeps what the box enforced — both commit and save, and the notice clears.
        status, out = configure([
            "delete firewall rule lan-https to",
            "delete firewall rule dmz-out to",
            "delete firewall rule office-ssh to",
            "commit", "save",
        ])
        print(f"fix: status={status}\n{out}", flush=True)
        if status != 0:
            problems.append("the advised fix did not commit and save: " + out[-500:])
        else:
            if "SAVED RULES THIS VERSION REFUSES" in fw.succeed("sentinel show system 2>&1"):
                problems.append("the notice outlived the fix")
            lan.wait_until_succeeds(f"nc -z -w 2 {WAN} 443", timeout=60)
            fw.succeed(f"sentinel config check {SAVED}")
        fw.succeed("systemctl is-active velstra.service")

    if problems:
        raise Exception("fail-open:\n- " + "\n- ".join(problems))
    print("FAIL_CLOSED_ZONE_PASS", flush=True)
  '';
}
