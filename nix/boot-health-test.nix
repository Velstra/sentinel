# Product gate and real kernel hooks. This is not the separate immutable-image
# EFI boot-counter/fallback proof: no fake successful bless marker is used here.
{ pkgs, self }:
let
  checker = "${pkgs.python3}/bin/python3 -I ${./boot-health.py}";
  sentinel = self.packages.x86_64-linux.sentinel;
  # A saved file from a version that took it: a BFD key this one cannot use and
  # an accept without a protocol that has a source and a destination zone.
  refused = pkgs.writeText "qa-refused.toml" ''

    [[rule]]
    name = "old-wide"
    from = "lan"
    to = "lan"
    source = "192.0.2.0/24"
    action = "accept"
    [protocols.bfd]
    auth-type = "simple"
    auth-key = "far-too-long-for-simple"
  '';
  receiver = pkgs.writeText "qa-receiver.py" ''
    from http.server import BaseHTTPRequestHandler, HTTPServer
    class Hook(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            with open("/tmp/alerts", "ab") as alerts:
                alerts.write(body + b"\n")
            self.send_response(200)
            self.end_headers()
    HTTPServer(("127.0.0.1", 9099), Hook).serve_forever()
  '';
in pkgs.testers.runNixOSTest {
  name = "sentinel-boot-health";
  nodes.factory = { lib, ... }: {
    imports = [ self.nixosModules.sentinel ./boot-health.nix ];
    system.name = "factory";
    virtualisation.memorySize = 1024;
    services.velstra.appliance = lib.mkForce (pkgs.writeText "boot-health-factory.toml" ''
      [system]
      hostname = "unprovisioned-fw"
      [[system.group]]
      name = "viewers"
      permission = "read-only"
      [[system.group]]
      name = "operators"
      permission = "read-write"
      [[system.login]]
      username = "viewer"
      group = "viewers"
      [[system.login]]
      username = "operator"
      group = "operators"
      [[system.login]]
      username = "shellonly"
    '');
  };
  nodes.machine = { lib, ... }: {
    imports = [ self.nixosModules.sentinel ./boot-health.nix ];
    system.name = "machine";
    virtualisation.memorySize = 1536;
    virtualisation.vlans = [ 1 ];
    environment.systemPackages = [ pkgs.bpftools ];
    services.velstra.appliance = lib.mkForce (pkgs.writeText "boot-health-appliance.toml" ''
      [system]
      hostname = "boot-health-fw"
      [[interface]]
      name = "eth1"
      address = "192.0.2.1/24"
      zone = "lan"
    '');
    services.velstra.interface = lib.mkForce "eth1";
    networking.hosts."198.51.100.7" = [ "tracker.example.com" ];
    # Bound negative unit-graph tests without replacing the product checker.
    systemd.services.velstra-boot-verify.serviceConfig.TimeoutStartSec = lib.mkForce "5s";
  };
  testScript = ''
    import json
    factory.wait_for_unit("multi-user.target")
    with subtest("unprovisioned factory does not start an invented dataplane or reboot"):
        factory.succeed("systemctl start boot-complete.target")
        factory.succeed("systemctl is-active velstra-boot-verify.service boot-complete.target")
        factory.fail("systemctl is-active --quiet velstra.service")
        factory.fail("systemctl is-failed --quiet velstra.service")
        factory.fail("${checker} dataplane-enabled")
        factory.succeed("test $(systemctl --failed --plain --no-legend | wc -l) -eq 0")
    with subtest("unconfigured IKE and multicast name discovery expose no listeners"):
        factory.fail("systemctl is-active --quiet strongswan-swanctl.service")
        factory.fail("systemctl is-active --quiet sentinel-mdns.service")
        listeners = factory.succeed("ss -H -lunt")
        for line in listeners.splitlines():
            fields = line.split()
            assert len(fields) >= 6, line
            assert fields[4].rsplit(":", 1)[-1] not in {"500", "4500", "5353", "5355"}, listeners
        factory.succeed("systemctl start strongswan-swanctl.service")
        factory.fail("systemctl is-active --quiet strongswan-swanctl.service")
        factory.fail("systemctl is-failed --quiet strongswan-swanctl.service")
    with subtest("local login permissions do not turn viewers into root"):
        factory.succeed("su operator -c 'sudo -n true'")
        factory.fail("su viewer -c 'sudo -n true'")
        factory.fail("su shellonly -c 'sudo -n true'")
        factory.succeed("printf '%s\\n' 'set system login operator group viewers' commit save exit | sentinel configure")
        factory.fail("su operator -c 'sudo -n true'")
        factory.fail("systemctl is-active --quiet velstra.service")
    with subtest("first and last interface bindings start and stop the real dataplane"):
        factory.succeed("printf '%s\\n' 'set interface eth0 zone lan' commit save exit | sentinel configure")
        factory.wait_for_unit("velstra.service")
        factory.succeed("ip -details link show eth0 | grep -q prog/xdp")
        factory.succeed("printf '%s\\n' 'delete interface eth0 zone' commit save exit | sentinel configure")
        factory.fail("systemctl is-active --quiet velstra.service")
        factory.fail("systemctl is-failed --quiet velstra.service")
        factory.fail("ip -details link show eth0 | grep -q prog/xdp")
    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("velstra.service")
    machine.wait_for_unit("wren.service")
    verify = "${checker} verify --sentinel ${sentinel}/bin/sentinel --systemctl ${pkgs.systemd}/bin/systemctl --ip ${pkgs.iproute2}/bin/ip --timeout 1"

    with subtest("real configured services, reconciled addresses and XDP allow assessment"):
        machine.wait_until_succeeds(verify, timeout=30)
        machine.succeed("systemctl start boot-complete.target")
        machine.succeed("systemctl is-active velstra-boot-verify.service boot-complete.target")
        required = machine.succeed("systemctl show boot-complete.target -p Requires --value").split()
        assert "velstra-boot-verify.service" in required, required
        assert "systemd-boot-check-no-failures.service" in required, required
        links = json.loads(machine.succeed("ip -j -d address show eth1"))
        assert links[0]["xdp"]["prog"]["id"] > 0, links

    with subtest("active agent without its real XDP hook cannot pass"):
        # Aya owns an XDP BPF_LINK; netlink's `ip ... xdp off` correctly refuses
        # to replace it. Detach the exact link as a real, disposable-VM fault.
        attachments = json.loads(machine.succeed("bpftool -j link show"))
        selected = [link for link in attachments if link.get("type") == "xdp"
                    and link.get("prog_id") == links[0]["xdp"]["prog"]["id"]]
        assert len(selected) == 1, attachments
        # Held still meanwhile: an agent may put a lost hook back within a second.
        machine.succeed("systemctl kill -s STOP velstra.service")
        machine.succeed(f"bpftool link detach id {selected[0]['id']}")
        machine.succeed("systemctl is-active velstra.service")
        said = machine.fail(verify + " 2>&1")
        assert "XDP" in said, said
        machine.succeed("systemctl kill -s CONT velstra.service")
        machine.succeed("systemctl restart velstra.service")
        machine.wait_until_succeeds(verify, timeout=30)

    with subtest("malformed saved candidate and compiled-runtime drift are refused read-only"):
        machine.succeed("printf '[system\\n' > /tmp/invalid-boot.toml")
        machine.fail(verify + " --config /tmp/invalid-boot.toml")
        machine.succeed("printf 'different=true\\n' > /tmp/drifted-runtime.toml")
        machine.fail(verify + " --runtime /tmp/drifted-runtime.toml")
    with subtest("portable schema validation is distinct from live missing-NIC validation"):
        machine.succeed("printf '%s\\n' '[system]' 'hostname=\"missing-nic\"' '[[interface]]' 'name=\"missing0\"' 'zone=\"wan\"' 'address=\"dhcp\"' > /tmp/missing-nic.toml")
        machine.succeed("sentinel config check /tmp/missing-nic.toml")
        error = machine.fail("sentinel config check --live /tmp/missing-nic.toml 2>&1")
        assert "missing0" in error, error
        machine.fail(verify + " --config /tmp/missing-nic.toml")

    runtime = "/run/sentinel/velstra.toml"

    def judged():
        """The verdict, given time for what the box still does on its own."""
        for _ in range(8):
            status, said = machine.execute(verify + " 2>&1")
            if status == 0:
                return ""
        return said.strip()

    def commit(*lines):
        script = " ".join(f"'{line}'" for line in (*lines, "commit", "save", "exit"))
        machine.succeed(f"printf '%s\\n' {script} | sentinel configure")

    def rule(name, group, end):
        return [f"set firewall rule {name} {rest}" for rest in
                ("from lan", "action drop", "proto tcp", "port 443", f"{end}-group {group}")]

    with subtest("groups filled at run time do not make a healthy box fail"):
        problems = {}
        commit("set firewall group domain-group trackers domain tracker.example.com",
               *rule("no-trackers", "trackers", "destination"))
        machine.succeed(f"grep -F 198.51.100.7/32 {runtime}")
        problems["DNS group"] = judged()
        commit("delete firewall rule no-trackers", "delete firewall group domain-group trackers",
               "set firewall group domain-group gone domain no-such-name.example.com",
               *rule("no-gone", "gone", "destination"))
        problems["name that does not resolve"] = judged()
        # A copy that is fresh, so nothing is downloaded.
        feed = "https://feeds.example.com/bad.txt"
        machine.succeed(f"printf '[\"{feed}\"]\\nfetched = %s\\naddresses = [\"203.0.113.0/24\"]\\n' "
                        "$(date +%s) > /var/lib/sentinel/feed-groups.toml")
        commit("delete firewall rule no-gone", "delete firewall group domain-group gone",
               f"set firewall group feed-group bad url {feed}", *rule("no-bad", "bad", "source"))
        machine.succeed(f"grep -F 203.0.113.0/24 {runtime}")
        problems["feed group"] = judged()
        commit("delete firewall rule no-bad", "delete firewall group feed-group bad",
               "set firewall group user-group staff user alice", *rule("no-staff", "staff", "source"))
        # What ocserv runs when a client has connected.
        machine.succeed("env REASON=connect USERNAME=alice IP_REMOTE=10.99.0.2 sentinel identity-event")
        machine.succeed(f"grep -F 10.99.0.2/32 {runtime}")
        problems["VPN user group"] = judged()
        assert not any(problems.values()), problems

    with subtest("the verdict after a boot, and when an answer changed since"):
        commit("set firewall group domain-group trackers domain tracker.example.com",
               "set firewall group domain-group gone domain no-such-name.example.com",
               *rule("no-trackers", "trackers", "destination"), *rule("no-gone", "gone", "source"))
        machine.shutdown()
        machine.start()
        machine.wait_for_unit("velstra.service")
        machine.succeed(f"grep -F 198.51.100.7/32 {runtime}")
        machine.wait_until_succeeds(verify, timeout=60)
        machine.succeed("sed -i s/198.51.100.7/198.51.100.9/ /var/lib/sentinel/domain-groups.toml")
        assert not judged(), judged()

    with subtest("rules that differ still fail"):
        machine.succeed("sed s/443/8443/ /var/lib/sentinel/appliance.toml > /tmp/other-port.toml")
        said = machine.fail(verify + " --config /tmp/other-port.toml 2>&1")
        assert "compiled runtime differs" in said, said
        machine.succeed(f"sed '/^#/!s/198.51.100.7/198.51.100.8/' {runtime} > /tmp/other-address.toml")
        machine.fail(f"cmp {runtime} /tmp/other-address.toml")
        said = machine.fail(verify + " --runtime /tmp/other-address.toml 2>&1")
        assert "compiled runtime differs" in said, said

    with subtest("a file with values this version refuses is healthy, and all of it is said"):
        saved = "/var/lib/sentinel/appliance.toml"
        commit("delete firewall rule no-trackers", "delete firewall rule no-gone",
               "set services alerts webhook http://127.0.0.1:9099/hook")
        machine.succeed(f"cat ${refused} >> {saved}")
        machine.fail(f"sentinel config check {saved}")
        machine.shutdown()
        machine.start()
        machine.wait_for_unit("velstra.service")
        machine.wait_until_succeeds(verify, timeout=60)
        machine.succeed("systemctl start boot-complete.target")
        machine.succeed("systemctl is-active velstra-boot-verify.service")
        shown = machine.succeed("sentinel show system 2>&1")
        for part in ("SAVED BFD KEYS THIS VERSION REFUSES", "SAVED RULES THIS VERSION REFUSES"):
            assert part in shown, shown
            assert part in machine.succeed("journalctl -b -u sentinel-boot --no-pager"), part
        # No commit since the boot: what reads the saved file on its own.
        machine.succeed("sentinel refresh-firewall", "sentinel show configuration commands >&2")
        machine.succeed("systemctl start sentinel-alert@qa.service")
        said = machine.succeed("journalctl -b -u sentinel-alert@qa.service --no-pager")
        assert "could not read" not in said, said
        # The receiver comes up after the first attempt, as a network may.
        machine.succeed("systemd-run --unit=qa-hook ${pkgs.python3}/bin/python3 ${receiver}")
        machine.wait_until_succeeds("grep -F 'not applied as written' /tmp/alerts", timeout=90)
        alerts = machine.succeed("cat /tmp/alerts")
        assert "protocols bfd" in alerts and "old-wide" in alerts, alerts
        for text in (alerts, shown, machine.succeed("cat /run/sentinel/boot-legacy.json")):
            assert "far-too-long-for-simple" not in text, "the key was printed"
        # Repaired from the console's side of the box, after which it is quiet.
        commit("delete firewall rule old-wide", "delete protocols bfd auth-key",
               "delete protocols bfd auth-type")
        machine.succeed(f"sentinel config check {saved}")
        assert "THIS VERSION REFUSES" not in machine.succeed("sentinel show system 2>&1")

    with subtest("a setting this image does not know is named, until it is gone"):
        machine.succeed(f"sed '/^hostname/a later-setting = 1' {saved} > /tmp/newer.toml")
        said = machine.fail(verify + " --config /tmp/newer.toml 2>&1")
        assert "unknown field `system.later-setting`" in said and "update again" in said, said
        machine.succeed("sed -i '/^later-setting/d' /tmp/newer.toml")
        machine.succeed(verify + " --config /tmp/newer.toml")

    with subtest("a stopped selected dataplane blocks boot-complete instead of blessing"):
        machine.succeed("systemctl stop boot-complete.target velstra-boot-verify.service systemd-boot-check-no-failures.service")
        machine.succeed("systemctl stop velstra.service")
        machine.fail(verify)
        machine.fail("systemctl start boot-complete.target")
        machine.fail("systemctl is-active --quiet boot-complete.target")
        # A normal test VM has no counted EFI UKI: never reboot it in a loop.
        machine.fail("${checker} trial")
        assert machine.succeed("systemctl show systemd-bless-boot.service -p ExecMainStartTimestampMonotonic --value").strip() in ("", "0")
        machine.succeed("systemctl start velstra.service")
        machine.wait_until_succeeds(verify, timeout=30)
  '';
}
