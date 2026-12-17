# `services web listen-address` naming a static address on a zoned link
# (issue #160). Committed at runtime the address is already there; at boot it
# is not: networkd holds a zoned link down (`ActivationPolicy=manual`) until the
# data plane has hooked it, and only then configures its addresses, while
# sentinel-boot has already started the API. The API used to fail that first
# start ("serving the management API over HTTPS") and come up on systemd's
# restart five seconds later, logging a failure on every boot.
#
# A commit has the same ordering inside it: the first-boot console setup zones
# a NIC and moves the console onto its address in one commit, and that address
# appears only once the data plane has raised the link, later in the apply.
#
# The product's own CLI writes the saved config, the shipped unit is the one
# that boots, and the address is never assigned by hand. A probe on the unit
# records, at every start, whether the address was there yet, so the test
# proves its own premise.
{ pkgs, self }:
let
  lib = pkgs.lib;
  address = "10.84.0.1";
  absent = "10.84.0.99";
  second = "10.85.0.1";
  checker = "${pkgs.python3}/bin/python3 -I ${./boot-health.py}";
  startProbe = pkgs.writeShellScript "qa-api-start-probe" ''
    {
      printf 'start %s\n' "$(${pkgs.coreutils}/bin/cut -d' ' -f1 /proc/uptime)"
      ${pkgs.iproute2}/bin/ip -o -4 address show dev eth1 || true
    } >> /run/qa-api-starts.log 2>&1
  '';
in
pkgs.testers.runNixOSTest {
  name = "sentinel-api-static-listen-address-at-boot";
  globalTimeout = 900;
  nodes = {
    fw = {
      imports = [ self.nixosModules.sentinel ];
      # eth2 starts unconfigured: one commit zones it and moves the console there.
      virtualisation = { vlans = [ 1 2 ]; memorySize = 1536; };
      networking.firewall.enable = lib.mkForce false;
      networking.useDHCP = false;
      services.velstra.interface = lib.mkForce "eth1";
      # No listen-address yet: the CLI sets and saves it below, as an operator would.
      services.velstra.appliance = lib.mkForce ((pkgs.formats.toml { }).generate "api-listen-boot.toml" {
        system.hostname = "api-listen-boot";
        interface = [ { name = "eth1"; address = "${address}/24"; zone = "lan"; } ];
        firewall.default_action = "accept";
      });
      # Observation only: `-` so a probe failure can never fail a start.
      systemd.services.sentinel-api.serviceConfig.ExecStartPre = "-${startProbe}";
    };
    client = {
      virtualisation = { vlans = [ 1 2 ]; memorySize = 512; };
      networking = {
        useDHCP = false;
        firewall.enable = false;
        interfaces.eth1.ipv4.addresses = [ { address = "10.84.0.2"; prefixLength = 24; } ];
        interfaces.eth2.ipv4.addresses = [ { address = "10.85.0.2"; prefixLength = 24; } ];
      };
      environment.systemPackages = [ pkgs.curl ];
    };
  };
  testScript = ''
    import json, os, shlex, time
    from pathlib import Path

    ADDRESS = "${address}"
    ABSENT = "${absent}"
    SECOND = "${second}"
    SETTLE = 30
    VERIFY = "${checker} verify --sentinel ${self.packages.x86_64-linux.sentinel}/bin/sentinel --systemctl ${pkgs.systemd}/bin/systemctl --ip ${pkgs.iproute2}/bin/ip --timeout 1"
    # What a start that could not bind leaves in this boot's journal.
    FAILURE = "serving the management API|Cannot assign requested address|Failed with result|Scheduled restart"

    def configure_script(lines):
        commands = lines + ["commit", "save", "exit"]
        return "printf '%s\\n' " + " ".join(shlex.quote(line) for line in commands) + " | sentinel configure 2>&1"

    def configure(lines):
        output = fw.succeed(configure_script(lines))
        assert "error:" not in output.lower(), output
        return output

    def show(*properties):
        text = fw.succeed("systemctl show sentinel-api.service -p " + ",".join(properties))
        return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)

    def listeners():
        return sorted(line.split()[3] for line in
                      fw.succeed("ss -H -ltn 'sport = :8080'").splitlines() if line.strip())

    def health(node, target):
        status, code = node.execute("curl --noproxy '*' -sSk --connect-timeout 2 --max-time 5 "
            "-o /dev/null -w '%{http_code}' https://" + target + ":8080/api/v1/health")
        return int(code) if status == 0 and code.strip().isdigit() else None

    def starts():
        # One record per start of the unit this boot: when, and whether eth1
        # held the listen address by then.
        records = []
        for line in fw.succeed("cat /run/qa-api-starts.log 2>/dev/null || true").splitlines():
            if line.startswith("start "):
                records.append({"uptime_s": float(line.split()[1]), "address_present": False})
            elif records and (" " + ADDRESS + "/") in line:
                records[-1]["address_present"] = True
        return records

    def failures():
        status, text = fw.execute("journalctl -b -o short-monotonic --no-pager -u sentinel-api.service "
            "| grep -E " + shlex.quote(FAILURE))
        return text.splitlines() if status == 0 else []

    def diagnostics():
        print(fw.execute("systemctl status sentinel-api.service velstra.service --no-pager -l; "
            "ip -br address; ss -H -ltn; cat /run/sentinel/api.env; cat /run/qa-api-starts.log; "
            "journalctl -b -o short-monotonic --no-pager -u sentinel-api.service -u sentinel-boot.service "
            "-u velstra.service | tail -n 80")[1])

    start_all()
    for node in (fw, client):
        node.wait_for_unit("multi-user.target")
    fw.wait_for_unit("sentinel-boot.service")
    fw.wait_for_unit("velstra.service")
    client.wait_until_succeeds("ping -c1 -W1 " + ADDRESS, timeout=60)
    observed: dict = {}
    try:
        with subtest("control: set at runtime, with the address present, the API binds exactly it"):
            configure(["set services web enable true", "set services web listen-address " + ADDRESS])
            fw.wait_until_succeeds("systemctl is-active --quiet sentinel-api.service", timeout=SETTLE)
            fw.wait_until_succeeds("ss -H -ltn 'sport = :8080' | grep -q " + shlex.quote(ADDRESS + ":8080"), timeout=SETTLE)
            assert listeners() == [ADDRESS + ":8080"], listeners()
            assert health(client, ADDRESS) == 200

        with subtest("cold boot: the first start of the API serves the saved static address"):
            fw.shutdown()
            fw.start()
            fw.wait_for_unit("multi-user.target")
            fw.wait_until_succeeds("ip -o -4 address show dev eth1 | grep -q '" + ADDRESS + "/'", timeout=120)
            # Poll rather than wait_for_unit: collect every fact before judging any.
            fw.execute("for i in $(seq " + str(SETTLE) + "); do systemctl is-active --quiet sentinel-api.service && break; sleep 1; done")
            observed["cold_boot"] = {
                "starts": starts(),
                "api": show("ActiveState", "SubState", "Result", "NRestarts"),
                "failure_lines": failures(),
                "listeners": listeners(),
                "client_health": health(client, ADDRESS),
            }
            print("cold boot observation: " + json.dumps(observed["cold_boot"], indent=2))
            boot = observed["cold_boot"]
            # The fixture has to have produced the situation, or a pass proves nothing.
            assert boot["starts"] and not boot["starts"][0]["address_present"], boot
            assert boot["api"]["ActiveState"] == "active", boot
            assert boot["api"]["NRestarts"] == "0" and len(boot["starts"]) == 1, boot
            assert boot["failure_lines"] == [], boot
            assert boot["listeners"] == [ADDRESS + ":8080"], boot
            assert boot["client_health"] == 200, boot
            fw.succeed(VERIFY)

        with subtest("an address the box never holds: not served, not reported active, and the commit says so"):
            status, output = fw.execute(configure_script(["set services web listen-address " + ABSENT]))
            first = show("ActiveState", "SubState", "NRestarts")
            fw.sleep(6)
            second = show("ActiveState", "SubState", "NRestarts")
            observed["absent_address"] = {
                "commit_exit": status, "commit_output": output.splitlines(),
                "first": first, "second": second, "listeners": listeners(),
            }
            print("absent address observation: " + json.dumps(observed["absent_address"], indent=2))
            assert any(line.startswith("warning:") and "sentinel-api.service" in line
                       for line in output.splitlines()), output
            assert first["ActiveState"] != "active" and second["ActiveState"] != "active", observed
            assert listeners() == [], listeners()
            # Never widened to another address the box does hold.
            assert health(client, ADDRESS) is None
            # Boot health must not take a waiting API for a serving one.
            failure = fw.fail(VERIFY + " 2>&1")
            assert "sentinel-api.service: not active" in failure, failure
            configure(["set services web listen-address " + ADDRESS])
            fw.wait_until_succeeds("systemctl is-active --quiet sentinel-api.service", timeout=SETTLE)
            assert listeners() == [ADDRESS + ":8080"], listeners()
            assert health(client, ADDRESS) == 200

        with subtest("one commit zones a new link and moves the console onto it: served when it returns"):
            started = time.monotonic()
            output = configure(["set interface eth2 zone lan", "set interface eth2 address " + SECOND + "/24",
                                "set services web listen-address " + SECOND])
            took = round(time.monotonic() - started, 2)
            # Read at once, not waited for: the commit returns with the API serving.
            served = listeners()
            api = show("ActiveState", "NRestarts")
            code = health(client, SECOND)
            observed["new_zoned_link"] = {"commit_seconds": took, "commit_output": output.splitlines(),
                                          "listeners": served, "api": api, "client_health": code}
            print("new zoned link observation: " + json.dumps(observed["new_zoned_link"], indent=2))
            link = observed["new_zoned_link"]
            assert "sentinel-api" not in output, link
            assert served == [SECOND + ":8080"], link
            # The commit's restart resets the counter: anything above 0 is a failed start since.
            assert api == {"ActiveState": "active", "NRestarts": "0"}, link
            assert code == 200, link
            # Well inside the API's own wait for its address: nothing waited it out.
            assert took < 45, link
    finally:
        Path(os.environ["out"], "api-listen-boot.json").write_text(json.dumps(observed, indent=2))
        diagnostics()
  '';
}
