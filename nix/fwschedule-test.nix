# Time-based firewall rules (roadmap C15): a port rule may carry a weekly
# local-time schedule and is compiled into the data plane ONLY while its window is
# open. The datapath has no wall clock (bpf_ktime_get_real_ns is unavailable), so
# the schedule is evaluated at COMPILE time in Sentinel, and a dynamically rendered
# `sentinel-fwsched.timer` re-runs the compile at each window boundary. Nobody
# commits anything after the boots here: the timer alone has to do it.
#
# The hardware clock starts every boot at the same moment, Monday 16:56 in the
# configured time zone, which is 14:56 UTC. /etc/localtime does not outlive a
# boot, as on the image. A host on the LAN asks for four ports:
#
#   8443  open 00:00-17:00: open after the boot, closed when the window ends
#   8444  open 14:30-15:30: closed, only a clock read as UTC would open it
#   8445  open 16:30-17:00: open after the boot, a clock read as UTC would not
#   8446  open 18:00-20:00: opens when the clock is set to a time in its window
{ pkgs, self }:
let
  lib = pkgs.lib;
  python = "${pkgs.python3}/bin/python3";
  ports = [ 8443 8444 8445 8446 ];
  listener = pkgs.writeText "listener.py" ''
    import select, socket

    servers = [socket.create_server(("0.0.0.0", port)) for port in (${lib.concatMapStringsSep ", " toString ports})]
    while True:
        for server in select.select(servers, [], [])[0]:
            connection, _ = server.accept()
            with connection:
                connection.sendall(b"hello")
  '';
  asker = pkgs.writeText "asker.py" ''
    import socket

    open_ports = []
    for port in (${lib.concatMapStringsSep ", " toString ports}):
        try:
            with socket.create_connection(("10.0.0.1", port), timeout=1) as connection:
                connection.settimeout(1)
                if connection.recv(10):
                    open_ports.append(port)
        except OSError:
            pass
    print(*open_ports)
  '';
in
pkgs.testers.runNixOSTest {
  name = "sentinel-fwschedule";
  globalTimeout = 1200;
  nodes = {
    fw = {
      imports = [ self.nixosModules.sentinel ./test-network-seed.nix ];
      virtualisation.vlans = [ 1 ];
      virtualisation.memorySize = 2048;
      virtualisation.cores = 2;
      networking.firewall.enable = lib.mkForce false;
      networking.interfaces.eth1.ipv4.addresses = [ { address = "10.0.0.1"; prefixLength = 24; } ];
      services.velstra.interface = lib.mkForce "eth1";
      # The kernel would take the host's time from KVM instead.
      virtualisation.qemu.options = [ "-rtc base=2027-07-12T14:56:00" ];
      boot.kernelParams = [ "no-kvmclock" ];
      systemd.services.listener = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig.ExecStart = "${python} ${listener}";
      };
      # The time comes from the network after the rules were compiled and before
      # the late stage of the boot. Only when the check asks for it.
      systemd.services.late-time = {
        wantedBy = [ "multi-user.target" ];
        after = [ "sentinel-boot.service" "velstra.service" ];
        before = [ "sentinel-boot-late.service" ];
        unitConfig.ConditionPathExists = "/var/lib/late-time";
        serviceConfig.Type = "oneshot";
        script = "${pkgs.coreutils}/bin/date -s '2027-07-12 16:30:00 UTC'";
      };
    };
    lan = {
      virtualisation.vlans = [ 1 ];
      networking.useDHCP = false;
      networking.interfaces.eth1.ipv4.addresses = [ { address = "10.0.0.2"; prefixLength = 24; } ];
    };
  };
  testScript = ''
    TIMERS = ["sentinel-fwsched.timer", "sentinel-fwdomain.timer", "sentinel-identity.timer", "sentinel-metrics.timer"]
    problems = []

    def configure(*lines):
        words = " ".join(f"'{line}'" for line in (*lines, "commit", "save", "exit"))
        out = fw.succeed(f"su admin -c \"printf '%s\\n' {words} | sentinel configure\" 2>&1")
        assert "commit ok" in out, out

    def ports():
        return [int(port) for port in lan.succeed("${python} ${asker}").split()]

    def expect(what, wanted, seconds=0):
        """Which ports are open, at once or within so many seconds."""
        for _ in range(seconds + 1):
            found = ports()
            if found == wanted:
                break
            lan.sleep(1)
        print(f"RESULT {what}: open {found}, expected {wanted}, at", fw.succeed("date").strip())
        if found != wanted:
            problems.append(f"{what}: open {found}, expected {wanted}")

    def check_timers(what, wanted):
        active = [t for t in TIMERS if fw.execute(f"systemctl is-active --quiet {t}")[0] == 0]
        print(f"RESULT {what}: {active}")
        if active != wanted:
            problems.append(f"{what}: active {active}, expected {wanted}")

    def reboot():
        # The image starts every boot with an /etc of its own.
        fw.succeed("rm -f /etc/localtime")
        fw.shutdown()
        fw.start()
        fw.wait_for_unit("velstra.service")
        fw.wait_for_unit("sentinel-boot-late.service")
        fw.wait_for_unit("listener.service")

    def rule(name, port, start, end):
        return [f"set firewall rule {name} {rest}" for rest in (
            "from lan", "action accept", "proto tcp", f"port {port}",
            "schedule days mon,tue,wed,thu,fri", f"schedule start {start}", f"schedule end {end}")]

    start_all()
    fw.wait_for_unit("multi-user.target")
    fw.wait_for_unit("velstra.service")
    lan.wait_for_unit("multi-user.target")
    configure(
        "set system timezone Europe/Vienna", "set interface eth1 zone lan",
        "set firewall zone lan default-action drop",
        *rule("until-five", 8443, "00:00", "17:00"), *rule("utc", 8444, "14:30", "15:30"),
        *rule("last-half-hour", 8445, "16:30", "17:00"), *rule("evening", 8446, "18:00", "20:00"),
        "set system metrics enable true",
        "set firewall group user-group staff user alice",
        "set firewall group domain-group trackers domain tracker.example.com",
    )
    check_timers("timers after the commit", TIMERS)
    # One OnCalendar per window edge.
    for edge in ("00:00", "14:30", "15:30", "16:30", "17:00", "18:00", "20:00"):
        fw.succeed(f"grep -qx 'OnCalendar=Mon,Tue,Wed,Thu,Fri {edge}' /run/systemd/system/sentinel-fwsched.timer")

    with subtest("a schedule goes on after a boot"):
        reboot()
        assert fw.succeed("date -u +%F").strip() == "2027-07-12"
        expect("after the boot, before 17:00", [8443, 8445], 5)
        assert int(fw.succeed("date +%H")) == 16, "the boot took too long for this check"
        check_timers("timers after the boot", TIMERS)
        fw.wait_until_succeeds("test $(date +%H) = 17", timeout=300)
        expect("after 17:00", [], 20)

    with subtest("the time is set later"):
        fw.succeed("date -s '2027-07-12 16:30:00 UTC'")
        expect("the clock set to 18:30", [8446], 20)

    with subtest("the time is set between the two stages of the boot"):
        fw.succeed("touch /var/lib/late-time")
        reboot()
        expect("booted at 16:56, 18:30 before the late stage", [8446], 20)
        fw.succeed("rm /var/lib/late-time")

    with subtest("a timer nothing needs any more goes"):
        # Without its schedule a rule holds at any time.
        configure("delete firewall rule last-half-hour schedule")
        expect("a rule without its schedule any more, at 18:30", [8445, 8446], 5)
        configure(
            *[f"delete firewall rule {name}" for name in ("until-five", "utc", "last-half-hour", "evening")],
            "delete system metrics", "delete firewall group user-group staff",
            "delete firewall group domain-group trackers",
        )
        check_timers("timers without a schedule, group or history", [])
        reboot()
        check_timers("the same after a boot", [])

    print("\n".join(problems))
    assert not problems, problems
  '';
}
