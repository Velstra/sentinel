# The process that talks to a client of `vpn openconnect` (src/openconnect.rs):
# it runs as a user of its own with no capability and a system call filter, and
# logins work with that over TLS and DTLS, after a reload, a restart, a crash of
# the server and right after a boot. A request it cannot use ends in an answer,
# not in the end of the process.
#   nix build .#checks.x86_64-linux.vpn-worker -L
{ pkgs, self }:
let
  lib = pkgs.lib;
  tunnelScript = pkgs.writeShellScript "vpn-worker-tunnel" ''
    if [ "$reason" = connect ]; then
      ${pkgs.iproute2}/bin/ip addr add "$INTERNAL_IP4_ADDRESS/32" dev "$TUNDEV"
      ${pkgs.iproute2}/bin/ip link set dev "$TUNDEV" mtu "$INTERNAL_IP4_MTU" up
      ${pkgs.iproute2}/bin/ip route replace 10.99.0.1/32 dev "$TUNDEV"
    fi
  '';
  # More than one packet, and more than one system call of the worker.
  files = pkgs.runCommand "vpn-worker-files" { } ''
    mkdir $out
    head -c 20000000 /dev/zero | tr '\0' x > $out/large
  '';
in
pkgs.testers.runNixOSTest {
  name = "sentinel-vpn-worker";
  globalTimeout = 1200;
  nodes = {
    fw = {
      imports = [ self.nixosModules.sentinel ./test-network-seed.nix ];
      networking.hostName = lib.mkForce "fw";
      networking.firewall.enable = lib.mkForce false;
      virtualisation.vlans = [ 1 ];
      virtualisation.memorySize = 2048;
      networking.interfaces.eth1.ipv4.addresses = [{ address = "10.0.0.1"; prefixLength = 24; }];
      boot.kernelModules = [ "tun" ];
      environment.systemPackages = [ pkgs.openssl ];
      systemd.services.files = {
        wantedBy = [ "multi-user.target" ];
        after = [ "network.target" ];
        serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 -m http.server 9090 --directory ${files}";
      };
    };
    client = {
      networking.firewall.enable = false;
      virtualisation.vlans = [ 1 ];
      virtualisation.memorySize = 1024;
      networking.interfaces.eth1.ipv4.addresses = [{ address = "10.0.0.2"; prefixLength = 24; }];
      boot.kernelModules = [ "tun" ];
      environment.systemPackages = [ pkgs.openconnect pkgs.curl pkgs.procps ];
    };
  };
  testScript = ''
    import shlex

    USER = "sentinel-ocserv"

    start_all()
    for unit in ("multi-user.target", "sentinel-boot.service", "velstra.service"):
        fw.wait_for_unit(unit)
    client.wait_for_unit("multi-user.target")
    client.wait_until_succeeds("ping -c1 -W2 10.0.0.1", timeout=30)

    def configure(*lines):
        script = ("printf '%s\\n' " + " ".join(shlex.quote(line) for line in lines)
                  + " commit save exit | sentinel configure 2>&1")
        output = fw.succeed("su admin -c " + shlex.quote(script))
        assert "commit ok" in output and "error:" not in output.lower(), output

    configure(
        "set pki ca vpn-ca common-name vpn-ca",
        "set pki certificate vpn-server ca vpn-ca",
        "set pki certificate vpn-server common-name fw",
        "set pki certificate vpn-server subject-alt-name IP:10.0.0.1",
        "set pki certificate vpn-server usage server",
        "set interface eth1 zone wan",
        "set firewall zone wan default-action accept",
        "set firewall zone vpn default-action accept",
        "set vpn openconnect zone vpn",
        "set vpn openconnect certificate vpn-server",
        "set vpn openconnect pool 10.99.0.0/24",
        "set vpn openconnect routes 10.99.0.0/24",
        "set vpn openconnect user alice password secret",
    )
    fw.wait_for_unit("ocserv.service")
    crt = "/var/lib/sentinel/pki/certs/vpn-server/cert.crt"
    pin = fw.succeed(
        f"openssl x509 -in {crt} -pubkey -noout | openssl pkey -pubin -outform der "
        "| openssl dgst -sha256 -binary | openssl base64"
    ).strip()

    def journal():
        return fw.succeed("journalctl -b -u ocserv --no-pager")

    def dial(*options):
        client.execute("printf 'alice\\nsecret\\n' | openconnect --interface tun0 "
                       f"--script ${tunnelScript} --servercert pin-sha256:{pin} "
                       + " ".join(options) + " https://10.0.0.1:443 >/tmp/oc.log 2>&1 &")

    def carries_traffic():
        size = client.succeed("curl -fsS --interface tun0 --max-time 60 -o /dev/null "
                              "-w '%{size_download}' http://10.99.0.1:9090/large")
        assert size == "20000000", size

    def connected(timeout=60):
        try:
            client.wait_until_succeeds("ip -4 addr show dev tun0 | grep -q 'inet 10.99.0'", timeout=timeout)
        except Exception:
            print(client.execute("cat /tmp/oc.log; ip neigh; ss -tnpo; ps axo pid,etimes,stat,wchan:30,args | grep openconnect")[1])
            print(journal(), fw.execute("ip neigh; ss -tnpo")[1])
            raise
        carries_traffic()

    def session(*options):
        """Log in, use the tunnel, and give the worker of the session."""
        dial(*options)
        connected()
        workers = fw.succeed("pgrep -x ocserv-worker").split()
        assert len(workers) == 1, workers
        return workers[0]

    def hang_up():
        client.succeed("pkill -INT -x openconnect")
        client.wait_until_fails("pgrep -x openconnect", timeout=30)
        fw.wait_until_fails("pgrep -x ocserv-worker", timeout=30)

    def status(pid):
        text = fw.succeed(f"cat /proc/{pid}/status")
        return {key: value.split() for key, value in (line.split(":", 1) for line in text.splitlines())}

    def holds_nothing(pid):
        uid, gid = (fw.succeed(f"id -{flag} {USER}").strip() for flag in "ug")
        have = status(pid)
        assert have["Uid"] == [uid] * 4 and uid != "0", have
        assert have["Gid"] == [gid] * 4 and have["Groups"] == [gid], have
        assert {int(have[c][0], 16) for c in ("CapPrm", "CapEff", "CapInh", "CapAmb")} == {0}, have
        # 2 is a filter.
        assert have["Seccomp"] == ["2"], have

    def no_worker_died():
        log = journal()
        for trace in ("died with", "Function not implemented", "disable system calls"):
            assert trace not in log, log
        # The kernel's word on it, which ocserv may give later or not at all.
        assert "ocserv-worker[" not in fw.succeed("journalctl -b -k --no-pager"), "see the kernel's log"

    with subtest("the worker holds no privilege, and a session works with TLS and with DTLS"):
        holds_nothing(session("--no-dtls"))
        hang_up()
        holds_nothing(session())
        client.wait_until_succeeds("grep -q 'Established DTLS connection' /tmp/oc.log", timeout=60)
        carries_traffic()
        no_worker_died()

    with subtest("its user cannot read what the server keeps"):
        for path in ("/run/sentinel/ocserv/ocpasswd", "/run/sentinel/ocserv/ocserv.conf",
                     "/var/lib/sentinel/pki/certs/vpn-server/cert.key"):
            fw.succeed(f"test -s {path}")
            fw.fail(f"setpriv --reuid {USER} --regid {USER} --clear-groups cat {path}")
        fw.fail(f"setpriv --reuid {USER} --regid {USER} --clear-groups ls /run/ocserv")

    with subtest("a cookie value that is too long gets an answer, and nobody else notices"):
        def ask(headers=""):
            return client.succeed("curl -ksS --max-time 20 -o /dev/null -w '%{http_code}' "
                                  f"{headers} https://10.0.0.1:443/")
        usual = ask()
        assert usual == "200", usual
        before = fw.succeed("pgrep -x ocserv-worker").split()
        client.succeed("printf 'Cookie: webvpncontext=%s' $(head -c 8000 /dev/zero | tr '\\0' A) >/tmp/header")
        code, answer = client.execute("curl -ksS --max-time 20 -o /dev/null -w '%{http_code}' "
                                      "-H @/tmp/header https://10.0.0.1:443/")
        no_worker_died()
        assert (code, answer) == (0, usual), (code, answer)
        assert before == fw.succeed("pgrep -x ocserv-worker").split()
        carries_traffic()
        hang_up()
        session()
        hang_up()

    with subtest("after a reload, a commit that restarts the server, and a crash of it"):
        fw.succeed("occtl reload")
        holds_nothing(session())
        hang_up()
        main = fw.succeed("systemctl show -P MainPID ocserv").strip()
        configure("set vpn openconnect dns 10.99.0.1")
        assert main != fw.succeed("systemctl show -P MainPID ocserv").strip()
        fw.wait_for_unit("ocserv.service")
        holds_nothing(session())
        hang_up()
        fw.succeed("systemctl kill -s KILL ocserv.service")
        fw.wait_until_succeeds("occtl show status", timeout=60)
        holds_nothing(session())
        client.succeed("pkill -INT -x openconnect")
        no_worker_died()

    with subtest("right after a boot"):
        fw.shutdown()
        fw.start()
        # From before the server listens until the first login that works.
        client.succeed(
            "for i in $(seq 300); do printf 'alice\\nsecret\\n' | openconnect --interface tun0 "
            f"--script ${tunnelScript} --servercert pin-sha256:{pin} "
            "https://10.0.0.1:443 >/tmp/oc.log 2>&1; sleep 1; done >/dev/null 2>&1 &"
        )
        connected(timeout=300)
        holds_nothing(fw.succeed("pgrep -x ocserv-worker").split()[0])
        no_worker_died()
  '';
}
