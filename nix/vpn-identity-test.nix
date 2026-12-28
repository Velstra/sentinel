# User groups follow VPN sessions as they come and go (issue #38), proved with
# real packets. A user group used to be resolved only at commit, so a member
# who connected was not admitted until the next commit, and a member who left
# kept the grant on an address the pool handed to the next person.
#
# `client` dials the appliance's OpenConnect server as alice (in user group
# `staff`) or bob (in no group). The pool is a /30, so ocserv has exactly one
# client address to give: whoever connects gets 10.99.0.2, which forces the
# reuse case. A web server on `lanhost` behind the appliance's `lan` link is
# reachable only through a `direction out` rule naming `staff`; everybody else
# meets a drop rule for the same port. Nothing below commits after the first
# commit: every change of access comes from a session event or reconciliation.
#   nix build .#checks.x86_64-linux.vpn-identity -L
{ pkgs, self }:
let
  lib = pkgs.lib;
  # The client's tunnel setup, instead of vpnc-script: the stock script edits
  # the client's own routes on disconnect, which left the second connect of
  # this test with no route to the server. The tunnel device and everything on
  # it vanish with the session, so there is nothing to undo.
  tunnelScript = pkgs.writeShellScript "vpn-identity-tunnel" ''
    if [ "$reason" = connect ]; then
      ${pkgs.iproute2}/bin/ip addr add "$INTERNAL_IP4_ADDRESS/32" dev "$TUNDEV"
      ${pkgs.iproute2}/bin/ip link set dev "$TUNDEV" up
      ${pkgs.iproute2}/bin/ip route replace 10.100.0.0/24 dev "$TUNDEV"
    fi
  '';
in
pkgs.testers.runNixOSTest {
  name = "sentinel-vpn-identity";
  globalTimeout = 1200;
  nodes = {
    fw = {
      imports = [ self.nixosModules.sentinel ./test-network-seed.nix ];
      networking.hostName = lib.mkForce "fw";
      networking.firewall.enable = lib.mkForce false;
      virtualisation.vlans = [ 1 2 ];
      virtualisation.memorySize = 2048;
      networking.interfaces.eth1.ipv4.addresses = [{ address = "10.0.0.1"; prefixLength = 24; }];
      networking.interfaces.eth2.ipv4.addresses = [{ address = "10.100.0.1"; prefixLength = 24; }];
      # A VPN gateway routes between its tunnels and the LAN.
      boot.kernel.sysctl."net.ipv4.ip_forward" = 1;
      boot.kernelModules = [ "tun" ];
      environment.systemPackages = [ pkgs.openssl ];
    };
    client = {
      networking.firewall.enable = false;
      virtualisation.vlans = [ 1 ];
      virtualisation.memorySize = 1024;
      networking.interfaces.eth1.ipv4.addresses = [{ address = "10.0.0.2"; prefixLength = 24; }];
      boot.kernelModules = [ "tun" ];
      environment.systemPackages = [ pkgs.openconnect pkgs.curl pkgs.procps ];
    };
    lanhost = {
      networking.firewall.enable = false;
      virtualisation.vlans = [ 2 ];
      virtualisation.memorySize = 768;
      networking.interfaces.eth1.ipv4.addresses = [{ address = "10.100.0.2"; prefixLength = 24; }];
      # Answers to the VPN pool go back through the appliance.
      networking.defaultGateway = { address = "10.100.0.1"; interface = "eth1"; };
      systemd.services.web = {
        wantedBy = [ "multi-user.target" ];
        after = [ "network.target" ];
        serviceConfig.ExecStart =
          "${pkgs.python3}/bin/python3 -m http.server 8080 --directory ${pkgs.writeTextDir "index.html" "LAN\n"}";
      };
    };
  };
  testScript = ''
    import shlex

    start_all()
    fw.wait_for_unit("multi-user.target")
    for unit in ("sentinel-boot.service", "velstra.service"):
        fw.wait_for_unit(unit)
    client.wait_for_unit("multi-user.target")
    lanhost.wait_for_unit("web.service")
    fw.wait_until_succeeds("ip -4 addr show eth1 | grep -q 10.0.0.1/24", timeout=30)
    fw.wait_until_succeeds("ip -4 addr show eth2 | grep -q 10.100.0.1/24", timeout=30)
    client.wait_until_succeeds("ping -c1 -W2 10.0.0.1", timeout=30)
    fw.wait_until_succeeds("curl -fsS --max-time 2 http://10.100.0.2:8080/", timeout=60)

    def configure(*lines):
        script = ("printf '%s\\n' " + " ".join(shlex.quote(line) for line in lines)
                  + " | sentinel configure 2>&1")
        output = fw.succeed("su admin -c " + shlex.quote(script))
        assert "commit ok" in output and "error:" not in output.lower(), output
        return output

    # The only commit in this test. User groups are the only thing that
    # decides who reaches the web server.
    configure(
        "set pki ca vpn-ca common-name vpn-ca",
        "set pki certificate vpn-server ca vpn-ca",
        "set pki certificate vpn-server common-name fw",
        "set pki certificate vpn-server subject-alt-name IP:10.0.0.1",
        "set pki certificate vpn-server usage server",
        "set interface eth1 zone wan",
        "set interface eth2 zone lan",
        "set firewall zone wan default-action accept",
        "set firewall zone lan default-action accept",
        "set firewall zone vpn default-action accept",
        "set vpn openconnect zone vpn",
        "set vpn openconnect certificate vpn-server",
        "set vpn openconnect pool 10.99.0.0/30",
        "set vpn openconnect routes 10.100.0.0/24",
        "set vpn openconnect user alice password alicepass",
        "set vpn openconnect user bob password bobpass",
        "set firewall group user-group staff user alice",
        "set firewall rule staff-web from lan",
        "set firewall rule staff-web direction out",
        "set firewall rule staff-web source-group staff",
        "set firewall rule staff-web proto tcp",
        "set firewall rule staff-web port 8080",
        "set firewall rule staff-web action accept",
        "set firewall rule others-web from lan",
        "set firewall rule others-web direction out",
        "set firewall rule others-web proto tcp",
        "set firewall rule others-web port 8080",
        "set firewall rule others-web action drop",
        "commit", "save", "exit",
    )
    running = fw.succeed("sha256sum /run/sentinel/running.toml").split()[0]
    conf = fw.succeed("cat /run/sentinel/ocserv/ocserv.conf")
    assert "connect-script = /run/sentinel/ocserv/identity-event" in conf, conf
    assert "disconnect-script = /run/sentinel/ocserv/identity-event" in conf, conf
    fw.succeed("test -x /run/sentinel/ocserv/identity-event")
    fw.wait_for_unit("ocserv.service")
    fw.succeed("systemctl is-active sentinel-identity.timer")

    GRANT = "grep -q 'src = \"10.99.0.2/32\"' /run/sentinel/velstra.toml"
    # Nobody is connected, so the staff rule carries no address.
    fw.fail(GRANT)

    crt = "/var/lib/sentinel/pki/certs/vpn-server/cert.crt"
    fw.wait_until_succeeds(f"test -f {crt}", timeout=30)
    pin = fw.succeed(
        f"openssl x509 -in {crt} -pubkey -noout "
        "| openssl pkey -pubin -outform der "
        "| openssl dgst -sha256 -binary "
        "| openssl base64"
    ).strip()

    probe = "curl -fsS --connect-timeout 3 --max-time 5 http://10.100.0.2:8080/"

    def connect(user):
        # Shell-backgrounded, as in checks.openconnect: openconnect's own `-b`
        # keeps the driver's pipe open.
        client.succeed(
            f"printf '{user}\\n{user}pass\\n' | openconnect --no-dtls --script ${tunnelScript} "
            f"--servercert pin-sha256:{pin} https://10.0.0.1:443 "
            f">/tmp/oc-{user}.log 2>&1 & sleep 1; true"
        )
        # The client holds its address only once ocserv ran the connect script
        # to completion: from here on, the policy must already be the new one.
        try:
            client.wait_until_succeeds("ip -4 addr show | grep -q 'inet 10.99.0.2/'", timeout=90)
        except Exception:
            diagnose(user)
            raise

    def diagnose(user):
        print(client.execute(f"cat /tmp/oc-{user}.log")[1])
        print(fw.execute("journalctl -b -u ocserv.service --no-pager | tail -n 80")[1])
        print(fw.execute("occtl --json show users; cat /run/sentinel/identity/sessions.json")[1])

    def disconnect():
        client.succeed("pkill -INT -x openconnect || true")
        client.wait_until_fails("pgrep -x openconnect", timeout=30)
        fw.wait_until_succeeds("test \"$(occtl --json show users | grep -c Username)\" = 0", timeout=30)

    def journal_shows(text):
        fw.wait_until_succeeds(f"journalctl -b --no-pager | grep -qF {shlex.quote(text)}", timeout=30)

    with subtest("a member is admitted when she connects, without a commit"):
        connect("alice")
        fw.succeed(GRANT)
        client.succeed(probe)
        journal_shows("vpn user alice connected (10.99.0.2/32): user groups updated")

    with subtest("her disconnect revokes the grant"):
        disconnect()
        fw.wait_until_fails(GRANT, timeout=30)

    with subtest("the next holder of her address is not admitted"):
        connect("bob")
        fw.fail(GRANT)
        client.fail(probe)
        disconnect()

    # The timer would mend what the next two subtests break on purpose; keep
    # it out of the way until reconciliation is what is being tested.
    fw.succeed("systemctl stop sentinel-identity.timer")

    with subtest("a missed disconnect is overridden by the next connect on that address"):
        # Alice's disconnect never reached the firewall: her grant is still
        # in force on an address nobody holds.
        fw.succeed("env REASON=connect USERNAME=alice IP_REMOTE=10.99.0.2 sentinel identity-event")
        fw.succeed(GRANT)
        # Bob is handed that address. His connect alone must take her grant
        # away before he has a tunnel to use it with.
        connect("bob")
        fw.fail(GRANT)
        client.fail(probe)

    with subtest("reconciliation removes a grant no session event withdrew"):
        fw.succeed("env REASON=connect USERNAME=alice IP_REMOTE=10.99.0.2 sentinel identity-event")
        fw.succeed(GRANT)
        fw.succeed("systemctl start sentinel-identity.timer")
        # occtl says bob holds 10.99.0.2; the timer must believe it.
        fw.wait_until_fails(GRANT, timeout=90)
        client.fail(probe)
        disconnect()

    with subtest("occtl failing fails closed"):
        connect("alice")
        client.succeed(probe)
        fw.succeed("systemctl stop sentinel-identity.timer")
        fw.succeed("mv /run/occtl.socket /run/occtl.socket.hidden")
        fw.succeed("systemctl start sentinel-identity.service")
        fw.fail(GRANT)
        client.fail(probe)
        journal_shows("the VPN could not be asked who is connected")
        fw.succeed("mv /run/occtl.socket.hidden /run/occtl.socket")
        fw.succeed("systemctl start sentinel-identity.service")
        fw.succeed(GRANT)
        client.succeed(probe)
        fw.succeed("systemctl start sentinel-identity.timer")

    with subtest("an agent restart keeps the grant of a connected member"):
        fw.succeed("systemctl restart velstra.service")
        fw.wait_for_unit("velstra.service")
        fw.succeed(GRANT)
        client.wait_until_succeeds(probe, timeout=60)

    with subtest("a VPN server that dies without running a script grants nothing"):
        # SIGKILL: no disconnect script runs for anybody.
        fw.succeed("systemctl kill -s KILL ocserv.service")
        fw.wait_until_fails(GRANT, timeout=60)
        client.succeed("pkill -KILL -x openconnect || true")

    # Every change of access above came from a session event or reconciliation.
    assert fw.succeed("sha256sum /run/sentinel/running.toml").split()[0] == running
    print("VPN_IDENTITY_SESSION_EVENTS_PASS", flush=True)
  '';
}
