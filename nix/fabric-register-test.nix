# `[fabric]`: the appliance registers itself as a fabric host (AddHost) with a
# real Velstra fabric controller — built from the pinned `fabric` input, not a
# stand-in — over mTLS, with the controller enforcing that a node may only
# register the host id in its certificate's CN.
#
# What it proves: a commit never waits on the controller (it is down for the
# first one); registration follows within the backoff once it is up, through a
# dead first endpoint; what is registered is what `[evpn]` says plus the
# underlay's real MAC; an encapsulation change is re-registered at once; a
# controller that forgot the host (no persistence, restarted) learns it back at
# the re-assert interval; a certificate for another host is refused and shown
# as refused; an untrusted controller certificate is a retry, not a success;
# and `delete fabric` stops asking.
#
#   nix build .#checks.x86_64-linux.fabric-register -L
{ pkgs, self, controller }:
let
  # Disposable TEST identities only. Production identities must never enter the Nix store.
  pki = pkgs.runCommand "sentinel-fabric-test-pki" { nativeBuildInputs = [ pkgs.openssl pkgs.coreutils ]; } ''
    mkdir -p "$out"
    cd "$out"
    openssl req -x509 -newkey ed25519 -nodes -subj /CN=FabricTestCA -days 36500 -keyout ca.key -out ca.pem
    openssl req -x509 -newkey ed25519 -nodes -subj /CN=UntrustedCA -days 36500 -keyout wrong-ca.key -out wrong-ca.pem
    openssl req -new -newkey ed25519 -nodes -subj /CN=fabric-controller -keyout server.key -out server.csr
    printf '%s\n' 'subjectAltName=IP:10.56.0.2' 'extendedKeyUsage=serverAuth' > server.ext
    openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 36500 -extfile server.ext -out server.pem
    printf '%s\n' 'extendedKeyUsage=clientAuth' > client.ext
    for cn in edge-a edge-b; do
      openssl req -new -newkey ed25519 -nodes -subj /CN=$cn -keyout $cn.key -out $cn.csr
      openssl x509 -req -in $cn.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 36500 -extfile client.ext -out $cn.pem
    done
  '';
in pkgs.testers.runNixOSTest {
  name = "sentinel-fabric-register";
  nodes = {
    fw = { lib, ... }: {
      imports = [ self.nixosModules.sentinel ];
      networking.hostName = lib.mkForce "fw";
      networking.firewall.enable = lib.mkForce false;
      virtualisation.vlans = [ 1 ];
      virtualisation.memorySize = 2048;
      virtualisation.cores = 2;
      services.velstra.interface = lib.mkForce "eth1";
    };
    controller = {
      virtualisation.vlans = [ 1 ];
      networking.firewall.enable = false;
      networking.interfaces.eth1.ipv4.addresses = [{ address = "10.56.0.2"; prefixLength = 24; }];
      environment.systemPackages = [ pkgs.curl pkgs.jq ];
      # No --topology and no Raft: the fabric lives in memory, so a restart
      # forgets every host — what the re-assertion is for.
      systemd.services.fabric-controller = {
        wantedBy = [ "multi-user.target" ];
        after = [ "network-online.target" ];
        wants = [ "network-online.target" ];
        preStart = ''
          install -d -m700 /var/lib/fabric-test /var/lib/fabric-test/nodes
          install -m600 ${pki}/server.key ${pki}/server.pem ${pki}/ca.pem /var/lib/fabric-test/
        '';
        serviceConfig.ExecStart = pkgs.lib.concatStringsSep " " [
          "${controller}/bin/velstra-controller serve"
          "--listen 10.56.0.2:50051 --admin-listen 10.56.0.2:50052"
          "--config-dir /var/lib/fabric-test/nodes"
          "--tls-cert /var/lib/fabric-test/server.pem --tls-key /var/lib/fabric-test/server.key"
          "--client-ca /var/lib/fabric-test/ca.pem --admin-cn ops"
          "--rest-listen 127.0.0.1:8080 --rest-plaintext"
        ];
      };
    };
  };
  testScript = ''
    import json, shlex, time
    start_all()
    for node in (fw, controller):
        node.wait_for_unit("multi-user.target")
    fw.wait_for_unit("velstra.service")
    controller.wait_for_open_port(50052, "10.56.0.2")
    keys = "/var/lib/sentinel/fabric"

    def configure(*lines):
        out = fw.succeed("printf '%s\\n' " + " ".join(shlex.quote(l) for l in list(lines) + ["commit", "save", "exit"]) + " | sentinel configure 2>&1")
        assert "error:" not in out.lower(), out
        return out

    def show():
        return fw.succeed("sentinel show fabric")

    def wait_state(state, timeout=120):
        try:
            fw.wait_until_succeeds("sentinel show fabric | grep -q 'state: *" + state + "'", timeout=timeout)
        except Exception:
            print(show())
            print(fw.execute("journalctl -u sentinel-fabric --no-pager -n 40")[1])
            print(controller.execute("journalctl -u fabric-controller --no-pager -n 40")[1])
            raise

    def host():
        status, out = controller.execute("curl -fsS http://127.0.0.1:8080/v1/hosts/edge-a")
        return json.loads(out) if status == 0 else None

    def add_host_count():
        return int(controller.succeed("journalctl -u fabric-controller --no-pager | grep -c 'AddHost(\"edge-a\")' || true").strip())

    with subtest("without [fabric] nothing runs and nothing is contacted"):
        configure(
            "set interface eth1 zone lan", "set interface eth1 address 10.56.0.1/24",
            "set firewall global default-action accept",
            "set protocols bgp local-as 65001",
            "set protocols bgp neighbor 10.56.0.2 remote-as 65001",
            "set protocols bgp neighbor 10.56.0.2 evpn true",
            "set evpn vtep-ip 10.56.0.1", "set evpn underlay-interface eth1",
        )
        fw.fail("systemctl is-active sentinel-fabric.service")
        assert "no fabric registration configured" in show(), show()
        fw.succeed("ping -c 1 -W 2 10.56.0.2")
        assert add_host_count() == 0

    with subtest("a commit does not wait for a controller that is down"):
        controller.succeed("systemctl stop fabric-controller")
        fw.succeed(
            f"install -d -m700 {keys}",
            f"install -m600 ${pki}/edge-a.key {keys}/client.key",
            f"install -m644 ${pki}/edge-a.pem {keys}/client.pem",
            f"install -m644 ${pki}/ca.pem {keys}/ca.pem",
        )
        started = time.monotonic()
        # A closed port first: the next endpoint must be asked.
        configure(
            "set fabric controller https://10.56.0.2:50099",
            "set fabric controller https://10.56.0.2:50052",
            "set fabric host-id edge-a",
            f"set fabric ca-certificate {keys}/ca.pem",
            f"set fabric client-certificate {keys}/client.pem",
            f"set fabric client-key {keys}/client.key",
            "set fabric reassert-interval 10",
        )
        elapsed = time.monotonic() - started
        print(f"commit with the controller down took {elapsed:.1f}s")
        fw.wait_for_unit("sentinel-fabric.service")
        wait_state("retrying", timeout=60)
        assert "last error" in show(), show()
        assert fw.succeed("stat -c %a /run/sentinel/fabric.json").strip() == "644"
        assert "BEGIN" not in fw.succeed("cat /run/sentinel/fabric.json /run/sentinel/fabric-status.json")

    with subtest("once the controller is up, the host is registered as evpn describes it"):
        controller.succeed("systemctl start fabric-controller")
        controller.wait_for_open_port(50052, "10.56.0.2")
        wait_state("registered", timeout=180)
        mac = fw.succeed("cat /sys/class/net/eth1/address").strip().lower()
        h = host()
        assert h is not None, show()
        assert h["vtep"] == "10.56.0.1" and h["underlay_iface"] == "eth1", h
        assert h["underlay_mac"].lower() == mac, (h, mac)
        assert h["encap"] == "vxlan" and h["srv6_locator"] == "", h
        out = show()
        assert "accepted by:  https://10.56.0.2:50052" in out, out
        assert f"underlay eth1 ({mac})" in out, out

    with subtest("an encapsulation change is registered at once"):
        before = add_host_count()
        configure("set evpn encapsulation geneve")
        controller.wait_until_succeeds("curl -fsS http://127.0.0.1:8080/v1/hosts/edge-a | jq -e '.encap == \"geneve\"'", timeout=30)
        assert add_host_count() > before
        # An unchanged re-commit is harmless.
        configure("set system hostname fw")
        wait_state("registered", timeout=30)

    with subtest("a controller that forgot the host learns it back"):
        controller.succeed("systemctl restart fabric-controller")
        controller.wait_for_open_port(50052, "10.56.0.2")
        controller.wait_until_succeeds("curl -fsS http://127.0.0.1:8080/v1/hosts/edge-a | jq -e '.encap == \"geneve\"'", timeout=60)

    with subtest("a certificate for another host is refused, and shown as refused"):
        fw.succeed(f"install -m600 ${pki}/edge-b.key {keys}/client.key", f"install -m644 ${pki}/edge-b.pem {keys}/client.pem")
        wait_state("refused", timeout=60)
        out = show()
        assert "not authorized" in out and "PermissionDenied" in out, out
        fw.succeed(f"install -m600 ${pki}/edge-a.key {keys}/client.key", f"install -m644 ${pki}/edge-a.pem {keys}/client.pem")

    with subtest("an untrusted controller certificate is a retry, never a registration"):
        fw.succeed(f"install -m644 ${pki}/wrong-ca.pem {keys}/ca.pem")
        # Refused retries are 300 s apart: restart the service to ask now.
        fw.succeed("systemctl restart sentinel-fabric.service")
        wait_state("retrying", timeout=60)
        fw.succeed(f"install -m644 ${pki}/ca.pem {keys}/ca.pem")
        fw.succeed("systemctl restart sentinel-fabric.service")
        wait_state("registered", timeout=60)

    with subtest("a client key others can read is not used"):
        fw.succeed(f"chmod 644 {keys}/client.key", "systemctl restart sentinel-fabric.service")
        wait_state("retrying", timeout=60)
        assert "0600" in show(), show()
        # Commit says so too, without refusing.
        out = configure("set system hostname fw")
        assert "fabric client-key" in out and "0600" in out, out
        assert "BEGIN" not in out, out
        fw.succeed(f"chmod 600 {keys}/client.key", "systemctl restart sentinel-fabric.service")
        wait_state("registered", timeout=60)

    with subtest("delete fabric stops asking"):
        configure("delete fabric")
        fw.wait_until_fails("systemctl is-active sentinel-fabric.service", timeout=30)
        fw.succeed("test ! -e /run/sentinel/fabric.json", "test ! -e /run/sentinel/fabric-status.json")
        assert "no fabric registration configured" in show(), show()
        count = add_host_count()
        time.sleep(25)
        assert add_host_count() == count, "registration continued after delete"
  '';
}
