{ pkgs, self }:
pkgs.testers.runNixOSTest {
  name = "sentinel-wren-acknowledged-static-reload";
  globalTimeout = 900;
  nodes = {
    machine = { lib, ... }: {
      imports = [
        self.nixosModules.sentinel
        (self.outPath + "/nix/test-network-seed.nix")
      ];
      virtualisation.memorySize = 2048;
      virtualisation.vlans = [ 1 ];
      networking.firewall.enable = lib.mkForce false;
      networking.interfaces.eth1.ipv4.addresses = [ { address = "10.10.0.1"; prefixLength = 24; } ];
      services.velstra.interface = lib.mkForce "eth1";
      environment.systemPackages = [ pkgs.python3 ];
    };
    reference = { ... }: {
      virtualisation.vlans = [ 1 ];
      networking.firewall.enable = false;
      networking.interfaces.eth1.ipv4.addresses = [
        { address = "10.10.0.2"; prefixLength = 24; }
        { address = "198.19.244.1"; prefixLength = 32; }
        { address = "198.19.244.129"; prefixLength = 32; }
        { address = "198.19.244.200"; prefixLength = 32; }
        # A gateway for which the machine has no link at first.
        { address = "192.0.2.254"; prefixLength = 24; }
      ];
      # An OSPF router that hears what the machine redistributes.
      services.frr = {
        ospfd.enable = true;
        config = ''
          interface eth1
           ip ospf network point-to-point
          !
          router ospf
           ospf router-id 10.10.0.2
           network 10.10.0.0/24 area 0.0.0.0
        '';
      };
      # Its external routes, for the probe on the machine.
      systemd.sockets.external-routes = {
        wantedBy = [ "sockets.target" ];
        listenStreams = [ "9000" ];
        socketConfig.Accept = true;
      };
      systemd.services."external-routes@".serviceConfig = {
        ExecStart = "${pkgs.frr}/bin/vtysh -c 'show ip ospf database external'";
        StandardInput = "null";
        StandardOutput = "socket";
      };
    };
  };
  testScript = ''
    start_all()
    reference.wait_for_unit("multi-user.target")
    reference.wait_for_unit("frr.service")
    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("sentinel-boot.service")
    machine.wait_for_unit("velstra.service")
    machine.wait_for_unit("wren.service")
    # velstra.service is active from the moment the agent process starts, but
    # it attaches its hooks to eth1 seconds later. A ping sent while the
    # egress and XDP hooks were going on was lost (its request left 0.4 s
    # before "attached to eth1"), so judge the link once the running
    # invocation reports its data plane live.
    machine.wait_until_succeeds(
        "journalctl --no-pager _SYSTEMD_INVOCATION_ID=$(systemctl show -p InvocationID --value velstra.service)"
        " | grep -qF 'Velstra is live.'",
        timeout=60,
    )
    machine.succeed("ping -c 1 -W 2 10.10.0.2")
    try:
        machine.succeed("${pkgs.python3}/bin/python3 -B ${./sentinel-wren-adapter-probe.py}", timeout=780)
    finally:
        machine.copy_from_machine("/run/qa-wren-adapter")
  '';
}
