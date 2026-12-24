# A Wi-Fi link with a zone, as an access point and as a station, carries traffic
# only once the data plane has its programs on it.
#
# Four simulated radios. The appliance has wlan0 (access point) and wlan2
# (station); wlan1 and wlan3 are their peers in a network namespace, there from
# the boot on. The peers send two UDP ports to the appliance, a few hundred
# times a second: 9998, which a rule accepts, proves that the link carries
# packets, and 9999, which no rule accepts, must never arrive.
{ pkgs, self }:
let
  lib = pkgs.lib;
  python = "${pkgs.python3}/bin/python3";
  psk = "correcthorsebattery";

  sender = pkgs.writeText "sender.py" ''
    import socket, struct, time

    def packet(source, destination, port):
        udp = struct.pack("!4H", 9000, port, 12, 0) + b"ping"
        head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0)
        head += socket.inet_aton(source) + socket.inet_aton(destination)
        value = sum(struct.unpack("!10H", head))
        while value >> 16:
            value = (value & 0xFFFF) + (value >> 16)
        return head[:10] + struct.pack("!H", ~value & 0xFFFF) + head[12:] + udp

    # To the address of each simulated radio, so that nothing has to resolve it.
    links = [
        ("wlan1", b"\2\0\0\0\0\0", "10.0.10.2", "10.0.10.1"),
        ("wlan3", b"\2\0\0\0\2\0", "10.0.20.1", "10.0.20.2"),
    ]
    raw = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM)
    while True:
        for link, mac, source, destination in links:
            for port in (9998, 9999):
                try:
                    raw.sendto(packet(source, destination, port), (link, 0x0800, 0, 0, mac))
                except OSError:
                    pass
        time.sleep(0.003)
  '';

  # One line per packet: time, port, sender.
  receiver = pkgs.writeText "receiver.py" ''
    import select, socket, time

    sockets = {}
    for port in (9998, 9999):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("0.0.0.0", port))
        sockets[s] = port
    # Appending, because the test empties the file in between.
    with open("/run/received", "a", buffering=1) as log:
        while True:
            for s in select.select(list(sockets), [], [])[0]:
                source = s.recvfrom(100)[1][0]
                log.write(f"{time.time():.3f} {sockets[s]} {source}\n")
  '';

  station = pkgs.writeText "station.conf" ''
    network={
      ssid="velstra"
      psk="${psk}"
    }
    network={
      ssid="renamed"
      psk="${psk}"
    }
  '';
  accessPoint = pkgs.writeText "access-point.conf" ''
    interface=wlan3
    driver=nl80211
    ssid=uplink
    hw_mode=g
    channel=6
    wpa=2
    rsn_pairwise=CCMP
    wpa_key_mgmt=WPA-PSK
    wpa_passphrase=${psk}
  '';
  air = {
    wantedBy = [ "multi-user.target" ];
    after = [ "air.service" ];
    requires = [ "air.service" ];
    serviceConfig.NetworkNamespacePath = "/run/netns/air";
  };
in
pkgs.testers.runNixOSTest {
  name = "sentinel-radio-hold";
  globalTimeout = 1500;
  nodes.fw = {
    imports = [ self.nixosModules.sentinel ];
    virtualisation.vlans = [ 1 ];
    virtualisation.memorySize = 2048;
    networking.firewall.enable = lib.mkForce false;
    boot.kernelModules = [ "mac80211_hwsim" ];
    boot.extraModprobeConfig = "options mac80211_hwsim radios=4";
    environment.systemPackages = [ pkgs.iw ];
    systemd.services.receiver = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig.ExecStart = "${python} ${receiver}";
    };
    # Before networkd, so that the peers wait for the appliance, not the reverse.
    systemd.services.air = {
      wantedBy = [ "multi-user.target" ];
      before = [ "systemd-networkd.service" ];
      # `ip netns` needs /var/run, which systemd-tmpfiles makes.
      after = [ "systemd-modules-load.service" "systemd-tmpfiles-setup.service" ];
      unitConfig.DefaultDependencies = false;
      path = [ pkgs.iproute2 pkgs.iw pkgs.coreutils ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
      };
      script = ''
        ip netns add air
        for link in wlan1 wlan3; do
          until [ -e /sys/class/net/$link ]; do sleep 0.1; done
          iw phy "$(cat /sys/class/net/$link/phy80211/name)" set netns name air
          ip -n air link set $link up
        done
      '';
    };
    systemd.services.air-station = lib.recursiveUpdate air {
      serviceConfig.ExecStart = "${pkgs.wpa_supplicant}/bin/wpa_supplicant -i wlan1 -c ${station}";
    };
    systemd.services.air-access-point = lib.recursiveUpdate air {
      serviceConfig.ExecStart = "${pkgs.hostapd}/bin/hostapd ${accessPoint}";
    };
    systemd.services.air-sender = lib.recursiveUpdate air {
      serviceConfig.ExecStart = "${python} ${sender}";
    };
    services.velstra.interface = lib.mkForce "eth1";
    services.velstra.appliance = lib.mkForce ((pkgs.formats.toml { }).generate "radio-hold.toml" {
      system.hostname = "radio-hold";
      interface = [
        { name = "eth1"; zone = "lan"; address = "10.1.0.1/24"; }
        {
          name = "wlan0";
          type = "wireless";
          zone = "wifi";
          address = "10.0.10.1/24";
          wireless = {
            mode = "access-point";
            ssid = "velstra";
            country = "DE";
            channel = 1;
            band = "g";
            wpa.passphrase = psk;
          };
        }
        {
          name = "wlan2";
          type = "wireless";
          zone = "wifi";
          address = "10.0.20.2/24";
          wireless = {
            mode = "station";
            ssid = "uplink";
            wpa.passphrase = psk;
          };
        }
      ];
      zone = { lan = { }; wifi = { }; };
      firewall = { default_action = "drop"; stateful = true; };
      # Routing has to notice when the station is ready, and not before.
      protocols = { router-id = "10.1.0.1"; ospf = { area = "0.0.0.0"; interface = [ { name = "wlan2"; area = "0.0.0.0"; } ]; }; };
      rule = [
        { name = "counted"; from = "wifi"; proto = "udp"; port = "9998"; action = "accept"; }
      ];
    });
  };
  testScript = ''
    # Each link of the appliance, its unit and the peer behind it.
    LINKS = {
        "wlan0": ("sentinel-hostapd@wlan0.service", "10.0.10.2"),
        "wlan2": ("sentinel-supplicant@wlan2.service", "10.0.20.1"),
    }
    problems = []

    def forget():
        fw.succeed(": > /run/received")

    def count(port, peer):
        return int(fw.succeed(f"grep -c ' {port} {peer}$' /run/received || true"))

    def check(what):
        """Nothing that no rule accepts has arrived since the last look."""
        for link, (_, peer) in LINKS.items():
            if found := count(9999, peer):
                problems.append(f"{what}: {found} packets came in unfiltered over {link}")
                print(problems[-1])
        forget()

    def carries(link, timeout=90):
        fw.wait_until_succeeds(f"grep -q ' 9998 {LINKS[link][1]}$' /run/received", timeout=timeout)

    def configure(*lines):
        commands = " ".join(f"'{line}'" for line in (*lines, "commit", "exit"))
        out = fw.succeed(f"su admin -c \"printf '%s\\n' {commands} | sentinel configure\" 2>&1")
        print(out)
        return out

    def fact(command):
        return fw.succeed(command).strip()

    def is_up(link):
        return int(fact(f"cat /sys/class/net/{link}/flags"), 16) & 1 == 1

    def routing_starts():
        log = "journalctl -b -u wren.service -o cat --no-pager | grep -c '^Started Wren routing daemon' || true"
        return int(fact(log))

    def state(link):
        unit = LINKS[link][0]
        return (
            fact(f"systemctl show {unit} -p MainPID --value"),
            fact(f"cat /sys/class/net/{link}/ifindex"),
            fact(f"cat /sys/class/net/{link}/carrier_down_count"),
        )

    start_all()
    fw.wait_for_unit("multi-user.target")

    with subtest("after the boot only accepted packets come in"):
        for link in LINKS:
            carries(link)
        fw.sleep(5)
        check("boot")
        for unit in ("air-station", "air-access-point", "air-sender"):
            fw.succeed(f"systemctl is-active {unit}")

    with subtest("a restart of the data plane does not drop the link"):
        before = {link: state(link) for link in LINKS}
        fw.succeed("systemctl restart velstra.service")
        fw.wait_until_succeeds("sentinel agent-query status | grep -qx Ready", timeout=60)
        fw.sleep(5)
        for link in LINKS:
            if state(link) != before[link]:
                problems.append(f"agent restart: {link} was {before[link]}, is {state(link)}")
        check("agent restart")
        for link in LINKS:
            carries(link)

    with subtest("a card that returns while the data plane is away stays down"):
        fw.succeed("systemctl stop velstra.service")
        for link in LINKS:
            phy = fact(f"cat /sys/class/net/{link}/phy80211/name")
            fw.succeed(f"iw dev {link} del && iw phy {phy} interface add {link} type managed")
        fw.succeed("systemctl restart wren.service")
        starts = routing_starts()
        # The packets of the cards as they were before.
        fw.sleep(3)
        forget()
        fw.sleep(37)
        for link, (unit, peer) in LINKS.items():
            if is_up(link):
                problems.append(f"card back: {link} is up without a data plane")
            if found := count(9998, peer):
                problems.append(f"card back: {found} packets over {link} without a data plane")
            told = fact(f"journalctl -b -u {unit} -p err -o cat | grep -c 'stays down until the firewall runs' || true")
            if told != "1":
                problems.append(f"card back: the journal of {unit} says so {told} times")
            if f"{link}: held: waiting for datapath" not in fact("sentinel show interfaces"):
                problems.append(f"card back: show interfaces does not name {link}")
        check("card back")
        if routing_starts() != starts:
            problems.append("card back: routing was restarted for a link that waits")
        fw.succeed("systemctl start velstra.service")
        for link in LINKS:
            carries(link)
        fw.sleep(20)
        if routing_starts() != starts + 1:
            problems.append(f"card back: {routing_starts() - starts} restarts of routing, not one")
        fw.succeed("journalctl -b -u sentinel-routing-watch -o cat | grep 'usable after its start: wlan2' >/dev/null")
        check("card back, data plane too")
        if "waiting for datapath" in fact("sentinel show interfaces"):
            problems.append("card back: a link still counts as waiting")

    with subtest("a link that loses its packet filter goes down and says why"):
        fw.succeed("systemctl stop velstra.service && rm /sys/fs/bpf/velstra/links/*wlan[02]")
        fw.sleep(5)
        forget()
        fw.sleep(5)
        for link, (_, peer) in LINKS.items():
            if is_up(link) or count(9998, peer) or count(9999, peer):
                problems.append(f"filter gone: {link} is still in use")
            # As an operator, who may not read what only root may.
            shown = fact("su admin -c 'sentinel show interfaces'")
            if f"{link}: held: waiting for datapath" not in shown or "console" not in shown:
                problems.append(f"filter gone: show interfaces does not name {link}: {shown}")
        fw.succeed("systemctl start velstra.service")
        for link in LINKS:
            carries(link)
        fw.sleep(3)
        check("filter back")

    with subtest("a radio whose file cannot be read is not started"):
        fw.succeed(
            "mv /run/sentinel/wireless/wlan0.conf /run/wlan0.conf; "
            "systemctl restart sentinel-hostapd@wlan0.service"
        )
        fw.sleep(5)
        # By its name: the script that starts it has the same words in its arguments.
        fw.fail("pgrep -xa hostapd | grep wireless/wlan0.conf")
        forget()
        fw.sleep(3)
        if count(9998, "10.0.10.2") or count(9999, "10.0.10.2"):
            problems.append("file gone: packets come in over wlan0")
        fw.succeed("journalctl -b -u sentinel-hostapd@wlan0.service | grep 'so the radio is not started' >/dev/null")
        fw.succeed(
            "mv /run/wlan0.conf /run/sentinel/wireless/wlan0.conf; "
            "systemctl restart sentinel-hostapd@wlan0.service"
        )
        forget()
        carries("wlan0")
        check("file back")

    with subtest("a commit that changes the name of the network"):
        configure("set interface wlan0 wireless ssid renamed")
        fw.sleep(2)
        check("access point renamed")
        carries("wlan0")
        fw.succeed(
            "sed 's/^ssid=.*/ssid=moved/' ${accessPoint} > /run/moved.conf; "
            "systemctl stop air-access-point; "
            "systemd-run --unit=air-moved -p NetworkNamespacePath=/run/netns/air ${pkgs.hostapd}/bin/hostapd /run/moved.conf"
        )
        configure("set interface wlan2 wireless ssid moved")
        fw.sleep(2)
        check("station moved")
        carries("wlan2")
        fw.sleep(5)
        check("new name")

    with subtest("a disabled radio is off"):
        configure("set interface wlan0 disabled true")
        fw.wait_until_fails("systemctl is-active sentinel-hostapd@wlan0.service", timeout=30)
        fw.sleep(5)
        if is_up("wlan0"):
            problems.append("disabled: wlan0 is up")
        forget()
        fw.sleep(5)
        if count(9998, "10.0.10.2") or count(9999, "10.0.10.2"):
            problems.append("disabled: packets come in over wlan0")
        configure("delete interface wlan0 disabled")
        carries("wlan0")
        check("enabled again")

    print("\n".join(problems))
    assert not problems, problems
  '';
}
