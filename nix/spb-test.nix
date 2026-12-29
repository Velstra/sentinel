# Shortest path bridging (IEEE 802.1aq) end to end through the appliance CLI:
# three Sentinel bridges in a line, a customer host at each end, one bridge in
# the middle (core) that only transits. The same scenario as fabric's
# tests/e2e/spb.sh, but every table is rendered by Sentinel from `set` lines.
#
#   h1 ── eth2 [ a ] eth1 ── eth1 [ core ] eth2 ── eth1 [ c ] eth2 ── h2
#                     │
#                     x (a station on the a–core backbone link)
#   eth3 of every bridge, eth2 of x and h2: the management segment
#
# SPBM: h1's untagged frames join I-SID 10000 on B-VID 4051 (a port-based
# attachment on a); h2's VLAN 300 joins it on c (a VLAN attachment). SPBV:
# both hosts' VLAN 7 joins Base VID 100, each bridge with its own SPVID (a 101,
# core 102, c whatever it allocates from the region's pool). a allocates its
# SPSourceID, so its flooding works only if the agent learnt the allocated one.
# All three name the same region (MCID name, SPVID pool). Each bridge's
# System ID comes from its SPB port's `hw-id`; the management link is the
# agent's firewall port, and the SPB ports are zoneless with room for the
# 22-byte backbone header.
#
# Proves the control plane (adjacencies in SPB use whose topology digests
# match, nothing left withheld, the far bridge in the FDB, an allocated
# SPSourceID that changes reaching the running agent) and the
# data plane (each host reaches the other in both services, core forwards
# without a customer of its own, the backbone carries 802.1ah frames with
# B-VID 4051 and I-SID 10000 and SPBV frames with the ingress bridge's SPVID).
# Then that an SPB port is not a way into the bridge: from x on a backbone
# port and from h2 on a customer port, untagged and on a VLAN no attachment
# claims, nothing the bridge itself answers — its management addresses,
# IPv4 and IPv6, its link-local address, ARP, its listening TCP ports — is
# reachable. Finally that the routing daemon and the agent accept their
# tables by their own checks, and that an attachment change restarts the
# agent and forwarding resumes.
#
# Needs a wren and an agent that know SPB; the flake registers it only when
# both pins do.
#   nix build .#checks.x86_64-linux.spb -L
{ pkgs, self }:
let
  packages = self.packages.x86_64-linux;
  bridge = { n, vlans }: { lib, ... }: {
    imports = [ self.nixosModules.sentinel ./test-network-seed.nix ];
    virtualisation.memorySize = 2048;
    virtualisation.vlans = vlans;
    networking.firewall.enable = lib.mkForce false;
    # The SPB ports take no address: not the test driver's, not the seed's.
    networking.interfaces.eth1.ipv4.addresses = lib.mkForce [ ];
    networking.interfaces.eth1.ipv6.addresses = lib.mkForce [ ];
    networking.interfaces.eth2.ipv4.addresses = lib.mkForce [ ];
    networking.interfaces.eth2.ipv6.addresses = lib.mkForce [ ];
    networking.interfaces.eth3.ipv4.addresses = [{ address = "203.0.113.${n}"; prefixLength = 24; }];
    networking.interfaces.eth3.ipv6.addresses = [{ address = "2001:db8:30::${n}"; prefixLength = 64; }];
    services.velstra.interface = lib.mkForce "eth3";
    environment.systemPackages = [ pkgs.tshark pkgs.nftables packages.wren packages.velstra ];
  };
  # A station with one leg on an SPB port (eth1) and one on the management
  # segment (eth2): it sends through the SPB port and would hear any answer
  # the bridge sends the usual way, over the management side.
  station = { lan, n }: { ... }: {
    virtualisation.vlans = [ lan 30 ];
    environment.systemPackages = [ pkgs.netcat-openbsd pkgs.iputils ];
    boot.kernel.sysctl = {
      "net.ipv4.conf.all.rp_filter" = 0;
      "net.ipv4.conf.default.rp_filter" = 0;
    };
    networking = {
      useDHCP = false;
      firewall.enable = false;
      interfaces.eth2.ipv4.addresses = [{ address = "203.0.113.${n}"; prefixLength = 24; }];
      interfaces.eth2.ipv6.addresses = [{ address = "2001:db8:30::${n}"; prefixLength = 64; }];
      vlans.vlan99 = { id = 99; interface = "eth1"; };
    };
  };
  # SPBM on the untagged port, or on VLAN `spbmVlan` of it; SPBV on VLAN 7.
  customer = { lan, addr, vaddr, spbmVlan ? null }: { lib, ... }: {
    virtualisation.vlans = [ lan ];
    networking = {
      useDHCP = false;
      firewall.enable = false;
      vlans = {
        vlan7 = { id = 7; interface = "eth1"; };
      } // lib.optionalAttrs (spbmVlan != null) {
        vlan300 = { id = spbmVlan; interface = "eth1"; };
      };
      interfaces = {
        vlan7.ipv4.addresses = [{ address = vaddr; prefixLength = 24; }];
        ${if spbmVlan == null then "eth1" else "vlan300"}.ipv4.addresses =
          [{ address = addr; prefixLength = 24; }];
      };
    };
  };
in
pkgs.testers.runNixOSTest {
  name = "sentinel-spb";
  nodes = {
    a = bridge { n = "1"; vlans = [ 10 20 30 ]; };
    core = bridge { n = "2"; vlans = [ 10 11 30 ]; };
    c = bridge { n = "3"; vlans = [ 11 21 30 ]; };
    # h1 is also the neighbour of a's eth2 once that leaves SPB.
    h1 = { ... }: {
      imports = [ (customer { lan = 20; addr = "192.0.2.1"; vaddr = "198.51.100.1"; }) ];
      networking.interfaces.eth1.ipv6.addresses = [{ address = "2001:db8:20::1"; prefixLength = 64; }];
      environment.systemPackages = [ pkgs.iputils ];
    };
    # h2 is both c's customer (VLAN 300 and VLAN 7 of its port) and, untagged
    # and on VLAN 99, a station trying to reach c itself.
    h2 = { lib, ... }: {
      imports = [
        (customer { lan = 21; addr = "192.0.2.3"; vaddr = "198.51.100.3"; spbmVlan = 300; })
        (station { lan = 21; n = "53"; })
      ];
      virtualisation.vlans = lib.mkForce [ 21 30 ];
    };
    x = station { lan = 10; n = "60"; };
  };
  testScript = ''
    import re
    import time

    start_all()
    bridges = (a, core, c)
    for m in bridges:
        m.wait_for_unit("multi-user.target")
        m.wait_for_unit("velstra.service")
        m.wait_for_unit("wren.service")

    def configure(m, lines):
        script = " ".join(f"'{l}'" for l in lines)
        m.succeed(
            f"su admin -c \"printf '%s\\n' {script} commit save exit | sentinel configure\""
        )

    def mac(m, ifname):
        return m.succeed(f"cat /sys/class/net/{ifname}/address").strip()

    def bridge_lines(m, spvid, customer_vid, extra=()):
        customer = customer_vid is not None
        backbone = ["eth1"] if customer else ["eth1", "eth2"]
        lines = [
            "set firewall global default-action accept",
            "set interface eth3 zone mgmt",
            f"set interface eth1 hw-id {mac(m, 'eth1')}",
            f"set interface eth2 hw-id {mac(m, 'eth2')}",
        ]
        for port in backbone:
            lines += [f"set interface {port} mtu 1600", f"set protocols spb interface {port}"]
        lines += [
            "set protocols spb hello-interval 1",
            "set protocols spb learned-macs 16384",
            "set protocols spb auth-type hmac-sha256",
            "set protocols spb auth-key spb-lab-key",
            "set protocols spb mcid-name lab region",
            "set protocols spb spvid-pool 101-110",
            *extra,
            "set protocols spb bvid 4051 mode spbm",
            "set protocols spb bvid 100 mode spbv",
            f"set protocols spb bvid 100 spvid {spvid}",
        ]
        if customer:
            whole = "" if customer_vid == 0 else f" vid {customer_vid}"
            lines += [
                "set protocols spb service 10000 bvid 4051",
                f"set protocols spb service 10000 attachment eth2{whole}",
                "set protocols spb bvid 100 attachment eth2 vid 7",
            ]
        return lines

    configure(a, bridge_lines(a, 101, 0, ["set protocols spb sp-source-id auto"]))
    configure(core, bridge_lines(core, 102, None))
    configure(c, bridge_lines(c, "auto", 300))

    # Both halves got their table, from the same section.
    for m in bridges:
        m.succeed("grep -q '^\\[spb\\]' /run/sentinel/wren.toml")
        m.succeed("grep -q '^\\[spb\\]' /run/sentinel/velstra.toml")
        m.succeed(f"grep -q 'system-id = \"{mac(m, 'eth1')}\"' /run/sentinel/wren.toml")
        m.succeed("grep -qx 'learned_macs = 16384' /run/sentinel/velstra.toml")
        m.succeed("grep -qx 'mcid-name = \"lab region\"' /run/sentinel/wren.toml")
        m.succeed("grep -qx 'spvid-pool = \"101-110\"' /run/sentinel/wren.toml")
    a.succeed("grep -q 'interface = \"eth2\"' /run/sentinel/velstra.toml")
    core.fail("grep -q '\\[\\[spb.service\\]\\]' /run/sentinel/velstra.toml")

    # An adjacency that is up is not yet a link in SPB use (the neighbour must
    # be in the same region), and one in use forwards nothing on a tree until
    # both ends computed the same topology.
    neighbours = {"a": 1, "core": 2, "c": 1}

    def unsettled(m):
        """Why m is not in its steady state, or None."""
        # `execute`: a commit may just have restarted the daemon it asks.
        _, adjacency = m.execute("sentinel show spb adjacency")
        _, instance = m.execute("sentinel show spb")
        agreed = [
            line for line in adjacency.splitlines()
            if " state Up " in line
            and " spb-oper up " in line
            and " digest same match yes " in line
        ]
        if len(agreed) != neighbours[m.name]:
            return f"{m.name}: {len(agreed)} links agree\n{adjacency}"
        if "spb-oper down" in adjacency:
            return f"{m.name}: a link is out of SPB use\n{adjacency}"
        if re.search(r"^  agreement .* withheld 0$", instance, re.M) is None:
            return f"{m.name}: forwarding is withheld\n{instance}"
        return None

    def wait_settled():
        # Several looks in a row: a state that is only passed through is not
        # the steady one.
        good, why = 0, None
        for _ in range(120):
            why = next((w for w in map(unsettled, bridges) if w), None)
            good = 0 if why else good + 1
            if good == 5:
                return
            time.sleep(1)
        raise Exception(f"the region does not settle: {why}")

    # Control plane: core has two neighbours, a learns c's B-MAC on the B-VID.
    wait_settled()
    a.wait_until_succeeds(f"sentinel show spb fdb unicast | grep -qi '{mac(c, 'eth1')}'", timeout=120)
    for m in bridges:
        m.wait_until_succeeds("journalctl -u velstra | grep -q 'spb: snapshot complete'", timeout=60)
        m.succeed("sentinel show spb | grep -q 'mcid name \"lab region\" revision 0 .* check strict'")

    # Both identifiers left to the daemon: one that is free, from the pool.
    a.wait_until_succeeds("sentinel show spb | grep -Eq 'sp-source-id 0x[0-9a-f]+ \\(auto\\)'", timeout=60)
    c.wait_until_succeeds("sentinel show spb | grep -Eq 'vid 100 .*spvid [0-9]+ \\(auto\\)'", timeout=60)
    allocated = re.search(r"vid 100 .*spvid (\d+) \(auto\)", c.succeed("sentinel show spb"))
    assert allocated, "c shows no allocated SPVID"
    c_spvid = allocated.group(1)
    assert 103 <= int(c_spvid) <= 110, f"c allocated SPVID {c_spvid}"
    wait_settled()

    def capture(name):
        core.succeed(f"rm -f /tmp/{name}.pcap; (tshark -i eth1 -a duration:120 -w /tmp/{name}.pcap >/dev/null 2>&1 &)")
        core.wait_until_succeeds(f"test -s /tmp/{name}.pcap", timeout=10)

    def stop_capture():
        # The last frames can still be on their way to the file.
        core.sleep(2)
        # Matched by process name: `pgrep -f` would find the shell running it.
        core.succeed("pkill -INT -x tshark")
        core.wait_until_succeeds("! pgrep -x tshark && ! pgrep -x dumpcap", timeout=20)

    def fields(name, display, *names):
        flags = " ".join(f"-e {n}" for n in names)
        return core.succeed(
            f"tshark -n -r /tmp/{name}.pcap -Y '{display}' -T fields -E separator=, "
            f"-E occurrence=f {flags} | sort -u"
        ).split()

    # SPBM: the hosts reach each other across core, inside I-SID 10000.
    capture("spbm")
    h1.wait_until_succeeds("ping -c1 -W1 192.0.2.3", timeout=120)
    h1.succeed("ping -c3 -i0.2 -W2 192.0.2.3")
    h2.succeed("ping -c3 -i0.2 -W2 192.0.2.1")
    stop_capture()
    got = fields("spbm", "ieee8021ah.isid", "ieee8021ad.id", "ieee8021ah.isid")
    assert got == ["4051,10000"], f"backbone frames read as {got}"

    # SPBV: VLAN 7 rides Base VID 100, tagged with its ingress bridge's SPVID.
    capture("spbv")
    h1.wait_until_succeeds("ping -c1 -W1 198.51.100.3", timeout=60)
    h2.succeed("ping -c3 -i0.2 -W2 198.51.100.1")
    stop_capture()
    got = fields("spbv", "icmp", "ieee8021ad.id")
    assert got == ["101", c_spvid], f"SPBV frames carry {got}, not 101 and {c_spvid}"

    # The allocated SPSourceID moves while a's daemon and agent keep running.
    # core configures the value a holds, and a configured value wins, so a
    # allocates another. The group address of the trees a roots changes with
    # it. An agent that kept the old value would send h1's broadcasts to an
    # address no tree has, and the ARP request behind the next ping is one.
    def source_id():
        found = re.search(r"sp-source-id (0x[0-9a-f]+) \(auto\)", a.succeed("sentinel show spb"))
        assert found, "a shows no allocated SPSourceID"
        return found.group(1)

    def running():
        return [
            a.succeed(f"systemctl show -p InvocationID --value {unit}").strip()
            for unit in ("velstra", "wren")
        ]

    def group_da(source, isid):
        value = int(source, 16)
        octets = [(value >> 16) << 4 | 3, value >> 8 & 255, value & 255, *isid.to_bytes(3, "big")]
        return ":".join(f"{o:02x}" for o in octets)

    held, before = source_id(), running()
    configure(core, [f"set protocols spb sp-source-id {held}"])
    a.wait_until_succeeds(
        "sentinel show spb | grep -E 'sp-source-id 0x[0-9a-f]+ \\(auto\\)' "
        f"| grep -qv 'sp-source-id {held} '",
        timeout=120,
    )
    wait_settled()
    moved = source_id()
    assert moved != held, f"a kept SPSourceID {held}"
    capture("moved")
    h1.succeed("ip neigh flush dev eth1")
    h1.wait_until_succeeds("ping -c1 -W1 192.0.2.3", timeout=60)
    stop_capture()
    sent = fields("moved", f"ieee8021ah.isid && eth.src == {mac(a, 'eth1')}", "eth.dst")
    groups = [da for da in sent if int(da[:2], 16) & 1]
    assert groups == [group_da(moved, 10000)], f"a floods to {groups} with SPSourceID {moved}"
    assert running() == before, "a's daemon or agent was restarted; the change was not followed live"

    # An SPB port is no way into the bridge. x sits on a's backbone port and
    # h2 on c's customer port, whose untagged frames no attachment claims.
    # Each sends through that port, untagged and on VLAN 99 (a host route and
    # a fixed neighbour entry with the bridge's port MAC, so ARP is not needed
    # to get there), and has a leg on the management segment, where a reply
    # sent the usual way would arrive. Nothing may answer.
    def link_local(m):
        octets = [int(b, 16) for b in m.split(":")]
        octets[0] ^= 2
        eui = octets[:3] + [0xFF, 0xFE] + octets[3:]
        groups = [f"{eui[i] << 8 | eui[i + 1]:x}" for i in range(0, 8, 2)]
        return "fe80::" + ":".join(groups)

    def listening(m):
        ports = set()
        for line in m.succeed("ss -Htln").splitlines():
            local = line.split()[3]
            host, port = local.rsplit(":", 1)
            if host in ("0.0.0.0", "*", "[::]"):
                ports.add(int(port))
        return sorted(ports)

    addresses = {
        "a": ("203.0.113.1", "2001:db8:30::1"),
        "core": ("203.0.113.2", "2001:db8:30::2"),
        "c": ("203.0.113.3", "2001:db8:30::3"),
    }

    def probe(attacker, me, dev, target, port_mac):
        exposed = []
        n = target.name
        ports = listening(target)
        assert ports, f"{n} listens on no wildcard TCP port; the TCP probe would prove nothing"
        v4, v6 = addresses[n]
        ll = link_local(port_mac)
        attacker.succeed(
            f"ip route replace {v4}/32 dev {dev} src 203.0.113.{me}; "
            f"ip neigh replace {v4} lladdr {port_mac} dev {dev} nud permanent; "
            f"ip -6 route replace {v6}/128 dev {dev} src 2001:db8:30::{me}; "
            f"ip -6 neigh replace {v6} lladdr {port_mac} dev {dev} nud permanent"
        )
        attempts = [
            (f"{n} {v4} ping via {dev}", f"ping -c2 -W2 {v4}"),
            (f"{n} {v6} ping via {dev}", f"ping -6 -c2 -W2 {v6}"),
            (f"{n} {ll}%{dev} ping", f"ping -6 -c2 -W2 {ll}%{dev}"),
            (
                f"{n} ARP for {v4} via {dev}",
                f"arping -c2 -w3 -I {dev} -s 203.0.113.{me} {v4} | grep -qi 'reply from'",
            ),
        ]
        for port in ports:
            attempts += [
                (f"{n} {v4}:{port} via {dev}", f"nc -z -w3 {v4} {port}"),
                (f"{n} [{v6}]:{port} via {dev}", f"nc -6 -z -w3 {v6} {port}"),
                (f"{n} [{ll}%{dev}]:{port}", f"nc -6 -z -w3 {ll}%{dev} {port}"),
            ]
        for label, command in attempts:
            status, _ = attacker.execute(command)
            if status == 0:
                exposed.append(label)
        attacker.succeed(
            f"ip route del {v4}/32 dev {dev}; ip neigh del {v4} dev {dev}; "
            f"ip -6 route del {v6}/128 dev {dev}; ip -6 neigh del {v6} dev {dev}"
        )
        return exposed

    exposed = []
    for attacker, me, target, port in ((x, "60", a, "eth1"), (h2, "53", c, "eth2")):
        attacker.wait_for_unit("network.target")
        attacker.succeed("ip link set eth1 up && ip link set vlan99 up")
        for dev in ("eth1", "vlan99"):
            exposed += probe(attacker, me, dev, target, mac(target, port))
    # The probes are only worth anything if the same commands reach the
    # bridge the ordinary way, over the management segment.
    x.succeed(f"ping -c1 -W2 203.0.113.1 && nc -z -w3 203.0.113.1 {listening(a)[0]}")
    h2.succeed(f"ping -6 -c1 -W2 2001:db8:30::3 && nc -6 -z -w3 2001:db8:30::3 {listening(c)[0]}")
    assert not exposed, "reachable through an SPB port: " + "; ".join(exposed)

    # SPB still forwards, over links that still agree.
    h1.succeed("ping -c2 -W2 192.0.2.3")
    wait_settled()

    # What makes them so: no address and no IPv6 on SPB ports, no ARP answers,
    # promiscuous receive, and the host's input path closed to them.
    for m in bridges:
        for p in ("eth1", "eth2"):
            unit = m.succeed(f"cat /run/systemd/network/10-sentinel-{p}.network")
            for line in ("Promiscuous=yes", "LinkLocalAddressing=no", "IPv6AcceptRA=no", "DHCP=no"):
                assert line in unit, f"{m.name} {p}: no {line} in\n{unit}"
            assert "Address=" not in unit, f"{m.name} {p}: an address in\n{unit}"
            m.succeed(f"ip -d link show {p} | grep -q 'promiscuity [1-9]'")
            m.succeed(f"test $(cat /proc/sys/net/ipv6/conf/{p}/disable_ipv6) = 1")
            m.succeed(f"test $(cat /proc/sys/net/ipv4/conf/{p}/arp_ignore) = 8")
            m.fail(f"ip -4 addr show dev {p} | grep -q inet")
        m.succeed("nft list table inet sentinel_spb_isolation | grep -q 'iifname { \"eth1\", \"eth2\" }'")
        m.succeed("nft list table arp sentinel_spb_isolation | grep -q 'iifname { \"eth1\", \"eth2\" }'")
    # The probes' ARP requests met the table on the two bridges they went to.
    for m in (a, c):
        m.succeed("nft list chain arp sentinel_spb_isolation input | grep -Eq 'counter packets [1-9]'")

    # The routing daemon and the agent accept their tables by their own checks.
    for m in bridges:
        m.succeed("wren -c /run/sentinel/wren.toml check")
        m.succeed("velstra validate /run/sentinel/velstra.toml")
        # The rendered tables carry the SPB key: root and wheel only.
        mode = m.succeed("stat -c '%a %U %G' /run/sentinel/wren.toml").strip()
        assert mode == "640 root wheel", mode
        # The API and the boot-time render run bin/sentinel, the wrapper,
        # which sets what the pinned wren and agent support. (The binary
        # behind it has the same lists compiled in; the optimiser folds them
        # into the checks, so there is no string to look for here.)
        api = m.succeed("systemctl show -p ExecStart --value sentinel-api")
        unit = m.succeed("systemctl show -p ExecStart --value sentinel-boot")
        start = re.search(r"path=(\S+)", unit)
        assert start, unit
        script = m.succeed(f"cat {start.group(1)}")
        for text, verb in ((api, "api"), (script, "apply-boot")):
            binary = re.search(rf"(/nix/store/\S+/bin/sentinel) {verb}", text)
            assert binary, text
            assert ".sentinel-wrapped" not in text, text
            wrapper = binary.group(1)
            m.succeed(f"grep -aq 'SENTINEL_WREN_FEATURES' {wrapper}")
            m.succeed(f"grep -aq 'SENTINEL_VELSTRA_FEATURES' {wrapper}")
            m.succeed(f"grep -aq 'routing spb spb-region' {wrapper} && grep -aq 'firewall spb' {wrapper}")

    # An attachment change is one the agent takes only at start: the commit
    # restarts it, and forwarding resumes.
    before = a.succeed("systemctl show -p InvocationID --value velstra").strip()
    configure(a, [
        "set protocols spb service 30000 bvid 4051",
        "set protocols spb service 30000 attachment eth2 vid 55",
    ])
    a.wait_until_succeeds(
        f"test \"$(systemctl show -p InvocationID --value velstra)\" != {before}", timeout=60
    )
    a.wait_for_unit("velstra.service")
    a.succeed("grep -q 'isid = 30000' /run/sentinel/velstra.toml")
    h1.wait_until_succeeds("ping -c1 -W1 192.0.2.3", timeout=120)
    wait_settled()

    # A port taken out of SPB is an ordinary port again at once, without a
    # reboot: IPv6 back on, ARP answered, the isolation table without it.
    configure(a, [
        "delete protocols spb service 10000 attachment eth2",
        "delete protocols spb service 30000",
        "delete protocols spb bvid 100 attachment eth2",
        "set interface eth2 zone lan",
        "set interface eth2 address 192.0.2.10/24",
        "set interface eth2 address6 2001:db8:20::10/64",
    ])
    a.wait_until_succeeds("test $(cat /proc/sys/net/ipv6/conf/eth2/disable_ipv6) = 0", timeout=30)
    a.succeed("test $(cat /proc/sys/net/ipv4/conf/eth2/arp_ignore) != 8")
    a.fail("nft list table arp sentinel_spb_isolation | grep -q eth2")
    a.succeed("nft list table arp sentinel_spb_isolation | grep -q eth1")
    h1.wait_until_succeeds(
        "arping -c1 -w3 -I eth1 192.0.2.10 | grep -qi 'reply from'", timeout=90
    )
    h1.succeed("ping -c2 -W2 192.0.2.10")
    h1.wait_until_succeeds("ping -6 -c1 -W2 2001:db8:20::10", timeout=60)
    h1.succeed(f"ping -6 -c2 -W2 {link_local(mac(a, 'eth2'))}%eth1")
  '';
}
