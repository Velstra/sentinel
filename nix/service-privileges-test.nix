# The privileges every long-running Sentinel service really runs with, read
# from /proc/<MainPID>/status of the live process, not from the unit file.
#
# The 2026-11-27 audit found sentinel-api, `sentinel link-watch` and
# sentinel-snmpd at Uid=0 with every capability and NoNewPrivs=0, and units
# that set AmbientCapabilities= as root, which restricts nothing. This check
# starts each service the way a configuration does and pins what it holds:
# the bounding set, the effective set, NoNewPrivs and the uid. A unit that
# gains a capability, or loses its sandbox, turns this red.
#
#   nix build .#checks.x86_64-linux.service-privileges -L
{ pkgs, self }:
let
  caps = [
    "CAP_CHOWN" "CAP_DAC_OVERRIDE" "CAP_DAC_READ_SEARCH" "CAP_FOWNER" "CAP_FSETID"
    "CAP_KILL" "CAP_SETGID" "CAP_SETUID" "CAP_SETPCAP" "CAP_LINUX_IMMUTABLE"
    "CAP_NET_BIND_SERVICE" "CAP_NET_BROADCAST" "CAP_NET_ADMIN" "CAP_NET_RAW"
    "CAP_IPC_LOCK" "CAP_IPC_OWNER" "CAP_SYS_MODULE" "CAP_SYS_RAWIO" "CAP_SYS_CHROOT"
    "CAP_SYS_PTRACE" "CAP_SYS_PACCT" "CAP_SYS_ADMIN" "CAP_SYS_BOOT" "CAP_SYS_NICE"
    "CAP_SYS_RESOURCE" "CAP_SYS_TIME" "CAP_SYS_TTY_CONFIG" "CAP_MKNOD" "CAP_LEASE"
    "CAP_AUDIT_WRITE" "CAP_AUDIT_CONTROL" "CAP_SETFCAP" "CAP_MAC_OVERRIDE"
    "CAP_MAC_ADMIN" "CAP_SYSLOG" "CAP_WAKE_ALARM" "CAP_BLOCK_SUSPEND"
    "CAP_AUDIT_READ" "CAP_PERFMON" "CAP_BPF" "CAP_CHECKPOINT_RESTORE"
  ];
in
pkgs.testers.runNixOSTest {
  name = "sentinel-service-privileges";
  nodes.fw =
    { lib, ... }:
    {
      imports = [ self.nixosModules.sentinel ./test-network-seed.nix ];
      networking.hostName = lib.mkForce "fw";
      networking.firewall.enable = lib.mkForce false;
      virtualisation.vlans = [ 1 2 3 4 ];
      virtualisation.memorySize = 3072;
      networking.interfaces.eth1.ipv4.addresses = [ { address = "10.1.0.1"; prefixLength = 24; } ];
      networking.interfaces.eth2.ipv4.addresses = [ { address = "10.2.0.1"; prefixLength = 24; } ];
      networking.interfaces.eth3.ipv4.addresses = [ { address = "10.3.0.1"; prefixLength = 24; } ];
      # Unzoned, so it stays up while the data plane is stopped below.
      networking.interfaces.eth4.ipv4.addresses = [ { address = "10.4.0.1"; prefixLength = 24; } ];
    };
  # Receives the sandboxed link watch's alert webhook.
  nodes.receiver =
    { lib, pkgs, ... }:
    {
      networking.firewall.enable = false;
      virtualisation.vlans = [ 4 ];
      networking.interfaces.eth1.ipv4.addresses = [ { address = "10.4.0.2"; prefixLength = 24; } ];
      systemd.services.hook-sink = {
        wantedBy = [ "multi-user.target" ];
        after = [ "network.target" ];
        serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 -u ${pkgs.writeText "hook-sink.py" ''
          from http.server import BaseHTTPRequestHandler, HTTPServer

          class H(BaseHTTPRequestHandler):
              def do_POST(self):
                  body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                  with open("/var/log/hooks.log", "ab", buffering=0) as f:
                      f.write(body.rstrip(b"\n") + b"\n")
                  self.send_response(204)
                  self.end_headers()

          HTTPServer(("0.0.0.0", 9000), H).serve_forever()
        ''}";
      };
    };
  testScript = ''
    import json

    CAPS = ${builtins.toJSON caps}

    def names(mask):
        value = int(mask, 16)
        return sorted(CAPS[i] if i < len(CAPS) else f"cap{i}" for i in range(64) if value >> i & 1)

    def configure(*lines):
        cmds = " ".join(f"'{l}'" for l in lines)
        return fw.succeed(
            "su admin -c \"printf '%s\\n' " + cmds
            + " commit save exit | sentinel configure\" 2>&1"
        )

    start_all()
    receiver.wait_for_unit("hook-sink.service")
    fw.wait_for_unit("multi-user.target")
    fw.wait_for_unit("sentinel-boot.service")
    fw.wait_for_unit("velstra.service")

    configure(
        "set interface eth1 zone lan",
        "set interface eth2 zone wan",
        "set interface eth3 zone guest",
        "set firewall zone lan default-action accept",
        "set firewall zone wan default-action accept",
        "set firewall zone guest default-action accept",
    )
    configure(
        "set services snmp community public",
        "set services snmp location rack 4",
        "set services snmp allow 127.0.0.0/8",
    )
    configure(
        "set services ids interface eth1",
        # \" survives the double-quoted `su -c` as a plain quote.
        'set services ids rule alert icmp any any -> any any (msg:\\"privileges\\"; itype:8; sid:1000001; rev:1;)',
        "set services ids block-on-alert true",
    )
    configure(
        "set services broadcast-relay wol port 9",
        "set services broadcast-relay wol interface eth1",
        "set services broadcast-relay wol interface eth3",
    )
    configure(
        "set services portal zone guest",
        "set services portal passphrase sommer2026",
    )
    configure(
        "set services port-mapping zone lan",
        "set services port-mapping wan-zone wan",
    )
    configure("set services syslog target 127.0.0.1")
    configure("set services alerts webhook http://10.4.0.2:9000/hook")
    configure(
        "set services mdns interface eth1",
        "set services mdns interface eth3",
    )
    configure(
        "set services dhcp-relay interface eth2",
        "set services dhcp-relay server 10.1.0.2",
    )
    fw.succeed("systemctl start sentinel-api.service")

    # Every long-running unit the module defines, and the ones it starts.
    RUNNING = [
        "sentinel-api", "sentinel-link-watch", "sentinel-ha-watch", "sentinel-snmpd",
        "sentinel-routing-watch",
        "sentinel-ids", "sentinel-ids-watch", "sentinel-broadcast-relay",
        "sentinel-portal", "sentinel-portmap", "sentinel-syslog", "sentinel-mdns",
        "sentinel-dhcp-relay",
    ]
    # Units that are oneshots, or that this fixture cannot start; their
    # declared sandbox is still read.
    DECLARED = [
        "sentinel-acme", "sentinel-apply-recovery", "sentinel-fleet", "sentinel-fabric",
        "sentinel-configsync", "sentinel-fwsched", "sentinel-dnsproxy",
        "sentinel-ddclient", "sentinel-dhcp6", "sentinel-nat64", "sentinel-dns64",
        "sentinel-multiwan", "sentinel-pppoe-server", "sentinel-witness",
        "velstra", "wren",
    ]

    def process(unit):
        fw.wait_for_unit(f"{unit}.service")
        pid = fw.wait_until_succeeds(
            f"pid=$(systemctl show -P MainPID {unit}.service); test \"$pid\" != 0 && echo $pid",
            timeout=60,
        ).strip()
        # A sandbox that breaks a daemon shows as a restart loop, not as a
        # failed unit: the process found a moment ago may already be gone.
        restarts = fw.succeed(f"systemctl show -P NRestarts {unit}.service").strip()
        assert restarts == "0", f"{unit} restarted {restarts} times: " + fw.execute(
            f"journalctl -b -u {unit}.service -n 20 --no-pager"
        )[1]
        status = {}
        for line in fw.succeed(f"cat /proc/{pid}/status").splitlines():
            key, _, value = line.partition(":")
            status[key] = value.strip()
        return {
            "uid": status["Uid"].split()[1],
            "eff": names(status["CapEff"]),
            "bnd": names(status["CapBnd"]),
            "amb": names(status["CapAmb"]),
            "nnp": status["NoNewPrivs"],
            "seccomp": status["Seccomp"],
            "comm": fw.succeed(f"cat /proc/{pid}/comm").strip(),
        }

    def declared(unit):
        props = {}
        for line in fw.succeed(
            f"systemctl show {unit}.service -p User -p DynamicUser -p NoNewPrivileges "
            "-p CapabilityBoundingSet -p AmbientCapabilities -p ProtectSystem "
            "-p ProtectHome -p PrivateTmp -p RestrictAddressFamilies -p SystemCallFilter"
        ).splitlines():
            key, _, value = line.partition("=")
            props[key] = value if key != "SystemCallFilter" else ("set" if value else "")
        return props

    measured = {}
    for unit in RUNNING:
        measured[unit] = {"process": process(unit), "unit": declared(unit)}
    for unit in DECLARED:
        measured[unit] = {"unit": declared(unit)}
    for unit, seen in measured.items():
        print(f"PRIV {unit}: {json.dumps(seen, sort_keys=True)}")

    # What each running daemon may hold: its bounding set, and the uid it
    # ends up as (avahi and dnsmasq drop to their own users by themselves).
    API_DENIED = {
        "CAP_SYS_MODULE", "CAP_SYS_RAWIO", "CAP_SYS_PTRACE", "CAP_SYS_BOOT",
        "CAP_SYS_TIME", "CAP_SYS_PACCT", "CAP_MAC_ADMIN", "CAP_MAC_OVERRIDE",
        "CAP_SYSLOG", "CAP_WAKE_ALARM", "CAP_BLOCK_SUSPEND", "CAP_LEASE",
        "CAP_AUDIT_CONTROL", "CAP_AUDIT_READ", "CAP_CHECKPOINT_RESTORE",
    }
    BIND = ["CAP_NET_BIND_SERVICE"]
    DNSMASQ = ["CAP_CHOWN", "CAP_NET_ADMIN", "CAP_NET_BIND_SERVICE", "CAP_NET_RAW", "CAP_SETGID", "CAP_SETUID"]
    EXPECTED = {
        "sentinel-api": (sorted(set(CAPS) - API_DENIED), "0"),
        "sentinel-link-watch": ([], "0"),
        # The configuration lock belongs to the group of the operators.
        "sentinel-routing-watch": (["CAP_CHOWN"], "0"),
        "sentinel-ha-watch": ([], "0"),
        "sentinel-ids-watch": ([], "0"),
        "sentinel-portmap": ([], "0"),
        "sentinel-portal": (BIND, "0"),
        "sentinel-snmpd": (BIND, "0"),
        "sentinel-ids": (["CAP_NET_ADMIN", "CAP_NET_RAW"], "0"),
        "sentinel-broadcast-relay": (["CAP_NET_BIND_SERVICE", "CAP_NET_RAW"], "0"),
        "sentinel-syslog": ([], "0"),
        "sentinel-mdns": (["CAP_CHOWN", "CAP_SETGID", "CAP_SETUID", "CAP_SYS_CHROOT"], "998"),
        "sentinel-dhcp-relay": (DNSMASQ, "65534"),
    }
    # Sentinel's own daemons (and snmpd) also run under the syscall filter.
    FILTERED = {
        "sentinel-link-watch", "sentinel-ha-watch", "sentinel-ids-watch",
        "sentinel-routing-watch",
        "sentinel-portmap", "sentinel-portal", "sentinel-snmpd",
        "sentinel-broadcast-relay",
    }
    DECLARED_BOUNDS = {
        "sentinel-acme": ["cap_net_bind_service"],
        "sentinel-dns64": ["cap_net_bind_service"],
        "sentinel-ddclient": [],
        "sentinel-fabric": [],
        "sentinel-dhcp6": [c.lower() for c in DNSMASQ],
    }
    wrong = []
    for unit, (bounding, uid) in EXPECTED.items():
        seen = measured[unit]["process"]
        if seen["bnd"] != sorted(bounding):
            wrong.append(f"{unit}: bounding set {seen['bnd']}, want {sorted(bounding)}")
        if not set(seen["eff"]) <= set(bounding):
            wrong.append(f"{unit}: effective {seen['eff']} outside its bounding set")
        if seen["uid"] != uid:
            wrong.append(f"{unit}: uid {seen['uid']}, want {uid}")
        if seen["nnp"] != "1":
            wrong.append(f"{unit}: NoNewPrivs={seen['nnp']}")
        if unit in FILTERED and seen["seccomp"] != "2":
            wrong.append(f"{unit}: no syscall filter (Seccomp={seen['seccomp']})")
        protect = measured[unit]["unit"]["ProtectSystem"]
        if unit != "sentinel-api" and protect not in ("strict", "full"):
            wrong.append(f"{unit}: ProtectSystem={protect}")
    for unit, bounding in DECLARED_BOUNDS.items():
        props = measured[unit]["unit"]
        if sorted(props["CapabilityBoundingSet"].split()) != sorted(bounding):
            wrong.append(f"{unit}: declared bounding set {props['CapabilityBoundingSet']!r}, want {bounding}")
        if props["NoNewPrivileges"] != "yes":
            wrong.append(f"{unit}: NoNewPrivileges={props['NoNewPrivileges']}")
    assert not wrong, "\n".join(wrong)

    # The sandboxed services still do their job.
    out = fw.wait_until_succeeds(
        "snmpget -v2c -c public -Ov 127.0.0.1 1.3.6.1.2.1.1.6.0", timeout=60
    )
    assert "rack 4" in out, out
    fw.wait_until_succeeds("curl -fsSk --max-time 5 https://127.0.0.1:8080/api/v1/health", timeout=60)

    # A sandbox that costs a daemon a privilege it tries to use shows as a
    # refusal in its own log, not as a failed unit: Suricata (CAP_SYS_NICE,
    # CAP_IPC_LOCK), avahi, dnsmasq, rsyslog.
    for unit in ("sentinel-ids", "sentinel-mdns", "sentinel-dhcp-relay", "sentinel-syslog", "sentinel-snmpd"):
        journal = fw.succeed(f"journalctl -b -u {unit}.service --no-pager")
        refused = [line for line in journal.splitlines()
                   if any(word in line for word in ("Operation not permitted", "Permission denied",
                                                    "capabilit", "Read-only file system"))]
        print(f"CAPLOG {unit}: {refused}")
        assert not refused, f"{unit} was refused something: {refused}"

    # The sandboxed link watch still delivers its alert: a zoned link that
    # stays down for 30 s is reported over the webhook (curl, from inside
    # its sandbox). Stopping the agent would not do: its pinned hooks keep
    # the links up.
    fw.succeed("ip link set eth3 down")
    receiver.wait_until_succeeds("grep -q 'held down' /var/log/hooks.log", timeout=120)
    assert "eth3" in receiver.succeed("cat /var/log/hooks.log")
    fw.succeed("ip link set eth3 up")
  '';
}
