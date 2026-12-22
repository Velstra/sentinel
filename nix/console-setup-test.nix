# First-boot setup on the local console (src/console_setup.rs,
# nix/console-setup.nix), on the real verity/UKI factory image booted with no
# seed: the way an open-source newcomer runs the release QCOW2.
#
# The serial console is driven the way an operator types into it:
#   - before anything is saved the box has no address, the configuration is
#     the factory default, and both consoles show the setup, not a getty;
#   - Ctrl-C at the password question saves nothing and starts again; a
#     console that closes (Ctrl-D) or a setup that dies (a hang-up) comes
#     back, and the getty stays away meanwhile;
#   - the setup is begun on tty1 and completed on ttyS0: tty1 stops asking
#     and gets its getty back without a reboot, and so does ttyS0;
#   - the administrator signs in to the API over the network, on the address
#     the setup printed, and the certificate served there is the one whose
#     fingerprint it printed; the same password works over SSH;
#   - SSH and the web console are not reachable from another zone, while that
#     zone does reach the box (a ping it admits: the positive control);
#   - a reboot does not offer the setup again and keeps the configuration;
#   - a sentinel-boot that hangs during the boot is ended by its start timeout:
#     both consoles and tty2 get a login prompt, nothing opens on the network,
#     and the next boot works with the same configuration ("static" only);
#   - a box whose first boot imports a NoCloud seed never offers it.
#
# `addressing = "static"` gives the management NIC 192.0.2.1/24;
# `addressing = "dhcp"` answers `dhcp`, with a DHCP server on the management
# segment: the box must take a lease, print the leased address, and serve
# the console there.
{
  pkgs,
  self,
  addressing ? "static",
}:
let
  lib = pkgs.lib;
  dhcp = addressing == "dhcp";
  password = "first-boot 42 secret";
  askpass = pkgs.writeShellScript "console-setup-ssh-password" ''
    printf '%s\n' '${password}'
  '';
  clientKey = pkgs.runCommand "console-setup-client-key" { nativeBuildInputs = [ pkgs.openssh ]; } ''
    mkdir $out
    ssh-keygen -q -t ed25519 -N "" -C console-setup-client -f $out/id_ed25519
  '';
  seedDocument = pkgs.runCommand "console-setup-seed.toml" { } ''
    key=$(cat ${clientKey}/id_ed25519.pub)
    cat > $out <<EOF
    [system]
    hostname = "seeded-fw"

    [[system.group]]
    name = "admins"
    permission = "read-write"

    [[system.login]]
    username = "admin"
    group = "admins"
    ssh-key = ["$key"]
    EOF
  '';
  noCloud = pkgs.runCommand "console-setup-cidata.img" {
    nativeBuildInputs = [ pkgs.dosfstools pkgs.mtools ];
  } ''
    mkfs.vfat -n CIDATA -C $out 4096
    mcopy -i $out ${seedDocument} ::/appliance.toml
  '';
  tools = lib.makeBinPath [
    pkgs.coreutils
    pkgs.openssl
  ];
  client =
    { address, vlan, route ? null, extra ? { } }:
    lib.recursiveUpdate {
      virtualisation.vlans = [ vlan ];
      networking.useDHCP = false;
      networking.firewall.enable = false;
      networking.interfaces.eth1.ipv4 = {
        addresses = lib.mkForce [
          {
            inherit address;
            prefixLength = 24;
          }
        ];
        routes = lib.optional (route != null) route;
      };
      environment.systemPackages = [
        pkgs.curl
        pkgs.openssl
        pkgs.openssh
        pkgs.util-linux
      ];
    } extra;
in
assert lib.elem addressing [ "static" "dhcp" ];
pkgs.testers.runNixOSTest {
  name = "sentinel-console-setup-${addressing}";
  globalTimeout = 2400;
  nodes = {
    fw = {
      imports = [
        self.nixosModules.sentinel
        ./image.nix
        # As nixosConfigurations.sentinel-image ships it.
        ./security-backports.nix
      ];
      system.name = "fw";
      services.velstra.interface = lib.mkForce "eth1";
      # The factory image has no address anywhere: the test framework's own
      # addresses on the VLAN NICs would hide exactly what is being tested.
      networking.interfaces = lib.mkForce { };
      # The driver keeps agetty off its serial line; the setup must hand
      # ttyS0 to its getty once it is done, so this check wants it back.
      systemd.services."serial-getty@ttyS0".enable = lib.mkForce true;
      # A test VM leaves ttyS0 to the driver (nix/console-setup.nix); this
      # check drives the setup there, as the shipped image offers it.
      services.velstra.consoleSetup.consoles = [
        "tty1"
        "ttyS0"
      ];
      # Hang the boot stage where the check asks for it, and do not wait the
      # shipped ten minutes for its end.
      services.velstra.bootTimeoutSec = 120;
      systemd.services.sentinel-boot.script = lib.mkBefore ''
        if [ -e /var/lib/sentinel/hang-at-boot ]; then sleep infinity; fi
      '';
      virtualisation = {
        vlans = [
          1
          2
        ];
        directBoot.enable = false;
        mountHostNixStore = false;
        useEFIBoot = true;
        memorySize = 2048;
        fileSystems = lib.mkVMOverride { };
      };
    };
    mgmt = client {
      address = "192.0.2.2";
      vlan = 1;
      extra = lib.optionalAttrs dhcp {
        services.dnsmasq = {
          enable = true;
          resolveLocalQueries = false;
          settings = {
            port = 0;
            interface = "eth1";
            bind-interfaces = true;
            dhcp-range = [ "192.0.2.50,192.0.2.99,255.255.255.0,12h" ];
          };
        };
      };
    };
    outside = client {
      address = "198.51.100.2";
      vlan = 2;
      route = {
        address = "192.0.2.0";
        prefixLength = 24;
        via = "198.51.100.1";
      };
    };
  };
  testScript =
    { nodes, ... }:
    ''
      import json
      import os
      import re
      import shlex
      import subprocess
      import tempfile

      os.environ["PATH"] = "${tools}:" + os.environ["PATH"]
      work = tempfile.mkdtemp()
      factory_image = "${nodes.fw.system.build.finalImageSigned}/${nodes.fw.image.filePath}"
      factory_config = "${nodes.fw.services.velstra.appliance}"
      saved = "/var/lib/sentinel/appliance.toml"
      qemu_img = "${nodes.fw.virtualisation.qemu.package}/bin/qemu-img"
      password = "${password}"
      dhcp = ${if dhcp then "True" else "False"}

      failures = []
      def check(name, ok, detail=""):
          print(("PASS " if ok else "FAIL ") + name + ("" if ok else ": " + str(detail)[-3000:]), flush=True)
          if not ok:
              failures.append(name)

      def fresh_disk(name, medium=None):
          disk = os.path.join(work, name + ".qcow2")
          subprocess.run([qemu_img, "create", "-f", "qcow2", "-b", factory_image, "-F", "raw", disk], check=True)
          subprocess.run([qemu_img, "resize", disk, "16G"], check=True)
          os.environ["NIX_DISK_IMAGE"] = disk
          os.environ["QEMU_OPTS"] = "" if medium is None else f"-drive file={medium},format=raw,if=virtio,readonly=on"

      def unit(name, *props):
          out = fw.succeed(f"systemctl show {name} " + " ".join("-p " + p for p in props))
          return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)

      def never_started(name):
          return unit(name, "ExecMainStartTimestampMonotonic")["ExecMainStartTimestampMonotonic"] == "0"

      def eventually(command, timeout=60):
          return fw.execute(f"timeout {timeout} sh -c " + shlex.quote(f"until {command}; do sleep 1; done"))[0] == 0

      def settled(name):
          """The unit's state once a pending automatic restart has been decided."""
          eventually(f"test \"$(systemctl show -p ActiveState --value {name})\" != activating", timeout=30)
          return unit(name, "ActiveState", "Result")

      def is_factory():
          return fw.execute(f"cmp -s {factory_config} {saved}")[0] == 0

      def console(text, timeout=120):
          fw.wait_for_console_text(text, timeout=timeout)

      def answer(question, reply):
          console(re.escape(question))
          fw.send_console(reply + "\n")

      def tcp_open(node, host, port):
          return node.execute(f"timeout 5 bash -c '</dev/tcp/{host}/{port}'")[0] == 0

      def ssh_password(node, host):
          return node.execute(
              "setsid -w env DISPLAY=fixture SSH_ASKPASS_REQUIRE=force SSH_ASKPASS=${askpass} "
              "ssh -n -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 "
              "-o NumberOfPasswordPrompts=1 -o PubkeyAuthentication=no -o PreferredAuthentications=password "
              f"admin@{host} id -un 2>&1")

      # fw is started below, once its disk is chosen.
      mgmt.start()
      outside.start()
      mgmt.wait_for_unit("multi-user.target")
      outside.wait_for_unit("multi-user.target")
      mgmt.wait_until_succeeds("ip -4 address show dev eth1 | grep -q 192.0.2.2/24")
      outside.wait_until_succeeds("ip -4 address show dev eth1 | grep -q 198.51.100.2/24")

      try:
          # ── a factory box: no seed, nothing saved ──────────────────────────
          fresh_disk("factory")
          fw.start()
          fw.wait_for_unit("sentinel-boot.service", timeout=300)
          fw.wait_until_succeeds("systemctl is-active sentinel-console-setup@ttyS0.service", timeout=120)
          fw.wait_until_succeeds("systemctl is-active sentinel-console-setup@tty1.service", timeout=60)
          check("factory: the configuration is the factory default", is_factory())
          shown = fw.succeed("sentinel show system")
          check("factory: without a seed nothing speaks of a refused one", "refused" not in shown, shown)
          check("factory: tty1's getty stays away while the setup asks there",
                never_started("getty@tty1.service"), unit("getty@tty1.service", "ActiveState", "SubState"))
          addresses = fw.succeed("ip -o address show scope global").strip()
          check("factory: no address on any NIC before the setup saved", addresses == "", addresses)
          listening = fw.succeed("ss -Hltnu").strip()
          bound = [line for line in listening.splitlines()
                   if not re.search(r"\s(127\.\d+\.\d+\.\d+|\[::1\]|0\.0\.0\.0|\*|\[::\])(%\S+)?:\d+\s", line)]
          check("factory: nothing is bound to a network address", bound == [], listening)
          check("factory: nothing reaches the box", not tcp_open(mgmt, "192.0.2.1", 22))

          # ── Ctrl-C saves nothing and starts again ─────────────────────────
          console(r"Sentinel first-boot setup \(console ttyS0\)")
          answer("Administrator username [admin]:", "admin")
          console(re.escape("Password for admin"))
          fw.send_console("\x03")
          console(r"Cancelled\. Nothing was saved\. Starting again\.")
          console(r"Sentinel first-boot setup \(console ttyS0\)")
          check("Ctrl-C: the configuration is still the factory default", is_factory())

          # ── a closed console or a dead setup comes back ───────────────────
          def restarts():
              return int(unit("sentinel-console-setup@ttyS0.service", "NRestarts")["NRestarts"])
          console(re.escape("Administrator username [admin]:"))
          before_restarts = restarts()
          fw.send_console("\x04")
          console(r"Sentinel first-boot setup \(console ttyS0\)", timeout=60)
          check("Ctrl-D: the setup comes back on the console", restarts() == before_restarts + 1,
                (before_restarts, restarts()))
          console(re.escape("Administrator username [admin]:"))
          fw.succeed("systemctl kill --signal=SIGHUP sentinel-console-setup@ttyS0.service")
          console(r"Sentinel first-boot setup \(console ttyS0\)", timeout=60)
          check("hang-up: the setup comes back on the console", restarts() == before_restarts + 2,
                (before_restarts, restarts()))
          check("meanwhile: ttyS0's getty never started", never_started("serial-getty@ttyS0.service"),
                unit("serial-getty@ttyS0.service", "ActiveState", "SubState"))
          check("meanwhile: still the factory default", is_factory())

          # ── begun on tty1, completed on ttyS0 ─────────────────────────────
          fw.send_chars("operator\n")
          answer("Administrator username [admin]:", "")
          console(re.escape("Password for admin"))
          fw.send_console("short\n")
          answer("Repeat the password:", "short")
          console(r"the password must be at least 8 characters")
          console(re.escape("Password for admin"))
          fw.send_console(password + "\n")
          answer("Repeat the password:", password)
          console(r"\[\d\] eth1 ")
          answer("Management interface (number or name) [1]:", "eth1")
          answer("Address for eth1", "192.0.2.300/24")
          console(r"Address for eth1")
          if dhcp:
              fw.send_console("dhcp\n")
          else:
              fw.send_console("192.0.2.1/24\n")
              answer("Default gateway (Enter for none):", "")
          console(r"administrator  admin \(password set, not shown\)")
          before = len(fw.get_console_log())
          answer("Save and apply this configuration? [Y/n]:", "y")
          console(r"Setup complete: the configuration is saved and applied\.", timeout=180)
          console(r"Certificate  SHA-256 [0-9A-F:]{95}", timeout=60)
          shown = fw.get_console_log()[before:]
          check("setup: the password never reached the console", password not in shown, shown)
          url = re.search(r"https://(192\.0\.2\.\d+):8443/", shown)
          mgmt_ip = url.group(1) if url else ""
          check("setup: the URL to open is printed", mgmt_ip != "", shown)
          if dhcp:
              leased = fw.succeed("ip -4 -o address show dev eth1 scope global").split()
              lease = leased[3].split("/")[0] if len(leased) > 3 else ""
              in_range = re.fullmatch(r"192\.0\.2\.([5-9]\d)", lease) is not None
              check("dhcp: the box took a lease from the management segment's server", in_range, leased)
              check("dhcp: the URL printed is the leased address", mgmt_ip == lease, (mgmt_ip, lease))
          else:
              check("static: the URL printed is the static address", mgmt_ip == "192.0.2.1", mgmt_ip)
          found = re.search(r"SHA-256 ([0-9A-F:]{95})", shown)
          printed = found.group(1) if found else ""

          check("setup: the configuration was saved", not is_factory())
          text = fw.succeed(f"cat {saved}")
          check("setup: the password is stored hashed only", password not in text, text)
          check("loser: tty1 shows a login prompt without a reboot",
                eventually("systemctl is-active -q getty@tty1.service"),
                unit("getty@tty1.service", "ActiveState", "SubState"))
          check("winner: ttyS0 shows a login prompt without a reboot",
                eventually("systemctl is-active -q serial-getty@ttyS0.service"),
                unit("serial-getty@ttyS0.service", "ActiveState", "SubState"))
          for console_name in ("tty1", "ttyS0"):
              state = settled(f"sentinel-console-setup@{console_name}.service")
              check(f"race: the setup on {console_name} ended and stays ended",
                    state == {"ActiveState": "inactive", "Result": "success"}, state)
          journal = fw.succeed("journalctl -b --no-pager -o cat -t sentinel-console-setup")
          check("race: the journal says which console finished and that tty1 stood down",
                "first-boot setup completed on ttyS0" in journal
                and "tty1: stopped asking, a configuration was saved elsewhere" in journal, journal)
          check("setup: neither setup unit failed",
                fw.succeed("systemctl --failed --plain --no-legend --no-pager").strip() == "",
                fw.succeed("systemctl --failed --plain --no-legend --no-pager"))

          # ── the management zone reaches SSH and the web console ───────────
          body = json.dumps({"username": "admin", "password": password})
          status = mgmt.succeed("curl -ksS --max-time 20 -o /dev/null -w '%{http_code}' -X POST "
                                "-H 'Content-Type: application/json' --data " + shlex.quote(body)
                                + " https://" + mgmt_ip + ":8443/api/v1/login").strip()
          check("mgmt: the administrator signs in to the API on the printed address", status == "200", status)
          served = mgmt.succeed(f"openssl s_client -connect {mgmt_ip}:8443 </dev/null 2>/dev/null"
                                " | openssl x509 -noout -fingerprint -sha256").strip().split("=", 1)[1]
          check("mgmt: the certificate served is the one whose fingerprint was printed",
                served == printed, (served, printed))
          status, who = ssh_password(mgmt, mgmt_ip)
          check("mgmt: the same password signs in over SSH", status == 0 and who.strip().endswith("admin"), who)

          # ── another zone does not ─────────────────────────────────────────
          fw.succeed("printf '%s\\n' "
                     "'set interface eth2 zone lab' "
                     "'set interface eth2 address 198.51.100.1/24' "
                     "'set firewall zone lab default-action drop' "
                     "'set firewall rule lab-ping from lab' "
                     "'set firewall rule lab-ping to firewall' "
                     "'set firewall rule lab-ping proto icmp' "
                     "'set firewall rule lab-ping action accept' "
                     "commit save exit | sentinel configure 2>&1")
          reached = outside.execute("ping -c 1 -W 3 198.51.100.1")[0] == 0
          for _ in range(10):
              if reached:
                  break
              outside.sleep(1)
              reached = outside.execute("ping -c 1 -W 3 198.51.100.1")[0] == 0
          check("lab: the other zone reaches the box (control)", reached)
          for host in ("198.51.100.1", mgmt_ip):
              for port in (22, 8443):
                  check(f"lab: {host}:{port} is not reachable from the other zone",
                        not tcp_open(outside, host, port))

          # ── a reboot does not ask again ───────────────────────────────────
          kept = fw.succeed(f"sha256sum {saved}")
          fw.shutdown()
          fw.start()
          fw.wait_for_unit("sentinel-boot.service", timeout=300)
          fw.wait_for_unit("getty@tty1.service", timeout=120)
          fw.wait_for_unit("serial-getty@ttyS0.service", timeout=120)
          for console_name in ("ttyS0", "tty1"):
              check(f"reboot: the setup is not offered on {console_name}",
                    never_started(f"sentinel-console-setup@{console_name}.service"),
                    unit(f"sentinel-console-setup@{console_name}.service", "ActiveState", "SubState", "Result"))
          check("reboot: the saved configuration is unchanged", fw.succeed(f"sha256sum {saved}") == kept)
          fw.wait_until_succeeds("ss -Hltn 'sport = :8443' | grep -q LISTEN", timeout=60)
          if dhcp:
              fw.wait_until_succeeds("ip -4 -o address show dev eth1 scope global | grep -q 192.0.2.", timeout=60)
              mgmt_ip = fw.succeed("ip -4 -o address show dev eth1 scope global").split()[3].split("/")[0]
          check("reboot: the web console answers on the saved address",
                tcp_open(mgmt, mgmt_ip, 8443))

          # ── a boot stage that hangs does not withhold the login prompt ────
          if not dhcp:
              # A blessed image: a failed boot is not retried under the check.
              check("hang: the image is blessed", eventually("test -e /boot/EFI/Linux/sentinel-a.efi", timeout=120))
              fw.succeed("touch /var/lib/sentinel/hang-at-boot")
              fw.shutdown()
              fw.start()
              fw.wait_until_succeeds("systemctl show -p SubState --value sentinel-boot.service | grep -qx start",
                                     timeout=60)
              check("hang: the boot is waiting for sentinel-boot",
                    unit("network.target", "ActiveState")["ActiveState"] == "inactive")
              fw.succeed("systemctl start --no-block getty@tty2.service")
              for number in ("1", "2"):
                  fw.wait_until_tty_matches(number, "login:", timeout=240)
              check("hang: tty1 and tty2 show a login prompt", True)
              # The driver sees a line once it has ended: Enter ends the prompt's.
              for _ in range(30):
                  fw.send_console("\n")
                  fw.sleep(2)
                  if "login:" in fw.get_console_log():
                      break
              check("hang: ttyS0 shows a login prompt", "login:" in fw.get_console_log(), fw.get_console_log())
              state = unit("sentinel-boot.service", "ActiveState", "Result")
              check("hang: the start timeout ended sentinel-boot",
                    state == {"ActiveState": "failed", "Result": "timeout"}, state)
              check("hang: the boot goes on to its health verdict",
                    eventually("systemctl is-active -q multi-user.target", timeout=120))
              for name in ("velstra.service", "sshd.service"):
                  check(f"hang: {name} does not run without it", never_started(name), unit(name, "ActiveState"))
              check("hang: nothing reaches the box", not tcp_open(mgmt, mgmt_ip, 22))
              check("hang: the saved configuration is unchanged", fw.succeed(f"sha256sum {saved}") == kept)
              fw.succeed("rm /var/lib/sentinel/hang-at-boot")
              fw.shutdown()
              fw.start()
              fw.wait_for_unit("sentinel-boot.service", timeout=300)
              check("after a hang: the saved configuration is unchanged", fw.succeed(f"sha256sum {saved}") == kept)
              fw.wait_until_succeeds("ss -Hltn 'sport = :8443' | grep -q LISTEN", timeout=120)
              check("after a hang: the web console answers again", tcp_open(mgmt, mgmt_ip, 8443))
          fw.shutdown()

          # ── a seeded first boot never offers it ───────────────────────────
          fresh_disk("seeded", medium="${noCloud}")
          fw.start()
          fw.wait_for_unit("sentinel-boot.service", timeout=300)
          fw.wait_for_unit("getty@tty1.service", timeout=120)
          boot_log = fw.succeed("journalctl -b -u sentinel-boot.service --no-pager -o cat")
          check("seeded: the seed medium was imported",
                "imported the first-boot configuration" in boot_log and not is_factory(), boot_log)
          for console_name in ("ttyS0", "tty1"):
              check(f"seeded: the setup is not offered on {console_name}",
                    never_started(f"sentinel-console-setup@{console_name}.service"),
                    unit(f"sentinel-console-setup@{console_name}.service", "ActiveState", "SubState", "Result"))
      except Exception as error:
          check("the assessment ran to the end", False, repr(error))
      assert not failures, "failed: " + ", ".join(failures)
    '';
}
