# `hw-id` name binding on the real verity/UKI image, booted the way a cloud or
# a multi-port box boots it (P0-1 of the 2026-11-27 audit).
#
# Q35 + UEFI (OVMF), four virtio NICs behind PCIe root ports, and a seeded
# configuration that binds eth0..eth3 to the NICs by MAC in REVERSE port order.
# The shipped image names NICs predictably (enp1s0, ...), so not one configured
# name matches a name the kernel or udev gave. Before the fix sentinel-boot
# wrote the `.link` units into /run after udev coldplug had already named every
# NIC: nothing was renamed, boot health found "configured physical interfaces
# are missing" and the counted boot was retried until the UKI's tries were
# spent.
#
# `naming = "kernel"` boots with net.ifnames=0, so the kernel's own eth0..eth3
# are the names in use and the reversed binding is a pair of swaps: every
# target is held by another bound NIC. The ordinary VM checks run that way and
# never named a NIC away from its kernel name.
#
# Both variants check, on the first boot AND after a reboot: every name sits on
# its MAC, the addresses are on the right card, the boot was blessed without
# a retry, and boot health passed.
{
  pkgs,
  self,
  seedImage,
  naming ? "predictable",
}:
let
  lib = pkgs.lib;
  # Port order: mgmt (user networking, DHCP), then three isolated ports.
  macs = [
    "52:54:00:5e:00:01"
    "52:54:00:5e:00:02"
    "52:54:00:5e:00:03"
    "52:54:00:5e:00:04"
  ];
  mac = n: builtins.elemAt macs n;
  # Reverse binding: eth0 is the LAST port, eth3 the first (mgmt) port.
  bound = [
    { name = "eth0"; hw = mac 3; zone = "lan"; address = "192.168.10.1/24"; }
    { name = "eth1"; hw = mac 2; zone = "dmz"; address = "192.168.20.1/24"; }
    { name = "eth2"; hw = mac 1; zone = "wan"; address = "192.168.30.1/24"; }
    { name = "eth3"; hw = mac 0; zone = "mgmt"; address = "dhcp"; }
  ];
  clientKey = pkgs.runCommand "hwid-client-key" { nativeBuildInputs = [ pkgs.openssh ]; } ''
    mkdir $out
    ssh-keygen -q -t ed25519 -N "" -C hwid-client -f $out/id_ed25519
  '';
  interfaces = lib.concatMapStrings (i: ''

    [[interface]]
    name = "${i.name}"
    hw-id = "${i.hw}"
    zone = "${i.zone}"
    address = "${i.address}"
  '') bound;
  seedConfig = pkgs.runCommand "hwid-appliance.toml" { } ''
    key=$(cat ${clientKey}/id_ed25519.pub)
    cat > $out <<EOF
    [system]
    hostname = "hwid-fw"

    [[system.group]]
    name = "admins"
    permission = "read-write"

    [[system.login]]
    username = "admin"
    group = "admins"
    ssh-key = ["$key"]

    [zone.mgmt]
    default_action = "drop"

    [zone.lan]
    default_action = "drop"

    [zone.dmz]
    default_action = "drop"

    [zone.wan]
    default_action = "drop"

    [zone.firewall]
    local = true
    ${interfaces}
    [[rule]]
    name = "mgmt-dhcp"
    from = "mgmt"
    proto = "udp"
    port = "68"
    action = "accept"

    [[rule]]
    name = "mgmt-ssh"
    from = "mgmt"
    to = "firewall"
    proto = "tcp"
    port = "22"
    action = "accept"

    [services.ssh]
    enable = true
    EOF
  '';
  # One PCIe root port per NIC, as a cloud's Q35 guest has them.
  nic = n: netdev: [
    "-device pcie-root-port,id=rp${toString n},chassis=${toString n},slot=${toString n}"
    "-device virtio-net-pci,bus=rp${toString n},netdev=${netdev},mac=${mac (n - 1)}"
  ];
  tools = lib.makeBinPath [
    pkgs.util-linux
    pkgs.coreutils
  ];
in
assert lib.elem naming [ "predictable" "kernel" ];
pkgs.testers.runNixOSTest {
  name = "sentinel-hwid-boot-${naming}";
  globalTimeout = 1500;
  nodes.machine = {
    imports = [
      self.nixosModules.sentinel
      ./image.nix
      ./security-backports.nix
    ];
    system.name = "machine";
    services.velstra.interface = lib.mkForce "eth0";
    # The image as shipped names NICs predictably. The VM framework turns that
    # off for every other check (net.ifnames=0 on the UKI's command line).
    networking.usePredictableInterfaceNames = lib.mkForce (naming == "predictable");
    virtualisation = {
      directBoot.enable = false;
      mountHostNixStore = false;
      useEFIBoot = true;
      memorySize = 2048;
      fileSystems = lib.mkVMOverride { };
      # No framework NICs: their initrd udev rules would name the cards.
      vlans = [ ];
      qemu.options = [ "-machine q35" ];
      qemu.networkingOptions = lib.mkForce (
        nic 1 "user.0"
        ++ [ ''-netdev user,id=user.0,"$QEMU_NET_OPTS"'' ]
        ++ lib.concatMap (n: nic n "iso${toString n}" ++ [ "-netdev user,id=iso${toString n},restrict=on" ]) [ 2 3 4 ]
      );
    };
  };
  testScript =
    { nodes, ... }:
    ''
      import json
      import os
      import subprocess
      import tempfile

      os.environ["PATH"] = "${tools}:" + os.environ["PATH"]
      work = tempfile.mkdtemp()
      factory = "${nodes.machine.system.build.finalImageSigned}/${nodes.machine.image.filePath}"
      seeded = os.path.join(work, "seeded.raw")
      subprocess.run(["${seedImage}/bin/sentinel-seed-image", "--image", factory,
                      "--config", "${seedConfig}", "--output", seeded], check=True)
      overlay = os.path.join(work, "appliance.qcow2")
      qemu_img = "${nodes.machine.virtualisation.qemu.package}/bin/qemu-img"
      subprocess.run([qemu_img, "create", "-f", "qcow2", "-b", seeded, "-F", "raw", overlay], check=True)
      subprocess.run([qemu_img, "resize", overlay, "16G"], check=True)
      os.environ["NIX_DISK_IMAGE"] = overlay

      bound = json.loads('${builtins.toJSON bound}')
      failures = []
      def check(name, ok, detail=""):
          print(("PASS " if ok else "FAIL ") + name + ("" if ok else ": " + str(detail)[-3000:]), flush=True)
          if not ok:
              failures.append(name)

      def assess(boot):
          # The verdict that blesses (or retries) this boot. A failed verdict
          # reboots the guest, which the driver's -no-reboot turns into a
          # power-off, so read everything before asking for it.
          machine.wait_for_unit("sentinel-boot.service", timeout=300)
          links = {l["ifname"]: l for l in json.loads(machine.succeed("ip -j link show"))}
          print(f"BOOT{boot} links: " + ", ".join(f"{n}={l.get('address')}" for n, l in sorted(links.items())), flush=True)
          print(machine.execute("journalctl -b -u sentinel-boot.service --no-pager -o cat | tail -n 40")[1], flush=True)
          for i in bound:
              check(f"boot {boot}: {i['name']} is the NIC with hw-id {i['hw']}",
                    links.get(i["name"], {}).get("address") == i["hw"], links.get(i["name"]))
          stray = sorted(n for n in links if n.startswith(("enp", "ens", "nic")))
          check(f"boot {boot}: no bound NIC kept another name", stray == [], stray)
          if boot > 1:
              # A blessed entry is not a counted boot, so nothing pulls the
              # verdict in: ask for the same unit by hand (no retry can follow).
              machine.execute("systemctl start velstra-boot-verify.service")
          verdict = machine.execute(
              "timeout 200 sh -c 'until s=$(systemctl show velstra-boot-verify.service -p ActiveState --value);"
              " [ \"$s\" = active ] || [ \"$s\" = failed ]; do sleep 1; done; echo $s'")[1].strip()
          check(f"boot {boot}: boot health passed", verdict == "active",
                machine.execute("journalctl -b -u velstra-boot-verify.service --no-pager -o cat")[1])
          for i in bound:
              if i["address"] != "dhcp":
                  addresses = machine.succeed(f"ip -j address show dev {i['name']} || echo []")
                  local = [a["local"] for l in json.loads(addresses) for a in l.get("addr_info", [])]
                  check(f"boot {boot}: {i['address']} is on {i['name']}", i["address"].split("/")[0] in local, local)
          blessed = machine.execute("timeout 120 sh -c 'until test -e /boot/EFI/Linux/sentinel-a.efi; do sleep 2; done'")[0] == 0
          boots = machine.succeed("journalctl --list-boots --no-pager -q | wc -l").strip()
          # Only the first boot is counted; later ones start the blessed entry.
          check(f"boot {boot}: blessed without a retry", blessed and (boot > 1 or boots == "1"),
                machine.execute("ls /boot/EFI/Linux; journalctl --list-boots --no-pager")[1])
          failed = machine.succeed("systemctl --failed --plain --no-legend --no-pager").strip()
          check(f"boot {boot}: no failed unit", failed == "", failed)

      machine.start()
      try:
          assess(1)
          machine.shutdown()
          machine.start()
          assess(2)
      except Exception as error:  # a reboot loop powers the guest off mid-check
          check("the guest stayed up for the assessment", False, repr(error))
      assert not failures, "failed: " + ", ".join(failures)
    '';
}
