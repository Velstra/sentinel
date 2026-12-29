# First-boot bootstrap from a LOCAL seed medium (audit 2026-11-27 §2.3), on the
# real verity/UKI factory image, unseeded, booted Q35 + UEFI as a cloud does.
#
# `medium = "nocloud"`: a vfat disk labelled CIDATA carrying appliance.toml.
#   First a medium whose document is refused (an unknown key): the box must
#   stay on its factory default and say why in the journal, in the console
#   setup, above a login prompt and in `show system`, after a reboot too and
#   until a configuration is committed. The same for a document that does not
#   parse, whose secret must appear in none of them. Then, on a fresh disk, a
#   valid document: it must be the saved configuration (0640 root:wheel), its
#   key must log in over the network, and nothing speaks of a refusal.
# `medium = "configdrive"`: an iso9660 CD-ROM labelled config-2 carrying only
#   OpenStack metadata (meta_data.json with a public key and a hostname, plus
#   cloud-init user_data that is not ours). The box must build its minimal
#   configuration from it and be reachable over SSH with that key.
#
# Both: the counted boot is blessed, nothing failed, and a reboot with the
# medium still attached changes nothing — not even an operator's later edit.
# SSH is checked from the test driver through QEMU's port forward, so the
# path is the NIC, DHCP and the firewall, not a loopback shortcut.
{
  pkgs,
  self,
  medium ? "nocloud",
}:
let
  lib = pkgs.lib;
  mac = "52:54:00:5e:00:01";
  sshPort = 2222;
  clientKey = pkgs.runCommand "cidata-client-key" { nativeBuildInputs = [ pkgs.openssh ]; } ''
    mkdir $out
    ssh-keygen -q -t ed25519 -N "" -C cidata-client -f $out/id_ed25519
  '';
  document = extra: pkgs.runCommand "cidata-appliance.toml" { } ''
    key=$(cat ${clientKey}/id_ed25519.pub)
    cat > $out <<EOF
    [system]
    hostname = "cidata-fw"

    [[system.group]]
    name = "admins"
    permission = "read-write"

    [[system.login]]
    username = "admin"
    group = "admins"
    ssh-key = ["$key"]

    [zone.mgmt]
    default_action = "drop"

    [zone.firewall]
    local = true

    [[interface]]
    name = "enp1s0"
    hw-id = "${mac}"
    zone = "mgmt"
    address = "dhcp"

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
    ${extra}
    EOF
  '';
  noCloud = name: doc: pkgs.runCommand name { nativeBuildInputs = [ pkgs.dosfstools pkgs.mtools ]; } ''
    mkfs.vfat -n CIDATA -C $out 4096
    mcopy -i $out ${doc} ::/appliance.toml
  '';
  metaData = pkgs.runCommand "meta_data.json" { nativeBuildInputs = [ pkgs.jq ]; } ''
    jq -n --arg key "$(cat ${clientKey}/id_ed25519.pub)" \
      '{uuid: "4b6f6c8e-0000-4000-8000-000000000001", hostname: "edge-1.novalocal",
        name: "edge-1", public_keys: {ops: $key}}' > $out
  '';
  configDrive = pkgs.runCommand "config-2.iso" { nativeBuildInputs = [ pkgs.cdrkit ]; } ''
    mkdir -p drive/openstack/latest
    cp ${metaData} drive/openstack/latest/meta_data.json
    printf '#cloud-config\nusers: []\n' > drive/openstack/latest/user_data
    genisoimage -quiet -o $out -V config-2 -r -J drive
  '';
  refused = noCloud "cidata-refused.img" (document "[services.unknown-thing]\nenable = true");
  # The line that does not parse holds the secret (its closing quote is missing).
  secret = "never-on-a-console-0123456789abcdef";
  unparsable = noCloud "cidata-unparsable.img" (
    document "[system.config-sync]\nsecret = \"${secret}"
  );
  accepted = noCloud "cidata.img" (document "");
  tools = lib.makeBinPath [
    pkgs.coreutils
    pkgs.openssh
  ];
in
assert lib.elem medium [ "nocloud" "configdrive" ];
pkgs.testers.runNixOSTest {
  name = "sentinel-cidata-boot-${medium}";
  globalTimeout = 1800;
  # The node is the hwid-boot node, so both checks boot the same image.
  nodes.machine = {
    imports = [
      self.nixosModules.sentinel
      ./image.nix
      ./security-backports.nix
    ];
    system.name = "machine";
    services.velstra.interface = lib.mkForce "eth0";
    networking.usePredictableInterfaceNames = lib.mkForce true;
    virtualisation = {
      directBoot.enable = false;
      mountHostNixStore = false;
      useEFIBoot = true;
      memorySize = 2048;
      fileSystems = lib.mkVMOverride { };
      vlans = [ ];
      qemu.options = [ "-machine q35" ];
      qemu.networkingOptions = lib.mkForce [
        "-device pcie-root-port,id=rp1,chassis=1,slot=1"
        "-device virtio-net-pci,bus=rp1,netdev=user.0,mac=${mac}"
        ''-netdev user,id=user.0,"$QEMU_NET_OPTS"''
      ];
    };
  };
  testScript =
    { nodes, ... }:
    ''
      import hashlib
      import os
      import shutil
      import subprocess
      import tempfile

      os.environ["PATH"] = "${tools}:" + os.environ["PATH"]
      work = tempfile.mkdtemp()
      factory_image = "${nodes.machine.system.build.finalImageSigned}/${nodes.machine.image.filePath}"
      factory_config = "${nodes.machine.services.velstra.appliance}"
      saved = "/var/lib/sentinel/appliance.toml"
      qemu_img = "${nodes.machine.virtualisation.qemu.package}/bin/qemu-img"
      key = os.path.join(work, "id_ed25519")
      shutil.copyfile("${clientKey}/id_ed25519", key)
      os.chmod(key, 0o600)
      os.environ["QEMU_NET_OPTS"] = "hostfwd=tcp:127.0.0.1:${toString sshPort}-:22"

      failures = []
      def check(name, ok, detail=""):
          print(("PASS " if ok else "FAIL ") + name + ("" if ok else ": " + str(detail)[-3000:]), flush=True)
          if not ok:
              failures.append(name)

      def fresh_disk(name):
          disk = os.path.join(work, name + ".qcow2")
          subprocess.run([qemu_img, "create", "-f", "qcow2", "-b", factory_image, "-F", "raw", disk], check=True)
          subprocess.run([qemu_img, "resize", disk, "16G"], check=True)
          os.environ["NIX_DISK_IMAGE"] = disk

      def attach(path, cdrom):
          if cdrom:
              os.environ["QEMU_OPTS"] = (f"-drive file={path},media=cdrom,if=none,id=seed,readonly=on "
                                         "-device ide-cd,drive=seed,bus=ide.1")
          else:
              os.environ["QEMU_OPTS"] = f"-drive file={path},format=raw,if=virtio,readonly=on"

      def boot_log():
          return machine.succeed("journalctl -b -u sentinel-boot.service --no-pager -o cat")

      def healthy(label, counted=True):
          if not counted:
              # A blessed entry is not a counted boot, so nothing pulls the
              # verdict in: ask for the same unit by hand (no retry can follow).
              machine.execute("systemctl start velstra-boot-verify.service")
          verdict = machine.execute(
              "timeout 200 sh -c 'until s=$(systemctl show velstra-boot-verify.service -p ActiveState --value);"
              " [ \"$s\" = active ] || [ \"$s\" = failed ]; do sleep 1; done; echo $s'")[1].strip()
          check(f"{label}: boot health passed", verdict == "active",
                machine.execute("journalctl -b -u velstra-boot-verify.service --no-pager -o cat")[1])
          blessed = machine.execute("timeout 120 sh -c 'until test -e /boot/EFI/Linux/sentinel-a.efi; do sleep 2; done'")[0] == 0
          check(f"{label}: the counted boot is blessed", blessed, machine.execute("ls /boot/EFI/Linux")[1])
          failed = machine.succeed("systemctl --failed --plain --no-legend --no-pager").strip()
          check(f"{label}: no failed unit", failed == "", failed)

      def ssh_login(label):
          command = ["ssh", "-p", "${toString sshPort}", "-i", key, "-o", "BatchMode=yes",
                     "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                     "-o", "ConnectTimeout=5", "-o", "LogLevel=ERROR", "admin@127.0.0.1", "id", "-un"]
          who = ""
          for _ in range(60):
              result = subprocess.run(command, capture_output=True, text=True, timeout=30)
              who = result.stdout.strip() + result.stderr.strip()
              if result.returncode == 0 and result.stdout.strip() == "admin":
                  break
              machine.sleep(2)
          check(f"{label}: the medium's key logs in as admin over the network", who == "admin", who)

      def unchanged_on_reboot(label):
          machine.succeed(f"printf '\\n# operator note\\n' >> {saved}")
          before = machine.succeed(f"sha256sum {saved}")
          machine.shutdown()
          machine.start()
          machine.wait_for_unit("sentinel-boot.service", timeout=300)
          check(f"{label}: a reboot with the medium attached keeps the saved configuration",
                machine.succeed(f"sha256sum {saved}") == before, boot_log())
          check(f"{label}: nothing is imported over a saved configuration", "imported" not in boot_log(), boot_log())
          healthy(f"{label} reboot", counted=False)

      issue = "/run/issue.d/50-sentinel-seed.issue"

      def refusal_shown(label, reason):
          """The console setup on tty1, a login prompt and `show system` say it."""
          machine.wait_until_succeeds("systemctl is-active sentinel-console-setup@tty1.service", timeout=120)
          machine.wait_until_tty_matches("1", "Administrator username", timeout=60)
          setup = machine.get_tty_text("1")
          check(f"{label}: the console setup says that the seed was refused, where and why",
                "was refused:" in setup and "/appliance.toml:" in setup and reason in setup, setup)
          # No setup is offered on tty2, so its getty shows the login prompt.
          machine.wait_until_succeeds(f"test -e {issue}", timeout=60)
          machine.succeed("systemctl start getty@tty2.service")
          machine.wait_until_tty_matches("2", "refused(.|\n)*login:", timeout=60)
          prompt = machine.get_tty_text("2")
          check(f"{label}: so does the login prompt", "was refused:" in prompt and reason in prompt, prompt)
          shown = machine.succeed("sentinel show system")
          check(f"{label}: so does show system", "was refused: /dev/vd" in shown and reason in shown, shown)
          return setup + prompt + shown

      def refusal_gone(label):
          machine.succeed(f"timeout 60 sh -c 'while test -e {issue}; do sleep 1; done'")
          machine.succeed("systemctl start getty@tty2.service")
          machine.wait_until_tty_matches("2", "login:", timeout=60)
          # The commit has a prompt that was already there drawn again, below
          # the old text: getty clears no screen. So the last prompt counts,
          # with what stands between it and the one before.
          for _ in range(30):
              screen = machine.get_tty_text("2")
              above = screen.split("login:")[-2:-1]
              if above and "refused" not in above[0]:
                  break
              machine.sleep(1)
          check(f"{label}: the last login prompt speaks of no refusal",
                above != [] and "refused" not in above[0], screen)
          shown = machine.succeed("sentinel show system")
          check(f"{label}: show system speaks of no refusal", "refused" not in shown, shown)
          check(f"{label}: neither will the next login prompt", machine.execute(f"test -e {issue}")[0] != 0,
                machine.execute(f"cat {issue}")[1])

      try:
          if "${medium}" == "nocloud":
              fresh_disk("refused")
              attach("${refused}", cdrom=False)
              machine.start()
              machine.wait_for_unit("sentinel-boot.service", timeout=300)
              log = boot_log()
              check("refused: the box stays on its factory default",
                    machine.execute(f"cmp {factory_config} {saved}")[0] == 0, log)
              check("refused: the journal says the document was refused and why",
                    "was refused" in log and "unknown-thing" in log, log)
              refusal_shown("refused", "unknown-thing")
              machine.shutdown()
              machine.start()
              machine.wait_for_unit("sentinel-boot.service", timeout=300)
              refusal_shown("refused, after a reboot", "unknown-thing")
              machine.succeed("printf '%s\\n' 'set system hostname by-hand' commit exit"
                              " | sentinel configure 2>&1")
              check("refused: the commit is live", machine.succeed("hostname").strip() == "by-hand")
              refusal_gone("refused, after a commit")
              machine.shutdown()

              fresh_disk("unparsable")
              attach("${unparsable}", cdrom=False)
              machine.start()
              machine.wait_for_unit("sentinel-boot.service", timeout=300)
              said = boot_log() + refusal_shown("unparsable", "line ")
              check("unparsable: the secret on the bad line is shown nowhere", "${secret}" not in said, said)
              machine.shutdown()

              fresh_disk("accepted")
              attach("${accepted}", cdrom=False)
              machine.start()
              machine.wait_for_unit("sentinel-boot.service", timeout=300)
              log = boot_log()
              # The document is a host store path the guest does not have.
              expected = hashlib.sha256(open("${document ""}", "rb").read()).hexdigest()
              check("nocloud: the document is the saved configuration",
                    machine.succeed(f"sha256sum {saved}").split()[0] == expected, log)
              check("nocloud: the journal names the medium", "imported the first-boot configuration from /dev/vd" in log, log)
              mode = machine.succeed(f"stat -c '%a %U %G' {saved}").strip()
              check("nocloud: saved 0640 root:wheel", mode == "640 root wheel", mode)
              refusal_gone("nocloud")
              healthy("nocloud")
              ssh_login("nocloud")
              unchanged_on_reboot("nocloud")
          else:
              fresh_disk("configdrive")
              attach("${configDrive}", cdrom=True)
              machine.start()
              machine.wait_for_unit("sentinel-boot.service", timeout=300)
              log = boot_log()
              check("configdrive: the metadata route was taken",
                    "imported the first-boot configuration from /dev/sr0:/openstack/latest/meta_data.json" in log, log)
              text = machine.succeed(f"cat {saved}")
              check("configdrive: hostname and key come from meta_data.json",
                    'hostname = "edge-1"' in text and open("${clientKey}/id_ed25519.pub").read().strip() in text, text)
              check("configdrive: the first NIC is bound by its MAC", 'hw-id = "${mac}"' in text, text)
              check("configdrive: the box took the hostname", machine.succeed("hostname").strip() == "edge-1")
              healthy("configdrive")
              ssh_login("configdrive")
              unchanged_on_reboot("configdrive")
      except Exception as error:
          check("the guest stayed up for the assessment", False, repr(error))
      assert not failures, "failed: " + ", ".join(failures)
    '';
}
