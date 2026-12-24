# An update stays: image A saves a configuration, image B is written by the real
# updater, boots, passes the real health gate and is made permanent. `old` and
# `new` are the flakes the two images come from, so that the way from a released
# version can be tested as well.
{ pkgs, self, old ? self, new ? self }:
let
  lib = pkgs.lib;
  image = from: version: {
    imports = [ from.nixosModules.sentinel "${from}/nix/image.nix" ];
    velstra.appliance.imageVersion = version;
    services.velstra.interface = lib.mkForce "eth0";
    services.velstra.appliance = lib.mkForce (pkgs.writeText "keep-appliance.toml" ''
      [system]
      hostname = "keep-fw"
      [[interface]]
      name = "eth0"
      address = "dhcp"
      zone = "wan"
    '');
    networking.hosts."198.51.100.7" = [ "tracker.example.com" ];
    virtualisation = {
      directBoot.enable = false;
      mountHostNixStore = false;
      useEFIBoot = true;
      memorySize = 2048;
      fileSystems = lib.mkVMOverride { };
    };
  };
  # What an earlier version let a commit save and this one refuses.
  refused = pkgs.writeText "keep-refused.toml" ''

    [[rule]]
    name = "old-wide"
    from = "wan"
    to = "wan"
    source = "198.51.100.0/24"
    action = "accept"
    [protocols.bfd]
    auth-type = "simple"
    auth-key = "far-too-long-for-simple"
  '';
in pkgs.testers.runNixOSTest {
  name = "sentinel-boot-keep";
  globalTimeout = 1200;
  nodes = {
    candidate = {
      imports = [ (image new "2-qa-new") ];
      system.name = "candidate";
    };
    machine = { nodes, ... }: {
      imports = [ (image old "1-qa-old") ];
      system.name = "machine";
      virtualisation.qemu.options = [ "-device qemu-xhci,id=update-usb" ];
      environment.etc."qa-refused.toml".source = refused;
      environment.etc."qa-release-proof".source = pkgs.runCommand "qa-keep-release-proof"
        { nativeBuildInputs = [ pkgs.openssl ]; } ''
          mkdir -p $out
          # Disposable QA identity, never a production signing key.
          openssl genpkey -algorithm ed25519 -out qa-release.pem
          openssl pkey -in qa-release.pem -pubout -out $out/release-pub.pem
          sha256sum ${nodes.candidate.system.build.finalImageSigned}/${nodes.candidate.image.filePath} | cut -d ' ' -f1 > $out/candidate.raw.sha256
          openssl pkeyutl -sign -rawin -inkey qa-release.pem \
            -in $out/candidate.raw.sha256 -out $out/candidate.raw.sha256.sig
        '';
    };
  };
  testScript = { nodes, ... }: ''
    import os, subprocess, tempfile

    temporary = tempfile.TemporaryDirectory()
    overlay = os.path.join(temporary.name, "appliance.qcow2")
    donor = os.path.join(temporary.name, "candidate.qcow2")
    qemu_img = "${nodes.machine.virtualisation.qemu.package}/bin/qemu-img"
    for path, image in ((overlay, "${nodes.machine.system.build.finalImageSigned}/${nodes.machine.image.filePath}"),
                        (donor, "${nodes.candidate.system.build.finalImageSigned}/${nodes.candidate.image.filePath}")):
        subprocess.run([qemu_img, "create", "-f", "qcow2", "-b", image, "-F", "raw", path], check=True)
    os.environ["NIX_DISK_IMAGE"] = overlay
    saved = "/var/lib/sentinel/appliance.toml"

    def verdict():
        """What the image's own checker says, as an update from the console asks it."""
        return machine.execute("self=$(readlink -f $(command -v sentinel)); "
            "check=$(grep -aom1 '/nix/store/[a-z0-9]*-sentinel-readonly-boot-health' $self); "
            "$check --sentinel $self --timeout 5 2>&1")

    def configure(*lines):
        return " ".join(f"'{line}'" for line in lines + ("commit", "save", "exit"))

    machine.start(allow_reboot=True)
    machine.wait_for_unit("systemd-bless-boot.service")

    with subtest("the old image saves a rule that uses a DNS group"):
        rule = " ".join(f"'set firewall rule no-trackers {rest}'" for rest in
                        ("from wan", "action drop", "proto tcp", "port 443", "destination-group trackers"))
        machine.succeed("printf '%s\\n' 'set firewall group domain-group trackers domain tracker.example.com' "
                        f"{rule} commit save exit | sentinel configure")
        machine.succeed("grep -F 198.51.100.7/32 /run/sentinel/velstra.toml")
        status, said = verdict()
        print(f"OLD-CHECKER with the rule: exit {status}: {said.strip()}")
        machine.succeed(f"printf '%s\\n' {configure('delete firewall rule no-trackers')} | sentinel configure")
        status, said = verdict()
        print(f"OLD-CHECKER without the rule: exit {status}: {said.strip()}")
        assert status == 0, said
        machine.succeed(f"printf '%s\\n' {rule} commit save exit | sentinel configure")

    with subtest("the file also holds a rule and a key a commit refuses now"):
        machine.succeed(f"cat /etc/qa-refused.toml >> {saved}")
        machine.fail(f"sentinel config check {saved}")

    with subtest("the updater writes the new image from the command line"):
        added = machine.send_monitor_command(f"drive_add 0 if=none,id=candidate,format=qcow2,file={donor}")
        assert "Error" not in added, added
        added = machine.send_monitor_command("device_add usb-storage,bus=update-usb.0,drive=candidate,id=qa-update-stick")
        assert "Error" not in added, added
        machine.wait_until_succeeds("test -b /dev/sda3", timeout=30)
        machine.succeed("sentinel update --commit --allow-downgrade --pubkey file:/etc/qa-release-proof/release-pub.pem "
                        "--signature /etc/qa-release-proof/candidate.raw.sha256.sig /dev/sda >&2")
        machine.succeed("test -e /boot/EFI/Linux/sentinel-b+3.efi")
        kept = machine.succeed(f"sha256sum {saved}")
        machine.shutdown()

    with subtest("the new image boots that configuration and stays"):
        machine.start(allow_reboot=True)
        machine.wait_for_unit("systemd-bless-boot.service", timeout=300)
        machine.succeed("grep -Fx IMAGE_VERSION=2-qa-new /etc/os-release")
        machine.succeed("systemctl is-active velstra-boot-verify.service velstra.service wren.service")
        machine.succeed("test -e /boot/EFI/Linux/sentinel-b.efi")
        machine.succeed("grep -F 198.51.100.7/32 /run/sentinel/velstra.toml")
        assert machine.succeed(f"sha256sum {saved}") == kept
        shown = machine.succeed("sentinel show system 2>&1")
        for part in ("SAVED BFD KEYS THIS VERSION REFUSES", "SAVED RULES THIS VERSION REFUSES"):
            assert part in shown, shown
  '';
}
