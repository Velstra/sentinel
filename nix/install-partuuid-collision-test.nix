# The installer writes the running medium's own sealed PARTUUIDs onto the
# target, and the medium's systemd-veritysetup@usr.service is BindsTo= their
# by-partuuid device units. A colliding partition the kernel drops and re-adds
# within moments makes systemd see that unit as dead and stop the verity
# service (seen in CI as a flaky install-boot-luks). Real installs onto blank
# disks, then re-installs onto the same disks: no colliding partition of the
# target may be removed, and the verity service must stay the same invocation.
{ pkgs, self }:
let
  lib = pkgs.lib;
in
pkgs.testers.runNixOSTest {
  name = "qa-install-partuuid-collision";
  globalTimeout = 1200;
  nodes.installer = {
    imports = [ self.nixosModules.sentinel (self.outPath + "/nix/image.nix") ];
    velstra.appliance.imageVersion = "2.0.0-qa-install-boot";
    services.velstra.interface = lib.mkForce "eth0";
    services.velstra.appliance = lib.mkForce (pkgs.writeText "collision.toml" ''
      [system]
      hostname = "collision-fw"
      [[interface]]
      name = "eth0"
      address = "dhcp"
      zone = "wan"
    '');
    virtualisation = {
      directBoot.enable = false;
      mountHostNixStore = false;
      useEFIBoot = true;
      memorySize = 2048;
      fileSystems = lib.mkVMOverride { };
      emptyDiskImages = [ 8000 8000 8000 ];
    };
  };
  testScript = { nodes, ... }: ''
    import json
    import os
    import subprocess
    import tempfile

    temporary = tempfile.TemporaryDirectory()
    source_disk = os.path.join(temporary.name, "source.qcow2")
    qemu_img = "${nodes.installer.virtualisation.qemu.package}/bin/qemu-img"
    image = "${nodes.installer.system.build.finalImageSigned}/${nodes.installer.image.filePath}"
    subprocess.run([qemu_img, "create", "-f", "qcow2", "-b", image, "-F", "raw", source_disk], check=True)
    subprocess.run([qemu_img, "resize", source_disk, "16G"], check=True)
    os.environ["NIX_DISK_IMAGE"] = source_disk
    installer.start()
    installer.wait_for_unit("systemd-bless-boot.service")

    verity = "systemd-veritysetup@usr.service"
    def verity_state():
        return installer.succeed(f"systemctl show -p ActiveState,InvocationID --value {verity}").split()
    before = verity_state()
    assert before[0] == "active", before
    installer.succeed("systemd-run --unit=qa-udev-mon sh -c 'exec udevadm monitor --kernel --subsystem-match=block > /run/udev-kernel.log'")
    installer.wait_until_succeeds("test -s /run/udev-kernel.log", timeout=10)
    # The source ESP is an idle-expiring automount whose FAT dirty flag differs
    # while mounted: hold it mounted so every clone compares against one state.
    installer.succeed("systemd-run --unit=qa-esp-hold -p WorkingDirectory=/boot sleep infinity")
    installer.wait_until_succeeds("findmnt -no SOURCE /boot | grep -x /dev/vda1", timeout=30)

    def removed_since(offset):
        log = installer.succeed("cat /run/udev-kernel.log")[offset:]
        return sorted({line.split()[-2].rsplit("/", 1)[-1] for line in log.splitlines()
                       if line.startswith("KERNEL[") and " remove " in line})

    observations = []
    for kind in ("blank", "re-install"):
        for disk in ("vdb", "vdc", "vdd"):
            installer.succeed("udevadm settle")
            offset = len(installer.succeed("cat /run/udev-kernel.log"))
            code, output = installer.execute(f"sentinel install /dev/{disk} --commit 2>&1")
            installer.succeed("udevadm settle; sleep 1; udevadm settle")
            removed = removed_since(offset)
            state = verity_state()
            observation = {"target": disk, "kind": kind, "exit": code, "removed": removed, "verity": state}
            observations.append(observation)
            print("PARTUUID_COLLISION " + json.dumps(observation), flush=True)
            assert code == 0, output[-2000:]
            colliding = [name for name in removed if name in {f"{disk}{n}" for n in range(1, 6)}]
            assert not colliding, f"{kind} install onto {disk} removed colliding partitions {colliding}"
            assert state == before, f"{verity} changed from {before} to {state} during the {kind} install onto {disk}"
            for n in range(1, 6):
                installer.succeed(f"cmp /dev/vda{n} /dev/{disk}{n}")

    os.makedirs(os.environ["out"], exist_ok=True)
    with open(os.path.join(os.environ["out"], "partuuid-collision.json"), "w") as result:
        json.dump(observations, result, indent=2)
  '';
}
