# A power cut seconds after the first boot (release gate run 46071080430).
# The first-boot seed used to be a plain `cp` of the factory default. apply-
# boot's own atomic installs then flushed the directory, which journalled the
# new appliance.toml inode before its delayed-allocation data reached the
# disk, so a power cut in the following seconds left a zero-length file. That
# file was never seeded again, and every later boot failed to parse it:
# sentinel-boot exited 1 and took the data plane, Wren and SSH with it.
#
# 1. The exact scenario, deterministic: the first boot cuts its own power
#    (sysrq b: no sync, no unmount) the instant the seed stage has finished,
#    then the second boot must come up healthy on the factory default.
# 2. The on-disk state an affected box already has (an empty saved file) is
#    repaired on the next boot.
# 3. A saved configuration is never re-seeded.
{ pkgs, self }:
let
  crashParam = "sentinel.qa-power-cut-after-seed";
in
pkgs.testers.runNixOSTest {
  name = "sentinel-seed-crash";
  globalTimeout = 1200;
  nodes.machine = { ... }: {
    imports = [ self.nixosModules.sentinel ];
    virtualisation.memorySize = 2048;
    # QA-only power cut, armed by a kernel parameter of ONE boot. sysrq b
    # resets at once without writing back the page cache, like pulling the
    # plug; the test driver's -no-reboot turns the reset into a power-off.
    systemd.services.sentinel-boot.serviceConfig.ExecStartPost = [
      "${pkgs.bash}/bin/sh -c 'if grep -qw ${crashParam} /proc/cmdline; then echo b > /proc/sysrq-trigger; fi'"
    ];
  };
  testScript = { nodes, ... }: ''
    import os

    factory = "${nodes.machine.services.velstra.appliance}"
    saved = "/var/lib/sentinel/appliance.toml"

    def require_healthy_boot():
        machine.wait_until_succeeds(
            "systemctl show sentinel-boot.service -p ActiveState --value | grep -Eqx 'active|failed'",
            timeout=300)
        status = machine.execute("systemctl status --no-pager sentinel-boot.service 2>&1; "
                                 "ls -la /var/lib/sentinel")[1]
        assert machine.execute("systemctl is-active sentinel-boot.service")[0] == 0, status
        machine.succeed(f"cmp {factory} {saved}")
        machine.wait_for_unit("multi-user.target")
        machine.wait_for_unit("wren.service")
        machine.wait_for_unit("sshd.service")
        failed = machine.execute("journalctl -b --no-pager -o cat | grep -F 'Dependency failed'")[1]
        assert failed == "", failed
        # The atomic seed leaves no staging file behind.
        machine.fail("ls -A /var/lib/sentinel | grep -F .sentinel-config-")

    with subtest("a power cut right after the first-boot seed does not keep the next boot dark"):
        os.environ["QEMU_KERNEL_PARAMS"] = "${crashParam}"
        machine.start()
        machine.wait_for_shutdown()
        os.environ["QEMU_KERNEL_PARAMS"] = ""
        machine.start()
        require_healthy_boot()

    with subtest("an empty saved configuration left by such a power cut is repaired"):
        machine.succeed(f"truncate -s 0 {saved} && sync")
        machine.crash()
        machine.start()
        require_healthy_boot()
        machine.succeed("journalctl -b -u sentinel-boot.service | grep -F 'restored the factory default'")

    with subtest("a saved configuration is never re-seeded"):
        machine.succeed(f"printf '\\n# operator note\\n' >> {saved}")
        before = machine.succeed(f"sha256sum {saved}")
        machine.shutdown()
        machine.start()
        machine.wait_for_unit("sentinel-boot.service")
        assert machine.succeed(f"sha256sum {saved}") == before
  '';
}
