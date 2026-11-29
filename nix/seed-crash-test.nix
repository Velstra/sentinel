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
#    The SSH host keys are covered alike: a missing, empty or unreadable key
#    is regenerated, a valid one is kept.
# 3. A saved configuration and valid host keys are never replaced.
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
    keygen = "${pkgs.openssh}/bin/ssh-keygen"
    host_keys = [f"/var/lib/sentinel/ssh/ssh_host_{kind}_key" for kind in ("ed25519", "rsa")]

    def host_identity():
        return [machine.succeed(f"{keygen} -lf {key}.pub").split()[1] for key in host_keys]

    def require_valid_host_keys():
        for key in host_keys:
            # The private key loads and its public half matches it.
            machine.succeed(f"test -s {key}.pub && test \"$({keygen} -y -f {key} | cut -d' ' -f1,2)\" = "
                            f"\"$(cut -d' ' -f1,2 {key}.pub)\"")
        machine.fail("ls -A /var/lib/sentinel/ssh | grep -F .keygen.")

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
        require_valid_host_keys()

    with subtest("a power cut right after the first-boot seed does not keep the next boot dark"):
        os.environ["QEMU_KERNEL_PARAMS"] = "${crashParam}"
        machine.start()
        machine.wait_for_shutdown()
        os.environ["QEMU_KERNEL_PARAMS"] = ""
        machine.start()
        require_healthy_boot()

    with subtest("an empty saved configuration and damaged host keys left by a power cut are repaired"):
        machine.succeed(f"truncate -s 0 {saved} {host_keys[0]} && printf damaged > {host_keys[1]} && sync")
        machine.crash()
        machine.start()
        require_healthy_boot()
        machine.succeed("journalctl -b -u sentinel-boot.service | grep -F 'restored the factory default'")
        for key in host_keys:
            machine.succeed(f"journalctl -b -u sshd-keygen.service | grep -F 'generating SSH host key {key}'")

    with subtest("a saved configuration and valid host keys are never replaced"):
        machine.succeed(f"printf '\\n# operator note\\n' >> {saved}")
        before = machine.succeed(f"sha256sum {saved}")
        identity = host_identity()
        machine.shutdown()
        machine.start()
        machine.wait_for_unit("sentinel-boot.service")
        machine.wait_for_unit("sshd.service")
        assert machine.succeed(f"sha256sum {saved}") == before
        assert host_identity() == identity, (host_identity(), identity)
        require_valid_host_keys()
  '';
}
