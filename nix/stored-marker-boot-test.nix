# Audit 2026-11-27 P0-5a: 1.0.0's `PUT /api/v1/config` could store the
# redaction marker `__redacted__` in place of a secret. 1.0.1 refuses every
# change while a secret reads as the marker, but must still BOOT on such a
# saved configuration, say which secret has to be set again (journal and
# console), refuse a commit that leaves it, and accept one that sets it.
{ pkgs, self }:
let
  corrupted = pkgs.writeText "corrupted-appliance.toml" ''
    [system]
    hostname = "marked"
    [services.ssh]
    enable = true
    [services.snmp]
    community = "__redacted__"
    [zone.lan]
    default_action = "drop"
    [zone.firewall]
    local = true
    [[interface]]
    name = "eth1"
    zone = "lan"
    address = "192.0.2.1/24"
    [[rule]]
    name = "ssh-in"
    from = "lan"
    to = "firewall"
    proto = "tcp"
    port = 22
    action = "accept"
  '';
in
pkgs.testers.runNixOSTest {
  name = "sentinel-stored-marker-boot";
  globalTimeout = 900;
  nodes.fw = { lib, ... }: {
    imports = [ self.nixosModules.sentinel ];
    virtualisation.memorySize = 2048;
    virtualisation.vlans = [ 1 ];
    services.velstra.appliance = lib.mkForce corrupted;
  };
  testScript = ''
    import shlex

    def configure(lines, success=True):
        payload = "\n".join(lines + ["exit"]) + "\n"
        command = "printf %s " + shlex.quote(payload) + " | sentinel configure 2>&1"
        return fw.succeed(command) if success else fw.fail(command)

    fw.start()
    fw.wait_for_unit("multi-user.target")
    fw.wait_for_unit("sentinel-boot.service")
    fw.wait_for_unit("sentinel-boot-verify.service")
    fw.wait_for_unit("velstra.service")

    with subtest("the box boots on the stored marker and says which secret"):
        assert "__redacted__" in fw.succeed("cat /var/lib/sentinel/appliance.toml")
        fw.succeed("test \"$(hostname)\" = marked")
        # The data plane runs the saved policy, not a fallback.
        fw.fail("test -e /run/sentinel/config-fallback.json")
        for unit in ("sentinel-boot.service", "sentinel-boot-verify.service"):
            said = fw.succeed(f"journalctl -b -u {unit} --no-pager -o cat")
            assert "services.snmp.community" in said and "must be set again" in said, (unit, said)
        # boot-verify's stderr is journal+console: the same line reaches the
        # console of somebody standing at the box.
        stderr = fw.succeed("systemctl show -p StandardError sentinel-boot-verify.service")
        assert "console" in stderr, stderr
        check = fw.succeed("sentinel config check /var/lib/sentinel/appliance.toml 2>&1")
        assert "services.snmp.community" in check, check

    with subtest("a commit that leaves the marker is refused"):
        out = configure(["set system hostname edited", "commit"], success=False)
        assert "services.snmp.community" in out and "redaction marker" in out, out
        fw.succeed("test \"$(hostname)\" = marked")

    with subtest("a commit that sets the secret again is admitted"):
        out = configure([
            "set services snmp community rotated-community-1",
            "set system hostname edited",
            "commit",
            "save",
        ])
        assert "error" not in out.lower(), out
        fw.succeed("test \"$(hostname)\" = edited")
        saved = fw.succeed("cat /var/lib/sentinel/appliance.toml")
        assert "__redacted__" not in saved and "rotated-community-1" in saved, saved
  '';
}
