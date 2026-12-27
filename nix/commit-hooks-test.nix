# A commit may not report success while a zoned link is up and not filtered.
#
# Some cases below are a change that the data plane may be unable to follow. There
# both ends are fine: the commit fails, names the link and puts the old
# configuration back, or the link is filtered when the commit returns. What is not
# fine is a commit that succeeds with an open link.
{ pkgs, self }:
let
  lib = pkgs.lib;
  # Somebody else's XDP program. The kernel does not let a second one on the card.
  foreign = pkgs.runCommand "foreign-xdp" { } ''
    cat > foreign.c <<'C'
    __attribute__((section("xdp"), used)) int foreign(void *frame) { return 2; }
    char _license[] __attribute__((section("license"), used)) = "GPL";
    C
    ${pkgs.llvmPackages.clang-unwrapped}/bin/clang -O2 -target bpf -c foreign.c -o $out
  '';
in
pkgs.testers.runNixOSTest {
  name = "sentinel-commit-hooks";
  globalTimeout = 1200;
  nodes.fw = {
    imports = [ self.nixosModules.sentinel ];
    virtualisation.vlans = [ 1 2 3 4 5 6 7 8 9 ];
    virtualisation.memorySize = 2048;
    networking.firewall.enable = lib.mkForce false;
    networking.useDHCP = false;
    networking.interfaces = lib.mkForce { };
    services.velstra.interface = lib.mkForce "eth1";
    services.velstra.appliance = lib.mkForce ((pkgs.formats.toml { }).generate "commit-hooks.toml" {
      system.hostname = "commit-hooks";
      interface = [
        { name = "eth1"; zone = "lan"; address = "10.1.0.1/24"; }
        # A trunk without a zone, up, with a VLAN that has one.
        { name = "eth2"; address = "10.2.0.1/24"; }
        { name = "eth2.20"; zone = "guests"; address = "10.20.0.1/24"; }
        { name = "eth3"; zone = "lan"; address = "10.3.0.1/24"; }
        { name = "eth4"; }
        { name = "eth5"; }
        { name = "bond0"; type = "bond"; bond-mode = "active-backup"; member = [ "eth4" "eth5" ]; zone = "wan"; address = "10.4.0.1/24"; }
        { name = "eth6"; }
        { name = "br0"; type = "bridge"; member = [ "eth6" ]; zone = "lan"; address = "10.6.0.1/24"; }
        { name = "eth7"; address = "10.7.0.1/24"; }
        { name = "eth8"; address = "10.8.0.1/24"; }
        { name = "eth9"; address = "10.9.0.1/24"; }
      ];
      zone = { lan = { }; guests = { }; wan = { }; };
      firewall = { default_action = "drop"; stateful = true; };
    });
  };
  testScript = ''
    import re, shlex, time

    problems = []

    def configure(*lines):
        """One commit as the operator. Whether it was applied, what it said."""
        text = shlex.quote("\n".join((*lines, "commit", "exit")) + "\n")
        fw.succeed(f"printf %s {text} > /tmp/lines")
        start = time.monotonic()
        _, out = fw.execute("su admin -c 'sentinel configure < /tmp/lines' 2>&1")
        print(f"RESULT {lines[0] if lines else 'nothing'}: {time.monotonic() - start:.1f} s: {out[-900:]}")
        return out

    def is_up(link):
        return fw.execute(f"ip -br link show {link} | grep -q '[<,]UP[,>]'")[0] == 0

    # The kernel is asked, because a link whose name has a dot has no pins. The
    # hook on the way out shows only as a pin, so it is not checked for those.
    def ingress(link):
        return f"ip -details link show {link} | grep -q prog/xdp"

    def hooked(link):
        way_out = "true" if "." in link else f"test -e /sys/fs/bpf/velstra/links/egress-{link}"
        return fw.execute(f"{ingress(link)} && {way_out}")[0] == 0

    def running():
        return fw.succeed("sentinel show configuration commands 2>&1")

    def either(what, link, *lines):
        """The commit is refused and undone, or `link` is filtered."""
        before = running()
        out = configure(*lines)
        if "is not active on a link that is up" in out or "still has its packet filter" in out:
            print(f"RESULT {what}: refused")
            if link not in out:
                problems.append(f"{what}: the refusal does not name {link}: {out}")
            if running() != before:
                problems.append(f"{what}: refused, but the configuration changed")
        elif is_up(link) and not hooked(link):
            problems.append(f"{what}: {link} is up without its filter after: {out}")
        else:
            print(f"RESULT {what}: filtered")
        fw.wait_until_succeeds("sentinel agent-query status | grep -qx Ready", timeout=60)
        return out

    fw.start()
    fw.wait_for_unit("multi-user.target")
    fw.wait_until_succeeds("sentinel agent-query status | grep -qx Ready", timeout=120)
    for link in ("eth1", "eth2.20", "eth3", "bond0", "br0"):
        fw.wait_until_succeeds(ingress(link), timeout=60)

    with subtest("an ordinary commit is not held up"):
        out = configure("set interface eth1 description office")
        assert "not active" not in out, out
        out = configure("set interface eth7 zone lan")
        assert "commit ok" in out and hooked("eth7"), out

    with subtest("a new VLAN with a zone, whose name has a dot"):
        out = configure("set interface eth8.30 zone guests", "set interface eth8.30 address 10.30.8.1/24")
        assert "commit ok" in out and is_up("eth8.30") and hooked("eth8.30"), out

    with subtest("the hook cannot go on"):
        before = running()
        fw.succeed("ip link set dev eth9 xdpdrv obj ${foreign} sec xdp")
        out = configure("set interface eth9 zone lan")
        assert "is not active on a link that is up" in out and "eth9" in out, out
        assert running() == before, "refused, but the configuration changed"
        fw.succeed("ip link set dev eth9 xdpdrv off")
        out = configure("set interface eth9 zone lan")
        assert "commit ok" in out and hooked("eth9"), out

    with subtest("a zone for a trunk that is up and has a VLAN with a zone"):
        either("trunk", "eth2", "set interface eth2 zone lan")

    with subtest("a NIC with a filter of its own joins a bond with a zone"):
        out = either("bond member", "eth3", "delete interface eth3", "set interface eth3 description member",
                     "set interface bond0 member eth3")
        master = fw.execute("readlink /sys/class/net/eth3/master")[1]
        if "still has its packet filter" not in out and "bond0" not in master:
            problems.append(f"bond member: eth3 did not join, and nobody said so: {out}")

    with subtest("a NIC with a filter of its own joins a bridge with a zone"):
        out = either("bridge member", "eth3", "delete interface eth3", "set interface eth3 description port",
                     "set interface br0 member eth3")
        assert "still has its packet filter" in out, out

    with subtest("a port that is up joins a bridge with a zone"):
        assert is_up("eth8")
        out = configure("delete interface eth8.30", "delete interface eth8 address", "set interface br0 member eth8")
        assert "commit ok" in out and hooked("br0") and is_up("br0"), out
        assert "br0" in fw.succeed("readlink /sys/class/net/eth8/master")

    with subtest("a member is down before it leaves its bond"):
        fw.succeed("systemd-run --unit=links sh -c '${pkgs.iproute2}/bin/ip -o monitor link dev eth5 > /run/links'")
        fw.sleep(1)
        configure("delete interface bond0 member eth5", "set interface eth5 zone lan", "set interface eth5 address 10.5.0.1/24")
        fw.wait_until_succeeds(ingress("eth5") + " && ip -br link show eth5 | grep -q '[<,]UP[,>]'", timeout=30)
        fw.succeed("systemctl stop links.service")
        seen = fw.succeed("cat /run/links").splitlines()
        print("\n".join(seen))
        out_of_bond = [line for line in seen if "master bond0" not in line]
        assert out_of_bond, seen
        if re.search(r"[<,]UP[,>]", out_of_bond[0]):
            problems.append(f"eth5 was up when it left the bond: {out_of_bond[0]}")

    with subtest("a VLAN in another zone where the bond has no native XDP"):
        out = configure("set interface bond0 bond-mode balance-alb", "set interface bond0.30 zone guests",
                        "set interface bond0.30 address 10.30.0.1/24")
        for word in ("bond0.30", "guests", "balance-alb", "same zone"):
            assert word in out, out
        fw.fail("ip link show bond0.30")

    # Another bond of that kind: balance-alb takes no member without a link speed,
    # and the emulated cards have none.
    with subtest("a saved configuration like that boots and says so"):
        configure("set interface bond0.30 zone wan", "set interface bond0.30 address 10.30.0.1/24",
                  "set interface bond0 bond-mode balance-xor", "set interface bond0 bond hash-policy vlan+srcmac",
                  # Nobody answers on this line, as when the provider has a fault.
                  "set interface ppp0 type pppoe", "set interface ppp0 parent eth1", "set interface ppp0 zone wan",
                  "set interface ppp0 pppoe username u", "set interface ppp0 pppoe password p",
                  "commit", "save")
        fw.succeed(
            "${pkgs.python3}/bin/python3 -c 'import re,sys; p=\"/var/lib/sentinel/appliance.toml\"; t=open(p).read(); "
            "i=t.index(\"name = \\\"bond0.30\\\"\"); t=t[:i]+t[i:].replace(\"zone = \\\"wan\\\"\",\"zone = \\\"guests\\\"\",1); open(p,\"w\").write(t)'"
        )
        fw.shutdown()
        fw.start()
        fw.wait_for_unit("multi-user.target")
        fw.wait_until_succeeds(ingress("bond0.30"), timeout=120)
        fw.succeed("journalctl -b -t sentinel-boot | grep 'bond0.30: its zone guests cannot be enforced' >/dev/null")
        # The first boot of a new image is judged by this. A box with such a
        # configuration must not fall back to the old one.
        fw.succeed("${pkgs.python3}/bin/python3 -I ${./boot-health.py} verify >&2")
        fw.succeed("su admin -c 'sentinel show system' | grep 'bond0.30: its zone guests cannot be enforced' >/dev/null")
        # Nothing was committed since the boot, and only a boot accepts this
        # file. An agent that ends without its hooks still leaves no link open.
        fw.fail("test -e /run/sentinel/running.toml")
        fw.succeed("sed -i '1i from-a-newer-version = true' /var/lib/sentinel/appliance.toml")
        fw.fail("sentinel config check /var/lib/sentinel/appliance.toml")
        fw.succeed("rm /sys/fs/bpf/velstra/links/*; systemctl stop velstra.service")
        for link in ("eth1", "bond0", "bond0.30"):
            if int(fw.succeed(f"cat /sys/class/net/{link}/flags"), 16) & 1:
                problems.append(f"boot: {link} is up without a filter")

    print("\n".join(problems))
    assert not problems, problems
  '';
}
