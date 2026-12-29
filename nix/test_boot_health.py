import importlib.util
from contextlib import redirect_stderr
from pathlib import Path
import io
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("boot_health", Path(__file__).with_name("boot-health.py"))
health = importlib.util.module_from_spec(spec)
spec.loader.exec_module(health)


class BootHealthTests(unittest.TestCase):
    def setUp(self):
        self.desired = {"interface": [{"name": "wan0", "zone": "wan", "address": "192.0.2.1/24"}]}
        self.compiled = {"interface": [{"name": "wan0", "policy": 1, "activate": True}]}
        self.link = {"ifname": "wan0", "flags": ["UP"],
                     "xdp": {"mode": 2, "prog": {"id": 42},
                             "attached": [{"mode": 2, "prog": {"id": 42}}]},
                     "addr_info": [{"local": "192.0.2.1", "prefixlen": 24}]}

    def test_healthy_native_and_generic_hooks(self):
        for mode in (1, 2, 3):
            self.link["xdp"]["mode"] = mode
            self.assertEqual(health.link_failures(self.desired, self.compiled, [self.link]), [])

    def test_missing_or_invalid_kernel_program_identity_is_not_an_attachment(self):
        for mode, program in ((0, 42), (2, 0), (2, -1), (2, True), (2, "42")):
            self.link["xdp"] = {"mode": mode, "prog": {"id": program}}
            self.assertTrue(health.link_failures(self.desired, self.compiled, [self.link]))

    def test_active_process_without_hook_or_reconciled_address_is_not_healthy(self):
        for field in ("xdp", "addr_info", "flags"):
            broken = dict(self.link)
            broken.pop(field)
            self.assertTrue(health.link_failures(self.desired, self.compiled, [broken]), field)
        self.assertTrue(health.link_failures(self.desired, self.compiled, []))

    def test_a_pppoe_line_that_is_down_has_no_device(self):
        self.desired["interface"].append({"name": "ppp0", "type": "pppoe", "zone": "wan"})
        self.compiled["interface"].append({"name": "ppp0", "policy": 1})
        self.assertEqual(health.link_failures(self.desired, self.compiled, [self.link]), [])
        line = {"ifname": "ppp0", "flags": ["UP"]}
        self.assertEqual(health.link_failures(self.desired, self.compiled, [self.link, line]),
                         ["ppp0: XDP attachment is missing"])

    def test_a_radio_or_modem_may_be_down_but_not_missing_or_unfiltered(self):
        for kind in ("wireless", "wwan"):
            with self.subTest(kind):
                self.desired["interface"][0][kind] = {}
                down = {**self.link, "flags": []}
                self.assertEqual(health.link_failures(self.desired, self.compiled, [down]), [])
                # It gets its address when it comes up.
                bare = {**down, "addr_info": []}
                self.assertEqual(health.link_failures(self.desired, self.compiled, [bare]), [])
                self.assertTrue(health.link_failures(self.desired, self.compiled, [{**bare, "flags": ["UP"]}]))
                self.assertTrue(health.link_failures(self.desired, self.compiled, [{**down, "xdp": {}}]))
                self.assertTrue(health.link_failures(self.desired, self.compiled, []))
                del self.desired["interface"][0][kind]

    def test_disabled_links_and_offline_dhcp_do_not_require_a_lease_or_carrier(self):
        self.assertEqual(health.link_failures({"interface": [{"name": "absent", "disabled": True}]}, {}, []), [])
        self.desired["interface"][0]["address"] = "dhcp"
        self.link["addr_info"] = []
        self.assertEqual(health.link_failures(self.desired, self.compiled, [self.link]), [])

    def test_factory_skip_is_not_an_error_or_a_malformed_config_bypass(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "runtime.toml"
            path.write_text("interface=[]\n")
            self.assertFalse(health.dataplane_enabled(path))
            path.write_text('[[interface]]\nname="wan0"\npolicy=1\n')
            self.assertTrue(health.dataplane_enabled(path))
            for malformed in ('', 'interface="wrong"', '[[interface]]\nname="wan0"\n',
                              '[[interface]]\nname="wan0"\npolicy=true\n'):
                path.write_text(malformed)
                with self.assertRaises((KeyError, ValueError)):
                    health.dataplane_enabled(path)

    def test_ipv6_address_identity_and_dad_failure(self):
        self.desired["interface"][0].pop("address")
        self.desired["interface"][0]["address6"] = "2001:db8::1/64"
        address = {"local": "2001:0db8:0:0:0:0:0:1", "prefixlen": 64}
        self.link["addr_info"] = [address]
        self.assertEqual(health.link_failures(self.desired, self.compiled, [self.link]), [])
        for state in ("tentative", "dadfailed"):
            address[state] = True
            self.assertTrue(health.link_failures(self.desired, self.compiled, [self.link]))
            address.pop(state)

    def test_efi_trial_is_bounded_to_an_actual_counted_uki_path(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "efivar"
            for value, expected in (("\\EFI\\Linux\\sentinel-a+2-1.efi", True),
                                    ("/EFI/Linux/sentinel-b+0-3.efi", False),
                                    ("/EFI/Linux/sentinel-a.efi", False),
                                    ("/EFI/Linux/../../anything+3-0.efi", False),
                                    ("/other/sentinel-a+3-0.efi", False)):
                path.write_bytes(b"\x07\x00\x00\x00" + (value + "\0").encode("utf-16-le"))
                self.assertEqual(health.trial_boot(path, Path(directory)), expected, value)
            path.write_bytes(b"invalid")
            self.assertFalse(health.trial_boot(path))
            self.assertFalse(health.trial_boot(Path(directory) / "absent"))

    def test_a_missing_nic_is_retried_only_when_another_blessed_image_exists(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "efivar"
            path.write_bytes(b"\x07\x00\x00\x00" + "/EFI/Linux/sentinel-a+2-1.efi\0".encode("utf-16-le"))
            # First boot of an install: no other slot. Tries remain, yet the
            # same image cannot grow the NIC the configuration names.
            self.assertTrue(health.trial_boot(path, Path(directory)))
            self.assertFalse(health.trial_boot(path, Path(directory), hardware=True))
            # An update trial with a blessed previous image keeps A/B fallback.
            (Path(directory) / "sentinel-b.efi").write_bytes(b"uki")
            self.assertTrue(health.trial_boot(path, Path(directory), hardware=True))

    def test_the_verdict_class_round_trips_and_a_healthy_boot_clears_it(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "boot-health.json"
            self.assertIsNone(health.failure_class(report))
            health.record(report, health.HARDWARE)
            self.assertEqual(health.failure_class(report), health.HARDWARE)
            health.record(report, None)
            self.assertFalse(report.exists())
            for corrupt in ("", "[]", '{"failure": "reboot"}'):
                report.write_text(corrupt)
                self.assertIsNone(health.failure_class(report))
            self.assertIsNone(health.failure_class(None))
            # Unwritable: reported, never raised into the blessing unit.
            health.record(Path(directory) / "absent" / "x.json", health.OTHER)

    def test_only_the_missing_nic_refusal_is_classed_as_hardware(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "appliance.toml"
            config.write_text("[system]\nhostname = \"t\"\n")
            for stderr, expected in (
                    (b"Error: configured physical interfaces are missing: eth0, eth1\n", health.HARDWARE),
                    (b"Error: interface \"eth0\": unknown key\n", health.OTHER)):
                refused = subprocess.CompletedProcess([], 1, b"", stderr)
                with patch.object(health.subprocess, "run", return_value=refused):
                    self.assertEqual(health.assess(config, config, "sentinel", "systemctl", "ip", 1),
                                     expected)
                    self.assertFalse(health.verify(config, config, "sentinel", "systemctl", "ip", 1))

    def test_the_image_is_asked_how_it_boots_the_file_and_its_answer_is_what_counts(self):
        """The file has a link this image switched off: it is not waited for."""
        with tempfile.TemporaryDirectory() as directory:
            config, runtime = Path(directory) / "appliance.toml", Path(directory) / "velstra.toml"
            config.write_text('[[interface]]\nname="ppp0"\naddress="192.0.2.1/32"\n')
            runtime.write_text("")
            commands = []
            def run(command, **kwargs):
                commands.append(command)
                if "check" in command:
                    booted = b'[[interface]]\nname="ppp0"\naddress="192.0.2.1/32"\ndisabled=true\n'
                    return subprocess.CompletedProcess(command, 0, booted, b"warning: refused")
                return subprocess.CompletedProcess(command, 0, b"" if "compile" in command else b"[]", b"")
            with patch.object(health.subprocess, "run", side_effect=run), \
                    patch.object(health, "query", return_value=b"no vrfs configured\n"):
                self.assertTrue(health.verify(config, runtime, "sentinel", "systemctl", "ip", 0.01))
            self.assertEqual(commands[0],
                             ["sentinel", "config", "check", "--live", "--as-booted", str(config)])

    def test_an_unknown_setting_is_named_with_the_way_out(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "appliance.toml"
            config.write_text("later=1\n")
            refused = subprocess.CompletedProcess(
                [], 1, b"", b"Error: unknown field `later`: not a setting this version of Sentinel knows\n")
            said = io.StringIO()
            with patch.object(health.subprocess, "run", return_value=refused), redirect_stderr(said):
                self.assertEqual(health.assess(config, config, "sentinel", "systemctl", "ip", 1),
                                 health.OTHER)
            self.assertIn("unknown field `later`", said.getvalue())
            self.assertIn("then update again", said.getvalue())

    def test_exhausted_trial_reboots_only_into_a_real_permanent_other_slot(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "efivar"
            path.write_bytes(b"\x07\x00\x00\x00" +
                             ("/EFI/Linux/sentinel-b+0-3.efi\0").encode("utf-16-le"))
            self.assertFalse(health.trial_boot(path, root))
            # Another exhausted/unassessed entry is not a known-good fallback.
            (root / "sentinel-a+0-3.efi").write_bytes(b"exhausted")
            self.assertFalse(health.trial_boot(path, root))
            fallback = root / "sentinel-a.efi"
            fallback.write_bytes(b"permanent")
            self.assertTrue(health.trial_boot(path, root))
            fallback.unlink()
            fallback.symlink_to(root / "sentinel-a+0-3.efi")
            self.assertFalse(health.trial_boot(path, root))

    def test_schema_failure_and_concurrent_change_withhold_blessing(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "appliance.toml"
            path.write_text('[system]\nhostname="boot-test"\n')
            with patch.object(health.subprocess, "run", return_value=subprocess.CompletedProcess([], 1)), \
                    patch.object(health, "pending") as pending:
                self.assertFalse(health.verify(path, path, "sentinel", "systemctl", "ip", 0.01))
                pending.assert_not_called()
            def changed(*args, **kwargs):
                path.write_text('[system]\nhostname="changed"\n')
                return subprocess.CompletedProcess([], 0, b"", b"")
            with patch.object(health.subprocess, "run", side_effect=changed), \
                    patch.object(health, "pending") as pending:
                self.assertFalse(health.verify(path, path, "sentinel", "systemctl", "ip", 0.01))
                pending.assert_not_called()

    def test_the_runtime_is_compared_anew_on_every_look(self):
        with tempfile.TemporaryDirectory() as directory:
            config, runtime = Path(directory) / "appliance.toml", Path(directory) / "velstra.toml"
            config.write_text('[system]\nhostname="boot-test"\n')
            runtime.write_text('dst="198.51.100.7/32"\n')
            answers = [b"", b'dst="198.51.100.7/32"\n']
            compiles = []
            def run(command, **kwargs):
                if "compile" in command:
                    compiles.append(command)
                    return subprocess.CompletedProcess(command, 0, answers[len(compiles) - 1], b"")
                if "check" in command:
                    return subprocess.CompletedProcess(command, 0, config.read_bytes(), b"")
                return subprocess.CompletedProcess(command, 0, b"[]", b"")
            with patch.object(health.subprocess, "run", side_effect=run), \
                    patch.object(health, "query", return_value=b"no vrfs configured\n"), \
                    patch.object(health.time, "sleep"):
                self.assertTrue(health.verify(config, runtime, "sentinel", "systemctl", "ip", 60))
            wanted = ["sentinel", "compile", "--filled-like", str(runtime), str(config)]
            self.assertEqual(compiles, [wanted] * 2)

    def test_a_rendering_that_fails_is_tried_again_and_then_recorded(self):
        with tempfile.TemporaryDirectory() as directory:
            config, runtime = Path(directory) / "appliance.toml", Path(directory) / "velstra.toml"
            config.write_text('[system]\nhostname="boot-test"\n')
            runtime.write_text("")
            refusals = 1
            def run(command, **kwargs):
                nonlocal refusals
                if "compile" in command and refusals:
                    refusals -= 1
                    raise subprocess.TimeoutExpired(command, 15)
                text = "compile" in command or "check" in command
                return subprocess.CompletedProcess(command, 0, b"" if text else b"[]", b"")
            with patch.object(health.subprocess, "run", side_effect=run), \
                    patch.object(health, "query", return_value=b"no vrfs configured\n"), \
                    patch.object(health.time, "sleep"):
                self.assertTrue(health.verify(config, runtime, "sentinel", "systemctl", "ip", 60))
                refusals = 1000
                self.assertEqual(health.assess(config, runtime, "sentinel", "systemctl", "ip", 0.01),
                                 health.OTHER)

    def test_api_and_dataplane_are_required_only_when_configured(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "runtime.toml"
            path.write_text("")
            called = []
            def run(command, **kwargs):
                called.append(command)
                return subprocess.CompletedProcess(command, 0, b"[]", b"")
            with patch.object(health.subprocess, "run", side_effect=run), patch.object(health, "query", return_value=b"no vrfs configured\n"):
                self.assertEqual(health.pending({}, {}, "systemctl", "ip", path), [])
                self.assertFalse(any("sentinel-api.service" in command or "velstra.service" in command for command in called))
                called.clear()
                health.pending({"system": {"config-sync": {"secret": "test-only"}}}, {}, "systemctl", "ip", path)
                self.assertTrue(any("sentinel-api.service" in command for command in called))

    def test_enabled_ssh_requires_active_service_even_without_failed_units(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "runtime.toml"
            path.write_text("")
            for config in ({}, {"services": {"ssh": {}}},
                           {"services": {"ssh": {"enable": True}}},
                           {"services": {"ssh": {"enable": False}}}):
                enabled = config.get("services", {}).get("ssh", {}).get("enable", True)
                for inactive in (False, True):
                    called = []
                    def run(command, **kwargs):
                        called.append(command)
                        status = 3 if inactive and "sshd.service" in command else 0
                        return subprocess.CompletedProcess(command, status, b"[]", b"")
                    with self.subTest(config=config, inactive=inactive), \
                            patch.object(health.subprocess, "run", side_effect=run), \
                            patch.object(health, "query", return_value=b"no vrfs configured\n"):
                        result = health.pending(config, {}, "systemctl", "ip", path)
                        self.assertEqual("sshd.service: not active" in result, enabled and inactive)
                        self.assertEqual(any("sshd.service" in command for command in called), enabled)

    def test_configuration_not_ready_and_runtime_drift_are_not_waived(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "runtime.toml"
            path.write_text("different=true\n")
            with patch.object(health.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"[]", b"")), \
                    patch.object(health, "query", side_effect=lambda path, request: b"no vrfs configured\n" if "wren" in path else b"Failed (traffic blocked)\n"):
                failures = health.pending({}, self.compiled, "systemctl", "ip", path)
                self.assertIn("dataplane configuration is not Ready", failures)
                self.assertIn("compiled runtime differs from the saved configuration", failures)

    def test_router_readiness_requires_a_real_bounded_command_response(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "runtime.toml"
            path.write_text("")
            with patch.object(health.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"[]", b"")):
                for reply in (b"", b"error: router unavailable\n", b"unexpected\n"):
                    with patch.object(health, "query", return_value=reply):
                        self.assertIn("routing control response is not ready", health.pending({}, {}, "systemctl", "ip", path))
                with patch.object(health, "query", return_value=b"vrf table rd routes\ntenant 100 - 5\n"):
                    self.assertEqual(health.pending({}, {}, "systemctl", "ip", path), [])


if __name__ == "__main__":
    unittest.main()
