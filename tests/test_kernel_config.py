"""Unit tests for the shipped-kernel configuration policy check."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "check_kernel_config.py"
POLICY = ROOT / "nix" / "kernel-config.json"


def load():
    spec = importlib.util.spec_from_file_location("check_kernel_config", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check = load()
POLICY_DOC = {"schema": "velstra-kernel-config/1",
              "absent": [{"option": "NFSD", "reason": "no NFS server"}],
              "present": [{"option": "9P_FS", "reason": "test VMs mount the store over 9p"}]}


class Parsing(unittest.TestCase):
    def test_values_and_unset_lines(self):
        config = check.parse_config("CONFIG_NFSD=m\n# CONFIG_BT is not set\nCONFIG_9P_FS=y\nCONFIG_LOCALVERSION=\"\"\n")
        self.assertEqual(config, {"NFSD": "m", "9P_FS": "y", "LOCALVERSION": '""'})


class Policy(unittest.TestCase):
    def test_a_built_absent_option_fails(self):
        for value in ("y", "m"):
            with self.subTest(value=value):
                failures = check.policy_failures({"NFSD": value, "9P_FS": "y"}, check.load_policy(POLICY_DOC))
                self.assertEqual(len(failures), 1)
                self.assertIn("NFSD", failures[0])

    def test_unset_absent_and_built_present_pass(self):
        self.assertEqual(check.policy_failures({"9P_FS": "m"}, check.load_policy(POLICY_DOC)), [])

    def test_a_missing_present_option_fails(self):
        # Trimming must not take away what the image or its checks need.
        failures = check.policy_failures({}, check.load_policy(POLICY_DOC))
        self.assertEqual(len(failures), 1)
        self.assertIn("9P_FS", failures[0])

    def test_policy_validation(self):
        for broken in ({}, {**POLICY_DOC, "schema": "x"}, {**POLICY_DOC, "absent": []},
                       {**POLICY_DOC, "absent": [{"option": "NFSD"}]},
                       {**POLICY_DOC, "present": [{"option": "NFSD", "reason": "both"}]},
                       {**POLICY_DOC, "absent": [{"option": "CONFIG_NFSD", "reason": "prefixed"}]}):
            with self.subTest(broken=broken), self.assertRaises(ValueError):
                check.load_policy(broken)


class Manifest(unittest.TestCase):
    def test_the_shipped_policy_drops_the_reviewed_options_and_keeps_the_needed_ones(self):
        policy = check.load_policy(json.loads(POLICY.read_text()))
        absent = {entry["option"] for entry in policy["absent"]}
        self.assertEqual(absent, {"NFSD", "SMB_SERVER", "CIFS", "F2FS_FS", "BT", "KVM", "I3C",
                                  "INFINIBAND", "DRM_XE",
                                  # 1.0.3
                                  "IP_SCTP", "MPLS_ROUTING", "AFS_FS",
                                  "OCFS2_FS", "JFS_FS", "DRM_AMDGPU", "DRM_ACCEL_AMDXDNA", "CXL_BUS",
                                  "ZL3073X", "PMBUS", "PERF_EVENTS_INTEL_UNCORE", "FBNIC", "USB_F_FS",
                                  "ACPI_APEI_EINJ", "SND_SOC_SDCA"})
        present = {entry["option"] for entry in policy["present"]}
        self.assertTrue({"9P_FS", "NET_9P_VIRTIO", "NF_TABLES", "CFG80211", "MT76_CORE",
                         "BLK_DEV_MD", "KVM_GUEST", "BPF_SYSCALL", "EXT4_FS", "EROFS_FS",
                         "NF_CT_PROTO_SCTP", "DRM_SIMPLEDRM"} <= present)


class Main(unittest.TestCase):
    def run_main(self, text):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config"
            config.write_text(text)
            return check.main(["--policy", str(POLICY), str(config)])

    def test_exit_codes(self):
        policy = check.load_policy(json.loads(POLICY.read_text()))
        good = "".join(f"CONFIG_{e['option']}=y\n" for e in policy["present"])
        self.assertEqual(self.run_main(good), 0)
        self.assertEqual(self.run_main(good + "CONFIG_NFSD=m\n"), 1)
        self.assertEqual(self.run_main(""), 2)


if __name__ == "__main__":
    unittest.main()
