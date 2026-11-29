"""The test-registry guard: no test definition may exist that no gate runs."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("check_test_registry", ROOT / "scripts/check_test_registry.py")
registry = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(registry)

FLAKE = """{
  outputs = { self }: {
    checks.x86_64-linux = {
      a = import ./nix/a-test.nix { };
      unit = pkgs.runCommand "u" { } "cp ${./nix/test_unit.py} x";
    };
  };
}
"""
RUN_SH = 'node "$here/${CONSOLE_TEST_FILE:-console.test.mjs}"\n'
WORKFLOW = """jobs:
  t:
    steps:
      - run: python3 -B -m unittest nix.test_module -v
      - run: python3 -B -m unittest discover -s tests -p 'test_found*.py' -v
"""


class RegistryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="sentinel-registry-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for name, text in {
            "flake.nix": FLAKE,
            "nix/a-test.nix": "{ }: import ./a-probe.nix { probe = ./a-probe.py; }\n",
            "nix/a-probe.nix": "{ }: { }\n",
            "nix/a-probe.py": "",
            "nix/test_unit.py": "",
            "nix/test_module.py": "",
            "tests/test_found_one.py": "",
            "tests/console/run.sh": RUN_SH,
            "tests/console/console.test.mjs": "",
            ".github/workflows/ci.yml": WORKFLOW,
        }.items():
            self.write(name, text)

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def problems(self, allow=None):
        return registry.problems(self.root, {} if allow is None else allow)

    def test_fully_referenced_tree_is_clean(self):
        self.assertEqual(self.problems(), [])

    def test_unreferenced_vm_test_is_reported(self):
        self.write("nix/b-test.nix", "{ }: { }\n")
        self.assertEqual(self.problems(), ["nix/b-test.nix: no check or other reachable file references it"])

    def test_file_reached_only_through_an_unreferenced_file_is_reported(self):
        self.write("nix/b-test.nix", "{ }: import ./b-probe.nix { }\n")
        self.write("nix/b-probe.nix", "{ }: { }\n")
        self.assertEqual(sorted(self.problems()), [
            "nix/b-probe.nix: no check or other reachable file references it",
            "nix/b-test.nix: no check or other reachable file references it"])

    def test_a_reference_in_a_comment_does_not_count(self):
        self.write("nix/b-test.nix", "{ }: { }\n")
        self.write("flake.nix", FLAKE.replace("{\n  outputs", "{\n  # see ./nix/b-test.nix\n  outputs"))
        self.assertIn("nix/b-test.nix: no check or other reachable file references it", self.problems())

    def test_self_out_path_reference_counts(self):
        self.write("nix/b-seed.nix", "{ }: { }\n")
        self.write("nix/a-test.nix", '{ }: { imports = [ (self.outPath + "/nix/b-seed.nix") ]; }\n'
                   "// import ./a-probe.nix { }\n")
        self.assertEqual(self.problems(), [])

    def test_unrun_python_tests_are_reported(self):
        self.write("nix/test_lost.py", "")
        self.write("tests/test_other.py", "")
        self.assertEqual(sorted(self.problems()), [
            "nix/test_lost.py: no check or workflow runs it",
            "tests/test_other.py: no check or workflow runs it"])

    def test_commented_workflow_step_does_not_run_a_test(self):
        self.write(".github/workflows/ci.yml", WORKFLOW.replace(
            "      - run: python3 -B -m unittest nix.test_module -v",
            "      # - run: python3 -B -m unittest nix.test_module -v"))
        self.assertEqual(self.problems(), ["nix/test_module.py: no check or workflow runs it"])

    def test_unrun_console_suite_is_reported(self):
        self.write("tests/console/layout.test.mjs", "")
        self.assertEqual(self.problems(), ["tests/console/layout.test.mjs: no check runs this browser suite"])
        self.write("flake.nix", FLAKE.replace("a = import", 'l = x // { CONSOLE_TEST_FILE = "layout.test.mjs"; };\n      a = import'))
        self.assertEqual(self.problems(), [])

    def test_allow_list_admits_an_unreferenced_file(self):
        self.write("nix/b-test.nix", "{ }: { }\n")
        self.assertEqual(self.problems({"nix/b-test.nix": "quarantined: stale fixture"}), [])

    def test_stale_or_reasonless_allow_list_entries_are_reported(self):
        self.assertEqual(self.problems({"nix/gone-test.nix": "removed"}),
                         ["nix/gone-test.nix: allow-listed but does not exist"])
        self.assertEqual(self.problems({"nix/a-test.nix": "obsolete"}),
                         ["nix/a-test.nix: allow-listed but a check references it; drop the entry"])
        self.write("nix/b-test.nix", "{ }: { }\n")
        self.assertEqual(self.problems({"nix/b-test.nix": " "}),
                         ["nix/b-test.nix: allow-list entry needs a reason"])

    def test_real_repository_is_clean(self):
        self.assertEqual(registry.problems(ROOT, registry.ALLOWED), [])


if __name__ == "__main__":
    unittest.main()
