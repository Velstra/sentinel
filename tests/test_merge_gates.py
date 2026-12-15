"""The merge gates: path scope, the VM plan, receipts and the evidence check."""
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github/workflows"
sys.path.insert(0, str(ROOT / "scripts"))
_spec = importlib.util.spec_from_file_location("merge_gates", ROOT / "scripts/merge_gates.py")
gates = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gates)

SHA = "a" * 40
OTHER = "b" * 40
REPO = "Velstra/sentinel"
RUN_URL = f"https://github.com/{REPO}/actions/runs/42"
CATALOG = json.dumps({"check": sorted(set(gates.MERGE_CHECKS) | {"bgp", "tunnel"}
                                      | set(gates.release.TIMING_SENSITIVE_CHECKS))})


def status(state="success", context=gates.CONTEXT, creator=gates.STATUS_CREATOR, url=RUN_URL):
    return {"context": context, "state": state, "creator": {"login": creator}, "target_url": url}


def regressions_run(sha=SHA, path=gates.REGRESSIONS_WORKFLOW, event="workflow_dispatch"):
    return {"path": path, "event": event, "display_title": f"Appliance regressions (merge) for {sha}"}


def receipt(check, sha=SHA, run="42-1"):
    return {"source": sha, "check": check, "run": run, "output": "/nix/store/x", "completed_at": 1}


class ScopeTests(unittest.TestCase):
    def test_console_sources_and_the_adapter_the_tests_import_are_in_the_ui_gate(self):
        changed = ["ui/src/app.tsx", "src/management.js", "src/api.rs", "docs/x.md"]
        self.assertEqual(gates.relevant_paths("ui", changed), ["ui/src/app.tsx", "src/management.js"])
        self.assertEqual(gates.relevant_paths("ui", ["src/api.rs", "flake.nix"]), [])

    def test_only_listed_documentation_and_ci_paths_skip_the_appliance_gate(self):
        exempt = ["docs/src/reference/tests.md", "README.md", ".github/workflows/ci-public.yml",
                  "tests/test_merge_gates.py", "scripts/merge_gates.py", "LICENSE"]
        self.assertEqual(gates.relevant_paths("appliance", exempt), [])
        needed = ["src/api.rs", "flake.nix", "flake.lock", "nix/nat-test.nix", "ui/dist/management.js",
                  "scripts/community_release.py", "tests/console/run.sh", "docs.md", "nix/README.md",
                  "udev/x.rules", "Cargo.lock", "some/new/place"]
        self.assertEqual(gates.relevant_paths("appliance", needed), needed)

    def test_a_missing_or_new_branch_base_applies_the_gate(self):
        for base in ("", "0" * 40):
            with self.subTest(base=base):
                self.assertEqual(gates.scope("appliance", base, "HEAD", git=self.fail), "relevant=true\n")

    def test_an_uncomparable_base_applies_the_gate(self):
        failed = lambda *args: subprocess.CompletedProcess(args, 128, "", "fatal: bad revision")
        self.assertEqual(gates.scope("ui", OTHER, "HEAD", git=failed), "relevant=true\n")

    def test_both_sides_of_a_rename_count(self):
        seen = []

        def git(*args):
            seen.append(args)
            return subprocess.CompletedProcess(args, 0, "docs/a.md\0src/a.rs\0", "")
        self.assertEqual(gates.scope("appliance", OTHER, "HEAD", git=git), "relevant=true\n")
        self.assertIn("--no-renames", seen[0])
        self.assertIn(f"{OTHER}...HEAD", seen[0])
        docs = lambda *args: subprocess.CompletedProcess(args, 0, "docs/a.md\0README.md\0", "")
        self.assertEqual(gates.scope("appliance", OTHER, "HEAD", git=docs), "relevant=false\n")

    def test_scope_against_this_repository(self):
        # A real comparison: the commit against itself changes nothing.
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True)
        if head.returncode != 0:
            self.skipTest("not a git checkout")
        sha = head.stdout.strip()
        self.assertEqual(gates.scope("appliance", sha, sha), "relevant=false\n")


class PlanTests(unittest.TestCase):
    def outputs(self, *args):
        return dict(line.split("=", 1) for line in gates.plan(*args).splitlines())

    def test_the_merge_set_is_the_release_safety_floor_plus_the_browser_suites(self):
        self.assertTrue(gates.release.REQUIRED_SAFETY_CHECKS <= set(gates.MERGE_CHECKS))
        self.assertTrue({"console", "console-ux", "console-react"} <= set(gates.MERGE_CHECKS))
        out = self.outputs("merge", "github", CATALOG)
        self.assertEqual(json.loads(out["checks"]), list(gates.MERGE_CHECKS))
        self.assertNotIn("bgp", out["checks"])
        self.assertEqual(int(out["max_parallel"]), gates.release.HOSTED_PARALLEL)

    def test_full_runs_the_whole_catalog(self):
        out = self.outputs("full", "github", CATALOG)
        self.assertEqual(sorted(json.loads(out["checks"])), sorted(json.loads(CATALOG)["check"]))

    def test_timing_sensitive_checks_stay_on_github_runners(self):
        out = self.outputs("merge", "velstra-rel-abcdefgh12", CATALOG)
        for entry in json.loads(out["matrix"])["include"]:
            with self.subTest(check=entry["check"]):
                if entry["check"] in gates.release.TIMING_SENSITIVE_CHECKS:
                    self.assertEqual(entry["runs_on"], gates.release.HOSTED_LABEL)
                else:
                    self.assertEqual(entry["runs_on"], ["self-hosted", "linux", "x64", "velstra-rel-abcdefgh12"])

    def test_an_unknown_runner_scope_or_missing_check_fails(self):
        for args in (("merge", "my-laptop", CATALOG), ("some", "github", CATALOG),
                     ("merge", "github", json.dumps({"check": sorted(gates.release.REQUIRED_SAFETY_CHECKS)}))):
            with self.subTest(args=args[:2]), self.assertRaises(ValueError):
                gates.plan(*args)


class CollectTests(unittest.TestCase):
    CHECKS = ["nat", "commit"]

    def test_every_check_passed_with_a_receipt_for_the_commit(self):
        state, description, summary = gates.collect(SHA, self.CHECKS, [receipt("nat"), receipt("commit")],
                                                    "success", "42")
        self.assertEqual(state, "success")
        self.assertIn("2/2", description)
        self.assertEqual(summary["missing"], [])

    def test_a_missing_receipt_is_not_a_pass(self):
        state, _, summary = gates.collect(SHA, self.CHECKS, [receipt("nat")], "success", "42")
        self.assertEqual((state, summary["missing"]), ("failure", ["commit"]))

    def test_failed_skipped_or_cancelled_jobs_are_not_a_pass(self):
        for result in ("failure", "cancelled", "skipped", ""):
            with self.subTest(result=result):
                receipts = [receipt("nat"), receipt("commit")]
                self.assertEqual(gates.collect(SHA, self.CHECKS, receipts, result, "42")[0], "failure")

    def test_receipts_of_another_commit_or_run_are_foreign(self):
        for bad in (receipt("commit", sha=OTHER), receipt("commit", run="41-1"), receipt("commit", run="42")):
            with self.subTest(receipt=bad):
                state, _, summary = gates.collect(SHA, self.CHECKS, [receipt("nat"), bad], "success", "42")
                self.assertEqual(state, "failure")
                self.assertEqual(summary["missing"], ["commit"])

    def test_a_re_run_attempt_supersedes_the_first(self):
        receipts = [receipt("nat"), receipt("commit", run="42-1"), receipt("commit", run="42-2")]
        _, _, summary = gates.collect(SHA, self.CHECKS, receipts, "success", "42")
        self.assertEqual([r["run"] for r in summary["checks"]], ["42-1", "42-2"])

    def test_an_empty_plan_is_not_a_pass(self):
        self.assertEqual(gates.collect(SHA, [], [], "success", "42")[0], "failure")

    def test_the_command_writes_the_summary_and_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            receipts = Path(tmp, "receipts")
            receipts.mkdir()
            Path(receipts, "nat.json").write_text(json.dumps(receipt("nat")))
            Path(receipts, "broken.json").write_text("{")
            env = {"GITHUB_RUN_ID": "42", "GITHUB_REPOSITORY": REPO, "PATH": "/usr/bin:/bin"}
            result = subprocess.run([sys.executable, "-B", str(ROOT / "scripts/merge_gates.py"), "collect",
                                     "--sha", SHA, "--checks", json.dumps(self.CHECKS), "--jobs", "success",
                                     "--dir", str(receipts), "--output", str(Path(tmp, "out/evidence.json"))],
                                    capture_output=True, text=True, env=env, check=True)
            self.assertIn("state=failure\n", result.stdout)
            summary = json.loads(Path(tmp, "out/evidence.json").read_text())
            self.assertEqual(summary["missing"], ["commit"])
            self.assertEqual(summary["run_url"], RUN_URL)
            self.assertIn("::error", result.stderr)


class EvidenceTests(unittest.TestCase):
    def judge(self, statuses, run=None, sha=SHA):
        return gates.judge(REPO, sha, statuses, lambda run_id: run if run is not None else regressions_run(sha))

    def test_a_success_posted_by_a_regressions_run_for_this_commit_passes(self):
        ok, reason = self.judge([status()])
        self.assertTrue(ok, reason)

    def test_no_status_is_not_a_pass(self):
        self.assertFalse(self.judge([])[0])
        self.assertFalse(self.judge(None)[0])
        self.assertFalse(self.judge([status(context="ci/other")])[0])

    def test_only_the_newest_status_counts(self):
        self.assertFalse(self.judge([status("pending"), status("success")])[0])
        self.assertFalse(self.judge([status("failure"), status("success")])[0])
        self.assertTrue(self.judge([status("success"), status("failure")])[0])

    def test_a_status_from_a_person_or_another_workflow_is_not_evidence(self):
        self.assertFalse(self.judge([status(creator="someone")])[0])
        self.assertFalse(self.judge([status()], run=regressions_run(path=".github/workflows/ci-public.yml"))[0])
        self.assertFalse(self.judge([status(url="https://example.com/actions/runs/42")])[0])
        self.assertFalse(self.judge([status(url=f"https://github.com/other/repo/actions/runs/42")])[0])

    def test_a_ref_suffix_on_the_workflow_path_is_the_same_workflow(self):
        run = regressions_run() | {"path": gates.REGRESSIONS_WORKFLOW + "@refs/heads/main"}
        self.assertTrue(self.judge([status()], run=run)[0])
        other = regressions_run() | {"path": ".github/workflows/ci-public.yml@" + gates.REGRESSIONS_WORKFLOW}
        self.assertFalse(self.judge([status()], run=other)[0])

    def test_a_run_for_another_commit_is_not_evidence(self):
        self.assertFalse(self.judge([status()], run=regressions_run(sha=OTHER))[0])
        self.assertFalse(self.judge([status()], run=regressions_run(event="push"))[0])

    def test_a_short_or_malformed_sha_is_refused(self):
        for sha in ("abc", SHA.upper(), SHA + "0", None):
            with self.subTest(sha=sha), self.assertRaises(ValueError):
                gates.require_sha(sha)


class WorkflowTests(unittest.TestCase):
    def read(self, name):
        return (WORKFLOWS / name).read_text()

    def test_the_gate_jobs_keep_their_required_status_names(self):
        self.assertRegex(self.read("console-ui.yml"), r"(?m)^  console-ui:\n    name: console-ui$")
        self.assertRegex(self.read("appliance-evidence.yml"),
                         r"(?m)^  appliance-evidence:\n    name: appliance-evidence$")

    def test_required_gates_run_for_every_pull_request(self):
        # A workflow skipped by `paths:` leaves a required status waiting.
        for name in ("console-ui.yml", "appliance-evidence.yml"):
            with self.subTest(workflow=name):
                trigger = self.read(name).split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
                self.assertRegex(trigger, r"(?m)^  pull_request:$")
                self.assertNotIn("paths", trigger)

    def test_the_ui_gate_runs_every_package_script_before_and_after_building(self):
        text = self.read("console-ui.yml")
        order = ["npm ci", "npm run typecheck", "npm run format:check", "npm test",
                 "npm run check:assets", "npm run build", "git diff --exit-code"]
        positions = [text.index(step) for step in order]
        self.assertEqual(positions, sorted(positions))
        scripts = json.loads((ROOT / "ui/package.json").read_text())["scripts"]
        for script in ("typecheck", "test", "build", "check:assets", "format:check"):
            self.assertIn(script, scripts)

    def test_the_ui_gate_tests_the_pull_request_commit(self):
        self.assertIn("ref: ${{ github.event.pull_request.head.sha || github.sha }}", self.read("console-ui.yml"))
        self.assertIn("ref: ${{ github.event.pull_request.head.sha }}", self.read("appliance-evidence.yml"))

    def test_the_regressions_run_names_its_commit_and_the_status_the_gate_reads(self):
        text = self.read("appliance-regressions.yml")
        self.assertIn("run-name: Appliance regressions (${{ inputs.scope }}) for ${{ inputs.sha }}", text)
        self.assertEqual(Path(gates.REGRESSIONS_WORKFLOW).name, "appliance-regressions.yml")
        self.assertTrue((WORKFLOWS / gates.EVIDENCE_WORKFLOW).is_file())
        self.assertIn("merge_gates.py evidence", self.read(gates.EVIDENCE_WORKFLOW))

    def test_new_workflows_hold_no_secret_and_pin_every_action(self):
        for name in ("console-ui.yml", "appliance-evidence.yml", "appliance-regressions.yml"):
            text = self.read(name)
            with self.subTest(workflow=name):
                self.assertNotIn("secrets.", text)
                self.assertRegex(text, r"(?m)^permissions:\n  contents: read\n")
                for action in re.findall(r"(?m)^\s*(?:- )?uses: (\S+)", text):
                    self.assertRegex(action, r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")

    def test_the_self_hosted_runners_are_named_only_by_their_label(self):
        # Owner decision: no provider, host name or address in the repository.
        leak = re.compile(r"\bcloud\b|\b\d{1,3}(?:\.\d{1,3}){3}\b", re.I)
        for path in (WORKFLOWS / "appliance-regressions.yml", ROOT / "scripts/merge_gates.py",
                     ROOT / "docs/src/reference/tests.md", ROOT / "CONTRIBUTING.md"):
            with self.subTest(path=path.name):
                self.assertIsNone(leak.search(path.read_text()))


if __name__ == "__main__":
    unittest.main()
