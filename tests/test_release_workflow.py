"""The Community release workflow can build images on GitHub's Ubuntu 24.04 runners."""
import importlib.util
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/release-community.yml"
USERNS = "sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0"
# The only label a job that builds, signs, packages or publishes may run on.
HOSTED = "ubuntu-24.04"
SELECTED_RUNNER = "${{ matrix.runs_on }}"
RETRY_IF = "if: steps.checkout.outcome == 'failure'"
# wizard-encrypted in release run 45345375933, the longest healthy regression
# job; runners are slower still under night-time load.
SLOWEST_HEALTHY_REGRESSION_MINUTES = 80
WORKFLOWS = ("release-community.yml", "ci-public.yml")

# The scripts import each other, as they do when the workflow runs them.
sys.path.insert(0, str(ROOT / "scripts"))
_spec = importlib.util.spec_from_file_location("community_release", ROOT / "scripts/community_release.py")
release = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(release)


def jobs(text):
    """Map each top-level job name to its block of lines."""
    body = text.split("\njobs:\n", 1)[1]
    parts = re.split(r"(?m)^  ([a-z][a-z-]*):\n", body)
    return dict(zip(parts[1::2], parts[2::2]))


def steps(block):
    """The job's steps, each as its own text, without comment lines."""
    text = block.split("\n    steps:\n", 1)[1]
    text = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    return [step.rstrip("\n") + "\n" for step in re.split(r"(?m)^      - ", text)[1:]]


def step_id(step):
    """A step's `id:`, or None."""
    found = re.search(r"(?m)^\s*id: (\S+)$", step)
    return found.group(1) if found else None


def needs(block):
    """The job's `needs:` as a list of job names."""
    found = re.search(r"(?m)^    needs: (?:\[(.*)\]|(\S+))$", block)
    if not found:
        return []
    return [name.strip() for name in (found.group(1) or found.group(2)).split(",")]


def outputs(block):
    """The job's `outputs:` as {name: expression}."""
    found = re.search(r"(?m)^    outputs:\n((?:      [a-z_]+: .*\n)+)", block)
    return dict(re.findall(r"(?m)^      ([a-z_]+): (.*)$", found.group(1))) if found else {}


def inputs(step):
    """A step's `with:` block, or "" when it has none."""
    return step.split("with:\n", 1)[1] if "with:\n" in step else ""


class ReleaseWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.jobs = jobs(WORKFLOW.read_text())

    def test_every_job_that_builds_lifts_the_userns_restriction_before_nix(self):
        # Image derivations unshare a user namespace; Ubuntu 24.04 runners
        # refuse that by default ("write failed /proc/self/uid_map").
        for name in ("regressions", "build", "sign", "package"):
            block = self.jobs[name]
            self.assertIn(USERNS, block, name)
            self.assertLess(block.index(USERNS), block.index("cachix/install-nix-action"), name)

    def test_checks_run_with_enough_parallelism_to_finish_in_hours(self):
        self.assertIn("max-parallel: ${{ fromJSON(needs.plan.outputs.regression_max_parallel) }}",
                      self.jobs["regressions"])
        hosted = release.regression_runner("github")["max_parallel"]
        self.assertGreaterEqual(hosted, 16)
        # GitHub Free runs 20 hosted jobs at once, and build runs alongside.
        self.assertLess(hosted, 20)
        self.assertGreater(release.regression_runner("velstra-rel-a1b2c3d4")["max_parallel"], hosted)

    def test_only_the_regressions_may_leave_github_hosted_runners(self):
        # No key, no signed byte and no release artifact may reach a runner
        # the project operates itself.
        for name, block in self.jobs.items():
            with self.subTest(job=name):
                runs_on = re.findall(r"(?m)^    runs-on: (.*)$", block)
                self.assertEqual(runs_on, [SELECTED_RUNNER if name == "regressions" else HOSTED])
                if name not in ("plan", "regressions"):
                    self.assertNotIn("regression_matrix", block)
                    self.assertNotIn("matrix.runs_on", block)
                    self.assertNotIn("inputs.regression_runner", block)
        regressions = self.jobs["regressions"]
        self.assertIn("matrix: ${{ fromJSON(needs.plan.outputs.regression_matrix) }}", regressions)
        # The re-run policy knows a regression job by this name only.
        self.assertRegex(regressions, r"(?m)^    name: regressions \(\$\{\{ matrix\.check \}\}\)$")
        self.assertTrue(release.release_attempts.REGRESSION.fullmatch("regressions (ha-pair)"))

    def test_a_self_hosted_regression_job_holds_no_secret_and_may_write_nothing(self):
        block = self.jobs["regressions"]
        for forbidden in ("secrets.", "environment:", "vars.", "GH_TOKEN", "github.token"):
            self.assertNotIn(forbidden, block)
        self.assertRegex(block, r"(?m)^    permissions:\n      contents: read\n    [^ ]")

    def test_the_plan_validates_the_runner_choice_before_any_regression(self):
        text = WORKFLOW.read_text()
        dispatch = text.split("workflow_dispatch:\n", 1)[1].split("\npermissions:", 1)[0]
        self.assertRegex(dispatch, r"(?m)^      regression_runner:\n(?:        .*\n)*        default: github\n")
        self.assertRegex(dispatch, r"(?m)^      regression_runner:\n(?:        .*\n)*        type: string\n")
        plan = self.jobs["plan"]
        self.assertIn("REGRESSION_RUNNER: ${{ inputs.regression_runner || 'github' }}", plan)
        self.assertRegex(plan, r'\n            python3 scripts/community_release.py runner --runner "\$REGRESSION_RUNNER"'
                               r' --catalog "\$catalog"\n          \} >> "\$GITHUB_OUTPUT"\n')
        self.assertIn('\n          catalog=$(python3 scripts/community_release.py checks)\n', plan)
        self.assertIn('\n            echo "matrix=$catalog"\n', plan)
        for output in ("regression_runner", "regression_matrix", "regression_max_parallel"):
            self.assertIn(f"{output}: ${{{{ steps.plan.outputs.{output} }}}}", plan)

    def test_the_release_record_learns_which_runners_ran_the_regressions(self):
        for name in ("package", "seal", "publish"):
            with self.subTest(job=name):
                self.assertIn("RELEASE_REGRESSION_RUNNER: ${{ needs.plan.outputs.regression_runner }}",
                              self.jobs[name])

    def test_the_self_hosted_runner_may_have_lifted_the_userns_restriction_already(self):
        step = next(s for s in steps(self.jobs["regressions"]) if USERNS in s)
        self.assertIn("/proc/sys/kernel/apparmor_restrict_unprivileged_userns", step)

    def test_every_job_retries_a_failed_checkout_once_after_a_pause(self):
        # One unreachable github.com used to end the whole release run: the
        # action's own three attempts took about 7 min and then failed.
        for name, block in self.jobs.items():
            with self.subTest(job=name):
                all_steps = steps(block)
                checkouts = [s for s in all_steps if "uses: actions/checkout@" in s]
                self.assertEqual(len(checkouts), 2)
                first, retry = checkouts
                self.assertTrue(first.startswith("id: checkout\n"), first)
                self.assertIn("continue-on-error: true", first)
                self.assertIn(RETRY_IF, retry)
                sha = re.compile(r"uses: (actions/checkout@[0-9a-f]{40})")
                self.assertEqual(sha.search(first).group(1), sha.search(retry).group(1))
                self.assertEqual(inputs(first), inputs(retry))
                at = all_steps.index(first)
                pause, again = all_steps[at + 1], all_steps[at + 2]
                self.assertIn(RETRY_IF, pause)
                self.assertRegex(pause, r"run: sleep \d+")
                self.assertIs(again, retry)

    def test_a_hung_regression_costs_hours_not_six(self):
        timeout = int(re.search(r"timeout-minutes: (\d+)", self.jobs["regressions"]).group(1))
        self.assertLess(timeout, 360)
        # Room for the slowest healthy job to stall at its very end, sit out
        # the stall limit and then run in full once more.
        self.assertGreaterEqual(timeout, 2 * SLOWEST_HEALTHY_REGRESSION_MINUTES
                                + release.STALL_SECONDS // 60)


    def test_a_failed_job_may_run_again_up_to_attempt_three(self):
        self.assertEqual(release.release_attempts.MAX_ATTEMPT, 3)
        first_only = 'test "$GITHUB_RUN_ATTEMPT" = 1'
        self.assertIn(first_only, self.jobs["plan"])
        at_most = 'test "$GITHUB_RUN_ATTEMPT" -le 3'
        for name, command in (("build", "community_release.py build"), ("regressions", "community_release.py checks")):
            with self.subTest(job=name):
                block = self.jobs[name]
                self.assertNotIn(first_only, block)
                self.assertIn(at_most, block)
                self.assertLess(block.index(at_most), block.index(command))

    def test_a_job_run_again_never_collides_with_its_earlier_upload(self):
        # A job that failed after its upload (the CVE verdict is kept on
        # failure) would fail again on the name it already used; deleting the
        # old artifact first is best effort only. Every job takes its input by
        # artifact ID, so each attempt uploads under its own name instead.
        self.assertNotIn("overwrite:", WORKFLOW.read_text())
        for name, block in self.jobs.items():
            all_steps = steps(block)
            for step in all_steps:
                if "uses: actions/upload-artifact@" not in step:
                    continue
                with self.subTest(job=name, step=step.splitlines()[0]):
                    upload = re.search(r"(?m)^          name: (.*)$", inputs(step)).group(1)
                    if name == "regressions":
                        # The receipt keeps its name for package's check-* download;
                        # it is the last step, so a failed job never uploaded it.
                        self.assertEqual(upload, "check-${{ matrix.check }}")
                        self.assertIs(step, all_steps[-1])
                    else:
                        self.assertTrue(upload.endswith("-attempt-${{ github.run_attempt }}"), upload)

    def test_the_release_never_names_where_the_self_hosted_runners_live(self):
        # Owner decision: self-hosted ephemeral runners and their run label,
        # no provider, host name or address.
        leak = re.compile(r"\bcloud\b|project's own|\b\d{1,3}(?:\.\d{1,3}){3}\b", re.I)
        for path in (WORKFLOW, ROOT / "docs/releases.md", *(ROOT / "scripts" / f"{n}.py" for n in (
                "community_release", "publish_community", "release_attempts", "check_release_environment"))):
            with self.subTest(path=path.name):
                self.assertEqual(leak.findall(path.read_text()), [])

    def test_every_protected_job_checks_the_attempt_before_it_acts(self):
        for name, environment, action in (("sign", "community-signing", "community_release.py sign"),
                                          ("seal", "community-attestation", "community_release.py seal"),
                                          ("publish", "community-publish", "publish_community.py")):
            with self.subTest(job=name):
                block = self.jobs[name]
                check = f"check_release_environment.py {environment} --approved"
                self.assertIn(check, block)
                self.assertLess(block.index(check), block.index(action))

    def test_the_package_job_reads_which_attempt_ran_each_check(self):
        aggregate = next(s for s in steps(self.jobs["package"]) if "community_release.py aggregate" in s)
        self.assertIn("GH_TOKEN: ${{ github.token }}", aggregate)

    def test_every_step_that_judges_the_attempts_can_read_them(self):
        # In attempt 2 or 3 these commands ask GitHub which job ran in which
        # attempt; without a token gh refuses, and the release job fails.
        commands = ("community_release.py aggregate", "community_release.py validate",
                    "community_release.py seal", "community_release.py verify", "--approved")
        for name, block in self.jobs.items():
            job_env = block.split("\n    steps:\n", 1)[0]
            for step in steps(block):
                if any(command in step for command in commands):
                    with self.subTest(job=name, step=step.splitlines()[0]):
                        self.assertTrue("GH_TOKEN: ${{ github.token }}" in step
                                        or "GH_TOKEN: ${{ github.token }}" in job_env)

    def test_a_release_is_dispatched_from_main_or_a_maintenance_branch(self):
        plan = self.jobs["plan"]
        self.assertNotIn("origin/main", plan)
        self.assertIn('python3 scripts/community_release.py branch --ref "$GITHUB_REF" --version "$REQUESTED_VERSION"',
                      plan)
        # Before anything the run produces is trusted.
        self.assertLess(plan.index("community_release.py branch"), plan.index("community_release.py checks"))
        dispatched = ("github.event_name == 'workflow_dispatch'",
                      "(github.ref == 'refs/heads/main' || startsWith(github.ref, 'refs/heads/release/'))")
        for name in ("sign", "publish"):
            with self.subTest(job=name):
                condition = re.search(r"(?m)^    if: (.*)$", self.jobs[name]).group(1)
                for part in dispatched:
                    self.assertIn(part, condition)

    def test_public_ci_runs_on_the_maintenance_branches(self):
        for name in ("ci-public.yml", "docs.yml"):
            with self.subTest(workflow=name):
                push = (ROOT / ".github/workflows" / name).read_text().split("\n  push:\n", 1)[1]
                self.assertRegex(push, r"^(?:    #.*\n)*    branches: \[main, 'release/\*\*'\]\n")

    def test_no_workflow_writes_python_bytecode_into_the_checkout(self):
        # A .pyc in the checkout used to change the flake source of every job.
        for name in ("release-community.yml", "ci-public.yml"):
            with self.subTest(workflow=name):
                top = (ROOT / ".github/workflows" / name).read_text().split("\njobs:\n", 1)[0]
                self.assertRegex(top, r"(?m)^env:\n(?:  .*\n)*  PYTHONDONTWRITEBYTECODE: '1'$")

    def test_the_flake_source_leaves_python_bytecode_out(self):
        flake = (ROOT / "flake.nix").read_text()
        self.assertIn('notBytecode = path: _: baseNameOf path != "__pycache__" && !(lib.hasSuffix ".pyc" path);',
                      flake)
        self.assertNotIn("lib.cleanSourceFilter path type\n", flake.split("sourceFilter = ", 1)[1])
        self.assertNotIn("${./tests/console}", flake)

    def test_one_github_hosted_job_writes_the_ci_cache_and_only_from_main_or_release_branches(self):
        for name in WORKFLOWS:
            with self.subTest(workflow=name):
                all_jobs = jobs((ROOT / ".github/workflows" / name).read_text())
                self.assertEqual([j for j, b in all_jobs.items() if "actions/cache/save@" in b], ["cache-build"])
                # Only cache-build names an environment besides the release
                # gates, and it always does: no environment expression.
                environments = {j: re.findall(r"(?m)^    environment: (.*)$", b) for j, b in all_jobs.items()}
                self.assertEqual(environments["cache-build"], ["ci-cache"])
                self.assertEqual(environments["cache"], [])
                for job, block in all_jobs.items():
                    with self.subTest(job=job):
                        if job != "cache-build":
                            self.assertNotIn("NIX_CI_CACHE_SIGNING_KEY", block)
                        self.assertFalse(any("${{" in e for e in environments[job]))
                for job in ("cache", "cache-build"):
                    block = all_jobs[job]
                    self.assertRegex(block, r"(?m)^    runs-on: ubuntu-24\.04$")
                    self.assertRegex(block, r"(?m)^    permissions:\n      contents: read\n    [^ ]")
                    # Neither fails the run: every step continues on error.
                    for step in steps(block):
                        self.assertIn("continue-on-error: true", step, f"{job}: {step.splitlines()[0]}")
                cache, build = all_jobs["cache"], all_jobs["cache-build"]
                by_id = {step_id(s): s for s in steps(cache)}
                self.assertIn("ci_cache.py key", by_id["key"])
                self.assertIn("if: steps.restore.outputs.cache-hit == 'true'", by_id["verify"])
                self.assertIn("ci_cache.py verify", by_id["verify"])
                result = by_id["result"]
                self.assertIn("if: always()", result)
                # A restored entry is named only when it verified; a build is
                # asked for only from a run that may write (ci_cache.py writer),
                # and a bad entry is never replaced under its key.
                self.assertIn('if [ "$VERIFIED" = success ]; then\n            key=$KEY', result)
                self.assertIn('elif [ -n "$KEY" ] && [ "$WRITER" = true ]; then\n            build=true', result)
                self.assertIn("save_key=$KEY-run-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT", result)
                self.assertIn("WRITER: ${{ steps.key.outputs.writer }}", result)
                self.assertRegex(build, r"(?m)^    needs: cache\n    if: needs\.cache\.outputs\.build == 'true'\n")
                build_steps = {step_id(s): s for s in steps(build)}
                self.assertEqual([s for s in steps(build) if "secrets." in s], [build_steps["export"]])
                self.assertIn("if: steps.build.outcome == 'success'", build_steps["export"])
                self.assertIn("key: ${{ needs.cache.outputs.save_key }}", build_steps["save"])
                self.assertIn('if [ "$SAVED" = success ]; then key=$SAVE_KEY; else key=; fi', build_steps["result"])
                self.assertLess(int(re.search(r"timeout-minutes: (\d+)", build_steps["build"]).group(1)) + 30,
                                int(re.search(r"(?m)^    timeout-minutes: (\d+)$", build).group(1)))

    def test_a_skipped_cache_build_skips_nothing_downstream(self):
        """cache-build is skipped whenever the kernel is already cached. A job
        without a status function in its `if:` runs only when every ancestor
        succeeded, so a skipped cache-build would skip it (1.0.2's first run:
        sign, package, seal and publish all skipped on a green run)."""
        tolerated = {"cache", "cache-build"}
        for name in ("release-community.yml", "ci-public.yml"):
            all_jobs = jobs((ROOT / ".github/workflows" / name).read_text())

            def direct(job):
                found = re.search(r"(?m)^    needs: (\[[^\]]*\]|\S+)$", all_jobs[job])
                return [] if not found else [n.strip() for n in found.group(1).strip("[]").split(",")]

            def ancestors(job):
                seen = set()
                todo = direct(job)
                while todo:
                    need = todo.pop()
                    if need not in seen:
                        seen.add(need)
                        todo.extend(direct(need))
                return seen

            for job in all_jobs:
                if "cache-build" not in ancestors(job) or job == "cache-build":
                    continue
                with self.subTest(workflow=name, job=job):
                    found = re.search(r"(?m)^    if: (.*)$", all_jobs[job])
                    self.assertIsNotNone(found, "no if: means the implicit success() of every ancestor")
                    condition = found.group(1)
                    self.assertTrue(condition.startswith("${{ !cancelled()"), condition)
                    checked = set(re.findall(r"needs\.([a-z-]+)\.result == 'success'", condition))
                    covered = checked | {a for c in checked for a in ancestors(c)}
                    for need in direct(job):
                        if need not in tolerated:
                            self.assertIn(need, covered, f"{job} runs without {need} succeeding")

    def test_the_ci_cache_is_read_by_exact_key_before_any_nix_evaluation(self):
        consumers = {"release-community.yml": {"regressions": "community_release.py checks",
                                               "build": "community_release.py build",
                                               "package": "release_transfer.py"},
                     "ci-public.yml": {"kernel-verifier": "nix build"}}
        for name, expected in consumers.items():
            all_jobs = jobs((ROOT / ".github/workflows" / name).read_text())
            readers = sorted(job for job, block in all_jobs.items()
                             if "actions/cache/restore@" in block and job not in ("cache", "cache-build"))
            self.assertEqual(readers, sorted(expected), name)
            for job, first_use in expected.items():
                with self.subTest(workflow=name, job=job):
                    block = all_jobs[job]
                    self.assertRegex(block, r"(?m)^    needs: \[(.*, )?cache, cache-build\]$")
                    # It runs whatever became of the cache jobs.
                    self.assertRegex(block, r"(?m)^    if: \$\{\{ !cancelled\(\)( && needs\.(plan|sign)\.result == "
                                            r"'success')? \}\}$")
                    restore = next(s for s in steps(block) if "actions/cache/restore@" in s)
                    self.assertIn("key: ${{ needs.cache-build.outputs.key || needs.cache.outputs.key }}", restore)
                    self.assertIn("path: /tmp/sentinel-ci-nix-cache", restore)
                    self.assertNotIn("restore-keys", restore)
                    self.assertIn("if: needs.cache-build.outputs.key != '' || needs.cache.outputs.key != ''", restore)
                    use = next(s for s in steps(block) if "ci_cache.py use" in s)
                    self.assertIn("if: steps.ci-cache.outputs.cache-hit == 'true'", use)
                    # The trusted key comes from the checkout (nix/ci-cache.pub).
                    self.assertIn('run: python3 -B scripts/ci_cache.py use >> "$GITHUB_ENV"', use)
                    self.assertLess(block.index("ci_cache.py use"), block.index(first_use))
                    self.assertNotIn("actions/cache/save@", block)

    def test_the_image_cve_gate_judges_against_the_snapshot_of_the_run_start(self):
        # A grype database published while the image builds must not change the
        # verdict. The plan (attempt 1 only) snapshots the scanner data, and every
        # build attempt judges against exactly that, fetched by ID and digest.
        text = WORKFLOW.read_text()
        self.assertNotIn("grype db update", text)
        plan = self.jobs["plan"]
        self.assertEqual(outputs(plan)["scanner_snapshot"], "${{ steps.snapshot.outputs.artifact-id }}")
        self.assertEqual(outputs(plan)["scanner_snapshot_digest"], "${{ steps.snapshot.outputs.artifact-digest }}")
        # The build may only start after the plan, so the snapshot exists; and
        # every plan output it reads is one the plan declares.
        self.assertIn("plan", needs(self.jobs["build"]))
        consumed = set(re.findall(r"needs\.plan\.outputs\.([a-z_]+)", self.jobs["build"]))
        self.assertTrue({"scanner_snapshot", "scanner_snapshot_digest"} <= consumed)
        self.assertTrue(consumed <= set(outputs(plan)), consumed - set(outputs(plan)))
        plan_steps = steps(plan)
        take = next(step for step in plan_steps if "scanner_snapshot.py take" in step)
        self.assertIn('test "$GITHUB_RUN_ATTEMPT" = 1', take)
        # A slow 360 MB download has its own limit inside the plan's.
        step_limit = int(re.search(r"(?m)^\s*timeout-minutes: (\d+)$", take).group(1))
        plan_limit = int(re.search(r"(?m)^    timeout-minutes: (\d+)$", plan).group(1))
        self.assertGreaterEqual(plan_limit - step_limit, 30)
        upload = next(step for step in plan_steps if step_id(step) == "snapshot")
        self.assertIn("uses: actions/upload-artifact@", upload)
        self.assertLess(plan_steps.index(take), plan_steps.index(upload))
        gate = next(step for step in steps(self.jobs["build"]) if "image_cve_gate.py run" in step)
        self.assertIn("SNAPSHOT: ${{ needs.plan.outputs.scanner_snapshot }}", gate)
        self.assertIn("SNAPSHOT_DIGEST: ${{ needs.plan.outputs.scanner_snapshot_digest }}", gate)
        self.assertIn('release_transfer.py --id "$SNAPSHOT" --digest "$SNAPSHOT_DIGEST"', gate)
        self.assertIn('--snapshot "$RUNNER_TEMP/scanner-snapshot" --require-snapshot', gate)
        self.assertLess(gate.index("release_transfer.py"), gate.index("image_cve_gate.py run"))

    def test_new_actions_are_pinned_by_full_commit(self):
        for name in WORKFLOWS:
            for action in re.findall(r"uses: (actions/cache/[a-z]+@\S+)", (ROOT / ".github/workflows" / name).read_text()):
                with self.subTest(workflow=name, action=action):
                    self.assertRegex(action, r"@[0-9a-f]{40}$")

    def test_the_re_run_policy_may_read_failure_annotations(self):
        text = WORKFLOW.read_text()
        top = text.split("\njobs:\n", 1)[0]
        self.assertRegex(top, r"(?m)^permissions:\n(?:  .*\n)*  checks: read$")
        self.assertRegex(self.jobs["publish"], r"    permissions:\n(?:      .*\n)*      checks: read\n")

if __name__ == "__main__":
    unittest.main()
