#!/usr/bin/env python3
"""Merge gates: which evidence a pull request needs, and whether it exists.

Two gates sit beside the Rust checks of Public CI (docs/src/reference/tests.md,
"Merge gates"):

* console-ui (.github/workflows/console-ui.yml) runs the console's npm checks
  on the pull request's own commit when it touches the console sources.
* appliance-evidence (.github/workflows/appliance-evidence.yml) passes a pull
  request that changes nothing the appliance is built from. Any other pull
  request passes only once Appliance regressions
  (.github/workflows/appliance-regressions.yml) has run the VM checks on
  exactly its head commit and posted the commit status CONTEXT there. No
  status, a pending or failed one, or one that a run of another workflow
  posted is no evidence, and the gate fails.

Commands:
  scope     --gate ui|appliance --base SHA --head REV
            GITHUB_OUTPUT line `relevant=true|false`. Whatever cannot be
            compared (no base, an unknown commit) is relevant: fail closed.
  plan      --scope merge|full --runner RUNNER --catalog JSON
            GITHUB_OUTPUT lines checks=, matrix=, max_parallel= for the
            regression matrix (`community_release.py checks` prints the catalog).
  collect   --sha SHA --checks JSON --dir DIR --jobs RESULT --output FILE
            Validate the receipts the VM checks left, write the evidence
            summary and print GITHUB_OUTPUT lines state= and description=.
            Exits 0 with state=failure when anything is missing.
  status    --repo OWNER/NAME --sha SHA --state STATE --description TEXT
            Post CONTEXT on the commit, linked to this workflow run.
  evidence  --repo OWNER/NAME --sha SHA
            Exit 0 only if valid VM regression evidence exists for SHA.
  recheck   --repo OWNER/NAME --sha SHA
            Re-run the newest appliance-evidence check of SHA, if there is one.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import community_release as release  # noqa: E402

# The commit status Appliance regressions posts, and the only one the
# appliance-evidence check accepts.
CONTEXT = "appliance/vm-regressions"
REGRESSIONS_WORKFLOW = ".github/workflows/appliance-regressions.yml"
EVIDENCE_WORKFLOW = "appliance-evidence.yml"
STATUS_CREATOR = "github-actions[bot]"
SHA = re.compile(r"[0-9a-f]{40}")
STATES = ("pending", "success", "failure", "error")

# What the console build reads: ui/ and the legacy page's adapter the tests
# import (flake.nix, sentinelFrontend), plus this gate's own definition.
UI_PATHS = ("ui/", "src/management.js", ".github/workflows/console-ui.yml", "scripts/merge_gates.py")

# Changes no appliance image, VM check or browser check is built from. Every
# other path needs VM evidence: a path missing here costs a regression run,
# never a pass without one.
APPLIANCE_EXEMPT = (
    "docs/", ".github/",
    # CLA.md no longer exists; it stays listed so its deletion is exempt too.
    "README.md", "CHANGELOG.md", "CONTRIBUTING.md", "CODE_OF_CONDUCT.md", "DCO", "CLA.md",
    "SECURITY.md", "SUPPORT.md", "DESIGN.md", "UX-CONTRACT.md", "LICENSE",
    "scripts/merge_gates.py",
)
# Host-only unit tests of the CI and release tooling (tests/test_*.py).
APPLIANCE_EXEMPT_PATTERN = re.compile(r"tests/test_[\w-]+\.py")

# The merge gate's VM set: the release's mandatory safety floor plus the
# browser suites that drive the console the image embeds. A release runs the
# whole catalog (scope full).
BROWSER_CHECKS = frozenset({"console", "console-ux", "console-react"})
MERGE_CHECKS = tuple(sorted(release.REQUIRED_SAFETY_CHECKS | BROWSER_CHECKS))


def matches(path, rules):
    """Whether `path` is one of `rules`: a directory prefix (ending in /) or a file."""
    return any(path.startswith(rule) if rule.endswith("/") else path == rule for rule in rules)


def relevant_paths(gate, paths):
    """The changed paths that bring the pull request under `gate`."""
    if gate == "ui":
        return [p for p in paths if matches(p, UI_PATHS)]
    if gate == "appliance":
        return [p for p in paths
                if not matches(p, APPLIANCE_EXEMPT) and not APPLIANCE_EXEMPT_PATTERN.fullmatch(p)]
    raise ValueError(f"unknown gate {gate!r}")


def changed_paths(base, head, git=None):
    """Paths changed from the merge base of `base` and `head` to `head`, both
    sides of a rename included; None when they cannot be compared."""
    if not base or set(base) == {"0"}:
        return None
    git = git or (lambda *args: subprocess.run(["git", *args], cwd=ROOT, capture_output=True,
                                               text=True, check=False))
    result = git("diff", "--name-only", "--no-renames", "-z", f"{base}...{head}")
    if result.returncode != 0:
        print(f"::warning title=Path scope unknown::git diff {base}...{head} failed: "
              f"{result.stderr.strip()[-500:]}", file=sys.stderr)
        return None
    return [p for p in result.stdout.split("\0") if p]


def scope(gate, base, head, git=None):
    """GITHUB_OUTPUT text for the gate's decision, with the reason on stderr."""
    paths = changed_paths(base, head, git)
    if paths is None:
        print(f"{gate}: no comparable base; the gate applies", file=sys.stderr)
        return "relevant=true\n"
    hits = relevant_paths(gate, paths)
    for path in hits:
        print(f"{gate}: {path}", file=sys.stderr)
    print(f"{gate}: {len(hits)} of {len(paths)} changed paths are in scope", file=sys.stderr)
    return f"relevant={'true' if hits else 'false'}\n"


def plan(scope_name, runner, catalog):
    """GITHUB_OUTPUT text: the checks to run and their matrix."""
    names = json.loads(catalog)["check"]
    release.validate_catalog(names)
    if scope_name == "merge":
        wanted = list(MERGE_CHECKS)
    elif scope_name == "full":
        wanted = sorted(names)
    else:
        raise ValueError("scope must be merge or full")
    missing = sorted(set(wanted) - set(names))
    if missing:
        raise ValueError("the commit exports no check named " + ", ".join(missing))
    chosen = release.regression_runner(runner)
    hosted = release.HOSTED_LABEL
    # The timing-sensitive checks stay on GitHub's runners, as in a release.
    include = [{"check": name,
                "runs_on": hosted if name in release.TIMING_SENSITIVE_CHECKS else chosen["runs_on"]}
               for name in wanted]
    parallel = release.HOSTED_PARALLEL if any(e["runs_on"] == hosted for e in include) \
        else chosen["max_parallel"]
    compact = {"separators": (",", ":")}
    return (f"checks={json.dumps(wanted, **compact)}\n"
            f"matrix={json.dumps({'include': include}, **compact)}\n"
            f"max_parallel={parallel}\n")


def receipt_attempt(receipt, run_id):
    """The run attempt a receipt of this run records, or None."""
    found = re.fullmatch(rf"{re.escape(str(run_id))}-([1-9][0-9]*)", str(receipt.get("run", "")))
    return int(found.group(1)) if found else None


def collect(sha, checks, receipts, jobs_result, run_id):
    """(state, description, summary) for the commit status. Success needs every
    planned check's job to have passed and to have left a receipt of this run
    for exactly `sha`; anything else is a failure."""
    problems = []
    if jobs_result != "success":
        problems.append(f"VM check jobs ended {jobs_result or 'without running'}")
    latest = {}
    for receipt in receipts:
        attempt = receipt_attempt(receipt, run_id) if isinstance(receipt, dict) else None
        if attempt is None or receipt.get("source") != sha or receipt.get("check") not in checks:
            problems.append(f"foreign receipt {json.dumps(receipt)[:200]}")
            continue
        name = receipt["check"]
        if name not in latest or attempt > receipt_attempt(latest[name], run_id):
            latest[name] = receipt
    missing = [name for name in checks if name not in latest]
    if missing:
        problems.append(f"{len(missing)} checks left no receipt: " + ", ".join(missing))
    state = "failure" if problems or not checks else "success"
    description = (f"{len(latest)}/{len(checks)} VM checks passed on this commit" if state == "success"
                   else f"{len(checks) - len(missing)}/{len(checks)} receipts; not a pass")
    summary = {"source": sha, "context": CONTEXT, "state": state, "run": str(run_id),
               "checks": [latest[n] for n in checks if n in latest], "missing": missing,
               "problems": problems,
               "scope": "source-regressions-of-one-commit-not-a-release-certificate"}
    return state, description, summary


def run_url(environ=os.environ):
    return (f"{environ.get('GITHUB_SERVER_URL', 'https://github.com')}/{environ['GITHUB_REPOSITORY']}"
            f"/actions/runs/{environ['GITHUB_RUN_ID']}")


def gh_api(*args):
    """`gh api` with the job's token; the parsed JSON answer."""
    result = subprocess.run(["gh", "api", *args], capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"gh api {args[-1]} failed: {result.stderr.strip()[-500:]}")
    return json.loads(result.stdout) if result.stdout.strip() else None


def require_sha(sha):
    if not isinstance(sha, str) or not SHA.fullmatch(sha):
        raise ValueError("a full 40-character lowercase commit SHA is required")
    return sha


def judge(repo, sha, statuses, fetch_run, server="https://github.com"):
    """(ok, reason): whether the newest CONTEXT status on `sha` is a success,
    created by GitHub Actions and linking a dispatched run of the regressions
    workflow whose title names `sha`. The status carries the verdict: anyone
    with write access can post statuses, so this guards against mistakes and
    other workflows, not against a maintainer forging one."""
    ours = [s for s in statuses or [] if isinstance(s, dict) and s.get("context") == CONTEXT]
    if not ours:
        return False, f"no {CONTEXT} status on {sha}: no VM regression run has reported on this commit"
    # The API lists a commit's statuses newest first.
    newest = ours[0]
    if newest.get("state") != "success":
        return False, f"{CONTEXT} is {newest.get('state')} on {sha}: {newest.get('target_url')}"
    if (newest.get("creator") or {}).get("login") != STATUS_CREATOR:
        return False, f"{CONTEXT} on {sha} was not posted by a workflow run"
    link = re.fullmatch(rf"{re.escape(server)}/{re.escape(repo)}/actions/runs/([0-9]+)(?:/.*)?",
                        newest.get("target_url") or "")
    if not link:
        return False, f"{CONTEXT} on {sha} links no workflow run of {repo}"
    run = fetch_run(link.group(1))
    # The API may append "@<ref>" to the workflow path.
    if not isinstance(run, dict) or str(run.get("path", "")).split("@", 1)[0] != REGRESSIONS_WORKFLOW:
        return False, f"{CONTEXT} on {sha} was posted by a run of another workflow"
    if run.get("event") != "workflow_dispatch" or sha not in (run.get("display_title") or ""):
        return False, f"run {link.group(1)} did not test {sha}"
    return True, f"VM regressions passed on {sha}: {newest['target_url']}"


def evidence(repo, sha):
    require_sha(sha)
    statuses = gh_api(f"repos/{repo}/commits/{sha}/statuses?per_page=100")
    ok, reason = judge(repo, sha, statuses, lambda run: gh_api(f"repos/{repo}/actions/runs/{run}"),
                       os.environ.get("GITHUB_SERVER_URL", "https://github.com"))
    if ok:
        print(reason)
        return 0
    print(f"::error title=No appliance evidence::{reason}. A maintainer runs "
          f"`gh workflow run appliance-regressions.yml -f sha={sha}` after reviewing the change; "
          "this check is re-run when it reports.")
    return 1


def post_status(repo, sha, state, description):
    require_sha(sha)
    if state not in STATES:
        raise ValueError(f"state must be one of {', '.join(STATES)}")
    gh_api("--method", "POST", f"repos/{repo}/statuses/{sha}", "-f", f"state={state}",
           "-f", f"context={CONTEXT}", "-f", f"description={description[:140]}",
           "-f", f"target_url={run_url()}")
    print(f"{CONTEXT}={state} on {sha}: {description}")


def recheck(repo, sha):
    """Re-run the newest appliance-evidence check of `sha` so it judges the new
    status: a later failure must turn an earlier green check red too. Best
    effort: a check that cannot be re-run here is re-run by hand."""
    require_sha(sha)
    try:
        runs = gh_api(f"repos/{repo}/actions/workflows/{EVIDENCE_WORKFLOW}/runs"
                      f"?head_sha={sha}&event=pull_request&per_page=1")["workflow_runs"]
        if not runs:
            print(f"no pull request check of {sha} to re-run")
            return 0
        run = runs[0]
        if run.get("status") != "completed":
            print(f"::warning title=Re-run the appliance-evidence check by hand::run {run['id']} is "
                  f"{run.get('status')}; re-run it once it has finished")
            return 0
        gh_api("--method", "POST", f"repos/{repo}/actions/runs/{run['id']}/rerun")
        print(f"re-running appliance-evidence run {run['id']}")
    except (RuntimeError, KeyError, TypeError) as error:
        print(f"::warning title=Re-run the appliance-evidence check by hand::{error}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["scope", "plan", "collect", "status", "evidence", "recheck"])
    parser.add_argument("--gate", choices=["ui", "appliance"])
    parser.add_argument("--base", default="")
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--scope", dest="scope_name")
    parser.add_argument("--runner")
    parser.add_argument("--catalog")
    parser.add_argument("--sha")
    parser.add_argument("--checks")
    parser.add_argument("--dir", type=Path)
    parser.add_argument("--jobs")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--repo")
    parser.add_argument("--state")
    parser.add_argument("--description", default="")
    args = parser.parse_args(argv)
    if args.command == "scope":
        sys.stdout.write(scope(args.gate, args.base, args.head))
    elif args.command == "plan":
        sys.stdout.write(plan(args.scope_name, args.runner, args.catalog))
    elif args.command == "collect":
        sha = require_sha(args.sha)
        checks = json.loads(args.checks or "[]")
        receipts = []
        for path in sorted(args.dir.glob("*.json")) if args.dir and args.dir.is_dir() else []:
            try:
                receipts.append(json.loads(path.read_text()))
            except ValueError:
                receipts.append({"unreadable": path.name})
        state, description, summary = collect(sha, checks, receipts, args.jobs, os.environ["GITHUB_RUN_ID"])
        summary["run_url"] = run_url()
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
        for problem in summary["problems"]:
            print(f"::error title=Appliance evidence incomplete::{problem}", file=sys.stderr)
        sys.stdout.write(f"state={state}\ndescription={description}\n")
    elif args.command == "status":
        post_status(args.repo, args.sha, args.state, args.description)
    elif args.command == "evidence":
        return evidence(args.repo, args.sha)
    elif args.command == "recheck":
        return recheck(args.repo, args.sha)
    return 0


if __name__ == "__main__":
    sys.exit(main())
