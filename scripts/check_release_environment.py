#!/usr/bin/env python3
"""Require an actually protected release environment, not just a YAML name."""
import argparse
import itertools
import json
import os
import re
from pathlib import Path
import sys
from urllib.parse import quote

# The release scripts import each other by name. Put this file's own directory
# on the path, so that works however the file is loaded: as a script, through
# `python3 -c`, or by importlib from a test.
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import release_attempts  # noqa: E402
from community_release import MAINTENANCE_BRANCH  # noqa: E402

# Single-operator mode: the shortest wait_timer (minutes) the signing
# environment may carry, so a run started with a stolen token cannot sign
# before the owner can reject it.
SINGLE_OPERATOR_MIN_WAIT_MINUTES = 30
# main, the v* tags and a few maintenance branches (release/MAJOR.MINOR).
MAX_BRANCH_POLICIES = 8
# A run of this workflow has at most a handful of runs per protected job.
MAX_MATCHED_RUNS = 6
# The one job each environment admits.
ENVIRONMENT_JOBS = {"community-signing": "sign", "community-attestation": "seal", "community-publish": "publish"}
# The gate each environment must have (owner decision, 1.0.2). Signing loads
# the firmware key and takes the human approval; in single-operator mode its
# wait timer is the abort window. Attestation only signs the checksums of bytes
# that an approved signing job and the package job already produced: no
# reviewer and no timer, only the branch restriction, and branches only (an
# ungated environment must not be reachable by pushing a tag). Publication
# takes a human approval again, without a timer: the abort window has passed.
# `wait` is the shortest timer single-operator mode requires; None: no timer.
GATED = {"reviewer": True, "wait": SINGLE_OPERATOR_MIN_WAIT_MINUTES}
GATES = {"community-signing": GATED,
         "community-attestation": {"reviewer": False, "wait": None},
         "community-publish": {"reviewer": True, "wait": None}}


def gate(environment):
    """The gate an environment must have; an unknown one gets the strictest."""
    return GATES.get(environment.get("name"), GATED)


def single_operator_enabled():
    """Opt-in only: the repository variable must be exactly `true`."""
    return os.environ.get("RELEASE_SINGLE_OPERATOR") == "true"


def approvals_statement():
    """The line a release made in single-operator mode carries; None otherwise."""
    if not single_operator_enabled():
        return None
    return ("Release approvals: single-operator mode (one maintainer approves signing after a wait timer "
            f"\u2265 {SINGLE_OPERATOR_MIN_WAIT_MINUTES} min and approves publication; the attestation of "
            "the signed artifacts has no gate of its own).")


def rules_of(environment, kind):
    return [r for r in environment.get("protection_rules") or [] if r.get("type") == kind]


def timer_minutes(environment):
    """The environment's wait timer in minutes, 0 when it has none."""
    timers = rules_of(environment, "wait_timer")
    if len(timers) > 1 or any(type(r.get("wait_timer")) is not int or r["wait_timer"] < 0 for r in timers):
        raise ValueError("malformed wait timer")
    return timers[0]["wait_timer"] if timers else 0


def validate_ungated(environment):
    """No reviewer and no timer: the environment holds a key for a job that
    only attests what gated jobs produced."""
    if rules_of(environment, "required_reviewers") or timer_minutes(environment) != 0:
        raise ValueError(f"{environment.get('name')} must have no required reviewers and no wait timer")
    if environment.get("can_admins_bypass") is True:
        raise ValueError("administrator bypass must be disabled")


def validate_single_operator(environment):
    reviewers = rules_of(environment, "required_reviewers")
    if (len(reviewers) != 1 or not reviewers[0].get("reviewers")
            or environment.get("can_admins_bypass") is True):
        raise ValueError("single-operator mode requires one reviewer rule with a reviewer and no admin bypass")
    wait, minutes = gate(environment)["wait"], timer_minutes(environment)
    if wait is None and minutes != 0:
        raise ValueError(f"{environment.get('name')} must have no wait timer in single-operator mode")
    if wait is not None and minutes < wait:
        raise ValueError(f"single-operator mode requires a wait timer of at least {wait} minutes")


def validate(environment, branches, single_operator=False):
    policy = environment.get("deployment_branch_policy") or {}
    if not gate(environment)["reviewer"]:
        validate_ungated(environment)
    elif single_operator:
        validate_single_operator(environment)
    else:
        rules = [r for r in environment.get("protection_rules", []) if r.get("type") == "required_reviewers"]
        if (len(rules) != 1 or not rules[0].get("reviewers")
                or rules[0].get("prevent_self_review") is not True
                or environment.get("can_admins_bypass") is True):
            raise ValueError("required reviewers and prevent-self-review must be enabled")
    entries = branches.get("branch_policies", [])
    if (type(branches.get("total_count")) is not int
            or branches["total_count"] != len(entries) or not 1 <= len(entries) <= MAX_BRANCH_POLICIES):
        raise ValueError("complete exact release branch policies required")
    names = {(b.get("type"), b.get("name")) for b in entries}
    if (policy != {"protected_branches": False, "custom_branch_policies": True}
            or len(names) != len(entries) or ("branch", "main") not in names
            or any(not allowed_source(kind, name) for kind, name in names)):
        raise ValueError("only main, exact release/MAJOR.MINOR branches and optional v* tags "
                         "may enter the release environment")
    if not gate(environment)["reviewer"] and any(kind != "branch" for kind, _ in names):
        raise ValueError(f"{environment.get('name')} has no reviewer: only branches may enter it, no tags")


def allowed_source(kind, name):
    """A deployment branch policy entry a release environment may have: main,
    one exact maintenance branch (no pattern), or the v* tags."""
    return ((kind, name) in {("branch", "main"), ("tag", "v*")}
            or (kind == "branch" and isinstance(name, str) and bool(MAINTENANCE_BRANCH.fullmatch(name))))


def require_protected(branch, rules):
    """`rules` (GitHub's active rules for `branch`) keep anyone from changing
    the branch alone: no deletion, no force push, and changes only by pull
    request with at least one approval. An environment nobody approves is
    only as safe as the branches that may enter it."""
    if not isinstance(rules, list) or any(not isinstance(r, dict) for r in rules):
        raise ValueError(f"branch rules of {branch} unavailable")
    kinds = {r.get("type") for r in rules}
    reviews = [r.get("parameters") or {} for r in rules if r.get("type") == "pull_request"]
    if (not {"deletion", "non_fast_forward"} <= kinds
            or not any(type(p.get("required_approving_review_count")) is int
                       and p["required_approving_review_count"] >= 1 for p in reviews)):
        raise ValueError(f"{branch} may enter an environment without a reviewer, so it must be protected: "
                         "no deletion, no force push, pull requests with at least one approval")


def ungated_branches(environment, branches):
    """The branches that may enter `environment` when nobody approves it;
    none when it has a reviewer. validate() allowed branches only."""
    if gate(environment)["reviewer"]:
        return []
    return sorted(b["name"] for b in branches.get("branch_policies", []) if b.get("type") == "branch")


def matched(logins, runs):
    """Some order of the approvers gives every run an approver it allows."""
    return any(all(login not in forbidden for login, forbidden in zip(order, runs))
               for order in itertools.permutations(logins))


def approval(environment, history, actors, single_operator=False, runs=1):
    """A human approval in this environment for each run its job has had in
    this run, the run now included. `runs` is how many, or, per run, the
    logins that may not approve it (who dispatched the run and who started
    that run's attempt); a count stands for runs all forbidding `actors`.

    GitHub's review history covers every attempt of the run and says neither
    when nor in which attempt a review was given (run 45868284650). So the
    approvals are counted: one per run, never one shared by two runs. A wait
    timer that elapsed is listed as an approval by github-actions[bot] and
    counts for nothing; a rejected review closed the gate, so its job never
    got a runner, made no run and may run again with a new approval."""
    if not isinstance(history, list):
        raise ValueError("approval history unavailable")
    if type(runs) is int:
        runs = [set(actors)] * runs
    relevant = [r for r in history if isinstance(r, dict) and any(
        isinstance(e, dict) and e.get("id") == environment.get("id") for e in r.get("environments") or [])]
    if any(r.get("state") not in ("approved", "rejected") for r in relevant):
        raise ValueError("an actual human approval for this run is required")
    humans = [r["user"]["login"] for r in relevant if r.get("state") == "approved"
              and isinstance(r.get("user"), dict) and r["user"].get("type") == "User"
              and isinstance(r["user"].get("login"), str) and r["user"]["login"]]
    if not runs or len(humans) != len(runs) or len(runs) > MAX_MATCHED_RUNS:
        raise ValueError(f"{len(humans)} human approval(s) for {len(runs)} run(s) of this job in this run; "
                         "every run needs an approval of its own")
    # The one maintainer may approve their own run, but the approval must
    # exist: a job that merely started (bypass, no rule) is not one.
    if not single_operator and not matched(humans, runs):
        raise ValueError("an actual independent human approval for each run is required")


def approved(environment, history, actors, single_operator=False, job=None):
    """The approvals for this job on a GitHub-hosted runner, in an attempt the
    re-run policy allows: one per run of the job, each by someone who neither
    dispatched the run nor started that run's attempt (GitHub says who did).
    `actors` are this attempt's, as the job sees them. Returns the re-run record."""
    record = release_attempts.current()
    release_attempts.require_github_hosted()
    if not gate(environment)["reviewer"]:
        # Nobody approves this environment (validate made sure); its job ran
        # only because the gated jobs before it did.
        return record
    if record["attempt"] == 1:
        runs = [set(actors)]
    else:
        runs = [set(record["actors"][n - 1]) | (set(actors) if n == record["attempt"] else set())
                for n in record["gates"].get(job, [])]
    approval(environment, history, actors, single_operator, runs)
    return record


def response_document(raw):
    parts = re.split(r"\r?\n\r?\n", raw, maxsplit=1)
    if (len(parts) != 2 or not parts[0].startswith("HTTP/")
            or any(line.lower().startswith("link:") for line in parts[0].splitlines())):
        raise ValueError("incomplete or paginated protection response")
    return json.loads(parts[1])


def api(path):
    return response_document(release_attempts.gh_get(["--include", path]))


def check(name, approved_run=False, read=None):
    """Check the release environment `name` as the job sees it now, and with
    `approved_run` the approvals of this run too."""
    read = read or api
    repository = os.environ["GITHUB_REPOSITORY"]
    root = f"repos/{repository}/environments/{quote(name, safe='')}"
    environment = read(root)
    if environment.get("name") != name or type(environment.get("id")) is not int:
        raise ValueError("environment identity mismatch")
    single = single_operator_enabled()
    policies = read(root + f"/deployment-branch-policies?per_page={release_attempts.PAGE_SIZE}")
    validate(environment, policies, single)
    for branch in ungated_branches(environment, policies):
        require_protected(branch, read(f"repos/{repository}/rules/branches/{quote(branch, safe='')}?per_page=100"))
    if approved_run:
        record = approved(environment, read(f"repos/{repository}/actions/runs/{os.environ['GITHUB_RUN_ID']}/approvals"),
                          {os.environ.get("GITHUB_ACTOR"), os.environ.get("GITHUB_TRIGGERING_ACTOR")}, single,
                          ENVIRONMENT_JOBS[name])
        rerun = sorted(record["checks"]) + sorted(record["jobs"])
        if rerun:
            print(f"::notice title=Re-run attempt::attempt {record['attempt']} follows failed jobs re-run: "
                  + ", ".join(rerun))
    if single:
        print(f"::notice title={name}::{approvals_statement()}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("environment")
    parser.add_argument("--approved", action="store_true")
    args = parser.parse_args()
    check(args.environment, args.approved)
