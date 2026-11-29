#!/usr/bin/env python3
"""Fail when a test definition exists that no gate runs.

Sentinel 1.0.0 shipped with 26 VM tests under nix/ that no flake check
imported: written, reviewed and never run. This guard walks what the gates
reach, textually and transitively:

* every nix/*.nix file must be reachable from flake.nix through `./nix/...`
  paths (or `self.outPath + "/nix/..."`) in flake.nix and in the files it
  reaches, or be built by the release scripts under scripts/;
* every nix/test_*.py, nix/conformance/test_*.py and tests/test_*.py must be
  named by a reachable file or run by a workflow (`-m unittest nix.test_x`
  or `discover -s DIR -p 'PATTERN'`);
* every tests/console/*.test.mjs browser suite must be run by a check (named
  in flake.nix, the default suite of tests/console/run.sh, or imported by one).

Comment lines do not count. A reference proves a file is wired into the gate
graph, not that its check passes: the checks themselves say that.

Files that are deliberately not run go in ALLOWED with the reason; an entry
whose file is gone or is referenced after all is itself an error.

  python3 scripts/check_test_registry.py [ROOT]
"""
import fnmatch
import os
import re
import sys
from pathlib import Path

ALLOWED = {
    # Quarantined: stale against the 1.0.0 data plane, intent superseded.
    # The agent's background collector (fabric 3a47bee, DP-07) replaced the
    # explicit `expire-state` maintenance these exercised, and removed the
    # expiry_maintenance.rs test source the probe compiles.
    "nix/expiry-maintenance-test.nix": "quarantined: tests the removed expire-state maintenance path (superseded by the DP-07 collector)",
    "nix/expiry-maintenance-live-test.nix": "quarantined: tests the removed expire-state maintenance path (superseded by the DP-07 collector)",
    "nix/expiry-maintenance-probe.nix": "quarantined: builds the removed expiry_maintenance.rs test source",
    # Assume a fixed 65,536-entry map and no collector; the agent now sizes
    # its tables at load (DP-06) and reclaims expired entries (DP-07).
    "nix/firewall-expiry-test.nix": "quarantined: assumes a fixed 65536-entry FW_FLOWS and no expiry collector (DP-06/DP-07)",
    "nix/nat-expiry-test.nix": "quarantined: assumes a fixed 65536-entry CONNTRACK and no expiry collector (DP-06/DP-07)",
    # The pinned fabric's own privileged test still expects a 48-byte
    # FirewallSession; the record is 80 bytes (velstra-common asserts it).
    "nix/firewall-session-test.nix": "quarantined: fabric velstra-app/tests/firewall_session.rs expects a 48-byte record, the model is 80",
    "nix/firewall-session-probe.nix": "quarantined: builds the stale fabric firewall_session.rs probe",
    # The pinned fabric's firewall_publication.rs harness fills only slot 0 of
    # VELSTRA_PROGS; velstra_main tail-calls PROG_RELATED (slot 7) and fails
    # closed (Malformed, XDP_DROP) when it is empty. A fabric-side fixture fix.
    "nix/firewall-publication-test.nix": "quarantined: fabric firewall_publication.rs does not install the PROG_RELATED tail call",
    "nix/firewall-publication-probe.nix": "quarantined: builds the stale fabric firewall_publication.rs probe",
    "nix/firewall-publication-object.nix": "quarantined: fault object for the stale firewall-publication test",
    # Requires the ninth flow on the old allocator's sequential window
    # (first + index); fabric's PERF-02 allocator spreads the nine flows.
    "nix/nat-domain-hole-test.nix": "quarantined: premise is the pre-PERF-02 sequential NAPT candidate window",
    # An isolated kernel fixture (its own C program, no product code): its
    # both-domains-complete-independently case failed 2 of 2 runs on 6.12.
    "nix/fragment-reassembly-combined-test.nix": "quarantined: isolated fixture case both-domains-complete-independently fails deterministically",
    # Owned by the 1.0.1 fw stream, which registers it; drop on merge.
    "nix/destination-admission-test.nix": "registered by release/1.0.1-fw; drop this entry when merging",
    # Browser entry points for a subset another registered suite already runs.
    "tests/console/fleet-only.test.mjs": "debug entry point: fleetTests run inside console.test.mjs",
    "tests/console/management-only.test.mjs": "debug entry point: managementTests run inside console.test.mjs",
    "tests/console/refusal.test.mjs": "debug entry point: refusalTests run inside console.test.mjs",
    "tests/console/stage-contract.test.mjs": "debug entry point: stageContractTests run inside console.test.mjs",
    "tests/console/empty-policy.test.mjs": "debug entry point: emptyPolicyTests run inside ux.test.mjs",
    "tests/console/update-url.test.mjs": "debug entry point: updateUrlTests run inside ux.test.mjs",
    "tests/console/workflow.test.mjs": "debug entry point: workflowTests run inside ux.test.mjs",
}

FLAKE_PATH = re.compile(r"\./((?:nix|tests|scripts)/[\w.+/-]+)")
SCRIPT_PATH = re.compile(r"(?<![\w.-])nix/([\w.+-]+\.nix)\b")
OUT_PATH = re.compile(r'"/nix/([\w.+-]+)"')
SIBLING = re.compile(r"(?<![\w./-])\./([\w.+-]+)")
PARENT = re.compile(r"(?<![\w./-])\.\./([\w.+/-]+)")
UNITTEST_MODULES = re.compile(r"-m\s+unittest\s+((?:[\w.]+\s+)*[\w.]+)")
DISCOVER = re.compile(r"discover\s+-s\s+(\S+)(?:\s+-p\s+'([^']+)')?")
CONSOLE_DEFAULT = re.compile(r"\$\{CONSOLE_TEST_FILE:-([\w.-]+)\}")


def code(text):
    """The text without its whole-line comments (Nix, shell, YAML, Python)."""
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def reachable(root):
    """Paths (relative to root) reached from flake.nix through nix/ references."""
    flake = code((root / "flake.nix").read_text())
    pending = set(FLAKE_PATH.findall(flake)) | {"nix/" + name for name in OUT_PATH.findall(flake)}
    # The release tooling builds some nix/ files itself (release-tools.sh,
    # community_release.py's exact-image boot). This guard's own allow-list
    # names files precisely because nothing runs them.
    for script in sorted((root / "scripts").glob("*")):
        if script.is_file() and script.suffix in (".py", ".sh") and script.name != Path(__file__).name:
            pending |= {"nix/" + name for name in SCRIPT_PATH.findall(code(script.read_text()))}
    seen = {"flake.nix"}
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        path = root / name
        if path.suffix != ".nix" or not path.is_file():
            continue
        text = code(path.read_text())
        base = path.parent.relative_to(root)
        found = {str(base / item) for item in SIBLING.findall(text)}
        found |= {str((base / ".." / item)) for item in PARENT.findall(text)}
        found |= {"nix/" + item for item in OUT_PATH.findall(text)}
        pending |= {item for item in map(os.path.normpath, found) if not item.startswith("..")}
    return seen


def workflow_runs(root, name):
    """Whether a workflow runs the Python test module at root-relative `name`."""
    module = name[:-len(".py")].replace("/", ".")
    directory, file = str(Path(name).parent), Path(name).name
    for workflow in sorted((root / ".github/workflows").glob("*.yml")):
        text = code(workflow.read_text())
        if any(module in group.split() for group in UNITTEST_MODULES.findall(text)):
            return True
        # unittest's own default pattern applies when -p is absent.
        if any(start.rstrip("/") == directory and fnmatch.fnmatch(file, pattern or "test*.py")
               for start, pattern in DISCOVER.findall(text)):
            return True
    return False


def console_suites(root):
    """Browser suites a check runs: named in flake.nix, run.sh's default, or imported by one."""
    flake = code((root / "flake.nix").read_text())
    run = root / "tests/console/run.sh"
    named = set(re.findall(r"[\w.-]+\.test\.mjs", flake))
    if run.is_file():
        named |= set(CONSOLE_DEFAULT.findall(run.read_text()))
    # A suite that a running suite imports runs as part of it.
    pending = set(named)
    while pending:
        suite = root / "tests/console" / pending.pop()
        if suite.is_file():
            imported = set(re.findall(r"""['"]\./([\w.-]+\.test\.mjs)['"]""", suite.read_text()))
            pending |= imported - named
            named |= imported
    return named


def problems(root, allowed):
    root = Path(root)
    found = []
    reached = reachable(root)
    suites = console_suites(root)

    def referenced(name):
        if name.endswith(".test.mjs"):
            return Path(name).name in suites
        if name.endswith(".py"):
            return name in reached or workflow_runs(root, name)
        return name in reached

    candidates = sorted(
        {str(p.relative_to(root)) for p in (root / "nix").glob("*.nix")}
        | {str(p.relative_to(root)) for pattern in ("nix/test_*.py", "nix/conformance/test_*.py", "tests/test_*.py")
           for p in root.glob(pattern)}
        | {str(p.relative_to(root)) for p in (root / "tests/console").glob("*.test.mjs")})
    for name in candidates:
        if referenced(name) or name in allowed:
            continue
        if name.endswith(".test.mjs"):
            found.append(f"{name}: no check runs this browser suite")
        elif name.endswith(".py"):
            found.append(f"{name}: no check or workflow runs it")
        else:
            found.append(f"{name}: no check or other reachable file references it")
    for name, reason in sorted(allowed.items()):
        if not (root / name).is_file():
            found.append(f"{name}: allow-listed but does not exist")
        elif referenced(name):
            found.append(f"{name}: allow-listed but a check references it; drop the entry")
        elif not reason.strip():
            found.append(f"{name}: allow-list entry needs a reason")
    return found


def main(argv):
    root = Path(argv[1] if len(argv) > 1 else Path(__file__).resolve().parents[1])
    found = problems(root, ALLOWED)
    for line in found:
        print(line, file=sys.stderr)
    if found:
        print(f"{len(found)} test definition(s) are not wired into any gate; register them "
              "next to the related checks, or allow-list them with the reason", file=sys.stderr)
        return 1
    print("every test definition is reached by a gate")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
