#!/usr/bin/env python3
"""Prove that the shipped kernel is configured the way the image claims.

Reads a kernel `.config` (the image kernel's generated configfile) and the
policy in `nix/kernel-config.json`, and fails when

* an `absent` option is built in or as a module (`=y` or `=m`): a dropped
  subsystem that came back, through a nixpkgs change or a new `select`;
* a `present` option is not built: trimming took away something the
  appliance or its checks need (the 9p mount of every test VM, nftables,
  the wireless feature, RAID, ...).

Exit 0 when the policy holds, 1 when it does not, 2 when the input is
unusable. Stdlib only.
"""
import argparse
import json
from pathlib import Path
import re
import sys

SCHEMA = "velstra-kernel-config/1"
OPTION = re.compile(r"[A-Z0-9][A-Z0-9_]*")
VALUE = re.compile(r"CONFIG_([A-Z0-9_]+)=(.*)")
BUILT = {"y", "m"}


def parse_config(text):
    """Option (without CONFIG_) -> value for every set option; unset lines are skipped."""
    values = {}
    for line in text.splitlines():
        match = VALUE.fullmatch(line.strip())
        if match:
            values[match.group(1)] = match.group(2)
    return values


def load_policy(document):
    if not isinstance(document, dict) or document.get("schema") != SCHEMA:
        raise ValueError(f"kernel config policy schema is not {SCHEMA}")
    seen = set()
    for kind in ("absent", "present"):
        entries = document.get(kind)
        if not isinstance(entries, list) or not entries:
            raise ValueError(f"kernel config policy needs a non-empty {kind} list")
        for entry in entries:
            if not isinstance(entry, dict) or not entry.get("reason"):
                raise ValueError(f"{kind} entry {entry!r} lacks a reason")
            option = entry.get("option")
            if not isinstance(option, str) or not OPTION.fullmatch(option) or option.startswith("CONFIG_"):
                raise ValueError(f"{kind} option {option!r} is not a bare Kconfig name")
            if option in seen:
                raise ValueError(f"option {option} is listed twice")
            seen.add(option)
    return document


def policy_failures(config, policy):
    failures = []
    for entry in policy["absent"]:
        if config.get(entry["option"]) in BUILT:
            failures.append(f"CONFIG_{entry['option']}={config[entry['option']]} but must be unset: {entry['reason']}")
    for entry in policy["present"]:
        if config.get(entry["option"]) not in BUILT:
            failures.append(f"CONFIG_{entry['option']} is not built but is needed: {entry['reason']}")
    return failures


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", required=True, help="nix/kernel-config.json")
    parser.add_argument("config", help="the kernel .config to check")
    args = parser.parse_args(argv)
    try:
        policy = load_policy(json.loads(Path(args.policy).read_text()))
        config = parse_config(Path(args.config).read_text())
        if not config:
            raise ValueError("the kernel config sets no options")
    except (OSError, ValueError) as error:
        print(f"kernel config check refused its input: {error}", file=sys.stderr)
        return 2
    failures = policy_failures(config, policy)
    for failure in failures:
        print(f"FAIL {failure}")
    if failures:
        print(f"{len(failures)} kernel config policy violations")
        return 1
    print(f"kernel config policy holds: {len(policy['absent'])} options absent, "
          f"{len(policy['present'])} present")
    return 0


if __name__ == "__main__":
    sys.exit(main())
