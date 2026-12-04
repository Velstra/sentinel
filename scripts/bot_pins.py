#!/usr/bin/env python3
"""Edit Sentinel's source pins for velstra[bot] pull requests (docs/bot.md).

Text edits and summaries only; the workflow runs Nix and opens the pull
request, the maintainer reviews and merges it.

    python3 scripts/bot_pins.py show                       # current fabric/wren pins (JSON)
    python3 scripts/bot_pins.py set fabric=SHA wren=SHA    # rewrite their flake.nix URLs
    python3 scripts/bot_pins.py ebpf-hash HASH             # set ebpfHash
    python3 scripts/bot_pins.py ebpf-hash --from-log FILE  # take it from a failed FOD build log
    python3 scripts/bot_pins.py nixpkgs-summary OLD.lock NEW.lock

Only `fabric` and `wren` move. `fabric-legacy-napt` is a frozen test fixture
(scripts/check_source_pins.py) and is refused. The eBPF object is a
fixed-output derivation: whenever the fabric pin moves, ebpfHash must move in
the same commit, or Nix silently keeps serving the object of the old source.
"""

import argparse
import datetime
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
MOVABLE = {"fabric": "fabric", "wren": "wren"}
SHA = re.compile(r"^[0-9a-f]{40}$")
SRI = re.compile(r"^sha256-[A-Za-z0-9+/]{43}=$")
EBPF_HASH = re.compile(r'^(\s*ebpfHash\s*=\s*")([^"]*)(";)', re.MULTILINE)
GOT = re.compile(r"^\s*got:\s+(sha256-[A-Za-z0-9+/]{43}=)\s*$", re.MULTILINE)


def declaration(name: str) -> re.Pattern:
    return re.compile(r'^(\s*' + re.escape(name) + r'\s*=\s*\{\s*url\s*=\s*"github:Velstra/'
                      + re.escape(MOVABLE[name]) + r'/)([0-9a-f]{40})(";)', re.MULTILINE)


def current(flake: str) -> dict[str, str]:
    pins = {}
    for name in MOVABLE:
        found = declaration(name).findall(flake)
        if len(found) != 1:
            raise ValueError(f"flake.nix must declare {name} exactly once as a pinned github:Velstra URL")
        pins[name] = found[0][1]
    return pins


def set_pins(flake: str, wanted: dict[str, str]) -> str:
    for name, revision in wanted.items():
        if name not in MOVABLE:
            raise ValueError(f"{name} is not a pin velstra[bot] may move")
        if not SHA.fullmatch(revision):
            raise ValueError(f"{name}: {revision!r} is not a full commit SHA")
        current(flake)
        flake = declaration(name).sub(lambda match: match.group(1) + revision + match.group(3), flake)
    return flake


def set_ebpf_hash(flake: str, value: str) -> str:
    if not SRI.fullmatch(value):
        raise ValueError(f"{value!r} is not a sha256 SRI hash")
    if len(EBPF_HASH.findall(flake)) != 1:
        raise ValueError("flake.nix must set ebpfHash exactly once")
    return EBPF_HASH.sub(lambda match: match.group(1) + value + match.group(3), flake)


def hash_from_log(log: str) -> str:
    found = set(GOT.findall(log))
    if len(found) != 1:
        raise ValueError(f"expected one 'got:' hash in the build log, found {len(found)}")
    return found.pop()


def nixpkgs_summary(old: dict, new: dict) -> str:
    def locked(document):
        nodes = document["nodes"]
        return nodes[nodes[document["root"]]["inputs"]["nixpkgs"]]["locked"]

    def day(node):
        return datetime.datetime.fromtimestamp(int(node["lastModified"]), datetime.UTC).date().isoformat()

    before, after = locked(old), locked(new)
    if before["rev"] == after["rev"]:
        return ""
    return (f"nixpkgs `{before['rev'][:12]}` ({day(before)}) → `{after['rev'][:12]}` ({day(after)}): "
            f"https://github.com/NixOS/nixpkgs/compare/{before['rev']}...{after['rev']}\n")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=ROOT)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("show")
    setter = commands.add_parser("set")
    setter.add_argument("pins", nargs="+", metavar="NAME=SHA")
    ebpf = commands.add_parser("ebpf-hash")
    ebpf.add_argument("value", nargs="?")
    ebpf.add_argument("--from-log", type=Path)
    summary = commands.add_parser("nixpkgs-summary")
    summary.add_argument("old", type=Path)
    summary.add_argument("new", type=Path)
    args = parser.parse_args(argv)
    flake_path = args.root / "flake.nix"
    try:
        if args.command == "show":
            print(json.dumps(current(flake_path.read_text()), sort_keys=True))
        elif args.command == "set":
            wanted = dict(item.split("=", 1) for item in args.pins if "=" in item)
            if len(wanted) != len(args.pins):
                raise ValueError("pins are NAME=SHA")
            flake_path.write_text(set_pins(flake_path.read_text(), wanted))
        elif args.command == "ebpf-hash":
            if (args.value is None) == (args.from_log is None):
                raise ValueError("give either a hash or --from-log")
            value = args.value or hash_from_log(args.from_log.read_text(errors="replace"))
            flake_path.write_text(set_ebpf_hash(flake_path.read_text(), value))
            print(value)
        else:
            sys.stdout.write(nixpkgs_summary(json.loads(args.old.read_text()),
                                             json.loads(args.new.read_text())))
    except (OSError, ValueError, KeyError) as error:
        print(f"bot_pins: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
