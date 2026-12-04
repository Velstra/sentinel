#!/usr/bin/env python3
"""Keep the README's release status on the current release.

    python3 scripts/readme_release.py VERSION     # rewrite README.md for VERSION
    python3 scripts/readme_release.py --check     # README names Cargo.toml's version

The first paragraph under `## Release status` opens with one sentence that
names the current release, its signed tag and its release notes. A stable
X.Y.Z replaces that sentence; a release candidate leaves the README alone,
because the current release is still the last stable one. Edits text only.
"""

import argparse
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
STABLE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
CANDIDATE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-rc\.(0|[1-9][0-9]*)$")
CURRENT = re.compile(
    r"Sentinel (?P<v>[0-9]+\.[0-9]+\.[0-9]+) is the current release; the signed `v(?P=v)` tag "
    r"identifies it\. Read the \[(?P=v) release notes\]\(docs/src/release-notes-(?P=v)\.md\)"
)


def sentence(version):
    return (f"Sentinel {version} is the current release; the signed `v{version}` tag identifies it. "
            f"Read the [{version} release notes](docs/src/release-notes-{version}.md)")


def current_release(text):
    """The version the README names as current, or None."""
    found = CURRENT.findall(text)
    return found[0] if len(found) == 1 else None


def rewrite(text, version):
    if CANDIDATE.match(version):
        return text
    if not STABLE.match(version):
        raise ValueError(f"{version!r} is not X.Y.Z or X.Y.Z-rc.N")
    new, count = CURRENT.subn(sentence(version), text)
    if count != 1:
        raise ValueError("README.md has no single current-release sentence to update")
    return new


def cargo_version(root=ROOT):
    match = re.search(r'^version = "([^"]+)"', (root / "Cargo.toml").read_text(), re.MULTILINE)
    if not match:
        raise ValueError("Cargo.toml has no version")
    return match.group(1)


def check(root=ROOT):
    """Problems with the README's release status; empty when it is right."""
    version = cargo_version(root)
    named = current_release((root / "README.md").read_text())
    if named is None:
        return ["README.md: no single current-release sentence under '## Release status'"]
    problems = []
    if STABLE.match(version) and named != version:
        problems.append(f"README.md names {named} as the current release; Cargo.toml is {version}")
    if not (root / "docs" / "src" / f"release-notes-{named}.md").is_file():
        problems.append(f"README.md links docs/src/release-notes-{named}.md, which does not exist")
    return problems


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("version", nargs="?")
    group.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    if args.check:
        problems = check()
        for problem in problems:
            print(problem, file=sys.stderr)
        return 1 if problems else 0
    readme = ROOT / "README.md"
    try:
        readme.write_text(rewrite(readme.read_text(), args.version))
    except ValueError as err:
        print(err, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
