#!/usr/bin/env python3
"""The CI binary cache: what cache.nixos.org does not carry, built once.

The flake output `ci-cache` names the heavy derivations no public cache has
(the appliance kernel above all). One GitHub-hosted job per run (`cache` in
the workflows) looks the set up in the GitHub Actions cache under a key made
of its derivation and of the signing key; on a miss it builds the set, signs
every path of it that cache.nixos.org lacks with the CI signing key, and saves
them as a Nix binary cache directory. Later jobs restore that directory and
add it as a substituter that Nix trusts only for paths carrying that
signature.

Correctness never depends on it. A path missing from it, an entry that is
gone, a signature from another key or none at all: Nix builds the path as it
would have without the cache. Only jobs of main and release/* that may sign
(never a pull request, never a self-hosted runner) hold the signing key, so a
cache entry anyone else could have written (another branch's scope, a pull
request, a self-hosted job using its runtime token) is refused path by path.

Commands:
  key     the cache key and the trusted public key, as GITHUB_OUTPUT lines;
          no key (cache off) when NIX_CI_CACHE_PUBLIC_KEY is not set
  export  sign the built set's uncached paths and copy them to --dir
  use     the GITHUB_ENV lines that make Nix substitute from --dir
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
ATTR = ".#ci-cache"
# Fixed, not under the runner's temp directory: actions/cache keys an entry
# by its path too, and hosted and self-hosted runners have different temps.
DIRECTORY = "/tmp/sentinel-ci-nix-cache"
PUBLIC_CACHE = "https://cache.nixos.org"
# A Nix signing key: name:base64 of 32 (public) or 64 (secret) bytes.
PUBLIC_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}:[A-Za-z0-9+/]{43}=")
STORE_PATH = re.compile(r"/nix/store/([0-9a-df-np-sv-z]{32})-[A-Za-z0-9+._?=-]+")
DRV_PATH = re.compile(r"/nix/store/([0-9a-df-np-sv-z]{32})-[A-Za-z0-9+._?=-]+\.drv")
# Ahead of cache.nixos.org (40): it is local and holds only what that lacks.
PRIORITY = 30


def nix(*args, stdin=None):
    result = subprocess.run(["nix", *args], cwd=ROOT, input=stdin, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise ValueError(f"nix {' '.join(args[:2])} failed: {result.stderr.strip()[-2000:]}")
    return result.stdout


def public_key(value):
    """The trusted public key, or None when the cache is off."""
    if value in (None, ""):
        return None
    if not isinstance(value, str) or not PUBLIC_KEY.fullmatch(value.strip()):
        raise ValueError("NIX_CI_CACHE_PUBLIC_KEY must be a Nix public key (name:base64)")
    return value.strip()


def cache_key(drv_path, key):
    """The Actions cache key: the set's derivation and the signing key's
    identity. A new key never meets entries signed with the old one."""
    match = DRV_PATH.fullmatch(drv_path.strip()) if isinstance(drv_path, str) else None
    if not match:
        raise ValueError(f"not a derivation path: {drv_path!r}")
    return f"sentinel-ci-nix-{match.group(1)}-{hashlib.sha256(key.encode()).hexdigest()[:12]}"


def key_outputs(environ, evaluate):
    """GITHUB_OUTPUT lines: key= and public_key=, both empty when off."""
    key = public_key(environ.get("NIX_CI_CACHE_PUBLIC_KEY"))
    if key is None:
        return "key=\npublic_key=\n"
    return f"key={cache_key(evaluate(), key)}\npublic_key={key}\n"


def closure(*outputs):
    """Every store path the built set needs at run time, the set included."""
    info = json.loads(nix("path-info", "--recursive", "--json", *outputs))
    # Nix 2.19+ returns an object keyed by path, older ones a list.
    paths = sorted(info) if isinstance(info, dict) else sorted(entry["path"] for entry in info)
    if not paths or any(not STORE_PATH.fullmatch(p) for p in paths):
        raise ValueError("unexpected closure listing")
    return paths


def publicly_cached(path, opener=urllib.request.urlopen):
    """cache.nixos.org has the path. Any doubt (an error, a timeout) counts as
    not cached: the path is then exported too, which costs space, not
    correctness."""
    request = urllib.request.Request(f"{PUBLIC_CACHE}/{STORE_PATH.fullmatch(path).group(1)}.narinfo",
                                     method="HEAD")
    try:
        with opener(request, timeout=30) as response:
            return response.status == 200
    except (urllib.error.URLError, OSError, ValueError):
        return False


def uncached(paths, check=publicly_cached):
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        cached = list(pool.map(check, paths))
    return [p for p, hit in zip(paths, cached) if not hit]


def narinfos(directory):
    """{store path: (its .narinfo, the NAR file it names)} of a binary cache."""
    entries = {}
    for info in Path(directory).glob("*.narinfo"):
        fields = dict(line.split(": ", 1) for line in info.read_text().splitlines() if ": " in line)
        url = fields.get("URL", "")
        if not STORE_PATH.fullmatch(fields.get("StorePath", "")) or not re.fullmatch(r"nar/[0-9a-z]+\.nar(\.[a-z0-9]+)?",
                                                                                      url):
            raise ValueError(f"unexpected narinfo {info.name}")
        entries[fields["StorePath"]] = (info, Path(directory) / url)
    return entries


def prune(directory, keep):
    """Leave in the binary cache only the paths of `keep`. A Nix binary cache
    takes a path only with its whole closure; the rest of it comes from
    cache.nixos.org, which a consumer has as a substituter anyway."""
    entries = narinfos(directory)
    if not set(keep) <= set(entries):
        raise ValueError("the binary cache lacks paths it was given")
    for path, (info, nar) in entries.items():
        if path not in keep:
            info.unlink()
            nar.unlink(missing_ok=True)
    return sorted(keep)


def export(directory, environ, check=publicly_cached, attr=ATTR):
    """Sign the set's paths cache.nixos.org lacks and leave them, and only
    them, in `directory`, a Nix binary cache. The signing key must match
    the trusted public key; a mismatch exports nothing."""
    expected = public_key(environ.get("NIX_CI_CACHE_PUBLIC_KEY"))
    secret = environ.get("NIX_CI_CACHE_SIGNING_KEY", "").strip()
    if expected is None or not secret:
        raise ValueError("no signing key in this job: the CI cache is only written from main or release/*")
    if Path(directory).exists():
        raise ValueError(f"{directory} exists; export into a new directory")
    built = nix("build", "--no-link", "--print-out-paths", attr).split()
    if not built:
        raise ValueError("the CI cache set has no output")
    paths = uncached(closure(*built), check)
    if nix("key", "convert-secret-to-public", stdin=secret + "\n").strip() != expected:
        raise ValueError("the signing key does not belong to NIX_CI_CACHE_PUBLIC_KEY")
    with tempfile.TemporaryDirectory(prefix="sentinel-ci-key-") as private:
        key_file = Path(private) / "key"
        key_file.touch(mode=0o600)
        key_file.write_text(secret + "\n")
        nix("store", "sign", "--key-file", str(key_file), *paths)
    nix("copy", "--to", f"file://{directory}?compression=zstd", *built)
    kept = prune(directory, paths)
    print(f"::notice title=CI cache::exported {len(kept)} signed paths the public cache does not have", flush=True)
    return kept


def use_lines(directory, key):
    """GITHUB_ENV lines: Nix substitutes from `directory`, trusting only
    `key`'s signatures there, and builds whatever it cannot substitute."""
    key = public_key(key)
    if key is None:
        raise ValueError("no trusted public key for the CI cache")
    if not (Path(directory) / "nix-cache-info").is_file():
        raise ValueError(f"{directory} is not a Nix binary cache")
    config = "\n".join((f"extra-substituters = file://{directory}?priority={PRIORITY}",
                        f"extra-trusted-public-keys = {key}", "fallback = true"))
    if "\n" + "EOF_NIX_CONFIG" in "\n" + config:
        raise ValueError("unexpected configuration")
    return f"NIX_CONFIG<<EOF_NIX_CONFIG\n{config}\nEOF_NIX_CONFIG\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["key", "export", "use"])
    parser.add_argument("--dir", default=DIRECTORY)
    parser.add_argument("--public-key")
    parser.add_argument("--attr", default=ATTR, help="the flake output to cache (tests only)")
    args = parser.parse_args()
    if args.command == "key":
        sys.stdout.write(key_outputs(os.environ, lambda: nix("eval", "--raw", f"{args.attr}.drvPath")))
    elif args.command == "export":
        export(args.dir, os.environ, attr=args.attr)
    else:
        sys.stdout.write(use_lines(args.dir, args.public_key))


if __name__ == "__main__":
    main()
