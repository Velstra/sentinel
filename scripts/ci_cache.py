#!/usr/bin/env python3
"""The CI binary cache: what cache.nixos.org does not carry, built once.

The flake output `ci-cache` names the heavy derivations no public cache has
(the appliance kernel above all). One GitHub-hosted job per run (`cache` in
the workflows) restores the GitHub Actions cache entry keyed by the set's
derivation and the CI signing key, and checks that every path in it carries a
valid CI signature. On a miss (or a bad entry) a run of main or
release/MAJOR.MINOR builds the set, signs every path of it that
cache.nixos.org lacks and saves them as a Nix binary cache directory. Later
jobs restore that directory and add it as a substituter that Nix trusts only
for paths with that signature.

Correctness never depends on it. A path missing from it, an entry that is
gone, a signature from another key or none at all: Nix builds the path as it
would have without the cache. The signing key is a secret of the `ci-cache`
environment, which only main and the release branches may enter: never a
pull request, never a self-hosted runner. A cache entry anyone else could
have written is refused path by path. The public key is the file
nix/ci-cache.pub; without it the cache is off.

Commands:
  key     the cache key (empty when the cache is off) and whether this run
          may write the cache, as GITHUB_OUTPUT lines
  verify  every path of the restored --dir carries a valid CI signature
  export  sign the built set's uncached paths and leave them in --dir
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
# The CI signing key's public half, committed by the owner; absent: cache off.
PUBLIC_KEY_FILE = ROOT / "nix" / "ci-cache.pub"
# The only refs whose runs may write the cache.
WRITER_REF = re.compile(r"refs/heads/(main|release/(0|[1-9][0-9]*)\.(0|[1-9][0-9]*))")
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
        raise ValueError("the CI cache public key (nix/ci-cache.pub) must be a Nix public key (name:base64)")
    return value.strip()


def trusted_key(path=None):
    """The committed public key, or None when the cache is off."""
    path = Path(path or PUBLIC_KEY_FILE)
    return public_key(path.read_text()) if path.exists() else None


def cache_key(drv_path, key):
    """The Actions cache key: the set's derivation and the signing key's
    identity. A new key never meets entries signed with the old one."""
    match = DRV_PATH.fullmatch(drv_path.strip()) if isinstance(drv_path, str) else None
    if not match:
        raise ValueError(f"not a derivation path: {drv_path!r}")
    return f"sentinel-ci-nix-{match.group(1)}-{hashlib.sha256(key.encode()).hexdigest()[:12]}"


def writer(environ):
    """This run may build, sign and save the cache: a push, schedule or
    dispatch of main or release/MAJOR.MINOR, never a pull request."""
    return (environ.get("GITHUB_EVENT_NAME") != "pull_request"
            and bool(WRITER_REF.fullmatch(environ.get("GITHUB_REF", ""))))


def key_outputs(key, evaluate, environ):
    """GITHUB_OUTPUT lines: key= (empty when the cache is off) and writer=."""
    return (("key=\n" if key is None else f"key={cache_key(evaluate(), key)}\n")
            + f"writer={'true' if writer(environ) else 'false'}\n")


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


def verify(directory, key):
    """Every path in the binary cache `directory` carries a valid signature
    of `key` and matches its NAR hash; an empty or foreign cache fails."""
    if key is None or not narinfos(directory):
        raise ValueError("no CI cache to verify")
    result = subprocess.run(["nix", "store", "verify", "--all", "--store", f"file://{directory}",
                             "--option", "trusted-public-keys", key, "--sigs-needed", "1"],
                            cwd=ROOT, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise ValueError(f"the restored CI cache does not verify: {result.stderr.strip()[-2000:]}")


def export(directory, environ, check=publicly_cached, attr=ATTR, key_file=None):
    """Sign the set's paths cache.nixos.org lacks and leave them, and only
    them, in `directory`, a Nix binary cache. Only a run of main or
    release/MAJOR.MINOR that is not a pull request writes; the signing key
    must match the committed public key; anything else exports nothing."""
    expected = trusted_key(key_file)
    secret = environ.get("NIX_CI_CACHE_SIGNING_KEY", "").strip()
    if not writer(environ) or expected is None or not secret:
        raise ValueError("no signing key in this job: the CI cache is only written from main or release/*")
    if Path(directory).exists():
        raise ValueError(f"{directory} exists; export into a new directory")
    built = nix("build", "--no-link", "--print-out-paths", attr).split()
    if not built:
        raise ValueError("the CI cache set has no output")
    paths = uncached(closure(*built), check)
    if nix("key", "convert-secret-to-public", stdin=secret + "\n").strip() != expected:
        raise ValueError("the signing key does not belong to nix/ci-cache.pub")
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
    parser.add_argument("command", choices=["key", "verify", "export", "use"])
    parser.add_argument("--dir", default=DIRECTORY)
    parser.add_argument("--attr", default=ATTR, help="the flake output to cache (tests only)")
    parser.add_argument("--key-file", help="the public key file (tests only)")
    args = parser.parse_args()
    if args.command == "key":
        sys.stdout.write(key_outputs(trusted_key(args.key_file),
                                     lambda: nix("eval", "--raw", f"{args.attr}.drvPath"), os.environ))
    elif args.command == "verify":
        verify(args.dir, trusted_key(args.key_file))
    elif args.command == "export":
        export(args.dir, os.environ, attr=args.attr, key_file=args.key_file)
    else:
        sys.stdout.write(use_lines(args.dir, trusted_key(args.key_file)))


if __name__ == "__main__":
    main()
