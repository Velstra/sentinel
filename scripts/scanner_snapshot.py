#!/usr/bin/env python3
"""One scanner-data snapshot per release run, for the image CVE gate.

The gate used to download grype's newest database (`grype db update`) and the
NVD feeds when it ran, hours into a release run, with grype's auto-update left
on. A database published in the meantime could add findings nobody had
triaged yet and fail the run midway, and a re-attempt judged the same image
against whatever data was newest by then. (Re-scanning the 1.0.4 image
against one day's newer database added 38 untriaged CVEs.)

`take` runs once, at the start of a run: it records the grype database the
listing names now, downloads that archive and checks its SHA-256 against the
listing, and fetches and verifies the NVD feeds vulnix needs. The run keeps
the directory as an artifact. The gate's `run --snapshot DIR` then verifies
it again, imports exactly that archive into its own cache, turns every grype
update path off, takes the vulnix feeds from it, and records the database
it judged against in the verdict. Waivers are still judged on the day the
gate runs, never earlier than the snapshot's day. `verify` checks a snapshot
without judging anything.

A snapshot whose database was built more than 120 h ago (grype's own age
limit) is refused: a run that waits that long starts over with fresh data
rather than judging stale data.

Stdlib only.
"""
import argparse
from datetime import date, datetime, timedelta, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parent))
from nvd_feeds import (DEFAULT_NVD_FEEDS, feed_dates, fetch_nvd_feeds, local_feeds,  # noqa: E402
                       nvd_feed_names)

SCHEMA = "velstra-scanner-snapshot/1"
MANIFEST = "snapshot.json"
ARCHIVE = "grype-db.tar.zst"
NVD_DIR = "nvd"
DEFAULT_GRYPE_URL = "https://grype.anchore.io/databases"
# grype's own default db.max-allowed-built-age; the gate keeps validate-age on.
MAX_BUILT_AGE = timedelta(hours=120)
CLOCK_SKEW = timedelta(minutes=5)
FETCH_TIMEOUT = 600
# The archive host answers Python's default User-Agent with 403 Forbidden.
USER_AGENT = "scanner-snapshot/1"
CHUNK = 8 << 20
SCHEMA_VERSION = re.compile(r"^v([1-9][0-9]*)\.[0-9]+\.[0-9]+$")
ARCHIVE_NAME = re.compile(r"^vulnerability-db_[A-Za-z0-9._:-]+\.tar\.zst$")
CHECKSUM = re.compile(r"^sha256:([0-9a-f]{64})$")
# Every grype setting that could fetch or swap a database during the gate.
FROZEN = {"GRYPE_DB_AUTO_UPDATE": "false", "GRYPE_DB_REQUIRE_UPDATE_CHECK": "false",
          "GRYPE_DB_VALIDATE_AGE": "true", "GRYPE_CHECK_FOR_APP_UPDATE": "false"}


def utc(text, label):
    """An RFC 3339 UTC time as grype writes it (`2026-12-05T06:20:24Z`)."""
    if not isinstance(text, str) or not text.endswith("Z"):
        raise ValueError(f"{label}: not a UTC timestamp: {text!r}")
    try:
        return datetime.fromisoformat(text[:-1]).replace(tzinfo=timezone.utc)
    except ValueError:
        raise ValueError(f"{label}: not a UTC timestamp: {text!r}") from None


def listing_entry(listing):
    """The one database `grype db list -o json` offers, checked field by field."""
    if not isinstance(listing, list):
        raise ValueError("grype db list: expected a JSON list")
    active = [entry for entry in listing if isinstance(entry, dict) and entry.get("status") == "active"]
    if not active:
        raise ValueError("grype db list: no active database")
    entry = max(active, key=lambda item: utc(item.get("built"), "grype db list"))
    if not SCHEMA_VERSION.match(str(entry.get("schemaVersion"))):
        raise ValueError(f"grype db list: unexpected schema version {entry.get('schemaVersion')!r}")
    if not ARCHIVE_NAME.match(str(entry.get("path"))):
        raise ValueError(f"grype db list: unexpected archive name {entry.get('path')!r}")
    if not CHECKSUM.match(str(entry.get("checksum"))):
        raise ValueError("grype db list: the archive has no sha256 checksum")
    return {key: entry[key] for key in ("schemaVersion", "built", "path", "checksum")}


def archive_url(base, entry):
    major = SCHEMA_VERSION.match(entry["schemaVersion"]).group(1)
    return f"{base.rstrip('/')}/v{major}/{entry['path']}"


def sha256_of(path):
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def open_url(url, timeout):
    return urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": USER_AGENT}),
                                  timeout=timeout)


def download_archive(url, checksum, target, opener=open_url, attempts=5, backoff=30,
                     sleep=time.sleep):
    """Stream the archive to `target`; only a copy with the listed SHA-256 is kept."""
    expected = CHECKSUM.match(checksum).group(1)
    partial = target.with_name(target.name + ".part")
    problem = None
    for attempt in range(attempts):
        if attempt:
            sleep(backoff * 2 ** (attempt - 1))
        digest = hashlib.sha256()
        try:
            with opener(url, timeout=FETCH_TIMEOUT) as answer, open(partial, "wb") as stream:
                while chunk := answer.read(CHUNK):
                    digest.update(chunk)
                    stream.write(chunk)
        # A dropped connection is http.client.IncompleteRead, which is
        # neither URLError nor OSError: it is retried like a timeout.
        except (urllib.error.URLError, OSError, TimeoutError, http.client.HTTPException) as error:
            problem = f"download failed: {error}"
            continue
        if digest.hexdigest() == expected:
            partial.replace(target)
            return
        problem = f"sha256 {digest.hexdigest()} does not match the listing ({expected})"
    partial.unlink(missing_ok=True)
    raise RuntimeError(f"grype database {url} unavailable after {attempts} attempts ({problem})")


def grype_json(grype, arguments, env, runner=subprocess.run):
    result = runner([grype, *arguments, "-o", "json"], capture_output=True, text=True, check=False, env=env)
    if result.returncode != 0:
        raise RuntimeError(f"grype {' '.join(arguments)} failed ({result.returncode}): {result.stderr[-2000:]}")
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        raise RuntimeError(f"grype {' '.join(arguments)} answered no JSON") from None


def take(out, grype, today, now, *, env, update_url=DEFAULT_GRYPE_URL, nvd_url=DEFAULT_NVD_FEEDS,
         attempts=5, backoff=30, runner=subprocess.run, opener=open_url, sleep=time.sleep):
    """Write a verified snapshot into the new directory `out`; return its manifest."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=False)
    entry = listing_entry(grype_json(grype, ["db", "list"], {**env, **FROZEN, "GRYPE_DB_UPDATE_URL": update_url},
                                     runner))
    check_age(entry["built"], now)
    url = archive_url(update_url, entry)
    download_archive(url, entry["checksum"], out / ARCHIVE, opener, attempts, backoff, sleep)
    names = nvd_feed_names(today)
    fetch_nvd_feeds(out / NVD_DIR, names, nvd_url, attempts=attempts, backoff=backoff, opener=opener, sleep=sleep)
    manifest = {"schema": SCHEMA, "taken": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "today": today.isoformat(),
                "grype": {**entry, "url": url, "archive": ARCHIVE},
                "nvd": {"source": nvd_url, "feeds": names, "dates": feed_dates(out / NVD_DIR, names)}}
    (out / MANIFEST).write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
    return manifest


def check_age(built, now):
    age = now - utc(built, "grype database")
    if age < -CLOCK_SKEW:
        raise ValueError(f"grype database built {built}, in the future")
    if age > MAX_BUILT_AGE:
        raise ValueError(f"the snapshot's grype database was built {built}, more than "
                         f"{int(MAX_BUILT_AGE.total_seconds() // 3600)} h ago; start a new run")


def load(directory, now):
    """The snapshot's manifest, after every file was checked again; or ValueError/RuntimeError."""
    directory = Path(directory)
    manifest = json.loads((directory / MANIFEST).read_text())
    if not isinstance(manifest, dict) or manifest.get("schema") != SCHEMA:
        raise ValueError(f"scanner snapshot {directory}: not a {SCHEMA} manifest")
    grype, nvd = manifest.get("grype"), manifest.get("nvd")
    if not isinstance(grype, dict) or grype.get("archive") != ARCHIVE or not isinstance(nvd, dict):
        raise ValueError(f"scanner snapshot {directory}: incomplete manifest")
    listing_entry([{**grype, "status": "active"}])  # the same field checks as at take time
    date.fromisoformat(manifest.get("today", ""))
    if sha256_of(directory / ARCHIVE) != CHECKSUM.match(grype["checksum"]).group(1):
        raise ValueError(f"scanner snapshot {directory}: {ARCHIVE} does not match its checksum")
    names = nvd.get("feeds")
    if not isinstance(names, list) or not names or not all(isinstance(n, str) for n in names):
        raise ValueError(f"scanner snapshot {directory}: no NVD feed list")
    local_feeds(directory / NVD_DIR, names)
    check_age(grype["built"], now)
    return manifest


def status(grype, env, runner=subprocess.run):
    """`grype db status`, without the local path (it differs per run)."""
    answer = grype_json(grype, ["db", "status"], env, runner)
    if not isinstance(answer, dict) or answer.get("valid") is not True:
        raise RuntimeError(f"grype has no valid database: {answer}")
    return {key: answer.get(key) for key in ("schemaVersion", "built", "from")}


def install(directory, manifest, grype, cache, env, runner=subprocess.run):
    """Import the snapshot's archive into `cache`; return the grype environment that uses only it."""
    frozen = {**env, **FROZEN, "GRYPE_DB_CACHE_DIR": str(cache)}
    result = runner([grype, "db", "import", str(Path(directory) / ARCHIVE)], capture_output=True, text=True,
                    check=False, env=frozen)
    if result.returncode != 0:
        raise RuntimeError(f"grype db import failed ({result.returncode}): {result.stderr[-2000:]}")
    found = status(grype, frozen, runner)
    wanted = manifest["grype"]
    if (found["schemaVersion"], found["built"]) != (wanted["schemaVersion"], wanted["built"]):
        raise RuntimeError(f"grype imported {found['schemaVersion']} built {found['built']}, but the snapshot "
                           f"holds {wanted['schemaVersion']} built {wanted['built']}")
    return frozen


def judged_database(grype, work, snapshot, now, env, runner=subprocess.run):
    """(grype environment, verdict record) for the gate's scans.

    With a snapshot, grype judges against exactly its archive; without one,
    against the database already installed (`grype db update` first). Either
    way nothing may update it while the gate runs.
    """
    if snapshot is None:
        frozen = {**env, **FROZEN}
        return frozen, {"snapshot": None, "status": status(grype, frozen, runner)}
    manifest = load(snapshot, now)
    frozen = install(snapshot, manifest, grype, Path(work) / "grype-db", env, runner)
    return frozen, {"snapshot": {key: manifest["grype"][key] for key in ("built", "checksum", "schemaVersion", "url")}
                    | {"taken": manifest["taken"]},
                    "status": status(grype, frozen, runner)}


def confirm_unchanged(grype, env, record, runner=subprocess.run):
    """The database after the scans is the one recorded before them."""
    after = status(grype, env, runner)
    if after != record["status"]:
        raise RuntimeError(f"grype's database changed while the gate ran: {record['status']} -> {after}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("take", help="record, download and verify the scanner data for this run")
    p.add_argument("--out", required=True, help="a new directory")
    p.add_argument("--grype", default="grype")
    p.add_argument("--grype-url", default=DEFAULT_GRYPE_URL)
    p.add_argument("--nvd-url", default=DEFAULT_NVD_FEEDS)
    p.add_argument("--attempts", type=int, default=5)
    p.add_argument("--backoff", type=int, default=30, help="seconds before the 2nd attempt; doubles")
    p = sub.add_parser("verify", help="check a snapshot's files and age")
    p.add_argument("--snapshot", required=True)
    args = parser.parse_args(argv)
    now = datetime.now(timezone.utc)
    try:
        if args.command == "take":
            manifest = take(args.out, args.grype, now.date(), now, env=dict(os.environ), update_url=args.grype_url,
                            nvd_url=args.nvd_url, attempts=args.attempts, backoff=args.backoff)
        else:
            manifest = load(args.snapshot, now)
    except (OSError, ValueError, KeyError, RuntimeError, json.JSONDecodeError) as error:
        print(f"scanner snapshot refused: {error}", file=sys.stderr)
        return 2
    grype = manifest["grype"]
    print(f"grype database {grype['schemaVersion']} built {grype['built']} ({grype['checksum']}); "
          f"NVD feeds {', '.join(manifest['nvd']['feeds'])}; taken on {manifest['today']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
