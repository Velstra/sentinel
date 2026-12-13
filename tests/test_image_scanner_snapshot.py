"""The image CVE gate judges a whole release run against one scanner snapshot.

The gate used to fetch the newest grype database and NVD feeds when it ran,
hours into the run, with grype's auto-update on, so a database published while
the image built could fail the run and a re-attempt judged against newer data
again. These tests pin the snapshot taken once per run and the gate's use of
exactly that data.
"""
from datetime import date, datetime, timedelta, timezone
import gzip
import hashlib
import importlib.util
import http.client
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import urllib.error

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


snap = load("scanner_snapshot")
gate = load("image_cve_gate")

NOW = datetime(2026, 12, 5, 9, 0, tzinfo=timezone.utc)
ARCHIVE = b"zstd-archive-bytes" * 1000
CHECKSUM = "sha256:" + hashlib.sha256(ARCHIVE).hexdigest()
NAME = "vulnerability-db_v6.1.10_2026-12-05T00:21:50Z_1796451624.tar.zst"
ENTRY = {"status": "active", "schemaVersion": "v6.1.10", "built": "2026-12-05T06:20:24Z",
         "path": NAME, "checksum": CHECKSUM}
FEEDS = ["2021", "2022", "2023", "2024", "2025", "2026", "modified"]
# Real grype 0.112.0 answers (2026-12-05), byte for byte except the local
# cache path in `db status`, which is replaced.
REAL_DB_LIST = """[
 {
  "status": "active",
  "schemaVersion": "v6.1.10",
  "built": "2026-12-05T06:20:24Z",
  "path": "vulnerability-db_v6.1.10_2026-12-05T00:21:50Z_1796451624.tar.zst",
  "checksum": "sha256:78c1b988c512d760d6145213c05c28da0d95dca1c90db157dba3991354b56ea8"
 }
]
"""
REAL_DB_STATUS = """{
 "schemaVersion": "v6.1.10",
 "from": "manual import",
 "built": "2026-12-05T06:20:24Z",
 "path": "/cache/grype/6/vulnerability.db",
 "valid": true
}
"""


def feed(name, body=b'{"vulnerabilities": []}'):
    meta = (f"lastModifiedDate:2026-12-05T03:00:00-05:00\r\nsize:{len(body)}\r\n"
            f"gzSize:1\r\nsha256:{hashlib.sha256(body).hexdigest().upper()}\r\n").encode()
    return {f"nvdcve-2.0-{name}.meta": meta, f"nvdcve-2.0-{name}.json.gz": gzip.compress(body)}


class Cut(io.BytesIO):
    """A response whose connection drops halfway, as http.client reports it."""

    def read(self, size=-1):
        data = super().read(max(1, len(self.getvalue()) // 2) if size is None or size < 0 else size)
        if self.tell() >= len(self.getvalue()) // 2:
            raise http.client.IncompleteRead(data, len(self.getvalue()) - self.tell())
        return data


class Server:
    """urlopen stand-in: the first `failures` requests time out, then it serves `files` by name.
    The first request for each name in `cut` drops its connection halfway."""

    def __init__(self, files, failures=0, cut=()):
        self.files, self.failures, self.calls, self.cut = files, failures, [], set(cut)

    def __call__(self, url, timeout):
        self.calls.append(url)
        if len(self.calls) <= self.failures:
            raise urllib.error.URLError("timed out")
        name = url.rsplit("/", 1)[-1]
        if name not in self.files:
            raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
        if name in self.cut:
            self.cut.discard(name)
            return Cut(self.files[name])
        return io.BytesIO(self.files[name])


def server(archive=ARCHIVE, failures=0, cut=()):
    files = {NAME: archive}
    for name in FEEDS:
        files.update(feed(name))
    return Server(files, failures, cut)


class Grype:
    """subprocess.run stand-in for grype: answers db list/status/import and records each call."""

    def __init__(self, listing=None, built="2026-12-05T06:20:24Z", import_status=0, list_text=None,
                 status_text=None):
        self.listing = [ENTRY] if listing is None else listing
        self.built, self.import_status, self.calls = built, import_status, []
        self.list_text, self.status_text = list_text, status_text

    def __call__(self, command, capture_output, text, check, env):
        self.calls.append((command[1:], dict(env)))
        if command[1:3] == ["db", "list"]:
            return subprocess.CompletedProcess(command, 0, self.list_text or json.dumps(self.listing), "")
        if command[1:3] == ["db", "import"]:
            return subprocess.CompletedProcess(command, self.import_status, "", "import failed")
        if command[1:3] == ["db", "status"] and self.status_text:
            return subprocess.CompletedProcess(command, 0, self.status_text, "")
        if command[1:3] == ["db", "status"]:
            answer = {"schemaVersion": "v6.1.10", "built": self.built, "from": "/tmp/x", "path": "/c/db",
                      "valid": True}
            return subprocess.CompletedProcess(command, 0, json.dumps(answer), "")
        raise AssertionError(command)


def take(directory, runner=None, opener=None, now=NOW):
    return snap.take(directory, "grype", now.date(), now, env={}, runner=runner or Grype(),
                     opener=opener or server(), sleep=lambda _s: None, attempts=2, backoff=1)


class Listing(unittest.TestCase):
    def test_the_newest_active_database_is_taken(self):
        older = {**ENTRY, "built": "2026-12-04T06:20:24Z", "path": "vulnerability-db_old.tar.zst"}
        self.assertEqual(snap.listing_entry([older, ENTRY])["built"], ENTRY["built"])
        self.assertEqual(snap.archive_url("https://grype.example/databases/", snap.listing_entry([ENTRY])),
                         f"https://grype.example/databases/v6/{NAME}")

    def test_a_listing_without_checksum_or_with_a_path_is_refused(self):
        for broken in ({**ENTRY, "checksum": ""}, {**ENTRY, "path": "../etc/passwd.tar.zst"},
                       {**ENTRY, "schemaVersion": "6"}, {**ENTRY, "status": "deprecated"}):
            with self.subTest(broken=broken), self.assertRaises(ValueError):
                snap.listing_entry([broken])


class Take(unittest.TestCase):
    def test_a_snapshot_holds_the_listed_archive_and_verified_feeds(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = Grype()
            manifest = take(Path(tmp) / "s", runner)
            self.assertEqual((Path(tmp) / "s" / snap.ARCHIVE).read_bytes(), ARCHIVE)
            self.assertEqual(manifest["grype"]["checksum"], CHECKSUM)
            self.assertEqual(manifest["today"], "2026-12-05")
            self.assertEqual(manifest["nvd"]["feeds"], FEEDS)
            listing_env = runner.calls[0][1]
            self.assertEqual(listing_env["GRYPE_DB_AUTO_UPDATE"], "false")
            self.assertEqual(snap.load(Path(tmp) / "s", NOW), manifest)

    def test_an_archive_that_does_not_match_the_listing_is_never_kept(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(RuntimeError, "does not match the listing"):
                take(Path(tmp) / "s", opener=server(archive=b"tampered"))
            self.assertEqual(sorted(p.name for p in (Path(tmp) / "s").iterdir()), [])

    def test_a_flaky_download_is_retried(self):
        with tempfile.TemporaryDirectory() as tmp:
            opener = server(failures=1)
            take(Path(tmp) / "s", opener=opener)
            self.assertEqual(opener.calls[:2], [f"{snap.DEFAULT_GRYPE_URL}/v6/{NAME}"] * 2)

    def test_a_download_cut_short_is_retried(self):
        # A dropped connection surfaces as http.client.IncompleteRead, which is
        # neither URLError nor OSError (release preflight 2026-12-13).
        feed_name = f"nvdcve-2.0-{FEEDS[0]}.json.gz"
        with tempfile.TemporaryDirectory() as tmp:
            opener = server(cut=(NAME, feed_name))
            take(Path(tmp) / "s", opener=opener)
            self.assertEqual(opener.calls.count(f"{snap.DEFAULT_GRYPE_URL}/v6/{NAME}"), 2)
            self.assertEqual(sum(url.endswith(feed_name) for url in opener.calls), 2)

    def test_a_database_older_than_grypes_limit_is_not_snapshotted(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "start a new run"):
                take(Path(tmp) / "s", now=NOW + timedelta(days=6))


class Load(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name) / "s"
        take(self.dir)

    def tearDown(self):
        self.tmp.cleanup()

    def test_a_changed_archive_is_refused(self):
        (self.dir / snap.ARCHIVE).write_bytes(b"other")
        with self.assertRaisesRegex(ValueError, "does not match its checksum"):
            snap.load(self.dir, NOW)

    def test_a_missing_or_changed_feed_is_refused(self):
        (self.dir / "nvd" / "nvdcve-2.0-modified.json.gz").write_bytes(gzip.compress(b"{}"))
        with self.assertRaisesRegex(RuntimeError, "offline NVD feed modified"):
            snap.load(self.dir, NOW)

    def test_a_re_attempt_after_the_age_limit_starts_over(self):
        # Re-running failed jobs keeps the plan's snapshot, so a late attempt
        # judges old data only within grype's own limit, never beyond it.
        snap.load(self.dir, NOW + timedelta(hours=100))
        with self.assertRaisesRegex(ValueError, "start a new run"):
            snap.load(self.dir, NOW + timedelta(hours=125))

    def test_a_foreign_manifest_is_refused(self):
        manifest = json.loads((self.dir / snap.MANIFEST).read_text())
        (self.dir / snap.MANIFEST).write_text(json.dumps({**manifest, "schema": "other/1"}))
        with self.assertRaisesRegex(ValueError, "not a velstra-scanner-snapshot/1"):
            snap.load(self.dir, NOW)


class RealGrypeOutput(unittest.TestCase):
    def test_the_listing_and_status_of_real_grype_agree_on_the_built_time(self):
        # The gate compares the listing's `built` with `db status` after the
        # import; both come from grype in the same format.
        entry = snap.listing_entry(json.loads(REAL_DB_LIST))
        self.assertEqual(entry["checksum"],
                         "sha256:78c1b988c512d760d6145213c05c28da0d95dca1c90db157dba3991354b56ea8")
        status = snap.status("grype", {}, Grype(status_text=REAL_DB_STATUS))
        self.assertEqual(status, {"schemaVersion": "v6.1.10", "built": "2026-12-05T06:20:24Z",
                                  "from": "manual import"})
        self.assertEqual((status["schemaVersion"], status["built"]), (entry["schemaVersion"], entry["built"]))
        snap.check_age(entry["built"], datetime(2026, 12, 5, 9, 49, tzinfo=timezone.utc))

    def test_a_snapshot_of_the_real_listing_installs_against_the_real_status(self):
        archive = b"real-listing-stand-in"
        listing = json.loads(REAL_DB_LIST)
        listing[0]["checksum"] = "sha256:" + hashlib.sha256(archive).hexdigest()
        name = listing[0]["path"]
        files = {name: archive}
        for feed_name in FEEDS:
            files.update(feed(feed_name))
        with tempfile.TemporaryDirectory() as tmp:
            snap.take(Path(tmp) / "s", "grype", NOW.date(), NOW, env={}, runner=Grype(list_text=json.dumps(listing)),
                      opener=Server(files), sleep=lambda _s: None, attempts=1, backoff=1)
            env, record = snap.judged_database("grype", Path(tmp) / "w", Path(tmp) / "s", NOW, {},
                                               Grype(status_text=REAL_DB_STATUS))
            self.assertEqual(record["status"]["built"], record["snapshot"]["built"])


class Judge(unittest.TestCase):
    def test_the_gate_imports_exactly_the_snapshot_and_freezes_grype(self):
        with tempfile.TemporaryDirectory() as tmp:
            take(Path(tmp) / "s")
            runner = Grype()
            env, record = snap.judged_database("grype", Path(tmp) / "work", Path(tmp) / "s", NOW, {"HOME": "/h"},
                                               runner)
            self.assertEqual(runner.calls[0][0], ["db", "import", str(Path(tmp) / "s" / snap.ARCHIVE)])
            for key, value in snap.FROZEN.items():
                self.assertEqual(env[key], value)
            self.assertEqual(env["GRYPE_DB_CACHE_DIR"], str(Path(tmp) / "work" / "grype-db"))
            self.assertEqual(record["snapshot"]["checksum"], CHECKSUM)
            self.assertEqual(record["status"]["built"], ENTRY["built"])
            self.assertNotIn("path", record["status"])

    def test_an_import_that_yields_another_database_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            take(Path(tmp) / "s")
            with self.assertRaisesRegex(RuntimeError, "but the snapshot holds"):
                snap.judged_database("grype", Path(tmp) / "w", Path(tmp) / "s", NOW, {},
                                     Grype(built="2026-12-05T18:00:00Z"))
            with self.assertRaisesRegex(RuntimeError, "import failed"):
                snap.judged_database("grype", Path(tmp) / "w", Path(tmp) / "s", NOW, {}, Grype(import_status=1))

    def test_without_a_snapshot_the_installed_database_is_frozen_and_recorded(self):
        runner = Grype()
        env, record = snap.judged_database("grype", Path("/w"), None, NOW, {"GRYPE_DB_CACHE_DIR": "/mine"}, runner)
        self.assertEqual(env["GRYPE_DB_AUTO_UPDATE"], "false")
        self.assertEqual(env["GRYPE_DB_CACHE_DIR"], "/mine")
        self.assertIsNone(record["snapshot"])
        self.assertEqual([call[0][:2] for call in runner.calls], [["db", "status"]])

    def test_a_database_that_changes_during_the_scans_is_refused(self):
        record = {"status": {"schemaVersion": "v6.1.10", "built": "2026-12-05T06:20:24Z", "from": "/tmp/x"}}
        snap.confirm_unchanged("grype", {}, record, Grype())
        with self.assertRaisesRegex(RuntimeError, "changed while the gate ran"):
            snap.confirm_unchanged("grype", {}, record, Grype(built="2026-12-05T18:00:00Z"))


class Gate(unittest.TestCase):
    def test_the_gate_takes_feeds_and_date_from_the_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = take(Path(tmp) / "s")
            args = gate.argparse.Namespace(snapshot=str(Path(tmp) / "s"), nvd_feeds=None, today=None)
            directory, nvd = gate.nvd_source(args, Path(tmp), manifest)
            self.assertEqual(directory, Path(tmp) / "s" / "nvd")
            self.assertEqual(nvd["source"], "snapshot")
            self.assertEqual(sorted(nvd["feeds"]), sorted(FEEDS))
            self.assertEqual(gate.judging_day(args, manifest, today=date(2026, 12, 5)), date(2026, 12, 5))
            args.today = "2026-12-06"
            self.assertEqual(gate.judging_day(args, manifest), date(2026, 12, 6))

    def test_a_waiver_that_expires_after_the_snapshot_is_not_honoured_on_a_re_attempt(self):
        # The snapshot fixes the scanner data, not the calendar: a re-attempt
        # three days later judges waiver expiry on its own day.
        args = gate.argparse.Namespace(today=None)
        snapshot = {"today": "2026-12-05"}
        day = gate.judging_day(args, snapshot, today=date(2026, 12, 8))
        self.assertEqual(day, date(2026, 12, 8))
        waiver = {"reason": "x" * 40, "reviewed-by": "release-review", "reviewed": "2026-11-10",
                  "expires": "2026-12-06"}
        self.assertEqual(gate.review_errors(waiver, "w", date(2026, 12, 5)), [])
        self.assertEqual(gate.review_errors(waiver, "w", day), ["w: expired on 2026-12-06"])
        # A clock behind the snapshot never judges an earlier day than it.
        self.assertEqual(gate.judging_day(args, snapshot, today=date(2026, 12, 4)), date(2026, 12, 5))

    def test_a_release_without_a_snapshot_is_refused(self):
        result = subprocess.run([sys.executable, "-B", str(ROOT / "scripts" / "image_cve_gate.py"), "run",
                                 "--rootfs", "/nonexistent", "--out", "/nonexistent/out", "--require-snapshot"],
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("--require-snapshot: no --snapshot given", result.stderr)

    def test_snapshot_and_offline_feeds_together_are_refused(self):
        result = subprocess.run([sys.executable, "-B", str(ROOT / "scripts" / "image_cve_gate.py"), "run",
                                 "--rootfs", "/nonexistent", "--out", "/nonexistent/out", "--snapshot", "/s",
                                 "--nvd-feeds", "/f"], capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("drop --nvd-feeds", result.stderr)


if __name__ == "__main__":
    unittest.main()
