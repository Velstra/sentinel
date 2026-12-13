"""NVD 2.0 JSON feeds for vulnix, fetched once, verified, and served locally.

vulnix downloads its feeds itself, with a 10-second read timeout and no
retry: a slow nvd.nist.gov ended the release gate (ReadTimeout, vulnix exit
1). The gate fetches the same files first, with a long timeout, retries with
backoff, and checks every feed against the SHA-256 in its `.meta` file. Then
it serves the directory on 127.0.0.1 and points vulnix's `--mirror` at it.
A feed that cannot be fetched or verified refuses the gate. It never
degrades to judging without vulnix.

Stdlib only.
"""
from contextlib import contextmanager
import gzip
import hashlib
import http.client
import http.server
from pathlib import Path
import re
import threading
import time
import urllib.error
import urllib.request

DEFAULT_NVD_FEEDS = "https://nvd.nist.gov/feeds/json/cve/2.0/"
FEED_YEARS = 6  # vulnix 1.12: range(current - 5, current + 1) on a fresh cache
FETCH_TIMEOUT = 300
SHA256 = re.compile(r"^sha256:([0-9A-Fa-f]{64})\s*$", re.MULTILINE)


def nvd_feed_names(today):
    """The feeds vulnix asks a mirror for when its cache is empty."""
    return [str(year) for year in range(today.year - FEED_YEARS + 1, today.year + 1)] + ["modified"]


def feed_files(name):
    return f"nvdcve-2.0-{name}.meta", f"nvdcve-2.0-{name}.json.gz"


def verify_feed(directory, name):
    """Return None if the feed matches its .meta SHA-256, else the reason."""
    meta, data = (Path(directory) / f for f in feed_files(name))
    if not meta.is_file() or not data.is_file():
        return "missing"
    match = SHA256.search(meta.read_text(errors="replace"))
    if match is None:
        return "its .meta has no sha256 line"
    try:
        digest = hashlib.sha256(gzip.decompress(data.read_bytes())).hexdigest()
    except (OSError, EOFError) as error:
        return f"not a gzip file ({error})"
    if digest.lower() != match.group(1).lower():
        return f"sha256 {digest} does not match its .meta ({match.group(1).lower()})"
    return None


def download(url, target, opener):
    with opener(url, timeout=FETCH_TIMEOUT) as answer:
        body = answer.read()
    partial = target.with_name(target.name + ".part")
    partial.write_bytes(body)
    partial.replace(target)


def fetch_nvd_feeds(directory, names, base_url=DEFAULT_NVD_FEEDS, attempts=5, backoff=30,
                    opener=urllib.request.urlopen, sleep=time.sleep):
    """Fetch and verify each named feed into `directory`.

    The wait doubles after each failed attempt (backoff, 2*backoff, ...).
    """
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    base_url = base_url.rstrip("/") + "/"
    for name in names:
        problem = None
        for attempt in range(attempts):
            if attempt:
                sleep(backoff * 2 ** (attempt - 1))
            try:
                for filename in feed_files(name):
                    download(base_url + filename, directory / filename, opener)
            # A dropped connection is http.client.IncompleteRead, which is
            # neither URLError nor OSError: it is retried like a timeout.
            except (urllib.error.URLError, OSError, TimeoutError, http.client.HTTPException) as error:
                problem = f"download failed: {error}"
                continue
            problem = verify_feed(directory, name)
            if problem is None:
                break
        if problem is not None:
            raise RuntimeError(f"NVD feed {name} unavailable after {attempts} attempts ({problem}); "
                               "the gate does not judge without vulnix")


def local_feeds(directory, names):
    """An offline copy (`--nvd-feeds`): every feed present and verified, or RuntimeError."""
    for name in names:
        problem = verify_feed(directory, name)
        if problem is not None:
            raise RuntimeError(f"offline NVD feed {name} in {directory}: {problem}")


def feed_dates(directory, names):
    """lastModifiedDate of each feed, so the verdict shows how fresh vulnix's data was."""
    dates = {}
    for name in names:
        meta = (Path(directory) / feed_files(name)[0]).read_text(errors="replace")
        match = re.search(r"^lastModifiedDate:(\S+)", meta, re.MULTILINE)
        dates[name] = match.group(1) if match else None
    return dates


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *_args):
        pass


@contextmanager
def serve_directory(directory):
    """Serve `directory` on an ephemeral 127.0.0.1 port; yield its URL."""
    def handler(*args, **kwargs):
        return QuietHandler(*args, directory=str(directory), **kwargs)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
