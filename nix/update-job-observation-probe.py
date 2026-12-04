"""A job created outside the API (the CLI) is never reported missing by the API.

The API answers job lookups from a cached observation. Sentinel <= 1.0.1
answered 404 "not retained" for a job the CLI had just created whenever that
cache was still fresh but older than the job. Disposable management TLS only.
"""
import argparse
import json
from pathlib import Path
import ssl
import subprocess
import time
import urllib.error
import urllib.request

API_TLS = ssl._create_unverified_context()  # Disposable management TLS only.


def request(path):
    token = Path("/var/lib/sentinel/api-token").read_text().strip()
    value = urllib.request.Request("https://127.0.0.1:8080/api/v1" + path,
                                   headers={"Authorization": "Bearer " + token})
    try:
        response = urllib.request.urlopen(value, context=API_TLS, timeout=4)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        return response.status, json.load(response)


def until(callback, seconds=60):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = callback()
        if value:
            return value
        time.sleep(0.05)
    raise AssertionError("update observation did not converge")


def fresh():
    code, value = request("/system/updates")
    return code == 200 and value.get("observation", {}).get("state") == "fresh" and value


def trace(identifier, done, seconds=30):
    """Every status code for `identifier` from now until done(code, body)."""
    codes, deadline = [], time.monotonic() + seconds
    while time.monotonic() < deadline:
        code, body = request("/system/updates/jobs/" + identifier)
        codes.append(code)
        if done(code, body):
            return codes, body
        time.sleep(0.02)
    raise AssertionError(f"job {identifier} never settled: {codes[-20:]}")


def main(sentinel):
    cases = []
    for attempt in range(3):
        # A warm, fresh cache that predates the job: the case that answered 404.
        until(fresh)
        result = subprocess.run([sentinel, "system", "update", "check", "--wait"],
                                capture_output=True, text=True, timeout=330)
        job = json.loads(result.stdout.strip().splitlines()[-1])
        codes, body = trace(job["id"], lambda code, _: code == 200)
        assert body["request_id"] == job["request_id"], (body, job)
        assert set(codes) <= {200, 503}, ("a just-created job was reported missing", codes)
        cases.append({"attempt": attempt, "codes": codes[:5] + codes[-1:], "lookups": len(codes)})
    # An id that never existed must still end in 404 once a later observation
    # has looked for it: 503 is a retry, never a permanent answer.
    until(fresh)
    codes, _ = trace("f" * 64, lambda code, _: code != 503)
    assert codes[-1] == 404 and set(codes) <= {404, 503}, codes
    cases.append({"never_created": "f" * 64, "lookups": len(codes), "final": codes[-1]})
    print(json.dumps({"passed": True, "cases": cases}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--sentinel", required=True)
    main(parser.parse_args().sentinel)
