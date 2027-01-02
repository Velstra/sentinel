"""What the recorder of bond-hold-rx.py has seen since a moment, counted where its file is.

Usage: bond-hold-rows.py FILE SINCE. Prints a checksum and JSON: the time of the
first row, the packets of each stream and the changes of the links.

The console of a test machine loses output when nobody reads it in time, so the
file itself does not go over it. Without a complete record there is no result: it
is an error when the recorder has ended or was started again, when it does not get
to the packets that have arrived, and when a line is broken. Only the last line
may be unfinished, as the recorder is writing it.
"""
import hashlib
import json
import subprocess
import sys
import time

PATIENCE = 60  # seconds for the recorder to get to what has arrived

path, since = sys.argv[1], float(sys.argv[2])
asked = time.monotonic()


def check_recorder():
    shown = subprocess.run(
        ["systemctl", "show", "hold-rx.service", "--property=ActiveState,NRestarts"],
        check=True, capture_output=True, text=True,
    ).stdout.split()
    if sorted(shown) != ["ActiveState=active", "NRestarts=0"]:
        sys.exit(f"the recorder has not run all the time: {shown}")


def parse(line):
    try:
        row = json.loads(line)
        row["t"] + 0
        return row
    except (ValueError, TypeError, KeyError):
        sys.exit(f"a broken line in {path}: {line[:300]!r}")


rows, rest, drained = [], "", False
with open(path) as record:
    while not drained:
        check_recorder()
        *lines, rest = (rest + record.read()).split("\n")
        new = [parse(line) for line in lines]
        rows += new
        drained = any(row.get("drained", 0) >= asked for row in new)
        if not drained:
            if time.monotonic() > asked + PATIENCE:
                sys.exit(f"the recorder does not keep up: {len(rows)} rows, the last one {rows[-1:]}")
            time.sleep(0.1)
check_recorder()
if rows[0].get("event") != "listening":
    sys.exit(f"the record has no beginning: {rows[0]}")

streams = {}
for row in rows:
    if row["t"] >= since and "stream" in row:
        entry = streams.setdefault(row["stream"], {"rows": 0, "seqs": set(), "first": row["t"]})
        entry["rows"] += 1
        entry["seqs"].add(row["seq"])
        entry["last"] = row["t"]
result = json.dumps({
    "first": rows[0]["t"],
    "streams": {name: {**entry, "seqs": len(entry["seqs"])} for name, entry in sorted(streams.items())},
    "links": [row for row in rows if row["t"] >= since and "links" in row],
})
print(hashlib.sha256(result.encode()).hexdigest(), result)
