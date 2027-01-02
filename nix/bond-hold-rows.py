"""What the recorder of bond-hold-rx.py has seen since a moment, counted where its file is.

Usage: bond-hold-rows.py FILE SINCE. Prints a checksum and JSON: the time of the
first row, the packets of each stream and the changes of the links.

The console of a test machine loses output when nobody reads it in time, so the
file itself does not go over it. Without a complete record there is no result: it
is an error when the recorder has ended or was started again, when it does not get
to the packets that have arrived, when the kernel has dropped some of them, and
when a line is broken. Only the last line may be unfinished, as the recorder is
writing it.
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


first, links, streams = None, [], {}


def take(row):
    """Counts a row. None is kept but those of the links: a record can be larger than the memory."""
    global first
    if (row.get("event") == "listening") != (first is None):
        sys.exit(f"the record does not begin with the one start of the recorder: {row}")
    if first is None:
        first = row["t"]
    if any(row.get("dropped", ())):
        sys.exit(f"the kernel has dropped packets the recorder did not read in time: {row}")
    if row["t"] < since:
        return
    if "links" in row:
        links.append(row)
    if "stream" in row:
        entry = streams.setdefault(row["stream"], {"rows": 0, "seqs": bytearray(), "first": row["t"]})
        entry["rows"] += 1
        entry["last"] = row["t"]
        byte, bit = divmod(row["seq"], 8)
        entry["seqs"].extend(bytes(max(0, byte + 1 - len(entry["seqs"]))))
        entry["seqs"][byte] |= 1 << bit


rest, drained = "", False
with open(path) as record:
    while not drained:
        check_recorder()
        while not drained and (part := record.readline()):
            rest += part
            if rest.endswith("\n"):
                row, rest = parse(rest), ""
                take(row)
                drained = row.get("drained", 0) >= asked
        if not drained:
            if time.monotonic() > asked + PATIENCE:
                sys.exit(f"the recorder does not keep up: {sum(e['rows'] for e in streams.values())} packets so far")
            time.sleep(0.1)
check_recorder()

result = json.dumps({
    "first": first,
    "streams": {
        name: {**entry, "seqs": int.from_bytes(entry["seqs"], "little").bit_count()}
        for name, entry in sorted(streams.items())
    },
    "links": links,
})
print(hashlib.sha256(result.encode()).hexdigest(), result)
