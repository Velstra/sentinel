"""Records which test packets reach this machine's IP stack, and when.

Usage: bond-hold-rx.py OUT [--links a,b,c]. A test packet carries "HOLD <stream> <seq> <time>".
About once a second it notes up to when it has read everything ("drained", on the
monotonic clock) and how many packets each socket has lost until then ("dropped").
With --links it also notes every change of the named links
(flags, master, carrier, addresses) and what they have received, read every 5 ms.
"""
import json
import os
import select
import socket
import struct
import sys
import time

out = open(sys.argv[1], "a", buffering=1)
links = sys.argv[3].split(",") if len(sys.argv) > 3 else []
PORTS = (7000, 7001)
# From <asm-generic/socket.h>; the socket module does not name them.
SO_RCVBUFFORCE, SO_MEMINFO = 33, 55
MEMINFO = struct.Struct("9I")  # the last one counts the packets dropped


def note(**row):
    out.write(json.dumps({"t": round(time.time(), 4), "up": round(time.monotonic(), 4), **row}) + "\n")


def read(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return None


def dropped(s):
    return MEMINFO.unpack(s.getsockopt(socket.SOL_SOCKET, SO_MEMINFO, MEMINFO.size))[-1]


def look():
    state, v6 = {}, {}
    for line in (read("/proc/net/if_inet6") or "").splitlines():
        part = line.split()
        v6.setdefault(part[5], []).append(part[0])
    routes = [row.split()[0] for row in (read("/proc/net/route") or "").splitlines()[1:]]
    for link in links:
        base = "/sys/class/net/" + link
        flags = read(base + "/flags")
        try:
            master = os.path.basename(os.readlink(base + "/master"))
        except OSError:  # no master, or the link is going away
            master = None
        state[link] = {
            "up": None if flags is None else bool(int(flags, 16) & 1),
            "master": master,
            "carrier": read(base + "/carrier"),
            "v4route": link in routes,
            "v6": sorted(v6.get(link, [])),
            "active": read(base + "/bonding/active_slave"),
        }
    return state


socks = []
for port in PORTS:
    for family, everywhere in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
        s = socket.socket(family, socket.SOCK_DGRAM)
        if family == socket.AF_INET6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        # Beyond net.core.rmem_max, for the seconds in which this machine does not run.
        s.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 8 << 20)
        s.bind((everywhere, port))
        s.setblocking(False)
        socks.append(s)
note(event="listening")
last, drained = None, 0.0
while True:
    asked = time.monotonic()
    ready, _, _ = select.select(socks, [], [], 0.005 if links else 1)
    for s in ready:
        try:
            while True:
                data, _ = s.recvfrom(2048)
                if data.startswith(b"HOLD "):
                    _, stream, seq, sent = data.decode().split()[:4]
                    note(stream=stream, seq=int(seq), sent=float(sent))
        except BlockingIOError:
            pass
    if asked >= drained + 1:
        drained = asked
        note(drained=drained, dropped=[dropped(s) for s in socks])
    if links:
        now = look()
        if now != last:
            note(links=now, rx={link: read(f"/sys/class/net/{link}/statistics/rx_packets") for link in links})
            last = now
