"""Sends test frames without a pause, as a neighbour with a cached address does.

Usage: bond-hold-tx.py LINK DSTMAC STREAMS.json RATE. A stream: {name, src, dst, port}.
Raw frames: neither ARP nor a route of this machine decides what is sent.
"""
import ipaddress
import json
import socket
import struct
import sys
import time

link, mac, rate = sys.argv[1], sys.argv[2], float(sys.argv[4])
with open(sys.argv[3]) as f:
    streams = json.load(f)
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((link, 0))
own = s.getsockname()[4]
target = bytes.fromhex(mac.replace(":", ""))


def csum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def frame(stream, payload):
    a, b = ipaddress.ip_address(stream["src"]), ipaddress.ip_address(stream["dst"])
    length = 8 + len(payload)
    if a.version == 4:
        pseudo = a.packed + b.packed + struct.pack("!BBH", 0, 17, length)
    else:
        pseudo = a.packed + b.packed + struct.pack("!I3xB", length, 17)
    udp = struct.pack("!HHHH", 40000, stream["port"], length, 0)
    udp = udp[:6] + struct.pack("!H", csum(pseudo + udp + payload) or 0xFFFF)
    if a.version == 4:
        head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + length, 0, 0, 64, 17, 0, a.packed, b.packed)
        head = head[:10] + struct.pack("!H", csum(head)) + head[12:]
        return target + own + b"\x08\x00" + head + udp + payload
    head = struct.pack("!IHBB16s16s", 6 << 28, length, 17, 64, a.packed, b.packed)
    return target + own + b"\x86\xdd" + head + udp + payload


seq, start = 0, time.monotonic()
while True:
    for stream in streams:
        try:
            s.send(frame(stream, f"HOLD {stream['name']} {seq} {time.time():.4f}".encode()))
        except OSError:
            pass
    seq += 1
    wait = start + seq / rate - time.monotonic()
    if wait > 0:
        time.sleep(wait)
