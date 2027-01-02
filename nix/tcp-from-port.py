"""Records every TCP/IPv4 packet that leaves or reaches INTERFACE with the source port PORT.

Usage: tcp-from-port.py OUT INTERFACE PORT, until SIGTERM. One line per packet:
"<time> <destination port> <flags, hex> <sequence> <acknowledgement> <payload bytes>".
The last line, "end <received> <dropped> <written>", is the kernel's own count next to
the one of the lines. Both describe the same packets: the socket has its filter before
it sees the interface, and it takes no more packets before the rest is read.
"""
import ctypes
import select
import signal
import socket
import struct
import sys
import time

path, interface, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
# From the kernel's headers; the socket module does not name them.
SO_ATTACH_FILTER, SO_RCVBUFFORCE, SO_TIMESTAMPNS = 26, 33, 35
SOL_PACKET, PACKET_STATISTICS, ETH_P_ALL = 263, 6, 3
TIMESPEC = struct.Struct("qq")
NOTHING = [(0x06, 0, 0, 0)]
TCP_FROM_PORT = [
    (0x28, 0, 0, 12),  # the Ethernet type
    (0x15, 0, 8, 0x0800),
    (0x30, 0, 0, 23),  # the protocol
    (0x15, 0, 6, 6),
    (0x28, 0, 0, 20),  # a later fragment has no ports
    (0x45, 4, 0, 0x1FFF),
    (0xB1, 0, 0, 14),  # X = length of the IP header
    (0x48, 0, 0, 14),  # the source port
    (0x15, 0, 1, port),
    (0x06, 0, 0, 0xFFFF),
    (0x06, 0, 0, 0),
]


def attach(s, program):
    code = ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *line) for line in program))
    s.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, struct.pack("HP", len(program), ctypes.addressof(code)))


def line_of(packet, control):
    seconds, nanoseconds = TIMESPEC.unpack(control[0][2])
    start = 14 + 4 * (packet[14] & 15)
    length = struct.unpack_from("!H", packet, 16)[0]
    to, sequence, acknowledgement, offset, flags = struct.unpack_from("!2xHIIBB", packet, start)
    payload = length - (start - 14) - 4 * (offset >> 4)
    return f"{seconds}.{nanoseconds // 1000:06d} {to} {flags:x} {sequence} {acknowledgement} {payload}\n"


def read_all(s, out):
    lines = 0
    while True:
        try:
            packet, control, _, _ = s.recvmsg(256, 64)
        except BlockingIOError:
            return lines
        out.write(line_of(packet, control))
        lines += 1


stopping = []
signal.signal(signal.SIGTERM, lambda *_: stopping.append(True))
# Protocol 0: the socket gets nothing until it is bound.
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
s.setblocking(False)
s.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 64 << 20)
s.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
attach(s, TCP_FROM_PORT)
s.bind((interface, ETH_P_ALL))
with open(path, "w") as out:
    out.write(f"from {port}\n")
    out.flush()
    written = 0
    while not stopping:
        select.select([s], [], [], 0.2)
        written += read_all(s, out)
    attach(s, NOTHING)
    time.sleep(0.1)  # for a packet that is in the old filter on another CPU
    written += read_all(s, out)
    received, dropped = struct.unpack("II", s.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))
    out.write(f"end {received} {dropped} {written}\n")
