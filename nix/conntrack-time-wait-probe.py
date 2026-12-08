"""A SYN the server's TIME_WAIT rejects must get its bare ACK through.

Linux answers a SYN for a 4-tuple it holds in TIME_WAIT with a bare ACK
(TCP_TW_ACK) when the SYN is not acceptable: no newer timestamp, and a
sequence number not beyond the old connection's. The initiator's kernel
answers that ACK with a RST, which clears the TIME_WAIT, and its next SYN
connects. A firewall that drops the ACK as invalid leaves every retransmitted
SYN in the same TIME_WAIT until it expires (60 s): a reconnect after a reboot,
a failover or a NAT port reuse hangs.

An ordinary connect() reuses the tuple with a newer ISN and timestamp, which
the server accepts, so it never shows this. Here the old connection's own ISN
is sent again from a raw socket, without options: always unacceptable.
"""
import json
import socket
import struct
import time

CLIENT, SERVER, PORT, SOURCE_PORT = '198.18.20.50', '198.18.10.254', 9102, 48217
SYN, RST, ACK = 0x02, 0x04, 0x10
ETH_P_IP, ETH_P_ALL = 0x0800, 0x0003


def capture():
    # Only ETH_P_ALL taps see outgoing packets; the client's own SYN is one.
    sniffer = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ETH_P_ALL))
    sniffer.bind(('eth1', 0))
    sniffer.settimeout(0.1)
    return sniffer


def segments(sniffer, seconds):
    """Yield (src, sport, dst, dport, seq, ack, flags) of TCP packets on eth1."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            packet, address = sniffer.recvfrom(65535)
        except TimeoutError:
            continue
        if address[1] != ETH_P_IP or len(packet) < 20 or packet[9] != socket.IPPROTO_TCP:
            continue
        header = (packet[0] & 0x0F) * 4
        if len(packet) < header + 20:
            continue
        sport, dport, seq, ack, _, flags = struct.unpack('!HHIIBB', packet[header:header + 14])
        yield (socket.inet_ntoa(packet[12:16]), sport, socket.inet_ntoa(packet[16:20]), dport, seq, ack, flags)


def checksum(data):
    if len(data) % 2:
        data += b'\0'
    total = sum(struct.unpack(f'!{len(data) // 2}H', data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def raw_syn(seq):
    header = struct.pack('!HHIIBBHHH', SOURCE_PORT, PORT, seq, 0, 5 << 4, SYN, 64240, 0, 0)
    pseudo = socket.inet_aton(CLIENT) + socket.inet_aton(SERVER) + struct.pack('!BBH', 0, socket.IPPROTO_TCP, len(header))
    header = header[:16] + struct.pack('!H', checksum(pseudo + header)) + header[18:]
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP) as raw:
        raw.sendto(header, (SERVER, 0))


def tuple_held():
    local = f'{socket.inet_aton(CLIENT)[::-1].hex().upper()}:{SOURCE_PORT:04X}'
    with open('/proc/net/tcp') as table:
        next(table)
        return any(row.split()[1] == local for row in table)


started = time.monotonic()
sniffer = capture()
# 1. A real exchange the server closes first: the server now holds the tuple
#    in TIME_WAIT. The client's own SYN carries the ISN to reuse.
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
    connection.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    connection.settimeout(5)
    connection.bind((CLIENT, SOURCE_PORT))
    connection.connect((SERVER, PORT))
    connection.sendall(b'GET /time-wait HTTP/1.0\r\nHost: qa-reference\r\nConnection: close\r\n\r\n')
    while connection.recv(4096):
        pass
isn = None
for src, sport, dst, dport, seq, ack, flags in segments(sniffer, 2):
    if (src, sport, dst, dport) == (CLIENT, SOURCE_PORT, SERVER, PORT) and flags & (SYN | ACK) == SYN:
        isn = seq
        break
assert isn is not None, 'the client SYN was not captured'
deadline = time.monotonic() + 2
while tuple_held():
    assert time.monotonic() < deadline, 'client tuple still held after close'
    time.sleep(0.005)
# The first exchange's own segments (its last ACK looks like the answer
# sought) are still queued on the capture socket: drain them first.
for _ in segments(sniffer, 0.5):
    pass
# 2. The old ISN again: the server's TIME_WAIT answers it with a bare ACK.
raw_syn(isn)
tw_ack = client_rst = None
for src, sport, dst, dport, seq, ack, flags in segments(sniffer, 3):
    if (src, sport, dst, dport) == (SERVER, PORT, CLIENT, SOURCE_PORT) and flags & (SYN | RST | ACK) == ACK:
        tw_ack = {'seq': seq, 'ack': ack}
    if (src, sport, dst, dport) == (CLIENT, SOURCE_PORT, SERVER, PORT) and flags & RST:
        client_rst = {'seq': seq}
        break
result = {'status': 'passed' if tw_ack and client_rst else 'failed', 'isn': isn, 'tw_ack': tw_ack,
          'client_rst': client_rst, 'elapsed': round(time.monotonic() - started, 3)}
print(json.dumps(result), flush=True)
raise SystemExit(0 if result['status'] == 'passed' else 1)
