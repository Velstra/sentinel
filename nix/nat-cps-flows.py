"""Explains the packets a masquerading firewall refused, from two recordings.

One is made at the server and holds every packet it sent. The other is made on the
firewall's WAN interface, behind its rules: it holds every packet of the server the
firewall accepted and the SYN, FIN and RST of the clients as they left. Address
translation keeps sequence numbers, so these name the same packet in both.

What decides is the order at the firewall, not when a packet was sent: between two busy
virtual machines packets wait for seconds. The firewall may refuse

* as `dropped_default` what reaches it after a reset of the connection, from either end,
  has passed: that reset ended the connection there;
* as `dropped_rule` what does not fit the state of the connection when it arrives; see
  `refusable` for what counts as that.

Packets keep their order on the way. So of the packets the server sent, those can have
arrived after such an event which it sent after the last one accepted before the event.
A refusal beyond these is one nobody caused: the one to find. An accepted packet that
does not line up with what the server sent contradicts the order; `unmatched` has it.
"""
from collections import Counter, defaultdict

FIN, SYN, RST, ACK = 1, 2, 4, 16
NAMES = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"]
# What one connection of this test sends each way is far below this.
SPAN = 4096
DEFAULT, RULE = "dropped_default", "dropped_rule"


def parse(text, port):
    """The packets of one recording; ValueError if it is not complete."""
    first, *lines, end = text.splitlines()
    if first != f"port {port}" or not end.startswith("end "):
        raise ValueError(f"capture incomplete: the recorder did not finish: {first!r} ... {end!r}")
    received, dropped, written = map(int, end.split()[1:])
    if dropped or not received == written == len(lines):
        raise ValueError(f"capture incomplete: received {received}, dropped {dropped}, written {written}, lines {len(lines)}")
    packets = []
    for line in lines:
        when, way, other, flags, seq, ack, payload = line.split()
        packets.append({"t": float(when), "from_server": way == "<", "port": int(other), "flags": int(flags, 16),
                        "seq": int(seq), "ack": int(ack), "payload": int(payload)})
    return packets


def within(number, start):
    return (number - start) % (1 << 32) < SPAN


def describe(packet):
    flags = "+".join(name for bit, name in enumerate(NAMES) if packet["flags"] >> bit & 1)
    who = "server" if packet["from_server"] else "client"
    return f"{packet['t']:.6f} {who} {flags} seq {packet['seq']} ack {packet['ack']} payload {packet['payload']}"


def same(packet):
    return packet["flags"], packet["seq"], packet["ack"], packet["payload"]


def connections(at_server, at_firewall):
    """The connections of each WAN port, oldest first, and the accepted packets that do not line up with the sent ones.

    `packets` are as the server saw them, `passed` as the firewall let them through,
    `accepted` has the position of each accepted one among those the server sent."""
    ports = defaultdict(list)
    # The firewall sees every SYN first, also one that is lost behind it.
    for p in at_firewall + at_server:
        known = ports[p["port"]] if p["flags"] & SYN and not p["from_server"] else None
        if known is not None and not any(c["client"] == p["seq"] for c in known):
            known.append({"client": p["seq"], "server": None, "packets": [], "passed": []})
    sender, unmatched = {}, []
    for p in at_server:
        known = ports[p["port"]]
        if p["flags"] & SYN and p["from_server"]:
            for c in known:
                if c["client"] == (p["ack"] - 1) % (1 << 32):
                    c["server"] = p["seq"]
        for c in reversed(known):
            own, peer = (c["server"], c["client"]) if p["from_server"] else (c["client"], c["server"])
            if (own is not None and within(p["seq"], own)) or (p["flags"] & ACK and peer is not None and within(p["ack"], peer)):
                break
        else:
            # Opened before the recording began.
            c = {"client": None, "server": p["seq"] if p["from_server"] else None, "packets": [], "passed": []}
            known.insert(0, c)
        c["packets"].append(p)
        if p["from_server"]:
            sender[same(p)] = c
    for p in at_firewall:
        # Towards the server a packet already has its WAN port. What comes from
        # the server has its client's port here, so its numbers have to tell.
        if p["from_server"]:
            c = sender.get(same(p))
        else:
            c = next((c for c in ports[p["port"]] if c["client"] is not None and within(p["seq"], c["client"])), None)
        if c:
            c["passed"].append(p)
        elif p["from_server"]:
            unmatched.append(p)
    for known in ports.values():
        for c in known:
            c["reset"] = next((p for p in c["passed"] if p["flags"] & RST), None)
            c["sent"] = [p for p in c["packets"] if p["from_server"]]
            c["accepted"], position = {}, 0
            for p in c["passed"]:
                if p["from_server"]:
                    found = next((i for i in range(position, len(c["sent"])) if same(c["sent"][i]) == same(p)), None)
                    if found is None:
                        unmatched.append(p)
                    else:
                        c["accepted"][found], position = p["t"], found + 1
    return ports, unmatched


def arrived_after(connection, when):
    """The packets of the server that can have reached the firewall after `when` and were not accepted, by position."""
    sent, accepted = connection["sent"], connection["accepted"]
    last = max((i for i, t in accepted.items() if t <= when), default=-1)
    return {i: sent[i] for i in range(last + 1, len(sent)) if i not in accepted}


def refusable(known, index, since, until):
    """Which packets of a port's connection `index`, sent between `since` and `until`, the firewall may refuse: by default, by rule."""
    connection, later = known[index], known[index + 1:]
    by_default, by_rule = set(), set()

    def add(to, when, fits=lambda _: True):
        to.update(i for i, p in arrived_after(connection, when).items() if fits(p) and since <= p["t"] <= until)

    resets = [c["reset"]["t"] for c in [connection, *later] if c["reset"]]
    if resets:
        add(by_default, min(resets))
    finished = next((p for p in connection["passed"] if p["flags"] & FIN and not p["from_server"]), None)
    if finished:
        add(by_rule, finished["t"], lambda p: p["flags"] & SYN)
    for c in later[:1]:
        if c["passed"]:
            add(by_rule, c["passed"][0]["t"])
    return by_default, by_rule


def explain(at_server, at_firewall, refused, since=0.0, until=float("inf")):
    """Judge `refused`, the refusals per WAN port and reason between `since` and `until` on the server's clock.

    `refusable` is how many packets on all ports may have been refused for each reason:
    the bound for refusals that are counted but missing in the log."""
    ports, unmatched = connections(at_server, at_firewall)
    because = {"client": 0, "server": 0, "state": 0, "nobody": 0}
    unexplained, total = {}, Counter()
    for port, known in ports.items():
        by_default, by_rule = {}, set()
        for index, c in enumerate(known):
            first, second = refusable(known, index, since, until)
            by_default.update({(index, i): c for i in first})
            by_rule |= {(index, i) for i in second}
        total.update({DEFAULT: len(by_default), RULE: len(by_rule)})
        count = {reason: refused.get((port, reason), 0) for reason in (DEFAULT, RULE)}
        # One packet is refused once, for one of the two reasons.
        by_state = min(count[RULE], len(by_rule))
        closed = min(count[DEFAULT], len(by_default), len(by_rule | set(by_default)) - by_state)
        because["state"] += by_state
        for index, i in sorted(by_default)[:closed]:
            reset = next(c["reset"] for c in known[index:] if c["reset"])
            because["server" if reset["from_server"] else "client"] += 1
        if sum(count.values()) > by_state + closed:
            unexplained[port] = {"refused": count, "explained": {DEFAULT: closed, RULE: by_state}, "connections": [
                {"reset": c["reset"] and describe(c["reset"]), "packets": [describe(p) for p in c["packets"]],
                 "passed": [describe(p) for p in c["passed"]]} for c in known]}
    for (port, reason), count in refused.items():
        if port not in ports or reason not in (DEFAULT, RULE):
            unexplained.setdefault(port, {"refused": {}, "explained": {}, "connections": []})["refused"][reason] = count
    for found in unexplained.values():
        because["nobody"] += sum(found["refused"].values()) - sum(found["explained"].values())
    return {"because": because, "unexplained": unexplained, "refusable": dict(total), "unmatched": unmatched,
            "server_reset_ports": sum(any(p["flags"] & RST and p["from_server"] and since <= p["t"] <= until for c in known for p in c["packets"])
                                      for known in ports.values())}


def fins_lost_before(at_client, at_firewall):
    """How many FINs of the clients did not leave the firewall: lost on the way to it or refused by it."""
    left = Counter((p["seq"], p["ack"]) for p in at_firewall if p["flags"] & FIN and not p["from_server"])
    sent = Counter((p["seq"], p["ack"]) for p in at_client if p["flags"] & FIN and not p["from_server"])
    return sum((sent - left).values())


def ports_held(at_server, at_firewall, when, seconds):
    """How many WAN ports connections without a reset have used in the `seconds` before `when`, on the server's clock."""
    return sum(any(c["reset"] is None and when - seconds < max((p["t"] for p in c["packets"]), default=0.0) < when for c in known)
               for known in connections(at_server, at_firewall)[0].values())
