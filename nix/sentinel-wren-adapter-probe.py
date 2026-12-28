"""Installed Sentinel static-only adapter: success, a route without a path, real failure.

No daemon/RPC mock or injected errno. A route through a gateway that no link reaches
goes to the real kernel: the commit stays, the operator is told which route is not in
use, the OSPF neighbour does not hear of it, and it comes in by itself once the gateway
is on a link. A reload that the daemon cannot be asked for fails the commit; rolling
back then restarts the daemon. Packets here are locally originated ICMP, not a
substitute for transit/HA qualification.
"""
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import socket
import subprocess
import time
import tomllib
from typing import Any
import urllib.request

ROOT = Path("/run/qa-wren-adapter")
FILES = tuple(Path(path) for path in (
    "/run/sentinel/wren.toml", "/run/sentinel/velstra.toml",
    "/run/sentinel/running.toml", "/var/lib/sentinel/appliance.toml"))
SOCKET = "/run/wren/wren.sock"
PREFIXES = ("198.19.244.1/32", "198.19.244.129/32", "198.19.244.200/32")
BAD = PREFIXES[2]
GATEWAY = "10.10.0.2"
OFFLINK = "192.0.2.254"
# On the gateway's link: with it the route has a path.
ONLINK = "192.0.2.1/24"
# Where the neighbour hands out the external routes it holds.
NEIGHBOUR = (GATEWAY, 9000)


def run(*args, timeout=10, check=True):
    return subprocess.run(args, text=True, capture_output=True, timeout=timeout, check=check)


def status(text=None):
    if text is None:
        text = run("wren", "--socket", SOCKET, "show", "reload").stdout
    fields = {}
    failed = []
    for line in text.splitlines():
        key, sep, value = line.partition(" ")
        assert sep, text
        if key == "failed-route":
            # Wren names each route the kernel refused: table, prefix, owner.
            table, prefix, owner = value.split(" ")
            assert table.isdecimal() and owner, text
            failed.append((int(table), prefix, owner))
            continue
        assert key not in fields and key in {
            "scope", "generation", "state", "pending-prefixes", "detail",
            "failed-routes-omitted"}, text
        fields[key] = value
    assert {"scope", "generation", "state", "pending-prefixes"} <= fields.keys(), text
    assert fields["scope"] == "routing" and fields["state"] in {
        "pending", "converged", "degraded", "rejected", "superseded"}, text
    for key in ("generation", "pending-prefixes", "failed-routes-omitted"):
        if key in fields:
            assert fields[key].isascii() and fields[key].isdecimal(), text
            fields[key] = int(fields[key])
    assert fields["state"] != "converged" or (fields["pending-prefixes"] == 0 and not failed), text
    fields["failed-routes"] = failed
    return fields


def pid():
    value = int(run("systemctl", "show", "--property=MainPID", "--value", "wren.service").stdout)
    assert value > 0, "Wren is not running"
    return value


def monitor():
    deadline = time.monotonic() + 5
    payload = bytearray()
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(5)
        connection.connect(SOCKET)
        connection.sendall(b"monitor routes\n")
        while b"% end-of-dump\n" not in payload:
            remaining = deadline - time.monotonic()
            assert remaining > 0, "monitor deadline"
            connection.settimeout(remaining)
            chunk = connection.recv(4096)
            assert chunk, "monitor closed without complete observed snapshot"
            payload.extend(chunk)
            assert len(payload) <= 65536, "monitor output cap"
    lines = payload.decode().splitlines()
    assert lines[-1] == "% end-of-dump", lines
    return lines[:-1]


def inventory():
    return {prefix: json.loads(run("ip", "-details", "-j", "-4", "route", "show",
                                  "table", "main", "exact", prefix).stdout)
            for prefix in PREFIXES}


def validate_routes(observed, foreign, active):
    """`active` maps each prefix that is in use to its gateway."""
    assert set(observed) == set(PREFIXES) and set(foreign) == set(PREFIXES)
    assert set(active) <= set(PREFIXES), active
    for prefix in PREFIXES:
        routes = observed[prefix]
        assert [item for item in routes if item.get("protocol") != "static"] == foreign[prefix], (
            "foreign route identity changed", prefix, routes)
        owned = [item for item in routes if item.get("protocol") == "static"]
        if prefix not in active:
            assert not owned, ("unexpected owned route", prefix, owned)
        else:
            assert len(owned) == 1, (prefix, owned)
            route = owned[0]
            assert (ipaddress.ip_network(route.get("dst", "0.0.0.0/0")) == ipaddress.ip_network(prefix)
                    and route.get("gateway") == active[prefix]
                    and route.get("dev") == "eth1" and route.get("metric") == 10
                    and route.get("type", "unicast") == "unicast"), route


def neighbour_routes():
    """The external routes the OSPF neighbour holds and has not aged out."""
    payload = bytearray()
    with socket.create_connection(NEIGHBOUR, timeout=5) as connection:
        while chunk := connection.recv(4096):
            payload.extend(chunk)
            assert len(payload) <= 65536, "neighbour output cap"
    found = re.findall(r"LS age: (\d+).*?Link State ID: ([0-9.]+)", payload.decode(), re.DOTALL)
    return {f"{address}/32" for age, address in found if int(age) < 3600}


def heard(active):
    """Wait until the neighbour holds exactly the routes in use, then watch that it stays so."""
    deadline = time.monotonic() + 60
    while (routes := neighbour_routes()) != set(active):
        assert time.monotonic() < deadline, ("neighbour", routes, active)
        time.sleep(0.5)
    # An LSA may be held back for 5 seconds (RFC 2328, MinLSInterval).
    watched = time.monotonic() + 7
    while time.monotonic() < watched:
        assert (routes := neighbour_routes()) == set(active), ("neighbour", routes, active)
        time.sleep(0.5)
    return sorted(routes)


def observe(foreign, active):
    # No wait-for-success after an acknowledgement. Reads immediately following
    # the receipt must already agree; this is not a cross-system atomic snapshot.
    routes = inventory()
    validate_routes(routes, foreign, active)
    snapshot = [line for line in monitor() if line.split()[1] in PREFIXES]
    expected = [f"+ {prefix} table 254 via {gateway} dev eth1 proto static metric 10"
                for prefix, gateway in active.items()]
    assert sorted(snapshot) == sorted(expected), ("monitor disagrees with exact FIB", snapshot, expected)
    packets = {}
    for prefix in PREFIXES:
        result = run("ping", "-c", "1", "-W", "1", prefix.split("/")[0], timeout=3, check=False)
        assert (result.returncode == 0) == (prefix in active), (prefix, result.stdout, result.stderr)
        packets[prefix] = {"returncode": result.returncode, "stdout": result.stdout}
    return {"routes": routes, "monitor": snapshot, "packets": packets, "neighbour": heard(active)}


def bytes_snapshot():
    return {str(path): path.read_bytes() for path in FILES}


def hashes(snapshot):
    return {path: hashlib.sha256(data).hexdigest() for path, data in snapshot.items()}


def command(actor):
    assert actor in {"root", "admin"}, actor
    return (["sudo", "-u", "admin", "--"] if actor == "admin" else []) + ["sentinel", "configure"]


def attempt(lines, actor):
    result = subprocess.run(command(actor), input="\n".join([*lines, "exit", ""]),
                            capture_output=True, text=True, timeout=90)
    return result, result.stdout + result.stderr


def configure(lines, actor="root"):
    result, output = attempt(lines, actor)
    assert result.returncode == 0 and "commit failed" not in output.lower(), output
    return output


def request(path, *, script=None, body=None):
    assert script is None or body is None
    token = Path("/var/lib/sentinel/api-token").read_text().strip()
    assert token, "missing machine token"
    data = script.encode() if script is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request("http://127.0.0.1:8080/api/v1/" + path, data=data,
        headers={"Authorization": "Bearer " + token,
                 "Content-Type": "text/plain" if script is not None else "application/json"})
    with urllib.request.urlopen(req, timeout=10) as response:
        encoded = response.read(65537)
        assert len(encoded) <= 65536, "HTTP output cap"
        return json.loads(encoded)


def submit(lines):
    """Hand a commit to the API; its id and its outcome once it is applied or has failed."""
    identity = request("configure", script="\n".join(lines) + "\n")["pending"]["id"]
    deadline = time.monotonic() + 90
    while True:
        receipt = request("config/transaction")
        pending, outcome = receipt["pending"], receipt.get("last_result") or {}
        if pending is None and outcome.get("id") == identity:
            return identity, receipt
        assert pending is not None and pending["id"] == identity, receipt
        if pending["ready"]:
            return identity, receipt
        assert time.monotonic() < deadline, receipt
        time.sleep(0.1)


def route_lines(prefix, gateway):
    return [f"set protocols static {prefix} via {gateway}",
            f"set protocols static {prefix} dev eth1", f"set protocols static {prefix} metric 10"]


def lines_for(active, previous):
    lines = [] if previous is None else [f"delete protocols static {previous}"]
    return [*lines, *route_lines(active, GATEWAY), "commit"]


def validate_static_document(document, active, *, compiled):
    routes = (document if compiled else document.get("protocols", {})).get("static", [])
    assert len(routes) == 1, ("configuration lost or duplicated static intent", routes)
    expected = {"prefix": active, "via": GATEWAY, "dev": "eth1", "metric": 10}
    assert all(routes[0].get(key) == value for key, value in expected.items()), routes
    assert not routes[0].get("blackhole", False) and routes[0].get("vrf") is None, routes


def success_case(actor, active, previous, foreign):
    before_pid, before_status = pid(), status()
    assert before_status["state"] == "converged", before_status
    lines = lines_for(active, previous)
    if actor == "API":
        identity, receipt = submit(lines)
        assert receipt["pending"] is not None and receipt["pending"]["warnings"] == [], receipt
    else:
        receipt = {"output": configure([*lines, "save"], actor)}
    current = status()
    assert current["state"] == "converged" and current["generation"] == before_status["generation"] + 1, current
    assert pid() == before_pid, "static-only success restarted the daemon"
    if actor == "API":
        confirmed = request("config/confirm", body={"id": identity})
        assert confirmed["confirmed"] is True, confirmed
        assert confirmed["revision"] == receipt["pending"]["revision"], confirmed
        assert request("config/transaction")["pending"] is None
        receipt["confirmation"] = confirmed
    proof = observe(foreign, {active: GATEWAY})
    for path in (FILES[0], FILES[2], FILES[3]):
        validate_static_document(tomllib.loads(path.read_text()), active, compiled=path == FILES[0])
    return {"actor": actor, "operation": "static-success", "passed": True,
            "pid": before_pid, "generation": current, "receipt": receipt,
            "confirmed_file_hashes": hashes(bytes_snapshot()), **proof}


def unused_case(actor, active, foreign):
    before_pid, before_status = pid(), status()
    assert before_status["state"] == "converged", before_status
    lines = [*route_lines(BAD, OFFLINK), "commit"]
    if actor == "API":
        identity, receipt = submit(lines)
        assert receipt["pending"] is not None, receipt
        told = "\n".join(receipt["pending"]["warnings"])
        assert request("config/confirm", body={"id": identity})["confirmed"] is True
    else:
        told = configure(lines, actor)
        receipt = {"output": told}
    assert f"static route {BAD} via {OFFLINK}" in told and "is not in use" in told, told
    assert active not in told, told
    journal = run("journalctl", "-t", "sentinel-commit", "-p", "warning", "--no-pager", "-n", "20").stdout
    assert f"static route {BAD} via {OFFLINK}" in journal, journal
    current = status()
    assert current["state"] == "degraded" and current["generation"] == before_status["generation"] + 1, current
    assert current["failed-routes"] == [(254, BAD, "static")], current
    assert pid() == before_pid, "a route without a path restarted the daemon"
    configured = tomllib.loads(FILES[0].read_text())["static"]
    assert {(route["prefix"], route["via"]) for route in configured} == {
        (active, GATEWAY), (BAD, OFFLINK)}, configured
    without = observe(foreign, {active: GATEWAY})

    run("ip", "address", "add", ONLINK, "dev", "eth1")
    deadline = time.monotonic() + 30
    while status()["state"] != "converged":
        assert time.monotonic() < deadline, status()
        time.sleep(0.2)
    with_path = observe(foreign, {active: GATEWAY, BAD: OFFLINK})
    assert pid() == before_pid and status()["generation"] == current["generation"], status()

    configure([f"delete protocols static {BAD}", "commit"])
    run("ip", "address", "del", ONLINK, "dev", "eth1", check=False)
    after = observe(foreign, {active: GATEWAY})
    return {"actor": actor, "operation": "route-without-a-path", "passed": True, "pid": before_pid,
            "generation": current, "receipt": receipt, "without_path": without,
            "with_path": with_path, "after": after}


def failure_case(actor, active, foreign):
    """The daemon answers nobody any more: its control socket is gone."""
    baseline, before_pid, before_status = bytes_snapshot(), pid(), status()
    assert before_status["state"] == "converged", before_status
    # Nothing is wrong with the route itself.
    lines = [*route_lines(BAD, GATEWAY), "commit"]
    Path(SOCKET).unlink()
    if actor == "API":
        _, receipt = submit(lines)
        assert receipt["pending"] is None, receipt
        assert receipt["last_result"]["outcome"] == "apply-failed", receipt
    else:
        result, output = attempt(lines, actor)
        assert result.returncode != 0, "a failed reload was acknowledged successfully"
        assert "ROLLED BACK to the last-good running configuration" in output, output
        assert "ROLLBACK INCOMPLETE" not in output and "MIXED STATE" not in output, output
        assert "reloading wren.service failed, restarting it" in output, output
        receipt = {"returncode": result.returncode, "output": output}
    assert bytes_snapshot() == baseline, "automatic rollback did not restore exact prior files"
    restored_pid = pid()
    assert restored_pid != before_pid, "a daemon that nobody can ask was left running"
    restored_status = status()
    assert restored_status == {"scope": "routing", "generation": 0,
                               "state": "converged", "pending-prefixes": 0,
                               "failed-routes": []}, restored_status
    assert run("sentinel", "service-readiness", "wren.service").stdout.strip() == "ready"
    assert run("sentinel", "service-readiness", "velstra.service").stdout.strip() == "ready"
    proof = observe(foreign, {active: GATEWAY})
    return {"actor": actor, "operation": "failed-reload", "passed": True,
            "before_pid": before_pid, "restored_pid": restored_pid,
            "baseline_hashes": hashes(baseline), "receipt": receipt,
            "restored_generation": restored_status, **proof}


def validate_adapter(unit):
    reloads = [line.removeprefix("ExecReload=") for line in unit.splitlines() if line.startswith("ExecReload=")]
    assert len(reloads) == 2, ("unexpected ExecReload chain", reloads)
    executable, *check_args = reloads[0].split()
    other, *reload_args = reloads[1].split()
    assert executable.startswith("/nix/store/") and executable.endswith("/bin/wren"), executable
    assert other == executable and check_args == ["--config", "/run/sentinel/wren.toml", "check"], reloads
    assert reload_args == ["--socket", SOCKET, "reload"], reloads
    return reloads


def validate_topology(addresses):
    assert len(addresses) == 1 and addresses[0]["ifname"] == "eth1", addresses
    ipv4 = [ipaddress.ip_interface(f"{item['local']}/{item['prefixlen']}")
            for item in addresses[0]["addr_info"] if item["family"] == "inet"]
    assert ipaddress.ip_interface("10.10.0.1/24") in ipv4, ipv4
    assert not any(ipaddress.ip_address(OFFLINK) in item.network for item in ipv4), (
        "fault gateway is on-link; invalid negative setup", ipv4)


def main():
    ROOT.mkdir(mode=0o700, exist_ok=True)
    report: dict[str, Any] = {"passed": False, "cases": [], "scope": "paired static-only Sentinel/Wren adapter"}
    try:
        report["adapter"] = validate_adapter(run("systemctl", "cat", "wren.service").stdout)
        configure([
            "set firewall global default-action accept", "set interface eth1 zone wan",
            "set interface eth1 address 10.10.0.1/24", "set system hostname fw-adapter",
            "set protocols router-id 10.10.0.1",
            "set protocols ospf area 0.0.0.0", "set protocols ospf interface eth1 area 0.0.0.0",
            "set protocols ospf network-type point-to-point",
            "set protocols ospf redistribute static", "set services web enable true",
            "set services web tls false", "set services web listen-address 127.0.0.1",
            "commit", "save"])
        validate_topology(json.loads(run("ip", "-j", "address", "show", "dev", "eth1").stdout))
        for prefix in PREFIXES:
            run("ip", "-4", "route", "add", "unreachable", prefix, "proto", "boot", "metric", "32000")
        foreign = inventory()
        assert all(len(value) == 1 and value[0].get("protocol") == "boot"
                   and value[0].get("type") == "unreachable" for value in foreign.values()), foreign
        report["initial_negative"] = observe(foreign, {})
        previous = None
        for actor, active in (("root", PREFIXES[0]), ("admin", PREFIXES[1]), ("API", PREFIXES[0])):
            report["active_case"] = actor + "/success"
            report["cases"].append(success_case(actor, active, previous, foreign))
            report["active_case"] = actor + "/route-without-a-path"
            report["cases"].append(unused_case(actor, active, foreign))
            report["active_case"] = actor + "/failure"
            report["cases"].append(failure_case(actor, active, foreign))
            previous = active
        report["passed"] = True
    except Exception as error:
        report["error"] = str(error)
        if isinstance(error, subprocess.CalledProcessError):
            report["command_error"] = {"returncode": error.returncode, "stdout": error.stdout, "stderr": error.stderr}
        raise
    finally:
        (ROOT / "report.json").write_text(json.dumps(report, indent=2) + "\n")
        journal = run("journalctl", "-u", "wren.service", "--no-pager", "-n", "300", check=False)
        (ROOT / "wren-journal.txt").write_text(journal.stdout)


if __name__ == "__main__":
    main()
