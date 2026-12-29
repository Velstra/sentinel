"""Read-only product readiness gate for an immutable Sentinel boot trial."""
from __future__ import annotations

import argparse
import ipaddress
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
import tomllib

BOOT_COUNT = Path("/sys/firmware/efi/efivars/LoaderBootCountPath-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f")
# The verdict class of the last failed assessment, for the retry decision.
HARDWARE = "hardware"
OTHER = "other"
# `sentinel config check --live` names this when the saved configuration is
# valid but this box lacks a configured NIC.
MISSING_NICS = b"configured physical interfaces are missing"
# And this when the file holds a setting this image does not know.
UNKNOWN = b"not a setting this version of Sentinel knows"


def trial_boot(path: Path = BOOT_COUNT, uki_directory: Path = Path("/boot/EFI/Linux"),
               hardware: bool = False) -> bool:
    """Retry counted boots, but never loop on an exhausted factory image.

    A final reboot is useful only when the OTHER slot is already permanent.
    If all available entries are exhausted (for example bad first-boot NIC
    seeding), stay up for console/management recovery without blessing the OS.
    A configuration that names NICs this box does not have is not retried at
    all unless the other slot is permanent: booting the same image again
    cannot add a NIC, it only spends the remaining tries (P0-1). With a
    permanent other slot it is retried as before, because an image that lost
    a NIC (a driver, a naming change) is exactly what A/B fallback is for.
    """
    try:
        # efivarfs prefixes the UTF-16 value with four attribute bytes.
        value = path.read_bytes()[4:].decode("utf-16-le").rstrip("\0")
        match = re.fullmatch(r"[\\/]EFI[\\/]Linux[\\/]sentinel-([ab])\+(\d+)-(\d+)\.efi", value)
        if match is None:
            return False
        fallback = uki_directory / ("sentinel-b.efi" if match[1] == "a" else "sentinel-a.efi")
        permanent = fallback.is_file() and not fallback.is_symlink()
        if hardware and not permanent:
            return False
        if int(match[2]) > 0:
            return True
        return permanent
    except (OSError, UnicodeError):
        return False


def failure_class(report: Path | None) -> str | None:
    """The class the last assessment recorded, or None when there is none."""
    if report is None:
        return None
    try:
        value = json.loads(report.read_text())["failure"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return value if value in (HARDWARE, OTHER) else None


def record(report: Path | None, failure: str | None) -> None:
    """Record (or clear) the assessment's failure class, atomically."""
    if report is None:
        return
    try:
        if failure is None:
            report.unlink(missing_ok=True)
            return
        staged = report.with_name(report.name + ".tmp")
        staged.write_text(json.dumps({"failure": failure}) + "\n")
        staged.replace(report)
    except OSError:
        # Best effort: without a record the retry decision is the old one.
        print("boot health: cannot record the verdict class", file=sys.stderr)


def dataplane_enabled(path: Path) -> bool:
    interfaces = tomllib.loads(path.read_text())["interface"]
    if not isinstance(interfaces, list) or any(
            not isinstance(interface, dict) or not interface.get("name")
            or type(interface.get("policy")) is not int for interface in interfaces):
        raise ValueError("invalid compiled interface bindings")
    return bool(interfaces)


def query(path: str, request: bytes | None = None) -> bytes:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(1)
        connection.connect(path)
        if request is None:
            return b""
        connection.sendall(request + b"\n")
        response = bytearray()
        while len(response) < 65536:
            chunk = connection.recv(min(4096, 65536 - len(response)))
            if not chunk:
                return bytes(response)
            response.extend(chunk)
        raise ValueError("oversized readiness response")


def link_failures(desired: dict, compiled: dict, links: list[dict]) -> list[str]:
    actual = {link["ifname"]: link for link in links}
    failures = []
    # A PPPoE line has a device only while the provider answers.
    offline = {interface["name"] for interface in desired.get("interface", [])
               if interface.get("type") == "pppoe" and interface["name"] not in actual}
    # The program of a radio or a modem takes its link down for reasons of its own.
    own_program = {interface["name"] for interface in desired.get("interface", [])
                   if "wireless" in interface or "wwan" in interface}
    for interface in desired.get("interface", []):
        if interface.get("disabled", False):
            continue
        name = interface["name"]
        if name in offline:
            continue
        if name not in actual:
            failures.append(f"{name}: configured interface is missing")
            continue
        if name in own_program and "UP" not in actual[name].get("flags", []):
            continue  # It gets its addresses when it comes up.
        addresses = actual[name].get("addr_info", [])
        for field in ("address", "address6"):
            value = interface.get(field)
            # No carrier/DHCP server is required to bless an offline appliance.
            if not value or value in ("dhcp", "auto", "dhcp6"):
                continue
            expected = ipaddress.ip_interface(value)
            if not any(ipaddress.ip_address(address["local"]) == expected.ip
                       and address["prefixlen"] == expected.network.prefixlen
                       and not address.get("tentative", False)
                       and not address.get("dadfailed", False) for address in addresses):
                failures.append(f"{name}: configured {field} is not reconciled")
    for interface in compiled.get("interface", []):
        name = interface["name"]
        if name in offline:
            continue
        link = actual.get(name, {})
        xdp = link.get("xdp", {})
        # Pinned iproute2 uses numeric mode (1=driver, 2=generic, 3=offload),
        # with an attached array, NOT the textual mode printed by `ip link`.
        program = xdp.get("prog", {}).get("id", 0)
        if xdp.get("mode") not in (1, 2, 3) or type(program) is not int or program <= 0:
            failures.append(f"{name}: XDP attachment is missing")
        if (interface.get("activate", False) and name not in own_program
                and "UP" not in link.get("flags", [])):
            failures.append(f"{name}: link is still held down")
    return failures


def pending(desired: dict, compiled: dict, systemctl: str, ip: str,
            runtime: Path) -> list[str]:
    units = ["sentinel-boot.service", "wren.service"]
    # SSH is enabled by default, including when its table is omitted. A daemon
    # retrying an unavailable explicit bind is not in systemctl --failed but
    # must not allow the current boot to be blessed as healthy.
    if desired.get("services", {}).get("ssh", {}).get("enable", True):
        units.append("sshd.service")
    web = desired.get("services", {}).get("web", {})
    sync = desired.get("system", {}).get("config-sync", {})
    if web.get("enable", False) or sync.get("secret"):
        units.append("sentinel-api.service")
    dataplane = bool(compiled.get("interface", []))
    if dataplane:
        units.append("velstra.service")
    failures = []
    for unit in units:
        result = subprocess.run([systemctl, "is-active", "--quiet", unit],
                                capture_output=True, timeout=2, check=False)
        if result.returncode:
            failures.append(f"{unit}: not active")
    try:
        # Exercise the central router task and consume the reply. A bare
        # connect/close emits an avoidable server warning and cannot detect a
        # live listener whose router task is stuck.
        status = query("/run/wren/wren.sock", b"show vrf").strip()
        if status != b"no vrfs configured" and (not status or status.splitlines()[0].split() != [b"vrf", b"table", b"rd", b"routes"]):
            failures.append("routing control response is not ready")
    except (OSError, ValueError):
        failures.append("routing control socket is unavailable")
    if dataplane:
        try:
            if query("/run/velstra/query.sock", b"status").strip() != b"Ready":
                failures.append("dataplane configuration is not Ready")
        except (OSError, ValueError):
            failures.append("dataplane readiness is unavailable")
    if tomllib.loads(runtime.read_text()) != compiled:
        failures.append("compiled runtime differs from the saved configuration")
    result = subprocess.run([ip, "-j", "-d", "address", "show"],
                            capture_output=True, timeout=3, check=True)
    failures.extend(link_failures(desired, compiled, json.loads(result.stdout)))
    return failures


def rendered(sentinel: str, config: Path, runtime: Path) -> dict:
    """What `config` renders to, with the groups `runtime` was filled with."""
    result = subprocess.run([sentinel, "compile", "--filled-like", str(runtime), str(config)],
                            capture_output=True, timeout=15, check=True)
    return tomllib.loads(result.stdout.decode())


def verify(config: Path, runtime: Path, sentinel: str, systemctl: str,
           ip: str, timeout: float) -> bool:
    return assess(config, runtime, sentinel, systemctl, ip, timeout) is None


def assess(config: Path, runtime: Path, sentinel: str, systemctl: str,
           ip: str, timeout: float) -> str | None:
    """None when the boot is healthy, else the failure class."""
    original = config.read_bytes()
    # As this image boots the file, not as a commit would admit it: a value a
    # newer version refuses is reported by the boot and does not undo an update.
    result = subprocess.run([sentinel, "config", "check", "--live", "--as-booted", str(config)],
                            capture_output=True, timeout=15, check=False)
    if result.returncode:
        stderr = result.stderr or b""
        if MISSING_NICS in stderr:
            # A fixed message, and the names are not secrets.
            line = next(l for l in stderr.splitlines() if MISSING_NICS in l)
            print("boot health: " + line[line.index(MISSING_NICS):].decode(errors="replace")
                  + " (`show interfaces` lists the NICs this box has)", file=sys.stderr)
            return HARDWARE
        for line in stderr.splitlines():
            if UNKNOWN in line:
                # Names of settings only. The boot has printed them as well.
                print("boot health: the saved configuration has an "
                      + line[line.find(b"unknown field"):].decode(errors="replace")
                      + ". Remove it, or `commit` and `save` on the image that is to stay "
                      "(which leaves it out where it is not known), then update again",
                      file=sys.stderr)
                return OTHER
        print("boot health: saved configuration failed validation", file=sys.stderr)
        return OTHER
    desired = tomllib.loads(result.stdout.decode())
    deadline = time.monotonic() + timeout
    while True:
        if config.read_bytes() != original:
            print("boot health: configuration changed during assessment", file=sys.stderr)
            return OTHER
        try:
            # Rendered anew each time: a group refresh, a VPN session or a
            # schedule can change the runtime while this waits.
            compiled = rendered(sentinel, config, runtime)
            failures = pending(desired, compiled, systemctl, ip, runtime)
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            # Never echo raw tool output: it may contain configuration secrets.
            failures = ["runtime readiness probe unavailable"]
        if not failures and config.read_bytes() == original:
            print("boot health: saved config, services, links and XDP are ready", flush=True)
            return None
        if time.monotonic() >= deadline:
            print("boot health: " + "; ".join(failures), file=sys.stderr, flush=True)
            return OTHER
        time.sleep(min(0.5, max(0, deadline - time.monotonic())))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["verify", "trial", "dataplane-enabled"])
    parser.add_argument("--config", type=Path, default=Path("/var/lib/sentinel/appliance.toml"))
    parser.add_argument("--runtime", type=Path, default=Path("/run/sentinel/velstra.toml"))
    parser.add_argument("--sentinel", default="sentinel")
    parser.add_argument("--systemctl", default="systemctl")
    parser.add_argument("--ip", default="ip")
    parser.add_argument("--timeout", type=float, default=60)
    # Where `verify` records the failure class and `trial` reads it. Only the
    # boot-blessing units pass it; an operator's read-only check does not.
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    if not 0 < args.timeout <= 60:
        parser.error("timeout must be greater than zero and at most 60 seconds")
    if args.mode == "trial":
        hardware = failure_class(args.report) == HARDWARE
        if trial_boot(hardware=hardware):
            return 0
        if hardware:
            print("boot health: not rebooting: this box lacks a configured NIC and there is no "
                  "other blessed image to fall back to, so another boot of this one cannot help. "
                  "Fix the interface names or hw-id bindings from the console, then reboot.",
                  flush=True)
        return 1
    try:
        if args.mode == "dataplane-enabled":
            return 0 if dataplane_enabled(args.runtime) else 1
        failure = assess(args.config, args.runtime, args.sentinel,
                         args.systemctl, args.ip, args.timeout)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print("boot health: configuration assessment unavailable", file=sys.stderr)
        failure = OTHER if args.mode == "verify" else None
        record(args.report, failure)
        # ExecCondition must fail, not skip, on malformed or unreadable state.
        return 255
    record(args.report, failure)
    return 0 if failure is None else 1


if __name__ == "__main__":
    raise SystemExit(main())
