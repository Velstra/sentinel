"""Boot the shipped installer ISO file and ask the live system what it runs.

checks.iso-boot. install-iso and the wizard checks import nix/iso.nix into a
test VM; this boots the ISO artefact the release publishes: its kernel and
initrd, read out of the file, with the kernel command line of its own boot
menu, and the file itself as the CD the initrd looks for. A serial console
is appended to that command line; nothing else changes. QEMU runs with KVM
only (-enable-kvm fails instead of falling back to TCG).

usage: iso-boot-check.py ISO-ROOT ISO-FILE EXPECTED-KERNEL-RELEASE
"""
import os
import re
import select
import subprocess
import sys
import time
from pathlib import Path

# The prompt is coloured: an escape sequence follows the '#'.
PROMPT = re.compile(rb"root@sentinel-installer[^\n]*[#$]")
BOOT_TIMEOUT = 300
# CSI sequences (colours, bracketed paste) and OSC sequences (systemd's
# 3008 context markers) around the shell's answers.
TERMINAL_CONTROL = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")


def boot_entry(root):
    """The default UEFI menu entry's kernel, initrd and command line."""
    config = (Path(root) / "EFI" / "BOOT" / "grub.cfg").read_text()
    linux = re.search(r"^\s*linux\s+(\S+)\s+(.*)$", config, re.MULTILINE)
    initrd = re.search(r"^\s*initrd\s+(\S+)", config, re.MULTILINE)
    if not linux or not initrd:
        raise SystemExit("no linux/initrd line in the ISO's grub.cfg")
    arguments = linux.group(2).replace("${isoboot}", "").split()
    return (Path(root) / linux.group(1).lstrip("/"), Path(root) / initrd.group(1).lstrip("/"), arguments)


def read_until(qemu, pattern, deadline, transcript):
    """Read the console until `pattern` appears; a quiet console never
    blocks past the deadline."""
    while time.time() < deadline:
        ready, _, _ = select.select([qemu.stdout], [], [], min(5, max(0, deadline - time.time())))
        if not ready:
            continue
        chunk = os.read(qemu.stdout.fileno(), 4096)
        if not chunk:
            break
        transcript += chunk
        sys.stdout.buffer.write(chunk)
        sys.stdout.flush()
        if pattern.search(transcript):
            return transcript
    raise SystemExit("the ISO did not reach the installer's root prompt")


def run(qemu, command, transcript):
    """Run one shell command on the console and return what it printed.

    The end marker is computed by the shell ($((6*7))), so the echoed
    command line never contains it."""
    tag = time.time_ns()
    marker = f"__done_42_{tag}__"
    qemu.stdin.write(f"echo __begin_$((6*7))_{tag}__; {command}; echo __done_$((6*7))_{tag}__\n".encode())
    qemu.stdin.flush()
    start = len(transcript)
    transcript = read_until(qemu, re.compile(marker.encode()), time.time() + 60, transcript)
    output = TERMINAL_CONTROL.sub("", transcript[start:].decode(errors="replace")).replace("\r", "")
    return output.split(f"__begin_42_{tag}__", 1)[-1].split(marker, 1)[0], transcript


def main(root, iso, release):
    kernel, initrd, arguments = boot_entry(root)
    command = ["qemu-system-x86_64", "-enable-kvm", "-m", "3072", "-smp", "2", "-nographic", "-no-reboot",
               "-cdrom", iso, "-kernel", str(kernel), "-initrd", str(initrd),
               "-append", " ".join(arguments + ["console=ttyS0,115200"])]
    qemu = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        transcript = read_until(qemu, PROMPT, time.time() + BOOT_TIMEOUT, b"")
        uname, transcript = run(qemu, "uname -r", transcript)
        if release not in uname.split():
            raise SystemExit(f"the ISO runs kernel {uname.strip()!r}, the image ships {release}")
        mounts, transcript = run(qemu, "findmnt -rn -o FSTYPE", transcript)
        if not {"iso9660", "squashfs"} <= set(mounts.split()):
            raise SystemExit(f"the live system does not run from the ISO's squashfs: {mounts!r}")
        print(f"\nISO boot: kernel {release}, store from the ISO's squashfs")
    finally:
        qemu.kill()
        qemu.wait()


if __name__ == "__main__":
    main(*sys.argv[1:4])
