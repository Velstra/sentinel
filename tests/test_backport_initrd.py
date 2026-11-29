"""Unit tests for the initrd security backport (scripts/backport_initrd.py)."""
import importlib.util
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "backport_initrd.py"


def load():
    spec = importlib.util.spec_from_file_location("backport_initrd", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


backport = load()
OLD = "/nix/store/" + "a" * 32 + "-glibc-2.42-103"
NEW = "/nix/store/" + "b" * 32 + "-glibc-2.42-113"
SYSTEMD = "/nix/store/" + "c" * 32 + "-systemd-260.5"


def elf(needed):
    """A minimal ELF64 LE image with one PT_LOAD, a PT_DYNAMIC and DT_NEEDED entries."""
    strtab = b"\0" + b"".join(name.encode() + b"\0" for name in needed)
    offsets, at = [], 1
    for name in needed:
        offsets.append(at)
        at += len(name) + 1
    header_size, ph_size = 64, 56
    dyn_offset = header_size + 2 * ph_size
    dynamic = b"".join(struct.pack("<qQ", 1, off) for off in offsets)
    str_offset = dyn_offset + len(dynamic) + 3 * 16
    dynamic += struct.pack("<qQ", 5, str_offset) + struct.pack("<qQ", 10, len(strtab)) + struct.pack("<qQ", 0, 0)
    total = str_offset + len(strtab)
    header = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, header_size,
                                                                    0, 0, header_size, ph_size, 2, 64, 0, 0)
    load = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, total, total, 0x1000)
    dyn = struct.pack("<IIQQQQQQ", 2, 6, dyn_offset, dyn_offset, dyn_offset, len(dynamic), len(dynamic), 8)
    return header + load + dyn + dynamic + strtab


class Tree:
    """An initrd staging tree plus a store holding the backport."""

    def __init__(self, tmp):
        self.root, self.store = Path(tmp, "root"), Path(tmp, "store")
        self.write(self.root, OLD + "/lib/libc.so.6", elf([]) + b"old glibc")
        self.write(self.root, OLD + "/lib/ld-linux-x86-64.so.2", b"old loader")
        self.write(self.root, SYSTEMD + "/lib/systemd/systemd", elf(["libc.so.6"]) + (OLD + "/lib/ld").encode()
                   + b"\0" + b"a" * 32 + b"-glibc-glibc-2.42-103/lib", mode=0o555)
        link = self.root / SYSTEMD.lstrip("/") / "lib" / "libc.so.6"
        os.symlink(OLD + "/lib/libc.so.6", link)
        os.symlink(SYSTEMD + "/lib/systemd/systemd", self.root / "init")
        self.write(self.store, NEW + "/lib/libc.so.6", elf([]) + b"new glibc", mode=0o555)
        self.write(self.store, NEW + "/lib/ld-linux-x86-64.so.2", b"new loader", mode=0o555)
        self.write(self.store, NEW + "/lib/libm.so.6", b"not picked by make-initrd-ng")

    @staticmethod
    def write(top, path, data, mode=0o444):
        target = top / path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            os.chmod(target, 0o644)
        target.write_bytes(data)
        os.chmod(target, mode)

    def path(self, path):
        return self.root / path.lstrip("/")

    def run(self, replacements=None):
        return backport.backport(self.root, replacements or [{"old": OLD, "new": NEW}], self.store)


class Backport(unittest.TestCase):
    def test_replaced_path_takes_the_backports_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Tree(tmp)
            report = tree.run()
            self.assertFalse(tree.path(OLD).exists())
            self.assertTrue(tree.path(NEW + "/lib/libc.so.6").read_bytes().endswith(b"new glibc"))
            self.assertEqual(tree.path(NEW + "/lib/ld-linux-x86-64.so.2").read_bytes(), b"new loader")
            # Only what make-initrd-ng picked: no libm.
            self.assertFalse(tree.path(NEW + "/lib/libm.so.6").exists())
            self.assertEqual(report["files"], 2)
            self.assertEqual(oct(tree.path(NEW + "/lib/libc.so.6").stat().st_mode & 0o777), "0o555")

    def test_references_are_rewritten_by_name_and_by_bare_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Tree(tmp)
            tree.run()
            data = tree.path(SYSTEMD + "/lib/systemd/systemd").read_bytes()
            self.assertIn((NEW + "/lib/ld").encode(), data)
            self.assertIn(b"b" * 32 + b"-glibc-glibc-2.42-103/lib", data)
            self.assertNotIn(b"a" * 32, data)
            self.assertEqual(os.readlink(tree.path(SYSTEMD + "/lib/libc.so.6")), NEW + "/lib/libc.so.6")
            self.assertEqual(oct(tree.path(SYSTEMD + "/lib/systemd/systemd").stat().st_mode & 0o777), "0o555")

    def test_a_file_the_backport_lacks_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Tree(tmp)
            tree.write(tree.root, OLD + "/lib/libnss_files.so.2", b"only in 103")
            with self.assertRaisesRegex(backport.BackportError, "lacks lib/libnss_files.so.2"):
                tree.run()

    def test_a_library_that_goes_missing_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Tree(tmp)
            tree.write(tree.store, NEW + "/lib/libc.so.6", elf(["libnew.so.1"]), mode=0o555)
            with self.assertRaisesRegex(backport.BackportError, "needs libnew.so.1"):
                tree.run()

    def test_nothing_to_replace_changes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Tree(tmp)
            other = [{"old": "/nix/store/" + "d" * 32 + "-sudo-1.9.17p2",
                      "new": "/nix/store/" + "e" * 32 + "-sudo-1.9.17p2"}]
            before = tree.path(SYSTEMD + "/lib/systemd/systemd").read_bytes()
            report = tree.run(other)
            self.assertEqual(report["replaced"], [])
            self.assertEqual(tree.path(SYSTEMD + "/lib/systemd/systemd").read_bytes(), before)
            self.assertTrue(tree.path(OLD).exists())

    def test_names_must_keep_their_length(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(backport.BackportError):
                Tree(tmp).run([{"old": OLD, "new": NEW + "x"}])

    def test_needed_libraries_parser(self):
        self.assertEqual(backport.needed_libraries(elf(["libc.so.6", "libcap.so.2"])), {"libc.so.6", "libcap.so.2"})
        self.assertIsNone(backport.needed_libraries(b"#!/bin/sh\n"))

    def test_main_reports_failure_with_exit_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Tree(tmp)
            tree.write(tree.root, OLD + "/lib/libnss_files.so.2", b"only in 103")
            replacements = Path(tmp, "r.json")
            replacements.write_text(json.dumps([{"old": OLD, "new": NEW}]))
            self.assertEqual(backport.main([str(tree.root), str(replacements), "--store-root", str(tree.store)]), 1)


if __name__ == "__main__":
    unittest.main()
