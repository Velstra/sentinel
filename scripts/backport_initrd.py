#!/usr/bin/env python3
"""Apply the image's security backports to an initrd tree before it is archived.

system.replaceDependencies rewrites the system closure but not the initrd
(nixpkgs lists the initrd in cutoffPackages). make-initrd-ng copies single
files out of store paths, so a store-path rewrite cannot reach them, and the
1.0.0 UKI and installer initrds still carried glibc 2.42-103 under a
backported system (2.42-113 then, 2.42-118 now). This runs inside the
make-initrd-ng build, on its staging tree (`root/`), with the same
replacement list (`old` and `new` store paths):

1. Each replaced path in the tree keeps exactly the files make-initrd-ng
   picked, but takes them from the backport. A file the backport lacks is an
   error, never a silent drop.
2. Every reference in the tree is rewritten as replace-direct-dependencies
   rewrites the system: the whole base name first, then the bare hash.
3. Every ELF file's DT_NEEDED libraries must still be in the tree. A needed
   library that was there before and is now missing is an error.

Exit 0 on success, 1 on a failure. Stdlib only.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import sys

PT_LOAD, PT_DYNAMIC = 1, 2
DT_NEEDED, DT_STRTAB, DT_STRSZ = 1, 5, 10


class BackportError(Exception):
    pass


def base(path):
    return Path(path).name


def needed_libraries(data):
    """DT_NEEDED sonames of a 64-bit little-endian ELF image, or None."""
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return None
    phoff, = struct.unpack_from("<Q", data, 0x20)
    phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
    loads, dynamic = [], None
    for index in range(phnum):
        offset = phoff + index * phentsize
        if offset + 56 > len(data):
            return None
        kind, _flags, p_offset, p_vaddr, _paddr, p_filesz = struct.unpack_from("<IIQQQQ", data, offset)
        if kind == PT_LOAD:
            loads.append((p_vaddr, p_offset, p_filesz))
        elif kind == PT_DYNAMIC:
            dynamic = (p_offset, p_filesz)
    if dynamic is None:
        return set()
    entries, strtab, strsz = [], None, None
    for offset in range(dynamic[0], min(dynamic[0] + dynamic[1], len(data) - 15), 16):
        tag, value = struct.unpack_from("<qQ", data, offset)
        if tag == 0:
            break
        if tag == DT_NEEDED:
            entries.append(value)
        elif tag == DT_STRTAB:
            strtab = value
        elif tag == DT_STRSZ:
            strsz = value
    if strtab is None:
        return set()
    table = next((off + strtab - vaddr for vaddr, off, size in loads if vaddr <= strtab < vaddr + size), None)
    if table is None:
        return None
    names = set()
    for value in entries:
        start = table + value
        end = data.find(b"\0", start, table + (strsz or len(data)))
        if end < 0:
            return None
        names.add(data[start:end].decode(errors="replace"))
    return names


def walk(root):
    for directory, dirs, files in os.walk(root):
        for name in dirs + files:
            yield Path(directory) / name


def missing_libraries(root):
    """{(file, soname)} for ELF files whose needed library is nowhere in the tree."""
    present, elves = set(), []
    for entry in walk(root):
        if entry.is_symlink() or entry.is_file():
            present.add(entry.name)
        if entry.is_file() and not entry.is_symlink():
            with open(entry, "rb") as stream:
                if stream.read(4) == b"\x7fELF":
                    elves.append(entry)
    missing = set()
    for elf in elves:
        needed = needed_libraries(elf.read_bytes()) or set()
        missing |= {(str(elf.relative_to(root)), name) for name in needed if name not in present}
    return missing


def substitute(root, old, new, store_root):
    """Replace the files of `old` in the tree with the same files of `new`."""
    source_dir = Path(store_root) / new.lstrip("/")
    old_dir = Path(root) / old.lstrip("/")
    new_dir = Path(root) / new.lstrip("/")
    if new_dir.exists():
        raise BackportError(f"{new} is already in the initrd next to {old}")
    picked = [entry.relative_to(old_dir) for entry in walk(old_dir) if not entry.is_dir() or entry.is_symlink()]
    for relative in picked:
        source = source_dir / relative
        if not os.path.lexists(source):
            raise BackportError(f"the backport {base(new)} lacks {relative}, which the initrd needs from {base(old)}")
    for relative in sorted(picked):
        source, target = source_dir / relative, new_dir / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if source.is_symlink():
            os.symlink(os.readlink(source), target)
        else:
            shutil.copyfile(source, target)
            os.chmod(target, stat.S_IMODE(source.stat().st_mode) & 0o555)
    make_writable(old_dir)
    shutil.rmtree(old_dir)
    return len(picked)


def make_writable(tree):
    for directory, _dirs, _files in os.walk(tree):
        os.chmod(directory, 0o755)


def rewrite_references(root, pairs):
    """Rewrite every old base name, then every old bare hash, in files and links."""
    rules = []
    for old, new in pairs:
        rules.append((base(old).encode(), base(new).encode()))
        rules.append((base(old)[:32].encode(), base(new)[:32].encode()))
    changed = 0
    for entry in list(walk(root)):
        if entry.is_symlink():
            link = os.readlink(entry).encode()
            updated = apply(link, rules)
            if updated != link:
                entry.unlink()
                os.symlink(updated.decode(), entry)
                changed += 1
        elif entry.is_file():
            data = entry.read_bytes()
            updated = apply(data, rules)
            if updated != data:
                mode = stat.S_IMODE(entry.stat().st_mode)
                os.chmod(entry, mode | stat.S_IWUSR)
                entry.write_bytes(updated)
                os.chmod(entry, mode)
                changed += 1
    return changed


def apply(data, rules):
    for old, new in rules:
        data = data.replace(old, new)
    return data


def backport(root, replacements, store_root="/"):
    root = Path(root)
    pairs = []
    for entry in replacements:
        old, new = entry.get("old"), entry.get("new")
        if not old or not new or len(base(old)) != len(base(new)):
            raise BackportError(f"replacement {entry!r} needs old and new store paths of equal name length")
        pairs.append((old, new))
    before = missing_libraries(root)
    present = [(old, new) for old, new in pairs if (root / old.lstrip("/")).exists()]
    files = sum(substitute(root, old, new, store_root) for old, new in present)
    changed = rewrite_references(root, pairs)
    for old, _new in pairs:
        stale = base(old)[:32].encode()
        for entry in walk(root):
            if entry.is_symlink() and stale in os.readlink(entry).encode():
                raise BackportError(f"{entry.relative_to(root)} still links into {base(old)}")
            if entry.is_file() and not entry.is_symlink() and stale in entry.read_bytes():
                raise BackportError(f"{entry.relative_to(root)} still refers to {base(old)}")
    broken = sorted(missing_libraries(root) - before)
    if broken:
        raise BackportError("needed libraries missing after the backport: "
                            + ", ".join(f"{path} needs {name}" for path, name in broken))
    return {"replaced": [base(new) for _old, new in present], "files": files, "rewritten": changed}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("root", help="the initrd staging tree")
    parser.add_argument("replacements", help="JSON list of {old, new} store paths")
    parser.add_argument("--store-root", default="/", help="where the new store paths are read from")
    args = parser.parse_args(argv)
    try:
        replacements = json.loads(Path(args.replacements).read_text())
        if not isinstance(replacements, list):
            raise BackportError("replacements must be a JSON list")
        report = backport(args.root, replacements, args.store_root)
    except (BackportError, OSError, ValueError) as error:
        print(f"initrd backport failed: {error}", file=sys.stderr)
        return 1
    print(f"initrd backports: {', '.join(report['replaced']) or 'none present'}; "
          f"{report['files']} files taken from backports, {report['rewritten']} files and links rewritten")
    return 0


if __name__ == "__main__":
    sys.exit(main())
