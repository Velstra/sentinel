"""Which CVEs a patch fixes in which shipped store path (image CVE gate).

A patch file whose name carries a CVE id (nixpkgs' `CVE-2026-96512_1.patch`,
nix/security-patches/glibc-2.42-113-CVE-2026-84243-....patch) credits that
CVE to the outputs of the derivation that applies it, and to nothing else.
The 1.0.0 gate credited by package name, so glibc-locales 2.42-103 counted
as patched because glibc 2.42-113 was. Credit follows the code instead:

* a derivation's own patches credit its outputs;
* a copy that system.replaceDependencies made inherits the credit of the
  path it copied (its derivation has no patches of its own);
* a path of nothing but symlinks into other store paths (getent-glibc)
  ships its targets' code and gets what every target is credited with.

Stdlib only.
"""
from copy import deepcopy
import os
from pathlib import Path
import re

PATCHED_SCHEMA = "velstra-patched-cves/2"
PATCH_CVE = re.compile(r"cve-\d{4}-\d{4,}", re.IGNORECASE)
STORE_PREFIX = re.compile(r"^(/nix/store/[0-9a-df-np-sv-z]{32}-[^/]+)")
# system.replaceDependencies' copy step (nixpkgs' replaceDirectDependencies
# and nix/replace-direct-dependencies.nix alike).
REWRITE_SOURCE = re.compile(r"nix-store --dump (/nix/store/[0-9a-df-np-sv-z]{32}-[^\s/|;'\"]+)")


def store_path_of(path):
    match = STORE_PREFIX.match(path or "")
    return match.group(1) if match else None


def patch_names(value):
    if isinstance(value, str):
        return value.split()
    if isinstance(value, list):
        return [str(item) for item in value]
    return []


def store(path):
    """nix >= 2.33 prints `nix derivation show` paths without the store directory."""
    return path if path.startswith("/") else "/nix/store/" + path


def patched_cves(derivations):
    """CVE ids that patch file names credit, per derivation and per output path.

    A derivation is credited with the CVEs its own patches name. A copy that
    system.replaceDependencies made (`nix-store --dump <path> | sed ...`) has
    no patches but ships the code of the path it copied, so it inherits that
    path's credit. Nothing is credited by package name: glibc-locales is not
    patched because glibc is.
    """
    drvs = derivations.get("derivations", derivations)
    own, outputs, copies, deriver = {}, {}, {}, {}
    for key, drv in drvs.items():
        if not isinstance(drv, dict):
            continue
        drv_path = store(key)
        env = drv.get("env") or {}
        attrs = drv.get("structuredAttrs") or {}
        names = patch_names(env.get("patches")) + patch_names(attrs.get("patches"))
        own[drv_path] = {m.upper() for patch in names for m in PATCH_CVE.findall(os.path.basename(patch))}
        outputs[drv_path] = [store(o["path"]) for o in (drv.get("outputs") or {}).values()
                             if isinstance(o, dict) and isinstance(o.get("path"), str)]
        for path in outputs[drv_path]:
            deriver[path] = drv_path
        source = REWRITE_SOURCE.search(str(env.get("buildCommand") or attrs.get("buildCommand") or ""))
        if source:
            copies[drv_path] = source.group(1)
    memo = {}

    def credit(drv_path, chain=()):
        if drv_path in memo:
            return memo[drv_path]
        cves = set(own.get(drv_path, ()))
        origin = deriver.get(copies.get(drv_path, ""))
        if origin and origin not in chain:
            cves |= credit(origin, chain + (drv_path,))
        memo[drv_path] = cves
        return cves

    result = {"schema": PATCHED_SCHEMA, "outputs": {}, "derivations": {}}
    for drv_path in sorted(outputs):
        cves = sorted(credit(drv_path))
        if cves:
            result["derivations"][drv_path] = cves
            for path in outputs[drv_path]:
                result["outputs"][path] = cves
    result["outputs"] = dict(sorted(result["outputs"].items()))
    return result


def symlink_targets(root, path):
    """The other store paths a path links to, if it holds nothing but
    directories and symlinks (a wrapper such as getent-glibc); else None."""
    base = Path(root) / path.lstrip("/")
    targets = set()
    for directory, dirs, files in os.walk(base):
        for name in files + dirs:
            entry = Path(directory) / name
            if not entry.is_symlink():
                if name in files:
                    return None
                continue
            link = os.readlink(entry)
            if not link.startswith("/"):
                link = os.path.normpath(os.path.join("/" + str(Path(directory).relative_to(root)), link))
            target = store_path_of(link)
            if target is None:
                return None
            if target != path:
                targets.add(target)
    return targets or None


def credit_wrappers(patched, root, shipped):
    """A symlink-only path ships its targets' code: it gets the CVEs that
    every one of its targets is credited with."""
    result = deepcopy(patched)
    result["wrappers"] = {}
    links = {}
    for path in shipped:
        if path not in patched["outputs"]:
            targets = symlink_targets(root, path)
            if targets:
                links[path] = sorted(targets)
    changed = True
    while changed:
        changed = False
        for path, targets in links.items():
            credits = [set(result["outputs"].get(t, ())) for t in targets]
            cves = sorted(set.intersection(*credits)) if credits else []
            if cves and result["outputs"].get(path) != cves:
                result["outputs"][path] = cves
                result["wrappers"][path] = targets
                changed = True
    result["outputs"] = dict(sorted(result["outputs"].items()))
    return result
