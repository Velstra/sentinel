#!/usr/bin/env python3
"""Build, externally sign and verify immutable Community release artifacts.

Private keys are file inputs outside both the checkout and Nix store. This is
not the Enterprise sysupdate layout converter or an OS vulnerability scanner.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import tomllib

# The release scripts import each other by name. Put this file's own directory
# on the path, so that works however the file is loaded: as a script, through
# `python3 -c`, or by importlib from a test.
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import release_attempts  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
LAYOUT = ["esp", "store-verity", "store", "store-verity-b", "store-b", "data"]
EFI = ["/EFI/BOOT/BOOTX64.EFI", "/EFI/systemd/systemd-bootx64.efi",
       "/EFI/Linux/sentinel-a+3.efi"]
EXCLUSIONS = {"SHA256SUMS", "SHA256SUMS.gpg"}
ASSET_LIMIT = 2 * 1024**3
# The kernels the shipped eBPF object is verified on: 6.18 ships, 6.12 is
# the previous longterm series. 6.6 is no longer supported (1.0.1). The
# public CI matrix (.github/workflows/ci-public.yml) must name the same kernels.
VERIFIED_KERNELS = ("6-12", "6-18")
# Export discovery must not silently shrink away the known release blockers.
# This is a floor, not the whole catalog: every other exported check still runs.
REQUIRED_SAFETY_CHECKS = frozenset({
    "dataplane-conformance", "nat-capacity-pressure", "tcp-reset-validation",
    *(f"ebpf-verifier-{kernel}" for kernel in VERIFIED_KERNELS),
    "login-lifecycle", "auth-bounds", "observe-readonly", "wren-static-reload", "apply-ordering",
    "nat", "hairpin", "reject", "commit", "ntp", "bootfallback", "boothealth",
    "ipsec", "vti",
    "ha-pair", "ha-two-node", "ha-two-node-flow", "ha-napt-mixed-version",
    # Audit 8b6181: the seeded first boot, the shipped closure and imported
    # legacy password hashes. The CVE gate's own tests and those of the seed
    # image are members of host-checks.
    "image-first-boot", "image-first-boot-mke2fs", "image-closure", "host-checks",
    "legacy-hash-login",
    # The unseeded image's console setup: the only way into the release QCOW2
    # without a seed, and what keeps the factory image from offering a login.
    "console-setup", "console-setup-dhcp",
})


# A regression build that prints nothing for this long is taken for hung
# runner infrastructure, not for a slow test. Three release runs died that
# way (2.5 h of silence while building packages from source); healthy jobs
# never went more than about 10 min without a line.
STALL_SECONDS = 30 * 60
# A stalled build is started once more, never more; a failed one never is.
STALL_RETRIES = 1
# The long release builds, watched like the checks, as image-evidence.json
# records them.
BUILD_STAGES = ("image-build", "installer-iso", "boot-gate", "boot-refusal")

# Where the regression checks run. `github` keeps them on GitHub's runners;
# a label of this form selects self-hosted ephemeral runners for them, and
# only for them.
GITHUB_RUNNER = "github"
HOSTED_LABEL = "ubuntu-24.04"
SELF_HOSTED_LABEL = re.compile(r"velstra-rel-[a-z0-9]{8,32}")
# GitHub Free runs 20 hosted jobs at once, and build runs alongside the
# regressions. Self-hosted regressions leave all hosted slots to the release;
# a self-hosted pool can only grow for jobs GitHub has queued, so the bound is
# the pool size, not lower.
HOSTED_PARALLEL = 19
SELF_HOSTED_PARALLEL = 40
# Checks with timing bounds that the slow cores of the self-hosted runners
# miss although nothing is wrong (1.0.1: HA failover and rejoin bounds,
# connection rates, browser and API latencies, boot and install deadlines).
# Reviewed list: these run on GitHub's runners even when the regression
# runner is a self-hosted label. Every name must be in the check catalog.
TIMING_SENSITIVE_CHECKS = (
    "agent-reconfigure-stall", "api", "console", "console-react",
    "ha-masquerade-failover", "ha-mixed-lease", "ha-pair", "ha-rejoin", "ha-synproxy-failover",
    "ha-two-node", "ha-wireguard-failover", "ha-witness-failover", "ha-witness-synproxy-failover",
    "install-boot", "install-boot-luks", "install-boot-luks-retry", "install-boot-raid1",
    "install-boot-raid1-luks", "ipsec-failclosed", "nat-cps", "observe-readonly",
    "tcp-reset-validation",
)


def regression_runner(value):
    """What runs the regression checks: the runs-on value of all but the
    timing-sensitive checks, the parallelism and the record the release keeps
    of it. Anything unexpected fails closed."""
    if value == GITHUB_RUNNER:
        return {"runner": value, "runs_on": HOSTED_LABEL, "max_parallel": HOSTED_PARALLEL,
                "record": {"class": "github-hosted", "label": HOSTED_LABEL}}
    if not isinstance(value, str) or not SELF_HOSTED_LABEL.fullmatch(value):
        raise ValueError(f"regression runner must be {GITHUB_RUNNER!r} or match {SELF_HOSTED_LABEL.pattern}")
    return {"runner": value, "runs_on": ["self-hosted", "linux", "x64", value],
            "max_parallel": SELF_HOSTED_PARALLEL,
            "record": {"class": "self-hosted-ephemeral", "label": value,
                       "github_hosted_checks": list(TIMING_SENSITIVE_CHECKS)}}


def regression_matrix(value, names):
    """The regression matrix: one entry per check of the catalog `names` with
    the runner it runs on. The timing-sensitive checks come first and always
    run on GitHub's runners."""
    validate_catalog(names)
    missing = sorted(set(TIMING_SENSITIVE_CHECKS) - set(names))
    if missing:
        raise ValueError("timing-sensitive checks missing from the catalog: " + ", ".join(missing))
    runner = regression_runner(value)
    hosted = [name for name in names if name in TIMING_SENSITIVE_CHECKS]
    return {"include": [{"check": name, "runs_on": HOSTED_LABEL if name in TIMING_SENSITIVE_CHECKS
                         else runner["runs_on"]} for name in hosted + [n for n in names if n not in hosted]]}


def runner_outputs(value, catalog):
    """The plan job's outputs for the runner choice, one validated line each.
    `catalog` is the check catalog as the `checks` command prints it."""
    runner = regression_runner(value)
    names = json.loads(catalog)["check"] if isinstance(catalog, str) else None
    matrix = regression_matrix(value, names)
    # max-parallel bounds the whole matrix: with any entry on GitHub's runners
    # it is the hosted bound, or the hosted entries would take every slot
    # the build and the cache job need.
    parallel = HOSTED_PARALLEL if any(e["runs_on"] == HOSTED_LABEL for e in matrix["include"]) \
        else runner["max_parallel"]
    return (f"regression_runner={runner['runner']}\n"
            f"regression_max_parallel={parallel}\n"
            f"regression_matrix={json.dumps(matrix, separators=(',', ':'))}\n")


class Stalled(RuntimeError):
    """The build printed nothing for the stall limit and was killed."""


def run(*args, capture=False, env=None):
    result = subprocess.run([str(a) for a in args], cwd=ROOT, env=env, check=True,
                            stdout=subprocess.PIPE if capture else None, text=True)
    return result.stdout.strip() if capture else None


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def document(path, data):
    with Path(path).open("x") as stream:
        json.dump(data, stream, indent=2, sort_keys=True)
        stream.write("\n")


def version(value):
    if not re.fullmatch(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-rc\.[1-9][0-9]*)?", value):
        raise ValueError("expected vMAJOR.MINOR.PATCH or vMAJOR.MINOR.PATCH-rc.N")
    cargo = tomllib.loads((ROOT / "Cargo.toml").read_text())["package"]["version"]
    if value[1:].split("-rc.")[0] != cargo:
        raise ValueError("release version must match Cargo.toml")
    return value


# The branches a release may be dispatched, signed and published from: main,
# and the maintenance branch of the release's own MAJOR.MINOR series
# (release/1.0 publishes 1.0.z and nothing else).
MAIN_BRANCH = "main"
MAINTENANCE_BRANCH = re.compile(r"release/(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")


def series(release):
    """(MAJOR, MINOR) of a vMAJOR.MINOR.PATCH[-rc.N] version."""
    match = re.fullmatch(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-rc\.[1-9][0-9]*)?",
                         release if isinstance(release, str) else "")
    if not match:
        raise ValueError("expected vMAJOR.MINOR.PATCH or vMAJOR.MINOR.PATCH-rc.N")
    return match.groups()


def dispatch_branch(ref):
    """The branch of a dispatch (GITHUB_REF) that may release: main or a
    release/MAJOR.MINOR maintenance branch. Anything else fails closed."""
    branch = ref.removeprefix("refs/heads/") if isinstance(ref, str) and ref.startswith("refs/heads/") else None
    if branch != MAIN_BRANCH and not MAINTENANCE_BRANCH.fullmatch(branch or ""):
        raise ValueError(f"a release is dispatched from {MAIN_BRANCH} or a release/MAJOR.MINOR branch, "
                         f"not {ref!r}")
    return branch


def require_series(branch, release):
    """A maintenance branch releases only its own series; main any."""
    match = MAINTENANCE_BRANCH.fullmatch(branch)
    if match and match.groups() != series(release):
        raise ValueError(f"{branch} releases {branch.removeprefix('release/')}.z only, not {release}")
    return branch


def source_branches(ref, release):
    """The branches one of which must contain a run's source: the dispatch
    branch; for a tag push of the release itself, main or the release's
    maintenance branch."""
    if isinstance(ref, str) and ref.startswith("refs/tags/"):
        if ref != f"refs/tags/{release}":
            raise ValueError(f"tag {ref!r} does not name the release {release}")
        return (MAIN_BRANCH, "release/{}.{}".format(*series(release)))
    return (require_series(dispatch_branch(ref), release),)


def on_branch(ref, release, sha):
    """The branch of `source_branches` whose history contains `sha` (the
    remote-tracking refs of a full-history checkout); none fails."""
    for branch in source_branches(ref, release):
        status = subprocess.run(["git", "merge-base", "--is-ancestor", sha, f"refs/remotes/origin/{branch}"],
                                cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
        if status == 0:
            return branch
    raise ValueError(f"{sha} is not on " + " or ".join(source_branches(ref, release)))


def source():
    sha = run("git", "rev-parse", "HEAD", capture=True)
    if not re.fullmatch("[0-9a-f]{40}", sha):
        raise ValueError("full source commit required")
    if run("git", "status", "--porcelain", capture=True):
        raise ValueError("release requires a clean checkout; put outputs outside it")
    return sha


def regular(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"regular non-symlink file required: {path}")
    return path.resolve(strict=True)


def secret(name):
    path = regular(os.environ[name])
    stat = path.stat()
    if stat.st_uid != os.geteuid() or stat.st_mode & 0o077:
        raise ValueError(f"{name} must be owned by the signer, mode 0600 or stricter")
    if path.is_relative_to(ROOT) or path.is_relative_to("/nix/store"):
        raise ValueError(f"{name} must be outside the checkout and Nix store")
    return path


def certs(directory):
    """Fingerprints are protected environment variables, not artifact claims."""
    directory = Path(directory)
    for name in ("PK", "KEK", "db"):
        path = regular(directory / f"{name}.crt")
        expected = os.environ[f"VELSTRA_{name.upper()}_CERT_SHA256"]
        if not re.fullmatch("[0-9a-f]{64}", expected) or digest(path) != expected:
            raise ValueError(f"untrusted {name} certificate bytes")
        subject = run("openssl", "x509", "-in", path, "-noout", "-subject", capture=True)
        if re.search(r"demo|test|example", subject, re.I):
            raise ValueError("test/demo Secure Boot identity cannot be released")
        run("openssl", "x509", "-in", path, "-checkend", "2592000", "-noout")
    return directory


def partition_table(image):
    table = json.loads(run("sfdisk", "--json", image, capture=True))["partitiontable"]
    rows = table.get("partitions", [])
    if (table.get("label") != "gpt" or table.get("sectorsize") != 512
            or [p.get("name") for p in rows] != LAYOUT):
        raise ValueError("unreviewed Community disk layout")
    return rows


def esp(image):
    return f"{image}@@{partition_table(image)[0]['start'] * 512}"


def run_watched(args, env, stall_seconds, poll=5.0):
    """Like run(..., capture=True), but stderr goes to the job log line by line,
    and the whole process group is killed once neither stream has printed
    anything for stall_seconds (Stalled). A non-zero exit stays a failure
    (CalledProcessError), never a stall."""
    # errors="replace": one byte that is not UTF-8 in a build log must not kill
    # the reader, which would also stop the clock and fake a stall.
    process = subprocess.Popen([str(a) for a in args], cwd=ROOT, env=env, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True, errors="replace",
                               start_new_session=True)
    last_output = [time.monotonic()]
    captured = []

    def pump(stream, sink):
        for line in stream:
            last_output[0] = time.monotonic()
            sink(line)

    def forward(line):
        sys.stderr.write(line)
        sys.stderr.flush()

    readers = [threading.Thread(target=pump, args=(process.stdout, captured.append), daemon=True),
               threading.Thread(target=pump, args=(process.stderr, forward), daemon=True)]
    for reader in readers:
        reader.start()
    try:
        while process.poll() is None:
            silent = time.monotonic() - last_output[0]
            if silent > stall_seconds:
                # The group is killed before its leader is reaped, so the group
                # ID cannot have been reused. A hung build needs no grace period.
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
                for reader in readers:
                    reader.join(timeout=10)
                raise Stalled(f"no build output for {int(silent)} s; the build was killed")
            time.sleep(poll)
        for reader in readers:
            reader.join()
    finally:
        # Only a stream whose reader has finished is closed: a reader still
        # blocked in a read (a process outside the killed group holds the
        # pipe) owns the stream's lock, and closing it here would hang.
        for stream, reader in zip((process.stdout, process.stderr), readers):
            if not reader.is_alive():
                stream.close()
    if process.returncode != 0:
        raise subprocess.CalledProcessError(process.returncode, [str(a) for a in args])
    return "".join(captured).strip()


def nix_build_command(expression):
    return ["nix", "build", "--impure", "--no-link", "--no-write-lock-file",
            "--max-jobs", "1", "--cores", "4", "--print-out-paths", "-L", "--expr", expression]


def output_path(result):
    paths = result.splitlines()
    if len(paths) != 1 or not paths[0].startswith("/nix/store/"):
        raise ValueError("expected one Nix output")
    return Path(paths[0])


def watched(expression, label, variables):
    """Build under the stall watchdog: (output, stall retries). Only a stall is
    retried, at most STALL_RETRIES times; a build that fails stays failed,
    whatever the reason."""
    env = os.environ | {"SENTINEL_RELEASE_SOURCE": str(ROOT)} | variables
    for attempt in range(STALL_RETRIES + 1):
        try:
            result = run_watched(nix_build_command(expression), env, STALL_SECONDS)
        except Stalled:
            if attempt == STALL_RETRIES:
                print(f"::error title=Stalled build::{label}: no build output for "
                      f"{STALL_SECONDS // 60} min again after a retry; the build fails", flush=True)
                raise
            print(f"::warning title=Stalled build retried::{label}: no build output for "
                  f"{STALL_SECONDS // 60} min; killed the build and started it once more", flush=True)
            continue
        return output_path(result), attempt


def build(expression, label, **variables):
    """One long release build (image, installer ISO, boot gate) under the
    stall watchdog: (output, stall retries)."""
    return watched(expression, label, variables)


def build_check(expression, **variables):
    """Build one regression check under the stall watchdog: (output, stall retries)."""
    return watched(expression, variables.get("SENTINEL_CHECK", "unknown"), variables)


def stall_retries(receipt):
    """A receipt's stall retries: 0 when it records none."""
    value = receipt.get("stall_retries", 0)
    if type(value) is not int or not 0 <= value <= STALL_RETRIES:
        raise ValueError("invalid stall retry record")
    return value


def build_stalls(evidence):
    """The stall retries of every long release build, exactly as recorded."""
    stalls = evidence.get("stall_retries")
    if not isinstance(stalls, dict) or sorted(stalls) != sorted(BUILD_STAGES):
        raise ValueError("incomplete release build stall record")
    for stage in BUILD_STAGES:
        stall_retries({"stall_retries": stalls[stage]})
    return stalls


SELF = 'let self = builtins.getFlake (builtins.getEnv "SENTINEL_RELEASE_SOURCE"); '


def build_image(args):
    sha = source()
    release = version(args.version)
    args.output.mkdir(parents=True, exist_ok=False)
    output, stalls = build(SELF + '''cfg = self.nixosConfigurations.sentinel-image.extendModules {
      modules = [ ({ lib, ... }: { velstra.appliance.imageVersion = lib.mkForce
        (builtins.getEnv "SENTINEL_RELEASE_VERSION"); }) ];
      }; in cfg.config.system.build.finalImageSigned''', "image build", SENTINEL_RELEASE_VERSION=release[1:])
    images = list(output.rglob("*.raw"))
    if len(images) != 1:
        raise ValueError("expected one factory image")
    partition_table(images[0])
    run("zstd", "-T4", "-6", images[0], "-o", args.output / "factory.raw.zst")
    document(args.output / "build.json", {"schema": 1, "source": sha, "version": release,
             "raw_sha256": digest(images[0]), "compressed_sha256": digest(args.output / "factory.raw.zst"),
             "trust": "factory-test-keys-not-for-publication", "stall_retries": stalls})


def decompress(path, target):
    # Output never overwrites a prior candidate; corruption is fatal.
    if target.exists():
        raise ValueError("refusing to overwrite raw image")
    run("zstd", "-d", regular(path), "-o", target)


def verify_image(image, certificate_dir, release):
    certificate_dir = certs(certificate_dir)
    with tempfile.TemporaryDirectory(prefix="sentinel-pe-verify-") as temp:
        temp = Path(temp)
        for index, item in enumerate(EFI):
            pe = temp / f"{index}.efi"
            run("mcopy", "-i", esp(image), f"::{item}", pe)
            run("sbverify", "--cert", certificate_dir / "db.crt", pe)
        osrel = temp / "os-release"
        run("objcopy", "--dump-section", f".osrel={osrel}", temp / "2.efi")
        fields = dict(line.split("=", 1) for line in osrel.read_text().rstrip("\0").splitlines()
                      if "=" in line and not line.startswith("#"))
        if fields.get("IMAGE_VERSION", "").strip('"') != release[1:]:
            raise ValueError("UKI IMAGE_VERSION does not match the release")
        for name in ("PK", "KEK", "db"):
            copied = temp / f"{name}.auth"
            run("mcopy", "-i", esp(image), f"::/loader/keys/sentinel/{name}.auth", copied)
            if digest(copied) != digest(certificate_dir / f"{name}.auth"):
                raise ValueError("image enrollment differs from signing inputs")


def sign_image(args):
    sha = source()
    release = version(args.version)
    identity = certs(args.identity)
    key = secret("VELSTRA_DB_KEY")
    receipt = json.loads((args.input / "build.json").read_text())
    compressed = args.input / "factory.raw.zst"
    if (receipt.get("source") != sha or receipt.get("version") != release
            or receipt.get("compressed_sha256") != digest(compressed)):
        raise ValueError("factory artifact source/version/hash mismatch")
    args.output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="sentinel-external-sign-", dir=os.environ.get("RUNNER_TEMP")) as temp:
        temp = Path(temp)
        image = temp / "signed.raw"
        decompress(compressed, image)
        if digest(image) != receipt["raw_sha256"]:
            raise ValueError("factory raw digest mismatch")
        before = partition_table(image)
        for index, item in enumerate(EFI):
            pe, signed = temp / f"{index}.efi", temp / f"{index}.signed.efi"
            run("mcopy", "-i", esp(image), f"::{item}", pe)
            run("sbattach", "--remove", pe)
            run("sbsign", "--key", key, "--cert", identity / "db.crt", "--output", signed, pe)
            run("sbverify", "--cert", identity / "db.crt", signed)
            run("mcopy", "-o", "-i", esp(image), signed, f"::{item}")
        for name in ("PK", "KEK", "db"):
            run("mcopy", "-o", "-i", esp(image), regular(identity / f"{name}.auth"),
                f"::/loader/keys/sentinel/{name}.auth")
        if partition_table(image) != before:
            raise ValueError("signing must not convert Community partition layout")
        verify_image(image, identity, release)
        run("zstd", "-T4", "-6", image, "-o", args.output / "signed.raw.zst")
        document(args.output / "signed.json", {"schema": 1, "source": sha, "version": release,
                 "raw_sha256": digest(image), "compressed_sha256": digest(args.output / "signed.raw.zst"),
                 "build_stall_retries": stall_retries(receipt)})
    public = args.output / "identity"
    public.mkdir()
    for name in ("PK", "KEK", "db"):
        for ext in ("crt", "auth"):
            shutil.copyfile(regular(identity / f"{name}.{ext}"), public / f"{name}.{ext}")


def convert_qcow(image, target):
    run("qemu-img", "convert", "-f", "raw", "-O", "qcow2", image, target)
    run("qemu-img", "check", "-f", "qcow2", target)
    run("qemu-img", "compare", "-f", "raw", "-F", "qcow2", image, target)


def verify_iso(iso, store_name, expected_sha256, scratch):
    # Read actual ISO bytes, not just the derivation's configured input path.
    squash, embedded = scratch / "store.squashfs", scratch / "embedded"
    run("xorriso", "-osirrox", "on", "-indev", iso, "-extract", "/nix-store.squashfs", squash)
    run("unsquashfs", "-processors", "4", "-d", embedded, squash, store_name)
    if digest(embedded / store_name) != expected_sha256:
        raise ValueError("installer does not carry the exact signed disk")


def package(args):
    sha, release = source(), version(args.version)
    receipt = json.loads((args.input / "signed.json").read_text())
    if (receipt.get("source") != sha or receipt.get("version") != release
            or receipt.get("compressed_sha256") != digest(args.input / "signed.raw.zst")):
        raise ValueError("signed artifact source/version/hash mismatch")
    identity = certs(args.input / "identity")
    args.output.mkdir(parents=True, exist_ok=False)
    prefix = f"velstra-sentinel_{release}_x86_64"
    with tempfile.TemporaryDirectory(prefix="sentinel-package-", dir=os.environ.get("RUNNER_TEMP")) as temp:
        image = Path(temp) / "signed.raw"
        decompress(args.input / "signed.raw.zst", image)
        if digest(image) != receipt["raw_sha256"]:
            raise ValueError("signed raw digest mismatch")
        verify_image(image, identity, release)
        run("mcopy", "-i", esp(image), "::/EFI/Linux/sentinel-a+3.efi", args.output / f"{prefix}.efi")
        qcow = args.output / f"{prefix}.qcow2"
        convert_qcow(image, qcow)
        store = run("nix", "store", "add-path", image, capture=True)
        output, iso_stalls = build(SELF + '''cfg = self.nixosConfigurations.sentinel-iso.extendModules {
          modules = [ ({ lib, ... }: { velstra.iso.imageSource = lib.mkForce (toString
            (builtins.storePath (builtins.getEnv "SENTINEL_SIGNED_IMAGE")));
            velstra.iso.label = lib.mkForce (builtins.getEnv "SENTINEL_RELEASE_VERSION"); }) ];
          }; in cfg.config.system.build.isoImage''', "installer ISO", SENTINEL_SIGNED_IMAGE=store,
          SENTINEL_RELEASE_VERSION=release[1:])
        iso = list(output.rglob("*.iso"))
        if len(iso) != 1:
            raise ValueError("expected one installer ISO")
        shutil.copyfile(iso[0], args.output / f"{prefix}.iso")
        verify_iso(iso[0], Path(store).name, receipt["raw_sha256"], Path(temp))
        gate, gate_stalls = build(SELF + '''pkgs = self.nixosConfigurations.appliance.pkgs;
          test = import (self.outPath + "/nix/release-image-boot.nix") {
            inherit self pkgs; signedImage = builtins.storePath (builtins.getEnv "SENTINEL_SIGNED_IMAGE");
            expectedSha256 = builtins.getEnv "SENTINEL_RAW_SHA256";
            pkCert = builtins.toPath (builtins.getEnv "SENTINEL_PK_CERT");
            kekCert = builtins.toPath (builtins.getEnv "SENTINEL_KEK_CERT");
            dbCert = builtins.toPath (builtins.getEnv "SENTINEL_DB_CERT");
          }; in test.overrideTestDerivation (_: { SENTINEL_RELEASE_RUN =
            builtins.getEnv "SENTINEL_RELEASE_RUN"; })''', "boot gate",
          SENTINEL_RELEASE_RUN=os.environ["GITHUB_RUN_ID"] + "-" + os.environ["GITHUB_RUN_ATTEMPT"],
          SENTINEL_SIGNED_IMAGE=store, SENTINEL_RAW_SHA256=receipt["raw_sha256"],
          SENTINEL_PK_CERT=str(identity / "PK.crt"), SENTINEL_KEK_CERT=str(identity / "KEK.crt"),
          SENTINEL_DB_CERT=str(identity / "db.crt"))
        if digest(image) != receipt["raw_sha256"]:
            raise ValueError("qualification mutated the original disk")
        boot = json.loads((gate / "release-image-boot.json").read_text())
        if (boot.get("complete") is not True or len(boot.get("boots", [])) != 2
                or any(boot.get(k) != receipt["raw_sha256"] for k in
                       ("expected_sha256", "source_sha256_before", "source_sha256_after"))):
            raise ValueError("exact-disk boot evidence is incomplete or mismatched")
        shutil.copyfile(gate / "release-image-boot.json", args.output / "release-image-boot.json")
        # The negative control, once per package job: the same disk with its
        # first-boot UKI unsigned must not start under the vars the gate booted
        # it under (nix/release-image-refusal.nix). Linux 6.18's stub no longer
        # prints that Secure Boot is on, so the gate proves it this way.
        refusal_dir, refusal_stalls = build(SELF + '''pkgs = self.nixosConfigurations.appliance.pkgs;
          test = import (self.outPath + "/nix/release-image-refusal.nix") {
            inherit self pkgs; signedImage = builtins.storePath (builtins.getEnv "SENTINEL_SIGNED_IMAGE");
            expectedSha256 = builtins.getEnv "SENTINEL_RAW_SHA256";
            pkCert = builtins.toPath (builtins.getEnv "SENTINEL_PK_CERT");
            kekCert = builtins.toPath (builtins.getEnv "SENTINEL_KEK_CERT");
            dbCert = builtins.toPath (builtins.getEnv "SENTINEL_DB_CERT");
          }; in test.overrideTestDerivation (_: { SENTINEL_RELEASE_RUN =
            builtins.getEnv "SENTINEL_RELEASE_RUN"; })''', "boot refusal",
          SENTINEL_RELEASE_RUN=os.environ["GITHUB_RUN_ID"] + "-" + os.environ["GITHUB_RUN_ATTEMPT"],
          SENTINEL_SIGNED_IMAGE=store, SENTINEL_RAW_SHA256=receipt["raw_sha256"],
          SENTINEL_PK_CERT=str(identity / "PK.crt"), SENTINEL_KEK_CERT=str(identity / "KEK.crt"),
          SENTINEL_DB_CERT=str(identity / "db.crt"))
        refusal = json.loads((refusal_dir / "release-image-refusal.json").read_text())
        require_refusal(refusal, receipt["raw_sha256"])
        # The refusal is evidence about the gate's boots only under the same vars.
        if refusal.get("vars_fixture_sha256") != boot.get("vars_fixture_sha256") or not boot.get("vars_fixture_sha256"):
            raise ValueError("the refusal ran under other firmware vars than the boot gate")
        if digest(image) != receipt["raw_sha256"]:
            raise ValueError("qualification mutated the original disk")
    shutil.copyfile(args.input / "signed.raw.zst", args.output / f"{prefix}.raw.zst")
    for name in ("PK", "KEK", "db"):
        shutil.copyfile(identity / f"{name}.crt", args.output / f"{name}.crt")
    document(args.output / "image-evidence.json", receipt | {
        "boot_test_output": str(gate), "tested_at": int(time.time()),
        "disk_secure_boot": True, "installer_secure_boot": False,
        "secure_boot_refusal": {k: refusal[k] for k in
                                ("refused", "refusal", "expected_sha256", "source_sha256_after", "unsigned_uki_sha256")},
        "qcow2_byte_equivalent": True, "iso_embedded_raw_verified": True,
        "stall_retries": {"image-build": stall_retries({"stall_retries": receipt.get("build_stall_retries", 0)}),
                          "installer-iso": iso_stalls, "boot-gate": gate_stalls,
                          "boot-refusal": refusal_stalls},
        "scope": "exact-disk-secure-boot-and-blessing; source-regressions-are-separate"})
    (args.output / "INSTALL.txt").write_text(
        "Verify SHA256SUMS.gpg with the independently obtained release key, then SHA256SUMS.\n"
        "The ISO installer currently requires Secure Boot disabled. The installed disk has production-signed UKIs.\n"
        "Enroll the published firmware certificates only after verifying their independent fingerprints.\n"
        "The QCOW2 is a standalone disk; the compressed RAW decompresses with zstd -d.\n"
        "The source SBOM is not an OS vulnerability or hardware qualification certificate.\n")


def files(directory):
    paths = sorted(Path(directory).iterdir())
    for path in paths:
        regular(path)
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", path.name):
            raise ValueError("unsafe artifact basename")
        if path.stat().st_size >= ASSET_LIMIT:
            raise ValueError(f"GitHub release asset exceeds 2 GiB: {path.name}")
    return [p for p in paths if p.name not in EXCLUSIONS]


def verify_bundle(directory):
    paths = files(directory)
    expected = "".join(f"{digest(p)}  {p.name}\n" for p in paths)
    if (directory / "SHA256SUMS").read_text() != expected:
        raise ValueError("bundle inventory/hash mismatch (including added or missing files)")
    fingerprint = os.environ["VELSTRA_GPG_FINGERPRINT"]
    if not re.fullmatch(r"[0-9A-F]{40}|[0-9A-F]{64}", fingerprint):
        raise ValueError("full trusted signing fingerprint required")
    status = run("gpg", "--batch", "--status-fd", "1", "--verify",
                 directory / "SHA256SUMS.gpg", directory / "SHA256SUMS", capture=True)
    valid = [line.split() for line in status.splitlines() if line.startswith("[GNUPG:] VALIDSIG ")]
    if len(valid) != 1 or fingerprint not in (valid[0][2], valid[0][-1]):
        raise ValueError("checksum signature is not from the trusted release identity")
    validate_bundle(directory)


def require_refusal(refusal, raw_sha256):
    """The negative control's record: the unsigned copy of this exact disk
    was refused by the firmware."""
    if (not isinstance(refusal, dict) or refusal.get("refused") is not True
            or not isinstance(refusal.get("refusal"), str) or not refusal["refusal"].strip()
            or refusal.get("expected_sha256") != raw_sha256 or refusal.get("source_sha256_after") != raw_sha256):
        raise ValueError("no Secure Boot refusal of an unsigned UKI on this disk")
    return refusal


def validate_bundle(directory):
    """Check unsigned content/evidence before the attestation key is loaded."""
    paths = files(directory)
    evidence = json.loads((directory / "image-evidence.json").read_text())
    if (evidence.get("source") != source() or evidence.get("version") != os.environ["RELEASE_VERSION"]
            or type(evidence.get("tested_at")) is not int
            or not 0 <= time.time() - evidence["tested_at"] <= 86400):
        raise ValueError("stale or mismatched image qualification")
    prefix = f"velstra-sentinel_{version(evidence['version'])}_x86_64"
    required = {f"{prefix}.iso", f"{prefix}.qcow2", f"{prefix}.raw.zst", f"{prefix}.efi", "PK.crt", "KEK.crt", "db.crt",
                "INSTALL.txt", "image-evidence.json", "release-image-boot.json", "source-checks.json",
                "source-sbom.cdx.json", "source-sbom.provenance.json"}
    if {p.name for p in paths} != required:
        raise ValueError("release inventory is incomplete or has unexpected files")
    if (evidence.get("disk_secure_boot") is not True or evidence.get("installer_secure_boot") is not False
            or evidence.get("qcow2_byte_equivalent") is not True or evidence.get("iso_embedded_raw_verified") is not True
            or digest(directory / f"{prefix}.raw.zst") != evidence.get("compressed_sha256")):
        raise ValueError("incomplete image/format verification")
    require_refusal(evidence.get("secure_boot_refusal"), evidence.get("raw_sha256"))
    build_stalls(evidence)
    boot = json.loads((directory / "release-image-boot.json").read_text())
    if (boot.get("complete") is not True or len(boot.get("boots", [])) != 2
            or [r.get("number") for r in boot["boots"]] != [1, 2]
            or any(boot.get(k) != evidence.get("raw_sha256") for k in
                   ("expected_sha256", "source_sha256_before", "source_sha256_after"))
            or boot.get("certificate_sha256") != {n: digest(directory / f"{n}.crt") for n in ("PK", "KEK", "db")}):
        raise ValueError("boot evidence mismatch")
    checks = json.loads((directory / "source-checks.json").read_text())
    if checks.get("source") != evidence["source"]:
        raise ValueError("source checks do not belong to this workflow run")
    # The plan job's outputs say where the regressions ran, independently of the bundle.
    if checks.get("regression_runner") != regression_runner(os.environ["RELEASE_REGRESSION_RUNNER"])["record"]:
        raise ValueError("the bundle names other regression runners than the plan")
    # The immutable plan job supplies the catalog independently of the bundle.
    names = json.loads(os.environ["RELEASE_CHECK_CATALOG"])["check"]
    # Package may have run in an earlier attempt than this job; GitHub says which.
    record = release_attempts.current()
    expected = expected_receipt_runs(checks, names, os.environ["GITHUB_RUN_ID"],
                                     release_attempts.ran_in(record, "package"))
    if rerun_attempts(checks.get("reruns", {})) != rerun_attempts(record["checks"]):
        raise ValueError("the bundle's re-run record differs from this run's jobs")
    validate_checks(checks.get("checks"), names, evidence["source"], expected)
    provenance = json.loads((directory / "source-sbom.provenance.json").read_text())
    if (provenance.get("source_commit") != evidence["source"] or provenance.get("scope") != "source-lockfiles"
            or provenance.get("sbom_sha256") != digest(directory / "source-sbom.cdx.json")):
        raise ValueError("source SBOM does not match the qualified source")


def checks(args):
    sha = source()
    names = json.loads(run("nix", "eval", "--json", "--no-write-lock-file",
                           ".#checks.x86_64-linux", "--apply", "builtins.attrNames", capture=True))
    validate_catalog(names)
    if args.check:
        if args.check not in names:
            raise ValueError("unknown check")
        nonce = os.environ["GITHUB_RUN_ID"] + "-" + os.environ["GITHUB_RUN_ATTEMPT"]
        output, stalls = build_check(SELF + '''name = builtins.getEnv "SENTINEL_CHECK";
          test = self.checks.x86_64-linux.${name}; nonce = _: {
            SENTINEL_RELEASE_RUN = builtins.getEnv "SENTINEL_RELEASE_RUN"; };
          in if test ? overrideTestDerivation then test.overrideTestDerivation nonce
          else test.overrideAttrs nonce''', SENTINEL_CHECK=args.check, SENTINEL_RELEASE_RUN=nonce)
        document(args.output, {"source": sha, "check": args.check, "output": str(output),
                              "run": nonce, "completed_at": int(time.time()),
                              "stall_retries": stalls})
    else:
        print(json.dumps({"check": names}, separators=(",", ":")))


def validate_catalog(names):
    if (not isinstance(names, list) or not 1 <= len(names) <= 256
            or any(not isinstance(n, str) or not re.fullmatch(r"[a-zA-Z0-9_-]+", n) for n in names)
            or len(set(names)) != len(names)):
        raise ValueError("invalid or oversized check catalog; review workflow sharding")
    missing = REQUIRED_SAFETY_CHECKS - set(names)
    if missing:
        raise ValueError("release catalog omits mandatory safety checks: " + ", ".join(sorted(missing)))


def valid_rerun(entry, package):
    """A regression re-run record a bundle packaged in attempt `package` may hold."""
    attempts = entry.get("attempts") if isinstance(entry, dict) else None
    return (isinstance(entry.get("first_failure"), str) and isinstance(entry.get("first_job"), str)
            and type(entry.get("failed_in")) is int and entry["failed_in"] == 1
            and isinstance(attempts, list) and attempts
            and all(type(n) is int for n in attempts) and attempts == sorted(set(attempts))
            and 2 <= attempts[0] and attempts[-1] <= package
            and type(entry.get("runs")) is int and entry["runs"] >= len(attempts)
            and type(entry.get("phantoms", 0)) is int and entry.get("phantoms", 0) >= 0)


def rerun_attempts(reruns):
    """{check: the attempts that ran it again}, the part of a re-run record
    the bundle and GitHub must agree on."""
    if not isinstance(reruns, dict):
        raise ValueError("malformed re-run record")
    return {check: entry.get("attempts") if isinstance(entry, dict) else None for check, entry in reruns.items()}


def expected_receipt_runs(checks, names, run_id, package):
    """{check: the run nonce its receipt must carry}, from the bundle's re-run
    record: attempt 1 for every check, except the attempt that last ran a
    check re-run after a failure. `package` is the attempt that packaged the
    bundle; no record may name a later one."""
    reruns = checks.get("reruns", {})
    if (checks.get("run") != f"{run_id}-{package}" or not isinstance(reruns, dict)
            or not set(reruns) <= set(names)
            or any(not isinstance(entry, dict) or not valid_rerun(entry, package) for entry in reruns.values())):
        raise ValueError("source checks do not belong to this workflow run or record its re-runs wrongly")
    return {name: f"{run_id}-{reruns[name]['attempts'][-1] if name in reruns else 1}" for name in names}


def validate_checks(receipts, names, sha, nonce):
    """`nonce` is the run every receipt carries, or {check: run} when a re-run
    attempt produced some of them."""
    validate_catalog(names)
    expected = nonce if isinstance(nonce, dict) else {name: nonce for name in names}
    if (not isinstance(receipts, list) or len(receipts) != len(names)
            or any(not isinstance(r, dict) for r in receipts)
            or sorted(r.get("check", "") for r in receipts) != sorted(names)
            or any(r.get("source") != sha or r.get("run") != expected.get(r.get("check"))
                   or type(r.get("completed_at")) is not int
                   or type(r.get("stall_retries", 0)) is not int
                   or not 0 <= r.get("stall_retries", 0) <= STALL_RETRIES
                   or not 0 <= time.time() - r["completed_at"] <= 86400 for r in receipts)):
        raise ValueError("missing, duplicate, stale or wrong-source check receipts")


def aggregate(args):
    sha = source()
    names = json.loads(run("nix", "eval", "--json", ".#checks.x86_64-linux", "--apply",
                          "builtins.attrNames", capture=True))
    receipts = [json.loads(p.read_text()) for p in args.input.glob("*.json")]
    run_id, number = os.environ["GITHUB_RUN_ID"], release_attempts.attempt()
    # Which jobs came from which attempt, as GitHub reports it, not as the
    # downloaded receipts say.
    reruns = release_attempts.current()["checks"]
    summary = {"source": sha, "run": f"{run_id}-{number}", "checks": receipts,
               "regression_runner": regression_runner(os.environ["RELEASE_REGRESSION_RUNNER"])["record"],
               "scope": "source-regressions-not-exact-final-disk-tests"}
    if reruns:
        summary["reruns"] = reruns
    validate_checks(receipts, names, sha, expected_receipt_runs(summary, names, run_id, number))
    document(args.output, summary)


# Every command that builds, signs, packages, seals or publishes.
HOSTED_ONLY = ("build", "sign", "package", "aggregate", "validate", "seal", "verify")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["build", "sign", "package", "checks", "aggregate", "validate", "seal",
                                            "verify", "budget", "runner", "branch"])
    parser.add_argument("--version")
    parser.add_argument("--input", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--identity", type=Path)
    parser.add_argument("--check")
    parser.add_argument("--runner")
    parser.add_argument("--ref")
    parser.add_argument("--catalog")
    args = parser.parse_args()
    # Only the regression checks may run on self-hosted runners.
    if args.command in HOSTED_ONLY:
        release_attempts.require_github_hosted()
    if args.command == "runner": sys.stdout.write(runner_outputs(args.runner, args.catalog))
    elif args.command == "branch": print(on_branch(args.ref, version(args.version), source()))
    elif args.command == "build": build_image(args)
    elif args.command == "sign": sign_image(args)
    elif args.command == "package": package(args)
    elif args.command == "checks": checks(args)
    elif args.command == "aggregate": aggregate(args)
    elif args.command == "validate": validate_bundle(args.input)
    elif args.command == "budget":
        limit = int(os.environ.get("RELEASE_ARTIFACT_BYTE_BUDGET", "0"))
        size = sum(regular(p).stat().st_size for p in args.input.rglob("*") if not p.is_dir())
        if size <= 0 or size > limit:
            raise ValueError(f"artifact bytes {size} exceed explicitly approved budget {limit}")
    elif args.command == "seal":
        paths = files(args.input)
        (args.input / "SHA256SUMS").write_text("".join(f"{digest(p)}  {p.name}\n" for p in paths))
        run("gpg", "--batch", "--no-tty", "--local-user", os.environ["VELSTRA_GPG_FINGERPRINT"],
            "--detach-sign", "--output", args.input / "SHA256SUMS.gpg", args.input / "SHA256SUMS")
        verify_bundle(args.input)
    else: verify_bundle(args.input)


if __name__ == "__main__":
    main()
