# The negative control of the exact-disk boot gate: the firmware vars the gate
# boots the signed Community disk under must REFUSE an unsigned UKI. Without
# it the gate only shows that the disk boots with those vars, which an
# unenforcing firmware would show too. Linux 6.18's EFI stub no longer prints
# "UEFI Secure Boot is enabled" (its default log level dropped to NOTICE), and
# the shipped command line keeps the kernel's own line off the console, so
# the gate proves Secure Boot by the vars it boots under plus this refusal.
#
# A copy of the exact disk has the Authenticode signature of EVERY UKI in
# its ESP (/EFI/Linux, the A and any B entry) removed, so systemd-boot has no
# signed entry to fall back to; the signed boot loader and everything else,
# the vars included, are what the gate boots. The firmware must refuse it
# with a printed refusal (silence or a hang is not a pass) and no kernel may
# start. Run once per package job.
{ pkgs, self, signedImage, expectedSha256, pkCert, kekCert, dbCert }:
let
  lib = pkgs.lib;
  publicCertificate = name: path:
    let contents = builtins.readFile path;
    in assert lib.hasInfix "-----BEGIN CERTIFICATE-----" contents;
       assert !(lib.hasInfix "PRIVATE KEY" contents);
       pkgs.writeText "release-${name}.crt" contents;
  publicPk = publicCertificate "PK" pkCert;
  publicKek = publicCertificate "KEK" kekCert;
  publicDb = publicCertificate "db" dbCert;
  vars = import ./release-image-vars.nix { inherit pkgs publicPk publicKek publicDb; };
in assert builtins.match "[0-9a-f]{64}" expectedSha256 != null;
pkgs.testers.runNixOSTest {
  name = "sentinel-exact-release-image-refusal";
  globalTimeout = 600;
  nodes.machine = { ... }: {
    imports = [ self.nixosModules.sentinel (self.outPath + "/nix/image.nix") ];
    virtualisation = {
      directBoot.enable = false;
      mountHostNixStore = false;
      useEFIBoot = true;
      # Named, not left to the default: this firmware must support Secure
      # Boot (nixos-26.11 dropped useSecureBoot; OVMFFull always does).
      efi.OVMF = pkgs.OVMFFull;
      efi.variables = vars;
      memorySize = 2048;
      fileSystems = lib.mkVMOverride { };
    };
  };
  testScript = { nodes, ... }: ''
    import concurrent.futures
    import hashlib
    import json
    import os
    from pathlib import Path
    import queue
    import re
    import shutil
    import socket
    import subprocess
    import tempfile
    import time

    def hash_file(path):
        with Path(path).open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()

    # Any of these means the unsigned UKI ran: the refusal did not happen.
    STARTED = (r"EFI stub:", r"Linux version", r"Booting initrd", r"Reached target",
               r"Welcome to", r"login:", r"\[ *[0-9]+\.[0-9]+\] ")
    # What OVMF/systemd-boot say when LoadImage fails verification.
    REFUSED = r"(?i)access denied|security violation|verification failed"

    def classify(lines):
        text = [re.sub(r"\x1b\[[0-9;]*m", "", line) for line in lines]
        started = [line for line in text if any(re.search(m, line) for m in STARTED)]
        refused = [line for line in text if re.search(REFUSED, line)]
        return started, refused

    def require_refusal(lines):
        started, refused = classify(lines)
        assert not started, ("an unsigned UKI started under the release vars", started[:3])
        assert refused, ("no firmware refusal of the unsigned UKI", lines[-20:])
        return refused[0]

    source = Path("${signedImage}")
    expected = "${expectedSha256}"
    output = Path(os.environ["out"])
    output.mkdir(parents=True, exist_ok=True)
    sfdisk = "${pkgs.util-linux}/bin/sfdisk"
    mcopy = "${pkgs.mtools}/bin/mcopy"
    mdir = "${pkgs.mtools}/bin/mdir"
    sbattach = "${pkgs.sbsigntool}/bin/sbattach"
    sbverify = "${pkgs.sbsigntool}/bin/sbverify"
    report: dict[str, object] = {"scope": "unsigned first-boot UKI of the exact signed Community disk under the release vars",
              "expected_sha256": expected, "refused": False}
    assert hash_file(source) == expected, "release image hash mismatch"
    report["vars_fixture_sha256"] = hash_file("${vars}")
    try:
        with tempfile.TemporaryDirectory(prefix="release-image-refusal-", dir=os.getcwd()) as scratch:
            disk = Path(scratch, "unsigned.raw")
            shutil.copyfile(source, disk)
            disk.chmod(0o644)
            table = json.loads(subprocess.check_output([sfdisk, "--json", str(disk)]))["partitiontable"]
            esp = [p for p in table["partitions"]
                   if p.get("name") == "esp" and p.get("type", "").lower() == "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"]
            assert len(esp) == 1, esp
            image = f"{disk}@@{esp[0]['start'] * table.get('sectorsize', 512)}"
            listing = subprocess.check_output([mdir, "-b", "-i", image, "::/EFI/Linux/"], text=True)
            ukis = sorted(line.strip().rsplit("/", 1)[-1] for line in listing.splitlines()
                          if line.strip().lower().endswith(".efi"))
            assert ukis, ("no UKI in the ESP", listing)
            stripped = {}
            for name in ukis:
                uki = Path(scratch, name)
                subprocess.run([mcopy, "-i", image, f"::/EFI/Linux/{name}", str(uki)], check=True)
                subprocess.run([sbverify, "--cert", "${publicDb}", str(uki)], check=True)
                subprocess.run([sbattach, "--remove", str(uki)], check=True)
                assert subprocess.run([sbverify, "--cert", "${publicDb}", str(uki)]).returncode != 0, ("signature still present", name)
                subprocess.run([mcopy, "-o", "-i", image, str(uki), f"::/EFI/Linux/{name}"], check=True)
                stripped[name] = hash_file(uki)
            report["unsigned_ukis"] = stripped
            report["unsigned_uki_sha256"] = stripped.get("sentinel-a+3.efi")
            assert report["unsigned_uki_sha256"], ("the first-boot UKI is missing", ukis)
            os.environ["NIX_DISK_IMAGE"] = str(disk)
            # The VM's vars file is the driver's own (machine.efi_vars_path),
            # created from the public-certificate template on start.
            machine.shell_path.unlink(missing_ok=True)
            starter = concurrent.futures.ThreadPoolExecutor(max_workers=1)
            peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            future = starter.submit(machine.start)
            lines = []
            try:
                deadline = time.monotonic() + 30
                while True:
                    try:
                        peer.connect(str(machine.shell_path))
                        break
                    except (FileNotFoundError, ConnectionRefusedError):
                        if future.done():
                            future.result()
                        assert time.monotonic() < deadline, "test-driver handshake timed out"
                        time.sleep(0.05)
                future.result(timeout=30)
                # Long enough for the firmware, the boot menu's timeout and a
                # kernel start; the signed disk reaches its kernel in ~5 s.
                deadline = time.monotonic() + 90
                while time.monotonic() < deadline:
                    try:
                        lines.append(machine.last_lines.get(timeout=0.2))
                    except queue.Empty:
                        process = machine.process
                        if process is not None and process.poll() is not None:
                            break
                    if classify(lines)[0]:
                        break
            finally:
                (output / "refusal.serial.log").write_text("\n".join(lines) + "\n")
                process = machine.process
                if process is not None and process.poll() is None:
                    process.terminate()
                    process.wait(timeout=10)
                peer.close()
                starter.shutdown(wait=False, cancel_futures=True)
            report["refusal"] = require_refusal(lines)
            report["refused"] = True
        report["source_sha256_after"] = hash_file(source)
        assert report["source_sha256_after"] == expected, "qualification mutated the original disk"
    finally:
        (output / "release-image-refusal.json").write_text(json.dumps(report, indent=2) + "\n")
  '';
}
