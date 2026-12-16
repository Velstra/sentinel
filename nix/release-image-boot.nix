# Boot the exact externally signed Community disk, without modifying its guest
# closure. The first counted boot must pass product health before blessing;
# the second checks persistence of that permanent selection. Secure Boot is
# proven by the firmware vars each boot ran under (read after the boot) plus
# the negative control nix/release-image-refusal.nix, run once per package
# job: Linux 6.18's EFI stub no longer prints "UEFI Secure Boot is enabled".
# A permanent entry does not schedule boot-count assessment again. This is not
# a second runtime-health assessment, dataplane test or installer test.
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
  name = "sentinel-exact-release-image-boot";
  globalTimeout = 720;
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
    import base64
    import queue
    import re
    import socket
    import subprocess
    import tempfile
    import time

    def hash_file(path):
        with Path(path).open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()

    def require_digest(path, expected):
        if not re.fullmatch(r"[0-9a-f]{64}", expected):
            raise AssertionError("invalid expected image SHA-256")
        actual = hash_file(path)
        assert actual == expected, ("release image hash mismatch", actual, expected)
        return actual

    def entry_names(listing):
        return {line.strip().rsplit("/", 1)[-1] for line in listing.splitlines() if line.strip()}

    def require_entry(names, permanent):
        expected = {"sentinel-a.efi" if permanent else "sentinel-a+3.efi"}
        assert names == expected, ("unexpected release boot entries", sorted(names), sorted(expected))
        return sorted(names)

    def record_marker(line, observed, number):
        line = re.sub(r"\x1b\[[0-9;]*m", "", line)
        assert not any(failure in line for failure in
                       ("[FAILED]", "[DEPEND]", "Failed to start ")), ("failed boot unit", line)
        assert "UEFI Secure Boot is disabled" not in line, ("Secure Boot is disabled", line)
        if "boot health:" in line:
            assert "boot health: saved config, services, links and XDP are ready" in line, ("failed product assessment", line)
        markers = {
            # Optional: Linux <= 6.12 prints it, 6.18's stub does not.
            "efi-stub": re.escape("EFI stub: UEFI Secure Boot is enabled"),
            "product-health": re.escape("boot health: saved config, services, links and XDP are ready"),
            "boot-blessed": re.escape("Finished Mark the Current Boot Loader Entry as Good"),
            # agetty prints its issue line, then "sentinel-fw login: " with no
            # newline, which the driver's line-based serial reader only hands
            # over once the VM has ended. Only agetty expands the issue's \l
            # to the terminal it runs on, so this line proves the serial getty.
            # The release disk boots unseeded, in the factory state, where the
            # serial console offers the first-boot setup instead of a getty;
            # its banner names the console its unit runs on, so it proves the
            # serial console the same way.
            "login-prompt": r"sentinel-fw login:|<<< Welcome to Velstra Sentinel \S+ \(\S+\) - ttyS0 >>>"
                            r"|^Sentinel first-boot setup \(console ttyS0\)$",
            "multi-user": re.escape("Reached target Multi-User System"),
        }
        for name, marker in markers.items():
            if re.search(marker, line):
                if name in ("efi-stub", "multi-user"):
                    assert name not in observed, ("unexpected reboot during assessment", name)
                observed.setdefault(name, number)

    def require_markers(observed, require_bless):
        required = {"multi-user", "login-prompt"}
        if require_bless:
            required.update({"product-health", "boot-blessed"})
        assert required <= observed.keys(), ("missing boot milestones", sorted(required - observed.keys()))
        if "efi-stub" in observed:
            assert observed["efi-stub"] < observed["multi-user"], observed
            assert observed["efi-stub"] < observed["login-prompt"], observed
            if "product-health" in observed:
                assert observed["efi-stub"] < observed["product-health"], observed
        if "boot-blessed" in observed:
            assert observed["product-health"] < observed["boot-blessed"], observed
        return sorted(required)

    def certificate_hex(pem):
        body = "".join(line for line in pem.splitlines() if line and not line.startswith("-----"))
        return base64.b64decode(body).hex()

    def require_secure_boot_vars(document, certificates):
        """The vars a boot ran under: Secure Boot on, user mode, and the
        release PK, KEK and db enrolled (virt-fw-vars --output-json)."""
        variables = {v["name"]: str(v.get("data", "")).lower() for v in document["variables"]}
        assert variables.get("SecureBootEnable") == "01", ("Secure Boot is not enabled in the boot vars", variables.get("SecureBootEnable"))
        assert variables.get("CustomMode", "00") == "00", ("boot vars are in custom mode", variables.get("CustomMode"))
        for name in ("PK", "KEK", "db"):
            assert certificate_hex(certificates[name]) in variables.get(name, ""), ("release certificate not enrolled", name)
        return {"SecureBootEnable": True, "CustomMode": False, "PK": True, "KEK": True, "db": True}

    def boot_once(machine, require_bless, log):
        # Only a host-side test-driver handshake. There is no guest agent in
        # the shipped image and no command is sent to this socket.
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
            observed = {}
            required = {"multi-user", "login-prompt"}
            if require_bless:
                required.update({"product-health", "boot-blessed"})
            deadline = time.monotonic() + 240
            while not required <= observed.keys() and time.monotonic() < deadline:
                try:
                    line = machine.last_lines.get(timeout=0.2)
                except queue.Empty:
                    assert machine.process.poll() is None, "release VM exited before boot assessment"
                    continue
                lines.append(line)
                record_marker(line, observed, len(lines))
            log.write_text("\n".join(lines) + "\n")
            require_markers(observed, require_bless)
            return observed
        finally:
            log.write_text("\n".join(lines) + "\n")
            if machine.booted:
                machine.crash()
            elif machine.process is not None and machine.process.poll() is None:
                machine.process.terminate()
                machine.process.wait(timeout=10)
            peer.close()
            starter.shutdown(wait=False, cancel_futures=True)

    source = Path("${signedImage}")
    expected = "${expectedSha256}"
    output = Path(os.environ["out"])
    output.mkdir(parents=True, exist_ok=True)
    qemu_img = "${nodes.machine.virtualisation.qemu.package}/bin/qemu-img"
    sfdisk = "${pkgs.util-linux}/bin/sfdisk"
    mdir = "${pkgs.mtools}/bin/mdir"
    virt_fw_vars = "${pkgs.python3Packages.virt-firmware}/bin/virt-fw-vars"
    certificates = {name: Path(path).read_text() for name, path in
                    (("PK", "${publicPk}"), ("KEK", "${publicKek}"), ("db", "${publicDb}"))}
    boot_records: list[dict[str, object]] = []
    report: dict[str, object] = {
        "scope": "exact signed Community disk: first-boot health assessment and second-boot permanent-selection persistence",
        "expected_sha256": expected, "complete": False, "boots": boot_records}

    def entries(raw):
        table = json.loads(subprocess.check_output([sfdisk, "--json", str(raw)]))["partitiontable"]
        assert table["label"] == "gpt", table
        esp = [part for part in table["partitions"]
               if part.get("name") == "esp" and part.get("type", "").lower() == "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"]
        assert len(esp) == 1, esp
        offset = esp[0]["start"] * table.get("sectorsize", 512)
        return entry_names(subprocess.check_output(
            [mdir, "-b", "-i", f"{raw}@@{offset}", "::/EFI/Linux/"], text=True))

    try:
        report["source_sha256_before"] = require_digest(source, expected)
        report["initial_entries"] = require_entry(entries(source), permanent=False)
        report["certificate_sha256"] = {
            "PK": hash_file("${publicPk}"), "KEK": hash_file("${publicKek}"), "db": hash_file("${publicDb}")}
        # Overlay conversions can be several GiB: use the build work directory,
        # not a session's potentially memory-backed default temporary directory.
        with tempfile.TemporaryDirectory(prefix="release-image-boot-", dir=os.getcwd()) as scratch:
            overlay = Path(scratch, "boot.qcow2")
            inspection = Path(scratch, "inspection.raw")
            subprocess.run([qemu_img, "create", "-f", "qcow2", "-b", str(source), "-F", "raw", str(overlay)], check=True)
            os.environ["NIX_DISK_IMAGE"] = str(overlay)
            # The driver hands the VM its own vars file (it overrides any
            # NIX_EFI_VARS of ours): created from the public-certificate vars
            # template on the first start and retained across both cold boots.
            vars_path = Path(machine.efi_vars_path)
            assert not vars_path.exists(), ("vars file before the first boot", vars_path)
            report["vars_fixture_sha256"] = hash_file("${vars}")

            def vars_state(path, label):
                document = Path(scratch, f"vars-{label}.json")
                subprocess.run([virt_fw_vars, "-i", str(path), "--output-json", str(document)],
                               check=True, stdout=subprocess.DEVNULL)
                return require_secure_boot_vars(json.loads(document.read_text()), certificates)

            for number in (1, 2):
                serial_log = output / f"boot-{number}.serial.log"
                # Before each boot: the vars it is about to run under enforce.
                # The driver copies the fixture on the first start and keeps
                # the copy across both cold boots.
                vars_state(vars_path if vars_path.exists() else Path("${vars}"), f"before-{number}")
                milestones = boot_once(machine, require_bless=number == 1, log=serial_log)
                secure_boot = vars_state(vars_path, f"after-{number}")
                subprocess.run([qemu_img, "convert", "-O", "raw", str(overlay), str(inspection)], check=True)
                permanent = require_entry(entries(inspection), permanent=True)
                boot_records.append({"number": number, "milestones": milestones, "secure_boot_vars": secure_boot,
                                     "health_assessment_expected": number == 1,
                                     "permanent_entries": permanent, "serial_sha256": hash_file(serial_log)})
                inspection.unlink()
        report["source_sha256_after"] = require_digest(source, expected)
        report["complete"] = True
    finally:
        (output / "release-image-boot.json").write_text(json.dumps(report, indent=2) + "\n")
  '';
}
