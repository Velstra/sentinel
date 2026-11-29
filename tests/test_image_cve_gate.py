"""Regression tests for the image CVE release gate (IMG-05).

The 1.0.0 audit found the gate blind: syft's Nix cataloger emits vendor=product
CPEs, so grype matched nothing for glibc/openssh/curl/suricata. These tests pin
the corrected mapping, the fail-closed rules and the waiver policy.
"""
from datetime import date
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "image_cve_gate.py"
TODAY = date(2026, 11, 19)
H = "/nix/store/" + "a" * 32 + "-"
B = "/nix/store/" + "b" * 32 + "-"


def load():
    sys.path.insert(0, str(ROOT / "scripts"))
    spec = importlib.util.spec_from_file_location("image_cve_gate", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gate = load()
TABLE = gate.load_table(ROOT / "scripts" / "nix_cpe_map.json")


def nix_artifact(name, version, output=None):
    query = f"?output={output}&outputhash=x" if output else "?outputhash=x"
    return {"id": f"{name}-{version}-{output}", "name": name, "version": version, "type": "nix",
            "foundBy": "nix-cataloger", "purl": f"pkg:nix/{name}@{version}{query}",
            "cpes": [{"cpe": f"cpe:2.3:a:{name}:{name}:{version}:*:*:*:*:*:*:*", "source": "syft-generated"}],
            "locations": [{"path": f"{H}{name}-{version}" + (f"-{output}" if output else "")}]}


def kernel_artifact(version="6.12.117"):
    return {"id": "kernel", "name": "linux-kernel", "version": version, "type": "linux-kernel",
            "foundBy": "linux-kernel-cataloger", "purl": f"pkg:generic/linux-kernel@{version}",
            "cpes": [{"cpe": f"cpe:2.3:o:linux:linux_kernel:{version}:*:*:*:*:*:*:*", "source": "syft-generated"}]}


def full_sbom():
    artifacts = [kernel_artifact()]
    for name, version in [("glibc", "2.42-100"), ("openssh", "10.6p2"), ("openssl", "3.6.5"),
                          ("curl", "8.23.0"), ("systemd", "260.5"), ("sudo", "1.9.17p2"),
                          ("dnsmasq", "2.93"), ("strongswan", "6.1.0")]:
        artifacts.append(nix_artifact(name, version))
    return {"artifacts": artifacts, "source": {"type": "directory"}, "descriptor": {"name": "syft"}}


def full_closure():
    return [H + p for p in ("glibc-2.42-100", "openssh-10.6p2", "openssl-3.6.5", "curl-8.23.0-bin",
                            "systemd-260.5", "sudo-1.9.17p2", "dnsmasq-2.93", "strongswan-6.1.0",
                            "linux-6.12.117")]


def grype_match(cve, name, version, severity="High", fixed=("9.9",), state="fixed", kind="nix",
                constraint="< 9.9 (unknown)", path=None):
    location = path if path is not None else f"{H}{name}-{version}"
    return {"vulnerability": {"id": cve, "severity": severity,
                              "fix": {"versions": list(fixed), "state": state}},
            "matchDetails": [{"found": {"versionConstraint": constraint}}],
            "artifact": {"name": name, "version": version, "type": kind,
                         "locations": [{"path": location}] if location else []}}


def patched_doc(outputs=None, derivations=None):
    return {"schema": "velstra-patched-cves/2", "outputs": outputs or {}, "derivations": derivations or {}}


def waiver(cve, **extra):
    entry = {"id": cve, "reason": "reviewed: not reachable", "reviewed-by": "release-review",
             "reviewed": "2026-11-01", "expires": "2027-01-15"}
    entry.update(extra)
    return entry


class Table(unittest.TestCase):
    def test_schema_and_critical_set(self):
        self.assertEqual(TABLE["schema"], "velstra-nix-cpe-map/1")
        self.assertEqual(set(TABLE["critical"]), {"linux-kernel", "glibc", "openssh", "openssl", "curl",
                                                  "systemd", "sudo", "dnsmasq", "strongswan"})

    def test_every_critical_userspace_package_has_a_cpe(self):
        for name in TABLE["critical"]:
            if name == "linux-kernel":
                continue
            entry = TABLE["packages"][name]
            self.assertTrue(entry["vendor"] and entry["product"], name)

    def test_covers_the_audit_rewrites(self):
        # Everything the audit's fixcpe.py corrected must stay corrected.
        for name in ("glibc", "openssh", "curl", "suricata", "unbound", "python3", "util-linux",
                     "gnutls", "krb5", "expat", "binutils", "mongoc", "zlib", "net-snmp", "sqlite",
                     "libcap", "perl", "xz", "haproxy", "lego"):
            self.assertIn(name, TABLE["packages"], name)

    def test_aliases_point_at_packages(self):
        for alias, target in TABLE["aliases"].items():
            self.assertIn(target, TABLE["packages"], alias)

    def test_invalid_table_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "t.json"
            path.write_text(json.dumps({"schema": "velstra-nix-cpe-map/1", "critical": ["curl"],
                                        "packages": {}, "aliases": {}, "first-party": []}))
            with self.assertRaises(ValueError):
                gate.load_table(path)


class Versions(unittest.TestCase):
    def test_glibc_release_branch_suffix_is_stripped(self):
        self.assertEqual(gate.cpe_for(TABLE, "glibc", "2.42-100"), "cpe:2.3:a:gnu:glibc:2.42:*:*:*:*:*:*:*")

    def test_openssh_keeps_portable_suffix(self):
        self.assertEqual(gate.cpe_for(TABLE, "openssh", "10.5p1"),
                         "cpe:2.3:a:openbsd:openssh:10.5p1:*:*:*:*:*:*:*")

    def test_alias_resolves(self):
        self.assertEqual(gate.cpe_for(TABLE, "systemd-minimal", "260.5"),
                         "cpe:2.3:a:systemd_project:systemd:260.5:*:*:*:*:*:*:*")

    def test_unknown_package_has_no_mapping(self):
        self.assertIsNone(gate.cpe_for(TABLE, "not-a-real-package", "1.0"))


class Rewrite(unittest.TestCase):
    def test_vendor_equals_product_cpes_are_replaced(self):
        sbom, report = gate.rewrite(full_sbom(), TABLE)
        curl = [a for a in sbom["artifacts"] if a["name"] == "curl"][0]
        self.assertEqual([c["cpe"] for c in curl["cpes"]], ["cpe:2.3:a:haxx:curl:8.23.0:*:*:*:*:*:*:*"])
        self.assertGreaterEqual(report["rewritten"], 8)

    def test_kernel_cataloger_entry_is_kept(self):
        sbom, _ = gate.rewrite(full_sbom(), TABLE)
        kernel = [a for a in sbom["artifacts"] if a["type"] == "linux-kernel"]
        self.assertEqual(kernel[0]["cpes"][0]["cpe"], "cpe:2.3:o:linux:linux_kernel:6.12.117:*:*:*:*:*:*:*")

    def test_first_party_guess_cpes_are_dropped(self):
        # The audit's grype run matched an unrelated product called "wren".
        source = full_sbom()
        source["artifacts"].append(nix_artifact("wren", "0.4.0"))
        sbom, report = gate.rewrite(source, TABLE)
        wren = [a for a in sbom["artifacts"] if a["name"] == "wren"][0]
        self.assertEqual(wren["cpes"], [])
        self.assertIn("wren", report["first_party"])

    def test_generated_nixos_files_are_not_packages(self):
        # `dbus-1` (a config dir) and `polkit-1.pam` were matched as dbus 1 and
        # polkit 1 against CVE-2019-12749 and CVE-2021-4034.
        source = full_sbom()
        source["artifacts"] += [nix_artifact("dbus", "1"), nix_artifact("polkit", "1.pam"),
                                nix_artifact("dbus", "1.16.2")]
        sbom, report = gate.rewrite(source, TABLE)
        by = {(a["name"], a["version"]): a["cpes"] for a in sbom["artifacts"]}
        self.assertEqual(by[("dbus", "1")], [])
        self.assertEqual(by[("polkit", "1.pam")], [])
        self.assertNotEqual(by[("dbus", "1.16.2")], [], "the real dbus keeps its CPE")
        self.assertEqual(report["generated"], ["dbus-1", "polkit-1.pam"])

    def test_generated_store_path_is_recognised_when_syft_trims_the_version(self):
        # syft reports polkit-1.pam as polkit version "1".
        source = full_sbom()
        trimmed = nix_artifact("polkit", "1")
        trimmed["metadata"] = {"path": "/nix/store/" + "i" * 32 + "-polkit-1.pam"}
        source["artifacts"].append(trimmed)
        sbom, _ = gate.rewrite(source, TABLE)
        self.assertEqual([a["cpes"] for a in sbom["artifacts"] if a["name"] == "polkit"], [[]])

    def test_input_is_not_mutated(self):
        source = full_sbom()
        before = json.dumps(source, sort_keys=True)
        gate.rewrite(source, TABLE)
        self.assertEqual(json.dumps(source, sort_keys=True), before)


class Coverage(unittest.TestCase):
    def test_complete_sbom_has_no_coverage_errors(self):
        sbom, _ = gate.rewrite(full_sbom(), TABLE)
        self.assertEqual(gate.critical_coverage(sbom, full_closure(), TABLE), [])

    def test_missing_kernel_cataloger_fails(self):
        source = full_sbom()
        source["artifacts"] = [a for a in source["artifacts"] if a["type"] != "linux-kernel"]
        sbom, _ = gate.rewrite(source, TABLE)
        errors = gate.critical_coverage(sbom, full_closure(), TABLE)
        self.assertTrue(any("linux-kernel" in e for e in errors), errors)

    def test_critical_in_closure_but_absent_from_sbom_fails(self):
        source = full_sbom()
        source["artifacts"] = [a for a in source["artifacts"] if a["name"] != "openssh"]
        sbom, _ = gate.rewrite(source, TABLE)
        errors = gate.critical_coverage(sbom, full_closure(), TABLE)
        self.assertTrue(any("openssh" in e for e in errors), errors)

    def test_unrewritten_sbom_fails(self):
        # The audit's exact failure: vendor=product CPEs that grype cannot match.
        errors = gate.critical_coverage(full_sbom(), full_closure(), TABLE)
        self.assertTrue(any("glibc" in e for e in errors), errors)

    def test_critical_absent_from_closure_is_not_required(self):
        source = full_sbom()
        source["artifacts"] = [a for a in source["artifacts"] if a["name"] != "strongswan"]
        closure = [p for p in full_closure() if "strongswan" not in p]
        sbom, _ = gate.rewrite(source, TABLE)
        self.assertEqual(gate.critical_coverage(sbom, closure, TABLE), [])


class Waivers(unittest.TestCase):
    def validate(self, entries, findings=None, kernel=None):
        findings = findings if findings is not None else [gate.Finding("CVE-2026-1", "curl", "8.22.0", "High")]
        return gate.validate_waivers({"schema": "velstra-cve-waivers/1", "waivers": entries,
                                      **({"kernel-baseline": kernel} if kernel else {})},
                                     findings, TODAY)

    def test_valid_waiver(self):
        self.assertEqual(self.validate([waiver("CVE-2026-1")]), [])

    def test_expired_waiver_fails(self):
        errors = self.validate([waiver("CVE-2026-1", reviewed="2026-09-01", expires="2026-11-01")])
        self.assertTrue(any("expired" in e for e in errors), errors)

    def test_missing_fields_fail(self):
        for field in ("reason", "reviewed-by", "reviewed", "expires"):
            entry = waiver("CVE-2026-1")
            del entry[field]
            self.assertTrue(self.validate([entry]), field)

    def test_too_long_waiver_fails(self):
        errors = self.validate([waiver("CVE-2026-1", reviewed="2026-11-01", expires="2027-03-01")])
        self.assertTrue(any("90 days" in e for e in errors), errors)

    def test_stale_waiver_fails(self):
        errors = self.validate([waiver("CVE-2026-9999")])
        self.assertTrue(any("matches no finding" in e for e in errors), errors)

    def test_package_scoped_waiver_must_match_package(self):
        errors = self.validate([waiver("CVE-2026-1", package="glibc")])
        self.assertTrue(any("matches no finding" in e for e in errors), errors)
        self.assertEqual(self.validate([waiver("CVE-2026-1", package="curl")]), [])

    def test_blanket_wildcards_are_refused(self):
        self.assertTrue(self.validate([waiver("*")]))
        self.assertTrue(self.validate([waiver("CVE-2026-*")]))

    def test_kernel_baseline_must_name_installed_version(self):
        baseline = {"kernel-version": "6.12.113", "reviewed-cves": {"open": ["CVE-2026-2"]}, "reason": "r",
                    "reviewed-by": "x", "reviewed": "2026-11-01", "expires": "2026-12-01"}
        findings = [gate.Finding("CVE-2026-2", "linux-kernel", "6.12.117", "High", kind="linux-kernel")]
        errors = self.validate([], findings, baseline)
        self.assertTrue(any("kernel" in e for e in errors), errors)


class Policy(unittest.TestCase):
    def evaluate(self, matches, vulnix=(), waivers=(), patched=None, kernel=None, closure=None, sbom=None):
        rewritten, _ = gate.rewrite(sbom or full_sbom(), TABLE)
        doc = {"schema": "velstra-cve-waivers/1", "waivers": list(waivers)}
        if kernel:
            doc["kernel-baseline"] = kernel
        return gate.evaluate(grype={"matches": list(matches)}, vulnix=list(vulnix), waivers=doc,
                             patched=patched or {}, sbom=rewritten,
                             closure=closure if closure is not None else full_closure(),
                             table=TABLE, today=TODAY, severity="High")

    def test_clean_passes(self):
        self.assertTrue(self.evaluate([])["pass"])

    def test_fixable_high_fails(self):
        verdict = self.evaluate([grype_match("CVE-2026-1", "curl", "8.22.0")])
        self.assertFalse(verdict["pass"])
        self.assertEqual(verdict["blocking"][0]["id"], "CVE-2026-1")

    def test_medium_does_not_block(self):
        self.assertTrue(self.evaluate([grype_match("CVE-2026-1", "curl", "8.22.0", severity="Medium")])["pass"])

    def test_no_fix_high_needs_a_reviewed_waiver(self):
        # A High/Critical match without a fix used to pass as "no-fix": 28 of
        # them in the 1.0.0 image, reviewed by nobody.
        verdict = self.evaluate([grype_match("CVE-2026-1", "curl", "8.22.0", fixed=(), state="")])
        self.assertFalse(verdict["pass"])
        self.assertEqual(verdict["summary"]["no-fix"], 1)
        self.assertEqual([r["id"] for r in verdict["no-fix-unreviewed"]], ["CVE-2026-1"])
        self.assertEqual(verdict["blocking"], [])

    def test_no_fix_with_a_reviewed_waiver_passes(self):
        verdict = self.evaluate([grype_match("CVE-2026-1", "curl", "8.22.0", fixed=(), state="")],
                                waivers=[waiver("CVE-2026-1", package="curl")])
        self.assertTrue(verdict["pass"], verdict)
        self.assertEqual(verdict["summary"]["waived"], 1)
        self.assertEqual(verdict["no-fix-unreviewed"], [])

    def test_no_fix_with_a_proposed_waiver_fails(self):
        proposal = waiver("CVE-2026-1", package="curl", **{"reviewed-by": "", "reviewed": ""})
        verdict = self.evaluate([grype_match("CVE-2026-1", "curl", "8.22.0", fixed=(), state="")],
                                waivers=[proposal])
        self.assertFalse(verdict["pass"])
        self.assertTrue(any("missing reviewed-by" in e for e in verdict["policy-errors"]), verdict)

    def test_no_fix_below_the_threshold_needs_no_waiver(self):
        verdict = self.evaluate([grype_match("CVE-2026-1", "curl", "8.22.0", severity="Medium",
                                             fixed=(), state="")])
        self.assertTrue(verdict["pass"], verdict)

    def test_fix_only_on_older_branches_is_no_fix(self):
        # grype says "fixed" for libpq 18.6 although every fixed version is older.
        verdict = self.evaluate([grype_match("CVE-2026-116304", "libpq", "18.6",
                                             fixed=("14.25", "15.20", "16.16", "17.12"))])
        self.assertEqual(verdict["blocking"], [])
        self.assertEqual(verdict["summary"]["no-fix"], 1)
        self.assertFalse(verdict["pass"])
        self.assertEqual(verdict["no-fix-unreviewed"][0]["id"], "CVE-2026-116304")

    def test_fix_compares_the_nvd_version(self):
        # glibc 2.42-100 is the 2.42 branch; a 2.42.1 fix is newer than it.
        verdict = self.evaluate([grype_match("CVE-2026-8", "glibc", "2.42-100", fixed=("2.42.1",))])
        self.assertFalse(verdict["pass"])

    def test_nix_patched_is_subtracted(self):
        verdict = self.evaluate([grype_match("CVE-2026-1", "curl", "8.22.0")],
                                patched=patched_doc({H + "curl-8.22.0": ["CVE-2026-1"]}))
        self.assertTrue(verdict["pass"])
        self.assertEqual(verdict["summary"]["nix-patched"], 1)

    def test_patched_for_other_package_does_not_hide(self):
        verdict = self.evaluate([grype_match("CVE-2026-1", "curl", "8.22.0")],
                                patched=patched_doc({H + "glibc-2.42-113": ["CVE-2026-1"]}))
        self.assertFalse(verdict["pass"])

    def test_patch_counts_only_for_the_store_path_that_contains_it(self):
        # The 1.0.0 gate credited glibc 2.42-113's patch to glibc-locales
        # 2.42-103, because both are "glibc" by alias.
        glibc, locales = H + "glibc-2.42-113", B + "glibc-locales-2.42-103"
        matches = [grype_match("CVE-2026-84243", "glibc", "2.42-113", path=glibc + "/lib/libc.so.6"),
                   grype_match("CVE-2026-84243", "glibc-locales", "2.42-103", path=locales)]
        verdict = self.evaluate(matches, patched=patched_doc({glibc: ["CVE-2026-84243"]}))
        self.assertFalse(verdict["pass"])
        self.assertEqual(verdict["summary"]["nix-patched"], 0)
        self.assertEqual(verdict["blocking"][0]["uncredited"], ["glibc-locales-2.42-103"])

    def test_patch_on_every_store_path_is_subtracted(self):
        glibc, locales = H + "glibc-2.42-113", B + "glibc-locales-2.42-113"
        matches = [grype_match("CVE-2026-84243", "glibc", "2.42-113", path=glibc),
                   grype_match("CVE-2026-84243", "glibc-locales", "2.42-113", path=locales)]
        verdict = self.evaluate(matches, patched=patched_doc({glibc: ["CVE-2026-84243"],
                                                              locales: ["CVE-2026-84243"]}))
        self.assertTrue(verdict["pass"], verdict)
        self.assertEqual(verdict["summary"]["nix-patched"], 1)

    def test_a_match_without_a_store_path_is_never_patched(self):
        verdict = self.evaluate([grype_match("CVE-2026-1", "curl", "8.22.0", path="")],
                                patched=patched_doc({H + "curl-8.22.0": ["CVE-2026-1"]}))
        self.assertFalse(verdict["pass"])

    def test_vulnix_finding_is_credited_by_its_derivation(self):
        drv = H + "sudo-1.9.17p2.drv"
        vulnix = [{"pname": "sudo", "version": "1.9.17p2", "derivation": drv, "affected_by": ["CVE-2026-35535"],
                   "cvssv3_basescore": {"CVE-2026-35535": 7.8}}]
        self.assertTrue(self.evaluate([], vulnix=vulnix,
                                      patched=patched_doc(derivations={drv: ["CVE-2026-35535"]}))["pass"])
        self.assertFalse(self.evaluate([], vulnix=vulnix,
                                       patched=patched_doc(derivations={B + "sudo-1.9.17p2.drv": ["CVE-2026-35535"]}))["pass"])

    def test_a_package_keyed_patched_map_is_refused(self):
        with self.assertRaises(ValueError):
            self.evaluate([grype_match("CVE-2026-1", "curl", "8.22.0")], patched={"curl": ["CVE-2026-1"]})

    def test_waiver_unblocks(self):
        verdict = self.evaluate([grype_match("CVE-2026-1", "curl", "8.22.0")], waivers=[waiver("CVE-2026-1")])
        self.assertTrue(verdict["pass"])
        self.assertEqual(verdict["summary"]["waived"], 1)

    def test_duplicate_outputs_count_once(self):
        matches = [grype_match("CVE-2026-1", "curl", "8.22.0"),
                   grype_match("CVE-2026-1", "curl", "8.22.0", kind="binary"),
                   grype_match("CVE-2026-1", "curl", "8.22.0")]
        verdict = self.evaluate(matches)
        self.assertEqual(len(verdict["blocking"]), 1)

    def test_vulnix_only_high_blocks(self):
        vulnix = [{"pname": "openssh", "version": "10.5p1", "affected_by": ["CVE-2026-7"],
                   "cvssv3_basescore": {"CVE-2026-7": 8.1}}]
        verdict = self.evaluate([], vulnix=vulnix)
        self.assertFalse(verdict["pass"])
        self.assertEqual(verdict["blocking"][0]["sources"], ["vulnix"])
        self.assertEqual(verdict["summary"]["vulnix-only"], 1)

    def test_vulnix_entries_for_generated_files_are_ignored(self):
        vulnix = [{"pname": "polkit", "version": "1.pam", "affected_by": ["CVE-2021-4034"],
                   "cvssv3_basescore": {"CVE-2021-4034": 7.8}}]
        self.assertEqual(self.evaluate([], vulnix=vulnix)["blocking"], [])

    def test_vulnix_and_grype_merge(self):
        vulnix = [{"pname": "curl", "version": "8.22.0", "affected_by": ["CVE-2026-1"],
                   "cvssv3_basescore": {"CVE-2026-1": 7.5}}]
        verdict = self.evaluate([grype_match("CVE-2026-1", "curl", "8.22.0")], vulnix=vulnix)
        self.assertEqual(len(verdict["blocking"]), 1)
        self.assertEqual(verdict["blocking"][0]["sources"], ["grype", "vulnix"])
        self.assertEqual(verdict["summary"]["both"], 1)

    def test_vulnix_alias_merges(self):
        vulnix = [{"pname": "systemd-minimal", "version": "260.5", "affected_by": ["CVE-2026-3"],
                   "cvssv3_basescore": {"CVE-2026-3": 5.0}}]
        verdict = self.evaluate([grype_match("CVE-2026-3", "systemd", "260.5", severity="Medium")], vulnix=vulnix)
        self.assertEqual(verdict["summary"]["both"], 1)

    def test_vulnix_low_does_not_block(self):
        vulnix = [{"pname": "curl", "version": "8.22.0", "affected_by": ["CVE-2026-1"],
                   "cvssv3_basescore": {"CVE-2026-1": 3.1}}]
        self.assertTrue(self.evaluate([], vulnix=vulnix)["pass"])

    def test_coverage_failure_blocks(self):
        source = full_sbom()
        source["artifacts"] = [a for a in source["artifacts"] if a["type"] != "linux-kernel"]
        verdict = self.evaluate([], sbom=source)
        self.assertFalse(verdict["pass"])
        self.assertTrue(verdict["coverage-errors"])

    def test_invalid_waiver_blocks_even_without_findings(self):
        verdict = self.evaluate([], waivers=[waiver("CVE-2026-1")])
        self.assertFalse(verdict["pass"])

    def test_kernel_same_branch_fix_blocks(self):
        match = grype_match("CVE-2026-5", "linux-kernel", "6.12.113", kind="linux-kernel",
                            fixed=("6.1.191", "6.12.114", "6.18.40"))
        sbom = full_sbom()
        sbom["artifacts"][0] = kernel_artifact("6.12.113")
        verdict = self.evaluate([match], sbom=sbom)
        self.assertFalse(verdict["pass"])
        self.assertEqual(verdict["blocking"][0]["kernel"], "same-branch-fix")

    def test_kernel_other_branch_fix_needs_baseline(self):
        match = grype_match("CVE-2026-6", "linux-kernel", "6.12.117", kind="linux-kernel",
                            fixed=("6.18.33", "7.0.10"))
        verdict = self.evaluate([match])
        self.assertFalse(verdict["pass"])
        self.assertTrue(any("kernel" in e for e in verdict["policy-errors"]), verdict)

    def kernel_case(self, listed, extra=None):
        matches = [grype_match(f"CVE-2026-6{i}", "linux-kernel", "6.12.117", kind="linux-kernel",
                               fixed=("6.18.33",)) for i in range(3)]
        baseline = {"kernel-version": "6.12.117", "reviewed-cves": listed, "reason": "CNA triage",
                    "reviewed-by": "release-review", "reviewed": "2026-11-15", "expires": "2026-12-15",
                    **(extra or {})}
        return self.evaluate(matches, kernel=baseline)

    def test_kernel_baseline_lists_every_unresolved_cve(self):
        verdict = self.kernel_case({"open": ["CVE-2026-60", "CVE-2026-61"], "fixed-on-branch": ["CVE-2026-62"]})
        self.assertTrue(verdict["pass"], verdict["policy-errors"])

    def test_kernel_cve_missing_from_the_baseline_fails(self):
        verdict = self.kernel_case({"open": ["CVE-2026-60", "CVE-2026-61"]})
        self.assertFalse(verdict["pass"])
        self.assertTrue(any("CVE-2026-62" in e for e in verdict["policy-errors"]), verdict["policy-errors"])

    def test_stale_kernel_baseline_entry_fails(self):
        verdict = self.kernel_case({"open": ["CVE-2026-60", "CVE-2026-61", "CVE-2026-62", "CVE-2026-69"]})
        self.assertFalse(verdict["pass"])
        self.assertTrue(any("CVE-2026-69" in e and "stale" in e for e in verdict["policy-errors"]),
                        verdict["policy-errors"])

    def test_kernel_cve_listed_twice_fails(self):
        verdict = self.kernel_case({"open": ["CVE-2026-60", "CVE-2026-61", "CVE-2026-62"],
                                    "fixed-on-branch": ["CVE-2026-62"]})
        self.assertFalse(verdict["pass"])

    def test_count_ceiling_is_refused(self):
        verdict = self.kernel_case({"open": ["CVE-2026-60", "CVE-2026-61", "CVE-2026-62"]},
                                   {"max-unresolved": 3})
        self.assertFalse(verdict["pass"])
        self.assertTrue(any("ceiling" in e for e in verdict["policy-errors"]), verdict["policy-errors"])

    def test_kernel_baseline_needs_a_cve_list(self):
        verdict = self.kernel_case({})
        self.assertFalse(verdict["pass"])

    def test_summary_counts_per_package(self):
        verdict = self.evaluate([grype_match("CVE-2026-1", "curl", "8.22.0", severity="Critical"),
                                 grype_match("CVE-2026-2", "curl", "8.22.0", severity="Low")])
        self.assertEqual(verdict["packages"]["curl"]["Critical"], 1)
        self.assertEqual(verdict["packages"]["curl"]["Low"], 1)


class Patched(unittest.TestCase):
    def test_credits_each_output_of_the_derivation_that_names_the_cve(self):
        derivations = {"derivations": {
            "/nix/store/x-sudo-1.9.17p2.drv": {"name": "sudo-1.9.17p2", "env": {
                "pname": "sudo", "version": "1.9.17p2",
                "patches": "/nix/store/i5g-CVE-2026-96512_1.patch /nix/store/nim-cve-2026-96512_2.patch"},
                "outputs": {"out": {"path": H + "sudo-1.9.17p2"}, "man": {"path": H + "sudo-1.9.17p2-man"}}},
            "/nix/store/y-zlib-1.3.2.drv": {"name": "zlib-1.3.2", "structuredAttrs": {
                "pname": "zlib", "version": "1.3.2", "patches": ["/nix/store/q-cve-2026-85091.patch"]},
                "outputs": {"out": {"path": H + "zlib-1.3.2"}}},
            "/nix/store/z-hello-1.drv": {"name": "hello-1", "env": {"pname": "hello", "patches": ""},
                                         "outputs": {"out": {"path": H + "hello-1"}}},
        }}
        result = gate.patched_cves(derivations)
        self.assertEqual(result["schema"], "velstra-patched-cves/2")
        self.assertEqual(result["outputs"], {H + "sudo-1.9.17p2": ["CVE-2026-96512"],
                                             H + "sudo-1.9.17p2-man": ["CVE-2026-96512"],
                                             H + "zlib-1.3.2": ["CVE-2026-85091"]})
        self.assertEqual(result["derivations"], {"/nix/store/x-sudo-1.9.17p2.drv": ["CVE-2026-96512"],
                                                 "/nix/store/y-zlib-1.3.2.drv": ["CVE-2026-85091"]})

    def test_a_sibling_package_of_the_same_source_gets_no_credit(self):
        patch = "/nix/store/p-glibc-2.42-113-CVE-2026-84243-CVE-2026-100290.patch"
        derivations = {"derivations": {
            "/nix/store/g-glibc-2.42-113.drv": {"name": "glibc-2.42-113", "env": {"patches": patch},
                                                "outputs": {"out": {"path": H + "glibc-2.42-113"}}},
            "/nix/store/l-glibc-locales-2.42-103.drv": {"name": "glibc-locales-2.42-103",
                                                        "env": {"patches": "/nix/store/r-nix-locale-archive.patch"},
                                                        "outputs": {"out": {"path": B + "glibc-locales-2.42-103"}}},
        }}
        result = gate.patched_cves(derivations)
        self.assertIn(H + "glibc-2.42-113", result["outputs"])
        self.assertNotIn(B + "glibc-locales-2.42-103", result["outputs"])

    def test_a_rewritten_copy_carries_the_patches_of_what_it_rewrote(self):
        # system.replaceDependencies ships a copy with rewritten references,
        # built by a derivation that has no patches of its own.
        original, copy = H + "sudo-1.9.17p2", B + "sudo-1.9.17p2"
        derivations = {"derivations": {
            "/nix/store/o-sudo-1.9.17p2.drv": {"name": "sudo-1.9.17p2",
                                               "env": {"patches": "/nix/store/s-sudo-CVE-2026-35535.patch"},
                                               "outputs": {"out": {"path": original}}},
            "/nix/store/r-sudo-1.9.17p2.drv": {"name": "sudo-1.9.17p2", "env": {
                "buildCommand": f"createRewriteScript ...\nnix-store --dump {original} | sed -f rewrite.sed | "
                                "nix-store --restore $out\n"},
                "outputs": {"out": {"path": copy}}},
        }}
        result = gate.patched_cves(derivations)
        self.assertEqual(result["outputs"][copy], ["CVE-2026-35535"])
        self.assertEqual(result["derivations"]["/nix/store/r-sudo-1.9.17p2.drv"], ["CVE-2026-35535"])

    def test_store_paths_without_the_store_directory(self):
        # nix >= 2.33 prints `nix derivation show` paths relative to the store.
        derivations = {"version": 4, "derivations": {
            "x-zlib-1.3.2.drv": {"name": "zlib-1.3.2", "env": {"patches": "/nix/store/q-cve-2026-85091.patch"},
                                 "outputs": {"out": {"path": "a" * 32 + "-zlib-1.3.2"}}}}}
        result = gate.patched_cves(derivations)
        self.assertEqual(result["outputs"], {H + "zlib-1.3.2": ["CVE-2026-85091"]})
        self.assertEqual(list(result["derivations"]), ["/nix/store/x-zlib-1.3.2.drv"])

    def test_a_symlink_wrapper_ships_its_targets_code(self):
        # getent-glibc is one symlink into glibc's getent output.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wrapper, target = H + "getent-glibc-2.42-113", B + "glibc-2.42-113-getent"
            (root / wrapper.lstrip("/") / "bin").mkdir(parents=True)
            (root / target.lstrip("/") / "bin").mkdir(parents=True)
            (root / target.lstrip("/") / "bin" / "getent").write_text("ELF")
            (root / wrapper.lstrip("/") / "bin" / "getent").symlink_to(target + "/bin/getent")
            patched = patched_doc({target: ["CVE-2026-84243"]})
            result = gate.credit_wrappers(patched, root, [wrapper, target])
            self.assertEqual(result["outputs"][wrapper], ["CVE-2026-84243"])
            self.assertEqual(result["wrappers"], {wrapper: [target]})

    def test_a_path_with_a_file_of_its_own_is_no_wrapper(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path, target = H + "getent-glibc-2.42-103", B + "glibc-2.42-113-getent"
            (root / path.lstrip("/") / "bin").mkdir(parents=True)
            (root / path.lstrip("/") / "bin" / "getent").symlink_to(target + "/bin/getent")
            (root / path.lstrip("/") / "bin" / "extra").write_text("own code")
            result = gate.credit_wrappers(patched_doc({target: ["CVE-2026-84243"]}), root, [path, target])
            self.assertNotIn(path, result["outputs"])

    def test_a_wrapper_gets_only_what_every_target_has(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path, first, second = H + "env-1", B + "one-1", "/nix/store/" + "c" * 32 + "-two-1"
            (root / path.lstrip("/")).mkdir(parents=True)
            (root / path.lstrip("/") / "a").symlink_to(first + "/bin/a")
            (root / path.lstrip("/") / "b").symlink_to(second + "/bin/b")
            result = gate.credit_wrappers(patched_doc({first: ["CVE-2026-1", "CVE-2026-2"], second: ["CVE-2026-2"]}),
                                          root, [path, first, second])
            self.assertEqual(result["outputs"][path], ["CVE-2026-2"])


class Waive(unittest.TestCase):
    def test_waive_generates_per_cve_entries(self):
        verdict = {"blocking": [{"id": "CVE-2026-1", "package": "curl"}, {"id": "CVE-2026-2", "package": "glibc"}]}
        entries = gate.waive(verdict, ["CVE-2026-1"], reason="not reachable: no HTTP/3",
                             reviewer="release-review", today=TODAY, days=30)
        self.assertEqual(entries, [{"id": "CVE-2026-1", "package": "curl", "reason": "not reachable: no HTTP/3",
                                    "reviewed-by": "release-review", "reviewed": "2026-11-19",
                                    "expires": "2026-12-19"}])

    def test_waive_covers_no_fix_findings(self):
        verdict = {"blocking": [], "no-fix-unreviewed": [{"id": "CVE-2026-5450", "package": "glibc"}]}
        entries = gate.waive(verdict, ["CVE-2026-5450"], reason="not reachable", reviewer="release-review",
                             today=TODAY, days=30)
        self.assertEqual(entries[0]["package"], "glibc")

    def test_waive_refuses_unknown_cve_and_long_expiry(self):
        verdict = {"blocking": [{"id": "CVE-2026-1", "package": "curl"}]}
        with self.assertRaises(ValueError):
            gate.waive(verdict, ["CVE-2026-9"], reason="r", reviewer="x", today=TODAY, days=30)
        with self.assertRaises(ValueError):
            gate.waive(verdict, ["CVE-2026-1"], reason="r", reviewer="x", today=TODAY, days=120)
        with self.assertRaises(ValueError):
            gate.waive(verdict, ["CVE-2026-1"], reason=" ", reviewer="x", today=TODAY, days=30)


def fake_vulnix(directory, stdout, status):
    """A stand-in vulnix that records its arguments and answers as told."""
    script = Path(directory) / "vulnix"
    script.write_text("#!" + sys.executable + "\n"
                      "import json, sys\n"
                      f"open({str(Path(directory) / 'args.json')!r}, 'w').write(json.dumps(sys.argv[1:]))\n"
                      f"sys.stdout.write({stdout!r})\n"
                      f"sys.exit({status})\n")
    script.chmod(0o755)
    return str(script)


class Vulnix(unittest.TestCase):
    """vulnix exits 2 both for "vulnerabilities found" and for its own
    errors (a store path without a deriver raises DeriverLookupError), and
    the gate took an empty answer for no findings."""

    def run_vulnix(self, stdout, status):
        with tempfile.TemporaryDirectory() as tmp:
            command = fake_vulnix(tmp, stdout, status)
            result = gate.run_vulnix(command, H + "nixos-system-x", "http://127.0.0.1:1/", Path(tmp) / "cache")
            args = json.loads((Path(tmp) / "args.json").read_text())
            return result, args

    def test_exit_2_without_findings_is_refused(self):
        with self.assertRaisesRegex(RuntimeError, "vulnix"):
            self.run_vulnix("", 2)

    def test_exit_2_with_an_empty_list_is_refused(self):
        with self.assertRaises(RuntimeError):
            self.run_vulnix("[]", 2)

    def test_exit_0_needs_a_json_list(self):
        with self.assertRaises(RuntimeError):
            self.run_vulnix("", 0)
        with self.assertRaises(RuntimeError):
            self.run_vulnix("{}", 0)

    def test_exit_1_is_refused(self):
        with self.assertRaises(RuntimeError):
            self.run_vulnix("[]", 1)

    def test_findings_are_returned(self):
        entry = [{"pname": "curl", "version": "8.22.0", "affected_by": ["CVE-2026-1"]}]
        result, args = self.run_vulnix(json.dumps(entry), 2)
        self.assertEqual(result, entry)
        self.assertEqual(self.run_vulnix("[]", 0)[0], [])

    def test_vulnix_reads_the_local_mirror_and_a_fresh_cache(self):
        _result, args = self.run_vulnix("[]", 0)
        self.assertEqual(args[args.index("--mirror") + 1], "http://127.0.0.1:1/")
        self.assertIn("--cache-dir", args)
        self.assertIn("-C", args)


def feed(name, body=b'{"vulnerabilities": []}', sha=None):
    import gzip
    import hashlib
    digest = sha or hashlib.sha256(body).hexdigest().upper()
    meta = (f"lastModifiedDate:2026-11-29T03:00:00-05:00\r\nsize:{len(body)}\r\n"
            f"gzSize:1\r\nsha256:{digest}\r\n").encode()
    return {f"nvdcve-2.0-{name}.meta": meta, f"nvdcve-2.0-{name}.json.gz": gzip.compress(body)}


class FakeNvd:
    """urlopen stand-in: the first `failures` requests time out, then it serves `files`."""

    def __init__(self, files, failures=0):
        self.files, self.failures, self.calls = files, failures, []

    def __call__(self, url, timeout):
        import io
        import urllib.error
        self.calls.append(url)
        if len(self.calls) <= self.failures:
            raise urllib.error.URLError("timed out")
        name = url.rsplit("/", 1)[-1]
        if name not in self.files:
            raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
        return io.BytesIO(self.files[name])


class Feeds(unittest.TestCase):
    def test_feed_names_follow_vulnix(self):
        # vulnix loads the last six yearly feeds into a fresh cache.
        self.assertEqual(gate.nvd_feed_names(date(2026, 11, 29)),
                         ["2021", "2022", "2023", "2024", "2025", "2026", "modified"])

    def test_a_flaky_feed_is_retried_with_backoff(self):
        files = {**feed("2026"), **feed("modified")}
        nvd, sleeps = FakeNvd(files, failures=2), []
        with tempfile.TemporaryDirectory() as tmp:
            gate.fetch_nvd_feeds(Path(tmp), ["2026", "modified"], "https://nvd.example/feeds/",
                                 attempts=3, backoff=5, opener=nvd, sleep=sleeps.append)
            self.assertTrue((Path(tmp) / "nvdcve-2.0-2026.json.gz").exists())
        self.assertEqual(sleeps[:2], [5, 10])

    def test_a_feed_that_never_arrives_refuses(self):
        nvd = FakeNvd(feed("2026"), failures=9)
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(RuntimeError, "NVD feed 2026"):
                gate.fetch_nvd_feeds(Path(tmp), ["2026"], "https://nvd.example/feeds/",
                                     attempts=3, backoff=1, opener=nvd, sleep=lambda _s: None)
        self.assertEqual(len([c for c in nvd.calls if c.endswith(".meta")]), 3)

    def test_a_feed_that_does_not_match_its_meta_is_refused(self):
        bad = feed("2026", sha="0" * 64)
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(RuntimeError, "sha256"):
                gate.fetch_nvd_feeds(Path(tmp), ["2026"], "https://nvd.example/feeds/",
                                     attempts=2, backoff=1, opener=FakeNvd(bad), sleep=lambda _s: None)

    def test_an_offline_copy_is_verified(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, data in feed("2026").items():
                (Path(tmp) / name).write_bytes(data)
            gate.local_feeds(Path(tmp), ["2026"])
            self.assertEqual(gate.feed_dates(Path(tmp), ["2026"]), {"2026": "2026-11-29T03:00:00-05:00"})
            with self.assertRaisesRegex(RuntimeError, "offline NVD feed modified"):
                gate.local_feeds(Path(tmp), ["2026", "modified"])
            (Path(tmp) / "nvdcve-2.0-2026.json.gz").write_bytes(b"not gzip")
            with self.assertRaisesRegex(RuntimeError, "gzip"):
                gate.local_feeds(Path(tmp), ["2026"])

    def test_the_local_mirror_serves_the_feeds(self):
        import urllib.request
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "nvdcve-2.0-2026.meta").write_bytes(b"sha256:00\r\n")
            with gate.serve_directory(Path(tmp)) as url:
                self.assertTrue(url.startswith("http://127.0.0.1:"))
                with urllib.request.urlopen(url + "nvdcve-2.0-2026.meta", timeout=5) as answer:
                    self.assertEqual(answer.read(), b"sha256:00\r\n")


class Cli(unittest.TestCase):
    def test_evaluate_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            sbom, _ = gate.rewrite(full_sbom(), TABLE)
            (tmp / "sbom.json").write_text(json.dumps(sbom))
            (tmp / "grype.json").write_text(json.dumps({"matches": [grype_match("CVE-2026-1", "curl", "8.22.0")]}))
            (tmp / "vulnix.json").write_text("[]")
            (tmp / "closure.txt").write_text("\n".join(full_closure()) + "\n")
            (tmp / "waivers.json").write_text(json.dumps({"schema": "velstra-cve-waivers/1", "waivers": []}))
            command = [sys.executable, "-B", str(SCRIPT), "evaluate", "--sbom", str(tmp / "sbom.json"),
                       "--grype", str(tmp / "grype.json"), "--vulnix", str(tmp / "vulnix.json"),
                       "--closure", str(tmp / "closure.txt"), "--waivers", str(tmp / "waivers.json"),
                       "--today", "2026-11-19", "--output", str(tmp / "verdict.json")]
            result = subprocess.run(command, capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("CVE-2026-1", result.stdout)
            self.assertFalse(json.loads((tmp / "verdict.json").read_text())["pass"])

    def test_committed_waivers_file_is_valid_schema(self):
        doc = json.loads((ROOT / "scripts" / "cve-waivers.json").read_text())
        self.assertEqual(doc["schema"], "velstra-cve-waivers/1")
        self.assertIsInstance(doc["waivers"], list)


if __name__ == "__main__":
    unittest.main()
