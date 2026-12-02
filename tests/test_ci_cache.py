"""The CI binary cache: signed, keyed by derivation, never needed for a result."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("ci_cache", ROOT / "scripts/ci_cache.py")
cache = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cache)

PUBLIC = "sentinel-ci-1:n1ctnB2nysMh6ckJfpkD0WTwAs7rnwrVpNXckujreJ0="
DRV = "/nix/store/lzdhx5h7dskb1sb380y0m8z33lmxiihw-sentinel-ci-cache.drv"
KERNEL = "/nix/store/351fm6kf15gr9yv1q6mis4b68vxhba2s-linux-6.18.65"
GLIBC = "/nix/store/pagq7gjgxqbi09g0091x2cxwq2kwxyx8-glibc-2.42-103"


def narinfo(directory, path, nar):
    name = path.split("/")[3].split("-")[0]
    (directory / f"{name}.narinfo").write_text(f"StorePath: {path}\nURL: nar/{nar}.nar.zst\nCompression: zstd\n")
    (directory / "nar").mkdir(exist_ok=True)
    (directory / "nar" / f"{nar}.nar.zst").write_bytes(b"nar")


class KeyTests(unittest.TestCase):
    def test_the_cache_is_off_without_a_trusted_key(self):
        for value in (None, ""):
            self.assertEqual(cache.key_outputs({"NIX_CI_CACHE_PUBLIC_KEY": value} if value is not None else {},
                                               lambda: self.fail("no evaluation when off")), "key=\npublic_key=\n")

    def test_the_key_names_the_derivation_and_the_signing_key(self):
        out = cache.key_outputs({"NIX_CI_CACHE_PUBLIC_KEY": PUBLIC}, lambda: DRV + "\n")
        lines = dict(line.split("=", 1) for line in out.splitlines())
        self.assertRegex(lines["key"], r"^sentinel-ci-nix-lzdhx5h7dskb1sb380y0m8z33lmxiihw-[0-9a-f]{12}$")
        self.assertEqual(lines["public_key"], PUBLIC)
        # Another signing key never meets the entries of this one.
        other = "sentinel-ci-2:" + PUBLIC.split(":", 1)[1]
        self.assertNotEqual(cache.cache_key(DRV, other), lines["key"])
        self.assertNotEqual(cache.cache_key(DRV.replace("lzdh", "lzdi"), PUBLIC), lines["key"])

    def test_anything_but_a_public_key_and_a_derivation_fails(self):
        for value in ("sentinel-ci-1", "sentinel-ci-1:short=", PUBLIC + "\nfallback = false", "a b:" + PUBLIC[14:],
                      PUBLIC.replace(":", ": "), ":" + PUBLIC.split(":", 1)[1], 7):
            with self.subTest(value=value), self.assertRaises(ValueError):
                cache.public_key(value)
        for drv in ("", "/nix/store/x.drv", KERNEL, DRV + " " + DRV, "/tmp/" + DRV[11:], None):
            with self.subTest(drv=drv), self.assertRaises(ValueError):
                cache.cache_key(drv, PUBLIC)


class UseTests(unittest.TestCase):
    def test_nix_substitutes_only_what_the_trusted_key_signed_and_builds_the_rest(self):
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / "nix-cache-info").write_text("StoreDir: /nix/store\n")
            lines = cache.use_lines(temp, PUBLIC)
        self.assertEqual(lines, "NIX_CONFIG<<EOF_NIX_CONFIG\n"
                                f"extra-substituters = file://{temp}?priority=30\n"
                                f"extra-trusted-public-keys = {PUBLIC}\n"
                                "fallback = true\nEOF_NIX_CONFIG\n")
        # Never a setting that trusts unsigned paths.
        self.assertNotIn("require-sigs", lines)
        self.assertNotIn("trusted=", lines)
        self.assertNotIn("no-check-sigs", lines)

    def test_no_cache_or_no_key_changes_nothing(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError, "not a Nix binary cache"):
                cache.use_lines(temp, PUBLIC)
            (Path(temp) / "nix-cache-info").write_text("StoreDir: /nix/store\n")
            for key in ("", None, "not-a-key"):
                with self.subTest(key=key), self.assertRaises(ValueError):
                    cache.use_lines(temp, key)


class ExportTests(unittest.TestCase):
    def test_only_paths_the_public_cache_lacks_are_kept(self):
        self.assertEqual(cache.uncached([GLIBC, KERNEL], check=lambda p: p == GLIBC), [KERNEL])
        # A public cache that cannot be asked counts as lacking the path.
        def broken(request, timeout):
            raise cache.urllib.error.URLError("unreachable")
        self.assertFalse(cache.publicly_cached(KERNEL, opener=broken))

    def test_the_binary_cache_is_pruned_to_the_signed_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            narinfo(directory, KERNEL, "1zzq")
            narinfo(directory, GLIBC, "00ns")
            self.assertEqual(cache.prune(directory, [KERNEL]), [KERNEL])
            self.assertEqual(sorted(p.name for p in directory.rglob("*") if p.is_file()),
                             ["1zzq.nar.zst", "351fm6kf15gr9yv1q6mis4b68vxhba2s.narinfo"])
            with self.assertRaisesRegex(ValueError, "lacks paths"):
                cache.prune(directory, [KERNEL, GLIBC])
            (directory / "bad.narinfo").write_text(f"StorePath: {GLIBC}\nURL: ../../etc/passwd\n")
            with self.assertRaisesRegex(ValueError, "unexpected narinfo"):
                cache.prune(directory, [KERNEL])

    def test_nothing_is_exported_without_the_matching_signing_key(self):
        calls = []

        def nix(*args, stdin=None):
            calls.append(args[:2])
            if args[:2] == ("build", "--no-link"):
                return KERNEL + "\n"
            if args[:2] == ("path-info", "--recursive"):
                return '{"%s": {}}' % KERNEL
            if args[:2] == ("key", "convert-secret-to-public"):
                return "sentinel-ci-1:" + "B" * 43 + "=\n"
            self.fail(f"unexpected nix {args}")

        with tempfile.TemporaryDirectory() as temp, patch.object(cache, "nix", side_effect=nix):
            target = str(Path(temp) / "cache")
            for environ in ({"NIX_CI_CACHE_PUBLIC_KEY": PUBLIC}, {"NIX_CI_CACHE_SIGNING_KEY": "sentinel-ci-1:x"},
                            {"NIX_CI_CACHE_PUBLIC_KEY": PUBLIC, "NIX_CI_CACHE_SIGNING_KEY": " "}):
                with self.subTest(environ=environ), self.assertRaisesRegex(ValueError, "no signing key"):
                    cache.export(target, environ, check=lambda p: False)
            self.assertEqual(calls, [])
            with self.assertRaisesRegex(ValueError, "does not belong"):
                cache.export(target, {"NIX_CI_CACHE_PUBLIC_KEY": PUBLIC, "NIX_CI_CACHE_SIGNING_KEY": "sentinel-ci-1:x"},
                             check=lambda p: False)
            # Refused before anything was signed or copied.
            self.assertNotIn(("store", "sign"), calls)
            self.assertNotIn(("copy", "--to"), calls)
            self.assertFalse(Path(target).exists())

    def test_the_signing_key_never_reaches_a_command_line(self):
        seen = []

        def nix(*args, stdin=None):
            seen.append((args, stdin))
            if args[0] == "build":
                return KERNEL + "\n"
            if args[0] == "path-info":
                return '{"%s": {}, "%s": {}}' % (KERNEL, GLIBC)
            if args[0] == "key":
                return PUBLIC + "\n"
            if args[0] == "store":
                key_file = Path(args[args.index("--key-file") + 1])
                self.assertEqual(key_file.stat().st_mode & 0o777, 0o600)
                self.assertEqual(args[args.index("--key-file") + 2:], (KERNEL,))
                return ""
            if args[0] == "copy":
                directory = Path(args[2].removeprefix("file://").split("?", 1)[0])
                directory.mkdir()
                narinfo(directory, KERNEL, "1zzq")
                narinfo(directory, GLIBC, "00ns")
                return ""
            self.fail(f"unexpected nix {args}")

        secret = "sentinel-ci-1:SECRETSECRET"
        with tempfile.TemporaryDirectory() as temp, patch.object(cache, "nix", side_effect=nix):
            kept = cache.export(str(Path(temp) / "cache"),
                                {"NIX_CI_CACHE_PUBLIC_KEY": PUBLIC, "NIX_CI_CACHE_SIGNING_KEY": secret},
                                check=lambda p: p == GLIBC)
        self.assertEqual(kept, [KERNEL])
        self.assertTrue(all(secret not in " ".join(args) for args, _ in seen))
        self.assertEqual([stdin for args, stdin in seen if args[0] == "key"], [secret + "\n"])


if __name__ == "__main__":
    unittest.main()
