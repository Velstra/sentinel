"""velstra[bot]'s Sentinel pin edits (scripts/bot_pins.py) against the real flake.nix."""

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import bot_pins
import check_source_pins

FAKE = "sha256-" + "A" * 43 + "="
NEW_FABRIC, NEW_WREN = "1" * 40, "2" * 40


class Pins(unittest.TestCase):
    def setUp(self):
        self.flake = (ROOT / "flake.nix").read_text()

    def test_current_matches_the_lock_checked_by_check_source_pins(self):
        self.assertEqual(bot_pins.current(self.flake),
                         {name: rev for name, rev in check_source_pins.validate(ROOT).items()
                          if name in ("fabric", "wren")})

    def test_set_moves_only_the_named_urls(self):
        legacy = check_source_pins.LEGACY_NAPT
        moved = bot_pins.set_pins(self.flake, {"fabric": NEW_FABRIC, "wren": NEW_WREN})
        self.assertEqual(bot_pins.current(moved), {"fabric": NEW_FABRIC, "wren": NEW_WREN})
        self.assertIn(f'url = "github:Velstra/fabric/{legacy}";', moved)
        old = bot_pins.current(self.flake)
        self.assertEqual(moved.replace(NEW_FABRIC, old["fabric"]).replace(NEW_WREN, old["wren"]), self.flake)

    def test_the_frozen_fixture_and_bad_revisions_are_refused(self):
        for wanted in ({"fabric-legacy-napt": NEW_FABRIC}, {"nixpkgs": NEW_FABRIC},
                       {"fabric": "main"}, {"wren": "A" * 40}, {"wren": "1" * 39}):
            with self.subTest(wanted=wanted), self.assertRaises(ValueError):
                bot_pins.set_pins(self.flake, wanted)

    def test_a_flake_without_exactly_one_declaration_is_refused(self):
        with self.assertRaises(ValueError):
            bot_pins.current(self.flake + self.flake)

    def test_ebpf_hash_is_replaced_once(self):
        changed = bot_pins.set_ebpf_hash(self.flake, FAKE)
        self.assertEqual(changed.count(f'ebpfHash = "{FAKE}";'), 1)
        self.assertEqual(len(changed), len(self.flake))
        for bad in ("", "sha256-short=", "sha512-" + "A" * 43 + "="):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                bot_pins.set_ebpf_hash(self.flake, bad)

    def test_hash_from_a_nix_mismatch_log(self):
        real = "sha256-lFn8kcgzw+1Z5eh4tjoOWP8oRRCU9biQBDqRzs0qfP0="
        log = ("error: hash mismatch in fixed-output derivation '/nix/store/x-velstra-ebpf-0.1.0.drv':\n"
               f"         specified: {FAKE}\n            got:    {real}\n")
        self.assertEqual(bot_pins.hash_from_log(log), real)
        for bad in ("", log + log.replace(real, FAKE)):
            with self.subTest(bad=bad[:20]), self.assertRaises(ValueError):
                bot_pins.hash_from_log(bad)


class Cli(unittest.TestCase):
    def test_set_and_ebpf_hash_edit_a_copy(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "flake.nix").write_text((ROOT / "flake.nix").read_text())
            self.assertEqual(bot_pins.main(["--root", temporary, "set", f"fabric={NEW_FABRIC}"]), 0)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(bot_pins.main(["--root", temporary, "ebpf-hash", FAKE]), 0)
                self.assertEqual(bot_pins.main(["--root", temporary, "set", "fabric"]), 1)
            text = (root / "flake.nix").read_text()
            self.assertEqual(bot_pins.current(text)["fabric"], NEW_FABRIC)
            self.assertIn(f'ebpfHash = "{FAKE}";', text)

    def test_nixpkgs_summary(self):
        def lock(rev, modified):
            return {"root": "root", "nodes": {"root": {"inputs": {"nixpkgs": "nixpkgs"}},
                                               "nixpkgs": {"locked": {"rev": rev, "lastModified": modified}}}}
        old, new = lock("a" * 40, 1764633600), lock("b" * 40, 1764720000)
        self.assertEqual(bot_pins.nixpkgs_summary(old, old), "")
        self.assertEqual(bot_pins.nixpkgs_summary(old, new),
                         f"nixpkgs `{'a' * 12}` (2025-12-02) → `{'b' * 12}` (2025-12-03): "
                         f"https://github.com/NixOS/nixpkgs/compare/{'a' * 40}...{'b' * 40}\n")
        with tempfile.TemporaryDirectory() as temporary:
            for name, document in (("old", old), ("new", new)):
                (Path(temporary) / name).write_text(json.dumps(document))
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(bot_pins.main(["nixpkgs-summary", f"{temporary}/old", f"{temporary}/new"]), 0)
            self.assertEqual(output.getvalue(), bot_pins.nixpkgs_summary(old, new))


if __name__ == "__main__":
    unittest.main()
