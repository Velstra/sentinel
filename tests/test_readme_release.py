import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import readme_release  # noqa: E402

README = """# Sentinel

## Release status

Sentinel 1.0.1 is the current release; the signed `v1.0.1` tag identifies it. Read the [1.0.1 release notes](docs/src/release-notes-1.0.1.md) before upgrading. Coming from before 1.0.0, read the [1.0.0 release notes](docs/src/release-notes-1.0.0.md) first.
"""


def tree(temp, version, readme=README, notes=("1.0.1",)):
    root = Path(temp)
    (root / "Cargo.toml").write_text(f'[workspace.package]\nversion = "{version}"\n')
    (root / "README.md").write_text(readme)
    (root / "docs" / "src").mkdir(parents=True)
    for note in notes:
        (root / "docs" / "src" / f"release-notes-{note}.md").write_text("# notes\n")
    return root


class RewriteTest(unittest.TestCase):
    def test_stable_version_replaces_the_current_release_sentence(self):
        new = readme_release.rewrite(README, "1.0.2")
        self.assertEqual(readme_release.current_release(new), "1.0.2")
        self.assertIn("[1.0.2 release notes](docs/src/release-notes-1.0.2.md)", new)
        self.assertIn("[1.0.0 release notes](docs/src/release-notes-1.0.0.md)", new)

    def test_release_candidate_leaves_the_readme_alone(self):
        self.assertEqual(readme_release.rewrite(README, "1.1.0-rc.1"), README)

    def test_rewrite_is_idempotent(self):
        once = readme_release.rewrite(README, "1.0.2")
        self.assertEqual(readme_release.rewrite(once, "1.0.2"), once)

    def test_refuses_a_malformed_version(self):
        with self.assertRaises(ValueError):
            readme_release.rewrite(README, "v1.0.2")

    def test_refuses_a_readme_without_the_sentence(self):
        with self.assertRaises(ValueError):
            readme_release.rewrite("# Sentinel\n", "1.0.2")


class CheckTest(unittest.TestCase):
    def test_matching_readme_passes(self):
        with tempfile.TemporaryDirectory() as temp:
            self.assertEqual(readme_release.check(tree(temp, "1.0.1")), [])

    def test_stale_readme_fails(self):
        with tempfile.TemporaryDirectory() as temp:
            problems = readme_release.check(tree(temp, "1.0.2", notes=("1.0.1", "1.0.2")))
        self.assertEqual(len(problems), 1)
        self.assertIn("names 1.0.1", problems[0])

    def test_release_candidate_keeps_the_last_stable_release(self):
        with tempfile.TemporaryDirectory() as temp:
            self.assertEqual(readme_release.check(tree(temp, "1.1.0-rc.1")), [])

    def test_missing_release_notes_fail(self):
        with tempfile.TemporaryDirectory() as temp:
            problems = readme_release.check(tree(temp, "1.0.1", notes=()))
        self.assertIn("does not exist", problems[0])

    def test_this_repository_names_its_own_version(self):
        self.assertEqual(readme_release.check(ROOT), [])


if __name__ == "__main__":
    unittest.main()
