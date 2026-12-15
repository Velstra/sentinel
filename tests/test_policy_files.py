"""Repository policy files agree with each other and with the DCO workflow.

The DCO workflow reads commit metadata from untrusted pull requests. These
tests pin the properties that keep that safe (pull_request with a read-only
token, no pull request data in shell source, one pinned action), and the
facts the policy documents state about each other.
"""
from pathlib import Path
import hashlib
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
# sha256 of the verbatim DCO 1.1 text from https://developercertificate.org/
DCO_SHA256 = "f7ac75b443f4ca16b503241344b41aeff9503b0c30bedc2b119551d83cb0fa90"


def read(name):
    return (ROOT / name).read_text(encoding="utf-8")


class DcoWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.workflow = read(".github/workflows/dco.yml")

    def test_runs_on_pull_request_never_with_a_write_token(self):
        self.assertRegex(self.workflow, r"(?m)^on:\n  pull_request:\s*$")
        self.assertNotIn("pull_request_target", self.workflow)
        self.assertNotIn("issue_comment", self.workflow)
        self.assertNotIn("secrets.", self.workflow)

    def test_permissions_are_read_only(self):
        self.assertRegex(self.workflow, r"(?m)^permissions:\n  contents: read\n\n")
        self.assertEqual(len(re.findall(r"(?m)^\s*permissions:", self.workflow)), 1)
        self.assertNotRegex(self.workflow, r":\s*write\b")

    def test_only_checkout_is_used_pinned_to_a_full_commit(self):
        uses = re.findall(r"^\s*-?\s*uses:\s*(\S+)", self.workflow, re.MULTILINE)
        self.assertEqual(len(uses), 1, uses)
        self.assertRegex(uses[0], r"^actions/checkout@[0-9a-f]{40}$")
        self.assertIn("persist-credentials: false", self.workflow)
        self.assertIn("fetch-depth: 0", self.workflow)

    def test_the_check_is_named_dco_and_bounded(self):
        self.assertRegex(self.workflow, r"(?m)^  dco:\n    name: DCO$")
        self.assertRegex(self.workflow, r"(?m)^    timeout-minutes: \d+$")

    def test_same_repository_branches_maintainers_and_bots_are_skipped(self):
        condition = re.search(r"(?ms)^    if: >-\n(.*?)^    runs-on:", self.workflow).group(1)
        # Only a branch of this repository proves write access; the event's
        # author_association says CONTRIBUTOR for private org members.
        self.assertIn("github.event.pull_request.head.repo.full_name != github.repository", condition)
        for association in ("OWNER", "MEMBER", "COLLABORATOR"):
            self.assertIn(f'"{association}"', condition)
        self.assertIn("github.event.pull_request.author_association", condition)
        self.assertIn("github.event.pull_request.user.type != 'Bot'", condition)

    def test_pull_request_data_reaches_the_shell_only_through_env(self):
        run = re.search(r"(?ms)^        run: \|\n(.*)", self.workflow).group(1)
        self.assertNotIn("${{", run)
        self.assertNotRegex(run, r"\beval\b")
        self.assertIn("BASE: ${{ github.event.pull_request.base.sha }}", self.workflow)
        self.assertIn("HEAD: ${{ github.event.pull_request.head.sha }}", self.workflow)

    def test_every_non_merge_commit_needs_its_authors_sign_off(self):
        self.assertIn('git rev-list --no-merges "$BASE..$HEAD"', self.workflow)
        self.assertIn("%an <%ae>", self.workflow)
        self.assertIn("trailers:key=Signed-off-by", self.workflow)
        self.assertIn('grep -qxF -e "$author"', self.workflow)
        self.assertIn("git rebase --signoff", self.workflow)


class PolicyDocumentTests(unittest.TestCase):
    def test_dco_is_the_verbatim_dco_1_1(self):
        text = read("DCO")
        self.assertEqual(hashlib.sha256(text.encode("utf-8")).hexdigest(), DCO_SHA256)

    def test_no_cla_remains(self):
        self.assertFalse((ROOT / "CLA.md").exists())
        self.assertFalse((ROOT / ".github/workflows/cla.yml").exists())

    def test_contributing_explains_the_sign_off(self):
        contributing = read("CONTRIBUTING.md")
        for required in ("## Developer Certificate of Origin", "](DCO)", "git commit -s",
                         "git rebase --signoff", "AGPL-3.0-or-later", "You keep the copyright"):
            self.assertIn(required, contributing)
        for forbidden in ("CLA.md", "cla-signatures", "outside contributors are", "commercial"):
            self.assertNotIn(forbidden, contributing)

    def test_pull_request_template_asks_for_the_sign_off(self):
        template = read(".github/pull_request_template.md")
        self.assertIn("- [ ] Commits are signed off (`git commit -s`, DCO).", template)
        self.assertNotIn("CLA", template)

    def test_security_policy_lists_supported_versions(self):
        security = read("SECURITY.md")
        rows = dict(re.findall(r"^\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|$", security, re.MULTILINE))
        self.assertTrue(rows.get("1.0.x", "").startswith("Yes"), rows)
        self.assertTrue(rows.get("< 1.0", "").startswith("No"), rows)
        for required in ("security/advisories/new", "https://www.velstra.cloud/security",
                         "24 hours", "no conformity assessment"):
            self.assertIn(required, security)

    def test_support_points_to_community_and_paid_support(self):
        support = read("SUPPORT.md")
        for required in ("https://www.velstra.cloud/pricing", "https://www.velstra.cloud/support",
                         "SECURITY.md", "github.com/Velstra/sentinel/issues"):
            self.assertIn(required, support)


if __name__ == "__main__":
    unittest.main()
