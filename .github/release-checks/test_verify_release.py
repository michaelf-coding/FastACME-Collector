"""A tagged checkout, a matching workflow ref and a supported stable train are required."""
import unittest
from pathlib import Path

from verify_release import verify


class ReleaseTests(unittest.TestCase):
    POLICY = "| 2.9.x | Yes |\n| 2.8.x | Yes |\n| 2.7.x | No |"

    def test_matching_tag(self):
        verify("v2.9.0", "refs/tags/v2.9.0", self.POLICY)

    def test_rejects_branch_and_other_tags(self):
        for ref in ("refs/heads/main", "refs/heads/v2.9.0", "refs/tags/v2.8.0", ""):
            with self.subTest(ref=ref), self.assertRaisesRegex(ValueError, "refs/tags/v2.9.0"):
                verify("v2.9.0", ref, self.POLICY)

    def test_invalid_tag(self):
        for tag in ("2.9.0", "v2x9x0", "v2.9", "v2.9.0-", "v2.9.0/other"):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                verify(tag, "refs/tags/" + tag, self.POLICY)

    def test_stable_train_must_be_explicitly_supported(self):
        for version in ("2.7.1", "2.10.0"):
            with self.subTest(version=version), self.assertRaisesRegex(ValueError, "SECURITY.md"):
                verify("v" + version, "refs/tags/v" + version, self.POLICY)

    def test_prerelease_does_not_claim_stable_support(self):
        verify("v2.10.0-rc.1", "refs/tags/v2.10.0-rc.1", self.POLICY)

    def test_supported_release_notes(self):
        root = Path(__file__).resolve().parents[2]
        policy = (root / "SECURITY.md").read_text(encoding="utf-8")
        version = max(tuple(map(int, notes.stem.split(".")))
                      for notes in (root / "docs/release-notes").glob("*.json")
                      if all(n.isdecimal() for n in notes.stem.split(".")))
        tag = "v" + ".".join(map(str, version))
        verify(tag, "refs/tags/" + tag, policy)
