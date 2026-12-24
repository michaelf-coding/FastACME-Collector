"""Tests for update_manifest.py. Run with: python3 -m unittest discover -s .github/scripts"""
import datetime
import json
import os
import tempfile
import unittest

import update_manifest as target

POLICY = {"security": False, "oneClick": True, "rollbackSafe": True, "minUpdateFrom": "1.3.0", "requires": {}}
NOW = datetime.datetime(2027, 1, 20, 12, 0, 0, tzinfo=datetime.timezone.utc)
FASTACME = [f"FastACME.v2.9.0.{rid}.{kind}.zip" for rid in target.RIDS for kind in ("pluggable", "trimmed")]
COLLECTOR = ["FastACME-Collector.v1.4.0.linux-x64.tar.gz", "FastACME-Collector.v1.4.0.win-x64.zip"]


class UpdateManifestTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = os.path.join(folder.name, "release")
        os.mkdir(self.folder)
        self.policy = os.path.join(folder.name, "policy.json")
        self.write_policy({})

    def write_policy(self, changes):
        with open(self.policy, "w", encoding="utf-8") as stream:
            json.dump({**POLICY, **changes}, stream)

    def add(self, names):
        for name in names:
            with open(os.path.join(self.folder, name), "w", encoding="utf-8") as stream:
                stream.write(name)

    def build(self, product="fastacme-collector", version="1.4.0"):
        return target.build(product, version, self.folder, self.policy, NOW)

    def test_collector(self):
        packages = ["fastacme-collector_1.4.0_amd64.deb", "FastACME-Collector.v1.4.0.win-x64-setup.exe"]
        self.add(COLLECTOR + packages + ["SHA256SUMS.txt"])
        manifest = self.build()
        self.assertEqual(manifest["published"], "2027-01-20T12:00:00Z")
        self.assertEqual(manifest["notes"], "https://github.com/michaelf-coding/FastACME-Collector/releases/tag/v1.4.0")
        self.assertEqual({f["name"]: f["kind"] for f in manifest["files"]},
                         dict(zip(COLLECTOR + packages, ["archive", "archive", "deb", "installer"])))

    def test_fastacme(self):
        self.add(FASTACME + ["plugin.validation.dns.route53.v2.9.0.zip", "FastACME.2.9.0.nupkg", "SHA256SUMS.txt",
                             "FastACME.v2.9.0.win-x64-setup.exe", "FastACME.v2.9.0.win-arm64-setup.exe"])
        files = self.build("fastacme", "2.9.0")["files"]
        self.assertEqual(len(files), len(FASTACME) + 1)
        plugin = next(f for f in files if f["kind"] == "plugin")
        self.assertEqual(plugin["plugin"], "plugin.validation.dns.route53")
        self.assertEqual(plugin["size"], len(plugin["name"]))
        self.assertRegex(plugin["sha256"], "^[0-9a-f]{64}$")

    def test_rejects_unexpected_and_missing_files(self):
        self.add(COLLECTOR[:1])
        with self.assertRaisesRegex(target.ManifestError, "Missing"):
            self.build()
        self.add(COLLECTOR[1:] + ["FastACME-Collector.v1.3.0.win-x64.zip"])
        with self.assertRaisesRegex(target.ManifestError, "Unexpected"):
            self.build()

    def test_rejects_invalid_policies(self):
        self.add(COLLECTOR)
        for changes in ({"extra": 1}, {"security": "no"}, {"minUpdateFrom": "1.4.0"}, {"minUpdateFrom": "1.3"},
                        {"requires": {"other": "1.0.0"}}, {"requires": {"fastacme": "2"}}):
            with self.subTest(changes):
                self.write_policy(changes)
                with self.assertRaises(target.ManifestError):
                    self.build()

    def test_collector_upgrade_requires_a_supported_rollback(self):
        self.add([name.replace("1.4.0", "1.5.0") for name in COLLECTOR])
        self.write_policy({"minUpdateFrom": "1.3.0"})
        with self.assertRaisesRegex(target.ManifestError, "1.4.0"):
            self.build(version="1.5.0")
        self.write_policy({"minUpdateFrom": "1.4.0", "oneClick": True, "rollbackSafe": False})
        with self.assertRaisesRegex(target.ManifestError, "rollbackSafe"):
            self.build(version="1.5.0")
        for enabled in (False, True):
            self.write_policy({"minUpdateFrom": "1.4.0", "oneClick": enabled, "rollbackSafe": enabled})
            manifest = self.build(version="1.5.0")
            self.assertEqual(manifest["oneClick"], enabled)
            self.assertEqual(manifest["rollbackSafe"], enabled)

    def test_client_can_offer_an_update_with_a_rollback_warning(self):
        self.add([name.replace("2.9.0", "2.9.1") for name in FASTACME])
        self.write_policy({"minUpdateFrom": "2.9.0", "oneClick": True, "rollbackSafe": False})
        manifest = self.build("fastacme", "2.9.1")
        self.assertTrue(manifest["oneClick"])
        self.assertFalse(manifest["rollbackSafe"])

    def test_rejects_prereleases(self):
        with self.assertRaisesRegex(target.ManifestError, "stable"):
            self.build(version="1.4.0-rc.1")


if __name__ == "__main__":
    unittest.main()
