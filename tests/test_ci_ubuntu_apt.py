"""Exercise the real APT source resolver offline. No sudo or package changes."""
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class UbuntuAptTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.parts = self.root / "sources.list.d"
        self.parts.mkdir()
        (self.root / "lists").mkdir()
        (self.parts / "vendor.list").write_text(
            "deb https://vendor.invalid/ubuntu resolute main\n")
        (self.root / "sources.list").write_text("# See ubuntu.sources\n")

    def resolve(self):
        return subprocess.run(
            ["bash", "-euc", """
                source tests/ci_ubuntu_apt.sh
                ci_ubuntu_apt_options "$1"
                /usr/bin/apt-get update --print-uris -o "Dir::Etc=$1" \\
                    -o "Dir::State::lists=$1/lists" "${ci_apt_opts[@]}"
            """, "apt-test", str(self.root)], cwd=ROOT,
            capture_output=True, text=True)

    def test_deb822_preserves_updates_and_security_excludes_extra_feeds(self):
        (self.parts / "ubuntu.sources").write_text(
            "Types: deb\nURIs: https://mirror.invalid/ubuntu\n"
            "Suites: resolute resolute-updates resolute-security\n"
            "Components: main universe\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n")
        (self.root / "sources.list").write_text("deb https://other.invalid/ noble main\n")
        result = self.resolve()
        self.assertEqual(result.returncode, 0, result.stderr)
        for suite in ("resolute", "resolute-updates", "resolute-security"):
            self.assertIn("mirror.invalid/ubuntu/dists/" + suite + "/InRelease", result.stdout)
        self.assertNotIn("vendor.invalid", result.stdout)
        self.assertNotIn("other.invalid", result.stdout)

    def test_legacy_list_excludes_vendor_directory(self):
        (self.root / "sources.list").write_text("deb https://mirror.invalid/ubuntu noble main\n")
        result = self.resolve()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("mirror.invalid/ubuntu/dists/noble/InRelease", result.stdout)
        self.assertNotIn("vendor.invalid", result.stdout)

    def test_missing_ubuntu_source_fails_before_update(self):
        result = self.resolve()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("CI_UBUNTU_APT_SOURCES_MISSING=yes", result.stderr)
        self.assertEqual(result.stdout, "")
