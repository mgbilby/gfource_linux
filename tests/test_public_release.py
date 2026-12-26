from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "prepare-public-release.sh"
PATCH = Path("pr/installer/0003-Add-LUKS2-image-preparation-and-migration.patch")
SCRIPT_TEXT = SCRIPT.read_text() if SCRIPT.is_file() else ""
HEADER_MATCH = re.search(r"^\s*EXPECTED_HEADER='([^']+)'", SCRIPT_TEXT, re.MULTILINE)
ORIGINAL_HEADER = HEADER_MATCH.group(1) if HEADER_MATCH else ""
REDACTED_HEADER = "From: redacted <redacted@localhost>"


@unittest.skipUnless(SCRIPT.is_file() and ORIGINAL_HEADER, "export script is not included in this snapshot")
class PublicReleaseScriptTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        self.dev = self.base / "dev"
        self.prod = self.base / "prod"
        self.dev.mkdir()
        self.prod.mkdir()
        (self.prod / ".git").mkdir()
        (self.prod / ".git" / "keep").write_text("preserved\n")

    def tearDown(self):
        self.temporary.cleanup()

    def write_patch(self, header):
        path = self.dev / PATCH
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            "From 0000000000000000000000000000000000000000 Mon Sep 17 00:00:00 2001\n"
            f"{header}\n"
            "Date: Fri, 25 Dec 2026 01:01:31 +0000\n"
            "Subject: [PATCH] Test\n"
        )
        return path

    def run_export(self):
        return subprocess.run(
            ["bash", str(SCRIPT), str(self.dev), str(self.prod), "mgbilby"],
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )

    def test_export_redacts_patch_header_without_modifying_dev(self):
        source = self.write_patch(ORIGINAL_HEADER)
        original = source.read_text()
        result = self.run_export()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("OK: No sensitive patterns found", result.stdout)
        exported = (self.prod / PATCH).read_text().splitlines()
        self.assertEqual(exported[1], REDACTED_HEADER)
        self.assertEqual(source.read_text(), original)
        self.assertEqual((self.prod / ".git" / "keep").read_text(), "preserved\n")

    def test_export_accepts_already_redacted_header(self):
        self.write_patch(REDACTED_HEADER)
        result = self.run_export()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("OK: No sensitive patterns found", result.stdout)
        exported = (self.prod / PATCH).read_text().splitlines()
        self.assertEqual(exported[1], REDACTED_HEADER)

    def test_export_rejects_unexpected_patch_header(self):
        source = self.write_patch("From: Another Author <author@example.com>")
        original = source.read_text()
        result = self.run_export()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Unexpected installer patch author header", result.stderr)
        self.assertEqual(source.read_text(), original)


if __name__ == "__main__":
    unittest.main()
