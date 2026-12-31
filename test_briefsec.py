import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from briefsec import report, redact


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(Path("example.json").read_text(encoding="utf8"))
        self.row = self.data["findings"][0]

    def test_order(self):
        page = report(self.data)
        self.assertLess(page.index("F-002"), page.index("F-001"))
        self.assertIn("High<b>1", page)

    def test_escape(self):
        self.row["title"] = "<script>Привет</script>"
        page = report(self.data)
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;Привет", page)

    def test_headers(self):
        self.assertNotIn("synthetic-only", report(self.data))
        self.assertEqual(redact("Cookie: abc"), "Cookie: [REDACTED]")

    def test_query(self):
        self.assertEqual(redact("?token=abc&x=2"), "?token=[REDACTED]&x=2")

    def test_summary(self):
        self.assertNotIn("X-Build", report(self.data, True))

    def test_invalid(self):
        self.row["severity"] = "urgent"
        with self.assertRaisesRegex(ValueError, "Finding 1"):
            report(self.data)

    def test_empty(self):
        self.data["findings"] = []
        self.assertIn("0 findings", report(self.data))

    def test_existing(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "old.html"
            path.write_text("original")
            run = subprocess.run([sys.executable, "briefsec.py", "example.json", path],
                                 capture_output=True)
            self.assertNotEqual(run.returncode, 0)
            self.assertEqual(path.read_text(), "original")

    def test_executive(self):
        page = report(self.data, template="executive")
        for value in ("X-Build", "Public home page", "CVSS:3.1", "Team Blue"):
            self.assertNotIn(value, page)
        self.assertIn("Recommended action", page)

    def test_conflict(self):
        self.data["findings"][1]["severity"] = "Low"
        with self.assertRaisesRegex(ValueError, "conflicts"):
            report(self.data)

    def test_vectors(self):
        from scoring import base
        for suffix, expected in [
            ("PR:N/UI:N/S:U/C:H/I:H/A:H", (9.8, "Critical")),
            ("PR:L/UI:R/S:C/C:L/I:L/A:N", (5.4, "Medium")),
            ("PR:N/UI:N/S:C/C:N/I:N/A:N", (0, "Info")),
            ("PR:L/UI:N/S:U/C:H/I:L/A:N", (7.1, "High")),
        ]:
            self.assertEqual(base("CVSS:3.1/AV:N/AC:L/" + suffix), expected)

    def test_bad_vectors(self):
        from scoring import base
        for suffix in ("", "C:H/I:N/C:N", "C:H/I:N/A:X", "C:H/I:N/A:H/E:F"):
            with self.assertRaises(ValueError):
                base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/" + suffix)
