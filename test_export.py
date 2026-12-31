import json
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

from briefsec import export, report

try:
    from docx import Document
except ImportError:
    Document = None


class ExportTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.target = Path(folder.name) / "demo.docx"

    def test_unknown_extension(self):
        with self.assertRaises(ValueError):
            export("example.json", self.target.with_suffix(".txt"))

    def test_invalid_audience(self):
        with self.assertRaises(ValueError):
            report(json.loads(Path("example.json").read_text(encoding="utf8")), template="typo")

    def test_control_character(self):
        data = json.loads(Path("example.json").read_text(encoding="utf8"))
        data["scope"] = "hello\x00"
        with self.assertRaises(ValueError):
            report(data)

    @unittest.skipUnless(Document, "Optional Word support")
    def test_word(self):
        export("example.json", self.target)
        doc = Document(self.target)
        body = "\n".join(p.text for p in doc.paragraphs)
        self.assertIn("CVSS 7.1", body)
        self.assertIn("[REDACTED]", body)
        self.assertIn("Team Blue", body)
        self.assertLess(body.index("F-002"), body.index("F-001"))
        with ZipFile(self.target) as z:
            for name in z.namelist():
                self.assertNotIn(b"synthetic-only", z.read(name))
        with self.assertRaises(FileExistsError):
            export("example.json", self.target)

    @unittest.skipUnless(Document, "Optional Word support")
    def test_word_omissions(self):
        for audience in ("technical", "executive"):
            path = self.target.with_name(audience + ".docx")
            export("example.json", path, summary=audience == "technical", template=audience)
            with ZipFile(path) as z:
                xml = z.read("word/document.xml")
                self.assertNotIn(b"Team Blue", xml)
                self.assertNotIn(b"X-Build", xml)
                self.assertIn(b"cross-team regression", xml)
                for value in (b"CVSS:3.1", b"Document preview"):
                    self.assertEqual(value in xml, audience == "technical")
