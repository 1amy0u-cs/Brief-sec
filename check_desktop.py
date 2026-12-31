"""Run with xvfb-run -a python check_desktop.py on headless Linux."""
import json
import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from unittest.mock import patch

from desktop import Editor, Finding


class Workflow(unittest.TestCase):
    def test_roundtrip(self):
        root = tk.Tk()
        self.addCleanup(root.destroy)
        app = Editor(root)
        root.update()
        for key, box in app.fields.items():
            box.insert("1.0", key.title())
        dialog = Finding(app, None)
        root.update()
        for key, box in dialog.inputs.items():
            box.insert("1.0", "Пример " + key)
        dialog.vector.set("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N")
        self.assertIn("7.1", dialog.status.cget("text"))
        dialog.apply()
        edit = Finding(app, 0)
        edit.inputs["title"].insert("end", " edited")
        edit.apply()
        self.assertEqual(len(app.tree.get_children()), 1)
        with patch("desktop.messagebox.askyesno", return_value=False):
            app.new()
            self.assertEqual(len(app.current()["findings"]), 1)
        with tempfile.TemporaryDirectory() as folder:
            project = Path(folder) / "private.json"
            html = Path(folder) / "report.html"
            with patch("desktop.filedialog.asksaveasfilename", return_value=str(project)):
                app.save()
            saved = json.loads(project.read_text(encoding="utf-8"))
            self.assertEqual(saved, app.current())
            app.new()
            with patch("desktop.filedialog.askopenfilename", return_value=str(project)):
                app.open()
            self.assertEqual(saved, app.current())
            app.mode.set("Executive")
            with patch("desktop.filedialog.asksaveasfilename", return_value=str(html)):
                app.export()
            text = html.read_text(encoding="utf-8")
            self.assertIn("Пример title edited", text)
            self.assertNotIn("Пример evidence", text)
            app.tree.selection_set("0")
            with patch("desktop.messagebox.askyesno", return_value=True):
                app.delete()
            self.assertEqual(app.current()["findings"], [])


if __name__ == "__main__":
    with patch("desktop.messagebox.showerror", side_effect=AssertionError("Unexpected UI error")):
        unittest.main()
