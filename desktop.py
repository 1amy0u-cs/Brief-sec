"""BriefSec offline assessment editor."""
import json
import os
from pathlib import Path
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

from briefsec import export_data, prepare, LEVELS, FIELDS
from scoring import base


def save_copy(data, path):
    """Keep original evidence in a private, exclusive project file."""
    prepare(data)
    payload = (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode()
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(payload)


class Finding(tk.Toplevel):
    def __init__(self, app, index):
        super().__init__(app.root)
        self.app, self.index = app, index
        self.old = {} if index is None else app.data["findings"][index]
        self.title("Add finding" if index is None else "Edit finding")
        self.transient(app.root)
        self.columnconfigure(0, weight=1)
        self.inputs = {}
        for i, key in enumerate(FIELDS):
            ttk.Label(self, text=key.title()).grid(row=i*2, sticky="w", padx=14, pady=(5, 0))
            box = tk.Text(self, width=64, height=1 if i < 2 else 3, wrap="word", undo=True)
            box.grid(row=i*2+1, sticky="nsew", padx=14)
            if i >= 2:
                self.rowconfigure(i*2+1, weight=1)
            box.insert("1.0", self.old.get(key, ""))
            self.inputs[key] = box
        bar = ttk.Frame(self, padding=14)
        bar.grid(row=10, sticky="ew")
        bar.columnconfigure(1, weight=1)
        self.level = tk.StringVar(value=self.old.get("severity", "Medium").title())
        self.vector = tk.StringVar(value=self.old.get("cvss", ""))
        ttk.Label(bar, text="Severity").grid(row=0, column=0, sticky="w")
        ttk.Label(bar, text="CVSS 3.1 Base vector (optional)").grid(row=0, column=1, sticky="w")
        menu = ttk.Combobox(bar, values=LEVELS, textvariable=self.level, width=10, state="readonly")
        menu.grid(row=1, column=0, padx=(0, 8))
        ttk.Entry(bar, textvariable=self.vector).grid(row=1, column=1, sticky="ew")
        self.status = ttk.Label(bar)
        self.status.grid(row=2, column=0, columnspan=2, sticky="w", pady=5)

        def preview(*_):
            vector = self.vector.get().strip()
            menu.configure(state="disabled" if vector else "readonly")
            try:
                text = "CVSS %.1f · %s" % base(vector) if vector else "Manual severity"
            except ValueError as error:
                text = str(error)
            self.status.configure(text=text)

        self.vector.trace_add("write", preview)
        preview()
        ttk.Button(bar, text="Cancel", command=self.cancel).grid(row=3, column=0)
        ttk.Button(bar, text="Apply finding", command=self.apply).grid(row=3, column=1, sticky="e")
        self.initial = self.values()
        self.protocol("WM_DELETE_WINDOW", self.cancel)
        self.grab_set()
        self.inputs["title"].focus_set()

    def values(self):
        row = {**self.old, **{k: box.get("1.0", "end-1c") for k, box in self.inputs.items()}}
        row.pop("severity", None)
        row.pop("cvss", None)
        if self.vector.get().strip():
            row["cvss"] = self.vector.get().strip()
        else:
            row["severity"] = self.level.get()
        return row

    def cancel(self):
        if self.values() == self.initial or messagebox.askyesno(
                "Discard changes?", "Discard changes to this finding?", parent=self):
            self.destroy()

    def apply(self):
        row = self.values()
        try:
            prepare({"project": "-", "scope": "-", "findings": [row]})
        except ValueError as error:
            messagebox.showerror("Check finding", str(error), parent=self)
            return
        rows = self.app.data["findings"]
        if self.index is None:
            rows.append(row)
        else:
            rows[self.index] = row
        self.app.refresh()
        self.destroy()


class Editor:
    def __init__(self, root):
        self.root = root
        root.title("BriefSec · Assessment editor")
        root.minsize(620, 400)
        root.protocol("WM_DELETE_WINDOW", self.close)
        frame = ttk.Frame(root, padding=18)
        frame.pack(fill="both", expand=True)
        top = ttk.Frame(frame)
        top.pack(fill="x")
        ttk.Label(top, text="BriefSec", font=("Helvetica", 18, "bold")).pack(side="left")
        for label, action in [("Save copy…", self.save), ("Open…", self.open), ("New", self.new)]:
            ttk.Button(top, text=label, command=action).pack(side="right", padx=2)
        self.fields = {}
        for key in ("project", "scope"):
            ttk.Label(frame, text=key.title()).pack(anchor="w", pady=(6, 0))
            entry = tk.Text(frame, height=1 if key == "project" else 2, wrap="word", undo=True)
            entry.pack(fill="x")
            self.fields[key] = entry
        bar = ttk.Frame(frame, padding=(0, 10))
        bar.pack(fill="x")
        self.count = ttk.Label(bar)
        self.count.pack(side="left")
        for label, action in [("Delete", self.delete), ("Edit", self.edit),
                              ("Add finding", lambda: Finding(self, None))]:
            ttk.Button(bar, text=label, command=action).pack(side="right", padx=2)
        self.tree = ttk.Treeview(frame, columns=("Severity", "Title", "Asset"),
                                 show="headings", height=9, selectmode="browse")
        for name, width in [("Severity", 110), ("Title", 320), ("Asset", 190)]:
            self.tree.heading(name, text=name, anchor="w")
            self.tree.column(name, width=width)
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<Double-1>", lambda event: self.edit())
        bottom = ttk.Frame(frame, padding=(0, 12))
        bottom.pack(fill="x")
        self.mode = tk.StringVar(value="Technical")
        self.kind = tk.StringVar(value="HTML")
        for var, choices, width in [(self.mode, ("Technical", "Without evidence", "Executive"), 20),
                                    (self.kind, ("HTML", "DOCX"), 9)]:
            ttk.Combobox(bottom, values=choices, textvariable=var, width=width,
                         state="readonly").pack(side="left", padx=(0, 8))
        ttk.Button(bottom, text="Export report…", command=self.export).pack(side="right")
        self.note = ttk.Label(frame, text="Project JSON contains raw evidence. Save privately.")
        self.note.pack(anchor="w")
        self.load({"project": "", "scope": "", "findings": []})

    def current(self):
        return {**self.data, **{k: v.get("1.0", "end-1c") for k, v in self.fields.items()}}

    def load(self, data):
        self.data = data
        for key, box in self.fields.items():
            box.delete("1.0", "end")
            box.insert("1.0", data[key])
            box.edit_reset()
        self.refresh()
        self.saved = json.dumps(self.current())
        self.note.configure(text="Project JSON contains raw evidence. Save privately.")

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        rows = self.data["findings"]
        for i, row in enumerate(rows):
            level = "%.1f %s" % base(row["cvss"].strip()) if "cvss" in row else row["severity"]
            self.tree.insert("", "end", iid=str(i), values=(level, row["title"], row["asset"]))
        self.count.configure(text=f"{len(rows)} findings")

    def edit(self):
        if self.tree.selection():
            Finding(self, int(self.tree.selection()[0]))

    def delete(self):
        if self.tree.selection() and messagebox.askyesno("Delete finding?", "Remove the selected finding? Later IDs will shift."):
            del self.data["findings"][int(self.tree.selection()[0])]
            self.refresh()

    def discard(self):
        return json.dumps(self.current()) == self.saved or messagebox.askyesno(
            "Unsaved project", "Discard unsaved changes? Exporting a report does not save the project.")

    def close(self):
        if self.discard():
            self.root.destroy()

    def new(self):
        if self.discard():
            self.load({"project": "", "scope": "", "findings": []})

    def open(self):
        path = filedialog.askopenfilename(filetypes=[("Assessment", "*.json")])
        if path and self.discard():
            try:
                data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
                prepare(data)
                self.load(data)
            except (ValueError, OSError) as error:
                messagebox.showerror("Cannot open project", str(error))

    def save(self):
        self.write("json")

    def export(self):
        self.write(self.kind.get().lower())

    def write(self, kind):
        data = self.current()
        try:
            prepare(data)
            path = filedialog.asksaveasfilename(defaultextension="." + kind, confirmoverwrite=False,
                                                filetypes=[(kind.upper(), "*." + kind)])
            if not path:
                return
            if Path(path).suffix.lower() != "." + kind:
                raise ValueError("Expected a ." + kind + " filename")
            if kind == "json":
                save_copy(data, path)
                self.saved = json.dumps(data)
            else:
                export_data(data, path, self.mode.get() == "Without evidence",
                            "executive" if self.mode.get() == "Executive" else "technical")
            self.note.configure(text="Saved " + Path(path).name)
        except FileExistsError:
            messagebox.showerror("File exists", "Choose a new filename.")
        except (OSError, ValueError) as error:
            messagebox.showerror("Cannot save", str(error))


def build(root):
    return Editor(root)


if __name__ == "__main__":
    window = tk.Tk()
    build(window)
    window.mainloop()
