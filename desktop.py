"""Offline desktop report exporter. Run with python3 desktop.py."""
import json
from pathlib import Path
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

from briefsec import export, prepare


def build(root):
    root.title("BriefSec · Offline reports")
    panel = ttk.Frame(root, padding=24)
    panel.grid(sticky="nsew")
    root.columnconfigure(0, weight=1)
    panel.columnconfigure(0, weight=1)
    source = tk.StringVar()
    info = tk.StringVar(value="Select an assessment JSON file to begin.")
    audience = tk.StringVar(value="technical")
    kind = tk.StringVar(value="html")
    omit = tk.BooleanVar()
    ttk.Label(panel, text="BriefSec", font=("Helvetica", 21, "bold")).grid(sticky="w")
    ttk.Label(panel, textvariable=info, wraplength=460).grid(sticky="w", pady=12)

    def select():
        path = filedialog.askopenfilename(filetypes=[("Assessment", "*.json")])
        if not path:
            return
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
            _, _, counts, cards = prepare(data)
        except (OSError, ValueError) as error:
            source.set("")
            save.state(["disabled"])
            info.set("Choose a valid assessment.")
            messagebox.showerror("Cannot load assessment", str(error))
            return
        source.set(path)
        save.state(["!disabled"])
        info.set(f"{Path(path).name} · {len(cards)} findings\n" +
                 "   ".join(f"{k} {v}" for k, v in counts.items()))

    def write():
        ext = "." + kind.get()
        path = filedialog.asksaveasfilename(defaultextension=ext,
                    initialfile=audience.get() + ext, confirmoverwrite=False,
                    filetypes=[(kind.get().upper(), "*" + ext)])
        if not path:
            return
        try:
            if Path(path).suffix.lower() != ext:
                raise ValueError("Choose a new filename ending in " + ext)
            export(source.get(), path, omit.get(), audience.get())
        except FileExistsError:
            messagebox.showerror("File exists", "Choose a different filename.")
        except (OSError, ValueError) as error:
            messagebox.showerror("Export failed", str(error))
        else:
            messagebox.showinfo("Report saved", path)

    ttk.Button(panel, text="Open JSON…", command=select).grid(sticky="w")
    for label, var, values in [("Audience", audience, ("technical", "executive")),
                                ("Format", kind, ("html", "docx"))]:
        group = ttk.LabelFrame(panel, text=label, padding=10)
        group.grid(sticky="ew", pady=8)
        for val in values:
            ttk.Radiobutton(group, text=val.upper() if var is kind else val.title(),
                            variable=var, value=val).pack(side="left", padx=8)
    check = ttk.Checkbutton(panel, text="Omit evidence from technical report", variable=omit)
    check.grid(sticky="w")
    audience.trace_add("write", lambda *_: check.state(
        ["disabled" if audience.get() == "executive" else "!disabled"]))
    ttk.Label(panel, text="Executive reports omit assets, ratings and evidence.\nReview all remaining text before sharing.").grid(sticky="w", pady=12)
    save = ttk.Button(panel, text="Export report…", command=write, state="disabled")
    save.grid(sticky="ew")


if __name__ == "__main__":
    window = tk.Tk()
    build(window)
    window.mainloop()
