"""Editable Word output from the same audience-filtered fields as HTML."""
from io import BytesIO


def render(prepared, template, summary):
    try:
        from docx import Document
        from docx.shared import Pt, RGBColor, Inches
    except ImportError as exc:
        raise ValueError("Install Word support with python -m pip install -r requirements-word.txt") from exc
    title, scope, counts, cards = prepared
    doc = Document()
    doc.core_properties.author = "BriefSec"
    doc.core_properties.comments = ""
    section = doc.sections[0]
    section.left_margin = section.right_margin = Inches(.8)
    section.top_margin = section.bottom_margin = Inches(.85)
    section.header.paragraphs[0].text = f"BRIEFSEC     /     {template.upper()} ASSESSMENT"
    section.footer.paragraphs[0].text = "Evidence omitted" if summary or template == "executive" else "Includes evidence"
    normal = doc.styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(11)
    normal.font.color.rgb = RGBColor.from_string("152A40")
    doc.add_heading(title, 0)
    doc.add_paragraph(scope)
    colors = {"Critical": "962540", "High": "BC4833", "Medium": "966100",
              "Low": "2268A0", "Info": "536579"}
    table = doc.add_table(rows=1, cols=5)
    for cell, (level, color) in zip(table.rows[0].cells, colors.items()):
        run = cell.paragraphs[0].add_run(f"{level}  {counts[level]}")
        run.bold = True
        run.font.color.rgb = RGBColor.from_string(color)
    for _, i, level, name, fields in cards:
        heading = doc.add_heading(f"F-{i:03}   {level}   /   {name}", 1)
        heading.runs[0].font.size = Pt(15)
        for label, value in fields.items():
            p = doc.add_paragraph()
            p.add_run(label + "\n").bold = True
            run = p.add_run(value)
            if label in ("Evidence", "Rating"):
                run.font.name = "Consolas"
                run.font.size = Pt(9)
    buf = BytesIO()
    doc.save(buf)
    return buf.getvalue()
