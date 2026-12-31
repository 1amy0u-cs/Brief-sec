"""BriefSec 0.4.0 — offline assessment reporting."""
from scoring import base
import argparse
import json
import re
from collections import Counter
from html import escape
from pathlib import Path

LEVELS = ("Critical", "High", "Medium", "Low", "Info")
FIELDS = ("title", "asset", "impact", "evidence", "remediation")
HEAD = """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
<title>Security assessment</title><style>
body{max-width:860px;margin:auto;padding:5%;font:16px/1.55 system-ui;color:#152a40}
header{background:#102941;color:white;border-radius:12px;padding:28px}
small,h3{font:bold 12px monospace;text-transform:uppercase;letter-spacing:1px;color:#087362}
header small{color:#88e5c7}h1,h2,p{margin:8px 0}h1{line-height:1.2}
nav{display:flex;gap:8px;flex-wrap:wrap;margin:24px 0}
div{flex:1;border-top:4px solid;padding:10px;background:#f4f7fa}
b{display:block;font-size:26px}article{border-top:1px solid #bbcbd8;padding:22px 0}
pre{background:#edf3f7;padding:16px;font-size:14px;white-space:pre-wrap}
p{white-space:pre-wrap}body{overflow-wrap:anywhere}h3{margin:18px 0 4px}
@media print{body{padding:0;font-size:11pt}article{break-inside:avoid}header{background:white;color:black}header small{color:#087362}button{display:none}}
</style><body>"""


def field(obj, key):
    value = obj.get(key) if isinstance(obj, dict) else None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Missing or invalid {key}")
    return value.strip()


def redact(value):
    value = re.sub(r"(?im)^([ \t]*(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*:)[^\r\n]*",
                   r"\1 [REDACTED]", value)
    return re.sub(r"(?i)([?&](?:token|access_token|api_key|password)=)[^&\s]*",
                  r"\1[REDACTED]", value)


def prepare(data, summary=False, template="technical"):
    def clean(value):
        if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]", value):
            raise ValueError("Unsupported control character")
        return redact(value)

    if template not in ("technical", "executive"):
        raise ValueError("Unknown template")
    title = clean(field(data, "project"))
    scope = clean(field(data, "scope"))
    rows = data.get("findings")
    if not isinstance(rows, list):
        raise ValueError("findings must be an array")
    counts = Counter()
    cards = []
    for i, row in enumerate(rows, 1):
        try:
            rating = ""
            if isinstance(row, dict) and "cvss" in row:
                vector = field(row, "cvss")
                score, level = base(vector)
                if "severity" in row and field(row, "severity").title() != level:
                    raise ValueError("Severity conflicts with CVSS")
                rating = f"CVSS {score:.1f} · {vector}"
            else:
                level = field(row, "severity").title()
            if level not in LEVELS:
                raise ValueError("Unknown severity")
            name, asset, impact, evidence, fix = [clean(field(row, k)) for k in FIELDS]
        except ValueError as error:
            raise ValueError(f"Finding {i}: {error}") from error
        counts[level] += 1
        sections = {}
        if template == "technical":
            sections["Asset"] = asset
            if rating:
                sections["Rating"] = rating
        sections["Impact"] = impact
        if not summary and template == "technical":
            sections["Evidence"] = evidence
        sections["Recommended action" if template == "executive" else "Remediation"] = fix
        cards.append((LEVELS.index(level), i, level, name, sections))
    return title, scope, counts, sorted(cards)


def report(data, summary=False, template="technical"):
    title, scope, counts, findings = prepare(data, summary, template)
    title, scope = escape(title), escape(scope)
    cards = []
    for _, i, level, name, sections in findings:
        card = f"<article><small>F-{i:03} / {level}</small><h2>{escape(name)}</h2>"
        for label, value in sections.items():
            tag = "pre" if label == "Evidence" else "p"
            card += f"<h3>{label}</h3><{tag}>{escape(value)}</{tag}>"
        cards.append(card + "</article>")
    colors = ("#962540", "#bc4833", "#966100", "#2268a0", "#536579")
    stats = "".join(f'<div style="color:{color}">{level}<b>{counts[level]}</b></div>'
                    for level, color in zip(LEVELS, colors))
    summary = summary or template == "executive"
    mode = "Evidence omitted" if summary else "Includes evidence"
    return (HEAD + f"<header><small>BriefSec / {template.title()} assessment</small><h1>{title}</h1>"
            f"<p>{scope}</p></header><nav>{stats}</nav><p>{len(cards)} findings · {mode}</p>"
            + "".join(cards) + "</body></html>")


def export(source, output, summary=False, template="technical"):
    data = json.loads(Path(source).read_text(encoding="utf-8-sig"))
    export_data(data, output, summary, template)


def export_data(data, output, summary=False, template="technical"):
    output = Path(output)
    if output.suffix.lower() == ".docx":
        from word_report import render
        payload = render(prepare(data, summary, template), template, summary)
    elif output.suffix.lower() in (".htm", ".html"):
        payload = report(data, summary, template).encode("utf-8")
    else:
        raise ValueError("Choose an .html or .docx filename")
    with output.open("xb") as stream:
        stream.write(payload)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--summary", action="store_true", help="Exclude evidence fields")
    parser.add_argument("--template", choices=["executive", "technical"], default="technical")
    args = parser.parse_args()
    try:
        export(args.source, args.output, args.summary, args.template)
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
