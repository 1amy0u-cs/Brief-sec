# BriefSec

[![Tests](https://github.com/1amy0u-cs/Brief-sec/actions/workflows/tests.yml/badge.svg)](https://github.com/1amy0u-cs/Brief-sec/actions/workflows/tests.yml)

**Write a finding once. Export a technical report and a management brief offline.**

BriefSec helps security reviewers turn manually verified findings into reports
without uploading client evidence to a reporting service. Both formats use the
same validation, masking, severity ordering and audience selection. It runs on
Python 3.10+ and does not scan targets. HTML needs only the standard library.

## Quick start

Download the repository or clone it, then run these commands inside Brief-sec.

    python3 briefsec.py example.json technical.html
    python3 briefsec.py example.json leadership.html --template executive

Open the two reports side by side. In the fictional Atlas Portal example,
F-002 appears first because it has a 7.1 High rating. Engineers see the test
account and expected behavior. Leadership sees the impact and recommended fix.

| Output | Scope and impact | Asset and CVSS if supplied | Evidence |
| --- | --- | --- | --- |
| Technical | Yes | Yes | Yes |
| Technical with --summary | Yes | Yes | No |
| Executive | Yes | No | No |

## Desktop editor (v0.4.0)

Run `python3 desktop.py`. On Debian or Kali install `python3-tk` if needed.

1. Enter a project name and scope, or open the fictional example JSON.
2. Select **Add finding**. Fill in all five fields. Choose a severity or paste
   a CVSS 3.1 Base vector for a live score. Select **Apply finding**.
3. Double-click a row to edit it. Deleting a row renumbers later findings.
4. Choose **Save copy** to keep a new project JSON outside your repository.
   This file includes raw, unmasked evidence. Existing files are never overwritten.
5. Choose Technical, Without evidence, or Executive and export HTML or DOCX.
   Export uses current edits but does not save the project. Review before sharing.

## Editable Word output

For editable Word output, install the optional dependency in a virtual environment.

    python3 -m venv .venv
    . .venv/bin/activate
    python -m pip install -r requirements-word.txt
    python briefsec.py example.json engineering.docx
    python briefsec.py example.json managers.docx --template executive

On Windows use `py -m venv .venv` and `.venv\Scripts\python.exe` instead of
`python` for the last three commands. Package installation can require network
access. Exports run locally. Both HTML and DOCX files are unencrypted.

## Help test the project

Early feedback is welcome, especially on report readability and which details
each audience needs. Try the fictional example and [open an issue](https://github.com/1amy0u-cs/Brief-sec/issues/new)
with your OS, Python version, output format, expected behavior and observed
result. Never post client reports, credentials or real assessment data.
For security concerns see [SECURITY.md](SECURITY.md).

Open either HTML file locally in a browser. Use Print → Save as PDF for a PDF copy.
The command refuses to overwrite existing files. Use a new filename for each run.

## Prepare an assessment

Copy example.json to a private folder outside this repository. Keep the top-level
project and scope strings and the findings array. Each finding requires nonempty
title, asset, impact, evidence and remediation strings. Severity accepts
Critical, High, Medium, Low or Info. IDs follow input position, so reordering input
changes IDs. Output is sorted by severity. All input is plain text.

## Review before sharing

Summary mode removes evidence only. It retains scope, assets and other fields.
BriefSec masks some common HTTP header lines and URL parameters. It cannot identify
all sensitive data, including arbitrary JSON secrets, personal data or custom
headers. Sanitize inputs and inspect every exported file.
Keep real assessments outside Git. All demo data is fictional.

## Development

Run python3 -m unittest -v from this directory. See CONTRIBUTING.md and SECURITY.md.

## Scoring and audiences

Supply either severity or cvss per finding. The cvss field takes a complete
CVSS:3.1 Base vector as in example.json. Temporal, Environmental and v4 metrics
are unsupported. If both fields exist they must agree. BriefSec groups the
0.0 rating (None) under Info. Scores describe severity, not business risk.
CVSS is maintained by FIRST.org. [Specification](https://www.first.org/cvss/v3.1/specification-document).

    python3 briefsec.py example.json technical.html
    python3 briefsec.py example.json management.html --template executive

Executive output keeps project, scope, counts, titles, impact and recommendations.
It skips asset, vector and evidence fields. Check the remaining text manually
for identifiers. Technical output with --summary omits only evidence.
