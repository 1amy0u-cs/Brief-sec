# BriefSec

Turn a JSON file of manually verified findings into an offline HTML report.
No network requests, JavaScript, package installation or scanning. Python 3.10+.

## Try the fictional assessment

    python3 briefsec.py example.json report.html
    python3 briefsec.py example.json summary.html --summary

Open either file locally in a browser. Use Print → Save as PDF for a PDF copy.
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
headers. Sanitize inputs and inspect every exported file. HTML is unencrypted.
Keep real assessments outside Git. All demo data is fictional.

## Development

Run python3 -m unittest -v from this directory. See CONTRIBUTING.md and SECURITY.md.

## Version 0.2 — scoring and audiences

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
