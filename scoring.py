"""CVSS v3.1 Base only. See FIRST.org specification sections 7 and A."""
from math import ceil, prod

IMPACT = dict(N=0, L=.22, H=.56)
WEIGHTS = {
    "AV": dict(N=.85, A=.62, L=.55, P=.2),
    "AC": dict(L=.77, H=.44),
    "PR": dict(N=.85, L=.62, H=.27),
    "UI": dict(N=.85, R=.62),
    "S": dict(C=True, U=False),
    "C": IMPACT, "I": IMPACT, "A": IMPACT,
}


def base(vector):
    version, *pairs = vector.split("/")
    if version != "CVSS:3.1" or len(pairs) != 8:
        raise ValueError("Expected CVSS:3.1 with eight Base metrics")
    values = {}
    for pair in pairs:
        key, _, code = pair.partition(":")
        if key in values or code not in WEIGHTS.get(key, {}):
            raise ValueError("Invalid or repeated CVSS metric")
        values[key] = WEIGHTS[key][code]
    changed = values["S"]
    if changed:
        values["PR"] = {.85: .85, .62: .68, .27: .5}[values["PR"]]
    iss = 1 - prod(1 - values[k] for k in "CIA")
    impact = 7.52 * (iss - .029) - 3.25 * (iss - .02)**15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0, "Info"
    exploitability = 8.22 * prod(values[k] for k in ("AV", "AC", "PR", "UI"))
    raw = min(10, (impact + exploitability) * (1.08 if changed else 1))
    score = ceil(round(raw * 100000) / 10000) / 10
    level = next(name for minimum, name in [(9, "Critical"), (7, "High"),
                                             (4, "Medium"), (0, "Low")] if score >= minimum)
    return score, level
