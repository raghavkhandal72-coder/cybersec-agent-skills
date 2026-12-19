#!/usr/bin/env python3
"""Parse and score CVSS vectors; optionally emit a report skeleton.

CVSS v3.1 base scores are computed exactly per the FIRST specification.
CVSS v4.0 vectors are parsed and validated, and scored with a clearly
labelled approximation (metrics are mapped onto the v3.1 formula; the
official v4.0 score uses a macro-vector lookup this script does not
reproduce). Always confirm a v4.0 score with the FIRST calculator
before submitting a report: https://www.first.org/cvss/calculator/4.0

Stdlib only, Python 3.10+. Only use against systems you are authorized
to test.
"""
from __future__ import annotations

import argparse
import json
import math
import sys

V31_VALUES = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},          # scope unchanged
    "PR_CHANGED": {"N": 0.85, "L": 0.68, "H": 0.5},   # scope changed
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}
V31_REQUIRED = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
V40_REQUIRED = ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"]
V40_ALLOWED = {
    "AV": "NALP", "AC": "LH", "AT": "NP", "PR": "NLH", "UI": "NPA",
    "VC": "HLN", "VI": "HLN", "VA": "HLN",
    "SC": "HLN", "SI": "HLN", "SA": "HLN",
    "E": "XAPU", "CR": "XHML", "IR": "XHML", "AR": "XHML",
    "MAV": "XNALP", "MAC": "XLH", "MAT": "XNP", "MPR": "XNLH",
    "MUI": "XNPA", "MVC": "XHLN", "MVI": "XHLN", "MVA": "XHLN",
    "MSC": "XHLN", "MSI": "XHLNS", "MSA": "XHLN",
    "S": "XNP", "AU": "XNY", "R": "XAIU", "V": "XDC", "RE": "XLMH",
    "U": "XClearGreenAmberRed",
}


def parse_vector(vector: str) -> tuple[str, dict[str, str]]:
    parts = vector.strip().split("/")
    if not parts or not parts[0].startswith("CVSS:"):
        raise ValueError("vector must start with 'CVSS:<version>/'")
    version = parts[0].split(":", 1)[1]
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        if ":" not in part:
            raise ValueError(f"malformed metric: {part!r}")
        key, value = part.split(":", 1)
        if key in metrics:
            raise ValueError(f"duplicate metric: {key}")
        metrics[key] = value
    return version, metrics


def _round_up(value: float) -> float:
    """CVSS v3.1 round-up to one decimal (spec Appendix A)."""
    int_input = int(round(value * 100000))
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def score_v31(m: dict[str, str]) -> float:
    missing = [k for k in V31_REQUIRED if k not in m]
    if missing:
        raise ValueError(f"missing required v3.1 metrics: {missing}")
    if m["S"] not in ("U", "C"):
        raise ValueError("S must be U or C")
    try:
        av = V31_VALUES["AV"][m["AV"]]
        ac = V31_VALUES["AC"][m["AC"]]
        pr = V31_VALUES["PR_CHANGED" if m["S"] == "C" else "PR"][m["PR"]]
        ui = V31_VALUES["UI"][m["UI"]]
        c, i, a = (V31_VALUES["CIA"][m[k]] for k in ("C", "I", "A"))
    except KeyError as exc:
        raise ValueError(f"invalid metric value: {exc}") from exc
    iss = 1 - ((1 - c) * (1 - i) * (1 - a))
    if m["S"] == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    if m["S"] == "U":
        return _round_up(min(impact + exploitability, 10))
    return _round_up(min(1.08 * (impact + exploitability), 10))


def _worst(x: str, y: str) -> str:
    order = {"N": 0, "L": 1, "H": 2}
    return x if order[x] >= order[y] else y


def score_v40_approx(m: dict[str, str]) -> float:
    """Approximate a v4.0 base score by mapping onto the v3.1 formula.

    Mapping: AT:P raises effective attack complexity; UI:P/A map to
    UI:R; any subsequent-system impact (SC/SI/SA) implies scope change
    with C/I/A taken as the worst of vulnerable/subsequent values.
    This tracks official scores closely at the extremes but can differ
    by a few tenths mid-range — it is NOT the official v4.0 score.
    """
    missing = [k for k in V40_REQUIRED if k not in m]
    if missing:
        raise ValueError(f"missing required v4.0 metrics: {missing}")
    for key, value in m.items():
        allowed = V40_ALLOWED.get(key)
        if allowed is None:
            raise ValueError(f"unknown v4.0 metric: {key}")
        if key != "U" and value not in allowed:
            raise ValueError(f"invalid value {value!r} for {key}")
    subsequent = any(m[k] != "N" for k in ("SC", "SI", "SA"))
    mapped = {
        "AV": m["AV"],
        "AC": "H" if (m["AC"] == "H" or m["AT"] == "P") else "L",
        "PR": m["PR"],
        "UI": "N" if m["UI"] == "N" else "R",
        "S": "C" if subsequent else "U",
        "C": _worst(m["VC"], m["SC"]),
        "I": _worst(m["VI"], m["SI"]),
        "A": _worst(m["VA"], m["SA"]),
    }
    return score_v31(mapped)


def severity(score: float) -> str:
    if score == 0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def score_vector(vector: str) -> dict:
    version, metrics = parse_vector(vector)
    if version == "3.1":
        score, approx = score_v31(metrics), False
    elif version == "4.0":
        score, approx = score_v40_approx(metrics), True
    else:
        raise ValueError(f"unsupported CVSS version: {version}")
    return {
        "vector": vector.strip(),
        "version": version,
        "score": score,
        "severity": severity(score),
        "approximation": approx,
        **({"note": "v4.0 score is an approximation; verify with the "
                    "FIRST calculator before submitting."} if approx else {}),
    }


def report_skeleton(title: str, asset: str, result: dict) -> str:
    approx = " (approximate — verify with FIRST calculator)" \
        if result["approximation"] else ""
    return f"""# {title}

**Asset:** {asset}
**Severity:** {result['severity']} ({result['score']}){approx}
**CVSS vector:** `{result['vector']}`

## Summary
<!-- One paragraph: what is broken, who can exploit it, what they gain. -->

## Steps to reproduce
1.
2.
3.

## Proof of concept
<!-- Minimal, self-contained PoC. Redact real user data and secrets. -->

## Impact
<!-- Concrete impact on confidentiality / integrity / availability. -->

## Recommended fix
<!-- Specific remediation, not just "sanitize input". -->

## References
<!-- CWE id, related CVEs, vendor docs. -->
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("vector", help="e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    parser.add_argument("--format", choices=["json", "text"], default="json")
    parser.add_argument("--report", metavar="TITLE",
                        help="emit a Markdown report skeleton with this title")
    parser.add_argument("--asset", default="<asset>",
                        help="affected asset for --report")
    args = parser.parse_args(argv)
    try:
        result = score_vector(args.vector)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.report:
        print(report_skeleton(args.report, args.asset, result))
    elif args.format == "text":
        approx = " (approx.)" if result["approximation"] else ""
        print(f"{result['score']} {result['severity']}{approx}  {result['vector']}")
    else:
        print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
