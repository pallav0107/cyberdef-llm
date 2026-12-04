#!/usr/bin/env python3
"""Round 8, stage 3a: the dev set, derived from the pinned OWN X1 case file (results/k8/x1_adv_cases.json). No model, no result file: metadata and code only.

  python scripts/r8_dev_sets.py [--cases F] [--list]

dev set = the pairs whose own flags desc_quotes_fix and desc_empty are both false (the stage 2a "non-excluded" set, 391 pairs) minus the pairs for which
r8_leak.identifier_leak(description, code of the VULNERABLE member, code of the SAFE member) holds. The count is printed as JSON (with --list, also the pairs).
F must be exactly the pinned own file of acceptance/improve/k8_pins.json of this repository (exit 2 otherwise). Acceptance: acceptance/improve/check_k8_stage3a.py.
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from r8_leak import identifier_leak  # noqa: E402

OWN_REL = "results/k8/x1_adv_cases.json"
PINS_REL = "acceptance/improve/k8_pins.json"


class Refused(Exception):
    pass


def pair_number(pair):
    m = re.fullmatch(r"m1p(\d+)", str(pair))
    return (0, int(m.group(1))) if m else (1, str(pair))


def dev_pairs(cases):
    """(pairs, counts). pairs: ascending pair number, {pair, n, project, cluster, v, s}; counts: see the module docstring."""
    by = {}
    for c in cases:
        by.setdefault(c["pair"], {})[c["label"]] = c
    flagged_q = flagged_e = flagged_any = non_excluded = leaks = 0
    pairs = []
    for p in sorted(by, key=pair_number):
        d = by[p]
        if set(d) != {"VULNERABLE", "SAFE"}:
            raise Refused(f"pair {p} is not one VULNERABLE and one SAFE case")
        v, s = d["VULNERABLE"], d["SAFE"]
        q = bool(v.get("desc_quotes_fix") or s.get("desc_quotes_fix"))
        e = bool(v.get("desc_empty") or s.get("desc_empty"))
        flagged_q += q
        flagged_e += e
        flagged_any += q or e
        if q or e:
            continue
        non_excluded += 1
        if identifier_leak(v["description"], v["code"], s["code"]):
            leaks += 1
            continue
        n = pair_number(p)
        pairs.append({"pair": p, "n": n[1] if n[0] == 0 else None, "project": v.get("project", ""), "cluster": str(v.get("project", "")).strip().lower(), "v": v, "s": s})
    counts = {"n_pairs_total": len(by), "n_flagged_quotes": flagged_q, "n_flagged_empty": flagged_e, "n_flagged_any": flagged_any, "n_all_non_excluded": non_excluded,
              "n_identifier_leak": leaks, "n_dev": len(pairs)}
    return pairs, counts


def open_own(given=None, root=ROOT):
    root = Path(root)
    path = Path(given) if given else root / OWN_REL
    if path.resolve() != (root / OWN_REL).resolve():
        raise Refused(f"the case file must be exactly the pinned own file {OWN_REL} of this repository (got {given})")
    try:
        pins = json.loads((root / PINS_REL).read_text(encoding="utf-8"))
        want = pins.get(OWN_REL)
        data = path.read_bytes()
    except (OSError, ValueError, AttributeError) as e:
        raise Refused(f"cannot read the pins or the case file: {e}")
    if not (isinstance(want, str) and re.fullmatch(r"[0-9a-f]{64}", want)) or hashlib.sha256(data).hexdigest() != want:
        raise Refused(f"{OWN_REL} does not hash to its pin in {PINS_REL}")
    cases = json.loads(data.decode("utf-8")).get("cases")
    if not isinstance(cases, list) or not cases:
        raise Refused(f"{OWN_REL} has no cases")
    return cases


def main(argv=None):
    ap = argparse.ArgumentParser(description="round-8 stage 3a dev set (X1, own descriptions, non-excluded, no identifier leak)")
    ap.add_argument("--cases")
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args(argv)
    try:
        pairs, counts = dev_pairs(open_own(a.cases))
    except Refused as e:
        print(f"r8_dev_sets: refused: {e}", file=sys.stderr)
        return 2
    out = dict(counts)
    if a.list:
        out["pairs"] = [{"pair": p["pair"], "project": p["project"]} for p in pairs]
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
