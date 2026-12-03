#!/usr/bin/env python3
"""Round-8 AUROC ceiling calculator over the filled X1 audit sheet (plan section 1 and section 4, stage 1).

  python scripts/r8_ceiling.py --selftest
  python scripts/r8_ceiling.py --audit audit/r8_x1_audit_120.csv --out results/k8/ceiling.json [--a-u 0.72]

p    = share of audited pairs whose label is correct (label_ok = Y over the non-blank label_ok values).
f_fn = share of the label_ok = Y pairs whose status an expert can decide from the function alone (decidable_fn = Y).
f_ctx= the same for the function plus its same-snapshot repository context (decidable_ctx = Y).
Each is reported with its Wilson 95% interval. "U" (unsure) is a third value: the point estimate and the plain interval treat
it as not-Y, while hi_generous (the bound the kill rules use) counts it as Y, so a kill rule only fires when even the generous
reading cannot reach the threshold.

ceiling(p, f, A_u) = p f + p (1-f) [ (p f + 1 - p) + p (1-f) A_u ] + (1-p) 0.5 (p f + 1 - p)

Kill rules (fixed in the plan): a_closed_for_T = ceiling(p_hi, f_fn_hi) < T closes the single-function arm for T;
b_closed_for_T = ceiling(p_hi, f_ctx_hi) < T closes the same-tree-context arm, T in {0.90, 0.80}, A_u = 0.72.
Refusals (exit 2, nothing written, nothing on stdout): a score-like column (p_vuln, score, pred, auroc, conf), a missing required
column, more than 5% blank label_ok, more than 5% blank decidable values among the Y rows, any value outside Y/N/U. --out is write-once.
"""
import argparse
import csv
import hashlib
import json
import math
import sys
from pathlib import Path

Z = 1.959963984540054
REQUIRED = ["id", "pair", "label_ok", "decidable_fn", "decidable_ctx"]
SCORE_LIKE = ("p_vuln", "score", "pred", "auroc", "conf")
MAX_BLANK = 0.05


class Refusal(Exception):
    pass


def ceiling(p, f, au):
    return p * f + p * (1 - f) * ((p * f + 1 - p) + p * (1 - f) * au) + (1 - p) * 0.5 * (p * f + 1 - p)


def wilson(k, n):
    if n <= 0:
        raise Refusal("no non-blank values to summarise")
    ph = k / n
    d = 1 + Z * Z / n
    c = (ph + Z * Z / (2 * n)) / d
    h = Z * math.sqrt(ph * (1 - ph) / n + Z * Z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def summarize(vals):
    n = len(vals)
    y, u = vals.count("Y"), vals.count("U")
    lo, hi = wilson(y, n)
    return {"n": n, "y": y, "u": u, "point": y / n, "lo": lo, "hi": hi, "hi_generous": wilson(y + u, n)[1]}


def analyse(rows, au=0.72):
    lab = [r["label_ok"] for r in rows if r["label_ok"] != ""]
    if len(rows) - len(lab) > MAX_BLANK * len(rows):
        raise Refusal(f"{len(rows) - len(lab)} of {len(rows)} label_ok values are blank (limit 5%)")
    ys = [r for r in rows if r["label_ok"] == "Y"]
    for col in ("decidable_fn", "decidable_ctx"):
        blanks = sum(1 for r in ys if r[col] == "")
        if ys and blanks > MAX_BLANK * len(ys):
            raise Refusal(f"{blanks} of {len(ys)} {col} values on label_ok=Y rows are blank (limit 5%)")
    p = summarize(lab)
    f_fn = summarize([r["decidable_fn"] for r in ys if r["decidable_fn"] != ""])
    f_ctx = summarize([r["decidable_ctx"] for r in ys if r["decidable_ctx"] != ""])
    c = {"fn_point": ceiling(p["point"], f_fn["point"], au), "fn_upper": ceiling(p["hi_generous"], f_fn["hi_generous"], au),
         "ctx_point": ceiling(p["point"], f_ctx["point"], au),
         "ctx_upper": ceiling(p["hi_generous"], f_ctx["hi_generous"], au)}
    kill = {"a_closed_for_0.90": c["fn_upper"] < 0.90, "a_closed_for_0.80": c["fn_upper"] < 0.80,
            "b_closed_for_0.90": c["ctx_upper"] < 0.90, "b_closed_for_0.80": c["ctx_upper"] < 0.80}
    return {"a_u": au, "p": p, "f_fn": f_fn, "f_ctx": f_ctx, "ceiling": c, "kill": kill}


def read_sheet(path):
    raw = Path(path).read_bytes()
    reader = csv.DictReader(raw.decode("utf-8").splitlines())
    cols = reader.fieldnames or []
    for c in cols:
        if any(s in c.lower() for s in SCORE_LIKE):
            raise Refusal(f"column {c!r} looks like model output")
    missing = [c for c in REQUIRED if c not in cols]
    if missing:
        raise Refusal(f"missing columns {missing}")
    rows = []
    for r in reader:
        r = {k: (v or "").strip() for k, v in r.items()}
        for col in ("label_ok", "decidable_fn", "decidable_ctx"):
            if r[col] not in ("", "Y", "N", "U"):
                raise Refusal(f"{col}={r[col]!r} (row {r.get('id')}) is outside Y/N/U")
        rows.append(r)
    if not rows:
        raise Refusal("empty sheet")
    return rows, hashlib.sha256(raw).hexdigest()


def selftest():
    fx = [((1, 0.4, 0.72), 0.899), ((0.85, 1.0, 0.72), 0.925), ((0.85, 0.4, 0.72), 0.814),
          ((0.85, 0.3, 0.65), 0.757), ((0.95, 0.5, 0.72), 0.900)]
    for args, want in fx:
        # the plan's table is a rounded printout: (0.85, 0.3, 0.65) is 0.7565 by the stated formula
        assert abs(ceiling(*args) - want) <= 0.001, (args, ceiling(*args), want)
    lo, hi = wilson(50, 100)
    assert abs(lo - 0.4038315) < 1e-5 and abs(hi - 0.5961685) < 1e-5, (lo, hi)
    assert abs(wilson(0, 10)[0]) < 1e-12 and abs(wilson(10, 10)[1] - 1.0) < 1e-12
    print("selftest ok")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--audit")
    ap.add_argument("--out")
    ap.add_argument("--a-u", type=float, default=0.72)
    a = ap.parse_args()
    if a.selftest:
        selftest()
        return
    if not a.audit or not a.out:
        print("need --audit and --out (or --selftest)", file=sys.stderr)
        sys.exit(2)
    out = Path(a.out)
    try:
        if out.exists():
            raise Refusal(f"{out} exists; the ceiling is write-once")
        rows, sha = read_sheet(a.audit)
        res = analyse(rows, a.a_u)
    except Refusal as e:
        print(f"refused: {e}", file=sys.stderr)
        sys.exit(2)
    res = {"inputs": {"sheet": str(a.audit), "sha256": sha, "rows": len(rows)}, **res,
           "note": "U counts as not-Y in point/lo/hi and as Y in hi_generous; kill rules use hi_generous at A_u"}
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "x", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(res, indent=1, sort_keys=True) + "\n")
    print(f"wrote {out}", file=sys.stderr)


if __name__ == "__main__":
    main()
