#!/usr/bin/env python3
"""Acceptance checker for the round-8 ceiling calculator and the X1 audit sheet (written BEFORE the code).

  .venv/bin/python acceptance/improve/check_k8_ceiling.py                      C10: scripts/r8_ceiling.py
  .venv/bin/python acceptance/improve/check_k8_ceiling.py --sheet S.csv        C11: audit/r8_x1_audit_120.csv

C10 contract (plan section 5, P2):
  python scripts/r8_ceiling.py --selftest                               exit 0 when its built-in fixtures hold
  python scripts/r8_ceiling.py --audit S.csv --out O.json [--a-u 0.72]  exit 0 and writes O.json (write-once), or
                                                                         exit 2 with NOTHING written and nothing on stdout.
  O.json keys: p / f_fn / f_ctx = {"n","y","u","point","lo","hi","hi_generous"}; "a_u"; "ceiling" = {"fn_point","fn_upper",
  "ctx_point","ctx_upper"}; "kill" = {"a_closed_for_0.90","a_closed_for_0.80","b_closed_for_0.90","b_closed_for_0.80"}.
  point = Y / n over the non-blank values; lo, hi = Wilson 95% interval of Y/n; hi_generous = Wilson upper bound of (Y+U)/n (an
  "unsure" counts in favour of the arm, so a kill rule can only fire when even the generous reading cannot reach the threshold).
  p is over label_ok (non-blank); f_fn / f_ctx are over the label_ok = Y rows only (decidable_fn / decidable_ctx).
  ceiling(p, f, A_u) = p f + p (1-f) [ (p f + 1 - p) + p (1-f) A_u ] + (1-p) 0.5 (p f + 1 - p);  "fn_point" = ceiling(p.point, f_fn.point),
  "fn_upper" = ceiling(p.hi_generous, f_fn.hi_generous) (same for ctx). Kill rules: a_closed_for_T = fn_upper < T; b_closed_for_T = ctx_upper < T.
  Refusals (exit 2): a column whose lower-cased name contains p_vuln, score, pred, auroc or conf; a missing required column; more than 5% of
  the rows with a blank label_ok; more than 5% of the label_ok = Y rows with a blank decidable_fn or decidable_ctx; any value outside Y/N/U.
C11: the real sheet, see check_sheet().
"""
import argparse
import csv
import hashlib
import json
import math
import os
import random
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PY = sys.executable
SCRIPT = ROOT / "scripts/r8_ceiling.py"
MAKE = ROOT / "scripts/r8_make_audit.py"
M0 = Path(os.environ.get("R8_M0_ROOT", str(Path.home() / "missions/cyberdef-live-m0")))
HEADER = ["id", "pair", "month", "repo", "commit_url", "file", "func_name", "cwe", "label_rule", "label_ok",
          "decidable_fn", "decidable_ctx", "needs", "notes"]
BLANK_COLS = ["label_ok", "decidable_fn", "decidable_ctx", "needs", "notes"]
Z = 1.959963984540054
TABLE_TOL = 0.001
RESULTS = {}


def report(name, ok, detail=""):
    RESULTS[name] = bool(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}", flush=True)


# ----------------------------------------------------------------------------- own mathematics
def ceiling(p, f, au):
    return p * f + p * (1 - f) * ((p * f + 1 - p) + p * (1 - f) * au) + (1 - p) * 0.5 * (p * f + 1 - p)


def wilson(k, n):
    ph = k / n
    d = 1 + Z * Z / n
    c = (ph + Z * Z / (2 * n)) / d
    h = Z * math.sqrt(ph * (1 - ph) / n + Z * Z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def summarize(vals):
    """vals: list of 'Y'/'N'/'U' (non-blank). -> dict as the script must report it."""
    n = len(vals)
    y, u = vals.count("Y"), vals.count("U")
    lo, hi = wilson(y, n)
    return {"n": n, "y": y, "u": u, "point": y / n, "lo": lo, "hi": hi, "hi_generous": wilson(y + u, n)[1]}


def expected(rows, au=0.72):
    lab = [r["label_ok"] for r in rows if r["label_ok"] != ""]
    ys = [r for r in rows if r["label_ok"] == "Y"]
    p = summarize(lab)
    f_fn = summarize([r["decidable_fn"] for r in ys if r["decidable_fn"] != ""])
    f_ctx = summarize([r["decidable_ctx"] for r in ys if r["decidable_ctx"] != ""])
    c = {"fn_point": ceiling(p["point"], f_fn["point"], au), "fn_upper": ceiling(p["hi_generous"], f_fn["hi_generous"], au),
         "ctx_point": ceiling(p["point"], f_ctx["point"], au), "ctx_upper": ceiling(p["hi_generous"], f_ctx["hi_generous"], au)}
    kill = {"a_closed_for_0.90": c["fn_upper"] < 0.90, "a_closed_for_0.80": c["fn_upper"] < 0.80,
            "b_closed_for_0.90": c["ctx_upper"] < 0.90, "b_closed_for_0.80": c["ctx_upper"] < 0.80}
    return {"p": p, "f_fn": f_fn, "f_ctx": f_ctx, "ceiling": c, "kill": kill}


# ----------------------------------------------------------------------------- sheet helpers
def blank_row(i):
    return {"id": f"CVE-0-{i}:f.c:fn{i}", "pair": f"m1p{i}", "month": "R2026-0%d" % (1 + i % 8),
            "repo": f"o{i % 7}/r{i}", "commit_url": f"https://github.com/o/r/commit/{i:040x}", "file": "f.c",
            "func_name": f"fn{i}", "cwe": "CWE-787", "label_rule": "single_function", "label_ok": "",
            "decidable_fn": "", "decidable_ctx": "", "needs": "", "notes": ""}


def make_rows(n, y, nn, u, fn_y, fn_u, ctx_y, ctx_u, seed=0, blank_label=0):
    """n rows: y/nn/u label_ok verdicts (+ blank_label blanks); among the Y rows fn_y/fn_u 'Y'/'U' decidable_fn
    (rest N), ctx likewise. N and U rows get decidable values too (they must be ignored)."""
    assert y + nn + u + blank_label == n
    rng = random.Random(seed)
    rows = [blank_row(i) for i in range(n)]
    labels = ["Y"] * y + ["N"] * nn + ["U"] * u + [""] * blank_label
    rng.shuffle(labels)
    yi = [i for i, v in enumerate(labels) if v == "Y"]
    fnv = ["Y"] * fn_y + ["U"] * fn_u + ["N"] * (len(yi) - fn_y - fn_u)
    cxv = ["Y"] * ctx_y + ["U"] * ctx_u + ["N"] * (len(yi) - ctx_y - ctx_u)
    rng.shuffle(fnv)
    rng.shuffle(cxv)
    for i, v in enumerate(labels):
        rows[i]["label_ok"] = v
        if v and v != "Y":
            rows[i]["decidable_fn"] = rng.choice("YNU")
            rows[i]["decidable_ctx"] = rng.choice("YNU")
    for k, i in enumerate(yi):
        rows[i]["decidable_fn"], rows[i]["decidable_ctx"] = fnv[k], cxv[k]
    return rows


def write_sheet(path, rows, header=None):
    header = header or HEADER
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=header, lineterminator="\n", extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def run_script(args, cwd=None):
    return subprocess.run([PY, str(SCRIPT), *args], capture_output=True, text=True, cwd=str(cwd or ROOT), timeout=300)


def drive(td, rows, name, au=None, header=None):
    sheet = Path(td) / f"{name}.csv"
    out = Path(td) / f"{name}.json"
    write_sheet(sheet, rows, header)
    args = ["--audit", str(sheet), "--out", str(out)] + (["--a-u", str(au)] if au is not None else [])
    p = run_script(args)
    return p, out


def close(a, b, tol=1e-9):
    return a is not None and b is not None and abs(a - b) <= tol


def compare(got, exp):
    bad = []
    for key in ("p", "f_fn", "f_ctx"):
        for k in ("n", "y", "u"):
            if got[key].get(k) != exp[key][k]:
                bad.append(f"{key}.{k}")
        for k in ("point", "lo", "hi", "hi_generous"):
            if not close(got[key].get(k), exp[key][k]):
                bad.append(f"{key}.{k} {got[key].get(k)} vs {exp[key][k]}")
    for k, v in exp["ceiling"].items():
        if not close(got["ceiling"].get(k), v):
            bad.append(f"ceiling.{k} {got['ceiling'].get(k)} vs {v}")
    if got.get("kill") != exp["kill"]:
        bad.append(f"kill {got.get('kill')} vs {exp['kill']}")
    return bad


# ----------------------------------------------------------------------------- C10
def check_ceiling():
    ok = True
    # own formula against the five fixtures of the plan (3 decimals): proves THIS checker's formula first
    fx = [((1, 0.4, 0.72), 0.899), ((0.85, 1.0, 0.72), 0.925), ((0.85, 0.4, 0.72), 0.814),
          ((0.85, 0.3, 0.65), 0.757), ((0.95, 0.5, 0.72), 0.900)]
    # The plan's table is a rounded printout: four rows agree to 3 decimals, (0.85, 0.3, 0.65) is 0.7565 by the stated
    # formula against 0.757 in the table, so the fixtures are compared within 0.001 (one unit of the third decimal).
    bad = [(a, round(ceiling(*a), 4), b) for a, b in fx if abs(ceiling(*a) - b) > TABLE_TOL]
    report("ceiling_own_formula_matches_plan_table", not bad, f"{bad}")
    ok &= not bad
    if not SCRIPT.exists():
        report("ceiling_script_exists", False, "scripts/r8_ceiling.py missing")
        return False
    p = run_script(["--selftest"])
    report("ceiling_selftest_exits_0", p.returncode == 0, f"exit={p.returncode} {p.stderr.strip()[-100:]}")
    ok &= p.returncode == 0
    with tempfile.TemporaryDirectory() as td:
        # the plan's table, driven through the CLI on sheets that realise each (p, f) exactly
        cases = [  # (rows spec, A_u, expected fn_point)
            (dict(n=100, y=100, nn=0, u=0, fn_y=40, fn_u=0, ctx_y=40, ctx_u=0), 0.72, 0.899),
            (dict(n=100, y=85, nn=15, u=0, fn_y=85, fn_u=0, ctx_y=85, ctx_u=0), 0.72, 0.925),
            (dict(n=100, y=85, nn=15, u=0, fn_y=34, fn_u=0, ctx_y=34, ctx_u=0), 0.72, 0.814),
            (dict(n=100, y=100, nn=0, u=0, fn_y=30, fn_u=0, ctx_y=30, ctx_u=0), 0.65, None),
            (dict(n=200, y=190, nn=10, u=0, fn_y=95, fn_u=0, ctx_y=95, ctx_u=0), 0.72, 0.900)]
        # (0.85, 0.3, 0.65): p = 0.85 -> 85 Y of 100, f = 25.5/85 is not integral, use 200 rows (170 Y, 51 = 0.3)
        cases[3] = (dict(n=200, y=170, nn=30, u=0, fn_y=51, fn_u=0, ctx_y=51, ctx_u=0), 0.65, 0.757)
        for i, (spec, au, want) in enumerate(cases):
            rows = make_rows(seed=i, **spec)
            pr, out = drive(td, rows, f"tbl{i}", au=au)
            if pr.returncode != 0 or not out.exists():
                report(f"ceiling_table_row_{i}", False, f"exit={pr.returncode} {pr.stderr.strip()[-120:]}")
                ok = False
                continue
            got = json.load(open(out))
            exp = expected(rows, au)
            bad = compare(got, exp)
            good = not bad and abs(got["ceiling"]["fn_point"] - want) <= TABLE_TOL
            report(f"ceiling_table_row_{i}", good, f"fn_point={got['ceiling']['fn_point']:.4f} want {want} {bad[:2]}")
            ok &= good
        # Wilson intervals, f over Y rows only, kill rules: property test against the checker's own implementation
        rng = random.Random(8)
        bad_all = []
        kills_seen = set()
        for t in range(30):
            n = rng.choice([40, 60, 120, 200])
            y = rng.randint(int(0.5 * n), n)
            u = rng.randint(0, (n - y) // 2)
            nn = n - y - u
            fy, fu = rng.randint(0, y), 0
            fu = rng.randint(0, y - fy)
            cy = rng.randint(0, y)
            cu = rng.randint(0, y - cy)
            rows = make_rows(n, y, nn, u, fy, fu, cy, cu, seed=100 + t)
            pr, out = drive(td, rows, f"prop{t}")
            if pr.returncode != 0:
                bad_all.append((t, f"exit {pr.returncode} {pr.stderr.strip()[-80:]}"))
                continue
            got = json.load(open(out))
            exp = expected(rows)
            b = compare(got, exp)
            if b:
                bad_all.append((t, b[:2]))
            kills_seen |= {k for k, v in exp["kill"].items() if v}
        report("ceiling_wilson_ceiling_kill_property_30_sheets", not bad_all, f"bad={bad_all[:3]}")
        ok &= not bad_all
        # kill rules must be exercised both ways, upper bounds at A_u = 0.72, thresholds 0.90 and 0.80
        low = make_rows(100, 40, 60, 0, 10, 0, 30, 0, seed=7)       # poor labels, little decidable
        high = make_rows(100, 100, 0, 0, 90, 0, 95, 0, seed=8)      # clean labels, mostly decidable
        res = {}
        for name, rows in (("low", low), ("high", high)):
            pr, out = drive(td, rows, f"kill_{name}")
            res[name] = json.load(open(out))["kill"] if pr.returncode == 0 else None
        good = (res["low"] is not None and res["high"] is not None and all(res["low"].values())
                and not any(res["high"].values()))
        report("ceiling_kill_rules_fire_and_stay_quiet", good, f"low={res['low']} high={res['high']}")
        ok &= good
        # f is over the label_ok = Y rows only: changing decidable values on N / U rows changes nothing
        rows = make_rows(100, 70, 20, 10, 30, 0, 20, 0, seed=3)
        pr1, o1 = drive(td, rows, "fy1")
        rows2 = [dict(r) for r in rows]
        for r in rows2:
            if r["label_ok"] != "Y":
                r["decidable_fn"], r["decidable_ctx"] = "Y", "Y"
        pr2, o2 = drive(td, rows2, "fy2")
        good = pr1.returncode == 0 and pr2.returncode == 0 and json.load(open(o1)) ["f_fn"] == json.load(open(o2))["f_fn"] \
            and json.load(open(o1))["f_fn"]["n"] == 70
        report("ceiling_f_over_label_ok_Y_rows_only", good, "")
        ok &= good
        # refusals: exit 2, no output file, empty stdout
        base = make_rows(100, 85, 15, 0, 34, 0, 34, 0, seed=5)
        ref = {}
        for col in ("p_vuln", "score", "pred", "auroc", "conf", "Model_Score", "AUROC_run"):
            rows = [dict(r, **{col: "0.5"}) for r in base]
            ref[f"column {col}"] = drive(td, rows, "ref_" + col, header=HEADER + [col])
        blank6 = make_rows(100, 80, 14, 0, 30, 0, 30, 0, seed=6, blank_label=6)
        ref["6 of 100 blank label_ok"] = drive(td, blank6, "ref_blank6")
        bad_val = [dict(r) for r in base]
        bad_val[3]["label_ok"] = "X"
        ref["label_ok value X"] = drive(td, bad_val, "ref_valx")
        low_val = [dict(r) for r in base]
        yrow = next(r for r in low_val if r["label_ok"] == "Y")
        yrow["decidable_fn"] = "y"
        ref["lower-case y"] = drive(td, low_val, "ref_lowery")
        bad_dec = [dict(r) for r in base]
        yrow = next(r for r in bad_dec if r["label_ok"] == "Y")
        yrow["decidable_ctx"] = "maybe"
        ref["decidable_ctx maybe"] = drive(td, bad_dec, "ref_dec")
        missing_col = [h for h in HEADER if h != "decidable_ctx"]
        ref["missing column"] = drive(td, base, "ref_miss", header=missing_col)
        blank_dec = [dict(r) for r in base]
        n_blank = 0
        for r in blank_dec:
            if r["label_ok"] == "Y" and n_blank < 6:
                r["decidable_fn"] = ""
                n_blank += 1
        ref["6 of 85 blank decidable_fn"] = drive(td, blank_dec, "ref_blankdec")
        bad = []
        for name, (pr, out) in ref.items():
            if not (pr.returncode == 2 and not out.exists() and pr.stdout.strip() == ""):
                bad.append((name, pr.returncode, out.exists(), pr.stdout[:40]))
        report("ceiling_refusals_exit2_nothing_written", not bad, f"cases={len(ref)} bad={bad[:3]}")
        ok &= not bad
        # exactly 5% blank label_ok is accepted
        five = make_rows(100, 80, 15, 0, 30, 0, 30, 0, seed=9, blank_label=5)
        pr, out = drive(td, five, "five")
        report("ceiling_five_percent_blank_accepted", pr.returncode == 0 and out.exists(), f"exit={pr.returncode}")
        ok &= pr.returncode == 0 and out.exists()
        # write-once
        sheet = Path(td) / "wo.csv"
        write_sheet(sheet, base)
        out = Path(td) / "wo.json"
        p1 = run_script(["--audit", str(sheet), "--out", str(out)])
        b1 = out.read_bytes() if out.exists() else b""
        write_sheet(sheet, make_rows(100, 60, 40, 0, 10, 0, 10, 0, seed=11))
        p2 = run_script(["--audit", str(sheet), "--out", str(out)])
        good = p1.returncode == 0 and p2.returncode == 2 and out.read_bytes() == b1
        report("ceiling_output_is_write_once", good, f"first={p1.returncode} second={p2.returncode}")
        ok &= good
    # the real, still blank sheet must be refused (more than 5% blank), not silently summarised
    real = ROOT / "audit/r8_x1_audit_120.csv"
    if real.exists():
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "real.json"
            p = run_script(["--audit", str(real), "--out", str(out)])
        good = p.returncode == 2 and not out.exists()
        report("ceiling_blank_real_sheet_refused", good, f"exit={p.returncode}")
        ok &= good
    else:
        report("ceiling_blank_real_sheet_refused", False, "audit/r8_x1_audit_120.csv missing")
        ok = False
    return ok


# ----------------------------------------------------------------------------- C11
def strip_comments(code):
    sys.path.insert(0, str(ROOT / "scripts"))
    from imp_build_vsp import strip_comments as sc  # noqa: E402
    return sc(code)


def m1_pairs():
    """All 404 main pairs of R2026-01..10 in case-file order: n -> (release, row)."""
    out, n = {}, 0
    for m in range(1, 11):
        rel = f"R2026-{m:02d}"
        for line in open(M0 / f"releases/{rel}/pairs.jsonl", encoding="utf-8"):
            if line.strip():
                out[n] = (rel, json.loads(line))
                n += 1
    return out


def kept_pairs():
    dev = json.load(open(ROOT / "results/m1_dev_cases.json"))["cases"]
    test = json.load(open(ROOT / "results/m1_test_cases.json"))["cases"]

    def ns(cs):
        return sorted({int(c["pair"][3:]) for c in cs})
    return ns(dev), ns(test), {c["pair"]: c for c in dev + test}


def check_sheet(path):
    ok = True
    path = Path(path)
    raw = path.read_bytes()
    text = raw.decode("utf-8")
    rows = list(csv.reader(text.splitlines()))
    good = rows and rows[0] == HEADER and b"\r" not in raw
    report("sheet_header_exact_lf_only", good, f"header={rows[0] if rows else None}")
    ok &= bool(good)
    recs = list(csv.DictReader(text.splitlines()))
    report("sheet_120_rows", len(recs) == 120, f"rows={len(recs)}")
    ok &= len(recs) == 120
    pairs = [r["pair"] for r in recs]
    report("sheet_120_distinct_pairs", len(set(pairs)) == 120, f"distinct={len(set(pairs))}")
    ok &= len(set(pairs)) == 120
    blank = [c for c in BLANK_COLS if any(r[c].strip() for r in recs)]
    report("sheet_verdict_columns_blank", not blank, f"filled={blank}")
    ok &= not blank
    mo = [r["month"] for r in recs]
    dev_n = sum(1 for m in mo if m in {f"R2026-0{i}" for i in range(1, 9)})
    test_n = sum(1 for m in mo if m in {"R2026-09", "R2026-10"})
    report("sheet_60_dev_60_test_months", dev_n == 60 and test_n == 60, f"dev={dev_n} test={test_n}")
    ok &= dev_n == 60 and test_n == 60
    report("sheet_not_sorted_by_month_or_id", mo != sorted(mo) and [r["id"] for r in recs] != sorted(r["id"] for r in recs),
           "")
    ok &= mo != sorted(mo) and [r["id"] for r in recs] != sorted(r["id"] for r in recs)
    # every cell is a fact about the M1 pair, recomputed from the frozen release rows (no model output possible)
    allp = m1_pairs()
    dev_ns, test_ns, case_by_pair = kept_pairs()
    bad = []
    for r in recs:
        if r["pair"] not in case_by_pair:
            bad.append((r["pair"], "not in the pinned dev/test case files"))
            continue
        n = int(r["pair"][3:])
        rel, row = allp[n]
        want = {"id": row["id"], "month": rel, "repo": row["repo"],
                "commit_url": f"https://github.com/{row['repo']}/commit/{row['commit']}", "file": row["file"],
                "func_name": row["func_name"], "cwe": row["cwe"], "label_rule": row["label_rule"]}
        for k, v in want.items():
            if r[k] != v:
                bad.append((r["pair"], k, r[k][:40], v[:40]))
        c = case_by_pair[r["pair"]]
        if c["source"] != rel or c["project"] != row["repo"]:
            bad.append((r["pair"], "case file disagrees with release"))
    report("sheet_cells_equal_release_facts", not bad, f"bad={len(bad)} {bad[:2]}")
    ok &= not bad
    # reproducible from the fixed seed (own sampling rule, then the script's bytes)
    rng = random.Random(8)
    pick = rng.sample(dev_ns, 60) + rng.sample(test_ns, 60)
    rng.shuffle(pick)
    own = [f"m1p{n}" for n in pick]
    report("sheet_sampling_rule_seed_8", own == pairs, "dev sample(60) + test sample(60), random.Random(8), then shuffle")
    ok &= own == pairs
    if MAKE.exists():
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "regen.csv"
            p = subprocess.run([PY, str(MAKE), "--out", str(out)], capture_output=True, text=True, cwd=str(ROOT),
                               timeout=600)
            same = p.returncode == 0 and out.exists() and out.read_bytes() == raw
        report("sheet_regenerated_by_script_byte_identical", same, f"exit={p.returncode} {p.stderr.strip()[-100:]}")
        ok &= same
    else:
        report("sheet_regenerated_by_script_byte_identical", False, "scripts/r8_make_audit.py missing")
        ok = False
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sheet")
    a = ap.parse_args()
    try:
        ok = check_sheet(a.sheet) if a.sheet else check_ceiling()
    except Exception as e:  # a crashed checker is a failed checker
        report("checker_crashed", False, repr(e)[:300])
        ok = False
    sys.exit(0 if ok and all(RESULTS.values()) else 1)


if __name__ == "__main__":
    main()
