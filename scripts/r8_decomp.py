#!/usr/bin/env python3
"""Variance decomposition of the retired F2 M1-test results (plan P3; descriptive only, logged as exposure).

  python scripts/r8_decomp.py --selftest
  python scripts/r8_decomp.py --real --out results/k8/decomp.json          the three pinned retired files
  python scripts/r8_decomp.py --input FILE --out OUT.json                  a pinned file, or a synthetic fixture

Model: score = b_i +/- delta/2 + e, with b_i the pair level (sd s_b) and e within-pair noise (sd s_e).
  d_i = s_vuln - s_safe has mean delta and variance 2 s_e^2;  m_i = (s_vuln + s_safe)/2 has variance s_b^2 + s_e^2/2, hence
  s_b^2 = var(m) - var(d)/4.  A pooled AUROC compares the vulnerable member of pair i with the safe member of pair j:
  implied pooled AUROC = Phi(delta / sqrt(2 s_b^2 + var(d))).  Scaling only the within-pair margin by k reaches 0.90 when
  k = z(0.90) sqrt(2 s_b^2 + var(d)) / delta.  Scores are logit(p_vuln); the same quantities on raw p_vuln are reported too.
The real run opens EXACTLY the three pinned files below (sha256 checked first); any other input is refused (exit 2) unless it is a
synthetic fixture (top-level "synthetic_fixture": true). The output lists the files opened: the next pre-registration must log
them as exposure of the M1-test pairs.
"""
import argparse
import hashlib
import json
import math
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
PINNED = {
    "results/ci_ev_vsp_sft_r2_m1test.json": "e876e0225496d7673e54e63076e5df55fb0e496dac7dbfd9b02dad63a0dd8f40",
    "results/ci_ev_vsp_sft_r2_s1_m1test.json": "0ef2449107f9265aef570679b6cb4c0affb49717de95503286b3435b86c8c3d5",
    "results/ci_ev_vsp_sft_r2_s2_m1test.json": "75fff8b559bc792a28f2b8e5688049e6b3c8163bc33cec97c87ea638f98ab6c5",
}
Z90 = 1.2815515655446004


class Refusal(Exception):
    pass


def phi(x):
    return 0.5 * (1 + math.erf(x / math.sqrt(2)))


def average_ranks(x):
    order = np.argsort(x, kind="mergesort")
    xs = x[order]
    ranks = np.empty(len(x))
    i = 0
    while i < len(x):
        j = i
        while j + 1 < len(x) and xs[j + 1] == xs[i]:
            j += 1
        ranks[order[i:j + 1]] = (i + j) / 2 + 1
        i = j + 1
    return ranks


def pooled_auroc(sv, ss):
    allv = np.concatenate([sv, ss])
    r = average_ranks(allv)
    nv, ns = len(sv), len(ss)
    return float((r[:nv].sum() - nv * (nv + 1) / 2) / (nv * ns))


def decompose(sv, ss):
    """sv, ss: score arrays of the vulnerable and safe member of each pair (same order)."""
    sv, ss = np.asarray(sv, float), np.asarray(ss, float)
    d, m = sv - ss, (sv + ss) / 2
    delta, var_d = float(d.mean()), float(d.var(ddof=1))
    var_m = float(m.var(ddof=1))
    sb2 = max(var_m - var_d / 4, 0.0)
    denom = math.sqrt(2 * sb2 + var_d)
    return {"n_pairs": int(len(sv)), "within_pair_margin_mean": delta, "within_pair_margin_sd": math.sqrt(var_d),
            "within_pair_noise_sd": math.sqrt(var_d / 2), "between_pair_sd": math.sqrt(sb2),
            "implied_pooled_auroc": phi(delta / denom),
            "empirical_pooled_auroc_of_retired_run": pooled_auroc(sv, ss),
            "within_pair_win_rate": float((d > 0).mean()),
            "margin_multiple_for_0.90": (Z90 * denom / delta) if delta > 0 else None}


def logit(p):
    p = np.clip(np.asarray(p, float), 1e-6, 1 - 1e-6)
    return np.log(p / (1 - p))


def pairs_from_per_case(per_case):
    by = {}
    for c in per_case:
        pid = c["id"].split(":")[2]
        by.setdefault(pid, {})[c["label"]] = c["p_vuln"]
    ids = sorted(by, key=int)
    for i in ids:
        if set(by[i]) != {"VULNERABLE", "SAFE"}:
            raise Refusal(f"pair {i} is not a complete pair")
    return np.array([by[i]["VULNERABLE"] for i in ids]), np.array([by[i]["SAFE"] for i in ids])


def analyse_doc(doc):
    pv, ps = pairs_from_per_case(doc["per_case"])
    return {"logit": decompose(logit(pv), logit(ps)), "raw_p_vuln": decompose(pv, ps), "n_pairs": int(len(pv))}


def load_checked(path, root=ROOT):
    """Return (doc, record) for a pinned file or a synthetic fixture; refuse anything else BEFORE parsing it."""
    p = Path(path)
    if not p.is_absolute():
        p = root / p
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    if sha in PINNED.values():
        return json.loads(raw), {"path": next(k for k, v in PINNED.items() if v == sha), "sha256": sha}
    try:
        doc = json.loads(raw)
    except ValueError:
        doc = None
    if isinstance(doc, dict) and doc.get("synthetic_fixture") is True:
        return doc, {"path": str(path), "sha256": sha, "synthetic": True}
    raise Refusal(f"{path}: sha256 {sha} is not one of the three pinned retired F2 M1-test files and is not a synthetic fixture")


def synth(n, delta, sb, se, seed):
    rng = np.random.default_rng(seed)
    b = rng.normal(0, sb, n)
    return b + delta / 2 + rng.normal(0, se, n), b - delta / 2 + rng.normal(0, se, n)


def synth_doc(n, delta, sb, se, seed):
    sv, ss = synth(n, delta, sb, se, seed)
    pc = []
    for i in range(n):
        pc.append({"id": f"m1:R2026-09:{i}:V", "label": "VULNERABLE", "p_vuln": float(1 / (1 + math.exp(-sv[i])))})
        pc.append({"id": f"m1:R2026-09:{i}:S", "label": "SAFE", "p_vuln": float(1 / (1 + math.exp(-ss[i])))})
    return {"synthetic_fixture": True, "per_case": pc}


def selftest():
    import tempfile
    n, delta, sb, se = 40000, 0.9, 1.1, 0.8
    sv, ss = synth(n, delta, sb, se, 8)
    r = decompose(sv, ss)
    assert abs(r["within_pair_margin_mean"] - delta) / delta < 0.05, r
    assert abs(r["between_pair_sd"] - sb) / sb < 0.05, r
    assert abs(r["within_pair_noise_sd"] - se) / se < 0.05, r
    assert abs(r["implied_pooled_auroc"] - r["empirical_pooled_auroc_of_retired_run"]) < 0.01, r
    # the closed form: a second parameter set
    sv, ss = synth(n, 0.4, 0.6, 1.0, 9)
    r2 = decompose(sv, ss)
    assert abs(r2["between_pair_sd"] - 0.6) / 0.6 < 0.05 and abs(r2["within_pair_margin_mean"] - 0.4) / 0.4 < 0.05, r2
    assert abs(r2["implied_pooled_auroc"] - r2["empirical_pooled_auroc_of_retired_run"]) < 0.01, r2
    with tempfile.TemporaryDirectory() as td:
        # a synthetic fixture is accepted and decomposed through the real code path
        fx = Path(td) / "fx.json"
        fx.write_text(json.dumps(synth_doc(3000, 0.9, 1.1, 0.8, 3)))
        doc, rec = load_checked(fx)
        out = analyse_doc(doc)
        assert rec.get("synthetic") and abs(out["logit"]["within_pair_margin_mean"] - 0.9) < 0.1, out
        # anything else is refused before it is parsed as a result
        other = Path(td) / "other.json"
        other.write_text(json.dumps({"per_case": synth_doc(50, 0.9, 1.1, 0.8, 4)["per_case"]}))
        try:
            load_checked(other)
            raise AssertionError("an unpinned non-synthetic file was accepted")
        except Refusal:
            pass
        tampered = Path(td) / "tampered.json"
        tampered.write_text(json.dumps({"synthetic_fixture": False, "per_case": []}))
        try:
            load_checked(tampered)
            raise AssertionError("synthetic_fixture false was accepted")
        except Refusal:
            pass
    print("selftest ok")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--real", action="store_true")
    ap.add_argument("--input")
    ap.add_argument("--out")
    a = ap.parse_args()
    if a.selftest:
        selftest()
        return
    if not a.out or not (a.real or a.input):
        print("need --out and --real or --input (or --selftest)", file=sys.stderr)
        sys.exit(2)
    out = Path(a.out)
    try:
        if out.exists():
            raise Refusal(f"{out} exists; the decomposition is write-once")
        paths = list(PINNED) if a.real else [a.input]
        opened, per_file = [], {}
        for p in paths:
            doc, rec = load_checked(p)
            opened.append(rec)
            per_file[rec["path"]] = analyse_doc(doc)
    except Refusal as e:
        print(f"refused: {e}", file=sys.stderr)
        sys.exit(2)
    res = {"opened_files": opened,
           "exposure_note": "descriptive read of retired F2 M1-test per-case scores; log these three files as exposure in the next "
                            "pre-registration. No other per-case file was opened.",
           "score": "logit(p_vuln); raw_p_vuln reported beside it",
           "model": "pair margin d = s_vuln - s_safe; s_b^2 = var(m) - var(d)/4; implied pooled AUROC = Phi(delta / sqrt(2 s_b^2 + var(d)))",
           "per_file": per_file}
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "x", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(res, indent=1, sort_keys=True) + "\n")
    print(json.dumps({k: v["logit"] for k, v in per_file.items()}, indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
