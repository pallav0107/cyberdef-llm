#!/usr/bin/env python3
"""Round-7 (K7) candidate E9: the per-case mean logit over the nine pinned round-6 adapters. Pure python, no model, no torch.

  python scripts/imp_k7_ensemble.py --selftest

z_i = mean over the 9 adapters of ln(p / (1 - p)), p = p_vuln of the case clipped to [1e-6, 1 - 1e-6]. Equal weights, nothing fitted, no
temperature, no stacking, no arm subset and no rank transform. A case's score is a function of its own nine p_vuln values only (it never
depends on another row, on the batch it is scored in or on the row order), which is the single-function legitimacy rule of the
pre-registration. Only the "id" and "p_vuln" fields of a result row are ever read. This module computes no summary statistic of the scores
and prints none; only the dev gate does that. Acceptance: acceptance/improve/check_k7_ensemble.py.
"""
from __future__ import annotations

import argparse
import math
import sys

ADAPTERS = ("vsp_sft_r1", "vsp_sft_r1_s1", "vsp_sft_r1_s2",
            "vsp_sft_r2", "vsp_sft_r2_s1", "vsp_sft_r2_s2",
            "vsp_final_k4b", "vsp_final_k4b_s1", "vsp_final_k4b_s2_r2")
CLIP = 1e-6


def _valid(p):
    return (isinstance(p, (int, float)) and not isinstance(p, bool)
            and math.isfinite(p) and 0.0 <= p <= 1.0)


def _logit(p):
    p = min(max(float(p), CLIP), 1.0 - CLIP)
    return math.log(p / (1.0 - p))


def score_row(p9):
    """Mean logit of exactly nine finite probabilities in [0, 1]; ValueError otherwise."""
    try:
        vals = list(p9)
    except TypeError:
        raise ValueError("score_row needs a sequence of 9 probabilities")
    if len(vals) != len(ADAPTERS):
        raise ValueError(f"score_row needs exactly {len(ADAPTERS)} values, got {len(vals)}")
    if not all(_valid(p) for p in vals):
        raise ValueError("every p must be a finite number in [0, 1]")
    return sum(_logit(p) for p in vals) / len(vals)


def _by_id(tag, rows):
    out = {}
    for r in rows:
        i, p = r["id"], r["p_vuln"]
        if i in out:
            raise ValueError(f"{tag}: id {i!r} appears twice")
        if not _valid(p):
            raise ValueError(f"{tag}: p_vuln of {i!r} is not a finite number in [0, 1]")
        out[i] = p
    return out


def ensemble(arms):
    """{id: z}. arms = {tag: [row, ...]} with exactly the 9 ADAPTERS as keys and one common id set; joined by id."""
    if not isinstance(arms, dict) or set(arms) != set(ADAPTERS):
        raise ValueError("arms must be exactly the 9 pinned adapters (no base, no extra, none missing)")
    cols = {t: _by_id(t, arms[t]) for t in ADAPTERS}
    ids = set(cols[ADAPTERS[0]])
    if any(set(c) != ids for c in cols.values()):
        raise ValueError("the arms do not cover the same ids")
    return {i: score_row([cols[t][i] for t in ADAPTERS]) for i in sorted(ids, key=str)}


def _selftest():
    bad = []

    def expect(name, ok):
        print(("ok   " if ok else "FAIL ") + name)
        if not ok:
            bad.append(name)
    expect("all 0.5 -> 0", score_row([0.5] * 9) == 0.0)
    expect("mean of logits", abs(score_row([0.9] * 9) - math.log(9.0)) < 1e-12)
    expect("p = 0 is clipped", abs(score_row([0.0] + [0.5] * 8) + math.log((1 - CLIP) / CLIP) / 9) < 1e-12)
    for name, p9 in (("8 values", [0.5] * 8), ("a NaN", [float("nan")] + [0.5] * 8), ("a bool", [True] + [0.5] * 8)):
        try:
            score_row(p9)
            expect(f"{name} refused", False)
        except ValueError:
            expect(f"{name} refused", True)
    rows = {t: [{"id": f"r{i}", "p_vuln": 0.1 + 0.08 * ((i + k) % 10)} for i in range(5)] for k, t in enumerate(ADAPTERS)}
    z = ensemble(rows)
    alone = ensemble({t: rows[t][2:3] for t in ADAPTERS})
    expect("a row scored alone equals its score in the batch", alone["r2"] == z["r2"])
    try:
        ensemble({**rows, "": rows[ADAPTERS[0]]})
        expect("a tenth (base) arm refused", False)
    except ValueError:
        expect("a tenth (base) arm refused", True)
    print("imp_k7_ensemble selftest " + ("PASS" if not bad else f"FAIL {bad}"))
    return 0 if not bad else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--selftest", action="store_true", required=True)
    ap.parse_args(argv)
    return _selftest()


if __name__ == "__main__":
    sys.exit(main())
