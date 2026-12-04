"""round-8 stage 2a: registered descriptive follow-ups (prereg section 6).

Computed once, after results/k8/stage2a_decision.json is committed; never able to change the decision.
(i)   AUROC own and foreign on the pre-cutoff non-excluded pairs and on all non-excluded pairs.
(ii)  AUROC own and foreign on the primary set split by whether the OWN description names the function
      (the case builder's rule in r8_build_adv_cases.py: word-boundary match of the pairs.jsonl func_name).
(iii) per arm, the number of cases whose stored p_vuln is exactly 0.0 or exactly 1.0, on the primary-set cases and on all cases.
AUROC is the gate's exact Mann-Whitney (VULNERABLE positive, ties 0.5); sets are built by the gate's own functions.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import r8_stage2a_gate as gate  # noqa: E402

OUT_REL = "results/k8/stage2a_followups.json"
RESULT_REL = {"own": "results/ci_ev_qwen3.8-27b_x1advown.json", "foreign": "results/ci_ev_qwen3.8-27b_x1advforeign.json"}


def names_function(func_name, description):
    return bool(re.search(r"\b" + re.escape(func_name) + r"\b", description))


def auroc_block(pairs, scores):
    """pairs: dicts with n and ids; scores: {arm: {(id, label): p}}. Returns n_pairs and the two AUROCs."""
    out = {"n_pairs": len(pairs)}
    for arm in ("own", "foreign"):
        if not pairs:
            out["auroc_" + arm] = None
            continue
        v = [scores[arm][(p["ids"][arm]["V"], "VULNERABLE")] for p in pairs]
        s = [scores[arm][(p["ids"][arm]["S"], "SAFE")] for p in pairs]
        out["auroc_" + arm] = float(gate.auroc_frac(v, s))
    return out


def saturation(scores, arm, case_keys):
    vals = [scores[arm][k] for k in case_keys]
    z, o = sum(1 for x in vals if x == 0.0), sum(1 for x in vals if x == 1.0)
    return {"n_cases": len(vals), "n_exactly_0": z, "n_exactly_1": o, "n_saturated": z + o,
            "fraction_saturated": (z + o) / len(vals) if vals else None}


def compute(primary, non, scores, own_desc, func_names):
    prim_n = {p["n"] for p in primary}
    pre = [p for p in non if p["n"] not in prim_n]
    named = [p for p in primary if names_function(func_names[p["n"]], own_desc[p["n"]])]
    named_n = {p["n"] for p in named}
    unnamed = [p for p in primary if p["n"] not in named_n]
    keys_primary = {arm: [(p["ids"][arm][k], lab) for p in primary for k, lab in (("V", "VULNERABLE"), ("S", "SAFE"))]
                    for arm in ("own", "foreign")}
    sat = {arm: {"primary_set": saturation(scores, arm, keys_primary[arm]),
                 "all_cases": saturation(scores, arm, sorted(scores[arm]))} for arm in ("own", "foreign")}
    over = any((sat[a]["primary_set"]["fraction_saturated"] or 0) > 0.05 for a in sat)
    return {
        "i_pre_cutoff_and_all_non_excluded": {"pre_cutoff_non_excluded": auroc_block(pre, scores),
                                              "all_non_excluded": auroc_block(non, scores)},
        "ii_primary_by_own_description_names_function": {"named": auroc_block(named, scores),
                                                         "not_named": auroc_block(unnamed, scores)},
        "iii_saturated_p_vuln": {"arms": sat, "caveat_over_5pct": over},
        "note": "descriptive only; computed once after the decision file; never changes the decision",
    }


def load_scores(root, rel):
    res = gate.load(Path(root) / rel)
    return {(r["id"], r["label"]): float(r["p_vuln"]) for r in res["per_case"]}


def main(argv=None):
    ap = argparse.ArgumentParser(description="round-8 stage 2a registered follow-ups")
    ap.add_argument("--root", default=str(gate.ROOT))
    ap.add_argument("--m0-root", default=str(Path.home() / "missions/cyberdef-live-m0"))
    a = ap.parse_args(argv)
    root = Path(a.root)
    if not (root / gate.DECISION_REL).is_file():
        print(f"r8_stage2a_followups: refused: {gate.DECISION_REL} is absent", file=sys.stderr)
        return 2
    out = root / OUT_REL
    if out.exists():
        print(f"r8_stage2a_followups: refused: {OUT_REL} exists (write-once)", file=sys.stderr)
        return 2
    try:
        pins = gate.load_pins(root)
        own_cases, _ = gate.open_cases(root, root / gate.CASE_REL["own"], "own", pins)
        for_cases, _ = gate.open_cases(root, root / gate.CASE_REL["foreign"], "foreign", pins)
        rows, dates, _ = gate.load_m0(a.m0_root, pins)
        pairs = gate.pair_table(own_cases, for_cases, rows, dates)
    except gate.Refused as e:
        print(f"r8_stage2a_followups: refused: {e}", file=sys.stderr)
        return 2
    non, primary, sizes = gate.split_sets(pairs)
    assert (len(primary), sizes["n_pre_cutoff"], len(non)) == (121, 270, 391), sizes
    scores = {arm: load_scores(root, RESULT_REL[arm]) for arm in ("own", "foreign")}
    for arm, cases in (("own", own_cases), ("foreign", for_cases)):
        assert set(scores[arm]) == {(c["id"], c["label"]) for c in cases}, arm
    own_desc = {int(re.fullmatch(r"m1p(\d+)", c["pair"]).group(1)): c["description"] for c in own_cases}
    func_names = {p["n"]: rows[p["n"]]["func_name"] for p in pairs}
    res = compute(primary, non, scores, own_desc, func_names)
    res["set_sizes"] = {"n_primary": len(primary), "n_pre_cutoff": sizes["n_pre_cutoff"], "n_all_non_excluded": len(non)}
    with open(out, "x", encoding="utf-8", newline="\n") as fh:
        json.dump(res, fh, indent=1)
        fh.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
