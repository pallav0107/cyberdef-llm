#!/usr/bin/env python3
"""Round-7 (K7) DESCRIPTIVE report on the M1-test read. It never decides anything and never affects MET.

  .venv/bin/python scripts/imp_k7_report.py --manifest M.json --out R.json [--m1-root DIR]   (cwd = the repo with the gate decision)
  .venv/bin/python scripts/imp_k7_report.py --subsets-only [--m1-root DIR]                     (no manifest, no score; JSON on stdout)

M.json is the imp_k7_target.py manifest. Exit 0 = report written, 2 = refusal (message on stderr, never a traceback, no --out written).
--out is write-once (open mode "x"). Everything else is found relative to this file (<script dir>/..): results/m1_test_cases.json,
results/m1_dev_cases.json, the three train items files, acceptance/improve/k7_pins.json and k6_pins.json (each file sha256-checked).
--m1-root (default $K5_M1_ROOT or ~/missions/cyberdef-live-m0) is read only for releases/R2026-NN/pairs.jsonl.

Validation is imp_k7_target.decide's input checks, in its order, through its own loaders (imported; decide() itself is never imported or called).
The round-6 descriptive items come from imp_k6_report (Ctx, model_report: pair accuracy and its repository-cluster 90% interval (seed 2),
pair-veto, fix-longer / vulnerable-longer strata, the outside-training / outside-VulSpot / outside-dev / excluding-duplicates subsets, per-month
AUROC). Added for round 7, for every carrier type (INC, E9, T1, T2):
  models        base, and seed_0..seed_2 (family carrier) or "ensemble" (E9: the mean-logit z); each also carries auroc_ci90 = the 5th and 95th
                percentile of the repository-cluster bootstrap AUROC (imp_k7_target's own computation and rng 1; the target records it too).
  members       E9 only: each of the nine members' AUROC and pair accuracy (descriptive).
  bow_lr        imp_bow_lr refitted on the carrier's training file: INC and T2 results/vsp_sft_k2_items.json; E9 each of the three files;
                T1 none (void: its training file was never built).
  round6_registered_criterion   INC only, "descriptive only": the (b) lower bound of AUROC(seed) - AUROC(base) at the 5th percentile under the
                pair bootstrap (default_rng(0)) and the repository-cluster bootstrap (default_rng(1)), 10,000 resamples each, as round 6
                registered, and whether each seed would meet round 6's registered target ((a) AUROC >= 0.70, (b) both bounds > 0, (c) the
                five baselines by > 2 SE); all_seeds_meet = round 6's rule (every seed). imp_k7_target records (b) at the 2.5th only.
Acceptance: acceptance/improve/check_k7_report.py.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "src"))
sys.dont_write_bytecode = True
import imp_bow_lr as bow  # noqa: E402
import imp_k6_report as R6  # noqa: E402
import imp_k7_target as T  # noqa: E402

K2_ITEMS, ITEMS, K4B_ITEMS = R6.TRAIN_FILES[1], R6.TRAIN_FILES[0], R6.TRAIN_FILES[2]
BOW_FILES = {"INC": [K2_ITEMS], "T2": [K2_ITEMS], "E9": [ITEMS, K2_ITEMS, K4B_ITEMS], "T1": []}
ROUND6_PERCENTILE = 5          # round 6's registered (b): one-sided 95% lower bound
PAIR_RNG = 0                   # the pair bootstrap, as imp_k7_target and round 6


# ------------------------------------------------------------------ inputs and validation
def check_pinned_files(pins7):
    """every results file the report reads is the pinned one: dev / test / k2 items against k7_pins.json, the other two items files against k6_pins.json."""
    pins6 = T.load(R6.PINS)
    for rel, pins in ((T.DEV_KEY, pins7), (T.TEST_KEY, pins7), (K2_ITEMS, pins7), (ITEMS, pins6), (K4B_ITEMS, pins6)):
        if not pins.get(rel) or T.sha(ROOT / rel) != pins[rel]:
            raise T.Refused(f"{rel} is not the pinned file")


def validate(m, out):
    """imp_k7_target.decide's checks, in its order. Returns (cases, test sha, decision, base scores by key, score vectors, members, ledger)."""
    if not isinstance(m, dict) or any(k not in m for k in ("test_cases", "gate_decision", "base", "adapters")):
        raise T.Refused("manifest needs test_cases, gate_decision, base, adapters")
    if Path(out).exists():
        raise T.Refused(f"{out} exists (write-once)")
    pins = T.load(ROOT.joinpath(*T.PINS_REL))
    csha = T.sha(m["test_cases"])
    pin = pins.get(T.TEST_KEY)
    if csha != pin:
        raise T.Refused("the cases file is not the pinned m1 test file")
    T.check_order(ROOT)
    dec = T.read_decision(m["gate_decision"], pins, ROOT)
    T.check_strays(ROOT, dec["carrier_adapters"])
    check_pinned_files(pins)
    cases = T.load(m["test_cases"]).get("cases")
    if not isinstance(cases, list) or not cases:
        raise T.Refused("the test cases file has no cases")
    base = T.scores(m["base"], cases, "", pin)
    vecs = T.score_vectors(m, dec, cases, pin)
    ledger = T.check_ledger(m, [m["base"]] + m["adapters"], T.LEDGER_SET)
    members = None
    if dec["carrier"] == "E9":
        members = {t: T.scores(e, cases, t, pin, dec["carrier_adapter_sha256"][t]) for e, t in zip(m["adapters"], dec["carrier_adapters"])}
    return cases, csha, dec, base, vecs, members, ledger


# ------------------------------------------------------------------ bootstrap numbers
def boot_numbers(cases, base_vec, vecs):
    """per score (K7 target's own computation): the cluster-bootstrap AUROC 90% interval and baselines; per score (round 6): the (b) bounds at the
    5th percentile (pair rng 0, cluster rng 1) and whether round 6's registered target would be met. Returns (base ci90, [row per score])."""
    codes = [c["code"] for c in cases]
    models = {"base": T.arrays(cases, base_vec), **{f"s{i}": T.arrays(cases, v) for i, v in enumerate(vecs)},
              **{k: T.arrays(cases, T.baseline_scores(codes, k)) for k in T.BASELINES}}
    n = len(models["base"][0])
    idx = np.random.default_rng(PAIR_RNG).integers(0, n, size=(T.RESAMPLES, n))
    w, _ = T.cluster_weights(cases)
    full = {k: T.full_auc(v, s) for k, (v, s) in models.items()}
    boot = {k: T.boot_auc(v[idx], s[idx]) for k, (v, s) in models.items()}
    names = ["base"] + [f"s{i}" for i in range(len(vecs))]
    cboot = {k: T.weighted_auc(w, *models[k]) for k in names}
    ctx = {"full": full, "boot": boot}
    rows = []
    for i in range(len(vecs)):
        k = f"s{i}"
        tgt, _ = T.score_row(full[k], (*models[k], {"s": boot[k], "base": boot["base"]}, {"s": cboot[k], "base": cboot["base"]}), ctx)
        lb = float(np.percentile(boot[k] - boot["base"], ROUND6_PERCENTILE))
        lbc = float(np.percentile(cboot[k] - cboot["base"], ROUND6_PERCENTILE))
        base_rows = {b: tgt[b] for b in T.BASELINES}
        c_ok = all(full[k] - r["baseline_auroc"] > 2 * r["se"] for r in base_rows.values())
        meets = {"a_auroc_ge_0.70": bool(full[k] >= T.AUROC_70), "b_pair_lb_gt_0": bool(lb > 0), "b_cluster_lb_gt_0": bool(lbc > 0), "c_baselines_2se": bool(c_ok)}
        rows.append({"auroc_ci90": tgt["auroc_ci90"], "baselines": base_rows,
                     "round6": {"lb_vs_base_p5": lb, "lb_vs_base_cluster_p5": lbc, **meets, "would_meet_round6": all(meets.values())}})
    return [float(np.percentile(cboot["base"], 5)), float(np.percentile(cboot["base"], 95))], rows


def bow_reference(ctx, rel):
    """imp_bow_lr's TF-IDF 1-2gram logistic regression (C=1) fitted on the items file rel only, scored on the test cases (deterministic)."""
    items = T.load(ROOT / rel)["items"]
    codes = [it["code"] for it in items]
    vocab, index = bow.build_vocab(codes)
    ctr = bow.count_matrix(codes, index)
    idf = bow.idf_vector(ctr, len(codes))
    wts = bow.fit_lr(bow.tfidf(ctr, idf), [1 if it["label"] == "VULNERABLE" else 0 for it in items])
    cte = bow.tfidf(bow.count_matrix([c["code"] for c in ctx.cases], index), idf)
    V, S = T.arrays(ctx.cases, [float(p) for p in bow.predict_p(cte, wts)])
    return {"auroc": T.full_auc(V, S), "pair_accuracy": float(R6.pair_acc(V, S).mean())}


# ------------------------------------------------------------------ the report
def by_key(cases, vec):
    return {(c["id"], c["label"]): float(v) for c, v in zip(cases, vec)}


def build_report(ctx, csha, dec, base, vecs, members, ledger):
    cases = ctx.cases
    carrier, ads = dec["carrier"], dec["carrier_adapters"]
    base_vec = np.array([base[k] for k in ctx.keys], float)
    ci_base, rows = boot_numbers(cases, base_vec, vecs)
    names = [f"seed_{i}" for i in range(len(vecs))] if carrier != "E9" else ["ensemble"]
    models = {"base": {**R6.model_report(ctx, "", base), "auroc_ci90": ci_base}}
    for name, vec, row, ad in zip(names, vecs, rows, ads if carrier != "E9" else [list(ads)]):
        models[name] = {**R6.model_report(ctx, ad, by_key(cases, vec)), "auroc_ci90": row["auroc_ci90"]}
    rep = {"descriptive_only": True, "test_cases_sha256": csha, "carrier": carrier, "route": dec.get("route"), "carrier_adapters": list(ads),
           "n_pairs": len(ctx.first), "n_clusters": ctx.n_clusters, "subset_sizes": ctx.sizes(), "models": models,
           "bow_lr": {rel: {"train_file": rel, **bow_reference(ctx, rel)} for rel in BOW_FILES[carrier]}, "ci_runs": ledger}
    if members is not None:
        rep["members"] = {t: {"auroc": T.full_auc(*T.arrays(cases, [g[k] for k in ctx.keys])),
                              "pair_accuracy": float(R6.pair_acc(*T.arrays(cases, [g[k] for k in ctx.keys])).mean())} for t, g in members.items()}
    if carrier == "INC":
        per = [{"adapter": ad, "auroc": models[n]["auroc"], **row["round6"], "baselines": row["baselines"]} for n, ad, row in zip(names, ads, rows)]
        rep["round6_registered_criterion"] = {"descriptive_only": True, "percentile": ROUND6_PERCENTILE, "resamples": T.RESAMPLES, "per_seed": per,
                                              "all_seeds_meet": all(p["would_meet_round6"] for p in per)}
    return rep


# ------------------------------------------------------------------ entry point
def write_once(out, report):
    try:
        with open(out, "x", encoding="utf-8", newline="\n") as fh:
            json.dump(report, fh, indent=1)
            fh.write("\n")
    except FileExistsError:
        raise T.Refused(f"{out} exists (write-once)")


def run(a):
    m1_root = a.m1_root or os.environ.get("K5_M1_ROOT") or str(Path.home() / "missions/cyberdef-live-m0")
    if a.subsets_only:
        check_pinned_files(T.load(ROOT.joinpath(*T.PINS_REL)))
        print(json.dumps({"subset_sizes": R6.Ctx(R6.load_cases(T.TEST_KEY), m1_root).sizes()}, indent=1))
        return 0
    if not a.manifest or not a.out:
        raise T.Refused("--manifest and --out are required (or --subsets-only)")
    cases, csha, dec, base, vecs, members, ledger = validate(T.load(a.manifest), a.out)
    write_once(a.out, build_report(R6.Ctx(cases, m1_root), csha, dec, base, vecs, members, ledger))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--manifest")
    ap.add_argument("--out")
    ap.add_argument("--m1-root")
    ap.add_argument("--subsets-only", action="store_true")
    a = ap.parse_args(argv)
    try:
        return run(a)
    except (T.Refused, R6.T.Refused) as e:
        print(f"refused: {e}", file=sys.stderr)
        return 2
    except Exception as e:   # never a traceback
        print(f"refused: invalid input ({type(e).__name__}: {e})", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
