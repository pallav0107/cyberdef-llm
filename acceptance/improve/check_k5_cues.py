#!/usr/bin/env python3
"""Shortcut-cue checker for the K5d EXTERNAL items, judged against the K4b baseline already used for training.

Usage:
  .venv/bin/python acceptance/improve/check_k5_cues.py             all three K5d items files; exit 0 only if every rule holds
  .venv/bin/python acceptance/improve/check_k5_cues.py --selftest  balanced fixture passes; marker / skew / BOW mutants fail

External items = the items of a K5d file whose id is not an item id of the matching K4b file. Baseline = the K4b items of that
matching file whose domain is not linux (the V item's project != "linux"), computed at check time. For every pair (V, S) the
within-pair accuracy of a cue is the share of pairs in which the cue ranks V above S (a tie counts 0.5). Cues:
  LENGTH     code_chars          LINES      number of lines          LASTLINE   length of the last non-empty line, stripped
  BOW_LR     5-fold (by pair) cross-validated L2 logistic regression on the V-minus-S bag-of-tokens difference
             (tokens = TOKEN regex, log1p counts, tokens present in >= 5 training pairs)
Rules (rationale: real fix pairs carry these cues in the data already trained on; measured on results/vsp_pilot_k4b_items.json,
K4b non-linux pairs (834): LENGTH 0.065, LINES 0.150, LASTLINE 0.501, BOW_LR 0.902; K4b linux (617): 0.500 / 0.450 / 0.500 /
0.601; PrimeVul after the six rules: LENGTH 0.172, LINES 0.227, BOW_LR 0.786. The balanced_by_domain sampler equalises the A/B
length strata at train time. The risk guarded here is a NEW or STRONGER source-specific shortcut):
  LENGTH, LINES  |acc_ext - 0.5| <= |acc_baseline - 0.5|      BOW_LR  acc_ext <= acc_baseline
  LASTLINE       strict band [0.45, 0.55] (formatting / marker shortcut)
Both numbers are printed per cue. Fewer than 50 external pairs (or 50 baseline pairs) is a failure.
"""
from __future__ import annotations

import argparse
import json
import math
import shutil
import sys
import tempfile
import traceback
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import k5_common as K  # noqa: E402

BAND = (0.45, 0.55)
MIN_PAIRS = 50


def group(items):
    by = {}
    for it in items:
        by.setdefault(it.get("pair"), {})[it.get("label")] = it
    return [g for g in by.values() if "VULNERABLE" in g and "SAFE" in g]


def external_pairs(items, k4_ids):
    return [(g["VULNERABLE"]["code"], g["SAFE"]["code"]) for g in group([i for i in items if i.get("id") not in k4_ids])]


def baseline_pairs(k4_items):
    return [(g["VULNERABLE"]["code"], g["SAFE"]["code"]) for g in group(k4_items)
            if g["VULNERABLE"].get("project") != "linux"]


def acc(vals):
    return sum(1.0 if v > s else (0.5 if v == s else 0.0) for v, s in vals) / len(vals)


def last_len(code):
    ls = [ln.strip() for ln in code.split("\n") if ln.strip()]
    return len(ls[-1]) if ls else 0


def bow_vectors(codes, vocab):
    import numpy as np
    X = np.zeros((len(codes), len(vocab)))
    for i, c in enumerate(codes):
        for t, n in Counter(K.TOKEN.findall(c)).items():
            j = vocab.get(t)
            if j is not None:
                X[i, j] = math.log1p(n)
    return X


def bow_cv(pairs, folds=5, lam=1.0):
    import numpy as np
    from scipy.optimize import minimize
    tot = 0.0
    for f in range(folds):
        tr = [p for i, p in enumerate(pairs) if i % folds != f]
        te = [p for i, p in enumerate(pairs) if i % folds == f]
        df = Counter(t for v, s in tr for t in set(K.TOKEN.findall(v)) | set(K.TOKEN.findall(s)))
        vocab = {t: j for j, t in enumerate(sorted(t for t, c in df.items() if c >= 5))}
        if not vocab or not te:
            tot += 0.5 * len(te)
            continue
        D = bow_vectors([v for v, _ in tr], vocab) - bow_vectors([s for _, s in tr], vocab)
        X = np.vstack([D, -D])
        y = np.concatenate([np.ones(len(D)), np.zeros(len(D))])

        def loss(w):
            z = X @ w
            p = 1.0 / (1.0 + np.exp(-z))
            return (np.sum(np.logaddexp(0, z) - y * z) + 0.5 * lam * w @ w) / len(y), (X.T @ (p - y) + lam * w) / len(y)
        w = minimize(loss, np.zeros(len(vocab)), jac=True, method="L-BFGS-B", options={"maxiter": 200}).x
        T = bow_vectors([v for v, _ in te], vocab) - bow_vectors([s for _, s in te], vocab)
        sc = T @ w
        tot += sum(1.0 if x > 1e-9 else (0.5 if abs(x) <= 1e-9 else 0.0) for x in sc)
    return tot / len(pairs)


def measure(pairs):
    return {"LENGTH": acc([(len(v), len(s)) for v, s in pairs]),
            "LINES": acc([(v.count("\n"), s.count("\n")) for v, s in pairs]),
            "LASTLINE": acc([(last_len(v), last_len(s)) for v, s in pairs]),
            "BOW_LR": bow_cv(pairs)}


def judge(kind, pairs, base, F):
    if len(pairs) < MIN_PAIRS or len(base) < MIN_PAIRS:
        F.append(("PAIRS", f"{kind}: {len(pairs)} external / {len(base)} baseline pairs (< {MIN_PAIRS} each); the comparison would be vacuous"))
        return
    e, b = measure(pairs), measure(base)
    for name in ("LENGTH", "LINES"):
        if not abs(e[name] - 0.5) <= abs(b[name] - 0.5):
            F.append((name, f"{kind}: external {e[name]:.4f} is more skewed than the K4b non-linux baseline {b[name]:.4f}"))
    if not e["BOW_LR"] <= b["BOW_LR"]:
        F.append(("BOW_LR", f"{kind}: external {e['BOW_LR']:.4f} is above the K4b non-linux baseline {b['BOW_LR']:.4f}"))
    if not BAND[0] <= e["LASTLINE"] <= BAND[1]:
        F.append(("LASTLINE", f"{kind}: external {e['LASTLINE']:.4f} is outside {BAND} (baseline {b['LASTLINE']:.4f})"))
    print(f"  {kind}: " + "  ".join(f"{k} ext {e[k]:.3f} / base {b[k]:.3f}" for k in e), flush=True)


def run(w):
    F = []
    for kind in K.K5_FILES:
        obj, err = K.read_json(w["k5"][kind])
        k4, err4 = K.read_json(w["k4b"][kind])
        if err or err4 or not isinstance(obj.get("items"), list):
            F.append(("FILE", f"{kind}: {(err or err4 or 'no items list')[:160]} (not built yet)"))
            continue
        try:
            judge(kind, external_pairs(obj["items"], {i["id"] for i in k4["items"]}), baseline_pairs(k4["items"]), F)
        except Exception as exc:  # noqa: BLE001
            F.append(("INTERNAL", f"{kind}: {type(exc).__name__}: {exc} @ {traceback.extract_tb(exc.__traceback__)[-1].lineno}"))
    return F


# ------------------------------------------------------------------ selftest
MARK, PAD = "\nint k5_marker;", "\nint k5_pad_xx;"   # same length: a token shortcut with no length / last-line signal


def fixture_pairs(n=200, vfrac=0.5, marker=False, pad=False, tag="cu"):
    """V is the longer side in the first vfrac of every ten pairs."""
    out = []
    for i in range(n):
        base = K.gen_func(f"{tag}{i}", 6)
        longer = K.edit_func(base)
        v, s = (longer, base) if (i % 10) < round(vfrac * 10) else (base, longer)
        if marker:
            v += MARK
        if pad:
            v, s = v + MARK, s + PAD
        out.append((v, s))
    return out


def selftest():
    bad = []
    base = fixture_pairs(200, 0.3, tag="kb")   # skewed baseline, like real fix pairs

    def trial(name, pairs, expect, b=base):
        F = []
        judge("synthetic", pairs, b, F)
        codes = {c for c, _ in F}
        ok = (not F) if expect is None else (set(expect) <= codes)
        print(("ok   " if ok else "FAIL ") + f"{name}: failed {sorted(codes) or 'none'}", flush=True)
        if not ok:
            bad.append(name)
    trial("balanced external pairs pass against a skewed baseline", fixture_pairs(), None)
    trial("external equally skewed as the baseline passes", fixture_pairs(200, 0.3, tag="ex"), None)
    trial("mutant: a marker line appended to every vulnerable side", fixture_pairs(marker=True), ["LASTLINE", "BOW_LR"])
    trial("mutant: external more length-skewed than the baseline (V longer in 10%)", fixture_pairs(200, 0.1), ["LENGTH"])
    trial("mutant: BOW stronger than the baseline, length and last line balanced", fixture_pairs(pad=True), ["BOW_LR"])
    trial("mutant: only 20 external pairs", fixture_pairs(20), ["PAIRS"])
    tmp = Path(tempfile.mkdtemp(prefix="k5cues_"))
    try:
        w = {"k5": {}, "k4b": {}}
        for kind in K.K5_FILES:
            w["k4b"][kind] = tmp / f"k4_{kind}.json"
            w["k5"][kind] = tmp / f"k5_{kind}.json"
            k4 = []
            for i, (v, s) in enumerate(base + fixture_pairs(60, 0.5, tag="lx")):
                proj = "linux" if i >= len(base) else "other"
                k4 += [{"id": f"b{i}:V", "pair": f"b{i}", "label": "VULNERABLE", "code": v, "project": proj},
                       {"id": f"b{i}:S", "pair": f"b{i}", "label": "SAFE", "code": s, "project": proj}]
            K.write_json(w["k4b"][kind], {"items": k4})
            ext = []
            for i, (v, s) in enumerate(fixture_pairs(marker=(kind == "sft"))):
                ext += [{"id": f"x{i}:V", "pair": f"x{i}", "label": "VULNERABLE", "code": v},
                        {"id": f"x{i}:S", "pair": f"x{i}", "label": "SAFE", "code": s}]
            K.write_json(w["k5"][kind], {"items": k4 + ext})
        F = run(w)
        ok = F and all(m.startswith("sft:") for _, m in F) and {"LASTLINE", "BOW_LR"} <= {c for c, _ in F}
        print(("ok   " if ok else "FAIL ") + f"run(): only the marker-poisoned file is flagged ({len(F)} failures); linux baseline pairs ignored")
        if not ok:
            bad.append("run")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("check_k5_cues selftest " + ("PASS" if not bad else f"FAIL {bad}"))
    return 0 if not bad else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    F = run(K.real_world())
    for code, msg in F:
        print(f"FAIL {code} - {msg}")
    print("RESULT: " + ("FAIL" if F else "PASS") + f" ({len(F)} failures)")
    return 1 if F else 0


if __name__ == "__main__":
    sys.exit(main())
