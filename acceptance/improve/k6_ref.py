"""Reference (fixture) implementations of scripts/imp_k6_gate.py and scripts/imp_k6_target.py, for the checkers' --selftest only.

They implement the spec as the checkers read it, so the checkers can prove they accept a correct implementation and reject each
mutant of it. They are NOT the build: nothing under scripts/ is created or read as a source here. Mutants are made by exact text
replacement (k6_common.mutate); an anchor that no longer occurs is a checker bug and raises FixtureError.
"""
from __future__ import annotations

GATE_SRC = r'''#!/usr/bin/env python3
"""Fixture gate (checker selftest only)."""
import argparse
import bisect
import hashlib
import json
import math
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PINS = HERE.parent / "acceptance" / "improve" / "k6_pins.json"
GO_MEAN_MIN = 0.70
MODEL = "Qwen/Qwen3.8-27B"
FAMILIES = {"F1": ["vsp_sft_r1", "vsp_sft_r1_s1", "vsp_sft_r1_s2"],
            "F2": ["vsp_sft_r2", "vsp_sft_r2_s1", "vsp_sft_r2_s2"],
            "F3": ["vsp_final_k4b", "vsp_final_k4b_s1", "vsp_final_k4b_s2_r2"]}
TIE_ORDER = ["F3", "F2", "F1"]
REFUSED_ADAPTER = "vsp_final_k4b_s2"
FORBIDDEN_SHA_PREFIX = "543c4346"
FORBIDDEN_SHAS = __FORBIDDEN__
FORBIDDEN_NAME = re.compile(r"vsp_?t|m1_test|m1_cases", re.I)


class Refused(Exception):
    pass


def sha(path):
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError as e:
        raise Refused(f"cannot read {path}: {e}")


def load(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise Refused(f"cannot read JSON {path}: {e}")


def check_name(path):
    if FORBIDDEN_NAME.search(str(path)):
        raise Refused(f"input {path} names a forbidden set")


def auroc(pos, neg):
    neg = sorted(neg)
    tot = 0.0
    for p in pos:
        lo, hi = bisect.bisect_left(neg, p), bisect.bisect_right(neg, p)
        tot += lo + 0.5 * (hi - lo)
    return tot / (len(pos) * len(neg))


def scores(entry, cases, want_adapter, pin):
    if not isinstance(entry, dict) or any(k not in entry for k in ("result", "provenance", "adapter", "run_id")):
        raise Refused("an entry lacks result / provenance / adapter / run_id")
    check_name(entry["result"])
    check_name(entry["provenance"])
    if entry["adapter"] != want_adapter:
        raise Refused(f"adapter {entry['adapter']!r} where {want_adapter!r} is required")
    prov = load(entry["provenance"])
    if prov.get("result_sha256") != sha(entry["result"]):  # PROV_SHA
        raise Refused("provenance result_sha256 does not match the result file")
    if prov.get("cases_file_sha256") != pin:  # PROV_CASES
        raise Refused("provenance cases_file_sha256 is not the pinned m1 dev sha")
    inp = prov.get("inputs") or {}
    if inp.get("model") != MODEL:  # PROV_MODEL
        raise Refused("provenance model is not " + MODEL)
    if inp.get("adapter") != entry["adapter"]:  # PROV_ADAPTER
        raise Refused("provenance adapter differs from the manifest adapter")
    if inp.get("scorer") != "selective":  # PROV_SCORER
        raise Refused("provenance inputs.scorer is not selective")
    g = prov.get("git") if isinstance(prov.get("git"), dict) else {}
    if g.get("dirty") is not False:  # PROV_DIRTY
        raise Refused("provenance git.dirty is not False")
    if g.get("ref") != "refs/heads/k6":  # PROV_REF
        raise Refused("provenance git.ref is not refs/heads/k6")
    ci = prov.get("ci") if isinstance(prov.get("ci"), dict) else {}
    if not isinstance(entry["run_id"], str):  # RUNID_TYPE
        raise Refused("an entry run_id is not a string")
    if ci.get("run_id") != entry["run_id"]:  # RUNID
        raise Refused("the entry run_id differs from the provenance ci.run_id")
    pc = load(entry["result"]).get("per_case")
    if not isinstance(pc, list):
        raise Refused("result has no per_case list")
    want = {(c["id"], c["label"]) for c in cases}
    got = {}
    for r in pc:
        key = (r.get("id"), r.get("label"))
        p = r.get("p_vuln")
        if isinstance(p, bool) or not isinstance(p, (int, float)) or not math.isfinite(p):
            raise Refused(f"per_case {key} has a non-finite or non-numeric p_vuln")
        if key in got:  # DUP
            raise Refused(f"per_case {key} appears twice")
        got[key] = float(p)
    if set(got) != want:  # COVER
        raise Refused("per_case does not cover the dev rows exactly")
    return got


def split(cases, got):
    pos = [got[(c["id"], c["label"])] for c in cases if c["label"] == "VULNERABLE"]
    neg = [got[(c["id"], c["label"])] for c in cases if c["label"] == "SAFE"]
    return auroc(pos, neg)


def decide(m, out):
    if not isinstance(m, dict) or not isinstance(m.get("arms"), dict) or "dev_cases" not in m:
        raise Refused("manifest needs dev_cases and arms")
    check_name(m["dev_cases"])  # NAME
    if out and Path(out).exists():  # WRITE_ONCE
        raise Refused(f"{out} exists (write-once)")
    csha = sha(m["dev_cases"])
    if csha.startswith(FORBIDDEN_SHA_PREFIX) or csha in FORBIDDEN_SHAS:  # FORBIDDEN_SHA
        raise Refused("the cases file is a forbidden set (by content)")
    pin = load(PINS).get("results/m1_dev_cases.json")
    if csha != pin:
        raise Refused("the cases file is not the pinned m1 dev file")
    arms = m["arms"]
    if set(arms) - {"base", "F1", "F2", "F3"}:
        raise Refused(f"unknown arm key(s) {sorted(set(arms) - {'base', 'F1', 'F2', 'F3'})}")
    for k in ("base", "F1", "F2", "F3"):
        if k not in arms:
            raise Refused(f"arm {k} missing")
    for f in FAMILIES:
        if not isinstance(arms[f], list) or len(arms[f]) != 3:  # THREE
            raise Refused(f"family {f} must have exactly 3 entries")
    for e in [arms["base"]] + arms["F1"] + arms["F2"] + arms["F3"]:
        if isinstance(e, dict) and e.get("adapter") == REFUSED_ADAPTER:  # K4B_S2
            raise Refused(f"adapter {REFUSED_ADAPTER} is refused")
    cases = load(m["dev_cases"]).get("cases")
    base = scores(arms["base"], cases, "", pin)
    base_auc = split(cases, base)
    fam = {}
    for f in TIE_ORDER:
        aucs = []
        for e, ad in zip(arms[f], FAMILIES[f]):
            aucs.append(split(cases, scores(e, cases, ad, pin)))
        fam[f] = {"seed_aurocs": aucs, "mean": sum(aucs) / 3.0, "adapters": FAMILIES[f]}
    lpos = [float(len(c["code"])) for c in cases if c["label"] == "VULNERABLE"]
    lneg = [float(len(c["code"])) for c in cases if c["label"] == "SAFE"]
    la = auroc(lpos, lneg)
    leff = max(la, 1 - la)  # LEN_DIR
    best = None
    for f in TIE_ORDER:
        if best is None or fam[f]["mean"] > fam[best]["mean"]:  # WINNER
            best = f
    w = fam[best]
    reasons = []
    if not w["mean"] >= GO_MEAN_MIN:  # MEAN
        reasons.append(f"winner mean AUROC {w['mean']:.4f} is below {GO_MEAN_MIN}")
    if not all(a > base_auc for a in w["seed_aurocs"]):  # SEEDS
        reasons.append("a winner seed AUROC is not above the base AUROC")
    if not w["mean"] > leff:  # LEN
        reasons.append("winner mean AUROC is not above the length baseline AUROC")
    dec = {"decision": "NO-GO" if reasons else "GO", "winner": best, "winner_adapters": list(FAMILIES[best]),
           "families": fam, "base_auroc": base_auc, "length_auroc": leff, "reasons": reasons, "dev_cases_sha256": csha,  # REC_SHA
           "run_ids": {"base": arms["base"]["run_id"], **{f: [e["run_id"] for e in arms[f]] for f in FAMILIES}}}  # REC_RUNIDS
    if out:
        try:
            with open(out, "x", encoding="utf-8") as fh:
                json.dump(dec, fh, indent=1)
        except FileExistsError:
            raise Refused(f"{out} exists (write-once)")
    print(dec["decision"], best)
    return 3 if reasons else 0


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest")
    ap.add_argument("--out")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(argv)
    if a.selftest:
        print("selftest ok")
        return 0
    try:
        if not a.manifest:
            raise Refused("--manifest is required")
        return decide(load(a.manifest), a.out)
    except Refused as e:
        print(f"refused: {e}", file=sys.stderr)
        return 2
    except Exception as e:  # never a traceback
        print(f"refused: invalid input ({type(e).__name__}: {e})", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
'''

TARGET_SRC = r'''#!/usr/bin/env python3
"""Fixture target (checker selftest only)."""
import argparse
import hashlib
import json
import math
import subprocess
import sys
from pathlib import Path

import numpy as np
from scipy.stats import rankdata

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
from imp_verdict import baseline_scores  # noqa: E402

PINS = ROOT / "acceptance" / "improve" / "k6_pins.json"
DEV_KEY, TEST_KEY = "results/m1_dev_cases.json", "results/m1_test_cases.json"
MODEL = "Qwen/Qwen3.8-27B"
AUROC_MIN = 0.70
RESAMPLES = 10000
BASELINES = ("length", "lines", "if_count", "static_count", "function_count")
FAMILIES = {"F1": ["vsp_sft_r1", "vsp_sft_r1_s1", "vsp_sft_r1_s2"],
            "F2": ["vsp_sft_r2", "vsp_sft_r2_s1", "vsp_sft_r2_s2"],
            "F3": ["vsp_final_k4b", "vsp_final_k4b_s1", "vsp_final_k4b_s2_r2"]}
REFUSED_ADAPTER = "vsp_final_k4b_s2"


class Refused(Exception):
    pass


def sha(path):
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError as e:
        raise Refused(f"cannot read {path}: {e}")


def load(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise Refused(f"cannot read JSON {path}: {e}")


def scores(entry, cases, want_adapter, pin):
    if not isinstance(entry, dict) or any(k not in entry for k in ("result", "provenance", "adapter", "run_id")):
        raise Refused("an entry lacks result / provenance / adapter / run_id")
    if entry["adapter"] != want_adapter:
        raise Refused(f"adapter {entry['adapter']!r} where {want_adapter!r} is required")
    prov = load(entry["provenance"])
    if prov.get("result_sha256") != sha(entry["result"]):  # PROV_SHA
        raise Refused("provenance result_sha256 does not match the result file")
    if prov.get("cases_file_sha256") != pin:  # PROV_CASES
        raise Refused("provenance cases_file_sha256 is not the pinned m1 test sha")
    inp = prov.get("inputs") or {}
    if inp.get("model") != MODEL:  # PROV_MODEL
        raise Refused("provenance model is not " + MODEL)
    if inp.get("adapter") != entry["adapter"]:  # PROV_ADAPTER
        raise Refused("provenance adapter differs from the manifest adapter")
    if inp.get("scorer") != "selective":  # PROV_SCORER
        raise Refused("provenance inputs.scorer is not selective")
    g = prov.get("git") if isinstance(prov.get("git"), dict) else {}
    if g.get("dirty") is not False:  # PROV_DIRTY
        raise Refused("provenance git.dirty is not False")
    if g.get("ref") != "refs/heads/k6":  # PROV_REF
        raise Refused("provenance git.ref is not refs/heads/k6")
    ci = prov.get("ci") if isinstance(prov.get("ci"), dict) else {}
    if not isinstance(entry["run_id"], str):  # RUNID_TYPE
        raise Refused("an entry run_id is not a string")
    if ci.get("run_id") != entry["run_id"]:  # RUNID
        raise Refused("the entry run_id differs from the provenance ci.run_id")
    pc = load(entry["result"]).get("per_case")
    if not isinstance(pc, list):
        raise Refused("result has no per_case list")
    want = {(c["id"], c["label"]) for c in cases}
    got = {}
    for r in pc:
        key = (r.get("id"), r.get("label"))
        p = r.get("p_vuln")
        if isinstance(p, bool) or not isinstance(p, (int, float)) or not math.isfinite(p):
            raise Refused(f"per_case {key} has a non-finite or non-numeric p_vuln")
        if key in got:  # DUP
            raise Refused(f"per_case {key} appears twice")
        got[key] = float(p)
    if set(got) != want:  # COVER
        raise Refused("per_case does not cover the test rows exactly")
    return got


def arrays(cases, vals):
    pairs = {}
    for c, v in zip(cases, vals):
        pairs.setdefault(c["pair"], {})[c["label"]] = v
    for k, d in pairs.items():
        if set(d) != {"VULNERABLE", "SAFE"}:
            raise Refused(f"pair {k} is not one VULNERABLE and one SAFE case")
    return np.array([d["VULNERABLE"] for d in pairs.values()]), np.array([d["SAFE"] for d in pairs.values()])


def boot_auc(V, S):
    n = V.shape[1]
    r = rankdata(np.concatenate([V, S], axis=1), axis=1)
    return (r[:, :n].sum(axis=1) - n * (n + 1) / 2.0) / (n * n)


def full_auc(v, s):
    n = len(v)
    r = rankdata(np.concatenate([v, s]))
    return float((r[:n].sum() - n * (n + 1) / 2.0) / (n * n))


def pair_meta(cases):
    meta = {}
    for c in cases:
        e = meta.setdefault(c["pair"], {"project": str(c["project"]).strip().lower()})  # NORM
        e["vc" if c["label"] == "VULNERABLE" else "sc"] = c["code_chars"]
    return list(meta.values())


def cluster_weights(meta):
    ids = {}
    cl = np.array([ids.setdefault(e["project"], len(ids)) for e in meta])
    k = len(ids)
    idx = np.random.default_rng(1).integers(0, k, size=(RESAMPLES, k))
    counts = np.bincount((idx + np.arange(RESAMPLES)[:, None] * k).ravel(), minlength=RESAMPLES * k).reshape(RESAMPLES, k).astype(float)
    return counts[:, cl], k


def weighted_auc(W, V, S):
    M = (V[:, None] > S[None, :]).astype(float) + 0.5 * (V[:, None] == S[None, :])
    return ((W @ M) * W).sum(axis=1) / W.sum(axis=1) ** 2


def strat(meta, V, S):
    sl = np.array([e["sc"] > e["vc"] for e in meta])
    vl = np.array([e["vc"] > e["sc"] for e in meta])
    return {"safe_longer": full_auc(V[sl], S[sl]) if sl.any() else None,
            "vulnerable_longer": full_auc(V[vl], S[vl]) if vl.any() else None,
            "n_pairs_safe_longer": int(sl.sum()), "n_pairs_vulnerable_longer": int(vl.sum())}


def git_ok(dec_path):
    parent, name = str(dec_path.resolve().parent), dec_path.name
    if subprocess.run(["git", "-C", parent, "ls-files", "--error-unmatch", name], capture_output=True).returncode != 0:  # GIT_TRACKED
        raise Refused("the gate decision file is not tracked by git")
    if subprocess.run(["git", "-C", parent, "diff", "--quiet", "HEAD", "--", name], capture_output=True).returncode != 0:  # GIT_CLEAN
        raise Refused("the gate decision file differs from HEAD")


def decide(m, out, pins=PINS, root=ROOT):
    if not isinstance(m, dict) or any(k not in m for k in ("test_cases", "gate_decision", "base", "seeds")):
        raise Refused("manifest needs test_cases, gate_decision, base, seeds")
    if out and Path(out).exists():  # WRITE_ONCE
        raise Refused(f"{out} exists (write-once)")
    csha = sha(m["test_cases"])
    pin = load(pins).get(TEST_KEY)
    if csha != pin:
        raise Refused("the cases file is not the pinned m1 test file")
    dec_path = Path(m["gate_decision"])
    if not dec_path.is_file():
        raise Refused("gate decision file missing")
    if dec_path.resolve() != (Path(root) / "results" / "k6" / "gate_decision.json").resolve():  # DEC_PATH
        raise Refused("the gate decision is not <repo root>/results/k6/gate_decision.json")
    dec = load(dec_path)
    if not isinstance(dec, dict) or dec.get("decision") != "GO":  # DEC_GO
        raise Refused("the gate decision is not GO")
    git_ok(dec_path)
    dev_pin = load(pins).get(DEV_KEY)
    if not dev_pin or dec.get("dev_cases_sha256") != dev_pin:  # DEC_SHA
        raise Refused("the gate decision dev_cases_sha256 is not the pinned m1 dev sha")
    win = dec.get("winner_adapters")
    if win not in list(FAMILIES.values()):  # DEC_FAMILY
        raise Refused("the gate decision winner_adapters is not exactly one family")
    seeds = m["seeds"]
    if not isinstance(seeds, list) or len(seeds) != 3:
        raise Refused("seeds must be exactly 3 entries")
    adapters = [e.get("adapter") if isinstance(e, dict) else None for e in seeds]
    if REFUSED_ADAPTER in adapters or (isinstance(m["base"], dict) and m["base"].get("adapter") == REFUSED_ADAPTER):
        raise Refused(f"adapter {REFUSED_ADAPTER} is refused")
    if adapters != win:  # ADAPTER_ORDER
        raise Refused("seed adapters differ from the gate's winner_adapters")
    cases = load(m["test_cases"]).get("cases")
    base = scores(m["base"], cases, "", pin)
    sc = [scores(e, cases, ad, pin) for e, ad in zip(seeds, adapters)]
    key = [(c["id"], c["label"]) for c in cases]
    codes = [c["code"] for c in cases]
    models = {"base": arrays(cases, [base[k] for k in key])}
    for i, s in enumerate(sc):
        models[f"s{i}"] = arrays(cases, [s[k] for k in key])
    for kind in BASELINES:  # BASELINE_KINDS
        models[kind] = arrays(cases, baseline_scores(codes, kind))
    n = len(models["base"][0])
    idx = np.random.default_rng(0).integers(0, n, size=(RESAMPLES, n))
    full = {k: full_auc(v, s) for k, (v, s) in models.items()}
    boot = {k: boot_auc(v[idx], s[idx]) for k, (v, s) in models.items()}
    meta = pair_meta(cases)
    W, ncl = cluster_weights(meta)
    cboot = {k: weighted_auc(W, *models[k]) for k in ["base"] + [f"s{i}" for i in range(3)]}
    reasons, per = [], []
    failed = set()

    def bad(i, msg):
        reasons.append(msg)
        failed.add(i)
    for i in range(3):
        a = full[f"s{i}"]
        V, S = models[f"s{i}"]
        acc = (V > S).astype(float) + 0.5 * (V == S)
        accb = (W @ acc) / W.sum(axis=1)
        row = {"adapter": adapters[i], "auroc": a}
        if not a >= AUROC_MIN:  # A_MIN
            bad(i, f"seed {i} AUROC {a:.4f} is below {AUROC_MIN}")
        d = boot[f"s{i}"] - boot["base"]
        lb = float(np.percentile(d, 5))
        row["lb_vs_base"] = lb
        if not lb > 0:  # B_LB
            bad(i, f"seed {i} paired-bootstrap lower bound vs base is {lb:.4f}")
        clb = float(np.percentile(cboot[f"s{i}"] - cboot["base"], 5))
        row["lb_vs_base_cluster"] = clb
        if not clb > 0:  # CLUSTER_LB
            bad(i, f"seed {i} repository-cluster bootstrap lower bound vs base is {clb:.4f}")
        for kind in BASELINES:
            b = full[kind]
            e = max(b, 1 - b)
            bb = boot[kind] if b >= 0.5 else 1 - boot[kind]
            dd = boot[f"s{i}"] - bb
            se = float(np.std(dd))
            if not a - e > 2 * se:  # C_SE
                bad(i, f"seed {i} AUROC minus {kind} baseline is not above 2 SE")
            row[kind] = {"baseline_auroc": e, "se": se}
        row["pair_accuracy"] = float(acc.mean())
        row["pair_accuracy_ci90"] = [float(np.percentile(accb, 5)), float(np.percentile(accb, 95))]
        row["stratum_auroc"] = strat(meta, V, S)
        per.append(row)
    res = {"decision": "NOT MET" if failed else "MET", "reasons": reasons, "per_seed": per, "base_auroc": full["base"],
           "base_stratum_auroc": strat(meta, *models["base"]), "n_clusters": ncl}
    if out:
        try:
            with open(out, "x", encoding="utf-8") as fh:
                json.dump(res, fh, indent=1)
        except FileExistsError:
            raise Refused(f"{out} exists (write-once)")
    print(res["decision"])
    return 3 if failed else 0


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest")
    ap.add_argument("--out")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(argv)
    if a.selftest:
        print("selftest ok")
        return 0
    try:
        if not a.manifest:
            raise Refused("--manifest is required")
        return decide(load(a.manifest), a.out)
    except Refused as e:
        print(f"refused: {e}", file=sys.stderr)
        return 2
    except Exception as e:
        print(f"refused: invalid input ({type(e).__name__}: {e})", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
'''

VERDICT_STUB = r'''"""Synthetic imp_verdict for the target selftest: baselines read the FC= SC= LN= IF= markers the fixture cases carry."""
import re


def baseline_scores(codes, kind):
    if kind == "length":
        return [float(len(c)) for c in codes]
    key = {"function_count": "FC", "static_count": "SC", "lines": "LN", "if_count": "IF"}.get(kind)
    if key is None:
        raise ValueError(kind)
    return [float(re.search(key + r"=(\d+)", c).group(1)) for c in codes]
'''
