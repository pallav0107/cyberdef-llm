"""Shared helpers for the round-6 (K6) acceptance checkers. Not a checker itself.

Contracts the K6 build must follow (the checkers are the spec; the brief fixes the rest):
  pins file          acceptance/improve/k6_pins.json = flat {"results/<file>": sha256}: results/vsp_sft_items.json,
                     results/vsp_sft_k2_items.json, results/vsp_sft_k4b_items.json, results/m1_dev_cases.json,
                     results/m1_test_cases.json. scripts/imp_k6_gate.py and scripts/imp_k6_target.py find it RELATIVE TO THEIR OWN
                     FILE (<script dir>/../acceptance/improve/k6_pins.json), never relative to the cwd; the target also finds
                     scripts/imp_verdict.py there (sys.path).
  gate decision      scripts/imp_k6_gate.py --out writes JSON with: "decision" ("GO" / "NO-GO"), "winner" ("F1" / "F2" / "F3"),
                     "winner_adapters" (list of 3, in order), "families" {F: {"mean": float, "seed_aurocs": [3 floats]}},
                     "base_auroc", "length_auroc" (the best-direction value max(a, 1 - a)), "reasons" (list of strings; a NO-GO
                     names each failed condition with the words "mean" (winner mean < 0.70), "base" (a winner seed not above base),
                     "length" (winner mean not above the length baseline)).
  target decision    scripts/imp_k6_target.py --out writes JSON with "decision" ("MET" / "NOT MET") and "reasons" (list).
  the target runs    with cwd = the git repo that holds the gate decision file (the manifest path is absolute).
"""
from __future__ import annotations

import ast
import hashlib
import json
import math
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import numpy as np
from scipy.stats import rankdata

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.dont_write_bytecode = True

MODEL = "Qwen/Qwen3.8-27B"
FAMILIES = {"F1": ["vsp_sft_r1", "vsp_sft_r1_s1", "vsp_sft_r1_s2"],
            "F2": ["vsp_sft_r2", "vsp_sft_r2_s1", "vsp_sft_r2_s2"],
            "F3": ["vsp_final_k4b", "vsp_final_k4b_s1", "vsp_final_k4b_s2_r2"]}
ALL9 = FAMILIES["F1"] + FAMILIES["F2"] + FAMILIES["F3"]
REFUSED_ADAPTER = "vsp_final_k4b_s2"
DEV_KEY, TEST_KEY = "results/m1_dev_cases.json", "results/m1_test_cases.json"
TRAIN_KEYS = ["results/vsp_sft_items.json", "results/vsp_sft_k2_items.json", "results/vsp_sft_k4b_items.json"]
PINS_REL = "acceptance/improve/k6_pins.json"
BASELINES = ("length", "lines", "if_count", "static_count", "function_count")
SELECTIVE, REF_K6 = "selective", "refs/heads/k6"
ADAPTER_SHAS = {
    "vsp_sft_r1": "fef6dd4f7e7891dc4d53da86a99b3d044ce63b7ce497df1baddd2e490437a5dc",
    "vsp_sft_r1_s1": "8807df8dc2001f2d8fb00ce4e33ed3682fa4157f91d1f4a9f416686dfe64ad87",
    "vsp_sft_r1_s2": "8d16405a7e5b66bb11e685c9a52216e32cc35a2d9f29a5f2be8771afb9a21fe3",
    "vsp_sft_r2": "f2a11993fd281023edcac929130d222da2104caf2cce54c2e8bca964337d60ce",
    "vsp_sft_r2_s1": "8efb2030acbfdce00fd6c1f56b450c0940792843841c68c222e02a91980718f6",
    "vsp_sft_r2_s2": "ac54e0576fe2b2faac770aeff4182471e1285b284ff8d3d7605de6892bda1fda",
    "vsp_final_k4b": "0ee263b6600f820999ac89e996a4869e8d9d4c77c27a1fd156666afda8697217",
    "vsp_final_k4b_s1": "fab5e4d4d9b82b0c76c5244e4f592c64a5c02fb3bff8a28cab338eac659c60bc",
    "vsp_final_k4b_s2_r2": "17b76725dca2261cf60fd44029d454627f5f84dbb90334edfa04ed8140fdef23",
}
MONTHS = [f"R2026-{m:02d}" for m in range(1, 11)]
DEV_MONTHS, TEST_MONTHS = MONTHS[:8], MONTHS[8:]


class FixtureError(Exception):
    pass


# ------------------------------------------------------------------ files
def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read_json(path):
    """(obj, None) or (None, error string); never raises."""
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f), None
    except (OSError, ValueError, TypeError) as exc:
        return None, f"{path}: {type(exc).__name__}: {exc}"


def write_json(path, obj):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(obj, indent=1), encoding="utf-8")


def put(path, text):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(text, encoding="utf-8", newline="\n")


def git(cwd, *args):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=cwd, capture_output=True, text=True)


def init_repo(d):
    d = Path(d)
    d.mkdir(parents=True, exist_ok=True)
    r = git(d, "init", "-q")
    assert r.returncode == 0, r.stderr


def commit_all(d, msg="c"):
    assert git(d, "add", "-A").returncode == 0
    r = git(d, "commit", "-q", "-m", msg)
    assert r.returncode == 0, r.stderr


# ------------------------------------------------------------------ metrics (independent of every script under test)
def auroc(pos, neg):
    """Mann-Whitney AUROC, ties count 0.5."""
    pos, neg = np.asarray(pos, float), np.asarray(neg, float)
    r = rankdata(np.concatenate([pos, neg]))
    u = r[:len(pos)].sum() - len(pos) * (len(pos) + 1) / 2.0
    return float(u / (len(pos) * len(neg)))


def case_auroc(cases, p):
    pos = [p[i] for i, c in enumerate(cases) if c["label"] == "VULNERABLE"]
    neg = [p[i] for i, c in enumerate(cases) if c["label"] == "SAFE"]
    return auroc(pos, neg)


def eff(a):
    return max(a, 1.0 - a)


# ------------------------------------------------------------------ synthetic scores
def rank_scores(npos, nneg, target, rng):
    """(pos, neg): float scores, no pos/neg tie, AUROC == round(target * npos * nneg) / (npos * nneg) exactly."""
    total = int(round(target * npos * nneg))
    base, rem = divmod(total, npos)
    r = np.full(npos, base, dtype=float)
    r[:rem] += 1
    if r.max() > nneg:
        raise FixtureError(f"AUROC target {target} not reachable")
    return r[rng.permutation(npos)], np.arange(nneg) + 0.5


def model_scores(cases, target, seed):
    """p_vuln per case (aligned with `cases`) with AUROC == target (quantised to 1 / (npos * nneg))."""
    rng = np.random.default_rng(seed)
    pi = [i for i, c in enumerate(cases) if c["label"] == "VULNERABLE"]
    ni = [i for i, c in enumerate(cases) if c["label"] == "SAFE"]
    pos, neg = rank_scores(len(pi), len(ni), target, rng)
    neg = neg[rng.permutation(len(ni))]
    p = [0.0] * len(cases)
    for i, v in zip(pi, pos):
        p[i] = float((v + 1) / (len(ni) + 2))
    for i, v in zip(ni, neg):
        p[i] = float((v + 1) / (len(ni) + 2))
    return p


def tie_scores(cases, hp, hn, seed):
    """Two-valued scores: a fraction hp of the positives and hn of the negatives get 0.8, the rest 0.2."""
    rng = np.random.default_rng(seed)
    p = [0.2] * len(cases)
    for lab, frac in (("VULNERABLE", hp), ("SAFE", hn)):
        idx = [i for i, c in enumerate(cases) if c["label"] == lab]
        for i in rng.permutation(idx)[:int(round(frac * len(idx)))]:
            p[int(i)] = 0.8
    return p


def make_cases(n_pairs, seed, len_t=0.56, fc_t=0.52, sc_t=0.42, months=("R2026-01",), prefix="m1", ln_t=None, if_t=None, nproj=7,
               spell=False):
    """Synthetic M1-shaped cases (V then S per pair). len(code) / the FC= SC= LN= IF= markers carry the length, function_count,
    static_count, lines and if_count baselines of the synthetic imp_verdict stub, with AUROC len_t / fc_t / sc_t / ln_t / if_t (before
    the best-direction flip); ln_t / if_t None = a CONSTANT baseline (AUROC exactly 0.5, zero spread). project = proj<i % nproj>; with
    spell=True each project is written three ways (case / surrounding blanks) so only a normalising clusterer sees nproj clusters."""
    rng = np.random.default_rng(seed)
    cols = {}
    for name, t in (("len", len_t), ("fc", fc_t), ("sc", sc_t), ("ln", ln_t), ("if", if_t)):
        if t is None:
            cols[name] = (np.zeros(n_pairs, dtype=int), np.zeros(n_pairs, dtype=int))
            continue
        pos, neg = rank_scores(n_pairs, n_pairs, t, rng)
        cols[name] = ((2 * pos).astype(int), (2 * neg).astype(int)[rng.permutation(n_pairs)])
    out = []
    for i in range(n_pairs):
        month = months[i % len(months)]
        proj = f"proj{i % nproj}"
        if spell:
            proj = (proj, proj.upper(), f" {proj} ")[(i // nproj) % 3]
        for lab, k in (("VULNERABLE", 0), ("SAFE", 1)):
            marker = f"/*FC={cols['fc'][k][i]} SC={cols['sc'][k][i]} LN={cols['ln'][k][i]} IF={cols['if'][k][i]}*/"
            n = 300 + int(cols["len"][k][i])
            out.append({"id": f"{prefix}:{month}:{i}:{lab[0]}", "code": marker + "x" * (n - len(marker)), "code_chars": n, "lines": 1,
                        "label": lab, "pair": f"{prefix}p{i}", "project": proj, "cwe": ["CWE-476"], "truncated": False,
                        "source": month})
    return out


def cases_file(path, cases, note="synthetic"):
    write_json(path, {"split": "synthetic", "note": note, "seed": 0, "salt": "x", "stats": {}, "cases": cases})
    return sha256_file(path)


def prov_inputs(model=MODEL, adapter="", scorer=SELECTIVE):
    return {"model": model, "adapter": adapter, "scorer": scorer}


def run_id_for(stem):
    return str(100000 + int(hashlib.md5(stem.encode()).hexdigest()[:6], 16) % 900000)


def write_entry(d, stem, adapter, p, cases, cases_sha, *, model=MODEL, shuffle=None, headline=0.999, prov_adapter=None,
                per_case=None, tamper=False, scorer=SELECTIVE, dirty=False, ref=REF_K6, run_id=None, entry_run_id="same"):
    """E = {"result", "provenance", "adapter", "run_id"} for scores p aligned with cases. shuffle = rng seed for the per_case order.
    The provenance carries inputs.scorer, git.dirty, git.ref and ci.run_id (a distinct run id per stem); E["run_id"] repeats it."""
    d = Path(d)
    d.mkdir(parents=True, exist_ok=True)
    rows = [{"id": c["id"], "label": c["label"], "p_vuln": p[i]} for i, c in enumerate(cases)] if per_case is None else per_case
    if shuffle is not None:
        order = np.random.default_rng(shuffle).permutation(len(rows))
        rows = [rows[int(i)] for i in order]
    res = d / f"{stem}_result.json"
    prov = d / f"{stem}_prov.json"
    rid = run_id_for(stem) if run_id is None else run_id
    res.write_text(json.dumps({"method": "selective:fixture", "auroc": headline, "pair_veto": {"delta": headline}, "per_case": rows}),
                   encoding="utf-8")
    prov.write_text(json.dumps({"kind": "eval", "result_sha256": sha256_file(res), "ci": {"run_id": rid, "run_attempt": "1"},
                                "git": {"sha": "0" * 40, "ref": ref, "dirty": dirty},
                                "inputs": prov_inputs(model, adapter if prov_adapter is None else prov_adapter, scorer),
                                "cases_file_sha256": cases_sha}), encoding="utf-8")
    if tamper:   # the result changes after the provenance was written
        data = json.loads(res.read_text())
        data["note"] = "edited"
        res.write_text(json.dumps(data), encoding="utf-8")
    return {"result": str(res), "provenance": str(prov), "adapter": adapter, "run_id": rid if entry_run_id == "same" else entry_run_id}


# ------------------------------------------------------------------ paired bootstrap (the checker's own; used to prove fixture margins)
def pair_arrays(cases, p):
    """(V, S): the two score vectors over pairs (a pair = the two cases sharing "pair"), in first-appearance order."""
    pairs = {}
    for i, c in enumerate(cases):
        pairs.setdefault(c["pair"], {})[c["label"]] = p[i]
    keys = list(pairs)
    return np.array([pairs[k]["VULNERABLE"] for k in keys]), np.array([pairs[k]["SAFE"] for k in keys])


def auc_rows(V, S):
    n = V.shape[1]
    r = rankdata(np.concatenate([V, S], axis=1), axis=1)
    return (r[:, :n].sum(axis=1) - n * (n + 1) / 2.0) / (n * n)


def bootstrap(models, B=10000, seed=0):
    """models: {name: (V, S)} -> ({name: full-sample AUROC}, {name: (B,) resampled AUROCs}), one shared index matrix."""
    n = len(next(iter(models.values()))[0])
    idx = np.random.default_rng(seed).integers(0, n, size=(B, n))
    full = {k: auroc(v, s) for k, (v, s) in models.items()}
    boot = {k: auc_rows(v[idx], s[idx]) for k, (v, s) in models.items()}
    return full, boot


# ------------------------------------------------------------------ repository-cluster bootstrap and descriptive statistics (checker's own)
def pair_info(cases):
    """per pair in first-appearance order: project normalised (strip + lower), code_chars of the V and of the S case."""
    d = {}
    for c in cases:
        e = d.setdefault(c["pair"], {"project": str(c["project"]).strip().lower()})
        e["vc" if c["label"] == "VULNERABLE" else "sc"] = c["code_chars"]
    return list(d.values())


def clusters_of(cases, normalise=True):
    """(cluster index per pair, number of clusters): clusters = normalised project, numbered in first-appearance order."""
    ids = {}
    cl = [ids.setdefault(e["project"] if normalise else raw, len(ids))
          for e, raw in zip(pair_info(cases), _raw_projects(cases))]
    return np.array(cl), len(ids)


def _raw_projects(cases):
    d = {}
    for c in cases:
        d.setdefault(c["pair"], c["project"])
    return list(d.values())


def cluster_counts(cl, ncl, B=10000, seed=1):
    """(B, npairs) pair weights: resample ncl clusters with replacement (rng.integers(0, ncl, (B, ncl))); every pair of a drawn cluster
    enters with the cluster's multiplicity."""
    idx = np.random.default_rng(seed).integers(0, ncl, size=(B, ncl))
    counts = np.bincount((idx + np.arange(B)[:, None] * ncl).ravel(), minlength=B * ncl).reshape(B, ncl).astype(float)
    return counts[:, cl]


def weighted_auc(W, V, S):
    M = (V[:, None] > S[None, :]).astype(float) + 0.5 * (V[:, None] == S[None, :])
    return ((W @ M) * W).sum(axis=1) / W.sum(axis=1) ** 2


def pair_accuracy(V, S):
    return float(np.mean(V > S) + 0.5 * np.mean(V == S))


def strata(cases, V, S):
    """AUROC over the pairs where SAFE is longer / VULNERABLE is longer (code_chars; equal lengths in neither); None when empty."""
    info = pair_info(cases)
    sl = np.array([e["sc"] > e["vc"] for e in info])
    vl = np.array([e["vc"] > e["sc"] for e in info])
    return {"safe_longer": auroc(V[sl], S[sl]) if sl.any() else None, "vulnerable_longer": auroc(V[vl], S[vl]) if vl.any() else None}


# ------------------------------------------------------------------ static (AST) helpers
def parse_src(path):
    src = Path(path).read_text(encoding="utf-8")
    return src, ast.parse(src)


def str_consts(tree):
    return {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}


def float_consts(tree):
    return {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, float)}


def int_consts(tree):
    return {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, int) and not isinstance(n.value, bool)}


def flag_consts(tree):
    """the long options the file registers: first string argument of every .add_argument(...) call."""
    out = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "add_argument":
            for a in n.args:
                if isinstance(a, ast.Constant) and isinstance(a.value, str) and a.value.startswith("--"):
                    out.add(a.value)
    return out


def mutate(src, old, new, count=1):
    """src with `old` replaced by `new`; a mutant whose anchor text is gone is a bug in this checker, not a pass."""
    if src.count(old) != count:
        raise FixtureError(f"mutation anchor {old!r} occurs {src.count(old)} times (want {count})")
    return src.replace(old, new)


def run_script(script, args, cwd, timeout=900):
    p = subprocess.run([sys.executable, str(script), *args], cwd=str(cwd), capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def tmpdir(prefix):
    return Path(tempfile.mkdtemp(prefix=prefix))


def rm(path):
    shutil.rmtree(path, ignore_errors=True)


def first_lines(F, n=6):
    return [f"FAIL {c} - {m}" for c, m in F[:n]]
