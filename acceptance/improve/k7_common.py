"""Shared helpers for the round-7 (K7) acceptance checkers. Not a checker itself.

Everything numeric here is independent of the scripts under test (own AUROC, own bootstraps, own E9, own halves). Fixtures are
SYNTHETIC only: no real ci_ev_*_m1dev / m1test p_vuln value is ever read here.

CONTRACTS the K7 build must follow (the checkers are the spec; owner decisions D1-D4 of 2026-12-03 override the plan where it differs):

  pins file       acceptance/improve/k7_pins.json (found RELATIVE TO THE SCRIPT: <script dir>/../acceptance/improve/k7_pins.json), flat
                  {"results/<file>": sha256} for results/m1_dev_cases.json, results/m1_test_cases.json, results/m1_cases.json,
                  results/vsp_sft_k2_items.json, results/vsp_sft_k7t_items.json (C15), results/k6/gate_decision.json (the round-6
                  decision), plus
                    "round6_dev": {"base" | <the 9 adapter tags>: {"result": sha256, "provenance": sha256}}   (the 20 round-6 files)
                    "adapters":   {<tag>: sha256 of adapter_model.safetensors}  (the 9 round-6 adapters; K7 adapters are added after training)
  entry E         {"result", "provenance", "adapter", "run_id"} as in round 6.
  arms            base "" | INC = F2 (vsp_sft_r2, _s1, _s2) | E9 = the 9 adapters in ALL9 order | T1 = vsp_k7_t1, vsp_k7_t1_s1, vsp_k7_t1_s2 |
                  T2 = vsp_k7_t2, vsp_k7_t2_s1, vsp_k7_t2_s2.  Round-6 files (base, INC, E9) carry git.ref refs/heads/k6 and are accepted ONLY
                  when sha256(result) and sha256(provenance) equal the pins "round6_dev" entry of that tag; every NEW file (T1, T2, and every
                  M1-test file) must carry git.ref refs/heads/k7, git.dirty False, ci.run_id == the entry's run_id (a string), inputs.model
                  Qwen/Qwen3.8-27B, inputs.scorer "selective", result_sha256, cases_file_sha256 = the pinned set, inputs.adapter = the entry's.
  gate            scripts/imp_k7_gate.py --manifest M --out D | --stage1 T1|T2 --manifest M --out O | --incumbent-check | --selftest.
                  M = {"dev_cases", "pre_registration" (a path tracked by git in the gate's own repo), "arms": {"base": E, "INC": [E,E,E],
                  "E9": [E x9], "T1": [E x3] (optional), "T2": [E x3] (optional)}}; stage-1 M = {"dev_cases", "pre_registration", "seed0": E}.
                  Exit 0 = a decision (any carrier, INC included) was written, 2 = refusal (stderr message, no traceback, no output file);
                  stage 1: 0 = CONTINUE, 3 = STOP, 2 = refusal. --out is write-once.
                  Decision JSON: carrier (INC|E9|T1|T2), route (SCREEN-80|DISPLACE-70|INCUMBENT), carrier_adapters, S {INC,E9,<T present>},
                  halves {"H0": [normalised cluster names], "H1": [...]}, S_halves {INC|E9|<T>: {"H0": S on half 0, "H1": S on half 1}}, bootstrap {E9|T1|T2: {"pair_lb","cluster_lb"}} (difference vs INC at
                  the 1.667th percentile; rng 7 pair, rng 8 cluster), base_auroc, length_auroc (best direction), dev_cases_sha256, run_ids,
                  round6_decision_sha256 (sha256 of <repo>/results/k6/gate_decision.json).
  target          scripts/imp_k7_target.py --manifest M --out T | --selftest, cwd = the repo that holds the gate decision.
                  M = {"test_cases", "gate_decision", "base": E, "adapters": [E ...] in the decision's carrier_adapters order (3, or 9 for E9)}.
                  Exit 0 MET-0.80, 4 MET-0.70, 3 NOT MET, 2 refusal.  Output JSON: outcome, reasons, per_score [{auroc, auroc_ci90, lb_vs_base,
                  lb_vs_base_cluster, <baseline>: {baseline_auroc, se}}], n_clusters.
  ensemble        scripts/imp_k7_ensemble.py: ADAPTERS (9 tags, ALL9 order), CLIP == 1e-6, score_row(p9) -> float, ensemble(arms) -> {id: z}
                  with arms = {tag: [{"id", "p_vuln", ...}]} and exactly the 9 tags; only --selftest on the command line.
"""
from __future__ import annotations

import ast
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True
import k6_common as K6  # noqa: E402  (untouched round-6 helpers: AUROC, bootstraps, synthetic cases, entries)

ROOT = K6.ROOT
FixtureError = K6.FixtureError
auroc, eff = K6.auroc, K6.eff
sha256_file, read_json, write_json, put = K6.sha256_file, K6.read_json, K6.write_json, K6.put
git, init_repo, commit_all, tmpdir, rm = K6.git, K6.init_repo, K6.commit_all, K6.tmpdir, K6.rm
parse_src, str_consts, float_consts, int_consts, flag_consts, mutate = (K6.parse_src, K6.str_consts, K6.float_consts, K6.int_consts,
                                                                        K6.flag_consts, K6.mutate)

BASE_REV = "6141cc5"
MODEL = K6.MODEL
FAMILIES = K6.FAMILIES
ALL9 = K6.ALL9
INC = FAMILIES["F2"]
REFUSED_ADAPTER = K6.REFUSED_ADAPTER
CHALLENGERS = {"T1": ["vsp_k7_t1", "vsp_k7_t1_s1", "vsp_k7_t1_s2"], "T2": ["vsp_k7_t2", "vsp_k7_t2_s1", "vsp_k7_t2_s2"]}
REF_K6, REF_K7 = "refs/heads/k6", "refs/heads/k7"
DEV_KEY, TEST_KEY, FULL_KEY = "results/m1_dev_cases.json", "results/m1_test_cases.json", "results/m1_cases.json"
K2_KEY, T1ITEMS_KEY, DEC6_KEY = "results/vsp_sft_k2_items.json", "results/vsp_sft_k7t_items.json", "results/k6/gate_decision.json"
PINS_REL = "acceptance/improve/k7_pins.json"
PREREG_REL = "acceptance/improve/VSP_SFT_R7_PREREG_2026-12-03.md"
ATTEST_REL = "results/k7/test_unread_attestation.json"   # the orchestrator commits it, with the prereg, before any round-7 run
GATE_REL = "results/k7/gate_decision.json"
SCREEN_S, SCREEN_HALF, SCREEN_SEED, STAGE1_MIN = 0.830, 0.780, 0.800, 0.730
DISPLACE_Q = 100 * 0.05 / 3          # the 1.667th percentile
RESAMPLES = 10000
CLIP = 1e-6
PAIR_RNG_GATE, CLUSTER_RNG_GATE = 7, 8
PAIR_RNG_TGT, CLUSTER_RNG_TGT = 0, 1
BASELINES = K6.BASELINES
DEV_MONTHS, TEST_MONTHS = K6.DEV_MONTHS, K6.TEST_MONTHS


def adapter_sha(tag):
    """the fixture sha256 of a K7 challenger's adapter_model.safetensors (round-6 adapters use K6.ADAPTER_SHAS)."""
    return sha_text("fixture adapter " + tag)


def adapter_sha_of(tag):
    return K6.ADAPTER_SHAS.get(tag) or adapter_sha(tag)


def stamp_adapter_sha(entry, sha=None):
    """add inputs.adapter_sha256 to an entry's provenance (what ci_step.sh provenance records); sha=None -> the fixture sha of its adapter."""
    p = Path(entry["provenance"])
    d = json.loads(p.read_text(encoding="utf-8"))
    d["inputs"]["adapter_sha256"] = adapter_sha_of(entry["adapter"]) if sha is None else sha
    p.write_text(json.dumps(d), encoding="utf-8")
    return entry


def sha_text(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def run_script(script, args, cwd, timeout=1800, extra_env=None):
    """(rc, stdout, stderr); no GPU is ever visible to a script under test."""
    env = dict(os.environ)
    env.update({"CUDA_VISIBLE_DEVICES": "", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1"})
    env.update(extra_env or {})
    p = subprocess.run([sys.executable, str(script), *args], cwd=str(cwd), capture_output=True, text=True, timeout=timeout, env=env)
    return p.returncode, p.stdout, p.stderr


def scripts_dir():
    a = os.environ.get("K7_SCRIPTS_DIR")
    return Path(a) if a else ROOT / "scripts"


# ------------------------------------------------------------------ E9, independent of the script under test
def clogit(p):
    p = min(max(float(p), CLIP), 1.0 - CLIP)
    return math.log(p / (1.0 - p))


def e9_z(p9):
    return sum(clogit(p) for p in p9) / len(p9)


def e9_vector(plists):
    """per-row z over the 9 aligned p vectors (rows aligned across the lists)."""
    return [e9_z(col) for col in zip(*plists)]


# ------------------------------------------------------------------ synthetic dev / test sets (V row then S row per pair)
SIZES_STD = [("apache/httpd", 38), ("Gnome/GLib", 30), (" linux ", 25), ("Curl", 20), ("openssl", 18), ("ffmpeg", 15), ("php", 12),
             ("Zlib", 10), ("sqlite", 10), ("mono", 8), ("redis", 6), ("vim", 4), ("nginx", 2), ("Zed", 1), ("alpha", 1)]
SIZES_CONC = [("bigrepo", 70)] + [(f"small{i:02d}", 4) for i in range(32)] + [("tiny", 2)]


def make_set(sizes, seed, months, len_t=0.52, prefix="m1", **kw):
    n = sum(k for _, k in sizes)
    cases = K6.make_cases(n, seed, len_t=len_t, months=months, nproj=1, prefix=prefix, **kw)
    j = 0
    for name, k in sizes:
        for t in range(k):
            sp = (name, name.upper(), f"  {name} ")[t % 3]
            for c in cases[2 * j:2 * j + 2]:
                c["project"] = sp
            j += 1
    return cases


def norm_proj(x):
    return str(x).strip().lower()


def pair_table(cases):
    """per pair in first-appearance order: {"project": normalised, "lv", "ls"} (lengths of len(code))."""
    d = {}
    for c in cases:
        e = d.setdefault(c["pair"], {"project": norm_proj(c["project"])})
        e["lv" if c["label"] == "VULNERABLE" else "ls"] = len(c["code"])
    return list(d.values())


def halves_order(cases):
    """clusters (project lowercased and stripped) sorted by (-pairs, name); (order, {name: half}), half = index mod 2."""
    cnt = Counter(e["project"] for e in pair_table(cases))
    order = sorted(cnt, key=lambda k: (-cnt[k], k))
    return order, {k: i % 2 for i, k in enumerate(order)}


def pair_half(cases):
    _, h = halves_order(cases)
    return np.array([h[e["project"]] for e in pair_table(cases)])


def pair_b(cases):
    return np.array([e["lv"] > e["ls"] for e in pair_table(cases)])


def arr(cases, p):
    return K6.pair_arrays(cases, list(p))


def length_eff(cases):
    pos = [len(c["code"]) for c in cases if c["label"] == "VULNERABLE"]
    neg = [len(c["code"]) for c in cases if c["label"] == "SAFE"]
    return eff(auroc(pos, neg))


def win(V, S):
    return (V > S).astype(float) + 0.5 * (V == S)


def fam_stats(cases, plist):
    """independent: seed AUROCs, family mean S, half means, B wins (mean over the vectors)."""
    ph, ib = pair_half(cases), pair_b(cases)
    seeds, h0, h1, bw = [], [], [], []
    for p in plist:
        V, S = arr(cases, p)
        seeds.append(auroc(V, S))
        h0.append(auroc(V[ph == 0], S[ph == 0]))
        h1.append(auroc(V[ph == 1], S[ph == 1]))
        bw.append(float(win(V, S)[ib].sum()))
    return {"S": float(np.mean(seeds)), "seeds": seeds, "H0": float(np.mean(h0)), "H1": float(np.mean(h1)), "bwins": float(np.mean(bw))}


_BOUNDS = {}


def bounds(cases, A, B, q, rng_pair, rng_cluster, B_=RESAMPLES):
    """one-sided lower bounds (percentile q) of mean-AUROC(A) - mean-AUROC(B) (A, B = lists of p vectors): pair bootstrap and repository-
    cluster bootstrap, each with its own seeded rng and the same resample matrix for A and B."""
    key = (id(cases), len(cases), hashlib.md5(np.asarray(A, float).tobytes() + b"|" + np.asarray(B, float).tobytes()).hexdigest(), q, rng_pair, rng_cluster, B_)
    if key in _BOUNDS:
        return _BOUNDS[key]
    a = [arr(cases, p) for p in A]
    b = [arr(cases, p) for p in B]
    n = len(a[0][0])
    idx = np.random.default_rng(rng_pair).integers(0, n, size=(B_, n))
    dp = np.mean([K6.auc_rows(V[idx], S[idx]) for V, S in a], axis=0) - np.mean([K6.auc_rows(V[idx], S[idx]) for V, S in b], axis=0)
    cl, ncl = K6.clusters_of(cases)
    W = K6.cluster_counts(cl, ncl, B=B_, seed=rng_cluster)
    dc = np.mean([K6.weighted_auc(W, V, S) for V, S in a], axis=0) - np.mean([K6.weighted_auc(W, V, S) for V, S in b], axis=0)
    _BOUNDS[key] = {"pair": float(np.percentile(dp, q)), "cluster": float(np.percentile(dc, q))}
    return _BOUNDS[key]


# ------------------------------------------------------------------ synthetic scores with controlled AUROC per fixed half
def half_scores(cases, a0, a1, seed):
    """p per row (V row = 2k, S row = 2k+1): the AUROC inside H0 is round(a0 n0^2)/n0^2 and inside H1 round(a1 n1^2)/n1^2 exactly."""
    ph = pair_half(cases)
    rng = np.random.default_rng(seed)
    p = np.zeros(len(cases))
    for h, a in ((0, a0), (1, a1)):
        idx = np.where(ph == h)[0]
        m = len(idx)
        pos, neg = K6.rank_scores(m, m, min(max(a, 0.0), 1.0), rng)
        neg = neg[rng.permutation(m)]
        shift = h * math.pi * 1e-5   # no accidental pos/neg ties across halves
        p[2 * idx] = (pos + 1) / (m + 2) + shift
        p[2 * idx + 1] = (neg + 1) / (m + 2) + shift
    return [float(x) for x in p]


def seed_scores(cases, target, seed, tol=0.0003, tries=60):
    """p vector whose OVERALL AUROC is within `tol` of target (halves free, both near the same level)."""
    a = target
    best = None
    for k in range(tries):
        p = half_scores(cases, a, a, seed)
        V, S = arr(cases, p)
        got = auroc(V, S)
        if best is None or abs(got - target) < abs(best[1] - target):
            best = (p, got)
        if abs(got - target) <= tol:
            return p
        a += (target - got) * (0.8 if k < 30 else 0.3)
    if abs(best[1] - target) <= 2 * tol:
        return best[0]
    raise FixtureError(f"cannot tune overall AUROC to {target} (best {best[1]:.5f})")


def fam_scores(cases, targets, seed0):
    return [seed_scores(cases, t, seed0 + 17 * i) for i, t in enumerate(targets)]


def half_family(cases, h0s, h1s, seed0):
    """family whose seed i has H0 AUROC h0s[i] and H1 AUROC h1s[i] (overall free)."""
    return [half_scores(cases, a, b, seed0 + 17 * i) for i, (a, b) in enumerate(zip(h0s, h1s))]


def z_world(cases, target_u, p_inc, seed):
    """nine p vectors (ALL9 order; the three F2 slots are `p_inc`) whose per-row mean logit equals logit(u) with u = target_u, so that the E9
    score IS u (up to 1e-14) and its AUROC is that of u. u must lie in (0.02, 0.98); rows keep every p within (1e-5, 1 - 1e-5)."""
    rng = np.random.default_rng(seed)
    u = np.array(target_u, float)
    Lt = np.log(u / (1 - u))
    inc = [np.array([math.log(x / (1 - x)) for x in p]) for p in p_inc]
    R = 9 * Lt - sum(inc)
    out = {}
    delta = rng.normal(0, 0.4, size=(6, len(u)))
    delta -= delta.mean(axis=0)
    others = [R / 6.0 + delta[i] for i in range(6)]
    slots = FAMILIES["F1"] + FAMILIES["F3"]
    for tag, L in zip(slots, others):
        out[tag] = [float(1 / (1 + math.exp(-x))) for x in L]
    for tag, p in zip(FAMILIES["F2"], p_inc):
        out[tag] = list(p)
    if any(not (1e-5 < v < 1 - 1e-5) for t in slots for v in out[t]):
        raise FixtureError("z_world: a p fell outside (1e-5, 1 - 1e-5); lower the spread")
    return [out[t] for t in ALL9]


# ------------------------------------------------------------------ the reference decision rule (pure; perturbable)
DELTA = {"lit": 0.0005, "lb": 0.015, "bw": 0.3}


def decide_ref(v, pert=None):
    """v = measured numbers (see ref_values); pert = {criterion: signed shift added to the measured value}. Returns (carrier, route, flags)."""
    pert = pert or {}
    g = lambda k, x: x + pert.get(k, 0.0)  # noqa: E731
    flags = {}
    for name, c in v["cand"].items():
        s = c["stats"]
        guards = (all(g("above_base", a - v["base_auroc"]) > 0 for a in s["seeds"]) and g("above_len", s["S"] - v["leff"]) > 0
                  and g("bw", s["bwins"] - (v["base_bwins"] - 2)) >= 0)
        screen = (g("S80", s["S"] - SCREEN_S) >= 0 and g("H0", s["H0"] - SCREEN_HALF) >= 0 and g("H1", s["H1"] - SCREEN_HALF) >= 0
                  and (name == "E9" or all(g("seed80", a - SCREEN_SEED) >= 0 for a in s["seeds"])) and guards)
        disp = (g("dS", s["S"] - v["inc"]["S"]) > 0 and g("lbp", c["lb"]["pair"]) > 0 and g("lbc", c["lb"]["cluster"]) > 0 and guards)
        flags[name] = {"screen": screen, "displace": disp, "guards": guards}
    order = ("T2", "T1", "E9")   # tie order
    sc = [n for n in order if n in flags and flags[n]["screen"]]
    if sc:
        best = max(sc, key=lambda n: (round(v["cand"][n]["stats"]["S"], 12), -order.index(n)))
        return best, "SCREEN-80", flags
    dp = [n for n in order if n in flags and flags[n]["displace"]]
    if dp:
        best = max(dp, key=lambda n: (round(v["cand"][n]["stats"]["S"], 12), -order.index(n)))
        return best, "DISPLACE-70", flags
    return "INC", "INCUMBENT", flags


def ref_values(cases, base_p, inc_ps, cands):
    """cands = {"E9": [z], "T1": [3 p], "T2": [3 p]} (any subset). Measured numbers for decide_ref, computed independently."""
    bV, bS = arr(cases, base_p)
    v = {"base_auroc": auroc(bV, bS), "leff": length_eff(cases), "inc": fam_stats(cases, inc_ps), "cand": {}}
    v["base_bwins"] = fam_stats(cases, [base_p])["bwins"]
    for n, ps in cands.items():
        v["cand"][n] = {"stats": fam_stats(cases, ps), "lb": bounds(cases, ps, inc_ps, DISPLACE_Q, PAIR_RNG_GATE, CLUSTER_RNG_GATE)}
    return v


PERTS = [{"S80": s} for s in (-DELTA["lit"], DELTA["lit"])] + [{"H0": s} for s in (-DELTA["lit"], DELTA["lit"])] + \
        [{"H1": s} for s in (-DELTA["lit"], DELTA["lit"])] + [{"seed80": s} for s in (-DELTA["lit"], DELTA["lit"])] + \
        [{"lbp": s} for s in (-DELTA["lb"], DELTA["lb"])] + [{"lbc": s} for s in (-DELTA["lb"], DELTA["lb"])] + \
        [{"dS": s} for s in (-DELTA["lit"], DELTA["lit"])] + [{"bw": s} for s in (-DELTA["bw"], DELTA["bw"])] + \
        [{"above_base": s} for s in (-DELTA["lit"], DELTA["lit"])] + [{"above_len": s} for s in (-DELTA["lit"], DELTA["lit"])]


def stable_decision(v, allow=()):
    """decide_ref, and prove no single-criterion perturbation flips it (except the criteria named in `allow`)."""
    base = decide_ref(v)
    for pt in PERTS:
        if any(k in allow for k in pt):
            continue
        if decide_ref(v, pt)[:2] != base[:2]:
            raise FixtureError(f"fixture decision {base[:2]} is not stable under {pt}: {decide_ref(v, pt)[:2]}")
    return base


# ------------------------------------------------------------------ lab: a temp git repo holding the script under test
class Skip(Exception):
    pass


def make_tree(root, files, extra=None, pins=None):
    """temp git repo `root` with `files` = {relative path: source text or Path}; prereg committed; returns root."""
    root = Path(root)
    init_repo(root)
    for rel, src in files.items():
        put(root / rel, Path(src).read_text(encoding="utf-8") if isinstance(src, Path) else src)
    put(root / PREREG_REL, "# fixture pre-registration\n")
    put(root / ATTEST_REL, '{"test_unread": true}\n')
    for rel, text in (extra or {}).items():
        put(root / rel, text)
    if pins is not None:
        write_json(root / PINS_REL, pins)
    commit_all(root, "fixture")
    return root


def static_scan(path, banned_names=(), banned_keys=(), banned_strs=()):
    """list of problems: a banned identifier (Name / Attribute / def / arg), a banned dict-key string used in a subscript or .get(), or a
    banned string constant."""
    src, tree = parse_src(path)
    bad = []
    for n in ast.walk(tree):
        names = []
        if isinstance(n, ast.Name):
            names.append(n.id)
        elif isinstance(n, ast.Attribute):
            names.append(n.attr)
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            names.append(n.name)
            names += [a.arg for a in n.args.args + n.args.kwonlyargs]
        for nm in names:
            if any(b in nm.lower() for b in banned_names):
                bad.append(f"identifier {nm!r}")
        if isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Constant) and n.slice.value in banned_keys:
            bad.append(f"subscript key {n.slice.value!r}")
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("get", "pop", "setdefault"):
            for a in n.args[:1]:
                if isinstance(a, ast.Constant) and a.value in banned_keys:
                    bad.append(f".{n.func.attr}({a.value!r})")
    docstrings = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.Module, ast.FunctionDef, ast.ClassDef)) and n.body and isinstance(n.body[0], ast.Expr) \
                and isinstance(n.body[0].value, ast.Constant) and isinstance(n.body[0].value.value, str):
            docstrings.add(id(n.body[0].value))
    for n in ast.walk(tree):
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docstrings:
            for b in banned_strs:
                if b in n.value.lower():
                    bad.append(f"string constant containing {b!r}")
    return sorted(set(bad))


def first_lines(F, n=8):
    return [f"FAIL {c} - {m}" for c, m in F[:n]]


def report(name, F):
    for c, m in F:
        print(f"FAIL {c} - {m}")
    print(f"RESULT {name}: " + ("FAIL" if F else "PASS") + f" ({len(F)} failures)")
    return 1 if F else 0
