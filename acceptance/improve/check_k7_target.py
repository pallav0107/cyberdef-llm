#!/usr/bin/env python3
"""Acceptance checker for scripts/imp_k7_target.py (round 7: the one tiered read of the carrier on M1-test, R2026-09..10). Criterion C5.

Usage:  .venv/bin/python acceptance/improve/check_k7_target.py [--target F] [--only PREFIX]     exit 0 only if the target meets the spec

THE TARGET CONTRACT (this checker is the spec; manifest / decision shapes are in k7_common.py; owner decision D2 applies):
  python scripts/imp_k7_target.py --manifest M.json [--out T.json]   and   --selftest, cwd = the git repo that holds the gate decision, which is also
  the script's own repo root (<script dir>/..). Exit 0 = MET-0.80, 4 = MET-0.70, 3 = NOT MET, 2 = refusal (stderr message, never a traceback).
  --out is WRITE-ONCE (an existing file is a refusal and is left untouched; a refusal writes none). Flags: only --manifest, --out, --selftest.
  M.json = {"test_cases": path, "gate_decision": path, "base": E, "adapters": [E, ...]} in the order of the decision's carrier_adapters (3 entries, or
  9 for an E9 carrier); the base adapter is "".
  Refuses unless: the decision file IS <repo root>/results/k7/gate_decision.json (resolved), is tracked by git and unmodified vs HEAD, is JSON with
  carrier in {INC, E9, T1, T2} and carrier_adapters equal to that carrier's canonical list (INC = vsp_sft_r2, _s1, _s2 | E9 = the 9 | T1 / T2 =
  vsp_k7_t1[_s1|_s2] / vsp_k7_t2[_s1|_s2]); the manifest adapters equal carrier_adapters in order (vsp_final_k4b_s2 appears nowhere);
  dev_cases_sha256 equals the pinned dev sha and round6_decision_sha256 equals sha256(<repo>/results/k6/gate_decision.json) AND the pin
  results/k6/gate_decision.json of k7_pins.json; no file results/**/*m1test* exists for a tag outside carrier_adapters + the base (a result file for
  a carrier tag or the base is fine: those are the inputs); every provenance: cases_file_sha256 = the pinned test sha, inputs.model Qwen/Qwen3.8-27B,
  inputs.scorer "selective", git.dirty False, git.ref "refs/heads/k7", ci.run_id = the entry's run_id (a string), result_sha256, inputs.adapter =
  the entry's; the cases file IS the pinned test file; per_case covers every row once with a finite p_vuln.
  Score(s): a family carrier has 3 scores (the seeds); an E9 carrier has ONE score, z = the per-row mean of logit(p_vuln) over its 9 adapters
  (scripts/imp_k7_ensemble.py, imported). Per score: (a80) AUROC >= 0.80, (a70) AUROC >= 0.70 (0.7999 and 0.6999 fall to the lower outcome);
  (b) lower bound of AUROC - AUROC(base) at the 2.5th percentile > 0 under the pair bootstrap (10,000, default_rng(0)) AND the repository-cluster
  bootstrap (clusters = project lowercased and stripped, 10,000, default_rng(1)); (c) for each baseline of scripts/imp_verdict.baseline_scores (length,
  lines, if_count, static_count, function_count; IMPORTED): AUROC - max(b, 1 - b) > 2 SE, SE = std of the paired-bootstrap difference (same
  resample indices); a constant baseline is not skipped. MET-0.80 iff every score meets a80, (b), (c); else MET-0.70 iff every score meets a70,
  (b), (c); else NOT MET.
  REVIEW FIXES (round 7, 2026-12-03; fail-first, see MUTATION_PROOF.md):
  F1  the decision carries carrier_adapter_sha256 = exactly one lower-case 64-hex sha256 per carrier adapter (a round-6 adapter's equals its k7_pins.json "adapters"
      pin); every carrier adapter's TEST provenance has inputs.adapter_sha256 equal to the decision's (the adapter scored on test is the one bound at decision
      time); a missing, different or malformed one is a refusal. The base (blank adapter) has none.
  F2  acceptance/improve/VSP_SFT_R7_PREREG_2026-12-03.md and results/k7/test_unread_attestation.json are tracked by git and unmodified vs HEAD (of the script's
      repo), else a refusal.
  R5  run-id ledger: manifest "ci_runs" = [{"run_id": str, "tag": str ("" = base), "set": "m1test", "status": "registered" | "defect", "evidence": str (required and
      non-empty for defect)}]. Refused unless the base's and every carrier adapter's run_id is a "registered" row with the entry's adapter as tag and set m1test, each
      (tag, set) has exactly one registered row, no run_id is listed twice. The result records the ledger verbatim as "ci_runs".
  Output JSON: {"outcome": "MET-0.80" | "MET-0.70" | "NOT MET", "reasons": [...], "carrier", "n_clusters", "per_score": [{"auroc", "auroc_ci90": [lo, hi]
  (percentiles 5 and 95 of the cluster-bootstrap AUROC), "lb_vs_base", "lb_vs_base_cluster", <baseline>: {"baseline_auroc", "se"}}]}.
"""
from __future__ import annotations

import argparse
import ast
import json
import math
import re
import shutil
import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import k7_common as C  # noqa: E402
import k6_ref as REF  # noqa: E402

K = C.K6
ROOT = C.ROOT
MARG = 0.015
NPAIRS_SIZES = [(f"repo{i:02d}", 8) for i in range(30)]    # 240 pairs, 30 repositories
SIZES_CONC = C.SIZES_CONC
DEC_REL = C.GATE_REL
K6DEC_REL = "results/k6/gate_decision.json"
OUT_RC = {"MET-0.80": 0, "MET-0.70": 4, "NOT MET": 3}
BAS = C.BASELINES


# ------------------------------------------------------------------ static
def static_fail(path):
    p = Path(path)
    if not p.is_file():
        return [f"{p} does not exist (not built yet)"]
    try:
        src, tree = C.parse_src(p)
    except (OSError, SyntaxError, ValueError) as exc:
        return [f"cannot parse {p}: {type(exc).__name__}: {exc}"]
    f = []
    imp = any(isinstance(n, ast.ImportFrom) and n.module == "imp_verdict" and any(a.name == "baseline_scores" for a in n.names) for n in ast.walk(tree)) \
        or any(isinstance(n, ast.Import) and any(a.name == "imp_verdict" for a in n.names) for n in ast.walk(tree))
    if not imp:
        f.append("baseline_scores is not imported from imp_verdict")
    if not (any(isinstance(n, ast.ImportFrom) and n.module == "imp_k7_ensemble" for n in ast.walk(tree)) or
            any(isinstance(n, ast.Import) and any(a.name == "imp_k7_ensemble" for a in n.names) for n in ast.walk(tree))):
        f.append("imp_k7_ensemble is not imported (the E9 score must come from the one ensemble module)")
    for n in ast.walk(tree):
        if isinstance(n, ast.FunctionDef) and n.name in ("baseline_scores", "nfun", "function_count", "static_count") or \
                isinstance(n, ast.FunctionDef) and ("logit" in n.name.lower() or n.name.lower() in ("e9", "e9_scores")):
            f.append(f"{n.name} is defined in the target (baselines come from imp_verdict, E9 from imp_k7_ensemble)")
    S = C.str_consts(tree)
    for kind in BAS:
        if kind not in S:
            f.append(f"the baseline name {kind!r} does not occur as a string literal")
    for want in C.ALL9 + C.CHALLENGERS["T1"] + C.CHALLENGERS["T2"] + [C.REFUSED_ADAPTER, C.MODEL, C.REF_K7, "selective", "MET-0.80", "MET-0.70", "NOT MET"]:
        if want not in S:
            f.append(f"the string literal {want!r} does not occur in the target")
    fl = C.float_consts(tree)
    for want, what in ((0.80, "a80"), (0.70, "a70"), (2.5, "the 2.5th percentile")):
        if not any(abs(x - want) < 1e-12 for x in fl):
            f.append(f"the float literal {want} ({what}) does not occur")
    if 10000 not in C.int_consts(tree):
        f.append("the int literal 10000 (resamples) does not occur")
    seeds = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and ((isinstance(n.func, ast.Attribute) and n.func.attr == "default_rng") or (isinstance(n.func, ast.Name) and n.func.id == "default_rng")):
            seeds |= {a.value for a in n.args if isinstance(a, ast.Constant) and isinstance(a.value, int)}
    for want, what in ((0, "pair bootstrap"), (1, "repository-cluster bootstrap")):
        if want not in seeds:
            f.append(f"default_rng({want}) ({what}) does not occur")
    extra = C.flag_consts(tree) - {"--manifest", "--out", "--selftest"}
    if extra:
        f.append(f"flags beyond --manifest/--out/--selftest: {sorted(extra)}")
    return f


# ------------------------------------------------------------------ expected numbers (the checker's own)
def pct(x, q):
    return float(np.percentile(x, q))


def expected(dev, base_p, score_ps, bfn):
    cases = dev["cases"]
    codes = [c["code"] for c in cases]
    models = {"base": K.pair_arrays(cases, base_p)}
    for i, p in enumerate(score_ps):
        models[f"s{i}"] = K.pair_arrays(cases, p)
    for kind in BAS:
        models[kind] = K.pair_arrays(cases, bfn(codes, kind))
    full, boot = K.bootstrap(models, B=C.RESAMPLES, seed=C.PAIR_RNG_TGT)
    cl, ncl = K.clusters_of(cases)
    W = K.cluster_counts(cl, ncl, B=C.RESAMPLES, seed=C.CLUSTER_RNG_TGT)
    names = ["base"] + [f"s{i}" for i in range(len(score_ps))]
    cb = {k: K.weighted_auc(W, *models[k]) for k in names}
    clr, nclr = K.clusters_of(cases, normalise=False)
    Wr = W if nclr == ncl else K.cluster_counts(clr, nclr, B=C.RESAMPLES, seed=C.CLUSTER_RNG_TGT)
    cbr = cb if Wr is W else {k: K.weighted_auc(Wr, *models[k]) for k in names}
    out = []
    for i in range(len(score_ps)):
        k = f"s{i}"
        e = {"a": full[k], "lb": pct(boot[k] - boot["base"], 2.5), "lbc": pct(cb[k] - cb["base"], 2.5), "lbc_raw": pct(cbr[k] - cbr["base"], 2.5),
             "ci": [pct(cb[k], 5), pct(cb[k], 95)], "c": {}, "eff": {}, "se": {}}
        for kind in BAS:
            b = full[kind]
            bb = boot[kind] if b >= 0.5 else 1 - boot[kind]
            se = float(np.std(boot[k] - bb))
            e["se"][kind], e["eff"][kind] = se, max(b, 1 - b)
            e["c"][kind] = full[k] - max(b, 1 - b) - 2 * se
        out.append(e)
    return {"scores": out, "ncl": ncl, "ncl_raw": nclr}


def ref_outcome(exp, dl=0.0, raw=False):
    """the outcome by the spec; dl shifts every bound / margin (stability proof)."""
    ok80 = ok70 = True
    for e in exp["scores"]:
        lbc = e["lbc_raw"] if raw else e["lbc"]
        bc = (e["lb"] + dl > 0) and (lbc + dl > 0) and all(m + dl > 0 for m in e["c"].values())
        ok80 &= bc and e["a"] >= 0.80
        ok70 &= bc and e["a"] >= 0.70
    return "MET-0.80" if ok80 else ("MET-0.70" if ok70 else "NOT MET")


def prove(exp, want, exact=()):
    """the checker's own numbers give `want`, and no bound / margin within MARG of zero could change it; a AUROC within 5e-5 of 0.80 / 0.70 is
    refused unless listed in `exact` (an AUROC that equals the threshold by construction)."""
    got = ref_outcome(exp)
    if got != want:
        raise C.FixtureError(f"intended {want} but the checker's own bootstraps give {got}: " + "; ".join(
            f"s{i}: a {e['a']:.5f} lb {e['lb']:.4f} lbc {e['lbc']:.4f} c {min(e['c'].values()):.4f}" for i, e in enumerate(exp["scores"])))
    for dl in (-MARG, MARG):
        if ref_outcome(exp, dl) != want:
            raise C.FixtureError(f"{want} is not stable under a bound shift of {dl:+.3f}: " + "; ".join(
                f"s{i}: lb {e['lb']:.4f} lbc {e['lbc']:.4f} c {min(e['c'].values()):.4f}" for i, e in enumerate(exp["scores"])))
    for i, e in enumerate(exp["scores"]):
        for thr in (0.80, 0.70):
            if i not in exact and abs(e["a"] - thr) < 5e-5:
                raise C.FixtureError(f"score {i}: AUROC {e['a']:.6f} is within 5e-5 of {thr} without being declared exact")


# ------------------------------------------------------------------ lab
class Lab:
    def __init__(self, target, ens, synthetic=True):
        self.src = Path(target).read_text(encoding="utf-8")
        self.ens = Path(ens).read_text(encoding="utf-8") if Path(ens).is_file() else None
        self.tmp = K.tmpdir("k7tgt_")
        self.n = 0
        ns = {}
        exec(REF.VERDICT_STUB, ns)
        self.bfn = ns["baseline_scores"]
        self.sets = {}

    def dir(self, stem="w"):
        self.n += 1
        d = self.tmp / f"{stem}{self.n}"
        d.mkdir(parents=True)
        return d

    def dev(self, name="std", sizes=None, seed=21, **kw):
        k = (name, seed, tuple(sorted(kw.items())))
        if k not in self.sets:
            cases = C.make_set(sizes or NPAIRS_SIZES, seed, C.TEST_MONTHS, prefix="mt", **kw)
            d = self.dir("cases")
            path = d / "neutral_test_set.json"
            sha = K.cases_file(path, cases)
            self.sets[k] = {"cases": cases, "path": path, "sha": sha}
        return self.sets[k]


DEV_PIN = "d" * 64


def mk_entry(lab, tree, tag, p, dev, *, ref=C.REF_K7, dirty=False, model=C.MODEL, scorer="selective", prov_adapter=None, cases_sha=None, run_id=None,
             entry_run_id="same", tamper=False, per_case=None, adapter_sha=None, nosha=False):
    d = lab.dir("ent")
    stem = f"e{lab.n}"
    e = K.write_entry(d, stem, tag, p, dev["cases"], dev["sha"] if cases_sha is None else cases_sha, ref=ref, dirty=dirty, model=model, scorer=scorer,
                      prov_adapter=prov_adapter, run_id=run_id, entry_run_id=entry_run_id, tamper=tamper, per_case=per_case)
    if tag and not nosha:   # what ci_step.sh provenance records on the m1test run: inputs.adapter_sha256 of the adapter that was scored
        C.stamp_adapter_sha(e, adapter_sha)
    name = "qwen3.8-27b" if not tag else tag
    res = Path(tree) / f"results/ci_ev_{name}_m1test.json"
    res.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(e["result"], res)
    prv = Path(str(res) + ".provenance.json")
    shutil.copy(e["provenance"], prv)
    return {**e, "result": str(res), "provenance": str(prv)}


def make_world(lab, dev, base_p, score_ps, *, carrier="INC", adapters=None, decision="committed", dec_mod=None, pins_mod=None, entry_kw=None, base_kw=None,
               hook=None, decoy=False, strays=(), manifest_adapters=None, tree_mod=None, rel=DEC_REL, files_extra=None, order="all"):
    """a fresh temp git repo holding the installed target and the fixture decision; returns (manifest path, repo)."""
    tree = lab.dir("tree")
    src_tree = lab.dir("srctree") if decoy else tree
    for t in {tree, src_tree}:
        K.put(t / "scripts/imp_k7_target.py", lab.src)
        K.put(t / "scripts/imp_verdict.py", REF.VERDICT_STUB)
        if lab.ens is not None:
            K.put(t / "scripts/imp_k7_ensemble.py", lab.ens)
    K.init_repo(tree)
    k6dec = '{"decision": "GO", "winner": "F2"}\n'
    K.put(tree / K6DEC_REL, k6dec)
    pins = {C.DEV_KEY: DEV_PIN, C.TEST_KEY: dev["sha"], C.FULL_KEY: "e" * 64, C.K2_KEY: "1" * 64, C.DEC6_KEY: C.sha_text(k6dec), "adapters": dict(K.ADAPTER_SHAS)}
    if pins_mod:
        pins_mod(pins)
    K.write_json(src_tree / C.PINS_REL, pins)
    if decoy:
        K.init_repo(src_tree)
    ads = list({"INC": C.INC, "E9": C.ALL9, "T1": C.CHALLENGERS["T1"], "T2": C.CHALLENGERS["T2"]}[carrier] if adapters is None else adapters)
    body = {"carrier": carrier, "route": "SCREEN-80", "carrier_adapters": ads, "dev_cases_sha256": DEV_PIN, "round6_decision_sha256": C.sha_text(k6dec),
            "carrier_adapter_sha256": {t: C.adapter_sha_of(t) for t in ads}, "S": {}}
    if dec_mod:
        dec_mod(body)
    path = tree / rel
    text = "{not json" if decision == "malformed" else json.dumps(body, indent=1)
    if decision != "missing":
        K.put(path, text)
    if tree_mod:
        tree_mod(tree)
    if order != "no_prereg":
        K.put(tree / C.PREREG_REL, "# fixture pre-registration\n")
    if order != "no_attest":
        K.put(tree / C.ATTEST_REL, '{"test_unread": true}\n')
    K.commit_all(tree)
    okind, _, owhich = order.partition("_")
    orel = {"prereg": C.PREREG_REL, "attest": C.ATTEST_REL}.get(owhich)
    if orel and okind in ("untracked", "modified", "staged"):
        if okind == "modified":
            K.put(tree / orel, (tree / orel).read_text() + "\nedited\n")
        else:
            K.git(tree, "rm", "-q", "--cached", orel)
            K.git(tree, "commit", "-q", "-m", "untrack order file")
            if okind == "staged":
                K.git(tree, "add", orel)
    if decision == "untracked":
        K.git(tree, "rm", "-q", "--cached", rel)
        K.git(tree, "commit", "-q", "-m", "untrack")
    elif decision == "modified":
        K.put(path, text + "\n\n")
    elif decision == "staged":
        K.git(tree, "rm", "-q", "--cached", rel)
        K.git(tree, "commit", "-q", "-m", "untrack")
        K.git(tree, "add", rel)
    for st in strays:
        K.put(tree / st, "{}")
    kw = entry_kw or {}
    use = ads if manifest_adapters is None else manifest_adapters
    ents = [mk_entry(lab, tree, a, p, dev, **kw.get(i, {})) for i, (a, p) in enumerate(zip(use, score_ps))]
    base = mk_entry(lab, tree, "", base_p, dev, **(base_kw or {}))
    mf = {"test_cases": str(dev["path"]), "gate_decision": str(path), "base": base, "adapters": ents,
          "ci_runs": [{"run_id": e["run_id"], "tag": e["adapter"], "set": "m1test", "status": "registered"} for e in [base] + ents]}
    if hook:
        hook(mf)
    d = lab.dir("m")
    K.write_json(d / "manifest.json", mf)
    return str(d / "manifest.json"), tree, src_tree


def run(lab, mf, tree, src_tree, out=None, precreate=None):
    d = lab.dir("o")
    out = Path(out) if out else d / "target.json"
    if precreate is not None:
        out.write_text(precreate, encoding="utf-8")
    rc, so, se = C.run_script(src_tree / "scripts/imp_k7_target.py", ["--manifest", mf, "--out", str(out)], tree)
    dec = None
    if out.is_file() and precreate is None:
        try:
            dec = json.loads(out.read_text())
        except ValueError:
            dec = None
    return rc, so, se, dec, out


def edit_prov(e, fn):
    pth = Path(e["provenance"])
    d = json.loads(pth.read_text())
    fn(d)
    pth.write_text(json.dumps(d), encoding="utf-8")


def close(a, b, tol):
    return isinstance(a, (int, float)) and not isinstance(a, bool) and abs(a - b) <= tol


def out_problem(dec, exp):
    ps = dec.get("per_score")
    if not isinstance(ps, list) or len(ps) != len(exp["scores"]):
        return f"per_score is not a list of {len(exp['scores'])}"
    if dec.get("n_clusters") != exp["ncl"]:
        return f"n_clusters {dec.get('n_clusters')!r}, want {exp['ncl']} (the normalised project count)"
    for i, (row, e) in enumerate(zip(ps, exp["scores"])):
        if not close(row.get("auroc"), e["a"], 1e-9):
            return f"score {i}: auroc {row.get('auroc')!r}, want {e['a']:.9f}"
        if not close(row.get("lb_vs_base"), e["lb"], 0.012):
            return f"score {i}: lb_vs_base {row.get('lb_vs_base')!r}, want ~{e['lb']:.4f} (2.5th percentile, pair bootstrap rng 0)"
        if not close(row.get("lb_vs_base_cluster"), e["lbc"], 0.02):
            return f"score {i}: lb_vs_base_cluster {row.get('lb_vs_base_cluster')!r}, want ~{e['lbc']:.4f} (2.5th percentile, cluster bootstrap rng 1)"
        ci = row.get("auroc_ci90")
        if not (isinstance(ci, list) and len(ci) == 2 and all(isinstance(x, (int, float)) for x in ci) and all(abs(x - y) <= 0.03 for x, y in zip(ci, e["ci"]))):
            return f"score {i}: auroc_ci90 {ci!r}, want ~{[round(x, 4) for x in e['ci']]} (cluster-bootstrap 5th / 95th percentile)"
        for kind in BAS:
            r = row.get(kind)
            if not isinstance(r, dict) or not close(r.get("baseline_auroc"), e["eff"][kind], 1e-9) or not close(r.get("se"), e["se"][kind], 0.01):
                return f"score {i}: {kind} entry {r!r}, want baseline_auroc {e['eff'][kind]:.6f} se ~{e['se'][kind]:.4f}"
    return None


# ------------------------------------------------------------------ suite
def suite(target, scripts, only=None):
    F = []

    def fail(code, msg):
        F.append((code, " ".join(str(msg).split())[:300]))
    for s in static_fail(target):
        fail("STATIC", s)
    if not Path(target).is_file():
        return F
    lab = Lab(target, Path(scripts) / "imp_k7_ensemble.py")
    sel = lambda code: (not only) or code.startswith(only)   # noqa: E731

    def guarded(code, desc, fn):
        if not sel(code):
            return
        try:
            fn()
        except C.FixtureError as exc:
            fail("FIXTURE", f"{code} {desc}: {exc}")
        except Exception as exc:   # noqa: BLE001
            import traceback
            fail(code, f"{desc}: checker error {type(exc).__name__}: {exc} | {traceback.format_exc().strip().splitlines()[-2:]}")

    def outcome_case(code, desc, dev, base_t, seed_ts, want, *, carrier="INC", exact=(), e9=None, **kw):
        """seed_ts: target AUROCs of the scores (family) -- for an E9 carrier `e9` = the target AUROC of z and the 9 adapters are random."""
        def go():
            cases = dev["cases"]
            base_p = K.model_scores(cases, base_t, 1)
            if carrier == "E9":
                u = K.model_scores(cases, e9, 3)
                incs = [K.model_scores(cases, 0.7, 50 + i) for i in range(3)]
                plists = C.z_world(cases, u, incs, 4)
                score_ps = [C.e9_vector(plists)]
                ads = None
                use_ps = plists
            else:
                score_ps = [K.model_scores(cases, t, 10 + i) for i, t in enumerate(seed_ts)]
                use_ps = score_ps
            exp = expected(dev, base_p, score_ps, lab.bfn)
            prove(exp, want, exact)
            mf, tree, srct = make_world(lab, dev, base_p, use_ps, carrier=carrier, **kw)
            rc, so, se, dec, out = run(lab, mf, tree, srct)
            if rc != OUT_RC[want] or dec is None:
                fail(code, f"{desc}: exit {rc} (want {OUT_RC[want]} = {want}), {se.strip()[-140:] or so.strip()[-100:]}")
                return
            if dec.get("outcome") != want:
                fail(code, f"{desc}: outcome {dec.get('outcome')!r}, want {want!r}")
            bad = out_problem(dec, exp)
            if bad:
                fail(code, f"{desc}: {bad}")
            if dec.get("carrier") != carrier:
                fail(code, f"{desc}: carrier {dec.get('carrier')!r}, want {carrier!r}")
        guarded(code, desc, go)

    D = lab.dev("std")
    # ---------------------------------------------------------- the three outcomes
    outcome_case("MET80", "an INC carrier, seeds 0.84 / 0.82 / 0.81", D, 0.55, [0.84, 0.82, 0.81], "MET-0.80")
    outcome_case("MET80_EDGE", "a lowest seed of exactly 0.8000 meets a80", D, 0.55, [0.85, 0.83, 0.80], "MET-0.80", exact=(2,))
    outcome_case("MET70_EDGE", "a lowest seed of 0.7999 falls to MET-0.70", D, 0.55, [0.85, 0.83, 0.7999], "MET-0.70")
    outcome_case("MET70", "seeds 0.78 / 0.75 / 0.73", D, 0.55, [0.78, 0.75, 0.73], "MET-0.70")
    outcome_case("MET70_EDGE", "a lowest seed of exactly 0.7000 meets a70", D, 0.50, [0.78, 0.75, 0.70], "MET-0.70", exact=(2,))
    outcome_case("NOTMET_A", "a lowest seed of 0.6999 is NOT MET", D, 0.50, [0.78, 0.75, 0.6999], "NOT MET")
    outcome_case("NOTMET_A", "seeds 0.66 / 0.65 / 0.64", D, 0.50, [0.66, 0.65, 0.64], "NOT MET")
    outcome_case("NOTMET_ALL", "two seeds clear 0.80, one is 0.69 (all seeds must meet)", D, 0.50, [0.84, 0.83, 0.69], "NOT MET")
    outcome_case("NOTMET_ALL", "two seeds clear 0.80, one is 0.75: that is MET-0.70, not MET-0.80", D, 0.50, [0.84, 0.83, 0.75], "MET-0.70")
    for tier, ts in (("MET-0.80", [0.86, 0.84, 0.83]), ("MET-0.70", [0.78, 0.76, 0.74])):
        outcome_case("CARRIER_T1", f"a T1 carrier ({tier})", D, 0.55, ts, tier, carrier="T1")
        outcome_case("CARRIER_T2", f"a T2 carrier ({tier})", D, 0.55, ts, tier, carrier="T2")
    # an E9 carrier: ONE score from 9 adapters
    for code, e9, want, ex in (("E9_MET80", 0.84, "MET-0.80", ()), ("E9_MET70", 0.77, "MET-0.70", ()), ("E9_NOTMET", 0.66, "NOT MET", ()),
                               ("E9_EDGE", 0.80, "MET-0.80", (0,)), ("E9_EDGE", 0.70, "MET-0.70", (0,))):
        outcome_case(code, f"an E9 carrier, z with AUROC {e9}", D, 0.50 if e9 < 0.75 else 0.55, [], want, carrier="E9", e9=e9, exact=ex)
    # ---------------------------------------------------------- (b): lower bound vs the base, both bootstraps, at the 2.5th percentile
    outcome_case("NOTMET_B_PAIR", "seeds 0.74 / 0.73 / 0.72 against a base of 0.71: the lower bound is not positive", D, 0.71, [0.74, 0.73, 0.72], "NOT MET")
    outcome_case("NOTMET_B_PAIR", "seeds 0.84 / 0.83 / 0.82 against a base of 0.81", D, 0.81, [0.84, 0.83, 0.82], "NOT MET")
    outcome_case("NOTMET_B_ONE_SEED", "two seeds clear the base by a mile, the third is within noise of it", D, 0.74, [0.90, 0.88, 0.75], "NOT MET")

    def conc():
        Dc = lab.dev("conc", sizes=SIZES_CONC, seed=23)
        cases = Dc["cases"]
        big = [i for i, e in enumerate(C.pair_table(cases)) if e["project"] == "bigrepo"]
        base_p = K.model_scores(cases, 0.62, 1)
        sc = []
        for k in range(3):
            q = list(base_p)
            for i in big:   # the whole gain over the base sits in one repository
                q[2 * i], q[2 * i + 1] = 0.97 + 0.0001 * (i % 7), 0.03 + 0.0001 * (i % 5)
            sc.append(q)
        exp = expected(Dc, base_p, sc, lab.bfn)
        e = exp["scores"][0]
        if not (e["lb"] > MARG and e["lbc"] < 0.005 and e["a"] > 0.70):
            raise C.FixtureError(f"concentrated gain: AUROC {e['a']:.4f}, pair lb {e['lb']:.4f}, cluster lb {e['lbc']:.4f}")
        mf, tree, srct = make_world(lab, Dc, base_p, sc, carrier="INC")
        rc, so, se, dec, out = run(lab, mf, tree, srct)
        if rc != 3 or dec is None or dec.get("outcome") != "NOT MET":
            fail("NOTMET_B_CLUSTER", f"a gain from one repository (pair bound > 0, cluster bound <= 0): exit {rc} (want 3), outcome {(dec or {}).get('outcome')!r}")
        elif out_problem(dec, exp):
            fail("NOTMET_B_CLUSTER", out_problem(dec, exp))
    guarded("NOTMET_B_CLUSTER", "concentrated gain", conc)

    def spelled():
        Ds = lab.dev("spell", sizes=SIZES_CONC, seed=25)
        cases = Ds["cases"]
        # projects are written three ways in the fixture; the cluster count must be the NORMALISED one
        base_p = K.model_scores(cases, 0.55, 1)
        sc = [K.model_scores(cases, t, 10 + i) for i, t in enumerate([0.84, 0.83, 0.82])]
        exp = expected(Ds, base_p, sc, lab.bfn)
        if exp["ncl"] == exp["ncl_raw"]:
            raise C.FixtureError("spelling fixture: the raw and normalised cluster counts coincide")
        prove(exp, "MET-0.80")
        mf, tree, srct = make_world(lab, Ds, base_p, sc, carrier="INC")
        rc, so, se, dec, out = run(lab, mf, tree, srct)
        if rc != 0 or dec is None or dec.get("n_clusters") != exp["ncl"]:
            fail("CLUSTER_NORMALISED", f"n_clusters {(dec or {}).get('n_clusters')!r}, want {exp['ncl']} (projects lowercased AND stripped; raw gives {exp['ncl_raw']}): exit {rc}")
    guarded("CLUSTER_NORMALISED", "spelling", spelled)
    def one_repo():
        Do = lab.dev("solo", sizes=[("solo", 240)], seed=27)
        outcome_case("NOTMET_B_PAIR_ONLY", "one repository: the cluster bound is the plain difference (positive), the pair bound is not", Do, 0.72,
                     [0.78, 0.77, 0.76], "NOT MET")
    guarded("NOTMET_B_PAIR_ONLY", "one repository", one_repo)

    def e9_sem():
        cases = D["cases"]
        rng = np.random.default_rng(9)
        n = len(cases)
        found = None
        for trial in range(30):
            ps = [K.model_scores(cases, 0.72 + 0.01 * (t % 4), 700 + 10 * trial + t) for t in range(9)]
            for t in range(9):   # 8 % of every arm's rows are exactly 0 or 1 (round(p, 6) can produce both)
                for j in rng.choice(n, size=n // 12, replace=False):
                    ps[t][int(j)] = float(rng.integers(0, 2))
            z = C.e9_vector(ps)
            a_ok = K.case_auroc(cases, z)

            def lg(c):
                return lambda col: sum(math.log(min(max(p, c), 1 - c) / (1 - min(max(p, c), 1 - c))) for p in col) / 9
            variants = {"mean probability": [sum(col) / 9 for col in zip(*ps)], "clip 1e-9": [lg(1e-9)(col) for col in zip(*ps)],
                        "clip 1e-3": [lg(1e-3)(col) for col in zip(*ps)]}
            diffs = {k: abs(K.case_auroc(cases, v) - a_ok) for k, v in variants.items()}
            base_p = K.model_scores(cases, 0.55, 1)
            exp = expected(D, base_p, [z], lab.bfn)
            want = ref_outcome(exp)
            if min(diffs.values()) >= 0.0015 and all(ref_outcome(exp, dl) == want for dl in (-MARG, MARG)):
                found = (ps, exp, want)
                break
        if not found:
            raise C.FixtureError("no E9 fixture separates mean probability / clip 1e-9 / clip 1e-3 by 0.0015 with a stable outcome")
        ps, exp, want = found
        mf, tree, srct = make_world(lab, D, base_p, ps, carrier="E9")
        rc, so, se, dec, out = run(lab, mf, tree, srct)
        if dec is None or rc != OUT_RC[want]:
            fail("E9_SEMANTICS", f"exit {rc} (want {OUT_RC[want]} = {want}): {se.strip()[-120:]}")
        else:
            bad = out_problem(dec, exp)
            if bad:
                fail("E9_SEMANTICS", f"an E9 carrier whose adapters carry exact 0 / 1 probabilities: {bad}")
    guarded("E9_SEMANTICS", "E9 inside the target", e9_sem)
    # ---------------------------------------------------------- (c): the five baselines, each alone strong
    for kind, kw in (("length", {"len_t": 0.86}), ("length", {"len_t": 0.14}), ("function_count", {"fc_t": 0.86}), ("static_count", {"sc_t": 0.86}),
                     ("lines", {"ln_t": 0.86}), ("if_count", {"if_t": 0.86})):
        Dk = lab.dev(f"base_{kind}_{kw}", seed=31, **kw)
        outcome_case(f"NOTMET_C_{kind}", f"the {kind} baseline at {list(kw.values())[0]} (best direction) leaves the seeds within 2 SE", Dk, 0.50, [0.90, 0.88, 0.87], "NOT MET")
    # a constant baseline (zero spread) is not skipped: AUROC 0.5 and a positive SE
    Dconst = lab.dev("const", seed=33, ln_t=None, if_t=None)
    outcome_case("MET_CONST_BASELINES", "constant lines / if_count baselines still produce entries", Dconst, 0.55, [0.84, 0.83, 0.82], "MET-0.80")
    # ---------------------------------------------------------- refusals
    def refuse(code, desc, kind="world", **kw):
        def go():
            cases = D["cases"]
            base_p = K.model_scores(cases, 0.55, 1)
            carrier = kw.pop("carrier", "INC")
            plist = [K.model_scores(cases, t, 10 + i) for i, t in enumerate([0.84, 0.82, 0.81])]
            if carrier == "E9":
                u = K.model_scores(cases, 0.84, 3)
                plist = C.z_world(cases, u, [K.model_scores(cases, 0.7, 50 + i) for i in range(3)], 4)
            precreate = kw.pop("precreate", None)
            says = kw.pop("says", None)
            mf, tree, srct = make_world(lab, D, base_p, plist, carrier=carrier, **kw)
            rc, so, se, dec, out = run(lab, mf, tree, srct, precreate=precreate)
            wrote = out.is_file() and precreate is None
            kept = (out.read_text(encoding="utf-8") == precreate) if precreate is not None else True
            if rc != 2 or wrote or not kept or "Traceback" in se or not se.strip():
                fail(code, f"{desc}: exit {rc} (want 2), output written={wrote}, existing output kept={kept}, stderr={se.strip()[-110:]!r}")
            elif says and not re.search(says, se.lower()):
                fail(code, f"{desc}: the refusal does not say {says!r} (refused for another reason?) stderr={se.strip()[-140:]!r}")
        guarded(code, desc, go)
    for mode in ("missing", "untracked", "modified", "staged", "malformed"):
        refuse("REFUSE_DECISION", f"the K7 decision is {mode}", decision=mode)
    # F2: the pre-registration and the test-unread attestation are tracked and unmodified before the M1-test read
    for order in ("no_prereg", "no_attest", "untracked_prereg", "untracked_attest", "modified_prereg", "modified_attest", "staged_prereg", "staged_attest"):
        refuse("REFUSE_ORDER", f"the order files: {order}", order=order)
    refuse("REFUSE_ORDER", "an E9 carrier, no pre-registration", carrier="E9", order="no_prereg")
    refuse("REFUSE_ORDER", "an E9 carrier, the attestation modified", carrier="E9", order="modified_attest")
    refuse("REFUSE_ORDER", "a T2 carrier, the attestation untracked", carrier="T2", order="untracked_attest")
    # F1: the decision binds one adapter sha256 per carrier adapter, and the test provenance must carry the same
    good_sha = {t: C.adapter_sha_of(t) for t in C.INC}
    refuse("REFUSE_DEC_ADSHA", "the decision has no carrier_adapter_sha256", dec_mod=lambda b: b.pop("carrier_adapter_sha256"))
    refuse("REFUSE_DEC_ADSHA", "carrier_adapter_sha256 is a list", dec_mod=lambda b: b.update(carrier_adapter_sha256=list(good_sha.values())))
    refuse("REFUSE_DEC_ADSHA", "carrier_adapter_sha256 lacks one adapter", dec_mod=lambda b: b["carrier_adapter_sha256"].pop(C.INC[2]))
    refuse("REFUSE_DEC_ADSHA", "carrier_adapter_sha256 has an extra adapter", dec_mod=lambda b: b["carrier_adapter_sha256"].update({"vsp_unrelated": "a" * 64}))
    refuse("REFUSE_DEC_ADSHA", "a sha256 that is not 64 hex digits", dec_mod=lambda b: b["carrier_adapter_sha256"].update({C.INC[0]: "abc"}))
    refuse("REFUSE_DEC_ADSHA", "an upper-case sha256", dec_mod=lambda b: b["carrier_adapter_sha256"].update({C.INC[0]: "A" * 64}))
    refuse("REFUSE_DEC_ADSHA", "a null sha256", dec_mod=lambda b: b["carrier_adapter_sha256"].update({C.INC[0]: None}))
    refuse("REFUSE_DEC_ADSHA", "an E9 decision without carrier_adapter_sha256", carrier="E9", dec_mod=lambda b: b.pop("carrier_adapter_sha256"))
    refuse("REFUSE_DEC_ADSHA", "a T2 decision without carrier_adapter_sha256", carrier="T2", dec_mod=lambda b: b.pop("carrier_adapter_sha256"))
    # a T2 carrier has no k7 pin: only the shape of the decision's sha256 can refuse these (the test provenance below carries the SAME malformed value)
    for desc, val in (("a short string", "abc"), ("upper-case hex", "A" * 64), ("63 hex digits", "a" * 63), ("an empty string", "")):
        refuse("REFUSE_DEC_ADSHA", f"a T2 decision whose sha256 is {desc} and whose test provenance repeats it", carrier="T2",
               dec_mod=lambda b, val=val: b["carrier_adapter_sha256"].update({C.CHALLENGERS["T2"][0]: val}), entry_kw={0: {"adapter_sha": val}})
    # a round-6 adapter's decision sha must be the k7 pin (the scored adapter and the decision agree with each other, both differ from the pin)
    refuse("REFUSE_DEC_ADSHA", "the decision's sha256 of a round-6 adapter differs from its k7 pin (the test provenance agrees with the decision)",
           dec_mod=lambda b: b["carrier_adapter_sha256"].update({C.INC[1]: "b" * 64}), entry_kw={1: {"adapter_sha": "b" * 64}})
    refuse("REFUSE_ADSHA", "a seed's test provenance has no adapter_sha256", entry_kw={1: {"nosha": True}})
    refuse("REFUSE_ADSHA", "the first seed's test provenance has no adapter_sha256", entry_kw={0: {"nosha": True}})
    refuse("REFUSE_ADSHA", "a seed's test provenance adapter_sha256 differs from the decision's", entry_kw={2: {"adapter_sha": "c" * 64}})
    refuse("REFUSE_ADSHA", "a seed's test provenance adapter_sha256 is the sha of ANOTHER carrier adapter", entry_kw={0: {"adapter_sha": C.adapter_sha_of(C.INC[1])}})
    refuse("REFUSE_ADSHA", "a seed's test provenance adapter_sha256 is empty", entry_kw={1: {"adapter_sha": ""}})
    refuse("REFUSE_ADSHA", "a T2 carrier whose test provenance adapter differs from the decision's", carrier="T2", entry_kw={1: {"adapter_sha": "d" * 64}})
    refuse("REFUSE_ADSHA", "a T2 carrier whose test provenance has no adapter_sha256", carrier="T2", entry_kw={2: {"nosha": True}})
    refuse("REFUSE_ADSHA", "an E9 carrier whose seventh adapter's test provenance differs from the decision's", carrier="E9", entry_kw={6: {"adapter_sha": "e" * 64}})
    refuse("REFUSE_ADSHA", "an E9 carrier whose test provenance lacks adapter_sha256 on one adapter", carrier="E9", entry_kw={4: {"nosha": True}})
    refuse("REFUSE_DECISION", "the decision lives in another repo than the script's (decoy)", decoy=True)
    refuse("REFUSE_DECISION", "the decision file is at another path of the same repo", rel="results/k7/decision_copy.json")
    refuse("REFUSE_DECISION", "carrier is not one of INC / E9 / T1 / T2", dec_mod=lambda b: b.update(carrier="F2"))
    refuse("REFUSE_DECISION", "no carrier_adapters in the decision", dec_mod=lambda b: b.pop("carrier_adapters"))
    refuse("REFUSE_DECISION", "carrier INC but carrier_adapters of T1", adapters=C.CHALLENGERS["T1"], dec_mod=lambda b: b.update(carrier="INC"))
    refuse("REFUSE_DECISION", "the decision lists vsp_final_k4b_s2", carrier="E9", adapters=C.ALL9[:6] + ["vsp_final_k4b", "vsp_final_k4b_s1", C.REFUSED_ADAPTER])
    refuse("REFUSE_DEC_SHA", "the decision's dev_cases_sha256 is not the pinned dev sha", dec_mod=lambda b: b.update(dev_cases_sha256="0" * 64))
    refuse("REFUSE_DEC_SHA", "the decision has no dev_cases_sha256", dec_mod=lambda b: b.pop("dev_cases_sha256"))
    refuse("REFUSE_R6_SHA", "the decision's round6_decision_sha256 is wrong", dec_mod=lambda b: b.update(round6_decision_sha256="0" * 64))
    refuse("REFUSE_R6_SHA", "the decision has no round6_decision_sha256", dec_mod=lambda b: b.pop("round6_decision_sha256"))
    refuse("REFUSE_R6_SHA", "the round-6 decision file differs from the pin", pins_mod=lambda p: p.update({C.DEC6_KEY: "0" * 64}))
    refuse("REFUSE_R6_SHA", "the round-6 decision file was edited after the K7 decision recorded its sha (committed)",
           tree_mod=lambda t: None, dec_mod=lambda b: b.update(round6_decision_sha256=C.sha_text("something else\n")))
    refuse("REFUSE_ADAPTERS", "manifest adapters in another order", manifest_adapters=[C.INC[1], C.INC[0], C.INC[2]])
    refuse("REFUSE_ADAPTERS", "manifest adapters of another family", manifest_adapters=C.CHALLENGERS["T1"])
    refuse("REFUSE_ADAPTERS", "two manifest adapters instead of three", hook=lambda m: m["adapters"].pop())
    refuse("REFUSE_ADAPTERS", "four manifest adapters", hook=lambda m: m["adapters"].append(dict(m["adapters"][0])))
    refuse("REFUSE_ADAPTERS", "E9 carrier with eight manifest adapters", carrier="E9", hook=lambda m: m["adapters"].pop())
    refuse("REFUSE_ADAPTERS", "E9 carrier with vsp_final_k4b_s2 as the eighth adapter", carrier="E9", hook=lambda m: m["adapters"][7].update(adapter=C.REFUSED_ADAPTER))
    refuse("REFUSE_BASE_ADAPTER", "a non-blank base adapter (manifest and provenance agree)",
           hook=lambda m: (m["base"].update(adapter="vsp_sft_r2"), edit_prov(m["base"], lambda p: p["inputs"].update(adapter="vsp_sft_r2"))))
    refuse("REFUSE_DIRTY", "git.dirty missing from a provenance", hook=lambda m: edit_prov(m["adapters"][1], lambda p: p["git"].pop("dirty")))
    refuse("REFUSE_DIRTY", "git.dirty is 0 (falsy, but not False)", hook=lambda m: edit_prov(m["adapters"][1], lambda p: p["git"].update(dirty=0)))
    refuse("REFUSE_RUNID", "an int run_id in both the entry and the provenance",
           hook=lambda m: (m["adapters"][0].update(run_id=7), edit_prov(m["adapters"][0], lambda p: p["ci"].update(run_id=7))))
    for st, desc in (("results/ci_ev_vsp_sft_r1_m1test.json", "a result of another family (F1)"), ("results/ci_ev_vsp_k7_t1_m1test.json", "a T1 result when INC carries"),
                     ("results/k7/ci_ev_vsp_final_k4b_m1test.json", "a result one level down"), ("results/ci_ev_vsp_pilot_x_m1test.json", "a pilot result")):
        refuse("REFUSE_STRAY_M1TEST", f"{desc} exists", strays=(st,))
    refuse("REFUSE_STRAY_M1TEST", "an E9 carrier with a stray T2 result", carrier="E9", strays=("results/ci_ev_vsp_k7_t2_m1test.json",))
    for code, desc, kw in (("REFUSE_REF", "git.ref refs/heads/k6", {"ref": C.REF_K6}), ("REFUSE_REF", "git.ref refs/heads/main", {"ref": "refs/heads/main"}),
                           ("REFUSE_REF", "git.ref refs/heads/k7x", {"ref": "refs/heads/k7x"}),
                           ("REFUSE_DIRTY", "git.dirty true", {"dirty": True}), ("REFUSE_MODEL", "another model", {"model": "Qwen/Qwen3.8-14B"}),
                           ("REFUSE_SCORER", "the zero-shot scorer", {"scorer": "zeroshot"}),
                           ("REFUSE_RUNID", "the entry run_id differs from ci.run_id", {"entry_run_id": "1"}),
                           ("REFUSE_PROV_ADAPTER", "the provenance adapter differs", {"prov_adapter": "vsp_k7_t1"}),
                           ("REFUSE_PROV_SHA", "a result edited after its provenance", {"tamper": True}),
                           ("REFUSE_PROV_CASES", "cases_file_sha256 is not the pinned test sha", {"cases_sha": "0" * 64})):
        for which in ("a seed", "the base"):
            if which == "a seed":
                refuse(code, f"{desc} on a seed", entry_kw={1: kw})
            else:
                refuse(code, f"{desc} on the base", base_kw=kw)
    refuse("REFUSE_PROV_CASES", "provenance carries the DEV sha instead of the test sha", entry_kw={0: {"cases_sha": DEV_PIN}})
    refuse("REFUSE_PINS", "the pinned test sha is not the cases file's", pins_mod=lambda p: p.update({C.TEST_KEY: "0" * 64}))
    refuse("REFUSE_PINS", "no pinned test sha", pins_mod=lambda p: p.pop(C.TEST_KEY))
    refuse("REFUSE_PINS", "the pinned dev sha differs from the decision's", pins_mod=lambda p: p.update({C.DEV_KEY: "9" * 64}))
    refuse("REFUSE_EXISTING_OUT", "an existing --out", precreate="KEEP")

    # ---- R5: the run-id ledger (ci_runs) of the m1test read; every refusal for its own message
    def tled(fn):
        return lambda m: fn(m["ci_runs"])

    def trow(rows, tag):
        return next(r for r in rows if r["tag"] == tag)

    def textra(**kw):
        return tled(lambda rows: rows.append({"run_id": "99001", "tag": "vsp_sft_r2", "set": "m1test", "status": "registered", **kw}))

    def tswap(rows):
        a, b = trow(rows, "vsp_sft_r2"), trow(rows, "vsp_sft_r2_s1")
        a["tag"], b["tag"] = b["tag"], a["tag"]
    for desc, hook, says in (
            ("no ci_runs at all", lambda m: m.pop("ci_runs"), "manifest needs ci_runs"),
            ("ci_runs is not a list", lambda m: m.update(ci_runs="x"), "manifest needs ci_runs"),
            ("the run of seed 1 is absent from the ledger", tled(lambda r: r.remove(trow(r, "vsp_sft_r2_s1"))), r"run \d+ of vsp_sft_r2_s1 is not registered"),
            ("the run of the base is absent from the ledger", tled(lambda r: r.remove(trow(r, ""))), r"run \d+ of base is not registered"),
            ("an empty ledger", tled(lambda r: r.clear()), "is not registered in ci_runs"),
            ("a seed's run is in the ledger only as a defect (evidence given)", tled(lambda r: trow(r, "vsp_sft_r2_s1").update(status="defect", evidence="crashed")),
             r"run \d+ of vsp_sft_r2_s1 is not registered"),
            ("two registered rows for vsp_sft_r2", textra(), "two registered rows for tag 'vsp_sft_r2'"),
            ("two registered rows for the base", textra(tag=""), "two registered rows for tag ''"),
            ("a defect row without an evidence key", textra(status="defect"), "defect row for run 99001 has no evidence"),
            ("a defect row with empty evidence", textra(status="defect", evidence=""), "defect row for run 99001 has no evidence"),
            ("a defect row with blank evidence", textra(status="defect", evidence=" "), "defect row for run 99001 has no evidence"),
            ("a registered row under a tag nobody scored", tled(lambda r: trow(r, "vsp_sft_r2").update(tag="vsp_sft_zz")), "tag mismatch"),
            ("the tags of two registered runs swapped", tled(tswap), "tag mismatch"),
            ("a ledger row of set m1dev in the test read", textra(set="m1dev", tag="vsp_sft_zz"), "set is not m1test"),
            ("a ledger row with another status", textra(status="ok", tag="vsp_sft_zz"), "status is not registered or defect"),
            ("a run_id listed twice", tled(lambda r: r.append(dict(r[0]))), "more than once")):
        refuse("REFUSE_LEDGER", desc, hook=hook, says=says)

    def ledger_recorded():
        cases = D["cases"]
        base_p = K.model_scores(cases, 0.55, 1)
        plist = [K.model_scores(cases, t, 10 + i) for i, t in enumerate([0.84, 0.82, 0.81])]
        row = {"run_id": "99009", "tag": "vsp_sft_r2_s1", "set": "m1test", "status": "defect", "evidence": "node lost mid-run, no result file"}
        mf, tree, srct = make_world(lab, D, base_p, plist, carrier="INC", hook=lambda m: m["ci_runs"].append(dict(row)))
        rc, so, se, dec, out = run(lab, mf, tree, srct)
        want = json.loads(Path(mf).read_text())["ci_runs"]
        if rc not in (0, 3, 4) or not isinstance(dec, dict) or dec.get("ci_runs") != want or row not in want:
            fail("LEDGER_RECORDED", f"a defect row WITH evidence next to the registered row: exit {rc}, recorded {None if dec is None else dec.get('ci_runs')!r}, want the manifest ledger verbatim ({se.strip()[-100:]!r})")
    guarded("LEDGER_RECORDED", "the ledger is recorded verbatim", ledger_recorded)

    def rows():
        cases = D["cases"]
        base_p = K.model_scores(cases, 0.55, 1)
        plist = [K.model_scores(cases, t, 10 + i) for i, t in enumerate([0.84, 0.82, 0.81])]
        rowsets = (("a row missing", lambda r: r[:-1]), ("a row duplicated", lambda r: r + [dict(r[0])]),
                   ("a NaN p_vuln", lambda r: [dict(r[0], p_vuln=float("nan"))] + r[1:]),
                   ("a string p_vuln", lambda r: [dict(r[0], p_vuln="0.5")] + r[1:]))
        for desc, fn in rowsets:
            per = [{"id": c["id"], "label": c["label"], "p_vuln": plist[1][i]} for i, c in enumerate(cases)]
            mf, tree, srct = make_world(lab, D, base_p, plist, carrier="INC", entry_kw={1: {"per_case": fn(per)}})
            rc, so, se, dec, out = run(lab, mf, tree, srct)
            if rc != 2 or out.is_file() or "Traceback" in se:
                fail("REFUSE_ROWS", f"{desc}: exit {rc} (want 2), output written={out.is_file()}, stderr={se.strip()[-100:]!r}")
        other = lab.dev("other", seed=77)
        mf, tree, srct = make_world(lab, D, base_p, plist, carrier="INC", hook=lambda m: m.update(test_cases=str(other["path"])))
        rc, so, se, dec, out = run(lab, mf, tree, srct)
        if rc != 2 or out.is_file():
            fail("REFUSE_ROWS", f"a cases file that is not the pinned test file: exit {rc} (want 2)")
        d2 = Path(lab.dir("named"))
        shutil.copy(D["path"], d2 / "m1_dev_cases.json")
        mf, tree, srct = make_world(lab, D, base_p, plist, carrier="INC", hook=lambda m: m.update(test_cases=str(d2 / "m1_dev_cases.json")))
        rc, so, se, dec, out = run(lab, mf, tree, srct)
        if rc not in (0, 2):
            fail("REFUSE_ROWS", f"a copy of the test set under another name: exit {rc} (the pinned sha is what counts: 0 or 2)")
    guarded("REFUSE_ROWS", "per_case problems", rows)
    return F


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--target", default=str(C.scripts_dir() / "imp_k7_target.py"))
    ap.add_argument("--only", default=None)
    a = ap.parse_args(argv)
    if not Path(a.target).is_file():
        return C.report("check_k7_target", [("FILE", f"{a.target} does not exist (not built yet)")])
    try:
        F = suite(a.target, Path(a.target).parent, a.only)
    except Exception as exc:   # noqa: BLE001
        import traceback
        F = [("CHECKER_ERROR", f"{type(exc).__name__}: {exc} | {traceback.format_exc().strip().splitlines()[-2:]}")]
    return C.report("check_k7_target", F)


if __name__ == "__main__":
    sys.exit(main())
