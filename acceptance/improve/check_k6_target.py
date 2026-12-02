#!/usr/bin/env python3
"""Acceptance checker for scripts/imp_k6_target.py (round 6: the one-shot test of the gate's winner on M1 test, R2026-09..10).

Usage:
  .venv/bin/python acceptance/improve/check_k6_target.py [--target F]    exit 0 only if the target meets the spec
  .venv/bin/python acceptance/improve/check_k6_target.py --selftest      a fixture target passes; each mutant of it fails

THE TARGET CONTRACT (this checker is the spec):
  python scripts/imp_k6_target.py --manifest M.json [--out T.json]     and     python scripts/imp_k6_target.py --selftest
  exit 0 = MET, 3 = NOT MET, 2 = refusal (stderr message, never a traceback); --out is WRITE-ONCE (existing file = refusal, untouched;
  a refusal writes none). Flags: only --manifest, --out, --selftest. It runs with cwd = the git repo that holds the gate decision, and
  that repo is the target script's own repo root (<script dir>/..).
  M.json = {"test_cases": path, "gate_decision": path, "base": E, "seeds": [E, E, E]}, E = {"result", "provenance", "adapter", "run_id"}.
  Refuses unless the gate decision file IS <repo root of the script>/results/k6/gate_decision.json (resolved), has decision "GO", is
  tracked by git and is unmodified vs HEAD (a staged-but-uncommitted file is not), its dev_cases_sha256 equals the pinned m1 dev sha
  (<script dir>/../acceptance/improve/k6_pins.json["results/m1_dev_cases.json"]) and its winner_adapters equal EXACTLY one of the three
  family lists (F1 vsp_sft_r1, vsp_sft_r1_s1, vsp_sft_r1_s2 | F2 vsp_sft_r2, vsp_sft_r2_s1, vsp_sft_r2_s2 | F3 vsp_final_k4b,
  vsp_final_k4b_s1, vsp_final_k4b_s2_r2); the seeds' adapters must equal the decision's winner_adapters in order; the base adapter is "";
  vsp_final_k4b_s2 is refused; every provenance has cases_file_sha256 == the pinned m1 test sha ("results/m1_test_cases.json"), the cases
  file is that pinned file, inputs.model == Qwen/Qwen3.8-27B, inputs.scorer == "selective", git.dirty is False, git.ref ==
  "refs/heads/k6", ci.run_id == the entry's run_id (a string), result_sha256 == sha256(result), inputs.adapter == the manifest adapter,
  per_case covers every test row exactly once with a finite float p_vuln. Exactly 3 seeds.
  Per seed: (a) AUROC >= 0.70 on all test rows; (b) TWO one-sided 95% lower bounds of AUROC(seed) - AUROC(base), both > 0: the PAIR
  bootstrap (10,000 resamples of PAIRS with replacement, numpy.random.default_rng(0), 5th percentile) and the REPOSITORY-CLUSTER
  bootstrap (clusters = the case "project" lowercased and stripped; 10,000 resamples of clusters with replacement, every pair of a drawn
  cluster entering with multiplicity, numpy.random.default_rng(1), 5th percentile); (c) for each baseline in ("length", "lines",
  "if_count", "static_count", "function_count") from scripts/imp_verdict.baseline_scores (IMPORTED, never reimplemented):
  AUROC(seed) - max(b, 1 - b) > 2 * SE, SE = std of the paired-bootstrap distribution of that difference, same resample indices; a
  baseline that is constant over the test rows (AUROC exactly 0.5) is NOT skipped. MET iff all three seeds pass (a), (b) and (c).
  Decision JSON: {"decision": "MET" | "NOT MET", "reasons": [...], "n_clusters", "base_stratum_auroc", "per_seed": [{"auroc",
  "lb_vs_base", "lb_vs_base_cluster", <baseline>: {"baseline_auroc", "se"}, "pair_accuracy", "pair_accuracy_ci90": [lo, hi],
  "stratum_auroc": {"safe_longer", "vulnerable_longer", ...}}]}. The last three per-seed fields and base_stratum_auroc are DESCRIPTIVE
  (within-pair accuracy with its cluster-bootstrap 90% interval; AUROC over the pairs where SAFE is longer / VULNERABLE is longer by
  code_chars): they never change the decision or the exit code.
Fixtures: synthetic scores on the real m1_test_cases.json (main) or a synthetic test file with a stub imp_verdict (selftest). Every
fixture proves its margins with the checker's own bootstraps first (a (b) / (c) outcome must clear 0.015 so the answer cannot depend on
the exact resampling convention); a fixture that cannot is a FIXTURE-ERROR (a skip, with a note, for the optional ones on real data).
Because the target insists on its own repo root, every world installs a COPY of the target (and imp_verdict) in its own temp git repo.
"""
from __future__ import annotations

import argparse
import ast
import json
import shutil
import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import k6_common as K  # noqa: E402
import k6_ref as REF  # noqa: E402

ROOT = K.ROOT
EDGE = 0.0008
MARG = 0.015
NPAIRS = 120
DEC_REL = "results/k6/gate_decision.json"


class Skip(Exception):
    pass


# ------------------------------------------------------------------ static
def rng_seeds(tree):
    out = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and ((isinstance(n.func, ast.Attribute) and n.func.attr == "default_rng")
                                        or (isinstance(n.func, ast.Name) and n.func.id == "default_rng")):
            for a in n.args:
                if isinstance(a, ast.Constant) and isinstance(a.value, int):
                    out.add(a.value)
    return out


def static_fail(path):
    p = Path(path)
    if not p.is_file():
        return [f"{p} does not exist (not built yet)"]
    try:
        src, tree = K.parse_src(p)
    except (OSError, SyntaxError, ValueError) as exc:
        return [f"cannot parse {p}: {type(exc).__name__}: {exc}"]
    f = []
    imported = any(isinstance(n, ast.ImportFrom) and n.module == "imp_verdict" and any(a.name == "baseline_scores" for a in n.names)
                   for n in ast.walk(tree)) or any(isinstance(n, ast.Import) and any(a.name == "imp_verdict" for a in n.names)
                                                    for n in ast.walk(tree))
    if not imported:
        f.append("baseline_scores is not imported from imp_verdict")
    for n in ast.walk(tree):
        if isinstance(n, ast.FunctionDef) and n.name in ("baseline_scores", "nfun", "function_count", "static_count"):
            f.append(f"{n.name} is defined in the target (the baselines must come from imp_verdict.baseline_scores)")
    S = K.str_consts(tree)
    for kind in K.BASELINES:
        if kind not in S:
            f.append(f"the baseline name {kind!r} does not occur as a string literal")
    for want in K.ALL9 + [K.REFUSED_ADAPTER, K.MODEL, "refs/heads/k6", "selective"]:
        if want not in S:
            f.append(f"the string literal {want!r} does not occur in the target")
    if not any(abs(x - 0.7) < 1e-12 for x in K.float_consts(tree)):
        f.append("the float literal 0.70 does not occur")
    if 10000 not in K.int_consts(tree):
        f.append("the int literal 10000 (resamples) does not occur")
    seeds = rng_seeds(tree)
    if not seeds:
        f.append("numpy default_rng is not used")
    else:
        for want, what in ((0, "pair bootstrap"), (1, "repository-cluster bootstrap")):
            if want not in seeds:
                f.append(f"default_rng({want}) ({what}) does not occur")
    extra = K.flag_consts(tree) - {"--manifest", "--out", "--selftest"}
    if extra:
        f.append(f"flags beyond --manifest/--out/--selftest: {sorted(extra)}")
    return f


# ------------------------------------------------------------------ lab
class Dev:
    def __init__(self, path, cases, sha):
        self.path, self.cases, self.sha = Path(path), cases, sha


class Lab:
    def __init__(self, target, synthetic, src=None):
        self.syn = synthetic
        self.tmp = K.tmpdir("k6tgt_")
        self.n = 0
        self.scripts = {}   # manifest path -> the installed script that judges it
        self.ctx = {}       # manifest path -> expectations computed by the checker
        if synthetic:
            self.src = src
            self.tree = self.tmp / "tree"
            self.dev_pin = K.hashlib.sha256(b"synthetic dev").hexdigest()
            self.target = self.install(self.tree, self.dev_pin, "0" * 64)
            ns = {}
            exec(REF.VERDICT_STUB, ns)
            self.bfn = ns["baseline_scores"]
        else:
            self.tree = ROOT
            self.target = Path(target)
            self.src = self.target.read_text(encoding="utf-8")
            sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "src")]
            import imp_verdict
            self.bfn = imp_verdict.baseline_scores
            obj, err = K.read_json(ROOT / "results/m1_test_cases.json")
            if err:
                raise K.FixtureError(err)
            self._real = Dev(ROOT / "results/m1_test_cases.json", obj["cases"], K.sha256_file(ROOT / "results/m1_test_cases.json"))
            pins, err = K.read_json(ROOT / K.PINS_REL)
            if err or not pins.get(K.DEV_KEY):
                raise K.FixtureError(f"no m1 dev pin in {K.PINS_REL}")
            self.dev_pin = pins[K.DEV_KEY]
        self.devs = {}

    def install(self, tree, dev_pin, test_pin):
        """a copy of the target (and its imp_verdict) under `tree`, with its own k6_pins.json; returns the script path."""
        tree = Path(tree)
        K.put(tree / "scripts/imp_k6_target.py", self.src)
        if self.syn:
            K.put(tree / "scripts/imp_verdict.py", REF.VERDICT_STUB)
        else:
            for f in ("imp_verdict.py", "imp_build_structure_matched.py"):
                shutil.copy(ROOT / "scripts" / f, tree / "scripts" / f)
            if not (tree / "src").exists():
                (tree / "src").symlink_to(ROOT / "src")
        K.write_json(tree / K.PINS_REL, {K.DEV_KEY: dev_pin, K.TEST_KEY: test_pin})
        return tree / "scripts/imp_k6_target.py"

    def dir(self, stem="w"):
        self.n += 1
        d = self.tmp / f"{stem}{self.n}"
        d.mkdir(parents=True)
        return d

    def set_pin(self, sha):
        K.write_json(self.tree / K.PINS_REL, {K.DEV_KEY: self.dev_pin, K.TEST_KEY: sha})

    def dev(self, key=("main",), len_t=0.52, fc_t=0.53, sc_t=0.47, seed=21, ln_t=None, if_t=None, nproj=30, spell=False, npairs=NPAIRS):
        """Dev for the baselines (len_t, fc_t, sc_t, ln_t, if_t); on real data the one real test file."""
        if not self.syn:
            return self._real
        k = (len_t, fc_t, sc_t, seed, ln_t, if_t, nproj, spell, npairs)
        if k not in self.devs:
            cases = K.make_cases(npairs, seed, len_t=len_t, fc_t=fc_t, sc_t=sc_t, months=K.TEST_MONTHS, ln_t=ln_t, if_t=if_t,
                                 nproj=nproj, spell=spell)
            d = self.dir("cases")
            self.devs[k] = Dev(d / "test_cases.json", cases, K.cases_file(d / "test_cases.json", cases))
        dv = self.devs[k]
        self.set_pin(dv.sha)
        return dv

    def flipped(self, dev, p_seed):
        """dev with ONLY code_chars changed: SAFE longer in the pairs the scores p_seed get wrong (V <= S), VULNERABLE longer elsewhere."""
        cases = json.loads(json.dumps(dev.cases))
        vs = {}
        for c, v in zip(dev.cases, p_seed):
            vs.setdefault(c["pair"], {})[c["label"]] = v
        for c in cases:
            wrong = vs[c["pair"]]["VULNERABLE"] <= vs[c["pair"]]["SAFE"]
            longer = (c["label"] == "SAFE") == wrong
            c["code_chars"] = 400 if longer else 300
        d = self.dir("flip")
        return Dev(d / "test_cases.json", cases, K.cases_file(d / "test_cases.json", cases))

    def effs(self, dev):
        codes = [c["code"] for c in dev.cases]
        out = {}
        for kind in K.BASELINES:
            s = self.bfn(codes, kind)
            out[kind] = K.eff(K.case_auroc(dev.cases, s))
        return out


def pct(x, q=5):
    return float(np.percentile(x, q))


def expected(lab, dev, base_p, seed_ps):
    """per seed, by the checker's own bootstraps: AUROC, pair LB, cluster LB (normalised and raw project strings), per-baseline margins,
    effective baseline AUROC and SE, within-pair accuracy with its cluster-bootstrap 90% interval, strata."""
    cases = dev.cases
    codes = [c["code"] for c in cases]
    models = {"base": K.pair_arrays(cases, base_p)}
    for i, p in enumerate(seed_ps):
        models[f"s{i}"] = K.pair_arrays(cases, p)
    for kind in K.BASELINES:
        models[kind] = K.pair_arrays(cases, lab.bfn(codes, kind))
    full, boot = K.bootstrap(models)
    cl, ncl = K.clusters_of(cases)
    W = K.cluster_counts(cl, ncl)
    clr, nclr = K.clusters_of(cases, normalise=False)
    Wr = W if nclr == ncl else K.cluster_counts(clr, nclr)
    names = ["base"] + [f"s{i}" for i in range(3)]
    cb = {k: K.weighted_auc(W, *models[k]) for k in names}
    cbr = cb if Wr is W else {k: K.weighted_auc(Wr, *models[k]) for k in names}
    seeds = []
    for i in range(3):
        k = f"s{i}"
        V, S = models[k]
        acc_i = (V > S).astype(float) + 0.5 * (V == S)
        accb = (W @ acc_i) / W.sum(axis=1)
        e = {"a": full[k], "lb": pct(boot[k] - boot["base"]), "lbc": pct(cb[k] - cb["base"]), "lbc_raw": pct(cbr[k] - cbr["base"]),
             "c": {}, "eff": {}, "se": {}, "acc": float(acc_i.mean()), "ci": [pct(accb, 5), pct(accb, 95)], "strat": K.strata(cases, V, S)}
        for kind in K.BASELINES:
            b = full[kind]
            bb = boot[kind] if b >= 0.5 else 1 - boot[kind]
            se = float(np.std(boot[k] - bb))
            e["se"][kind] = se
            e["eff"][kind] = max(b, 1 - b)
            e["c"][kind] = full[k] - max(b, 1 - b) - 2 * se
        seeds.append(e)
    return {"seeds": seeds, "ncl": ncl, "ncl_raw": nclr, "base_strat": K.strata(cases, *models["base"])}


def prove(exp, intent):
    """intent: {seed_index: {"a": bool, "b": bool|None, "bc": bool|None, "raw": True, "c": {kind: bool|None}}} (missing = True; bc follows b)."""
    for i, e in enumerate(exp["seeds"]):
        it = intent.get(i, {})
        want_a = it.get("a", True)
        if (e["a"] >= 0.70) != want_a:
            raise K.FixtureError(f"seed {i}: AUROC {e['a']:.5f} but (a) should {'pass' if want_a else 'fail'}")
        want_b = it.get("b", True)
        if want_b is not None and ((want_b and e["lb"] <= MARG) or (not want_b and e["lb"] >= -MARG)):
            raise K.FixtureError(f"seed {i}: pair lower bound vs base {e['lb']:.4f} does not clear +-{MARG} for (b) {'pass' if want_b else 'fail'}")
        want_bc = it.get("bc", True if want_b else None)
        if want_bc is not None and ((want_bc and e["lbc"] <= MARG) or (not want_bc and e["lbc"] >= -MARG)):
            raise K.FixtureError(f"seed {i}: cluster lower bound vs base {e['lbc']:.4f} does not clear +-{MARG} for the cluster bound "
                                 f"{'pass' if want_bc else 'fail'}")
        if it.get("raw") and e["lbc_raw"] <= MARG:
            raise K.FixtureError(f"seed {i}: un-normalised cluster lower bound {e['lbc_raw']:.4f} does not clear +{MARG}")
        for kind, m in e["c"].items():
            want_c = it.get("c", {}).get(kind, True)
            if want_c is None:
                continue
            if (want_c and m <= MARG) or (not want_c and m >= -MARG):
                raise K.FixtureError(f"seed {i}: {kind} margin {m:.4f} does not clear +-{MARG} for (c) {'pass' if want_c else 'fail'}")


def strat_same(got, want):
    if not isinstance(got, dict):
        return False
    for k in ("safe_longer", "vulnerable_longer"):
        g, w = got.get(k), want[k]
        if (g is None) != (w is None) or (w is not None and abs(g - w) > 1e-9):
            return False
    return True


def output_problem(dec, ctx):
    """the recorded numbers against the checker's own: both lower bounds, the cluster count, every baseline entry (also the constant
    ones), the descriptive statistics."""
    if ctx is None:
        return None
    exp = ctx["exp"]
    ps = dec.get("per_seed")
    if not isinstance(ps, list) or len(ps) != 3:
        return "per_seed is not a list of 3"
    if dec.get("n_clusters") != exp["ncl"]:
        return f"n_clusters {dec.get('n_clusters')!r}, want {exp['ncl']} (the normalised project count)"
    if not strat_same(dec.get("base_stratum_auroc"), exp["base_strat"]):
        return f"base_stratum_auroc {dec.get('base_stratum_auroc')!r}, want {exp['base_strat']}"
    for i, (row, e) in enumerate(zip(ps, exp["seeds"])):
        if not isinstance(row.get("lb_vs_base"), (int, float)) or abs(row["lb_vs_base"] - e["lb"]) > 0.012:
            return f"seed {i}: lb_vs_base {row.get('lb_vs_base')!r}, want ~{e['lb']:.4f}"
        if not isinstance(row.get("lb_vs_base_cluster"), (int, float)) or abs(row["lb_vs_base_cluster"] - e["lbc"]) > 0.02:
            return f"seed {i}: lb_vs_base_cluster {row.get('lb_vs_base_cluster')!r}, want ~{e['lbc']:.4f}"
        for kind in K.BASELINES:
            r = row.get(kind)
            if not isinstance(r, dict) or not isinstance(r.get("se"), (int, float)) or not isinstance(r.get("baseline_auroc"), (int, float)):
                return f"seed {i}: no {kind!r} entry with baseline_auroc and se (a constant baseline is not skipped)"
            if abs(r["baseline_auroc"] - e["eff"][kind]) > 1e-9:
                return f"seed {i}: {kind} baseline_auroc {r['baseline_auroc']!r}, want {e['eff'][kind]:.6f}"
            if abs(r["se"] - e["se"][kind]) > 0.01:
                return f"seed {i}: {kind} se {r['se']!r}, want ~{e['se'][kind]:.4f}"
        if not isinstance(row.get("pair_accuracy"), (int, float)) or abs(row["pair_accuracy"] - e["acc"]) > 1e-9:
            return f"seed {i}: pair_accuracy {row.get('pair_accuracy')!r}, want {e['acc']:.6f}"
        ci = row.get("pair_accuracy_ci90")
        if not isinstance(ci, list) or len(ci) != 2 or not all(isinstance(x, (int, float)) for x in ci) or any(
                abs(x - y) > 0.03 for x, y in zip(ci, e["ci"])):
            return f"seed {i}: pair_accuracy_ci90 {ci!r}, want ~{[round(x, 4) for x in e['ci']]}"
        if not strat_same(row.get("stratum_auroc"), e["strat"]):
            return f"seed {i}: stratum_auroc {row.get('stratum_auroc')!r}, want {e['strat']}"
    return None


# ------------------------------------------------------------------ worlds
def make_repo(lab, decision, winner, mode, *, rel=DEC_REL, dec_sha="PIN", dec_adapters=None, dev_pin=None, test_pin="0" * 64, decoy=False):
    """(repo, path of the gate decision file, script) in a fresh temp git repo that also holds the installed target.
    decoy: the decision lives in another repo than the one that holds the script."""
    repo = lab.dir("repo")
    K.init_repo(repo)
    K.put(repo / "README", "x\n")
    tree = lab.dir("tree") if decoy else repo
    script = lab.install(tree, dev_pin or lab.dev_pin, test_pin)
    path = repo / rel
    if decision == "malformed":
        text = "{not json"
    else:
        body = {"decision": decision, "winner": winner, "winner_adapters": list(K.FAMILIES[winner] if dec_adapters is None else dec_adapters),
                "families": {}, "reasons": []}
        if dec_sha is not None:
            body["dev_cases_sha256"] = (dev_pin or lab.dev_pin) if dec_sha == "PIN" else dec_sha
        text = json.dumps(body, indent=1)
    if mode == "missing":
        K.commit_all(repo)
        return repo, path, script
    K.put(path, text)
    if mode == "committed":
        K.commit_all(repo)
    elif mode == "untracked":
        K.git(repo, "add", "README")
        K.commit_all(repo)   # commit_all adds -A: untrack again afterwards
        K.git(repo, "rm", "-q", "--cached", rel)
        K.git(repo, "commit", "-q", "-m", "untrack")
    elif mode == "modified":
        K.commit_all(repo)
        K.put(path, text + "\n\n")
    elif mode == "staged":
        K.commit_all(repo)
        K.git(repo, "rm", "-q", "--cached", rel)
        K.git(repo, "commit", "-q", "-m", "untrack")
        K.git(repo, "add", rel)
    return repo, path, script


def strong_level(effs):
    return min(0.98, max(0.85, max(effs.values()) + 0.15))


def world(lab, dev, base, seeds, *, winner="F3", decision="GO", mode="committed", adapters=None, base_adapter="", hook=None,
          prove_intent=None, model=K.MODEL, cases_sha=None, pin=None, rel=DEC_REL, dec_sha="PIN", dec_adapters=None, dev_pin=None,
          decoy=False, scorer=None, verify=False):
    """Write the manifest; returns (manifest path, repo dir). seeds = three target AUROCs, or scorer(dev) -> (base p, [3 seed p])."""
    d = lab.dir()
    if scorer is not None:
        bp, sps = scorer(dev)
    else:
        bp = K.model_scores(dev.cases, base, 1)
        sps = [K.model_scores(dev.cases, t, 10 + i) for i, t in enumerate(seeds)]
    exp = None
    if prove_intent is not None or verify:
        exp = expected(lab, dev, bp, sps)
        if prove_intent is not None:
            prove(exp, prove_intent)
    repo, dpath, script = make_repo(lab, decision, winner, mode, rel=rel, dec_sha=dec_sha, dec_adapters=dec_adapters, dev_pin=dev_pin,
                                    test_pin=pin or dev.sha, decoy=decoy)
    ads = list(K.FAMILIES[winner] if dec_adapters is None else dec_adapters) if adapters is None else adapters
    sha = dev.sha if cases_sha is None else cases_sha

    def entry(stem, ad, p, seed):
        return K.write_entry(d, stem, ad, p, dev.cases, sha, shuffle=seed, model=model)
    mf = {"test_cases": str(dev.path), "gate_decision": str(dpath), "base": entry("base", base_adapter, bp, 1),
          "seeds": [entry(f"s{i}", ads[i] if i < len(ads) else f"x{i}", p, 10 + i) for i, p in enumerate(sps)]}
    if hook:
        hook(mf, d)
    path = d / "manifest.json"
    K.write_json(path, mf)
    lab.scripts[str(path)] = script
    lab.ctx[str(path)] = {"exp": exp, "dev": dev, "repo": repo}
    return str(path), repo


def run(lab, mf, repo, out=None, precreate=None):
    d = lab.dir("o")
    out = Path(out) if out else d / "target.json"
    if precreate is not None:
        out.write_text(precreate, encoding="utf-8")
    rc, so, se = K.run_script(lab.scripts.get(mf, lab.target), ["--manifest", mf, "--out", str(out)], repo)
    dec = None
    if out.is_file() and precreate is None:
        try:
            dec = json.loads(out.read_text())
        except ValueError:
            dec = None
    return rc, so, se, dec, out


def _reprov(entry, **upd):
    p = Path(entry["provenance"])
    d = json.loads(p.read_text())
    d.update(upd)
    p.write_text(json.dumps(d), encoding="utf-8")


def _edit_prov(entry, fn):
    p = Path(entry["provenance"])
    d = json.loads(p.read_text())
    fn(d)
    p.write_text(json.dumps(d), encoding="utf-8")


def _edit_result(entry, fn):
    p = Path(entry["result"])
    d = json.loads(p.read_text())
    fn(d)
    p.write_text(json.dumps(d), encoding="utf-8")
    _reprov(entry, result_sha256=K.sha256_file(p))


def cluster_scores(cases, d_by_cl, seed):
    """p_vuln with a per-repository separation: V ~ N(d, 1), S ~ N(0, 1)."""
    cl, _ = K.clusters_of(cases)
    rng = np.random.default_rng(seed)
    return [float(rng.normal(d_by_cl[cl[i // 2]] if c["label"] == "VULNERABLE" else 0.0, 1.0)) for i, c in enumerate(cases)]


# ------------------------------------------------------------------ the suite
def suite(lab, only=None):
    F = []

    def fail(code, msg):
        F.append((code, " ".join(str(msg).split())[:280]))

    def case(code, desc, build, rc_want, *, optional=False, check=None, reasons=()):
        """build() -> (manifest, repo) or (manifest, repo, precreate)."""
        if only and not code.startswith(only):
            return
        try:
            r = build()
            pre = r[2] if len(r) > 2 else None
            rc, so, se, dec, out = run(lab, r[0], r[1], precreate=pre)
        except Skip as exc:
            print(f"note: {desc} skipped ({exc})", flush=True)
            return
        except K.FixtureError as exc:
            if optional and not lab.syn:
                print(f"note: {desc} skipped on the real data ({exc})", flush=True)
                return
            fail(code, f"FIXTURE-ERROR {desc}: {exc}")
            return
        except Exception as exc:
            fail(code, f"{desc}: checker error {type(exc).__name__}: {exc}")
            return
        if rc != rc_want:
            fail(code, f"{desc}: exit {rc}, want {rc_want} ({(se or so).strip()[-130:]})")
            return
        if "Traceback" in se:
            fail(code, f"{desc}: a traceback on stderr")
            return
        if rc_want == 2:
            if not se.strip():
                fail(code, f"{desc}: refusal without a stderr message")
            elif pre is None and out.exists():
                fail(code, f"{desc}: a refusal wrote the --out file")
            elif pre is not None and out.read_text(encoding="utf-8") != pre:
                fail(code, f"{desc}: the existing --out file was touched")
            return
        want = "MET" if rc_want == 0 else "NOT MET"
        if not isinstance(dec, dict) or dec.get("decision") != want:
            fail(code, f"{desc}: decision {None if not isinstance(dec, dict) else dec.get('decision')!r}, want {want!r}")
            return
        if rc_want == 3 and not (isinstance(dec.get("reasons"), list) and dec["reasons"]):
            fail(code, f"{desc}: NOT MET without reasons")
            return
        text = " ".join(map(str, dec.get("reasons") or [])).lower()
        for w in reasons:
            if w.lower() not in text:
                fail(code, f"{desc}: the reasons do not mention {w!r}: {dec.get('reasons')}")
                return
        if check:
            prob = check(dec, lab.ctx.get(r[0]))
            if prob:
                fail(code, f"{desc}: {prob}")

    dev = lab.dev()
    effs = lab.effs(dev)
    strong = strong_level(effs)
    it_ok = {}
    base0 = 0.50
    hi = [strong, min(0.99, strong + 0.01), min(0.99, strong - 0.01)]

    def W(seeds=None, intent=it_ok, dv=None, base=base0, **kw):
        dv = dv or dev
        return lambda: world(lab, dv, base, seeds or hi, prove_intent=intent, **kw)

    # --- MET (the first one also checks every recorded number)
    case("MET", "three strong seeds, winner F3 (recorded bounds, baselines, descriptive statistics)", W(verify=True), 0, check=output_problem)
    case("MET_F1", "the winner is F1: its adapters are the seeds", W(winner="F1"), 0)
    case("MET_A_EDGE", "every seed AUROC 0.7008 (a) just passes", W(seeds=[0.7 + EDGE] * 3, base=0.45), 0, optional=True)
    # --- (a) alone
    case("NOTMET_A", "seed 1 AUROC 0.6992 (b and c hold)", W(seeds=[strong, 0.7 - EDGE, strong], intent={1: {"a": False}}, base=0.45), 3, optional=True)
    case("NOTMET_A", "seed 0 AUROC 0.60 (a fails; so do the margins it is not asked about)",
         W(seeds=[0.60, strong, strong], intent={0: {"a": False, "b": True, "c": {k: None for k in K.BASELINES}}}, base=0.45), 3, optional=True)
    # --- (b) alone: seed within noise of base
    hb = max(0.6, min(0.85, strong - 0.1))
    top = 0.97
    case("NOTMET_B", "seed 0 0.01 above a strong base (lower bound < 0); a, c hold",
         W(seeds=[hb + 0.01, top, top], base=hb, intent={0: {"b": False}}), 3, optional=True)
    case("NOTMET_B_LAST", "seed 2 (the last) within noise of base",
         W(seeds=[top, top, hb + 0.01], base=hb, intent={2: {"b": False}}), 3, optional=True)
    case("NOTMET_B", "seed 1 below base", W(seeds=[top, hb - 0.05, top], base=hb, intent={1: {"b": False}}), 3, optional=True)
    # --- (c) alone, one baseline at a time (the baseline AUROC is a property of the cases: eff 0.78 for the named one)
    knob = {"length": "len_t", "lines": "ln_t", "if_count": "if_t", "static_count": "sc_t", "function_count": "fc_t"}
    for kind in K.BASELINES:
        for tag, level in (("HI", 0.78), ("DIR", 0.22)):
            if lab.syn:
                dv = lab.dev(**{knob[kind]: level})
                e = 0.78
                seeds = [e + 0.01, min(0.99, e + 0.15), min(0.99, e + 0.16)]
                case(f"NOTMET_C_{kind}_{tag}", f"baseline {kind} at AUROC {level} (eff 0.78), seed 0 = 0.79: (a), (b) hold, (c) fails for {kind} only",
                     W(seeds=seeds, dv=dv, intent={0: {"c": {kind: False}}}), 3, reasons=(kind,))
                if tag == "HI":
                    case(f"MET_BASELINE_{kind}", f"baseline {kind} eff 0.78 but every seed >= 0.93", W(seeds=[0.93, 0.94, 0.95], dv=dv), 0)
            elif tag == "HI":
                e = effs[kind]
                if e >= 0.70:
                    case(f"NOTMET_C_{kind}_{tag}", f"real {kind} baseline eff {e:.3f}; seed 0 = {e + 0.01:.3f} (c fails for {kind})",
                         W(seeds=[e + 0.01, strong, strong], intent={0: {"c": {kind: False}}}), 3, optional=True, reasons=(kind,))
                else:
                    print(f"note: real {kind} baseline eff {e:.3f} < 0.70: (c)-alone for it cannot be built on the real data (covered by the selftest)")
    if lab.syn:
        # a CONSTANT baseline (lines and if_count here: AUROC exactly 0.5, zero spread) is not skipped. Few pairs make the seed's own SE
        # large enough that AUROC - 0.5 <= 2 SE although (a) holds; the reasons must then name the constant baselines
        dv = lab.dev(npairs=8, seed=3, nproj=4)
        small = {"a": True, "b": None, "bc": None, "c": {k: None for k in K.BASELINES} | {"lines": False, "if_count": False}}
        case("NOTMET_C_CONST", "8 pairs, lines and if_count constant over the rows: AUROC(seed) - 0.5 <= 2 SE for both (a holds); not skipped",
             W(seeds=[0.72, 0.72, 0.72], base=0.30, dv=dv, intent={0: small, 1: small, 2: small}, verify=True), 3, reasons=("lines", "if_count"),
             check=lambda dec, ctx: None if all(isinstance(r.get("lines"), dict) and r["lines"].get("se", 0) > 0 and r["lines"].get("baseline_auroc") == 0.5
                                                for r in dec.get("per_seed", [])) else "a constant baseline has no entry with baseline_auroc 0.5 and a positive se")
    # --- (b), second bound: the repository-cluster bootstrap (synthetic: a hand-built repository structure)
    if lab.syn:
        for code, spell, desc in (("NOTMET_CLUSTER", False, "3 repositories; the seed gains over base only in one of them: the pair bound holds, the cluster bound fails"),
                                  ("NOTMET_CLUSTER_NORM", True, "the same repositories, each written three ways (case, blanks): normalised they are 3 clusters (bound fails); "
                                                               "un-normalised 9 (bound would hold)")):
            dv = lab.dev(nproj=3, spell=spell, seed=21 if not spell else 22)
            sc = lambda d: (cluster_scores(d.cases, [-1.5, 1.0, 1.0], 1), [cluster_scores(d.cases, [3.0, 1.0, 1.0], 10 + i) for i in range(3)])  # noqa: E731
            intent = {0: {"bc": None, "raw": spell}, 1: {"bc": False, "raw": spell}, 2: {"bc": None, "raw": spell}}
            case(code, desc, W(dv=dv, scorer=sc, intent=intent, verify=True), 3, reasons=("cluster",),
                 check=lambda dec, ctx: None if dec.get("n_clusters") == 3 else f"n_clusters {dec.get('n_clusters')!r}, want 3")
        # the pair bound alone: one repository, so the cluster bootstrap cannot move (its bound is the observed difference, > 0), while the
        # pair bootstrap of 60 pairs puts the 0.05 gain (0.80 -> 0.85) within noise
        dv = lab.dev(npairs=60, nproj=1, seed=23)
        one = {"b": False, "bc": True}
        case("NOTMET_B_PAIR", "one repository, 60 pairs: seeds 0.85 against base 0.80; the cluster bound holds, the pair bound fails",
             W(seeds=[0.85] * 3, base=0.80, dv=dv, intent={0: one, 1: one, 2: one}, verify=True), 3, reasons=("paired",))
    else:
        print("note: the repository-cluster-only and pair-only worlds need a hand-built project structure: covered by the selftest", flush=True)
    # --- descriptive statistics never change the decision (synthetic: the same scores, only code_chars differs)
    ident_code = "DESC_IDENTICAL"
    if not only or ident_code.startswith(only):
        if not lab.syn:
            print("note: the descriptive-statistics identity world needs its own cases file: covered by the selftest", flush=True)
        else:
            try:
                mfa, ra = world(lab, dev, base0, hi, prove_intent=it_ok, verify=True)
                p0 = K.model_scores(dev.cases, hi[0], 10)
                devb = lab.flipped(dev, p0)
                mfb, rb = world(lab, devb, base0, hi, prove_intent=it_ok, verify=True)
                ra_, rb_ = run(lab, mfa, ra), run(lab, mfb, rb)
                (rca, _, sea, da, _), (rcb, _, seb, db, _) = ra_, rb_
                ea, eb = lab.ctx[mfa]["exp"], lab.ctx[mfb]["exp"]
                if abs((ea["seeds"][0]["strat"]["safe_longer"] or 0) - (eb["seeds"][0]["strat"]["safe_longer"] or 0)) < 0.2:
                    raise K.FixtureError("the two worlds' strata do not differ materially")
                if eb["seeds"][0]["strat"]["safe_longer"] is None or eb["seeds"][0]["strat"]["safe_longer"] >= 0.5:
                    raise K.FixtureError("the flipped world's SAFE-longer stratum AUROC is not below 0.5")
                if rca != 0 or rcb != 0 or not isinstance(da, dict) or not isinstance(db, dict):
                    fail(ident_code, f"two worlds that differ only in the descriptive statistics: exits {rca} / {rcb} (want 0 / 0) {(sea or seb).strip()[-100:]}")
                else:
                    same = da["decision"] == db["decision"] == "MET" and da["reasons"] == db["reasons"]
                    for ra_row, rb_row in zip(da["per_seed"], db["per_seed"]):
                        same = same and all(ra_row[k] == rb_row[k] for k in ("auroc", "lb_vs_base", "lb_vs_base_cluster", "pair_accuracy", "pair_accuracy_ci90")
                                            + tuple(K.BASELINES))
                    if not same:
                        fail(ident_code, "two worlds that differ only in the descriptive statistics gave different decisions / bounds")
                    prob = output_problem(da, lab.ctx[mfa]) or output_problem(db, lab.ctx[mfb])
                    if prob:
                        fail(ident_code, prob)
            except K.FixtureError as exc:
                fail(ident_code, f"FIXTURE-ERROR {exc}")
            except Exception as exc:
                fail(ident_code, f"checker error {type(exc).__name__}: {exc}")
    # --- refusals: the gate decision
    for label, kw in (("a NO-GO decision (committed)", {"decision": "NO-GO"}), ("a malformed decision file", {"decision": "malformed"}),
                      ("a GO decision that is untracked", {"mode": "untracked"}),
                      ("a GO decision tracked but modified vs HEAD", {"mode": "modified"}),
                      ("a GO decision added to the index but not committed", {"mode": "staged"}),
                      ("no decision file", {"mode": "missing"})):
        case("REFUSE_DECISION", label, W(**kw), 2)
    # --- refusals: where the decision lives, which dev set it names, which family it names
    case("REFUSE_DEC_PATH", "the decision at the repo root, not results/k6/gate_decision.json", W(rel="gate_decision.json"), 2)
    case("REFUSE_DEC_PATH", "the decision under results/k6 with another file name", W(rel="results/k6/other_decision.json"), 2)
    case("REFUSE_DEC_PATH", "a committed decision in ANOTHER repo than the script's", W(decoy=True), 2)
    case("REFUSE_DEC_SHA", "the decision's dev_cases_sha256 is not the pinned dev sha", W(dec_sha="1" * 64), 2)
    case("REFUSE_DEC_SHA", "the decision has no dev_cases_sha256", W(dec_sha=None), 2)
    f1, f2, f3 = K.FAMILIES["F1"], K.FAMILIES["F2"], K.FAMILIES["F3"]
    case("REFUSE_DEC_FAMILY", "winner_adapters mixes three listed adapters of three families", W(dec_adapters=[f3[0], f1[0], f2[0]]), 2)
    case("REFUSE_DEC_FAMILY", "winner_adapters is F3 reordered (the seeds follow it)", W(dec_adapters=[f3[1], f3[0], f3[2]]), 2)
    case("REFUSE_DEC_FAMILY", "winner_adapters is F3 with its last adapter replaced by an F1 one", W(dec_adapters=[f3[0], f3[1], f1[2]]), 2)
    # --- refusals: adapters
    case("REFUSE_ADAPTERS", "seed adapters reordered", W(adapters=[f3[1], f3[0], f3[2]]), 2)
    case("REFUSE_ADAPTERS", "seed adapters are another family's", W(adapters=K.FAMILIES["F1"]), 2)
    case("REFUSE_ADAPTERS", "one seed adapter renamed", W(adapters=[f3[0], f3[1], "vsp_final_k4b_s3"]), 2)

    def k4b_s2(mf, d):
        mf["seeds"][2]["adapter"] = K.REFUSED_ADAPTER
        _reprov(mf["seeds"][2], inputs=K.prov_inputs(K.MODEL, K.REFUSED_ADAPTER))
    case("REFUSE_ADAPTERS", "vsp_final_k4b_s2 as the third seed", W(hook=k4b_s2), 2)

    def base_ad(mf, d):
        _reprov(mf["base"], inputs=K.prov_inputs(K.MODEL, "vsp_final_k4b"))
    case("REFUSE_BASE", "base adapter not blank", W(base_adapter="vsp_final_k4b", hook=base_ad), 2)
    case("REFUSE_SEEDS", "two seeds", W(hook=lambda mf, d: mf["seeds"].pop()), 2)
    case("REFUSE_SEEDS", "four seeds", W(hook=lambda mf, d: mf["seeds"].append(dict(mf["seeds"][0]))), 2)
    # --- refusals: provenance and per_case
    case("REFUSE_MODEL", "a provenance names another model", W(hook=lambda mf, d: _reprov(
        mf["seeds"][1], inputs=K.prov_inputs("Qwen/Qwen3.8-14B", f3[1]))), 2)
    case("REFUSE_PROV_SHA", "a result edited after its provenance", W(hook=lambda mf, d: Path(mf["seeds"][0]["result"]).write_text(
        Path(mf["seeds"][0]["result"]).read_text() + " ", encoding="utf-8")), 2)
    case("REFUSE_PROV_CASES", "a provenance cases sha that is not the pinned test sha", W(hook=lambda mf, d: _reprov(
        mf["seeds"][2], cases_file_sha256="2" * 64)), 2)
    case("REFUSE_PROV_CASES", "the base provenance names the dev sha", W(hook=lambda mf, d: _reprov(mf["base"], cases_file_sha256="3" * 64)), 2)
    case("REFUSE_PROV_ADAPTER", "provenance adapter differs from the manifest", W(hook=lambda mf, d: _reprov(
        mf["seeds"][0], inputs=K.prov_inputs(K.MODEL, "vsp_sft_r1"))), 2)
    # --- refusals: scorer, git state, run id (round-6 hardening)
    case("REFUSE_SCORER", "a seed provenance with inputs.scorer zeroshot", W(hook=lambda mf, d: _edit_prov(
        mf["seeds"][0], lambda p: p["inputs"].update(scorer="zeroshot"))), 2)
    case("REFUSE_SCORER", "the base provenance with inputs.scorer cot", W(hook=lambda mf, d: _edit_prov(
        mf["base"], lambda p: p["inputs"].update(scorer="cot"))), 2)
    case("REFUSE_SCORER", "a provenance without inputs.scorer", W(hook=lambda mf, d: _edit_prov(
        mf["seeds"][2], lambda p: p["inputs"].pop("scorer"))), 2)
    case("REFUSE_DIRTY", "a provenance with git.dirty true", W(hook=lambda mf, d: _edit_prov(mf["seeds"][1], lambda p: p["git"].update(dirty=True))), 2)
    case("REFUSE_DIRTY", "a provenance without git.dirty", W(hook=lambda mf, d: _edit_prov(mf["seeds"][0], lambda p: p["git"].pop("dirty"))), 2)
    case("REFUSE_DIRTY", "git.dirty is the string 'false'", W(hook=lambda mf, d: _edit_prov(mf["base"], lambda p: p["git"].update(dirty="false"))), 2)
    case("REFUSE_DIRTY", "a provenance without a git block", W(hook=lambda mf, d: _edit_prov(mf["seeds"][2], lambda p: p.pop("git"))), 2)
    for ref in ("refs/heads/main", "k6", "refs/heads/k6-wip", "refs/tags/k6", None):
        case("REFUSE_REF", f"git.ref is {ref!r}", W(hook=lambda mf, d, ref=ref: _edit_prov(
            mf["seeds"][2], lambda p: p["git"].update(ref=ref) if ref else p["git"].pop("ref"))), 2)
    case("REFUSE_RUNID", "an entry run_id differs from the provenance ci.run_id", W(hook=lambda mf, d: mf["seeds"][0].update(run_id="123")), 2)
    case("REFUSE_RUNID", "the base entry run_id differs from the provenance", W(hook=lambda mf, d: mf["base"].update(run_id=mf["base"]["run_id"] + "0")), 2)
    case("REFUSE_RUNID", "an entry without run_id", W(hook=lambda mf, d: mf["seeds"][1].pop("run_id")), 2)
    case("REFUSE_RUNID", "a provenance without ci.run_id", W(hook=lambda mf, d: _edit_prov(mf["seeds"][0], lambda p: p["ci"].pop("run_id"))), 2)

    def int_run_id(mf, d):   # the entry and the provenance agree, but the id is a number, not a string
        e = mf["seeds"][0]
        e["run_id"] = int(e["run_id"])
        _edit_prov(e, lambda p: p["ci"].update(run_id=e["run_id"]))
    case("REFUSE_RUNID", "run_id is an int in both the entry and the provenance (must be a string)", W(hook=int_run_id), 2)
    case("REFUSE_COVER", "a missing per_case row", W(hook=lambda mf, d: _edit_result(mf["seeds"][0], lambda r: r["per_case"].pop())), 2)
    case("REFUSE_COVER", "an extra per_case row", W(hook=lambda mf, d: _edit_result(
        mf["seeds"][0], lambda r: r["per_case"].append({"id": "x", "label": "SAFE", "p_vuln": 0.5}))), 2)
    case("REFUSE_DUP", "a duplicated per_case row (all rows still present)", W(hook=lambda mf, d: _edit_result(
        mf["seeds"][1], lambda r: r["per_case"].append(dict(r["per_case"][0])))), 2)
    case("REFUSE_NAN", "a NaN p_vuln", W(hook=lambda mf, d: _edit_result(mf["base"], lambda r: r["per_case"][3].update(p_vuln=float("nan")))), 2)
    case("REFUSE_NAN", "a string p_vuln", W(hook=lambda mf, d: _edit_result(mf["seeds"][2], lambda r: r["per_case"][3].update(p_vuln="0.5"))), 2)
    case("REFUSE_COVER", "a result without per_case", W(hook=lambda mf, d: _edit_result(mf["seeds"][0], lambda r: r.pop("per_case"))), 2)
    # --- refusals: the cases file
    if lab.syn:
        def unpinned():
            d2 = lab.dir("unp")
            cases = K.make_cases(NPAIRS, 77, months=K.TEST_MONTHS)
            sha2 = K.cases_file(d2 / "test_cases.json", cases)
            return world(lab, Dev(d2 / "test_cases.json", cases, sha2), base0, hi, cases_sha=dev.sha, pin=dev.sha)
        case("REFUSE_PIN", "a cases file that is not the pinned test file (provenance claims the pin)", unpinned, 2)
    # --- write-once, bad manifests
    case("WRITE_ONCE", "an existing --out is refused and left untouched", lambda: (*world(lab, dev, base0, hi, prove_intent=None), "KEEP-ME"), 2)

    def raw(text):
        def mk():
            p = lab.dir("m") / "manifest.json"
            p.write_text(text, encoding="utf-8")
            return str(p), lab.dir("r")
        return mk
    case("REFUSE_MANIFEST", "malformed manifest JSON", raw("{no"), 2)
    case("REFUSE_MANIFEST", "manifest without seeds", raw(json.dumps({"test_cases": str(dev.path)})), 2)
    case("REFUSE_MANIFEST", "manifest naming a missing cases file", raw(json.dumps({"test_cases": "/nonexistent/x.json", "gate_decision": "/nonexistent/g.json",
                                                                                 "base": {}, "seeds": []})), 2)
    return F


# ------------------------------------------------------------------ main / selftest
def run_main(target):
    F = [("STATIC", m) for m in static_fail(target)]
    if not Path(target).is_file():
        return F
    if not (ROOT / "results/m1_test_cases.json").is_file():
        return F + [("FILE", "results/m1_test_cases.json does not exist (the target cannot be exercised on the real test rows)")]
    if not (ROOT / K.PINS_REL).is_file():
        return F + [("PINS", f"{K.PINS_REL} does not exist")]
    rc, so, se = K.run_script(target, ["--selftest"], ROOT, timeout=900)
    if rc != 0:
        F.append(("SELFTEST", f"{Path(target).name} --selftest exited {rc}: {(se or so).strip()[-150:]}"))
    lab = None
    try:
        lab = Lab(target, False)
        F += suite(lab)
    except K.FixtureError as exc:
        F.append(("FIXTURE", str(exc)))
    finally:
        if lab:
            K.rm(lab.tmp)
    return F


def selftest():
    bad = []
    M = K.mutate

    def mut(*pairs):
        def f(s):
            for old, new in pairs:
                s = M(s, old, new)
            return s
        return f
    B5 = 'BASELINES = ("length", "lines", "if_count", "static_count", "function_count")'
    mutants = [
        ("(a) threshold 0.70 -> 0.68", mut(("AUROC_MIN = 0.70", "AUROC_MIN = 0.68")), "NOTMET_A"),
        ("(b) pair bound not checked", mut(("if not lb > 0:  # B_LB", "if False:")), "NOTMET_B"),
        ("(b) repository-cluster bound not checked", mut(("if not clb > 0:  # CLUSTER_LB", "if False:")), "NOTMET_CLUSTER"),
        ("(b) cluster bound over PAIRS (one cluster per pair = the pair bootstrap again)",
         mut(('cl = np.array([ids.setdefault(e["project"], len(ids)) for e in meta])', "cl = np.array([ids.setdefault(i, len(ids)) for i, e in enumerate(meta)])")),
         "NOTMET_CLUSTER"),
        ("(b) projects not normalised (raw strings are the clusters)", mut(('{"project": str(c["project"]).strip().lower()})  # NORM', '{"project": str(c["project"])})  # NORM')),
         "NOTMET_CLUSTER_NORM"),
        ("(b) projects lowercased but not stripped", mut(('{"project": str(c["project"]).strip().lower()})  # NORM', '{"project": str(c["project"]).lower()})  # NORM')),
         "NOTMET_CLUSTER_NORM"),
        ("(c) not checked", mut(("if not a - e > 2 * se:  # C_SE", "if False:")), "NOTMET_C"),
        ("(c) 2 SE -> 0 SE", mut(("if not a - e > 2 * se:", "if not a - e > 0 * se:")), "NOTMET_C"),
        ("(c) only the length baseline", mut((B5, 'BASELINES = ("length",)')), "NOTMET_C_function"),
        ("(c) lines and if_count not among the baselines", mut((B5, 'BASELINES = ("length", "static_count", "function_count")')), "NOTMET_C_lines"),
        ("(c) if_count not among the baselines", mut((B5, 'BASELINES = ("length", "lines", "static_count", "function_count")')), "NOTMET_C_if_count"),
        ("(c) a constant baseline is skipped", mut(("            b = full[kind]\n            e = max(b, 1 - b)\n",
                                                      "            b = full[kind]\n            if np.std(boot[kind]) == 0:\n                continue\n            e = max(b, 1 - b)\n")),
         "NOTMET_C_CONST"),
        ("(c) baseline direction ignored (e = b)", mut(("e = max(b, 1 - b)", "e = b")), "NOTMET_C_static_count_DIR"),
        ("MET if any one seed passes (not all three)", mut(('"NOT MET" if failed else "MET"', '"NOT MET" if len(failed) == 3 else "MET"'),
                                                          ("return 3 if failed else 0", "return 3 if len(failed) == 3 else 0")), "NOTMET_B_LAST"),
        ("the gate decision need not be GO", mut(('dec.get("decision") != "GO"', "False")), "REFUSE_DECISION"),
        ("the gate decision need not be tracked", mut((".returncode != 0:  # GIT_TRACKED", ".returncode != 0 and False:")), "REFUSE_DECISION"),
        ("the gate decision may differ from HEAD", mut((".returncode != 0:  # GIT_CLEAN", ".returncode != 0 and False:")), "REFUSE_DECISION"),
        ("the gate decision may live anywhere", mut(("if dec_path.resolve() != (Path(root) / \"results\" / \"k6\" / \"gate_decision.json\").resolve():  # DEC_PATH", "if False:")),
         "REFUSE_DEC_PATH"),
        ("the gate decision's dev sha is not compared with the pin", mut(('if not dev_pin or dec.get("dev_cases_sha256") != dev_pin:  # DEC_SHA', "if False:")),
         "REFUSE_DEC_SHA"),
        ("the gate decision's dev sha is optional", mut(('if not dev_pin or dec.get("dev_cases_sha256") != dev_pin:  # DEC_SHA',
                                                         'if dec.get("dev_cases_sha256") not in (None, dev_pin):  # DEC_SHA')), "REFUSE_DEC_SHA"),
        ("winner_adapters need not be a family", mut(("if win not in list(FAMILIES.values()):  # DEC_FAMILY", "if False:")), "REFUSE_DEC_FAMILY"),
        ("winner_adapters: any listed adapters", mut(("if win not in list(FAMILIES.values()):  # DEC_FAMILY",
                                                      "if not all(a in sum(FAMILIES.values(), []) for a in win):")), "REFUSE_DEC_FAMILY"),
        ("winner_adapters compared as a set per family", mut(("if win not in list(FAMILIES.values()):  # DEC_FAMILY",
                                                              "if sorted(win) not in [sorted(v) for v in FAMILIES.values()]:")), "REFUSE_DEC_FAMILY"),
        ("seed adapters compared as a set", mut(("if adapters != win:  # ADAPTER_ORDER", "if sorted(adapters) != sorted(win):")), "REFUSE_ADAPTERS"),
        ("seed adapters not compared", mut(("if adapters != win:  # ADAPTER_ORDER", "if False:")), "REFUSE_ADAPTERS"),
        ("non-blank base adapter accepted", mut(('scores(m["base"], cases, "", pin)', 'scores(m["base"], cases, m["base"].get("adapter"), pin)')), "REFUSE_BASE"),
        ("baselines reimplemented locally", mut(("from imp_verdict import baseline_scores  # noqa: E402",
                                                 "def baseline_scores(codes, kind):\n    return [float(len(c)) if kind == 'length' else float(c.count('(')) for c in codes]")),
         "NOTMET_C_function_count"),
        ("--out not write-once", mut(("if out and Path(out).exists():  # WRITE_ONCE", "if False:"), ('open(out, "x"', 'open(out, "w"')), "WRITE_ONCE"),
        ("result_sha256 not checked", mut(('if prov.get("result_sha256") != sha(entry["result"]):', "if False:")), "REFUSE_PROV_SHA"),
        ("cases sha not checked", mut(('if prov.get("cases_file_sha256") != pin:', "if False:")), "REFUSE_PROV_CASES"),
        ("model not checked", mut(('if inp.get("model") != MODEL:', "if False:")), "REFUSE_MODEL"),
        ("provenance inputs.scorer not checked", mut(('if inp.get("scorer") != "selective":  # PROV_SCORER', "if False:")), "REFUSE_SCORER"),
        ("provenance git.dirty not checked", mut(('if g.get("dirty") is not False:  # PROV_DIRTY', "if False:")), "REFUSE_DIRTY"),
        ("git.dirty only falsy-checked", mut(('if g.get("dirty") is not False:  # PROV_DIRTY', 'if g.get("dirty"):')), "REFUSE_DIRTY"),
        ("provenance git.ref not checked", mut(('if g.get("ref") != "refs/heads/k6":  # PROV_REF', "if False:")), "REFUSE_REF"),
        ("git.ref matched by suffix", mut(('if g.get("ref") != "refs/heads/k6":  # PROV_REF', 'if not str(g.get("ref")).endswith("k6"):')), "REFUSE_REF"),
        ("entry run_id not compared with the provenance", mut(('if ci.get("run_id") != entry["run_id"]:  # RUNID', "if False:")), "REFUSE_RUNID"),
        ("entry run_id not required to be a string", mut(('if not isinstance(entry["run_id"], str):  # RUNID_TYPE', "if False:")), "REFUSE_RUNID"),
        ("duplicate rows accepted", mut(("if key in got:  # DUP", "if False:")), "REFUSE_DUP"),
        ("coverage not checked", mut(("if set(got) != want:  # COVER", "if False:")), "REFUSE_COVER"),
        ("the cases file is not tied to the pin", mut(("    if csha != pin:\n        raise Refused(\"the cases file is not the pinned m1 test file\")\n", "")),
         "REFUSE_PIN"),
        ("a stratum AUROC below 0.5 fails the seed (descriptive statistic gates the decision)",
         mut(('        row["stratum_auroc"] = strat(meta, V, S)\n', '        row["stratum_auroc"] = strat(meta, V, S)\n'
              '        if row["stratum_auroc"]["safe_longer"] is not None and row["stratum_auroc"]["safe_longer"] < 0.5:\n            bad(i, "stratum")\n')), "DESC_IDENTICAL"),
        ("within-pair accuracy below 0.85 fails the seed", mut(('        row["pair_accuracy"] = float(acc.mean())\n', '        row["pair_accuracy"] = float(acc.mean())\n'
                                                              '        if acc.mean() < 0.85:\n            bad(i, "accuracy")\n')), "MET_A_EDGE"),
        ("the cluster bound is not recorded", mut(('        row["lb_vs_base_cluster"] = clb\n', "")), "MET"),
        ("the cluster count is not recorded", mut((', "n_clusters": ncl}', "}")), "MET"),
        ("the base strata are not recorded", mut(('"base_stratum_auroc": strat(meta, *models["base"]), ', "")), "MET"),
        ("the within-pair accuracy interval is not recorded", mut(('        row["pair_accuracy_ci90"] = [float(np.percentile(accb, 5)), float(np.percentile(accb, 95))]\n', "")), "MET"),
    ]
    runs = [("correct fixture target", None, None)] + mutants
    for name, mod, want in runs:
        lab = None
        try:
            lab = Lab(None, True, src=REF.TARGET_SRC if mod is None else mod(REF.TARGET_SRC))
            F = suite(lab, only=want)
            if want is None:
                F += [("STATIC", m) for m in static_fail(lab.target)]
            codes = sorted({c for c, _ in F})
            ok = (not F) if want is None else any(c.startswith(want) for c in codes)
            print(("ok   " if ok else "FAIL ") + f"{name}: {codes[:6] or 'passes'}", flush=True)
            if want is None and F:
                for c, m in F[:6]:
                    print(f"       {c}: {m}")
            if not ok:
                bad.append(name)
        except K.FixtureError as exc:
            print(f"FAIL {name}: FIXTURE-ERROR {exc}", flush=True)
            bad.append(name)
        finally:
            if lab:
                K.rm(lab.tmp)
    for name, mod, needle in (("static: baseline_scores reimplemented (no import)", mut(("from imp_verdict import baseline_scores  # noqa: E402",
                                                                                          "def baseline_scores(codes, kind):\n    return []")), "imp_verdict"),
                              ("static: resamples 10000 -> 1000", mut(("RESAMPLES = 10000", "RESAMPLES = 1000")), "10000"),
                              ("static: pair bootstrap seed 0 -> RandomState", mut(("np.random.default_rng(0)", "np.random.RandomState(0)")), "default_rng(0)"),
                              ("static: cluster bootstrap seed 1 -> 2", mut(("np.random.default_rng(1)", "np.random.default_rng(2)")), "default_rng(1)"),
                              ("static: 0.70 -> 0.68", mut(("AUROC_MIN = 0.70", "AUROC_MIN = 0.68")), "0.70"),
                              ("static: the 'selective' literal gone", lambda s: s.replace('"selective"', '"zeroshot"'), "selective"),
                              ("static: an extra flag", mut(('ap.add_argument("--out")', 'ap.add_argument("--out")\n    ap.add_argument("--force")')), "--force")):
        d = K.tmpdir("k6tgtstat_")
        try:
            K.put(d / "t.py", mod(REF.TARGET_SRC))
            f = static_fail(d / "t.py")
            ok = any(needle in m for m in f)
            print(("ok   " if ok else "FAIL ") + f"{name}: {len(f)} static failure(s)", flush=True)
            if not ok:
                bad.append(name)
        finally:
            K.rm(d)
    print("check_k6_target selftest " + ("PASS" if not bad else f"FAIL {bad}"))
    return 0 if not bad else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--target", default=str(ROOT / "scripts/imp_k6_target.py"))
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    F = run_main(a.target)
    for c, m in F:
        print(f"FAIL {c} - {m}")
    print("RESULT: " + ("FAIL" if F else "PASS") + f" ({len(F)} failures)")
    return 1 if F else 0


if __name__ == "__main__":
    sys.exit(main())
