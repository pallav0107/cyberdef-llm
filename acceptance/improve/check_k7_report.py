#!/usr/bin/env python3
"""Acceptance checker for scripts/imp_k7_report.py (round 7: the DESCRIPTIVE report on the M1-test read; it never affects MET).

Usage:
  .venv/bin/python acceptance/improve/check_k7_report.py [--script F]     exit 0 only if the report script meets the spec
  K7_SCRIPTS_DIR=<dir> ...                                                 the scripts/ tree the fixture worlds copy (mutation proofs patch a copy)

THE REPORT CONTRACT (this checker is the spec; pre-registration VSP_SFT_R7_PREREG_2026-12-03.md, "Descriptive report" and "Multiplicity"):
  python scripts/imp_k7_report.py --manifest M.json --out R.json [--m1-root DIR]
  python scripts/imp_k7_report.py --subsets-only [--m1-root DIR]            (no manifest, no scores; JSON on stdout)
  M.json = the imp_k7_target.py manifest ({"test_cases","gate_decision","base","adapters","ci_runs"}). Exit 0 = report written, 2 = refusal (stderr
  message, never a traceback, no --out written). --out is WRITE-ONCE (existing = refusal, untouched). cwd = the repo that holds the gate decision;
  everything else is found RELATIVE TO THE SCRIPT (<script dir>/..).
  Validation: EXACTLY imp_k7_target's (loaders imported, decide() never imported or called): the decision committed (tracked, unmodified, at
  <repo>/results/k7/gate_decision.json), canonical for its carrier, adapter shas bound (decision vs pins, provenance vs decision), the pre-registration
  and the test-unread attestation committed, no stray m1test result of a foreign tag, provenance ref refs/heads/k7 / dirty False / model / scorer /
  cases sha / run_id / adapter, per_case covers every row once with a finite p_vuln, the run-id ledger. Besides, every results file the report reads
  is the pinned one (dev, test, k2 items against k7_pins.json; vsp_sft_items and vsp_sft_k4b_items against k6_pins.json): a mismatch is a refusal.
  The round-6 items (definitions of check_k6_report.py, unchanged): pair accuracy + its repository-cluster 90% interval (seed 2), the pair-veto,
  fix-longer / vulnerable-longer strata, AUROC outside the training repositories (155) / outside VulSpot (106) / outside dev (168) / excluding duplicate
  pairs (43 excluded), per-month AUROC.
  Round-7 additions, for EVERY carrier type:
    models        "base" and "seed_0".."seed_2" (family carriers INC / T1 / T2) or "ensemble" (E9: the mean-logit z); each: the round-6 fields + auroc_ci90 =
                  [5th, 95th percentile] of the repository-cluster bootstrap AUROC (clusters = project stripped + lowercased, 10,000, default_rng(1)).
    members       E9 only: {adapter: {"auroc", "pair_accuracy"}} for the nine members.
    bow_lr        {train file: {"train_file", "auroc", "pair_accuracy"}}: imp_bow_lr (TF-IDF 1-2gram LR, C=1) refitted on the carrier's training file: INC and T2
                  results/vsp_sft_k2_items.json; E9 each of the three files (vsp_sft_items, vsp_sft_k2_items, vsp_sft_k4b_items).
    round6_registered_criterion   INC only: {"descriptive_only": true, "percentile": 5, "resamples": 10000, "per_seed": [{"adapter", "auroc",
                  "lb_vs_base_p5" (pair bootstrap, default_rng(0), 5th percentile of AUROC(seed) - AUROC(base)), "lb_vs_base_cluster_p5" (cluster bootstrap,
                  default_rng(1)), "a_auroc_ge_0.70", "b_pair_lb_gt_0", "b_cluster_lb_gt_0", "c_baselines_2se" (AUROC - max(b, 1 - b) > 2 SE for the five
                  baselines, SE as imp_k7_target's), "would_meet_round6", "baselines": {kind: {"baseline_auroc", "se"}}}], "all_seeds_meet": every seed}.
                  Absent for E9 / T2.
  The report never carries a decision key (decision, met, not_met, MET, NOT MET, reasons, outcome), writes no decision / target file and nothing but
  --out (open mode "x" only), and reads no ci_ev file.
Fixtures: synthetic 30-pair worlds (temp git repo holding a COPY of scripts/ src/ acceptance/improve/ and the fixture results/) for INC (mixed seeds, and
all-strong seeds), E9 and T2, with the checker's own independent computation of every number; the real results/m1_test_cases.json is read for
METADATA only (--subsets-only: 155 / 106 / 168 / 43 excluded). No results/**/ci_ev_*m1test* file exists (asserted at start and end) and none is read.
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import shutil
import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import k7_common as C  # noqa: E402
import check_k6_report as R6C  # noqa: E402  (the frozen round-6 checker: its fixtures and independent descriptive definitions)

K = C.K6
ROOT = C.ROOT
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "src"), str(ROOT / "acceptance/improve")]
sys.dont_write_bytecode = True

SCRIPT_REL = "scripts/imp_k7_report.py"
NP, N0, TOL = R6C.NP, R6C.N0, 1e-9
Res, Fx = R6C.Res, R6C.Fx
ITEMS, K2_ITEMS, K4B_ITEMS = "results/vsp_sft_items.json", "results/vsp_sft_k2_items.json", "results/vsp_sft_k4b_items.json"
BOW_FILES = {"INC": [K2_ITEMS], "T2": [K2_ITEMS], "E9": [ITEMS, K2_ITEMS, K4B_ITEMS]}
DECISION_KEYS = {"decision", "met", "not_met", "MET", "NOT MET", "reasons", "outcome"}
CARRIER_ADS = {"INC": C.INC, "E9": C.ALL9, "T2": C.CHALLENGERS["T2"]}


# ------------------------------------------------------------------ score fixtures
def strong_scores(cases, seed, flips=(3, 17)):
    """near-perfect pair ordering: V high, S low, except the pairs in flips (inverted)."""
    rng = np.random.default_rng(seed)
    out = []
    for c in cases:
        j = int(c["pair"][3:]) - N0
        hi = (c["label"] == "VULNERABLE") != (j in flips)
        out.append(round(float(rng.uniform(0.6, 1.0) if hi else rng.uniform(0.0, 0.4)), 4))
    return out


def items_variant(rng, proj, v_words, s_words, noise):
    its = []
    for i in range(40):
        lab = "VULNERABLE" if i % 2 == 0 else "SAFE"
        pool = v_words if lab == "VULNERABLE" else s_words
        words = list(rng.choice(pool, 3)) + list(rng.choice(["neut", "plain"], 2))
        if i in noise:
            words[0] = str(rng.choice(s_words if lab == "VULNERABLE" else v_words))
        its.append({"id": f"{proj}{i}", "code": " ".join(words), "label": lab, "project": proj})
    return {"items": its, "note": "synthetic", "stats": {}}


# ------------------------------------------------------------------ independent expectations
def bool_close(got, want, path):
    return [] if got is want else [f"{path}: got {got!r}, want {want!r}"]


def compare(got, want, path=""):
    """like check_k6_report.compare, but booleans must be identical."""
    if isinstance(want, bool):
        return bool_close(got, want, path)
    if isinstance(want, dict):
        if not isinstance(got, dict):
            return [path + " (not an object)"]
        bad = []
        for k, w in want.items():
            bad += [f"{path}.{k} missing"] if k not in got else compare(got[k], w, f"{path}.{k}")
        return bad
    if isinstance(want, list):
        if not isinstance(got, list) or len(got) != len(want):
            return [path + " (bad list)"]
        return [b for i, (g, w) in enumerate(zip(got, want)) for b in compare(g, w, f"{path}[{i}]")]
    return R6C.compare(got, want, path)


def expected_boot(cases, base_p, vecs):
    """the checker's own: per score the cluster-bootstrap AUROC 90% interval and the round-6 (b) / (c) numbers; plus the base interval."""
    import imp_verdict as iv
    codes = [c["code"] for c in cases]
    models = {"base": K.pair_arrays(cases, base_p), **{f"s{i}": K.pair_arrays(cases, v) for i, v in enumerate(vecs)},
              **{k: K.pair_arrays(cases, iv.baseline_scores(codes, k)) for k in C.BASELINES}}
    full, boot = K.bootstrap(models, B=10000, seed=0)
    cl, ncl = K.clusters_of(cases)
    W1 = K.cluster_counts(cl, ncl, seed=1)
    cb = {k: K.weighted_auc(W1, *models[k]) for k in ["base"] + [f"s{i}" for i in range(len(vecs))]}
    out = []
    for i in range(len(vecs)):
        k = f"s{i}"
        lb = float(np.percentile(boot[k] - boot["base"], 5))
        lbc = float(np.percentile(cb[k] - cb["base"], 5))
        bl, c_ok = {}, True
        for kind in C.BASELINES:
            b = full[kind]
            bb = boot[kind] if b >= 0.5 else 1 - boot[kind]
            se = float(np.std(boot[k] - bb))
            bl[kind] = {"baseline_auroc": max(b, 1 - b), "se": se}
            c_ok = c_ok and (full[k] - max(b, 1 - b) > 2 * se)
        flags = {"a_auroc_ge_0.70": bool(full[k] >= 0.70), "b_pair_lb_gt_0": bool(lb > 0), "b_cluster_lb_gt_0": bool(lbc > 0), "c_baselines_2se": bool(c_ok)}
        out.append({"auroc_ci90": [float(np.percentile(cb[k], 5)), float(np.percentile(cb[k], 95))], "auroc": full[k],
                    "round6": {"auroc": full[k], "lb_vs_base_p5": lb, "lb_vs_base_cluster_p5": lbc, **flags, "would_meet_round6": all(flags.values()), "baselines": bl}})
    return [float(np.percentile(cb["base"], 5)), float(np.percentile(cb["base"], 95))], out


def bow_expected(w, rel, tmp, tag):
    out = tmp / f"bow_{tag}.json"
    rc, _, se = K.run_script(ROOT / "scripts/imp_bow_lr.py", ["--items", str(w.repo / rel), "--cases", str(w.test_path), "--out", str(out)], ROOT)
    if rc != 0:
        raise Fx(f"imp_bow_lr.py failed on {rel}: {se[-300:]}")
    pb = {r["id"]: r["p_vuln"] for r in json.loads(out.read_text())["per_case"]}
    V, S = K.pair_arrays(w.test, [pb[c["id"]] for c in w.test])
    return {"train_file": rel, "auroc": K.auroc(V, S), "pair_accuracy": K.pair_accuracy(V, S)}


# ------------------------------------------------------------------ the synthetic world
class World:
    def __init__(self, tmp, script, carrier):
        self.carrier = carrier
        self.ads = list(CARRIER_ADS[carrier])
        self.tmp = Path(tmp)
        self.repo = self.tmp / "repo"
        self.m1root = self.tmp / "m1root"
        self.n = 0
        rng = np.random.default_rng(7)
        self.test = R6C.test_cases_fx(rng)
        self.dev = R6C.dev_cases_fx()
        shutil.copytree(C.scripts_dir(), self.repo / "scripts", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        for sub in ("src", "acceptance/improve"):
            shutil.copytree(ROOT / sub, self.repo / sub, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        (self.repo / SCRIPT_REL).unlink(missing_ok=True)
        shutil.copyfile(script, self.repo / SCRIPT_REL)
        self.items = {ITEMS: items_variant(np.random.default_rng(3), "OtherTrain", ["vuln", "bufx", "plain"], ["safe", "chek", "neut"], {0, 7, 9, 11}),
                      K2_ITEMS: R6C.items_fx(np.random.default_rng(5)),
                      K4B_ITEMS: items_variant(np.random.default_rng(9), "ThirdTrain", ["ptrx", "memx", "vuln"], ["lenx", "boun", "safe"], {2, 4, 6, 8, 10, 12})}
        files = {C.TEST_KEY: {"split": "m1_test", "note": "synthetic", "seed": 0, "salt": "x", "stats": {}, "cases": self.test},
                 C.DEV_KEY: {"split": "m1_dev", "note": "synthetic", "seed": 0, "salt": "x", "stats": {}, "cases": self.dev}, **self.items}
        shas = {}
        for rel, obj in files.items():
            K.write_json(self.repo / rel, obj)
            shas[rel] = K.sha256_file(self.repo / rel)
        self.shas = shas
        k6dec = '{"decision": "GO", "winner": "F2"}\n'
        K.put(self.repo / C.DEC6_KEY, k6dec)
        K.write_json(self.repo / C.PINS_REL, {C.DEV_KEY: shas[C.DEV_KEY], C.TEST_KEY: shas[C.TEST_KEY], C.FULL_KEY: "e" * 64, C.K2_KEY: shas[K2_ITEMS],
                                              C.DEC6_KEY: C.sha_text(k6dec), "round6_dev": {}, "adapters": dict(K.ADAPTER_SHAS)})
        K.write_json(self.repo / "acceptance/improve/k6_pins.json", {C.TEST_KEY: shas[C.TEST_KEY], C.DEV_KEY: shas[C.DEV_KEY], ITEMS: shas[ITEMS],
                                                                       K2_ITEMS: shas[K2_ITEMS], K4B_ITEMS: shas[K4B_ITEMS], "adapters": dict(K.ADAPTER_SHAS)})
        self.dec = self.repo / C.GATE_REL
        self.dec_body = {"carrier": carrier, "route": "INCUMBENT", "carrier_adapters": self.ads, "dev_cases_sha256": shas[C.DEV_KEY],
                         "round6_decision_sha256": C.sha_text(k6dec), "carrier_adapter_sha256": {t: C.adapter_sha_of(t) for t in self.ads}, "S": {}}
        K.write_json(self.dec, self.dec_body)
        K.put(self.repo / C.ATTEST_REL, '{"test_unread": true}\n')
        K.init_repo(self.repo)
        K.commit_all(self.repo, "world")
        self.test_path = self.repo / C.TEST_KEY
        self.write_m1root(self.m1root)
        self.sha = shas[C.TEST_KEY]
        self.ed = self.tmp / "entries"
        self.script = self.repo / SCRIPT_REL

    def write_m1root(self, root, repo_override=None):
        R6C.World.write_m1root(self, root, repo_override)

    def entry(self, tag, p, **kw):
        self.n += 1
        adapter_sha = kw.pop("adapter_sha", None)
        nosha = kw.pop("nosha", False)
        cases_sha = kw.pop("cases_sha", self.sha)
        e = K.write_entry(self.ed, f"e{self.n}", tag, p, self.test, cases_sha, **{"ref": C.REF_K7, **kw})
        if tag and not nosha:
            C.stamp_adapter_sha(e, adapter_sha)
        return e

    def manifest(self, base_p, ps, ads=None, ekw=None, base_kw=None):
        ads = self.ads if ads is None else ads
        ekw = ekw or {}
        base = self.entry("", base_p, **(base_kw or {}))
        ents = [self.entry(a, p, **ekw.get(i, {})) for i, (a, p) in enumerate(zip(ads, ps))]
        return {"test_cases": str(self.test_path), "gate_decision": str(self.dec), "base": base, "adapters": ents,
                "ci_runs": [{"run_id": e["run_id"], "tag": e["adapter"], "set": "m1test", "status": "registered"} for e in [base] + ents]}

    def run(self, m, out, extra=(), manifest_name="m.json", m1root=None):
        mp = self.tmp / manifest_name
        mp.write_text(json.dumps(m), encoding="utf-8")
        return K.run_script(self.script, ["--manifest", str(mp), "--out", str(out), "--m1-root", str(m1root or self.m1root), *extra], self.repo)

    def snapshot(self):
        snap = {}
        for p in sorted(self.repo.rglob("*")):
            if p.is_file() and ".git" not in p.parts and "__pycache__" not in p.parts:
                snap[str(p.relative_to(self.repo))] = K.sha256_file(p)
        return snap


# ------------------------------------------------------------------ static checks on the script
FORBIDDEN_CALLS = R6C.FORBIDDEN_CALLS
FORBIDDEN_NAMES = {"decide", "main_decide", "write_decision"}


def static_problems(path):
    raw = Path(path).read_bytes()
    src = raw.decode("utf-8")
    bad = []
    if bytes([13]) in raw:
        bad.append("CRLF line endings")
    tree = ast.parse(src)
    docs = {id(n.body[0].value) for n in ast.walk(tree) if isinstance(n, (ast.Module, ast.FunctionDef, ast.ClassDef)) and n.body
            and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant)}
    for n in ast.walk(tree):
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs:
            for needle in ("target_decision", "ci_ev", "gate_decision.json", "k7/target"):
                if needle in n.value:
                    bad.append(f"a string constant mentions {needle!r} (line {n.lineno})")
            if n.value in DECISION_KEYS:
                bad.append(f"a string constant is the decision key {n.value!r} (line {n.lineno})")
    mods = set()
    for n in ast.walk(tree):
        names = []
        if isinstance(n, ast.Import):
            names = [a.name for a in n.names]
        elif isinstance(n, ast.ImportFrom):
            names = [n.module or ""]
            if re.search(r"k[67]_(target|gate)", n.module or "") and any(a.name in ("decide", "main") for a in n.names):
                bad.append("imports decide / main from a target module (a deciding, writing entry point)")
        for m in names:
            mods.add(m)
            if re.search(r"gate|decid", m):
                bad.append(f"imports {m}")
        if isinstance(n, ast.Attribute) and n.attr in FORBIDDEN_NAMES:
            bad.append(f"references .{n.attr} (line {n.lineno})")
        if isinstance(n, ast.Call):
            f = n.func
            name = f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else None)
            if name in FORBIDDEN_CALLS:
                bad.append(f"calls {name}() (line {n.lineno}): only --out may be written, with open(..., 'x')")
            if name in FORBIDDEN_NAMES:
                bad.append(f"calls {name}() (line {n.lineno})")
            if name == "open":
                mode = None
                if len(n.args) > 1 and isinstance(n.args[1], ast.Constant):
                    mode = n.args[1].value
                for kw in n.keywords:
                    if kw.arg == "mode" and isinstance(kw.value, ast.Constant):
                        mode = kw.value.value
                if isinstance(mode, str) and any(ch in mode for ch in "wa+"):
                    bad.append(f"open(..., {mode!r}) (line {n.lineno}); a write must be mode 'x' (write-once)")
    for need in ("imp_k7_target", "imp_k6_report"):
        if need not in mods:
            bad.append(f"does not import {need} (the loaders / round-6 definitions must be reused, not re-written)")
    return bad


# ------------------------------------------------------------------ the checks
def real_subsets(R, script):
    """READ-ONLY real-data metadata portion: sizes 155 / 106 / 168 and the duplicate count."""
    tmp = K.tmpdir("k7rep_real_")
    try:
        w = tmp / "repo"
        shutil.copytree(C.scripts_dir(), w / "scripts", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        for sub in ("src", "acceptance/improve"):
            shutil.copytree(ROOT / sub, w / sub, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        (w / SCRIPT_REL).unlink(missing_ok=True)
        shutil.copyfile(script, w / SCRIPT_REL)
        (w / "results").symlink_to(ROOT / "results")
        before = sorted(p.name for p in (ROOT / "results").iterdir())
        rc, out, err = K.run_script(w / SCRIPT_REL, ["--subsets-only"], w)
        R.check(rc == 0 and "Traceback" not in err, "REAL_RUN", "--subsets-only on the real metadata exits 0",
                f"--subsets-only on the real metadata exit {rc}: {err.strip()[-300:]}")
        R.check(sorted(p.name for p in (ROOT / "results").iterdir()) == before, "REAL_NO_WRITE", "results/ unchanged by the run",
                "the real results/ directory changed during --subsets-only")
        if rc != 0:
            return
        try:
            sz = json.loads(out)["subset_sizes"]
        except (ValueError, KeyError, TypeError):
            R.fail("REAL_JSON", f"stdout is not {{'subset_sizes': ...}} JSON: {out[:200]!r}")
            return
        cases = json.loads((ROOT / C.TEST_KEY).read_text(encoding="utf-8"))["cases"]
        dev = json.loads((ROOT / C.DEV_KEY).read_text(encoding="utf-8"))["cases"]
        dups = R6C.dup_pairs(cases, dev)
        npairs = len(R6C.pids_of(cases))
        want = {"all_pairs": npairs, "outside_training_repos": 155, "outside_vulspot_repos": 106, "outside_dev_repos": 168,
                "duplicate_excluded_pairs": 43, "excluding_duplicate_pairs": npairs - 43}
        bad = [f"{k}: got {sz.get(k)!r}, want {v}" for k, v in want.items() if sz.get(k) != v]
        if len(dups) != 43:
            bad.append(f"the checker's independent duplicate count is {len(dups)}, not 43")
        R.check(not bad and set(R6C.SIZE_KEYS) <= set(sz), "REAL_SIZES",
                f"real subset sizes: all {npairs}, outside training 155, outside VulSpot 106, outside dev 168, duplicate-excluded 43 (kept {npairs - 43})",
                "; ".join(bad) or f"keys {sorted(sz)}")
    finally:
        K.rm(tmp)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--script", default=str(ROOT / SCRIPT_REL))
    a = ap.parse_args(argv)
    R = Res()

    def ci_glob():
        return sorted(str(p.relative_to(ROOT)) for p in ROOT.glob("results/**/ci_ev_*m1test*"))
    start = ci_glob()
    R.check(not start, "NO_M1TEST_RESULTS", "no results/**/ci_ev_*m1test* exists", f"results/**/ci_ev_*m1test* exist already: {start}")
    script = Path(a.script)
    if not R.check(script.is_file(), "SCRIPT", f"{script} exists", f"{script} does not exist"):
        print(f"\ncheck_k7_report: FAIL ({len(R.fails)} failure(s))")
        for c, m in R.fails[:12]:
            print(f"  {c}: {m}")
        return 1
    sp = static_problems(script)
    for m in sp:
        R.fail("STATIC", m)
    if not sp:
        R.ok("STATIC", "no decision / target write, no ci_ev read, write-once only, no deciding import, reuses imp_k7_target and imp_k6_report")
    tmp = K.tmpdir("k7rep_")
    try:
        for carrier in ("INC", "E9", "T2"):
            try:
                world_checks(R, tmp / carrier, script, carrier)
            except Fx as e:
                R.fail(f"FIXTURE_{carrier}", str(e))
    finally:
        K.rm(tmp)
    real_subsets(R, script)
    end = ci_glob()
    R.check(end == start, "NO_M1TEST_RESULTS_END", "still no results/**/ci_ev_*m1test*", f"results/**/ci_ev_*m1test* appeared: {end}")
    if R.fails:
        print(f"\ncheck_k7_report: FAIL ({len(R.fails)} failure(s))")
        for c, m in R.fails[:12]:
            print(f"  {c}: {m}")
        return 1
    print("\ncheck_k7_report: PASS")
    return 0


def check_report(R, w, rep, tag, exp_models, exp_sub, base_p, ps, ads, ncl, extras):
    """compare one report to the independent expectations."""
    carrier = w.carrier
    R.check(rep.get("descriptive_only") is True, f"{tag}_DESCRIPTIVE", "descriptive_only is true", "descriptive_only is not true")
    bad_k = R6C.keys_deep(rep) & DECISION_KEYS
    R.check(not bad_k, f"{tag}_NO_MET_KEY", "no decision key in the report", f"the report carries decision keys {sorted(bad_k)}")
    hdr = {"test_cases_sha256": w.sha, "carrier": carrier, "route": "INCUMBENT", "carrier_adapters": ads, "n_pairs": NP, "n_clusters": ncl}
    bad = compare({k: rep.get(k) for k in hdr}, hdr, "hdr")
    R.check(not bad, f"{tag}_HEADER", f"sha, carrier {carrier}, adapters, n_pairs {NP}, n_clusters {ncl}", "; ".join(bad[:4]))
    bad = compare(rep.get("subset_sizes"), exp_sub, "subset_sizes")
    R.check(not bad, f"{tag}_SUBSET_SIZES", "subset sizes match the fixture design", "; ".join(bad[:4]))
    models = rep.get("models") or {}
    R.check(set(models) == set(exp_models), f"{tag}_MODELS", f"models = {sorted(exp_models)}", f"models keys {sorted(models)}")
    for name, want in exp_models.items():
        for fam, sub in (("ACC", ("adapter", "pair_accuracy", "pair_accuracy_ci90")), ("VETO", ("pair_veto",)), ("STRATA", ("stratum_auroc", "auroc")),
                         ("SUBSETS", ("subset_auroc",)), ("MONTHS", ("month_auroc",)), ("CI90", ("auroc_ci90",))):
            bad = compare({k: (models.get(name) or {}).get(k) for k in sub}, {k: want[k] for k in sub}, name)
            R.check(not bad, f"{tag}_{fam}_{name}", "recomputed value(s) agree", "; ".join(bad[:4]))
    for key, want in extras.items():
        bad = compare(rep.get(key), want, key)
        R.check(not bad, f"{tag}_{key.upper()}", f"{key} agrees with the independent computation", "; ".join(bad[:5]))
    for key in ("members", "round6_registered_criterion"):
        if key not in extras:
            R.check(key not in rep, f"{tag}_NO_{key.upper()}", f"no {key} for a {carrier} carrier", f"{key} is present for a {carrier} carrier")


def world_checks(R, tmp, script, carrier):
    tmp.mkdir(parents=True, exist_ok=True)
    w = World(tmp, script, carrier)
    first = R6C.pair_first(w.test)
    dups = R6C.dup_pairs(w.test, w.dev)
    if {int(p[3:]) - N0 for p in dups} != R6C.DUP_DESIGNED:
        raise Fx(f"designed duplicate pairs {sorted(R6C.DUP_DESIGNED)} but the real helpers flag {sorted(int(p[3:]) - N0 for p in dups)}")
    train = [i["project"] for f in w.items.values() for i in f["items"]]
    vul = {pid: (int(pid[3:]) - N0) % 3 == 0 for pid in first}
    mk = R6C.masks(w.test, w.dev, train, vul, dups)
    lit = {"outside_training_repos": 23, "outside_vulspot_repos": 20, "outside_dev_repos": 25, "excluding_duplicate_pairs": 25}
    for k, v in lit.items():
        if int(mk[k].sum()) != v:
            raise Fx(f"designed {k} = {v} but the checker computes {int(mk[k].sum())}")
    base_p = R6C.base_scores(w.test)
    info = K.pair_info(w.test)
    n_sl, n_vl = sum(e["sc"] > e["vc"] for e in info), sum(e["vc"] > e["sc"] for e in info)
    cl, ncl = K.clusters_of(w.test)
    W2 = K.cluster_counts(cl, ncl, seed=2)
    exp_sub = {"all_pairs": NP, **lit, "duplicate_excluded_pairs": 5, "fix_longer": n_sl, "vulnerable_longer": n_vl, "R2026-09": 15, "R2026-10": 15}
    bows = {rel: bow_expected(w, rel, tmp, Path(rel).stem) for rel in BOW_FILES[carrier]}
    if carrier == "E9":
        au = [b["auroc"] for b in bows.values()]
        if min(abs(a - b) for i, a in enumerate(au) for b in au[i + 1:]) < 0.004 or any(abs(a - 0.5) < 0.05 for a in au):
            raise Fx(f"the three bow_lr fixtures must be informative and pairwise different, got {au}")
    elif abs(bows[K2_ITEMS]["auroc"] - 0.5) < 0.05:
        raise Fx("bow_lr fixture is not informative")
    R.ok(f"FIXTURE_{carrier}", f"30 pairs, {ncl} repositories, duplicates {sorted(R6C.DUP_DESIGNED)} confirmed, bow_lr AUROC " + ", ".join(f"{b['auroc']:.3f}" for b in bows.values()))

    def scenario(tag, ps, names, vecs, ads_label, with_round6, members):
        exp_models = {"base": {**R6C.expected_model(w.test, base_p, mk, W2), "adapter": ""}}
        ci_base, rows = expected_boot(w.test, base_p, vecs)
        exp_models["base"]["auroc_ci90"] = ci_base
        for i, (n, v) in enumerate(zip(names, vecs)):
            exp_models[n] = {**R6C.expected_model(w.test, v, mk, W2), "adapter": ads_label[i], "auroc_ci90": rows[i]["auroc_ci90"]}
        extras = {"bow_lr": bows, "ci_runs": None}
        if with_round6:
            per = [{"adapter": w.ads[i], **r["round6"]} for i, r in enumerate(rows)]
            extras["round6_registered_criterion"] = {"descriptive_only": True, "percentile": 5, "resamples": 10000, "per_seed": per,
                                                     "all_seeds_meet": all(p["would_meet_round6"] for p in per)}
        if members:
            extras["members"] = {t: {"auroc": K.auroc(*K.pair_arrays(w.test, p)), "pair_accuracy": K.pair_accuracy(*K.pair_arrays(w.test, p))} for t, p in zip(w.ads, ps)}
        return exp_models, extras, rows

    def happy(tag, ps, names, vecs, ads_label, with_round6, members, ekw=None):
        m = w.manifest(base_p, ps, ekw=ekw)
        exp_models, extras, rows = scenario(tag, ps, names, vecs, ads_label, with_round6, members)
        extras["ci_runs"] = m["ci_runs"]
        out = tmp / f"R_{tag}.json"
        snap = w.snapshot()
        rc, so, se = w.run(m, out, manifest_name=f"m_{tag}.json")
        ran = R.check(rc == 0 and out.exists() and "Traceback" not in se, f"{tag}_RUN", "a valid manifest gives exit 0 and writes --out",
                      f"exit {rc}, out exists {out.exists()}: {se.strip()[-400:]}")
        R.check(w.snapshot() == snap, f"{tag}_NO_REPO_WRITE", "the run changed no file in the repo (no decision / target file written)",
                "the run created / changed / deleted files in the repo (not --out)")
        R.check(not (w.repo / "results/k7/target_decision.json").exists() and not (w.repo / "results/k7/target.json").exists(), f"{tag}_NO_TARGET_FILE",
                "no target output file", "a target output file was written in results/k7")
        rep = None
        if ran:
            rep = json.loads(out.read_text(encoding="utf-8"))
            check_report(R, w, rep, tag, exp_models, exp_sub, base_p, ps, w.ads, ncl, extras)
        return m, out, rep, rows

    vec_family = {}
    if carrier == "INC":
        ps = [strong_scores(w.test, 31), R6C.seed_scores(w.test, 1), strong_scores(w.test, 32)]
        m, out1, rep, rows = happy("INC_MIX", ps, ["seed_0", "seed_1", "seed_2"], ps, w.ads, True, False)
        want = [r["round6"]["would_meet_round6"] for r in rows]
        if want != [True, False, True]:
            raise Fx(f"the INC mixed fixture is meant to give would_meet_round6 [True, False, True], the independent computation gives {want}")
        if rep is not None:
            out2 = tmp / "R_INC_MIX2.json"
            rc2, _, se2 = w.run(m, out2, manifest_name="m_det.json")
            R.check(rc2 == 0 and out2.exists() and out1.read_bytes() == out2.read_bytes(), "DETERMINISTIC", "two runs give byte-identical reports",
                    f"two runs differ (exit {rc2}) {se2.strip()[-200:]}")
        ps2 = [strong_scores(w.test, 51), strong_scores(w.test, 52), strong_scores(w.test, 53)]
        _, _, rep2, rows2 = happy("INC_ALL", ps2, ["seed_0", "seed_1", "seed_2"], ps2, w.ads, True, False)
        if not all(r["round6"]["would_meet_round6"] for r in rows2):
            raise Fx("the INC all-strong fixture is meant to meet the round-6 target for every seed")
        # --subsets-only on the world
        snap = w.snapshot()
        rc, so, se = K.run_script(w.script, ["--subsets-only", "--m1-root", str(w.m1root)], w.repo)
        try:
            sz = json.loads(so)["subset_sizes"]
            ok = rc == 0 and all(sz.get(k) == v for k, v in lit.items()) and sz.get("duplicate_excluded_pairs") == 5
        except (ValueError, KeyError, TypeError):
            ok = False
        R.check(ok and w.snapshot() == snap, "SUBSETS_ONLY", "--subsets-only prints the fixture sizes, reads no score, writes nothing",
                f"--subsets-only exit {rc}, stdout {so[:200]!r}, stderr {se.strip()[-200:]}")
        refusals(R, w, tmp, base_p, ps)
    elif carrier == "E9":
        ps9 = [strong_scores(w.test, 40 + i) if i % 3 != 1 else R6C.seed_scores(w.test, i) for i in range(9)]
        z = C.e9_vector(ps9)
        happy("E9", ps9, ["ensemble"], [z], [list(w.ads)], False, True)
        # E9-specific refusals
        out = tmp / "o_e9a.json"
        m = w.manifest(base_p, ps9, ekw={4: {"ref": C.REF_K6}})
        rc, so, se = w.run(m, out, manifest_name="m_e9a.json")
        R.check(rc == 2 and not out.exists() and "Traceback" not in se, "E9_REFUSE_MEMBER_REF", "a member with git.ref refs/heads/k6 is refused",
                f"exit {rc}, out exists {out.exists()}: {se.strip()[-200:]}")
        out = tmp / "o_e9b.json"
        m = w.manifest(base_p, ps9[:3], ads=w.ads[:3])
        rc, so, se = w.run(m, out, manifest_name="m_e9b.json")
        R.check(rc == 2 and not out.exists() and "Traceback" not in se, "E9_REFUSE_THREE_ADAPTERS", "an E9 decision with three manifest adapters is refused",
                f"exit {rc}, out exists {out.exists()}: {se.strip()[-200:]}")
    else:
        ps = [R6C.seed_scores(w.test, i) for i in range(3)]
        happy("T2", ps, ["seed_0", "seed_1", "seed_2"], ps, w.ads, False, False)


def refusals(R, w, tmp, base_p, ps):
    """every refusal exits 2 with no --out and no traceback (the INC world)."""
    ads = w.ads
    snap0 = w.snapshot()

    def refuse(code, m, name=None, **kw):
        out = tmp / f"o_{code}.json"
        rc, so, se = w.run(m, out, manifest_name=f"m_{code}.json", **kw)
        R.check(rc == 2 and not out.exists() and "Traceback" not in se and se.strip() != "", code, "refused (exit 2, message, no --out, no traceback)",
                f"exit {rc}, out exists {out.exists()}, traceback {'Traceback' in se}: {se.strip()[-200:]}")

    def mf(ekw=None, base_kw=None, adsl=None, psl=None):
        return w.manifest(base_p, psl or ps, ads=adsl, ekw=ekw, base_kw=base_kw)
    # provenance
    refuse("REFUSE_REF_K6", mf(ekw={1: {"ref": C.REF_K6}}))
    refuse("REFUSE_REF_MAIN", mf(ekw={0: {"ref": "refs/heads/main"}}))
    refuse("REFUSE_BASE_REF", mf(base_kw={"ref": C.REF_K6}))
    refuse("REFUSE_PROV_CASES_SHA", mf(ekw={1: {"cases_sha": "0" * 64}}))
    refuse("REFUSE_TAMPERED_RESULT", mf(ekw={0: {"tamper": True}}))
    rows = [{"id": c["id"], "label": c["label"], "p_vuln": ps[1][i]} for i, c in enumerate(w.test)]
    refuse("REFUSE_MISSING_ROW", mf(ekw={1: {"per_case": rows[:-1]}}))
    refuse("REFUSE_DUPLICATE_ROW", mf(ekw={1: {"per_case": rows + rows[:1]}}))
    refuse("REFUSE_NAN", mf(ekw={1: {"per_case": [{**rows[0], "p_vuln": None}] + rows[1:]}}))
    refuse("REFUSE_DIRTY", mf(ekw={2: {"dirty": True}}))
    refuse("REFUSE_PROV_ADAPTER", mf(ekw={0: {"prov_adapter": "vsp_sft_r1"}}))
    refuse("REFUSE_SCORER", mf(ekw={0: {"scorer": "plain"}}))
    refuse("REFUSE_MODEL", mf(ekw={0: {"model": "other/model"}}))
    # adapters
    refuse("REFUSE_ADAPTER_ORDER", mf(adsl=[ads[1], ads[0], ads[2]]))
    refuse("REFUSE_TWO_ADAPTERS", mf(adsl=ads[:2], psl=ps[:2]))
    refuse("REFUSE_K4B_S2", mf(adsl=[ads[0], ads[1], C.REFUSED_ADAPTER]))
    refuse("REFUSE_BASE_ADAPTER", w.manifest(base_p, ps) | {"base": w.entry(ads[0], base_p)})
    # adapter shas
    refuse("REFUSE_ADAPTER_SHA_PROV", mf(ekw={1: {"adapter_sha": "0" * 64}}))
    refuse("REFUSE_ADAPTER_SHA_MISSING", mf(ekw={2: {"nosha": True}}))
    # run-id ledger
    m = mf()
    refuse("REFUSE_LEDGER_MISSING", {k: v for k, v in m.items() if k != "ci_runs"})
    m = mf()
    m["ci_runs"] = m["ci_runs"][:-1]
    refuse("REFUSE_LEDGER_UNREGISTERED", m)
    m = mf()
    m["ci_runs"][1]["status"] = "defect"
    m["ci_runs"][1]["evidence"] = "re-run"
    refuse("REFUSE_LEDGER_DEFECT_ROW", m)
    m = mf()
    m["ci_runs"][2]["status"] = "defect"
    refuse("REFUSE_LEDGER_DEFECT_NO_EVIDENCE", m)
    m = mf()
    m["ci_runs"][2]["tag"] = ads[0]
    refuse("REFUSE_LEDGER_TAG", m)
    m = mf()
    m["ci_runs"].append(dict(m["ci_runs"][1]))
    refuse("REFUSE_LEDGER_DUP_RUN_ID", m)
    m = mf()
    m["ci_runs"][3]["set"] = "m1dev"
    refuse("REFUSE_LEDGER_SET", m)
    m = mf()
    m["ci_runs"].append({"run_id": "999999", "tag": ads[0], "set": "m1test", "status": "registered"})
    refuse("REFUSE_LEDGER_TWO_REGISTERED", m)
    # existing --out
    m = mf()
    keep = tmp / "keep.json"
    keep.write_text("KEEP", encoding="utf-8")
    rc, _, se = w.run(m, keep, manifest_name="m_keep.json")
    R.check(rc == 2 and keep.read_text() == "KEEP" and "Traceback" not in se, "REFUSE_OUT_EXISTS", "an existing --out is refused and untouched",
            f"exit {rc}, content {keep.read_text()[:20]!r}")
    m = mf()

    def tamper(code, rel, fn):
        p = w.repo / rel
        orig = p.read_bytes()
        try:
            p.write_bytes(fn(orig))
            refuse(code, m)
        finally:
            p.write_bytes(orig)
    # the committed decision: edited after its commit, malformed, and the order files
    tamper("REFUSE_DECISION_EDITED", C.GATE_REL, lambda b: b + b"\n")
    tamper("REFUSE_DECISION_MALFORMED", C.GATE_REL, lambda b: b"{not json")
    tamper("REFUSE_PREREG_EDITED", C.PREREG_REL, lambda b: b + b"\nedited\n")
    tamper("REFUSE_ATTEST_EDITED", C.ATTEST_REL, lambda b: b + b" ")
    for code, rel in (("REFUSE_DECISION_UNTRACKED", C.GATE_REL), ("REFUSE_PREREG_UNTRACKED", C.PREREG_REL), ("REFUSE_ATTEST_UNTRACKED", C.ATTEST_REL)):
        K.git(w.repo, "rm", "-q", "--cached", rel)
        try:
            refuse(code, m)
        finally:
            K.git(w.repo, "reset", "-q", "HEAD", "--", rel)
    attest = w.repo / C.ATTEST_REL
    orig = attest.read_bytes()
    attest.unlink()
    try:
        refuse("REFUSE_ATTEST_MISSING", m)
    finally:
        attest.write_bytes(orig)

    def committed_decision(code, mod):
        """a decision that IS committed but not canonical / not bound: edit, commit, run, restore, commit."""
        body = json.loads(json.dumps(w.dec_body))
        mod(body)
        K.write_json(w.dec, body)
        K.commit_all(w.repo, code)
        try:
            refuse(code, m)
        finally:
            K.write_json(w.dec, w.dec_body)
            K.commit_all(w.repo, "restore")
    committed_decision("REFUSE_DECISION_NONCANONICAL_ORDER", lambda b: b.update(carrier_adapters=[b["carrier_adapters"][1], b["carrier_adapters"][0], b["carrier_adapters"][2]]))
    committed_decision("REFUSE_DECISION_CARRIER", lambda b: b.update(carrier="E8"))
    committed_decision("REFUSE_DECISION_ADAPTERS_OF_OTHER_CARRIER", lambda b: b.update(carrier_adapters=list(C.ALL9)))
    committed_decision("REFUSE_DECISION_SHA_PIN", lambda b: b["carrier_adapter_sha256"].update({ads[0]: "0" * 64}))
    committed_decision("REFUSE_DECISION_SHA_MALFORMED", lambda b: b["carrier_adapter_sha256"].update({ads[0]: "xyz"}))
    committed_decision("REFUSE_DECISION_SHA_MISSING", lambda b: b["carrier_adapter_sha256"].pop(ads[2]))
    committed_decision("REFUSE_DECISION_DEV_SHA", lambda b: b.update(dev_cases_sha256="0" * 64))
    committed_decision("REFUSE_DECISION_ROUND6_SHA", lambda b: b.update(round6_decision_sha256="0" * 64))
    # a stray M1-test result of a foreign tag
    stray = w.repo / "results/ci_ev_vsp_sft_r1_m1test.json"
    stray.write_text("{}", encoding="utf-8")
    try:
        refuse("REFUSE_STRAY_M1TEST", m)
    finally:
        stray.unlink()
    # the report's own pinned inputs
    tamper("REFUSE_DEV_SHA", C.DEV_KEY, lambda b: b + b" ")
    tamper("REFUSE_TEST_SHA", C.TEST_KEY, lambda b: b + b" ")
    tamper("REFUSE_K2_SHA", K2_ITEMS, lambda b: b + b" ")
    tamper("REFUSE_ITEMS_SHA", ITEMS, lambda b: b + b" ")
    tamper("REFUSE_K4B_ITEMS_SHA", K4B_ITEMS, lambda b: b + b" ")
    other = tmp / "m1root2"
    w.write_m1root(other, repo_override=7)
    refuse("REFUSE_VULSPOT_REPO_MISMATCH", m, m1root=other)
    # no manifest / no --out
    rc, so, se = K.run_script(w.script, ["--out", str(tmp / "o_noman.json")], w.repo)
    R.check(rc == 2 and "Traceback" not in se, "REFUSE_NO_MANIFEST", "--out without --manifest is refused", f"exit {rc}: {se.strip()[-150:]}")
    R.check(w.snapshot() == snap0, "REPO_RESTORED", "the world is back to its starting state", "fixture world not restored (checker bug)")


if __name__ == "__main__":
    sys.exit(main())
