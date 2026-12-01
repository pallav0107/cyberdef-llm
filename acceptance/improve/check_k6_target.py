#!/usr/bin/env python3
"""Acceptance checker for scripts/imp_k6_target.py (round 6: the one-shot test of the gate's winner on M1 test, R2026-09..10).

Usage:
  .venv/bin/python acceptance/improve/check_k6_target.py [--target F]    exit 0 only if the target meets the spec
  .venv/bin/python acceptance/improve/check_k6_target.py --selftest      a fixture target passes; each mutant of it fails

THE TARGET CONTRACT (this checker is the spec):
  python scripts/imp_k6_target.py --manifest M.json [--out T.json]     and     python scripts/imp_k6_target.py --selftest
  exit 0 = MET, 3 = NOT MET, 2 = refusal (stderr message, never a traceback); --out is WRITE-ONCE (existing file = refusal, untouched;
  a refusal writes none). Flags: only --manifest, --out, --selftest. It runs with cwd = the git repo that holds the gate decision.
  M.json = {"test_cases": path, "gate_decision": path, "base": E, "seeds": [E, E, E]}, E = {"result", "provenance", "adapter"}.
  Refuses unless the gate decision file has decision "GO", is tracked by git and is unmodified vs HEAD (a staged-but-uncommitted file
  is not); the seeds' adapters must equal the decision's winner_adapters in order; the base adapter is ""; vsp_final_k4b_s2 is refused;
  provenance cases_file_sha256 == the pinned m1 test sha (<script dir>/../acceptance/improve/k6_pins.json["results/m1_test_cases.json"]),
  the cases file is that pinned file, inputs.model == Qwen/Qwen3.8-27B, result_sha256 == sha256(result), inputs.adapter == the manifest
  adapter, per_case covers every test row exactly once with a finite float p_vuln. Exactly 3 seeds.
  Per seed: (a) AUROC >= 0.70 on all test rows; (b) one-sided 95% paired bootstrap lower bound of AUROC(seed) - AUROC(base) > 0
  (10,000 resamples of PAIRS with replacement, numpy.random.default_rng(0), 5th percentile); (c) for each baseline in ("length",
  "function_count", "static_count") from scripts/imp_verdict.baseline_scores (IMPORTED, never reimplemented):
  AUROC(seed) - max(b, 1 - b) > 2 * SE, SE = std of the paired-bootstrap distribution of that difference, same resample indices.
  MET iff all three seeds pass (a), (b) and (c). Decision JSON: {"decision": "MET" | "NOT MET", "reasons": [...], ...}.
Fixtures: synthetic scores on the real m1_test_cases.json (main) or a synthetic test file with a stub imp_verdict (selftest). Every
fixture proves its margins with the checker's own bootstrap first (a (b) / (c) outcome must clear 0.015 so the answer cannot depend on
the exact resampling convention); a fixture that cannot is a FIXTURE-ERROR (a skip, with a note, for the optional ones on real data).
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


class Skip(Exception):
    pass


# ------------------------------------------------------------------ static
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
    if not any(abs(x - 0.7) < 1e-12 for x in K.float_consts(tree)):
        f.append("the float literal 0.70 does not occur")
    if 10000 not in K.int_consts(tree):
        f.append("the int literal 10000 (resamples) does not occur")
    if not any((isinstance(n, ast.Attribute) and n.attr == "default_rng") or (isinstance(n, ast.Name) and n.id == "default_rng")
               for n in ast.walk(tree)):
        f.append("numpy default_rng is not used")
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
        if synthetic:
            self.tree = self.tmp / "tree"
            self.target = self.tree / "scripts/imp_k6_target.py"
            K.put(self.target, src)
            K.put(self.tree / "scripts/imp_verdict.py", REF.VERDICT_STUB)
            ns = {}
            exec(REF.VERDICT_STUB, ns)
            self.bfn = ns["baseline_scores"]
        else:
            self.tree = ROOT
            self.target = Path(target)
            sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "src")]
            import imp_verdict
            self.bfn = imp_verdict.baseline_scores
            obj, err = K.read_json(ROOT / "results/m1_test_cases.json")
            if err:
                raise K.FixtureError(err)
            self._real = Dev(ROOT / "results/m1_test_cases.json", obj["cases"], K.sha256_file(ROOT / "results/m1_test_cases.json"))
        self.devs = {}

    def dir(self, stem="w"):
        self.n += 1
        d = self.tmp / f"{stem}{self.n}"
        d.mkdir(parents=True)
        return d

    def set_pin(self, sha):
        K.write_json(self.tree / K.PINS_REL, {K.DEV_KEY: "0" * 64, K.TEST_KEY: sha})

    def dev(self, key=("main",), len_t=0.52, fc_t=0.53, sc_t=0.47, seed=21):
        """Dev for the baselines (len_t, fc_t, sc_t); on real data the one real test file."""
        if not self.syn:
            return self._real
        k = (len_t, fc_t, sc_t, seed)
        if k not in self.devs:
            cases = K.make_cases(NPAIRS, seed, len_t=len_t, fc_t=fc_t, sc_t=sc_t, months=K.TEST_MONTHS)
            d = self.dir("cases")
            self.devs[k] = Dev(d / "test_cases.json", cases, K.cases_file(d / "test_cases.json", cases))
        dv = self.devs[k]
        self.set_pin(dv.sha)
        return dv

    def effs(self, dev):
        codes = [c["code"] for c in dev.cases]
        out = {}
        for kind in K.BASELINES:
            s = self.bfn(codes, kind)
            out[kind] = K.eff(K.case_auroc(dev.cases, s))
        return out


def expected(lab, dev, base_p, seed_ps):
    """per seed: (auroc, lower bound vs base, {baseline: AUROC - eff - 2 SE}) by the checker's own bootstrap."""
    cases = dev.cases
    codes = [c["code"] for c in cases]
    models = {"base": K.pair_arrays(cases, base_p)}
    for i, p in enumerate(seed_ps):
        models[f"s{i}"] = K.pair_arrays(cases, p)
    for kind in K.BASELINES:
        models[kind] = K.pair_arrays(cases, lab.bfn(codes, kind))
    full, boot = K.bootstrap(models)
    out = []
    for i in range(3):
        a = full[f"s{i}"]
        lb = float(np.percentile(boot[f"s{i}"] - boot["base"], 5))
        c = {}
        for kind in K.BASELINES:
            b = full[kind]
            bb = boot[kind] if b >= 0.5 else 1 - boot[kind]
            c[kind] = a - max(b, 1 - b) - 2 * float(np.std(boot[f"s{i}"] - bb))
        out.append((a, lb, c))
    return out


def prove(exp, intent):
    """intent: {seed_index: {"a": bool, "b": bool, "c": {kind: bool}}} (missing = True)."""
    for i, (a, lb, c) in enumerate(exp):
        it = intent.get(i, {})
        want_a = it.get("a", True)
        if (a >= 0.70) != want_a:
            raise K.FixtureError(f"seed {i}: AUROC {a:.5f} but (a) should {'pass' if want_a else 'fail'}")
        want_b = it.get("b", True)
        if (want_b and lb <= MARG) or (not want_b and lb >= -MARG):
            raise K.FixtureError(f"seed {i}: lower bound vs base {lb:.4f} does not clear +-{MARG} for (b) {'pass' if want_b else 'fail'}")
        for kind, m in c.items():
            want_c = it.get("c", {}).get(kind, True)
            if want_c is None:
                continue
            if (want_c and m <= MARG) or (not want_c and m >= -MARG):
                raise K.FixtureError(f"seed {i}: {kind} margin {m:.4f} does not clear +-{MARG} for (c) {'pass' if want_c else 'fail'}")


# ------------------------------------------------------------------ worlds
def make_repo(lab, decision, winner, mode):
    """(path of the gate decision file) in a fresh temp git repo."""
    repo = lab.dir("repo")
    K.init_repo(repo)
    K.put(repo / "README", "x\n")
    path = repo / "results/k6/gate_decision.json"
    if decision == "malformed":
        text = "{not json"
    else:
        text = json.dumps({"decision": decision, "winner": winner, "winner_adapters": list(K.FAMILIES[winner]),
                           "families": {}, "reasons": []}, indent=1)
    if mode == "missing":
        K.commit_all(repo)
        return repo, path
    K.put(path, text)
    if mode == "committed":
        K.commit_all(repo)
    elif mode == "untracked":
        K.git(repo, "add", "README")
        K.commit_all(repo)   # commit_all adds -A: untrack again afterwards
        K.git(repo, "rm", "-q", "--cached", "results/k6/gate_decision.json")
        K.git(repo, "commit", "-q", "-m", "untrack")
    elif mode == "modified":
        K.commit_all(repo)
        K.put(path, text + "\n\n")
    elif mode == "staged":
        K.commit_all(repo)
        K.git(repo, "rm", "-q", "--cached", "results/k6/gate_decision.json")
        K.git(repo, "commit", "-q", "-m", "untrack")
        K.git(repo, "add", "results/k6/gate_decision.json")
    return repo, path


def strong_level(effs):
    return min(0.98, max(0.85, max(effs.values()) + 0.15))


def world(lab, dev, base, seeds, *, winner="F3", decision="GO", mode="committed", adapters=None, base_adapter="", hook=None,
          prove_intent=None, model=K.MODEL, cases_sha=None, pin=None):
    """Write the manifest; returns (manifest path, repo dir). seeds = three target AUROCs."""
    d = lab.dir()
    if lab.syn:
        lab.set_pin(pin or dev.sha)
    bp = K.model_scores(dev.cases, base, 1)
    sps = [K.model_scores(dev.cases, t, 10 + i) for i, t in enumerate(seeds)]
    if prove_intent is not None:
        prove(expected(lab, dev, bp, sps), prove_intent)
    repo, dpath = make_repo(lab, decision, winner, mode)
    ads = list(K.FAMILIES[winner]) if adapters is None else adapters
    sha = dev.sha if cases_sha is None else cases_sha

    def entry(stem, ad, p, seed):
        return K.write_entry(d, stem, ad, p, dev.cases, sha, shuffle=seed, model=model)
    mf = {"test_cases": str(dev.path), "gate_decision": str(dpath), "base": entry("base", base_adapter, bp, 1),
          "seeds": [entry(f"s{i}", ads[i] if i < len(ads) else f"x{i}", p, 10 + i) for i, p in enumerate(sps)]}
    if hook:
        hook(mf, d)
    path = d / "manifest.json"
    K.write_json(path, mf)
    return str(path), repo


def run(lab, mf, repo, out=None, precreate=None):
    d = lab.dir("o")
    out = Path(out) if out else d / "target.json"
    if precreate is not None:
        out.write_text(precreate, encoding="utf-8")
    rc, so, se = K.run_script(lab.target, ["--manifest", mf, "--out", str(out)], repo)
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


def _edit_result(entry, fn):
    p = Path(entry["result"])
    d = json.loads(p.read_text())
    fn(d)
    p.write_text(json.dumps(d), encoding="utf-8")
    _reprov(entry, result_sha256=K.sha256_file(p))


# ------------------------------------------------------------------ the suite
def suite(lab, only=None):
    F = []

    def fail(code, msg):
        F.append((code, " ".join(str(msg).split())[:280]))

    def case(code, desc, build, rc_want, *, optional=False):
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
        elif rc_want == 3 and not (isinstance(dec.get("reasons"), list) and dec["reasons"]):
            fail(code, f"{desc}: NOT MET without reasons")

    dev = lab.dev()
    effs = lab.effs(dev)
    strong = strong_level(effs)
    it_ok = {}
    base0 = 0.50
    hi = [strong, min(0.99, strong + 0.01), min(0.99, strong - 0.01)]

    def W(seeds=None, intent=it_ok, dv=None, base=base0, **kw):
        dv = dv or dev
        return lambda: world(lab, dv, base, seeds or hi, prove_intent=intent, **kw)

    # --- MET
    case("MET", "three strong seeds, winner F3", W(), 0)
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
    for kind, kw in (("length", {"len_t": 0.78}), ("function_count", {"fc_t": 0.78}), ("static_count", {"sc_t": 0.78}),
                     ("static_count", {"sc_t": 0.22}), ("function_count", {"fc_t": 0.22}), ("length", {"len_t": 0.22})):
        tag = "DIR" if kw[next(iter(kw))] < 0.5 else "HI"
        if lab.syn:
            dv = lab.dev(**kw)
            e = 0.78
            seeds = [e + 0.01, min(0.99, e + 0.15), min(0.99, e + 0.16)]
            case(f"NOTMET_C_{kind}_{tag}", f"baseline {kind} at AUROC {kw[next(iter(kw))]} (eff 0.78), seed 0 = 0.79: (a), (b) hold, (c) fails for {kind} only",
                 W(seeds=seeds, dv=dv, intent={0: {"c": {kind: False}}}), 3)
            if tag == "HI":
                case(f"MET_BASELINE_{kind}", f"baseline {kind} eff 0.78 but every seed >= 0.93", W(seeds=[0.93, 0.94, 0.95], dv=dv), 0)
        elif tag == "HI":
            e = effs[kind]
            if e >= 0.70:
                case(f"NOTMET_C_{kind}_{tag}", f"real {kind} baseline eff {e:.3f}; seed 0 = {e + 0.01:.3f} (c fails for {kind})",
                     W(seeds=[e + 0.01, strong, strong], intent={0: {"c": {kind: False}}}), 3, optional=True)
            else:
                print(f"note: real {kind} baseline eff {e:.3f} < 0.70: (c)-alone for it cannot be built on the real data (covered by the selftest)")
    # --- refusals: the gate decision
    for label, kw in (("a NO-GO decision (committed)", {"decision": "NO-GO"}), ("a malformed decision file", {"decision": "malformed"}),
                      ("a GO decision that is untracked", {"mode": "untracked"}),
                      ("a GO decision tracked but modified vs HEAD", {"mode": "modified"}),
                      ("a GO decision added to the index but not committed", {"mode": "staged"}),
                      ("no decision file", {"mode": "missing"})):
        case("REFUSE_DECISION", label, W(**kw), 2)
    # --- refusals: adapters
    f3 = K.FAMILIES["F3"]
    case("REFUSE_ADAPTERS", "seed adapters reordered", W(adapters=[f3[1], f3[0], f3[2]]), 2)
    case("REFUSE_ADAPTERS", "seed adapters are another family's", W(adapters=K.FAMILIES["F1"]), 2)
    case("REFUSE_ADAPTERS", "one seed adapter renamed", W(adapters=[f3[0], f3[1], "vsp_final_k4b_s3"]), 2)

    def k4b_s2(mf, d):
        mf["seeds"][2]["adapter"] = K.REFUSED_ADAPTER
        _reprov(mf["seeds"][2], inputs={"model": K.MODEL, "adapter": K.REFUSED_ADAPTER})
    case("REFUSE_ADAPTERS", "vsp_final_k4b_s2 as the third seed", W(hook=k4b_s2), 2)

    def base_ad(mf, d):
        _reprov(mf["base"], inputs={"model": K.MODEL, "adapter": "vsp_final_k4b"})
    case("REFUSE_BASE", "base adapter not blank", W(base_adapter="vsp_final_k4b", hook=base_ad), 2)
    case("REFUSE_SEEDS", "two seeds", W(hook=lambda mf, d: mf["seeds"].pop()), 2)
    case("REFUSE_SEEDS", "four seeds", W(hook=lambda mf, d: mf["seeds"].append(dict(mf["seeds"][0]))), 2)
    # --- refusals: provenance and per_case
    case("REFUSE_MODEL", "a provenance names another model", W(hook=lambda mf, d: _reprov(
        mf["seeds"][1], inputs={"model": "Qwen/Qwen3.8-14B", "adapter": f3[1]})), 2)
    case("REFUSE_PROV_SHA", "a result edited after its provenance", W(hook=lambda mf, d: Path(mf["seeds"][0]["result"]).write_text(
        Path(mf["seeds"][0]["result"]).read_text() + " ", encoding="utf-8")), 2)
    case("REFUSE_PROV_CASES", "a provenance cases sha that is not the pinned test sha", W(hook=lambda mf, d: _reprov(
        mf["seeds"][2], cases_file_sha256="2" * 64)), 2)
    case("REFUSE_PROV_CASES", "the base provenance names the dev sha", W(hook=lambda mf, d: _reprov(mf["base"], cases_file_sha256="3" * 64)), 2)
    case("REFUSE_PROV_ADAPTER", "provenance adapter differs from the manifest", W(hook=lambda mf, d: _reprov(
        mf["seeds"][0], inputs={"model": K.MODEL, "adapter": "vsp_sft_r1"})), 2)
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
            lab.set_pin(dev.sha)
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
    mutants = [
        ("(a) threshold 0.70 -> 0.68", mut(("AUROC_MIN = 0.70", "AUROC_MIN = 0.68")), "NOTMET_A"),
        ("(b) not checked", mut(("if not lb > 0:  # B_LB", "if False:")), "NOTMET_B"),
        ("(c) not checked", mut(("if not a - e > 2 * se:  # C_SE", "if False:")), "NOTMET_C"),
        ("(c) 2 SE -> 0 SE", mut(("if not a - e > 2 * se:", "if not a - e > 0 * se:")), "NOTMET_C"),
        ("(c) only the length baseline", mut(('BASELINES = ("length", "function_count", "static_count")', 'BASELINES = ("length",)')), "NOTMET_C_function"),
        ("(c) baseline direction ignored (e = b)", mut(("e = max(b, 1 - b)", "e = b")), "NOTMET_C_static_count_DIR"),
        ("MET if any one seed passes (not all three)", mut(('"NOT MET" if failed else "MET"', '"NOT MET" if len(failed) == 3 else "MET"'),
                                                          ("return 3 if failed else 0", "return 3 if len(failed) == 3 else 0")), "NOTMET_B_LAST"),
        ("the gate decision need not be GO", mut(('dec.get("decision") != "GO"', "False")), "REFUSE_DECISION"),
        ("the gate decision need not be tracked", mut((".returncode != 0:  # GIT_TRACKED", ".returncode != 0 and False:")), "REFUSE_DECISION"),
        ("the gate decision may differ from HEAD", mut((".returncode != 0:  # GIT_CLEAN", ".returncode != 0 and False:")), "REFUSE_DECISION"),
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
        ("duplicate rows accepted", mut(("if key in got:  # DUP", "if False:")), "REFUSE_DUP"),
        ("coverage not checked", mut(("if set(got) != want:  # COVER", "if False:")), "REFUSE_COVER"),
        ("the cases file is not tied to the pin", mut(("    if csha != pin:\n        raise Refused(\"the cases file is not the pinned m1 test file\")\n", "")),
         "REFUSE_PIN"),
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
                              ("static: default_rng not used", mut(("np.random.default_rng(0)", "np.random.RandomState(0)")), "default_rng"),
                              ("static: 0.70 -> 0.68", mut(("AUROC_MIN = 0.70", "AUROC_MIN = 0.68")), "0.70"),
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
