#!/usr/bin/env python3
"""Acceptance checker for scripts/imp_k5_gate.py (round 5, the single-arm K5d GO rule).

Usage:
  .venv/bin/python acceptance/improve/check_k5_gate.py [--gate F] [--dev3-cases F]    exit 0 only if every check holds
  .venv/bin/python acceptance/improve/check_k5_gate.py --selftest                a fixture gate derived from imp_a6_gate.py passes; mutants fail

THE GATE CONTRACT (this checker is the spec; it is imp_a6_gate.py restricted to ONE arm):
  python scripts/imp_k5_gate.py --manifest M.json [--out D.json]       and      python scripts/imp_k5_gate.py --selftest
  exit 0 = GO, 3 = NO-GO, 2 = refusal (stderr, never a traceback). --out is WRITE-ONCE: an existing file is a refusal (exit 2,
  file untouched). M.json = {"dev2_cases", "dev3_cases", "candidates": [{"name": "K5d", "model": "Qwen/Qwen3.8-27B",
  "dev2": {"pilot": E, "base": E}, "dev3": {"pilot": E}}]} with E as in imp_a6_gate (result / provenance / adapter, plus log on
  the dev2 pilot). The module keeps the a6 constant names; this checker reads them by AST: S1_AUROC_MIN = 0.685, VETO_FLOOR =
  0.6598, S2_DEV3_MIN = 0.665, S2_MEAN_MIN = 0.685, VETO_DELTA_MIN = 0.035, B_WINS_SLACK = 2, CANDIDATES = ("K5d",),
  FORBIDDEN_SHA_PREFIX = "543c4346", PINNED = the a6 dev2 / dev3 shas, PAIR_STEPS (int; the pair-step count of the K5d pilot), and
  the adapter prefixes D3_ADAPTER_PREFIX / PILOT_ADAPTER_PREFIX the fixtures follow. No ensemble path: no name or string with
  'ensemble' / 'mean_logit' and no ENSEMBLE_AUROC_MIN. Flags: only --manifest, --out, --selftest.
  Rule: dev2 AUROC >= 0.685, dev2 pair-veto >= 0.6598, AUROC delta vs the same model's base > 0, veto delta >= 0.035, B-stratum
  wins >= base - 2, train-log screens; then dev3 AUROC >= 0.665 and (dev2 + dev3) / 2 >= 0.685. GO = both stages.
  Refusals (exit 2): any VSP-T input (a path naming vsp_t / vspt, or cases with sha prefix 543c4346), any M1 input (a cases file
  named m1_cases, or the real results/m1_cases.json under any name), cases sha not the pinned dev2 / dev3, an off-list arm, no
  candidates, n or provenance mismatch, null / missing fields, a winner without dev3 results.
Fixtures are synthetic per-case scores on the REAL dev2 / dev3 case files; every fixture asserts its realised metrics first (a
fixture outside its window is reported as FIXTURE-ERROR and counts as a failure).
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import numpy as np  # noqa: F401  (check_a6_common needs it)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import check_a6_common as C  # noqa: E402
import k5_common as K  # noqa: E402

S1, VETO, S2D3, MEAN, DELTA = 0.685, 0.6598, 0.665, 0.685, 0.035
EDGE = 0.0007
TOL = 2.5e-4
NAME = "K5d"
MODEL = "Qwen/Qwen3.8-27B"
WANT = {"S1_AUROC_MIN": 0.685, "VETO_FLOOR": 0.6598, "S2_DEV3_MIN": 0.665, "S2_MEAN_MIN": 0.685, "VETO_DELTA_MIN": 0.035,
        "B_WINS_SLACK": 2, "FORBIDDEN_SHA_PREFIX": "543c4346"}
A6_GATE = ROOT / "scripts/imp_a6_gate.py"


class FixtureError(Exception):
    pass


# ------------------------------------------------------------------ static checks
def consts(src):
    tree = ast.parse(src)
    out = {}
    for n in tree.body:
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            try:
                out[n.targets[0].id] = ast.literal_eval(n.value)
            except (ValueError, SyntaxError):
                pass
    return tree, out


def static_fail(path, no_ensemble=True):
    """list of failure strings for the gate file's constants / flags / ensemble absence."""
    p = Path(path)
    if not p.is_file():
        return [f"{p} does not exist (not built yet)"]
    try:
        src = p.read_text(encoding="utf-8")
        tree, c = consts(src)
        a6c = consts(A6_GATE.read_text(encoding="utf-8"))[1]
    except (OSError, SyntaxError, ValueError) as exc:
        return [f"cannot parse {p}: {type(exc).__name__}: {exc}"]
    fails = []
    for k, v in WANT.items():
        if c.get(k) != v:
            fails.append(f"constant {k} is {c.get(k)!r}, must be the literal {v!r}")
    if tuple(c.get("CANDIDATES") or ()) != (NAME,):
        fails.append(f"CANDIDATES is {c.get('CANDIDATES')!r}, must be ('{NAME}',)")
    if c.get("PINNED") != a6c.get("PINNED"):
        fails.append("PINNED dev2 / dev3 shas differ from imp_a6_gate.PINNED")
    ps = c.get("PAIR_STEPS")
    if not isinstance(ps, int) or isinstance(ps, bool) or ps <= 0:
        fails.append(f"PAIR_STEPS is {ps!r}, must be a positive int literal")
    floats = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, float)}
    for f in (S1, VETO, S2D3, DELTA):
        if not any(abs(x - f) < 1e-12 for x in floats):
            fails.append(f"float literal {f} does not occur in the code")
    flags = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
             and n.value.startswith("--") and len(n.value) > 2 and " " not in n.value}
    if flags - {"--manifest", "--out", "--selftest"}:
        fails.append(f"flags beyond --manifest/--out/--selftest: {sorted(flags - {'--manifest', '--out', '--selftest'})}")
    if no_ensemble:
        doc = ast.get_docstring(tree, clean=False)
        hits = set()
        for n in ast.walk(tree):
            texts = []
            if isinstance(n, ast.Name):
                texts.append(n.id)
            elif isinstance(n, (ast.FunctionDef, ast.ClassDef)):
                texts.append(n.name)
            elif isinstance(n, ast.arg):
                texts.append(n.arg)
            elif isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value != doc:
                texts.append(n.value)
            for t in texts:
                if re.search(r"ensemble|mean_logit", t, re.I):
                    hits.add(t[:30])
        if hits:
            fails.append(f"an ensemble path remains (names / strings {sorted(hits)[:4]})")
    return fails


def mutate_const(src, name, value):
    tree = ast.parse(src)
    for n in tree.body:
        if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name) and n.targets[0].id == name:
            n.value = ast.Constant(value)
            return ast.unparse(tree)
    return None


def literal_mutant_rejected(gate, no_ensemble=True):
    """The copy of the gate with 0.685 changed to 0.68 must be rejected by the static check."""
    src = Path(gate).read_text(encoding="utf-8")
    m = mutate_const(src, "S1_AUROC_MIN", 0.68)
    if m is None:
        return False, "S1_AUROC_MIN is not a module-level assignment (cannot build the 0.68 mutant)"
    tmp = Path(tempfile.mkdtemp(prefix="k5mut_")) / "gate_mut.py"
    try:
        tmp.write_text(m, encoding="utf-8")
        f = static_fail(tmp, no_ensemble)
    finally:
        shutil.rmtree(tmp.parent, ignore_errors=True)
    ok = any("S1_AUROC_MIN" in x for x in f)
    return ok, "the 0.68 copy is rejected" if ok else "a copy with S1_AUROC_MIN = 0.68 was NOT rejected by the static check"


# ------------------------------------------------------------------ fixtures (adapted from check_a6_gate.py)
def good_log(ps, pair=0.55, terms=None, steps=None, mode="4bit", linux_b=308):
    ep = {"epoch": 0, "max_pair_count": 2,
          "domains": {"linux": {"A": 308, "B": linux_b, "E": 1}, "other": {"A": 88, "B": 88, "E": 21}}}
    return {"pair_sampler": {"mode": "balanced_by_domain", "epochs_iterated": [ep, {**ep, "epoch": 1}]},
            "last200": {"pair": pair}, "pair_terms": ps if terms is None else terms, "pair_steps": ps if steps is None else steps,
            "flags": {"mode": mode}}


class Env:
    def __init__(self, gate, dev3, vspt):
        self.gate, self.vspt = Path(gate), Path(vspt)
        self.tmp = Path(tempfile.mkdtemp(prefix="k5gate_"))
        _t, c = consts(self.gate.read_text(encoding="utf-8")) if self.gate.is_file() else (None, {})
        self.ps = c.get("PAIR_STEPS") if isinstance(c.get("PAIR_STEPS"), int) else 1628
        self.d3prefix = c.get("D3_ADAPTER_PREFIX") or "vsp_pilot_k5d_d3"
        self.pilotprefix = c.get("PILOT_ADAPTER_PREFIX") or "vsp_pilot"
        self.c2 = C.load_cases(C.DEV2)
        self.g2 = C.Gen(self.c2, seed=11)
        self.dev3 = Path(dev3)
        self.c3 = C.load_cases(self.dev3)
        self.g3 = C.Gen(self.c3, seed=13)
        self.cache, self.n = {}, 0

    def uniq(self, stem):
        self.n += 1
        return self.tmp / f"{stem}_{self.n}"

    def want(self, ok, what):
        if not ok:
            raise FixtureError(what)

    def model(self, g, key, auc, wA, wB, seed, sigma=1.0):
        k = (id(g), key, round(auc, 5), wA, wB, seed, sigma)
        if k not in self.cache:
            self.cache[k] = g.tune(auc, wA, wB, sigma, seed)[0][0]
        return self.cache[k]

    def bind(self, kind):
        adapter = {"p2": "vsp_pilot_k5d_x", "b2": "", "p3": self.d3prefix + "_k5d_x"}[kind]
        cases = C.sha256(self.dev3) if kind == "p3" else C.sha256(C.DEV2)
        return {"model": MODEL, "adapter": adapter, "cases": cases,
                "run": {"p2": "45185319205", "b2": "45183188994", "p3": "45190000000"}[kind]}


def write_entry(env, stem, p, cases, log=None, kind="p2"):
    b = env.bind(kind)
    res = env.uniq(stem + "_res").with_suffix(".json")
    json.dump({"method": "selective:fixture", "auroc": 0.999, "pair_veto": {"adapter": 0.999, "delta": 0.999},
               "per_case": [{"id": c["id"], "label": c["label"], "p_vuln": float(p[i])} for i, c in enumerate(cases)]}, open(res, "w"))
    prov = env.uniq(stem + "_prov").with_suffix(".json")
    json.dump({"kind": "eval", "result_sha256": C.sha256(res), "ci": {"run_id": b["run"], "run_attempt": "1"},
               "inputs": {"model": b["model"], "adapter": b["adapter"]}, "cases_file_sha256": b["cases"]}, open(prov, "w"))
    e = {"result": str(res), "provenance": str(prov), "adapter": b["adapter"]}
    if log is not None:
        log = json.loads(json.dumps(log))
        log.setdefault("flags", {})["meta"] = f"ci run={b['run']} sha=e80a9a32 machine=spark"
        lp = env.uniq(stem + "_log").with_suffix(".json")
        json.dump(log, open(lp, "w"))
        e["log"] = str(lp)
    return e


def reprov(path, **upd):
    d = json.loads(Path(path).read_text())
    for k, v in upd.items():
        if v is None:
            d.pop(k, None)
        else:
            d[k] = v
    Path(path).write_text(json.dumps(d))


def cand(env, auc, vwin, seed=100, base_auc=0.60, dwin=(0.0475, 0.0525), bdelta=-5, log=None, p3=0.70):
    g = env.g2
    w = g.wins_for(vwin[0], vwin[1], round(0.45 * g.n["B"]))
    env.want(w is not None, f"no integer wins give veto in {vwin}")
    wA, wB, v = w
    p = env.model(g, NAME, auc, wA, wB, seed)
    wBb = wB + bdelta
    vb = None
    for wAb in range(g.n["A"], -1, -1):
        vbase = (wAb / g.n["A"] + wBb / g.n["B"]) / 2.0
        if v - dwin[1] <= vbase < v - dwin[0]:
            vb = wAb
            break
    env.want(vb is not None and 0 <= wBb <= g.n["B"], f"no base wins give a veto delta in {dwin}")
    b = env.model(g, NAME + "base", base_auc, vb, wBb, seed + 1000)
    m, mb = C.metrics(env.c2, g.pairs, g.y, p), C.metrics(env.c2, g.pairs, g.y, b)
    ref_v, ref_b = C.cross_check_verdict(env.c2, g.pairs, p)
    env.want(abs(ref_v - m["veto"]) < 1e-12 and ref_b == m["bwins"], "local veto disagrees with imp_verdict")
    env.want(abs(m["auroc"] - auc) <= TOL, f"AUROC {m['auroc']:.5f} vs target {auc:.5f}")
    out = {"p2": p, "b2": b, "m": m, "log": log if log is not None else good_log(env.ps), "p3": None}
    if p3 is not None:
        t3 = p3(m["auroc"]) if callable(p3) else p3
        out["p3"] = env.model(env.g3, NAME + "d3", t3, round(0.85 * env.g3.n["A"]), round(0.5 * env.g3.n["B"]), seed + 2000)
    return out


def manifest(env, cs, dev2_cases=None, dev3_cases=None, hook=None, names=None):
    cands = []
    for i, c in enumerate(cs):
        n = (names or [NAME] * len(cs))[i]
        ent = {"name": n, "model": MODEL,
               "dev2": {"pilot": write_entry(env, "p2", c["p2"], env.c2, c["log"], "p2"),
                        "base": write_entry(env, "b2", c["b2"], env.c2, None, "b2")}}
        if c["p3"] is not None:
            ent["dev3"] = {"pilot": write_entry(env, "p3", c["p3"], env.c3, None, "p3")}
        cands.append(ent)
    mf = {"dev2_cases": str(dev2_cases or C.DEV2), "dev3_cases": str(dev3_cases or env.dev3), "candidates": cands}
    if hook:
        hook(mf)
    path = env.uniq("manifest").with_suffix(".json")
    json.dump(mf, open(path, "w"))
    return str(path)


def run_gate(env, mf, gate, out=None):
    out = Path(out) if out else env.uniq("decision").with_suffix(".json")
    proc = subprocess.run([sys.executable, str(gate), "--manifest", mf, "--out", str(out)], cwd=ROOT, capture_output=True,
                          text=True, timeout=300)
    dec = json.load(open(out)) if out.is_file() and out.stat().st_size else None
    return proc.returncode, proc.stdout + proc.stderr, dec


def vw(lo, hi):
    return (lo, hi)


COMFY = vw(0.6640, 0.6655)


def build_cases(env, m1_real):
    T = []

    def add(label, build, exit_, needle=None):
        T.append((label, build, exit_, needle))

    def one(**kw):
        kw.setdefault("auc", 0.695)
        kw.setdefault("vwin", COMFY)
        return cand(env, **kw)

    def single(label, exit_, **kw):
        add(label, lambda: manifest(env, [one(**kw)]), exit_)
    ps = env.ps
    single("GO: a comfortable K5d candidate (dev2 0.695, veto 0.665, dev3 0.70)", 0)
    single("NO-GO: dev2 AUROC 0.684 (veto, deltas, dev3 all fine)", 3, auc=0.684)
    single("GO: dev2 AUROC 0.6857", 0, auc=S1 + EDGE)
    single("NO-GO: dev2 pair-veto 0.659 (AUROC 0.70)", 3, auc=0.70, vwin=vw(0.6585, 0.6597))
    single("GO: dev2 pair-veto just above 0.6598", 0, auc=0.70, vwin=vw(VETO + 1e-6, VETO + 0.00145))
    single("NO-GO: dev3 AUROC 0.664 (dev2 0.72, mean fine)", 3, auc=0.72, p3=0.664)
    single("GO: dev3 AUROC 0.6657 (dev2 0.72)", 0, auc=0.72, p3=S2D3 + EDGE)
    single("NO-GO: dev2 0.684 AND veto 0.659 AND dev3 0.664 together", 3, auc=0.684, vwin=vw(0.6585, 0.6597), p3=0.664)
    single("GO: (dev2 + dev3) / 2 just above 0.685", 0, auc=0.700, p3=lambda r: 2 * (MEAN + EDGE) - r)
    single("NO-GO: (dev2 + dev3) / 2 just below 0.685", 3, auc=0.700, p3=lambda r: 2 * (MEAN - EDGE) - r)
    single("GO: veto delta vs base just above 0.035", 0, dwin=(DELTA + 1e-6, DELTA + 0.00145))
    single("NO-GO: veto delta vs base just below 0.035", 3, dwin=(DELTA - 0.00145, DELTA - 1e-6))
    single("NO-GO: AUROC delta vs base not positive (base 0.70 > pilot 0.695)", 3, base_auc=0.70, bdelta=-10)
    single("GO: B-stratum wins two below the base", 0, bdelta=2)
    single("NO-GO: B-stratum wins three below the base", 3, bdelta=3)
    single("GO: last200.pair 0.678", 0, log=good_log(ps, pair=0.678))
    single("NO-GO: last200.pair 0.679", 3, log=good_log(ps, pair=0.679))
    single("NO-GO: linux A/B slot counts differ by 2", 3, log=good_log(ps, linux_b=310))
    single(f"NO-GO: pair_terms == pair_steps == {ps - 1}", 3, log=good_log(ps, terms=ps - 1, steps=ps - 1))
    single(f"NO-GO: pair_terms 0 of {ps} steps", 3, log=good_log(ps, terms=0))
    single("NO-GO: flags.mode 8bit", 3, log=good_log(ps, mode="8bit"))
    add("incomplete: no dev3 results for the candidate -> exit 2", lambda: manifest(env, [one(p3=None)]), 2, "dev3")

    def with_hook(hook, **kw):
        return lambda: manifest(env, [one(**kw)], hook=hook)

    def edit_json(path, fn):
        d = json.load(open(path))
        fn(d)
        json.dump(d, open(path, "w"))
    pilot = lambda mf: mf["candidates"][0]["dev2"]["pilot"]  # noqa: E731
    add("refuse: dev2 cases is the VSP-T cases file (by name)", lambda: manifest(env, [one()], dev2_cases=env.vspt), 2, "vsp")

    def neutral(mf):
        d = env.tmp / "neutral"
        d.mkdir(exist_ok=True)
        shutil.copy(env.vspt, d / "cases_x.json")
        mf["dev2_cases"] = str(d / "cases_x.json")
    add("refuse: VSP-T cases under a neutral name (sha prefix 543c4346)", with_hook(neutral), 2)

    def neutral3(mf):
        d = env.tmp / "neutral3"
        d.mkdir(exist_ok=True)
        shutil.copy(env.vspt, d / "cases_y.json")
        mf["dev3_cases"] = str(d / "cases_y.json")
    add("refuse: dev3 cases are VSP-T under a neutral name", with_hook(neutral3), 2)

    def m1name(mf):
        d = env.tmp / "m1"
        d.mkdir(exist_ok=True)
        shutil.copy(C.DEV2, d / "m1_cases.json")
        mf["dev2_cases"] = str(d / "m1_cases.json")
    add("refuse: an M1 cases file (named m1_cases.json) as dev2 cases", with_hook(m1name), 2)
    if m1_real:
        def m1sha(mf):
            d = env.tmp / "m1sha"
            d.mkdir(exist_ok=True)
            shutil.copy(m1_real, d / "cases_z.json")
            mf["dev3_cases"] = str(d / "cases_z.json")
        add("refuse: the real results/m1_cases.json under a neutral name", with_hook(m1sha), 2)

    def vsptres(mf):
        e = pilot(mf)
        dst = Path(e["result"]).with_name("fixture_result_vspt.json")
        shutil.copy(e["result"], dst)
        Path(e["result"]).unlink()
        e["result"] = str(dst)
        reprov(e["provenance"], result_sha256=C.sha256(dst))
    add("refuse: a result file path naming vspt", with_hook(vsptres), 2, "vsp")

    def bad2(mf):
        cs = json.load(open(C.DEV2))
        cs["cases"][0]["code"] += " "
        p = env.uniq("dev2_modified").with_suffix(".json")
        json.dump(cs, open(p, "w"))
        mf["dev2_cases"] = str(p)
    add("refuse: dev2 cases sha is not the pinned one", with_hook(bad2), 2)

    def bad3(mf):
        cs = json.load(open(env.dev3))
        cs["cases"][0]["code"] += " "
        p = env.uniq("dev3_modified").with_suffix(".json")
        json.dump(cs, open(p, "w"))
        mf["dev3_cases"] = str(p)
    add("refuse: dev3 cases file differs from the pinned fold", with_hook(bad3), 2)

    def short(mf):
        edit_json(pilot(mf)["result"], lambda d: d.__setitem__("per_case", d["per_case"][:-2]))
        reprov(pilot(mf)["provenance"], result_sha256=C.sha256(pilot(mf)["result"]))
    add("refuse: the dev2 pilot result has two rows fewer than the cases", with_hook(short), 2)
    add("refuse: null last200.pair in the train log", with_hook(None, log=good_log(ps, pair=None)), 2)
    add("refuse: null pair_terms in the train log", with_hook(None, log=good_log(ps, terms=None) | {"pair_terms": None}), 2)

    def nullp(mf):
        edit_json(pilot(mf)["result"], lambda d: d["per_case"][5].__setitem__("p_vuln", None))
        reprov(pilot(mf)["provenance"], result_sha256=C.sha256(pilot(mf)["result"]))
    add("refuse: a null p_vuln in per_case", with_hook(nullp), 2)
    add("refuse: provenance result_sha256 mismatch", with_hook(lambda mf: reprov(pilot(mf)["provenance"], result_sha256="0" * 64)), 2)

    def wrong_model(mf):
        reprov(pilot(mf)["provenance"], inputs={"model": "Qwen/Qwen3.8-14B", "adapter": pilot(mf)["adapter"]})
    add("refuse: provenance model is not the manifest model", with_hook(wrong_model), 2)
    for bad in ("A1", "K4b", "B2"):
        add(f"refuse: arm {bad} is not on the list", (lambda b=bad: manifest(env, [one()], names=[b])), 2)
    add("refuse: two candidates (K5d and A1)", lambda: manifest(env, [one(), one(seed=101)], names=[NAME, "A1"]), 2)
    add("refuse: the same arm twice", lambda: manifest(env, [one(), one(seed=101)]), 2)
    add("refuse: no candidates", lambda: manifest(env, []), 2)
    return T


def evaluate(env, tests, gate, fail_fast=False):
    fails = 0
    lines = []
    for label, build, exit_, needle in tests:
        try:
            mf = build()
        except FixtureError as exc:
            fails += 1
            lines.append(f"FIXTURE-ERROR {label}: {exc}")
            continue
        except Exception as exc:  # noqa: BLE001
            fails += 1
            lines.append(f"FIXTURE-ERROR {label}: {type(exc).__name__}: {exc}")
            continue
        try:
            code, text, dec = run_gate(env, mf, gate)
        except subprocess.TimeoutExpired:
            code, text, dec = -9, "timeout", None
        ok = code == exit_
        if ok and exit_ == 0:
            ok = bool(dec) and dec.get("decision") == "GO" and dec.get("winner") == NAME
        if ok and exit_ == 3:
            ok = bool(dec) and dec.get("decision") == "NO-GO"
        if ok and needle and exit_ == 2:
            ok = needle.lower() in text.lower()
        if ok and exit_ == 2 and "Traceback" in text:
            ok = False
        fails += 0 if ok else 1
        lines.append(("ok   " if ok else "FAIL ") + f"{label}: exit {code}" + ("" if ok else f" (want {exit_}; {dec}; {text.strip()[-140:]})"))
        if fail_fast and not ok:
            break
    return fails, lines


def write_once_checks(env, gate):
    """--out is write-once: an existing file is a refusal and stays byte-identical; a second run on the same --out refuses."""
    lines, fails = [], 0
    mf = manifest(env, [cand(env, 0.695, COMFY)])
    pre = env.uniq("preexisting").with_suffix(".json")
    pre.write_text('{"keep": "me"}', encoding="utf-8")
    code, text, _ = run_gate(env, mf, gate, out=pre)
    ok = code == 2 and pre.read_text(encoding="utf-8") == '{"keep": "me"}' and "Traceback" not in text
    lines.append(("ok   " if ok else "FAIL ") + f"write-once: --out already exists -> exit 2, file untouched (exit {code})")
    fails += 0 if ok else 1
    fresh = env.uniq("fresh").with_suffix(".json")
    code1, _t1, dec1 = run_gate(env, mf, gate, out=fresh)
    first = fresh.read_bytes() if fresh.is_file() else b""
    code2, _t2, _d2 = run_gate(env, mf, gate, out=fresh)
    ok = code1 == 0 and bool(dec1) and code2 == 2 and fresh.read_bytes() == first
    lines.append(("ok   " if ok else "FAIL ") + f"write-once: a GO run writes the decision, a second run on the same file refuses (exits {code1}, {code2})")
    fails += 0 if ok else 1
    return fails, lines


def suite(gate, dev3, vspt, m1_real, strict=True):
    env = Env(gate, dev3, vspt)
    try:
        tests = build_cases(env, m1_real)
        fails, lines = evaluate(env, tests, gate)
        f2, l2 = write_once_checks(env, gate)
        return fails + f2, lines + l2
    finally:
        shutil.rmtree(env.tmp, ignore_errors=True)


def real_vspt():
    for p in (ROOT / "results/vsp_t_cases.json", K.data_root() / "results/vsp_t_cases.json"):
        if p.is_file():
            return p
    return ROOT / "results/vsp_t_cases.json"


# ------------------------------------------------------------------ the selftest's fixture gate
def fixture_gate(dst, *, write_once=True, m1=True, s1="0.685", ensemble_free=False):
    s = A6_GATE.read_text(encoding="utf-8")

    def sub(pat, rep):
        nonlocal s
        s2, n = re.subn(pat, lambda m: rep, s, count=1, flags=re.M)
        assert n == 1, pat
        s = s2
    sub(r"^HERE = Path\(__file__\)\.resolve\(\)\.parent$", f'HERE = Path(r"{ROOT / "scripts"}")')
    sub(r"^CANDIDATES = .*$", f'CANDIDATES = ("{NAME}",)')
    sub(r"^PARAMS_B = .*$", f'PARAMS_B = {{"{NAME}": 27}}')
    sub(r"^D3_ADAPTER_PREFIX = .*$", 'D3_ADAPTER_PREFIX = "vsp_pilot_k5d_d3"')
    sub(r"^S1_AUROC_MIN = [0-9.]+", f"S1_AUROC_MIN = {s1}")
    if m1:
        sub(r'^FORBIDDEN_NAME = .*$', 'FORBIDDEN_NAME = re.compile(r"vsp_?t|m1_cases", re.I)')
    if write_once:
        sub(r'    try:\n        dec = run\(read_json\(a\.manifest, "manifest"\)\)',
            '    try:\n        if a.out and Path(a.out).exists():\n            raise Refused(f"decision file {a.out} exists (write-once)")\n        dec = run(read_json(a.manifest, "manifest"))')
    Path(dst).write_text(s, encoding="utf-8")


def selftest():
    tmp = Path(tempfile.mkdtemp(prefix="k5gatefix_"))
    bad = []
    dev3, vspt = ROOT / "results/vsp_dev3_cases.json", real_vspt()

    def say(ok, msg):
        print(("ok   " if ok else "FAIL ") + msg, flush=True)
        if not ok:
            bad.append(msg)
    try:
        good = tmp / "imp_k5_gate_fixture.py"
        fixture_gate(good)
        f = static_fail(good, no_ensemble=False)
        say(not f, f"static literal checks pass on the fixture gate {f}")
        f = static_fail(good, no_ensemble=True)
        say(any("ensemble" in x for x in f), "the no-ensemble check rejects a gate that still carries the a6 ensemble path")
        ok, msg = literal_mutant_rejected(good, no_ensemble=False)
        say(ok, msg)
        say(static_fail(tmp / "absent.py") != [], "a missing gate file is a failure, not a traceback")
        fails, lines = suite(good, dev3, vspt, None)
        for ln in lines:
            print(ln, flush=True)
        say(fails == 0, f"the whole behavioural suite passes on the fixture gate ({fails} failures)")
        # behavioural mutants of the fixture gate: each must make the suite fail
        for name, kw in (("S1_AUROC_MIN 0.685 -> 0.68", {"s1": "0.68"}), ("no write-once refusal", {"write_once": False}),
                         ("no M1 refusal", {"m1": False})):
            mut = tmp / "imp_k5_gate_mutant.py"
            fixture_gate(mut, **kw)
            env = Env(mut, dev3, vspt)
            try:
                tests = build_cases(env, None)
                if "write-once" in name:
                    f1, l1 = write_once_checks(env, mut)
                else:
                    f1, l1 = evaluate(env, tests, mut, fail_fast=True)
            finally:
                shutil.rmtree(env.tmp, ignore_errors=True)
            say(f1 > 0, f"mutant gate ({name}) is caught: " + next((x for x in l1 if x.startswith("FAIL")), "NOT CAUGHT")[:110])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("check_k5_gate selftest " + ("PASS" if not bad else f"FAIL {bad}"))
    return 0 if not bad else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--gate", default=str(ROOT / "scripts/imp_k5_gate.py"))
    ap.add_argument("--dev3-cases", default=str(ROOT / "results/vsp_dev3_cases.json"))
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    fails = 0
    sf = static_fail(a.gate)
    for x in sf:
        print(f"FAIL STATIC - {x}")
    fails += len(sf)
    if Path(a.gate).is_file():
        ok, msg = literal_mutant_rejected(a.gate)
        print(("PASS " if ok else "FAIL ") + f"LITERAL_MUTANT - {msg}")
        fails += 0 if ok else 1
        p = subprocess.run([sys.executable, a.gate, "--selftest"], cwd=ROOT, capture_output=True, text=True, timeout=300)
        print(("PASS " if p.returncode == 0 else "FAIL ") + f"GATE_SELFTEST - gate --selftest exit {p.returncode}")
        fails += 0 if p.returncode == 0 else 1
    m1 = ROOT / "results/m1_cases.json"
    if not m1.is_file():
        print(f"FAIL M1_REFUSAL - {m1} does not exist (not built yet): the refusal of the real M1 cases file cannot be tested")
        fails += 1
    if not Path(a.gate).is_file():
        print("RESULT: FAIL (gate script missing; no fixture can run)")
        return 1
    if not Path(a.dev3_cases).is_file() or not real_vspt().is_file():
        print("FAIL FIXTURE - dev3 cases or the VSP-T cases file (read only as a refusal input) is missing")
        return 1
    f, lines = suite(a.gate, a.dev3_cases, real_vspt(), m1 if m1.is_file() else None)
    for ln in lines:
        if ln.startswith("ok"):
            continue
        print(ln)
    print(f"({len(lines)} behavioural checks, {f} failed)")
    fails += f
    print("RESULT: " + ("FAIL" if fails else "PASS") + f" ({fails} failures)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
