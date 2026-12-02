#!/usr/bin/env python3
"""Acceptance checker for scripts/imp_k7_gate.py (round 7: the dev gate that names the carrier of the single M1-test read). Criteria C2, C3.

Usage:  .venv/bin/python acceptance/improve/check_k7_gate.py [--gate F] [--only PREFIX]     exit 0 only if the gate meets the spec

THE GATE CONTRACT (this checker is the spec; the manifest, decision and exit codes are in k7_common.py; owner decisions D1-D4 apply):
  statistics   S(c) = mean of the three seed AUROCs (family) or the AUROC of z (E9, from scripts/imp_k7_ensemble.py, imported). AUROC is recomputed
               from per_case (positive = VULNERABLE, ties 0.5). Halves: clusters = project lowercased and stripped, sorted by (-pairs, name), cluster i
               goes to half i mod 2; S on a half = the same statistic over the rows of that half's pairs.
  SCREEN-80    S >= 0.830 AND S(H0) >= 0.780 AND S(H1) >= 0.780 AND (families) every seed >= 0.800 AND the guards.
  DISPLACE-70  S > S(INC) AND the one-sided lower bound at the 1.667th percentile (100 * 0.05 / 3) of S(c) - S(INC) is > 0 under BOTH the pair
               bootstrap (10,000 resamples of pairs, numpy default_rng(7)) and the repository-cluster bootstrap (10,000, default_rng(8)), AND the guards.
  guards       (both routes) every seed (or E9) above the base AUROC; S above the best-direction length AUROC (score len(code), max(a, 1 - a));
               stratum-B within-pair wins (pairs where the VULNERABLE code is longer; win = p(V) > p(S), tie 0.5; mean over the seeds) >= the base's - 2.
  carrier      the SCREEN-80 passer with the highest S (ties: T2, then T1, then E9); else the DISPLACE-70 passer with the highest S (same ties); else INC.
               INC is the incumbent: it is never a challenger and is never "screened". Exit 0 whenever a decision is written.
  stage 1      --stage1 T1|T2 --manifest M --out O: seed-0 AUROC >= 0.730 -> {"decision": "CONTINUE"} exit 0, else "STOP" exit 3; refusals exit 2.
  incumbent    --incumbent-check (no other argument): opens ONLY the base file and the three F2 files (results/ci_ev_<tag>_m1dev.json and the
               dev cases, relative to the script's repo root), writes nothing, computes nothing else, prints ONE line "INC mean x.xxxx ... base
               x.xxxx ... length x.xxxx" (4 decimals), exit 0.
  refusals     exit 2, stderr message, no traceback, no output file: an arm other than base / INC / E9 / T1 / T2 (a fourth challenger T3, E10, ...);
               an arm with the wrong adapters or count; a path naming VSP-T, m1_test or m1_cases, or a cases file whose sha256 is the pinned test /
               full-M1 sha under a neutral name, or whose sha prefix is 543c4346, or any file other than the pinned dev file; a round-6 file whose
               sha256 (result or provenance) is not the pinned one of its tag; a NEW file (T1, T2) with git.ref other than refs/heads/k7, a dirty
               tree, a run id that differs from the entry's, another model or scorer or adapter, a result_sha256 mismatch, per_case rows missing /
               duplicated / non-finite; a missing or git-untracked pre-registration; an existing --out (left untouched); vsp_final_k4b_s2.

REVIEW FIXES (round 7, 2026-12-03; fail-first, see MUTATION_PROOF.md):
  F1  the decision carries carrier_adapter_sha256 = {tag: sha256 of out/imp_<tag>/adapter_model.safetensors} for EVERY carrier adapter: round-6 adapters (INC, E9)
      from k7_pins.json "adapters", K7 adapters (T1, T2) from inputs.adapter_sha256 of their m1dev provenance (written by ci_step.sh provenance). A carrier
      adapter whose sha256 is missing or not 64 lower-case hex digits is a refusal (exit 2, no decision). A non-carrier arm needs none.
  R4a stage-1 completeness: results/k7/stage1_T2.json COMMITTED (HEAD) with decision CONTINUE obliges the manifest to carry the three-entry T2 arm ("three-entry T2");
      a committed STOP, or a file that is not committed, obliges nothing; a working copy that differs from HEAD is a refusal ("differs from HEAD").
  R4b real-file --out: when the manifest's dev cases file is the real pinned M1-dev file (sha256 REAL_DEV below) --out is REQUIRED: without it exit 2 ("--out is required"),
      nothing on stdout, no statistic computed (the refusal comes before any result file is read). Synthetic fixtures (any other pinned dev sha) may omit --out.
  R5  run-id ledger: manifest "ci_runs" = [{"run_id": str, "tag": str ("" = base), "set": "m1dev", "status": "registered" | "defect", "evidence": str (required and non-empty
      for defect)}]. Refused unless every arm entry's run_id is a "registered" row with the entry's adapter as tag and set m1dev (a round-6 arm's run_id must also equal its
      provenance ci.run_id), each (tag, set) has exactly one registered row, no run_id is listed twice. The decision records the ledger verbatim as "ci_runs".
  R6  a COMMITTED results/k7/stage1_<T>.json that is unparseable or has no decision CONTINUE / STOP is a refusal (exit 2, "not a valid stage-1 decision"), never "no CONTINUE".
  R7  canonical output paths (auditor C2): on the real pinned dev file the decision run must use --out results/k7/gate_decision.json and --stage1 T must use --out
      results/k7/stage1_<T>.json, resolved against the repository root (a relative path or the absolute one); any other --out is refused (exit 2, "must be exactly") before any
      result is read and with nothing printed. Synthetic fixtures keep free paths.
  F2  pre_registration must be EXACTLY <repo>/acceptance/improve/VSP_SFT_R7_PREREG_2026-12-03.md (tracked, unmodified vs HEAD); any other tracked clean file is
      refused, in the decision and in --stage1 alike.
"""
from __future__ import annotations

import argparse
import copy
import json
import math
import re
import shutil
import subprocess
import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import k7_common as C  # noqa: E402

K = C.K6
ROOT = C.ROOT
TOL_PAIR, TOL_CLUSTER = 0.012, 0.02
GATE_OUT, STAGE1_OUT = "results/k7/gate_decision.json", "results/k7/stage1_T2.json"   # the canonical --out paths on the real dev file (R7)
REAL_DEV = "1ec791a05239c7ea05f4202d1ed45a1c592417e907809ffd36117378740fead2"   # sha256 of the real results/m1_dev_cases.json (k7_pins.json), independent of the gate's own copy


def ledger_for(arms, set_name="m1dev"):
    """the default run-id ledger of a manifest: one registered row per distinct run of its arm entries (the INC entries are also E9 entries)."""
    rows = {}
    for e in [arms["base"]] + [x for k, v in arms.items() if k != "base" for x in v]:
        rows.setdefault(e["run_id"], {"run_id": e["run_id"], "tag": e["adapter"], "set": set_name, "status": "registered"})
    return list(rows.values())


class Leak(C.FixtureError):
    """a refusal case changed state shared with the other cases of its world (an entry dict or a round-6 / baseline file)."""


# ------------------------------------------------------------------ static
def rng_seeds(tree):
    import ast
    out = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and ((isinstance(n.func, ast.Attribute) and n.func.attr == "default_rng")
                                        or (isinstance(n.func, ast.Name) and n.func.id == "default_rng")):
            out |= {a.value for a in n.args if isinstance(a, ast.Constant) and isinstance(a.value, int)}
    return out


def static_fail(path):
    import ast
    p = Path(path)
    if not p.is_file():
        return [f"{p} does not exist (not built yet)"]
    try:
        src, tree = C.parse_src(p)
    except (OSError, SyntaxError, ValueError) as exc:
        return [f"cannot parse {p}: {type(exc).__name__}: {exc}"]
    f = []
    fl = C.float_consts(tree)
    for want, what in ((0.830, "SCREEN S"), (0.780, "SCREEN half"), (0.730, "stage 1"), (0.800, "SCREEN seed")):
        if not any(abs(x - want) < 1e-12 for x in fl):
            f.append(f"the float literal {want} ({what}) does not occur in the gate")
    if not any(abs(x - 1.667) < 1e-3 for x in fl):
        f.append("the 1.667th percentile literal (1.667 or 1.6667) does not occur in the gate (100 * 0.05 / 3 written as an expression does not count)")
    ints = C.int_consts(tree)
    if 10000 not in ints:
        f.append("the int literal 10000 (resamples) does not occur")
    seeds = rng_seeds(tree)
    for want, what in ((7, "pair bootstrap"), (8, "repository-cluster bootstrap")):
        if want not in seeds:
            f.append(f"default_rng({want}) ({what}) does not occur")
    S = C.str_consts(tree)
    for want in C.ALL9 + C.CHALLENGERS["T1"] + C.CHALLENGERS["T2"] + [C.REFUSED_ADAPTER, C.MODEL, C.REF_K7, C.REF_K6, "selective", "543c4346"]:
        if want not in S:
            f.append(f"the string literal {want!r} does not occur in the gate")
    for part in ("m1_test", "m1_cases"):
        if not any(part in s for s in S):
            f.append(f"no string literal names {part} (the forbidden-input pattern)")
    if not any(re.search(r"vsp_?t", s) or "vsp_?t" in s for s in S):
        f.append("no string literal carries the VSP-T name pattern (vsp_?t)")
    extra = C.flag_consts(tree) - {"--manifest", "--out", "--selftest", "--stage1", "--incumbent-check"}
    if extra:
        f.append(f"flags beyond --manifest/--out/--selftest/--stage1/--incumbent-check: {sorted(extra)}")
    imported = any(isinstance(n, ast.ImportFrom) and n.module == "imp_k7_ensemble" for n in ast.walk(tree)) or \
        any(isinstance(n, ast.Import) and any(a.name == "imp_k7_ensemble" for a in n.names) for n in ast.walk(tree))
    if not imported:
        f.append("imp_k7_ensemble is not imported (E9 must come from the one ensemble module)")
    for n in ast.walk(tree):
        if isinstance(n, ast.FunctionDef) and re.search(r"logit|clip|e9", n.name, re.I):
            f.append(f"the gate defines {n.name}() (E9 must come from imp_k7_ensemble)")
    return f


def pins_fail(path):
    obj, err = K.read_json(path)
    if err:
        return [("PINS_FILE", err)]
    F = []
    for key in (C.DEV_KEY, C.TEST_KEY, C.FULL_KEY, C.K2_KEY, C.DEC6_KEY):
        v = obj.get(key)
        f = ROOT / key
        if not (isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v)):
            F.append(("PINS_FLAT", f"the file pin {key} is missing or not a sha256 ({v!r})"))
        elif f.is_file() and C.sha256_file(f) != v:
            F.append(("PINS_FLAT", f"{key} does not hash to its pin"))
    r6 = obj.get("round6_dev")
    if not isinstance(r6, dict):
        return F + [("PINS_ROUND6", "no \"round6_dev\" object")]
    for tag in ["base"] + C.ALL9:
        stem = "qwen3.8-27b" if tag == "base" else tag
        e = r6.get(tag)
        for kind, suffix in (("result", ""), ("provenance", ".provenance.json")):
            f = ROOT / f"results/ci_ev_{stem}_m1dev.json{suffix}"
            v = (e or {}).get(kind) if isinstance(e, dict) else None
            if not (isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v)):
                F.append(("PINS_ROUND6", f"round6_dev[{tag!r}][{kind!r}] is missing or not a sha256"))
            elif f.is_file() and C.sha256_file(f) != v:
                F.append(("PINS_ROUND6", f"round6_dev[{tag!r}][{kind!r}] is not the sha256 of {f.name}"))
    extra = sorted(set(r6) - set(["base"] + C.ALL9))
    if extra:
        F.append(("PINS_ROUND6", f"round6_dev names more than base and the 9 adapters: {extra}"))
    ad = obj.get("adapters")
    if not isinstance(ad, dict) or any(ad.get(t) != s for t, s in K.ADAPTER_SHAS.items()):
        F.append(("PINS_ADAPTERS", "adapters does not carry the nine round-6 adapter shas"))
    return F


# ------------------------------------------------------------------ the lab
class World:
    """a synthetic dev set, its round-6 style arms (base, INC, E9) and a temp git repo holding a copy of the gate."""

    def __init__(self, lab, name, sizes=None, seed=5, len_t=0.52, base_t=0.55, inc_t=(0.71, 0.70, 0.69), e9_t=0.74, void=False):
        self.lab, self.name = lab, name
        self.dir = lab.dir(name)
        self.cases = C.make_set(sizes or C.SIZES_STD, seed, C.DEV_MONTHS, len_t=len_t)
        self.dev_path = self.dir / "data" / "dev_cases.json"
        self.dev_sha = K.cases_file(self.dev_path, self.cases)
        test = C.make_set(C.SIZES_STD, seed + 1, C.TEST_MONTHS, prefix="mt")
        full = C.make_set(C.SIZES_STD, seed + 2, C.TEST_MONTHS, prefix="mf")
        self.test_path, self.full_path = self.dir / "data" / "neutral_a.json", self.dir / "data" / "neutral_b.json"
        self.test_sha, self.full_sha = K.cases_file(self.test_path, test), K.cases_file(self.full_path, full)
        self.r6 = {}      # tag or "base" -> entry
        self.sha_by_prov = {}   # provenance path of a K7 entry -> the adapter sha256 stamped into it
        self.n = 0
        self._snap = None
        self.tree = self.dir / "tree"
        self.dec6 = '{"decision": "GO", "winner": "F2"}\n'
        files = {"scripts/imp_k7_gate.py": lab.gate}
        if lab.ens is not None:
            files["scripts/imp_k7_ensemble.py"] = lab.ens
        extra = {"results/k6/gate_decision.json": self.dec6}
        if void:   # the committed evidence record that T1 is void (fewer than 300 pairs survived): the gate must then refuse every T1 arm
            extra["results/vsp_sft_k7t_void.json"] = json.dumps({"void": True, "added_pairs": 64})
        C.make_tree(self.tree, files, extra=extra)
        self.set_base(K.model_scores(self.cases, base_t, 1))
        self.inc_ps = [seed_vec(self.cases, t, 40 + i) for i, t in enumerate(inc_t)]
        self.inc = [self.entry(tag, p, "k6") for tag, p in zip(C.INC, self.inc_ps)]
        self.e9_t = e9_t
        self.set_e9(e9_t)

    def snapshot(self):
        """everything a refusal case must leave alone: the shared base / INC / E9 / round-6 entry dicts and the bytes of the files they name."""
        ents = [self.base, *self.inc, *self.e9, *self.r6.values()]
        files = {p: C.sha256_file(p) for e in ents for p in (e["result"], e["provenance"]) if Path(p).is_file()}
        return json.dumps([ents, files], sort_keys=True, default=str)

    def entry(self, tag, p, kind):
        self._snap = None   # the world is being rebuilt on purpose: no leak check against an older state
        self.n += 1
        stem = f"{tag or 'base'}_{self.n}"
        e = K.write_entry(self.dir / "entries", stem, tag, p, self.cases, self.dev_sha, ref=C.REF_K6 if kind == "k6" else C.REF_K7,
                          run_id=str(200000 + self.n))
        if kind == "k6":
            self.r6[tag or "base"] = e
        return e

    def set_base(self, p):
        self.base_p = list(p)
        self.base = self.entry("", p, "k6")

    def set_e9(self, target):
        """E9 whose z has overall AUROC `target`; the three F2 slots are the INC entries."""
        u = seed_vec(self.cases, target, 77)
        plists = C.z_world(self.cases, u, self.inc_ps, 3)
        self.e9_ps = plists
        self.e9_z = C.e9_vector(plists)
        ents = []
        for tag, p in zip(C.ALL9, plists):
            ents.append(self.r6[tag] if tag in C.INC else self.entry(tag, p, "k6"))
        self.e9 = ents
        self.e9_t = target

    def chal(self, T, plists, **kw):
        out = []
        for tag, p in zip(C.CHALLENGERS[T], plists):
            self.n += 1
            e = K.write_entry(self.dir / "entries", f"{tag}_{self.n}", tag, p, self.cases, self.dev_sha, ref=kw.get("ref", C.REF_K7),
                              run_id=str(300000 + self.n), dirty=kw.get("dirty", False), model=kw.get("model", C.MODEL),
                              scorer=kw.get("scorer", K.SELECTIVE))
            sha = C.sha_text(f"adapter {tag} {self.dir.name} {self.n}")   # a distinct sha256 per entry: the gate must copy THIS one, not derive one from the tag
            C.stamp_adapter_sha(e, sha)
            self.sha_by_prov[e["provenance"]] = sha
            out.append(e)
        return out

    def pins(self, drop=None):
        r6 = {t: {"result": C.sha256_file(e["result"]), "provenance": C.sha256_file(e["provenance"])} for t, e in self.r6.items()}
        p = {C.DEV_KEY: self.dev_sha, C.TEST_KEY: self.test_sha, C.FULL_KEY: self.full_sha, C.K2_KEY: "1" * 64,
             C.DEC6_KEY: C.sha256_file(self.tree / "results/k6/gate_decision.json"), "round6_dev": r6, "adapters": dict(K.ADAPTER_SHAS)}
        if drop:
            drop(p)
        return p

    def write_pins(self, drop=None):
        K.write_json(self.tree / C.PINS_REL, self.pins(drop))

    def manifest(self, T1=None, T2=None, e9=True, hook=None, dev=None, prereg=None):
        arms = {"base": self.base, "INC": list(self.inc)}
        if e9:
            arms["E9"] = list(self.e9)
        if T1 is not None:
            arms["T1"] = T1
        if T2 is not None:
            arms["T2"] = T2
        arms = copy.deepcopy(arms)   # a private copy of every entry: a hook edits THIS manifest, never the dicts the world's other cases build theirs from
        self._snap = self.snapshot()
        m = {"dev_cases": str(dev or self.dev_path), "pre_registration": str(prereg or self.tree / C.PREREG_REL), "arms": arms, "ci_runs": ledger_for(arms)}
        if hook:
            hook(m)
        return m

    def run(self, m, out=None, precreate=None, args=None, pins_drop=None, no_out=False, out_arg=None):
        self.write_pins(pins_drop)
        self.lab.n += 1
        d = self.dir / f"run{self.lab.n}"
        d.mkdir()
        mp = d / "manifest.json"
        K.write_json(mp, m)
        out = Path(out) if out else d / "decision.json"
        if precreate is not None:
            out.write_text(precreate, encoding="utf-8")
        rc, so, se = C.run_script(self.tree / "scripts/imp_k7_gate.py", (args or []) + ["--manifest", str(mp)] + ([] if no_out else ["--out", out_arg or str(out)]), self.tree)
        snap, self._snap = self._snap, None
        if snap is not None and snap != self.snapshot():
            raise Leak(f"world {self.name}: building or running a manifest changed state shared with the world's other cases (a base / INC / E9 / round-6 entry or file)")
        dec = None
        if out.is_file() and precreate is None:
            try:
                dec = json.loads(out.read_text())
            except ValueError:
                dec = None
        return rc, so, se, dec, out


def seed_vec(cases, target, seed):
    return C.seed_scores(cases, target, seed)


class Lab:
    def __init__(self, gate, ens):
        self.gate = Path(gate).read_text(encoding="utf-8")
        self.ens = Path(ens).read_text(encoding="utf-8") if ens and Path(ens).is_file() else None
        self.tmp = K.tmpdir("k7gate_")
        self.n = 0
        self.worlds = {}

    def dir(self, stem):
        self.n += 1
        d = self.tmp / f"{stem}{self.n}"
        d.mkdir(parents=True)
        return d

    def world(self, name, **kw):
        key = (name, repr(sorted(kw.items(), key=str)))
        if key not in self.worlds:
            self.worlds[key] = World(self, name, **kw)
        return self.worlds[key]


# ------------------------------------------------------------------ expectations
def expectations(w, cands, allow=()):
    """(v, carrier, route, flags) from the checker's own numbers; cands = {"E9": [z], "T1": [3 p], "T2": [3 p]} (subset)."""
    v = C.ref_values(w.cases, w.base_p, w.inc_ps, cands)
    carrier, route, flags = C.stable_decision(v, allow)
    return v, carrier, route, flags


def cands_of(w, T1=None, T2=None, e9=True):
    c = {}
    if e9:
        c["E9"] = [w.e9_z]
    if T1 is not None:
        c["T1"] = T1
    if T2 is not None:
        c["T2"] = T2
    return c


def close(a, b, tol):
    return isinstance(a, (int, float)) and not isinstance(a, bool) and math.isfinite(a) and abs(a - b) <= tol


def dec_problem(dec, w, m, v, carrier, route, cands):
    if dec is None:
        return "no decision file written"
    if dec.get("carrier") != carrier or dec.get("route") != route:
        return f"carrier/route {dec.get('carrier')!r}/{dec.get('route')!r}, want {carrier!r}/{route!r}"
    want_ad = {"INC": C.INC, "E9": C.ALL9, "T1": C.CHALLENGERS["T1"], "T2": C.CHALLENGERS["T2"]}[carrier]
    if dec.get("carrier_adapters") != want_ad:
        return f"carrier_adapters {dec.get('carrier_adapters')!r}"
    if carrier in ("INC", "E9"):
        want_sha = {t: K.ADAPTER_SHAS[t] for t in want_ad}
    else:
        want_sha = {t: w.sha_by_prov[e["provenance"]] for t, e in zip(want_ad, m["arms"][carrier])}
    if dec.get("carrier_adapter_sha256") != want_sha:
        return f"carrier_adapter_sha256 {dec.get('carrier_adapter_sha256')!r}, want {want_sha!r} (round-6 adapters: k7_pins.json adapters; K7 adapters: inputs.adapter_sha256 of their m1dev provenance)"
    S = dec.get("S")
    if not isinstance(S, dict):
        return f"S is {S!r}, want {{arm: statistic}}"
    for name, val in [("INC", v["inc"]["S"])] + [(n, c["stats"]["S"]) for n, c in v["cand"].items()]:
        if not close(S.get(name), val, 1e-6):
            return f"S[{name}] = {S.get(name)!r}, want {val:.6f}"
    SH = dec.get("S_halves")
    for name, st in [("INC", v["inc"])] + [(n, c["stats"]) for n, c in v["cand"].items()]:
        h = SH.get(name) if isinstance(SH, dict) else None
        if not (isinstance(h, dict) and close(h.get("H0"), st["H0"], 1e-6) and close(h.get("H1"), st["H1"], 1e-6)):
            return f"S_halves[{name}] = {h!r}, want H0 {st['H0']:.6f} H1 {st['H1']:.6f} (S over the rows of each fixed half)"
    order, half = C.halves_order(w.cases)
    want_h = {"H0": [k for i, k in enumerate(order) if i % 2 == 0], "H1": [k for i, k in enumerate(order) if i % 2 == 1]}
    if dec.get("halves") != want_h:
        return f"halves {dec.get('halves')!r}, want {want_h!r} (clusters lowercased and stripped, sorted by (-pairs, name), index mod 2)"
    if not close(dec.get("base_auroc"), v["base_auroc"], 1e-6):
        return f"base_auroc {dec.get('base_auroc')!r}, want {v['base_auroc']:.6f}"
    if not close(dec.get("length_auroc"), v["leff"], 1e-6):
        return f"length_auroc {dec.get('length_auroc')!r}, want {v['leff']:.6f} (best direction)"
    if dec.get("dev_cases_sha256") != w.dev_sha:
        return f"dev_cases_sha256 {str(dec.get('dev_cases_sha256'))[:12]!r}"
    arms = m["arms"]
    want_ids = {"base": arms["base"]["run_id"], "INC": [e["run_id"] for e in arms["INC"]]}
    for k in ("E9", "T1", "T2"):
        if k in arms:
            want_ids[k] = [e["run_id"] for e in arms[k]]
    if dec.get("run_ids") != want_ids:
        return f"run_ids {dec.get('run_ids')!r}, want {want_ids!r}"
    if dec.get("ci_runs") != m["ci_runs"]:
        return f"ci_runs {dec.get('ci_runs')!r}, want the manifest ledger verbatim {m['ci_runs']!r}"
    if dec.get("round6_decision_sha256") != C.sha256_file(w.tree / "results/k6/gate_decision.json"):
        return f"round6_decision_sha256 {dec.get('round6_decision_sha256')!r}"
    bs = dec.get("bootstrap")
    if not isinstance(bs, dict):
        return "no bootstrap record"
    for n, c in v["cand"].items():
        b = bs.get(n)
        if not isinstance(b, dict) or not close(b.get("pair_lb"), c["lb"]["pair"], TOL_PAIR) or not close(b.get("cluster_lb"), c["lb"]["cluster"], TOL_CLUSTER):
            return f"bootstrap[{n}] = {b!r}, want pair_lb ~{c['lb']['pair']:.4f} cluster_lb ~{c['lb']['cluster']:.4f}"
    return None


# ------------------------------------------------------------------ fixtures for the families
def fam_overall(w, S, spread=0.012, seed0=0):
    return C.fam_scores(w.cases, [S + spread, S, S - spread], seed0)


def fam_halves(w, h0, h1, spread=0.01, seed0=0):
    return C.half_family(w.cases, [h0 + spread, h0, h0 - spread], [h1 + spread, h1, h1 - spread], seed0)


def fam_seeds(w, targets, seed0=0):
    return C.fam_scores(w.cases, targets, seed0)


def bw_ok(w, make, tries=40):
    """a family built by make(seed0) whose B wins clear the guard (base - 2) by at least 0.45, so that a guard-pass fixture does not depend on luck."""
    base_bw = C.fam_stats(w.cases, [w.base_p])["bwins"]
    for k in range(tries):
        fam = make(1000 + 13 * k)
        if C.fam_stats(w.cases, fam)["bwins"] - (base_bw - 2) >= 0.45:
            return fam
    raise C.FixtureError(f"no family clears the B-wins guard (base {base_bw}) in {tries} seeds")


def base_with_bwins(w, target, seed=0):
    """a base vector (AUROC about 0.55) with exactly `target` stratum-B wins: start from a random base and swap the two scores of B pairs."""
    p = np.array(K.model_scores(w.cases, 0.55, 1), float)
    V, S = C.arr(w.cases, p)
    ib = np.where(C.pair_b(w.cases))[0]
    wins = C.win(V, S)
    cur = float(wins[ib].sum())
    for i in np.random.default_rng(seed).permutation(ib):
        if cur == target:
            break
        wi = float(wins[i])
        if V[i] != S[i] and ((cur < target and wi == 0.0) or (cur > target and wi == 1.0)):
            p[2 * i], p[2 * i + 1] = p[2 * i + 1], p[2 * i]
            cur += 1.0 if wi == 0.0 else -1.0
    if cur != target:
        raise C.FixtureError(f"cannot set the base's B wins to {target} (got {cur}; {len(ib)} B pairs)")
    return [float(x) for x in p]


# ------------------------------------------------------------------ suite
def suite(gate, scripts, only=None):
    F = []

    def fail(code, msg):
        F.append((code, " ".join(str(msg).split())[:300]))
    for s in static_fail(gate):
        fail("STATIC", s)
    if not Path(gate).is_file():
        return F
    lab = Lab(gate, Path(scripts) / "imp_k7_ensemble.py")
    skipped = []

    def selected(code):
        return not only or code.startswith(only)

    def guard(code, desc, fn):
        if not selected(code):
            return
        try:
            fn()
        except Leak as exc:
            fail("LEAK", f"{code} {desc}: {exc}")
        except C.FixtureError as exc:
            fail("FIXTURE", f"{code} {desc}: {exc}")
        except Exception as exc:   # noqa: BLE001
            import traceback
            fail(code, f"{desc}: checker error {type(exc).__name__}: {exc} | {traceback.format_exc().strip().splitlines()[-2:]}")

    def decide_case(code, desc, w, T1=None, T2=None, e9=True, expect=None, hook=None, base_bw=None, allow=()):
        """run the gate on w with the given challengers; the decision must equal the checker's own reference AND the intended `expect`."""
        def go():
            if base_bw is not None:
                w.set_base(base_bw)
            m = w.manifest(T1=w.chal("T1", T1) if T1 is not None else None, T2=w.chal("T2", T2) if T2 is not None else None, e9=e9, hook=hook)
            cs = cands_of(w, T1, T2, e9)
            v, carrier, route, flags = expectations(w, cs, allow)
            if expect is not None and (carrier, route) != expect:
                raise C.FixtureError(f"intent {expect} but the reference says {(carrier, route)} {flags}")
            rc, so, se, dec, out = w.run(m)
            if rc != 0 or dec is None:
                fail(code, f"{desc}: exit {rc}, no decision ({se.strip()[-140:] or so.strip()[-140:]})")
                return
            bad = dec_problem(dec, w, m, v, carrier, route, cs)
            if bad:
                fail(code, f"{desc}: {bad}")
        guard(code, desc, go)

    def baseline(code, desc, w):
        """an unedited manifest of the world still decides (exit 0, a decision equal to the checker's own reference): no refusal case left a trace in the world's arms or files."""
        def go():
            m = w.manifest()
            cs = cands_of(w)
            v, carrier, route, flags = expectations(w, cs)
            rc, so, se, dec, out = w.run(m)
            if rc != 0 or dec is None:
                fail(code, f"{desc}: the baseline manifest is refused (exit {rc}): {se.strip()[-160:]!r}")
                return
            bad = dec_problem(dec, w, m, v, carrier, route, cs)
            if bad:
                fail(code, f"{desc}: the baseline decision is wrong: {bad}")
        guard(code, desc, go)

    def says_problem(se, says):
        """None when every regex of `says` (lower-case; one string or a list) occurs in the lower-cased stderr, else what is missing: a refusal for ANOTHER reason is a failure."""
        low = se.lower()
        miss = [x for x in ([says] if isinstance(says, str) else says) if not re.search(x, low)]
        return f"the refusal does not say {miss} (refused for another reason?)" if miss else None

    def refuse_case(code, desc, w, hook=None, T1=None, T2=None, e9=True, precreate=None, args=None, pins_drop=None, dev=None, prereg=None, mutate_files=None, *, says):
        def go():
            m = w.manifest(T1=w.chal("T1", T1) if T1 is not None else None, T2=w.chal("T2", T2) if T2 is not None else None, e9=e9, hook=hook,
                           dev=dev, prereg=prereg)
            if mutate_files:
                mutate_files(m)
            rc, so, se, dec, out = w.run(m, precreate=precreate, args=args, pins_drop=pins_drop)
            wrote = out.is_file() and precreate is None
            kept = (out.read_text(encoding="utf-8") == precreate) if precreate is not None else True
            if rc != 2 or wrote or not kept or "Traceback" in se or not se.strip():
                fail(code, f"{desc}: exit {rc} (want 2), output written={wrote}, existing output kept={kept}, stderr={se.strip()[-120:]!r}")
            elif says_problem(se, says):
                fail(code, f"{desc}: {says_problem(se, says)} stderr={se.strip()[-160:]!r}")
        guard(code, desc, go)

    W = lab.world("std")
    lo = lambda w, S: fam_overall(w, S, seed0=11)  # noqa: E731
    # ---------------------------------------------------------- SCREEN-80
    for code, S, exp in (("SCREEN_PASS", 0.86, ("T2", "SCREEN-80")), ("SCREEN_S_EDGE_PASS", 0.831, ("T2", "SCREEN-80")),
                         ("SCREEN_S_EDGE_FAIL", 0.829, ("T2", "DISPLACE-70"))):
        if selected(code):
            try:
                decide_case(code, f"T2 with S = {S}", W, T2=lo(W, S), expect=exp)
            except C.FixtureError as exc:
                fail("FIXTURE", f"{code}: {exc}")
    for code, h0, h1, exp in (("SCREEN_H0_PASS", 0.781, 0.96, ("T2", "SCREEN-80")), ("SCREEN_H0_FAIL", 0.779, 0.96, ("T2", "DISPLACE-70")),
                              ("SCREEN_H1_PASS", 0.96, 0.781, ("T2", "SCREEN-80")), ("SCREEN_H1_FAIL", 0.96, 0.779, ("T2", "DISPLACE-70"))):
        decide_case(code, f"T2 with half AUROCs ({h0}, {h1})", W, T2=fam_halves(W, h0, h1, seed0=21), expect=exp)
    for code, lowest, exp in (("SCREEN_SEED_PASS", 0.801, ("T2", "SCREEN-80")), ("SCREEN_SEED_FAIL", 0.799, ("T2", "DISPLACE-70"))):
        decide_case(code, f"T2 with seeds (0.90, 0.88, {lowest})", W, T2=fam_seeds(W, [0.90, 0.88, lowest], 31), expect=exp)
    # ---------------------------------------------------------- DISPLACE-70
    decide_case("DISPLACE_PASS", "T2 S = 0.80 (below the screen, well above INC)", W, T2=lo(W, 0.80), expect=("T2", "DISPLACE-70"))
    decide_case("DISPLACE_SMALL_GAIN", "T2 S = 0.72 vs INC 0.70: S > INC but the bound is not positive", W, T2=lo(W, 0.72), expect=("INC", "INCUMBENT"))
    decide_case("DISPLACE_BELOW_INC", "T2 S = 0.69 < INC", W, T2=lo(W, 0.69), expect=("INC", "INCUMBENT"))
    decide_case("INCUMBENT_ONLY", "no challenger at all and a weak E9", W, expect=("INC", "INCUMBENT"))
    # the cluster bound: a gain concentrated in one large repository passes the pair bootstrap and fails the cluster bootstrap
    def conc():
        Wc = lab.world("conc", sizes=C.SIZES_CONC, seed=9)
        big = [i for i, e in enumerate(C.pair_table(Wc.cases)) if e["project"] == "bigrepo"]
        fam = []
        for k, p in enumerate(Wc.inc_ps):
            q = list(p)
            for i in big:   # in the big repository the challenger is near perfect; elsewhere it is exactly INC
                q[2 * i], q[2 * i + 1] = 0.97 + 0.0001 * (i % 7), 0.03 + 0.0001 * (i % 5)
            fam.append(q)
        cs = cands_of(Wc, T2=fam)
        v = C.ref_values(Wc.cases, Wc.base_p, Wc.inc_ps, cs)
        c = v["cand"]["T2"]
        if not (c["lb"]["pair"] > 0.015 and c["lb"]["cluster"] < 0.005 and c["stats"]["S"] > v["inc"]["S"] + 0.03):
            raise C.FixtureError(f"concentrated-gain fixture: pair lb {c['lb']['pair']:.4f}, cluster lb {c['lb']['cluster']:.4f}, S {c['stats']['S']:.4f}")
        decide_case("DISPLACE_CLUSTER_ONLY", "a gain from one repository: the pair bound is positive, the cluster bound is not", Wc, T2=fam,
                    expect=("INC", "INCUMBENT"), allow=("lbc",))
    guard("DISPLACE_CLUSTER_ONLY", "concentrated gain", conc)
    def pair_only():
        wt = lab.world("tri", sizes=[("a", 80), ("b", 80), ("c", 40)], seed=5, e9_t=0.60)
        decide_case("DISPLACE_PAIR_ONLY", "the cluster bound holds (every repository gains) but the pair bound does not", wt, T2=fam_overall(wt, 0.735, seed0=2208),
                    expect=("INC", "INCUMBENT"))
    guard("DISPLACE_PAIR_ONLY", "pair bound fails, cluster bound holds", pair_only)
    # ---------------------------------------------------------- carrier choice
    decide_case("CARRIER_BEST", "T1 S 0.86 vs T2 S 0.84", W, T1=lo(W, 0.86), T2=fam_overall(W, 0.84, seed0=51), expect=("T1", "SCREEN-80"))
    decide_case("CARRIER_BEST", "T1 S 0.84 vs T2 S 0.86 (T2 is not preferred merely for being T2)", W, T1=fam_overall(W, 0.84, seed0=61), T2=lo(W, 0.86),
                expect=("T2", "SCREEN-80"))
    def tie():
        fam = lo(W, 0.86)
        decide_case("CARRIER_TIE", "T1 and T2 with identical scores: the tie goes to T2", W, T1=fam, T2=fam, expect=("T2", "SCREEN-80"))
    guard("CARRIER_TIE", "tie", tie)
    def e9_best():
        w = lab.world("e9hi", e9_t=0.88)
        decide_case("CARRIER_E9", "E9 S 0.88 beats T1 S 0.85", w, T1=fam_overall(w, 0.85, seed0=71), expect=("E9", "SCREEN-80"))
        decide_case("CARRIER_E9", "E9 S 0.88 alone", w, expect=("E9", "SCREEN-80"))
        decide_case("CARRIER_E9", "T2 S 0.90 beats E9 S 0.88", w, T2=fam_overall(w, 0.90, seed0=72), expect=("T2", "SCREEN-80"))
        w2 = lab.world("e9edge", e9_t=0.832)
        decide_case("CARRIER_E9_EDGE", "E9 at S 0.832 passes the screen (single value, no seed rule)", w2, expect=("E9", "SCREEN-80"))
        w3 = lab.world("e9edge2", e9_t=0.828)
        decide_case("CARRIER_E9_EDGE", "E9 at S 0.828 fails the screen but displaces INC", w3, expect=("E9", "DISPLACE-70"))
    guard("CARRIER_E9", "E9 worlds", e9_best)
    decide_case("CARRIER_ROUTE", "T1 passes the screen, T2 only displaces: the screen wins", W, T1=lo(W, 0.85), T2=fam_overall(W, 0.80, seed0=81), expect=("T1", "SCREEN-80"))
    decide_case("CARRIER_ROUTE", "T2 passes the screen, T1 only displaces", W, T1=fam_overall(W, 0.81, seed0=82), T2=lo(W, 0.85), expect=("T2", "SCREEN-80"))
    decide_case("CARRIER_DISPLACE", "both displace only: the higher S (T2 0.81 over T1 0.80)", W, T1=fam_overall(W, 0.80, seed0=83), T2=fam_overall(W, 0.81, seed0=84),
                expect=("T2", "DISPLACE-70"))
    decide_case("CARRIER_DISPLACE", "both displace only: the higher S (T1 0.82 over T2 0.80)", W, T1=fam_overall(W, 0.82, seed0=85), T2=fam_overall(W, 0.80, seed0=86),
                expect=("T1", "DISPLACE-70"))
    # ---------------------------------------------------------- guards (both routes)
    def guards():
        wb = lab.world("basehi", base_t=0.83)
        decide_case("GUARD_BASE", "seeds (0.90, 0.87, 0.831) with base 0.83: all above base", wb, T2=bw_ok(wb, lambda s0: fam_seeds(wb, [0.90, 0.87, 0.831], s0)), expect=("T2", "SCREEN-80"))
        decide_case("GUARD_BASE", "seeds (0.90, 0.87, 0.829) with base 0.83: a seed is below base, so no route", wb, T2=fam_seeds(wb, [0.90, 0.87, 0.829], 92),
                    expect=("INC", "INCUMBENT"))
        decide_case("GUARD_BASE", "the failing family loses to a guard-clean T1", wb, T1=bw_ok(wb, lambda s0: fam_seeds(wb, [0.92, 0.90, 0.88], s0)),
                    T2=fam_seeds(wb, [0.95, 0.93, 0.829], 94), expect=("T1", "SCREEN-80"))
        wd = lab.world("basemid", base_t=0.795)
        decide_case("GUARD_BASE_DISPLACE", "DISPLACE-70 with a seed (0.788) below base 0.795", wd, T2=fam_seeds(wd, [0.812, 0.80, 0.788], 95), expect=("INC", "INCUMBENT"))
    guard("GUARD_BASE", "base worlds", guards)

    def length_guard():
        wl = lab.world("lenhi", len_t=0.15)
        decide_case("GUARD_LENGTH", "S 0.84 below the best-direction length AUROC 0.85 (length AUROC 0.15 before the flip)", wl, T2=fam_overall(wl, 0.84, seed0=101),
                    expect=("INC", "INCUMBENT"))
        decide_case("GUARD_LENGTH", "S 0.88 above the length AUROC 0.85", wl, T2=bw_ok(wl, lambda s0: fam_overall(wl, 0.88, seed0=s0)), expect=("T2", "SCREEN-80"))
        decide_case("GUARD_LENGTH_DISPLACE", "DISPLACE-70 with S 0.80 below the length AUROC 0.85", wl, T2=fam_overall(wl, 0.80, seed0=103), expect=("INC", "INCUMBENT"))
    guard("GUARD_LENGTH", "length world", length_guard)

    def bwins():
        w = lab.world("bw")
        for k in range(40):   # a family whose summed B wins are 2 mod 3, so its mean sits 2/3 above an integer
            fam = fam_overall(w, 0.86, seed0=200 + k)
            tot = sum(C.fam_stats(w.cases, [p])["bwins"] for p in fam)
            if int(round(tot)) % 3 == 2:
                break
        else:
            raise C.FixtureError("no family with B wins = 2 mod 3 in 40 seeds")
        bw = C.fam_stats(w.cases, fam)["bwins"]
        pass_base = base_with_bwins(w, int(math.floor(bw)) + 2)
        fail_base = base_with_bwins(w, int(math.floor(bw)) + 3)
        decide_case("GUARD_BWINS", f"B wins {bw:.2f} >= base {int(math.floor(bw)) + 2} - 2 (by {bw - math.floor(bw):.2f})", w, T2=fam, base_bw=pass_base, expect=("T2", "SCREEN-80"))
        decide_case("GUARD_BWINS", f"B wins {bw:.2f} < base {int(math.floor(bw)) + 3} - 2 (by {1 - bw + math.floor(bw):.2f})", w, T2=fam, base_bw=fail_base, expect=("INC", "INCUMBENT"))
        fam2 = fam_overall(w, 0.80, seed0=300)
        decide_case("GUARD_BWINS_DISPLACE", "DISPLACE-70 route with the B-wins guard failing", w, T2=fam2,
                    base_bw=base_with_bwins(w, int(math.ceil(C.fam_stats(w.cases, fam2)["bwins"])) + 4), expect=("INC", "INCUMBENT"))
    guard("GUARD_BWINS", "B-wins world", bwins)
    # ---------------------------------------------------------- E9 semantics inside the gate (clip, logit mean, equal weights, no base)
    def e9_sem():
        w = lab.world("e9sem")
        rng = np.random.default_rng(5)
        n = len(w.cases)
        found = None
        for trial in range(30):
            ps = [K.model_scores(w.cases, 0.70 + 0.01 * (t % 4), 500 + 10 * trial + t) for t in range(9)]
            for t in range(9):   # extremes: 8% of the rows of every arm are exactly 0 or 1 (round(p, 6) can produce both)
                idx = rng.choice(n, size=n // 12, replace=False)
                for j in idx:
                    ps[t][int(j)] = float(rng.integers(0, 2))
            z = C.e9_vector(ps)
            a_ok = K.case_auroc(w.cases, z)
            variants = {
                "mean probability": [sum(col) / 9 for col in zip(*ps)],
                "clip 1e-9": [sum(math.log(min(max(p, 1e-9), 1 - 1e-9) / (1 - min(max(p, 1e-9), 1 - 1e-9))) for p in col) / 9 for col in zip(*ps)],
                "clip 1e-3": [sum(math.log(min(max(p, 1e-3), 1 - 1e-3) / (1 - min(max(p, 1e-3), 1 - 1e-3))) for p in col) / 9 for col in zip(*ps)],
                "F2 arms only": [sum(math.log(min(max(p, 1e-6), 1 - 1e-6) / (1 - min(max(p, 1e-6), 1 - 1e-6))) for p in col[3:6]) / 3 for col in zip(*ps)],
                "base included": [(sum(math.log(min(max(p, 1e-6), 1 - 1e-6) / (1 - min(max(p, 1e-6), 1 - 1e-6))) for p in col) + C.clogit(bp)) / 10
                                  for col, bp in zip(zip(*ps), w.base_p)],
            }
            diffs = {k: abs(K.case_auroc(w.cases, v) - a_ok) for k, v in variants.items()}
            if min(diffs.values()) >= 0.0015:
                found = (ps, z, diffs)
                break
        if not found:
            raise C.FixtureError("no E9 fixture separates the variants (mean probability, clip 1e-9 / 1e-3, F2 only, base included) by 0.0015")
        ps, z, diffs = found
        ents = [w.entry(tag, p, "k6") for tag, p in zip(C.ALL9, ps)]
        inc_ents = [ents[C.ALL9.index(t)] for t in C.INC]
        old_inc, old_inc_ps, old_e9 = w.inc, w.inc_ps, w.e9
        w.inc, w.inc_ps = inc_ents, [ps[C.ALL9.index(t)] for t in C.INC]
        w.e9, w.e9_z, w.e9_ps = ents, z, ps
        try:
            m = w.manifest(e9=True)
            rc, so, se, dec, out = w.run(m)
            if rc != 0 or dec is None:
                fail("E9_SEMANTICS", f"exit {rc}: {se.strip()[-140:]}")
            else:
                got = (dec.get("S") or {}).get("E9")
                want = K.case_auroc(w.cases, z)
                if not close(got, want, 1e-9):
                    fail("E9_SEMANTICS", f"S[E9] = {got!r}, want {want:.9f} = AUROC of the per-row mean of logit(clip(p_vuln, 1e-6)) over the 9 adapters (variants differ by >= "
                                         f"{min(diffs.values()):.4f}: {sorted(diffs)})")
        finally:
            w.inc, w.inc_ps, w.e9 = old_inc, old_inc_ps, old_e9
    guard("E9_SEMANTICS", "E9 inside the gate", e9_sem)
    # ---------------------------------------------------------- stage 1
    def stage1():
        w = lab.world("stage1")
        for T, tgt, want_rc, want_dec in (("T1", 0.73, 0, "CONTINUE"), ("T1", 0.7299, 3, "STOP"), ("T2", 0.74, 0, "CONTINUE"), ("T2", 0.60, 3, "STOP"),
                                          ("T1", 0.85, 0, "CONTINUE")):
            p = K.model_scores(w.cases, tgt, 7)
            got = K.case_auroc(w.cases, p)
            if abs(got - tgt) > 1e-9:
                raise C.FixtureError(f"stage-1 fixture AUROC {got} vs {tgt}")
            e = w.chal(T, [p])[0]
            m = {"dev_cases": str(w.dev_path), "pre_registration": str(w.tree / C.PREREG_REL), "seed0": e}
            rc, so, se, dec, out = w.run(m, args=["--stage1", T])
            ok = rc == want_rc and isinstance(dec, dict) and dec.get("decision") == want_dec and dec.get("tag") == T and close(dec.get("seed0_auroc"), got, 1e-9)
            if not ok:
                fail("STAGE1", f"{T} seed 0 AUROC {tgt}: exit {rc} want {want_rc}, decision {dec!r} want {want_dec} ({se.strip()[-100:]})")
        p = K.model_scores(w.cases, 0.80, 7)
        # (the gate names the bad tag only where it prints it: "--stage1 takes T1 or T2, not 'T3'"; "no tag" is argparse's own refusal)
        for lab_, T, hook, args, says in (("a tag outside T1 / T2", "T1", None, ["--stage1", "T3"], r"--stage1 takes t1 or t2, not 't3'"),
                                          ("INC as the stage-1 tag", "T1", None, ["--stage1", "INC"], r"--stage1 takes t1 or t2, not 'inc'"),
                                          ("no tag after --stage1", "T1", None, ["--stage1"], r"--stage1.*expected one argument"),
                                          ("seed 0 of T2 offered for T1", "T2", None, ["--stage1", "T1"], "adapter 'vsp_k7_t2' where 'vsp_k7_t1' is required"),
                                          ("a stage-2 adapter (_s1) offered as seed 0", None, lambda e: e.update(adapter="vsp_k7_t1_s1"), ["--stage1", "T1"],
                                           "adapter 'vsp_k7_t1_s1' where 'vsp_k7_t1' is required"),
                                          ("a round-6 adapter as seed 0", None, lambda e: e.update(adapter="vsp_sft_r2"), ["--stage1", "T1"],
                                           "adapter 'vsp_sft_r2' where 'vsp_k7_t1' is required")):
            e = w.chal(T or "T1", [p])[0]
            if hook:
                hook(e)
            m = {"dev_cases": str(w.dev_path), "pre_registration": str(w.tree / C.PREREG_REL), "seed0": e}
            rc, so, se, dec, out = w.run(m, args=args)
            if rc != 2 or out.is_file() or "Traceback" in se:
                fail("STAGE1_REFUSE", f"{lab_}: exit {rc} (want 2), output written={out.is_file()}, {se.strip()[-100:]}")
            elif says_problem(se, says):
                fail("STAGE1_REFUSE", f"{lab_}: {says_problem(se, says)} {se.strip()[-100:]}")
        e = w.chal("T1", [p], ref=C.REF_K6)[0]
        rc, so, se, dec, out = w.run({"dev_cases": str(w.dev_path), "pre_registration": str(w.tree / C.PREREG_REL), "seed0": e}, args=["--stage1", "T1"])
        if rc != 2 or says_problem(se, "git.ref is not refs/heads/k7"):
            fail("STAGE1_REFUSE", f"a stage-1 file with git.ref refs/heads/k6: exit {rc} (want 2 saying git.ref), {se.strip()[-100:]}")
        e = w.chal("T1", [p])[0]
        rc, so, se, dec, out = w.run({"dev_cases": str(w.dev_path), "pre_registration": str(w.tree / C.PREREG_REL), "seed0": e}, args=["--stage1", "T1"],
                                     precreate="KEEP")
        if rc != 2 or says_problem(se, r"exists \(write-once\)"):
            fail("STAGE1_REFUSE", f"an existing stage-1 --out: exit {rc} (want 2 saying write-once), {se.strip()[-100:]}")
        e = w.chal("T1", [p])[0]
        rc, so, se, dec, out = w.run({"dev_cases": str(w.dev_path), "pre_registration": str(w.tree / "missing.md"), "seed0": e}, args=["--stage1", "T1"])
        if rc != 2 or says_problem(se, ["pre-registration must be exactly", r"missing\.md"]):
            fail("STAGE1_REFUSE", f"a stage-1 run without a pre-registration: exit {rc} (want 2 naming the pre-registration), {se.strip()[-100:]}")
        e = w.chal("T1", [p])[0]
        rc, so, se, dec, out = w.run({"dev_cases": str(w.dev_path), "pre_registration": str(w.tree / "scripts" / "imp_k7_gate.py"), "seed0": e}, args=["--stage1", "T1"])
        if rc != 2 or out.is_file() or says_problem(se, ["pre-registration must be exactly", r"scripts/imp_k7_gate\.py"]):
            fail("STAGE1_REFUSE", f"a stage-1 run whose pre-registration is another tracked, unmodified file: exit {rc} (want 2 naming the pre-registration), {se.strip()[-100:]}")
    guard("STAGE1", "stage 1", stage1)
    # ---------------------------------------------------------- refusals
    T2ok = lo(W, 0.86)
    refuse_case("REFUSE_ARM", "a fourth challenger T3", W, T2=T2ok, hook=lambda m: m["arms"].__setitem__("T3", W.chal("T2", T2ok)), says='arms must be a subset')
    refuse_case("REFUSE_ARM", "an off-list arm E10", W, hook=lambda m: m["arms"].__setitem__("E10", list(W.e9)), says='arms must be a subset')
    refuse_case("REFUSE_ARM", "an off-list arm F2", W, hook=lambda m: m["arms"].__setitem__("F2", list(W.inc)), says='arms must be a subset')
    refuse_case("REFUSE_ARM", "an arm 'Base' (wrong case)", W, hook=lambda m: m["arms"].__setitem__("Base", W.base), says='arms must be a subset')
    refuse_case("REFUSE_ARM", "INC missing", W, hook=lambda m: m["arms"].pop("INC"), says='arm inc missing')
    refuse_case("REFUSE_ARM", "base missing", W, hook=lambda m: m["arms"].pop("base"), says='arm base missing')
    refuse_case("REFUSE_ARM", "E9 missing", W, e9=False, says='arm e9 missing')
    refuse_case("REFUSE_ARM", "E9 with eight entries", W, hook=lambda m: m["arms"]["E9"].pop(), says='exactly 9 entries')
    refuse_case("REFUSE_ARM", "E9 with the base as a tenth entry", W, hook=lambda m: m["arms"]["E9"].append(W.base), says='exactly 9 entries')
    refuse_case("REFUSE_ARM", "INC with two entries", W, hook=lambda m: m["arms"]["INC"].pop(), says='exactly 3 entries')
    refuse_case("REFUSE_ARM", "T2 with two entries", W, T2=T2ok, hook=lambda m: m["arms"]["T2"].pop(), says='exactly 3 entries')
    refuse_case("REFUSE_ARM", "T2 holding T1's adapters", W, T2=T2ok, hook=lambda m: m["arms"].__setitem__("T2", W.chal("T1", T2ok)), says="adapter 'vsp_k7_t1' where 'vsp_k7_t2' is required")
    refuse_case("REFUSE_ARM", "T1 with its adapters reordered", W, T1=T2ok, hook=lambda m: m["arms"]["T1"].reverse(), says="adapter 'vsp_k7_t1_s2' where 'vsp_k7_t1' is required")
    refuse_case("REFUSE_ARM", "a non-blank base adapter", W, hook=lambda m: m["arms"]["base"].update(adapter="vsp_sft_r2"), says="adapter 'vsp_sft_r2' where '' is required")
    refuse_case("REFUSE_ARM", "E9 listing vsp_final_k4b_s2 in place of vsp_final_k4b", W,
                hook=lambda m: m["arms"]["E9"][6].update(adapter=C.REFUSED_ADAPTER), says="adapter vsp_final_k4b_s2 is refused")
    refuse_case("REFUSE_ARM", "INC in the wrong order", W, hook=lambda m: m["arms"]["INC"].reverse(), says="adapter 'vsp_sft_r2_s2' where 'vsp_sft_r2' is required")
    # forbidden inputs, by name and by sha
    d = W.dir / "named"
    d.mkdir(exist_ok=True)
    for nm, src in (("m1_test_cases.json", W.test_path), ("vsp_t_cases.json", W.test_path), ("m1_cases.json", W.full_path)):
        shutil.copy(src, d / nm)
        refuse_case("REFUSE_FORBIDDEN_NAME", f"dev_cases = {nm}", W, dev=d / nm, says=["names a forbidden set", re.escape(nm)])
    sub = d / "m1_test"
    sub.mkdir(exist_ok=True)
    shutil.copy(W.dev_path, sub / "dev_cases.json")
    refuse_case("REFUSE_FORBIDDEN_NAME", "dev_cases inside a directory named m1_test", W, dev=sub / "dev_cases.json",
                says=["names a forbidden set", r"m1_test/dev_cases\.json"])
    refuse_case("REFUSE_FORBIDDEN_NAME", "an entry result path that names m1_test", W,
                hook=lambda m: m["arms"]["base"].update(result=str(shutil.copy(m["arms"]["base"]["result"], d / "m1_test_result.json"))),
                says=["names a forbidden set", r"m1_test_result\.json"])
    refuse_case("REFUSE_FORBIDDEN_SHA", "dev_cases = the pinned TEST set under a neutral name (and the pin moved to it so only the content rule can refuse)", W,
                dev=W.test_path, pins_drop=lambda p: p.__setitem__(C.DEV_KEY, W.test_sha), says=r"forbidden set \(by content\)")
    refuse_case("REFUSE_FORBIDDEN_SHA", "dev_cases = the pinned full-M1 set under a neutral name (pin moved)", W, dev=W.full_path,
                pins_drop=lambda p: p.__setitem__(C.DEV_KEY, W.full_sha), says=r"forbidden set \(by content\)")
    refuse_case("REFUSE_PIN", "dev_cases is another file than the pinned dev set", W, pins_drop=lambda p: p.__setitem__(C.DEV_KEY, "0" * 64),
                says="not the pinned m1 dev file")
    refuse_case("REFUSE_PIN", "no dev pin at all", W, pins_drop=lambda p: p.pop(C.DEV_KEY), says="not the pinned m1 dev file")
    # round-6 files accepted only by pinned sha
    for tag in ("base", C.INC[0], C.ALL9[0], C.ALL9[8]):
        # the gate words the result and the provenance refusal alike ("a round-6 file of <tag> is not the pinned one"): the message fixes the tag, not which of the two files
        r6_says = f"round-6 file of {tag or 'base'} is not the pinned one"
        refuse_case("REFUSE_R6_RESULT_SHA", f"the pinned result sha of {tag} is another one", W, pins_drop=lambda p, tag=tag: p["round6_dev"][tag].update(result="0" * 64), says=r6_says)
        refuse_case("REFUSE_R6_PROV_SHA", f"the pinned provenance sha of {tag} is another one", W, pins_drop=lambda p, tag=tag: p["round6_dev"][tag].update(provenance="0" * 64), says=r6_says)
    refuse_case("REFUSE_R6_UNPINNED", "round6_dev has no entry for vsp_final_k4b_s1", W, pins_drop=lambda p: p["round6_dev"].pop("vsp_final_k4b_s1"),
                says="round6_dev has no entry for vsp_final_k4b_s1")
    refuse_case("REFUSE_R6_UNPINNED", "no round6_dev object", W, pins_drop=lambda p: p.pop("round6_dev"), says="has no round6_dev object")
    refuse_case("REFUSE_R6_UNPINNED", "an empty pins file", W, pins_drop=lambda p: p.clear(), says="has no round6_dev object")

    def dev_edited_in_place():
        """GAP (mutation test, 2026-12-03): the check "the dev cases file equals the pinned dev sha" survived. The provenance cases_file_sha256 of every entry is compared
        with the PIN, not with the opened file, so a dev file edited in place (same ids, valid JSON) with every pin intact is caught only by that check."""
        w = lab.world("devedit")
        orig = w.dev_path.read_bytes()
        try:
            obj = json.loads(orig.decode("utf-8"))
            obj["edited_in_place"] = True
            w.dev_path.write_text(json.dumps(obj), encoding="utf-8")
            if C.sha256_file(w.dev_path) == w.dev_sha:
                raise C.FixtureError("the edited dev file still has the pinned sha")
            rc, so, se, dec, out = w.run(w.manifest())   # w.run rewrites the pins from the ORIGINAL dev sha, the entries' provenance carry it too: every pin intact
            if rc != 2 or out.is_file() or "Traceback" in se or not se.strip():
                fail("REFUSE_DEV_EDITED", f"a dev_cases file edited in place with every pin intact: exit {rc} (want 2), output written={out.is_file()}, stderr {se.strip()[-100:]!r}")
            elif says_problem(se, "not the pinned m1 dev file"):
                fail("REFUSE_DEV_EDITED", f"a dev_cases file edited in place: {says_problem(se, 'not the pinned m1 dev file')} stderr {se.strip()[-100:]!r}")
        finally:
            w.dev_path.write_bytes(orig)
    guard("REFUSE_DEV_EDITED", "dev file edited in place", dev_edited_in_place)

    def edited_r6():
        w = lab.world("edit")
        orig = dict(w.pins()["round6_dev"]["vsp_final_k4b"])
        ent = w.r6["vsp_final_k4b"]
        saved = {k: Path(ent[k]).read_bytes() for k in ("result", "provenance")}
        try:
            edit_res(ent, lambda r: r["per_case"][0].update(p_vuln=0.5))   # the provenance result_sha256 follows: only the pin can notice
            w._snap = None   # the edit above is the tamper under test, not a leak
            rc, so, se, dec, out = w.run(w.manifest(), pins_drop=lambda p: p["round6_dev"].__setitem__("vsp_final_k4b", orig))
        finally:
            for k, b in saved.items():   # restore both files
                Path(ent[k]).write_bytes(b)
        if rc != 2 or out.is_file() or "Traceback" in se:
            fail("REFUSE_R6_EDITED", f"a round-6 result edited after it was pinned (provenance kept consistent): exit {rc} (want 2), stderr {se.strip()[-100:]!r}")
        elif says_problem(se, "round-6 file of vsp_final_k4b is not the pinned one"):
            fail("REFUSE_R6_EDITED", f"a round-6 result edited after it was pinned: {says_problem(se, 'round-6 file of vsp_final_k4b is not the pinned one')} stderr {se.strip()[-100:]!r}")
    guard("REFUSE_R6_EDITED", "edited round-6 file", edited_r6)
    # new files: ref, dirty, run id, model, scorer

    def new_file_refusals():
        for code, desc, kw, says in (("REFUSE_NEW_REF", "a T2 file with git.ref refs/heads/k6", {"ref": C.REF_K6}, "git.ref is not refs/heads/k7"),
                                     ("REFUSE_NEW_REF", "a T2 file with git.ref refs/heads/main", {"ref": "refs/heads/main"}, "git.ref is not refs/heads/k7"),
                                     ("REFUSE_NEW_REF", "a T2 file with git.ref refs/heads/k7x", {"ref": "refs/heads/k7x"}, "git.ref is not refs/heads/k7"),
                                     ("REFUSE_NEW_DIRTY", "a T2 file from a dirty tree", {"dirty": True}, "git.dirty is not false"),
                                     ("REFUSE_NEW_MODEL", "a T2 file scored with another model", {"model": "Qwen/Qwen3.8-14B"}, "provenance model is not qwen/qwen3.8-27b"),
                                     ("REFUSE_NEW_SCORER", "a T2 file scored zero-shot", {"scorer": "zeroshot"}, "inputs.scorer is not selective")):
            ents = W.chal("T2", T2ok, **kw)
            m = W.manifest(T2=ents)
            rc, so, se, dec, out = W.run(m)
            if rc != 2 or out.is_file() or "Traceback" in se or not se.strip():
                fail(code, f"{desc}: exit {rc} (want 2), output written={out.is_file()}, stderr {se.strip()[-100:]!r}")
            elif says_problem(se, says):
                fail(code, f"{desc}: {says_problem(se, says)} stderr {se.strip()[-120:]!r}")
        ents = W.chal("T2", T2ok)
        for code, desc, hook, says in (("REFUSE_NEW_RUNID", "the entry run_id differs from the provenance ci.run_id", lambda m: m["arms"]["T2"][1].update(run_id="1"), "run_id differs from the provenance ci.run_id"),
                                 ("REFUSE_NEW_RUNID", "an int run_id in both the entry and the provenance (not a string)",
                                  lambda m: (m["arms"]["T2"][0].update(run_id=300001), edit_prov(m["arms"]["T2"][0], lambda p: p["ci"].update(run_id=300001))), "run_id differs from the provenance ci.run_id"),
                                 ("REFUSE_NEW_DIRTY", "git.dirty missing from the provenance", lambda m: edit_prov(m["arms"]["T2"][0], lambda p: p["git"].pop("dirty")), "git.dirty is not false"),
                                 ("REFUSE_NEW_DIRTY", "git.dirty is 0 (falsy, but not False)", lambda m: edit_prov(m["arms"]["T2"][0], lambda p: p["git"].update(dirty=0)), "git.dirty is not false"),
                                 ("REFUSE_NEW_DIRTY", "git.dirty is null", lambda m: edit_prov(m["arms"]["T2"][0], lambda p: p["git"].update(dirty=None)), "git.dirty is not false"),
                                 ("REFUSE_NEW_ADAPTER", "the provenance adapter differs from the manifest adapter",
                                  lambda m: edit_prov(m["arms"]["T2"][2], lambda p: p["inputs"].update(adapter="vsp_k7_t1_s2")), "provenance adapter differs from the manifest adapter"),
                                 ("REFUSE_NEW_SHA", "a T2 result edited after its provenance",
                                  lambda m: Path(m["arms"]["T2"][0]["result"]).write_text(Path(m["arms"]["T2"][0]["result"]).read_text() + " "), "result_sha256 does not match the result file"),
                                 ("REFUSE_NEW_CASES", "a T2 provenance with another cases_file_sha256",
                                  lambda m: edit_prov(m["arms"]["T2"][0], lambda p: p.update(cases_file_sha256=W.test_sha)), "cases_file_sha256 is not the pinned m1 dev sha"),
                                 ("REFUSE_NEW_COVER", "a T2 result with a row missing", lambda m: edit_res(m["arms"]["T2"][0], lambda r: r["per_case"].pop()), "per_case does not cover the dev rows exactly"),
                                 ("REFUSE_NEW_DUP", "a T2 result with a duplicated row", lambda m: edit_res(m["arms"]["T2"][0], lambda r: r["per_case"].append(dict(r["per_case"][0]))), "appears twice"),
                                 ("REFUSE_NEW_NAN", "a T2 result with a NaN p_vuln", lambda m: edit_res(m["arms"]["T2"][0], lambda r: r["per_case"][3].update(p_vuln=float("nan"))), "non-finite or non-numeric p_vuln")):
            ents = W.chal("T2", T2ok)
            m = W.manifest(T2=ents, hook=hook)
            rc, so, se, dec, out = W.run(m)
            if rc != 2 or out.is_file() or "Traceback" in se:
                fail(code, f"{desc}: exit {rc} (want 2), output written={out.is_file()}, stderr {se.strip()[-100:]!r}")
            elif says_problem(se, says):
                fail(code, f"{desc}: {says_problem(se, says)} stderr {se.strip()[-120:]!r}")
    guard("REFUSE_NEW", "new-file refusals", new_file_refusals)
    # (a path other than the pinned one is refused for its path before existence is looked at, so this one says "must be exactly"; the deleted-file case below reaches "does not exist")
    refuse_case("REFUSE_PREREG", "the pre-registration file does not exist", W, prereg=W.tree / "nope" / "PREREG.md", says=["pre-registration must be exactly", "nope"])
    # F2: exactly the pinned pre-registration path; another tracked, unmodified file is not a pre-registration.
    # Wf is a FRESH world: refuse hooks above edit the manifest's entry dicts in place, and those are shared with W's arms (a refusal there could come from a leaked edit).
    Wf = lab.world("k7fix")
    refuse_case("REFUSE_PREREG_PATH", "a tracked, unmodified file that is not the R7 pre-registration (the gate script itself)", Wf, prereg=Wf.tree / "scripts" / "imp_k7_gate.py",
                says=["pre-registration must be exactly", r"scripts/imp_k7_gate\.py"])
    refuse_case("REFUSE_PREREG_PATH", "a tracked, unmodified file that is not the R7 pre-registration (the round-6 decision)", Wf, prereg=Wf.tree / "results" / "k6" / "gate_decision.json",
                says=["pre-registration must be exactly", r"results/k6/gate_decision\.json"])

    def prereg_deleted():
        """the pinned path itself, tracked in HEAD, deleted from the working tree: the one input that reaches the "does not exist" refusal."""
        w = lab.world("prereg4")
        f = w.tree / C.PREREG_REL
        keep = f.read_bytes()
        try:
            f.unlink()
            rc, so, se, dec, out = w.run(w.manifest())
        finally:
            f.write_bytes(keep)   # restore the tamper
        if rc != 2 or out.is_file() or "Traceback" in se or says_problem(se, r"pre-registration .*does not exist"):
            fail("REFUSE_PREREG", f"the pinned pre-registration deleted from the working tree: exit {rc} (want 2 saying it does not exist), output written={out.is_file()}, stderr {se.strip()[-120:]!r}")
        rc, so, se, dec, out = w.run(w.manifest())
        if rc != 0:
            fail("REFUSE_PREREG", f"after restoring the pre-registration the same manifest is refused (exit {rc}): {se.strip()[-100:]!r}")
    guard("REFUSE_PREREG", "pre-registration deleted", prereg_deleted)

    def prereg_spelled():
        w = lab.world("prereg3")
        rc, so, se, dec, out = w.run(w.manifest(prereg=w.tree / "acceptance" / "improve" / ".." / "improve" / Path(C.PREREG_REL).name))
        if rc != 0:
            fail("PREREG_PATH_OK", f"the pre-registration spelled with a dot-dot component (same file) is refused (exit {rc}): {se.strip()[-100:]}")
    guard("PREREG_PATH_OK", "the pre-registration path, another spelling", prereg_spelled)

    # F1: a carrier adapter sha256 must be bound in the decision
    def sha_refusals():
        t2 = lo(Wf, 0.86)
        for k in range(3):
            refuse_case("REFUSE_SHA", f"a T2 carrier whose seed-{k} provenance has no adapter_sha256", Wf, T2=t2,
                        hook=lambda m, k=k: edit_prov(m["arms"]["T2"][k], lambda p: p["inputs"].pop("adapter_sha256")),
                        says=r"malformed for " + C.CHALLENGERS["T2"][k] + r" \(m1dev provenance")
        for desc, val in (("a short string", "abc123"), ("63 hex digits", "a" * 63), ("65 hex digits", "a" * 65), ("upper-case hex", "A" * 64), ("an integer", 123),
                          ("null", None), ("an empty string", ""), ("a list", ["a" * 64])):
            refuse_case("REFUSE_SHA", f"a T2 carrier whose seed-1 adapter_sha256 is {desc}", Wf, T2=t2,
                        hook=lambda m, val=val: edit_prov(m["arms"]["T2"][1], lambda p: p["inputs"].update(adapter_sha256=val)),
                        says=r"malformed for vsp_k7_t2_s1 \(m1dev provenance")
        refuse_case("REFUSE_SHA", "an INC carrier and k7_pins.json has no adapters object", Wf, pins_drop=lambda p: p.pop("adapters"),
                    says=r"malformed for vsp_sft_r2, vsp_sft_r2_s1, vsp_sft_r2_s2 \(k7_pins\.json adapters\)")
        refuse_case("REFUSE_SHA", "an INC carrier and k7_pins.json lacks vsp_sft_r2_s1", Wf, pins_drop=lambda p: p["adapters"].pop("vsp_sft_r2_s1"),
                    says=r"malformed for vsp_sft_r2_s1 \(k7_pins\.json adapters\)")
        refuse_case("REFUSE_SHA", "an INC carrier and the pin of vsp_sft_r2 is not a sha256", Wf, pins_drop=lambda p: p["adapters"].update(vsp_sft_r2="xyz"),
                    says=r"malformed for vsp_sft_r2 \(k7_pins\.json adapters\)")
        w9 = lab.world("e9sha", e9_t=0.88)
        refuse_case("REFUSE_SHA", "an E9 carrier and k7_pins.json lacks vsp_final_k4b_s2_r2", w9, pins_drop=lambda p: p["adapters"].pop("vsp_final_k4b_s2_r2"),
                    says=r"malformed for vsp_final_k4b_s2_r2 \(k7_pins\.json adapters\)")
        refuse_case("REFUSE_SHA", "an E9 carrier and the pin of vsp_sft_r1 is null", w9, pins_drop=lambda p: p["adapters"].update(vsp_sft_r1=None),
                    says=r"malformed for vsp_sft_r1 \(k7_pins\.json adapters\)")
        # no state leaked out of the refusals above: the unedited manifests of both worlds are still decided
        baseline("BASELINE_SHA", "Wf after the REFUSE_SHA cases", Wf)
        baseline("BASELINE_SHA", "w9 (E9 carrier) after the REFUSE_SHA cases", w9)
        # a challenger that is NOT the carrier needs no adapter sha256: the incumbent stays, and the decision still carries the three F2 pins
        decide_case("SHA_NONCARRIER", "a weak T2 without adapter_sha256 is not the carrier: the INC decision is written", Wf, T2=lo(Wf, 0.69), expect=("INC", "INCUMBENT"),
                    hook=lambda m: [edit_prov(e, lambda p: p["inputs"].pop("adapter_sha256")) for e in m["arms"]["T2"]])
    guard("REFUSE_SHA", "carrier adapter sha256", sha_refusals)

    def untracked_prereg():
        w = lab.world("prereg2")
        K.git(w.tree, "rm", "-q", "--cached", C.PREREG_REL)
        K.git(w.tree, "commit", "-q", "-m", "untrack the pre-registration")
        m = w.manifest()
        rc, so, se, dec, out = w.run(m)
        if rc != 2 or out.is_file() or says_problem(se, "not tracked by git"):
            fail("REFUSE_PREREG", f"a pre-registration that exists but is not tracked by git: exit {rc} (want 2 saying it is not tracked), stderr {se.strip()[-100:]!r}")
        K.git(w.tree, "add", C.PREREG_REL)
        K.git(w.tree, "commit", "-q", "-m", "track it again")
        rc, so, se, dec, out = w.run(w.manifest())
        if rc != 0:
            fail("REFUSE_PREREG", f"after tracking it again the same manifest is refused (exit {rc}): {se.strip()[-100:]}")
    guard("REFUSE_PREREG", "untracked pre-registration", untracked_prereg)
    refuse_case("REFUSE_EXISTING_OUT", "an existing --out is refused and left untouched", W, precreate="KEEP", says=r"exists \(write-once\)")
    # the refusals above must have left W's arms exactly as built: the unedited W manifest is still decided, and equals the checker's own reference
    baseline("BASELINE_W", "W after every refusal case", W)
    # ---------------------------------------------------------- R5: the run-id ledger (ci_runs); a fresh world, every refusal for its own message, a baseline after
    Wl = lab.world("k7led")

    def led(fn):
        """a hook editing the rows of the manifest's ledger (the manifest holds its own deep copy)."""
        return lambda m: fn(m["ci_runs"])

    def row_of(rows, tag):
        return next(r for r in rows if r["tag"] == tag)

    def extra_row(**kw):
        return led(lambda rows: rows.append({"run_id": "99001", "tag": "vsp_sft_r2", "set": "m1dev", "status": "registered", **kw}))

    def swap_tags(rows):
        a, b = row_of(rows, "vsp_sft_r2"), row_of(rows, "vsp_sft_r2_s1")
        a["tag"], b["tag"] = b["tag"], a["tag"]

    def defect(rows):
        row_of(rows, "vsp_sft_r2_s1").update(status="defect", evidence="the run crashed after scoring")
    for desc, hook, says in (
            ("no ci_runs at all", lambda m: m.pop("ci_runs"), "manifest needs ci_runs"),
            ("ci_runs is not a list", lambda m: m.update(ci_runs={"run_id": "1"}), "manifest needs ci_runs"),
            ("the run of INC seed 1 is absent from the ledger", led(lambda r: r.remove(row_of(r, "vsp_sft_r2_s1"))), r"run \d+ of vsp_sft_r2_s1 is not registered"),
            ("the run of the base is absent from the ledger", led(lambda r: r.remove(row_of(r, ""))), r"run \d+ of base is not registered"),
            ("an empty ledger", led(lambda r: r.clear()), "is not registered in ci_runs"),
            ("the INC run is in the ledger only as a defect (evidence given)", led(defect), r"run \d+ of vsp_sft_r2_s1 is not registered"),
            ("two registered rows for vsp_sft_r2", extra_row(), "two registered rows for tag 'vsp_sft_r2'"),
            ("two registered rows for the base", extra_row(tag=""), "two registered rows for tag ''"),
            ("a defect row without an evidence key", extra_row(status="defect"), "defect row for run 99001 has no evidence"),
            ("a defect row with empty evidence", extra_row(status="defect", evidence=""), "defect row for run 99001 has no evidence"),
            ("a defect row with blank evidence", extra_row(status="defect", evidence="  "), "defect row for run 99001 has no evidence"),
            ("a defect row whose evidence is not a string", extra_row(status="defect", evidence=5), "evidence is not a string"),
            ("a registered row under another tag (a tag nobody scored)", led(lambda r: row_of(r, "vsp_sft_r2").update(tag="vsp_sft_zz")), "tag mismatch"),
            ("the tags of two registered runs swapped (each tag still has one registered row)", led(swap_tags), "tag mismatch"),
            ("a ledger row of set m1test in the dev gate", extra_row(set="m1test", tag="vsp_sft_zz"), "set is not m1dev"),
            ("a ledger row with another status", extra_row(status="ok", tag="vsp_sft_zz"), "status is not registered or defect"),
            ("a ledger row with an extra key", extra_row(note="x", tag="vsp_sft_zz"), "must be {run_id"),
            ("a ledger row whose run_id is an int", extra_row(run_id=99001, tag="vsp_sft_zz"), "no run_id string"),
            ("a ledger row whose tag is null", extra_row(tag=None), "tag is not a string"),
            ("a run_id listed twice", led(lambda r: r.append(dict(r[0]))), "more than once"),
            ("an entry run_id differs from the pinned round-6 provenance ci.run_id (the ledger follows the entry)",
             lambda m: (m["arms"]["INC"][0].update(run_id="123"), row_of(m["ci_runs"], "vsp_sft_r2").update(run_id="123")), "run_id differs from the provenance ci.run_id")):
        refuse_case("REFUSE_LEDGER", desc, Wl, hook=hook, says=says)
    decide_case("LEDGER_DEFECT_OK", "a defect row WITH evidence next to the registered row of its tag is accepted; the decision records the ledger verbatim", Wl,
                expect=("INC", "INCUMBENT"), hook=extra_row(status="defect", evidence="OOM at step 40, no result file"))
    decide_case("LEDGER_T2", "a T2 arm: its three runs are registered (m1dev) and recorded", Wl, T2=lo(Wl, 0.86), expect=("T2", "SCREEN-80"))
    refuse_case("REFUSE_LEDGER", "a T2 arm whose seed-1 run is not in the ledger", Wl, T2=lo(Wl, 0.86), hook=led(lambda r: r.remove(row_of(r, "vsp_k7_t2_s1"))),
                says=r"run \d+ of vsp_k7_t2_s1 is not registered")
    baseline("BASELINE_LEDGER", "Wl after the ledger refusals", Wl)

    # ---------------------------------------------------------- R4a: a committed stage-1 CONTINUE obliges the T2 arm
    def stage1_put(name, text, commit=True):
        w = lab.world(name)
        K.put(w.tree / "results/k7/stage1_T2.json", text)
        if commit:
            K.commit_all(w.tree, "stage-1 file")
        return w
    CONT_TXT, STOP_TXT = json.dumps({"decision": "CONTINUE", "tag": "T2", "seed0_auroc": 0.74}), json.dumps({"decision": "STOP", "tag": "T2", "seed0_auroc": 0.70})

    def stage1_obligation():
        w = stage1_put("s1cont", CONT_TXT)
        refuse_case("REFUSE_STAGE1_OPEN", "stage1_T2.json is committed with CONTINUE and the manifest has no T2 arm", w, says="three-entry t2")
        refuse_case("REFUSE_STAGE1_OPEN", "the same, with the INC and E9 arms complete", w, e9=True, says="stage1_t2.json is committed with decision continue")
        decide_case("STAGE1_OPEN_OK", "stage1_T2.json committed with CONTINUE and a three-entry T2 arm: decided", w, T2=lo(w, 0.86), expect=("T2", "SCREEN-80"))
        refuse_case("REFUSE_STAGE1_OPEN", "CONTINUE committed and a T2 arm with two entries", w, T2=lo(w, 0.86), hook=lambda m: m["arms"]["T2"].pop(), says="exactly 3 entries")
        w2 = stage1_put("s1stop", STOP_TXT)
        decide_case("STAGE1_STOP_OK", "stage1_T2.json committed with STOP obliges nothing: no T2 arm, the incumbent", w2, expect=("INC", "INCUMBENT"))
        w3 = stage1_put("s1untracked", CONT_TXT, commit=False)
        decide_case("STAGE1_UNCOMMITTED_OK", "a CONTINUE file that is NOT committed obliges nothing (the order rule of ci_plan refuses the stage-2 plans)", w3, expect=("INC", "INCUMBENT"))

        def edited(name, head_text, work_text):
            we = stage1_put(name, head_text)
            f = we.tree / "results/k7/stage1_T2.json"
            try:
                K.put(f, work_text)
                refuse_case("REFUSE_STAGE1_EDIT", f"stage1_T2.json committed as {head_text[:24]}... and edited in the working tree to {work_text[:24]}...", we, says="differs from head")
                f.unlink()
                refuse_case("REFUSE_STAGE1_EDIT", "stage1_T2.json committed with CONTINUE and deleted from the working tree", we, says="differs from head")
            finally:
                K.put(f, head_text)
            return we
        edited("s1edit", CONT_TXT, STOP_TXT)
        edited("s1edit2", STOP_TXT, CONT_TXT)
        # R6: a committed stage-1 file that cannot be read as a decision is a refusal, not "no CONTINUE"
        for name, txt in (("s1bad1", "{not json"), ("s1bad2", "[]"), ("s1bad3", "{}"), ("s1bad4", json.dumps({"decision": "MAYBE"})), ("s1bad5", json.dumps({"decision": "continue"})),
                          ("s1bad6", ""), ("s1bad7", json.dumps({"decision": ["CONTINUE"]}))):
            refuse_case("REFUSE_STAGE1_MALFORMED", f"stage1_T2.json committed but unreadable as a decision ({txt[:24]!r})", stage1_put(name, txt), says="not a valid stage-1 decision")
    guard("REFUSE_STAGE1_OPEN", "stage-1 completeness", stage1_obligation)

    # ---------------------------------------------------------- R4b: on the real pinned dev file --out is required (no statistics without a written decision)
    def real_dev():
        real = ROOT / C.DEV_KEY
        if not real.is_file() or C.sha256_file(real) != REAL_DEV:
            raise C.FixtureError(f"{real} is not the real pinned M1-dev file ({REAL_DEV[:12]}...): the real-file --out cases cannot run")
        w = lab.world("realdev")
        pin_real = lambda p: p.__setitem__(C.DEV_KEY, REAL_DEV)  # noqa: E731

        def go(desc, m, no_out, args=None):
            return desc, w.run(m, args=args, pins_drop=pin_real, no_out=no_out, out=w.tree / (STAGE1_OUT if args else GATE_OUT))
        for desc, m, args in (("a decision manifest", w.manifest(dev=real), None),
                              ("a stage-1 manifest", {"dev_cases": str(real), "pre_registration": str(w.tree / C.PREREG_REL), "seed0": w.chal("T2", [K.model_scores(w.cases, 0.8, 7)])[0]}, ["--stage1", "T2"])):
            _, (rc, so, se, dec, out) = go(desc, m, True, args)
            if rc != 2 or so.strip() or out.is_file() or "Traceback" in se or says_problem(se, "--out is required"):
                fail("REFUSE_REAL_NOOUT", f"{desc} on the real dev file without --out: exit {rc} (want 2), stdout {so.strip()[:80]!r} (want none), output={out.is_file()}, "
                                          f"{says_problem(se, '--out is required') or ''} stderr {se.strip()[-120:]!r}")
            _, (rc, so, se, dec, out) = go(desc, m, False, args)
            if rc != 2 or so.strip() or "--out is required" in se.lower() or "Traceback" in se or not se.strip():
                fail("REAL_OUT_OK", f"{desc} on the real dev file WITH --out must pass the --out rule (then it is refused for the fixture's own provenance): exit {rc}, "
                                    f"stdout {so.strip()[:80]!r}, stderr {se.strip()[-120:]!r}")
            elif says_problem(se, "cases_file_sha256 is not the pinned m1 dev sha"):
                fail("REAL_OUT_OK", f"{desc}: {says_problem(se, 'cases_file_sha256 is not the pinned m1 dev sha')} (nothing real may be scored here) stderr {se.strip()[-120:]!r}")
    guard("REFUSE_REAL_NOOUT", "real dev file needs --out", real_dev)

    # ---------------------------------------------------------- R7: on the real pinned dev file --out is EXACTLY the canonical path (before any result is read, nothing printed)
    def real_canonical():
        real = ROOT / C.DEV_KEY
        if not real.is_file() or C.sha256_file(real) != REAL_DEV:
            raise C.FixtureError(f"{real} is not the real pinned M1-dev file ({REAL_DEV[:12]}...): the canonical --out cases cannot run")
        w = lab.world("realcanon")
        pin_real = lambda p: p.__setitem__(C.DEV_KEY, REAL_DEV)  # noqa: E731
        nores = str(w.dir / "no_such_result.json")   # every result path is absent: a refusal that names the --out rule proves it came BEFORE any result was read
        w.dir.mkdir(parents=True, exist_ok=True)
        dec_m = w.manifest(dev=real, hook=lambda m: m["arms"]["base"].update(result=nores))
        st_m = {"dev_cases": str(real), "pre_registration": str(w.tree / C.PREREG_REL), "seed0": {"result": nores, "provenance": nores + ".prov", "adapter": "vsp_k7_t2", "run_id": "1"}}
        T = w.tree
        for what, m, args, canon, wrong in (
                ("the decision", dec_m, None, GATE_OUT, ("elsewhere.json", "gate_decision.json", GATE_OUT + ".bak", "results/k7/other.json", STAGE1_OUT, "results/k7/../gate_decision.json",
                                                         str(T / "results/k7/other.json"), str(w.dir / "decision.json"), "/tmp/k7_canon_decision.json")),
                ("stage 1", st_m, ["--stage1", "T2"], STAGE1_OUT, ("elsewhere.json", "stage1_T2.json", STAGE1_OUT + ".bak", GATE_OUT, "results/k7/stage1_T1.json",
                                                                 str(T / "results/k7/other.json"), str(w.dir / "stage1.json"), "/tmp/k7_canon_stage1.json"))):
            for bad in wrong:
                target = Path(bad) if Path(bad).is_absolute() else T / bad
                rc, so, se, dec, out = w.run(m, args=args, pins_drop=pin_real, out=target, out_arg=bad)
                if rc != 2 or so.strip() or target.exists() or "Traceback" in se or says_problem(se, "must be exactly " + re.escape(canon.lower())):
                    fail("REFUSE_REAL_CANON", f"{what} on the real dev file with --out {bad}: exit {rc} (want 2), stdout {so.strip()[:60]!r} (want none), written={target.exists()}, "
                                              f"{says_problem(se, 'must be exactly ' + re.escape(canon.lower())) or ''} stderr {se.strip()[-120:]!r}")
            for good in (canon, str(T / canon)):
                rc, so, se, dec, out = w.run(m, args=args, pins_drop=pin_real, out=T / canon, out_arg=good)
                if rc != 2 or so.strip() or "must be exactly" in se.lower() or "--out is required" in se.lower() or "Traceback" in se or not se.strip() or (T / canon).exists():
                    fail("REAL_CANON_OK", f"{what} on the real dev file with the canonical --out {good} must pass the --out rule (then it is refused: every result path is absent): "
                                          f"exit {rc}, stdout {so.strip()[:60]!r}, stderr {se.strip()[-120:]!r}")
    guard("REFUSE_REAL_CANON", "real dev file needs the canonical --out", real_canonical)

    def synthetic_no_out():
        w = lab.world("k7noout")
        rc, so, se, dec, out = w.run(w.manifest(), no_out=True)
        if rc != 0 or "carrier" not in so or out.is_file():
            fail("SYNTH_NOOUT_OK", f"a synthetic fixture without --out: exit {rc} (want 0, a printed decision line, no file), stdout {so.strip()[:80]!r}, stderr {se.strip()[-100:]!r}")
    guard("SYNTH_NOOUT_OK", "synthetic fixture without --out", synthetic_no_out)

    # ---------------------------------------------------------- T1 void (the pre-registered void rule, applied 2026-12-03)
    # CURRENT_PLAN.md: "If fewer than 300 pairs survive, T1 is void". With results/vsp_sft_k7t_void.json COMMITTED, no T1 arm and no T1 stage-1 file is accepted;
    # the evidence is read from HEAD, so deleting or editing the working copy changes nothing. T2 still works.
    def t1_void():
        wv = lab.world("void", void=True)
        pv = K.model_scores(wv.cases, 0.80, 7)

        def refused_void(desc, m, args=None):
            rc, so, se, dec, out = wv.run(m, args=args)
            if rc != 2 or out.is_file() or "Traceback" in se or "void" not in se.lower():
                fail("REFUSE_T1_VOID", f"{desc}: exit {rc} (want 2 with 'void' in the message), output written={out.is_file()}, stderr {se.strip()[-120:]!r}")

        def stage1_m(T):
            return {"dev_cases": str(wv.dev_path), "pre_registration": str(wv.tree / C.PREREG_REL), "seed0": wv.chal(T, [pv])[0]}
        refused_void("a T1 arm with the void file committed", wv.manifest(T1=wv.chal("T1", fam_overall(wv, 0.86, seed0=11))))
        refused_void("a T1 arm next to a T2 arm", wv.manifest(T1=wv.chal("T1", fam_overall(wv, 0.86, seed0=11)), T2=wv.chal("T2", fam_overall(wv, 0.84, seed0=51))))
        refused_void("--stage1 T1", stage1_m("T1"), ["--stage1", "T1"])
        decide_case("T1_VOID_T2_OK", "T2 alone still decides when the void file is committed", wv, T2=lo(wv, 0.86), expect=("T2", "SCREEN-80"))
        rc, so, se, dec, out = wv.run(stage1_m("T2"), args=["--stage1", "T2"])
        if rc != 0 or not isinstance(dec, dict) or dec.get("decision") != "CONTINUE":
            fail("T1_VOID_T2_OK", f"--stage1 T2 with the void file committed: exit {rc}, decision {dec!r} ({se.strip()[-100:]})")
        vf = wv.tree / "results/vsp_sft_k7t_void.json"
        keep = vf.read_bytes()
        try:
            vf.write_text(json.dumps({"void": False, "added_pairs": 400}), encoding="utf-8")   # edited in the working tree only: HEAD still says void
            refused_void("a T1 arm after the working copy of the void file was edited to void:false", wv.manifest(T1=wv.chal("T1", fam_overall(wv, 0.86, seed0=11))))
            vf.unlink()
            refused_void("a T1 arm after the working copy of the void file was deleted", wv.manifest(T1=wv.chal("T1", fam_overall(wv, 0.86, seed0=11))))
            refused_void("--stage1 T1 after the working copy was deleted", stage1_m("T1"), ["--stage1", "T1"])
        finally:
            vf.write_bytes(keep)   # restore the tamper
    guard("REFUSE_T1_VOID", "T1 void", t1_void)
    # ---------------------------------------------------------- the incumbent check
    guard("INCUMBENT_CHECK", "fixture incumbent check", lambda: incumbent_fixture(lab, fail))
    guard("INCUMBENT_REAL", "real incumbent check", lambda: incumbent_real(gate, fail))
    return F


def edit_prov(e, fn):
    p = json.loads(Path(e["provenance"]).read_text())
    fn(p)
    Path(e["provenance"]).write_text(json.dumps(p), encoding="utf-8")


def edit_res(e, fn):
    r = json.loads(Path(e["result"]).read_text())
    fn(r)
    Path(e["result"]).write_text(json.dumps(r), encoding="utf-8")
    edit_prov(e, lambda p: p.update(result_sha256=C.sha256_file(e["result"])))


def incumbent_fixture(lab, fail):
    """--incumbent-check opens only the base and the three F2 files: a tree holding nothing else (no F1, no F3, no E9 inputs) must still print the line."""
    w = World(lab, "incumb")
    t = lab.dir("incumbtree")
    tree = t / "tree"
    files = {"scripts/imp_k7_gate.py": lab.gate}
    if lab.ens is not None:
        files["scripts/imp_k7_ensemble.py"] = lab.ens
    C.make_tree(tree, files, extra={"results/k6/gate_decision.json": w.dec6})
    shutil.copy(w.dev_path, tree / "results/m1_dev_cases.json")
    rows = {"base": w.r6["base"], **{t_: w.r6[t_] for t_ in C.INC}}
    for tag, e in rows.items():
        stem = "qwen3.8-27b" if tag == "base" else tag
        shutil.copy(e["result"], tree / f"results/ci_ev_{stem}_m1dev.json")
        shutil.copy(e["provenance"], tree / f"results/ci_ev_{stem}_m1dev.json.provenance.json")
    pins = w.pins()
    pins["round6_dev"] = {t_: pins["round6_dev"][t_] for t_ in rows}
    K.write_json(tree / C.PINS_REL, pins)
    before = sorted(str(p.relative_to(tree)) for p in tree.rglob("*") if ".git" not in p.parts)
    rc, so, se = C.run_script(tree / "scripts/imp_k7_gate.py", ["--incumbent-check"], tree)
    after = sorted(str(p.relative_to(tree)) for p in tree.rglob("*") if ".git" not in p.parts)
    st = C.fam_stats(w.cases, w.inc_ps)
    want = re.compile(rf"INC mean {st['S']:.4f}.*base {C.auroc(*C.arr(w.cases, w.base_p)):.4f}.*length {C.length_eff(w.cases):.4f}")
    lines = [ln for ln in so.splitlines() if ln.strip()]
    if rc != 0 or len(lines) != 1 or not want.search(lines[0]):
        fail("INCUMBENT_CHECK", f"--incumbent-check on a tree holding only the base and the three F2 files: exit {rc}, stdout {so.strip()[:160]!r}, "
                                f"want one line matching {want.pattern!r} ({se.strip()[-100:]})")
    if before != after:
        fail("INCUMBENT_CHECK", f"--incumbent-check created or removed files: {sorted(set(after) ^ set(before))}")
    if re.search(r"E9|T1|T2|challenger", so):
        fail("INCUMBENT_CHECK", "--incumbent-check printed something about E9 or a challenger")
    # GAP (mutation test, 2026-12-03): "--incumbent-check without the pinned-sha test of an F2 file" survived, because the case below edits the result only and the
    # provenance result_sha256 refuses it. Edit an F2 result AND rewrite its provenance result_sha256 to match (edit_res): only the k7_pins sha can notice.
    for tag in C.INC:
        res = tree / f"results/ci_ev_{tag}_m1dev.json"
        ent = {"result": str(res), "provenance": str(res) + ".provenance.json"}
        keep = (res.read_bytes(), Path(ent["provenance"]).read_bytes())
        edit_res(ent, lambda r: r["per_case"][0].update(p_vuln=0.123456))
        prov = json.loads(Path(ent["provenance"]).read_text())
        if prov.get("result_sha256") != C.sha256_file(res) or res.read_bytes() == keep[0]:
            fail("FIXTURE", f"the edited {tag} result does not carry a consistent provenance result_sha256")
        rc, so, se = C.run_script(tree / "scripts/imp_k7_gate.py", ["--incumbent-check"], tree)
        if rc != 2 or so.strip():
            fail("INCUMBENT_CHECK", f"--incumbent-check accepted an F2 result ({tag}) edited together with its provenance result_sha256 (only the pinned sha256 can refuse it): "
                                    f"exit {rc} (want 2), stdout {so.strip()[:100]!r}")
        res.write_bytes(keep[0])
        Path(ent["provenance"]).write_bytes(keep[1])
    # a tampered pinned file is refused even here
    p = tree / "results/ci_ev_vsp_sft_r2_m1dev.json"
    p.write_text(p.read_text() + " ")
    rc, so, se = C.run_script(tree / "scripts/imp_k7_gate.py", ["--incumbent-check"], tree)
    if rc != 2:
        fail("INCUMBENT_CHECK", f"--incumbent-check accepted an F2 result whose sha256 is not the pinned one (exit {rc}, want 2)")


def incumbent_real(gate, fail):
    """the real files: the committed round-6 numbers, and nothing else computed or written (C3)."""
    if str(Path(gate).resolve()) != str((ROOT / "scripts/imp_k7_gate.py").resolve()):
        return
    st = subprocess.run(["git", "status", "--porcelain"], cwd=str(ROOT), capture_output=True, text=True).stdout
    rc, so, se = C.run_script(gate, ["--incumbent-check"], ROOT)
    st2 = subprocess.run(["git", "status", "--porcelain"], cwd=str(ROOT), capture_output=True, text=True).stdout
    lines = [ln for ln in so.splitlines() if ln.strip()]
    if rc != 0 or len(lines) != 1 or not re.search(r"INC mean 0[.]7031.*base 0[.]6036.*length 0[.]5434", lines[0]):
        fail("INCUMBENT_REAL", f"--incumbent-check on the real round-6 files: exit {rc}, stdout {so.strip()[:160]!r}, want 'INC mean 0.7031 ... base 0.6036 ... length 0.5434' on one line")
    if st != st2:
        fail("INCUMBENT_REAL", "--incumbent-check changed the working tree")
    if re.search(r"E9|T1|T2", so):
        fail("INCUMBENT_REAL", "--incumbent-check printed something about E9 or a challenger")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--gate", default=str(C.scripts_dir() / "imp_k7_gate.py"))
    ap.add_argument("--only", default=None)
    a = ap.parse_args(argv)
    if not Path(a.gate).is_file():
        F = [("FILE", f"{a.gate} does not exist (not built yet)")]
    else:
        try:
            F = suite(a.gate, Path(a.gate).parent, a.only)
        except Exception as exc:   # noqa: BLE001
            import traceback
            F = [("CHECKER_ERROR", f"{type(exc).__name__}: {exc} | {traceback.format_exc().strip().splitlines()[-2:]}")]
    if not a.only:
        F += pins_fail(ROOT / C.PINS_REL)
    return C.report("check_k7_gate", F)


if __name__ == "__main__":
    sys.exit(main())
