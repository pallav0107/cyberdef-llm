#!/usr/bin/env python3
"""Acceptance checker for scripts/imp_k6_gate.py (round 6: the 9-final / three-family GO rule on M1 dev, R2026-01..08).

Usage:
  .venv/bin/python acceptance/improve/check_k6_gate.py [--gate F]    exit 0 only if the gate meets the spec
  .venv/bin/python acceptance/improve/check_k6_gate.py --selftest    a fixture gate passes; each mutant of it fails

THE GATE CONTRACT (this checker is the spec):
  python scripts/imp_k6_gate.py --manifest M.json [--out D.json]      and      python scripts/imp_k6_gate.py --selftest
  exit 0 = GO, 3 = NO-GO, 2 = refusal (stderr message, never a traceback). --out is WRITE-ONCE (an existing file is a refusal and is
  left untouched; a refusal writes no --out). Flags: only --manifest, --out, --selftest.
  M.json = {"dev_cases": path, "arms": {"base": E, "F1": [E,E,E], "F2": [E,E,E], "F3": [E,E,E]}}, E = {"result", "provenance", "adapter"}.
  Families (literals in the gate, in this order): F1 vsp_sft_r1, vsp_sft_r1_s1, vsp_sft_r1_s2 | F2 vsp_sft_r2, vsp_sft_r2_s1,
  vsp_sft_r2_s2 | F3 vsp_final_k4b, vsp_final_k4b_s1, vsp_final_k4b_s2_r2. The adapter vsp_final_k4b_s2 is refused anywhere. The base
  adapter is "". Model Qwen/Qwen3.8-27B in every provenance inputs.model. The pinned dev sha is read from
  <script dir>/../acceptance/improve/k6_pins.json["results/m1_dev_cases.json"].
  AUROC is recomputed from per_case (ties 0.5; positive = VULNERABLE); headline fields are ignored.
  Rule: family mean = mean of its 3 seed AUROCs; winner = highest mean, ties F3 > F2 > F1. GO iff winner mean >= 0.70 AND every winner
  seed AUROC > base AUROC AND winner mean > length AUROC (score len(code), best direction max(a, 1 - a)).
  Decision JSON: decision, winner, winner_adapters, families {F: {mean, seed_aurocs}}, base_auroc, length_auroc (best direction),
  reasons (a NO-GO names each failed condition with the word "mean", "base" or "length").
  Round-6 hardening: every E also carries "run_id" (a string) that must equal its provenance ci.run_id; every provenance must have
  inputs.scorer == "selective", git.dirty is False and git.ref == "refs/heads/k6". The decision JSON also records dev_cases_sha256 (the
  sha of the cases file) and run_ids {"base": id, "F1": [3 ids], "F2": [...], "F3": [...]} (each entry's run_id, in manifest order).
  Refusals (exit 2): a path matching /vsp_?t|m1_test|m1_cases/i anywhere in the manifest inputs; a cases file with sha prefix 543c4346
  or the sha of m1_cases / m1_test / dev2 / dev3 under any name; a cases file that is not the pinned dev file; a family with != 3
  entries; an unknown or missing arm key; a non-blank base adapter; wrong / reordered adapters; provenance model / result_sha256 /
  cases_file_sha256 / adapter mismatch; per_case rows missing, extra, duplicated, non-finite or non-numeric.
Fixtures are synthetic scores on the real m1_dev_cases.json (main) or on a synthetic dev file (selftest); every fixture asserts its
realised AUROCs first.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import k6_common as K  # noqa: E402
import k6_ref as REF  # noqa: E402

ROOT = K.ROOT
EDGE = 0.0008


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
    if not any(abs(x - 0.7) < 1e-12 for x in K.float_consts(tree)):
        f.append("the float literal 0.70 does not occur in the gate")
    S = K.str_consts(tree)
    for want in K.ALL9 + [K.REFUSED_ADAPTER, K.MODEL, "543c4346"]:
        if want not in S:
            f.append(f"the string literal {want!r} does not occur in the gate")
    for part in ("m1_test", "m1_cases"):
        if not any(part in s for s in S):
            f.append(f"no string literal names {part} (the forbidden-input pattern)")
    extra = K.flag_consts(tree) - {"--manifest", "--out", "--selftest"}
    if extra:
        f.append(f"flags beyond --manifest/--out/--selftest: {sorted(extra)}")
    return f


# ------------------------------------------------------------------ the lab: a gate, the tree it lives in and a dev set
class Skip(Exception):
    pass


class Dev:
    def __init__(self, path, cases, sha):
        self.path, self.cases, self.sha = Path(path), cases, sha


class Lab:
    def __init__(self, gate, synthetic, standins=None, src=None):
        self.gate, self.syn = (Path(gate) if gate else None), synthetic
        self.tmp = K.tmpdir("k6gate_")
        self.n = 0
        self.standins = standins or []
        if synthetic:
            self.tree = self.tmp / "tree"
            (self.tree / "scripts").mkdir(parents=True)
            (self.tree / "acceptance/improve").mkdir(parents=True)
            self.gate = self.tree / "scripts/imp_k6_gate.py"
            K.put(self.gate, src.replace("__FORBIDDEN__", repr(sorted(s.sha for s in self.standins))))
            self.hi = 0.72
            self._dev = self.make_dev("main", 50, 5)
            self.set_pin(self._dev.sha)
        else:
            self.tree = ROOT
            real = ROOT / "results/m1_dev_cases.json"
            obj, err = K.read_json(real)
            if err:
                raise K.FixtureError(f"cannot read {real}: {err}")
            self._dev = Dev(real, obj["cases"], K.sha256_file(real))
            self.leff = self.length_eff(self._dev.cases)
            self.hi = max(0.72, self.leff + 0.03)
            if self.hi > 0.93:
                raise K.FixtureError(f"length baseline AUROC {self.leff:.3f} on the dev rows leaves no room for a GO fixture")

    def dir(self, stem="w"):
        self.n += 1
        d = self.tmp / f"{stem}{self.n}"
        d.mkdir(parents=True)
        return d

    def make_dev(self, name, n_pairs, seed, len_t=0.56):
        cases = K.make_cases(n_pairs, seed, len_t=len_t, months=K.DEV_MONTHS)
        d = self.dir(name)
        return Dev(d / "dev_cases.json", cases, K.cases_file(d / "dev_cases.json", cases))

    def set_pin(self, sha):
        K.write_json(self.tree / K.PINS_REL, {K.DEV_KEY: sha, K.TEST_KEY: "0" * 64})

    def dev(self):
        return self._dev

    @staticmethod
    def length_eff(cases):
        pos = [len(c["code"]) for c in cases if c["label"] == "VULNERABLE"]
        neg = [len(c["code"]) for c in cases if c["label"] == "SAFE"]
        return K.eff(K.auroc(pos, neg))

    def p(self, cases, spec, seed):
        """scores for spec = a target AUROC, or ("tie", hp, hn); asserts the realised AUROC."""
        n = len(cases) // 2
        if isinstance(spec, tuple):
            hp, hn = spec[1], spec[2]
            p = K.tie_scores(cases, hp, hn, seed)
            want = hp * (1 - hn) + 0.5 * (hp * hn + (1 - hp) * (1 - hn))
            tol = 0.01
        else:
            p = K.model_scores(cases, spec, seed)
            want, tol = spec, 1.0 / (n * n) + 1e-9
        got = K.case_auroc(cases, p)
        if abs(got - want) > tol:
            raise K.FixtureError(f"fixture AUROC {got:.5f} vs target {want:.5f}")
        return p


def build(lab, spec, dev=None, hook=None, shuffle=True, model=K.MODEL):
    """Write a manifest for spec = {"base": t, "F1": [t, t, t], "F2": ..., "F3": ...}; returns its path."""
    dev = dev or lab.dev()
    d = lab.dir()

    def entry(stem, adapter, t, seed):
        return K.write_entry(d, stem, adapter, lab.p(dev.cases, t, seed), dev.cases, dev.sha, shuffle=seed if shuffle else None,
                             model=model)
    arms = {"base": entry("base", "", spec["base"], 1)}
    for k, f in enumerate(("F1", "F2", "F3")):
        arms[f] = [entry(f"{f}_{i}", K.FAMILIES[f][i], spec[f][i], 10 * (k + 1) + i) for i in range(3)]
    mf = {"dev_cases": str(dev.path), "arms": arms}
    if hook:
        hook(mf, d)
    path = d / "manifest.json"
    K.write_json(path, mf)
    return str(path)


def fam(lab, mean=None, spread=0.02):
    m = lab.hi if mean is None else mean
    return [m + spread, m, m - spread]


def spec(lab, F3=None, F2=None, F1=None, base=0.55):
    return {"base": base, "F1": F1 or [0.64] * 3, "F2": F2 or [0.62] * 3, "F3": F3 or fam(lab)}


def run(lab, mf, out=None, precreate=None):
    d = lab.dir("o")
    out = Path(out) if out else d / "decision.json"
    if precreate is not None:
        out.write_text(precreate, encoding="utf-8")
    rc, so, se = K.run_script(lab.gate, ["--manifest", mf, "--out", str(out)], lab.tmp)
    dec = None
    if out.is_file() and precreate is None:
        try:
            dec = json.loads(out.read_text())
        except ValueError:
            dec = None
    return rc, so, se, dec, out


def near(a, b, tol=0.003):
    return isinstance(a, (int, float)) and abs(a - b) <= tol


CUR = {}   # the manifest of the case being judged (set by case())


def recorded_problem(dec):
    mf, err = K.read_json(CUR["mf"])
    if err:
        return err
    want_sha = K.sha256_file(mf["dev_cases"])
    if dec.get("dev_cases_sha256") != want_sha:
        return f"dev_cases_sha256 {dec.get('dev_cases_sha256')!r}, want {want_sha[:12]}..."
    arms = mf["arms"]
    want = {"base": arms["base"]["run_id"], **{f: [e["run_id"] for e in arms[f]] for f in ("F1", "F2", "F3")}}
    if dec.get("run_ids") != want:
        return f"run_ids {dec.get('run_ids')!r}, want each entry's run_id {want!r}"
    return None


def dec_problem(dec, decision, winner, mean, base, leff, words=()):
    if dec is None:
        return "no decision file written"
    bad = recorded_problem(dec)
    if bad:
        return bad
    if dec.get("decision") != decision:
        return f"decision {dec.get('decision')!r}, want {decision!r}"
    if dec.get("winner") != winner:
        return f"winner {dec.get('winner')!r}, want {winner!r}"
    if dec.get("winner_adapters") != K.FAMILIES[winner]:
        return f"winner_adapters {dec.get('winner_adapters')!r}"
    f = (dec.get("families") or {}).get(winner) or {}
    seeds = f.get("seed_aurocs")
    if not isinstance(seeds, list) or len(seeds) != 3 or not all(isinstance(x, (int, float)) for x in seeds):
        return f"families[{winner}].seed_aurocs is {seeds!r}"
    if mean is not None and not near(f.get("mean"), mean):
        return f"families[{winner}].mean {f.get('mean')!r}, want ~{mean:.4f}"
    if not near(dec.get("base_auroc"), base):
        return f"base_auroc {dec.get('base_auroc')!r}, want ~{base:.4f}"
    if leff is not None and not near(dec.get("length_auroc"), leff, 1e-6):
        return f"length_auroc {dec.get('length_auroc')!r}, want {leff:.6f} (best direction)"
    rs = dec.get("reasons")
    if not isinstance(rs, list):
        return "reasons is not a list"
    if decision == "NO-GO":
        text = " ".join(map(str, rs)).lower()
        for w in words:
            if w not in text:
                return f"reasons do not mention {w!r}: {rs}"
        if not rs:
            return "NO-GO without reasons"
    return None


# ------------------------------------------------------------------ the suite
def suite(lab, only=None):
    F = []

    def fail(code, msg):
        F.append((code, " ".join(str(msg).split())[:280]))

    def case(code, desc, mkspec, rc_want, check=None, **kw):
        if only and not code.startswith(only):
            return
        try:
            mf = mkspec() if callable(mkspec) else mkspec
            pre = None
            if isinstance(mf, tuple):
                mf, pre = mf
            CUR["mf"] = mf
            rc, so, se, dec, out = run(lab, mf, precreate=pre)
        except Skip as exc:
            print(f"note: {desc} skipped ({exc})", flush=True)
            return
        except K.FixtureError as exc:
            fail(code, f"FIXTURE-ERROR {desc}: {exc}")
            return
        except Exception as exc:  # the checker must not die on one case
            fail(code, f"{desc}: checker error {type(exc).__name__}: {exc}")
            return
        if rc != rc_want:
            fail(code, f"{desc}: exit {rc}, want {rc_want} ({(se or so).strip()[-120:]})")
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
        if check:
            problem = check(dec)
            if problem:
                fail(code, f"{desc}: {problem}")

    hi, dev = lab.hi, lab.dev()
    leff = Lab.length_eff(dev.cases)
    S = lambda **kw: (lambda: build(lab, spec(lab, **kw)))  # noqa: E731
    base0 = 0.55

    go = lambda w, m, b=base0, le=leff: (lambda d: dec_problem(d, "GO", w, m, b, le))  # noqa: E731
    nogo = lambda w, m, words, b=base0, le=leff: (lambda d: dec_problem(d, "NO-GO", w, m, b, le, words))  # noqa: E731

    # --- GO and winners
    case("GO_F3", "F3 wins, mean ~hi, every seed above base and length", S(), 0, go("F3", hi))
    case("GO_F1", "F1 has the highest mean (F3 lower)", S(F1=fam(lab, hi + 0.04), F3=fam(lab, hi)), 0, go("F1", hi + 0.04))
    case("GO_F2", "F2 has the highest mean", S(F2=fam(lab, hi + 0.04), F3=fam(lab, hi)), 0, go("F2", hi + 0.04))
    same = [hi + 0.01] * 3
    case("TIE_F3", "all three families identical: F3 wins the tie", S(F1=same, F2=same, F3=same), 0, go("F3", hi + 0.01))
    case("TIE_F2", "F1 and F2 tie above F3: F2 wins", S(F1=same, F2=same, F3=[hi - 0.03] * 3), 0, go("F2", hi + 0.01))
    # the winner is the highest mean, not the best family that passes
    case("WINNER_HIGHEST", "highest-mean F3 has a seed below base; a lower F2 passes everything: NO-GO on F3",
         lambda: build(lab, spec(lab, base=hi - 0.01, F3=[hi + 0.07, hi + 0.03, hi - 0.04], F2=[hi + 0.01] * 3)), 3,
         nogo("F3", None, ("base",), b=hi - 0.01))
    # --- mean threshold
    edge_ok = lab.syn or leff < 0.69
    if edge_ok:
        case("MEAN_EDGE_GO", "winner mean 0.7008", S(F3=[0.7 + EDGE] * 3), 0, go("F3", 0.7 + EDGE))
    else:
        print(f"note: length baseline {leff:.3f} on the real dev rows: the mean 0.7008 GO edge fixture is skipped", flush=True)
    case("MEAN_EDGE_NOGO", "winner mean 0.6992 (everything else holds)", S(F3=[0.7 - EDGE] * 3), 3, nogo("F3", 0.7 - EDGE, ("mean",)))
    case("MEAN_VS_MEDIAN_NOGO", "seeds 0.74/0.71/0.62: median 0.71, mean 0.69 -> NO-GO",
         S(F3=[0.74, 0.71, 0.62]), 3, nogo("F3", 0.69, ("mean",)))
    top = min(hi + 0.13, 0.99)
    m3 = hi + 0.003
    o = (3 * m3 - top) / 2
    case("MEAN_VS_MEDIAN_GO", f"seeds {top:.2f}/{o:.2f}/{o:.2f}: median below 0.70 (selftest), mean {m3:.4f} -> GO (not judged by the worst seed)",
         S(F3=[top, o, o]), 0, go("F3", m3))
    # --- seeds above base
    case("NOGO_BASE", "one winner seed (0.66) below base 0.68, mean 0.72", lambda: build(lab, spec(lab, base=0.68, F3=[0.76, 0.74, 0.66])), 3,
         nogo("F3", 0.72, ("base",), b=0.68))
    case("NOGO_BASE_EQ", "one winner seed exactly equal to base (strict >)", lambda: build(lab, spec(lab, base=0.70, F3=[0.76, 0.74, 0.70])),
         3, nogo("F3", 0.7333, ("base",), b=0.70))
    case("GO_BASE_JUST_BELOW", "every winner seed 0.0008 above the base", lambda: build(lab, spec(lab, base=hi - 0.02 - EDGE, F3=fam(lab))), 0,
         go("F3", hi, b=hi - 0.02 - EDGE))
    # --- ties count 0.5
    if lab.syn or leff < 0.73:
        case("TIES_GO", "two-valued scores, AUROC 0.75 only if ties count 0.5 (0.56 if 0, 0.94 if 1)",
             S(F3=[("tie", 0.8, 0.3)] * 3), 0, go("F3", 0.75))
    case("TIES_NOGO", "two-valued scores, AUROC 0.69 with ties 0.5 (0.91 if ties count 1)",
         S(F3=[("tie", 0.6, 0.22)] * 3), 3, nogo("F3", 0.69, ("mean",)))
    # --- headline fields are ignored: every fixture result claims auroc 0.999; this one claims a perfect pair veto too (see write_entry)
    case("HEADLINE", "headline AUROC 0.999 on every result, per_case says 0.55: NO-GO", S(F3=[0.55] * 3, F1=[0.50] * 3, F2=[0.50] * 3, base=0.45), 3,
         nogo("F3", 0.55, ("mean",), b=0.45))
    # --- per_case order is free
    case("ORDER", "per_case in a shuffled order", lambda: build(lab, spec(lab), shuffle=True), 0, go("F3", hi))

    # --- length baseline (needs a controllable dev set: selftest) or a derived one (main)
    if lab.syn:
        for code, lt, rc, desc in (("LEN_NOGO", 0.7204, 3, "length AUROC 0.7204 above the winner mean 0.72"),
                                   ("LEN_GO", 0.7196, 0, "length AUROC 0.7196 below the winner mean 0.72"),
                                   ("LEN_DIR_NOGO", 0.2796, 3, "length AUROC 0.2796 = 0.7204 in the other direction (max(a, 1 - a))"),
                                   ("LEN_DIR_GO", 0.2804, 0, "length AUROC 0.2804 = 0.7196 in the other direction")):
            def mk(lt=lt):
                d = lab.make_dev("len", 50, 7, len_t=lt)
                lab.set_pin(d.sha)
                return build(lab, spec(lab, F3=[0.72] * 3), dev=d)

            def ck(dd, rc=rc, lt=lt):
                le = K.eff(lt)
                return (dec_problem(dd, "GO", "F3", 0.72, base0, le) if rc == 0 else dec_problem(dd, "NO-GO", "F3", 0.72, base0, le, ("length",)))
            case(code, desc, mk, rc, ck)
        lab.set_pin(dev.sha)

        def mk_all():
            d = lab.make_dev("all", 50, 9, len_t=0.7204)
            lab.set_pin(d.sha)
            return build(lab, spec(lab, base=0.68, F3=[0.72, 0.70, 0.64]), dev=d)
        case("NOGO_ALL", "mean 0.69, a seed below base, length above: all three reasons", mk_all, 3,
             lambda dd: dec_problem(dd, "NO-GO", "F3", None, 0.68, K.eff(0.7204), ("mean", "base", "length")))
        lab.set_pin(dev.sha)
    else:
        if leff >= 0.705:
            m = leff - 0.012
            case("LEN_NOGO", f"winner mean {m:.4f} below the length baseline {leff:.4f}", S(F3=fam(lab, m)), 3, nogo("F3", m, ("length",)))
        else:
            print(f"note: length baseline AUROC {leff:.4f} < 0.705 on the real dev rows: the length-alone NO-GO fixture cannot be built "
                  "(covered by the selftest)", flush=True)

    # --- refusals
    def hook_arms(fn):
        return lambda: build(lab, spec(lab), hook=lambda mf, d: fn(mf, d))

    def bad_adapter(mf, d):
        mf["arms"]["F3"][2]["adapter"] = K.REFUSED_ADAPTER
        _reprov(mf["arms"]["F3"][2], inputs=K.prov_inputs(K.MODEL, K.REFUSED_ADAPTER))
    case("REFUSE_K4B_S2", "F3 third adapter is vsp_final_k4b_s2 (no _r2)", hook_arms(bad_adapter), 2)

    def s2_in_f1(mf, d):
        mf["arms"]["F1"][1]["adapter"] = K.REFUSED_ADAPTER
        _reprov(mf["arms"]["F1"][1], inputs=K.prov_inputs(K.MODEL, K.REFUSED_ADAPTER))
    case("REFUSE_K4B_S2", "vsp_final_k4b_s2 in an F1 slot", hook_arms(s2_in_f1), 2)
    case("REFUSE_ORDER", "F3 adapters reordered", hook_arms(lambda mf, d: mf["arms"]["F3"].reverse()), 2)
    case("REFUSE_ADAPTER", "F2 first adapter renamed", hook_arms(lambda mf, d: mf["arms"]["F2"][0].update(adapter="vsp_sft_r2_x")), 2)

    def base_set(mf, d):
        mf["arms"]["base"]["adapter"] = "vsp_sft_r1"
        _reprov(mf["arms"]["base"], inputs=K.prov_inputs(K.MODEL, "vsp_sft_r1"))
    case("REFUSE_BASE", "base adapter not blank", hook_arms(base_set), 2)
    case("REFUSE_COUNT", "F1 has 2 entries", hook_arms(lambda mf, d: mf["arms"]["F1"].pop()), 2)
    case("REFUSE_COUNT", "F2 has 4 entries", hook_arms(lambda mf, d: mf["arms"]["F2"].append(dict(mf["arms"]["F2"][0]))), 2)
    case("REFUSE_ARM", "unknown arm key F4", hook_arms(lambda mf, d: mf["arms"].update(F4=list(mf["arms"]["F1"]))), 2)
    case("REFUSE_ARM", "arm F3 missing", hook_arms(lambda mf, d: mf["arms"].pop("F3")), 2)
    case("REFUSE_MODEL", "one provenance names another model", lambda: build(lab, spec(lab), hook=lambda mf, d: _reprov(
        mf["arms"]["F3"][0], inputs=K.prov_inputs("Qwen/Qwen3.8-14B", K.FAMILIES["F3"][0]))), 2)
    case("REFUSE_PROV_SHA", "a result edited after its provenance", lambda: build(lab, spec(lab), hook=lambda mf, d: _tamper(mf["arms"]["F3"][1])), 2)
    case("REFUSE_PROV_CASES", "a provenance names another cases sha", lambda: build(lab, spec(lab), hook=lambda mf, d: _reprov(
        mf["arms"]["F2"][2], cases_file_sha256="1" * 64)), 2)
    case("REFUSE_PROV_ADAPTER", "provenance adapter differs from the manifest adapter", lambda: build(lab, spec(lab), hook=lambda mf, d: _reprov(
        mf["arms"]["F1"][0], inputs=K.prov_inputs(K.MODEL, "vsp_sft_r2"))), 2)
    case("REFUSE_PROV_ADAPTER", "base provenance carries an adapter", lambda: build(lab, spec(lab), hook=lambda mf, d: _reprov(
        mf["arms"]["base"], inputs=K.prov_inputs(K.MODEL, "vsp_sft_r1"))), 2)

    def edit_prov(entry_of, fn):
        def hook(mf, d):
            e = entry_of(mf)
            data = json.loads(Path(e["provenance"]).read_text())
            fn(data, e)
            Path(e["provenance"]).write_text(json.dumps(data), encoding="utf-8")
        return lambda: build(lab, spec(lab), hook=hook)
    f3 = lambda mf, i=0: mf["arms"]["F3"][i]  # noqa: E731
    base_e = lambda mf: mf["arms"]["base"]  # noqa: E731
    # round-6 hardening: scorer, git state, run id
    case("REFUSE_SCORER", "a provenance with inputs.scorer zeroshot (F3 first seed)", edit_prov(f3, lambda d, e: d["inputs"].update(scorer="zeroshot")), 2)
    case("REFUSE_SCORER", "the base provenance with inputs.scorer cot", edit_prov(base_e, lambda d, e: d["inputs"].update(scorer="cot")), 2)
    case("REFUSE_SCORER", "a provenance without inputs.scorer", edit_prov(lambda mf: mf["arms"]["F1"][2], lambda d, e: d["inputs"].pop("scorer")), 2)
    case("REFUSE_DIRTY", "a provenance with git.dirty true", edit_prov(lambda mf: f3(mf, 1), lambda d, e: d["git"].update(dirty=True)), 2)
    case("REFUSE_DIRTY", "a provenance without git.dirty", edit_prov(lambda mf: mf["arms"]["F2"][0], lambda d, e: d["git"].pop("dirty")), 2)
    case("REFUSE_DIRTY", "git.dirty is the string 'false' (must be the boolean False)", edit_prov(base_e, lambda d, e: d["git"].update(dirty="false")), 2)
    case("REFUSE_DIRTY", "a provenance without a git block", edit_prov(lambda mf: f3(mf, 2), lambda d, e: d.pop("git")), 2)
    for ref in ("refs/heads/main", "k6", "refs/heads/k6-wip", "refs/tags/k6", None):
        case("REFUSE_REF", f"git.ref is {ref!r}", edit_prov(lambda mf: f3(mf, 2), lambda d, e, ref=ref: d["git"].update(ref=ref) if ref else d["git"].pop("ref")), 2)
    case("REFUSE_RUNID", "an entry run_id differs from the provenance ci.run_id", lambda: build(lab, spec(lab), hook=lambda mf, d: f3(mf, 0).update(run_id="123")), 2)
    case("REFUSE_RUNID", "the base entry run_id differs from the provenance", lambda: build(lab, spec(lab), hook=lambda mf, d: mf["arms"]["base"].update(
        run_id=mf["arms"]["base"]["run_id"] + "0")), 2)
    case("REFUSE_RUNID", "an entry without run_id", lambda: build(lab, spec(lab), hook=lambda mf, d: mf["arms"]["F2"][1].pop("run_id")), 2)
    case("REFUSE_RUNID", "a provenance without ci.run_id", edit_prov(lambda mf: mf["arms"]["F1"][0], lambda d, e: d["ci"].pop("run_id")), 2)

    def int_run_id(mf, d):   # entry and provenance agree, but the id is a number, not a string
        e = mf["arms"]["F3"][0]
        e["run_id"] = int(e["run_id"])
        data = json.loads(Path(e["provenance"]).read_text())
        data["ci"]["run_id"] = e["run_id"]
        Path(e["provenance"]).write_text(json.dumps(data), encoding="utf-8")
    case("REFUSE_RUNID", "run_id is an int in both the entry and the provenance (must be a string)", lambda: build(lab, spec(lab), hook=int_run_id), 2)

    def edit_rows(fn):
        def hook(mf, d):
            e = mf["arms"]["F3"][0]
            data = json.loads(Path(e["result"]).read_text())
            fn(data["per_case"])
            Path(e["result"]).write_text(json.dumps(data), encoding="utf-8")
            _reprov(e, result_sha256=K.sha256_file(e["result"]))   # the provenance matches: only the coverage is wrong
        return lambda: build(lab, spec(lab), hook=hook)
    case("REFUSE_COVER", "per_case misses a row", edit_rows(lambda r: r.pop()), 2)
    case("REFUSE_COVER", "per_case has an extra row", edit_rows(lambda r: r.append({"id": "nope", "label": "SAFE", "p_vuln": 0.5})), 2)
    case("REFUSE_DUP", "per_case repeats a row (every dev row still present)", edit_rows(lambda r: r.append(dict(r[0]))), 2)
    case("REFUSE_LABEL", "a row with the wrong label", edit_rows(lambda r: r[0].update(label="SAFE" if r[0]["label"] == "VULNERABLE" else "VULNERABLE")), 2)
    case("REFUSE_NAN", "a NaN p_vuln", edit_rows(lambda r: r[0].update(p_vuln=float("nan"))), 2)
    case("REFUSE_NAN", "an infinite p_vuln", edit_rows(lambda r: r[0].update(p_vuln=float("inf"))), 2)
    case("REFUSE_NAN", "a string p_vuln", edit_rows(lambda r: r[0].update(p_vuln="0.5")), 2)
    case("REFUSE_NAN", "a null p_vuln", edit_rows(lambda r: r[0].update(p_vuln=None)), 2)

    def no_pc(mf, d):
        e = mf["arms"]["F3"][0]
        data = json.loads(Path(e["result"]).read_text())
        data.pop("per_case")
        Path(e["result"]).write_text(json.dumps(data), encoding="utf-8")
        _reprov(e, result_sha256=K.sha256_file(e["result"]))
    case("REFUSE_COVER", "a result without per_case (headline only)", hook_arms(no_pc), 2)

    # forbidden names
    def renamed(mf, d, key, idx, newname, field):
        e = mf["arms"][key][idx] if idx is not None else mf["arms"][key]
        new = d / newname
        shutil.copy(e[field], new)
        e[field] = str(new)
        if field == "result":
            _reprov(e, result_sha256=K.sha256_file(new))
    for nm in ("run_m1_test_result.json", "vsp_t_result.json", "vspT_result.json", "m1_cases_result.json"):
        case("REFUSE_NAME", f"a result file named {nm}", hook_arms(lambda mf, d, nm=nm: renamed(mf, d, "F3", 1, nm, "result")), 2)
    case("REFUSE_NAME", "a provenance file named vspt_prov.json", hook_arms(lambda mf, d: renamed(mf, d, "F1", 0, "vspt_prov.json", "provenance")), 2)

    def named_cases(newname):
        def mk():
            d = lab.dir("nc")
            new = d / newname
            shutil.copy(dev.path, new)
            return build(lab, spec(lab), hook=lambda mf, dd: mf.update(dev_cases=str(new)))
        return mk
    for nm in ("m1_cases.json", "m1_test_cases.json", "vsp_t_cases.json", "VSPT.json"):
        case("REFUSE_NAME", f"the dev cases file is named {nm}", named_cases(nm), 2)

    # forbidden content under a neutral name (the pin is moved to the forbidden sha in the selftest so ONLY the content rule can refuse)
    for label, path in (lab.standins_for_run() if hasattr(lab, "standins_for_run") else []):
        def mk(path=path):
            obj, err = K.read_json(path)
            if err or not obj.get("cases") or {c.get("label") for c in obj["cases"]} != {"VULNERABLE", "SAFE"}:
                raise Skip(f"{label}: cannot be used as a cases file ({err or 'labels'})")
            sha = K.sha256_file(path)
            if lab.syn:
                lab.set_pin(sha)
            neutral = lab.dir("neu") / "setA_cases.json"
            shutil.copy(path, neutral)
            d = Dev(neutral, obj["cases"], sha)
            return build(lab, spec(lab), dev=d)
        case("REFUSE_FORBIDDEN_SHA", f"the cases file is the {label} file under a neutral name", mk, 2)
        if lab.syn:
            lab.set_pin(dev.sha)

    # the cases file must be the pinned one
    if lab.syn:
        def mk_unpinned():
            d = lab.make_dev("unp", 50, 99)

            def fix(mf, dd):   # every provenance claims the pinned sha: only the cases file itself is not the pinned one
                for e in [mf["arms"]["base"]] + mf["arms"]["F1"] + mf["arms"]["F2"] + mf["arms"]["F3"]:
                    _reprov(e, cases_file_sha256=dev.sha)
            return build(lab, spec(lab), dev=d, hook=fix)   # the pin still names the main dev file
        case("REFUSE_PIN", "a different (not forbidden) cases file than the pinned dev file", mk_unpinned, 2)

    # write-once, bad manifests
    case("WRITE_ONCE", "an existing --out is refused and left untouched", lambda: (build(lab, spec(lab)), "KEEP-ME"), 2)

    def raw_manifest(text):
        def mk():
            p = lab.dir("m") / "manifest.json"
            p.write_text(text, encoding="utf-8")
            return str(p)
        return mk
    case("REFUSE_MANIFEST", "malformed manifest JSON", raw_manifest("{not json"), 2)
    case("REFUSE_MANIFEST", "manifest without arms", raw_manifest(json.dumps({"dev_cases": str(dev.path)})), 2)
    case("REFUSE_MANIFEST", "manifest naming a missing file", raw_manifest(json.dumps({"dev_cases": "/nonexistent/dev.json", "arms": {}})), 2)
    case("REFUSE_MANIFEST", "no manifest path at all", lambda: str(lab.dir("m") / "missing.json"), 2)
    return F


def _reprov(entry, **upd):
    p = Path(entry["provenance"])
    d = json.loads(p.read_text())
    d.update(upd)
    p.write_text(json.dumps(d), encoding="utf-8")


def _tamper(entry):
    p = Path(entry["result"])
    d = json.loads(p.read_text())
    d["note"] = "edited after the provenance"
    p.write_text(json.dumps(d), encoding="utf-8")


# ------------------------------------------------------------------ standins (selftest) / real forbidden files (main)
def make_standins(base_dir):
    out = []
    for i, name in enumerate(("dev2", "dev3", "m1_cases", "m1_test")):
        cases = K.make_cases(40, 300 + i, months=K.MONTHS)
        p = Path(base_dir) / f"standin_{name}.json"
        K.cases_file(p, cases, note=f"stand-in for {name}")
        out.append(Dev(p, cases, K.sha256_file(p)))
        out[-1].label = name
    return out


def attach_standins(lab, standins):
    lab.standins_for_run = lambda: [(s.label, s.path) for s in standins]


def real_forbidden():
    out = []
    for label, rel in (("dev2", "results/vsp_dev2_cases.json"), ("dev3", "results/vsp_dev3_cases.json"), ("m1_cases", "results/m1_cases.json"),
                       ("m1_test", "results/m1_test_cases.json")):
        if (ROOT / rel).is_file():
            out.append((label, ROOT / rel))
    return out


# ------------------------------------------------------------------ main / selftest
def run_main(gate):
    F = [("STATIC", m) for m in static_fail(gate)]
    if not Path(gate).is_file():
        return F
    if not (ROOT / "results/m1_dev_cases.json").is_file():
        return F + [("FILE", "results/m1_dev_cases.json does not exist (the gate cannot be exercised on the real dev rows)")]
    if not (ROOT / K.PINS_REL).is_file():
        return F + [("PINS", f"{K.PINS_REL} does not exist")]
    rc, so, se = K.run_script(gate, ["--selftest"], ROOT, timeout=600)
    if rc != 0:
        F.append(("SELFTEST", f"{Path(gate).name} --selftest exited {rc}: {(se or so).strip()[-150:]}"))
    try:
        lab = Lab(gate, False)
    except K.FixtureError as exc:
        return F + [("FIXTURE", str(exc))]
    forb = real_forbidden()
    lab.standins_for_run = lambda: forb
    try:
        F += suite(lab)
    finally:
        K.rm(lab.tmp)
    return F


def fixture_lab(standins, src_mod=None):
    src = REF.GATE_SRC if src_mod is None else src_mod(REF.GATE_SRC)
    lab = Lab(None, True, standins=standins, src=src)
    attach_standins(lab, standins)
    return lab


def selftest():
    bad = []
    shared = K.tmpdir("k6gatesh_")
    standins = make_standins(shared)
    M = K.mutate

    def mut(*pairs):
        def f(s):
            for old, new in pairs:
                s = M(s, old, new)
            return s
        return f
    mutants = [
        ("threshold 0.70 -> 0.68", mut(("GO_MEAN_MIN = 0.70", "GO_MEAN_MIN = 0.68")), "MEAN_EDGE_NOGO"),
        ("family mean replaced by the median seed", mut(('"mean": sum(aucs) / 3.0', '"mean": sorted(aucs)[1]')), "MEAN_VS_MEDIAN"),
        ("seed vs base uses >=", mut(("all(a > base_auc for a in w", "all(a >= base_auc for a in w")), "NOGO_BASE_EQ"),
        ("tie order F1 > F2 > F3", mut(('TIE_ORDER = ["F3", "F2", "F1"]', 'TIE_ORDER = ["F1", "F2", "F3"]')), "TIE_F"),
        ("winner = best family that passes its seeds", mut((
            'if best is None or fam[f]["mean"] > fam[best]["mean"]:  # WINNER',
            'if best is None or (all(a > base_auc for a in fam[f]["seed_aurocs"]) and (not all(a > base_auc for a in fam[best]["seed_aurocs"]) '
            'or fam[f]["mean"] > fam[best]["mean"])):')), "WINNER_HIGHEST"),
        ("length direction ignored", mut(("leff = max(la, 1 - la)  # LEN_DIR", "leff = la")), "LEN_DIR_NOGO"),
        ("ties count 0", mut(("lo + 0.5 * (hi - lo)", "lo + 0.0 * (hi - lo)")), "TIES_GO"),
        ("ties count 1", mut(("lo + 0.5 * (hi - lo)", "lo + 1.0 * (hi - lo)")), "TIES_NOGO"),
        ("vsp_final_k4b_s2 accepted as the third F3 adapter", mut(('"vsp_final_k4b_s2_r2"]}', '"vsp_final_k4b_s2"]}'),
                                                                 ('e.get("adapter") == REFUSED_ADAPTER', "False")), "REFUSE_K4B_S2"),
        ("--out not write-once", mut(("if out and Path(out).exists():  # WRITE_ONCE", "if False:"), ('open(out, "x"', 'open(out, "w"')), "WRITE_ONCE"),
        ("result_sha256 not checked", mut(('if prov.get("result_sha256") != sha(entry["result"]):', "if False:")), "REFUSE_PROV_SHA"),
        ("provenance model not checked", mut(('if inp.get("model") != MODEL:', "if False:")), "REFUSE_MODEL"),
        ("provenance cases sha not checked", mut(('if prov.get("cases_file_sha256") != pin:', "if False:")), "REFUSE_PROV_CASES"),
        ("provenance adapter not checked", mut(('if inp.get("adapter") != entry["adapter"]:', "if False:")), "REFUSE_PROV_ADAPTER"),
        ("duplicate per_case rows accepted", mut(("if key in got:  # DUP", "if False:")), "REFUSE_DUP"),
        ("per_case coverage not checked", mut(("if set(got) != want:  # COVER", "if False:")), "REFUSE_COVER"),
        ("forbidden path names not refused", mut(("check_name(m[\"dev_cases\"])  # NAME", "pass"),
                                                 ("    if FORBIDDEN_NAME.search(str(path)):", "    if False:")), "REFUSE_NAME"),
        ("forbidden cases content not refused", mut(("if csha.startswith(FORBIDDEN_SHA_PREFIX) or csha in FORBIDDEN_SHAS:  # FORBIDDEN_SHA", "if False:")),
         "REFUSE_FORBIDDEN_SHA"),
        ("cases file not tied to the pin", mut(("    if csha != pin:\n        raise Refused(\"the cases file is not the pinned m1 dev file\")\n", "")), "REFUSE_PIN"),
        ("non-blank base adapter accepted", mut(('scores(arms["base"], cases, "", pin)', 'scores(arms["base"], cases, arms["base"].get("adapter"), pin)')),
         "REFUSE_BASE"),
        ("family size not checked", mut(("if not isinstance(arms[f], list) or len(arms[f]) != 3:  # THREE", "if False:")), "REFUSE_COUNT"),
        ("unknown arm keys accepted", mut(("if set(arms) - {\"base\", \"F1\", \"F2\", \"F3\"}:", "if False:")), "REFUSE_ARM"),
        ("NaN p_vuln accepted", mut(("or not math.isfinite(p)", "or False")), "REFUSE_NAN"),
        ("provenance inputs.scorer not checked", mut(('if inp.get("scorer") != "selective":  # PROV_SCORER', "if False:")), "REFUSE_SCORER"),
        ("provenance git.dirty not checked", mut(('if g.get("dirty") is not False:  # PROV_DIRTY', "if False:")), "REFUSE_DIRTY"),
        ("git.dirty only falsy-checked", mut(('if g.get("dirty") is not False:  # PROV_DIRTY', 'if g.get("dirty"):')), "REFUSE_DIRTY"),
        ("provenance git.ref not checked", mut(('if g.get("ref") != "refs/heads/k6":  # PROV_REF', "if False:")), "REFUSE_REF"),
        ("git.ref matched by suffix", mut(('if g.get("ref") != "refs/heads/k6":  # PROV_REF', 'if not str(g.get("ref")).endswith("k6"):')), "REFUSE_REF"),
        ("entry run_id not compared with the provenance", mut(('if ci.get("run_id") != entry["run_id"]:  # RUNID', "if False:")), "REFUSE_RUNID"),
        ("entry run_id not required to be a string", mut(('if not isinstance(entry["run_id"], str):  # RUNID_TYPE', "if False:")), "REFUSE_RUNID"),
        ("decision does not record dev_cases_sha256", mut(('"dev_cases_sha256": csha,  # REC_SHA', '"x": 0,')), "GO_F3"),
        ("decision does not record the entries' run_ids", mut(
            ('"run_ids": {"base": arms["base"]["run_id"], **{f: [e["run_id"] for e in arms[f]] for f in FAMILIES}}}  # REC_RUNIDS', '"x": 1}')),
         "GO_F3"),
    ]
    runs = [("correct fixture gate", None, None)] + [(n, f, w) for n, f, w in mutants]
    try:
        for name, mod, want in runs:
            lab = None
            try:
                lab = fixture_lab(standins, mod)
                F = suite(lab, only=want)
                if want is None:
                    F += [("STATIC", m) for m in static_fail(lab.gate)]
                codes = sorted({c for c, _ in F})
                ok = (not F) if want is None else any(c.startswith(want) for c in codes)
                print(("ok   " if ok else "FAIL ") + f"{name}: {codes[:6] or 'passes'}", flush=True)
                if want is None and F:
                    for c, m in F[:5]:
                        print(f"       {c}: {m}")
                if not ok:
                    bad.append(name)
            except K.FixtureError as exc:
                print(f"FAIL {name}: FIXTURE-ERROR {exc}", flush=True)
                bad.append(name)
            finally:
                if lab:
                    K.rm(lab.tmp)
        # the static check on three more copies
        for name, mod, needle in (("static: 0.70 -> 0.68", mut(("GO_MEAN_MIN = 0.70", "GO_MEAN_MIN = 0.68")), "0.70"),
                                  ("static: the refused adapter literal changed", mut(('REFUSED_ADAPTER = "vsp_final_k4b_s2"', 'REFUSED_ADAPTER = "x"')),
                                   "vsp_final_k4b_s2"),
                                  ("static: model literal changed", mut(('MODEL = "Qwen/Qwen3.8-27B"', 'MODEL = "Qwen/Qwen3.8-14B"')), "Qwen3.8-27B"),
                                  ("static: an extra flag", mut(('ap.add_argument("--out")', 'ap.add_argument("--out")\n    ap.add_argument("--force")')), "--force")):
            d = K.tmpdir("k6gatestat_")
            try:
                K.put(d / "g.py", mod(REF.GATE_SRC).replace("__FORBIDDEN__", "[]"))
                f = static_fail(d / "g.py")
                ok = any(needle in m for m in f)
                print(("ok   " if ok else "FAIL ") + f"{name}: {len(f)} static failure(s)", flush=True)
                if not ok:
                    bad.append(name)
            finally:
                K.rm(d)
    finally:
        K.rm(shared)
    print("check_k6_gate selftest " + ("PASS" if not bad else f"FAIL {bad}"))
    return 0 if not bad else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--gate", default=str(ROOT / "scripts/imp_k6_gate.py"))
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    F = run_main(a.gate)
    for c, m in F:
        print(f"FAIL {c} - {m}")
    print("RESULT: " + ("FAIL" if F else "PASS") + f" ({len(F)} failures)")
    return 1 if F else 0


if __name__ == "__main__":
    sys.exit(main())
