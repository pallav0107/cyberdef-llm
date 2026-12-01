#!/usr/bin/env python3
"""Round-6 (K6) target: the one-shot test of the dev gate's winner on M1 test (R2026-09..10). Scores only; no model is run here.

  .venv/bin/python scripts/imp_k6_target.py --manifest M.json [--out T.json]       (cwd = the git repo that holds the gate decision)
  .venv/bin/python scripts/imp_k6_target.py --selftest

Exit 0 = MET, 3 = NOT MET, 2 = refusal (message on stderr, never a traceback). --out is write-once: an existing file is a refusal and is
left untouched; a refusal writes no --out. Acceptance: acceptance/improve/check_k6_target.py.

Manifest: {"test_cases": path, "gate_decision": path, "base": E, "seeds": [E, E, E]}, E = {"result", "provenance", "adapter"}.
Refused unless: the gate decision file has decision "GO", is tracked by git and is unmodified vs HEAD (a staged-but-uncommitted file is
not); the 3 seeds' adapters equal the decision's winner_adapters in order; the base adapter is ""; vsp_final_k4b_s2 appears nowhere;
every provenance has cases_file_sha256 = the pinned m1 test sha (<script dir>/../acceptance/improve/k6_pins.json
["results/m1_test_cases.json"]), inputs.model Qwen/Qwen3.8-27B, result_sha256 = sha256(result), inputs.adapter = the manifest adapter;
the cases file IS the pinned file; per_case covers every test row exactly once with a finite numeric p_vuln.
Per seed: (a) AUROC >= 0.70 on all test rows; (b) one-sided 95% paired bootstrap lower bound of AUROC(seed) - AUROC(base) > 0 (10,000
resamples of PAIRS with replacement, numpy default_rng(0), 5th percentile); (c) for each of the length / function_count / static_count
baselines (imp_verdict.baseline_scores, imported): AUROC(seed) - max(b, 1 - b) > 2 SE, SE = std of the paired-bootstrap distribution of
that difference over the same resample indices. MET iff all three seeds pass (a), (b) and (c).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import subprocess
import sys
import tempfile
from pathlib import Path

import numpy as np
from scipy.stats import rankdata

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True
from imp_verdict import baseline_scores  # noqa: E402

PINS = ROOT / "acceptance" / "improve" / "k6_pins.json"
TEST_KEY = "results/m1_test_cases.json"
MODEL = "Qwen/Qwen3.8-27B"
AUROC_MIN = 0.70
RESAMPLES = 10000
BASELINES = ("length", "function_count", "static_count")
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
    if not isinstance(entry, dict) or any(k not in entry for k in ("result", "provenance", "adapter")):
        raise Refused("an entry lacks result / provenance / adapter")
    if entry["adapter"] != want_adapter:
        raise Refused(f"adapter {entry['adapter']!r} where {want_adapter!r} is required")
    prov = load(entry["provenance"])
    if not isinstance(prov, dict):
        raise Refused("a provenance file is not a JSON object")
    if prov.get("result_sha256") != sha(entry["result"]):
        raise Refused("provenance result_sha256 does not match the result file")
    if prov.get("cases_file_sha256") != pin:
        raise Refused("provenance cases_file_sha256 is not the pinned m1 test sha")
    inp = prov.get("inputs") or {}
    if inp.get("model") != MODEL:
        raise Refused("provenance model is not " + MODEL)
    if inp.get("adapter") != entry["adapter"]:
        raise Refused("provenance adapter differs from the manifest adapter")
    res = load(entry["result"])
    pc = res.get("per_case") if isinstance(res, dict) else None
    if not isinstance(pc, list):
        raise Refused("result has no per_case list")
    want = {(c["id"], c["label"]) for c in cases}
    got = {}
    for r in pc:
        key = (r.get("id"), r.get("label"))
        p = r.get("p_vuln")
        if isinstance(p, bool) or not isinstance(p, (int, float)) or not math.isfinite(p):
            raise Refused(f"per_case {key} has a non-finite or non-numeric p_vuln")
        if key in got:
            raise Refused(f"per_case {key} appears twice")
        got[key] = float(p)
    if set(got) != want:
        raise Refused("per_case does not cover the test rows exactly")
    return got


def arrays(cases, vals):
    """(V, S): score vectors over pairs (the two cases sharing "pair"), in first-appearance order."""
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


def git_ok(dec_path):
    parent, name = str(dec_path.resolve().parent), dec_path.name
    if subprocess.run(["git", "-C", parent, "ls-files", "--error-unmatch", name], capture_output=True).returncode != 0:
        raise Refused("the gate decision file is not tracked by git")
    if subprocess.run(["git", "-C", parent, "diff", "--quiet", "HEAD", "--", name], capture_output=True).returncode != 0:
        raise Refused("the gate decision file differs from HEAD")


def decide(m, out, pins=PINS):
    if not isinstance(m, dict) or any(k not in m for k in ("test_cases", "gate_decision", "base", "seeds")):
        raise Refused("manifest needs test_cases, gate_decision, base, seeds")
    if out and Path(out).exists():
        raise Refused(f"{out} exists (write-once)")
    csha = sha(m["test_cases"])
    pin = load(pins).get(TEST_KEY)
    if csha != pin:
        raise Refused("the cases file is not the pinned m1 test file")
    dec_path = Path(m["gate_decision"])
    if not dec_path.is_file():
        raise Refused("gate decision file missing")
    dec = load(dec_path)
    if not isinstance(dec, dict) or dec.get("decision") != "GO":
        raise Refused("the gate decision is not GO")
    git_ok(dec_path)
    win = dec.get("winner_adapters")
    seeds = m["seeds"]
    if not isinstance(seeds, list) or len(seeds) != 3:
        raise Refused("seeds must be exactly 3 entries")
    adapters = [e.get("adapter") if isinstance(e, dict) else None for e in seeds]
    if REFUSED_ADAPTER in adapters or (isinstance(m["base"], dict) and m["base"].get("adapter") == REFUSED_ADAPTER):
        raise Refused(f"adapter {REFUSED_ADAPTER} is refused")
    if adapters != win:
        raise Refused("seed adapters differ from the gate's winner_adapters")
    cases = load(m["test_cases"]).get("cases")
    if not isinstance(cases, list) or not cases:
        raise Refused("the test cases file has no cases")
    base = scores(m["base"], cases, "", pin)
    sc = [scores(e, cases, ad, pin) for e, ad in zip(seeds, adapters)]
    key = [(c["id"], c["label"]) for c in cases]
    codes = [c["code"] for c in cases]
    models = {"base": arrays(cases, [base[k] for k in key])}
    for i, s in enumerate(sc):
        models[f"s{i}"] = arrays(cases, [s[k] for k in key])
    for kind in BASELINES:
        models[kind] = arrays(cases, baseline_scores(codes, kind))
    n = len(models["base"][0])
    idx = np.random.default_rng(0).integers(0, n, size=(RESAMPLES, n))
    full = {k: full_auc(v, s) for k, (v, s) in models.items()}
    boot = {k: boot_auc(v[idx], s[idx]) for k, (v, s) in models.items()}
    reasons, per = [], []
    failed = set()

    def bad(i, msg):
        reasons.append(msg)
        failed.add(i)
    for i in range(3):
        a = full[f"s{i}"]
        row = {"adapter": adapters[i], "auroc": a}
        if not a >= AUROC_MIN:
            bad(i, f"seed {i} AUROC {a:.4f} is below {AUROC_MIN}")
        d = boot[f"s{i}"] - boot["base"]
        lb = float(np.percentile(d, 5))
        row["lb_vs_base"] = lb
        if not lb > 0:
            bad(i, f"seed {i} paired-bootstrap lower bound vs base is {lb:.4f} (not above 0)")
        for kind in BASELINES:
            b = full[kind]
            e = max(b, 1 - b)
            bb = boot[kind] if b >= 0.5 else 1 - boot[kind]
            dd = boot[f"s{i}"] - bb
            se = float(np.std(dd))
            if not a - e > 2 * se:
                bad(i, f"seed {i} AUROC {a:.4f} minus the {kind} baseline {e:.4f} is not above 2 SE ({2 * se:.4f})")
            row[kind] = {"baseline_auroc": e, "se": se}
        per.append(row)
    res = {"decision": "NOT MET" if failed else "MET", "reasons": reasons, "per_seed": per, "base_auroc": full["base"],
           "winner_adapters": list(win), "test_cases_sha256": csha}
    if out:
        try:
            with open(out, "x", encoding="utf-8", newline="\n") as fh:
                json.dump(res, fh, indent=1)
                fh.write("\n")
        except FileExistsError:
            raise Refused(f"{out} exists (write-once)")
    print(res["decision"])
    return 3 if failed else 0


# ------------------------------------------------------------------ selftest (synthetic test file, scores and git repo, in a temp dir)
def _git(cwd, *args):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=cwd, capture_output=True, text=True)


def _selftest():
    import random
    rnd = random.Random(1)
    bad = []
    winners = ["vsp_final_k4b", "vsp_final_k4b_s1", "vsp_final_k4b_s2_r2"]
    with tempfile.TemporaryDirectory(prefix="k6tgt_st_") as td:
        td = Path(td)
        cases = []
        for i in range(80):
            for lab in ("VULNERABLE", "SAFE"):
                body = "static int f%d(void) { return %d; }\n" % (i, rnd.randint(0, 9)) * rnd.randint(1, 6)
                cases.append({"id": f"c{i}:{lab[0]}", "code": body, "label": lab, "pair": f"p{i}", "source": "R2026-09"})
        cf = td / "cases.json"
        cf.write_text(json.dumps({"cases": cases}), encoding="utf-8")
        pins = td / "pins.json"
        pins.write_text(json.dumps({TEST_KEY: sha(cf)}), encoding="utf-8")
        repo = td / "repo"
        repo.mkdir()
        _git(repo, "init", "-q")

        def make_decision(name, decision, commit):
            p = repo / f"{name}.json"
            p.write_text(json.dumps({"decision": decision, "winner": "F3", "winner_adapters": winners}), encoding="utf-8")
            if commit:
                _git(repo, "add", p.name)
                _git(repo, "commit", "-q", "-m", name)
            return str(p)
        good = make_decision("go", "GO", True)

        def entry(stem, adapter, signal):
            rows = [{"id": c["id"], "label": c["label"],
                     "p_vuln": rnd.random() + (signal if c["label"] == "VULNERABLE" else 0.0)} for c in cases]
            res, prov = td / f"{stem}_res.json", td / f"{stem}_prov.json"
            res.write_text(json.dumps({"auroc": 0.999, "per_case": rows}), encoding="utf-8")
            prov.write_text(json.dumps({"result_sha256": sha(res), "cases_file_sha256": sha(cf),
                                        "inputs": {"model": MODEL, "adapter": adapter}}), encoding="utf-8")
            return {"result": str(res), "provenance": str(prov), "adapter": adapter}

        def manifest(signal, decision=good, ads=None):
            ads = ads or winners
            return {"test_cases": str(cf), "gate_decision": decision, "base": entry("base", "", 0.0),
                    "seeds": [entry(f"s{i}", a, signal) for i, a in enumerate(ads)]}

        def trial(name, m, want_rc):
            out = td / f"out_{len(bad)}_{abs(hash(name)) % 10**6}.json"
            try:
                rc = decide(m, out, pins=pins)
            except Refused as e:
                rc = 2
                print(f"       ({name}: {e})")
            ok = rc == want_rc and out.exists() == (want_rc != 2)
            print(("ok   " if ok else "FAIL ") + f"{name}: exit {rc}")
            if not ok:
                bad.append(name)
        trial("three strong seeds -> MET", manifest(1.5), 0)
        trial("seeds with no signal -> NOT MET", manifest(0.0), 3)
        trial("a NO-GO decision -> refusal", manifest(1.5, decision=make_decision("nogo", "NO-GO", True)), 2)
        trial("an untracked GO decision -> refusal", manifest(1.5, decision=make_decision("untracked", "GO", False)), 2)
        trial("reordered adapters -> refusal", manifest(1.5, ads=[winners[1], winners[0], winners[2]]), 2)
        trial("vsp_final_k4b_s2 as the third seed -> refusal", manifest(1.5, ads=winners[:2] + [REFUSED_ADAPTER]), 2)
        out = td / "once.json"
        out.write_text("KEEP", encoding="utf-8")
        try:
            decide(manifest(1.5), out, pins=pins)
            ok = False
        except Refused:
            ok = out.read_text() == "KEEP"
        print(("ok   " if ok else "FAIL ") + "an existing --out is refused and untouched")
        if not ok:
            bad.append("write-once")
    print("imp_k6_target selftest " + ("PASS" if not bad else f"FAIL {bad}"))
    return 0 if not bad else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--manifest")
    ap.add_argument("--out")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(argv)
    if a.selftest:
        return _selftest()
    try:
        if not a.manifest:
            raise Refused("--manifest is required")
        return decide(load(a.manifest), a.out)
    except Refused as e:
        print(f"refused: {e}", file=sys.stderr)
        return 2
    except Exception as e:   # never a traceback
        print(f"refused: invalid input ({type(e).__name__}: {e})", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
