#!/usr/bin/env python3
"""Round-6 (K6) target: the one-shot test of the dev gate's winner on M1 test (R2026-09..10). Scores only; no model is run here.

  .venv/bin/python scripts/imp_k6_target.py --manifest M.json [--out T.json]       (cwd = the git repo that holds the gate decision)
  .venv/bin/python scripts/imp_k6_target.py --selftest

Exit 0 = MET, 3 = NOT MET, 2 = refusal (message on stderr, never a traceback). --out is write-once: an existing file is a refusal and is
left untouched; a refusal writes no --out. Acceptance: acceptance/improve/check_k6_target.py.

Manifest: {"test_cases": path, "gate_decision": path, "base": E, "seeds": [E, E, E]}, E = {"result", "provenance", "adapter", "run_id"}.
Refused unless: the gate decision file IS <repo root of this script>/results/k6/gate_decision.json, has decision "GO", is tracked by git
and unmodified vs HEAD (a staged-but-uncommitted file is not), records dev_cases_sha256 = the pinned m1 dev sha and a winner_adapters list
that is exactly one of the three family lists; the 3 seeds' adapters equal the decision's winner_adapters in order; the base adapter is "";
vsp_final_k4b_s2 appears nowhere; every provenance has cases_file_sha256 = the pinned m1 test sha (<script dir>/../acceptance/improve/
k6_pins.json["results/m1_test_cases.json"]), inputs.model Qwen/Qwen3.8-27B, inputs.scorer "selective", git.dirty False, git.ref
"refs/heads/k6", ci.run_id = the entry's run_id (a string), result_sha256 = sha256(result), inputs.adapter = the manifest adapter; the
cases file IS the pinned file; per_case covers every test row exactly once with a finite numeric p_vuln.
Per seed: (a) AUROC >= 0.70 on all test rows; (b) two one-sided 95% lower bounds of AUROC(seed) - AUROC(base), both > 0: the paired
bootstrap (10,000 resamples of PAIRS with replacement, numpy default_rng(0), 5th percentile) and the repository-cluster bootstrap
(clusters = the case "project" lowercased and stripped; 10,000 resamples of clusters with replacement, every pair of a drawn cluster
entering with its multiplicity, numpy default_rng(1), 5th percentile); (c) for each of the length / lines / if_count / static_count /
function_count baselines (imp_verdict.baseline_scores, imported): AUROC(seed) - max(b, 1 - b) > 2 SE, SE = std of the paired-bootstrap
distribution of that difference over the same resample indices (a baseline that is constant over the rows has AUROC 0.5 and is NOT skipped).
MET iff all three seeds pass (a), (b) and (c).

Recorded, DESCRIPTIVE only (they never change the decision or the exit code): n_clusters; per seed the within-pair accuracy
(p_vuln(V) > p_vuln(S), ties 0.5) with its cluster-bootstrap 90% interval [5th, 95th percentile over the same cluster resamples] and the
AUROC over the pairs where SAFE is longer / VULNERABLE is longer (code_chars; equal lengths in neither); the same strata for the base.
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
DEV_KEY, TEST_KEY = "results/m1_dev_cases.json", "results/m1_test_cases.json"
DECISION_REL = ("results", "k6", "gate_decision.json")
MODEL = "Qwen/Qwen3.8-27B"
SCORER = "selective"
REF = "refs/heads/k6"
AUROC_MIN = 0.70
RESAMPLES = 10000
BASELINES = ("length", "lines", "if_count", "static_count", "function_count")
FAMILIES = {"F1": ["vsp_sft_r1", "vsp_sft_r1_s1", "vsp_sft_r1_s2"],
            "F2": ["vsp_sft_r2", "vsp_sft_r2_s1", "vsp_sft_r2_s2"],
            "F3": ["vsp_final_k4b", "vsp_final_k4b_s1", "vsp_final_k4b_s2_r2"]}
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
    if not isinstance(entry, dict) or any(k not in entry for k in ("result", "provenance", "adapter", "run_id")):
        raise Refused("an entry lacks result / provenance / adapter / run_id")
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
    if inp.get("scorer") != SCORER:
        raise Refused("provenance inputs.scorer is not selective")
    git = prov.get("git") if isinstance(prov.get("git"), dict) else {}
    if git.get("dirty") is not False:
        raise Refused("provenance git.dirty is not False (the run came from a dirty tree, or the field is missing)")
    if git.get("ref") != REF:
        raise Refused("provenance git.ref is not " + REF)
    ci = prov.get("ci") if isinstance(prov.get("ci"), dict) else {}
    if not isinstance(entry["run_id"], str):
        raise Refused("an entry run_id is not a string")
    if ci.get("run_id") != entry["run_id"]:
        raise Refused("the entry run_id differs from the provenance ci.run_id")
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


def pair_meta(cases):
    """per pair, in the order of arrays(): the normalised repository (project lowercased and stripped) and code_chars of V and of S."""
    meta = {}
    for c in cases:
        e = meta.setdefault(c["pair"], {"project": str(c["project"]).strip().lower()})
        e["vc" if c["label"] == "VULNERABLE" else "sc"] = c["code_chars"]
    return list(meta.values())


def cluster_weights(meta):
    """(RESAMPLES, npairs) pair multiplicities of RESAMPLES resamples of the repositories (with replacement, default_rng(1)); and their count."""
    ids = {}
    cl = np.array([ids.setdefault(e["project"], len(ids)) for e in meta])
    k = len(ids)
    idx = np.random.default_rng(1).integers(0, k, size=(RESAMPLES, k))
    counts = np.bincount((idx + np.arange(RESAMPLES)[:, None] * k).ravel(), minlength=RESAMPLES * k).reshape(RESAMPLES, k).astype(float)
    return counts[:, cl], k


def weighted_auc(W, V, S):
    """AUROC of every weighted resample at once: sum_ij w_i w_j [V_i > S_j (+ 0.5 on ties)] / (sum w)^2."""
    M = (V[:, None] > S[None, :]).astype(float) + 0.5 * (V[:, None] == S[None, :])
    return ((W @ M) * W).sum(axis=1) / W.sum(axis=1) ** 2


def strat(meta, V, S):
    """AUROC over the pairs where SAFE is longer / VULNERABLE is longer (code_chars); None when a stratum is empty."""
    sl = np.array([e["sc"] > e["vc"] for e in meta])
    vl = np.array([e["vc"] > e["sc"] for e in meta])
    return {"safe_longer": full_auc(V[sl], S[sl]) if sl.any() else None,
            "vulnerable_longer": full_auc(V[vl], S[vl]) if vl.any() else None,
            "n_pairs_safe_longer": int(sl.sum()), "n_pairs_vulnerable_longer": int(vl.sum())}


def git_ok(dec_path):
    parent, name = str(dec_path.resolve().parent), dec_path.name
    if subprocess.run(["git", "-C", parent, "ls-files", "--error-unmatch", name], capture_output=True).returncode != 0:
        raise Refused("the gate decision file is not tracked by git")
    if subprocess.run(["git", "-C", parent, "diff", "--quiet", "HEAD", "--", name], capture_output=True).returncode != 0:
        raise Refused("the gate decision file differs from HEAD")


def decide(m, out, pins=PINS, root=ROOT):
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
    if dec_path.resolve() != Path(root).joinpath(*DECISION_REL).resolve():
        raise Refused("the gate decision is not <repo root of this script>/results/k6/gate_decision.json")
    dec = load(dec_path)
    if not isinstance(dec, dict) or dec.get("decision") != "GO":
        raise Refused("the gate decision is not GO")
    git_ok(dec_path)
    dev_pin = load(pins).get(DEV_KEY)
    if not dev_pin or dec.get("dev_cases_sha256") != dev_pin:
        raise Refused("the gate decision dev_cases_sha256 is not the pinned m1 dev sha")
    win = dec.get("winner_adapters")
    if win not in list(FAMILIES.values()):
        raise Refused("the gate decision winner_adapters is not exactly one family's adapter list")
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
    meta = pair_meta(cases)
    W, ncl = cluster_weights(meta)
    cboot = {k: weighted_auc(W, *models[k]) for k in ["base"] + [f"s{i}" for i in range(3)]}
    reasons, per = [], []
    failed = set()

    def bad(i, msg):
        reasons.append(msg)
        failed.add(i)
    for i in range(3):
        a = full[f"s{i}"]
        V, S = models[f"s{i}"]
        acc = (V > S).astype(float) + 0.5 * (V == S)
        accb = (W @ acc) / W.sum(axis=1)
        row = {"adapter": adapters[i], "auroc": a}
        if not a >= AUROC_MIN:
            bad(i, f"seed {i} AUROC {a:.4f} is below {AUROC_MIN}")
        d = boot[f"s{i}"] - boot["base"]
        lb = float(np.percentile(d, 5))
        row["lb_vs_base"] = lb
        if not lb > 0:
            bad(i, f"seed {i} paired-bootstrap lower bound vs base is {lb:.4f} (not above 0)")
        clb = float(np.percentile(cboot[f"s{i}"] - cboot["base"], 5))
        row["lb_vs_base_cluster"] = clb
        if not clb > 0:
            bad(i, f"seed {i} repository-cluster bootstrap lower bound vs base is {clb:.4f} over {ncl} repositories (not above 0)")
        for kind in BASELINES:
            b = full[kind]
            e = max(b, 1 - b)
            bb = boot[kind] if b >= 0.5 else 1 - boot[kind]
            dd = boot[f"s{i}"] - bb
            se = float(np.std(dd))
            if not a - e > 2 * se:
                bad(i, f"seed {i} AUROC {a:.4f} minus the {kind} baseline {e:.4f} is not above 2 SE ({2 * se:.4f})")
            row[kind] = {"baseline_auroc": e, "se": se}
        # descriptive only: nothing below enters the decision
        row["pair_accuracy"] = float(acc.mean())
        row["pair_accuracy_ci90"] = [float(np.percentile(accb, 5)), float(np.percentile(accb, 95))]
        row["stratum_auroc"] = strat(meta, V, S)
        per.append(row)
    res = {"decision": "NOT MET" if failed else "MET", "reasons": reasons, "per_seed": per, "base_auroc": full["base"],
           "base_stratum_auroc": strat(meta, *models["base"]), "n_clusters": ncl, "winner_adapters": list(win), "test_cases_sha256": csha}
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
    winners = list(FAMILIES["F3"])
    with tempfile.TemporaryDirectory(prefix="k6tgt_st_") as td:
        td = Path(td)
        cases = []
        for i in range(80):
            for lab in ("VULNERABLE", "SAFE"):
                body = "static int f%d(void) { return %d; }\n" % (i, rnd.randint(0, 9)) * rnd.randint(1, 6)
                cases.append({"id": f"c{i}:{lab[0]}", "code": body, "code_chars": len(body), "label": lab, "pair": f"p{i}",
                              "project": f"Proj{i % 9}", "source": "R2026-09"})
        cf = td / "cases.json"
        cf.write_text(json.dumps({"cases": cases}), encoding="utf-8")
        dev_sha = hashlib.sha256(b"synthetic dev set").hexdigest()
        pins = td / "pins.json"
        pins.write_text(json.dumps({TEST_KEY: sha(cf), DEV_KEY: dev_sha}), encoding="utf-8")
        repo = td / "repo"
        repo.mkdir()
        _git(repo, "init", "-q")

        dec_file = repo.joinpath(*DECISION_REL)

        def set_decision(decision="GO", adapters=None, dev=dev_sha, track=True, rel=DECISION_REL):
            """write the decision (at results/k6/gate_decision.json unless rel says otherwise) and commit it, or leave it untracked."""
            p = repo.joinpath(*rel)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps({"decision": decision, "winner": "F3", "winner_adapters": adapters or winners, "dev_cases_sha256": dev}),
                         encoding="utf-8")
            _git(repo, "add", "-A")
            if not track:
                _git(repo, "rm", "-q", "--cached", str(p.relative_to(repo)))
            _git(repo, "commit", "-q", "--allow-empty", "-m", "decision")
            return str(p)
        good = set_decision()
        stems = []

        def entry(stem, adapter, signal, **prov_mod):
            rows = [{"id": c["id"], "label": c["label"],
                     "p_vuln": rnd.random() + (signal if c["label"] == "VULNERABLE" else 0.0)} for c in cases]
            res, prov = td / f"{stem}_res.json", td / f"{stem}_prov.json"
            res.write_text(json.dumps({"auroc": 0.999, "per_case": rows}), encoding="utf-8")
            stems.append(stem)
            rid = str(500 + len(stems))
            p = {"result_sha256": sha(res), "cases_file_sha256": sha(cf), "ci": {"run_id": rid}, "git": {"dirty": False, "ref": REF},
                 "inputs": {"model": MODEL, "adapter": adapter, "scorer": SCORER}}
            for k, v in prov_mod.items():
                p[k].update(v)
            prov.write_text(json.dumps(p), encoding="utf-8")
            return {"result": str(res), "provenance": str(prov), "adapter": adapter, "run_id": rid}

        def manifest(signal, decision=good, ads=None, **prov_mod):
            ads = ads or winners
            return {"test_cases": str(cf), "gate_decision": decision, "base": entry("base", "", 0.0),
                    "seeds": [entry(f"s{i}", a, signal, **(prov_mod if i == 1 else {})) for i, a in enumerate(ads)]}

        def trial(name, m, want_rc):
            out = td / f"out_{len(bad)}_{abs(hash(name)) % 10**6}.json"
            try:
                rc = decide(m, out, pins=pins, root=repo)
            except Refused as e:
                rc = 2
                print(f"       ({name}: {e})")
            ok = rc == want_rc and out.exists() == (want_rc != 2)
            print(("ok   " if ok else "FAIL ") + f"{name}: exit {rc}")
            if not ok:
                bad.append(name)
        trial("three strong seeds -> MET", manifest(1.5), 0)
        trial("seeds with no signal -> NOT MET", manifest(0.0), 3)
        trial("reordered adapters -> refusal", manifest(1.5, ads=[winners[1], winners[0], winners[2]]), 2)
        trial("vsp_final_k4b_s2 as the third seed -> refusal", manifest(1.5, ads=winners[:2] + [REFUSED_ADAPTER]), 2)
        trial("a dirty provenance -> refusal", manifest(1.5, git={"dirty": True}), 2)
        trial("a provenance of another ref -> refusal", manifest(1.5, git={"ref": "refs/heads/main"}), 2)
        trial("a zero-shot provenance -> refusal", manifest(1.5, inputs={"scorer": "zeroshot"}), 2)
        trial("an entry run_id that is not the provenance's -> refusal", {**manifest(1.5), "base": {**entry("b2", "", 0.0), "run_id": "0"}}, 2)
        elsewhere = set_decision(rel=("elsewhere.json",))
        trial("a committed GO decision outside results/k6/gate_decision.json -> refusal", manifest(1.5, decision=elsewhere), 2)
        set_decision(decision="NO-GO")
        trial("a NO-GO decision -> refusal", manifest(1.5), 2)
        set_decision(track=False)
        trial("an untracked GO decision -> refusal", manifest(1.5), 2)
        set_decision(dev="0" * 64)
        trial("a decision whose dev_cases_sha256 is not the pin -> refusal", manifest(1.5), 2)
        mixed = [winners[0], FAMILIES["F1"][0], FAMILIES["F2"][0]]
        set_decision(adapters=mixed)
        trial("a decision whose winner_adapters is no family -> refusal", manifest(1.5, ads=mixed), 2)
        out = td / "once.json"
        out.write_text("KEEP", encoding="utf-8")
        try:
            decide(manifest(1.5), out, pins=pins, root=repo)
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
