#!/usr/bin/env python3
"""Round-7 (K7) target: the one tiered read of the carrier named by the K7 gate on M1 test (R2026-09..10). Scores only; no model is run here.

  python scripts/imp_k7_target.py --manifest M.json [--out T.json]       (cwd = the git repo that holds the gate decision)
  python scripts/imp_k7_target.py --selftest

Exit 0 = MET-0.80, 4 = MET-0.70, 3 = NOT MET, 2 = refusal (message on stderr, never a traceback). --out is write-once: an existing file is
a refusal and is left untouched; a refusal writes no --out. Acceptance: acceptance/improve/check_k7_target.py; design: CURRENT_PLAN.md section 3.

Manifest: {"test_cases": path, "gate_decision": path, "base": E, "adapters": [E, ...], "ci_runs": [L, ...]}, E = {"result", "provenance", "adapter", "run_id"};
the adapters are the decision's carrier_adapters in order (3, or 9 for an E9 carrier); the base adapter is "".
Run-id ledger (R5): L = {"run_id": str, "tag": str ("" = the base), "set": "m1test", "status": "registered" | "defect", "evidence": str (required and non-empty when
status is defect)}. Refused unless the run_id of the base and of every carrier adapter is listed as "registered" with the entry's adapter as its tag and set m1test, each
(tag, set) has exactly one "registered" row and no run_id is listed twice. The result records the ledger verbatim ("ci_runs").
Refused unless: the decision file IS <repo root of this script>/results/k7/gate_decision.json, is tracked by git and unmodified vs HEAD, is JSON
with carrier in INC / E9 / T1 / T2 and carrier_adapters equal to that carrier's canonical list, dev_cases_sha256 = the pinned dev sha and
round6_decision_sha256 = sha256(results/k6/gate_decision.json) = the pin; carrier_adapter_sha256 has exactly one sha256 per carrier adapter (a round-6 adapter's
equals its k7_pins.json "adapters" pin); the pre-registration acceptance/improve/VSP_SFT_R7_PREREG_2026-12-03.md and the attestation
results/k7/test_unread_attestation.json are tracked by git and unmodified vs HEAD; every carrier adapter's test provenance has inputs.adapter_sha256 equal to
the decision's (the adapter scored on test is the one bound at decision time); no results/**/ci_ev_<tag>_m1test*.json exists for a tag outside the
carrier adapters and the base; the manifest adapters equal carrier_adapters in order (vsp_final_k4b_s2 nowhere); every provenance: cases_file_sha256
= the pinned test sha (<script dir>/../acceptance/improve/k7_pins.json), inputs.model Qwen/Qwen3.8-27B, inputs.scorer "selective", git.dirty False,
git.ref "refs/heads/k7", ci.run_id = the entry's run_id (a string), result_sha256, inputs.adapter = the entry's; the cases file IS the pinned
test file; per_case covers every test row exactly once with a finite numeric p_vuln.
Scores: a family carrier has 3 scores (the seeds); an E9 carrier has ONE, z = the per-row mean logit over its nine adapters (imp_k7_ensemble).
Per score: (a80) AUROC >= 0.80, (a70) AUROC >= 0.70; (b) the lower bound of AUROC - AUROC(base) at the 2.5th percentile is > 0 under the pair
bootstrap (10,000 resamples, default_rng(0)) AND under the repository-cluster bootstrap (clusters = project lowercased and stripped, 10,000,
default_rng(1)); (c) for each of the length / lines / if_count / static_count / function_count baselines (imp_verdict.baseline_scores, imported):
AUROC - max(b, 1 - b) > 2 SE, SE = std of the paired-bootstrap difference over the same resamples (a constant baseline is not skipped).
MET-0.80 iff every score meets (a80), (b), (c); else MET-0.70 iff every score meets (a70), (b), (c); else NOT MET.
Recorded: n_clusters; per score the cluster-bootstrap 90% interval of the AUROC (5th and 95th percentile) and the within-pair accuracy.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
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
from imp_k7_ensemble import ensemble  # noqa: E402
from imp_verdict import baseline_scores  # noqa: E402

PINS_REL = ("acceptance", "improve", "k7_pins.json")
DEV_KEY, TEST_KEY, DEC6_KEY = "results/m1_dev_cases.json", "results/m1_test_cases.json", "results/k6/gate_decision.json"
DECISION_REL = ("results", "k7", "gate_decision.json")
PREREG_REL = "acceptance/improve/VSP_SFT_R7_PREREG_2026-12-03.md"
ATTEST_REL = "results/k7/test_unread_attestation.json"
HEX64 = re.compile(r"[0-9a-f]{64}")
MODEL = "Qwen/Qwen3.8-27B"
SCORER = "selective"
REF = "refs/heads/k7"
AUROC_80, AUROC_70 = 0.80, 0.70
LB_PERCENTILE = 2.5            # 5 / 2: Bonferroni over the two nested tiers (owner decision D2)
RESAMPLES = 10000
BASELINES = ("length", "lines", "if_count", "static_count", "function_count")
CANON = {"INC": ["vsp_sft_r2", "vsp_sft_r2_s1", "vsp_sft_r2_s2"],
         "E9": ["vsp_sft_r1", "vsp_sft_r1_s1", "vsp_sft_r1_s2", "vsp_sft_r2", "vsp_sft_r2_s1", "vsp_sft_r2_s2",
                "vsp_final_k4b", "vsp_final_k4b_s1", "vsp_final_k4b_s2_r2"],
         "T1": ["vsp_k7_t1", "vsp_k7_t1_s1", "vsp_k7_t1_s2"], "T2": ["vsp_k7_t2", "vsp_k7_t2_s1", "vsp_k7_t2_s2"]}
REFUSED_ADAPTER = "vsp_final_k4b_s2"
BASE_STEM = MODEL.split("/")[-1].lower()
LEDGER_SET = "m1test"
LEDGER_STATUS = ("registered", "defect")
LEDGER_KEYS = {"run_id", "tag", "set", "status", "evidence"}
STRAY = re.compile(r"^ci_ev_(.+)_m1test\.json(\.provenance\.json)?$")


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


# ------------------------------------------------------------------ the decision and the files that must not exist
def git_ok(dec_path):
    parent, name = str(dec_path.resolve().parent), dec_path.name
    if subprocess.run(["git", "-C", parent, "ls-files", "--error-unmatch", name], capture_output=True).returncode != 0:
        raise Refused("the gate decision file is not tracked by git")
    if subprocess.run(["git", "-C", parent, "diff", "--quiet", "HEAD", "--", name], capture_output=True).returncode != 0:
        raise Refused("the gate decision file differs from HEAD")


def check_order(root):
    """F2: the pre-registration and the test-unread attestation were committed (tracked, unmodified vs HEAD) before this read."""
    for rel in (PREREG_REL, ATTEST_REL):
        p = Path(root) / rel
        if not p.is_file():
            raise Refused(f"{rel} does not exist: the pre-registration and the test-unread attestation come before the M1-test read")
        if subprocess.run(["git", "-C", str(root), "ls-files", "--error-unmatch", "--", rel], capture_output=True).returncode != 0:
            raise Refused(f"{rel} is not tracked by git")
        if subprocess.run(["git", "-C", str(root), "diff", "--quiet", "HEAD", "--", rel], capture_output=True).returncode != 0:
            raise Refused(f"{rel} differs from HEAD")


def read_decision(path, pins, root):
    dec_path = Path(path)
    if not dec_path.is_file():
        raise Refused("gate decision file missing")
    if dec_path.resolve() != Path(root).joinpath(*DECISION_REL).resolve():
        raise Refused("the gate decision is not <repo root of this script>/results/k7/gate_decision.json")
    git_ok(dec_path)
    dec = load(dec_path)
    if not isinstance(dec, dict) or dec.get("carrier") not in CANON:
        raise Refused("the gate decision carrier is not one of INC / E9 / T1 / T2")
    if dec.get("carrier_adapters") != CANON[dec["carrier"]]:
        raise Refused("the gate decision carrier_adapters is not the canonical list of its carrier")
    shas = dec.get("carrier_adapter_sha256")
    if not (isinstance(shas, dict) and set(shas) == set(dec["carrier_adapters"]) and all(isinstance(v, str) and HEX64.fullmatch(v) for v in shas.values())):
        raise Refused("the gate decision carrier_adapter_sha256 lacks one sha256 per carrier adapter")
    pinned = pins.get("adapters") if isinstance(pins.get("adapters"), dict) else {}
    if any(t in pinned and pinned[t] != v for t, v in shas.items()):
        raise Refused("the gate decision carrier_adapter_sha256 differs from the k7_pins.json adapters pin of a round-6 adapter")
    if not pins.get(DEV_KEY) or dec.get("dev_cases_sha256") != pins[DEV_KEY]:
        raise Refused("the gate decision dev_cases_sha256 is not the pinned m1 dev sha")
    r6 = sha(Path(root).joinpath(*DEC6_KEY.split("/")))
    if dec.get("round6_decision_sha256") != r6 or pins.get(DEC6_KEY) != r6:
        raise Refused("the round-6 decision sha256 differs from the one the K7 decision recorded or from the pin")
    return dec


def check_strays(root, allowed):
    """no ci_ev_<tag>_m1test*.json (any depth) for a tag outside the carrier adapters and the base: M1-test is read for the carrier only."""
    ok = set(allowed) | {BASE_STEM}
    base = Path(root) / "results"
    for p in sorted(base.rglob("*m1test*")) if base.is_dir() else []:
        m = STRAY.match(p.name)
        if m and m.group(1) not in ok:
            raise Refused(f"{p.relative_to(root)} exists: a tag outside the carrier adapters and the base was read on M1 test")


# ------------------------------------------------------------------ entries
def prov_problem(prov, entry, pin):
    inp = prov.get("inputs") if isinstance(prov.get("inputs"), dict) else {}
    git = prov.get("git") if isinstance(prov.get("git"), dict) else {}
    ci = prov.get("ci") if isinstance(prov.get("ci"), dict) else {}
    rules = ((prov.get("result_sha256") == sha(entry["result"]), "provenance result_sha256 does not match the result file"),
             (prov.get("cases_file_sha256") == pin, "provenance cases_file_sha256 is not the pinned m1 test sha"),
             (inp.get("model") == MODEL, "provenance model is not " + MODEL),
             (inp.get("adapter") == entry["adapter"], "provenance adapter differs from the manifest adapter"),
             (inp.get("scorer") == SCORER, "provenance inputs.scorer is not selective"),
             (git.get("dirty") is False, "provenance git.dirty is not False (a dirty tree, or the field is missing)"),
             (git.get("ref") == REF, "provenance git.ref is not " + REF),
             (isinstance(entry["run_id"], str) and ci.get("run_id") == entry["run_id"], "the entry run_id differs from the provenance ci.run_id"))
    return next((msg for ok, msg in rules if not ok), None)


def rows_of(result, cases):
    res = load(result)
    pc = res.get("per_case") if isinstance(res, dict) else None
    if not isinstance(pc, list):
        raise Refused("result has no per_case list")
    got = {}
    for r in pc:
        key, p = (r.get("id"), r.get("label")), r.get("p_vuln")
        if isinstance(p, bool) or not isinstance(p, (int, float)) or not math.isfinite(p):
            raise Refused(f"per_case {key} has a non-finite or non-numeric p_vuln")
        if key in got:
            raise Refused(f"per_case {key} appears twice")
        got[key] = float(p)
    if set(got) != {(c["id"], c["label"]) for c in cases}:
        raise Refused("per_case does not cover the test rows exactly")
    return got


def scores(entry, cases, want_adapter, pin, want_sha=None):
    if not isinstance(entry, dict) or any(k not in entry for k in ("result", "provenance", "adapter", "run_id")):
        raise Refused("an entry lacks result / provenance / adapter / run_id")
    if entry["adapter"] != want_adapter or entry["adapter"] == REFUSED_ADAPTER:
        raise Refused(f"adapter {entry['adapter']!r} where {want_adapter!r} is required")
    prov = load(entry["provenance"])
    if not isinstance(prov, dict):
        raise Refused("a provenance file is not a JSON object")
    bad = prov_problem(prov, entry, pin)
    if bad:
        raise Refused(bad)
    inp = prov["inputs"]
    if want_sha is not None and inp.get("adapter_sha256") != want_sha:
        raise Refused(f"provenance inputs.adapter_sha256 of {want_adapter} is not the sha256 the gate decision bound to it")
    return rows_of(entry["result"], cases)


def score_vectors(m, dec, cases, pin):
    """the score vectors aligned with the cases: three seeds, or the single E9 z."""
    want = dec["carrier_adapters"]
    ents = m["adapters"]
    if not isinstance(ents, list) or [e.get("adapter") if isinstance(e, dict) else None for e in ents] != want:
        raise Refused("manifest adapters differ from the gate decision's carrier_adapters")
    got = [scores(e, cases, t, pin, dec["carrier_adapter_sha256"][t]) for e, t in zip(ents, want)]
    if dec["carrier"] == "E9":
        z = ensemble({t: [{"id": k, "p_vuln": p} for k, p in g.items()] for t, g in zip(want, got)})
        return [np.array([z[(c["id"], c["label"])] for c in cases], float)]
    return [np.array([g[(c["id"], c["label"])] for c in cases], float) for g in got]


def row_problem(r, want_set):
    """the first rule one ci_runs row breaks, or None."""
    if not isinstance(r, dict) or set(r) - LEDGER_KEYS or any(k not in r for k in ("run_id", "tag", "set", "status")):
        return "a ci_runs row must be {run_id, tag, set, status[, evidence]}"
    ev = r.get("evidence")
    rules = ((isinstance(r["run_id"], str) and r["run_id"] != "", "a ci_runs row has no run_id string"),
             (isinstance(r["tag"], str), "a ci_runs row tag is not a string"),
             (r["set"] == want_set, f"a ci_runs row set is not {want_set}"),
             (r["status"] in LEDGER_STATUS, "a ci_runs row status is not registered or defect"),
             ("evidence" not in r or isinstance(ev, str), "a ci_runs row evidence is not a string"),
             (r["status"] != "defect" or (isinstance(ev, str) and ev.strip() != ""), f"ci_runs defect row for run {r['run_id']} has no evidence"))
    return next((msg for ok, msg in rules if not ok), None)


def ledger_rows(m, want_set):
    rows = m.get("ci_runs")
    if not isinstance(rows, list):
        raise Refused("manifest needs ci_runs (the run-id ledger: a list of {run_id, tag, set, status, evidence})")
    ids = [r.get("run_id") if isinstance(r, dict) else None for r in rows]
    for r in rows:
        bad = row_problem(r, want_set)
        if bad:
            raise Refused(bad)
    dup = sorted({i for i in ids if ids.count(i) > 1})
    if dup:
        raise Refused(f"ci_runs lists run_id {dup[0]} more than once")
    return rows


def check_ledger(m, entries, want_set):
    """R5: every scored entry's run is REGISTERED in the ledger under the entry's own tag, and each (tag, set) has exactly one registered row."""
    rows = ledger_rows(m, want_set)
    seen = set()
    for r in rows:
        if r["status"] == "registered":
            if (r["tag"], r["set"]) in seen:
                raise Refused(f"ci_runs has two registered rows for tag {r['tag']!r} on {r['set']}")
            seen.add((r["tag"], r["set"]))
    by_id = {r["run_id"]: r for r in rows}
    for e in entries:
        r = by_id.get(e["run_id"])
        if r is None or r["status"] != "registered":
            raise Refused(f"run {e['run_id']} of {e['adapter'] or 'base'} is not registered in ci_runs")
        if r["tag"] != e["adapter"]:
            raise Refused(f"ci_runs registers run {e['run_id']} for tag {r['tag']!r}, but the manifest entry is tag {e['adapter']!r} (tag mismatch)")
    return rows


# ------------------------------------------------------------------ statistics
def arrays(cases, vals):
    """(V, S): score vectors over pairs (the two cases sharing "pair"), in first-appearance order."""
    pairs = {}
    for c, v in zip(cases, vals):
        pairs.setdefault(c["pair"], {})[c["label"]] = v
    for k, d in pairs.items():
        if set(d) != {"VULNERABLE", "SAFE"}:
            raise Refused(f"pair {k} is not one VULNERABLE and one SAFE case")
    return np.array([d["VULNERABLE"] for d in pairs.values()]), np.array([d["SAFE"] for d in pairs.values()])


def full_auc(v, s):
    n = len(v)
    r = rankdata(np.concatenate([v, s]))
    return float((r[:n].sum() - n * (n + 1) / 2.0) / (n * n))


def boot_auc(v, s):
    n = v.shape[1]
    r = rankdata(np.concatenate([v, s], axis=1), axis=1)
    return (r[:, :n].sum(axis=1) - n * (n + 1) / 2.0) / (n * n)


def weighted_auc(w, v, s):
    m = (v[:, None] > s[None, :]).astype(float) + 0.5 * (v[:, None] == s[None, :])
    return ((w @ m) * w).sum(axis=1) / w.sum(axis=1) ** 2


def cluster_weights(cases):
    """(RESAMPLES, npairs) pair multiplicities of RESAMPLES resamples of the repositories (default_rng(1)); and the repository count."""
    first = {}
    for c in cases:
        first.setdefault(c["pair"], str(c["project"]).strip().lower())
    ids = {}
    cl = np.array([ids.setdefault(p, len(ids)) for p in first.values()])
    k = len(ids)
    idx = np.random.default_rng(1).integers(0, k, size=(RESAMPLES, k))
    counts = np.bincount((idx + np.arange(RESAMPLES)[:, None] * k).ravel(), minlength=RESAMPLES * k).reshape(RESAMPLES, k).astype(float)
    return counts[:, cl], k


def score_row(a, bcur, ctx):
    """one score's recorded numbers and the criteria it fails."""
    v, s, boot, cboot = bcur
    row = {"auroc": a}
    fails = []
    row["lb_vs_base"] = float(np.percentile(boot["s"] - boot["base"], LB_PERCENTILE))
    row["lb_vs_base_cluster"] = float(np.percentile(cboot["s"] - cboot["base"], LB_PERCENTILE))
    row["auroc_ci90"] = [float(np.percentile(cboot["s"], 5)), float(np.percentile(cboot["s"], 95))]
    acc = (v > s).astype(float) + 0.5 * (v == s)
    row["pair_accuracy"] = float(acc.mean())
    if not row["lb_vs_base"] > 0:
        fails.append("the pair-bootstrap lower bound vs base is not above 0")
    if not row["lb_vs_base_cluster"] > 0:
        fails.append("the repository-cluster lower bound vs base is not above 0")
    for kind in BASELINES:
        b = ctx["full"][kind]
        bb = ctx["boot"][kind] if b >= 0.5 else 1 - ctx["boot"][kind]
        se = float(np.std(boot["s"] - bb))
        e = max(b, 1 - b)
        row[kind] = {"baseline_auroc": e, "se": se}
        if not a - e > 2 * se:
            fails.append(f"AUROC minus the {kind} baseline {e:.4f} is not above 2 SE ({2 * se:.4f})")
    return row, fails


def evaluate(cases, base, vecs):
    """(per_score rows, outcome, reasons, n_clusters)."""
    codes = [c["code"] for c in cases]
    models = {"base": arrays(cases, base), **{f"s{i}": arrays(cases, p) for i, p in enumerate(vecs)},
              **{k: arrays(cases, baseline_scores(codes, k)) for k in BASELINES}}
    n = len(models["base"][0])
    idx = np.random.default_rng(0).integers(0, n, size=(RESAMPLES, n))
    w, ncl = cluster_weights(cases)
    full = {k: full_auc(v, s) for k, (v, s) in models.items()}
    boot = {k: boot_auc(v[idx], s[idx]) for k, (v, s) in models.items()}
    names = ["base"] + [f"s{i}" for i in range(len(vecs))]
    cboot = {k: weighted_auc(w, *models[k]) for k in names}
    ctx = {"full": full, "boot": boot}
    rows, ok80, ok70, reasons = [], True, True, []
    for i in range(len(vecs)):
        k = f"s{i}"
        row, fails = score_row(full[k], (*models[k], {"s": boot[k], "base": boot["base"]}, {"s": cboot[k], "base": cboot["base"]}), ctx)
        rows.append(row)
        reasons += [f"score {i} AUROC {full[k]:.4f}: {f}" for f in fails]
        ok80 = ok80 and not fails and full[k] >= AUROC_80
        ok70 = ok70 and not fails and full[k] >= AUROC_70
        if full[k] < AUROC_70:
            reasons.append(f"score {i} AUROC {full[k]:.4f} is below {AUROC_70}")
    outcome = "MET-0.80" if ok80 else ("MET-0.70" if ok70 else "NOT MET")
    return rows, outcome, reasons, ncl, full["base"]


OUT_RC = {"MET-0.80": 0, "MET-0.70": 4, "NOT MET": 3}


def decide(m, out, root=ROOT):
    if not isinstance(m, dict) or any(k not in m for k in ("test_cases", "gate_decision", "base", "adapters")):
        raise Refused("manifest needs test_cases, gate_decision, base, adapters")
    if out and Path(out).exists():
        raise Refused(f"{out} exists (write-once)")
    pins = load(Path(root).joinpath(*PINS_REL))
    csha = sha(m["test_cases"])
    pin = pins.get(TEST_KEY)
    if csha != pin:
        raise Refused("the cases file is not the pinned m1 test file")
    check_order(root)
    dec = read_decision(m["gate_decision"], pins, root)
    check_strays(root, dec["carrier_adapters"])
    cases = load(m["test_cases"]).get("cases")
    if not isinstance(cases, list) or not cases:
        raise Refused("the test cases file has no cases")
    base = np.array([scores(m["base"], cases, "", pin)[(c["id"], c["label"])] for c in cases], float)
    vecs = score_vectors(m, dec, cases, pin)
    ledger = check_ledger(m, [m["base"]] + m["adapters"], LEDGER_SET)
    rows, outcome, reasons, ncl, base_auc = evaluate(cases, base, vecs)
    res = {"outcome": outcome, "reasons": reasons, "carrier": dec["carrier"], "route": dec.get("route"), "per_score": rows, "base_auroc": base_auc,
           "n_clusters": ncl, "carrier_adapters": dec["carrier_adapters"], "test_cases_sha256": csha, "ci_runs": ledger}
    if out:
        try:
            with open(out, "x", encoding="utf-8", newline="\n") as fh:
                json.dump(res, fh, indent=1)
                fh.write("\n")
        except FileExistsError:
            raise Refused(f"{out} exists (write-once)")
    print(outcome)
    return OUT_RC[outcome]


# ------------------------------------------------------------------ selftest (synthetic test file, scores and git repo, in a temp dir)
def _git(cwd, *args):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=cwd, capture_output=True, text=True)


def _selftest_files(td, repo, rnd, cases):
    cf = td / "cases.json"
    cf.write_text(json.dumps({"cases": cases}), encoding="utf-8")
    dev_sha = hashlib.sha256(b"synthetic dev").hexdigest()
    k6dec = repo.joinpath(*DEC6_KEY.split("/"))
    k6dec.parent.mkdir(parents=True, exist_ok=True)
    k6dec.write_text('{"decision": "GO"}\n', encoding="utf-8")
    pins = {DEV_KEY: dev_sha, TEST_KEY: sha(cf), DEC6_KEY: sha(k6dec)}
    pf = repo.joinpath(*PINS_REL)
    pf.parent.mkdir(parents=True, exist_ok=True)
    pf.write_text(json.dumps(pins), encoding="utf-8")
    for rel in (PREREG_REL, ATTEST_REL):
        q = repo / rel
        q.parent.mkdir(parents=True, exist_ok=True)
        q.write_text("x\n", encoding="utf-8")
    return cf, dev_sha, sha(k6dec)


def _selftest():
    import random
    rnd = random.Random(1)
    bad = []

    def expect(name, ok):
        print(("ok   " if ok else "FAIL ") + name)
        if not ok:
            bad.append(name)
    with tempfile.TemporaryDirectory(prefix="k7tgt_st_") as td:
        td = Path(td)
        repo = td / "repo"
        repo.mkdir()
        _git(repo, "init", "-q")
        cases = []
        for i in range(80):
            for lab in ("VULNERABLE", "SAFE"):
                body = "static int f%d(void) { return %d; }\n" % (i, rnd.randint(0, 9)) * rnd.randint(1, 6)
                cases.append({"id": f"c{i}:{lab[0]}", "code": body, "label": lab, "pair": f"p{i}", "project": f"Proj{i % 9}"})
        cf, dev_sha, k6sha = _selftest_files(td, repo, rnd, cases)
        counter = [0]

        def entry(tag, signal):
            counter[0] += 1
            rows = [{"id": c["id"], "label": c["label"], "p_vuln": rnd.random() + (signal if c["label"] == "VULNERABLE" else 0.0)} for c in cases]
            res, prov = td / f"e{counter[0]}.json", td / f"e{counter[0]}.prov.json"
            res.write_text(json.dumps({"per_case": rows}), encoding="utf-8")
            rid = str(500 + counter[0])
            prov.write_text(json.dumps({"result_sha256": sha(res), "cases_file_sha256": sha(cf), "ci": {"run_id": rid}, "git": {"dirty": False, "ref": REF},
                                        "inputs": {"model": MODEL, "adapter": tag, "scorer": SCORER, "adapter_sha256": hashlib.sha256(tag.encode()).hexdigest()}}), encoding="utf-8")
            return {"result": str(res), "provenance": str(prov), "adapter": tag, "run_id": rid}

        def manifest(signal, ads=None):
            base, adapters = entry("", 0.0), [entry(t, signal) for t in (ads or CANON["INC"])]
            return {"test_cases": str(cf), "gate_decision": str(repo.joinpath(*DECISION_REL)), "base": base, "adapters": adapters,
                    "ci_runs": [{"run_id": e["run_id"], "tag": e["adapter"], "set": LEDGER_SET, "status": "registered"} for e in [base] + adapters]}

        def set_decision(track=True, carrier="INC"):
            p = repo.joinpath(*DECISION_REL)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps({"carrier": carrier, "route": "INCUMBENT", "carrier_adapters": CANON[carrier], "dev_cases_sha256": dev_sha,
                                     "round6_decision_sha256": k6sha,
                                     "carrier_adapter_sha256": {t: hashlib.sha256(t.encode()).hexdigest() for t in CANON[carrier]}}), encoding="utf-8")
            _git(repo, "add", "-A")
            if not track:
                _git(repo, "rm", "-q", "--cached", str(p.relative_to(repo)))
            _git(repo, "commit", "-q", "--allow-empty", "-m", "decision")

        def trial(name, m, want_rc):
            counter[0] += 1
            out = td / f"out{counter[0]}.json"
            try:
                rc = decide(m, out, root=repo)
            except Refused as e:
                rc = 2
                print(f"       ({name}: {e})")
            expect(f"{name}: exit {rc}", rc == want_rc and out.exists() == (want_rc != 2))
        set_decision()
        trial("three strong seeds -> MET-0.80", manifest(1.5), 0)
        trial("seeds without signal -> NOT MET", manifest(0.0), 3)
        trial("reordered adapters -> refusal", manifest(1.5, [CANON["INC"][1], CANON["INC"][0], CANON["INC"][2]]), 2)
        stray = repo / "results" / "ci_ev_vsp_sft_r1_m1test.json"
        stray.write_text("{}", encoding="utf-8")
        trial("a stray m1test result of another tag -> refusal", manifest(1.5), 2)
        stray.unlink()
        set_decision(track=False)
        trial("an untracked decision -> refusal", manifest(1.5), 2)
        out = td / "once.json"
        out.write_text("KEEP", encoding="utf-8")
        set_decision()
        try:
            decide(manifest(1.5), out, root=repo)
            ok = False
        except Refused:
            ok = out.read_text() == "KEEP"
        expect("an existing --out is refused and untouched", ok)
    print("imp_k7_target selftest " + ("PASS" if not bad else f"FAIL {bad}"))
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
