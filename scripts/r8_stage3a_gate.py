#!/usr/bin/env python3
"""Round-8 stage 3a decision: does QLoRA tuning on advisory SFT items beat the untrained base on the advisory-conditioned X1 dev set? Scores nothing and runs no model: it reads
the six result files that scripts/r8_adv_score_3a.py produced in CI (three seeds x own / foreign description) plus the committed stage 2a base result, and writes ONE decision file.

  python scripts/r8_stage3a_gate.py --manifest M.json [--out results/k8/stage3a_decision.json]
  python scripts/r8_stage3a_gate.py --sets        the dev-set size from the pinned own case file (no result needed)

Exit 0 = the decision (TUNED or BASE) is written, write-once, to exactly results/k8/stage3a_decision.json of this repository; 2 = refusal (message on stderr, nothing written).
Acceptance: acceptance/improve/check_k8_stage3a.py.

Manifest (exactly these keys): own_cases, foreign_cases (exactly the pinned case paths), pre_registration (EXACTLY acceptance/improve/R8_STAGE3A_PREREG_2026-12-05.md, tracked by git and
unmodified vs HEAD), base {"result", "decision"} (exactly results/ci_ev_qwen3.8-27b_x1advown.json and results/k8/stage2a_decision.json, both tracked and unmodified; the decision's
inputs.own.result is the sha256 of that result), seeds {adv_sft_s0, adv_sft_s1, adv_sft_s2: {"own": E, "foreign": E}}, ci_runs [L, ...]. E = {result, provenance, adapter (the tag),
adapter_sha256, run_id}; L = {run_id, tag, set (r8a3own | r8a3foreign), status (registered | defect), evidence (required for a defect)}; exactly one registered row per (tag, set), every
entry's run registered for its tag and set. The items file, the two case files and (stage 2a) the own case file hash to their pins (k8_pins_3a.json / k8_pins.json).
Provenance of each result: result_sha256, cases_file_sha256 = the pin, inputs.model Qwen/Qwen3.8-27B, inputs.machine spark, inputs.adapter = the tag, inputs.adapter_sha256 = the entry's (the
three seeds' adapters differ, a seed's own and foreign runs read the same adapter), inputs.scorer advisory, inputs.sets "<key>=<case file>", git.ref refs/heads/k8, git.dirty false,
ci.run_id = the entry's. Result: model, adapter out/imp_<tag>, cases_file, per_case covering the case rows exactly with finite numeric p_vuln.

Dev set: r8_dev_sets.dev_pairs of the own case file (the stage 2a non-excluded pairs minus the identifier-leak pairs). AUROC = Mann-Whitney over the dev cases (positive VULNERABLE,
ties 1/2) in exact rational arithmetic. TUNED iff seed-mean own >= base own + 2/100 AND the 2.5th percentile of the paired difference (seed-mean own minus base own, project-cluster
bootstrap, numpy default_rng(1), 10,000 resamples) is > 0 AND min seed own >= base own AND every seed's gap (own minus foreign) >= 15/100; otherwise BASE. Descriptive flag
on_track_090: the carrier's own dev AUROC (the seed mean when TUNED, the base otherwise) >= 88/100.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import subprocess
import sys
from bisect import bisect_left, bisect_right
from fractions import Fraction
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import r8_dev_sets  # noqa: E402

MODEL = "Qwen/Qwen3.8-27B"
REF = "refs/heads/k8"
SCORER = "advisory"
TAGS = ("adv_sft_s0", "adv_sft_s1", "adv_sft_s2")
KEYS = {"own": "r8a3own", "foreign": "r8a3foreign"}
CASE_REL = {"own": "results/k8/x1_adv_cases.json", "foreign": "results/k8/x1_adv_foreign_cases.json"}
ITEMS_REL = "results/k8/adv_train_items.json"
PINS3_REL = "acceptance/improve/k8_pins_3a.json"
PINS2_REL = "acceptance/improve/k8_pins.json"
PREREG_REL = "acceptance/improve/R8_STAGE3A_PREREG_2026-12-05.md"
BASE_RESULT_REL = "results/ci_ev_qwen3.8-27b_x1advown.json"
BASE_DECISION_REL = "results/k8/stage2a_decision.json"
DECISION_REL = "results/k8/stage3a_decision.json"
GAIN_MIN, GAP_MIN, ON_TRACK = Fraction(2, 100), Fraction(15, 100), Fraction(88, 100)
P2_5_MIN = 0
RESAMPLES = 10000
HEX64 = re.compile(r"[0-9a-f]{64}")
MANIFEST_KEYS = {"own_cases", "foreign_cases", "pre_registration", "base", "seeds", "ci_runs"}
ENTRY_KEYS = {"result", "provenance", "adapter", "adapter_sha256", "run_id"}
LEDGER_KEYS = {"run_id", "tag", "set", "status", "evidence"}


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


def route(mean, base, p2_5, min_seed, gaps):
    """(decision, reasons): TUNED iff every condition holds; BASE lists every failed one. mean, base, min_seed, gaps are Fractions, p2_5 a float."""
    reasons = []
    if not mean >= base + GAIN_MIN:
        reasons.append(f"mean: the seed-mean own AUROC {float(mean):.4f} is below base {float(base):.4f} + {float(GAIN_MIN):.2f}")
    if not p2_5 > P2_5_MIN:
        reasons.append(f"p2.5: the 2.5th percentile of the paired difference (seed mean - base) {p2_5:.4f} is not above {P2_5_MIN}")
    if not min_seed >= base:
        reasons.append(f"min: the lowest seed own AUROC {float(min_seed):.4f} is below base {float(base):.4f}")
    low = [float(g) for g in gaps if not g >= GAP_MIN]
    if low:
        reasons.append(f"gap: a seed's own - foreign gap {low[0]:.4f} is below {float(GAP_MIN):.2f}")
    return ("BASE" if reasons else "TUNED"), reasons


def on_track(carrier_own):
    return bool(carrier_own >= ON_TRACK)


def git_tracked_clean(root, path, label):
    p = Path(path)
    if not p.is_file():
        raise Refused(f"{label} {path} does not exist")
    if subprocess.run(["git", "-C", str(root), "ls-files", "--error-unmatch", "--", str(p.resolve())], capture_output=True).returncode != 0:
        raise Refused(f"{label} is not tracked by git in this repository")
    if subprocess.run(["git", "-C", str(root), "diff", "--quiet", "HEAD", "--", str(p.resolve())], capture_output=True).returncode != 0:
        raise Refused(f"{label} differs from HEAD (or is not committed)")


def exact_path(root, given, rel, label):
    if not isinstance(given, str) or Path(given).resolve() != (Path(root) / rel).resolve():
        raise Refused(f"{label} must be exactly {rel} of this repository (got {given!r})")
    return Path(root) / rel


def pinned(root, pins, rel):
    want = pins.get(rel)
    if not (isinstance(want, str) and HEX64.fullmatch(want)):
        raise Refused(f"{PINS3_REL} does not pin {rel} by sha256")
    have = sha(Path(root) / rel)
    if have != want:
        raise Refused(f"{rel} does not hash to its pin in {PINS3_REL} ({have[:12]} vs {want[:12]})")
    return have


# ------------------------------------------------------------------ results
def auroc_frac(v, s):
    ss = sorted(s)
    w2 = 0
    for x in v:
        lo, hi = bisect_left(ss, x), bisect_right(ss, x)
        w2 += 2 * lo + (hi - lo)
    return Fraction(w2, 2 * len(v) * len(ss))


def read_scores(path, cases, adapter, cases_rel, who):
    """{(id, label): p_vuln} of a result file, after the model / adapter / cases_file / coverage rules."""
    res = load(path)
    if not isinstance(res, dict):
        raise Refused(f"{who}: the result is not a JSON object")
    if res.get("model") != MODEL:
        raise Refused(f"{who}: the result model is not {MODEL}")
    if res.get("adapter") != adapter:
        raise Refused(f"{who}: the result adapter is {res.get('adapter')!r}, not {adapter!r}")
    if res.get("cases_file") != cases_rel:
        raise Refused(f"{who}: the result cases_file is not {cases_rel}")
    pc = res.get("per_case")
    if not isinstance(pc, list):
        raise Refused(f"{who}: the result has no per_case list")
    got = {}
    for r in pc:
        if not isinstance(r, dict):
            raise Refused(f"{who}: a per_case row is not an object")
        key, p = (r.get("id"), r.get("label")), r.get("p_vuln")
        if isinstance(p, bool) or not isinstance(p, (int, float)) or not math.isfinite(p):
            raise Refused(f"{who}: per_case {key} has a non-finite or non-numeric p_vuln")
        if key in got:
            raise Refused(f"{who}: per_case {key} appears twice")
        got[key] = float(p)
    if set(got) != {(c["id"], c["label"]) for c in cases}:
        raise Refused(f"{who}: per_case does not cover the case rows exactly")
    return got


def prov_problem(prov, entry, tag, which, pins, res_path):
    inp = prov.get("inputs") if isinstance(prov.get("inputs"), dict) else {}
    git = prov.get("git") if isinstance(prov.get("git"), dict) else {}
    ci = prov.get("ci") if isinstance(prov.get("ci"), dict) else {}
    rel = CASE_REL[which]
    rules = ((prov.get("result_sha256") == sha(res_path), "provenance result_sha256 does not match the result file"),
             (prov.get("cases_file_sha256") == pins.get(rel), f"provenance cases_file_sha256 is not the pinned sha256 of {rel}"),
             (inp.get("model") == MODEL, "provenance inputs.model is not " + MODEL),
             (inp.get("machine") == "spark", "provenance inputs.machine is not spark"),
             (inp.get("adapter") == tag, f"provenance inputs.adapter is not {tag}"),
             (inp.get("adapter_sha256") == entry["adapter_sha256"], "provenance inputs.adapter_sha256 differs from the entry's adapter_sha256"),
             (inp.get("scorer") == SCORER, "provenance inputs.scorer is not " + SCORER),
             (inp.get("sets") == f"{KEYS[which]}={rel}", f"provenance inputs.sets is not {KEYS[which]}={rel}"),
             (git.get("ref") == REF, "provenance git.ref is not " + REF),
             (git.get("dirty") is False, "provenance git.dirty is not False (a dirty tree, or the field is missing)"),
             (isinstance(entry["run_id"], str) and ci.get("run_id") == entry["run_id"], "the entry run_id differs from the provenance ci.run_id"))
    return next((msg for ok, msg in rules if not ok), None)


def check_entries(seeds, pins):
    if not isinstance(seeds, dict) or set(seeds) != set(TAGS):
        raise Refused(f"manifest seeds must be exactly {list(TAGS)}")
    files, shas = [], []
    for tag in TAGS:
        e2 = seeds[tag]
        if not isinstance(e2, dict) or set(e2) != set(KEYS):
            raise Refused(f"manifest seeds.{tag} must be exactly own and foreign")
        for which in KEYS:
            e = e2[which]
            if not isinstance(e, dict) or set(e) != ENTRY_KEYS:
                raise Refused(f"manifest seeds.{tag}.{which} must be exactly {sorted(ENTRY_KEYS)}")
            if e["adapter"] != tag:
                raise Refused(f"manifest seeds.{tag}.{which}: adapter {e['adapter']!r} is not the tag")
            if not (isinstance(e["adapter_sha256"], str) and HEX64.fullmatch(e["adapter_sha256"])):
                raise Refused(f"manifest seeds.{tag}.{which}: adapter_sha256 is not 64 lowercase hex digits")
            files += [e["result"], e["provenance"]]
        if e2["own"]["adapter_sha256"] != e2["foreign"]["adapter_sha256"]:
            raise Refused(f"manifest seeds.{tag}: the own and foreign runs name different adapters")
        shas.append(e2["own"]["adapter_sha256"])
    if len(set(files)) != len(files):
        raise Refused("manifest: every result and provenance file may be named once only")
    if len(set(shas)) != len(shas):
        raise Refused("manifest: two seeds name the same adapter sha256 (the three adapters differ)")


# ------------------------------------------------------------------ ledger
def check_ledger(m, seeds):
    rows = m.get("ci_runs")
    if not isinstance(rows, list):
        raise Refused("manifest needs ci_runs (the run-id ledger: a list of {run_id, tag, set, status, evidence})")
    for r in rows:
        if not isinstance(r, dict) or set(r) - LEDGER_KEYS or any(k not in r for k in ("run_id", "tag", "set", "status")):
            raise Refused("a ci_runs row must be {run_id, tag, set, status[, evidence]}")
        ev = r.get("evidence")
        rules = ((isinstance(r["run_id"], str) and r["run_id"] != "", "a ci_runs row has no run_id string"),
                 (r["tag"] in TAGS, "a ci_runs row tag is not one of the three stage 3a tags"),
                 (r["set"] in KEYS.values(), "a ci_runs row set is not r8a3own or r8a3foreign"),
                 (r["status"] in ("registered", "defect"), "a ci_runs row status is not registered or defect"),
                 ("evidence" not in r or isinstance(ev, str), "a ci_runs row evidence is not a string"),
                 (r["status"] != "defect" or (isinstance(ev, str) and ev.strip() != ""), f"ci_runs defect row for run {r['run_id']} has no evidence"))
        bad = next((msg for ok, msg in rules if not ok), None)
        if bad:
            raise Refused(bad)
    ids = [r["run_id"] for r in rows]
    dup = sorted({i for i in ids if ids.count(i) > 1})
    if dup:
        raise Refused(f"ci_runs lists run_id {dup[0]} more than once")
    for tag in TAGS:
        for st in KEYS.values():
            n = sum(1 for r in rows if r["status"] == "registered" and r["tag"] == tag and r["set"] == st)
            if n != 1:
                raise Refused(f"ci_runs has {n} registered rows for ({tag}, {st}) (exactly one result per (tag, set))")
    by_id = {r["run_id"]: r for r in rows}
    for tag in TAGS:
        for which, st in KEYS.items():
            e = seeds[tag][which]
            r = by_id.get(e["run_id"])
            if r is None or r["status"] != "registered":
                raise Refused(f"run {e['run_id']} of ({tag}, {which}) is not registered in ci_runs")
            if r["tag"] != tag or r["set"] != st:
                raise Refused(f"ci_runs registers run {e['run_id']} for ({r['tag']}, {r['set']}), but the manifest entry is ({tag}, {st})")
    return rows


# ------------------------------------------------------------------ statistics
def weighted_auc(w, v, s):
    m = (v[:, None] > s[None, :]).astype(float) + 0.5 * (v[:, None] == s[None, :])
    return ((w @ m) * w).sum(axis=1) / w.sum(axis=1) ** 2


def paired_bootstrap(pairs):
    """2.5th percentile of (seed-mean own AUROC - base own AUROC) over project clusters (lower-cased), resampled with default_rng(1): the draws are shared by base and the seeds."""
    ids = {}
    cl = np.array([ids.setdefault(p["cluster"], len(ids)) for p in pairs])
    k = len(ids)
    draw = np.random.default_rng(1).integers(0, k, size=(RESAMPLES, k))
    counts = np.bincount((draw + np.arange(RESAMPLES)[:, None] * k).ravel(), minlength=RESAMPLES * k).reshape(RESAMPLES, k).astype(float)
    w = counts[:, cl]
    base = weighted_auc(w, np.array([p["base_v"] for p in pairs], float), np.array([p["base_s"] for p in pairs], float))
    tuned = sum(weighted_auc(w, np.array([p["own_v"][t] for p in pairs], float), np.array([p["own_s"][t] for p in pairs], float)) for t in TAGS) / len(TAGS)
    return float(np.percentile(tuned - base, 2.5)), k


# ------------------------------------------------------------------ main
def write_once(out, obj):
    try:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        with open(out, "x", encoding="utf-8", newline="\n") as fh:
            json.dump(obj, fh, indent=1)
            fh.write("\n")
    except FileExistsError:
        raise Refused(f"{out} exists (write-once)")


def canonical_out(root, out):
    canon = (Path(root) / DECISION_REL).resolve()
    if out is not None and Path(out).resolve() != canon:
        raise Refused(f"--out must be exactly {DECISION_REL} of this repository (got {out})")
    if canon.exists():
        raise Refused(f"{canon} exists (write-once)")
    return canon


def dev_set(root):
    own_cases = r8_dev_sets.open_own(None, root)
    pairs, counts = r8_dev_sets.dev_pairs(own_cases)
    return own_cases, pairs, counts


def decide(manifest_path, out_arg, root=ROOT):
    root = Path(root)
    canon = canonical_out(root, out_arg)
    m = load(manifest_path)
    if not isinstance(m, dict) or set(m) != MANIFEST_KEYS:
        raise Refused(f"manifest keys must be exactly {sorted(MANIFEST_KEYS)} (missing {sorted(MANIFEST_KEYS - set(m or {}))}, unexpected {sorted(set(m or {}) - MANIFEST_KEYS)})")
    pre = exact_path(root, m["pre_registration"], PREREG_REL, "the pre-registration")
    git_tracked_clean(root, pre, "the pre-registration")
    own_path = exact_path(root, m["own_cases"], CASE_REL["own"], "own_cases")
    for_path = exact_path(root, m["foreign_cases"], CASE_REL["foreign"], "foreign_cases")
    pins = load(root / PINS3_REL)
    if not isinstance(pins, dict):
        raise Refused(f"{PINS3_REL} is not a JSON object")
    items_sha = pinned(root, pins, ITEMS_REL)
    own_sha, for_sha = pinned(root, pins, CASE_REL["own"]), pinned(root, pins, CASE_REL["foreign"])
    base = m["base"]
    if not isinstance(base, dict) or set(base) != {"result", "decision"}:
        raise Refused("manifest base must be exactly {result, decision}")
    base_res = exact_path(root, base["result"], BASE_RESULT_REL, "base.result")
    base_dec = exact_path(root, base["decision"], BASE_DECISION_REL, "base.decision")
    git_tracked_clean(root, base_res, "the stage 2a base result")
    git_tracked_clean(root, base_dec, "the stage 2a decision")
    dec2 = load(base_dec)
    inp2 = dec2.get("inputs") if isinstance(dec2, dict) else None
    own2 = inp2.get("own") if isinstance(inp2, dict) else None
    if not (isinstance(own2, dict) and own2.get("result") == sha(base_res)):
        raise Refused("the stage 2a decision does not record the sha256 of the base result (inputs.own.result)")
    if inp2.get("own_cases") not in (None, own_sha):
        raise Refused("the stage 2a decision was made on a different own case file than the pinned one")
    if dec2.get("decision") != "OPEN":
        raise Refused("the stage 2a decision is not OPEN")
    seeds = m["seeds"]
    check_entries(seeds, pins)
    ledger = check_ledger(m, seeds)
    own_cases, dev, counts = dev_set(root)
    for_cases = load(for_path).get("cases")
    if not isinstance(for_cases, list) or not for_cases:
        raise Refused(f"{CASE_REL['foreign']} has no cases")
    pairs_in = {}
    for c in for_cases:
        pairs_in.setdefault(c["pair"], {})[c["label"]] = c
    cases = {"own": own_cases, "foreign": for_cases}
    scores = {}
    for tag in TAGS:
        for which in KEYS:
            e = seeds[tag][which]
            prov = load(e["provenance"])
            if not isinstance(prov, dict):
                raise Refused(f"({tag}, {which}): the provenance is not a JSON object")
            bad = prov_problem(prov, e, tag, which, pins, e["result"])
            if bad:
                raise Refused(f"({tag}, {which}): {bad}")
            scores[(tag, which)] = read_scores(e["result"], cases[which], f"out/imp_{tag}", CASE_REL[which], f"({tag}, {which})")
    base_scores = read_scores(base_res, own_cases, None, CASE_REL["own"], "base")
    if not dev:
        raise Refused("the dev set is empty")
    rows = []
    for p in dev:
        fo = pairs_in.get(p["pair"])
        if not fo or set(fo) != {"VULNERABLE", "SAFE"} or fo["VULNERABLE"]["id"] != p["v"]["id"] or fo["SAFE"]["id"] != p["s"]["id"]:
            raise Refused(f"the foreign case file disagrees with the own file on pair {p['pair']}")
        vk, sk = (p["v"]["id"], "VULNERABLE"), (p["s"]["id"], "SAFE")
        rows.append({"cluster": p["cluster"], "base_v": base_scores[vk], "base_s": base_scores[sk],
                     "own_v": {t: scores[(t, "own")][vk] for t in TAGS}, "own_s": {t: scores[(t, "own")][sk] for t in TAGS},
                     "for_v": {t: scores[(t, "foreign")][vk] for t in TAGS}, "for_s": {t: scores[(t, "foreign")][sk] for t in TAGS}})
    base_own = auroc_frac([r["base_v"] for r in rows], [r["base_s"] for r in rows])
    per_seed, own_f, gaps = {}, [], []
    for t in TAGS:
        o = auroc_frac([r["own_v"][t] for r in rows], [r["own_s"][t] for r in rows])
        f = auroc_frac([r["for_v"][t] for r in rows], [r["for_s"][t] for r in rows])
        per_seed[t] = {"auroc_own": float(o), "auroc_foreign": float(f), "gap": float(o - f), "exact_own": f"{o.numerator}/{o.denominator}", "exact_foreign": f"{f.numerator}/{f.denominator}"}
        own_f.append(o)
        gaps.append(o - f)
    mean_own = sum(own_f) / len(own_f)
    min_own = min(own_f)
    p25, k = paired_bootstrap(rows)
    decision, reasons = route(mean_own, base_own, p25, min_own, gaps)
    carrier_own = mean_own if decision == "TUNED" else base_own
    out = {"decision": decision, "stage": "r8_stage3a", "formulation": "c4 advisory-conditioned presence verification, QLoRA tuned (F2 recipe) vs the untrained base, X1 dev",
           "carrier": decision, "carrier_dev_own": float(carrier_own), "on_track_090": on_track(carrier_own),
           "base_own": float(base_own), "seed_mean_own": float(mean_own), "min_seed_own": float(min_own), "per_seed": per_seed, "reasons": reasons,
           "exact": {"base_own": f"{base_own.numerator}/{base_own.denominator}", "seed_mean_own": f"{mean_own.numerator}/{mean_own.denominator}", "min_seed_own": f"{min_own.numerator}/{min_own.denominator}"},
           "paired_diff": {"point": float(mean_own - base_own), "p2_5": p25, "rng": 1, "resamples": RESAMPLES, "n_clusters": k, "cluster": "project, lower-cased"},
           "routes": {"gain_min": float(GAIN_MIN), "gap_min": float(GAP_MIN), "on_track": float(ON_TRACK), "p2_5_min": P2_5_MIN, "resamples": RESAMPLES, "rng": 1},
           "dev": {"n_pairs": len(dev), "n_cases": 2 * len(dev), **{k2: v for k2, v in counts.items() if k2 not in ("n_dev",)}},
           "inputs": {"pins_3a": sha(root / PINS3_REL), "pins_2a": sha(root / PINS2_REL), "pre_registration": sha(pre), "items": items_sha, "own_cases": own_sha, "foreign_cases": for_sha,
                      "base_result": sha(base_res), "base_decision": sha(base_dec),
                      "adapters": {t: seeds[t]["own"]["adapter_sha256"] for t in TAGS},
                      "runs": {t: {w: {"result": sha(seeds[t][w]["result"]), "provenance": sha(seeds[t][w]["provenance"]), "run_id": seeds[t][w]["run_id"]} for w in KEYS} for t in TAGS}},
           "ci_runs": ledger}
    write_once(canon, out)
    print(f"r8_stage3a_gate: {decision} -> {DECISION_REL}")
    return 0


def sets_mode(root=ROOT):
    print(json.dumps(dev_set(root)[2], indent=1))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="round-8 stage 3a decision")
    ap.add_argument("--manifest")
    ap.add_argument("--out")
    ap.add_argument("--sets", action="store_true", help="print the dev-set size from the pinned own case file; no result needed")
    a = ap.parse_args(argv)
    try:
        if a.sets:
            return sets_mode()
        if not a.manifest:
            raise Refused("--manifest is required")
        return decide(a.manifest, a.out)
    except (Refused, r8_dev_sets.Refused) as e:
        print(f"r8_stage3a_gate: refused: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
