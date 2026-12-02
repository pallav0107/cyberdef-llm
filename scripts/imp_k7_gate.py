#!/usr/bin/env python3
"""Round-7 (K7) dev gate: names the single carrier of the one M1-test read from M1 dev (R2026-01..08). Scores only; no model is run here.

  python scripts/imp_k7_gate.py --manifest M.json [--out D.json]       the carrier decision
  python scripts/imp_k7_gate.py --stage1 T1|T2 --manifest M.json [--out O.json]    seed-0 screen of one challenger
  python scripts/imp_k7_gate.py --incumbent-check                     reproduce the committed F2 / base / length numbers, nothing else
  python scripts/imp_k7_gate.py --selftest

Exit 0 = a decision was written (stage 1: CONTINUE), 3 = stage 1 STOP, 2 = refusal (message on stderr, never a traceback, no output file).
--out is write-once. Acceptance: acceptance/improve/check_k7_gate.py; design: CURRENT_PLAN.md sections 1 and 2.

Manifest: {"dev_cases", "pre_registration" (EXACTLY <repo>/acceptance/improve/VSP_SFT_R7_PREREG_2026-12-03.md, tracked by git and unmodified vs HEAD), "arms": {"base": E, "INC": [E x3], "E9": [E x9], "T1": [E x3]?,
"T2": [E x3]?}, "ci_runs": [L, ...]}, E = {"result", "provenance", "adapter", "run_id"}. Stage 1: {"dev_cases", "pre_registration", "seed0": E}.
Run-id ledger (R5): L = {"run_id": str, "tag": str ("" = the base), "set": "m1dev", "status": "registered" | "defect", "evidence": str (required and non-empty when
status is defect)}. Refused unless every arm entry's run_id is listed as "registered" with the entry's adapter as its tag and set m1dev, each (tag, set) has exactly
one "registered" row and no run_id is listed twice. The decision records the ledger verbatim ("ci_runs").
Completeness (R4): when results/k7/stage1_T2.json is committed (HEAD) with decision CONTINUE (its working copy must equal HEAD), the manifest needs the three-entry T2 arm;
on the real pinned M1-dev file (sha256 REAL_DEV_SHA) --out is REQUIRED: without it the gate refuses before computing anything and prints no statistics.
Arms: base "" | INC = vsp_sft_r2, _s1, _s2 | E9 = the nine round-6 adapters (imp_k7_ensemble) | T1 = vsp_k7_t1[_s1|_s2] | T2 = vsp_k7_t2[...].
Round-6 files (base, INC, E9) are accepted ONLY when the sha256 of the result and of the provenance equal the pins in
acceptance/improve/k7_pins.json round6_dev (their provenance carries git.ref refs/heads/k6). Every new file (T1, T2) must carry git.ref
refs/heads/k7, git.dirty False, ci.run_id = the entry's run_id (a string), inputs.model Qwen/Qwen3.8-27B, inputs.scorer "selective",
result_sha256, cases_file_sha256 = the pinned dev sha and inputs.adapter = the entry's.

Statistic S(c): mean of the three seed AUROCs (T1, T2, INC) or the AUROC of the E9 score z (imp_k7_ensemble). AUROC is recomputed from
per_case (positive = VULNERABLE, ties 0.5). Halves: clusters (project lowercased and stripped) sorted by (-pairs, name), cluster i -> half i mod 2.
SCREEN-80: S >= 0.830, S(H0) >= 0.780, S(H1) >= 0.780, every seed >= 0.800 (families), and the guards.
DISPLACE-70: S > S(INC) and the one-sided 1.667th-percentile lower bound of S(c) - S(INC) > 0 under the pair bootstrap (default_rng(7)) and the
repository-cluster bootstrap (default_rng(8)), 10,000 resamples each, and the guards.
Decision field carrier_adapter_sha256 {tag: sha256 of out/imp_<tag>/adapter_model.safetensors} for EVERY carrier adapter: a round-6 adapter (INC, E9) takes
its sha from k7_pins.json "adapters"; a K7 adapter (T1, T2) from inputs.adapter_sha256 of its m1dev provenance (ci_step.sh provenance records it). A sha that is
missing or not 64 hex digits is a refusal. scripts/ci_step.sh (m1test) and scripts/imp_k7_target.py then require the adapter scored on test to carry it.
Guards: every seed (E9: the score) above the base AUROC; S above the best-direction length AUROC; stratum-B within-pair wins (pairs where the
VULNERABLE code is longer; seed mean) >= the base's - 2.
Carrier: the SCREEN-80 passer with the highest S (ties T2, T1, E9), else the DISPLACE-70 passer with the highest S, else INC (the incumbent).
Refused: an arm outside base / INC / E9 / T1 / T2, wrong adapters or counts, a path naming VSP-T, m1_test or m1_cases, a cases file that is
not the pinned dev file (or is the pinned test / full set, or has the VSP-T sha prefix), a round-6 file off its pin, a new file off the K7
provenance rules, bad per_case rows, an untracked or modified pre-registration, an existing --out, vsp_final_k4b_s2.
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

PINS_REL = ("acceptance", "improve", "k7_pins.json")
DEV_KEY, TEST_KEY, FULL_KEY = "results/m1_dev_cases.json", "results/m1_test_cases.json", "results/m1_cases.json"
MODEL = "Qwen/Qwen3.8-27B"
REF_K6, REF_K7 = "refs/heads/k6", "refs/heads/k7"
SCORER = "selective"
SCREEN_S, SCREEN_HALF, SCREEN_SEED, STAGE1_MIN = 0.830, 0.780, 0.800, 0.730
DISPLACE_Q = 1.6667            # 100 * 0.05 / 3: Bonferroni over the three challengers
RESAMPLES = 10000
INC = ["vsp_sft_r2", "vsp_sft_r2_s1", "vsp_sft_r2_s2"]
E9_ADAPTERS = ["vsp_sft_r1", "vsp_sft_r1_s1", "vsp_sft_r1_s2", "vsp_sft_r2", "vsp_sft_r2_s1", "vsp_sft_r2_s2",
               "vsp_final_k4b", "vsp_final_k4b_s1", "vsp_final_k4b_s2_r2"]
CHALLENGERS = {"T1": ["vsp_k7_t1", "vsp_k7_t1_s1", "vsp_k7_t1_s2"], "T2": ["vsp_k7_t2", "vsp_k7_t2_s1", "vsp_k7_t2_s2"]}
TIE_ORDER = ("T2", "T1", "E9")
REFUSED_ADAPTER = "vsp_final_k4b_s2"
FORBIDDEN_SHA_PREFIX = "543c4346"   # results/vsp_t_cases.json (VSP-T), identified by prefix: that file is never opened here
FORBIDDEN_NAME = re.compile(r"vsp_?t|m1_test|m1_cases", re.I)
PREREG_REL = "acceptance/improve/VSP_SFT_R7_PREREG_2026-12-03.md"   # the one pre-registration the gate accepts (F2)
HEX64 = re.compile(r"[0-9a-f]{64}")
FORBIDDEN_FILES = ("results/m1_cases.json", "results/m1_test_cases.json", "results/vsp_dev2_cases.json", "results/vsp_dev3_cases.json")
ARM_KEYS = {"base", "INC", "E9", "T1", "T2"}
REAL_DEV_SHA = "1ec791a05239c7ea05f4202d1ed45a1c592417e907809ffd36117378740fead2"   # the real pinned results/m1_dev_cases.json: statistics on it only for a decision that is WRITTEN (--out)
GATE_OUT_REL = "results/k7/gate_decision.json"   # the only --out of a decision run on the real pinned dev file (auditor C2)
STAGE1_REL = "results/k7/stage1_%s.json"   # written by --stage1 T1|T2 and committed; a committed CONTINUE obliges the manifest to carry that challenger's arm
LEDGER_SET = "m1dev"
LEDGER_STATUS = ("registered", "defect")
LEDGER_KEYS = {"run_id", "tag", "set", "status", "evidence"}
VOID_REL = "results/vsp_sft_k7t_void.json"   # committed evidence that T1 is void (fewer than 300 pairs survived): then no T1 arm is accepted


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


def check_name(path):
    if FORBIDDEN_NAME.search(str(path)):
        raise Refused(f"input {path} names a forbidden set (VSP-T, m1_test or m1_cases)")


def write_once(out, obj):
    try:
        with open(out, "x", encoding="utf-8", newline="\n") as fh:
            json.dump(obj, fh, indent=1)
            fh.write("\n")
    except FileExistsError:
        raise Refused(f"{out} exists (write-once)")


# ------------------------------------------------------------------ inputs: pins, dev set, entries
def load_pins(root):
    pins = load(Path(root).joinpath(*PINS_REL))
    if not isinstance(pins, dict) or not isinstance(pins.get("round6_dev"), dict):
        raise Refused("k7_pins.json has no round6_dev object")
    return pins


def forbidden_shas(pins, root):
    out = {pins.get(TEST_KEY), pins.get(FULL_KEY)} - {None}
    for rel in FORBIDDEN_FILES:
        if (Path(root) / rel).is_file():
            out.add(sha(Path(root) / rel))
    return out


def open_dev(path, pins, root):
    """the dev cases list; refused unless the file is exactly the pinned dev set (never the test / full / VSP-T sets)."""
    check_name(path)
    csha = sha(path)
    if csha.startswith(FORBIDDEN_SHA_PREFIX) or csha in forbidden_shas(pins, root):
        raise Refused("the cases file is a forbidden set (by content)")
    if csha != pins.get(DEV_KEY):
        raise Refused("the cases file is not the pinned m1 dev file")
    cases = load(path).get("cases")
    if not isinstance(cases, list) or not cases:
        raise Refused("the dev cases file has no cases")
    return cases, csha


def prov_problem(prov, entry, pin, ref):
    """the first provenance rule an entry breaks, or None."""
    inp = prov.get("inputs") if isinstance(prov.get("inputs"), dict) else {}
    git = prov.get("git") if isinstance(prov.get("git"), dict) else {}
    ci = prov.get("ci") if isinstance(prov.get("ci"), dict) else {}
    rules = ((prov.get("result_sha256") == sha(entry["result"]), "provenance result_sha256 does not match the result file"),
             (prov.get("cases_file_sha256") == pin, "provenance cases_file_sha256 is not the pinned m1 dev sha"),
             (inp.get("model") == MODEL, "provenance model is not " + MODEL),
             (inp.get("adapter") == entry["adapter"], "provenance adapter differs from the manifest adapter"),
             (inp.get("scorer") == SCORER, "provenance inputs.scorer is not selective"),
             (git.get("dirty") is False, "provenance git.dirty is not False (a dirty tree, or the field is missing)"),
             (git.get("ref") == ref, "provenance git.ref is not " + ref),
             (isinstance(entry["run_id"], str) and ci.get("run_id") == entry["run_id"], "the entry run_id differs from the provenance ci.run_id"))
    return next((msg for ok, msg in rules if not ok), None)


def read_rows(result, cases):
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
        raise Refused("per_case does not cover the dev rows exactly")
    return got


def read_entry(entry, cases, want_adapter, pin, pinned=None):
    """{(id, label): p_vuln} of one entry. pinned = {"result", "provenance"} for a round-6 file (then ref refs/heads/k6), else None (k7)."""
    if not isinstance(entry, dict) or any(k not in entry for k in ("result", "provenance", "adapter", "run_id")):
        raise Refused("an entry lacks result / provenance / adapter / run_id")
    check_name(entry["result"])
    check_name(entry["provenance"])
    if entry["adapter"] != want_adapter or entry["adapter"] == REFUSED_ADAPTER:
        raise Refused(f"adapter {entry['adapter']!r} where {want_adapter!r} is required")
    if pinned is not None and (sha(entry["result"]) != pinned.get("result") or sha(entry["provenance"]) != pinned.get("provenance")):
        raise Refused(f"a round-6 file of {want_adapter or 'base'} is not the pinned one (sha256)")
    prov = load(entry["provenance"])
    if not isinstance(prov, dict):
        raise Refused("a provenance file is not a JSON object")
    bad = prov_problem(prov, entry, pin, REF_K6 if pinned is not None else REF_K7)
    if bad:
        raise Refused(bad)
    return read_rows(entry["result"], cases)


def r6_pin(pins, tag):
    p = pins["round6_dev"].get(tag or "base")
    if not isinstance(p, dict):
        raise Refused(f"k7_pins.json round6_dev has no entry for {tag or 'base'}")
    return p


def read_r6(entry, cases, tag, pin, pins):
    return read_entry(entry, cases, tag, pin, r6_pin(pins, tag))


def read_family(entries, tags, cases, pin, pins=None):
    if not isinstance(entries, list) or len(entries) != len(tags):
        raise Refused(f"an arm must have exactly {len(tags)} entries")
    if pins is None:
        return [read_entry(e, cases, t, pin) for e, t in zip(entries, tags)]
    return [read_r6(e, cases, t, pin, pins) for e, t in zip(entries, tags)]


def git_tracked_clean(root, path, want=PREREG_REL):
    p = Path(path)
    if p.resolve() != (Path(root) / want).resolve():
        raise Refused(f"the pre-registration must be exactly {want} of this repository (got {path})")
    if not p.is_file():
        raise Refused(f"pre-registration {path} does not exist")
    if subprocess.run(["git", "-C", str(root), "ls-files", "--error-unmatch", "--", str(p.resolve())], capture_output=True).returncode != 0:
        raise Refused("the pre-registration is not tracked by git in this repository")
    if subprocess.run(["git", "-C", str(root), "diff", "--quiet", "HEAD", "--", str(p.resolve())], capture_output=True).returncode != 0:
        raise Refused("the pre-registration differs from HEAD")


def need_out_on_real(csha, out, want, root=ROOT):
    """R4b + C2: on the real pinned dev file the gate writes a decision or nothing: no --out, no computation, no printed statistic; and --out is EXACTLY `want` (repo-relative)
    resolved against the repository root, so the written file is the one the plan, the target and the CI read. Returns the path to write (the resolved canonical one when real)."""
    if csha != REAL_DEV_SHA:
        return out
    if not out:
        raise Refused("--out is required on the real m1 dev file (a decision is written write-once; no statistics are printed without it)")
    canon = (Path(root) / want).resolve()
    if (Path(root) / out).resolve() != canon:
        raise Refused(f"--out on the real m1 dev file must be exactly {want} of this repository (got {out})")
    return str(canon)


def committed_stage1(root, tag):
    """the parsed results/k7/stage1_<tag>.json as COMMITTED at HEAD (None when it is not in HEAD); a working copy that differs from HEAD is a refusal."""
    rel = STAGE1_REL % tag
    p = subprocess.run(["git", "-C", str(root), "show", f"HEAD:{rel}"], capture_output=True)
    if p.returncode != 0:
        return None
    f = Path(root) / rel
    if not f.is_file() or f.read_bytes() != p.stdout:
        raise Refused(f"{rel} differs from HEAD (a committed stage-1 file must be unmodified)")
    try:
        st = json.loads(p.stdout)
    except ValueError:
        st = None
    if not (isinstance(st, dict) and st.get("decision") in ("CONTINUE", "STOP")):
        raise Refused(f"{rel} is committed but is not a valid stage-1 decision (JSON with decision CONTINUE or STOP)")
    return st


def check_stage1_arms(arms, root):
    """R4a: a committed stage-1 CONTINUE of a challenger obliges the manifest to carry that challenger's three-entry arm (T1 is void: not asked)."""
    for tag in CHALLENGERS:
        if tag == "T1" and t1_void_problem(root):
            continue
        st = committed_stage1(root, tag)
        if isinstance(st, dict) and st.get("decision") == "CONTINUE" and tag not in arms:
            raise Refused(f"{STAGE1_REL % tag} is committed with decision CONTINUE: the manifest needs the three-entry {tag} arm")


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


def all_entries(arms):
    return [arms["base"]] + [e for k in arms if k != "base" for e in arms[k]]


# ------------------------------------------------------------------ statistics
def auroc(pos, neg):
    neg = np.sort(np.asarray(neg, float))
    pos = np.asarray(pos, float)
    lo, hi = np.searchsorted(neg, pos, "left"), np.searchsorted(neg, pos, "right")
    return float((lo + 0.5 * (hi - lo)).sum() / (len(pos) * len(neg)))


def norm_project(x):
    return str(x).strip().lower()


def layout(cases):
    """pair indices (V row, S row), normalised project, code lengths and the fixed halves of a dev set."""
    pairs = {}
    for i, c in enumerate(cases):
        d = pairs.setdefault(c["pair"], {})
        if c["label"] in d or c["label"] not in ("VULNERABLE", "SAFE"):
            raise Refused(f"pair {c['pair']} has a repeated or unknown label")
        d[c["label"]] = i
    if any(set(d) != {"VULNERABLE", "SAFE"} for d in pairs.values()):
        raise Refused("a pair is not one VULNERABLE and one SAFE case")
    vi = np.array([d["VULNERABLE"] for d in pairs.values()])
    si = np.array([d["SAFE"] for d in pairs.values()])
    proj = [norm_project(cases[min(v, s)]["project"]) for v, s in zip(vi, si)]
    lv = np.array([float(len(cases[i]["code"])) for i in vi])
    ls = np.array([float(len(cases[i]["code"])) for i in si])
    counts = {}
    for p in proj:
        counts[p] = counts.get(p, 0) + 1
    order = sorted(counts, key=lambda k: (-counts[k], k))
    half = {k: i % 2 for i, k in enumerate(order)}
    ids = {}
    cl = np.array([ids.setdefault(p, len(ids)) for p in proj])
    return {"vi": vi, "si": si, "half": np.array([half[p] for p in proj]), "isb": lv > ls, "lv": lv, "ls": ls,
            "cl": cl, "ncl": len(ids), "halves": {"H0": order[0::2], "H1": order[1::2]}}


def aligned(cases, got):
    return np.array([got[(c["id"], c["label"])] for c in cases], float)


def vs(L, p):
    return p[L["vi"]], p[L["si"]]


def win(v, s):
    return (v > s).astype(float) + 0.5 * (v == s)


def arm_stats(L, vectors):
    """seed AUROCs, their mean S, the mean AUROC on each fixed half and the mean stratum-B wins of a family (one vector for E9 / base)."""
    seeds, h0, h1, bw = [], [], [], []
    for p in vectors:
        v, s = vs(L, p)
        seeds.append(auroc(v, s))
        h0.append(auroc(v[L["half"] == 0], s[L["half"] == 0]))
        h1.append(auroc(v[L["half"] == 1], s[L["half"] == 1]))
        bw.append(float(win(v, s)[L["isb"]].sum()))
    return {"seeds": seeds, "S": float(np.mean(seeds)), "H0": float(np.mean(h0)), "H1": float(np.mean(h1)), "bwins": float(np.mean(bw))}


def boot_auc(v, s):
    n = v.shape[1]
    r = rankdata(np.concatenate([v, s], axis=1), axis=1)
    return (r[:, :n].sum(axis=1) - n * (n + 1) / 2.0) / (n * n)


def weighted_auc(w, v, s):
    m = (v[:, None] > s[None, :]).astype(float) + 0.5 * (v[:, None] == s[None, :])
    return ((w @ m) * w).sum(axis=1) / w.sum(axis=1) ** 2


class Resamples:
    """the two seeded resample sets: pairs (default_rng(7)) and repositories (default_rng(8)), 10,000 each, shared by every comparison."""

    def __init__(self, L):
        n = len(L["vi"])
        self.pair_idx = np.random.default_rng(7).integers(0, n, size=(RESAMPLES, n))
        k = L["ncl"]
        idx = np.random.default_rng(8).integers(0, k, size=(RESAMPLES, k))
        counts = np.bincount((idx + np.arange(RESAMPLES)[:, None] * k).ravel(), minlength=RESAMPLES * k).reshape(RESAMPLES, k)
        self.cluster_w = counts.astype(float)[:, L["cl"]]

    def means(self, L, vectors):
        """(pair, cluster) resampled AUROC of the mean over the vectors."""
        pr, cl = [], []
        for p in vectors:
            v, s = vs(L, p)
            pr.append(boot_auc(v[self.pair_idx], s[self.pair_idx]))
            cl.append(weighted_auc(self.cluster_w, v, s))
        return np.mean(pr, axis=0), np.mean(cl, axis=0)


def lower_bounds(res, L, vectors, inc_means):
    pr, cl = res.means(L, vectors)
    return {"pair_lb": float(np.percentile(pr - inc_means[0], DISPLACE_Q)), "cluster_lb": float(np.percentile(cl - inc_means[1], DISPLACE_Q))}


# ------------------------------------------------------------------ the decision rule (pure)
def classify(name, st, lb, ref):
    """flags of one candidate; ref = {"base_auroc", "leff", "base_bwins", "inc_S"}."""
    guards = (all(a > ref["base_auroc"] for a in st["seeds"]) and st["S"] > ref["leff"] and st["bwins"] >= ref["base_bwins"] - 2)
    seeds_ok = name == "E9" or all(a >= SCREEN_SEED for a in st["seeds"])
    screen = (st["S"] >= SCREEN_S and st["H0"] >= SCREEN_HALF and st["H1"] >= SCREEN_HALF and seeds_ok and guards)
    displace = (st["S"] > ref["inc_S"] and lb["pair_lb"] > 0 and lb["cluster_lb"] > 0 and guards)
    return {"screen": screen, "displace": displace, "guards": guards}


def pick(flags, S):
    """(carrier, route): best SCREEN-80 passer, else best DISPLACE-70 passer (ties T2, T1, E9), else the incumbent."""
    for key, route in (("screen", "SCREEN-80"), ("displace", "DISPLACE-70")):
        ok = [n for n in TIE_ORDER if n in flags and flags[n][key]]
        if ok:
            return max(ok, key=lambda n: (round(S[n], 12), -TIE_ORDER.index(n))), route
    return "INC", "INCUMBENT"


# ------------------------------------------------------------------ the gate
def arm_adapters(carrier):
    return {"INC": INC, "E9": E9_ADAPTERS, "T1": CHALLENGERS["T1"], "T2": CHALLENGERS["T2"]}[carrier]


def t1_void_problem(root):
    """a refusal message when results/vsp_sft_k7t_void.json is COMMITTED (read from HEAD, so deleting or editing the working copy changes nothing)
    with void true; None otherwise."""
    p = subprocess.run(["git", "-C", str(root), "show", f"HEAD:{VOID_REL}"], capture_output=True, text=True)
    if p.returncode != 0:
        return None
    try:
        v = json.loads(p.stdout)
    except ValueError:
        return None
    if not (isinstance(v, dict) and v.get("void") is True):
        return None
    return f"T1 is void ({VOID_REL}, {v.get('added_pairs')} < 300 pairs): no T1 arm or stage-1 file is accepted"


def check_arms(arms, root=ROOT):
    if not isinstance(arms, dict) or set(arms) - ARM_KEYS:
        raise Refused(f"arms must be a subset of {sorted(ARM_KEYS)}")
    if "T1" in arms and t1_void_problem(root):
        raise Refused(t1_void_problem(root))
    for k in ("base", "INC", "E9"):
        if k not in arms:
            raise Refused(f"arm {k} missing")
    flat = [arms["base"]] + [e for k in arms if k != "base" and isinstance(arms[k], list) for e in arms[k]]
    if any(isinstance(e, dict) and e.get("adapter") == REFUSED_ADAPTER for e in flat):
        raise Refused(f"adapter {REFUSED_ADAPTER} is refused")


def read_arms(arms, cases, pin, pins):
    base = aligned(cases, read_r6(arms["base"], cases, "", pin, pins))
    inc = [aligned(cases, g) for g in read_family(arms["INC"], INC, cases, pin, pins)]
    nine = read_family(arms["E9"], E9_ADAPTERS, cases, pin, pins)
    z = ensemble({t: [{"id": k, "p_vuln": p} for k, p in g.items()] for t, g in zip(E9_ADAPTERS, nine)})
    vecs = {"E9": [np.array([z[(c["id"], c["label"])] for c in cases], float)]}
    for t in ("T1", "T2"):
        if t in arms:
            vecs[t] = [aligned(cases, g) for g in read_family(arms[t], CHALLENGERS[t], cases, pin)]
    return base, inc, vecs


def carrier_shas(carrier, arms, pins):
    """{tag: sha256 of its adapter_model.safetensors} for every carrier adapter, from the pins (round-6 adapters) or the m1dev provenance (K7 adapters)."""
    tags = arm_adapters(carrier)
    if carrier in ("INC", "E9"):
        pinned = pins.get("adapters") if isinstance(pins.get("adapters"), dict) else {}
        got = {t: pinned.get(t) for t in tags}
    else:
        got = {}
        for t, e in zip(tags, arms[carrier]):
            prov = load(e["provenance"])
            inp = prov.get("inputs") if isinstance(prov, dict) and isinstance(prov.get("inputs"), dict) else {}
            got[t] = inp.get("adapter_sha256")
    bad = [t for t, v in got.items() if not (isinstance(v, str) and HEX64.fullmatch(v))]
    if bad:
        raise Refused("the carrier adapter sha256 is missing or malformed for " + ", ".join(bad) + (" (k7_pins.json adapters)" if carrier in ("INC", "E9") else " (m1dev provenance inputs.adapter_sha256)"))
    return got


def decision_record(arms, csha, root, ledger):
    return {"dev_cases_sha256": csha, "ci_runs": ledger, "round6_decision_sha256": sha(Path(root) / "results" / "k6" / "gate_decision.json"),
            "run_ids": {"base": arms["base"]["run_id"], **{k: [e["run_id"] for e in arms[k]] for k in arms if k != "base"}}}


def decide(m, out, root=ROOT):
    if not isinstance(m, dict) or any(k not in m for k in ("dev_cases", "pre_registration", "arms")):
        raise Refused("manifest needs dev_cases, pre_registration and arms")
    if out and Path(out).exists():
        raise Refused(f"{out} exists (write-once)")
    pins = load_pins(root)
    cases, csha = open_dev(m["dev_cases"], pins, root)
    out = need_out_on_real(csha, out, GATE_OUT_REL, root)
    git_tracked_clean(root, m["pre_registration"])
    arms = m["arms"]
    check_arms(arms, root)
    check_stage1_arms(arms, root)
    base, inc, vecs = read_arms(arms, cases, pins[DEV_KEY], pins)
    ledger = check_ledger(m, all_entries(arms), LEDGER_SET)
    L = layout(cases)
    res = Resamples(L)
    inc_means = res.means(L, inc)
    la = auroc(L["lv"], L["ls"])
    stats = {"INC": arm_stats(L, inc), **{n: arm_stats(L, v) for n, v in vecs.items()}}
    ref = {"base_auroc": auroc(*vs(L, base)), "leff": max(la, 1 - la), "base_bwins": arm_stats(L, [base])["bwins"], "inc_S": stats["INC"]["S"]}
    bounds = {n: lower_bounds(res, L, v, inc_means) for n, v in vecs.items()}
    flags = {n: classify(n, stats[n], bounds[n], ref) for n in vecs}
    carrier, route = pick(flags, {n: stats[n]["S"] for n in vecs})
    dec = {"carrier": carrier, "route": route, "carrier_adapters": list(arm_adapters(carrier)), "carrier_adapter_sha256": carrier_shas(carrier, arms, pins), "S": {n: s["S"] for n, s in stats.items()},
           "S_halves": {n: {"H0": s["H0"], "H1": s["H1"]} for n, s in stats.items()}, "halves": L["halves"], "bootstrap": bounds,
           "flags": flags, "base_auroc": ref["base_auroc"], "length_auroc": ref["leff"], "base_bwins": ref["base_bwins"],
           "seed_aurocs": {n: s["seeds"] for n, s in stats.items()}, **decision_record(arms, csha, root, ledger)}
    if out:
        write_once(out, dec)
    print(f"carrier {carrier} route {route} S " + json.dumps({n: round(s["S"], 4) for n, s in stats.items()}))
    return 0


def stage1(tag, m, out, root=ROOT):
    if tag not in CHALLENGERS:
        raise Refused(f"--stage1 takes T1 or T2, not {tag!r}")
    if tag == "T1" and t1_void_problem(root):
        raise Refused(t1_void_problem(root))
    if not isinstance(m, dict) or any(k not in m for k in ("dev_cases", "pre_registration", "seed0")):
        raise Refused("a stage-1 manifest needs dev_cases, pre_registration and seed0")
    if out and Path(out).exists():
        raise Refused(f"{out} exists (write-once)")
    pins = load_pins(root)
    cases, csha = open_dev(m["dev_cases"], pins, root)
    out = need_out_on_real(csha, out, STAGE1_REL % tag, root)
    git_tracked_clean(root, m["pre_registration"])
    got = read_entry(m["seed0"], cases, CHALLENGERS[tag][0], pins[DEV_KEY])
    a = auroc(*vs(layout(cases), aligned(cases, got)))
    dec = {"decision": "CONTINUE" if a >= STAGE1_MIN else "STOP", "tag": tag, "seed0_auroc": a, "threshold": STAGE1_MIN,
           "dev_cases_sha256": csha, "run_id": m["seed0"]["run_id"]}
    if out:
        write_once(out, dec)
    print(dec["decision"], tag, round(a, 4))
    return 0 if a >= STAGE1_MIN else 3


def incumbent_entry(root, tag):
    stem = "qwen3.8-27b" if tag == "" else tag
    res = Path(root) / "results" / f"ci_ev_{stem}_m1dev.json"
    prov = load(str(res) + ".provenance.json")
    rid = (prov.get("ci") or {}).get("run_id") if isinstance(prov, dict) else None
    return {"result": str(res), "provenance": str(res) + ".provenance.json", "adapter": tag, "run_id": rid}


def incumbent_check(root=ROOT):
    """opens only the base and the three F2 round-6 files (and the dev set), writes nothing, prints one line."""
    pins = load_pins(root)
    cases, _ = open_dev(Path(root) / DEV_KEY, pins, root)
    base = aligned(cases, read_r6(incumbent_entry(root, ""), cases, "", pins[DEV_KEY], pins))
    inc = [aligned(cases, read_r6(incumbent_entry(root, t), cases, t, pins[DEV_KEY], pins)) for t in INC]
    L = layout(cases)
    la = auroc(L["lv"], L["ls"])
    print(f"INC mean {arm_stats(L, inc)['S']:.4f} base {auroc(*vs(L, base)):.4f} length {max(la, 1 - la):.4f}")
    return 0


# ------------------------------------------------------------------ selftest (synthetic dev set, files and git repo, in a temp dir)
def _pure_checks(expect):
    flag = {"screen": True, "displace": True, "guards": True}
    none = {"screen": False, "displace": False, "guards": True}
    S = {"T1": 0.86, "T2": 0.84, "E9": 0.85}
    expect("the best SCREEN-80 passer is the carrier", pick({"T1": flag, "T2": flag, "E9": none}, S) == ("T1", "SCREEN-80"))
    expect("a tie goes to T2", pick({"T1": flag, "T2": flag}, {"T1": 0.9, "T2": 0.9}) == ("T2", "SCREEN-80"))
    expect("SCREEN-80 beats DISPLACE-70", pick({"T1": {**none, "displace": True}, "T2": flag}, S) == ("T2", "SCREEN-80"))
    expect("nobody passes -> the incumbent", pick({"T1": none, "T2": none, "E9": none}, S) == ("INC", "INCUMBENT"))
    ref = {"base_auroc": 0.6, "leff": 0.55, "base_bwins": 10.0, "inc_S": 0.70}
    st = {"seeds": [0.9, 0.85, 0.801], "S": 0.8503, "H0": 0.781, "H1": 0.9, "bwins": 8.0}
    lb = {"pair_lb": 1, "cluster_lb": 1}
    expect("a seed below 0.800 fails the screen", not classify("T2", {**st, "seeds": [0.9, 0.85, 0.799]}, lb, ref)["screen"])
    expect("a half below 0.780 fails the screen", not classify("T2", {**st, "H1": 0.779}, lb, ref)["screen"])
    expect("B wins two below the base still pass", classify("T2", st, lb, ref)["screen"])
    expect("B wins three below the base fail the guard", not classify("T2", {**st, "bwins": 7.0}, lb, ref)["guards"])


def _selftest_world(td, repo, rnd):
    cases = [{"id": f"c{i}:{lab[0]}", "code": "x" * (300 + ((i + k) % 7)), "label": lab, "pair": f"p{i}", "project": f"Proj{i % 6}"}
             for i in range(60) for lab, k in (("VULNERABLE", 0), ("SAFE", 3))]
    dev = td / "dev_cases.json"
    dev.write_text(json.dumps({"cases": cases}), encoding="utf-8")
    prereg = repo / PREREG_REL
    prereg.write_text("x\n", encoding="utf-8")
    (repo / "results/k6/gate_decision.json").write_text("{}\n", encoding="utf-8")
    counter = [0]

    shared = [rnd.random() * 0.5 for _ in cases]   # every round-6 adapter scores alike, so E9 cannot beat the incumbent

    def entry(tag, signal, ref):
        counter[0] += 1
        noise = shared if ref == REF_K6 and tag else [rnd.random() * 0.5 for _ in cases]
        rows = [{"id": c["id"], "label": c["label"], "p_vuln": min(0.999, max(0.001, noise[i] + (signal if c["label"] == "VULNERABLE" else 0)))}
                for i, c in enumerate(cases)]
        res, prov = td / f"r{counter[0]}.json", td / f"r{counter[0]}.prov.json"
        res.write_text(json.dumps({"per_case": rows}), encoding="utf-8")
        rid = str(900 + counter[0])
        inputs = {"model": MODEL, "adapter": tag, "scorer": SCORER, **({"adapter_sha256": hashlib.sha256(tag.encode()).hexdigest()} if ref == REF_K7 else {})}
        prov.write_text(json.dumps({"result_sha256": sha(res), "cases_file_sha256": sha(dev), "ci": {"run_id": rid}, "git": {"dirty": False, "ref": ref},
                                    "inputs": inputs}), encoding="utf-8")
        return {"result": str(res), "provenance": str(prov), "adapter": tag, "run_id": rid}

    def build(t2_signal):
        r6 = {t: entry(t, 0.12, REF_K6) for t in E9_ADAPTERS}
        r6[""] = entry("", 0.05, REF_K6)
        pins = {DEV_KEY: sha(dev), TEST_KEY: "t" * 64, FULL_KEY: "f" * 64,
                "round6_dev": {(t or "base"): {"result": sha(e["result"]), "provenance": sha(e["provenance"])} for t, e in r6.items()},
                "adapters": {t: hashlib.sha256(t.encode()).hexdigest() for t in E9_ADAPTERS}}
        (repo / "acceptance/improve/k7_pins.json").write_text(json.dumps(pins), encoding="utf-8")
        arms = {"base": r6[""], "INC": [r6[t] for t in INC], "E9": [r6[t] for t in E9_ADAPTERS],
                "T2": [entry(t, t2_signal, REF_K7) for t in CHALLENGERS["T2"]]}
        ledger = [{"run_id": e["run_id"], "tag": e["adapter"], "set": LEDGER_SET, "status": "registered"} for e in all_entries(arms)]
        return {"dev_cases": str(dev), "pre_registration": str(prereg), "arms": arms, "ci_runs": list({r["run_id"]: r for r in ledger}.values())}
    return build


def _selftest():
    import random
    bad = []

    def expect(name, ok):
        print(("ok   " if ok else "FAIL ") + name)
        if not ok:
            bad.append(name)
    _pure_checks(expect)
    with tempfile.TemporaryDirectory(prefix="k7gate_st_") as td:
        td = Path(td)
        repo = td / "repo"
        for rel in ("acceptance/improve", "results/k6"):
            (repo / rel).mkdir(parents=True)
        build = _selftest_world(td, repo, random.Random(3))
        for cmd in (["init", "-q"], ["add", "-A"]):
            subprocess.run(["git", "-C", str(repo), *cmd], capture_output=True)
        m = build(0.9)
        subprocess.run(["git", "-C", str(repo), "add", "-A"], capture_output=True)
        subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "x"], capture_output=True)

        def trial(name, mf, want_rc, want_carrier=None):
            out = td / f"out{len(bad)}_{abs(hash(name)) % 10**6}.json"
            try:
                rc = decide(mf, out, root=repo)
            except Refused as e:
                rc = 2
                print(f"       ({name}: {e})")
            got = json.loads(out.read_text())["carrier"] if rc == 0 and out.exists() else None
            expect(f"{name}: exit {rc}", rc == want_rc and out.exists() == (want_rc != 2) and (want_carrier is None or got == want_carrier))
        trial("a strong T2 is the SCREEN-80 carrier", m, 0, "T2")
        trial("a fourth challenger is refused", {**m, "arms": {**m["arms"], "T3": m["arms"]["T2"]}}, 2)
        trial("a forbidden dev path is refused", {**m, "dev_cases": str(td / "m1_test_cases.json")}, 2)
        trial("a missing pre-registration is refused", {**m, "pre_registration": str(td / "other.md")}, 2)
        m2 = build(0.0)
        trial("a T2 without signal leaves the incumbent", m2, 0, "INC")
        prov = Path(m2["arms"]["T2"][1]["provenance"])
        d = json.loads(prov.read_text())
        d["git"]["ref"] = REF_K6
        prov.write_text(json.dumps(d), encoding="utf-8")
        trial("a new file with git.ref k6 is refused", m2, 2)
        out = td / "once.json"
        out.write_text("KEEP", encoding="utf-8")
        try:
            decide(m, out, root=repo)
            ok = False
        except Refused:
            ok = out.read_text() == "KEEP"
        expect("an existing --out is refused and untouched", ok)
    print("imp_k7_gate selftest " + ("PASS" if not bad else f"FAIL {bad}"))
    return 0 if not bad else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--manifest")
    ap.add_argument("--out")
    ap.add_argument("--stage1", metavar="T1|T2")
    ap.add_argument("--incumbent-check", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(argv)
    if a.selftest:
        return _selftest()
    try:
        if a.incumbent_check:
            return incumbent_check()
        if not a.manifest:
            raise Refused("--manifest is required")
        if a.stage1:
            return stage1(a.stage1, load(a.manifest), a.out)
        return decide(load(a.manifest), a.out)
    except Refused as e:
        print(f"refused: {e}", file=sys.stderr)
        return 2
    except Exception as e:   # never a traceback
        print(f"refused: invalid input ({type(e).__name__}: {e})", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
