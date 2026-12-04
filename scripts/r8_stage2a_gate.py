#!/usr/bin/env python3
"""Round-8 stage 2a screen decision (plan section 4, row 2a): does advisory-conditioned presence verification (c4) survive a zero-shot look at the base model?
Scores nothing and runs no model: it reads the two result files that scripts/r8_adv_score.py produced in CI and writes ONE decision file.

  python scripts/r8_stage2a_gate.py --manifest M.json [--out results/k8/stage2a_decision.json] [--m0-root DIR]
  python scripts/r8_stage2a_gate.py --sets [--m0-root DIR]       the size of the primary set from the pinned case files and commit dates (no result needed)

Exit 0 = OPEN, 3 = CLOSED (the decision is written, write-once, to exactly results/k8/stage2a_decision.json of this repository), 2 = refusal (message on stderr,
nothing written, no statistic printed). Acceptance: acceptance/improve/check_k8_stage2a.py.

Manifest: {"own_cases", "foreign_cases", "pre_registration" (EXACTLY acceptance/improve/R8_STAGE2A_PREREG_2026-12-04.md, tracked by git and unmodified vs HEAD),
"own": E, "foreign": E, "ci_runs": [L, ...]}, E = {"result", "provenance", "adapter" (must be ""), "run_id"}, L = {"run_id", "tag" (""), "set" (x1advown | x1advforeign),
"status" (registered | defect), "evidence" (required for a defect)}; exactly one registered row per set and every entry's run registered for its set.
Case files must be exactly the pinned ones (acceptance/improve/k8_pins.json, by sha256), the commit dates and release rows the pinned m0 files. Provenance of both results:
result_sha256, cases_file_sha256 = the pin, inputs.model Qwen/Qwen3.8-27B, inputs.adapter "", inputs.scorer "advisory", inputs.sets "<key>=<case file>", git.ref
refs/heads/k8, git.dirty false, ci.run_id = the entry's.

Pair m1pN is row N (0-based) of releases/R2026-01..10/pairs.jsonl concatenated; the row's repo must equal the case project (case-insensitively); the key "repo@commit" is looked
up case-insensitively in results/commit_dates.json and committer_date is compared with 2026-08-05T00:00:00Z in UTC (an offset-less date is refused).
Primary set = pairs with committer date on or after the cutoff whose OWN-file flags desc_quotes_fix and desc_empty are false; all_non_excluded = flags false.
AUROC = Mann-Whitney over the cases of the set (positive VULNERABLE, ties 0.5) in exact rational arithmetic. Kill rule on the PRIMARY set:
CLOSED if AUROC_own < 78/100 or AUROC_own - AUROC_foreign < 5/100, otherwise OPEN. Descriptive only: by label_rule (from pairs.jsonl), by description-length tertile
(floor(3 * rank / n) over pairs sorted by (length, pair number)), and the 2.5th percentile of the gap own - foreign under the pair bootstrap (default_rng(0)) and the
cluster bootstrap (default_rng(1); cluster = project lower-cased), 10,000 resamples each.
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
from datetime import datetime, timezone
from fractions import Fraction
from pathlib import Path

import numpy as np
from scipy.stats import rankdata

ROOT = Path(__file__).resolve().parents[1]
MODEL = "Qwen/Qwen3.8-27B"
REF = "refs/heads/k8"
SCORER = "advisory"
SETS = {"own": "x1advown", "foreign": "x1advforeign"}
CASE_REL = {"own": "results/k8/x1_adv_cases.json", "foreign": "results/k8/x1_adv_foreign_cases.json"}
PINS_REL = "acceptance/improve/k8_pins.json"
PREREG_REL = "acceptance/improve/R8_STAGE2A_PREREG_2026-12-04.md"
DECISION_REL = "results/k8/stage2a_decision.json"
RELEASES = [f"R2026-{m:02d}" for m in range(1, 11)]
CUTOFF_TEXT = "2026-08-05T00:00:00Z"
CUTOFF = datetime(2026, 8, 5, tzinfo=timezone.utc)
OWN_MIN, GAP_MIN = Fraction(78, 100), Fraction(5, 100)
RESAMPLES = 10000
HEX64 = re.compile(r"[0-9a-f]{64}")
MANIFEST_KEYS = {"own_cases", "foreign_cases", "pre_registration", "own", "foreign", "ci_runs"}
ENTRY_KEYS = {"result", "provenance", "adapter", "run_id"}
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


# ------------------------------------------------------------------ pins, case files, m0
def load_pins(root):
    pins = load(Path(root) / PINS_REL)
    if not isinstance(pins, dict):
        raise Refused(f"{PINS_REL} is not a JSON object")
    return pins


def open_cases(root, given, which, pins):
    """the cases of the pinned own / foreign file; refused unless the file is exactly the pinned path and bytes."""
    rel = CASE_REL[which]
    if Path(given).resolve() != (Path(root) / rel).resolve():
        raise Refused(f"the {which} cases file must be exactly the pinned case file {rel} of this repository (got {given})")
    want = pins.get(rel)
    if not (isinstance(want, str) and HEX64.fullmatch(want)):
        raise Refused(f"the case file {rel} is not pinned in {PINS_REL}")
    have = sha(Path(root) / rel)
    if have != want:
        raise Refused(f"the case file {rel} does not hash to its pinned sha256 ({have[:12]} vs {want[:12]})")
    cases = load(Path(root) / rel).get("cases")
    if not isinstance(cases, list) or not cases:
        raise Refused(f"{rel} has no cases")
    return cases, have


def load_m0(m0, pins):
    """(release rows concatenated, lower-cased commit-date map, shas); the files must be the pinned ones."""
    m0 = Path(m0)
    want = pins.get("m0_commit_dates")
    if not (isinstance(want, str) and HEX64.fullmatch(want)):
        raise Refused(f"{PINS_REL} does not pin results/commit_dates.json (m0_commit_dates)")
    if sha(m0 / "results/commit_dates.json") != want:
        raise Refused("results/commit_dates.json of the m0 root does not hash to its pin (m0_commit_dates)")
    wp = pins.get("m0_pairs")
    if not (isinstance(wp, dict) and all(isinstance(wp.get(r), str) and HEX64.fullmatch(wp[r]) for r in RELEASES)):
        raise Refused(f"{PINS_REL} does not pin every releases/<R2026-01..10>/pairs.jsonl (m0_pairs)")
    rows, shas = [], {}
    for r in RELEASES:
        f = m0 / "releases" / r / "pairs.jsonl"
        shas[r] = sha(f)
        if shas[r] != wp[r]:
            raise Refused(f"releases/{r}/pairs.jsonl of the m0 root does not hash to its pin (m0_pairs)")
        for line in f.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rows.append(json.loads(line))
    dates = {}
    for k, v in load(m0 / "results/commit_dates.json").items():
        if k.lower() in dates:
            raise Refused(f"commit_dates.json has two keys that differ only in case: {k}")
        dates[k.lower()] = v
    return rows, dates, {"commit_dates": want, "pairs": shas}


def parse_date(text, what):
    try:
        d = datetime.fromisoformat(text)
    except (TypeError, ValueError):
        raise Refused(f"{what}: the committer date {text!r} is unparseable")
    if d.tzinfo is None:
        raise Refused(f"{what}: the committer date {text!r} has no timezone offset")
    return d.astimezone(timezone.utc)


def pair_table(own_cases, foreign_cases, rows, dates):
    """one dict per pair, ascending pair number, with date, flags, rule, project and the case ids of both members (scores are added later)."""
    def group(cases, name):
        g = {}
        for c in cases:
            m = re.fullmatch(r"m1p(\d+)", str(c.get("pair")))
            if not m:
                raise Refused(f"{name}: case {c.get('id')} has no m1p<N> pair")
            d = g.setdefault(int(m.group(1)), {})
            if c.get("label") not in ("VULNERABLE", "SAFE") or c["label"] in d:
                raise Refused(f"{name}: pair m1p{m.group(1)} has a repeated or unknown label")
            d[c["label"]] = c
        for n, d in g.items():
            if set(d) != {"VULNERABLE", "SAFE"}:
                raise Refused(f"{name}: pair m1p{n} is not one VULNERABLE and one SAFE case")
        return g
    go, gf = group(own_cases, "own"), group(foreign_cases, "foreign")
    if set(go) != set(gf) or any(go[n][lab]["id"] != gf[n][lab]["id"] or go[n][lab].get("project") != gf[n][lab].get("project") for n in go for lab in go[n]):
        raise Refused("the own and foreign case files disagree on pairs, ids or projects")
    out = []
    for n in sorted(go):
        v, s = go[n]["VULNERABLE"], go[n]["SAFE"]
        if n >= len(rows):
            raise Refused(f"pair m1p{n} has no row in releases/R2026-01..10/pairs.jsonl ({len(rows)} rows)")
        row = rows[n]
        proj = str(v.get("project", "")).strip()
        if str(row.get("repo", "")).strip().lower() != proj.lower():
            raise Refused(f"pair m1p{n}: the pairs.jsonl row repo {row.get('repo')!r} is not the case project {proj!r} (the numbering does not line up)")
        if row.get("cve") != v.get("cve") or v.get("cve") != s.get("cve"):
            raise Refused(f"pair m1p{n}: the row cve {row.get('cve')!r} differs from the case cve {v.get('cve')!r}")
        if v.get("label_rule") != row.get("label_rule") or s.get("label_rule") != row.get("label_rule"):
            raise Refused(f"pair m1p{n}: the case label_rule disagrees with pairs.jsonl ({row.get('label_rule')!r})")
        for lab in ("VULNERABLE", "SAFE"):
            for fld in ("description", "desc_quotes_fix", "desc_empty"):
                if fld not in go[n][lab]:
                    raise Refused(f"pair m1p{n}: the own case lacks {fld}")
        key = f"{row['repo']}@{row['commit']}".lower()
        if key not in dates:
            raise Refused(f"pair m1p{n}: no commit date for {key}")
        date = parse_date(dates[key].get("committer_date"), f"pair m1p{n}")
        out.append({"n": n, "project": proj, "cluster": proj.lower(), "rule": row["label_rule"], "date": date, "desc_len": len(v["description"]),
                    "quotes": bool(v["desc_quotes_fix"] or s["desc_quotes_fix"]), "empty": bool(v["desc_empty"] or s["desc_empty"]),
                    "ids": {"own": {"V": v["id"], "S": s["id"]}, "foreign": {"V": gf[n]["VULNERABLE"]["id"], "S": gf[n]["SAFE"]["id"]}}})
    return out


def split_sets(pairs):
    non = [p for p in pairs if not (p["quotes"] or p["empty"])]
    primary = [p for p in non if p["date"] >= CUTOFF]
    sizes = {"n_pairs_total": len(pairs), "n_post_cutoff": sum(1 for p in pairs if p["date"] >= CUTOFF), "n_post_cutoff_flagged": sum(1 for p in pairs if p["date"] >= CUTOFF and (p["quotes"] or p["empty"])),
             "n_primary": len(primary), "n_pre_cutoff": len(non) - len(primary), "n_all_non_excluded": len(non), "n_flagged_any": sum(1 for p in pairs if p["quotes"] or p["empty"]),
             "n_flagged_quotes": sum(1 for p in pairs if p["quotes"]), "n_flagged_empty": sum(1 for p in pairs if p["empty"])}
    return non, primary, sizes


# ------------------------------------------------------------------ results
def git_tracked_clean(root, path):
    p = Path(path)
    if p.resolve() != (Path(root) / PREREG_REL).resolve():
        raise Refused(f"the pre-registration must be exactly {PREREG_REL} of this repository (got {path})")
    if not p.is_file():
        raise Refused(f"pre-registration {path} does not exist")
    if subprocess.run(["git", "-C", str(root), "ls-files", "--error-unmatch", "--", str(p.resolve())], capture_output=True).returncode != 0:
        raise Refused("the pre-registration is not tracked by git in this repository")
    if subprocess.run(["git", "-C", str(root), "diff", "--quiet", "HEAD", "--", str(p.resolve())], capture_output=True).returncode != 0:
        raise Refused("the pre-registration differs from HEAD (or is not committed)")


def prov_problem(prov, entry, which, pin):
    inp = prov.get("inputs") if isinstance(prov.get("inputs"), dict) else {}
    git = prov.get("git") if isinstance(prov.get("git"), dict) else {}
    ci = prov.get("ci") if isinstance(prov.get("ci"), dict) else {}
    rel = CASE_REL[which]
    rules = ((prov.get("result_sha256") == sha(entry["result"]), "provenance result_sha256 does not match the result file"),
             (prov.get("cases_file_sha256") == pin, f"provenance cases_file_sha256 is not the pinned sha256 of {rel}"),
             (inp.get("model") == MODEL, "provenance inputs.model is not " + MODEL),
             (inp.get("adapter") == "", "provenance inputs.adapter is not blank (a base-model run has no adapter)"),
             (inp.get("scorer") == SCORER, "provenance inputs.scorer is not " + SCORER),
             (inp.get("sets") == f"{SETS[which]}={rel}", f"provenance inputs.sets is not {SETS[which]}={rel}"),
             (git.get("ref") == REF, "provenance git.ref is not " + REF),
             (git.get("dirty") is False, "provenance git.dirty is not False (a dirty tree, or the field is missing)"),
             (isinstance(entry["run_id"], str) and ci.get("run_id") == entry["run_id"], "the entry run_id differs from the provenance ci.run_id"))
    return next((msg for ok, msg in rules if not ok), None)


def read_scores(entry, which, cases, pin):
    """{(id, label): p_vuln} of one entry after every provenance and result rule."""
    prov = load(entry["provenance"])
    if not isinstance(prov, dict):
        raise Refused(f"{which}: the provenance is not a JSON object")
    bad = prov_problem(prov, entry, which, pin)
    if bad:
        raise Refused(f"{which}: {bad}")
    res = load(entry["result"])
    if not isinstance(res, dict):
        raise Refused(f"{which}: the result is not a JSON object")
    if res.get("model") != MODEL:
        raise Refused(f"{which}: the result model is not {MODEL}")
    if res.get("adapter") is not None:
        raise Refused(f"{which}: the result has an adapter ({res.get('adapter')!r}); the base model is scored with none")
    if res.get("cases_file") != CASE_REL[which]:
        raise Refused(f"{which}: the result cases_file is not {CASE_REL[which]}")
    pc = res.get("per_case")
    if not isinstance(pc, list):
        raise Refused(f"{which}: the result has no per_case list")
    got = {}
    for r in pc:
        key, p = (r.get("id"), r.get("label")), r.get("p_vuln")
        if isinstance(p, bool) or not isinstance(p, (int, float)) or not math.isfinite(p):
            raise Refused(f"{which}: per_case {key} has a non-finite or non-numeric p_vuln")
        if key in got:
            raise Refused(f"{which}: per_case {key} appears twice")
        got[key] = float(p)
    if set(got) != {(c["id"], c["label"]) for c in cases}:
        raise Refused(f"{which}: per_case does not cover the case rows exactly")
    return got


# ------------------------------------------------------------------ ledger
def ledger_rows(m):
    rows = m.get("ci_runs")
    if not isinstance(rows, list):
        raise Refused("manifest needs ci_runs (the run-id ledger: a list of {run_id, tag, set, status, evidence})")
    for r in rows:
        if not isinstance(r, dict) or set(r) - LEDGER_KEYS or any(k not in r for k in ("run_id", "tag", "set", "status")):
            raise Refused("a ci_runs row must be {run_id, tag, set, status[, evidence]}")
        ev = r.get("evidence")
        rules = ((isinstance(r["run_id"], str) and r["run_id"] != "", "a ci_runs row has no run_id string"),
                 (r["tag"] == "", "a ci_runs row tag is not blank (the base model has no adapter tag)"),
                 (r["set"] in SETS.values(), "a ci_runs row set is not x1advown or x1advforeign"),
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
    return rows


def check_ledger(m, entries):
    rows = ledger_rows(m)
    for st in SETS.values():
        n = sum(1 for r in rows if r["status"] == "registered" and r["set"] == st)
        if n != 1:
            raise Refused(f"ci_runs has {n} registered rows for set {st} (exactly one result per set)")
    by_id = {r["run_id"]: r for r in rows}
    for which, e in entries.items():
        r = by_id.get(e["run_id"])
        if r is None or r["status"] != "registered":
            raise Refused(f"run {e['run_id']} of the {which} result is not registered in ci_runs")
        if r["set"] != SETS[which]:
            raise Refused(f"ci_runs registers run {e['run_id']} for set {r['set']}, but the manifest entry is the {which} result (set mismatch)")
    return rows


# ------------------------------------------------------------------ statistics
def auroc_frac(v, s):
    """exact Mann-Whitney AUROC (V > S wins, ties 1/2) of two non-empty score lists."""
    ss = sorted(s)
    w2 = 0
    for x in v:
        lo, hi = bisect_left(ss, x), bisect_right(ss, x)
        w2 += 2 * lo + (hi - lo)
    return Fraction(w2, 2 * len(v) * len(ss))


def stats(pairs):
    if not pairs:
        return {"n_pairs": 0, "n_cases": 0, "auroc_own": None, "auroc_foreign": None, "gap": None}, None, None
    own = auroc_frac([p["own_v"] for p in pairs], [p["own_s"] for p in pairs])
    foreign = auroc_frac([p["for_v"] for p in pairs], [p["for_s"] for p in pairs])
    return {"n_pairs": len(pairs), "n_cases": 2 * len(pairs), "auroc_own": float(own), "auroc_foreign": float(foreign), "gap": float(own - foreign)}, own, foreign


def boot_auc(v, s):
    n = v.shape[1]
    r = rankdata(np.concatenate([v, s], axis=1), axis=1)
    return (r[:, :n].sum(axis=1) - n * (n + 1) / 2.0) / (n * n)


def weighted_auc(w, v, s):
    m = (v[:, None] > s[None, :]).astype(float) + 0.5 * (v[:, None] == s[None, :])
    return ((w @ m) * w).sum(axis=1) / w.sum(axis=1) ** 2


def gap_bootstrap(pairs):
    """2.5th percentile of the gap own - foreign: pairs resampled with default_rng(0), clusters (project lower-cased) with default_rng(1)."""
    ov, os_ = (np.array([p[k] for p in pairs], float) for k in ("own_v", "own_s"))
    fv, fs = (np.array([p[k] for p in pairs], float) for k in ("for_v", "for_s"))
    n = len(pairs)
    idx = np.random.default_rng(0).integers(0, n, size=(RESAMPLES, n))
    gp = boot_auc(ov[idx], os_[idx]) - boot_auc(fv[idx], fs[idx])
    ids = {}
    cl = np.array([ids.setdefault(p["cluster"], len(ids)) for p in pairs])
    k = len(ids)
    draw = np.random.default_rng(1).integers(0, k, size=(RESAMPLES, k))
    counts = np.bincount((draw + np.arange(RESAMPLES)[:, None] * k).ravel(), minlength=RESAMPLES * k).reshape(RESAMPLES, k).astype(float)
    w = counts[:, cl]
    gc = weighted_auc(w, ov, os_) - weighted_auc(w, fv, fs)
    return {"pair": {"rng": 0, "resamples": RESAMPLES, "p2_5": float(np.percentile(gp, 2.5))},
            "cluster": {"rng": 1, "resamples": RESAMPLES, "n_clusters": k, "p2_5": float(np.percentile(gc, 2.5))}}


def descriptive(primary):
    by_rule = {}
    for rule in sorted({p["rule"] for p in primary}):
        by_rule[rule] = stats([p for p in primary if p["rule"] == rule])[0]
    order = sorted(primary, key=lambda p: (p["desc_len"], p["n"]))
    n = len(order)
    terts = []
    for k in range(3):
        grp = [p for r, p in enumerate(order) if 3 * r // n == k] if n else []
        st = stats(grp)[0]
        st.update({"tertile": k + 1, "min_len": min((p["desc_len"] for p in grp), default=None), "max_len": max((p["desc_len"] for p in grp), default=None)})
        terts.append(st)
    return {"by_label_rule": by_rule, "by_desc_length_tertile": terts, "gap_bootstrap": gap_bootstrap(primary) if primary else None}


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


def decide(manifest_path, m0_root, out_arg, root=ROOT):
    root = Path(root)
    canon = canonical_out(root, out_arg)
    m = load(manifest_path)
    if not isinstance(m, dict) or set(m) != MANIFEST_KEYS:
        raise Refused(f"manifest keys must be exactly {sorted(MANIFEST_KEYS)} (missing {sorted(MANIFEST_KEYS - set(m or {}))}, unexpected {sorted(set(m or {}) - MANIFEST_KEYS)})")
    entries = {}
    for which in SETS:
        e = m[which]
        if not isinstance(e, dict) or set(e) != ENTRY_KEYS:
            raise Refused(f"manifest entry {which} must be exactly {sorted(ENTRY_KEYS)}")
        if e["adapter"] != "":
            raise Refused(f"manifest adapter of the {which} entry is not blank (a non-blank adapter is refused: the base model is scored)")
        entries[which] = e
    if entries["own"]["result"] == entries["foreign"]["result"] or entries["own"]["provenance"] == entries["foreign"]["provenance"]:
        raise Refused("manifest: the own and foreign entries must be different files")
    git_tracked_clean(root, m["pre_registration"])
    pins = load_pins(root)
    own_cases, own_sha = open_cases(root, m["own_cases"], "own", pins)
    for_cases, for_sha = open_cases(root, m["foreign_cases"], "foreign", pins)
    rows, dates, m0_shas = load_m0(m0_root, pins)
    pairs = pair_table(own_cases, for_cases, rows, dates)
    ledger = check_ledger(m, entries)
    own_p = read_scores(entries["own"], "own", own_cases, own_sha)
    for_p = read_scores(entries["foreign"], "foreign", for_cases, for_sha)
    for p in pairs:
        p["own_v"], p["own_s"] = own_p[(p["ids"]["own"]["V"], "VULNERABLE")], own_p[(p["ids"]["own"]["S"], "SAFE")]
        p["for_v"], p["for_s"] = for_p[(p["ids"]["foreign"]["V"], "VULNERABLE")], for_p[(p["ids"]["foreign"]["S"], "SAFE")]
    non, primary, sizes = split_sets(pairs)
    if not primary:
        raise Refused("the primary set is empty (no unflagged pair with a fix commit on or after the cutoff)")
    pr, own, foreign = stats(primary)
    al = stats(non)[0]
    gap = own - foreign
    reasons = []
    if own < OWN_MIN:
        reasons.append(f"own: the own-description AUROC {float(own):.4f} is below {float(OWN_MIN):.2f}")
    if gap < GAP_MIN:
        reasons.append(f"gap: the drop to the foreign-description control is {float(gap):.4f}, below {float(GAP_MIN):.2f}")
    decision = {"decision": "CLOSED" if reasons else "OPEN", "stage": "r8_stage2a", "formulation": "c4 advisory-conditioned presence verification, base model zero-shot, X1",
                "kill_rule": {"set": "primary", "own_min": float(OWN_MIN), "gap_min": float(GAP_MIN), "cutoff_utc": CUTOFF_TEXT},
                "primary": pr, "all_non_excluded": al, "reasons": reasons,
                "excluded": {"n_pairs_total": sizes["n_pairs_total"], "n_flagged_quotes": sizes["n_flagged_quotes"], "n_flagged_empty": sizes["n_flagged_empty"],
                             "n_flagged_any": sizes["n_flagged_any"], "n_pre_cutoff": sizes["n_pre_cutoff"], "n_primary": sizes["n_primary"]},
                "descriptive": descriptive(primary),
                "inputs": {"pins": sha(root / PINS_REL), "pre_registration": sha(root / PREREG_REL), "own_cases": own_sha, "foreign_cases": for_sha, "m0": m0_shas,
                           "own": {"result": sha(entries["own"]["result"]), "provenance": sha(entries["own"]["provenance"]), "run_id": entries["own"]["run_id"]},
                           "foreign": {"result": sha(entries["foreign"]["result"]), "provenance": sha(entries["foreign"]["provenance"]), "run_id": entries["foreign"]["run_id"]}},
                "ci_runs": ledger}
    write_once(canon, decision)
    print(f"r8_stage2a_gate: {decision['decision']} -> {DECISION_REL}")
    return 0 if not reasons else 3


def sets_mode(m0_root, root=ROOT):
    pins = load_pins(root)
    own_cases, _ = open_cases(root, Path(root) / CASE_REL["own"], "own", pins)
    for_cases, _ = open_cases(root, Path(root) / CASE_REL["foreign"], "foreign", pins)
    rows, dates, _ = load_m0(m0_root, pins)
    print(json.dumps(split_sets(pair_table(own_cases, for_cases, rows, dates))[2], indent=1))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="round-8 stage 2a screen decision")
    ap.add_argument("--manifest")
    ap.add_argument("--out")
    ap.add_argument("--m0-root", default=str(Path.home() / "missions/cyberdef-live-m0"))
    ap.add_argument("--sets", action="store_true", help="print the primary-set size from the pinned files; no result needed")
    a = ap.parse_args(argv)
    try:
        if a.sets:
            return sets_mode(a.m0_root)
        if not a.manifest:
            raise Refused("--manifest is required")
        return decide(a.manifest, a.m0_root, a.out)
    except Refused as e:
        print(f"r8_stage2a_gate: refused: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
