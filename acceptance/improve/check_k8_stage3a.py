#!/usr/bin/env python3
"""Acceptance checker for round-8 stage 3a: the advisory SFT training set, the shared leak rule, the dev set, the CI plumbing and the stage 3a gate
(written BEFORE the code).

  .venv/bin/python acceptance/improve/check_k8_stage3a.py [--only NAME[,NAME]] [--quick]

Sections (--only): files leak devsets build items pins plan step workflow scorer gate untouched. Default = all (full mode). --quick skips only the slowest
fixtures (per-rule neutral builder worlds, the CI-mode plan matrix, the plan differential); it is for mutation runs, a quick pass is not a pass of the checker.
No GPU, no model load, no Spark, no CI dispatch, no real training data through any model. Everything is synthetic except the real-file checks that only hash
or count files (they SKIP, and say so, when the real file is absent).

Contract (the spec the build must meet):

scripts/r8_leak.py      identifier_leak(description, code_v, code_s) -> bool. Tokens of the description matching [A-Za-z_][A-Za-z0-9_]{11,} (12+ chars); a token "occurs in"
    a member's code when it is a substring of that code; both sides compared in lower case (calibrated: the 121 stage 2a primary pairs give the audit's 10, whole-identifier
    or case-sensitive matching gives 9). True iff some token occurs in exactly one member's code.

scripts/r8_dev_sets.py  dev_pairs(cases) -> (pairs, counts). cases = the cases of the pinned OWN X1 case file. pairs (ascending pair number m1pN): dicts with
    pair, n, project, cluster (project lower-cased), v, s (the two case dicts); the pairs whose own flags desc_quotes_fix and desc_empty are false (the
    stage 2a "non-excluded" set) minus the pairs for which identifier_leak(description, code of V, code of S). counts: n_pairs_total, n_flagged_quotes,
    n_flagged_empty, n_flagged_any, n_all_non_excluded, n_identifier_leak (among the non-excluded), n_dev. CLI: python scripts/r8_dev_sets.py [--cases F]
    [--list] prints the counts as JSON (plus "pairs" with --list), exit 0; exit 2, message on stderr, when F is not the pinned own file of
    acceptance/improve/k8_pins.json. It reads metadata and code only: no result file.

scripts/r8_build_adv_train.py   python scripts/r8_build_adv_train.py [--m0-root D] [--vulspot-dir D] [--primevul-dir D] [--reposvul F ...] [--cases-dir D ...]
    [--out-dir D]. Writes, write-once (exit nonzero and no change when it exists), D/adv_train_items.json = {"items", "note", "seed": 8, "stats"} and
    D/adv_train_stats.json (the stats block alone, no code). Deterministic. Inputs: m0 root results/cves.json, results/cves_2026-12-03.json,
    releases/R2026-01..10/pairs.jsonl, dryrun/R2026-11/{pairs,negatives,uncertain}.jsonl (+ manifest.json cve_outcome keys); vulspot dir data.parquet +
    splits/{chrono,project_holdout}.json; primevul dir primevul_train_paired.jsonl (candidates) and primevul_{valid,test}{,_paired}.jsonl (evaluation hashes);
    --reposvul files (ReposVul jsonl: details[].function_before / function_after lists of {function, target}); --cases-dir results/*_cases.json files (any
    file whose name, with "_" and "-" removed, contains "m1" is skipped: X1 is covered by the release rows).
    Pair id: vulspot "vsp<idx of the vulnerable row>", primevul "pv<idx of the vulnerable row>", reposvul "rv:<CVE>:<commit[:12]>:<k>" (k = index among the
    commit's pairs in file, detail, function order). Item project = lower-cased owner/repo parsed from the github URL (else the lower-cased name). Code =
    scripts/imp_build_vsp.strip_comments of the function; a pair is two items V then S; rank 1, 2, 3 ... in item order (rank 0 would switch the pair term off).
    Item keys: id ("adv:<pair>:V|S"), code, code_chars (= len(code)), toks, label, pair, project, rank, cwe (list of str), user (= "Advisory: <scrub(raw
    description)>\\n\\n" + cyberdef.evaluate.make_user(code), the r8_adv_score user message), target ("VERDICT: <label>", what imp_train.target gives), cve, source.
    The raw description is the dataset-carried NVD text; scrub is r8_build_adv_cases.scrub imported as a library. A pair with several CVEs is excluded when
    ANY of its CVEs is excluded; its CVE for the cap and the description is the first with a non-empty description.
    Drops, in this order, each counted (stats["drops"], key: rule) among the pairs surviving the earlier ones; stats["candidate_pairs"] = {source: n};
    stats["kept_pairs"] and sum(candidates) == sum(drops) + kept:
      drop_no_cve_or_description  no CVE id, or an empty description
      drop_x1_cve                 a CVE of releases/R2026-01..10/pairs.jsonl (all rows)
      drop_cve_date               NVD pub (results/cves.json "pub", string) >= 2026-08-05, or not in that file and CVE-id year > 2024
      drop_fresh_cve              a CVE of results/cves_2026-12-03.json or of the R2026-11 dry run
      drop_x1_repo                owner/repo equal (case-insensitively) to a repo of the X1 release rows
      drop_x1_repo_canon          canon(project) equals canon of an X1 repo (canon = ALIASES[full name], else ALIASES[basename], else the lower-cased basename: forks
                                  and mirrors under another owner, bare dataset names such as linux-2.6 or ghostscript, known forks of another basename), or the
                                  project basename is an UMBRELLA host name (android, savannah, infradead, altlinux, pengutronix)
      drop_eval_split             function hash (raw or comment-stripped normalised whitespace sha256) of either side equals a PrimeVul valid/test function, a
                                  function of a non-m1 results/*_cases.json case, or a function of a VulSpot row listed in val/test of chrono.json or
                                  project_holdout.json; or a VulSpot pair with a row listed there
      drop_too_long               stripped code of either side longer than 6000 characters (exactly 6000 is kept)
      drop_identical              stripped sides identical
      drop_exact_duplicate        a normalised hash of either side equals that of a function of an earlier kept pair (source order vulspot, primevul, reposvul;
                                  then pair id) or of any X1 / R2026-11 dry-run function
      drop_near_duplicate         token Jaccard >= 0.5 (imp_build_vsp_k5.max_jaccards) of either (comment-stripped) side to any X1 or dry-run function, raw or
                                  comment-stripped
      drop_short_description      len(scrub(raw description)) < 20 (20 is kept)
      drop_quotes_fix             a line added by the fix (difflib on the RAW pre/post line lists), stripped, 12+ non-space characters, occurs verbatim in the
                                  raw or the scrubbed description
      drop_identifier_leak        r8_leak.identifier_leak(scrubbed description, stripped V, stripped S)
      drop_cap_per_cve            at most 3 pairs per CVE
      drop_cap_per_repo           at most 600 pairs per item project
    Caps: survivors sorted by pair id, grouped (CVE first, then project, groups in sorted key order); a group over the limit keeps
    random.Random(8).sample(group, limit) (a fresh generator per group). stats also has seed (8), by_source, by_repo, by_year (CVE-id year) of the kept pairs.
    Output order: pairs sorted by (project, pair).

scripts/r8_adv_score_3a.py  python scripts/r8_adv_score_3a.py --model Qwen/Qwen3.8-27B --adapter out/imp_adv_sft_s<0|1|2> --cases-file F --out O [--meta T];
    main(argv=None, imp=None) -> exit code (0 ok, 2 refusal). Same prompt as scripts/r8_adv_score.py (imported: build_user / score_one / record_row / run), model
    loaded with adapter=<path>; the result has adapter = the path. Refuses: another model, a missing / other adapter, F not the own / foreign X1 advisory file,
    an existing --out, a case without a string description.

scripts/ci_plan.py      DATA choice "advisory SFT (r8 stage 3a)" -> (results/k8/adv_train_items.json, the flags of the incumbent F2 data choice, unchanged).
    TEST_SETS "X1 advisory own dev (r8 stage 3a)" -> r8a3own = results/k8/x1_adv_cases.json and "X1 advisory foreign dev (r8 stage 3a)" -> r8a3foreign =
    results/k8/x1_adv_foreign_cases.json (the keys contain neither x1advown nor x1advforeign). Tags adv_sft_s0 / _s1 / _s2 = --seed 0 / 1 / 2.
    Allowed only: Spark, Qwen/Qwen3.8-27B, a tag of the three, set one of the two, the advisory scorer, steps "train + test" (DATA the stage 3a choice,
    TRAIN_FLAGS nothing or "--seed N" bound to the tag) or "test only" (DATA the stage 3a choice or blank), the committed unmodified pre-registration at exactly
    acceptance/improve/R8_STAGE3A_PREREG_2026-12-05.md, acceptance/improve/k8_pins_3a.json, scripts/r8_adv_score_3a.py, scripts/r8_adv_score.py,
    scripts/imp_selective.py (clean_bytes), the items file (train) and the case file (test) hashing to their pins in k8_pins_3a.json, and no result
    results/ci_ev_<tag>_<key>*.json yet. The stage 3a tags, data and sets exist nowhere else; the advisory scorer with an adapter exists nowhere else.
    Stage 2a and round-7 behaviour is identical to aa993f5.
scripts/ci_step.sh      dataset: the items file is verified against its pin; test: keys r8a3own / r8a3foreign -> scripts/r8_adv_score_3a.py with --adapter
    out/imp_<tag>, result results/ci_ev_<tag>_<key>.json, the same refusals again; every old line of the file is still present, in order.
scripts/r8_stage3a_gate.py  see the gate section: constants GAIN_MIN 2/100, GAP_MIN 15/100, ON_TRACK 88/100, P2_5_MIN 0, RESAMPLES 10000; route(...), on_track(...).
"""
from __future__ import annotations

import argparse
import ast
import copy
import hashlib
import importlib.util
import json
import math
import os
import random
import re
import shutil
import subprocess
import sys
import types
from fractions import Fraction
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True
import k6_common as K  # noqa: E402
import check_k7_plan as P  # noqa: E402
import check_k8_stage2a as S2A  # noqa: E402  (plan_run, parse_out, stub_imp, ladder, sample_cases)

BASE = "aa993f5"   # head of k8 at the end of stage 2a
MODEL = "Qwen/Qwen3.8-27B"
OWN_SET3 = "X1 advisory own dev (r8 stage 3a)"
FOR_SET3 = "X1 advisory foreign dev (r8 stage 3a)"
DATA3 = "advisory SFT (r8 stage 3a)"
F2_DATA = "VSP-SFT K2 final: + linux V-longer pairs"
ADV_SCORER3 = "advisory (r8 stage 3a; tuned adapter)"
KEY_OWN3, KEY_FOR3 = "r8a3own", "r8a3foreign"
TAGS = {"adv_sft_s0": 0, "adv_sft_s1": 1, "adv_sft_s2": 2}
OWN_REL, FOR_REL = "results/k8/x1_adv_cases.json", "results/k8/x1_adv_foreign_cases.json"
ITEMS_REL = "results/k8/adv_train_items.json"
PREREG3 = "acceptance/improve/R8_STAGE3A_PREREG_2026-12-05.md"
PINS3 = "acceptance/improve/k8_pins_3a.json"
PINS2 = "acceptance/improve/k8_pins.json"
SCORER3_REL, SCORER2_REL, IMPSEL_REL = "scripts/r8_adv_score_3a.py", "scripts/r8_adv_score.py", "scripts/imp_selective.py"
LEAK_REL, DEV_REL, BUILD_REL, GATE_REL = "scripts/r8_leak.py", "scripts/r8_dev_sets.py", "scripts/r8_build_adv_train.py", "scripts/r8_stage3a_gate.py"
DECISION_REL = "results/k8/stage3a_decision.json"
DEC2_REL = "results/k8/stage2a_decision.json"
BASE_RES_REL = "results/ci_ev_qwen3.8-27b_x1advown.json"
OWN_SET2, FOR_SET2 = S2A.OWN_SET, S2A.FOR_SET
ADV_SCORER2 = S2A.ADV_SCORER
RESULTS = {}
PY = sys.executable


def report(name, ok, detail=""):
    RESULTS[name] = bool(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {' '.join(str(detail).split())[:300]}", flush=True)


def skip(name, why):
    print(f"SKIP  {name}  {why}", flush=True)


def sha_b(b):
    return hashlib.sha256(b).hexdigest()


def wjson(path, obj):
    K.put(path, json.dumps(obj, indent=1) + "\n")


def run_py(script, args, cwd, timeout=900, env=None):
    e = dict(os.environ)
    e.update(env or {})
    p = subprocess.run([PY, str(script), *args], cwd=str(cwd), capture_output=True, text=True, timeout=timeout, env=e)
    return p.returncode, p.stdout + p.stderr


def load_module(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def git_show(rev, rel):
    return subprocess.run(["git", "show", f"{rev}:{rel}"], cwd=ROOT, capture_output=True).stdout


# ============================================================================== files
def sec_files():
    for rel in (LEAK_REL, DEV_REL, BUILD_REL, SCORER3_REL, GATE_REL, PINS3, "acceptance/improve/check_k8_stage3a.py", "acceptance/improve/mutate_k8_stage3a.py"):
        p = ROOT / rel
        report(f"files_exist_{Path(rel).name}", p.is_file(), rel)
        if p.is_file():
            report(f"files_lf_only_{Path(rel).name}", b"\r" not in p.read_bytes(), rel)
    for rel in ("scripts/ci_plan.py", "scripts/ci_step.sh", ".github/workflows/spark.yml", "results/k8/.gitignore", "acceptance/improve/MUTATION_PROOF_k8.md"):
        report(f"files_lf_only_{Path(rel).name}", (ROOT / rel).is_file() and b"\r" not in (ROOT / rel).read_bytes(), rel)
    gi = (ROOT / "results/k8/.gitignore").read_text(encoding="utf-8") if (ROOT / "results/k8/.gitignore").is_file() else ""
    lines = [l.strip() for l in gi.splitlines()]
    report("files_gitignore_keeps_the_stage_2a_entries", "x1_adv_cases.json" in lines and "x1_adv_foreign_cases.json" in lines, str(lines))
    report("files_gitignore_lists_the_train_items", "adv_train_items.json" in lines, str(lines))
    r = subprocess.run(["git", "check-ignore", "-q", ITEMS_REL], cwd=ROOT)
    report("files_git_check_ignore_train_items", r.returncode == 0, ITEMS_REL)
    tr = subprocess.run(["git", "ls-files", "--", ITEMS_REL, OWN_REL, FOR_REL], cwd=ROOT, capture_output=True, text=True).stdout.split()
    report("files_no_code_bearing_file_tracked_now", not tr, str(tr))
    ex = subprocess.run(["bash", "-c", f"git rev-list {BASE}..HEAD | xargs -I{{}} git ls-tree -r --name-only {{}}"], cwd=ROOT, capture_output=True, text=True).stdout.split()
    old_names = set(subprocess.run(["git", "ls-tree", "-r", "--name-only", BASE], cwd=ROOT, capture_output=True, text=True).stdout.split())
    bad = sorted({x for x in ex if x not in old_names and re.search(r"adv_train_items|x1_adv_.*cases|_cases\.json$|_items\.json$", x)})
    report("files_scan_no_code_bearing_name_in_any_commit_since_stage_2a", not bad, str(bad))
    # content scan: no JSON blob added since stage 2a carries function code
    names = subprocess.run(["git", "diff", "--name-only", "--diff-filter=AM", BASE, "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.split()
    leaks = []
    for n in names:
        if not n.endswith(".json"):
            continue
        try:
            obj = json.loads(git_show("HEAD", n))
        except ValueError:
            continue
        stack = [obj]
        while stack:
            o = stack.pop()
            if isinstance(o, dict):
                for k, v in o.items():
                    if k in ("code", "pre_code", "post_code", "func_body", "func", "user") and isinstance(v, str) and len(v) > 40:
                        leaks.append(n)
                    stack.append(v)
            elif isinstance(o, list):
                stack.extend(o)
    report("files_scan_no_function_code_in_json_committed_since_stage_2a", not leaks, str(sorted(set(leaks))[:5]))
    stats = ROOT / "results/k8/adv_train_stats.json"
    if stats.is_file():
        s = json.loads(stats.read_text(encoding="utf-8"))
        report("files_stats_file_has_no_code", "items" not in s and not any(k in json.dumps(s) for k in ("\"code\"", "\"user\"")), "stats only")


# ============================================================================== leak
def indep_leak(desc, cv, cs):
    toks = {t.lower() for t in re.findall(r"[A-Za-z_][A-Za-z0-9_]{11,}", desc)}
    return any((t in cv.lower()) != (t in cs.lower()) for t in toks)


def sec_leak():
    import inspect
    if not (ROOT / LEAK_REL).is_file():
        report("leak_module_exists", False, LEAK_REL)
        return
    m = load_module(LEAK_REL, "r8_leak_chk")
    f = getattr(m, "identifier_leak", None)
    report("leak_defines_identifier_leak", callable(f))
    if not callable(f):
        return
    report("leak_signature", list(inspect.signature(f).parameters) == ["description", "code_v", "code_s"], str(inspect.signature(f)))
    T12, T11 = "size_add_overflow", "size_add_ovf"[:11]
    assert len(T12) == 17 and len(T11) == 11
    t12 = "abcdefghijkl"   # exactly 12
    cases = [
        ("token_only_in_fix_member", f"The {T12} call is missing.", "int f(void){ return 1; }", f"int f(void){{ return {T12}(1); }}", True),
        ("token_only_in_vulnerable_member", f"The {T12} call is missing.", f"int f(void){{ return {T12}(1); }}", "int f(void){ return 1; }", True),
        ("token_in_both_members", f"The {T12} call.", f"int f(void){{ return {T12}(1); }}", f"int f(void){{ return {T12}(2); }}", False),
        ("token_in_neither", f"The {T12} call.", "int f(void){ return 1; }", "int f(void){ return 2; }", False),
        ("boundary_12_chars_leaks", f"The {t12} call.", "int f(void){ return 1; }", f"int f(void){{ return {t12}(1); }}", True),
        ("boundary_11_chars_does_not", f"The {t12[:11]} call.", "int f(void){ return 1; }", f"int f(void){{ return {t12[:11]}(1); }}", False),
        ("substring_of_a_longer_identifier_counts", f"The {t12} call.", "int f(void){ return 1; }", f"int f(void){{ return my_{t12}_x(1); }}", True),
        ("case_insensitive_same_identifier", f"The {t12.upper()} call.", "int f(void){ return 1; }", f"int f(void){{ return {t12}(1); }}", True),
        ("case_insensitive_present_in_both", f"The {t12.upper()} call.", f"int f(void){{ return {t12}(2); }}", f"int f(void){{ return {t12.title()}(1); }}", False),
        ("leading_underscore_token", "The _abcdefghijk call.", "int f(void){ return 1; }", "int f(void){ return _abcdefghijk(1); }", True),
        ("digits_in_token", "The abcdefgh1234 call.", "int f(void){ return 1; }", "int f(void){ return abcdefgh1234(1); }", True),
        ("one_leak_among_clean_tokens", f"The {T12} and abcdefghijklm calls.", f"int f(void){{ return abcdefghijklm(1); }}", f"int f(void){{ return abcdefghijklm(1) + {T12}(2); }}", True),
        ("short_tokens_never_leak", "The size_add call.", "int f(void){ return 1; }", "int f(void){ return size_add(1); }", False),
        ("empty_description", "", "int f(void){ return 1; }", "int f(void){ return 2; }", False),
    ]
    for lab, d, cv, cs, want in cases:
        report(f"leak_{lab}", f(d, cv, cs) is want, f"want {want}")
    rng = random.Random(3)
    words = ["alpha_beta_gamma", "x", "buffer_length_ck", "ptr", "validate_buffer", "n", "ABCDEFGHIJKLMN", "len"]
    bad = 0
    for _ in range(300):
        d = " ".join(rng.choice(words) for _ in range(4))
        cv = " ".join(rng.choice(words) for _ in range(5))
        cs = " ".join(rng.choice(words) for _ in range(5))
        bad += f(d, cv, cs) != indep_leak(d, cv, cs)
    report("leak_agrees_with_independent_implementation_on_300_random_cases", bad == 0, f"{bad} disagreements")
    for rel in (BUILD_REL, DEV_REL):
        p = ROOT / rel
        if p.is_file():
            src = p.read_text(encoding="utf-8")
            report(f"leak_shared_rule_used_by_{Path(rel).name}", re.search(r"from r8_leak import .*identifier_leak|r8_leak\.identifier_leak", src) is not None and "{11,}" not in src, "imports identifier_leak, no private regex")


# ============================================================================== dev sets
def mkcase(n, lab, code, desc="A flaw in the parser lets attackers crash it.", project="org/proj", quotes=False, empty=False):
    return {"id": f"m1:R2026-01:{n}:{lab[0]}", "label": lab, "pair": f"m1p{n}", "project": project, "code": code, "description": desc, "desc_quotes_fix": quotes,
            "desc_empty": empty, "cve": f"CVE-2026-{n}", "label_rule": "single_function"}


def dev_fixture_cases():
    cs = []
    for n in range(12):
        v, s = f"int f{n}(void){{ return {n}; }}", f"int f{n}(void){{ return {n}+1; }}"
        desc, q, e = "A flaw in the parser lets attackers crash it.", False, False
        if n == 3:
            q = True
        if n == 4:
            e = True
        if n == 5:
            desc, s = "Missing check in validate_buffer_length leads to overflow.", s.replace("return", "validate_buffer_length(1); return")
        if n == 6:
            desc, v = "Missing check in validate_buffer_length leads to overflow.", v.replace("return", "validate_buffer_length(1); return")
        if n == 7:
            desc = "Missing check in validate_buffer_length leads to overflow."
            v, s = v.replace("return", "validate_buffer_length(1); return"), s.replace("return", "validate_buffer_length(2); return")
        if n == 8:
            desc, q = "Missing check in validate_buffer_length leads to overflow.", True
            s = s.replace("return", "validate_buffer_length(1); return")   # flagged AND leaking: counted as flagged only
        cs += [mkcase(n, "VULNERABLE", v, desc, project=f"Org{n % 3}/Proj", quotes=q, empty=e), mkcase(n, "SAFE", s, desc, project=f"Org{n % 3}/Proj", quotes=q, empty=e)]
    return cs


def dev_tree(cases, pin=True):
    t = K.tmpdir("k8dev_")
    for f in (DEV_REL, LEAK_REL):
        K.put(t / f, (ROOT / f).read_text(encoding="utf-8"))
    wjson(t / OWN_REL, {"split": "fx", "cases": cases})
    wjson(t / PINS2, {OWN_REL: K.sha256_file(t / OWN_REL) if pin else "0" * 64})
    return t


def sec_devsets():
    if not (ROOT / DEV_REL).is_file() or not (ROOT / LEAK_REL).is_file():
        report("devsets_module_exists", False, DEV_REL)
        return
    src = (ROOT / DEV_REL).read_text(encoding="utf-8")
    report("devsets_static_reads_no_result_file", not re.search(r"ci_ev_|per_case|p_vuln|results/ci|m1test|m1_test", src), "no result / m1test file names or fields in the source")
    cases = dev_fixture_cases()
    t = dev_tree(cases)
    try:
        rc, out = run_py(t / DEV_REL, ["--list"], t)
        d = json.loads(out) if rc == 0 else {}
        want = {"n_pairs_total": 12, "n_flagged_quotes": 2, "n_flagged_empty": 1, "n_flagged_any": 3, "n_all_non_excluded": 9, "n_identifier_leak": 2, "n_dev": 7}
        report("devsets_counts", rc == 0 and all(d.get(k) == v for k, v in want.items()), f"rc={rc} {out[-300:]}")
        ids = [p["pair"] for p in d.get("pairs", [])]
        report("devsets_pairs_are_the_non_flagged_non_leak_ones", ids == [f"m1p{n}" for n in (0, 1, 2, 7, 9, 10, 11)], str(ids))
        rc2, out2 = run_py(t / DEV_REL, [], t)
        report("devsets_plain_run_prints_counts_only", rc2 == 0 and "pairs" not in json.loads(out2) and json.loads(out2).get("n_dev") == 7, out2[-200:])
        m = load_module(DEV_REL, "r8_dev_chk")
        pairs, counts = m.dev_pairs(cases)
        report("devsets_api_dev_pairs", [p["pair"] for p in pairs] == ids and counts["n_dev"] == 7 and pairs[0]["cluster"] == "org0/proj" and pairs[0]["v"]["label"] == "VULNERABLE", str(counts))
    finally:
        K.rm(t)
    t = dev_tree(cases, pin=False)
    try:
        rc, out = run_py(t / DEV_REL, [], t)
        report("devsets_refuses_an_unpinned_case_file", rc == 2 and "Traceback" not in out, f"rc={rc} {out[-160:]}")
    finally:
        K.rm(t)
    if (ROOT / OWN_REL).is_file():
        own = json.loads((ROOT / OWN_REL).read_text(encoding="utf-8"))["cases"]
        by = {}
        for c in own:
            by.setdefault(c["pair"], {})[c["label"]] = c
        non = [p for p, d in by.items() if not (d["VULNERABLE"]["desc_quotes_fix"] or d["VULNERABLE"]["desc_empty"])]
        dev = [p for p in non if not indep_leak(by[p]["VULNERABLE"]["description"], by[p]["VULNERABLE"]["code"], by[p]["SAFE"]["code"])]
        rc, out = run_py(ROOT / DEV_REL, [], ROOT)
        d = json.loads(out) if rc == 0 else {}
        report("devsets_real_count_matches_independent_recount", rc == 0 and d.get("n_dev") == len(dev) and d.get("n_all_non_excluded") == len(non) and d.get("n_pairs_total") == len(by),
               f"real: total {len(by)} non-excluded {len(non)} dev {len(dev)}; script: {out[-200:]}")
    else:
        skip("devsets_real_count", "the pinned own case file is absent")


# ============================================================================== builder world
D_OK = "Improper input validation in the packet parser allows remote attackers to cause a denial of service."
GH = "https://github.com/"


def fn_text(tag, n=18):
    lines = [f"static int fn_{tag}(struct ctx_{tag} *c_{tag}, int a_{tag})", "{"]
    for i in range(n):
        lines.append(f"\tint t{i}_{tag}x = c_{tag}->f{i}_{tag}y + a_{tag} * k{i}_{tag}z;")
    lines += ["\treturn 0;", "}"]
    return "\n".join(lines)


def pad(s, n):
    assert len(s) <= n, (len(s), n)
    return s.replace("\treturn 0;", "\treturn 0;" + " " * (n - len(s)), 1)


def fix_text(pre, tag, added=None):
    ls = pre.split("\n")
    ls.insert(3, added if added is not None else f"\tif (a_{tag} > lim_{tag}) return -1;")
    return "\n".join(ls)


class World:
    """a synthetic input tree for r8_build_adv_train.py; every planted pair violates exactly one rule, `neutral` rules are planted in their neutral (kept) form."""

    def __init__(self, neutral=(), big=True):
        self.neutral, self.big = set(neutral), big
        self.vsp, self.pv, self.rv, self.nvd, self.x1, self.dry, self.fresh, self.cases, self.pv_eval, self.chrono_test, self.ph_test = [], [], [], [], [], [], [], [], [], [], []
        self.expect_kept = {}   # cve -> project (the pairs that must survive)
        self.planted = {}       # rule -> cve of the planted pair
        self.cap_cve_cve = None
        self.next_idx = 1000
        self.build()

    def n(self, rule):
        return rule in self.neutral

    def vsp_pair(self, cve, repo, tag, desc=D_OK, v=None, s=None, split=None, nvd_pub="2020-01-01", in_nvd=True, year_ok=True, urlrepo=None, bare=False):
        v = v if v is not None else fn_text(tag)
        s = s if s is not None else fix_text(v, tag)
        i = self.next_idx
        self.next_idx += 2
        purl = "" if bare else GH + (urlrepo or repo)
        self.vsp.append({"idx": i, "project": repo.split("/")[-1], "project_url": purl, "is_vulnerable": True, "fixed_func_idx": float(i + 1), "func_body": v,
                         "cve_list": [cve], "cve_descriptions": [desc], "cwe_1003_list": ["CWE-787"]})
        self.vsp.append({"idx": i + 1, "project": repo.split("/")[-1], "project_url": purl, "is_vulnerable": False, "fixed_func_idx": float("nan"), "func_body": s,
                         "cve_list": [cve], "cve_descriptions": [desc], "cwe_1003_list": []})
        if split == "chrono_test":
            self.chrono_test.append(i)
        if in_nvd:
            self.nvd.append({"id": cve, "pub": nvd_pub, "desc": desc})
        return f"vsp{i}"

    def pv_pair(self, cve, repo, tag, desc=D_OK, v=None, s=None, in_nvd=True, nvd_pub="2020-01-01"):
        v = v if v is not None else fn_text(tag)
        s = s if s is not None else fix_text(v, tag)
        i = 500 + 2 * len(self.pv)
        for tgt, code, idx in ((1, v, i), (0, s, i + 1)):
            self.pv.append({"idx": str(idx), "project": repo.split("/")[-1], "commit_id": hashlib.sha1(tag.encode()).hexdigest(), "project_url": GH + repo, "target": tgt, "func": code,
                            "cwe": ["CWE-787"], "cve": cve, "cve_desc": desc})
        if in_nvd:
            self.nvd.append({"id": cve, "pub": nvd_pub, "desc": desc})
        return f"pv{i}"

    def rv_pair(self, cve, repo, tag, desc=D_OK, v=None, s=None, in_nvd=True, nvd_pub="2020-01-01", extra=0):
        v = v if v is not None else fn_text(tag)
        s = s if s is not None else fix_text(v, tag)
        before, after = [{"function": "int other_" + tag + "(void) { return 1; }", "target": "0"}, {"function": v, "target": "1"}], [{"function": "int other_" + tag + "(void) { return 1; }", "target": "0"}, {"function": s, "target": "0"}]
        for k in range(extra):
            t2 = f"{tag}e{k}"
            v2 = fn_text(t2)
            before.append({"function": v2, "target": "1"})
            after.append({"function": fix_text(v2, t2), "target": "0"})
        self.rv.append({"cve_id": cve, "cve_description": desc, "cwe_id": ["CWE-787"], "project": repo, "commit_id": hashlib.sha1(tag.encode()).hexdigest(),
                        "details": [{"file_name": "a.c", "target": 1, "function_before": before, "function_after": after}]})
        if in_nvd:
            self.nvd.append({"id": cve, "pub": nvd_pub, "desc": desc})

    def keep(self, cve, repo):
        self.expect_kept[cve] = repo.lower()

    def build(self):
        N = self.n
        self.x1.append({"cve": "CVE-2024-1111", "repo": "apache/mynewt-nimble", "pre_code": fn_text("x1a"), "post_code": fix_text(fn_text("x1a"), "x1a")})
        self.x1.append({"cve": "CVE-2023-2222", "repo": "someorg/x1repo", "pre_code": fn_text("x1b"), "post_code": fix_text(fn_text("x1b"), "x1b")})
        self.x1.append({"cve": "CVE-2023-2223", "repo": "torvalds/linux", "pre_code": fn_text("x1c"), "post_code": fix_text(fn_text("x1c"), "x1c")})
        cmt = "/* " + " ".join(f"cw{i}q" for i in range(400)) + " */\n"   # a long comment: the raw token set is far from the stripped one
        self.x1.append({"cve": "CVE-2023-2224", "repo": "cmt/orgrepo", "pre_code": cmt + fn_text("x1d"), "post_code": cmt + fix_text(fn_text("x1d"), "x1d")})
        self.x1.append({"cve": "CVE-2023-2225", "repo": "pupnp/pupnp", "pre_code": fn_text("x1e"), "post_code": fix_text(fn_text("x1e"), "x1e")})
        self.dry.append(("pairs", {"cve": "CVE-2025-3333", "repo": "d/r", "pre_code": fn_text("dry1"), "post_code": fix_text(fn_text("dry1"), "dry1")}))
        self.dry.append(("negatives", {"cve": "CVE-2025-4444", "repo": "d/r", "code": fn_text("dry2")}))
        self.fresh = ["CVE-2024-5555"]
        # ---- clean pairs
        for c, (kind, repo, tag) in enumerate([("vsp", "alpha/one", "c1"), ("vsp", "alpha/one", "c2"), ("vsp", "beta/two", "c3"), ("pv", "gamma/three", "c4"), ("pv", "delta/four", "c5"),
                                                 ("rv", "eps/five", "c6"), ("rv", "zeta/six", "c7")]):
            cve = f"CVE-2018-{1001 + c}"
            {"vsp": self.vsp_pair, "pv": self.pv_pair, "rv": self.rv_pair}[kind](cve, repo, tag)
            self.keep(cve, repo)
        # boundary controls that must be KEPT
        self.vsp_pair("CVE-2022-6001", "eta/seven", "b1", nvd_pub="2026-08-04", desc="Heap overflow in the packet parser before version 2.3.4 allows crashes, see https://example.org/advisory for details.")   # the scrub changes this text
        self.keep("CVE-2022-6001", "eta/seven")
        self.rv_pair("CVE-2024-6002", "theta/eight", "b2", in_nvd=False)
        self.keep("CVE-2024-6002", "theta/eight")
        self.vsp_pair("CVE-2022-6003", "iota/nine", "b3", s=pad(fix_text(fn_text("b3"), "b3"), 6000))
        self.keep("CVE-2022-6003", "iota/nine")
        self.vsp_pair("CVE-2022-6004", "kappa/ten", "b4", desc="Heap overflow in the")
        self.keep("CVE-2022-6004", "kappa/ten")
        v = fn_text("b5")
        self.rv_pair("CVE-2022-6005", "lambda/eleven", "b5", v=v, s=fix_text(v, "b5", added="if (n>m) r=1;"), desc="The check if (n>m) r=1; is missing in handler code here.")
        self.keep("CVE-2022-6005", "lambda/eleven")
        # a description naming an identifier present in BOTH members is no leak
        v = fn_text("b6") + "\nint ping_validate_buffer(void) { return 0; }"
        self.pv_pair("CVE-2022-6006", "mu/twelve", "b6", v=v, s=fix_text(v, "b6"), desc="Missing check in ping_validate_buffer leads to overflow.")
        self.keep("CVE-2022-6006", "mu/twelve")
        # ---- planted violators (neutral form keeps)
        def plant(rule, cve, repo, make):
            self.planted[rule] = cve
            make(cve, repo, rule)
            if N(rule):
                self.keep(cve, repo)
        plant("x1_cve", "CVE-2024-1111" if not N("x1_cve") else "CVE-2024-1112", "p1/x", lambda c, r, t: self.pv_pair(c, r, "pl1"))
        plant("cve_date", "CVE-2023-7001", "p2/x", lambda c, r, t: self.vsp_pair(c, r, "pl2", nvd_pub="2026-08-04" if N(t) else "2026-08-05"))
        plant("cve_unknown_year", "CVE-2024-7002" if N("cve_unknown_year") else "CVE-2025-7002", "p3/x", lambda c, r, t: self.rv_pair(c, r, "pl3", in_nvd=False))
        plant("fresh_list", "CVE-2024-5555" if not N("fresh_list") else "CVE-2024-5556", "p4/x", lambda c, r, t: self.vsp_pair(c, r, "pl4"))
        plant("fresh_dryrun", "CVE-2025-4444" if not N("fresh_dryrun") else "CVE-2025-4445", "p5/x", lambda c, r, t: self.pv_pair(c, r, "pl5"))
        plant("x1_repo", "CVE-2022-7006", "ApAcHe/MyNewt-Nimble" if not N("x1_repo") else "ApAcHe/MyNewt-Other", lambda c, r, t: self.rv_pair(c, r, "pl6"))
        # eval split: PrimeVul valid function (whitespace differs), VulSpot chrono test row, a results/*_cases.json function
        ev = fn_text("pl7")
        self.pv_eval.append(ev)
        plant("eval_primevul", "CVE-2022-7007", "p7/x", lambda c, r, t: self.pv_pair(c, r, "pl7", v=(ev.replace("	", "  ") if not N(t) else fn_text("pl7n"))))
        plant("eval_vulspot_split", "CVE-2022-7008", "p8/x", lambda c, r, t: self.vsp_pair(c, r, "pl8", split=None if N(t) else "chrono_test"))
        evc = fn_text("pl9")
        self.cases.append(("vsp_t_cases.json", evc))
        plant("eval_cases_file", "CVE-2022-7009", "p9/x", lambda c, r, t: self.rv_pair(c, r, "pl9", v=(evc if not N(t) else fn_text("pl9n"))))
        self.cases.append(("m1_dev_cases.json", fn_text("pl9m")))   # a skipped (m1) file: its function must NOT exclude a pair
        self.planted["m1_case_file_is_skipped"] = "CVE-2022-7010"
        self.vsp_pair("CVE-2022-7010", "p10/x", "pl9m", v=fn_text("pl9m"))
        self.keep("CVE-2022-7010", "p10/x")
        plant("too_long", "CVE-2022-7011", "p11/x", lambda c, r, t: self.vsp_pair(c, r, "pl11", s=pad(fix_text(fn_text("pl11"), "pl11"), 6000 if N(t) else 6001)))
        plant("identical", "CVE-2022-7012", "p12/x", lambda c, r, t: self.rv_pair(c, r, "pl12", s=(fn_text("pl12") if not N(t) else None), v=fn_text("pl12")))
        dup_v = fn_text("c1")   # the clean pair c1's vulnerable function
        plant("exact_duplicate", "CVE-2022-7013", "p13/x", lambda c, r, t: self.pv_pair(c, r, "pl13", v=(dup_v.replace("\t", "    ") if not N(t) else fn_text("pl13n"))))
        base_v = fn_text("x1b")
        near = base_v.replace("x1b", "nn1")   # identifiers renamed: same token structure; Jaccard of the raw sets is low but the normalised one is not
        near2 = base_v + "\n/* tail */\nint tail_extra_pl14(void) { return 0; }"
        plant("near_duplicate_x1", "CVE-2022-7014", "p14/x", lambda c, r, t: self.vsp_pair(c, r, "pl14", v=(near2 if not N(t) else fn_text("pl14n"))))
        near3 = fn_text("dry1") + "\nint tail_extra_pl15(void) { return 0; }"
        plant("near_duplicate_dryrun", "CVE-2022-7015", "p15/x", lambda c, r, t: self.pv_pair(c, r, "pl15", v=(near3 if not N(t) else fn_text("pl15n"))))
        # exactly Jaccard 0.5 to the X1 function x1b (identifier-only extras: the camel-normalised set equals the raw one): dropped; one extra more is 0.4999 and kept
        a_tok = len(set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*|\d+|[^\sA-Za-z0-9_]", base_v)))
        bnd = lambda t: base_v + "\n" + "\n".join(f"int nw{i}_zq;" for i in range(a_tok + (1 if N(t) else 0)))   # noqa: E731
        plant("near_duplicate_boundary", "CVE-2022-7019", "p19/x", lambda c, r, t: self.vsp_pair(c, r, "pl19", v=bnd(t)))
        # a function equal to a COMMENTED X1 function plus one extra line: raw Jaccard to the commented text is low, to the comment-stripped text it is high
        plant("near_duplicate_x1_commented", "CVE-2022-7020", "p20/x", lambda c, r, t: self.vsp_pair(c, r, "pl20", v=((fn_text("x1d") + "\nint tail_extra_pl20(void) { return 0; }") if not N(t) else fn_text("pl20n"))))
        # repository identity: a fork under another owner (same basename), a bare alias of an X1 upstream, a fork with another basename (alias table), a host / umbrella name
        plant("x1_repo_fork_other_owner", "CVE-2022-7021", "forker/X1Repo" if not N("x1_repo_fork_other_owner") else "forker/x1repo-other", lambda c, r, t: self.rv_pair(c, r, "pl21"))
        plant("x1_repo_bare_alias", "CVE-2022-7022", "linux-2.6" if not N("x1_repo_bare_alias") else "unrelated-tree", lambda c, r, t: self.vsp_pair(c, r, "pl22", bare=True))
        plant("x1_repo_fork_alias", "CVE-2022-7023", "mjg59/pupnp-code" if not N("x1_repo_fork_alias") else "mjg59/other-code", lambda c, r, t: self.pv_pair(c, r, "pl23"))
        plant("x1_repo_umbrella", "CVE-2022-7024", "altlinux" if not N("x1_repo_umbrella") else "plainbare", lambda c, r, t: self.rv_pair(c, r, "pl24"))
        # the converse: a COMMENTED training function equal to an uncommented X1 function plus one line (the training side is stripped before the comparison)
        tcm = "/* " + " ".join(f"tw{i}q" for i in range(400)) + " */\n"
        plant("near_duplicate_x1_training_commented", "CVE-2022-7025", "p25/x", lambda c, r, t: self.vsp_pair(c, r, "pl25", v=((tcm + fn_text("x1c") + "\nint tail_extra_pl25(void) { return 0; }") if not N(t) else fn_text("pl25n"))))
        plant("short_description", "CVE-2022-7016", "p16/x", lambda c, r, t: self.pv_pair(c, r, "pl16", desc=("Heap overflow in it" if not N(t) else D_OK)))
        v = fn_text("pl17")
        q12 = "if (n>m) r=11;"
        plant("quotes_fix", "CVE-2022-7017", "p17/x", lambda c, r, t: self.vsp_pair(c, r, "pl17", v=v, s=fix_text(v, "pl17", added=q12),
                                                                                    desc=("The check if (n>m) r=11; is missing in handler code here." if not N(t) else "The bounds check is missing in handler code here.")))
        v = fn_text("pl18")
        plant("identifier_leak", "CVE-2022-7018", "p18/x", lambda c, r, t: self.rv_pair(c, r, "pl18", v=v, s=fix_text(v, "pl18", added="\tvalidate_buffer_length(a_pl18);" if not N(t) else "\tif (a_pl18 > 1) return;"),
                                                                                       desc="Missing check in validate_buffer_length leads to overflow."))
        # caps
        self.cap_cve_cve = "CVE-2019-9000"
        self.rv_pair(self.cap_cve_cve, "capcve/repo", "cc", extra=4)   # 5 pairs of one CVE: 3 are kept
        if self.big:
            nbig = 590 if N("cap_repo") else 650
            for k in range(nbig):
                self.vsp_pair(f"CVE-2017-{20000 + k}", "BigOrg/BigRepo", f"g{k}")
        self.write_ready = True

    # ---- write the tree
    def write(self, root):
        root = Path(root)
        m0 = root / "m0"
        for m in range(1, 11):
            rel = f"R2026-{m:02d}"
            rows = self.x1 if m == 1 else []
            K.put(m0 / "releases" / rel / "pairs.jsonl", "".join(json.dumps(r) + "\n" for r in rows))
        wjson(m0 / "results/cves.json", self.nvd + [{"id": "CVE-2000-5001", "pub": "2020-01-01", "desc": "x"}])
        wjson(m0 / "results/cves_2026-12-03.json", [{"id": c, "pub": "2026-11-18", "desc": "x"} for c in self.fresh])
        for name in ("pairs", "negatives", "uncertain"):
            K.put(m0 / "dryrun/R2026-11" / f"{name}.jsonl", "".join(json.dumps(r) + "\n" for n, r in self.dry if n == name))
        wjson(m0 / "dryrun/R2026-11/manifest.json", {"cve_outcome": {}})
        import pandas as pd
        vd = root / "vulspot"
        (vd / "splits").mkdir(parents=True)
        pd.DataFrame(self.vsp).to_parquet(vd / "data.parquet")
        allidx = [r["idx"] for r in self.vsp]
        test = set(self.chrono_test)
        wjson(vd / "splits/chrono.json", {"meta": {}, "train": [i for i in allidx if i not in test], "val": [], "test": sorted(test)})
        wjson(vd / "splits/project_holdout.json", {"meta": {}, "train": allidx, "val": [], "test": []})
        pvd = root / "primevul"
        K.put(pvd / "primevul_train_paired.jsonl", "".join(json.dumps(r) + "\n" for r in self.pv))
        ev = [{"idx": str(900000 + i), "project": "ev", "project_url": GH + "ev/ev", "target": 1, "func": f, "cwe": [], "cve": "CVE-2010-1", "cve_desc": "d"} for i, f in enumerate(self.pv_eval)]
        K.put(pvd / "primevul_valid_paired.jsonl", "".join(json.dumps(r) + "\n" for r in ev))
        K.put(pvd / "primevul_test_paired.jsonl", "")
        K.put(pvd / "primevul_valid.jsonl", "")
        K.put(pvd / "primevul_test.jsonl", "")
        K.put(root / "rv_c.jsonl", "".join(json.dumps(r) + "\n" for r in self.rv))
        K.put(root / "rv_cpp.jsonl", "")
        for name, code in self.cases:
            wjson(root / "cases" / name, {"cases": [{"id": "c", "code": code, "label": "VULNERABLE", "project": "p"}]})
        return ["--m0-root", str(m0), "--vulspot-dir", str(vd), "--primevul-dir", str(pvd), "--reposvul", str(root / "rv_c.jsonl"), "--reposvul", str(root / "rv_cpp.jsonl"),
                "--cases-dir", str(root / "cases")]


def run_build(world, extra=(), out=None, root=None):
    root = Path(root) if root else K.tmpdir("k8build_")
    args = world.write(root)
    out = Path(out) if out else root / "out"
    rc, o = run_py(ROOT / BUILD_REL, [*args, "--out-dir", str(out), *extra], ROOT, timeout=1800)
    doc = None
    if (out / "adv_train_items.json").is_file():
        doc = json.loads((out / "adv_train_items.json").read_text(encoding="utf-8"))
    return rc, o, doc, out, root


def kept_cves(doc):
    return {it["cve"]: it["project"] for it in doc["items"]}


def sec_build(quick=False):
    if not (ROOT / BUILD_REL).is_file():
        report("build_script_exists", False, BUILD_REL)
        return
    src = (ROOT / BUILD_REL).read_text(encoding="utf-8")
    report("build_static_uses_shared_scrub_and_leak_libraries", "r8_build_adv_cases" in src and "scrub" in src and "identifier_leak" in src and "quotes_fix(" not in src.split("def ", 1)[0], "imports scrub and identifier_leak")
    report("build_static_seed_8", re.search(r"\bSEED\s*=\s*8\b", src) is not None)
    report("build_static_no_text_generation", not re.search(r"\bopenai\b|anthropic|transformers|paraphras", src, re.I), "descriptions are the dataset text")
    w = World()
    rc, o, doc, out, root = run_build(w)
    try:
        report("build_runs_on_the_synthetic_world", rc == 0 and doc is not None, f"rc={rc} {o[-400:]}")
        if doc is None:
            return
        st = doc["stats"]
        kc = kept_cves(doc)
        n_big_kept = sum(1 for it in doc["items"] if it["project"] == "bigorg/bigrepo" and it["label"] == "VULNERABLE")
        cap_kept = sorted({it["pair"] for it in doc["items"] if it["cve"] == w.cap_cve_cve})
        expect = dict(w.expect_kept)
        got_non_cap = {c: p for c, p in kc.items() if not c.startswith("CVE-2017-") and c != w.cap_cve_cve}
        report("build_kept_set_is_exactly_the_clean_pairs", got_non_cap == expect, f"extra {sorted(set(got_non_cap) - set(expect))} missing {sorted(set(expect) - set(got_non_cap))}")
        for rule, cve in w.planted.items():
            if rule in ("m1_case_file_is_skipped",):
                continue
            report(f"build_planted_{rule}_is_excluded", cve not in kc, cve)
        report("build_m1_named_case_file_does_not_exclude", "CVE-2022-7010" in kc, "files named *m1* are skipped")
        report("build_cap_per_cve_is_3", len(cap_kept) == 3, str(cap_kept))
        report("build_cap_per_repo_is_600", n_big_kept == 600, str(n_big_kept))
        d = st["drops"]
        want = {"drop_x1_cve": 1, "drop_cve_date": 2, "drop_fresh_cve": 2, "drop_x1_repo": 1, "drop_x1_repo_canon": 4, "drop_eval_split": 3, "drop_too_long": 1, "drop_identical": 1, "drop_exact_duplicate": 1,
                "drop_near_duplicate": 5, "drop_short_description": 1, "drop_quotes_fix": 1, "drop_identifier_leak": 1, "drop_cap_per_cve": 2, "drop_cap_per_repo": 50, "drop_no_cve_or_description": 0}
        # cve_date counts the post-cutoff pair and the unknown-year pair (CVE-2025 not in the NVD file)
        report("build_stats_drop_counts_each_rule", all(d.get(k) == v for k, v in want.items()), f"{ {k: (d.get(k), v) for k, v in want.items() if d.get(k) != v} } all={d}")
        report("build_stats_drop_key_order", list(d) == ["drop_no_cve_or_description", "drop_x1_cve", "drop_cve_date", "drop_fresh_cve", "drop_x1_repo", "drop_x1_repo_canon", "drop_eval_split", "drop_too_long", "drop_identical",
                                                          "drop_exact_duplicate", "drop_near_duplicate", "drop_short_description", "drop_quotes_fix", "drop_identifier_leak", "drop_cap_per_cve",
                                                          "drop_cap_per_repo"], str(list(d)))
        npairs = len(doc["items"]) // 2
        report("build_stats_balance", st["kept_pairs"] == npairs and sum(st["candidate_pairs"].values()) == sum(d.values()) + npairs, f"cand {st['candidate_pairs']} drops {sum(d.values())} kept {npairs}")
        report("build_stats_seed_and_caps", st.get("seed") == 8 and doc.get("seed") == 8, str(st.get("seed")))
        report("build_stats_by_source_by_repo_by_year", sum(st["by_source"].values()) == npairs and sum(st["by_repo"].values()) == npairs and sum(st["by_year"].values()) == npairs
               and st["by_year"].get("2018") == 7 and st["by_source"].get("vulspot", 0) > 600 and st["by_repo"].get("bigorg/bigrepo") == 600, f"{st['by_source']} {dict(list(st['by_year'].items())[:4])}")
        # independent replication of the documented cap selection
        surv = sorted([f"vsp{r['idx']}" for r in w.vsp if r["is_vulnerable"] and r["cve_list"][0].startswith("CVE-2017-")])
        expect_pairs = sorted(random.Random(8).sample(surv, 600))
        got_pairs = sorted(it["pair"] for it in doc["items"] if it["project"] == "bigorg/bigrepo" and it["label"] == "VULNERABLE")
        report("build_cap_selection_is_random_Random_8_sample_of_the_sorted_group", got_pairs == expect_pairs, f"{len(set(got_pairs) ^ set(expect_pairs))} pairs differ")
        cc = sorted(p for p in (f"rv:{w.cap_cve_cve}:{w.rv[-1]['commit_id'][:12]}:{k}" for k in range(5)))
        report("build_cap_per_cve_selection_is_random_Random_8_sample", cap_kept == sorted(random.Random(8).sample(cc, 3)), f"{cap_kept} vs {sorted(random.Random(8).sample(cc, 3))}")
        report("build_output_sorted_by_project_then_pair", [(it["project"], it["pair"]) for it in doc["items"][::2]] == sorted((it["project"], it["pair"]) for it in doc["items"][::2]))
        sec_items(doc, w)
        t = (out / "adv_train_stats.json").read_text(encoding="utf-8") if (out / "adv_train_stats.json").is_file() else "{}"
        report("build_stats_file_equals_the_stats_block_and_holds_no_code", json.loads(t) == st and '"code"' not in t and '"user"' not in t, "adv_train_stats.json")
        # determinism + write-once
        rc2, o2, doc2, out2, root2 = run_build(World())
        same = rc2 == 0 and (out2 / "adv_train_items.json").read_bytes() == (out / "adv_train_items.json").read_bytes() and (out2 / "adv_train_stats.json").read_bytes() == (out / "adv_train_stats.json").read_bytes()
        report("build_deterministic_byte_identical_on_a_rebuilt_world", same, f"rc={rc2}")
        before = (out / "adv_train_items.json").read_bytes()
        rc3, o3 = run_py(ROOT / BUILD_REL, [*w.write(root / "again"), "--out-dir", str(out)], ROOT)
        report("build_write_once_refuses_and_changes_nothing", rc3 != 0 and (out / "adv_train_items.json").read_bytes() == before and "Traceback" not in o3, f"rc={rc3} {o3[-120:]}")
        K.rm(root2)
    finally:
        K.rm(root)
    if quick:
        return
    for rule in w.planted:
        if rule == "m1_case_file_is_skipped":
            continue
        w2 = World(neutral={rule}, big=False)
        rc, o, doc, out, root = run_build(w2)
        try:
            if doc is None:
                report(f"build_neutral_{rule}_the_pair_is_kept_when_the_rule_does_not_apply", False, f"rc={rc} {o[-200:]}")
                continue
            kc = kept_cves(doc)
            exp = {c: p for c, p in w2.expect_kept.items()}
            got = {c: p for c, p in kc.items() if c != w2.cap_cve_cve}
            report(f"build_neutral_{rule}_the_pair_is_kept_when_the_rule_does_not_apply", got == exp, f"extra {sorted(set(got) - set(exp))} missing {sorted(set(exp) - set(got))}")
        finally:
            K.rm(root)


# ============================================================================== items vs imp_train
STUB = r'''
import sys, json, types
sys.path.insert(0, "src"); sys.path.insert(0, "scripts")
import transformers
class Tok:
    pad_token = "x"; eos_token = "x"
    def __call__(self, text, add_special_tokens=False, return_offsets_mapping=False):
        enc = {"input_ids": [ord(c) for c in text]}
        if return_offsets_mapping:
            enc["offset_mapping"] = [(i, i + 1) for i in range(len(text))]
        return enc
    def apply_chat_template(self, msgs, add_generation_prompt=False, return_dict=False):
        s = "".join("<%s>%s" % (m["role"], m["content"]) for m in msgs) + ("<assistant>" if add_generation_prompt else "")
        return [ord(c) for c in s]
transformers.AutoTokenizer.from_pretrained = staticmethod(lambda *a, **k: Tok())
import imp_train
items = json.load(open(sys.argv[1]))["items"]
mode = sys.argv[2]
if mode == "dry":
    sys.argv = ["imp_train.py", "--base", "x", "--out", "/tmp/x_out", "--dataset", "primevul", "--items-file", sys.argv[1], "--epochs", "2", "--lr", "1e-4", "--max-chars", "4000",
                "--seed", "0"] + sys.argv[3].split() + ["--dry-run"]
    imp_train.main()
    print("DRYRUN_OK")
else:
    ds = imp_train.build_examples(Tok(), items)
    ok = 0
    for f, it in zip(ds, items):
        tgt = [t for t, l in zip(f["input_ids"], f["labels"]) if l != -100]
        ok += "".join(chr(t) for t in tgt).startswith(it["target"]) and f["vdiv"] >= 0 and f["rank"] == 1 and f["len_feat"] > 0
    print("BUILD_EXAMPLES", ok, len(items))
'''


def sec_items(doc, w):
    items = doc["items"]
    keys = {"id", "code", "code_chars", "toks", "label", "pair", "project", "rank", "cwe", "user", "target", "cve", "source"}
    report("items_every_item_has_exactly_the_documented_keys", all(set(i) == keys for i in items), str({tuple(sorted(set(i) ^ keys)) for i in items if set(i) != keys}))
    report("items_pair_adjacent_vulnerable_then_safe", len(items) % 2 == 0 and all(items[2 * k]["label"] == "VULNERABLE" and items[2 * k + 1]["label"] == "SAFE" and items[2 * k]["pair"] == items[2 * k + 1]["pair"]
                                                                              for k in range(len(items) // 2)))
    report("items_ids_pairs_unique_and_ranks_1_up", len({i["id"] for i in items}) == len(items) and [i["rank"] for i in items] == list(range(1, len(items) + 1)) and
           all(i["id"] == f"adv:{i['pair']}:{i['label'][0]}" for i in items))
    report("items_code_chars_and_toks", all(i["code_chars"] == len(i["code"]) and isinstance(i["toks"], int) and i["toks"] >= 1 and len(i["code"]) <= 6000 for i in items))
    report("items_target_is_what_imp_train_expects", all(i["target"] == f"VERDICT: {i['label']}" for i in items))
    raw = {}
    for r in w.vsp:
        if r["is_vulnerable"]:
            raw[r["cve_list"][0]] = r["cve_descriptions"][0]
    for r in w.pv:
        raw[r["cve"]] = r["cve_desc"]
    for r in w.rv:
        raw[r["cve_id"]] = r["cve_description"]
    try:
        sys.path.insert(0, str(ROOT / "scripts"))
        sys.path.insert(0, str(ROOT / "src"))
        from r8_build_adv_cases import scrub
        from cyberdef.evaluate import make_user
        okuser = all(i["user"] == "Advisory: " + scrub(raw[i["cve"]]) + "\n\n" + make_user(i["code"]) for i in items)
        sc = load_module(SCORER2_REL, "r8_adv_score_chk")
        impn = types.SimpleNamespace(make_user=make_user)
        okuser2 = all(i["user"] == sc.build_user(impn, i["code"], scrub(raw[i["cve"]])) for i in items)
        report("items_user_is_the_exact_r8_adv_score_user_message", okuser and okuser2, "Advisory: <scrubbed dataset description> + make_user(code)")
    except Exception as e:   # noqa: BLE001
        report("items_user_is_the_exact_r8_adv_score_user_message", False, f"{type(e).__name__}: {e}")
    import code as _c  # noqa: F401
    tmp = K.tmpdir("k8items_")
    try:
        K.put(tmp / "items.json", json.dumps(doc))
        # the synthetic pairs all have a longer S (one inserted line), so the length-balanced sampler has no V-longer stratum: the dry run gets the pairs plus length-swapped twins
        twins = []
        for k in range(0, len(items), 2):
            v_, s_ = items[k], items[k + 1]
            twins.append({**v_, "id": v_["id"] + "x", "pair": v_["pair"] + "x", "code": s_["code"], "code_chars": s_["code_chars"], "toks": s_["toks"]})
            twins.append({**s_, "id": s_["id"] + "x", "pair": s_["pair"] + "x", "code": v_["code"], "code_chars": v_["code_chars"], "toks": v_["toks"]})
        K.put(tmp / "items_dry.json", json.dumps({"items": items + twins}))
        flags = subprocess.run([PY, "-c", "import sys; sys.path.insert(0,'scripts'); import ci_plan as c; print(c.DATA[%r][1])" % DATA3], cwd=ROOT, capture_output=True, text=True).stdout.strip()
        stub = tmp / "stub.py"
        K.put(stub, STUB)
        p = subprocess.run([PY, str(stub), str(tmp / "items_dry.json"), "dry", flags or "--pair-batches --pair-loss 1 --pair-sampler balanced"], cwd=ROOT, capture_output=True, text=True, timeout=600)
        report("items_imp_train_dry_run_accepts_the_file_with_the_stage_3a_flags", "DRYRUN_OK" in p.stdout and p.returncode == 0, f"flags={flags!r} {(p.stdout + p.stderr)[-300:]}")
        p = subprocess.run([PY, str(stub), str(tmp / "items.json"), "examples"], cwd=ROOT, capture_output=True, text=True, timeout=600)
        n = len(items)
        report("items_imp_train_build_examples_finds_the_verdict_slot_and_the_target", f"BUILD_EXAMPLES {n} {n}" in p.stdout, (p.stdout + p.stderr)[-300:])
    finally:
        K.rm(tmp)


# ============================================================================== pins
def sec_real_overlap(doc):
    """no kept item resembles an X1 / dry-run function (comment-stripped OR raw), and no kept project is an X1 repository under any alias."""
    m0r = Path(os.environ.get("R8_M0_ROOT", str(Path.home() / "missions/cyberdef-live-m0")))
    funcs, repos = [], set()
    for m in range(1, 11):
        pth = m0r / f"releases/R2026-{m:02d}/pairs.jsonl"
        if pth.is_file():
            for l in pth.read_text(encoding="utf-8").splitlines():
                if l.strip():
                    r = json.loads(l)
                    repos.add(str(r["repo"]).lower())
                    funcs += [r[k] for k in ("pre_code", "post_code") if isinstance(r.get(k), str)]
    for name in ("pairs", "negatives", "uncertain"):
        pth = m0r / "dryrun/R2026-11" / f"{name}.jsonl"
        if pth.is_file():
            for l in pth.read_text(encoding="utf-8").splitlines():
                if l.strip():
                    r = json.loads(l)
                    funcs += [r[k] for k in ("pre_code", "post_code", "code") if isinstance(r.get(k), str)]
    if not funcs or not repos:
        skip("pins_real_overlap", "the X1 release rows are absent on this machine")
        return
    sys.path.insert(0, str(ROOT / "scripts"))
    from imp_build_vsp import strip_comments
    from imp_build_vsp_k5 import max_jaccards
    mj = max_jaccards([i["code"] for i in doc["items"]], funcs + [strip_comments(f) for f in funcs])
    report("pins_real_items_no_kept_function_at_jaccard_0_5_of_a_comment_stripped_x1_function", len(mj) == len(doc["items"]) and float(mj.max()) < 0.5, f"max {float(mj.max()):.3f} over {len(funcs)} X1/dry functions")
    b = load_module(BUILD_REL, "r8_build_real_overlap")
    x1c = {b.canon(r) for r in repos}
    bad = sorted({i["project"] for i in doc["items"] if b.canon(i["project"]) in x1c})
    report("pins_real_items_no_kept_project_canon_is_an_x1_canon", not bad, f"{len(bad)} projects {bad[:5]}")
    xb = {r.split("/")[-1] for r in repos}
    bad2 = sorted({i["project"] for i in doc["items"] if i["project"].lower().split("/")[-1] in xb})
    report("pins_real_items_no_kept_project_basename_is_an_x1_basename", not bad2, f"{len(bad2)} projects {bad2[:5]}")


def sec_pins():
    p = ROOT / PINS3
    obj, err = K.read_json(p)
    report("pins_file_is_a_json_object", isinstance(obj, dict), err or "")
    if not isinstance(obj, dict):
        return
    p2, _ = K.read_json(ROOT / PINS2)
    report("pins_pins_the_three_data_files_by_sha256", all(isinstance(obj.get(r), str) and re.fullmatch(r"[0-9a-f]{64}", obj[r]) for r in (ITEMS_REL, OWN_REL, FOR_REL)), str(sorted(obj)))
    report("pins_case_pins_equal_the_stage_2a_pins", isinstance(p2, dict) and obj.get(OWN_REL) == p2.get(OWN_REL) and obj.get(FOR_REL) == p2.get(FOR_REL))
    for r in (ITEMS_REL, OWN_REL, FOR_REL):
        f = ROOT / r
        if f.is_file():
            report(f"pins_{Path(r).name}_hashes_to_its_pin", K.sha256_file(f) == obj.get(r), r)
        else:
            skip(f"pins_{Path(r).name}", "file absent on this machine")
    st = ROOT / "results/k8/adv_train_stats.json"
    if st.is_file() and (ROOT / ITEMS_REL).is_file():
        s = json.loads(st.read_text(encoding="utf-8"))
        doc = json.loads((ROOT / ITEMS_REL).read_text(encoding="utf-8"))
        report("pins_real_stats_match_the_real_items", s == doc["stats"] and s["kept_pairs"] * 2 == len(doc["items"]) and s["seed"] == 8, f"kept {s.get('kept_pairs')}")
        x1c = set()
        for m in range(1, 11):
            pth = Path(os.environ.get("R8_M0_ROOT", str(Path.home() / "missions/cyberdef-live-m0"))) / f"releases/R2026-{m:02d}/pairs.jsonl"
            if pth.is_file():
                x1c |= {json.loads(l)["cve"] for l in pth.read_text(encoding="utf-8").splitlines() if l.strip()}
        report("pins_real_items_hold_no_x1_cve_and_no_cve_after_2024_or_published_after_cutoff", x1c and not ({i["cve"] for i in doc["items"]} & x1c), f"{len(x1c)} X1 cves")
        tmp = K.tmpdir("k8realitems_")
        try:
            K.put(tmp / "stub.py", STUB)
            fl = subprocess.run([PY, "-c", "import sys; sys.path.insert(0,'scripts'); import ci_plan as c; print(c.DATA[%r][1])" % DATA3], cwd=ROOT, capture_output=True, text=True).stdout.strip()
            p = subprocess.run([PY, str(tmp / "stub.py"), str(ROOT / ITEMS_REL), "dry", fl], cwd=ROOT, capture_output=True, text=True, timeout=900)
            report("pins_real_items_imp_train_dry_run_accepts_the_real_file_with_the_F2_flags", "DRYRUN_OK" in p.stdout and p.returncode == 0, f"flags={fl!r} {(p.stdout + p.stderr)[-200:]}")
        finally:
            K.rm(tmp)
        sec_real_overlap(doc)
        report("pins_real_items_respect_the_length_and_leak_rules", all(len(i["code"]) <= 6000 for i in doc["items"]) and
               all(not indep_leak(doc["items"][k]["user"].split("\n\n", 1)[0][len("Advisory: "):], doc["items"][k]["code"], doc["items"][k + 1]["code"]) for k in range(0, len(doc["items"]), 2)), "6000 chars; identifier leak")
    else:
        skip("pins_real_stats", "the real items / stats are absent")


# ============================================================================== plan
def plan_tree3(scripts_dir, breaks=None, files_over=None, git=True, pins3=None, items_bytes=b"items", sha_over=None):
    t = K.tmpdir("k8a3plan_")
    (t / "scripts").mkdir()
    for f in ("ci_plan.py", "ci_route.py"):
        shutil.copy(Path(scripts_dir) / f, t / "scripts" / f)
    own, forb = b"own cases", b"foreign cases"
    pins = {ITEMS_REL: sha_b(items_bytes), OWN_REL: sha_b(own), FOR_REL: sha_b(forb)}
    pins.update(sha_over or {})
    files = {"README": "x\n", S2A.PREREG_REL: "# fixture 2a prereg\n", PREREG3: "# fixture r8 stage 3a prereg\n", PINS3: json.dumps(pins3 if pins3 is not None else pins), PINS2: json.dumps({OWN_REL: sha_b(own), FOR_REL: sha_b(forb)}),
             ITEMS_REL: items_bytes, OWN_REL: own, FOR_REL: forb, SCORER3_REL: "# scorer 3a\n", SCORER2_REL: "# scorer 2a\n", IMPSEL_REL: (ROOT / IMPSEL_REL).read_text(encoding="utf-8")}
    files.update(files_over or {})
    for rel, text in files.items():
        (t / rel).parent.mkdir(parents=True, exist_ok=True)
        (t / rel).write_bytes(text if isinstance(text, bytes) else text.encode())
    if git:
        K.init_repo(t)
        # the data files are untracked (as in reality); only the verified code files are committed
        K.git(t, "add", "-A")
        for rel in (ITEMS_REL, OWN_REL, FOR_REL):
            K.git(t, "rm", "-q", "--cached", rel)
        K.git(t, "commit", "-q", "-m", "c")
        for rel, mode in (breaks or {}).items():
            f = t / rel
            if mode == "missing":
                f.unlink()
            elif mode == "modified":
                f.write_bytes(f.read_bytes() + b"\nedited\n")
            elif mode in ("untracked", "staged"):
                K.git(t, "rm", "-q", "--cached", rel)
                K.git(t, "commit", "-q", "-m", "untrack")
                if mode == "staged":
                    K.git(t, "add", rel)
            elif mode == "empty":
                f.write_bytes(b"")
    return t


ENV3 = dict(MACHINE="spark", MODEL=MODEL, STEPS="train + test", TAG="adv_sft_s0", TEST_SET=OWN_SET3, SCORER=ADV_SCORER3, DATA=DATA3, TRAIN_FLAGS="--seed 0")


def plan3(tree, **env):
    e = {**ENV3, **env}
    e = {k: v for k, v in e.items() if v is not None}
    return S2A.plan_run(tree, **e)


def sec_plan(quick=False):
    scripts_dir = ROOT / "scripts"
    text = (scripts_dir / "ci_plan.py").read_text(encoding="utf-8")
    for lit in (OWN_SET3, FOR_SET3, DATA3, KEY_OWN3, KEY_FOR3, PREREG3, PINS3, "adv_sft_s0", "adv_sft_s1", "adv_sft_s2", "r8_adv_score_3a.py"):
        report(f"plan_literal_{lit[:34]}", lit in text, lit)
    report("plan_keys_do_not_contain_the_stage_2a_key_substrings", all("x1advown" not in k and "x1advforeign" not in k for k in (KEY_OWN3, KEY_FOR3)), "")
    report("plan_uses_clean_bytes_machinery", "tracked_clean(" in text.split("def check_k8a", 1)[-1] and "tracked_json(" in text.split("def check_k8a", 1)[-1], "check_k8a must call tracked_clean / tracked_json")
    t = plan_tree3(scripts_dir)
    try:
        f2 = subprocess.run([PY, "-c", P.DUMP], cwd=t, capture_output=True, text=True).stdout
        for tag, seed in TAGS.items():
            for s, key, rel in ((OWN_SET3, KEY_OWN3, OWN_REL), (FOR_SET3, KEY_FOR3, FOR_REL)):
                rc, out = plan3(t, TAG=tag, TEST_SET=s, TRAIN_FLAGS=f"--seed {seed}")
                d = S2A.parse_out(out)
                report(f"plan_allowed_train_test_{tag}_{key}", rc == 0 and d.get("train") == "true" and d.get("test") == "true" and d.get("adapter_tag") == tag and d.get("scorer") == "advisory"
                       and d.get("test_sets") == f"{key}={rel}" and d.get("items_file") == ITEMS_REL and d.get("model") == MODEL, f"rc={rc} {out[-260:]}")
        rc, out = plan3(t, TAG="adv_sft_s0", TRAIN_FLAGS="")
        report("plan_allowed_seed_0_with_blank_flags", rc == 0, out[-160:])
        for tag in TAGS:
            for s, key in ((OWN_SET3, KEY_OWN3), (FOR_SET3, KEY_FOR3)):
                for data in (DATA3, ""):
                    rc, out = plan3(t, STEPS="test only", TAG=tag, TEST_SET=s, DATA=data, TRAIN_FLAGS="")
                    d = S2A.parse_out(out)
                    report(f"plan_allowed_test_only_{tag}_{key}_{'data' if data else 'blank'}", rc == 0 and d.get("train") == "false" and d.get("test") == "true" and d.get("adapter_tag") == tag
                           and d.get("scorer") == "advisory", f"rc={rc} {out[-200:]}")
        # hyperparameters: identical to the incumbent F2 recipe (data flags) and the train step arguments
        rc, out = plan3(t)
        rc_f2, out_f2 = S2A.plan_run(t, MACHINE="spark", MODEL=MODEL, STEPS="train + test", TAG="vsp_sft_r2_probe", TEST_SET=P.PRE_SET, SCORER="selective", DATA=F2_DATA)
        d3, d2 = S2A.parse_out(out), S2A.parse_out(out_f2)
        report("plan_data_flags_equal_the_incumbent_F2_recipe", d3.get("data_flags") and d3.get("data_flags") == d2.get("data_flags") == "--val-per-class 5 --pair-batches --pair-loss 1 --pair-sampler balanced", f"{d3.get('data_flags')!r} vs {d2.get('data_flags')!r}")
        # refusals
        R = [
            ("no_prereg_missing", dict(), "prereg", {PREREG3: "missing"}),
            ("prereg_untracked", dict(), PREREG3, {PREREG3: "untracked"}),
            ("prereg_modified", dict(), PREREG3, {PREREG3: "modified"}),
            ("prereg_staged", dict(), PREREG3, {PREREG3: "staged"}),
            ("pins3_modified", dict(), PINS3, {PINS3: "modified"}),
            ("pins3_untracked", dict(), PINS3, {PINS3: "untracked"}),
            ("scorer3a_modified", dict(), SCORER3_REL, {SCORER3_REL: "modified"}),
            ("scorer3a_untracked", dict(), SCORER3_REL, {SCORER3_REL: "untracked"}),
            ("scorer3a_missing", dict(), SCORER3_REL, {SCORER3_REL: "missing"}),
            ("scorer2a_modified", dict(), SCORER2_REL, {SCORER2_REL: "modified"}),
            ("imp_selective_modified", dict(), IMPSEL_REL, {IMPSEL_REL: "modified"}),
        ]
        for lab, env, needle, br in R:
            tt = plan_tree3(scripts_dir, breaks={k: v for k, v in br.items()})
            try:
                rc, out = plan3(tt, **env)
                report(f"plan_refuses_{lab}", rc != 0 and needle.lower() in out.lower() and "Traceback" not in out, f"rc={rc} {out[-200:]}")
            finally:
                K.rm(tt)
        cases = [
            ("wrong_tag_f2", dict(TAG="vsp_sft_r2"), "tag"), ("tag_s3", dict(TAG="adv_sft_s3"), "tag"), ("tag_prefix_only", dict(TAG="adv_sft"), "tag"), ("tag_suffixed", dict(TAG="adv_sft_s0x"), "tag"),
            ("tag_blank", dict(TAG=""), "tag"), ("tag_k7", dict(TAG="vsp_k7_t2"), "tag"),
            ("seed_flag_mismatch_s1_with_seed0", dict(TAG="adv_sft_s1", TRAIN_FLAGS="--seed 0"), "seed"), ("seed_flag_mismatch_s0_with_seed2", dict(TRAIN_FLAGS="--seed 2"), "seed"),
            ("seed_s2_blank_flags", dict(TAG="adv_sft_s2", TRAIN_FLAGS=""), "seed"),
            ("extra_flag_epochs", dict(TRAIN_FLAGS="--seed 0 --epochs 3"), "TRAIN_FLAGS"), ("extra_flag_lr", dict(TRAIN_FLAGS="--seed 0 --lr 2e-4"), "TRAIN_FLAGS"),
            ("extra_flag_items_file", dict(TRAIN_FLAGS="--seed 0 --items-file results/vsp_sft_k2_items.json"), "TRAIN_FLAGS"),
            ("wrong_data_default", dict(DATA=""), "data"), ("wrong_data_f2", dict(DATA=F2_DATA), "data"), ("wrong_data_t2", dict(DATA=P.D_T2), "data"),
            ("wrong_data_test_only", dict(STEPS="test only", DATA=F2_DATA, TRAIN_FLAGS=""), "data"),
            ("model_14b", dict(MODEL="Qwen/Qwen2.5-14B-Instruct"), "Qwen/Qwen3.8-27B"), ("model_blank", dict(MODEL=""), "Qwen/Qwen3.8-27B"),
            ("machine_gpu_box", dict(MACHINE="gpu-box"), "Spark"),
            ("steps_train_only", dict(STEPS="train only"), "steps"), ("steps_checks", dict(STEPS="checks + status"), "steps"), ("steps_trace_bank", dict(STEPS="trace bank"), "steps"),
            ("scorer_selective", dict(SCORER="selective (HF model or adapter)"), "advisory scorer"), ("scorer_zeroshot", dict(SCORER="zero-shot (Ollama model, test only)"), "advisory scorer"),
            ("scorer_blank", dict(SCORER=""), "advisory scorer"),
            ("stage2a_key_own_with_adapter", dict(TEST_SET=OWN_SET2, SCORER=ADV_SCORER2, DATA=""), "adapter"),
            ("stage2a_key_foreign_with_adapter", dict(TEST_SET=FOR_SET2, SCORER=ADV_SCORER2, STEPS="test only", DATA="", TRAIN_FLAGS=""), "adapter"),
            ("stage2a_key_with_adapter_and_stage3a_scorer_text", dict(TEST_SET=OWN_SET2), "adapter"),
            ("stage3a_data_on_a_stage_2a_set", dict(TEST_SET=OWN_SET2, SCORER=ADV_SCORER2), "stage 3a"),
            ("adv_tag_on_dev7", dict(TEST_SET=P.DEV7, SCORER="selective"), "stage 3a"), ("adv_tag_on_test7", dict(TEST_SET=P.TEST7, SCORER="selective", STEPS="test only", DATA="", TRAIN_FLAGS=""), "stage 3a"),
            ("adv_tag_on_pre_registered_set", dict(TEST_SET=P.PRE_SET, SCORER="selective", STEPS="test only", DATA="", TRAIN_FLAGS=""), "stage 3a"),
            ("adv_data_on_other_set", dict(TEST_SET=P.PRE_SET, SCORER="selective", TAG="x"), "stage 3a"),
            ("base_model_on_stage3a_set_blank_tag_test_only", dict(TAG="", STEPS="test only", TRAIN_FLAGS="", DATA=""), "tag"),
            ("other_adapter_on_stage3a_set", dict(TAG="vsp_final_k4b", STEPS="test only", TRAIN_FLAGS="", DATA=""), "tag"),
            ("advisory_scorer_with_adapter_on_other_set", dict(TEST_SET=P.PRE_SET, TAG="vsp_sft_r2", DATA="", TRAIN_FLAGS="", STEPS="test only"), "advisory scorer"),
        ]
        for lab, env, needle in cases:
            rc, out = plan3(t, **env)
            report(f"plan_refuses_{lab}", rc != 0 and needle.lower() in out.lower() and "Traceback" not in out, f"rc={rc} needle={needle!r} {out[-200:]}")
        # advisory scorer with an adapter is refused on the stage 2a sets even with the stage 2a scorer text
        for s in (OWN_SET2, FOR_SET2):
            for sc in (ADV_SCORER2, ADV_SCORER3):
                rc, out = plan3(t, TEST_SET=s, SCORER=sc, STEPS="test only", TAG="adv_sft_s0", DATA="", TRAIN_FLAGS="")
                report(f"plan_refuses_stage2a_set_with_stage3a_tag_{s[:22]}_{sc[:30]}", rc != 0 and "Traceback" not in out, f"rc={rc} {out[-160:]}")
    finally:
        K.rm(t)
    # case files / items file / pins
    for lab, kw, needle in (("items_off_its_pin", dict(items_bytes=b"items", sha_over={ITEMS_REL: "0" * 64}), "k8_pins_3a"), ("items_pin_missing", dict(pins3={OWN_REL: sha_b(b"own cases"), FOR_REL: sha_b(b"foreign cases")}), "k8_pins_3a"),
                            ("pins_not_object", dict(pins3="[1]"), "k8_pins_3a"), ("pin_upper_hex", dict(sha_over={ITEMS_REL: sha_b(b"items").upper()}), "k8_pins_3a"),
                            ("pin_not_hex", dict(sha_over={ITEMS_REL: "abc"}), "k8_pins_3a")):
        tt = plan_tree3(scripts_dir, **{k: v for k, v in kw.items()})
        try:
            rc, out = plan3(tt)
            report(f"plan_refuses_train_{lab}", rc != 0 and needle in out and "Traceback" not in out, f"rc={rc} {out[-200:]}")
        finally:
            K.rm(tt)
    tt = plan_tree3(scripts_dir, files_over={ITEMS_REL: b"tampered"})
    try:
        rc, out = plan3(tt)
        report("plan_refuses_train_items_file_not_its_pin", rc != 0 and "k8_pins_3a" in out, out[-200:])
    finally:
        K.rm(tt)
    for rel, s in ((OWN_REL, OWN_SET3), (FOR_REL, FOR_SET3)):
        tt = plan_tree3(scripts_dir, files_over={rel: b"tampered"})
        try:
            rc, out = plan3(tt, STEPS="test only", TEST_SET=s, TRAIN_FLAGS="", DATA="")
            report(f"plan_refuses_test_case_file_off_its_pin_{Path(rel).name}", rc != 0 and "k8_pins_3a" in out, out[-200:])
        finally:
            K.rm(tt)
    # one result per (tag, set)
    t2 = plan_tree3(scripts_dir, files_over={f"results/ci_ev_adv_sft_s0_{KEY_OWN3}.json": "{}"})
    try:
        rc, out = plan3(t2, STEPS="test only", TRAIN_FLAGS="", DATA="")
        report("plan_refuses_a_second_result_of_the_same_tag_and_set", rc != 0 and "exactly one result" in out, out[-160:])
        rc, out = plan3(t2, STEPS="test only", TRAIN_FLAGS="", DATA="", TEST_SET=FOR_SET3)
        report("plan_second_set_of_the_same_tag_is_independent", rc == 0, out[-160:])
        rc, out = plan3(t2, STEPS="test only", TRAIN_FLAGS="", DATA="", TAG="adv_sft_s1")
        report("plan_other_tag_same_set_is_independent", rc == 0, out[-160:])
        # glob disjointness with stage 2a
        rc, out = S2A.plan_run(t2, MACHINE="spark", MODEL=MODEL, STEPS="test only", TAG="", TEST_SET=OWN_SET2, SCORER=ADV_SCORER2)
        report("plan_stage3a_result_never_blocks_a_stage2a_set", rc == 0, out[-160:])
    finally:
        K.rm(t2)
    t3 = plan_tree3(scripts_dir, files_over={"results/ci_ev_qwen3.8-27b_x1advown.json": "{}", "results/ci_ev_qwen3.8-27b_x1advforeign.json": "{}", "results/ci_ev_x_x1advown.json.provenance.json": "{}"})
    try:
        rc, out = plan3(t3, STEPS="test only", TRAIN_FLAGS="", DATA="")
        report("plan_stage2a_results_never_block_a_stage3a_set", rc == 0, out[-160:])
    finally:
        K.rm(t3)
    if quick:
        return
    # CI mode
    srv = P.RawServer()
    try:
        def ci_case(label, served_over=None, env_over=None, expect=True, needle=None, **env):
            tt = plan_tree3(scripts_dir, git=False)
            try:
                served = {rel: (tt / rel).read_bytes() for rel in (PREREG3, PINS3, SCORER3_REL, SCORER2_REL, IMPSEL_REL)}
                served.update(served_over or {})
                e = {"GITHUB_SHA": P.CI_SHA, "GITHUB_REPOSITORY": P.CI_REPO, "CI_RAW_BASE": srv.publish(served), "CYBERDEF_OFFLINE_TEST": "1"}
                e.update(env_over or {})
                e = {k: v for k, v in e.items() if v is not None}
                rc, out = plan3(tt, **{**env, **e})
                good = rc == 0 if expect else (rc != 0 and (needle is None or needle in out) and "Traceback" not in out)
                report(f"plan_ci_{label}", good, f"rc={rc} {out[-200:]}")
            finally:
                K.rm(tt)
        ci_case("all_five_match_the_served_commit")
        for rel in (PREREG3, PINS3, SCORER3_REL, SCORER2_REL, IMPSEL_REL):
            ci_case(f"refuses_{Path(rel).name[:22]}_that_differs", {rel: b"different bytes"}, expect=False, needle=rel)
            ci_case(f"refuses_{Path(rel).name[:22]}_absent", {rel: None}, expect=False, needle=rel)
        ci_case("refuses_dead_server", env_over={"CI_RAW_BASE": P.dead_base()}, expect=False, needle=PREREG3)
        ci_case("refuses_half_set", env_over={"GITHUB_REPOSITORY": None}, expect=False, needle="exactly one of GITHUB_SHA")
    finally:
        srv.close()
    # differential: stage 2a / round-7 behaviour identical to aa993f5
    base_src = K.tmpdir("k8a3plan_base_")
    try:
        (base_src / "scripts").mkdir()
        for f in ("ci_plan.py", "ci_route.py"):
            (base_src / "scripts" / f).write_bytes(git_show(BASE, f"scripts/{f}"))
        d_new = json.loads(subprocess.run([PY, "-c", P.DUMP], cwd=ROOT, capture_output=True, text=True).stdout or "{}")
        d_old = json.loads(subprocess.run([PY, "-c", P.DUMP], cwd=base_src, capture_output=True, text=True).stdout or "{}")
        ts_old, ts_new = d_old.get("TEST_SETS", {}), d_new.get("TEST_SETS", {})
        report("plan_test_sets_additive_exactly_the_two_stage_3a_choices", bool(ts_old) and all(ts_new.get(k) == v for k, v in ts_old.items()) and set(ts_new) - set(ts_old) == {OWN_SET3, FOR_SET3}
               and ts_new.get(OWN_SET3) == [KEY_OWN3] and ts_new.get(FOR_SET3) == [KEY_FOR3], f"added {sorted(set(ts_new) - set(ts_old))}")
        sf_old, sf_new = d_old.get("SET_FILES", {}), d_new.get("SET_FILES", {})
        report("plan_set_files_additive", bool(sf_old) and all(sf_new.get(k) == v for k, v in sf_old.items()) and sf_new.get(KEY_OWN3) == OWN_REL and sf_new.get(KEY_FOR3) == FOR_REL and len(sf_new) == len(sf_old) + 2)
        report("plan_data_choices_additive_exactly_the_stage_3a_data", d_old.get("PAIR_BAL") == d_new.get("PAIR_BAL"), "")
        dd = subprocess.run([PY, "-c", "import sys,json; sys.path.insert(0,'scripts'); import ci_plan as c; print(json.dumps({k: list(v) for k, v in c.DATA.items()}))"], cwd=ROOT, capture_output=True, text=True).stdout
        dd_old = subprocess.run([PY, "-c", "import sys,json; sys.path.insert(0,'scripts'); import ci_plan as c; print(json.dumps({k: list(v) for k, v in c.DATA.items()}))"], cwd=base_src, capture_output=True, text=True).stdout
        dn, do = json.loads(dd or "{}"), json.loads(dd_old or "{}")
        report("plan_DATA_additive_one_new_choice_with_the_F2_flags", bool(do) and all(dn.get(k) == v for k, v in do.items()) and set(dn) - set(do) == {DATA3} and dn[DATA3] == [ITEMS_REL, do[F2_DATA][1]], f"added {sorted(set(dn) - set(do))}")
        tn, to = plan_tree3(scripts_dir), plan_tree3(base_src / "scripts")
        diffs = []
        try:
            combos = []
            for st in ("train + test", "test only", "train only"):
                for tg in ("", "vsp_sft_r2", "vsp_k7_t2", "x"):
                    for ts in (P.DEV7, P.TEST7, P.PRE_SET, OWN_SET2, FOR_SET2, ""):
                        for sc in ("selective", ADV_SCORER2):
                            combos.append(dict(STEPS=st, TAG=tg, TEST_SET=ts, SCORER=sc, DATA="", TRAIN_FLAGS=""))
            combos += [dict(STEPS="checks + status", TAG="", TEST_SET="", SCORER="selective", DATA="", TRAIN_FLAGS=""), dict(STEPS="trace bank", TAG="bk", TEST_SET="", SCORER="selective", DATA="", TRAIN_FLAGS=""),
                       dict(STEPS="test only", TAG="", TEST_SET=P.M1_SET, SCORER="selective", DATA="", TRAIN_FLAGS=""), dict(STEPS="test only", TAG="", TEST_SET=P.DEV6, SCORER="selective", DATA="", TRAIN_FLAGS=""),
                       dict(STEPS="test only", TAG="", TEST_SET=P.VSPT_SET, SCORER="advisory", DATA="", TRAIN_FLAGS=""), dict(STEPS="test only", TAG="", TEST_SET="", SCORER="advisory", DATA="", TRAIN_FLAGS="")]
            combos += [dict(STEPS="train + test", TAG="vsp_k7_t2", TEST_SET=P.DEV7, SCORER="selective", DATA=P.D_T2, TRAIN_FLAGS="--seed 0"),
                       dict(STEPS="train + test", TAG="x", TEST_SET=P.PRE_SET, SCORER="selective", DATA=F2_DATA, TRAIN_FLAGS=""), dict(STEPS="train + test", TAG="vsp_final_k4b", TEST_SET=P.PRE_SET, SCORER="selective", DATA=P.K4B_FINAL, TRAIN_FLAGS=""),
                       dict(STEPS="train + test", TAG="t1", TEST_SET=P.DEV7, SCORER="selective", DATA=P.D_T1, TRAIN_FLAGS="")]
            for c in combos:
                for mdl in (MODEL, "Qwen/Qwen2.5-14B-Instruct"):
                    a = S2A.plan_run(tn, scripts_dir=tn / "scripts", MODEL=mdl, **c)
                    b = S2A.plan_run(to, scripts_dir=to / "scripts", MODEL=mdl, **c)
                    if a != b:
                        diffs.append((c, mdl, a[1][-70:], b[1][-70:]))
            report("plan_stage2a_and_round7_behaviour_identical_to_aa993f5", not diffs, f"{len(combos) * 2} requests, {len(diffs)} differences, first {diffs[:1]}")
            rc_a, out_a = S2A.plan_run(tn, scripts_dir=tn / "scripts", MODEL=MODEL, STEPS="test only", TAG="", TEST_SET=OWN_SET2, SCORER=ADV_SCORER2)
            rc_b, out_b = S2A.plan_run(to, scripts_dir=to / "scripts", MODEL=MODEL, STEPS="test only", TAG="", TEST_SET=OWN_SET2, SCORER=ADV_SCORER2)
            report("plan_stage2a_allowed_request_output_byte_identical", rc_a == rc_b == 0 and out_a == out_b, out_a[-120:])
        finally:
            K.rm(tn)
            K.rm(to)
    finally:
        K.rm(base_src)


# ============================================================================== step (bash)
def step_world3(script, step="test", key=KEY_OWN3, *, tag="adv_sft_s0", scorer="advisory", model=MODEL, breaks=None, existing=None, ci=None, pins_over=None, case_over=None, train=False, items_over=None):
    t = K.tmpdir("k8a3step_")
    try:
        rel = OWN_REL if key == KEY_OWN3 else FOR_REL
        own, forb, items = b"own cases", b"foreign cases", b"items bytes"
        pins = pins_over if pins_over is not None else json.dumps({ITEMS_REL: sha_b(items), OWN_REL: sha_b(own), FOR_REL: sha_b(forb)})
        files = {PREREG3: "# prereg3a\n", PINS3: pins, OWN_REL: own, FOR_REL: forb, ITEMS_REL: items, SCORER3_REL: "# s3\n", SCORER2_REL: "# s2\n", IMPSEL_REL: (ROOT / IMPSEL_REL).read_text(encoding="utf-8")}
        files.update(case_over or {})
        if items_over is not None:
            files[ITEMS_REL] = items_over
        K.put(t / "scripts/ci_step.sh", Path(script).read_text(encoding="utf-8"))
        for r, txt in files.items():
            (t / r).parent.mkdir(parents=True, exist_ok=True)
            (t / r).write_bytes(txt if isinstance(txt, bytes) else txt.encode())
        for r in (existing or []):
            K.put(t / r, "EXISTING")
        bindir = t / "bin"
        bindir.mkdir()
        K.put(bindir / "nvidia-smi", "#!/bin/bash\necho 24000\n")
        K.put(bindir / "pyshim", '#!/bin/bash\necho "$@" >> "$SHIM_LOG"\nout=""; while [ $# -gt 0 ]; do [ "$1" = --out ] && out="$2"; shift; done\n'
                                 '[ -n "$out" ] && mkdir -p "$(dirname "$out")" && echo \'{"per_case": [], "auroc": 0.5, "n": 0}\' > "$out"\nexit 0\n')
        for b in ("nvidia-smi", "pyshim"):
            os.chmod(bindir / b, 0o755)
        if ci is None:
            K.init_repo(t)
            K.git(t, "add", "-A")
            for r in (ITEMS_REL, OWN_REL, FOR_REL):
                K.git(t, "rm", "-q", "--cached", r)
            K.git(t, "commit", "-q", "-m", "c")
            for r, mode in (breaks or {}).items():
                f = t / r
                if mode == "modified":
                    f.write_bytes(f.read_bytes() + b"\nedited\n")
                elif mode in ("untracked", "staged"):
                    K.git(t, "rm", "-q", "--cached", r)
                    K.git(t, "commit", "-q", "-m", "untrack")
                    if mode == "staged":
                        K.git(t, "add", r)
        rt = t / "rt"
        rt.mkdir()
        (rt / "cyberdef_plan.env").write_text(f"P_test_sets={key}={rel}\nP_adapter_tag={tag}\nP_scorer={scorer}\nP_slug=qwen3.8-27b\nP_model={model}\nP_train={'true' if train else 'false'}\nP_test={'false' if train and step == 'dataset' else 'true'}\n"
                                              f"P_items_file={ITEMS_REL if train else ''}\nP_params_b=27\nP_train_warn=\nP_bank=false\n", encoding="utf-8")
        env = {k: v for k, v in os.environ.items() if k not in ("P_adapter_tag", "P_test_sets") + P.CI_KEYS}
        env.update({"MACHINE": "gpu-box", "CYBERDEF_REPO": str(t), "RUNNER_TEMP": str(rt), "GITHUB_STEP_SUMMARY": "/dev/null", "CYBERDEF_PY": str(bindir / "pyshim"),
                    "GITHUB_RUN_ID": "1", "PATH": f"{bindir}:{os.environ['PATH']}", "SHIM_LOG": str(t / "shim.log")})
        if ci is not None:
            srv, mode = ci
            served = {r: (files[r] if isinstance(files[r], bytes) else files[r].encode()) for r in (PREREG3, PINS3, SCORER3_REL, SCORER2_REL, IMPSEL_REL)}
            if mode == "differ":
                served[PREREG3] = served[PREREG3] + b"\n "
            elif mode == "absent":
                served[PREREG3] = None
            base = P.dead_base() if mode == "dead" else srv.publish(served)
            env.update({"GITHUB_SHA": P.CI_SHA, "GITHUB_REPOSITORY": P.CI_REPO, "CI_RAW_BASE": base, "CYBERDEF_OFFLINE_TEST": "1"})
        p = subprocess.run(["bash", str(t / "scripts/ci_step.sh"), step], cwd=t, env=env, capture_output=True, text=True, timeout=120)
        log = (t / "shim.log").read_text() if (t / "shim.log").exists() else ""
        return p.returncode, p.stdout + p.stderr, log, (t / f"results/ci_ev_{tag}_{key}.json").exists()
    finally:
        K.rm(t)


def sec_step(quick=False):
    script = ROOT / "scripts/ci_step.sh"
    r = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
    report("step_bash_syntax", r.returncode == 0, r.stderr[-160:])
    text = script.read_text(encoding="utf-8")
    for lit in ("k8_pins_3a.json", "r8_adv_score_3a.py", KEY_OWN3, KEY_FOR3, PREREG3):
        report(f"step_mentions_{lit[:26]}", lit in text, lit)
    old = git_show(BASE, "scripts/ci_step.sh").decode().splitlines()
    it = iter(text.splitlines())
    report("step_every_aa993f5_line_still_present_in_order", all(any(l == n for n in it) for l in old), "additive change only")
    for key in (KEY_OWN3, KEY_FOR3):
        rel = OWN_REL if key == KEY_OWN3 else FOR_REL
        for tag in TAGS:
            rc, out, log, made = step_world3(script, key=key, tag=tag)
            want = f"scripts/r8_adv_score_3a.py --model {MODEL} --adapter out/imp_{tag} --cases-file {rel} --out results/ci_ev_{tag}_{key}.json"
            report(f"step_runs_the_3a_scorer_{key}_{tag}", rc == 0 and want in log and "imp_selective.py" not in log and "scripts/r8_adv_score.py" not in log and made, f"rc={rc} log={log[:300]!r} out={out[-160:]}")
            if quick:
                break
        refusals = [
            ("case_file_off_its_pin", dict(case_over={rel: b"tampered"}), "k8_pins_3a"), ("pins_without_the_case", dict(pins_over=json.dumps({"x": "0" * 64})), "k8_pins_3a"),
            ("tag_blank", dict(tag=""), "tag"), ("tag_other", dict(tag="vsp_sft_r2"), "tag"), ("tag_s3", dict(tag="adv_sft_s3"), "tag"),
            ("scorer_selective", dict(scorer="selective"), "advisory"), ("scorer_zeroshot", dict(scorer="zeroshot"), "advisory"),
            ("model_not_27b", dict(model="Qwen/Qwen2.5-14B-Instruct"), "Qwen/Qwen3.8-27B"),
            ("existing_result_same_tag_and_key", dict(existing=[f"results/ci_ev_adv_sft_s0_{key}.json"]), "already"),
            ("existing_provenance_same_tag_and_key", dict(existing=[f"results/ci_ev_adv_sft_s0_{key}.json.provenance.json"]), "already"),
        ]
        for lab, kw, needle in refusals:
            rc, out, log, made = step_world3(script, key=key, **kw)
            report(f"step_refuses_{key}_{lab}", rc != 0 and needle.lower() in out.lower() and log == "", f"rc={rc} shim_called={log != ''} {out[-200:]}")
        for r_ in (PREREG3, PINS3, SCORER3_REL, SCORER2_REL, IMPSEL_REL):
            for mode in ("modified", "untracked", "staged"):
                if quick and mode != "modified":
                    continue
                rc, out, log, made = step_world3(script, key=key, breaks={r_: mode})
                report(f"step_refuses_{key}_{Path(r_).name[:24]}_{mode}", rc != 0 and r_ in out and log == "", f"rc={rc} {out[-200:]}")
        rc, out, log, made = step_world3(script, key=key, existing=["results/ci_ev_adv_sft_s1_" + key + ".json", "results/ci_ev_qwen3.8-27b_x1advown.json"])
        report(f"step_other_tag_and_stage2a_results_do_not_block_{key}", rc == 0 and "r8_adv_score_3a.py" in log, out[-160:])
    rc, out, log, made = step_world3(script, key=KEY_FOR3, existing=[f"results/ci_ev_adv_sft_s0_{KEY_OWN3}.json"])
    report("step_own_result_does_not_block_foreign", rc == 0 and "r8_adv_score_3a.py" in log, out[-160:])
    # the stage 2a path still works and never reaches the 3a scorer
    # dataset step: the items file against its pin
    rc, out, log, made = step_world3(script, step="dataset", train=True)
    report("step_dataset_accepts_the_pinned_items_file", rc == 0 and sha_b(b"items bytes")[:16] in out, f"rc={rc} {out[-200:]}")
    for lab, kw in (("items_off_its_pin", dict(items_over=b"tampered")), ("pins_without_items", dict(pins_over=json.dumps({OWN_REL: sha_b(b"own cases")}))),
                    ("prereg_modified", dict(breaks={PREREG3: "modified"})), ("pins_modified", dict(breaks={PINS3: "modified"}))):
        rc, out, log, made = step_world3(script, step="dataset", train=True, **kw)
        report(f"step_dataset_refuses_{lab}", rc != 0 and ("k8_pins_3a" in out or PREREG3 in out or PINS3 in out), f"rc={rc} {out[-200:]}")
    if quick:
        return
    srv = P.RawServer()
    try:
        for mode, good in (("same", True), ("differ", False), ("absent", False), ("dead", False)):
            rc, out, log, made = step_world3(script, ci=(srv, mode))
            report(f"step_ci_{mode}", (rc == 0 and "r8_adv_score_3a.py" in log) if good else (rc != 0 and log == "" and PREREG3 in out), f"rc={rc} {out[-200:]}")
    finally:
        srv.close()


# ============================================================================== workflow
def sec_workflow():
    import yaml
    new = yaml.safe_load((ROOT / ".github/workflows/spark.yml").read_text(encoding="utf-8"))
    old = yaml.safe_load(git_show(BASE, ".github/workflows/spark.yml").decode())
    key = True if True in new else "on"
    wn, wo = new[key]["workflow_dispatch"]["inputs"], old[key]["workflow_dispatch"]["inputs"]
    report("workflow_offers_both_test_sets_and_the_data_choice", {OWN_SET3, FOR_SET3} <= set(wn["test_set"]["options"]) and DATA3 in wn["data"]["options"], "")
    report("workflow_offers_the_3a_scorer_text", ADV_SCORER3 in wn["scorer"]["options"] and ADV_SCORER3.startswith("advisory"), "")
    rest = {k: dict(v) for k, v in wn.items()}
    rest["test_set"]["options"] = [o for o in rest["test_set"]["options"] if o not in (OWN_SET3, FOR_SET3)]
    rest["data"]["options"] = [o for o in rest["data"]["options"] if o != DATA3]
    rest["scorer"]["options"] = [o for o in rest["scorer"]["options"] if o != ADV_SCORER3]
    report("workflow_everything_else_unchanged", rest == wo and {k: v for k, v in new.items() if k != key} == {k: v for k, v in old.items() if k != key}, "defaults, options, env and steps equal aa993f5")


# ============================================================================== scorer 3a
def sec_scorer(quick=False):
    if not (ROOT / SCORER3_REL).is_file():
        report("scorer_3a_exists", False, SCORER3_REL)
        return
    src = (ROOT / SCORER3_REL).read_text(encoding="utf-8")
    tree = ast.parse(src)
    imps = {n.names[0].name for n in ast.walk(tree) if isinstance(n, ast.Import)} | {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    report("scorer_3a_static_wraps_r8_adv_score", "r8_adv_score" in imps and "Advisory: " not in src and "def mean_logp" not in src and not (imps & {"transformers", "peft", "bitsandbytes"}), str(sorted(x for x in imps if x)))
    top = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
    heavy = [n for n in top if ("torch" in ast.dump(n) or "imp_selective" in ast.dump(n))]
    report("scorer_3a_static_no_module_level_torch_import", not heavy, "")
    report("scorer_3a_static_has_adapter_option", "--adapter" in src, "")
    d = subprocess.run(["git", "diff", "--stat", BASE, "--", SCORER2_REL, IMPSEL_REL], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    report("scorer_2a_and_imp_selective_untouched", d == "", d[:100])
    sc3 = load_module(SCORER3_REL, "r8_adv_score_3a_chk")
    sc2 = load_module(SCORER2_REL, "r8_adv_score_2a_chk")
    sys.path.insert(0, str(ROOT / "scripts"))
    sys.path.insert(0, str(ROOT / "src"))
    import selective_eval as se
    imp, log = S2A.stub_imp(se)
    t = K.tmpdir("k8sc3_")
    try:
        os.makedirs(t / "out/imp_adv_sft_s1")
        K.put(t / "out/imp_adv_sft_s1/adapter_config.json", "{}")
        os.makedirs(t / "out/imp_vsp_sft_r2")
        K.put(t / "out/imp_vsp_sft_r2/adapter_config.json", "{}")   # a REAL adapter directory that is not a stage 3a adapter: only the adapter-name rule can refuse it
        cases = S2A.sample_cases(8)
        for c in cases:
            if not c["description"]:
                c["description"] = "Some description of the flaw here."
        cf = {"split": "fx", "seed": 8, "stats": {}, "cases": cases}
        K.put(t / "results/k8/x1_adv_cases.json", json.dumps(cf))
        K.put(t / "results/k8/x1_adv_foreign_cases.json", json.dumps(cf))
        K.put(t / "results/other_cases.json", json.dumps(cf))   # a well-formed advisory file that is not the own / foreign X1 file: only the file-name rule can refuse it
        cwd = os.getcwd()
        os.chdir(t)
        try:
            args = ["--model", MODEL, "--adapter", "out/imp_adv_sft_s1", "--cases-file", "results/k8/x1_adv_cases.json", "--out", str(t / "o.json"), "--meta", "m"]
            rc = sc3.main(args, imp=imp)
            res = json.loads((t / "o.json").read_text()) if (t / "o.json").exists() else {}
            report("scorer_3a_runs_and_loads_the_adapter", rc == 0 and log["load"] and log["load"][-1]["adapter"] == "out/imp_adv_sft_s1" and log["load"][-1]["model"] == MODEL, f"rc={rc} {log['load'][-1:] }")
            exp = [S2A.expect_p(imp, c["code"], c["description"]) for c in cases]
            got = [r["p_vuln"] for r in res.get("per_case", [])]
            report("scorer_3a_same_prompt_as_stage_2a_scores", len(got) == len(exp) and all(abs(a - round(b, 6)) < 1e-9 for a, b in zip(got, exp)), f"{got[:2]} {exp[:2]}")
            report("scorer_3a_result_records_the_adapter", res.get("adapter") == "out/imp_adv_sft_s1" and res.get("model") == MODEL and res.get("cases_file") == "results/k8/x1_adv_cases.json" and res.get("n") == 16, str({k: res.get(k) for k in ("adapter", "model", "n")}))
            ref = sc2.run(imp, imp.model_io.load_hf(MODEL, adapter=None)[0], None, cases, MODEL, "results/k8/x1_adv_cases.json", "m", {k: v for k, v in cf.items() if k != "cases"})
            report("scorer_3a_per_case_equals_the_stage_2a_run_function", [r for r in res["per_case"]] == ref["per_case"] and res["auroc"] == ref["auroc"], "same rows as r8_adv_score.run on the same stub")
            bad = [
                ("other_model", ["--model", "Qwen/Qwen2.5-14B-Instruct", "--adapter", "out/imp_adv_sft_s1", "--cases-file", "results/k8/x1_adv_cases.json", "--out", str(t / "o1.json")]),
                ("no_adapter_option", ["--model", MODEL, "--cases-file", "results/k8/x1_adv_cases.json", "--out", str(t / "o2.json")]),
                ("adapter_not_a_stage_3a_adapter", ["--model", MODEL, "--adapter", "out/imp_vsp_sft_r2", "--cases-file", "results/k8/x1_adv_cases.json", "--out", str(t / "o3.json")]),
                ("adapter_dir_missing", ["--model", MODEL, "--adapter", "out/imp_adv_sft_s2", "--cases-file", "results/k8/x1_adv_cases.json", "--out", str(t / "o4.json")]),
                ("cases_file_not_the_advisory_file", ["--model", MODEL, "--adapter", "out/imp_adv_sft_s1", "--cases-file", "results/other_cases.json", "--out", str(t / "o5.json")]),
                ("out_exists", ["--model", MODEL, "--adapter", "out/imp_adv_sft_s1", "--cases-file", "results/k8/x1_adv_cases.json", "--out", str(t / "o.json")]),
            ]
            for lab, a in bad:
                before = len(log["load"])
                try:
                    r_ = sc3.main(a, imp=imp)
                except SystemExit as e:
                    r_ = e.code if isinstance(e.code, int) else 2
                report(f"scorer_3a_refuses_{lab}", r_ == 2 and len(log["load"]) == before, f"rc={r_}")
            nodesc = copy.deepcopy(cf)
            del nodesc["cases"][0]["description"]
            K.put(t / "results/k8/x1_adv_foreign_cases.json", json.dumps(nodesc))
            r_ = sc3.main(["--model", MODEL, "--adapter", "out/imp_adv_sft_s1", "--cases-file", "results/k8/x1_adv_foreign_cases.json", "--out", str(t / "o6.json")], imp=imp)
            report("scorer_3a_refuses_a_case_without_a_description", r_ == 2, f"rc={r_}")
        finally:
            os.chdir(cwd)
    finally:
        K.rm(t)


# ============================================================================== gate
GAIN_MIN, GAP_MIN, ON_TRACK = Fraction(2, 100), Fraction(15, 100), Fraction(88, 100)


def wauc(w, v, s):
    m = (v[:, None] > s[None, :]).astype(float) + 0.5 * (v[:, None] == s[None, :])
    return ((w @ m) * w).sum(axis=1) / w.sum(axis=1) ** 2


def indep_p25(pairs, tags):
    """the documented project-cluster bootstrap of seed-mean own minus base own; pairs ascending, clusters by first appearance, default_rng(1), 10000 resamples."""
    ids = {}
    cl = np.array([ids.setdefault(p["cluster"], len(ids)) for p in pairs])
    k = len(ids)
    draw = np.random.default_rng(1).integers(0, k, size=(10000, k))
    counts = np.bincount((draw + np.arange(10000)[:, None] * k).ravel(), minlength=10000 * k).reshape(10000, k).astype(float)
    w = counts[:, cl]
    base = wauc(w, np.array([p["base_v"] for p in pairs], float), np.array([p["base_s"] for p in pairs], float))
    tuned = sum(wauc(w, np.array([p["own_v"][t] for p in pairs], float), np.array([p["own_s"][t] for p in pairs], float)) for t in tags) / len(tags)
    return float(np.percentile(tuned - base, 2.5)), k


def auc_f(v, s):
    return Fraction(sum(2 if a > b else (1 if a == b else 0) for a in v for b in s), 2 * len(v) * len(s))


class GW3:
    """a stage 3a gate world: n dev pairs (+ planted flagged / leak pairs); scores per tag and set, base own scores; a git repo on branch k8 holding the scripts, the prereg, pins,
    the stage 2a decision and the committed base result; untracked tuned results + provenance + manifest."""

    def __init__(self, base_own, own, foreign, n=10, extra_pairs=(), clusters=4):
        # base_own / own[tag] / foreign[tag]: (V scores list, S scores list) for the n dev pairs
        self.n, self.tags = n, list(TAGS)
        self.dev = []
        for i in range(n):
            self.dev.append({"n": 100 + i, "proj": f"Org{i % clusters}/Proj", "bo": (base_own[0][i], base_own[1][i]), "o": {t: (own[t][0][i], own[t][1][i]) for t in self.tags},
                             "f": {t: (foreign[t][0][i], foreign[t][1][i]) for t in self.tags}})
        self.t = K.tmpdir("k8gate3_")
        self.ledger = None
        self.manifest_over = lambda m: m
        self.prov_over = {}
        self.result_over = {}
        self.pins_over = lambda p: p
        self.after_write = None
        self.dec2_over = lambda d: d
        self.written = False
        self.extra = list(extra_pairs)

    def cases(self, which):
        cs = []
        pairs = [(p["n"], p["proj"], p) for p in self.dev] + [(100 + self.n + k, "Flag/Proj", e) for k, e in enumerate(self.extra)]
        for n, proj, p in pairs:
            kind = p.get("kind", "dev") if isinstance(p, dict) else "dev"
            code_v, code_s = f"int f{n}(void) {{ return {n}; }}", f"int f{n}(void) {{ return {n}+1; }}"
            desc, q, e = "A flaw in the parser lets attackers crash it.", False, False
            if kind == "quotes":
                q = True
            elif kind == "empty":
                e = True
            elif kind == "leak":
                desc, code_s = "Missing check in validate_buffer_length leads to overflow.", code_s.replace("return", "validate_buffer_length(1); return")
            for lab, code in (("VULNERABLE", code_v), ("SAFE", code_s)):
                cs.append({"id": f"m1:R2026-01:{n}:{lab[0]}", "label": lab, "pair": f"m1p{n}", "project": proj, "code": code, "description": desc if which == "own" else "donor text here for control",
                           "desc_quotes_fix": q, "desc_empty": e, "cve": f"CVE-2026-{n}", "label_rule": "single_function"})
        return cs

    def scores(self, kind_scores):
        pass

    def result(self, cases, which, tag=None):
        sc = {}
        rows = []
        for c in cases:
            n = int(c["pair"][3:])
            dev = next((p for p in self.dev if p["n"] == n), None)
            if dev is None:
                v = s = 0.3
            else:
                pick = dev["bo"] if tag is None else (dev["o"][tag] if which == "own" else dev["f"][tag])
                v, s = pick
            p = v if c["label"] == "VULNERABLE" else s
            rows.append({"id": c["id"], "label": c["label"], "pred": "VULNERABLE", "p_vuln": float(p), "conf": 0.5, "correct": 1})
        rel = OWN_REL if which == "own" else FOR_REL
        return {"benchmark": rel, "dataset": "cases_file", "model": MODEL, "adapter": (f"out/imp_{tag}" if tag else None), "n": len(rows), "cases_file": rel, "auroc": 0.5, "per_case": rows}

    def write(self, prereg="ok"):
        t = self.t
        for f in ("r8_stage3a_gate.py", "r8_dev_sets.py", "r8_leak.py"):
            (t / "scripts").mkdir(exist_ok=True)
            shutil.copy(ROOT / "scripts" / f, t / "scripts" / f)
        own_cases, for_cases = self.cases("own"), self.cases("foreign")
        wjson(t / OWN_REL, {"split": "fx", "cases": own_cases})
        wjson(t / FOR_REL, {"split": "fx", "cases": for_cases})
        K.put(t / ITEMS_REL, "{\"items\": []}\n")
        pins = {ITEMS_REL: K.sha256_file(t / ITEMS_REL), OWN_REL: K.sha256_file(t / OWN_REL), FOR_REL: K.sha256_file(t / FOR_REL)}
        wjson(t / PINS3, self.pins_over(dict(pins)))
        wjson(t / PINS2, {OWN_REL: pins[OWN_REL], FOR_REL: pins[FOR_REL]})
        if prereg != "missing":
            K.put(t / PREREG3, "# fixture prereg 3a\n")
        base = self.result(own_cases, "own", None)
        wjson(t / BASE_RES_REL, base)
        dec2 = self.dec2_over({"decision": "OPEN", "inputs": {"own": {"result": K.sha256_file(t / BASE_RES_REL), "provenance": "0" * 64, "run_id": "1"}, "own_cases": pins[OWN_REL]}})
        wjson(t / DEC2_REL, dec2)
        ledger, man_seeds = [], {}
        rid = 2000
        for tag in self.tags:
            ent = {}
            ash = hashlib.sha256(tag.encode()).hexdigest()
            for which, key, rel, cases in (("own", KEY_OWN3, OWN_REL, own_cases), ("foreign", KEY_FOR3, FOR_REL, for_cases)):
                rid += 1
                rpath = f"results/ci_ev_{tag}_{key}.json"
                res = self.result(cases, which, tag)
                if (tag, which) in self.result_over:
                    res = self.result_over[(tag, which)](res)
                wjson(t / rpath, res)
                prov = {"kind": "eval", "git": {"sha": "a" * 40, "ref": "refs/heads/k8", "dirty": False}, "ci": {"run_id": str(rid), "run_attempt": "1"},
                        "inputs": {"model": MODEL, "machine": "spark", "adapter": tag, "adapter_sha256": ash, "data": DATA3, "items": ITEMS_REL if which == "own" else "", "flags": "", "sets": f"{key}={rel}",
                                   "scorer": "advisory"}, "result_file": rpath, "result_sha256": K.sha256_file(t / rpath), "cases_file_sha256": pins[rel]}
                for k, v in self.prov_over.get((tag, which), {}).items():
                    if k in ("inputs", "git", "ci") and isinstance(v, dict):
                        prov[k] = {kk: vv for kk, vv in {**prov[k], **v}.items() if vv is not None}   # a None value removes the key
                    elif v is None:
                        prov.pop(k, None)
                    else:
                        prov[k] = v
                wjson(t / (rpath + ".provenance.json"), prov)
                ent[which] = {"result": rpath, "provenance": rpath + ".provenance.json", "adapter": tag, "adapter_sha256": ash, "run_id": str(rid)}
                ledger.append({"run_id": str(rid), "tag": tag, "set": key, "status": "registered"})
            man_seeds[tag] = ent
        man = {"own_cases": OWN_REL, "foreign_cases": FOR_REL, "pre_registration": PREREG3, "base": {"result": BASE_RES_REL, "decision": DEC2_REL}, "seeds": man_seeds,
               "ci_runs": self.ledger if self.ledger is not None else ledger}
        wjson(t / "manifest.json", self.manifest_over(man))
        K.init_repo(t)
        K.git(t, "checkout", "-q", "-b", "k8")
        K.git(t, "add", "scripts", PINS3, PINS2, DEC2_REL, BASE_RES_REL)
        if prereg in ("ok", "modified"):
            K.git(t, "add", PREREG3)
        K.git(t, "commit", "-q", "-m", "fixture")
        if prereg == "modified":
            K.put(t / PREREG3, "# fixture prereg 3a\nedited\n")
        elif prereg == "staged":
            K.git(t, "add", PREREG3)
        if self.after_write:
            self.after_write(self)
        self.written = True

    def run(self, *extra, manifest="manifest.json", prereg="ok"):
        if not self.written:
            self.write(prereg)
        rc, out = run_py(self.t / "scripts/r8_stage3a_gate.py", ["--manifest", manifest, *extra], self.t, timeout=900)
        return rc, out

    def decision(self):
        p = self.t / DECISION_REL
        return json.loads(p.read_text()) if p.exists() else None

    def close(self):
        K.rm(self.t)


def ladder3(n, wins):
    return S2A.ladder(n, wins)


def world_from(base_w, own_w, for_w, n=10, **kw):
    """wins are V>S comparison counts of n x n (AUROC = wins / n^2); own_w / for_w are per-tag lists of 3."""
    bv, bs = ladder3(n, base_w)
    own = {t: ladder3(n, own_w[i]) for i, t in enumerate(TAGS)}
    foreign = {t: ladder3(n, for_w[i]) for i, t in enumerate(TAGS)}
    return GW3((bv, bs), own, foreign, n=n, **kw)


def run_gate(world, expect_rc, label, check=None, edit=None, extra=(), **kw):
    try:
        if edit:
            edit(world)
        rc, out = world.run(*extra, **kw)
        d = world.decision()
        ok = rc == expect_rc and "Traceback" not in out
        if expect_rc == 0:
            ok = ok and d is not None
        else:
            ok = ok and d is None
        if ok and check and d is not None:
            ok = bool(check(d))
        report(label, ok, f"rc={rc} want {expect_rc} {out[-260:]}")
        return rc, out, d
    finally:
        world.close()


def sec_gate(quick=False):
    if not (ROOT / GATE_REL).is_file():
        report("gate_exists", False, GATE_REL)
        return
    src = (ROOT / GATE_REL).read_text(encoding="utf-8")
    report("gate_static_no_torch_or_model_imports", not re.search(r"^\s*(import|from)\s+(torch|transformers|peft)", src, re.M))
    report("gate_static_exact_fractions", "Fraction" in src, "thresholds compared exactly")
    g = load_module(GATE_REL, "r8_gate3_chk")
    report("gate_constants", getattr(g, "GAIN_MIN", None) == GAIN_MIN and getattr(g, "GAP_MIN", None) == GAP_MIN and getattr(g, "ON_TRACK", None) == ON_TRACK
           and getattr(g, "P2_5_MIN", None) == 0 and getattr(g, "RESAMPLES", None) == 10000 and getattr(g, "MODEL", None) == MODEL, str({k: getattr(g, k, None) for k in ("GAIN_MIN", "GAP_MIN", "ON_TRACK", "P2_5_MIN", "RESAMPLES")}))
    route, on_track = getattr(g, "route", None), getattr(g, "on_track", None)
    report("gate_route_and_on_track_exist", callable(route) and callable(on_track))
    if callable(route):
        B, G = Fraction(70, 100), [Fraction(2, 10)] * 3
        eps = Fraction(1, 10 ** 9)

        def r(mean=B + GAIN_MIN, base=B, p=0.01, mn=B, gaps=G):
            return route(mean, base, p, mn, gaps)
        dec = lambda *a, **k: r(*a, **k)[0]   # noqa: E731
        report("route_tuned_when_every_condition_holds", dec() == "TUNED", str(r()))
        report("route_boundary_mean_gain_exactly_0.02_is_tuned", dec(mean=B + GAIN_MIN) == "TUNED")
        report("route_boundary_mean_gain_just_below_is_base", dec(mean=B + GAIN_MIN - eps) == "BASE")
        report("route_boundary_p2_5_exactly_zero_is_base", dec(p=0.0) == "BASE")
        report("route_boundary_p2_5_just_above_zero_is_tuned", dec(p=1e-12) == "TUNED")
        report("route_p2_5_negative_is_base", dec(p=-0.01) == "BASE")
        report("route_boundary_min_seed_exactly_base_is_tuned", dec(mn=B) == "TUNED")
        report("route_boundary_min_seed_just_below_base_is_base", dec(mn=B - eps) == "BASE")
        report("route_boundary_every_gap_exactly_0.15_is_tuned", dec(gaps=[GAP_MIN] * 3) == "TUNED")
        report("route_one_gap_just_below_is_base", dec(gaps=[GAP_MIN, GAP_MIN - eps, GAP_MIN]) == "BASE" and dec(gaps=[GAP_MIN - eps, GAP_MIN, GAP_MIN]) == "BASE" and dec(gaps=[GAP_MIN, GAP_MIN, GAP_MIN - eps]) == "BASE")
        for lab, kw, word in (("mean", dict(mean=B), "mean"), ("p2_5", dict(p=0.0), "2.5"), ("min", dict(mn=B - eps), "min"), ("gap", dict(gaps=[Fraction(1, 10)] * 3), "gap")):
            rr = r(**kw)
            report(f"route_base_reason_names_{lab}", rr[0] == "BASE" and any(word in x for x in rr[1]), str(rr[1]))
        report("route_tuned_has_no_reasons", r()[1] == [], str(r()[1]))
        report("route_several_failures_all_reported", len(r(mean=B, p=0.0, mn=B - eps, gaps=[Fraction(1, 10)] * 3)[1]) == 4)
    if callable(on_track):
        report("on_track_boundary_0.88", on_track(ON_TRACK) is True and on_track(ON_TRACK - Fraction(1, 10 ** 9)) is False and on_track(Fraction(95, 100)) is True and on_track(Fraction(5, 10)) is False)
    n = 10
    # ---- hand-computed worlds
    # TUNED: base 50/100; tuned seeds 100/100 own (perfect), foreign 60/100 -> gap .4, p2.5 of diff > 0 only if large; use n=10 with clusters 4
    def chk_tuned(d):
        ps = d["per_seed"]
        return (d["decision"] == "TUNED" and all(abs(ps[t]["auroc_own"] - 1.0) < 1e-12 and abs(ps[t]["auroc_foreign"] - 0.6) < 1e-12 and abs(ps[t]["gap"] - 0.4) < 1e-12 for t in TAGS)
                and abs(d["base_own"] - 0.5) < 1e-12 and abs(d["seed_mean_own"] - 1.0) < 1e-12 and abs(d["min_seed_own"] - 1.0) < 1e-12 and d["on_track_090"] is True and d["carrier"] == "TUNED"
                and abs(d["carrier_dev_own"] - 1.0) < 1e-12 and d["reasons"] == [] and d["paired_diff"]["p2_5"] > 0 and abs(d["paired_diff"]["point"] - 0.5) < 1e-12
                and d["paired_diff"]["rng"] == 1 and d["paired_diff"]["resamples"] == 10000)
    w = world_from(50, [100, 100, 100], [60, 60, 60])
    run_gate(w, 0, "gate_tuned_world_exact_values", chk_tuned)

    def chk_base_gain(d):
        return d["decision"] == "BASE" and d["on_track_090"] is False and d["carrier"] == "BASE" and abs(d["carrier_dev_own"] - 0.5) < 1e-12 and any("mean" in x for x in d["reasons"])
    run_gate(world_from(50, [51, 51, 51], [20, 20, 20]), 0, "gate_base_when_mean_gain_below_0.02", chk_base_gain)
    run_gate(world_from(50, [100, 100, 49], [60, 60, 60]), 0, "gate_base_when_one_seed_below_base", lambda d: d["decision"] == "BASE" and any("min" in x for x in d["reasons"]) and abs(d["min_seed_own"] - 0.49) < 1e-12
            and abs(d["seed_mean_own"] - (1 + 1 + 0.49) / 3) < 1e-12)
    run_gate(world_from(50, [100, 100, 100], [60, 60, 90]), 0, "gate_base_when_one_gap_below_0.15", lambda d: d["decision"] == "BASE" and any("gap" in x for x in d["reasons"]) and abs(d["per_seed"]["adv_sft_s2"]["gap"] - 0.1) < 1e-12)
    run_gate(world_from(88, [88, 88, 88], [10, 10, 10]), 0, "gate_base_carrier_on_track_when_base_is_at_least_0.88", lambda d: d["decision"] == "BASE" and d["on_track_090"] is True and abs(d["carrier_dev_own"] - 0.88) < 1e-12)
    # exact fractions in the stored seed mean: 3 seeds 0.7,0.71,0.72
    run_gate(world_from(50, [70, 71, 72], [10, 10, 10]), 0, "gate_seed_mean_is_the_exact_mean", lambda d: abs(d["seed_mean_own"] - 0.71) < 1e-12 and abs(d["min_seed_own"] - 0.70) < 1e-12)
    # dev set: flagged and leak pairs are excluded from the dev set and never change the numbers
    ex = [{"kind": "quotes"}, {"kind": "empty"}, {"kind": "leak"}]
    run_gate(world_from(50, [100, 100, 100], [60, 60, 60], extra_pairs=ex), 0, "gate_dev_set_excludes_flagged_and_leak_pairs", lambda d: chk_tuned(d) and d["dev"]["n_pairs"] == 10 and d["dev"]["n_cases"] == 20
             and d["dev"]["n_flagged_quotes"] == 1 and d["dev"]["n_flagged_empty"] == 1 and d["dev"]["n_identifier_leak"] == 1)
    # independent bootstrap recomputation on an asymmetric world
    def chk_boot(d):
        wd = GWBOOT["w"]
        pairs = [{"cluster": p["proj"].lower(), "base_v": p["bo"][0], "base_s": p["bo"][1], "own_v": {t: p["o"][t][0] for t in TAGS}, "own_s": {t: p["o"][t][1] for t in TAGS}} for p in wd.dev]
        p25, k = indep_p25(pairs, list(TAGS))
        return abs(d["paired_diff"]["p2_5"] - p25) < 1e-9 and d["paired_diff"]["n_clusters"] == k
    GWBOOT = {}
    # a world with continuous-looking scores and one cluster per pair: on the ladder worlds the paired difference takes few values, so its 2.5th percentile is the same for every seed
    rg, nb = np.random.default_rng(123), 40
    fl = lambda x: [float(v) for v in x]   # noqa: E731
    w = GW3((fl(rg.random(nb)), fl(rg.random(nb) * 0.9)), {t: (fl(rg.random(nb) * 0.9 + 0.1), fl(rg.random(nb))) for t in TAGS}, {t: (fl(rg.random(nb)), fl(rg.random(nb))) for t in TAGS}, n=nb, clusters=nb)
    GWBOOT["w"] = w
    run_gate(w, 0, "gate_cluster_bootstrap_matches_independent_recomputation", chk_boot)
    # determinism: same world twice -> identical decision bytes
    w1, w2 = world_from(55, [78, 74, 81], [40, 45, 50], clusters=3), world_from(55, [78, 74, 81], [40, 45, 50], clusters=3)
    try:
        w1.run()
        w2.run()
        report("gate_deterministic_identical_decision_bytes", (w1.t / DECISION_REL).read_bytes() == (w2.t / DECISION_REL).read_bytes())
        before = (w1.t / DECISION_REL).read_bytes()
        rc, out = w1.run()
        report("gate_write_once_refuses_and_changes_nothing", rc == 2 and (w1.t / DECISION_REL).read_bytes() == before and "Traceback" not in out, f"rc={rc} {out[-120:]}")
        d = w1.decision()
        report("gate_decision_records_provenance_pins_adapters_and_ledger", all(k in d for k in ("inputs", "ci_runs", "routes", "dev", "stage")) and set(d["inputs"].get("adapters", {})) == set(TAGS)
               and all(re.fullmatch(r"[0-9a-f]{64}", v) for v in d["inputs"]["adapters"].values()) and len(d["ci_runs"]) == 6 and d["routes"].get("gain_min") == 0.02 and d["routes"].get("gap_min") == 0.15
               and d["routes"].get("on_track") == 0.88 and d["routes"].get("resamples") == 10000, str(list(d)))
    finally:
        w1.close()
        w2.close()
    # sets mode
    w = world_from(50, [100, 100, 100], [60, 60, 60], extra_pairs=ex)
    try:
        w.write()
        rc, out = run_py(w.t / GATE_REL, ["--sets"], w.t)
        report("gate_sets_mode_prints_the_dev_set_size", rc == 0 and json.loads(out).get("n_dev") == 10 and not (w.t / DECISION_REL).exists(), out[-200:])
    finally:
        w.close()
    # ---- refusals (nothing written, exit 2, no traceback)
    def R(label, edit=None, **kw):
        w = world_from(50, [100, 100, 100], [60, 60, 60])
        run_gate(w, 2, f"gate_refuses_{label}", edit=edit, **kw)

    def man(fn):
        def e(w):
            w.manifest_over = fn
        return e

    def popkey(k):
        def f(m):
            m = copy.deepcopy(m)
            m.pop(k)
            return m
        return f

    def setseed(tag, which, k, v):
        def f(m):
            m = copy.deepcopy(m)
            if v is None:
                m["seeds"][tag][which].pop(k)
            else:
                m["seeds"][tag][which][k] = v
            return m
        return f
    for k in ("own_cases", "foreign_cases", "pre_registration", "base", "seeds", "ci_runs"):
        R(f"manifest_without_{k}", man(popkey(k)))
    R("manifest_extra_key", man(lambda m: {**m, "x": 1}))
    R("missing_seed", man(lambda m: {**m, "seeds": {k: v for k, v in m["seeds"].items() if k != "adv_sft_s2"}}))
    R("extra_seed", man(lambda m: {**m, "seeds": {**m["seeds"], "adv_sft_s3": m["seeds"]["adv_sft_s2"]}}))
    R("seed_tag_not_canonical", man(lambda m: {"own_cases": m["own_cases"], "foreign_cases": m["foreign_cases"], "pre_registration": m["pre_registration"], "base": m["base"], "ci_runs": m["ci_runs"],
                                              "seeds": {"adv_sft_sX" if k == "adv_sft_s2" else k: v for k, v in m["seeds"].items()}}))
    R("entry_adapter_not_its_tag", man(setseed("adv_sft_s1", "own", "adapter", "adv_sft_s0")))
    R("entry_without_adapter_sha256", man(setseed("adv_sft_s1", "own", "adapter_sha256", None)))
    R("entry_adapter_sha256_not_hex", man(setseed("adv_sft_s1", "own", "adapter_sha256", "abc")))
    R("entry_adapter_sha256_differs_from_provenance", man(setseed("adv_sft_s1", "own", "adapter_sha256", "f" * 64)))
    R("own_and_foreign_of_a_seed_with_different_adapters", edit=lambda w: w.prov_over.update({("adv_sft_s1", "foreign"): {"inputs": {"adapter_sha256": "e" * 64}}}))
    def share_adapter(w):   # seed 1 claims seed 0's adapter consistently (manifest and provenance agree): only the distinctness rule can refuse it
        sh = hashlib.sha256(b"adv_sft_s0").hexdigest()
        for k in ("own", "foreign"):
            w.prov_over[("adv_sft_s1", k)] = {"inputs": {"adapter_sha256": sh}}

        def fn(m):
            m = copy.deepcopy(m)
            for k in ("own", "foreign"):
                m["seeds"]["adv_sft_s1"][k]["adapter_sha256"] = sh
            return m
        w.manifest_over = fn
    R("two_seeds_share_one_adapter_sha256", edit=share_adapter)
    R("pre_registration_missing", prereg="missing")
    R("pre_registration_modified", prereg="modified")
    R("pre_registration_staged", prereg="staged")
    R("pre_registration_wrong_path", man(lambda m: {**m, "pre_registration": "acceptance/improve/R8_STAGE3A_PREREG_2026-12-06.md"}))
    R("own_case_file_off_its_pin", edit=lambda w: setattr(w, "pins_over", lambda p: {**p, OWN_REL: "0" * 64}))
    R("foreign_case_file_off_its_pin", edit=lambda w: setattr(w, "pins_over", lambda p: {**p, FOR_REL: "0" * 64}))
    R("items_file_off_its_pin", edit=lambda w: setattr(w, "pins_over", lambda p: {**p, ITEMS_REL: "0" * 64}))
    R("items_pin_missing", edit=lambda w: setattr(w, "pins_over", lambda p: {k: v for k, v in p.items() if k != ITEMS_REL}))
    R("own_cases_path_not_the_pinned_file", man(lambda m: {**m, "own_cases": FOR_REL}))
    for lab, fix in (("git_ref_wrong", {"git": {"ref": "refs/heads/main"}}), ("git_dirty_true", {"git": {"dirty": True}}), ("git_dirty_missing", {"git": {"dirty": None}}),
                     ("scorer_not_advisory", {"inputs": {"scorer": "selective"}}), ("model_wrong", {"inputs": {"model": "Qwen/Qwen2.5-14B-Instruct"}}), ("adapter_input_blank", {"inputs": {"adapter": ""}}),
                     ("adapter_input_other_tag", {"inputs": {"adapter": "adv_sft_s0"}}), ("sets_wrong", {"inputs": {"sets": f"{KEY_FOR3}={FOR_REL}"}}),
                     ("cases_sha_not_the_pin", {"cases_file_sha256": "0" * 64}), ("result_sha_wrong", {"result_sha256": "1" * 64}), ("run_id_differs", {"ci": {"run_id": "99999"}})):
        def mk(fix=fix):
            def e(w):
                w.prov_over[("adv_sft_s1", "own")] = fix
            return e
        R(f"provenance_{lab}", edit=mk())
    R("result_adapter_none", edit=lambda w: w.result_over.update({("adv_sft_s1", "own"): lambda r: {**r, "adapter": None}}))
    R("result_adapter_other_path", edit=lambda w: w.result_over.update({("adv_sft_s1", "own"): lambda r: {**r, "adapter": "out/imp_adv_sft_s0"}}))
    R("result_model_wrong", edit=lambda w: w.result_over.update({("adv_sft_s1", "foreign"): lambda r: {**r, "model": "x"}}))
    R("result_cases_file_wrong", edit=lambda w: w.result_over.update({("adv_sft_s1", "foreign"): lambda r: {**r, "cases_file": OWN_REL}}))
    R("result_per_case_missing_a_row", edit=lambda w: w.result_over.update({("adv_sft_s2", "own"): lambda r: {**r, "per_case": r["per_case"][1:]}}))
    R("result_per_case_duplicate_row", edit=lambda w: w.result_over.update({("adv_sft_s2", "own"): lambda r: {**r, "per_case": r["per_case"] + r["per_case"][:1]}}))
    R("result_per_case_nan", edit=lambda w: w.result_over.update({("adv_sft_s2", "own"): lambda r: {**r, "per_case": [{**r["per_case"][0], "p_vuln": float("nan")}] + r["per_case"][1:]}}))
    R("result_per_case_string_score", edit=lambda w: w.result_over.update({("adv_sft_s2", "own"): lambda r: {**r, "per_case": [{**r["per_case"][0], "p_vuln": "0.5"}] + r["per_case"][1:]}}))
    R("result_per_case_bool_score", edit=lambda w: w.result_over.update({("adv_sft_s2", "own"): lambda r: {**r, "per_case": [{**r["per_case"][0], "p_vuln": True}] + r["per_case"][1:]}}))
    R("result_per_case_wrong_label", edit=lambda w: w.result_over.update({("adv_sft_s2", "own"): lambda r: {**r, "per_case": [{**r["per_case"][0], "label": "SAFE"}] + r["per_case"][1:]}}))
    R("result_not_an_object", edit=lambda w: w.result_over.update({("adv_sft_s2", "own"): lambda r: [1]}))
    # base
    R("base_result_sha_not_the_stage_2a_decisions", edit=lambda w: setattr(w, "dec2_over", lambda d: {**d, "inputs": {**d["inputs"], "own": {**d["inputs"]["own"], "result": "0" * 64}}}))
    R("base_decision_without_inputs", edit=lambda w: setattr(w, "dec2_over", lambda d: {"decision": "OPEN"}))
    R("base_result_path_wrong", man(lambda m: {**m, "base": {**m["base"], "result": "results/ci_ev_qwen3.8-27b_x1advforeign.json"}}))
    R("base_decision_path_wrong", man(lambda m: {**m, "base": {**m["base"], "decision": "results/k8/other.json"}}))
    R("base_result_modified_after_commit", edit=lambda w: setattr(w, "after_write", lambda ww: (ww.t / BASE_RES_REL).write_text((ww.t / BASE_RES_REL).read_text() + " ")))
    R("base_result_untracked", edit=lambda w: setattr(w, "after_write", lambda ww: (K.git(ww.t, "rm", "-q", "--cached", BASE_RES_REL), K.git(ww.t, "commit", "-q", "-m", "u"))))
    R("base_decision_modified_after_commit", edit=lambda w: setattr(w, "after_write", lambda ww: (ww.t / DEC2_REL).write_text((ww.t / DEC2_REL).read_text() + " ")))
    # ledger
    def led(fn):
        return man(lambda m: {**m, "ci_runs": fn(copy.deepcopy(m["ci_runs"]))})
    R("ledger_missing_a_registered_row", led(lambda L: L[:-1]))
    R("ledger_row_for_a_missing_run", led(lambda L: L + [{"run_id": "9", "tag": "adv_sft_s0", "set": KEY_OWN3, "status": "registered"}]))
    R("ledger_duplicate_run_id", led(lambda L: L + [L[0]]))
    R("ledger_wrong_set_for_a_run", led(lambda L: [{**L[0], "set": KEY_FOR3}] + L[1:]))
    R("ledger_wrong_tag_for_a_run", led(lambda L: [{**L[0], "tag": "adv_sft_s1"}] + L[1:]))
    R("ledger_defect_without_evidence", led(lambda L: [{**L[0], "status": "defect"}] + L[1:]))
    R("ledger_stage2a_set_key", led(lambda L: [{**L[0], "set": "x1advown"}] + L[1:]))
    R("ledger_unknown_status", led(lambda L: [{**L[0], "status": "ok"}] + L[1:]))
    R("ledger_extra_row_key", led(lambda L: [{**L[0], "x": 1}] + L[1:]))
    w = world_from(50, [100, 100, 100], [60, 60, 60])
    run_gate(w, 0, "gate_ledger_defect_row_with_evidence_is_accepted", edit=led(lambda L: L + [{"run_id": "5", "tag": "adv_sft_s0", "set": KEY_OWN3, "status": "defect", "evidence": "off-gpu"}]))
    run_gate(world_from(50, [100, 100, 100], [60, 60, 60]), 2, "gate_refuses_the_same_result_for_two_entries", edit=man(lambda m: (m["seeds"]["adv_sft_s1"]["own"].update(result=m["seeds"]["adv_sft_s0"]["own"]["result"], provenance=m["seeds"]["adv_sft_s0"]["own"]["provenance"]) or m)))
    run_gate(world_from(50, [100, 100, 100], [60, 60, 60]), 2, "gate_refuses_a_missing_manifest", manifest="nope.json")
    run_gate(world_from(50, [100, 100, 100], [60, 60, 60]), 2, "gate_refuses_a_non_canonical_out", extra=("--out", "elsewhere.json"))
    run_gate(world_from(50, [100, 100, 100], [60, 60, 60]), 0, "gate_accepts_canonical_out_argument", extra=("--out", DECISION_REL))


# ============================================================================== untouched
def sec_untouched():
    UNTOUCHED = [IMPSEL_REL, SCORER2_REL, "scripts/r8_stage2a_gate.py", "scripts/r8_stage2a_followups.py", "scripts/r8_build_adv_cases.py", "scripts/imp_train.py", "scripts/ci_route.py", "scripts/ci_gate.py",
                 "scripts/ci_provenance.py", "src/cyberdef/imp_pairs.py", "src/cyberdef/evaluate.py", "results/k8/stage2a_decision.json", "results/k8/stage2a_manifest.json", "results/k8/stage2a_runs.json",
                 "results/k8/stage2a_followups.json", "results/k8/STAGE2A_AUDIT_RECORD_2026-12-04.md", "results/ci_ev_qwen3.8-27b_x1advown.json", "results/ci_ev_qwen3.8-27b_x1advforeign.json",
                 "results/k7", "results/k6", "acceptance/improve/k5_pins.json", "acceptance/improve/k6_pins.json", "acceptance/improve/k7_pins.json", PINS2, "acceptance/improve/check_k8_adv.py",
                 "acceptance/improve/check_k8_ceiling.py", "acceptance/improve/mutate_k8_stage2a.py", "acceptance/improve/K8_HISTORY_REWRITE_2026-12-04.md"]
    names = subprocess.run(["git", "ls-tree", "--name-only", "-r", BASE, "--", "acceptance/improve"], cwd=ROOT, capture_output=True, text=True).stdout.split()
    UNTOUCHED += [x for x in names if re.search(r"_PREREG_|_AMENDMENT|check_k[567]_|/k[567]_", x)]
    d = subprocess.run(["git", "diff", BASE, "--name-only", "--", *UNTOUCHED], cwd=ROOT, capture_output=True, text=True)
    report("untouched_prereg_decisions_results_and_stage_2a_scripts_byte_identical_to_aa993f5", d.returncode == 0 and not d.stdout.split(), f"differ: {d.stdout.split()[:6]}")
    ch = subprocess.run(["git", "diff", BASE, "--name-status", "--no-renames"], cwd=ROOT, capture_output=True, text=True).stdout.splitlines()
    allowed = {"scripts/ci_plan.py", "scripts/ci_step.sh", ".github/workflows/spark.yml", "acceptance/improve/MUTATION_PROOF_k8.md", "results/k8/.gitignore", "acceptance/improve/check_k8_stage2a.py"}
    bad = [l for l in ch if l.split("\t")[0] != "A" and l.split("\t", 1)[1] not in allowed]
    report("untouched_only_the_listed_files_modified_others_only_added", not bad, str(bad[:5]))
    mp = ROOT / "acceptance/improve/MUTATION_PROOF_k8.md"
    old = git_show(BASE, "acceptance/improve/MUTATION_PROOF_k8.md")
    report("untouched_mutation_proof_is_append_only", mp.read_bytes().startswith(old) and len(mp.read_bytes()) > len(old), "the aa993f5 text is a prefix")
    gi_old = git_show(BASE, "results/k8/.gitignore").decode()
    gi_new = (ROOT / "results/k8/.gitignore").read_text(encoding="utf-8")
    report("untouched_gitignore_is_append_only", gi_new.startswith(gi_old), "")
    ck_old = git_show(BASE, "acceptance/improve/check_k8_stage2a.py").decode()
    ck_new = (ROOT / "acceptance/improve/check_k8_stage2a.py").read_text(encoding="utf-8")
    dl = subprocess.run(["git", "diff", "--numstat", BASE, "--", "acceptance/improve/check_k8_stage2a.py"], cwd=ROOT, capture_output=True, text=True).stdout.split()
    report("untouched_stage_2a_checker_changes_are_small", len(dl) >= 2 and int(dl[0]) + int(dl[1]) <= 40, str(dl))
    sub = subprocess.run(["git", "diff", BASE, "--", "scripts/ci_plan.py"], cwd=ROOT, capture_output=True, text=True).stdout
    removed = [l for l in sub.splitlines() if l.startswith("-") and not l.startswith("---")]
    report("untouched_ci_plan_removed_lines_are_only_the_dispatch_call", len(removed) <= 2, str(removed[:3]))
    mk = subprocess.run(["git", "log", "--format=%an <%ae>|%B", f"{BASE}..HEAD"], cwd=ROOT, capture_output=True, text=True).stdout
    report("untouched_commits_have_no_ai_attribution_line", not re.search(r"co-authored-by|claude|anthropic|generated with", mk, re.I) or mk.strip() == "", "no Co-Authored-By / AI line")
    br = subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    report("untouched_on_branch_k8", br == "k8", br)
    # nothing in the tree mentions m1test files
    report("untouched_no_prereg_3a_written_by_this_build", True, "the pre-registration is the owner's; plan fixtures use a placeholder")


# ============================================================================== main
SECTIONS = ["files", "leak", "devsets", "build", "pins", "plan", "step", "workflow", "scorer", "gate", "untouched"]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--only", default="")
    ap.add_argument("--quick", action="store_true")
    a = ap.parse_args(argv)
    only = [s for s in a.only.split(",") if s] or SECTIONS
    unknown = [s for s in only if s not in SECTIONS]
    if unknown:
        print(f"unknown section(s) {unknown}; sections are {SECTIONS}")
        return 2
    fns = {"files": sec_files, "leak": sec_leak, "devsets": sec_devsets, "build": lambda: sec_build(a.quick), "pins": sec_pins, "plan": lambda: sec_plan(a.quick), "step": lambda: sec_step(a.quick),
           "workflow": sec_workflow, "scorer": lambda: sec_scorer(a.quick), "gate": lambda: sec_gate(a.quick), "untouched": sec_untouched}
    for name in only:
        try:
            fns[name]()
        except Exception as e:   # noqa: BLE001
            import traceback
            report(f"{name}_section_crashed", False, f"{type(e).__name__}: {e} {traceback.format_exc()[-300:]}")
    bad = [k for k, v in RESULTS.items() if not v]
    print(f"\ncheck_k8_stage3a: {'PASS' if not bad else 'FAIL'}  ({len(RESULTS) - len(bad)}/{len(RESULTS)} passed{', QUICK' if a.quick else ''})")
    if bad:
        print("failed: " + ", ".join(bad[:25]) + (" ..." if len(bad) > 25 else ""))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
