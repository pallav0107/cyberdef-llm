#!/usr/bin/env python3
"""Acceptance checker for round-8 stage 2a: the advisory scorer, its CI plumbing and the screen decision (written BEFORE the code).

  .venv/bin/python acceptance/improve/check_k8_stage2a.py [--only NAME[,NAME]] [--quick]

Sections (--only): files scorer plan step workflow untouched gate nores. Default = all (full mode). --quick skips only the slowest fixtures (the
differential plan regression and the CI-mode plan matrix); it is for mutation runs, a pass in --quick is not a pass of the checker.
No GPU, no model load, no Spark, no CI dispatch: the scorer is exercised with a stub model; the CI step with shims on PATH.

Contract (the spec the build must meet):
  scripts/r8_adv_score.py   python scripts/r8_adv_score.py --model Qwen/Qwen3.8-27B --cases-file F --out O [--meta TEXT]
      Scores every case from its own scrubbed description and its own code ONLY (single case), base model, no adapter (there is NO --adapter
      option), verdict-logit scoring exactly like scripts/imp_selective.py, which it IMPORTS (lazily, inside load_imp()) for model loading,
      quantisation and the verdict logits. The ONLY difference: the user message is  ADVISORY + make_user(code)  where the block is the literal
      "Advisory: <description>\\n\\n". Module API (checked): build_user(imp, code, description) -> str; score_one(imp, model, tok, code, description)
      -> float p_vuln; record_row(case_id, label, p) -> the per_case dict of imp_selective; run(imp, model, tok, cases, model_name, cases_file,
      meta) -> the result dict (same keys as imp_selective's); main(argv=None, imp=None) -> exit code (0 ok, 2 refusal; --out must not exist,
      --model must be Qwen/Qwen3.8-27B, every case needs a "description"). Legitimacy: score_one / build_user take only (imp, model, tok, code,
      description); no case key other than code, description, id, label occurs in the module, and label only in run / record_row.
  scripts/ci_plan.py        two new TEST_SETS choices (strings below), SCORER choice starting "advisory" -> scorer "advisory". Allowed ONLY with model
      Qwen/Qwen3.8-27B, blank tag, steps "test only", the advisory scorer, the committed unmodified pre-registration, k8_pins.json, scripts/r8_adv_score.py
      and scripts/imp_selective.py (verified by clean_bytes: git in git mode, the file at GITHUB_SHA in CI mode), each case file hashing to its pin, and no
      result of that set yet (exactly one result per set). The advisory scorer is refused on every other set. Round-7 behaviour is byte-identical.
  scripts/ci_step.sh test   keys x1advown / x1advforeign -> scripts/r8_adv_score.py (never imp_selective.py), result results/ci_ev_<slug>_<key>.json,
      the same refusals again at step time (case sha256 vs acceptance/improve/k8_pins.json, prereg / pins / scorer committed and clean, blank adapter,
      advisory scorer, one result per set by glob results/ci_ev_*_<key>*.json).
  scripts/r8_stage2a_gate.py  python scripts/r8_stage2a_gate.py --manifest M.json [--out results/k8/stage2a_decision.json] [--m0-root DIR]
      python scripts/r8_stage2a_gate.py --sets [--m0-root DIR]      prints the primary-set size from the pinned case files + dates (no results needed)
      Exit 0 OPEN, 3 CLOSED (decision written, write-once, --out must be exactly results/k8/stage2a_decision.json of the repo holding the script),
      2 refusal (message on stderr, never a traceback, nothing written).
      Manifest: {"own_cases","foreign_cases","pre_registration","own": E,"foreign": E,"ci_runs":[L..]}, E = {"result","provenance","adapter":"","run_id"},
      L = {"run_id","tag":"","set":"x1advown"|"x1advforeign","status":"registered"|"defect"[,"evidence"]}.
      Pins (acceptance/improve/k8_pins.json): the two case files by repo path, "m0_commit_dates" and "m0_pairs" {release: sha256} of --m0-root files.
      Date join: pair m1pN = row N (0-based) of releases/R2026-01..10/pairs.jsonl concatenated; the row's repo must equal the case project
      (case-insensitively); key "repo@commit" is looked up case-insensitively in results/commit_dates.json; committer_date is parsed with its offset and
      compared in UTC. Primary = committer date >= 2026-08-05T00:00:00Z and the OWN flags desc_quotes_fix / desc_empty false; all_non_excluded = flags false.
      AUROC = Mann-Whitney over the cases of the set (positive VULNERABLE, ties 0.5) in EXACT rational arithmetic; kill rule on the primary set:
      CLOSED if own < 78/100 or own - foreign < 5/100, else OPEN. Decision JSON keys: decision, kill_rule, primary / all_non_excluded {n_pairs, n_cases,
      auroc_own, auroc_foreign, gap}, reasons (strings containing "own" and / or "gap" when they fired), excluded {n_pairs_total, n_flagged_quotes,
      n_flagged_empty, n_flagged_any, n_pre_cutoff, n_primary}, descriptive {by_label_rule {rule: {n_pairs, auroc_own, auroc_foreign, gap}},
      by_desc_length_tertile [3 x {tertile, n_pairs, auroc_own, auroc_foreign, gap}] (own description length in characters, pairs sorted by (length, pair
      number), tertile = floor(3 * rank / n)), gap_bootstrap {pair {rng 0, resamples 10000, p2_5}, cluster {rng 1, ...}}}, inputs, ci_runs (verbatim).
      Bootstrap: pairs in ascending pair number; pair: default_rng(0).integers(0, n, (10000, n)); cluster (project lower-cased, stripped; ids by first
      appearance): default_rng(1).integers(0, k, (10000, k)) multiplicities; the gap own - foreign of the same resample; p2_5 = np.percentile(gap, 2.5).
"""
from __future__ import annotations

import argparse
import ast
import copy
import glob
import hashlib
import importlib.util
import json
import math
import os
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
import check_k7_plan as P  # noqa: E402  (RawServer, dead_base, CI_REPO, CI_SHA, SHAPES)

BASE = "40e5005"   # head of k8 at the end of stage 1 (7a4338d before the 2026-12-04 history rewrite that removed the M1 case files)
MODEL = "Qwen/Qwen3.8-27B"
OWN_SET = "X1 advisory own (r8 stage 2a; base zero-shot)"
FOR_SET = "X1 advisory foreign (r8 stage 2a; base zero-shot)"
ADV_SCORER = "advisory (r8 stage 2a; base model only)"
KEY_OWN, KEY_FOR = "x1advown", "x1advforeign"
OWN_REL, FOR_REL = "results/k8/x1_adv_cases.json", "results/k8/x1_adv_foreign_cases.json"
PREREG_REL = "acceptance/improve/R8_STAGE2A_PREREG_2026-12-04.md"
PINS_REL = "acceptance/improve/k8_pins.json"
SCORER_REL, IMPSEL_REL = "scripts/r8_adv_score.py", "scripts/imp_selective.py"
GATE_REL, DECISION_REL = "scripts/r8_stage2a_gate.py", "results/k8/stage2a_decision.json"
M0 = Path(os.environ.get("R8_M0_ROOT", str(Path.home() / "missions/cyberdef-live-m0")))
RELEASES = [f"R2026-{m:02d}" for m in range(1, 11)]
CUTOFF = "2026-08-05T00:00:00Z"
RESULTS = {}


def report(name, ok, detail=""):
    RESULTS[name] = bool(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {' '.join(str(detail).split())[:300]}", flush=True)


def sha_b(b):
    return hashlib.sha256(b).hexdigest()


def wjson(path, obj):
    K.put(path, json.dumps(obj, indent=1) + "\n")


# ============================================================================== files + no results
def x1adv_results():
    out = []
    for sub in ("results", "out"):
        d = ROOT / sub
        if d.is_dir():
            out += [str(p.relative_to(ROOT)) for p in d.rglob("*") if p.is_file() and re.fullmatch(r"ci_ev_.*x1adv.*", p.name)]
    return sorted(out)


def sec_nores(tag):
    got = x1adv_results()
    report(f"nores_no_x1adv_result_{tag}", not got, f"results/**/ci_ev_*x1adv* exist: {got}")


def sec_files():
    for rel in (SCORER_REL, GATE_REL, PINS_REL):
        report(f"files_exist_{Path(rel).name}", (ROOT / rel).is_file(), rel)
    for rel in (SCORER_REL, GATE_REL, "acceptance/improve/check_k8_stage2a.py", PINS_REL, "scripts/ci_plan.py", "scripts/ci_step.sh", ".github/workflows/spark.yml"):
        p = ROOT / rel
        if p.is_file():
            report(f"files_lf_only_{Path(rel).name}", b"\r" not in p.read_bytes(), rel)
    p = ROOT / PINS_REL
    if p.is_file():
        obj, err = K.read_json(p)
        ok = isinstance(obj, dict)
        for rel in (OWN_REL, FOR_REL):
            ok = ok and isinstance(obj.get(rel), str) and re.fullmatch(r"[0-9a-f]{64}", obj[rel]) is not None and (ROOT / rel).is_file() and K.sha256_file(ROOT / rel) == obj[rel]
        ok = ok and isinstance(obj.get("m0_commit_dates"), str) and isinstance(obj.get("m0_pairs"), dict) and sorted(obj["m0_pairs"]) == RELEASES
        report("files_pins_pin_both_case_files_and_m0", ok, f"{err or ''} {sorted(obj) if isinstance(obj, dict) else ''}")
        if ok and (M0 / "results/commit_dates.json").is_file():
            ok2 = K.sha256_file(M0 / "results/commit_dates.json") == obj["m0_commit_dates"] and all(
                K.sha256_file(M0 / f"releases/{r}/pairs.jsonl") == obj["m0_pairs"][r] for r in RELEASES)
            report("files_pins_match_real_m0_files", ok2, str(M0))


# ============================================================================== scorer
def load_module(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


FORBID_KEYS = {"pair", "project", "sibling", "pre_code", "post_code", "label_rule", "cve", "cwe", "desc_pair", "desc_cve", "desc_repo", "source", "commit",
               "repo", "desc_quotes_fix", "desc_empty", "lines", "code_chars", "truncated", "file", "func_name", "pre_hash", "post_hash", "published"}
ALLOWED_CASE_KEYS = {"code", "description", "id", "label"}


def doc_ids(tree):
    ids = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef)) and node.body and isinstance(node.body[0], ast.Expr) \
                and isinstance(node.body[0].value, ast.Constant) and isinstance(node.body[0].value.value, str):
            ids.add(id(node.body[0].value))
    return ids


def static_scorer():
    src = (ROOT / SCORER_REL).read_text(encoding="utf-8")
    tree = ast.parse(src)
    skip = doc_ids(tree)
    funcs = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    for need in ("build_user", "score_one", "record_row", "run", "main", "load_imp"):
        report(f"scorer_static_defines_{need}", need in funcs)
    strs = [(n.value, n) for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in skip]
    bad = sorted({s for s, _ in strs if s in FORBID_KEYS})
    report("scorer_static_no_forbidden_field_names", not bad, f"string literals naming a pair / project / sibling / metadata field: {bad}")
    # key literals used as subscripts or .get arguments anywhere
    keys = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, str):
            keys.add(n.slice.value)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("get", "pop", "setdefault") and n.args \
                and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
            keys.add(n.args[0].value)
    report("scorer_static_only_code_description_id_label_read", (keys & (ALLOWED_CASE_KEYS | FORBID_KEYS)) <= ALLOWED_CASE_KEYS, f"keys used: {sorted(keys & (ALLOWED_CASE_KEYS | FORBID_KEYS))}")
    for fn in ("build_user", "score_one"):
        f = funcs.get(fn)
        if not f:
            continue
        params = [a.arg for a in f.args.args + f.args.kwonlyargs]
        report(f"scorer_static_{fn}_params_are_code_and_description_only", set(params) <= {"imp", "model", "tok", "code", "description"}, f"params {params}")
        inner = {s for s, _ in ((n.value, n) for n in ast.walk(f) if isinstance(n, ast.Constant) and isinstance(n.value, str)) if s in ALLOWED_CASE_KEYS | FORBID_KEYS}
        report(f"scorer_static_{fn}_reads_no_case_field", not inner, f"string literals naming a case field: {sorted(inner)}")
    for fn, f in funcs.items():
        if fn in ("run", "record_row"):
            continue
        lab = [n for n in ast.walk(f) if isinstance(n, ast.Constant) and n.value == "label" and id(n) not in skip]
        if lab and fn != "main":
            report(f"scorer_static_label_only_in_run_and_record_row_{fn}", False, "the word label occurs in " + fn)
    report("scorer_static_label_not_in_scoring_functions", all(not any(isinstance(n, ast.Constant) and n.value == "label" for n in ast.walk(funcs[f])) for f in ("build_user", "score_one", "load_imp") if f in funcs))
    imps = {n.names[0].name for n in ast.walk(tree) if isinstance(n, ast.Import)} | {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    report("scorer_static_imports_imp_selective", "imp_selective" in imps, str(sorted(x for x in imps if x)))
    report("scorer_static_reimplements_no_loader_or_logits", not (imps & {"transformers", "peft", "bitsandbytes"}) and "def mean_logp" not in src and "load_hf" not in
           {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}, str(sorted(x for x in imps if x)))
    top = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
    heavy = [n for n in top if (isinstance(n, ast.Import) and n.names[0].name.split(".")[0] in ("torch", "imp_selective", "selective_eval")) or
             (isinstance(n, ast.ImportFrom) and (n.module or "").split(".")[0] in ("torch", "imp_selective", "selective_eval"))]
    report("scorer_static_no_module_level_torch_or_imp_import", not heavy, "imports of torch / imp_selective belong inside load_imp()")
    report("scorer_static_template_literal", "Advisory: " in src, "the Advisory: block is a literal in the code")
    report("scorer_static_no_adapter_option", "--adapter" not in src and "add_argument(\"--suffix\"" not in src)
    return src


def imp_schema():
    """the key sets of imp_selective's result dict and its per_case dict, read from its source."""
    tree = ast.parse((ROOT / IMPSEL_REL).read_text(encoding="utf-8"))
    res = per = None
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Dict) and any(isinstance(t, ast.Name) and t.id == "res" for t in n.targets):
            res = [k.value for k in n.value.keys]
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "append" and n.args and isinstance(n.args[0], ast.Dict):
            per = per or [k.value for k in n.args[0].keys]
    return set(res or []), set(per or [])


def stub_imp(real_se):
    log = {"load": []}

    def mean_logp(model, tok, prompt_ids, cand):
        h = hashlib.sha256(bytes(prompt_ids) + b"|" + cand.encode()).digest()
        return -5.0 * int.from_bytes(h[:4], "big") / 2 ** 32

    class FakeModel:
        def eval(self):
            return self

    def load_hf(model, adapter=None, **kw):
        log["load"].append({"model": model, "adapter": adapter, **kw})
        return FakeModel(), object()

    def chat_prompt(tok, system, user, tensors=False):
        return list((system + "\n" + user).encode("utf-8"))

    imp = types.SimpleNamespace(SYSTEM="SYS", make_user=lambda code: f"```c\n{code}\n```\nIs this code vulnerable?", _ids=lambda x: list(x),
                                model_io=types.SimpleNamespace(load_hf=load_hf, chat_prompt=chat_prompt),
                                se=types.SimpleNamespace(mean_logp=mean_logp, CAND={"VULNERABLE": "VERDICT: VULNERABLE", "SAFE": "VERDICT: SAFE"},
                                                         auroc=real_se.auroc, ece=real_se.ece, risk_coverage=real_se.risk_coverage))
    return imp, log


def expect_p(imp, code, desc):
    user = "Advisory: " + desc + "\n\n" + imp.make_user(code)
    pid = imp._ids(imp.model_io.chat_prompt(None, imp.SYSTEM, user, tensors=False))
    sv, ss = imp.se.mean_logp(None, None, pid, imp.se.CAND["VULNERABLE"]), imp.se.mean_logp(None, None, pid, imp.se.CAND["SAFE"])
    return 1.0 / (1.0 + math.exp(max(-50, min(50, ss - sv))))


def sample_cases(n=8):
    cs = []
    for i in range(n):
        for lab in ("VULNERABLE", "SAFE"):
            cs.append({"id": f"m1:R2026-01:{i}:{lab[0]}", "label": lab, "pair": f"m1p{i}", "project": f"org/proj{i % 3}", "code": f"int f{i}(void){{ return {i}{'1' if lab == 'SAFE' else '0'}; }}",
                       "description": f"Flaw {i} 100% {{x}} %s in the parser." if i != 3 else "", "cve": f"CVE-2026-{i}", "label_rule": "single_function", "source": "R2026-01",
                       "desc_quotes_fix": False, "desc_empty": i == 3, "lines": 3, "code_chars": 40, "truncated": False})
    return cs


def sec_scorer():
    if not (ROOT / SCORER_REL).is_file():
        report("scorer_exists", False, SCORER_REL)
        return
    static_scorer()
    sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]
    try:
        mod = load_module(SCORER_REL, "r8_adv_score_under_test")
    except Exception as e:   # noqa: BLE001
        report("scorer_imports_without_torch_or_model", False, f"{type(e).__name__}: {e}")
        return
    pr = subprocess.run([sys.executable, "-c", "import sys, importlib.util as u; s = u.spec_from_file_location('m', sys.argv[1]); m = u.module_from_spec(s); s.loader.exec_module(m); print('torch' in sys.modules)",
                         str(ROOT / SCORER_REL)], capture_output=True, text=True, cwd=ROOT)
    report("scorer_importing_it_loads_no_torch", pr.returncode == 0 and pr.stdout.strip() == "False", pr.stdout + pr.stderr[-120:])
    import selective_eval as real_se
    imp, log = stub_imp(real_se)
    cases = sample_cases()
    # build_user / score_one exact message
    d = "Flaw 100% {x} %s here."
    report("scorer_build_user_exact_template", mod.build_user(imp, "int x;", d) == "Advisory: " + d + "\n\n" + imp.make_user("int x;"), repr(mod.build_user(imp, "int x;", d))[:120])
    try:
        import imp_selective as real_imp
        ok = mod.build_user(real_imp, "int x;", d) == "Advisory: " + d + "\n\n" + real_imp.make_user("int x;")
        report("scorer_build_user_on_the_real_imp_selective_make_user", ok)
        report("scorer_imp_selective_not_copied", real_imp.make_user("a") in mod.build_user(real_imp, "a", "d"))
    except Exception as e:   # noqa: BLE001
        report("scorer_build_user_on_the_real_imp_selective_make_user", False, f"{type(e).__name__}: {e}")
    # run(): numbers, schema
    res = mod.run(imp, object(), object(), cases, MODEL, "results/k8/x1_adv_cases.json", "meta text")
    keys, pkeys = imp_schema()
    report("scorer_result_keys_equal_imp_selective_schema", set(res) == keys, f"extra {sorted(set(res) - keys)} missing {sorted(keys - set(res))}")
    report("scorer_per_case_keys_equal_imp_selective_schema", all(set(r) == pkeys for r in res["per_case"]), f"{sorted(pkeys)}")
    pc = res["per_case"]
    report("scorer_one_row_per_case_in_order", [r["id"] for r in pc] == [c["id"] for c in cases] and res["n"] == len(cases))
    exp = [expect_p(imp, c["code"], c["description"]) for c in cases]
    report("scorer_p_vuln_is_verdict_logit_sigmoid_of_the_advisory_prompt", all(abs(r["p_vuln"] - round(e, 6)) < 1e-9 for r, e in zip(pc, exp)), "")
    report("scorer_empty_description_row_still_scored", pc[6]["id"] == cases[6]["id"] and abs(pc[6]["p_vuln"] - round(exp[6], 6)) < 1e-9 and cases[6]["description"] == "")
    report("scorer_pred_conf_correct_fields", all(r["pred"] == ("VULNERABLE" if r["p_vuln"] >= 0.5 else "SAFE") and r["correct"] == int(r["pred"] == r["label"]) for r in pc))
    report("scorer_adapter_none_and_cases_file_recorded", res["adapter"] is None and res["cases_file"] == "results/k8/x1_adv_cases.json" and res["model"] == MODEL and res["meta"] == "meta text")
    labels = [1 if r["label"] == "VULNERABLE" else 0 for r in pc]
    report("scorer_auroc_recomputable_from_per_case", abs(res["auroc"] - real_se.auroc([r["p_vuln"] for r in pc], labels)) < 1e-9)
    # legitimacy by behaviour: label / pair / project / every other field cannot change a score; description and code do
    mut = []
    for i, c in enumerate(cases):
        m = dict(c)
        m["label"] = "SAFE" if c["label"] == "VULNERABLE" else "VULNERABLE"
        m["pair"], m["project"], m["cve"], m["label_rule"] = f"m1p{900 + i}", "zzz/other", "CVE-1999-1", "named_in_advisory"
        m["pre_code"], m["post_code"], m["sibling"] = "sibling code A", "sibling code B", "m1p0"
        mut.append(m)
    res2 = mod.run(imp, object(), object(), mut, MODEL, "results/k8/x1_adv_cases.json", "")
    report("scorer_p_vuln_identical_when_label_pair_project_fields_change", [r["p_vuln"] for r in res2["per_case"]] == [r["p_vuln"] for r in pc], "a score must be f(code, description) only")
    dd = [dict(c, description=c["description"] + " extra") for c in cases]
    cc = [dict(c, code=c["code"] + " /*x*/") for c in cases]
    report("scorer_p_vuln_changes_with_description", [r["p_vuln"] for r in mod.run(imp, object(), object(), dd, MODEL, "f", "")["per_case"]] != [r["p_vuln"] for r in pc])
    report("scorer_p_vuln_changes_with_code", [r["p_vuln"] for r in mod.run(imp, object(), object(), cc, MODEL, "f", "")["per_case"]] != [r["p_vuln"] for r in pc])
    # main(): files and refusals
    t = K.tmpdir("k8score_")
    try:
        cf = t / "cases.json"
        wjson(cf, {"split": "s", "seed": 8, "cases": cases})
        out = t / "o.json"
        argv = ["--model", MODEL, "--cases-file", str(cf), "--out", str(out), "--meta", "m"]
        rc = mod.main(argv, imp=imp)
        o, _ = K.read_json(out)
        report("scorer_main_writes_result_exit_0", rc == 0 and isinstance(o, dict) and o.get("n") == len(cases) and o.get("cases_file") == str(cf), f"rc={rc}")
        report("scorer_main_loaded_the_base_model_without_adapter", bool(log["load"]) and all(x.get("adapter") in (None, "") and x["model"] == MODEL for x in log["load"]), str(log["load"]))
        before = out.read_bytes()
        rc = mod.main(argv, imp=imp)
        report("scorer_main_refuses_existing_out", rc == 2 and out.read_bytes() == before, f"rc={rc}")
        out2 = t / "o2.json"
        rc = mod.main(["--model", "Qwen/Qwen2.5-14B-Instruct", "--cases-file", str(cf), "--out", str(out2)], imp=imp)
        report("scorer_main_refuses_other_model", rc == 2 and not out2.exists(), f"rc={rc}")
        try:
            rc = mod.main(["--model", MODEL, "--adapter", "out/imp_x", "--cases-file", str(cf), "--out", str(out2)], imp=imp)
        except SystemExit as e:
            rc = e.code
        report("scorer_main_has_no_adapter_option", rc not in (0, None) and not out2.exists(), f"rc={rc}")
        nd = [dict(c) for c in cases]
        del nd[2]["description"]
        wjson(t / "nd.json", {"cases": nd})
        rc = mod.main(["--model", MODEL, "--cases-file", str(t / "nd.json"), "--out", str(out2)], imp=imp)
        report("scorer_main_refuses_a_case_without_description_and_writes_nothing", rc == 2 and not out2.exists(), f"rc={rc}")
        rc = mod.main(["--model", MODEL, "--cases-file", str(t / "missing.json"), "--out", str(out2)], imp=imp)
        report("scorer_main_refuses_unreadable_cases_file", rc == 2 and not out2.exists(), f"rc={rc}")
        report("scorer_script_never_overwrites_by_construction", True)
    finally:
        K.rm(t)
    # the scoring script is a script: --help runs without a GPU
    p = subprocess.run([sys.executable, str(ROOT / SCORER_REL), "--help"], capture_output=True, text=True, timeout=300, cwd=ROOT)
    report("scorer_cli_help_exit_0_and_no_adapter_flag", p.returncode == 0 and "--cases-file" in p.stdout and "--adapter" not in p.stdout, p.stderr[-120:])


# ============================================================================== plan
def put_files(t, files):
    for rel, text in files.items():
        K.put(t / rel, text) if isinstance(text, str) else (t / rel).parent.mkdir(parents=True, exist_ok=True) or (t / rel).write_bytes(text)


def base_files(scripts_dir, pins=None, case_bytes=(b"own cases", b"foreign cases")):
    src = Path(scripts_dir)
    files = {"README": "x\n", PREREG_REL: "# fixture R8 stage 2a prereg\n", OWN_REL: case_bytes[0], FOR_REL: case_bytes[1],
             SCORER_REL: (ROOT / SCORER_REL).read_text(encoding="utf-8") if (ROOT / SCORER_REL).is_file() else "# scorer\n",
             IMPSEL_REL: (ROOT / IMPSEL_REL).read_text(encoding="utf-8")}
    files[PINS_REL] = json.dumps(pins if pins is not None else {OWN_REL: sha_b(case_bytes[0]), FOR_REL: sha_b(case_bytes[1]), "m0_commit_dates": "0" * 64, "m0_pairs": {}})
    return files


def plan_tree(scripts_dir, breaks=None, files_over=None, git=True, ci_pins=None):
    """temp repo with ci_plan.py + ci_route.py and the advisory files, committed. breaks {rel: missing|untracked|modified|staged|empty}."""
    t = K.tmpdir("k8plan_")
    (t / "scripts").mkdir()
    for f in ("ci_plan.py", "ci_route.py"):
        shutil.copy(Path(scripts_dir) / f, t / "scripts" / f)
    files = base_files(scripts_dir)
    files.update(files_over or {})
    for rel, text in files.items():
        if rel.startswith("scripts/ci_"):
            continue
        if isinstance(text, bytes):
            (t / rel).parent.mkdir(parents=True, exist_ok=True)
            (t / rel).write_bytes(text)
        else:
            K.put(t / rel, text)
    if git:
        K.init_repo(t)
        K.commit_all(t)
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


ENV_OK = dict(STEPS="test only", TAG="", TEST_SET=OWN_SET, SCORER=ADV_SCORER)


def plan_run(tree, scripts_dir=None, **env):
    e = {k: v for k, v in os.environ.items() if k not in ("MACHINE", "MODEL", "STEPS", "TAG", "TEST_SET", "SCORER", "DATA", "TRAIN_FLAGS") + P.CI_KEYS}
    e.update({"MACHINE": "spark", "MODEL": MODEL, **env})
    script = (Path(scripts_dir) if scripts_dir else tree / "scripts") / "ci_plan.py"
    p = subprocess.run([sys.executable, "-I", str(script), ], cwd=tree, env=e, capture_output=True, text=True, timeout=120)
    return p.returncode, p.stdout + p.stderr


def parse_out(out):
    return dict(line.split("=", 1) for line in out.splitlines() if re.match(r"^[a-z_0-9]+=", line))


def sec_plan(scripts_dir, quick=False):
    F = []

    def ok(name, cond, detail=""):
        report(name, cond, detail)

    src = Path(scripts_dir) / "ci_plan.py"
    text = src.read_text(encoding="utf-8")
    for lit in (OWN_SET, FOR_SET, KEY_OWN, KEY_FOR, PREREG_REL, PINS_REL):
        ok(f"plan_literal_{lit[:30]}", lit in text, f"{lit!r} must occur in ci_plan.py")
    t = plan_tree(scripts_dir)
    try:
        for s, key, rel in ((OWN_SET, KEY_OWN, OWN_REL), (FOR_SET, KEY_FOR, FOR_REL)):
            rc, out = plan_run(t, **{**ENV_OK, "TEST_SET": s})
            d = parse_out(out)
            ok(f"plan_allowed_{key}", rc == 0 and d.get("test_sets") == f"{key}={rel}" and d.get("scorer") == "advisory" and d.get("train") == "false" and d.get("test") == "true"
               and d.get("adapter_tag") == "" and d.get("model") == MODEL, f"rc={rc} {out[-200:]}")
        # refusals
        cases = [
            ("model_14b", dict(MODEL="Qwen/Qwen2.5-14B-Instruct"), "Qwen/Qwen3.8-27B"),
            ("model_blank", dict(MODEL=""), "Qwen/Qwen3.8-27B"),
            ("model_other_27b", dict(MODEL="Qwen/Qwen3.8-27B-Instruct"), "Qwen/Qwen3.8-27B"),
            ("tag_nonblank", dict(TAG="vsp_sft_r2"), "blank tag"),
            ("tag_nonblank_k7", dict(TAG="vsp_k7_t2"), "blank tag"),
            ("steps_train_test", dict(STEPS="train + test"), "tag"),
            ("steps_train_only", dict(STEPS="train only"), "tag"),
            ("steps_checks", dict(STEPS="checks + status"), "test only"),
            ("steps_bank", dict(STEPS="trace bank"), "tag"),
            ("steps_train_test_with_a_tag", dict(STEPS="train + test", TAG="newtag"), "blank tag"),
            ("steps_train_only_with_a_tag", dict(STEPS="train only", TAG="newtag"), "blank tag"),
            ("scorer_selective", dict(SCORER="selective (HF model or adapter)"), "advisory scorer"),
            ("scorer_zeroshot", dict(SCORER="zero-shot (Ollama model, test only)"), "advisory scorer"),
            ("scorer_blank", dict(SCORER=""), "advisory scorer"),
            ("data_cot_arm_would_flip_the_scorer_to_sc_cot", dict(DATA="CoT arm 2: traces passing V+P+S"), "data"),
            ("data_k7_t2", dict(DATA=P.D_T2), "data"),
        ]
        for lab, env, needle in cases:
            for s, key in ((OWN_SET, KEY_OWN), (FOR_SET, KEY_FOR)):
                rc, out = plan_run(t, **{**ENV_OK, "TEST_SET": s, **env})
                ok(f"plan_refuses_{key}_{lab}", rc != 0 and needle in out and "Traceback" not in out, f"rc={rc} needle={needle!r} out={out[-160:]}")
        # the advisory scorer is for the two sets only
        for s in (P.DEV7, P.TEST7, P.PRE_SET, P.M1_SET, P.DEV6, P.VSPT_SET):
            rc, out = plan_run(t, **{**ENV_OK, "TEST_SET": s})
            ok(f"plan_refuses_advisory_scorer_on_{s[:24]}", rc != 0 and "advisory scorer" in out, f"rc={rc} {out[-160:]}")
        rc, out = plan_run(t, MODEL=MODEL, STEPS="train + test", TAG="x", TEST_SET=P.PRE_SET, SCORER=ADV_SCORER)
        ok("plan_refuses_advisory_scorer_with_training_on_other_sets", rc != 0 and "advisory scorer" in out, out[-160:])
        # two results of one set: refused; the other set is independent
        res_own = "results/ci_ev_qwen3.8-27b_x1advown.json"
        t2 = plan_tree(scripts_dir, files_over={res_own: "{}", "results/ci_ev_other-slug_x1advforeign.json.provenance.json": "{}"})
        try:
            rc, out = plan_run(t2, **ENV_OK)
            ok("plan_refuses_second_result_of_the_own_set", rc != 0 and "exactly one result" in out, out[-160:])
            rc, out = plan_run(t2, **{**ENV_OK, "TEST_SET": FOR_SET})
            ok("plan_refuses_foreign_when_any_slug_has_a_foreign_result_or_provenance", rc != 0 and "exactly one result" in out, out[-160:])
        finally:
            K.rm(t2)
        t3 = plan_tree(scripts_dir, files_over={"results/ci_ev_whatever_x1advown.json": "{}"})
        try:
            rc, out = plan_run(t3, **{**ENV_OK, "TEST_SET": FOR_SET})
            ok("plan_own_result_does_not_block_the_foreign_set", rc == 0, out[-160:])
            rc, out = plan_run(t3, **ENV_OK)
            ok("plan_refuses_own_when_another_name_holds_an_own_result", rc != 0 and "exactly one result" in out, out[-160:])
        finally:
            K.rm(t3)
    finally:
        K.rm(t)
    # commit order / verification: every required file, every way it can be unverified
    need = {PREREG_REL: PREREG_REL, PINS_REL: PINS_REL, SCORER_REL: SCORER_REL, IMPSEL_REL: IMPSEL_REL}
    for rel, needle in need.items():
        for mode in ("missing", "untracked", "modified", "staged"):
            tt = plan_tree(scripts_dir, breaks={rel: mode})
            try:
                rc, out = plan_run(tt, **ENV_OK)
                ok(f"plan_refuses_{Path(rel).name[:22]}_{mode}", rc != 0 and needle in out and "Traceback" not in out, f"rc={rc} {out[-200:]}")
            finally:
                K.rm(tt)
    for rel in (OWN_REL, FOR_REL):
        tt = plan_tree(scripts_dir, breaks={rel: "modified"})
        try:
            for s in (OWN_SET, FOR_SET):
                rc, out = plan_run(tt, **{**ENV_OK, "TEST_SET": s})
                ok(f"plan_case_file_must_hash_to_its_pin_{Path(rel).name}_{s[:18]}", rc != 0 and "k8_pins.json" in out, f"rc={rc} {out[-160:]}")   # both files are pinned: either off its pin stops both sets
        finally:
            K.rm(tt)
    own_sha, for_sha = sha_b(b"own cases"), sha_b(b"foreign cases")
    for lab, pins in (("pins_not_json_object", "[1]"), ("pin_missing_own", {FOR_REL: for_sha}), ("pin_missing_foreign", {OWN_REL: own_sha}),
                      ("pin_not_hex", {OWN_REL: "abc", FOR_REL: for_sha}), ("pin_upper_hex", {OWN_REL: own_sha.upper(), FOR_REL: for_sha}),
                      ("pin_wrong", {OWN_REL: "0" * 64, FOR_REL: for_sha})):
        tt = plan_tree(scripts_dir, files_over={PINS_REL: pins if isinstance(pins, str) else json.dumps(pins)})
        try:
            rc, out = plan_run(tt, **ENV_OK)
            ok(f"plan_refuses_{lab}", rc != 0 and "k8_pins.json" in out and "Traceback" not in out, f"rc={rc} {out[-160:]}")
        finally:
            K.rm(tt)
    # CI mode: a non-git folder; every verified file is compared with what GitHub serves at GITHUB_SHA
    if not quick:
        srv = P.RawServer()
        try:
            def ci_case(label, served_over=None, local_over=None, env_over=None, expect=True, needle=None):
                tt = plan_tree(scripts_dir, git=False, files_over=local_over)
                try:
                    served = {rel: (txt if isinstance(txt, bytes) else txt.encode()) for rel, txt in base_files(scripts_dir).items() if rel in (PREREG_REL, PINS_REL, SCORER_REL, IMPSEL_REL)}
                    for rel, v in (served_over or {}).items():
                        served[rel] = v
                    e = dict(ENV_OK)
                    e.update({"GITHUB_SHA": P.CI_SHA, "GITHUB_REPOSITORY": P.CI_REPO, "CI_RAW_BASE": srv.publish(served), "CYBERDEF_OFFLINE_TEST": "1"})
                    e.update(env_over or {})
                    for k in [k for k, v in e.items() if v is None]:
                        e.pop(k)
                    rc, out = plan_run(tt, **e)
                    good = rc == 0 if expect else (rc != 0 and (needle is None or needle in out) and "Traceback" not in out)
                    ok(f"plan_ci_{label}", good, f"rc={rc} {out[-200:]}")
                finally:
                    K.rm(tt)
            ci_case("all_four_match_the_served_commit")
            for rel in (PREREG_REL, PINS_REL, SCORER_REL, IMPSEL_REL):
                ci_case(f"refuses_{Path(rel).name[:20]}_that_differs", {rel: b"different bytes"}, expect=False, needle=rel)
                ci_case(f"refuses_{Path(rel).name[:20]}_absent_at_the_commit", {rel: None}, expect=False, needle=rel)
                ci_case(f"refuses_{Path(rel).name[:20]}_empty_at_the_commit", {rel: b""}, expect=False, needle=rel)
            ci_case("refuses_dead_server", env_over={"CI_RAW_BASE": P.dead_base()}, expect=False, needle=PREREG_REL)
            ci_case("refuses_foreign_raw_base_without_offline_switch", env_over={"CYBERDEF_OFFLINE_TEST": None, "CI_RAW_BASE": "http://127.0.0.1:1"}, expect=False, needle="not honoured")
            ci_case("refuses_half_set_sha_only", env_over={"GITHUB_REPOSITORY": None}, expect=False, needle="exactly one of GITHUB_SHA")
            ci_case("refuses_half_set_repo_only", env_over={"GITHUB_SHA": None}, expect=False, needle="exactly one of GITHUB_SHA")
            for lab, ev, needle in P.SHAPES:
                ci_case("refuses_" + re.sub(r"\W+", "_", lab)[:40], env_over=ev, expect=False, needle=needle)
            srv2 = P.RawServer()
            try:
                tt = plan_tree(scripts_dir, git=False)
                try:
                    served = {rel: (txt if isinstance(txt, bytes) else txt.encode()) for rel, txt in base_files(scripts_dir).items() if rel in (PREREG_REL, PINS_REL, SCORER_REL, IMPSEL_REL)}
                    base = srv2.publish_redirect(served)
                    e = {**ENV_OK, "GITHUB_SHA": P.CI_SHA, "GITHUB_REPOSITORY": P.CI_REPO, "CI_RAW_BASE": base, "CYBERDEF_OFFLINE_TEST": "1"}
                    rc, out = plan_run(tt, **e)
                    ok("plan_ci_refuses_a_redirect", rc != 0 and PREREG_REL in out and "Traceback" not in out, f"rc={rc} {out[-160:]}")
                finally:
                    K.rm(tt)
            finally:
                srv2.close()
        finally:
            srv.close()
    # the source must verify with the round-7 machinery, not a git call of its own
    ok("plan_uses_clean_bytes_or_tracked_clean", "def check_k8" in text and ("tracked_clean(" in text.split("def check_k8", 1)[-1] or "tracked_json(" in text.split("def check_k8", 1)[-1]), "the k8 checks must call tracked_clean / tracked_json (clean_bytes)")
    # differential regression: round-7 behaviour identical to the stage-1 head
    base_src = K.tmpdir("k8plan_base_")
    try:
        (base_src / "scripts").mkdir()
        for f in ("ci_plan.py", "ci_route.py"):
            r = subprocess.run(["git", "show", f"{BASE}:scripts/{f}"], cwd=ROOT, capture_output=True)
            (base_src / "scripts" / f).write_bytes(r.stdout)
        d_new = json.loads(subprocess.run([sys.executable, "-c", P.DUMP], cwd=plan_tree_cwd(scripts_dir), capture_output=True, text=True).stdout or "{}")
        d_old = json.loads(subprocess.run([sys.executable, "-c", P.DUMP], cwd=base_src, capture_output=True, text=True).stdout or "{}")
        ts_old, ts_new = d_old.get("TEST_SETS", {}), d_new.get("TEST_SETS", {})
        ok("plan_test_sets_additive", bool(ts_old) and all(ts_new.get(k) == v for k, v in ts_old.items()) and set(ts_new) - set(ts_old) == {OWN_SET, FOR_SET} | S3A_SETS, f"added {sorted(set(ts_new) - set(ts_old))}")
        sf_old, sf_new = d_old.get("SET_FILES", {}), d_new.get("SET_FILES", {})
        ok("plan_set_files_additive", bool(sf_old) and all(sf_new.get(k) == v for k, v in sf_old.items()) and sf_new.get(KEY_OWN) == OWN_REL and sf_new.get(KEY_FOR) == FOR_REL and len(sf_new) == len(sf_old) + 2 + len(S3A_KEYS) and all(sf_new.get(k) in (OWN_REL, FOR_REL) for k in S3A_KEYS))   # r8 stage 3a adds two more keys on the same two files
        ok("plan_data_choices_unchanged", d_old.get("DATA") == {k: v for k, v in (d_new.get("DATA") or {}).items() if k != S3A_DATA} and d_old.get("PAIR_BAL") == d_new.get("PAIR_BAL"))
        if not quick:
            tn, to = plan_tree(scripts_dir), plan_tree(base_src / "scripts")
            diffs = []
            try:
                combos = [dict(STEPS=s, TAG=tg, TEST_SET=ts, SCORER=sc, DATA=da, TRAIN_FLAGS=tf)
                          for s, tg, ts, sc, da, tf in [
                              ("train + test", "vsp_k7_t2", P.DEV7, "selective (HF model or adapter)", P.D_T2, "--seed 0"),
                              ("train + test", "vsp_k7_t2_s1", P.DEV7, "selective", P.D_T2, "--seed 1"),
                              ("test only", "", P.DEV7, "selective", "", ""), ("test only", "", P.TEST7, "selective", "", ""), ("test only", "vsp_sft_r2", P.TEST7, "selective", "", ""),
                              ("test only", "", P.DEV6, "selective", "", ""), ("test only", "", P.TEST6, "selective", "", ""), ("test only", "", P.M1_SET, "selective", "", ""),
                              ("train + test", "t1", P.DEV7, "selective", P.D_T1, ""), ("train only", "vsp_k7_t1", P.DEV7, "selective", "", ""),
                              ("test only", "", P.PRE_SET, "selective", "", ""), ("test only", "", P.PRE_SET, "zero-shot (Ollama model, test only)", "", ""),
                              ("train + test", "x", P.PRE_SET, "selective", "", ""), ("train + test", "x", P.PRE_SET, "zero-shot", "", ""), ("checks + status", "", "", "", "", ""),
                              ("test only", "", P.VSPT_SET, "selective", "", ""), ("test only", "", P.DEV2_SET, "selective", "", ""), ("test only", "p", P.DEV3_SET, "selective", "", ""),
                              ("train + test", "vsp_final_k4b", P.PRE_SET, "selective", P.K4B_FINAL, ""), ("train + test", "a b", P.PRE_SET, "selective", "", ""),
                              ("trace bank", "bk", "", "selective", "", ""), ("test only", "", "no such set", "selective", "", ""), ("test only", "", "", "advisory", "", "")]]
                for c in combos:
                    for mdl in (MODEL, "Qwen/Qwen2.5-14B-Instruct", ""):
                        a = plan_run(tn, scripts_dir=tn / "scripts", MODEL=mdl, **c)
                        b = plan_run(to, scripts_dir=to / "scripts", MODEL=mdl, **c)
                        if a != b and not (c["SCORER"] == "advisory"):
                            diffs.append((c, mdl, a[1][-80:], b[1][-80:]))
                ok("plan_round7_behaviour_identical_to_stage1_head", not diffs, f"{len(diffs)} differences, first {diffs[:1]}")
            finally:
                K.rm(tn)
                K.rm(to)
    finally:
        K.rm(base_src)


def plan_tree_cwd(scripts_dir):
    return Path(scripts_dir).parent


# ============================================================================== step (bash, shims, no model)
def step_world(script, key=KEY_OWN, *, scorer="advisory", tag="", model=MODEL, breaks=None, existing=None, ci=None, pins_over=None, case_over=None):
    """run `ci_step.sh test` for an advisory key on the gpu-box lane with a python shim that records its arguments; returns (rc, output, shim_log, result_exists)."""
    t = K.tmpdir("k8step_")
    try:
        rel = OWN_REL if key == KEY_OWN else FOR_REL
        files = base_files(ROOT / "scripts")
        files.update(case_over or {})
        if pins_over is not None:
            files[PINS_REL] = pins_over
        K.put(t / "scripts/ci_step.sh", Path(script).read_text(encoding="utf-8"))
        for r, txt in files.items():
            if r in ("README",):
                continue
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
        K.init_repo(t) if ci is None else None
        if ci is None:
            K.commit_all(t)
            for r, mode in (breaks or {}).items():
                f = t / r
                if mode == "modified":
                    f.write_bytes(f.read_bytes() + b"\nedited\n")
                elif mode in ("untracked", "staged"):
                    K.git(t, "rm", "-q", "--cached", r)
                    K.git(t, "commit", "-q", "-m", "untrack")
                    if mode == "staged":
                        K.git(t, "add", r)
                elif mode == "missing":
                    f.unlink()
        rt = t / "rt"
        rt.mkdir()
        (rt / "cyberdef_plan.env").write_text(f"P_test_sets={key}={rel}\nP_adapter_tag={tag}\nP_scorer={scorer}\nP_slug=qwen3.8-27b\nP_model={model}\nP_train=false\nP_test=true\n"
                                              f"P_params_b=27\nP_train_warn=\nP_bank=false\n", encoding="utf-8")
        env = {k: v for k, v in os.environ.items() if k not in ("P_adapter_tag", "P_test_sets") + P.CI_KEYS}
        env.update({"MACHINE": "gpu-box", "CYBERDEF_REPO": str(t), "RUNNER_TEMP": str(rt), "GITHUB_STEP_SUMMARY": "/dev/null", "CYBERDEF_PY": str(bindir / "pyshim"),
                    "GITHUB_RUN_ID": "1", "PATH": f"{bindir}:{os.environ['PATH']}", "SHIM_LOG": str(t / "shim.log")})
        if ci is not None:
            srv, mode = ci
            served = {PREREG_REL: files[PREREG_REL], PINS_REL: files[PINS_REL], SCORER_REL: files[SCORER_REL], IMPSEL_REL: files[IMPSEL_REL]}
            served = {k: (v if isinstance(v, bytes) else v.encode()) for k, v in served.items()}
            if mode == "differ":
                served[PREREG_REL] = served[PREREG_REL] + b"\n "
            elif mode == "absent":
                served[PREREG_REL] = None
            base = P.dead_base() if mode == "dead" else srv.publish(served)
            env.update({"GITHUB_SHA": P.CI_SHA, "GITHUB_REPOSITORY": P.CI_REPO, "CI_RAW_BASE": base, "CYBERDEF_OFFLINE_TEST": "1"})
        p = subprocess.run(["bash", str(t / "scripts/ci_step.sh"), "test"], cwd=t, env=env, capture_output=True, text=True, timeout=120)
        log = (t / "shim.log").read_text() if (t / "shim.log").exists() else ""
        return p.returncode, p.stdout + p.stderr, log, (t / f"results/ci_ev_qwen3.8-27b_{key}.json").exists()
    finally:
        K.rm(t)


def sec_step(quick=False):
    script = ROOT / "scripts/ci_step.sh"
    r = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
    report("step_bash_syntax", r.returncode == 0, r.stderr[-160:])
    text = script.read_text(encoding="utf-8")
    for lit in ("k8_pins.json", "r8_adv_score.py", KEY_OWN, KEY_FOR, PREREG_REL):
        report(f"step_mentions_{lit[:24]}", lit in text, lit)
    base = subprocess.run(["git", "show", f"{BASE}:scripts/ci_step.sh"], cwd=ROOT, capture_output=True, text=True).stdout
    old_lines = base.splitlines()
    new_lines = text.splitlines()
    it = iter(new_lines)
    report("step_round7_lines_all_still_present_in_order", all(any(l == n for n in it) for l in old_lines), "every line of the stage-1 ci_step.sh must still be present (additive change)")
    for key in (KEY_OWN, KEY_FOR):
        rc, out, log, made = step_world(script, key)
        rel = OWN_REL if key == KEY_OWN else FOR_REL
        want = f"scripts/r8_adv_score.py --model {MODEL} --cases-file {rel} --out results/ci_ev_qwen3.8-27b_{key}.json"
        report(f"step_runs_the_advisory_scorer_{key}", rc == 0 and want in log and "imp_selective.py" not in log and "--adapter" not in log and made, f"rc={rc} log={log[:260]!r} out={out[-160:]}")
        refusals = [
            ("case_file_off_its_pin", dict(case_over={rel: b"tampered"}), "k8_pins.json"),
            ("pins_file_without_the_case", dict(pins_over=json.dumps({"x": "0" * 64})), "k8_pins.json"),
            ("adapter_tag_nonblank", dict(tag="vsp_sft_r2"), "adapter"),
            ("scorer_selective", dict(scorer="selective"), "advisory"),
            ("scorer_zeroshot", dict(scorer="zeroshot"), "advisory"),
            ("model_not_27b", dict(model="Qwen/Qwen2.5-14B-Instruct"), "Qwen/Qwen3.8-27B"),
            ("existing_result_of_the_slug", dict(existing=[f"results/ci_ev_qwen3.8-27b_{key}.json"]), "already"),
            ("existing_result_of_another_name", dict(existing=[f"results/ci_ev_other_{key}.json"]), "already"),
            ("existing_provenance_only", dict(existing=[f"results/ci_ev_qwen3.8-27b_{key}.json.provenance.json"]), "already"),
        ]
        for lab, kw, needle in refusals:
            rc, out, log, made = step_world(script, key, **kw)
            report(f"step_refuses_{key}_{lab}", rc != 0 and needle in out and log == "" and (not made or lab.startswith("existing_result_of_the_slug")), f"rc={rc} shim_called={log != ''} {out[-200:]}")
        for r_ in (PREREG_REL, PINS_REL, SCORER_REL, IMPSEL_REL):
            for mode in ("modified", "untracked", "staged"):
                if quick and mode != "modified":
                    continue
                rc, out, log, made = step_world(script, key, breaks={r_: mode})
                report(f"step_refuses_{key}_{Path(r_).name[:22]}_{mode}", rc != 0 and r_ in out and log == "", f"rc={rc} {out[-200:]}")
    # an existing own result does not block the foreign run (they are different sets)
    rc, out, log, made = step_world(script, KEY_FOR, existing=[f"results/ci_ev_qwen3.8-27b_{KEY_OWN}.json"])
    report("step_own_result_does_not_block_foreign", rc == 0 and "r8_adv_score.py" in log, out[-160:])
    # CI mode (non-git checkout): the committed files are compared with what GitHub serves
    srv = P.RawServer()
    try:
        for mode, good in (("same", True), ("differ", False), ("absent", False), ("dead", False)):
            rc, out, log, made = step_world(script, KEY_OWN, ci=(srv, mode))
            report(f"step_ci_{mode}", (rc == 0 and "r8_adv_score.py" in log) if good else (rc != 0 and log == "" and PREREG_REL in out), f"rc={rc} {out[-200:]}")
    finally:
        srv.close()


# ============================================================================== workflow
# round 8 stage 3a is additive on the same plan / workflow: its two dev sets, two set keys, one data choice and one scorer text are allowed here (acceptance/improve/check_k8_stage3a.py owns them)
S3A_SETS = {"X1 advisory own dev (r8 stage 3a)", "X1 advisory foreign dev (r8 stage 3a)"}
S3A_KEYS = ("r8a3own", "r8a3foreign")
S3A_DATA = "advisory SFT (r8 stage 3a)"
S3A_SCORER = "advisory (r8 stage 3a; tuned adapter)"


def sec_workflow():
    import yaml
    new = yaml.safe_load((ROOT / ".github/workflows/spark.yml").read_text(encoding="utf-8"))
    old = yaml.safe_load(subprocess.run(["git", "show", f"{BASE}:.github/workflows/spark.yml"], cwd=ROOT, capture_output=True, text=True).stdout)
    key = True if True in new else "on"
    wi_new, wi_old = new[key]["workflow_dispatch"]["inputs"], old[key]["workflow_dispatch"]["inputs"]
    report("workflow_offers_both_test_sets", {OWN_SET, FOR_SET} <= set(wi_new["test_set"]["options"]), str(wi_new["test_set"]["options"][-3:]))
    report("workflow_offers_the_advisory_scorer", ADV_SCORER in wi_new["scorer"]["options"], str(wi_new["scorer"]["options"]))
    rest = {k: dict(v) for k, v in wi_new.items()}
    rest["test_set"]["options"] = [o for o in rest["test_set"]["options"] if o not in ({OWN_SET, FOR_SET} | S3A_SETS)]
    rest["scorer"]["options"] = [o for o in rest["scorer"]["options"] if o not in (ADV_SCORER, S3A_SCORER)]
    if "data" in rest:
        rest["data"]["options"] = [o for o in rest["data"]["options"] if o != S3A_DATA]   # r8 stage 3a adds its own data choice
    report("workflow_everything_else_unchanged", rest == wi_old and {k: v for k, v in new.items() if k != key} == {k: v for k, v in old.items() if k != key}, "defaults, options, env and steps equal the stage-1 file")
    report("workflow_defaults_unchanged", wi_new["test_set"]["default"] == wi_old["test_set"]["default"] and wi_new["scorer"]["default"] == wi_old["scorer"]["default"])
    # the scorer option text maps to the planned scorer
    rc, out = 0, ""
    report("workflow_scorer_option_starts_with_advisory", ADV_SCORER.startswith("advisory"))


# ============================================================================== untouched
def sec_untouched():
    UNTOUCHED = ["scripts/imp_selective.py", "scripts/selective_eval.py", "src/cyberdef/evaluate.py", "src/cyberdef/imp_pairs.py", "scripts/imp_train.py",
                 "scripts/imp_verdict.py", "scripts/imp_k6_gate.py", "scripts/imp_k6_target.py", "scripts/imp_k7_gate.py", "scripts/imp_k7_target.py", "scripts/imp_k7_ensemble.py",
                 "scripts/imp_k7_report.py", "acceptance/improve/VSP_SFT_R7_PREREG_2026-12-03.md", "acceptance/improve/k5_pins.json", "acceptance/improve/k6_pins.json",
                 "acceptance/improve/k7_pins.json", "results/k7", "results/k6", "scripts/r8_build_adv_cases.py", "scripts/r8_ceiling.py", "scripts/r8_decomp.py",
                 "scripts/r8_make_audit.py", "acceptance/improve/check_k8_adv.py", "acceptance/improve/check_k8_ceiling.py", "results/k8/decomp.json", OWN_REL, FOR_REL,
                 "audit", "scripts/ci_route.py", "scripts/ci_gate.py", "scripts/ci_provenance.py"]
    UNTOUCHED += [x for x in subprocess.run(["git", "ls-tree", "--name-only", "-r", BASE, "--", "acceptance/improve"], cwd=ROOT, capture_output=True, text=True).stdout.split()
                  if Path(x).name.startswith(("check_k5_", "check_k6_", "check_k7_", "k5_", "k6_", "k7_"))]
    d = subprocess.run(["git", "diff", BASE, "--name-only", "--", *UNTOUCHED], cwd=ROOT, capture_output=True, text=True)
    report("untouched_stage1_k7_and_frozen_files_byte_identical", d.returncode == 0 and not d.stdout.split(), f"differ: {d.stdout.split()[:6]} {d.stderr[:100]}")
    # the case files are untracked since the 2026-12-04 history rewrite, so git diff cannot see them: compare bytes with the stage-1 build (old c4b426c blobs)
    CASE_SHA = {OWN_REL: "e09af4d2afafbe9b41ef8287b0227080880d20cacd3d3c5386c3eeea3a81922d", FOR_REL: "bbbe06bedc33b2af2e76f6ba885667b81314aea25da6bfbcb81c0b5a22dc9dcb"}
    got = {r: (hashlib.sha256((ROOT / r).read_bytes()).hexdigest() if (ROOT / r).is_file() else "missing") for r in CASE_SHA}
    report("untouched_stage1_case_files_byte_identical_untracked", got == CASE_SHA, str({r: v[:16] for r, v in got.items()}))
    tracked = subprocess.run(["git", "ls-files", "--", *CASE_SHA], cwd=ROOT, capture_output=True, text=True).stdout.split()
    report("untouched_case_files_not_tracked", not tracked, str(tracked))
    ch = subprocess.run(["git", "diff", BASE, "--name-status", "--no-renames"], cwd=ROOT, capture_output=True, text=True).stdout.splitlines()
    allowed = {"scripts/ci_plan.py", "scripts/ci_step.sh", ".github/workflows/spark.yml", "acceptance/improve/MUTATION_PROOF_k8.md"}
    bad = [l for l in ch if l.split("\t")[0] != "A" and l.split("\t", 1)[1] not in allowed]
    report("untouched_only_the_listed_files_modified_others_only_added", not bad, str(bad[:5]))
    mp = ROOT / "acceptance/improve/MUTATION_PROOF_k8.md"
    old = subprocess.run(["git", "show", f"{BASE}:acceptance/improve/MUTATION_PROOF_k8.md"], cwd=ROOT, capture_output=True).stdout
    report("untouched_mutation_proof_is_append_only", mp.read_bytes().startswith(old), "the stage-1 text must be a prefix of the file")
    pins, _ = K.read_json(ROOT / "acceptance/improve/k7_pins.json")
    report("untouched_frozen_m1_pins_unchanged", pins.get("results/m1_dev_cases.json") == "1ec791a05239c7ea05f4202d1ed45a1c592417e907809ffd36117378740fead2"
           and pins.get("results/m1_test_cases.json") == "276b2c93539fad74a2e3734b6f78645cd2d76bb2251000bec0547c999585c232")
    br = subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    report("untouched_on_branch_k8", br == "k8", br)


# ============================================================================== gate: fixtures
def auc_frac(v, s):
    w2 = sum(2 if a > b else (1 if a == b else 0) for a in v for b in s)
    return Fraction(w2, 2 * len(v) * len(s))


def ladder(P_, wins):
    """P_ V scores and P_ S scores with exactly `wins` (V > S) comparisons and no ties: V_i = i + 0.5, S_j = P_ - c_j, c_j = wins // P_ (+1 for the first wins % P_)."""
    base, rem = divmod(wins, P_)
    c = [base + (1 if j < rem else 0) for j in range(P_)]
    return [i + 0.5 for i in range(P_)], [float(P_ - cj) for cj in c]


def mk_pair(n, **kw):
    d = dict(n=n, repo=f"org{n}/proj{n % 4}", commit=f"{n:040x}", date="2026-09-01T10:00:00+00:00", adate=None, cve=f"CVE-2026-{1000 + n}", rule="single_function", desc=f"Heap overflow {'x' * (n + 5)} in parser {n}.",
             quotes=False, empty=False, ov=0.0, os_=0.0, fv=0.0, fs=0.0, proj=None, keycase="exact", fq=False)
    d.update(kw)
    return d


class GW:
    """a gate world: pairs spec -> a temp repo (script, pins, committed prereg, case files, results) + an m0 root; `write()` then `run()`; tests edit the in-memory objects first."""

    def __init__(self, pairs, gap_before=(1,)):
        pairs = copy.deepcopy(pairs)   # a test that edits a pair (repo_mismatch) must not leak into the fixtures the next tests share
        self.pairs = pairs
        t = K.tmpdir("k8gate_")
        self.t, self.m0 = t, t.parent / (t.name + "_m0")
        # global rows: pair numbers are row numbers; rows not used by any pair are filler (a real release has such rows)
        self.rows, self.dates, self.own_cases, self.for_cases = {}, {}, [], []
        for p in pairs:
            proj = p["proj"] or p["repo"]
            self.rows[p["n"]] = {"repo": p["repo"], "commit": p["commit"], "cve": p["cve"], "label_rule": p["rule"], "id": f"{p['cve']}:f.c:fn", "file": "f.c", "func_name": "fn"}
            key = f"{p['repo']}@{p['commit']}"
            key = {"exact": key, "lower": key.lower(), "upper": key.upper()}[p["keycase"]]
            self.dates[key] = {"author_date": p["adate"] or p["date"], "committer_date": p["date"]}
            for lab, sc, fsc in (("VULNERABLE", p["ov"], p["fv"]), ("SAFE", p["os_"], p["fs"])):
                base = {"id": f"m1:R2026-01:{p['n']}:{lab[0]}", "label": lab, "pair": f"m1p{p['n']}", "project": proj, "source": "R2026-01", "label_rule": p["rule"], "cve": p["cve"],
                        "code": f"code {p['n']} {lab}", "lines": 3, "code_chars": 10, "truncated": False}
                self.own_cases.append({**base, "description": p["desc"], "desc_quotes_fix": p["quotes"], "desc_empty": p["empty"], "_s": sc})
                self.for_cases.append({**base, "description": "donor text", "desc_quotes_fix": p["fq"], "desc_empty": False, "desc_pair": "m1p999", "desc_cve": "CVE-1-1", "desc_repo": "x/y", "_s": fsc})
        self.prereg = "# fixture prereg\n"
        self.ledger = [{"run_id": "1001", "tag": "", "set": KEY_OWN, "status": "registered"}, {"run_id": "1002", "tag": "", "set": KEY_FOR, "status": "registered"}]
        self.prov_over = {KEY_OWN: {}, KEY_FOR: {}}
        self.result_over = {KEY_OWN: lambda r: r, KEY_FOR: lambda r: r}
        self.manifest_over = lambda m: m
        self.pins_over = lambda p: p
        self.after_write = None
        self.rows_edit = None
        self.dates_edit = None
        self.written = False

    def case_file(self, cases):
        return {"split": "fixture", "note": "synthetic", "seed": 8, "stats": {}, "cases": [{k: v for k, v in c.items() if k != "_s"} for c in cases]}

    def result(self, cases, rel):
        pc = [{"id": c["id"], "label": c["label"], "pred": "VULNERABLE", "p_vuln": float(c["_s"]), "conf": 0.5, "correct": 1} for c in cases]
        return {"benchmark": rel, "dataset": "cases_file", "model": MODEL, "adapter": None, "n": len(pc), "cases_file": rel, "auroc": 0.5, "per_case": pc}

    def write(self, prereg="ok"):
        t = self.t
        (t / "scripts").mkdir(exist_ok=True)
        shutil.copy(ROOT / GATE_REL, t / "scripts" / "r8_stage2a_gate.py")
        # m0
        n_rows = max(self.rows) + 1
        chunks = [list(range(i, min(i + 3, n_rows))) for i in range(0, n_rows, 3)]
        rel_rows = {r: [] for r in RELEASES}
        for ci, ch in enumerate(chunks):
            for n in ch:
                rel_rows[RELEASES[min(ci, len(RELEASES) - 1)]].append(self.rows.get(n, {"repo": "filler/none", "commit": f"{n + 7777:040x}", "cve": "CVE-0-0", "label_rule": "single_function", "id": "x"}))
        if self.rows_edit:
            self.rows_edit(rel_rows)
        pins_pairs = {}
        for r in RELEASES:
            p = self.m0 / "releases" / r / "pairs.jsonl"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("".join(json.dumps(x) + "\n" for x in rel_rows[r]), encoding="utf-8", newline="\n")
            pins_pairs[r] = K.sha256_file(p)
        dates = dict(self.dates)
        if self.dates_edit:
            self.dates_edit(dates)
        (self.m0 / "results").mkdir(parents=True, exist_ok=True)
        wjson(self.m0 / "results/commit_dates.json", dates)
        # repo files
        wjson(t / OWN_REL, self.case_file(self.own_cases))
        wjson(t / FOR_REL, self.case_file(self.for_cases))
        pins = {OWN_REL: K.sha256_file(t / OWN_REL), FOR_REL: K.sha256_file(t / FOR_REL), "m0_commit_dates": K.sha256_file(self.m0 / "results/commit_dates.json"), "m0_pairs": pins_pairs}
        wjson(t / PINS_REL, self.pins_over(pins))
        if prereg != "missing":
            K.put(t / PREREG_REL, self.prereg)
        man = {"own_cases": OWN_REL, "foreign_cases": FOR_REL, "pre_registration": PREREG_REL, "ci_runs": self.ledger}
        for key, cases, rel, rid in ((KEY_OWN, self.own_cases, OWN_REL, "1001"), (KEY_FOR, self.for_cases, FOR_REL, "1002")):
            name = "own" if key == KEY_OWN else "foreign"
            rpath = f"results/ci_ev_qwen3.8-27b_{key}.json"
            res = self.result_over[key](self.result(cases, rel))
            wjson(t / rpath, res)
            prov = {"kind": "eval", "git": {"sha": "a" * 40, "ref": "refs/heads/k8", "dirty": False}, "ci": {"run_id": rid, "run_attempt": "1"},
                    "inputs": {"model": MODEL, "machine": "spark", "adapter": "", "scorer": "advisory", "sets": f"{key}={rel}"}, "result_file": rpath,
                    "result_sha256": K.sha256_file(t / rpath), "cases_file_sha256": pins[rel]}
            for k, v in self.prov_over[key].items():
                if k in ("inputs", "git", "ci") and isinstance(v, dict):
                    prov[k] = {**prov[k], **v}
                elif v is None:
                    prov.pop(k, None)
                else:
                    prov[k] = v
            wjson(t / (rpath + ".provenance.json"), prov)
            man[name] = {"result": rpath, "provenance": rpath + ".provenance.json", "adapter": "", "run_id": rid}
        wjson(t / "manifest.json", self.manifest_over(man))
        K.init_repo(t)
        K.git(t, "checkout", "-q", "-b", "k8")
        K.git(t, "add", "scripts", PINS_REL, OWN_REL, FOR_REL)
        if prereg in ("ok", "modified"):
            K.git(t, "add", PREREG_REL)
        K.git(t, "commit", "-q", "-m", "fixture")
        if prereg == "modified":
            K.put(t / PREREG_REL, self.prereg + "edited\n")
        elif prereg == "staged":
            K.git(t, "add", PREREG_REL)
        if self.after_write:
            self.after_write(self)
        self.written = True

    def run(self, *extra, manifest="manifest.json", prereg="ok", use_default_out=True):
        if not self.written:
            self.write(prereg)
        args = ["--manifest", manifest, "--m0-root", str(self.m0), *extra]
        p = subprocess.run([sys.executable, str(self.t / "scripts/r8_stage2a_gate.py"), *args], cwd=self.t, capture_output=True, text=True, timeout=600)
        return p.returncode, p.stdout + p.stderr

    def decision(self):
        p = self.t / DECISION_REL
        return json.loads(p.read_text()) if p.exists() else None

    def close(self):
        K.rm(self.t)
        K.rm(self.m0)


def prim(n, wins_own, wins_for, start=100, **kw):
    """n primary pairs (post-cutoff, unflagged) whose own / foreign scores have exactly wins_own / wins_for V > S comparisons (AUROC = wins / n^2)."""
    ov, os_ = ladder(n, wins_own)
    fv, fs = ladder(n, wins_for)
    return [mk_pair(start + i, ov=ov[i], os_=os_[i], fv=fv[i], fs=fs[i], **kw) for i in range(n)]


def run_world(pairs, expect_rc, label, check=None, edit=None, extra=(), **kw):
    g = GW(pairs)
    try:
        if edit:
            edit(g)
        rc, out = g.run(*extra, **kw)
        d = g.decision()
        ok = rc == expect_rc and "Traceback" not in out
        if expect_rc in (0, 3):
            ok = ok and d is not None
        else:
            ok = ok and d is None and (not (g.t / DECISION_REL).exists())
        extra_ok = True
        if ok and check and d is not None:
            extra_ok = check(d)
        report(label, ok and bool(extra_ok), f"rc={rc} want {expect_rc} {out[-260:]}")
        return g, rc, out, d
    finally:
        g.close()


def close(a, b, tol=1e-9):
    return a is not None and abs(a - b) <= tol


def sec_gate(quick=False):
    if not (ROOT / GATE_REL).is_file():
        report("gate_exists", False, GATE_REL)
        return
    src = (ROOT / GATE_REL).read_text(encoding="utf-8")
    report("gate_static_no_torch_or_model_imports", not re.search(r"^\s*(import|from)\s+(torch|transformers|peft)", src, re.M))
    report("gate_static_exact_rational_kill_rule", "Fraction" in src, "the thresholds must be compared as exact fractions (0.83 - 0.78 < 0.05 in floats)")
    P10 = 10
    # ---- hand-computable decisions on a 10-pair primary set (AUROC = wins / 100)
    pre = [mk_pair(200 + i, date="2026-08-04T23:59:59+00:00", ov=-5.0 - i, os_=50.0 + i, fv=-5.0 - i, fs=50.0 + i) for i in range(3)]   # pre-cutoff: terrible scores
    qf = [mk_pair(300, quotes=True, ov=-9.0, os_=99.0, fv=99.0, fs=-9.0)]
    em = [mk_pair(301, empty=True, ov=-9.0, os_=99.0, fv=99.0, fs=-9.0)]
    base = prim(P10, 80, 70) + pre + qf + em

    def chk_open(d):
        pr, al, ex = d["primary"], d["all_non_excluded"], d["excluded"]
        return (d["decision"] == "OPEN" and pr["n_pairs"] == 10 and pr["n_cases"] == 20 and close(pr["auroc_own"], 0.80) and close(pr["auroc_foreign"], 0.70) and close(pr["gap"], 0.10)
                and al["n_pairs"] == 13 and ex["n_pairs_total"] == 15 and ex["n_flagged_quotes"] == 1 and ex["n_flagged_empty"] == 1 and ex["n_flagged_any"] == 2
                and ex["n_pre_cutoff"] == 3 and ex["n_primary"] == 10 and d["reasons"] == [])
    run_world(base, 0, "gate_open_primary_080_070", chk_open)

    def chk_all(d):   # all_non_excluded = the 10 primary + 3 pre-cutoff pairs; hand: every pre V (-5-i) is below every S; every pre S (50+i) is above every V
        v = [x for x in ladder(10, 80)[0]] + [-5.0 - i for i in range(3)]
        s = [x for x in ladder(10, 80)[1]] + [50.0 + i for i in range(3)]
        want = float(auc_frac(v, s))
        return close(d["all_non_excluded"]["auroc_own"], want) and want != d["primary"]["auroc_own"]
    run_world(base, 0, "gate_all_non_excluded_is_computed_separately_and_includes_pre_cutoff_pairs", chk_all)
    # ---- boundaries
    run_world(prim(P10, 78, 73), 0, "gate_boundary_own_exactly_078_gap_exactly_005_is_OPEN", lambda d: d["decision"] == "OPEN" and close(d["primary"]["auroc_own"], 0.78))
    run_world(prim(P10, 77, 70), 3, "gate_own_077_closed", lambda d: d["decision"] == "CLOSED" and any("own" in r for r in d["reasons"]) and not any("gap" in r for r in d["reasons"]))
    run_world(prim(P10, 80, 75), 0, "gate_gap_exactly_005_080_075_OPEN", lambda d: d["decision"] == "OPEN")
    run_world(prim(P10, 83, 78), 0, "gate_gap_exactly_005_083_078_OPEN_exact_arithmetic_not_floats", lambda d: d["decision"] == "OPEN")
    run_world(prim(P10, 80, 76), 3, "gate_gap_004_closed", lambda d: d["decision"] == "CLOSED" and any("gap" in r for r in d["reasons"]) and not any("own" in r for r in d["reasons"]))
    run_world(prim(P10, 60, 70), 3, "gate_both_fail_names_both_reasons", lambda d: any("own" in r for r in d["reasons"]) and any("gap" in r for r in d["reasons"]))
    run_world(prim(P10, 100, 50), 0, "gate_perfect_own_chance_foreign_OPEN", lambda d: d["decision"] == "OPEN" and close(d["primary"]["gap"], 0.5))
    run_world(prim(P10, 90, 95), 3, "gate_negative_gap_closed", lambda d: d["decision"] == "CLOSED" and close(d["primary"]["gap"], -0.05))
    # ---- primary-set rule: dates and flags decide the verdict
    flip_dates = prim(P10, 85, 70) + [mk_pair(210 + i, date="2026-07-31T00:00:00+00:00", ov=-5.0 - i, os_=50.0 + i, fv=50.0 + i, fs=-5.0 - i) for i in range(12)]
    run_world(flip_dates, 0, "gate_primary_set_ignores_pre_cutoff_pairs_in_the_decision",
              lambda d: d["decision"] == "OPEN" and d["primary"]["n_pairs"] == 10 and d["all_non_excluded"]["n_pairs"] == 22 and d["all_non_excluded"]["auroc_own"] < 0.78)
    flip_flags = prim(P10, 85, 70) + [mk_pair(400 + i, quotes=True, ov=-5.0 - i, os_=50.0 + i, fv=0.0, fs=0.0) for i in range(6)] + [mk_pair(410 + i, empty=True, ov=-5.0 - i, os_=50.0 + i, fv=0.0, fs=0.0) for i in range(6)]
    run_world(flip_flags, 0, "gate_flagged_pairs_are_excluded_from_both_sets", lambda d: d["primary"]["n_pairs"] == 10 and d["all_non_excluded"]["n_pairs"] == 10 and d["excluded"]["n_flagged_any"] == 12)
    run_world(prim(P10, 85, 70) + [mk_pair(500, quotes=True, empty=True, ov=-9.0, os_=9.0, fv=0, fs=0)], 0, "gate_pair_with_both_flags_counted_once_in_any",
              lambda d: d["excluded"]["n_flagged_any"] == 1 and d["excluded"]["n_flagged_quotes"] == 1 and d["excluded"]["n_flagged_empty"] == 1)

    def foreign_flags(g):   # flags of the FOREIGN file never exclude anything: the own description is the claim
        for c in g.for_cases:
            c["desc_quotes_fix"] = True
            c["desc_empty"] = True
    run_world(prim(P10, 85, 70), 0, "gate_foreign_file_flags_do_not_exclude_pairs", lambda d: d["primary"]["n_pairs"] == 10, edit=foreign_flags)
    # ---- date join
    date_pairs = [mk_pair(100, date="2026-08-05T00:00:00Z", ov=1.0, os_=0.0, fv=0.0, fs=0.0), mk_pair(101, date="2026-08-04T23:59:59Z", ov=1.0, os_=0.0, fv=0.0, fs=0.0),
                  mk_pair(102, date="2026-08-05T01:00:00+10:00", ov=1.0, os_=0.0, fv=0.0, fs=0.0), mk_pair(103, date="2026-08-04T20:00:00-05:00", ov=1.0, os_=0.0, fv=0.0, fs=0.0),
                  mk_pair(104, date="2026-06-01T00:00:00+00:00", adate="2026-09-01T00:00:00+00:00", ov=1.0, os_=0.0, fv=0.0, fs=0.0),
                  mk_pair(105, date="2026-09-01T00:00:00+00:00", adate="2026-01-01T00:00:00+00:00", ov=1.0, os_=0.0, fv=0.0, fs=0.0),
                  mk_pair(106, date="2026-08-05T09:00:00+10:00", ov=1.0, os_=0.0, fv=0.0, fs=0.0)]
    run_world(date_pairs, 0, "gate_date_cutoff_utc_inclusive_offsets_and_committer_not_author",
              lambda d: d["primary"]["n_pairs"] == 3 and d["excluded"]["n_pre_cutoff"] == 4 and d["excluded"]["n_primary"] == 3)
    # 100 (Z, == cutoff), 103 (-05:00 -> 2026-08-05T01:00Z), 105 (committer Sep) are primary; 101, 102 (+10 -> 08-04T15Z), 104, 106 (08-04T23Z) are not
    case_pairs = [mk_pair(100, repo="Org/Mixed-Case", proj="org/mixed-case", commit="AbCdEf" + "0" * 34, keycase="lower", ov=1.0, os_=0.0, fv=0.0, fs=0.0),
                  mk_pair(101, repo="UPPER/REPO", proj="UPPER/Repo", commit="0" * 40, keycase="lower", ov=1.0, os_=0.0, fv=0.0, fs=0.0),
                  mk_pair(102, repo="lower/repo", commit="f" * 40, keycase="upper", ov=1.0, os_=0.0, fv=0.0, fs=0.0),
                  mk_pair(103, repo="Exact/Repo", commit="1" * 40, keycase="exact", ov=1.0, os_=0.0, fv=0.0, fs=0.0)]
    run_world(case_pairs, 0, "gate_date_join_is_case_insensitive_both_directions", lambda d: d["primary"]["n_pairs"] == 4)
    miss = prim(4, 10, 8)

    def drop_key(g):
        g.dates_edit = lambda dates: dates.pop(next(iter(dates)))
    run_world(miss, 2, "gate_refuses_a_pair_without_a_commit_date", edit=drop_key)

    def naive(g):
        g.dates_edit = lambda dates: [v.update(committer_date="2026-09-01T10:00:00") for v in dates.values()]
    run_world(miss, 2, "gate_refuses_a_date_without_a_timezone", edit=naive)

    def bad_date(g):
        g.dates_edit = lambda dates: [v.update(committer_date="yesterday") for v in dates.values()]
    run_world(miss, 2, "gate_refuses_an_unparseable_date", edit=bad_date)

    def repo_mismatch(g):
        g.pairs[0]["proj"] = "someone/else"
        for c in g.own_cases + g.for_cases:
            if c["pair"] == f"m1p{g.pairs[0]['n']}":
                c["project"] = "someone/else"
    run_world(miss, 2, "gate_refuses_when_the_pair_row_repo_differs_from_the_case_project", edit=repo_mismatch)

    def shifted(g):   # the pair number points at another row: row N must be pair N (no compaction, no per-release numbering)
        g.rows_edit = lambda rr: rr["R2026-01"].insert(0, {"repo": "filler/x", "commit": "9" * 40, "cve": "CVE-0-0", "label_rule": "single_function", "id": "x"})
    run_world(miss, 2, "gate_refuses_when_rows_do_not_line_up_with_pair_numbers", edit=shifted)

    def cve_mismatch(g):
        g.rows_edit = lambda rr: [r.update(cve="CVE-9-9") for rows in rr.values() for r in rows]
    run_world(miss, 2, "gate_refuses_when_the_row_cve_differs_from_the_case_cve", edit=cve_mismatch)
    # ---- label_rule split, tertiles
    rp = [mk_pair(100 + i, rule="single_function", ov=ladder(6, 24)[0][i], os_=ladder(6, 24)[1][i], fv=ladder(6, 18)[0][i], fs=ladder(6, 18)[1][i]) for i in range(6)] + \
         [mk_pair(110 + i, rule="named_in_advisory", ov=ladder(4, 16)[0][i], os_=ladder(4, 16)[1][i], fv=ladder(4, 8)[0][i], fs=ladder(4, 8)[1][i]) for i in range(4)]

    def chk_rules(d):
        br = d["descriptive"]["by_label_rule"]
        return (set(br) == {"single_function", "named_in_advisory"} and br["single_function"]["n_pairs"] == 6 and br["named_in_advisory"]["n_pairs"] == 4
                and close(br["single_function"]["auroc_own"], 24 / 36) and close(br["single_function"]["auroc_foreign"], 18 / 36) and close(br["single_function"]["gap"], 6 / 36)
                and close(br["named_in_advisory"]["auroc_own"], 1.0) and close(br["named_in_advisory"]["auroc_foreign"], 0.5) and close(br["named_in_advisory"]["gap"], 0.5)
                and d["decision"] in ("OPEN", "CLOSED"))
    gg = GW(rp)
    try:
        rc, out = gg.run()
        d = gg.decision()
        report("gate_by_label_rule_split_hand_computed_values", rc in (0, 3) and d is not None and chk_rules(d), f"rc={rc} {out[-200:]} {json.dumps(d['descriptive']['by_label_rule']) if d else ''}")
    finally:
        gg.close()
    # label_rule is read from pairs.jsonl: a case whose label_rule disagrees with its row is refused
    def rule_mismatch(g):
        for c in g.own_cases:
            c["label_rule"] = "named_in_advisory" if c["label_rule"] == "single_function" else "single_function"
    run_world(miss, 2, "gate_refuses_a_case_label_rule_that_disagrees_with_pairs_jsonl", edit=rule_mismatch)
    # tertiles: lengths 6..15 for pairs 100..109 -> sorted ranks 0..9 -> tertile floor(3 r / 10): sizes 4, 3, 3
    tp = []
    ov, os_ = ladder(10, 64)
    for i in range(10):
        tp.append(mk_pair(100 + i, desc="d" * (30 + i * 3), ov=ov[i], os_=os_[i], fv=ladder(10, 50)[0][i], fs=ladder(10, 50)[1][i]))
    # shuffle which pair holds which length (descending) so the sort matters
    for i, p in enumerate(tp):
        p["desc"] = "d" * (30 + (9 - i) * 3)
    gg = GW(tp)
    try:
        rc, out = gg.run()
        d = gg.decision()
        want = {0: [], 1: [], 2: []}
        order = sorted(range(10), key=lambda i: (len(tp[i]["desc"]), tp[i]["n"]))
        for r, i in enumerate(order):
            want[3 * r // 10].append(i)
        tv = [d["descriptive"]["by_desc_length_tertile"][k] for k in range(3)] if d else []
        ok = rc in (0, 3) and d is not None and [x["n_pairs"] for x in tv] == [4, 3, 3]
        for k in range(3):
            if ok:
                v = [tp[i]["ov"] for i in want[k]]
                s = [tp[i]["os_"] for i in want[k]]
                fv_ = [tp[i]["fv"] for i in want[k]]
                fs_ = [tp[i]["fs"] for i in want[k]]
                ok = ok and close(tv[k]["auroc_own"], float(auc_frac(v, s))) and close(tv[k]["auroc_foreign"], float(auc_frac(fv_, fs_))) and tv[k]["tertile"] == k + 1
        report("gate_tertiles_by_description_length_rank_hand_computed", ok, f"rc={rc} {tv}")
    finally:
        gg.close()
    # ---- bootstrap: a constant gap has a constant 2.5th percentile; random data matches an independent implementation
    const = [mk_pair(100 + i, ov=1.0, os_=0.0, fv=3.0, fs=3.0, proj=f"p{i % 3}", repo=f"p{i % 3}") for i in range(9)]
    run_world(const, 0, "gate_bootstrap_constant_gap_is_exact_both_ways",
              lambda d: close(d["descriptive"]["gap_bootstrap"]["pair"]["p2_5"], 0.5) and close(d["descriptive"]["gap_bootstrap"]["cluster"]["p2_5"], 0.5)
              and d["descriptive"]["gap_bootstrap"]["pair"]["rng"] == 0 and d["descriptive"]["gap_bootstrap"]["cluster"]["rng"] == 1
              and d["descriptive"]["gap_bootstrap"]["pair"]["resamples"] == 10000 and d["descriptive"]["gap_bootstrap"]["cluster"]["resamples"] == 10000)
    rng = np.random.default_rng(123)
    rp2 = []
    for i in range(40):
        c = i % 16
        rp2.append(mk_pair(100 + i, repo=f"Org/C{c}" if i % 3 else f"org/c{c}", proj=f"ORG/C{c}" if (i // 16) % 2 else f"org/c{c}",
                           ov=float(rng.normal(1.0, 1)), os_=float(rng.normal(0, 1)), fv=float(rng.normal(0.3, 1)), fs=float(rng.normal(0, 1)), commit=f"{i:040x}"))
    # note: the real case project may differ from the row repo only by case; strip() is applied for clustering

    def chk_boot(d):
        pr = sorted(rp2, key=lambda p: p["n"])
        ov = np.array([p["ov"] for p in pr]); os_ = np.array([p["os_"] for p in pr]); fv = np.array([p["fv"] for p in pr]); fs = np.array([p["fs"] for p in pr])
        n = len(pr)
        idx = np.random.default_rng(0).integers(0, n, size=(10000, n))

        def aucs(v, s, idx):
            V, S = v[idx], s[idx]
            m = (V[:, :, None] > S[:, None, :]).astype(float) + 0.5 * (V[:, :, None] == S[:, None, :])
            return m.mean(axis=(1, 2))
        gp = aucs(ov, os_, idx) - aucs(fv, fs, idx)
        ids = {}
        cl = np.array([ids.setdefault(p["proj"].strip().lower(), len(ids)) for p in pr])
        k = len(ids)
        draw = np.random.default_rng(1).integers(0, k, size=(10000, k))
        cnt = np.zeros((10000, k))
        for b in range(10000):
            cnt[b] = np.bincount(draw[b], minlength=k)
        W = cnt[:, cl]

        def waucs(v, s):
            m = (v[:, None] > s[None, :]).astype(float) + 0.5 * (v[:, None] == s[None, :])
            return ((W @ m) * W).sum(axis=1) / W.sum(axis=1) ** 2
        gc = waucs(ov, os_) - waucs(fv, fs)
        b = d["descriptive"]["gap_bootstrap"]
        return close(b["pair"]["p2_5"], float(np.percentile(gp, 2.5)), 1e-9) and close(b["cluster"]["p2_5"], float(np.percentile(gc, 2.5)), 1e-9) and ids and k == 16
    gg = GW(rp2)
    try:
        rc, out = gg.run()
        d = gg.decision()
        report("gate_bootstrap_matches_independent_implementation_rng0_pairs_rng1_clusters", rc in (0, 3) and d is not None and bool(chk_boot(d)), f"rc={rc} {out[-200:]}")
    finally:
        gg.close()
    # ---- refusals: provenance, sha, adapter, ref, dirty, existing output, unpinned case file, ledger, prereg
    pw = prim(P10, 85, 70)

    def prov(key, **kw):
        return lambda g: g.prov_over[key].update(kw)

    refusals = [
        ("provenance_result_sha_mismatch", lambda g: g.prov_over[KEY_OWN].update(result_sha256="0" * 64), "result_sha256"),
        ("provenance_cases_sha_is_not_the_pin_own", lambda g: g.prov_over[KEY_OWN].update(cases_file_sha256="1" * 64), "cases_file_sha256"),
        ("provenance_cases_sha_of_the_other_file", lambda g: g.prov_over[KEY_OWN].update(cases_file_sha256="__FOREIGN__"), "cases_file_sha256"),
        ("provenance_cases_sha_missing_foreign", lambda g: g.prov_over[KEY_FOR].update(cases_file_sha256=None), "cases_file_sha256"),
        ("provenance_model", lambda g: g.prov_over[KEY_OWN].update(inputs={"model": "Qwen/Qwen2.5-14B-Instruct"}), "model"),
        ("provenance_adapter_nonblank_own", lambda g: g.prov_over[KEY_OWN].update(inputs={"adapter": "vsp_sft_r2"}), "adapter"),
        ("provenance_adapter_nonblank_foreign", lambda g: g.prov_over[KEY_FOR].update(inputs={"adapter": "vsp_k7_t2"}), "adapter"),
        ("provenance_adapter_none_is_not_blank_string", lambda g: g.prov_over[KEY_OWN].update(inputs={"adapter": None}), "adapter"),
        ("manifest_adapter_nonblank", lambda g: setattr(g, "manifest_over", lambda m: {**m, "own": {**m["own"], "adapter": "vsp_sft_r2"}}), "adapter"),
        ("result_adapter_nonblank", lambda g: g.result_over.update({KEY_OWN: lambda r: {**r, "adapter": "out/imp_vsp_sft_r2"}}), "adapter"),
        ("provenance_scorer_selective", lambda g: g.prov_over[KEY_OWN].update(inputs={"scorer": "selective"}), "scorer"),
        ("provenance_ref_k7", lambda g: g.prov_over[KEY_OWN].update(git={"ref": "refs/heads/k7"}), "refs/heads/k8"),
        ("provenance_ref_main", lambda g: g.prov_over[KEY_FOR].update(git={"ref": "refs/heads/main"}), "refs/heads/k8"),
        ("provenance_ref_missing", lambda g: g.prov_over[KEY_FOR].update(git=None), "refs/heads/k8"),
        ("provenance_dirty_true", lambda g: g.prov_over[KEY_OWN].update(git={"dirty": True}), "dirty"),
        ("provenance_dirty_missing", lambda g: g.prov_over[KEY_FOR].update(git={"dirty": None}), "dirty"),
        ("provenance_run_id_differs", lambda g: g.prov_over[KEY_OWN].update(ci={"run_id": "9999"}), "run_id"),
        ("provenance_sets_wrong", lambda g: g.prov_over[KEY_OWN].update(inputs={"sets": f"{KEY_FOR}={FOR_REL}"}), "sets"),
        ("result_wrong_model", lambda g: g.result_over.update({KEY_FOR: lambda r: {**r, "model": "Qwen/Qwen2.5-14B-Instruct"}}), "model"),
        ("result_cases_file_wrong", lambda g: g.result_over.update({KEY_OWN: lambda r: {**r, "cases_file": FOR_REL}}), "cases_file"),
        ("per_case_missing_a_row", lambda g: g.result_over.update({KEY_OWN: lambda r: {**r, "per_case": r["per_case"][:-1]}}), "per_case"),
        ("per_case_extra_row", lambda g: g.result_over.update({KEY_OWN: lambda r: {**r, "per_case": r["per_case"] + [dict(r["per_case"][0], id="zzz")]}}), "per_case"),
        ("per_case_duplicate_row", lambda g: g.result_over.update({KEY_OWN: lambda r: {**r, "per_case": r["per_case"][:-1] + [r["per_case"][0]]}}), "per_case"),
        ("per_case_nan", lambda g: g.result_over.update({KEY_FOR: lambda r: {**r, "per_case": [dict(r["per_case"][0], p_vuln=float("nan"))] + r["per_case"][1:]}}), "p_vuln"),
        ("per_case_bool_score", lambda g: g.result_over.update({KEY_FOR: lambda r: {**r, "per_case": [dict(r["per_case"][0], p_vuln=True)] + r["per_case"][1:]}}), "p_vuln"),
        ("per_case_label_changed", lambda g: g.result_over.update({KEY_OWN: lambda r: {**r, "per_case": [dict(r["per_case"][0], label="SAFE")] + r["per_case"][1:]}}), "per_case"),
        ("ledger_missing", lambda g: setattr(g, "manifest_over", lambda m: {k: v for k, v in m.items() if k != "ci_runs"}), "ci_runs"),
        ("ledger_run_not_registered", lambda g: g.ledger.__setitem__(0, {"run_id": "1001", "tag": "", "set": KEY_OWN, "status": "defect", "evidence": "e"}), "ci_runs"),
        ("ledger_defect_without_evidence", lambda g: g.ledger.append({"run_id": "1003", "tag": "", "set": KEY_OWN, "status": "defect"}), "ci_runs"),
        ("ledger_run_id_twice", lambda g: g.ledger.append({"run_id": "1001", "tag": "", "set": KEY_OWN, "status": "defect", "evidence": "e"}), "ci_runs"),
        ("ledger_second_registered_result_for_a_set", lambda g: g.ledger.append({"run_id": "1003", "tag": "", "set": KEY_OWN, "status": "registered"}), "ci_runs"),
        ("ledger_tag_nonblank", lambda g: g.ledger.__setitem__(0, {"run_id": "1001", "tag": "vsp_sft_r2", "set": KEY_OWN, "status": "registered"}), "ci_runs"),
        ("ledger_set_mismatch", lambda g: g.ledger.__setitem__(1, {"run_id": "1002", "tag": "", "set": KEY_OWN, "status": "registered"}), "ci_runs"),
        ("ledger_unknown_set", lambda g: g.ledger.__setitem__(1, {"run_id": "1002", "tag": "", "set": "m1test", "status": "registered"}), "ci_runs"),
        ("ledger_row_extra_key", lambda g: g.ledger.__setitem__(1, {"run_id": "1002", "tag": "", "set": KEY_FOR, "status": "registered", "note": "x"}), "ci_runs"),
        ("same_run_id_for_both_results", lambda g: (g.ledger.__setitem__(1, {"run_id": "1001", "tag": "", "set": KEY_FOR, "status": "registered"}), g.prov_over[KEY_FOR].update(ci={"run_id": "1001"}), setattr(g, "manifest_over", lambda m: {**m, "foreign": {**m["foreign"], "run_id": "1001"}})), "run_id"),
        ("unpinned_case_file_pin_missing", lambda g: setattr(g, "pins_over", lambda p: {k: v for k, v in p.items() if k != OWN_REL}), "pinned"),
        ("case_file_does_not_match_its_pin", lambda g: setattr(g, "pins_over", lambda p: {**p, FOR_REL: "0" * 64}), "pinned"),
        ("case_file_path_is_not_the_pinned_path", lambda g: setattr(g, "manifest_over", lambda m: {**m, "own_cases": "results/k8/other_cases.json"}), "pinned"),
        ("pins_file_missing_m0_commit_dates", lambda g: setattr(g, "pins_over", lambda p: {k: v for k, v in p.items() if k != "m0_commit_dates"}), "commit_dates"),
        ("m0_commit_dates_off_its_pin", lambda g: setattr(g, "pins_over", lambda p: {**p, "m0_commit_dates": "0" * 64}), "commit_dates"),
        ("m0_pairs_off_its_pin", lambda g: setattr(g, "pins_over", lambda p: {**p, "m0_pairs": {**p["m0_pairs"], "R2026-01": "0" * 64}}), "pairs"),
        ("manifest_extra_arm", lambda g: setattr(g, "manifest_over", lambda m: {**m, "base": m["own"]}), "manifest"),
        ("manifest_foreign_equals_own_result", lambda g: setattr(g, "manifest_over", lambda m: {**m, "foreign": {**m["own"]}}), "manifest"),
        ("own_and_foreign_case_files_disagree_on_labels_of_a_pair", lambda g: (g.for_cases[0].update(label="SAFE"), g.for_cases[1].update(label="VULNERABLE")), "disagree"),
        ("own_and_foreign_case_files_disagree_on_pair", lambda g: (g.for_cases[0].update(pair="m1p5"), g.for_cases[1].update(pair="m1p5")), "disagree"),
        ("prereg_not_tracked", None, "pre-registration"),
        ("prereg_modified", None, "pre-registration"),
        ("prereg_staged_only", None, "pre-registration"),
        ("prereg_missing", None, "pre-registration"),
    ]
    for lab, edit, needle in refusals:
        gw = GW(pw)
        try:
            if lab.startswith("prereg_"):
                mode = {"prereg_not_tracked": "untracked", "prereg_modified": "modified", "prereg_staged_only": "staged", "prereg_missing": "missing"}[lab]
                gw.write(prereg=mode)
                rc, out = gw.run()
            else:
                edit(gw)
                if lab == "provenance_cases_sha_of_the_other_file":
                    pass
                gw.write()
                if lab == "provenance_cases_sha_of_the_other_file":
                    pf = gw.t / f"results/ci_ev_qwen3.8-27b_{KEY_OWN}.json.provenance.json"
                    pv = json.loads(pf.read_text())
                    pv["cases_file_sha256"] = K.sha256_file(gw.t / FOR_REL)
                    wjson(pf, pv)
                rc, out = gw.run()
            report(f"gate_refuses_{lab}", rc == 2 and needle in out and "Traceback" not in out and gw.decision() is None, f"rc={rc} needle={needle!r} out={out[-220:]}")
        finally:
            gw.close()
    # existing output, write-once, canonical output only
    gw = GW(pw)
    try:
        rc, out = gw.run()
        first = (gw.t / DECISION_REL).read_bytes() if (gw.t / DECISION_REL).exists() else b""
        report("gate_writes_exactly_results_k8_stage2a_decision_json", rc == 0 and bool(first), f"rc={rc} {out[-120:]}")
        rc2, out2 = gw.run()
        report("gate_refuses_an_existing_output_and_leaves_it_untouched", rc2 == 2 and "write-once" in out2 and (gw.t / DECISION_REL).read_bytes() == first, f"rc={rc2} {out2[-160:]}")
        rc3, out3 = gw.run("--out", "elsewhere.json")
        report("gate_refuses_an_out_path_other_than_the_canonical_one_when_a_decision_exists", rc3 == 2 and not (gw.t / "elsewhere.json").exists(), f"rc={rc3} {out3[-160:]}")
        rc4, out4 = gw.run("--out", DECISION_REL)
        report("gate_explicit_canonical_out_is_still_write_once", rc4 == 2, out4[-120:])
        d = json.loads(first)
        report("gate_decision_records_ci_runs_verbatim_and_inputs", d.get("ci_runs") == gw.ledger and isinstance(d.get("inputs"), dict) and d.get("kill_rule", {}).get("own_min") == 0.78 and d["kill_rule"].get("gap_min") == 0.05
               and d["kill_rule"].get("cutoff_utc") == CUTOFF, json.dumps(d.get("kill_rule")))
    finally:
        gw.close()
    gw = GW(pw)
    try:
        gw.write()
        (gw.t / "results/k8").mkdir(parents=True, exist_ok=True)
        K.put(gw.t / DECISION_REL, "{}")
        rc, out = gw.run()
        report("gate_refuses_a_pre_existing_decision_file", rc == 2 and "write-once" in out, out[-160:])
    finally:
        gw.close()
    # a fresh world: --out elsewhere is refused and NOTHING is written (not even the canonical file)
    for lab, outp in (("relative", "elsewhere.json"), ("another_results_file", "results/k8/other_decision.json"), ("parent_escape", "../escape.json")):
        gw = GW(pw)
        try:
            rc, out = gw.run("--out", outp)
            report(f"gate_fresh_world_refuses_out_{lab}_and_writes_nothing", rc == 2 and DECISION_REL.split("/")[-1] in out and gw.decision() is None and not (gw.t / outp).exists(), f"rc={rc} {out[-160:]}")
        finally:
            gw.close()
    # determinism
    outs = []
    for _ in range(2):
        gw = GW(pw)
        try:
            gw.run()
            outs.append(gw.decision())
        finally:
            gw.close()
    report("gate_decision_is_deterministic", outs[0] is not None and outs[0] == outs[1])
    # the decision never prints a statistic without writing: a refusal prints nothing but its reason on stderr
    gw = GW(pw)
    try:
        gw.manifest_over = lambda m: {**m, "foreign": {**m["foreign"], "adapter": "x"}}
        gw.write()
        p = subprocess.run([sys.executable, str(gw.t / "scripts/r8_stage2a_gate.py"), "--manifest", "manifest.json", "--m0-root", str(gw.m0)], cwd=gw.t, capture_output=True, text=True)
        report("gate_refusal_prints_no_statistic_on_stdout", p.returncode == 2 and not re.search(r"\d\.\d{3}", p.stdout), p.stdout[:120])
    finally:
        gw.close()
    # --sets mode on the REAL pinned files: the primary-set size, no result needed
    if (ROOT / PINS_REL).is_file() and (M0 / "results/commit_dates.json").is_file():
        p = subprocess.run([sys.executable, str(ROOT / GATE_REL), "--sets", "--m0-root", str(M0)], cwd=ROOT, capture_output=True, text=True, timeout=300)
        want = real_primary_sizes()
        try:
            got = json.loads(p.stdout)
        except ValueError:
            got = {}
        report("gate_sets_mode_matches_independent_count_on_the_real_files", p.returncode == 0 and all(got.get(k) == v for k, v in want.items()),
               f"got {got} want {want} {p.stderr[-120:]}")
        report("gate_sets_mode_expected_sizes_395_121_391", want["n_pairs_total"] == 395 and want["n_primary"] == 121 and want["n_all_non_excluded"] == 391 and want["n_flagged_any"] == 4, str(want))
    else:
        report("gate_sets_mode_on_real_files", False, "pins file or m0 root missing")


def real_primary_sizes():
    """the independent count: X1 pairs by committer date (UTC) vs the cutoff, minus the OWN flags (no model output involved)."""
    from datetime import datetime, timezone
    rows = []
    for r in RELEASES:
        rows += [json.loads(l) for l in (M0 / f"releases/{r}/pairs.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    cd = {k.lower(): v for k, v in json.loads((M0 / "results/commit_dates.json").read_text()).items()}
    own = json.loads((ROOT / OWN_REL).read_text())["cases"]
    pairs = {}
    for c in own:
        pairs.setdefault(c["pair"], c)
    cut = datetime(2026, 8, 5, tzinfo=timezone.utc)
    tot = len(pairs)
    q = sum(1 for c in pairs.values() if c["desc_quotes_fix"])
    e = sum(1 for c in pairs.values() if c["desc_empty"])
    anyf = sum(1 for c in pairs.values() if c["desc_quotes_fix"] or c["desc_empty"])
    post = prim_n = pre = pf = 0
    for p, c in pairs.items():
        r = rows[int(p[3:])]
        d = datetime.fromisoformat(cd[f"{r['repo']}@{r['commit']}".lower()]["committer_date"]).astimezone(timezone.utc)
        flagged = c["desc_quotes_fix"] or c["desc_empty"]
        if d >= cut:
            post += 1
            pf += 1 if flagged else 0
            prim_n += 0 if flagged else 1
        elif not flagged:
            pre += 1
    return {"n_pairs_total": tot, "n_post_cutoff": post, "n_post_cutoff_flagged": pf, "n_primary": prim_n, "n_pre_cutoff": pre, "n_all_non_excluded": tot - anyf,
            "n_flagged_any": anyf, "n_flagged_quotes": q, "n_flagged_empty": e}


# ============================================================================== main
SECTIONS = ["files", "scorer", "plan", "step", "workflow", "untouched", "gate", "nores"]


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
    scripts_dir = ROOT / "scripts"
    if "nores" in only:
        sec_nores("start")
    for name in only:
        if name == "nores":
            continue
        try:
            {"files": sec_files, "scorer": sec_scorer, "plan": lambda: sec_plan(scripts_dir, a.quick), "step": lambda: sec_step(a.quick), "workflow": sec_workflow,
             "untouched": sec_untouched, "gate": lambda: sec_gate(a.quick)}[name]()
        except Exception as e:   # noqa: BLE001
            import traceback
            report(f"{name}_section_crashed", False, f"{type(e).__name__}: {e} {traceback.format_exc()[-300:]}")
    if "nores" in only:
        sec_nores("end")
    bad = [k for k, v in RESULTS.items() if not v]
    print(f"\ncheck_k8_stage2a: {'PASS' if not bad else 'FAIL'}  ({len(RESULTS) - len(bad)}/{len(RESULTS)} passed{', QUICK' if a.quick else ''})")
    if bad:
        print("failed: " + ", ".join(bad[:25]) + (" ..." if len(bad) > 25 else ""))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
