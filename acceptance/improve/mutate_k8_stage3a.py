#!/usr/bin/env python3
"""Mutation proof of check_k8_stage3a.py: each mutant is ONE textual change to a file the checker guards; the checker must exit non-zero on it.

  python acceptance/improve/mutate_k8_stage3a.py --root DIR [--group I/N] [--out results.json] [--full]

--root is a COPY of the repository (a `git worktree add --detach`): mutants are applied in place, the original bytes are restored after each run, so never point it at the live
tree. The checker runs on the section(s) that guard the mutated file, in --quick mode unless --full (or the mutant is marked slow: its neutral control world is then needed).
Prints one line per mutant and writes the results as JSON. Exit 0 when every mutant was killed.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

PY = sys.executable
L, D, B, SC, G = "scripts/r8_leak.py", "scripts/r8_dev_sets.py", "scripts/r8_build_adv_train.py", "scripts/r8_adv_score_3a.py", "scripts/r8_stage3a_gate.py"
S, P, W = "scripts/ci_step.sh", "scripts/ci_plan.py", ".github/workflows/spark.yml"

# (name, file, old, new, checker section(s)[, "full"])
MUTANTS = [
    # ---- the shared leak rule and the dev set
    ("leak: whole identifiers instead of substrings", L, "any((t in cv) != (t in cs) for t in tokens)", 'any((t in set(re.findall(r"[a-z_][a-z0-9_]*", cv))) != (t in set(re.findall(r"[a-z_][a-z0-9_]*", cs))) for t in tokens)', "leak,devsets"),
    ("leak: case-sensitive", L, 'tokens = {t.lower() for t in LONG_TOKEN.findall(description or "")}', 'tokens = set(LONG_TOKEN.findall(description or ""))', "leak,devsets"),
    ("leak: 12-character tokens become 13", L, 'LONG_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]{11,}")', 'LONG_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]{12,}")', "leak,devsets"),
    ("leak: an identifier in either member counts (not exactly one)", L, "any((t in cv) != (t in cs) for t in tokens)", "any((t in cv) or (t in cs) for t in tokens)", "leak,devsets"),
    ("devsets: leak pairs stay in the dev set", D, '        if identifier_leak(v["description"], v["code"], s["code"]):', "        if False:", "devsets"),
    ("devsets: empty descriptions stay in the dev set", D, "        if q or e:\n            continue", "        if q:\n            continue", "devsets"),
    ("devsets: the own file need not hash to its pin", D, "hashlib.sha256(data).hexdigest() != want:", "False:", "devsets"),
    ("devsets: cluster key not lower-cased", D, '"cluster": str(v.get("project", "")).strip().lower()', '"cluster": str(v.get("project", "")).strip()', "devsets,gate"),
    # ---- the builder
    ("build: an X1 CVE is kept", B, 'apply("drop_x1_cve", lambda p: any(c in m0["x1_cves"] for c in p["cves"]))', 'apply("drop_x1_cve", lambda p: False)', "build"),
    ("build: the publication cutoff is exclusive", B, 'return str(r.get("pub") or "") >= PUB_CUTOFF', 'return str(r.get("pub") or "") > PUB_CUTOFF', "build"),
    ("build: an unknown CVE of 2025 is kept", B, "return y is not None and y > 2024", "return y is not None and y > 2025", "build"),
    ("build: fresh CVEs are kept", B, 'apply("drop_fresh_cve", lambda p: any(c in m0["fresh"] for c in p["cves"]))', 'apply("drop_fresh_cve", lambda p: False)', "build"),
    ("build: X1 repos matched case-sensitively", B, 'project = proj.lower() if "/" in proj else', 'project = proj if "/" in proj else', "build"),
    ("build: the m1-named case files are not skipped", B, '"m1" in os.path.basename(f).replace("_", "").replace("-", "").lower()', "False", "build"),
    ("build: VulSpot test rows do not exclude", B, '        for k in ("val", "test"):', '        for k in ("val",):', "build"),
    ("build: too long is >= 6000", B, 'len(p["v"]) > MAX_CHARS or len(p["s"]) > MAX_CHARS', 'len(p["v"]) >= MAX_CHARS or len(p["s"]) >= MAX_CHARS', "build"),
    ("build: identical sides are kept", B, 'apply("drop_identical", lambda p: p["v"] == p["s"])', 'apply("drop_identical", lambda p: False)', "build"),
    ("build: exact duplicates are kept", B, "        if h & seen:", "        if False:", "build"),
    ("build: near duplicates are kept", B, 'apply("drop_near_duplicate", lambda p: id(p) in near)', 'apply("drop_near_duplicate", lambda p: False)', "build"),
    ("build: Jaccard threshold 0.5 -> 0.6", B, "JACCARD_MAX = 0.5", "JACCARD_MAX = 0.6", "build"),
    ("build: short description limit 20 -> 19", B, "MIN_DESC = 20", "MIN_DESC = 19", "build", "full"),
    ("build: quoted-fix limit 12 -> 11", B, "MIN_QUOTE = 12", "MIN_QUOTE = 11", "build", "full"),
    ("build: identifier-leak pairs are kept", B, 'apply("drop_identifier_leak", lambda p: identifier_leak(p["desc"], p["v"], p["s"]))', 'apply("drop_identifier_leak", lambda p: False)', "build"),
    ("build: cap per CVE 3 -> 4", B, "CVE_CAP, REPO_CAP = 3, 600", "CVE_CAP, REPO_CAP = 4, 600", "build"),
    ("build: cap per repo 600 -> 601", B, "CVE_CAP, REPO_CAP = 3, 600", "CVE_CAP, REPO_CAP = 3, 601", "build"),
    ("build: seed 8 -> 9", B, "SEED = 8", "SEED = 9", "build"),
    ("build: output sorted by pair only", B, 'live.sort(key=lambda p: (p["project"], p["pair"]))', 'live.sort(key=lambda p: p["pair"])', "build"),
    ("build: rank 0 (switches the pair term off)", B, '"rank": len(items) + 1', '"rank": 0', "build"),
    ("build: target text changed", B, '"target": f"VERDICT: {lab}"', '"target": f"VERDICT: {lab}\\n"', "build"),
    ("build: advisory block separator changed", B, '"user": "Advisory: " + p["desc"] + "\\n\\n" + make_user(code)', '"user": "Advisory: " + p["desc"] + "\\n" + make_user(code)', "build"),
    ("build: the raw description is used unscrubbed", B, 'p["desc"] = scrub(p["raw"])', 'p["desc"] = p["raw"]', "build", "full"),
    ("build: the X1 side is not comment-stripped", B, "x1_cmp = sorted(set(x1_dry) | {strip_comments(c) for c in x1_dry})", "x1_cmp = sorted(set(x1_dry))", "build"),
    ("build: Jaccard compared on raw text only", B, ('jv = max_jaccards([p["v"] for p in live], x1_cmp)', 'js = max_jaccards([p["s"] for p in live], x1_cmp)'),
     ('jv = max_jaccards([p["v_raw"] for p in live], x1_dry)', 'js = max_jaccards([p["s_raw"] for p in live], x1_dry)'), "build"),
    ("build: the basename rule is removed (full owner/name only)", B, "    return ALIASES.get(p) or ALIASES.get(base) or base", "    return ALIASES.get(p) or ALIASES.get(base) or p", "build"),
    ("build: the alias table is emptied", B, "    return ALIASES.get(p) or ALIASES.get(base) or base", "    return base", "build"),
    ("build: the umbrella names are not excluded", B, 'UMBRELLAS = {"android", "savannah", "infradead", "altlinux", "pengutronix"}', "UMBRELLAS = set()", "build"),
    ("build: the canon repository drop is switched off", B, 'apply("drop_x1_repo_canon", lambda p: canon(p["project"]) in x1_canon or p["project"].split("/")[-1] in UMBRELLAS)', 'apply("drop_x1_repo_canon", lambda p: False)', "build"),
    ("build: the X1 side of the repository rule is not canonicalised", B, 'x1_canon = {canon(r) for r in m0["x1_repos"]}', 'x1_canon = set(m0["x1_repos"])', "build"),
    ("build: an existing output is not refused", B, "        if t.exists():", "        if False:", "build"),
    # ---- ci_plan
    ("plan: the seed need not match the tag", P, "    if t and int(t[1]) != seed:", "    if False:", "plan"),
    ("plan: a blank seed trains seeds 1 and 2", P, "    if train and not t and seed != 0:", "    if False:", "plan"),
    ("plan: any data choice trains", P, "    if not (data == K8A_DATA or (not train and data == \"\")):", "    if False:", "plan"),
    ("plan: stage 3a runs off Spark", P, '    if machine != "spark":\n        raise SystemExit(f"plan: stage 3a runs on Spark only', '    if False:\n        raise SystemExit(f"plan: stage 3a runs on Spark only', "plan"),
    ("plan: the pre-registration is not required", P, 'K8A_VERIFIED = (K8A_PREREG, K8A_PINS,', 'K8A_VERIFIED = (K8A_PINS,', "plan"),
    ("plan: the 3a scorer file is not verified", P, '"scripts/r8_adv_score_3a.py", "scripts/r8_adv_score.py", "scripts/imp_selective.py")   # tracked and unmodified (clean_bytes) before any stage 3a plan', '"scripts/r8_adv_score.py", "scripts/imp_selective.py")   # tracked and unmodified (clean_bytes) before any stage 3a plan', "plan"),
    ("plan: the items file is not checked against its pin", P, "+ ([K8A_ITEMS] if train else [])", "+ []", "plan"),
    ("plan: the data choice carries other flags than F2", P, "    K8A_DATA: (K8A_ITEMS, PAIR_BAL),", '    K8A_DATA: (K8A_ITEMS, PAIR_BAL + " --pool-loss 1"),', "plan"),
    ("plan: tag s1 trains seed 2", P, '"adv_sft_s1": 1,', '"adv_sft_s1": 2,', "plan"),
    ("plan: the advisory scorer is optional on the stage 3a sets", P, '    if scorer != "advisory":\n        raise SystemExit("plan: stage 3a needs', '    if False:\n        raise SystemExit("plan: stage 3a needs', "plan"),
    ("plan: a second result of a (tag, set) is allowed", P, '    if found:\n        raise SystemExit(f"plan: ({tag}, ', '    if False:\n        raise SystemExit(f"plan: ({tag}, ', "plan"),
    ("plan: any tag on the stage 3a sets", P, "    if tag not in K8A_TAGS:\n        raise SystemExit(f\"plan: stage 3a tag must be", "    if False:\n        raise SystemExit(f\"plan: stage 3a tag must be", "plan"),
    # ---- ci_step.sh
    ("step: the items file is not checked against its pin", S, '    [ -n "$WANT" ] && [ "$HAVE" = "$WANT" ] || { echo "::error::$P_items_file sha256 ${HAVE:0:16} does not match acceptance/improve/k8_pins_3a.json (${WANT:0:16})"; exit 1; }', "    true", "step"),
    ("step: the 3a branch runs imp_selective.py", S, "ADV3=(scripts/r8_adv_score_3a.py --model", "ADV3=(scripts/imp_selective.py --model", "step"),
    ("step: the 3a branch loads another adapter", S, '--adapter "out/imp_$P_adapter_tag" --cases-file "$cases" --out "$OUT" --meta "ci test run=$GITHUB_RUN_ID sha=$GITHUB_SHA machine=$MACHINE advisory=$key")\n        if [ "$MACHINE" = spark ]; then\n          claim_spark; spark_env; export MEM_GB=$(need_gb test); echo "needs ${MEM_GB} GB (+10 margin) for ${P_params_b:-?}B in bf16"\n          wait_mem $((MEM_GB + 10)); gdock \'\' "${ADV3[@]}"',
     '--adapter "out/imp_base" --cases-file "$cases" --out "$OUT" --meta "ci test run=$GITHUB_RUN_ID sha=$GITHUB_SHA machine=$MACHINE advisory=$key")\n        if [ "$MACHINE" = spark ]; then\n          claim_spark; spark_env; export MEM_GB=$(need_gb test); echo "needs ${MEM_GB} GB (+10 margin) for ${P_params_b:-?}B in bf16"\n          wait_mem $((MEM_GB + 10)); gdock \'\' "${ADV3[@]}"', "step"),
    ("step: any adapter tag is scored on the 3a keys", S, 'adv_sft_s0|adv_sft_s1|adv_sft_s2) ;; *) echo "::error::$key is scored with an adv_sft_s0', '*) ;; *) echo "::error::$key is scored with an adv_sft_s0', "step"),
    ("step: only the exact result name counts as existing", S, 'found=$(ls results/ci_ev_"$P_adapter_tag"_"$key"*.json', 'found=$(ls results/ci_ev_"$P_adapter_tag"_"$key".json', "step"),
    ("step: the prereg / pins / scorers are not re-verified before a test", S, '      k8a_verified || exit 1\n      MW=$(k8a_pin "$cases")', '      MW=$(k8a_pin "$cases")', "step"),
    ("step: the case file is not checked against its 3a pin", S, '      [ -n "$MW" ] && [ "$MH" = "$MW" ] || { echo "::error::$cases sha256 ${MH:0:16} does not match acceptance/improve/k8_pins_3a.json (${MW:0:16})"; exit 1; }', "      true", "step"),
    ("step: the 3a scorer must be advisory is not enforced", S, '      [ "$P_scorer" = advisory ] || { echo "::error::$key needs the advisory scorer (got \'$P_scorer\')"; exit 1; }\n      [ "$P_model" = Qwen/Qwen3.8-27B ] || { echo "::error::$key is scored with Qwen/Qwen3.8-27B only (got \'$P_model\')"; exit 1; }\n      k8a_verified', '      true\n      [ "$P_model" = Qwen/Qwen3.8-27B ] || { echo "::error::$key is scored with Qwen/Qwen3.8-27B only (got \'$P_model\')"; exit 1; }\n      k8a_verified', "step"),
    # ---- workflow
    ("workflow: the foreign dev set is not offered", W, '          - "X1 advisory foreign dev (r8 stage 3a)"\n', "", "workflow"),
    ("workflow: the data choice is not offered", W, '          - "advisory SFT (r8 stage 3a)"\n', "", "workflow"),
    # ---- scorer 3a
    ("scorer: the adapter is not loaded", SC, "model, tok = imp.model_io.load_hf(a.model, adapter=adapter)", "model, tok = imp.model_io.load_hf(a.model, adapter=None)", "scorer"),
    ("scorer: the result does not record the adapter", SC, '    res["adapter"] = adapter', '    res["adapter"] = None', "scorer"),
    ("scorer: any adapter is accepted", SC, "    if adapter not in ADAPTERS:", "    if False:", "scorer"),
    ("scorer: an existing output is overwritten", SC, "    if out.exists():", "    if False:", "scorer"),
    ("scorer: any cases file is accepted", SC, '    if Path(a.cases_file).as_posix() not in CASE_FILES:', "    if False:", "scorer"),
    # ---- gate
    ("gate: gain threshold 0.02 -> 0.01", G, "GAIN_MIN, GAP_MIN, ON_TRACK = Fraction(2, 100), Fraction(15, 100), Fraction(88, 100)", "GAIN_MIN, GAP_MIN, ON_TRACK = Fraction(1, 100), Fraction(15, 100), Fraction(88, 100)", "gate"),
    ("gate: gap threshold 0.15 -> 0.14", G, "GAIN_MIN, GAP_MIN, ON_TRACK = Fraction(2, 100), Fraction(15, 100), Fraction(88, 100)", "GAIN_MIN, GAP_MIN, ON_TRACK = Fraction(2, 100), Fraction(14, 100), Fraction(88, 100)", "gate"),
    ("gate: on-track threshold 0.88 -> 0.87", G, "GAIN_MIN, GAP_MIN, ON_TRACK = Fraction(2, 100), Fraction(15, 100), Fraction(88, 100)", "GAIN_MIN, GAP_MIN, ON_TRACK = Fraction(2, 100), Fraction(15, 100), Fraction(87, 100)", "gate"),
    ("gate: p2.5 may equal zero", G, "    if not p2_5 > P2_5_MIN:", "    if not p2_5 >= P2_5_MIN:", "gate"),
    ("gate: the mean gain boundary is exclusive", G, "    if not mean >= base + GAIN_MIN:", "    if not mean > base + GAIN_MIN:", "gate"),
    ("gate: the min-seed boundary is exclusive", G, "    if not min_seed >= base:", "    if not min_seed > base:", "gate"),
    ("gate: the gap boundary is exclusive", G, "    low = [float(g) for g in gaps if not g >= GAP_MIN]", "    low = [float(g) for g in gaps if not g > GAP_MIN]", "gate"),
    ("gate: only the first seed's gap is checked", G, "    low = [float(g) for g in gaps if not g >= GAP_MIN]", "    low = [float(g) for g in gaps[:1] if not g >= GAP_MIN]", "gate"),
    ("gate: bootstrap seed 1 -> 2", G, "draw = np.random.default_rng(1).integers(0, k, size=(RESAMPLES, k))", "draw = np.random.default_rng(2).integers(0, k, size=(RESAMPLES, k))", "gate"),
    ("gate: the carrier is always the tuned seed mean", G, '    carrier_own = mean_own if decision == "TUNED" else base_own', "    carrier_own = mean_own", "gate"),
    ("gate: two seeds may share an adapter", G, "    if len(set(shas)) != len(shas):", "    if False:", "gate"),
    ("gate: a dirty tree is accepted", G, '(git.get("dirty") is False, "provenance git.dirty is not False (a dirty tree, or the field is missing)")', '(True, "x")', "gate"),
    ("gate: a ref other than k8 is accepted", G, '(git.get("ref") == REF, "provenance git.ref is not " + REF)', '(True, "x")', "gate"),
    ("gate: the base result need not be the stage 2a decision's", G, '    if not (isinstance(own2, dict) and own2.get("result") == sha(base_res)):', "    if False:", "gate"),
    ("gate: the pre-registration may differ from HEAD", G, '    if subprocess.run(["git", "-C", str(root), "diff", "--quiet", "HEAD", "--", str(p.resolve())], capture_output=True).returncode != 0:', "    if False:", "gate"),
    ("gate: a second registered run per (tag, set) is allowed", G, "            if n != 1:", "            if n < 1:", "gate"),
    ("gate: the foreign AUROC is computed from the own scores", G, 'f = auroc_frac([r["for_v"][t] for r in rows], [r["for_s"][t] for r in rows])', 'f = auroc_frac([r["own_v"][t] for r in rows], [r["own_s"][t] for r in rows])', "gate"),
    ("gate: the adapter of a result need not be its tag", G, '    if res.get("adapter") != adapter:', "    if False:", "gate"),
    ("gate: an existing decision is overwritten (both write-once layers removed)", G,
     ('with open(out, "x", encoding="utf-8", newline="\\n") as fh:', "    if canon.exists():\n        raise Refused"),
     ('with open(out, "w", encoding="utf-8", newline="\\n") as fh:', "    if False:\n        raise Refused"), "gate"),
]


def run_checker(root, section, full):
    args = [PY, "acceptance/improve/check_k8_stage3a.py", "--only", section] + ([] if full else ["--quick"])
    p = subprocess.run(args, cwd=root, capture_output=True, text=True, timeout=3000)
    fails = [ln.strip()[:160] for ln in p.stdout.splitlines() if ln.startswith("FAIL")]
    return p.returncode, fails


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--group", default="0/1")
    ap.add_argument("--out", default="")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--full", action="store_true")
    ap.add_argument("--section", default="", help="run only the mutants guarded by this checker section (e.g. gate)")
    a = ap.parse_args(argv)
    if a.list:
        print(len(MUTANTS))
        return 0
    gi, gn = (int(x) for x in a.group.split("/"))
    root = Path(a.root)
    results = []
    for i, m in enumerate(MUTANTS):
        name, rel, old, new, section = m[:5]
        if i % gn != gi or (a.section and section != a.section):
            continue
        f = root / rel
        orig = f.read_bytes()
        text = orig.decode("utf-8")
        pairs = list(zip(old, new)) if isinstance(old, tuple) else [(old, new)]
        bad = [o for o, _ in pairs if text.count(o) != 1]
        if bad:
            res = {"name": name, "file": rel, "status": "ANCHOR", "fails": [f"anchor occurs {text.count(bad[0])} times"]}
        else:
            mutated = text
            for o, n_ in pairs:
                mutated = mutated.replace(o, n_)
            f.write_bytes(mutated.encode("utf-8"))
            try:
                rc, fails = run_checker(root, section, a.full or "full" in m[5:])
            finally:
                f.write_bytes(orig)
            res = {"name": name, "file": rel, "old": (old[0] if isinstance(old, tuple) else old)[:90], "new": (new[0] if isinstance(new, tuple) else new)[:90], "section": section, "exit": rc,
                   "status": "KILLED" if rc != 0 else "SURVIVED", "fails": fails[:3]}
        results.append(res)
        print(f"{res['status']:9s} {name}  {res['fails'][:1]}", flush=True)
    if a.out:
        Path(a.out).write_text(json.dumps(results, indent=1))
    return 0 if all(r["status"] == "KILLED" for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
