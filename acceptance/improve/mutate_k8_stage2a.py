#!/usr/bin/env python3
"""Mutation proof of check_k8_stage2a.py: each mutant is ONE textual change to a file the checker guards; the checker must exit non-zero on it.

  python acceptance/improve/mutate_k8_stage2a.py --root DIR [--group I/N] [--out results.json]

--root is a COPY of the repository (a `git worktree add --detach`): mutants are applied in place, the original bytes are restored after each run, so never point
it at the live tree. Prints one line per mutant and writes the results as JSON. Exit 0 when every mutant was killed.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

PY = sys.executable
G, S, P, SC, W, PINS = "scripts/r8_stage2a_gate.py", "scripts/ci_step.sh", "scripts/ci_plan.py", "scripts/r8_adv_score.py", ".github/workflows/spark.yml", "acceptance/improve/k8_pins.json"

# (name, file, old, new, checker section(s))
MUTANTS = [
    ("gate: own threshold 0.78 -> 0.77", G, "OWN_MIN, GAP_MIN = Fraction(78, 100), Fraction(5, 100)", "OWN_MIN, GAP_MIN = Fraction(77, 100), Fraction(5, 100)", "gate"),
    ("gate: gap threshold 0.05 -> 0.04", G, "OWN_MIN, GAP_MIN = Fraction(78, 100), Fraction(5, 100)", "OWN_MIN, GAP_MIN = Fraction(78, 100), Fraction(4, 100)", "gate"),
    ("gate: own boundary is inclusive (< becomes <=)", G, "    if own < OWN_MIN:", "    if own <= OWN_MIN:", "gate"),
    ("gate: gap boundary is inclusive (< becomes <=)", G, "    if gap < GAP_MIN:", "    if gap <= GAP_MIN:", "gate"),
    ("gate: kill rule in floats (0.83 - 0.78 < 0.05)", G, "    if gap < GAP_MIN:", "    if float(own) - float(foreign) < 0.05:", "gate"),
    ("gate: primary set ignores dates", G, '    primary = [p for p in non if p["date"] >= CUTOFF]', "    primary = list(non)", "gate"),
    ("gate: cutoff is strict (> instead of >=)", G, '    primary = [p for p in non if p["date"] >= CUTOFF]', '    primary = [p for p in non if p["date"] > CUTOFF]', "gate"),
    ("gate: author date instead of committer date", G, 'dates[key].get("committer_date")', 'dates[key].get("author_date")', "gate"),
    ("gate: offsets ignored (wall-clock time compared as UTC)", G, "    return d.astimezone(timezone.utc)", "    return d.replace(tzinfo=timezone.utc)", "gate"),
    ("gate: case-sensitive date join (lookup key)", G, "        key = f\"{row['repo']}@{row['commit']}\".lower()", "        key = f\"{row['repo']}@{row['commit']}\"", "gate"),
    ("gate: case-sensitive date join (stored keys)", G, "        dates[k.lower()] = v", "        dates[k] = v", "gate"),
    ("gate: flagged pairs stay in the sets", G, '    non = [p for p in pairs if not (p["quotes"] or p["empty"])]', "    non = list(pairs)", "gate"),
    ("gate: only desc_quotes_fix excludes (empty descriptions stay)", G, '    non = [p for p in pairs if not (p["quotes"] or p["empty"])]', '    non = [p for p in pairs if not p["quotes"]]', "gate"),
    ("gate: a non-blank adapter in the provenance is accepted", G, '(inp.get("adapter") == "", "provenance inputs.adapter is not blank (a base-model run has no adapter)")', "(True, \"x\")", "gate"),
    ("gate: a non-blank adapter in the manifest is accepted", G, '        if e["adapter"] != "":', '        if False:', "gate"),
    ("gate: a ref other than refs/heads/k8 is accepted", G, '(git.get("ref") == REF, "provenance git.ref is not " + REF)', '(True, "x")', "gate"),
    ("gate: a dirty tree is accepted", G, '(git.get("dirty") is False, "provenance git.dirty is not False (a dirty tree, or the field is missing)")', '(True, "x")', "gate"),
    ("gate: provenance cases sha not compared with the pin", G, '(prov.get("cases_file_sha256") == pin, f"provenance cases_file_sha256 is not the pinned sha256 of {rel}")', '(True, "x")', "gate"),
    ("gate: an unpinned / changed case file is accepted", G, "    if have != want:", "    if False:", "gate"),
    ("gate: a second registered result per set is allowed", G, "        if n != 1:", "        if n < 1:", "gate"),
    ("gate: an existing output is overwritten (both write-once layers removed)", G,
     ('with open(out, "x", encoding="utf-8", newline="\\n") as fh:', "    if canon.exists():\n        raise Refused"),
     ('with open(out, "w", encoding="utf-8", newline="\\n") as fh:', "    if False:\n        raise Refused"), "gate"),
    ("gate: any --out path accepted", G, "    if out is not None and Path(out).resolve() != canon:", "    if False:", "gate"),
    ("gate: pre-registration need not be tracked", G, '    if subprocess.run(["git", "-C", str(root), "ls-files", "--error-unmatch", "--", str(p.resolve())], capture_output=True).returncode != 0:', "    if False:", "gate"),
    ("gate: pre-registration may differ from HEAD", G, '    if subprocess.run(["git", "-C", str(root), "diff", "--quiet", "HEAD", "--", str(p.resolve())], capture_output=True).returncode != 0:', "    if False:", "gate"),
    ("gate: pair rows need not match the case project", G, '        if str(row.get("repo", "")).strip().lower() != proj.lower():', "        if False:", "gate"),
    ("gate: tertile index 3*rank//n -> 3*rank//(n+1)", G, "if 3 * r // n == k", "if 3 * r // (n + 1) == k", "gate"),
    ("gate: bootstrap pair seed 0 -> 2", G, "idx = np.random.default_rng(0).integers(0, n, size=(RESAMPLES, n))", "idx = np.random.default_rng(2).integers(0, n, size=(RESAMPLES, n))", "gate"),
    ("gate: bootstrap cluster seed 1 -> 3", G, "draw = np.random.default_rng(1).integers(0, k, size=(RESAMPLES, k))", "draw = np.random.default_rng(3).integers(0, k, size=(RESAMPLES, k))", "gate"),
    ("gate: cluster key not lower-cased", G, '"cluster": proj.lower(),', '"cluster": proj,', "gate"),
    ("gate: label_rule taken from the case, not checked against pairs.jsonl", G, '        if v.get("label_rule") != row.get("label_rule") or s.get("label_rule") != row.get("label_rule"):', "        if False:", "gate"),
    ("gate: foreign AUROC computed from the own scores", G, 'p["for_v"], p["for_s"] = for_p[(p["ids"]["foreign"]["V"], "VULNERABLE")], for_p[(p["ids"]["foreign"]["S"], "SAFE")]',
     'p["for_v"], p["for_s"] = p["own_v"], p["own_s"]', "gate"),
    ("scorer: the label is added to the description", SC, 'score_one(imp, model, tok, c["code"], c["description"])', 'score_one(imp, model, tok, c["code"], c["description"] + c["label"])', "scorer"),
    ("scorer: the pair id is added to the description", SC, 'score_one(imp, model, tok, c["code"], c["description"])', 'score_one(imp, model, tok, c["code"], c["description"] + c["pair"])', "scorer"),
    ("scorer: the project is added to the code", SC, 'score_one(imp, model, tok, c["code"], c["description"])', 'score_one(imp, model, tok, c["code"] + c["project"], c["description"])', "scorer"),
    ("scorer: advisory block text changed", SC, 'ADVISORY_TEMPLATE = "Advisory: %s\\n\\n"', 'ADVISORY_TEMPLATE = "Advisory - %s\\n\\n"', "scorer"),
    ("scorer: advisory block appended instead of prepended", SC, "    return ADVISORY_TEMPLATE % description + imp.make_user(code)", "    return imp.make_user(code) + ADVISORY_TEMPLATE % description", "scorer"),
    ("scorer: model loaded with an adapter option", SC, '    ap.add_argument("--meta", default="")', '    ap.add_argument("--meta", default="")\n    ap.add_argument("--adapter", default=None)', "scorer"),
    ("scorer: an existing output is overwritten", SC, '    if out.exists():', "    if False:", "scorer"),
    ("scorer: verdict candidates swapped", SC, 'sv = imp.se.mean_logp(model, tok, prompt_ids, imp.se.CAND["VULNERABLE"])', 'sv = imp.se.mean_logp(model, tok, prompt_ids, imp.se.CAND["SAFE"])', "scorer"),
    ("plan: the advisory scorer is allowed on every set", P, '    if scorer == "advisory" and not on_adv:', "    if False:", "plan"),
    ("plan: a non-blank tag is accepted", P, "    if tag:\n        raise SystemExit(f\"plan: the X1 advisory sets are scored with a blank tag", "    if False:\n        raise SystemExit(f\"plan: the X1 advisory sets are scored with a blank tag", "plan"),
    ("plan: steps other than test only accepted", P, "    if steps != \"test only\":\n        raise SystemExit(f\"plan: the X1 advisory sets", "    if False:\n        raise SystemExit(f\"plan: the X1 advisory sets", "plan"),
    ("plan: another model accepted", P, "    if model != K6_MODEL:\n        raise SystemExit(f\"plan: the X1 advisory sets", "    if False:\n        raise SystemExit(f\"plan: the X1 advisory sets", "plan"),
    ("plan: the selective scorer accepted", P, '    if scorer != "advisory":\n        raise SystemExit("plan: the X1 advisory sets need', '    if False:\n        raise SystemExit("plan: the X1 advisory sets need', "plan"),
    ("plan: a CoT data choice accepted", P, '    if data not in ("", "answer-only, length-matched PrimeVul"):', "    if False:", "plan"),
    ("plan: the pre-registration is not required", P, 'K8_VERIFIED = (K8_PREREG, K8_PINS, "scripts/r8_adv_score.py", "scripts/imp_selective.py")', 'K8_VERIFIED = (K8_PINS, "scripts/r8_adv_score.py", "scripts/imp_selective.py")', "plan"),
    ("plan: the scorer file is not verified", P, 'K8_VERIFIED = (K8_PREREG, K8_PINS, "scripts/r8_adv_score.py", "scripts/imp_selective.py")', 'K8_VERIFIED = (K8_PREREG, K8_PINS, "scripts/imp_selective.py")', "plan"),
    ("plan: verification by git even in CI (clean_bytes bypassed)", P, "        if not tracked_clean(rel):\n            raise SystemExit(f\"plan: the X1 advisory sets need", "        if not git_clean(rel):\n            raise SystemExit(f\"plan: the X1 advisory sets need", "plan"),
    ("plan: pins not compared with the case file", P, "        if have != want:\n            raise SystemExit(f\"plan: {rel} does not hash", "        if False:\n            raise SystemExit(f\"plan: {rel} does not hash", "plan"),
    ("plan: a second result of a set is allowed", P, "    if found:\n        raise SystemExit(f\"plan: {key} already has a result", "    if False:\n        raise SystemExit(f\"plan: {key} already has a result", "plan"),
    ("plan: only the slug's own result name counts", P, 'found = sorted(_glob.glob(f"results/ci_ev_*_{key}*.json"))', 'found = sorted(_glob.glob(f"results/ci_ev_qwen3.8-27b_{key}.json"))', "plan"),
    ("plan: the advisory scorer flag is ignored", P, '    if env.get("SCORER", "").startswith("advisory"):', '    if False:', "plan"),
    ("plan: the foreign set maps to the own case file", P, '"x1advown": "results/k8/x1_adv_cases.json", "x1advforeign": "results/k8/x1_adv_foreign_cases.json",', '"x1advown": "results/k8/x1_adv_cases.json", "x1advforeign": "results/k8/x1_adv_cases.json",', "plan"),
    ("step: the pinned-case check is removed", S, '      [ -n "$MW" ] && [ "$MH" = "$MW" ] || { echo "::error::$cases sha256 ${MH:0:16} does not match acceptance/improve/k8_pins.json (${MW:0:16})"; exit 1; }', "      true", "step"),
    ("step: a second result of a set is allowed", S, '      [ -z "$found" ] || { echo "::error::$found already exists: $key is scored once', '      [ -z "$found" ] || true || { echo "::error::$found already exists: $key is scored once', "step"),
    ("step: only the slug's own result name counts", S, 'found=$(ls results/ci_ev_*_"$key"*.json 2>/dev/null | head -1 || true)', 'found=$(ls results/ci_ev_qwen3.8-27b_"$key".json 2>/dev/null | head -1 || true)', "step"),
    ("step: a non-blank adapter tag is accepted", S, '      [ -z "$P_adapter_tag" ] || { echo "::error::$key is scored with a blank adapter tag', '      true || { echo "::error::$key is scored with a blank adapter tag', "step"),
    ("step: the selective scorer is accepted for the advisory sets", S, '      [ "$P_scorer" = advisory ] || { echo "::error::$key needs the advisory scorer', '      true || { echo "::error::$key needs the advisory scorer', "step"),
    ("step: the pre-registration is not re-verified", S, "for f in acceptance/improve/R8_STAGE2A_PREREG_2026-12-04.md acceptance/improve/k8_pins.json scripts/r8_adv_score.py scripts/imp_selective.py; do",
     "for f in acceptance/improve/k8_pins.json scripts/r8_adv_score.py scripts/imp_selective.py; do", "step"),
    ("step: the advisory branch runs imp_selective.py", S, "ADV=(scripts/r8_adv_score.py --model", "ADV=(scripts/imp_selective.py --model", "step"),
    ("workflow: the advisory scorer option is missing", W, '          - "advisory (r8 stage 2a; base model only)"\n', "", "workflow"),
    ("workflow: the foreign test set is missing", W, '          - "X1 advisory foreign (r8 stage 2a; base zero-shot)"\n', "", "workflow"),
    ("pins: the own case file pin is wrong", PINS, '"results/k8/x1_adv_cases.json": "e09af4d2', '"results/k8/x1_adv_cases.json": "f09af4d2', "files"),
]


def run_checker(root, section):
    args = [PY, "acceptance/improve/check_k8_stage2a.py", "--only", section]
    p = subprocess.run(args, cwd=root, capture_output=True, text=True, timeout=1500)
    fails = [l.strip()[:160] for l in p.stdout.splitlines() if l.startswith("FAIL")]
    return p.returncode, fails


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--group", default="0/1")
    ap.add_argument("--out", default="")
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args(argv)
    if a.list:
        print(len(MUTANTS))
        return 0
    gi, gn = (int(x) for x in a.group.split("/"))
    root = Path(a.root)
    results = []
    for i, (name, rel, old, new, section) in enumerate(MUTANTS):
        if i % gn != gi:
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
                rc, fails = run_checker(root, section)
            finally:
                f.write_bytes(orig)
            res = {"name": name, "file": rel, "old": (old[0] if isinstance(old, tuple) else old)[:90], "new": (new[0] if isinstance(new, tuple) else new)[:90], "section": section, "exit": rc, "status": "KILLED" if rc != 0 else "SURVIVED", "fails": fails[:3]}
        results.append(res)
        print(f"{res['status']:9s} {name}  {res['fails'][:1]}", flush=True)
    if a.out:
        Path(a.out).write_text(json.dumps(results, indent=1))
    return 0 if all(r["status"] == "KILLED" for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
