#!/usr/bin/env python3
"""Build the round-6 M1 dev / test split. No arguments.

  .venv/bin/python scripts/imp_build_m1_split.py

Input : results/m1_cases.json (sha256 pinned in acceptance/improve/k5_pins.json) and the three train items files
        results/vsp_sft_items.json, results/vsp_sft_k2_items.json, results/vsp_sft_k4b_items.json.
Rule  : a pair (the two cases sharing "pair") is DROPPED when either case, raw or comment-stripped, has a whitespace-normalised
        sha256 equal to that of any train item code (raw or comment-stripped), or a max token Jaccard >= 0.5 (raw token sets or
        identifier-normalised, imp_build_vsp_k5.max_jaccards) against the train item codes.
        Kept pairs of R2026-01..08 -> results/m1_dev_cases.json; R2026-09..10 -> results/m1_test_cases.json.
        Case dicts are copied unchanged, in m1_cases.json order.
Writes: both case files (untracked, gitignored) and acceptance/improve/k6_pins.json (sha256 of the three train files and both outputs).
Acceptance: acceptance/improve/check_m1_split.py. No VSP-T result or score file is opened.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True
from imp_build_vsp_k5 import hash_set, max_jaccards, norm_hash, JACCARD_MAX  # noqa: E402
from imp_build_vsp import strip_comments  # noqa: E402

M1_CASES = "results/m1_cases.json"
TRAIN = ["results/vsp_sft_items.json", "results/vsp_sft_k2_items.json", "results/vsp_sft_k4b_items.json"]
DEV, TEST = "results/m1_dev_cases.json", "results/m1_test_cases.json"
K5_PINS = ROOT / "acceptance/improve/k5_pins.json"
K6_PINS = ROOT / "acceptance/improve/k6_pins.json"
MONTHS = [f"R2026-{m:02d}" for m in range(1, 11)]
DEV_MONTHS, TEST_MONTHS = MONTHS[:8], MONTHS[8:]
SPLIT_NOTE = ("M1 round-6 split ({name}, releases {lo}..{hi}): pairs of results/m1_cases.json minus every pair that hash-equals or has "
              "token Jaccard >= 0.5 to an item of the SFT train files (vsp_sft_items, vsp_sft_k2_items, vsp_sft_k4b_items); "
              "built by scripts/imp_build_m1_split.py; cases copied unchanged")


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    for rel in [M1_CASES] + TRAIN:
        if not (ROOT / rel).is_file():
            sys.exit(f"{rel} is missing")
    m1sha = sha(ROOT / M1_CASES)
    pinned = json.loads(K5_PINS.read_text(encoding="utf-8")).get(M1_CASES)
    if pinned != m1sha:
        sys.exit(f"{M1_CASES} sha256 {m1sha} is not its pin in k5_pins.json ({pinned})")
    m1 = json.loads((ROOT / M1_CASES).read_text(encoding="utf-8"))
    cases = m1["cases"]
    train_sha = {k: sha(ROOT / k) for k in TRAIN}
    train = []
    for k in TRAIN:
        train += [it["code"] for it in json.loads((ROOT / k).read_text(encoding="utf-8"))["items"]]
    hs = hash_set(train)
    jac = dict(zip((c["id"] for c in cases), max_jaccards([c["code"] for c in cases], train)))
    pairs = {}
    for c in cases:
        pairs.setdefault(c["pair"], []).append(c)
    dropped = {}
    for pid, cs in pairs.items():
        if any(norm_hash(c["code"]) in hs or norm_hash(strip_comments(c["code"])) in hs for c in cs):
            dropped[pid] = "hash"
        elif any(jac[c["id"]] >= JACCARD_MAX for c in cs):
            dropped[pid] = "jaccard"
    kept = [c for c in cases if c["pair"] not in dropped]
    outs = {"dev": (DEV, DEV_MONTHS, [c for c in kept if c["source"] in DEV_MONTHS]),
            "test": (TEST, TEST_MONTHS, [c for c in kept if c["source"] in TEST_MONTHS])}
    pins = dict(train_sha)
    summary = {}
    for name, (rel, months, cs) in outs.items():
        stats = {"m1_cases_sha256": m1sha, "train_sha256": train_sha,
                 "pairs_per_month": {m: len({c["pair"] for c in cs if c["source"] == m}) for m in months},
                 "dropped_pairs": sorted(dropped), "dropped_reasons": dict(sorted(dropped.items())),
                 "kept_pairs": len({c["pair"] for c in cs}), "kept_cases": len(cs)}
        obj = {"split": f"m1_{name}", "note": SPLIT_NOTE.format(name=name, lo=months[0], hi=months[-1]),
               "seed": m1.get("seed", 0), "salt": m1.get("salt", ""), "stats": stats, "cases": cs}
        (ROOT / rel).write_text(json.dumps(obj, indent=1), encoding="utf-8", newline="\n")
        pins[rel] = sha(ROOT / rel)
        summary[name] = (stats["kept_pairs"], len(cs))
    K6_PINS.write_text(json.dumps(pins, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    n_dev = sum(1 for p in dropped if pairs[p][0]["source"] in DEV_MONTHS)
    print(f"dropped {len(dropped)} pairs ({n_dev} dev, {len(dropped) - n_dev} test): {sorted(dropped)}")
    print(f"dev {summary['dev'][0]} pairs / {summary['dev'][1]} cases; test {summary['test'][0]} pairs / {summary['test'][1]} cases")
    print("pins:", json.dumps(pins, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
