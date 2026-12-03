#!/usr/bin/env python3
"""Write the X1 label-audit sheet: 120 M1 pairs (60 from R2026-01..08, 60 from R2026-09..10), fixed seed 8.

  python scripts/r8_make_audit.py [--out audit/r8_x1_audit_120.csv] [--m0-root DIR]

The pairs are the 395 kept pairs of the pinned results/m1_dev_cases.json and results/m1_test_cases.json. Every cell is a fact
about the pair taken from the frozen release rows (cyberdef-live-m0 57dc419); the verdict columns label_ok, decidable_fn,
decidable_ctx, needs, notes are written EMPTY (a human fills them: owner decision O2). No model output appears anywhere.
Rule: dev = random.Random(8).sample(sorted dev pair numbers, 60), then test = .sample(sorted test pair numbers, 60) from the same
generator, then the 120 are shuffled by that generator. The output is write-once.
"""
import argparse
import csv
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SEED = 8
HEADER = ["id", "pair", "month", "repo", "commit_url", "file", "func_name", "cwe", "label_rule", "label_ok",
          "decidable_fn", "decidable_ctx", "needs", "notes"]


def pair_numbers(path):
    cs = json.load(open(path))["cases"]
    return sorted({int(c["pair"][3:]) for c in cs})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "audit/r8_x1_audit_120.csv"))
    ap.add_argument("--m0-root", default=str(Path.home() / "missions/cyberdef-live-m0"))
    a = ap.parse_args()
    out = Path(a.out)
    if out.exists():
        sys.exit(f"{out} exists; the audit sheet is write-once (a human fills it)")
    rows, n = {}, 0
    for m in range(1, 11):
        rel = f"R2026-{m:02d}"
        for line in open(Path(a.m0_root) / f"releases/{rel}/pairs.jsonl", encoding="utf-8"):
            if line.strip():
                rows[n] = (rel, json.loads(line))
                n += 1
    dev = pair_numbers(ROOT / "results/m1_dev_cases.json")
    test = pair_numbers(ROOT / "results/m1_test_cases.json")
    rng = random.Random(SEED)
    pick = rng.sample(dev, 60) + rng.sample(test, 60)
    rng.shuffle(pick)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "x", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=HEADER, lineterminator="\n")
        w.writeheader()
        for k in pick:
            rel, r = rows[k]
            w.writerow({"id": r["id"], "pair": f"m1p{k}", "month": rel, "repo": r["repo"],
                        "commit_url": f"https://github.com/{r['repo']}/commit/{r['commit']}", "file": r["file"],
                        "func_name": r["func_name"], "cwe": r["cwe"], "label_rule": r["label_rule"],
                        "label_ok": "", "decidable_fn": "", "decidable_ctx": "", "needs": "", "notes": ""})
    print(f"wrote {len(pick)} rows to {out}")


if __name__ == "__main__":
    main()
