#!/usr/bin/env python3
"""Build results/m1_cases.json: the round-5 live benchmark M1 as 808 cases (404 main pairs).

Source: the frozen ~/missions/cyberdef-live-m0 (commit 57dc419), releases/R2026-01 .. R2026-10 / pairs.jsonl.
pre_code -> VULNERABLE, post_code -> SAFE, each passed through imp_build_vsp.strip_comments and nothing else (the same
preprocessing the VSP-T builder applies). The sha256 of every source pairs.jsonl is recorded in stats.source_sha256.
The output is untracked and gitignored; its sha256 is pinned in acceptance/improve/k5_pins.json (scripts/imp_build_vsp_k5.py
writes the pins). The source repository is read only. Acceptance contract: acceptance/improve/check_m1_cases.py.

  .venv/bin/python scripts/imp_build_m1_cases.py [--m1-root DIR] [--out FILE]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True
from imp_build_vsp import strip_comments  # noqa: E402

M1_COMMIT = "57dc419"
RELEASES = [f"R2026-{m:02d}" for m in range(1, 11)]
NOTE = ("M1 live benchmark (round 5): 404 main pairs of releases R2026-01..R2026-10 of the frozen cyberdef-live-m0 "
        f"(commit {M1_COMMIT}); pre_code = VULNERABLE, post_code = SAFE, comments stripped with imp_build_vsp.strip_comments; "
        "finals and base only, never a pilot; built by scripts/imp_build_m1_cases.py")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--m1-root", default=os.environ.get("K5_M1_ROOT") or str(Path.home() / "missions/cyberdef-live-m0"))
    ap.add_argument("--out", default=str(ROOT / "results/m1_cases.json"))
    a = ap.parse_args(argv)
    root = Path(a.m1_root)
    shas, cases, n = {}, [], 0
    for rel in RELEASES:
        p = root / "releases" / rel / "pairs.jsonl"
        if not p.is_file():
            sys.exit(f"missing source file {p}")
        shas[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
        for line in p.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            for lab, key in (("VULNERABLE", "pre_code"), ("SAFE", "post_code")):
                code = strip_comments(r[key])
                cases.append({"id": f"m1:{rel}:{n}:{lab[0]}", "code": code, "code_chars": len(code),
                              "lines": code.count("\n") + 1, "label": lab, "pair": f"m1p{n}", "project": r["repo"],
                              "cwe": [r["cwe"]], "truncated": False, "source": rel})
            n += 1
    out = {"split": "M1 live benchmark R2026-01..10", "note": NOTE, "seed": 0, "salt": "",
           "stats": {"m1_commit": M1_COMMIT, "pairs": n, "cases": len(cases), "source_sha256": shas}, "cases": cases}
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(out, indent=1, sort_keys=True), encoding="utf-8", newline="\n")
    print(f"wrote {len(cases)} cases from {n} pairs to {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
