#!/usr/bin/env python3
"""Round 6 must not touch the trainer, the sampler, the scorers, the round-5 builders / gate or the M1 case builder.

Usage:
  .venv/bin/python acceptance/improve/check_k6_untouched.py [--root DIR] [--base-a REV] [--base-b REV]   exit 0 only if nothing was touched
  .venv/bin/python acceptance/improve/check_k6_untouched.py --selftest                                  temp repo; one-byte edits must fail

Checks (one failure line each): `git diff REV -- <file>` is empty (working tree and index included) and the file exists, for
  REV 7827fec: scripts/imp_train.py, src/cyberdef/imp_pairs.py, scripts/imp_selective.py, scripts/imp_verdict.py
  REV e064d2e: scripts/imp_build_m1_cases.py, scripts/imp_k5_gate.py, scripts/imp_build_vsp_k5.py, scripts/imp_build_vsp.py
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASE_A, BASE_B = "7827fec", "e064d2e"
GROUP_A = ["scripts/imp_train.py", "src/cyberdef/imp_pairs.py", "scripts/imp_selective.py", "scripts/imp_verdict.py"]
GROUP_B = ["scripts/imp_build_m1_cases.py", "scripts/imp_k5_gate.py", "scripts/imp_build_vsp_k5.py", "scripts/imp_build_vsp.py"]


def git(root, *args):
    return subprocess.run(["git", *args], cwd=root, capture_output=True, text=True)


def run(root, base_a=BASE_A, base_b=BASE_B):
    """list of (code, message)."""
    root = Path(root)
    fails = []
    for rev, paths in ((base_a, GROUP_A), (base_b, GROUP_B)):
        if git(root, "rev-parse", "--verify", rev + "^{commit}").returncode != 0:
            fails.append(("BASE", f"git cannot resolve {rev} in {root}"))
            continue
        for p in paths:
            if not (root / p).is_file():
                fails.append(("MISSING", f"{p} does not exist"))
        d = git(root, "diff", rev, "--name-only", "--", *paths)
        if d.returncode != 0:
            fails.append(("GIT", f"git diff {rev} failed: {d.stderr.strip()[:120]}"))
        for name in sorted(set(d.stdout.split())):
            fails.append(("DIFF", f"{name} differs from {rev}"))
    return fails


def selftest():
    tmp = Path(tempfile.mkdtemp(prefix="k6untouched_"))
    bad = []
    try:
        def sh(*a):
            r = git(tmp, "-c", "user.name=t", "-c", "user.email=t@t", *a)
            assert r.returncode == 0, r.stderr
        sh("init", "-q")
        for p in GROUP_A:
            f = tmp / p
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(f"# {p}\nX = 1\n", encoding="utf-8")
        sh("add", "-A")
        sh("commit", "-q", "-m", "a")
        base_a = git(tmp, "rev-parse", "HEAD").stdout.strip()
        for p in GROUP_B:
            f = tmp / p
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(f"# {p}\nY = 2\n", encoding="utf-8")
        (tmp / "scripts/ci_plan.py").write_text("legit change\n", encoding="utf-8")
        sh("add", "-A")
        sh("commit", "-q", "-m", "b")
        base_b = git(tmp, "rev-parse", "HEAD").stdout.strip()

        def trial(name, expect, mutate=None, undo=None):
            if mutate:
                mutate()
            f = run(tmp, base_a, base_b)
            codes = {c for c, _ in f}
            ok = (not f) if expect is None else expect in codes
            print(("ok   " if ok else "FAIL ") + f"{name}: {sorted(codes) or 'clean'}", flush=True)
            if not ok:
                bad.append(name)
            if undo:
                undo()
        trial("untouched temp repo (ci_plan.py may change) is clean", None, lambda: (tmp / "scripts/ci_plan.py").write_text("another\n"))
        for p in GROUP_A + GROUP_B:
            t = tmp / p
            orig = t.read_bytes()
            trial(f"mutant: a one-byte edit of {p}", "DIFF", lambda t=t, o=orig: t.write_bytes(o + b" "), lambda t=t, o=orig: t.write_bytes(o))
        t = tmp / GROUP_A[0]
        orig = t.read_bytes()
        trial("mutant: scripts/imp_train.py staged (index) with a change", "DIFF", lambda: (t.write_bytes(orig + b"#"), sh("add", GROUP_A[0])),
              lambda: (sh("reset", "-q", GROUP_A[0]), t.write_bytes(orig)))
        t = tmp / GROUP_B[1]
        orig = t.read_bytes()
        trial("mutant: scripts/imp_k5_gate.py deleted", "MISSING", t.unlink, lambda: t.write_bytes(orig))
        f = run(tmp, "deadbeef0", base_b)
        ok = any(c == "BASE" for c, _ in f)
        print(("ok   " if ok else "FAIL ") + f"unknown revision: {sorted({c for c, _ in f})}", flush=True)
        if not ok:
            bad.append("unknown revision")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("check_k6_untouched selftest " + ("PASS" if not bad else f"FAIL {bad}"))
    return 0 if not bad else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--base-a", default=BASE_A)
    ap.add_argument("--base-b", default=BASE_B)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    f = run(a.root, a.base_a, a.base_b)
    for code, msg in f:
        print(f"FAIL {code} - {msg}")
    print("RESULT: " + ("FAIL" if f else "PASS") + f" ({len(f)} failures)")
    return 1 if f else 0


if __name__ == "__main__":
    sys.exit(main())
