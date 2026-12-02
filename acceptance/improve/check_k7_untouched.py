#!/usr/bin/env python3
"""Round 7 must leave the scorer, prompt, pair sampler, baselines, the round-6 gate / target / pre-registration / pins / decision and the
20 round-6 M1-dev result and provenance files byte-identical (criteria C10 and C14), and may modify only the files the plan lists.

Usage:
  .venv/bin/python acceptance/improve/check_k7_untouched.py [--root DIR] [--base REV]     exit 0 only if nothing was touched
  .venv/bin/python acceptance/improve/check_k7_untouched.py --selftest                     temp repo; one-byte edits must fail

Base = k6 at 6141cc5 (the commit the k7 branch starts from; the plan says 5fd0caa, which holds the same bytes for every file listed here).
Checks (one failure line each):
  DIFF      `git diff REV -- <file>` is empty (working tree and index included) and the file exists, for: scripts/imp_selective.py,
            scripts/selective_eval.py, src/cyberdef/evaluate.py, src/cyberdef/imp_pairs.py, scripts/imp_verdict.py, scripts/imp_k6_gate.py,
            scripts/imp_k6_target.py, the round-6 pre-registration, acceptance/improve/k6_pins.json, results/k6 (the directory), the 20
            round-6 ci_ev_*_m1dev result + provenance files, every acceptance/improve/check_k6_*.py / k6_*.py / k5_*.py / check_k5_*.py
            checker and the other builders listed in UNTOUCHED.
  UNLISTED  a tracked file outside ALLOWED_CHANGES (ci_plan.py, ci_step.sh, spark.yml, imp_train.py, imp_k6_report.py, MUTATION_PROOF.md,
            .gitignore) differs from REV (an added file is fine; a modified or deleted one is not)
  DATA      the untracked data files results/m1_dev_cases.json, m1_test_cases.json, m1_cases.json and the three train item files still hash
            to the sha256 in acceptance/improve/k6_pins.json / k5_pins.json (git cannot see them)
  M1TEST    no file whose name contains "m1test" exists under results/ (any depth up to 3) and no M1-test result under out/ (C14)
  BRANCH    the branch k6 still points at REV
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASE = "6141cc5"
TAGS9 = ["vsp_sft_r1", "vsp_sft_r1_s1", "vsp_sft_r1_s2", "vsp_sft_r2", "vsp_sft_r2_s1", "vsp_sft_r2_s2", "vsp_final_k4b", "vsp_final_k4b_s1",
         "vsp_final_k4b_s2_r2"]
DEV20 = [f"results/ci_ev_{t}_m1dev.json{s}" for t in ["qwen3.8-27b"] + TAGS9 for s in ("", ".provenance.json")]
UNTOUCHED = ["scripts/imp_selective.py", "scripts/selective_eval.py", "src/cyberdef/evaluate.py", "src/cyberdef/imp_pairs.py",
             "scripts/imp_verdict.py", "scripts/imp_k6_gate.py", "scripts/imp_k6_target.py", "acceptance/improve/VSP_SFT_R6_PREREG_2026-12-02.md",
             "acceptance/improve/k6_pins.json", "results/k6"] + DEV20
ALLOWED_CHANGES = {"scripts/ci_plan.py", "scripts/ci_step.sh", ".github/workflows/spark.yml", "scripts/imp_train.py", "scripts/imp_k6_report.py",
                   "acceptance/improve/MUTATION_PROOF.md", ".gitignore"}
DATA_PINS = [("acceptance/improve/k6_pins.json", ["results/m1_dev_cases.json", "results/m1_test_cases.json", "results/vsp_sft_items.json",
                                                   "results/vsp_sft_k2_items.json", "results/vsp_sft_k4b_items.json"]),
             ("acceptance/improve/k5_pins.json", ["results/m1_cases.json"])]


def git(root, *args):
    return subprocess.run(["git", *args], cwd=root, capture_output=True, text=True)


def run(root, base=BASE, untouched=None, allowed=None, data_pins=None, check_dev=True):
    root = Path(root)
    fails = []
    if git(root, "rev-parse", "--verify", base + "^{commit}").returncode != 0:
        return [("BASE", f"git cannot resolve {base} in {root}")]
    files = list(UNTOUCHED if untouched is None else untouched)
    if untouched is None:
        r = git(root, "ls-tree", "--name-only", "-r", base, "--", "acceptance/improve")
        files += [x for x in r.stdout.split() if Path(x).name.startswith(("check_k5_", "check_k6_", "k5_", "k6_"))]
    for p in files:
        at_base = git(root, "cat-file", "-e", f"{base}:{p}").returncode == 0 or git(root, "ls-tree", base, "--", p).stdout.strip()
        if not at_base:
            continue   # a listed path that never existed at the base is not an invariant
        if not (root / p).exists():
            fails.append(("MISSING", f"{p} does not exist"))
    d = git(root, "diff", base, "--name-only", "--", *files)
    if d.returncode != 0:
        fails.append(("GIT", f"git diff {base} failed: {d.stderr.strip()[:120]}"))
    for name in sorted(set(d.stdout.split())):
        fails.append(("DIFF", f"{name} differs from {base}"))
    ok = set(ALLOWED_CHANGES if allowed is None else allowed)
    ch = git(root, "diff", base, "--name-status", "--no-renames")
    for line in ch.stdout.splitlines():
        st, _, name = line.partition("\t")
        if st != "A" and name not in ok:
            fails.append(("UNLISTED", f"{name} ({st}) is modified or deleted but is not in the list of files round 7 may change"))
    for pinfile, keys in (DATA_PINS if data_pins is None else data_pins):
        try:
            pins = json.loads((root / pinfile).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            fails.append(("DATA", f"cannot read {pinfile}"))
            continue
        for k in keys:
            f = root / k
            if not f.is_file():
                fails.append(("DATA", f"{k} is missing"))
            elif hashlib.sha256(f.read_bytes()).hexdigest() != pins.get(k):
                fails.append(("DATA", f"{k} no longer hashes to its pin in {pinfile}"))
    if check_dev:
        for sub in ("results", "out"):
            base_dir = root / sub
            if base_dir.is_dir():
                for p in base_dir.rglob("*"):
                    if "m1test" in p.name.lower() and len(p.relative_to(root).parts) <= 4:
                        fails.append(("M1TEST", f"{p.relative_to(root)} exists: M1-test must not be read before the committed K7 decision"))
    b = git(root, "rev-parse", "--verify", "refs/heads/k6")
    if b.returncode != 0 or not b.stdout.strip().startswith(git(root, "rev-parse", base).stdout.strip()[:7]):
        fails.append(("BRANCH", f"refs/heads/k6 does not point at {base}"))
    return fails


def selftest():
    tmp = Path(tempfile.mkdtemp(prefix="k7untouched_"))
    bad = []
    try:
        def sh(*a):
            r = git(tmp, "-c", "user.name=t", "-c", "user.email=t@t", *a)
            assert r.returncode == 0, r.stderr
        sh("init", "-q", "-b", "k6")
        listed = ["scripts/imp_selective.py", "scripts/imp_k6_gate.py", "results/k6/gate_decision.json",
                  "results/ci_ev_vsp_sft_r2_m1dev.json", "acceptance/improve/check_k6_gate.py"]
        for p in listed + ["scripts/ci_plan.py", "scripts/other.py"]:
            f = tmp / p
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(f"# {p}\nX = 1\n", encoding="utf-8")
        sh("add", "-A")
        sh("commit", "-q", "-m", "a")
        base = git(tmp, "rev-parse", "HEAD").stdout.strip()
        sh("branch", "k7")
        sh("checkout", "-q", "k7")
        allowed = {"scripts/ci_plan.py"}

        def go(**kw):
            return run(tmp, base, untouched=listed, allowed=allowed, data_pins=[], **kw)

        def trial(name, expect, mutate=None, undo=None, **kw):
            if mutate:
                mutate()
            f = go(**kw)
            codes = {c for c, _ in f}
            ok = (not f) if expect is None else expect in codes
            print(("ok   " if ok else "FAIL ") + f"{name}: {sorted(codes) or 'clean'}", flush=True)
            if not ok:
                bad.append(name)
            if undo:
                undo()
        trial("clean tree (an allowed file edited, a new file added)", None,
              lambda: ((tmp / "scripts/ci_plan.py").write_text("legit\n"), (tmp / "scripts/new.py").write_text("n\n")))
        for p in listed:
            t = tmp / p
            orig = t.read_bytes()
            trial(f"mutant: a one-byte edit of {p}", "DIFF", lambda t=t, o=orig: t.write_bytes(o + b" "), lambda t=t, o=orig: t.write_bytes(o))
        t = tmp / "scripts/other.py"
        orig = t.read_bytes()
        trial("mutant: an unlisted tracked file edited", "UNLISTED", lambda: t.write_bytes(orig + b"#"), lambda: t.write_bytes(orig))
        trial("mutant: an unlisted tracked file deleted", "UNLISTED", t.unlink, lambda: t.write_bytes(orig))
        t = tmp / "scripts/imp_selective.py"
        orig = t.read_bytes()
        trial("mutant: the scorer staged with a change", "DIFF", lambda: (t.write_bytes(orig + b"#"), sh("add", "scripts/imp_selective.py")),
              lambda: (sh("reset", "-q", "scripts/imp_selective.py"), t.write_bytes(orig)))
        trial("mutant: the scorer deleted", "MISSING", t.unlink, lambda: t.write_bytes(orig))
        m = tmp / "results" / "ci_ev_vsp_sft_r2_m1test.json"
        trial("mutant: an M1-test result exists", "M1TEST", lambda: (m.parent.mkdir(exist_ok=True), m.write_text("{}")), m.unlink)
        m = tmp / "results" / "k7" / "m1test_x.json"
        trial("mutant: an M1-test file one level down", "M1TEST", lambda: (m.parent.mkdir(parents=True, exist_ok=True), m.write_text("{}")),
              lambda: (m.unlink(), m.parent.rmdir()))
        (tmp / "bump.txt").write_text("bump")
        sh("add", "bump.txt")
        sh("commit", "-q", "-m", "bump")
        sh("branch", "-f", "k6", "HEAD")
        trial("mutant: the k6 branch moved", "BRANCH", lambda: None)
        sh("branch", "-f", "k6", base)
        f = run(tmp, "deadbeef0", untouched=listed, allowed=allowed, data_pins=[])
        ok = any(c == "BASE" for c, _ in f)
        print(("ok   " if ok else "FAIL ") + f"unknown revision: {sorted({c for c, _ in f})}", flush=True)
        if not ok:
            bad.append("unknown revision")
        pin = tmp / "pins.json"
        pin.write_text(json.dumps({"d.bin": hashlib.sha256(b"x").hexdigest()}))
        (tmp / "d.bin").write_bytes(b"x")
        f = run(tmp, base, untouched=listed, allowed=allowed | {"pins.json"}, data_pins=[("pins.json", ["d.bin"])])
        ok = not [c for c, _ in f if c == "DATA"]
        (tmp / "d.bin").write_bytes(b"y")
        f2 = run(tmp, base, untouched=listed, allowed=allowed | {"pins.json"}, data_pins=[("pins.json", ["d.bin"])])
        ok = ok and any(c == "DATA" for c, _ in f2)
        print(("ok   " if ok else "FAIL ") + "untracked data file: a changed byte is caught by its pin", flush=True)
        if not ok:
            bad.append("data pin")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("check_k7_untouched selftest " + ("PASS" if not bad else f"FAIL {bad}"))
    return 0 if not bad else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--base", default=BASE)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    f = run(a.root, a.base)
    for code, msg in f:
        print(f"FAIL {code} - {msg}")
    print("RESULT: " + ("FAIL" if f else "PASS") + f" ({len(f)} failures)")
    return 1 if f else 0


if __name__ == "__main__":
    sys.exit(main())
