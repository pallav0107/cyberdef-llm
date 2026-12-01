#!/usr/bin/env python3
"""K5d must not touch the trainer, the sampler, the scorers, the A6 gate or any pinned data file.

Usage:
  .venv/bin/python acceptance/improve/check_k5_untouched.py [--root DIR] [--base REV]   exit 0 only if nothing was touched
  .venv/bin/python acceptance/improve/check_k5_untouched.py --selftest                  temp repo; a one-byte trainer edit must fail

Checks (one failure line each):
  git diff REV -- <file> is empty for scripts/imp_train.py, src/cyberdef/imp_pairs.py, scripts/imp_selective.py,
  scripts/imp_verdict.py, scripts/imp_a6_target.py, scripts/imp_a6_gate.py, data/DATA_MANIFEST.json and every file listed in it
  (default REV 7827fec); the six scripts must exist; any listed data file that exists in the tree (ignored or untracked files
  are invisible to git diff) must still have the sha256 recorded in data/DATA_MANIFEST.json.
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
BASE = "7827fec"
SCRIPTS = ["scripts/imp_train.py", "src/cyberdef/imp_pairs.py", "scripts/imp_selective.py", "scripts/imp_verdict.py",
           "scripts/imp_a6_target.py", "scripts/imp_a6_gate.py"]
MANIFEST = "data/DATA_MANIFEST.json"


def git(root, *args):
    return subprocess.run(["git", *args], cwd=root, capture_output=True, text=True)


def run(root, base):
    """list of (code, message)."""
    root = Path(root)
    fails = []
    if git(root, "rev-parse", "--verify", base + "^{commit}").returncode != 0:
        return [("BASE", f"git cannot resolve {base} in {root}")]
    try:
        manifest = json.loads((root / MANIFEST).read_text(encoding="utf-8"))["files"]
    except (OSError, ValueError, KeyError) as exc:
        return [("MANIFEST", f"cannot read {MANIFEST}: {type(exc).__name__}: {exc}")]
    paths = SCRIPTS + [MANIFEST] + sorted(manifest)
    for p in SCRIPTS:
        if not (root / p).is_file():
            fails.append(("MISSING", f"{p} does not exist"))
    d = git(root, "diff", base, "--name-only", "--", *paths)
    if d.returncode != 0:
        fails.append(("GIT", f"git diff {base} failed: {d.stderr.strip()[:120]}"))
    for name in sorted(set(d.stdout.split())):
        fails.append(("DIFF", f"{name} differs from {base}"))
    for p, rec in sorted(manifest.items()):
        f = root / p
        if f.is_file() and hashlib.sha256(f.read_bytes()).hexdigest() != rec.get("sha256"):
            fails.append(("SHA", f"{p} sha256 differs from data/DATA_MANIFEST.json"))
    return fails


def selftest():
    tmp = Path(tempfile.mkdtemp(prefix="k5untouched_"))
    bad = []
    try:
        def sh(*a):
            r = git(tmp, *a)
            assert r.returncode == 0, r.stderr
        for p in SCRIPTS:
            f = tmp / p
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(f"# {p}\nX = 1\n", encoding="utf-8")
        tracked = tmp / "results/tracked.json"
        tracked.parent.mkdir(parents=True, exist_ok=True)
        tracked.write_text('{"a": 1}', encoding="utf-8")
        hidden = tmp / "results/ignored.json"
        hidden.write_text('{"b": 2}', encoding="utf-8")
        (tmp / ".gitignore").write_text("results/ignored.json\n", encoding="utf-8")
        files = {"results/tracked.json": {"sha256": hashlib.sha256(tracked.read_bytes()).hexdigest()},
                 "results/ignored.json": {"sha256": hashlib.sha256(hidden.read_bytes()).hexdigest()},
                 "results/absent.json": {"sha256": "0" * 64}}
        (tmp / "data").mkdir()
        (tmp / MANIFEST).write_text(json.dumps({"files": files}), encoding="utf-8")
        sh("init", "-q")
        sh("add", "-A")
        sh("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "base")
        base = git(tmp, "rev-parse", "HEAD").stdout.strip()

        def trial(name, expect, mutate=None, undo=None):
            if mutate:
                mutate()
            f = run(tmp, base)
            codes = {c for c, _ in f}
            ok = (not f) if expect is None else expect in codes
            print(("ok   " if ok else "FAIL ") + f"{name}: {sorted(codes) or 'clean'}", flush=True)
            if not ok:
                bad.append(name)
            if undo:
                undo()
        trial("untouched temp repo is clean", None)
        t = tmp / "scripts/imp_train.py"
        orig = t.read_bytes()
        trial("mutant: a one-byte edit of scripts/imp_train.py", "DIFF", lambda: t.write_bytes(orig + b" "), lambda: t.write_bytes(orig))
        p = tmp / "src/cyberdef/imp_pairs.py"
        o2 = p.read_bytes()
        trial("mutant: src/cyberdef/imp_pairs.py deleted", "MISSING", p.unlink, lambda: p.write_bytes(o2))
        trial("mutant: a tracked pinned data file edited", "DIFF", lambda: tracked.write_text('{"a": 2}'), lambda: tracked.write_text('{"a": 1}'))
        trial("mutant: an ignored (invisible to git) pinned data file edited", "SHA", lambda: hidden.write_text('{"b": 3}'),
              lambda: hidden.write_text('{"b": 2}'))
        trial("restored repo is clean again", None)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("check_k5_untouched selftest " + ("PASS" if not bad else f"FAIL {bad}"))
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
