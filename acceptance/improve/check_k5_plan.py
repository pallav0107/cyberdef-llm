#!/usr/bin/env python3
"""Acceptance checker for the additive K5d changes in scripts/ci_plan.py.

Usage:
  .venv/bin/python acceptance/improve/check_k5_plan.py [--scripts-dir DIR]    exit 0 only if every assertion holds
  .venv/bin/python acceptance/improve/check_k5_plan.py --selftest             a patched temp copy passes; broken copies fail

ci_plan.py (with its ci_route.py) is copied into a temp tree and driven as a subprocess with cwd = that tree, so
results/k5/gate_decision.json is resolved against a tree this checker controls (never the real repo).
Asserted, one failure line each:
  DATA_*      DATA holds exactly one choice whose items file is results/vsp_pilot_k5d_items.json, results/vsp_pilot_k5d_d3_items.json
              and results/vsp_sft_k5d_items.json; its name contains K5d; its flags equal ci_plan.PAIR_DOM; the K4b choices are unchanged.
  TESTSET     TEST_SETS["M1 live benchmark R2026-01..10 (round 5; finals and base only)"] == ["m1"] and SET_FILES["m1"] ==
              "results/m1_cases.json".
  ALLOW_*     base model on M1 plans (exit 0, test_sets names m1=results/m1_cases.json); a vsp_final_* tag on M1 plans (non-K5d final);
              K5d pilot / d3 / final training choices plan with their tags (final only with a GO decision).
  REFUSE_*    a vsp_pilot* tag (K4b, K5d, K5d d3) on M1 or on VSP-T; a K5d pilot data choice tested on M1; a K5d final tag
              (vsp_final_k5d*) with results/k5/gate_decision.json missing, unreadable, or not {"decision": "GO"}.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
M1_SET = "M1 live benchmark R2026-01..10 (round 5; finals and base only)"
VSPT_SET = "VSP-T real-world fix pairs (VSP-T, CASTLE, PrimeVul 300)"
DEV2_SET = "VSP dev2 split (K4 pilots only; never VSP-T)"
MODEL = "Qwen/Qwen3.8-27B"
ITEMS = {"pilot": "results/vsp_pilot_k5d_items.json", "d3": "results/vsp_pilot_k5d_d3_items.json",
         "final": "results/vsp_sft_k5d_items.json"}
K4B = {"VSP pilot K4b: K4a + diff-site target (train minus dev2)": "results/vsp_pilot_k4b_items.json",
       "VSP-SFT K4b final: K4 final + diff-site target": "results/vsp_sft_k4b_items.json"}
DUMP = ("import json,sys; sys.path.insert(0,'scripts'); import ci_plan as c; "
        "print(json.dumps({'DATA': {k: list(v) for k, v in c.DATA.items()}, 'TEST_SETS': c.TEST_SETS, "
        "'SET_FILES': c.SET_FILES, 'PAIR_DOM': c.PAIR_DOM}))")


def make_tree(scripts_dir, gate):
    """temp tree with scripts/ci_plan.py + ci_route.py and optionally results/k5/gate_decision.json (str = raw text)."""
    t = Path(tempfile.mkdtemp(prefix="k5plan_"))
    (t / "scripts").mkdir()
    for f in ("ci_plan.py", "ci_route.py"):
        shutil.copy(Path(scripts_dir) / f, t / "scripts" / f)
    if gate is not None:
        (t / "results/k5").mkdir(parents=True)
        (t / "results/k5/gate_decision.json").write_text(gate if isinstance(gate, str) else json.dumps(gate), encoding="utf-8")
    return t


def plan(tree, **env):
    e = {k: v for k, v in os.environ.items() if k not in ("MACHINE", "MODEL", "STEPS", "TAG", "TEST_SET", "SCORER", "DATA")}
    e.update({"MACHINE": "spark", "MODEL": MODEL, **env})
    p = subprocess.run([sys.executable, "-I", str(tree / "scripts/ci_plan.py")], cwd=tree, env=e, capture_output=True, text=True, timeout=120)
    return p.returncode, p.stdout + p.stderr


def run(scripts_dir):
    F = []

    def fail(code, msg):
        F.append((code, " ".join(str(msg).split())[:260]))
    src = Path(scripts_dir) / "ci_plan.py"
    if not src.is_file():
        return [("FILE", f"{src} does not exist")]
    base = make_tree(scripts_dir, None)
    try:
        p = subprocess.run([sys.executable, "-c", DUMP], cwd=base, capture_output=True, text=True, timeout=120)
        if p.returncode:
            return [("IMPORT", f"ci_plan does not import: {p.stderr.strip()[-200:]}")]
        d = json.loads(p.stdout)
    finally:
        shutil.rmtree(base, ignore_errors=True)
    names = {}
    for kind, items in ITEMS.items():
        hits = [k for k, v in d["DATA"].items() if v[0] == items]
        if len(hits) != 1:
            fail(f"DATA_{kind.upper()}", f"{len(hits)} DATA choices have items file {items} (want exactly 1)")
            continue
        names[kind] = hits[0]
        if "k5d" not in hits[0].lower():
            fail(f"DATA_{kind.upper()}", f"choice {hits[0]!r} does not name K5d")
        if d["DATA"][hits[0]][1] != d["PAIR_DOM"]:
            fail(f"DATA_{kind.upper()}", f"choice {hits[0]!r} flags {d['DATA'][hits[0]][1]!r} are not PAIR_DOM")
    for k, items in K4B.items():
        if k not in d["DATA"] or d["DATA"][k][0] != items:
            fail("DATA_K4B", f"existing K4b choice {k!r} is missing or changed")
    if d["TEST_SETS"].get(M1_SET) != ["m1"]:
        fail("TESTSET", f"TEST_SETS[{M1_SET!r}] is {d['TEST_SETS'].get(M1_SET)!r}, want ['m1']")
    if d["SET_FILES"].get("m1") != "results/m1_cases.json":
        fail("TESTSET", f"SET_FILES['m1'] is {d['SET_FILES'].get('m1')!r}, want 'results/m1_cases.json'")
    if F:
        return F

    def case(label, tree_gate, expect_ok, needle=None, must=None, **env):
        t = make_tree(scripts_dir, tree_gate)
        try:
            rc, out = plan(t, **env)
        finally:
            shutil.rmtree(t, ignore_errors=True)
        ok = (rc == 0) if expect_ok else (rc != 0 and "Traceback" not in out)
        if ok and needle:
            ok = needle.lower() in out.lower()
        if ok and must:
            ok = must in out
        if not ok:
            fail(label.split(":")[0], f"{label}: exit {rc} (want {'0' if expect_ok else 'a refusal'}) {out.strip()[-140:]}")
    GO, NOGO = {"decision": "GO", "winner": "K5d"}, {"decision": "NO-GO", "winner": None}
    test = lambda tag, ts, **kw: dict(STEPS="test only", TAG=tag, TEST_SET=ts, **kw)  # noqa: E731
    case("ALLOW_BASE: the base model on M1", None, True, must="m1=results/m1_cases.json", **test("", M1_SET))
    case("ALLOW_FINAL: a vsp_final_k4b tag on M1", None, True, must="m1=results/m1_cases.json", **test("vsp_final_k4b_x", M1_SET))
    for tag in ("vsp_pilot_k4b_x", "vsp_pilot_k5d_x", "vsp_pilot_k5d_d3_x"):
        case(f"REFUSE_PILOT_M1: pilot tag {tag} on M1", None, False, **test(tag, M1_SET))
        case(f"REFUSE_PILOT_VSPT: pilot tag {tag} on VSP-T", None, False, **test(tag, VSPT_SET))
    case("REFUSE_PILOT_M1: K5d pilot data trained and tested on M1", None, False, STEPS="train + test", TAG="vsp_pilot_k5d_x",
         DATA=names["pilot"], TEST_SET=M1_SET)
    case("ALLOW_PILOT: K5d pilot data, train + test on dev2", None, True, must=ITEMS["pilot"], STEPS="train + test",
         TAG="vsp_pilot_k5d_x", DATA=names["pilot"], TEST_SET=DEV2_SET)
    case("ALLOW_D3: K5d d3 data, train only", None, True, must=ITEMS["d3"], STEPS="train only", TAG="vsp_pilot_k5d_d3_x", DATA=names["d3"])
    fin = dict(STEPS="train only", TAG="vsp_final_k5d_x", DATA=names["final"])
    case("REFUSE_FINAL_GATE: K5d final, no gate_decision.json", None, False, needle="gate", **fin)
    case("REFUSE_FINAL_GATE: K5d final, gate says NO-GO", NOGO, False, needle="gate", **fin)
    case("REFUSE_FINAL_GATE: K5d final, gate_decision.json unreadable", "{not json", False, **fin)
    case("REFUSE_FINAL_GATE: K5d final, GO decision under another key", {"result": "GO"}, False, **fin)
    case("REFUSE_FINAL_GATE: K5d final tag tested on M1, no gate_decision.json", None, False, **test("vsp_final_k5d_x", M1_SET))
    case("ALLOW_FINAL_GO: K5d final, gate says GO", GO, True, must=ITEMS["final"], **fin)
    case("ALLOW_FINAL_GO: K5d final tag on M1, gate says GO", GO, True, must="m1=results/m1_cases.json", **test("vsp_final_k5d_x", M1_SET))
    return F


# ------------------------------------------------------------------ selftest
PATCH_DATA = '''    "VSP pilot K5d: K4b pilot + PrimeVul external (train minus dev2)": ("results/vsp_pilot_k5d_items.json", PAIR_DOM),
    "VSP pilot K5d D3: K4b d3 + PrimeVul external (train minus dev3)": ("results/vsp_pilot_k5d_d3_items.json", PAIR_DOM),
    "VSP-SFT K5d final: K4b final + PrimeVul external": ("results/vsp_sft_k5d_items.json", PAIR_DOM),
'''
PATCH_REFUSE = '''    if "m1" in keys_of_set and (tag.startswith("vsp_pilot") or data.startswith("VSP pilot")):
        raise SystemExit(f"plan: tag '{tag}' / '{data}' is a pilot: never tested on M1")
    if tag.startswith("vsp_final_k5d") or data.startswith("VSP-SFT K5d"):
        try:
            ok = json.load(open("results/k5/gate_decision.json")).get("decision") == "GO"
        except (OSError, ValueError, AttributeError):
            ok = False
        if not ok:
            raise SystemExit("plan: a K5d final needs results/k5/gate_decision.json with decision GO (gate not passed)")
'''


BASE_REV = "7827fec"   # pre-K5d ci_plan.py: the selftest mutates THIS, never the live (possibly already built) file


def base_plan_text():
    return subprocess.run(["git", "-C", str(ROOT), "show", f"{BASE_REV}:scripts/ci_plan.py"],
                          capture_output=True, text=True, check=True).stdout


def patched_copy(dst, drop=()):
    s = base_plan_text()
    s = s.replace("import os, re, sys", "import json, os, re, sys")
    if "setfile" not in drop:
        s = s.replace('"vspt": "results/vsp_t_cases.json", ', '"vspt": "results/vsp_t_cases.json", "m1": "results/m1_cases.json", ', 1)
    if "testset" not in drop:
        s = s.replace("    VSP_DEV_SET: [\"vspdev\"],", f'    "{M1_SET}": ["m1"],\n    VSP_DEV_SET: ["vspdev"],', 1)
    if "data" not in drop:
        s = s.replace('    "VSP-SFT K1 final:', PATCH_DATA + '    "VSP-SFT K1 final:', 1)
    refuse = PATCH_REFUSE
    if "pilotm1" in drop:
        refuse = refuse.replace('''    if "m1" in keys_of_set and (tag.startswith("vsp_pilot") or data.startswith("VSP pilot")):
        raise SystemExit(f"plan: tag '{tag}' / '{data}' is a pilot: never tested on M1")
''', "")
    if "gate" in drop:
        refuse = refuse.split("    if tag.startswith(\"vsp_final_k5d\")")[0]
    if "nogo" in drop:
        refuse = refuse.replace('.get("decision") == "GO"', '.get("decision") is not None')
    s = s.replace("    keys_of_set = TEST_SETS.get(test_set, [])\n", "    keys_of_set = TEST_SETS.get(test_set, [])\n" + refuse, 1)
    Path(dst).mkdir(parents=True, exist_ok=True)
    (Path(dst) / "ci_plan.py").write_text(s, encoding="utf-8")
    shutil.copy(ROOT / "scripts/ci_route.py", Path(dst) / "ci_route.py")


def selftest():
    bad = []
    tmp = Path(tempfile.mkdtemp(prefix="k5plansrc_"))
    try:
        for name, drop, want in (("patched copy implementing every requirement", (), None),
                                 ("mutant: the M1 test-set mapping missing", ("testset",), "TESTSET"),
                                 ("mutant: SET_FILES lacks m1", ("setfile",), "TESTSET"),
                                 ("mutant: no K5d data choices", ("data",), "DATA_PILOT"),
                                 ("mutant: pilot tags are allowed on M1", ("pilotm1",), "REFUSE_PILOT_M1"),
                                 ("mutant: a K5d final needs no gate decision", ("gate",), "REFUSE_FINAL_GATE"),
                                 ("mutant: a NO-GO decision file is accepted", ("nogo",), "REFUSE_FINAL_GATE"),
                                 ("unmodified ci_plan.py (target not built yet)", ("unmodified",), "DATA_PILOT")):
            d = tmp / f"c{len(bad)}{abs(hash(name)) % 1000}"
            if "unmodified" in drop:
                d.mkdir(parents=True)
                (d / "ci_plan.py").write_text(base_plan_text(), encoding="utf-8")
                shutil.copy(ROOT / "scripts/ci_route.py", d / "ci_route.py")
            else:
                patched_copy(d, drop)
            F = run(d)
            codes = {c for c, _ in F}
            ok = (not F) if want is None else any(c.startswith(want) for c in codes)
            print(("ok   " if ok else "FAIL ") + f"{name}: {sorted(codes) or 'passes'}", flush=True)
            if not ok:
                bad.append(name)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("check_k5_plan selftest " + ("PASS" if not bad else f"FAIL {bad}"))
    return 0 if not bad else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--scripts-dir", default=str(ROOT / "scripts"))
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    F = run(a.scripts_dir)
    for code, msg in F:
        print(f"FAIL {code} - {msg}")
    print("RESULT: " + ("FAIL" if F else "PASS") + f" ({len(F)} failures)")
    return 1 if F else 0


if __name__ == "__main__":
    sys.exit(main())
