#!/usr/bin/env python3
"""Acceptance checker for the additive round-6 changes in scripts/ci_plan.py.

Usage:
  .venv/bin/python acceptance/improve/check_k6_plan.py [--scripts-dir DIR]    exit 0 only if every assertion holds
  .venv/bin/python acceptance/improve/check_k6_plan.py --selftest             a patched copy of the e064d2e ci_plan.py passes; mutants fail

ci_plan.py (with ci_route.py) is copied into a temp GIT repo and run as a subprocess with cwd = that repo, so
results/k6/gate_decision.json (and its tracked / clean state) is whatever this checker puts there; the live tree is never written.
The selftest mutates a copy of `git show e064d2e:scripts/ci_plan.py`, never the live file.
Asserted (one failure line each):
  CONST      M1_DEV_SET == "M1 dev R2026-01..08 (round 6; base + 9 listed finals)", M1_TEST_SET == "M1 test R2026-09..10 (round 6; only after
             the committed dev GO)", K6_GATE_DECISION == "results/k6/gate_decision.json"; TEST_SETS[M1_DEV_SET] == ["m1dev"],
             TEST_SETS[M1_TEST_SET] == ["m1test"]; SET_FILES["m1dev"] == "results/m1_dev_cases.json", SET_FILES["m1test"] ==
             "results/m1_test_cases.json"; the existing M1 round-5 entries are still present.
  ALLOW_*    m1dev, test only: the base model (blank tag) and each of the 9 listed adapters (vsp_sft_r1[_s1|_s2], vsp_sft_r2[_s1|_s2],
             vsp_final_k4b, vsp_final_k4b_s1, vsp_final_k4b_s2_r2) plan, with "m1dev=results/m1_dev_cases.json" in test_sets.
  REFUSE_*   m1dev with any other tag (exact match: vsp_sft_r1_s3, vsp_sft_r1_x, vsp_final_k4b_x, a pilot, vsp_final_k4b_s2); any train run
             (steps "train + test" or "train only") whose test set is m1dev or m1test; the full M1 set ("m1") on any run; vsp_final_k4b_s2
             on every m1* set (also when the gate decision lists it).
  M1TEST_*   m1test plans only with results/k6/gate_decision.json present, {"decision": "GO"}, tracked by git, clean vs HEAD, and the tag
             blank or in its winner_adapters; refused for a missing / NO-GO / malformed / untracked / modified / staged-only decision and
             for a tag outside winner_adapters (including another family's adapter).
  UNCHANGED  a battery of round-5 and earlier rules (pilot tags on VSP-T, finals on dev2, d3 pilot on dev3, K5d final needs its gate).
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import k6_common as K  # noqa: E402

ROOT = K.ROOT
BASE_REV = "e064d2e"
M1_SET = "M1 live benchmark R2026-01..10 (round 5; finals and base only)"
DEV_SET = "M1 dev R2026-01..08 (round 6; base + 9 listed finals)"
TEST_SET = "M1 test R2026-09..10 (round 6; only after the committed dev GO)"
GATE_REL = "results/k6/gate_decision.json"
VSPT_SET = "VSP-T real-world fix pairs (VSP-T, CASTLE, PrimeVul 300)"
DEV2_SET = "VSP dev2 split (K4 pilots only; never VSP-T)"
DEV3_SET = "VSP dev3 split (attempt-6 confirmation; d3 pilots only)"
MODEL = "Qwen/Qwen3.8-27B"
K4B_FINAL = "VSP-SFT K4b final: K4 final + diff-site target"
K1_FINAL = "VSP-SFT K1 final: pair-contrastive length-balanced"
DUMP = ("import json,sys; sys.path.insert(0,'scripts'); import ci_plan as c; "
        "print(json.dumps({'TEST_SETS': c.TEST_SETS, 'SET_FILES': c.SET_FILES, "
        "'M1_DEV_SET': getattr(c, 'M1_DEV_SET', None), 'M1_TEST_SET': getattr(c, 'M1_TEST_SET', None), "
        "'K6_GATE_DECISION': getattr(c, 'K6_GATE_DECISION', None)}))")


def make_tree(scripts_dir, gate=None, mode="committed", winners=None):
    """temp git repo with scripts/ci_plan.py + ci_route.py and results/k6/gate_decision.json.
    gate: None (no file) | dict | str (raw text) | "GO" | "NO-GO" ; mode: committed | untracked | modified | staged."""
    t = K.tmpdir("k6plan_")
    (t / "scripts").mkdir()
    for f in ("ci_plan.py", "ci_route.py"):
        shutil.copy(Path(scripts_dir) / f, t / "scripts" / f)
    K.init_repo(t)
    K.put(t / "README", "x\n")
    path = t / GATE_REL
    if gate is not None:
        if gate in ("GO", "NO-GO"):
            gate = {"decision": gate, "winner": "F3", "winner_adapters": winners or list(K.FAMILIES["F3"])}
        text = gate if isinstance(gate, str) else json.dumps(gate)
        K.put(path, text)
    K.commit_all(t)
    if gate is not None:
        if mode == "untracked":
            K.git(t, "rm", "-q", "--cached", GATE_REL)
            K.git(t, "commit", "-q", "-m", "untrack")
        elif mode == "modified":
            K.put(path, text + "\n\n")
        elif mode == "staged":
            K.git(t, "rm", "-q", "--cached", GATE_REL)
            K.git(t, "commit", "-q", "-m", "untrack")
            K.git(t, "add", GATE_REL)
    return t


def plan(tree, **env):
    e = {k: v for k, v in os.environ.items() if k not in ("MACHINE", "MODEL", "STEPS", "TAG", "TEST_SET", "SCORER", "DATA")}
    e.update({"MACHINE": "spark", "MODEL": MODEL, **env})
    p = subprocess.run([sys.executable, "-I", str(tree / "scripts/ci_plan.py")], cwd=tree, env=e, capture_output=True, text=True, timeout=120)
    return p.returncode, p.stdout + p.stderr


def run(scripts_dir, only=None):
    F = []

    def fail(code, msg):
        F.append((code, " ".join(str(msg).split())[:260]))
    src = Path(scripts_dir) / "ci_plan.py"
    if not src.is_file():
        return [("FILE", f"{src} does not exist")]
    base = make_tree(scripts_dir)
    try:
        p = subprocess.run([sys.executable, "-c", DUMP], cwd=base, capture_output=True, text=True, timeout=120)
        if p.returncode:
            return [("IMPORT", f"ci_plan does not import: {p.stderr.strip()[-200:]}")]
        d = json.loads(p.stdout)
    finally:
        K.rm(base)
    if d["M1_DEV_SET"] != DEV_SET:
        fail("CONST", f"M1_DEV_SET is {d['M1_DEV_SET']!r}, want {DEV_SET!r}")
    if d["M1_TEST_SET"] != TEST_SET:
        fail("CONST", f"M1_TEST_SET is {d['M1_TEST_SET']!r}, want {TEST_SET!r}")
    if d["K6_GATE_DECISION"] != GATE_REL:
        fail("CONST", f"K6_GATE_DECISION is {d['K6_GATE_DECISION']!r}, want {GATE_REL!r}")
    for ts, keys in ((DEV_SET, ["m1dev"]), (TEST_SET, ["m1test"]), (M1_SET, ["m1"])):
        if d["TEST_SETS"].get(ts) != keys:
            fail("CONST", f"TEST_SETS[{ts!r}] is {d['TEST_SETS'].get(ts)!r}, want {keys!r}")
    for k, f in (("m1dev", "results/m1_dev_cases.json"), ("m1test", "results/m1_test_cases.json"), ("m1", "results/m1_cases.json")):
        if d["SET_FILES"].get(k) != f:
            fail("CONST", f"SET_FILES[{k!r}] is {d['SET_FILES'].get(k)!r}, want {f!r}")
    if F:
        return F

    def case(label, expect_ok, gate=None, mode="committed", needle=None, must=None, winners=None, **env):
        code = label.split(":")[0]
        if only and not code.startswith(only):
            return
        t = make_tree(scripts_dir, gate, mode, winners)
        try:
            rc, out = plan(t, **env)
        finally:
            K.rm(t)
        ok = (rc == 0) if expect_ok else (rc != 0 and "Traceback" not in out)
        if ok and needle:
            ok = needle.lower() in out.lower()
        if ok and must:
            ok = must in out
        if not ok:
            fail(code, f"{label}: exit {rc} (want {'0' if expect_ok else 'a refusal'}) {out.strip()[-140:]}")
    test = lambda tag, ts, **kw: dict(STEPS="test only", TAG=tag, TEST_SET=ts, **kw)  # noqa: E731
    dev_m = "m1dev=results/m1_dev_cases.json"
    test_m = "m1test=results/m1_test_cases.json"
    # --- m1dev: base and exactly the nine adapters
    case("ALLOW_DEV_BASE: the base model on m1dev", True, must=dev_m, **test("", DEV_SET))
    for tag in K.ALL9:
        case(f"ALLOW_DEV_ADAPTER: {tag} on m1dev", True, must=dev_m, **test(tag, DEV_SET))
    for tag in ("vsp_sft_r1_s3", "vsp_sft_r1_x", "vsp_sft_r2_s10", "vsp_sft", "vsp_final_k4b_x", "vsp_final_k4b_s2", "vsp_final_k4b_s2_r3",
                "vsp_pilot_k4b_x", "vsp_pilot_k5d_d3_x", "vsp_final_k5d_x"):
        case(f"REFUSE_DEV_TAG: tag {tag} on m1dev", False, **test(tag, DEV_SET))
    # --- no training run names m1dev / m1test (even with a listed tag)
    for ts, nm, tg, dat in ((DEV_SET, "m1dev", "vsp_sft_r1", K1_FINAL), (TEST_SET, "m1test", "vsp_final_k4b", K4B_FINAL)):
        case(f"REFUSE_TRAIN: train + test with {nm} (a listed tag)", False, "GO", STEPS="train + test", TAG=tg, DATA=dat, TEST_SET=ts)
        case(f"REFUSE_TRAIN: train only with {nm} (a listed tag)", False, "GO", STEPS="train only", TAG=tg, DATA=dat, TEST_SET=ts)
    # --- the full M1 set is refused for every run
    case("REFUSE_M1FULL: the base model on the full M1 set", False, **test("", M1_SET))
    case("REFUSE_M1FULL: a vsp_final_k4b tag on the full M1 set", False, **test("vsp_final_k4b_x", M1_SET))
    case("REFUSE_M1FULL: a listed adapter on the full M1 set", False, **test("vsp_sft_r1", M1_SET))
    case("REFUSE_M1FULL: train only naming the full M1 set", False, STEPS="train only", TAG="vsp_final_k4b_x", DATA=K4B_FINAL, TEST_SET=M1_SET)
    # --- m1test: the committed GO decision and its winner
    case("REFUSE_M1TEST_GATE: no decision file", False, **test("", TEST_SET))
    case("REFUSE_M1TEST_GATE: NO-GO decision (committed)", False, "NO-GO", **test("", TEST_SET))
    case("REFUSE_M1TEST_GATE: malformed decision", False, "{not json", **test("", TEST_SET))
    case("REFUSE_M1TEST_GATE: GO under another key", False, {"result": "GO", "winner_adapters": list(K.FAMILIES["F3"])}, **test("", TEST_SET))
    case("REFUSE_M1TEST_GATE: GO but untracked", False, "GO", "untracked", **test("", TEST_SET))
    case("REFUSE_M1TEST_GATE: GO tracked but modified vs HEAD", False, "GO", "modified", **test("", TEST_SET))
    case("REFUSE_M1TEST_GATE: GO added to the index but not committed", False, "GO", "staged", **test("", TEST_SET))
    case("ALLOW_M1TEST: GO committed, the base model", True, "GO", must=test_m, **test("", TEST_SET))
    for tag in K.FAMILIES["F3"]:
        case(f"ALLOW_M1TEST: GO (winner F3), tag {tag}", True, "GO", must=test_m, **test(tag, TEST_SET))
    case("ALLOW_M1TEST: GO with winner F1, tag vsp_sft_r1_s1", True, "GO", winners=list(K.FAMILIES["F1"]), must=test_m, **test("vsp_sft_r1_s1", TEST_SET))
    case("REFUSE_M1TEST_TAG: winner F3, tag of F1", False, "GO", **test("vsp_sft_r1", TEST_SET))
    case("REFUSE_M1TEST_TAG: winner F1, tag vsp_final_k4b", False, "GO", winners=list(K.FAMILIES["F1"]), **test("vsp_final_k4b", TEST_SET))
    case("REFUSE_M1TEST_TAG: a pilot tag", False, "GO", **test("vsp_pilot_k4b_x", TEST_SET))
    case("REFUSE_M1TEST_TAG: a near miss of a winner tag", False, "GO", **test("vsp_final_k4b_s1_x", TEST_SET))
    case("REFUSE_K4B_S2: m1test, GO decision that lists vsp_final_k4b_s2, tag vsp_final_k4b_s2", False, "GO",
         winners=["vsp_final_k4b", "vsp_final_k4b_s1", K.REFUSED_ADAPTER], **test(K.REFUSED_ADAPTER, TEST_SET))
    case("REFUSE_K4B_S2: m1dev, tag vsp_final_k4b_s2", False, **test(K.REFUSED_ADAPTER, DEV_SET))
    # --- round-5 and earlier behaviour is unchanged
    case("UNCHANGED_PILOT_VSPT: a K4b pilot tag on VSP-T", False, **test("vsp_pilot_k4b_x", VSPT_SET))
    case("UNCHANGED_FINAL_DEV2: a final tag on dev2", False, **test("vsp_final_k4b_x", DEV2_SET))
    case("UNCHANGED_BASE_DEV2: the base model on dev2", True, must="vspdev2=results/vsp_dev2_cases.json", **test("", DEV2_SET))
    case("UNCHANGED_D3: a K4b d3 pilot on dev3", True, must="vspdev3=results/vsp_dev3_cases.json", **test("vsp_pilot_k4b_d3_x", DEV3_SET))
    case("UNCHANGED_K5D_GATE: a K5d final needs results/k5/gate_decision.json", False, STEPS="train only", TAG="vsp_final_k5d_x",
         DATA="VSP-SFT K5d final: final items + PrimeVul external")
    case("UNCHANGED_TRAIN: a K1 final trains (train only)", True, must="results/vsp_sft_items.json", STEPS="train only", TAG="vsp_sft_r1", DATA=K1_FINAL)
    case("UNCHANGED_TRAIN: a K4b final trains (train only)", True, must="results/vsp_sft_k4b_items.json", STEPS="train only", TAG="vsp_final_k4b_x",
         DATA=K4B_FINAL)
    return F


# ------------------------------------------------------------------ selftest
CONSTS = '''# round 6 (fixture)
M1_DEV_SET = "M1 dev R2026-01..08 (round 6; base + 9 listed finals)"
M1_TEST_SET = "M1 test R2026-09..10 (round 6; only after the committed dev GO)"
K6_GATE_DECISION = "results/k6/gate_decision.json"
K6_ADAPTERS = ("vsp_sft_r1", "vsp_sft_r1_s1", "vsp_sft_r1_s2", "vsp_sft_r2", "vsp_sft_r2_s1", "vsp_sft_r2_s2",
               "vsp_final_k4b", "vsp_final_k4b_s1", "vsp_final_k4b_s2_r2")
K6_REFUSED_TAG = "vsp_final_k4b_s2"
'''


def k6_rules(drop):
    d = set(drop)
    s = '    k6dev, k6test = "m1dev" in keys_of_set, "m1test" in keys_of_set\n'
    if "m1full" not in d:
        s += '    if "m1" in keys_of_set:\n        raise SystemExit("plan: the full M1 set is refused in round 6")\n'
    if "train" not in d:
        cond = "k6dev" if "train_test" in d else "(k6dev or k6test)"
        s += f'    if {cond} and train:\n        raise SystemExit("plan: no training run may name m1dev / m1test")\n'
    if "s2" not in d:
        s += '    if (k6dev or k6test) and tag == K6_REFUSED_TAG:\n        raise SystemExit("plan: vsp_final_k4b_s2 is refused")\n'
    if "devtag" not in d:
        cond = ('not tag.startswith(("vsp_sft_r1", "vsp_sft_r2", "vsp_final_k4b"))' if "devprefix" in d else "tag not in K6_ADAPTERS")
        s += f'    if k6dev and tag and {cond}:\n        raise SystemExit(f"plan: tag {{tag}} is not a listed adapter")\n'
    s += '    if k6test:\n        try:\n            dec = json.load(open(K6_GATE_DECISION))\n            win = dec.get("winner_adapters") or []\n'
    s += ('            gate_ok = dec.get("decision") is not None\n' if "go" in d else '            gate_ok = dec.get("decision") == "GO"\n')
    s += '        except (OSError, ValueError, AttributeError):\n            gate_ok, win = False, []\n'
    s += '        if gate_ok:\n            import subprocess\n'
    if "tracked" not in d:
        s += ('            if subprocess.run(["git", "ls-files", "--error-unmatch", K6_GATE_DECISION], capture_output=True).returncode != 0:\n'
              '                gate_ok = False\n')
    if "clean" not in d:
        s += ('            if subprocess.run(["git", "diff", "--quiet", "HEAD", "--", K6_GATE_DECISION], capture_output=True).returncode != 0:\n'
              '                gate_ok = False\n')
    s += '            pass\n'
    s += '        if not gate_ok:\n            raise SystemExit("plan: m1test needs the committed GO decision")\n'
    if "testtag" not in d:
        s += '        if tag and tag not in win:\n            raise SystemExit("plan: tag is not a winner adapter")\n'
    return s


def base_plan_text():
    return subprocess.run(["git", "-C", str(ROOT), "show", f"{BASE_REV}:scripts/ci_plan.py"], capture_output=True, text=True, check=True).stdout


def patched_copy(dst, drop=()):
    d = set(drop)
    s = base_plan_text()
    if "setfile" not in d:
        s = K.mutate(s, '"m1": "results/m1_cases.json", ', '"m1": "results/m1_cases.json", "m1dev": "results/m1_dev_cases.json", '
                                                           '"m1test": "results/m1_test_cases.json", ')
    consts = CONSTS.replace('"results/k6/gate_decision.json"', '"results/k6/decision.json"') if "const" in d else CONSTS
    s = K.mutate(s, "D3_TAGS = (D3_TAG, K5D_D3_TAG)\n", consts + "D3_TAGS = (D3_TAG, K5D_D3_TAG)\n")
    if "testset" not in d:
        s = K.mutate(s, '    VSP_DEV_SET: ["vspdev"],\n', '    M1_DEV_SET: ["m1dev"],\n    M1_TEST_SET: ["m1test"],\n    VSP_DEV_SET: ["vspdev"],\n')
    s = K.mutate(s, "    keys_of_set = TEST_SETS.get(test_set, [])\n", "    keys_of_set = TEST_SETS.get(test_set, [])\n" + k6_rules(d))
    Path(dst).mkdir(parents=True, exist_ok=True)
    (Path(dst) / "ci_plan.py").write_text(s, encoding="utf-8")
    shutil.copy(ROOT / "scripts/ci_route.py", Path(dst) / "ci_route.py")


def selftest():
    bad = []
    tmp = K.tmpdir("k6plansrc_")
    cases = [("patched copy implementing every requirement", (), None),
             ("mutant: the m1dev / m1test test-set mappings missing", ("testset",), "CONST"),
             ("mutant: SET_FILES lacks m1dev / m1test", ("setfile",), "CONST"),
             ("mutant: K6_GATE_DECISION names another file", ("const",), "CONST"),
             ("mutant: the full M1 set is allowed", ("m1full",), "REFUSE_M1FULL"),
             ("mutant: training with m1dev / m1test is allowed", ("train",), "REFUSE_TRAIN"),
             ("mutant: only m1dev refuses a training run", ("train_test",), "REFUSE_TRAIN"),
             ("mutant: vsp_final_k4b_s2 not refused on m1test", ("s2",), "REFUSE_K4B_S2"),
             ("mutant: any tag on m1dev", ("devtag",), "REFUSE_DEV_TAG"),
             ("mutant: m1dev tags matched by prefix", ("devprefix",), "REFUSE_DEV_TAG"),
             ("mutant: a NO-GO decision file is accepted", ("go",), "REFUSE_M1TEST_GATE"),
             ("mutant: the decision need not be tracked", ("tracked",), "REFUSE_M1TEST_GATE"),
             ("mutant: the decision may differ from HEAD", ("clean",), "REFUSE_M1TEST_GATE"),
             ("mutant: any tag on m1test", ("testtag",), "REFUSE_M1TEST_TAG"),
             ("unmodified e064d2e ci_plan.py (target not built yet)", ("unmodified",), "CONST")]
    try:
        for i, (name, drop, want) in enumerate(cases):
            d = tmp / f"c{i}"
            if "unmodified" in drop:
                d.mkdir(parents=True)
                (d / "ci_plan.py").write_text(base_plan_text(), encoding="utf-8")
                shutil.copy(ROOT / "scripts/ci_route.py", d / "ci_route.py")
            else:
                patched_copy(d, drop)
            F = run(d, only=want if (want and want != "CONST") else None)
            codes = {c for c, _ in F}
            ok = (not F) if want is None else any(c.startswith(want) for c in codes)
            print(("ok   " if ok else "FAIL ") + f"{name}: {sorted(codes) or 'passes'}", flush=True)
            if want is None and F:
                for c, m in F[:5]:
                    print(f"       {c}: {m}")
            if not ok:
                bad.append(name)
    finally:
        K.rm(tmp)
    print("check_k6_plan selftest " + ("PASS" if not bad else f"FAIL {bad}"))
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
