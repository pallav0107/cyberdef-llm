#!/usr/bin/env python3
"""Acceptance checker for the round-7 changes in scripts/ci_plan.py and scripts/ci_step.sh (criteria C6, C7, C8, C9, C12).

Usage:  .venv/bin/python acceptance/improve/check_k7_plan.py [--scripts-dir DIR]     exit 0 only if every assertion holds

ci_plan.py (with ci_route.py) is copied into a temp GIT repo and run as a subprocess with cwd = that repo, so results/k7/gate_decision.json and
results/k7/stage1_<T>.json (and their tracked / clean state) are whatever this checker puts there; the live tree is never written. ci_step.sh is
run in a temp repo up to its first refusal, never past it into a model.

AMENDMENT (round 7, 2026-12-03): this checker changed C12 to apply a rule FIXED IN ADVANCE, not to make a run pass. CURRENT_PLAN.md says "If fewer than 300
pairs survive, T1 is void and T2 trains on the K2 items"; the T1 builder kept 64 pairs (results/vsp_sft_k7t_void.json, committed), a data count with no model score
involved. So: T2's DATA choice names results/vsp_sft_k2_items.json (was results/vsp_sft_k7t_items.json), and every T1 tag (vsp_k7_t1*) or the T1 data choice is
refused with "plan: T1 is void (results/vsp_sft_k7t_void.json, 64 < 300 pairs)". Nothing else was loosened; the T1-allowing cases became T2 cases or refusals.

THE PLAN CONTRACT (this checker is the spec; literals are the plan's section 5):
  sets      "M1 dev R2026-01..08 (round 7; listed K7 challengers, once each)" -> ["m1dev"];
            "M1 test R2026-09..10 (round 7; carrier of the committed K7 decision, read once)" -> ["m1test"]  (SET_FILES unchanged)
  data      AMENDED 2026-12-03 (T1 void; see AMENDMENT below). "VSP-SFT K7 T2: K2 items + pooled-rank loss" -> (results/vsp_sft_k2_items.json,
            PAIR_BAL + --pool-loss 1 --pool-bank 64). The T1 choice is no longer offered and a T1 tag or the T1 choice is refused on every set.
  closed    the round-6 M1 choices ("... (round 6; base + 9 listed finals)" and "... (round 6; only after the committed dev GO)") are refused with
            "plan: the round-6 M1 choices are closed in round 7" whatever the tag and whatever any decision file says; the full M1 set stays refused.
  M1 test   round-7 m1test, "test only", only with results/k7/gate_decision.json present, valid JSON with a "carrier_adapters" list, tracked by git and
            unmodified vs HEAD, else "plan: m1test needs results/k7/gate_decision.json"; the tag must be blank (the base) or in carrier_adapters, else
            "... is not a carrier adapter of the K7 decision"; vsp_final_k4b_s2 is refused even when listed; 27B model and the selective scorer only.
  M1 dev    round-7 m1dev only for the six tags vsp_k7_t1[_s1|_s2], vsp_k7_t2[_s1|_s2] with steps "train + test", the DATA choice of their family
            (T1 tags: K7 T1; T2 tags: K7 T2) and --seed in the TRAIN_FLAGS environment variable equal to the tag suffix (none or 0 for the seed-0 tag,
            1 for _s1, 2 for _s2); the base, every round-6 tag, a "test only" run and any other model / scorer are refused. A stage-2 tag
            (_s1, _s2) additionally needs a git-tracked, unmodified results/k7/stage1_<T>.json (T = T1 / T2; t1 / t2 is accepted too) whose
            "decision" is "CONTINUE", else "plan: a K7 stage-2 tag needs results/k7/stage1_".
  K7 tags   a vsp_k7_* tag is refused on every set but the round-7 m1dev (train + test) and m1test (test only, carrier adapters); K7 data trains
            only vsp_k7_* tags; vsp_k7_* tags train only K7 data.
  step      scripts/ci_step.sh: for the set m1test and a NON-BLANK tag, sha256(out/imp_<tag>/adapter_model.safetensors) must equal
            acceptance/improve/k7_pins.json adapters[tag] (else ::error:: ... adapter ... sha256, exit 1; m1dev needs no pin because the adapter is
            trained in the same run); for m1dev AND m1test an existing results/ci_ev_<tag or slug>_<set>.json is refused (::error:: ... already
            exists, exit 1, the file untouched: one result per tag); other sets carry neither rule.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import k7_common as C  # noqa: E402

K = C.K6
ROOT = C.ROOT
MODEL = C.MODEL
DEV7 = "M1 dev R2026-01..08 (round 7; listed K7 challengers, once each)"
TEST7 = "M1 test R2026-09..10 (round 7; carrier of the committed K7 decision, read once)"
DEV6 = "M1 dev R2026-01..08 (round 6; base + 9 listed finals)"
TEST6 = "M1 test R2026-09..10 (round 6; only after the committed dev GO)"
M1_SET = "M1 live benchmark R2026-01..10 (round 5; finals and base only)"
D_T1 = "VSP-SFT K7 T1: K2 final + pre-2026 CVE fix pairs"
D_T2 = "VSP-SFT K7 T2: K2 items + pooled-rank loss"
K2_FINAL = "VSP-SFT K2 final: + linux V-longer pairs"
K1_FINAL = "VSP-SFT K1 final: pair-contrastive length-balanced"
K4B_FINAL = "VSP-SFT K4b final: K4 final + diff-site target"
VSPT_SET = "VSP-T real-world fix pairs (VSP-T, CASTLE, PrimeVul 300)"
DEV2_SET = "VSP dev2 split (K4 pilots only; never VSP-T)"
DEV3_SET = "VSP dev3 split (attempt-6 confirmation; d3 pilots only)"
PROBE_SET = "VSP linux held-out probe (base or pilot adapters only; descriptive)"
PRE_SET = "PrimeVul length-matched (1,074)"
M_CLOSED = "plan: the round-6 M1 choices are closed in round 7"
M_NEEDS = "plan: m1test needs results/k7/gate_decision.json"
M_TAG = "is not a carrier adapter of the K7 decision"
M_STAGE = "plan: a K7 stage-2 tag needs results/k7/stage1_"
GATE_REL = C.GATE_REL
T1, T2 = C.CHALLENGERS["T1"], C.CHALLENGERS["T2"]
ITEMS = "results/vsp_sft_k2_items.json"   # AMENDED (T1 void): was results/vsp_sft_k7t_items.json; plan sentence "If fewer than 300 pairs survive, T1 is void and T2 trains on the K2 items"
VOID_REL = "results/vsp_sft_k7t_void.json"   # the committed evidence record (64 pairs < 300)
M_VOID = "plan: T1 is void (results/vsp_sft_k7t_void.json, 64 < 300 pairs)"
DUMP = ("import json,sys; sys.path.insert(0,'scripts'); import ci_plan as c; "
        "print(json.dumps({'TEST_SETS': c.TEST_SETS, 'SET_FILES': c.SET_FILES, 'DATA': {k: list(v) for k, v in c.DATA.items()}, 'PAIR_BAL': c.PAIR_BAL}))")


def make_tree(scripts_dir, decision=None, mode="committed", stage1=None):
    """temp git repo with scripts/ci_plan.py + ci_route.py, results/k7/gate_decision.json and results/k7/stage1_<T>.json.
    decision: None | dict | str (raw text); stage1: {"T1": dict | str | None, ...}; mode (decision and stage1 alike): committed | untracked |
    modified | staged."""
    t = K.tmpdir("k7plan_")
    (t / "scripts").mkdir()
    for f in ("ci_plan.py", "ci_route.py"):
        shutil.copy(Path(scripts_dir) / f, t / "scripts" / f)
    K.init_repo(t)
    K.put(t / "README", "x\n")
    files = {}
    if decision is not None:
        files[GATE_REL] = decision if isinstance(decision, str) else json.dumps(decision)
    for T, body in (stage1 or {}).items():
        if body is None:
            continue
        text = body if isinstance(body, str) else json.dumps(body)
        files[f"results/k7/stage1_{T}.json"] = text
        files[f"results/k7/stage1_{T.lower()}.json"] = text
    for rel, text in files.items():
        K.put(t / rel, text)
    K.commit_all(t)
    for rel, text in files.items():
        if mode == "untracked":
            K.git(t, "rm", "-q", "--cached", rel)
        elif mode == "modified":
            K.put(t / rel, text + "\n\n")
        elif mode == "staged":
            K.git(t, "rm", "-q", "--cached", rel)
    if files and mode == "untracked":
        K.git(t, "commit", "-q", "-m", "untrack")
    elif files and mode == "staged":
        K.git(t, "commit", "-q", "-m", "untrack")
        for rel in files:
            K.git(t, "add", rel)
    return t


def dec(carrier="T1", adapters=None, route="SCREEN-80"):
    ad = {"T1": T1, "T2": T2, "INC": C.INC, "E9": C.ALL9}[carrier] if adapters is None else adapters
    return {"carrier": carrier, "route": route, "carrier_adapters": list(ad)}


def plan(tree, **env):
    e = {k: v for k, v in os.environ.items() if k not in ("MACHINE", "MODEL", "STEPS", "TAG", "TEST_SET", "SCORER", "DATA", "TRAIN_FLAGS")}
    e.update({"MACHINE": "spark", "MODEL": MODEL, **env})
    p = subprocess.run([sys.executable, "-I", str(tree / "scripts/ci_plan.py")], cwd=tree, env=e, capture_output=True, text=True, timeout=120)
    return p.returncode, p.stdout + p.stderr


def run(scripts_dir):
    F = []

    def fail(code, msg):
        F.append((code, " ".join(str(msg).split())[:280]))
    src = Path(scripts_dir) / "ci_plan.py"
    if not src.is_file():
        return [("FILE", f"{src} does not exist")]
    text = src.read_text(encoding="utf-8")
    base = make_tree(scripts_dir)
    try:
        p = subprocess.run([sys.executable, "-c", DUMP], cwd=base, capture_output=True, text=True, timeout=120)
        if p.returncode:
            return [("IMPORT", f"ci_plan does not import: {p.stderr.strip()[-200:]}")]
        d = json.loads(p.stdout)
    finally:
        K.rm(base)
    for lit in (M_CLOSED, M_NEEDS, M_TAG, M_STAGE, ITEMS, M_VOID):
        if lit not in text:
            fail("CONST", f"the literal {lit!r} does not occur in ci_plan.py")
    for ts, keys in ((DEV7, ["m1dev"]), (TEST7, ["m1test"])):
        if d["TEST_SETS"].get(ts) != keys:
            fail("CONST", f"TEST_SETS[{ts!r}] is {d['TEST_SETS'].get(ts)!r}, want {keys!r}")
    for k, f in (("m1dev", "results/m1_dev_cases.json"), ("m1test", "results/m1_test_cases.json")):
        if d["SET_FILES"].get(k) != f:
            fail("CONST", f"SET_FILES[{k!r}] is {d['SET_FILES'].get(k)!r}, want {f!r}")
    pb = d["PAIR_BAL"].split()
    if D_T1 in d["DATA"]:
        fail("DATA", f"DATA still offers {D_T1!r}: T1 is void")
    for nm, want in ((D_T2, pb + ["--pool-loss", "1", "--pool-bank", "64"]),):   # AMENDED: the T1 row is gone (T1 void)
        v = d["DATA"].get(nm)
        if v is None:
            fail("DATA", f"DATA has no choice {nm!r}")
            continue
        if v[0] != ITEMS:
            fail("DATA", f"{nm!r}: items file {v[0]!r}, want {ITEMS!r}")
        if sorted(v[1].split()) != sorted(want):
            fail("DATA", f"{nm!r}: flags {v[1]!r}, want the F2 recipe {d['PAIR_BAL']!r}" + (" plus --pool-loss 1 --pool-bank 64" if nm == D_T2 else ""))

    def case(label, expect_ok, decision=None, mode="committed", needle=None, must=None, stage1=None, **env):
        code = label.split(":")[0]
        t = make_tree(scripts_dir, decision, mode, stage1)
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
            fail(code, f"{label}: exit {rc} (want {'0' if expect_ok else 'a refusal'}{' with ' + repr(needle) if needle else ''}) {out.strip()[-150:]}")
    test = lambda tag, ts, **kw: dict(STEPS="test only", TAG=tag, TEST_SET=ts, **kw)  # noqa: E731
    both = lambda tag, data, seed=None, ts=DEV7, **kw: dict(STEPS="train + test", TAG=tag, DATA=data, TEST_SET=ts,  # noqa: E731
                                                              **({"TRAIN_FLAGS": f"--seed {seed}"} if seed is not None else {}), **kw)
    dev_m, test_m = "m1dev=results/m1_dev_cases.json", "m1test=results/m1_test_cases.json"
    CONT = {"decision": "CONTINUE", "seed0_auroc": 0.74}
    # ---- C6: the round-6 M1 choices are closed
    for tag in ("vsp_sft_r2", "", "vsp_final_k4b", "vsp_sft_r1_s2"):
        case(f"CLOSED_TEST6: tag {tag or 'base'}, no decision", False, needle=M_CLOSED, **test(tag, TEST6))
        case(f"CLOSED_TEST6: tag {tag or 'base'}, a committed K7 decision", False, dec("INC"), needle=M_CLOSED, **test(tag, TEST6))
    case("CLOSED_TEST6: a committed round-6-shaped GO decision exists", False, {"decision": "GO", "winner_adapters": C.INC}, needle=M_CLOSED,
         **test("vsp_sft_r2", TEST6))
    for tag in ("", "vsp_sft_r2", "vsp_final_k4b_s1"):
        case(f"CLOSED_DEV6: tag {tag or 'base'}", False, needle=M_CLOSED, **test(tag, DEV6))
    case("CLOSED_DEV6: a K7 tag on the round-6 dev choice", False, **both("vsp_k7_t2", D_T2, ts=DEV6))
    case("REFUSE_M1FULL: the base model on the full M1 set", False, **test("", M1_SET))
    case("REFUSE_M1FULL: a listed adapter on the full M1 set", False, **test("vsp_sft_r2", M1_SET))
    # ---- C7: round-7 m1test needs the committed K7 decision
    for tag in ("vsp_sft_r2", ""):
        case(f"M1TEST_GATE: no decision file (tag {tag or 'base'})", False, needle=M_NEEDS, **test(tag, TEST7))
    for lab, body, mode in (("malformed decision", "{not json", "committed"), ("decision without carrier_adapters", {"carrier": "INC"}, "committed"),
                            ("carrier_adapters is not a list", {"carrier": "INC", "carrier_adapters": "vsp_sft_r2"}, "committed"),
                            ("decision untracked", dec("INC"), "untracked"), ("decision modified vs HEAD", dec("INC"), "modified"),
                            ("decision staged but not committed", dec("INC"), "staged")):
        case(f"M1TEST_GATE: {lab}, base", False, body, mode, needle=M_NEEDS, **test("", TEST7))
        case(f"M1TEST_GATE: {lab}, tag vsp_sft_r2", False, body, mode, needle=M_NEEDS, **test("vsp_sft_r2", TEST7))
    # ---- round-7 m1test with a committed decision
    case("ALLOW_M1TEST: INC decision, the base model", True, dec("INC"), must=test_m, **test("", TEST7))
    for tag in C.INC:
        case(f"ALLOW_M1TEST: INC decision, tag {tag}", True, dec("INC"), must=test_m, **test(tag, TEST7))
    for tag in T2:   # AMENDED (T1 void): the T1 tags are refused (T1_VOID cases below), the T2 tags are the carriers
        case(f"ALLOW_M1TEST: T2 decision, tag {tag}", True, dec("T2"), must=test_m, **test(tag, TEST7))
    case("ALLOW_M1TEST: T2 decision, the base model", True, dec("T2"), must=test_m, **test("", TEST7))
    for tag in (C.ALL9[0], C.ALL9[4], C.ALL9[8]):
        case(f"ALLOW_M1TEST: E9 decision, tag {tag}", True, dec("E9"), must=test_m, **test(tag, TEST7))
    case("ALLOW_M1TEST: selective scorer named explicitly", True, dec("INC"), must=test_m, **test("vsp_sft_r2", TEST7, SCORER="selective"))
    for lab, d_, tag in (("INC decision, tag of F1", dec("INC"), "vsp_sft_r1"), ("INC decision, tag of F3", dec("INC"), "vsp_final_k4b"),
                         ("T2 decision, a near miss", dec("T2"), "vsp_k7_t2_s3"),
                         ("T2 decision, a round-6 adapter", dec("T2"), "vsp_sft_r2"), ("E9 decision, the K7 challenger", dec("E9"), "vsp_k7_t2"),
                         ("INC decision, a pilot tag", dec("INC"), "vsp_pilot_k4b_x"), ("INC decision, a near miss", dec("INC"), "vsp_sft_r2_s1_x")):
        case(f"M1TEST_TAG: {lab}", False, d_, needle=M_TAG, **test(tag, TEST7))
    case("REFUSE_K4B_S2: m1test, decision that lists vsp_final_k4b_s2", False, dec("E9", adapters=C.ALL9[:6] + ["vsp_final_k4b", "vsp_final_k4b_s1", C.REFUSED_ADAPTER]),
         **test(C.REFUSED_ADAPTER, TEST7))
    case("REFUSE_TRAIN: train + test naming the round-7 m1test (a carrier tag)", False, dec("T2"), **both("vsp_k7_t2", D_T2, 0, ts=TEST7))
    case("REFUSE_TRAIN: train only naming the round-7 m1test", False, dec("T2"), STEPS="train only", TAG="vsp_k7_t2", DATA=D_T2, TEST_SET=TEST7)
    other = "Qwen/Qwen3.8-14B"
    case("REFUSE_R1_MODEL: m1test (decision), the base model with another model", False, dec("INC"), **test("", TEST7, MODEL=other))
    case("REFUSE_R1_MODEL: m1test (decision) with no model", False, dec("INC"), **test("", TEST7, MODEL=""))
    case("REFUSE_R1_SCORER: m1test (decision), a carrier tag scored zero-shot", False, dec("INC"), **test("vsp_sft_r2", TEST7, SCORER="zero-shot"))
    # ---- C8 / C9: round-7 m1dev
    for tag, data, seed in (("vsp_k7_t2", D_T2, None), ("vsp_k7_t2", D_T2, 0)):   # AMENDED (T1 void): the T1 rows moved to T1_VOID
        case(f"ALLOW_DEV7: {tag}, --seed {seed}", True, must=dev_m, **both(tag, data, seed))
    case("ALLOW_DEV7: the T2 plan names the K2 items file", True, must=f"items_file={ITEMS}", **both("vsp_k7_t2", D_T2, 0))   # AMENDED: was the T1 items file
    case("ALLOW_DEV7: the T2 plan carries the pooled-rank flags", True, must="--pool-loss 1 --pool-bank 64", **both("vsp_k7_t2", D_T2, 0))
    case("ALLOW_DEV7: the T2 plan carries the F2 recipe flags", True, must="data_flags=--val-per-class 5 --pair-batches --pair-loss 1 --pair-sampler balanced", **both("vsp_k7_t2", D_T2, 0))
    for T, tags, data in (("T2", T2, D_T2),):
        for k in (1, 2):
            tag = tags[k]
            case(f"ALLOW_DEV7_STAGE2: {tag} with a committed CONTINUE", True, stage1={T: CONT}, must=dev_m, **both(tag, data, k))
            case(f"REFUSE_STAGE2: {tag} with no stage-1 file (C8)", False, needle=M_STAGE, **both(tag, data, k))
            case(f"REFUSE_STAGE2: {tag} with a committed STOP", False, stage1={T: {"decision": "STOP", "seed0_auroc": 0.70}}, needle=M_STAGE, **both(tag, data, k))
            case(f"REFUSE_STAGE2: {tag}, CONTINUE untracked", False, stage1={T: CONT}, mode="untracked", needle=M_STAGE, **both(tag, data, k))
            case(f"REFUSE_STAGE2: {tag}, CONTINUE modified vs HEAD", False, stage1={T: CONT}, mode="modified", needle=M_STAGE, **both(tag, data, k))
            case(f"REFUSE_STAGE2: {tag}, malformed stage-1 file", False, stage1={T: "{no"}, needle=M_STAGE, **both(tag, data, k))
        case(f"REFUSE_STAGE2: {tags[1]} with only a T1 CONTINUE (T1 is void; it names no stage of T2)", False, stage1={"T1": CONT}, needle=M_STAGE, **both(tags[1], data, 1))
    case("REFUSE_SEED: tag vsp_k7_t2 with --seed 1", False, **both("vsp_k7_t2", D_T2, 1))
    case("REFUSE_SEED: tag vsp_k7_t2_s1 with --seed 2", False, stage1={"T2": CONT}, **both("vsp_k7_t2_s1", D_T2, 2))
    case("REFUSE_SEED: tag vsp_k7_t2_s1 with --seed 0", False, stage1={"T2": CONT}, **both("vsp_k7_t2_s1", D_T2, 0))
    case("REFUSE_SEED: tag vsp_k7_t2_s2 with no --seed", False, stage1={"T2": CONT}, **both("vsp_k7_t2_s2", D_T2))
    case("REFUSE_DATA: a T2 tag with the K2 final data", False, **both("vsp_k7_t2", K2_FINAL, 0))
    case("REFUSE_DATA: K7 data with a round-6 tag", False, **both("vsp_final_k7", D_T2, 0))
    case("REFUSE_DATA: K7 T2 data with a tag outside vsp_k7_*", False, **both("vsp_sft_r2", D_T2, 0))
    case("REFUSE_DEV_TAG: tag vsp_k7_t3", False, **both("vsp_k7_t3", D_T2, 0))
    case("REFUSE_DEV_TAG: tag vsp_k7_t2_s3", False, stage1={"T2": CONT}, **both("vsp_k7_t2_s3", D_T2, 3))
    case("REFUSE_DEV_TAG: tag vsp_k7_x", False, **both("vsp_k7_x", D_T2, 0))
    case("REFUSE_DEV_TAG: a near miss vsp_k7_t2x", False, **both("vsp_k7_t2x", D_T2, 0))
    case("REFUSE_DEV_TAG: the base model on round-7 m1dev (train + test)", False, STEPS="train + test", TAG="", DATA=D_T2, TEST_SET=DEV7)
    # ---- T1_VOID (AMENDMENT): every T1 tag and the T1 data choice is refused on every set, with the void message
    for tag in T1 + ["vsp_k7_t1x"]:
        for lab, kw in (("m1dev train + test", both(tag, D_T1, 0)), ("m1dev train + test, T2 data", both(tag, D_T2, 0)),
                        ("m1dev test only", test(tag, DEV7)), ("m1test test only", test(tag, TEST7)), ("train only, no set", dict(STEPS="train only", TAG=tag, DATA=D_T1)),
                        ("VSP-T test only", test(tag, VSPT_SET)), ("PrimeVul test only", test(tag, PRE_SET))):
            case(f"T1_VOID: tag {tag}, {lab}", False, needle=M_VOID, **kw)
        case(f"T1_VOID: tag {tag} with a committed CONTINUE and a T1 carrier decision", False, dec("T1"), stage1={"T1": CONT}, needle=M_VOID, **both(tag, D_T1, 0, ts=TEST7))
    case("T1_VOID: the T1 data choice with a T2 tag", False, needle=M_VOID, **both("vsp_k7_t2", D_T1, 0))
    case("T1_VOID: the T1 data choice with a round-6 tag", False, needle=M_VOID, **both("vsp_sft_r2", D_T1, 0))
    case("T1_VOID: the T1 data choice with a blank tag, train only", False, needle=M_VOID, STEPS="train only", TAG="", DATA=D_T1)
    case("T1_VOID: the T1 data choice, test only", False, needle=M_VOID, **test("", DEV7, DATA=D_T1))
    case("REFUSE_DEV_TAG: the base model on round-7 m1dev (test only)", False, **test("", DEV7))
    for tag in ("vsp_sft_r2", "vsp_final_k4b", "vsp_sft_r1_s2", C.REFUSED_ADAPTER):
        case(f"REFUSE_DEV_TAG: round-6 tag {tag} on round-7 m1dev (test only)", False, **test(tag, DEV7))
    case("REFUSE_TESTONLY: a K7 tag scored test only on round-7 m1dev (right data, right seed)", False,
         STEPS="test only", TAG="vsp_k7_t2", DATA=D_T2, TEST_SET=DEV7, TRAIN_FLAGS="--seed 0")
    case("REFUSE_MODEL: round-7 m1dev with another model", False, **both("vsp_k7_t2", D_T2, 0, MODEL=other))
    case("REFUSE_SCORER: round-7 m1dev scored zero-shot", False, **both("vsp_k7_t2", D_T2, 0, SCORER="zero-shot"))
    # ---- vsp_k7_* tags and K7 data are refused everywhere else
    for lab, ts in (("VSP-T", VSPT_SET), ("dev2", DEV2_SET), ("dev3", DEV3_SET), ("the linux probe", PROBE_SET), ("PrimeVul length-matched", PRE_SET),
                    ("the full M1 set", M1_SET), ("the round-6 m1test choice", TEST6)):
        case(f"REFUSE_K7_ELSEWHERE: vsp_k7_t2 tested on {lab} (test only)", False, dec("T2"), **test("vsp_k7_t2", ts))
        case(f"REFUSE_K7_ELSEWHERE: vsp_k7_t2 trained and tested on {lab}", False, dec("T2"), **both("vsp_k7_t2", D_T2, 0, ts=ts))
    case("REFUSE_K7_ELSEWHERE: K7 T2 data trained and scored on VSP-T", False, **both("vsp_k7_t2", D_T2, 0, ts=VSPT_SET))
    case("REFUSE_K7_ELSEWHERE: vsp_k7_t2 with another data choice on a non-M1 set (train only)", False, STEPS="train only", TAG="vsp_k7_t2", DATA=K2_FINAL)
    case("REFUSE_K7_ELSEWHERE: K7 data trained for a non-K7 tag, train only", False, STEPS="train only", TAG="vsp_sft_x", DATA=D_T2)
    # ---- unchanged behaviour
    case("UNCHANGED_PILOT_VSPT: a K4b pilot tag on VSP-T", False, **test("vsp_pilot_k4b_x", VSPT_SET))
    case("UNCHANGED_FINAL_DEV2: a final tag on dev2", False, **test("vsp_final_k4b_x", DEV2_SET))
    case("UNCHANGED_BASE_DEV2: the base model on dev2", True, must="vspdev2=results/vsp_dev2_cases.json", **test("", DEV2_SET))
    case("UNCHANGED_D3: a K4b d3 pilot on dev3", True, must="vspdev3=results/vsp_dev3_cases.json", **test("vsp_pilot_k4b_d3_x", DEV3_SET))
    case("UNCHANGED_K5D_GATE: a K5d final needs results/k5/gate_decision.json", False, STEPS="train only", TAG="vsp_final_k5d_x",
         DATA="VSP-SFT K5d final: final items + PrimeVul external")
    case("UNCHANGED_TRAIN: a K1 final trains (train only)", True, must="results/vsp_sft_items.json", STEPS="train only", TAG="vsp_sft_r1", DATA=K1_FINAL)
    case("UNCHANGED_TRAIN: a K2 final trains (train only)", True, must="results/vsp_sft_k2_items.json", STEPS="train only", TAG="vsp_sft_r2", DATA=K2_FINAL)
    case("UNCHANGED_TRAIN: a K4b final trains (train only)", True, must="results/vsp_sft_k4b_items.json", STEPS="train only", TAG="vsp_final_k4b_x", DATA=K4B_FINAL)
    case("UNCHANGED_MODEL: the base model on dev2 may use another model", True, must="vspdev2=results/vsp_dev2_cases.json", **test("", DEV2_SET, MODEL=other))
    return F


# ------------------------------------------------------------------ the workflow lists the choices
def workflow_fail(root):
    p = Path(root) / ".github/workflows/spark.yml"
    if not p.is_file():
        return [("WORKFLOW", f"{p} does not exist")]
    t = p.read_text(encoding="utf-8")
    return ([("WORKFLOW", f"spark.yml does not offer {lit!r} verbatim") for lit in (DEV7, TEST7, D_T2) if lit not in t]
            + ([("WORKFLOW", f"spark.yml still offers the void T1 choice {D_T1!r}")] if D_T1 in t else []))   # AMENDED (T1 void)


def void_fail(root):
    """the evidence record of the void rule: results/vsp_sft_k7t_void.json is committed at HEAD with void true."""
    p = subprocess.run(["git", "-C", str(root), "show", f"HEAD:{VOID_REL}"], capture_output=True, text=True)
    if p.returncode:
        return [("VOID_FILE", f"{VOID_REL} is not committed at HEAD ({p.stderr.strip()[-100:]})")]
    try:
        v = json.loads(p.stdout)
    except ValueError:
        return [("VOID_FILE", f"{VOID_REL} at HEAD is not JSON")]
    if not (isinstance(v, dict) and v.get("void") is True and isinstance(v.get("added_pairs"), int) and v["added_pairs"] < 300):
        return [("VOID_FILE", f"{VOID_REL} at HEAD is not {{void: true, added_pairs < 300}}: {v!r}")]
    return []


# ------------------------------------------------------------------ k7_pins.json
def pins_fail(path):
    obj, err = K.read_json(path)
    if err:
        return [("PINS_FILE", err)]
    F = []
    for key in (C.DEV_KEY, C.TEST_KEY, C.FULL_KEY, C.K2_KEY, C.DEC6_KEY):
        v = obj.get(key)
        f = ROOT / key
        if not (isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v)):
            F.append(("PINS_FLAT", f"the file pin {key} is missing or not a sha256 ({v!r})"))
        elif f.is_file() and C.sha256_file(f) != v:
            F.append(("PINS_FLAT", f"{key} does not hash to its pin"))
    ad = obj.get("adapters")
    if not isinstance(ad, dict):
        return F + [("PINS_ADAPTERS", f"no \"adapters\" object (got {type(ad).__name__})")]
    for tag, sha in K.ADAPTER_SHAS.items():
        if ad.get(tag) != sha:
            F.append(("PINS_ADAPTERS", f"adapters[{tag!r}] is {str(ad.get(tag))[:16]!r}, want {sha[:16]}..."))
    if C.REFUSED_ADAPTER in ad:
        F.append(("PINS_ADAPTERS", "the refused adapter vsp_final_k4b_s2 is pinned"))
    return F


# ------------------------------------------------------------------ scripts/ci_step.sh
def step_world(script, key, tag, *, adapter="ok", pinned=True, existing=None, pinned_in_k6_only=False, cases_bad=False):
    """run `ci_step.sh test` in a temp repo; (exit code, output, the existing result's bytes afterwards or None).
    adapter: ok | bad | absent; existing: tag whose result file already exists ('' = the slug's)."""
    t = K.tmpdir("k7step_")
    try:
        good = b"adapter-weights"
        cases_rel = {"m1dev": "results/m1_dev_cases.json", "m1test": "results/m1_test_cases.json", "vspdev2": "results/vsp_dev2_cases.json"}[key]
        K.put(t / "scripts/ci_step.sh", Path(script).read_text(encoding="utf-8"))
        (t / "results").mkdir(parents=True, exist_ok=True)
        (t / "results/m1_dev_cases.json").write_bytes(b"dev")
        (t / "results/m1_test_cases.json").write_bytes(b"test")
        (t / "results/vsp_dev2_cases.json").write_bytes(b"dev2")
        flat = {C.DEV_KEY: hashlib.sha256(b"dev").hexdigest(), C.TEST_KEY: hashlib.sha256(b"test").hexdigest()}
        K.write_json(t / C.PINS_REL, {**flat, "adapters": {tag: hashlib.sha256(good).hexdigest()} if (pinned and tag) else {}})
        # GAP (mutation test, 2026-12-03): the k6 pins carry DIFFERENT case-file shas from the k7 pins. They used to be identical, so ci_step.sh reading the m1 case shas
        # from k6_pins.json instead of k7_pins.json survived; now that mutant refuses a file that matches the k7 pin.
        k6flat = {C.DEV_KEY: hashlib.sha256(b"k6 dev").hexdigest(), C.TEST_KEY: hashlib.sha256(b"k6 test").hexdigest()}
        K.write_json(t / "acceptance/improve/k6_pins.json", {**k6flat, "adapters": {tag: hashlib.sha256(good).hexdigest()} if (pinned_in_k6_only and tag) else {}})
        if cases_bad:   # the case file no longer hashes to its k7 pin
            (t / cases_rel).write_bytes(b"tampered cases")
        if tag and adapter != "absent":
            a = t / "out" / f"imp_{tag}" / "adapter_model.safetensors"
            a.parent.mkdir(parents=True)
            a.write_bytes(good if adapter == "ok" else b"tampered")
        slug = "qwen3.8-27b"
        rt = t / "rt"
        rt.mkdir()
        (rt / "cyberdef_plan.env").write_text(
            f"P_test_sets={key}={cases_rel}\nP_adapter_tag={tag}\nP_scorer=selective\nP_slug={slug}\nP_model=Qwen/Qwen3.8-27B\nP_train=false\n"
            f"P_test=true\nP_params_b=27\nP_train_warn=\nP_bank=false\n", encoding="utf-8")
        res = None
        if existing is not None:
            res = t / "results" / f"ci_ev_{existing or slug}_{key}.json"
            res.write_bytes(b"EXISTING")
        env = {k: v for k, v in os.environ.items() if k not in ("P_adapter_tag", "P_test_sets")}
        env.update({"MACHINE": "spark", "CYBERDEF_REPO": str(t), "RUNNER_TEMP": str(rt), "GITHUB_STEP_SUMMARY": "/dev/null",
                    "CYBERDEF_PY": "/bin/false", "GITHUB_RUN_ID": "1"})
        p = subprocess.run(["bash", str(t / "scripts/ci_step.sh"), "test"], cwd=t, env=env, capture_output=True, text=True, timeout=120)
        return p.returncode, p.stdout + p.stderr, (res.read_bytes() if res is not None and res.exists() else None)
    finally:
        K.rm(t)


def step_fail(path):
    p = Path(path)
    if not p.is_file():
        return [("STEP_FILE", f"{p} does not exist")]
    r = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True)
    if r.returncode:
        return [("STEP_SYNTAX", f"bash -n {p.name}: {r.stderr.strip()[-160:]}")]
    F = []
    if "k7_pins.json" not in p.read_text(encoding="utf-8"):
        F.append(("STEP_STATIC", "ci_step.sh does not mention k7_pins.json"))
    good = "vsp_k7_t1"

    def adapter_refused(out):
        return any("::error::" in ln and "adapter" in ln.lower() and "sha256" in ln.lower() for ln in out.splitlines())

    def once_refused(out):
        return any("::error::" in ln and "already exist" in ln.lower() for ln in out.splitlines())

    def cases_refused(out):
        return any("::error::results/m1_" in ln and "does not match" in ln and "k7_pins.json" in ln for ln in out.splitlines())

    def case(code, desc, key, tag, want, **kw):
        """want: 'adapter' | 'once' (refused, exit 1, file untouched) | 'pass' (neither refusal)."""
        try:
            rc, out, kept = step_world(p, key, tag, **kw)
        except Exception as exc:   # noqa: BLE001
            F.append((code, f"{desc}: checker error {type(exc).__name__}: {exc}"))
            return
        ar, orf, cr = adapter_refused(out), once_refused(out), cases_refused(out)
        tail = out.strip()[-110:].replace("\n", " | ")
        if want == "adapter" and not (ar and rc == 1):
            F.append((code, f"{desc}: expected the adapter refusal (::error:: ... adapter sha256, exit 1), got exit {rc}: {tail}"))
        elif want == "once" and not (orf and rc == 1 and kept == b"EXISTING"):
            F.append((code, f"{desc}: expected the one-result refusal (::error:: ... already exists, exit 1, file untouched), got exit {rc}, kept={kept!r}: {tail}"))
        elif want == "cases" and not (cr and rc == 1):
            F.append((code, f"{desc}: expected the case-file refusal (::error::results/m1_... does not match acceptance/improve/k7_pins.json, exit 1), got exit {rc}: {tail}"))
        elif want == "pass" and (ar or orf or cr):
            F.append((code, f"{desc}: refused although it must pass this guard: {tail}"))
        elif want == "pass" and "Traceback" in out:
            F.append((code, f"{desc}: a traceback: {tail}"))
    case("STEP_ADAPTER_OK", "m1test, an adapter that matches its k7 pin", "m1test", good, "pass")
    case("STEP_ADAPTER_BAD", "m1test, an adapter whose bytes differ from the k7 pin", "m1test", good, "adapter", adapter="bad")
    case("STEP_ADAPTER_ABSENT", "m1test, the adapter file is missing (pin present)", "m1test", good, "adapter", adapter="absent")
    case("STEP_ADAPTER_UNPINNED", "m1test, an adapter with no k7 pin", "m1test", good, "adapter", pinned=False)
    case("STEP_ADAPTER_UNPINNED", "m1test, pinned only in k6_pins.json (the k7 pins decide)", "m1test", good, "adapter", pinned=False, pinned_in_k6_only=True)
    case("STEP_ADAPTER_UNPINNED", "m1test, no pin and no file (two empty strings must not compare equal)", "m1test", good, "adapter", pinned=False, adapter="absent")
    case("STEP_ADAPTER_BLANK", "m1test with a blank tag (the base model) has no adapter to pin", "m1test", "", "pass")
    case("STEP_ADAPTER_DEV", "m1dev: the adapter was trained in this very run, so no pin exists yet", "m1dev", good, "pass", pinned=False)
    case("STEP_ADAPTER_OTHERSET", "another set (vspdev2) with a bad adapter is not subject to the k7 pin", "vspdev2", good, "pass", adapter="bad")
    case("STEP_CASES_BAD", "m1test, the test cases file does not hash to its k7 pin", "m1test", good, "cases", cases_bad=True)
    case("STEP_CASES_BAD", "m1dev, the dev cases file does not hash to its k7 pin", "m1dev", good, "cases", cases_bad=True, pinned=False)
    case("STEP_ONCE", "m1test, the result file of the tag already exists", "m1test", good, "once", existing=good)
    case("STEP_ONCE", "m1test, blank tag: the base model's result file already exists", "m1test", "", "once", existing="")
    case("STEP_ONCE_DEV", "m1dev, the result file of the tag already exists", "m1dev", good, "once", existing=good, pinned=False)
    case("STEP_ONCE_DEV", "m1dev, blank tag: the base model's result file already exists", "m1dev", "", "once", existing="")
    case("STEP_ONCE_FRESH", "m1test, no result file yet", "m1test", good, "pass")
    case("STEP_ONCE_FRESH", "m1dev, no result file yet", "m1dev", good, "pass", pinned=False)
    case("STEP_ONCE_FRESH", "m1test, only another tag's result file exists", "m1test", good, "pass", existing="vsp_k7_t2")
    case("STEP_ONCE_FRESH", "m1dev, only another tag's result file exists", "m1dev", good, "pass", existing="vsp_k7_t2", pinned=False)
    case("STEP_ONCE_OTHERSET", "another set's existing result is not refused", "vspdev2", good, "pass", existing=good)
    return F


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--scripts-dir", default=str(ROOT / "scripts"))
    a = ap.parse_args(argv)
    sd = Path(a.scripts_dir)
    F = run(sd) + workflow_fail(sd.parent) + void_fail(ROOT) + pins_fail(ROOT / C.PINS_REL) + step_fail(sd / "ci_step.sh")
    return C.report("check_k7_plan", F)


if __name__ == "__main__":
    sys.exit(main())
