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

REVIEW FIXES (round 7, 2026-12-03; each is fail-first, see MUTATION_PROOF.md):
  F2 order  every round-7 m1dev or m1test plan is refused unless BOTH acceptance/improve/VSP_SFT_R7_PREREG_2026-12-03.md and
            results/k7/test_unread_attestation.json are tracked by git and unmodified vs HEAD (missing, untracked, staged-only and modified are all refused).
  F3 flags  TRAIN_FLAGS of a round-7 m1dev run may be empty or exactly one "--seed N" / "--seed=N" and nothing else (no --pool-loss, --items-file, --epochs, --lr,
            a second --seed ...).
  F4 canon  the m1test decision must carry carrier in {INC, E9, T2} whose carrier_adapters is that carrier's canonical list (INC = vsp_sft_r2[_s1|_s2], E9 = the 9,
            T2 = vsp_k7_t2[_s1|_s2]) and carrier_adapter_sha256 = one 64-hex sha256 per carrier adapter and no other key.
  F1 step   ci_step.sh test, m1test, non-blank tag: the adapter sha256 must equal the TRACKED decision's carrier_adapter_sha256[tag]; k7_pins.json adapters[tag] is
            the fallback and where both exist they must agree; a decision file that is untracked or modified is refused. ci_step.sh provenance records the adapter's
            full sha256 as inputs.adapter_sha256 of every result provenance (existing fields unchanged).
  F5        the "# attempt 5 (dev2 gate winner K4b)" comment sits on the K4b DATA row and on no stray line.
"""
from __future__ import annotations

import argparse
import functools
import hashlib
import http.server
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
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


ORDER_FILES = (C.PREREG_REL, C.ATTEST_REL)
N_ONE, N_BASE = "exactly one of GITHUB_SHA and GITHUB_REPOSITORY", "not honoured"
N_SHA, N_REPO = "GITHUB_SHA must be 40 lowercase hex", "GITHUB_REPOSITORY must be owner/name"
SHAPES = (("GITHUB_SHA is a branch name (main)", {"GITHUB_SHA": "main"}, N_SHA), ("GITHUB_SHA is 39 hex digits", {"GITHUB_SHA": "0123456789abcdef0123456789abcdef0123456"}, N_SHA),
          ("GITHUB_SHA is 41 hex digits", {"GITHUB_SHA": "0123456789abcdef0123456789abcdef012345678"}, N_SHA),
          ("GITHUB_SHA is upper case", {"GITHUB_SHA": "0123456789ABCDEF0123456789ABCDEF01234567"}, N_SHA),
          ("GITHUB_SHA has a trailing space", {"GITHUB_SHA": "0123456789abcdef0123456789abcdef01234567 "}, N_SHA),
          ("GITHUB_REPOSITORY has no owner", {"GITHUB_REPOSITORY": "cyberdef-lm"}, N_REPO), ("GITHUB_REPOSITORY has three parts", {"GITHUB_REPOSITORY": "acme/cyberdef-lm/x"}, N_REPO),
          ("GITHUB_REPOSITORY is ../..", {"GITHUB_REPOSITORY": "../.."}, N_REPO), ("GITHUB_REPOSITORY has a space", {"GITHUB_REPOSITORY": "acme/cyber def"}, N_REPO))
CI_KEYS = ("GITHUB_SHA", "GITHUB_REPOSITORY", "CI_RAW_BASE", "CYBERDEF_OFFLINE_TEST")   # the CI-mode switches: git-mode cases must not inherit them from the environment this checker runs in
CI_REPO, CI_SHA = "acme/cyberdef-lm", "0123456789abcdef0123456789abcdef01234567"


def make_tree(scripts_dir, decision=None, mode="committed", stage1=None, order="all"):
    """temp git repo with scripts/ci_plan.py + ci_route.py, results/k7/gate_decision.json and results/k7/stage1_<T>.json.
    decision: None | dict | str (raw text); stage1: {"T1": dict | str | None, ...}; mode (decision and stage1 alike): committed | untracked |
    modified | staged. order: all | no_prereg | no_attest | untracked_prereg | untracked_attest | modified_prereg | modified_attest | staged_prereg |
    staged_attest (the pre-registration and the attestation are committed with the tree unless this says otherwise)."""
    t = K.tmpdir("k7plan_")
    (t / "scripts").mkdir()
    for f in ("ci_plan.py", "ci_route.py"):
        shutil.copy(Path(scripts_dir) / f, t / "scripts" / f)
    K.init_repo(t)
    K.put(t / "README", "x\n")
    files = {}
    if order != "no_prereg":
        files[C.PREREG_REL] = "# fixture pre-registration\n"
    if order != "no_attest":
        files[C.ATTEST_REL] = '{"test_unread": true}\n'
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
    kind, _, which = order.partition("_")
    orel = {"prereg": C.PREREG_REL, "attest": C.ATTEST_REL}.get(which)
    if orel and kind in ("untracked", "modified", "staged"):
        if kind == "modified":
            K.put(t / orel, files[orel] + "\n\nedited\n")
        else:
            K.git(t, "rm", "-q", "--cached", orel)
            K.git(t, "commit", "-q", "-m", "untrack order file")
            if kind == "staged":
                K.git(t, "add", orel)
    for rel, text in files.items():
        if rel in ORDER_FILES:
            continue
        if mode == "untracked":
            K.git(t, "rm", "-q", "--cached", rel)
        elif mode == "modified":
            K.put(t / rel, text + "\n\n")
        elif mode == "staged":
            K.git(t, "rm", "-q", "--cached", rel)
    fl = [r for r in files if r not in ORDER_FILES]
    if fl and mode == "untracked":
        K.git(t, "commit", "-q", "-m", "untrack")
    elif fl and mode == "staged":
        K.git(t, "commit", "-q", "-m", "untrack")
        for rel in fl:
            K.git(t, "add", rel)
    return t


def dec(carrier="T1", adapters=None, route="SCREEN-80"):
    ad = {"T1": T1, "T2": T2, "INC": C.INC, "E9": C.ALL9}[carrier] if adapters is None else adapters
    return {"carrier": carrier, "route": route, "carrier_adapters": list(ad), "carrier_adapter_sha256": {t: C.adapter_sha_of(t) for t in ad}}


def plan(tree, **env):
    e = {k: v for k, v in os.environ.items() if k not in ("MACHINE", "MODEL", "STEPS", "TAG", "TEST_SET", "SCORER", "DATA", "TRAIN_FLAGS") + CI_KEYS}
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

    def case(label, expect_ok, decision=None, mode="committed", needle=None, must=None, stage1=None, order="all", **env):
        code = label.split(":")[0]
        t = make_tree(scripts_dir, decision, mode, stage1, order)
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
    # ---- F2: the pre-registration and the test-unread attestation are tracked and unmodified before ANY round-7 plan
    for order, what in (("no_prereg", "the pre-registration is missing"), ("no_attest", "the attestation is missing"),
                        ("untracked_prereg", "the pre-registration is untracked"), ("untracked_attest", "the attestation is untracked"),
                        ("modified_prereg", "the pre-registration is modified vs HEAD"), ("modified_attest", "the attestation is modified vs HEAD"),
                        ("staged_prereg", "the pre-registration is staged but not committed"), ("staged_attest", "the attestation is staged but not committed")):
        want = "VSP_SFT_R7_PREREG" if order.endswith("prereg") else "test_unread_attestation"
        case(f"ORDER_DEV: m1dev T2 seed 0, {what}", False, needle=want, order=order, **both("vsp_k7_t2", D_T2, 0))
        case(f"ORDER_DEV: m1dev T2 stage 2, {what}", False, stage1={"T2": CONT}, needle=want, order=order, **both("vsp_k7_t2_s1", D_T2, 1))
        case(f"ORDER_TEST: m1test, the INC decision, the base model, {what}", False, dec("INC"), needle=want, order=order, **test("", TEST7))
        case(f"ORDER_TEST: m1test, the INC decision, a carrier adapter, {what}", False, dec("INC"), needle=want, order=order, **test("vsp_sft_r2", TEST7))
        case(f"ORDER_TEST: m1test, the T2 decision, a carrier adapter, {what}", False, dec("T2"), needle=want, order=order, **test("vsp_k7_t2", TEST7))
    case("ORDER_OK: both files committed: the T2 seed-0 plan is allowed", True, must=dev_m, **both("vsp_k7_t2", D_T2, 0))
    case("ORDER_OK: both files committed: the INC m1test plan is allowed", True, dec("INC"), must=test_m, **test("vsp_sft_r2", TEST7))
    case("ORDER_ELSEWHERE: a non-K7 plan needs neither file", True, order="no_prereg", must="vspdev2=results/vsp_dev2_cases.json", **test("", DEV2_SET))
    # ---- F3: TRAIN_FLAGS of a round-7 m1dev run may hold nothing but --seed N
    for flags in ("--seed 0 --pool-loss 0", "--seed 0 --pool-bank 8", "--pool-loss 0", "--items-file results/x.json --epochs 9", "--items-file results/x.json",
                  "--lr 1e-3", "--seed 0 --lr 1e-3", "--epochs 3 --seed 0", "--seed=0 --epochs 3", "--seed 0 --seed 0", "--seed", "--seed x", "--seed 0 x",
                  "--seed 0 --pair-loss 0", "--length-match", "--seed 0.5", "--seed -0"):
        case(f"FLAGS_DEV: TRAIN_FLAGS '{flags}' is refused", False, needle="--seed N", **both("vsp_k7_t2", D_T2, None, TRAIN_FLAGS=flags))
    for flags in ("--seed 1 --epochs 3", "--seed 1 --lr 1e-3", "--epochs 3"):
        case(f"FLAGS_DEV: stage 2, TRAIN_FLAGS '{flags}' is refused", False, stage1={"T2": CONT}, needle="--seed N", **both("vsp_k7_t2_s1", D_T2, None, TRAIN_FLAGS=flags))
    for flags, tag, seed in (("", "vsp_k7_t2", None), ("--seed 0", "vsp_k7_t2", None), ("--seed=0", "vsp_k7_t2", None), ("  --seed 0  ", "vsp_k7_t2", None),
                             ("--seed 1", "vsp_k7_t2_s1", 1), ("--seed=2", "vsp_k7_t2_s2", 2)):
        case(f"FLAGS_OK: TRAIN_FLAGS '{flags}' on {tag} is allowed", True, stage1={"T2": CONT}, must=dev_m, **both(tag, D_T2, None, TRAIN_FLAGS=flags))
    # ---- F4: the decision's carrier and carrier_adapters are canonical, and one adapter sha256 each is recorded
    E9L, INCL = list(C.ALL9), list(C.INC)

    def dd(c0, ads=None, **over):
        d = dec(c0, ads)
        d.update(over)
        return d
    for lab, d_ in (("carrier INC with the nine adapters", dd("INC", E9L)), ("carrier E9 with the three F2 adapters", dd("E9", INCL)),
                    ("carrier T2 with the F2 adapters", dd("T2", INCL)), ("carrier INC with two adapters", dd("INC", INCL[:2])),
                    ("carrier INC with the adapters in another order", dd("INC", [INCL[1], INCL[0], INCL[2]])),
                    ("carrier E9 with eight adapters", dd("E9", E9L[:8])), ("carrier T2 with a near miss", dd("T2", T2[:2] + ["vsp_k7_t2_s3"])),
                    ("carrier T1 (void) with the T1 adapters", dd("T1")), ("an unknown carrier F2", dd("INC", carrier="F2")),
                    ("no carrier", {k: v for k, v in dec("INC").items() if k != "carrier"}), ("carrier null", dd("INC", carrier=None))):
        case(f"CANON_CARRIER: {lab}", False, d_, needle="carrier", **test("", TEST7))
        case(f"CANON_CARRIER: {lab} (a carrier tag)", False, d_, needle="carrier", **test("vsp_sft_r2", TEST7))
    good_sha = {t: C.adapter_sha_of(t) for t in INCL}
    for lab, over in (("no carrier_adapter_sha256", {"carrier_adapter_sha256": None}), ("carrier_adapter_sha256 is a list", {"carrier_adapter_sha256": list(good_sha.values())}),
                      ("one adapter sha256 missing", {"carrier_adapter_sha256": dict(list(good_sha.items())[:2])}),
                      ("an extra key in carrier_adapter_sha256", {"carrier_adapter_sha256": {**good_sha, "vsp_sft_r1": "a" * 64}}),
                      ("a sha256 that is not 64 hex digits", {"carrier_adapter_sha256": {**good_sha, INCL[0]: "abc123"}}),
                      ("an upper-case sha256", {"carrier_adapter_sha256": {**good_sha, INCL[0]: "A" * 64}}),
                      ("a null sha256", {"carrier_adapter_sha256": {**good_sha, INCL[0]: None}}), ("an empty carrier_adapter_sha256", {"carrier_adapter_sha256": {}})):
        d_ = dd("INC", **over)
        if over["carrier_adapter_sha256"] is None:
            d_.pop("carrier_adapter_sha256")
        case(f"CANON_SHA: {lab}, base", False, d_, needle="carrier_adapter_sha256", **test("", TEST7))
        case(f"CANON_SHA: {lab}, a carrier tag", False, d_, needle="carrier_adapter_sha256", **test("vsp_sft_r2", TEST7))
    # ---- F5: the K4b comment sits on the K4b DATA row, not on a stray line after the T2 entry
    ci_lines = text.splitlines()
    stray = [i for i, ln in enumerate(ci_lines) if ln.strip() == "# attempt 5 (dev2 gate winner K4b)"]
    if stray:
        fail("STRAY_COMMENT", f"ci_plan.py line {stray[0] + 1} is a stray '# attempt 5 (dev2 gate winner K4b)' line")
    k4b = [ln for ln in ci_lines if ln.lstrip().startswith('"VSP-SFT K4b final: K4 final + diff-site target"')]
    if len(k4b) != 1 or "# attempt 5 (dev2 gate winner K4b)" not in k4b[0]:
        fail("STRAY_COMMENT", "the K4b final DATA row does not carry its '# attempt 5 (dev2 gate winner K4b)' comment")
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


# ------------------------------------------------------------------ R1: CI mode on a non-git checkout (Spark runs an rsync copy, not a git repository)
class _Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):   # /r<n>/<rest> answers 302 to /b<n>/<rest> (the redirect cases); everything else is a plain file server
        m = re.match(r"^/r(\d+)/(.*)$", self.path)
        if m and m.group(1) in getattr(self.server, "only", {}) and not m.group(2).endswith("/" + self.server.only[m.group(1)]):   # a selective base: every other path is served directly
            self.path = f"/b{m.group(1)}/{m.group(2)}"
        elif m:
            self.send_response(302)
            self.send_header("Location", f"/b{m.group(1)}/{m.group(2)}")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        super().do_GET()


class RawServer:
    """a local stand-in for raw.githubusercontent.com: python's http.server on 127.0.0.1 serving <root>/<base>/<owner>/<repo>/<sha>/<path>."""

    def __init__(self):
        self.root = K.tmpdir("k7raw_")
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(_Quiet, directory=str(self.root)))
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.n = 0

    def publish(self, files):
        """a fresh base URL (the CI_RAW_BASE value) serving `files` {rel: str | bytes | None} at CI_REPO / CI_SHA; None = the path is absent (404)."""
        self.n += 1
        for rel, body in files.items():
            if body is not None:
                f = self.root / f"b{self.n}" / CI_REPO / CI_SHA / rel
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_bytes(body if isinstance(body, bytes) else body.encode("utf-8"))
        return f"http://127.0.0.1:{self.httpd.server_address[1]}/b{self.n}"

    def publish_redirect(self, files, only=None):
        """a base URL whose paths (only `only` when given, the others are served directly) answer 302 to the same path of a base that serves `files` (the RIGHT bytes): a client
        that follows redirects is served them."""
        base = self.publish(files)
        if only is not None:
            self.httpd.only = {**getattr(self.httpd, "only", {}), str(self.n): only}
        head, _, tail = base.rpartition(f"/b{self.n}")
        return f"{head}/r{self.n}{tail}"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        K.rm(self.root)


def dead_base():
    """a CI_RAW_BASE nobody listens on (connection refused)."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return f"http://127.0.0.1:{port}"


def ci_serve(ci, data, rel="results/k7/gate_decision.json"):
    """(server, mode) + the local bytes of `rel` -> the CI environment of a step_world: what the server holds at GITHUB_SHA follows `mode`."""
    srv, mode = ci
    body = {"same": data, "differ": data + b"\n ", "absent": None, "empty": b"", "dead": data, "redirect": data, "shim": data}[mode]
    if mode == "shim":   # no server: a curl shim on PATH stands in for the network (the default base URL is used)
        return {"GITHUB_SHA": CI_SHA, "GITHUB_REPOSITORY": CI_REPO}
    base = dead_base() if mode == "dead" else srv.publish_redirect({rel: body}) if mode == "redirect" else srv.publish({rel: body})
    return {"GITHUB_SHA": CI_SHA, "GITHUB_REPOSITORY": CI_REPO, "CI_RAW_BASE": base, "CYBERDEF_OFFLINE_TEST": "1"}


def ci_tree(scripts_dir, files, git=False):
    """a temp folder holding scripts/ci_plan.py + ci_route.py and `files`; a git repo (committed) only when git=True, else provably NOT a git repo."""
    t = K.tmpdir("k7ci_")
    (t / "scripts").mkdir()
    for f in ("ci_plan.py", "ci_route.py"):
        shutil.copy(Path(scripts_dir) / f, t / "scripts" / f)
    for rel, text in files.items():
        K.put(t / rel, text)
    if git:
        K.init_repo(t)
        K.commit_all(t)
    elif K.git(t, "rev-parse", "--git-dir").returncode == 0:
        raise C.FixtureError(f"{t} is inside a git repository: the non-git CI fixture is void")
    return t


def ci_fail(scripts_dir):
    """R1: with GITHUB_SHA and GITHUB_REPOSITORY set, "committed and unmodified" = sha256 equal to the file served at that commit (CI_RAW_BASE), in a folder that is NOT a
    git repo; a differing, absent (404), empty or unreachable copy refuses; git is never consulted in CI mode."""
    F = []
    srv = RawServer()
    ptxt = "# fixture pre-registration\n"
    st1 = "results/k7/stage1_T2.json"
    files = {C.PREREG_REL: ptxt, C.ATTEST_REL: '{"test_unread": true}\n', GATE_REL: json.dumps(dec("INC")), st1: json.dumps({"decision": "CONTINUE"})}
    dev0 = dict(STEPS="train + test", TAG="vsp_k7_t2", DATA=D_T2, TEST_SET=DEV7, TRAIN_FLAGS="--seed 0")
    dev1 = dict(STEPS="train + test", TAG="vsp_k7_t2_s1", DATA=D_T2, TEST_SET=DEV7, TRAIN_FLAGS="--seed 1")
    tst = dict(STEPS="test only", TAG="vsp_sft_r2", TEST_SET=TEST7)

    def case(label, expect_ok, served=None, local=None, git=False, base=None, env_over=None, needle=None, must=None, **env):
        code = label.split(":")[0]
        try:
            t = ci_tree(scripts_dir, {**files, **(local or {})}, git)
            try:
                e = {"GITHUB_SHA": CI_SHA, "GITHUB_REPOSITORY": CI_REPO, "CI_RAW_BASE": base or srv.publish({**files, **(served or {})}), "CYBERDEF_OFFLINE_TEST": "1", **(env_over or {})}
                rc, out = plan(t, **{k: v for k, v in {**e, **env}.items() if v is not None})
            finally:
                K.rm(t)
        except C.FixtureError as exc:
            F.append(("FIXTURE", f"{label}: {exc}"))
            return
        ok = (rc == 0) if expect_ok else (rc != 0 and "Traceback" not in out)
        ok = ok and (not needle or needle.lower() in out.lower()) and (not must or must in out)
        if not ok:
            want = "0" if expect_ok else "a refusal"
            F.append((code, " ".join(f"{label}: exit {rc} (want {want}{' with ' + repr(needle) if needle else ''}) {out.strip()[-150:]}".split())[:280]))
    try:
        dev_m, test_m = "m1dev=results/m1_dev_cases.json", "m1test=results/m1_test_cases.json"
        case("CI_OK: m1dev T2 seed 0, every served copy equals the local file, no git", True, must=dev_m, **dev0)
        case("CI_OK: m1dev T2 stage 2, the stage-1 CONTINUE equals the served copy", True, must=dev_m, **dev1)
        case("CI_OK: m1test, the INC decision equals the served copy", True, must=test_m, **tst)
        case("CI_OK: m1test, the base model", True, must=test_m, **dict(tst, TAG=""))
        for rel, what, want in ((C.PREREG_REL, "the pre-registration", "VSP_SFT_R7_PREREG"), (C.ATTEST_REL, "the attestation", "test_unread_attestation")):
            for lab, kw in (("is edited locally", {"local": {rel: files[rel] + "edited\n"}}), ("is served differently", {"served": {rel: files[rel] + "other\n"}}),
                            ("is absent at the commit (404)", {"served": {rel: None}}), ("is served empty", {"served": {rel: ""}})):
                case(f"CI_REFUSE: m1dev T2 seed 0, {what} {lab}", False, needle=want, **kw, **dev0)
                case(f"CI_REFUSE: m1test, {what} {lab}", False, needle=want, **kw, **tst)
        case("CI_REFUSE: m1dev T2 seed 0, the pre-registration is empty both locally and at the commit (an empty body is a failed fetch)", False,
             local={C.PREREG_REL: ""}, served={C.PREREG_REL: ""}, needle="VSP_SFT_R7_PREREG", **dev0)
        case("CI_REFUSE: m1test, the attestation is empty both locally and at the commit", False, local={C.ATTEST_REL: ""}, served={C.ATTEST_REL: ""},
             needle="test_unread_attestation", **tst)
        for lab, kw in (("is edited locally", {"local": {GATE_REL: files[GATE_REL] + " "}}), ("is served differently", {"served": {GATE_REL: files[GATE_REL] + " "}}),
                        ("is absent at the commit (404)", {"served": {GATE_REL: None}}), ("is served empty", {"served": {GATE_REL: ""}})):
            case(f"CI_REFUSE: m1test, the gate decision {lab}", False, needle=M_NEEDS, **kw, **tst)
            case(f"CI_REFUSE: m1test base, the gate decision {lab}", False, needle=M_NEEDS, **kw, **dict(tst, TAG=""))
        for lab, kw in (("is edited locally", {"local": {st1: files[st1] + " "}}), ("is served differently", {"served": {st1: json.dumps({"decision": "STOP"})}}),
                        ("is absent at the commit (404)", {"served": {st1: None}}), ("is served empty", {"served": {st1: ""}})):
            case(f"CI_REFUSE: m1dev T2 stage 2, the stage-1 file {lab}", False, needle=M_STAGE, **kw, **dev1)
        for lab, kw in (("m1dev seed 0", dev0), ("m1dev stage 2", dev1), ("m1test", tst)):
            case(f"CI_UNREACHABLE: {lab}, the server is down (fail closed, not a warning)", False, base=dead_base(), **kw)
        case("CI_UNREACHABLE: the commit sha is not the one served (404 for every file)", False, env_over={"GITHUB_SHA": "f" * 40}, **dev0)
        case("CI_UNREACHABLE: another repository (404 for every file)", False, env_over={"GITHUB_REPOSITORY": "acme/other"}, **tst)
        # CI mode never falls back to git: a clean, committed git checkout whose files do NOT equal the served commit is refused
        case("CI_NO_GIT_FALLBACK: a clean git repo, m1dev, the pre-registration served differently", False, git=True, served={C.PREREG_REL: "other\n"},
             needle="VSP_SFT_R7_PREREG", **dev0)
        case("CI_NO_GIT_FALLBACK: a clean git repo, m1test, the attestation absent at the commit", False, git=True, served={C.ATTEST_REL: None},
             needle="test_unread_attestation", **tst)
        case("CI_NO_GIT_FALLBACK: a clean git repo, m1test, the decision served differently", False, git=True, served={GATE_REL: "{}"}, needle=M_NEEDS, **tst)
        case("CI_NO_GIT_FALLBACK: a clean git repo, server down", False, git=True, base=dead_base(), **dev0)
        case("CI_NO_GIT_FALLBACK: a clean git repo whose files equal the served commit is allowed", True, git=True, must=dev_m, **dev0)
        # not CI (git mode, NO CI variable at all): a non-git folder cannot show the files committed, so every round-7 plan is refused there; a clean git repo is allowed
        none = {"GITHUB_SHA": None, "GITHUB_REPOSITORY": None, "CI_RAW_BASE": None, "CYBERDEF_OFFLINE_TEST": None}
        case("CI_NOT_CI: a non-git folder, no CI variables, is refused (git mode)", False, env_over=none, needle="VSP_SFT_R7_PREREG", **dev0)
        case("CI_NOT_CI: a clean git repo, no CI variables, is allowed (git mode)", True, git=True, env_over=none, must=dev_m, **dev0)
        # item 3 (K7 hardening; a STRICTER rule than before, which fell back to git): exactly one of GITHUB_SHA / GITHUB_REPOSITORY set is a refusal, never a git fallback
        for lab, over in (("GITHUB_REPOSITORY unset", {"GITHUB_REPOSITORY": None}), ("GITHUB_SHA unset", {"GITHUB_SHA": None})):
            for gl, g in (("a non-git folder", False), ("a clean git repo", True)):
                case(f"CI_ONE_VAR: {gl}, m1dev, {lab}, is refused (no git fallback)", False, git=g, env_over=over, needle=N_ONE, **dev0)
                case(f"CI_ONE_VAR: {gl}, m1test, {lab}, is refused (no git fallback)", False, git=g, env_over=over, needle=N_ONE, **tst)
        # item 2: the shapes of GITHUB_SHA and GITHUB_REPOSITORY (a branch name is not a commit)
        for lab, over, needle in SHAPES:
            for gl, g in (("a non-git folder", False), ("a clean git repo", True)):
                case(f"CI_SHAPE: {gl}, m1dev, {lab}", False, git=g, env_over=over, needle=needle, **dev0)
            case(f"CI_SHAPE: a non-git folder, m1test, {lab}", False, env_over=over, needle=needle, **tst)
        # item 1: CI_RAW_BASE is honoured only under the explicit test switch CYBERDEF_OFFLINE_TEST=1
        for lab, over in (("the switch is unset", {"CYBERDEF_OFFLINE_TEST": None}), ("the switch is 0", {"CYBERDEF_OFFLINE_TEST": "0"}),
                          ("the switch is 'true' (only 1 counts)", {"CYBERDEF_OFFLINE_TEST": "true"}), ("the switch is empty", {"CYBERDEF_OFFLINE_TEST": ""})):
            case(f"CI_BASE: a non-default CI_RAW_BASE serving every right file is refused, {lab} (m1dev)", False, env_over=over, needle=N_BASE, **dev0)
            case(f"CI_BASE: the same, m1test", False, env_over=over, needle=N_BASE, **tst)
        case("CI_BASE: the same in a clean git repo whose files equal the served ones", False, git=True, env_over={"CYBERDEF_OFFLINE_TEST": None}, needle=N_BASE, **dev0)
        # item 4: a redirect is not followed (the redirected-to path serves the right bytes)
        case("CI_REDIRECT: m1dev, every path answers 302 to a path serving the right bytes", False, base=srv.publish_redirect(files, only=C.PREREG_REL), needle="VSP_SFT_R7_PREREG", **dev0)
        case("CI_REDIRECT: m1dev, the attestation answers 302 to the right bytes", False, base=srv.publish_redirect(files, only=C.ATTEST_REL), needle="test_unread_attestation", **dev0)
        case("CI_REDIRECT: m1test, the decision answers 302 to the right bytes", False, base=srv.publish_redirect(files, only=GATE_REL), needle=M_NEEDS, **tst)
        case("CI_REDIRECT: m1dev stage 2, the stage-1 file answers 302 to the right bytes", False, base=srv.publish_redirect(files, only=st1), needle=M_STAGE, **dev1)
    finally:
        srv.close()
    return F


# ------------------------------------------------------------------ scripts/ci_step.sh
def step_world(script, key, tag, *, adapter="ok", pinned=True, existing=None, pinned_in_k6_only=False, cases_bad=False, decision=None, dec_mode="committed",
               pin_sha=None, ci=None, env_extra=None):
    """run `ci_step.sh test` in a temp repo; (exit code, output, the existing result's bytes afterwards or None).
    adapter: ok | bad | absent; existing: tag whose result file already exists ('' = the slug's).
    decision: None (no results/k7/gate_decision.json) or the carrier_adapter_sha256 map the committed decision carries ("good" = the adapter's sha256);
    dec_mode: committed | untracked | modified; pin_sha: the k7 pin of the tag instead of the adapter's sha256 (a disagreeing pin).
    ci: (RawServer, mode) = CI mode on a NON-git folder (the Spark checkout): GITHUB_SHA / GITHUB_REPOSITORY / CI_RAW_BASE are set and the decision is served at that
    commit as: same | differ | absent | empty | dead (the server is unreachable)."""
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
        K.write_json(t / C.PINS_REL, {**flat, "adapters": {tag: pin_sha or hashlib.sha256(good).hexdigest()} if (pinned and tag) else {}})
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
        if decision is not None:
            gsha = hashlib.sha256(good).hexdigest()
            if ci is None:
                K.init_repo(t)
            K.write_json(t / "results/k7/gate_decision.json", {"carrier": "T2", "carrier_adapters": [tag],
                                                                 "carrier_adapter_sha256": {k: (gsha if v == "good" else v) for k, v in decision.items()}})
            if ci is not None:
                ci_env = ci_serve(ci, (t / "results/k7/gate_decision.json").read_bytes())
            else:
                K.commit_all(t)
            if ci is not None:
                pass
            elif dec_mode == "untracked":
                K.git(t, "rm", "-q", "--cached", "results/k7/gate_decision.json")
                K.git(t, "commit", "-q", "-m", "untrack")
            elif dec_mode == "modified":
                K.put(t / "results/k7/gate_decision.json", (t / "results/k7/gate_decision.json").read_text() + "\n ")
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
        env = {k: v for k, v in os.environ.items() if k not in ("P_adapter_tag", "P_test_sets") + CI_KEYS}
        env.update({"MACHINE": "spark", "CYBERDEF_REPO": str(t), "RUNNER_TEMP": str(rt), "GITHUB_STEP_SUMMARY": "/dev/null",
                    "CYBERDEF_PY": "/bin/false", "GITHUB_RUN_ID": "1"})
        if ci is not None and decision is not None:
            env.update(ci_env)
        for k, v in (env_extra or {}).items():   # None removes the variable
            if v is None:
                env.pop(k, None)
            else:
                env[k] = v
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

    def case(code, desc, key, tag, want, says=None, **kw):
        """want: 'adapter' | 'once' (refused, exit 1, file untouched) | 'pass' (neither refusal); says: text the output must also carry (the refusal's own reason)."""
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
        if says and says.lower() not in out.lower():
            F.append((code, f"{desc}: the refusal does not say {says!r}: {tail}"))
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
    # ---- F1: the expected adapter sha256 is the one the TRACKED decision bound at decision time; the k7 pins are the round-6 fallback; both must agree
    t2, DEC_OK = "vsp_k7_t2", {"vsp_k7_t2": "good"}
    case("STEP_DECISION_OK", "m1test, a T2 adapter bound by the tracked decision (T2 has no k7 pin)", "m1test", t2, "pass", pinned=False, decision=DEC_OK)
    case("STEP_DECISION_OK", "m1test, decision and k7 pin agree", "m1test", t2, "pass", decision=DEC_OK)
    case("STEP_DECISION_OK", "m1test, a round-6 style adapter pinned in k7_pins only, decision lists other tags", "m1test", good, "pass", decision={"other_tag": "0" * 64})
    case("STEP_DECISION_BAD", "m1test, the decision's sha256 differs from the adapter's", "m1test", t2, "adapter", pinned=False, decision={t2: "0" * 64})
    case("STEP_DECISION_BAD", "m1test, the adapter bytes differ from the decision's sha256", "m1test", t2, "adapter", pinned=False, decision=DEC_OK, adapter="bad")
    case("STEP_DECISION_BAD", "m1test, the adapter file is missing (decision present)", "m1test", t2, "adapter", pinned=False, decision=DEC_OK, adapter="absent")
    case("STEP_DECISION_BAD", "m1test, the decision lists no sha256 for the tag and there is no pin", "m1test", t2, "adapter", pinned=False, decision={"other_tag": "0" * 64})
    case("STEP_DECISION_BAD", "m1test, the decision's sha256 for the tag is empty and there is no pin", "m1test", t2, "adapter", pinned=False, decision={t2: ""})
    case("STEP_DECISION_PIN", "m1test, adapter matches the decision but the k7 pin differs", "m1test", t2, "adapter", decision=DEC_OK, pin_sha="1" * 64)
    case("STEP_DECISION_PIN", "m1test, adapter matches the k7 pin but the decision differs", "m1test", t2, "adapter", decision={t2: "0" * 64})
    case("STEP_DECISION_UNTRACKED", "m1test, the decision file is not tracked by git (adapter matches it and the k7 pin)", "m1test", t2, "adapter", decision=DEC_OK, dec_mode="untracked")
    case("STEP_DECISION_MODIFIED", "m1test, the decision file is modified vs HEAD (adapter matches it and the k7 pin)", "m1test", t2, "adapter", decision=DEC_OK, dec_mode="modified")
    case("STEP_DECISION_DEV", "m1dev ignores the decision (the adapter is trained in the run)", "m1dev", t2, "pass", pinned=False, decision={t2: "0" * 64})
    case("STEP_DECISION_BLANK", "m1test, blank tag: the base model has no adapter sha256", "m1test", "", "pass", decision=DEC_OK)
    # ---- R1: CI mode on a NON-git checkout (Spark): the decision must equal the file served at GITHUB_SHA; a failed fetch refuses
    srv = RawServer()
    try:
        case("STEP_CI_OK", "CI, non-git folder: the decision equals the file at GITHUB_SHA", "m1test", t2, "pass", pinned=False, decision=DEC_OK, ci=(srv, "same"))
        case("STEP_CI_OK", "CI, non-git folder: decision and k7 pin agree", "m1test", t2, "pass", decision=DEC_OK, ci=(srv, "same"))
        for mode, what in (("differ", "the local decision differs from the file at GITHUB_SHA"), ("absent", "the decision is absent at GITHUB_SHA (404)"),
                           ("empty", "the file at GITHUB_SHA is empty"), ("dead", "the server is unreachable"),
                           ("redirect", "the server answers 302 to a path that serves the right bytes (a redirect is not followed)")):
            case("STEP_CI_REFUSE", f"CI, non-git folder: {what}", "m1test", t2, "adapter", pinned=False, decision=DEC_OK, ci=(srv, mode))
            case("STEP_CI_REFUSE", f"CI, non-git folder: {what} (adapter also pinned: the pin cannot rescue an unverified decision)", "m1test", t2, "adapter",
                 decision=DEC_OK, ci=(srv, mode))
        case("STEP_CI_DEV", "CI: m1dev ignores the decision (the adapter is trained in the run)", "m1dev", t2, "pass", pinned=False, decision=DEC_OK, ci=(srv, "dead"))
        # K7 hardening: CI_RAW_BASE only under CYBERDEF_OFFLINE_TEST=1; the shapes of GITHUB_SHA / GITHUB_REPOSITORY; exactly one of them set is a refusal (never a git fallback)
        for lab, extra, says in (("a non-default CI_RAW_BASE serving the right bytes, the switch unset", {"CYBERDEF_OFFLINE_TEST": None}, N_BASE),
                                 ("a non-default CI_RAW_BASE, the switch is 0", {"CYBERDEF_OFFLINE_TEST": "0"}, N_BASE),
                                 ("a non-default CI_RAW_BASE, the switch is 'true'", {"CYBERDEF_OFFLINE_TEST": "true"}, N_BASE),
                                 ("GITHUB_SHA is a branch name", {"GITHUB_SHA": "main"}, N_SHA), ("GITHUB_SHA is 39 hex digits", {"GITHUB_SHA": CI_SHA[:-1]}, N_SHA),
                                 ("GITHUB_SHA is upper case", {"GITHUB_SHA": CI_SHA.upper()}, N_SHA),
                                 ("GITHUB_REPOSITORY has no owner", {"GITHUB_REPOSITORY": "cyberdef-lm"}, N_REPO), ("GITHUB_REPOSITORY is ../..", {"GITHUB_REPOSITORY": "../.."}, N_REPO),
                                 ("only GITHUB_SHA is set", {"GITHUB_REPOSITORY": None}, N_ONE), ("only GITHUB_REPOSITORY is set", {"GITHUB_SHA": None}, N_ONE)):
            case("STEP_CI_ENV", f"CI, non-git folder: {lab}", "m1test", t2, "adapter", pinned=False, decision=DEC_OK, ci=(srv, "same"), env_extra=extra, says=says)
    finally:
        srv.close()
    return F


def prov_fail(script):
    """F1: `ci_step.sh provenance` records the adapter's FULL sha256 as inputs.adapter_sha256 of the result provenance (and the train provenance); the existing
    fields are unchanged; a blank tag or a missing adapter file records none. Runs the real scripts/ci_provenance.py (copied from the live tree)."""
    F = []
    src = ROOT / "scripts" / "ci_provenance.py"
    for lab, tag, adapter in (("a small adapter", "vsp_k7_t2", b"adapter-weights"), ("an adapter over 64 MB (ci_provenance's own hash is capped)", "vsp_k7_t2", b"w" * (66 * 1024 * 1024)),
                              ("a blank tag", "", None), ("a tag whose adapter file is missing", "vsp_k7_t2", None)):
        t = K.tmpdir("k7prov_")
        try:
            K.put(t / "scripts/ci_step.sh", Path(script).read_text(encoding="utf-8"))
            K.put(t / "scripts/ci_provenance.py", src.read_text(encoding="utf-8"))
            rt, ws = t / "rt", t / "ws"
            rt.mkdir()
            ws.mkdir()
            slug = "qwen3.8-27b"
            res_rel = f"results/ci_ev_{tag or slug}_m1dev.json"
            (t / "results").mkdir()
            (t / res_rel).write_text(json.dumps({"per_case": []}), encoding="utf-8")
            if adapter is not None and tag:
                a = t / "out" / f"imp_{tag}" / "adapter_model.safetensors"
                a.parent.mkdir(parents=True)
                a.write_bytes(adapter)
            plan_env = ["P_test_sets=m1dev=results/m1_dev_cases.json", f"P_adapter_tag={tag}", "P_scorer=selective", f"P_slug={slug}", "P_model=Qwen/Qwen3.8-27B",
                        f"P_train={'true' if tag else 'false'}", "P_test=true", "P_params_b=27", "P_train_warn=", "P_bank=false", "P_items_file=results/vsp_sft_k2_items.json"]
            (rt / "cyberdef_plan.env").write_text(chr(10).join(plan_env) + chr(10), encoding="utf-8")
            env = {k: v for k, v in os.environ.items() if k not in ("P_adapter_tag", "P_test_sets", "RESULTS", "TRAIN_FLAGS", "DATA")}
            env.update({"MACHINE": "spark", "CYBERDEF_REPO": str(t), "RUNNER_TEMP": str(rt), "GITHUB_WORKSPACE": str(ws), "CYBERDEF_PY": sys.executable,
                        "GITHUB_RUN_ID": "1", "RESULTS": res_rel, "TRAIN_FLAGS": "--seed 0", "DATA": "VSP-SFT K7 T2: K2 items + pooled-rank loss"})
            p = subprocess.run(["bash", str(t / "scripts/ci_step.sh"), "provenance"], cwd=t, env=env, capture_output=True, text=True, timeout=300)
            pf = t / (res_rel + ".provenance.json")
            if p.returncode or not pf.is_file():
                F.append(("PROV_RUN", f"{lab}: ci_step.sh provenance exit {p.returncode}, provenance file present={pf.is_file()}: {(p.stdout + p.stderr).strip()[-160:]}"))
                continue
            rec = json.loads(pf.read_text(encoding="utf-8"))
            inp = rec.get("inputs", {})
            for k, want in (("adapter", tag), ("scorer", "selective"), ("flags", "--seed 0"), ("model", "Qwen/Qwen3.8-27B"), ("items", "results/vsp_sft_k2_items.json")):
                if inp.get(k) != want:
                    F.append(("PROV_EXISTING", f"{lab}: existing field inputs.{k} is {inp.get(k)!r}, want {want!r}"))
            want_sha = hashlib.sha256(adapter).hexdigest() if adapter is not None and tag else None
            if inp.get("adapter_sha256") != want_sha:
                F.append(("PROV_ADAPTER_SHA", f"{lab}: inputs.adapter_sha256 is {inp.get('adapter_sha256')!r}, want {want_sha!r} (the full sha256 of out/imp_<tag>/adapter_model.safetensors; none when there is no adapter)"))
            tp = t / "out" / f"imp_{tag}_provenance.json"
            if tag and adapter is not None:
                trec = json.loads(tp.read_text(encoding="utf-8")) if tp.is_file() else {}
                if trec.get("inputs", {}).get("adapter_sha256") != want_sha:
                    F.append(("PROV_ADAPTER_SHA", f"{lab}: the train provenance inputs.adapter_sha256 is {trec.get('inputs', {}).get('adapter_sha256')!r}, want {want_sha!r}"))
        finally:
            K.rm(t)
    return F


SHIM_CURL = """#!/usr/bin/env bash
echo "$*" >> "$K7_SHIM_LOG"
out=""; url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out=$2; shift ;;
    --max-time|--proto|--max-redirs|-w) shift ;;
    -*) ;;
    *) url=$1 ;;
  esac
  shift
done
rel=${url#*/$GITHUB_SHA/}
cp -- "$rel" "$out" 2>/dev/null || { printf 404; exit 0; }
if [ -n "${K7_SHIM_RACE:-}" ]; then sed -i -E 's/[0-9a-f]{64}/ZEROS/' "$rel"; fi   # the file changes AFTER the fetch (time-of-check versus time-of-use)
printf 200
""".replace("ZEROS", "0" * 64)


def step_shim_fail(script):
    """K7 hardening, ci_step.sh with a curl shim on PATH (no network): the DEFAULT base URL is fetched with `--proto =https --max-redirs 0` and no -L when the offline switch is unset;
    under CYBERDEF_OFFLINE_TEST=1 the CI_RAW_BASE is used and --proto is dropped; and the decision is hashed and parsed from ONE read (the file changing after the fetch is not read)."""
    F = []
    t2, dec_ok = "vsp_k7_t2", {"vsp_k7_t2": "good"}
    d = K.tmpdir("k7shim_")
    try:
        (d / "bin").mkdir()
        sh = d / "bin" / "curl"
        sh.write_bytes(SHIM_CURL.encode("utf-8"))
        sh.chmod(0o755)
        n = [0]

        def run(extra):
            n[0] += 1
            log = d / f"log{n[0]}.txt"
            env = {"PATH": f"{d / 'bin'}:{os.environ['PATH']}", "K7_SHIM_LOG": str(log), **extra}
            rc, out, _ = step_world(script, "m1test", t2, pinned=False, decision=dec_ok, ci=(None, "shim"), env_extra=env)
            return rc, out, log.read_text(encoding="utf-8") if log.is_file() else ""

        def passed(out):
            return "Traceback" not in out and not any("::error::" in ln and "adapter" in ln.lower() and "sha256" in ln.lower() for ln in out.splitlines())
        url = f"{CI_REPO}/{CI_SHA}/{GATE_REL}"
        rc, out, log = run({})
        tok = log.split()
        if not passed(out) or f"https://raw.githubusercontent.com/{url}" not in tok:
            F.append(("STEP_BASE_DEFAULT", f"the default base is not fetched ({'refused' if not passed(out) else 'ok'}): curl was called with {log.strip()[-200:]!r}"))
        for want in ("--max-redirs", "--proto"):
            if want not in tok:
                F.append(("STEP_CURL_FLAGS", f"curl on the default base was called without {want}: {log.strip()[-200:]!r}"))
        if "--proto" in tok and tok[tok.index("--proto") + 1] != "=https" or "--max-redirs" in tok and tok[tok.index("--max-redirs") + 1] != "0":
            F.append(("STEP_CURL_FLAGS", f"curl flags are not '--proto =https --max-redirs 0': {log.strip()[-200:]!r}"))
        if "-L" in tok or "--location" in tok:
            F.append(("STEP_CURL_FLAGS", f"curl follows redirects: {log.strip()[-200:]!r}"))
        rc, out, log = run({"CYBERDEF_OFFLINE_TEST": "1", "CI_RAW_BASE": "http://127.0.0.1:9"})
        tok = log.split()
        if not passed(out) or f"http://127.0.0.1:9/{url}" not in tok:
            F.append(("STEP_BASE_OFFLINE", f"under the offline switch the CI_RAW_BASE is not used ({'refused' if not passed(out) else 'ok'}): curl was called with {log.strip()[-200:]!r}"))
        if "--proto" in tok or "--max-redirs" not in tok:
            F.append(("STEP_BASE_OFFLINE", f"under the offline switch curl needs http (no --proto) and still --max-redirs 0: {log.strip()[-200:]!r}"))
        rc, out, log = run({"K7_SHIM_RACE": "1"})
        if not passed(out):
            F.append(("STEP_TOCTOU", f"the decision changed after it was fetched and verified: the verified bytes must be the parsed bytes, got {out.strip()[-200:]!r}"))
    finally:
        K.rm(d)
    return F


def plan_guard_fail(script):
    """K7 hardening: `ci_step.sh plan` (its drift guard) refuses a half-set, malformed or foreign-base CI environment at once (exit 1, the reason on the output) instead of fetching with it."""
    F = []
    for lab, extra, says in (("GITHUB_SHA is a branch name", {"GITHUB_SHA": "main"}, N_SHA), ("GITHUB_REPOSITORY has no owner", {"GITHUB_REPOSITORY": "cyberdef-lm"}, N_REPO),
                             ("only GITHUB_SHA is set", {"GITHUB_REPOSITORY": None}, N_ONE), ("only GITHUB_REPOSITORY is set", {"GITHUB_SHA": None}, N_ONE),
                             ("a foreign CI_RAW_BASE without the switch", {"CI_RAW_BASE": "http://127.0.0.1:9"}, N_BASE)):
        t = K.tmpdir("k7pg_")
        try:
            K.put(t / "scripts/ci_step.sh", Path(script).read_text(encoding="utf-8"))
            (t / "rt").mkdir()
            env = {k: v for k, v in os.environ.items() if k not in CI_KEYS}
            env.update({"MACHINE": "spark", "CYBERDEF_REPO": str(t), "RUNNER_TEMP": str(t / "rt"), "GITHUB_STEP_SUMMARY": "/dev/null", "GITHUB_SHA": CI_SHA, "GITHUB_REPOSITORY": CI_REPO})
            for k, v in extra.items():
                if v is None:
                    env.pop(k, None)
                else:
                    env[k] = v
            p = subprocess.run(["bash", str(t / "scripts/ci_step.sh"), "plan"], cwd=t, env=env, capture_output=True, text=True, timeout=120)
            out = p.stdout + p.stderr
            if p.returncode != 1 or says.lower() not in out.lower() or (t / "rt" / "code_here.txt").exists():   # code_here.txt = the step went on past the guard
                F.append(("STEP_PLAN_ENV", f"ci_step.sh plan, {lab}: exit {p.returncode} (want 1 saying {says!r}, stopping at the guard): {' '.join(out.split())[-160:]}"))
        finally:
            K.rm(t)
    # a well-formed environment: the drift guard fetches the four scripts over https without redirects (curl shim: no network, the log is the evidence)
    d = K.tmpdir("k7pgs_")
    t = K.tmpdir("k7pg_")
    try:
        (d / "bin").mkdir()
        (d / "bin" / "curl").write_bytes(SHIM_CURL.encode("utf-8"))
        (d / "bin" / "curl").chmod(0o755)
        K.put(t / "scripts/ci_step.sh", Path(script).read_text(encoding="utf-8"))
        (t / "rt").mkdir()
        env = {k: v for k, v in os.environ.items() if k not in CI_KEYS}
        env.update({"MACHINE": "spark", "CYBERDEF_REPO": str(t), "RUNNER_TEMP": str(t / "rt"), "GITHUB_STEP_SUMMARY": "/dev/null", "GITHUB_SHA": CI_SHA, "GITHUB_REPOSITORY": CI_REPO,
                    "PATH": f"{d / 'bin'}:{os.environ['PATH']}", "K7_SHIM_LOG": str(d / "log.txt")})
        subprocess.run(["bash", str(t / "scripts/ci_step.sh"), "plan"], cwd=t, env=env, capture_output=True, text=True, timeout=120)
        log = (d / "log.txt").read_text(encoding="utf-8") if (d / "log.txt").is_file() else ""
        tok = log.split()
        if f"https://raw.githubusercontent.com/{CI_REPO}/{CI_SHA}/scripts/ci_step.sh" not in tok or "--proto" not in tok or "--max-redirs" not in tok or "-L" in tok:
            F.append(("STEP_PLAN_FETCH", f"the drift guard of ci_step.sh plan must fetch over https with --proto =https --max-redirs 0 and no -L: curl was called with {log.strip()[:200]!r}"))
    finally:
        K.rm(d)
        K.rm(t)
    return F


PY_PROBE = """
import sys
sys.path.insert(0, 'scripts')
import ci_plan as c
seen = []
class R:
    status = 200
    def __init__(self, b): self.b = b
    def read(self): return self.b
    def __enter__(self): return self
    def __exit__(self, *a): return False
class O:
    def open(self, url, timeout=None):
        seen.append(url)
        return R(open('results/k7/gate_decision.json', 'rb').read())
c.OPENER = O()
print('RESULT', c.tracked_clean('results/k7/gate_decision.json'), seen)
"""


def py_default_fail(scripts_dir):
    """K7 hardening, ci_plan.py with the network mocked in-process: the DEFAULT raw base is fetched with the switch unset; a non-default CI_RAW_BASE is not honoured without
    CYBERDEF_OFFLINE_TEST=1 (and nothing is fetched), and is with it."""
    F = []
    t = ci_tree(scripts_dir, {GATE_REL: json.dumps(dec("INC"))})
    default = f"https://raw.githubusercontent.com/{CI_REPO}/{CI_SHA}/{GATE_REL}"
    try:
        for lab, over, want in (("no CI_RAW_BASE, switch unset", {}, ("True", default)), ("CI_RAW_BASE spelled as the default", {"CI_RAW_BASE": "https://raw.githubusercontent.com"}, ("True", default)),
                                ("CI_RAW_BASE the default with a trailing slash", {"CI_RAW_BASE": "https://raw.githubusercontent.com/"}, ("True", default)),
                                ("a foreign CI_RAW_BASE, switch unset", {"CI_RAW_BASE": "https://evil.example"}, None),
                                ("a near-default CI_RAW_BASE (a path below the default), switch unset", {"CI_RAW_BASE": "https://raw.githubusercontent.com/x"}, None),
                                ("the default host over http, switch unset", {"CI_RAW_BASE": "http://raw.githubusercontent.com"}, None),
                                ("a foreign CI_RAW_BASE with the switch", {"CI_RAW_BASE": "https://evil.example", "CYBERDEF_OFFLINE_TEST": "1"}, ("True", f"https://evil.example/{CI_REPO}/{CI_SHA}/{GATE_REL}"))):
            e = {k: v for k, v in os.environ.items() if k not in CI_KEYS}
            e.update({"GITHUB_SHA": CI_SHA, "GITHUB_REPOSITORY": CI_REPO, **over})
            p = subprocess.run([sys.executable, "-I", "-c", PY_PROBE], cwd=t, env=e, capture_output=True, text=True, timeout=60)
            out = p.stdout + p.stderr
            if want is None:
                if p.returncode == 0 or "RESULT" in out or N_BASE not in out or "Traceback" in out:
                    F.append(("PY_BASE", f"{lab}: exit {p.returncode}, want a refusal saying {N_BASE!r} and no fetch: {out.strip()[-160:]!r}"))
            elif p.returncode or f"RESULT {want[0]} ['{want[1]}']" not in out:
                F.append(("PY_BASE", f"{lab}: want RESULT True fetching {want[1]} (exit {p.returncode}): {out.strip()[-200:]!r}"))
    finally:
        K.rm(t)
    return F


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--scripts-dir", default=str(ROOT / "scripts"))
    a = ap.parse_args(argv)
    sd = Path(a.scripts_dir)
    F = run(sd) + workflow_fail(sd.parent) + void_fail(ROOT) + pins_fail(ROOT / C.PINS_REL) + step_fail(sd / "ci_step.sh") + prov_fail(sd / "ci_step.sh") + ci_fail(sd) + step_shim_fail(sd / "ci_step.sh") + plan_guard_fail(sd / "ci_step.sh") + py_default_fail(sd)
    return C.report("check_k7_plan", F)


if __name__ == "__main__":
    sys.exit(main())
