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
Round-6 hardening, also asserted here:
  R1_*       any run naming m1dev or m1test (the test set, whatever the steps) is refused unless MODEL == Qwen/Qwen3.8-27B and the scorer is
             selective (SCORER not zero-shot); other sets keep accepting other models. COMMENT: the comment on K6_REFUSED_TAG reads
             "orphan of attempt-5 run 45821835827 (network outage 27 Nov: trained, never tested); superseded by vsp_final_k4b_s2_r2
             (run 45941994411)".
  PINS_*     acceptance/improve/k6_pins.json keeps its five file pins and gains "adapters": exactly the sha256 of out/imp_<tag>/
             adapter_model.safetensors for each of the 9 listed adapters.
  STEP_*     scripts/ci_step.sh (bash -n clean; run in a temp repo up to its first refusal, never past it into a model): in the test step, for
             the set m1dev or m1test and a NON-BLANK adapter tag, sha256(out/imp_<tag>/adapter_model.safetensors) must equal
             k6_pins.json adapters[tag], else ::error:: and exit 1 (a blank tag has no adapter to pin); for the set m1test, an existing
             results/ci_ev_<tag or slug>_m1test.json is refused (exit 1, the file untouched: M1-test is read once; a defect re-run moves
             the file aside by hand); m1dev is never refused for an existing result and other sets carry neither rule.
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
BASE_STEP_REV = "1d04014"   # the build whose ci_step.sh the STEP selftest patches (the live file is never touched)
REFUSED_COMMENT = ("orphan of attempt-5 run 45821835827 (network outage 27 Nov: trained, never tested); "
                   "superseded by vsp_final_k4b_s2_r2 (run 45941994411)")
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
    refused_lines = [ln for ln in src.read_text(encoding="utf-8").splitlines() if ln.startswith("K6_REFUSED_TAG")]
    comment_bad = not refused_lines or ("# " + REFUSED_COMMENT) not in refused_lines[0]
    comment_msg = f"the K6_REFUSED_TAG line does not carry the comment '# {REFUSED_COMMENT}': {refused_lines[:1]}"
    if F:
        return F
    if comment_bad and (not only or "COMMENT".startswith(only)):
        fail("COMMENT", comment_msg)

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
    # --- R1: m1dev / m1test only with the 27B model and the selective scorer
    other = "Qwen/Qwen3.8-14B"
    case("REFUSE_R1_MODEL: m1dev, the base model with another model", False, **test("", DEV_SET, MODEL=other))
    case("REFUSE_R1_MODEL: m1dev, a listed adapter with another model", False, **test("vsp_sft_r1", DEV_SET, MODEL=other))
    case("REFUSE_R1_MODEL: m1dev with no model at all", False, **test("", DEV_SET, MODEL=""))
    case("REFUSE_R1_MODEL: m1test (GO decision), the base model with another model", False, "GO", **test("", TEST_SET, MODEL=other))
    case("REFUSE_R1_MODEL: m1test (GO decision), a winner adapter with another model", False, "GO", **test("vsp_final_k4b", TEST_SET, MODEL=other))
    case("REFUSE_R1_MODEL: m1test (GO decision) with no model at all", False, "GO", **test("", TEST_SET, MODEL=""))
    case("REFUSE_R1_SCORER: m1dev, the base model scored zero-shot", False, **test("", DEV_SET, SCORER="zero-shot (Ollama)"))
    case("REFUSE_R1_SCORER: m1dev, a listed adapter scored zero-shot", False, **test("vsp_sft_r2_s1", DEV_SET, SCORER="zeroshot"))
    case("REFUSE_R1_SCORER: m1test (GO decision), the base model scored zero-shot", False, "GO", **test("", TEST_SET, SCORER="zero-shot"))
    case("REFUSE_R1_SCORER: m1test (GO decision), a winner adapter scored zero-shot", False, "GO", **test("vsp_final_k4b_s1", TEST_SET, SCORER="zeroshot"))
    case("ALLOW_R1: m1dev with the 27B model and the selective scorer named explicitly", True, must=dev_m, **test("vsp_sft_r1", DEV_SET, SCORER="selective"))
    case("ALLOW_R1: m1test (GO decision) with the 27B model and the selective scorer named explicitly", True, "GO", must=test_m,
         **test("vsp_final_k4b", TEST_SET, SCORER="selective"))
    case("UNCHANGED_MODEL: the base model on dev2 may still use another model", True, must="vspdev2=results/vsp_dev2_cases.json",
         **test("", DEV2_SET, MODEL=other))
    case("UNCHANGED_SCORER: the base model on dev2 may still be scored zero-shot", True, must="vspdev2=results/vsp_dev2_cases.json",
         **test("", DEV2_SET, SCORER="zero-shot"))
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



# ------------------------------------------------------------------ k6_pins.json: the nine adapter pins
def pins_fail(path):
    obj, err = K.read_json(path)
    if err:
        return [("PINS_FILE", err)]
    if not isinstance(obj, dict):
        return [("PINS_FILE", f"{path} is not a JSON object")]
    F = []
    for key in K.TRAIN_KEYS + [K.DEV_KEY, K.TEST_KEY]:
        v = obj.get(key)
        if not (isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v)):
            F.append(("PINS_FLAT", f"the file pin {key} is missing or not a sha256 ({v!r})"))
    ad = obj.get("adapters")
    if not isinstance(ad, dict):
        return F + [("PINS_ADAPTERS", f"no \"adapters\" object (got {type(ad).__name__})")]
    for tag, sha in K.ADAPTER_SHAS.items():
        if ad.get(tag) != sha:
            F.append(("PINS_ADAPTERS", f"adapters[{tag!r}] is {str(ad.get(tag))[:16]!r}, want {sha[:16]}..."))
    extra = sorted(set(ad) - set(K.ADAPTER_SHAS))
    if extra:
        F.append(("PINS_ADAPTERS", f"adapters names more than the 9 listed adapters: {extra}"))
    return F


# ------------------------------------------------------------------ scripts/ci_step.sh: the test-step guards (run until the first refusal, never into a model)
GUARD = r"""    case "$key" in m1dev|m1test)   # round 6: the adapter scored here is the pinned one (a blank tag is the base model: nothing to pin)
      if [ -n "$P_adapter_tag" ]; then
        AH=$(sha256sum "out/imp_$P_adapter_tag/adapter_model.safetensors" 2>/dev/null | cut -c1-64 || true); AW=$(k6_adapter_pin "$P_adapter_tag" || true)
        [ -n "$AW" ] && [ "$AH" = "$AW" ] || { echo "::error::adapter out/imp_$P_adapter_tag sha256 ${AH:0:16} does not match acceptance/improve/k6_pins.json adapters (${AW:0:16})"; exit 1; }
      fi ;;
    esac
    if [ "$key" = m1test ] && [ -e "$OUT" ]; then   # M1-test is read once: a defect re-run moves the result aside by hand
      echo "::error::$OUT already exists: M1-test is read once (a defect re-run needs the file moved aside by hand)"; exit 1; fi
"""
HELPER = r"""k6_adapter_pin() {   # sha256 pinned for an adapter's adapter_model.safetensors in acceptance/improve/k6_pins.json ("" when absent)
  python3 -c "import json, sys; print((json.load(open('acceptance/improve/k6_pins.json')).get('adapters') or {}).get(sys.argv[1], ''))" "$1" 2>/dev/null
}
"""
OUT_LINE = '    OUT="results/ci_ev_${P_adapter_tag:-$P_slug}${SFX}_${key}.json"\n'
PIN_FN_END = "code_manifest() {"


def base_step_text():
    return subprocess.run(["git", "-C", str(ROOT), "show", f"{BASE_STEP_REV}:scripts/ci_step.sh"], capture_output=True, text=True, check=True).stdout


def patched_step(dst, drop=()):
    d = set(drop)
    g = GUARD
    if "adapter" in d:
        g = g.replace('[ -n "$AW" ] && [ "$AH" = "$AW" ] || { echo', 'true || { echo')
    if "adapter_dev_only" in d:
        g = g.replace('case "$key" in m1dev|m1test)', 'case "$key" in m1dev)')
    if "adapter_blank" in d:
        g = g.replace('if [ -n "$P_adapter_tag" ]; then', 'if true; then')
    if "adapter_empty_ok" in d:
        g = g.replace('[ -n "$AW" ] && [ "$AH" = "$AW" ] || {', '[ "$AH" = "$AW" ] || {')
    if "once" in d:
        g = g.replace('if [ "$key" = m1test ] && [ -e "$OUT" ]; then', 'if false; then')
    if "once_dev" in d:
        g = g.replace('if [ "$key" = m1test ] && [ -e "$OUT" ]; then', 'if [ "$key" != vspdev2 ] && [ -e "$OUT" ]; then')
    if "once_tag" in d:
        g = g.replace('if [ "$key" = m1test ] && [ -e "$OUT" ]; then', 'if [ "$key" = m1test ] && [ -n "$P_adapter_tag" ] && [ -e "$OUT" ]; then')
    if "once_overwrite" in d:
        g = g.replace('exit 1; fi\n', ': > "$OUT"; exit 1; fi\n')
    t = K.mutate(base_step_text(), OUT_LINE, OUT_LINE + g)
    t = K.mutate(t, PIN_FN_END, HELPER + PIN_FN_END)
    Path(dst).parent.mkdir(parents=True, exist_ok=True)
    Path(dst).write_text(t, encoding="utf-8", newline="\n")


def step_world(script, key, tag, *, adapter="ok", pinned=True, existing=None):
    """run `ci_step.sh test` in a temp repo; (exit code, output, the existing result's bytes afterwards or None).
    adapter: ok (matches the pin) | bad (other bytes) | absent; existing: tag whose result file already exists ('' = the slug's)."""
    t = K.tmpdir("k6step_")
    try:
        good = b"adapter-weights"
        cases_rel = {"m1dev": "results/m1_dev_cases.json", "m1test": "results/m1_test_cases.json", "vspdev2": "results/vsp_dev2_cases.json"}[key]
        K.put(t / "scripts/ci_step.sh", Path(script).read_text(encoding="utf-8"))
        (t / cases_rel).parent.mkdir(parents=True, exist_ok=True)
        (t / "results/m1_dev_cases.json").write_bytes(b"dev")
        (t / "results/m1_test_cases.json").write_bytes(b"test")
        (t / "results/vsp_dev2_cases.json").write_bytes(b"dev2")
        pins = {K.DEV_KEY: hashlib.sha256(b"dev").hexdigest(), K.TEST_KEY: hashlib.sha256(b"test").hexdigest(),
                "adapters": {tag: hashlib.sha256(good).hexdigest()} if (pinned and tag) else {}}
        K.write_json(t / K.PINS_REL, pins)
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


def step_fail(path, only=None):
    p = Path(path)
    if not p.is_file():
        return [("STEP_FILE", f"{p} does not exist")]
    r = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True)
    if r.returncode:
        return [("STEP_SYNTAX", f"bash -n {p.name}: {r.stderr.strip()[-160:]}")]
    F = []
    text = p.read_text(encoding="utf-8")
    for needle in ("k6_pins.json", "adapters", "adapter_model.safetensors", "m1test", "m1dev"):
        if needle not in text:
            F.append(("STEP_STATIC", f"ci_step.sh does not mention {needle!r}"))
    good = "vsp_final_k4b"

    def adapter_refused(out):
        return any("::error::" in ln and "adapter" in ln.lower() and "sha256" in ln.lower() for ln in out.splitlines())

    def once_refused(out):
        return any("::error::" in ln and "already exist" in ln.lower() for ln in out.splitlines())

    def case(code, desc, key, tag, want, **kw):
        """want: 'adapter' (refused, exit 1) | 'once' (refused, exit 1, the file untouched) | 'pass' (neither refusal)."""
        if only and not code.startswith(only):
            return
        try:
            rc, out, kept = step_world(p, key, tag, **kw)
        except Exception as exc:
            F.append((code, f"{desc}: checker error {type(exc).__name__}: {exc}"))
            return
        ar, orf = adapter_refused(out), once_refused(out)
        tail = out.strip()[-110:].replace("\n", " | ")
        if want == "adapter" and not (ar and rc == 1):
            F.append((code, f"{desc}: expected the adapter refusal (::error:: ... adapter sha256, exit 1), got exit {rc}: {tail}"))
        elif want == "once" and not (orf and rc == 1 and kept == b"EXISTING"):
            F.append((code, f"{desc}: expected the read-once refusal (::error:: ... already exists, exit 1, file untouched), got exit {rc}, kept={kept!r}: {tail}"))
        elif want == "pass" and (ar or orf):
            F.append((code, f"{desc}: refused although it must pass this guard: {tail}"))
        elif want == "pass" and "Traceback" in out:
            F.append((code, f"{desc}: a traceback: {tail}"))
    case("STEP_ADAPTER_OK", "m1dev, an adapter that matches its pin", "m1dev", good, "pass")
    case("STEP_ADAPTER_OK", "m1test, an adapter that matches its pin", "m1test", good, "pass")
    case("STEP_ADAPTER_BAD", "m1dev, an adapter whose bytes differ from the pin", "m1dev", good, "adapter", adapter="bad")
    case("STEP_ADAPTER_BAD", "m1test, an adapter whose bytes differ from the pin", "m1test", good, "adapter", adapter="bad")
    case("STEP_ADAPTER_ABSENT", "m1dev, the adapter file is missing (pin present)", "m1dev", good, "adapter", adapter="absent")
    case("STEP_ADAPTER_UNPINNED", "m1dev, an adapter with no pin", "m1dev", good, "adapter", pinned=False)
    case("STEP_ADAPTER_UNPINNED", "m1test, an adapter with no pin and no file (two empty strings must not compare equal)", "m1test", good, "adapter",
         pinned=False, adapter="absent")
    case("STEP_ADAPTER_BLANK", "m1dev with a blank tag (the base model) has no adapter to pin", "m1dev", "", "pass")
    case("STEP_ADAPTER_BLANK", "m1test with a blank tag has no adapter to pin", "m1test", "", "pass")
    case("STEP_ADAPTER_OTHERSET", "another set (vspdev2) with a bad adapter is not subject to the k6 pin", "vspdev2", good, "pass", adapter="bad")
    case("STEP_ONCE", "m1test, the result file of the tag already exists", "m1test", good, "once", existing=good)
    case("STEP_ONCE", "m1test, blank tag: the base model's result file already exists", "m1test", "", "once", existing="")
    case("STEP_ONCE_FRESH", "m1test, no result file yet", "m1test", good, "pass")
    case("STEP_ONCE_FRESH", "m1test, only another tag's result file exists", "m1test", good, "pass", existing="vsp_sft_r1")
    case("STEP_ONCE_DEV", "m1dev may be re-run: an existing m1dev result is not refused", "m1dev", good, "pass", existing=good)
    case("STEP_ONCE_DEV", "m1dev, blank tag, existing result", "m1dev", "", "pass", existing="")
    case("STEP_ONCE_OTHERSET", "another set's existing result is not refused", "vspdev2", good, "pass", existing=good)
    return F


# ------------------------------------------------------------------ selftest
CONSTS = '''# round 6 (fixture)
M1_DEV_SET = "M1 dev R2026-01..08 (round 6; base + 9 listed finals)"
M1_TEST_SET = "M1 test R2026-09..10 (round 6; only after the committed dev GO)"
K6_GATE_DECISION = "results/k6/gate_decision.json"
K6_ADAPTERS = ("vsp_sft_r1", "vsp_sft_r1_s1", "vsp_sft_r1_s2", "vsp_sft_r2", "vsp_sft_r2_s1", "vsp_sft_r2_s2",
               "vsp_final_k4b", "vsp_final_k4b_s1", "vsp_final_k4b_s2_r2")
K6_REFUSED_TAG = "vsp_final_k4b_s2"   # orphan of attempt-5 run 45821835827 (network outage 27 Nov: trained, never tested); superseded by vsp_final_k4b_s2_r2 (run 45941994411)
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
    if "model" not in d:
        cond = "k6dev" if "model_test" in d else "(k6dev or k6test)"
        s += f'    if {cond} and model != "Qwen/Qwen3.8-27B":\n        raise SystemExit("plan: m1dev / m1test need the 27B model")\n'
    if "scorer" not in d:
        cond = "k6dev" if "scorer_test" in d else "(k6dev or k6test)"
        s += f'    if {cond} and scorer != "selective":\n        raise SystemExit("plan: m1dev / m1test need the selective scorer")\n'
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
             ("mutant: any model on m1dev / m1test", ("model",), "REFUSE_R1_MODEL"),
             ("mutant: the model is checked on m1dev only", ("model_test",), "REFUSE_R1_MODEL"),
             ("mutant: any scorer on m1dev / m1test", ("scorer",), "REFUSE_R1_SCORER"),
             ("mutant: the scorer is checked on m1dev only", ("scorer_test",), "REFUSE_R1_SCORER"),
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
        # --- k6_pins.json adapters
        flat = {k: hashlib.sha256(k.encode()).hexdigest() for k in K.TRAIN_KEYS + [K.DEV_KEY, K.TEST_KEY]}

        def pins_case(name, want, mod):
            obj = {**flat, "adapters": dict(K.ADAPTER_SHAS)}
            obj = mod(obj) or obj
            f = tmp / f"pins_{abs(hash(name)) % 10**8}.json"
            K.write_json(f, obj)
            codes = {c for c, _ in pins_fail(f)}
            ok = (not codes) if want is None else want in codes
            print(("ok   " if ok else "FAIL ") + f"pins: {name}: {sorted(codes) or 'passes'}", flush=True)
            if not ok:
                bad.append("pins: " + name)
        pins_case("the nine pins and the five file pins", None, lambda o: None)
        pins_case("no adapters object", "PINS_ADAPTERS", lambda o: o.pop("adapters") and None)
        pins_case("adapters is a list", "PINS_ADAPTERS", lambda o: o.update(adapters=list(K.ADAPTER_SHAS.values())))
        pins_case("one adapter sha wrong", "PINS_ADAPTERS", lambda o: o["adapters"].update(vsp_sft_r2=o["adapters"]["vsp_sft_r2"][:-1] + "0"))
        pins_case("one adapter missing", "PINS_ADAPTERS", lambda o: o["adapters"].pop("vsp_final_k4b_s2_r2") and None)
        pins_case("the refused adapter vsp_final_k4b_s2 pinned as well", "PINS_ADAPTERS", lambda o: o["adapters"].update(vsp_final_k4b_s2="0" * 64))
        pins_case("two adapters' shas swapped", "PINS_ADAPTERS", lambda o: o["adapters"].update(
            vsp_sft_r1=o["adapters"]["vsp_sft_r1_s1"], vsp_sft_r1_s1=o["adapters"]["vsp_sft_r1"]))
        pins_case("a file pin removed", "PINS_FLAT", lambda o: o.pop(K.DEV_KEY) and None)
        # --- ci_step.sh guards (a patched copy of git show BASE_STEP_REV:scripts/ci_step.sh; the live file is never touched)
        step_cases = [("patched copy implementing every guard", (), None),
                      ("mutant: no adapter pin check", ("adapter",), "STEP_ADAPTER_BAD"),
                      ("mutant: the adapter pin is checked on m1dev only", ("adapter_dev_only",), "STEP_ADAPTER_BAD"),
                      ("mutant: a blank tag is checked too", ("adapter_blank",), "STEP_ADAPTER_BLANK"),
                      ("mutant: an empty pin equals an empty hash", ("adapter_empty_ok",), "STEP_ADAPTER_UNPINNED"),
                      ("mutant: m1test result may be overwritten", ("once",), "STEP_ONCE"),
                      ("mutant: the read-once rule also hits m1dev", ("once_dev",), "STEP_ONCE_DEV"),
                      ("mutant: the read-once rule skips the base model", ("once_tag",), "STEP_ONCE"),
                      ("mutant: the refusal truncates the existing result", ("once_overwrite",), "STEP_ONCE"),
                      ("unmodified build ci_step.sh (no guards yet)", ("unmodified",), "STEP_")]
        for i, (name, drop, want) in enumerate(step_cases):
            dst = tmp / f"step{i}" / "ci_step.sh"
            if "unmodified" in drop:
                dst.parent.mkdir(parents=True)
                dst.write_text(base_step_text(), encoding="utf-8", newline="\n")
            else:
                patched_step(dst, drop)
            F = step_fail(dst, only=want if (want and want != "STEP_") else None)
            codes = {c for c, _ in F}
            ok = (not F) if want is None else any(c.startswith(want) for c in codes)
            print(("ok   " if ok else "FAIL ") + f"ci_step: {name}: {sorted(codes) or 'passes'}", flush=True)
            if want is None and F:
                for c, m in F[:5]:
                    print(f"       {c}: {m}")
            if not ok:
                bad.append("ci_step: " + name)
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
    F = run(a.scripts_dir) + pins_fail(ROOT / K.PINS_REL) + step_fail(Path(a.scripts_dir) / "ci_step.sh")
    for code, msg in F:
        print(f"FAIL {code} - {msg}")
    print("RESULT: " + ("FAIL" if F else "PASS") + f" ({len(F)} failures)")
    return 1 if F else 0


if __name__ == "__main__":
    sys.exit(main())
