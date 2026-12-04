#!/usr/bin/env python3
"""Plan what one run of a cyberdef workflow does on its machine (GPU · train + test, Spark · train + test,
Spark · trace bank).

Reads the dispatch inputs from the environment and prints GitHub-Actions `name=value` lines for $GITHUB_OUTPUT:
  MACHINE   gpu-box | spark            MODEL   the model ('' = none)
  STEPS     train + test | train only | test only | trace bank | checks + status
  TAG       adapter / output name      TEST_SET, SCORER as in the workflow inputs
Outputs: model, slug, adapter_tag, train, test, bank (true|false), cases_file, set_key, scorer, train_warn.

Adapter name: training writes out/imp_<TAG> (ci_step.sh refuses a TAG whose adapter already exists, so nothing is
overwritten); "test only" reads out/imp_<TAG>, or the base model when TAG is blank.
"""
from __future__ import annotations
import hashlib, json, os, re, subprocess, sys, urllib.parse, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ci_route import decide  # noqa: E402

# The SC-CoT grammar bug was fixed by schema v2.3 (commit c8851c0); the fixed file landed on Spark at this epoch
# (2026-11-15 14:01 AEDT). Trace banks and CoT items written before it were decoded under the bug: INVALID.
SC_FIX_EPOCH = 1794711662

# The quick v2.3 bank's make-up is fixed by this amendment; every CoT item build is stamped with it, so a machine can
# never train on items built before it (acceptance/improve/QUICK_BANK_J2_AMENDMENT_2026-11-15.md).
QUICK_BANK_AMENDMENT = "QUICK_BANK_AMENDMENT_2_2026-11-15"   # batch 2: quick + J2 + J3 (<= 500 pairs) + Q

SET_FILES = {
    "pv": "results/lenmatched_eval_cases.json", "pv300": "results/lenmatched_eval_cases_300.json",
    "vh": "results/vs_holdout_matched_cases.json", "vn": "results/vs_nolinux_matched_cases.json",
    "castle": "results/xdata_castle_cases.json", "j3m": "results/j3_heldout_matched_cases.json", "qh": "results/q_heldout_cases.json", "j4m": "results/j4_heldout_matched_cases.json", "j3h": "results/j3_heldout_cases.json", "j3s": "results/j3s_heldout_matched_cases.json", "j4s": "results/j4s_heldout_matched_cases.json", "vspt": "results/vsp_t_cases.json", "m1": "results/m1_cases.json", "m1dev": "results/m1_dev_cases.json", "m1test": "results/m1_test_cases.json", "vspdev": "results/vsp_dev_cases.json", "vspdev2": "results/vsp_dev2_cases.json", "vspdev3": "results/vsp_dev3_cases.json", "vspprobe": "results/vsp_probe_cases.json", "loc": "results/imp_loc_cases.json", "pairs": "results/imp_vs_pairs_eval_cases.json",
    "x1advown": "results/k8/x1_adv_cases.json", "x1advforeign": "results/k8/x1_adv_foreign_cases.json",   # round 8 stage 2a (advisory-conditioned X1, own / foreign description)
    "r8a3own": "results/k8/x1_adv_cases.json", "r8a3foreign": "results/k8/x1_adv_foreign_cases.json",   # round 8 stage 3a: the same two case files, scored by the tuned adapters
}
PREREG = "pre-registered sets (PrimeVul, VulSpot x2, CASTLE, J3 held-out matched + all; CoT arms add localisation)"
VSP_DEV_SET = "VSP dev split (pilot only; never VSP-T)"
VSP_DEV2_SET = "VSP dev2 split (K4 pilots only; never VSP-T)"
VSP_DEV3_SET = "VSP dev3 split (attempt-6 confirmation; d3 pilots only)"
VSP_D3_DATA = "VSP pilot D3: final minus dev3 (attempt-6 confirmation, d3 pilots only)"
D3_TAG = "vsp_pilot_k4b_d3"   # attempt 6: the d3 pilot trains on dev2 projects and never on dev3 projects
# round 5 (K5d): the K4b items plus PrimeVul external pairs (scripts/imp_build_vsp_k5.py); M1 is the live benchmark
M1_SET = "M1 live benchmark R2026-01..10 (round 5; finals and base only)"
K5D_PILOT_DATA = "VSP pilot K5d: pilot items + PrimeVul external (train minus dev2)"
K5D_D3_DATA = "VSP pilot K5d D3: d3 items + PrimeVul external (train minus dev3)"
K5D_FINAL_DATA = "VSP-SFT K5d final: final items + PrimeVul external"
K5D_D3_TAG = "vsp_pilot_k5d_d3"
K5D_FINAL_TAG = "vsp_final_k5d"
K5D_GATE_DECISION = "results/k5/gate_decision.json"   # written by scripts/imp_k5_gate.py; a K5d final needs decision GO
# round 6 (K6): the M1 live benchmark is split in two (scripts/imp_build_m1_split.py); finals and the base model are scored on dev
# (the 9 listed adapters), and only the gate's winner is scored once on test, after a committed dev GO (scripts/imp_k6_gate.py)
M1_DEV_SET = "M1 dev R2026-01..08 (round 6; base + 9 listed finals)"
M1_TEST_SET = "M1 test R2026-09..10 (round 6; only after the committed dev GO)"
K6_GATE_DECISION = "results/k6/gate_decision.json"   # written by scripts/imp_k6_gate.py, committed; m1test needs decision GO, tracked and clean vs HEAD
K6_ADAPTERS = ("vsp_sft_r1", "vsp_sft_r1_s1", "vsp_sft_r1_s2", "vsp_sft_r2", "vsp_sft_r2_s1", "vsp_sft_r2_s2",
               "vsp_final_k4b", "vsp_final_k4b_s1", "vsp_final_k4b_s2_r2")
K6_REFUSED_TAG = "vsp_final_k4b_s2"   # orphan of attempt-5 run 45821835827 (network outage 27 Nov: trained, never tested); superseded by vsp_final_k4b_s2_r2 (run 45941994411)
K6_MODEL = "Qwen/Qwen3.8-27B"   # the only model scored on m1dev / m1test, and only by the selective scorer (round 6 hardening)
D3_TAGS = (D3_TAG, K5D_D3_TAG)
# round 7 (K7): the round-6 M1 choices are closed. The listed challengers (T1, T2; three seeds each) are trained and scored once each on dev,
# and only the carrier named by the committed K7 gate decision (results/k7/gate_decision.json) is scored on test, once (scripts/imp_k7_gate.py)
M1_DEV7_SET = "M1 dev R2026-01..08 (round 7; listed K7 challengers, once each)"
M1_TEST7_SET = "M1 test R2026-09..10 (round 7; carrier of the committed K7 decision, read once)"
# T1 is VOID: the pre-registered rule "If fewer than 300 pairs survive, T1 is void and T2 trains on the K2 items" fired on a data count
# (64 pairs, results/vsp_sft_k7t_void.json, committed as the evidence record; no model score was involved). The rule is hard-coded here
# rather than read from that file: a plan that reads it would fail OPEN (a missing or edited file would re-enable T1 or change T2's data).
K7_T1_DATA = "VSP-SFT K7 T1: K2 final + pre-2026 CVE fix pairs"   # no longer offered; kept only so a stale dispatch is refused with the void message
K7_T1_TAG = "vsp_k7_t1"   # prefix of the three T1 tags (vsp_k7_t1, _s1, _s2) and of any near miss
K7_T1_VOID = "plan: T1 is void (results/vsp_sft_k7t_void.json, 64 < 300 pairs)"
K7_T2_DATA = "VSP-SFT K7 T2: K2 items + pooled-rank loss"   # T1 is void: T2 trains on the K2 items
K7_ITEMS = "results/vsp_sft_k2_items.json"   # T2 trains on the K2 items (the F2 recipe's items) plus the pooled-rank loss: one variable
K7_GATE_DECISION = "results/k7/gate_decision.json"
K7_STAGE1 = "results/k7/stage1_%s.json"   # written by scripts/imp_k7_gate.py --stage1 T1|T2; seeds 1 and 2 need decision CONTINUE
K7_FAMILY = {"vsp_k7_t2": ("T2", 0), "vsp_k7_t2_s1": ("T2", 1), "vsp_k7_t2_s2": ("T2", 2)}   # tag -> (challenger, --seed); T1 is void
K7_DATA_OF = {"T2": K7_T2_DATA}
# ordering, enforced in code: the pre-registration and the test-unread attestation are tracked and unmodified BEFORE any round-7 m1dev / m1test run
K7_PREREG = "acceptance/improve/VSP_SFT_R7_PREREG_2026-12-03.md"
K7_ATTEST = "results/k7/test_unread_attestation.json"
# round 8 (K8) stage 2a: the untrained base model scored zero-shot on advisory-conditioned X1 (scripts/r8_adv_score.py), own and foreign description, once each
X1_ADV_OWN_SET = "X1 advisory own (r8 stage 2a; base zero-shot)"
X1_ADV_FOREIGN_SET = "X1 advisory foreign (r8 stage 2a; base zero-shot)"
K8_ADV_SETS = {X1_ADV_OWN_SET: "x1advown", X1_ADV_FOREIGN_SET: "x1advforeign"}   # choice -> set key (= the result file suffix)
K8_PREREG = "acceptance/improve/R8_STAGE2A_PREREG_2026-12-04.md"
K8_PINS = "acceptance/improve/k8_pins.json"
K8_VERIFIED = (K8_PREREG, K8_PINS, "scripts/r8_adv_score.py", "scripts/imp_selective.py")   # tracked and unmodified (clean_bytes) before either choice plans
# round 8 (K8) stage 3a: three seeds of the F2 recipe on the advisory SFT items, scored on the two X1 advisory dev sets (scripts/r8_adv_score_3a.py)
K8A_OWN_SET = "X1 advisory own dev (r8 stage 3a)"
K8A_FOREIGN_SET = "X1 advisory foreign dev (r8 stage 3a)"
K8A_SETS = {K8A_OWN_SET: "r8a3own", K8A_FOREIGN_SET: "r8a3foreign"}   # choice -> set key (the result file suffix; neither contains x1advown / x1advforeign)
K8A_DATA = "advisory SFT (r8 stage 3a)"
K8A_ITEMS = "results/k8/adv_train_items.json"
K8A_TAGS = {"adv_sft_s0": 0, "adv_sft_s1": 1, "adv_sft_s2": 2}   # tag -> --seed
K8A_PREREG = "acceptance/improve/R8_STAGE3A_PREREG_2026-12-05.md"
K8A_PINS = "acceptance/improve/k8_pins_3a.json"
K8A_VERIFIED = (K8A_PREREG, K8A_PINS, "scripts/r8_adv_score_3a.py", "scripts/r8_adv_score.py", "scripts/imp_selective.py")   # tracked and unmodified (clean_bytes) before any stage 3a plan
K7_CANON = {"INC": ("vsp_sft_r2", "vsp_sft_r2_s1", "vsp_sft_r2_s2"), "E9": K6_ADAPTERS, "T2": tuple(K7_FAMILY)}   # carrier -> its carrier_adapters (T1 is void)
D3_DATAS = (VSP_D3_DATA, K5D_D3_DATA)
VSP_PROBE_SET = "VSP linux held-out probe (base or pilot adapters only; descriptive)"
TEST_SETS = {   # choice -> set keys. PREREG is completed per arm in plan() (the queue jobs P60/P61/P86 evaluate exactly these)
    PREREG: ["pv", "vh", "vn", "castle", "j3m", "j3h"],   # j3m (2c, length-matched, primary) and j3h (2b): in-distribution per class
    "PrimeVul length-matched (1,074)": ["pv"],
    "PrimeVul length-matched sample (300)": ["pv300"],
    "VulSpot holdout, length-matched": ["vh"],
    "VulSpot no-linux, length-matched": ["vn"],
    "CASTLE (198 runnable programs)": ["castle"],
    "amendment 3 round sets (J3 matched, SQLi held-out, J4 matched, CASTLE, PrimeVul 300)": ["j3m", "qh", "j4m", "castle", "pv300"],   # addendum 3a
    "amendment 3 category round, J3 (J3 matched, CASTLE, PrimeVul 300)": ["j3m", "castle", "pv300"],
    "amendment 3i round sets (J4s, J3s, CASTLE, PrimeVul 300)": ["j4s", "j3s", "castle", "pv300"],   # addendum 3i: structure-matched primary tests (memory/integer/leak; format string)   # addendum 3a minimum for command injection, path traversal, format string adapters
    "format string round sets (J3s, CASTLE, PrimeVul 300)": ["j3s", "castle", "pv300"],   # FORMAT_R1B_PREREG note: the format-string bar is J3s (CASTLE, PrimeVul-300 secondary); not J4s
    "VSP-T real-world fix pairs (VSP-T, CASTLE, PrimeVul 300)": ["vspt", "castle", "pv300"],   # VSP_SFT_R1_PREREG: VSP-T primary; CASTLE, PV300 descriptive
    M1_DEV_SET: ["m1dev"],   # round 6: base + the 9 listed adapters, test only
    M1_TEST_SET: ["m1test"],   # round 6: base + the gate winner's adapters, test only, after the committed GO
    M1_DEV7_SET: ["m1dev"],   # round 7: the six K7 challenger tags, train + test, once each
    M1_TEST7_SET: ["m1test"],   # round 7: base + the carrier of the committed K7 decision, test only, once
    X1_ADV_OWN_SET: ["x1advown"],   # round 8 stage 2a: base model, advisory scorer, test only, once
    X1_ADV_FOREIGN_SET: ["x1advforeign"],   # round 8 stage 2a: the foreign-description control, once
    K8A_OWN_SET: ["r8a3own"],   # round 8 stage 3a: the tuned adapters adv_sft_s0/1/2, advisory scorer, once per (tag, set)
    K8A_FOREIGN_SET: ["r8a3foreign"],   # round 8 stage 3a: the foreign-description control for the tuned adapters
    M1_SET: ["m1"],   # round 5: finals and the base model only; a vsp_pilot* tag or a pilot data choice is refused (plan())
    VSP_DEV_SET: ["vspdev"],
    VSP_DEV3_SET: ["vspdev3"],   # attempt-6 confirmation fold: only d3 pilots (tag prefix vsp_pilot_k4b_d3) and the base model
    VSP_DEV2_SET: ["vspdev2"],   # cycle-2 dev (K4 pilots); finals fold dev2 back and are never scored on it
    VSP_PROBE_SET: ["vspprobe"],   # linux held-out set (probe P1): not project-disjoint, so base / pilot adapters only   # pilots are judged on the dev split only; VSP-T stays unread until the recipe is fixed
}
# Training data. CoT arms use the pre-registered recipes of the queue jobs P60 (arm 2) and P61 (arm 6), on the items built
# from the QUICK v2.3 trace bank (imp_cotq_*). Each arm has a verdict-only twin on identical rows: the arm-vs-twin
# comparison is the pre-registered test, so train both, on the same machine.
PAIR_BAL = "--val-per-class 5 --pair-batches --pair-loss 1 --pair-sampler balanced"   # pair-contrastive training with the length-balanced pair sampler
PAIR_DOM = "--val-per-class 5 --pair-batches --pair-loss 1 --pair-sampler balanced_by_domain"   # K4: length balance inside linux and inside every other project
DATA = {
    # answer-only: the honest default is the length-matched PrimeVul pool (as the pre-registered answer-only arm); the raw
    # pool is kept only as a labelled contrast, because length alone scores 0.82 AUROC on it
    "answer-only, length-matched PrimeVul": ("", "--length-match"),
    "answer-only, raw PrimeVul (length-confounded contrast)": ("", ""),
    "CoT arm 2: traces passing V+P+S": ("results/imp_cotq_2_items.json", "--val-per-class 5 --pair-batches"),
    "CoT arm 2 twin: same rows, verdict only": ("results/imp_cotq_2_twin_items.json", "--val-per-class 5 --pair-batches"),
    "CoT arm 6: counterfactual traces": ("results/imp_cotq_6_items.json", "--val-per-class 5 --pair-batches --pair-loss 1"),
    "CoT arm 6 twin: same rows, verdict only": ("results/imp_cotq_6_twin_items.json", "--val-per-class 5 --pair-batches --pair-loss 1"),
    # arm 7 trains only on execution-confirmed (X_strict) traces; it runs only if the pre-registered gate (>= 200) passes
    "CoT arm 7: execution-grounded traces": ("results/imp_cotq_7_items.json", "--val-per-class 5 --pair-batches"),
    "CoT arm 7 twin: same rows, verdict only": ("results/imp_cotq_7_twin_items.json", "--val-per-class 5 --pair-batches"),
    # amendment 3 / addendum 3a: items written by scripts/imp_st_round.sh; no --pair-batches (filtering does not keep pairs)
    "Qwen3.8 self-training: CoT items (amendment 3; results/<tag>_items.json)": ("@TAG", "--val-per-class 5"),
    "Qwen3.8 self-training: twin (amendment 3; tag ends _twin)": ("@TAG", "--val-per-class 5"),
    "VSP fix pairs, verdict-only (VSP-SFT, real-world)": ("results/vsp_sft_items.json", "--val-per-class 5"),   # VSP_SFT_R1_PREREG (owner decision 17 Nov)
    # pair-contrastive, length-balanced sampler (imp_pairs.py). Pilots train on the dev-excluded sets and are tested on
    # the dev split ONLY (plan() refuses a pilot with any test set that includes VSP-T); finals use the full sets.
    "VSP pilot K1: pair-contrastive length-balanced (train minus dev)": ("results/vsp_pilot_k1_items.json", PAIR_BAL),
    "VSP pilot K2: K1 + linux V-longer pairs (train minus dev)": ("results/vsp_pilot_k2_items.json", PAIR_BAL),
    # K4 (cycle 2): domain-crossed low-replay sampler (K4a), plus the diff-site target (K4b); judged on dev2 only
    "VSP pilot K4a: domain-crossed low-replay sampler (train minus dev2)": ("results/vsp_pilot_k4_items.json", PAIR_DOM),
    "VSP pilot K4b: K4a + diff-site target (train minus dev2)": ("results/vsp_pilot_k4b_items.json", PAIR_DOM),
    VSP_D3_DATA: ("results/vsp_pilot_k4b_d3_items.json", PAIR_DOM),   # attempt 6: K4b final minus dev3; name has no K4 on purpose (check_ci_k4 would treat it as a K4 pilot)
    K5D_PILOT_DATA: ("results/vsp_pilot_k5d_items.json", PAIR_DOM),
    K5D_D3_DATA: ("results/vsp_pilot_k5d_d3_items.json", PAIR_DOM),
    K5D_FINAL_DATA: ("results/vsp_sft_k5d_items.json", PAIR_DOM),
    "VSP-SFT K1 final: pair-contrastive length-balanced": ("results/vsp_sft_items.json", PAIR_BAL),
    "VSP-SFT K2 final: + linux V-longer pairs": ("results/vsp_sft_k2_items.json", PAIR_BAL),
    "VSP-SFT K4 final: domain-crossed low-replay sampler": ("results/vsp_sft_k4_items.json", PAIR_DOM),
    "VSP-SFT K4b final: K4 final + diff-site target": ("results/vsp_sft_k4b_items.json", PAIR_DOM),   # attempt 5 (dev2 gate winner K4b)
    K7_T2_DATA: (K7_ITEMS, PAIR_BAL + " --pool-loss 1 --pool-bank 64"),   # round 7: the F2 recipe on the K2 items plus the pooled-rank loss (one variable)
    K8A_DATA: (K8A_ITEMS, PAIR_BAL),   # round 8 stage 3a: the F2 data flags (PAIR_BAL) unchanged on the advisory SFT items
}
ARM7_GATE_MIN = 200    # pre-registered: arm 7 needs >= 200 X_strict traces in the build it trains on
MODEL_STEPS = {"train + test": (True, True), "train only": (True, False), "test only": (False, True)}
ALL_STEPS = set(MODEL_STEPS) | {"checks + status", "trace bank"}


def slug(model: str) -> str:
    return re.sub(r"[^a-z0-9.]+", "-", model.split("/")[-1].lower()).strip("-")


RAW_BASE = "https://raw.githubusercontent.com"   # the ONLY fetch base in CI. CI_RAW_BASE (offline checks serve files from a local http server) is honoured only together with CYBERDEF_OFFLINE_TEST=1
SHA_RE = re.compile(r"[0-9a-f]{40}")
REPO_RE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")


def _no_redirect_opener():
    """an opener WITHOUT HTTPRedirectHandler (as curl without -L): a 3xx answer is an HTTPError, never followed."""
    o = urllib.request.OpenerDirector()
    for h in (urllib.request.ProxyHandler(), urllib.request.UnknownHandler(), urllib.request.HTTPHandler(), urllib.request.HTTPSHandler(),
              urllib.request.HTTPDefaultErrorHandler(), urllib.request.HTTPErrorProcessor()):
        o.add_handler(h)
    return o


OPENER = _no_redirect_opener()


def raw_base():
    """the base URL files are fetched from: always RAW_BASE, unless CYBERDEF_OFFLINE_TEST=1 is set (an offline test); a foreign CI_RAW_BASE without the switch is a refusal, so an
    actor controlling the runner environment cannot serve doctored files."""
    base = os.environ.get("CI_RAW_BASE", "")
    if os.environ.get("CYBERDEF_OFFLINE_TEST") == "1":
        return (base or RAW_BASE).rstrip("/")
    if base.rstrip("/") not in ("", RAW_BASE):
        raise SystemExit("plan: CI_RAW_BASE is not honoured in CI (the base is always https://raw.githubusercontent.com; CYBERDEF_OFFLINE_TEST=1 is for offline tests only): refused")
    return RAW_BASE


def ci_commit():
    """(GITHUB_REPOSITORY, GITHUB_SHA) when this run is a CI run, None when neither is set; REFUSES (SystemExit) when exactly one is set (no git fallback), when GITHUB_SHA is not
    40 lowercase hex digits or GITHUB_REPOSITORY is not owner/name, or when CI_RAW_BASE is foreign without CYBERDEF_OFFLINE_TEST=1."""
    sha, repo = os.environ.get("GITHUB_SHA", ""), os.environ.get("GITHUB_REPOSITORY", "")
    if not sha and not repo:
        return None
    if not sha or not repo:
        raise SystemExit("plan: exactly one of GITHUB_SHA and GITHUB_REPOSITORY is set: refused (no git fallback)")
    if not SHA_RE.fullmatch(sha):
        raise SystemExit("plan: GITHUB_SHA must be 40 lowercase hex digits (a commit, not a branch name): refused")
    if not REPO_RE.fullmatch(repo) or {".", ".."} & set(repo.split("/")):
        raise SystemExit("plan: GITHUB_REPOSITORY must be owner/name (letters, digits, _ . -): refused")
    raw_base()
    return repo, sha


def fetch_at_commit(path, repo, sha):
    """the bytes of `path` as committed at `sha`; None on any failure (non-200, redirect, timeout, unreachable, empty): the caller then REFUSES (fail closed)."""
    base = raw_base()
    try:
        with OPENER.open(f"{base}/{repo}/{sha}/{urllib.parse.quote(path)}", timeout=20) as r:
            body = r.read() if r.status == 200 else b""
    except Exception:   # noqa: BLE001  (HTTPError, URLError, timeout, bad URL: every one is a refusal)
        return None
    return body or None


def git_clean(path):
    """True when the file is tracked by git and unmodified vs HEAD (a staged-only or untracked file is not)."""
    if subprocess.run(["git", "ls-files", "--error-unmatch", path], capture_output=True).returncode != 0:
        return False
    return subprocess.run(["git", "diff", "--quiet", "HEAD", "--", path], capture_output=True).returncode == 0


def clean_bytes(path, data):
    """CI (GITHUB_SHA and GITHUB_REPOSITORY set; the Spark checkout is an rsync copy, not a git repo): the sha256 of `data` equals the sha256 of the same path at
    that commit on GitHub, a failed fetch is a refusal. Otherwise (local / box use, a real git repo): tracked by git and unmodified vs HEAD."""
    ci = ci_commit()
    if ci is None:
        return git_clean(path)
    want = fetch_at_commit(path, *ci)
    return want is not None and hashlib.sha256(want).hexdigest() == hashlib.sha256(data).hexdigest()


def tracked_clean(path):
    """True when the file exists and is committed and unmodified (see clean_bytes)."""
    try:
        data = open(path, "rb").read()
    except OSError:
        return False
    return clean_bytes(path, data)


def tracked_json(path):
    """the parsed JSON of a committed, unmodified file (the SAME bytes are verified and parsed); None when missing, malformed, uncommitted or modified."""
    try:
        data = open(path, "rb").read()
        obj = json.loads(data)
    except (OSError, ValueError):
        return None
    return obj if clean_bytes(path, data) else None


def check_k7_common(model, scorer, tag):
    if model != K6_MODEL:
        raise SystemExit(f"plan: round-7 m1dev / m1test are scored with {K6_MODEL} only (got '{model}')")
    if scorer != "selective":
        raise SystemExit("plan: round-7 m1dev / m1test are scored by the selective scorer only (not zero-shot)")
    if tag == K6_REFUSED_TAG:
        raise SystemExit(f"plan: {K6_REFUSED_TAG} is refused on every M1 set")


def check_k7_order():
    """F2: the pre-registration and the test-unread attestation are committed first; no round-7 m1dev / m1test plan exists without both."""
    for rel in (K7_PREREG, K7_ATTEST):
        if not tracked_clean(rel):
            raise SystemExit(f"plan: round-7 runs need {rel} tracked by git and unmodified vs HEAD (the pre-registration and the test-unread attestation come before any round-7 run)")


def check_k7_test(steps, tag):
    """round-7 m1test: test only, the base or a carrier adapter of the committed, unmodified K7 decision (canonical carrier_adapters, one adapter sha256 each)."""
    if steps != "test only":
        raise SystemExit("plan: round-7 m1test is scored with steps 'test only' (no training run may name it)")
    dec = tracked_json(K7_GATE_DECISION)
    ads = dec.get("carrier_adapters") if isinstance(dec, dict) else None
    if not isinstance(ads, list):
        raise SystemExit("plan: m1test needs results/k7/gate_decision.json (valid JSON with carrier_adapters, tracked by git and unmodified vs HEAD)")
    if K6_REFUSED_TAG in ads:
        raise SystemExit(f"plan: {K6_REFUSED_TAG} is refused on every M1 set")
    carrier = dec.get("carrier")
    if carrier not in K7_CANON:
        raise SystemExit(f"plan: the K7 decision carrier {carrier!r} is not one of {', '.join(K7_CANON)}")
    if ads != list(K7_CANON[carrier]):
        raise SystemExit(f"plan: the K7 decision's carrier_adapters is not the canonical list of carrier {carrier} ({', '.join(K7_CANON[carrier])})")
    shas = dec.get("carrier_adapter_sha256")
    if not (isinstance(shas, dict) and set(shas) == set(ads) and all(isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v) for v in shas.values())):
        raise SystemExit("plan: the K7 decision needs carrier_adapter_sha256 with one sha256 for each carrier adapter (and no other key)")
    if tag and tag not in ads:
        raise SystemExit(f"plan: tag '{tag}' is not a carrier adapter of the K7 decision ({', '.join(map(str, ads))})")


def seed_flags_only(train_flags):
    """F3: nothing but one '--seed N' (or '--seed=N'), or nothing at all."""
    t = train_flags.split()
    return t == [] or (len(t) == 2 and t[0] == "--seed" and re.fullmatch(r"[0-9]+", t[1]) is not None) or (len(t) == 1 and re.fullmatch(r"--seed=[0-9]+", t[0]) is not None)


def check_k7_dev(steps, tag, data, train_flags):
    """round-7 m1dev: only the six listed K7 tags, train + test, their own data choice, --seed bound to the tag, stage 2 only after CONTINUE."""
    if steps != "train + test":
        raise SystemExit("plan: round-7 m1dev is scored with steps 'train + test' (a K7 challenger is trained in the run that scores it)")
    if tag not in K7_FAMILY:
        raise SystemExit(f"plan: tag '{tag}' is not one of the six K7 challenger tags; only they may be scored on round-7 m1dev (the base is not)")
    chal, seed = K7_FAMILY[tag]
    if data != K7_DATA_OF[chal]:
        raise SystemExit(f"plan: tag '{tag}' trains '{K7_DATA_OF[chal]}', not '{data}'")
    if not seed_flags_only(train_flags):
        raise SystemExit(f"plan: round-7 m1dev TRAIN_FLAGS may contain only '--seed N' (got '{train_flags.strip()}'): the T2 recipe is fixed by its DATA choice")
    seeds = {int(x) for x in re.findall(r"--seed(?:\s+|=)(\d+)", train_flags)} or {0}
    if seeds != {seed}:
        raise SystemExit(f"plan: tag '{tag}' needs --seed {seed} in TRAIN_FLAGS (got {sorted(seeds)})")
    if seed > 0:
        st = tracked_json(K7_STAGE1 % chal)
        if not (isinstance(st, dict) and st.get("decision") == "CONTINUE"):
            raise SystemExit(f"plan: a K7 stage-2 tag needs results/k7/stage1_{chal}.json (tracked, unmodified, decision CONTINUE)")


def check_k7(test_set, steps, tag, data, train, model, scorer, train_flags):
    """the round-7 M1 rules; a vsp_k7_* tag and the K7 data exist only on the two round-7 choices."""
    on_dev, on_test = test_set == M1_DEV7_SET, test_set == M1_TEST7_SET
    if (tag.startswith("vsp_k7_") or (train and data in K7_DATA_OF.values())) and not (on_dev or on_test):
        raise SystemExit("plan: vsp_k7_* tags and the K7 data exist only on the round-7 M1 dev / test choices")
    if on_dev or on_test:
        check_k7_common(model, scorer, tag)
        check_k7_order()
        check_k7_test(steps, tag) if on_test else check_k7_dev(steps, tag, data, train_flags)


def check_k8a(machine, test_set, steps, tag, model, scorer, data, train_flags):
    """round 8 stage 3a. The stage 3a tags (adv_sft_s0/1/2), data choice and two dev sets exist nowhere else, and nothing else exists on them: Spark, Qwen3.8-27B, steps
    'train + test' or 'test only', the advisory scorer, TRAIN_FLAGS nothing or the '--seed N' bound to the tag. The pre-registration, the pins, both advisory scorers and
    imp_selective.py are committed and unmodified (clean_bytes) and the items / case file hash to their pins in k8_pins_3a.json; one result per (tag, set)."""
    if not (tag in K8A_TAGS or data == K8A_DATA or test_set in K8A_SETS):
        return
    if model != K6_MODEL:
        raise SystemExit(f"plan: stage 3a is run with {K6_MODEL} only (got '{model}')")
    if machine != "spark":
        raise SystemExit(f"plan: stage 3a runs on Spark only (got '{machine}')")
    if steps not in ("train + test", "test only"):
        raise SystemExit(f"plan: stage 3a steps are 'train + test' or 'test only' (got '{steps}')")
    if test_set not in K8A_SETS:
        raise SystemExit(f"plan: the stage 3a tags and data are scored on the two stage 3a dev sets only; an adapter is never scored on '{test_set}'")
    if tag not in K8A_TAGS:
        raise SystemExit(f"plan: stage 3a tag must be one of {', '.join(K8A_TAGS)} (got '{tag}')")
    train = steps == "train + test"
    if not (data == K8A_DATA or (not train and data == "")):
        raise SystemExit(f"plan: stage 3a data is '{K8A_DATA}' (blank allowed for 'test only'; got '{data}')")
    if scorer != "advisory":
        raise SystemExit("plan: stage 3a needs the advisory scorer (scripts/r8_adv_score_3a.py)")
    seed = K8A_TAGS[tag]
    t = train_flags.split()
    if not (t == [] or (len(t) == 2 and t[0] == "--seed" and re.fullmatch(r"[0-9]+", t[1]))):
        raise SystemExit(f"plan: stage 3a TRAIN_FLAGS may be empty or '--seed N' only (got '{train_flags.strip()}'): the F2 recipe is fixed by its DATA choice")
    if t and int(t[1]) != seed:
        raise SystemExit(f"plan: TRAIN_FLAGS '{train_flags.strip()}' does not match tag '{tag}' (seed {seed})")
    if train and not t and seed != 0:
        raise SystemExit(f"plan: tag '{tag}' trains with TRAIN_FLAGS '--seed {seed}' (a blank seed is seed 0)")
    for rel in K8A_VERIFIED:
        if not tracked_clean(rel):
            raise SystemExit(f"plan: stage 3a needs {rel} tracked by git and unmodified vs HEAD (the pre-registration, the pins and the scorers come before any stage 3a run)")
    pins = tracked_json(K8A_PINS)
    if not isinstance(pins, dict):
        raise SystemExit(f"plan: {K8A_PINS} is not a valid, committed and unmodified JSON object")
    need = [SET_FILES[K8A_SETS[test_set]]] + ([K8A_ITEMS] if train else [])
    for rel in need:
        want = pins.get(rel)
        if not (isinstance(want, str) and re.fullmatch(r"[0-9a-f]{64}", want)):
            raise SystemExit(f"plan: {K8A_PINS} must pin {rel} by sha256")
        try:
            have = hashlib.sha256(open(rel, "rb").read()).hexdigest()
        except OSError:
            have = ""
        if have != want:
            raise SystemExit(f"plan: {rel} does not hash to its pin in {K8A_PINS}")
    import glob as _glob
    found = sorted(_glob.glob(f"results/ci_ev_{tag}_{K8A_SETS[test_set]}*.json"))
    if found:
        raise SystemExit(f"plan: ({tag}, {K8A_SETS[test_set]}) already has a result ({found[0]}): exactly one result per (tag, set) (a defect re-run needs the file moved aside by hand)")


def check_k8(test_set, steps, tag, model, scorer, data):
    """round 8 stage 2a: the two X1 advisory choices exist only for the untrained base model (blank tag, no adapter), steps 'test only', the advisory scorer and the
    default data choice (a CoT data choice would turn the scorer into SC-CoT); the pre-registration, the pins, the scorer and imp_selective.py must be committed and
    unmodified (clean_bytes: git, or in CI the file at GITHUB_SHA); each case file hashes to its pin; exactly one result per set. The advisory scorer exists on no other set."""
    on_adv = test_set in K8_ADV_SETS
    if test_set in K8A_SETS:   # stage 3a (check_k8a has already decided)
        return
    if scorer == "advisory" and not on_adv:
        raise SystemExit("plan: the advisory scorer is for the X1 advisory sets only (r8 stage 2a)")
    if not on_adv:
        return
    key = K8_ADV_SETS[test_set]
    if model != K6_MODEL:
        raise SystemExit(f"plan: the X1 advisory sets are scored with {K6_MODEL} only (got '{model}')")
    if tag:
        raise SystemExit(f"plan: the X1 advisory sets are scored with a blank tag (the base model, no adapter; got '{tag}')")
    if steps != "test only":
        raise SystemExit(f"plan: the X1 advisory sets are scored with steps 'test only' (no training; got '{steps}')")
    if scorer != "advisory":
        raise SystemExit("plan: the X1 advisory sets need the advisory scorer (scripts/r8_adv_score.py)")
    if data not in ("", "answer-only, length-matched PrimeVul"):
        raise SystemExit(f"plan: the X1 advisory sets take the default data choice only (got '{data}'): a CoT data choice would change the scorer")
    for rel in K8_VERIFIED:
        if not tracked_clean(rel):
            raise SystemExit(f"plan: the X1 advisory sets need {rel} tracked by git and unmodified vs HEAD (the pre-registration, the pins and the scorer come before either run)")
    pins = tracked_json(K8_PINS)
    if not isinstance(pins, dict):
        raise SystemExit(f"plan: {K8_PINS} is not a valid, committed and unmodified JSON object")
    for rel in (SET_FILES["x1advown"], SET_FILES["x1advforeign"]):
        want = pins.get(rel)
        if not (isinstance(want, str) and re.fullmatch(r"[0-9a-f]{64}", want)):
            raise SystemExit(f"plan: {K8_PINS} must pin {rel} by sha256")
        try:
            have = hashlib.sha256(open(rel, "rb").read()).hexdigest()
        except OSError:
            have = ""
        if have != want:
            raise SystemExit(f"plan: {rel} does not hash to its pin in {K8_PINS}")
    import glob as _glob
    found = sorted(_glob.glob(f"results/ci_ev_*_{key}*.json"))
    if found:
        raise SystemExit(f"plan: {key} already has a result ({found[0]}): exactly one result per set (a defect re-run needs the file moved aside by hand)")


def plan(env) -> dict:
    machine = env.get("MACHINE", "").strip()
    if machine not in ("gpu-box", "spark"):
        raise SystemExit(f"plan: unknown machine '{machine}'")
    steps = env.get("STEPS", "").strip() or "checks + status"      # push / schedule runs have no inputs
    if steps not in ALL_STEPS:
        raise SystemExit(f"plan: unknown steps '{steps}'")
    model = env.get("MODEL", "").strip()
    tag = env.get("TAG", "").strip()
    if tag and not re.fullmatch(r"[A-Za-z0-9._-]+", tag):
        raise SystemExit(f"plan: tag '{tag}' may only contain letters, digits, '.', '_' and '-'")
    if tag.startswith(K7_T1_TAG) or env.get("DATA", "").strip() == K7_T1_DATA:   # T1 is void: refused on every set, every machine, every step
        raise SystemExit(K7_T1_VOID)
    scorer = "zeroshot" if env.get("SCORER", "").startswith("zero") else "selective"
    if env.get("SCORER", "").startswith("advisory"):
        scorer = "advisory"   # round 8 stage 2a (scripts/r8_adv_score.py); check_k8 allows it on the two X1 advisory sets only
    train, test = MODEL_STEPS.get(steps, (False, False))
    train, test = train and bool(model), test and bool(model)
    bank = steps == "trace bank" and machine == "spark" and bool(model)
    test_set = env.get("TEST_SET", "").strip()
    check_k8a(machine, test_set, steps, tag, model, scorer, env.get("DATA", "").strip(), env.get("TRAIN_FLAGS", ""))   # round 8 stage 3a (a no-op for every other request)
    if (train or bank) and not tag:
        raise SystemExit("plan: training and the trace bank need a tag (the output name)")
    if train and scorer == "zeroshot":
        raise SystemExit("plan: zero-shot scoring is for Ollama models; use steps = 'test only'")
    if test and test_set not in TEST_SETS:
        raise SystemExit(f"plan: unknown test set '{test_set}'")
    check_k8(test_set, steps, tag, model, scorer, env.get("DATA", "").strip())
    warn = ""
    if train:
        auto_lane, _, spark_warn = decide(model, None)
        if machine == "gpu-box" and auto_lane != "gpu-box":
            warn = f"{model} is larger than the 14B box budget (or its size is unknown): put it on Spark, or set ack_oom"
        elif machine == "spark":
            warn = decide(model, "spark")[2] or spark_warn
    s = slug(model) if model else ""
    adapter = tag if (model and (train or test)) else ""
    data = env.get("DATA", "").strip() or "answer-only, length-matched PrimeVul"
    if (train or test) and data not in DATA:
        raise SystemExit(f"plan: unknown training data '{data}'")
    items_file, data_flags = DATA.get(data, ("", "")) if train else ("", "")
    if data.startswith("VSP pilot") and "vspt" in TEST_SETS.get(test_set, []):
        raise SystemExit(f"plan: '{data}' is a pilot: it may be tested on the VSP dev split only, never on VSP-T")
    # attempt-4 hardening (reviewer note): pilot adapters carry a vsp_pilot tag, so a "test only" run (DATA left
    # at its default) still cannot score a pilot on VSP-T; finals trained on dev projects are never scored on dev.
    if data.startswith("VSP pilot") and train and not tag.startswith("vsp_pilot"):
        raise SystemExit("plan: a VSP pilot adapter tag must start with 'vsp_pilot'")
    if tag.startswith("vsp_pilot") and "vspt" in TEST_SETS.get(test_set, []):
        raise SystemExit(f"plan: tag '{tag}' is a pilot adapter: it may be tested on the VSP dev split only, "
                         "never on VSP-T")
    keys_of_set = TEST_SETS.get(test_set, [])
    if test_set in (M1_DEV_SET, M1_TEST_SET):
        raise SystemExit("plan: the round-6 M1 choices are closed in round 7 (use the round-7 M1 dev / test choices)")
    if "m1" in keys_of_set:
        raise SystemExit("plan: the full M1 set is refused in round 6 (use the M1 dev / M1 test sets)")
    check_k7(test_set, steps, tag, data, train, model, scorer, env.get("TRAIN_FLAGS", ""))
    if "m1" in keys_of_set and (tag.startswith("vsp_pilot") or data.startswith("VSP pilot")):
        raise SystemExit(f"plan: tag '{tag}' / '{data}' is a pilot: pilots are never tested on M1 (finals and the base model only)")
    if tag.startswith(K5D_FINAL_TAG) or data.startswith("VSP-SFT K5d"):
        try:
            gate_ok = json.load(open(K5D_GATE_DECISION)).get("decision") == "GO"
        except (OSError, ValueError, AttributeError):
            gate_ok = False
        if not gate_ok:
            raise SystemExit(f"plan: a K5d final needs {K5D_GATE_DECISION} with decision GO (the stage gate has not passed)")
    if data.startswith("VSP-SFT K5d") and train and not tag.startswith("vsp_final"):
        raise SystemExit(f"plan: '{data}' is a final: its tag must start with 'vsp_final'")
    if data.startswith("VSP-SFT K") and ("vspdev" in keys_of_set or "vspdev2" in keys_of_set):
        raise SystemExit(f"plan: '{data}' trains on the dev projects; it is never tested on the VSP dev split")
    # structural: only the base model (blank tag) and vsp_pilot adapters may be scored on any dev or probe set
    # (finals fold dev / dev2 projects back; the probe is not project-disjoint), whatever the tag or DATA says
    dev_like = [k for k in ("vspdev", "vspdev2", "vspprobe") if k in keys_of_set]
    if dev_like and test and tag and not tag.startswith("vsp_pilot"):
        what = "the VSP linux probe set" if dev_like == ["vspprobe"] else "a VSP dev split"
        raise SystemExit(f"plan: tag '{tag}' is not a vsp_pilot adapter; only the base model and pilots may be scored on {what} (dev / probe sets)")
    # attempt 6 (dev3 confirmation fold): dev3 is scored only by d3 pilots (their training file drops every dev3 project)
    # and by the untrained base model; a d3 pilot (it trains on dev2 projects) is never scored on dev2 or on VSP-T
    d3_run = data in D3_DATAS or tag.startswith(D3_TAGS)
    if d3_run and "vspdev2" in keys_of_set:
        raise SystemExit(f"plan: the d3 pilot ('{data}' / tag '{tag}') trains on the VSP dev2 projects: never tested on dev2")
    if tag.startswith(D3_TAG) and train and data != VSP_D3_DATA:
        raise SystemExit(f"plan: tag '{tag}' is a d3 pilot tag: it may only train '{VSP_D3_DATA}', not '{data}' (dev3 guard)")
    if tag.startswith(K5D_D3_TAG) and train and data != K5D_D3_DATA:
        raise SystemExit(f"plan: tag '{tag}' is a K5d d3 pilot tag: it may only train '{K5D_D3_DATA}', not '{data}' (dev3 guard)")
    if data == K5D_D3_DATA and not tag.startswith(K5D_D3_TAG):
        raise SystemExit(f"plan: '{data}' needs a tag starting with {K5D_D3_TAG}, not '{tag}' (d3 pilot / dev3 guard)")
    if data == VSP_D3_DATA and not tag.startswith(D3_TAG):
        raise SystemExit(f"plan: '{data}' needs a tag starting with {D3_TAG}, not '{tag}' (d3 pilot / dev3 guard)")
    if "vspdev3" in keys_of_set and test and tag and not tag.startswith(D3_TAGS):
        raise SystemExit(f"plan: tag '{tag}' is not a d3 pilot (tag prefix {D3_TAG}); only d3 pilots and the base model may be scored on dev3")
    if "vspdev3" in keys_of_set and train and data not in D3_DATAS:
        raise SystemExit(f"plan: '{data}' trains on the dev3 projects (or is not the d3 pilot): only '{VSP_D3_DATA}' may be tested on dev3")
    if data.startswith("VSP-SFT K4") and train and not tag.startswith("vsp_final"):
        raise SystemExit(f"plan: '{data}' is a final: its tag must start with 'vsp_final'")
    if tag.startswith("vsp_pilot_k4") and test and "vspdev" in keys_of_set:
        raise SystemExit(f"plan: tag '{tag}' is a K4 pilot, trained on the cycle-1 dev projects: never tested on the cycle-1 dev split")
    if "vspprobe" in keys_of_set and train and not data.startswith("VSP pilot"):
        raise SystemExit(f"plan: the VSP linux probe set is scored only after a pilot run; '{data}' is not a pilot")
    st = data.startswith("Qwen3.8 self-training")
    if st and (train or test):
        if machine != "spark":
            raise SystemExit("plan: Qwen3.8 self-training runs on Spark only")
        if not tag or ("twin" in data) != tag.endswith("_twin"):
            raise SystemExit("plan: self-training needs a tag; the twin's tag must end in _twin and only the twin's")
    if items_file == "@TAG":
        items_file = f"results/{tag}_items.json"
    arm7 = data.startswith("CoT arm 7")
    # scorer: CoT arms are tested the pre-registered way, by generating the SC-CoT (imp_eval_cot.py, vLLM, on Spark);
    # their twins, answer-only adapters and base models by the verdict probability (imp_selective.py)
    cot_arm = (data.startswith("CoT arm") or data.startswith("Qwen3.8 self-training: CoT")) and "twin" not in data
    if scorer != "zeroshot" and cot_arm:
        scorer = "cot"
    keys = list(TEST_SETS[test_set]) if test else []
    if test and test_set == PREREG and cot_arm:
        keys += ["loc"] + (["pairs"] if data.startswith("CoT arm 6") else [])
    test_sets = " ".join(f"{k}={SET_FILES[k]}" for k in keys)
    from ci_route import params_b
    p = params_b(model) if model else None
    return {"model": model, "slug": s, "adapter_tag": adapter, "train": train, "test": test, "bank": bank,
            "test_sets": test_sets, "scorer": scorer, "train_warn": warn,
            "items_file": items_file, "data_flags": data_flags, "params_b": "" if p is None else p,
            "amendment": QUICK_BANK_AMENDMENT, "arm7_gate": ARM7_GATE_MIN if (arm7 and train) else ""}


def main():
    p = plan(os.environ)
    for k, v in p.items():
        print(f"{k}={('true' if v else 'false') if isinstance(v, bool) else v}")
    what = [w for w in ("bank", "train", "test") if p[w]]
    print(f"[plan] {os.environ.get('MACHINE')}: " + (f"{p['model']} -> {', '.join(what) or 'checks only'}" if p["model"] else "no model this run")
          + (f" :: adapter out/imp_{p['adapter_tag']}" if p["adapter_tag"] and (p["train"] or p["test"]) else "")
          + (f" :: test ({p['scorer']}) on {' '.join(t.split('=')[0] for t in p['test_sets'].split())}" if p["test"] else "")
          + (f" :: WARN {p['train_warn']}" if p["train_warn"] else ""),
          file=sys.stderr)


if __name__ == "__main__":
    main()
