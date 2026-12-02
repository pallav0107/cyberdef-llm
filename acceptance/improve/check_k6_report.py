#!/usr/bin/env python3
"""Acceptance checker for scripts/imp_k6_report.py (round 6: the DESCRIPTIVE report on the M1-test read; it never affects MET).

Usage:
  .venv/bin/python acceptance/improve/check_k6_report.py [--script F]     exit 0 only if the report script meets the spec

THE REPORT CONTRACT (this checker is the spec; pre-registration: VSP_SFT_R6_PREREG_2026-12-02.md, "Reporting and wording"):
  python scripts/imp_k6_report.py --manifest M.json --out R.json [--m1-root DIR]
  python scripts/imp_k6_report.py --subsets-only [--m1-root DIR]            (no manifest, no scores; JSON on stdout)
  M.json = the imp_k6_target.py manifest ({"test_cases","gate_decision","base","seeds"}). Exit 0 = report written, 2 = refusal (stderr
  message, never a traceback, no --out written). --out is WRITE-ONCE (existing = refusal, untouched). The script runs with cwd = the
  repo that holds the gate decision and finds everything else RELATIVE TO ITS OWN FILE (<script dir>/..): results/m1_test_cases.json,
  results/m1_dev_cases.json, the three train items files, acceptance/improve/k6_pins.json (every one sha256-checked against the pins;
  a mismatch is a refusal). --m1-root = the frozen cyberdef-live-m0 (default $K5_M1_ROOT or ~/missions/cyberdef-live-m0), read ONLY for
  releases/R2026-NN/pairs.jsonl.
  Validation: EXACTLY imp_k6_target.py's (gate decision GO, tracked, unmodified vs HEAD, dev sha pin, winner family, seeds' adapters ==
  winner_adapters in order, base adapter "", vsp_final_k4b_s2 refused, provenance sha / cases pin / model / scorer / dirty / ref /
  run_id / adapter, per_case covers every test row exactly once with a finite p_vuln). Prefer importing its loaders.
  Definitions (each pinned to existing code):
    pair            the two cases sharing "pair" (one VULNERABLE, one SAFE); a pair is correct iff p(V) > p(S), a tie counts 0.5.
    repository      imp_k6_target.pair_meta: the case "project" stripped and lowercased. Clusters numbered in first-appearance order of pairs.
    pair accuracy   mean over pairs; 90% interval = [5th, 95th] percentile (numpy default) of the weighted accuracy over 10,000
                    repository-cluster resamples, rng = numpy.random.default_rng(2), drawn exactly as imp_k6_target.cluster_weights does
                    (idx = rng.integers(0, k, (B, k)); a drawn cluster's pairs enter with its multiplicity) but with seed 2.
    pair-veto       imp_verdict.pair_balanced(imp_verdict.pair_wins(...)) -- the round-5 definition (scripts/imp_k5_gate.py Cases.metrics),
                    imported or copied verbatim with a pointer; null when a length stratum is empty (descriptive: never a refusal).
    strata          imp_k6_target.strat: AUROC over pairs where SAFE is longer ("fix_longer") / VULNERABLE is longer, by code_chars.
    AUROC (pairs)   n x n Mann-Whitney of the V scores against the S scores of the pairs in the subset, ties 0.5; null when empty.
    training repos  the last "/"-component of the case project, stripped + lowercased, found among the stripped + lowercased "project" values
                    of the UNION of results/vsp_sft_items.json, vsp_sft_k2_items.json, vsp_sft_k4b_items.json (155 test pairs outside).
    vulspot         pairs.jsonl row "repo_in_vulspot" of the pair; pair "m1p<n>" is row n (0-based, counted over the non-blank lines of
                    R2026-01..R2026-10 in order, as imp_build_m1_cases.py numbers them); row "repo" must equal the case project or refuse.
    dev repos       the full case project stripped + lowercased, against results/m1_dev_cases.json's (168 test pairs outside).
    duplicates      a test pair is excluded iff a case of it has the same whitespace-normalised sha256 (raw or comment-stripped) as, or a
                    max token Jaccard (raw or identifier-normalised) >= 0.5 to, any dev case or any case of ANOTHER test pair
                    (imp_build_vsp_k5.norm_hash / hash_set / token_set / norm_token_set / JACCARD_MAX, imp_build_vsp.strip_comments).
    month           the case "source" (R2026-09, R2026-10).
    bow_lr          scripts/imp_bow_lr.py's TF-IDF 1-2gram logistic regression (C=1) fitted on results/vsp_sft_k2_items.json, scored on
                    the test cases; reported as auroc and pair_accuracy (deterministic).
  R.json = {"descriptive_only": true, "test_cases_sha256", "winner_adapters", "n_pairs", "n_clusters",
            "subset_sizes": {"all_pairs","outside_training_repos","outside_vulspot_repos","outside_dev_repos","excluding_duplicate_pairs",
                             "duplicate_excluded_pairs","fix_longer","vulnerable_longer","R2026-09","R2026-10"},
            "models": {"base": M, "seed_0": M, "seed_1": M, "seed_2": M}, "bow_lr": {"auroc","pair_accuracy"}}
  M = {"adapter","auroc","pair_accuracy","pair_accuracy_ci90":[lo,hi],"pair_veto","stratum_auroc":{"fix_longer","vulnerable_longer"},
       "subset_auroc":{"outside_training_repos","outside_vulspot_repos","outside_dev_repos","excluding_duplicate_pairs"},
       "month_auroc":{"R2026-09","R2026-10"}}
  --subsets-only prints {"subset_sizes": {...as above...}} on stdout, exit 0, reading no score and no ci_ev_* file.
  The script must never write results/k6/target_decision.json or gate_decision.json, contain no MET decision key, import nothing that
  decides in a writing mode (imp_k6_target.decide, any *gate* module), and write nothing but --out (open mode "x" only).
Fixtures: a synthetic 30-pair world (temp git repo holding a COPY of scripts/ src/ acceptance/improve/ and the fixture results/) with
hand-designed scores; the real results/m1_test_cases.json is read for METADATA only (sizes 155 / 106 / 168 + the duplicate count). No
results/ci_ev_*m1test* file exists (asserted at start and end) and none is read.
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import shutil
import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import k6_common as K  # noqa: E402

ROOT = K.ROOT
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "src"), str(ROOT / "acceptance/improve")]
sys.dont_write_bytecode = True

NP = 30
N0 = 100
VL = {1, 4, 8, 13, 17, 19, 28}           # vulnerable side longer
V_WORDS = ["vuln", "bufx", "ptrx", "memx"]
S_WORDS = ["safe", "chek", "boun", "lenx"]
DUP_DESIGNED = {20, 21, 22, 23, 24}
F2 = K.FAMILIES["F2"]
TOL = 1e-9
SUBSET_KEYS = ("outside_training_repos", "outside_vulspot_repos", "outside_dev_repos", "excluding_duplicate_pairs")
SIZE_KEYS = ("all_pairs", "outside_training_repos", "outside_vulspot_repos", "outside_dev_repos", "excluding_duplicate_pairs",
             "duplicate_excluded_pairs", "fix_longer", "vulnerable_longer", "R2026-09", "R2026-10")
SCRIPT_REL = "scripts/imp_k6_report.py"


class Fx(Exception):
    """a fixture problem (the checker's own bug), reported as FAIL FIXTURE"""


class Res:
    def __init__(self):
        self.fails = []

    def ok(self, code, msg=""):
        print(f"PASS {code}" + (f" - {msg}" if msg else ""))

    def fail(self, code, msg):
        self.fails.append((code, msg))
        print(f"FAIL {code} - {msg}")

    def check(self, cond, code, msg_ok, msg_bad):
        (self.ok(code, msg_ok) if cond else self.fail(code, msg_bad))
        return cond


# ------------------------------------------------------------------ independent definitions (the checker's own)
def close(a, b):
    if a is None or b is None:
        return a is None and b is None
    return (isinstance(a, (int, float)) and not isinstance(a, bool) and isinstance(b, (int, float))
            and abs(float(a) - float(b)) <= TOL)


def norm_proj(x):
    return str(x).strip().lower()


def pids_of(cases):
    return list(dict.fromkeys(c["pair"] for c in cases))


def pair_first(cases):
    d = {}
    for c in cases:
        d.setdefault(c["pair"], c)
    return d


def dup_pairs(test_cases, dev_cases):
    """test pairs with a case hash-equal / Jaccard >= 0.5 to any dev case or any case of another test pair (imported helpers)."""
    from imp_build_vsp_k5 import JACCARD_MAX, norm_hash, norm_token_set, token_set
    from imp_build_vsp import strip_comments
    import scipy.sparse as sp
    refs = [("dev", c["code"]) for c in dev_cases] + [(c["pair"], c["code"]) for c in test_cases]
    owners = {}
    for o, code in refs:
        for h in (norm_hash(code), norm_hash(strip_comments(code))):
            owners.setdefault(h, set()).add(o)
    flagged = set()
    for c in test_cases:
        for h in (norm_hash(c["code"]), norm_hash(strip_comments(c["code"]))):
            if owners.get(h, set()) - {c["pair"]}:
                flagged.add(c["pair"])
    own_ref = np.array([o for o, _ in refs], dtype=object)
    for fn in (token_set, norm_token_set):
        vocab = {}
        sets_r = [fn(code) for _, code in refs]
        sets_c = [fn(c["code"]) for c in test_cases]

        def mat(sets):
            rows, cols = [], []
            for i, s in enumerate(sets):
                for t in s:
                    rows.append(i)
                    cols.append(vocab.setdefault(t, len(vocab)))
            return rows, cols
        rr, rc = mat(sets_r)
        cr, cc = mat(sets_c)
        v = max(len(vocab), 1)
        R = sp.csr_matrix((np.ones(len(rr)), (rr, rc)), shape=(len(sets_r), v))
        C = sp.csr_matrix((np.ones(len(cr)), (cr, cc)), shape=(len(sets_c), v))
        inter = (C @ R.T).toarray()
        union = np.array([len(s) for s in sets_c])[:, None] + np.array([len(s) for s in sets_r])[None, :] - inter
        jac = np.where(union > 0, inter / np.where(union > 0, union, 1), 0.0)
        for i, c in enumerate(test_cases):
            jac[i, own_ref == c["pair"]] = -1.0
            if jac[i].max() >= JACCARD_MAX:
                flagged.add(c["pair"])
    return flagged


def masks(test_cases, dev_cases, train_projects, vulspot_by_pair, dups):
    """{subset name: bool array over pairs (first-appearance order)} -- independent of the script under test."""
    first = pair_first(test_cases)
    pids = list(first)
    dev_repos = {norm_proj(c["project"]) for c in dev_cases}
    train = {norm_proj(p) for p in train_projects}
    return {"outside_training_repos": np.array([norm_proj(first[p]["project"]).split("/")[-1] not in train for p in pids]),
            "outside_vulspot_repos": np.array([not vulspot_by_pair[p] for p in pids]),
            "outside_dev_repos": np.array([norm_proj(first[p]["project"]) not in dev_repos for p in pids]),
            "excluding_duplicate_pairs": np.array([p not in dups for p in pids])}


def expected_model(cases, p, mk, cl_w):
    """every number the report must give for one score vector p (aligned with cases)."""
    import imp_verdict as iv
    V, S = K.pair_arrays(cases, p)
    acc = (V > S).astype(float) + 0.5 * (V == S)
    W = cl_w
    accb = (W @ acc) / W.sum(axis=1)
    info = K.pair_info(cases)
    sl = np.array([e["sc"] > e["vc"] for e in info])
    vl = np.array([e["vc"] > e["sc"] for e in info])
    keys = [(c["id"], c["label"]) for c in cases]
    wins, _, _ = iv.pair_wins(cases, keys, iv.pair_groups(cases, keys), p)
    veto = iv.pair_balanced(wins)
    # the checker's own reading of the same definition (A = SAFE longer, B = VULNERABLE longer, by len(code), ties out)
    first = pair_first(cases)
    A, B = [], []
    for k, pid in enumerate(first):
        lv = len([c for c in cases if c["pair"] == pid and c["label"] == "VULNERABLE"][0]["code"])
        ls = len([c for c in cases if c["pair"] == pid and c["label"] == "SAFE"][0]["code"])
        w = 1.0 if V[k] > S[k] else (0.5 if V[k] == S[k] else 0.0)
        if ls > lv:
            A.append(w)
        elif lv > ls:
            B.append(w)
    own = None if not A or not B else (sum(A) / len(A) + sum(B) / len(B)) / 2.0
    if not close(own, veto):
        raise Fx(f"the checker's veto reading {own} differs from imp_verdict's {veto}")

    def au(m):
        return K.auroc(V[m], S[m]) if m.any() else None
    months = np.array([c["source"] for c in pair_first(cases).values()])
    return {"auroc": au(np.ones(len(V), bool)), "pair_accuracy": float(acc.mean()),
            "pair_accuracy_ci90": [float(np.percentile(accb, 5)), float(np.percentile(accb, 95))],
            "pair_veto": None if veto is None else float(veto),
            "stratum_auroc": {"fix_longer": au(sl), "vulnerable_longer": au(vl)},
            "subset_auroc": {k: au(m) for k, m in mk.items()},
            "month_auroc": {m: au(months == m) for m in ("R2026-09", "R2026-10")}}


def compare(got, want, path=""):
    """list of differing paths between a reported model dict and the expected one."""
    bad = []
    if isinstance(want, dict):
        if not isinstance(got, dict):
            return [path + " (not an object)"]
        for k, w in want.items():
            if k not in got:
                bad.append(f"{path}.{k} missing")
            else:
                bad += compare(got[k], w, f"{path}.{k}")
    elif isinstance(want, list):
        if not isinstance(got, list) or len(got) != len(want):
            return [path + " (bad list)"]
        for i, (g, w) in enumerate(zip(got, want)):
            bad += compare(g, w, f"{path}[{i}]")
    elif isinstance(want, str):
        if got != want:
            bad.append(f"{path}: got {got!r}, want {want!r}")
    elif not close(got, want):
        bad.append(f"{path}: got {got!r}, want {want!r}")
    return bad


def keys_deep(o):
    out = set()
    if isinstance(o, dict):
        for k, v in o.items():
            out.add(str(k))
            out |= keys_deep(v)
    elif isinstance(o, list):
        for v in o:
            out |= keys_deep(v)
    return out


# ------------------------------------------------------------------ the synthetic world
def tok(n, lab, k):
    return f"z{n:03d}{lab}{k:02d}"


def toks(n, lab, count):
    return [tok(n, lab, k) for k in range(count)]


def dev_cases_fx():
    out = []
    for k in range(12):
        n = 900 + k
        proj = " O/DEVREPO " if k == 0 else ("o/devrepo" if k < 5 else f"d/dev{k}")
        nv = 20 if k in (2, 3) else 10
        month = f"R2026-{(k % 8) + 1:02d}"
        for lab, code in (("VULNERABLE", " ".join(toks(n, "v", nv))), ("SAFE", " ".join(toks(n, "s", 12)))):
            out.append({"id": f"m1:{month}:{n}:{lab[0]}", "code": code, "code_chars": len(code), "lines": 1, "label": lab,
                        "pair": f"m1p{n}", "project": proj, "cwe": ["CWE-476"], "truncated": False, "source": month})
    return out


def test_project(j):
    if j < 5:
        return ["Own/TrainRepo", " own/trainrepo ", "OWN/TRAINREPO", "own/TrainRepo", "Own/trainrepo"][j]
    if j < 10:
        return ["o/devrepo", " O/DevRepo ", "O/DEVREPO", "o/devrepo", "o/devrepo"][j - 5]
    return {10: "trainrepo/other", 11: "own/OtherTrain", 12: "own/ThirdTrain", 14: "x/devrepo"}.get(j, f"own/repo{j}")


def test_cases_fx(rng):
    dev = {c["id"]: c["code"] for c in dev_cases_fx()}
    cases = []
    for j in range(NP):
        n = N0 + j
        month = "R2026-09" if j < 15 else "R2026-10"
        nv, ns = (14, 10) if j in VL else (10, 12)
        crafted = 20 <= j <= 26

        def tail(lab):
            if crafted:
                return ""
            pool = V_WORDS if (lab == "v") == (rng.random() < 0.85) else S_WORDS
            return " " + " ".join(rng.choice(pool, 2))
        vc = " ".join(toks(n, "v", nv)) + tail("v")
        sc = " ".join(toks(n, "s", ns)) + tail("s")
        if j == 20:
            vc = dev["m1:R2026-01:900:V"]
        elif j == 21:
            sc = " ".join(toks(821, "s", 8)) + " /* c */"
        elif j == 22:
            vc = " ".join(toks(821, "s", 8))
        elif j == 23:
            vc = " ".join(toks(901, "v", 8) + toks(823, "v", 2))
        elif j == 24:
            vc = " ".join(toks(902, "v", 10))
        elif j == 25:
            vc = " ".join(toks(903, "v", 9))
        elif j == 26:
            vc = sc = " ".join(toks(826, "v", 10))
        for lab, code in (("VULNERABLE", vc), ("SAFE", sc)):
            cases.append({"id": f"m1:{month}:{n}:{lab[0]}", "code": code, "code_chars": len(code), "lines": 1, "label": lab,
                          "pair": f"m1p{n}", "project": test_project(j), "cwe": ["CWE-476"], "truncated": False, "source": month})
    return cases


def base_scores(cases):
    p = []
    for c in cases:
        j = int(c["pair"][3:]) - N0
        v = c["label"] == "VULNERABLE"
        if j in (5, 11):
            p.append(0.5)
        elif j % 2 == 0:
            p.append(0.8 if v else 0.2)
        else:
            p.append(0.2 if v else 0.8)
    return p


def seed_scores(cases, i):
    rng = np.random.default_rng(10 + i)
    p = []
    for c in cases:
        p.append(round(float(rng.uniform(0.2, 1.0) if c["label"] == "VULNERABLE" else rng.uniform(0.0, 0.8)), 1))
    return p


def items_fx(rng):
    its = []
    for i in range(40):
        lab = "VULNERABLE" if i % 2 == 0 else "SAFE"
        pool = V_WORDS if lab == "VULNERABLE" else S_WORDS
        words = list(rng.choice(pool, 3)) + list(rng.choice(["neut", "plain"], 2))
        its.append({"id": f"it{i}", "code": " ".join(words), "label": lab, "project": "TrainRepo" if i % 3 else "Bento4"})
    return {"items": its, "note": "synthetic", "stats": {}}


def other_items(proj):
    return {"items": [{"id": f"o{i}", "code": f"neut plain {proj}{i}", "label": "SAFE", "project": proj} for i in range(3)],
            "note": "synthetic", "stats": {}}


class World:
    def __init__(self, tmp, script):
        self.tmp = Path(tmp)
        self.repo = self.tmp / "repo"
        self.m1root = self.tmp / "m1root"
        rng = np.random.default_rng(7)
        self.test = test_cases_fx(rng)
        self.dev = dev_cases_fx()
        for sub in ("scripts", "src", "acceptance/improve"):
            shutil.copytree(ROOT / sub, self.repo / sub, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        (self.repo / SCRIPT_REL).unlink(missing_ok=True)
        shutil.copyfile(script, self.repo / SCRIPT_REL)
        self.k2 = items_fx(rng)
        files = {K.TEST_KEY: {"split": "m1_test", "note": "synthetic", "seed": 0, "salt": "x", "stats": {}, "cases": self.test},
                 K.DEV_KEY: {"split": "m1_dev", "note": "synthetic", "seed": 0, "salt": "x", "stats": {}, "cases": self.dev},
                 "results/vsp_sft_items.json": other_items("OtherTrain"), "results/vsp_sft_k2_items.json": self.k2,
                 "results/vsp_sft_k4b_items.json": other_items("ThirdTrain")}
        pins = {}
        for rel, obj in files.items():
            K.write_json(self.repo / rel, obj)
            pins[rel] = K.sha256_file(self.repo / rel)
        pins["adapters"] = dict(K.ADAPTER_SHAS)
        K.write_json(self.repo / "acceptance/improve/k6_pins.json", pins)
        self.pins = pins
        self.dec = self.repo / "results/k6/gate_decision.json"
        K.write_json(self.dec, {"decision": "GO", "winner": "F2", "winner_adapters": F2, "dev_cases_sha256": pins[K.DEV_KEY]})
        K.init_repo(self.repo)
        K.commit_all(self.repo, "world")
        self.test_path = self.repo / K.TEST_KEY
        self.write_m1root(self.m1root)
        self.sha = pins[K.TEST_KEY]
        self.ed = self.tmp / "entries"
        self.script = self.repo / SCRIPT_REL

    def write_m1root(self, root, repo_override=None):
        rel = root / "releases"
        for m in range(1, 11):
            (rel / f"R2026-{m:02d}").mkdir(parents=True, exist_ok=True)
            (rel / f"R2026-{m:02d}" / "pairs.jsonl").write_text("", encoding="utf-8")
        rows = {"R2026-01": [{"id": f"f{i}", "repo": "filler/x", "repo_in_vulspot": False} for i in range(N0)],
                "R2026-09": [], "R2026-10": []}
        for j in range(NP):
            proj = test_project(j) if repo_override is None or j != repo_override else "wrong/repo"
            rows["R2026-09" if j < 15 else "R2026-10"].append({"id": f"r{j}", "repo": proj, "repo_in_vulspot": j % 3 == 0})
        for m, rs in rows.items():
            (rel / m / "pairs.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rs), encoding="utf-8")

    def entry(self, stem, adapter, p, **kw):
        return K.write_entry(self.ed, stem, adapter, p, self.test, self.sha, **kw)

    def manifest(self, base=None, seeds=None, ps=None):
        ps = ps or [seed_scores(self.test, i) for i in range(3)]
        return {"test_cases": str(self.test_path), "gate_decision": str(self.dec),
                "base": base or self.entry("base", "", base_scores(self.test)),
                "seeds": seeds if seeds is not None else [self.entry(f"s{i}", a, ps[i]) for i, a in enumerate(F2)]}

    def run(self, m, out, extra=(), manifest_name="m.json", m1root=None):
        mp = self.tmp / manifest_name
        mp.write_text(json.dumps(m), encoding="utf-8")
        return K.run_script(self.script, ["--manifest", str(mp), "--out", str(out), "--m1-root", str(m1root or self.m1root), *extra],
                            self.repo)

    def snapshot(self):
        snap = {}
        for p in sorted(self.repo.rglob("*")):
            if p.is_file() and ".git" not in p.parts and "__pycache__" not in p.parts:
                snap[str(p.relative_to(self.repo))] = K.sha256_file(p)
        return snap


# ------------------------------------------------------------------ static checks on the script
FORBIDDEN_CALLS = {"write_text", "write_bytes", "touch", "rename", "unlink", "copy", "copyfile", "copy2", "move", "mkdir",
                   "glob", "rglob", "iterdir", "listdir", "scandir", "walk", "system", "remove", "rmtree", "symlink_to", "chmod"}


def static_problems(path):
    raw = Path(path).read_bytes()
    src = raw.decode("utf-8")
    bad = []
    if bytes([13]) in raw:
        bad.append("CRLF line endings")
    tree = ast.parse(src)
    docs = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.Module, ast.FunctionDef, ast.ClassDef)) and n.body and isinstance(n.body[0], ast.Expr)                 and isinstance(n.body[0].value, ast.Constant):
            docs.add(id(n.body[0].value))
    for n in ast.walk(tree):
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs:
            for needle in ("target_decision", "ci_ev"):
                if needle in n.value:
                    bad.append(f"a string constant mentions {needle!r} (line {n.lineno})")
    if "imp_verdict" not in src:
        bad.append("no pointer to / import of imp_verdict (the round-5 pair-veto definition)")
    has_rng2 = False
    for n in ast.walk(tree):
        mods = []
        if isinstance(n, ast.Import):
            mods = [a.name for a in n.names]
        elif isinstance(n, ast.ImportFrom):
            mods = [n.module or ""]
            if "k6_target" in (n.module or "") and any(a.name in ("decide", "main") for a in n.names):
                bad.append("imports decide / main from imp_k6_target (a deciding, writing entry point)")
        for m in mods:
            if re.search(r"gate|decid", m):
                bad.append(f"imports {m}")
        if isinstance(n, ast.Call):
            f = n.func
            name = f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else None)
            if name in FORBIDDEN_CALLS:
                bad.append(f"calls {name}() (line {n.lineno}): only --out may be written, with open(..., 'x')")
            if name == "decide":
                bad.append(f"calls decide() (line {n.lineno})")
            if name == "open":
                mode = None
                if len(n.args) > 1 and isinstance(n.args[1], ast.Constant):
                    mode = n.args[1].value
                for kw in n.keywords:
                    if kw.arg == "mode" and isinstance(kw.value, ast.Constant):
                        mode = kw.value.value
                if isinstance(mode, str) and any(ch in mode for ch in "wa+"):
                    bad.append(f"open(..., {mode!r}) (line {n.lineno}); a write must be mode 'x' (write-once)")
            if name in ("default_rng", "cluster_weights") and any(isinstance(x, ast.Constant) and x.value == 2 for x in n.args):
                has_rng2 = True
    if not has_rng2:
        bad.append("no default_rng(2) (the interval's resampling seed) found as a call")
    return bad


# ------------------------------------------------------------------ the checks
def real_subsets(R, script):
    """READ-ONLY real-data metadata portion: sizes 155 / 106 / 168 and the duplicate count."""
    tmp = K.tmpdir("k6rep_real_")
    try:
        w = tmp / "repo"
        for sub in ("scripts", "src", "acceptance/improve"):
            shutil.copytree(ROOT / sub, w / sub, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        (w / SCRIPT_REL).unlink(missing_ok=True)
        shutil.copyfile(script, w / SCRIPT_REL)
        (w / "results").symlink_to(ROOT / "results")
        before = sorted(p.name for p in (ROOT / "results").iterdir())
        rc, out, err = K.run_script(w / SCRIPT_REL, ["--subsets-only"], w)
        R.check(rc == 0 and "Traceback" not in err, "REAL_RUN", "--subsets-only on the real metadata exits 0",
                f"--subsets-only on the real metadata exit {rc}: {err.strip()[-300:]}")
        R.check(sorted(p.name for p in (ROOT / "results").iterdir()) == before, "REAL_NO_WRITE", "results/ unchanged by the run",
                "the real results/ directory changed during --subsets-only")
        if rc != 0:
            return
        try:
            sz = json.loads(out)["subset_sizes"]
        except (ValueError, KeyError, TypeError):
            R.fail("REAL_JSON", f"stdout is not {{'subset_sizes': ...}} JSON: {out[:200]!r}")
            return
        cases = json.loads((ROOT / K.TEST_KEY).read_text(encoding="utf-8"))["cases"]
        dev = json.loads((ROOT / K.DEV_KEY).read_text(encoding="utf-8"))["cases"]
        dups = dup_pairs(cases, dev)
        npairs = len(pids_of(cases))
        want = {"all_pairs": npairs, "outside_training_repos": 155, "outside_vulspot_repos": 106, "outside_dev_repos": 168,
                "duplicate_excluded_pairs": len(dups), "excluding_duplicate_pairs": npairs - len(dups)}
        bad = [f"{k}: got {sz.get(k)!r}, want {v}" for k, v in want.items() if sz.get(k) != v]
        R.check(not bad and set(SIZE_KEYS) <= set(sz), "REAL_SIZES",
                f"real subset sizes: all {npairs}, outside training 155, outside VulSpot 106, outside dev 168, "
                f"duplicate-excluded {len(dups)} (kept {npairs - len(dups)}); sorted ids {sorted(dups)[:8]}...", "; ".join(bad) or f"keys {sorted(sz)}")
        print(f"INFO real-data duplicate-exclusion count (independent computation) = {len(dups)} pairs")
    finally:
        K.rm(tmp)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--script", default=str(ROOT / SCRIPT_REL))
    a = ap.parse_args(argv)
    R = Res()
    ci_glob = lambda: sorted(p.name for p in (ROOT / "results").glob("ci_ev_*m1test*"))   # noqa: E731
    start = ci_glob()
    R.check(not start, "NO_M1TEST_RESULTS", "no results/ci_ev_*m1test* exists", f"results/ci_ev_*m1test* exist already: {start}")
    script = Path(a.script)
    if not R.check(script.is_file(), "SCRIPT", f"{script} exists", f"{script} does not exist"):
        print(f"\ncheck_k6_report: FAIL ({len(R.fails)} failure(s))")
        return 1
    sp = static_problems(script)
    for m in sp:
        R.fail("STATIC", m)
    if not sp:
        R.ok("STATIC", "no decision write, no ci_ev read, write-once only, imports no deciding module, default_rng(2) present")
    tmp = K.tmpdir("k6rep_")
    try:
        world_checks(R, tmp, script)
    except Fx as e:
        R.fail("FIXTURE", str(e))
    finally:
        K.rm(tmp)
    real_subsets(R, script)
    end = ci_glob()
    R.check(end == start, "NO_M1TEST_RESULTS_END", "still no results/ci_ev_*m1test*", f"results/ci_ev_*m1test* appeared: {end}")
    if R.fails:
        print(f"\ncheck_k6_report: FAIL ({len(R.fails)} failure(s))")
        for c, m in R.fails[:12]:
            print(f"  {c}: {m}")
        return 1
    print("\ncheck_k6_report: PASS")
    return 0


def world_checks(R, tmp, script):
    w = World(tmp, script)
    first = pair_first(w.test)
    # ---- fixture self-proof: the designed duplicates are exactly what the real helpers flag; the literals of the design hold
    dups = dup_pairs(w.test, w.dev)
    if {int(p[3:]) - N0 for p in dups} != DUP_DESIGNED:
        raise Fx(f"designed duplicate pairs {sorted(DUP_DESIGNED)} but the real helpers flag {sorted(int(p[3:]) - N0 for p in dups)}")
    train_projects = [i["project"] for it in (w.k2, other_items("OtherTrain"), other_items("ThirdTrain")) for i in it["items"]]
    vul = {pid: (int(pid[3:]) - N0) % 3 == 0 for pid in first}
    mk = masks(w.test, w.dev, train_projects, vul, dups)
    lit = {"outside_training_repos": 23, "outside_vulspot_repos": 20, "outside_dev_repos": 25, "excluding_duplicate_pairs": 25}
    for k, v in lit.items():
        if int(mk[k].sum()) != v:
            raise Fx(f"designed {k} = {v} but the checker computes {int(mk[k].sum())}")
    bs = base_scores(w.test)
    Vb, Sb = K.pair_arrays(w.test, bs)
    if abs(K.pair_accuracy(Vb, Sb) - 16 / 30) > 1e-12:
        raise Fx("the base fixture is meant to have within-pair accuracy 16/30")
    info = K.pair_info(w.test)
    n_sl = sum(e["sc"] > e["vc"] for e in info)
    n_vl = sum(e["vc"] > e["sc"] for e in info)
    if n_vl < len(VL) or n_sl < 10:
        raise Fx(f"stratum design broken: safe-longer {n_sl}, vulnerable-longer {n_vl}")
    cl, ncl = K.clusters_of(w.test)
    W2 = K.cluster_counts(cl, ncl, seed=2)
    ps = [seed_scores(w.test, i) for i in range(3)]
    exp = {"base": expected_model(w.test, bs, mk, W2)}
    for i in range(3):
        exp[f"seed_{i}"] = expected_model(w.test, ps[i], mk, W2)
    exp["base"]["adapter"] = ""
    for i in range(3):
        exp[f"seed_{i}"]["adapter"] = F2[i]
    # bow_lr, through the repo's own CLI (a different path from the report's import)
    bow_out = tmp / "bow.json"
    rc, so, se = K.run_script(ROOT / "scripts/imp_bow_lr.py", ["--items", str(w.repo / "results/vsp_sft_k2_items.json"), "--cases",
                                                              str(w.test_path), "--out", str(bow_out)], ROOT)
    if rc != 0:
        raise Fx(f"imp_bow_lr.py failed: {se[-300:]}")
    pb = {r["id"]: r["p_vuln"] for r in json.loads(bow_out.read_text())["per_case"]}
    pbl = [pb[c["id"]] for c in w.test]
    Vq, Sq = K.pair_arrays(w.test, pbl)
    exp_bow = {"auroc": K.auroc(Vq, Sq), "pair_accuracy": K.pair_accuracy(Vq, Sq)}
    if abs(exp_bow["auroc"] - 0.5) < 0.05:
        raise Fx(f"bow_lr fixture AUROC {exp_bow['auroc']:.3f} is not informative")
    R.ok("FIXTURE", f"30 pairs, {ncl} repositories, designed duplicates {sorted(DUP_DESIGNED)} confirmed by the real helpers; "
                    f"base accuracy 16/30; bow_lr AUROC {exp_bow['auroc']:.3f}")

    # ---- the happy run
    snap0 = w.snapshot()
    (w.repo / "results").mkdir(exist_ok=True)
    canary = w.repo / "results/ci_ev_canary_m1test.json"
    canary.write_text("{not json", encoding="utf-8")
    snap0 = w.snapshot()
    m = w.manifest(ps=ps)
    out1 = tmp / "R1.json"
    rc, so, se = w.run(m, out1)
    ran = R.check(rc == 0 and out1.exists() and "Traceback" not in se, "RUN", "a valid manifest gives exit 0 and writes --out",
                  f"exit {rc}, out exists {out1.exists()}: {se.strip()[-400:]}")
    R.check(w.snapshot() == snap0, "NO_REPO_WRITE", "the run changed no file in the repo (no decision file written)",
            "the run created / changed / deleted files in the repo (not --out)")
    R.check(not (w.repo / "results/k6/target_decision.json").exists(), "NO_TARGET_DECISION", "no target_decision.json",
            "results/k6/target_decision.json was written")
    if ran:
        rep = json.loads(out1.read_text(encoding="utf-8"))
        R.check(rep.get("descriptive_only") is True, "DESCRIPTIVE", "descriptive_only is true", "descriptive_only is not true")
        bad_k = keys_deep(rep) & {"decision", "met", "not_met", "MET", "NOT MET", "reasons"}
        R.check(not bad_k, "NO_MET_KEY", "no decision key in the report", f"the report carries decision keys {sorted(bad_k)}")
        R.check(rep.get("test_cases_sha256") == w.sha and rep.get("winner_adapters") == F2 and rep.get("n_pairs") == NP
                and rep.get("n_clusters") == ncl, "HEADER", f"sha, winner adapters, n_pairs {NP}, n_clusters {ncl}",
                "header fields wrong: " + str({k: rep.get(k) for k in ("test_cases_sha256", "winner_adapters", "n_pairs", "n_clusters")}))
        sz = rep.get("subset_sizes") or {}
        want_sz = {"all_pairs": NP, "outside_training_repos": 23, "outside_vulspot_repos": 20, "outside_dev_repos": 25,
                   "excluding_duplicate_pairs": 25, "duplicate_excluded_pairs": 5, "fix_longer": n_sl, "vulnerable_longer": n_vl,
                   "R2026-09": 15, "R2026-10": 15}
        bad = [f"{k}: got {sz.get(k)!r} want {v}" for k, v in want_sz.items() if sz.get(k) != v]
        R.check(not bad, "SUBSET_SIZES", "subset sizes match the fixture design", "; ".join(bad))
        models = rep.get("models") or {}
        R.check(set(models) == {"base", "seed_0", "seed_1", "seed_2"}, "MODELS", "models = base, seed_0..seed_2", f"models keys {sorted(models)}")
        for name, want in exp.items():
            for fam, sub in (("ACC", ("adapter", "pair_accuracy", "pair_accuracy_ci90")), ("VETO", ("pair_veto",)),
                             ("STRATA", ("stratum_auroc", "auroc")), ("SUBSETS", ("subset_auroc",)), ("MONTHS", ("month_auroc",))):
                bad = compare({k: (models.get(name) or {}).get(k) for k in sub}, {k: want[k] for k in sub}, name)
                R.check(not bad, f"{fam}_{name}", "recomputed value(s) agree", "; ".join(bad[:4]))
        bad = compare(rep.get("bow_lr"), exp_bow, "bow_lr")
        R.check(not bad, "BOW_LR", f"bow_lr AUROC {exp_bow['auroc']:.4f}, accuracy {exp_bow['pair_accuracy']:.4f}", "; ".join(bad))
        out2 = tmp / "R2.json"
        rc2, _, se2 = w.run(m, out2, manifest_name="m2.json")
        R.check(rc2 == 0 and out2.exists() and out1.read_bytes() == out2.read_bytes(), "DETERMINISTIC",
                "two runs give byte-identical reports", f"two runs differ (exit {rc2}) {se2.strip()[-200:]}")
    # ---- --subsets-only on the world (no manifest, no scores)
    rc, so, se = K.run_script(w.script, ["--subsets-only", "--m1-root", str(w.m1root)], w.repo)
    try:
        sz = json.loads(so)["subset_sizes"]
        ok = rc == 0 and all(sz.get(k) == v for k, v in lit.items()) and sz.get("duplicate_excluded_pairs") == 5
    except (ValueError, KeyError, TypeError):
        ok = False
    R.check(ok and w.snapshot() == snap0, "SUBSETS_ONLY", "--subsets-only prints the fixture sizes, reads no score, writes nothing",
            f"--subsets-only exit {rc}, stdout {so[:200]!r}, stderr {se.strip()[-200:]}")
    # ---- refusals
    def refuse(code, m, out_name, expect_msg=None, **kw):
        out = tmp / out_name
        rc, so, se = w.run(m, out, **kw)
        R.check(rc == 2 and not out.exists() and "Traceback" not in se, code, "refused (exit 2, no --out, no traceback)",
                f"exit {rc}, out exists {out.exists()}, traceback {'Traceback' in se}: {se.strip()[-200:]}")
    refuse("REFUSE_PROV_CASES_SHA", w.manifest(ps=ps, seeds=[w.entry("s0x", F2[0], ps[0], ),
           K.write_entry(w.ed, "s1x", F2[1], ps[1], w.test, "0" * 64), w.entry("s2x", F2[2], ps[2])]), "o_a.json", manifest_name="ma.json")
    refuse("REFUSE_TAMPERED_RESULT", w.manifest(ps=ps, seeds=[w.entry("t0", F2[0], ps[0], tamper=True), w.entry("t1", F2[1], ps[1]),
                                                              w.entry("t2", F2[2], ps[2])]), "o_b.json", manifest_name="mb.json")
    rows = [{"id": c["id"], "label": c["label"], "p_vuln": ps[1][i]} for i, c in enumerate(w.test)]
    refuse("REFUSE_MISSING_ROW", w.manifest(ps=ps, seeds=[w.entry("m0", F2[0], ps[0]), w.entry("m1", F2[1], ps[1], per_case=rows[:-1]),
                                                          w.entry("m2", F2[2], ps[2])]), "o_c.json", manifest_name="mc.json")
    refuse("REFUSE_DUPLICATE_ROW", w.manifest(ps=ps, seeds=[w.entry("d0", F2[0], ps[0]), w.entry("d1", F2[1], ps[1], per_case=rows + rows[:1]),
                                                            w.entry("d2", F2[2], ps[2])]), "o_d.json", manifest_name="md.json")
    refuse("REFUSE_NAN", w.manifest(ps=ps, seeds=[w.entry("n0", F2[0], ps[0]), w.entry("n1", F2[1], ps[1], per_case=[{**rows[0], "p_vuln": None}] + rows[1:]),
                                                  w.entry("n2", F2[2], ps[2])]), "o_e.json", manifest_name="me.json")
    refuse("REFUSE_WRONG_ADAPTER", w.manifest(ps=ps, seeds=[w.entry("a0", F2[1], ps[0]), w.entry("a1", F2[0], ps[1]), w.entry("a2", F2[2], ps[2])]),
           "o_f.json", manifest_name="mf.json")
    refuse("REFUSE_PROV_ADAPTER", w.manifest(ps=ps, seeds=[w.entry("p0", F2[0], ps[0], prov_adapter="vsp_sft_r1"), w.entry("p1", F2[1], ps[1]),
                                                           w.entry("p2", F2[2], ps[2])]), "o_g.json", manifest_name="mg.json")
    refuse("REFUSE_BASE_ADAPTER", w.manifest(ps=ps, base=w.entry("bb", F2[0], bs)), "o_h.json", manifest_name="mh.json")
    refuse("REFUSE_TWO_SEEDS", w.manifest(ps=ps, seeds=[w.entry("q0", F2[0], ps[0]), w.entry("q1", F2[1], ps[1])]), "o_i.json", manifest_name="mi.json")
    refuse("REFUSE_DIRTY", w.manifest(ps=ps, seeds=[w.entry("y0", F2[0], ps[0], dirty=True), w.entry("y1", F2[1], ps[1]), w.entry("y2", F2[2], ps[2])]),
           "o_j.json", manifest_name="mj.json")
    refuse("REFUSE_REF", w.manifest(ps=ps, seeds=[w.entry("r0", F2[0], ps[0], ref="refs/heads/main"), w.entry("r1", F2[1], ps[1]),
                                                  w.entry("r2", F2[2], ps[2])]), "o_k.json", manifest_name="mk.json")
    refuse("REFUSE_K4B_S2", w.manifest(ps=ps, seeds=[w.entry("k0", F2[0], ps[0]), w.entry("k1", F2[1], ps[1]),
                                                     w.entry("k2", K.REFUSED_ADAPTER, ps[2])]), "o_l.json", manifest_name="ml.json")
    refuse("REFUSE_RUN_ID", w.manifest(ps=ps, seeds=[w.entry("i0", F2[0], ps[0], entry_run_id="1"), w.entry("i1", F2[1], ps[1]),
                                                     w.entry("i2", F2[2], ps[2])]), "o_m.json", manifest_name="mm.json")
    # existing --out: refused and untouched
    keep = tmp / "keep.json"
    keep.write_text("KEEP", encoding="utf-8")
    rc, _, se = w.run(m, keep, manifest_name="mn.json")
    R.check(rc == 2 and keep.read_text() == "KEEP" and "Traceback" not in se, "REFUSE_OUT_EXISTS", "an existing --out is refused and untouched",
            f"exit {rc}, content {keep.read_text()[:20]!r}")
    # repo-state tampers (restored after each)
    def tamper(code, rel, fn):
        p = w.repo / rel
        orig = p.read_bytes()
        try:
            p.write_bytes(fn(orig))
            refuse(code, m, f"o_{code}.json", manifest_name=f"m_{code}.json")
        finally:
            p.write_bytes(orig)
    tamper("REFUSE_DECISION_MODIFIED", "results/k6/gate_decision.json", lambda b: b.replace(b'"GO"', b'"NO-GO"'))
    # still GO and valid JSON, but edited after its commit: only the tracked/unmodified (git_ok) check can refuse this
    tamper("REFUSE_DECISION_EDITED_STILL_GO", "results/k6/gate_decision.json", lambda b: b + b"\n")
    tamper("REFUSE_DEV_SHA", K.DEV_KEY, lambda b: b + b" ")
    tamper("REFUSE_K2_SHA", "results/vsp_sft_k2_items.json", lambda b: b + b" ")
    tamper("REFUSE_K4B_ITEMS_SHA", "results/vsp_sft_k4b_items.json", lambda b: b + b" ")
    tamper("REFUSE_TEST_SHA", K.TEST_KEY, lambda b: b + b" ")
    # a pairs.jsonl row whose repo is not the case project
    other = tmp / "m1root2"
    w.write_m1root(other, repo_override=7)
    refuse("REFUSE_VULSPOT_REPO_MISMATCH", m, "o_vs.json", m1root=other, manifest_name="m_vs.json")
    R.check(w.snapshot() == snap0, "REPO_RESTORED", "the world is back to its starting state", "fixture world not restored (checker bug)")


if __name__ == "__main__":
    sys.exit(main())
