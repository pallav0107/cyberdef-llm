#!/usr/bin/env python3
"""Round-6 (K6) DESCRIPTIVE report on the M1-test read. It never decides anything and never affects MET.

  .venv/bin/python scripts/imp_k6_report.py --manifest M.json --out R.json [--m1-root DIR]   (cwd = the repo with the gate decision)
  .venv/bin/python scripts/imp_k6_report.py --subsets-only [--m1-root DIR]                     (no manifest, no score; JSON on stdout)

M.json is the imp_k6_target.py manifest. Exit 0 = report written, 2 = refusal (message on stderr, never a traceback, no --out written).
--out is write-once (open mode "x"). Everything else is found relative to this file (<script dir>/..): results/m1_test_cases.json,
results/m1_dev_cases.json, the three train items files and acceptance/improve/k6_pins.json (each sha256-checked against the pins).
--m1-root (default $K5_M1_ROOT or ~/missions/cyberdef-live-m0) is read only for releases/R2026-NN/pairs.jsonl.

Validation is imp_k6_target.decide's input checks (the loaders are imported; the manifest / decision checks are copied from decide()).
Definitions are those of the pre-registration ("Reporting and wording") and each is pinned to existing code at its definition below.
Acceptance: acceptance/improve/check_k6_report.py.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "src"))
sys.dont_write_bytecode = True
import imp_bow_lr as bow  # noqa: E402
import imp_k6_target as T  # noqa: E402
import imp_verdict as iv  # noqa: E402
from imp_build_vsp import strip_comments  # noqa: E402
from imp_build_vsp_k5 import JACCARD_MAX, norm_hash, norm_token_set, token_set  # noqa: E402

PINS = ROOT / "acceptance" / "improve" / "k6_pins.json"
TRAIN_FILES = ("results/vsp_sft_items.json", "results/vsp_sft_k2_items.json", "results/vsp_sft_k4b_items.json")
BOW_TRAIN = "results/vsp_sft_k2_items.json"
RELEASES = [f"R2026-{m:02d}" for m in range(1, 11)]     # imp_build_m1_cases.RELEASES order (pair numbering)
MONTHS = ("R2026-09", "R2026-10")
SEED = 2                                                # the report's own resampling seed (the target uses 1)


def norm(x):
    return str(x).strip().lower()


# ------------------------------------------------------------------ inputs and validation
def check_pinned_files(pins):
    """every results file the report reads must be the pinned one (sha256 against acceptance/improve/k6_pins.json)."""
    for rel in (T.DEV_KEY, T.TEST_KEY) + TRAIN_FILES:
        if pins.get(rel) is None or T.sha(ROOT / rel) != pins[rel]:
            raise T.Refused(f"{rel} is not the pinned file")


def load_cases(rel):
    cases = T.load(ROOT / rel).get("cases")
    if not isinstance(cases, list) or not cases:
        raise T.Refused(f"{rel} has no cases")
    return cases


def train_projects():
    out = set()
    for rel in TRAIN_FILES:
        out |= {norm(it["project"]) for it in T.load(ROOT / rel)["items"]}
    return out


def check_decision(m, pins):
    """imp_k6_target.decide's gate-decision checks (GO, tracked, unmodified, dev pin, winner family); returns winner_adapters."""
    dec_path = Path(m["gate_decision"])
    if not dec_path.is_file():
        raise T.Refused("gate decision file missing")
    if dec_path.resolve() != ROOT.joinpath(*T.DECISION_REL).resolve():
        raise T.Refused("the gate decision is not <repo root of this script>/results/k6/gate_decision.json")
    dec = T.load(dec_path)
    if not isinstance(dec, dict) or dec.get("decision") != "GO":
        raise T.Refused("the gate decision is not GO")
    T.git_ok(dec_path)
    dev_pin = pins.get(T.DEV_KEY)
    if not dev_pin or dec.get("dev_cases_sha256") != dev_pin:
        raise T.Refused("the gate decision dev_cases_sha256 is not the pinned m1 dev sha")
    win = dec.get("winner_adapters")
    if win not in list(T.FAMILIES.values()):
        raise T.Refused("the gate decision winner_adapters is not exactly one family's adapter list")
    return win


def check_adapters(m, win):
    """seeds = 3 entries whose adapters equal winner_adapters in order; base adapter ""; the refused adapter nowhere."""
    seeds = m["seeds"]
    if not isinstance(seeds, list) or len(seeds) != 3:
        raise T.Refused("seeds must be exactly 3 entries")
    adapters = [e.get("adapter") if isinstance(e, dict) else None for e in seeds]
    base = m["base"]
    if T.REFUSED_ADAPTER in adapters or (isinstance(base, dict) and base.get("adapter") == T.REFUSED_ADAPTER):
        raise T.Refused(f"adapter {T.REFUSED_ADAPTER} is refused")
    if adapters != win:
        raise T.Refused("seed adapters differ from the gate's winner_adapters")
    return adapters


def validate(m, out):
    """imp_k6_target.decide's checks, in its order. Returns (cases, test sha, winner adapters, {name: (adapter, scores by key)})."""
    if not isinstance(m, dict) or any(k not in m for k in ("test_cases", "gate_decision", "base", "seeds")):
        raise T.Refused("manifest needs test_cases, gate_decision, base, seeds")
    if Path(out).exists():
        raise T.Refused(f"{out} exists (write-once)")
    pins = T.load(PINS)
    csha = T.sha(m["test_cases"])
    pin = pins.get(T.TEST_KEY)
    if csha != pin:
        raise T.Refused("the cases file is not the pinned m1 test file")
    check_pinned_files(pins)
    win = check_decision(m, pins)
    adapters = check_adapters(m, win)
    cases = T.load(m["test_cases"]).get("cases")
    if not isinstance(cases, list) or not cases:
        raise T.Refused("the test cases file has no cases")
    runs = {"base": ("", T.scores(m["base"], cases, "", pin))}
    for i, (e, ad) in enumerate(zip(m["seeds"], adapters)):
        runs[f"seed_{i}"] = (ad, T.scores(e, cases, ad, pin))
    return cases, csha, win, runs


# ------------------------------------------------------------------ subsets
def m1_rows(root):
    """pairs.jsonl rows over the non-blank lines of R2026-01..10 in order: pair "m1p<n>" is row n (imp_build_m1_cases numbering)."""
    rows = []
    for rel in RELEASES:
        p = Path(root) / "releases" / rel / "pairs.jsonl"
        if not p.is_file():
            raise T.Refused(f"missing source file {p}")
        rows += [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
    return rows


def vulspot_flags(first, rows):
    out = []
    for pid, c in first.items():
        n = int(pid[3:])
        if not pid.startswith("m1p") or n >= len(rows) or rows[n].get("repo") != c["project"]:
            raise T.Refused(f"pair {pid}: pairs.jsonl row does not match the case project")
        out.append(bool(rows[n]["repo_in_vulspot"]))
    return np.array(out)


def hash_dups(test, refs):
    """pairs with a case whose whitespace-normalised sha (raw or comment-stripped) equals one of the dev cases or another test pair."""
    owners = {}
    for o, code in refs:
        for h in (norm_hash(code), norm_hash(strip_comments(code))):
            owners.setdefault(h, set()).add(o)
    flagged = set()
    for c in test:
        for h in (norm_hash(c["code"]), norm_hash(strip_comments(c["code"]))):
            if owners.get(h, set()) - {c["pair"]}:
                flagged.add(c["pair"])
    return flagged


def incidence(sets, vocab):
    import scipy.sparse as sp
    rows, cols = [], []
    for i, s in enumerate(sets):
        for t in s:
            rows.append(i)
            cols.append(vocab.setdefault(t, len(vocab)))
    return rows, cols, sp


def jaccard_dups(test, refs, fn):
    """pairs with a case of max token Jaccard >= JACCARD_MAX to a reference of another owner (fn = token_set / norm_token_set)."""
    vocab = {}
    rr, rc, sp = incidence([fn(code) for _, code in refs], vocab)
    cr, cc, _ = incidence([fn(c["code"]) for c in test], vocab)
    v = max(len(vocab), 1)
    R = sp.csr_matrix((np.ones(len(rr)), (rr, rc)), shape=(len(refs), v))
    C = sp.csr_matrix((np.ones(len(cr)), (cr, cc)), shape=(len(test), v))
    ns_r = np.asarray(R.sum(axis=1)).ravel()
    ns_c = np.asarray(C.sum(axis=1)).ravel()
    inter = (C @ R.T).toarray()
    union = ns_c[:, None] + ns_r[None, :] - inter
    jac = np.where(union > 0, inter / np.where(union > 0, union, 1), 0.0)
    own = np.array([o for o, _ in refs], dtype=object)
    flagged = set()
    for i, c in enumerate(test):
        jac[i, own == c["pair"]] = -1.0
        if jac[i].max() >= JACCARD_MAX:
            flagged.add(c["pair"])
    return flagged


def dup_pairs(test, dev):
    refs = [("dev", c["code"]) for c in dev] + [(c["pair"], c["code"]) for c in test]
    flagged = hash_dups(test, refs)
    for fn in (token_set, norm_token_set):
        flagged |= jaccard_dups(test, refs, fn)
    return flagged


def subset_masks(first, dev, train, vulspot, dups):
    """{subset: bool over pairs in first-appearance order}."""
    dev_repos = {norm(c["project"]) for c in dev}
    return {"outside_training_repos": np.array([norm(c["project"]).split("/")[-1] not in train for c in first.values()]),
            "outside_vulspot_repos": ~vulspot,
            "outside_dev_repos": np.array([norm(c["project"]) not in dev_repos for c in first.values()]),
            "excluding_duplicate_pairs": np.array([p not in dups for p in first])}


def first_cases(cases):
    first = {}
    for c in cases:
        first.setdefault(c["pair"], c)
    return first


class Ctx:
    """everything score-independent: pair table, repository clusters, length strata, months, subset masks."""

    def __init__(self, cases, m1_root):
        self.cases = cases
        self.keys = [(c["id"], c["label"]) for c in cases]
        self.groups = iv.pair_groups(cases, self.keys)
        self.first = first_cases(cases)
        self.meta = T.pair_meta(cases)
        dev = load_cases(T.DEV_KEY)
        dups = dup_pairs(cases, dev)
        vul = vulspot_flags(self.first, m1_rows(m1_root))
        self.masks = subset_masks(self.first, dev, train_projects(), vul, dups)
        self.n_dups = len(dups)
        self.fix_longer = np.array([e["sc"] > e["vc"] for e in self.meta])
        self.vuln_longer = np.array([e["vc"] > e["sc"] for e in self.meta])
        self.months = np.array([c["source"] for c in self.first.values()])
        self.W, self.n_clusters = cluster_weights(self.meta)

    def sizes(self):
        n = len(self.first)
        out = {"all_pairs": n}
        out.update({k: int(self.masks[k].sum()) for k in ("outside_training_repos", "outside_vulspot_repos", "outside_dev_repos",
                                                          "excluding_duplicate_pairs")})
        out.update({"duplicate_excluded_pairs": self.n_dups, "fix_longer": int(self.fix_longer.sum()),
                    "vulnerable_longer": int(self.vuln_longer.sum())})
        out.update({m: int((self.months == m).sum()) for m in MONTHS})
        return out


def cluster_weights(meta):
    """(RESAMPLES, npairs) pair multiplicities of repository-cluster resamples, drawn as imp_k6_target.cluster_weights does but with
    seed 2 (idx = rng.integers(0, k, (B, k)); a drawn cluster's pairs enter with its multiplicity); and the number of clusters."""
    ids = {}
    cl = np.array([ids.setdefault(e["project"], len(ids)) for e in meta])
    k, b = len(ids), T.RESAMPLES
    idx = np.random.default_rng(2).integers(0, k, size=(b, k))
    counts = np.bincount((idx + np.arange(b)[:, None] * k).ravel(), minlength=b * k).reshape(b, k).astype(float)
    return counts[:, cl], k


# ------------------------------------------------------------------ per-model numbers
def sub_auroc(V, S, mask):
    return T.full_auc(V[mask], S[mask]) if mask.any() else None


def pair_acc(V, S):
    return (V > S).astype(float) + 0.5 * (V == S)


def veto_of(ctx, vals):
    """the round-5 pair-veto definition (scripts/imp_k5_gate.py Cases.metrics): None when a length stratum is empty."""
    wins, _eq, _skip = iv.pair_wins(ctx.cases, ctx.keys, ctx.groups, vals)
    veto = iv.pair_balanced(wins)
    return None if veto is None else float(veto)


def model_report(ctx, adapter, scores_by_key):
    vals = [scores_by_key[k] for k in ctx.keys]
    V, S = T.arrays(ctx.cases, vals)
    acc = pair_acc(V, S)
    accb = (ctx.W @ acc) / ctx.W.sum(axis=1)
    return {"adapter": adapter, "auroc": T.full_auc(V, S), "pair_accuracy": float(acc.mean()),
            "pair_accuracy_ci90": [float(np.percentile(accb, 5)), float(np.percentile(accb, 95))],
            "pair_veto": veto_of(ctx, vals),
            "stratum_auroc": {"fix_longer": sub_auroc(V, S, ctx.fix_longer), "vulnerable_longer": sub_auroc(V, S, ctx.vuln_longer)},
            "subset_auroc": {k: sub_auroc(V, S, m) for k, m in ctx.masks.items()},
            "month_auroc": {m: sub_auroc(V, S, ctx.months == m) for m in MONTHS}}


def bow_report(ctx):
    """imp_bow_lr's TF-IDF 1-2gram logistic regression (C=1), fitted on the k2 items only, scored on the test cases (deterministic)."""
    items = T.load(ROOT / BOW_TRAIN)["items"]
    codes = [it["code"] for it in items]
    vocab, index = bow.build_vocab(codes)
    ctr = bow.count_matrix(codes, index)
    idf = bow.idf_vector(ctr, len(codes))
    w = bow.fit_lr(bow.tfidf(ctr, idf), [1 if it["label"] == "VULNERABLE" else 0 for it in items])
    cte = bow.tfidf(bow.count_matrix([c["code"] for c in ctx.cases], index), idf)
    V, S = T.arrays(ctx.cases, [float(p) for p in bow.predict_p(cte, w)])
    return {"auroc": T.full_auc(V, S), "pair_accuracy": float(pair_acc(V, S).mean())}


def build_report(ctx, csha, win, runs):
    return {"descriptive_only": True, "test_cases_sha256": csha, "winner_adapters": list(win), "n_pairs": len(ctx.first),
            "n_clusters": ctx.n_clusters, "subset_sizes": ctx.sizes(),
            "models": {name: model_report(ctx, ad, sc) for name, (ad, sc) in runs.items()}, "bow_lr": bow_report(ctx)}


# ------------------------------------------------------------------ entry point
def write_once(out, report):
    try:
        with open(out, "x", encoding="utf-8", newline="\n") as fh:
            json.dump(report, fh, indent=1)
            fh.write("\n")
    except FileExistsError:
        raise T.Refused(f"{out} exists (write-once)")


def run(a):
    m1_root = a.m1_root or os.environ.get("K5_M1_ROOT") or str(Path.home() / "missions/cyberdef-live-m0")
    if a.subsets_only:
        check_pinned_files(T.load(PINS))
        print(json.dumps({"subset_sizes": Ctx(load_cases(T.TEST_KEY), m1_root).sizes()}, indent=1))
        return 0
    if not a.manifest or not a.out:
        raise T.Refused("--manifest and --out are required (or --subsets-only)")
    cases, csha, win, runs = validate(T.load(a.manifest), a.out)
    write_once(a.out, build_report(Ctx(cases, m1_root), csha, win, runs))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--manifest")
    ap.add_argument("--out")
    ap.add_argument("--m1-root")
    ap.add_argument("--subsets-only", action="store_true")
    a = ap.parse_args(argv)
    try:
        return run(a)
    except T.Refused as e:
        print(f"refused: {e}", file=sys.stderr)
        return 2
    except Exception as e:   # never a traceback
        print(f"refused: invalid input ({type(e).__name__}: {e})", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
