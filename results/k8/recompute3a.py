# Independent recompute of stage 3a from per_case (does not import the gate).
import json, sys
from fractions import Fraction
import numpy as np
sys.path.insert(0, "scripts"); import r8_dev_sets
own_cases = json.load(open("results/k8/x1_adv_cases.json"))["cases"]
for_cases = json.load(open("results/k8/x1_adv_foreign_cases.json"))["cases"]
pairs, counts = r8_dev_sets.dev_pairs(own_cases)
dev = {p["pair"]: p["cluster"] for p in pairs}
print("dev pairs", len(dev), "clusters", len(set(dev.values())))
def rows(cases):
    return [(c["id"], c["pair"], 1 if c["label"] == "VULNERABLE" else 0) for c in cases if c["pair"] in dev]
OWN, FOR = rows(own_cases), rows(for_cases)
assert len(OWN) == 704, len(OWN)
def pv(path, R):
    pc = {x["id"]: float(x["p_vuln"]) for x in json.load(open(path))["per_case"]}
    missing = [i for i, _, _ in R if i not in pc]; assert not missing, (path, len(missing))
    return np.array([pc[i] for i, _, _ in R])
def auc_exact(p, y):
    pos, neg = p[y == 1], p[y == 0]; w = 0
    for a in pos: w += 2 * int((a > neg).sum()) + int((a == neg).sum())
    return Fraction(w, 2 * len(pos) * len(neg))
yo = np.array([y for _, _, y in OWN]); yf = np.array([y for _, _, y in FOR])
base = pv("results/ci_ev_qwen3.8-27b_x1advown.json", OWN)
b = auc_exact(base, yo); print("base own", b, float(b))
seeds = {}
for s in ("s0", "s1", "s2"):
    o = pv(f"results/ci_ev_adv_sft_{s}_r8a3own.json", OWN); f = pv(f"results/ci_ev_adv_sft_{s}_r8a3foreign.json", FOR)
    ao, af = auc_exact(o, yo), auc_exact(f, yf); seeds[s] = o
    print(s, "own", ao, round(float(ao), 6), "foreign", af, round(float(af), 6), "gap", round(float(ao - af), 6), "n_foreign_cases", len(FOR))
mean = sum(auc_exact(seeds[s], yo) for s in seeds) / 3
print("seed mean own", mean, round(float(mean), 6), "gain", round(float(mean - b), 6))
# own project-cluster bootstrap (independent implementation)
cl = np.array([dev[p] for _, p, _ in OWN]); uc = sorted(set(cl)); idx = {c: np.where(cl == c)[0] for c in uc}
def rankdata(a):
    a=np.asarray(a); o=np.argsort(a,kind="mergesort"); s=a[o]; r=np.empty(len(a))
    i=0
    while i<len(s):
        j=i
        while j+1<len(s) and s[j+1]==s[i]: j+=1
        r[o[i:j+1]]=(i+j)/2+1; i=j+1
    return r
def auc_fast(p, y):
    r = rankdata(p); n1 = y.sum(); n0 = len(y) - n1
    return (r[y == 1].sum() - n1 * (n1 + 1) / 2) / (n1 * n0)
rng = np.random.default_rng(1); diffs = []
for _ in range(10000):
    pick = rng.integers(0, len(uc), len(uc)); ii = np.concatenate([idx[uc[k]] for k in pick]); y = yo[ii]
    diffs.append(np.mean([auc_fast(seeds[s][ii], y) for s in seeds]) - auc_fast(base[ii], y))
print("bootstrap diff p2.5", round(float(np.percentile(diffs, 2.5)), 4), "median", round(float(np.median(diffs)), 4))
