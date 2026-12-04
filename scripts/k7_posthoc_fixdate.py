"""Post-hoc, descriptive: M1-test AUROC split by fix-commit (committer) date vs the base model creation 2026-08-05."""
import json, os, datetime
M = os.path.expanduser("~/missions/cyberdef-live-m0")
rows = [json.loads(l) for r in ["R2026-%02d" % m for m in range(1, 11)]
        for l in open(f"{M}/releases/{r}/pairs.jsonl") if l.strip()]
dates = json.load(open(f"{M}/results/commit_dates.json"))
cut = datetime.datetime(2026, 8, 5, tzinfo=datetime.timezone.utc)
LOW = {k.lower(): v for k, v in dates.items()}
cases = json.load(open("results/m1_test_cases.json"))["cases"]
pid = {c["id"]: c["pair"] for c in cases}


def when(p):
    r = rows[int(p[3:])]
    assert r["repo"].lower() == next(c["project"] for c in cases if c["pair"] == p).lower()
    d = dates.get(r["repo"] + "@" + r["commit"]) or LOW.get((r["repo"] + "@" + r["commit"]).lower())
    return None if d is None else datetime.datetime.fromisoformat(d["committer_date"])


pairs = sorted({c["pair"] for c in cases})
w = {p: when(p) for p in pairs}
missing = [p for p in pairs if w[p] is None]
before = {p for p in pairs if w[p] and w[p] < cut}
after = {p for p in pairs if w[p] and w[p] >= cut}
print("pairs", len(pairs), "missing", len(missing), "before", len(before), "after", len(after))


def auc(t, keep):
    pc = [r for r in json.load(open(f"results/ci_ev_{t}_m1test.json"))["per_case"] if pid[r["id"]] in keep]
    P = [r["p_vuln"] for r in pc if r["label"] == "VULNERABLE"]
    N = [r["p_vuln"] for r in pc if r["label"] != "VULNERABLE"]
    return round(sum((p > n) + 0.5 * (p == n) for p in P for n in N) / (len(P) * len(N)), 4)


for t in ("qwen3.8-27b", "vsp_sft_r2", "vsp_sft_r2_s1", "vsp_sft_r2_s2"):
    print(t.ljust(15), "all", auc(t, set(pairs)), "| fix >= 2026-08-05", auc(t, after), "| fix < 2026-08-05", auc(t, before))
