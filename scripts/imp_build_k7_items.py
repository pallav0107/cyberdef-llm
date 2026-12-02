#!/usr/bin/env python3
"""Build the round-7 T1 training items: the K2 items plus NEW fix pairs of CVEs published 2024-10-01 .. 2025-12-31. No arguments.

  ../cyberdef-llm/.venv/bin/python scripts/imp_build_k7_items.py      (re-executes itself under the live-m0 .venv-m1, which has tree-sitter)

Writes (untracked, gitignored; sha256 pinned in acceptance/improve/k7_pins.json):
  results/vsp_sft_k7t_items.json   the items of results/vsp_sft_k2_items.json byte for byte, then the added pairs (V then S, ranks 0 / 1)
or, when fewer than 300 pairs survive, ONLY results/vsp_sft_k7t_void.json = {"void": true, "added_pairs": n}.
Acceptance contract: acceptance/improve/check_k7_items.py (its docstring is the spec).

Source = the M1 pipeline of ~/missions/cyberdef-live-m0 (imported read-only, never written): results/cves.json (parse_nvd output) -> every
GitHub fix-commit link of a non-rejected CVE whose repo is C/C++ and not torvalds/linux (cache_repos.json, as build_release.eligible_links) ->
m1lib.get_commit / analyze_commit (same tree-sitter function extraction, MAX_LINES 300, MAX_FUNCS 10) -> changed function pairs. Differences
from M1, chosen on purpose: every link of a CVE is used (M1 uses the first), and only the label rules single_function / named_in_advisory
count (the M1 "main" set; "uncertain" rows are not candidates). Commits are fetched with plain git (no token) into <K7_BUILD_DIR>/cache
(default ~/missions/k7_build/cache); live-m0's own cache is only read. Fetching is capped at FETCH_CAP_S; commits not fetched by then are
recorded in note and stats.k7_fetch.
Candidate = a changed function pair, code = imp_build_vsp.strip_comments of pre (V) / post (S); exact (V, S) duplicates are one candidate.
Five drops, in order, each counted among the survivors of the earlier ones (stats.k7_added):
  1 length_or_identical  a side >= 4000 chars after strip_comments, or identical sides
  2 commit               the fix commit equals (7+ char prefix either way) a commit of any M1 release row (pairs.jsonl) or a VulSpot commit
  3 hash                 normalised hash (raw or comment-stripped) of either side equals an M1-dev, M1-test or VSP-T function
  4 jaccard              either side at token Jaccard >= 0.5 (raw or identifier-normalised) to an M1-dev, M1-test or VSP-T function
  5 project_cap          at most 40 pairs per project (lowercased, stripped), a sha256-ordered sample of the survivors
VSP-T cases are read for the overlap rules only; no VSP-T result or score file is opened.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
M1_ROOT = Path(os.environ.get("K5_M1_ROOT") or Path.home() / "missions/cyberdef-live-m0")
VENV_PY = M1_ROOT / ".venv-m1/bin/python"
try:
    import tree_sitter  # noqa: F401
    import scipy  # noqa: F401
    import pandas  # noqa: F401
except ImportError:
    if VENV_PY.exists() and not os.environ.get("K7_REEXEC"):
        os.environ["K7_REEXEC"] = "1"
        os.execv(str(VENV_PY), [str(VENV_PY)] + sys.argv)
    raise

sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(M1_ROOT))
from imp_build_vsp import strip_comments  # noqa: E402
from imp_build_vsp_k5 import CAP, JACCARD_MAX, LEN_MAX, Commits, hash_set, max_jaccards, norm_hash  # noqa: E402
import m1lib as L  # noqa: E402

WINDOW = ("2024-10-01", "2025-12-31")
BUILD = Path(os.environ.get("K7_BUILD_DIR") or Path.home() / "missions/k7_build")
FETCH_CAP_S = 4 * 3600
WORKERS = 16
LIVE_CACHE = M1_ROOT / "cache"
L.CACHE = BUILD / "cache"          # every new download goes here; the live-m0 cache is read only
RELEASES = [f"R2026-{m:02d}" for m in range(1, 11)]
K2 = ROOT / "results/vsp_sft_k2_items.json"
OUT = ROOT / "results/vsp_sft_k7t_items.json"
VOID = ROOT / "results/vsp_sft_k7t_void.json"
MIN_PAIRS = 300
SRC_IDX0 = 10_000_000
SALT = "k7-cap|"
STATS = ["candidate_pairs", "drop_1_length_or_identical", "drop_2_commit", "drop_3_hash", "drop_4_jaccard", "drop_5_project_cap", "kept_pairs"]
NOTE = ("K7 T1 items (round 7): the K2 items byte for byte, then fix pairs of CVEs published 2024-10-01 .. 2025-12-31 built by "
        "scripts/imp_build_k7_items.py from the M1 pipeline (cyberdef-live-m0 57dc419) after the five drop rules")


def data_root():
    return ROOT if (ROOT / "data/vulspot/cpp/full/data.parquet").is_file() else Path.home() / "missions/cyberdef-llm"


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


# ------------------------------------------------------------------ candidate commits
def commit_links():
    """[(cve record, repo 'owner/name', sha)] for every GitHub fix link in the window; one entry per (repo, sha), first CVE (by id) wins."""
    cves = json.load(open(M1_ROOT / "results/cves.json"))
    repos = json.load(open(M1_ROOT / "cache_repos.json"))
    seen, out = set(), []
    for r in sorted(cves, key=lambda r: r["id"]):
        if r.get("status") == "Rejected" or not WINDOW[0] <= r["pub"] <= WINDOW[1]:
            continue
        for owner, name, sha in r.get("gh") or []:
            key = f"{owner}/{name}"
            info = repos.get(key) or repos.get(key.lower()) or {}
            if key.lower() == "torvalds/linux" or info.get("language") not in ("C", "C++"):
                continue
            k = (key.lower(), sha.lower())
            if k not in seen:
                seen.add(k)
                out.append((r, key, sha.lower(), info.get("language")))
    return out


def cwe_of_cves(ids):
    """{cve: [CWE-n ...]} from the NVD cache records (NVD-CWE-* placeholders are not CWEs)."""
    out = {}
    for f in sorted((M1_ROOT / "cache/nvd").glob("*_*_*.json")):
        for v in json.load(open(f, encoding="utf-8")).get("vulnerabilities") or []:
            c = v.get("cve") or {}
            if c.get("id") in ids:
                ws = []
                for w in c.get("weaknesses") or []:
                    for d in w.get("description") or []:
                        x = str(d.get("value", ""))
                        if x.startswith("CWE-") and x not in ws:
                            ws.append(x)
                out.setdefault(c["id"], ws)
    return out


def load_commit(repo, sha):
    p = L.commit_path(repo, sha)
    if not p.exists():
        live = LIVE_CACHE / "commits" / p.relative_to(L.CACHE / "commits")
        if live.exists():
            return json.load(open(live, encoding="utf-8"))
    return L.get_commit(repo, sha)


def fetch_all(links):
    """Fetch every commit (resumable: cached ones are free); stops starting new fetches at FETCH_CAP_S. Returns (dict key -> commit, stats)."""
    t0 = time.time()
    res, skipped = {}, [0]

    def one(t):
        _, repo, sha, _ = t
        if time.time() - t0 > FETCH_CAP_S:
            skipped[0] += 1
            return t, None
        return t, load_commit(repo, sha)
    for rnd in range(3):
        todo = [t for t in links if (t[1], t[2]) not in res or res[(t[1], t[2])]["status"] == "transient_error"]
        if not todo:
            break
        with ThreadPoolExecutor(WORKERS) as ex:
            for i, (t, cd) in enumerate(ex.map(one, todo)):
                if cd is not None:
                    res[(t[1], t[2])] = cd
                if i % 50 == 0:
                    log(f"fetch round {rnd}: {i}/{len(todo)}")
        if time.time() - t0 > FETCH_CAP_S:
            break
    capped = time.time() - t0 > FETCH_CAP_S
    st = Counter(cd["status"] for cd in res.values())
    return res, {"commits": len(links), "fetched_or_cached": len(res), "not_fetched_cap": sum(1 for t in links if (t[1], t[2]) not in res),
                 "status": dict(sorted(st.items())), "fetch_seconds": round(time.time() - t0), "cap_seconds": FETCH_CAP_S, "cap_hit": capped}


# ------------------------------------------------------------------ candidates
def candidates(links, commits, cwes):
    out, why = [], Counter()
    for r, repo, sha, lang in links:
        cd = commits.get((repo, sha))
        if not cd or cd["status"] != "ok":
            why["commit_not_ok"] += 1
            continue
        if not cd["files"] or cd["c_lines"] > L.MAX_LINES:
            why["no_c_file_or_too_many_lines"] += 1
            continue
        an = L.analyze_commit(cd)
        paired = an["paired"]
        total = len(paired) + an["added"] + an["deleted"] + an["unparsed"]
        if total > L.MAX_FUNCS:
            why["too_many_functions"] += 1
            continue
        if not paired:
            why["no_paired_function"] += 1
            continue
        for p in paired:
            name = p["pre"]["name"]
            if not (total == 1 or re.search(r"\b" + re.escape(name) + r"\b", r.get("desc", ""))):
                why["uncertain_label_rule"] += 1
                continue
            v, s = strip_comments(p["pre"]["code"]), strip_comments(p["post"]["code"])
            if strip_comments(v) != v or strip_comments(s) != s:
                why["strip_not_idempotent"] += 1
                continue
            out.append({"cve": r["id"], "published": r["pub"], "repo": repo, "lang": lang, "commit": cd["sha"], "file": p["file"], "name": name,
                        "start": p["pre"]["start"], "v": v, "s": s, "cwe": cwes.get(r["id"], [])})
    out.sort(key=lambda c: (c["cve"], c["repo"].lower(), c["commit"], c["file"], c["start"], c["name"]))
    seen, uniq = set(), []
    for c in out:
        k = (norm_hash(c["v"]), norm_hash(c["s"]))
        if k in seen:
            why["duplicate_pair"] += 1
            continue
        seen.add(k)
        uniq.append(c)
    return uniq, dict(sorted(why.items()))


def held_codes():
    d = {}
    for key, p in (("dev", ROOT / "results/m1_dev_cases.json"), ("test", ROOT / "results/m1_test_cases.json"), ("vspt", None)):
        if p is None:
            p = ROOT / "results/vsp_t_cases.json"
            if not p.is_file():
                p = data_root() / "results/vsp_t_cases.json"
        d[key] = [c["code"] for c in json.load(open(p, encoding="utf-8"))["cases"] if isinstance(c.get("code"), str)]
    return d


def known_commits():
    ids = []
    for rel in RELEASES:
        for line in (M1_ROOT / "releases" / rel / "pairs.jsonl").read_text(encoding="utf-8").splitlines():
            if line.strip():
                ids.append(json.loads(line)["commit"])
    import pandas as pd
    ids += pd.read_parquet(data_root() / "data/vulspot/cpp/full/data.parquet", columns=["commit_id"])["commit_id"].tolist()
    return Commits(ids)


def drop_all(cands):
    st = {k: 0 for k in STATS}
    st["candidate_pairs"] = len(cands)
    cur = [c for c in cands if not (len(c["v"]) >= LEN_MAX or len(c["s"]) >= LEN_MAX or c["v"] == c["s"])]
    st["drop_1_length_or_identical"] = len(cands) - len(cur)
    cm = known_commits()
    nxt = [c for c in cur if not cm.hit(c["commit"])]
    st["drop_2_commit"] = len(cur) - len(nxt)
    cur = nxt
    held = held_codes()
    allh = [c for v in held.values() for c in v]
    hs = hash_set(allh)
    nxt = [c for c in cur if not any(h in hs for side in (c["v"], c["s"]) for h in (norm_hash(side), norm_hash(strip_comments(side))))]
    st["drop_3_hash"] = len(cur) - len(nxt)
    cur = nxt
    jac = max_jaccards([x for c in cur for x in (c["v"], c["s"])], allh)
    nxt = [c for i, c in enumerate(cur) if max(jac[2 * i], jac[2 * i + 1]) < JACCARD_MAX]
    st["drop_4_jaccard"] = len(cur) - len(nxt)
    cur = nxt
    byp = {}
    for c in cur:
        byp.setdefault(c["repo"].strip().lower(), []).append(c)
    kept = []
    for p, lst in sorted(byp.items()):
        if len(lst) > CAP:
            lst = sorted(lst, key=lambda c: hashlib.sha256((SALT + "|".join((c["cve"], c["commit"], c["file"], str(c["start"]), c["name"]))).encode()).hexdigest())[:CAP]
        kept += lst
    st["drop_5_project_cap"] = len(cur) - len(kept)
    st["kept_pairs"] = len(kept)
    kept.sort(key=lambda c: (c["cve"], c["repo"].lower(), c["commit"], c["file"], c["start"], c["name"]))
    return kept, st


# ------------------------------------------------------------------ items
def items_of(kept):
    items = []
    for n, c in enumerate(kept):
        for lab, code, rk in (("VULNERABLE", c["v"], 0), ("SAFE", c["s"], 1)):
            items.append({"id": f"k7nvd:{n}:{lab[0]}", "code": code, "code_chars": len(code), "toks": max(1, len(code) // 3), "label": lab,
                          "pair": f"k7p{n}", "project": c["repo"], "src_idx": SRC_IDX0 + 2 * n + rk, "cwe": list(c["cwe"]), "rank": rk,
                          "source": "k7_nvd", "commit": c["commit"], "cve": c["cve"], "file": c["file"], "published": c["published"]})
    return items


def last_len(code):
    ls = [ln.strip() for ln in code.split("\n") if ln.strip()]
    return len(ls[-1]) if ls else 0


def cues(kept):
    def acc(vals):
        return sum(1.0 if v > s else (0.5 if v == s else 0.0) for v, s in vals) / len(vals)
    return {"LENGTH": acc([(len(c["v"]), len(c["s"])) for c in kept]), "LINES": acc([(c["v"].count("\n"), c["s"].count("\n")) for c in kept]),
            "LASTLINE": acc([(last_len(c["v"]), last_len(c["s"])) for c in kept])}


def main():
    BUILD.mkdir(parents=True, exist_ok=True)
    links = commit_links()
    log(f"{len(links)} candidate fix commits in {WINDOW}")
    commits, fst = fetch_all(links)
    log("fetch", fst)
    cwes = cwe_of_cves({t[0]["id"] for t in links})
    cands, why = candidates(links, commits, cwes)
    log("candidates", len(cands), why)
    kept, st = drop_all(cands)
    log("stats", st)
    langs = Counter(c["lang"] for c in kept)
    per = Counter(c["repo"].strip().lower() for c in kept)
    log("language mix", dict(langs), "top projects", per.most_common(10))
    if kept:
        log("cues", cues(kept))
    if len(kept) < MIN_PAIRS:
        OUT.unlink(missing_ok=True)
        VOID.write_text(json.dumps({"void": True, "added_pairs": len(kept)}), encoding="utf-8", newline="\n")
        log(f"VOID: {len(kept)} < {MIN_PAIRS} pairs; wrote {VOID}")
        return 0
    VOID.unlink(missing_ok=True)
    k2 = json.loads(K2.read_text(encoding="utf-8"))
    note = NOTE + (f"; FETCH CAP HIT after {fst['fetch_seconds']} s: {fst['not_fetched_cap']} commits were not fetched" if fst["cap_hit"] else "")
    obj = {"items": k2["items"] + items_of(kept), "note": note,
           "stats": {"k7_added": st, "k7_fetch": {**fst, "not_candidates": why, "language_mix": dict(langs)}}}
    OUT.write_text(json.dumps(obj, indent=1), encoding="utf-8", newline="\n")
    log(f"wrote {OUT}: {len(k2['items'])} K2 items + {2 * len(kept)} added")
    return 0


if __name__ == "__main__":
    sys.exit(main())
