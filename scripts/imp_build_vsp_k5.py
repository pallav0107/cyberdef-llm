#!/usr/bin/env python3
"""Build the round-5 (K5d) training item files: the K4b items plus PrimeVul external pairs. No arguments.

  .venv/bin/python scripts/imp_build_vsp_k5.py

Writes (all untracked, gitignored; sha256 pinned in acceptance/improve/k5_pins.json):
  results/vsp_pilot_k5d_items.json     = results/vsp_pilot_k4b_items.json      + external pairs
  results/vsp_pilot_k5d_d3_items.json  = results/vsp_pilot_k4b_d3_items.json   + external pairs
  results/vsp_sft_k5d_items.json       = results/vsp_sft_k4b_items.json        + external pairs
The K4b items come first, byte for byte; the same external items follow in all three files. Requires results/m1_cases.json
(scripts/imp_build_m1_cases.py) so that its sha256 can be pinned. Acceptance: check_k5_items.py, check_k5_cues.py.

External pairs: rows (2k, 2k+1) of PrimeVul primevul_train_paired.jsonl with targets {1, 0}; code = imp_build_vsp.strip_comments
of the function; item project = the vulnerable row's project ("linux" -> "primevul-linux", so the sampler domain stays "other").
Six drop rules, in order, each counted among the pairs that survived the earlier ones (stats.k5_external):
  1 length_or_identical  a side >= 4000 chars after strip_comments, or identical sides
  2 project              repo identity (last path segment, alphanumerics, then acceptance/improve/k5_alias_table.json) of the
                         project or project_url of either row equals that of a VSP-T / dev2 / dev3 project, a FORK_PROJECTS
                         entry or a VulSpot project_url of one of those projects
  3 commit               a commit of either row equals (or 7+ char prefix of) a VulSpot or M1 commit
  4 hash                 normalised hash (raw or comment-stripped) of either side equals a VulSpot or M1 function
  5 jaccard              either side at token Jaccard >= 0.5 (raw or identifier-normalised) to a VSP-T, dev2, dev3 or M1 function
  6 project_cap          at most 40 pairs per PrimeVul project (a sha256-ordered sample of the survivors; pairs whose
                         src_idx is shared with another row of the same target are taken last)
Targets follow the K4b rule: "VERDICT: <label>" then "SITE: <line>" with the first line changed by the fix on that side (difflib).
VSP-T cases are read for overlap rules only; no VSP-T result or score file is opened.
"""
from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import sys
from collections import OrderedDict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
for _p in (str(HERE), str(ROOT / "acceptance/improve")):
    sys.path.insert(0, _p)
sys.dont_write_bytecode = True
from imp_build_vsp import strip_comments  # noqa: E402
from check_vsp_items import FORK_PROJECTS  # noqa: E402

CAP = 40
LEN_MAX = 4000
JACCARD_MAX = 0.5
SALT = "k5d-cap|"
FILES = {"pilot": ("results/vsp_pilot_k4b_items.json", "results/vsp_pilot_k5d_items.json"),
         "d3": ("results/vsp_pilot_k4b_d3_items.json", "results/vsp_pilot_k5d_d3_items.json"),
         "sft": ("results/vsp_sft_k4b_items.json", "results/vsp_sft_k5d_items.json")}
M1_CASES = "results/m1_cases.json"
ALIAS = ROOT / "acceptance/improve/k5_alias_table.json"
PINS = ROOT / "acceptance/improve/k5_pins.json"
M1_RELEASES = [f"R2026-{m:02d}" for m in range(1, 11)]
STATS_KEYS = ["candidate_pairs", "drop_1_length_or_identical", "drop_2_project", "drop_3_commit", "drop_4_hash",
              "drop_5_jaccard", "drop_6_project_cap", "kept_pairs"]
TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|\d+|[^\sA-Za-z0-9_]")
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
NOTE = ("K5d (round 5) items: the K4b items byte for byte, then PrimeVul external pairs after the six drop rules of "
        "scripts/imp_build_vsp_k5.py; built from results/vsp_*_k4b_items.json")


# ------------------------------------------------------------------ small helpers
def norm_hash(code):
    return hashlib.sha256(" ".join(code.split()).encode("utf-8")).hexdigest()


def hash_set(codes):
    out = set()
    for c in codes:
        if isinstance(c, str):
            out.add(norm_hash(c))
            out.add(norm_hash(strip_comments(c)))
    return out


def ident(s):
    s = (s or "").strip()
    m = re.search(r"[?&;]p=([^&;]+)", s)
    if m:
        seg = m.group(1).split("/")[-1]
    else:
        parts = [x for x in s.split("?")[0].split("#")[0].split("/") if x]
        seg = parts[-1] if parts else ""
    return re.sub(r"[^a-z0-9]", "", re.sub(r"\.git$", "", seg.lower()))


def load_alias():
    obj = json.loads(ALIAS.read_text(encoding="utf-8"))
    obj = obj.get("aliases", obj)
    return {ident(k): ident(v) for k, v in obj.items()}


def canon(x, alias):
    i = ident(x)
    return alias.get(i, i)


def token_set(code):
    return frozenset(TOKEN.findall(code))


def norm_token_set(code):
    return frozenset(_CAMEL.sub("_", t).lower() if (t[0].isalpha() or t[0] == "_") else t for t in TOKEN.findall(code))


def max_jaccards(cands, refs):
    """For each candidate, the max over refs of max(raw Jaccard, identifier-normalised Jaccard)."""
    import numpy as np
    import scipy.sparse as sp
    refs = sorted(set(refs))
    best = np.zeros(len(cands))
    if not cands or not refs:
        return best
    for fn in (token_set, norm_token_set):
        vocab = {}
        sets_r, sets_c = [fn(c) for c in refs], [fn(c) for c in cands]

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
        R = sp.csr_matrix((np.ones(len(rr), dtype=np.float32), (rr, rc)), shape=(len(sets_r), v))
        C = sp.csr_matrix((np.ones(len(cr), dtype=np.float32), (cr, cc)), shape=(len(sets_c), v))
        rn = np.array([len(s) for s in sets_r], dtype=np.float32)
        cn = np.array([len(s) for s in sets_c], dtype=np.float32)
        for a in range(0, len(sets_c), 400):
            inter = (C[a:a + 400] @ R.T).toarray()
            union = cn[a:a + 400, None] + rn[None, :] - inter
            j = np.where(union > 0, inter / np.where(union > 0, union, 1), 0.0)
            best[a:a + 400] = np.maximum(best[a:a + 400], j.max(axis=1))
    return best


class Commits:
    def __init__(self, ids):
        self.full = {c.strip().lower() for c in ids if isinstance(c, str) and c.strip()}
        self.p7 = {}
        for c in self.full:
            self.p7.setdefault(c[:7], set()).add(c)

    def hit(self, c):
        c = (c or "").strip().lower()
        if not c:
            return False
        if c in self.full:
            return True
        return len(c) >= 7 and any((c.startswith(f) or f.startswith(c)) for f in self.p7.get(c[:7], ()) if len(f) >= 7)


def site_line(vcode, scode, side):
    """The K4b SITE rule (scripts/imp_build_vsp_k4.py Build.site_line)."""
    a, b = vcode.split("\n"), scode.split("\n")
    ops = [o for o in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes() if o[0] != "equal"]
    mine = a if side == "V" else b
    for _tag, i1, i2, j1, j2 in ops:
        lo, hi = (i1, i2) if side == "V" else (j1, j2)
        if hi > lo:
            return mine[lo]
    lo = ops[0][1] if side == "V" else ops[0][3]
    return mine[lo] if lo < len(mine) else mine[lo - 1]


# ------------------------------------------------------------------ inputs
def data_root():
    env = os.environ.get("K5_DATA_ROOT")
    if env:
        return Path(env)
    if (ROOT / "data/vulspot/cpp/full/data.parquet").is_file():
        return ROOT
    return Path.home() / "missions/cyberdef-llm"


def primevul_path():
    env = os.environ.get("K5_PRIMEVUL")
    if env:
        return Path(env)
    base = Path.home() / ".cache/huggingface/hub/datasets--colin--PrimeVul/snapshots"
    hits = sorted(base.glob("*/primevul_train_paired.jsonl")) if base.is_dir() else []
    if not hits:
        sys.exit("PrimeVul primevul_train_paired.jsonl not found in the HF cache (or set K5_PRIMEVUL)")
    return hits[0]


def cases_of(path):
    return json.loads(Path(path).read_text(encoding="utf-8")).get("cases") or []


def load_primevul(path):
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                r = json.loads(line)
                rows.append({"idx": str(r.get("idx")), "project": r.get("project") or "", "commit": r.get("commit_id") or "",
                             "url": r.get("project_url") or "", "target": int(r.get("target")), "func": r.get("func") or "",
                             "cwe": [str(x) for x in (r.get("cwe") or [])]})
    return rows


def load_m1():
    root = Path(os.environ.get("K5_M1_ROOT") or Path.home() / "missions/cyberdef-live-m0")
    rows = []
    for rel in M1_RELEASES:
        for line in (root / "releases" / rel / "pairs.jsonl").read_text(encoding="utf-8").splitlines():
            if line.strip():
                rows.append(json.loads(line))
    return rows


# ------------------------------------------------------------------ the six drop rules
def derive(alias):
    import pandas as pd
    dr = data_root()
    vspt = dr / "results/vsp_t_cases.json"
    if (ROOT / "results/vsp_t_cases.json").is_file():
        vspt = ROOT / "results/vsp_t_cases.json"
    case_sets = {"VSP-T": cases_of(vspt), "dev2": cases_of(ROOT / "results/vsp_dev2_cases.json"),
                 "dev3": cases_of(ROOT / "results/vsp_dev3_cases.json")}
    frame = pd.read_parquet(dr / "data/vulspot/cpp/full/data.parquet", columns=["project", "project_url", "commit_id", "func_body"])
    m1 = load_m1()
    rows = load_primevul(primevul_path())
    pairs = [(i, i + 1) if rows[i]["target"] == 1 else (i + 1, i) for i in range(0, len(rows) - 1, 2)
             if {rows[i]["target"], rows[i + 1]["target"]} == {0, 1}]
    stats = OrderedDict((k, 0) for k in STATS_KEYS)
    stats["candidate_pairs"] = len(pairs)
    cur = [{"vi": vi, "si": si, "v": strip_comments(rows[vi]["func"]), "s": strip_comments(rows[si]["func"])} for vi, si in pairs]

    def keep(items, drop_key, pred):
        out = []
        for p in items:
            if pred(p):
                stats[drop_key] += 1
            else:
                out.append(p)
        return out
    cur = keep(cur, "drop_1_length_or_identical", lambda p: len(p["v"]) >= LEN_MAX or len(p["s"]) >= LEN_MAX or p["v"] == p["s"])
    names = {c["project"] for cs in case_sets.values() for c in cs} | set(FORK_PROJECTS)
    urls = set(frame.loc[frame["project"].isin(names), "project_url"].dropna().tolist())
    held_idents = {i for i in ({canon(n, alias) for n in names} | {canon(u, alias) for u in urls}) if i}

    def ext_keys(r):
        return {k for k in (canon(r["project"], alias), canon(r["url"], alias)) if k}
    cur = keep(cur, "drop_2_project", lambda p: bool((ext_keys(rows[p["vi"]]) | ext_keys(rows[p["si"]])) & held_idents))
    cm = [Commits(frame["commit_id"].tolist()), Commits([r.get("commit") for r in m1])]
    cur = keep(cur, "drop_3_commit", lambda p: any(c.hit(rows[p[w]]["commit"]) for c in cm for w in ("vi", "si")))
    big = hash_set(frame["func_body"].tolist()) | hash_set([r["pre_code"] for r in m1] + [r["post_code"] for r in m1])
    cur = keep(cur, "drop_4_hash", lambda p: bool({norm_hash(p["v"]), norm_hash(p["s"]), norm_hash(rows[p["vi"]]["func"]),
                                                     norm_hash(rows[p["si"]]["func"])} & big))
    refs = [c["code"] for cs in case_sets.values() for c in cs]
    for r in m1:
        refs += [strip_comments(r["pre_code"]), strip_comments(r["post_code"])]
    sc = max_jaccards([c for p in cur for c in (p["v"], p["s"])], refs)
    for k, p in enumerate(cur):
        p["j"] = max(sc[2 * k], sc[2 * k + 1])
    cur = keep(cur, "drop_5_jaccard", lambda p: p["j"] >= JACCARD_MAX)
    per = {}
    for p in cur:
        per.setdefault(rows[p["vi"]]["project"], []).append(p)
    first = {}
    for i, r in enumerate(rows):
        first.setdefault((r["idx"], r["target"]), i)   # a few idx values repeat (one fixed function shared by two pairs)

    def unresolvable(p):   # src_idx must lead back to exactly these rows: prefer pairs for which it does when capping
        return first[(rows[p["vi"]]["idx"], 1)] != p["vi"] or first[(rows[p["si"]]["idx"], 0)] != p["si"]
    kept = []
    for proj in sorted(per):
        ps = sorted(per[proj], key=lambda p: (unresolvable(p), hashlib.sha256((SALT + rows[p["vi"]]["idx"]).encode()).hexdigest()))[:CAP]
        if any(unresolvable(p) for p in ps):
            print(f"WARNING: {proj}: a kept pair has a repeated src_idx", flush=True)
        kept += sorted(ps, key=lambda p: p["vi"])
    stats["kept_pairs"] = len(kept)
    stats["drop_6_project_cap"] = len(cur) - len(kept)
    return stats, kept, rows


def external_items(kept, rows, rank0):
    items = []
    for p in kept:
        v = rows[p["vi"]]
        proj = "primevul-linux" if v["project"] == "linux" else v["project"]
        pair = f"pv{v['idx']}"
        for lab, code, side, r in (("VULNERABLE", p["v"], "V", v), ("SAFE", p["s"], "S", rows[p["si"]])):
            items.append({"id": f"k5:{v['idx']}:{side}", "code": code, "code_chars": len(code),
                          "toks": max(1, len(code) // 3), "label": lab, "pair": pair, "project": proj,
                          "src_idx": int(r["idx"]), "cwe": list(v["cwe"]), "rank": rank0 + len(items),
                          "target": f"VERDICT: {lab}\nSITE: {site_line(p['v'], p['s'], side)}", "source": "primevul"})
    return items


def main():
    if not (ROOT / M1_CASES).is_file():
        sys.exit(f"{M1_CASES} is missing: run scripts/imp_build_m1_cases.py first")
    alias = load_alias()
    stats, kept, rows = derive(alias)
    print("drop counts:", json.dumps(stats), flush=True)
    pins = {M1_CASES: hashlib.sha256((ROOT / M1_CASES).read_bytes()).hexdigest()}
    ext = None
    for _kind, (src, dst) in FILES.items():
        k4 = json.loads((ROOT / src).read_text(encoding="utf-8"))
        if ext is None:
            ext = external_items(kept, rows, max(int(it["rank"]) for it in k4["items"]) + 1)
        out = {"items": k4["items"] + ext, "note": NOTE,
               "stats": {**(k4.get("stats") or {}), "k5_external": dict(stats)}}
        (ROOT / dst).write_text(json.dumps(out, indent=1), encoding="utf-8", newline="\n")
        pins[dst] = hashlib.sha256((ROOT / dst).read_bytes()).hexdigest()
        print(f"wrote {dst}: {len(k4['items'])} K4b + {len(ext)} external items", flush=True)
    PINS.write_text(json.dumps(pins, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print("pins:", json.dumps(pins, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
