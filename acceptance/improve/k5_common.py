"""Shared helpers for the round-5 (K5d) acceptance checkers. Not a checker itself.

Everything here is independent of the builders under test: the PrimeVul pairing, the six drop rules, the repo identity,
the Jaccard rules and the M1 re-derivation are recomputed from the primary sources.

Contract the K5d build must follow (the checkers are the spec; the brief fixes the rest):
  PrimeVul pairs      rows of primevul_train_paired.jsonl; a pair is the two rows at positions (2k, 2k+1) (3,789 pairs);
                      target 1 = VULNERABLE, target 0 = SAFE. The pair's project is the vulnerable row's project;
                      repo identity and commit rules look at both rows.
  external item       a K4b-shaped item {id, code, code_chars, toks, label, pair, project, src_idx, cwe, rank, target}
                      plus "source": "primevul". src_idx = the PrimeVul row "idx"; code = imp_build_vsp.strip_comments(func)
                      exactly; project = the PrimeVul "project" string of the vulnerable row, except that "linux" becomes
                      "primevul-linux" (the domain of an external item is "other"; domain is decided by project == "linux"). Items come in V,S adjacent pairs after the K4b items, sharing one "pair" value.
  repo identity       ident(x) = lower-case alphanumerics of the last path segment of x (".git" removed; for a gitweb
                      "?p=name" URL, name); then alias(ident) through acceptance/improve/k5_alias_table.json (a flat JSON
                      object {alias_ident: canonical_ident}, optionally wrapped as {"aliases": {...}}). A PrimeVul pair
                      matches when ident(project) or ident(project_url) equals the identity of a VSP-T, dev2 or dev3
                      project name, a FORK_PROJECTS entry, or a VulSpot project_url of one of those projects.
  commit              lower-case commit id; equal, or one is a prefix of the other with >= 7 characters.
  code hash           check_vsp.norm_hash of the code; a function's hash set holds the raw body AND the comment-stripped
                      body (imp_build_vsp.strip_comments).
  stats block         items file top level stats["k5_external"] = ordered {candidate_pairs, drop_1_length_or_identical,
                      drop_2_project, drop_3_commit, drop_4_hash, drop_5_jaccard, drop_6_project_cap, kept_pairs}; each
                      drop counts the pairs removed by that rule among those that survived the earlier rules.
  pins                acceptance/improve/k5_pins.json {"results/<file>": sha256, ...} for results/m1_cases.json and the
                      three results/vsp_*_k5d*_items.json files (the files themselves are untracked / gitignored).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from collections import OrderedDict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASE_REV = "7827fec"
sys.dont_write_bytecode = True
for _p in (str(HERE), str(ROOT / "scripts"), str(ROOT / "src")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

CAP = 40
LEN_MAX = 4000
JACCARD_MAX = 0.5
STATS_KEYS = ["candidate_pairs", "drop_1_length_or_identical", "drop_2_project", "drop_3_commit", "drop_4_hash",
              "drop_5_jaccard", "drop_6_project_cap", "kept_pairs"]
K5_FILES = {"pilot": "results/vsp_pilot_k5d_items.json", "d3": "results/vsp_pilot_k5d_d3_items.json",
            "sft": "results/vsp_sft_k5d_items.json"}
K4B_FILES = {"pilot": "results/vsp_pilot_k4b_items.json", "d3": "results/vsp_pilot_k4b_d3_items.json",
             "sft": "results/vsp_sft_k4b_items.json"}
M1_RELEASES = [f"R2026-{m:02d}" for m in range(1, 11)]
M1_COMMIT = "57dc419"
SOURCE_WHITELIST = {"primevul"}
ALIAS_PATH = HERE / "k5_alias_table.json"
PINS_PATH = HERE / "k5_pins.json"
TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|\d+|[^\sA-Za-z0-9_]")
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


# ------------------------------------------------------------------ small utilities
def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read_json(path):
    """(obj, None) or (None, error string); never raises."""
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f), None
    except (OSError, ValueError, TypeError) as exc:
        return None, f"{path}: {type(exc).__name__}: {exc}"


def norm_hash(code):
    return hashlib.sha256(" ".join(code.split()).encode("utf-8")).hexdigest()


def strip_comments(code):
    from imp_build_vsp import strip_comments as sc   # the VSP-T builder's stripper, by import
    return sc(code)


def token_set(code):
    return frozenset(TOKEN.findall(code))


def norm_token_set(code):
    def norm(tok):
        return _CAMEL.sub("_", tok).lower() if (tok[0].isalpha() or tok[0] == "_") else tok
    return frozenset(norm(t) for t in TOKEN.findall(code))


def fork_projects():
    from check_vsp_items import FORK_PROJECTS
    return set(FORK_PROJECTS)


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
    return hits[0] if hits else base / "MISSING/primevul_train_paired.jsonl"


def m1_root():
    return Path(os.environ.get("K5_M1_ROOT") or Path.home() / "missions/cyberdef-live-m0")


def real_world():
    dr = data_root()
    vspt = ROOT / "results/vsp_t_cases.json"
    if not vspt.is_file():
        vspt = dr / "results/vsp_t_cases.json"
    return {"root": ROOT, "k4b": {k: ROOT / v for k, v in K4B_FILES.items()},
            "k5": {k: ROOT / v for k, v in K5_FILES.items()}, "m1_cases": ROOT / "results/m1_cases.json",
            "primevul": primevul_path(), "vspt": vspt, "dev2": ROOT / "results/vsp_dev2_cases.json",
            "dev3": ROOT / "results/vsp_dev3_cases.json", "m1_root": m1_root(),
            "vulspot": dr / "data/vulspot/cpp/full/data.parquet", "alias": ALIAS_PATH, "pins": PINS_PATH,
            "git": ROOT, "cap": CAP, "releases": list(M1_RELEASES), "expect_m1": (404, 808)}


# ------------------------------------------------------------------ repo identity
def ident(s):
    s = (s or "").strip()
    m = re.search(r"[?&;]p=([^&;]+)", s)
    if m:
        seg = m.group(1).split("/")[-1]
    else:
        parts = [x for x in s.split("?")[0].split("#")[0].split("/") if x]
        seg = parts[-1] if parts else ""
    seg = re.sub(r"\.git$", "", seg.lower())
    return re.sub(r"[^a-z0-9]", "", seg)


def load_alias(path):
    obj, err = read_json(path)
    if err:
        return None, err
    if isinstance(obj, dict) and isinstance(obj.get("aliases"), dict):
        obj = obj["aliases"]
    if not isinstance(obj, dict) or not obj:
        return None, f"{path}: alias table must be a non-empty JSON object {{alias_ident: canonical_ident}}"
    out = {}
    for k, v in obj.items():
        if not isinstance(k, str) or not isinstance(v, str):
            return None, f"{path}: alias entries must be strings"
        out[ident(k)] = ident(v)
    return out, None


def canon(x, alias):
    i = ident(x)
    return alias.get(i, i)


# ------------------------------------------------------------------ Jaccard (exact, sparse)
def max_jaccards(cands, refs):
    """list[float]: for every candidate code, max over refs of max(raw token-set Jaccard, identifier-normalised Jaccard)."""
    import numpy as np
    import scipy.sparse as sp
    cands, refs = list(cands), sorted(set(refs))
    if not cands or not refs:
        return [0.0] * len(cands)
    best = np.zeros(len(cands))
    for fn in (token_set, norm_token_set):
        vocab = {}

        def mat(sets):
            rows, cols = [], []
            for i, s in enumerate(sets):
                for t in s:
                    rows.append(i)
                    cols.append(vocab.setdefault(t, len(vocab)))
            return rows, cols
        rs, cs = [fn(c) for c in refs], [fn(c) for c in cands]
        rr, rc = mat(rs)
        cr, cc = mat(cs)
        v = max(len(vocab), 1)
        R = sp.csr_matrix((np.ones(len(rr), dtype=np.float32), (rr, rc)), shape=(len(rs), v))
        C = sp.csr_matrix((np.ones(len(cr), dtype=np.float32), (cr, cc)), shape=(len(cs), v))
        rn = np.array([len(s) for s in rs], dtype=np.float32)
        cn = np.array([len(s) for s in cs], dtype=np.float32)
        for a in range(0, len(cs), 400):
            inter = (C[a:a + 400] @ R.T).toarray()
            union = cn[a:a + 400, None] + rn[None, :] - inter
            j = np.where(union > 0, inter / np.where(union > 0, union, 1), 0.0)
            best[a:a + 400] = np.maximum(best[a:a + 400], j.max(axis=1))
    return [float(x) for x in best]


# ------------------------------------------------------------------ commits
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
        if len(c) >= 7:
            return any(c.startswith(f) or f.startswith(c) for f in self.p7.get(c[:7], ()) if len(f) >= 7)
        return False


def hash_set(codes):
    out = set()
    for c in codes:
        if isinstance(c, str):
            out.add(norm_hash(c))
            out.add(norm_hash(strip_comments(c)))
    return out


# ------------------------------------------------------------------ PrimeVul
def load_primevul(path):
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                r = json.loads(line)
                rows.append({"idx": str(r.get("idx")), "project": r.get("project") or "", "commit": r.get("commit_id") or "",
                             "url": r.get("project_url") or "", "target": int(r.get("target")), "func": r.get("func") or ""})
    return rows


def primevul_pairs(rows):
    """[(vrow_index, srow_index)]: the rows at positions (2k, 2k+1) when their targets are 1 and 0 (either order)."""
    out = []
    for i in range(0, len(rows) - 1, 2):
        a, b = rows[i], rows[i + 1]
        if {a["target"], b["target"]} == {0, 1}:
            out.append((i, i + 1) if a["target"] == 1 else (i + 1, i))
    return out


def item_project(row):
    """The item "project" of a PrimeVul pair (the V row's project); linux is renamed so its domain stays "other"."""
    return "primevul-linux" if row["project"] == "linux" else row["project"]


# ------------------------------------------------------------------ held-out material
def load_m1(root, releases):
    """(rows, shas, errors). rows: pairs.jsonl rows in release order with "release"."""
    rows, shas, errs = [], {}, []
    for rel in releases:
        p = Path(root) / "releases" / rel / "pairs.jsonl"
        if not p.is_file():
            errs.append(f"M1 release file missing: {p}")
            continue
        shas[rel] = sha256_file(p)
        for line in p.read_text(encoding="utf-8").splitlines():
            if line.strip():
                r = json.loads(line)
                r["release"] = rel
                rows.append(r)
    return rows, shas, errs


class Held:
    """Held-out material of a world (lazy, loaded once): VSP-T, dev2, dev3, M1, VulSpot."""

    def __init__(self, world):
        self.w = world
        self.errors = []
        self._v = self._frame = None
        self.alias = {}

    def cases(self, key):
        obj, err = read_json(self.w[key])
        if err:
            self.errors.append(err)
            return []
        return obj.get("cases") or []

    @property
    def vspt(self):
        return self.cases("vspt")

    @property
    def dev2(self):
        return self.cases("dev2")

    @property
    def dev3(self):
        return self.cases("dev3")

    @property
    def m1(self):
        if self._v is None:
            rows, self.m1_shas, errs = load_m1(self.w["m1_root"], self.w["releases"])
            self.errors += errs
            self._v = rows
        return self._v

    @property
    def frame(self):
        if self._frame is None:
            v = self.w["vulspot"]
            if isinstance(v, (str, Path)):
                import pandas as pd
                v = pd.read_parquet(v, columns=["project", "project_url", "commit_id", "func_body"])
            self._frame = v
        return self._frame

    def case_codes(self):
        return {"VSP-T": [c["code"] for c in self.vspt], "dev2": [c["code"] for c in self.dev2],
                "dev3": [c["code"] for c in self.dev3]}

    def m1_codes(self):
        out = []
        for r in self.m1:
            out += [strip_comments(r["pre_code"]), strip_comments(r["post_code"])]
        return out

    def jaccard_refs(self):
        refs = []
        for v in self.case_codes().values():
            refs += v
        return refs + self.m1_codes()

    def hash_sets(self):
        """name -> set of hashes (VulSpot, M1, VSP-T, dev2, dev3)."""
        out = {"VulSpot": hash_set(self.frame["func_body"].tolist()),
               "M1": hash_set([r["pre_code"] for r in self.m1] + [r["post_code"] for r in self.m1])}
        for k, v in self.case_codes().items():
            out[k] = hash_set(v)
        return out

    def commits(self):
        return {"VulSpot": Commits(self.frame["commit_id"].tolist()), "M1": Commits([r.get("commit") for r in self.m1])}

    def project_idents(self, alias):
        names = {c["project"] for k in ("vspt", "dev2", "dev3") for c in self.cases(k)} | fork_projects()
        fr = self.frame
        urls = set(fr.loc[fr["project"].isin(names), "project_url"].dropna().tolist())
        idents = {canon(n, alias) for n in names} | {canon(u, alias) for u in urls}
        return {i for i in idents if i}


def external_keys(row, alias):
    return {k for k in (canon(row["project"], alias), canon(row["url"], alias)) if k}


def derive(world, held, alias, cap=CAP):
    """Recompute the six drop rules on PrimeVul. Returns dict(stats, survivors, kept_per_project, pairs, rows)."""
    rows = load_primevul(world["primevul"])
    pairs = primevul_pairs(rows)
    stats = OrderedDict((k, 0) for k in STATS_KEYS)
    stats["candidate_pairs"] = len(pairs)
    cur = []
    for vi, si in pairs:
        v, s = strip_comments(rows[vi]["func"]), strip_comments(rows[si]["func"])
        cur.append({"vi": vi, "si": si, "v": v, "s": s})
    nxt = []
    for p in cur:   # rule 1
        if len(p["v"]) >= LEN_MAX or len(p["s"]) >= LEN_MAX or p["v"] == p["s"]:
            stats["drop_1_length_or_identical"] += 1
        else:
            nxt.append(p)
    cur, nxt = nxt, []
    hp = held.project_idents(alias)
    for p in cur:   # rule 2
        if (external_keys(rows[p["vi"]], alias) | external_keys(rows[p["si"]], alias)) & hp:
            stats["drop_2_project"] += 1
        else:
            nxt.append(p)
    cur, nxt = nxt, []
    cm = held.commits()
    for p in cur:   # rule 3
        if any(cm[k].hit(rows[p[w]]["commit"]) for k in cm for w in ("vi", "si")):
            stats["drop_3_commit"] += 1
        else:
            nxt.append(p)
    cur, nxt = nxt, []
    hs = held.hash_sets()
    big = hs["VulSpot"] | hs["M1"]
    for p in cur:   # rule 4
        hh = {norm_hash(p["v"]), norm_hash(p["s"]), norm_hash(rows[p["vi"]]["func"]), norm_hash(rows[p["si"]]["func"])}
        if hh & big:
            stats["drop_4_hash"] += 1
        else:
            nxt.append(p)
    cur, nxt = nxt, []
    codes = [c for p in cur for c in (p["v"], p["s"])]
    sc = max_jaccards(codes, held.jaccard_refs())
    for k, p in enumerate(cur):   # rule 5
        if max(sc[2 * k], sc[2 * k + 1]) >= JACCARD_MAX:
            stats["drop_5_jaccard"] += 1
        else:
            nxt.append(p)
    surv = nxt
    per = {}
    for p in surv:
        per.setdefault(rows[p["vi"]]["project"], []).append(p)
    kept = {pr: min(cap, len(ps)) for pr, ps in per.items()}   # keyed by the PrimeVul project string
    stats["kept_pairs"] = sum(kept.values())
    stats["drop_6_project_cap"] = len(surv) - stats["kept_pairs"]
    return {"stats": stats, "survivors": surv, "kept_per_project": kept, "rows": rows, "pairs": pairs, "per": per}


# ------------------------------------------------------------------ synthetic world (selftests only)
def gen_func(tag, n=12, camel=False):
    """A C-like function whose identifiers are unique to `tag` (two generated functions have Jaccard ~0.2)."""
    def nm(kind, i):
        return f"{tag}{kind.capitalize()}{i}" if camel else f"{tag}_{kind}{i}"
    lines = [f"static int {nm('run', 0)}(struct {nm('ctx', 0)} *{nm('c', 0)}, size_t {nm('n', 0)})", "{"]
    for i in range(1, n + 1):
        lines.append(f"    int {nm('v', i)} = {nm('get', i)}({nm('c', 0)}, {nm('n', 0)});")
        lines.append(f"    if ({nm('v', i)} < 0) {nm('fail', i)}({nm('c', 0)});")
    lines += [f"    return {nm('v', 1)};", "}"]
    return "\n".join(lines)


def edit_func(code):
    """The 'fixed' twin: one inserted check (pair sides differ, stay far below 4000 chars)."""
    return code.replace("    return ", "    if (!c) return -1;\n    return ", 1)


def camel_to_snake(code):
    def conv(m):
        t = m.group(0)
        return _CAMEL.sub("_", t).lower() if (t[0].isalpha() or t[0] == "_") else t
    return TOKEN.sub(conv, code)


def write_json(path, obj):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(obj, indent=1), encoding="utf-8")
