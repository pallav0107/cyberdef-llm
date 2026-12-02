#!/usr/bin/env python3
"""Acceptance checker for the T1 training items (round 7, criterion C15, PHASE 2 after owner decision D3): results/vsp_sft_k7t_items.json.

Usage:
  .venv/bin/python acceptance/improve/check_k7_items.py [--no-cues]      check the real file (exit 0 only if everything holds)
  .venv/bin/python acceptance/improve/check_k7_items.py --selftest       a synthetic world: a correct file passes, every mutant fails

THE ITEMS CONTRACT (this checker is the spec; builder = scripts/imp_build_k7_items.py, no arguments):
  file        results/vsp_sft_k7t_items.json = {"items": [...], "note": str, "stats": {"k7_added": {...}}}. items[:n] are the items of
              results/vsp_sft_k2_items.json byte for byte (n = len of that file's items), followed by the ADDED pairs: V item then S item
              adjacent, one "pair" id per pair, rank 0 / 1. An added item has the K2 keys {id, code, code_chars, toks, label, pair, project,
              src_idx, cwe, rank} plus "source" == "k7_nvd", "commit" (fix commit sha), "cve", "file" and "published" (YYYY-MM-DD). code is
              imp_build_vsp.strip_comments of the function (V = pre-fix, S = post-fix; stripping it again changes nothing); code_chars == len(code);
              ids unique; every added item id and pair id is new.
  window      every added pair's CVE was published in NVD months 2024-10 .. 2025-12 (item "published" in 2024-10-01 .. 2025-12-31 and equal to the NVD
              cache record of that CVE: <live-m0>/cache/nvd/<start>_<end>_<k>.json).
  five drops  (in the builder's order; the CHECKER can only check what survived, not what was dropped) every surviving pair has
              1 both sides < 4000 chars and the sides differ; 2 its fix commit is not a commit of any M1 release row (R2026-01..10 pairs.jsonl,
              7+ char prefix match both ways) or of the VulSpot table; 3 neither side's whitespace-normalised hash (raw or comment-stripped) equals
              that of any M1-dev, M1-test or VSP-T case; 4 neither side has raw or identifier-normalised token Jaccard >= 0.5 to any M1-dev, M1-test
              or VSP-T case; 5 at most 40 pairs per project (project lowercased and stripped).
  cue         the LASTLINE cue of the added pairs (share of pairs whose V last non-empty line is longer than the S one, ties 0.5) is in [0.45, 0.55];
              LENGTH, LINES and BOW_LR are printed for the record.
  stats       stats["k7_added"] = {candidate_pairs, drop_1_length_or_identical, drop_2_commit, drop_3_hash, drop_4_jaccard, drop_5_project_cap,
              kept_pairs}: kept_pairs == the number of added pairs and candidate_pairs - sum(drops) == kept_pairs.
  floor       at least 300 pairs were added. Below that the file is NOT written (T1 is void) and results/vsp_sft_k7t_void.json =
              {"void": true, "added_pairs": n < 300} is written instead; that outcome is reported VOID and is accepted by this checker (the
              void rule of the plan), but an items file together with a void file, or a void file with n >= 300, fails.
  pins        acceptance/improve/k7_pins.json holds the sha256 of the items file, of results/vsp_sft_k2_items.json, of results/m1_cases.json,
              and the dev / test pins.
  unchanged   results/m1_cases.json hashes to its pin; every <live-m0>/releases/R2026-01..10/pairs.jsonl hashes to the sha recorded in
              m1_cases.json stats.source_sha256; releases/ holds exactly those ten release directories and `git status` of the live-m0 repo
              shows no change under releases/; the dev / test case files hash to their pins.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import k7_common as C  # noqa: E402
import k5_common as K5  # noqa: E402

ROOT = C.ROOT
MIN_PAIRS, CAP, LEN_MAX = 300, 40, 4000
WINDOW = ("2024-10-01", "2025-12-31")
BAND = (0.45, 0.55)
K2_KEYS = ("id", "code", "code_chars", "toks", "label", "pair", "project", "src_idx", "cwe", "rank")
ADD_KEYS = K2_KEYS + ("source", "commit", "cve", "file", "published")
STATS = ["candidate_pairs", "drop_1_length_or_identical", "drop_2_commit", "drop_3_hash", "drop_4_jaccard", "drop_5_project_cap", "kept_pairs"]


def canon(x):
    return json.dumps(x, sort_keys=True)


def last_len(code):
    ls = [ln.strip() for ln in code.split("\n") if ln.strip()]
    return len(ls[-1]) if ls else 0


def acc(vals):
    return sum(1.0 if v > s else (0.5 if v == s else 0.0) for v, s in vals) / len(vals)


def real_world():
    rw = K5.real_world()
    return {"items": ROOT / "results/vsp_sft_k7t_items.json", "void": ROOT / "results/vsp_sft_k7t_void.json", "k2": ROOT / C.K2_KEY,
            "pins": ROOT / C.PINS_REL, "dev": ROOT / C.DEV_KEY, "test": ROOT / C.TEST_KEY, "vspt": rw["vspt"], "m1_cases": ROOT / C.FULL_KEY,
            "m1_root": rw["m1_root"], "vulspot": rw["vulspot"], "nvd": Path(rw["m1_root"]) / "cache/nvd", "releases": list(K5.M1_RELEASES),
            "report": True}


def nvd_published(nvd_dir, need):
    """{cve: published date} for the CVEs in `need` (a dict cve -> published date of the item), reading only NVD files whose date range covers it."""
    out, nvd = {}, Path(nvd_dir)
    if not nvd.is_dir():
        return out, f"NVD cache {nvd} does not exist"
    dates = sorted({v for v in need.values() if v})
    for f in sorted(nvd.glob("*_*_*.json")):
        a, b = f.name.split("_")[:2]
        lo, hi = f"{a[:4]}-{a[4:6]}-{a[6:8]}", f"{b[:4]}-{b[4:6]}-{b[6:8]}"
        if not any(lo <= d <= hi for d in dates):
            continue
        try:
            rows = json.loads(f.read_text(encoding="utf-8")).get("vulnerabilities") or []
        except (OSError, ValueError):
            return out, f"cannot read {f}"
        for r in rows:
            cv = r.get("cve") or {}
            if cv.get("id") in need:
                out[cv["id"]] = str(cv.get("published", ""))[:10]
    return out, None


def check(w):
    F = []

    def add(code, msg):
        F.append((code, " ".join(str(msg).split())[:300]))
    items_p, void_p = Path(w["items"]), Path(w["void"])
    pins, perr = C.read_json(w["pins"])
    if perr:
        add("PIN", f"pins file unreadable: {perr}")
        pins = {}
    if not items_p.is_file():
        v, err = C.read_json(void_p) if void_p.is_file() else (None, "absent")
        if v and v.get("void") is True and isinstance(v.get("added_pairs"), int) and not isinstance(v["added_pairs"], bool) and v["added_pairs"] < MIN_PAIRS:
            print(f"  VOID: fewer than {MIN_PAIRS} pairs were added ({v['added_pairs']}); T1 is void and T2 trains on the K2 items")
            return F
        add("FILE", f"{items_p} does not exist (not built yet), and there is no valid void file ({void_p.name}: {err or v})")
        return F
    if void_p.is_file():
        add("VOID", f"{void_p.name} exists next to an items file: a built T1 and a void T1 cannot both be true")
    obj, err = C.read_json(items_p)
    k2o, err2 = C.read_json(w["k2"])
    if err or err2 or not isinstance(obj, dict) or not isinstance(obj.get("items"), list) or not isinstance(k2o, dict):
        add("FILE", f"unreadable items / K2 file: {err or err2 or 'no items list'}")
        return F
    items, k2 = obj["items"], k2o["items"]
    n2 = len(k2)
    if len(items) < n2 or any(canon(a) != canon(b) for a, b in zip(items[:n2], k2)):
        bad = next((i for i, (a, b) in enumerate(zip(items, k2)) if canon(a) != canon(b)), min(len(items), n2))
        add("PREFIX", f"the first {n2} items are not the K2 items byte for byte (first difference at item {bad})")
    added = items[n2:]
    # ---- shape
    if len(added) % 2:
        add("ADJACENT", f"{len(added)} added items: odd, not V/S pairs")
    pairs = []
    k2_ids = {x.get("id") for x in k2}
    k2_pairs = {x.get("pair") for x in k2}
    seen = set()
    for i in range(0, len(added) - 1, 2):
        v, s = added[i], added[i + 1]
        if v.get("label") != "VULNERABLE" or s.get("label") != "SAFE" or v.get("pair") != s.get("pair") or v.get("rank") != 0 or s.get("rank") != 1:
            add("ADJACENT", f"added items {i}, {i + 1} are not a VULNERABLE (rank 0) / SAFE (rank 1) pair of one pair id: {v.get('label')}/{s.get('label')} {v.get('pair')}/{s.get('pair')}")
            continue
        pairs.append((v, s))
    for it in added:
        miss = [k for k in ADD_KEYS if k not in it]
        if miss:
            add("SCHEMA", f"item {it.get('id')} lacks {miss}")
            continue
        if it["id"] in seen or it["id"] in k2_ids:
            add("SCHEMA", f"item id {it['id']} is not unique / already a K2 id")
        seen.add(it["id"])
        if it["pair"] in k2_pairs:
            add("SCHEMA", f"pair id {it['pair']} is already a K2 pair id")
        if it["source"] != "k7_nvd" or it["code_chars"] != len(it["code"]):
            add("SCHEMA", f"item {it['id']}: source {it['source']!r} / code_chars {it['code_chars']} vs len {len(it['code'])}")
        if K5.strip_comments(it["code"]) != it["code"]:
            add("STRIP", f"item {it['id']}: code is not comment-stripped (imp_build_vsp.strip_comments changes it)")
    pairs = [(v, s) for v, s in pairs if all(k in v for k in ADD_KEYS) and all(k in s for k in ADD_KEYS)]
    npairs = len(pairs)
    if npairs < MIN_PAIRS:
        add("COUNT", f"{npairs} pairs were added; the floor is {MIN_PAIRS} (below it the file must not be written and T1 is void)")
    # ---- window
    need = {v["cve"]: v["published"] for v, _ in pairs}
    for v, s in pairs:
        if not (WINDOW[0] <= str(v["published"]) <= WINDOW[1]) or v["published"] != s["published"] or v["cve"] != s["cve"] or v["commit"] != s["commit"]:
            add("MONTHS", f"pair {v['pair']}: published {v['published']} / {s['published']} (cve {v['cve']} / {s['cve']}, commit {v['commit']} / {s['commit']}) "
                          f"is outside {WINDOW} or the two sides disagree")
    got, nerr = nvd_published(w["nvd"], need)
    if nerr:
        add("MONTHS", nerr)
    else:
        for cve, d in need.items():
            if cve not in got:
                add("MONTHS", f"{cve} is not in the NVD cache files that cover {d}")
            elif got[cve] != d:
                add("MONTHS", f"{cve}: item says published {d}, NVD cache says {got[cve]}")
    # ---- drop 1
    for v, s in pairs:
        if len(v["code"]) >= LEN_MAX or len(s["code"]) >= LEN_MAX or v["code"] == s["code"]:
            add("LENGTH", f"pair {v['pair']}: a side is >= {LEN_MAX} chars or the sides are identical")
    # ---- held-out material
    held = {}
    for key in ("dev", "test", "vspt"):
        o, e = C.read_json(w[key])
        if e:
            add("HELD", f"cannot read the {key} cases: {e}")
            continue
        held[key] = [c["code"] for c in o.get("cases") or []]
    if len(held) == 3 and pairs:
        allc = [c for v in held.values() for c in v]
        hs = K5.hash_set(allc)
        owner = {}
        for k, v in held.items():
            for h in K5.hash_set(v):
                owner.setdefault(h, k)
        for v, s in pairs:
            for side, it in (("V", v), ("S", s)):
                for hh in (K5.norm_hash(it["code"]), K5.norm_hash(K5.strip_comments(it["code"]))):
                    if hh in hs:
                        add("HASH", f"pair {v['pair']} side {side}: whitespace-normalised hash equals a {owner.get(hh)} function")
                        break
        codes = [c for v, s in pairs for c in (v["code"], s["code"])]
        jac = K5.max_jaccards(codes, allc)
        for k, (v, s) in enumerate(pairs):
            if max(jac[2 * k], jac[2 * k + 1]) >= K5.JACCARD_MAX:
                add("JACCARD", f"pair {v['pair']}: token Jaccard {max(jac[2 * k], jac[2 * k + 1]):.2f} >= 0.5 to a dev / test / VSP-T function")
    # ---- drop 2: fix commits
    rows, shas, errs = K5.load_m1(w["m1_root"], w["releases"])
    for e in errs:
        add("M1_UNCHANGED", e)
    commits = [r.get("commit") for r in rows]
    try:
        vs = w["vulspot"]
        if isinstance(vs, (str, Path)):
            import pandas as pd
            vs = pd.read_parquet(vs, columns=["commit_id"])["commit_id"].tolist()
        commits += list(vs)
    except Exception as exc:   # noqa: BLE001
        add("COMMIT", f"cannot read the VulSpot commits: {type(exc).__name__}: {exc}")
    cm = K5.Commits(commits)
    for v, s in pairs:
        if cm.hit(v["commit"]) or cm.hit(s["commit"]):
            add("COMMIT", f"pair {v['pair']}: fix commit {v['commit']} is an M1 or VulSpot commit")
    # ---- drop 5: per project
    per = Counter(C.norm_proj(v["project"]) for v, _ in pairs)
    for pr, n in per.items():
        if n > CAP:
            add("CAP", f"project {pr!r} has {n} added pairs (cap {CAP})")
    # ---- cues
    if npairs:
        cp = [(v["code"], s["code"]) for v, s in pairs]
        cue = {"LENGTH": acc([(len(a), len(b)) for a, b in cp]), "LINES": acc([(a.count("\n"), b.count("\n")) for a, b in cp]),
               "LASTLINE": acc([(last_len(a), last_len(b)) for a, b in cp])}
        if not BAND[0] <= cue["LASTLINE"] <= BAND[1]:
            add("CUE_LASTLINE", f"the LASTLINE cue of the added pairs is {cue['LASTLINE']:.4f}, outside {BAND}")
        if w.get("report"):
            try:
                import check_k5_cues as CUE
                cue["BOW_LR"] = CUE.bow_cv(cp)
            except Exception as exc:   # noqa: BLE001
                cue["BOW_LR"] = f"n/a ({type(exc).__name__})"
        print("  cues of the added pairs: " + "  ".join(f"{k} {v:.3f}" if isinstance(v, float) else f"{k} {v}" for k, v in cue.items()))
    # ---- stats
    st = (obj.get("stats") or {}).get("k7_added")
    if not isinstance(st, dict) or list(st) != STATS:
        add("STATS", f"stats.k7_added keys are {list(st) if isinstance(st, dict) else st!r}, want {STATS}")
    else:
        drops = sum(st[k] for k in STATS[1:-1])
        if st["kept_pairs"] != npairs or st["candidate_pairs"] - drops != st["kept_pairs"]:
            add("STATS", f"kept_pairs {st['kept_pairs']} vs {npairs} added pairs; candidate {st['candidate_pairs']} - drops {drops} != kept")
    # ---- pins and the untouched M1
    if pins.get(C.T1ITEMS_KEY) != C.sha256_file(items_p):
        add("PIN", f"{C.T1ITEMS_KEY}: sha256 {C.sha256_file(items_p)[:12]} is not the pinned {str(pins.get(C.T1ITEMS_KEY))[:12]}")
    for key, path in ((C.K2_KEY, w["k2"]), (C.FULL_KEY, w["m1_cases"]), (C.DEV_KEY, w["dev"]), (C.TEST_KEY, w["test"])):
        if Path(path).is_file() and pins.get(key) != C.sha256_file(path):
            add("M1_UNCHANGED" if key != C.K2_KEY else "PIN", f"{key} does not hash to its pin in k7_pins.json")
    m1c, e = C.read_json(w["m1_cases"])
    if e:
        add("M1_UNCHANGED", e)
    else:
        rec = (m1c.get("stats") or {}).get("source_sha256") or {}
        for rel in w["releases"]:
            if shas.get(rel) != rec.get(rel):
                add("M1_UNCHANGED", f"releases/{rel}/pairs.jsonl hashes to {str(shas.get(rel))[:12]}, m1_cases.json recorded {str(rec.get(rel))[:12]}")
    rel_dir = Path(w["m1_root"]) / "releases"
    have = sorted(p.name for p in rel_dir.iterdir()) if rel_dir.is_dir() else []
    if have != sorted(w["releases"]):
        add("M1_UNCHANGED", f"releases/ holds {have}, want exactly {sorted(w['releases'])} (T1 output belongs in a NEW directory outside releases/)")
    g = subprocess.run(["git", "status", "--porcelain", "--", "releases"], cwd=str(w["m1_root"]), capture_output=True, text=True)
    if g.returncode == 0 and g.stdout.strip():
        add("M1_UNCHANGED", f"git status of the live-m0 repo shows changes under releases/: {g.stdout.strip()[:100]}")
    return F


# ------------------------------------------------------------------ synthetic world
def build_world(tmp, n_pairs=320, nproj=10, nk2=6, seed=0):
    """a correct world: returns (w, mutable parts). Everything lives under tmp."""
    import random
    rnd = random.Random(seed)
    tmp = Path(tmp)
    m1 = tmp / "live"
    (m1 / "releases").mkdir(parents=True)
    (m1 / "cache/nvd").mkdir(parents=True)
    subprocess.run(["git", "init", "-q"], cwd=str(m1))
    rows_by_rel, held = {}, {"dev": [], "test": [], "vspt": []}
    for r, rel in enumerate(K5.M1_RELEASES):
        rows = []
        for k in range(3):
            tag = f"m{r}x{k}"
            v = K5.gen_func(tag)
            rows.append({"commit": f"{r:02d}{k:02d}" + "ab" * 18, "cve": f"CVE-2026-{r}{k}", "pre_code": v, "post_code": K5.edit_func(v), "repo": f"m1/r{r}"})
            held["dev" if r < 8 else "test"] += [v, K5.edit_func(v)]
        rows_by_rel[rel] = rows
        d = m1 / "releases" / rel
        d.mkdir()
        (d / "pairs.jsonl").write_text("\n".join(json.dumps(x) for x in rows) + "\n", encoding="utf-8", newline="\n")
    for k in range(4):
        held["vspt"] += [K5.gen_func(f"vt{k}"), K5.edit_func(K5.gen_func(f"vt{k}"))]
    sha_rel = {rel: C.sha256_file(m1 / "releases" / rel / "pairs.jsonl") for rel in K5.M1_RELEASES}
    subprocess.run(["git", "add", "-A"], cwd=str(m1))
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "m1"], cwd=str(m1))
    res = tmp / "results"
    res.mkdir()
    for key, name in (("dev", "m1_dev_cases.json"), ("test", "m1_test_cases.json"), ("vspt", "vsp_t_cases.json")):
        C.write_json(res / name, {"cases": [{"id": f"{key}{i}", "code": c, "label": "VULNERABLE" if i % 2 == 0 else "SAFE"} for i, c in enumerate(held[key])]})
    C.write_json(res / "m1_cases.json", {"stats": {"source_sha256": sha_rel}, "cases": []})
    k2 = []
    for i in range(nk2):
        v = K5.gen_func(f"kk{i}")
        for lab, code, rk in (("VULNERABLE", v, 0), ("SAFE", K5.edit_func(v), 1)):
            k2.append({"id": f"vspsft:{i}:{lab[0]}", "code": code, "code_chars": len(code), "toks": 10, "label": lab, "pair": str(i), "project": f"kp{i % 3}",
                       "src_idx": i, "cwe": ["CWE-476"], "rank": rk})
    C.write_json(res / "vsp_sft_k2_items.json", {"items": k2, "note": "k2", "stats": {}})
    added, nvd_rows, per = [], [], 0
    for i in range(n_pairs):
        v = K5.gen_func(f"nv{i}x")
        s = K5.edit_func(v)
        month = 10 + i % 15
        year = 2024 + (month - 1) // 12
        pub = f"{year}-{(month - 1) % 12 + 1:02d}-{1 + i % 27:02d}"
        cve = f"CVE-{year}-{40000 + i}"
        commit = f"{i:05x}" + "cd" * 17 + "01"
        nvd_rows.append({"cve": {"id": cve, "published": pub + "T01:02:03.000"}})
        for lab, code, rk in (("VULNERABLE", v, 0), ("SAFE", s, 1)):
            added.append({"id": f"k7nvd:{cve}:{lab[0]}", "code": code, "code_chars": len(code), "toks": 40, "label": lab, "pair": f"k7p{i}", "project": f"org/proj{i % nproj}",
                          "src_idx": 100000 + i, "cwe": ["CWE-787"], "rank": rk, "source": "k7_nvd", "commit": commit, "cve": cve, "file": f"src/f{i}.c",
                          "published": pub})
    (m1 / "cache/nvd/20241001_20251231_0.json").write_text(json.dumps({"vulnerabilities": nvd_rows}), encoding="utf-8")
    st = {"candidate_pairs": n_pairs + 60, "drop_1_length_or_identical": 10, "drop_2_commit": 5, "drop_3_hash": 5, "drop_4_jaccard": 20, "drop_5_project_cap": 20,
          "kept_pairs": n_pairs}
    obj = {"items": k2 + added, "note": "t1", "stats": {"k7_added": st}}
    C.write_json(res / "vsp_sft_k7t_items.json", obj)
    w = {"items": res / "vsp_sft_k7t_items.json", "void": res / "vsp_sft_k7t_void.json", "k2": res / "vsp_sft_k2_items.json", "pins": tmp / "k7_pins.json",
         "dev": res / "m1_dev_cases.json", "test": res / "m1_test_cases.json", "vspt": res / "vsp_t_cases.json", "m1_cases": res / "m1_cases.json",
         "m1_root": m1, "vulspot": ["fe" * 20, "ed" * 20], "nvd": m1 / "cache/nvd", "releases": list(K5.M1_RELEASES), "report": False}
    repin(w)
    return w


def repin(w):
    pins = {C.T1ITEMS_KEY: C.sha256_file(w["items"]), C.K2_KEY: C.sha256_file(w["k2"]), C.FULL_KEY: C.sha256_file(w["m1_cases"]),
            C.DEV_KEY: C.sha256_file(w["dev"]), C.TEST_KEY: C.sha256_file(w["test"])}
    C.write_json(w["pins"], pins)


def edit_items(w, fn, k2_untouched=True):
    o, _ = C.read_json(w["items"])
    fn(o)
    C.write_json(w["items"], o)
    repin(w)


def selftest():
    bad = []
    tmp = C.tmpdir("k7items_")

    def trial(name, expect, mutate=None, n_pairs=320, nk2=6):
        d = tmp / f"w{len(bad)}_{abs(hash(name)) % 10**7}"
        d.mkdir()
        w = build_world(d, n_pairs=n_pairs, nk2=nk2)
        if mutate:
            mutate(w)
        import io
        import contextlib
        with contextlib.redirect_stdout(io.StringIO()):
            F = check(w)
        codes = {c for c, _ in F}
        ok = (not F) if expect is None else expect in codes
        print(("ok   " if ok else "FAIL ") + f"{name}: {sorted(codes) or 'passes'}", flush=True)
        if not ok:
            bad.append(name)
            for c, m in F[:3]:
                print(f"       {c}: {m}")

    def added_pair(o, i):
        n2 = 12
        return o["items"][n2 + 2 * i], o["items"][n2 + 2 * i + 1]

    def set_field(i, key, val, side="V"):
        def f(w):
            def g(o):
                v, s = added_pair(o, i)
                (v if side == "V" else s)[key] = val
            edit_items(w, g)
        return f

    trial("a correct synthetic world", None)
    trial("mutant: a K2 item edited", "PREFIX", lambda w: edit_items(w, lambda o: o["items"][3].update(code=o["items"][3]["code"] + " ")))
    trial("mutant: two K2 items swapped", "PREFIX", lambda w: edit_items(w, lambda o: o["items"].__setitem__(slice(0, 2), [o["items"][1], o["items"][0]])))
    trial("mutant: a K2 item missing", "PREFIX", lambda w: edit_items(w, lambda o: o["items"].pop(0)))
    trial("mutant: published 2026-02 (outside the window)", "MONTHS", lambda w: edit_items(w, lambda o: [x.update(published="2026-02-03") for x in added_pair(o, 0)]))
    trial("mutant: published 2024-09-30", "MONTHS", lambda w: edit_items(w, lambda o: [x.update(published="2024-09-30") for x in added_pair(o, 1)]))
    trial("mutant: the item date contradicts the NVD cache", "MONTHS", lambda w: edit_items(w, lambda o: [x.update(published="2025-01-02") for x in added_pair(o, 2)]))
    trial("mutant: a CVE that is not in the NVD cache", "MONTHS", lambda w: edit_items(w, lambda o: [x.update(cve="CVE-2025-99999") for x in added_pair(o, 3)]))
    trial("mutant: a V side of 4000 chars", "LENGTH", lambda w: edit_items(w, lambda o: added_pair(o, 4)[0].update(code=added_pair(o, 4)[0]["code"] + "\n" + "y" * 4000)))
    trial("mutant: identical sides", "LENGTH", lambda w: edit_items(w, lambda o: added_pair(o, 5)[1].update(code=added_pair(o, 5)[0]["code"])))
    trial("mutant: fix commit equals an M1 commit", "COMMIT",
          lambda w: edit_items(w, lambda o: [x.update(commit=("0000" + "ab" * 18)) for x in added_pair(o, 6)]))
    trial("mutant: a 7-char prefix of a VulSpot commit", "COMMIT", lambda w: edit_items(w, lambda o: [x.update(commit=("fe" * 20)[:7]) for x in added_pair(o, 7)]))
    for key, name in (("dev", "M1-dev"), ("test", "M1-test"), ("vspt", "VSP-T")):
        def planted(w, key=key):
            o, _ = C.read_json(w[key])
            code = o["cases"][0]["code"]
            edit_items(w, lambda x: added_pair(x, 8)[0].update(code=code, code_chars=len(code)))
        trial(f"mutant: a {name} function planted as V", "HASH", planted)

        def spaced(w, key=key):
            o, _ = C.read_json(w[key])
            code = o["cases"][1]["code"].replace("    ", "      ")
            edit_items(w, lambda x: added_pair(x, 9)[1].update(code=code, code_chars=len(code)))
        trial(f"mutant: a {name} function with other whitespace as S", "HASH", spaced)

        def near(w, key=key):
            o, _ = C.read_json(w[key])
            code = o["cases"][0]["code"].replace("if (", "if  (", 3) + "\n    int extra_one = 1;\n}"
            code = code.rsplit("\n}", 1)[0] + "\n    int extra_one = 1;\n}"
            edit_items(w, lambda x: added_pair(x, 10)[0].update(code=code, code_chars=len(code)))
        trial(f"mutant: a near copy of a {name} function (Jaccard >= 0.5)", "JACCARD", near)

    def camel(w):
        o, _ = C.read_json(w["dev"])
        import re
        base = o["cases"][0]["code"]
        code = K5.TOKEN.sub(lambda m: re.sub(r"_([a-z0-9])", lambda x: x.group(1).upper(), m.group(0)) if m.group(0)[0].isalpha() else m.group(0), base)
        if code == base:
            raise C.FixtureError("the camelCase fixture did not change the held function")
        edit_items(w, lambda x: added_pair(x, 11)[0].update(code=code, code_chars=len(code)))
    trial("mutant: a held-out function with snake_case identifiers rewritten camelCase (identifier-normalised Jaccard only)", "JACCARD", camel)

    def cap41(w):
        def g(o):
            for i in range(41):
                for x in added_pair(o, i):
                    x["project"] = "org/capped"
        edit_items(w, g)
    trial("mutant: 41 pairs of one project", "CAP", cap41, n_pairs=320)

    def cap_spelled(w):
        def g(o):
            for i in range(41):
                for x in added_pair(o, i):
                    x["project"] = ("Org/Capped", " org/capped ", "ORG/CAPPED")[i % 3]
        edit_items(w, g)
    trial("mutant: 41 pairs of one project spelled three ways", "CAP", cap_spelled)

    def longer_last(w):
        def g(o):
            for i in range(320):
                v, s = added_pair(o, i)
                v["code"] = v["code"] + "\nint last_line_marker_xxxxxxxxxxxxxxxxxxxxxxxxxxxx;"
                v["code_chars"] = len(v["code"])
        edit_items(w, g)
    trial("mutant: a long marker line appended to every V side (LASTLINE 1.0)", "CUE_LASTLINE", longer_last)
    trial("mutant: 299 pairs", "COUNT", n_pairs=299)
    trial("mutant: odd item count", "ADJACENT", lambda w: edit_items(w, lambda o: o["items"].pop()))
    trial("mutant: S before V", "ADJACENT", lambda w: edit_items(w, lambda o: o["items"].__setitem__(slice(12, 14), [o["items"][13], o["items"][12]])))
    trial("mutant: a missing 'commit' key", "SCHEMA", lambda w: edit_items(w, lambda o: added_pair(o, 12)[0].pop("commit")))
    trial("mutant: a duplicate item id", "SCHEMA", lambda w: edit_items(w, lambda o: added_pair(o, 13)[0].update(id=added_pair(o, 14)[0]["id"])))
    trial("mutant: a wrong code_chars", "SCHEMA", lambda w: edit_items(w, lambda o: added_pair(o, 15)[0].update(code_chars=5)))
    trial("mutant: an unstripped comment", "STRIP", lambda w: edit_items(w, lambda o: added_pair(o, 16)[0].update(code="/* c */ " + added_pair(o, 16)[0]["code"],
                                                                                                         code_chars=len(added_pair(o, 16)[0]["code"]) + 8)))
    trial("mutant: stats do not add up", "STATS", lambda w: edit_items(w, lambda o: o["stats"]["k7_added"].update(drop_1_length_or_identical=99)))
    trial("mutant: stats block missing", "STATS", lambda w: edit_items(w, lambda o: o["stats"].pop("k7_added")))
    trial("mutant: the items file is not pinned", "PIN", lambda w: C.write_json(w["pins"], {}))
    trial("mutant: the items pin is wrong", "PIN", lambda w: C.write_json(w["pins"], {**C.read_json(w["pins"])[0], C.T1ITEMS_KEY: "0" * 64}))
    trial("mutant: a source pairs.jsonl changed", "M1_UNCHANGED", lambda w: (Path(w["m1_root"]) / "releases/R2026-03/pairs.jsonl").write_text("{}\n"))
    trial("mutant: m1_cases.json changed", "M1_UNCHANGED", lambda w: Path(w["m1_cases"]).write_text(Path(w["m1_cases"]).read_text() + " "))
    trial("mutant: an eleventh release directory", "M1_UNCHANGED", lambda w: (Path(w["m1_root"]) / "releases/R2026-11").mkdir())
    trial("mutant: the K2 items file changed after the build", "PIN", lambda w: Path(w["k2"]).write_text(Path(w["k2"]).read_text() + " "))

    def void_ok(w):
        w["items"].unlink()
        C.write_json(w["void"], {"void": True, "added_pairs": 120})
    trial("the void outcome (no file, void file with 120 pairs) is accepted", None, void_ok)

    def void_both(w):
        C.write_json(w["void"], {"void": True, "added_pairs": 120})
    trial("mutant: an items file AND a void file", "VOID", void_both)

    def void_big(w):
        w["items"].unlink()
        C.write_json(w["void"], {"void": True, "added_pairs": 400})
    trial("mutant: a void file claiming 400 pairs", "FILE", void_big)
    trial("mutant: no file and no void file", "FILE", lambda w: w["items"].unlink())
    shutil.rmtree(tmp, ignore_errors=True)
    print("check_k7_items selftest " + ("PASS" if not bad else f"FAIL {bad}"))
    return 0 if not bad else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--no-cues", action="store_true", help="skip the BOW_LR report (the LASTLINE band is always checked)")
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    w = real_world()
    w["report"] = not a.no_cues
    return C.report("check_k7_items", check(w))


if __name__ == "__main__":
    sys.exit(main())
