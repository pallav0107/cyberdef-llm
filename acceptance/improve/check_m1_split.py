#!/usr/bin/env python3
"""Acceptance checker for results/m1_dev_cases.json and results/m1_test_cases.json (round 6: the M1 dev / test split).

Usage:
  .venv/bin/python acceptance/improve/check_m1_split.py [--root DIR]    exit 0 only if the built files meet the spec
  .venv/bin/python acceptance/improve/check_m1_split.py --selftest      synthetic world + mutants (must pass now)

THE SPEC (scripts/imp_build_m1_split.py, no args), re-derived here from results/m1_cases.json + the three train items files:
  A pair (the two cases sharing "pair") is DROPPED if either case has a norm_hash (whitespace-normalised sha256, raw code or
  strip_comments(code)) equal to the norm_hash of any item code in results/vsp_sft_items.json, vsp_sft_k2_items.json,
  vsp_sft_k4b_items.json, or a max Jaccard >= 0.5 (raw token sets or identifier-normalised, as imp_build_vsp_k5.max_jaccards) against
  those item codes. Kept pairs with case "source" R2026-01..08 -> results/m1_dev_cases.json, R2026-09..10 -> results/m1_test_cases.json.
  Case dicts are copied UNCHANGED from m1_cases.json (same keys and key order), in the same order. Top level {"split","note","seed",
  "salt","stats","cases"}; stats carry the per-month pair counts (a dict keyed by release), the dropped pair ids (a list of the "pair"
  values, either all nine or the file's own) and the sha256 of m1_cases.json and of each train file (as text anywhere in stats).
  Both outputs and results/vsp_sft_items.json are untracked and listed in .gitignore. acceptance/improve/k6_pins.json holds the sha256
  of the three train files and of both outputs; m1_cases.json's sha256 must equal its entry in k5_pins.json. Dev and test pair sets are
  disjoint; every kept pair has exactly one VULNERABLE and one SAFE case.
  Measured expectation on the real data (reported as EXPECT): 9 pairs dropped (2 in 01..08, 7 in 09..10, none by hash); dev 156 pairs /
  312 cases; test 239 pairs / 478 cases.
Codes: FILE STRUCT PIN_INPUT PIN STATS DERIVE_DEV DERIVE_TEST COUNTS MONTHS DISJOINT PAIRBAL GITIGNORE EXPECT.
"""
from __future__ import annotations

import argparse
import copy
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import k5_common as K5  # noqa: E402
import k6_common as K  # noqa: E402

TOP = ("split", "note", "seed", "salt", "stats", "cases")
OUT_KEYS = (K.DEV_KEY, K.TEST_KEY)
IGNORED = list(OUT_KEYS) + ["results/vsp_sft_items.json"]
K5_PINS = "acceptance/improve/k5_pins.json"
M1_KEY = "results/m1_cases.json"


class Failures:
    def __init__(self):
        self.rows = []

    def add(self, code, msg):
        self.rows.append((code, " ".join(str(msg).split())[:300]))

    def codes(self):
        return {c for c, _ in self.rows}


def world(root, expect=None):
    root = Path(root)
    return {"root": root, "m1": root / M1_KEY, "train": {k: root / k for k in K.TRAIN_KEYS}, "dev": root / K.DEV_KEY, "test": root / K.TEST_KEY,
            "k6pins": root / K.PINS_REL, "k5pins": root / K5_PINS, "expect": expect}


# ------------------------------------------------------------------ the independent derivation
def derive(w):
    """-> dict(cases, pairs {pair: [cases]}, dropped {pair: reason}, kept_dev, kept_test, dev_cases, test_cases) or (None, error)."""
    obj, err = K.read_json(w["m1"])
    if err:
        return None, err
    cases = obj["cases"]
    train = []
    for key, p in w["train"].items():
        o, e = K.read_json(p)
        if e:
            return None, e
        train += [it["code"] for it in o["items"]]
    hs = K5.hash_set(train)
    pairs = {}
    for c in cases:
        pairs.setdefault(c["pair"], []).append(c)
    codes = [c["code"] for c in cases]
    jac = dict(zip((c["id"] for c in cases), K5.max_jaccards(codes, train)))
    dropped = {}
    for pid, cs in pairs.items():
        by_hash = any(K5.norm_hash(c["code"]) in hs or K5.norm_hash(K5.strip_comments(c["code"])) in hs for c in cs)
        if by_hash:
            dropped[pid] = "hash"
        elif any(jac[c["id"]] >= K5.JACCARD_MAX for c in cs):
            dropped[pid] = "jaccard"
    kept = [c for c in cases if c["pair"] not in dropped]
    dev = [c for c in kept if c["source"] in K.DEV_MONTHS]
    test = [c for c in kept if c["source"] in K.TEST_MONTHS]
    return {"cases": cases, "pairs": pairs, "dropped": dropped, "dev_cases": dev, "test_cases": test,
            "dev_pairs": list(dict.fromkeys(c["pair"] for c in dev)), "test_pairs": list(dict.fromkeys(c["pair"] for c in test))}, None


def keyorder(c):
    return json.dumps(c, sort_keys=False)


def first_diff(want, got):
    wi, gi = [c["id"] for c in want], [c["id"] for c in got]
    miss, extra = [i for i in wi if i not in set(gi)], [i for i in gi if i not in set(wi)]
    if miss or extra:
        return f"{len(want)} cases expected, {len(got)} found; missing {miss[:3]}, unexpected {extra[:3]}"
    for i, (a, b) in enumerate(zip(want, got)):
        if keyorder(a) != keyorder(b):
            return f"case {i} ({a['id']}) differs from m1_cases.json (values or key order)"
    return "identical"


def run(w):
    F = Failures()
    need = [w["m1"], w["dev"], w["test"], w["k6pins"], w["k5pins"], *w["train"].values()]
    for p in need:
        if not Path(p).is_file():
            F.add("FILE", f"{p} does not exist" + (" (not built yet)" if p in (w["dev"], w["test"], w["k6pins"]) else ""))
    if F.rows:
        return F
    d, err = derive(w)
    if err:
        F.add("FILE", err)
        return F
    outs = {}
    for name in ("dev", "test"):
        o, e = K.read_json(w[name])
        if e or not isinstance(o, dict):
            F.add("FILE", e or f"{w[name]} is not a JSON object")
            continue
        outs[name] = o
        miss = [k for k in TOP if k not in o]
        if miss or list(o) != list(TOP) and set(o) != set(TOP):
            F.add("STRUCT", f"{name}: top-level keys {list(o)} (want {list(TOP)})")
        if not isinstance(o.get("cases"), list):
            F.add("STRUCT", f"{name}: cases is not a list")
            outs.pop(name)
    # --- pins
    k5 = K.read_json(w["k5pins"])[0] or {}
    m1sha = K.sha256_file(w["m1"])
    if k5.get(M1_KEY) != m1sha:
        F.add("PIN_INPUT", f"m1_cases.json sha256 {m1sha[:12]} is not its entry in k5_pins.json ({str(k5.get(M1_KEY))[:12]})")
    pins = K.read_json(w["k6pins"])[0]
    if not isinstance(pins, dict):
        F.add("PIN", f"{w['k6pins']} is not a JSON object")
        pins = {}
    for key, p in list(w["train"].items()) + [(K.DEV_KEY, w["dev"]), (K.TEST_KEY, w["test"])]:
        if pins.get(key) != K.sha256_file(p):
            F.add("PIN", f"k6_pins.json {key}: {str(pins.get(key))[:12]!r} is not the sha256 of the file ({K.sha256_file(p)[:12]})")
    # --- derivation
    for name, code, want, wp in (("dev", "DERIVE_DEV", d["dev_cases"], d["dev_pairs"]), ("test", "DERIVE_TEST", d["test_cases"], d["test_pairs"])):
        if name not in outs:
            continue
        got = outs[name]["cases"]
        diff = first_diff(want, got)
        if diff != "identical":
            F.add(code, f"{name}: {diff}")
        gp = list(dict.fromkeys(c.get("pair") for c in got))
        if len(gp) != len(wp) or len(got) != len(want):
            F.add("COUNTS", f"{name}: {len(gp)} pairs / {len(got)} cases, derived {len(wp)} / {len(want)}")
    # --- months, disjointness, balance
    for name, months in (("dev", K.DEV_MONTHS), ("test", K.TEST_MONTHS)):
        if name not in outs:
            continue
        bad = {c.get("source") for c in outs[name]["cases"] if c.get("source") not in months}
        if bad:
            F.add("MONTHS", f"{name} holds cases from {sorted(map(str, bad))} (want only {months[0]}..{months[-1]})")
        pc = {}
        for c in outs[name]["cases"]:
            pc.setdefault(c.get("pair"), []).append(c.get("label"))
        badp = [p for p, labs in pc.items() if sorted(map(str, labs)) != ["SAFE", "VULNERABLE"]]
        if badp:
            F.add("PAIRBAL", f"{name}: pairs without exactly one VULNERABLE and one SAFE case: {badp[:3]}")
    if len(outs) == 2:
        sp = {c["pair"] for c in outs["dev"]["cases"]} & {c["pair"] for c in outs["test"]["cases"]}
        si = {c["id"] for c in outs["dev"]["cases"]} & {c["id"] for c in outs["test"]["cases"]}
        if sp or si:
            F.add("DISJOINT", f"dev and test share pairs {sorted(sp)[:3]} / cases {sorted(si)[:3]}")
    # --- stats
    for name, months in (("dev", K.DEV_MONTHS), ("test", K.TEST_MONTHS)):
        if name not in outs:
            continue
        st = outs[name].get("stats")
        text = json.dumps(st)
        for label, sha in [("m1_cases.json", m1sha)] + [(k, K.sha256_file(p)) for k, p in w["train"].items()]:
            if sha not in text:
                F.add("STATS", f"{name}: stats do not record the sha256 of {label}")
        want_pm = {m: len({c["pair"] for c in d[name + "_cases"] if c["source"] == m}) for m in months}
        dicts, lists = [], []

        def walk(x):
            if isinstance(x, dict):
                dicts.append(x)
                for v in x.values():
                    walk(v)
            elif isinstance(x, list):
                lists.append(x)
                for v in x:
                    walk(v)
        walk(st)
        if not any(all(dd.get(m) == n for m, n in want_pm.items()) for dd in dicts):
            F.add("STATS", f"{name}: no per-month pair count dict equal to {want_pm} in stats")
        all_drop = set(d["dropped"])
        own = {p for p in all_drop if d["pairs"][p][0]["source"] in months}
        if not any(set(map(str, ll)) in (all_drop, own) for ll in lists if ll):
            F.add("STATS", f"{name}: no list of dropped pair ids equal to {sorted(all_drop)} (or {sorted(own)}) in stats")
    # --- git
    root = w["root"]
    for rel in IGNORED:
        if subprocess.run(["git", "check-ignore", "-q", rel], cwd=root).returncode != 0:
            F.add("GITIGNORE", f"{rel} is not ignored by .gitignore")
        if subprocess.run(["git", "ls-files", "--error-unmatch", rel], cwd=root, capture_output=True).returncode == 0:
            F.add("GITIGNORE", f"{rel} is tracked by git (must be untracked)")
    # --- the measured expectation on the real data
    ex = w.get("expect")
    if ex:
        by_hash = [p for p, r in d["dropped"].items() if r == "hash"]
        d_dev = sum(1 for p in d["dropped"] if d["pairs"][p][0]["source"] in K.DEV_MONTHS)
        d_test = len(d["dropped"]) - d_dev
        got = {"dropped": len(d["dropped"]), "dropped_dev": d_dev, "dropped_test": d_test, "by_hash": len(by_hash),
               "dev_pairs": len(d["dev_pairs"]), "dev_cases": len(d["dev_cases"]), "test_pairs": len(d["test_pairs"]), "test_cases": len(d["test_cases"])}
        for k, v in ex.items():
            if got[k] != v:
                F.add("EXPECT", f"{k} is {got[k]}, the measured expectation is {v}")
    return F


# ------------------------------------------------------------------ synthetic world
def near_miss(train_code, other_tag):
    """a function whose token Jaccard with train_code is in [0.52, 0.75): the first k lines of train_code, the rest from another tag."""
    lines = train_code.split("\n")
    other = K5.gen_func(other_tag).split("\n")
    for k in range(len(lines) - 2, 3, -1):
        cand = "\n".join(lines[:k] + other[k:len(other) - 2] + lines[-2:])
        j = K5.max_jaccards([cand], [train_code])[0]
        if 0.52 <= j < 0.75:
            return cand
    raise K.FixtureError("no near-miss function with Jaccard in [0.52, 0.75)")


def item(i, code, tag):
    return {"id": f"{tag}:{i}", "code": code, "code_chars": len(code), "toks": 0, "label": "VULNERABLE" if i % 2 == 0 else "SAFE", "pair": f"{tag}p{i // 2}",
            "project": "synthetic", "src_idx": i, "cwe": [], "rank": i}


def make_case(pid, month, lab, code, i):
    return {"id": f"m1:{month}:{i}:{lab[0]}", "code": code, "code_chars": len(code), "lines": code.count("\n") + 1, "label": lab, "pair": pid,
            "project": f"proj{i % 5}", "cwe": ["CWE-476"], "truncated": False, "source": month}


def build_world(root):
    root = Path(root)
    K.init_repo(root)
    K.put(root / ".gitignore", "\n".join(IGNORED) + "\n")
    # train items
    files = {k: [] for k in K.TRAIN_KEYS}
    n = 0
    for fi, key in enumerate(K.TRAIN_KEYS):
        for j in range(6):
            files[key].append(item(n, K5.gen_func(f"trn{fi}x{j}"), f"t{fi}"))
            n += 1
    tA, tB, tC, tE = (K5.gen_func(f"plantA{i}") for i in range(4))
    tD = K5.gen_func("plantD", camel=True)
    tM = K5.gen_func("plantM")
    for code, key in ((tA, K.TRAIN_KEYS[0]), (tB, K.TRAIN_KEYS[1]), (tC, K.TRAIN_KEYS[2]), (tD, K.TRAIN_KEYS[0]), (tE, K.TRAIN_KEYS[1]), (tM, K.TRAIN_KEYS[2])):
        files[key].append(item(n, code, "plant"))
        n += 1
    planted = {  # name: (month, V code, S code, reason)
        "hash_dev": ("R2026-02", tA, None, "hash"), "strip_test": ("R2026-09", tB + "\n/* trailing comment */", None, "hash"),
        "jac_dev": ("R2026-05", K5.edit_func(tC), None, "jaccard"), "camel_test": ("R2026-10", K5.camel_to_snake(tD), None, "jaccard"),
        "sside_test": ("R2026-09", None, tE, "hash"), "mid_dev": ("R2026-07", near_miss(tM, "other"), None, "jaccard")}
    cases, pid, plan = [], 0, {}
    order = []
    for m in K.MONTHS:
        for r in range(3):
            order.append((m, None))
    for name, v in planted.items():
        order.append((v[0], name))
    order.sort(key=lambda t: t[0])
    for m, name in order:
        pair = f"m1p{pid}"
        if name:
            _, vc, sc, _r = planted[name]
            vc = vc if vc is not None else K5.gen_func(f"cleanv{pid}")
            sc = sc if sc is not None else K5.edit_func(vc)
            plan[pair] = name
        else:
            vc = K5.gen_func(f"clean{pid}")
            sc = K5.edit_func(vc)
        cases += [make_case(pair, m, "VULNERABLE", vc, pid), make_case(pair, m, "SAFE", sc, pid)]
        pid += 1
    for key, items in files.items():
        K.write_json(root / key, {"items": items, "note": "synthetic", "stats": {}})
    obj = {"split": "m1", "note": "synthetic", "seed": 0, "salt": "x", "stats": {"cases": len(cases)}, "cases": cases}
    K.write_json(root / M1_KEY, obj)
    K.write_json(root / K5_PINS, {M1_KEY: K.sha256_file(root / M1_KEY)})
    w = world(root)
    d, err = derive(w)
    if err:
        raise K.FixtureError(err)
    want = {p: planted[nm][3] for p, nm in plan.items()}
    if d["dropped"] != want:
        raise K.FixtureError(f"the derivation drops {d['dropped']}, the planted pairs are {want}")
    w["plan"], w["planted"] = plan, planted
    return w, d


def write_outputs(w, d, dev=None, test=None, pins=True, stats_fn=None, ignore=True):
    root = w["root"]
    shas = {k: K.sha256_file(p) for k, p in w["train"].items()}
    m1sha = K.sha256_file(w["m1"])
    all_drop = sorted(d["dropped"])
    pm = {}
    for name, months, cs in (("dev", K.DEV_MONTHS, dev if dev is not None else d["dev_cases"]),
                             ("test", K.TEST_MONTHS, test if test is not None else d["test_cases"])):
        pm[name] = {m: len({c["pair"] for c in cs if c["source"] == m}) for m in months}
    for name, cs in (("dev", dev if dev is not None else d["dev_cases"]), ("test", test if test is not None else d["test_cases"])):
        stats = {"m1_cases_sha256": m1sha, "train_sha256": shas, "pairs_per_month": pm[name], "dropped_pairs": all_drop,
                 "kept_pairs": len({c["pair"] for c in cs})}
        if stats_fn:
            stats = stats_fn(name, stats)
        K.write_json(w[name], {"split": f"m1_{name}", "note": "synthetic", "seed": 0, "salt": "x", "stats": stats, "cases": cs})
    if pins:
        K.write_json(w["k6pins"], {**shas, K.DEV_KEY: K.sha256_file(w["dev"]), K.TEST_KEY: K.sha256_file(w["test"])})


def selftest():
    bad = []
    tmp = K.tmpdir("m1split_")
    try:
        w, d = build_world(tmp / "root")
        write_outputs(w, d)
        K.git(w["root"], "add", ".gitignore")
        K.git(w["root"], "commit", "-q", "-m", "base")
        good = {"dev": copy.deepcopy(d["dev_cases"]), "test": copy.deepcopy(d["test_cases"])}
        by_name = {nm: p for p, nm in w["plan"].items()}

        def pair_cases(pid):
            return copy.deepcopy(d["pairs"][pid])

        def insert_sorted(cs, extra):
            ids = {c["id"]: i for i, c in enumerate(d["cases"])}
            return sorted(cs + extra, key=lambda c: ids[c["id"]])

        def m_keep(name):   # a planted pair kept in its file
            def f():
                pid, src = by_name[name], w["planted"][name][0]
                key = "dev" if src in K.DEV_MONTHS else "test"
                write_outputs(w, d, **{key: insert_sorted(good[key], pair_cases(pid))})
            return f

        def m_drop_clean():
            pid = d["dev_pairs"][3]
            write_outputs(w, d, dev=[c for c in good["dev"] if c["pair"] != pid])

        def m_swap_file():   # a test pair sits in the dev file
            pid = d["test_pairs"][0]
            write_outputs(w, d, dev=insert_sorted(good["dev"], pair_cases(pid)), test=[c for c in good["test"] if c["pair"] != pid])

        def m_reorder():
            cs = copy.deepcopy(good["dev"])
            cs[0], cs[2] = cs[2], cs[0]
            write_outputs(w, d, dev=cs)

        def m_edit_case():
            cs = copy.deepcopy(good["test"])
            cs[1]["code_chars"] += 1
            write_outputs(w, d, test=cs)

        def m_keyorder():
            cs = copy.deepcopy(good["test"])
            cs[0] = dict(reversed(list(cs[0].items())))
            write_outputs(w, d, test=cs)

        def m_unbalanced():
            cs = copy.deepcopy(good["dev"])
            cs.pop()
            write_outputs(w, d, dev=cs)

        def m_shared_pair():
            pid = d["test_pairs"][1]
            write_outputs(w, d, dev=insert_sorted(good["dev"], pair_cases(pid)))

        def m_pin():
            write_outputs(w, d)
            p = json.loads(w["k6pins"].read_text())
            p[K.DEV_KEY] = "0" * 64
            K.write_json(w["k6pins"], p)

        def m_pin_missing():
            write_outputs(w, d)
            p = json.loads(w["k6pins"].read_text())
            p.pop(K.TRAIN_KEYS[1])
            K.write_json(w["k6pins"], p)

        def m_pin_input():
            write_outputs(w, d)
            K.write_json(w["k5pins"], {M1_KEY: "1" * 64})

        def m_stats(fn):
            return lambda: write_outputs(w, d, stats_fn=fn)

        def stats_no_sha(name, st):
            st = copy.deepcopy(st)
            st["train_sha256"].pop(K.TRAIN_KEYS[0])
            return st

        def stats_no_drop(name, st):
            st = copy.deepcopy(st)
            st["dropped_pairs"] = st["dropped_pairs"][:-1]
            return st

        def stats_month(name, st):
            st = copy.deepcopy(st)
            k = next(iter(st["pairs_per_month"]))
            st["pairs_per_month"][k] += 1
            return st

        def m_missing_file():
            write_outputs(w, d)
            w["dev"].unlink()

        def m_struct():
            write_outputs(w, d)
            o = json.loads(w["test"].read_text())
            o.pop("salt")
            K.write_json(w["test"], o)

        def m_gitignore():
            write_outputs(w, d)
            K.put(w["root"] / ".gitignore", "results/m1_dev_cases.json\nresults/vsp_sft_items.json\n")

        def m_tracked():
            write_outputs(w, d)
            K.git(w["root"], "add", "-f", K.TEST_KEY)

        def m_month():   # a test pair labelled as dev months: its cases claim R2026-03 while the id/pair stay
            cs = copy.deepcopy(good["test"])
            cs[0]["source"] = "R2026-03"
            cs[1]["source"] = "R2026-03"
            write_outputs(w, d, test=cs)
        muts = [("planted hash-equal pair (V == a train item) kept in dev", "DERIVE_DEV", m_keep("hash_dev")),
                ("planted comment-stripped-hash pair kept in test", "DERIVE_TEST", m_keep("strip_test")),
                ("planted Jaccard >= 0.9 pair kept in dev", "DERIVE_DEV", m_keep("jac_dev")),
                ("planted identifier-normalised-only Jaccard pair kept in test", "DERIVE_TEST", m_keep("camel_test")),
                ("planted pair whose SAFE side equals a train item kept in test", "DERIVE_TEST", m_keep("sside_test")),
                ("planted Jaccard 0.5-0.75 pair kept in dev (threshold too high)", "DERIVE_DEV", m_keep("mid_dev")),
                ("a clean dev pair dropped", "DERIVE_DEV", m_drop_clean),
                ("a test pair written to the dev file", "DERIVE_DEV", m_swap_file),
                ("two dev cases reordered", "DERIVE_DEV", m_reorder),
                ("one case field edited", "DERIVE_TEST", m_edit_case),
                ("one case's key order changed", "DERIVE_TEST", m_keyorder),
                ("a pair left with one case", "PAIRBAL", m_unbalanced),
                ("a test pair also in dev", "DISJOINT", m_shared_pair),
                ("a case labelled with a dev month in the test file", "MONTHS", m_month),
                ("k6 pin of the dev file wrong", "PIN", m_pin),
                ("k6 pin of a train file missing", "PIN", m_pin_missing),
                ("m1_cases.json not matching k5_pins.json", "PIN_INPUT", m_pin_input),
                ("stats without a train file sha256", "STATS", m_stats(stats_no_sha)),
                ("stats without all dropped pair ids", "STATS", m_stats(stats_no_drop)),
                ("stats per-month count wrong", "STATS", m_stats(stats_month)),
                ("dev file missing", "FILE", m_missing_file),
                ("top-level key salt missing", "STRUCT", m_struct),
                ("an output not in .gitignore", "GITIGNORE", m_gitignore),
                ("an output tracked by git", "GITIGNORE", m_tracked)]

        def reset():
            K.git(w["root"], "rm", "-q", "--cached", "-f", K.TEST_KEY)
            K.put(w["root"] / ".gitignore", "\n".join(IGNORED) + "\n")
            write_outputs(w, d)
            K.write_json(w["k5pins"], {M1_KEY: K.sha256_file(w["m1"])})

        def trial(name, want, fn):
            if fn:
                fn()
            F = run(w)
            codes = F.codes()
            ok = (not F.rows) if want is None else want in codes
            print(("ok   " if ok else "FAIL ") + f"{name}: {sorted(codes) or 'clean'}", flush=True)
            if want is None:
                for c, m in F.rows[:5]:
                    print(f"       {c}: {m}")
            if not ok:
                bad.append(name)
            reset()
        trial("the correct split (9 planted pairs dropped by hash / stripped hash / Jaccard / normalised Jaccard)", None, None)
        for name, want, fn in muts:
            trial("mutant: " + name, want, fn)
        # real-data expectation numbers: a world whose counts differ from them is flagged
        w["expect"] = {"dropped": 9, "dev_pairs": 156}
        trial("the synthetic split against the real-data expectation numbers", "EXPECT", None)
        w["expect"] = None
        ok = run(world(tmp / "nowhere")).codes() == {"FILE"}
        print(("ok   " if ok else "FAIL ") + "missing build: FILE", flush=True)
        if not ok:
            bad.append("missing build")
    finally:
        K.rm(tmp)
    print("check_m1_split selftest " + ("PASS" if not bad else f"FAIL {bad}"))
    return 0 if not bad else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", default=str(K.ROOT))
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    w = world(a.root, expect={"dropped": 9, "dropped_dev": 2, "dropped_test": 7, "by_hash": 0, "dev_pairs": 156, "dev_cases": 312,
                              "test_pairs": 239, "test_cases": 478})
    F = run(w)
    for c, m in F.rows:
        print(f"FAIL {c} - {m}")
    print("RESULT: " + ("FAIL" if F.rows else "PASS") + f" ({len(F.rows)} failures)")
    return 1 if F.rows else 0


if __name__ == "__main__":
    sys.exit(main())
