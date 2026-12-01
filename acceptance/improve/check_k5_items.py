#!/usr/bin/env python3
"""Acceptance checker for the K5d training item files (round 5).

Usage:
  .venv/bin/python acceptance/improve/check_k5_items.py            check the three files (exit 0 only if everything holds)
  .venv/bin/python acceptance/improve/check_k5_items.py --selftest build a synthetic world and prove the checker catches 12 mutants
  .venv/bin/python acceptance/improve/check_k5_items.py --derive   print the independently recomputed drop counts (builder aid)

Files (untracked, sha pinned in acceptance/improve/k5_pins.json): results/vsp_pilot_k5d_items.json = K4b pilot items +
external, results/vsp_pilot_k5d_d3_items.json = K4b d3 items + external, results/vsp_sft_k5d_items.json = K4b final + external.
The contract (item shape, repo identity, drop-rule definitions, stats block, pins) is in acceptance/improve/k5_common.py.

Failure codes, one line each: FILE ALIAS PIN K4B_IDENTITY SCHEMA SOURCE_WHITELIST SOURCE_ROW SOURCE_TEXT SOURCE_PAIR
SOURCE_PROJECT ADJACENT LENGTH DOMAIN SITE SURVIVOR STATS KEPT_PER_PROJECT PROJECT_CAP OVERLAP_REPO OVERLAP_COMMIT OVERLAP_HASH
OVERLAP_JACCARD CONSISTENT HELD INTERNAL.
VSP-T cases are read by this CODE for overlap only; no VSP-T result or per_case score file is ever opened.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import traceback
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import k5_common as K  # noqa: E402

REQUIRED = ("id", "code", "code_chars", "toks", "label", "pair", "project", "src_idx", "target", "source")


class Failures:
    def __init__(self):
        self.rows = []

    def add(self, code, msg):
        self.rows.append((code, " ".join(str(msg).split())[:300]))

    def codes(self):
        return {c for c, _ in self.rows}


def git_checks(w, kind, F):
    g = w.get("git")
    if not g:
        return
    rel = f"results/{Path(w['k5'][kind]).name}"
    ign = subprocess.run(["git", "check-ignore", "-q", rel], cwd=g).returncode
    tracked = subprocess.run(["git", "ls-files", "--error-unmatch", rel], cwd=g, capture_output=True).returncode == 0
    if ign != 0 or tracked:
        F.add("PIN", f"{rel} must be untracked and gitignored (check-ignore rc {ign}, tracked {tracked})")


def check_pin(w, kind, F):
    pins, err = K.read_json(w["pins"])
    rel = f"results/{Path(w['k5'][kind]).name}"
    if err:
        F.add("PIN", f"pin file unreadable: {err}")
    elif pins.get(rel) != K.sha256_file(w["k5"][kind]):
        F.add("PIN", f"{rel}: sha256 {K.sha256_file(w['k5'][kind])[:12]} is not the pinned {str(pins.get(rel))[:12]}")


def site_ok(pair_items):
    from check_site_targets import parse_target, site_candidates
    bad = []
    v, s = pair_items
    for side, it in (("V", v), ("S", s)):
        head, site, n = parse_target(it)
        cands = site_candidates(v["code"], s["code"], side)
        if n != 2 or head != "VERDICT: " + it["label"] or site is None or not (site in cands or site.strip() in {c.strip() for c in cands}):
            bad.append(f"{it['id']}: head {head!r} lines {n}")
    return bad


def check_file(w, kind, held, D, alias, F, ext_ids):
    path = w["k5"][kind]
    obj, err = K.read_json(path)
    if err:
        F.add("FILE", err)
        return
    items, stats = obj.get("items"), obj.get("stats")
    k4, err = K.read_json(w["k4b"][kind])
    if err or not isinstance(items, list) or not isinstance(k4, dict):
        F.add("FILE", err or f"{kind}: no items list")
        return
    k4 = k4["items"]
    n = len(k4)
    # --- K4b items byte for byte, first, in order
    same = len(items) > n and all(json.dumps(a, ensure_ascii=False) == json.dumps(b, ensure_ascii=False)
                                  for a, b in zip(items[:n], k4))
    if not same:
        first = next((i for i, (a, b) in enumerate(zip(items, k4)) if json.dumps(a, ensure_ascii=False) != json.dumps(b, ensure_ascii=False)), None)
        F.add("K4B_IDENTITY", f"{kind}: the first {n} items are not the K4b items byte for byte (first difference at item {first}; "
                              f"file has {len(items)} items)")
    k4ids = {it["id"] for it in k4}
    k4pairs = {it["pair"] for it in k4}
    ext = [it for it in items if isinstance(it, dict) and it.get("id") not in k4ids] if not same else items[n:]
    ext_ids[kind] = [it.get("id") for it in ext]
    if not ext:
        F.add("SCHEMA", f"{kind}: no external items")
        return
    ids = [it.get("id") for it in items if isinstance(it, dict)]
    if len(ids) != len(set(ids)):
        F.add("SCHEMA", f"{kind}: duplicate item ids")
    bad = [it.get("id") for it in ext if not all(k in it for k in REQUIRED)
           or it.get("label") not in ("VULNERABLE", "SAFE") or not isinstance(it.get("code"), str)
           or it.get("code_chars") != len(it["code"]) or not isinstance(it.get("toks"), int) or not it["toks"] > 0]
    if bad:
        F.add("SCHEMA", f"{kind}: {len(bad)} external items lack a required field or have a wrong code_chars/toks/label {bad[:3]}")
        return
    wl = [it["id"] for it in ext if it["source"] not in K.SOURCE_WHITELIST]
    if wl:
        F.add("SOURCE_WHITELIST", f"{kind}: {len(wl)} external items have a source outside {sorted(K.SOURCE_WHITELIST)} {wl[:3]}")
    # --- pair structure
    pairs = []
    if len(ext) % 2:
        F.add("ADJACENT", f"{kind}: odd number of external items")
    for i in range(0, len(ext) - 1, 2):
        v, s = ext[i], ext[i + 1]
        if not (v["label"] == "VULNERABLE" and s["label"] == "SAFE" and v["pair"] == s["pair"]):
            F.add("ADJACENT", f"{kind}: items {i},{i + 1} ({v['id']}, {s['id']}) are not an adjacent V,S pair with one pair id")
            continue
        pairs.append((v, s))
    pid = Counter(v["pair"] for v, _ in pairs)
    dup = [p for p, c in pid.items() if c > 1 or p in k4pairs]
    if dup:
        F.add("ADJACENT", f"{kind}: pair ids repeated or colliding with a K4b pair {dup[:3]}")
    # --- provenance against PrimeVul, by src_idx
    rows, ppairs = D["rows"], {p for p in D["pairs"]}
    by_idx = {}
    for i, r in enumerate(rows):
        by_idx.setdefault(r["idx"], []).append(i)
    surv = {(p["vi"], p["si"]) for p in D["survivors"]}
    kept_keys, per_project = [], Counter()
    for v, s in pairs:
        vi = next((i for i in by_idx.get(str(v["src_idx"]), []) if rows[i]["target"] == 1), None)
        si = next((i for i in by_idx.get(str(s["src_idx"]), []) if rows[i]["target"] == 0), None)
        if vi is None or si is None:
            F.add("SOURCE_ROW", f"{kind}: {v['id']} src_idx {v['src_idx']} / {s['src_idx']} is not a PrimeVul target-1 / target-0 row")
            continue
        for it, ri in ((v, vi), (s, si)):
            if it["code"] != K.strip_comments(rows[ri]["func"]):
                F.add("SOURCE_TEXT", f"{kind}: {it['id']} code is not imp_build_vsp.strip_comments of PrimeVul row {rows[ri]['idx']}")
        if (vi, si) not in ppairs:
            F.add("SOURCE_PAIR", f"{kind}: {v['id']}: rows {rows[vi]['idx']} and {rows[si]['idx']} are not a PrimeVul pair")
        if v["project"] != K.item_project(rows[vi]) or s["project"] != v["project"]:
            F.add("SOURCE_PROJECT", f"{kind}: {v['id']} project {v['project']!r} is not {K.item_project(rows[vi])!r}")
        if v["project"] == "linux" or s["project"] == "linux":
            F.add("DOMAIN", f"{kind}: {v['id']} project 'linux' would put an external pair in the linux sampler domain")
        if len(v["code"]) >= K.LEN_MAX or len(s["code"]) >= K.LEN_MAX or v["code"] == s["code"]:
            F.add("LENGTH", f"{kind}: {v['id']} has a side >= {K.LEN_MAX} chars or identical sides")
        bad = site_ok((v, s))
        if bad:
            F.add("SITE", f"{kind}: {v['id']} target breaks the VERDICT/SITE difflib rule {bad[:2]}")
        if (vi, si) not in surv:
            F.add("SURVIVOR", f"{kind}: {v['id']} is not a survivor of drop rules 1-5 (recomputed)")
        kept_keys.append((vi, si))
        per_project[rows[vi]["project"]] += 1
    # --- overlap, from the items' own code and the PrimeVul rows' repo / commit
    hp = held.project_idents(alias)
    cm = held.commits()
    hs = held.hash_sets()
    for (v, s), (vi, si) in zip(pairs, kept_keys) if len(pairs) == len(kept_keys) else []:
        keys = K.external_keys(rows[vi], alias) | K.external_keys(rows[si], alias)
        if keys & hp:
            F.add("OVERLAP_REPO", f"{kind}: {v['id']} repo identity {sorted(keys & hp)} is a held-out / fork project")
        for name, c in cm.items():
            if any(c.hit(rows[x]["commit"]) for x in (vi, si)):
                F.add("OVERLAP_COMMIT", f"{kind}: {v['id']} commit is in {name}")
    for it in ext:
        h = K.norm_hash(it["code"])
        names = [n_ for n_, hs_ in hs.items() if h in hs_]
        if names:
            F.add("OVERLAP_HASH", f"{kind}: {it['id']} code hash equals a function of {names}")
    groups = dict(held.case_codes())
    groups["M1"] = held.m1_codes()
    codes = [it["code"] for it in ext]
    for name, refs in groups.items():
        sc = K.max_jaccards(codes, refs)
        hit = [ext[i]["id"] for i, x in enumerate(sc) if x >= K.JACCARD_MAX]
        if hit:
            F.add("OVERLAP_JACCARD", f"{kind}: {len(hit)} items have raw or identifier-normalised Jaccard >= {K.JACCARD_MAX} to a {name} function {hit[:3]}")
    # --- cap and counts
    cap = w["cap"]
    over = {p: c for p, c in per_project.items() if c > cap}
    if over:
        F.add("PROJECT_CAP", f"{kind}: projects over {cap} pairs {dict(list(over.items())[:3])}")
    want = D["kept_per_project"]
    wrong = {p: (per_project.get(p, 0), want.get(p, 0)) for p in set(per_project) | set(want) if per_project.get(p, 0) != want.get(p, 0)}
    if wrong:
        F.add("KEPT_PER_PROJECT", f"{kind}: kept pairs per project differ from min({cap}, survivors) (kept, expected) {dict(list(wrong.items())[:3])}")
    got = (stats or {}).get("k5_external") if isinstance(stats, dict) else None
    if not isinstance(got, dict):
        F.add("STATS", f"{kind}: stats.k5_external block missing")
    else:
        if list(got) != K.STATS_KEYS:
            F.add("STATS", f"{kind}: stats.k5_external keys {list(got)} are not, in order, {K.STATS_KEYS}")
        diff = {k: (got.get(k), D["stats"][k]) for k in K.STATS_KEYS if got.get(k) != D["stats"][k]}
        if diff:
            F.add("STATS", f"{kind}: drop counts differ from the recomputation (builder, checker) {diff}")
        if got.get("kept_pairs") != len(pairs):
            F.add("STATS", f"{kind}: stats kept_pairs {got.get('kept_pairs')} but the file holds {len(pairs)} external pairs")
    check_pin(w, kind, F)
    git_checks(w, kind, F)


def run(w):
    F = Failures()
    present = []
    for kind in K.K5_FILES:
        p = Path(w["k5"][kind])
        if p.is_file():
            present.append(kind)
        else:
            F.add("FILE", f"{kind}: {p} does not exist (not built yet)")
    alias, err = K.load_alias(w["alias"])
    if err:
        F.add("ALIAS", err if Path(w["alias"]).is_file() else f"alias table {w['alias']} does not exist (not committed yet)")
    if not Path(w["pins"]).is_file():
        F.add("PIN", f"pin file {w['pins']} does not exist")
    if not present:
        return F
    try:
        held = K.Held(w)
        D = K.derive(w, held, alias or {}, w["cap"])
        ext_ids = {}
        for kind in present:
            check_file(w, kind, held, D, alias or {}, F, ext_ids)
        if len({tuple(v) for v in ext_ids.values()}) > 1:
            F.add("CONSISTENT", "the three K5d files do not carry the same external items in the same order")
        for e in held.errors:
            F.add("HELD", e)
    except Exception as exc:  # noqa: BLE001  a missing or malformed input is a failure, never a traceback
        F.add("INTERNAL", f"{type(exc).__name__}: {exc} @ {traceback.extract_tb(exc.__traceback__)[-1].lineno}")
    return F


# ------------------------------------------------------------------ selftest
def selftest():
    import k5_synth as S
    tmp = Path(tempfile.mkdtemp(prefix="k5items_"))
    bad = []
    try:
        w, info = S.make_world(tmp)

        def reset():
            for kind in K.K5_FILES:
                K.write_json(w["k5"][kind], {"items": info["k4"][kind] + info["ext"], "note": "k5d",
                                             "stats": S.stats_block(info["D"])})
            K.write_json(w["alias"], {"foobarlib": "foobar"})
            S.pin_all(w)

        def edit(fn, kinds=("pilot", "d3", "sft")):
            for kind in kinds:
                o = json.loads(Path(w["k5"][kind]).read_text(encoding="utf-8"))
                fn(o)
                K.write_json(w["k5"][kind], o)
            S.pin_all(w)

        def mutate(name, fn, expect, forbid=(), needle=None):
            reset()
            edit(fn)
            F = run(w)
            codes = F.codes()
            ok = set(expect) <= codes and not (set(forbid) & codes)
            if needle:
                ok = ok and any(needle in m for c, m in F.rows if c in expect)
            print(("ok   " if ok else "FAIL ") + f"mutant {name}: failed {sorted(codes)} (want {sorted(expect)}"
                  + (f", not {sorted(forbid)}" if forbid else "") + ")", flush=True)
            if not ok:
                bad.append(name)
        reset()
        F = run(w)
        print(("ok   " if not F.rows else "FAIL ") + f"good synthetic world passes every check ({len(F.rows)} failures {F.rows[:3]})")
        if F.rows:
            bad.append("good")

        def append_decoy(name):
            def fn(o):
                o["items"] += S.decoy_items(info, name)
            return fn
        mutate("1 planted held-out function (a VSP-T function in a PrimeVul pair)", append_decoy("heldout"),
               ["OVERLAP_HASH", "OVERLAP_JACCARD"], needle="VSP-T")
        mutate("2 same function, renamed identifiers (camelCase -> snake_case)", append_decoy("renamed"),
               ["OVERLAP_JACCARD"], forbid=["OVERLAP_HASH"])
        mutate("3 aliased project URL (FooBarLib -> alias table -> held-out foobar)", append_decoy("alias"), ["OVERLAP_REPO"])

        def edit_k4(o):
            o["items"][0]["code"] += " "
        mutate("4 one edited K4b item", edit_k4, ["K4B_IDENTITY"], forbid=["SOURCE_TEXT"])

        def unstrip(o):
            it = o["items"][-1]
            it["code"] = it["code"] + "\n/* leftover comment */"
            it["code_chars"] = len(it["code"])
        mutate("5 unstripped comment in an external item", unstrip, ["SOURCE_TEXT"], forbid=["K4B_IDENTITY"])

        def third(o):
            for it in o["items"][-2:]:
                it["source"] = "devign"
                it["src_idx"] = 999999
        mutate("6 item from a third source (devign, not PrimeVul)", third, ["SOURCE_WHITELIST", "SOURCE_ROW"])
        mutate("7 planted M1 function", append_decoy("m1"), ["OVERLAP_HASH"], needle="M1")
        mutate("8 commit present in VulSpot", append_decoy("commit"), ["OVERLAP_COMMIT"])
        mutate("9 function whose comment-stripped hash is a VulSpot function", append_decoy("hash"), ["OVERLAP_HASH"], needle="VulSpot")
        mutate("10 fork project (libgd)", append_decoy("fork"), ["OVERLAP_REPO"])
        mutate("11 pair with a side >= 4000 chars", append_decoy("long"), ["LENGTH"])
        mutate("12 pair with identical sides", append_decoy("identical"), ["LENGTH"])

        def wrong_site(o):
            o["items"][-2]["target"] = "VERDICT: VULNERABLE\nSITE: not a line of the code"
        mutate("13 wrong SITE line", wrong_site, ["SITE"])

        def over_cap(o):
            big = [p for p in info["D"]["per"]["pv_big"]]
            extra = S.ext_item_pair(info["D"]["rows"], big[40]["vi"], big[40]["si"])
            o["items"] += extra
        mutate("14 41st pair of one project (cap 40)", over_cap, ["PROJECT_CAP", "STATS"])

        def swap_stats(o):
            st = o["stats"]["k5_external"]
            st["drop_2_project"], st["drop_3_commit"] = st["drop_3_commit"], st["drop_2_project"]
        mutate("15 drop counts in the wrong order", swap_stats, ["STATS"])

        def drop_a_pair(o):
            del o["items"][-2:]
        mutate("16 a surviving pair left out (kept count differs)", drop_a_pair, ["KEPT_PER_PROJECT", "STATS"])
        reset()
        K.write_json(w["pins"], {})
        F = run(w)
        ok = "PIN" in F.codes()
        print(("ok   " if ok else "FAIL ") + "mutant 17 file not pinned")
        bad += [] if ok else ["unpinned"]
        reset()
        Path(w["k5"]["sft"]).unlink()
        F = run(w)
        ok = "FILE" in F.codes()
        print(("ok   " if ok else "FAIL ") + "mutant 18 one of the three files missing")
        bad += [] if ok else ["missing file"]
        reset()
        Path(w["alias"]).unlink()
        F = run(w)
        ok = "ALIAS" in F.codes()
        print(("ok   " if ok else "FAIL ") + "mutant 19 alias table missing")
        bad += [] if ok else ["alias"]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("check_k5_items selftest " + ("PASS" if not bad else f"FAIL {bad}"))
    return 0 if not bad else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--derive", action="store_true")
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    w = K.real_world()
    if a.derive:
        alias, err = K.load_alias(w["alias"])
        D = K.derive(w, K.Held(w), alias or {}, w["cap"])
        print(json.dumps(dict(D["stats"]), indent=1), "alias table:", "ok" if alias else err)
        return 0
    F = run(w)
    for code, msg in F.rows:
        print(f"FAIL {code} - {msg}")
    print("RESULT: " + ("FAIL" if F.rows else "PASS") + f" ({len(F.rows)} failures)")
    return 1 if F.rows else 0


if __name__ == "__main__":
    sys.exit(main())
