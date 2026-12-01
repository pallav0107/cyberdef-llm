#!/usr/bin/env python3
"""Acceptance checker for results/m1_cases.json (the round-5 live benchmark, 808 cases from the frozen M1 releases).

Usage:
  .venv/bin/python acceptance/improve/check_m1_cases.py             exit 0 only if everything holds
  .venv/bin/python acceptance/improve/check_m1_cases.py --selftest  synthetic world + mutants (must pass now)

The 808 cases are re-derived HERE from ~/missions/cyberdef-live-m0 (commit 57dc419) releases/R2026-01..10/pairs.jsonl:
pre_code -> VULNERABLE, post_code -> SAFE, each passed through imp_build_vsp.strip_comments and nothing else (the exact
preprocessing the VSP-T builder applies to a case). Codes: FILE STRUCT M1_SOURCE SHAS CASES DERIVE PREPROC PIN EXTERNAL
OVERLAP_HASH OVERLAP_JACCARD INTERNAL.
Case file shape: {"split","note","seed","salt","stats","cases"}; case {id, code, code_chars, lines, label, pair, project, cwe,
truncated, source}. The sha256 of each source pairs.jsonl must appear (as text) outside "cases" (e.g. in "stats"). The file
is untracked + gitignored and its sha256 is in acceptance/improve/k5_pins.json under "results/m1_cases.json".
No M1 case may equal (normalised hash, raw or comment-stripped) or come within Jaccard 0.5 (raw or identifier-normalised) of
an external item of any K5d items file (items whose id is not a K4b item id); the K5d files must exist to be compared.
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

TOP = ("split", "note", "seed", "salt", "stats", "cases")
CASE_KEYS = ("id", "code", "code_chars", "lines", "label", "pair", "project", "cwe", "truncated", "source")


class Failures:
    def __init__(self):
        self.rows = []

    def add(self, code, msg):
        self.rows.append((code, " ".join(str(msg).split())[:300]))

    def codes(self):
        return {c for c, _ in self.rows}


def external_codes(w, F):
    out = []
    for kind in K.K5_FILES:
        p, k4p = w["k5"][kind], w["k4b"][kind]
        obj, err = K.read_json(p)
        k4, err4 = K.read_json(k4p)
        if err or err4:
            F.add("EXTERNAL", f"{kind}: cannot read the K5d / K4b items file ({(err or err4)[:120]}); no overlap comparison possible")
            continue
        ids = {it["id"] for it in k4["items"]}
        out += [it["code"] for it in obj["items"] if it.get("id") not in ids]
    return out


def run(w):
    F = Failures()
    path = Path(w["m1_cases"])
    if not path.is_file():
        F.add("FILE", f"{path} does not exist (not built yet)")
        external_codes(w, F)
        return F
    try:
        obj, err = K.read_json(path)
        if err or not isinstance(obj, dict):
            F.add("FILE", err or "not a JSON object")
            return F
        missing = [k for k in TOP if k not in obj]
        if missing:
            F.add("STRUCT", f"top-level keys missing {missing}")
        cases = obj.get("cases") or []
        # --- the frozen source
        if w.get("check_m1_head"):
            head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=w["m1_root"], capture_output=True, text=True).stdout.strip()
            if not head.startswith(K.M1_COMMIT):
                F.add("M1_SOURCE", f"{w['m1_root']} HEAD is {head[:8]}, not the frozen {K.M1_COMMIT}")
        rows, shas, errs = K.load_m1(w["m1_root"], w["releases"])
        for e in errs:
            F.add("M1_SOURCE", e)
        n_pairs, n_cases = w["expect_m1"]
        if len(rows) != n_pairs:
            F.add("M1_SOURCE", f"the frozen releases hold {len(rows)} pairs, expected {n_pairs}")
        rest = json.dumps({k: v for k, v in obj.items() if k != "cases"})
        lost = [r for r, s in shas.items() if s not in rest]
        if lost:
            F.add("SHAS", f"sha256 of the source pairs.jsonl of {lost} is not recorded outside 'cases'")
        # --- case-level structure
        if len(cases) != n_cases:
            F.add("CASES", f"{len(cases)} cases, expected {n_cases}")
        ids = [c.get("id") for c in cases]
        if len(set(ids)) != len(ids):
            F.add("CASES", f"{len(ids) - len(set(ids))} duplicate case ids")
        bad = [c.get("id") for c in cases if not all(k in c for k in CASE_KEYS) or c.get("label") not in ("VULNERABLE", "SAFE")
               or not isinstance(c.get("code"), str) or c.get("code_chars") != len(c["code"])
               or c.get("lines") != c["code"].count("\n") + 1 or c.get("truncated") is not False
               or not isinstance(c.get("cwe"), list) or not c.get("project") or not isinstance(c.get("project"), str)
               or not c.get("source") or not isinstance(c.get("source"), str)]
        if bad:
            F.add("CASES", f"{len(bad)} cases miss a field or have a wrong code_chars / lines / label / truncated / cwe / project / source {bad[:3]}")
        # --- re-derivation
        if any(not isinstance(c.get("code"), str) for c in cases):
            F.add("DERIVE", "a case has no code string")
            return F
        pre = [K.strip_comments(r["pre_code"]) for r in rows]
        post = [K.strip_comments(r["post_code"]) for r in rows]
        want = Counter([("VULNERABLE", c) for c in pre] + [("SAFE", c) for c in post])
        have = Counter((c.get("label"), c["code"]) for c in cases)
        if want != have:
            F.add("DERIVE", f"cases differ from the re-derivation: {sum((want - have).values())} expected cases missing, "
                            f"{sum((have - want).values())} unexpected (labels or code)")
        groups = {}
        for c in cases:
            groups.setdefault(c.get("pair"), []).append(c)
        got_pairs, bad_pairs = Counter(), []
        for p, g in groups.items():
            v = [c for c in g if c.get("label") == "VULNERABLE"]
            s = [c for c in g if c.get("label") == "SAFE"]
            if len(g) != 2 or len(v) != 1 or len(s) != 1:
                bad_pairs.append(p)
            else:
                got_pairs[(v[0]["code"], s[0]["code"])] += 1
        if bad_pairs:
            F.add("DERIVE", f"{len(bad_pairs)} pair ids are not exactly one VULNERABLE + one SAFE case {bad_pairs[:3]}")
        if got_pairs != Counter(zip(pre, post)):
            F.add("DERIVE", "the (VULNERABLE, SAFE) pairing differs from the source rows (pre_code and post_code of one row)")
        unstripped = [c["id"] for c in cases if K.strip_comments(c["code"]) != c["code"]]
        if unstripped:
            F.add("PREPROC", f"{len(unstripped)} cases are not fixed points of imp_build_vsp.strip_comments {unstripped[:3]}")
        # --- pin, untracked
        pins, perr = K.read_json(w["pins"])
        if perr:
            F.add("PIN", f"pin file unreadable: {perr}")
        elif pins.get("results/m1_cases.json") != K.sha256_file(path):
            F.add("PIN", f"results/m1_cases.json sha256 {K.sha256_file(path)[:12]} is not the pinned {str(pins.get('results/m1_cases.json'))[:12]}")
        g = w.get("git")
        if g:
            ign = subprocess.run(["git", "check-ignore", "-q", "results/m1_cases.json"], cwd=g).returncode
            trk = subprocess.run(["git", "ls-files", "--error-unmatch", "results/m1_cases.json"], cwd=g, capture_output=True).returncode == 0
            if ign != 0 or trk:
                F.add("PIN", f"results/m1_cases.json must be untracked and gitignored (check-ignore rc {ign}, tracked {trk})")
        # --- overlap with the K5d external items
        ext = external_codes(w, F)
        if ext:
            hs = K.hash_set([c["code"] for c in cases])
            hit = [i for i, c in enumerate(ext) if K.norm_hash(c) in hs or K.norm_hash(K.strip_comments(c)) in hs]
            if hit:
                F.add("OVERLAP_HASH", f"{len(hit)} K5d external items have the normalised hash of an M1 case")
            sc = K.max_jaccards(ext, [c["code"] for c in cases])
            near = [i for i, x in enumerate(sc) if x >= K.JACCARD_MAX]
            if near:
                F.add("OVERLAP_JACCARD", f"{len(near)} K5d external items are within Jaccard {K.JACCARD_MAX} (raw or identifier-normalised) of an M1 case")
    except Exception as exc:  # noqa: BLE001
        F.add("INTERNAL", f"{type(exc).__name__}: {exc} @ {traceback.extract_tb(exc.__traceback__)[-1].lineno}")
    return F


# ------------------------------------------------------------------ selftest
def good_cases(w, info):
    rows, shas, _ = K.load_m1(w["m1_root"], w["releases"])
    cases = []
    for n, r in enumerate(rows):
        for lab, code in (("VULNERABLE", r["pre_code"]), ("SAFE", r["post_code"])):
            c = K.strip_comments(code)
            cases.append({"id": f"m1:{r['release']}:{n}:{lab[0]}", "code": c, "code_chars": len(c), "lines": c.count("\n") + 1,
                          "label": lab, "pair": f"m1p{n}", "project": r["repo"], "cwe": [r["cwe"]], "truncated": False,
                          "source": r["release"]})
    return {"split": "M1 live benchmark", "note": "synthetic", "seed": 0, "salt": "", "stats": {"source_sha256": shas},
            "cases": cases}


def selftest():
    import k5_synth as S
    tmp = Path(tempfile.mkdtemp(prefix="k5m1_"))
    bad = []
    try:
        w, info = S.make_world(tmp)

        def write(obj):
            K.write_json(w["m1_cases"], obj)
            S.pin_all(w)

        orig = Path(w["k5"]["pilot"]).read_text(encoding="utf-8")

        def trial(name, fn, expect, forbid=(), pin=True):
            Path(w["k5"]["pilot"]).write_text(orig, encoding="utf-8")
            obj = good_cases(w, info)
            fn(obj, info)
            write(obj)
            if not pin:
                K.write_json(w["pins"], {})
            F = run(w)
            ok = set(expect) <= F.codes() and not (set(forbid) & F.codes()) if expect else not F.rows
            print(("ok   " if ok else "FAIL ") + f"{name}: failed {sorted(F.codes())} (want {sorted(expect) or 'none'})", flush=True)
            if not ok:
                bad.append(name)
        trial("good synthetic M1 cases pass", lambda o, i: None, [])
        trial("mutant: one case dropped", lambda o, i: o["cases"].pop(), ["CASES", "DERIVE"])

        def swap(o, i):
            o["cases"][0]["label"], o["cases"][1]["label"] = o["cases"][1]["label"], o["cases"][0]["label"]
        trial("mutant: V and S labels swapped in one pair", swap, ["DERIVE"])

        def unstrip(o, i):
            c = o["cases"][0]
            c["code"] = "/* old note */\n" + c["code"]
            c["code_chars"], c["lines"] = len(c["code"]), c["code"].count("\n") + 1
        trial("mutant: a comment left in a case (unstripped)", unstrip, ["DERIVE", "PREPROC"])

        def dup(o, i):
            o["cases"][1]["id"] = o["cases"][0]["id"]
        trial("mutant: duplicate case id", dup, ["CASES"])
        trial("mutant: source sha256 not recorded", lambda o, i: o.__setitem__("stats", {}), ["SHAS"])

        def cross(o, i):
            a, b = o["cases"][1], o["cases"][3]   # SAFE sides of two different pairs
            a["code"], b["code"] = b["code"], a["code"]
            for c in (a, b):
                c["code_chars"], c["lines"] = len(c["code"]), c["code"].count("\n") + 1
        trial("mutant: SAFE sides exchanged between two pairs", cross, ["DERIVE"])
        trial("mutant: top-level keys missing", lambda o, i: o.pop("salt"), ["STRUCT"])
        trial("mutant: not pinned", lambda o, i: None, ["PIN"], pin=False)

        def with_ext(codes_fn, expect, forbid=()):
            def fn(o, i):
                items = json.loads(Path(w["k5"]["pilot"]).read_text(encoding="utf-8"))
                m1 = o["cases"][0]["code"]
                items["items"] += [{"id": "ext:planted", "code": codes_fn(m1)}]
                K.write_json(w["k5"]["pilot"], items)
            return fn
        trial("mutant: a K5d external item equals an M1 case", with_ext(lambda c: c, None), ["OVERLAP_HASH"])
        trial("mutant: a K5d external item is a near copy of an M1 case (Jaccard >= 0.5)",
              with_ext(lambda c: c + "\n    extra_call(ctx);", None), ["OVERLAP_JACCARD"], forbid=["OVERLAP_HASH"])
        # missing external files -> EXTERNAL failure
        obj = good_cases(w, info)
        write(obj)
        Path(w["k5"]["sft"]).unlink()
        F = run(w)
        ok = "EXTERNAL" in F.codes()
        print(("ok   " if ok else "FAIL ") + f"mutant: a K5d items file missing: failed {sorted(F.codes())}")
        bad += [] if ok else ["external missing"]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("check_m1_cases selftest " + ("PASS" if not bad else f"FAIL {bad}"))
    return 0 if not bad else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    w = K.real_world()
    w["check_m1_head"] = True
    F = run(w)
    for code, msg in F.rows:
        print(f"FAIL {code} - {msg}")
    print("RESULT: " + ("FAIL" if F.rows else "PASS") + f" ({len(F.rows)} failures)")
    return 1 if F.rows else 0


if __name__ == "__main__":
    sys.exit(main())
