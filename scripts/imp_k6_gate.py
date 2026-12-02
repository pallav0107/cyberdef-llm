#!/usr/bin/env python3
"""Round-6 (K6) dev gate: the 9-final / three-family GO rule on M1 dev (R2026-01..08). Scores only; no model is run here.

  .venv/bin/python scripts/imp_k6_gate.py --manifest M.json [--out D.json]
  .venv/bin/python scripts/imp_k6_gate.py --selftest

Exit 0 = GO, 3 = NO-GO, 2 = refusal (message on stderr, never a traceback). --out is write-once: an existing file is a refusal and is
left untouched; a refusal writes no --out. Acceptance: acceptance/improve/check_k6_gate.py.

Manifest: {"dev_cases": path, "arms": {"base": E, "F1": [E, E, E], "F2": [E, E, E], "F3": [E, E, E]}}, E = {"result", "provenance",
"adapter", "run_id"}. Families, in this order: F1 vsp_sft_r1, vsp_sft_r1_s1, vsp_sft_r1_s2 | F2 vsp_sft_r2, vsp_sft_r2_s1, vsp_sft_r2_s2 |
F3 vsp_final_k4b, vsp_final_k4b_s1, vsp_final_k4b_s2_r2. The adapter vsp_final_k4b_s2 is refused anywhere. The base adapter is "".
Every provenance: inputs.model Qwen/Qwen3.8-27B, inputs.scorer "selective", git.dirty False, git.ref "refs/heads/k6", ci.run_id = the
entry's run_id (a string), result_sha256 = sha256(result file), cases_file_sha256 = the pinned dev sha, inputs.adapter = the manifest
adapter. The decision records dev_cases_sha256 and run_ids {"base": id, "F1": [3 ids], "F2": [..], "F3": [..]}. AUROC is recomputed from per_case (ties 0.5, positive = VULNERABLE); headline fields are ignored.
The pinned dev sha is <script dir>/../acceptance/improve/k6_pins.json["results/m1_dev_cases.json"].

Rule: family mean = mean of its 3 seed AUROCs; winner = highest mean (ties F3 > F2 > F1). GO iff winner mean >= 0.70 AND every winner seed
AUROC > the base AUROC AND winner mean > the length AUROC (score len(code), best direction max(a, 1 - a)).
Refused inputs: any path naming VSP-T, m1_test or m1_cases; a cases file whose sha256 starts 543c4346 (VSP-T) or equals that of m1_cases,
m1_test, dev2 or dev3 under any name; any cases file other than the pinned dev file; a family without exactly 3 entries; unknown or
missing arm keys; wrong or reordered adapters; provenance mismatches; per_case rows missing, extra, duplicated or non-finite.
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import math
import re
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.dont_write_bytecode = True
PINS = ROOT / "acceptance" / "improve" / "k6_pins.json"
K5_PINS = ROOT / "acceptance" / "improve" / "k5_pins.json"
DEV_KEY, TEST_KEY = "results/m1_dev_cases.json", "results/m1_test_cases.json"
GO_MEAN_MIN = 0.70
MODEL = "Qwen/Qwen3.8-27B"
FAMILIES = {"F1": ["vsp_sft_r1", "vsp_sft_r1_s1", "vsp_sft_r1_s2"],
            "F2": ["vsp_sft_r2", "vsp_sft_r2_s1", "vsp_sft_r2_s2"],
            "F3": ["vsp_final_k4b", "vsp_final_k4b_s1", "vsp_final_k4b_s2_r2"]}
TIE_ORDER = ["F3", "F2", "F1"]
REFUSED_ADAPTER = "vsp_final_k4b_s2"
FORBIDDEN_SHA_PREFIX = "543c4346"   # results/vsp_t_cases.json (VSP-T), identified by prefix: that file is never opened here
FORBIDDEN_NAME = re.compile(r"vsp_?t|m1_test|m1_cases", re.I)
FORBIDDEN_FILES = ("results/m1_cases.json", "results/m1_test_cases.json", "results/vsp_dev2_cases.json", "results/vsp_dev3_cases.json")


class Refused(Exception):
    pass


def sha(path):
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError as e:
        raise Refused(f"cannot read {path}: {e}")


def load(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise Refused(f"cannot read JSON {path}: {e}")


def forbidden_shas(root=ROOT):
    """sha256 of the sets that must never be scored by this gate: m1_cases, m1_test, dev2, dev3 (files and pins)."""
    out = set()
    for rel in FORBIDDEN_FILES:
        p = Path(root) / rel
        if p.is_file():
            out.add(sha(p))
    for pins, key in ((K5_PINS, "results/m1_cases.json"), (PINS, TEST_KEY)):
        try:
            v = json.loads(Path(pins).read_text(encoding="utf-8")).get(key)
        except (OSError, ValueError, AttributeError):
            v = None
        if isinstance(v, str) and v:
            out.add(v)
    return out


def check_name(path):
    if FORBIDDEN_NAME.search(str(path)):
        raise Refused(f"input {path} names a forbidden set (VSP-T, m1_test or m1_cases)")


def auroc(pos, neg):
    neg = sorted(neg)
    tot = 0.0
    for p in pos:
        lo, hi = bisect.bisect_left(neg, p), bisect.bisect_right(neg, p)
        tot += lo + 0.5 * (hi - lo)
    return tot / (len(pos) * len(neg))


def scores(entry, cases, want_adapter, pin):
    if not isinstance(entry, dict) or any(k not in entry for k in ("result", "provenance", "adapter", "run_id")):
        raise Refused("an entry lacks result / provenance / adapter / run_id")
    check_name(entry["result"])
    check_name(entry["provenance"])
    if entry["adapter"] != want_adapter:
        raise Refused(f"adapter {entry['adapter']!r} where {want_adapter!r} is required")
    prov = load(entry["provenance"])
    if not isinstance(prov, dict):
        raise Refused("a provenance file is not a JSON object")
    if prov.get("result_sha256") != sha(entry["result"]):
        raise Refused("provenance result_sha256 does not match the result file")
    if prov.get("cases_file_sha256") != pin:
        raise Refused("provenance cases_file_sha256 is not the pinned m1 dev sha")
    inp = prov.get("inputs") or {}
    if inp.get("model") != MODEL:
        raise Refused("provenance model is not " + MODEL)
    if inp.get("adapter") != entry["adapter"]:
        raise Refused("provenance adapter differs from the manifest adapter")
    if inp.get("scorer") != "selective":
        raise Refused("provenance inputs.scorer is not selective")
    git = prov.get("git") if isinstance(prov.get("git"), dict) else {}
    if git.get("dirty") is not False:
        raise Refused("provenance git.dirty is not False (the run came from a dirty tree, or the field is missing)")
    if git.get("ref") != "refs/heads/k6":
        raise Refused("provenance git.ref is not refs/heads/k6")
    ci = prov.get("ci") if isinstance(prov.get("ci"), dict) else {}
    if not isinstance(entry["run_id"], str):
        raise Refused("an entry run_id is not a string")
    if ci.get("run_id") != entry["run_id"]:
        raise Refused("the entry run_id differs from the provenance ci.run_id")
    res = load(entry["result"])
    pc = res.get("per_case") if isinstance(res, dict) else None
    if not isinstance(pc, list):
        raise Refused("result has no per_case list")
    want = {(c["id"], c["label"]) for c in cases}
    got = {}
    for r in pc:
        key = (r.get("id"), r.get("label"))
        p = r.get("p_vuln")
        if isinstance(p, bool) or not isinstance(p, (int, float)) or not math.isfinite(p):
            raise Refused(f"per_case {key} has a non-finite or non-numeric p_vuln")
        if key in got:
            raise Refused(f"per_case {key} appears twice")
        got[key] = float(p)
    if set(got) != want:
        raise Refused("per_case does not cover the dev rows exactly")
    return got


def split_auroc(cases, got):
    pos = [got[(c["id"], c["label"])] for c in cases if c["label"] == "VULNERABLE"]
    neg = [got[(c["id"], c["label"])] for c in cases if c["label"] == "SAFE"]
    return auroc(pos, neg)


def decide(m, out, pins=PINS, forbidden=None):
    if not isinstance(m, dict) or not isinstance(m.get("arms"), dict) or "dev_cases" not in m:
        raise Refused("manifest needs dev_cases and arms")
    check_name(m["dev_cases"])
    if out and Path(out).exists():
        raise Refused(f"{out} exists (write-once)")
    csha = sha(m["dev_cases"])
    if csha.startswith(FORBIDDEN_SHA_PREFIX) or csha in (forbidden_shas() if forbidden is None else forbidden):
        raise Refused("the cases file is a forbidden set (by content)")
    pin = load(pins).get(DEV_KEY)
    if csha != pin:
        raise Refused("the cases file is not the pinned m1 dev file")
    arms = m["arms"]
    if set(arms) - {"base", "F1", "F2", "F3"}:
        raise Refused(f"unknown arm key(s) {sorted(set(arms) - {'base', 'F1', 'F2', 'F3'})}")
    for k in ("base", "F1", "F2", "F3"):
        if k not in arms:
            raise Refused(f"arm {k} missing")
    for f in FAMILIES:
        if not isinstance(arms[f], list) or len(arms[f]) != 3:
            raise Refused(f"family {f} must have exactly 3 entries")
    for e in [arms["base"]] + arms["F1"] + arms["F2"] + arms["F3"]:
        if isinstance(e, dict) and e.get("adapter") == REFUSED_ADAPTER:
            raise Refused(f"adapter {REFUSED_ADAPTER} is refused")
    cases = load(m["dev_cases"]).get("cases")
    if not isinstance(cases, list) or not cases:
        raise Refused("the dev cases file has no cases")
    base_auc = split_auroc(cases, scores(arms["base"], cases, "", pin))
    fam = {}
    for f in TIE_ORDER:
        aucs = [split_auroc(cases, scores(e, cases, ad, pin)) for e, ad in zip(arms[f], FAMILIES[f])]
        fam[f] = {"seed_aurocs": aucs, "mean": sum(aucs) / 3.0, "adapters": FAMILIES[f]}
    la = auroc([float(len(c["code"])) for c in cases if c["label"] == "VULNERABLE"],
               [float(len(c["code"])) for c in cases if c["label"] == "SAFE"])
    leff = max(la, 1 - la)
    best = None
    for f in TIE_ORDER:   # strict >: the first of F3, F2, F1 keeps a tie
        if best is None or fam[f]["mean"] > fam[best]["mean"]:
            best = f
    w = fam[best]
    reasons = []
    if not w["mean"] >= GO_MEAN_MIN:
        reasons.append(f"winner mean AUROC {w['mean']:.4f} is below {GO_MEAN_MIN}")
    if not all(a > base_auc for a in w["seed_aurocs"]):
        reasons.append(f"a winner seed AUROC is not above the base AUROC {base_auc:.4f}")
    if not w["mean"] > leff:
        reasons.append(f"winner mean AUROC {w['mean']:.4f} is not above the length baseline AUROC {leff:.4f}")
    dec = {"decision": "NO-GO" if reasons else "GO", "winner": best, "winner_adapters": list(FAMILIES[best]), "families": fam,
           "base_auroc": base_auc, "length_auroc": leff, "reasons": reasons, "dev_cases_sha256": csha,
           "run_ids": {"base": arms["base"]["run_id"], **{f: [e["run_id"] for e in arms[f]] for f in FAMILIES}}}
    if out:
        try:
            with open(out, "x", encoding="utf-8", newline="\n") as fh:
                json.dump(dec, fh, indent=1)
                fh.write("\n")
        except FileExistsError:
            raise Refused(f"{out} exists (write-once)")
    print(dec["decision"], best, json.dumps({f: round(fam[f]["mean"], 4) for f in fam}))
    return 3 if reasons else 0


# ------------------------------------------------------------------ selftest (synthetic dev file and scores, in a temp dir)
def _selftest():
    import random
    rnd = random.Random(0)
    bad = []
    with tempfile.TemporaryDirectory(prefix="k6gate_st_") as td:
        td = Path(td)
        cases = []
        for i in range(40):
            for lab, n in (("VULNERABLE", 300 + (i % 5)), ("SAFE", 300 + ((i + 2) % 5))):
                cases.append({"id": f"c{i}:{lab[0]}", "code": "x" * n, "label": lab, "pair": f"p{i}", "source": "R2026-01"})
        dev = td / "dev_cases.json"
        dev.write_text(json.dumps({"cases": cases}), encoding="utf-8")
        pins = td / "pins.json"
        pins.write_text(json.dumps({DEV_KEY: sha(dev)}), encoding="utf-8")

        def entry(stem, adapter, signal, tamper=False):
            rows = [{"id": c["id"], "label": c["label"],
                     "p_vuln": rnd.random() + (signal if c["label"] == "VULNERABLE" else 0.0)} for c in cases]
            res, prov = td / f"{stem}_res.json", td / f"{stem}_prov.json"
            res.write_text(json.dumps({"auroc": 0.999, "per_case": rows}), encoding="utf-8")
            rid = str(1000 + len(stem) * 7 + len(bad))
            prov.write_text(json.dumps({"result_sha256": sha(res), "cases_file_sha256": sha(dev), "ci": {"run_id": rid},
                                        "git": {"dirty": False, "ref": "refs/heads/k6"},
                                        "inputs": {"model": MODEL, "adapter": adapter, "scorer": "selective"}}), encoding="utf-8")
            if tamper:
                res.write_text(res.read_text() + " ", encoding="utf-8")
            return {"result": str(res), "provenance": str(prov), "adapter": adapter, "run_id": rid}

        def manifest(sig, base_sig=0.0):
            arms = {"base": entry("base", "", base_sig)}
            for f, ads in FAMILIES.items():
                arms[f] = [entry(f"{f}{i}", a, sig[f]) for i, a in enumerate(ads)]
            return {"dev_cases": str(dev), "arms": arms}

        def trial(name, m, want_rc):
            out = td / f"out_{len(bad)}_{abs(hash(name)) % 10**6}.json"
            try:
                rc = decide(m, out, pins=pins, forbidden=set())
            except Refused as e:
                rc = 2
                print(f"       ({name}: {e})")
            ok = rc == want_rc and out.exists() == (want_rc != 2)
            print(("ok   " if ok else "FAIL ") + f"{name}: exit {rc}")
            if not ok:
                bad.append(name)

        strong = {"F1": 0.1, "F2": 0.2, "F3": 1.5}
        trial("a strong F3 -> GO", manifest(strong), 0)
        trial("no signal anywhere -> NO-GO", manifest({"F1": 0.0, "F2": 0.0, "F3": 0.0}), 3)
        m = manifest(strong)
        m["arms"]["F3"][2]["adapter"] = REFUSED_ADAPTER
        trial("vsp_final_k4b_s2 -> refusal", m, 2)
        m = manifest(strong)
        m["arms"]["F3"].pop()
        trial("two entries in a family -> refusal", m, 2)
        m = manifest(strong)
        m["arms"]["F2"][0] = entry("tam", FAMILIES["F2"][0], 0.3, tamper=True)
        trial("a result edited after its provenance -> refusal", m, 2)
        m = manifest(strong)
        m["dev_cases"] = str(td / "m1_test_cases.json")
        trial("a forbidden cases path -> refusal", m, 2)
        for what, mod in (("a dirty tree", lambda d: d["git"].update(dirty=True)), ("another ref", lambda d: d["git"].update(ref="refs/heads/main")),
                          ("the zero-shot scorer", lambda d: d["inputs"].update(scorer="zeroshot")),
                          ("another run id", lambda d: d["ci"].update(run_id="0"))):
            m = manifest(strong)
            pth = Path(m["arms"]["F3"][1]["provenance"])
            d = json.loads(pth.read_text(encoding="utf-8"))
            mod(d)
            pth.write_text(json.dumps(d), encoding="utf-8")
            trial(f"a provenance with {what} -> refusal", m, 2)
        m = manifest(strong)
        out = td / "once.json"
        out.write_text("KEEP", encoding="utf-8")
        try:
            decide(m, out, pins=pins, forbidden=set())
            ok = False
        except Refused:
            ok = out.read_text() == "KEEP"
        print(("ok   " if ok else "FAIL ") + "an existing --out is refused and untouched")
        if not ok:
            bad.append("write-once")
    print("imp_k6_gate selftest " + ("PASS" if not bad else f"FAIL {bad}"))
    return 0 if not bad else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--manifest")
    ap.add_argument("--out")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(argv)
    if a.selftest:
        return _selftest()
    try:
        if not a.manifest:
            raise Refused("--manifest is required")
        return decide(load(a.manifest), a.out)
    except Refused as e:
        print(f"refused: {e}", file=sys.stderr)
        return 2
    except Exception as e:   # never a traceback
        print(f"refused: invalid input ({type(e).__name__}: {e})", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
