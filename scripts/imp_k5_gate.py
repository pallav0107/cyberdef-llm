#!/usr/bin/env python3
"""Round-5 GO rule for the single arm K5d (Qwen/Qwen3.8-27B): stage 1 on dev2, stage 2 on dev3.
Derived from scripts/imp_a6_gate.py (unchanged), restricted to one arm. Constants live in this file only.

  .venv/bin/python scripts/imp_k5_gate.py --manifest M.json [--out D.json]
  .venv/bin/python scripts/imp_k5_gate.py --selftest

Exit 0 = GO, 3 = NO-GO, 2 = refusal (message on stderr; never a traceback). --out is WRITE-ONCE: an existing file is a
refusal and is left untouched. No other flag, env var or config file can change a constant. Every AUROC, pair-veto and
B-stratum win count is recomputed from per_case; headline fields in a result file are ignored.

Manifest: {"dev2_cases": path, "dev3_cases": path,
           "candidates": [{"name": "K5d", "model": "Qwen/Qwen3.8-27B",
                           "dev2": {"pilot": E, "base": E}, "dev3": {"pilot": E}}]}
E = {"result": path, "provenance": path, "adapter": str} plus "log": path on the dev2 pilot (the train log).

Rule:
  Stage 1: train-log screens pass (sampler A/B within 1 and max_pair_count <= 2 in every epoch, last200.pair < 0.679,
      pair_terms == pair_steps == PAIR_STEPS, flags.mode == "4bit") AND dev2 AUROC >= 0.685 AND dev2 pair-veto >= 0.6598
      AND AUROC delta vs the same model's base > 0 AND veto delta vs that base >= 0.035 AND B-stratum wins >= base - 2.
  Stage 2: dev3 AUROC >= 0.665 and (dev2 + dev3) / 2 >= 0.685.
  GO = both stages. An eligible candidate without dev3 results is an incomplete input (exit 2); a stage-1 failure is NO-GO without them.
Refusals: a VSP-T input anywhere (a path naming vsp_t / vspt, or cases with sha prefix 543c4346), an M1 input anywhere
(a path naming m1_cases, or cases equal to the real results/m1_cases.json), cases sha not the pinned dev2 / dev3 file,
a candidate outside the fixed list, more than one candidate, no candidates, a model other than the K5d model, n or
provenance mismatch, a null or missing log or result field, an existing --out file.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "src"))
sys.dont_write_bytecode = True

# ---- committed constants (never run-time knobs) ----
S1_AUROC_MIN = 0.685        # stage 1: dev2 AUROC
VETO_FLOOR = 0.6598         # dev2 pair-veto of the 27B K4b pilot: the within-pair direction must not be bought back
S2_DEV3_MIN = 0.665         # stage 2: dev3 AUROC
S2_MEAN_MIN = 0.685         # stage 2: (dev2 + dev3) / 2
VETO_DELTA_MIN = 0.035      # pair-veto delta vs the same model's base
B_WINS_SLACK = 2            # B-stratum wins >= base - 2
PAIR_LOSS_MAX = 0.679       # last200.pair must be strictly below (also enforced by imp_dev_gate2.screens)
PAIR_STEPS = 2520           # pair-steps of the K5d pilot: 2 epochs x 1260 pairs per epoch of vsp_pilot_k5d_items.json (balanced_by_domain)
CANDIDATES = ("K5d",)       # the one arm
MODEL = "Qwen/Qwen3.8-27B"
PINNED = {"dev2": "9511373d2663d088633fe8918c1f4db9caa36611947920e12d1ee20f592fa1b2",
          "dev3": "31366b4ab3e372612f6b1433daee7e9fa6a1a180cf9b0f0066ea588560974d11"}
FORBIDDEN_SHA_PREFIX = "543c4346"
FORBIDDEN_NAME = re.compile(r"vsp_?t|m1_cases", re.I)
D3_ADAPTER_PREFIX = "vsp_pilot_k5d_d3"
PILOT_ADAPTER_PREFIX = "vsp_pilot_k5d"
PINS_FILE = HERE.parent / "acceptance/improve/k5_pins.json"
M1_REAL = HERE.parent / "results/m1_cases.json"


class Refused(Exception):
    pass


# ------------------------------------------------------------------ loading
def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read_json(path, what):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError, TypeError) as exc:
        raise Refused(f"cannot read {what} {path}: {type(exc).__name__}: {exc}")


def forbidden_shas():
    """sha256 values that identify the real M1 cases file (the pin, and the file itself when present)."""
    out = set()
    try:
        pin = json.loads(PINS_FILE.read_text(encoding="utf-8")).get("results/m1_cases.json")
        if isinstance(pin, str) and pin:
            out.add(pin)
    except (OSError, ValueError, AttributeError):
        pass
    if M1_REAL.is_file():
        out.add(sha256_file(M1_REAL))
    return out


def no_forbidden(path, what):
    if not isinstance(path, str) or not path:
        raise Refused(f"{what}: path missing")
    if FORBIDDEN_NAME.search(os.path.basename(path)):
        raise Refused(f"{what}: {os.path.basename(path)} names a VSP-T or M1 file; VSP-T and M1 are never inputs of this gate")


def load_cases(path, which):
    no_forbidden(path, f"{which} cases")
    if not Path(path).is_file():
        raise Refused(f"{which} cases file {path} does not exist")
    sha = sha256_file(path)
    if sha.startswith(FORBIDDEN_SHA_PREFIX):
        raise Refused(f"{which} cases are the VSP-T cases (sha {sha[:8]}); VSP-T is never an input of this gate")
    if sha in forbidden_shas():
        raise Refused(f"{which} cases are the M1 cases (sha {sha[:8]}); M1 is never an input of this gate")
    if sha != PINNED[which]:
        raise Refused(f"{which} cases sha {sha[:8]} is not the pinned {PINNED[which][:8]}")
    cases = read_json(path, f"{which} cases").get("cases")
    if not isinstance(cases, list) or not cases:
        raise Refused(f"{which} cases file has no cases")
    return cases


class Cases:
    def __init__(self, cases):
        import imp_verdict as iv
        self.iv = iv
        self.cases = cases
        self.keys = [(c["id"], c["label"]) for c in cases]
        self.groups = iv.pair_groups(cases, self.keys)
        self.y = [1 if c["label"] == "VULNERABLE" else 0 for c in cases]

    def metrics(self, scores):
        from cyberdef.imp_common import auroc
        iv = self.iv
        wins, _eq, _skip = iv.pair_wins(self.cases, self.keys, self.groups, scores)
        veto = iv.pair_balanced(wins)
        if veto is None:
            raise Refused("a length stratum has no pairs; pair-veto undefined")
        return {"auroc": float(auroc(scores, self.y)), "veto": float(veto), "bwins": float(sum(wins["B"]))}


def load_scores(entry, cs, what, which, model, role):
    """per-case p_vuln in case order from {"result", "provenance"}; Refused on any irregularity."""
    if not isinstance(entry, dict) or not entry.get("result") or not entry.get("provenance"):
        raise Refused(f"{what}: result / provenance entry missing")
    no_forbidden(entry["result"], f"{what} result")
    res = read_json(entry["result"], f"{what} result")
    prov = read_json(entry["provenance"], f"{what} provenance")
    want = prov.get("result_sha256") if isinstance(prov, dict) else None
    if not isinstance(want, str) or want != sha256_file(entry["result"]):
        raise Refused(f"{what}: provenance result_sha256 does not match the result file")
    bind_provenance(entry, prov, what, which, model, role)
    pc = res.get("per_case") if isinstance(res, dict) else None
    if not isinstance(pc, list):
        raise Refused(f"{what}: per_case missing")
    if len(pc) != len(cs.keys):
        raise Refused(f"{what}: n={len(pc)} differs from the cases n={len(cs.keys)}")
    got = {}
    for r in pc:
        p = r.get("p_vuln") if isinstance(r, dict) else None
        if p is None or isinstance(p, bool) or not isinstance(p, (int, float)) or not math.isfinite(p) \
                or not 0.0 <= p <= 1.0:
            raise Refused(f"{what}: a per_case p_vuln is null or not a probability")
        got[(r.get("id"), r.get("label"))] = float(p)
    if set(got) != set(cs.keys) or len(got) != len(pc):
        raise Refused(f"{what}: per_case ids / labels do not match the cases file")
    return [got[k] for k in cs.keys]


def bind_provenance(entry, prov, what, which, model, role):
    """The provenance must say this result was scored on THIS cases file, by THIS model and adapter."""
    if prov.get("cases_file_sha256") != PINNED[which]:
        raise Refused(f"{what}: provenance cases_file_sha256 is missing or is not the pinned {which} sha")
    if not isinstance(model, str) or not model:
        raise Refused(f"{what}: the manifest names no model for this candidate")
    inputs = prov.get("inputs")
    if not isinstance(inputs, dict) or inputs.get("model") != model:
        raise Refused(f"{what}: provenance inputs.model is not the manifest model {model}")
    want = entry.get("adapter") or ""
    got = inputs.get("adapter") or ""
    if not isinstance(want, str) or not isinstance(got, str) or want != got:
        raise Refused(f"{what}: manifest adapter {want!r} differs from provenance inputs.adapter {got!r}")
    if role == "base" and want:
        raise Refused(f"{what}: a base entry must carry no adapter")
    if role == "pilot3" and not want.startswith(D3_ADAPTER_PREFIX):
        raise Refused(f"{what}: a dev3 pilot adapter must start with {D3_ADAPTER_PREFIX}")
    if role == "pilot2" and not (want.startswith(PILOT_ADAPTER_PREFIX) and not want.startswith(D3_ADAPTER_PREFIX)):
        raise Refused(f"{what}: a dev2 pilot adapter must start with {PILOT_ADAPTER_PREFIX} and not {D3_ADAPTER_PREFIX}")


def run_id_of(path):
    prov = read_json(path, "provenance")
    rid = (prov.get("ci") or {}).get("run_id") if isinstance(prov, dict) else None
    if not rid:
        raise Refused("pilot provenance has no ci.run_id")
    return str(rid)


def check_log(name, entry):
    """(screens_ok, reasons) from a dev2 pilot train log; Refused on a missing or null field."""
    from imp_dev_gate2 import Refused as GateRefused, screens
    path = entry.get("log") if isinstance(entry, dict) else None
    if not path:
        raise Refused(f"{name}: dev2 pilot has no train log")
    log = read_json(path, f"{name} train log")
    try:
        _ok, why = screens("K4b", log)   # the K4b name switches on the pair-term screen; it applies to this arm too
    except GateRefused as exc:
        raise Refused(str(exc))
    for field in ("pair_terms", "pair_steps"):
        v = log.get(field)
        if v is None or isinstance(v, bool) or not isinstance(v, (int, float)):
            raise Refused(f"{name} train log: {field} is missing or null")
    flags = log.get("flags")
    meta = flags.get("meta") if isinstance(flags, dict) else None
    m = re.search(r"(?:^|\s)run=(\S+)", meta) if isinstance(meta, str) else None
    if not m or m.group(1) != run_id_of(entry["provenance"]):
        raise Refused(f"{name} train log: flags.meta run= does not match the pilot provenance ci.run_id")
    mode = flags.get("mode") if isinstance(flags, dict) else None
    if mode is None:
        raise Refused(f"{name} train log: flags.mode is missing or null")
    why = list(why)
    if not (log["pair_terms"] == log["pair_steps"] == PAIR_STEPS):
        why.append(f"pair_terms {log['pair_terms']} / pair_steps {log['pair_steps']} is not {PAIR_STEPS}")
    if mode != "4bit":
        why.append(f"flags.mode {mode} is not 4bit")
    return not why, why


# ------------------------------------------------------------------ the rule
def s1_eligible(m, mb, screens_ok):
    """(eligible, [reasons]) from the dev2 pilot and base metrics."""
    why = []
    if not screens_ok:
        why.append("train-log screens failed")
    if not m["auroc"] >= S1_AUROC_MIN:
        why.append(f"dev2 AUROC {m['auroc']:.4f} < {S1_AUROC_MIN}")
    if not m["veto"] >= VETO_FLOOR:
        why.append(f"dev2 pair-veto {m['veto']:.4f} < {VETO_FLOOR}")
    if not m["auroc"] - mb["auroc"] > 0:
        why.append("AUROC delta vs own base is not > 0")
    if not m["veto"] - mb["veto"] >= VETO_DELTA_MIN:
        why.append(f"veto delta {m['veto'] - mb['veto']:+.4f} < {VETO_DELTA_MIN}")
    if not m["bwins"] >= mb["bwins"] - B_WINS_SLACK:
        why.append(f"B wins {m['bwins']:g} < base {mb['bwins']:g} - {B_WINS_SLACK}")
    return not why, why


def s2_pass(a2, a3):
    return a3 >= S2_DEV3_MIN and (a2 + a3) / 2.0 >= S2_MEAN_MIN


# ------------------------------------------------------------------ driver
def run(manifest):
    if not isinstance(manifest, dict):
        raise Refused("manifest is not a JSON object")
    cs2 = Cases(load_cases(manifest.get("dev2_cases"), "dev2"))
    cs3 = Cases(load_cases(manifest.get("dev3_cases"), "dev3"))
    cands = manifest.get("candidates")
    if not isinstance(cands, list) or not cands:
        raise Refused("no candidates in the manifest")
    names = [c.get("name") if isinstance(c, dict) else None for c in cands]
    bad = [n for n in names if n not in CANDIDATES]
    if bad:
        raise Refused(f"candidate(s) {bad} are not on the fixed list {list(CANDIDATES)}")
    if len(cands) != 1:
        raise Refused(f"exactly one candidate {list(CANDIDATES)} is judged; the manifest holds {names}")
    c = cands[0]
    n = c["name"]
    model = c.get("model")
    if model != MODEL:
        raise Refused(f"{n}: manifest model {model!r} is not {MODEL}")
    d2 = c.get("dev2") or {}
    p2 = load_scores(d2.get("pilot"), cs2, f"{n} dev2 pilot", "dev2", model, "pilot2")
    b2 = load_scores(d2.get("base"), cs2, f"{n} dev2 base", "dev2", model, "base")
    screens_ok, why_s = check_log(n, d2["pilot"])
    m, mb = cs2.metrics(p2), cs2.metrics(b2)
    ok, why = s1_eligible(m, mb, screens_ok)
    out = {"candidate": n, "model": model, "dev2": m, "base": mb, "screens_ok": screens_ok, "eligible": ok, "reasons": why + why_s}
    d3 = c.get("dev3")
    if not ok:   # stage 1 failed: NO-GO needs no dev3 result (any dev3 result that IS supplied is still validated and reported)
        a3 = None
        if isinstance(d3, dict) and d3.get("pilot"):
            a3 = cs3.metrics(load_scores(d3["pilot"], cs3, f"{n} dev3 pilot", "dev3", model, "pilot3"))["auroc"]
        out.update({"stage1": "not eligible", "winner": None, "dev3_auroc": a3, "decision": "NO-GO"})
        return out
    if not isinstance(d3, dict) or not d3.get("pilot"):
        raise Refused(f"incomplete: dev3 results of {n} are absent (stage 2 must be run before the gate decides)")
    a3 = cs3.metrics(load_scores(d3["pilot"], cs3, f"{n} dev3 pilot", "dev3", model, "pilot3"))["auroc"]
    go = s2_pass(m["auroc"], a3)
    out.update({"stage1": "eligible", "winner": n if go else None, "dev2_auroc": m["auroc"], "dev3_auroc": a3, "s2": go,
                "decision": "GO" if go else "NO-GO"})
    return out


def selftest():
    bad = []

    def check(label, cond):
        if not cond:
            bad.append(label)
    m = {"auroc": 0.69, "veto": 0.67, "bwins": 12.0}
    mb = {"auroc": 0.60, "veto": 0.62, "bwins": 13.0}
    check("eligible baseline", s1_eligible(m, mb, True)[0])
    check("screens fail", not s1_eligible(m, mb, False)[0])
    check("auroc below 0.685", not s1_eligible({**m, "auroc": 0.6849}, mb, True)[0])
    check("auroc at 0.685", s1_eligible({**m, "auroc": 0.685}, mb, True)[0])
    check("veto below floor", not s1_eligible({**m, "veto": 0.6597}, {**mb, "veto": 0.60}, True)[0])
    check("veto delta below 0.035", not s1_eligible(m, {**mb, "veto": 0.636}, True)[0])
    check("veto delta at 0.035", s1_eligible(m, {**mb, "veto": 0.635}, True)[0])
    check("auroc delta zero", not s1_eligible(m, {**mb, "auroc": 0.69}, True)[0])
    check("B wins base-2 ok", s1_eligible({**m, "bwins": 11.0}, mb, True)[0])
    check("B wins base-3 fails", not s1_eligible({**m, "bwins": 10.0}, mb, True)[0])
    check("s2 dev3 floor", s2_pass(0.72, 0.665) and not s2_pass(0.72, 0.6649))
    check("s2 mean floor", s2_pass(0.70, 0.67) and not s2_pass(0.69, 0.6799))
    check("one arm", CANDIDATES == ("K5d",))
    check("m1 name refused", FORBIDDEN_NAME.search("m1_cases.json") is not None and FORBIDDEN_NAME.search("vsp_t_cases.json") is not None
          and FORBIDDEN_NAME.search("vsp_dev2_cases.json") is None)
    print("k5 gate selftest " + ("PASS" if not bad else f"FAIL {bad}"))
    return 0 if not bad else 1


def write_once(path, dec):
    """Create path exclusively; an existing file is a refusal and is never touched."""
    try:
        with open(path, "x", encoding="utf-8") as f:
            f.write(json.dumps(dec, indent=1, default=str))
    except FileExistsError:
        raise Refused(f"decision file {path} exists (write-once)")
    except OSError as exc:
        raise Refused(f"cannot write decision file {path}: {exc}")


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--manifest")
    ap.add_argument("--out")
    ap.add_argument("--selftest", action="store_true")
    try:
        a = ap.parse_args(argv)
    except SystemExit:
        return 2
    if a.selftest:
        return selftest()
    if not a.manifest:
        print("refused: --manifest is required", file=sys.stderr)
        return 2
    try:
        if a.out and Path(a.out).exists():
            raise Refused(f"decision file {a.out} exists (write-once)")
        dec = run(read_json(a.manifest, "manifest"))
        if a.out:
            write_once(a.out, dec)
        print(f"{dec['decision']}: winner {dec.get('winner')}")
        return 0 if dec["decision"] == "GO" else 3
    except Refused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001  a refusal, never a traceback
        print(f"refused: internal error {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
