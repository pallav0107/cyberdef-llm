#!/usr/bin/env python3
"""Acceptance checker for scripts/imp_k7_ensemble.py (round 7, criterion C4) and the single-function legitimacy of the scorer.

Usage:  .venv/bin/python acceptance/improve/check_k7_ensemble.py [--script F] [--scorer F]     exit 0 only if everything holds

THE ENSEMBLE CONTRACT (this checker is the spec; plan section 1 "E9 definition" and the Legitimacy rule):
  module scripts/imp_k7_ensemble.py (pure python, no torch, importable by path):
    ADAPTERS   tuple of exactly the 9 pinned adapters, in this order: vsp_sft_r1, vsp_sft_r1_s1, vsp_sft_r1_s2, vsp_sft_r2, vsp_sft_r2_s1,
               vsp_sft_r2_s2, vsp_final_k4b, vsp_final_k4b_s1, vsp_final_k4b_s2_r2 (the base "" and vsp_final_k4b_s2 are not members)
    CLIP       == 1e-6
    score_row(p9) -> float     z = mean over the 9 values of ln(p / (1 - p)), p clipped to [1e-6, 1 - 1e-6]; ValueError unless exactly 9
                               finite numbers in [0, 1] (bool and NaN are refused)
    ensemble(arms) -> {id: z}  arms = {tag: [{"id": ..., "p_vuln": ..., <anything else>}, ...]}: exactly the 9 ADAPTERS as keys (no base, no
                               extra key, no missing key) and the same id set under every tag, else ValueError. It reads ONLY "id" and
                               "p_vuln" of a row (a row whose other keys raise on access still scores), takes no weights / temperature /
                               rank argument, and the score of a row never depends on any other row: scoring a row alone, in any order, or
                               inside a larger batch gives the same number (no set-level statistic, no rank transform, no normalisation).
    the command line accepts only --selftest and nothing in the module computes or prints an AUROC.
  The scorer scripts/imp_selective.py (untouched since round 6) is checked statically: p_vuln of a case depends on that case's "code" alone
  (plus parameters fixed in advance), never on the label, pair, project or any other row.
"""
from __future__ import annotations

import argparse
import ast
import importlib.util
import inspect
import math
import re
import subprocess
import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import k7_common as C  # noqa: E402

BAD_NAMES = ("weight", "temperature", "rankdata", "argsort", "median", "percentile", "quantile", "zscore", "softmax", "auroc", "roc_auc",
             "normalis", "normaliz", "standardi", "calibrat", "platt", "isotonic")
BAD_KEYS = ("label", "pair", "project", "cwe", "source", "code", "lines")


def load(path):
    spec = importlib.util.spec_from_file_location("imp_k7_ensemble_under_test", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Trap(dict):
    """a result row that explodes when anything but id / p_vuln is read."""

    def _chk(self, k):
        if k not in ("id", "p_vuln"):
            raise AssertionError(f"read forbidden row field {k!r}")

    def __getitem__(self, k):
        self._chk(k)
        return dict.__getitem__(self, k)

    def get(self, k, d=None):
        self._chk(k)
        return dict.get(self, k, d)

    def __iter__(self):
        raise AssertionError("iterated a result row")

    def keys(self):
        raise AssertionError("listed the keys of a result row")

    def items(self):
        raise AssertionError("listed the items of a result row")

    def values(self):
        raise AssertionError("listed the values of a result row")


def close(a, b, tol=1e-9):
    return isinstance(a, (int, float)) and not isinstance(a, bool) and math.isfinite(a) and abs(a - b) <= tol


def arms_from(ps_by_tag, ids, extra=True):
    out = {}
    for t, ps in ps_by_tag.items():
        out[t] = [({"id": i, "p_vuln": p, "label": "VULNERABLE" if k % 2 == 0 else "SAFE", "pair": f"p{k // 2}", "project": "x/y",
                    "pred": "SAFE", "conf": 0.5} if extra else {"id": i, "p_vuln": p}) for k, (i, p) in enumerate(zip(ids, ps))]
    return out


def suite(path, scorer):
    F = []

    def fail(code, msg):
        F.append((code, " ".join(str(msg).split())[:300]))
    p = Path(path)
    if not p.is_file():
        return [("FILE", f"{p} does not exist (not built yet)")]
    try:
        src, tree = C.parse_src(p)
    except (OSError, SyntaxError, ValueError) as exc:
        return [("FILE", f"cannot parse {p}: {type(exc).__name__}: {exc}")]
    # ---- static
    extra = C.flag_consts(tree) - {"--selftest"}
    if extra:
        fail("STATIC_FLAGS", f"command-line options beyond --selftest: {sorted(extra)}")
    for s in C.static_scan(p, banned_names=BAD_NAMES, banned_keys=BAD_KEYS):
        fail("STATIC_LEGIT", f"{s} (a weight / rank / calibration / set-level statistic / non-code field)")
    S = C.str_consts(tree)
    for want in C.ALL9:
        if want not in S:
            fail("STATIC_ADAPTERS", f"the adapter literal {want!r} does not occur")
    if not any(isinstance(x, float) and abs(x - 1e-6) < 1e-15 for x in C.float_consts(tree)):
        fail("STATIC_CLIP", "the float literal 1e-06 (the clip) does not occur")
    r = subprocess.run([sys.executable, "-I", str(p), "--selftest"], capture_output=True, text=True, timeout=300, cwd=str(p.parent))
    if r.returncode != 0:
        fail("SELFTEST", f"--selftest exit {r.returncode}: {(r.stdout + r.stderr).strip()[-160:]}")
    if re.search(r"auroc|roc_auc", r.stdout + r.stderr, re.I):
        fail("NO_AUROC", "the module prints an AUROC")
    try:
        M = load(p)
    except Exception as exc:   # noqa: BLE001
        return F + [("IMPORT", f"{type(exc).__name__}: {exc}")]
    if tuple(getattr(M, "ADAPTERS", ())) != tuple(C.ALL9):
        fail("ADAPTERS", f"ADAPTERS is {getattr(M, 'ADAPTERS', None)!r}, want the 9 pinned adapters in ALL9 order")
    if getattr(M, "CLIP", None) != 1e-6:
        fail("CLIP", f"CLIP is {getattr(M, 'CLIP', None)!r}, want 1e-06")
    for nm in ("score_row", "ensemble"):
        if not callable(getattr(M, nm, None)):
            return F + [("API", f"{nm} is missing")]
    for nm in ("score_row", "ensemble"):
        for pn in inspect.signature(getattr(M, nm)).parameters:
            if any(b in pn.lower() for b in ("weight", "temp", "rank", "scale", "alpha", "base", "clip")):
                fail("NO_WEIGHTS", f"{nm} takes a parameter {pn!r}")
    # ---- hand-computable values
    ln9 = math.log(9.0)
    cases = [("all 0.5", [0.5] * 9, 0.0), ("all 0.9", [0.9] * 9, ln9),
             ("all 0.1", [0.1] * 9, -ln9),
             ("one 0.999999, eight 0.5", [0.999999] + [0.5] * 8, math.log(0.999999 / 1e-6) / 9),
             ("mean of logits, not logit of mean", [0.9, 0.1, 0.8, 0.2, 0.7, 0.3, 0.6, 0.4, 0.5], 0.0),
             ("one 0.99, eight 0.5", [0.99] + [0.5] * 8, math.log(99.0) / 9)]
    for name, p9, want in cases:
        try:
            got = M.score_row(p9)
        except Exception as exc:   # noqa: BLE001
            fail("E9_VALUE", f"{name}: raised {type(exc).__name__}: {exc}")
            continue
        if not close(got, want, 1e-9):
            fail("E9_VALUE", f"{name}: score_row = {got!r}, want {want!r}")
    big = math.log((1 - 1e-6) / 1e-6)
    for name, p9, want in (("p = 0 is clipped to 1e-6 (not -inf / not 1e-9)", [0.0] + [0.5] * 8, -big / 9),
                           ("p = 1 is clipped to 1 - 1e-6", [1.0] + [0.5] * 8, big / 9),
                           ("p = 1e-9 clipped like 0", [1e-9] + [0.5] * 8, -big / 9),
                           ("p = 2e-6 is NOT clipped", [2e-6] + [0.5] * 8, math.log(2e-6 / (1 - 2e-6)) / 9),
                           ("p = 1e-6 exactly", [1e-6] + [0.5] * 8, -big / 9),
                           ("p = 0 and p = 1 cancel", [0.0, 1.0] + [0.5] * 7, 0.0),
                           ("nine extremes", [0.0] * 4 + [1.0] * 5, big / 9)):
        try:
            got = M.score_row(p9)
        except Exception as exc:   # noqa: BLE001
            fail("E9_CLIP", f"{name}: raised {type(exc).__name__}: {exc}")
            continue
        if not close(got, want, 1e-9):
            fail("E9_CLIP", f"{name}: score_row = {got!r}, want {want!r}")
    rng = np.random.default_rng(7)
    for k in range(20):
        p9 = [float(x) for x in rng.uniform(0.01, 0.99, 9)]
        perm = [p9[i] for i in rng.permutation(9)]
        try:
            a, b = M.score_row(p9), M.score_row(perm)
        except Exception as exc:   # noqa: BLE001
            fail("E9_WEIGHTS", f"random row raised {type(exc).__name__}: {exc}")
            break
        if not (close(a, C.e9_z(p9), 1e-9) and close(a, b, 1e-12)):
            fail("E9_WEIGHTS", f"row {k}: score {a!r} vs independent {C.e9_z(p9)!r} / permuted {b!r} (equal weights, no order effect)")
            break
    # ---- refusals of score_row
    for name, p9 in (("8 values", [0.5] * 8), ("10 values (a base arm)", [0.5] * 10), ("NaN", [float("nan")] + [0.5] * 8),
                     ("p above 1", [1.2] + [0.5] * 8), ("p below 0", [-0.1] + [0.5] * 8), ("a bool", [True] + [0.5] * 8),
                     ("a string", ["0.5"] + [0.5] * 8), ("empty", [])):
        try:
            M.score_row(p9)
            fail("REFUSE_ROW", f"score_row accepted {name}")
        except (ValueError, TypeError):
            pass
        except Exception as exc:   # noqa: BLE001
            fail("REFUSE_ROW", f"{name}: raised {type(exc).__name__}, want ValueError")
    # ---- ensemble: row independence (single-function legitimacy)
    n = 40
    ids = [f"r{i}" for i in range(n)]
    ps = {t: [float(x) for x in rng.uniform(0.001, 0.999, n)] for t in C.ALL9}
    for t in C.ALL9[:3]:   # extremes in the data
        ps[t][3], ps[t][4] = 0.0, 1.0
    want = {i: C.e9_z([ps[t][k] for t in C.ALL9]) for k, i in enumerate(ids)}
    try:
        z = M.ensemble(arms_from(ps, ids))
    except Exception as exc:   # noqa: BLE001
        return F + [("ENSEMBLE", f"ensemble raised {type(exc).__name__}: {exc}")]
    if not isinstance(z, dict) or set(z) != set(ids):
        fail("ENSEMBLE", f"ensemble returned {type(z).__name__} with keys {sorted(z)[:3] if isinstance(z, dict) else z!r}, want one score per id")
    elif any(not close(z[i], want[i], 1e-9) for i in ids):
        bad = next(i for i in ids if not close(z[i], want[i], 1e-9))
        fail("E9_VALUE", f"ensemble score of {bad} is {z[bad]!r}, want {want[bad]!r}")
    else:
        for k in (0, 3, 4, 17, 39):   # one row alone
            solo = {t: [ps[t][k]] for t in C.ALL9}
            try:
                zs = M.ensemble(arms_from(solo, [ids[k]]))
            except Exception as exc:   # noqa: BLE001
                fail("ROW_ALONE", f"scoring {ids[k]} alone raised {type(exc).__name__}: {exc}")
                break
            if not close(zs.get(ids[k]), z[ids[k]], 1e-12):
                fail("ROW_ALONE", f"{ids[k]} alone scores {zs.get(ids[k])!r} but {z[ids[k]]!r} inside the batch (a set-level statistic)")
                break
        perm = [int(i) for i in rng.permutation(n)]
        shuf = {t: [ps[t][i] for i in perm] for t in C.ALL9}
        arms2 = arms_from(shuf, [ids[i] for i in perm])
        # a different row order PER ARM as well (ids matched by id, not by position)
        for t in C.ALL9[::2]:
            arms2[t] = list(reversed(arms2[t]))
        try:
            z2 = M.ensemble(arms2)
            if any(not close(z2.get(i), z[i], 1e-12) for i in ids):
                fail("ROW_ORDER", "a shuffled row order (or a different order per arm) changes a score: arms must be joined by id")
        except Exception as exc:   # noqa: BLE001
            fail("ROW_ORDER", f"shuffled input raised {type(exc).__name__}: {exc}")
        half = {t: ps[t][:20] for t in C.ALL9}
        try:
            zh = M.ensemble(arms_from(half, ids[:20]))
            if any(not close(zh.get(i), z[i], 1e-12) for i in ids[:20]):
                fail("ROW_BATCH", "the first 20 rows score differently in a batch of 20 than in a batch of 40")
            ex = {t: ps[t] + [0.9999] * 60 for t in C.ALL9}
            ze = M.ensemble(arms_from(ex, ids + [f"x{i}" for i in range(60)]))
            if any(not close(ze.get(i), z[i], 1e-12) for i in ids):
                fail("ROW_BATCH", "adding 60 more rows changes the score of an existing row (a set-level statistic)")
        except Exception as exc:   # noqa: BLE001
            fail("ROW_BATCH", f"raised {type(exc).__name__}: {exc}")
    # ---- only id and p_vuln are read
    try:
        zt = M.ensemble({t: [Trap({"id": i, "p_vuln": p, "label": "x", "pair": "y", "project": "z"}) for i, p in zip(ids, ps[t])]
                         for t in C.ALL9})
        if any(not close(zt.get(i), want[i], 1e-9) for i in ids):
            fail("ONLY_ID_P", "scores change when rows are wrapped so that only id / p_vuln are readable")
    except AssertionError as exc:
        fail("ONLY_ID_P", f"ensemble {exc}")
    except Exception as exc:   # noqa: BLE001
        fail("ONLY_ID_P", f"ensemble raised {type(exc).__name__}: {exc}")
    try:
        zl = M.ensemble(arms_from(ps, ids, extra=False))
        if any(not close(zl.get(i), want[i], 1e-9) for i in ids):
            fail("ONLY_ID_P", "rows without label / pair / project fields score differently")
    except Exception as exc:   # noqa: BLE001
        fail("ONLY_ID_P", f"rows without label / pair / project raised {type(exc).__name__}: {exc}")
    # ---- ensemble refusals
    def refused(name, arms, **kw):
        try:
            M.ensemble(arms, **kw)
            fail("REFUSE_ARMS", f"ensemble accepted {name}")
        except (ValueError, TypeError, KeyError):
            pass
        except Exception as exc:   # noqa: BLE001
            fail("REFUSE_ARMS", f"{name}: raised {type(exc).__name__}, want ValueError")
    ok = arms_from(ps, ids)
    refused("a weights argument", ok, weights=[1] * 9)
    refused("a temperature argument", ok, temperature=2.0)
    a = dict(ok)
    a.pop(C.ALL9[0])
    refused("8 arms", a)
    a = dict(ok)
    a[""] = ok[C.ALL9[0]]
    refused("a base arm under the blank tag", a)
    a = dict(ok)
    a["base"] = ok[C.ALL9[0]]
    refused("a base arm under the tag 'base'", a)
    a = dict(ok)
    a[C.REFUSED_ADAPTER] = a.pop(C.ALL9[6])
    refused("vsp_final_k4b_s2 in place of vsp_final_k4b", a)
    a = dict(ok)
    a["vsp_k7_t1"] = ok[C.ALL9[0]]
    refused("a K7 challenger adapter as a tenth arm", a)
    a = dict(ok)
    a["vsp_sft_r1_x"] = a.pop("vsp_sft_r1")
    refused("an unknown tag in place of a member", a)
    a = dict(ok)
    a[C.ALL9[2]] = ok[C.ALL9[2]][:-1]
    refused("one arm missing a row", a)
    a = dict(ok)
    a[C.ALL9[2]] = [dict(r, id=r["id"] + "x") if k == 0 else r for k, r in enumerate(ok[C.ALL9[2]])]
    refused("one arm with another id set", a)
    a = dict(ok)
    a[C.ALL9[5]] = [dict(ok[C.ALL9[5]][0])] + ok[C.ALL9[5]][:-1]
    refused("one arm with a duplicated id", a)
    for name, bad in (("a NaN p_vuln", float("nan")), ("p_vuln above 1", 1.5), ("p_vuln below 0", -0.5), ("a bool p_vuln", True),
                      ("a string p_vuln", "0.4"), ("None", None)):
        a = dict(ok)
        a[C.ALL9[1]] = [dict(r, p_vuln=bad) if k == 7 else r for k, r in enumerate(ok[C.ALL9[1]])]
        refused(name, a)
    # ---- the scorer: p_vuln of a case is a function of that case's code alone
    F += scorer_fail(scorer)
    return F


FORBIDDEN_DEPS = {"cases", "cf", "per", "scores", "labels", "confs", "correct", "n", "res", "t0"}


def scorer_fail(path):
    """static taint of imp_selective.py: every name feeding `p` inside the per-case loop is traced back; the only case field it may read is
    "code" and it may not touch any collection built from other rows."""
    p = Path(path)
    if not p.is_file():
        return [("SCORER", f"{p} does not exist")]
    src, tree = C.parse_src(p)
    main = next((n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "main"), None)
    loop = next((n for n in ast.walk(main) if isinstance(n, ast.For)), None) if main else None
    if loop is None:
        return [("SCORER", "no per-case loop in imp_selective.main")]
    assigns = {}
    for n in ast.walk(main):
        if isinstance(n, ast.Assign):
            for t in n.targets:
                for nm in ast.walk(t):
                    if isinstance(nm, ast.Name):
                        assigns.setdefault(nm.id, []).append(n.value)
    loop_var = loop.target.id if isinstance(loop.target, ast.Name) else None
    if "p" not in assigns:
        return [("SCORER", "no assignment to p in the scorer")]
    seen, todo, keys, deps = set(), ["p"], set(), set()
    while todo:
        nm = todo.pop()
        if nm in seen:
            continue
        seen.add(nm)
        for val in assigns.get(nm, []):
            for sub in ast.walk(val):
                if isinstance(sub, ast.Name):
                    deps.add(sub.id)
                    todo.append(sub.id)
                if isinstance(sub, ast.Subscript) and isinstance(sub.value, ast.Name) and isinstance(sub.slice, ast.Constant):
                    keys.add((sub.value.id, sub.slice.value))
    F = []
    for v, k in sorted(keys, key=str):
        if v in ("c", loop_var) and k != "code":
            F.append(("SCORER_FIELD", f"p_vuln depends on case field {k!r}; only 'code' is allowed"))
    bad = sorted(deps & FORBIDDEN_DEPS)
    if bad:
        F.append(("SCORER_SET", f"p_vuln depends on set-level / sibling names {bad}"))
    return F


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--script", default=str(C.ROOT / "scripts/imp_k7_ensemble.py"))
    ap.add_argument("--scorer", default=str(C.ROOT / "scripts/imp_selective.py"))
    a = ap.parse_args(argv)
    return C.report("check_k7_ensemble", suite(a.script, a.scorer))


if __name__ == "__main__":
    sys.exit(main())
