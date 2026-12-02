#!/usr/bin/env python3
"""Acceptance checker for the additive --pool-loss / --pool-bank trainer flags of scripts/imp_train.py (round 7, criterion C11, candidate T2).

Usage:  .venv/bin/python acceptance/improve/check_k7_train.py [--script F]     exit 0 only if everything holds. CPU only: no model, no GPU.

THE TRAINER CONTRACT (this checker is the spec):
  flags         --pool-loss W (float, default 0 = off) and --pool-bank M (int, default 0); --help lists both.
  class         ImpTrainer (the class of imp_train.py, defined in main() or at module level) keeps its compute_loss(self, model, inputs,
                return_outputs=False, num_items_in_batch=None). The checker lifts the class out with ast, executes it with the module's
                globals plus the names a, adv, mu, sd, pair_mode, strata, domains (a = argparse.Namespace with pair_loss, pool_loss, pool_bank) and
                a stub Trainer base, then drives compute_loss with a fake model on synthetic pair steps. So the class may read only module
                globals and those names; any other closure variable is a NameError here.
  pool term     on a pair step (2 sequences, V then S) with verdict-slot margins s_v, s_s = logit(VULNERABLE) - logit(SAFE) the loss gains
                W * pool / GA, GA = self.args.gradient_accumulation_steps (extra terms are scaled like the existing pair term), where
                pool = mean over the SAFE bank of softplus(-(s_v - b)) + mean over the VULNERABLE bank of softplus(-(b - s_s)).
                The banks are per class FIFO queues of the last M detached margins of EARLIER pair steps (the current pair is added after its
                term is computed; an empty bank contributes 0). The banks carry no gradient and never hold more than M entries.
  off           pool_loss 0 (any pool_bank): compute_loss returns exactly the loss of the 5fd0caa trainer (bit-identical value, gradients
                and statistics) on every synthetic sequence.
  train log     the JSON the trainer writes carries "pool_loss" (in flags) and "pool_terms" (like "pair_terms").
"""
from __future__ import annotations

import argparse
import ast
import importlib.util
import math
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

os.environ["CUDA_VISIBLE_DEVICES"] = ""
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import k7_common as C  # noqa: E402

ROOT = C.ROOT
OLD_REV = "5fd0caa"
GA = 4


def sp(x):
    return math.log1p(math.exp(-abs(x))) + max(x, 0.0)


def load_module(text, name):
    d = Path(tempfile.mkdtemp(prefix="k7train_"))
    f = d / f"{name}.py"
    f.write_text(text, encoding="utf-8", newline="\n")
    old = os.getcwd()
    os.chdir(ROOT)   # imp_train does sys.path.insert(0, "src")
    try:
        spec = importlib.util.spec_from_file_location(name, str(f))
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
    finally:
        os.chdir(old)
    return mod, ast.parse(text)


def lift_class(text, name, a):
    import torch  # noqa: F401
    mod, tree = load_module(text, name)
    cls = next((n for n in ast.walk(tree) if isinstance(n, ast.ClassDef) and n.name == "ImpTrainer"), None)
    if cls is None:
        raise RuntimeError("no class ImpTrainer in imp_train.py")
    g = dict(vars(mod))

    class StubTrainer:
        pass
    g.update(a=a, adv=None, mu=0.0, sd=1.0, pair_mode=True, strata=None, domains=None, Trainer=StubTrainer)
    exec(compile(ast.fix_missing_locations(ast.Module([cls], [])), name, "exec"), g)
    return g["ImpTrainer"]


def drive(Cls, steps, ga=GA):
    """run compute_loss + backward on each step (sv, ss, ce); returns losses, grads of the logits, the leaf logits, the class stats."""
    import torch
    inst = Cls.__new__(Cls)
    inst.args = SimpleNamespace(gradient_accumulation_steps=ga)
    losses, grads, leaves = [], [], []
    for sv, ss, ce in steps:
        logits = torch.zeros(2, 6, 4, dtype=torch.float32)
        logits[0, 2, 0], logits[1, 2, 0] = sv, ss
        logits.requires_grad_(True)
        ce_t = torch.tensor(float(ce), requires_grad=True)

        def model(**kw):
            return SimpleNamespace(loss=ce_t, logits=logits, hidden_states=None)
        inputs = {"labels": torch.tensor([[-100, -100, 5, 6, 7, 8]] * 2), "input_ids": torch.zeros(2, 6, dtype=torch.long),
                  "len_feat": torch.zeros(2), "vdiv": torch.tensor([1, 1]), "tidv": torch.tensor([0, 0]), "tids": torch.tensor([1, 1]),
                  "rank": torch.tensor([1, 2])}
        loss = inst.compute_loss(model, inputs)
        loss.backward()
        losses.append(float(loss.detach()))
        grads.append(None if logits.grad is None else logits.grad.clone())
        leaves.append(logits)
    return losses, grads, leaves, getattr(Cls, "stats", None)


def expected(steps, P, W, M, ga=GA):
    bv, bs, out = [], [], []
    for sv, ss, ce in steps:
        loss = ce + P * sp(-(sv - ss)) / ga
        pool = 0.0
        if bs:
            pool += sum(sp(-(sv - b)) for b in bs) / len(bs)
        if bv:
            pool += sum(sp(-(b - ss)) for b in bv) / len(bv)
        loss += W * pool / ga
        out.append(loss)
        bv.append(sv)
        bs.append(ss)
        del bv[:-M], bs[:-M]
    return out


STEPS = [(1.0, -0.5, 0.7), (2.0, 0.5, 0.6), (0.3, 0.8, 0.9), (-1.0, -2.0, 0.5), (0.0, 0.0, 0.4), (1.5, 1.4, 0.8), (-0.4, 0.9, 0.3)]


def rand_steps(n, seed):
    import numpy as np
    r = np.random.default_rng(seed)
    return [(float(r.normal(0, 1.5)), float(r.normal(0, 1.5)), float(r.uniform(0.2, 1.0))) for _ in range(n)]


def suite(script):
    F = []

    def fail(code, msg):
        F.append((code, " ".join(str(msg).split())[:300]))
    p = Path(script)
    if not p.is_file():
        return [("FILE", f"{p} does not exist")]
    text = p.read_text(encoding="utf-8")
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        return [("FILE", f"cannot parse {p}: {exc}")]
    # ---- flags
    r = subprocess.run([sys.executable, str(p), "--help"], cwd=str(ROOT), capture_output=True, text=True, timeout=600,
                       env={**os.environ, "CUDA_VISIBLE_DEVICES": ""})
    if "--pool-loss" not in r.stdout or "--pool-bank" not in r.stdout:
        fail("FLAGS", f"--help does not list --pool-loss and --pool-bank (exit {r.returncode}): {(r.stdout + r.stderr).strip()[-120:]}")
    defaults = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "add_argument" and n.args \
                and isinstance(n.args[0], ast.Constant) and n.args[0].value in ("--pool-loss", "--pool-bank"):
            kw = {k.arg: k.value for k in n.keywords}
            d = kw.get("default")
            defaults[n.args[0].value] = d.value if isinstance(d, ast.Constant) else "missing"
    for flag in ("--pool-loss", "--pool-bank"):
        if defaults.get(flag) not in (0, 0.0):
            fail("DEFAULT", f"{flag} default is {defaults.get(flag, 'not registered')!r}, want 0")
    # ---- train log keys
    keys = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    for k in ("pool_loss", "pool_terms"):
        if k not in keys:
            fail("LOG", f"the string key {k!r} does not occur (the train log must record pool_loss and pool_terms)")
    # ---- behaviour
    try:
        import torch  # noqa: F401
    except Exception as exc:   # noqa: BLE001
        return F + [("TORCH", f"torch is not importable: {exc}")]
    import subprocess as sp_
    old = sp_.run(["git", "show", f"{OLD_REV}:scripts/imp_train.py"], cwd=str(ROOT), capture_output=True, text=True)
    if old.returncode != 0:
        return F + [("BASE", f"git show {OLD_REV}:scripts/imp_train.py failed: {old.stderr.strip()[:100]}")]
    try:
        A = lambda pl, pw, pb: SimpleNamespace(pair_loss=pl, pool_loss=pw, pool_bank=pb, adv_length=0.0)  # noqa: E731
        OldCls = lambda pl: lift_class(old.stdout, "imp_train_5fd0caa", A(pl, 0.0, 0))  # noqa: E731
        NewCls = lambda pl, pw, pb: lift_class(text, "imp_train_new", A(pl, pw, pb))  # noqa: E731
        long_steps = rand_steps(40, 3)
        for label, pl, steps in (("pair loss 1, 7 steps", 1.0, STEPS), ("pair loss 0, 7 steps", 0.0, STEPS), ("pair loss 1, 40 random steps", 1.0, long_steps)):
            for pb in (0, 64):
                lo, go, _, so = drive(OldCls(pl), steps)
                ln, gn, _, sn = drive(NewCls(pl, 0.0, pb), steps)
                import torch
                if lo != ln:
                    fail("OFF_VALUE", f"{label}, --pool-bank {pb}: losses differ from the {OLD_REV} trainer: {lo[:3]} vs {ln[:3]}")
                elif any((x is None) != (y is None) or (x is not None and not torch.equal(x, y)) for x, y in zip(go, gn)):
                    fail("OFF_GRAD", f"{label}, --pool-bank {pb}: gradients differ from the {OLD_REV} trainer")
                elif {k: v for k, v in (so or {}).items()} != {k: v for k, v in (sn or {}).items() if k in (so or {})}:
                    fail("OFF_STATS", f"{label}, --pool-bank {pb}: the statistics lists differ from the {OLD_REV} trainer")
                elif any(len(v) for k, v in (sn or {}).items() if k not in (so or {})):
                    fail("OFF_STATS", f"{label}: pool statistics are recorded although --pool-loss is 0: {[k for k in sn if k not in so]}")
        for label, W, M, steps in (("W=1 M=64, 7 hand steps", 1.0, 64, STEPS), ("W=2.5 M=64, 7 hand steps", 2.5, 64, STEPS),
                                   ("W=1 M=3 (bank smaller than the run)", 1.0, 3, STEPS), ("W=1 M=64, 100 steps (FIFO cap)", 1.0, 64, rand_steps(100, 11)),
                                   ("W=1 M=8, 30 steps", 1.0, 8, rand_steps(30, 5))):
            want = expected(steps, 1.0, W, M)
            ln, gn, leaves, sn = drive(NewCls(1.0, W, M), steps)
            bad = [i for i, (x, y) in enumerate(zip(ln, want)) if abs(x - y) > 2e-5 * max(1.0, abs(y))]
            if bad:
                i = bad[0]
                fail("POOL_VALUE", f"{label}: step {i} loss {ln[i]:.6f}, hand-computed {want[i]:.6f} (first of {len(bad)} wrong steps)")
            # the term is really added: pool on vs off differ from step 2 on
            if W == 1.0 and M == 64 and len(steps) == 7:
                off = expected(steps, 1.0, 0.0, M)
                if abs(want[0] - off[0]) > 1e-12 or abs(want[1] - off[1]) < 1e-3:
                    raise C.FixtureError("fixture: the pool term must be absent at step 0 and visible at step 1")
        # ---- hand value, step 1 (bank = step 0 only)
        sv0, ss0, ce0 = STEPS[0]
        sv1, ss1, ce1 = STEPS[1]
        hand = ce1 + sp(-(sv1 - ss1)) / GA + (sp(-(sv1 - ss0)) + sp(-(sv0 - ss1))) / GA
        ln, _, _, _ = drive(NewCls(1.0, 1.0, 64), STEPS[:2])
        if abs(ln[1] - hand) > 2e-5:
            fail("POOL_HAND", f"step 1 loss {ln[1]:.6f}, hand-computed {hand:.6f} = ce + pair/GA + [softplus(-(s_v1 - s_s0)) + softplus(-(s_v0 - s_s1))]/GA")
        if abs(ln[0] - (ce0 + sp(-(sv0 - ss0)) / GA)) > 2e-5:
            fail("POOL_FIRST", f"step 0 loss {ln[0]:.6f}: with an empty bank the pool term must be 0")
        # ---- no gradient through the bank; gradient of the current margins is the analytic one
        import torch
        try:
            ln, gn, leaves, _ = drive(NewCls(1.0, 1.0, 64), STEPS)
        except Exception as exc:   # noqa: BLE001
            fail("DETACH", f"a second step raised {type(exc).__name__}: {exc} (the bank must hold detached values)")
        else:
            if any(x.grad is not None and k < len(leaves) - 1 and float(x.grad.abs().sum()) != float(gn[k].abs().sum()) for k, x in enumerate(leaves)):
                fail("DETACH", "a later step's backward changed an earlier step's gradient: the bank carries gradient")
            sv_t = torch.tensor(STEPS[-1][0], requires_grad=True)
            ss_t = torch.tensor(STEPS[-1][1], requires_grad=True)
            soft = torch.nn.functional.softplus
            bank_v = [s[0] for s in STEPS[:-1]]
            bank_s = [s[1] for s in STEPS[:-1]]
            pool = sum(soft(-(sv_t - b)) for b in bank_s) / len(bank_s) + sum(soft(-(b - ss_t)) for b in bank_v) / len(bank_v)
            tot = (soft(-(sv_t - ss_t)) + pool) / GA
            gv, gs = torch.autograd.grad(tot, (sv_t, ss_t))
            g = gn[-1]
            if abs(float(g[0, 2, 0]) - float(gv)) > 1e-5 or abs(float(g[1, 2, 0]) - float(gs)) > 1e-5 or abs(float(g[0, 2, 1]) + float(gv)) > 1e-5:
                fail("POOL_GRAD", f"gradient on the last step's margins is ({float(g[0, 2, 0]):.6f}, {float(g[1, 2, 0]):.6f}), analytic "
                                  f"({float(gv):.6f}, {float(gs):.6f}); the bank must act as constants")
            for k, x in enumerate(leaves[:-1]):
                if float(x.grad.abs().sum()) != float(gn[k].abs().sum()):
                    fail("DETACH", f"step {k}'s leaf gradient changed after its own backward")
                    break
        # ---- the class keeps its legacy statistics
        _, _, _, sn = drive(NewCls(1.0, 1.0, 64), STEPS)
        if not sn or len(sn.get("pair", [])) != len(STEPS) or len(sn.get("ce", [])) != len(STEPS):
            fail("STATS", f"ImpTrainer.stats lost the pair / ce lists: {({k: len(v) for k, v in sn.items()} if sn else sn)}")
    except C.FixtureError as exc:
        fail("FIXTURE", exc)
    except Exception as exc:   # noqa: BLE001
        import traceback
        fail("RUN", f"{type(exc).__name__}: {exc} | {traceback.format_exc().strip().splitlines()[-3:]}")
    return F


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--script", default=str(ROOT / "scripts/imp_train.py"))
    a = ap.parse_args(argv)
    return C.report("check_k7_train", suite(a.script))


if __name__ == "__main__":
    sys.exit(main())
