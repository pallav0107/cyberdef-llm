#!/usr/bin/env python3
"""Round-8 stage 2a scorer: the untrained base model's zero-shot verdict probability on advisory-conditioned presence verification (formulation c4).

  python scripts/r8_adv_score.py --model Qwen/Qwen3.8-27B --cases-file results/k8/x1_adv_cases.json --out results/ci_ev_<slug>_x1advown.json [--meta TEXT]

Each case is scored from ITS OWN scrubbed advisory description and ITS OWN code only (a single case, never its sibling), with the base model and no adapter,
by the selective / verdict-logit scorer of scripts/imp_selective.py, which is imported (not copied, not modified): model loading and quantisation
(model_io.load_hf), the chat prompt, and the VERDICT logits (selective_eval.mean_logp). The ONLY difference from imp_selective is the user message: the
fixed advisory block below is put in front of the unchanged imp_selective user message. The result has the schema of every ci_ev_* result file.

Legitimacy: a score is a function of (code, description) and the frozen model, nothing else. score_one / build_user take only those; the label is read
only to be copied into the output row (run / record_row); pair, project, sibling and every other field are never read. Output is write-once.
Acceptance: acceptance/improve/check_k8_stage2a.py (static check of this file included).
"""
import argparse
import json
import math
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODEL = "Qwen/Qwen3.8-27B"
ADVISORY_TEMPLATE = "Advisory: %s\n\n"   # the advisory block: "Advisory: <description>", then a blank line, then the unchanged imp_selective user message


def load_imp():
    """import scripts/imp_selective.py (torch and the model stack load here, not at module level)."""
    sys.path.insert(0, str(ROOT / "src"))
    sys.path.insert(0, str(ROOT / "scripts"))
    import imp_selective
    return imp_selective


def build_user(imp, code, description):
    return ADVISORY_TEMPLATE % description + imp.make_user(code)


def score_one(imp, model, tok, code, description):
    """p_vuln of one case: the verdict-logit scoring of imp_selective on the advisory user message."""
    prompt_ids = imp._ids(imp.model_io.chat_prompt(tok, imp.SYSTEM, build_user(imp, code, description), tensors=False))
    sv = imp.se.mean_logp(model, tok, prompt_ids, imp.se.CAND["VULNERABLE"])
    ss = imp.se.mean_logp(model, tok, prompt_ids, imp.se.CAND["SAFE"])
    return 1.0 / (1.0 + math.exp(max(-50, min(50, ss - sv))))


def record_row(case_id, label, p):
    pred = "VULNERABLE" if p >= 0.5 else "SAFE"
    return {"id": case_id, "label": label, "pred": pred, "p_vuln": round(p, 6), "conf": round(max(p, 1 - p), 6), "correct": int(pred == label)}


def run(imp, model, tok, cases, model_name, cases_file, meta, header=None):
    header = header or {}
    per, scores, labels, confs, correct = [], [], [], [], []
    t0 = time.time()
    for i, c in enumerate(cases):
        p = score_one(imp, model, tok, c["code"], c["description"])
        row = record_row(c["id"], c["label"], p)
        per.append(row)
        scores.append(p)
        labels.append(1 if row["label"] == "VULNERABLE" else 0)
        confs.append(row["conf"])
        correct.append(row["correct"])
        if i % 200 == 0:
            print(f"[r8_adv_score] {i}/{len(cases)} {time.time() - t0:.0f}s", flush=True)
    n = len(per)
    se = imp.se
    return {"benchmark": cases_file, "dataset": "cases_file", "eval_split": header.get("split"), "method": "logprob-scored verdict (imp_selective), advisory block prepended",
            "pool": header.get("pool", {}), "model": model_name, "adapter": None, "suffix": "", "meta": meta, "seed": header.get("seed", 0), "n": n,
            "n_per_class": n // 2, "max_chars": 6000, "accuracy": round(sum(correct) / n, 4), "auroc": se.auroc(scores, labels),
            "ece": se.ece(confs, correct), "risk_coverage": se.risk_coverage(confs, correct, [0.1, 0.2, 0.25, 0.3, 0.4, 0.5, 0.75, 1.0]),
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "cases_file": cases_file, "per_case": per}


def refuse(msg):
    print(f"r8_adv_score: refused: {msg}", file=sys.stderr)
    return 2


def main(argv=None, imp=None):
    ap = argparse.ArgumentParser(description="advisory-conditioned zero-shot verdict scoring of the base model (round 8 stage 2a)")
    ap.add_argument("--model", required=True)
    ap.add_argument("--cases-file", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--meta", default="")
    a = ap.parse_args(argv)
    if a.model != MODEL:
        return refuse(f"the model is {MODEL} only (got {a.model!r})")
    out = Path(a.out)
    if out.exists():
        return refuse(f"{out} exists (one result per set; a defect re-run needs the file moved aside by hand)")
    try:
        cf = json.loads(Path(a.cases_file).read_text(encoding="utf-8"))
        cases = cf["cases"]
        bad = [i for i, c in enumerate(cases) if not isinstance(c.get("description"), str) or not isinstance(c.get("code"), str)]
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        return refuse(f"cannot read cases from {a.cases_file}: {e}")
    if not cases or bad:
        return refuse(f"{len(bad)} case(s) have no string code / description (first index {bad[:1]}): an advisory case file is required")
    imp = imp or load_imp()
    model, tok = imp.model_io.load_hf(a.model, adapter=None)
    model.eval()
    res = run(imp, model, tok, cases, a.model, a.cases_file, a.meta, {k: v for k, v in cf.items() if k != "cases"})
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "x", encoding="utf-8", newline="\n") as fh:
        json.dump(res, fh, indent=1)
    print(f"[r8_adv_score] model={a.model} adapter=None cases={a.cases_file} n={res['n']} acc={res['accuracy']} auroc={res['auroc']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
