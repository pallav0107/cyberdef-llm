#!/usr/bin/env python3
"""Round-8 stage 3a scorer: a stage 3a LoRA adapter (adv_sft_s0 / s1 / s2) scored on the advisory-conditioned X1 cases.

  python scripts/r8_adv_score_3a.py --model Qwen/Qwen3.8-27B --adapter out/imp_adv_sft_s<0|1|2> --cases-file results/k8/x1_adv[_foreign]_cases.json --out O [--meta T]

The prompt, the scoring and the result schema are those of scripts/r8_adv_score.py (imported, not copied, not modified: build_user / score_one / record_row / run). The ONE
difference is that the model is loaded with the adapter, and the result records it (adapter = the path). Refuses (exit 2, nothing loaded): another model, a missing or other
adapter, a cases file that is not the own / foreign X1 advisory file, an existing --out, a case without a string description. Output is write-once.
Acceptance: acceptance/improve/check_k8_stage3a.py.
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import r8_adv_score as base  # noqa: E402

MODEL = base.MODEL
ADAPTERS = ("out/imp_adv_sft_s0", "out/imp_adv_sft_s1", "out/imp_adv_sft_s2")
CASE_FILES = ("results/k8/x1_adv_cases.json", "results/k8/x1_adv_foreign_cases.json")


def refuse(msg):
    print(f"r8_adv_score_3a: refused: {msg}", file=sys.stderr)
    return 2


def main(argv=None, imp=None):
    ap = argparse.ArgumentParser(description="advisory-conditioned verdict scoring of a stage 3a adapter (round 8 stage 3a)")
    ap.add_argument("--model", required=True)
    ap.add_argument("--adapter", required=True)
    ap.add_argument("--cases-file", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--meta", default="")
    a = ap.parse_args(argv)
    if a.model != MODEL:
        return refuse(f"the model is {MODEL} only (got {a.model!r})")
    adapter = Path(a.adapter).as_posix()
    if adapter not in ADAPTERS:
        return refuse(f"the adapter is one of {', '.join(ADAPTERS)} (got {a.adapter!r})")
    if not (Path(adapter) / "adapter_config.json").is_file():
        return refuse(f"{adapter} is not a trained adapter directory (no adapter_config.json)")
    if Path(a.cases_file).as_posix() not in CASE_FILES:
        return refuse(f"the cases file is the own or the foreign X1 advisory file ({', '.join(CASE_FILES)}; got {a.cases_file!r})")
    out = Path(a.out)
    if out.exists():
        return refuse(f"{out} exists (one result per (tag, set); a defect re-run needs the file moved aside by hand)")
    try:
        cf = json.loads(Path(a.cases_file).read_text(encoding="utf-8"))
        cases = cf["cases"]
        bad = [i for i, c in enumerate(cases) if not isinstance(c.get("description"), str) or not isinstance(c.get("code"), str)]
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        return refuse(f"cannot read cases from {a.cases_file}: {e}")
    if not cases or bad:
        return refuse(f"{len(bad)} case(s) have no string code / description (first index {bad[:1]}): an advisory case file is required")
    imp = imp or base.load_imp()
    model, tok = imp.model_io.load_hf(a.model, adapter=adapter)
    model.eval()
    res = base.run(imp, model, tok, cases, a.model, a.cases_file, a.meta, {k: v for k, v in cf.items() if k != "cases"})
    res["adapter"] = adapter
    res["method"] = "logprob-scored verdict (imp_selective), advisory block prepended, stage 3a adapter"
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "x", encoding="utf-8", newline="\n") as fh:
        json.dump(res, fh, indent=1)
    print(f"[r8_adv_score_3a] model={a.model} adapter={adapter} cases={a.cases_file} n={res['n']} acc={res['accuracy']} auroc={res['auroc']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
