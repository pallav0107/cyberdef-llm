# VSP-SFT round 4: stage-1 screen record

Written 2026-12-01 15:20 AEDT, before any stage-1 dev2, dev3 or VSP-T score of any round-4 candidate was read.

## Candidates

| | Model | Status | Runs (pilot / base) |
|---|---|---|---|
| A1 | Qwen/Qwen2.5-32B-Instruct | screened | 46305826439 / 46305840210 |
| A2 | Qwen/Qwen2.5-Coder-32B-Instruct | screened (template check PASS) | 46503476631 / 46503506611 |
| B1 | Qwen/Qwen2.5-14B-Instruct | screened | 46305853144 / 46305865118 |
| B2 | Qwen2.5-Coder-7B-Instruct | screened | 46305877407 / 46305888941 |
| C1 | Qwen/Qwen3-Coder-30B-A3B-Instruct | **not screened** | none |
| C2 | deepseek-ai/DeepSeek-R1-Distill-Qwen-32B | not screened (not in the addendum run set) | none |

## C1: not screened

- Weights downloaded to Spark (rev b2cff646, 16/16 shards). Template check PASS (chat_template sha256 5a38bfa05833...).
- 20-step smoke (exact CI K4b pilot recipe, --epochs 0.098 = 20 of 408 optimizer steps, under the Spark CI lock,
  trainer sha256 1ae427cb2e75bafa) failed before the first step: building the LoRA adapter raised
  `ValueError: lora.ParamWrapper does not work with lora_dropout != 0.` (peft 0.21.2, transformers 5.22.2,
  torch 2.14.0). The recipe fixes lora_dropout=0.05 and targets gate_proj/up_proj/down_proj, which in this MoE model
  are fused expert parameters that peft can only wrap with dropout 0. Changing dropout or target modules would change
  the recipe, so the smoke check fails and C1 is recorded as not screened, as the note provides. Not a deviation.
- Log: results/a6_screen/a6_smoke_c1.log (sha256 ff32f00e79815df0...). No adapter was written.

## Disclosures

- Every stage-1 run (A1, A2, B1, B2, pilot and base) reports failure in GitHub only at step "8. Upload": the
  upload-artifact signed URL expired (> 1 h) on the saturated uplink. All earlier steps succeeded. The gate uses the
  files on Spark; each result file sha256 equals result_sha256 in its provenance file, and each pilot train log
  carries its own run id (flags.meta run= equals provenance ci.run_id).
- 29 Nov: six foreign spark.yml runs failed at Plan because a 28 Nov gpu.yml run from a dirty box tree overwrote the
  box code manifest; fixed by scripts/ci_sync_spark.sh from a clean worktree before the 30 Nov dispatch.
- A2 runs were at 9aa2161 (61d88b4 + the addendum document only; no code change).

## Next

The gate (scripts/imp_a6_gate.py) runs on A1, A2, B1, B2 with the K4b-27B reference.
