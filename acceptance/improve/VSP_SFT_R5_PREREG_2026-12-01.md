# Round 5 (K5d): external fix pairs, dev2 screen, dev3 confirmation, finals on the live benchmark M1

Committed 2026-12-01, before any K5d item file has been trained into a model and before any K5d score exists on dev2,
dev3 or M1. No model has ever been scored on M1.

## Status of the round-4 closure (owner decision)

Round 4 (VSP_SFT_R4_PREREG_2026-11-28.md) closed the VSP-T family after its NO-GO ("Further work needs a new held-out
test set (the live benchmark M1 is reserved for that) and its own pre-registration"). Owner, 2026-12-01, chose this
route: a new family whose test set is M1. VSP-T is never scored in this round and stays closed; the attempt-6 VSP-T
slot is not used. Any claim from this round is a claim about M1, not VSP-T.

## Hypothesis and the one variable

H: the K4b recipe on Qwen/Qwen3.8-27B, with the training file extended by leak-filtered PrimeVul fix pairs, scores
higher than the K4b-27B pilot on dev2 (0.6074, veto 0.6598, run 45185319205; untrained base 0.5365).

Only the items file changes. scripts/imp_train.py, src/cyberdef/imp_pairs.py, scripts/imp_selective.py,
scripts/imp_verdict.py and the flags (PAIR_DOM: --val-per-class 5 --pair-batches --pair-loss 1 --pair-sampler
balanced_by_domain; 2 epochs, lr 1e-4, 4-bit QLoRA) are byte-identical to 7827fec (check_k5_untouched.py).

Why this variable (architect diagnosis, 2026-12-01): every tuned model gains on stratum A (fix longer) and stays at
base on stratum B (vulnerable longer); the balanced-by-domain sampler caps non-linux use at twice the 44 available
non-linux B pairs, so 76% of pilot steps are linux while dev2, dev3 and the test sets are non-linux. K5d adds 95
non-linux B pairs (pilot file: 1,260 pairs per epoch vs 814; PAIR_STEPS 2,520).

## Data (fixed; sha256 pinned in acceptance/improve/k5_pins.json; files untracked)

Sources: the K4b items files (byte-identical inside each K5d file) + colin/PrimeVul primevul_train_paired.jsonl.
No other source, no item derived from a commercial API. Builder scripts/imp_build_vsp_k5.py (no arguments). Drop
rules in order: (1) either side >= 4,000 chars after strip_comments, or identical sides; (2) repository identity
(normalised, alias table acceptance/improve/k5_alias_table.json) equal to a VSP-T, dev2 or dev3 project or a
FORK_PROJECTS entry; (3) commit in VulSpot (all splits) or M1; (4) normalised code hash equal to any VulSpot or M1
function; (5) raw or identifier-normalised token Jaccard >= 0.5 to any VSP-T, dev2, dev3 or M1 function; (6) at most
40 pairs per project. Counts: 3,789 candidates; drops 1,070 / 1,268 / 562 / 31 / 6 / 246; kept 606 pairs (1,212
items, 209 projects; A 478, B 106, E 22; non-linux A 451, B 95, E 20).

| File | sha256 |
|---|---|
| results/vsp_pilot_k5d_items.json | 6827d94a94c38f3df05f7f9cf3b25d6c8d485b4236b2ed5a789df2f016121c7c |
| results/vsp_pilot_k5d_d3_items.json | bbdccc5ae39515df9b30ab1c77143f6b28ebab6a0c240ebf4419fbead772572b |
| results/vsp_sft_k5d_items.json | 21e865c533e4a598b075841dfeda7fcf20b815bca8051a49bea1cf993a2e3de6 |
| results/m1_cases.json | ef7330cc70fe4bf72ccef980edf2685fb7d4e4699e96a51978e831a1d7b32ac1 |

Disclosed properties of the kept external pairs (independent review, 2026-12-01): about 97 of the 606 come from
Linux-kernel trees (primevul-linux 40, linux-2.6 40, small kernel subtrees; A 72, B 17, E 8) and fall in the
sampler's "other" domain; dev2, dev3 and M1 contain no kernel code, and no kept kernel item is near any VSP-T, dev2,
dev3 or M1 function (worst 8-token-shingle overlap 0.18). 22 kept pairs share a repository with 7 of the 404 M1 pairs
(exiv2 8, systemd 6, redis 3, proftpd 2, kamailio 1, libgphoto2 1, libyang 1); none is a hash or near duplicate. Both
are accepted as built and reported with any claim.

Shortcut-cue rule (check_k5_cues.py): the external pairs may not carry a stronger length, line-count or
bag-of-words cue than the K4b non-linux items they join, and the last-line cue must lie in [0.45, 0.55]. The
original raw band [0.45, 0.55] for every cue was replaced before any build, because the K4b non-linux training items
themselves score LENGTH 0.065, LINES 0.150, BOW_LR 0.902. Measured K5d external vs baseline (pilot): 0.193 / 0.065,
0.238 / 0.150, LASTLINE 0.500 / 0.501, BOW_LR 0.779 / 0.902.

## Test set M1 (frozen)

~/missions/cyberdef-live-m0 at 57dc419, releases R2026-01 .. R2026-10, main pairs only: 404 pairs, 808 cases
(pre = VULNERABLE, post = SAFE), converted by scripts/imp_build_m1_cases.py with the VSP-T preprocessing
(check_m1_cases.py). M1 is never used for design, screening or selection. Disclosed properties: labels are NOT
human-audited (audit/label_audit_200.csv is blank); 238 of 404 pairs are in repositories that appear in VulSpot (M1 is
a temporal hold-out, not a project hold-out); the base model's pretraining cut-off relative to Jan-Oct 2026 fixes is
unknown, so contamination cannot be excluded and the untrained base is always reported beside the tuned model.

## Arms (fixed now)

K5d only, seed 0 for the screens. dev2 is read once for K5d (pilot, tag vsp_pilot_k5d). dev3 is read once (K5d
trained on the d3 file, tag vsp_pilot_k5d_d3...). No other arm, recipe, base or hyperparameter variant. A run is
repeated only under the defect rule (module off-GPU, or test wall-clock > 3x base), decided before its score is read.

## GO rule (scripts/imp_k5_gate.py; literals in code; every AUROC, pair-veto and B-win recomputed from per_case)

S1: train-log screens pass (sampler A/B balance and max_pair_count <= 2 per epoch, last200.pair < 0.679,
pair_terms == pair_steps == 2520, mode 4bit) AND dev2 AUROC >= 0.685 AND dev2 pair-veto >= 0.6598 AND AUROC delta vs
the 27B base > 0 AND veto delta >= 0.035 AND B-stratum wins >= base - 2.
S2: dev3 AUROC >= 0.665 AND (dev2 + dev3) / 2 >= 0.685.
No ensemble path. If S1 fails the gate decides NO-GO from dev2 alone and the d3 pilot is not run. GO = S1 and S2
(exit 0). The finals guard in ci_plan.py reads results/k5/gate_decision.json; that file is produced only by the gate
(write-once) and is committed with its manifest before any final is dispatched. NO-GO (exit 3): nothing is scored on M1; nothing is re-screened; the round
ends. Refusal (exit 2): VSP-T or M1 input, wrong sha or row count, arm off the list, provenance mismatch, existing
decision file.

## Finals (only after GO; decided now)

Seeds 0, 1, 2 trained on results/vsp_sft_k5d_items.json (tags vsp_final_k5d, vsp_final_k5d_s1, vsp_final_k5d_s2) and
the untrained Qwen/Qwen3.8-27B, all four scored on M1 (808 rows, full precision). Target, per seed: pooled AUROC >= 0.70
recomputed from per_case on all 808 rows AND the one-sided 95% paired bootstrap lower bound (10,000 resamples by pair,
seed 0) of AUROC(seed) - AUROC(base) > 0. Met only if all three seeds meet it. This is a new family with one test, so
no Holm correction applies. The script that decides it (scripts/imp_k5_target.py) and its fail-first checker are
committed before any final is dispatched, while no M1 score exists; it may not change any number above.

## Reporting and wording

Every claim states: M1 (not VSP-T); the external source and drop counts; the dev2 reuse below; that M1 labels are
unaudited unless the owner's 200-row audit is completed (then its measured precision); the base model's M1 score;
AUROC on the 166 M1 pairs outside VulSpot repositories (descriptive); per-month counts. All round-4 wording caps carry
over. A missed target, a failed bar or a NO-GO is reported as such. Nothing is published unless the target is met and
an experiment-auditor pass agrees.

## Dev-set reuse (disclosed)

dev2 has been read for K4a, K4b, four round-4 bases and their pilots, one ensemble, the context and fence screens, and
a descriptive decomposition (2026-12-01). Its K5d number is a selection result, never a test result. dev3 has been read
only for round-4 d3 pilots (none ran) and is read once here. dev2 and dev3 are retired after this round.

## CI procedure

Branch k5d (not main) is pushed and dispatched with --ref k5d. Spark code is synced with scripts/ci_sync_spark.sh from
the clean k5d worktree; the four untracked data files are copied to Spark and their sha256 checked against
k5_pins.json before dispatch. Spark only; the box GPU is not used.
