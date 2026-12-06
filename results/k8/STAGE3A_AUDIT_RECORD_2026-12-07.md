# Round 8, stage 3a: audit record (pre-registration section 9)

Written 2026-12-06 UTC (2026-12-07 Sydney), after the single gate run. The pre-registration is
acceptance/improve/R8_STAGE3A_PREREG_2026-12-05.md (commit 5e7b412), with notes 1 (392a8df) and 2 (a4e23df).

## Decision

`python3 scripts/r8_stage3a_gate.py --manifest results/k8/stage3a_manifest.json` was run once, at 2026-12-06 23:29Z.

- It exited 0 with **TUNED**, written to results/k8/stage3a_decision.json (5,619 B). The reasons list is empty.
- Gate script sha256 47a4b9ae5c8f..., scorer 6d8c5b2b5789..., trainer 17f53661f761..., all equal to the registered pins.
  `git diff 5e7b412 HEAD -- scripts/ .github/` is empty.

Dev set (registered): 352 pairs (704 cases), 162 project clusters.

| Measure | Value | Registered bar | Pass |
|---|---|---|---|
| BASE own | 205187/247808 = 0.8280 | (from stage 2a) | |
| TUNED seed-mean own | 20791/23232 = **0.8949** | >= base + 0.02 = 0.8480 | yes |
| Paired difference, point | +0.0669 | | |
| Paired difference, 2.5th percentile (project-cluster bootstrap, default_rng(1), 10,000 resamples) | **+0.0474** | > 0 | yes |
| Minimum seed own | 110587/123904 = 0.8925 | >= base own | yes |
| s0 own / foreign / gap | 0.8970 / 0.6887 / 0.2083 | gap >= 0.15 | yes |
| s1 own / foreign / gap | 0.8925 / 0.6842 / 0.2083 | gap >= 0.15 | yes |
| s2 own / foreign / gap | 0.8953 / 0.6818 / 0.2134 | gap >= 0.15 | yes |
| on_track_090 (carrier dev own >= 0.88) | true | descriptive | |

## Independent recompute (from per_case, not importing the gate)

The orchestrator (Claude) ran results/k8/recompute3a.py.

- It imports `r8_dev_sets.dev_pairs`, the registered dev-set definition, so it is only partly independent.
- Otherwise it uses brute-force Mann-Whitney in exact fractions and its own cluster bootstrap with default_rng(1).
- The experiment-auditor then ran a fully independent recompute. It reimplements the leak rule and the dev filter and imports
  none of the gate, r8_dev_sets or r8_leak. It reproduced:
  - every exact fraction, including base foreign 72213/123904;
  - 352 dev pairs in 162 clusters;
  - a bootstrap 2.5th percentile of +0.0467, from its own seed and 2,000 resamples.
- Every exact fraction above is reproduced exactly: base, the three own and three foreign values, and the seed mean.
- Its own bootstrap gives a 2.5th percentile of +0.0476 (median +0.0666), against the gate's +0.0474. The bootstrap is written
  differently, so the small difference is expected, and both are well above 0.

## Ledger check

GitHub's list of spark.yml runs created since 2026-12-04 contains exactly seven runs with an `adv_sft_*` tag. All seven are in
`ci_runs`: six `registered` and one `defect`.

| Run | Tag, set | Ledger status | GitHub conclusion | Note |
|---|---|---|---|---|
| 47312736774 | s0 own | registered | failure | upload only |
| 47312750223 | s1 own | registered | failure | upload only |
| 47312763968 | s2 own | defect | cancelled | 24 h queue limit, 0 steps; note 1 |
| 47477280498 | s0 foreign | registered | failure | upload only |
| 47508454516 | s2 own | registered | cancelled | runner session expiry in upload; note 2 |
| 47679056122 | s1 foreign | registered | failure | upload only |
| 47679376977 | s2 foreign | registered | failure | upload only |

Run commits:
- s0 own, s1 own and s0 foreign ran at 5e7b412.
- s2 own, s1 foreign and s2 foreign ran at 392a8df. `git diff 5e7b412 392a8df` adds only NOTE_1, which is documentation.

The two untagged test-only runs of 2026-12-04 04:18Z are the stage 2a base runs. Each result was copied from the Spark's disk
without being read, and its sha256 equals its provenance `result_sha256`.

## Provenance (adapter to training run)

These fields come from each training run's provenance file (out/imp_adv_sft_sN_provenance.json) and training log.

| Seed | Training run | adapter_sha256 | data | items | flags | n_train | mode / runner |
|---|---|---|---|---|---|---|---|
| s0 | 47312736774 @ 5e7b412 | 1133573a... | advisory SFT (r8 stage 3a) | results/k8/adv_train_items.json, build items=ea5bdfe36ffc (= pin) | --seed 0 | 4892 | 4bit, cyberdef-spark |
| s1 | 47312750223 @ 5e7b412 | 25025ab6... | same | same | --seed 1 | 4892 | same |
| s2 | 47508454516 @ 392a8df | a1096bd9... | same | same | --seed 2 | 4892 | same |

- Each adapter's file sha256 on the Spark equals inputs.adapter_sha256 in its training and evaluation provenance.
- The three adapters differ. Each foreign run read its seed's adapter: the gate checks this.
- Every adapter was trained on the pinned items. **Not CONFOUNDED.**

## Versions

| Item | Value |
|---|---|
| Training/scoring image | cyberdef-train:aarch64, id sha256:b6ad5f6d4aee..., created 2026-11-16, before every run |
| Libraries in the image | torch 2.14.0+cu130, transformers 5.22.2, peft 0.21.2, bitsandbytes 0.50.2, accelerate 1.15.0 |
| Model snapshot | Qwen/Qwen3.8-27B 37561816e66b5b9153b1b64c10968c18c1e6f4a0 (HF cache refs/main on the Spark) |
| Python | 3.12.3 |

- Every evaluation provenance reports env_drift_vs_constraints "none".
- The library versions were read from the image after the runs, with no GPU and no network. The image id is the one present
  throughout.
- Pre-registration limitation 8 still applies: the provenance carries no `constraints_sha256` (it is null), base run included.
  The supporting evidence is:
  - a single Qwen3.8-27B snapshot directory on the Spark (created 15 Nov);
  - the image, created before every run;
  - the scoring code (r8_adv_score.py, imp_selective.py, src/), unchanged from the base run's sha 5f550d1 to a4e23df;
  - both arms loaded in bf16 through the same ci_step.sh path. The adapters were trained in 4-bit and scored on the bf16 base,
    which if anything costs TUNED.

## Descriptive figure (not a decision input)

On the 391 non-excluded pairs, which still include the 39 identifier-leak pairs:

| Model | AUROC |
|---|---|
| BASE | 0.8474 |
| TUNED seeds | 0.9112 / 0.9062 / 0.9086 |
| TUNED mean | 0.9086 (+0.0612) |

These are inflated by the leak pairs and are reported only because section 9 requires them. **The registered figure is 0.8949
on the 352-pair dev set.**

## What this does and does not establish

- **Established, on X1 dev:** QLoRA tuning on older advisory pairs raises advisory-conditioned presence verification from 0.828
  to 0.895, clearing the +0.02 bar with a bootstrap lower bound of +0.047.
- **Advisory-conditioning control.**
  - The tuned model still depends on the advisory: the gap is 0.21, at least 0.15, in every seed.
  - But tuning raised the foreign arm by more than the own arm: 0.583 to 0.684 (+0.102, cluster 95% CI about [+0.075, +0.126]),
    against +0.067. The gap narrowed from 0.245 to 0.210 (own gain minus foreign gain, 95% CI [-0.066, -0.003]).
  - The tuning gain is therefore not shown to come from better use of the advisory.
  - Pre-registration limitation 6 applies: the foreign arm also differs in naming and length.
  - The fresh test's no-advisory arm (section 8) is the registered place to measure the advisory-independent signal.
- **Where the gain comes from (descriptive).**
  - Within-pair ranking accuracy is 0.903 for BASE and 0.912 / 0.920 / 0.908 for the three seeds.
  - The pooled gain is mainly separation of scores across different functions: mean p_vuln on SAFE cases fell from 0.558 to
    about 0.38.
- **Length (descriptive).**
  - Length alone gives a pooled AUROC of 0.537. "Shorter is vulnerable" is right in 86.6% of pairs (302 of 352).
  - The tuned gains are not concentrated in the pairs that heuristic favours. Within-pair gains sit in the 44 pairs where the
    vulnerable side is longer.
  - The rank correlation of p_vuln with length moves from -0.01 (BASE) to about -0.09 (TUNED).
- **Overlap with training (the auditor's checks, counts only).** Training items and X1 share:
  - 0 CVEs;
  - 0 projects (raw, basename or `canon()`);
  - 0 exact code matches;
  - 0 dev cases at token-Jaccard 0.5 or above (maximum 0.478).

  The builder reproduces adv_train_items.json byte-for-byte at HEAD. The gain is larger on the 304 pairs with maximum Jaccard
  below 0.4 (+0.071) than on the 48 at 0.4 or above (+0.037).
- **Kernel.** Only 3 dev pairs are kernel, so this result is effectively non-kernel.
- **Not established:**
  - **0.90.** The dev result is 0.895, just under 0.90. Dev is not the claim set either.
  - **A usable claim.** The registered claim is the fresh test (section 8): audited labels, leak and near-duplicate exclusion,
    no-advisory arm, foreign control, baselines, 0.90 with a cluster lower bound, and kernel/non-kernel reported separately.
    It runs after 2026-12-15.
  - **Generalisation.** This dev set shaped the stage 2a/3a design choices, so it is not untouched. Only the fresh test can show
    that the result holds on new data.

## Blinding record

- No stage 3a result, per_case file, job log, summary or run page was opened before the gate run. Notes 1 and 2 list the
  status-level reads.
- Pre-gate integrity checks parsed result files for top-level key names only, and provenance files for whitelisted fields
  only. `result_headline` was never printed.
- After the gate: the decision file, and the per_case values read by the recompute and the descriptive-figure scripts.

## Files

| File | sha256 |
|---|---|
| results/k8/stage3a_decision.json | (in the commit) |
| results/k8/stage3a_manifest.json | (in the commit) |
| results/k8/stage3a_runs.json | the ledger, in the commit |

The 12 result and provenance files, results/ci_ev_adv_sft_s{0,1,2}_r8a3{own,foreign}.json[.provenance.json], hash as recorded
in the decision file's inputs.runs.
