# Round 8, stage 3a pre-registration: advisory SFT, base vs tuned on the X1 dev set

Registered 2026-12-05, before any stage 3a training or scoring run. The registering commit is the commit that adds this file.
Nothing in it may change after that commit. Later notes go in a separate, additive record.

## 1. Question and what an answer licenses

Does QLoRA fine-tuning on advisory-conditioned training pairs beat the untrained base model on the X1 dev set?

The answer chooses which model goes forward to the fresh test (section 8): TUNED (the three seed adapters) or BASE
(Qwen/Qwen3.8-27B with no adapter). **No public number comes from this stage.**

The dev set is X1, which stage 2a already scored. X1 is not a held-out test, and choosing a model on it biases the chosen
model's dev score upward. Any claim about c4 comes only from the fresh test.

## 2. Frozen inputs

- **Model:** Qwen/Qwen3.8-27B. This is the base model; no other base model is used.
- **Training items:** `results/k8/adv_train_items.json`, gitignored.
  - sha256 `ea5bdfe36ffc3f76510111190cd2d74430cb2816e0cc0794d9b3a3b596e35e59` (`acceptance/improve/k8_pins_3a.json`).
  - 4,892 items = 2,446 pairs (primevul 1,388, vulspot 931, reposvul 127), built by `scripts/r8_build_adv_train.py`
    with its default seed 8.
  - Stats in `results/k8/adv_train_stats.json`.
  - Excluded:
    - every X1 CVE;
    - every X1 repository. Repositories are matched by identity (`canon()`: an alias table, else the basename), so forks, mirrors
      and bare tree names are caught. The umbrella names android, savannah, infradead, altlinux and pengutronix are excluded
      whole;
    - every CVE published on or after 2026-08-05;
    - overlap with evaluation splits;
    - exact duplicates, and near-duplicates (token Jaccard >= 0.5) of X1 functions, compared on raw and comment-stripped text.
      The maximum kept Jaccard is 0.493;
    - descriptions that quote the fix;
    - identifier-leak pairs (`scripts/r8_leak.py`).

    Pairs are capped at 3 per CVE and 600 per project string. The per-project cap counts project strings, not identities, so
    kernel trees under other names sit outside torvalds/linux's 600. Linux kernel code is therefore 671 pairs (27.4%).
  - This build replaces an earlier one (sha a296ebf0, 2,665 pairs). The independent review found two overlap defects in it:
    near-duplicates measured on uneven text, and repositories matched by exact owner/name only. That build was never trained
    on.
- **Dev case files:** pinned in `acceptance/improve/k8_pins.json`.
  - `results/k8/x1_adv_cases.json`, own: `e09af4d2afafbe9b41ef8287b0227080880d20cacd3d3c5386c3eeea3a81922d`
  - `results/k8/x1_adv_foreign_cases.json`, foreign: `bbbe06bedc33b2af2e76f6ba885667b81314aea25da6bfbcb81c0b5a22dc9dcb`
- **Base result:** `results/ci_ev_qwen3.8-27b_x1advown.json` and `results/k8/stage2a_decision.json`, both committed at b8436f1.
  No base run is repeated.
- **Training recipe:** the flags are F2's ("VSP-SFT K2 final", vsp_sft_r2). The code is not F2's.
  - Data flags: `--val-per-class 5 --pair-batches --pair-loss 1 --pair-sampler balanced`.
  - Training: `--epochs 2 --lr 1e-4`. LoRA r16 / alpha32 are trainer defaults; F2's logs do not record them.
  - `--max-chars 4000` is passed, but it applies only to the 5-per-class PrimeVul validation check.
    - Training items are not truncated. They are at most 5,999 characters, and 623 of 4,892 are longer than 4,000.
    - Dev cases are at most 3,986 characters, and none is truncated.
  - Trainer: `scripts/imp_train.py`, sha256 `17f53661f761276c72251caaa919b5fdba9858570eb6dfa029291373d9282cbd`. It differs from
    F2's commit fec6885 by new options that are off by default, and by a fix to how the verdict target is parsed.
  - Tags `adv_sft_s0`, `adv_sft_s1` and `adv_sft_s2` use `--seed 0`, `--seed 1` and `--seed 2`. No other value is tuned.
  - What the balanced sampler does to this data:
    - The pairs split 1,981 fixed-side-longer, 393 vulnerable-side-longer and 72 equal.
    - Each epoch draws 1,187 + 1,187 + 72 pairs, covering 1,652 distinct pairs.
    - So each vulnerable-longer pair is seen about 3 times per epoch (up to 4), and about 794 of the others are unseen in a
      given epoch.
- **Prompt:** the training user turn is `"Advisory: " + description + "\n\n" + make_user(code)`. That is the string the scorer
  builds, with the same system prompt and the `VERDICT: X` target, and with thinking disabled in both. TUNED and BASE differ
  only by the adapter.
- **CVE date rule:**
  - A training CVE is dropped if its NVD publication date is on or after 2026-08-05.
  - The NVD file covers publications from 2024-10-01 to 2026-11-25.
  - A CVE absent from that file is kept only if its ID year is 2024 or earlier; 1,865 of the 2,158 training CVEs are kept that
    way.
  - The latest publication date among kept CVEs in the file is 2026-07-19.
- **Scorer:** `scripts/r8_adv_score_3a.py`. It is the stage 2a advisory scorer plus `--adapter`, with the prompt and verdict-logit
  scoring unchanged.
- **Gate:** `scripts/r8_stage3a_gate.py`. Acceptance check: `acceptance/improve/check_k8_stage3a.py` (461/461 at 15d728a, re-run by the
  orchestrator).
  - Mutation (`MUTATION_PROOF_k8.md`): the full set ran 77/78 at be51f3e; the gap was closed and the 19 gate mutants were
    re-run at d3c3850.
  - Only the build section was re-run at the current head: 31/31, including 7 new overlap mutants.
- **Scorer sha256:** `r8_adv_score_3a.py` `6d8c5b2b5789980aedaa17eb87731120de5984dd858a2c444f640c039268a755`
- **Gate sha256:** `r8_stage3a_gate.py` `47a4b9ae5c8f4ce59da944b1cf357e3fcc9b1f0ab63c7d90ee98eedaa8e0c1dc`

## 3. Dev set and the base numbers, fixed before training

Dev set (`scripts/r8_dev_sets.py`):
- the 395 X1 pairs, minus the 4 stage 2a exclusions (desc_quotes_fix or desc_empty), giving 391;
- minus the 39 identifier-leak pairs;
- = **352 pairs in 162 project clusters**.

Base model on the dev set, computed from the committed stage 2a results (no new run, no tuned output exists):

| arm | AUROC | exact |
|---|---|---|
| own advisory | 0.8280 | 205187/247808 |
| foreign advisory | 0.5828 | 72213/123904 |
| gap | 0.2452 | |

So the TUNED bar on seed-mean own AUROC is **0.8480**.

**Disclosure.** The identifier-leak exclusion was defined after the base scores were seen, in the stage 2a audit. Base own
AUROC is 0.8474 on the 391 non-excluded pairs and 0.8280 on the 352 dev pairs. The decision uses the 352. TUNED vs BASE on the
391 is reported as a descriptive figure only.

## 4. Runs

There are 3 training runs and 6 scoring runs, all on Spark via `.github/workflows/spark.yml`, data choice
`advisory SFT (r8 stage 3a)`:
- each tag is scored on `X1 advisory own dev (r8 stage 3a)` (key `r8a3own`);
- and on `X1 advisory foreign dev (r8 stage 3a)` (key `r8a3foreign`);
- with scorer `advisory (r8 stage 3a; tuned adapter)`.

A seed's own and foreign runs read the same adapter, and the three adapters must differ.

**Run shape:**
- Each tag's own run is `train + test`: it trains the adapter and scores `r8a3own`.
- Each tag's foreign run is `test only`: it scores `r8a3foreign` with that seed's adapter.
- CI refuses to train over an existing `out/imp_<tag>` and refuses a second result per (tag, set).

**Dispatch:**
- The three `train + test` runs are dispatched together.
- Each seed's foreign run is dispatched once that seed's `train + test` run reports completed.
- Every dispatch decision depends only on run status, never on a result.

**Expected times:** 10.5 h for `train + test`, 30 min for `test only`.

**Defect rule** (same as stage 2a). A run is repeated only if:
- it ran off the GPU;
- a step before Grade failed;
- its result, per_case or provenance file is missing or invalid; or
- its wall-clock exceeded 3x the expected time.

Defects:
- A failure only in the upload step is not a defect, provided the result, per_case and provenance files are recoverable.
- A repeated run is logged in the manifest's `ci_runs` as `defect`, with evidence.
- Each run gets at most one repeat.

**INCOMPLETE.** The stage is INCOMPLETE if:
- an operator cancels any stage 3a run; or
- a seed cannot produce both results after one repeat.

An INCOMPLETE stage carries BASE forward. The gate refuses to run on fewer than three seeds, and there is no two-seed decision.
A stage 3a re-run needs a new additive registration, committed before any stage 3a result is opened. Once any stage 3a result
has been seen, no re-run is allowed.

**Ledger.** `ci_runs` lists every spark.yml run with an `adv_sft_*` tag, including cancelled and failed runs. The audit record
checks it against the GitHub run list.

**Blinding and order:**
- Watchers use only `gh run view <id> --json status,conclusion,jobs`, or the equivalent API fields.
- They never open the run page, the job summary or the logs, which carry AUROC.
- No stage 3a result file, per_case file or run log is opened before all six results exist and the gate has run.
- Result files reach the repository by copying, without being read.
- The gate runs once, writing `results/k8/stage3a_decision.json` write-once.

## 5. Decision rule (verbatim from the gate)

**TUNED** if all four hold:
1. seed-mean own AUROC >= base own + 0.02 (>= 0.8480);
2. the 2.5th percentile of the paired difference (seed-mean own minus base own) is > 0. The difference is computed by project-cluster
   bootstrap: 162 clusters, numpy `default_rng(1)`, 10,000 resamples, with the same draws for base and every seed;
3. the minimum single-seed own AUROC >= base own;
4. every seed's gap (own minus foreign) >= 0.15.

Otherwise the decision is **BASE**.

AUROC is Mann-Whitney over the dev cases (positive = VULNERABLE, ties 1/2), in exact fractions.

**Descriptive flag `on_track_090`:** the carried model's dev own AUROC >= 0.88. When TUNED, that is the seed mean.
- It decides nothing.
- It is biased upward when TUNED (section 1).

## 6. What each outcome means

- **TUNED:** the three adapters go to the fresh test, scored as the seed-mean AUROC with each seed reported.
- **BASE:** the base model goes to the fresh test unchanged. Tuning is recorded as no gain on dev, and no further training
  recipe is tried before the fresh test.
- Either way, the fresh test also scores the other candidate as a reported, non-headline comparison.

## 7. Known limitations, recorded now

1. The dev set was used once already, by stage 2a. Selecting on it inflates the selected model's dev number.
2. The training data shares no repository with X1, so the dev set measures transfer to unseen projects. The fresh test
   will contain repositories that also appear in training (for example the Linux kernel, 671 pairs, 27.4% of training).
   The fresh test reports kernel and non-kernel pairs separately.
3. Dev labels are not audited. Label noise lowers an AUROC; it does not raise one.
4. The identifier-leak rule is a token rule. It does not catch a description that restates the fix in words.
5. One base run; the base score has no seed variance. The base side of the paired difference is deterministic given the
   cases.
6. The X1 foreign arm differs from the own arm in more than the match: naming and length (stage 2a prereg section 6).
7. The bootstrap captures variation across cases and project clusters only, not across training seeds; seed variation enters
   only through condition 3. With 352 pairs, condition 2 is likely to decide the outcome rather than the +0.02 bar.
8. The base run's provenance has no library versions (`constraints_sha256` is null). The tuned runs' versions are recorded
   (section 9), but a library change between the base run and the tuned runs cannot be ruled out from the record alone.

## 8. Fresh-test obligations carried forward (registered separately, before that data is opened)

The fresh test uses CVEs from R2026-11 onward; the m0 freeze lifts on 2026-12-15. Its own registration must include:
- the identifier-leak exclusion;
- exclusion of fresh pairs whose functions are near-duplicates (token Jaccard >= 0.5) of any stage 3a training function;
- a no-advisory arm and the foreign-advisory control;
- the description-only and length baselines;
- audited labels;
- the target AUROC 0.90, judged by its project-cluster lower bound as well as the point estimate.

Claim wording is "advisory-conditioned presence verification", never vulnerability discovery.

## 9. Records written after the gate (additive audit record)

- **Ledger check:** `ci_runs` against the GitHub list of spark.yml runs with an `adv_sft_*` tag.
- **Provenance:**
  - For each scoring result, its `adapter_sha256` linked to the training run that produced it: data choice, items sha256 and
    `--seed N`.
  - An adapter not trained on the pinned items makes the stage CONFOUNDED, and BASE is carried forward.
  - The gate cannot see this, so the provenance check runs and is recorded before any TUNED decision is acted on.
- **Versions:** torch, transformers, peft and bitsandbytes, and the model snapshot hash, from the tuned runs.
- **Descriptive figure:** TUNED vs BASE on the 391 non-excluded pairs.
