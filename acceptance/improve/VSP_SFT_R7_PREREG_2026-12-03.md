# Round 7 (K7): screen for 0.80 on M1-dev, one tiered read of M1-test

DRAFT for audit, 2026-12-03. To be committed (with results/k7/test_unread_attestation.json) before any round-7 CI dispatch,
before any round-7 model score exists on any part of M1 and before any results/k7 decision or stage file. Branch k7;
build reviewed (SHIP WITH FIXES, 2026-12-03) and the fixes applied in 9299a41; audit fixes applied in 743cef6 (checker isolation 4c85001), hardening in cdfb206. On
Spark, which holds an rsync copy and is not a git repository, scripts/ci_plan.py refuses every round-7 M1-dev and M1-test plan
unless the sha256 of this file and of the attestation on Spark equal those of the same paths at GITHUB_SHA, fetched from the
public repository as the step-1 drift guard fetches the CI scripts; a failed fetch, a redirect, a GITHUB_SHA that is not a
40-hex commit sha, a malformed GITHUB_REPOSITORY, only one of the two variables set, or any non-default fetch base
(CI_RAW_BASE, honoured only by the offline test switch used in the checkers) is a refusal. Residual trust, stated: an actor
who controls the Spark runner's environment could set the test switch (CYBERDEF_OFFLINE_TEST=1) together with a CI_RAW_BASE
of their own; that actor could equally edit the code on Spark, so the guard protects against mistakes and stale copies, not
against the owner's own machine. The attestation records that neither variable is set in the runner's .env or the workflows. The same check binds the
stage-1 file (stage-2 tags) and the gate decision (M1-test). Outside CI (the box, a git repository) the check is "tracked and
unmodified at HEAD". The order is therefore enforced by code on both machines.


## Deviation from round 6

Round 6 (VSP_SFT_R6_PREREG_2026-12-02.md) registered that after a dev GO the winner and the base would be scored on
M1-test. The round-6 dev gate said GO on 2026-12-02 (k6@987e08a): F2 (SFT-r2) seeds 0.7036 / 0.7026 / 0.7031, mean 0.7031;
base 0.6036; best-direction length 0.5434; F1 mean 0.6935; F3 mean 0.6892. No M1-test result exists.

Owner decision, 2026-12-03, made after the dev gate and before any M1-test score: hold M1-test unread, and screen methods
that aim at 0.80 on M1-dev under this pre-registration; M1-test is then read ONCE, for round 7's carrier. This supersedes
the round-6 M1-test step. It is outcome-dependent on dev (F2 landed far from 0.80) and independent of test (no test score
existed). Both facts are stated here, not argued away.

Owner decision, verbatim: "before publishini thing we can beat .7 and reach .8", followed by the choice "Hold M1-test, screen
for 0.80 on M1-dev" (session transcript, 2026-12-02T13:19:43Z = 2026-12-03 00:19 AEDT). The round-6 gate commit 987e08a is
timestamped 2026-12-02T23:50:06+11:00; the decision followed about 30 minutes later. Counterfactual, stated plainly: had F2
reached 0.80 on dev, round 6 would have proceeded to its registered M1-test read; the deferral exists because it did not.
Selection on dev changes which arm is read, not the error rate of the single test read, because M1-test is independent of
every dev look. If a challenger displaces F2, the round-6 registered hypothesis (F2 vs base on M1-test) is never tested; it is
recorded as "superseded, untested", and any F2 M1-test score that becomes visible as an E9 member does not evaluate it. This document does not edit, regenerate or restate any round-6
artefact; the round-6 prereg, decision, manifest and pins stay byte-identical (checked by check_k7_untouched.py), and
this document only refers to them.

Incumbent rule. F2 stays as the incumbent and the fallback carrier: it is a candidate in this round, not a retired one.
Dropping it would turn "deferred" into "abandoned after seeing dev". If no challenger passes, F2 is the carrier.

What changes: which arm receives the single M1-test read (chosen by the gate below; F2 unless displaced). What does not
change: the split, the pins, the model, the scorer, the baselines, the single read and the retirement of M1-test after it.
Criterion (b) is tightened, never loosened: its bound moves from the 5th to the 2.5th percentile.

Cost, named. Round 7 reuses the 156-pair M1-dev set for further selection (round 6 already selected a family on it). A dev
AUROC carries a standard error of about 0.03, so each added look raises the chance that a noisy winner is picked. The
compensations, all fixed before any round-7 dev score:
1. the challenger cap: the incumbent plus at most the challengers listed below, each scored on M1-dev once; no other arm;
2. SCREEN-80: a challenger needs S >= 0.830 (and more), not just a higher number;
3. DISPLACE-70: displacing the incumbent needs a difference bound above 0 at the 1.667th percentile (Bonferroni over three
   challenger slots) under two bootstraps; the divisor stays 3 although T1 is void, and is not re-tuned to 2;
4. (criterion (b) on M1-test is tightened to the 2.5th percentile; this addresses the two tiers, not dev reuse - see
   Multiplicity);
5. M1-dev is retired from selection after the gate.

DISPLACE-70 has low power by design (Bonferroni over 3, two bootstraps, and a stage-1 floor of 0.730 above INC's 0.7031): a
real gain of 0.01-0.02 will almost never displace F2.

Owner decisions, 2026-12-03: D1 single read (rather than reading F2 now plus a second family under Holm); D2 criterion (b)
at the 2.5th percentile (pair bootstrap rng 0, repository-cluster bootstrap rng 1, 10,000 resamples each); D3 build the T1
data; D4 no larger base model.

T1 void. The T1 builder (scripts/imp_build_k7_items.py, k7-items 1dd9432) started from 438 CVEs NVD-published 2024-10-01 to
2025-12-31 with a GitHub fix commit in a non-kernel C/C++ repository (count from the M1 pipeline's results/cves.json and
cache_repos.json), giving 548 candidate fix commits (538 fetched, 10 unavailable); after the builder's extraction exclusions
(as logged) 214 candidate pairs remained. Drops, in order: 72 length or identical, 73 fix commit already in M1 or VulSpot, 1 hash, 4 Jaccard, 0 project cap. Kept: 64, below the 300 floor. By the rule fixed in advance ("fewer than
300 kept pairs: T1 is void and T2 trains on the K2 items"), T1 is void, T2 trains on the K2 items
(results/vsp_sft_k2_items.json), and T1 is refused by scripts/ci_plan.py (f7b63da; evidence results/vsp_sft_k7t_void.json,
committed). This was decided by a data count; no model score existed. The drop counts are committed with this document in
results/k7/t1_void_stats.json, which carries the builder log's fetch, candidates and stats lines verbatim.

Exposure attestation (everything computed on round-6 dev per_case files or on M1 metadata since 987e08a, when the round-6 dev
files were committed):
- The orchestrator recomputed the per-arm AUROC of the 10 arms from per_case once, to verify the gate. Nothing else was
  computed: no ensemble, no per-pair, per-stratum or subset analysis.
- Build engineers hashed the m1dev files for the pins and ran scripts/imp_k7_gate.py --incumbent-check, which reproduces the
  three known numbers (INC mean, base, length) and nothing else.
- E9 has never been computed on real data.
- Checker development, mutation testing and the independent build review used synthetic fixtures only.
- Before round 6, checkers computed model-free baseline AUROCs on the real dev and test rows (round-6 disclosure, carried over).
- The T1 builder (1dd9432, imp_build_k7_items.held_codes) read the code of M1-dev, M1-test and VSP-T for hash and Jaccard
  decontamination; it produced only counts; its output is void.
- The dev cluster count and the half assignment were computed from dev metadata (no labels, no model).
- The round-6 decision (all nine adapters' dev AUROCs) was read when designing E9, T2 and the thresholds.
- The orchestrator's single recompute is a self-attestation, not machine-checkable.
- Model-free subset sizes were computed on M1-test metadata (155 / 106 / 168 / 43 duplicates) by the round-6 descriptive-report
  checker. No model score was involved.

No-M1-test attestation. results/k7/test_unread_attestation.json is committed before any round-7 run. It holds: generated_at
(UTC), the generating command, the k7 HEAD sha and the actor; for each host and root (box: ~/missions/k6_wt, k7_wt, k7i_wt,
cyberdef-llm; Spark: ~/cyberdef-lm and ~) the exact find command and its full output for names matching *m1test*; a content
scan for the test-id prefixes m1:R2026-09 and m1:R2026-10, with the command and every matching file (expected: only
m1_test_cases.json and m1_cases.json); the sha256 of every m1_test_cases.json copy; a note that Spark holds the full
m1_cases.json (test rows included; refused by scripts/ci_plan.py); the GitHub Actions run list of both workflows since 455daf1
(run id, created_at, conclusion, test-set input, artefact names), re-fetchable by a reader; and the exposure items above as
structured entries (actor, date, files opened, output); the Spark runner's .env and the workflow env, showing that
CI_RAW_BASE is unset; and the training image ID. The commit holding this document, the attestation and the K7 code is pushed
before any dispatch; until it is, every round-7 plan refuses (the fetch returns 404).

## Data, split and models (unchanged from round 6; not restated)

M1-dev (results/m1_dev_cases.json, 156 pairs / 312 rows) and M1-test (results/m1_test_cases.json, 239 pairs / 478 rows) are the
round-6 files, pinned by sha256 in acceptance/improve/k7_pins.json (dev 1ec791a0..., test 276b2c93..., full M1 ef7330cc...).
Model Qwen/Qwen3.8-27B, the selective scorer, the prompt, the pair sampler and the five baselines are unchanged
(src/cyberdef/evaluate.py, scripts/imp_selective.py, scripts/imp_verdict.py byte-identical to 5fd0caa). The full M1 set is
never scored and VSP-T, dev2 and dev3 stay closed (scripts/ci_plan.py).

Disclosures carried over from round 6, all still true:
- Labels are NOT human-audited (audit/label_audit_200.csv is blank); M1's own label-precision gate is unmet; the public-dataset
  leak filters were not applied.
- Repository overlap: 21 repositories appear in both halves; 84 test and 54 dev pairs are in a training repository. M1 is a
  temporal hold-out, not a project hold-out.
- Base-model release: Qwen/Qwen3.8-27B was created on 2026-08-05 (API createdAt). Dev months Jan-Jul precede it and August
  straddles it, so the base may have seen dev fixes; the test months (Sep-Oct) follow it.
- Dev SE about 0.03 (Hanley-McNeil, ignoring clustering). Fix-longer share: dev 83%, test 87%.
- M1 builder caps: the project cap max(1, n // 10) makes Jan-Jun one pair per repository and Sep-Oct 8 and 16; test is more
  concentrated (zephyr 22 pairs).
- Near-duplicates across and within halves (hash-equal or Jaccard >= 0.5), including fix chains and two test pairs of identical
  code with opposite labels; reported descriptively, not dropped.
- 71 of the 239 test pairs share a repository with dev; dev selection can favour repository-specific patterns.
- The model sees raw code including comments; label cues carried in comments were neither removed nor measured.
- p_vuln is stored to 6 decimals, which interacts with E9's 1e-6 clip.

Campaign history a reader needs:
- An earlier public claim (0.786 AUROC on a 200-case PrimeVul sample) is withdrawn: on a 1,000-case sample a length-only score
  reached 0.82 against the tuned 7B model's 0.766, and on length-matched pairs the tuned 7B (Qwen2.5-7B-Instruct, QLoRA on
PrimeVul) scored 0.53.
- VSP-T, the earlier registered real-world test set, was already read: the F1-F3 finals scored 0.618-0.652 (target 0.70 missed);
  it is closed. dev2 and dev3 are retired (rounds 4 and 5 NO-GO). M1 is the second held-out set, used in round 7 of the
  campaign.

## Candidates (cap fixed: the incumbent and at most the challengers below; no other arm, no reuse of a slot)

| Id | What | GPU |
|---|---|---|
| INC | F2 = vsp_sft_r2, vsp_sft_r2_s1, vsp_sft_r2_s2, the existing round-6 dev files (pinned sha256) | 0 |
| E9 | per-case mean of logit(p_vuln) over the 9 pinned round-6 adapters, equal weights, base excluded | 0 |
| T2 | the F2 recipe on the K2 items plus the pooled-rank loss (`--pool-loss 1 --pool-bank 64`) | 1 train, +2 if earned |

T1 is void (section above) and takes no slot. Round-6 arms other than F2 are not candidates except through E9.

E9 (fixed now, nothing fitted): z_i = mean over the nine adapters (vsp_sft_r1, _s1, _s2; vsp_sft_r2, _s1, _s2; vsp_final_k4b,
_s1, vsp_final_k4b_s2_r2) of ln(p/(1-p)), p = p_vuln clipped to [1e-6, 1-1e-6], read from each arm's registered per_case.
Equal weights, no temperature, no stacking, no arm subset, no rank transform (a rank over the evaluated set is transductive).
scripts/imp_k7_ensemble.py is a pure function with no entry point that prints an AUROC; only the gate does. Zero GPU: it is
computed from the existing dev files, by the gate, after this pre-registration is committed.

T2: data label "VSP-SFT K7 T2: K2 items + pooled-rank loss", items results/vsp_sft_k2_items.json (sha256 87b0516d...), flags
`--val-per-class 5 --pair-batches --pair-loss 1 --pair-sampler balanced --pool-loss 1 --pool-bank 64`, i.e. the F2 recipe
("VSP-SFT K2 final: + linux V-longer pairs") with one added term. T2 differs from F2's recipe in one flag. F2 was trained at
main@fec6885 on 2026-11-22 (runs 44865622840, 44865634963, 44983981559); the trainer diff fec6885..k7 is behaviour-neutral
for these items with --pool-loss 0 (verdict_slot now reads the first line, and K2 targets are the single line "VERDICT:
<label>"; PairSampler domain plumbing is ignored by "balanced"). Training image: cyberdef-train:aarch64
sha256:b6ad5f6d4aeef3103c0c703671a1472c9f69ea32f424207a3693068c9abe6198 (created 2026-11-16, before F2 was trained). No code
checks it. Its ID (docker image inspect) is recorded in the attestation at commit time, and again with the date in the commit
that adds the gate decision and in the commit that adds the target output. A different ID is a recorded deviation. Uncontrolled: GPU non-determinism and the 1-2 week gap between INC's and T2's dev scoring. The added term:
a detached FIFO bank per class of the last 64 verdict-slot margins s = logit(VULNERABLE) - logit(SAFE);
W * mean over the bank of softplus(-(s_v - bank_safe)) + softplus(-(bank_vuln - s_s)), W = 1. With `--pool-loss 0` (default) the
trainer is behaviour-identical to fec6885 for this recipe (and to 5fd0caa). Tags vsp_k7_t2, vsp_k7_t2_s1, vsp_k7_t2_s2 (`--seed` equals the suffix, bound by
scripts/ci_plan.py). The recipe is pinned: on round-7 M1-dev, TRAIN_FLAGS may be empty or exactly one `--seed N`; any other
flag (for example `--pool-loss`, `--items-file`, `--lr`, `--epochs`) is refused. Each T2 run records the sha256 of its
adapter_model.safetensors in its provenance (inputs.adapter_sha256).

Stage 1: seed 0 is trained and scored first; seeds 1 and 2 are trained if and only if the seed-0 dev AUROC is >= 0.730
(results/k7/stage1_T2.json, written once by `imp_k7_gate.py --stage1 T2`, committed; CONTINUE exits 0, STOP exits 3). A
challenger that STOPs at stage 1 is not an arm of the gate and cannot be the carrier; its seed-0 dev score stays on record. If
results/k7/stage1_T2.json says CONTINUE, T2 is an arm of the gate and a gate manifest without it is invalid; a committed
stage-1 file that cannot be parsed is a refusal. On the real pinned M1-dev file, scripts/imp_k7_gate.py refuses before reading
any result unless --out is exactly results/k7/gate_decision.json (decision) or results/k7/stage1_T2.json (--stage1); both
are write-once, so each can be produced from real data only once. Every file written from real data is committed.

Legitimacy rule. A candidate score for a case is a function of the code of that case alone and of parameters fixed before the
evaluated set is opened. Excluded from any headline claim: reading the pair, project, source or label fields at scoring time;
scoring a function relative to its sibling; any normalisation, ranking, calibration or threshold computed over the evaluated
set (per pair, per project or global); retrieving context from the fix commit or post-fix tree; weights or temperatures fitted
on M1-dev or M1-test. INC, E9 and T2 all comply. Pair structure is used only in training losses and in the bootstrap and
reporting code.

## Dev gate (scripts/imp_k7_gate.py; literals in code; every AUROC recomputed from per_case)

Each listed tag is scored on M1-dev exactly once (test set "M1 dev R2026-01..08 (round 7; listed K7 challengers, once each)";
scripts/ci_step.sh refuses an existing m1dev result file; a repeat is made if and only if the defect rule below applies). Nothing is fitted on dev. Round-6 files (base, INC, E9) are accepted only by their pinned sha256 (k7_pins.json
round6_dev); new files must carry git.ref refs/heads/k7, git.dirty False, a bound run id, model Qwen/Qwen3.8-27B, scorer selective.
git.ref and git.sha record the dispatched commit (GITHUB_REF / GITHUB_SHA). On Spark git.dirty is always False because the copy
is not a git repository; code identity is established by the step-1 drift guard (the CI scripts against the commit) and the
box/Spark code-manifest equality checked at sync, not by git.dirty.

Statistic S(c): for a three-seed family the mean of its three seed AUROCs on the 312 rows; for E9 the AUROC of z. Positive =
VULNERABLE, ties 0.5. Fixed halves (label-free, model-free): repository clusters (project lowercased and stripped) sorted by
(-pair count, name); cluster i goes to half H(i mod 2); cluster-disjoint by construction.

- SCREEN-80(c): S >= 0.830 on all 312 rows AND S >= 0.780 on H0 AND S >= 0.780 on H1 AND (families) every seed >= 0.800 AND the
  guards. 0.830 is 0.80 plus about one dev SE.
- DISPLACE-70(c): S(c) > S(INC) AND the one-sided lower bound of S(c) - S(INC) is > 0 at the 1.667th percentile (100 x 0.05 / 3,
  Bonferroni over three challenger slots; the code constant is 1.6667), under BOTH the pair bootstrap (10,000 resamples,
  numpy default_rng(7)) and the repository-cluster bootstrap (10,000, default_rng(8)), AND the guards.
- Guards (both routes): every seed (E9: the score) above the base AUROC; S above the best-direction length AUROC; stratum-B
  within-pair wins (pairs whose VULNERABLE code is longer; seed mean) >= the base's wins - 2.
- Carrier = the highest S among SCREEN-80 passers (ties: T2, then E9); else the highest S among DISPLACE-70 passers (same
  ties); else INC. Written once to results/k7/gate_decision.json (carrier, route SCREEN-80 | DISPLACE-70 | INCUMBENT,
  carrier_adapters, carrier_adapter_sha256 (one sha256 per carrier adapter: round-6 adapters from k7_pins.json, T2 adapters
  from their M1-dev provenance; a missing sha is a refusal), every S, halves, bootstrap bounds, flags, seed AUROCs, dev sha, run ids, round-6 decision sha256) and
  committed with its manifest before any M1-test run.
- Exit 0 = decision written (stage 1: CONTINUE), 3 = stage-1 STOP, 2 = refusal (stderr, no output file): an arm outside
  base / INC / E9 / T2, wrong adapter list or count, a T1 arm or stage file, an input naming VSP-T, m1_test or m1_cases, a cases
  file that is not the pinned dev file, a round-6 file off its pin, a new file off the K7 provenance rules, an untracked or
  modified pre-registration (only acceptance/improve/VSP_SFT_R7_PREREG_2026-12-03.md is accepted), an existing --out,
  vsp_final_k4b_s2.
- M1-dev is RETIRED from selection after this gate. A later 0.80 attempt needs new data (the R2026-11/12 releases of the live
  pipeline are the natural next test set) and its own pre-registration.

Defect rule (carried over from round 6, decided before any score is read): a run is repeated if and only if its module ran
off-GPU, a step before Grade failed, or its test wall-clock exceeded 3x the base run's, regardless of its score. The registered
file of an arm is its first non-defective run, bound by CI run id to its provenance; no other run of that arm on that set is
read. A moved-aside file is kept, not deleted. The gate and target manifests carry a ci_runs ledger, recorded verbatim in their
outputs. The code checks that every scored entry (the round-6 base, INC and E9 runs included) is registered under its own tag,
that each tag has exactly one registered run on the set, that no run id appears twice, and that every defect row carries
evidence. The code does not check completeness: the ledger must list every GitHub run that named a round-7 M1 choice, and the
auditor checks it against the Actions run list recorded in the attestation and fetched again at gate and target time.

## Target on M1-test (scripts/imp_k7_target.py; one read; ordinal outcome)

The carrier's adapters and the base are scored on M1-test (test set "M1 test R2026-09..10 (round 7; carrier of the committed K7
decision, read once)"; steps "test only"; 478 rows; model and scorer as above). scripts/ci_plan.py refuses the round-6 M1-test
and M1-dev choices outright ("plan: the round-6 M1 choices are closed in round 7"), refuses m1test without a committed (git on the box; sha256 at GITHUB_SHA in CI)
results/k7/gate_decision.json ("plan: m1test needs results/k7/gate_decision.json"), and refuses any tag that is not the base
(blank) or a carrier adapter ("is not a carrier adapter of the K7 decision"), and requires the decision's carrier and
carrier_adapters to be one of the canonical lists (INC: F2's three; E9: the nine; T2: vsp_k7_t2, _s1, _s2) with a sha256 for
exactly those adapters. ci_step.sh refuses a second M1-test result file per tag and requires the adapter's sha256 to equal the
committed decision's (and, for round-6 adapters, k7_pins.json as well), so the adapter read on M1-test is the one scored on
M1-dev. imp_k7_target.py re-checks the pre-registration, the attestation and each carrier adapter's test provenance sha256
against the decision, and refuses if any m1test result exists for a tag outside carrier + base. An E9 carrier means all nine adapters and the base are scored on M1-test, and only z is confirmatory.

Finishing the read. Grade prints each run's test AUROC before the target is run. Once the first round-7 M1-test run is
dispatched, every carrier and base run is completed and imp_k7_target.py is run and its output committed, whatever interim
AUROC is printed. An abandoned read is reported as NOT MET (read incomplete), and M1-test is still retired.

E9 as carrier. E9 has one confirmatory score, so it loses the all-three-seeds conjunction. Its nine members' M1-test AUROCs
appear in the CI Grade logs and provenance headlines; all nine are reported descriptively, none is confirmatory, and no member
claim is made. E9's membership (nine adapters, base excluded, equal weights) was fixed after the round-6 per-arm dev AUROCs were
known: the legitimacy rule's "parameters fixed before the evaluated set is opened" holds for M1-test, not literally for M1-dev.
The bow_lr reference for an E9 carrier is reported for each of the three training files (vsp_sft_items, vsp_sft_k2_items,
vsp_sft_k4b_items).

Per score (the three seeds of a family carrier, or the single E9 score z), all on the 478 rows, recomputed from per_case:
(a80) AUROC >= 0.80; (a70) AUROC >= 0.70 (0.7999 and 0.6999 fall to the lower outcome);
(b) AUROC - AUROC(base) has a one-sided lower bound > 0 at the 2.5th percentile under BOTH the pair bootstrap (10,000
    resamples, default_rng(0)) AND the repository-cluster bootstrap (10,000 resamples of repositories with all their pairs,
    default_rng(1));
(c) AUROC minus the best-direction AUROC of each of the length, lines, if_count, static_count and function_count baselines
    (imp_verdict.baseline_scores) is > 2 SE, SE the standard deviation of the paired-bootstrap difference.
Outcome: MET-0.80 iff every score meets (a80), (b) and (c); else MET-0.70 iff every score meets (a70), (b) and (c); else NOT MET.
Exit 0 = MET-0.80, 4 = MET-0.70, 3 = NOT MET, 2 = refusal (no output file). --out is write-once.

Multiplicity. (a80) and (a70) are thresholds on the point estimate, not hypothesis tests; the confirmatory inference is (b) and
(c), identical for both tiers. MET-0.80 therefore carries no error-rate guarantee that the true AUROC is >= 0.80, and tightening
(b) does not control that error. A consult panel (debugger + integration-tester, 2026-12-03; one endpoint and one credential, so
not transport-independent; not logged in state/CONSULTATIONS.jsonl) answered NO to "no correction needed"; a second panel run by
the auditor (same roles, same endpoint; logged in state/CONSULTATIONS.jsonl under project k7_wt) was asked a narrower question -
whether the 0.80 / 0.70 thresholds are not hypothesis tests, so that a top-tier outcome carries no guarantee that the true AUROC
is >= 0.80 and tightening (b) does not control that error - and answered YES. The architect's view was that nested tiers need none. (b) was moved to the 2.5th
percentile as a conservative concession, stricter than round 6; it is not a correction for the tiers. imp_k7_target.py records
the (b) bounds only at the 2.5th percentile. If the carrier is INC, the outcome under round 6's registered criterion (5th
percentile) is computed by the descriptive report, committed with its checker before the read; it is descriptive only.

Wording. No claim uses "exceeds", "achieves" or "reaches" X. Every AUROC is stated as "AUROC a (repository-cluster 90% CI
lo-hi)", the interval being the 5th and 95th percentile of the cluster bootstrap, recorded for every score. The tier is named as
"MET-0.80 (point estimate >= 0.80 and a significant gain over base; not a demonstration that AUROC >= 0.80)", and likewise for
MET-0.70. All claims name M1-test as "CVEs published Sep-Oct 2026 (temporal hold-out; 84 of 239 pairs in training repositories; labels
unaudited)", not VSP-T and not unseen projects, and state the dev selection (the candidates, the route taken, the carrier), the
base's M1-test score and each baseline's AUROC. M1-test is read once; after that read, MET or NOT MET, it is retired from
confirmatory use; any later read is a second test under a correction fixed in advance.

Descriptive report. A round-7 generalisation of scripts/imp_k6_report.py, with its checker, is committed before the M1-test read.
It carries the round-6 descriptive items, none of which affects MET: within-pair accuracy with a repository-cluster interval; the
pair-veto; AUROC on the fix-longer and vulnerable-longer strata for each score and the base; AUROC on the 155 test pairs outside
the training repositories, the 106 outside VulSpot repositories and the 168 outside dev repositories; AUROC excluding test pairs
with a hash-equal or Jaccard >= 0.5 case in dev or in another test pair; per-month AUROC; a bow_lr reference refitted on the
carrier's training file, for wording only; the owner's 200-row label audit precision if completed.

## Publishing

Nothing is published unless the outcome is MET-0.80 or MET-0.70 and an experiment-auditor pass agrees. The published adapter is
seed 0 of the carrier (or the E9 definition if E9 is the carrier), reported with all seeds and the cluster intervals, never the
best seed. Publishing M1 itself needs the owner's yes at that time. A missed target is reported as such.

## CI procedure

Branch k7 (not main) is pushed and dispatched with --ref k7 on Spark only. Spark code is synced with scripts/ci_sync_spark.sh from
a clean k7 worktree; results/m1_dev_cases.json (and, only after the committed gate decision, results/m1_test_cases.json) plus
acceptance/improve/k7_pins.json are copied to Spark and their sha256 checked before dispatch. Test-set choices are the exact
strings quoted above; the training-data choice is "VSP-SFT K7 T2: K2 items + pooled-rank loss"; the refused T1 choice
("VSP-SFT K7 T1: K2 final + pre-2026 CVE fix pairs") and the round-6 choices are refused by scripts/ci_plan.py ("plan: T1 is void
(results/vsp_sft_k7t_void.json, 64 < 300 pairs)"). Stage-2 tags are refused without a committed (git on the box; sha256 at GITHUB_SHA in CI) stage-1 file with decision CONTINUE ("plan: a K7 stage-2 tag
needs results/k7/stage1_"). Checkers (fail-first, synthetic fixtures, mutation proofs in MUTATION_PROOF.md) were committed before
the scripts they check.

## Honest expectation (architect judgement, stated before any result; not measured)

P(MET-0.80) is about 1 to 2%. P(MET-0.70), with F2 most likely the carrier, is about 40 to 50%. F1 fits its training pairs
(train CE 0.010) and F2 reaches pair loss 0.25 yet both score 0.69-0.70 on dev, so the limit is generalisation of an absolute
single-function judgement, not capacity or optimisation. The most likely outcome is carrier = INC with MET-0.70 or NOT MET; this
round is to be judged acceptable in that world. If nothing reaches 0.80 on dev, the gate still names a carrier, M1-test is read
once for it, and M1-dev and M1-test are then both retired; 0.80 needs new evidence, not more tries on this dev set.
