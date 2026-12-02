# Round 6 (K6): existing Qwen3.8-27B finals, screened on M1-dev, confirmed once on M1-test

Committed 2026-12-02, before any model has been scored on any part of M1 (results/m1_cases.json, its dev or its test
half). Rounds 1-5 never scored M1. Exposure before commit, disclosed: the acceptance checkers computed model-free
baselines (length, lines, if_count, function_count, static_count AUROC) on the real dev and test rows; no model score
was involved.

## Owner decision and what it supersedes

Round 5 (VSP_SFT_R5_PREREG_2026-12-01.md) ended NO-GO on dev2 (VSP_SFT_R5_GATE_RECORD_2026-12-02.md, e064d2e); dev2
and dev3 are retired and VSP-T stays closed. Offered three routes, the owner chose on 2026-12-02 to carve a dev split
out of M1. This round supersedes the round-5 sentence "M1 is never used for design, screening or selection" for the
M1-dev half only. The M1-test half is never used for design, screening or selection, and the full M1 set is never
scored (scripts/ci_plan.py refuses it). Any claim from this round is a claim about M1-test.

## Split (fixed by metadata only; no model score existed when it was chosen)

scripts/imp_build_m1_split.py (no arguments), from results/m1_cases.json (sha256 ef7330cc..., k5_pins.json):

1. Drop every pair either of whose cases has a whitespace-normalised hash (of the raw code or of the comment-stripped
   code) equal to, or a token Jaccard (raw and identifier-normalised token sets of the raw code) >= 0.5 to, any item of
   the three training files of the screened adapters (results/vsp_sft_items.json, vsp_sft_k2_items.json,
   vsp_sft_k4b_items.json). This is on top of the M1 builder's own leak filter against VulSpot reference functions
   (M1_REPORT.md: leak_exact / leak_near). 9 pairs dropped, all by Jaccard, none by hash (m1p124, m1p150, m1p169,
   m1p209, m1p222, m1p343, m1p354, m1p393, m1p402): 2 dev, 7 test.
2. Kept pairs from releases R2026-01..R2026-08 form M1-dev; R2026-09..R2026-10 form M1-test. A release month is the
   NVD publication month of the CVE, not the fix-commit date (some CVE-2025 identifiers appear in R2026-09/10).

| File | Pairs / cases | Fix-longer pairs | sha256 |
|---|---|---|---|
| results/m1_dev_cases.json | 156 / 312 | 129 (2 equal) | 1ec791a05239c7ea05f4202d1ed45a1c592417e907809ffd36117378740fead2 |
| results/m1_test_cases.json | 239 / 478 | 208 (4 equal) | 276b2c93539fad74a2e3734b6f78645cd2d76bb2251000bec0547c999585c232 |

Per month (pairs): dev 7 / 7 / 9 / 8 / 12 / 15 / 20 / 78 (Jan-Aug; half of dev is August); test 83 / 156 (Sep, Oct).
Pins in acceptance/improve/k6_pins.json; the files stay untracked (gitignored) and are checked against the pins in CI.

Base-model timing: the Hugging Face repository Qwen/Qwen3.8-27B was created 2026-08-05 (API createdAt), so its public
release is no earlier than that. Both test months fall after it; dev months Jan-Jul fall before it and August straddles
it, so the base may have seen dev fixes in pretraining but cannot have seen test fixes published after its release.
This is the reason the later months are the test half.

Disclosed properties of M1 and of the split:
- Labels are NOT human-audited (audit/label_audit_200.csv is blank). M1's own milestone gate (label precision lower
  CI >= 0.80 on that audit, docs/BENCHMARK_DESIGN_LIVE.md) is therefore unmet, and its public-dataset leak filters
  (PrimeVul, DiverseVul, BigVul and others) were not applied (M1_REPORT.md, references_not_applied).
- Repository overlap: 21 repositories appear in both halves (71 of the 239 test pairs are in a repository with a dev
  pair). 84 test and 54 dev pairs are in a repository that occurs in the training files; by the benchmark's own
  repo_in_vulspot flag, 133 test and 98 dev pairs are in a VulSpot repository (106 test pairs outside). M1 is a
  temporal hold-out, not a project hold-out.
- Composition differs between halves: the builder's project cap is max(1, n // 10), so Jan-Jun releases allow one pair
  per repository while Sep-Oct allow 8 and 16; test is more concentrated in a few repositories (zephyr alone has 22
  test pairs). The builder's leak_exact removals fall from 36 (Jan) to 12 (Oct), so dev is less independent of the
  VulSpot-era code than test.
- Near-duplicates across and within halves (selection correlation, not training leakage): some test cases are
  hash-identical or Jaccard >= 0.5 to a dev case, including fix chains where a dev SAFE function is a test VULNERABLE
  one (e.g. electron, pupnp), and within test two pairs share identical code with opposite labels (m1:R2026-09:161:S =
  162:V; 300:S = 301:V) and two repeat a vulnerable function. Reported descriptively below; not dropped.
- M1-dev has 156 pairs, so a dev AUROC has a standard error of roughly 0.03 (Hanley-McNeil 0.029 at 0.70, ignoring
  clustering).
- Fix-longer share: dev 83%, test 87% (VSP-T about 88%). Tuned gains so far sit in the fix-longer stratum (round-5
  diagnosis), so per-stratum results are reported.

## Arms (fixed now; no training in this round)

Every existing Qwen/Qwen3.8-27B final that has three seeds, trained on the full VulSpot training split, plus the base.
No arm was chosen by an M1 score. Their earlier results were known: VSP-T 0.618-0.652 (F1 0.630 / 0.652 / 0.639, F2
0.628 / 0.629 / 0.626, F3 0.618 / 0.626 / 0.630), and their dev2, CASTLE and PrimeVul-300 numbers; none is used for
selection here.

| Family | Adapters (seed 0, 1, 2) | Training file |
|---|---|---|
| F1 SFT-r1 | vsp_sft_r1, vsp_sft_r1_s1, vsp_sft_r1_s2 | results/vsp_sft_items.json |
| F2 SFT-r2 | vsp_sft_r2, vsp_sft_r2_s1, vsp_sft_r2_s2 | results/vsp_sft_k2_items.json |
| F3 K4b | vsp_final_k4b, vsp_final_k4b_s1, vsp_final_k4b_s2_r2 | results/vsp_sft_k4b_items.json |
| base | Qwen/Qwen3.8-27B, no adapter | |

The sha256 of each adapter_model.safetensors is pinned in k6_pins.json ("adapters") and checked by ci_step.sh before
every M1 test. out/imp_vsp_final_k4b_s2 is refused on every M1 set: it was trained by attempt-5 run 45821835827,
whose test and provenance never ran (Spark network outage, 27 Nov), and the registered seed 2 is its re-run
vsp_final_k4b_s2_r2 (run 45941994411; VSP_SFT_R3 deviation #5).

Each arm is scored once on M1-dev: CI "Spark · train + test", steps "test only", model Qwen/Qwen3.8-27B, the
selective scorer, test set "M1 dev R2026-01..08 (round 6; base + 9 listed finals)"; ci_plan.py refuses any other model
or scorer on an M1 set. Ten runs. A run is repeated only under the defect rule (module off-GPU, a failed step before
Grade, or test wall-clock > 3x the base run), decided before its score is read. The registered file of each arm, on
dev and on test, is its first non-defective run; its CI run id is written into the gate or target manifest and bound
to the provenance; no other run of that arm on that set is ever read.

## Dev gate (scripts/imp_k6_gate.py; literals in code; every AUROC recomputed from per_case)

Family mean = mean of its three seed AUROCs on M1-dev. Winner = the highest mean (ties: F3, then F2, then F1).
GO iff the winner's mean >= 0.70 AND each of its three seeds scores above the base AND its mean is above the
best-direction length AUROC on the dev rows. Exit 0 GO, 3 NO-GO, 2 refusal (provenance, sha, adapter, model, scorer,
ref, dirty tree, run id or coverage mismatch; a VSP-T, dev2, dev3, full-M1 or M1-test input; an existing decision
file). The decision file results/k6/gate_decision.json is written once by the gate and committed with its manifest
before any M1-test run; ci_plan.py refuses every M1-test run unless that file says GO, is tracked by git and is
unmodified, and the tag is blank or one of the winner's adapters.

The 0.70 dev bar is a guard that keeps the single M1-test read for a model likely to meet the target; it is not the
target. NO-GO: nothing is scored on M1-test; the round ends; a later round may screen new methods on M1-dev only
under its own pre-registration, with M1-test still unread.

## Target on M1-test (only after GO; scripts/imp_k6_target.py)

The winner's three seeds and the untrained base are scored on M1-test (test set "M1 test R2026-09..10 (round 6; only
after the committed dev GO)"; 478 rows; ci_step.sh refuses a second M1-test result file for the same tag). Per seed,
all on the 478 rows, recomputed from per_case:
(a) AUROC >= 0.70;
(b) AUROC(seed) - AUROC(base) has a one-sided 95% lower bound above 0 under BOTH a paired pair bootstrap (10,000
    resamples of pairs, numpy default_rng(0), 5th percentile) AND a repository-cluster bootstrap (10,000 resamples of
    repositories with all their pairs, default_rng(1), 5th percentile);
(c) AUROC(seed) minus the best-direction AUROC of each of the length, lines, if_count, static_count and
    function_count baselines (scripts/imp_verdict.baseline_scores, unchanged since 7827fec) > 2 SE, SE from the paired
    pair bootstrap of that difference.
MET only if all three seeds meet (a), (b) and (c). One family and one confirmatory read: no multiplicity correction;
requiring all three seeds is conservative.

On paired data, pooled single-feature baselines sit near 0.5 by construction (dev: length 0.543, if_count 0.554,
function_count 0.500, static_count 0.503), so (c) adds little beyond (a); it is kept because the withdrawn 0.786 claim
was outscored by length. The within-pair length cue is reported through the pair-veto, the per-stratum results and
within-pair accuracy below.

M1-test is read once, for this round's winner and the base. After that read, MET or NOT MET, it is retired from
confirmatory use; any later read is a second test under a correction fixed in advance.

## Reporting and wording

Every claim names M1-test as "CVEs published Sep-Oct 2026 (temporal hold-out; 84 of 239 pairs in training
repositories; labels unaudited)", not VSP-T and not unseen projects; states the split and drop rule, the dev selection
over three families, the base's M1-test score and each baseline's AUROC. The target output records within-pair
accuracy and per-stratum AUROC; the rest of this list is computed by a descriptive report script committed (with a
checker) before the M1-test read, and none of it affects MET. Descriptive: within-pair accuracy (the benchmark's primary metric) with a repository-cluster interval; the pair-veto;
AUROC on the fix-longer and vulnerable-longer strata, for each seed and the base; AUROC on the 155 test pairs outside
the training repositories, the 106 outside VulSpot repositories and the 168 outside dev repositories; AUROC excluding
test pairs with a hash-equal or Jaccard >= 0.5 case in dev or in another test pair; per-month AUROC. A bow_lr
reference fitted on the winner family's training file is scored on M1-test after GO, for wording only. If the
owner's 200-row label audit is completed, its measured precision is reported with any claim.

If MET: the published adapter is seed 0 of the winning family, reported with all three seeds and the cluster
intervals, never the best seed. Nothing is published unless the target is MET and an experiment-auditor pass agrees;
publishing M1 itself as a benchmark needs the owner's yes at that time (and M1's own label-audit and leak-filter gates
before any public benchmark release). A NO-GO or a missed target is reported as such.

## CI procedure

Branch k6 (not main) is pushed and dispatched with --ref k6 on Spark only. Spark code is synced with
scripts/ci_sync_spark.sh from the clean k6 worktree; results/m1_dev_cases.json (and, only after GO,
results/m1_test_cases.json) plus acceptance/improve/k6_pins.json are copied to Spark and their sha256 checked before
dispatch. Checkers (fail-first): 5340506, extended in cefcdac; build 1d04014, hardened in cefcdac
(model/scorer guard, adapter pins, single M1-test read, provenance scorer/ref/dirty/run-id binding, decision-path and
dev-sha checks, five baselines, cluster bootstrap). Independent review of the build: SHIP (2026-12-02). Audit of the
draft: COMMIT WITH CHANGES, all applied (2026-12-02).
