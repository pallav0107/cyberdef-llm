# Round 8, stage 2a: pre-registration of the advisory-conditioned screen (c4, base zero-shot)

Registered 2026-12-04, before either stage 2a run is dispatched. No advisory-conditioned score exists for any case at the
time of registration (scan recorded in the registering commit message). Plan: CURRENT_PLAN.md section 4, row 2a.

## 1. Question

Formulation c4 ("given a published advisory description and one function, does this version still contain the described
flaw?") is the round-8 candidate for an AUROC near 0.90. It is NOT vulnerability discovery and is never described as such.
Stage 2a asks one thing: is c4 worth any further GPU time? The base model answers it zero-shot, with no adapter and no
training on c4.

## 2. Data

- X1 = all of M1, 395 CVE fix pairs (790 functions), released R2026-01..10 in ~/missions/cyberdef-live-m0. Pair m1pN is
  row N (0-based) of releases/R2026-01..10/pairs.jsonl concatenated.
- Own file: results/k8/x1_adv_cases.json. Every case carries the scrubbed NVD description of its own CVE. Both members of a
  pair carry the byte-identical description, so a description-only scorer scores exactly 0.50.
- Foreign file: results/k8/x1_adv_foreign_cases.json. The same 790 functions, each pair carrying the scrubbed description of
  a donor pair from a different repository (derangement, seed 8).
- Both files, the m0 commit_dates.json and the ten release pairs.jsonl are pinned by sha256 in
  acceptance/improve/k8_pins.json (own e09af4d2...81922d, foreign bbbe06be...dc9dcb). The two case files hold M1 code
  and are never tracked (gitignored); CI and the gate verify them by these pins only. They were briefly public on
  2026-12-04 and k8 history was rewritten to remove them: see acceptance/improve/K8_HISTORY_REWRITE_2026-12-04.md, whose
  commit map translates the SHAs cited in older k8 text. This registration supersedes the first one (old 900fb8e), under
  which nothing ran; the rules are unchanged.
- X1 is a SCREEN set for c4 here, not a test set. Its M1-test rows were already read in round 7 for a different task
  (single-function scoring without an advisory). No c4 claim can rest on X1; any c4 claim needs the fresh evaluation in
  plan section 3 (R2026-11 onward, labels audited), registered separately.

## 3. Primary set

Pairs whose fix commit has a committer date on or after 2026-08-05T00:00:00Z (UTC; Qwen/Qwen3.8-27B was created on HF
2026-08-05), minus pairs whose OWN-file flags desc_quotes_fix (the description quotes an added fix line, 12+ characters
verbatim) or desc_empty are set. Foreign-file flags never exclude a pair. The date key "repo@commit" is looked up
case-insensitively; an offset-less date is a refusal.

Measured before any score (r8_stage2a_gate.py --sets on the pinned files): 395 pairs; 121 on or after the cutoff, none
flagged, so the primary set is 121 pairs (242 cases; by label_rule 66 single_function, 55 named_in_advisory); 270 before
the cutoff; 4 flagged (2 quotes-fix, 2 empty), all before it; 391 non-excluded in all.

## 4. Runs

Exactly two Spark CI runs from branch k8 (provenance git.ref refs/heads/k8, git.dirty false):

| Set choice | Key | Result |
|---|---|---|
| X1 advisory own (r8 stage 2a; base zero-shot) | x1advown | results/ci_ev_qwen3.8-27b_x1advown.json |
| X1 advisory foreign (r8 stage 2a; base zero-shot) | x1advforeign | results/ci_ev_qwen3.8-27b_x1advforeign.json |

Model Qwen/Qwen3.8-27B, adapter blank, scorer "advisory (r8 stage 2a; base model only)", data choice default. Scorer:
scripts/r8_adv_score.py, which reuses scripts/imp_selective.py unchanged (model loading, chat prompt, verdict logits) and
differs only by prepending the literal "Advisory: <description>\n\n" to the user message. A score is a function of
(code, description) and the frozen model only. Both runs score all 790 cases; the gate selects the primary set afterwards.

Defect rule (as round 7): a run is repeated, once, if and only if its module ran off-GPU, a step before Grade failed, or
its test wall-clock exceeds 3x the other run's. A failure in the upload step alone is not a defect. A defective run that
left a result file has that file moved to results/k8/defective/ in a commit that records the reason before the repeat,
and is entered in the ci_runs ledger with status "defect" and its evidence. No other repeat is allowed, for any reason,
including the result. A run cancelled by the operator is not a defect: it cannot be repeated, and the screen is then
recorded as INCOMPLETE with no decision.

Binding the ledger to what ran (the gate checks only the ledger's form, so this is enforced by the record):
- Both runs are dispatched back to back from the registering commit, before either Test step finishes (the Spark runner
  queues the second).
- No other run of spark.yml or gpu.yml is dispatched between the registering commit and the decision commit. The ci_runs
  ledger must account, run for run, for every run in the output of `gh run list -R pallav0107/cyberdef-llm --limit 100
  --json databaseId,createdAt,conclusion,workflowName,displayTitle,headBranch,headSha` created after the registering
  commit (the run title does not carry the test set, so all runs count), and the oldest run it returns must predate the
  registering commit, so the list is known not to be cut short; that output is committed with the decision as
  results/k8/stage2a_runs.json.
- The scorer and the Grade step print the 790-case AUROC into the run log. The orchestrator reads only run status
  (`gh run view --json status,conclusion,jobs`) until both runs have ended and the manifest is written; no run log is opened
  before the gate has run, except to establish a defect, and any such opening is recorded in the decision commit.

## 5. Decision (the only one this screen makes)

AUROC = Mann-Whitney over the cases of the primary set, VULNERABLE positive, ties 0.5, exact rational arithmetic.

- CLOSED if AUROC_own < 0.78, or AUROC_own - AUROC_foreign < 0.05. c4 is then closed for round 8, and the plan moves to
  c1 (stage 2c).
- OPEN otherwise. Equality is OPEN at both thresholds (own exactly 78/100, gap exactly 5/100), in exact fractions.

Computed once, by `python scripts/r8_stage2a_gate.py --manifest <manifest>`, which writes results/k8/stage2a_decision.json
(write-once; exit 0 OPEN, 3 CLOSED, 2 refusal). A refusal is fixed only by correcting the manifest or provenance, never
the thresholds, sets or scorer. Thresholds are point estimates on 121 pairs (standard error about 0.03); OPEN is permission
to spend more GPU time, not evidence that c4 reaches any level.

What OPEN licenses: own in [0.78, 0.85) leads to stage 3a (c4 tuning; X1-held-out half < 0.85 closes it), under its own
pre-registration. Own >= 0.85 leads straight to the fresh-test registration; no tuning is needed to justify that test.
Neither outcome licenses a public number.

## 6. Descriptive only (never changes the decision)

Written by the gate into the decision file, on the PRIMARY set only: AUROC own and foreign by label_rule and by
description-length tertile (length of the OWN description; floor(3 * rank / n), pairs sorted by (length, pair number));
2.5th percentile of the gap own - foreign under the pair bootstrap (default_rng(0)) and the project-cluster bootstrap
(default_rng(1), project lower-cased), 10,000 resamples each; set sizes, including n_pre_cutoff.

Registered descriptive follow-ups, computed only after the decision file is committed, by a script committed before it is
run, never able to change the decision: (i) AUROC own and foreign on the 270 pre-cutoff pairs and on all 391 non-excluded
pairs; (ii) AUROC own and foreign on the primary set split by whether the OWN description names the function (the builder's
rule: word-boundary match of the pairs.jsonl func_name in the scrubbed own description; 97 of 121 primary pairs);
(iii) per arm, the number of cases whose stored p_vuln is exactly 0 or exactly 1, on the primary-set cases and on all 790. Any other cut is post hoc and labelled so.

Reference level, from committed results and not recomputed: base without an advisory scored 0.632 on the 115 post-cutoff
M1-test pairs (k7@4cada1e:results/k7/posthoc_fixdate.txt; not in the k8 tree). Those 115 pairs are 115 of the 121 primary
pairs (the primary set is 72 R2026-10, 43 R2026-09, 5 R2026-08 and 1 R2026-06 pairs), so the reference is nearly the same
set. The foreign control is expected near that level; a foreign AUROC well above it means the description helps without
matching the flaw, and is reported as such.

Known threats, stated now:
- Descriptions are written after the fix and may restate it ("does not check X").
- named_in_advisory pairs were selected through the description.
- 304 of 395 own descriptions name the function (97 of 121 primary pairs), against 0 of 121 foreign ones on the primary set,
  and on the primary set the median own description is shorter than the median foreign one (372 against 505 characters).
  The foreign control therefore differs from own in more than whether the flaw matches: it also stops pointing at the
  function and is longer. The gap mixes "describes this flaw", "points at this function" and "shorter text"; for a go/no-go
  screen this is accepted, and follow-up (ii) and the length tertiles report it. Both members of a pair share the function
  name and the description, so naming alone cannot separate them within a pair.
- Pre-cutoff pairs may be memorised (the decision excludes them).
- X1 labels are unaudited (audit/r8_x1_audit_120.csv is blank). Label noise caps any AUROC, so a CLOSED may partly reflect
  bad labels; it still closes c4 for round 8.
- p_vuln is stored rounded to 6 decimals (as in imp_selective), so saturated scores tie and score 0.5. The effect depends
  on each arm's own saturation and need not be equal across arms: a foreign advisory that drives both members towards 0
  would lower the foreign AUROC more and widen the gap. Follow-up (iii) reports the counts. On one earlier Qwen3.8-27B
  result (ci_ev_vsp_pilot_k5d_vspdev2.json) no score was exactly 0 or 1 (737 distinct values in 1010), but this is
  unverified for advisory prompts. If either arm has more than 5% of its primary-set cases at exactly 0 or 1, that is
  reported beside the decision as a caveat; the decision itself stands.
- Precision: at AUROC 0.80 with 121 pairs the standard error is about 0.029 (about 0.035 allowing for project clusters).
  The screen can reject a 0.90-class effect being absent, but cannot reliably tell 0.78 from 0.85; the routing in
  section 5 between stage 3a and the fresh test is a noisy point-estimate call, acceptable because each branch needs its
  own registration.

## 7. Exposure log (everything read from X1 before this registration)

1. Round 7 (2026-12-02/03): all M1-dev and M1-test rows scored by F2 and the base model WITHOUT an advisory; model-free
   baselines; round-6/7 descriptive reports. Recorded in results/k7/test_unread_attestation.json and
   k7@8e5b1a7:results/k7/RECORD_NOTES_2026-12-03.md.
2. Post-hoc fix-date analysis (orchestrator, 2026-12-03, k7@4cada1e, scripts/k7_posthoc_fixdate.py): F2 and base M1-test
   per-case scores joined with commit dates; AUROC on the 115 post-cutoff pairs only (base 0.632; F2 0.708 / 0.746 / 0.724).
3. Stage 1 variance decomposition (k8 e22aeb8, scripts/r8_decomp.py): read results/ci_ev_vsp_sft_r2_m1test.json (e876e022...),
   results/ci_ev_vsp_sft_r2_s1_m1test.json (0ef24491...), results/ci_ev_vsp_sft_r2_s2_m1test.json (75fff8b5...); output
   results/k8/decomp.json (pair-margin variance model). No other per-case file was opened.
4. Stage 1 advisory case build (k8 e22aeb8, scripts/r8_build_adv_cases.py): X1 code and NVD descriptions read to scrub, flag
   quotes and build the derangement; counts only, no model.
5. Stage 2a build (k8 ed30386..c7fef29): set sizes and the label_rule split in section 3; mutation tests on synthetic
   fixtures only.
6. R2026-11 dry run (cyberdef-live-m0 branch r8, 8c08a08): 182 pairs of metadata built; not part of X1, no model score.
7. Stage 1 audit-sheet build (k8 e22aeb8, scripts/r8_make_audit.py): 120 X1 pairs sampled into audit/r8_x1_audit_120.csv
   (blank); metadata and code only, no model score.
8. Reviews of this stage (2026-12-04): the independent reviewer compared the two case files (identical ids, pairs, labels
   and code; mean description length); the experiment-auditor read set composition by release, description lengths and
   function-naming counts on the primary set (the figures in section 6). No scores.

No advisory-conditioned score of any X1 case has been computed by anyone.

## 8. Order

1. This file is committed on k8 at exactly acceptance/improve/R8_STAGE2A_PREREG_2026-12-04.md (the path the gate and the
   CI plan and step require) and pushed; that commit is the registering commit. k8 is synced to Spark (code manifest plus,
   by hand, scripts/r8_adv_score.py, acceptance/improve/k8_pins.json and this file, each checked against GitHub at the
   dispatch SHA, and the two untracked case files, each checked against its sha256 pin).
2. Both runs are dispatched back to back from the registering commit. The CI plan refuses both choices unless this file
   is committed and clean.
3. When both runs have ended, the manifest is written with the ci_runs ledger, results/k8/stage2a_runs.json is captured,
   and the gate is run once.
4. The decision, the manifest, the run list and both results are committed together. The follow-up script of section 6
   is then committed, run once, and its output committed. The report gives "OPEN" or "CLOSED" and the numbers, with no
   rounding up and no other wording.
