# Round 8, stage 2a: audit record (additive; written after the decision, changes nothing in it)

2026-12-04. Decision results/k8/stage2a_decision.json (b8436f1): OPEN. Registered follow-ups: results/k8/stage2a_followups.json
(script 7cadda7, output e72bc31).

## Independent verification (experiment-auditor, own code, gate not imported)

CONFIRMED. Recomputed exactly:
- Primary set: 121 pairs (72 R2026-10, 43 R2026-09, 5 R2026-08, 1 R2026-06). Own 0.8637, foreign 0.5902, gap 0.2735.
- All 391 non-excluded pairs: own 0.8474, foreign 0.5807.
- 270 pre-cutoff pairs: own 0.8417, lower than the primary set's.

Integrity:
- Result sha256 values match provenance and the CI logs (the logs were read after the gate ran).
- Case files and m0 files match their pins.
- Provenance: Qwen/Qwen3.8-27B, adapter blank, scorer advisory, refs/heads/k8, not dirty, commit 5f550d1, run ids
  match the manifest, attempt 1.
- 790 cases per result, with the same ids and labels as the case files.

Order: prereg 04:17:55Z; runs 04:18:39Z / 04:18:42Z; no other run; x1adv results first appear in b8436f1. Test step
26.0 / 25.7 min; only Upload failed, so no defect rule applies.

Pair mapping: the ten releases hold 404 rows; M1 omits 9 of them, and case ids carry the global row number. Every case
matches its m0 row on CVE and repository, with code equal to pre/post code, exactly or after comment stripping.

## Artefact checks

- Descriptions are byte-identical within all 395 pairs in both files, so a description-only scorer scores exactly 0.5.
  Foreign donors are never from the same repository.
- Primary set: 0 ties and 0 saturated scores in either arm. Follow-up (iii): no score is exactly 0 or 1 in 790 cases.
- Pair accuracy (vulnerable above fixed): own 109/121 (0.901), foreign 80/121 (0.661).
- Project concentration:
  - Leave-one-project-out minimum own 0.848 (zephyr removed, 14 pairs), gap 0.245.
  - Top 5 projects removed: 0.841.
  - Cluster bootstrap: own 2.5th percentile 0.808; P(own < 0.78) = 0.003.
- Function naming (follow-up ii): own 0.876 when the description names the function (97 pairs), 0.826 when it does not
  (24 pairs); foreign 0.598 / 0.561.

## Caveats, most inflating first

1. **Fix identifiers in descriptions.** In 10 primary pairs, a 12+ character token of the own description occurs in
   only one member's code. 15 of 18 such tokens occur only in the fixed version; mostly zephyr pairs m1p333-342 (e.g.
   size_add_overflow, K_SYSCALL_MEMORY_READ). desc_quotes_fix (verbatim added lines) misses them. Own AUROC on those 10
   pairs is 0.990; without them own is 0.849 and the gap 0.258, still OPEN.
   - This is the cue the Risse attack predicts. Any fresh-test registration must exclude, or report separately, pairs
     whose description contains an identifier present in exactly one member.
2. **Restated fixes.** "Does not check X" wording is not captured by token matching. Partly this is the task itself,
   but it limits what OPEN means; only a manual audit can measure it.
3. **Foreign arm below the no-advisory reference.** Foreign 0.590 against base without an advisory 0.632 (post-hoc
   reference) makes the gap about 0.04 larger than an "own vs no advisory" gap would be. Own and the thresholds are
   unaffected.
4. **The foreign arm changes more than the match.** It stops naming the function and is longer (prereg section 6).
5. **Precision.** One run per arm, 60 clusters. Own's lower bound (about 0.81) is near the 0.85 routing line, so the
   prereg route "own >= 0.85: fresh-test registration" was taken on a point estimate (prereg section 5).
6. **Unaudited labels.** Label noise lowers an AUROC; it does not raise one.

## What this licenses

Per the prereg, own >= 0.85 leads to the fresh-test registration (R2026-11 onward, labels audited) without tuning. No
public number comes from X1. OPEN is permission to spend; it is not evidence that c4 reaches any level on fresh data.
