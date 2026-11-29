# VSP-SFT round 4 addendum: A2 and C1 will be screened

Committed 2026-11-30 07:49 AEDT. At this time no stage-1 run has finished: no dev2, dev3 or VSP-T score of any
round-4 candidate exists. The first dispatch (27-28 Nov) was cancelled before any test ran, and the 29 Nov runs
failed at Plan. The current runs were dispatched 2026-11-30 07:19 AEDT and are still training.

## Decision
- Owner, 2026-11-30: "download and then start". A2 (Qwen/Qwen2.5-Coder-32B-Instruct) and C1
  (Qwen/Qwen3-Coder-30B-A3B-Instruct) will be downloaded to Spark and screened, whatever A1, B1 and B2 score.
- Each is screened under the note's existing rules: A2 after its template check passes; C1 after its template check
  and the 20-step smoke (mode 4bit, pair_terms == pair_steps, <= 64 s/step). A candidate that fails a check is
  recorded as "not screened" with the reason.
- The stage-1 gate (scripts/imp_a6_gate.py) runs only after every candidate that will be screened (A1, B1, B2, A2,
  C1) has its dev2 pilot and base results, or has been recorded as not screened. The gate is not run on a partial set.
- C2 stays as in the note: screened only through a template-alias directory; not part of this decision.
- Nothing else changes: same recipe, data, thresholds, tie-break order and GO rule.
