# Round 7: record notes after the M1-test read (additive; no history rewritten)

Written 2026-12-03 after the experiment-auditor pass on k7@8a19b41. Nothing below changes any number or the outcome.

## Audit verdict

VALID WITH CAVEATS. Every number in results/k7/target_result.json was recomputed independently and matches to 4 dp; the
commit and run history show the pre-registered order (prereg ea65f68, stage 1 58b7ee9, gate cccb5ce, report script
4367750 / 48ade37, M1-test dispatch 2026-12-03T05:29Z at 48ade37, target 8a19b41); no M1-test result existed before the
dispatch.

The only wording the pre-registration permits:

> On M1-test (CVEs published Sep-Oct 2026; temporal hold-out; 84 of 239 pairs in training repositories; labels unaudited),
> the round-7 carrier F2 (SFT-r2; dev selection: incumbent INC vs challengers E9 and T2, T1 void; route INCUMBENT) scored
> AUROC 0.706 (repository-cluster 90% CI 0.671-0.739), 0.731 (0.698-0.764) and 0.720 (0.688-0.753) for seeds 0/1/2,
> against base 0.626 (0.592-0.662); baselines length 0.533, lines 0.536, if_count 0.535, static_count 0.501,
> function_count 0.500. Outcome MET-0.70 (point estimate >= 0.70 and a significant gain over base; not a demonstration
> that AUROC >= 0.70).

Disclosures that must accompany any claim: seed 0 (the adapter to publish) is fragile (38.9% of cluster-bootstrap
resamples below 0.70; removing any one of mariadb/server, sumatrapdf, asterisk or moos-ivp takes it below 0.70;
duplicate-excluded 0.699); the same F2 adapters scored 0.628 / 0.629 / 0.626 on VSP-T (base 0.570); the gain sits in
fix-longer pairs (vulnerable-longer stratum, 27 pairs: seeds 0.652 / 0.674 / 0.691 vs base 0.698, CIs include 0);
within-pair accuracy is never cited without bow_lr (0.753); labels unaudited; the split is by CVE publication month and
fix-commit dates were not checked against the base model's release (2026-08-05).

## Corrections to the record

1. Run 47042959320 (vsp_sft_r2_s2, M1-test). The target commit 8a19b41 says all four runs failed only at the upload step.
   When it was written this run was still in its upload step; its Test, Grade and provenance steps had completed and its
   result file was final. The run ended at 2026-12-03T11:00:19Z with conclusion failure at step 8 (upload) only. Its
   result file on Spark is byte-identical to the committed copy (sha256 75fff8b559bc792a...). Not defective; not re-run.
2. Training image at the time of the target: cyberdef-train:aarch64
   sha256:b6ad5f6d4aeef3103c0c703671a1472c9f69ea32f424207a3693068c9abe6198 (checked 2026-12-03; unchanged since the
   attestation and the gate commit). The pre-registration asked for it in the target commit; it is recorded here instead.
3. Test-only provenance files carry a stale inputs.data label ("answer-only, length-matched PrimeVul"), inherited from
   the workflow's default data choice; test-only runs do not train, so the label has no effect.
4. The LB_PERCENTILE comment in scripts/imp_k7_target.py calls 2.5 "Bonferroni over the two nested tiers"; the
   pre-registration (Multiplicity) states it is a conservative concession, not a correction for the tiers. The
   pre-registration governs.
5. The committed pre-registration's header still reads "DRAFT for audit"; the version committed in ea65f68 (after the
   audit) is the registration.

## Post-hoc (descriptive, added 2026-12-04): fix-commit dates

Fix-commit committer dates (cyberdef-live-m0 branch r8, results/commit_dates.json, commit b4ac412) show that 124 of the
239 M1-test pairs have a fix commit dated before the base model's creation (2026-08-05) and 115 on or after it, so M1-test
is not temporally fresh by fix date for about half its pairs. AUROC on the 115 later-fix pairs (computed after the read;
not pre-registered; scripts/k7_posthoc_fixdate.py, output results/k7/posthoc_fixdate.txt): base 0.632; F2 seeds 0.708 /
0.746 / 0.724 (all 239: 0.626; 0.706 / 0.731 / 0.720). No drop on the later-fix half. This does not change the outcome.
