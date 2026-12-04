# k8 history rewrite, 2026-12-04 (M1 case content removed)

## What happened

Stage 1 (old c4b426c) committed results/k8/x1_adv_cases.json and results/k8/x1_adv_foreign_cases.json: the code, labels
and scrubbed advisory descriptions of all 395 X1 (= M1) pairs. M1 case files are never tracked (round 7 kept
results/m1_*cases.json gitignored and pinned). On 2026-12-04 the orchestrator pushed k8 (head old 900fb8e, the first
stage 2a registration) to the public repository; the branch was deleted from GitHub about 10 minutes later, once the
files were noticed. No pull request was opened and no workflow ran on that push. The commits may stay retrievable by SHA
on GitHub until garbage collection, and push events are public, so the exposure is recorded rather than assumed away.
The content is open-source code from public commits and public NVD text; what was exposed is the assembled benchmark
cases with labels.

## What changed

The two files were removed from every commit from old c4b426c on (git filter-branch --index-filter git rm --cached),
with no other change to any commit's tree, message, author or date. They are now gitignored and stay pinned by sha256 in
acceptance/improve/k8_pins.json (own e09af4d2...81922d, foreign bbbe06be...dc9dcb); the CI plan, the CI step and the gate
check them by those pins only, never by git. Spark receives them by hand, as round 7 did with results/m1_test_cases.json.
The old head is kept locally as tag k8-pre-rewrite-2026-12-04 (never pushed).

The first stage 2a registration (old 900fb8e) is superseded by the registration committed after this file, with the
same rules and the commit citations below; no run was dispatched under it.

## Commit map (old -> new)

| Old | New | Subject |
|---|---|---|
| 7657487 | 7657487 | r8 stage 1: ceiling/audit and advisory-case checkers (unchanged) |
| b6407ab | b6407ab | r8 checker: plan table fixture (unchanged) |
| 191226e | 191226e | r8 checker: plant foreign-donor violations (unchanged) |
| c4b426c | e22aeb8 | r8 stage 1 (k8): ceiling calculator, audit sheet, decomposition, advisory cases + foreign control |
| 7a4338d | 40e5005 | r8 stage 1 (k8): mutation proof and fail-first record |
| ca4d17c | ed30386 | r8 stage 2a: checker (written before the code) |
| f2dc176 | 145dab6 | r8 stage 2a: scorer, CI plumbing, gate and pins |
| be52afb | 8e4880b | r8 stage 2a: checker fixes found by mutation, mutation harness |
| ddc46b5 | 5cd09b7 | r8 stage 2a: cluster-bootstrap fixture |
| 22e23d5 | c7fef29 | r8 stage 2a: mutation proof (63 mutants) |
| 900fb8e | (superseded) | r8 stage 2a: first registration |

Text written before the rewrite (MUTATION_PROOF_k8.md, commit messages) cites the old SHAs; read them through this map.
acceptance/improve/check_k8_stage2a.py now uses BASE = 40e5005 (old 7a4338d).
