# Round 5 (K5d) gate record: NO-GO

Decided 2026-12-02 by scripts/imp_k5_gate.py (exit 3) under VSP_SFT_R5_PREREG_2026-12-01.md (28659ed).
Inputs: results/k5/gate_manifest_s1.json; decision: results/k5/gate_decision.json (write-once).

K5d pilot: CI run 46585233769 (Spark, ref k5d, git 28659ed, not dirty), adapter vsp_pilot_k5d, items sha 6827d94a94c3,
result sha256 a29d0d19117941278e12cfe5c080c839f12f6ceec03db7cdcfca6a9c69f72cf9 (matches provenance), dev2 cases
sha 9511373d (pinned). All numbers recomputed by the gate from per_case.

| | K5d pilot | 27B base | K4b-27B pilot (reference, run 45185319205) | Bar |
|---|---|---|---|---|
| dev2 AUROC | 0.5854 | 0.5365 | 0.6074 | >= 0.685 |
| dev2 pair-veto | 0.6373 | 0.5741 | 0.6598 | >= 0.6598 |
| B-stratum wins | 64.5 | 64.0 | | >= base - 2 |

Train-log screens: pass. Stage 1: not eligible (AUROC and pair-veto below their bars). The d3 pilot is not run;
dev3 is not read. Nothing is scored on M1. Nothing is re-screened. Round 5 ends.

Descriptive (not part of the rule): adding 606 leak-filtered PrimeVul pairs scored below the K4b pilot it extends
(-0.022 AUROC, -0.023 veto), and B-stratum wins stayed at base (64.5 vs 64.0), so the hypothesis that more
non-linux B pairs would lift stratum B is not supported on dev2.

Disclosures: the Upload-artifact step succeeded on this run; dev2 has been read many times (selection result only).
dev2 and dev3 are retired per the prereg. VSP-T stays closed and unread; M1 has never been scored by any model.
