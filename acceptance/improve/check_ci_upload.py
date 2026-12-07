#!/usr/bin/env python3
"""Acceptance for the upload-step fix (R8 fresh-test prep, 2026-12-07).

The spark.yml upload step hung ~1 h on every run and on 2026-12-06 coincided with the runner losing its broker session.
Results are recovered from the Spark's disk, never from GitHub artifacts, so the upload must be bounded and non-fatal,
and the ~330 MB adapter must not be staged for upload.

  U1  spark.yml step "8. Upload ..." has timeout-minutes <= 10
  U2  spark.yml step 8 has continue-on-error: true
  U3  ci_step.sh provenance block does not copy the adapter directory (out/imp_<tag>) into artifacts/
  U4  ci_step.sh provenance block still copies result + provenance files into artifacts/ (small, still uploaded)
  U5  bash -n scripts/ci_step.sh is clean
Exit 0 = all pass; 1 = failures listed.
"""
import re, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
F = []
wf = (ROOT / ".github/workflows/spark.yml").read_text(encoding="utf-8")
m = re.search(r"- name: 8\. Upload[^\n]*\n((?:        [^\n]*\n|\s*\n)+?)(?=      - name: )", wf)
if not m:
    F.append("U0 step 8 not found")
else:
    blk = m.group(1)
    t = re.search(r"^\s*timeout-minutes:\s*(\d+)", blk, re.M)
    if not t or int(t.group(1)) > 10: F.append(f"U1 step 8 timeout-minutes missing or >10 ({t.group(1) if t else None})")
    if not re.search(r"^\s*continue-on-error:\s*true\s*(#.*)?$", blk, re.M): F.append("U2 step 8 lacks continue-on-error: true")
sh = (ROOT / "scripts/ci_step.sh").read_text(encoding="utf-8")
p = re.search(r"\nprovenance\)\n(.*?)\n  ;;", sh, re.S)
if not p:
    F.append("U0 provenance block not found")
else:
    pb = p.group(1)
    if re.search(r'cp\s+-r\s+"out/imp_\$P_adapter_tag"', pb): F.append("U3 provenance still copies the adapter directory into artifacts/")
    if not re.search(r'cp\s+"\$r"\s+"\$r\.provenance\.json"\s+"\$GITHUB_WORKSPACE/artifacts/"', pb): F.append("U4 result+provenance copy missing")
if subprocess.run(["bash", "-n", str(ROOT / "scripts/ci_step.sh")]).returncode != 0: F.append("U5 bash -n fails")
for f in F: print("FAIL", f)
print("PASS" if not F else f"{len(F)} failing"); sys.exit(1 if F else 0)
