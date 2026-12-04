#!/usr/bin/env python3
"""Round 8, stage 3a: the ONE identifier-leak rule, shared by the training-set builder (scripts/r8_build_adv_train.py) and the dev set (scripts/r8_dev_sets.py).

A scrubbed NVD description can name an identifier that the fix introduced or removed (the stage 2a audit: size_add_overflow, K_SYSCALL_MEMORY_READ in 10 primary
pairs). A pair leaks when a token of the description of 12 or more characters, matching [A-Za-z_][A-Za-z0-9_]{11,}, occurs in the code of exactly one member.
"Occurs" is a substring test and both sides are lower-cased (a macro in the description and its lower-case twin in the code are the same cue). Calibration: on the
121 stage 2a primary pairs this rule flags exactly the 10 pairs of the stage 2a audit record (STAGE2A_AUDIT_RECORD_2026-12-04.md, caveat 1); whole-identifier
matching or case-sensitive matching flags 9. No model, no scores.
"""
import re

LONG_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]{11,}")


def identifier_leak(description, code_v, code_s):
    """True iff some 12+ character identifier-like token of `description` occurs in the code of exactly one of the two members (case-insensitive substring)."""
    tokens = {t.lower() for t in LONG_TOKEN.findall(description or "")}
    if not tokens:
        return False
    cv, cs = (code_v or "").lower(), (code_s or "").lower()
    return any((t in cv) != (t in cs) for t in tokens)
