#!/usr/bin/env python3
"""Build the advisory-conditioned M1 case files (plan P4 / formulation c4): results/k8/x1_adv_cases.json and
results/k8/x1_adv_foreign_cases.json. No model is loaded and nothing is scored.

  python scripts/r8_build_adv_cases.py [--m0-root DIR] [--out-dir results/k8]

Every case of the pinned M1 dev and test case files (790 cases, 395 pairs) is kept unchanged and gets the SCRUBBED NVD
description of its CVE, so both members of a pair carry the byte-identical text (a description-only scorer is exactly 0.50).
Scrub: URLs, hex runs of 7+ characters, dotted version numbers, CVE ids, commit / PR / GHSA references, sentences about the patch,
and "before / prior to <version>" and "fixed|patched in <x>" clauses. Function names are NOT removed (plan: named_in_advisory
pairs are kept and every result is split by label_rule). desc_quotes_fix marks pairs whose RAW description quotes a line the
fix commit added (12+ non-space characters, verbatim): they are excluded from the primary set downstream. The foreign file is a
derangement of the 395 pairs (seed 8): each pair carries the scrubbed description of a donor pair with a different repository,
a different CVE and a different text. Outputs are write-once.
"""
import argparse
import hashlib
import json
import random
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SEED = 8
CVES_SHA256 = "f3547422fef0ca49c8062bfa30196b87dd8af13828ab6ea505a6738be1c0a7c1"

URL = re.compile(r"(?i)https?://|ftp://|www\.|\b[a-z0-9-]+\.(?:com|org|net|io|dev|gov|edu)\b")
HEX = re.compile(r"[0-9a-fA-F]{7,}")
VERSION = re.compile(r"\d+\.\d+")
CVEID = re.compile(r"(?i)CVE-")
COMMITREF = re.compile(r"(?i)\bcommit\b|\bpull request\b|\bmerge request\b|\bPR\s*#?\d|#\d{2,}|\bGHSA-")
FIXPHRASE = re.compile(r"(?i)\b(?:fixed|patched|resolved|addressed)\s+(?:in|by)\b|\b(?:prior to|before)\s+(?:version|release|v?\d)")
RULES = [URL, HEX, VERSION, CVEID, COMMITREF, FIXPHRASE]

PATCH_SENT = re.compile(r"(?i)\b(?:commit|pull request|merge request)\b|\bPR\s*#?\d|#\d{2,}|\bGHSA-|"
                        r"\b(?:patch(?:ed|es)?|fix(?:ed|es)?|resolved|addressed)\b[^.]{0,40}\b(?:in|by|via|with|as of)\b[^.]{0,25}"
                        r"(?:\d|version|release|commit)")
BEFORE = re.compile(r"(?i)\b(?:prior to|before|until|up to and including|up to|through|earlier than|older than)\s+"
                    r"(?:versions?\s+|releases?\s+)?v?\d[\w.\-+]*,?\s*")
FIXEDIN = re.compile(r"(?i)\b(?:fixed|patched|resolved|addressed)\s+(?:in|by)\s+(?:versions?\s+|releases?\s+)?\S+")
URLTOK = re.compile(r"(?i)\S*(?:https?://|ftp://|www\.)\S*|\b[a-z0-9-]+\.(?:com|org|net|io|dev|gov|edu)\b\S*")
CVETOK = re.compile(r"(?i)\bCVE-[\w-]*")
VERTOK = re.compile(r"\S*\d+\.\d+\S*")
VERWORD = re.compile(r"(?i)\b(?:versions?|releases?)\s*(?=[,.;:)]|$)")
SENT = re.compile(r"(?<=[.!?])\s+")


def tidy(t):
    t = re.sub(r"\(\s*[,;]?\s*\)", "", t)
    t = re.sub(r"\s+([,.;:)])", r"\1", t)
    t = re.sub(r"([(])\s+", r"\1", t)
    t = re.sub(r"\s+", " ", t).strip(" ,;:")
    return t[:1].upper() + t[1:] if t else t


def scrub(raw):
    sents = [s for s in SENT.split(raw.strip()) if s and not PATCH_SENT.search(s)]
    t = " ".join(sents)
    t = BEFORE.sub(" ", t)
    t = FIXEDIN.sub(" ", t)
    t = URLTOK.sub(" ", t)
    t = CVETOK.sub(" ", t)
    t = VERTOK.sub(" ", t)
    t = VERWORD.sub(" ", t)
    t = HEX.sub(" ", t)
    t = tidy(t)
    for _ in range(50):  # enforce: nothing the checker forbids may survive
        hit = next((rx for rx in RULES if rx.search(t)), None)
        if hit is None:
            break
        parts = SENT.split(t)
        if len(parts) > 1:
            parts = [p for p in parts if not hit.search(p)]
            t = tidy(" ".join(parts))
        else:
            t = tidy(hit.sub(" ", t))
    return t


def quotes_fix(root, row, raw):
    p = Path(root) / "cache/commits" / row["repo"].lower().replace("/", "__") / f"{row['commit']}.json"
    cd = json.load(open(p, encoding="utf-8"))
    for f in cd["files"]:
        post = f.get("post")
        if post is None:
            continue
        lines = post.split("\n")
        for h in f.get("hunks", []):
            ns, nc = h[2], h[3]
            if nc <= 0:
                continue
            for ln in lines[ns - 1:ns - 1 + nc]:
                s = ln.strip()
                if len(re.sub(r"\s", "", s)) >= 12 and s in raw:
                    return True
    return False


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def derange(pairs, repo, cve, text):
    """Donor assignment: pairs[i] gets the description of pairs[perm[i]]; no donor shares repo, CVE or text."""
    rng = random.Random(SEED)
    n = len(pairs)
    perm = list(range(n))
    rng.shuffle(perm)

    def ok(i, j):
        a, b = pairs[i], pairs[j]
        return repo[a].lower() != repo[b].lower() and cve[a] != cve[b] and text[a] != text[b]
    for _ in range(200000):
        bad = [i for i in range(n) if not ok(i, perm[i])]
        if not bad:
            return {pairs[i]: pairs[perm[i]] for i in range(n)}
        i = rng.choice(bad)
        j = rng.randrange(n)
        if j != i and ok(i, perm[j]) and ok(j, perm[i]):
            perm[i], perm[j] = perm[j], perm[i]
    raise SystemExit("could not build a derangement")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--m0-root", default=str(Path.home() / "missions/cyberdef-live-m0"))
    ap.add_argument("--out-dir", default=str(ROOT / "results/k8"))
    a = ap.parse_args()
    m0, outd = Path(a.m0_root), Path(a.out_dir)
    targets = [outd / "x1_adv_cases.json", outd / "x1_adv_foreign_cases.json"]
    for t in targets:
        if t.exists():
            sys.exit(f"{t} exists; outputs are write-once")
    pins = json.load(open(ROOT / "acceptance/improve/k7_pins.json"))
    for k in ("results/m1_dev_cases.json", "results/m1_test_cases.json", "results/m1_cases.json"):
        if sha(ROOT / k) != pins[k]:
            sys.exit(f"{k} is not its pinned file")
    if sha(m0 / "results/cves.json") != CVES_SHA256:
        sys.exit("m0 results/cves.json is not the pinned snapshot")
    m1 = json.load(open(ROOT / "results/m1_cases.json"))["stats"]["source_sha256"]
    rows, n = {}, 0
    for m in range(1, 11):
        rel = f"R2026-{m:02d}"
        p = m0 / f"releases/{rel}/pairs.jsonl"
        if sha(p) != m1[rel]:
            sys.exit(f"{p} is not the release the M1 case file was built from")
        for line in open(p, encoding="utf-8"):
            if line.strip():
                rows[n] = json.loads(line)
                n += 1
    dev = json.load(open(ROOT / "results/m1_dev_cases.json"))["cases"]
    test = json.load(open(ROOT / "results/m1_test_cases.json"))["cases"]
    cases = dev + test
    nvd = {r["id"]: r for r in json.load(open(m0 / "results/cves.json"))}
    info = {}
    for c in cases:
        if c["pair"] in info:
            continue
        row = rows[int(c["pair"][3:])]
        raw = nvd[row["cve"]]["desc"]
        text = scrub(raw)
        info[c["pair"]] = {"cve": row["cve"], "repo": row["repo"], "label_rule": row["label_rule"], "text": text,
                           "flag": quotes_fix(m0, row, raw), "empty": len(text) < 20}
    pairs = sorted(info, key=lambda p: int(p[3:]))
    donor = derange(pairs, {p: info[p]["repo"] for p in pairs}, {p: info[p]["cve"] for p in pairs},
                    {p: info[p]["text"] for p in pairs})
    stats = {"pairs": len(pairs), "cases": len(cases), "pairs_desc_quotes_fix": sum(i["flag"] for i in info.values()),
             "pairs_desc_empty": sum(i["empty"] for i in info.values()), "seed": SEED,
             "pairs_description_names_function": sum(
                 bool(re.search(r"\b" + re.escape(rows[int(p[3:])]["func_name"]) + r"\b", info[p]["text"])) for p in pairs),
             "sha256": {"m1_dev_cases": sha(ROOT / "results/m1_dev_cases.json"),
                        "m1_test_cases": sha(ROOT / "results/m1_test_cases.json"), "nvd_snapshot": CVES_SHA256}}
    base_note = ("M1 X1 (dev + test, 395 pairs) with the scrubbed NVD description of each pair's CVE; both members of a pair carry the "
                 "identical text; built by scripts/r8_build_adv_cases.py; no model scored")
    own_cases, foreign_cases = [], []
    for c in cases:
        i = info[c["pair"]]
        add = {"cve": i["cve"], "label_rule": i["label_rule"], "desc_quotes_fix": i["flag"], "desc_empty": i["empty"]}
        own_cases.append({**c, **add, "description": i["text"]})
        d = info[donor[c["pair"]]]
        foreign_cases.append({**c, **add, "description": d["text"], "desc_pair": donor[c["pair"]], "desc_cve": d["cve"],
                              "desc_repo": d["repo"]})
    outd.mkdir(parents=True, exist_ok=True)
    for path, split, cs in ((targets[0], "M1 X1 advisory-conditioned, own description", own_cases),
                            (targets[1], "M1 X1 advisory-conditioned, FOREIGN description (derangement control)", foreign_cases)):
        doc = {"split": split, "note": base_note, "seed": SEED, "stats": stats, "cases": cs}
        with open(path, "x", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    print(json.dumps({k: v for k, v in stats.items() if k != "sha256"}))


if __name__ == "__main__":
    main()
