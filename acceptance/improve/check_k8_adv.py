#!/usr/bin/env python3
"""Acceptance checker for the round-8 advisory-conditioned M1 case files (written BEFORE the code).

  .venv/bin/python acceptance/improve/check_k8_adv.py              C13: results/k8/x1_adv_cases.json + x1_adv_foreign_cases.json
  .venv/bin/python acceptance/improve/check_k8_adv.py --no-scores  C14: stage 1 produced no model result

Builder contract (scripts/r8_build_adv_cases.py [--m0-root DIR] [--out-dir results/k8]):
  Inputs: results/m1_dev_cases.json, results/m1_test_cases.json (sha256 pinned in acceptance/improve/k7_pins.json); the frozen
  cyberdef-live-m0 releases R2026-01..10 pairs.jsonl (case "pair" m1p<n> = n-th main pair across the ten releases in order);
  m0 results/cves.json (sha256 pinned below); m0 cache/commits (hunks). Output (write-once): x1_adv_cases.json and
  x1_adv_foreign_cases.json = {"split","note","seed","stats","cases"}; cases = the pinned dev cases then the pinned test cases, every
  original key unchanged, plus EXACTLY cve, label_rule, description, desc_quotes_fix, desc_empty (own file) and, in the foreign file,
  also desc_pair, desc_cve, desc_repo (the donor). stats.cases = 790, stats.pairs = 395.
  Scrub (plan c4): the NVD description loses URLs, hex runs of 7+ chars, dotted version numbers, CVE ids, commit / PR / GHSA references,
  and "fixed|patched|resolved|addressed in|by" / "prior to|before <version>" clauses. Both members of a pair carry the byte-identical text.
  desc_quotes_fix = a line ADDED by the fix commit (hunks of the cached commit, post-file lines), stripped, with 12+ non-space
  characters, occurs verbatim in the RAW NVD description. desc_empty = the scrubbed text has fewer than 20 characters.
  Foreign file: a derangement of the 395 pairs (seed 8): pair p gets the scrubbed description of donor pair d(p) with a different
  repository and a different CVE and different text, d a permutation, both members of p the same text.
"""
import argparse
import copy
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PY = sys.executable
M0 = Path.home() / "missions/cyberdef-live-m0"
BUILD = ROOT / "scripts/r8_build_adv_cases.py"
OWN, FOREIGN = ROOT / "results/k8/x1_adv_cases.json", ROOT / "results/k8/x1_adv_foreign_cases.json"
CVES_SHA256 = "f3547422fef0ca49c8062bfa30196b87dd8af13828ab6ea505a6738be1c0a7c1"
BASE = "8a19b41"
ADDED_OWN = {"cve", "label_rule", "description", "desc_quotes_fix", "desc_empty"}
ADDED_FOREIGN = ADDED_OWN | {"desc_pair", "desc_cve", "desc_repo"}
RESULTS = {}

URL = re.compile(r"(?i)https?://|ftp://|www\.|\b[a-z0-9-]+\.(?:com|org|net|io|dev|gov|edu)\b")
HEX = re.compile(r"[0-9a-fA-F]{7,}")
VERSION = re.compile(r"\d+\.\d+")
CVEID = re.compile(r"(?i)CVE-")
COMMITREF = re.compile(r"(?i)\bcommit\b|\bpull request\b|\bmerge request\b|\bPR\s*#?\d|#\d{2,}|\bGHSA-")
FIXPHRASE = re.compile(r"(?i)\b(?:fixed|patched|resolved|addressed)\s+(?:in|by)\b|\b(?:prior to|before)\s+(?:version|release|v?\d)")
RULES = [("scrub_url", URL), ("scrub_hex", HEX), ("scrub_version", VERSION), ("scrub_cve", CVEID),
         ("scrub_commitref", COMMITREF), ("scrub_fixphrase", FIXPHRASE)]


def report(name, ok, detail=""):
    RESULTS[name] = bool(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}", flush=True)


def sha256_file(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


# ----------------------------------------------------------------------------- context from primary sources
def load_ctx():
    pins = json.load(open(ROOT / "acceptance/improve/k7_pins.json"))
    for k in ("results/m1_dev_cases.json", "results/m1_test_cases.json"):
        if sha256_file(ROOT / k) != pins[k]:
            raise SystemExit(f"{k} is not its pinned file")
    dev = json.load(open(ROOT / "results/m1_dev_cases.json"))["cases"]
    test = json.load(open(ROOT / "results/m1_test_cases.json"))["cases"]
    cases = dev + test
    if sha256_file(M0 / "results/cves.json") != CVES_SHA256:
        raise SystemExit("m0 results/cves.json is not the pinned snapshot")
    nvd = {r["id"]: r for r in json.load(open(M0 / "results/cves.json"))}
    allp, n = {}, 0
    for m in range(1, 11):
        for line in open(M0 / f"releases/R2026-{m:02d}/pairs.jsonl", encoding="utf-8"):
            if line.strip():
                allp[n] = json.loads(line)
                n += 1
    info = {}
    for c in cases:
        if c["pair"] in info:
            continue
        row = allp[int(c["pair"][3:])]
        raw = nvd[row["cve"]]["desc"]
        info[c["pair"]] = {"repo": row["repo"], "cve": row["cve"], "raw": raw, "label_rule": row["label_rule"],
                           "flag": quotes_fix(row, raw)}
    return {"cases": cases, "info": info}


def quotes_fix(row, raw):
    p = M0 / "cache/commits" / row["repo"].lower().replace("/", "__") / f"{row['commit']}.json"
    cd = json.load(open(p, encoding="utf-8"))
    for f in cd["files"]:
        post = f.get("post")
        if post is None:
            continue
        lines = post.split("\n")
        for ns, nc in ((h[2], h[3]) for h in f.get("hunks", [])):
            if nc <= 0:
                continue
            for ln in lines[ns - 1:ns - 1 + nc]:
                s = ln.strip()
                if len(re.sub(r"\s", "", s)) >= 12 and s in raw:
                    return True
    return False


# ----------------------------------------------------------------------------- the checks (pure, so they can be planted against)
def adv_problems(own, foreign, ctx):
    probs = []

    def add(tag, detail=""):
        probs.append((tag, str(detail)[:120]))

    pinned = ctx["cases"]
    for label, doc, extra in (("own", own, ADDED_OWN), ("foreign", foreign, ADDED_FOREIGN)):
        cs = doc.get("cases", [])
        if len(cs) != 790 or doc.get("stats", {}).get("cases") != 790 or doc.get("stats", {}).get("pairs") != 395:
            add("rows_count", f"{label}: {len(cs)} cases, stats {doc.get('stats', {}).get('cases')}/{doc.get('stats', {}).get('pairs')}")
        if [c.get("id") for c in cs] != [c["id"] for c in pinned]:
            add("same_rows", f"{label}: id sequence differs from the pinned dev+test files")
            continue
        for c, p in zip(cs, pinned):
            keys = set(c) - set(p)
            if keys != extra or any(c.get(k) != v for k, v in p.items()):
                add("same_rows", f"{label}: {c['id']} original keys changed or added keys {sorted(keys)}")
                break
    own_desc = {}
    for c in own.get("cases", []):
        pr = c.get("pair")
        info = ctx["info"].get(pr)
        if info is None:
            add("same_rows", f"unknown pair {pr}")
            continue
        d = c.get("description")
        if pr in own_desc and own_desc[pr] != d:
            add("pair_desc_identical", pr)
        own_desc.setdefault(pr, d)
        if not isinstance(d, str):
            add("scrub_type", c.get("id"))
            continue
        for tag, rx in RULES:
            if rx.search(d):
                add(tag, f"{c['id']}: {rx.search(d).group(0)!r}")
        if c.get("cve") != info["cve"] or c.get("label_rule") != info["label_rule"]:
            add("meta", c.get("id"))
        if c.get("desc_quotes_fix") != info["flag"]:
            add("flag", f"{c['id']}: file {c.get('desc_quotes_fix')} recomputed {info['flag']}")
        if c.get("desc_empty") != (len(d) < 20):
            add("empty_flag", c.get("id"))
    fdesc, donor = {}, {}
    for c in foreign.get("cases", []):
        pr = c.get("pair")
        info = ctx["info"].get(pr)
        if info is None:
            continue
        d, dp = c.get("description"), c.get("desc_pair")
        if pr in fdesc and fdesc[pr] != d:
            add("pair_desc_identical", f"foreign {pr}")
        if pr in donor and donor[pr] != dp:
            add("foreign_perm", f"{pr}: two donors")
        fdesc[pr], donor[pr] = d, dp
        dinfo = ctx["info"].get(dp)
        if dinfo is None or dp == pr:
            add("foreign_donor", f"{pr} <- {dp}")
            continue
        if dinfo["repo"].lower() == info["repo"].lower() or c.get("desc_repo", "").lower() == info["repo"].lower():
            add("foreign_repo", f"{pr}")
        if dinfo["cve"] == info["cve"] or c.get("desc_cve") == info["cve"]:
            add("foreign_cve", f"{pr}")
        if c.get("desc_repo") != dinfo["repo"] or c.get("desc_cve") != dinfo["cve"]:
            add("foreign_meta", f"{pr}")
        if d != own_desc.get(dp):
            add("foreign_text", f"{pr}: text is not donor {dp}'s scrubbed description")
        if d == own_desc.get(pr):
            add("foreign_same_as_own", pr)
    if donor and sorted(donor.values()) != sorted(set(ctx["info"])):
        add("foreign_perm", "donor pairs are not a permutation of the 395 pairs")
    return probs


def tags(probs):
    return {t for t, _ in probs}


def plant(doc_own, doc_foreign, ctx):
    """Planted violations: name -> (own, foreign, tag that MUST be reported)."""
    out = {}

    def own_edit(name, tag, fn):
        o = copy.deepcopy(doc_own)
        fn(o)
        out[name] = (o, doc_foreign, tag)

    def foreign_edit(name, tag, fn):
        f = copy.deepcopy(doc_foreign)
        fn(f)
        out[name] = (doc_own, f, tag)

    def append_both(text):
        def fn(o):
            c0 = o["cases"][0]
            for c in o["cases"]:
                if c["pair"] == c0["pair"]:
                    c["description"] += text
        return fn
    own_edit("url", "scrub_url", append_both(" See https://example.org/advisory."))
    own_edit("www", "scrub_url", append_both(" See www.vendor.example."))
    own_edit("hex", "scrub_hex", append_both(" Introduced by 1a2b3c4d5e."))
    own_edit("version", "scrub_version", append_both(" in version 2.4.1"))
    own_edit("cve_id", "scrub_cve", append_both(" Same as CVE-2020-1234."))
    own_edit("commit_ref", "scrub_commitref", append_both(" The commit is linked."))
    own_edit("pr_ref", "scrub_commitref", append_both(" See PR #1234."))
    own_edit("fix_phrase", "scrub_fixphrase", append_both(" It is fixed in the next release."))

    def desc_differs(o):
        o["cases"][0]["description"] += " x"
    own_edit("pair_members_differ", "pair_desc_identical", desc_differs)

    def flip_flag(o):
        pr = o["cases"][0]["pair"]
        for c in o["cases"]:
            if c["pair"] == pr:
                c["desc_quotes_fix"] = not c["desc_quotes_fix"]
    own_edit("flag_wrong", "flag", flip_flag)

    def drop_row(o):
        o["cases"].pop()
    own_edit("row_dropped", "rows_count", drop_row)

    def edit_code(o):
        o["cases"][5]["code"] += " "
    own_edit("code_changed", "same_rows", edit_code)

    def flip_label(o):
        c = o["cases"][7]
        c["label"] = "SAFE" if c["label"] == "VULNERABLE" else "VULNERABLE"
    own_edit("label_changed", "same_rows", flip_label)

    def own_text(f):  # donor = itself, text = own text
        c0 = f["cases"][0]
        for c in f["cases"]:
            if c["pair"] == c0["pair"]:
                c["desc_pair"], c["desc_repo"], c["desc_cve"] = c["pair"], ctx["info"][c["pair"]]["repo"], ctx["info"][c["pair"]]["cve"]
                c["description"] = next(x["description"] for x in doc_own["cases"] if x["pair"] == c["pair"])
    foreign_edit("foreign_is_own", "foreign_donor", own_text)

    def same_repo_donor(f):
        pr = f["cases"][0]["pair"]
        repo = ctx["info"][pr]["repo"].lower()
        other = next(p for p, i in ctx["info"].items() if p != pr and i["repo"].lower() == repo
                     and i["cve"] != ctx["info"][pr]["cve"])
        for c in f["cases"]:
            if c["pair"] == pr:
                c["desc_pair"], c["desc_repo"], c["desc_cve"] = other, ctx["info"][other]["repo"], ctx["info"][other]["cve"]
                c["description"] = next(x["description"] for x in doc_own["cases"] if x["pair"] == other)
    foreign_edit("foreign_same_repo", "foreign_repo", same_repo_donor)

    def same_cve_donor(f):
        pr = f["cases"][0]["pair"]
        cve = ctx["info"][pr]["cve"]
        other = next((p for p, i in ctx["info"].items() if p != pr and i["cve"] == cve), None)
        if other is None:  # no sibling pair: borrow the own CVE id in the donor metadata
            for c in f["cases"]:
                if c["pair"] == pr:
                    c["desc_cve"] = cve
            return
        for c in f["cases"]:
            if c["pair"] == pr:
                c["desc_pair"], c["desc_repo"], c["desc_cve"] = other, ctx["info"][other]["repo"], cve
                c["description"] = next(x["description"] for x in doc_own["cases"] if x["pair"] == other)
    foreign_edit("foreign_same_cve", "foreign_cve", same_cve_donor)

    def dup_donor(f):
        a, b = f["cases"][0], f["cases"][2]
        for c in f["cases"]:
            if c["pair"] == b["pair"]:
                c["desc_pair"], c["desc_repo"], c["desc_cve"] = a["desc_pair"], a["desc_repo"], a["desc_cve"]
                c["description"] = a["description"]
    foreign_edit("foreign_not_permutation", "foreign_perm", dup_donor)

    def wrong_text(f):
        for c in f["cases"]:
            if c["pair"] == f["cases"][0]["pair"]:
                c["description"] = "An unrelated description of some other flaw."
    foreign_edit("foreign_text_wrong", "foreign_text", wrong_text)
    return out


# ----------------------------------------------------------------------------- C13
def check_adv():
    ok = True
    if not (OWN.exists() and FOREIGN.exists()):
        report("adv_files_exist", False, f"{OWN.name} / {FOREIGN.name} missing")
        return False
    ctx = load_ctx()
    own, foreign = json.load(open(OWN)), json.load(open(FOREIGN))
    probs = adv_problems(own, foreign, ctx)
    report("adv_real_files_clean", not probs, f"problems={len(probs)} {probs[:3]}")
    ok &= not probs
    s = own["stats"]
    n_flag = len({c["pair"] for c in own["cases"] if c["desc_quotes_fix"]})
    n_empty = len({c["pair"] for c in own["cases"] if c["desc_empty"]})
    report("adv_flag_counts_reported", s.get("pairs_desc_quotes_fix") == n_flag and s.get("pairs_desc_empty") == n_empty,
           f"flagged pairs={n_flag} empty pairs={n_empty}")
    ok &= s.get("pairs_desc_quotes_fix") == n_flag and s.get("pairs_desc_empty") == n_empty
    # planted violations of every rule are caught, and only because of the planted change
    missed = []
    for name, (o, f, tag) in plant(own, foreign, ctx).items():
        got = tags(adv_problems(o, f, ctx))
        if tag not in got:
            missed.append((name, tag, sorted(got)))
    report("adv_planted_violations_caught", not missed, f"missed={missed}")
    ok &= not missed
    # determinism: the builder regenerates both files byte for byte
    if BUILD.exists():
        with tempfile.TemporaryDirectory() as td:
            p = subprocess.run([PY, str(BUILD), "--out-dir", td], capture_output=True, text=True, cwd=str(ROOT), timeout=1800)
            same = p.returncode == 0 and all(
                (Path(td) / f).exists() and (Path(td) / f).read_bytes() == (ROOT / "results/k8" / f).read_bytes()
                for f in ("x1_adv_cases.json", "x1_adv_foreign_cases.json"))
        report("adv_builder_deterministic", same, f"exit={p.returncode} {p.stderr.strip()[-120:]}")
        ok &= same
    else:
        report("adv_builder_deterministic", False, "scripts/r8_build_adv_cases.py missing")
        ok = False
    # the builder refuses to overwrite
    if BUILD.exists():
        with tempfile.TemporaryDirectory() as td:
            args = [PY, str(BUILD), "--out-dir", td]
            subprocess.run(args, capture_output=True, text=True, cwd=str(ROOT), timeout=1800)
            before = (Path(td) / "x1_adv_cases.json").read_bytes() if (Path(td) / "x1_adv_cases.json").exists() else b""
            p2 = subprocess.run(args, capture_output=True, text=True, cwd=str(ROOT), timeout=1800)
            after = (Path(td) / "x1_adv_cases.json").read_bytes() if (Path(td) / "x1_adv_cases.json").exists() else b"?"
        good = p2.returncode != 0 and before == after and before != b""
        report("adv_builder_write_once", good, f"second exit={p2.returncode}")
        ok &= good
    return ok


# ----------------------------------------------------------------------------- C14
FORBIDDEN_KEYS = {"per_case", "p_vuln", "pred", "conf", "correct", "auroc", "accuracy", "ece", "risk_coverage"}
ALLOWED_K8 = {"decomp.json", "x1_adv_cases.json", "x1_adv_foreign_cases.json", "ceiling.json"}


def walk_keys(o, path=""):
    if isinstance(o, dict):
        for k, v in o.items():
            yield path + "/" + str(k), k
            yield from walk_keys(v, path + "/" + str(k))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from walk_keys(v, path + f"[{i}]")


def git(*a):
    return subprocess.run(["git", "-C", str(ROOT), *a], capture_output=True, text=True)


def check_no_scores():
    ok = True
    d = git("diff", "--name-only", BASE, "HEAD")
    changed = [x for x in d.stdout.split("\n") if x]
    st = [ln[3:] for ln in git("status", "--porcelain", "--", "results").stdout.split("\n") if ln.strip()]
    bad = [x for x in changed + st if x.startswith("results/") and not x.startswith("results/k8/")]
    report("noscores_nothing_outside_results_k8", d.returncode == 0 and not bad, f"bad={bad[:5]}")
    ok &= d.returncode == 0 and not bad
    k8 = ROOT / "results/k8"
    files = sorted(p.name for p in k8.iterdir()) if k8.exists() else []
    extra = [f for f in files if f not in ALLOWED_K8]
    report("noscores_k8_contains_only_allowed_files", k8.exists() and not extra, f"files={files} extra={extra}")
    ok &= k8.exists() and not extra
    leaks = []
    for f in files:
        if not f.endswith(".json"):
            continue
        for path, key in walk_keys(json.load(open(k8 / f))):
            if key in FORBIDDEN_KEYS:
                leaks.append((f, path))
    report("noscores_no_per_case_or_score_keys", not leaks, f"{leaks[:3]}")
    ok &= not leaks
    # a score key anywhere is detected (checker self-test of the walker)
    probe = {"a": [{"p_vuln": 0.1}], "b": {"auroc": 0.7}}
    got = {k for _, k in walk_keys(probe)} & FORBIDDEN_KEYS
    report("noscores_walker_detects_planted_keys", got == {"p_vuln", "auroc"}, f"{sorted(got)}")
    ok &= got == {"p_vuln", "auroc"}
    dec = k8 / "decomp.json"
    if dec.exists():
        d = json.load(open(dec))
        opened = d.get("opened_files")
        pins = {"results/ci_ev_vsp_sft_r2_m1test.json", "results/ci_ev_vsp_sft_r2_s1_m1test.json",
                "results/ci_ev_vsp_sft_r2_s2_m1test.json"}
        good = isinstance(opened, list) and {o.get("path") for o in opened} == pins \
            and all(o.get("sha256") == sha256_file(ROOT / o["path"]) for o in opened)
        report("noscores_decomp_records_exactly_the_three_retired_files", good, f"opened={opened}")
        ok &= good
    else:
        report("noscores_decomp_records_exactly_the_three_retired_files", False, "results/k8/decomp.json missing")
        ok = False
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-scores", action="store_true")
    a = ap.parse_args()
    try:
        ok = check_no_scores() if a.no_scores else check_adv()
    except Exception as e:  # a crashed checker is a failed checker
        report("checker_crashed", False, repr(e)[:300])
        ok = False
    sys.exit(0 if ok and all(RESULTS.values()) else 1)


if __name__ == "__main__":
    main()
