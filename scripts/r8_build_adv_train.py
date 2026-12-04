#!/usr/bin/env python3
"""Round 8, stage 3a: build the advisory SFT training set, results/k8/adv_train_items.json (gitignored: it holds benchmark function code; pinned by sha256 in
acceptance/improve/k8_pins_3a.json). No model is loaded and nothing is scored.

  python scripts/r8_build_adv_train.py [--m0-root D] [--vulspot-dir D] [--primevul-dir D] [--reposvul F ...] [--cases-dir D ...] [--out-dir D]

Sources: VulSpot (parquet), PrimeVul TRAIN paired, ReposVul C/C++. The description of a pair is the dataset-carried NVD text of its CVE, scrubbed with
r8_build_adv_cases.scrub (the stage 2a scrub, imported as a library). Code is comment-stripped (imp_build_vsp.strip_comments). A pair is two items, V then S.
Rules, in order, each counted in stats["drops"] among the pairs that survived the earlier ones (see acceptance/improve/check_k8_stage3a.py for the contract):
no CVE or description / a CVE of an X1 release / CVE date (NVD pub >= 2026-08-05, or absent from the NVD file and CVE-id year > 2024) / a fresh CVE / an X1 repo /
evaluation split overlap / too long (> 6000) / identical sides / exact duplicate / near duplicate of an X1 or dry-run function (token Jaccard >= 0.5) / short
description (< 20) / the description quotes a line the fix added / the description names an identifier of exactly one member (r8_leak) / 3 pairs per CVE / 600 per repo.
ReposVul pairs are the index-aligned (function_before target 1, function_after) functions of a detail whose two lists have the same length.
Output is write-once and deterministic.
"""
import argparse
import difflib
import glob
import json
import os
import random
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT / "scripts"), str(ROOT / "src")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
sys.dont_write_bytecode = True
from cyberdef.evaluate import make_user  # noqa: E402
from imp_build_vsp import strip_comments  # noqa: E402
from imp_build_vsp_k5 import hash_set, max_jaccards, norm_hash  # noqa: E402
from r8_build_adv_cases import scrub  # noqa: E402
from r8_leak import identifier_leak  # noqa: E402

SEED = 8
MAX_CHARS = 6000
CVE_CAP, REPO_CAP = 3, 600
JACCARD_MAX = 0.5
PUB_CUTOFF = "2026-08-05"
MIN_DESC = 20
MIN_QUOTE = 12
SOURCES = ["vulspot", "primevul", "reposvul"]
RULES = ["drop_no_cve_or_description", "drop_x1_cve", "drop_cve_date", "drop_fresh_cve", "drop_x1_repo", "drop_x1_repo_canon", "drop_eval_split", "drop_too_long", "drop_identical",
         "drop_exact_duplicate", "drop_near_duplicate", "drop_short_description", "drop_quotes_fix", "drop_identifier_leak", "drop_cap_per_cve", "drop_cap_per_repo"]
NOTE = ("advisory SFT (round 8 stage 3a): VulSpot, PrimeVul train paired and ReposVul C/C++ pairs with the scrubbed dataset-carried NVD description of the pair's CVE; "
        "built by scripts/r8_build_adv_train.py; no model scored")
# Repository identity. canon(project) is the explicit alias of the full name, else of the basename, else the lower-cased basename. A pair is dropped when its canon is the
# canon of an X1 repository (drop_x1_repo_canon): forks and mirrors under another owner share the basename; bare dataset names (kernel subtrees, "ghostscript", ...) and forks
# with another basename are in ALIASES. Losing a pair that is not an overlap is acceptable; a missed overlap is not.
ALIASES = {
    # kernel trees and subsystem trees -> linux
    "linux-2.6": "linux", "linux-stable": "linux", "linux-fbdev": "linux", "linux-fs": "linux", "net": "linux", "net-next": "linux", "bpf": "linux", "tip": "linux",
    "staging": "linux", "media_tree": "linux", "stoth68000/media-tree": "linux", "sound": "linux", "tty": "linux", "wireless": "linux", "kvm": "linux", "drm": "linux",
    "netfilter": "linux", "sparc": "linux", "gregkh/linux": "linux", "torvalds/linux": "linux",
    # bare names of one project -> its upstream basename
    "qemu-kvm": "qemu", "ghostscript": "ghostpdl", "php": "php-src", "mindrot": "openssh-portable", "libssh-mirror": "libssh",
    # forks and mirrors whose basename differs from the X1 upstream's
    "mjg59/pupnp-code": "pupnp", "libav/libav": "ffmpeg", "imagemagick/imagemagick6": "imagemagick", "neomutt/neomutt": "mutt", "mysql/mysql-server": "server",
    "sqlcipher/sqlcipher": "sqlite", "tryghost/node-sqlite3": "sqlite", "radare/radare2": "rizin", "radareorg/radare2": "rizin", "brave/muon": "electron",
    "libressl/openbsd": "src", "libressl-portable/openbsd": "src", "openprinting/cups-filters": "cups", "openprinting/libcupsfilters": "cups",
    "chenjiefeng2001/sumatrapdf_folked": "sumatrapdf", "sthagen/marcobambini-gravity": "gravity",
}
# hosts and umbrellas, not single projects: some X1 repository could live under them (AOSP carries freetype and sqlite; savannah carries lwip; infradead, altlinux and
# pengutronix carry kernel, bootloader and packaged trees), so the whole bare name is excluded. "kde" and "lxde" hold no X1 project and stay.
UMBRELLAS = {"android", "savannah", "infradead", "altlinux", "pengutronix"}


def canon(project):
    p = str(project or "").strip().lower()
    base = p.split("/")[-1]
    return ALIASES.get(p) or ALIASES.get(base) or base


GH = re.compile(r"(?i)github\.com[/:]([^/\s]+)/([^/\s#?]+)")


def project_of(url, name):
    m = GH.search(url or "")
    if m:
        return f"{m.group(1)}/{re.sub(r'(?i)[.]git$', '', m.group(2))}".lower()
    return (name or "").strip().lower()


def as_list(x):
    if x is None:
        return []
    if isinstance(x, str):
        return [x] if x.strip() else []
    try:
        return [str(i) for i in list(x)]
    except TypeError:
        return []


def jsonl(path):
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def cve_year(c):
    m = re.fullmatch(r"CVE-(\d{4})-\d+", c)
    return int(m.group(1)) if m else None


# ------------------------------------------------------------------ inputs
def load_m0(m0):
    m0 = Path(m0)
    x1_cves, x1_repos, x1_funcs, fresh, dry_funcs = set(), set(), [], set(), []
    for m in range(1, 11):
        p = m0 / "releases" / f"R2026-{m:02d}" / "pairs.jsonl"
        for r in jsonl(p):
            x1_cves.add(r["cve"])
            x1_repos.add(str(r["repo"]).lower())
            x1_funcs += [r[k] for k in ("pre_code", "post_code") if isinstance(r.get(k), str)]
    nvd = {r["id"]: r for r in json.load(open(m0 / "results/cves.json", encoding="utf-8"))}
    fresh |= {r["id"] for r in json.load(open(m0 / "results/cves_2026-12-03.json", encoding="utf-8"))}
    for name in ("pairs", "negatives", "uncertain"):
        p = m0 / "dryrun/R2026-11" / f"{name}.jsonl"
        if p.is_file():
            for r in jsonl(p):
                if r.get("cve"):
                    fresh.add(r["cve"])
                dry_funcs += [r[k] for k in ("pre_code", "post_code", "code") if isinstance(r.get(k), str)]
    man = m0 / "dryrun/R2026-11/manifest.json"
    if man.is_file():
        fresh |= set((json.load(open(man, encoding="utf-8")).get("cve_outcome") or {}))
    return {"x1_cves": x1_cves, "x1_repos": x1_repos, "x1_funcs": x1_funcs, "dry_funcs": dry_funcs, "fresh": fresh, "nvd": nvd}


def case_functions(cases_dirs):
    out = []
    for d in cases_dirs:
        for f in sorted(glob.glob(os.path.join(d, "*_cases.json"))):
            if "m1" in os.path.basename(f).replace("_", "").replace("-", "").lower():
                continue
            doc = json.load(open(f, encoding="utf-8"))
            out += [c["code"] for c in (doc.get("cases") or []) if isinstance(c.get("code"), str)]
    return out


def load_vulspot(vdir):
    import pandas as pd
    vdir = Path(vdir)
    cols = ["idx", "project", "project_url", "is_vulnerable", "fixed_func_idx", "func_body", "cve_list", "cve_descriptions", "cwe_1003_list"]
    df = pd.read_parquet(vdir / "data.parquet", columns=cols)
    rows = {int(r["idx"]): r for r in df.to_dict("records")}
    evidx = set()
    for name in ("chrono", "project_holdout"):
        sp = json.load(open(vdir / "splits" / f"{name}.json", encoding="utf-8"))
        for k in ("val", "test"):
            evidx |= {int(i) for i in sp.get(k) or []}
    cands, ev_funcs = [], [rows[i]["func_body"] for i in sorted(evidx) if i in rows and isinstance(rows[i]["func_body"], str)]
    for i in sorted(rows):
        r = rows[i]
        if r["is_vulnerable"] is not True and str(r["is_vulnerable"]) != "True":
            continue
        fx = r["fixed_func_idx"]
        try:
            si = int(float(fx))
        except (TypeError, ValueError):
            continue
        if fx != fx or si not in rows:
            continue
        s = rows[si]
        descs = as_list(r["cve_descriptions"])
        cves = as_list(r["cve_list"])
        cands.append({"pair": f"vsp{i}", "source": "vulspot", "v_raw": r["func_body"], "s_raw": s["func_body"], "cves": cves, "descs": descs,
                      "project": project_of(r["project_url"], r["project"]), "cwe": as_list(r["cwe_1003_list"]), "rows": {i, si}})
    return cands, ev_funcs, evidx


def load_primevul(pdir):
    pdir = Path(pdir)
    rows = list(jsonl(pdir / "primevul_train_paired.jsonl"))
    cands = []
    for k in range(0, len(rows) - 1, 2):
        v, s = rows[k], rows[k + 1]
        if int(v["target"]) != 1 or int(s["target"]) != 0:
            continue
        cands.append({"pair": f"pv{v['idx']}", "source": "primevul", "v_raw": v["func"], "s_raw": s["func"], "cves": as_list(v.get("cve")), "descs": as_list(v.get("cve_desc")),
                      "project": project_of(v.get("project_url"), v.get("project")), "cwe": as_list(v.get("cwe")), "rows": set()})
    ev = []
    for name in ("primevul_valid_paired", "primevul_test_paired", "primevul_valid", "primevul_test"):
        p = pdir / f"{name}.jsonl"
        if p.is_file():
            ev += [r["func"] for r in jsonl(p) if isinstance(r.get("func"), str)]
    return cands, ev


def load_reposvul(files):
    cands = []
    for f in files:
        for r in jsonl(f):
            k = 0
            proj = str(r.get("project") or "")
            project = proj.lower() if "/" in proj else project_of(r.get("html_url") or r.get("url"), proj)
            for d in r.get("details") or []:
                before, after = d.get("function_before"), d.get("function_after")
                if not isinstance(before, list) or not isinstance(after, list) or len(before) != len(after):
                    continue
                for b, a in zip(before, after):
                    if str(b.get("target")) != "1":
                        continue
                    cands.append({"pair": f"rv:{r['cve_id']}:{str(r['commit_id'])[:12]}:{k}", "source": "reposvul", "v_raw": b["function"], "s_raw": a["function"],
                                  "cves": [r["cve_id"]], "descs": [r.get("cve_description")], "project": project, "cwe": as_list(r.get("cwe_id")), "rows": set()})
                    k += 1
    return cands


# ------------------------------------------------------------------ rules
def added_lines(v_raw, s_raw):
    a, b = v_raw.split("\n"), s_raw.split("\n")
    out = []
    for tag, _i1, _i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag in ("insert", "replace"):
            out += b[j1:j2]
    return out


def quotes_fix(p, desc_raw, desc_scrubbed):
    for ln in added_lines(p["v_raw"], p["s_raw"]):
        s = ln.strip()
        if len(re.sub(r"\s", "", s)) >= MIN_QUOTE and (s in desc_raw or s in desc_scrubbed):
            return True
    return False


def hashes(code):
    return {norm_hash(code), norm_hash(strip_comments(code))}


def cap(pairs, keyf, limit):
    groups = {}
    for p in sorted(pairs, key=lambda q: q["pair"]):
        groups.setdefault(keyf(p), []).append(p)
    kept = []
    for key in sorted(groups):
        g = groups[key]
        kept += random.Random(SEED).sample(g, limit) if len(g) > limit else g
    return kept


def build(a):
    m0 = load_m0(a.m0_root)
    vcands, vev, vidx = load_vulspot(a.vulspot_dir)
    pcands, pev = load_primevul(a.primevul_dir)
    rcands = load_reposvul(a.reposvul)
    eval_hashes = set()
    for c in vev + pev + case_functions(a.cases_dir):
        eval_hashes |= hashes(c)
    x1_dry = m0["x1_funcs"] + m0["dry_funcs"]
    x1_canon = {canon(r) for r in m0["x1_repos"]}
    x1_cmp = sorted(set(x1_dry) | {strip_comments(c) for c in x1_dry})   # the training side is comment-stripped: compare with the stripped X1 text too
    x1_dry_hashes = set()
    for c in x1_dry:
        x1_dry_hashes |= hashes(c)
    cands = sorted(vcands, key=lambda p: p["pair"]) + sorted(pcands, key=lambda p: p["pair"]) + sorted(rcands, key=lambda p: p["pair"])
    stats = {"candidate_pairs": {s: sum(p["source"] == s for p in cands) for s in SOURCES}, "drops": {r: 0 for r in RULES}}
    drops = stats["drops"]
    live = cands

    def apply(rule, pred):
        nonlocal live
        keep = []
        for p in live:
            if pred(p):
                drops[rule] += 1
            else:
                keep.append(p)
        live = keep

    for p in live:
        p["cve"], p["raw"] = "", ""
        for c, d in zip(p["cves"], p["descs"]):
            if isinstance(c, str) and c and isinstance(d, str) and d.strip():
                p["cve"], p["raw"] = c, d
                break
    apply("drop_no_cve_or_description", lambda p: not p["cve"])
    apply("drop_x1_cve", lambda p: any(c in m0["x1_cves"] for c in p["cves"]))

    def date_bad(c):
        r = m0["nvd"].get(c)
        if r is not None:
            return str(r.get("pub") or "") >= PUB_CUTOFF
        y = cve_year(c)
        return y is not None and y > 2024
    apply("drop_cve_date", lambda p: any(date_bad(c) for c in p["cves"]))
    apply("drop_fresh_cve", lambda p: any(c in m0["fresh"] for c in p["cves"]))
    apply("drop_x1_repo", lambda p: p["project"] in m0["x1_repos"])
    apply("drop_x1_repo_canon", lambda p: canon(p["project"]) in x1_canon or p["project"].split("/")[-1] in UMBRELLAS)
    apply("drop_eval_split", lambda p: bool(p["rows"] & vidx) or bool((hashes(p["v_raw"]) | hashes(p["s_raw"])) & eval_hashes))
    for p in live:
        p["v"], p["s"] = strip_comments(p["v_raw"]), strip_comments(p["s_raw"])
    apply("drop_too_long", lambda p: len(p["v"]) > MAX_CHARS or len(p["s"]) > MAX_CHARS)
    apply("drop_identical", lambda p: p["v"] == p["s"])
    seen = set(x1_dry_hashes)
    keep = []
    for p in live:
        h = hashes(p["v_raw"]) | hashes(p["s_raw"]) | hashes(p["v"]) | hashes(p["s"])
        if h & seen:
            drops["drop_exact_duplicate"] += 1
        else:
            seen |= h
            keep.append(p)
    live = keep
    if live and x1_cmp:
        jv = max_jaccards([p["v"] for p in live], x1_cmp)
        js = max_jaccards([p["s"] for p in live], x1_cmp)
        near = {id(p) for p, x, y in zip(live, jv, js) if max(x, y) >= JACCARD_MAX}
    else:
        near = set()
    apply("drop_near_duplicate", lambda p: id(p) in near)
    for p in live:
        p["desc"] = scrub(p["raw"])
    apply("drop_short_description", lambda p: len(p["desc"]) < MIN_DESC)
    apply("drop_quotes_fix", lambda p: quotes_fix(p, p["raw"], p["desc"]))
    apply("drop_identifier_leak", lambda p: identifier_leak(p["desc"], p["v"], p["s"]))
    n0 = len(live)
    live = cap(live, lambda p: p["cve"], CVE_CAP)
    drops["drop_cap_per_cve"] = n0 - len(live)
    n0 = len(live)
    live = cap(live, lambda p: p["project"], REPO_CAP)
    drops["drop_cap_per_repo"] = n0 - len(live)
    live.sort(key=lambda p: (p["project"], p["pair"]))
    items = []
    for p in live:
        for lab, side, code in (("VULNERABLE", "V", p["v"]), ("SAFE", "S", p["s"])):
            items.append({"id": f"adv:{p['pair']}:{side}", "code": code, "code_chars": len(code), "toks": max(1, len(code) // 3), "label": lab, "pair": p["pair"],
                          "project": p["project"], "rank": len(items) + 1, "cwe": list(p["cwe"]),
                          "user": "Advisory: " + p["desc"] + "\n\n" + make_user(code), "target": f"VERDICT: {lab}", "cve": p["cve"], "source": p["source"]})
    stats["kept_pairs"] = len(live)
    stats["seed"] = SEED
    stats["by_source"] = dict(sorted(Counter(p["source"] for p in live).items()))
    stats["by_repo"] = dict(sorted(Counter(p["project"] for p in live).items()))
    stats["by_year"] = dict(sorted(Counter(str(cve_year(p["cve"])) for p in live).items()))
    return items, stats


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--m0-root", default=str(Path.home() / "missions/cyberdef-live-m0"))
    ap.add_argument("--vulspot-dir", default=str(Path.home() / "missions/cyberdef-llm/data/vulspot/cpp/full"))
    hub = sorted(glob.glob(str(Path.home() / ".cache/huggingface/hub/datasets--colin--PrimeVul/snapshots/*")))
    ap.add_argument("--primevul-dir", default=hub[0] if hub else "")
    raw = Path.home() / "freshcve_dedup/raw"
    ap.add_argument("--reposvul", action="append", default=None, help=f"ReposVul jsonl (repeatable); default {raw}/nasirhm_reposvul/ReposVul_c.jsonl and reposvul_official/ReposVul_cpp.jsonl")
    ap.add_argument("--cases-dir", action="append", default=None)
    ap.add_argument("--out-dir", default=str(ROOT / "results/k8"))
    a = ap.parse_args(argv)
    a.reposvul = a.reposvul or [str(raw / "nasirhm_reposvul/ReposVul_c.jsonl"), str(raw / "reposvul_official/ReposVul_cpp.jsonl")]
    a.cases_dir = a.cases_dir or [str(ROOT / "results")]
    out = Path(a.out_dir)
    targets = [out / "adv_train_items.json", out / "adv_train_stats.json"]
    for t in targets:
        if t.exists():
            sys.exit(f"{t} exists; outputs are write-once")
    items, stats = build(a)
    doc = {"items": items, "note": NOTE, "seed": SEED, "stats": stats}
    out.mkdir(parents=True, exist_ok=True)
    with open(targets[0], "x", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(doc, indent=1) + "\n")
    with open(targets[1], "x", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(stats, indent=1) + "\n")
    print(json.dumps({"kept_pairs": stats["kept_pairs"], "drops": stats["drops"], "by_source": stats["by_source"]}))
    return 0


if __name__ == "__main__":
    main()
