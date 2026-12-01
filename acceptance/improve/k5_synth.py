"""Synthetic world for the K5d checker selftests (never used by a real check). Not a checker.

Builds, in a temp dir: 4 VSP-T pairs, 2 dev2 pairs, 1 dev3 pair, two M1 releases, a small VulSpot frame, a PrimeVul file
(normal projects, a 46-pair project for the cap, and one decoy pair per drop rule), K4b item files, an alias table, and
a CORRECT set of K5d item files built from the checker's own derivation. Mutants edit the correct files or append a
decoy pair that a correct build would have dropped.
"""
from __future__ import annotations

import json
from pathlib import Path

import k5_common as K


def case_rows(tag_prefix, pairs, project, key):
    out = []
    for i, (v, s) in enumerate(pairs):
        for lab, code in (("VULNERABLE", v), ("SAFE", s)):
            out.append({"id": f"{key}:{i}:{lab[0]}", "code": code, "code_chars": len(code), "lines": code.count("\n") + 1,
                        "label": lab, "pair": f"{key}{i}", "project": project(i), "cwe": ["CWE-1"], "truncated": False,
                        "source": "core"})
    return out


def site_target(vcode, scode, side, label):
    from check_site_targets import site_candidates
    cands = sorted(site_candidates(vcode, scode, side))
    return f"VERDICT: {label}\nSITE: {cands[0] if cands else ''}"


def k4b_items(tags, base_pair):
    items = []
    for n, tag in enumerate(tags):
        v = K.gen_func(tag, 8)
        s = K.edit_func(v)
        pair = str(base_pair + n)
        for lab, code, side in (("VULNERABLE", v, "V"), ("SAFE", s, "S")):
            items.append({"id": f"vspsft:{pair}:{lab[0]}", "code": code, "code_chars": len(code), "toks": len(code.split()),
                          "label": lab, "pair": pair, "project": f"k4proj{n}", "src_idx": int(pair), "cwe": ["CWE-787"],
                          "rank": 12, "target": site_target(v, s, side, lab)})
    return items


def ext_item_pair(rows, vi, si, prefix="primevul"):
    """The two K5d items of one PrimeVul pair (the shape a correct builder writes)."""
    v, s = K.strip_comments(rows[vi]["func"]), K.strip_comments(rows[si]["func"])
    out = []
    for lab, code, side, r in (("VULNERABLE", v, "V", rows[vi]), ("SAFE", s, "S", rows[si])):
        out.append({"id": f"k5:{rows[vi]['idx']}:{lab[0]}", "code": code, "code_chars": len(code), "toks": len(code.split()),
                    "label": lab, "pair": f"pv{rows[vi]['idx']}", "project": K.item_project(rows[vi]),
                    "src_idx": int(r["idx"]), "cwe": [], "rank": 1, "target": site_target(v, s, side, lab),
                    "source": "primevul"})
    return out


def build_ext(D):
    items = []
    for proj in sorted(D["per"]):
        for p in D["per"][proj][:K.CAP]:
            items += ext_item_pair(D["rows"], p["vi"], p["si"])
    return items


def stats_block(D):
    return {"k5_external": dict(D["stats"])}


def make_world(tmp):
    import pandas as pd
    tmp = Path(tmp)
    # ---- held-out cases
    vt = [(K.gen_func(f"vt{i}", 10, camel=True), None) for i in range(4)]
    vt = [(v, K.edit_func(v)) for v, _ in vt]
    vspt = case_rows("vt", vt, lambda i: "foobar" if i == 3 else f"vsptproj{i}", "vsp")
    d2 = [(K.gen_func(f"dvb{i}", 10), None) for i in range(2)]
    d2 = case_rows("d2", [(v, K.edit_func(v)) for v, _ in d2], lambda i: "devtwoproj", "d2p")
    d3 = case_rows("d3", [(K.gen_func("dvc0", 10), K.edit_func(K.gen_func("dvc0", 10)))], lambda i: "devthreeproj", "d3p")
    K.write_json(tmp / "vspt.json", {"cases": vspt})
    K.write_json(tmp / "dev2.json", {"cases": d2})
    K.write_json(tmp / "dev3.json", {"cases": d3})
    # ---- M1
    m1 = {}
    for r, rel in enumerate(["R2026-01", "R2026-02"]):
        rows = []
        for i in range(2):
            pre = "/* old note */\n" + K.gen_func(f"mo{r}{i}", 10)
            post = K.edit_func(K.gen_func(f"mo{r}{i}", 10)) + "\n// done"
            rows.append({"repo": f"https://github.com/m1/repo{r}{i}", "cve": f"CVE-2026-{r}{i}", "commit": f"{r}{i}" * 20,
                         "file": "a.c", "func_name": "f", "id": f"CVE-2026-{r}{i}:a.c:f", "pre_code": pre, "post_code": post,
                         "pre_hash": "x", "post_hash": "y", "cwe": "CWE-476", "label_rule": "single_function"})
        d = tmp / "m1" / "releases" / rel
        d.mkdir(parents=True)
        (d / "pairs.jsonl").write_text("\n".join(json.dumps(x) for x in rows) + "\n", encoding="utf-8")
        K.write_json(d / "manifest.json", {"release": rel})
        m1[rel] = rows
    # ---- decoy functions
    hash_fn = K.gen_func("hsh0", 10)
    hash_s = K.edit_func(hash_fn)
    commit_hex = "c0ffee" * 6 + "abcd"
    vs_rows = [{"project": p, "project_url": f"https://github.com/vendor/{p}", "commit_id": f"{i:040x}",
                "func_body": c["code"]} for i, (p, c) in enumerate((c["project"], c) for c in vspt if c["label"] == "VULNERABLE")]
    vs_rows += [{"project": "other", "project_url": "https://github.com/vendor/other", "commit_id": commit_hex,
                 "func_body": K.gen_func("vsx", 10)},
                {"project": "other", "project_url": "https://github.com/vendor/other", "commit_id": "9" * 40,
                 "func_body": "/* gone */\n" + hash_fn}]
    frame = pd.DataFrame(vs_rows)
    # ---- PrimeVul
    pv, nid = [], [1000]

    def add(project, v, s, url=None, commit=None):
        nid[0] += 1
        c = commit or f"{nid[0]:040x}"
        u = url or f"https://github.com/pv/{project}"
        for target, code in ((1, v), (0, s)):
            nid[0] += 1
            pv.append({"idx": str(nid[0]), "project": project, "commit_id": c, "project_url": u, "target": target, "func": code})
    for i in range(46):
        f = K.gen_func(f"big{i}", 8)
        add("pv_big", "/* c */\n" + f, K.edit_func(f))
    for proj, n in (("pv_a", 3), ("pv_b", 3), ("pv_c", 2)):
        for i in range(n):
            f = K.gen_func(f"{proj.replace('_', '')}{i}", 8)
            add(proj, f, K.edit_func(f))
    decoys = {}

    def decoy(name, project, v, s, **kw):
        decoys[name] = len(pv) // 2
        add(project, v, s, **kw)
    long_f = K.gen_func("lng", 120)
    decoy("long", "pv_long", long_f, K.edit_func(long_f))
    same = K.gen_func("idn", 8)
    decoy("identical", "pv_ident", same, same)
    fk = K.gen_func("frk", 8)
    decoy("fork", "libgd", fk, K.edit_func(fk), url="https://github.com/libgd/libgd")
    al = K.gen_func("als", 8)
    decoy("alias", "FooBarLib", al, K.edit_func(al), url="https://github.com/zz/FooBarLib")
    cm = K.gen_func("cmt", 8)
    decoy("commit", "pv_commit", cm, K.edit_func(cm), commit=commit_hex)
    decoy("hash", "pv_hash", hash_fn, hash_s)
    m1pre = K.strip_comments(m1["R2026-01"][0]["pre_code"])
    decoy("m1", "pv_m1", m1pre, K.edit_func(m1pre))
    ex = vt[0][0]
    decoy("heldout", "pv_held", ex, K.edit_func(ex))
    rn = K.camel_to_snake(vt[1][0])
    decoy("renamed", "pv_renamed", rn, K.edit_func(rn))
    pvp = tmp / "primevul.jsonl"
    pvp.write_text("\n".join(json.dumps(r) for r in pv) + "\n", encoding="utf-8")
    # ---- K4b files
    k4 = {"pilot": k4b_items(["kba", "kbb", "kbc"], 500), "d3": k4b_items(["kba", "kbb"], 500),
          "sft": k4b_items(["kba", "kbb", "kbc", "kbd"], 500)}
    w = {"root": tmp, "k4b": {}, "k5": {}, "m1_cases": tmp / "results/m1_cases.json", "primevul": pvp,
         "vspt": tmp / "vspt.json", "dev2": tmp / "dev2.json", "dev3": tmp / "dev3.json", "m1_root": tmp / "m1",
         "vulspot": frame, "alias": tmp / "alias.json", "pins": tmp / "pins.json", "git": None, "cap": K.CAP,
         "releases": ["R2026-01", "R2026-02"], "expect_m1": (4, 8)}
    K.write_json(w["alias"], {"foobarlib": "foobar"})
    for k, items in k4.items():
        w["k4b"][k] = tmp / "results" / f"k4b_{k}.json"
        w["k5"][k] = tmp / "results" / f"k5d_{k}.json"
        K.write_json(w["k4b"][k], {"items": items, "note": "k4b", "stats": {}})
    held = K.Held(w)
    D = K.derive(w, held, K.load_alias(w["alias"])[0], K.CAP)
    ext = build_ext(D)
    for k, items in k4.items():
        K.write_json(w["k5"][k], {"items": items + ext, "note": "k5d", "stats": stats_block(D)})
    pin_all(w)
    return w, {"D": D, "decoys": decoys, "pv": pv, "ext": ext, "k4": k4, "vt": vt, "m1": m1, "held": held}


def pin_all(w):
    pins = {}
    for k, p in w["k5"].items():
        if Path(p).is_file():
            pins[f"results/{Path(p).name}"] = K.sha256_file(p)
    if Path(w["m1_cases"]).is_file():
        pins["results/m1_cases.json"] = K.sha256_file(w["m1_cases"])
    K.write_json(w["pins"], pins)


def decoy_items(info, name):
    rows = info["D"]["rows"]
    i = info["decoys"][name]
    return ext_item_pair(rows, 2 * i, 2 * i + 1)
