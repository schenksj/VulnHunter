#!/usr/bin/env python3
"""
Merge one run's deltas (produced by add_run_workflow.js) into the data layer.
Idempotent by run_key: re-merging the same run replaces its rows rather than
duplicating. Backs up each file to <name>.bak before writing.

    python3 eval/merge_run.py eval/_pending_<key>.json
    python3 eval/score.py && python3 eval/make_dashboard.py

You can also hand-author a pending file (no workflow) when you already know the
mapping — the schema is small; see eval/README.md.
"""
import json, os, sys, shutil

HERE = os.path.dirname(os.path.abspath(__file__))
def path(n): return os.path.join(HERE, n)
def load(n): return json.load(open(path(n)))
def save(n, obj):
    if os.path.exists(path(n)): shutil.copy(path(n), path(n) + ".bak")
    json.dump(obj, open(path(n), "w"), indent=2)

def main(pending_path):
    d = json.load(open(pending_path))
    rk = d["run_key"]

    # 1) runs_manifest.json — replace-or-append by run_key
    man = load("runs_manifest.json")
    man["runs"] = [r for r in man["runs"] if r["run_key"] != rk] + [d["manifest_entry"]]
    save("runs_manifest.json", man)

    # 2) registry.json — append new canonical (skip ids already present)
    reg = load("registry.json")
    have = {c["canon_id"] for c in reg["canonical"]}
    added = [c for c in d.get("new_canonical", []) if c["canon_id"] not in have]
    reg["canonical"] += added
    save("registry.json", reg)

    # 3) findings_map.json — replace this run's list
    fm = load("findings_map.json")
    # dedupe by canon_id, keep highest reported severity
    SEVW = {"Critical":5,"High":4,"Medium":3,"Low":2,"Informational":1,"Unknown":0,"None":0}
    seen = {}
    for it in d.get("findings_map_entry", []):
        c = it["canon_id"]
        if c not in seen or SEVW.get(it["reported_severity"],0) > SEVW.get(seen[c]["reported_severity"],0):
            seen[c] = it
    fm["runs"][rk] = list(seen.values())
    if not fm["runs"][rk]:
        fm["runs"].pop(rk, None)   # a run that found nothing (e.g. gemma) has no map entry
    save("findings_map.json", fm)

    # 4) stage_ratings.json — replace this run's ratings
    if d.get("stage_ratings_entry"):
        sr = load("stage_ratings.json")
        sr["runs"][rk] = d["stage_ratings_entry"]
        save("stage_ratings.json", sr)

    print(f"merged run '{rk}': +{len(added)} new canonical vulns, "
          f"{len(fm['runs'].get(rk, []))} findings mapped, "
          f"stage_ratings={'yes' if d.get('stage_ratings_entry') else 'no'}")
    print("next: python3 eval/score.py && python3 eval/make_dashboard.py")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: python3 eval/merge_run.py eval/_pending_<key>.json"); sys.exit(1)
    main(sys.argv[1])
