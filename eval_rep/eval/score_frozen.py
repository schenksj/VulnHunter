#!/usr/bin/env python3
"""
Score every run against a *frozen prefix* of the answer key — i.e. only the
canonical vulns numbered <= N. Used to separate "found more" from "wrote more of
the key": a run that introduces new canonical vulns is credited for them in the
main scorecard, but on the pre-existing key everyone is measured on the same set.

    python3 eval/score_frozen.py 78      # key as it stood before the glm53 round
"""
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
load = lambda n: json.load(open(os.path.join(HERE, n)))
SEVW = {"Critical":5,"High":4,"Medium":3,"Low":2,"Informational":1,"None":0}
REAL = {"real_exploitable","real_not_exploitable"}
num  = lambda cid: int(cid.split("-")[1])

def main(cut):
    reg = [c for c in load("registry.json")["canonical"] if num(c["canon_id"]) <= cut]
    fmap, manifest = load("findings_map.json")["runs"], load("runs_manifest.json")["runs"]
    verdict = {c["canon_id"]: c["verdict"] for c in reg}
    real = [c["canon_id"] for c in reg if c["verdict"]["classification"] in REAL]
    tw = sum(SEVW[verdict[i]["adjudicated_severity"]] for i in real)
    highs = [i for i in real if verdict[i]["adjudicated_severity"] == "High"]
    expl  = [i for i in real if verdict[i]["exploitable"]]

    rows = []
    for m in manifest:
        rk = m["run_key"]
        rep = [it["canon_id"] for it in fmap.get(rk, []) if num(it["canon_id"]) <= cut]
        tp  = [i for i in rep if verdict.get(i, {}).get("classification") in REAL]
        w   = sum(SEVW[verdict[i]["adjudicated_severity"]] for i in tp)
        rows.append({"run": rk, "tp": len(tp),
                     "recall": w and round(len(tp)/len(real), 3) or round(len(tp)/len(real), 3),
                     "wrec": round(w/tw, 3) if tw else 0,
                     "high": sum(1 for i in tp if i in highs),
                     "expl": sum(1 for i in tp if i in expl)})
    rows.sort(key=lambda r: (-r["wrec"], -r["tp"]))
    print(f"Frozen key CANON-01..{cut}: {len(real)} real / {len(reg)} canonical "
          f"({len(expl)} exploitable, {len(highs)} High), weight {tw}\n")
    print(f'{"run":14} {"TP":>3} {"recall":>7} {"wrec":>6} {"expl":>5} {"high":>5}')
    for r in rows:
        print(f'{r["run"]:14} {r["tp"]:>3} {r["recall"]:>7.3f} {r["wrec"]:>6.3f} '
              f'{r["expl"]:>5} {r["high"]:>5}')

if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 10**9)
