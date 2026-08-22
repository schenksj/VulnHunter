#!/usr/bin/env python3
"""
Deterministic scorer for the VulnHunter cross-model bake-off.

Reads the normalized data layer (no LLM, no network) and emits scorecard.json.
Run this every time you add/change a run — it recomputes ALL runs' metrics from
the frozen answer key. Adding a contestant never requires re-judging existing
findings; it only shifts recall denominators, which this handles automatically.

    python3 eval/score.py            # writes eval/scorecard.json, prints a table

Inputs  (eval/):
    registry.json       frozen answer key: canonical vulns + adjudicated verdicts
    findings_map.json   join table: which run reported which canon_id, at what severity
    runs_manifest.json  one entry per run: cost + effort
Output:
    scorecard.json      per-run metrics + field-level totals
"""
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
def load(name): return json.load(open(os.path.join(HERE, name)))

SEVW = {"Critical":5, "High":4, "Medium":3, "Low":2, "Informational":1, "None":0}
REAL = {"real_exploitable", "real_not_exploitable"}

def main():
    registry = load("registry.json")["canonical"]
    fmap     = load("findings_map.json")["runs"]
    manifest = load("runs_manifest.json")["runs"]

    verdict = {c["canon_id"]: c["verdict"] for c in registry}
    real_ids = [c["canon_id"] for c in registry if c["verdict"]["classification"] in REAL]
    total_real_weight = sum(SEVW[verdict[i]["adjudicated_severity"]] for i in real_ids)
    n_exploitable = sum(1 for c in registry
                        if c["verdict"]["classification"] in REAL and c["verdict"]["exploitable"])
    n_high = sum(1 for c in registry
                 if c["verdict"]["classification"] in REAL and c["verdict"]["adjudicated_severity"] == "High")

    # who found each canon (for uniqueness / diversity)
    finders = {}
    for run_key, items in fmap.items():
        for it in items:
            finders.setdefault(it["canon_id"], set()).add(run_key)

    rows = []
    for m in manifest:
        rk = m["run_key"]; cost = m["cost_usd"]
        reported = fmap.get(rk, [])
        rep_ids = [it["canon_id"] for it in reported]
        sev_of  = {it["canon_id"]: it["reported_severity"] for it in reported}

        tp = [i for i in rep_ids if verdict.get(i, {}).get("classification") in REAL]
        fp = [i for i in rep_ids if verdict.get(i, {}).get("classification") not in REAL]

        recall_w = sum(SEVW[verdict[i]["adjudicated_severity"]] for i in tp)
        inflated = deflated = 0
        for i in tp:
            d = SEVW.get(sev_of.get(i), 0) - SEVW.get(verdict[i]["adjudicated_severity"], 0)
            if d > 0: inflated += 1
            elif d < 0: deflated += 1
        bad_cite = sum(1 for i in tp if verdict[i].get("citation_valid") is False)

        exploit_found = sum(1 for i in tp if verdict[i]["exploitable"])
        high_found    = sum(1 for i in tp if verdict[i]["adjudicated_severity"] == "High")
        unique_real   = [i for i in tp if finders.get(i) == {rk}]

        e = m.get("effort", {})
        rows.append({
            "run_key": rk, "model": m["model"], "cost": cost, "note": m.get("note", ""),
            "reported": len(rep_ids), "true_positives": len(tp), "false_positives": len(fp),
            "precision": round(len(tp)/len(rep_ids), 3) if rep_ids else None,
            "recall": round(len(tp)/len(real_ids), 3) if real_ids else 0,
            "recall_weighted": round(recall_w/total_real_weight, 3) if total_real_weight else 0,
            "wtd_recall_per_dollar": round((recall_w/total_real_weight)/cost, 4) if total_real_weight and cost else 0,
            "cost_per_tp": round(cost/len(tp), 2) if tp else None,
            "tp_per_dollar": round(len(tp)/cost, 3) if cost else 0,
            "exploitable_found": exploit_found, "high_found": high_found,
            "severity_inflated": inflated, "severity_deflated": deflated,
            "invalid_citations": bad_cite,
            "unique_real": len(unique_real), "unique_real_ids": unique_real,
            "wallclock_min": e.get("wallclock_min"), "tool_calls": e.get("tool_calls"),
            "subagents": e.get("subagents"),
            "tp_ids": tp, "fp_ids": fp,
        })

    rows.sort(key=lambda r: (-(r["recall_weighted"]), -(r["true_positives"])))
    for i, r in enumerate(rows, 1): r["rank"] = i

    out = {
        "schema_version": 1,
        "answer_key": {"canonical": len(registry), "real": len(real_ids),
                       "real_weight": total_real_weight, "exploitable": n_exploitable, "high": n_high},
        "runs": rows,
    }
    json.dump(out, open(os.path.join(HERE, "scorecard.json"), "w"), indent=2)

    # pretty print
    print(f"Answer key: {len(real_ids)} real / {len(registry)} canonical "
          f"({n_exploitable} exploitable, {n_high} High), weight {total_real_weight}\n")
    hdr = f'{"#":>2} {"run":14} {"cost":>7} {"TP":>3} {"FP":>3} {"prec":>5} {"recall":>6} {"wrec":>5} {"$/TP":>6} {"TP/$":>5} {"expl":>4} {"high":>4}'
    print(hdr); print("-"*len(hdr))
    for r in rows:
        p = f'{r["precision"]:.3f}' if r["precision"] is not None else "  — "
        cpt = f'{r["cost_per_tp"]:.2f}' if r["cost_per_tp"] is not None else "  — "
        print(f'{r["rank"]:>2} {r["run_key"]:14} {r["cost"]:>7.2f} {r["true_positives"]:>3} '
              f'{r["false_positives"]:>3} {p:>5} {r["recall"]:>6.3f} {r["recall_weighted"]:>5.3f} '
              f'{cpt:>6} {r["tp_per_dollar"]:>5.3f} {r["exploitable_found"]:>4} {r["high_found"]:>4}')
    print(f'\nwrote {os.path.join(HERE,"scorecard.json")}')

if __name__ == "__main__":
    sys.exit(main())
