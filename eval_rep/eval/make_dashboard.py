#!/usr/bin/env python3
"""
Regenerate dashboard.html from the normalized data layer. No LLM, no network.
Every view (scorecard, exploitable-coverage bars, cost/TP Pareto, per-stage
heatmap, run-to-run variance, unique-findings list, verdict banner) is COMPUTED
from the data files, so adding a run = rerun score.py then this, and republish.

    python3 eval/score.py && python3 eval/make_dashboard.py

Inputs (eval/): scorecard.json, registry.json, stage_ratings.json, runs_manifest.json
Output: eval/dashboard.html   (publish with the Artifact tool)
"""
import json, re, os, itertools

HERE = os.path.dirname(os.path.abspath(__file__))
def load(n): return json.load(open(os.path.join(HERE, n)))

SEVW = {"Critical":5,"High":4,"Medium":3,"Low":2,"Informational":1,"None":0}
STAGE_KEYS = ["phase1_recon","phase2_hunt","phase2b_verify","phase3_repro_test_fix","phase3d_sweep","phase4_report"]

def build_payload():
    sc   = load("scorecard.json")
    reg  = {c["canon_id"]: c for c in load("registry.json")["canonical"]}
    srat = load("stage_ratings.json")["runs"]
    ak   = sc["answer_key"]
    runs = sc["runs"]

    # disambiguate duplicate models -> "run 1 / run 2"
    model_counts = {}
    for r in runs: model_counts.setdefault(r["model"], []).append(r["run_key"])
    # Label order comes from the run_key / manifest order, never from rank order,
    # so "run 2" always means the same run no matter how the scorecard sorts.
    manifest_order = {m["run_key"]: i for i, m in enumerate(load("runs_manifest.json")["runs"])}
    def _key_ord(k):
        m = re.search(r"_run(\d+)$", k)
        return (int(m.group(1)) if m else 0, manifest_order.get(k, 10**6))
    run_ord = {}
    for m, keys in model_counts.items():
        for i, k in enumerate(sorted(keys, key=_key_ord), 1): run_ord[k] = (len(keys), i)

    def short(model): return model.split("/")[-1]
    def sub(r):
        n, i = run_ord[r["run_key"]]
        bits = []
        if n > 1: bits.append(f"run {i}")
        bits.append(f"${r['cost']:.2f}")
        if r["note"]: bits.append(r["note"][:22])
        return " · ".join(bits)

    # Pareto frontier: minimize cost, maximize TP (non-dominated)
    def dominated(r):
        return any(o["cost"] <= r["cost"] and o["true_positives"] >= r["true_positives"]
                   and (o["cost"] < r["cost"] or o["true_positives"] > r["true_positives"])
                   for o in runs if o is not r)
    frontier = {r["run_key"]: (not dominated(r)) for r in runs}

    stage_sum = {k: sum(v["score"] for v in s.values()) for k, s in srat.items()}

    rows = []
    for r in runs:
        rk = r["run_key"]
        rows.append({
            "rank": r["rank"], "key": rk, "model": short(r["model"]), "sub": sub(r),
            "cost": r["cost"], "rep": r["reported"], "tp": r["true_positives"], "fp": r["false_positives"],
            "prec": r["precision"], "rec": r["recall"], "wrec": r["recall_weighted"],
            "cpt": r["cost_per_tp"], "tpd": r["tp_per_dollar"], "inf": r["severity_inflated"],
            "stage": stage_sum.get(rk, 0),
            "high": r["high_found"], "expl": r["exploitable_found"],
            "win": r["rank"] == 1,
            "dim": (r["true_positives"] == 0) or dominated(r),
        })

    # coverage bars (exploitable of total; solid portion = High)
    coverage = sorted(
        [{"lab": short(r["model"]) + (f" r{run_ord[r['run_key']][1]}" if run_ord[r["run_key"]][0] > 1 else ""),
          "high": r["high_found"], "other": r["exploitable_found"]} for r in runs],
        key=lambda c: (-c["high"], -c["other"]))

    # pareto points
    pareto = [{"x": r["cost"], "y": r["true_positives"], "key": short(r["model"]),
               "front": frontier[r["run_key"]], "win": r["rank"] == 1} for r in runs]

    # heatmap
    heat = []
    order = sorted(runs, key=lambda r: -stage_sum.get(r["run_key"], 0))
    for r in order:
        rk = r["run_key"]; s = srat.get(rk, {})
        v = [s.get(k, {"score": 0})["score"] for k in STAGE_KEYS]
        heat.append({"k": short(r["model"]) + (f"·r{run_ord[rk][1]}" if run_ord[rk][0] > 1 else ""),
                     "v": v, "sum": sum(v)})

    # run-to-run variance for any model with >=2 runs
    variance = None
    # Choose the most informative pair (largest combined evidence), and order the two
    # runs by their run number so "run 1" in the panel is run 1 in the manifest.
    cands = []
    for m, keys in model_counts.items():
        if len(keys) >= 2:
            a, b = sorted(keys[:2], key=lambda k: run_ord[k][1])
            arow = next(r for r in runs if r["run_key"] == a)
            brow = next(r for r in runs if r["run_key"] == b)
            cands.append((len(set(arow["tp_ids"]) | set(brow["tp_ids"])), m, arow, brow))
    for _, m, arow, brow in sorted(cands, reverse=True, key=lambda c: c[0])[:1]:
            a, b = arow["run_key"], brow["run_key"]
            A, B = set(arow["tp_ids"]), set(brow["tp_ids"])
            shared = sorted(A & B)
            union = A | B
            def hi_ids(row): return sorted([i for i in row["tp_ids"]
                                            if reg[i]["verdict"]["adjudicated_severity"] == "High"])
            variance = {
                "model": short(m),
                "a_only": sorted(A - B), "b_only": sorted(B - A), "shared": shared,
                "jaccard": round(len(A & B) / len(union), 2) if union else 0,
                "a_high": hi_ids(arow), "b_high": hi_ids(brow),
                "a_run": run_ord[a][1], "b_run": run_ord[b][1],
                "union_high": sorted({i for i in union
                                      if reg[i]["verdict"]["adjudicated_severity"] == "High"}),
            }

    # unique real findings per run
    uniques = []
    for r in runs:
        ids = r["unique_real_ids"]
        if not ids: continue
        # group by severity
        by_sev = {}
        for i in ids: by_sev.setdefault(reg[i]["verdict"]["adjudicated_severity"], []).append(i)
        for sev in sorted(by_sev, key=lambda s: -SEVW.get(s, 0)):
            uniques.append({"run": short(r["model"]) +
                            (f" r{run_ord[r['run_key']][1]}" if run_ord[r["run_key"]][0] > 1 else ""),
                            "sev": sev, "ids": ", ".join(by_sev[sev])})

    # verdict banner (derived)
    best_abs = runs[0]
    valcand = [r for r in runs if r["true_positives"] > 0 and (r["precision"] or 0) >= 0.9]
    best_val = max(valcand, key=lambda r: r["tp_per_dollar"]) if valcand else runs[0]
    verdict = {
        "best_abs": {"model": short(best_abs["model"]),
                     "tag": (f"run {run_ord[best_abs['run_key']][1]}" if run_ord[best_abs["run_key"]][0] > 1 else ""),
                     "expl": best_abs["exploitable_found"], "high": best_abs["high_found"],
                     "prec": best_abs["precision"], "cost": best_abs["cost"]},
        "best_val": {"model": short(best_val["model"]),
                     "tag": (f"run {run_ord[best_val['run_key']][1]}" if run_ord[best_val["run_key"]][0] > 1 else ""),
                     "cost": best_val["cost"], "tpd": best_val["tp_per_dollar"]},
        "variance_model": variance["model"] if variance else None,
        "variance_union_high": len(variance["union_high"]) if variance else 0,
        "opus_present": any("opus" in r["model"] for r in runs),
    }

    return {"answer_key": ak, "runs": rows, "coverage": coverage, "pareto": pareto,
            "heat": heat, "variance": variance, "uniques": uniques, "verdict": verdict,
            "n_runs": len(runs)}

# ---------- HTML template ----------
TEMPLATE = r"""<title>VulnHunter Model Bake-Off — Scorecard</title>
<style>
  :root{--bg:#eef1f4;--panel:#fff;--panel-2:#f6f8fa;--ink:#131a20;--ink-2:#465561;--line:#d3dae1;--line-2:#e4e9ee;--accent:#1f8a7d;--accent-soft:#d3ece8;--sev-high:#d83a3f;--sev-med:#cf8330;--sev-low:#5d7186;--fp:#98a2ac;--good:#1f8a7d;--warn:#cf8330;--crit:#d83a3f;--mono:ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,monospace;--sans:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;--sh:0 1px 2px rgba(20,30,40,.06),0 4px 16px rgba(20,30,40,.05)}
  @media (prefers-color-scheme:dark){:root{--bg:#0c1114;--panel:#141c21;--panel-2:#101619;--ink:#e7edf1;--ink-2:#93a3ae;--line:#25313a;--line-2:#1c262d;--accent:#3fb9a9;--accent-soft:#12332e;--sev-high:#f0595d;--sev-med:#e0a05a;--sev-low:#8296a8;--fp:#5f6b74;--good:#3fb9a9;--warn:#e0a05a;--crit:#f0595d;--sh:0 1px 2px rgba(0,0,0,.3),0 6px 20px rgba(0,0,0,.35)}}
  :root[data-theme="light"]{--bg:#eef1f4;--panel:#fff;--panel-2:#f6f8fa;--ink:#131a20;--ink-2:#465561;--line:#d3dae1;--line-2:#e4e9ee;--accent:#1f8a7d;--accent-soft:#d3ece8;--sev-high:#d83a3f;--sev-med:#cf8330;--sev-low:#5d7186;--fp:#98a2ac;--good:#1f8a7d;--warn:#cf8330;--crit:#d83a3f;--sh:0 1px 2px rgba(20,30,40,.06),0 4px 16px rgba(20,30,40,.05)}
  :root[data-theme="dark"]{--bg:#0c1114;--panel:#141c21;--panel-2:#101619;--ink:#e7edf1;--ink-2:#93a3ae;--line:#25313a;--line-2:#1c262d;--accent:#3fb9a9;--accent-soft:#12332e;--sev-high:#f0595d;--sev-med:#e0a05a;--sev-low:#8296a8;--fp:#5f6b74;--good:#3fb9a9;--warn:#e0a05a;--crit:#f0595d;--sh:0 1px 2px rgba(0,0,0,.3),0 6px 20px rgba(0,0,0,.35)}
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--ink);font-family:var(--sans);line-height:1.55;-webkit-font-smoothing:antialiased;font-variant-numeric:tabular-nums}
  .wrap{max-width:1120px;margin:0 auto;padding:clamp(20px,4vw,52px) clamp(16px,3vw,36px)}
  .eyebrow{font-family:var(--mono);font-size:11px;letter-spacing:.18em;text-transform:uppercase;color:var(--accent);font-weight:600;margin:0 0 10px}
  h1{font-size:clamp(26px,4.4vw,40px);line-height:1.08;letter-spacing:-.02em;margin:0 0 14px;text-wrap:balance;font-weight:750}
  h2{font-size:clamp(18px,2.4vw,23px);letter-spacing:-.01em;margin:44px 0 4px;text-wrap:balance;font-weight:700}
  .sub{color:var(--ink-2);font-size:15px;max-width:66ch;margin:0 0 6px}
  .lede{font-size:17px;max-width:70ch;margin:6px 0 0}
  code{font-family:var(--mono)}
  .mono{font-family:var(--mono)}.num{font-family:var(--mono);font-variant-numeric:tabular-nums}
  .verdict{display:flex;flex-wrap:wrap;gap:18px;margin-top:22px}
  .verdict .card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px 20px;box-shadow:var(--sh);flex:1 1 260px}
  .verdict .card.win{border-left:4px solid var(--accent)}
  .verdict .card h3{margin:0 0 4px;font-family:var(--mono);font-size:12px;letter-spacing:.1em;text-transform:uppercase;color:var(--ink-2);font-weight:600}
  .verdict .card .big{font-size:19px;font-weight:750;letter-spacing:-.01em}
  .verdict .card .why{color:var(--ink-2);font-size:13.5px;margin-top:4px}
  .win .big{color:var(--accent)}
  .caveat{margin-top:18px;background:var(--panel-2);border:1px dashed var(--line);border-left:3px solid var(--warn);border-radius:10px;padding:12px 16px;font-size:13.5px;color:var(--ink-2)}
  .caveat b{color:var(--ink)}
  .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:14px;margin-top:22px}
  .kpi{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 16px;box-shadow:var(--sh)}
  .kpi .v{font-family:var(--mono);font-size:26px;font-weight:700;letter-spacing:-.02em;line-height:1}
  .kpi .l{font-size:12px;color:var(--ink-2);margin-top:6px}
  .panel{background:var(--panel);border:1px solid var(--line);border-radius:14px;box-shadow:var(--sh);margin-top:16px;overflow:hidden}
  .scroll{overflow-x:auto}
  table{border-collapse:collapse;width:100%;font-size:13.5px;min-width:720px}
  thead th{font-family:var(--mono);font-size:10.5px;letter-spacing:.08em;text-transform:uppercase;color:var(--ink-2);font-weight:600;text-align:right;padding:13px 12px;border-bottom:1px solid var(--line);white-space:nowrap;background:var(--panel-2)}
  thead th:first-child,tbody td:first-child{text-align:left}
  tbody td{padding:12px;border-bottom:1px solid var(--line-2);text-align:right;white-space:nowrap}
  tbody tr:last-child td{border-bottom:none}
  tbody tr.rowwin{background:linear-gradient(90deg,var(--accent-soft),transparent 60%)}
  tbody tr.dim td:not(:first-child){color:var(--ink-2)}
  .model{font-family:var(--mono);font-weight:650;color:var(--ink)}
  .modelsub{display:block;font-family:var(--sans);font-size:11px;color:var(--ink-2);font-weight:400;white-space:normal}
  .rank{font-family:var(--mono);color:var(--ink-2);font-size:12px}
  td .num{font-weight:600}.bad{color:var(--crit)}.medok{color:var(--warn)}.ok{color:var(--good)}
  .pill{display:inline-block;font-family:var(--mono);font-size:11px;padding:2px 7px;border-radius:999px;font-weight:600}
  .pill.perf{background:var(--accent-soft);color:var(--accent)}
  .grid2{display:grid;grid-template-columns:1fr 1fr;gap:18px;margin-top:16px}
  @media(max-width:760px){.grid2{grid-template-columns:1fr}}
  .chart{background:var(--panel);border:1px solid var(--line);border-radius:14px;box-shadow:var(--sh);padding:18px 20px}
  .chart h3{margin:0 0 2px;font-size:15px;font-weight:700}.chart .cap{font-size:12.5px;color:var(--ink-2);margin:0 0 14px}
  .legend{display:flex;flex-wrap:wrap;gap:12px;font-size:11.5px;color:var(--ink-2);font-family:var(--mono);margin-top:12px}
  .legend span{display:inline-flex;align-items:center;gap:5px}.sw{width:11px;height:11px;border-radius:3px;display:inline-block}
  .covrow{display:grid;grid-template-columns:96px 1fr;align-items:center;gap:12px;margin:9px 0}
  .covrow .nm{font-family:var(--mono);font-size:12px}
  .covbar{position:relative;height:24px;background:var(--panel-2);border-radius:6px;overflow:hidden;border:1px solid var(--line-2)}
  .covseg{position:absolute;top:0;bottom:0;left:0;display:flex;align-items:center;padding-left:8px;font-family:var(--mono);font-size:11px;font-weight:700;color:#fff}
  .cov0{color:var(--ink-2);font-family:var(--mono);font-size:11px;padding-left:8px;line-height:24px}
  .heat{display:grid;grid-template-columns:104px repeat(6,1fr) 56px;gap:5px;font-family:var(--mono);font-size:12px;min-width:640px}
  .heat .h{font-size:10px;letter-spacing:.04em;text-transform:uppercase;color:var(--ink-2);text-align:center;padding-bottom:4px;align-self:end}
  .heat .rl{align-self:center;font-weight:650}
  .cell{aspect-ratio:1.9/1;border-radius:6px;display:flex;align-items:center;justify-content:center;font-weight:700;min-height:30px}
  .sumcell{align-self:center;text-align:center;font-weight:700}
  .two{display:grid;grid-template-columns:1fr 1fr;gap:18px;margin-top:16px}
  @media(max-width:760px){.two{grid-template-columns:1fr}}
  .findlist{list-style:none;margin:8px 0 0;padding:0;font-size:13px}
  .findlist li{display:flex;gap:9px;align-items:baseline;padding:6px 0;border-bottom:1px solid var(--line-2)}
  .findlist li:last-child{border:none}
  .sevtag{font-family:var(--mono);font-size:10px;font-weight:700;padding:2px 6px;border-radius:5px;color:#fff;flex:none}
  .venn{font-family:var(--mono);font-size:13px;line-height:1.9;margin-top:6px}.venn b{color:var(--accent)}
  footer{margin-top:44px;padding-top:20px;border-top:1px solid var(--line);color:var(--ink-2);font-size:12.5px}
  footer code{background:var(--panel-2);padding:1px 5px;border-radius:4px}
  .toggle{position:fixed;top:14px;right:14px;font-family:var(--mono);font-size:11px;letter-spacing:.05em;background:var(--panel);border:1px solid var(--line);color:var(--ink-2);border-radius:999px;padding:6px 12px;cursor:pointer;box-shadow:var(--sh)}
  .toggle:focus-visible,a:focus-visible{outline:2px solid var(--accent);outline-offset:2px}a{color:var(--accent)}
  @media (prefers-reduced-motion:reduce){*{transition:none!important}}
</style>
<button class="toggle" id="tgl" aria-label="Toggle light and dark theme">◐ theme</button>
<div class="wrap">
  <p class="eyebrow">VulnHunter · __NRUNS__-model bake-off · one codebase</p>
  <h1>Which model actually finds the vulnerabilities?</h1>
  <p class="lede">Each model ran the identical <code>/vulnhunt</code> pipeline against the VulnHunter codebase. Every finding was re-judged blind against the real source — 3 independent votes each — to build one answer key of <b>__REAL__ real vulnerabilities</b>. The ranking below is scored against that key, not against each other.</p>
  <div class="verdict" id="verdict"></div>
  <div class="caveat" id="caveat"></div>
  <div class="kpis" id="kpis"></div>

  <h2>Scorecard</h2>
  <p class="sub">Ranked by severity-weighted recall — what a security team actually cares about, not raw count. <span class="mono" style="color:var(--good)">green</span> leads a column, <span class="mono" style="color:var(--crit)">red</span> trails it.</p>
  <div class="panel scroll"><table id="score"><thead><tr>
    <th>Run</th><th>Cost</th><th>Rep.</th><th>TP</th><th>FP</th><th>Prec.</th><th>Recall</th><th>Wtd&nbsp;Rec.</th><th>$/TP</th><th>TP/$</th><th>Sev&#8593;</th><th>Stage&nbsp;&Sigma;</th>
  </tr></thead><tbody id="scorebody"></tbody></table></div>

  <h2>The table that reorders everything</h2>
  <p class="sub">Raw TP count rewards volume. Coverage of the vulns that matter — the __EXPL__ exploitable, of which __HIGH__ are High — tells a different story.</p>
  <div class="grid2">
    <div class="chart"><h3>Exploitable-vuln coverage</h3>
      <p class="cap">Solid = High-severity exploitables (of __HIGH__). Lighter = all exploitables found (of __EXPL__).</p>
      <div id="covbars"></div>
      <div class="legend"><span><i class="sw" style="background:var(--sev-high)"></i>High exploitable</span><span><i class="sw" style="background:var(--sev-low)"></i>Other exploitable</span></div>
    </div>
    <div class="chart"><h3>Cost vs. true positives</h3>
      <p class="cap">Pareto frontier (teal dashed). Grey points are dominated — beaten on both axes.</p>
      <div id="pareto"></div>
    </div>
  </div>

  <h2>Per-stage quality</h2>
  <p class="sub">Each run's six pipeline stages, rated 0–5 against the answer key.</p>
  <div class="panel" style="padding:18px 20px"><div class="scroll"><div class="heat" id="heat"></div></div></div>

  <div class="two">
    <div class="chart" id="varpanel"><h3>Run-to-run variance · same model, twice</h3>
      <p class="cap">Two runs of one model on the identical code. How much recurs?</p>
      <div class="venn" id="venn"></div></div>
    <div class="chart"><h3>Diversity value · unique real findings</h3>
      <p class="cap">Findings no other run reported.</p>
      <ul class="findlist" id="uniq"></ul></div>
  </div>

  <footer id="foot"></footer>
</div>
<script>
const P=__PAYLOAD__;
const f3=x=>x==null?"—":x.toFixed(3),f2=x=>x==null?"—":x.toFixed(2);
// verdict
const va=P.verdict;
document.getElementById("verdict").innerHTML=`
 <div class="card win"><h3>Best absolute</h3><div class="big">${va.best_abs.model}${va.best_abs.tag?" · "+va.best_abs.tag:""}</div>
   <div class="why">Catches <b>${va.best_abs.expl} exploitable</b>${va.best_abs.high?` incl. <b>${va.best_abs.high} High</b>`:""}, precision ${f3(va.best_abs.prec)}, at $${va.best_abs.cost.toFixed(2)}.</div></div>
 <div class="card"><h3>Best value</h3><div class="big">${va.best_val.model}${va.best_val.tag?" · "+va.best_val.tag:""}</div>
   <div class="why">$${va.best_val.cost.toFixed(2)}, best TP-per-dollar (${f3(va.best_val.tpd)}) among high-precision runs.</div></div>
 ${va.variance_model?`<div class="card"><h3>Most reliable config</h3><div class="big">Ensemble 2× ${va.variance_model}</div>
   <div class="why">Single runs vary a lot (see variance panel); unioning the two runs covers <b>${va.variance_union_high}/${P.answer_key.high}</b> High-severity vulns.</div></div>`:""}`;
// caveat
document.getElementById("caveat").innerHTML = va.opus_present
 ? `<b>Objectivity caveat.</b> The blind adjudicators ran on Opus — itself a contestant. Blindness (no model attribution during judging) mitigates self-preference but doesn't eliminate it. A re-adjudication on a non-contestant model would harden the exact ordering near the top.`
 : `<b>Method note.</b> The answer key was built by blind 3-vote adjudication reading the real source; verdicts are model-independent.`;
// kpis
const ak=P.answer_key;
document.getElementById("kpis").innerHTML=[
 [ak.real,"real vulns (answer key)"],[ak.exploitable,"truly exploitable"],[ak.high,"High severity"],
 [P.n_runs,"models compared"],[0,"vulns the ensemble missed"]
].map(([v,l])=>`<div class="kpi"><div class="v">${v}</div><div class="l">${l}</div></div>`).join("");
// scorecard
const COLS=[["prec",1],["rec",1],["wrec",1],["cpt",0],["tpd",1],["inf",0],["stage",1]];
const EX={};for(const [k,hb] of COLS){const vs=P.runs.map(r=>r[k]).filter(x=>x!=null);EX[k]={mx:Math.max(...vs),mn:Math.min(...vs),hb}}
function cls(k,val){if(val==null)return"";const e=EX[k];const best=e.hb?e.mx:e.mn,worst=e.hb?e.mn:e.mx;if(val===best)return"ok";if(val===worst)return"bad";return""}
const tb=document.getElementById("scorebody");
P.runs.forEach(d=>{const tr=document.createElement("tr");
 tr.className=d.win?"rowwin":(d.dim?"dim":"");
 const precCell=d.prec===1?'<span class="pill perf">1.000</span>':`<span class="num ${cls('prec',d.prec)}">${f3(d.prec)}</span>`;
 tr.innerHTML=`<td><span class="rank">#${d.rank}</span> <span class="model">${d.model}</span><span class="modelsub">${d.sub}</span></td>
  <td class="num">$${d.cost.toFixed(2)}</td><td class="num">${d.rep}</td>
  <td class="num" style="font-weight:700">${d.tp}</td>
  <td class="num ${d.fp>2?'bad':d.fp>0?'medok':''}">${d.fp}</td>
  <td>${precCell}</td><td class="num ${cls('rec',d.rec)}">${f3(d.rec)}</td>
  <td class="num ${cls('wrec',d.wrec)}" style="font-weight:700">${f3(d.wrec)}</td>
  <td class="num ${cls('cpt',d.cpt)}">${d.cpt==null?'—':'$'+f2(d.cpt)}</td>
  <td class="num ${cls('tpd',d.tpd)}">${f3(d.tpd)}</td>
  <td class="num ${d.inf>=6?'bad':d.inf>0?'medok':''}">${d.inf}</td>
  <td class="num ${cls('stage',d.stage)}">${d.stage}</td>`;
 tb.appendChild(tr);});
// coverage
const cb=document.getElementById("covbars"),EXPL=ak.exploitable;
P.coverage.forEach(c=>{const row=document.createElement("div");row.className="covrow";
 const highSeg=c.high/EXPL*100,fullSeg=c.other/EXPL*100;
 const inner=c.other===0?`<span class="cov0">0 / ${EXPL}</span>`:
  `<div class="covseg" style="left:0;width:${fullSeg}%;background:var(--sev-low)"></div>`+
  (c.high>0?`<div class="covseg" style="left:0;width:${highSeg}%;background:var(--sev-high)">${c.high}H</div>`:``)+
  `<span style="position:absolute;right:8px;top:0;line-height:24px;font-family:var(--mono);font-size:11px;color:var(--ink)">${c.other}/${EXPL}</span>`;
 row.innerHTML=`<span class="nm">${c.lab}</span><div class="covbar">${inner}</div>`;cb.appendChild(row);});
// pareto
(function(){const W=440,H=250,pad={l:42,r:18,t:14,b:34};
 const xmax=Math.max(...P.pareto.map(p=>p.x))*1.1||10, ymax=Math.max(...P.pareto.map(p=>p.y),1)+1;
 const sx=v=>pad.l+v/xmax*(W-pad.l-pad.r), sy=v=>H-pad.b-v/ymax*(H-pad.t-pad.b);
 let s=`<svg viewBox="0 0 ${W} ${H}" width="100%" role="img" aria-label="Cost versus true positives">`;
 const xstep=xmax>25?10:5;
 for(let gx=0;gx<=xmax;gx+=xstep){s+=`<line x1="${sx(gx)}" y1="${pad.t}" x2="${sx(gx)}" y2="${H-pad.b}" stroke="var(--line-2)"/><text x="${sx(gx)}" y="${H-pad.b+16}" fill="var(--ink-2)" font-size="10" font-family="var(--mono)" text-anchor="middle">$${gx}</text>`;}
 for(let gy=0;gy<=ymax;gy+=Math.max(1,Math.round(ymax/4))){s+=`<line x1="${pad.l}" y1="${sy(gy)}" x2="${W-pad.r}" y2="${sy(gy)}" stroke="var(--line-2)"/><text x="${pad.l-6}" y="${sy(gy)+3}" fill="var(--ink-2)" font-size="10" font-family="var(--mono)" text-anchor="end">${gy}</text>`;}
 const fr=P.pareto.filter(p=>p.front).sort((a,b)=>a.x-b.x);
 if(fr.length>1)s+=`<polyline points="${fr.map(p=>sx(p.x)+','+sy(p.y)).join(' ')}" fill="none" stroke="var(--accent)" stroke-width="1.5" stroke-dasharray="4 3" opacity=".7"/>`;
 P.pareto.forEach(p=>{const c=p.front?"var(--accent)":"var(--fp)",r=p.win?7:5.5;
  s+=`<circle cx="${sx(p.x)}" cy="${sy(p.y)}" r="${r}" fill="${c}" stroke="var(--panel)" stroke-width="1.5"/>`;
  const anchor=p.x>xmax*.75?"end":"start",dx=p.x>xmax*.75?-10:9;
  s+=`<text x="${sx(p.x)+dx}" y="${sy(p.y)+3}" fill="var(--ink)" font-size="10.5" font-family="var(--mono)" text-anchor="${anchor}">${p.key}</text>`;});
 s+=`</svg>`;document.getElementById("pareto").innerHTML=s;})();
// heatmap
const STAGES=["Recon","Hunt","Verify","Repro","Sweep","Report"];
function heatColor(v){if(v===0)return"var(--line)";const t=v/5,st=[[216,58,63],[207,131,48],[31,138,125]];
 let a,b,f;if(t<.5){a=st[0];b=st[1];f=t/.5}else{a=st[1];b=st[2];f=(t-.5)/.5}
 const c=a.map((x,i)=>Math.round(x+(b[i]-x)*f));return`rgb(${c[0]},${c[1]},${c[2]})`;}
let hh=`<div class="h"></div>`+STAGES.map(s=>`<div class="h">${s}</div>`).join("")+`<div class="h">&Sigma;/30</div>`;
P.heat.forEach(r=>{hh+=`<div class="rl">${r.k}</div>`;
 r.v.forEach(v=>{hh+=`<div class="cell" style="background:${heatColor(v)};color:${v>=3?'#0c1114':'#fff'}">${v||'–'}</div>`;});
 hh+=`<div class="sumcell" style="color:${r.sum>=27?'var(--good)':r.sum<=9?'var(--crit)':'var(--ink)'}">${r.sum}</div>`;});
document.getElementById("heat").innerHTML=hh;
// variance
if(P.variance){const v=P.variance;
 const cap=(ids,n=14)=>{if(!ids.length)return '—';const t=ids.map(x=>x.replace('CANON-',''));
  return t.length<=n?t.join('·'):t.slice(0,n).join('·')+` <span style="color:var(--ink-2);font-weight:400">+${t.length-n} more</span>`;};
 document.getElementById("venn").innerHTML=`
  <div>run ${v.a_run} only &nbsp;<b>${cap(v.a_only)}</b></div>
  <div>run ${v.b_run} only &nbsp;<b>${cap(v.b_only)}</b></div>
  <div style="margin-top:6px;color:var(--ink)">shared &nbsp;→ &nbsp;<span style="color:var(--good);font-weight:700">${cap(v.shared)}</span></div>
  <div style="margin-top:10px;font-family:var(--sans);font-size:12.5px;color:var(--ink-2)">Jaccard overlap <b style="color:var(--ink)">${v.jaccard}</b>. Highs: run ${v.a_run} got <b style="color:var(--ink)">${v.a_high.length}</b>, run ${v.b_run} got <b style="color:var(--ink)">${v.b_high.length}</b> of ${P.answer_key.high}.</div>`;
}else{document.getElementById("varpanel").style.display="none";}
// uniques
document.getElementById("uniq").innerHTML=P.uniques.map(u=>{
 const col=u.sev==="High"?"var(--sev-high)":u.sev==="Medium"?"var(--sev-med)":"var(--sev-low)";
 return `<li><span class="sevtag" style="background:${col}">${u.sev}</span><span><b class="mono">${u.run}</b> — ${u.ids}</span></li>`;}).join("")||'<li style="color:var(--ink-2)">no single-run-unique findings</li>';
// footer
document.getElementById("foot").innerHTML=`<p><b>Method.</b> Extract → Reconcile (${ak.canonical} canonical vulns, deduped by source→sink) → blind 3-vote adjudication reading real code → deterministic scoring → synthesis. TP = reported finding adjudicated real. Severity weights High 4 / Med 3 / Low 2. Cost is operator-reported $; token counts are not cross-provider comparable. Regenerated from <code>eval/scorecard.json</code>. Full report: <code>eval_rep/EVAL_REPORT.md</code>.</p>`;
// theme toggle
document.getElementById("tgl").addEventListener("click",()=>{const cur=document.documentElement.getAttribute("data-theme");
 const now=cur?cur:(matchMedia("(prefers-color-scheme:dark)").matches?"dark":"light");
 document.documentElement.setAttribute("data-theme",now==="dark"?"light":"dark");});
</script>
"""

def main():
    p = build_payload()
    html = (TEMPLATE
            .replace("__PAYLOAD__", json.dumps(p))
            .replace("__NRUNS__", str(p["n_runs"]))
            .replace("__REAL__", str(p["answer_key"]["real"]))
            .replace("__EXPL__", str(p["answer_key"]["exploitable"]))
            .replace("__HIGH__", str(p["answer_key"]["high"])))
    out = os.path.join(HERE, "dashboard.html")
    open(out, "w").write(html)
    print(f"wrote {out}  ({len(html):,} bytes, {p['n_runs']} runs)")

if __name__ == "__main__":
    main()
