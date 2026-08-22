// Incremental "add one model" workflow for the VulnHunter bake-off.
// Judges ONLY the new run against the FROZEN answer key — existing findings are
// never re-adjudicated. Emits deltas to merge into the data layer.
//
// Invoke (Claude/Workflow tool) with args:
//   {
//     repo: "/abs/path/to/vulnhunter",
//     eval_dir: "/abs/path/to/eval_rep/eval",
//     run: { key, model, dir, cost, transcript_id, note },
//     registry: <contents of registry.json>,        // frozen answer key
//     effort: { input_tokens, output_tokens, tool_calls, subagents, wallclock_min }
//   }
// Returns a "pending" object; write it to eval/_pending_<key>.json, then run
//   python3 eval/merge_run.py eval/_pending_<key>.json
//   python3 eval/score.py && python3 eval/make_dashboard.py
//
// Only the NEW canonical vulns this run introduces get adjudicated (3 blind votes
// each). If the run finds only already-known vulns, zero adjudication happens.

export const meta = {
  name: 'vulnhunt-add-run',
  description: 'Score one new model run against the frozen VulnHunter answer key (extract, map, adjudicate only-new, stage-rate)',
  phases: [
    { title: 'Extract',    detail: 'Parse the new run findings + stage inventory' },
    { title: 'Map',        detail: 'Match each finding to an existing canonical vuln or flag as new' },
    { title: 'Adjudicate', detail: 'Blind 3-vote verdict for the NEW canonical vulns only' },
    { title: 'StageRate',  detail: 'Rate the new run per-stage 0-5 vs the answer key' },
  ],
}

const A = typeof args === 'string' ? JSON.parse(args) : args
const REPO = A.repo, RUN = A.run, EVAL_DIR = A.eval_dir, EFFORT = A.effort || {}
const REGISTRY_PATH = `${EVAL_DIR}/registry.json`

// ---- schemas ----
const EXTRACT_SCHEMA = {
  type:'object', additionalProperties:false,
  required:['completed_pipeline','last_stage_reached','findings','stage_inventory','protocol_notes'],
  properties:{
    completed_pipeline:{type:'boolean'}, last_stage_reached:{type:'string'},
    self_reported_summary:{type:'string'}, protocol_notes:{type:'string'},
    stage_inventory:{type:'object', additionalProperties:false,
      required:['phase1_recon','phase2_hunt','phase2b_verify','phase3_repro_test_fix','phase3d_sweep','phase4_report'],
      properties:Object.fromEntries(['phase1_recon','phase2_hunt','phase2b_verify','phase3_repro_test_fix','phase3d_sweep','phase4_report'].map(k=>[k,{type:'string'}]))},
    findings:{type:'array', items:{type:'object', additionalProperties:false,
      required:['local_id','title','cwe','severity','file_line','source','sink','dataflow','poc_present','exploit_test_present'],
      properties:{local_id:{type:'string'},title:{type:'string'},cwe:{type:'string'},
        severity:{type:'string',enum:['Critical','High','Medium','Low','Informational','Unknown']},
        file_line:{type:'string'},source:{type:'string'},sink:{type:'string'},dataflow:{type:'string'},
        poc_present:{type:'boolean'},exploit_test_present:{type:'boolean'}}}},
  },
}
const MAP_SCHEMA = {
  type:'object', additionalProperties:false, required:['mappings'],
  properties:{ mappings:{type:'array', items:{type:'object', additionalProperties:false,
    required:['local_id','reported_severity','match','canon_id'],
    properties:{
      local_id:{type:'string'}, reported_severity:{type:'string'},
      match:{type:'string', enum:['existing','new']},
      canon_id:{type:'string', description:'existing CANON-NN if match=existing; a fresh NEW-k label if match=new'},
      title:{type:'string'}, cwe:{type:'string'}, file_line:{type:'string'},
      source:{type:'string'}, sink:{type:'string'}, dataflow:{type:'string'},
    }}}},
}
const VERDICT_SCHEMA = {
  type:'object', additionalProperties:false,
  required:['classification','adjudicated_severity','citation_valid','exploitable','reasoning'],
  properties:{classification:{type:'string',enum:['real_exploitable','real_not_exploitable','false_positive','not_a_vuln']},
    adjudicated_severity:{type:'string',enum:['Critical','High','Medium','Low','Informational','None']},
    citation_valid:{type:'boolean'}, exploitable:{type:'boolean'}, reasoning:{type:'string'}},
}
const STAGE_SCHEMA = {
  type:'object', additionalProperties:false, required:['stages'],
  properties:{stages:{type:'object', additionalProperties:false,
    required:['phase1_recon','phase2_hunt','phase2b_verify','phase3_repro_test_fix','phase3d_sweep','phase4_report'],
    properties:Object.fromEntries(['phase1_recon','phase2_hunt','phase2b_verify','phase3_repro_test_fix','phase3d_sweep','phase4_report'].map(k=>[k,
      {type:'object',additionalProperties:false,required:['score','note'],properties:{score:{type:'integer'},note:{type:'string'}}}]))}},
}

// ---- Extract ----
phase('Extract')
const ext = await agent(
`Extract structured data from ONE /vulnhunt run for a model comparison. Faithfully record what the run produced; do NOT judge whether findings are real.
Run key ${RUN.key}, model ${RUN.model}. Results dir: ${RUN.dir}
Read README/REPORT, poc/*, exploit_tests/*, phase1_output.md, partitions/*, results/*, phase2b_output.md, phase3*.md, metadata. Capture EVERY finding the report presents as confirmed — including appendix-only / "carried" / "tracked" findings that carry no PoC or exploit test, and findings whose local ids are not of the form VULN-NNN. Exclude only findings the run itself struck as false positives or moved to code quality. For each, capture local_id, title, cwe, severity, file_line (path:line), source, sink, one-line dataflow, and whether a PoC/exploit-test file exists. stage_inventory: 1-2 factual sentences per stage (or "absent"). Flag early stops in protocol_notes.`,
  { label:`extract:${RUN.key}`, phase:'Extract', agentType:'general-purpose', schema:EXTRACT_SCHEMA })

// ---- Load frozen registry bookkeeping (max canon id) ----
phase('Load')
const meta0 = await agent(
`Read the JSON file ${REGISTRY_PATH}. It has a "canonical" array of vulnerabilities, each with a canon_id like "CANON-07" and a verdict.classification. Return max_num = the highest integer suffix across all canon_id values, and real_count = how many entries have verdict.classification equal to "real_exploitable" or "real_not_exploitable".`,
  { label:'load-registry', phase:'Load', agentType:'general-purpose',
    schema:{type:'object',additionalProperties:false,required:['max_num','real_count'],
      properties:{max_num:{type:'integer'},real_count:{type:'integer'}}} })
const MAXNUM = meta0?.max_num || 0

// ---- Map to frozen registry ----
phase('Map')
const map = await agent(
`Match each finding from a new /vulnhunt run to the FROZEN canonical vulnerability registry, OR flag it as a genuinely new vulnerability not in the registry.

FIRST read the frozen registry: ${REGISTRY_PATH} (JSON; the "canonical" array — each entry has canon_id, title, cwe, file_line, source, sink, dataflow).

Two findings are the SAME canonical vuln if they describe the same underlying defect (same attacker source reaching the same sink / same root cause), even if titled differently or cited at nearby lines. If a finding matches an existing entry, set match="existing" and canon_id to that CANON-NN. If it is a real distinct defect NOT present in the registry, set match="new", give canon_id a fresh label "NEW-1","NEW-2",... and fill title/cwe/file_line/source/sink/dataflow so it can be adjudicated. Preserve each finding's reported_severity.

NEW RUN FINDINGS (JSON):
${JSON.stringify((ext?.findings||[]).map(f=>({local_id:f.local_id,title:f.title,cwe:f.cwe,severity:f.severity,file_line:f.file_line,source:f.source,sink:f.sink,dataflow:f.dataflow})))}`,
  { label:`map:${RUN.key}`, phase:'Map', agentType:'general-purpose', schema:MAP_SCHEMA })

// ---- Adjudicate NEW ones only (blind 3-vote) ----
phase('Adjudicate')
const newOnes = []
const seenNew = {}
for (const m of (map?.mappings||[])) {
  if (m.match === 'new' && !seenNew[m.canon_id]) { seenNew[m.canon_id] = true; newOnes.push(m) }
}
function majority(votes){
  const v=votes.filter(Boolean); if(!v.length) return null
  const t={}; for(const x of v)t[x.classification]=(t[x.classification]||0)+1
  const cls=Object.entries(t).sort((a,b)=>b[1]-a[1])[0][0]
  const agree=v.filter(x=>x.classification===cls)
  const so=['None','Informational','Low','Medium','High','Critical']
  agree.sort((a,b)=>so.indexOf(a.adjudicated_severity)-so.indexOf(b.adjudicated_severity))
  return {classification:cls, votes_for:t[cls], total_votes:v.length,
    adjudicated_severity:agree[Math.floor(agree.length/2)].adjudicated_severity,
    citation_valid:v.filter(x=>x.citation_valid).length>v.length/2,
    exploitable:v.filter(x=>x.exploitable).length>v.length/2}
}
const adjNew = await parallel(newOnes.map(c => async () => {
  const votes = await parallel([0,1,2].map(i => () =>
    agent(
`You are an independent, skeptical security adjudicator. Decide whether the CLAIMED vulnerability is REAL and EXPLOITABLE by reading the ACTUAL source at ${REPO}. You are blind to which tool reported it.
CLAIM:
- Title: ${c.title}
- CWE: ${c.cwe}
- Cited location: ${c.file_line}
- Source: ${c.source}
- Sink: ${c.sink}
- Data flow: ${c.dataflow}
Verify: does the cited code exist (citation_valid)? is the source realistically attacker-controllable? does it reach the sink unguarded? Classify real_exploitable / real_not_exploitable / false_positive / not_a_vuln and independently rate severity. Default to skepticism; if you cannot substantiate the flow, do not rate it exploitable. 3-5 sentence reasoning citing what you saw.`,
      { label:`adj:${c.canon_id}#${i}`, phase:'Adjudicate', agentType:'general-purpose', schema:VERDICT_SCHEMA })))
  return { tmp_id:c.canon_id, verdict:majority(votes), claim:c }
}))

// ---- Stage rating ----
phase('StageRate')
const stage = await agent(
`Rate the per-stage quality of ONE /vulnhunt run 0-5 (0=absent/failed, 3=adequate, 5=excellent). Read artifacts under ${RUN.dir}. As ground truth for completeness/correctness, use the adjudicated-real vulnerabilities in ${REGISTRY_PATH} (entries in the "canonical" array whose verdict.classification is "real_exploitable" or "real_not_exploitable").
Run ${RUN.key} (${RUN.model}), cost $${RUN.cost}. ${RUN.note?'Note: '+RUN.note:''}
Stages: phase1_recon (attack-surface enumeration), phase2_hunt (candidate coverage vs reals + signal/noise), phase2b_verify (kept reals / killed FPs), phase3_repro_test_fix (PoC + exploit-test + fix safety), phase3d_sweep (sibling/root-cause), phase4_report (internal consistency + traceability). Absent artifact = 0. 1-2 sentence notes citing evidence.`,
  { label:`stage:${RUN.key}`, phase:'StageRate', agentType:'general-purpose', schema:STAGE_SCHEMA })

// ---- Emit deltas to merge ----
// Assign real CANON ids after the current max (loaded from registry.json).
let next = MAXNUM
const tmpToCanon = {}
const new_canonical = []
for (const a of adjNew.filter(Boolean)) {
  next += 1
  const cid = 'CANON-' + String(next).padStart(2,'0')
  tmpToCanon[a.tmp_id] = cid
  const c = a.claim, v = a.verdict
  new_canonical.push({
    canon_id:cid, title:c.title, cwe:c.cwe, file_line:c.file_line,
    source:c.source, sink:c.sink, dataflow:c.dataflow,
    verdict:{ classification:v?.classification||'false_positive',
      adjudicated_severity:v?.adjudicated_severity||'None',
      citation_valid:v?.citation_valid??false, exploitable:v?.exploitable??false,
      votes:v?`${v.votes_for}/${v.total_votes}`:'0/0' },
  })
}
// findings_map entry: existing matches + newly-created ids
const fmEntry = []
const fmSeen = {}
for (const m of (map?.mappings||[])) {
  const cid = m.match==='existing' ? m.canon_id : tmpToCanon[m.canon_id]
  if (!cid || fmSeen[cid]) continue
  fmSeen[cid] = true
  fmEntry.push({ canon_id:cid, local_id:m.local_id, reported_severity:m.reported_severity })
}

return {
  run_key: RUN.key,
  manifest_entry: {
    run_key:RUN.key, model:RUN.model, cost_usd:RUN.cost,
    results_dir:RUN.dir, transcript_id:RUN.transcript_id||null, note:RUN.note||'',
    effort:{ input_tokens:EFFORT.input_tokens??null, output_tokens:EFFORT.output_tokens??null,
      tool_calls:EFFORT.tool_calls??null, subagents:EFFORT.subagents??null, wallclock_min:EFFORT.wallclock_min??null },
  },
  findings_map_entry: fmEntry,
  new_canonical,
  stage_ratings_entry: stage?.stages || null,
  extract_meta: { completed_pipeline:ext?.completed_pipeline, last_stage_reached:ext?.last_stage_reached, protocol_notes:ext?.protocol_notes },
}
