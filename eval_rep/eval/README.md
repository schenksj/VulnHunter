# VulnHunter model bake-off — evaluation harness

Objective, **extensible** comparison of models running the `/vulnhunt` pipeline on
this codebase. The design decouples **"is this vulnerability real?"** (the answer
key) from **"which model found it?"** (the contestants), so you can add a new model
without redesigning or re-judging anything that already exists.

## Files

| File | Role | Who writes it |
|---|---|---|
| `registry.json` | **Frozen answer key** — canonical vulns + blind-adjudicated verdicts. Model-independent. | Adjudication (append-only) |
| `findings_map.json` | Join table: for each run, which `CANON-NN` it reported + at what severity. | Per run |
| `runs_manifest.json` | One entry per run: cost (authoritative $) + effort stats. | Per run |
| `stage_ratings.json` | Per-run per-stage quality 0–5 (for the heatmap; optional for scoring). | Per run |
| `score.py` | **Deterministic** scorer → `scorecard.json`. No LLM. | — |
| `make_dashboard.py` | Regenerates `dashboard.html` from the data. No LLM. | — |
| `effort_stats.py` | Extracts tokens/tools/wall-clock from a run's JSONL transcript. | — |
| `add_run_workflow.js` | Incremental workflow: judges **only** a new run vs the frozen key. | — |
| `merge_run.py` | Applies one run's deltas into the data files (idempotent, backs up). | — |
| `scorecard.json`, `dashboard.html` | Generated outputs. | `score.py` / `make_dashboard.py` |

The narrative writeup lives one level up in `../EVAL_REPORT.md`.

## Key idea

`registry.json` is the **fixed 22-vuln answer key** (6 exploitable, 3 High as of the
initial 6-model run). Recall denominators are computed from it. Adding a model:

- **never** re-judges existing findings;
- adjudicates **only** the genuinely-new vulnerabilities that model introduces
  (blind 3-vote, reading real source), appending them as new `CANON-NN`;
- re-derives **all** scores in one deterministic pass (`score.py`) — cheap, so every
  run's recall correctly reflects the new denominator.

## Add a new model (full path)

```bash
# 0. Run the model:  /vulnhunt  →  results dir under eval_rep/, transcript in ~/.claude/projects/...
# 1. Effort stats from its transcript:
python3 eval/effort_stats.py <transcript-uuid>

# 2. Judge it against the frozen key (Claude runs the workflow):
#    Workflow({ scriptPath: "eval/add_run_workflow.js",
#               args: { repo, eval_dir, run:{key,model,dir,cost,transcript_id,note},
#                       registry:<registry.json contents>, effort:<from step 1> } })
#    Write the returned object to eval/_pending_<key>.json

# 3. Merge + regenerate:
python3 eval/merge_run.py eval/_pending_<key>.json
python3 eval/score.py
python3 eval/make_dashboard.py

# 4. Republish eval/dashboard.html with the Artifact tool (pass the existing URL to keep the link).
```

## Add a model you've already triaged by hand (no LLM)

If you already know which canonical vulns a run found (all known, nothing new),
skip the workflow: hand-write `eval/_pending_<key>.json` with `manifest_entry`,
`findings_map_entry` (list of `{canon_id, local_id, reported_severity}`),
`new_canonical: []`, and optionally `stage_ratings_entry`, then run steps 3–4.
A run that found nothing (like `gemma`) just needs a `manifest_entry` and an empty
`findings_map_entry`.

## Re-score only (after editing any data file)

```bash
python3 eval/score.py && python3 eval/make_dashboard.py
```

## Metric definitions

- **TP** — a reported finding adjudicated `real_exploitable` or `real_not_exploitable`.
- **Precision** = TP / all reported. **Recall** = TP / (real vulns in the key).
- **Weighted recall** — severity-weighted (High 4 / Med 3 / Low 2 / Info 1), TP weight ÷ total real weight.
- **Severity inflated** — TPs the run rated *more* severe than the adjudicator.
- **Cost** — operator-reported $, authoritative. Token counts are **not** cross-provider
  comparable (non-Anthropic providers report no prompt-cache accounting), so they inform
  effort only, never cost.

## Objectivity caveat

The blind adjudicators ran on Opus, itself a contestant. Blindness (no model attribution
during judging) mitigates but does not eliminate self-preference. To harden the ordering
near the top, re-run the adjudication on a non-contestant judge model and diff the verdicts
— because scoring is deterministic, only `registry.json`'s verdicts would change, and
`score.py`/`make_dashboard.py` reproduce everything downstream.
