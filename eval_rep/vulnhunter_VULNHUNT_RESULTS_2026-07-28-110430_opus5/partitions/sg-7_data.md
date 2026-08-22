# SG-7 — fix graph build + root-cause sweep

**Read `partitions/_common.md` first** (threat model, trust boundaries, shared infra, path conventions, ignore list).

**Entry points:** EP-11 `scripts/build_graph.py`, `scripts/sweep-root-causes.py`

**Call graph (build_graph):** `build_or_load` → `graphify.detect` or `build_fallback_graph` → `_content_hash` (reads all sources) → `_save_cache` → `GraphQuery.callers_of` (grep) → write sidecars. Writes `<work-dir>/cache/graph.json`, `graph_context/VULN-NNN.json`.
**Call graph (sweep):** `_load_patterns` → `_load_graph` / `_load_results` / `_load_triage_sidecar` → `pass1_symbol` (grep) → `pass2_pattern` (regex over tree) → write `--out` path.

## File scope (all under `vulnhunter-fix/`)

`scripts/build_graph.py`, `scripts/sweep-root-causes.py`, `scripts/cluster_score.py`, `vulnhunter_fix/graph/build.py`, `vulnhunter_fix/graph/query.py`, `vulnhunter_fix/graph/fallback.py`, `vulnhunter_fix/graph/config.py`, `vulnhunter_fix/graph/schema.py`
Shared node: `_skill_bootstrap.py`

## Assigned inputs

| # | Source Type | Location | Variable | Trust |
|---|---|---|---|---|
| 67 | CLI + findings JSON | `scripts/build_graph.py:108-114,145` | `finding["location"/"id"/"files"]` | **M** |
| 68 | Patterns file + graph/result JSON | `scripts/sweep-root-causes.py:82,116,127,150` | `patterns`, `graph`, `finding` | **M** |
| 75 | Env var | `vulnhunter_fix/graph/build.py:51` | `GRAPHIFY_PARALLEL` | E |
| 78 | Target repo file tree | `vulnhunter_fix/graph/build.py:74`; `config.py:118` | file paths/contents (`rglob`, `read_bytes`) | **U** |
| 79 | Findings symbol name | `vulnhunter_fix/graph/fallback.py:111-131` | `symbol_name` → grep pattern (`re.escape`d) | M |

## Recon leads for this partition (verify independently — do not assume)

- `build_graph.py:108-114,145` — `finding["location"]` / `finding["id"]` / `finding["files"]` come from LLM-authored findings JSON. `finding["id"]` is used to name the sidecar output (`graph_context/VULN-NNN.json`) — check for path traversal in the **write** path. `finding["files"]` and `location` reach file reads and grep argv.
- `fallback.py:111-131` — `symbol_name` is `re.escape`d before becoming a grep pattern. Verify: (a) `re.escape` is actually applied on every path, (b) the escaped pattern is passed as a **separate argv element** and not shell-interpolated, and (c) it cannot begin with `-` and be read as a grep option (CWE-88). Also check whether the search **root** is attacker-influenced.
- `sweep-root-causes.py:82` `_load_patterns` — patterns become **regexes applied over the whole tree** (`pass2_pattern`). If the patterns file is model-authored, that is attacker-supplied regex → ReDoS / catastrophic backtracking, and possibly arbitrary regex over files outside the intended root.
- `graph/build.py:74`, `config.py:118` — `rglob` + `read_bytes` over an **untrusted target repo tree** (AP-A). Check symlink following, size limits (memory exhaustion via a huge or deeply-nested tree), and whether file contents feed `_content_hash` unbounded.
- `GRAPHIFY_PARALLEL` (#75) — check how it's parsed and whether an unbounded value causes resource exhaustion.
- `graph/config.py` backend selection — check whether the selected backend name can be attacker-influenced into an import or subprocess.
