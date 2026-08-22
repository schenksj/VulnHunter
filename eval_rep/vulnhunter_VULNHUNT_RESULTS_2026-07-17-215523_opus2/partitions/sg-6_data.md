# Partition SG-6 — fix skill

**Entry Point:** parse results → build graph → deliver PR/issue
**App-Specific Files (trace scope):**
- `vulnhunter-fix/scripts/parse_results.py`
- `vulnhunter-fix/scripts/issue_intake.py`
- `vulnhunter-fix/scripts/build_graph.py`
- `vulnhunter-fix/scripts/preflight.py`
- `vulnhunter-fix/scripts/_skill_bootstrap.py`
- `vulnhunter_fix/graph/build.py`, `graph/fallback.py`, `graph/query.py`, `graph/config.py`
- `vulnhunter_fix/delivery.py`
**Shared nodes used:** graph backend (AST/grep code graph)

## Assigned Inputs

Paths relative to `/Users/schenksj/tmp/x/hunting/vulnhunter/vulnhunter-fix/`.

| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| B1 | CLI arg + file | `scripts/parse_results.py:315-373` | `sys.argv[1]`, scan `README.md` `content` | `parse_results` | **untrusted** (scan report) |
| B2 | repo dir listing | `scripts/parse_results.py:129-173` | `f.name` in `poc/`,`exploit_tests/` | `discover_all_vuln_files` | **untrusted** (repo contents) |
| B3 | GitHub issue body | `scripts/issue_intake.py:56-83` | `body` → markers (anchored regex) | `extract_markers` | **untrusted** |
| B4 | GitHub GraphQL | `scripts/issue_intake.py:93-123` | `edits`,`snapshot` | `reconstruct_original` | **untrusted** |
| B5 | CLI + findings JSON | `scripts/build_graph.py:106-159` | `--repo-root,--work-dir,--findings`, `payload` | `main` | untrusted (findings) |
| B6 | finding field | `scripts/build_graph.py:46-61` | `loc` → `sink_symbol` | `_sink_symbol_from_finding` | untrusted |
| B7 | repo file contents | `graph/build.py:63-82,316-323` | `p.read_bytes()`,`root_dir` | `build_graph` | **untrusted** (repo contents) |
| B8 | repo file contents | `graph/fallback.py:99-108` | `file_path.read_text()` | `build_fallback_graph` | **untrusted** |
| B9 | cached graph JSON | `graph/query.py:33-36` | `data` | `load_graph` | semi-trusted (local cache) |
| B10 | finding text | `delivery.py:127-163` | `residual_vectors`,`tier` | `render_residual_risk_section` | **untrusted** (finding text) |

## Known guard status
- `grep -rIin -E` `graph/fallback.py:127-131`: HARDENED — `re.escape` at `:119`, resolved Path root (`symbol_name` from untrusted finding B6).
- **PR/issue residual-risk body** `delivery.py:139-163`: **WEAK** — `residual_vectors` (B10) interpolated into `- {entry}` Markdown with only hand-wave regex, **no HTML/markdown escape** (contrast agent's escaped path). Phase 2 candidate (CWE-79).
- `os.execv` re-exec `_skill_bootstrap.py:57`: trusted argv; venv path from install layout.
- B2 file names from `poc/`/`exploit_tests/` dir listing — check for path traversal / injection when names are used to build paths or shell args.

## Threat model
Attacker = malicious scan report / repo contents (B1,B2,B7,B8) and malicious GitHub issue author (B3,B4). Reaches: fix PR body (verbatim residual vectors B10), graph build over repo files, findings JSON. Check: residual-vector markdown injection, path traversal in file discovery, findings JSON driving a dangerous graph/grep operation.
