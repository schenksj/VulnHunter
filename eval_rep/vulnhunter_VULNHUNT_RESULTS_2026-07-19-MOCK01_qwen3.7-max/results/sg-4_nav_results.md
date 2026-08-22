# SG-4 NAV Trace Results

## Partition Summary

- **Entry Point**: `benchmark.run`
- **NAV-class sinks in scope**: NONE — this partition is a local CLI benchmark harness with no web endpoints, no authentication, no sessions, no authorization boundaries, and no CSRF protection. All sinks (S10-S17, F5, F6) are INJ-class (subprocess command injection) or LOG-class (file read/write).
- **Threat model**: Local operator CLI; no multi-user auth boundary exists in this code.

## Input Dispositions

### Input #38 — Benchmark ground truth JSON
- **Disposition**: NO-MATCH
- **Reason**: Loaded via `load_all_benchmarks()` in `run.py:56-65`, parsed into target metadata. No NAV-class sink reachable. Data flows only to git subprocess calls (INJ-class sinks S13/S14) and LLM judge prompts (INJ-class sink S16). No auth, session, CSRF, or access-control mechanism present.

### Input #39 — Source code URL (benchmark)
- **Disposition**: CROSS-CLASS (input #39, sink clone.py:74-76, suspected class: INJ)
- **Reason**: `source_code_url` parsed via `parse_source_url()` at `clone.py:10-20` into `repo_url`. Flows to `clone_at_commit()` at `clone.py:41`, then to subprocess calls: `git remote add origin repo_url` (clone.py:70), `git fetch ... repo_url commit_hash` (clone.py:75), `git clone repo_url target_dir` (clone.py:96). All are list-form argv subprocess calls — INJ-class sinks for command injection. Not a NAV-class sink.

### Input #42 — Git repo URL (harness clone)
- **Disposition**: CROSS-CLASS (input #42, sink clone.py:69-70, suspected class: INJ)
- **Reason**: `repo_url` used directly in subprocess calls at clone.py:70 (`git remote add origin repo_url`), clone.py:75 (`git fetch ... repo_url`), clone.py:96 (`git clone repo_url target_dir`). Same path as #39 (they're the same value, different inventory entries). INJ-class sinks only; no NAV-class mechanism present.

### Input #43 — Commit hash (harness)
- **Disposition**: CROSS-CLASS (input #43, sink clone.py:74-76, suspected class: INJ)
- **Reason**: `commit_hash` extracted from URL at clone.py:18, then used in `git fetch --depth=1 origin commit_hash` (clone.py:75) and `git checkout commit_hash` (clone.py:104). List-form subprocess argv. INJ-class sink only. No NAV-class sink reachable.

### Input #45 — Scan results JSON log (parsed JSON events)
- **Disposition**: NO-MATCH
- **Reason**: Parsed by `extract_cost_from_log()` at scan.py:138-174 and `is_rate_limit_failure()` at scan.py:117-135. Extracts numeric cost/metric fields from JSON. No NAV-class sink reachable — data flows into state dict and tally reports, not to auth/access control mechanisms or subprocess command arguments.

### Input #46 — Finding history JSON
- **Disposition**: NO-MATCH
- **Reason**: `load_history()` at finding_history.py:14-22 reads local JSON; `update_history()` at finding_history.py:29-61 writes via `atomic_write_json()`. Pure local state management. No NAV-class sink reachable.

### Input #51 — Benchmark JSON source_code URLs
- **Disposition**: CROSS-CLASS (input #51, sink clone.py:136-137, suspected class: INJ)
- **Reason**: Same as #39/#42 — `source_code` URLs flow through `parse_source_url()` to `shallow_clone()` (clone.py:120) or `clone_at_commit()` (clone.py:41), reaching `git clone --depth 1 url target_dir` at clone.py:136. INJ-class sink. No NAV-class mechanism.

### Input #52 — state.json entries
- **Disposition**: NO-MATCH
- **Reason**: Loaded by `load_state()` at run.py:96-104, used for scan status tracking and judgment persistence. Pure local state management written atomically via `atomic_write_json()` at config.py:47-67. No NAV-class sink reachable.

### Input #53 — Scan README.md (attacker-influenced report markdown)
- **Disposition**: CROSS-CLASS (input #53, sink judge.py:92, suspected class: INJ)
- **Reason**: README.md content read by `read_results_report()` at judge.py:47-53, then interpolated directly into an LLM judge prompt at judge.py:74-86, passed to `subprocess.run(["claude", "-p", prompt, ...])` at judge.py:92. This is the most dangerous data flow in this partition (acknowledged by threat model). However, it is an injection concern (prompt injection / LLM output manipulation) — NOT a NAV-class concern. No authentication, authorization, CSRF, or identity mechanism is present in the judge process. The attacker can manipulate benchmark detection results by embedding adversarial text in a cloned repo's scan output.

## Absent-Input Analysis

No security-critical code blocks are gated on the presence of any input in this partition. The harness has no CSRF checks, no session validation, no authentication gates, no authorization middleware, and no rate limiting. All conditional branches are operational (clone success/failure, scan status checks, retry logic) — none are security checks. No Conditional Validation Bypass candidates.

## Authorization Helper Coverage Audit

**N/A** — This codebase contains no authorization helpers, auth decorators, role guards, or permission checks. No handlers exist — the code is a CLI pipeline, not a web service. No CWE-306/862 gaps to flag because there is no authorization model to be absent from.

## Summary

| Disposition | Count | Details |
|---|---|---|
| CANDIDATE | 0 | No NAV-class sinks exist in this partition |
| SAFE | 0 | N/A |
| NO-MATCH | 4 | Inputs #38, #45, #46, #52 — do not reach any NAV-class sink |
| CROSS-CLASS | 5 | Inputs #39, #42, #43, #51 (INJ: git subprocess argv), #53 (INJ: LLM prompt injection) |
| DESIGN-INTENT | 0 | N/A |

## Key Observation

This partition (benchmark harness CLI) has **zero NAV-class attack surface**. The codebase contains no web server, no HTTP endpoints, no authentication layer, no session management, no CSRF protection, and no resource-level authorization. All subprocess sinks use list-form argv (defense against shell injection). The highest-severity flow — scan README.md into the LLM judge prompt (#53 → S16) — is a prompt injection concern, not a navigation/auth concern. NAV-class vulnerability classes (CSRF, IDOR, auth bypass, identity spoofing, mass assignment, parameter pollution) require an authentication/authorization boundary that does not exist in this code.
