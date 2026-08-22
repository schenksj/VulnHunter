# SG-7 NAV Trace Results

**Partition:** SG-7 — harness (batch / benchmark)
**Class group:** NAV (CSRF, IDOR, auth bypass, CVB, identity spoofing, confused deputy, security-signal spoofing, mass assignment, parameter pollution)

## Context assessment

This partition is a **local operator CLI** (batch + benchmark clone/scan/judge harness). There is:
- No web framework, no HTTP endpoints, no route handlers
- No authentication, authorization, session, or CSRF surface
- No multi-principal / multi-tenant model — a single operator runs it on their own box
- No request bodies mapped to persistence models with role-restricted fields
- No resource IDs selecting records owned by *distinct principals*

Consequently **no NAV-class sink exists in this partition.** All Phase-1 flagged sinks (git argv/transport injection, clone/rmtree path traversal, `claude -p` prompt injection) are **INJ-class**.

### Mandatory input gates evaluated
- **Request Body Gate (CWE-915):** C4 (benchmark JSON) and C10 (state JSON) are local files, not HTTP request bodies. No authorization model, no cross-endpoint shared DTO, no persistence mapper copying role/financial/status fields across trust levels. **No mass assignment.**
- **Resource ID Gate (CWE-639):** C2/C3/C5 repo URL/name/commit select a **clone directory on the operator's own disk**, not a record owned by another principal. No ownership boundary to violate. **No IDOR.**
- **Missing Auth Assessment (CWE-306):** Endpoints are not cross-principal (self-service local batch runner; outputs public status/cost). Not a finding.
- **Absent-input analysis (CVB):** No security-critical block is gated on presence of a header/cookie/param; there is no auth/session/CSRF check to fail open. Not applicable.

## Per-input dispositions

| # | Input | Disposition | Note |
|---|-------|-------------|------|
| C1 | `REPO_LIST.txt` line → `urls` | **CROSS-CLASS** (INJ) | → git argv `clone.py:96,137,70,75` (CWE-88/77) and clone/rmtree dest `batch/run.py:54`, `clone.py:57,91,132` (CWE-22). NO-MATCH for NAV. |
| C2 | repo `url`,`name`,`target_dir` | **CROSS-CLASS** (INJ) | Same git argv + path-construction sinks as C1. Not a resource-ownership ID. NO-MATCH for NAV. |
| C3 | `name = url.split('/')[-1]` | **CROSS-CLASS** (INJ) | Crafted last segment (`..`, empty) → `os.path.join` clone/rmtree target `batch/run.py:54`, `clone.py:57,91` (CWE-22). NO-MATCH for NAV. |
| C4 | benchmark JSON `finding["source_code"]` | **CROSS-CLASS** (INJ) | `parse_source_url` → repo_url/commit → git argv/transport injection `clone.py:70,75,96,104` (CWE-88/77). Request Body Gate: not an HTTP body / no role fields. NO-MATCH for NAV. |
| C5 | `parse_source_url` outputs (no validation) | **CROSS-CLASS** (INJ) | Zero validation → `-`-leading / `ext::` / `file://` transport into git argv `clone.py:70,75,96` (CWE-88/77); `repo_name` into path (CWE-22). Resource ID Gate: selects local clone dir, no principal boundary. NO-MATCH for NAV. |
| C6 | scan log JSONL `line` → `event` | **NO-MATCH** | Parsed for status/cost only (`scan.py`, `batch/utils.py`); no NAV sink. |
| C7 | scan README `report` | **CROSS-CLASS** (INJ/LOG) | Concatenated into `claude -p` prompt `judge.py:74-96` — prompt injection. NO-MATCH for NAV. |
| C8 | `finding`,`evidence`,`results_dir` | **CROSS-CLASS** (INJ/LOG) | Embedded into diagnostic `claude -p` prompt `analyze_misses.py:250,262` — prompt injection. NO-MATCH for NAV. |
| C9 | CLI args (argparse, operator) | **NO-MATCH** | `--upload-dir` → `copytree` dest (path, INJ-adjacent); no NAV sink. Operator-supplied, no auth boundary. |
| C10 | state JSON `state` | **NO-MATCH** | Local semi-trusted file; `clone_dir` drives rmtree/clone (INJ path, not NAV). Request Body Gate: not an HTTP body, no role fields. No NAV sink. |

## Summary
- **CANDIDATE (NAV):** none
- **SAFE (NAV sinks):** none (no NAV sinks in partition)
- **NO-MATCH:** C6, C9, C10
- **CROSS-CLASS (INJ):** C1, C2, C3, C4, C5, C7, C8
- **DESIGN-INTENT:** none

No NAV-class vulnerability in SG-7. Highest-value leads (git argv/transport injection CWE-88/77, path traversal CWE-22, prompt injection) belong to the INJ partition.
