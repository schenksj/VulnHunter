# SG-4 NAV Trace Results

Class group: NAV (CSRF, IDOR, auth bypass, conditional validation bypass, identity
spoofing, confused deputy, security signal spoofing, mass assignment, parameter
pollution).
Target: `harness/` — local, operator-run CLI eval tooling. No network listener, no
app-layer auth (confirmed by grep: no `listen`/`bind`/`serve`/route decorators; no
auth/session/token/credential handling in production code).

## Structural findings (pre-trace)

- **No NAV attack surface exists in this partition.** The harness exposes no HTTP
  endpoints (no CSRF, no missing-auth-on-endpoint, no CWE-306 floor case — the NAV
  severity floor requires a network-exposed management endpoint; none is bound).
  No principals/sessions exist (no IDOR ownership checks possible, no session
  fixation/bypass). No request bodies/DTOs (no mass assignment, no parameter
  pollution). No outbound identity or security-signal headers are constructed —
  the only outbound calls are `git` subprocesses (list-form argv, operator's own
  git credentials) and `claude` CLI subprocesses (operator's own CLI login), both
  invoked for the operator's own designed purpose.
- **Authorization helper coverage audit (mandatory post-trace):** no handlers and
  no authorization helpers exist in the harness; nothing to compare. No CWE-862
  candidates.
- **Absent-input / Conditional Validation Bypass audit:** no input in #22/#23
  gates a security-critical block. `is_rate_limit_failure` (scan.py:117-135) and
  `has_valid_results` (scan.py:64-70) gate retry/resume *bookkeeping*, not
  authentication, authorization, session, CSRF, or rate-limit enforcement. When
  the log is absent they return False/empty and simply skip the retry — fail-closed
  for a non-security control. No CVB candidates.

## Input #22 — REPO_LIST.txt / benchmark state / ground-truth JSON (operator trust)

Forward trace:
- `parse_repo_list` (batch/utils.py:16-30) → urls → `repo_name_from_url`
  (batch/run.py:27-32) → `os.path.join(BATCH_CLONE_BASE_DIR, name)`
  (batch/run.py:54) → `shallow_clone` → `git clone --depth 1 url target_dir`
  (clone.py:136-138, list-form argv, no shell).
- ground-truth `source_code` → `parse_source_url` (clone.py:10-20) →
  `target_dir_name` (clone.py:23-25) → `clone_at_commit` → `git remote add origin
  <url>` (clone.py:70) / `git clone <url> <dir>` (clone.py:96) / `git checkout
  <hash>` (clone.py:103) — all list-form argv.
- `state.json` → `load_state` (benchmark/run.py:96-104) → judgments/scan_targets
  → tally.py / finding_history.py (aggregation and report writing only).

**Disposition: NO-MATCH (NAV).** Reaches no auth/identity/ownership/CSRF/DTO sink.
No identity is asserted from these inputs; no authorization scope is selected by
them; no conditional security validation depends on them.

**CROSS-CLASS (input #22, INJ):**
- batch/run.py:54 + clone.py:136 — repo name derived from URL final segment joined
  into a filesystem path and passed as `git clone` target dir; a name of `..`
  (e.g., URL `https://host/org/..`) escapes `BATCH_CLONE_BASE_DIR`, and
  `re_clone=True` would `shutil.rmtree` the parent dir (clone.py:130). Suspected
  class: INJ (path traversal / destructive file op). Note per threat model this is
  operator-controlled input; INJ agent owns DESIGN-INTENT disposition.
- clone.py:70,96 — operator-controlled `repo_url` passed as a `git` argv element
  (list-form, no shell, but no `--` separator before URL in `remote add`/`clone`;
  a URL beginning with `-` would be parsed as a git option). Suspected class: INJ
  (argument injection). Operator-trust caveat as above.

## Input #23 — Scan log JSONL tail, `event` dicts (attacker-data via LLM stream)

Forward trace of every consumer of `event` fields:
1. `is_rate_limit_failure` (scan.py:117-135): `event["type"]`,
   `event["api_error_status"]` → equality check vs `429` → drives retry /
   `clean_prior_results` (scan.py:300). Failure-classification bookkeeping, not a
   security check; worst case is an extra rescan of a repo the operator already
   chose to scan (within Gate-3 baseline).
2. `extract_cost_from_log` (scan.py:138-174): numeric `modelUsage`/cost fields →
   `state.json` → tally markdown (tally.py:187-216). Numbers only; no NAV sink.
3. `scan_status` (batch/utils.py:130-154): `type`/`subtype`/`api_error_status` →
   `print()` to the operator's console. No identity/trust decision consumed.
4. `analyze_misses.py`: scan-log *path* and results-file content → diagnostic LLM
   prompt (analyze_misses.py:233-252); README report → judge prompt
   (judge.py:74-86). LLM prompt construction, not a NAV sink.

**Disposition: NO-MATCH (NAV).** No event field flows into an identity assertion,
authorization decision, outbound security-signal header, CSRF token check, or
mass-assignment mapper. The retry gate is not a security validation, so no
conditional-validation-bypass applies. The confused-deputy class does not apply:
the `claude` subprocess runs under the operator's own credentials doing exactly
what the operator launched it to do (Gate 0; matches threat-model baseline).

**CROSS-CLASS (input #23, INJ):**
- judge.py:74-86 — attacker-repo-derived scanner report content interpolated into
  an LLM judge prompt. Suspected class: INJ (prompt injection).
- analyze_misses.py:233-252 + 255-300 — attacker-derived evidence/results content
  interpolated into an agentic diagnostic prompt run with
  `--permission-mode acceptEdits` and Bash tool access (analyze_misses.py:262-274).
  Suspected class: INJ (prompt injection → tool-use).

**CROSS-CLASS (input #23, LOG):**
- batch/utils.py:153-154 — attacker-influenced `subtype`/`type` strings printed
  raw to the terminal (log/terminal-control injection). Suspected class: LOG.

## Summary

| Input | NAV disposition | Cross-class flags |
|---|---|---|
| #22 | NO-MATCH | INJ: batch/run.py:54 path join; clone.py:70,96 argv |
| #23 | NO-MATCH | INJ: judge.py:74-86, analyze_misses.py:233-300; LOG: batch/utils.py:153-154 |

No CANDIDATE, SAFE, or DESIGN-INTENT dispositions were recorded for NAV sinks —
none exist in this partition.
