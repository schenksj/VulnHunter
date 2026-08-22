# SG-3 NAV Trace Results (App 2: harness/local_harness)

**Class group:** NAV (CSRF, IDOR, auth bypass, conditional validation bypass,
identity spoofing, confused deputy, security-signal spoofing, mass assignment,
parameter pollution)

## Summary

The audit target for this partition is an **operator-run batch/benchmark CLI
harness**. There is:
- No HTTP/RPC server, route table, or endpoint (grep confirms only
  `subprocess`/CLI entry points: `batch/run.py`, `benchmark/run.py`,
  `analyze_misses.py`).
- No authentication, session, token, cookie, or CSRF surface.
- No user-identity concept — the operator IS the sole principal; there are no
  cross-principal resources.
- No request-body DTO/struct deserialized from an untrusted network caller
  (Request Body Gate / mass-assignment: N/A — inputs are files/CLI args, not
  bodies).
- No resource identifier bound to an authenticated caller (Resource ID Gate /
  IDOR: N/A — "IDs" here are repo dir names / commit hashes selecting local
  filesystem targets, not principal-scoped records).
- No outbound identity/security-signal header, and no on-behalf-of credential
  forwarding (Confused Deputy: N/A — outbound calls are `git` and `claude` CLI
  with no per-user identity).

**Missing Auth Assessment (all-NONE threat model):** NOT a finding. No endpoint
reads/mutates resources scoped to distinct principals; there are no principals.
This is a single-operator local tool. Per NAV class file, self-service /
non-principal-scoped operations are "NOT a finding."

**Authorization Helper Coverage audit:** N/A — no handlers, no sibling auth
calls to compare against.

Every assigned NAV disposition is therefore **NO-MATCH** (no NAV sink exists in
this codebase). The genuine attacker-controlled flows in the threat model reach
**INJ** (argv/command injection, path traversal, scanned-repo code execution)
and **LOG** (LLM prompt injection) sinks — flagged CROSS-CLASS below.

## Per-Input Dispositions

| # | Input | NAV disposition | Notes |
|---|-------|-----------------|-------|
| 23 | GT JSON `findings`/`source_code` | NO-MATCH | No NAV sink. See CROSS-CLASS below (INJ + LOG). |
| 24 | `parse_source_url` → repo_url/commit/dirname | NO-MATCH | No NAV sink. See CROSS-CLASS below (INJ). |
| 25 | `REPO_LIST.txt` URLs | NO-MATCH | No NAV sink. See CROSS-CLASS below (INJ). |
| 26 | repo_name from URL (last path seg) | NO-MATCH | No NAV sink. See CROSS-CLASS below (INJ path traversal). |
| 27 | Cloned repo working tree | NO-MATCH | No NAV sink. See CROSS-CLASS below (INJ code-exec). |
| 28 | Scan log JSONL | NO-MATCH | Parsed as data (`json.loads`), printed/aggregated; exits codebase. No NAV sink. |
| 29 | Results README → judge prompt | NO-MATCH | No NAV sink. See CROSS-CLASS below (LOG prompt injection). |
| 30 | judge/analyze LLM stdout JSON | NO-MATCH | Parsed as data (`json.loads`), used for scoring; exits. No NAV sink. |
| 31 | `state.json` / `finding_history.json` | NO-MATCH | Local operator-owned state file; no principal boundary, no NAV sink. |
| 32 | CLI args (`--state-file`, `--upload-dir`, paths) | NO-MATCH | Operator-supplied by design (Gate 0 feature); no auth boundary. No NAV sink. |

## CROSS-CLASS Flags (out of NAV scope — routed to sibling agents)

- **CROSS-CLASS (#24, clone.py:75/96/104/137, suspected class: INJ)** —
  `repo_url`/`commit_hash` from GT `source_code` flow into `git init/remote/
  fetch/clone/checkout` argv with **no `--` end-of-options guard**; a
  `-`-leading value is an argv-injection/option-injection vector. Same sink for
  #25 (`shallow_clone` git clone at clone.py:137).
- **CROSS-CLASS (#25, clone.py:137, suspected class: INJ)** — REPO_LIST URL →
  `git clone --depth 1 <url>` without `--` guard.
- **CROSS-CLASS (#26, batch/run.py:54, suspected class: INJ)** —
  `repo_name_from_url` (attacker-influenced last URL segment) → `os.path.join(
  BATCH_CLONE_BASE_DIR, name)` → clone target dir; path-traversal via `..`/
  absolute segment. Also #24 `target_dir_name` path join.
- **CROSS-CLASS (#27, scan.py:206-224, suspected class: INJ)** — cloned repo
  working tree scanned by `claude` with `Bash`/`Edit`/`Write` allowed and
  `--permission-mode acceptEdits` when not `--readonly`: arbitrary code
  execution of attacker-controlled repo content.
- **CROSS-CLASS (#23/#29, benchmark/judge.py:74-86, suspected class: LOG)** —
  results README (`results_report`) and GT finding `description` are
  concatenated verbatim into the judge LLM prompt: prompt-injection into the
  scoring/judge model.

## Gate Notes

No NAV candidates were produced, so no NAV finding proceeded to Gates 0-3. The
CROSS-CLASS items above are recorded for the INJ/LOG partition owners and were
not gate-evaluated under NAV.
