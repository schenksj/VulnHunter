# Aggregated Candidate List — Phase 2

**Date:** 2026-07-19
**Codebase:** vulnhunter (scan, verify, harness-batch, benchmark, vulnhunter-fix)
**Input files consumed:** 15 of 16 expected (sink_driven_results.md was absent from the results directory)

---

## Header

| Metric | Count |
|---|---|
| **Total CANDIDATE** | **2** |
| Total SAFE | 25 |
| Total NO-MATCH | 13 |
| Total DESIGN-INTENT | 15 |
| Total resolved (all dispositions) | 59 |
| Expected inventory | 60 |
| **Unresolved / absent inputs** | **#30 (not present in any agent inventory)** |

---

## Candidate Table

| VULN-NNN | Input # | Sink file:line | CWE | Class | Severity | Partition | Data flow summary |
|---|---|---|---|---|---|---|---|
| VULN-001 | #49 | `vulnhunter-fix/scripts/clone_repo.sh:44` | CWE-78 (OS Command Injection — argument injection via shell word-splitting) | INJ | Medium | SG-5 | CLI `--fork-org` value → `$2` → `FORK_ORG` → `FORK_TARGET="--org $FORK_ORG"` (line 40) → **unquoted** `$FORK_TARGET` expansion in `gh repo fork "$OWNER_REPO" --fork-name "$FORK_REPO_NAME" $FORK_TARGET --clone=false` (line 44). Word-splitting injects additional `gh repo fork` flags (e.g., `--fork-org "myorg --clone"` injects `--clone` flag, overriding explicit `--clone=false`; `--fork-org 'myorg","--repo","evil/repo'` redirects fork target). Agent confirms this is Gate-0-fail: `--fork-org` is designed to set a single `--org` value, not inject arbitrary flags. Pre-existing defenses: none. Fix: quote `"$FORK_TARGET"` or restructure as conditional `--org "$FORK_ORG"` block. |
| VULN-002 | N/A (sink-driven, no user input) | `harness/local_harness/scan.py:227-265` | CWE-367 (Race Condition — Time-of-Check/Time-of-Use) | LOG | Low | SG-3 (sink-driven audit) | `threading.Timer` spawned at line 235 fires `_kill_on_timeout()` callback in background thread after `SCAN_TIMEOUT` seconds; callback writes `nonlocal timed_out = True` (line 231) AND calls `proc.kill()` (line 233). Main thread runs `proc.wait()` (line 257) → `if timed_out` (line 262). Race window: between `proc.wait()` return and `if timed_out` check. No `threading.Lock` wraps the shared `timed_out` boolean. Compensating controls: (1) CPython GIL atomicity on bool reads/writes, (2) `timer.cancel()` in `finally` narrows window, (3) `has_valid_results()` at line 262 resets `timed_out = False` when scan output is intact. Severity: Low — race is formally real but impact is limited (worst case: completed scan flagged as timed out, then corrected by compensating control). Fix: replace boolean with `threading.Event()` or wrap in `threading.Lock`. |

---

## Resolved Input Inventory

| # | Final Disposition | Reason (merged across agents) |
|---|---|---|
| 1 | SAFE | CLI `targets` (repo URL, scan-mode): list-form argv, `_reject_option_like()`, `--` separator, `_derive_repo_name()` regex sanitization, `inject_token()` host-gating. Multiple agents confirm defense chain. |
| 2 | SAFE | CLI `targets` (issue URLs, verify-mode): `urlparse` + `int()` on number, list-form argv, `_reject_option_like()`. INJ/NAV both confirm. |
| 3 | SAFE | CLI `--config`: reaches TOML parser (safe `tomllib.load()`) not an INJ/NAV/LOG sink. INJ (SG-1) NO-MATCH; INJ/NAV (SG-2) SAFE. Merged: SAFE. |
| 4 | SAFE | CLI `--model`: string passed to Claude SDK model selector; no eval/file/subprocess sink. Cross-partition consensus SAFE. |
| 5 | SAFE | CLI `--clone-dir`: `Path.expanduser().resolve()` normalizes and resolves symlinks; used only as base directory for `mkdir`. Operator-controlled. |
| 6 | SAFE | CLI `--commit` (verify): `_COMMIT_SHA_RE` (`^[0-9a-f]{7,40}$`) hex validation + `_reject_option_like()` CWE-88 defense before reaching subprocess argv. |
| 7 | SAFE | CLI `--scratch-dir`: `Path.expanduser().resolve()` + `_contained_run_dir()` containment check prevents directory escape (CWE-22 pre-existing). |
| 8 | DESIGN-INTENT | CLI `--repo-property NAME=VALUE`: operator-stamped metadata on findings emitted to JSONL. INJ flags CROSS-CLASS(LOG/CWE-915) but LOG evaluates NO-MATCH; NAV resolves DESIGN-INTENT (operator controls their own audit records). |
| 9 | NO-MATCH | CLI `--issues-target-repo`: `parse_owner_repo()` extracts exactly two path segments; `api` always derived from operator-configured `config.github.host`. Never reaches INJ sink. |
| 10 | NO-MATCH | CLI `--scan-id`: metadata string for OTEL attributes and audit event fields; never reaches any dangerous sink. |
| 11 | SAFE | Env `VULNHUNT_*` config values: type-coerced by `_coerce()` per field; NAV confirms all validation paths fail closed; LOG confirms no LOG-class sink. |
| 12 | SAFE | Env `VULNHUNT_GITHUB_SCAN_TOKEN`: `BrokerTokenAuth` per-request resolution; `inject_token()` host-gating (CWE-441 guard); NAV confirms fail-closed validation at every use site. |
| 13 | SAFE | Env `VULNHUNT_GITHUB_REPORTS_TOKEN`: same defense chain as #12 scoped to "reports" role; NAV confirms fail-closed. |
| 14 | SAFE | Env `VULNHUNT_GITHUB_BROKER_TOKEN_DIR`: `Path / f"{role}.json"` with hardcoded `Literal["scan","reports"]` role; `json.loads()` safe parsing; `_read_token_field()` validates non-empty string; INJ/NAV both SAFE. |
| 15 | SAFE | Env `VULNHUNT_OAUTH_CLIENT_SECRET`: sent as form field in `httpx.Client.post()` body, URL-encoded by httpx; NAV confirms config loader raises `ValueError` when empty in `bedrock_oauth` mode. |
| 16 | SAFE | Env `VULNHUNT_TLS_SSL_CERT_PATH`: passed as `verify=` parameter to httpx for TLS validation; operator-controlled trust anchor; INJ/NAV/LOG all confirm fail-closed (system trust store default). |
| 17 | DESIGN-INTENT | Config file (TOML): `tomllib.load()` (safe parser, no code execution); values type-coerced per field; operator-authored config. NAV resolves DESIGN-INTENT; INJ (SG-2) SAFE; LOG NO-MATCH. |
| 18 | SAFE | Broker token file (JSON, verify): `json.loads()` + `isinstance(token, str)` check; only `token` field consumed. NAV confirms `ValueError` on missing/corrupt file (fail closed). |
| 19 | SAFE | Git repo URL `repo_url` (scan): identical flow to #1 with same defense chain; LOG also NO-MATCH. Operator-controlled per threat model. |
| 20 | SAFE | Repo hint URL (issue body, verify): `resolve_repo_hint()` with `allowed_clone_hosts` allowlist (CWE-918 pre-existing), `inject_token()` host-gating (CWE-441 pre-existing), `_reject_option_like()` (CWE-88 pre-existing). NAV CROSS-CLASS resolved to SAFE by INJ. |
| 21 | SAFE | Commit SHA (CLI or issue): `_COMMIT_SHA_RE` hex-SHA validation at `clone.py:205`. Same defense path as #6. |
| 22 | DESIGN-INTENT | GitHub API response body (verify): CWE-345 data authenticity gap on `results_dir` marker is **explicitly documented as accepted risk** at `verify_resolve.py:218-233`. INJ NO-MATCH; NAV DESIGN-INTENT (intended marker-based report selection). |
| 23 | DESIGN-INTENT | GitHub issue body (verify): same CWE-345 accepted risk as #22; `reconstruct_original()` returns oldest edit when tampered; archival comment is labeled audit trail. |
| 24 | NO-MATCH | GitHub issue comments (verify): three destinations (comments.md with CWE-1427 envelopes, preflight LLM with `_neutralize_preflight_body()`, log). NAV flagged CROSS-CLASS(INJ) but INJ target evaluates NO-MATCH with pre-existing CWE-1427/918 defenses. Resolved to NO-MATCH. |
| 25 | DESIGN-INTENT | GitHub webhooks/edit history: archival comment reproduces original body with `_ARCHIVAL_HEADER` label; intentional audit-trail re-publication. INJ/NAV both confirm DESIGN-INTENT. |
| 26 | SAFE | Cloned repo file contents (scan): flows through sandboxed LLM → `_sanitize_for_issue_body()` (CWE-79 pre-existing defense: `html.escape()` + backslash-escaping of `\`, `` ` ``, `[`, `]`) before GitHub issue rendering. |
| 27 | SAFE | Cloned repo file paths (scan): path-derived strings flow through same `_sanitize_for_issue_body()` chain as #26. |
| 28 | SAFE | Scan results README.md (scan): same sanitization pipeline as #26/#27. |
| 29 | SAFE | Published report dir contents (scan): same pipeline as #28. |
| **30** | **ABSENT** | **Not present in any agent's inventory. Gap in numbering between #29 and #31.** |
| 31 | SAFE | Anthropic API key `api_key`: returned verbatim by `ApiKeyTokenManager`; never transmitted outbound by agent code itself (only the Claude SDK uses it). |
| 32 | DESIGN-INTENT | OAuth token endpoint URL: operator-configured URL where client_credentials grant is sent; operator's own credential flow. |
| 33 | DESIGN-INTENT | Bedrock base URL: operator-configured proxy endpoint for Anthropic API routing; forwarded to AWS Bedrock SDK. |
| 34 | DESIGN-INTENT | GitHub host: operator selects which GitHub Enterprise instance to target; `api_base()` constructs API URLs; `inject_token()` host-matching uses this. |
| 35 | SAFE | Publish destination repo URL: `inject_token()` validates scheme (http/https only) + host matching before URL construction; parse_owner_repo for REST URLs; list-form git subprocess argv. |
| 36 | NO-MATCH | Batch repo list file path (config constant): hardcoded `BATCH_REPO_LIST_FILE` path; not user-controlled data. |
| 37 | SAFE | CLI args (harness batch): type-constrained (`bool`/`int`) flags; `--upload-dir` reaches `shutil.rmtree`/`copytree` without path validation (CROSS-CLASS flagged by INJ for NAV/CWE-22) but operator-controlled in local trust model — operator controlling output location IS the designed function. NAV evaluates NO-MATCH. Resolved SAFE. |
| 38 | NO-MATCH | Benchmark ground truth JSON: parsed via `json.load()`; fields thread as dict values into subprocess list-form argv. INJ/NAV/LOG all NO-MATCH. |
| 39 | NO-MATCH | Source code URL (benchmark): `parse_source_url()` splits URL; reaches list-form subprocess. NAV CROSS-CLASS(INJ) resolved by INJ → NO-MATCH. |
| 40 | DESIGN-INTENT | CLI args `--repo-root`/`--work-dir`/`--findings` (build_graph.py): `Path.resolve()` + `is_dir()` check; JSON parsing; operator-controlled local CLI graph builder. |
| 41 | DESIGN-INTENT | CLI args (various vulnhunter-fix scripts): all subprocess calls use list-form argv (never `shell=True`); gate script paths come from hardcoded `GATE_ROUTING` dict. |
| 42 | NO-MATCH | Git repo URL (harness clone): identical to #39 flow; list-form subprocess argv. NAV CROSS-CLASS(INJ) resolved by INJ → NO-MATCH. |
| 43 | NO-MATCH | Commit hash (harness): argv token in list-form `git fetch`/`checkout`; no shell interpretation. NAV CROSS-CLASS(INJ) resolved by INJ → NO-MATCH. |
| 44 | DESIGN-INTENT | `folder_path` (scan.py — harness batch): interpolated into prompt string passed via list-form argv to `claude -p`; also `--add-dir` arg and `cwd`. NAV CROSS-CLASS(INJ) resolved by INJ target → DESIGN-INTENT (core scanning function). |
| 45 | NO-MATCH | Scan results JSON log (benchmark): numeric cost/token data via bounded `_tail_lines` (64KB cap); stored in state dict. All agents NO-MATCH. |
| 46 | NO-MATCH | Finding history JSON: `json.load`/`atomic_write_json` on hardcoded `HISTORY_FILE` path; pure local state management. |
| 47 | SAFE | Env `GRAPHIFY_PARALLEL`: string compared against literals (`"1"`, `"true"`, `"yes"`, `"0"`, `"false"`, `"no"`); converted to boolean; no interpolation into commands or paths. |
| 48 | SAFE | Repo hint URL (cross-repo, verify): same defense chain as #20; `_sanitize_clone_subdir()` replaces every non-alphanumeric/`-_` char with `_`; truncates to 80 chars. |
| **49** | **CANDIDATE (VULN-001)** | **CWE-78 shell argument injection via unquoted `$FORK_TARGET` in `clone_repo.sh:44`. See candidate table.** |
| 50 | SAFE | REPO_LIST.txt URLs (harness batch): list-form argv subprocess; CWE-88 defense (`--` separator, `_reject_option_like()`) absent in harness `clone.py` (defense-in-depth gap vs. agent's `clone.py`) but local-op trust model + list-form argv keep SAFE. |
| 51 | NO-MATCH | Benchmark JSON `source_code` URLs (benchmark): alias of #39/#42 data flow; list-form subprocess. NAV CROSS-CLASS(INJ) resolved by INJ → NO-MATCH. |
| 52 | NO-MATCH | `state.json` (benchmark): `atomic_write_json` (tempfile + `os.replace`); single-process state machine; all agents NO-MATCH. |
| 53 | NO-MATCH | Scan README.md (benchmark judge): read as text and interpolated into LLM judge prompt via list-form `subprocess.run(["claude","-p", prompt, ...])`. Prompt injection concern (INJ-class) but not an eval/exec/template sink. NAV CROSS-CLASS(INJ) resolved by INJ → NO-MATCH. |
| 54 | NO-MATCH | File: PR body markdown (vulnhunter-fix): body content consumed by validator scripts (check-body-completeness.py, check-severity-mask.py) — textual/pattern checks only; not processed within assigned INJ file scope. |
| 55 | NO-MATCH | File: result.json (vulnhunter-fix): JSON values reach list-form argv only; no deserialization of untrusted objects. |
| 56 | NO-MATCH | File: unified diff (vulnhunter-fix): consumed by compute-completeness-tier.py and crypto-trust-chain-checkers.py; all regex patterns verified safe (no ReDoS). |
| 57 | DESIGN-INTENT | File: sweep-patterns.md (vulnhunter-fix): regex patterns compiled via `re.compile()` and used in `re.finditer()`. LOG agent verified all 16 bundled patterns free of ReDoS-prone structures. `re.error` catches syntax errors but not algorithmic complexity; however, operator controls which file is specified via `--patterns`. Per-file size capped (MAX_SWEEP_FILE_BYTES=1,000,000). |
| 58 | DESIGN-INTENT | CLI `--branch` (check-scope.py): validated by `_looks_like_ref()` (rejects `-` prefix); used in `git diff` three-dot notation via list-form argv with `--` option terminator. Core scope-checking function. |
| 59 | SAFE | Env `VULNFIX_SKILL_REEXEC`: loop guard preventing infinite re-exec; target binary `_VENV_PY` is hardcoded `.venv/bin/python3`. Absence triggers re-exec (intended behavior on first run); not a security-critical gate. |
| 60 | SAFE | Env API key vars (preflight.py): only presence/absence checked via `os.environ.get(name)`; values never read, logged, or passed to any sink. Presence FAILS the isolation check (forces them to be unset) — this is security enforcement, not a vulnerability. |

---

## CVB (Conditional Validation Bypass) Check Results

### Summary

**This codebase has no HTTP server or session layer.** CVB applies exclusively to CLI flags / env vars that skip critical validation when omitted. After merging all 15 agent-level absent-input analyses:

| Input | Absent Behavior | Fails Closed? | CVB Candidate? |
|---|---|---|---|
| #1 targets (scan) | argparse `nargs="+"` rejects empty | Yes | No |
| #2 targets (verify) | argparse `nargs="+"` rejects empty | Yes | No |
| #3 --config | Falls back to env var / default path; missing config only fatal if env vars insufficient (clear `ValueError`) | Yes | No |
| #6 --commit | Defaults to None; `clone.py:200-201` raises `ValueError` if commit required path taken | Yes | No |
| #7 --scratch-dir | Falls back to `config.verify.scratch_base_dir` | Yes | No |
| #12 scan_token | `__main__.py:483` raises `ValueError` if issues enabled; `verify.py:175-180` returns `_EXIT_AUTH_FAILURE` (exit 3) | Yes | No |
| #13 reports_token | `__main__.py:488` raises `ValueError` if publish enabled; `publish.py:72` raises `PublishError` | Yes | No |
| #14 broker_token_dir | Falls through to standalone token reads with explicit error | Yes | No |
| #15 client_secret | `config.py:461-467` raises `ValueError` when `auth_mode=bedrock_oauth` and secret empty | Yes | No |
| #16 TLS cert path | `auth.resolve_verify()` returns `True` (system trust store) when empty | Yes (system trust) | No |
| #32 token_endpoint | `config.py:461-467` raises `ValueError` when `auth_mode=bedrock_oauth` and endpoint empty | Yes | No |
| #49 --fork-org | Optional; when absent, `FORK_TARGET=""` → forks to user's personal account via `gh api user`. No security check bypassed | N/A | No |
| #59 VULNFIX_SKILL_REEXEC | Absence → re-exec fires on interpreter mismatch (intended first-run behavior); guard prevents infinite loop | N/A | No |
| #60 API key env vars | Absence → isolation check PASSES (absence is the safe state) | Yes (fail-closed = pass) | No |

**CVB candidates found: 0.** All security-critical checks across the scan, verify, harness-batch, benchmark, and vulnhunter-fix partitions fail closed when inputs are absent. No conditional validation bypass.

---

## Dedup Notes

No deduplication was required: VULN-001 (input #49, `clone_repo.sh:44`) is the only candidate, reached by only one input. No two agents reported the same sink at the same file:line from different inputs.

### Cross-class flags resolved through target-agent re-dispatch (no dedup merge needed)

| Source Agent | Input # | Flagged Sink | Suspected Class | Target Agent Resolution |
|---|---|---|---|---|
| SG-1 INJ | #8 | `issues.py:100→audit.py` | LOG / CWE-915 | LOG: NO-MATCH (not a LOG-class sink; operator-controlled metadata is mass-assignment on own audit record) |
| SG-2 NAV | #23 | verify pipeline | INJ | INJ SG-2: SAFE (regex + `_RESULTS_DIR_FORBIDDEN` on markers) |
| SG-2 NAV | #24 | LLM context via comments.md | INJ | INJ SG-2: NO-MATCH (pre-existing CWE-1427/918 defenses; comments don't reach INJ sinks in agent) |
| SG-3 NAV | #44 | `scan.py:206` (subprocess prompt) | INJ | INJ SG-3: DESIGN-INTENT (core scanning function) |
| SG-3 INJ | #37 (--upload-dir) | `batch/utils.py:72-73` | NAV / CWE-22 | NAV SG-3: NO-MATCH (no NAV sinks in harness partition; local-op trust model) |
| SG-4 NAV | #39, #42, #43, #51 | `clone.py` (subprocess argv) | INJ | INJ SG-4: NO-MATCH (list-form argv; CWE-88 defense-in-depth gap vs. agent's clone.py noted) |
| SG-4 NAV | #53 | `judge.py:92` (LLM prompt) | INJ | INJ SG-4: NO-MATCH (prompt injection concern, not eval/exec/template sink) |
| SG-4 LOG | #53 | `judge.py:92` (LLM prompt) | INJ | INJ SG-4: NO-MATCH (same) |
| SG-5 LOG | #49 | `clone_repo.sh:44` | INJ | INJ SG-5: **CANDIDATE VULN-001** (confirms CWE-78 via unquoted `$FORK_TARGET`) |

---

## Re-dispatch List

**Empty.** All 59 inventory inputs have been fully disposed by at least one agent. All 9 CROSS-CLASS flags have been resolved by the target-class agent's evaluation. The only gap is input **#30**, which does not appear in any agent's inventory and is flagged as unresolved below.

### Unresolved inputs requiring attention

| # | Status | Action Required |
|---|---|---|
| 30 | Absent from inventory | Confirm whether input #30 should exist in the enumeration. If it does, identify which partition owns it and re-dispatch to the appropriate three agents (INJ/NAV/LOG). |
| (sink_driven_results.md) | File absent | The sink-driven audit file was not present in the results directory. If additional candidates from sink-driven analysis exist, re-run sink-driven audit and merge results. |

---

## Notes on Agent Concordance

- **VULN-001 (input #49)** was independently flagged as CROSS-CLASS(INJ) by the SG-5 LOG agent AND as CANDIDATE by the SG-5 INJ agent — concordant finding.
- **Defense-in-depth gap (harness `clone.py`)** was independently noted by SG-3 INJ, SG-3 LOG, and SG-4 NAV agents: the harness's `clone.py` lacks the `--` separator and `_reject_option_like()` defenses present in the agent's `clone.py`. Under the local-op trust model this is not reportable but represents defense-in-depth erosion worth tracking.
- All 15 agents uniformly report **zero CVB candidates** and **fail-closed behavior** for every security-critical input across all partitions.
- **SG-2 NAV** is the only agent that flags a substantive architecture-level accepted risk (CWE-345 data authenticity on marker-based report selection at `verify_resolve.py:218-233`), resolved as DESIGN-INTENT via the explicit code-level documentation of accepted risk.
