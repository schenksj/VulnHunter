# SG-2 NAV Trace Results

Partition: `sg-2` — Navigation / Auth class group  
Base path: `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent`

## Disposition Summary

| # | Input | Disposition | Sink / Class |
|---|-------|-------------|--------------|
| 2 | CLI positional issue URLs | **CANDIDATE** | `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/_github_verify.py:595` / `.../agent/clone.py:118` — CWE-441 confused deputy |
| 2 | CLI positional issue URLs | **CROSS-CLASS** | `.../agent/clone.py:118` — INJ (git subprocess with attacker-controlled URL) |
| 3 | CLI `--config` path | **NO-MATCH** | No NAV sink reached |
| 4 | CLI `--model` | **NO-MATCH** | No NAV sink reached |
| 6 | CLI `--scratch-dir` | **NO-MATCH** | Path sink not in NAV scope |
| 13 | TOML config values | **NO-MATCH** | Privileged configuration; not a per-request NAV sink |
| 14 | Environment variables | **NO-MATCH** | Privileged configuration; not a per-request NAV sink |
| 15 | Broker token files | **NO-MATCH** | Privileged credential source; not a per-request NAV sink |
| 16 | Issue body markers | **CANDIDATE** | `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/issues_remote_report.py:247` — CWE-639 IDOR |
| 17 | Issue comments | **CROSS-CLASS** | `.../agent/verify_refs.py:145` and `.../agent/verify_extract.py:340` — INJ |
| 18 | `repo_hint` from comments | **CANDIDATE** | `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/verify_resolve.py:149` — CWE-441 confused deputy |

---

## Candidate Details

### [CANDIDATE] #2 — Outbound service token follows attacker-supplied issue URL host/repo
- **Input**: #2 — CLI positional issue URLs (`agent/__main__.py:110` → `args.targets`)
- **Class**: CWE-441 — Confused Deputy
- **Severity**: High
- **Location**: `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/_github_verify.py:595` (API client construction); `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/clone.py:118` (git clone with token-injected URL)
- **Gate 0 (intended behavior?)**: Not dismissed. The agent is a verify-orchestrator/BFF; forwarding caller input without ownership verification is a missing authorization check.
- **Gate 1 (reachable?)**: Yes — `_amain_verify` → `verify.run_verify` is the standard verify-mode path.
- **Gate 2a (attacker-controlled?)**: Yes — issue URLs come from CLI positional args and are parsed at `_github_verify.py:123`.
- **Gate 2b (sanitization?)**: `parse_issue_url` validates URL shape; `clone.py` rejects option-like strings. There is **no** host whitelist against `config.github.host` and **no** repo-ownership check before attaching the `scan_token`.
- **Gate 3 (new capability?)**: Attacker can redirect the service `scan_token` (API `Authorization: Bearer` and git `x-access-token` basic-auth) to any HTTPS host/repo matching the parsed issue URL, and can cause the service identity to post/reopen comments on arbitrary repos the token can reach.
- **Entry Point**: `python -m agent --mode=verify <issue-url> ...`
- **Data Flow**:
  1. `agent/__main__.py:1097` → `verify_module.run_verify`
  2. `agent/verify.py:166` — `ghv.parse_issue_url(url)`
  3. `agent/verify.py:188-194` — host extraction / homogeneity check
  4. `agent/verify.py:197` — `make_client(scan_token, verify_ssl=..., timeout=...)` → `_github_verify.py:595`
  5. `agent/verify.py:307-314` — `clone_target_repo(..., github_host=host)` → `verify_resolve.py:162-199` → `clone.py:56-167`
  6. `agent/clone.py:98` — `inject_token(..., allowed_path_prefixes=None)` injects `scan_token` into the repo URL
- **Root Cause**: The verify path derives host and target repo from caller-supplied issue URLs and attaches the configured GitHub `scan_token` without validating that the host/repo are the intended instance or that the caller is authorized to act on them.

---

### [CANDIDATE] #16 — Issue body `results_dir` marker selects arbitrary published report
- **Input**: #16 — GitHub issue body markers (`vulnhunt-results-dir`, `verify_extract.py:109`)
- **Class**: CWE-639 — Insecure Direct Object Reference (IDOR)
- **Severity**: High (cross-principal read of vulnerability report data)
- **Location**: `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/issues_remote_report.py:247` (`rglob(results_dir_name)`)
- **Gate 0 (intended behavior?)**: Not dismissed. Naming the report is the feature, but selecting any report without an authorization binding is an IDOR.
- **Gate 1 (reachable?)**: Yes — verify mode stages the report on every run.
- **Gate 2a (attacker-controlled?)**: Yes — markers are parsed from the issue body, which can be attacker-authored on accessible issues.
- **Gate 2b (sanitization?)**: `verify_extract.py:88-140` regex blocks path traversal, but does **not** bind the marker to the issue’s repo/finding or verify caller ownership.
- **Gate 3 (new capability?)**: Attacker can point the verifier at a different report directory under any source repo path in `publish.destination_repo`, causing verification of (and potential disclosure from) another principal’s scan results.
- **Entry Point**: `--mode=verify` with an issue containing forged or known markers.
- **Data Flow**:
  1. `agent/verify_extract.py:109-145` — `extract_markers`
  2. `agent/verify.py:222` — `records[0].markers.results_dir`
  3. `agent/verify.py:323` — `stage_report(...)`
  4. `agent/verify_resolve.py:201-254` — `stage_report`
  5. `agent/issues_remote_report.py:169-281` — `download_named_report` → line 247 `rglob(results_dir_name)`
- **Root Cause**: Report directory selection is driven by an unauthenticated issue-body marker with no binding between the marker, the target repo, and the requesting caller.

---

### [CANDIDATE] #18 — `repo_hint` from developer comments triggers token-bearing additional clone
- **Input**: #18 — `repo_hint` extracted from issue comments (`verify_refs.py:109`)
- **Class**: CWE-441 — Confused Deputy
- **Severity**: Medium
- **Location**: `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/verify_resolve.py:149` (`shallow_clone` inside `clone_additional_repo`)
- **Gate 0 (intended behavior?)**: Not dismissed; the agent performs the clone on behalf of the caller using service credentials.
- **Gate 1 (reachable?)**: Yes — the pre-flight clone path runs whenever issue comments exist.
- **Gate 2a (attacker-controlled?)**: Yes — `repo_hint` originates from issue comments, which are attacker-writeable.
- **Gate 2b (sanitization?)**: `resolve_repo_hint` (`verify_resolve.py:63`) restricts to `allowed_hosts` and operator aliases; `inject_token` (`clone.py:98`) attaches the token only when the URL path matches `allowed_token_path_prefixes`. However, the allowed-host set is seeded from the attacker-controlled issue URL host, and the prefix guard authorizes an owner/repo prefix rather than verifying per-repo authorization.
- **Gate 3 (new capability?)**: Attacker can cause the service `scan_token` to be used to clone a repo under an allowed owner/path or a configured alias, and the cloned content is fed into the verifier.
- **Entry Point**: `--mode=verify` with a cross-repo reference in an issue comment.
- **Data Flow**:
  1. `agent/verify.py:352` — `_preflight_clone_requests`
  2. `agent/verify.py:883` — `extract_cross_repo_references`
  3. `agent/verify.py:901` — `_process_clone_request`
  4. `agent/verify_resolve.py:63` — `resolve_repo_hint`
  5. `agent/verify_resolve.py:125-159` — `clone_additional_repo` → `clone.py:148-155`
  6. `agent/clone.py:98` — `inject_token` with `allowed_token_path_prefixes`
- **Root Cause**: Comment-extracted repo hints are resolved against configurable allow-lists rather than a cryptographically bound authorization decision; an allowed path prefix can cover many repositories.

---

## Cross-Class Findings

- **#2** reaches an OS-command sink at `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/clone.py:118` — suspected **INJ** class (git subprocess with attacker-controlled issue-derived URL).
- **#17** reaches LLM/prompt sinks at `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/verify_refs.py:145` and `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/verify_extract.py:340` — suspected **INJ** class (prompt injection / untrusted narrative fed to verifier).

---

## Absent-Input / Conditional Validation Bypass Analysis

No conditional validation bypasses identified. Missing security-critical inputs fail closed:

- Missing issue URLs → `agent/verify.py:157-163` returns `_EXIT_BAD_ARGS`.
- Missing/empty `scan_token` → `agent/verify.py:174-180` returns `_EXIT_AUTH_FAILURE`.
- Missing/malformed issue-body markers → `extract_markers` raises and the run exits `_EXIT_INFRA_FAILURE`.
- Empty `repo_hint` → skipped; empty `token_path_prefixes` causes `inject_token` to attach no token.
- Required config values missing → `agent/config.py` raises before execution.
