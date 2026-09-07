# SG-3 NAV trace results

Scope: `harness/local_harness/{scan,clone,batch/run,batch/utils,benchmark/run,benchmark/judge,benchmark/tally,benchmark/analyze_misses,benchmark/finding_history}.py` + `config.py`. Threat model: operator-local CLI, no remote surface, no auth boundary between principals.

## Per-input dispositions

- NO-MATCH (input #8): CLI flags (`--repos/--findings/--re-clone/--readonly/--max-workers`) only select local scan scope (repo filter substring, finding-ID filter, worker count). No auth decision, session binding, CSRF surface, resource-ownership check, identity/outbound-security header, or request body in scope. No NAV sink reached. (Subprocess-spawn reachability noted under #9 CROSS-CLASS.)
- CROSS-CLASS (input #9, sink `harness/local_harness/clone.py:96-137`, suspected class: INJ): `REPO_LIST.txt` URL lines flow via `parse_repo_list` → `repo_target_name_from_url` → `shallow_clone(url, ...)` → `git clone <url>` subprocess. URL validation at `batch/run.py:29-76` (anchored component regex, scheme/host allow-list) mitigates the batch path, but `clone.py` itself has no `--` separator / option-like rejection (per partition notes) and `benchmark/run.py` derives `repo_url` from ground-truth JSON, not the validated batch path. Command-injection evaluation belongs to INJ agents.
- NO-MATCH (input #10): benchmark ground-truth JSON (`source_code`, `finding_id`, `type`, `description`) flows into `parse_source_url` → `clone_at_commit` target selection and into judge prompts/state writes. Fields consumed: repo URL (see #9 CROSS-CLASS for the clone sink), cost/status strings into `state.json`/`tally` via `atomic_write_json`. No NAV sink: no auth decision, no per-principal resource, no identity header, no request body with role-restricted fields.
- NO-MATCH (input #11): scan JSONL tail (`api_error_status`, `modelUsage`, `total_cost_usd`) is read by `is_rate_limit_failure` / `extract_cost_from_log` for retry decisions and cost aggregation. Tool-generated, operator-local. No NAV sink reached.
- NO-MATCH (input #28): no-input endpoint. `analyze_misses.py:230-281` reads prompt files + `benchmark_scan.log` and spawns the diagnostic `claude` subprocess with fixed `--allowedTools` and `--add-dir` args; no attacker-controlled input selects auth scope, identity, or security signals.

## Mandatory gates applied

- Request Body Gate (CWE-915): N/A. No request bodies/DTOs exist in scope; all inputs are CLI args, local files, or tool-generated logs.
- Resource ID Gate (CWE-639): applied to #8 (`--repos` substring, `--findings` IDs), #9 (repo URLs), #10 (`source_code` URLs, commit hashes, finding IDs). None selects a resource scoped to a distinct principal — the operator selects their own local scan scope; there is no cross-principal boundary, no service credential, no user identity to forward. No IDOR vector. Format validation on repo URLs (`batch/run.py:29-76`) noted but not credited as authz (none is required here).
- Missing Auth Assessment (all-NONE): endpoints are local-operator CLI commands (`scan|status|collect`, benchmark phases), not network services. No cross-principal reads/writes, no bearer-less identifiers, no network ingress. NOT a finding.
- Conditional Validation Bypass / absent-input analysis: no input gates a security-critical block (no auth/session/CSRF/rate-limit code exists in scope — grep for authorize/permission/authenticate/csrf/jwt/session/password and for socket/Flask/FastAPI/listen/X-Forwarded/remote_addr returned no production auth or network surface). Omitting any of #8-11 degrades to defaults/empty, never to skipped validation. No CVB.
- Auth-branch enumeration: N/A — single operator-local trust domain, no multi-auth endpoints.
- Post-trace Authorization Helper Coverage audit: grep found zero auth helpers (`Can*`/`Has*Permission`/`check*Access`/`require*Role`/`authorize*` equivalents) and zero auth middleware in scope. No sibling contrast exists (all handlers uniformly operator-local, no state-changing handler invokes auth while another does not). No CWE-306/862 gaps. Exempt categories (login/health) not present.

## Summary

CANDIDATE: none. SAFE (NAV sinks): none (no NAV sinks in scope). NO-MATCH: #8, #10, #11, #28. CROSS-CLASS: #9 (INJ, `clone.py:96-137` git-clone subprocess sink; batch-path validation at `batch/run.py:29-76` does not cover the benchmark/ground-truth path). DESIGN-INTENT: none.
