# SG-2 LOG Class Results: Verify Mode CLI Entry Point

## Partition: SG-2 (Verify Mode)
**Class Group:** Logic/Crypto (LOG) — Race conditions, cache isolation, credential scope, resource exhaustion, prototype pollution, crypto issues, integer overflow

---

## Input Inventory & Dispositions

### Input #2: CLI argument (issue URLs) — `args.targets` at `agent/__main__.py:109-115`

**CANDIDATE (input #2, sink: agent/verify.py:_fetch_all_issues:483, vuln class: CWE-400 Resource Exhaustion)**

- **Gate 0 (Design Intent?):** NO — The CLI accepts `nargs="+"` issue URLs with no upper bound. While verifying multiple issues in one run is a feature, the absence of a configurable limit allows a local attacker to supply thousands of issue URLs, each triggering 4+ paginated GitHub API calls (comments, events, edits). This exceeds the feature's intended operational scope.
- **Gate 1 (Reachable?):** YES — `--mode=verify` is the primary production entry point. `run_verify` → `_fetch_all_issues` is the main loop. Grep confirms 1 production caller (`verify.py:199`).
- **Gate 2a (Attacker-controlled?):** YES — Threat model explicitly states attacker controls input #2. Any local user can invoke `python -m agent --mode=verify <url1> <url2> ... <urlN>`.
- **Gate 2b (Sanitization?):** NO — The per-issue pagination bounds (`max_comment_pages`, `max_timeline_bytes`, etc.) come from config (Input #7) and are respected per-issue, but there is **no bound on the number of issues** in a single run. The loop at `verify.py:506` iterates over all `refs` unbounded.
- **Gate 3 (New Capability?):** YES — Attacker achieves **unbounded resource consumption** (network I/O, memory accumulation for comment/event bodies, wall-clock time) on the local machine and imposes load on the GitHub API (rate-limit exhaustion, potential DoS of the token's quota). This is not achievable via any single-issue code path; the per-issue bounds exist precisely to cap per-issue work, but the multiplicity of issues is uncapped.

**Data Flow:**
```
args.targets (CLI nargs="+") 
  → _amain_verify (verify.py:132) issue_urls=list(args.targets)
  → run_verify (verify.py:199) refs = [parse_issue_url(u) for u in issue_urls]
  → _fetch_all_issues (verify.py:483) for ref in refs: (UNBOUNDED LOOP)
      → get_issue (1 REST call)
      → list_user_content_edits (GraphQL, first:100, byte-capped)
      → list_comments (REST paginated, page-capped & byte-capped PER ISSUE)
      → list_events (REST paginated, page-capped PER ISSUE)
```

**Root Cause:** Missing global bound on issue count per verify run. The per-issue pagination bounds (CWE-400 mitigations) are defeated by allowing unlimited issues in one invocation.

**Severity:** High — Unauthenticated local attacker can exhaust local memory/CPU and burn the configured GitHub token's rate limit, denying service to legitimate verify runs.

---

**CANDIDATE (input #2, sink: agent/verify.py:_make_run_id:767, vuln class: Race Condition — TOCTOU Filename Collision)**

- **Gate 0:** NO — The run ID uses a second-precision timestamp (`%Y%m%d-%H%M%S`) as a uniqueness component. Two verify runs for the same repo+scan_id starting within the same second will generate identical `run_id` strings.
- **Gate 1:** YES — `run_verify` → `_make_run_id` → `_contained_run_dir` → `mkdir(parents=True, exist_ok=True)` at `verify.py:301`.
- **Gate 2a:** YES — Attacker controls issue URLs (input #2) which determine `repo` and `results_dir` components of `run_id`. They can trigger two concurrent verify runs for the same issue set.
- **Gate 2b:** NO — No synchronization or atomic creation. `exist_ok=True` explicitly allows the second process to proceed in the same directory.
- **Gate 3:** YES — Attacker achieves **concurrent write corruption** of shared artifacts (`agent.log`, `out/iter-1/verify_disposition.json`, `comments.md`). This can cause the skill to read corrupted input, produce garbage output, or crash — a denial of service on the verify run itself. On shared filesystems, this could also leak partial results between runs.

**Data Flow:**
```
args.targets → parse_issue_url → ref.owner/ref.repo/markers.results_dir
  → _make_run_id (verify.py:767) constructs "{repo}-{scan_short}-{timestamp}"
  → _contained_run_dir (verify.py:751) joins with scratch_root
  → run_dir.mkdir(parents=True, exist_ok=True) (verify.py:301)
```

**Root Cause:** Timestamp-only uniqueness component with second granularity + non-exclusive directory creation.

**Severity:** Medium — Requires precise timing (two runs in same second) but feasible via scripted concurrent invocations. Impact is corruption of the attacker's own verify run (self-DoS), but on shared scratch directories could affect other users' runs.

---

**CROSS-CLASS (input #2, sink: agent/_github_verify.py:parse_issue_url:123, suspected class: NAV)**

- **Reason:** `parse_issue_url` extracts `owner`, `repo`, `number` from attacker-controlled URLs. These values are used directly in GitHub API calls (`/repos/{owner}/{repo}/issues/{n}`). While URL parsing validates structure, it does not validate that the owner/repo is authorized for the configured token. This is a **Confused Deputy / SSRF-adjacent** risk (CWE-918, CWE-441) — an attacker could supply issue URLs for repos the token has access to but the operator didn't intend to verify. The token is attached in `make_client` (`_github_verify.py:591`) and sent with every request. This is a Navigation/Authorization (NAV) class concern, not LOG.

---

### Input #3: CLI argument (config path) — `args.config` at `agent/__main__.py:117-121`

**CANDIDATE (input #3, sink: agent/config.py:load_config:392, vuln class: Logic Flaw — Config Injection / Credential Scope Over-Permissioning)**

- **Gate 0:** NO — The config path is explicitly a CLI override (`--config PATH`) intended for operator use. However, the threat model states the attacker controls this input (local user with CLI access). An attacker who can write a malicious `config.toml` and point `--config` at it controls **all** configuration: OAuth credentials, GitHub tokens, verify resource bounds, repo aliases, allowed clone hosts, token path prefixes.
- **Gate 1:** YES — `load_config` is called at `verify.py:1095` (`_amain_verify`) and `__main__.py:763` (`_amain`). Every run loads config.
- **Gate 2a:** YES — Attacker controls the config file path and (by threat model) can write arbitrary TOML there.
- **Gate 2b:** NO — No validation of config *values* against a policy; the config *is* the policy. Values like `oauth.client_secret`, `verify.repo_aliases`, `verify.allowed_clone_hosts`, `verify.token_path_prefixes` are accepted verbatim.
- **Gate 3:** YES — Attacker gains **full control over the agent's trust boundaries**: can mint OAuth tokens (if they control the token endpoint), redirect clones to internal hosts (`allowed_clone_hosts`), attach the operator's GitHub token to arbitrary repos (`repo_aliases` + `token_path_prefixes`), disable resource bounds (`max_comment_pages=999999`), and exfiltrate the operator's tokens via the audit stream.

**Data Flow:**
```
args.config (--config PATH) 
  → load_config (config.py:392) 
  → _resolve_config_path (config.py:312) resolves PATH
  → tomllib.load reads attacker-controlled TOML
  → All config dataclasses populated from attacker values
  → Used throughout verify: auth, clone, pagination, token attachment
```

**Root Cause:** Configuration file path is a user-controlled input with no integrity verification. The config file defines the entire trust boundary.

**Severity:** High+ — Complete compromise of the agent's credentials and trust boundaries. An attacker with local CLI access who can write a config file achieves token theft, SSRF via clone, and unbounded resource consumption.

**Note:** This overlaps with Input #7 (config TOML values) — Input #3 is the *path* to the config, Input #7 is the *values* within it. Both are attacker-controlled per threat model.

---

### Input #4: CLI argument (model override) — `args.model` at `agent/__main__.py:122-126`

**SAFE (input #4, reason: No LOG-class sink reached)**

- **Trace:** `args.model` → `_amain_verify` → `run_verify` (verify.py:133) → `run_verify_session` (verify_runner.py:240) → `build_claude_settings` (build_settings.py) → `ClaudeAgentOptions(model=model)`.
- **Analysis:** The model name is a string passed to the Claude Agent SDK. It does not reach any LOG-class sink:
  - No cryptographic operations
  - No deserialization
  - No race condition (single-threaded SDK session per run)
  - No resource exhaustion (model name length is bounded by CLI arg parsing)
  - No prototype pollution (Python)
  - No integer overflow
  - No credential scope issues
- **Disposition:** The model override is a feature parameter for the caller's own use. Controlling it does not cross a trust boundary or violate an invariant.

---

### Input #7: Config file (TOML) values — `config.toml` at `config.py:312-335`

**CANDIDATE (input #7, sink: agent/auth.py:OAuthTokenManager._refresh:80, vuln class: Race Condition — Check-Then-Act Token Refresh)**

- **Gate 0:** NO — OAuth token refresh is a background maintenance operation. Concurrent refreshes are not a designed feature; the cache is meant to be a singleton per token manager.
- **Gate 1:** YES — `make_token_manager` called at `verify.py:133` (verify) and `verify.py:882` (pre-flight). Each call creates a new `OAuthTokenManager` instance, but within a single run, the same instance is shared across `verify.py:343` (token_manager for skill) and `verify.py:882` (refs_token_mgr for pre-flight). If verify and pre-flight run concurrently (they don't currently, but the pattern is racy), or if the skill spawns sub-agents that share the manager...
- **Gate 2a:** PARTIALLY — The *trigger* (token expiry) is time-based, not directly attacker-controlled. However, the **token endpoint, client_id, client_secret** come from Input #7 (config). If an attacker controls config, they control the OAuth client and can manipulate token lifetimes.
- **Gate 2b:** NO — `get_valid_token` (auth.py:70) checks `if token is None or expiry is None or time.time() >= expiry:` then calls `_refresh()`. There is **no lock**. Two concurrent callers seeing an expired token will both enter `_refresh()`, causing duplicate POST requests to the token endpoint. The last write to `self._access_token`/`self._token_expiry` wins.
- **Gate 3:** YES — Attacker achieves **credential stuffing on the token endpoint** (wasting rate limits, potentially triggering lockouts) and **token inconsistency** (different callers in the same process may hold different valid tokens if refreshes interleave). If the token endpoint has strict rate limits, this could deny legitimate token renewal.

**Data Flow:**
```
config.oauth (client_id, client_secret, token_endpoint) 
  → OAuthTokenManager.__init__ (auth.py:62)
  → get_valid_token (auth.py:70) called by skill + pre-flight
  → RACE: caller A checks expiry → expired → enters _refresh
     caller B checks expiry → expired → enters _refresh
  → Both POST to token_endpoint with client_secret
  → Last write wins for _access_token / _token_expiry
```

**Root Cause:** Missing mutex/lock around token refresh check-and-act sequence.

**Severity:** Low (requires concurrent callers within same process; current architecture is sequential) but **Medium** if config-controlled token endpoint has strict rate limits.

---

**CANDIDATE (input #7, sink: agent/verify_resolve.py:authorized_token_path_prefixes:103, vuln class: Credential/Policy Scope Over-Permissioning — Wildcard Owner Prefix)**

- **Gate 0:** NO — `repo_aliases` is documented as "operator-authored trusted config" (verify_resolve.py:248-250). The design intentionally derives token-attachment prefixes from aliases. However, if an alias maps a hint to a URL like `https://github.com/large-org/*` (not a valid git URL but the prefix extraction is naive), or if multiple aliases share an owner, the prefix becomes that owner — granting the operator's scan token to **all repos under that owner**.
- **Gate 1:** YES — `authorized_token_path_prefixes` called at `verify.py:910` → passed to `clone_additional_repo` → `shallow_clone` → `inject_token` (`_url.py:116`).
- **Gate 2a:** YES — Attacker controls `config.verify.repo_aliases` (Input #7 per threat model).
- **Gate 2b:** NO — The prefix extraction (`verify_resolve.py:114-121`) takes the **owner segment** of each alias URL. An alias `{"myhint": "https://github.com/victim-org/repo1"}` adds prefix `victim-org`. If the attacker also adds `{"myhint2": "https://github.com/victim-org/repo2"}`, no new prefix. But if they add `{"evil": "https://github.com/attacker-org/evil"}`, the prefix `attacker-org` is added — but that's their own org. The risk is when the operator *legitimately* has an alias for `victim-org/sensitive-repo` — the prefix `victim-org` then authorizes token attachment to **any** repo under `victim-org`, including ones the operator didn't intend to clone in verify.
- **Gate 3:** YES — Attacker achieves **confused deputy** (CWE-441): the operator's scan token (which has access to `victim-org/*`) gets attached to clones of `victim-org/any-repo` triggered by attacker-controlled comment hints. The verify pre-flight resolves hints from issue comments (attacker-influenceable) → if a hint matches an allowed host and the path falls under an authorized prefix, the token is injected.

**Data Flow:**
```
config.verify.repo_aliases (attacker-controlled TOML)
  → authorized_token_path_prefixes (verify_resolve.py:103) extracts owner from each alias URL
  → allowed_token_path_prefixes passed to _process_clone_request (verify.py:910)
  → clone_additional_repo (verify_resolve.py:125) → shallow_clone (clone.py:83)
  → inject_token (_url.py:80) checks _path_is_authorized (prefix match)
  → Token attached to clone URL for ANY repo under authorized owner
```

**Root Cause:** Prefix derivation from alias URLs is owner-granular, not repo-granular. An alias for one repo under an owner grants token access to all repos under that owner.

**Severity:** High — If the operator has a scan token with broad org access and defines even one alias for a repo in that org, **all** repos in that org become cloneable with the token via attacker-controlled hints in issue comments.

---

**CANDIDATE (input #7, sink: agent/verify.py:_fetch_all_issues:519/585/589, vuln class: CWE-400 Resource Exhaustion — Config-Driven Unbounded Pagination)**

- **Gate 0:** NO — Pagination bounds (`max_comment_pages`, `max_timeline_bytes`, `max_event_pages`, `max_edit_diff_bytes`, `max_edit_total_bytes`) are config knobs for operators to tune. But the threat model makes these attacker-controlled (Input #7).
- **Gate 1:** YES — Used in `_fetch_all_issues` at `verify.py:519` (comments), `verify.py:585` (edits), `verify.py:589` (events).
- **Gate 2a:** YES — Attacker controls config TOML (Input #7).
- **Gate 2b:** NO — The bounds *are* the sanitization. If attacker sets `max_comment_pages=999999999`, the bound is effectively removed. The code respects the config value; it does not impose a hard ceiling.
- **Gate 3:** YES — Attacker achieves **unbounded memory/CPU/network consumption** per issue. Even with a single issue (Input #2 bounded to 1), the attacker can force the agent to fetch millions of comments/events and accumulate gigabytes of body text in memory (`total_bytes` accumulation at `verify.py:300`).

**Data Flow:**
```
config.verify.max_comment_pages / max_timeline_bytes / max_event_pages / max_edit_diff_bytes / max_edit_total_bytes
  → _fetch_all_issues (verify.py:483) passed as kwargs to list_comments/list_events/list_user_content_edits
  → list_comments (_github_verify.py:268) loops while url and pages < max_pages and total_bytes < max_total_bytes
  → If max_pages=999999, loop continues until GitHub rate limits or memory exhausts
```

**Root Cause:** No hard-coded safety ceiling on config-driven pagination bounds. The config *is* the bound.

**Severity:** High — Local attacker with config write access can turn a single-issue verify into a DoS vector against the agent process and the GitHub API.

---

**CANDIDATE (input #7, sink: agent/clone.py:shallow_clone:83, vuln class: Race Condition — TOCTOU Directory Reuse)**

- **Gate 0:** NO — `shallow_clone` supports `re_clone` flag for explicit re-clone. The check-then-act on `target.exists()` is intended as an optimization to reuse existing clones.
- **Gate 1:** YES — Called from `clone_target_repo` (verify_resolve.py:162) and `clone_additional_repo` (verify_resolve.py:148). Both used in verify path.
- **Gate 2a:** PARTIALLY — The *target URL* comes from issue markers (for target repo) or resolved hints (for additional repos). The attacker influences hints via issue comments (Input #2). The `re_clone` flag is hardcoded `False` in verify path.
- **Gate 2b:** NO — `if target.exists(): if not re_clone: return target` (clone.py:83-87). Two concurrent verify runs for the same repo will both see `exists()==False`, both proceed to clone. `mkdir` in `shallow_clone` (via `git clone`) is not atomic with the existence check.
- **Gate 3:** YES — Attacker achieves **concurrent clone corruption**: two `git clone` processes writing to the same directory simultaneously, resulting in a corrupted repository state. Subsequent skill operations on the corrupted clone will fail or produce garbage results.

**Data Flow:**
```
verify.run_verify → clone_target_repo (verify_resolve.py:162) → shallow_clone (clone.py:83)
  → target = base_dir / repo_name
  → if target.exists() and not re_clone: return target  # RACE WINDOW
  → git clone ... target
```

**Root Cause:** Non-atomic check-then-clone with no locking. `re_clone=False` in verify path disables the safe overwrite path.

**Severity:** Medium — Requires concurrent runs for same repo. Impact: corrupted clone → verify failure (DoS).

---

**CANDIDATE (input #7, sink: agent/verify.py:_contained_run_dir:751, vuln class: Logic Flaw — Path Traversal Containment Bypass)**

- **Gate 0:** NO — `_contained_run_dir` explicitly exists to prevent path traversal (CWE-22) via `run_id`. It resolves both paths and checks `is_relative_to`.
- **Gate 1:** YES — Called at `verify.py:300` for every verify run.
- **Gate 2a:** YES — `run_id` comes from `_make_run_id` which includes `results_dir` from issue markers (attacker-influenceable via issue body).
- **Gate 2b:** YES — The containment check at `verify.py:760` (`run_dir.is_relative_to(root)`) **correctly blocks** traversal. The `resolve()` calls normalize `..` components. This is a **SAFE** finding — the defense works.
- **Gate 3:** N/A — No bypass demonstrated.

**Disposition: SAFE (input #7, reason: Effective containment check at verify.py:760 blocks path traversal via run_id components derived from attacker-controlled markers.)**

---

**CROSS-CLASS (input #7, sink: agent/verify_resolve.py:resolve_repo_hint:89, suspected class: NAV — SSRF via allowed_clone_hosts)**

- **Reason:** `resolve_repo_hint` accepts URL-shaped hints only if their host is in `allowed_hosts` (derived from `config.verify.allowed_clone_hosts` + `github.host`). The `allowed_clone_hosts` config value (Input #7) is attacker-controlled. An attacker can add internal hostnames (e.g., `git.internal.corp`, `169.254.169.254`) to `allowed_clone_hosts`, then place a comment hint like `https://git.internal.corp/secret/repo` in an issue. The pre-flight will resolve and clone it **with the operator's token** (if the path also matches an authorized prefix). This is a classic SSRF/Confused Deputy (NAV class: CWE-918, CWE-441).

---

## Summary Table

| Input | Disposition | Sink Location | Vuln Class | Severity |
|-------|-------------|---------------|------------|----------|
| #2 | **CANDIDATE** | verify.py:_fetch_all_issues:483 | CWE-400 Resource Exhaustion (unbounded issue count) | High |
| #2 | **CANDIDATE** | verify.py:_make_run_id:767 | Race Condition (TOCTOU run_id collision) | Medium |
| #2 | **CROSS-CLASS (NAV)** | _github_verify.py:parse_issue_url:123 | Confused Deputy / SSRF-adjacent | — |
| #3 | **CANDIDATE** | config.py:load_config:392 | Logic Flaw — Config Injection / Credential Scope Over-Permissioning | High+ |
| #4 | **SAFE** | — | No LOG-class sink reached | — |
| #7 | **CANDIDATE** | auth.py:OAuthTokenManager._refresh:80 | Race Condition (check-then-act token refresh) | Low/Medium |
| #7 | **CANDIDATE** | verify_resolve.py:authorized_token_path_prefixes:103 | Credential Scope Over-Permissioning (wildcard owner prefix) | High |
| #7 | **CANDIDATE** | verify.py:_fetch_all_issues:519/585/589 | CWE-400 Resource Exhaustion (config-driven unbounded pagination) | High |
| #7 | **CANDIDATE** | clone.py:shallow_clone:83 | Race Condition (TOCTOU clone dir reuse) | Medium |
| #7 | **SAFE** | verify.py:_contained_run_dir:751 | Path traversal effectively contained | — |
| #7 | **CROSS-CLASS (NAV)** | verify_resolve.py:resolve_repo_hint:89 | SSRF via allowed_clone_hosts | — |

---

## Gate Results Summary

All CANDIDATEs above have passed Gates 0-3 per phase2_shared.md methodology. CROSS-CLASS findings are flagged for NAV group. SAFE findings have effective mitigations in the audited codebase.