# Sink-Driven Audit Results

Target: `/Users/schenksj/tmp/x/vulnhunter` (READ-ONLY). Production only:
`vulnhunter-agent/agent/`, `harness/local_harness/`, `vulnhunter-fix/`.
Method: start at each dangerous sink, trace backward to reachability + gates.

---

## Carried-forward recon items

### CF-1 — config.py:775-783 `token_path_prefixes` — CONFIRMED genuine SyntaxError
`python3 -m py_compile vulnhunter-agent/agent/config.py` → **FAILS**:

```
File "vulnhunter-agent/agent/config.py", line 783
    max_comment_pages=int(
    ^
SyntaxError: invalid syntax
```

The `token_path_prefixes=tuple(` generator expression (lines 775-782) is never
closed — the trailing `if str(p).strip()` filter clause is followed directly by
`max_comment_pages=int(` with no closing `)` for `tuple(...)`. Effect is broader
than "disables path-prefix token scoping": the **entire `agent/config.py` module
fails to import**, so `load_config` cannot run and no agent entrypoint that
imports config can start. This is a self-inflicted crash, not a latent bypass —
in its current state the confused-deputy scoping code below is unreachable
because nothing loads. Report as a CANDIDATE (availability + the scoping value
`token_path_prefixes` it was meant to parse never reaches `inject_token`).

### CF-2 — `_url.inject_token` host/path allowlist (agent/_url.py:80-126) — NO BYPASS FOUND
Backward trace of the gate chain (lines 104-119):
- empty token → return unchanged (104)
- scheme not http/https → unchanged (108) — blocks `file://`, `ssh://`, scp-form
- URL already carries userinfo → unchanged (110) — no credential overwrite
- no hostname → unchanged (112)
- `hostname.lower() != expected_host.lower()` → unchanged (114) — host gate
- `allowed_path_prefixes is not None and not _path_is_authorized(...)` → unchanged (116)

`_path_is_authorized` (63-77) normalizes via `_normalize_repo_path` (strip `/`,
strip `.git`) and requires `candidate == prefix or candidate.startswith(prefix + "/")`.
The `+ "/"` boundary prevents `acme` from authorizing `acme-evil`. Empty prefix
entries are skipped (73-74), and an empty iterable authorizes nothing → deny-all
(fail-closed). No path-normalization bypass (`..`, case, trailing-dot) reaches a
token attach that the host gate doesn't already cover. Gate logic is sound.

---

## CANDIDATES

### CANDIDATE 1 — Confused deputy: scan token attached to issue-URL-chosen host (verify mode)
- **Sink**: `agent/clone.py:98-103` (`inject_token` → `git clone` argv, clone.py:119)
- **Reached from**: `agent/verify.py:306-314` `clone_target_repo(target_repo_url, ..., github_token=scan_token, github_host=host)`
- **Data flow**: CLI `issue_urls` → `ghv.issue_host(u)` → `host` (verify.py:188-194)
  → `_target_repo_url` builds `https://{host}/{owner}/{repo}.git` (verify.py:643-647)
  → `clone_target_repo` (verify_resolve.py:162-198) forwards `github_host=host`
  and passes **no** `allowed_token_path_prefixes` → `shallow_clone` default `None`
  → `inject_token(url, scan_token, expected_host=host, allowed_path_prefixes=None)`.
- **Gate result**: host gate PASSES (URL host == `expected_host`, both the
  issue-supplied host); path gate is DISABLED (`None`) for the trusted-target
  path. Result: `x-access-token:<scan_token>@<host>` sent on the wire to a host
  taken from the issue URL. The REST/GraphQL client (`_github_verify.make_client`,
  verify.py:197) similarly attaches `Authorization: Bearer <scan_token>` to
  `api_base(host)` unconditionally.
- **Severity**: Low. `issue_urls` are operator-supplied CLI args, not an inbound
  network input; exploit requires the operator to run `--mode=verify` against an
  attacker-authored issue URL on an attacker host. Matches the previously
  recorded sg-2 confused-deputy item. The parallel **additional-repo** clone path
  (verify.py:901-913, attacker comment hints) is correctly guarded:
  `authorized_token_path_prefixes(...)` scopes the token and `allowed_clone_hosts`
  gates the host — token withheld for non-alias owners (empty→none).

### CANDIDATE 2 — `_url.redact` misses non-prefixed secrets (CWE-532)
- **Sink**: `agent/audit.py:368` (`_clean` → `_redact` every string before JSONL
  write); also `agent/_url.py:28-48` used across clone/publish logging.
- **Gap**: `redact` is pattern-based over four passes — URL basic-auth,
  `Authorization: Bearer/token`, `?access_token=/&token=` query params, and raw
  prefixes `ghp_/gho_/ghu_/ghs_/ghr_/github_pat_/sk-ant-` (`_RAW_TOKEN_RE`,
  _url.py:23-25). A secret with **none** of those shapes passes through: e.g. a
  bare Bedrock/OAuth bearer (`OAuthTokenManager` access_token is an opaque
  string with no `sk-ant-` prefix, auth.py:110) if it ever lands in free text
  outside an `Authorization:` header; `oauth.client_secret`; AWS keys. auth.py:100
  logs `response.text` of a failed token request, which is redaction-scoped only
  if the body happens to match a pattern.
- **Gate result**: Redaction present but enumerated; the residual is explicitly
  acknowledged in-code (VULN-012 note, _url.py:45-47). Severity Low — no
  confirmed path where an unpatterned secret reaches a log/audit string today;
  this is a defense-in-depth gap, reported for completeness.

### CANDIDATE 3 — Fork collaborator grant defaults to `write` (over-permissioning)
- **Sink**: `vulnhunter-fix/scripts/clone_repo.sh:80-88` —
  `gh api repos/{fork}/collaborators/{user} -X PUT -f permission={role}`.
- **Backward trace**: `role = c.get("role", "write")` (line 78) from
  `${SKILL_DIR}/collaborators.json`. When an entry omits `role`, the collaborator
  is granted **write** on the private fork; a narrower `pull`/`triage` is not the
  default and nothing caps `role` (an entry may request `admin`/`maintain`).
- **Gate result**: `collaborators.json` is operator-authored config in the skill
  dir (trust O), and the fork is set private (clone_repo.sh:55). So this is not
  attacker-reachable — but the default exceeds what a findings-review collaborator
  needs (read). Severity Informational / design. Recommend defaulting to `pull`.

---

## Gates that PASS (no finding)

- **CRYPTO — `NODE_TLS_REJECT_UNAUTHORIZED=""` (build_settings.py:88)**: SAFE.
  Node disables TLS verification only when the value is exactly `"0"`; an empty
  string is not `"0"`, so verification stays ENABLED. Setting it to `""` here
  neutralizes any inherited `NODE_TLS_REJECT_UNAUTHORIZED=0` from the parent env
  rather than disabling TLS. No production `verify=False` / `CERT_NONE` /
  `check_hostname=False`. `_github_verify.make_client` (l.591) defaults
  `verify_ssl=True`; `auth.resolve_verify` returns `True` or a CA-bundle path.
  `hashlib.sha256` uses are non-security (cache keys, clone-subdir naming,
  dedup ids) — not signature verification.
- **TOKEN-VENDING — auth.py / token_client.py**: OAuth mint (`OAuthTokenManager._refresh`,
  auth.py:80-113) posts client-credentials only to the configured
  `oauth.token_endpoint` (config, trust O); no attacker-chosen host. GitHub token
  reads (`get_github_token`, token_client.py:55-64) are role→config/broker-file
  lookups, no host branching needed at that layer. `BrokerTokenAuth.auth_flow`
  attaches `Bearer` per-request but the httpx client's base_url is set by the
  caller to `api_base(host)` — host-scoping is the caller's job (see CANDIDATE 1).
- **TOKEN-VENDING — publish.py:253 / issues_remote_report.py:108,211**:
  `inject_token(publish.destination_repo, reports_token, config.github.host)` —
  both the URL (`publish.destination_repo`) and `expected_host` come from
  operator config; no attacker input. SAFE.
- **CONCURRENCY — harness/local_harness/scan.py:339 ThreadPoolExecutor**: each
  future runs `scan_folder_with_retry` on its own isolated `clone_dir`; `results`
  / `completed_keys` are mutated only in the main `as_completed` loop
  (l.344-354), not in worker threads. No shared-state race (CWE-367 N/A).
  `benchmark/analyze_misses.py:429` same pattern (main-thread collection).
- **CONCURRENCY — GRAPHIFY_PARALLEL ProcessPoolExecutor (graph/build.py:35-56)**:
  parallelism spans separate processes returning independent results; the env
  var is parsed to a boolean toggle only. No shared mutable state a dependent op
  relies on. `audit.ULIDGenerator` is documented single-loop/non-thread-safe but
  is only driven from the top-level coroutine — no concurrent caller found.

## N/A (confirmed)

- **ACTION-SCOPE cloud IAM (GCP/Azure/AWS policy) / localStorage / web-storage**:
  N/A — no cloud IAM SDK, no browser/JS storage code in this Python+Bash stack.
  GitHub token scoping is handled by the two-identity model (scan/reports) +
  `inject_token` host/path gates, audited above.
- **RATE-LIMIT / ATTEMPT-COUNTER**: N/A — no inbound HTTP server, no auth
  endpoints, no login/attempt counters. The only counters are outbound
  pagination/resource caps (`verify.max_*`, config.py:266-270) which bound
  attacker-driven work, not auth attempts.
