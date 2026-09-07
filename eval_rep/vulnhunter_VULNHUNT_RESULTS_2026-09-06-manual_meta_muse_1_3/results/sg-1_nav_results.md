# SG-1 NAV trace results

Scope: operator-local CLI (`--mode=scan` pipeline). No network server, no sessions/cookies/JWTs,
no multi-tenant principals, no request-body DTOs. NAV sinks evaluated: IDOR/CWE-639 (Resource ID Gate),
mass assignment/CWE-915 (Request Body Gate), auth bypass/CWE-306/862, conditional validation bypass,
identity spoofing/CWE-290, confused deputy, CSRF/CWE-352, parameter pollution.

## Per-input dispositions

- SAFE (#1 repo_url): operator-supplied target selector in a single-principal CLI. Resource ID Gate
  evaluated: no distinct principals exist (operator IS the principal; tokens are the operator's own),
  so no ownership check is bypassable. Reaches git clone/publish/issue sinks (INJ-class), not NAV sinks.
- SAFE (#3 scan/publish/issues toggles): stage on/off switches. Absent-input check: omitted flags default
  to config values, never to skipping auth; `_validate_modes` (__main__.py:454-497) fails closed
  (ValueError) on tokenless stage combos. No NAV sink.
- DESIGN-INTENT (#5 audit/app-id/actor/repo-property flags): operator self-attribution labels stamped
  into the operator's own audit trail (`_apply_audit_overrides`, __main__.py:678-681; `_cli_repo_properties`,
  __main__.py:704-724). No cross-principal trust; no session to spoof against. Intended feature.
- SAFE (#6 env config overlay): same trust level as #5/#7; supplies operator credentials and settings.
  No NAV sink (credentials are used AS auth, not evaluated BY an auth decision).
- SAFE (#7 TOML config): same as #6. No NAV sink.
- CROSS-CLASS (#17 report contents → S6/S8/S9, suspected INJ): untrusted report text flows into LLM
  prompts, published files, and rendered issue bodies. No NAV sink (no auth decision, identity, or
  resource-ownership check consumes it).
- CROSS-CLASS (#18 scan README findings → issue title/body, suspected INJ): same as #17, prompt/markdown sink.
- CROSS-CLASS (#19 dedup-pool issue bodies → LLM dedup, suspected INJ): untrusted issue text into prompt sink.
- CROSS-CLASS (#20 LLM JSON outputs → control flow, suspected INJ): model-output trust, not NAV.
- DESIGN-INTENT (#21 repo-properties values → findings stream): operator-configured GitHub property map
  plus CLI overrides stamped as metadata (`repo_properties.py:61-80`, precedence CLI > GitHub > blank).
  Intended operator metadata feature; fetch uses scan-role token consistently (repo_properties.py:98-100).
- SAFE (#22 git remote metadata → repo_slug): operator-derived URL / clone git state into audit labels
  (`_repo_slug_for_audit`, __main__.py:1191-1215; clone.py sets origin to operator URL). No NAV sink.
- SAFE (#23 broker token files): privileged operator-daemon credentials resolved per-request
  (`token_client.py:55-64`). They ARE the credential; no authz decision consumes them as identity. No NAV sink.
- SAFE (#24 OAuth token response): operator IdP-issued bearer cached in `OAuthTokenManager`
  (auth.py:115-148). Internal credential, no NAV sink.
- CROSS-CLASS (#25 cloned target-repo tree → scan SDK cwd S7, suspected INJ): untrusted checkout feeds
  model/file sinks; downstream effects are prompt/content-class, not NAV (no ownership check consumable here).
- SAFE (#27 installation/repositories preflight): no input; auth smoke test only
  (`_preflight_standalone_tokens`, __main__.py:523-590). Accepts 200/404/PAT-mismatch-403 only after the
  auth layer exercised the token; other 401/403 raise. No bypass.

## Mandatory gates (executed, N/A results)

- Request Body Gate (CWE-915): N/A — no deserialized request bodies/DTOs exist in this CLI codebase;
  no shared body type, mapper, or multi-endpoint surface to cross-compare.
- Resource ID Gate (CWE-639): evaluated for #1 (repo_url), #5/`--issues-target-repo`
  (__main__.py:1052-1053), destination_repo, and parsed owner/repo pairs. All IDs select repos the
  operator explicitly names using the operator's own role-separated tokens (scan vs reports via
  `get_github_token`, token_client.py:55-64). No second principal; redirecting issues/publish targets
  is the operator's own action (Gate 0: intended feature, "remove it and the tool loses its purpose").
- Auth branch enumeration (standalone vs broker): both branches require operator-held credentials
  (literal PATs vs daemon-owned broker files read per-request, no in-agent cache). No weaker-credential
  branch; broker mode skipping standalone preflight is not fail-open (broker mint proves App creds,
  and missing broker files raise per-request).
- Absent-input (CVB) sweep: every token-gated path fails closed — `_validate_modes` ValueError,
  `ensure_destination_repo`/`_validate_token_compatibility` PublishError, broker FileNotFoundError.
  `if (param)` presence-gated security blocks: none found. No CVB candidate.
- Authorization-helper coverage audit: no authz helper functions exist in scope (CLI has no handlers
  taking per-caller authz decisions); only exemption-equivalent: none needed, nothing to flag.
- CSRF (CWE-352): N/A — no browser/session/cookie context; state-changing GitHub calls use bearer
  tokens, not ambient auth.

## Candidates

None. Zero CANDIDATE findings in the NAV class group for this partition.
