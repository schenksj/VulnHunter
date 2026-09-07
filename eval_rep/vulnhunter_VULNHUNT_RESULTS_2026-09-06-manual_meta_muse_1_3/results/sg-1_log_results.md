# SG-1 Logic/Crypto (LOG) trace results

Scope: `vulnhunter-agent/agent/__main__.py`, `runner.py`, `clone.py`, `publish.py`,
`issues.py`, `issues_extract.py`, `issues_fetch.py`, `issues_dedup.py`,
`issues_render.py`, `issues_remote_report.py`, `repo_properties.py`, `_llm.py`,
plus shared infra (`token_client.py`, `auth.py`, `config.py`, `build_settings.py`,
`_transient.py`, `skill_version.py`, `_llm.py`).
Read-only mode; no PoCs executed. All LOG gates (Gate 0/1/2a/2b/3) evaluated per candidate.

## Dispositions

- DESIGN-INTENT (#1, repo_url CLI positional): operator supplies own scan target to own CLI; controlling it is the feature (Gate 0). Not attacker-controlled (Gate 2a fails).
- DESIGN-INTENT (#3, scan/publish/issues CLI flags): operator-local run toggles; same-trust operator controls own invocation. No LOG sink reached.
- DESIGN-INTENT (#5, audit/repo-property CLI flags): operator-local metadata overrides; by-design precedence CLI > GitHub > blank (`repo_properties.py:61-80`). No LOG sink.
- DESIGN-INTENT (#6, env var overlay `VULNHUNT_*`): operator-local config path (`config.py:376-409`); env > TOML > default is intended. `NODE_TLS_REJECT_UNAUTHORIZED=""` in `build_settings.py:135` blanks inherited proxy/TLS-bypass vars — hardening, not bypass. No `verify=False`, `CERT_NONE`, or `check_hostname` weakening found anywhere (grep clean).
- DESIGN-INTENT (#7, TOML config file): operator-owned file via explicit/`VULNHUNT_AGENT_CONFIG`/adjacent path (`config.py:332-355`); `tomllib.load` is data-only, not object deserialization. No LOG sink.
- CROSS-CLASS (#17, report contents → suspected INJ): reaches S8 LLM prompt construction and S9 markdown→issue rendering (INJ sinks, mitigated by nonce envelope + `html.escape`). LOG check: no pickle/yaml/eval on report content (grep clean); regexes applied (`_VULN_FILE_RE`, `_SCAN_DATE_RE`) are linear, no nested quantifiers — no ReDoS; sparse-checkout bounds the tree; no unbounded allocation sink in scope files. No LOG candidate.
- CROSS-CLASS (#18, scan README findings → suspected INJ): flows to Haiku extraction prompt (S8). No LOG sink (no crypto/random/alloc/regex on this path).
- CROSS-CLASS (#19, dedup-pool issue bodies → suspected INJ): flows to dedup LLM prompt (S8). LOG-side is SAFE: capped — 4k body truncation (`issues_dedup.py:54`), per-chunk token budget (`_chunk_issues`), `max_open_issues` guard (`issues_fetch.py:112-117`).
- CROSS-CLASS (#20, LLM JSON outputs → suspected INJ): `json.loads(block)` (`_llm.py:450`) is data-only deserialization (no object reconstruction — SAFE for LOG); parsed content becomes issue title/body → S9 rendering (INJ sink).
- NO-MATCH (#21, repo-properties values): reaches findings-stream metadata only; no crypto/race/cache/alloc/regex sink in LOG scope.
- CROSS-CLASS (#22, git remote metadata → suspected INJ): origin URL/HEAD SHA flow into S5 URL interpolation and publish `rel_path`; no LOG sink (no crypto decision on these values).
- SAFE (#23, broker token files): privileged operator-daemon origin, not attacker-controlled (Gate 2a fails); `json.loads` of `{"token":...}` is data-only; deliberate no-in-agent-cache design; 50 ms retry-once absorbs atomic-rename window — benign TOCTOU, same-privilege local FS, no cross-principal race.
- SAFE (#24, OAuth token endpoint response): `access_token`/`expires_in` cached in per-process memory (single-tenant CLI — no cache-isolation issue, cache key N/A single principal); TLS via `resolve_verify` (system trust default, custom bundle only strengthens, never disables); duplicate-refresh under concurrency is benign (idempotent POST, last-write-wins same value shape). No weak algorithm, no hardcoded secret.
- CROSS-CLASS (#25, cloned target-repo tree → suspected NAV): untrusted checkout handed to scan SDK as `cwd` (S7 reads of untrusted tree; traversal/symlink concerns are NAV-class). LOG check: `git clone --depth 1` + 300 s timeout bounds exhaustion; no agent-side deserialization of tree content; SDK sandbox denies system paths (`build_settings.py:27-30`). No LOG candidate.
- NO-MATCH (#27, `/installation/repositories` preflight): no inputs, auth smoke test only; token fingerprint (`__main__.py:652-663`) exposes 4+4 chars + length — truncated disclosure by design for operator diagnostics, not a credential-scope issue.

## Class-by-class negative results (verified by grep + read)

- Crypto: no hardcoded keys; `secrets.token_hex(8)` nonces (`issues_dedup.py:147`) = CSPRNG; `hashlib.sha256` used only for non-security digests/keys (`issues_extract.py:121`, `verify.py:1061`); TLS never disabled.
- Race: single-process CLI; no check-then-act / read-modify-write / fire-and-forget-async / cross-API TOCTOU across a trust boundary. `clone.py:83-88` reuse-vs-reclone is same-privilege local FS.
- Cache isolation: no authorization-decision cache exists; `@cache` on `skill_version.resolve()` caches build version only.
- Credential scope: scan/reports roles consistently separated at every call site (grep: target reads = scan, dest writes = reports); no wildcards, no policy generation. `bedrock_sigv4` deliberately omits `ANTHROPIC_AUTH_TOKEN` (`build_settings.py:154-161`) — correct, not a gap.
- Resource exhaustion: no request-body DTO collections in scope (CLI agent, N/A); pagination/budget/chunk/truncation caps verified at `issues_fetch.py:83-120`, `issues_dedup.py:182-223`; no recursive parsing, no archive extraction.
- Prototype pollution: Python codebase — N/A.
- Integer overflow: Python unbounded ints; `request_timeout_seconds * 5` cannot overflow; no alloc-size/index/finance arithmetic on user values.
- Sensitive data in logs: `_token_fingerprint` truncates; `redact()` on git args/stderr (`clone.py`, `issues_remote_report.py:73-77`); no `password/token/secret` values in logging calls found.

## Absent-input analysis (mandatory)

- `scan_token` absent → `IssuesFetchError` fail-closed (`issues_fetch.py:67-71`); same pattern at `issues.py:290`, `repo_properties.py:119` (downgrade to blank for optional fields only).
- `broker_token_dir` absent → standalone PAT mode (legitimate mode, not a bypass — no privilege change).
- `ssl_cert_path` absent → system trust (`auth.py:53-58`) — secure default, fail-closed.
- `VULNHUNT_AGENT_CONFIG` absent → adjacent/default lookup, then required-value error — fail-closed.
- No conditional-validation-bypass candidate: no security check is skipped when an input is omitted.

## Auth branch enumeration

`api_key` / `bedrock_oauth` / `bedrock_sigv4` (`auth.py:151-164`): each branch requires its own credential (key, client_id+secret, AWS chain); weakest branch still requires operator-held credentials; no unauthenticated identity assertion. No finding.

## Candidates

None. Zero LOG-class CANDIDATEs; 5 CROSS-CLASS flags for INJ/NAV owners; rest SAFE / DESIGN-INTENT / NO-MATCH.
