# Partition SG-1 Trace Results — NAV Class Group

**Agent class:** Navigation/Auth (CSRF, IDOR, auth bypass, conditional validation bypass,
identity spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution)
**Partition:** SG-1
**Mode:** scan (`python -m agent --mode=scan`)

---

## Architecture Summary

The vulnhunter-agent is a **CLI tool** — it has no HTTP server, no web endpoints, no
middleware stack, no session management, no cookie handling, and no multi-tenant
authentication surface. Authentication decisions (which GitHub token to use, which TLS
trust store to validate against) are made exclusively from operator-controlled
configuration: CLI flags, TOML config, and environment variables.

Outbound HTTP calls (GitHub API, OAuth token endpoint) use the operator's own tokens
via `BrokerTokenAuth` per-request resolution. No attacker-controlled data flows into
outbound Authorization headers, identity tokens, security-signal headers, or any other
authentication-related outbound field.

---

## Trace Results

### DESIGN-INTENT — Operator-controlled feature parameters

The following inputs are the CLI tool's interface for the operator to configure and
direct the scan. The application is designed to accept these values; removing any of
them would eliminate intentional functionality. Gate 0 eliminates all candidates for
these inputs.

- **#1** — `targets` (repo URL, CLI positional). Operator selects scan target →
  DESIGN-INTENT. Core feature parameter.
- **#3** — `--config`. Operator selects config file path → DESIGN-INTENT.
- **#4** — `--model`. Operator overrides LLM model → DESIGN-INTENT.
- **#5** — `--clone-dir`. Operator overrides clone destination → DESIGN-INTENT.
- **#8** — `--repo-property NAME=VALUE`. Operator stamps metadata on findings →
  DESIGN-INTENT.
- **#9** — `--issues-target-repo`. Operator overrides where issues are posted.
  The code uses `parse_owner_repo(url)` + `api_base(config.github.host)` →
  token is always sent to the configured github.host, never derived from the input URL.
  Operator directs their own tool → DESIGN-INTENT.
- **#10** — `--scan-id`. Operator names the scan for OTEL attributes → DESIGN-INTENT.
- **#17** — TOML config file (all `[sections]`). Operator authors the complete config →
  DESIGN-INTENT.
- **#19** — `repo_url` (Git repo URL, same flow as #1). Operator-supplied clone target →
  DESIGN-INTENT.
- **#32** — OAuth token endpoint URL. Operator-configured URL where the tool sends
  client_credentials grant. Operator's own credential flow → DESIGN-INTENT.
- **#33** — Bedrock base URL. Operator-configured proxy endpoint → DESIGN-INTENT.
- **#34** — GitHub host. Operator selects which GitHub instance to authenticate against.
  Used in `api_base()` to build API URLs. Operator chooses trust target → DESIGN-INTENT.
- **#35** — Publish destination repo URL. Operator chooses where results are pushed →
  DESIGN-INTENT.

### SAFE — Operator-controlled privileged secrets (fail-closed validation)

The following inputs are operator-provisioned credentials/secrets. Their security
properties depend on the tool's validation behavior, which was verified to be
fail-closed for all security-critical checks:

- **#11** — `VULNHUNT_*` env vars. Configuration values sourced from environment. The
  config loader (`config.py`) validates all required values and raises `ValueError` on
  empty or invalid inputs. No security check can be bypassed by omitting an env var.
  SAFE — all validation paths fail closed.
- **#12** — `VULNHUNT_GITHUB_SCAN_TOKEN`. Privileged credential. Used via
  `get_github_token("scan")` → `BrokerTokenAuth` per-request auth headers.
  `__main__.py:483` raises if the token is empty when issues are enabled.
  `issues.py:290` raises `IssuesStageError` if token is empty at label-ensure time.
  SAFE — token validation is fail-closed at every use site.
- **#13** — `VULNHUNT_GITHUB_REPORTS_TOKEN`. Privileged credential. Used via
  `get_github_token("reports")` → `BrokerTokenAuth`. `__main__.py:488` raises if
  empty when publish is enabled. `publish.py:72,207` raises `PublishError` if empty.
  SAFE — token validation is fail-closed.
- **#14** — `VULNHUNT_GITHUB_BROKER_TOKEN_DIR`. Privileged config: directory containing
  broker-minted token files. When set, `get_github_token()` reads from
  `{dir}/{role}.json`. `_read_token_field() (token_client.py:105-112)` validates
  token is a non-empty string, raises ValueError on missing/corrupt files.
  SAFE — file reads fail closed with explicit error.
- **#15** — `VULNHUNT_OAUTH_CLIENT_SECRET`. Privileged credential: OAuth2 client
  secret. Sent only to the operator-configured `token_endpoint` (`auth.py:83-92`).
  `config.py:461-467` raises ValueError if `auth_mode=bedrock_oauth` but
  `client_secret` is empty. SAFE — credential delivery validated at load time.
- **#16** — `VULNHUNT_TLS_SSL_CERT_PATH`. Path to TLS trust store for outbound HTTPS.
  `auth.py:37-42 resolve_verify()` reads the path; `httpx` uses it for server cert
  validation. Operator controls which CAs to trust → operator's own trust decision.
  SAFE — operator-controlled trust anchor, no attacker-influenced override.
- **#31** — Anthropic API key (`config.py:43`). Privileged credential. Returned
  verbatim from `ApiKeyTokenManager.get_valid_token()` (`auth.py:57-58`) — no
  network transmission of the key by the agent itself; only the Claude SDK uses it.
  SAFE — credential never sent outbound by agent code.

### NO-MATCH — Attacker-controlled inputs do not reach NAV-class sinks

The following inputs are controlled by the repository owner (attacker). None reach
any NAV-class sink:

- **#26** — Cloned repo file contents (`runner.py:908-919`). The entire repo tree is
  read by the Claude SDK session during `/vulnhunt` scan. Data flow: repo files →
  Claude SDK (sandboxed LLM session) → LLM produces Markdown report →
  `issues_extract.py` parses findings via Haiku LLM → structured `Finding` objects →
  `issues_render.py` renders issue bodies (with `_sanitize_for_issue_body()` HTML+
  markdown escaping) → GitHub API `POST /repos/{owner}/{repo}/issues`. At no point
  does the attacker content flow into an Authorization header, identity assertion,
  security-signal header, session token, or any NAV-class authorization decision.
  All outbound auth is operator token via `BrokerTokenAuth`. NO-MATCH.

- **#27** — Cloned repo file paths (`runner.py:228-244`). Directory entries are fed
  to the LLM for analysis. Same flow as #26. Paths never reach outbound identity
  or authorization fields. NO-MATCH.

- **#28** — Scan results README.md (`issues_extract.py:72-80`). The VULNHUNT results
  report (Markdown) is parsed by the LLM extractor. Structured `Finding` fields are
  used in issue body rendering. Content sanitized via `issues_render.py` (CWE-79,
  pre-existing defense). NO-MATCH for NAV sinks — no identity/auth headers reached.

- **#29** — Published report dir contents (`issues_remote_report.py:*`). Downloaded
  files from the operator's publish destination repo. Same extraction pipeline as #28.
  Content flows to finding extraction and rendering, never to outbound auth fields.
  NO-MATCH for NAV sinks.

- **#30** — (not present in inventory; gap in numbering)

---

## Absent-Input Analysis (Conditional Validation Bypass Check)

After tracing all inputs, checked what happens when security-critical inputs are
**omitted** from the invocation:

| Input absent | Code behavior | Result |
|---|---|---|
| `scan_token` (#12) | `__main__.py:483` raises `ValueError` if issues enabled | Fail closed |
| `scan_token` (#12) | `issues.py:290` raises `IssuesStageError` at label-ensure | Fail closed |
| `scan_token` (#12) | `issues.py:618` returns `skipped` CleanScanOutcome | Correct downgrade |
| `reports_token` (#13) | `__main__.py:488` raises `ValueError` if publish enabled | Fail closed |
| `reports_token` (#13) | `publish.py:72` raises `PublishError` | Fail closed |
| `broker_token_dir` (#14) | Falls through to standalone token reads (`token_client.py:60-63`) | Not a bypass |
| `client_secret` (#15) | `config.py:461-467` raises `ValueError` if bedrock_oauth mode | Fail closed |
| `auth_mode` | `config.py:417-421` rejects non-`api_key`/`bedrock_oauth` values | Fail closed |

**Conclusion:** No security-critical check is gated on input presence in a way that
omitting the input causes the check to be skipped. All token-absence paths either
raise an error (fail closed) or correctly downgrade to a skipped state (clean-scan
receipt only — an optional operation). No Conditional Validation Bypass candidates.

---

## Authorization Helper Coverage Audit

**Result:** No authorization helper functions (`can_*`, `has_*_permission`,
`check_*_access`, `require_*_role`, `authorize_*`) exist in this codebase.

The only auth-related function is `verify_resolve.authorized_token_path_prefixes()`
(verify mode only), which computes token path scoping for CWE-441 defense — not an
authorization checker for the scanner mode.

This is expected for a single-user CLI tool: authorization is enforced by GitHub's
API when the tool's tokens are used, not by the tool itself. No structural absence
findings.

---

## Cross-Class Observations

None. Attacker-controlled inputs (#26-29) flow through the LLM → extraction →
rendering → GitHub API pipeline. The outbound HTTP calls use operator tokens (no
injection risk), and the issue body content is sanitized (CWE-79 pre-existing
defense). The sinks reached are:
- GitHub API POST (issues) — data payload, not auth sink
- Audit JSONL emission — local file write
- Template rendering — string formatting

These do not match INJ, NAV, or LOG class sinks.

---

## Summary

| Disposition | Count | Inputs |
|---|---|---|
| CANDIDATE | 0 | — |
| SAFE | 7 | #11, #12, #13, #14, #15, #16, #31 |
| DESIGN-INTENT | 13 | #1, #3, #4, #5, #8, #9, #10, #17, #19, #32, #33, #34, #35 |
| NO-MATCH | 4 | #26, #27, #28, #29 |
| CROSS-CLASS | 0 | — |

**Total inputs traced: 24** (completing the assigned inventory)
**NAV-class candidates: 0**

### Rationale

The vulnhunter-agent is a single-operator CLI tool with no web surface, no
multi-user authentication, no session management, and no authorization enforcement
in application code. All authentication decisions are operator-provisioned via
config/env and applied fail-closed. The most dangerous attacker-controlled inputs
(cloned repo contents) flow through a sandboxed LLM session and reach only
data-payload sinks (issue body JSON, audit JSONL) — never outbound identity,
authorization, or security-signal headers. No input reaches a NAV-class sink.
