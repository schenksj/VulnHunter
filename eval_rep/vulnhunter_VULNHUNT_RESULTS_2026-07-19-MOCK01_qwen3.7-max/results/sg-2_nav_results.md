# SG-2 NAV Trace Results — Verify Mode Agent

## Entry Point
`python -m agent --mode=verify`

## Class Group
Navigation/Auth (NAV): CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution

---

## Input Dispositions

### Input #2: CLI positional arg `targets` (issue URLs)
**SAFE** — Operator-controlled CLI positional argument. Trust level: local/operator. Parsed by `argparse` with `nargs="+"`. In verify mode, each URL is validated by `ghv.parse_issue_url()` which checks scheme (http/https), path structure, and number validity. The operator chooses which issues to verify; this is not attacker-reachable in the verify-mode threat model.

### Input #3: CLI flag `--config`
**SAFE** — Operator-controlled CLI flag selecting the TOML config path. Trust level: local/operator. Falls back to `$VULNHUNT_AGENT_CONFIG` or default path. No security check is gated on config file presence.

### Input #4: CLI flag `--model`
**SAFE** — Operator-controlled CLI flag overriding the Claude model. Trust level: local/operator. Flows to `run_verify_session(model_override=...)` which selects the LLM model. No NAV-class sink.

### Input #6: CLI flag `--commit`
**SAFE** — Operator-controlled CLI flag. Additionally validated by `_COMMIT_SHA_RE` (`^[0-9a-f]{7,40}$` hex SHA check at `clone.py:205-207`) before reaching any git subprocess call. Trust level: local/operator.

### Input #7: CLI flag `--scratch-dir`
**SAFE** — Operator-controlled CLI flag. Resolved to absolute path via `Path.expanduser().resolve()`. Trust level: local/operator. No NAV-class sink.

### Input #17: Config file (TOML) all sections
**SAFE** — Operator-authored TOML configuration. Trust level: local/operator. All NAV-relevant fields (`allowed_clone_hosts`, `token_path_prefixes`, `repo_aliases`) are operator-authored config values that define trust boundaries, not inputs that cross them. Config loads into frozen dataclasses; no mass assignment surface.

### Input #18: Broker token file (JSON) `token`, `expires_at`, `app_id`
**SAFE** — Internal broker daemon file. Trust level: internal (broker daemon). `_read_token_field()` at `token_client.py:105-112` validates the `token` field is a non-empty string. Token is used for GitHub API authentication via `BrokerTokenAuth` per-request resolution. Not attacker-controlled.

### Input #20: Git repo URL (from issue body) `repo_hint`
**NO-MATCH** — Reaches `resolve_repo_hint()` at `verify_resolve.py:63-100`, then `clone_additional_repo()` at `verify_resolve.py:125-159`. The relevant NAV-class sinks (SSRF via clone, confused deputy via token injection) are covered by pre-existing defenses:
- CWE-918: `allowed_clone_hosts` allowlist at `resolve_repo_hint()` (host must be in allowlist)
- CWE-441: `_url.inject_token()` host + path prefix matching at `_url.py:80-126`

No additional NAV-class sinks reached. The resolved URL clones a repo for reading code — no resource ownership boundary (IDOR) exists for public/authorized repo reads.

### Input #21: Commit SHA (CLI or issue)
**SAFE** — When from CLI, operator-controlled (trust: local/operator). When from issue markers, validated by `_COMMIT_SHA_RE` (`^[0-9a-f]{7,40}$`) at `clone.py:205-207`. Used only for `git fetch` and `git checkout` subprocess calls (list-form argv, no shell). Not a NAV-class sink.

### Input #22: GitHub API response body (issue body, labels)
**DESIGN-INTENT** — Issue body REST response flows to `extract_markers()` at `verify_extract.py:109-145` which extracts `vulnfix-key`, `vulnhunt-finding-id`, and `vulnhunt-results-dir` markers. The `results_dir` marker selects which published report to download via `stage_report()` at `verify_resolve.py:201-255`. This creates a CWE-345 (data authenticity) gap: an attacker who edits the issue body could redirect verification to a different published report. However, this is explicitly documented as accepted risk at `verify_resolve.py:218-233`:

> "results_dir_name and the companion vulnfix-key / vulnhunt-finding-id markers originate from the issue body, which can be attacker-authored. They are consumed here without an authenticity binding to the finding under review... --mode=verify is a convenience function, and restricting who may author the issues fed to it is the responsibility of the party wrapping this container... Absent that wrapper the verdict is advisory."

This is the application's intended function. Marker extraction validates format (regex character class + forbidden path tokens for CWE-22). Verifier still requires code-level evidence for verdicts. Removing the marker-based report selection would eliminate the tool's core feature.

### Input #23: GitHub issue body (verify) `FetchedIssue.body`
**DESIGN-INTENT** — Same data flow as #22. `FetchedIssue.body` from `verify.py:9-10` feeds the same `extract_markers()` pipeline. When body has been edited, `reconstruct_original()` at `_body_reconstruct.py:43-92` returns the oldest edit snapshot for marker extraction. CWE-345 authenticity gap is accepted risk per `verify_resolve.py:218-233`. The body also feeds the archival comment when tampered (`verify_post.py:167-186`), but this is the agent's designed audit-trail function with explicit labeling (`_ARCHIVAL_HEADER`).

CROSS-CLASS note: Body content also reaches the verify LLM via `comments.md` (suspected class: INJ). Pre-existing CWE-1427 defenses (`_neutralize_markers`, untrusted-data envelopes) apply.

### Input #24: GitHub issue comments
**CROSS-CLASS** — Comment bodies from `_github_verify.py:list_comments()` flow to two LLM sinks:
1. Haiku pre-flight: `verify_refs.py:145` via `_build_preflight_text()` at `verify.py:921-952` — extracts cross-repo references
2. Verify skill: `comments.md` rendered by `verify_extract.py:243-326` — evaluator reads developer narrative

Suspected class: **INJ** (prompt injection via attacker-authored comment content reaching LLM context).

Pre-existing CWE-1427 defenses cover this: `_neutralize_preflight_body()` at `verify.py:966-971` neutralizes boundary markers in pre-flight text; `_neutralize_markers()` at `verify_extract.py:58-70` neutralizes marker substrings in comment bodies; `BEGIN/END UNTRUSTED USER CONTENT` envelopes in `comments.md` with explicit instructions to treat content as data.

No NAV-class sinks reached. Comment author (`item.get("user", {}).get("login", "")`) is GitHub-verified identity, not attacker-spoofable. No security-signal headers derived from comment content.

### Input #25: GitHub webhooks/edit history `userContentEdits`, diffs
**NO-MATCH** — Edit history from `_github_verify.py:list_user_content_edits()` flows to `reconstruct_original()` at `_body_reconstruct.py:43-92`, which returns the oldest edit's diff field as the original body. The reconstructed body then feeds the same marker extraction pipeline as #22/#23. Edit metadata (`editor`, `editedAt`) comes from authenticated GitHub GraphQL API — not attacker-spoofable. No additional NAV-class sinks beyond what #22/#23 cover.

### Input #48: Repo hint URL (cross-repo) `hint_url`
**NO-MATCH** — Same data flow as #20. `hint_url` from `verify_resolve.py:resolve_repo_hint` passes through the `allowed_clone_hosts` allowlist check (CWE-918) and token path prefix check (CWE-441). Both are pre-existing defenses. No additional NAV-class sinks reached.

---

## Absent-Input Analysis

| Input | Absent Behavior | Fails Closed? | CVB Finding? |
|---|---|---|---|
| #2 targets | argparse rejects empty (`nargs="+"`) | Yes | No |
| #3 --config | Falls back to env var or default path | N/A (no security check gated) | No |
| #4 --model | Falls back to config default | N/A | No |
| #6 --commit | Falls back to default branch HEAD via `shallow_clone()` | N/A (different code path, not skipped check) | No |
| #7 --scratch-dir | Falls back to `config.verify.scratch_base_dir` | N/A | No |
| #17 config | Env vars can supply all values | N/A | No |
| #18 broker token | `_read_token_field()` raises ValueError on missing/empty token | Yes | No |
| scan_token (implicit) | `run_verify()` at `verify.py:175-180` returns `_EXIT_AUTH_FAILURE` | Yes | No |

No conditional validation bypasses found. All security-critical paths fail closed when inputs are absent.

---

## Authentication Branch Enumeration

Verify mode uses a single authentication path: `scan_token` (GitHub bearer token) for all REST/GraphQL API calls and git clone operations. No multi-auth branching exists. The `make_token_manager()` factory dispatches between `ApiKeyTokenManager` and `OAuthTokenManager` for Anthropic API calls — this is the LLM authentication path, not a GitHub auth branch.

---

## Authorization Helper Coverage Audit

This is a CLI tool, not a web service. There are no route handlers with auth middleware. Authentication is performed once at startup (`scan_token` presence check) and then per-request via bearer tokens. No structural auth gaps detected across handlers.

---

## Summary

- **CANDIDATE**: 0
- **SAFE**: 8 (inputs #2, #3, #4, #6, #7, #17, #18, #21)
- **NO-MATCH**: 4 (inputs #20, #25, #48 — pre-existing NAV defenses; input #25 — no additional NAV sinks)
- **DESIGN-INTENT**: 2 (inputs #22, #23 — CWE-345 accepted risk per verify_resolve.py:218-233)
- **CROSS-CLASS**: 1 (input #24 — INJ-class sinks with pre-existing CWE-1427 defenses)

No new NAV-class vulnerabilities identified in the verify-mode agent. All attacker-controlled inputs reaching NAV-relevant sinks (confused deputy, SSRF, IDOR) are covered by pre-existing defenses listed in the partition data. The CWE-345 data authenticity gap in marker-based report selection is explicitly documented as accepted design risk.
