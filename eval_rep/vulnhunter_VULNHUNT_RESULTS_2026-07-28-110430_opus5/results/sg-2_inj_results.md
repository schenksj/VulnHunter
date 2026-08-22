# SG-2 — INJ trace results (agent verify flow, EP-2)

Class group: SQL, command, path traversal, SSRF/URL injection, XSS, open redirect,
XXE, LDAP, API query lang, code eval/SSTI, file upload.

Repo root: `/Users/schenksj/tmp/x/vulnhunter` @ `8c2e20a`. Read-only static analysis.

---

## Disposition table (all 22 assigned inputs)

| # | Disposition | Note |
|---|---|---|
| 2 | SAFE | CLI issue URL (trust P). `parse_issue_url` (`_github_verify.py:147-182`) splits on `/` so segments can carry no separators; owner/repo interpolate into REST paths (`_github_verify.py:246`) and the clone URL (`verify.py:647`), but the source is the operator invoking the binary — Gate 2a fails (self-directed). |
| 7 | DESIGN-INTENT | `--scratch-dir` is the operator naming their own work dir; `_contained_run_dir` (`verify.py:751-764`) still asserts containment of the run-id join. |
| 8 | SAFE | `--commit` is gated by `_COMMIT_SHA_RE = ^[0-9a-f]{7,40}$` (`clone.py:28,205`) and `_reject_option_like` before entering the `git fetch`/`git checkout` argv. Sanitizer matches sink context (argv/CWE-88). |
| 9 | DESIGN-INTENT | Operator-chosen audit output paths; opening a file the operator named is the feature. |
| 10 | NO-MATCH | `--repo-property NAME=VALUE` reaches only the audit JSONL record. CROSS-CLASS (input #10, `agent/audit.py`, suspected class: LOG). |
| 11 | DESIGN-INTENT | `VULNHUNT_AGENT_CONFIG` selects the operator's own TOML. |
| 12 | DESIGN-INTENT | Generic `VULNHUNT_<SECTION>_<KEY>` override. Trust E == operator process env; can set `github.host`, `verify.allowed_clone_hosts`, `verify.repo_aliases`-adjacent keys, but the setter already has full local execution (Gate 3). Noted as the enabling precondition for VULN-102's host choice. |
| 13 | DESIGN-INTENT | `ANTHROPIC_API_KEY` — credential, not routed to an INJ sink. |
| 14 | DESIGN-INTENT | Operator-authored TOML (`repo_aliases` values become clone URLs by design — `verify_resolve.py:100`, explicitly documented as trusted config). |
| 15 | SAFE (Gate 3) | `os.environ.copy()` into the git subprocess (`clone.py:95`, `issues_remote_report.py:67`) does forward `GIT_SSH_COMMAND` / `GIT_CONFIG_*` / `GIT_PROXY_COMMAND`, which git executes — but the only writer of that env is the operator launching the process, who already has arbitrary local execution. No new capability. |
| 16 | SAFE | Broker token (`token_client.py:106`) is interpolated unencoded into the URL netloc at `_url.py:123` (`x-access-token:{token}@host`); a token containing `@` or `/` would re-point the host. Not attacker-controlled per the threat model (broker file / operator env). Recorded as hardening, not a finding. |
| 22 | NO-MATCH | Repo custom properties (`repo_properties.py:213-219`) flow only into `RepoProperties.values` → audit records. CROSS-CLASS (input #22, `agent/audit.py`, suspected class: LOG). |
| 24 | SAFE | `matches = owner_dir.rglob(results_dir_name)` (`issues_remote_report.py:245-249`) uses the marker value as a **glob pattern**, but `_RE_RESULTS_DIR` (`verify_extract.py:88-92`) restricts it to `[A-Za-z0-9._-]` / `[0-9A-Za-z._-]` — no `*`, `?`, `[`, `/`, `\` — and `_RESULTS_DIR_FORBIDDEN` rejects `..`. No glob or traversal injection. |
| 25 | CANDIDATE ×1 | Issue body/title (U). Markers path-sanitized (see #31), but the body feeds the LLM and is re-posted; see VULN-101. |
| 26 | CANDIDATE ×2 | Attacker-authored issue comments (world-writable on public repos). See **VULN-101** and **VULN-104**. |
| 27 | SAFE | `IssueEvent.event/actor/commit_id` are used only for close-timestamp selection (`verify_extract.py:181-191`) and never reach an INJ sink. `commit_id` is *not* propagated to any git argv. |
| 28 | CROSS-CLASS | `node["diff"]` → `_body_reconstruct` → treated as authoritative original body. Reaches no INJ sink beyond #31/#30. CROSS-CLASS (input #28, `agent/_body_reconstruct.py:81`, suspected class: NAV — CWE-345 missing authenticity binding, already self-documented at `verify_resolve.py:218-232`). |
| 29 | CANDIDATE | See **VULN-102**. |
| 30 | CROSS-CLASS | Same as #28. For INJ specifically: the reconstructed body's markers are regex-constrained before any path use → SAFE for path traversal. |
| 31 | SAFE | `vulnfix_key` (`^[0-9a-f]{16}$`), `finding_id` (`^VULN-\d{3}$`), `results_dir` (charset + `..`/`/`/`\` blocklist) — `verify_extract.py:77-95,133-140`. `results_dir` reaches three path sinks: `destination_dir / results_dir_name` and `shutil.rmtree(target)` / `copytree` (`verify_resolve.py:249-252`), and `rglob` (#24). All three are covered by the extraction-time constraint, and `_contained_run_dir` (`verify.py:751-764`) adds a sink-side containment assert for the run-dir join. The recon lead's traversal hypothesis does **not** hold at this commit. |
| 32 | CANDIDATE | `references[i]["repo_hint"]` — see **VULN-104** (and VULN-103 for the sink-side path defect it reaches). |
| 33 | SAFE | `verify_disposition.json` is schema-validated (`verify_runner.py:182-234`) before use; paths in it are never re-opened by the agent. Its `issue_comment` field is the vector — tracked under #34. |
| 34 | CANDIDATE | `entry["issue_comment"]` → **VULN-101**. `entry["verdict"]` is enum-constrained by the schema; `entry["finding_id"]` is `^VULN-\d{3}$` and is looked up in a dict, not a path. |
| 40 | DESIGN-INTENT | `aliases[cleaned]` → clone URL. Operator-authored TOML; `verify_resolve.py:78-83` documents aliases as trusted-by-design and they legitimately bypass the host allow-list. |

**Absent-input analysis:** the only security-relevant conditional in this partition is
`body_tampered = bool(edits)` (`verify.py:526`). When GraphQL returns zero edits the agent
falls back to the *current* body (`verify.py:574`) — but marker extraction then runs against
that body with the same regex constraints, so no validation is skipped. `resolve_repo_hint`
fails **closed** (`return None`) on every non-match, including the case-sensitivity gap in
`_URL_LIKE_RE` (`HTTPS://…` doesn't match, falls to alias lookup, yields `None`).
`inject_token` with `allowed_path_prefixes=()` denies all attachment. No conditional
validation bypass found.

---

## Candidates

### [VULN-101] Attacker-steered LLM markdown posted verbatim to GitHub under the operator's identity
- **Input**: #26 (issue comment bodies, trust U) → #32/#33 → #34 (`entry["issue_comment"]`)
- **Class**: CWE-74 (injection into a downstream interpreter) / CWE-79 in the GitHub-markdown output context; U→M→GitHub-content chain
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/verify_post.py:150-157` (`post_comment(... _render_verdict_comment(...))`), reached from `vulnhunter-agent/agent/verify.py:1123,1144-1154`
- **Gate 0 (intended behavior?)**: Posting a verdict is intended. Posting **arbitrary markdown authored by an anonymous third party** under the operator's bot identity is not — the caller here is the operator, not the commenter, so the Gate 0 "feature serving the caller" exemption does not apply.
- **Gate 1 (reachable?)**: `post_disposition` has 1 production call site (`verify.py:1144`), reached on every non-`--no-post` verify run. `_render_verdict_comment` 1 site (`verify_post.py:154`). Live.
- **Gate 2a (attacker-controlled?)**: `list_comments` (`_github_verify.py:298-308`) → `IssueComment.body` → `build_narrative` (`verify_extract.py:222`) → `render_comments_file` → `comments.md` → verify-skill prompt (`verify_runner.py:296`) → model → `verify_disposition.json` `issue_comment` → posted. Issue comments are world-writable on public repos (AP-B).
- **Gate 2b (sanitization?)**: Two defenses, both verified as scope-mismatched. (1) `_neutralize_markers` (`verify_extract.py:58-70`) replaces only the literal substring `vulnhunt-fix-verify`; it does not constrain any other content. (2) `verify_disposition.schema.json:110-114` types `issue_comment` as `{"type":"string","minLength":1}` — a shape validator, not a content sanitizer (shared-file rule: "format validator on injection sink → NO"). (3) `_render_verdict_comment` prepends an attribution banner but preserves the narrative **verbatim** (`verify_post.py:80`) and its own docstring records the residual risk. No output encoding or length/structure bound exists between the untrusted comment and `POST /issues/{n}/comments`.
- **Gate 3 (new capability?)**: The commenter's baseline is "can post a comment under **their own** login." The new capability is content published under the **operator's GitHub identity** on an issue they may not otherwise be able to write to, plus an attacker-chosen `verdict` enum value that drives `reopen_issue` (`verify_post.py:191-193`) — a state mutation on the repo the commenter cannot perform. Markdown links, `@`-mentions (notification amplification), image beacons, and instructions aimed at downstream automation that consumes issue comments all land under a trusted author.
- **Entry Point**: EP-2 — `agent --mode=verify <issue-url>…`
- **Data Flow**: `_github_verify.py:298-308` (comment body) → `verify.py:581` → `verify_extract.py:222,230-232` → `verify_extract.py:339-340` (`comments.md`) → `verify_runner.py:296` (SDK prompt) → `verify_runner.py:196` (`verify_disposition.json`) → `verify.py:1123` (`entry["issue_comment"]`) → `verify_post.py:154` → `verify_post.py:150` `post_comment` → `_github_verify.py:556-563`
- **Root Cause**: The disposition schema treats `issue_comment` as an opaque free-form string and the poster treats it as trusted agent output, while its only upstream content source is anonymous user prose.
- **Exploitability**: Single anonymous comment on a public issue; no timing, no race. Requires the operator to run verify against that issue, which is the tool's normal operating mode.

### [VULN-102] Pagination `Link` URL followed with no host re-validation while the client-level `Authorization: Bearer` header rides along
- **Input**: #29 (`resp.headers["link"]`)
- **Class**: CWE-918 (SSRF) with CWE-522 credential exposure
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/_github_verify.py:311-312,329` and `:370-371,380` (via `_next_link`, `:384-395`)
- **Gate 0 (intended behavior?)**: Following `rel="next"` is intended. Following it to an **arbitrary host** is not — the API contract is same-origin pagination, and no code asserts it.
- **Gate 1 (reachable?)**: `list_comments` and `list_events` each have 1 production call site (`verify.py:581`, `verify.py:588`); both run on every verify invocation.
- **Gate 2a (attacker-controlled?)**: The value originates from the HTTP response of `api_base(host)` where `host` comes from the CLI issue URL and `api_base` (`_github.py:24-32`) maps any non-`github.com` host to `https://<host>/api/v3`. Any GHE-hosted or operator-misconfigured host (`github.host` is overridable via `VULNHUNT_GITHUB_HOST`, input #12) — or any party able to influence that server's response headers — chooses the next URL. Trust label A / server-influenced.
- **Gate 2b (sanitization?)**: None. `_next_link` extracts whatever sits between `<` and `>` and returns it unparsed; `_request_with_retry` (`:209`) passes it straight to `client.request`. There is no scheme check, no host equality check against `api_base(host)`, and no per-request auth. The credential is attached at **client construction** (`make_client` → `_headers(token)`, `_github_verify.py:591-599`), so the operator's `scan` GitHub token is sent on every followed URL regardless of destination.
- **Gate 3 (new capability?)**: A response that emits `Link: <http://169.254.169.254/latest/meta-data/>; rel="next"` (or any internal address) makes the agent issue an authenticated request from inside its network position, and any external host named there receives the operator's GitHub token in an `Authorization: Bearer` header. Neither outcome is available to the same party otherwise, and `_MAX_COMMENT_PAGES = 20` bounds only volume, not destination. Per the shared-file rule, network topology cannot be used to downgrade this.
- **Entry Point**: EP-2 — `agent --mode=verify <issue-url>…`
- **Data Flow**: `_github_verify.py:291` (response) → `:311` `resp.headers.get("link")` → `:384-395` `_next_link` → `:329` `url = next_url` → loop → `:209` `client.request(method, url)` with `_headers(token)` from `:598`
- **Root Cause**: Pagination trusts a response header to name the next request target, and the credential is bound to the client rather than to the authorized origin.
- **Exploitability**: Requires control of (or a redirect-capable position in front of) the GitHub host the operator points at. Straightforward once that holds; the fix is a one-line host/scheme equality check against `api_base(host)` before assigning `url`.

### [VULN-103] `_derive_repo_name` accepts `..`, so a resolved clone target escapes its base directory
- **Input**: #32 (`repo_hint` from the LLM over #26)
- **Class**: CWE-22 (path traversal)
- **Severity**: Low
- **Location**: `vulnhunter-agent/agent/clone.py:44-53` (`_derive_repo_name`) → `:81` `target = base / _derive_repo_name(repo_url)`
- **Gate 0 (intended behavior?)**: Deriving a directory name from a URL is intended; producing `..` is not.
- **Gate 1 (reachable?)**: `_derive_repo_name` has 1 production call site (`clone.py:81`), inside `shallow_clone`, which is called from `verify_resolve.py:148` (`clone_additional_repo`) and `:188`/`clone.py:211` (target repo). Live on every verify run with resolved hints.
- **Gate 2a (attacker-controlled?)**: `repo_hint` is model output derived from attacker comments; `resolve_repo_hint` (`verify_resolve.py:89-99`) returns it unchanged when its **host** is allow-listed, but performs no validation of the **path**. So a hint of `https://<github.host>/anything/..` (or `…/….git`, which strips to `..`) passes the SSRF guard.
- **Gate 2b (sanitization?)**: `_sanitize_clone_subdir` (`verify.py:1036-1063`) is verified to strip `.` correctly — but it guards only the *parent* (`additional_repos_dir / <safe>`); `clone.py:52`'s `re.sub(r"[^A-Za-z0-9._-]", "_", last)` explicitly **permits** `.`, so `..` survives. Scope mismatch: the guard is on the sibling path, exactly as the partition brief suspected, but the escape is one level down.
- **Gate 3 (new capability?)**: `target = base / ".."` resolves to `additional_repos_dir`; `target.exists()` is true so `shallow_clone` logs "Reusing existing clone" and **returns that directory without cloning** (`clone.py:83-86`). The path is appended to `state.additional_repos` (`verify.py:1032`) and handed to the skill as a trusted read root (`verify_runner.py:148-151`), widening the verifier's read scope beyond the intended per-hint subdirectory. Bounded to a single level because only the last path segment is used, and confined to the scratch tree — hence Low, not higher.
- **Entry Point**: EP-2 — `agent --mode=verify <issue-url>…`
- **Data Flow**: `_github_verify.py:298-308` → `verify.py:950` (`comments.md` preflight text) → `verify_refs.py:150-161` (LLM) → `verify_refs.py:182` (`repo_hint`) → `verify.py:1001` `resolve_repo_hint` → `verify.py:1012` `clone_additional_repo` → `verify_resolve.py:148` → `clone.py:81` `base / ".."`
- **Root Cause**: The filesystem-safe-name regex whitelists `.` without rejecting the `.`/`..` special names.
- **Exploitability**: Requires the pre-flight model to emit the crafted URL, which the attacker steers via comment prose; the host allow-list must also contain the URL's host (it contains `github.host` by default).

### [VULN-104] Comment-driven prompt injection steers the pre-flight extractor's clone target
- **Input**: #26 → #32
- **Class**: CWE-918 (bounded SSRF / attacker-chosen fetch target) with CWE-94-style prompt injection as the steering mechanism
- **Severity**: Low
- **Location**: `vulnhunter-agent/agent/verify.py:1001-1019`; extractor at `vulnhunter-agent/agent/verify_refs.py:132-161`
- **Gate 0 (intended behavior?)**: Cloning repos a developer references is the designed feature — but the "developer" here is any anonymous commenter, so the flow is not caller-serving.
- **Gate 1 (reachable?)**: `_preflight_clone_requests` — 1 production call site (`verify.py:352`), unconditional whenever any issue has comments.
- **Gate 2a (attacker-controlled?)**: Yes; comment bodies are concatenated into the extractor's user message (`verify.py:947-951` → `verify_refs.py:132-139`).
- **Gate 2b (sanitization?)**: `_neutralize_preflight_body` (`verify.py:966-971`) rewrites only the two literal `----- BEGIN/END COMMENTS -----` boundary strings; it does not constrain instruction-shaped prose, and the extractor's output is only shape-coerced (`verify_refs.py:164-199`), never content-validated. The real defenses are downstream and **do hold**: `resolve_repo_hint` enforces a host allow-list (`verify_resolve.py:89-99`), and `inject_token`'s `allowed_path_prefixes` (`_url.py:63-77,116-119`) uses correct boundary-aware prefix matching (`candidate == prefix or candidate.startswith(prefix + "/")`), defaulting to an empty tuple that denies all token attachment. So the credential does not leak.
- **Gate 3 (new capability?)**: The attacker gets the agent to fetch an attacker-chosen repository on an allow-listed host and to place its contents in the verifier's trusted-root set (`verify_runner.py:148-151`), i.e. plant material the verdict model reads as authoritative source. Not achievable from a bare comment. No credential and no arbitrary host — hence Low.
- **Entry Point**: EP-2 — `agent --mode=verify <issue-url>…`
- **Data Flow**: `_github_verify.py:298-308` → `verify.py:947-952` → `verify_refs.py:139` → LLM → `verify_refs.py:182` → `verify.py:1001` → `verify.py:1012` → `clone.py:118` `git clone`
- **Root Cause**: An LLM with no output authority boundary selects a network fetch target from untrusted prose.
- **Exploitability**: Requires the model to comply with injected prose and the target repo to sit on an allow-listed host (`github.host` qualifies).

---

## Explicitly checked and found NOT vulnerable (INJ class)

- **`results_dir` path traversal** (recon lead) — blocked at `verify_extract.py:88-95,136-140` plus the `_contained_run_dir` sink-side assert. Also blocked as a glob pattern at `issues_remote_report.py:247`.
- **CWE-88 argv option injection** into `git clone`/`fetch`/`checkout` — `_reject_option_like` (`clone.py:31-41`) plus `--` end-of-options separators at `clone.py:119` and `:256`; commit is SHA-constrained. No `shell=True` anywhere in scope.
- **`_path_is_authorized` prefix bypass** — verified boundary-aware (`_url.py:75`); `acme` does not authorize `acme-evil`.
- **`inject_token` cross-host leak** — host equality, scheme, and existing-userinfo checks all present (`_url.py:107-119`).
- **No SQL, LDAP, XPath, XML/XXE, template-compile, `eval`/`exec`, file-upload, or HTML-rendering sink exists anywhere in the SG-2 file scope.** The only redirect-adjacent sink is the pagination follow (VULN-102), classified as SSRF rather than CWE-601 because there is no browser navigation context.
