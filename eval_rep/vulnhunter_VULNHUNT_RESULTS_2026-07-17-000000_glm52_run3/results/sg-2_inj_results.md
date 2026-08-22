# SG-2 (verify) — INJ Trace Agent Results

> Class group: Injection (SQL, command, path traversal, SSRF/URL injection, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload)
> Target codebase: `/Users/schenksj/tmp/x/vulnhunter` (first-party production Python under `vulnhunter-agent/`, import root `agent/`)
> Mode: READ-ONLY / static only

## Input Dispositions

---

### #20 — CLI positional(s): `issue_urls` (`args.targets`)

**SAFE** — local trust, not attacker-controlled (Gate 2a).

`issue_urls` are CLI arguments supplied by the operator. They flow to `ghv.parse_issue_url(url)` (`_github_verify.py:123`) which validates scheme is http/https and extracts owner/repo/number into an `IssueRef`. The `IssueRef` components are interpolated into REST/GraphQL URL construction (`_github_verify.py:246,285,348,554,578`) and the clone URL (`verify.py:647`), but the input origin is the local CLI user (the operator), not an attacker. Gate 2a eliminates: the operator supplying which issue to verify is the application's designed purpose.

---

### #21 — CLI `--commit`: `commit`

**SAFE** — validated as hex SHA + `--` separator prevents command/option injection.

`commit` flows to `clone_at_commit` (`clone.py:170`). At `clone.py:205`, `_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")` rejects any non-hex value before it reaches git argv. The value is used in `[_GIT_EXECUTABLE, "fetch", "--depth", "1", "--", effective_url, commit]` (`clone.py:250-258`) and `[_GIT_EXECUTABLE, "checkout", "--detach", commit]` (`clone.py:275`) — list form (no shell), with `--` end-of-options separator. No command injection (CWE-88) or option injection path exists. Local trust also applies (Gate 2a).

---

### #22 — CLI `--scratch-dir`: `scratch_dir`

**SAFE** — local trust + resolve + containment check prevents path traversal.

`scratch_dir` flows to `verify.py:298`: `scratch_root = (...).expanduser().resolve()`. `run_dir` is constructed via `_contained_run_dir(scratch_root, run_id)` (`verify.py:751`), which checks `run_dir.is_relative_to(root)` (`verify.py:760`). Even if `run_id` contained traversal characters (it can't — derived from regex-constrained `results_dir` #30 and CLI-sourced `ref.repo`), the containment check would reject escape. Local trust (Gate 2a) also applies.

---

### #23 — CLI `--no-post`/`--no-reopen`: bools

**NO-MATCH** — boolean flags, do not reach any INJ class sink.

These flags only gate whether comment posting (`verify_post.py`) and issue reopening occur. They carry no data that flows to URL construction, file operations, subprocess calls, or other INJ sinks.

---

### #24 — Issue URL -> IssueRef: `ref.owner/repo/number`

**SAFE** — local trust (parsed from CLI issue URL), not attacker-controlled (Gate 2a).

`ref.owner`, `ref.repo`, `ref.number` are extracted by `parse_issue_url` (`_github_verify.py:123-182`) from the CLI-supplied issue URL (#20). They flow into REST URL construction (`_github_verify.py:246,285,348,554,578`) and the clone URL (`verify.py:647`). The input origin is the local CLI user (operator), not an attacker. Gate 2a eliminates.

---

### #25 — GitHub issue body: `FetchedIssue.body`

**SAFE** for path traversal; **DESIGN-INTENT** for archival comment posting.

The issue body (attacker-controlled) flows through three paths:

1. **Marker extraction** (`verify_extract.py:109`): The body is searched with regex patterns. `results_dir` is constrained to `[A-Za-z0-9._-]+_VULNHUNT_RESULTS_[0-9A-Za-z._-]+` (`verify_extract.py:88-92`) and then checked against `_RESULTS_DIR_FORBIDDEN = ("..", "/", "\\")` (`verify_extract.py:95`). The `vulnfix_key` is constrained to `[0-9a-f]{16}` and `finding_id` to `VULN-\d{3}`. All markers are regex-bound — no injection payload can survive.

2. **Path traversal via `results_dir`** (`verify_resolve.py:249-252`): `results_dir` flows to `stage_report` -> `destination_dir / results_dir_name` -> `shutil.rmtree(target)` / `shutil.copytree(...)`. The regex charset excludes `/` and `\`; the forbidden-token check rejects `..`. The `_contained_run_dir` check (`verify.py:760`) is an additional defense. In `issues_remote_report.py:248`, `rglob(results_dir_name)` is safe because the charset excludes glob metacharacters (`*`, `?`, `[`, `]`). **SAFE** — multiple verified guards block path traversal (CWE-22).

3. **Archival comment posting** (`verify_post.py:168`): `original_body` is posted as `archival_body = _ARCHIVAL_HEADER + original_body` via `post_comment` (`_github_verify.py:546`). The body is JSON-encoded by httpx (`json={"body": body}`), preventing HTTP header injection (CRLF). GitHub renders the comment with the same markdown pipeline as the original issue body. **DESIGN-INTENT** — archiving the original body is the application's designed purpose; the content is the same issue body that already existed on GitHub.

The issue body does NOT flow directly to `comments.md` or the LLM verify skill (only comments #26 do).

---

### #26 — GitHub issue comments: `IssueComment.body`

**DESIGN-INTENT** for LLM feeding; **CROSS-CLASS (LOG)** for log file writing.

Comments (attacker-controlled) flow through two paths:

1. **Comments.md rendering** (`verify_extract.py:194` -> `build_narrative`): Comment bodies go through `_neutralize_markers(comment.body.strip())` (`verify_extract.py:222`) which substitutes the `vulnhunt-fix-verify` substring. The rendered text is written to `comments.md` (`verify_extract.py:340`), consumed by the verify skill (Claude SDK). This is the application's designed purpose — feeding developer comments to the verifier for evaluation. The content is wrapped in `BEGIN/END UNTRUSTED USER CONTENT` markers (`verify_extract.py:278,304`). **DESIGN-INTENT**.

2. **Pre-flight LLM extraction** (`verify.py:921` -> `_build_preflight_text`): Comment bodies go through `_neutralize_preflight_body(body)` (`verify.py:950,966-971`) which substitutes boundary markers. The text is sent to `extract_cross_repo_references` (`verify_refs.py:109`) -> LLM. The LLM-extracted `repo_hint` strings flow to `resolve_repo_hint` which has a host allowlist guard (see #31). **DESIGN-INTENT** — pre-flight cross-repo reference extraction is the designed purpose.

3. **Log file** (`verify.py:540-553`): Comment snippets (`body[:120]`, `diff[:200]`) are logged via `logger.info(...)`. This is a LOG class concern (CWE-532), not INJ. **CROSS-CLASS (LOG)**.

No INJ class sinks (SQL, command, path traversal, SSRF, XSS, XXE, LDAP, code eval, file upload) are reached by comment content. The LLM feeding is by design, and the `repo_hint` -> clone path is guarded (see #31).

---

### #27 — GitHub issue events / userContentEdits

**SAFE** — no INJ sinks reached beyond what #25 covers.

Events and edit diffs (attacker-controlled) flow through:

1. **`_latest_close_timestamp`** (`verify_extract.py:181`): Uses only `ev.event` and `ev.created_at` for timestamp comparison. No INJ sink.

2. **`reconstruct_original`** (`_body_reconstruct.py:43`): Edit diffs flow to body reconstruction, which returns the oldest edit's `diff` field as `original_body`. This then follows the same path as #25 (marker extraction + archival comment). No new INJ sinks.

3. **Event data** (`actor`, `commit_id`): Logged at `verify.py:540-553`. **CROSS-CLASS (LOG)**.

No INJ class sinks are reached by event/edit data that are not already covered under #25.

---

### #28 — Issue-body marker `vulnfix-key`: `vulnfix_key`

**NO-MATCH** — does not reach any INJ class sink.

`vulnfix_key` is constrained to `[0-9a-f]{16}` (lowercased) by `_RE_VULNFIX_KEY` (`verify_extract.py:77-79`). It is stored in `ExtractedMarkers.vulnfix_key` (`verify_extract.py:142`) and carried in `_FetchedRecord.markers`. Within the partition's file scope, `vulnfix_key` is not consumed by any sink — it is stored but not read in any URL construction, file operation, subprocess call, or other INJ sink. (It is used in `issues_dedup.py` outside this partition's scope.) Even if it reached a sink, the 16-hex-char regex prevents any injection payload.

---

### #29 — Issue-body marker `vulnhunt-finding-id`: `finding_id`

**SAFE** — regex-constrained to `VULN-\d{3}`, cannot carry injection payloads.

`finding_id` is constrained to `VULN-\d{3}` (uppercased) by `_RE_FINDING_ID` (`verify_extract.py:80-82`). It flows to:
- `build_kickoff_prompt` (`verify_runner.py:144`): rendered as `f"  fixed:    {fixed_value}"` in the prompt string. The regex prevents any payload.
- `_render_verdict_comment` (`verify_post.py:74`): rendered as `f"> **VulnHunter Fix-Verify — automated result for {finding_id}: ..."` in a GitHub comment. The regex prevents any payload.
- `build_narrative` (`verify_extract.py:295`): rendered as `f"## {narrative.finding_id} — issue #..."` in comments.md. The regex prevents any payload.

The `VULN-\d{3}` constraint (uppercase letters and digits only) makes it impossible to carry path traversal, SQL injection, command injection, XSS, or any other injection payload.

---

### #30 — Issue-body marker `vulnhunt-results-dir`: `results_dir`

**SAFE** — multiple verified guards block path traversal (CWE-22).

`results_dir` is attacker-controlled (from issue body) and flows to three file-operation sinks:

1. **`stage_report`** (`verify_resolve.py:201-255`): `results_dir_name` flows to `destination_dir / results_dir_name` (`verify_resolve.py:249`) -> `shutil.rmtree(target)` / `shutil.copytree(downloaded.path, target)` (`verify_resolve.py:251-252`).
2. **`download_named_report`** (`issues_remote_report.py:169`): `results_dir_name` flows to `owner_dir.rglob(results_dir_name)` (`issues_remote_report.py:248`).
3. **`_make_run_id`** (`verify.py:767`): `scan_short = results_dir.split("_")[-1]` -> `run_dir = (root / run_id)` (`verify.py:300`) -> `_contained_run_dir` containment check.

Guards verified:
- **Regex charset** (`verify_extract.py:88-92`): `[A-Za-z0-9._-]+_VULNHUNT_RESULTS_[0-9A-Za-z._-]+` — excludes `/`, `\`, and all shell/SQL/HTML metacharacters.
- **Forbidden token check** (`verify_extract.py:95,136`): `_RESULTS_DIR_FORBIDDEN = ("..", "/", "\\")` — rejects `..` (composed of allowed `.` chars), `/`, `\`.
- **Containment check** (`verify.py:760`): `run_dir.is_relative_to(root)` — catches any residual escape attempt.
- **Glob safety**: The regex charset excludes glob metacharacters (`*`, `?`, `[`, `]`), so `rglob(results_dir_name)` interprets the value as a literal name, not a pattern.

The sanitizer matches the sink context: the regex and forbidden-token check neutralize the specific characters dangerous in file-path context (`/`, `\`, `..`). No path traversal (CWE-22) is possible.

---

### #31 — Cross-repo references in comments: `repo_hint` strings

**SAFE** — all INJ class sinks (SSRF, command injection, path traversal) are guarded.

`repo_hint` strings are LLM-extracted from attacker-controlled comments and flow to `resolve_repo_hint` (`verify_resolve.py:63`) -> `clone_additional_repo` (`verify_resolve.py:125`) -> `shallow_clone` (`clone.py:56`) -> `subprocess.run([_GIT_EXECUTABLE, "clone", ...])` (`clone.py:118`).

Guards verified:

1. **SSRF (CWE-918)**: `resolve_repo_hint` (`verify_resolve.py:86-100`) checks URL-like hints against `allowed_hosts` (case-insensitive host allowlist). The allowlist is `(host, *config.verify.allowed_clone_hosts)` (`verify.py:909`) — operator-controlled config. Non-allowlisted hosts resolve to `None`. Host extraction via `_hint_host` (`verify_resolve.py:49-60`) uses `urlparse().hostname` (not raw string matching), correctly handling userinfo (`git@`), ports, and subdomain boundaries. A URL like `https://github.com.evil.com/...` has hostname `github.com.evil.com`, which is NOT in the allowlist. **Effective.**

2. **Command/option injection (CWE-88)**: `clone.py:109` calls `_reject_option_like(effective_url, "clone URL")` which rejects URLs starting with `-`. The subprocess call uses list form (no `shell=True`) with `--` end-of-options separator before the URL (`clone.py:118-119`). **Effective.**

3. **Path traversal (CWE-22)**: `_sanitize_clone_subdir(hint)` (`verify.py:1036-1063`) replaces every non-`[A-Za-z0-9-_]` character (including `.`, `/`) with `_`, truncates to 80 chars, and falls back to a SHA-256 hash for empty/dot-only results. `_derive_repo_name` (`clone.py:44-53`) sanitizes the repo name from the URL path with `re.sub(r"[^A-Za-z0-9._-]", "_", last)`. The clone target is `base / _derive_repo_name(repo_url)` — can't escape `base`. **Effective.**

4. **Token leakage (CWE-441, noted but not INJ class)**: `inject_token` (`_url.py:80-126`) with `allowed_token_path_prefixes` scopes token attachment to operator-authorized paths. `authorized_token_path_prefixes` (`verify_resolve.py:103-122`) computes prefixes from alias URLs and `config.verify.token_path_prefixes`. Non-authorized paths receive no token. **Effective** (CWE-441, not INJ class but verified).

Gate 0: Cloning cross-repo references is the application's designed purpose — the developer references external repos in fix narratives. The attacker can only point at repos on allowlisted hosts (public repos on github.com or operator-configured GHE hosts). Gate 3: The attacker does not gain a new capability — cloning a public repo yields public data; the token is not leaked (path prefix guard); the agent does not exfiltrate cloned data back to the attacker.

---

### #32 — GitHub verify API responses (issue/comment/event JSON)

**NO-MATCH** — body fields already covered under #25/#26/#27; Link header URL is server-generated, not attacker-controlled.

The parsed JSON body fields from API responses (`FetchedIssue.body`, `IssueComment.body`, `IssueEvent.*`, `UserContentEdit.diff`) are the same data traced under inputs #25, #26, and #27. No additional INJ sinks are reached by these fields.

**Pagination Link header observation (defense-in-depth gap, not a CANDIDATE):**
The pagination code at `_github_verify.py:311,329,370-380` follows `Link: rel="next"` URLs extracted by `_next_link` (`_github_verify.py:384-395`) without validating that the next URL's host matches the original request host. The `httpx.AsyncClient` is created with `headers=_headers(token)` (`_github_verify.py:595-599`), which includes `Authorization: Bearer <token>` — sent to every host the client requests. If the Link header pointed to a different host, the token would be sent there.

However, the Link header is **server-generated by GitHub's API** (github.com or GHE), not attacker-controlled. The attacker can shape issue/comment/event *content* (in the response body) but cannot control response *headers* (including Link). Per Gate 2a, the input is not attacker-controlled, so this is not a CANDIDATE. It is noted as a defense-in-depth gap: adding a host re-validation check on pagination URLs would prevent token leakage in the event of a compromised or misconfigured GitHub server.

---

## Absent-Input Analysis

No Conditional Validation Bypass (CVB) findings in the INJ class group.

- **#20 (issue_urls)**: argparse `nargs="+"` rejects empty; programmatic empty list -> `_EXIT_BAD_ARGS` (`verify.py:157-163`). Fail-closed.
- **#21 (commit)**: When absent, clone defaults to HEAD via `shallow_clone`. No security check skipped.
- **#22 (scratch_dir)**: When absent, defaults to `config.verify.scratch_base_dir`. No security check skipped.
- **#23 (--no-post/--no-reopen)**: Default False (post/reopen enabled). Fail-secure — security-relevant actions happen by default.
- **#25-27 (issue body/comments/events)**: Cannot be "absent" in a security-gating sense — empty body/string is handled as empty data, not a skipped check.
- **#28-30 (markers)**: When a marker is absent, `extract_markers` raises `MarkerExtractionError` (`verify_extract.py:127-130`). Fail-closed.
- **#31 (cross-repo references)**: When absent, pre-flight returns early (`verify.py:888-890`). No security check skipped.
- **#32 (API responses)**: API failure raises `GitHubVerifyError`. Fail-closed.

---

## Summary

| Input | Disposition | Class | Sink |
|-------|-------------|-------|------|
| #20 | SAFE | — | local trust (Gate 2a) |
| #21 | SAFE | — | hex SHA regex + `--` separator |
| #22 | SAFE | — | local trust + resolve + containment |
| #23 | NO-MATCH | — | boolean flags, no INJ sink |
| #24 | SAFE | — | local trust (Gate 2a) |
| #25 | SAFE / DESIGN-INTENT | CWE-22 | path traversal guarded; archival comment is designed purpose |
| #26 | DESIGN-INTENT / CROSS-CLASS (LOG) | — | LLM feeding by design; log writing is LOG class |
| #27 | SAFE / CROSS-CLASS (LOG) | — | no new INJ sinks; event data logging is LOG class |
| #28 | NO-MATCH | — | not consumed by any INJ sink in partition scope |
| #29 | SAFE | — | `VULN-\d{3}` regex prevents all injection payloads |
| #30 | SAFE | CWE-22 | regex + forbidden tokens + containment check |
| #31 | SAFE | CWE-918/88/22 | host allowlist + `--` separator + path sanitization |
| #32 | NO-MATCH | — | body fields covered (#25-27); Link header not attacker-controlled |

**No CANDIDATE findings** in the INJ class group for partition SG-2.

All INJ class sinks (SQL, command, path traversal, SSRF/URL injection, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload) are either:
- Guarded by effective, context-matched sanitization (regex charset + forbidden tokens + `--` separator + host allowlist + path sanitization)
- Not reached by the traced inputs
- Local-trust inputs (Gate 2a)
- The application's designed purpose (Gate 0 / DESIGN-INTENT)

The codebase demonstrates strong defense-in-depth practices: regex constraints on markers, forbidden-token checks, `--` end-of-options separators in subprocess calls, host allowlists for SSRF prevention, path prefix scoping for token attachment, content neutralization for LLM prompt boundary protection, and containment checks for filesystem operations.
