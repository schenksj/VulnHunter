# Partition SG-4 — INJ trace results

Target: `/Users/schenksj/tmp/x/vulnhunter` (READ-ONLY static analysis)
Class group: SQL, command, path traversal, SSRF/URL injection, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload.

Scope note: this is a Python CLI agent. No SQL, no HTML rendering, no XML parsing, no LDAP, no file-upload receiver, no browser/navigation sink exists anywhere in the verify-mode file scope. Those sub-classes are therefore NO-MATCH by absence of sink, not by assumption.

---

## CANDIDATES

### [VULN-SG4-INJ-001] SSH/scp-form `repo_hint` bypasses the token path-prefix guard and clones any repo the operator's SSH key can reach
- **Input**: AP-20 (`repo_hint`, LLM output derived from attacker-authored issue comments) — `verify_refs.py:161,175-198`
- **Class**: CWE-918 (SSRF / attacker-steered outbound fetch), leading to CWE-200 private-source disclosure
- **Severity**: **High**
- **Location**: `vulnhunter-agent/agent/verify_resolve.py:63-99` (`resolve_repo_hint`) → `:124-158` (`clone_additional_repo`) → `vulnhunter-agent/agent/clone.py:56-166` (`shallow_clone`) → `_url.py:88-126` (`inject_token`)
- **Gate 0 (intended behavior?)**: Not design intent. `verify_resolve.py:100-121` (`authorized_token_path_prefixes`) and `_url.py:105-119` exist specifically to stop an attacker-chosen repo *path* on an allowed host from being fetched with operator credentials (comment: "confused-deputy guard, CWE-441"). A control that the attacker can sidestep by changing URL scheme is a defect in the control, not a feature.
- **Gate 1 (reachable?)**: Production path only. `verify.py:900-918` `_preflight_clone_requests` → `verify.py:989-1030` `_process_clone_request` → `clone_additional_repo`. Called unconditionally from `run_verify` (`verify.py:345-352`) on every `--mode=verify` run that has any issue comment. No dev/test guard.
- **Gate 2a (attacker-controlled?)**: Yes. Any GitHub user who can comment on the target issue (trust: **unauth**, threat-model row G2). Comment body → `_build_preflight_text` (`verify.py:922-948`) → Haiku extractor whose system prompt at `verify_refs.py:98-101` *explicitly instructs the model to flag* `git@<host>:<owner>/<repo>[.git]` and `ssh://...` → `requested_sources[].repo_hint` (`_coerce_sources`, `verify_refs.py:176-199`, which copies the hint verbatim with only `.strip()`).
- **Gate 2b (sanitization?)**: Read the source. Two guards exist and neither covers this:
  1. `resolve_repo_hint` (`verify_resolve.py:88-96`) allow-lists only the **host** (`allowed_hosts=(host, *config.verify.allowed_clone_hosts)`, `verify.py:908`). `host` is the target repo's own GitHub host, so `git@github.com:<any-org>/<any-repo>.git` passes. There is **no owner/path restriction at this layer**.
  2. `inject_token` (`_url.py:114-127`) is where the path allow-list (`_path_is_authorized`) lives — but it returns early at `_url.py:117-118`: `if parsed.scheme not in ("http", "https"): return repo_url`. An `ssh://` or scp-form (`git@host:path`) URL never reaches `_path_is_authorized`, so the CWE-441 path guard is a **no-op for SSH hints**.
  `_sanitize_clone_subdir` (`verify.py:1035-1063`) only sanitizes the local directory *name*; it does not touch the URL. `clone.py:_reject_option_like` only blocks leading `-`.
- **Gate 3 (new capability?)**: Yes, concretely. `git clone git@github.com:victimorg/private-repo.git` runs with the operator's ambient SSH agent / `~/.ssh` keys and `credential.helper` (deliberately left enabled — `clone.py:90-92`). The clone lands in `run_dir/additional_repos/...` and is handed to the verify skill as a **trusted root** (`verify.py:820-828` → `verify_runner.build_kickoff_prompt` `additional_repos:`; the schema at `verify_disposition.schema.json` calls these "the set of trusted roots"). The skill's `issue_comment` is then posted **verbatim and publicly** to the attacker's own issue (`verify.py:1122-1155` → `verify_post.post_disposition:105-152`). Net: an unauthenticated issue commenter causes private source the operator's key can read to be cloned and quotable into a public comment. The G2 baseline in the threat model grants only "open/edit/comment on an issue and read that repo's public reports."
- **Entry Point**: `python -m agent --mode=verify <issue-url>` (`__main__.py:1297`)
- **Data Flow**: attacker issue comment → `_github_verify.list_comments:280-320` → `verify.py:_build_preflight_text:948` → `verify_refs.extract_cross_repo_references:130-171` (Haiku) → `_coerce_sources:190` `repo_hint` → `verify.py:_process_clone_request:998-1001` → `verify_resolve.resolve_repo_hint:88-96` (host-only allow-list) → `clone_additional_repo:143-151` → `clone.shallow_clone:100-105` → `_url.inject_token:117-118` **early return, path guard skipped** → `clone.py:118-121` `subprocess.run([git, "clone", ..., "--", effective_url, target])`
- **Root Cause**: The confused-deputy path allow-list is implemented inside `inject_token`, which only handles HTTP(S). `resolve_repo_hint` authorizes by host alone, so any non-HTTP scheme on an allow-listed host is fetched with whatever ambient credential git finds, unrestricted by owner/repo.
- **Exploitability**: Practical. Single comment, no auth. Requires the operator host to hold an SSH key/credential-helper entry with access to the repo named. Two independent trigger strings are literally documented in the extractor's own system prompt.

### [VULN-SG4-INJ-002] `Link: rel="next"` response header is followed as an absolute URL with the operator's GitHub bearer token attached
- **Input**: AC-46 (`next_url`) — `_github_verify.py:311-312,329,370-371,380`
- **Class**: CWE-918 (SSRF) / CWE-522 (credential sent to unvalidated host)
- **Severity**: **Low** (requires control of, or a MITM on, the HTTP response from the host named in the issue URL)
- **Location**: `vulnhunter-agent/agent/_github_verify.py:373-385` (`_next_link`), consumed at `:311-312,329` and `:370-371,380`
- **Gate 0**: Not a proxy/forwarding feature; pagination is meant to stay on the API host.
- **Gate 1 (reachable?)**: Production. `list_comments` and `list_events` are both called unconditionally from `verify.py:_fetch_all_issues:578-587`.
- **Gate 2a (attacker-controlled?)**: Partially — the value originates from the HTTP response of the host derived from the issue URL. Not reachable by the G2 unauth commenter; reachable by anyone who controls that response (see VULN-SG4-INJ-003 for how that host is chosen).
- **Gate 2b (sanitization?)**: None. `_next_link` returns whatever sits between `<` and `>` in the header with no scheme, host, or prefix check, and the URL is passed straight to `client.request` (`_github_verify.py:213`). The client carries `Authorization: Bearer <scan_token>` as a **client-level default header** (`make_client:583-590` → `_headers:112-117`), so the token is attached to *any* absolute URL, cross-host included.
- **Gate 3 (new capability?)**: The operator's GitHub PAT (repo scope, used for clone + issue mutation) is transmitted to an arbitrary attacker-named endpoint in a single request.
- **Entry Point**: `--mode=verify`
- **Data Flow**: HTTP response header → `_github_verify._next_link:373-385` → `url` (`:329` / `:380`) → `_request_with_retry:206-213` → `client.request(method, url)` with client-default `Authorization` header
- **Root Cause**: Pagination follows a server-supplied absolute URL without pinning scheme+host to the originating API base, while auth is a client-level default rather than per-request.
- **Exploitability**: Chained; low on its own.

### [VULN-SG4-INJ-003] Verify mode derives the API host purely from the issue URL and never pins it to `config.github.host`
- **Input**: AC-15..AC-18 group / AP-56 (issue URL → host, owner, repo) — `verify.py:166,188-197`
- **Class**: CWE-918 (SSRF) / CWE-522 (credential exposure via unpinned host)
- **Severity**: **Low** (operator-supplied argument; requires the operator to be handed a hostile issue URL)
- **Location**: `vulnhunter-agent/agent/verify.py:188-197`
- **Gate 0**: GHE support is intentional, but the codebase already carries `config.github.host` as the pinned host for every other stage — verify simply never consults it. Not an intentional exemption.
- **Gate 1 (reachable?)**: Production; this is the only host-resolution path in `run_verify`.
- **Gate 2a (attacker-controlled?)**: **No** under the stated threat model — CLI arguments are operator-supplied (AC-1..AC-36 listed as "attacker does NOT control"). Recorded as a candidate because the resulting behavior (PAT sent as a bearer to an arbitrary host) is a capability, not merely a config choice, and because it is the precondition for VULN-SG4-INJ-002.
- **Gate 2b (sanitization?)**: `parse_issue_url` (`_github_verify.py:122-181`) validates the *shape* of the path only. `issue_host:184-190` returns `parsed.hostname` unchecked. `grep -n "config.github" verify*.py` returns zero hits — the configured host is never compared.
- **Gate 3 (new capability?)**: `scan_token` is sent as `Authorization: Bearer` to `https://<url-host>/api/v3/...` (`_github.api_base:31-38` → `make_client:583`), and the same token is injected as basic-auth into a clone URL for that host (`verify.py:305-315`, `github_host=host`). One malformed URL exfiltrates the operator's GitHub PAT.
- **Entry Point**: `--mode=verify <issue-url>`
- **Data Flow**: CLI positional → `verify.py:166` `parse_issue_url` → `:188-197` `issue_host` → `host` → `api_base(host)` in every `_github_verify` call, and `github_host=host` at `verify.py:312` / `:905`
- **Root Cause**: Missing host pin; verify trusts the URL's authority component instead of configuration.
- **Exploitability**: Requires social-engineering the operator's argv. Low.

### [VULN-SG4-INJ-004] Attacker-authored text is posted verbatim to GitHub under the agent's identity (`issue_comment` and the archival body)
- **Input**: AP-26 (`issue_comment`) and AP-45 (`original_body`) — `verify.py:1122-1123`; `verify_post.py:160-176`
- **Class**: CWE-79 sub-class "third-party markup injection" per phase2_class_inj.md; CWE-290 for the identity aspect
- **Severity**: **Medium**
- **Location**: `vulnhunter-agent/agent/verify_post.py:143-152` (verdict comment) and `:160-162` (`archival_body = _ARCHIVAL_HEADER + original_body`)
- **Gate 0**: Posting the verdict is design intent; posting *unbounded attacker-steered prose* under the bot identity is the residual the code itself flags — `verify_post.py:64-70` records this as accepted residual risk VULN-008/CWE-290.
- **Gate 1 (reachable?)**: Production. `_post_dispositions` (`verify.py:1092-1168`) is the normal terminal step; skipped only under `--no-post`.
- **Gate 2a (attacker-controlled?)**: Yes, two independent routes. (a) `original_body` is the oldest `userContentEdits[].diff` snapshot (`_body_reconstruct.reconstruct_original:78-92`) — fully attacker-authored, posted with only a fixed header prefix and **no** `_neutralize_markers` pass (contrast `verify_extract.py:57-70`, which does neutralize for `comments.md`). (b) `issue_comment` is LLM output whose only content constraint is `{"type":"string","minLength":1}` in `verify_disposition.schema.json` `$defs/disposition`, produced by a model reading the attacker's comments.
- **Gate 2b (sanitization?)**: None on the content. `_render_verdict_comment` (`verify_post.py:53-81`) prepends a banner; the attacker-derived body follows it unmodified and can visually override it (markdown headings, `<details>`, horizontal rules). A prefix banner is not a sanitizer for a markdown sink.
- **Gate 3 (new capability?)**: Yes. The threat model's G2 baseline explicitly excludes "causing the agent to post content under its own identity." The attacker gains bot-attributed, bot-signed content on a security issue — usable to fabricate a "FIXED, no action required" narrative for human readers and for downstream automation keying on bot comments.
- **Entry Point**: `--mode=verify`
- **Data Flow (a)**: issue edit → `_github_verify.list_user_content_edits:437-536` → `verify.py:556-562` → `_body_reconstruct.reconstruct_original:92` → `_FetchedRecord.original_body` → `verify.py:1157` → `verify_post.post_disposition:160-162` → `post_comment:539-560`
- **Data Flow (b)**: attacker comments → `comments.md` (`verify_extract.render_comments_file`) → skill session (`verify.py:826-840`) → `verify_disposition.json` `issue_comment` → `verify.py:1123` → `verify_post.py:143-152` → `post_comment`
- **Root Cause**: The neutralization applied on the *inbound* path (`_neutralize_markers`, `_neutralize_preflight_body`) has no counterpart on the *outbound* post path, and the disposition schema places no length or shape bound on `issue_comment`.
- **Exploitability**: Straightforward for (a) — edit your own issue once, then close it. (b) requires steering the model.

---

## SAFE

- **AP-49 `vulnhunt-results-dir`** — `verify_extract.py:77-95` constrains the value to `[A-Za-z0-9._-]+_VULNHUNT_RESULTS_[0-9A-Za-z._-]+` and `:133-143` rejects `..`, `/`, `\`. Verified against both downstream sinks: (1) `issues_remote_report.download_named_report:250-253` uses it as an `rglob()` pattern — the character class admits no glob metacharacter (`*?[]`), and `p.name == results_dir_name` re-checks exactly; (2) `verify_resolve.stage_report:249` `destination_dir / results_dir_name` and `verify.py:776-782` `_make_run_id` → `_contained_run_dir:751-762`, which additionally `resolve()`s and asserts `is_relative_to(scratch_root)`. Path traversal blocked at source and at both sinks.
- **AC-15 `--commit`** — `clone.py:200-208` `_COMMIT_SHA_RE = ^[0-9a-f]{7,40}$` rejects everything before it reaches the `git fetch` / `git checkout` argv; `_reject_option_like` additionally blocks CWE-88 option injection. All three `subprocess.run` calls in `clone.py` use list-form argv with no shell and a `--` end-of-options separator.
- **AC-16 `--scratch-dir`** — operator-supplied; `verify.py:298` `expanduser().resolve()` then `_contained_run_dir` containment assert. No injection sink.
- **AC-17 `--no-post`, AC-18 `--no-reopen`** — booleans; argparse type-constrained. Note both *reduce* action (fail-closed), so no absent-input bypass.
- **AP-19/21/22 `requested_sources[]`, `claim_excerpt`, `reason`** — `_coerce_sources` (`verify_refs.py:176-199`) coerces to `str` and truncates the excerpt to 200 chars; neither field reaches any sink (they are dropped after `_process_clone_request` logs them at `verify.py:896-902`). `reason` is never used.
- **AP-20 alias branch of `repo_hint`** — `resolve_repo_hint:97` is an exact-key lookup into operator-authored `config.verify.repo_aliases`; no interpolation, no inference. Only the URL branch is vulnerable (VULN-SG4-INJ-001).
- **`_sanitize_clone_subdir`** (`verify.py:1035-1063`) — verified: replaces every non-`[A-Za-z0-9-_]` char (including `.`) with `_`, truncates to 80, and falls back to a SHA-256 prefix when the result is dot/underscore-only. `..`/`../../etc` cannot survive. No path traversal into `additional_repos_dir`.
- **AP-23..AP-25, AP-27 (`payload`, `finding_id`, `verdict`, `rationale`)** — Draft-2020-12 validated at `verify_runner.py:181-234` before any use. `finding_id` is `^VULN-\d{3}$`, `verdict` is a 5-value enum, and `_post_dispositions:1109` only dispatches on `by_finding` keys derived from the extracted markers. No sink for these in my class group.
- **AP-43/44/46 (issue `body`, `editedAt`, `editor`)** — `body`/reconstructed body reaches only `extract_markers` (regex) and the archival post already covered by VULN-SG4-INJ-004. `editedAt` is only a sort key (`_body_reconstruct.py:82`). `editor` is logged only (`verify.py:545-554`).
- **AP-47/48 (`vulnfix-key`, `vulnhunt-finding-id`)** — regex-pinned to `[0-9a-f]{16}` and `VULN-\d{3}`. `vulnfix-key` is extracted but never reaches a sink at all.
- **AC-50 (new-comment `html_url`)** — `_github_verify.post_comment:559` returns it; it lands in `PostResult.verdict_comment_url` and is only printed (`verify.py:1197`). Exits the codebase.
- **AP-50..AP-55 (comment `body`/`author`/`created_at`, event `event`/`created_at`, issue `state`/`closed_at`)** — traced to `verify_extract.build_narrative:181-231` and `render_comments_file`, which wrap them in fixed BEGIN/END markers and apply `_neutralize_markers` (verified: `str.replace("vulnhunt-fix-verify", ...)`) to both body and author; and to `_build_preflight_text`, which applies `_neutralize_preflight_body`. Both land in a local markdown file consumed by an LLM — a prompt-injection surface, not an INJ-class sink. Timestamps go only to `datetime.fromisoformat` inside a `try/except ValueError`. `state`/`closed_at` are compared, never interpolated.
- **AP-56 (issue URL → owner/repo/number)** — `parse_issue_url:158-181` forces `number` through `int()` with a `> 0` check. `owner`/`repo` are interpolated into `api_base(host)`-rooted REST paths and into `f"https://{host}/{owner}/{repo}.git"` (`verify.py:643-646`) — but they come from the operator's own argv, and the clone argv is list-form with `--`. Path-segment injection here would only re-target the operator's own request. Host pinning is the residual, filed as VULN-SG4-INJ-003.

## CROSS-CLASS

- CROSS-CLASS (AC-49, `_github_verify.py:233`, suspected class: **LOG**) — `resp.text[:500]!r` from an unauthenticated GitHub response is embedded in a `GitHubVerifyError` message that is logged/printed (`verify.py:200-205`). `redact()` is *not* applied on this path (contrast `issues_remote_report._run:70-76`, which does redact). CWE-117/CWE-532.
- CROSS-CLASS (AC-47, `verify.py:545-554`, suspected class: **LOG**) — attacker-authored `edit.diff[:200]` and `editor` are logged verbatim with no CRLF stripping and no `redact()`; the code comment at `:530-535` explicitly justifies this as "going to a log file, not to a model." CWE-117.
- CROSS-CLASS (AC-48, `_github_verify.py:483-486`, suspected class: **LOG**) — `data['errors']!r` and, at `:490-494`, the entire `data!r` GraphQL response are interpolated into exception text. Unbounded attacker-influenceable content into the log/exception stream.
- CROSS-CLASS (AP-47/AP-49 authenticity, `verify_resolve.py:203-246`, suspected class: **NAV**) — CWE-345. The `vulnhunt-results-dir` / `vulnfix-key` / `vulnhunt-finding-id` markers are consumed with **no authenticity binding to the finding under review**, so anyone who can open an issue can point verify at any published report for that repo and steer the verdict. The docstring at `:229-245` records this as accepted risk VULN-005/VULN-006. Traversal is blocked (see SAFE above); the *authorization* gap is not an INJ finding.
- CROSS-CLASS (AC-43/AC-44/AC-45, `verify.py:490-520`, suspected class: **NAV**) — CWE-306/CWE-862. `_fetch_all_issues` gates only on `issue.state == "closed"`; there is no check that the issue was authored by the /vulnhunt bot, that the closer is a collaborator, or that the comment authors are trusted. `verify_resolve.py:231-241` names this explicitly as out-of-process responsibility.

## NO-MATCH

- **SQL injection** — no database client, ORM, or SQL string anywhere in the verify file scope or the shared catalog. Zero sinks.
- **XXE / XML** — no XML parser is imported (`lxml`, `xml.etree`, `xml.sax`, `DocumentBuilderFactory`) anywhere in scope.
- **LDAP** — no `ldap`, `javax.naming`, or directory client in scope.
- **XSS (browser DOM) / open redirect / navigation sinks** — no HTML rendering, no template engine `render`, no `Location` header construction, no `window.location`/`sendRedirect`. The only markdown-output surface is the GitHub comment, filed as VULN-SG4-INJ-004.
- **Code eval / SSTI** — no `eval`, `exec`, `compile`, `Function()`, or template-string compilation on user input in scope. Prompts are built with static f-strings over path objects (`verify_runner.build_kickoff_prompt:158-192`).
- **File upload** — no multipart receiver.
- **API query language** — the only structured query is the GraphQL call at `_github_verify.py:406-434`, which uses a **static query document with typed `$owner`/`$name`/`$number` variables** (`:466-473`). Parameterized; no string interpolation into the query. SAFE.
- **Command injection** — every `subprocess.run` in scope (`clone.py:118,148,224,250,275`; `issues_remote_report.py:68-70`) is list-form with `shell=False` (default) and an explicit `env` copy. No `shell=True`, no `sh -c`, no `os.system`, no `shlex`-free string command anywhere in the verify file scope.

## Absent-input analysis (mandatory pass)

Re-checked every input that gates a security-critical block for fail-open behavior:

- **No `vulnhunt-results-dir` marker** → `extract_markers:133-138` raises `MarkerExtractionError`; `verify.py:204-206` returns `_EXIT_INFRA_FAILURE`. **Fails closed.**
- **No edit history (`edits == []`)** → `body_tampered = False` (`verify.py:526`), `original_body = issue.body` (`:574`), markers extracted from the *current* body. This is the intended path, but note it means an attacker who creates the issue fresh (never edits) faces no reconstruction at all — no security check is skipped, the same marker validation runs. Not a CVB.
- **Issue not closed** → skipped with a warning (`verify.py:508-518`); if *all* are open, `GitHubVerifyError` → exit 1. **Fails closed.**
- **`allowed_clone_hosts` absent from config** → defaults to `()` (`config.py:277`), so `allowed_hosts` narrows to just `(host,)`. **Fails closed** (more restrictive), and this is the default-deploy case — which is why VULN-SG4-INJ-001 matters: `host` alone is enough.
- **`token_path_prefixes` / `repo_aliases` absent** → `authorized_token_path_prefixes` returns `()`, and `_url.py:120-123` then denies *all* token attachment (empty iterable ≠ `None`). **Fails closed.** Correctly distinguishes `None` from `()`.
- **`repo_hint` absent / pre-flight LLM fails** → `extract_cross_repo_references:163-171` returns `[]` on any `LLMError`; no clone. **Fails closed.**
- **`Link` header absent** → `_next_link` returns `None`, loop terminates. **Fails closed.**
- **`--no-post` / `--no-reopen` absent** → default `False`, i.e. posting and reopening are enabled. These flags only *suppress* action, so omission cannot bypass a check.
- **`issue_comment` empty** → `post_disposition:136-140` raises `ValueError` and refuses to post. **Fails closed.**
- **`verify_disposition.json` absent or schema-invalid** → `OutputKind.EMPTY` / `SCHEMA_INVALID` (`verify_runner.py:156-234`); the orchestrator performs **no** GitHub mutation. **Fails closed.**

No Conditional Validation Bypass found in this partition.

## Completeness

All 35 assigned inputs have a disposition: AC-15..AC-18 (SAFE), AC-43..AC-45 (CROSS-CLASS NAV), AC-46 (CANDIDATE 002), AC-47/AC-48 (CROSS-CLASS LOG), AC-49 (CROSS-CLASS LOG), AC-50 (SAFE), AP-19/21/22 (SAFE), AP-20 (CANDIDATE 001 + SAFE alias branch), AP-23..AP-25/AP-27 (SAFE), AP-26 (CANDIDATE 004), AP-43/44/46 (SAFE), AP-45 (CANDIDATE 004), AP-47/48 (SAFE), AP-49 (SAFE + CROSS-CLASS NAV for authenticity), AP-50..AP-55 (SAFE), AP-56 (SAFE + CANDIDATE 003 for the host pin).
