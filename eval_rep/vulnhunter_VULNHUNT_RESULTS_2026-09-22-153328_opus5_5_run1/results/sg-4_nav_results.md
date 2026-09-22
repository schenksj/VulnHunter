# SG-4 (Verify mode) — NAV trace results

Partition: SG-4, `python -m agent --mode=verify`. Class group: NAV (CSRF, IDOR, auth bypass, CVB, identity spoofing, confused deputy, security-signal spoofing, mass assignment, parameter pollution).
Mode: read-only (no code executed). All paths are relative to `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/`.

## Disposition table

| Input | Disposition | Detail |
|---|---|---|
| #10 issue URLs (host/owner/repo/number) | CANDIDATE (NAV-SG4-005, G9/AB2) + CROSS-CLASS | Host is taken from the operator-supplied issue URL (verify.py:188-194) and gets `scan_token` as a Bearer header (_github_verify.py:108-113, make_client) and in the clone URL (verify.py:306-314, 647). Nothing checks it against `config.github.host`. CROSS-CLASS(INJ, SSRF CWE-918), sink _github_verify.py:230 get_issue / clone.py:118. Owner/repo segments are not normalized (for example `%2F`): CROSS-CLASS(INJ) _github_verify.py:230,285. |
| #11 `--commit` | SAFE | Hex-only regex clone.py:29. The operator supplies it. No authz decision depends on it. |
| #12 `--scratch-dir` | NO-MATCH | Filesystem path only. Containment check at verify.py:751-764. No NAV sink. |
| #13 `--no-post` / `--no-reopen` | SAFE | Operator flags that only suppress mutations (verify.py:1120, verify_post.py:192). Absent input means the default behavior (post and reopen), which is intended. They do not gate a security check. |
| #36 issue body / state | SAFE (state) / see #38 (body) | `state` comes from the GitHub API response and the attacker cannot forge it (verify.py:507). The body flows into the marker extraction in #38 and into the archival comment in NAV-SG4-003. |
| #37 edit history (`userContentEdits`) | CANDIDATE (NAV-SG4-004) | Tamper detection fails open when the edit history is truncated (first:100 / 5 MB budget). |
| #38 issue markers (vulnfix_key, finding_id, results_dir) | DESIGN-INTENT (documented accepted risk) | verify_resolve.py:208-227 explicitly accepts that markers carry no authenticity binding (VULN-005/006). Report selection stays scoped to the `/{owner}/{repo}` of the operator-supplied issue URL. The path is regex-validated at verify_extract.py:85-92,135-141 (G6 OK). Duplicate `finding_id` across issues collapses in `by_finding` (verify.py:1104), so only the last record is posted to. Noted, not raised. |
| #39 comments (body, author) | CANDIDATE (NAV-SG4-002) + CROSS-CLASS | Any commenter is treated as the "developer" fix narrative, and no check binds the author to the repo (`author_association` is ignored at _github_verify.py:300-307). CROSS-CLASS(INJ, prompt injection into the verify agent) sink verify_runner.py:266-279. |
| #40 events (close timestamps) | SAFE | Used only as a narrative filter (verify_extract.py:181-192). It is not an authz or authenticity control. Over-inclusion when timestamps are missing is documented. |
| #41 preflight LLM-extracted repo_hint | CANDIDATE (via #42, NAV-SG4-001 / NAV-SG4-006) + CROSS-CLASS | CROSS-CLASS(INJ, LLM prompt injection) _llm.py:270-280. Unresolved hints are rendered outside the UNTRUSTED fence in comments.md (verify_extract.py:300-305) with backticks not escaped: CROSS-CLASS(INJ). |
| #42 repo hint → additional clone | CANDIDATE (NAV-SG4-001, NAV-SG4-006) | Two gaps in the confused-deputy guard: token path-prefix matching accepts `..` and any repo under an alias owner, and ambient git credentials apply when no token is injected. |
| #43 additional repo content | CROSS-CLASS | Untrusted repo content goes to the verify agent (verify_runner.py:266-279, `setting_sources` includes project). Suspected INJ (D1/AB1). Disclosure consequence covered under NAV-SG4-001. |
| #44 target repo content | CROSS-CLASS | Same sink as #43: verify_runner.py:278, INJ. |
| #45 disposition JSON (finding_id/verdict/issue_comment/rationale) | SAFE (finding_id routing) / CROSS-CLASS | `finding_id` must match the requested set exactly (verify.py:1069-1083) and is routed only to the records supplied by the operator (verify.py:1104-1117), so there is no IDOR onto other issues. The verdict can be steered through #39, #43 and #44 and ends up as RESOLVED/REOPENED in the audit stream (verify.py:689-725). That is CROSS-CLASS(LOG, audit trail manipulation). The banner attribution already exists (verify_post.py:55-80, VULN-008 residual). |
| AB2 | = NAV-SG4-005 | |
| G2 host allowlist | CANDIDATE via NAV-SG4-001/006 | The host check itself is OK (verify_resolve.py:86-100). The issue host is always in the allowlist (verify.py:909), so same-host repos are always cloneable. The token and credential scoping below is what fails. |
| G6 results-dir marker | SAFE | Anchored regex plus a forbidden-token check (verify_extract.py:85-92,135-141). |
| G9 | = NAV-SG4-005 | |

**CSRF / mass assignment / parameter pollution:** Not applicable. There is no inbound HTTP listener and no request-body DTO; the CLI takes argv only. The Request Body Gate is N/A: the only structured "body" is the disposition JSON (#45), which is not bound to a persistence model.
**Authorization helper coverage audit:** No inbound handlers, so there are no sibling-handler authz gaps. For outbound mutations (post_comment, reopen_issue), every caller goes through `_post_dispositions`, which is scoped to operator-supplied refs. OK.
**Absent-input analysis:** The edit history (#37) fails open when truncated (NAV-SG4-004). Missing close timestamps mean all comments are included, which is documented and not a security gate. When `token_path_prefixes` or `repo_aliases` are absent, the default is an empty tuple, which denies token injection (fail closed). The ambient credential helper still applies (NAV-SG4-006).

---

## Candidates

#### [NAV-SG4-001] Token path-prefix guard for additional-repo clones bypassable via `..` path segments (and owner-wide scope)
- **Input**: #42 repo_hint (from #39 comments via #41 LLM preflight)
- **Class**: CWE-441 Confused Deputy / CWE-639 (authorization scope selection)
- **Severity**: Medium (High impact, a cross-boundary private repo read, but it needs an LLM-steered exfil step)
- **Location**: _url.py:51-76 (`_normalize_repo_path` / `_path_is_authorized`); verify_resolve.py:103-122; verify.py:909-912
- **Gate 0**: Not intended. The guard is explicitly meant to stop attacker-chosen owners from getting the operator token (_url.py:92-101, verify_resolve.py:136-141).
- **Gate 1**: Reachable. `_preflight_clone_requests` (verify.py:329-338) → `_process_clone_request` → `clone_additional_repo` → `shallow_clone` → `inject_token`. Production path.
- **Gate 2a**: A GitHub user comments on the target issue with `https://<issue-host>/<alias-owner>/../<victim-owner>/<private-repo>.git`. The Haiku preflight extracts it as a repo_hint (verify_refs.py:109-199). The host passes the allowlist because the issue host is always allowed (verify.py:909).
- **Gate 2b**: `_normalize_repo_path` only strips slashes and `.git`. It does not resolve dot-segments or percent-encoding. `"alias-owner/../victim/repo".startswith("alias-owner/")` is True, so the token is injected. git's curl transport removes dot-segments by default, so the request goes to `/victim/repo.git` with operator credentials. Even without `..`, every repo under an alias *owner* (verify_resolve.py:119, owner segment only) gets the token. The commenter can name any private repo in that org, not just the aliased one.
- **Gate 3**: The attacker (any commenter, usually without read access to those repos) gets the operator scan_token to clone private repos into the verify agent's workspace. The verify agent (Read/Grep/Agent) reads additional_repos. Its `issue_comment` is posted verbatim to the attacker-visible issue (verify_post.py:151-160). With prompt injection in the same comment, the private code can be quoted back to the attacker.
- **Entry Point**: `--mode=verify` pre-flight
- **Data Flow**: comment body (_github_verify.py:300-307) → `_build_preflight_text` (verify.py:931-952) → `extract_cross_repo_references` (verify_refs.py) → `resolve_repo_hint` (verify_resolve.py:86-92 returns the URL as-is) → `clone_additional_repo` (verify_resolve.py:143-150) → `shallow_clone` (clone.py:98-103) → `inject_token` path check (_url.py:118-122) → `git clone` (clone.py:118-121)
- **Root Cause**: Path authorization is a string-prefix check on an unnormalized URL path, and it is scoped at owner granularity.
- **Exploitability**: The token-injection step is deterministic. The disclosure step needs the verify LLM to echo the content (the attacker controls the steering comment).

#### [NAV-SG4-006] Ambient git credential helper / SSH agent defeats the "no token for unauthorized paths" guard
- **Input**: #42 repo_hint (same flow as above)
- **Class**: CWE-441 Confused Deputy
- **Severity**: Medium
- **Location**: clone.py:91-96 (env copies `os.environ`, and `credential.helper`/`GIT_ASKPASS` are deliberately kept); verify_resolve.py:46 (`git@`/`ssh://` shapes allowed)
- **Gate 0**: Not intended. `inject_token` says an empty prefix list "denies all token attachment" (_url.py:98-99), but git then falls back to the host's configured credential helper (gh, osxkeychain) or the SSH agent for `git@host:` / `ssh://` hints.
- **Gate 1**: Same production path as NAV-SG4-001.
- **Gate 2a**: The commenter supplies `https://<allowed-host>/<any-owner>/<private>` or `git@<allowed-host>:<any-owner>/<private>.git`.
- **Gate 2b**: The path-prefix scoping covers only the injected token. There is no `-c credential.helper=` / `GIT_ASKPASS` / `GIT_SSH_COMMAND` isolation for additional-repo clones.
- **Gate 3**: The clone authenticates with the operator's ambient identity on any repo on an allowed host. Disclosure is the same as NAV-SG4-001.
- **Data Flow**: resolve_repo_hint (verify_resolve.py:86-92) → shallow_clone env (clone.py:94-96) → git clone (clone.py:118-121) uses the credential helper or SSH agent.
- **Root Cause**: Token scoping controls only the explicit URL credential. Ambient credentials are inherited.
- **Exploitability**: It depends on the deployment. It applies on hosts where git has a credential helper or SSH key for the GitHub host, which is common on operator workstations. Needs a separate fix from 001.

#### [NAV-SG4-002] Verify narrative trusts any commenter as "the developer": no author authority binding
- **Input**: #39 GitHub comments (body, author)
- **Class**: CWE-290 Identity/authority spoofing (CWE-863)
- **Severity**: Medium
- **Location**: _github_verify.py:300-307 (drops `author_association`); verify_extract.py:207-237 (build_narrative includes every post-close commenter); verify_extract.py:260-268 (framed as "the closure narrative from each GitHub issue… fix story")
- **Gate 0**: The design intends to use the *developer's* closure narrative. Accepting arbitrary third parties as that developer is not intended. The accepted-risk note at verify_resolve.py:208-227 covers issue markers, not comment authorship.
- **Gate 1**: Reachable on every verify run (verify.py:336-339 → write_comments_file).
- **Gate 2a**: On public repos any GitHub account can comment on a closed issue. The GitHub API authenticates the agent, not the comment author.
- **Gate 2b**: Content is fenced as UNTRUSTED and marker-neutralized, but nothing distinguishes OWNER/MEMBER/COLLABORATOR from NONE. The preflight (verify.py:941-950) also clones repos named by any commenter.
- **Gate 3**: An outsider can supply the claims (R0-R7) the verifier evaluates, steering FIXED (the issue stays closed and the audit shows RESOLVED) or triggering clones (NAV-SG4-001/006) on another party's issue.
- **Data Flow**: GET comments (_github_verify.py:285-307) → build_narrative (verify_extract.py:207-237) → comments.md (verify.py:806-810) → verify skill → disposition → post/reopen (verify_post.py) plus audit RESOLVED (verify.py:689-725)
- **Root Cause**: No filter on `author_association` or collaborator permission for narrative and preflight comments.

#### [NAV-SG4-003] Archival comment attributes attacker-controlled body text to `/vulnhunt` under the bot identity
- **Input**: #36/#37 issue body and edit snapshots
- **Class**: CWE-290 Identity spoofing (attestation)
- **Severity**: Low
- **Location**: verify_post.py:44-52 (`_ARCHIVAL_HEADER`: "The issue body has been edited since `/vulnhunt` originally posted…"), verify_post.py:167-169
- **Gate 0**: Not intended. It relies on the bot having authored the issue, and that is never checked. The issue author (`user.login`) is not fetched (_github_verify.py:240-252).
- **Gate 1**: Reachable whenever `body_tampered` is true (verify.py:517).
- **Gate 2a**: Anyone who opens an issue with the three markers, edits it, and closes it controls the oldest snapshot. So does an editor in NAV-SG4-004.
- **Gate 2b**: No check on issue authorship. The body is posted verbatim, with no escaping of `@mentions` or links.
- **Gate 3**: The bot posts attacker text under its own identity and frames it as the original /vulnhunt finding. That lends scanner authority to forged content. It requires the operator or queue to feed the URL (the markers accepted risk bounds this, so Low).
- **Data Flow**: GraphQL edits (_github_verify.py:439-543) → reconstruct_original (_body_reconstruct.py:57-92) → record.original_body (verify.py:543-552) → post_disposition archival (verify_post.py:167-169) → post_comment (_github_verify.py:546-566)

#### [NAV-SG4-004] Body-tamper detection fails open when edit history exceeds the node or byte budget
- **Input**: #37 userContentEdits
- **Class**: CWE-345 / Conditional validation bypass
- **Severity**: Low
- **Location**: _github_verify.py:410,426 (`userContentEdits(first: 100)`, no pagination); _github_verify.py:523-531 (`break` on cumulative budget); _body_reconstruct.py:79-81 (picks the oldest of the *retrieved* edits)
- **Gate 0**: The tamper reconstruction is a security control meant to recover the creation-time markers. Truncation silently substitutes a later snapshot.
- **Gate 1**: Reachable (verify.py:509-541).
- **Gate 2a**: A user with edit rights on the issue (the issue author, or a triage/write developer who wants to suppress a finding) controls the edit count and size.
- **Gate 2b**: No `pageInfo`/`totalCount` check. When `first:100` or the 5 MB budget truncates the list and GitHub returns edits newest-first, the "oldest" retrieved snapshot is attacker-authored. Its markers (results_dir/finding_id) are then trusted, and the code does not fail closed. The ordering assumption needs confirmation in Phase 2b. If the order is oldest-first, this is SAFE.
- **Gate 3**: The attacker defeats the tamper-reconstruction guarantee and points verify at a chosen report or finding. Bounded by the documented markers accepted risk, so Low.
- **Data Flow**: list_user_content_edits (_github_verify.py:439-543) → reconstruct_original (_body_reconstruct.py) → extract_markers (verify_extract.py:109-149) → stage_report / fixed_ids (verify.py:316-340)

#### [NAV-SG4-005] Verify sends scan_token to whatever host the issue URL names (AB2/G9)
- **Input**: #10 issue URL host
- **Class**: CWE-522 (credential to an unverified host) / CWE-441. Also CROSS-CLASS INJ (SSRF CWE-918).
- **Severity**: Low (the operator or orchestrator supplies the input; higher if the issue URLs come from an automated queue that others can feed)
- **Location**: verify.py:188-194 (host from the URL), verify.py:196-198 (client with Bearer scan_token), verify.py:306-314/647 (clone with the token for the same host); `config.github.host` is never compared
- **Gate 0**: Not intended. The scan token is configured for `config.github.host`.
- **Gate 1**: Reachable on every verify run.
- **Gate 2a**: Whoever supplies the issue URLs. `http://` is accepted by parse_issue_url (_github_verify.py:147), but api_base forces https (_github.py:24-32).
- **Gate 2b**: The only check is that all URLs share one host (verify.py:188-193). There is no allowlist against the configured host.
- **Gate 3**: A queue feeder can get the operator's GitHub token sent to a host they control (Bearer header on GET /api/v3/repos/..., and basic-auth on git clone through inject_token with expected_host=that host).
- **Data Flow**: argv → ghv.issue_host (_github_verify.py:195-201) → make_client(scan_token) → get_issue at `https://<host>/api/v3/...` (_github_verify.py:227-235); _target_repo_url → shallow_clone(github_host=host) → inject_token (_url.py:113-126)

## CROSS-CLASS summary
- CROSS-CLASS (#10, _github_verify.py:230 / clone.py:118, INJ: SSRF, owner/repo path-segment injection)
- CROSS-CLASS (#39/#41, _llm.py:270-280 and verify_runner.py:266-279, INJ: prompt injection)
- CROSS-CLASS (#41, verify_extract.py:300-305 ignored_hints rendered outside the UNTRUSTED fence, INJ)
- CROSS-CLASS (#43/#44, verify_runner.py:278 setting_sources project/local, INJ: D1/AB1)
- CROSS-CLASS (#45, verify.py:689-725 steerable verdict → audit RESOLVED, LOG: audit manipulation)
