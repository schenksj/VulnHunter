# SG-2 — LOG class-group trace results

**Partition:** SG-2 (agent verify flow, EP-2 `agent --mode=verify <issue-url>…`)
**Class group:** LOG — race conditions, cache/state isolation, credential scope, resource
exhaustion, prototype pollution, crypto, integer overflow
**Mode:** read-only static analysis (Grep/Glob/Read), commit `8c2e20a`
**Scope traced:** `agent/verify.py`, `verify_extract.py`, `verify_refs.py`, `verify_resolve.py`,
`verify_runner.py`, `verify_post.py`, `_github_verify.py`, `_body_reconstruct.py`, `clone.py`,
`issues_remote_report.py`, `_url.py`, `_github.py` + shared nodes `config.py`, `token_client.py`,
`auth.py`, `_llm.py`, `_transient.py`, `repo_properties.py`

---

## Summary of dispositions

| # | Source | Disposition |
|---|---|---|
| 2 | CLI positional issue URLs | NO-MATCH (LOG); host selects API base → contributes to VULN-SG2-LOG-002 |
| 7 | `--scratch-dir` | NO-MATCH (LOG) — path sink, `_contained_run_dir` guard at `verify.py:751-764` |
| 8 | `--commit` | SAFE — hex-SHA regex `clone.py:28,205-208` before any argv |
| 9 | `--audit-*-path` | NO-MATCH (LOG) |
| 10 | `--repo-property NAME=VALUE` | SAFE — bounded dict, values stringified, no LOG sink |
| 11 | `VULNHUNT_AGENT_CONFIG` | NO-MATCH (LOG) |
| 12 | `VULNHUNT_<SECTION>_<KEY>` | DESIGN-INTENT — operator-privilege config surface (AP-C == running the binary) |
| 13 | `ANTHROPIC_API_KEY` | SAFE — held in `ApiKeyTokenManager`, masked before any log (`__main__.py:655-663`) |
| 14 | Config TOML | DESIGN-INTENT (trust P) |
| 15 | `os.environ.copy()` → git env | **CANDIDATE** → VULN-SG2-LOG-005 |
| 16 | Broker token file | SAFE at parse (`token_client.py:105-112`); `expires_at` never consumed → see VULN-SG2-LOG-001 |
| 22 | Repo-properties API response | SAFE — allow-list `property_map`, `_stringify` (`repo_properties.py:203-235`) |
| 24 | Remote git tree listing | SAFE — exact basename match, >1 match is a hard error, README.md required (`issues_remote_report.py:245-270`) |
| 25 | `FetchedIssue` fields | CANDIDATE (contributor) → VULN-SG2-LOG-004 |
| 26 | `IssueComment.body` | **CANDIDATE** → VULN-SG2-LOG-003; also CROSS-CLASS |
| 27 | `IssueEvent` fields | SAFE — only used for ISO timestamp comparison; `_parse_iso` returns None on malformed input (`verify_extract.py:166-178`) |
| 28 | `UserContentEdit` nodes | **CANDIDATE** → VULN-SG2-LOG-004 |
| 29 | `Link: rel="next"` header | **CANDIDATE** → VULN-SG2-LOG-002; CROSS-CLASS (NAV, CWE-918) |
| 30 | Reconstructed "original body" | **CANDIDATE** → VULN-SG2-LOG-004; CROSS-CLASS (INJ, `verify_post.py:168`) |
| 31 | Issue markers | SAFE for LOG — `_RE_RESULTS_DIR` + `_RESULTS_DIR_FORBIDDEN` + `_contained_run_dir`; CROSS-CLASS (NAV) for the authenticity gap documented at `verify_resolve.py:218-232` |
| 32 | LLM `repo_hint` | **CANDIDATE** → VULN-SG2-LOG-005 |
| 33 | `verify_disposition.json` | NO-MATCH (LOG) — JSON-schema validated (`verify_runner.py:182-234`); CROSS-CLASS (INJ) |
| 34 | Disposition entry fields | NO-MATCH (LOG); CROSS-CLASS (INJ, `verify_post.py:80`) |
| 40 | Config repo aliases | DESIGN-INTENT — operator-authored config, trusted by design (`verify_resolve.py:78-84`) |

Cross-cutting **SAFE** results for this class group:
- **Crypto:** no weak primitives anywhere in scope. Only `hashlib.sha256` (`verify.py:1061`, non-security dir naming). No MD5/SHA1/DES/RC4, no `random` for secrets.
- **TLS:** `resolve_verify` (`auth.py:53-58`) returns a CA-bundle path or `True` — there is **no** code path that yields `verify=False`. Grep for `verify=False|CERT_NONE|check_hostname|insecure` across `agent/` returns zero hits. CWE-295 not present.
- **Prototype pollution:** N/A (Python).
- **Integer overflow:** no arithmetic on attacker-controlled values used for allocation, indices, or loop bounds. `int(number)` in `parse_issue_url` is bounded by `n <= 0` rejection (`_github_verify.py:179`).
- **Deserialization:** only `json.loads` / `tomllib.load`; no pickle/yaml.load.
- **Log injection (CWE-117):** attacker-controlled diffs/bodies are logged with `%r` (`verify.py:540-572`), which escapes newlines. SAFE.
- **Race conditions:** the verify orchestrator is a single-shot sequential CLI process. `_fetch_all_issues` is explicitly sequential (`verify.py:500-506`); there is no shared mutable store, no check-then-act across concurrent requests, and no fire-and-forget async security operation. `stage_report`'s `rmtree`→`copytree` (`verify_resolve.py:249-252`) and `shallow_clone`'s `target.exists()`→reuse (`clone.py:83-88`) are local TOCTOU windows inside a per-run scratch dir the process owns; no attacker-reachable concurrent writer exists. SAFE.

---

## Candidates

### [VULN-SG2-LOG-001] Verify path pins the broker GitHub token for the whole run, bypassing `BrokerTokenAuth`
- **Input**: #16 (broker token file) / #2 (entry point)
- **Class**: CWE-613 (Insufficient Credential Expiration) — cache/state isolation, revocation window
- **Severity**: Low
- **Location**: `vulnhunter-agent/agent/verify.py:174,197`; `vulnhunter-agent/agent/_github_verify.py:591-599`
- **Gate 0 (intended behavior?)**: No. `token_client.py:23-33` states the opposite contract explicitly:
  "Callers should use `BrokerTokenAuth` … rather than capturing `get_github_token`'s return into a
  long-lived `headers` dict… There is intentionally NO in-agent cache — the broker is the cache."
  This is a violated invariant, not a design decision.
- **Gate 1 (reachable?)**: Yes — `run_verify` is the `--mode=verify` entry point (`__main__.py:1135`).
  Grep shows **every other** GitHub caller uses `BrokerTokenAuth`: `issues.py:301,657,698,940`,
  `issues_fetch.py:89`, `repo_properties.py:141`, `publish.py:88`. `verify.py` is the sole outlier.
- **Gate 2a (attacker-controlled?)**: No — the token is operator/broker-owned. The *lifetime* is the defect.
- **Gate 2b (sanitization?)**: N/A. `make_client(token, ...)` bakes `Authorization: Bearer <token>` into
  the `httpx.AsyncClient` header dict at construction; it is never re-resolved for the life of the
  `async with` block, which spans the entire verify run including the multi-minute skill session
  (`verify.py:197-477`). The broker refreshes token files every 30s (`token_client.py:18-20`), and the
  `expires_at` field in the broker file is never read (`token_client.py:105-112`).
- **Gate 3 (new capability?)**: Weak in isolation — no attacker gains a capability directly; the impact
  is that a rotated or revoked scan token continues to be presented for the remainder of the run.
  Its significance is as an amplifier of VULN-SG2-LOG-002: because the credential lives in a
  client-level header dict rather than a per-request `auth_flow`, it is attached to *every* URL the
  client is handed, including the unvalidated pagination URL.
- **Entry Point**: `agent --mode=verify <issue-url>…`
- **Data Flow**: broker `scan.json` → `get_github_token("scan", config)` (`verify.py:174`) →
  `make_client(scan_token)` (`verify.py:197`) → `httpx.AsyncClient(headers=_headers(token))`
  (`_github_verify.py:595-599`) → every `client.request(...)` for the run (`_github_verify.py:209`).
- **Root Cause**: The verify orchestrator resolves the role token once and stores it in a session
  header dict instead of using the `httpx.Auth` re-resolution hook the module was built to provide.
- **Exploitability**: Not directly attacker-triggered. Practical effect: revocation is not honored
  within a run, and the credential is statically bound to a client that follows server-supplied URLs.

---

### [VULN-SG2-LOG-002] `Link: rel="next"` URL followed with no host re-validation while the client carries the GitHub bearer token
- **Input**: #29 (HTTP response header `link`)
- **Class**: CWE-522 (Insufficiently Protected Credentials) / CWE-918
- **Severity**: Low
- **Location**: `vulnhunter-agent/agent/_github_verify.py:311-329` (comments), `:370-380` (events),
  `:384-395` (`_next_link`), consumed at `:209`
- **Gate 0 (intended behavior?)**: No. This is not proxy-forwarding of a caller's request; it is the
  agent choosing to attach its own operator credential to a URL supplied by a remote response body/header.
  The codebase elsewhere treats credential-host binding as a security control it enforces
  (`_url.inject_token` performs host-equality + path-prefix checks, `_url.py:107-119`), so this is an
  inconsistent application of the project's own invariant.
- **Gate 1 (reachable?)**: Yes — `list_comments`/`list_events` are called unconditionally per issue from
  `_fetch_all_issues` (`verify.py:581-590`), which is on the sole `--mode=verify` path.
- **Gate 2a (attacker-controlled?)**: Partially. The `Link` header is set by whatever host `api_base(host)`
  resolves to, and `host` comes from the operator-supplied issue URL (`verify.py:188-194`,
  `_github_verify.py:185-191`). An AP-B issue commenter cannot set it. It is controlled by a GHE /
  non-github.com host operator, or by anyone in a position to respond on that host. Recorded as a
  candidate rather than eliminated because per `_common.md`'s Gate 3 baseline, "attach a credential to a
  non-allow-listed host" is explicitly outside the existing-capability baseline, and per the shared
  gate rules infrastructure-level mitigations (TLS pinning, egress filtering) may not be assumed.
- **Gate 2b (sanitization?)**: None. `_next_link` does a bare substring extraction between `<` and `>`
  (`_github_verify.py:388-395`) and returns it. The result is passed straight to
  `client.request(method, url, ...)` (`_github_verify.py:209`). There is **no** scheme check, no host
  comparison against `api_base(host)`, and no path check. `api_base` is never re-applied.
  Because the token lives in the client-level header dict (VULN-SG2-LOG-001), `httpx` attaches
  `Authorization: Bearer <scan_token>` to the cross-host request.
- **Gate 3 (new capability?)**: The operator's GitHub `scan` token — which has clone + issue-write scope
  on the target repo — is transmitted to an arbitrary attacker-named host, and the response body is
  parsed as `IssueComment`/`IssueEvent` records that feed the LLM pre-flight and `comments.md`. Neither
  outcome is available from "can reach the entry point."
- **Entry Point**: `agent --mode=verify <issue-url>…`
- **Data Flow**: GitHub/GHE response header `link` → `resp.headers.get("link")` (`_github_verify.py:311`,
  `:370`) → `_next_link()` (`:384-395`) → `url` (`:329`, `:380`) → `client.request(method, url)` (`:209`)
  with `headers={"Authorization": f"Bearer {token}"}` from `make_client` (`:595-599`).
- **Root Cause**: Pagination follows a server-supplied absolute URL without re-validating that its host
  matches the host the credential was scoped to.
- **Exploitability**: Requires the agent to be pointed at a host the attacker can influence responses
  from. Bounded by `max_pages` (20) but each hop carries the token.
- **CROSS-CLASS**: (#29, `_github_verify.py:311,370`, suspected class **NAV** — CWE-918 SSRF: the same
  sink lets a response steer the agent's outbound requests to internal addresses.)

---

### [VULN-SG2-LOG-003] Unbounded attacker-authored comment volume assembled into a single LLM prompt
- **Input**: #26 (GitHub issue comment bodies — AP-B, world-writable on public repos)
- **Class**: CWE-400 (Uncontrolled Resource Consumption) — unbounded allocation / cost amplification
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/verify.py:867,921-952`; `verify_refs.py:130-153`;
  bound gap at `_github_verify.py:298-328`
- **Gate 0 (intended behavior?)**: No. The codebase asserts the opposite: `_github_verify.py:34-42`
  documents these constants as CWE-400 controls whose purpose is to "keep the work independent of
  attacker comment volume." The control exists but does not cover the path that actually consumes the data.
- **Gate 1 (reachable?)**: Yes — `_preflight_clone_requests` runs unconditionally on every verify run
  (`verify.py:352-358`); it is only skipped when there are zero comments (`verify.py:869-874`).
- **Gate 2a (attacker-controlled?)**: Yes, fully. AP-B — any GitHub user who can comment on the issue.
  Comment count and body size are entirely attacker-chosen; issue comments are world-writable on public
  repositories. This is the lowest-privilege remote profile in the threat model.
- **Gate 2b (sanitization?)**: Two size controls exist at fetch time and **neither bounds the sink**:
  1. `list_comments` enforces `max_total_bytes` (default 5 MB) *only between pages*
     (`_github_verify.py:321-328`): every item on a page is appended to `out` and counted at `:298-308`
     **before** the budget is tested at `:321`. A single page is `per_page=100` comments, and GitHub's
     comment-body limit is 65 536 characters, so ~6.5 MB can be admitted in one page *after* the running
     total already sits just under the 5 MB budget. The advertised 5 MB budget is therefore a soft floor,
     not a cap.
  2. `_build_preflight_text` (`verify.py:941-952`) concatenates **every** body across **every** record
     into one string with no length limit — the docstring states the close-event filter is deliberately
     not applied here. `_neutralize_preflight_body` only does two literal `str.replace` calls
     (`verify.py:966-971`); it does not truncate.
  The result is interpolated verbatim into `user_msg` (`verify_refs.py:132-139`) and passed to
  `_llm.call_json` → `_send_prompt` → `client.query(user)` (`_llm.py:281`). Grep for truncation in
  `_llm.py` finds only `text[:200]` on the *response* error path; there is no cap on the request.
  Note also that `call_json` retries transient failures per `_TRANSIENT_BACKOFFS`, re-sending the entire
  oversized prompt.
- **Gate 3 (new capability?)**: An unauthenticated commenter converts one issue comment thread into
  multi-megabyte inference spend on the operator's Anthropic/Bedrock credentials on every verify run,
  and (when the prompt exceeds the model's context window) deterministically kills the pre-flight —
  which is the *only* path by which cross-repo references get resolved (`verify_refs.py:12-16`), so the
  attacker can also guarantee every cross-repo claim degrades to `rejected_unverifiable`. Neither is in
  the baseline "can post an issue comment." The same unbounded blob is additionally written to
  `comments.md` (`verify_extract.py:329-340`) and read by the skill session, which runs with **no
  `max_turns` and no cost ceiling** (`verify_runner.py:266-280` — grep for `max_turns` across `agent/`
  returns zero hits).
- **Entry Point**: `agent --mode=verify <issue-url>…`
- **Data Flow**: attacker issue comments → `list_comments` (`_github_verify.py:290-330`) →
  `_FetchedRecord.comments` (`verify.py:591-601`) → `_build_preflight_text` (`verify.py:867,941-952`) →
  `extract_cross_repo_references(comments_text)` (`verify_refs.py:109`) → `user_msg` f-string
  (`verify_refs.py:132-139`) → `_llm.call_json` (`verify_refs.py:145`) → `client.query(user)`
  (`_llm.py:281`). Parallel path: `build_narrative` → `render_comments_file` → `write_comments_file`
  (`verify_extract.py:243-340`) → skill session (`verify_runner.py:296`).
- **Root Cause**: The CWE-400 budget is enforced at the network-fetch layer at page granularity, but the
  prompt-assembly and file-render consumers apply no independent size cap.
- **Exploitability**: Trivial — post comments on a public issue that the operator subsequently verifies.
- **CROSS-CLASS**: (#26, `verify_refs.py:132-139` and `verify_extract.py:222-231`, suspected class
  **INJ** — attacker-authored comment text reaches an LLM prompt; the `BEGIN/END UNTRUSTED` envelope and
  `_neutralize_markers` are prompt-level mitigations only.)

---

### [VULN-SG2-LOG-004] Edit-history window silently truncated at 100 nodes; a truncated window is treated as authoritative "original body"
- **Input**: #28 (`userContentEdits` nodes) → #30 (reconstructed original body) → #25/#31 (markers)
- **Class**: CWE-345 (Insufficient Verification of Data Authenticity) / CWE-1284 (Improper Validation of
  Specified Quantity in Input)
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/_github_verify.py:406-436` (`first: 100`), `:439-540`;
  `_body_reconstruct.py:72-92`; `verify.py:519-579`
- **Gate 0 (intended behavior?)**: No. `verify_extract.py:8-11` states the security intent: "The body
  passed in should be the **reconstructed original** when the issue has been edited… We never trust
  markers extracted from a tampered body." Reconstruction is a tamper-detection control, so a silent
  gap in it is a defect in the control, not a feature.
- **Gate 1 (reachable?)**: Yes — `list_user_content_edits` is called for every closed issue on the sole
  verify path (`verify.py:519-525`); `reconstruct_original` at `verify.py:556-562`.
- **Gate 2a (attacker-controlled?)**: Yes. AP-B — the number of body edits and the content of each
  snapshot are chosen by anyone who can edit the issue body. `_common.md` marks #28 and #30 **U**.
- **Gate 2b (sanitization?)**: The GraphQL query hardcodes `userContentEdits(first: 100)`
  (`_github_verify.py:410`, `:426`) and **does not request `pageInfo`/`hasNextPage`, does not paginate,
  and never checks whether `len(nodes) == 100`**. `reconstruct_original` then sorts whatever arrived by
  `editedAt` and returns `sorted_edits[0]["diff"]` unconditionally (`_body_reconstruct.py:75-92`) — it
  has no way to know the window was clipped and no signal is passed to it. Two consequences:
  1. When ≥100 edits exist the returned "original" is the oldest edit *in the fetched window*, not the
     oldest edit that exists. If the connection is served newest-first, the genuine earliest snapshot is
     evicted entirely and the attacker chooses what the tool believes was originally written. (I cannot
     confirm GitHub's default ordering for this connection from the codebase; the defect that *is*
     verifiable from source is that the code never detects or reports a full/clipped window.)
  2. `body_tampered = bool(edits)` (`verify.py:526`) is derived from the same clipped list, and it is the
     sole gate on the archival comment (`verify_post.py:167-186`) — the operator's only visible signal
     that the body was rewritten. An empty `edits` list (e.g. every node's `diff` is `null`, skipped at
     `_github_verify.py:500-504`) silently falls through to `original_body = issue.body`
     (`verify.py:573-574`): the *current*, possibly-tampered body becomes the trusted original with no
     warning emitted anywhere.
  The `max_total_bytes` break (`_github_verify.py:523-531`) drops trailing nodes, further shrinking the
  window without any downstream signal.
- **Gate 3 (new capability?)**: The attacker controls the three machine markers that verify treats as
  authoritative — `vulnfix-key`, `vulnhunt-finding-id`, and `vulnhunt-results-dir`
  (`verify_extract.py:109-145`) — while defeating the tamper-detection control designed to prevent
  exactly that, and suppressing the archival comment that would have disclosed the tampering to the
  operator. `results_dir` then selects which published scan report is downloaded and fed to the verifier
  (`verify.py:323-328` → `verify_resolve.py:236-253`), and `finding_id` selects which finding the verdict
  is attributed to and which issue gets reopened/left closed (`verify.py:1104-1154`). The pre-existing
  documented risk at `verify_resolve.py:218-232` covers markers on a body the tool *knows* is
  reconstructed; it does not cover defeating the reconstruction itself.
- **Entry Point**: `agent --mode=verify <issue-url>…`
- **Data Flow**: attacker issue-body edits → GraphQL `userContentEdits(first: 100)`
  (`_github_verify.py:410,426,467-495`) → `out` list, filtered/truncated (`:497-540`) → `edits`
  (`verify.py:519-525`) → `body_tampered` (`:526`) and `reconstruct_original`
  (`:556-562` → `_body_reconstruct.py:72-92`) → `original_body` (`verify.py:556/574`) →
  `extract_markers` (`:576-579`) → `markers.results_dir` → `stage_report` (`:323-328`);
  `markers.finding_id` → `_post_dispositions` (`:1104`); `original_body` → archival comment
  (`verify_post.py:168`).
- **Root Cause**: A fixed-size, unpaginated GraphQL window is consumed as if it were the complete edit
  history, with no full-window detection, no `pageInfo` request, and no failure signal to the consumer.
- **Exploitability**: Requires issue-edit rights (issue author or a triager) plus scripted repeat edits.
- **CROSS-CLASS**: (#30, `verify_post.py:168`, suspected class **INJ** — `_ARCHIVAL_HEADER +
  original_body` is posted verbatim as a GitHub comment under the operator's identity with no
  sanitization; unlike the verdict comment it receives no attribution banner.)

---

### [VULN-SG2-LOG-005] `allowed_token_path_prefixes` confused-deputy guard is bypassed by git's ambient credential helper
- **Input**: #32 (LLM `repo_hint`, derived from attacker comments) + #15 (`os.environ.copy()` into the git subprocess)
- **Class**: CWE-522 / CWE-441 (Unintended Proxy) — credential scope
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/clone.py:91-96,98-123`; `_url.py:116-119`;
  `verify.py:901-913`; `verify_resolve.py:125-159`
- **Gate 0 (intended behavior?)**: No. The path-prefix guard exists precisely to stop this:
  `_url.py:96-102` — "Used for attacker-influenceable additional-repo clones so a same-host but
  attacker-chosen owner never receives the operator's token." `verify_resolve.py:141-144` repeats it.
  A control that is bypassed by an adjacent code path is a defect in that control.
- **Gate 1 (reachable?)**: Yes. `_preflight_clone_requests` → `_process_clone_request`
  (`verify.py:901-913`) → `clone_additional_repo` (`verify.py:1012-1019`) →
  `shallow_clone` (`verify_resolve.py:148-155` → `clone.py:56`). Production path, no dev gating.
- **Gate 2a (attacker-controlled?)**: Yes, via **M over U** — `repo_hint` is copied verbatim by the
  pre-flight model out of attacker-authored issue comments (`verify_refs.py:97` instructs the model to
  copy it verbatim; `_coerce_sources` at `verify_refs.py:182` does no content validation). The hint must
  survive `resolve_repo_hint`, which requires a URL on an allow-listed host (`verify_resolve.py:89-99`).
  `allowed_hosts` is `(host, *config.verify.allowed_clone_hosts)` (`verify.py:909`), and `host` is the
  issue's own host — so on a github.com deployment **any** `https://github.com/<anything>/<anything>` hint
  passes the host allow-list. The path-prefix guard is the only remaining control.
- **Gate 2b (sanitization?)**: The prefix guard works as written but only governs *token injection*.
  `inject_token` returns the URL **unchanged** when the path is not authorized (`_url.py:116-119`), and
  `shallow_clone` then invokes `git clone` with that bare URL (`clone.py:118-123`) under an environment
  built by `os.environ.copy()` at `clone.py:95` where — per the explicit comment at `clone.py:91-94` —
  "We deliberately leave `GIT_ASKPASS` and the user's `credential.helper` alone so the macOS keychain /
  gh helper can still authenticate non-interactively." `GIT_TERMINAL_PROMPT=0` (`clone.py:96`) suppresses
  only the interactive tty prompt, not helper-based credential retrieval. Git's credential helper is
  scoped by host, never by repository path, so it will supply the operator's stored github.com
  credentials for an owner/repo the prefix guard just refused to authorize. The declining branch is
  also silent — `logger.info("using configured GitHub token…")` only fires when injection *succeeded*
  (`clone.py:104-105`), so the operator sees no signal that the guard fired but the clone authenticated anyway.
- **Gate 3 (new capability?)**: An issue commenter names `https://<host>/<victim-org>/<private-repo>` in a
  comment; the pre-flight model forwards it as a `repo_hint`; the host allow-list passes; the prefix guard
  correctly withholds the scan token; git's ambient helper authenticates anyway and the private repo is
  cloned into `run_dir/additional_repos/…` (`verify.py:1011-1019`). That path is then handed to the verify
  skill as an authorized read root via the kickoff prompt (`verify.py:823` → `verify_runner.py:148-151`),
  and the skill's `issue_comment` output is posted verbatim to the public issue (`verify.py:1122-1157` →
  `verify_post.py:150-157`). Reading a private repository the operator can access, and routing its content
  to a public comment, is not in the AP-B baseline of "can post an issue comment."
- **Entry Point**: `agent --mode=verify <issue-url>…`
- **Data Flow**: attacker comment → `_build_preflight_text` (`verify.py:941-952`) →
  `extract_cross_repo_references` (`verify_refs.py:109-161`) → `references[i]["repo_hint"]` →
  `_process_clone_request` (`verify.py:997-1019`) → `resolve_repo_hint` (host allow-list passes,
  `verify_resolve.py:89-99`) → `clone_additional_repo` (`verify_resolve.py:148-155`) →
  `shallow_clone` (`clone.py:56`) → `inject_token` declines (`_url.py:116-119`) →
  `subprocess.run([git, clone, …, effective_url, target], env=os.environ.copy() + GIT_TERMINAL_PROMPT=0)`
  (`clone.py:95-123`) → git credential helper authenticates → clone path appended to
  `state.additional_repos` (`verify.py:1032`) → kickoff prompt (`verify_runner.py:148-151`).
- **Root Cause**: The confused-deputy guard is implemented only at the URL-credential-injection layer,
  while the subprocess it feeds inherits an environment that grants git an independent, host-scoped
  (not path-scoped) credential source.
- **Exploitability**: Requires a git credential helper or `GIT_ASKPASS` configured in the operator's
  environment for the target host — the default on developer workstations and on CI images that run
  `gh auth setup-git`, and explicitly preserved on purpose by `clone.py:91-94`. Per the shared gate
  rules, the absence of a helper in some deployments is not a defense verifiable in this codebase.

---

## Cross-class referrals

- **CROSS-CLASS (#29, `_github_verify.py:311,370` → `:209`, suspected class NAV)** — CWE-918. The
  `rel="next"` URL is followed with no host/scheme re-validation, letting a response steer the agent's
  outbound requests. Reported above from the credential-scope angle as VULN-SG2-LOG-002.
- **CROSS-CLASS (#30, `verify_post.py:168`, suspected class INJ)** — `_ARCHIVAL_HEADER + original_body`
  is posted verbatim as a GitHub comment under the operator's identity. `original_body` is
  attacker-authored (#28/#30) and receives **no** neutralization — `_neutralize_markers`
  (`verify_extract.py:58-70`) is applied to comment bodies for `comments.md` but never to
  `original_body`, and unlike the verdict comment it gets no attribution banner.
- **CROSS-CLASS (#33/#34, `verify_post.py:80,150-157`, suspected class INJ)** — the LLM's
  `issue_comment` markdown is posted verbatim under the operator's GitHub identity. The banner at
  `verify_post.py:73-80` is prose framing only; the residual risk is acknowledged in-source at `:69-72`.
- **CROSS-CLASS (#31, `verify_extract.py:117-145` → `verify_resolve.py:236-253`, suspected class NAV)** —
  the marker-to-report authenticity gap (CWE-345) is documented as accepted risk at
  `verify_resolve.py:218-232`. Path traversal itself is blocked (`_RE_RESULTS_DIR` +
  `_RESULTS_DIR_FORBIDDEN` + `_contained_run_dir`), so this is an authorization/authenticity question
  for NAV, not a LOG sink.
- **CROSS-CLASS (#26/#30, `verify_refs.py:132-139`, `verify_extract.py:222-231`, suspected class INJ)** —
  attacker-authored issue text reaching LLM prompts; `BEGIN/END UNTRUSTED` envelopes and the two
  `_neutralize_*` substitution helpers are the only mitigations.

## Absent-input analysis

Per the shared iteration rules, each input that gates a security-critical block was re-checked for
fail-open behavior when omitted:

- **`userContentEdits` absent/empty** → `body_tampered = False` (`verify.py:526`) → `original_body =
  issue.body` (`:573-574`), i.e. the current (possibly tampered) body becomes the trusted original and
  no archival comment is posted. This is the sole gate on tamper disclosure and it **fails open** with
  no warning. Folded into VULN-SG2-LOG-004 (Gate 2b, item 2).
- **`state`/`state_reason` absent** → `str(data.get("state", ""))` ≠ `"closed"` → issue skipped
  (`verify.py:508-518`); if all are skipped, `GitHubVerifyError` is raised (`:602-611`). **Fails closed.** SAFE.
- **`closed_at` and close-event timestamps all absent** → `_parse_iso` returns `None` and
  `build_narrative` keeps the comment (`verify_extract.py:216-222`). Deliberate over-inclusion, documented
  at `:219-220`; it widens the narrative, never narrows a check. Not attacker-reachable (GitHub always
  populates `created_at`). SAFE.
- **`github_token` empty** → `inject_token` returns the URL unchanged (`_url.py:104-105`) and the clone
  proceeds unauthenticated *or via the ambient credential helper* — the same fail-open mechanism as
  VULN-SG2-LOG-005.
- **`--commit` absent** → `clone_target_repo` falls back to `shallow_clone` of default-branch HEAD
  (`verify_resolve.py:188-194`) rather than a pinned SHA, so the verdict describes whatever HEAD is at
  fetch time. Operator-selected behavior, documented at `verify_resolve.py:171-174`. DESIGN-INTENT.
- **`repo_aliases` empty** → `authorized_token_path_prefixes` returns `()` → `_path_is_authorized`
  returns `False` for everything → no token attached (`_url.py:71-77`). **Fails closed.** SAFE
  (subject to VULN-SG2-LOG-005).
- **`no_post`/`no_reopen` absent** → defaults to posting and reopening (`verify.py:1124`,
  `verify_post.py:190`). Intended default. DESIGN-INTENT.
- **`audit_writer` None** → every audit emission short-circuits (`verify.py:247`, `:681`). Audit is
  opt-in by design (`__main__.py:668-670`); no security check is gated on it. DESIGN-INTENT.

## Completeness

All 24 assigned inputs (#2, 7-16, 22, 24-34, 40) have a recorded disposition. Five candidates raised;
five cross-class referrals recorded.
