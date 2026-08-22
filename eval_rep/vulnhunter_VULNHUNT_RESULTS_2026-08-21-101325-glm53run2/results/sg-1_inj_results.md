# SG-1 INJ (Injection) Trace Results

- **Partition:** SG-1 — verify-mode remote intake (inputs #18–#26)
- **Repo root:** `/Users/schenksj/tmp/x/hunting/vulnhunter` (all `file:line` cites below are relative to `vulnhunter-agent/agent/` unless absolute)
- **Class group:** INJ — SQL, command, path traversal, SSRF/URL injection, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload
- **Entry point:** `python -m agent --mode=verify <issue-url>...` (`__main__.py:1296` → `verify.run_verify`); #26 additionally via `--mode=scan --no-scan --issues`

## Disposition summary

| # | Input | Disposition |
|---|---|---|
| 18 | CLI positionals (issue URLs) → `IssueRef` | DESIGN-INTENT (local-trust selector; all INJ sinks guarded regardless) |
| 19 | REST issue body (`FetchedIssue.body`) | SAFE for INJ sinks; CROSS-CLASS (LOG) ×2; CROSS-CLASS (NAV) note |
| 20 | GraphQL edit diffs (`UserContentEdit.diff`) | SAFE for INJ sinks; CROSS-CLASS (LOG) ×2 |
| 21 | Issue comments (`IssueComment.body/author`) | SAFE for direct INJ sinks (feeds derived input #24); CROSS-CLASS (LOG) |
| 22 | Issue events (`IssueEvent.*`) | NO-MATCH (timestamp filtering only; never rendered or sunk) |
| 23 | Issue-body markers (`vulnfix_key`, `finding_id`, `results_dir`) | SAFE (anchored regex + traversal-token rejection + containment); CROSS-CLASS (NAV) for missing authenticity binding |
| 24 | LLM extractor output (`requested_sources[].repo_hint`) | CANDIDATE SG1-INJ-001; DESIGN-INTENT for core allow-listed flow; CROSS-CLASS (LOG) |
| 25 | Resolved repo hint URL → git clone argv | CANDIDATE SG1-INJ-002, SG1-INJ-003; SAFE for command injection (argv hardening) |
| 26 | Published-report repo content (README + poc/) | CANDIDATE SG1-INJ-004 (2nd-order); otherwise NO-MATCH for first-party INJ sinks |

---

## Candidates

### [SG1-INJ-001] SSRF host allow-list bypass via userinfo parser differential (backslash)
- **Input**: #24 (LLM extractor `repo_hint`, derived from #21 attacker comments) → #25 resolved URL
- **Class**: CWE-918 (SSRF) / CWE-20 (improper input validation)
- **Severity**: Medium (unverified parser differential — see Gate 2b caveat)
- **Location**: `verify_resolve.py:49-60` (`_hint_host`), `verify_resolve.py:89-99` (host allow-list), sink `clone.py:118-123` (git clone argv)
- **Gate 0 (intended behavior?)**: No. The allow-list exists precisely to stop attacker-authored hints steering the clone at non-allow-listed hosts. A bypass of a security check is not design intent.
- **Gate 1 (reachable?)**: Production path, no env gates: `verify.py:352-358` → `verify.py:901-913` (`_preflight_clone_requests` → `_process_clone_request`) → `verify_resolve.py:1001` (`resolve_repo_hint`) → `verify_resolve.py:148-155` → `clone.py:118`. Single production caller chain; shipped in the `vulnhunter-agent` package.
- **Gate 2a (attacker-controlled?)**: Yes. Any GitHub principal who can comment on the referenced issue controls comment text (#21) → Haiku/model extractor emits `repo_hint` verbatim from the comment (`verify_refs.py:97-99` instructs "copied verbatim") → the hint string is the URL.
- **Gate 2b (sanitization?)**: The guard is `_hint_host()` using `urparse().hostname`. Python's `urlparse` treats `\` as a normal netloc character and splits userinfo at the **last** `@`, so `https://evil.example\@github.com/acme/x` yields `hostname == "github.com"` → **allow-listed**. The downstream consumer is `git clone` → libcurl, whose authority parsing may terminate the host at the backslash (browser/WHATWG behavior) → connection to `evil.example`. **Verification status:** the Bash tool is unavailable in this scan, so curl/git behavior could not be empirically tested and curl's source is not in the repo — per the INJ sanitizer methodology option (c), the hostname check is treated as potentially ineffective for this payload. Mitigating fact verified in code: `inject_token` refuses URLs that already carry userinfo (`_url.py:110-112`), so the operator token is **not** attached to this payload — no direct credential leak; the URL passes through unmodified to git.
- **Gate 3 (new capability?)**: If the differential holds, the attacker reaches an arbitrary/external or intranet host with a git smart-HTTP request from the operator's machine, and any repo content served there is cloned into the verify skill's read set (Read/Grep tools, `verify_runner.py:75-82`) with an egress channel via verdict comments posted to the attacker-watchable issue. The designed path already lets the attacker clone any *public github.com* repo (see DESIGN-INTENT below); the new capability is reach to **non-allow-listed hosts** (internal git services, attacker hosts serving targeted content).
- **Entry Point**: `--mode=verify` → pre-flight cross-repo clone
- **Data Flow**: issue comment (#21, `verify.py:581-587`) → `_build_preflight_text` (`verify.py:921-952`) → `extract_cross_repo_references` (`verify_refs.py:109-161`) → `repo_hint` (#24) → `_process_clone_request` (`verify.py:997-1001`) → `resolve_repo_hint` host check passes (`verify_resolve.py:89-93`) → `clone_additional_repo` (`verify_resolve.py:125-159`) → `shallow_clone` argv (`clone.py:118-123`) → git/libcurl connects to backslash-terminated host.
- **Root Cause**: The SSRF guard validates the host with Python's `urlparse`, but the URL is consumed by a different parser (git/libcurl) with different authority-termination rules; no canonicalization or character allow-list (`[A-Za-z0-9.-]` hostname pattern) is applied to the URL before the host comparison.
- **Exploitability**: A single crafted comment containing `https://internal-git.corp\@github.com/acme/x` (or an external attacker host). Requires the model to extract it verbatim (the prompt asks for exactly that) and requires the parser differential to hold in the deployed git/curl. 2b caveat applies: needs an executable verification (Phase 2b / runtime test) before confirmation.
- **Suggested verification test**: `git ls-remote 'https://evil.example\@github.com/acme/x'` against a listener on `evil.example` — check which host receives the connection; also `python3 -c "from urllib.parse import urlparse; print(urlparse('https://evil.example\\@github.com/x').hostname)"` (prints `github.com`).

### [SG1-INJ-002] Token path-prefix authorization bypass via dot-segments (`..`)
- **Input**: #25 (resolved repo hint URL)
- **Class**: CWE-22 (path traversal in authorization check) / CWE-441 (confused deputy)
- **Severity**: Medium
- **Location**: `_url.py:63-77` (`_path_is_authorized`), consumed at `_url.py:116-119` (`inject_token`), reached from `clone.py:98-103`
- **Gate 0 (intended behavior?)**: No. `allowed_token_path_prefixes` is a documented confused-deputy guard (CWE-441) — "a same-host but attacker-chosen owner never receives the operator's token" (`_url.py:97-102`). Authorizing `acme/../victim` under prefix `acme` defeats the guard's stated purpose.
- **Gate 1 (reachable?)**: Yes — every additional-repo clone in verify mode: `verify.py:910-912` computes prefixes, `verify.py:1012-1019` passes them, `clone.py:98-103` applies them.
- **Gate 2a (attacker-controlled?)**: Yes — the repo_hint URL path is attacker-authored (comment → LLM → verbatim hint). Precondition: the operator configured at least one `verify.repo_aliases` entry or `verify.token_path_prefixes` (otherwise the prefix tuple is empty and *all* token attachment is denied — fail-closed default; `verify.py:910-912`, `config.py:775-782`).
- **Gate 2b (sanitization?)**: `_normalize_repo_path` (`_url.py:51-60`) only strips slashes and a trailing `.git`; it performs **no dot-segment resolution**. `candidate.startswith(prefix + "/")` therefore authorizes `/acme/../victim/repo` under prefix `acme`. The tokenized URL keeps the raw path (`_url.py:123-126`); the downstream HTTP stack normalizes dot-segments (curl's default path handling squashes `/../`; GitHub's server normalizes on receipt) so the credential is presented for `/victim/repo`. The mismatch between the authorization string and the requested resource is verifiable directly in the audited code.
- **Gate 3 (new capability?)**: The attacker obtains a token-bearing clone of a repo **outside** the operator-authorized owner prefixes. Without the bypass, out-of-prefix clones are anonymous (public repos only). With it, private org repos readable by the scan token enter the verify skill's read set, with the verdict-comment egress channel on the attacker-watchable issue. Partial overlap with the designed in-prefix capability (in-prefix repos are token-attached by design), so the delta is bounded to out-of-prefix paths — hence Medium, not High.
- **Entry Point**: `--mode=verify` → pre-flight cross-repo clone
- **Data Flow**: comment (#21) → extractor (#24) → `repo_hint = "https://github.com/acme/../victim/repo"` → `resolve_repo_hint` (host allow-listed, `verify_resolve.py:89-93`) → `shallow_clone` → `inject_token` → `_path_is_authorized("/acme/../victim/repo", ("acme",))` returns True (`_url.py:75`) → URL `https://x-access-token:<scan_token>@github.com/acme/../victim/repo` → git clone (`clone.py:118-123`) → dot-segments normalized downstream → token used for `github.com/victim/repo`.
- **Root Cause**: Path-prefix authorization compares un-normalized path strings; the transport normalizes dot-segments after the authorization decision.
- **Exploitability**: One crafted comment, provided the operator configured any alias/prefix. The cloned content is only read locally (token never leaves the github.com connection), so impact is the chained LLM-read/exfil scenario, not direct token theft.
- **Suggested fix**: Resolve dot-segments (`posixpath.normpath`) and reject paths containing `..`/`.` segments in `_normalize_repo_path` before prefix matching.

### [SG1-INJ-003] ssh-form hints clone with ambient operator credentials, outside the token-prefix guard
- **Input**: #25 (resolved repo hint URL, scp-like form)
- **Class**: CWE-441 (confused deputy) / CWE-284 (improper access control)
- **Severity**: Medium (deployment-dependent)
- **Location**: `verify_resolve.py:46` + `verify_resolve.py:56-58` (`_hint_host` accepts `git@host:path`), `verify_resolve.py:89-99`; `_url.py:108-109` (`inject_token` ignores non-http(s) schemes); `clone.py:91-96` (deliberately preserves `GIT_ASKPASS`/credential helpers)
- **Gate 0 (intended behavior?)**: No. The confused-deputy guard exists to prevent attacker-chosen repos from being fetched with operator credentials; the ssh route achieves exactly that with a different credential.
- **Gate 1 (reachable?)**: Yes — same production path as SG1-INJ-001/002; `_URL_LIKE_RE` explicitly admits `git@[^:]+:` hints.
- **Gate 2a (attacker-controlled?)**: Yes — hint `git@github.com:<owner>/<repo>` authored in a comment; host check passes because the host is the allow-listed issue host.
- **Gate 2b (sanitization?)**: None for this route. `inject_token` only scopes **http/https** token attachment (`_url.py:108-109`); an ssh URL is passed to git unmodified, and `shallow_clone` deliberately leaves the ambient credential environment intact (`clone.py:91-94`, comment: "We deliberately leave GIT_ASKPASS and the user's credential.helper alone"). On a runtime with an ssh agent / default key (workstation-style deployments), `git clone git@github.com:org/private-repo` authenticates as the operator with no path-prefix check at all.
- **Gate 3 (new capability?)**: In default config (no aliases/prefixes) this is the **only** credential path for additional-repo clones: the attacker can cause repos the operator's SSH identity can read (private org repos) to be cloned into the LLM session — content the attacker cannot read directly — with the verdict-comment egress channel. In container deployments without ssh keys the clone simply fails (`GIT_TERMINAL_PROMPT=0`), hence deployment-dependent.
- **Entry Point**: `--mode=verify` → pre-flight cross-repo clone
- **Data Flow**: comment (#21) → extractor (#24) → `repo_hint = "git@github.com:org/private-repo"` → `resolve_repo_hint` returns it (host allow-listed, `verify_resolve.py:89-99`) → `clone_additional_repo` → `inject_token` no-ops on ssh scheme (`_url.py:108-109`) → `git clone` uses ambient ssh credentials (`clone.py:118-123`).
- **Root Cause**: The credential-scoping guard covers only the GitHub token over https; ssh-transport hints sidestep it while still triggering a privileged fetch.
- **Exploitability**: Requires (a) any comment ability on the issue, (b) an ssh key/agent present in the agent runtime. No token disclosure to the attacker (credentials go to github.com itself); impact is unauthorized content read via the confused deputy.
- **Suggested fix**: Restrict additional-repo hints to `https://` on allow-listed hosts (drop `git@`/`ssh://` forms from `_URL_LIKE_RE` for attacker-derived hints), or pass `allowed_token_path_prefixes` semantics through a `GIT_SSH_COMMAND=ssh -oBatchMode=yes -oIdentitiesOnly=` wrapper for additional-repo clones.

### [SG1-INJ-004] Symlink-following report staging copies outside the report tree (2nd-order)
- **Input**: #26 (published-report repo content — `DownloadedReport.path`, README + poc/)
- **Class**: CWE-59 (link following) / CWE-22 (path traversal equivalent)
- **Severity**: Low (2nd-order trust: requires write access to the publish-destination repo)
- **Location**: `verify_resolve.py:247-253` (`shutil.copytree(downloaded.path, target)` with default `symlinks=False`), selection at `issues_remote_report.py:245-249` (`p.is_dir()` follows symlinked dirs)
- **Gate 0 (intended behavior?)**: No — staging is intended to copy the report tree; following symlinks to arbitrary local paths is not.
- **Gate 1 (reachable?)**: Yes — `stage_report` runs on every verify invocation (`verify.py:322-334`); `download_latest_report` on every `--no-scan --issues` run (`__main__.py:986-998`).
- **Gate 2a (attacker-controlled?)**: 2nd-order — the publish destination repo's contents. Attacker-influenced only if a third party controls that repo (per partition trust table). Operator-owned publish repos are the expected case.
- **Gate 2b (sanitization?)**: None. `shutil.copytree` defaults to `symlinks=False` (follows symlinks, copies target content); `p.is_dir()` follows symlinked directories when selecting the report dir; the git checkout materializes symlinks contained in the publish repo. No containment assertion on resolved targets (contrast `verify.py:751-764`, which does assert containment for run dirs).
- **Gate 3 (new capability?)**: A symlink named `<results_dir_name>` (or `*VULNHUNT_RESULTS*` with a `README.md`, on the latest-report path) pointing at any local path causes that path's contents to be copied into the staged report and read by the verify skill (Read/Grep) — a local-file-read primitive whose content can exit via the verdict comment. Requires the 2nd-order write prerequisite, hence Low.
- **Entry Point**: `--mode=verify` (named report) and `--mode=scan --no-scan --issues` (latest report)
- **Data Flow**: publish-repo tree (2nd-order) → `download_named_report` sparse checkout (`issues_remote_report.py:216-236`) → `owner_dir.rglob(results_dir_name)` + `p.is_dir()` selects symlink (`issues_remote_report.py:245-249`) → `shutil.copytree` follows symlink (`verify_resolve.py:252`) → staged `run_dir/report/` → skill session reads it.
- **Root Cause**: Trusting a checked-out tree's directory entries without resolving/rejecting symlinks before copying.
- **Exploitability**: Low — needs publish-repo write access; the exfil also requires the LLM to echo file content into a verdict comment (prompt-injection chain).
- **Suggested fix**: `copytree(..., symlinks=True)` (copy links as links, never dereference) or a pre-copy walk that rejects any symlink under the report root.

---

## SAFE / NO-MATCH / DESIGN-INTENT detail

### #18 — CLI positionals → `IssueRef(owner, repo, number)`: DESIGN-INTENT
- The positional issue URLs are the operator's selection parameter — the CLI's entire purpose (`__main__.py:109-116`, `verify.py:166`). Local trust (requires shell on the operator workstation).
- Reaches INJ-class sinks, all guarded regardless of value: REST/GraphQL URL construction (`_github_verify.py:246, 285, 348, 460` — f-string path segments from `parse_issue_url` parts; owner/repo are URL path segments but operator-chosen), and the target-repo clone URL `https://{host}/{owner}/{repo}.git` (`verify.py:643-647`) → `shallow_clone` with argv-list execution, `--` separator and `_reject_option_like` (`clone.py:107-123`). `--commit` is regex-pinned to a hex SHA (`clone.py:28, 205-208`).
- DESIGN-INTENT: removing the input removes the feature (selecting which issue to verify).

### #19 — REST issue body: SAFE (INJ sinks)
- Body → `extract_markers` (see #23 — regex-constrained) and `reconstruct_original` input (`_body_reconstruct.py:43-92`, returns oldest snapshot or current body).
- `original_body` → archival comment `_ARCHIVAL_HEADER + original_body` → `post_comment` JSON body (`verify_post.py:165-175`, `_github_verify.py:546-565`). Not an INJ sink: content travels in a JSON request body (no header/CRLF injection surface), GitHub renders issue-comment markdown with HTML escaping, and the comment lands on the **same issue** the attacker can already comment on directly — no new capability (Gate 3).
- CROSS-CLASS (LOG): `verify.py:540-544` logs `issue.body[:120]`; `verify.py:568-572` logs `original_body[:200]` — attacker-controlled prose into the run log file (CWE-117/532; `redact()` is not applied).
- CROSS-CLASS (NAV) note: no authorship/identity verification of issue content before it drives the pipeline (documented accepted risk, `verify_resolve.py:218-233`; CWE-345) — routed to NAV for the CWE-306/639/441 assessment per partition threat model.

### #20 — GraphQL edit diffs: SAFE (INJ sinks)
- Diffs are byte-capped (`_github_verify.py:506-531`, CWE-400) and flow only into `reconstruct_original` (oldest snapshot becomes `original_body` — same disposition as #19) and diagnostics logging.
- CROSS-CLASS (LOG): `verify.py:545-554` logs `e.diff[:200]` and editor per edit; `verify.py:568-572` logs the reconstructed body — attacker-controlled text into the log file.

### #21 — Issue comments: SAFE for direct INJ sinks
- Comment bodies/authors flow to: (a) `build_narrative` → `comments.md` via `write_comments_file` (`verify_extract.py:194-340`) — content, not path; the file path is agent-owned (`run_dir/comments.md`, `verify.py:341`); marker-neutralization prevents untrusted-region breakout (`verify_extract.py:58-70`). (b) `_build_preflight_text` → LLM extractor prompt (`verify.py:921-971`) with boundary-token neutralization (`verify.py:960-971`). Both consumers are LLM-context (prompt-injection is the skill's documented trust model with UNTRUSTED markers, `verify_extract.py:278-288`), not INJ sinks.
- Derived flow into #24/#25 (clone steering) is dispositioned under the candidates above.
- CROSS-CLASS (LOG): hints/excerpts derived from comments are logged at `verify.py:895-900` and `verify.py:1003-1028` without sanitization.

### #22 — Issue events: NO-MATCH
- `IssueEvent.event/actor/created_at/commit_id` are consumed solely for close-timestamp filtering in `_latest_close_timestamp` / `build_narrative` (`verify_extract.py:181-237`). Event fields are never rendered into `comments.md`, never logged verbatim, and never reach any INJ sink in this class group. (`commit_id` is parsed but unused.)

### #23 — Issue-body markers: SAFE (INJ sinks)
- `vulnfix_key`: captured (`verify_extract.py:77-79, 142`) but **unused** anywhere in the verify flow (grep: only `issues_extract`/`issues_render`/`issues_dedup` consume it, all scan-mode) — dead in this entry point.
- `finding_id`: anchored regex `VULN-\d{3}` (`verify_extract.py:80-82`) → kickoff prompt, entry-count check, verdict banner, audit records. Type-constrained; no metacharacters possible.
- `results_dir`: anchored regex `[A-Za-z0-9._-]+_VULNHUNT_RESULTS_[0-9A-Za-z._-]+` excludes `/` and `\` (`verify_extract.py:88-92`), plus explicit rejection of `..` (`verify_extract.py:94-95, 133-139`). Downstream sinks all guarded:
  - `download_named_report`: `rglob(results_dir_name)` cannot inject glob metacharacters (`*?[` excluded by charset) and re-checks `p.name == results_dir_name` (`issues_remote_report.py:245-249`);
  - `shutil.copytree` destination `destination_dir / results_dir_name` cannot escape (no separators, no `..`) (`verify_resolve.py:247-253`);
  - `_make_run_id` → `_contained_run_dir` asserts `run_dir` stays under `scratch_root` (`verify.py:751-764`, `verify.py:767-779`);
  - audit `report_id` carries only the constrained charset (no log-injection metacharacters).
- CROSS-CLASS (NAV): markers carry no authenticity binding to the finding under review — an issue author can point verify at an unrelated published report (CWE-345, documented accepted risk at `verify_resolve.py:218-233`). Resource-ID-gate / body-gate rules route this to NAV.

### #24 — LLM extractor `repo_hint`: CANDIDATE (SG1-INJ-001) + DESIGN-INTENT for the core flow
- DESIGN-INTENT (core): cloning comment-referenced repos on allow-listed hosts is the pre-flight's designed purpose (`verify_refs.py:1-38`, `verify.py:842-866`). Guards verified in code:
  - host allow-list, deny-by-default (`resolve_repo_hint`, `verify_resolve.py:89-99`; default `allowed_clone_hosts = ()`, `config.py:257`);
  - `_URL_LIKE_RE` rejects `ext::` helper transports, `file://`, and bare local paths — only `https?://`, `git@host:`, `ssh://` shapes can resolve (`verify_resolve.py:46`);
  - alias resolution is exact-key over operator config only (`verify_resolve.py:100`);
  - token attachment deny-by-default: `authorized_token_path_prefixes` returns a (possibly empty) tuple, never `None`, for attacker-derived clones (`verify.py:910-912`, `verify_resolve.py:103-122`) — with no aliases/prefixes configured, no additional-repo clone ever carries the token;
  - clone-subdir sanitization rejects `..`/`.`/dot-only names via hash fallback (`verify.py:1036-1063`);
  - argv hardening: list-form `subprocess.run` (no shell anywhere in the package), `--` end-of-options separator, `_reject_option_like` leading-dash refusal (`clone.py:31-41, 107-123`).
- Residual (quirk, not a write-path traversal): `_derive_repo_name` admits `..`/`.` as the final URL segment (`clone.py:44-53`, charset `[A-Za-z0-9._-]`), making `target = base/".."` — but `base/..` always exists (base was just `mkdir`-ed), so `shallow_clone` early-returns at `clone.py:83-86` and **no** clone, `rmtree`, or write occurs outside `base`; the returned parent path only lands in the kickoff prompt (a directory the skill already receives). `re_clone` is `False` in every verify-path caller, so `shutil.rmtree(target)` (`clone.py:88`) is unreachable from taint. Recorded as SAFE with note; fixing `_derive_repo_name` to reject dot-only segments is recommended hygiene.
- CROSS-CLASS (LOG): hints and excerpts logged at `verify.py:896-900`, `verify.py:1003-1028`.

### #25 — Resolved URL → git clone argv: CANDIDATES (SG1-INJ-002, SG1-INJ-003); SAFE for command injection
- Command injection: SAFE. Every git invocation is a list-argv `subprocess.run` with no `shell=True` (grep across package: `clone.py`, `issues_remote_report.py`, `publish.py`, `runner.py`, `__main__.py` only); the URL is a single positional after `--` (`clone.py:119, 250-259`); leading-dash URLs refused (`clone.py:31-41, 109, 249`); commit values regex-pinned hex (`clone.py:28, 205-208`); git binary resolved to an absolute path at module load (`clone.py:23`).
- URL/SSRF surface: see SG1-INJ-001 (host-check parser differential), SG1-INJ-002 (token-prefix dot-segment bypass), SG1-INJ-003 (ssh ambient credentials).
- Token post-clone scrubbing verified: the tokenized remote URL is rewritten to the clean URL after cloning (`clone.py:139-155`).

### #26 — Published-report repo content: CANDIDATE (SG1-INJ-004); otherwise NO-MATCH for first-party INJ sinks
- Verify path: report files are staged (`verify_resolve.py:201-255`) and read only by the verify skill (Read/Grep tools, no Bash/network, `verify_runner.py:72-82`) — report content enters LLM context as data. Report *paths* fed to the skill come from the agent's own staging, not from report content.
- `--no-scan --issues` path: README content → LLM extraction (`issues_extract.py:182-294`); PoC/exploit-test paths come from filesystem enumeration, **not** model output (`issues_extract.py:134-146` — explicit design guard); finding text is rendered into issue bodies with `html.escape` + markdown backslash-escaping (`issues_render.py:104-121`) and posted via JSON (`issues.py`) — no first-party raw-HTML sink, and the posting identity/target is the pipeline's designed output channel.
- `results_dir_name` derived from the downloaded dir feeds markers/rendering (constrained shapes, see #23).
- 2nd-order symlink following during staging: SG1-INJ-004 above.

---

## CROSS-CLASS summary

| Input | Sink file:line | Suspected class | Note |
|---|---|---|---|
| #19 | verify.py:540-544 (issue body first-120 into run log) | LOG | CWE-117/532 — no `redact()`/newline neutralization |
| #20 | verify.py:545-554 (edit diffs, editors into run log) | LOG | CWE-117/532 |
| #20 | verify.py:568-572 (reconstructed body into run log) | LOG | CWE-117/532 |
| #21/#24 | verify.py:896-900, 1003-1028 (hints/excerpts into log) | LOG | CWE-117 |
| #19/#20/#21 | audit.py verify_decision/findings events (`verify.py:686-727`, `evidence_text`/`root_cause` = LLM-derived rationale) | LOG | JSONL audit stream, attacker-influenced prose |
| #23 | verify_resolve.py:201-255 / issues_remote_report.py:169-284 (marker-driven report selection without authenticity binding) | NAV | CWE-345/639 — documented accepted risk; no ownership check on markers |
| #19–#24 | verify.py:842-1033 (unauthenticated remote content drives clone dispatch + verdict posting) | NAV | CWE-306/441 — partition threat model: no inbound caller auth; routed to NAV Missing-Auth Assessment |

## Absent-input analysis (CVB check)

Checked every input that gates a security-critical block for fail-open behavior when omitted:

- `resolve_repo_hint` with absent/empty hint → `None` → hint ignored (fail closed, `verify_resolve.py:86-88`).
- `inject_token` with absent token → URL unchanged, no credential attached (fail closed, `_url.py:104-105`).
- `allowed_token_path_prefixes` absent → `authorized_token_path_prefixes` still returns a tuple (never `None`) → empty tuple denies **all** attachment (fail closed, `verify_resolve.py:103-122`, `_url.py:116-119`). The `None` (unrestricted) default is reachable only from the operator-supplied target-repo clone (`verify_resolve.py:162-198`), which is local-trust input #18.
- `allowed_hosts` unconfigured → `(host,)` — still restricted to the issue host (fail closed, `verify.py:909`).
- `extract_markers` with a missing marker → `MarkerExtractionError` → run aborts (fail closed, `verify_extract.py:120-130`).
- `stage_report`/`download_named_report` with absent `results_dir_name` → hard error (`issues_remote_report.py:203-207`).
- `_process_clone_request` with absent `repo_hint` → entry skipped (`verify.py:998-1000`).
- `run_verify` with absent `scan_token` → exit 3 before any fetch (`verify.py:174-180`).

**No Conditional Validation Bypass findings** — all omissions fail closed.

## Authentication branch enumeration

The verify pipeline has a single authentication branch: the `scan`/`reports`-role GitHub tokens (config/broker-sourced) authenticate the **agent to GitHub**; there is no per-caller verification anywhere in the flow (`make_client` headers only, `_github_verify.py:115-120, 591-599`). No weaker-credential alternative branch exists in this partition's scope. The caller-identity gap is recorded above as CROSS-CLASS (NAV).

## Completeness check

All nine assigned inputs (#18–#26) carry a disposition in the summary table. No input was left untraced; store-boundary tracing was performed for the issue-content → LLM → repo_hint → clone chain (second-order flow through `_RunState.additional_repos` / `ignored_hints`, consumed only by `build_kickoff_prompt` and `render_comments_file`).
