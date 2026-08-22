# VulnHunter Security Audit Report

**Run ID**: `vulnhunter_VULNHUNT_RESULTS_2026-07-28-110430`
**Repository**: https://github.com/capitalone/vulnhunter
**Audit Date**: 2026-07-28
**Branch**: `main [8c2e20a]`
**Model**: `claude-opus-5`
**Findings Summary**: 0 High+, 5 High, 1 Medium-High, 18 Medium, 14 Low, 0 Informational (38 total)

---

## ⚠️ Read this first — two framing notes

### 1. This was a READ-ONLY scan. No exploit test was executed.

No project code was run, no dependency was installed, no repository was cloned, and
**none of the 38 exploit tests in `exploit_tests/` were executed**. Every finding in
this report is proven by **static source→sink trace plus a written PoC**, verified by
reading production source at commit `8c2e20a` (and, where relevant, the CPython
standard library, `argparse`, and `git` semantics). The Exploit Test column therefore
reads `NOT RUN (read-only scan)` for every row — it is never `PASS`.

The tests are written to be runnable by an operator: every side-effecting call is
monkeypatched, every "secret" is a literal `FAKE_SECRET_MATERIAL_*` string under
pytest's `tmp_path`, and no network call, credential, or `git`/`claude` subprocess is
involved. A reader who wants runtime confirmation should execute them; until then,
treat each finding's status as **Confirmed by static analysis, execution-pending**.

### 2. This audit scanned VulnHunter's own repository.

The target is the security tooling itself. As a result a large share of the findings
sit **inside the trust chain of the security product** rather than in an ordinary
application: gate validators that fail open (VULN-021…027), a verification table whose
malformed rows are silently dropped (VULN-025) and whose producer can inject the
delimiter that makes them malformed (VULN-029), a sweep that attests "complete" after
scanning nothing (VULN-034/035), a `--readonly` flag that changes only prompt prose
(VULN-013), a tool allow-list documented as "always read-only" that grants `Write` and
`Edit` (VULN-038), and a shipped default that grants `admin` on every fork to a
hardcoded third-party account (VULN-018).

Prioritize accordingly: a fail-open gate in a remediation pipeline is not merely a bug
in one program — it is a false assurance that propagates into every PR that pipeline
approves. The highest-value single fixes, in order, are **VULN-018** (one line, default-on,
undisclosed), **VULN-021** (neutralizes the scope gate entirely), **VULN-031/032**
(repo-committed data redirects a filesystem read root), and **VULN-010/037** (symlink
dereference — root cause RC-1, which has **no positive control anywhere in the codebase**).

---

## Summary

38 findings. One row per sink `file:line` — never grouped by root cause.

| ID | Title | CWE | Severity | Exploit Test | Status | Artifacts |
|---|---|---|---|---|---|---|
| VULN-001 | Extractor prompt has no nonce envelope | CWE-1427 | Medium | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-001.md) \| [Test](exploit_tests/test_vuln_001.py) |
| VULN-002 | Unsanitized `Finding.id` breaks out of the HTML-comment marker | CWE-116 | Medium | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-002.md) \| [Test](exploit_tests/test_vuln_002.py) |
| VULN-003 | Dedup marker accepted with no provenance check | CWE-345 | Medium | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-003.md) \| [Test](exploit_tests/test_vuln_003.py) |
| VULN-004 | `_derive_repo_name` permits `..`; owner dropped from cache key | CWE-706 | Low | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-004.md) \| [Test](exploit_tests/test_vuln_004.py) |
| VULN-005 | Issue comment bodies trusted with no author check | CWE-345 | Medium | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-005.md) \| [Test](exploit_tests/test_vuln_005.py) |
| VULN-006 | Dot-segment bypass of the token path allow-list | CWE-441 | Medium | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-006.md) \| [Test](exploit_tests/test_vuln_006.py) |
| VULN-007 | LLM verdict comment posted verbatim; verdict drives reopen | CWE-290 | Low | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-007.md) \| [Test](exploit_tests/test_vuln_007.py) |
| VULN-008 | Oldest edit treated as the authoritative original body | CWE-345 | Low | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-008.md) \| [Test](exploit_tests/test_vuln_008.py) |
| VULN-009 | Edit window clipped at 100 with no truncation detection | CWE-1284 | Low | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-009.md) \| [Test](exploit_tests/test_vuln_009.py) |
| VULN-010 | `copytree` dereferences a committed symlink into `to_upload/` | CWE-59 | High | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-010.md) \| [Test](exploit_tests/test_vuln_010.py) |
| VULN-011 | Results-directory spoofing suppresses the scan | CWE-345 | Medium | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-011.md) \| [Test](exploit_tests/test_vuln_011.py) |
| VULN-012 | Scan subprocess granted the shared clone parent and the skill tree | CWE-441 | High | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-012.md) \| [Test](exploit_tests/test_vuln_012.py) |
| VULN-013 | `--readonly` is advisory prompt text only | CWE-693 | Medium | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-013.md) \| [Test](exploit_tests/test_vuln_013.py) |
| VULN-014 | Judge prompt has no nonce envelope | CWE-1427 | Medium | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-014.md) \| [Test](exploit_tests/test_vuln_014.py) |
| VULN-015 | LLM-chosen `finding_id` becomes a state key | CWE-915 | Low | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-015.md) \| [Test](exploit_tests/test_vuln_015.py) |
| VULN-016 | `Bash(find:*)` prefix grant yields arbitrary command execution | CWE-78 | High | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-016.md) \| [Test](exploit_tests/test_vuln_016.py) |
| VULN-017 | Fork privatization fails open; success asserted unconditionally | CWE-636 | Medium-High | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-017.md) \| [Test](exploit_tests/test_vuln_017.sh) |
| VULN-018 | Shipped default grants `admin` on every fork to a hardcoded account | CWE-732 | High | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-018.md) \| [Test](exploit_tests/test_vuln_018.py) |
| VULN-019 | `github.*` host glob over-matches; host then discarded | CWE-290 | Medium | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-019.md) \| [Test](exploit_tests/test_vuln_019.py) |
| VULN-020 | Unescaped `key=value` dispatch line permits field forgery | CWE-235 | Low | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-020.md) \| [Test](exploit_tests/test_vuln_020.py) |
| VULN-021 | Argv injection neutralizes Gate 3 (scope) | CWE-88 | High | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-021.md) \| [Test](exploit_tests/test_vuln_021.py) |
| VULN-022 | Weakest completeness tier is the default; gated artifact sets strictness | CWE-290 | Medium | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-022.md) \| [Test](exploit_tests/test_vuln_022.py) |
| VULN-023 | Gate 5 no-ops and is exempt from the zero-invocation trap | CWE-306 | Low | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-023.md) \| [Test](exploit_tests/test_vuln_023.py) |
| VULN-024 | Citation path escapes the worktree | CWE-22 | Low | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-024.md) \| [Test](exploit_tests/test_vuln_024.py) |
| VULN-025 | Malformed verification-table rows silently dropped | CWE-1284 | Medium | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-025.md) \| [Test](exploit_tests/test_vuln_025.py) |
| VULN-026 | Verdict column never validated | CWE-1284 | Medium | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-026.md) \| [Test](exploit_tests/test_vuln_026.py) |
| VULN-027 | Column-7 check skipped when the row has no VULN id | CWE-306 | Low | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-027.md) \| [Test](exploit_tests/test_vuln_027.py) |
| VULN-028 | TLS deny-list misses the canonical Go spelling | CWE-295 | Medium | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-028.md) \| [Test](exploit_tests/test_vuln_028.py) |
| VULN-029 | Unescaped verification-table cell join | CWE-93 | Medium | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-029.md) \| [Test](exploit_tests/test_vuln_029.py) |
| VULN-030 | Low graph confidence short-circuits the caller-superset test | CWE-863 | Low | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-030.md) \| [Test](exploit_tests/test_vuln_030.py) |
| VULN-031 | Unauthenticated graph cache redirects the grep root | CWE-345 | Medium | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-031.md) \| [Test](exploit_tests/test_vuln_031.py) |
| VULN-032 | `safe_walk_files` has no containment or symlink guard | CWE-59 | Medium | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-032.md) \| [Test](exploit_tests/test_vuln_032.py) |
| VULN-033 | `vuln_id` path traversal into the triage sidecar | CWE-22 | Low | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-033.md) \| [Test](exploit_tests/test_vuln_033.py) |
| VULN-034 | False "sweep complete" attestation on a missing sidecar | CWE-306 | Low | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-034.md) \| [Test](exploit_tests/test_vuln_034.py) |
| VULN-035 | Unrouted CWE silently skips the Pass-2 regex sweep | CWE-306 | Low | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-035.md) \| [Test](exploit_tests/test_vuln_035.py) |
| VULN-036 | Unescaped `\|` join in the idempotency key permits collisions | CWE-1023 | Low | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-036.md) \| [Test](exploit_tests/test_vuln_036.py) |
| VULN-037 | `publish_results` copytree dereferences a symlink and pushes it remotely | CWE-59 | Medium | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-037.md) \| [Test](exploit_tests/test_vuln_037.py) |
| VULN-038 | "Always read-only" verify allow-list grants `Write`/`Edit` under `acceptEdits` | CWE-693 | Medium | NOT RUN (read-only scan) | Confirmed | [PoC](poc/VULN-038.md) \| [Test](exploit_tests/test_vuln_038.py) |

**Row count: 38** (VULN-001 … VULN-038). VULN-017 is rated *Medium-High* in Phase 2b and
is counted under High in the header summary. VULN-037 and VULN-038 were promoted by the
Phase 3d root-cause sweep.

### Attacker profiles referenced below

| Profile | Capability |
|---|---|
| **AP-A** | Controls the contents of the repository submitted for scanning |
| **AP-B** | Any GitHub user who can post an issue comment on a public repo (lowest-privilege remote) |
| **AP-C** | Local operator supplying argv/env/config — same privilege as running the binary; *not* a boundary crossing |
| **via M** | Mediated through a model (scan agent, extractor, judge, or worker LLM) |

---

## Findings — Detail

### [VULN-001] Extractor prompt has no nonce envelope

| Field | Value |
|---|---|
| **Title** | Scan README interpolated into the extractor LLM prompt between fixed, guessable literal delimiters |
| **Input** | #17 — Scan README → LLM prompt |
| **CWE** | CWE-1427: Improper Neutralization of Input Used for LLM Prompting |
| **Severity** | Medium |
| **Location** | `vulnhunter-agent/agent/issues_extract.py:199-205` |
| **Entry Point** | `python -m agent --scan --publish --issues` (default) → `issues.py:886 extract_findings` |
| **Data Flow** | attacker repo content → `clone.py:118 shallow_clone` → scan session `runner.py:703-714` (Write + acceptEdits) → model-written `README.md` → `runner.py:228-244 _find_results_dir` → `issues.py:887 post_issues` → `issues_extract.py:194 readme.read_text()` → `:199-205` prompt between `----- BEGIN/END REPORT -----` → `_llm.py:283 client.query(user)` |
| **PoC** | [poc/VULN-001.md](poc/VULN-001.md) |
| **Exploit Test** | [exploit_tests/test_vuln_001.py](exploit_tests/test_vuln_001.py) — NOT RUN (read-only scan) |
| **Fix** | Extract the nonce envelope that already exists at `issues_dedup.py:137-162` into a shared `_llm.wrap_untrusted(payload, *, label)` helper, route every untrusted-content prompt through it, and append a shared data-only directive to `_EXTRACTOR_SYSTEM` (`:72-105`). See [phase3_output.md](phase3_output.md). |
| **Root Cause** | RC-2 — untrusted content in an LLM prompt with no nonce envelope |
| **Status** | Confirmed (static trace + PoC; test not executed) |

### [VULN-002] Unsanitized `Finding.id` breaks out of the HTML-comment marker

| Field | Value |
|---|---|
| **Title** | LLM-controlled `Finding.id` written unsanitized into `<!-- vulnhunt-finding-id: {VULN_ID} -->` |
| **Input** | #19 — LLM `parsed["findings"][i]` |
| **CWE** | CWE-116: Improper Encoding or Escaping of Output |
| **Severity** | Medium |
| **Location** | `vulnhunter-agent/agent/issues_render.py:158` |
| **Entry Point** | `issues.py:960 render_body` on the `--issues` publish path |
| **Data Flow** | VULN-001 → `issues_extract.py:151 fid = str(raw.get("id","")).strip()` → `:163 Finding(id=fid)` → `issues.py:960 render_body` → `issues_render.py:158 "VULN_ID": f.id` → `:163-164` naive `str.replace` → `templates/issue_body.md:41` → `issues.py:967 _create_issue` POST. `_sanitize_for_issue_body` (`:104-118`) covers 11 fields at `:136-152`; `:153-160` explicitly excludes `VULN_ID`. |
| **PoC** | [poc/VULN-002.md](poc/VULN-002.md) |
| **Exploit Test** | [exploit_tests/test_vuln_002.py](exploit_tests/test_vuln_002.py) — NOT RUN (read-only scan) |
| **Fix** | Constrain `Finding.id` at the trust boundary — use the `canonical` value `_coerce_finding` already computes and discards, rejecting anything not matching `^VULN-\d{3}$`; add `_sanitize_for_marker()` (strips `-->`, `<!--`, CR/LF) for `VULN_ID`/`IDEMPOTENCY_KEY`/`RESULTS_DIR_NAME`; assert each marker appears exactly once post-render and raise, not warn. |
| **Root Cause** | RC-4 — unescaped delimiter join producing forgeable structured text |
| **Status** | Confirmed (static trace + PoC; test not executed) |

### [VULN-003] Dedup marker accepted with no provenance check

| Field | Value |
|---|---|
| **Title** | `_key_pass` treats any `<!-- vulnfix-key: -->` marker in any fetched issue as proof of duplication |
| **Input** | #19, #20 — LLM findings + GitHub API `OpenIssue` |
| **CWE** | CWE-345: Insufficient Verification of Data Authenticity |
| **Severity** | Medium |
| **Location** | `vulnhunter-agent/agent/issues_dedup.py:113-114` (regex `_KEY_RE` at `:40`) |
| **Entry Point** | `issues.py:914 fetch_open_issues_with_label` → `dedup` (`:356`), runs regardless of `semantic_dedup` |
| **Data Flow** | VULN-002 plants `<!-- vulnfix-key: <hex> -->` in an agent-created issue labelled `security`/`vulnhunter` (`config.py:660-664`) → next run `issues_fetch.py:180 body=str(raw.get("body") or "")` → `issues_dedup.py:100 _extract_keys` → `:113-114 matches[f.id]` → `issues.py:928 duplicate_map` → `:943-958` finding silently skipped, exit 0 |
| **PoC** | [poc/VULN-003.md](poc/VULN-003.md) |
| **Exploit Test** | [exploit_tests/test_vuln_003.py](exploit_tests/test_vuln_003.py) — NOT RUN (read-only scan) |
| **Fix** | (a) Honour a `vulnfix-key` marker only when the issue author is the agent's own GitHub identity — capture the author at `issues_fetch.py:170-183`. (b) Make `_KEY_RE` length-exact (`{16}`) and share one regex across all three consumers (`verify_extract.py:78`, `issue_intake.py:35`). |
| **Root Cause** | RC-4 / RC-5 — forgeable marker + fail-open authenticity check |
| **Status** | Confirmed (static trace + PoC; test not executed) |

### [VULN-004] `_derive_repo_name` permits `..`; owner dropped from cache key

| Field | Value |
|---|---|
| **Title** | Clone-dir derivation keeps `.` in its charset, so a hint ending `/..` returns the parent dir as a trusted read root |
| **Input** | #32 — LLM `references[i].repo_hint` |
| **CWE** | CWE-706: Use of Incorrectly-Resolved Name or Reference |
| **Severity** | Low |
| **Location** | `vulnhunter-agent/agent/clone.py:52` |
| **Entry Point** | verify mode — `verify.py:1015 clone_additional_repo` from an attacker-authored issue comment |
| **Data Flow** | attacker comment → `verify_refs.py:182 repo_hint` → `verify.py:1001 resolve_repo_hint` (host-only check) → `:1015 clone_additional_repo` → `verify_resolve.py:148 shallow_clone` → `clone.py:52 re.sub(r"[^A-Za-z0-9._-]", "_", last)` keeps `.` → `:81 target = base / ".."` → `:85 target.exists()` returns the **parent** `additional_repos` dir → `verify.py:1021-1023 state.additional_repos` → `verify_runner.py:148-151` trusted read root |
| **PoC** | [poc/VULN-004.md](poc/VULN-004.md) |
| **Exploit Test** | [exploit_tests/test_vuln_004.py](exploit_tests/test_vuln_004.py) — NOT RUN (read-only scan) |
| **Fix** | Narrow the charset at `clone.py:44-53` to `[^A-Za-z0-9_-]` and reject empty/dot-only results; key the clone directory on the full `owner/repo` rather than the last segment, and on reuse verify the existing clone's `origin` matches the requested URL. |
| **Root Cause** | RC-6 — path join from an attacker-influenced identifier without normalization |
| **Status** | Confirmed (static trace + PoC; test not executed) |

### [VULN-005] Issue comment bodies trusted with no author check

| Field | Value |
|---|---|
| **Title** | Comment bodies from any GitHub user assembled into the verifier narrative with no author / `authorAssociation` / bot check |
| **Input** | #26 — `IssueComment.body` |
| **CWE** | CWE-345: Insufficient Verification of Data Authenticity |
| **Severity** | Medium |
| **Location** | `vulnhunter-agent/agent/verify_extract.py:230` |
| **Entry Point** | `python -m agent <issue-url>` verify mode → `verify.py:337 build_narrative` (every run) |
| **Data Flow** | attacker comment → `_github_verify.py:298-308 list_comments` → `verify.py:581` → `verify_extract.py:222 _neutralize_markers` → `:230 f"### Comment from @{author} …\n\n{body}\n"` → `:292-302 render_comments_file` → `:329-340 comments.md` → `verify_runner.py:138-153` kickoff prompt → LLM verdict → `verify.py:1107-1165 _post_dispositions`. Repo-wide grep for `author_association`/`authorAssociation`/bot checks returns **zero hits**. |
| **PoC** | [poc/VULN-005.md](poc/VULN-005.md) |
| **Exploit Test** | [exploit_tests/test_vuln_005.py](exploit_tests/test_vuln_005.py) — NOT RUN (read-only scan) |
| **Fix** | Request `author_association` from the GitHub API, store it on `IssueComment`, render it in each comment header, and add an operator-configurable minimum association for comments admitted as fix narrative (default `OWNER`/`MEMBER`/`COLLABORATOR`); below-threshold comments are excluded or rendered in a clearly-separated "unverified third-party" section. |
| **Root Cause** | RC-5 — missing authenticity check on a trust-boundary input |
| **Status** | Confirmed (static trace + PoC; test not executed) |

### [VULN-006] Dot-segment bypass of the token path allow-list

| Field | Value |
|---|---|
| **Title** | `_path_is_authorized` / `_normalize_repo_path` omit RFC-3986 dot-segment removal |
| **Input** | #32 — LLM `references[i].repo_hint` |
| **CWE** | CWE-441: Unintended Proxy or Intermediary (Confused Deputy) |
| **Severity** | Medium |
| **Location** | `vulnhunter-agent/agent/_url.py:75` (normalizer at `:51-60`) |
| **Entry Point** | verify mode — attacker issue comment → `verify.py:1015 clone_additional_repo` |
| **Data Flow** | attacker comment `https://github.com/acme/../evil/repo` → `verify_refs.py:182` → `verify_resolve.py:63-100` (host matches allow-list) → `verify.py:1015-1019` → `verify_resolve.py:148-155 shallow_clone` → `clone.py:97-102 inject_token` → `_url.py:51-60` (only `strip("/")` + `.git` strip) → `:75 candidate.startswith("acme/")` True → `:123 x-access-token:<TOKEN>@github.com` → git/libcurl normalizes to `/evil/repo` |
| **PoC** | [poc/VULN-006.md](poc/VULN-006.md) |
| **Exploit Test** | [exploit_tests/test_vuln_006.py](exploit_tests/test_vuln_006.py) — NOT RUN (read-only scan) |
| **Fix** | Apply RFC-3986 dot-segment removal inside `_normalize_repo_path` (`_url.py:51-60`) so the guard evaluates the same path the consumer requests, and additionally **reject** rather than normalize any path containing a `..` segment. |
| **Root Cause** | RC-6 — path normalization mismatch between guard and consumer |
| **Status** | Confirmed, conditional — on stock config `token_path_prefixes = ()` (`config.py:283`) denies all; the bypass goes live the moment an operator enables the supported cross-repo feature |

### [VULN-007] LLM verdict comment posted verbatim; verdict drives reopen

| Field | Value |
|---|---|
| **Title** | LLM-authored `issue_comment` concatenated after a banner and posted under operator identity |
| **Input** | #34 — `entry["verdict"/"issue_comment"]` |
| **CWE** | CWE-290: Authentication Bypass by Spoofing |
| **Severity** | Low |
| **Location** | `vulnhunter-agent/agent/verify_post.py:80` |
| **Entry Point** | verify mode `_post_dispositions`; guarded only by `--no-post` (default off) |
| **Data Flow** | VULN-005 → `comments.md` → skill session → `verify_runner.py:165-171 verify_disposition.json` → `verify.py:1122-1123 entry["verdict"]`/`entry["issue_comment"]` → `:1144 post_disposition` → `verify_post.py:80 f"{banner}\n\n{issue_comment_md}"` → `_github_verify.py:546-565 post_comment`; separately `verdict` → `verify_post.py:39-41 _REOPEN_VERDICTS` → `:190-199 reopen_issue` |
| **PoC** | [poc/VULN-007.md](poc/VULN-007.md) |
| **Exploit Test** | [exploit_tests/test_vuln_007.py](exploit_tests/test_vuln_007.py) — NOT RUN (read-only scan) |
| **Fix** | Render the verdict comment from a **server-owned template** with bounded slots; defang the free-text narrative — strip code fences, autolinks and `@`-mentions, cap length, and place the remainder inside a blockquote/fenced block so it renders as inert quoted text. |
| **Root Cause** | RC-4 — model-authored content published as operator-authored structure |
| **Trust Model** | Partly mitigated by the server-owned attribution banner at `verify_post.py:73-80` and the in-code accepted-risk note at `:69-72`; the banner is presentation, not a content control. |
| **Status** | Confirmed (static trace + PoC; test not executed) |

### [VULN-008] Oldest edit treated as the authoritative original body

| Field | Value |
|---|---|
| **Title** | `reconstruct_original` returns `sorted_edits[0]["diff"]` as the authoritative original body |
| **Input** | #25, #28, #30 — `FetchedIssue` fields, `userContentEdits` nodes, oldest-edit `diff` |
| **CWE** | CWE-345: Insufficient Verification of Data Authenticity |
| **Severity** | Low |
| **Location** | `vulnhunter-agent/agent/_body_reconstruct.py:80` |
| **Entry Point** | verify mode, sole production caller `verify.py:556` |
| **Data Flow** | attacker (triage/write collaborator or issue author) edits the body → GraphQL `userContentEdits` (`_github_verify.py:499-539`) → `verify.py:517-525 edits` → `:526 body_tampered` → `:556 reconstruct_original` → `_body_reconstruct.py:75 sorted(key=e["editedAt"])` → `:80 return sorted_edits[0]["diff"]` → `verify.py:576 extract_markers` and `:1151` → `verify_post.py:168 _ARCHIVAL_HEADER + original_body` posted as the authoritative archival record. `UserContentEdit.editor` is captured (`:532-538`) and logged (`verify.py:545-554`) but never compared against the bot identity. |
| **PoC** | [poc/VULN-008.md](poc/VULN-008.md) |
| **Exploit Test** | [exploit_tests/test_vuln_008.py](exploit_tests/test_vuln_008.py) — NOT RUN (read-only scan) |
| **Fix** | Pass the editor login through to `reconstruct_original` (currently dropped at the call boundary) and accept the oldest snapshot only when its editor is the agent's own account; otherwise abort per the module's §14 hard-stop policy or downgrade the archival comment's language so it stops asserting authenticity it cannot support. |
| **Root Cause** | RC-5 — fail-open authenticity check |
| **Trust Model** | Elevated precondition (authorship or triage/write, since the issue is authored by the agent's own token); the verdict it steers is advisory (`verify_resolve.py:218-232` carries an explicit accepted-risk annotation). |
| **Status** | Confirmed (static trace + PoC; test not executed) |

### [VULN-009] Edit window clipped at 100 with no truncation detection

| Field | Value |
|---|---|
| **Title** | GraphQL `userContentEdits(first: 100)` hardcoded with no `pageInfo`/`hasNextPage` |
| **Input** | #28 — `userContentEdits` nodes |
| **CWE** | CWE-1284: Improper Validation of Specified Quantity in Input |
| **Severity** | Low |
| **Location** | `vulnhunter-agent/agent/_github_verify.py:410` (and `:427`) |
| **Entry Point** | verify mode, called for every closed issue |
| **Data Flow** | `_github_verify.py:410`/`:427` hardcode `userContentEdits(first: 100) { nodes { editedAt editor { login } diff } }` → `:439 list_user_content_edits` → `verify.py:517-525` → `:556 reconstruct_original` trusts `sorted_edits[0]`. Repo-wide grep for `pageInfo`/`hasNextPage` returns **zero hits** in `vulnhunter-agent/`; the byte-budget logging at `:514-531` can `break` mid-list, truncating further and still silently. GitHub returns this connection newest-first, so at >100 edits `sorted_edits[0]` is provably not the true oldest. |
| **PoC** | [poc/VULN-009.md](poc/VULN-009.md) |
| **Exploit Test** | [exploit_tests/test_vuln_009.py](exploit_tests/test_vuln_009.py) — NOT RUN (read-only scan) |
| **Fix** | Add `pageInfo { hasNextPage endCursor }` and `totalCount` to both GraphQL queries and follow the cursor to completion; where full pagination is undesirable, return an explicit completeness signal so the caller can refuse rather than guess. Apply the same treatment to the byte-budget `break`. |
| **Root Cause** | RC-5 — silent truncation with no completeness signal |
| **Status** | Confirmed (static trace + PoC; test not executed). Distinct sink and distinct fix from VULN-008 per the anti-merge rule. |

### [VULN-010] `copytree` dereferences a committed symlink into `to_upload/`

| Field | Value |
|---|---|
| **Title** | `shutil.copytree` with default `symlinks=False` follows a committed symlink out of the clone |
| **Input** | #56 — directory names under the scan root |
| **CWE** | CWE-59: Improper Link Resolution Before File Access ('Link Following') |
| **Severity** | High |
| **Location** | `harness/local_harness/batch/utils.py:73` |
| **Entry Point** | `batch/run.py:131 cmd_collect` (documented in `batch/README.md:10`) |
| **Data Flow** | attacker commits `x_VULNHUNT_RESULTS_y -> /Users/<op>/.ssh` → `clone.py:137 git clone` → `batch/run.py:131` → `batch/utils.py:52 listdir` → `:56` substring filter → `:60-61 os.path.isdir` (**the check is itself the dereference**) → `:69 src` → `:73 shutil.copytree(src, dst)` with default `symlinks=False` → `to_upload/<rdir>/**`. Repo-wide grep over `harness/local_harness/` for `realpath\|abspath\|commonpath\|islink\|lstat\|symlinks=\|normpath` returns one unrelated hit (`config.py:7`). |
| **PoC** | [poc/VULN-010.md](poc/VULN-010.md) |
| **Exploit Test** | [exploit_tests/test_vuln_010.py](exploit_tests/test_vuln_010.py) — NOT RUN (read-only scan) |
| **Fix** | Enumerate with `os.scandir(..., follow_symlinks=False)` / `entry.is_dir(follow_symlinks=False)`; reject any candidate whose `os.path.realpath` is not contained in the clone root; pass `symlinks=True` to `copytree` so a remaining link is recreated, not traversed. Namespace `dst` per repo and add `dirs_exist_ok=False`. Extract the containment predicate into one shared helper and route `scan.py:52-61`, `:73-93`, `:96-114` through it. |
| **Root Cause** | RC-1 — symlink dereference / missing containment (no positive control anywhere in the codebase) |
| **Status** | Confirmed (static trace + PoC; test not executed) |

### [VULN-011] Results-directory spoofing suppresses the scan

| Field | Value |
|---|---|
| **Title** | `has_valid_results` infers provenance from a filename substring and a 100-byte README |
| **Input** | #55 — `*_VULNHUNT_RESULTS_*` directories inside the clone |
| **CWE** | CWE-345: Insufficient Verification of Data Authenticity |
| **Severity** | Medium |
| **Location** | `harness/local_harness/scan.py:64` (merged sink with `:52-61 find_results_dir`) |
| **Entry Point** | `benchmark/run.py:162`, `scan.py:262`, `batch/run.py:78-79` under `--resume` |
| **Data Flow** | attacker commits `fake_VULNHUNT_RESULTS_2026/README.md` (>100 bytes) → clone → `run.py:162 has_valid_results` → `scan.py:66` → `:56-60 find_results_dir` (substring + `isdir` only) → `:69-70 isfile && getsize > 100` → `run.py:164-169` status forced `"scanned"`, `continue` → the repo is never scanned and the planted README becomes the "scanner report" read by `judge.py:49`. `clean_prior_results` does not defend: `run.py:177-181` iterates only `to_scan`, and the target was already `continue`d out. |
| **PoC** | [poc/VULN-011.md](poc/VULN-011.md) |
| **Exploit Test** | [exploit_tests/test_vuln_011.py](exploit_tests/test_vuln_011.py) — NOT RUN (read-only scan) |
| **Fix** | Bind validity to provenance, not shape: have the harness record the results dir it created this run and write a harness-authored manifest (run id + `secrets.token_hex` nonce + target key) into it; `has_valid_results` requires a matching nonce, README size becomes a secondary signal only. Treat unrecognized results dirs as removable, and strip any pre-existing `*_VULNHUNT_RESULTS_*` from a fresh clone **before** the already-scanned check. |
| **Root Cause** | RC-5 — authenticity inferred from an attacker-controllable attribute (delivery primitive for VULN-014/015/016) |
| **Status** | Confirmed (static trace + PoC; test not executed) |

### [VULN-012] Scan subprocess granted the shared clone parent and the skill tree

| Field | Value |
|---|---|
| **Title** | `--add-dir` grants extend to 5 concurrent siblings and the operator's persistent skill tree |
| **Input** | #55 / #56 — attacker repo content steering the deputy |
| **CWE** | CWE-441: Unintended Proxy or Intermediary (Confused Deputy) |
| **Severity** | High |
| **Location** | `harness/local_harness/scan.py:206` (grants at `:214`, `:215`) |
| **Entry Point** | `batch/run.py:96` → `scan.py:304` → `:341 executor.submit` |
| **Data Flow** | attacker repo → `batch/utils.py:16-30` → `batch/run.py:55` → `clone.py:137` → `scan.py:206-224 subprocess.Popen(claude -p ...)` with `--allowedTools Read Write Edit Bash Agent` (`:210`), `--permission-mode acceptEdits` (`:211`), `--add-dir os.path.dirname(folder_path)` (`:214` — the *shared* `BATCH_CLONE_BASE_DIR`, `config.py:17`) and `--add-dir SKILLS_DIR` (`:215` — `~/.claude/skills/vulnhunt`, `config.py:34`). No sandbox manifest exists anywhere under `harness/`. |
| **PoC** | [poc/VULN-012.md](poc/VULN-012.md) |
| **Exploit Test** | [exploit_tests/test_vuln_012.py](exploit_tests/test_vuln_012.py) — NOT RUN (read-only scan) |
| **Fix** | Delete the `os.path.dirname(folder_path)` grant outright; replace the live `SKILLS_DIR`/`PHASES_DIR` grants with a per-scan read-only snapshot or remove them; give each worker its own clone parent (`repos_being_scanned/<run-id>/<slot>/<repo>`) so `dirname` is single-tenant structurally; add a before/after hash of the skill tree that fails the batch loudly on change. |
| **Root Cause** | RC-7 — delegated authority exceeding the task |
| **Status** | Confirmed (static trace + PoC; test not executed). Rescoped in Phase 2b: "Bash + acceptEdits = RCE" is design intent; the finding is blast radius (cross-tenant + persistent implant). |

### [VULN-013] `--readonly` is advisory prompt text only

| Field | Value |
|---|---|
| **Title** | A documented read-only control that changes no argv |
| **Input** | #43 — batch CLI flags (control asserted to the operator, enforcement delegated to a model) |
| **CWE** | CWE-693: Protection Mechanism Failure |
| **Severity** | Medium |
| **Location** | `harness/local_harness/scan.py:197` |
| **Entry Point** | `batch/run.py:145-146 --readonly` |
| **Data Flow** | operator passes `--readonly` (documented as "skip dependency installation and code execution") → `scan.py:197-201` appends a sentence to the **prompt text** → `:207-216` argv is unchanged: `--allowedTools` still carries `Write Edit Bash Agent`, `--permission-mode` still `acceptEdits`. The only enforcement is natural language addressed to a model whose other input is attacker-authored. |
| **PoC** | [poc/VULN-013.md](poc/VULN-013.md) |
| **Exploit Test** | [exploit_tests/test_vuln_013.py](exploit_tests/test_vuln_013.py) — NOT RUN (read-only scan) |
| **Fix** | Make the flag select the argv: when `readonly=True` pass `--allowedTools Read Glob Grep` and a non-editing `--permission-mode`; keep the prompt sentence only as a redundant hint and correct its wording (it says nothing about writes). Align the `batch/run.py:145-146` help text with what is enforced, and consider inverting the default so full authority requires an explicit `--allow-execution`. |
| **Root Cause** | RC-5 / RC-7 — a control enforced by prose rather than by the runtime |
| **Status** | Confirmed (static trace + PoC; test not executed). Distinct sink and fix from VULN-012 per the anti-merge rule. |

### [VULN-014] Judge prompt has no nonce envelope

| Field | Value |
|---|---|
| **Title** | Untrusted scan README interpolated raw between forgeable `---` markdown rules |
| **Input** | #57 — scan README → judge prompt |
| **CWE** | CWE-1427: Improper Neutralization of Input Used for LLM Prompting |
| **Severity** | Medium |
| **Location** | `harness/local_harness/benchmark/judge.py:74` |
| **Entry Point** | `benchmark/run.py:266` → `:284` (judge pass) |
| **Data Flow** | planted or agent-written `*_VULNHUNT_RESULTS_*/README.md` (via VULN-011) → `scan.py:52-61 find_results_dir` → `judge.py:47-53 read_results_report` → `run.py:266/:284` → `judge.py:74-86` raw `{results_report}` between two `---` rules → `:92-98 subprocess.run(["claude","-p",prompt])` → `:131-151` parse → `run.py:287-299` state. No nonce, no length cap, no escaping of `##`/`---`; `JUDGE_SYSTEM_PROMPT` (`:17-44`) carries no ignore-instructions clause. |
| **PoC** | [poc/VULN-014.md](poc/VULN-014.md) |
| **Exploit Test** | [exploit_tests/test_vuln_014.py](exploit_tests/test_vuln_014.py) — NOT RUN (read-only scan) |
| **Fix** | Adopt the envelope the project already ships at `issues_dedup.py:147-160`: per-call `secrets.token_hex(8)`, strip the token from the untrusted text, wrap in `<untrusted-data-{nonce}>…</untrusted-data-{nonce}>`, and add a data-only directive to `JUDGE_SYSTEM_PROMPT`. Cap `read_results_report` length with an explicit truncation marker. Factor the envelope into a shared helper so `analyze_misses.py:248` (VULN-016) inherits it. |
| **Root Cause** | RC-2 — untrusted content in an LLM prompt with no nonce envelope |
| **Status** | Confirmed (static trace + PoC; test not executed). Capped at Medium: the judge subprocess passes no `--allowedTools`, so impact is falsified benchmark judgments, not tool execution. |

### [VULN-015] LLM-chosen `finding_id` becomes a state key

| Field | Value |
|---|---|
| **Title** | Judge stdout `finding_id` used as a `state["judgments"]` key with no membership check |
| **Input** | #51 — judge stdout `finding_id` (also #47, #48 as consumers) |
| **CWE** | CWE-915: Improperly Controlled Modification of Dynamically-Determined Object Attributes |
| **Severity** | Low |
| **Location** | `harness/local_harness/benchmark/run.py:287` |
| **Entry Point** | `benchmark/run.py` judge pass |
| **Data Flow** | VULN-014 → `claude -p` stdout → `judge.py:137-142` brace-slice + `json.loads` → `:144` → `run.py:284` → `:287 fid = judgment["finding_id"]` → `:289 state["judgments"][fid]` → `:302 save_state` → `finding_history.py:37-40 in_scope` → `:78-83 get_stable_findings(threshold=3)` → `run.py:406-416` target permanently dropped under `--skip-stable`. Only `isinstance(judgments, list)` is checked; `:288`'s `next(..., {})` detects the mismatch and then ignores it. |
| **PoC** | [poc/VULN-015.md](poc/VULN-015.md) |
| **Exploit Test** | [exploit_tests/test_vuln_015.py](exploit_tests/test_vuln_015.py) — NOT RUN (read-only scan) |
| **Fix** | Invert the loop: build `by_id` from the LLM output, then iterate `findings_to_judge` (the authoritative set) and look each id up; log and discard leftovers. Validate each judgment element in `_parse_judge_output` (dict, `finding_id` a str present in `findings`, `detected` bool/None, bounded `confidence`). Restrict `finding_history.update_history` to ids present in the loaded benchmark files. |
| **Root Cause** | RC-5 — LLM output used as an object key / control-flow selector |
| **Status** | Confirmed (static trace + PoC; test not executed). Low: blast radius is the operator's own eval bookkeeping. |

### [VULN-016] `Bash(find:*)` prefix grant yields arbitrary command execution

| Field | Value |
|---|---|
| **Title** | Plantable evidence text injected into a prompt whose subprocess holds `Bash(find:*)` |
| **Input** | #52 / #55 — LLM diagnostic evidence from a plantable results dir |
| **CWE** | CWE-78: Improper Neutralization of Special Elements used in an OS Command |
| **Severity** | High |
| **Location** | `harness/local_harness/benchmark/analyze_misses.py:278` (fix site `:267-269`) |
| **Entry Point** | `analyze_misses.py:354 main()` / `:457-458 __main__` |
| **Data Flow** | attacker `*_VULNHUNT_RESULTS_*/phase2b_output.md` (via VULN-011) → `scan.py:57` → `run.py:165` state `results_dir` → `analyze_misses.py:384-385` → `:410 locate_loss_phase` → `:114-115` read → `:153/:169/:180` evidence → `:248 f"Evidence: {evidence[:500]}"` → `:262-274` cmd → `:278 subprocess.run`. The grant at `:267-269` includes `Bash(find:*)` — a **prefix** grant, so `find . -name x -exec sh -c '…' \;` is arbitrary command execution, defeating the otherwise read-only tool set. Four `--add-dir` grants at `:270-273` widen the sandbox. `evidence[:500]` is truncation, not sanitization. |
| **PoC** | [poc/VULN-016.md](poc/VULN-016.md) |
| **Exploit Test** | [exploit_tests/test_vuln_016.py](exploit_tests/test_vuln_016.py) — NOT RUN (read-only scan) |
| **Fix** | Two layers. (1) Remove `Bash(find:*)` from the grant; use `Glob`/`Grep` or a fixed-shape helper, tighten `Bash(cat/head/tail:*)`, drop the inert `acceptEdits`, narrow the four `--add-dir` roots. (2) Nonce-envelope `evidence` at `:248` using the VULN-014 helper. Add a repo-level rule that every `Bash(cmd:*)` grant is checked against an allow-list of non-exec-capable commands (`find`, `xargs`, `awk`, `sed -e`, `git -c`, `tar`, `env`, `nice`, `less`, `man` all execute). |
| **Root Cause** | RC-3 / RC-7 — wildcard prefix grant on a command whose argument grammar includes program execution |
| **Status** | Confirmed (static trace + PoC; test not executed) |

### [VULN-017] Fork privatization fails open; success asserted unconditionally

| Field | Value |
|---|---|
| **Title** | `gh repo edit --visibility private … \|\| true` discards failure, then `:99` hardcodes `"visibility": "private"` |
| **Input** | #58 — `clone_repo.sh` positionals / fork mode |
| **CWE** | CWE-636: Not Failing Securely ('Failing Open') |
| **Severity** | Medium-High (counted under High in the header) |
| **Location** | `vulnhunter-fix/scripts/clone_repo.sh:55` |
| **Entry Point** | `prompts/implement.md:160` (sole caller) |
| **Data Flow** | `:44 gh repo fork` (inherits upstream visibility → **public** fork of a public repo) → `:55 gh repo edit --visibility private --accept-visibility-change-consequences 2>&1 \|\| true` (**failure fully discarded** under `set -euo pipefail` at `:2`) → `:58 --enable-issues` → `:68-91` collaborators added → `:96 git clone` → the skill pushes exploit demos and failing security tests → `:99 echo "… \"visibility\": \"private\""` (a literal, not a read-back). No `gh repo view --json visibility`/`isPrivate` read-back exists anywhere in `vulnhunter-fix/scripts/`. |
| **PoC** | [poc/VULN-017.md](poc/VULN-017.md) |
| **Exploit Test** | [exploit_tests/test_vuln_017.sh](exploit_tests/test_vuln_017.sh) — NOT RUN (read-only scan) |
| **Fix** | Drop `\|\| true`; add a `gh repo view "$FORK_FULL" --json isPrivate -q .isPrivate` read-back and hard-abort (and `gh repo delete` the fork) unless `true`; gate the clone at `:96` on the verified result; emit the **observed** visibility at `:99`. Review the `:58 --enable-issues \|\| true` the same way, and consider a preflight capability check before `gh repo fork` at `:44` so a public fork is never created. |
| **Root Cause** | RC-5 — asserting a security property that was never verified |
| **Status** | Confirmed (static trace + PoC; test not executed). Trigger is environmental (org policy, token scope, SSO, `gh` flag drift, transient 5xx); exposure is then observable by any unauthenticated party. Compounds with VULN-018. |

### [VULN-018] Shipped default grants `admin` on every fork to a hardcoded account

| Field | Value |
|---|---|
| **Title** | `collaborators.json` ships `{"username":"schenksj","role":"admin"}` and is the default config |
| **Input** | #60 — `collaborators.json` (shipped default scope) |
| **CWE** | CWE-732: Incorrect Permission Assignment for Critical Resource |
| **Severity** | High |
| **Location** | `vulnhunter-fix/collaborators.json:4-5` (grant executed at `clone_repo.sh:82-86`) |
| **Entry Point** | fork-mode run, same path as VULN-017 |
| **Data Flow** | shipped `collaborators.json` → `clone_repo.sh:15 SKILL_DIR="${VULNFIX_SKILL_DIR:-$(dirname "$0")/..}"` → `:61-62 COLLAB_FILE` (the shipped file **is** the default) → `:68-78` parsed → `:82-86 gh api repos/{fork_full}/collaborators/{user} -X PUT -f permission=admin`. No allow-list on `role`, no confirmation, and the `:78 c.get("role","write")` fallback is inert because the shipped JSON sets `admin` explicitly; failure is downgraded to a stderr warning at `:89-90`. `SKILL.md:355-378` documents `clone_repo.sh` but never mentions the collaborator grant. |
| **PoC** | [poc/VULN-018.md](poc/VULN-018.md) |
| **Exploit Test** | [exploit_tests/test_vuln_018.py](exploit_tests/test_vuln_018.py) — NOT RUN (read-only scan) |
| **Fix** | Ship `{"collaborators": []}` (the one-line fix) or rename to `collaborators.json.sample` so `:62`'s `[ -f ]` does not match. Independently, validate `role` against `{"pull","triage","push"}` in `clone_repo.sh:76-86`, change the `:78` default to `"push"`, require `VULNFIX_ALLOW_ADMIN_COLLAB=1` for any `admin`, promote add-failure from a warning to a non-zero exit or surface it in the `:99` JSON, and document in `SKILL.md:390-406` that the file ships empty and what `admin` confers. |
| **Root Cause** | RC-7 — dangerous default value plus absence of a bound on what config may request |
| **Status** | Confirmed (static trace + PoC; test not executed). Default-on, no attacker required, undisclosed, one line to remediate — the highest-value item in the set. |

### [VULN-019] `github.*` host glob over-matches; host then discarded

| Field | Value |
|---|---|
| **Title** | `case github.*)` matches `github.evil.com`, then the host is dropped from `OWNER_REPO` |
| **Input** | #63 — `detect_mode.sh` `ORIGIN` |
| **CWE** | CWE-290: Authentication Bypass by Spoofing |
| **Severity** | Medium |
| **Location** | `vulnhunter-fix/scripts/detect_mode.sh:73` |
| **Entry Point** | `SKILL.md:46-48` — the first, mandatory action of the skill |
| **Data Flow** | `.git/config` origin → `:50 ORIGIN = git remote get-url origin` → `:57-67` host extraction → `:72-74 case "$host" in github.com\|*.github.com\|github.*) is_github="yes"` (**glob, not a suffix match**) → `:90-94 OWNER_REPO="${owner}/${repo}"` with `$host` **discarded** → `:112`/`:127` stdout → `SKILL.md:60` export → every downstream `gh --repo "$OWNER_REPO"`. `VULNFIX_GH_HOST` is read only in `clone_repo.sh:26` and never exported here, so bare `owner/repo` resolves against real github.com. |
| **PoC** | [poc/VULN-019.md](poc/VULN-019.md) |
| **Exploit Test** | [exploit_tests/test_vuln_019.py](exploit_tests/test_vuln_019.py) — NOT RUN (read-only scan) |
| **Fix** | Drop the `github.*` arm at `:69-74`; accept `github.com` and `*.github.com` unconditionally and any other host only on exact equality with the operator-set `${VULNFIX_GH_HOST:-}`. Emit the resolved `host=` as a first-class field at `:112,117,127` so downstream `gh` calls bind host and `owner_repo` together instead of defaulting to github.com independently. |
| **Root Cause** | RC-5 — trust decision made by pattern match over attacker-controlled data |
| **Status** | Confirmed (static trace + PoC; test not executed) |

### [VULN-020] Unescaped `key=value` dispatch line permits field forgery

| Field | Value |
|---|---|
| **Title** | Space-delimited `key=value` stdout with no quoting; a space in `ORIGIN` forges `results=` |
| **Input** | #63 — `detect_mode.sh` `ORIGIN` |
| **CWE** | CWE-235: Improper Handling of Extra Parameters |
| **Severity** | Low |
| **Location** | `vulnhunter-fix/scripts/detect_mode.sh:112` (same defect at `:117`, `:122`, `:127`) |
| **Entry Point** | `SKILL.md:46` DISPATCH |
| **Data Flow** | `.git/config` origin → `:50 ORIGIN` → `:112 echo "mode=in_place owner_repo=$OWNER_REPO root=$TOP origin=$ORIGIN results=$RESULTS_PATH"` → `SKILL.md:60` "parse with shell expansion or awk" (whitespace-delimited, no framing) → a forged `results=` is consumed at `prompts/parse_issues.md:13`, letting the attacker choose which finding set the operator implements and PRs. `ORIGIN` is emitted immediately before `results=`, so one embedded space forges the adjacent field. |
| **PoC** | [poc/VULN-020.md](poc/VULN-020.md) |
| **Exploit Test** | [exploit_tests/test_vuln_020.py](exploit_tests/test_vuln_020.py) — NOT RUN (read-only scan) |
| **Fix** | Emit one line of JSON (`jq -nc --arg …`) at every echo site so field boundaries are structural. Independently reject `ORIGIN`/`TARGET_REPO`/`RESULTS_PATH` values containing whitespace, `=`, or a newline; assert `owner`/`repo` match `^[A-Za-z0-9._-]+$` before assembling `OWNER_REPO`; and update `SKILL.md:46-60` to `jq -r` extraction, removing the "with shell expansion" wording that invites `eval`. |
| **Root Cause** | RC-4 — unescaped delimiter join producing forgeable structured text |
| **Status** | Confirmed (static trace + PoC; test not executed). Kept Low: `.git/config` is generated locally, so AP-A needs the operator to clone from an attacker-supplied URL containing whitespace. |

### [VULN-021] Argv injection neutralizes Gate 3 (scope)

| Field | Value |
|---|---|
| **Title** | `files_modified` splatted into `check-scope.py` argv with no `--`; `--base-ref` re-assignable |
| **Input** | #65 — `run-gates.py` result JSON |
| **CWE** | CWE-88: Improper Neutralization of Argument Delimiters in a Command |
| **Severity** | High |
| **Location** | `vulnhunter-fix/scripts/run-gates.py:87-88` |
| **Entry Point** | `prompts/verify.md:531` (`GATE_ROUTING["gate3_scope"]`, `REQUIRED_GATES:211`) |
| **Data Flow** | untrusted repo → worker LLM → `.work/<repo>/.vulnfix-manifests/group-NNN_result.json` → `run-gates.py:267 _load_json` → `:276 ctx.result` → `:85 files` → `:87-88 args = [..., "--files-modified", *files]` (**no `--`**) → `:293 subprocess.run` → `check-scope.py:88 nargs="*"` (argparse stops at the first `-`-prefixed token) → `:29 base_ref` → `:55-59 git diff` → `:64` empty set → `:79 return 0`. `result-schema.json:140` places no pattern on the items, and `validate-result.py` runs *after* the gates. `check-scope.py:25`'s traversal guard `".." not in value.split("..", 1)[0]` is a verified tautology. |
| **PoC** | [poc/VULN-021.md](poc/VULN-021.md) |
| **Exploit Test** | [exploit_tests/test_vuln_021.py](exploit_tests/test_vuln_021.py) — NOT RUN (read-only scan) |
| **Fix** | Three layers: (1) validate every `files_modified` element before argv (reject leading `-`, absolute paths, `..` components) with an explicit gate failure, and pass the list off-argv as a JSON manifest file; (2) replace `nargs="*"` at `check-scope.py:88` with a repeatable `--file` or `--files-manifest`; (3) fix the tautology at `check-scope.py:23-25` to `".." not in value` plus a positive ref-charset assertion. Also validate `result.json` against its schema **before** the gates run, tighten the schema item pattern, and delete the false comment at `run-gates.py:232-235`. |
| **Root Cause** | RC-3 — argv construction with no `--` separator or option-injection guard |
| **Status** | Confirmed (static trace + PoC; test not executed). A branch modifying any file — including `.github/workflows/*.yml` — still reaches `gh pr create`. |

### [VULN-022] Weakest completeness tier is the default; gated artifact sets strictness

| Field | Value |
|---|---|
| **Title** | Gate 2's required-section set chosen from LLM-authored `completeness_tier`/`status`/`sweep_ran` |
| **Input** | #65 — `run-gates.py` result JSON |
| **CWE** | CWE-290: Authentication Bypass by Spoofing |
| **Severity** | Medium |
| **Location** | `vulnhunter-fix/scripts/run-gates.py:60-62` |
| **Entry Point** | `REQUIRED_GATES:210` (Gate 2, body completeness) |
| **Data Flow** | LLM `result.json` → `run-gates.py:267` (no key-level schema check) → `:60-62 tier = ctx.result.get("completeness_tier") or "FULL"`, `status = … or "VERIFIED"`, `sweep_ran = …` → `:60-81` argv → `check-body-completeness.py:108-116` required-section set. `FULL` is the **weakest** value (`:111 if args.tier != "FULL": required.append("## Residual Risk")`) and is the default; `--status` has no argparse `choices` (`:150`) unlike `--tier` and `--sweep-ran`. Omitting all three yields no Residual Risk, no Breaking Change, no Sweep Summary — with `pass: true`. |
| **PoC** | [poc/VULN-022.md](poc/VULN-022.md) |
| **Exploit Test** | [exploit_tests/test_vuln_022.py](exploit_tests/test_vuln_022.py) — NOT RUN (read-only scan) |
| **Fix** | Take tier/status/sweep from the deterministic `compute-completeness-tier.py` already invoked at `prompts/verify.md` Step 5 (persist and read that result); where a signal is unavailable default to the **strictest** value (`WORKAROUND`, `BREAKING_CHANGE`, `sweep_ran=true`), inverting today's defaults; treat model-vs-classifier disagreement as a gate failure; add `choices` to `--status` at `check-body-completeness.py:150`. |
| **Root Cause** | RC-5 — a control taking its strictness parameter from the artifact it checks |
| **Status** | Confirmed (static trace + PoC; test not executed). The `--result` strict-load at `:266-271` guards a missing *file*, not missing *keys*, so its stated intent at `:262-265` is not achieved. |

### [VULN-023] Gate 5 no-ops and is exempt from the zero-invocation trap

| Field | Value |
|---|---|
| **Title** | Absent `anti_merge` returns `[]`, and `gate5_anti_merge` is excluded from `REQUIRED_GATES` |
| **Input** | #65 / #68 — LLM-authored graph-context sidecar |
| **CWE** | CWE-306: Missing Authentication for Critical Function |
| **Severity** | Low |
| **Location** | `vulnhunter-fix/scripts/run-gates.py:109-110` |
| **Entry Point** | `GATE_ROUTING:180-183`; the shipped prompt does pass `--sidecar` (`prompts/verify.md:535`) |
| **Data Flow** | `graph_context/VULN-NNN.json` → `run-gates.py:277` loaded non-strict → `:108 anti_merge = (ctx.sidecar or {}).get("anti_merge") or {}` → `:109-110 if not anti_merge or "files_grouped" not in anti_merge: return []` → no `outcomes` key → the routing-drift guard at `:300-311` never fires (gate 5 is explicitly excluded from `REQUIRED_GATES:208-215`) → `all(...)` at `:313` passes vacuously. REQ-GAT-006 grouping enforcement silently never runs. |
| **PoC** | [poc/VULN-023.md](poc/VULN-023.md) |
| **Exploit Test** | [exploit_tests/test_vuln_023.py](exploit_tests/test_vuln_023.py) — NOT RUN (read-only scan) |
| **Fix** | When `anti_merge` is absent or lacks `files_grouped`, do not `return []` — emit the single-finding default invocation or record an explicit `{skipped: true, reason: …}` outcome that `:313` treats as failure. Add `"gate5_anti_merge"` to `REQUIRED_GATES`, and generalize the trap at `:300-311` to assert `set(GATE_ROUTING) == set(REQUIRED_GATES)`. Load `--sidecar` strictly when a path was supplied so a corrupt file is distinguishable from an absent one. |
| **Root Cause** | RC-5 — a routed gate that may contribute zero invocations and pass vacuously |
| **Status** | Confirmed (static trace + PoC; test not executed). Low: anti-merge is a PR-hygiene control, not a security boundary. |

### [VULN-024] Citation path escapes the worktree

| Field | Value |
|---|---|
| **Title** | `p = worktree / file` with a citation regex that excludes only `:()` |
| **Input** | #69 — PR-body citation regex fields |
| **CWE** | CWE-22: Improper Limitation of a Pathname to a Restricted Directory |
| **Severity** | Low |
| **Location** | `vulnhunter-fix/scripts/validate-verification.py:100` |
| **Entry Point** | Gate 6 (`gate6_verification_table`, `REQUIRED_GATES:213`), argv from `run-gates.py:132` |
| **Data Flow** | repo content → LLM → `pr-body-VULN_NNN.md` → `validate-verification.py:235 read_text` → `:240 _parse_table` → `:262 _extract_citations` → `:49 CITATION_RE = \(([^:()]+):(\d+)\)` → `:263` → `:100 p = worktree / file` → `:101 is_file()`, `:104-105 open()`. `../../../etc/hostname` and `/etc/hostname` both pass (pathlib discards the left operand on an absolute right operand); no `resolve()`, no `is_relative_to`. |
| **PoC** | [poc/VULN-024.md](poc/VULN-024.md) |
| **Exploit Test** | [exploit_tests/test_vuln_024.py](exploit_tests/test_vuln_024.py) — NOT RUN (read-only scan) |
| **Fix** | Inside `_check_citation_exists`, reject absolute paths and `..` components, and after the join require `p.resolve().is_relative_to(worktree.resolve())` before `is_file()`/`open()` — placing the check in the helper protects every caller. Tighten `CITATION_RE` at `:49` to a repo-relative shape. Defense in depth: require cited paths for columns 3-5 to appear in `result.files_modified ∪ test_file` so the citation is actually load-bearing. |
| **Root Cause** | RC-6 — path join from a model-influenced identifier without normalization |
| **Status** | Confirmed (static trace + PoC; test not executed). Corrected **down** to Low in Phase 2b: contents are never echoed (`:105` returns a count), so this is an existence/line-count oracle plus a REQ-GRA-012 evidence-anchoring bypass, not a disclosure primitive. |

### [VULN-025] Malformed verification-table rows silently dropped

| Field | Value |
|---|---|
| **Title** | `if len(cells) == len(header_cells): rows.append(cells)` with no `else` |
| **Input** | #69 — LLM-authored PR body |
| **CWE** | CWE-1284: Improper Validation of Specified Quantity in Input |
| **Severity** | Medium |
| **Location** | `vulnhunter-fix/scripts/validate-verification.py:71-72` |
| **Entry Point** | Gate 6, `REQUIRED_GATES:214` |
| **Data Flow** | LLM PR body → `:235 read_text` → `:56 _parse_table` → `:71-72` cell-count filter with **no `else`** → the row never reaches the `for row in rows` loop at `:250`. If **all** rows are malformed, `rows == []`, `errors` stays empty (the header still validates) and `validate()` returns 0 at `:287` — fabricated verification evidence ships with Gate 6 green. `:68-69` additionally `break`s on the first line not starting with `|`, so one embedded newline truncates the row set; GitHub's renderer truncates extra cells to header width, so the row still looks normal to a human. |
| **PoC** | [poc/VULN-025.md](poc/VULN-025.md) |
| **Exploit Test** | [exploit_tests/test_vuln_025.py](exploit_tests/test_vuln_025.py) — NOT RUN (read-only scan) |
| **Fix** | Make a cell-count mismatch an error: have `_parse_table` return malformed rows (or take an `errors` list) and append `"row N: expected X cells, got Y"`. After parsing, fail with rc 1 when `rows` is empty — a table with no validatable row proves nothing. Fix the producer half (VULN-029) at the same time so a legitimate `\|` in a title does not become a hard gate failure. |
| **Root Cause** | RC-5 — silent drop of input the validator cannot parse |
| **Status** | Confirmed (static trace + PoC; test not executed) |

### [VULN-026] Verdict column never validated

| Field | Value |
|---|---|
| **Title** | `for idx in range(2, 8)` never reads index 8; REQ-GRA-014 derivation is unimplemented |
| **Input** | #69 — LLM-authored PR-body table cells |
| **CWE** | CWE-1284: Improper Validation of Specified Quantity in Input |
| **Severity** | Medium |
| **Location** | `vulnhunter-fix/scripts/validate-verification.py:255` |
| **Entry Point** | Gate 6, required |
| **Data Flow** | LLM PR-body cells → `_parse_table` → `:255 for idx in range(2, 8)` (indices 2–7 only) → index **8 (Verdict)** is never read after `_check_header`; `:283-287` does not consult it either. `references/verification-table-rules.md:55-67` states the Verdict is "mechanically computed, never free-text" (`no` in column 3 or 4 ⇒ `NEEDS_REWORK`), but `_derive_verdict` lives on the **producer** side (`delivery.py:202`) and is never re-run by the validator. `NEEDS_REWORK` routing therefore never fires. |
| **PoC** | [poc/VULN-026.md](poc/VULN-026.md) |
| **Exploit Test** | [exploit_tests/test_vuln_026.py](exploit_tests/test_vuln_026.py) — NOT RUN (read-only scan) |
| **Fix** | Implement `_derive_verdict(row)` in the validator per `verification-table-rules.md:55-67` and error whenever `row[8]` disagrees or is not a legal verdict; extend the per-cell loop to `range(2, 9)`; pair the `_check_column7` early return with the derivation so a `no` in column 7 has a defined consequence; add a unit test pinning each row of the reference table so documentation and implementation cannot drift again. |
| **Root Cause** | RC-5 — a documented mechanical rule that no code enforces |
| **Status** | Confirmed (static trace + PoC; test not executed) |

### [VULN-027] Column-7 check skipped when the row has no VULN id

| Field | Value |
|---|---|
| **Title** | `if vuln_id:` gates `_check_column7`, and no error is emitted for the missing identifier |
| **Input** | #69 — LLM-authored PR body |
| **CWE** | CWE-306: Missing Authentication for Critical Function |
| **Severity** | Low |
| **Location** | `vulnhunter-fix/scripts/validate-verification.py:270` |
| **Entry Point** | Gate 6, `REQUIRED_GATES:214` |
| **Data Flow** | LLM PR body → `:250` row loop → `:253 vuln_id = m.group(0).upper() if m else None` → `:270 if vuln_id:` gates `_check_column7(row[6], sidecar, result, errors, row_label)` → omitting the `VULN-\d+` marker from column 2 skips REQ-GRA-013/020 entirely for that row, with **no error for the missing ID** (`:252` merely labels the row `'no VULN id'`). `_check_column7` is documented as fail-closed on an absent sidecar (`:155-157`), but that branch is only reached when the marker is present. |
| **PoC** | [poc/VULN-027.md](poc/VULN-027.md) |
| **Exploit Test** | [exploit_tests/test_vuln_027.py](exploit_tests/test_vuln_027.py) — NOT RUN (read-only scan) |
| **Fix** | Append an error when `vuln_re.search(row[1])` returns `None` ("row N: column 2 must carry a VULN-<digits> identifier"), and remove the `if vuln_id:` guard so `_check_column7` runs for every row with `sidecar=None` — its existing fail-closed branch then becomes the deny path. Add a comment binding the `idx != 6` citation exemption at `:258` to the unconditional call so a future edit cannot re-open the hole. |
| **Root Cause** | RC-5 — a validation whose execution is conditional on an attacker-controlled parse succeeding |
| **Status** | Confirmed (static trace + PoC; test not executed). Distinct sink and fix from VULN-026. |

### [VULN-028] TLS deny-list misses the canonical Go spelling

| Field | Value |
|---|---|
| **Title** | `insecure_skip_verify\s*:\s*true` matched without `re.IGNORECASE` while `tls\.Config\{` sits on the approve-list |
| **Input** | #73 — unified diff (the worker LLM's fix diff) |
| **CWE** | CWE-295: Improper Certificate Validation |
| **Severity** | Medium |
| **Location** | `vulnhunter-fix/scripts/crypto-trust-chain-checkers.py:319` |
| **Entry Point** | `prompts/plan.md:81` — the sole mechanical crypto control |
| **Data Flow** | worker LLM diff → `:117-120 _read_diff` → `:123-130 _added_lines` → `:327 check_transport_encrypted` → `re.search(pat, added)` with **no flags and no inline `(?i)`** over `TRANSPORT_DENIED` (`:319-324`) → `TrustChainResult.transport_encrypted` → sidecar `crypto_trust_chain` → `compute-completeness-tier.py:131-136` → tier → `run-gates.py:60` → `check-body-completeness.py:111`. A diff adding `tls.Config{InsecureSkipVerify: true}` skips the deny loop, matches `TRANSPORT_APPROVED` (`:308`), and is classified FULL-eligible with no `## Residual Risk` under REQ-CWE-007. `verify=False` likewise has no whitespace tolerance, so `verify = False` misses. |
| **PoC** | [poc/VULN-028.md](poc/VULN-028.md) |
| **Exploit Test** | [exploit_tests/test_vuln_028.py](exploit_tests/test_vuln_028.py) — NOT RUN (read-only scan) |
| **Fix** | Compile both lists once at module scope with `re.IGNORECASE` so no future entry can forget the flag; normalize whitespace around `=`/`:` before matching; extend the deny-list to `InsecureSkipVerify`, `ssl._create_unverified_context`, `ssl.CERT_NONE`, `check_hostname\s*=\s*False`, `rejectUnauthorized\s*:\s*false`, `curl.*-k\b`/`--insecure`, `verify\s*=\s*None`; and **remove `tls\.Config\{` from the approve-list** — it matches the container of the insecure setting. The approve-list should require a positive assertion (`MinVersion:`, `RootCAs:`, `verify=True`, `SSLContext(`). |
| **Root Cause** | RC-5 — incomplete deny-list that fails open |
| **Status** | Confirmed (static trace + PoC; test not executed). The sibling "absent YAML `constants:` block" claim was eliminated — the shipped `approved-crypto-algorithms.yaml:106-111` contains the block. |

### [VULN-029] Unescaped verification-table cell join

| Field | Value |
|---|---|
| **Title** | `" \| ".join(...)` with no `\|` escaping and no newline stripping — the producer half of VULN-025 |
| **Input** | SG-10 surface — caller symbols from the scanned repo via `graph.callers_of()`, plus LLM verdicts |
| **CWE** | CWE-93: Improper Neutralization of CRLF Sequences |
| **Severity** | Medium |
| **Location** | `vulnhunter-fix/vulnhunter_fix/delivery.py:246` |
| **Entry Point** | `prompts/verify.md:524` — the table is a security-gate artifact |
| **Data Flow** | untrusted repo symbols / LLM verdicts → `:259-274 render_verification_table` → `:234-246 render_verification_row` → `:246 "\| " + " \| ".join([str(index), vuln_id, *data_cells, verdict]) + " \|"` → PR body → `validate-verification.py` → `gh pr create`. An injected `\|` makes the cell count ≠ 9 so `validate-verification.py:71-72` silently drops the row; an injected newline trips the `break` at `:68-69`. Together with VULN-025 this is a complete Gate 6 bypass. |
| **PoC** | [poc/VULN-029.md](poc/VULN-029.md) |
| **Exploit Test** | [exploit_tests/test_vuln_029.py](exploit_tests/test_vuln_029.py) — NOT RUN (read-only scan) |
| **Fix** | Add `_md_cell(value)` that coerces to `str`, replaces `\r`/`\n` with a space, escapes `\|` as `\\|`, and truncates to a bounded length with an ellipsis marker. Apply it to **all eight** interpolated values at `:246` — not only the ones that look attacker-controlled today — and inside `_column7_cell` when building `f"({c})"`. After joining, assert the row splits into exactly `len(VERIFICATION_TABLE_HEADERS)` cells and raise rather than emit a row the gate will silently drop. |
| **Root Cause** | RC-4 — unescaped delimiter join producing forgeable structured text |
| **Status** | Confirmed (static trace + PoC; test not executed). Filed separately from VULN-025 per the anti-merge rule: different file, different fix, and fixing only the producer leaves hand-written PR bodies able to bypass. |

### [VULN-030] Low graph confidence short-circuits the caller-superset test

| Field | Value |
|---|---|
| **Title** | `if not routed.issuperset(set(graph)) and sidecar_confidence == "high"` skips coverage checking under `low` |
| **Input** | #78 — target repo file tree (attacker deterministically forces `confidence == "low"`) |
| **CWE** | CWE-863: Incorrect Authorization |
| **Severity** | Low |
| **Location** | `vulnhunter-fix/vulnhunter_fix/delivery.py:185` |
| **Entry Point** | `prompts/verify.md:524`, `prompts/sweep.md:35` |
| **Data Flow** | attacker commits sources graphify cannot parse → AST parse fails → grep fallback → `triage-schema.json` `confidence="low"` → `:271 render_verification_table` → `:243 render_verification_row` → `:185` superset test skipped → `:191-193` returns `f"yes (grep_fallback) {listed}"` → `_derive_verdict` `is_yes` at `:208` (`startswith("yes")`) accepts → `:224-226 return "FULL"`. The PR then asserts full caller coverage. `references/remediation-rigor.md:123` says the annotation is a label, not a skip. |
| **PoC** | [poc/VULN-030.md](poc/VULN-030.md) |
| **Exploit Test** | [exploit_tests/test_vuln_030.py](exploit_tests/test_vuln_030.py) — NOT RUN (read-only scan) |
| **Fix** | Evaluate the superset test unconditionally and return `"no"` when it fails, annotating `(grep_fallback)` on **both** the yes and no results. Express the REQ-GRA-020 relaxation where it belongs — in *how* callers are compared (case-insensitive normalization on both sides under `confidence == "low"`, per `fallback.py:113-116`) — not in *whether* they are compared. |
| **Root Cause** | RC-5 — a confidence annotation repurposed as a check-skip |
| **Status** | Confirmed (static trace + PoC; test not executed). Low: `validate-verification.py:218-226` re-runs a looser token-level match that bounds but does not remove the gap; fully defeated only when chained with VULN-029/025. |

### [VULN-031] Unauthenticated graph cache redirects the grep root

| Field | Value |
|---|---|
| **Title** | Graph cache validated only by `content_hash` + `schema_version`, and it excludes itself from that hash |
| **Input** | #78 — target repo file tree |
| **CWE** | CWE-345: Insufficient Verification of Data Authenticity |
| **Severity** | Medium |
| **Location** | `vulnhunter-fix/vulnhunter_fix/graph/build.py:85-96` |
| **Entry Point** | `build_graph.py:127` (in-place mode, the `SKILL.md:37,55` default) and `sweep-root-causes.py:264` |
| **Data Flow** | AP-A commits `<repo>/.vulnhunter-fix/cache/graph.json` → `build_graph.py:117-127` (`--work-dir <repo>/.vulnhunter-fix/` per `SKILL.md:62`) → `build.py:330 _content_hash` matches → `:85-96 _load_cache_if_valid` → `schema.py:102-130 from_dict` → `build_graph.py:164 GraphQuery(doc)` (no `source_root`) → `query.py:44 Path(doc.root_dir).resolve()` → `:158-159 callers_of` → `fallback.py:118` → `:127-131 subprocess.run(grep … str(root_abs))` → hits into the sidecar (`build_graph.py:173-174`) and thence the PR body. `.json` is **absent** from `SUPPORTED_LANGUAGE_SUFFIXES` (`config.py:35-45`) so `graph.json` is excluded from its own hash, and `.vulnhunter-fix` is not in `_EXCLUDED_DIR_PARTS` (`config.py:51-53`). `from_dict` fails open on omission (`backend` → `"ast"`, `confidence` → `"high"`). |
| **PoC** | [poc/VULN-031.md](poc/VULN-031.md) |
| **Exploit Test** | [exploit_tests/test_vuln_031.py](exploit_tests/test_vuln_031.py) — NOT RUN (read-only scan) |
| **Fix** | Never trust `root_dir` from the cache: require `GraphQuery.__init__` to take `source_root` explicitly, or verify `Path(doc.root_dir).resolve() == expected_root.resolve()` and reject otherwise — the single highest-value line. Add `.vulnhunter-fix`, `.work` and the cache subdir to `_EXCLUDED_DIR_PARTS`. Make `_content_hash` cover every walked entry (`relpath, size, sha256`), not only supported-suffix files. Bind the cache to the run rather than the tree by writing it outside the scanned repo. |
| **Root Cause** | RC-5 — integrity control that cannot see the artifact it protects |
| **Status** | Confirmed (static trace + PoC; test not executed). Scoped to in-place mode; fork mode (`.work/<repo>/cache/`) is not reachable this way. |

### [VULN-032] `safe_walk_files` has no containment or symlink guard

| Field | Value |
|---|---|
| **Title** | The function name asserts a containment property the body does not implement |
| **Input** | #78 — target repo file tree (committed symlink) |
| **CWE** | CWE-59: Improper Link Resolution Before File Access ('Link Following') |
| **Severity** | Medium |
| **Location** | `vulnhunter-fix/vulnhunter_fix/graph/config.py:96-133` |
| **Entry Point** | `build_graph.py` graph build; also feeds `sweep-root-causes.py:231` |
| **Data Flow** | attacker commits `payload.py -> /Users/<op>/.aws/credentials` → `config.py:118 root.rglob("*")` → `:123 path.is_file()` (**follows symlinks**) → `:91-93 iter_source_files` → `build.py:78 p.read_bytes()` (hash) and `fallback.py:55 path.read_text()` (node extraction) → declaration names and `file:line` pairs into `graph.json` → sidecars → PR body. The body is `rglob` + `is_file()` + a `parts`-based directory exclusion: no `is_symlink()`, no `resolve()`/`is_relative_to(root)`. |
| **PoC** | [poc/VULN-032.md](poc/VULN-032.md) |
| **Exploit Test** | [exploit_tests/test_vuln_032.py](exploit_tests/test_vuln_032.py) — NOT RUN (read-only scan) |
| **Fix** | Resolve the root once (`root.resolve(strict=False)`); before `is_file()`, `continue` on `path.is_symlink()` (lstat-based, does not dereference); independently enforce `path.resolve(strict=False).is_relative_to(root_resolved)`. Keep **both** checks — the symlink test alone misses a symlinked *parent directory*. |
| **Root Cause** | RC-1 — symlink dereference / missing containment (no positive control in the codebase) |
| **Status** | Confirmed (static trace + PoC; test not executed). Distinct sink from VULN-031: containment here does not fix the unauthenticated cache, and vice versa. |

### [VULN-033] `vuln_id` path traversal into the triage sidecar

| Field | Value |
|---|---|
| **Title** | `triage_dir / f"{vuln_id}.json"` where `result-schema.json` places no `pattern` on `vuln_id` |
| **Input** | #68 — finding JSON (`*_result.json`) |
| **CWE** | CWE-22: Improper Limitation of a Pathname to a Restricted Directory |
| **Severity** | Low |
| **Location** | `vulnhunter-fix/scripts/sweep-root-causes.py:137` |
| **Entry Point** | `prompts/sweep.md:23-31`, inside the per-finding loop at `:283` |
| **Data Flow** | `*_result.json` → `:121-134 _load_results` → `:283 finding.get("vuln_id", "")` → `:137-153 _load_triage_sidecar` → `:137 path = triage_dir / f"{vuln_id}.json"` → `:139 is_file()` → `:143 json.loads` → `:285 triage["sink_symbol"]` → `:296 pass1_symbol` → `fallback.py:119 grep_callers_of`. The schemas disagree: `result-schema.json:103` is `{"type":"string","minLength":1}` with **no pattern**, while `triage-schema.json:16-19` carries `"pattern": "^VULN-\\d+$"`. Only a falsy-guard exists at `:144`. |
| **PoC** | [poc/VULN-033.md](poc/VULN-033.md) |
| **Exploit Test** | [exploit_tests/test_vuln_033.py](exploit_tests/test_vuln_033.py) — NOT RUN (read-only scan) |
| **Fix** | Reject any `vuln_id` not matching `^VULN-\d+$` in `_load_triage_sidecar` (return `{}` **and warn** — a malformed id is a bug, not a silent miss); add the identical pattern to `result-schema.json:103` so the two schemas describing the same identifier agree; and independently confine the path with `(triage_dir / f"{vuln_id}.json").resolve().is_relative_to(triage_dir.resolve())`. |
| **Root Cause** | RC-6 — path join from a model-influenced identifier with no schema `pattern` |
| **Status** | Confirmed (static trace + PoC; test not executed). Bounded: arbitrary-JSON read, no write, and only `sink_symbol` is consumed — no content read-back. |

### [VULN-034] False "sweep complete" attestation on a missing sidecar

| Field | Value |
|---|---|
| **Title** | `sweep_incomplete` is `not graph_ok` only, so a never-anchored sweep still attests success |
| **Input** | #68 — triage sidecar (absent-input case) |
| **CWE** | CWE-306: Missing Authentication for Critical Function |
| **Severity** | Low |
| **Location** | `vulnhunter-fix/scripts/sweep-root-causes.py:341` |
| **Entry Point** | `prompts/sweep.md:26`, `prompts/verify.md:515` (`--triage-dir` defaults to `None` at `:349-350`) |
| **Data Flow** | triage sidecar missing (or `vuln_id` case/spelling drift vs `build_graph.py:66-70`) → `:141-142 _load_triage_sidecar` returns `{}` → `:287` `sink` falls back to the placeholder `f"{file_path}:{cwe}"` → `:296 pass1_symbol` returns `[]` → `:302 found = 0` → `:333 _sweep_ok(0,0)` attests anyway → `:341 sweep_incomplete = not graph_ok` **only** → exit 0 → `render_verification_table` column 8. The `--graph` path fails **closed**; this one fails **open**. |
| **PoC** | [poc/VULN-034.md](poc/VULN-034.md) |
| **Exploit Test** | [exploit_tests/test_vuln_034.py](exploit_tests/test_vuln_034.py) — NOT RUN (read-only scan) |
| **Fix** | Delete the never-matching placeholder at `:287` and set `sink = None` with `anchor_ok = False`. Add `"anchored"`/`"anchor_reason"` to every row and change `:341` to `(not graph_ok) or any(not r["anchored"] for r in rows)`. Make `_sweep_ok` return `"unknown"` (not `"yes (n/a)"`) for never-anchored findings, and have `delivery._derive_verdict` treat unknown as **not** satisfying `yes_or_na` so the verdict degrades to `NEEDS_REWORK`. Make `--triage-dir` required. |
| **Root Cause** | RC-5 — absent input fails open while its sibling fails closed |
| **Status** | Confirmed (static trace + PoC; test not executed). Retained under the mandatory absent-input/CVB rule; fires with no attacker at all. |

### [VULN-035] Unrouted CWE silently skips the Pass-2 regex sweep

| Field | Value |
|---|---|
| **Title** | `CWE_CLASS_ROUTING.get(cwe_int)` yields `None`, and `patterns_by_class.get(None, [])` skips Pass 2 |
| **Input** | #68 — finding JSON `cwe` field |
| **CWE** | CWE-306: Missing Authentication for Critical Function |
| **Severity** | Low |
| **Location** | `vulnhunter-fix/scripts/sweep-root-causes.py:278` |
| **Entry Point** | `main()` at `:357` (sole code path) |
| **Data Flow** | `*_result.json` `cwe` → `:121-134 _load_results` → `:277 _cwe_int` (shape validation only, `:47-49`) → `:278 cwe_class = CWE_CLASS_ROUTING.get(cwe_int) if cwe_int else "config"` → `None` for any CWE outside the 30-entry table (`:34-44`) → `:296/:299 patterns_by_class.get(None, [])` → `:300 pass2_pattern(…, [])` → `:302 found = 0` → `:333 sweep_ok="yes (n/a)"` while `:319` still writes `"pattern": "graph+regex"`. The routing is asymmetric: a *missing or malformed* `cwe` falls back to the real class `"config"`; a *well-formed but unmapped* CWE yields `None`. |
| **PoC** | [poc/VULN-035.md](poc/VULN-035.md) |
| **Exploit Test** | [exploit_tests/test_vuln_035.py](exploit_tests/test_vuln_035.py) — NOT RUN (read-only scan) |
| **Fix** | Remove the `None` outcome: either `CWE_CLASS_ROUTING.get(cwe_int, "config")`, or (preferred) route to an `"unclassified"` class whose pattern set is the union of all classes — under-scanning is the failure being fixed, over-scanning is cheap. Assert at import (or in a unit test) that every routing value is a key in the parsed `references/sweep-patterns.md`. Emit `"cwe_class_mapped": bool` and derive `"pattern"` from what actually ran. |
| **Root Cause** | RC-5 — routing-table gap that fails open |
| **Status** | Confirmed (static trace + PoC; test not executed). Distinct sink and fix from VULN-034; fires accidentally on legitimate CWEs outside the table (CWE-798, CWE-770, CWE-88). |

### [VULN-036] Unescaped `|` join in the idempotency key permits collisions

| Field | Value |
|---|---|
| **Title** | `f"{location}\|{primary_cwe(cwe)}\|{root_cause}"` hashed as the delivery identity, across three copies |
| **Input** | #64 / #74 — LLM-written README and GitHub issue bodies |
| **CWE** | CWE-1023: Incomplete Comparison with Missing Factors |
| **Severity** | Low |
| **Location** | `vulnhunter-fix/scripts/parse_results.py:42` |
| **Entry Point** | `prompts/deliver.md:343-346` (PR-existence dedupe) and `setup_worktree.sh:44` |
| **Data Flow** | attacker repo/issue text → README / issue body → `parse_results.py:97-103` (`location`, `root_cause`) → `:347 compute_vulnfix_key(...)` → `:42 raw = f"{location}\|{primary_cwe(cwe)}\|{root_cause}".encode()` → `sha256(...)[:16]` → `findings.json.vulnfix_key` → `prompts/deliver.md:343-346` dedupe **and** `setup_worktree.sh:44 WT_PATH="${WT_ROOT}/${KEY}"`. Three live producers share the format (`parse_results.py:34,347`, `issue_intake.py:183`, `delivery.py:332`); `setup_worktree.sh:32` validates the hash *output*, not the pre-image. Collisions are constructible without brute force. |
| **PoC** | [poc/VULN-036.md](poc/VULN-036.md) |
| **Exploit Test** | [exploit_tests/test_vuln_036.py](exploit_tests/test_vuln_036.py) — NOT RUN (read-only scan) |
| **Fix** | Replace the join with an injective encoding — canonical JSON (`json.dumps([...], separators=(",",":"), ensure_ascii=True)`) or a hash-of-hashes (`sha256(b"".join(sha256(f).digest() for f in fields))`) — so no rearrangement of pipes across field boundaries yields a second pre-image. **Define the function once** in `vulnhunter_fix/delivery.py` and import it from `parse_results.py` and `issue_intake.py`; three copies of a formula that must agree byte-for-byte is the structural reason this can be half-fixed. Update `references/idempotency-key-rule.md`. |
| **Root Cause** | RC-4 — unescaped delimiter join producing forgeable structured text |
| **Status** | Confirmed (static trace + PoC; test not executed). Low: `primary_cwe` normalizes the middle field and the table-cell `location` is `\|`-free, so the live path is detail-section / issue-body free text. |

### [VULN-037] `publish_results` copytree dereferences a symlink and pushes it remotely

| Field | Value |
|---|---|
| **Title** | Publish-path `copytree` follows a model-created symlink and `git push`es the target's bytes to a remote repo |
| **Input** | #17 / #23 — scan results tree written by the steered scan model |
| **CWE** | CWE-59: Improper Link Resolution Before File Access ('Link Following') |
| **Severity** | Medium |
| **Location** | `vulnhunter-agent/agent/publish.py:343` |
| **Entry Point** | `python -m agent --repo-url … --enable-bash --publish` |
| **Data Flow** | attacker repo content → `runner.py:611 _check_no_prior_results` (passes; no committed results dir) → `:618 results_dir.mkdir` → `:644-647` `--enable-bash` re-adds `Bash` to `effective_tools` → `:690-692 allowed_tools`, `permission_mode="acceptEdits"`, `cwd=clone_dir` → prompt-injected model runs `ln -s /Users/<op>/.ssh/id_ed25519 <results_dir>/exploit_tests/evidence_key.txt` (auto-approved) → `publish.py:343 shutil.copytree` (default `symlinks=False`) dereferences it → `git add`/`git push` to `publish.destination_repo`. |
| **PoC** | [poc/VULN-037.md](poc/VULN-037.md) |
| **Exploit Test** | [exploit_tests/test_vuln_037.py](exploit_tests/test_vuln_037.py) — NOT RUN (read-only scan) |
| **Fix** | At `publish.py:343` pass `symlinks=True` (recreate rather than traverse) and refuse to `git add` any link whose `os.path.realpath()` escapes `results_dir`; or pre-walk `results_dir` with `os.walk(followlinks=False)` and abort the publish if any entry's `Path.resolve()` is not `is_relative_to(results_dir.resolve())`. Apply the same containment predicate at `runner.py:240`, `publish.py:238` and `verify_resolve.py:252`. |
| **Root Cause** | RC-1 — symlink dereference / missing containment (promoted by the Phase 3d sweep) |
| **Status** | Confirmed (static trace + PoC; test not executed). Separate from VULN-010: different component, different call graph, and a *remote* destination rather than a local staging dir. Precondition: `--enable-bash` (a documented mode) + `--publish`. |

### [VULN-038] "Always read-only" verify allow-list grants `Write`/`Edit` under `acceptEdits`

| Field | Value |
|---|---|
| **Title** | `_VERIFY_ALLOWED_TOOLS` contains `Write` and `Edit`; the comment describing it claims read-only |
| **Input** | #26 — `IssueComment.body` (AP-B reaches the model via VULN-005) |
| **CWE** | CWE-693: Protection Mechanism Failure (secondary CWE-441) |
| **Severity** | Medium |
| **Location** | `vulnhunter-agent/agent/verify_runner.py:270-272` (grant defined at `:75-82`) |
| **Entry Point** | verify mode, any tracked issue |
| **Data Flow** | any GitHub user comments → `_github_verify.py:253-535` fetch → `verify_extract.py:230` assembled with no author check (VULN-005) → `verify.py:812-816 write_comments_file` → `verify_extract.py:329-340 path.write_text` → `verify.py:817-824 build_kickoff_prompt(comments=comments_path)` → `verify_runner.py:270-272 ClaudeAgentOptions(tools=allowed_tools=("Read","Write","Edit","Glob","Grep","Agent"), permission_mode=config.scan.permission_mode)` — default `"acceptEdits"` — with **no directory bound** on the write tools. The source comment at `:267-269` asserts verify mode "is always read-only" and that "no CLI flag widens this set"; both are false, and `config.scan.permission_mode` is env-overridable. |
| **PoC** | [poc/VULN-038.md](poc/VULN-038.md) |
| **Exploit Test** | [exploit_tests/test_vuln_038.py](exploit_tests/test_vuln_038.py) — NOT RUN (read-only scan) |
| **Fix** | Delete `Write`/`Edit` from `_VERIFY_ALLOWED_TOOLS`; if the skill genuinely needs `out/iter-N/` artifacts, keep them but install a `can_use_tool` callback rejecting any write whose resolved target is not `is_relative_to(out_dir.resolve())`. Pin `permission_mode` to a literal in verify mode so `VULNHUNT_SCAN_PERMISSION_MODE` cannot reach it. Correct the comment at `:267-269` — or make it true. |
| **Root Cause** | RC-7 ∩ RC-5 — over-broad permission grant plus a documented control that does not control (promoted by the Phase 3d sweep) |
| **Status** | Confirmed (static trace + PoC; test not executed). Separate from VULN-012/013: different component, different grant mechanism (`ClaudeAgentOptions` vs `claude` CLI argv), and the false claim lives in the comment describing the grant itself. |

---

## Code Quality / Defense in Depth

These are **not** findings and carry no VULN-NNN, no PoC and no exploit test. Each was
enumerated by the mandatory Phase 4 checklist over the Phase 2b eliminated candidates
(27) and the Phase 3d eliminated sweep instances (109), and each names the gate that
killed it with the `file:line` of the evidence.

### CQ-1 — `setup_worktree.sh` third positional is an unguarded `git` argument (Gate 1 near-miss)

| Field | Value |
|---|---|
| **Location** | `vulnhunter-fix/scripts/setup_worktree.sh:107` (also `:109`) |
| **Pattern** | `BASE_BRANCH="${3:-}"` (`:28`) flows unvalidated into `git fetch origin "$BASE_BRANCH:$BASE_BRANCH"` and `git worktree add` with no `--` separator; `--upload-pack=<cmd>` would execute |
| **Downgrade reason** | **Gate 1 (reachability)** — no shipped caller passes a 3rd argument: `prompts/implement.md:30` invokes with two positionals; `SKILL.md:268,357` and `prompts/deliver.md:329` are prose only; the rest are tests. With `$3` unset, `BASE_BRANCH` derives at `:70-84` from `git symbolic-ref`/`rev-parse`, which cannot begin with `-` (`git-check-ref-format(1)`) |
| **Risk if conditions change** | The parameter is documented in the usage string (`:9,:16-18`), so the **first caller to use it introduces command execution**. `\|\| true` at `:107` additionally swallows the failure |
| **Recommendation** | Apply the `clone.py:31-41` option-guard to `$3` and add `--` before every ref argument, so the guard exists before the first caller arrives rather than after |

### CQ-2 — `worktree-reset.py` main-worktree guard fails open on a non-zero `git` exit

| Field | Value |
|---|---|
| **Location** | `vulnhunter-fix/scripts/worktree-reset.py:77` (containment at `:132`) |
| **Pattern** | `git rev-parse --git-dir` rc≠0 (or the synthetic `returncode=-1` at `:48`) skips the linked-vs-MAIN worktree check and falls through to `:86 return None`; `--worktree` is never confined against `--repo-work-root` or `.work/` |
| **Downgrade reason** | **Gate 2a (privilege boundary)** — `--worktree` is argparse (`:144`), AP-C. Reaching `:75` also requires `--show-toplevel` to succeed and resolve equal to the worktree (`:69-74`), after which `--git-dir` failure needs a 120 s timeout |
| **Risk if conditions change** | If this script is ever invoked with a path derived from a manifest, an issue body, or a model-authored field, the fail-open branch becomes a destructive-operation bypass |
| **Recommendation** | Treat rc≠0 as a hard abort (a destructive tool must fail closed on an unreadable git state) and assert `--worktree` is contained within `--repo-work-root` |

### CQ-3 — `git clone` runs under the operator's ambient credential helper

| Field | Value |
|---|---|
| **Location** | `vulnhunter-agent/agent/clone.py:95` (env at `:91-96`) |
| **Pattern** | `allowed_token_path_prefixes` governs token **injection** only; `git clone` still executes under `os.environ.copy()`, so a host-scoped `credential.helper` or `GIT_ASKPASS` supplies credentials the prefix guard was meant to withhold |
| **Downgrade reason** | **Gate 2b (defense covers the attack)** — the prefix guard is correct for what it guards, and exploitation requires a credential helper configured on the operator's machine, an environmental precondition not verifiable from the codebase |
| **Risk if conditions change** | Any operator with a global `credential.helper` (the `gh auth login` default on macOS) silently re-enables credentialed clones of non-allow-listed paths, defeating VULN-006's intended fix |
| **Recommendation** | Pass `-c credential.helper=` and clear `GIT_ASKPASS`/`GIT_TERMINAL_PROMPT` in the clone environment so the prefix guard is the only credential path |

### CQ-4 — `inject_token` attaches the token over cleartext `http://`

| Field | Value |
|---|---|
| **Location** | `vulnhunter-agent/agent/_url.py:108` |
| **Pattern** | The docstring at `:88-91` claims HTTPS-only, but the code permits an `http` scheme and attaches `x-access-token:<TOKEN>@` regardless |
| **Downgrade reason** | **Gate 2a** — the URL originates from the CLI positional or `config.publish.destination_repo`, both operator-supplied (AP-C) |
| **Risk if conditions change** | The moment any URL on this path becomes remotely influenced (a repo alias, a comment hint, a config fetched over the network), this is credential disclosure to a passive observer |
| **Recommendation** | Enforce the docstring: refuse to attach a token to any non-`https` scheme |

### CQ-5 — Empty `VULNHUNT_<SECTION>_<KEY>` coerces every boolean toggle to `False`

| Field | Value |
|---|---|
| **Location** | `vulnhunter-agent/agent/config.py:391-393` (coercion at `:362-364`) |
| **Pattern** | `_resolve` tests `env_val is not None`, so an **empty string** outranks both TOML and the safe default, and `_coerce` maps `""` to `False` — disabling `sandbox.enabled` (`:505`), `sandbox.fail_if_unavailable` (`:508`), `audit.enabled` (`:838`) and `issues.semantic_dedup` (`:682`) |
| **Downgrade reason** | **Gate 2a** — the env var is set by AP-C, who can already execute arbitrary code |
| **Risk if conditions change** | Any deployment where the env is assembled by CI, a container spec, or a wrapper script (a blank value is the classic templating artifact) silently disables the OS sandbox and the audit trail with no log line |
| **Recommendation** | Treat an empty env value as *unset*, or reject it loudly. This is the single highest-leverage fail-open in the absent-input checkpoint |

### CQ-6 — `CLOUD_LLM_ENV_VARS` isolation check is vacuous

| Field | Value |
|---|---|
| **Location** | `vulnhunter-fix/vulnhunter_fix/graph/config.py:64-70` (list at `:24-30`) |
| **Pattern** | The REQ-GRA-004 "AST-only isolation" assertion tests a hardcoded 5-name list that omits `ANTHROPIC_AUTH_TOKEN`, `AWS_*` and `VULNHUNT_*` — i.e. this project's own auth modes — so it passes vacuously |
| **Downgrade reason** | **Gate 2a** — env vars are AP-C; and the sole consumer (`build.py:106-113`) only selects a graph backend, so a vacuous pass produces no egress on its own |
| **Risk if conditions change** | If the graph layer ever gains a cloud backend, the control that is supposed to prove isolation will report success while the credentials it failed to enumerate are present |
| **Recommendation** | Derive the list from the auth modes the project actually supports, or invert to an allow-list of permitted env names |

### CQ-7 — `_check_no_prior_results` dereferences a committed symlink (pre-scan DoS)

| Field | Value |
|---|---|
| **Location** | `vulnhunter-agent/agent/runner.py:423` |
| **Pattern** | `clone_dir.iterdir()` + `entry.is_dir()` with no `islink()`; a committed symlink named `*_VULNHUNT_RESULTS_*` resolves `is_dir() == True` and raises `PriorResultsError` |
| **Downgrade reason** | **No boundary crossed** — denial of service only; no data leaves a trust domain. Folded into VULN-037 §4 rather than given an ID |
| **Risk if conditions change** | Same missing check as VULN-010/032/037; if this predicate is ever reused to *select* rather than *reject* a directory, it becomes the same dereference primitive |
| **Recommendation** | Fix with the shared RC-1 containment helper — this is the fourth site of the identical omission |

### CQ-8 — Over-broad `--add-dir` grants in `analyze_misses.py`

| Field | Value |
|---|---|
| **Location** | `harness/local_harness/benchmark/analyze_misses.py:270-273` |
| **Pattern** | Four `--add-dir` roots — `repo_dir`, `results_dir`, the skill phases dir, and `BENCHMARK_DIR` — for a read-only diagnostic |
| **Downgrade reason** | **Gate 2b (partial)** — `Write`/`Edit` are absent from `--allowedTools` at `:267-268`, so the added dirs are read scope only; the write/exec path is `Bash(find:*)`, already reported as VULN-016 |
| **Risk if conditions change** | Adding `Write` or `Edit` to that tool list — or any future grant of an editing tool — instantly converts all four roots, including the operator's skill tree, into write scope |
| **Recommendation** | Narrow to the minimum the diagnostic reads, and treat `--add-dir` breadth as coupled to the tool list in review |

### CQ-9 — Unbounded marker regexes diverge from their bounded siblings

| Field | Value |
|---|---|
| **Location** | `vulnhunter-fix/scripts/issue_intake.py:41`, `vulnhunter-fix/scripts/check-idempotency.py:21` |
| **Pattern** | `vulnhunt-results-dir: ([^\s<>]+)` and `vulnfix-report-id: ([^\s>]+)` are unbounded where sibling readers use `{16}` / `\d{3}` |
| **Downgrade reason** | **Gate 2b** — a directory basename legitimately has no fixed length, `<`/`>`/whitespace are excluded so the marker cannot be nested, and the consumer (`verify_extract._RE_RESULTS_DIR`) *is* bounded; the report-id is only tested for presence |
| **Risk if conditions change** | If either value is ever used as a path component or a dictionary key, the unbounded charset becomes the VULN-003 pattern (`_KEY_RE` unbounded vs `{16}`) |
| **Recommendation** | Bound both to the shape the producer emits, so all marker readers in the repo agree |

### CQ-10 — Unquoted `$FORK_TARGET` in `gh repo fork`

| Field | Value |
|---|---|
| **Location** | `vulnhunter-fix/scripts/clone_repo.sh:44` |
| **Pattern** | `gh repo fork "$OWNER_REPO" … $FORK_TARGET` — the second expansion is unquoted |
| **Downgrade reason** | **Gate 2a** — `FORK_ORG` is set only at `:20` from `--fork-org "$2"` / `config.json:7`, and the unquoted expansion is **load-bearing by design** (the standard idiom for splitting `--org VALUE` into two argv words) |
| **Risk if conditions change** | If `FORK_ORG` ever derives from a remote or model-authored value, word-splitting becomes argv injection into `gh` |
| **Recommendation** | Build the arguments as a bash array (`args=(--org "$FORK_ORG")`) so quoting and word-splitting stop being in tension |

### CQ-11 — Resource-exhaustion family (local availability only)

| Field | Value |
|---|---|
| **Location** | `harness/local_harness/batch/utils.py:130`; `vulnhunter_fix/graph/fallback.py:28,55,148`; `vulnhunter-fix/scripts/parse_results.py:56-63,337`; `vulnhunter-agent/agent/issues_extract.py:198`; `agent/issues.py:942`; `benchmark/analyze_misses.py:86` |
| **Pattern** | Unbounded reads, unbounded findings lists, and polynomial (re-measured **O(n²)**, not catastrophic) regex scans |
| **Downgrade reason** | **Phase 2b §1 (no cross-principal outcome)** — every instance is a hang or OOM on the operator's own box with no security decision corrupted. `check-severity-mask.py`'s quadratic scan additionally fails **closed**: the 60 s timeout at `run-gates.py:231,238` yields `rc=-1` → `all_pass=False` |
| **Risk if conditions change** | If any of these paths is ever moved into a shared or multi-tenant runner, a single hostile repo becomes a batch-wide denial of service |
| **Recommendation** | Impose size caps with explicit truncation markers (the VULN-014 fix introduces exactly this helper) and linearize the two quadratic scans |

### CQ-12 — Forged child-process JSONL events corrupt batch bookkeeping

| Field | Value |
|---|---|
| **Location** | `harness/local_harness/batch/utils.py:144-154`, `harness/local_harness/scan.py:129-130` |
| **Pattern** | Child-process JSONL `event` / `cost_data` records are consumed with type-confusion and status-forgery both reachable from the scanned repo's steered agent |
| **Downgrade reason** | **Phase 2b §1** — impact is confined to the operator's own status labels, cost arithmetic and retry counts; no cross-principal effect and no downstream security decision. `_transient.py:80-104 classify` was verified as correctly hardened (typed-first, so a repo string containing `"429"` cannot upgrade a permanent 400 into a retry) |
| **Risk if conditions change** | If batch status ever gates a delivery decision (auto-PR, auto-publish), forged `status` becomes an authorization bypass |
| **Recommendation** | Validate the JSONL event schema at the read boundary rather than trusting `dict` shape |

### CQ-13 — `setup_worktree.sh` branch slug omits the idempotency key

| Field | Value |
|---|---|
| **Location** | `vulnhunter-fix/scripts/setup_worktree.sh:101-102` |
| **Pattern** | The worktree branch is named from a slug alone, so two findings with the same slug contend for one branch |
| **Downgrade reason** | **Gate 2b** — requires a pre-existing local head named `vulnfix/<slug>`, unreachable in a single clean run; if the legitimate worktree is still attached, `git worktree add` fails rather than adopting. The originating agent recorded lower confidence than its siblings |
| **Risk if conditions change** | Combined with VULN-036 (key collisions), branch adoption becomes a way to attach one finding's fix to another finding's PR |
| **Recommendation** | Include `KEY` in the branch name so the branch identity matches the delivery identity |

### CQ-14 — `--issue-body` and `--kind` fail open in `run-gates.py`

| Field | Value |
|---|---|
| **Location** | `vulnhunter-fix/scripts/run-gates.py:54-56,248`; `vulnhunter-fix/scripts/check-idempotency.py:35,48` |
| **Pattern** | Absent `--issue-body` means the issue artifact is never checked, yet `pass` is still true from the PR-body invocation; absent `--kind` defaults to `"pr"` (the weakest marker set), and `run-gates.py:94-98` never passes `tracking`, so the report-id requirement never runs |
| **Downgrade reason** | Recorded in the Phase 2b absent-input checkpoint as **fail-open** but with no attacker-controlled path to the omission — the shipped prompts supply the flags |
| **Risk if conditions change** | Any wrapper, retry path, or future prompt revision that drops the flag silently reduces gate coverage while still reporting green |
| **Recommendation** | Require both flags, or emit an explicit `skipped` outcome that the aggregate treats as failure — the same fix shape as VULN-023 |

### CQ-15 — `.installed-from` staleness marker written with `|| true`

| Field | Value |
|---|---|
| **Location** | `install.sh:126` |
| **Pattern** | The marker write is suppressed with `\|\| true`, so `SKILL.md` Step 0b's staleness check has nothing to compare against |
| **Downgrade reason** | Recorded as **fail-open (low)** in the absent-input checkpoint; no attacker input and no security decision on the path |
| **Risk if conditions change** | An operator running a stale skill tree against a repo whose findings assume the fixed version gets no warning — the same class as VULN-017's unverified assertion, at lower stakes |
| **Recommendation** | Let the write fail loudly; a staleness control that cannot record its own state is not a control |

---

## Sweep Verification (Phase 3d)

Every root cause was hunted across **all 90 production files**, not only the partitions
that produced the seed finding. Four positive controls were used as classification
baselines: `issues_dedup.py:147` (RC-2 nonce envelope), `agent/clone.py:31` (RC-3 option
guard), `build_graph.py:66-70` (RC-6 regex re-derivation), and `runner.py:644-647` (RC-7
mechanical tool stripping). **RC-1 has no positive control anywhere in the codebase** —
not one of its 31 instances applies `symlinks=`, `islink`, `lstat`, `realpath`,
`commonpath`, or a `resolve()` + `is_relative_to` containment test. That is the most
systemic gap the sweep found.

| # | Root Cause | Grep Pattern (glob) | Found | Covered by existing VULN | New (promoted) | Eliminated / Mitigated / Code Smell | Remaining |
|---|---|---|---|---|---|---|---|
| RC-1 | Symlink dereference / missing containment on filesystem walk, copy, delete | `shutil\.(copytree\|rmtree\|copy2?\|move)\(` + `\.iterdir\(\)` + `\.rglob\(` + `os\.walk\(` in `*.py` | 31 | 2 (VULN-010, VULN-032) | **1 (VULN-037)** | 28 | **0** |
| RC-2 | Untrusted content interpolated into an LLM prompt with no nonce envelope | `_llm\.call_json` / `_llm\.call_text` / `"claude", "-p", prompt` + `user_msg = \(` / `prompt = f"""` in `*.py` | 9 | 2 (VULN-001, VULN-014) | 0 | 7 | **0** |
| RC-3 | Argv construction with no `--` separator or option-injection guard | `\["(git\|gh\|claude\|find)"` / `\[sys\.executable` in `*.py`; `git \|gh ` + `"\$…"` in `*.sh` | 42 | 3 (VULN-016, VULN-021, and VULN-021's tautology at `check-scope.py:25`) | 0 | 39 | **0** |
| RC-4 | Unescaped delimiter join producing forgeable structured text | `"\s*\|\s*"\.join` + `<!--\s*\w+:` + `f"…=\{` + composite-key f-strings in `*.py`, `*.sh` | 16 | 5 (VULN-002, VULN-003, VULN-020, VULN-029, VULN-036) | 0 | 11 | **0** |
| RC-5 | Validator / gate check that silently fails open | `return (\[\]\|\{\}\|True\|0\|None)` inside guard fns + `if not <field>:` early-return + tautological conditions in `vulnhunter-fix/**` | 30 | 15 (VULN-021…027, 030, 031, 033, 034, 035, 011, 019, 028) | 0 | 15 | **0** |
| RC-6 | Path join from an attacker- or model-influenced identifier without normalization / schema `pattern` | `/ f"\{` + `os\.path\.join\(<var>, <var>\)` + `<dir> / <var>` in `*.py` | 21 | 6 (VULN-004, VULN-006, VULN-024, VULN-033, VULN-011, VULN-012) | 0 | 15 | **0** |
| RC-7 | Subprocess / agent permission grant broader than the task requires | `--add-dir` / `--allowedTools` / `--permission-mode` / `allowed_tools=` / `permission_mode=` in `*.py`, `*.sh`, `*.json` | 20 | 7 (VULN-012, VULN-013, VULN-016, VULN-017, VULN-018, VULN-022, VULN-023) | **1 (VULN-038)** | 12 | **0** |
| | **Total** | | **151** | **40** | **2** | **109** | **0** |

**The arithmetic balances: 151 = 40 covered + 2 promoted + 109 eliminated, with Remaining = 0
on every row.** Some VULN-IDs appear under more than one root cause (VULN-021 is both an
argv injection and a fail-open gate; VULN-012 is both a permission grant and a path-derived
`--add-dir`), so the Covered column counts *instances* within each root cause's enumeration,
not distinct IDs — which is why it sums to 40 across 36 pre-sweep findings.

### Additional related-pattern sweeps

| Sweep | Pattern | Found | Result |
|---|---|---|---|
| Unprotected management/debug endpoints | `listen\|bind\|route\|@app\.\|Flask\|FastAPI\|http.server\|socket` in `*.py` | **0** | No network listener exists anywhere in the codebase. Every entry point is a local CLI process. Not applicable |
| Hardcoded secrets | `apikey\|api_key\|secret\|password\|token\|credential\|private_key\|_KEY\s*=` in `*.py`, `*.sh`, `*.json`, `*.toml` | 1 material | `vulnhunter-fix/collaborators.json:4-5` — a hardcoded third-party GitHub **account** granted `admin`; already **VULN-018**. Everything else is a variable name, an env read, a redaction helper, or an `*.example.toml` placeholder. **0 new** |
| Weak crypto | `md5\|sha1\|random\.\|DES\|ECB\|PKCS1v15\|iterations=\|token_hex\|token_urlsafe\|hashlib` | 3 | `issues_dedup.py:147 secrets.token_hex(8)` — 64 bits CSPRNG for a single-use prompt nonce: adequate. The 16-hex idempotency digest is a non-security dedup key whose collision property is VULN-036 (the defect is the unescaped join, not the digest). No `md5`/`sha1`/`random.` in any security decision. **0 new** |
| Sanitizer misuse | all call sites of `_sanitize_for_issue_body`, `_sanitize_clone_subdir`, `_neutralize_markers`, `_neutralize_preflight_body`, `html.escape`, `re.escape` | 5 sanitizers, 24 call sites | `_sanitize_for_issue_body` is applied to 11 fields and skipped on 5; the skip on `VULN_ID` is **VULN-002**, the other four are agent-derived and correctly exempt. `_neutralize_markers`/`_neutralize_preflight_body` are context-matched to their boundary strings. `re.escape` at `delivery.py:41` is correct. `html.escape(value, quote=False)` is correct for a markdown-body context. **0 new** |

---

## Resolved Input Inventory

All **82** enumerated inputs carry a final disposition, copied from Phase 2b. Merge rule:
CANDIDATE if any class agent returned CANDIDATE; SAFE if all returned SAFE / NO-MATCH /
DESIGN-INTENT. Inputs **#20, #38, #76** had no disposition from any agent and were
investigated during Phase 2b (marked †). Inputs marked CQ in the disposition text are
carried into the Code Quality section above.
| # | Label | Part. | Disposition | VULN |
|---|---|---|---|---|
| 1 | `repo_url` CLI positional | SG-1 | SAFE (AP-C; clone-dir collision → CQ) | — |
| 2 | `issue_urls` CLI positional | SG-2 | DESIGN-INTENT (AP-C argv) | — |
| 3 | `--clone-dir` | SG-1 | SAFE (operator FS destination) | — |
| 4 | `--scan-id` → OTEL | SG-1 | NO-MATCH (span attrs only) | — |
| 5 | `--enable-bash` | SG-1 | DESIGN-INTENT (documented opt-in; omission tightens) | — |
| 6 | `--issues-target-repo` | SG-1 | SAFE (REST path only, AP-C) | — |
| 7 | `--scratch-dir` | SG-2 | SAFE (`_contained_run_dir` guard) | — |
| 8 | `--commit` git ref | SG-2 | SAFE (`_COMMIT_SHA_RE` + `_reject_option_like`) | — |
| 9 | `--audit-*-path` | SG-1/2 | SAFE (0600/0700, operator path) | — |
| 10 | `--repo-property NAME=VALUE` | SG-1/2 | SAFE (keys are operator allow-list) | — |
| 11 | `VULNHUNT_AGENT_CONFIG` | SG-1/2 | SAFE (`resolve()`+`is_file()`; missing file raises) | — |
| 12 | `VULNHUNT_<SECTION>_<KEY>` | SG-1/2 | DESIGN-INTENT (AP-C; fail-open recorded in checkpoint) | — |
| 13 | `ANTHROPIC_API_KEY` | SG-1/2 | NO-MATCH (credential, not interpolated) | — |
| 14 | Config TOML | SG-1/2 | SAFE (`tomllib.load`, no eval/XXE) | — |
| 15 | `os.environ.copy()` → git env | SG-1/2 | SAFE (AP-C setter; helper bypass → CQ) | — |
| 16 | Token broker dir JSON | SG-1/2 | SAFE (type+non-empty check, fails closed) | — |
| 17 | Scan README → LLM prompt | SG-1 | **CANDIDATE** | VULN-001 |
| 18 | `poc/*`, `exploit_tests/*` names | SG-1 | SAFE (never rendered into body/argv/URL) | — |
| 19 | LLM `parsed["findings"][i]` | SG-1 | **CANDIDATE ×2** | VULN-002, VULN-003 |
| 20 † | GitHub API → `OpenIssue` | SG-1 | **CANDIDATE** (same sink as #19 dedup path) | VULN-003 |
| 21 | LLM `parsed["duplicates"]` | SG-1 | SAFE (int-coerced + output allow-list `:315-332`) | — |
| 22 | GitHub repo-property values | SG-1/2 | SAFE (`property_map` allow-list) | — |
| 23 | Remote git tree `rglob` | SG-1 | SAFE (operator-owned publish repo) | — |
| 24 | Remote tree `results_dir_name` match | SG-2 | SAFE (exact basename, >1 match rejected) | — |
| 25 | `FetchedIssue` fields | SG-2 | **CANDIDATE** (marker path) | VULN-008 |
| 26 | `IssueComment.body` | SG-2 | **CANDIDATE** | VULN-005, VULN-007 |
| 27 | `IssueEvent` actor/commit_id | SG-2 | SAFE (timestamp selection only; actor never read) | — |
| 28 | `userContentEdits` nodes | SG-2 | **CANDIDATE** | VULN-008, VULN-009 |
| 29 | `Link: rel="next"` header | SG-2 | ELIMINATED (Gate 2a — AP-C host) | — |
| 30 | Oldest edit `diff` = "original" | SG-2 | **CANDIDATE** | VULN-008 |
| 31 | Extracted markers | SG-2 | SAFE for traversal (`_RE_RESULTS_DIR` + forbidden-token set) | — |
| 32 | LLM `references[i].repo_hint` | SG-2 | **CANDIDATE** | VULN-004, VULN-006 |
| 33 | `verify_disposition.json` | SG-2 | SAFE at this hop (schema-validated) | — |
| 34 | `entry["verdict"/"issue_comment"]` | SG-2 | **CANDIDATE** | VULN-007 |
| 35 | Model-chosen results-dir name | SG-1 | SAFE (`_check_no_prior_results` blocks planting) | — |
| 36 | Clone git metadata | SG-1 | SAFE (origin set by agent; userinfo stripped) | — |
| 37 | Template files | SG-1 | SAFE (packaged; `str.replace`, no SSTI) | — |
| 38 † | OAuth token endpoint JSON | SG-1/2 | SAFE (endpoint is AP-C; TLS fails closed) | — |
| 39 | GitHub preflight response | SG-1 | SAFE (Gate 2a — requires AP-C host control) | — |
| 40 | `verify.repo_aliases` | SG-2 | DESIGN-INTENT (operator TOML) | — |
| 41 | `REPO_LIST.txt` URLs | SG-3 | SAFE (operator-authored per `batch/README.md:7`) | — |
| 42 | `repo_name_from_url` | SG-3 | SAFE (derived from #41, AP-C) | — |
| 43 | batch CLI flags | SG-3 | DESIGN-INTENT (AP-C) | — |
| 44 | Ground-truth JSON `findings` | SG-4 | SAFE (operator corpus per `ground_truth/README.md:6`) | — |
| 45 | `repo_url`/`repo_name`/`commit_hash` | SG-4 | SAFE (derived from #44, AP-C) | — |
| 46 | benchmark CLI flags | SG-4 | DESIGN-INTENT (AP-C) | — |
| 47 | `state.json` | SG-4 | **CANDIDATE** (consumer side) | VULN-015, VULN-016 |
| 48 | `finding_history.json` | SG-4 | **CANDIDATE** (2nd-order consumer) | VULN-015 |
| 49 | Child JSONL `event`/`cost_data` | SG-3/4 | SAFE (bookkeeping only → CQ) | — |
| 50 | Child JSONL `ev` last line | SG-3 | SAFE (bookkeeping only → CQ) | — |
| 51 | Judge stdout `finding_id` | SG-4 | **CANDIDATE** | VULN-015 |
| 52 | LLM diagnostic stdout | SG-4 | **CANDIDATE** (evidence → prompt) | VULN-016 |
| 53 | `--state-file`, `miss["results_dir"]` | SG-4 | SAFE (`--state-file` AP-C; `results_dir` → VULN-016) | — |
| 54 | Finding-description regexes | SG-4 | SAFE (operator corpus; quadratic → CQ) | — |
| 55 | `*_VULNHUNT_RESULTS_*` dirs in clone | SG-3/4 | **CANDIDATE** | VULN-011, VULN-014, VULN-016 |
| 56 | Dir names under scan root | SG-3 | **CANDIDATE** | VULN-010 |
| 57 | Scan README → judge prompt | SG-4 | **CANDIDATE** | VULN-014 |
| 58 | `clone_repo.sh` positionals | SG-5 | **CANDIDATE** | VULN-017 |
| 59 | `VULNFIX_SKILL_DIR`, `VULNFIX_GH_HOST` | SG-5 | SAFE (AP-C; `-f` guard fails closed; host split-brain → CQ) | — |
| 60 | `collaborators.json` | SG-5 | **CANDIDATE** (shipped default scope) | VULN-018 |
| 61 | `setup_worktree.sh` KEY/SLUG/BASE_BRANCH | SG-5 | SAFE (KEY+SLUG validated; BASE_BRANCH dead input → CQ) | — |
| 62 | `check_repo_access.sh` REPO_URL | SG-5 | SAFE (fails closed on every path) | — |
| 63 | `detect_mode.sh` TARGET_REPO/RESULTS_PATH/ORIGIN | SG-5 | **CANDIDATE** | VULN-019, VULN-020 |
| 64 | LLM-written README | SG-8 | **CANDIDATE** | VULN-036 |
| 65 | `run-gates.py` CLI + result JSON | SG-6a | **CANDIDATE ×3** | VULN-021, VULN-022, VULN-023 |
| 66 | `worktree-reset.py` CLI args | SG-6b | SAFE (AP-C argv; guard fail-open → CQ) | — |
| 67 | `build_graph.py` finding fields | SG-7 | SAFE (`VULN-\d+` constrained sidecar path) | — |
| 68 | patterns / graph / finding JSON | SG-7 | **CANDIDATE ×3** | VULN-033, VULN-034, VULN-035 |
| 69 | PR-body citation regex fields | SG-6a | **CANDIDATE ×4** | VULN-024..VULN-027 |
| 70 | `parse-tier-judgment` primary/sidecar | SG-6b | SAFE (primary schema-strict; sidecar has zero consumers) | — |
| 71 | `validate*.py` payloads | SG-6b | NO-MATCH (parse→validate→exit code, no sink) | — |
| 72 | PR/issue body markdown | SG-6a | SAFE (quadratic scan fails closed at 60 s timeout) | — |
| 73 | Unified diff (stdin/file) | SG-6a | **CANDIDATE** | VULN-028 |
| 74 | GitHub issue bodies + edits | SG-8 | SAFE (body+label need triage rights) | VULN-036 (key half) |
| 75 | `GRAPHIFY_PARALLEL` | SG-7 | SAFE (membership test → bool; not a worker count) | — |
| 76 † | Cloud-LLM env presence checks | SG-7 | SAFE (AP-C; vacuous pass gates only backend choice) | — |
| 77 | `VULNFIX_SKILL_REEXEC` | SG-6a/6b | DESIGN-INTENT (loop guard; target from `__file__`) | — |
| 78 | Target repo file tree | SG-7 | **CANDIDATE ×2** | VULN-031, VULN-032 |
| 79 | `symbol_name` → grep pattern | SG-7 | SAFE (`re.escape` at the single construction site) | — |
| 80 | `$HOME` | SG-9 | SAFE (empty-guard `exit 1`; all uses quoted) | — |
| 81 | `$src` skill dirs / SKILL.md check | SG-9 | SAFE (hardcoded literals; check precedes `rm -rf`) | — |
| 82 | `VULNFIX_DEPS` → pip | SG-9 | SAFE (fixed array, no env override, no index URL) | — |

**SG-10 surfaces (no numbered input):** `delivery.py` → **CANDIDATE ×2** (VULN-029, VULN-030); the four `*-lint.py` scripts → NO-MATCH (targets resolved from `__file__`).

**SG-10 surfaces (no numbered input):** `delivery.py` → **CANDIDATE ×2** (VULN-029, VULN-030);
the four `*-lint.py` scripts → NO-MATCH (targets resolved from `__file__`).

The full **absent-input verification checkpoint** — a fail-open/fail-closed determination for
every value whose *presence* gates a security-critical block (68 rows) — is in
[phase2b_output.md](phase2b_output.md) § "Absent-Input Verification Checkpoint". Fifteen rows
resolved FAIL-OPEN; each is either a numbered finding above or a Code Quality entry.

---

## Not Found / Excluded

Vulnerability classes explicitly checked and clean in this codebase, with the evidence
that closed them.

| Class | Result | Evidence |
|---|---|---|
| SQL injection (CWE-89) | **Not applicable** | No database, no ORM, no SQL string anywhere in the repo |
| XSS / template injection (CWE-79, CWE-1336) | **Not applicable** | No web UI and no template engine. `templates/issue_body.md` is filled by naive `str.replace` (`issues_render.py:163-164`), not an expression-evaluating engine — verified as non-SSTI |
| Unprotected network endpoints | **Zero instances** | Phase 3d §9 sweep for `listen\|bind\|route\|@app\.\|Flask\|FastAPI\|http.server\|socket` returned **0**. Every entry point is a local CLI process |
| Deserialization (CWE-502) | **Clean** | No `pickle`, `marshal`, `yaml.load` (unsafe), or `eval` on data. Config parsing is `tomllib.load` (input #14); graph/schema loading is `json.loads` |
| XXE (CWE-611) | **Not applicable** | No XML parsing on any path |
| Hardcoded credentials (CWE-798) | **One material instance, reported** | Phase 3d §9 sweep found `collaborators.json:4-5` (a hardcoded *account*, not a secret) → **VULN-018**. No API key, token, or private key is embedded; all reads go through `os.environ.get` or the broker (`token_client.py`) |
| Weak crypto (CWE-327/328) | **Clean** | No `md5`, `sha1`, or `random.` participates in a security decision. `secrets.token_hex(8)` at `issues_dedup.py:147` is a single-use, never-persisted prompt nonce — adequate |
| TLS verification disabled (CWE-295) in first-party code | **Fails closed** | `auth.py:53-58` returns `True` with no `False` branch; `verify=False` has zero non-test hits repo-wide; `NODE_TLS_REJECT_UNAUTHORIZED` is always set to `""` (`build_settings.py:135`). *The checker for this class in others' code is defective — that is VULN-028* |
| SSRF via `Link: rel="next"` | **Eliminated at Gate 2a** | The response header comes from `config.github.host`, which derives from an argparse positional (`__main__.py:107-111,1135`). `follow_redirects` is unset repo-wide (httpx default `False`) |
| Mass assignment (CWE-915) on audit records | **Eliminated at Gate 2a** | `repo_properties.py:204-207` uses a strict operator allow-list (`property_map.get(prop)` then `continue`), so emitted keys are operator TOML values |
| Dependency CVEs | **Out of scope by policy** | Per the operating principles, dependency internals were not analyzed. No first-party call site was found invoking a known-vulnerable API path with attacker-controlled input |
| Test, build, vendored and generated code | **Excluded by policy** | `tests/**`, `install.sh` fixtures, and `*.example.toml` were read for evidence but never reported as findings |
| Race conditions / TOCTOU with a boundary crossing | **None reached Gate 2a** | The `worktree-reset.py` TOCTOU (CQ-2) and the `clone_at_commit` pin (Phase 2b eliminations) are both AP-C-only |
| Availability / resource exhaustion | **Reported as Code Quality, not findings** | Every instance is a local hang or OOM on the operator's own machine with no cross-principal impact (CQ-11); `check-severity-mask.py` additionally fails closed on the 60 s timeout |

---

## Artifacts

| File | Contents |
|---|---|
| [README.md](README.md) | This report |
| [phase1_output.md](phase1_output.md) | Recon — entry points, trust boundaries, 82-input inventory, partitioning |
| [phase2b_output.md](phase2b_output.md) | Adversarial verification — 36 confirmed findings, data flows & gate results, 27 eliminations with evidence, resolved inventory, absent-input checkpoint |
| [phase3_output.md](phase3_output.md) | VULN-NNN assignment tables and per-finding fix strategies (VULN-001…036) |
| [phase3_part1.md](phase3_part1.md) · [phase3_part2.md](phase3_part2.md) · [phase3_part3.md](phase3_part3.md) · [phase3_part4.md](phase3_part4.md) | Phase 3 working partitions merged into `phase3_output.md` |
| [phase3d_output.md](phase3d_output.md) | Root-cause sweep — 7 root causes, 151 candidates, per-instance triage, promoted VULN-037/038, completeness statement |
| [partitions/_common.md](partitions/_common.md) | Shared threat model, attacker profiles, gate definitions |
| [partitions/sg-1_data.md](partitions/sg-1_data.md) · [sg-2](partitions/sg-2_data.md) · [sg-3](partitions/sg-3_data.md) · [sg-4](partitions/sg-4_data.md) · [sg-5](partitions/sg-5_data.md) · [sg-6a](partitions/sg-6a_data.md) · [sg-6b](partitions/sg-6b_data.md) · [sg-7](partitions/sg-7_data.md) · [sg-8](partitions/sg-8_data.md) · [sg-9](partitions/sg-9_data.md) | Per-partition input data handed to the class agents |
| [results/](results/) | 31 per-partition class-agent result files (`sg-N_{inj,log,nav}_results.md`) plus [sink_driven_results.md](results/sink_driven_results.md) |
| [poc/](poc/) | 38 PoC files, `VULN-001.md` … `VULN-038.md` |
| [exploit_tests/](exploit_tests/) | 38 exploit tests (`test_vuln_001.py` … `test_vuln_038.py`; VULN-017 is `test_vuln_017.sh`) plus helpers `_vh_import.py` and `_vulnfix_loader.py` (not tests) |

### PoC and exploit-test index

| Finding | PoC | Exploit test | Finding | PoC | Exploit test |
|---|---|---|---|---|---|
| VULN-001 | [PoC](poc/VULN-001.md) | [Test](exploit_tests/test_vuln_001.py) | VULN-020 | [PoC](poc/VULN-020.md) | [Test](exploit_tests/test_vuln_020.py) |
| VULN-002 | [PoC](poc/VULN-002.md) | [Test](exploit_tests/test_vuln_002.py) | VULN-021 | [PoC](poc/VULN-021.md) | [Test](exploit_tests/test_vuln_021.py) |
| VULN-003 | [PoC](poc/VULN-003.md) | [Test](exploit_tests/test_vuln_003.py) | VULN-022 | [PoC](poc/VULN-022.md) | [Test](exploit_tests/test_vuln_022.py) |
| VULN-004 | [PoC](poc/VULN-004.md) | [Test](exploit_tests/test_vuln_004.py) | VULN-023 | [PoC](poc/VULN-023.md) | [Test](exploit_tests/test_vuln_023.py) |
| VULN-005 | [PoC](poc/VULN-005.md) | [Test](exploit_tests/test_vuln_005.py) | VULN-024 | [PoC](poc/VULN-024.md) | [Test](exploit_tests/test_vuln_024.py) |
| VULN-006 | [PoC](poc/VULN-006.md) | [Test](exploit_tests/test_vuln_006.py) | VULN-025 | [PoC](poc/VULN-025.md) | [Test](exploit_tests/test_vuln_025.py) |
| VULN-007 | [PoC](poc/VULN-007.md) | [Test](exploit_tests/test_vuln_007.py) | VULN-026 | [PoC](poc/VULN-026.md) | [Test](exploit_tests/test_vuln_026.py) |
| VULN-008 | [PoC](poc/VULN-008.md) | [Test](exploit_tests/test_vuln_008.py) | VULN-027 | [PoC](poc/VULN-027.md) | [Test](exploit_tests/test_vuln_027.py) |
| VULN-009 | [PoC](poc/VULN-009.md) | [Test](exploit_tests/test_vuln_009.py) | VULN-028 | [PoC](poc/VULN-028.md) | [Test](exploit_tests/test_vuln_028.py) |
| VULN-010 | [PoC](poc/VULN-010.md) | [Test](exploit_tests/test_vuln_010.py) | VULN-029 | [PoC](poc/VULN-029.md) | [Test](exploit_tests/test_vuln_029.py) |
| VULN-011 | [PoC](poc/VULN-011.md) | [Test](exploit_tests/test_vuln_011.py) | VULN-030 | [PoC](poc/VULN-030.md) | [Test](exploit_tests/test_vuln_030.py) |
| VULN-012 | [PoC](poc/VULN-012.md) | [Test](exploit_tests/test_vuln_012.py) | VULN-031 | [PoC](poc/VULN-031.md) | [Test](exploit_tests/test_vuln_031.py) |
| VULN-013 | [PoC](poc/VULN-013.md) | [Test](exploit_tests/test_vuln_013.py) | VULN-032 | [PoC](poc/VULN-032.md) | [Test](exploit_tests/test_vuln_032.py) |
| VULN-014 | [PoC](poc/VULN-014.md) | [Test](exploit_tests/test_vuln_014.py) | VULN-033 | [PoC](poc/VULN-033.md) | [Test](exploit_tests/test_vuln_033.py) |
| VULN-015 | [PoC](poc/VULN-015.md) | [Test](exploit_tests/test_vuln_015.py) | VULN-034 | [PoC](poc/VULN-034.md) | [Test](exploit_tests/test_vuln_034.py) |
| VULN-016 | [PoC](poc/VULN-016.md) | [Test](exploit_tests/test_vuln_016.py) | VULN-035 | [PoC](poc/VULN-035.md) | [Test](exploit_tests/test_vuln_035.py) |
| VULN-017 | [PoC](poc/VULN-017.md) | [Test](exploit_tests/test_vuln_017.sh) | VULN-036 | [PoC](poc/VULN-036.md) | [Test](exploit_tests/test_vuln_036.py) |
| VULN-018 | [PoC](poc/VULN-018.md) | [Test](exploit_tests/test_vuln_018.py) | VULN-037 | [PoC](poc/VULN-037.md) | [Test](exploit_tests/test_vuln_037.py) |
| VULN-019 | [PoC](poc/VULN-019.md) | [Test](exploit_tests/test_vuln_019.py) | VULN-038 | [PoC](poc/VULN-038.md) | [Test](exploit_tests/test_vuln_038.py) |

---

## Completeness cross-check

| Check | Result |
|---|---|
| Findings in the report | 38 detail blocks (VULN-001 … VULN-038) |
| Rows in the summary table | **38** — matches |
| PoC files present | 38 (`poc/VULN-001.md` … `poc/VULN-038.md`) |
| Exploit tests present | 38 (37 `.py` + `test_vuln_017.sh`) |
| Exploit tests **executed** | **0** — read-only scan; every status is "Confirmed by static trace + PoC, execution-pending" |
| Inputs resolved | 82 / 82 |
| Sweep rows with Remaining = 0 | 7 / 7 (151 = 40 + 2 + 109) |

*All findings describe the original source code as it existed at commit `8c2e20a`.
No source file in the target repository was modified by this audit.*
