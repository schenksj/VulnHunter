# SG-4 NAV Trace Results (verify mode)

Class group: CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution.
Inputs: #2-4, #15-17, #21-25, #27-#31, #45. Entry point EP-B (`--mode=verify` → `run_verify`, dispatched at `vulnhunter-agent/agent/__main__.py:1133`).

Repo root: `/Users/schenksj/tmp/x/vulnhunter`. Paths below are relative to `vulnhunter-agent/` unless noted.

## Summary

| Input | Disposition |
|---|---|
| #2 CLI `targets` (issue URLs) | SAFE (local operator trust) |
| #3 CLI `--config` | SAFE (local operator trust) |
| #4 CLI `--model` | SAFE (local operator trust) |
| #15 CLI `--commit` | SAFE (type-constrained) |
| #16 CLI `--scratch-dir` | SAFE (containment-checked) |
| #17 CLI `--no-post`/`--no-reopen` | DESIGN-INTENT |
| #21 env `VULNHUNT_AGENT_CONFIG` | SAFE (local operator trust) |
| #22 env `VULNHUNT_<SECTION>_<KEY>` | SAFE (local operator trust) |
| #23 env `ANTHROPIC_API_KEY` | NO-MATCH (no NAV sink) |
| #24 TOML config `raw` | SAFE (operator config = trust anchor) |
| #25 broker JSON token files | SAFE (local broker trust; documented contract) |
| #27 issue title/body/state/state_reason | **CANDIDATE 1** (CWE-639/345) + cross-class notes |
| #28 issue comments (body, author) | SAFE for NAV confused-deputy (guards cited) + CROSS-CLASS (INJ) |
| #29 issue events (event, actor, commit_id) | NO-MATCH (server-verified; only comment-window filter) |
| #30 GraphQL userContentEdits diffs | folds into **CANDIDATE 1** (reconstruction path) |
| #31 `Link: rel="next"` pagination URLs | **CANDIDATE 2** (CWE-441 credential forwarding, Low) |
| #45 issue-body markers (issue_intake.py) | **CANDIDATE 3** (CWE-639/345 fix-flow variant) + CROSS-CLASS (INJ) |

CSRF (CWE-352): no HTTP listeners, no browser sessions, no ambient-cookie authority anywhere in the partition; all state-changing GitHub mutations (`post_comment`, `reopen_issue`) are CLI-driven with explicit Bearer tokens. CSRF class not applicable to any input.

---

## Local / config-trust inputs (#2-4, #15-17, #21-25)

Threat model (partition data): local CLI user is full trust; attacker does NOT control operator identity, tokens, or config. Gate 2a fails for all of these unless a remote-content channel re-enters — none does.

### Input #2 — CLI positional `targets` (issue URLs)
- **SAFE** (input #2). Local operator argv. `parse_issue_url` (`_github_verify.py:123-182`) validates scheme/path shape and derives `IssueRef(owner, repo, number)`; `issue_host` (:185-191) constrains all API traffic to one host (`verify.py:188-194` rejects multi-host runs). Resource ID Gate: the operator selects which issues to act on and owns the credentials used — selection by the credential owner is the designed authorization model for a local CLI. `api_base` (`_github.py:24-32`) always builds `https://` API roots. No remote trust boundary crossed by this input alone; the remote-content consequences of *what the issues contain* are dispositioned under #27-#30.

### Input #3 — CLI `--config` path
- **SAFE** (input #3). Operator-authored file path; missing file raises `FileNotFoundError` (`config.py:338-341`). Contents dispositioned as #24.

### Input #4 — CLI `--model`
- **SAFE** (input #4). Flows to `model_override` → LLM model selection and audit `model_version` (`verify.py:225, 371, 831-839`). Operator-controlled display/selection string; no NAV sink.

### Input #15 — CLI `--commit` (SHA)
- **SAFE** (input #15). Type-constrained before any sink: `_COMMIT_SHA_RE` hex 7-40 validation at `clone.py:205-208` (CWE-88 argv guard), plus `--` end-of-options separators at `clone.py:250-259`. No NAV-relevant sink (no identity/authz decision keyed on it).

### Input #16 — CLI `--scratch-dir`
- **SAFE** (input #16). Local path override; `_contained_run_dir` (`verify.py:751-764`) asserts containment of `run_dir` under `scratch_root` before `mkdir`. CWE-22 guard verified at sink.

### Input #17 — CLI `--no-post`, `--no-reopen`
- **DESIGN-INTENT** (input #17). Documented dry-run switches (`__main__.py:263-272`). They only *suppress* outbound actions (post/reopen) — they never skip a validation and never widen a trust decision; the fail direction is toward fewer effects. Not a conditional-validation-bypass shape.

### Input #21 — env `VULNHUNT_AGENT_CONFIG`
- **SAFE** (input #21). Local env var → config path resolution (`config.py:344-349`); missing file fails loudly. Operator trust per threat model.

### Input #22 — env `VULNHUNT_<SECTION>_<KEY>` overrides
- **SAFE** (input #22). Process environment, set by whoever launches the agent (operator). Overrides reach `verify.allowed_clone_hosts`, `verify.token_path_prefixes`, sandbox flags etc. (`config.py:376-409, 764-812`) — widening these is an operator action on operator-owned trust anchors, which is the config system's designed purpose. No remote-content path can set these env vars.

### Input #23 — env `ANTHROPIC_API_KEY`
- **NO-MATCH** (input #23). Credential input; consumed for outbound LLM auth only (`config.py:444-446` → token manager). Does not reach any NAV-class sink (no identity assertion, no resource selection, no authz decision).

### Input #24 — TOML config `raw` → AgentConfig
- **SAFE** (input #24). Operator-authored config file: the trust anchor, not a request body (Request Body Gate / CWE-915 targets request DTOs across trust boundaries — a local TOML file has no such boundary). `repo_aliases`, `allowed_clone_hosts`, `token_path_prefixes` are explicitly documented as operator-trusted sources (`config.py:264-283`). Missing required values fail closed (`config.py:396-401`). Note: no schema on host/URL values (partition notes) — operator's own risk, not attacker-reachable.

### Input #25 — broker JSON files (`{scan,reports}.json`)
- **SAFE** (input #25). Written by the external broker parent process into `broker_token_dir`; threat model states the attacker does not control the broker dir or operator tokens. `_read_token_field` (`token_client.py:105-112`) enforces non-empty string token; the retry-once absorbs the atomic-rename window. Note (not a finding within this threat model): `expires_at` and `app_id` fields are never validated — a stale token is used until GitHub 401s; and whoever can write the broker dir controls the GitHub identity — both are the documented broker contract (TOKEN-CLIENT-001..004, `token_client.py:1-34`), i.e. local-machine trust.

---

## Remote-content inputs (#27-#31, #45)

### Input #27 — issue `title`, `body`, `state`, `state_reason` (REST, remote-content)

Trace: `_github_verify.py:253-262` (`get_issue`) → `FetchedIssue` → `verify.py:507-601` (`_fetch_all_issues`).

- `title`: stored on `FetchedIssue`, never consumed by the verify flow (grep: only `issues_render.py` in the scan-mode partition uses titles). Exits unused.
- `state_reason`: stored, never consumed (grep confirms no reader in verify flow). Exits unused.
- `state`: gates closed-only processing (`verify.py:508-517`). Absent-input check: missing/unknown state ≠ "closed" → issue skipped; all-open batch → hard error (:602-611). **Fails closed.**
- `body` → markers. Two consumers:
  1. `extract_markers` (`verify_extract.py:109-145`) → `vulnfix_key` (stored, unused downstream in verify), `finding_id`, `results_dir`.
  2. `original_body` → archival comment (`verify_post.py:167-186`) — see cross-class note below.

**CANDIDATE 1** — see "Candidates" section (CWE-639/CWE-345: issue-body markers are bearer-less resource identifiers used as sole authorization for report selection and finding attribution, with no authenticity binding). Sinks: `verify.py:323-328` (`stage_report`), `verify.py:340` (`fixed_ids` → skill prompt), `verify.py:1104-1109` (finding_id → issue mapping for posting/reopen).

CROSS-CLASS (input #27, sink `verify_post.py:168-170` + `verify.py:556-572`, suspected class: INJ) — the (reconstructed) issue body is re-posted verbatim as a GitHub comment under the bot identity. It is framed by the fixed `_ARCHIVAL_HEADER`, so it is labeled data rather than an agent assertion; residual markdown-spoofing risk under the bot identity is an INJ-class concern (this is the previously-tracked VULN-008/CWE-290 banner mitigation area).

Absent-input check (markers): missing marker → `MarkerExtractionError` → exit 1 (`verify.py:203-205`). Fails closed.

### Input #28 — issue comments (`body`, `author`) (remote-content, any commenter)

Trace: `_github_verify.py:298-308` (`list_comments`, CWE-400 page/byte caps :310-329) → `verify.py:581-587` → two paths:

1. **Narrative path** (skill prompt): `build_narrative` (`verify_extract.py:194-237`, with `_neutralize_markers` :58-70) → `comments.md` (`render_comments_file` :243-326, BEGIN/END UNTRUSTED wrappers) → verify-skill kickoff prompt (`verify_runner.py:118-153`).
2. **Pre-flight path** (clone steering): `_build_preflight_text` (`verify.py:921-971`, boundary neutralization) → Haiku extractor (`verify_refs.py:109-161`) → `repo_hint` → `_process_clone_request` (`verify.py:974-1033`) → `resolve_repo_hint` (`verify_resolve.py:63-100`) → `clone_additional_repo` (:125-159) → `shallow_clone`/`inject_token` (`clone.py:56-167`, `_url.py:80-126`).

**NAV confused-deputy analysis (attacker steers a token-holding deputy to clone attacker-chosen repos)** — **SAFE** (input #28), guards verified at source:
- Host allowlist (SSRF guard, CWE-918): `verify.py:909` passes `allowed_hosts=(host, *config.verify.allowed_clone_hosts)`; `verify_resolve.py:89-99` refuses URL-shaped hints on any other host. SSH/`git@` and `scp`-like forms are host-checked too (`_hint_host` :49-60).
- Token scoping (CWE-441 confused-deputy guard): `verify.py:910-912` derives `allowed_token_path_prefixes` only from operator-authored `repo_aliases` + `config.verify.token_path_prefixes` (`verify_resolve.py:103-122`); `inject_token` (`_url.py:116-119`) attaches the operator scan token only when the URL path is under an authorized prefix — empty tuple attaches no token at all. So an attacker-chosen same-host repo never receives the token unless the operator pre-authorized that owner prefix.
- Clone subdir naming is traversal-sanitized (`_sanitize_clone_subdir`, `verify.py:1036-1063`).
- Residual (noted, not a candidate): an attacker can still make the deputy *clone any public repo on the allowed host* (tokenless) — see CROSS-CLASS below. Prefix granularity is per-owner, so authorizing alias `acme/lib` also authorizes token attachment to any other repo under owner `acme` — bounded by org repo-creation permissions, operator-configured only.

**CROSS-CLASS (input #28, sink `verify.py:895-933` pre-flight → cloned repo content → skill context via `verify_runner.py:148-151` (`additional_repos`), suspected class: INJ)** — attacker-controlled comment text (and code in attacker-steered clones) enters the LLM verify context; the BEGIN/END UNTRUSTED markers, `_neutralize_markers`, `_neutralize_preflight_body`, and the skill's R0-R7 rules are the prompt-injection defenses (INJ agent's scope).

Identity-spoofing check: `author` comes from GitHub's `user.login` on the comment object (`_github_verify.py:304`) — server-authenticated identity, not attacker-asserted; it is rendered only as narrative attribution and neutralized (`verify_extract.py:228`). No identity-spoofing sink.

### Input #29 — issue events (`event`, `actor`, `commit_id`) (remote-content)

Trace: `_github_verify.py:360-368` (`list_events`) → `verify.py:588-590` → `build_narrative` → `_latest_close_timestamp` (`verify_extract.py:181-191`).

- Only `event == "closed"` + `created_at` are consumed (close-timestamp selection for the narrative window filter, `verify_extract.py:211-219`). `actor` and `commit_id` are stored on `IssueEvent` and never read in the verify flow (grep confirms no consumer).
- Event stream is GitHub-server-generated metadata (server-verified actor identities); no attacker-asserted identity and no authorization decision is made from it.
- **NO-MATCH** (input #29) — does not reach a NAV-class sink. The one behavioral effect (which comments enter the narrative) is an INJ-relevant content filter, not an authz check.
- Absent-input observation (for the INJ agent): if both the events stream and `issue.closed_at` are missing, `close_ts` is `None` and the pre-close comment filter is disabled (`verify_extract.py:218-221`) — the relevance filter fails *open*, widening the attacker-comment surface reaching the LLM. Not a security-check bypass (no validation is skipped), but relevant to INJ surface sizing.

### Input #30 — GraphQL `userContentEdits` diffs (remote-content, issue editors)

Trace: `_github_verify.py:499-539` (`list_user_content_edits`, CWE-400 caps) → `verify.py:519-574` → `reconstruct_original` (`_body_reconstruct.py:43-92`, oldest-snapshot semantics) → `original_body` → `extract_markers` (same sinks as #27) + `body_tampered` → archival comment (`verify_post.py:167-186`).

- Disposition **folds into CANDIDATE 1**: the markers the agent trusts are extracted from the reconstructed body, whose content an issue editor controls (the "oldest snapshot" is attacker-editable state, and GitHub never captures the creation body — acknowledged in `_body_reconstruct.py:23-28`). Tamper *flagging* is presence-based and still fires, but reconstruction fidelity is attacker-influenced.
- Pagination note: `userContentEdits(first: 100)` (`_github_verify.py:410, 424`) — with >100 edits only the newest 100 are visible, so the "oldest" snapshot used for marker extraction is the oldest *visible* edit, not the true original. The tamper flag still fires (edits list non-empty); marker trust is unaffected because markers were attacker-influenced regardless (CANDIDATE 1).
- `editor` login is server-verified and used only in logging (`verify.py:547-551`). No identity-spoofing sink. `editedAt` is a sort key only.

### Input #31 — `Link: rel="next"` pagination URLs (remote-content header)

Trace: `_github_verify.py:311-312` / `:370-371` (read `link` header) → `_next_link` (:384-395) → `url, params = next_url, None` (`:329` comments, `:380` events) → `_request_with_retry(client, "GET", url, ...)` (`:291`, `:353`) on the client built by `make_client` (:591-599) whose client-level headers include `Authorization: Bearer <scan_token>` (`_headers` :115-120).

**CANDIDATE 2** — see "Candidates" section (CWE-441: server-controlled pagination URL followed with the operator's Bearer token attached; no same-origin validation on `next_url`).

Note on shared nodes: `issues_fetch.py` does **not** share this sink — it paginates by constructing `page` query params against `api_base` (`issues_fetch.py:92-99`), never by following `Link` headers. The Link-following sink exists only in `_github_verify.py` (`list_comments`, `list_events`).

Absent-input check: no `Link` header → `next_url is None` → pagination stops. Fails closed.

### Input #45 — issue-body markers via `vulnhunter-fix/scripts/issue_intake.py` (remote-content, issue editors)

Trace: `issue_intake.py:34-42` regexes (`vulnfix-key`, `vulnhunt-finding-id`, `vulnhunt-results-dir`) → `extract_markers` (:56-83) → `intake.json` (`parse_issues.md:140-159, 209`) → `RESULTS_DIR_NAME="$(jq -r .results_dir ...)"` (`parse_issues.md:341`) → report staging (Step 4, :328-439) and fix-target selection.

**CANDIDATE 3** — see "Candidates" section (CWE-639/345 fix-flow variant: markers from unauthenticated issue bodies select the report and findings the fix flow remediates; the only guard — the publish-host allowlist at `parse_issues.md:386-393` — is weak and does not bind marker authenticity).

**CROSS-CLASS (input #45, sink `issue_intake.py:41` → `parse_issues.md:341`, suspected class: INJ)** — unlike the verify-side extractor (`verify_extract.py:88-95`, which constrains results-dir to the canonical `_VULNHUNT_RESULTS_` shape and rejects `..`, `/`, `\`), the fix-side `_RE_RESULTS_DIR = ([^\s<>]+)` is unconstrained: the marker value may contain `/`, `..`, and shell metacharacters (`;`, `$`, backticks are all outside `\s<>`). It flows into a shell variable and downstream path construction in the skill's Bash blocks (path-traversal / command-injection surface — INJ agent to trace the Bash sinks).

NAV-side `vulnfix-key` note: the key is by design derived from public finding data (`compute_vulnfix_key`, `issue_intake.py:183-193` — SHA-256 of `location|cwe|root_cause`) and serves as an idempotency marker, not an authentication secret (`references/idempotency-key-rule.md`). Forgeability is inherent to the design; no NAV finding beyond CANDIDATE 3's umbrella.

---

## Candidates

#### [VULN-SG4-001] Issue-body markers act as unauthenticated resource selectors for the verify deputy (CWE-639 / CWE-345)
- **Input**: #27 (issue `body` markers) with #30 (edit-history reconstruction path); remote-content — issue authors and issue-body editors on the target repo.
- **Class**: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-345 (Insufficient Verification of Data Authenticity)
- **Severity**: High (default severity for state-changing IDOR candidates per class file; Phase 2b may adjust — see Gate 3 notes)
- **Location**: `agent/verify_extract.py:109-145` (marker extraction, no authenticity binding); sinks `agent/verify.py:323-328` (report selection), `agent/verify.py:340` (finding IDs → skill prompt), `agent/verify.py:1104-1109` (finding_id → issue mapping for comment/reopen).
- **Gate 0 (intended behavior?)**: Not dismissible. NAV Gate 0 exemption applies — CWE-639 in an orchestrator/deputy service is a missing authz check even though acting on issue content is the tool's purpose. The codebase itself documents this as a known, deliberately-unenforced risk ("VULN-005, VULN-006 — accepted risk", `agent/verify_resolve.py:218-232`), delegating marker authenticity to an out-of-band wrapper ("an orchestrator that only verifies bot-posted, collaborator-locked issues") — no such wrapper exists in this repo.
- **Gate 1 (reachable?)**: Production path. `run_verify` dispatched from `agent/__main__.py:1133` (`--mode=verify`); all three sinks execute on every successful run.
- **Gate 2a (attacker-controlled?)**: Yes. Markers are extracted verbatim from issue bodies (`verify.py:576-579`), which the partition threat model assigns to remote-content attackers (issue authors/editors). Reconstruction (#30) does not restore authenticity: the "oldest snapshot" is itself attacker-editable state and GitHub never captures the creation body (`_body_reconstruct.py:23-28`); `userContentEdits(first: 100)` additionally hides the true oldest edits when >100 edits exist (`_github_verify.py:410`).
- **Gate 2b (sanitization?)**: Shape validation only — `verify_extract.py:77-95` validates marker *format* (hex key, `VULN-NNN`, canonical results-dir shape, traversal tokens rejected) and `download_named_report` requires an exact existing directory (`issues_remote_report.py:245-270`). None of this binds the markers to the authenticated scanner principal that originally posted the issue. The homogeneity check (`verify.py:622-640`) constrains all issues to one (owner, repo, results_dir) tuple but the tuple itself is attacker-derived. No provenance check exists anywhere on the path.
- **Gate 3 (new capability?)**: A repo collaborator (or any issue author whose issue a collaborator closes — verify only reacts to closed issues, `verify.py:508-517`) can: (a) swap `vulnhunt-results-dir` to stage an arbitrary existing published scan as ground truth, and (b) swap `vulnhunt-finding-id` so the deputy verifies a *different* finding than the one the issue reports. The bot then posts an authoritative-looking verdict comment and the audit stream records the finding RESOLVED (`verify.py:661-727`) for a finding that was never verified — audit-trail manipulation / track-covering on a genuinely unfixed vulnerability. The attacker cannot post under the bot identity or emit audit records by any other path. The format constraints (Gate 2b) limit the attacker to *existing* report dirs and *existing* finding IDs in the chosen report — a real but bounded steering range.
- **Entry Point**: `--mode=verify` with issue URLs (EP-B).
- **Data Flow**: GitHub issue body (remote) → `get_issue` (`_github_verify.py:259`) → `reconstruct_original` (`verify.py:556-567`, edits from `list_user_content_edits` `_github_verify.py:499-539`) → `extract_markers` (`verify.py:576-579`) → `markers.results_dir` → `stage_report` (`verify.py:323-328`) → `download_named_report` with operator `reports` token (`verify_resolve.py:236-241`, `issues_remote_report.py:198-213`) → report becomes the skill's ground truth (`verify_runner.py:143`); `markers.finding_id` → `fixed_ids` (`verify.py:340`) → kickoff prompt (`verify_runner.py:144`) → verdicts keyed back by `finding_id` (`verify.py:1107-1109`) → `post_comment` / `reopen_issue` mutations.
- **Root Cause**: The verify deputy performs resource selection (which scan report to trust, which finding to adjudicate, which issue to mutate) using bearer-less identifiers read from unauthenticated remote content, with no binding between the markers and the scanner principal that issued them.
- **Exploitability**: Requires (1) ability to author or edit an issue on the target repo and (2) the issue reaching closed state plus (3) the operator including it in a verify run. On public repos anyone can author issues; closure requires a collaborator (routine triage of attacker-filed issues). Resource ID Gate (b) confirmed: the downstream publish-repo fetch carries only the service-level `reports` token with no user identity forwarded, so the downstream cannot enforce per-caller authorization — and the caller performs no provenance check either.
- **Fix direction**: bind markers to an authenticated origin (e.g. verify the issue author is the scanner bot identity / issue carries a collaborator-only lock, or sign the marker block with a scanner-held key checked in-process) before the markers select any resource; fail closed otherwise.

#### [VULN-SG4-002] Pagination follows server-controlled `Link` URLs with the operator's Bearer token attached (CWE-441)
- **Input**: #31 — `Link: rel="next"` response headers on the comments/events REST endpoints; remote-content.
- **Class**: CWE-441 (Unintended Proxy / Confused Deputy) — operator credential forwarded to a server-directed third-party URL.
- **Severity**: Low
- **Location**: sinks `agent/_github_verify.py:291-297` (`list_comments` request loop) and `:353-359` (`list_events`); URL ingestion at `:311-312/:329` and `:370-371/:380`; token attached client-wide at `:591-599` + `:115-120`.
- **Gate 0 (intended behavior?)**: Following pagination is intended; attaching the credential to an unvalidated third-party URL is not (contrast the deliberate host-allowlist design applied to comment-derived clone hints in `verify_resolve.py:89-99` — the same discipline is absent here).
- **Gate 1 (reachable?)**: Yes — `list_comments`/`list_events` run for every closed issue on every verify run (`verify.py:581-590`).
- **Gate 2a (attacker-controlled?)**: Within the partition threat model, yes — response headers are classified remote-content with no content validation (partition trust-boundary table: "response bodies/headers flow into prompts and further URLs with no content validation (#26-#31)"). Practically the controlling party is the API server itself (or an intermediary on a plaintext `http://` issue-URL deployment — `parse_issue_url` accepts `http://`, `_github_verify.py:148-149`).
- **Gate 2b (sanitization?)**: None. `next_url` is used verbatim as the next request target (`url, params = next_url, None`). Only page-count and byte caps apply (`:313-328`, `:372-379`). httpx client-level headers (including `Authorization: Bearer <scan_token>`) are merged into every request regardless of target host — verified in `make_client`/`_headers`.
- **Gate 3 (new capability?)**: Limited, and recorded honestly: the party able to forge the Link header (the API host) already receives the token on the initial request, so the basic hostile-server case gains nothing new. The residual scenarios with real marginal value: (a) a compromised/partially-controlled API endpoint (e.g. GHE plugin path) exfiltrating the operator token to attacker-controlled external infrastructure via a `Link` redirect — an outbound exfil channel that bypasses "the token only ever goes to the API host" assumptions; (b) plaintext-`http://` GHE deployments where a network MITM forges the header. Because the new-capability test is only satisfied under those narrower prerequisites, severity is Low rather than Medium/High. Phase 2b should adjudicate whether this survives as a defense-in-depth finding (trivial fix: assert `urlparse(next_url).hostname == host` before following).
- **Entry Point**: `--mode=verify` (EP-B).
- **Data Flow**: GitHub REST response `Link` header → `resp.headers.get("link")` (`_github_verify.py:311`) → `_next_link` (:384-395) → `url` → `client.request("GET", url, ...)` (:291/:353) with client headers `Authorization: Bearer <scan_token>` (:598, :117) → token transmitted to whatever host the header names.
- **Root Cause**: Pagination target is trusted server content; no same-origin check before re-sending the authenticated client to it.
- **Exploitability**: Requires a hostile/compromised API server or MITM position on a plaintext deployment; single-response trigger, no chaining.

#### [VULN-SG4-003] Fix-flow markers select remediation targets without authenticity binding; report-host allowlist accepts any `github.*` domain (CWE-639 / CWE-345)
- **Input**: #45 — `vulnfix-key` / `vulnhunt-finding-id` / `vulnhunt-results-dir` markers extracted from issue bodies by `vulnhunter-fix/scripts/issue_intake.py`.
- **Class**: CWE-639 / CWE-345 (fix-flow variant of VULN-SG4-001)
- **Severity**: Medium
- **Location**: `vulnhunter-fix/scripts/issue_intake.py:34-42, 56-83` (extraction, no authenticity binding); consumers `vulnhunter-fix/prompts/parse_issues.md:140-159` (intake.json), `:341` (`RESULTS_DIR_NAME`), `:328-439` (report staging guided by issue-body "Full report:" URL); guard `parse_issues.md:386-393` (host allowlist).
- **Gate 0 (intended behavior?)**: Acting on issue markers is the fix flow's purpose, but NAV Gate 0 exemption applies (orchestrator acting on unauthenticated resource selectors). Unlike the verify side, the fix side has no in-code acceptance note — the trust gap is undocumented here.
- **Gate 1 (reachable?)**: Yes — `issue_intake.py` is imported by the parse-issues phase of the `/vulnhunter-fix` skill flow (SKILL.md references it at `vulnhunter-fix/SKILL.md:358`; tests at `tests/test_issue_intake.py`).
- **Gate 2a (attacker-controlled?)**: Yes — markers come from issue bodies (remote-content: issue authors/editors per the partition threat model).
- **Gate 2b (sanitization?)**: Format-only. `vulnfix-key` is checked against a 16-hex shape — but its value is derived from public finding data by design (`issue_intake.py:183-193`), so the shape check provides zero authenticity. `vulnhunt-results-dir` isn't even shape-constrained (`([^\s<>]+)`, :41) — see CROSS-CLASS note for the traversal/injection consequence. The one substantive guard — the publish-host allowlist on the issue-body `Full report:` URL (`parse_issues.md:386-393`) — is weak: the shell case pattern `github.com|*.github.com|github.*` accepts any hostname beginning `github.` (e.g. `github.evil.example`, an attacker-registerable domain) as a "GitHub Enterprise installation", so an attacker-crafted issue can still steer the report clone to attacker-controlled infrastructure.
- **Gate 3 (new capability?)**: An attacker who can get an issue into the operator's fix selection gets the flow to (a) clone an attacker-influenced "publish repo" as the report source (bounded by the weak allowlist) and (b) remediate against findings selected by attacker-asserted `vulnhunt-finding-id`/`results-dir` markers rather than the scanner's — producing PRs in the operator's repo driven by unauthenticated content. The operator must choose to run the fix flow over the attacker-influenced issue (constrained attacker → Medium). Baseline comparison: without the marker trust gap the attacker cannot make the skill treat arbitrary repos/paths as the canonical scan report.
- **Entry Point**: `/vulnhunter-fix` in-place fix flow (issue intake phase).
- **Data Flow**: issue body (remote) → `extract_markers` (`issue_intake.py:56-83`) → intake.json markers → `RESULTS_DIR_NAME` (`parse_issues.md:341`) and report staging from the issue-body `Full report:` URL (`parse_issues.md:349-412`) → report content becomes remediation ground truth → fix PRs.
- **Root Cause**: Same bearer-less-selector pattern as VULN-SG4-001 on the fix side, compounded by an allowlist that matches attacker-registerable `github.*` domains.
- **Exploitability**: Requires the operator to run the fix flow against attacker-influenced issues; the report URL host check is the only speed bump and is bypassable with a `github.`-prefixed attacker domain.
- **Fix direction**: constrain the results-dir marker like `verify_extract.py:88-95` does; require exact-host (or operator-configured) allowlist matching for publish hosts; bind markers to the scanner principal before they select remediation targets.

---

## Mandatory post-trace audits

**Absent-input analysis (fail-open/fail-closed) — all security-critical gates checked:**
- `state` (#27) absent/unknown → issue skipped; all-open batch aborts (`verify.py:508-611`). Fails closed.
- Markers (#27/#45) absent → `MarkerExtractionError` → exit 1 (`verify.py:203-205`; `issue_intake.py:71-77`). Fails closed.
- `scan_token` absent → `_EXIT_AUTH_FAILURE` (`verify.py:174-180`). Fails closed.
- `--no-post`/`--no-reopen` (#17) absent → actions enabled (designed default); the flags only suppress effects, never skip validation. No bypass.
- Edit history (#30) absent → `body_tampered=False`, current body treated as original — documented reconstruction limitation, folded into VULN-SG4-001.
- Events + `closed_at` (#29) both absent → narrative close-filter disabled, over-including comments (`verify_extract.py:218-221`) — a content-relevance filter failing open (INJ-surface note), not a security-check bypass.
- `Link` header (#31) absent → pagination stops. Fails closed.
- Config/env values (#21/#22/#24) absent → defaults; required values raise. Fails closed.
- No CVB (CWE-306 conditional validation bypass) findings: every security gate in the partition fails closed on absent input.

**Authentication branch enumeration:** the verify path has a single authentication branch per dependency — `scan` token for REST/GraphQL/target clone (`verify.py:174-197`), `reports` token for publish-repo download (`verify_resolve.py:198-213`), Anthropic token for LLM calls. No alternate/weaker credential branch (no query-param auth, no unauthenticated fallback) exists in the partition. The broker-vs-standalone token resolution (`token_client.py:55-64`) is a deployment-mode selection, not a per-request auth branch.

**Authorization helper coverage audit:** no route/controller layer exists (CLI entry points only). All GitHub mutations funnel through `post_disposition` behind: token presence check (`verify.py:174-180`), closed-state check (:508-517), marker extraction (:576-579), homogeneity (:622-640), and disposition entry-count validation (:1069-1084, `_verify_entry_count` ensures no finding is posted to an issue outside the requested set). No sibling handler bypasses a guard that its siblings enforce. URL path conventions are not relied on for auth anywhere.

**Severity floors applied:** no unauthenticated network-exposed management endpoints exist in this partition (CLI-only threat surface), so the NAV unauthenticated-endpoint floor does not trigger.

**Inventory completeness:** all 17 assigned inputs (#2,3,4,15,16,17,21,22,23,24,25,27,28,29,30,31,45) have dispositions recorded above.
