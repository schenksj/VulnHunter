# SG-2 Trace Agent Results — Logic/Crypto (LOG)

**Partition**: SG-2 (agent verify)
**Class group**: Race conditions, cache isolation, credential scope, resource exhaustion, prototype pollution, crypto issues, integer overflow
**Entry point**: `agent/__main__.py --mode=verify`
**Codebase root**: `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent`

---

## Input Dispositions

### #2 — CLI positional (issue URLs) `issue_urls` (local)
- **Disposition**: SAFE
- **Reason**: Local-trust operator input. `parse_issue_url` (`_github_verify.py:147-182`) coerces the number via `int(number)` — Python ints are arbitrary-precision (no CWE-190 integer overflow). Parsed owner/repo/number feed REST/GraphQL URL construction and the target clone URL. No LOG-class sink (crypto, cache, race, resource exhaustion, credential-scope generation) is reached. The URL-parse validation is a NAV-class concern (CWE-22/918), not LOG.

### #3 — CLI flags `--config/--model/--clone-dir/--commit/--scan-id/...` (local)
- **Disposition**: SAFE
- **Reason**: Local-trust. `--commit` reaches `clone_at_commit` (`clone.py:205`) which applies `_COMMIT_SHA_RE` (`^[0-9a-f]{7,40}$`) + `_reject_option_like` + `--` separator — that is an INJ-class (CWE-88) sink, not LOG. No LOG-class sink reached by any flag. `--model` overrides only a model string passed to the SDK; it does not influence `permission_mode` on the verify session (which comes from `config.scan.permission_mode`, a TOML/env value — still local-trust).

### #4 — CLI flag `--repo-property NAME=VALUE` `repo_property` (local)
- **Disposition**: SAFE
- **Reason**: Local-trust. Values flow into `RepoProperties.values` (`repo_properties.py:711-724`) and are emitted verbatim in audit JSONL findings records. This is the feature's designed purpose (operator stamps metadata tags). No crypto/cache/race/resource-exhaustion sink. See also CROSS-CLASS note under #17 for the external-property-fetch analog.

### #6 — env vars `VULNHUNT_*` + TOML (local)
- **Disposition**: SAFE
- **Reason**: Local-trust config. Notably the CWE-400 bounds (`max_comment_pages`, `max_timeline_bytes`, `max_event_pages`, `max_edit_diff_bytes`, `max_edit_total_bytes`) originate here; an operator could set them large, but that is the operator's own local-trust choice, not attacker-controlled. No LOG sink. The `expiry_safety_factor`/`default_lifetime_seconds` feed OAuth token-lifetime arithmetic in `auth.py:109-111` — plain Python float/int math, no CWE-190 (arbitrary precision), no allocation sizing.

### #7 — env `ANTHROPIC_API_KEY` `api_key` (local)
- **Disposition**: SAFE
- **Reason**: Local-trust operator credential consumed by `ApiKeyTokenManager.get_valid_token()` (`auth.py:57-58`), returned verbatim. This is the application's designed auth path, not a hardcoded secret (it is sourced from config/env, not baked into source). No LOG-class sink beyond credential transport, which is the intended function.

### #8 — broker token files `scan.json`/`reports.json` `token` (local)
- **Disposition**: SAFE
- **Reason**: Local-trust (parent process). `BrokerTokenAuth.auth_flow` (`token_client.py:90-93`) re-reads the token file on **every outgoing request** with no in-agent cache — this is correct cache-isolation design (the broker is the cache; the agent holds no stale authorization state). The 50ms retry-once on `FileNotFoundError`/`JSONDecodeError` absorbs the atomic-rename window; no check-then-act race (single-threaded sync read, no async window between read and use). No LOG vulnerability.

### #9 — GitHub issue body (REST) `issue.body` (external-issue)
- **Disposition**: NO-MATCH (LOG)
- **Reason**: Body flows to `reconstruct_original` (`_body_reconstruct.py:43-92`, returns a plain string — no deserialization, no pickle/yaml.load) and `extract_markers` (`verify_extract.py:109-145`). The `results_dir` marker reaches `stage_report` → `shutil.copytree`/`shutil.rmtree` (`verify_resolve.py:249-252`) — a **NAV** (CWE-22) sink, not LOG; it is sanitized by the `_RE_RESULTS_DIR` regex (`[A-Za-z0-9._-]+_VULNHUNT_RESULTS_…`) plus explicit `..`/`/`/`\` rejection (`verify_extract.py:95,136`). No crypto, cache, race, resource-exhaustion, or credential-scope sink is reached.
- **CROSS-CLASS** (input #9, `verify_resolve.py:249-252`, suspected class: NAV/CWE-22) — `results_dir` reaches path operations; sanitized.

### #10 — GitHub issue title/state/html_url (external-issue)
- **Disposition**: NO-MATCH (LOG)
- **Reason**: `state` is used only in the closed-issue filter (`verify.py:508`: `if issue.state != "closed"`), which is a content filter, not a security-critical check-then-act authorization gate. `title`/`html_url` are carried as metadata in `FetchedIssue`. No LOG-class sink. The `closed_at`/`state_reason` feed narrative timestamp logic only.

### #11 — GitHub comments (paginated) `body` (external-issue)
- **Disposition**: SAFE (LOG)
- **Reason (CWE-400)**: Comment accumulation is bounded — `list_comments` (`_github_verify.py:268-330`) stops at `max_pages` (default 20) OR cumulative `max_total_bytes` (default 5 MB), whichever hits first. The same bound caps `_build_preflight_text` (`verify.py:921-952`), which concatenates all comments for the Haiku extractor. Attacker comment volume cannot drive unbounded allocation or iteration.
- **Reason (race/cache/crypto)**: Comments flow synchronously through `build_narrative` → `_neutralize_markers` → `comments.md` → LLM. No concurrent access, no authorization cache, no crypto operation. `sorted(comments, key=...)` is deterministic, not a check-then-act.
- **CROSS-CLASS** (input #11, `verify_refs.py:145-153` + `verify.py:808-812`, suspected class: INJ/CWE-prompt-injection) — attacker text is interpolated into LLM prompts; neutralized by `BEGIN/END UNTRUSTED` markers + `_neutralize_markers`/`_neutralize_preflight_body` boundary-token substitution.

### #12 — GitHub issue events `event`/`actor`/`commit_id` (external-issue)
- **Disposition**: SAFE (LOG)
- **Reason (CWE-400)**: `list_events` (`_github_verify.py:333-381`) is bounded by `max_event_pages` (default 20). `commit_id` is stored in `IssueEvent` but is **not** used in any git argv on the verify path (the verify `--commit` flag, input #3, is the only commit source for `clone_at_commit`; event `commit_id` is metadata only). `_latest_close_timestamp` does `max(closes, key=lambda ev: ev.created_at)` — string comparison, no integer overflow, no allocation sizing. No crypto/cache/race sink.

### #13 — GraphQL userContentEdits diff (external-issue)
- **Disposition**: SAFE (LOG)
- **Reason (CWE-400)**: `list_user_content_edits` (`_github_verify.py:439-540`) caps per-node `diff` at `max_diff_bytes` (200 KB) and cumulative at `max_edit_total_bytes` (5 MB). GraphQL `first:100` also bounds node count.
- **Reason (deserialization)**: `reconstruct_original` (`_body_reconstruct.py:43-92`) treats the `diff` field as a **plain-text body snapshot** (string assignment + `sorted()` by timestamp), not pickle/yaml/ObjectInputStream deserialization. No unsafe deserialization sink.
- **CROSS-CLASS** (input #13, `verify_resolve.py:249-252`, suspected class: NAV/CWE-22) — reconstructed body's `results_dir` marker reaches path ops; sanitized by regex + forbidden-token rejection.

### #14 — issue-body markers `results_dir`/`finding_id` (external-issue)
- **Disposition**: NO-MATCH (LOG)
- **Reason**: `results_dir` → `stage_report`/`download_named_report` → path ops (NAV, see #9). `finding_id` (`VULN-NNN` regex) → narrative headers + `_verify_entry_count` set comparison (`verify.py:1069-1084`). No LOG-class sink. No integer arithmetic on attacker values.
- **CROSS-CLASS** (input #14, `verify_resolve.py:249-252`, suspected class: NAV/CWE-22) — sanitized.

### #15 — developer comment `repo_hint` (via Haiku) (external-issue) → CANDIDATE
- See [VULN-LOG-001] below.
- **CROSS-CLASS** (input #15, `clone.py:119`, suspected class: INJ/CWE-88 + NAV/CWE-918) — the resolved URL reaches git argv; mitigated by `_reject_option_like` + `--` (CWE-88) and the host allow-list in `resolve_repo_hint` (CWE-918). The LOG-class finding below is the credential-scope issue, separate from the SSRF/argv defense.

### #17 — GitHub custom-property values `RepoProperties.values` (external-issue)
- **Disposition**: DESIGN-INTENT
- **Reason**: Custom-property values are fetched from `GET /repos/{owner}/{repo}/properties/values` (`repo_properties.py:83-192`) and emitted as operator-configured metadata tags in the audit findings stream. This is the feature's designed purpose: stamp operational-context metadata. Values are strings (`_stringify`, `repo_properties.py:223-235`) with no crypto/cache/race/integer sink. Fetch is best-effort (failures downgrade to blank), bounded by a 30s timeout, no pagination. No CWE-400 (single REST GET). No LOG vulnerability.

### #19 — downloaded report dir name `results_dir_name` (external-issue marker)
- **Disposition**: NO-MATCH (LOG)
- **Reason**: Same `results_dir` value as #14. In `download_named_report` (`issues_remote_report.py:169-284`), `results_dir_name` is consumed only by `rglob(results_dir_name)` + `p.name == results_dir_name` comparison (`issues_remote_report.py:247-249`) — **not** by git argv. The git argv uses `sparse_path` (derived from `parse_owner_repo(source_repo_url)`, local-trust input #2) and `authed_url` (from `publish.destination_repo`, local-trust config). So #19 does NOT reach the C-17 git-argv sink. No LOG-class sink.
- **CROSS-CLASS** (input #19, `verify_resolve.py:249-252`, suspected class: NAV/CWE-22) — `results_dir_name` reaches `shutil.copytree(target)`; sanitized by the extraction regex.

---

## Phase 1 Candidate Leads — Evaluation

### C-14 [external-issue→prompt-injection] — CROSS-CLASS (INJ)
Not in LOG class group. Inputs #11/#13 reach LLM prompts. Neutralization appears exhaustive: `BEGIN_UNTRUSTED`/`END_UNTRUSTED` markers wrap all comment content (`verify_extract.py:278-304`); `_neutralize_markers` substitutes the `vulnhunt-fix-verify` substring inside user prose (`verify_extract.py:58-70`); `_neutralize_preflight_body` substitutes the `----- BEGIN/END COMMENTS -----` boundary tokens in the Haiku preflight input (`verify.py:960-971`). No LOG sink. Route to INJ agent.

### C-16 [external/MITM→CWE-345/287] — SAFE
`_preflight_standalone_tokens` (`__main__.py:523-590`) / `_is_pat_on_app_endpoint` (`__main__.py:602-606`) accepts a 401/403 as "auth succeeded" when the response **body contains** `_PAT_ON_APP_ENDPOINT_MARKER`. This is a heuristic, not cryptographic verification. However:
- **Gate 1 (reachability)**: This preflight is called **only** in `_run_scan_flow` (scan mode, `__main__.py:808-811`). The verify entry point (`_amain_verify`, `__main__.py:1089-1146`) does **not** call it. From the verify partition's entry point it is unreachable. It IS production-reachable via scan mode, so evaluated on merits:
- **Gate 2a/2b**: `resolve_verify(config.tls)` (`auth.py:37-42`) returns `ssl_cert_path` or `True`, **never `False`** — TLS verification is always on for the preflight `httpx.Client(verify=verify)` call. An intermediary cannot shape the 403 body without first compromising TLS, which is a separate, strictly stronger capability.
- **Gate 3**: An attacker who can shape the 403 body already holds TLS-level MITM over `api.github.com`; they could simply return HTTP 200. The preflight heuristic grants no new capability beyond what TLS compromise already gives.
- **Disposition**: SAFE — TLS verification (always on per `resolve_verify`) cryptographically authenticates the GitHub response; the body-substring classifier is a documented GitHub PAT-on-App-endpoint behavior pattern, not a missing-crypto-verification defect. Residual (operator points `tls.ssl_cert_path` at a proxy CA) is local-trust config, not attacker-controlled.

### C-17 [local→CWE-88] `issues_remote_report._run` — CROSS-CLASS (INJ), local-trust
`_run` (`issues_remote_report.py:59-78`) passes `authed_url` + `sparse_path` into git argv without `_reject_option_like` + `--`. This is CWE-88 = **INJ class**, not LOG.
- **Inputs**: `sparse_path` = `{source_owner}/{source_name}` from `parse_owner_repo(source_repo_url)` where `source_repo_url` is the target repo URL derived from the issue URL (**local-trust input #2**). `authed_url` = `inject_token(publish.destination_repo, …)` where `destination_repo` is local-trust config. The external-issue input #19 (`results_dir_name`) does **not** reach this git argv (only `rglob`/name comparison).
- **Disposition**: CROSS-CLASS (input #2, `issues_remote_report.py:112-131,217-236`, suspected class: INJ/CWE-88) — local-trust inputs; not attacker-controlled from the verify entry point. Route to INJ agent.

### C-18 [privilege] `_llm.py:275` `permission_mode="bypassPermissions"` — SAFE
- **Gate 0**: `_send_prompt` (`_llm.py:249-306`) hardcodes `permission_mode="bypassPermissions"` alongside `tools=[]`, `allowed_tools=[]`, `skills=[]`, `setting_sources=[]`, `cwd=tempfile.TemporaryDirectory`. With an empty tool set there is nothing for the permission system to gate or bypass — the model can only emit text.
- **Gate 2a**: The `permission_mode` value is a hardcoded literal, not influenced by any attacker-controlled input. The prompt *content* (comments text) is attacker-controlled, but it does not touch the `permission_mode` parameter. The verify skill session itself (`verify_runner.py:272`) uses `config.scan.permission_mode` (default `acceptEdits`) — a local-trust TOML/env value, not attacker-widened.
- **Disposition**: SAFE — no attacker-controlled input reaches the permission-mode sink; the one-shot `_llm` calls are tool-less and run in a throwaway tempdir.

---

## CANDIDATE

#### [VULN-LOG-001] Over-broad token-path prefix enables confused-deputy exfiltration of private repo content
- **Input**: #15 — developer comment `repo_hint` (external-issue; attacker posts a comment containing a URL-shaped cross-repo reference, extracted by the Haiku pre-flight at `verify_refs.py:109-161`).
- **Class**: CWE-441 (Confused Deputy) / CWE-269 (Improper Privilege Management) — credential scope over-permissioning.
- **Severity**: High
- **Location**: `verify_resolve.py:103-122` (`authorized_token_path_prefixes`) → `_url.py:80-126` (`inject_token` sink, line 123) → `clone.py:98-103` (`shallow_clone` attaches token).
- **Gate 0 (intended behavior?)**: The confused-deputy guard IS an intended security feature, but its prefix derivation uses the **owner segment** of each alias URL (`verify_resolve.py:119`: `owner = path.strip("/").split("/")[0]`). The intent is to authorize token attachment for operator-aliased repos; using owner-level granularity is broader than the specific aliased repo — it is a scope weakness, not the feature working as designed. Gate 0 does not eliminate.
- **Gate 1 (reachable?)**: Production-reachable. `_preflight_clone_requests` (`verify.py:842-918`) calls `authorized_token_path_prefixes(config.verify.repo_aliases, config.verify.token_path_prefixes)` at `verify.py:910` and passes the result into `clone_additional_repo` for every resolved comment hint. This is on the main verify path.
- **Gate 2a (attacker-controlled?)**: The `repo_hint` originates from a developer comment (external-issue trust). `resolve_repo_hint` (`verify_resolve.py:63-100`) returns a URL hint as-is when its host is in `allowed_hosts`. `allowed_hosts = (host, *config.verify.allowed_clone_hosts)` (`verify.py:909`), where `host` is the GitHub host (default `github.com`). So an attacker-supplied hint `https://github.com/<owner>/<anything>.git` is returned whenever `<owner>` matches the owner of any operator-configured alias (the owner is visible to the attacker from the issue URL itself). The attacker-controlled hint thus reaches `inject_token` with the over-broad prefix.
- **Gate 2b (sanitization?)**: Two defenses exist: (1) the SSRF host allow-list (`resolve_repo_hint`) — effective for non-GitHub hosts, but the attacker targets the *same* host (`github.com`), which is always allowed; (2) `_path_is_authorized` (`_url.py:63-77`) — present but **insufficient**: it matches `candidate.startswith(prefix + "/")`, and the prefix is the bare owner (e.g. `acme`), so `acme/any-private-repo` is authorized. The sanitizer matches the sink context (path-prefix scoping) but the prefix granularity is too coarse. Defense present but ineffective against same-org private repos. Candidate stands.
- **Gate 3 (new capability?)**: The attacker makes the agent attach the **scan token** (a PAT with broad `repo` scope, per `GitHubConfig` docstring `config.py:103-128`) to a clone of a **private** repo under the alias owner that the attacker cannot read themselves. The agent's verify skill then reads that private repo's contents; the LLM-generated verdict comment (posted back to the issue via `post_disposition`, `verify_post.py:150-157`) may surface file names, structure, or quoted code snippets from the private repo. The attacker reads the issue and thus exfiltrates private-repo content they could not otherwise access. This is a new capability: the attacker has no other path to make the agent read an org-private repo — without the token, `shallow_clone` of a private repo fails. Fixing the prefix granularity (use full `owner/repo` from each alias instead of bare `owner`) would close this without affecting the SSRF guard.
- **Entry Point**: `python -m agent --mode=verify <issue-url>` → `run_verify` → `_preflight_clone_requests`.
- **Data Flow**:
  1. Attacker posts a GitHub comment containing `repo_hint = "https://github.com/<alias_owner>/<private-repo>.git"` (input #15, external-issue; extracted by Haiku at `verify_refs.py:145-153`).
  2. `_process_clone_request` (`verify.py:974-1033`) calls `resolve_repo_hint(hint, aliases, allowed_hosts=(host, …))` → host `github.com` is allowed → URL returned (`verify_resolve.py:89-93`).
  3. `clone_additional_repo(url, …, allowed_token_path_prefixes=authorized_token_path_prefixes(config.verify.repo_aliases, …))` (`verify.py:1011-1019`).
  4. `authorized_token_path_prefixes` (`verify_resolve.py:103-122`) derives prefix `<alias_owner>` from each alias URL's first path segment (line 119).
  5. `shallow_clone` → `inject_token(url, scan_token, host, allowed_path_prefixes=("<alias_owner>",))` (`clone.py:98-103`) → `_path_is_authorized` returns True for `<alias_owner>/<private-repo>` (`_url.py:75`) → token injected as basic-auth (`_url.py:123`).
  6. `git clone` fetches the private repo with the scan token. Skill reads private content; verdict comment (`verify_post.py:55-80`) may quote it and is posted to the issue the attacker can read.
- **Root Cause**: `authorized_token_path_prefixes` scopes the confused-deputy guard at **owner** granularity instead of **owner/repo** granularity. An alias for `acme/shared-libs` authorizes token attachment for every repo under `acme/`, including private repos the operator never intended to expose to comment-driven clones.
- **Exploitability**: Practical when (a) the operator configures at least one `verify.repo_aliases` entry (otherwise the prefix tuple is empty and no token attaches) and (b) the scan token has `repo`/private-read scope (the typical PAT per `GitHubConfig` docstring). The attacker needs only comment-writing access on the target issue (the partition's stated attacker model) and knowledge of the alias owner (visible from the issue URL). A single comment with a same-host URL hint under the alias owner triggers the clone.

---

## Absent-Input / Conditional-Validation-Bypass Analysis

No CVB candidates found in the verify path:
- `scan_token` absence fails closed: `verify.py:175-180` (`if not scan_token: return _EXIT_AUTH_FAILURE`).
- Missing markers fail closed: `MarkerExtractionError` raised and mapped to `_EXIT_INFRA_FAILURE` (`verify.py:203-205`).
- Missing issue URLs fail closed: `verify.py:157-163`.
- The verify skill session is launched only after all staging succeeds; no security check is gated on an attacker-omittable input that would fail open.

## Completeness

All 16 inventory inputs (#2,3,4,6,7,8,9,10,11,12,13,14,15,17,19) have a disposition. No input is left unresolved.
