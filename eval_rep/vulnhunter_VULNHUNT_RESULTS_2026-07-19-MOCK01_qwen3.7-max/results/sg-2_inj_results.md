# Partition SG-2: INJ Trace Results

**Agent:** INJ (Injection)
**Class scope:** SQL, command, path traversal, SSRF/URL injection, XSS (all variants), open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload
**Codebase root:** `/Users/schenksj/tmp/x/hunting/vulnhunter`

---

## Summary

| # | Input | Disposition |
|---|---|---|
| 2 | CLI positional `targets` (issue URLs) | SAFE |
| 3 | CLI flag `--config` | SAFE |
| 4 | CLI flag `--model` | SAFE |
| 6 | CLI flag `--commit` | SAFE |
| 7 | CLI flag `--scratch-dir` | SAFE |
| 17 | Config file (TOML) | SAFE |
| 18 | Broker token file (JSON) | SAFE |
| 20 | Repo hint URL (from issue body) | SAFE |
| 21 | Commit SHA (CLI or issue) | SAFE |
| 22 | GitHub API response body | NO-MATCH |
| 23 | GitHub issue body (verify) | SAFE |
| 24 | GitHub issue comments | NO-MATCH |
| 25 | GitHub webhooks/edit history | DESIGN-INTENT |
| 48 | Repo hint URL (cross-repo) | SAFE |

**CANDIDATE count:** 0
**SAFE count:** 10
**NO-MATCH count:** 2
**DESIGN-INTENT count:** 1
**CROSS-CLASS count:** 0

---

## Input-by-Input Trace

### Input #2: CLI positional `targets` (issue URLs)

**Disposition: SAFE** — reason: list-form argv (no `shell=True`); URL parsed by `urlparse`; owner/repo constrained by URL format; integer validation on issue number.

**Trace:**
- Source: `__main__.py:110` (`targets = nargs="+"`)
- → `_amain_verify()` `__main__.py:1133` → `verify.run_verify(issue_urls=list(args.targets))`
- → `ghv.parse_issue_url(url)` `verify.py:166` extracts `owner`, `repo`, `number`, `kind` via `urlparse`
  - `number` parsed as `int()` at `_github_verify.py:176` → type-constrained
  - `owner`/`repo` from URL path segments, constrained by GitHub URL format
- → `get_issue()` at `_github_verify.py:246`: builds URL `f"{api_base(host)}/repos/{ref.owner}/{ref.repo}/issues/{ref.number}"` — owner/repo are URL path segments (no `/` or `..` possible in a single segment per `urlparse` split-on-`/` logic)
- → `clone_target_repo()` at `verify.py:307` derives `repo_url` from `host`/`owner`/`repo` (all constrained)
- → `shallow_clone()` at `clone.py:118`: subprocess list-form argv, `_reject_option_like()` guard on URL

**Sinks reached (INJ-class):** S1, S2, S4, S5 (subprocess.run, all list-form). All defended by:
- `shell=True` never used (list-form argv)
- `_reject_option_like()` at `clone.py:38` blocks option-like URL
- `_derive_repo_name()` at `clone.py:44-53` sanitizes directory name: `re.sub(r"[^A-Za-z0-9._-]", "_", last)`

---

### Input #3: CLI flag `--config`

**Disposition: SAFE** — reason: path to TOML file, loaded by `tomllib.load()` which produces typed Python structures; config values are consumed via typed dataclasses with explicit coercion; no INJ-class sink reached by the raw path.

**Trace:**
- Source: `__main__.py:118-122`
- → `load_config(args.config)` at `__main__.py:764, 1096`
- → `_resolve_config_path()` at `config.py:312-335`: `Path(explicit).expanduser().resolve()` — resolved to absolute
- → `tomllib.load(fh)` at `config.py:401` — produces Python dict, not string-interpolated anywhere
- → config values consumed via `_resolve()` at `config.py:356-389` with per-field type coercion

**No INJ-class sink reached.** The config path is used only for file open (read, not write) with `Path.open("rb")`.

---

### Input #4: CLI flag `--model`

**Disposition: SAFE** — reason: string value passed to Claude Agent SDK as model selector; no `eval()`, no file path construction, no subprocess reach.

**Trace:**
- Source: `__main__.py:123-127`
- → `args.model` → `model_override` passed to `run_verify()` at `verify.py:140`
- → `run_verify_session(model_override=model_override)` at `verify_runner.py:248`
- → `model = model_override or config.anthropic.model` at `verify_runner.py:260`
- → `ClaudeAgentOptions(model=model, ...)` at `verify_runner.py:275` — passed to SDK

**No INJ-class sink.** The model string is only consumed by the SDK's model routing (API request to Anthropic).

---

### Input #6: CLI flag `--commit`

**Disposition: SAFE** — reason: `_COMMIT_SHA_RE` (`^[0-9a-f]{7,40}$`) and `_reject_option_like()` at `clone.py:28,205` enforce hex-SHA format; CWE-88 is a pre-existing defense.

**Trace:**
- Source: `__main__.py:254-261`
- → `args.commit` → `commit` parameter in `run_verify()` at `verify.py:137`
- → `clone_target_repo(commit=commit)` at `verify.py:307-314`
- → `clone_at_commit()` at `clone.py:170-291`:
  - `clone.py:201`: `if not commit: raise ValueError`
  - `clone.py:205`: `if not _COMMIT_SHA_RE.match(commit): raise ValueError`
  - → S3 `subprocess.run([...,"rev-parse","HEAD"])` at `clone.py:224` — static argv
  - → S4 `subprocess.run([...,"fetch","--","--depth","1", effective_url, commit])` at `clone.py:250` — commit is validated hex SHA
  - → S5 `subprocess.run([...,"checkout","--detach", commit])` at `clone.py:275` — commit is validated hex SHA

**All subprocess sinks defended by:** hex-SHA regex, list-form argv, `_reject_option_like()`.

---

### Input #7: CLI flag `--scratch-dir`

**Disposition: SAFE** — reason: path resolved via `expanduser().resolve()`; `_contained_run_dir()` blocks containment escape (CWE-22 pre-existing defense).

**Trace:**
- Source: `__main__.py:262-267`
- → `__main__.py:1111`: `scratch_dir = Path(args.scratch_dir).expanduser().resolve()`
- → `scratch_base_dir` parameter in `run_verify()` at `verify.py:137`
- → `verify.py:298`: `scratch_root = ... .expanduser().resolve()`
- → `_contained_run_dir(scratch_root, run_id)` at `verify.py:751-764`:
  - `run_dir = (root / run_id).resolve()`
  - If `run_dir` escapes `root` → `raise ValueError`
- → `run_dir.mkdir(parents=True)` at `verify.py:301`

**Path operations defended by:** `resolve()` normalization + containment check.

---

### Input #17: Config file (TOML) — all `[sections]`

**Disposition: SAFE** — reason: `tomllib` produces Python native types; config values are consumed through typed dataclass fields with explicit `_coerce()` per `_resolve()` at `config.py:342-389`. No raw string from config reaches a subprocess, file write, or URL-construction sink without type coercion.

**Trace:**
- Source: `config.py:392-872` (`load_config`)
- → `tomllib.load(fh)` at `config.py:401`
- → Each section loaded via `_resolve()` with explicit `kind` parameter for type coercion
- → `repo_aliases` loaded as `dict[str,str]` at `config.py:761-765` — values are treated as trusted operator config
- → Config values reach sinks only after passing through `AgentConfig` dataclass validation (e.g., `clone_timeout_seconds` is int, `model` is str, etc.)

**No INJ-class sink reached by raw config data.** Config values flow into sinks only via typed dataclass fields.

---

### Input #18: Broker token file (JSON) — `token`, `expires_at`, `app_id`

**Disposition: SAFE** — reason: `json.loads` produces typed data; `isinstance(token, str)` check at `token_client.py:108` prevents type confusion; only `token` field is consumed (in `Authorization` HTTP header via `BrokerTokenAuth`).

**Trace:**
- Source: `token_client.py:58-64`
- → `_read_broker_file()` at `token_client.py:96-102`: reads `{broker_dir}/{role}.json`
- → `_read_token_field()` at `token_client.py:105-112`:
  - `json.loads(path.read_text())` — standard JSON parsing
  - `isinstance(token, str)` type check at line 108
- → Token consumed by `BrokerTokenAuth.auth_flow()` at `token_client.py:90-92` in `Authorization: Bearer {token}` header

**`expires_at` and `app_id` are never consumed** by the agent — only `token` is read from the file. No INJ-class sink.

---

### Input #20: Repo hint URL (from issue body)

**Disposition: SAFE** — reason: `resolve_repo_hint()` enforces `allowed_clone_hosts` allowlist (CWE-918 pre-existing); `_reject_option_like()` blocks option-like URLs (CWE-88 pre-existing); `inject_token()` enforces host + path prefix matching (CWE-441 pre-existing).

**Trace:**
- Source: `verify_resolve.py:63-100` (`resolve_repo_hint`)
- Hint extracted by LLM from comment text (see Input #24)
- → `resolve_repo_hint(hint, aliases, allowed_hosts=allowed_hosts)` at `verify.py:1001`
  - `verify_resolve.py:89-93`: if URL-shaped, host must be in `allowed_hosts` (case-insensitive check)
  - `verify_resolve.py:100`: elif alias match, return alias value (trusted operator config)
  - else: return `None` → hint recorded as ignored
- → If resolved: `clone_additional_repo(url, ...)` at `verify.py:1012`
- → `shallow_clone(url, ...)` at `verify_resolve.py:148`
  - → S1: subprocess list-form with `_reject_option_like()` guard
  - `inject_token()` at `clone.py:98-103`: host-match + path-prefix enforcement

**All pre-existing INJ defenses apply.**

---

### Input #21: Commit SHA (CLI or issue)

**Disposition: SAFE** — reason: `_COMMIT_SHA_RE` enforces hex-SHA format; `_reject_option_like()` blocks option injection; same defense path as Input #6.

**Trace:** Identical to Input #6 (see above). `clone.py:205` enforces `^[0-9a-f]{7,40}$`.

---

### Input #22: GitHub API response body (issue body, labels)

**Disposition: NO-MATCH** — the agent fetches issues via GitHub REST API and consumes the response as JSON data. The response body fields (`body`, `labels`, `title`, etc.) are:
- `body`: extracted and stored, but never reaches an INJ-class sink (not interpolated into URLs, subprocess calls, or file writes beyond the verify markdown file)
- `labels`: parsed into `list[str]` at `_github_verify.py`, consumed for homogeneity check only
- `owner`/`repo`: extracted from the CLI-supplied issue URL (Input #2), NOT from the API response body

The GitHub API response is the authoritative source for issue metadata. Data from the response (body, title, labels) flows into:
- `_FetchedRecord.body` → `extract_markers()` → regex extraction (not interpolation)
- `_FetchedRecord.body` → `reconstruct_original()` → stored in `original_body` field
- `original_body` → archival comment post (Design-Intent, see Input #25)

No INJ-class sink is reached by the response body data in the *agent's own* processing.

---

### Input #23: GitHub issue body (verify) — `FetchedIssue.body`

**Disposition: SAFE** — reason: machine markers (`vulnfix-key`, `vulnhunt-finding-id`, `vulnhunt-results-dir`) are extracted via strict regex with character-class constraints; `_RESULTS_DIR_FORBIDDEN` blocks path traversal tokens (CWE-22 pre-existing); `finding_id` constrained to `VULN-\d{3}`.

**Trace:**
- Source: `verify.py:574-579` (body after reconstruction or as-is)
- → `extract_markers(original_body)` at `verify.py:576`
  - `verify_extract.py:117-119`: three regex patterns
  - `_RE_RESULTS_DIR` at `verify_extract.py:88-92`: character class `[A-Za-z0-9._-]` with `_VULNHUNT_RESULTS_` suffix requirement
  - `verify_extract.py:136`: `_RESULTS_DIR_FORBIDDEN = ("..", "/", "\\")` post-check
- → `results_dir_name` = `m_dir.group(1)` → used in `stage_report()` at `verify.py:323`
- → `stage_report()` at `verify_resolve.py:201-255`:
  - `download_named_report(source_repo_url, results_dir_name, ...)` — name passed to git sparse-checkout
  - `shutil.copytree(downloaded.path, destination_dir / results_dir_name)` at `verify_resolve.py:252` — path join, not string interpolation

**All pre-existing INJ defenses (CWE-22) apply.**

**`finding_id`** (= `VULN-\d{3}`):
- Used as `dict` key at `verify.py:1104` — no sink
- Used in `build_kickoff_prompt()` at `verify_runner.py:137` — rendered as comma-separated string in prompt text (not a sink)
- Used in `render_comments_file()` at `verify_extract.py:295` — rendered as markdown heading (safe: heading context, `VULN-\d{3}` cannot inject markdown)
- Constrained to 3 digits → no injection vector

---

### Input #24: GitHub issue comments

**Disposition: NO-MATCH** — comments flow to three destinations, none of which are INJ-class sinks in the agent:

1. **`comments.md`** (verify_extract.py:222-332): comments rendered as markdown sections in a file consumed by the verifier skill. The `_neutralize_markers()` function at `verify_extract.py:58-70` neutralizes boundary markers (CWE-1427 pre-existing). The markdown file is INPUT to the verifier skill — the skill is the consumer, not an INJ sink in the agent. GitHub markdown rendering sanitizes HTML server-side.

2. **Preflight extractor** (verify.py:852-918, verify_refs.py:109-161): comment bodies concatenated into `_build_preflight_text()` → `_neutralize_preflight_body()` (boundary token substitution) → sent to LLM for cross-repo reference extraction. Output (`repo_hint` strings) is consumed by `resolve_repo_hint()` with `allowed_hosts` guard (CWE-918 pre-existing). Even if prompt injection caused the LLM to output fake hints, `resolve_repo_hint()` would reject non-aliased, non-allow-listed hosts.

3. **Log output** (verify.py:534-553): comment bodies logged at INFO level. Log injection (CWE-117) is a LOG-class concern, not INJ.

No INJ-class sink is reached by comment data in the agent's own processing.

---

### Input #25: GitHub webhooks/edit history (`userContentEdits`, diffs)

**Disposition: DESIGN-INTENT** — reason: the reconstructed original body is intentionally archived as a GitHub comment for audit purposes. The agent's archival comment reproduces the original issue body to preserve context when body tampering is detected.

**Trace:**
- Source: `_github_verify.py:439-540` (`list_user_content_edits`)
- → `_body_reconstruct.py:43-92` (`reconstruct_original`): extracts oldest edit's `diff` as the reconstructed body
- → `verify.py:556-567`: `original_body = reconstruct_original(issue.body, edits)`
- → `verify.py:1152`: passed to `post_disposition(..., original_body=record.original_body, ...)`
- → `verify_post.py:168-170`: `archival_body = _ARCHIVAL_HEADER + original_body` → `post_comment(client, host, ref, archival_body)`

The archival comment posts the original body under the agent's identity. This is the intended audit mechanism: the agent preserves the pre-tampering body on the issue for human reviewers. The body was authored by a GitHub user and originally posted on the same issue. Posting it again in an archival comment reproduces content already present on the issue (just in an earlier form).

**Not an INJ finding:** the agent deliberately re-publishes user-authored content as part of its audit function. This is the application working as designed.

---

### Input #48: Repo hint URL (cross-repo, from issue comments)

**Disposition: SAFE** — reason: same defense chain as Input #20. The `repo_hint` extracted from LLM analysis of attacker-authored comments is gated by `resolve_repo_hint()` with `allowed_clone_hosts` allowlist (CWE-918 pre-existing); subprocess sinks use list-form argv with `_reject_option_like()` (CWE-88 pre-existing); `inject_token()` enforces host + path prefix matching (CWE-441 pre-existing).

**Trace:** Identical to Input #20 (see above). Data flow:
- Comment body → `_build_preflight_text()` → `_neutralize_preflight_body()` (CWE-1427)
- → LLM extraction → `repo_hint` string
- → `resolve_repo_hint(hint, aliases, allowed_hosts=...)` at `verify.py:1001`
- → `_sanitize_clone_subdir(hint)` at `verify.py:1036-1063`: replaces every non-alphanumeric/`-_` char with `_`, truncates to 80 chars, falls back to SHA-256 prefix for empty/dot-only results
- → `shallow_clone(url, ...)` with all standard guards

---

## Absent-Input Analysis (Conditional Validation Bypass)

After tracing all inputs, checked behavior when each security-critical input is omitted:

| Input | When absent | Fails closed? |
|---|---|---|
| #2 targets | argparse `nargs="+"` rejects empty list | Yes — argparse error |
| #3 --config | defaults to env/TOML fallback; missing config only fatal if env vars insufficient | Yes — clear error at `_resolve()` |
| #6 --commit | `args.commit` defaults to `None`; `clone_target_repo()` at `verify.py:307` takes None gracefully (uses `shallow_clone` instead of `clone_at_commit`). At `clone.py:200`: `if not commit: raise ValueError` | Yes — explicit check |
| #7 --scratch-dir | defaults to None; falls back to `config.verify.scratch_base_dir` | Yes — config default applies |
| scan_token | `if not scan_token: ... return _EXIT_AUTH_FAILURE` at `verify.py:175-180` | Yes — exit 3 |
| Markers in body | `extract_markers()` raises `MarkerExtractionError` if any marker missing | Yes — error propagated |

**No conditional validation bypasses found.** All security-critical checks fail closed when inputs are absent.

---

## Authentication Branch Enumeration

Not applicable for this partition. The verify-mode CLI uses a single authentication path:
- GitHub token (scan role) from config or broker file — used for REST/GraphQL + clone
- Anthropic API key or OAuth (bedrock) — used for SDK sessions

No multi-auth branching exists in the verify-mode entry point.

---

## Final Disposition Table

| # | Input | Disposition | Detail |
|---|---|---|---|
| 2 | CLI `targets` (issue URLs) | SAFE | urlparse parses URL; int() on number; list-form argv; `_reject_option_like` guard |
| 3 | CLI `--config` | SAFE | TOML loaded by tomllib; typed dataclass; no raw string to INJ sink |
| 4 | CLI `--model` | SAFE | String passed to SDK model selector; no eval/file/subprocess |
| 6 | CLI `--commit` | SAFE | `_COMMIT_SHA_RE` hex validation; `_reject_option_like`; CWE-88 pre-existing |
| 7 | CLI `--scratch-dir` | SAFE | `expanduser().resolve()` + `_contained_run_dir()` containment check; CWE-22 pre-existing |
| 17 | Config TOML | SAFE | Typed dataclass consumption; `_coerce()` per field; no raw interpolation |
| 18 | Broker token file | SAFE | `isinstance(token, str)` check; only `token` field consumed |
| 20 | Repo hint URL (issue) | SAFE | `allowed_clone_hosts` allowlist; `_reject_option_like`; `inject_token` host guard; CWE-918/88/441 pre-existing |
| 21 | Commit SHA | SAFE | Same as #6 |
| 22 | GitHub API response | NO-MATCH | Response data consumed as JSON; fields don't reach INJ sinks in agent |
| 23 | Issue body (verify) | SAFE | Regex character-class + `_RESULTS_DIR_FORBIDDEN` on `results_dir`; `finding_id` constrained to `VULN-\d{3}`; CWE-22 pre-existing |
| 24 | Issue comments | NO-MATCH | Three destinations (comments.md, preflight LLM, log); none are INJ-class sinks; CWE-1427 + CWE-918 pre-existing |
| 25 | Edit history/diffs | DESIGN-INTENT | Archival comment reproduces original body for audit; intentional re-publication |
| 48 | Repo hint URL (cross-repo) | SAFE | Same as #20; `_sanitize_clone_subdir` further sanitizes directory name |
