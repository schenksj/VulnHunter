# SG-1 (scan) — INJ Trace Agent Results

> Class group: SQL, command, path traversal, SSRF/URL injection, XSS (all
> variants), open redirect, XXE, LDAP, API query lang, code eval/SSTI,
> file upload.
> Target: first-party Python under `vulnhunter-agent/` (import root `agent/`).
> Mode: READ-ONLY / static only.

## Sink inventory (INJ-relevant, verified by reading source)

- **Subprocess / argv (CWE-88 command/argv injection)**
  - `agent/clone.py:118` `subprocess.run([git,"clone",...,"--",effective_url,target])`
  - `agent/clone.py:148` `subprocess.run([git,"remote","set-url","origin",repo_url])`
  - `agent/clone.py:224,250,275` git rev-parse / fetch / checkout (`commit`)
  - `agent/publish.py:170` `_run` (static git argv; `publish.branch`, `authed_url`)
  - `agent/runner.py:375` `_run_git` (static args only)
  - `agent/issues_remote_report.py:69` `_run` (git clone/sparse; `authed_url`,
    `publish.branch`, `sparse_path`)
- **Outbound HTTP / URL construction (SSRF / URL path injection, CWE-918/22)**
  - `agent/publish.py:91,102,119,122,128` `f"{api}/repos/{owner}/{name}..."`
  - `agent/issues.py:241,256,268,336,382,424` owner/name into API path
  - `agent/issues_fetch.py:92` `f"{api}/repos/{owner}/{name}/issues"`
  - `agent/repo_properties.py:129` `f"{api}/repos/{owner}/{name}/properties/values"`
  - (`owner`/`name` everywhere from `agent/_github.py:35 parse_owner_repo`,
    which does NOT sanitize path-separator / `..` characters)
- **Filesystem open (CWE-22 / CWE-732)**
  - `agent/audit.py:339` `os.open(path, O_WRONLY|O_APPEND|O_CREAT, 0o600)`
    (path from `AuditPaths.from_config` — config `events_path`/`findings_path`)
  - `agent/manifest.py:104` `tmp_path.write_text(json.dumps(...))` (path is
    agent-owned `results_dir/scan_manifest.json`)
- **Markup / XSS sinks (CWE-79)**
  - `agent/issues_render.py:104` `render_body` -> GitHub issue body
    (`_sanitize_for_issue_body` on attacker-influenced fields)
  - `agent/issues_render.py:92` `render_title` -> GitHub issue title (plain-text
    render context on GitHub)
  - `agent/templates/issue_body.md:41` `<!-- vulnhunt-finding-id: {VULN_ID} -->`
    ({VULN_ID} = `Finding.id`, NOT sanitized)

No SQL DB, `eval`/`exec`/`compile` on user data, XML/XXE parsers, LDAP APIs, or
multipart upload receivers exist in this partition's file scope.

## Per-input dispositions

### #1 — CLI positional `repo_url` (`args.targets[0]`) — local
Reaches `clone.py` subprocess (guarded by `--` separator +
`_reject_option_like` at `clone.py:109`) and, via `parse_owner_repo`, the
httpx URL-path sinks in `publish.py`/`issues*.py`/`repo_properties.py`.
- **DESIGN-INTENT (#1)**: cloning + posting to the operator-chosen target repo
  is the application's core purpose (Gate 0). Input is local-trust
  (operator CLI); not attacker-controlled (Gate 2a). Subprocess argv guards are
  complete. `parse_owner_repo` owner/name reach URL paths but origin is local.
  Structural note: `parse_owner_repo` (`agent/_github.py:35`) does not reject
  `/`, `..`, or URL-special chars in owner/name — safe only while every source
  of `repo_url` here is operator-local.

### #2 — CLI `--config` path — local
Reaches `config.py:319` `_resolve_config_path` -> `Path(...).resolve()` ->
`tomllib.load` (file READ of operator config). Path is operator-supplied
config location. Config field values flow onward to the same sinks as #16.
- **DESIGN-INTENT (#2)**: loading operator-supplied config is the app's
  function; local-trust.

### #3 — CLI `--model` — local
Reaches `runner.py:551` `model` -> `_build_vulnhunt_prompt` (f-string into SDK
prompt text) and `_model_tag` (results-dir name). Not a SQL/command/URL/file/
eval sink; it is prompt text for the LLM SDK session.
- **NO-MATCH (#3)**: does not reach an INJ-class sink.

### #4 — CLI `--clone-dir` — local
Reaches `clone.py:79` `base = Path(clone_base_dir).resolve()`; `target =
base / _derive_repo_name(repo_url)` where `_derive_repo_name` (`clone.py:44`)
sanitizes to `[A-Za-z0-9._-]`. `target` is a `Path` passed to `subprocess.run`
as a positional after `--`.
- **DESIGN-INTENT (#4)**: operator-chosen clone location; repo-name component
  is charset-sanitized; local-trust.

### #5 — CLI `--re-clone` (bool) — local
Boolean gating `shutil.rmtree` of an existing agent-owned clone dir. Not an
INJ sink.
- **NO-MATCH (#5)**.

### #6 — CLI `--scan-id` — local
Reaches `runner.py` -> `build_settings.py:124`
`resource_attributes = f"{resource_attributes},scan.id={scan_id}"` (OTEL env
var string). Plain env-var value, not a command/URL/file/eval sink.
- **NO-MATCH (#6)**.

### #7 — CLI `--read-only`/`--no-read-only` (bool) — local
Boolean affecting SDK prompt suffix + tool list. Not an INJ sink.
- **NO-MATCH (#7)**.

### #8 — CLI `--enable-bash` (bool) — local
Boolean toggling `"Bash"` in the SDK tool visibility/permission list. Not a
direct INJ sink in agent code.
- **NO-MATCH (#8)**.

### #9 — CLI `--issues-target-repo` — local
`target_repo_url = args.issues_target_repo or config.issues.target_repo or
repo_url` (`__main__.py:1052`) -> `post_issues` ->
`parse_owner_repo(target_repo_url)` -> owner/name into httpx URL paths in
`issues.py` (e.g. `:336` POST `/repos/{owner}/{name}/issues`). Same structural
note as #1: owner/name unsanitized, but origin is operator-local.
- **DESIGN-INTENT (#9)**: posting issues to the operator-chosen repo is the
  app's function (Gate 0); local-trust (Gate 2a).

### #10 — CLI `--app-id` — local
Reaches `config.audit.app_id` -> audit event builders -> audit JSONL as a JSON
data field (`audit.py:_serialize`). File PATH comes from config (#12), not
app_id. No URL/command/eval sink; JSON-serialized data content.
- **NO-MATCH (#10)**.

### #11 — CLI `--audit-actor` — local
Same as #10: `actor` field in audit JSON records (data content). No INJ sink.
- **NO-MATCH (#11)**.

### #12 — CLI `--audit-events-path`/`--audit-findings-path` — local
Reaches `AuditPaths.from_config` (`audit.py:176`) ->
`Path(...).expanduser().resolve()` -> `audit.py:339` `os.open(path,
O_WRONLY|O_APPEND|O_CREAT, 0o600)`. This IS a file-open sink with a path from
input, but the input is operator-local config (the audit output destination).
- **DESIGN-INTENT (#12)**: writing audit to the operator-chosen path is the
  app's function; local-trust. File is created 0o600, parent dir 0o700
  (CWE-732 hardened at `audit.py:334-341`).

### #13 — CLI `--repo-property NAME=VALUE` — local
Reaches `_cli_repo_properties` (`__main__.py:704`) -> `RepoProperties.values`
-> `audit.build_finding_event(repo_properties=props.values)` ->
`record[key]=value` -> audit JSONL. Field NAME becomes a JSON key, VALUE a JSON
value (json-encoded). Repo-properties are emitted to the audit findings stream
ONLY; they do NOT reach GitHub issue bodies (issue body uses `Finding` fields,
not repo_properties). No URL/command/file/eval sink.
- **NO-MATCH (#13)**.

### #14 — Env vars `VULNHUNT_*` — local
Same sinks as #16 (config fields resolved via `_resolve`, env > TOML > default
at `config.py:356`). All destinations are operator-local config values.
- **DESIGN-INTENT (#14)**: operator-supplied config; local-trust.

### #15 — Env `ANTHROPIC_API_KEY` — local
Reaches `config.py:426` `api_key` -> `build_settings.py:110`
`env["ANTHROPIC_API_KEY"]` (SDK auth env var). Credential, not an INJ sink.
- **NO-MATCH (#15)**.

### #16 — Config TOML file — local
Reaches all config fields. INJ-relevant derived values: `publish.destination_repo`
-> `parse_owner_repo` -> owner/name into `publish.py` httpx URL paths AND
`inject_token` + subprocess (`publish.py:289,299`); `publish.branch` into git
argv (`publish.py:284,299,373`); `config.github.host` -> `api_base`/`inject_token`;
`config.issues.target_repo` (as #9); audit paths (as #12); `scan.clone_base_dir`
(as #4); `config.issues.labels` -> `quote(label, safe="")` into URL path
(`issues.py:240`, URL-encoded).
- **DESIGN-INTENT (#16)**: operator-configured values; local-trust (Gate 2a).
  Subprocess argv pieces (`publish.branch`, `authed_url`) are local config;
  `issues_remote_report.py:69` `_run` lacks a `--` separator / option-reject
  guard, but `authed_url` always begins `https://` (from `inject_token`) and
  `publish.branch`/`sparse_path` are local config — not attacker-controlled.

### #17 — GitHub API response (repo custom-property values) — EXTERNAL
`repo_properties.py:143` `client.get(url)` response -> `_coerce_from_payload`
(`:195`) -> `RepoProperties.values` (field NAME from local config
`github_property_map`; VALUE from the API, stringified via `_stringify`).
Flows ONLY to `audit.build_finding_event(repo_properties=...)` -> audit JSONL
as JSON data values (redacted via `_redact` at `audit.py:368`, then
json-encoded). Does NOT reach GitHub issue bodies, URL paths, commands, file
paths, or eval. The httpx URL at `repo_properties.py:129` is built from owner/name
derived from #1 (local), not from #17.
- **NO-MATCH (#17)**: external data reaches only audit JSONL as serialized
  data content; no INJ-class sink.

### #18 — Scan results dir contents (LLM-generated findings) — second-order
`issues_extract.extract_findings` (`issues_extract.py:182`) reads
`results_dir/README.md` -> Haiku/Sonnet extractor -> `Finding` dataclass
(`id,title,cwe,...,poc_path,exploit_test_path`). Flows to:
1. `issues_render.render_body` -> GitHub issue body (POSTed via
   `issues.py:336` `client.post(url, json=payload)`). Attacker-influenced fields
   sanitized by `_sanitize_for_issue_body` (`issues_render.py:104`:
   `html.escape(quote=False)` + backslash-escape of ``\ `` ` [ ]``).
2. `issues_render.render_title` -> GitHub issue title. Title is a plain-text
   render context on GitHub (no markdown/HTML rendering in titles) -> not an
   XSS sink.
3. `audit_extract.build_finding_events` -> audit JSONL (redacted + json-encoded
   data); `finding_id_for` validates id via `_VULN_ID_RE` (`audit.py:149`)
   before it enters audit `finding_id`.
4. `manifest.py:84` `[asdict(f) for f in findings]` -> `scan_manifest.json`
   (json-encoded data; agent-owned path).
5. `issues_dedup` -> LLM prompt construction (CWE-1427 prompt injection, not an
   INJ-class sink; wrapped in a nonce envelope at `issues_dedup.py:147`).

#### CANDIDATE — unsanitized `Finding.id` in GitHub issue body comment

- **CANDIDATE (#18, `agent/templates/issue_body.md:41` /
  `agent/issues_render.py:159`, CWE-79 stored XSS / third-party markup
  injection)**

#### [VULN-001] Unsanitized finding id injected into GitHub issue body HTML comment
- **Input**: #18 — LLM-extracted `Finding.id` (second-order, from scanned repo
  README content)
- **Class**: CWE-79: Stored XSS / third-party markup injection
- **Severity**: Medium (stored XSS requiring victim interaction — a user must view the GitHub issue)
- **Location**: `agent/templates/issue_body.md:41`
  (`<!-- vulnhunt-finding-id: {VULN_ID} -->`), value supplied at
  `agent/issues_render.py:159` (`"VULN_ID": f.id`)
- **Gate 0 (intended behavior?)**: Partial. The footer markers are
  deliberately unsanitized "so the footer markers stay exact"
  (`issues_render.py:153-154`), but the design assumes `f.id` is a
  well-formed `VULN-NNN`. The extractor (`issues_extract.py:151`
  `fid = str(raw.get("id","")).strip()`) does NOT validate the id format
  before returning it, so the design assumption is unenforced on this path.
- **Gate 1 (reachable?)**: Production-reachable. `post_issues` is called from
  `_run_scan_flow` (`__main__.py:1056`) with no env gate; `render_body` is
  called per-finding in `post_issues` (`issues.py:961`); `_create_issue`
  POSTs to GitHub. Multiple production call sites.
- **Gate 2a (attacker-controlled?)**: Yes, second-order. `f.id` is the LLM
  extractor's output from the scanned repo's README. The scanned repo may be
  untrusted (operator-chosen but attacker-authored). The extractor
  (`issues_extract.py:200-206`) interpolates the README content into the LLM
  user message WITHOUT a nonce/data envelope (unlike `issues_dedup._build_user_msg`
  which envelopes at `issues_dedup.py:147`), so the extractor is susceptible to
  prompt injection from scanned repo content and can be steered to emit a
  non-`VULN-NNN` `id`. The threat model explicitly marks #18 as
  "second-order attacker-controlled via the scanned repo's content."
- **Gate 2b (sanitization?)**: None on this path. `render_body`
  (`issues_render.py:159`) places `f.id` into the `{VULN_ID}` placeholder
  in the "NOT sanitized" field group (`issues_render.py:153`), so no
  `_sanitize_for_issue_body` is applied. Contrast: the SAME `f.id` IS
  validated via `_VULN_ID_RE` and coerced to `"unknown"` on the audit path
  (`audit.py:149` `finding_id_for`) — an inconsistency confirming the
  issues-render path lacks an equivalent guard. A payload like
  `--><img src=x onerror=alert(1)>` in `f.id` breaks out of the
  `<!-- vulnhunt-finding-id: ... -->` HTML comment in the rendered issue
  body. The `_sanitize_for_issue_body` function (if applied) would escape `>`
  to `&gt;`, preventing the breakout — confirming the sanitizer matches the
  sink context but is simply not applied here.
- **Gate 3 (new capability?)**: Attacker gains the ability to inject
  arbitrary markup into a GitHub issue body posted under the operator's
  identity (with the `scan`-role token). Practical script execution is
  bounded by GitHub's own HTML sanitizer (strips event handlers /
  `javascript:` URLs) — but per methodology we do not assume downstream
  defenses outside the audited codebase. At minimum the attacker achieves
  visible markup injection (misleading content / broken layout) in a
  security-finding issue, which the operator cannot achieve without this
  path (the operator does not author issue bodies; the agent does). The
  attacker cannot already achieve this outcome via any other path — all
  other Finding fields are sanitized, and the issue title is plain-text
  rendered by GitHub.
- **Entry Point**: `python -m agent --mode=scan <repo_url> [--issues]` ->
  `_run_scan_flow` (`__main__.py:789`) -> issues stage
- **Data Flow**: scanned repo README (`results_dir/README.md`)
  -> `issues_extract.extract_findings` (`issues_extract.py:198` `read_text`)
  -> LLM extractor user message (`issues_extract.py:200-206`, no data envelope)
  -> `Finding.id` (`issues_extract.py:162`, unvalidated)
  -> `render_body` field `"VULN_ID": f.id` (`issues_render.py:159`)
  -> `agent/templates/issue_body.md:41` `<!-- vulnhunt-finding-id: {VULN_ID} -->`
  -> `_create_issue` POST `/repos/{owner}/{name}/issues` (`issues.py:336`,
  json-encoded body) -> GitHub renders the issue body.
- **Root Cause**: `issues_render.render_body` treats `Finding.id` as a
  trusted machine-parseable footer marker but does not validate it against
  the `VULN-\d+` form the design assumes; the extractor emits it unvalidated
  and (unlike the audit path) no `_VULN_ID_RE` coercion is applied before it
  reaches the HTML-comment sink. Defense-in-depth gap: the extractor is also
  not envelope-protected against prompt injection, so the second-order origin
  is reachable.
- **Exploitability**: Requires the scanned repo to contain content that
  prompt-injects the Haiku/Sonnet extractor into emitting a malicious `id`
  (second-order; the extractor's user message is not envelope-framed). The
  injected markup lands in a GitHub-rendered issue body (third-party HTML
  sanitizer limits script execution). Medium severity: stored XSS requiring
  victim interaction (a collaborator must view the issue); the attacker gains
  visible markup injection under the operator's identity that is not
  achievable without this path.
- **Suggested fix**: In `issues_render.render_body`, validate `f.id` against
  `_VULN_ID_RE` (reuse `audit.finding_id_for`'s coercion) before placing it
  in `{VULN_ID}`, OR apply `_sanitize_for_issue_body` to the footer-marker
  fields; and envelope-wrap the extractor's user message the way
  `issues_dedup._build_user_msg` does.

### #19 — Broker token file (`{broker_token_dir}/scan.json`,`reports.json`) — internal
`token_client.py:97` `_read_broker_file` -> `_read_token_field`
(`:105` `json.loads(path.read_text())`) -> `data.get("token")`. Token placed in
`request.headers["Authorization"] = f"Bearer {token}"` (`token_client.py:92`).
File PATH is `broker_dir / f"{role}.json"` with `role` a hardcoded literal
("scan"/"reports") — not a path sink. The token is a credential value in an
httpx header; httpx/httpcore validates header syntax and rejects `\r\n`, so no
CWE-93 header injection. Origin is internal (broker parent process).
- **SAFE (#19)**: internal-trust credential; httpx header validation prevents
  CRLF header injection; no path/command/eval sink reached.

## Absent-input (CVB) analysis
The INJ-relevant sinks (subprocess, httpx URL construction, `os.open`) are
not gated by security-check conditionals that could fail open. Token checks
(`get_github_token` at `issues_fetch.py:67`, `repo_properties.py:118`,
`publish.py:72`, `issues.py:618`) all raise/deny on missing token
(fail-closed). No Conditional-Validation-Bypass finding for the INJ class
group in this partition.

## Cross-class observations
- **CROSS-CLASS (#18, `agent/issues_extract.py:200-206`, suspected class:
  prompt-injection / CWE-1427)**: the extractor's LLM user message interpolates
  scanned-repo README content WITHOUT the nonce `<untrusted-data>` envelope
  that `issues_dedup._build_user_msg` (`issues_dedup.py:147`) applies. This is
  a prompt-injection concern, not an INJ-class sink; flagged for the
  appropriate class group.
- The httpx URL-path sinks with `owner`/`name` from `parse_owner_repo`
  (`agent/_github.py:35`) are SAFE here only because every current source of
  the repo URL (#1/#9/#16) is operator-local. `parse_owner_repo` does not
  reject `..`, `/`, or URL-special characters; a future attacker-controlled
  repo-URL source would turn these into CWE-918/CWE-22 URL path injection.
  Structural note for the verify-partition trace agents to re-check.

## Summary
- 1 CANDIDATE: VULN-001 (CWE-79, Medium) — unsanitized second-order `Finding.id`
  in GitHub issue body HTML comment (`issues_render.py:159` /
  `templates/issue_body.md:41`).
- 1 CROSS-CLASS: #18 extractor LLM prompt lacks nonce envelope (CWE-1427).
- All other inputs: NO-MATCH (do not reach an INJ sink) or DESIGN-INTENT/SAFE
  (reach a sink but operator-local / intended function, with argv guards
  present at the subprocess sites).
