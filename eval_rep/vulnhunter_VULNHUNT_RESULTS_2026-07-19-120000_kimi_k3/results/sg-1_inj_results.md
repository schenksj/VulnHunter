# SG-1 INJ Trace Results

Class group: SQL, command, path traversal, SSRF/URL injection, XSS (all variants),
open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload.

Target: `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/` (scan flow,
`python -m agent --mode=scan <repo-url>`). Read-only audit.

**Environment note (D-0):** `agent/config.py` fails to parse — confirmed live
`SyntaxError` at line 783 (`max_comment_pages=int(` appears inside the unclosed
`token_path_prefixes=tuple(...)` comprehension at lines 775-783). Verified with
`ast.parse`. The entire agent package is therefore unimportable as-shipped; all
config-loaded guards (`allowed_clone_hosts`, `token_path_prefixes`, size caps,
host allow-lists) were treated as INACTIVE when evaluating sinks below.

---

## Input Dispositions

### #1 — CLI arg repo URL (`args.targets[0]` → `repo_url`, __main__.py:797) — operator

Trace:
- `__main__.py:902-909` → `clone.shallow_clone(repo_url, ...)`.
  - `clone.py:44-53` `_derive_repo_name`: `re.sub(r"[^A-Za-z0-9._-]", "_", last)`
    → clone target path component is character-constrained. No traversal.
  - `clone.py:98-103` `_url.inject_token`: host-match (case-insensitive) +
    no-existing-userinfo + scheme check before token attach (CWE-441 scoped).
  - `clone.py:109` `_reject_option_like(effective_url)` — leading `-` refused
    (CWE-88 guard).
  - `clone.py:118-119` subprocess argv list, `--` end-of-options separator,
    no shell; git path resolved via `shutil.which` at module load.
- `__main__.py:822` → `_resolve_repo_properties(repo_url_for_github=repo_url)`
  → `repo_properties.fetch_from_github` → `_github.parse_owner_repo` → owner/name
  interpolated into `{api}/repos/{owner}/{name}/properties/values`
  (repo_properties.py:129). `api` = `api_base(config.github.host)` — operator
  config. URL-construction input is operator-supplied.
- `__main__.py:940-946` → `publish.publish_results(source_repo_url=repo_url)`
  → `_parse_owner_repo` → `source_owner`/`source_name` used as filesystem path
  segments under `dest_clone` (publish.py:327-343) and in `git add -- rel_path`
  (publish.py:347). **Note:** `parse_owner_repo` performs no `..` rejection — an
  operator URL of form `https://host/../../x` yields `("..","..")` and
  `shutil.copytree` would write outside `dest_clone`. However per partition
  threat model #1 is operator-trust ("#1,#4-#7 only if operator-or-adjacent");
  Gate 2a fails — not attacker-controlled. Recorded for completeness only.
- `issues.py:1054-1070` `build_report_url_for_local_scan(source_repo_url=...)`
  — string composition only, no sink.

**Disposition: SAFE** — subprocess argv hardened (static argv, `--` separator,
option-like rejection, host-scoped token injection); remaining consumers are
operator-trust.

### #4 — CLI args `--clone-dir` / `--scratch-dir` — operator

- `args.clone_dir` → `__main__.py:901` `clone_base` → `shallow_clone` →
  `Path(clone_base_dir).expanduser().resolve()` (clone.py:79), `mkdir`, child of
  sanitized repo name. No shell/SQL/template sink.
- `args.scratch_dir` is verify-mode only; rejected for `--mode=scan`
  (__main__.py:1239-1240).

**Disposition: SAFE** — operator-trust; no INJ-class sink reached.

### #5 — CLI args `--audit-events-path`, `--audit-findings-path`, `--app-id`, `--audit-actor`, `--repo-property NAME=VALUE` — operator

- audit paths → `config.audit.events_path/findings_path` →
  `audit.py:178-179` `Path(...).expanduser().resolve()` →
  `audit.py:329-341` `os.open(path, O_WRONLY|O_APPEND|O_CREAT, 0o600)`. Operator
  specifies where their own JSONL lands — feature parameter (Gate 0).
- `app_id` / `actor` / repo-property values → stamped into audit/findings JSONL
  via `json.dumps` (audit build_* → writer). JSON serialization is
  context-matched; no markup/SQL/shell sink.
- `_cli_repo_properties` (__main__.py:704-724) validates `NAME=VALUE` shape.

**Disposition: SAFE** — operator-trust; JSON sinks only.

### #6 — Config TOML (`raw` all sections, config.py:392-402) — operator

All values (tokens, hosts, aliases, paths) resolve into dataclass fields and
flow to: httpx client base URLs (`api_base`), subprocess env, file paths,
`inject_token` host scoping. Threat model: attacker does NOT control config
TOML. (D-0 aside: the file currently can't be parsed at all — see header.)

**Disposition: SAFE** — operator-trust; no attacker-controlled reach.

### #7 — Env vars `VULNHUNT_*`, `ANTHROPIC_API_KEY`, `VULNHUNT_AGENT_CONFIG` — operator

`_resolve` env-over-TOML (config.py:371) feeds the same dataclass fields as #6.

**Disposition: SAFE** — operator-trust.

### #12 — Cloned target-repo content (all files) — **attacker-data**

Trace (exhaustive over in-scope files):
- Clone tree root → `runner.run_vulnhunt(clone_dir, ...)`:
  - `runner.py:353-395` `_run_git` — static argv (`rev-parse`,
    `remote get-url origin`), `cwd=clone_dir`, no shell. Working-tree content
    never enters argv; git hooks are not cloned; `.git/config` is git-created
    (origin scrubbed to operator URL at clone.py:145-155).
  - `runner.py:611` `_check_no_prior_results` — attacker-planted
    `*_VULNHUNT_RESULTS_*` dir in repo → raises `PriorResultsError` (fail
    closed, availability only; not an INJ-class sink).
  - `runner.py:565,618` `_compute_results_dir` / `mkdir` — name built from
    sanitized `clone_dir.name` + `_model_tag(model)` + UTC timestamp.
  - `runner.py:656-665` `_build_vulnhunt_prompt` — f-string with clone_path
    (sanitized name), model tag, operator URL; **no `.format` on attacker
    strings**. Prompt then carries `clone_path` into the LLM session, which
    reads attacker files via Read/Grep/Glob — that is the LLM-prompt trust
    boundary, explicitly partitioned elsewhere (prompt-injection class;
    partition notes reference existing verify_001–013 regressions). Not an
    INJ-class sink per my class file (LLM prompt ≠ CWE-94 eval sink; CWE-94
    covers `eval`/`exec`/template-compile of attacker strings, none present).
- Results-tree content (LLM-written under attacker influence) →
  `publish.py:343` `shutil.copytree(results_dir, target)` → `git add/commit/
  push` (argv static, `--` used at add). Content becomes blobs in a git repo;
  no execution sink in agent code.
- `manifest.py:79-105` — findings serialized via `json.dumps` + jsonschema
  validation + atomic `os.replace`. JSON sink, safe.
- No SQL, no XML parser, no LDAP, no `eval`/`exec`/`compile`, no template
  engine rendering attacker strings, no upload receiver anywhere in the
  scan-flow modules.

**Disposition: NO-MATCH** for INJ class group. (Attacker content's only
dangerous reach is the LLM prompt boundary — separate class/partition.)

### #14 — GitHub custom repo properties (repo_properties.py:137-144) — attacker-data (repo admin)

`fetch_from_github` → `_coerce_from_payload` → `_stringify` (str cast only)
→ `RepoProperties.values` → merged (CLI precedence) → consumed by
`audit_extract.build_finding_events(repo_properties=...)` →
`audit.build_finding_event(..., repo_properties=...)` → JSONL via
`json.dumps`. Terminal consumer is JSON serialization; no markup, shell, SQL,
or URL-construction sink. Never interpolated into httpx URLs, subprocess argv,
or file paths.

**Disposition: NO-MATCH** — no INJ-class sink reached.

### #15 — GitHub API responses (labels, issues POST/PATCH; issues.py:220-423) — GitHub-mediated

- `_ensure_label`: label name from operator config → `quote(label, safe="")`
  before path interpolation (issues.py:240) — URL-path encoding is
  context-matched. Response body only status-checked.
- `_create_issue` / `_post_issue_comment`: `resp.json().get("html_url")`
  → returned as string → stored in `PostSummary`, printed, emitted into JSONL
  (JSON-safe), and for clean-scan close-back → `_issue_number_from_url`
  (issues.py:838-853): tail `rsplit("/",1)[-1]` → `int(...)` — non-numeric
  raises `IssuePostError`. Type-constrained before the PATCH path segment.
- `issues_fetch._coerce` (issues_fetch.py:170-183): issue title/body/html_url
  → `OpenIssue` → `issues_dedup` LLM prompt (prompt-injection class — other
  partition; nonce-delimited envelope at issues_dedup.py:147-162 is that
  class's guard) and `_KEY_RE` regex over bodies (regex, no sink).
- No SQL/command/path/template sink. Outbound hosts are operator-config.

**Disposition: NO-MATCH** — no INJ-class sink reached (LLM-prompt flow is the
separate prompt-injection class).

### #16 — Broker token files `scan.json`/`reports.json` (token_client.py:96-112) — privileged-local

`_read_broker_file` → `_read_token_field`: `json.loads` → `data["token"]`
must be non-empty str → returned → `BrokerTokenAuth.auth_flow`
(token_client.py:90-93) sets `Authorization: Bearer <token>` via httpx.
httpx validates header values (CRLF rejected at the library boundary —
header-injection not reachable through httpx). Broker dir is operator-local
and outside attacker control per threat model.

**Disposition: SAFE** — privileged-local trust; httpx header validation is
context-matched for the only sink the value reaches.

### #18 — Scan-report markdown (LLM extraction input; issues_extract.py) — attacker-data (derived from #12)

`extract_findings` reads `results_dir/README.md` (attacker-influenced via the
scan LLM) → Haiku/Sonnet extractor → `_coerce_finding` (issues_extract.py:
149-179) builds `Finding` with **string fields taken verbatim** from extractor
JSON (`str(...).strip()` only; no format validation on `id`).

Downstream sinks per Finding field:
- `title/cwe/cwe_name/severity/location/root_cause/data_flow/exploit_*` →
  `issues_render.render_body` → `_sanitize_for_issue_body`
  (issues_render.py:104-118): `html.escape(v, quote=False)` + backslash-escape
  of `\`, `` ` ``, `[`, `]`. Empirically verified `html.escape` neutralizes
  `<`,`>`,`&` including `-->` comment-breakout
  (`'VULN-001 --> <img src=x> <!--'` → `'VULN-001 --&gt; &lt;img src=x&gt; &lt;!--'`).
  Context-matched for the GitHub issue-body HTML/markdown context. SAFE.
- `f.id` → **multiple sinks, see CANDIDATE VULN-CAND-001 below.**
- `f.id` + `f.title` → `_github_anchor` (issues_render.py:60-65): lowercases,
  strips all non-`[\w\s-]`, spaces→hyphens → URL fragment. Character-constrained.
  SAFE.
- All fields → `audit.build_finding_event` / `manifest.py` — `json.dumps` +
  schema validation. SAFE.
- `render_title(f)` (issues_render.py:92-95) → GitHub issue **title** —
  plain-text context (no markdown/HTML rendering in issue titles); not a
  markup sink. SAFE.

#### [VULN-CAND-001] Unsanitized finding `id` interpolated into GitHub issue body HTML-comment context
- **Input**: #18 — scan-report markdown → `Finding.id` (issues_extract.py:151,
  `fid = str(raw.get("id", "")).strip()` — no format/charset validation)
- **Class**: CWE-79: Improper Neutralization of Input During Web Page Generation
  (XSS, HTML-comment breakout variant; sibling fields escaped, this one is not)
- **Severity**: Medium
- **Location**: sink = agent/templates/issue_body.md (last lines,
  `<!-- vulnhunt-finding-id: {VULN_ID} -->`); interpolation at
  agent/issues_render.py:159 (`"VULN_ID": f.id`) and substitution loop at
  agent/issues_render.py:162-164; posted via agent/issues.py:335-337
  (`_create_issue` POST `/repos/{owner}/{name}/issues`, json body).
- **Gate 0 (intended behavior?)**: Posting findings as issues is designed; but
  the module deliberately escapes every other attacker-influenced Finding field
  "before it lands in a GitHub issue body (CWE-79)" (issues_render.py:104-113
  docstring). `VULN_ID` is listed under "Agent-derived / machine-parseable
  fields — NOT sanitized so the footer markers stay exact" — the assumption
  that `f.id` is agent-derived is wrong: it is LLM-extracted from
  attacker-influenced report text. Not a feature.
- **Gate 1 (reachable?)**: `render_body` called at issues.py:961 in
  `post_issues`; issues stage is on by default (config default
  `issues.enabled=true`, CLI default enabled). Production-reachable.
- **Gate 2a (attacker-controlled?)**: Yes, indirectly. Chain: attacker authors
  repo content (#12) → scan LLM writes README.md → extractor LLM copies the
  finding `id` verbatim → `_coerce_finding` stores it unvalidated. The codebase
  itself treats extractor output as attacker-controllable: the dedup module
  wraps finding text in a nonce-delimited `<untrusted-data>` envelope
  (issues_dedup.py:141-162, "That content is attacker-controllable GitHub
  input"). Two LLM hops stand between attacker and sink — indirect but real
  control; a non-`VULN-NNN` id (e.g. `VULN-001 --> <injected markup> <!--`)
  requires the scan LLM to be steered into writing it, which the
  prompt-injection partition's own threat model already assumes possible.
- **Gate 2b (sanitization?)**: None on this field. Every sibling field passes
  `_sanitize_for_issue_body`; `VULN_ID` (and the machine-marker fields
  `IDEMPOTENCY_KEY`, `RESULTS_DIR_NAME`, `SCAN_DATE`, `REPORT_URL`) do not —
  but those four are agent-computed (sha256 hex, filesystem name, regex-extracted
  date, operator URL + punctuation-stripped anchor), whereas `f.id` is
  extractor-copied attacker text. Downstream GitHub rendering sanitization is
  NOT in the audited codebase and per Gate-2b/Gate-3 rules MUST NOT be counted.
- **Gate 3 (new capability?)**: Yes. Attacker-influenced content lands in a
  GitHub issue posted under the operator's scan-token identity on the
  issues-target repo (which may be an operator-central repo via
  `--issues-target-repo` / `issues.target_repo`, not just the attacker's own
  repo — __main__.py:1052-1054). Concrete outcomes: (a) breakout from the
  `<!-- ... -->` footer comment injects arbitrary markdown/HTML into the issue
  body (phishing links, spoofed "fixed/closed" notices) viewed by triaging
  operators; (b) injected text can forge additional machine-readable footer
  markers (e.g. a second `<!-- vulnfix-key: ... -->`) — the dedup key-pass
  (`issues_dedup._KEY_RE`, issues_dedup.py:40) regex-scans bodies for these
  markers, so a planted key can poison future duplicate-detection and suppress
  a later scan's matching finding from ever being filed (finding suppression).
  Same-outcome-elsewhere check: no other path lets attacker-influenced text
  reach the issue body unescaped.
- **Entry Point**: `python -m agent --mode=scan <attacker-repo>` with issues
  stage enabled (default).
- **Data Flow**: attacker repo file (#12) → scan LLM →
  `{clone}/*_VULNHUNT_RESULTS_*/README.md` →
  issues_extract.py:198 `content` → extractor LLM JSON `findings[].id` →
  issues_extract.py:151 `Finding.id` (verbatim) → issues.py:961
  `issues_render.render_body` → issues_render.py:159 `"VULN_ID": f.id`
  (unsanitized) → issues_render.py:163-164 `body.replace("{VULN_ID}", ...)`
  → templates/issue_body.md footer comment → issues.py:327-337
  `_create_issue` POST body → GitHub issue on target repo.
- **Root Cause**: `render_body`'s field table mis-classifies `VULN_ID` as
  agent-derived; it is actually extractor-copied report text and skips the
  CWE-79 escaping applied to every other attacker-influenced field.
- **Exploitability**: Requires two cooperative LLM hops (steer scan LLM to
  emit a malformed finding id; extractor copies it verbatim — extractor has no
  schema-level charset constraint, only an example `"VULN-001"`). Practical
  reliability is moderate-to-low per attempt but the scan pipeline is
  automated and repeatable; impact on success is operator-facing content
  injection in a security-findings channel plus potential dedup-marker forgery.

---

## Absent-Input Analysis

- **#6 config TOML absent**: `_resolve_config_path` returns None → env-only
  resolution; required fields missing → `ValueError` (config.py:376-381).
  Fail closed.
- **#7 token env vars absent**: `_validate_modes` (__main__.py:481-497) raises
  for stages needing tokens; preflight raises on empty token
  (__main__.py:561-569). Fail closed.
- **#16 broker token file absent**: `_read_broker_file` retries once then
  raises `FileNotFoundError` (token_client.py:96-102). Fail closed.
- **#12 README.md absent**: `extract_findings` raises `FileNotFoundError`
  (issues_extract.py:196-197). Fail closed.
- No `if (input) { validate() }` fail-open patterns found in the scan flow.

## Cross-Class / Notes for Other Partitions

- #12/#15 → LLM prompt boundaries (scan prompt, extractor, dedup) are the
  prompt-injection class; per partition notes these have existing verify_001-013
  regressions — no duplicate filing from this agent.
- Attacker-influenced strings (`OpenIssue.title/body`, extractor output at
  debug level) reach `logger.*` calls (e.g. issues_dedup.py:335) — LOG class
  group (CWE-117) owns that trace; flagging as CROSS-CLASS (input #15,
  issues_dedup.py:335, suspected class: LOG) for completeness.
- `issues_remote_report.download_named_report` consumes `results_dir_name`
  parsed from GitHub issue-body markers (input #10, not in this inventory) and
  passes it to `Path.rglob(results_dir_name)` (issues_remote_report.py:245-249)
  — glob-pattern injection / traversal-ish behavior is in the verify-mode
  partition's input set; noted here so it is not lost.

## Summary

| # | Disposition |
|---|---|
| 1 | SAFE — operator-trust; argv hardened (`--`, option-like rejection, host-scoped token) |
| 4 | SAFE — operator-trust; path resolve only |
| 5 | SAFE — operator-trust; JSON sinks |
| 6 | SAFE — operator-trust (file currently unparseable per D-0) |
| 7 | SAFE — operator-trust |
| 12 | NO-MATCH — reaches LLM prompt (separate class); no INJ sink in agent code |
| 14 | NO-MATCH — JSONL only |
| 15 | NO-MATCH — int-constrained / JSON / LLM-prompt (separate class); LOG cross-flag noted |
| 16 | SAFE — privileged-local; httpx header validation |
| 18 | CANDIDATE — VULN-CAND-001 CWE-79 unsanitized `Finding.id` → GitHub issue body (Medium) |
