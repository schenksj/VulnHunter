# SG-2 INJ Trace Results — publish + download stage

Class group: INJ (SQL, command, path traversal, SSRF/URL injection, XSS, open redirect,
XXE, LDAP, API query lang, code eval/SSTI, file upload).
Partition: SG-2 — inputs #9, #24, #35, #38. File scope: `vulnhunter-agent/agent/publish.py`,
`vulnhunter-agent/agent/issues_remote_report.py` (traces extended into shared nodes:
`issues.py`, `issues_render.py`, `issues_extract.py`, `_url.py`, `_github.py`, `config.py`,
`__main__.py`, `templates/issue_body.md`, `templates/clean_scan_body.md`).

Repo root: `/Users/schenksj/tmp/x/vulnhunter`. All paths below relative to
`vulnhunter-agent/`.

## Disposition Summary

| Input | Disposition | Detail |
|---|---|---|
| #9 `--publish/--no-publish` | NO-MATCH | boolean stage toggle; never reaches an INJ sink |
| #24 TOML config → AgentConfig | DESIGN-INTENT | operator-trust config reaches URL/git-argv sinks by design |
| #35 GitHub API responses (publish.py:91-135) | SAFE (INJ) + CROSS-CLASS(LOG) | values reach only equality checks; response text → error/log messages |
| #38 downloaded report (issues_remote_report.py) | CANDIDATE x2 + CROSS-CLASS(LOG) | markup injection into posted GitHub issue bodies |

---

## Input #9 — CLI flag `--publish/--no-publish` (agent/__main__.py:164-178)

**NO-MATCH.**

- The flag is argparse `store_true`/`store_false` (pure boolean). It flows to
  `_resolve_modes` (`__main__.py:443-445`) and gates whether `publish_results` runs
  (`__main__.py:938`). A boolean never reaches any string, URL, command, or markup sink
  in my class group.
- Absent-input analysis: when the flag is omitted, publish falls back to
  `config.publish.enabled` (`__main__.py:444`). This is a feature toggle, not a
  security check; there is no fail-open conditional (token presence for the publish
  stage is separately enforced at `__main__.py:488-492`). No CVB.

## Input #24 — TOML config `raw` → AgentConfig (agent/config.py:412-902)

**DESIGN-INTENT** (for INJ-class sinks within my file scope).

Config-derived values do reach INJ-class sinks, but every one is operator-trust per the
partition threat model (attacker profile (a) is the local CLI user, who has full trust):

- `publish.destination_repo` → URL path construction in GitHub REST calls
  (`publish.py:91` `f"{api}/repos/{owner}/{name}"`, `:102`, `:119`, `:128`) and the git
  remote URL (`publish.py:253-257` → `:289`). No schema/character validation on the URL
  (confirmed: config.py:623-625 is a bare `str()`; trust-boundary table notes "no schema
  on host/URL values"), and `inject_token` (`_url.py:80-126`) passes non-http(s) schemes
  through untouched. The publish path is guarded by
  `_validate_token_compatibility` (`publish.py:192-206`: scheme must be http/https and
  host must match `github.host`); the download path (`issues_remote_report.py:108`)
  clones whatever URL the config holds with no scheme check (a config `ext::…` transport
  URL would reach `git clone` argv). All of this is operator-authored config: the
  operator already executes arbitrary commands locally, so Gate 2a (attacker-controlled
  within the threat model) and Gate 3 (new capability) both fail. Design intent: pushing
  to the configured destination is the stage's documented purpose.
- `publish.branch` → git argv elements (`publish.py:284`, `:299`, `:373`;
  `issues_remote_report.py:119-131`). Config-trust argument injection into git is
  operator-attacking-operator; same disposition.
- `github.host`, tokens, `commit_author_name/email` → URL bases / basic-auth URLs / git
  env. Operator trust; token leakage is handled by `redact()` (`_url.py:28-48`) and the
  host-match guard in `inject_token`.

Note for other partitions: the weak scheme validation on `destination_repo` only
matters if some deployment treats config as lower-than-operator trust; nothing in this
repo's threat model does.

## Input #35 — GitHub API responses in `ensure_destination_repo` (agent/publish.py:91-135)

**SAFE** (INJ class group) — with one CROSS-CLASS flag.

Traced every response-derived value:

- `resp.status_code` (repo existence, `publish.py:92/95`): int, comparison only.
- `owner_resp.json().get("type")` → `owner_type` (`publish.py:108`): used ONLY in
  equality comparisons against the literals `"Organization"` / `"User"`
  (`publish.py:118/121`); any other value raises (`publish.py:129-133`). It selects
  between two hardcoded URL templates (`f"{api}/orgs/{owner}/repos"`,
  `f"{api}/user/repos`); `owner`/`name` interpolated into those URLs come from config
  (`_parse_owner_repo(publish.destination_repo)`), not from the response. No
  response-derived value is ever interpolated into a URL, command, or markup sink.
- `me.json().get("login")` (`publish.py:123`): equality comparison only.
- Response bodies `resp.text[:200]` / `owner_resp.text[:200]` / `create.text[:300]`
  (`publish.py:98`, `:106`, `:138`) are interpolated into `PublishError` messages,
  which are logged via `logging.error("Publish stage failed: %s", exc)` and printed
  (`__main__.py:948-949`). That is a log-injection sink, not an INJ sink:

  **CROSS-CLASS** (input #35, sink `agent/publish.py:98` / `:106` / `:138` →
  `__main__.py:948-949`, suspected class: **LOG** — CWE-117 remote-response text into
  log/stdout error output; also carries ANSI/terminal-escape potential via `print`).

Absent-input analysis: missing/absent response keys fail closed — non-200 statuses
raise `PublishError` (`publish.py:95-99`, `:103-107`); missing `type` key → `None` →
"unknown owner type" raise (`publish.py:129-133`). No CVB.

## Input #38 — Downloaded report from publish destination (agent/issues_remote_report.py)

Remote-content input: anyone with write access to the publish-destination repo controls
(a) the full directory tree laid out under `<source_owner>/<source_name>/`, including
directory names matching `*VULNHUNT_RESULTS*` (`issues_remote_report.py:140-144`), and
(b) report file contents (README.md). The only validation is a directory-shape check
(name glob + README.md presence) — no character validation on names.

The finding-field sanitization added for VULN-007
(`_sanitize_for_issue_body`, `issues_render.py:104-118`: html.escape + backslash-
escaping of `\ ` `` ` `` `[` `]`) covers the LLM-extracted finding fields — but on the
`--no-scan --issues` path three remote-derived channels bypass it entirely.

### [VULN-001] Remote-controlled report URL: unsanitized `rel_path_in_dest` into markdown-rendered GitHub issue body

- **Input**: #38 — directory names inside the publish-destination repo
- **Class**: CWE-79 (markup injection / stored XSS-variant in GitHub issue body)
- **Severity**: Medium (phishing/spoofing enabler bounded by GitHub's markdown renderer;
  no script execution available)
- **Location**: `agent/issues.py:1088` (sink construction) → `agent/issues_render.py:156`
  + `agent/templates/issue_body.md:36` (render sink); second render sink
  `agent/issues_render.py:238-239` + `agent/templates/clean_scan_body.md:22`
- **Gate 0 (intended behavior?)**: No. The codebase's own VULN-007 fix
  (`tests/verify_007_markup_injection.py`) establishes the intent that attacker
  markup must be neutralized in issue bodies; the report URL channel bypasses that
  defense. Building a link to the published report is intended — rendering
  attacker-crafted directory names as active markdown is not.
- **Gate 1 (reachable?)**: Production call sites confirmed: `download_latest_report`
  at `__main__.py:988` (`--no-scan --issues`), `build_report_url_for_remote_report`
  at `__main__.py:999`, `render_body` at `issues.py:961`, `render_clean_scan_body` at
  `issues.py:645`. Tests excluded.
- **Gate 2a (attacker-controlled?)**: Yes, direct and deterministic. A
  destination-repo writer creates the winning directory (name sorts last in
  `max(candidates, key=lambda p: p.name)`, `issues_remote_report.py:152`) with any
  byte sequence git permits in a tree entry (spaces, `#`, `?`, `(`, `)`, newlines,
  unicode — everything except `/`, NUL, `.`/`..` segments). No character validation
  exists between the checkout and the sink.
- **Gate 2b (sanitization?)**: None on this path. `render_body` inserts
  `"REPORT_URL": deep_link` (`issues_render.py:156`) WITHOUT `_sanitize_for_issue_body`
  (deliberately applied to all finding fields at `issues_render.py:136-152`). The
  clean-scan variant (`issues_render.py:238`) percent-encodes only `(` and `)` — a
  scope mismatch: spaces, newlines, `]`, `` ` ``, `#` all pass, and any of them breaks
  out of the markdown link/autolink context. (The `#anchor` suffix appended at
  `issues_render.py:133` is safe — `_github_anchor` strips everything outside
  `[\w\s-]`.)
- **Gate 3 (new capability?)**: The attacker (destination-repo writer, who has no
  write access to the target repo) gets active markdown — styled links, images,
  headings, arbitrary structure — rendered inside a security finding issue posted
  under the agent's scan identity on the target repo. The sanitized finding fields
  cannot produce this: `[`/`]`/`` ` `` are backslash-escaped there, limiting the
  attacker to plain text (bare URLs autolink, but carry no attacker-chosen link text
  or layout). Fixing VULN-001 does not fix VULN-002 and vice versa — separate
  findings.
- **Entry Point**: `python -m agent --mode=scan <repo-url> --no-scan --issues`
- **Data Flow**:
  1. Destination-repo writer pushes directories under `<owner>/<source>/…` with
     crafted names + README.md (`issues_remote_report.py:140-144`)
  2. `newest = max(candidates, key=lambda p: p.name)` →
     `rel_path_in_dest = str(newest.relative_to(workdir))`
     (`issues_remote_report.py:152-153`) — attacker-controlled string
  3. `__main__.py:988-1003`: `download = download_latest_report(...)`;
     `report_url = build_report_url_for_remote_report(..., rel_path_in_dest=...)`
  4. `issues.py:1085-1088`: `f"{dest}/blob/{publish_branch}/{rel_path_in_dest}/README.md"`
     — unsanitized interpolation
  5. `issues.py:961-965` → `issues_render.py:132-133,156` → `templates/issue_body.md:36`
     (`Full report: {REPORT_URL}`); and via `_post_clean_scan_notice`
     (`issues.py:637-646`) → `issues_render.py:238-239` →
     `templates/clean_scan_body.md:22` (`[{repo}]({safe_url})`)
  6. `_create_issue` POSTs the body to the target repo with the scan token
     (`issues.py:967-976`)
- **Root Cause**: The path of the downloaded report inside the destination repo is
  interpolated into the issue-body report URL with no URL/markdown-context encoding;
  directory names are remote-content on the `--no-scan` path.
- **Exploitability**: Practical. Example winning directory name:
  `VULNHUNT_RESULTS-9999-12-31-999999 [PWNED click for remediation](https://evil.example)`
  (or with embedded newlines for multi-line injection). Rendered issue footer becomes:
  `Full report: https://dest/blob/main/owner/src/<ts>/<sha>/VULNHUNT_RESULTS-… [PWNED
  click for remediation](https://evil.example)/README.md#…` — GitHub autolink stops at
  the space and the attacker's styled link renders in the issue body. A `#` in a
  segment also silently repoints the link's fragment.

### [VULN-002] Remote-controlled `results_dir_name` / `scan_id` rendered unsanitized into issue body markers and clean-scan table

- **Input**: #38 — basename of the downloaded results directory
- **Class**: CWE-79 (markup injection / stored XSS-variant in GitHub issue body)
- **Severity**: Medium
- **Location**: `agent/issues_render.py:160` + `agent/templates/issue_body.md:42`
  (HTML-comment marker); `agent/issues.py:501` → `agent/issues_render.py:243` +
  `agent/templates/clean_scan_body.md:11` (clean-scan `SCAN_ID` table cell)
- **Gate 0 (intended behavior?)**: No. The unsanitized fields are documented as
  "Agent-derived / machine-parseable" (`issues_render.py:153-154`) — that assumption
  is false on the download path, where `results_dir_name` is a remote-controlled
  directory name. The VULN-007 fix's threat model (attacker-influenced README fields)
  did not cover it; the marker being machine-readable is intended, the injected
  content is not.
- **Gate 1 (reachable?)**: Same production path as VULN-001:
  `__main__.py:997` (`results_dir = download.path`) →
  `issues_extract.extract_findings` (`__main__.py:1022`) →
  `ExtractedReport(results_dir_name=results_dir.name)` (`issues_extract.py:293`) →
  `render_body` (`issues.py:961`); clean-scan variant `_build_clean_scan_ctx`
  (`issues.py:501`, `scan_id=results_dir.name`) reached when the downloaded report
  yields zero findings and `notify_clean_scan` is on (default true,
  `config.py:723-731`).
- **Gate 2a (attacker-controlled?)**: Yes, direct — the directory name is authored by
  the destination-repo writer, subject only to containing `VULNHUNT_RESULTS` and
  having a README.md (`issues_remote_report.py:140-144`). (`VULN_ID`
  `issues_render.py:159` → `templates/issue_body.md:41` is the same marker-breakout
  channel but is LLM-mediated (`issues_extract.py:151`), a weaker Gate 2a — noted, not
  separately filed.)
- **Gate 2b (sanitization?)**: Explicitly none — `"RESULTS_DIR_NAME": report.results_dir_name`
  (`issues_render.py:160`) and `"SCAN_ID": ctx.scan_id or "—"` (`issues_render.py:243`)
  bypass `_sanitize_for_issue_body`. `SCAN_DATE` is safe (regex-extracted
  `\d{4}-\d{2}-\d{2}` or `datetime.now`, `issues_extract.py:108-112`).
- **Gate 3 (new capability?)**: Same new capability as VULN-001 — active markdown
  injection into issues on the target repo under the security identity — via a
  different, independent channel; fixing the report URL does not fix this.
- **Entry Point**: `python -m agent --mode=scan <repo-url> --no-scan --issues`
- **Data Flow**:
  1. Crafted directory name in destination repo (`issues_remote_report.py:152`)
  2. `__main__.py:997` → `extract_findings` → `ExtractedReport.results_dir_name`
     (`issues_extract.py:293`)
  3a. `render_body` → `"RESULTS_DIR_NAME"` unsanitized (`issues_render.py:160`) →
      `templates/issue_body.md:42` `<!-- vulnhunt-results-dir: {RESULTS_DIR_NAME} -->`
  3b. `_build_clean_scan_ctx` `scan_id=results_dir.name` (`issues.py:501`) →
      `_render_clean_scan` verbatim (`issues_render.py:243`) →
      `templates/clean_scan_body.md:11` `` | Scan ID | `{SCAN_ID}` | ``
  4. `_create_issue` POST with scan token (`issues.py:967`)
- **Root Cause**: Fields assumed agent-derived are rendered verbatim, but on the
  download path they are remote-content; `-->` in the name closes the HTML comment
  marker, and a backtick/pipe/newline breaks out of the clean-scan code-span/table
  cell.
- **Exploitability**: Practical. Example name:
  `VULNHUNT_RESULTS-2026-01-01-000000 --> ![logo](https://evil.example/x) [Verify your token](https://evil.example) <!--`
  renders the images/links inline in the issue footer. Clean-scan path: a name
  containing a backtick closes the `` `{SCAN_ID}` `` code span and renders the
  remainder as markdown.

### #38 — additional traces (no INJ disposition of their own)

- **CROSS-CLASS** (input #38, sink `agent/issues_remote_report.py:73-77` and
  `agent/publish.py:179-184`, suspected class: **LOG**) — git stderr from the
  destination-repo clone/checkout (echoes remote-controlled refnames/paths) flows
  through `redact()` (`_url.py:28-48`, pattern-based token masking only) into
  `RemoteReportError`/`PublishError` messages that are logged and printed
  (`__main__.py:993-994`). Log injection, LOG agent's call.
- README content → LLM extraction prompt (`issues_extract.py:198-219`) and dedup
  prompts — prompt-injection surface, not an INJ/NAV/LOG sink per class definitions;
  recorded as an observation only.
- `poc_path`/`exploit_test_path` (remote-controlled filenames,
  `issues_extract.py:134-146`) → audit JSONL via `json.dumps`
  (`audit.py:353`) and manifest — safe serialization, no INJ sink.
- Issue **titles** (`render_title`, `issues.py:960`, unsanitized): GitHub renders issue
  titles as plain text (no markdown/HTML) — platform-constrained, not a candidate.
- `download_named_report` (verify mode): `rglob(results_dir_name)`
  (`issues_remote_report.py:247`) accepts glob metacharacters, but the exact-name
  filter `p.name == results_dir_name` (`:248`) neutralizes pattern injection — no
  traversal/effect. Not a candidate.

## Mandatory checks — summary

- **Absent-input analysis (all four inputs)**: all fail closed. #9 absent → config
  default (feature toggle, not a security check). #24 missing required values raise
  (`config.py:396-408`; `publish.enabled` without `destination_repo` →
  `config.py:644-647`). #35 non-200/missing keys raise `PublishError`
  (`publish.py:95-99`, `:103-107`, `:129-133`). #38 no candidates/no README/multiple
  matches → `RemoteReportError` (`issues_remote_report.py:145-150`, `:250-263`).
  No Conditional Validation Bypass findings.
- **Authentication branch enumeration**: N/A — local CLI entry points; token roles are
  enforced per stage in `_validate_modes` (`__main__.py:475-497`) and preflight
  (`__main__.py:523-590`).
- **Completeness**: every assigned input (#9, #24, #35, #38) has a disposition.
