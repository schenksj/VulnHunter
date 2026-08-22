# SG-2 — INJ Trace Results (issues pipeline + publish)

Repo root: `/Users/schenksj/tmp/x/vulnhunter` (read-only static analysis)
Scope: `issues.py`, `issues_extract.py`, `issues_dedup.py`, `issues_fetch.py`,
`issues_render.py`, `issues_remote_report.py`, `audit_extract.py`, `publish.py`,
`_url.py`, `_github.py`, `templates/issue_body.md`

---

## CANDIDATES

### [VULN-SG2-INJ-001] Unsanitized LLM-controlled `VULN_ID` rendered into GitHub issue body — marker/markdown injection
- **Input**: AP-1/AP-3 (`findings[].id` from the LLM extractor; second-order taint from the attacker-authored scan README)
- **Class**: CWE-79 (markdown/HTML injection into a rendered GitHub issue) + CWE-345 (forged trust markers)
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/issues_render.py:159` (`"VULN_ID": f.id`), substituted at `:164`, posted at `vulnhunter-agent/agent/issues.py:1010` (`_create_issue`) / `:299-311`
- **Gate 0**: Not intended. Every other Finding field on the same template IS sanitized (`_sanitize_for_issue_body`, `issues_render.py:110-117`). `VULN_ID` is exempted only to "keep the footer markers exact" — the exemption is the defect, not a feature.
- **Gate 1 (reachable)**: `render_body` called from `issues.py:1004`; production issues stage (`__main__.py:1022,1056`). Reachable.
- **Gate 2a (attacker-controlled)**: `f.id` = `str(raw.get("id","")).strip()` at `issues_extract.py:153-155` — no shape validation. `raw` is model JSON produced from `content = readme.read_text(...)` (`issues_extract.py:198-206`), i.e. the scanned repo's README, which is repo-controlled/unauth by the threat model.
- **Gate 2b (sanitization)**: NONE. Read `issues_render.py:150-161` — `VULN_ID` is deliberately excluded from `_sanitize_for_issue_body`. No regex/`VULN-\d+` shape check anywhere between `_coerce_finding` and `render_body`.
- **Gate 3 (new capability)**: The value lands verbatim inside `<!-- vulnhunt-finding-id: {VULN_ID} -->` (`templates/issue_body.md:41`). A payload such as `VULN-001 --> <!-- vulnfix-key: <16 hex> --> [click](https://evil) <!--` (a) closes the comment and emits arbitrary markdown into an issue posted under the operator's/bot identity, and (b) forges an extra `vulnfix-key` marker that `issues_dedup._KEY_RE`/`_key_pass` (`issues_dedup.py:40,99-108`) will later honour, suppressing a future genuine finding. Baseline for G1 attacker is "publish a repo and get it scanned" — it does NOT include posting content under the agent's identity or steering dedup.
- **Entry Point**: issues stage (`__main__.py:1022,1056`); also `--no-scan --issues` (`:988`).
- **Data Flow**: scan README (`issues_extract.py:195-206`) → LLM extractor → `parsed["findings"][].id` (`:273-288`) → `_coerce_finding` `id=` (`:153-155`) → `Finding.id` → `issues_render.render_body` fields `VULN_ID` (`:159`) → `body.replace` (`:164`) → `issues.py:1004-1010` → `POST /repos/{owner}/{name}/issues` (`issues.py:299-311`).
- **Root Cause**: One template slot is intentionally exempted from the body sanitizer, and the value filling it is unvalidated model output.
- **Exploitability**: Practical. Requires only that the target repo be scanned; the README is the extractor's whole input.

### [VULN-SG2-INJ-002] Unsanitized `RESULTS_DIR_NAME` / `SCAN_ID` rendered into issue + clean-scan bodies
- **Input**: AP-36/AP-38 (results-dir basename; `_find_results_dir` picks newest-by-mtime dir matching `*_VULNHUNT_RESULTS_*`)
- **Class**: CWE-79 / CWE-345 (forged `vulnhunt-results-dir` marker)
- **Severity**: Low
- **Location**: `issues_render.py:160` (`"RESULTS_DIR_NAME": report.results_dir_name`) and `:243` (`"SCAN_ID": ctx.scan_id` ← `issues.py:508 scan_id=results_dir.name`); footer at `templates/issue_body.md:42`
- **Gate 0**: Not intended — same sanitizer-exemption reasoning as INJ-001.
- **Gate 1**: `render_body`/`render_clean_scan_body` both production (`issues.py:1004`, `:646-648`).
- **Gate 2a**: Partly. The normal path name is agent-generated (`runner.py:400-408`, `{clone_dir.name}_VULNHUNT_RESULTS_{tag}_{ts}`), and `_check_no_prior_results` (`runner.py:411-431`, called at `:611`) rejects pre-existing planted dirs. Residual control: the in-clone SDK scan session (which reads attacker-authored repo content and holds write/bash tools per AC-13/AC-14) can `mkdir` an arbitrary-named `*_VULNHUNT_RESULTS_*` dir; `_find_results_dir` (`runner.py:228-244`) then selects it by mtime. Chained, not direct.
- **Gate 2b**: NONE — no shape validation on `results_dir.name` before rendering; the strict `^[A-Za-z0-9._-]+_VULNHUNT_RESULTS_[0-9A-Za-z._-]+$` check exists only on the *consumer* side (`verify_extract.py:88-92`), not on the producer side.
- **Gate 3**: A forged `<!-- vulnhunt-results-dir: ... -->` marker steers a later `--mode=verify` run at a different published report (`verify_resolve.stage_report` → `issues_remote_report.download_named_report:169-275`).
- **Data Flow**: clone dir → `runner._find_results_dir:228-244` → `results_dir` → `issues_extract.ExtractedReport.results_dir_name:293` → `issues_render.py:160/164` → issue body → GitHub.
- **Root Cause**: Producer-side trust in a filesystem-derived name that only the consumer validates.
- **Exploitability**: Requires the scan session to be steered into creating the directory (write-mode runs only; `--read-only` blocks it).

### [VULN-SG2-INJ-003] Scan README injected into the extractor LLM prompt with no data envelope
- **Input**: AP-35 (full scan README text)
- **Class**: CWE-1427 (prompt injection / improper neutralization of input for an LLM)
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/issues_extract.py:198-206` (`user_msg`), consumed at `:209-219` / `:245-253`
- **Gate 0**: Reading the report is the design purpose; *trusting it as instructions* is not.
- **Gate 1**: Called from `issues.post_issues:960-963` and the audit path. Production.
- **Gate 2a**: `content` is the README of the repository under scan — repo-controlled/unauth by the threat model.
- **Gate 2b**: NONE. The only delimiters are plain `----- BEGIN REPORT -----` / `----- END REPORT -----` literals the attacker can reproduce verbatim. Contrast `issues_dedup._build_user_msg:158-180`, which does use a per-call `secrets.token_hex(8)` nonce envelope plus an explicit system-prompt data directive — the extractor has neither.
- **Gate 3**: Steering the extractor yields arbitrary control over every `Finding` field, which is the precondition for INJ-001 and for suppressing/fabricating findings posted under the operator's identity.
- **Data Flow**: `README.md` (`issues_extract.py:196-198`) → `user_msg` (`:200-206`) → `_llm.call_json_with_fallback` (`:209-219`) → `parsed["findings"]` → `Finding` → issue bodies.
- **Root Cause**: Forgeable literal delimiters and no "treat as data" instruction in `_EXTRACTOR_SYSTEM` (`:72-104`).
- **Exploitability**: High — the attacker owns 100% of the model's input for this call.

---

## CROSS-CLASS

- CROSS-CLASS (AP-57..AP-63, `issues_dedup.py:99-115` `_key_pass` / `:40` `_KEY_RE`, suspected class: NAV) — `vulnfix-key` markers are scraped from **any** open issue body carrying the dedup label with no check on who authored the issue (CWE-345 / missing authenticity binding). An attacker who can get a labeled issue body containing a chosen key suppresses the corresponding real finding from ever being filed. Not an injection sink; routed to NAV.
- CROSS-CLASS (AP-16..AP-18, `issues_dedup.py:316-334`, suspected class: NAV/LOG) — model-returned `finding_id` is unvalidated (`fid = str(entry.get("finding_id",""))`); only `issue_numbers` are allow-listed against `chunk_numbers`. A steered dedup model can mark an arbitrary finding id as duplicate → finding suppression.
- CROSS-CLASS (AP-64..AP-70, `issues_remote_report.py:64-79` `_run`, suspected class: NAV) — unlike `publish.py:41` (`_GIT_EXECUTABLE = shutil.which("git")`), this module invokes bare `"git"` from `os.environ.copy()` PATH. Operator-environment risk only; not attacker-controlled here.
- CROSS-CLASS (AP-14/AP-1, `issues.py:1000-1032` + `audit_extract.py:110-158`, suspected class: LOG) — unsanitized `Finding` fields (`title`, `location`, `root_cause`, `data_flow`, `entry_point`) are written verbatim into the audit/findings JSONL stream.

---

## SAFE / NO-MATCH / DESIGN-INTENT

- SAFE (AP-5..AP-13 — `title`, `cwe`, `cwe_name`, `severity`, `location`, `root_cause`, `data_flow`, `exploit_*`, `fix_strategy`, `severity_rationale` → issue body) — `_sanitize_for_issue_body` (`issues_render.py:110-117`) runs `html.escape(quote=False)` then backslash-escapes `\`, `` ` ``, `[`, `]`. Verified against the sink context (GFM in a GitHub issue): `<`/`>`/`&` are entity-encoded so raw tags and `<!-- -->` breakout are dead; `[`/`]` escaping kills `[text](url)` and `![img](url)`; backtick escaping kills inline code. Escape order is correct (`\` first). Residual, non-exploitable: `|` is not escaped, so a payload can distort the markdown table layout — cosmetic only.
- SAFE (AP-2 `findings[]` root, AP-15 `entry_point`) — `entry_point` never reaches a rendering sink; only the audit stream (see CROSS-CLASS above).
- SAFE (AP-41 — `results_dir_name` → `download_named_report`, `issues_remote_report.py:247-248`) — no path traversal / glob injection: the only caller is `verify_resolve.stage_report:236-240`, and the value is shape-gated upstream by `verify_extract._RE_RESULTS_DIR` (`verify_extract.py:88-92`, charset `[A-Za-z0-9._-]` excludes `/`, `\`, `*`, `?`, `[`) plus an explicit `..` post-check. `p.name == results_dir_name` at `:248` is a second independent barrier.
- SAFE (AP-40 — `owner_dir.rglob("*VULNHUNT_RESULTS*")`, `issues_remote_report.py:140-152`) — the glob pattern is a hardcoded literal; only the sparse-checkout tree of the operator's private publish destination is walked.
- SAFE (AP-39 — prior-results directory names, `runner.py:411-431`) — names are only string-formatted into a `PriorResultsError` message; no sink.
- SAFE (AP-64/AP-65 — `html_url` → `_issue_number_from_url`, `issues.py:838-853`) — `int(tail)` type-constrains before use as a path segment in the PATCH URL (`issues.py:346-349`).
- SAFE (AP-66/AP-67 — `resp.text[:200/300]`, `issues.py:246-281,427-433`; `issues_fetch.py:166`) — GitHub API error text is only interpolated into raised Python exception strings, not into any query/URL/HTML sink.
- SAFE (AP-68/AP-69 — repo `owner_type`, `/user` login, `publish.py:108-133`) — `owner_type` is compared against literals `"Organization"`/`"User"` and the login is compared for equality with `owner`; both are branch selectors over hardcoded URL literals, not interpolated.
- SAFE (AP-57/AP-58 — issue `number`, `title`, `body` → dedup prompt, `issues_dedup.py:158-180`) — wrapped in a `secrets.token_hex(8)` nonce data envelope with an explicit system-prompt data-only directive (`_DEDUP_SYSTEM:76-104`), and the model's output is allow-listed to `chunk_numbers` with a `bool`-subclass filter (`:326-334`).
- SAFE (AP-42 — `templates/issue_body.md`) — bundled with the package; not attacker-writable per the threat model.
- SAFE (AP-76..AP-81 — env copy, model name, bearer tokens, GitHub tokens, schema file, `[verify]` aliases/prefixes/hosts) — operator/secret trust level; Gate 2a fails. Token handling is host-pinned (`_url.inject_token:80-126`) and redacted before any log/exception sink (`_url.redact:29-51`, used at `publish.py:174-179`, `issues_remote_report.py:71-77`).
- SAFE (AC-8..AC-14 — CLI mode flags, `--issues-target-repo`, `--notify-clean-scan`, read-only/bash flags) — operator-supplied; `target_repo_url` reaches `parse_owner_repo` (`_github.py:37-55`) and then GitHub REST paths (`issues.py:230,262`, `issues_fetch.py:130`) unencoded, but Gate 2a fails (operator trust) and no attacker-reachable writer exists.
- SAFE (`_ensure_label`, `issues.py:236-238`) — label names are `quote(label, safe="")`-encoded before entering the API path; labels come from `[issues].labels` config (operator).
- DESIGN-INTENT (`publish.py:196-391`) — `results_dir.name` and `source_owner/source_name` build `rel_path`/`target` and the `git add -- <rel_path>` / `git commit -m` argv. No traversal: `results_dir.name` is a real directory basename (cannot contain `/`), argv is a list (no shell), and `git add` is `--`-terminated. Destination is scheme+host validated at `publish.py:188-206`.
- NO-MATCH (AP-70 — open clean-scan issue list, `issues.py:679-724`) — only `number`/`html_url` are consumed; `number` is int-coerced at `issues_fetch.py:174`.
- NO-MATCH (`issues_render.render_title`, `issues_render.py:92-95`) — `f.cwe`/`f.title` are unsanitized but GitHub renders issue titles as plain text (no markdown, no HTML); no injection sink.
- NO-MATCH (`_build_report_url`, `issues_render.py:70-90`; `build_report_url_for_remote_report`, `issues.py:1075-1088`) — URL is assembled from operator config plus a filesystem basename and a hex commit; no user-controlled `/`, `?`, `&`, or `#` can enter. The clean-scan variant additionally percent-encodes `(`/`)` (`issues_render.py:236-241`).

## Absent-input analysis
- `notify_clean_scan` absent/false (`issues.py:966-980`) → receipt simply not posted; fails closed for security purposes.
- `extracted` absent (`issues.py:957-963`) → extractor is invoked; no security check skipped.
- `results_dir_name` empty in `download_named_report` (`issues_remote_report.py:203-206`) → hard `RemoteReportError`; fails closed. No `vulnhunt-results-dir` marker at all → `verify_extract.py:119-123` records it as missing. Fails closed.
- `scan_token` / `reports_token` absent → every path raises (`issues.py:272-275,610-616`, `issues_fetch.py:113-117`, `publish.py:71-74,207-211`, `issues_remote_report.py:110-114,197-201`). Fails closed.
- No Conditional Validation Bypass found in this partition.
