# SG-1 INJ (Injection) trace results — scan/publish/issues pipeline

Scope: `vulnhunter-agent/agent/__main__.py`, `runner.py`, `clone.py`, `publish.py`,
`issues.py`, `issues_extract.py`, `issues_fetch.py`, `issues_dedup.py`,
`issues_render.py`, `issues_remote_report.py`, `repo_properties.py`, `_llm.py`
(+ shared infra `_url.py`, `_github.py`, `token_client.py`, `auth.py`, `config.py`).
Mode: read-only (no PoCs/tests executed). Branch eval/model-bakeoff-reports @ 9234a8e.

## Dispositions

- DESIGN-INTENT (input #1, repo_url CLI positional): Operator-supplied scan target.
  Reaches `clone.py:119` git argv only as a positional after `--`, guarded by
  `_reject_option_like` (`clone.py:31-41,109`) — no shell, no command injection.
  Token attached only on host match (`_url.py:107-119`). Cloning an arbitrary
  URL (incl. `file://`) is the tool's core feature (Gate 0: removing it kills scan).
- DESIGN-INTENT (input #3, scan/publish/issues CLI flags): Booleans/mode switches;
  never interpolated into command/URL/path/SQL/HTML sinks. No INJ flow.
- DESIGN-INTENT (input #5, audit/repo-property CLI flags): `--repo-property NAME=VALUE`
  parsed at `__main__.py:704-724`, flows to findings-stream metadata only (LOG sink,
  see CROSS-CLASS below). No INJ sink.
- DESIGN-INTENT (input #6, env config overlay): Operator config values (tokens, hosts,
  branch names). `publish.branch` reaches git argv positionally (`publish.py:284`,
  `issues_remote_report.py:113-131`) — argv list, no shell. Host/token values are
  compared, never evaluated. Intended operator configuration (Gate 0).
- DESIGN-INTENT (input #7, TOML config file): Same as #6. `allowed_tools` affects SDK
  tool allow-list only, not a sink. No INJ flow.
- SAFE (input #17, published report contents → issue rendering): Attacker-influenced
  Finding fields reach `issues.py:335` POST body only after
  `_sanitize_for_issue_body` (`issues_render.py:104-118`: `html.escape(quote=False)` +
  backslash-escape of `\`, `` ` ``, `[`, `]`). Source-read verified. GitHub issue
  bodies render markdown: raw tags neutralized, `[text](url)`/`![img]`/code-span
  vectors neutralized. Context-matched → no stored-XSS (CWE-79) sink.
- SAFE (input #18, README findings text → issue title/body): Same render path as #17
  for body. Title flows raw via `render_title` (`issues_render.py:92-95`) into the
  `title` JSON field — GitHub issue titles are plain-text (no markup execution).
  Residual: title-derived deep-link anchor (`issues_render.py:132-133`,
  `_github_anchor` strips `[^\w\s-]`) can carry spaces/newlines into the body as
  inert text only (brackets/parens/angle-brackets stripped → no links, no tags);
  Gate 3 fails (no script/link capability gained) → not a candidate.
- SAFE (input #20, LLM JSON outputs): Reaches `json.loads(block)` (`_llm.py:450`) —
  safe deserialization, no `eval`/template-compile (no CWE-94). No unsanitized flow
  to command/URL/path/HTML sinks within SG-1 file scope. NOTE (out of scope):
  downstream `verify_refs.py` cross-repo URLs → additional clones live in verify
  files outside this partition; owning partition should trace that SSRF surface.
- SAFE (input #23, broker token files): Privileged operator-issued secret, not
  attacker-controlled (Gate 2a fails). Injected into URLs only on hostname match
  (`_url.py:107-119`); emitted to logs only via `redact` (`_url.py:28-48`).
- SAFE (input #24, OAuth token response): Internal IdP response (`auth.py:115-148`),
  not attacker-controlled (Gate 2a fails). Used as bearer credential only.
- NO-MATCH (input #25, cloned target-repo tree): Content is consumed by the scan-model
  session (out of scope). Within file scope: `_find_results_dir`/`_discover_finding_files`
  enumerate via `iterdir` (no traversal); no XML parsing of tree content (no XXE sink);
  `relativize`/`copytree` names are agent-generated. No INJ sink reached.
- NO-MATCH (input #27, `/installation/repositories` preflight): No-input endpoint,
  GET with no params (`__main__.py:523-590`). Nothing to trace.
- CROSS-CLASS (input #17, `issues_extract.py:200-206` user_msg report embed → S8 LLM prompt, suspected class: LOG — prompt injection via attacker-authored report content; no BEGIN/END-UNTRUSTED neutralization on this path)
- CROSS-CLASS (input #18, same sink as #17 — README text is the extracted content, suspected class: LOG)
- CROSS-CLASS (input #19, dedup-pool issue bodies → `_llm` dedup prompt via `issues_dedup.py`, truncated 4k but unneutralized, suspected class: LOG)
- CROSS-CLASS (input #21, repo-properties values → findings-stream/audit record via `repo_properties.py:209-235` `_coerce_from_payload`/`_stringify`, suspected class: LOG — log/audit injection if values render unescaped downstream)
- CROSS-CLASS (input #22, git remote metadata → `_build_vulnhunt_prompt` (`runner.py:656-665`, repo_url/branch_label) S8 prompt sink, suspected class: LOG)

## Mandatory follow-ups

- Absent-input analysis: performed. Missing tokens fail closed (`PublishError` /
  `RemoteReportError` / `IssuesFetchError` raises, e.g. `publish.py:72-75,207-211`,
  `issues_remote_report.py:100-104`); missing `destination_repo` raises
  (`issues_remote_report.py:95-99`). No conditional security-skip (fail-open) found
  on any INJ-relevant path. No CVB candidate.
- Auth branch enumeration: N/A — CLI tool, no multi-auth endpoint. Broker vs
  standalone token paths both require valid credentials; no weaker branch asserts
  identity. Token-role split (scan vs reports) is privilege separation, not a bypass.

## Candidates

None. Zero CANDIDATE findings in the INJ class group for SG-1 inputs.
Command-injection surfaces are argv-list-only with `--` separators plus
leading-dash rejection (`clone.py`) and hex-SHA validation (`clone.py:28,205-208`);
XSS-via-issue rendering is neutralized by a context-matched sanitizer read at
`issues_render.py:104-118`; no SQL/LDAP/XXE/SSTI/upload/redirect sinks exist in scope.
