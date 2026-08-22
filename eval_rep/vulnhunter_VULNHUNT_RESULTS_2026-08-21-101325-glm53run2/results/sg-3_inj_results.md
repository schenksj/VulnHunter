# SG-3 — Injection (INJ) trace results

Partition: SG-3 (scan-mode clone → run_vulnhunt → publish → issues). Inputs #1–#17, #28, #33.
Class group: INJ (SQL, command, path traversal, SSRF/URL injection, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload).
Sink sweep performed over: `vulnhunter-agent/agent/*.py` (subprocess/os.system/shell=True/eval/exec/rmtree/copytree/mkdtemp/expanduser/httpx calls/env construction).

## Disposition summary

| # | Input | Disposition |
|---|---|---|
| 1 | CLI repo URL | DESIGN-INTENT (operator-chosen clone target; argv sink real but local-trust, no new capability) |
| 2 | `--config` path | DESIGN-INTENT (operator-chosen config file read) |
| 3 | `--model` | SAFE (regex-derived dir tag `[a-z0-9_]`; SDK-serialized request field) |
| 4 | `--clone-dir` | DESIGN-INTENT (operator-chosen clone location) |
| 5 | `--re-clone` | DESIGN-INTENT + CWE-22 robustness note (rmtree target can be `..`) |
| 6 | `--scan-id` → OTEL env | SAFE (local executor already controls env/config telemetry attrs) |
| 7 | `--issues-target-repo` → REST path | DESIGN-INTENT (operator-chosen issue target; no host control possible) |
| 8 | audit paths → file writes | DESIGN-INTENT (operator-chosen output files; local trust) |
| 9 | `--app-id` / `--audit-actor` | CROSS-CLASS (LOG) — audit records; receipt-markdown path bounded-safe |
| 10 | `--repo-property` | CROSS-CLASS (LOG) — findings-JSONL field injection/clobber |
| 11 | `--commit` SHA | SAFE (hex-regex gate at clone.py:28/205; argv non-injectable) |
| 12 | `--scratch-dir` | SAFE (containment guard verify.py:751-764; local trust) |
| 13 | `VULNHUNT_*` env | SAFE (config trust; option-injection via `publish.branch` noted, no boundary) |
| 14 | `ANTHROPIC_API_KEY` | NO-MATCH (secret value; reaches only env/header, no INJ sink) |
| 15 | `VULNHUNT_AGENT_CONFIG` | NO-MATCH (config path; loaded values dispositioned under #13/#16) |
| 16 | TOML config file | SAFE (config trust; `publish.branch` argv option-injection noted, do-not-credit) |
| 17 | Broker token files | SAFE (config trust; token→URL/userinfo break-out noted, do-not-credit) |
| 28 | Scanned-repo filesystem | CANDIDATE (VULN-001 below) + CROSS-CLASS (LOG) for audit fields |
| 33 | Results-dir timestamp segment | SAFE (regex-bounded `\d{4}-\d{2}-\d{2}-\d{6}`) |

---

## [VULN-001] Unsanitized `VULN_ID` / `RESULTS_DIR_NAME` in GitHub issue body enable second-order markup injection under the operator's identity

- **Input**: #28 — scanned-repo content (2nd-order). Repo content drives the scan model's README/results-dir naming; the README then drives the LLM extractor's `Finding.id`.
- **Class**: CWE-79 (XSS variant — third-party markup injection into GitHub-rendered markdown)
- **Severity**: Low
- **Location**: sink `vulnhunter-agent/agent/issues_render.py:158-160` (unsanitized `VULN_ID`, `RESULTS_DIR_NAME` template fields) → POST at `vulnhunter-agent/agent/issues.py:336` (`_create_issue`)
- **Gate 0 (intended behavior?)**: Posting a rendered issue per finding is intended; rendering *unsanitized* attacker-influenced identifiers is not. The module's own sanitizer docstring (`issues_render.py:104-114`) declares Finding fields "attacker-influenced" and sanitizes 12 of them — the footer trio is exempted on the assumption they are "agent-derived / machine-parseable", but `VULN_ID` comes from unvalidated LLM output (`issues_extract.py:151`, `str(raw.get("id","")).strip()`, no `VULN-\d+` check) and `RESULTS_DIR_NAME` is the model-chosen results-dir basename (`runner.py:714` `_find_results_dir` → newest `*_VULNHUNT_RESULTS_*` in the attacker-scanned clone).
- **Gate 1 (reachable?)**: Production scan-mode path: `__main__.py:1050-1068` → `issues.post_issues` (issues.py:856) → `render_body` (issues.py:961) → `_create_issue` (issues.py:335-337). Issues stage is default-enabled (`config.py:623`). No env gates.
- **Gate 2a (attacker-controlled?)**: Yes, second-order with LLM mediation: scanned-repo content (#28) → scan model writes `README.md` / results-dir name inside the clone (Write tool, cwd=clone_dir, `runner.py:694`) → Haiku extractor emits `id` verbatim from README (`issues_extract.py:200-206, 151`) → `results_dir_name = results_dir.name` (`issues_extract.py:293`). Both hops are attacker-influenced, not attacker-deterministic (prompt-injection dependent).
- **Gate 2b (sanitization?)**: Partial and context-matched for the 12 text fields: `_sanitize_for_issue_body` (issues_render.py:115-118) = `html.escape(quote=False)` (`&`, `<`, `>`) + backslash-escape of `` \ `` `` ` `` `[` `]` — read at source; this correctly neutralizes raw HTML and markdown link/image/inline-code syntax in a GitHub-markdown sink. But `VULN_ID` and `RESULTS_DIR_NAME` bypass it entirely (issues_render.py:154-160) and are interpolated inside HTML comments (`templates/issue_body.md:41-42`). A value containing `-->` breaks out of the comment; a value containing `[`/`]`/`!`/newlines injects arbitrary markdown (images → tracking pixel/IP leak, links → phishing under the "Security Finding" banner, `@mentions` → notification spam). `IDEMPOTENCY_KEY` is SHA-256-derived (`issues_extract.py:115-121`) and `SCAN_DATE` regex-derived (`issues_extract.py:66,108-112`) — those two are genuinely machine-safe; `VULN_ID`/`RESULTS_DIR_NAME` are not.
- **Gate 3 (new capability?)**: The scanned-repo owner cannot otherwise post content to the target repo under the operator's `scan_token` identity. Injection gives them chosen markdown (bounded: GitHub's own HTML sanitizer strips scripts/event handlers and `javascript:` links, so no script execution — hence Low, not Medium/High). No alternative path grants the repo owner issue-authorship in the operator's repo.
- **Entry Point**: `python -m agent --mode=scan <repo-url>` — issues stage (default on).
- **Data Flow**: scanned repo content (#28) → scan session writes README.md / results dir name in clone (`runner.py:694-714`) → `issues_extract.extract_findings` (`__main__.py:1022`) → `Finding.id` unvalidated (`issues_extract.py:151-157`) / `ExtractedReport.results_dir_name` (`issues_extract.py:293`) → `issues_render.render_body` fields dict, NOT passed through `_sanitize_for_issue_body` (`issues_render.py:158-160`) → template substitution into `<!-- vulnhunt-finding-id: {VULN_ID} -->` / `<!-- vulnhunt-results-dir: {RESULTS_DIR_NAME} -->` (`templates/issue_body.md:41-42`) → `POST {api}/repos/{owner}/{name}/issues` (`issues.py:335-337`).
- **Root Cause**: The render-layer sanitizer's "agent-derived fields need no escaping" assumption is wrong for two fields: `Finding.id` is unvalidated LLM output derived from attacker-influenced report text, and `results_dir_name` is a model-created directory basename. Both land raw in the GitHub-rendered issue body.
- **Exploitability**: Requires a successful prompt-injection of the scan model (and, for `VULN_ID`, of the Haiku extractor) by the scanned repo — non-deterministic but a documented, realistic threat for this tool's threat model. Impact bounded by GitHub's markdown sanitization to markdown-level injection (images/links/mentions) in issues posted under the operator's identity. Fix: route `VULN_ID` and `RESULTS_DIR_NAME` through `_sanitize_for_issue_body` (or validate `VULN_ID` against `_VULN_ID_RE` as `audit.finding_id_for` already does at audit.py:149-155).

---

## CROSS-CLASS findings (INJ agent → other class groups)

- **#28 → LOG (CWE-532/audit integrity)**: `.git/config` origin URL → `_git_repo_url` (runner.py:296-300) → `_repo_slug_from_url` (runner.py:331) → `repo_slug`, plus `head_sha` → `target_sha` and `branch_label`, written into every `scan_started`/`scan_completed`/findings audit record (runner.py:574-583, 846-859; `__main__.py:1187-1214`). Values pass through `audit._clean` → `redact()` (audit.py:356-369) which masks known token formats only — free text is otherwise unvalidated. Suspected class: LOG.
- **#9 → LOG**: `--app-id`/`--audit-actor` → `config.audit.*` → `_common_scan_fields` (audit.py:377-391) on every audit and findings record, and into the clean-scan receipt markdown unsanitized (`issues_render.py:246`, bounded by GitHub sanitization; local-trust input). Suspected class: LOG.
- **#10 → LOG (audit-record field clobber)**: `--repo-property NAME=VALUE` → `RepoProperties.values` → `build_finding_event` merge loop `record[key] = value` (audit.py:792-794) — an operator-supplied NAME equal to an existing record key (`severity`, `status`, `id`, `event_id`, `github_issue_url`) overwrites the audit field. Local-trust operator; same outcome achievable by editing the JSONL afterward. Suspected class: LOG.
- **#1/#7 → NAV?** None found: `parse_owner_repo` owner/name are path segments only; the URL host is always `api_base(config.github.host)` (config-derived), so no attacker-selected outbound host exists on the scan path. No SSRF/host-steering sink for these inputs.

## SAFE / DESIGN-INTENT detail (INJ-class sinks only)

**#1 — repo URL (local trust) — DESIGN-INTENT.**
Flows: (a) `shallow_clone` argv sink (clone.py:118-123). Guards read at source: `_reject_option_like` (clone.py:31-41) rejects leading `-`, and the `--` separator (clone.py:119) forces positional parsing — CWE-88 argv option injection is closed. Residual mechanism: git URL *transports* (`ext::sh -c ...`) execute commands when cloned; this is real RCE-by-URL, but the sole scan-mode caller is `__main__.py:902` with the operator's own CLI positional (the other callers, verify_resolve.py:148/188/180, are SG-1's verify group). A local executor already has shell — no new capability (Gate 3), and choosing the clone target is the tool's entire purpose (Gate 0). (b) Path construction `target = base / _derive_repo_name(repo_url)` (clone.py:81) — see #5 note. (c) `publish_results(source_repo_url=repo_url)` → `source_owner/source_name` unvalidated into `rel_path` and `target` path (publish.py:242, 327-343): an owner segment of `..` (URL ending `/../..`) escapes `dest_clone` — but `dest_clone` is a `tempfile.mkdtemp` dir (publish.py:266), the subsequent `git add -- rel_path` fails ("outside repository"), and the input is local-trust; no trust boundary crossed. (d) REST URLs `f"{api}/repos/{owner}/{name}/..."` (repo_properties.py:129, issues.py) — owner/name unencoded; `?`/`#` in a segment would truncate the URL to another endpoint *on the same configured API host* with the operator's own token — operator already chooses the repo. No candidate under the stated threat model (local executor baseline: full local capability, config/tokens readable).

**#3 — SAFE.** `--model` → `_model_tag` (runner.py:102-129) yields only `[a-z0-9_]` characters (family from a fixed tuple + digits) → results-dir name (runner.py:398-408) cannot traverse; the model string itself reaches `ClaudeAgentOptions(model=...)` (SDK-serialized) and audit `model_version` (LOG). Regex/type-constrained before every INJ sink.

**#5 — DESIGN-INTENT + note.** `--re-clone` → `shutil.rmtree(target)` (clone.py:88) where `target = base / _derive_repo_name(repo_url)`. `_derive_repo_name` (clone.py:44-53) preserves dots, so a repo URL whose last path segment is `..` yields `target = <clone-base>/..`; with `--re-clone` this rmtree's the clone base's *parent* (arbitrary directory deletion given #4's `--clone-dir`). Recorded as a CWE-22 robustness defect, not a vulnerability: both inputs are local-trust (#1/#4/#5) and the local executor can delete directories directly — Gate 3 no-new-capability; Gate 0: deleting the prior clone is the flag's purpose. Recommend `re.sub(r"\.{1,2}$", "_", last)` or a `target.resolve().is_relative_to(base)` containment check mirroring verify.py:751-764. Related: clone-dir reuse is keyed on basename only — `org/repo` and `org2/repo` share one clone dir (clone.py:81-86), silently reusing a different repo's clone (audit misattribution, LOG-adjacent).

**#6 — SAFE.** `--scan-id` → `build_claude_settings` → `resource_attributes = f"{resource_attributes},scan.id={scan_id}"` → env `OTEL_RESOURCE_ATTRIBUTES` (build_settings.py:120-125,141). A comma-bearing scan_id injects extra OTEL resource attributes into the scan subprocess's telemetry. Attacker = local executor who already controls the process environment and `VULNHUNT_TELEMETRY_RESOURCE_ATTRIBUTES` (config.py:507-514) — identical outcome without this path. JSON-serialized into settings (build_settings.py:147-152); no command/eval sink.

**#8 — DESIGN-INTENT.** `--audit-events-path`/`--audit-findings-path` → `AuditPaths.from_config` → `Path(...).expanduser().resolve()` (audit.py:176-180) → `_open_append` (audit.py:327-347): arbitrary append-file with 0o600 creation and a 0o700 chmod of the *parent directory* of the chosen path. Operator-chosen output path (equivalent to any CLI `-o` flag); local executor has the same write access directly. No trust boundary.

**#11 — SAFE.** `--commit` → `clone_at_commit` → `_COMMIT_SHA_RE` gate (clone.py:28, 205-208) before any argv use (fetch at clone.py:250-265, checkout at clone.py:275-282; commit validated non-option-like because first char must be hex). Edge: Python `$` also matches before a trailing newline, so a 7-40-hex + `\n` value passes the gate — but a newline inside a single argv element cannot create a new argument and git fails to resolve it as a ref; no option injection (no leading `-`). Local-trust input regardless.

**#12 — SAFE.** `--scratch-dir` → `Path(...).expanduser().resolve()` (`__main__.py:1111`) → `scratch_root` → `_contained_run_dir` (verify.py:751-764) asserts `run_dir.is_relative_to(root)` before `mkdir` — explicit CWE-22 sink-side guard. Local trust.

**#13/#16 — SAFE (config trust).** Config/env values reach INJ sinks: `publish.branch` is interpolated into `git init --initial-branch {branch}` (publish.py:283-287) and `git fetch --depth=1 origin {branch}` (publish.py:298-305) with **no `--` separator** — a config branch value beginning with `-` (e.g. `--upload-pack=<cmd>`) is git option injection → RCE. `github.host` → `api_base` → every REST URL; `tls.ssl_cert_path` → httpx `verify=`; `no_proxy` → subprocess env. Per the partition threat model these are config-trust ("attacker does NOT control … note but do not credit"): an attacker who can write the TOML/env already owns `publish.destination_repo`/`github.host` and thereby the `reports_token` itself (inject_token attaches it on host match, _url.py:107-126) — a strictly stronger capability than the branch option-injection. Defense-in-depth recommendation: pass `--` before `publish.branch` in the fetch argv and validate it against `[^-]` (mirror clone.py:109).

**#17 — SAFE (config trust).** Broker token file content → `get_github_token` (token_client.py:96-112) → `inject_token` → URL userinfo `x-access-token:{token}@{host}` (_url.py:123-126) → git argv; also `Authorization: Bearer {token}` (httpx rejects CR/LF in header values). A token containing `/`, `@`, or whitespace could re-shape the userinfo/host boundary of the clone URL (token redirection), but the broker dir is written by the trusted parent process; an attacker controlling those files controls the credential outright. Note only.

**#33 — SAFE.** `extract_timestamp` (`_github.py:17, 59-62`) returns only a `\d{4}-\d{2}-\d{2}-\d{6}` match — digits and dashes. Flows: publish `rel_path`/`target` segments (publish.py:244, 327-338), report URL (issues_render.py:87-88), receipt timestamp parse (issues.py:452-467, unparseable → `""`). No traversal/metacharacters possible.

**#2, #4 — DESIGN-INTENT.** Operator-chosen config file path (`config.py:319-321`) and clone base dir (`clone.py:79`); both are the operator directing their own tool; no trust boundary, no INJ sink beyond those dispositioned under #1/#5/#13.

**#14, #15 — NO-MATCH.** API-key value reaches only env/Authorization contexts (build_settings.py:110, token_client/BrokerTokenAuth) — no INJ-class sink. Config-path env var selects which operator file to read; its *contents* are dispositioned under #13/#16.

## Absent-input (CVB) analysis — mandatory check

No Conditional Validation Bypass found; every security-critical toggle fails closed when its input is absent:

- `--read-only`/`--enable-bash`: absent → `effective_read_only = True` (`__main__.py:846`) and `runner.py:644` *unconditionally* strips `Bash` from the tool list, re-adding it only for an explicit `--enable-bash` (runner.py:645-646). Pairing enforced twice (`__main__.py:1251-1265`, 847-858). Fail closed.
- `--audit`: absent → `enabled` default True (config.py:809). Absent paths/actor fall back to configured defaults. Fail closed (more auditing, not less).
- Tokens: `_validate_modes` (`__main__.py:475-497`) requires per-stage tokens unless `broker_token_dir` is set; in broker mode `_preflight_standalone_tokens` is skipped (`__main__.py:808-811`), but a missing/unreadable broker file raises after one 50 ms retry (token_client.py:96-102) at first use — the operation fails, it does not proceed unauthenticated. Fail closed.
- `--no-scan + --issues` requires `destination_repo` + `reports_token` up front (`__main__.py:469-474, 493-497`). Fail closed.
- `--config` absent → `VULNHUNT_AGENT_CONFIG` → bundled default (`config.py:312-335`); missing file is fatal only if required values are absent — a *stricter* outcome. `--scan-id`, `--app-id`, `--commit`, `--scratch-dir`, `--issues-target-repo` absent → neutral defaults with no security block gated on them.

## Out-of-inventory observations (noted, not credited)

1. **Clone token-scrub failure path**: if `git remote set-url origin <clean>` fails (clone.py:148-164), the tokenized URL remains in `.git/config` and the scan proceeds with the model holding Read over `cwd` (`build_settings.py` sandbox allows read of `.`), so the `scan_token` is model-readable — a prompt-injection-to-credential-disclosure chain (CWE-532, LOG-class sibling of the SG-2 FETCH_HEAD note). The code only logs a warning.
2. `redact()` (_url.py:28-48) is pattern-enumerative; its own comment (VULN-012, CWE-532 residual risk) acknowledges novel token formats pass through — relevant to the LOG agent's audit-stream evaluation.
3. `--issues-target-repo` accepts any URL parseable to two path segments with no validation that it matches the scanned repo — the operator can (by design) post findings to a repo of their choosing; there is no per-resource authorization anywhere on the scan path (Phase-1 table: all NONE), which is the NAV group's CWE-306/639 remit, not INJ.
