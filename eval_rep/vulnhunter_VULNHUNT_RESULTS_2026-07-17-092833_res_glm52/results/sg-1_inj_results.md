# SG-1 INJ Trace Agent Results

**Partition**: SG-1 (agent scan)
**Entry point**: `agent/__main__.py --mode=scan`
**Class group**: INJ (SQL, command, path traversal, SSRF/URL injection, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload)
**Codebase root**: `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent`

---

## Inventory Dispositions

### Input #1: CLI positional (repo URL) — `agent/__main__.py:110` (`targets`), `repo_url`, local

**SAFE** (input #1) — The repo URL reaches three INJ-class sink categories; all are defended or local-trust-gated:

1. **Command injection (CWE-88)**: `repo_url` → `shallow_clone()` (`clone.py:98-119`) → `subprocess.run([..., "--", effective_url, str(target)])`. Defended by `_reject_option_like(effective_url, "clone URL")` (`clone.py:109`) + `--` end-of-options separator. The `effective_url` is also host-matched via `inject_token` before reaching argv. SAFE.

2. **Path traversal (CWE-22)**: `repo_url` → `publish_results()` (`publish.py:242`) → `_parse_owner_repo(source_repo_url)` → `parse_owner_repo()` (`_github.py:35-56`) which takes the first 2 path segments with **no `..` rejection**. The resulting `source_owner`/`source_name` flow to:
   - `target = dest_clone / source_owner / source_name / ...` (`publish.py:331-338`) → `shutil.copytree(results_dir, target)` (`publish.py:343`). If `source_owner=".."`, copytree writes outside the temp workdir.
   - `rel_path = f"{source_owner}/{source_name}/..."` (`publish.py:327-330`) → `git add -- rel_path` (`publish.py:347`). Git refuses to add paths outside the repo root, so the `git add` fails.
   However, `source_repo_url` is always `args.targets[0]` (CLI positional, local trust). The operator already has full filesystem write access on the local machine. **Gate 3 elimination**: no new capability gained. The copytree side-effect is unintended but the operator is the attacker and already has FS access.

3. **SSRF/URL injection**: `repo_url` → `parse_owner_repo()` → owner/name interpolated into GitHub API URLs (e.g., `f"{api}/repos/{owner}/{name}/issues"` at `issues.py:336`, `f"{api}/repos/{owner}/{name}/properties/values"` at `repo_properties.py:129`). Owner/name are individual path segments (split on `/`), so they can't inject additional path segments. Local trust input. SAFE.

### Input #3: CLI flags (--config/--model/--clone-dir/--commit/--scan-id/...) — `agent/__main__.py:123,131,142,196`, local

**NO-MATCH** (input #3) — CLI flags resolve to config overrides, model names, and directory paths. `--config` → `load_config()` (file read, not INJ sink). `--model` → `_model_tag()` regex extraction (no INJ sink). `--clone-dir` → `Path()` for clone base (local FS path). `--commit` rejected in scan mode (`__main__.py:1237`). `--scan-id` → `build_claude_settings()` (out of scope). No input reaches an INJ-class sink.

### Input #4: CLI flag `--repo-property NAME=VALUE` — `agent/__main__.py:363`, local

**NO-MATCH** (input #4) — Parsed in `_cli_repo_properties()` (`__main__.py:704-724`) into `RepoProperties.values`. Flows exclusively to the audit module (`audit_extract.build_finding_events(..., repo_properties=...)` at `__main__.py:1045`; `_emit_finding_opened(..., repo_properties=...)` at `issues.py:989`). No INJ-class sink within trace scope.

### Input #5: CLI flag `--enable-bash`/`--no-read-only` — `agent/__main__.py:237,219`, local

**DESIGN-INTENT** (input #5) — The operator explicitly opts in to SDK Bash tool access for exploit-test verification. `enable_bash` adds `"Bash"` to `effective_tools` (`runner.py:644-646`); Bash is unconditionally stripped from `config.scan.allowed_tools` first (`runner.py:644`), so a stray TOML cannot re-enable it. The `--enable-bash`/`--no-read-only` pairing is enforced at both parser level (`__main__.py:1252-1265`) and at runtime (`__main__.py:847-858`). This is the application's designed purpose — the operator deliberately grants code execution for exploit tests.

### Input #6: env vars `VULNHUNT_*` + TOML — `agent/config.py:324,371`, local

**NO-MATCH** (input #6) — Config values (tokens, model, paths, aliases) are local trust. Tokens flow to `inject_token()` (host-matched, no SSRF). Model flows to `_model_tag()` (regex, no INJ sink). `config.scan.allowed_tools` has Bash stripped at `runner.py:644`. `config.publish.destination_repo`/`branch` reach git argv in `publish.py` and `issues_remote_report.py`, but these are operator-configured values where the operator already has command execution capability (Gate 3). No external-attacker-reachable INJ sink.

### Input #7: env `ANTHROPIC_API_KEY` — `agent/config.py:426`, local

**NO-MATCH** (input #7) — API key used as a Bearer token for LLM client calls (out of scope). Not an INJ-class sink.

### Input #8: broker token files `scan.json`/`reports.json` — `agent/token_client.py:97,106`, local (parent process)

**NO-MATCH** (input #8) — Token strings used in `inject_token()` (host-matched) and `BrokerTokenAuth` headers. Not an INJ-class sink.

### Input #16: GitHub open-issue bodies/labels (dedup pool) — `agent/issues_fetch.py:170-183`, external-issue

**NO-MATCH** (input #16) — `OpenIssue.body`/`title`/`labels`/`html_url` are created in `issues_fetch._coerce()` (`issues_fetch.py:170-183`) and returned to `post_issues()` (`issues.py:914-919`). Within trace scope:
- `body`/`title` flow to `issues_dedup.dedup()` (`issues.py:920-927`) — **out of scope** (not in file scope list).
- `html_url` is stored in `CleanScanOutcome.url` (`issues.py:763`) and passed to `_emit_clean_scan_notified()` (`issues.py:757`) → audit module (out of scope). Not used in URL construction, redirects, or command execution.
- `number` (int) used in API path `f"{api}/repos/{owner}/{name}/issues/{number}/comments"` (`issues.py:424`) — int-typed, no injection.
- `labels` (list of str) used in `quote(label, safe="")` for label API paths (`issues.py:240`) — URL-encoded. SAFE.

No INJ-class sink within trace scope for this input.

### Input #17: GitHub custom-property values — `agent/repo_properties.py:182,219`, external-issue

**NO-MATCH** (input #17) — `RepoProperties.values` from `_coerce_from_payload()` (`repo_properties.py:195-220`) flow exclusively to the audit module: `audit_extract.build_finding_events(..., repo_properties=...)` (`__main__.py:1045`) and `audit_writer.emit_finding(..., repo_properties=props.values)` (`issues.py:128`). Both are out of trace scope. No INJ-class sink within trace scope.

### Input #18: published report README/findings JSON — `agent/issues_extract.py:198`; `agent/issues_remote_report.py:152`, external-report

**CANDIDATE** (input #18, `agent/issues_render.py:159` + `agent/templates/issue_body.md:41`, CWE-79: Stored XSS / content injection via HTML-comment breakout)

See full writeup below.

### Input #19: downloaded report dir name (`results_dir_name`) — `agent/verify_resolve.py:236`, external-issue (marker)

**NO-MATCH** (input #19) — Source is `verify_resolve.py:236` (verify mode, not scan mode). The `results_dir_name` parameter flows to `download_named_report()` (`issues_remote_report.py:169-284`) which is only called from `verify_resolve.py:236` — **Gate 1: not reachable from scan-mode entry point**. In scan mode, `results_dir_name` always comes from `_compute_results_dir()` (`runner.py:398-408`) which sanitizes via `_derive_repo_name()` (`clone.py:52`: `re.sub(r"[^A-Za-z0-9._-]", "_", last)`) — no `>` possible, no HTML-comment breakout.

Within `download_named_report()` (verify-only, in file scope but not scan-reachable): `results_dir_name` is used in `owner_dir.rglob(results_dir_name)` (`issues_remote_report.py:247`) and filtered by `p.name == results_dir_name` (`issues_remote_report.py:248`). A `..` value would match parent dirs via rglob, but `p.name == ".."` would need a README.md in the parent — and the resulting `rel_path_in_dest` only flows into a blob URL string, not a file operation or command. Not scan-reachable.

### Input #20: cloned repo contents (scanned target) — `agent/runner.py` (SDK cwd=clone_dir), external-repo

**NO-MATCH** (input #20) — Repo contents are processed by the /vulnhunt LLM skill (prompt injection territory, not INJ class). The clone's `.git/config` origin URL is read by `_git_repo_url()` (`runner.py:296-300`) → `_normalize_repo_url()` (strips basic-auth, rewrites SSH). The resulting `repo_url` flows to:
- `_repo_slug_from_url()` (`runner.py:331-350`) → audit records (out of scope)
- `_build_vulnhunt_prompt()` (`runner.py:211`) → LLM prompt text (not an INJ sink)

The clone's directory name flows through `_derive_repo_name()` (`clone.py:44-53`) which sanitizes to `[A-Za-z0-9._-]`. No INJ-class sink within trace scope for direct repo content.

### Input #21: GitHub API JSON (owner type/login/html_url) — `agent/publish.py:108,123`; `agent/issues.py:339`, external-issue

**NO-MATCH** (input #21) — `owner_type` (`publish.py:108`) used only in string comparisons (`== "Organization"`, `== "User"`) at `publish.py:118-131`. `login` (`publish.py:123`) used in string comparison (`me.json().get("login") != owner`). `html_url` (`issues.py:339`) stored in `PostedIssue.url` and printed to stdout / passed to audit (out of scope). No INJ-class sink.

---

## Candidate Vulnerability

### [VULN-INJ-001] Unsanitized Finding ID in GitHub Issue Body HTML Comment

- **Input**: #18: published report README content (attacker-influenceable via prompt injection from scanned repo, or via corrupted publish destination in `--no-scan + --issues` mode)
- **Class**: CWE-79: Stored XSS / Content Injection (HTML-comment breakout)
- **Severity**: Low
- **Location**: `agent/issues_render.py:159` (`"VULN_ID": f.id`) → `agent/templates/issue_body.md:41` (`<!-- vulnhunt-finding-id: {VULN_ID} -->`)

- **Gate 0 (intended behavior?)**: No. The issue body template places 11 attacker-influenceable Finding fields through `_sanitize_for_issue_body()` (HTML-escape + markdown metachar escaping), but explicitly leaves `VULN_ID` unsanitized (comment at `issues_render.py:153-154`: "Agent-derived / machine-parseable fields — NOT sanitized so the footer markers stay exact"). The assumption that `f.id` is always machine-generated `VULN-NNN` is invalid when the source is an LLM extraction of an external report.

- **Gate 1 (reachable?)**: Production-reachable. `render_body()` is called from `post_issues()` at `issues.py:961`, which is called from `_run_scan_flow()` at `__main__.py:1056`. In scan mode, `extract_findings()` (`__main__.py:1022`) reads `results_dir/README.md` and sends it to the Haiku LLM (`issues_extract.py:198-219`). In `--no-scan + --issues` mode, the README is downloaded from the publish destination via `download_latest_report()` (`__main__.py:988`) and then extracted.

- **Gate 2a (attacker-controlled?)**: Indirectly yes. `f.id` originates from `_coerce_finding()` (`issues_extract.py:151`: `fid = str(raw.get("id", "")).strip()`) — the value comes from LLM-parsed JSON of a report README. The report README is:
  - In scan mode: generated by the /vulnhunt skill scanning the cloned repo (input #20, external-repo). An attacker who authors the scanned repo can embed prompt-injection text that influences the skill's report content, which then influences the extraction LLM's JSON output.
  - In `--no-scan + --issues` mode: downloaded from the publish destination (input #18, external-report). The published report could contain attacker-influenced content from a prior scan of a malicious repo.
  The extraction LLM is instructed to return `"id": "VULN-NNN"` (`issues_extract.py:88-89`), but `_coerce_finding` performs no format validation beyond non-empty (`issues_extract.py:285`). A prompt-injection-influenced LLM response could return an `id` containing `-->`.

- **Gate 2b (sanitization?)**: No sanitization on `VULN_ID`. The template line `<!-- vulnhunt-finding-id: {VULN_ID} -->` (`issue_body.md:41`) is rendered via `body.replace("{VULN_ID}", f.id)` (`issues_render.py:163`) with the raw `f.id` value. If `f.id` contains `-->`, the HTML comment closes early, and subsequent content renders as markdown/HTML in the GitHub issue body.
  - Compare: the 11 other Finding fields (title, cwe, location, root_cause, etc.) all pass through `_sanitize_for_issue_body()` (`issues_render.py:136-152`) which HTML-escapes `<>&` and backslash-escapes `` ` `` `[]` — effectively neutralizing both HTML tags and markdown links.
  - `IDEMPOTENCY_KEY` is a 16-hex SHA-256 prefix (`issues_extract.py:121`) — safe by construction.
  - `RESULTS_DIR_NAME` is sanitized by `_derive_repo_name()` (`clone.py:52`) to `[A-Za-z0-9._-]` — no `>` possible.
  - `SCAN_DATE` is regex-matched `\d{4}-\d{2}-\d{2}` (`issues_extract.py:66`) — safe.
  - `REPORT_URL` (deep_link) is plain text in the template (`Full report: {REPORT_URL}`), starts with `https://`, and the anchor fragment is sanitized by `_github_anchor()` (`issues_render.py:60-65`) which strips all non-`[\w\s-]`. No XSS vector.
  Only `VULN_ID` is unsanitized and attacker-influenceable.

- **Gate 3 (new capability?)**: The attacker gains the ability to inject arbitrary content into a GitHub issue body posted under the operator's identity. Realistic impact is content injection (misleading security guidance, phishing links like `<a href="https://evil.com">click here</a>`, disinformation in the security audit trail), not script execution — GitHub's HTML pipeline strips `<script>`, `onerror`, `javascript:` URLs, and event handlers. The attack requires prompt injection (inherently unreliable) but the defense gap (no sanitization on `f.id`) is real and independent of the injection reliability.

- **Entry Point**: `agent/__main__.py --mode=scan` (both `--scan + --publish + --issues` and `--no-scan + --issues` paths)

- **Data Flow**:
  1. `agent/__main__.py:1022` — `extracted = await issues_extract.extract_findings(results_dir, ...)`
  2. `agent/issues_extract.py:198` — `content = readme.read_text(...)` (README from scan or download)
  3. `agent/issues_extract.py:200-206` — `user_msg = f"... {content} ..."` (README content in LLM prompt)
  4. `agent/issues_extract.py:209-219` — `parsed = await _llm.call_json_with_fallback(..., user=user_msg, ...)` (LLM returns JSON)
  5. `agent/issues_extract.py:288` — `findings.append(_coerce_finding(raw, files))` (no format validation on `id`)
  6. `agent/issues_extract.py:151` — `fid = str(raw.get("id", "")).strip()` (raw LLM output)
  7. `agent/__main__.py:1056` — `summary = await issues_stage.post_issues(..., extracted=extracted, ...)`
  8. `agent/issues.py:961` — `body = issues_render.render_body(f, report=extracted, report_url=report_url)`
  9. `agent/issues_render.py:159` — `"VULN_ID": f.id` (NOT passed through `_sanitize_for_issue_body`)
  10. `agent/issues_render.py:163` — `body = body.replace("{VULN_ID}", f.id)` (raw substitution)
  11. `agent/templates/issue_body.md:41` — `<!-- vulnhunt-finding-id: {VULN_ID} -->` (HTML comment, breakout via `-->`)
  12. `agent/issues.py:967-976` — `url = await _create_issue(..., body=body, ...)` (POST to GitHub API)

- **Root Cause**: `_coerce_finding()` trusts the LLM to return `VULN-NNN` format for `id` without validation, and `render_body()` treats `f.id` as a machine-parseable field that doesn't need sanitization. The `id` field is the only attacker-influenceable field in the issue body footer that bypasses `_sanitize_for_issue_body()`.

- **Exploitability**: Low. Requires (a) an attacker-authored repo with prompt injection that survives the /vulnhunt skill's report generation, (b) the extraction LLM returning a non-standard `id` containing `-->`, and (c) GitHub's HTML sanitizer limits the breakout to content injection rather than script execution. The attack is multi-step and unreliable, but the defense gap (no sanitization or format validation on `f.id`) is a real code defect.

---

## Phase 1 Lead Verification

- **C-12** [local→CWE-22] `publish.py:327-338,347`: Confirmed — `parse_owner_repo` does not reject `..`, and `source_owner`/`source_name` flow to `shutil.copytree` target and `git add` pathspec. **Eliminated**: local trust input (CLI positional); operator already has FS write access (Gate 3); `git add` refuses paths outside repo root.

- **C-13** [external-issue→CWE-22] `issues.py:1063,1088` + `_build_report_url`: Confirmed structure — `rel_path_in_dest` from downloaded report is concatenated into blob URL. **Eliminated**: `rel_path_in_dest` is from the publish destination (operator-controlled); the blob URL is placed as plain text in the issue body (not a clickable markdown link); `RESULTS_DIR_NAME` in the HTML comment is sanitized by `_derive_repo_name()`. No XSS or path traversal sink reached.

- **C-17** [local→CWE-88] `issues_remote_report.py:69,112-131,217-236`: Confirmed — `_run()` in `issues_remote_report.py` lacks `_reject_option_like` + `--` guards that `clone.py` applies. **Eliminated**: (a) `sparse-checkout set` pattern is `f"/{sparse_path}/*"` — the leading `/` prevents option injection; (b) `authed_url` starts with `https://` (from `inject_token` on config URL); (c) `publish.branch` is from config (local trust, operator already has command execution capability per Gate 3). Defense inconsistency noted but not externally exploitable.

- **C-18** [privilege] `_llm.py:275`: `permission_mode="bypassPermissions"` — out of file scope (`_llm.py` is shared infra, read for defenses only). The runner sets `permission_mode=config.scan.permission_mode` (`runner.py:691`). The `tools=[]`/`allowed_tools=[]` scoping is enforced in `runner.py:644` (Bash stripped from config). Cannot confirm bypass via config — Bash is CLI-only (`__main__.py:244`). Not an INJ-class finding.

- **C-2** [external-repo→RCE] `runner.py:644-646`: Confirmed well-mitigated. `effective_tools = [t for t in config.scan.allowed_tools if t != "Bash"]` strips Bash unconditionally; `if enable_bash: effective_tools.append("Bash")` re-adds only via CLI flag. No TOML/config bypass path exists. DESIGN-INTENT.

---

## Cross-Class Flags

None. All inputs that reach out-of-scope sinks (issues_dedup, audit module) flow to non-INJ sinks (LLM semantic comparison, structured JSONL records). No NAV or LOG sinks identified within trace scope that aren't already covered.

---

## Absent-Input Analysis

- **Input #5 (--enable-bash)**: Default `False` (`__main__.py:241`). If absent, Bash is not in the tool list. **Fail closed.**
- **Input #6 (env/TOML config)**: If config absent, defaults used. Bash stripped from `config.scan.allowed_tools` at `runner.py:644`. **Fail closed.**
- **Input #7 (ANTHROPIC_API_KEY)**: If absent, LLM auth fails. **Fail closed.**
- **Input #8 (broker tokens)**: If token files absent, `get_github_token()` returns empty; token-requiring operations raise clear errors. **Fail closed.**

No Conditional Validation Bypass (CVB) findings.
