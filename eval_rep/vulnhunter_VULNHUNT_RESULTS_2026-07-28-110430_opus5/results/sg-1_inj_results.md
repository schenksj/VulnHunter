# SG-1 — INJ trace results

**Partition:** SG-1 (agent scan flow, EP-1 `agent --mode=scan <repo-url>`)
**Class group:** INJ — SQL, command, path traversal, SSRF/URL injection, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload
**Repo:** `/Users/schenksj/tmp/x/vulnhunter` @ `8c2e20a` — READ-ONLY static analysis (Grep/Glob/Read only)

---

## Disposition table (all 20 assigned inputs)

| # | Source | Disposition | Note |
|---|---|---|---|
| 1 | `repo_url = args.targets[0]` | SAFE (INJ) + CROSS-CLASS | argv positional; reaches `git clone` argv (`clone.py:119`) guarded by `_reject_option_like` + `--`; reaches `parse_owner_repo` → REST path + publish FS path. Trust **P** (AP-C ≡ process-execution privilege) → Gate 2a fails. See CROSS-CLASS notes. |
| 3 | `--clone-dir` | SAFE | `Path(...).expanduser().resolve()` (`clone.py:79`); operator-trust P, Gate 2a fails. |
| 4 | `--scan-id` | NO-MATCH | OTEL attrs / manifest only; no INJ sink. CROSS-CLASS(LOG). |
| 5 | `--enable-bash` | DESIGN-INTENT | Re-adds `Bash` to the SDK allow-list (`runner.py:644-651`). Documented opt-in; operator explicitly authorizes code execution during the scan. (Compounds VULN-101 impact — see note.) |
| 6 | `--issues-target-repo` | SAFE | → `parse_owner_repo` → REST path only; operator-trust P. |
| 9 | `--audit-events-path` / `--audit-findings-path` | NO-MATCH | Operator-controlled file path; P. CROSS-CLASS(LOG). |
| 10 | `--repo-property NAME=VALUE` | NO-MATCH | Parsed at `__main__.py:706-723`, → findings JSONL. CROSS-CLASS(LOG). |
| 11 | `VULNHUNT_AGENT_CONFIG` | SAFE | `config.py:344-349` — `resolve()` + `is_file()` guard; env is P/E trust. |
| 12 | `VULNHUNT_<SECTION>_<KEY>` | SAFE (INJ) + CROSS-CLASS | `config.py:391` overrides every key incl. `github.host`, `tls.verify`, token endpoints. No INJ sink; the capability is a trust/TLS downgrade → CROSS-CLASS(NAV). Trust E. |
| 13 | `ANTHROPIC_API_KEY` | NO-MATCH | Credential, not interpolated into a sink. |
| 14 | config TOML | SAFE | `tomllib.load` (`config.py:421-422`) — no XXE/eval surface; TOML has no entity/include mechanism. Operator-trust P. |
| 15 | `os.environ.copy()` → git subprocess env | DESIGN-INTENT | `clone.py:95`, `publish.py:259`, `issues_remote_report.py:67`. Inheriting the operator's env (`GIT_SSH_COMMAND`, `http_proxy`, credential helper) is the documented behavior (`clone.py:91-94`); env is same-privilege as the process. |
| 16 | broker token file | NO-MATCH | `token_client.py:106` `json.loads` → credential; no INJ sink. |
| **17** | **cloned-repo README / repo content → LLM prompt** | **CANDIDATE** | **VULN-101** — `issues_extract.py:198-206`, CWE-1427/CWE-94. |
| 18 | `results_dir/poc/*`, `exploit_tests/*` filenames | SAFE | `issues_extract.py:134-146`: filenames matched by `_VULN_FILE_RE` and stored as `str(f)` in `poc_path`/`exploit_test_path`. Those two fields are **never rendered** into the issue body or any argv/URL (`issues_render.py:134-161` does not reference them). Consumed only by `_emit_finding_opened` → audit JSONL → CROSS-CLASS(LOG). |
| **19** | **LLM JSON `parsed["findings"][i]`** | **CANDIDATE ×2** | **VULN-102** (`f.id` → issue-body marker, CWE-79/116) and **VULN-104** (`f.title`/`f.cwe` → issue title, CWE-116). The other 11 fields are SAFE via `_sanitize_for_issue_body` (verified below). |
| 21 | LLM JSON `parsed["duplicates"]` | SAFE | `issues_dedup.py:316`; issue numbers are coerced to `int` and constrained to the chunk-present allow-list. No INJ sink. Suppression risk → CROSS-CLASS(NAV/LOG). |
| 22 | GitHub `property_name` / `value` | NO-MATCH | `repo_properties.py:213-219` → `_stringify` → findings JSONL only. CROSS-CLASS(LOG). |
| 23 | `owner_dir.rglob("*VULNHUNT_RESULTS*")` → `newest` | SAFE (bounded) | `issues_remote_report.py:140-153`. `newest` is confined to `workdir` by sparse-checkout; `rel_path_in_dest` feeds `build_report_url_for_remote_report` (`issues.py:1073-1087`) unencoded — same sink family as VULN-103 but the source is the publish-destination repo (trust **A**, operator-owned private repo). Recorded as SAFE by Gate 2a. |
| **35** | **model-chosen `*_VULNHUNT_RESULTS_*` dir name** | **CANDIDATE** | **VULN-103** — `runner.py:228-244` → `issues_render.py:160` + `_build_report_url`, CWE-79/116. |
| 36 | `git remote get-url` / `rev-parse` on clone | SAFE | `runner.py:296-328`. `origin` is set by `git clone` to the operator-supplied `repo_url`; `_normalize_repo_url` strips userinfo and `.git`. A depth-1 clone without `--recurse-submodules` gives repo content no write path to `.git/config`. Value flows to the kickoff prompt (`runner.py:211`) and `_repo_slug_from_url` — origin is P-trust. |
| 37 | `templates/issue_body.md`, `clean_scan_*.md` | SAFE | Ship inside the installed package (`issues_render.py:34-36`, `Path(__file__).parent`); not attacker-writable. Placeholder substitution is `str.replace` on a fixed key set — **not** a template engine, so no SSTI. |
| 39 | GitHub preflight `resp.text` / `resp.headers` | NO-MATCH | `__main__.py:583-606,631-649` — interpolated into a `PreflightError` message printed to the operator's terminal. Not an INJ sink. CROSS-CLASS(LOG, terminal-escape / CWE-117). |

**Completeness:** 20/20 assigned inputs have a disposition.

### Absent-input analysis (mandatory pass)
No input in this partition gates a security check that fails open when omitted.
- Missing `results_dir/README.md` → `FileNotFoundError` at `issues_extract.py:196-197` (fail closed).
- Missing `id` in an LLM finding → finding is dropped, `issues_extract.py:285-287` (fail closed).
- Missing `results_dir` → issues stage is skipped entirely (`__main__.py:1003+`).
- Missing `github.host` / token → `_validate_modes` raises before any work (`__main__.py:481-497`).
No Conditional Validation Bypass candidates in this class group.

### Negative-sink sweep (whole partition file scope)
Grepped `subprocess|os.system|Popen|shell=True|eval(|exec(|os.exec` across `vulnhunter-agent/agent/*.py`: every `subprocess.run` in scope is a list-argv call with a statically constructed command vector. **No `shell=True`, no `os.system`, no `eval`/`exec`, no SQL driver, no XML parser, no LDAP client, no HTML renderer, no file-upload receiver anywhere in the SG-1 file scope.** SQL / OS-command / XXE / LDAP / file-upload classes are therefore **NO-MATCH for the entire partition**.

---

## Candidates

### [VULN-101] Untrusted scan report is fed to the extractor LLM with no data envelope (prompt injection)
- **Input**: #17 — `content = readme.read_text(...)` from the scanned repo's results README (`agent/issues_extract.py:198`); transitively the scanned repository's own content (AP-A).
- **Class**: CWE-1427 (Improper Neutralization of Input Used for LLM Prompting) / CWE-94
- **Severity**: **High**
- **Location**: `vulnhunter-agent/agent/issues_extract.py:200-206`
- **Gate 0 (intended behavior?)**: **Not design-intent.** Passing the report to the model is intended; letting report *content* act as instructions is not. The same codebase proves the intended control: `issues_dedup.py:137-162` wraps the equivalent untrusted text in a per-call `secrets.token_hex(8)` nonce envelope and `issues_dedup.py:88-95` instructs the model to treat envelope contents strictly as data. `issues_extract.py` has neither. Gate 0 also expressly does not apply where a security control is conditionally absent.
- **Gate 1 (reachable?)**: Reachable. `extract_findings` is called from `issues.py:887-890` (`post_issues`) and from the audit path via `__main__.py`'s `_audit_context_for_results`; both are on the default `--scan --publish --issues` path. Production call sites (excluding tests): 2.
- **Gate 2a (attacker-controlled?)**: Yes. Chain: attacker publishes repo content → `shallow_clone` (`clone.py:118`) → scan session runs with `cwd=clone_dir` and `allowed_tools` defaulting to `["Agent","Glob","Read","Write"]` (`config.py:572`) and `permission_mode="acceptEdits"` (`config.py:576`) → the scan model reads attacker files and **writes** the README → `_find_results_dir` (`runner.py:714,228-244`) → `readme.read_text` (`issues_extract.py:198`). The kickoff prompt (`runner.py:170-213`) also contains no envelope, so AP-A steers the scan model directly.
- **Gate 2b (sanitization?)**: **None.** Read the full function: `content` is concatenated verbatim between plain `----- BEGIN REPORT -----` / `----- END REPORT -----` string literals (`issues_extract.py:203-205`). Those delimiters are static and publicly known, so a payload can emit the closing marker and continue with forged instructions. `_llm._send_prompt` (`_llm.py:249-283`) passes `system` and `user` straight to `ClaudeSDKClient` with no filtering. Sanitizer-sink match: no sanitizer of any kind exists on this path.
- **Gate 3 (new capability?)**: Concretely, the attacker gains: (a) **full control of every one of the 12 `Finding` fields** (`issues_extract.py:162-179`), which are then posted to GitHub under the operator's identity with the `scan` token (`issues.py:335-336`) — this is the source that makes VULN-102/104 exploitable; (b) **finding suppression** — returning `{"findings": []}` makes the run take the clean-scan path (`issues.py:891-907`) and post a "no findings detected" receipt for a repo that has findings; (c) **poisoned `vulnfix_key`** — the key is `sha256(location|cwe|root_cause)[:16]` (`issues_extract.py:115-121`) over model-supplied values, so the attacker chooses the cross-scan idempotency key that `issues_dedup._key_pass` (`issues_dedup.py:103-115`) will match on future runs. The baseline (`_common.md`) is "can publish repository content the operator scans" — none of (a)/(b)/(c) is in that baseline. Note `_llm._send_prompt` sets `tools=[]`/`allowed_tools=[]` (`_llm.py:271-273`), so the extractor model itself cannot execute or read anything — impact is bounded to the returned JSON, which is exactly what makes (a)-(c) the outcome.
- **Entry Point**: EP-1 `agent --mode=scan <repo-url>` → issues stage (`__main__.py:1003+` → `issues.post_issues`).
- **Data Flow**: attacker repo content → `clone.shallow_clone:118` → scan session `runner.py:703-714` (`cwd=clone_dir`, `Write` enabled) → model-written `README.md` → `runner._find_results_dir:228-244` → `issues.post_issues:887` → `issues_extract.extract_findings:195-206` → `_llm.call_json_with_fallback:209` → `_llm._send_prompt:283 client.query(user)`.
- **Root Cause**: The extractor's user message concatenates untrusted report text between static, guessable delimiters with no nonce envelope and no system-prompt instruction to treat the region as data — the mitigation that `issues_dedup.py` already implements for the identical trust boundary.
- **Exploitability**: Single-shot; no race, no user interaction beyond the operator choosing to scan the repo. Payload is plain text in any file the scan model reads.
- **Suggested fix**: Reuse the `issues_dedup._build_user_msg` nonce-envelope pattern and add the equivalent data-only paragraph to `_EXTRACTOR_SYSTEM`.

---

### [VULN-102] LLM-controlled `Finding.id` is rendered unsanitized into the GitHub issue body's HTML-comment markers
- **Input**: #19 — `parsed["findings"][i]["id"]` (`agent/issues_extract.py:151`), reachable by AP-A via VULN-101.
- **Class**: CWE-116 (Improper Encoding/Escaping of Output) / CWE-79 (markup injection into a third-party-rendered surface)
- **Severity**: **High**
- **Location**: `vulnhunter-agent/agent/issues_render.py:159` (`"VULN_ID": f.id`), rendered at `templates/issue_body.md:41`
- **Gate 0 (intended behavior?)**: **Not design-intent.** The file already declares this exact threat and mitigates it for its peers — `_sanitize_for_issue_body`'s docstring (`issues_render.py:104-114`) states "The Finding fields originate from an attacker-influenceable scan README and are posted under the operator's identity" (CWE-79). `f.id` is grouped under the comment "Agent-derived / machine-parseable fields — NOT sanitized" (`issues_render.py:153-154`), but `f.id` is **not** agent-derived: `issues_extract.py:151` sets it to `str(raw.get("id", "")).strip()` straight from the model's JSON, with no format validation anywhere. The exemption rests on a false premise; this is a mis-scoped sanitizer, not a design decision.
- **Gate 1 (reachable?)**: Reachable. `render_body` is called at `issues.py:958-962` inside `post_issues`' per-finding loop, on the default `--issues` path. Production call sites (excluding tests): 1, unconditional.
- **Gate 2a (attacker-controlled?)**: Yes — traced to origin: attacker repo content → scan model (VULN-101 chain) → extractor LLM JSON → `_coerce_finding:151,163` → `Finding.id`. The only filter is `issues_extract.py:285` ("skip if falsy"), a presence check, not a format check. `_canonical_vuln_id` normalization (`issues_extract.py:124-131`) is applied to a *separate* local variable used for PoC-file lookup and never written back to `Finding.id`.
- **Gate 2b (sanitization?)**: **None on this field.** Read `_sanitize_for_issue_body` (`issues_render.py:104-118`) in full: it applies `html.escape(value, quote=False)` then backslash-escapes `\`, `` ` ``, `[`, `]`. It is applied to exactly 11 fields (`issues_render.py:136-152`) and **not** to `VULN_ID` / `RESULTS_DIR_NAME` / `SCAN_DATE` / `REPORT_URL`. Of those, `SCAN_DATE` is regex-constrained (`_SCAN_DATE_RE`, `issues_extract.py:66,108-112`) and `IDEMPOTENCY_KEY` is a SHA-256 hex prefix — both genuinely safe. `VULN_ID` has no constraint at all. Sink context: the value lands *inside* an HTML comment, `<!-- vulnhunt-finding-id: {VULN_ID} -->`; a payload containing `-->` terminates the comment and everything after it renders as GitHub-Flavored Markdown.
- **Gate 3 (new capability?)**: Two concrete outcomes beyond the AP-A baseline. (1) **Dedup poisoning / finding suppression**: the escaped region can contain a forged `<!-- vulnfix-key: <16 hex> -->` marker. `issues_dedup._KEY_RE` (`issues_dedup.py:40`) and `_key_pass` (`issues_dedup.py:103-115`) scan the *whole* body of every open issue for that pattern, so a single poisoned issue causes all future scans to classify the matching real finding as a duplicate and never file it (`issues.py:944-952`). The key is deterministic — `sha256("location|cwe|root_cause")[:16]` — so an attacker who knows a real vulnerability in the repo can pre-compute and pre-suppress it. (2) **Content injection under the operator's GitHub identity**: arbitrary markdown (links, images, `@`-mentions, task lists) in an issue authored by the operator's `scan` token. Neither is in the `_common.md` baseline ("can publish repository content the operator chooses to scan"); notably the baseline explicitly excludes "emit content under the operator's GitHub identity."
- **Entry Point**: EP-1 issues stage → `POST {api}/repos/{owner}/{name}/issues` (`issues.py:335-336`).
- **Data Flow**: attacker repo → extractor LLM (VULN-101) → `issues_extract._coerce_finding:151,163` (`Finding.id`) → `issues.post_issues:959` → `issues_render.render_body:159` (`"VULN_ID": f.id`, no sanitizer) → `issues_render.render_body:162-164` (`str.replace` substitution) → `templates/issue_body.md:41` → `issues._create_issue:335` POST.
- **Root Cause**: `_sanitize_for_issue_body` is applied by an allow-list of 11 field names; `VULN_ID` was exempted on the incorrect assumption that it is agent-generated, when it is verbatim LLM output with no format validation.
- **Exploitability**: Practical. A ~40-character `id` value (`VULN-001 --> <!-- vulnfix-key: dead...beef -->`) achieves suppression. No user interaction required.
- **Suggested fix**: Validate `Finding.id` against `^VULN-\d{1,4}$` at `issues_extract._coerce_finding` (reject or canonicalize otherwise) **and** sanitize it at the render site.

---

### [VULN-103] Model-chosen results-directory name is rendered unsanitized into the issue body and the report URL
- **Input**: #35 — the `*_VULNHUNT_RESULTS_*` directory name selected by `runner._find_results_dir` (`agent/runner.py:228-244`), trust **M**.
- **Class**: CWE-116 / CWE-79
- **Severity**: **Medium**
- **Location**: `vulnhunter-agent/agent/issues_render.py:160` (`"RESULTS_DIR_NAME": report.results_dir_name`) and `issues_render.py:86-89` (`_build_report_url`), rendered at `templates/issue_body.md:36,42`
- **Gate 0 (intended behavior?)**: Not design-intent — same reasoning as VULN-102; the module's own docstring (`issues_render.py:6-17`) treats these as *machine-readable markers* whose exactness matters, which is precisely what an unescaped value breaks.
- **Gate 1 (reachable?)**: Reachable. `render_body` (`issues.py:959`) and `build_report_url_for_local_scan` (`__main__.py:960-966`) are both on the default path.
- **Gate 2a (attacker-controlled?)**: Yes, indirectly but verifiably. Python pre-creates a safe name via `_compute_results_dir` (`runner.py:398-408`), **but** `run_vulnhunt` discards it: `session_result.results_dir = _find_results_dir(clone_dir)` (`runner.py:714`) re-selects the newest-by-mtime directory whose name merely *contains* `_VULNHUNT_RESULTS_` (`runner.py:237-244`). The scan model holds the `Write` tool by default (`config.py:572`) under `permission_mode="acceptEdits"` (`config.py:576`), so it can create a second, later-mtime directory with an arbitrary basename, and AP-A steers the model via VULN-101's un-enveloped kickoff prompt. That returned value becomes `results_dir` in `__main__.py` and hence `ExtractedReport.results_dir_name` (`issues_extract.py:293`). Pre-planting the directory in the repo is *not* the vector — `_check_no_prior_results` (`runner.py:411-431`) refuses to start in that case — the model-write path is.
- **Gate 2b (sanitization?)**: **None.** `RESULTS_DIR_NAME` is excluded from the `_sanitize_for_issue_body` set (`issues_render.py:153-160`). `_build_report_url` (`issues_render.py:86-89`) interpolates the same name into a URL with an f-string and **no percent-encoding**; `extract_timestamp` (`_github.py:59-62`) only *reads* a suffix, it does not constrain the name. Sanitizer-sink match: even if the HTML/markdown sanitizer were applied it would be the wrong one for the URL sink — it does not encode `/`, `?`, `&`, `=`, `#`, `%`. Note the contrast at `issues_render.py:238`, where the clean-scan path *does* percent-encode `(`/`)` in its URL slot — the findings path does not.
- **Gate 3 (new capability?)**: The attacker controls (a) markdown emitted after a `-->` breakout in the `vulnhunt-results-dir` marker, and (b) the `Full report:` URL's path/query/fragment in an issue the operator's account authors — a directory name containing `?`, `#` or `..` redirects the reader away from the intended blob path within the destination host. Same "content under the operator's identity" outcome excluded from the baseline. **Filesystem impact is nil and explicitly ruled out**: `Path.name` from `iterdir()` cannot contain `/` or be `..`, `publish.py:347` uses `git add --`, and `publish.py:331-343` builds the copy target from that single safe segment — no path traversal here.
- **Entry Point**: EP-1 issues stage.
- **Data Flow**: attacker repo → scan model (`runner.py:690` `allowed_tools` incl. `Write`) → model-created dir → `runner._find_results_dir:228-244` → `runner.run_vulnhunt:714,789` → `__main__.py:960-966` `build_report_url_for_local_scan` → `issues_render._build_report_url:86-89` **and** `issues_extract.extract_findings:293` → `issues_render.render_body:160` → `templates/issue_body.md:36,42` → `issues._create_issue:335`.
- **Root Cause**: `run_vulnhunt` replaces its own trusted, Python-computed results-directory path with an mtime-ranked filesystem lookup whose result is model-controlled, and the render/URL-build sites treat that basename as trusted.
- **Exploitability**: Requires steering the scan model into creating a second results directory — a strictly weaker step than VULN-101 itself, which is already required.
- **Suggested fix**: Have `run_vulnhunt` prefer the `_compute_results_dir` path it created and reject a discovered directory whose name doesn't match `^[A-Za-z0-9._-]+_VULNHUNT_RESULTS_[A-Za-z0-9._-]+$`; percent-encode path segments in `_build_report_url`.

---

### [VULN-104] LLM-controlled `Finding.title` / `Finding.cwe` rendered unsanitized into the GitHub issue title
- **Input**: #19 — `parsed["findings"][i]["title"]` and `["cwe"]`
- **Class**: CWE-116
- **Severity**: **Low**
- **Location**: `vulnhunter-agent/agent/issues_render.py:92-95` (`render_title`), consumed at `issues.py:958` → `issues._create_issue:333`
- **Gate 0**: Not design-intent — the body path sanitizes these two exact fields (`issues_render.py:136-137`); the title path does not, which is an inconsistency rather than a decision.
- **Gate 1 (reachable?)**: Reachable — `render_title` called at `issues.py:958`, 1 production call site, unconditional.
- **Gate 2a (attacker-controlled?)**: Yes — identical origin chain to VULN-102.
- **Gate 2b (sanitization?)**: None. `render_title` is a bare f-string; `_create_issue` places the result in the JSON `title` field (`issues.py:329-336`) with no length or character validation.
- **Gate 3 (new capability?)**: **Weak.** GitHub renders issue titles as plain text, so markup does not activate. The attacker gets attacker-chosen plain text in an operator-authored issue title (misleading/spoofed titles, unbounded length) — a real but marginal gain over VULN-102, which already yields richer content in the same issue. Recorded as a candidate for completeness; Phase 2b may reasonably resolve this to a Code Smell under Gate 3.
- **Data Flow**: extractor LLM JSON → `issues_extract._coerce_finding:163-165` → `issues.post_issues:958` → `issues_render.render_title:92-95` → `issues._create_issue:329,335` POST.
- **Root Cause**: Sanitization was applied at the body render site only; the title render site was missed.

---

## CROSS-CLASS referrals

- **CROSS-CLASS (#1, `agent/_github.py:35-56` → `repo_properties.py:129`, `publish.py:91,102`, `issues.py:241,336`, suspected NAV)** — `parse_owner_repo` takes `parts[0]`/`parts[1]` of the URL path with no charset validation, so `..` or `.` survive as REST path segments (e.g. `https://github.com/../../x` → `{api}/repos/../../properties/values`). Source is the operator's own argv (trust P), so INJ Gate 2a eliminates it here; flagged for NAV in case a non-P caller reaches `parse_owner_repo`.
- **CROSS-CLASS (#1/#6, `agent/_url.py:63-77`, suspected NAV — CWE-441 confused deputy)** — `_path_is_authorized` uses prefix semantics with a `/`-boundary check; the scan-path caller passes `allowed_path_prefixes=None` (`clone.py:64,102`), i.e. **no path restriction at all**, attaching the token on host match alone. Token-scoping policy is a NAV/authorization question, not INJ.
- **CROSS-CLASS (#19, `agent/issues.py:68-...` `_emit_finding_opened` → audit JSONL, suspected LOG — CWE-117)** — all 12 LLM-controlled `Finding` fields plus `poc_path`/`exploit_test_path` (#18) are written to the append-only findings stream with no newline/control-char neutralization; JSONL readers that split on `\n` are the concern.
- **CROSS-CLASS (#22, `agent/repo_properties.py:213-219` → findings JSONL, suspected LOG)** — GitHub-sourced `property_name`/`value` reach the audit record via `_stringify` with no escaping.
- **CROSS-CLASS (#39, `agent/__main__.py:631-649` `_format_preflight_failure`, suspected LOG — CWE-117)** — `resp.text[:500]` and five `resp.headers` values are interpolated into an error message printed to the operator's terminal; ANSI/control sequences pass through.
- **CROSS-CLASS (#12, `agent/config.py:391`, suspected NAV)** — `VULNHUNT_TLS_*` / `VULNHUNT_GITHUB_HOST` can redirect token-bearing requests to a different host and relax `resolve_verify`. Trust-boundary relocation, not injection.
- **CROSS-CLASS (#21, `agent/issues_dedup.py:316`, suspected NAV/LOG)** — a prompt-injected dedup model returning spurious `issue_numbers` suppresses genuine issue creation (`issues.py:944-952`). The nonce envelope (`issues_dedup.py:137-162`) bounds but does not eliminate semantic steering; impact is availability of security reporting, not injection.
- **CROSS-CLASS (#5, `agent/runner.py:644-651`, suspected NAV)** — `--enable-bash` returns `Bash` to the scan model's allow-list. Combined with VULN-101 this escalates AP-A prompt injection to command execution on the operator's host. Recorded as DESIGN-INTENT for INJ (documented operator opt-in) but the *combination* with an unenveloped prompt is worth a NAV/threat-model note.

## Classes with no sinks in this partition

SQL injection, OS command injection, path traversal, XXE, LDAP injection, code eval/SSTI, and file upload have **no sinks anywhere in the SG-1 file scope** (verified by the negative-sink sweep above). SSRF/URL-injection and open-redirect surfaces exist only as the operator-trust `parse_owner_repo`/`api_base` paths (referred to NAV) and the report-URL construction covered by VULN-103.
