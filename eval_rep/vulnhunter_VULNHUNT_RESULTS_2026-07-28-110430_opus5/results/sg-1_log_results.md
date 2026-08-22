# SG-1 — LOG class-group trace results

**Partition:** SG-1 (agent scan flow, EP-1 `agent --mode=scan <repo-url>`)
**Class group:** LOG — race conditions, cache isolation, credential scope, resource
exhaustion, prototype pollution, crypto, integer overflow
**Repo:** `/Users/schenksj/tmp/x/vulnhunter` @ `main` / `8c2e20a` — read-only static analysis

---

## Disposition table (all 23 assigned inputs)

| # | Input | Disposition | Note |
|---|---|---|---|
| 1 | `repo_url` (CLI positional) | **CANDIDATE** | VULN-SG1-LOG-001 — clone-dir cache key collision (`clone.py:81-86`). Also CROSS-CLASS(NAV) `clone.py:52,88`. |
| 3 | `--clone-dir` | SAFE | Operator-chosen work dir; `Path(...).expanduser().resolve()` (`clone.py:79`). Only contributes as the shared cache namespace in VULN-SG1-LOG-001. |
| 4 | `--scan-id` | SAFE | Reaches `build_settings.py:196` `resource_attributes = f"{...},scan.id={scan_id}"` — unvalidated `,`/`=` can forge OTEL resource attributes. Gate 3 eliminates: the same operator already sets `telemetry.resource_attributes` verbatim (`config.py:536`), identical outcome, no new capability. |
| 5 | `--enable-bash` | DESIGN-INTENT | Explicit opt-in, paired with `--no-read-only` and double-enforced (`__main__.py:844-859`, `runner.py:644-654`); config/TOML cannot re-add Bash. Working as designed. |
| 6 | `--issues-target-repo` | NO-MATCH | Flows to `parse_owner_repo` → GitHub API paths. CROSS-CLASS(NAV/INJ, `_github.py:35`) — already claimed as shared by SG-1/2/3. No LOG-class sink. |
| 9 | `--audit-events-path` / `--audit-findings-path` | SAFE (LOG) | Arbitrary-append path is CROSS-CLASS(NAV, `audit.py:339`). LOG angle checked and clean: `os.open(..., O_APPEND\|O_CREAT, 0o600)` + `os.chmod(path, 0o600)` + parent `0o700` (`audit.py:328-341`), `flush`+`fsync` per line — no umask race, no perms weakness. |
| 10 | `--repo-property NAME=VALUE` | NO-MATCH | `partition("=")` on first `=`, blank NAME rejected (`__main__.py:712-723`); value lands in findings JSONL only. No LOG sink. |
| 11 | `VULNHUNT_AGENT_CONFIG` | NO-MATCH | Config file path only (`config.py:344-349`); CROSS-CLASS(NAV) at most. |
| 12 | `VULNHUNT_<SECTION>_<KEY>` | DESIGN-INTENT | Documented env overlay (`config.py:358-409`). Can override `tls.ssl_cert_path`, `github.host`, `oauth.token_endpoint`, tokens. AP-C already runs the process and already controls `config.toml`, which sets the identical values — Gate 3, same outcome via existing path. **Positive finding:** `resolve_verify` (`auth.py:53-58`) can only return a CA-bundle path or `True` — there is **no** reachable `verify=False`, and `build_settings.py:135` sets `NODE_TLS_REJECT_UNAUTHORIZED=""` (not `"0"`), so Node TLS validation stays enabled. No CWE-295. |
| 13 | `ANTHROPIC_API_KEY` | SAFE | `config.py:446` → `build_settings.py:181` env dict handed to the SDK. Not logged: `runner.py:544-549` emits only an 8-char prefix + 4-char suffix at **DEBUG**, explicitly gated out of INFO. |
| 14 | TOML config file | SAFE | `tomllib.load` (`config.py:421`) — no code execution, no object construction. Operator-supplied (P). |
| 15 | `os.environ.copy()` → git subprocess | DESIGN-INTENT | `clone.py:95`, `publish.py:259`, `issues_remote_report.py:67`. `GIT_SSH_COMMAND`/`credential.helper` inheritance is explicitly deliberate (`clone.py:91-94`) and only `GIT_TERMINAL_PROMPT=0` is forced. The env-setter is AP-C, already at process privilege — Gate 3. |
| 16 | Broker token file | SAFE | `token_client.py:105-112` type/non-empty check; deliberate no-cache design re-resolves per request via `BrokerTokenAuth.auth_flow` (`:90-93`). The 50 ms retry-once on `FileNotFoundError`/`JSONDecodeError` (`:96-102`) correctly absorbs the writer's atomic-rename window — no TOCTOU. |
| 17 | Scan README (`readme.read_text()`) | **CANDIDATE** | VULN-SG1-LOG-004 (CWE-400, unbounded). Also CROSS-CLASS(INJ) — `issues_extract.py:200-206` builds the extractor prompt with **no nonce envelope**, unlike `issues_dedup.py:147-162`. |
| 18 | `poc/*`, `exploit_tests/*` filenames | NO-MATCH | `_discover_finding_files` (`issues_extract.py:134-146`) — bounded by one `iterdir()`; values become `poc_path`/`exploit_test_path` strings. Path handling is CROSS-CLASS(NAV, `audit_extract.relativize`). |
| 19 | LLM findings JSON | **CANDIDATE ×2** | VULN-SG1-LOG-002 (dedup-marker poisoning) and VULN-SG1-LOG-003 (unbounded issue creation). Also CROSS-CLASS(INJ) — see below. |
| 21 | LLM dedup `parsed["duplicates"]` | CROSS-CLASS (INJ, `issues_dedup.py:64-96,315-334`, CWE-1427) | Output is well-constrained (int-only, `isinstance(n, bool)` excluded, `n in chunk_numbers`), so the *mechanism* is bounded. The residual steering risk is semantic prompt injection through issue bodies — the module already documents it as VULN-009 residual. Sink is the LLM envelope → INJ owns it. |
| 22 | GitHub repo-properties response | SAFE | `_coerce_from_payload` (`repo_properties.py:195-220`) filters through the operator-authored `property_map` allow-list; unknown properties dropped; `_stringify` coerces. Fetch is fully fail-open-to-blank by design (`:107-192`) — no security decision depends on it. |
| 23 | `owner_dir.rglob("*VULNHUNT_RESULTS*")` → `newest` | SAFE | `issues_remote_report.py:140-152`. Selection is `max(..., key=p.name)` (lexicographic, not mtime) — weak, but the tree is the private publish destination written only by this agent's `reports` token (`publish.py:253-343`). `download_named_report` additionally refuses ambiguous matches (`:256-263`). No attacker-writable path into that store. |
| 35 | `*_VULNHUNT_RESULTS_*` dir (model-influenced) | SAFE | The real dir name is **Python-derived**, not model-chosen (`runner.py:398-408`: `{clone}_VULNHUNT_RESULTS_{tag}_{utc-ts}`). `_find_results_dir` (`:228-244`) does take max-by-mtime over *any* matching dir, so a model with `Write` could shadow it with a decoy — but the model is already the authoritative author of the real report, so Gate 3 yields no new capability. `results_dir.name` is a single path component (cannot contain `/`, cannot be `..`), so `publish.py:331-343` `rmtree`/`copytree` is not traversable. |
| 36 | git metadata of the clone | SAFE | `runner.py:296-328`. `git remote get-url origin` is agent-written (`clone.py:149` resets it to the operator's URL); a scanned repo cannot ship its own `.git/config`. Regexes `^git@([^:]+):(.+)$` and `^(https?://)[^/@]+@` are linear — no ReDoS. |
| 37 | `templates/*.md` | SAFE | Repo-shipped (P). Checked the sequential `body.replace("{KEY}", value)` loop (`issues_render.py:162-164`): `_sanitize_for_issue_body` does **not** escape `{`/`}`, so an attacker-supplied `TITLE` of `{REPORT_URL}` is substituted by a later iteration. Gate 3 eliminates — every placeholder's value is already rendered elsewhere in the same body, so no new disclosure. |
| 39 | GitHub preflight `resp.text` / `resp.headers` | SAFE (LOG) | `__main__.py:583-606,631-651`. Verified no CWE-532: `_token_fingerprint` emits only `token[:4]...token[-4:]` and never the secret. Echoing GitHub's body/headers into operator logs is CROSS-CLASS(INJ, CWE-117 log injection, Low) at `__main__.py:637-651`. |

**Absent-input analysis:** no assigned input gates an authn/authz/session/CSRF/rate-limit
block on this entry point (threat model: all such fields are `NONE` — local CLI). The
nearest analogues are checked and fail *closed*: missing token → `PreflightError`
(`__main__.py:563-568`), missing `scan_token` → `IssuesFetchError` / `IssuesStageError`
(`issues_fetch.py:68-71`, `issues.py:290-293`), missing `reports_token` → `PublishError`
(`publish.py:72-75`, `:207-211`), `broker_token_dir` absent → falls through to explicit
config fields rather than to an empty credential (`token_client.py:57-64`). No
Conditional Validation Bypass found. One near-miss worth recording rather than
reporting: omitting `--re-clone` is what activates VULN-SG1-LOG-001's stale-cache
reuse — the flag's *absence* is the exploit precondition, and that is folded into
that finding rather than filed separately.

---

## Candidates

### [VULN-SG1-LOG-001] Clone directory cache key drops the repo owner, and a colliding clone is reused without verifying its origin

- **Input**: #1 — `repo_url = args.targets[0]` (`__main__.py:797,862`)
- **Class**: CWE-706 (Incorrect Name Resolution) / cache-key-completeness failure — LOG "Cache/State Isolation Failures"
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/clone.py:44-53` (key derivation), `clone.py:81-86` (reuse)
- **Gate 0 (intended behavior?)**: Clone *reuse* is intentional ("Reusing existing clone", `clone.py:85`). Reuse across **different repositories** is not — the cache key is meant to identify a repo and silently does not. Gate 0 does not exempt an isolation key that fails to isolate.
- **Gate 1 (reachable?)**: 4 production call sites — `__main__.py:902`, `clone.py:211` (`clone_at_commit`), `verify_resolve.py:148`, `verify_resolve.py:188`. Not dead code.
- **Gate 2a (attacker-controlled?)**: The colliding *name* is attacker-chosen. `_derive_repo_name` (`clone.py:44-53`) takes only the **last** path segment and then maps every char outside `[A-Za-z0-9._-]` to `_`. AP-A names their repository `attacker/webapp`; it collides with `acme/webapp` in `clone_base_dir` (default `./clones`, `config.py:548` — persistent across runs). The `re.sub` widens this further: `repo;x`, `repo x`, and `repo-x`… all normalize toward the same key.
- **Gate 2b (sanitization?)**: None. `clone.py:83-86` tests only `target.exists()`. The origin remote of the existing clone is never compared against `repo_url`. `_git_repo_url` (`runner.py:296-300`) does read the real origin afterwards — but only to populate the prompt and the audit `repo_slug`, never to reject the mismatch.
- **Gate 3 (new capability?)**: Yes. The scan report, the publish path, and the posted GitHub issues are all keyed off the **CLI-supplied** `repo_url` (`publish.py:242`, `__main__.py:1052`), while the scanned bytes came from the *other* repo. Concretely: scanning `acme/webapp` first, then `attacker/webapp`, causes the second run to analyse acme's (possibly private) working tree and publish/file the resulting findings under the attacker's repo identity. The baseline for AP-A is "can publish repository content the operator scans" — it does not include reading a different repo's source.
- **Entry Point**: EP-1, `agent --mode=scan <repo-url>`
- **Data Flow**: `__main__.py:797` `repo_url` → `__main__.py:902` `shallow_clone(repo_url, clone_base)` → `clone.py:81` `target = base / _derive_repo_name(repo_url)` → `clone.py:44-53` owner discarded, charset-folded → `clone.py:83-86` pre-existing `target` returned unvalidated → `runner.py:694` `cwd=str(clone_dir)` for the SDK session → `publish.py:242,327-343` / `issues.py:932` filed under the CLI URL's owner/repo.
- **Root Cause**: The clone cache key is `basename(url)` after lossy character folding, so it does not include the owner (or host) that determines which repository the content belongs to; the reuse branch then trusts the key alone.
- **Exploitability**: Requires a persistent shared `clone_base_dir` and two scans without `--re-clone` — realistic for a CI/service deployment that scans submitted repos. Partially mitigated by accident: `_check_no_prior_results` (`runner.py:411-431`) aborts if the reused clone still holds a `*_VULNHUNT_RESULTS_*` dir, so the attack lands only when the pipeline moves/cleans results dirs after publishing (which `publish.py` copies out, making cleanup the natural operator behaviour). Where the guard does fire, the same collision is a clean denial-of-scan.
- **Also CROSS-CLASS (input #1, `clone.py:52` → `clone.py:88`, suspected class: NAV)**: `_derive_repo_name`'s allow-list permits `.` and `-`, so a URL ending in `/..` yields `last == ".."`, making `target = base/".."` and `shutil.rmtree(target)` (reached under `--re-clone`) operate on the parent of the clone base. Path normalization, not cache semantics — NAV's call.

### [VULN-SG1-LOG-002] Dedup suppression state is read from unauthenticated issue-body markers, and the agent's own unsanitized `VULN_ID` can plant them

- **Input**: #19 — `parsed["findings"][i]["id"]` (`issues_extract.py:273-288`), consumed against #21's dedup pool
- **Class**: CWE-345 (Insufficient Verification of Data Authenticity) — security control (finding reporting) bypassed via poisoned state
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/issues_dedup.py:99-115`; plant site `vulnhunter-agent/agent/issues_render.py:153-160` + `agent/templates/issue_body.md` (last 3 lines)
- **Gate 0 (intended behavior?)**: Idempotent dedup is intended. Accepting the marker from *any* issue body, with no author or provenance check, is not — and Gate 0 explicitly does not cover a security check that can be conditionally skipped by attacker-supplied data.
- **Gate 1 (reachable?)**: `_key_pass` ← `dedup` (`issues_dedup.py:356`) ← `post_issues` (`issues.py:920`) ← `__main__.py:1056`. `render_body` ← `issues.py:961`. Both production.
- **Gate 2a (attacker-controlled?)**: Two independent writers into the dedup pool.
  (a) `fetch_open_issues_with_label` (`issues_fetch.py:55-129`) returns **every** open issue carrying `dedup_label` (default `"vulnhunter"`, `config.py:667`) with **no author filter** — anyone who can get that label onto an issue, or who can edit the body of an already-labelled one, writes into the suppression set.
  (b) No GitHub permissions needed at all: `render_body` sanitizes 11 `Finding` fields but leaves `VULN_ID` and `RESULTS_DIR_NAME` raw (`issues_render.py:153-160`, comment: *"Agent-derived … NOT sanitized so the footer markers stay exact"*). `VULN_ID` is `f.id`, straight from the extractor model's JSON (`issues_extract.py:163`, `_coerce_finding`), which AP-A steers via the un-enveloped README prompt at `issues_extract.py:200-206`. An `id` of `VULN-001 --><!-- vulnfix-key: <hash> -->` is written verbatim into the footer of an issue the agent itself posts and labels.
- **Gate 2b (sanitization?)**: None on the read side — `_extract_keys` is a bare `re.findall` over `issue.body` (`issues_dedup.py:40,99-100`) with no cap on markers per issue, no signature, no author check, no cross-reference to the agent's own prior output. None on the write side either, for these two fields specifically.
- **Gate 3 (new capability?)**: Yes — silent suppression of confirmed security findings. `issues.py:942-958` skips any finding whose id is in `duplicate_map`; the run still exits 0 and the manifest still records success. Neither AP-A's baseline ("publish repo content the operator scans") nor AP-B's ("post an issue comment") includes deciding which of the operator's vulnerabilities get filed. Note `_compute_vulnfix_key` is `sha256(f"{location}|{cwe}|{root_cause}")[:16]` (`issues_extract.py:115-121`) — deterministic from three fields that an AP-A attacker sees on a self-run scan of their own repo, so the target hash is derivable, not guessed.
- **Entry Point**: EP-1, issues stage (`agent --mode=scan --issues`)
- **Data Flow**: README (`issues_extract.py:198`) → un-enveloped prompt (`:200-206`) → `parsed["findings"][i]["id"]` (`:281-288`) → `Finding.id` (`:163`) → `render_body` `"VULN_ID"` unsanitized (`issues_render.py:159`) → `issue_body.md` `<!-- vulnhunt-finding-id: {VULN_ID} -->` → `_create_issue` (`issues.py:967`) → *next scan*: `fetch_open_issues_with_label` (`issues.py:914`) → `_extract_keys` (`issues_dedup.py:100`) → `_key_pass` (`:113`) → `duplicate_map` (`issues.py:928`) → finding skipped (`issues.py:943-958`).
- **Root Cause**: The cross-scan idempotency marker is an unauthenticated in-band comment in a world-readable, third-party-writable store, and the two fields that could forge it are the exact two the renderer deliberately exempts from sanitization.
- **Exploitability**: Path (b) is self-contained and needs only a scanned repo whose README steers the extractor; it is persistent (the poisoned issue stays open) and silent. Path (a) additionally requires triage-level label rights on the target repo. Fixing one does not fix the other, but they share the single missing control (provenance verification on `_key_pass`), so they are filed together.
- **Also CROSS-CLASS (input #19, `issues_render.py:159-160`, suspected class: INJ)**: the same two unsanitized fields are raw HTML/markdown in an issue body posted under the operator's GitHub identity — `html.escape` + `_MD_ESCAPE_CHARS` are applied to all 11 siblings and skipped here (CWE-79/CWE-116). INJ should evaluate the rendering impact independently of the dedup impact above.

### [VULN-SG1-LOG-003] Unbounded model-supplied findings list drives unbounded GitHub issue creation

- **Input**: #19 — `parsed["findings"]` (`issues_extract.py:273-288`)
- **Class**: CWE-400 (Uncontrolled Resource Consumption)
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/issues_extract.py:279-288` → `vulnhunter-agent/agent/issues.py:942-976`
- **Gate 0 (intended behavior?)**: Filing an issue per confirmed finding is the feature; filing an unbounded number of them is not a designed capability, and no config knob expresses an intended ceiling.
- **Gate 1 (reachable?)**: `extract_findings` at `__main__.py:1022` and `issues.py:886`; the posting loop at `issues.py:942`. Production.
- **Gate 2a (attacker-controlled?)**: The list length is chosen by the extractor model, which AP-A steers through the un-enveloped README prompt (`issues_extract.py:200-206`). Reached through the `M` trust tier, which `_common.md` defines as attacker-controlled.
- **Gate 2b (sanitization?)**: None. The loop at `issues_extract.py:281-288` filters only per-element type (`isinstance(raw, dict)`) and truthiness of `id`; there is no length check. `IssuesConfig` has `max_open_issues` (`config.py:696-704`, default 1000) but that caps the **fetch** for dedup (`issues_fetch.py:112-117`) — nothing caps the **post**. The contrast is deliberate elsewhere: `VerifyConfig` carries five explicit CWE-400 bounds (`config.py:284-290`) and dedup truncates issue bodies to 4 000 chars plus a token budget (`issues_dedup.py:54,182-223`). This code path has neither.
- **Gate 3 (new capability?)**: Yes. Each element becomes one authenticated `POST /issues` under the operator's `scan` token against the target repo (`issues.py:967`), plus one `finding_opened` audit record and one findings-stream record (`issues.py:981-990`). The attacker gains repo-spamming and audit-stream flooding under the operator's identity — outside AP-A's baseline of "publish repository content the operator chooses to scan". Failures do not stop the loop (`issues.py:991-995`), so partial rate-limiting does not bound it either.
- **Entry Point**: EP-1, issues stage
- **Data Flow**: README (`issues_extract.py:198`) → prompt (`:200-206`) → `_llm.call_json_with_fallback` (`:209`) → `raw_findings` list, unbounded (`:273-278`) → `findings.append` per element (`:288`) → `post_issues` `for f in extracted.findings` (`issues.py:942`) → `_create_issue` (`:967`).
- **Root Cause**: No cardinality bound between an untrusted-influenced model response and a loop of authenticated state-changing remote API calls.
- **Exploitability**: Straightforward once the extractor prompt is steered; bounded in practice only by the model's max output tokens and GitHub's secondary rate limits (an infrastructure control outside this codebase, so not counted as a defense).

### [VULN-SG1-LOG-004] Scan README is read and inlined into an LLM prompt with no size bound

- **Input**: #17 — `content = readme.read_text(...)` (`issues_extract.py:198`)
- **Class**: CWE-400 (Uncontrolled Resource Consumption)
- **Severity**: Low
- **Location**: `vulnhunter-agent/agent/issues_extract.py:195-206`
- **Gate 0 (intended behavior?)**: Reading the report is the feature; reading it without a ceiling is not an expressed design choice — every sibling attacker-content path in this codebase is explicitly capped.
- **Gate 1 (reachable?)**: `extract_findings` called at `__main__.py:1022` and `issues.py:886`. Production.
- **Gate 2a (attacker-controlled?)**: Yes, at the `M` tier. The README is authored by the scan model inside a clone whose contents AP-A controls; on the `--no-scan --issues` path it is instead fetched from the publish destination (`issues_remote_report.py:140-152`) and read by the same unbounded call.
- **Gate 2b (sanitization?)**: None. `read_text(encoding="utf-8", errors="replace")` with no `st_size` pre-check, then whole-string f-string interpolation into `user_msg` (`:200-206`), then into the SDK call (`:209`) and again into the two fallback calls (`:247`, and the retry inside `call_json_with_fallback`). Compare `issues_dedup.py:54` (`_ISSUE_BODY_TRUNCATION_CHARS = 4_000`), `issues_dedup.py:165-223` (token-budget chunking), and `config.py:284-290` (`max_timeline_bytes`, `max_edit_total_bytes`, …) — the bounding pattern exists in this codebase and is simply absent here.
- **Gate 3 (new capability?)**: Bounded but real — an oversized README is held in memory in full and re-sent up to 3× across the primary/fallback/scan-model chain (`issues_extract.py:209,247` plus `_llm.call_json_with_fallback`'s second call at `_llm.py:541`), converting attacker-influenced content volume into agent memory and metered inference spend. Classified Low: the practical ceiling is the scan model's output budget, and I could not demonstrate an outcome beyond resource/cost consumption.
- **Entry Point**: EP-1, issues stage
- **Data Flow**: `issues_extract.py:195` `readme` → `:198` `read_text()` → `:200-206` `user_msg` → `:209` `_llm.call_json_with_fallback` → `_llm.py:541` fallback call → `issues_extract.py:247` scan-model fallback call.
- **Root Cause**: Missing size cap on a file read that feeds a metered, retried network call.
- **Exploitability**: Low — requires steering the scan model into emitting a very large README, and the impact is cost/memory rather than a control bypass.
- **Also CROSS-CLASS (input #17, `issues_extract.py:200-206`, suspected class: INJ)**: the extractor prompt has **no nonce envelope**, unlike `issues_dedup.py:147-162` which wraps the same class of untrusted text in `<untrusted-data nonce="...">`. This is the injection primitive that VULN-SG1-LOG-002 and -003 both depend on; INJ owns CWE-1427 here.

---

## Cross-class referrals (summary)

| Input | Sink | Suspected class |
|---|---|---|
| #1 | `clone.py:52` `_derive_repo_name` → `clone.py:88` `shutil.rmtree` | NAV (CWE-22, `..` survives the charset filter) |
| #6, #22 | `_github.py:35` `parse_owner_repo` → API + filesystem paths | NAV / INJ (flagged shared in `_common.md`) |
| #9 | `audit.py:339` `os.open(path, O_APPEND\|O_CREAT)` | NAV (operator-controlled arbitrary append path) |
| #17 | `issues_extract.py:200-206` prompt, no nonce envelope | INJ (CWE-1427) |
| #18 | `audit_extract.relativize(finding.poc_path, results_dir)` | NAV |
| #19 | `issues_render.py:159-160` unsanitized `VULN_ID` / `RESULTS_DIR_NAME` in issue body | INJ (CWE-79 / CWE-116) |
| #21 | `issues_dedup.py:64-96` envelope, semantic steering | INJ (CWE-1427, overlaps documented VULN-009) |
| #39 | `__main__.py:637-651` GitHub body/headers into operator logs | INJ (CWE-117, Low) |

## Negative results worth recording

- **No crypto weakness in scope.** `hashlib.sha256` only (`issues_extract.py:121`); `secrets.token_hex` / `secrets.token_bytes` for the dedup nonce and ULID randomness (`issues_dedup.py:147`, `audit.py:80`). No MD5/SHA1-for-security, no `random` module, no hardcoded key. The 64-bit `vulnfix_key` truncation is a dedup marker whose real weakness is authenticity (VULN-SG1-LOG-002), not collision resistance.
- **No TLS weakness.** `resolve_verify` cannot return `False` (`auth.py:53-58`); `NODE_TLS_REJECT_UNAUTHORIZED=""` ≠ `"0"` (`build_settings.py:135`). No `verify=False` anywhere in the partition.
- **No ReDoS.** Audited every regex in scope — `_url.py:16-25`, `_github.py:17`, `runner.py:99,319,324`, `issues_dedup.py:40`, `issues_render.py:57,174`, `issues_extract.py:66,69`, `_llm.py:218`. All linear or anchored; no nested quantifiers, no overlapping alternation. `_llm.py:218`'s lazy `(.*?)` between literal fences anchors on a bounded number of ```` ``` ```` occurrences, so it is O(k·n), not quadratic.
- **No prototype pollution** — pure Python partition, no recursive merge/assign primitive present.
- **No integer overflow** — Python ints are arbitrary-precision; the only user-influenced arithmetic (`issues_dedup.py:165-223` token budgeting, `issues.py:496` duration) has no allocation-size or index consequence.
- **No race condition confirmed.** `runner.py:611-618` is a check-then-act (`_check_no_prior_results` → `mkdir(exist_ok=False)`), but `exist_ok=False` makes the act itself atomic and fail-closed, and the comment at `:614-617` shows the collision case is intended to raise. `issues.py:266-277` handles the concurrent label-create 422 with a re-GET. The agent is a single-process, single-event-loop CLI with no concurrent request surface.
