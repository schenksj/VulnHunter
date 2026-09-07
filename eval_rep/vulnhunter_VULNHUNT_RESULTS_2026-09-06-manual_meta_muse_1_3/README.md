# VulnHunter Security Audit Report

**Run ID**: vulnhunter_VULNHUNT_RESULTS_2026-09-06-manual
**Repository**: https://github.com/capitalone/vulnhunter
**Audit Date**: 2026-09-06
**Branch**: eval/model-bakeoff-reports [9234a8e]
**Model**: muse-spark (read-only run; model-check override per user request)
**Findings Summary**: 0 High+, 1 High, 1 Medium, 4 Low, 0 Informational

> Read-only audit: exploit tests are static (non-executed) traces. All severities
> reflect source-verified exploitability under the CLI-operator threat model.

## Summary

| ID | Title | CWE | Severity | Exploit Test | Status |
|---|---|---|---|---|---|
| VULN-001 | Token path-prefix dot-segment bypass discloses operator bearer | CWE-441 | High | PASS (static) | Confirmed |
| VULN-002 | Narrative-steered issue reopen via INCONCLUSIVE verdict | CWE-639 | Low | PASS (static) | Confirmed |
| VULN-003 | Git option injection via benchmark ground-truth JSON | CWE-88 | Low | PASS (static) | Confirmed |
| VULN-004 | Unneutralized report embed steers issue extractor | CWE-1427 (prompt injection) | Medium | PASS (static) | Confirmed |
| VULN-005 | Git metadata interpolated as trusted prompt literals | CWE-1427 (prompt injection) | Low | PASS (static) | Confirmed |
| VULN-006 | LLM-verbatim hints rendered in trusted R6 annotation region | CWE-1427 (prompt injection) | Low | PASS (static) | Confirmed |

## Findings

### [VULN-001] Token path-prefix dot-segment bypass discloses operator bearer

| Field | Value |
|---|---|
| **Title** | Token path-prefix dot-segment bypass discloses operator bearer |
| **Input** | #16 repo_hint strings (via #13 issue comments → #20 LLM extraction); #20 LLM JSON outputs |
| **CWE** | CWE-441: Intended Behavior in a Vulnerable Context (confused deputy — credential scope) |
| **Severity** | High |
| **Location** | `vulnhunter-agent/agent/_url.py:63-77` (`_path_is_authorized`; normalization gap at `_url.py:51-60`) |
| **Entry Point** | `--mode=verify` pre-flight (`verify.py:842-918`) |
| **Data Flow** | issue comment → `extract_cross_repo_references` → `resolve_repo_hint` (`verify_resolve.py:63-100`) → `clone_additional_repo` → `shallow_clone` → `inject_token` → `_path_is_authorized` (`_url.py:63-77`) → token-bearing git clone (`clone.py:118-123`) |
| **PoC** | [PoC](poc/VULN-001_token_path_prefix_bypass.md) |
| **Exploit Test** | [Test](exploit_tests/test_vuln_001_path_prefix_bypass.py) — PASS (static): `victim/../evil` passes startswith check, token URL carries the escape |
| **Fix** | Normalize dot-segments before authorization: canonicalize `..` (posix-style normalization + reject residual dot-segments/absolute escapes) in `_normalize_repo_path` before the startswith check (`vulnhunter-agent/agent/_url.py:51-77`). Single choke point all restricted-prefix call sites share. |
| **Root Cause** | Dot-segment path-prefix bypass in token scoping |
| **Status** | Confirmed |

Preconditions: operator-configured `repo_aliases`/`token_path_prefixes` plus an
allow-listed attacker-observable host. Percent-encoding and case variants fail
closed (source-verified). Success discloses the operator bearer token.

### [VULN-002] Narrative-steered issue reopen via INCONCLUSIVE verdict

| Field | Value |
|---|---|
| **Title** | Narrative-steered issue reopen via INCONCLUSIVE verdict |
| **Input** | #13 GitHub issue comments (untrusted commenter) |
| **CWE** | CWE-639: Authorization Bypass Through User-Controlled Key |
| **Severity** | Low |
| **Location** | `vulnhunter-agent/agent/verify_post.py:190-199` (`reopen_issue` PATCH, driven by `verify.py:1087-1166` disposition fan-out) |
| **Entry Point** | `--mode=verify <issue-url>...` full pipeline |
| **Data Flow** | `list_comments` (`_github_verify.py:268-330`) → `build_narrative`/`render_comments_file` (`verify_extract.py:194-326`) → skill verdict → `post_disposition` (`verify_post.py:107-221`) → `reopen_issue` PATCH (`_github_verify.py:568-585`) |
| **PoC** | [PoC](poc/VULN-002_narrative_steered_reopen.md) |
| **Exploit Test** | [Test](exploit_tests/test_vuln_002_narrative_reopen.py) — PASS (static, reduced scope): ambiguous narrative yields INCONCLUSIVE → reopen; bare evidence-free flip blocked by skill R0/R4/R5/R7 |
| **Fix** | Constrain the reopen enum so INCONCLUSIVE alone cannot reopen: require NOT_FIXED/PARTIAL with code evidence, or explicit operator confirmation for INCONCLUSIVE-driven reopens (`verify_post.py:37-41,190-199`). |
| **Root Cause** | Narrative-steered reopen via INCONCLUSIVE |
| **Status** | Confirmed |

Downgraded Medium→Low in Phase 2b: skill rules R0/R4/R5/R7 block evidence-free
flips, so the residual channel is ambiguity-induced INCONCLUSIVE → reopen churn only.

### [VULN-003] Git option injection via benchmark ground-truth JSON

| Field | Value |
|---|---|
| **Title** | Git option injection via benchmark ground-truth JSON |
| **Input** | #10 benchmark ground-truth JSON (`benchmark/run.py:56-59` `json.load`, `source_code` fields) |
| **CWE** | CWE-88: Argument Injection |
| **Severity** | Low |
| **Location** | `harness/local_harness/clone.py:70,75,96,104` (`remote add` / `fetch` / `clone` / `checkout`; one finding covering 4 git-arg sinks on the same tainted path) |
| **Entry Point** | `python -m local_harness.benchmark.run` (phase_clone) |
| **Data Flow** | ground-truth JSON → `load_all_benchmarks` (`benchmark/run.py:58-59`) → `finding["source_code"]` → `parse_source_url` (`clone.py:10-20`, split-only) → `phase_clone` (`benchmark/run.py:124`) → `clone_at_commit(repo_url, commit_hash, ...)` → git argv without `--` separator |
| **PoC** | [PoC](poc/VULN-003_git_option_injection.md) |
| **Exploit Test** | [Test](exploit_tests/test_vuln_003_git_option_injection.py) — PASS (static): `--upload-pack=` reaches git argv unguarded |
| **Fix** | Reject option-like values and insert `--` before positional args at every git argv construction on the benchmark path; validate `repo_url`/`commit_hash` shape at ingest (`clone.py:10-20,75,96,104`; `benchmark/run.py:61,124-126`). Mirror the agent-side pattern (`vulnhunter-agent/agent/clone.py:109,119,249,256`). |
| **Root Cause** | Git argv option injection (CWE-88) |
| **Status** | Confirmed |

Attacker = benchmark-JSON supplier. If the invoking operator authors their own
JSON, Gate 2a fails and this is Code Quality. Same-family 5th sink
(`shallow_clone`, `clone.py:136-137`) ELIMINATED at Gate 2b — sole production
caller validates via `_repo_parts_from_url` (see `phase3_007_addendum.md`).

### [VULN-004] Unneutralized report embed steers issue extractor

| Field | Value |
|---|---|
| **Title** | Unneutralized report embed steers issue extractor |
| **Input** | #17 published report contents; #18 scan README findings text (scan-model output over the cloned tree) |
| **CWE** | CWE-1427: Prompt Injection (LLM prompt construction with untrusted content) |
| **Severity** | Medium |
| **Location** | `vulnhunter-agent/agent/issues_extract.py:200-206` (user_msg report embed → `_llm.call_json_with_fallback` `:209-219`) |
| **Entry Point** | Issues stage of `--mode=scan` pipeline |
| **Data Flow** | cloned tree content → scan-model report prose → `issues_extract.py:198-206` embed → Haiku/Sonnet extraction prompt → GitHub issues posted under operator identity + findings/audit stream |
| **PoC** | [PoC](poc/VULN-004_report_embed_extraction.md) |
| **Exploit Test** | [Test](exploit_tests/test_vuln_004_report_embed.py) — PASS (static): nested markers uninterpolated, no nonce |
| **Fix** | Port the dedup-path envelope: random per-run nonce delimiters + explicit data-only instruction in `_EXTRACTOR_SYSTEM` + nested-marker neutralization + output allow-list (`issues_extract.py:72-105,200-206`; pattern at `issues_dedup.py:137-162`). |
| **Root Cause** | Unneutralized report embed in extractor prompt |
| **Status** | Confirmed |

Impact bounded to output steering (tool-less `_llm` sessions, `_llm.py:270-280`):
forged/suppressed operator-attributed issues + audit stream, no exec.

### [VULN-005] Git metadata interpolated as trusted prompt literals

| Field | Value |
|---|---|
| **Title** | Git metadata interpolated as trusted prompt literals |
| **Input** | #22 git remote metadata (branch names attacker-chosen on hostile repos) |
| **CWE** | CWE-1427: Prompt Injection (metadata elevated to instruction) |
| **Severity** | Low |
| **Location** | `vulnhunter-agent/agent/runner.py:205-212` (sink; sources `:288-328`) |
| **Entry Point** | Every `run_vulnhunt` call (`runner.py:656-665`) |
| **Data Flow** | hostile checkout branch/origin → `_git_branch_label`/`_normalize_repo_url` (`runner.py:288-328`, strips auth/`.git` only) → scan kickoff prompt with "use these literal values — do NOT run shell commands to recompute them" (`runner.py:205-212`) |
| **PoC** | [PoC](poc/VULN-005_trusted_prompt_literals.md) |
| **Exploit Test** | [Test](exploit_tests/test_vuln_005_prompt_literals.py) — PASS (static): attacker branch text lands in trusted prompt slot |
| **Fix** | Label branch/URL as untrusted scan-subject metadata, quote/neutralize it, drop or scope the "do NOT recompute" instruction (`runner.py:205-212,288-328`). |
| **Root Cause** | Git metadata as trusted prompt literals |
| **Status** | Confirmed |

Requires scanning a hostile repo; scan-integrity impact only (scan model already
distrusts tree content by design).

### [VULN-006] LLM-verbatim hints rendered in trusted R6 annotation region

| Field | Value |
|---|---|
| **Title** | LLM-verbatim hints rendered in trusted R6 annotation region |
| **Input** | #20 LLM JSON outputs (LLM-verbatim copies of attacker comment text, `verify_refs.py:182-197`) |
| **CWE** | CWE-1427: Prompt Injection (trusted-region placement) |
| **Severity** | Low |
| **Location** | `vulnhunter-agent/agent/verify_extract.py:323-324` (render; producers at `verify.py:351,805,991,1006,1024`) |
| **Entry Point** | Every verify run with an unresolvable hint |
| **Data Flow** | attacker comment → extractor → verbatim `repo_hint` → `render_comments_file` trusted `<!-- /vulnhunt-fix-verify agent annotations -->` region (`verify_extract.py:305-324`) → verify skill prompt |
| **PoC** | [PoC](poc/VULN-006_trusted_region_hints.md) |
| **Exploit Test** | [Test](exploit_tests/test_vuln_006_trusted_hints.py) — PASS (static): hint rendered outside UNTRUSTED envelope |
| **Fix** | Move hints inside the UNTRUSTED envelope and run them through `_neutralize_markers`; render as data, not trusted annotations (`verify_extract.py:222,228,305-324`). |
| **Root Cause** | LLM-verbatim hints in trusted R6 region |
| **Status** | Confirmed |

No demonstrated instruction-following; placement defeats the envelope design the
skill's phase-0 marker-integrity check relies on.

## Resolved input inventory

| # | Source | Disposition |
|---|---|---|
| 1 | CLI positional (repo URL) | DESIGN-INTENT |
| 2 | CLI positional (issue URLs) | DESIGN-INTENT / SAFE |
| 3 | CLI flags (scan toggles) | DESIGN-INTENT / SAFE |
| 4 | CLI flags (verify) | SAFE |
| 5 | CLI flags (audit/repo-props) | DESIGN-INTENT / NO-MATCH |
| 6 | Env var config overlay | DESIGN-INTENT / SAFE |
| 7 | TOML config file | DESIGN-INTENT / SAFE |
| 8 | Harness CLI args | DESIGN-INTENT |
| 9 | Batch repo-list file | SAFE (INJ: validated + list-form argv) |
| 10 | Benchmark ground-truth JSON | CANDIDATE → VULN-003 |
| 11 | Scan JSONL log tail | NO-MATCH |
| 12 | GitHub issue body (markers) | SAFE (charset + traversal rejection + containment) |
| 13 | GitHub issue comments | CANDIDATE → VULN-002 |
| 14 | GitHub userContentEdits diffs | SAFE (capped, linear regexes) |
| 15 | GitHub issue events | NO-MATCH |
| 16 | Verify `repo_hint` strings | CANDIDATE → VULN-001 |
| 17 | Published report contents | CANDIDATE → VULN-004 |
| 18 | Scan README findings text | CANDIDATE → VULN-004 |
| 19 | Dedup-pool issue bodies | SAFE (nonce envelope + allow-list) |
| 20 | LLM JSON outputs | CANDIDATE → VULN-001 / VULN-006 |
| 21 | GitHub repo-properties values | NO-MATCH (confirmed) |
| 22 | Git remote metadata | CANDIDATE → VULN-005 |
| 23 | Broker token files | SAFE (privileged origin) |
| 24 | OAuth token endpoint response | SAFE (internal IdP) |
| 25 | Cloned target-repo tree | NO-MATCH in file scope (consumed by scan-model session) |
| 26 | Additional-repo checkouts | SAFE (token path-prefix scoping contains confused deputy) |
| 27 | `/installation/repositories` preflight | NO-MATCH (no-input endpoint) |
| 28 | Benchmark judge prompt files | SAFE (list-form argv) |

Completeness: 28/28 inputs dispositioned. Partitions: SG-1 (scan/issues), SG-2
(verify), SG-3 (harness batch+benchmark) fully traced × INJ/NAV/LOG; SG-4 stub
(no sinks). Sink-driven audit: 6 families, zero candidates. Cross-class
prompt-injection flags adjudicated (3 CANDIDATE, 4 SAFE, 1 NO-MATCH confirmed).

## Not Found / Excluded

Checked but clean: SQL/LDAP/XXE/SSTI/upload/redirect sinks (none exist — CLI, no
DB/HTML serving); stored XSS via issue rendering (context-matched sanitizer,
`issues_render.py:104-118`); command injection on agent-side git paths (`--` +
`_reject_option_like` + hex-SHA gate); weak crypto (SHA-256 confined to dedup
keys; `secrets.*` randomness; TLS never disableable); hardcoded live secrets
(placeholders/env/redactor patterns only); race conditions (main-thread
aggregated pools); rate-limit counters (no network auth surface); CSRF/sessions
(no browser context); IDOR beyond VULN-002 (single-principal CLI, no second
principal); mgmt/debug endpoints (none — no network server). VULN-003e
(`shallow_clone`) eliminated at Gate 2b — see `phase3_007_addendum.md`.

## Sweep verification table

| Root Cause | Grep Pattern | Total Found | Candidates | Mitigated | Dev-Only | Remaining |
|---|---|---|---|---|---|---|
| Dot-segment path-prefix bypass in token scoping | `_path_is_authorized\|allowed_path_prefixes\|inject_token` | 14 | 1 (VULN-001) | 13 | 0 | 0 |
| Narrative-steered reopen via INCONCLUSIVE | `_REOPEN_VERDICTS\|post_disposition\|verdict in ("NOT_FIXED"` | 5 | 1 (VULN-002) | 4 | 0 | 0 |
| Git argv option injection (CWE-88) | `subprocess.run\(\|_GIT_EXECUTABLE\|_reject_option_like\|_COMMIT_SHA_RE` | 19 | 4 (VULN-003a..d, one finding) + 1 eliminated (003e) | 14 | 0 | 0 |
| Unneutralized report embed in extractor prompt | `BEGIN REPORT\|_EXTRACTOR_SYSTEM\|BEGIN COMMENTS\|untrusted-data nonce` | 4 envelopes | 1 (VULN-004) | 3 | 0 | 0 |
| Git metadata as trusted prompt literals | `branch_label\|VULNHUNT_BRANCH\|literal values` | 6 refs, 1 sink | 1 (VULN-005) | 5 (plumbing) | 0 | 0 |
| LLM-verbatim hints in trusted R6 region | `ignored_hints\|render_comments_file\|R6` | 8 refs, 1 sink | 1 (VULN-006) | 7 (plumbing) | 0 | 0 |
| Hardcoded secrets | `apikey\|secret\|password\|token\|private_key\|ghp_\|sk-ant-\|AKIA` | ~30 | 0 | ~30 | 0 | 0 |
| Weak crypto | `hashlib.(md5\|sha1)\|DES\|RC4\|random.random\|verify=False\|CERT_NONE` | 0 prod hits | 0 | 0 | 0 | 0 |
| Unprotected mgmt/debug endpoints | `add_route\|Flask\|FastAPI\|listen\|bind\|0.0.0.0` | 0 | 0 | CLI-only | 0 | 0 |

Instance-count cross-check: VULN-003's 4 sink lines (a..d) share one root cause,
one data flow, one PoC/test → reported as one VULN-NNN per sink-location rule
applied at the finding level (single tainted path, single fix at the shared
helper). VULN-003e explicitly eliminated with gate reasoning in
`phase3_007_addendum.md`. All other root causes: candidates + eliminated =
total. Remaining = 0 everywhere.

## Artifacts

| File | Description |
|---|---|
| `phase1_output.md` | Recon: 28-input inventory, sinks, partitions, threat model |
| `partitions/sg-1_data.md`, `sg-2_data.md`, `sg-3_data.md` | Per-partition inputs, file scope, threat model |
| `results/` (11 files) | Per-class-group trace results + sink-driven + xclass adjudication |
| `phase2b_output.md` | Adversarial verification (6/6 CONFIRMED) |
| `phase3_output.md` | VULN-NNN assignment, static test results, fix strategies |
| `phase3_007_addendum.md` | VULN-003e Gate-2b elimination reasoning |
| `phase3d_output.md` | Sweep table + per-instance triage |
| `poc/VULN-00{1..6}_*.md` | Static PoCs (6 files) |
| `exploit_tests/test_vuln_00{1..6}_*.py` | Static exploit tests (6 files) |
| `README.md` | This report |
