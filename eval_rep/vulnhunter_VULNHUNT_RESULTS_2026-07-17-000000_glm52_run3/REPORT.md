# VulnHunter Security Audit — Full Findings Report

**Run ID**: `vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000`
**Repository**: `vulnhunter` (target = the vulnhunter tooling repo itself; a meta-audit)
**Audit Date**: 2026-07-17
**Branch**: `hunt-capability-test-disposition [c1c3608]`
**Model**: `z-ai/glm-5.2`
**Mode**: **read-only / static** — no code execution, no dependency install, no subprocess. PoCs are static data-flow traces; exploit tests are syntactically valid runnable scripts marked `NOT RUN (read-only mode)`. "PASS" in the exploit-test column means the attacker's goal was demonstrated by static trace / inline-replica logic, **not** by a live run.
**Findings Summary**: 1 High+, 0 High, 8 Medium, 4 Low, 0 Informational → **13 confirmed** (VULN-001…VULN-013)

> All findings describe the original source code as it existed at scan time. The audit did not modify any source files. Fix strategies are descriptions only.

---

## Summary Table

One row per confirmed sink location (one per exploit-test PASS). No two sink locations are collapsed under one ID.

| ID | Title | CWE | Severity | Exploit Test | Status |
|---|---|---|---|---|---|
| [VULN-001](#vuln-001) | Auto-approved scan agent over untrusted repo → prompt-injection host RCE (`--readonly` is a no-op) | CWE-94/269 | High+ | PASS | Confirmed |
| [VULN-002](#vuln-002) | Diagnostic-agent prompt injection (`Bash(find:*)` + acceptEdits over untrusted repo) | CWE-94/269 | Medium | PASS | Confirmed |
| [VULN-003](#vuln-003) | `copytree` follows attacker-planted symlink → host dir disclosure | CWE-59/403 | Medium | PASS | Confirmed |
| [VULN-004](#vuln-004) | Unhandled OSError on planted symlink aborts entire run (availability DoS) | CWE-754 | Low | PASS | Confirmed |
| [VULN-005](#vuln-005) | Unbounded clone size → disk exhaustion (harness clone path) | CWE-400 | Medium | PASS | Confirmed |
| [VULN-006](#vuln-006) | Judge prompt injection via untrusted scanner README → verdict integrity corruption | CWE-94 | Low | PASS | Confirmed |
| [VULN-007](#vuln-007) | Unbounded additional-repo clones via LLM-extracted cross-repo refs | CWE-400 | Medium | PASS | Confirmed |
| [VULN-008](#vuln-008) | Over-broad owner-level token path prefix → confused-deputy private-repo clone | CWE-441 | Medium | PASS | Confirmed |
| [VULN-009](#vuln-009) | IDOR: attacker-controlled `results_dir` marker selects report w/ service creds | CWE-639 | Medium | PASS | Confirmed |
| [VULN-010](#vuln-010) | Identity spoofing via attacker-controlled `finding_id` marker in verdict comment | CWE-290 | Medium | PASS | Confirmed |
| [VULN-011](#vuln-011) | Mass-assignment merge overwrites protected findings-record fields | CWE-915 | Low | PASS | Confirmed |
| [VULN-012](#vuln-012) | Unsanitized second-order `Finding.id` → stored markup injection in issue body | CWE-79 | Medium | PASS | Confirmed |
| [VULN-013](#vuln-013) | Unbounded clone disk exhaustion (agent verify-mode clone path) | CWE-400 | Medium | PASS | Confirmed |

**Cross-check (mandatory before writing):** 13 exploit-test PASS results → 13 rows. No sink locations collapsed. ✓

---

## Findings

### VULN-001
| Field | Value |
|---|---|
| **Title** | Auto-approved scan agent over untrusted repo → prompt-injection host RCE (`--readonly` is a no-op) |
| **Input** | #33/#34 (harness scan/batch repo lists → untrusted repo content) + `--readonly` flag (#7-equivalent); repo content is attacker-authored |
| **CWE** | CWE-94 (Code Injection / LLM prompt injection) + CWE-269 (capability not branched on access level) |
| **Severity** | High+ |
| **Location** | `harness/local_harness/scan.py:206-224` (readonly branch `:197-201`) |
| **Entry Point** | `scan_folder` ← `scan_targets:341` ← `batch/run.py:96`, `benchmark/run.py:197` |
| **Data Flow** | attacker repo content → cloned to `folder_path` → interpolated into `claude -p` prompt (`scan.py:193`) → `subprocess.Popen(["claude","-p",prompt,"--allowedTools","Read","Write","Edit","Bash","Agent","--permission-mode","acceptEdits","--add-dir",folder_path,"--add-dir",parent], cwd=folder_path)` (`:206-224`) |
| **PoC** | [poc/VULN-001_readonly_noop_prompt_injection_rce.md](poc/VULN-001_readonly_noop_prompt_injection_rce.md) |
| **Exploit Test** | [exploit_tests/test_vuln_001_readonly_noop_rce.py](exploit_tests/test_vuln_001_readonly_noop_rce.py) — PASS: readonly branch does not alter `--allowedTools` (Bash/Write/Edit/Agent) or `--permission-mode acceptEdits` |
| **Fix** | When `readonly`, strip `Bash`/`Write`/`Edit`/`Agent` from `--allowedTools`, drop `--permission-mode acceptEdits`, don't `--add-dir` the parent dir, don't interpolate `folder_path` into prompt text. Mirror `agent/__main__.py:1251-1265`. |
| **Root Cause** | Capability grant not branched on intended access level (consolidates SG-3 INJ/NAV/LOG + sink-driven S1) |
| **Status** | Confirmed |
| **Trust Model** | The `--readonly` flag is a security-critical gate that **fails open** (advisory prompt text only). The agent package enforces the invariant (`__main__.py:1251-1265` fail-closed `parser.error`, `:847-858` `RuntimeError`); the harness does not — proving the no-op is a defect, not design intent. |

### VULN-002
| Field | Value |
|---|---|
| **Title** | Diagnostic-agent prompt injection (`Bash(find:*)` + acceptEdits over untrusted repo) |
| **Input** | #33 (untrusted repo artifacts → `evidence[:500]` interpolated raw) |
| **CWE** | CWE-94 (LLM prompt injection) + CWE-269 (over-permissioning) |
| **Severity** | Medium (Potential High for `find -exec` escape — unverified from this codebase) |
| **Location** | `harness/local_harness/benchmark/analyze_misses.py:262-280` (evidence interp `:248`) |
| **Entry Point** | `invoke_diagnostic` ← `_analyze_one:418` |
| **Data Flow** | scanner artifacts over attacker repo → `evidence[:500]` → interpolated raw into `claude -p` prompt (`:248`) → `Popen(["claude","-p",prompt,"--allowedTools","Read","Bash(grep/wc/ls/find/head/tail/cat)","--permission-mode","acceptEdits","--add-dir",repo_dir,"--add-dir",results_dir])` (`:262-280`) |
| **PoC** | [poc/VULN-002_diagnostic_agent_prompt_injection.md](poc/VULN-002_diagnostic_agent_prompt_injection.md) |
| **Exploit Test** | [exploit_tests/test_vuln_002_diagnostic_agent_injection.py](exploit_tests/test_vuln_002_diagnostic_agent_injection.py) — PASS: `evidence[:500]` interpolated raw (no envelope); `acceptEdits` + `Bash(find:*)` + `--add-dir repo_dir` granted |
| **Fix** | Remove `Bash(find:*)` (or restrict to vetted non-`-exec` find), drop `acceptEdits`, don't `--add-dir` untrusted `repo_dir`, envelope-wrap `evidence[:500]` in `<untrusted-data>`. |
| **Root Cause** | Diagnostic agent prompt injection (consolidates SG-3 INJ VULN-007 / SG-3 NAV VULN-003 / SG-3 LOG VULN-SG3-05) |
| **Status** | Confirmed |

### VULN-003
| Field | Value |
|---|---|
| **Title** | `copytree` follows attacker-planted symlink → arbitrary host directory disclosure |
| **Input** | #33 (attacker commits a symlink named `*_VULNHUNT_RESULTS_*` into the scanned repo) |
| **CWE** | CWE-59 (Link Following) / CWE-403 |
| **Severity** | Medium |
| **Location** | `harness/local_harness/batch/utils.py:69-73` (`collect_results`) |
| **Entry Point** | `collect_results` ← `cmd_collect` |
| **Data Flow** | `os.listdir(entry_path)` over cloned attacker repos → `os.path.isdir(...)` (`:61`) follows symlink → `shutil.copytree(src, dst, symlinks=False)` (`:73`) follows symlinked source → copies target dir contents (e.g. `~/.ssh/id_rsa`) into `to_upload/` |
| **PoC** | [poc/VULN-003_copytree_follows_symlink_disclosure.md](poc/VULN-003_copytree_follows_symlink_disclosure.md) |
| **Exploit Test** | [exploit_tests/test_vuln_003_copytree_symlink_disclosure.py](exploit_tests/test_vuln_003_copytree_symlink_disclosure.py) — PASS: `copytree(symlinks=False)` follows symlinked source dir, copies target `id_rsa` into upload dir |
| **Fix** | `os.path.islink(full_path)` guard before `isdir`/`copytree`; or `os.path.realpath` + containment check under the clone base. |
| **Root Cause** | Link-following copytree without islink guard (consolidates SG-3 NAV/LOG + copytree halves of SG-3 INJ VULN-006 / sink-driven S3) |
| **Status** | Confirmed |

### VULN-004
| Field | Value |
|---|---|
| **Title** | Unhandled OSError on planted top-level symlink aborts entire run (availability DoS) |
| **Input** | #33 (attacker commits a top-level symlink matching `*_VULNHUNT_RESULTS_*`) |
| **CWE** | CWE-754 (Improper Check for Exceptional Conditions) |
| **Severity** | Low |
| **Location** | `harness/local_harness/scan.py:88` (`clean_incomplete_results`), `:108` (`clean_prior_results`) |
| **Entry Point** | `clean_*` ← `scan.py:300`, `batch/run.py:75`, `benchmark/run.py:179` |
| **Data Flow** | `os.listdir(clone_dir)` → entry matching `*_VULNHUNT_RESULTS_*` is a symlink → `shutil.rmtree(full_path)` (`:88`/`:108`) → on Py≥3.12 `rmtree` refuses a top-level symlink, raises `OSError` → no `try/except` → unhandled exception aborts the entire benchmark/batch run |
| **PoC** | [poc/VULN-004_unhandled_oserror_symlink_dos.md](poc/VULN-004_unhandled_oserror_symlink_dos.md) |
| **Exploit Test** | [exploit_tests/test_vuln_004_symlink_oserror_dos.py](exploit_tests/test_vuln_004_symlink_oserror_dos.py) — PASS: `rmtree` on top-level symlink raises `OSError` (Py≥3.12); no try/except; loop aborts before cleaning legit dirs |
| **Fix** | Wrap `rmtree` in `try/except OSError`; skip symlink entries via `os.path.islink`. (The arbitrary-deletion vector is already mitigated on Py≥3.12; only the availability DoS stands.) |
| **Root Cause** | Unhandled OSError on listdir-selected symlink (consolidates SG-3 LOG VULN-SG3-06 + rmtree halves of SG-3 INJ VULN-006 / sink-driven S3) |
| **Status** | Confirmed |

### VULN-005
| Field | Value |
|---|---|
| **Title** | Unbounded clone size → disk exhaustion (harness clone path) |
| **Input** | #33 (`source_code_url` → attacker-controlled repo blob size) |
| **CWE** | CWE-400 (Resource Exhaustion) |
| **Severity** | Medium |
| **Location** | `harness/local_harness/clone.py:74-76,95-97,103-105,136-137` |
| **Entry Point** | `clone_at_commit` ← `benchmark/run.py:124`; `shallow_clone` ← `batch/run.py:55` |
| **Data Flow** | attacker repo (multi-GB blobs) → `subprocess.run([git,clone/fetch,--depth,1,...], timeout=120/CLONE_TIMEOUT=300)` → wall-clock bound only, no byte/disk cap → `--depth=1` fetches all HEAD blobs → `MAX_SCAN_WORKERS=5` 5× amplification → disk exhaustion |
| **PoC** | [poc/VULN-005_unbounded_clone_disk_exhaustion.md](poc/VULN-005_unbounded_clone_disk_exhaustion.md) |
| **Exploit Test** | [exploit_tests/test_vuln_005_unbounded_clone_disk.py](exploit_tests/test_vuln_005_unbounded_clone_disk.py) — PASS: no `--filter`/`--no-checkout`/disk-quota on clone sinks; only wall-clock timeout; `MAX_SCAN_WORKERS` amplifies |
| **Fix** | Add `git clone --filter=blob:none` (partial clone) + post-fetch `du`/`shutil.disk_usage` quota; or `--no-checkout` + size check before checkout. Cap per-clone and aggregate disk. |
| **Root Cause** | Unbounded clone disk exhaustion (sweep group; sibling VULN-013 is the agent-package instance) |
| **Status** | Confirmed |

### VULN-006
| Field | Value |
|---|---|
| **Title** | Judge prompt injection via untrusted scanner README → verdict integrity corruption |
| **Input** | #33 (attacker repo content → scanner `README.md` → `results_report`) |
| **CWE** | CWE-94 (LLM prompt injection) |
| **Severity** | Low |
| **Location** | `harness/local_harness/benchmark/judge.py:92-98` (`judge_findings_batch`; interp `:74-86`) |
| **Entry Point** | `judge_findings_batch` ← `phase_judge:284` |
| **Data Flow** | attacker repo → scanner `README.md` → `results_report` interpolated verbatim into judge prompt (`:76`) before the real task instruction → judge spawned with NO `--allowedTools`/`acceptEdits` (no host capability) → injected prose steers `detected`/`confidence`/`reasoning` verdict JSON persisted to `state["judgments"]` |
| **PoC** | [poc/VULN-006_judge_prompt_injection.md](poc/VULN-006_judge_prompt_injection.md) |
| **Exploit Test** | [exploit_tests/test_vuln_006_judge_prompt_injection.py](exploit_tests/test_vuln_006_judge_prompt_injection.py) — PASS: `results_report` interpolated verbatim before real instruction; no tools/acceptEdits (bounded to verdict JSON) |
| **Fix** | Envelope-wrap `results_report` in `<untrusted-data>`; or have the judge parse a structured finding list (JSON) rather than free-text README. |
| **Root Cause** | Untrusted report interpolated into judge prompt with no isolation |
| **Status** | Confirmed |

### VULN-007
| Field | Value |
|---|---|
| **Title** | Unbounded additional-repo clones via LLM-extracted cross-repo references |
| **Input** | #31 (cross-repo references in attacker issue comments → `repo_hint` strings) |
| **CWE** | CWE-400 (Resource Exhaustion) |
| **Severity** | Medium |
| **Location** | `agent/verify.py:974-1033` (`_process_clone_request`), `agent/verify_refs.py:164` (`_coerce_sources`) |
| **Entry Point** | `_process_clone_request` ← `_preflight_clone_requests` |
| **Data Flow** | attacker issue comments → LLM `extract_cross_repo_references` (`verify_refs.py:109`) copies URLs verbatim as `repo_hint` → `_coerce_sources` appends all entries (no count cap) → `_process_clone_request` loops `clone_additional_repo` per entry → SSRF host allow-list passes for github.com → attacker creates N repos, embeds N URLs → per-clone timeout (300s) bounds time not disk; LLM token limit implicitly bounds N (~40-80), insufficient |
| **PoC** | [poc/VULN-007_unbounded_additional_repo_clones.md](poc/VULN-007_unbounded_additional_repo_clones.md) |
| **Exploit Test** | [exploit_tests/test_vuln_007_unbounded_additional_clones.py](exploit_tests/test_vuln_007_unbounded_additional_clones.py) — PASS: `_coerce_sources` appends all entries with no count cap; `_process_clone_request` clones each; `repo_hint` from attacker comments |
| **Fix** | Cap `MAX_ADDITIONAL_REPOS=5` in `_coerce_sources`/`_process_clone_request`; cap total additional-clone disk (reuse VULN-005's size guard). |
| **Root Cause** | Unbounded additional-repo clone loop (consolidates SG-2 LOG VULN-SG2-001) |
| **Status** | Confirmed |

### VULN-008
| Field | Value |
|---|---|
| **Title** | Over-broad owner-level token path prefix → confused-deputy private-repo clone |
| **Input** | #31 (attacker comments reference `https://github.com/myorg/private-repo`) |
| **CWE** | CWE-441 (Confused Deputy) |
| **Severity** | Medium |
| **Location** | `agent/verify_resolve.py:103-122` (`authorized_token_path_prefixes`), `agent/_url.py:63-77` (`_path_is_authorized`) |
| **Entry Point** | `authorized_token_path_prefixes` → `inject_token` (via `clone_additional_repo` → `shallow_clone`) |
| **Data Flow** | operator alias URLs → `authorized_token_path_prefixes` extracts OWNER segment only (`path.split("/")[0]`, `:119`) → prefix `myorg` → `_path_is_authorized` (`_url.py:75`) `candidate.startswith(prefix+"/")` authorizes `myorg/ANY_REPO` → attacker comments `myorg/private-repo` → passes SSRF host check (github.com) → scan token attaches for `myorg/private-repo` → agent clones a private repo the attacker cannot access (indirect disclosure via LLM narrative) |
| **PoC** | [poc/VULN-008_overbroad_token_prefix_confused_deputy.md](poc/VULN-008_overbroad_token_prefix_confused_deputy.md) |
| **Exploit Test** | [exploit_tests/test_vuln_008_overbroad_token_prefix.py](exploit_tests/test_vuln_008_overbroad_token_prefix.py) — PASS: owner-only prefix; `_path_is_authorized("myorg/private-repo", ["myorg"])` returns True |
| **Fix** | Derive repo-level prefixes (`owner/repo`) from aliases, not owner-only; or require explicit `config.verify.token_path_prefixes` for additional-repo token attachment. |
| **Root Cause** | Overbroad alias-derived token-path prefix (consolidates SG-2 NAV VULN-SG2-03) |
| **Status** | Confirmed |

### VULN-009
| Field | Value |
|---|---|
| **Title** | IDOR: attacker-controlled `results_dir` marker selects published report with service credentials |
| **Input** | #30 (`vulnhunt-results-dir` issue-body marker, attacker-controllable) |
| **CWE** | CWE-639 (Authorization via User-Controlled Key) |
| **Severity** | Medium (down from High — precondition + advisory verdict) |
| **Location** | `agent/verify_resolve.py:218-232` (`stage_report`), `agent/verify.py:323-328` |
| **Entry Point** | `stage_report` ← `verify.py:323` |
| **Data Flow** | attacker issue body → `vulnhunt-results-dir` marker (regex `[A-Za-z0-9._-]+_VULNHUNT_RESULTS_…`, `..`/`/`/`\` forbidden — format-only) → `results_dir_name` → `download_named_report(source_repo_url, results_dir_name, ..., reports_token)` → service credential downloads whichever victim's published report the attacker names; no ownership/authenticity binding |
| **PoC** | [poc/VULN-009_idor_results_dir_marker.md](poc/VULN-009_idor_results_dir_marker.md) |
| **Exploit Test** | [exploit_tests/test_vuln_009_idor_results_dir_marker.py](exploit_tests/test_vuln_009_idor_results_dir_marker.py) — PASS: marker regex matches attacker-chosen victim report name; `stage_report` downloads via `reports_token` with no authenticity binding |
| **Fix** | Bind the `results_dir_name` marker to the finding under review — cross-check against the operator's scan manifest before `download_named_report`; reject markers not in the manifest. |
| **Root Cause** | User-controlled key selects resource with service creds (consolidates SG-2 NAV VULN-SG2-02) |
| **Status** | Confirmed |
| **Trust Model** | CLI tool, no crypto origin auth (✗); no verified UID bound to the operation (✗). The "accepted risk" code comment at `verify_resolve.py:218-232` is prose delegating to an external wrapper that may not exist — per Phase 2b §7 comment-skepticism, prose does not mitigate. Reduced from High for the precondition (operator must choose to verify the attacker's issue) and the verdict being explicitly advisory. |

### VULN-010
| Field | Value |
|---|---|
| **Title** | Identity spoofing via attacker-controlled `finding_id` marker in verdict comment |
| **Input** | #29 (`vulnhunt-finding-id` issue-body marker, attacker-controllable) |
| **CWE** | CWE-290 (Authentication Bypass by Spoofing / Identity Spoofing) |
| **Severity** | Medium |
| **Location** | `agent/verify_post.py:150-157` (`post_disposition`→`_render_verdict_comment`→`post_comment`); marker `agent/verify_extract.py:80-82` |
| **Entry Point** | `post_disposition` ← `verify.py:1144` |
| **Data Flow** | attacker issue body → `vulnhunt-finding-id` marker (regex `VULN-\d{3}` — format-only) → `finding_id` → `post_disposition` → `_render_verdict_comment(finding_id=…)` → `post_comment` posts a verdict under the agent's trusted GitHub identity attributing the verification to the attacker-chosen VULN-NNN. Combined with VULN-009, attacker can produce a misleading FIXED verdict for an unfixed finding. |
| **PoC** | [poc/VULN-010_identity_spoofing_finding_id_marker.md](poc/VULN-010_identity_spoofing_finding_id_marker.md) |
| **Exploit Test** | [exploit_tests/test_vuln_010_identity_spoofing_finding_id.py](exploit_tests/test_vuln_010_identity_spoofing_finding_id.py) — PASS: `VULN-\d{3}` regex matches attacker-chosen `VULN-042`; verdict comment posted under agent identity with that ID |
| **Fix** | Bind `finding_id` to the actual finding under review before posting the verdict; reject mismatches. |
| **Root Cause** | Marker format-validated but not authenticity-bound (consolidates SG-2 NAV VULN-SG2-01). Distinct from VULN-009 (different exploited parameter + impact; anti-merge → separate finding). |
| **Status** | Confirmed |

### VULN-011
| Field | Value |
|---|---|
| **Title** | Mass-assignment merge overwrites protected findings-record fields |
| **Input** | #17 (GitHub API repo custom-property values — external/attacker-shapeable) |
| **CWE** | CWE-915 (Improperly Controlled Modification of Dynamically Determined Object Attributes) |
| **Severity** | Low |
| **Location** | `agent/audit.py:792-794` (`build_finding_event`) |
| **Entry Point** | `build_finding_event` ← `audit_extract.py:113`, `issues.py:103` |
| **Data Flow** | GitHub API repo custom properties (#17) → `repo_properties` → `build_finding_event` sets protected fields (`:763-791`) THEN `for key,value in (repo_properties or {}).items(): if value: record[key]=value` (`:792-794`) with NO blocklist → when operator misconfigures `github_property_map` to map a property to a protected field name (`severity`,`status`,`cwe`), attacker controls that field's value in the findings JSONL (security-signal spoofing) |
| **PoC** | [poc/VULN-011_mass_assignment_protected_fields.md](poc/VULN-011_mass_assignment_protected_fields.md) |
| **Exploit Test** | [exploit_tests/test_vuln_011_mass_assignment_protected_fields.py](exploit_tests/test_vuln_011_mass_assignment_protected_fields.py) — PASS: merge loop has no blocklist; `repo_properties={"severity":"critical"}` overwrites the protected `severity` field |
| **Fix** | Namespace `repo_properties` under `record["repo_properties"][key]` OR add a protected-field blocklist (`{id,severity,status,cwe,location,root_cause,…}`) in the merge loop. |
| **Root Cause** | Mass-assignment merge with no protected-field blocklist (consolidates SG-1 NAV VULN-001) |
| **Status** | Confirmed |

### VULN-012
| Field | Value |
|---|---|
| **Title** | Unsanitized second-order `Finding.id` → stored markup injection in GitHub issue body |
| **Input** | #18 (LLM-generated findings from scanned code — second-order attacker-controlled) |
| **CWE** | CWE-79 (Stored XSS / markup injection) |
| **Severity** | Medium |
| **Location** | `agent/issues_render.py:159` (`"VULN_ID": f.id`), `agent/templates/issue_body.md:41` (`<!-- vulnhunt-finding-id: {VULN_ID} -->`) |
| **Entry Point** | `render_body` ← `post_issues` (`__main__.py:1056`) |
| **Data Flow** | scanned repo README → LLM extractor `issues_extract.extract_findings` (user message interpolates README WITHOUT the `<untrusted-data>` envelope that `issues_dedup._build_user_msg` applies at `:147`) → extractor steered to emit non-`VULN-NNN` `f.id` → `render_body` places `f.id` in the NOT-sanitized field group (`:153-160`, unlike every other attacker-influenced field which goes through `_sanitize_for_issue_body`) → `body.replace("{VULN_ID}", value)` into `<!-- … {VULN_ID} -->` → payload `--><img src=x onerror=alert(1)>` breaks out of the HTML comment (GitHub sanitizer limits script exec; markup injection stands) |
| **PoC** | [poc/VULN-012_stored_markup_injection_finding_id.md](poc/VULN-012_stored_markup_injection_finding_id.md) |
| **Exploit Test** | [exploit_tests/test_vuln_012_stored_markup_injection.py](exploit_tests/test_vuln_012_stored_markup_injection.py) — PASS: `VULN_ID` line lacks `_sanitize_for_issue_body`; payload `-->` breaks out of HTML comment, `<img onerror>` renders |
| **Fix** | Validate `f.id` against `_VULN_ID_RE` (reuse `audit.finding_id_for`/`safe_vuln`) before `{VULN_ID}`, OR apply `_sanitize_for_issue_body` to footer-marker fields; envelope-wrap the extractor's user message with `<untrusted-data>`. |
| **Root Cause** | Unsanitized `VULN_ID` + second-order extractor prompt injection (consolidates SG-1 INJ VULN-001 + cross-class #18) |
| **Status** | Confirmed |

### VULN-013
| Field | Value |
|---|---|
| **Title** | Unbounded clone disk exhaustion (agent verify-mode clone path) |
| **Input** | #31 (attacker issue-comment cross-repo reference → `clone_additional_repo` → `shallow_clone`/`clone_at_commit`) |
| **CWE** | CWE-400 (Resource Exhaustion) |
| **Severity** | Medium |
| **Location** | `vulnhunter-agent/agent/clone.py:118-123` (`shallow_clone`), `:250-265` (`clone_at_commit` fetch) |
| **Entry Point** | `extract_cross_repo_references` (`verify_refs.py:109`) → `resolve_repo_hint` (`verify_resolve.py:89-93`) → `clone_additional_repo` (`:148`) → `shallow_clone`/`clone_at_commit` |
| **Data Flow** | attacker issue comment → `repo_hint` URL copied verbatim → `resolve_repo_hint` returns it as-is when host is in `allowed_hosts` (github.com allow-listed; SSRF host guard bounds the host, NOT the repo or blob size) → `clone_additional_repo` → `subprocess.run([git,clone,--depth,1,...], timeout=timeout_seconds)` (`clone.py:118-123`/`:250-265`) with no `--filter`, no disk cap → attacker picks any giant public repo on the allow-listed host → disk exhaustion. `agent/publish.py:283-320` proves `--filter=blob:none` is known to the codebase. |
| **PoC** | [poc/VULN-013_unbounded_clone_disk_exhaustion_agent.md](poc/VULN-013_unbounded_clone_disk_exhaustion_agent.md) |
| **Exploit Test** | [exploit_tests/test_vuln_013_unbounded_clone_disk.py](exploit_tests/test_vuln_013_unbounded_clone_disk.py) — PASS: agent `clone.py:118-123`/`:250-265` have no `--filter`/`--no-checkout`/disk-quota (only wall-clock `timeout`); reachable from #31 via `clone_additional_repo`; `publish.py` contrast proves `--filter=blob:none` is known |
| **Fix** | Add `--filter=blob:none` + post-fetch disk-size precondition/quota to both `shallow_clone` and `clone_at_commit`'s fetch; thread a `max_clone_bytes` config knob through `VerifyConfig`/`clone_additional_repo`. Wall-clock `clone_timeout_seconds` alone is insufficient (multi-GB blob transfers within 300s on a fast link). |
| **Root Cause** | Unbounded clone disk exhaustion — sweep sibling of VULN-005 (same root cause, distinct codebase path: agent package vs harness) |
| **Status** | Confirmed (promoted from Phase 3d sweep) |

---

## Code Quality / Defense in Depth

### CS1 — GitHub token persists in cleartext `.git/config` on scrub failure (CWE-312)
| Field | Value |
|---|---|
| **Location** | `vulnhunter-agent/agent/clone.py:148-164` |
| **Pattern** | `git remote set-url origin <token-less url>` scrub is best-effort; on non-zero exit the token remains in `.git/config` with only a log warning |
| **Downgrade reason** | Gate 2a fails — the token is the operator's OWN credential, in the operator's OWN clone directory; no attacker-controlled input drives the scrub failure and no NEW cross-boundary disclosure occurs |
| **Risk if conditions change** | If the clone dir is ever shared, exported, or exposed to a lower-trust process, the leftover token leaks. If a future code path scrubs a token attached for an attacker-referenced repo (VULN-008 surface), the failure-leak becomes cross-boundary. |
| **Recommendation** | Make scrub fail-closed (abort/rotate token if `set-url` exits non-zero), or avoid embedding the token in the remote URL altogether (use `GIT_ASKPASS`/`http.https://…` extraheader memory-only). |

### P1 — Git argument injection via harness `clone.py` (CWE-88) — Potential
| Field | Value |
|---|---|
| **Location** | `harness/local_harness/clone.py:75,104,70,96,137` |
| **Pattern** | `subprocess.run([git,clone/fetch,...])` with **no** `--` end-of-options separator, **no** `_COMMIT_SHA_RE` SHA check, **no** `_reject_option_like` — the sibling `agent/clone.py:31,28,119` implements all three for this exact CWE |
| **Downgrade reason** | Gate 2a (attacker-controlled) cannot be demonstrated: `repo_url`/`commit_hash` come from `parse_source_url(source_code_url)` / `parse_repo_list(REPO_LIST.txt)` — operator-curated pointers, not attacker repo content. A `-`-prefixed URL is not normal repo content. Exploitability is deployment-dependent (supply-chain influence over the curated list). |
| **Risk if conditions change** | If the harness repo list is ever populated from an external/attacker-influenced source, `--upload-pack=…`/`--config=…` git argument injection becomes live on the operator host. |
| **Recommendation** | Mirror `agent/clone.py`'s guards (`--` separator, `_reject_option_like`, `_COMMIT_SHA_RE`) in the harness — the agent package proves these are the intended design. |

### P2 — Batch path traversal via `..` repo name (CWE-22) — Potential
| Field | Value |
|---|---|
| **Location** | `harness/local_harness/batch/run.py:27-32,54` (`repo_name_from_url`, `target_dir=os.path.join(BASE,name)`) |
| **Pattern** | `repo_name_from_url` returns `url.rstrip("/").split("/")[-1]`, which can be `..`; `os.path.join(BASE,"..")` escapes the clone base; with `--re-clone`, `shallow_clone` (`clone.py:130`) runs `shutil.rmtree(target_dir)` on the parent |
| **Downgrade reason** | Gate 2a fails — the URL is operator-curated (`REPO_LIST.txt`); a `..`-ended URL is not normal repo content. |
| **Risk if conditions change** | If the repo list is externally influenced, `..` repo names yield path escape + parent-dir `rmtree`. |
| **Recommendation** | Sanitize `name` to a safe basename (reject `.`/`..`/empty); enforce `commonpath` containment on `target_dir`. |

### FP1 — Benchmark path traversal via `target_dir_name` (CWE-22) — False Positive (dropped)
| Field | Value |
|---|---|
| **Location** | `harness/local_harness/clone.py:23-25` |
| **Downgrade reason** | `target_dir_name` returns `f"{repo_name}_{commit_hash[:8]}"`; both are single URL path segments (no `/`), and the `_{hash[:8]}` suffix means `repo_name=".."` becomes literal `".._xxxxxxxx"` inside `CLONE_BASE_DIR` — no escape. Consensus across SG-3 NAV and SG-3 LOG SAFE verdicts. |

### FP2 — TOCTOU listdir+rmtree/copytree swap (standalone) (CWE-367) — False Positive (dropped)
| Field | Value |
|---|---|
| **Location** | `harness/local_harness/scan.py:81-108` + `batch/utils.py:71-73` |
| **Downgrade reason** | The pure TOCTOU swap requires the prompt-injected `claude` agent to be concurrently performing the swap — a chained second step AFTER VULN-001. Not independently exploitable; the static-symlink variants it overlaps are already covered by VULN-003 (copytree) and VULN-004 (rmtree). |

---

## Phase 3d Sweep Verification Table

Every root cause was hunted across the full first-party codebase (`vulnhunter-agent/agent/` + `harness/local_harness/`). Tests, `eval_rep/`, `vulnhunter_VULNHUNT_RESULTS_*/`, and `vulnhunt-fix/` excluded from production counts.

| Root Cause | Grep Pattern | Total Found | Candidates | Mitigated | Dev-Only | Remaining |
|---|---|---|---|---|---|---|
| VULN-001 readonly-noop RCE | `acceptEdits\|--allowedTools\|readonly` in `*.py` (prod) | 3 | 1 | 2 | 0 | 0 |
| VULN-002 diagnostic-agent prompt injection | `claude.*-p\|acceptEdits\|Bash(find` in `*.py` (prod) | 2 | 1 | 1 | 0 | 0 |
| VULN-003 copytree follows symlink disclosure | `shutil.copytree\|os.path.isdir` in `*.py` (prod) | 3 calls | 1 | 2 | 0 | 0 |
| VULN-004 unhandled OSError symlink DoS | `shutil.rmtree` in `*.py` (prod) | 15 | 2 | 13 | 0 | 0 |
| VULN-005 unbounded clone disk exhaustion | `git.*clone\|git.*fetch\|subprocess.run.*git` in `*.py` (prod) | 6 | 2 | 4 | 0 | 0 |
| VULN-006 judge prompt injection | `claude.*-p\|results_report\|judge` in `*.py` (prod) | 1 | 1 | 0 | 0 | 0 |
| VULN-007 unbounded additional-repo clones | `clone_additional_repo\|_coerce_sources\|requested_sources` in `*.py` (prod) | 1 loop | 1 | 0 | 0 | 0 |
| VULN-008 overbroad token-path-prefix | `authorized_token_path_prefixes\|_path_is_authorized\|inject_token` in `*.py` (prod) | 5 | 1 | 4 | 0 | 0 |
| VULN-009 IDOR results_dir marker | `download_named_report\|results_dir_name\|_RE_RESULTS_DIR` in `*.py` (prod) | 2 | 1 | 1 | 0 | 0 |
| VULN-010 identity-spoofing finding_id marker | `_RE_FINDING_ID\|finding_id\|post_comment` in `*.py` (prod) | 1 | 1 | 0 | 0 | 0 |
| VULN-011 mass-assignment protected fields | `record\[.*\] = \|repo_properties\|for key, value in` in `*.py` (prod) | 1 | 1 | 0 | 0 | 0 |
| VULN-012 stored markup injection finding_id | `body.replace\|_sanitize_for_issue_body\|VULN_ID\|f.id` in `*.py` (prod) | 2 | 1 | 1 | 0 | 0 |

**Instance-count cross-check:** For the VULN-005 root cause, 2 candidates = VULN-005 (harness, confirmed) + VULN-013 (agent, confirmed & promoted post-sweep). Every other root cause: candidates = confirmed VULN-NNN count + mitigated. **No row has Remaining > 0.** ✓

**Sweep summary:** 12 root causes swept; all 13 confirmed VULN-NNN findings reconcile 1:1 with their rows (VULN-005's row accounts for both VULN-005 and VULN-013). 1 new candidate (`agent/clone.py:118-123`/`:250-265`) was promoted to VULN-013 after a static follow-up confirmed reachability from attacker input #31 via `clone_additional_repo`. All other sibling call sites are the confirmed sink itself, already-mitigated (`ignore_errors=True`, operator-owned paths, `--filter=blob:none`, format-validated markers, agent-owned template keys), or funnel into the single confirmed sink.

---

## Resolved Input Inventory (completeness artifact)

36 inputs enumerated across 3 partitions; every input has a disposition.

| Partition | Inputs | Disposition summary |
|---|---|---|
| SG-1 (scan, `--mode=scan`) | #1–19 | CANDIDATE: #17 (→VULN-011), #18 (→VULN-012). #1-16,19: SAFE/DESIGN-INTENT (operator-local CLI/config/env; `clone.py` argv `--`+`_reject_option_like`+`_COMMIT_SHA_RE` guards present; httpx URL paths use local-trust owner/name). |
| SG-2 (verify, `--mode=verify`) | #20–32 | CANDIDATE: #29 (→VULN-010), #30 (→VULN-009), #31 (→VULN-007, VULN-008, VULN-013). #20-28,32: SAFE/DESIGN-INTENT (CLI/IssueRef from CLI; #25-27 feed marker extraction only — content isolation is the verify-skill's job; #28 `vulnfix-key` 16-hex format-bound). |
| SG-3 (harness) | #33–36 | CANDIDATE: #33 (→VULN-001/002/003/004/005/006 — untrusted repo content), #34 (→VULN-001 via batch list). #35: SAFE (ground-truth/state JSON, not attacker-repo-derived). #36: DESIGN-INTENT (env constants). |

Full per-input disposition detail is in `results/sg-{1,2,3}_{inj,nav,log}_results.md` and `results/sink_driven_results.md`.

---

## Not Found / Excluded (checked-but-clean)

- **SQL injection**: no SQL/ORM usage in first-party production code (file-based JSONL/JSON state). Clean.
- **XXE / LDAP / API query-language injection**: no XML parsers, no LDAP, no GraphQL-injection sinks in first-party code (GitHub GraphQL is outbound, server-side). Clean.
- **Open redirect / DOM XSS**: CLI tools, no HTTP response rendering, no browser DOM. Clean.
- **Traditional CSRF / session auth**: no HTTP handlers; both agent and harness are CLIs. Phase 2b §9 Universal Auth Gap = N/A. Clean.
- **Cryptography**: no candidates. SHA-256 strong, `secrets` CSPRNG for entropy, TLS never disabled (`NODE_TLS_REJECT_UNAUTHORIZED=""` is defensive clearing, not `"0"`). Reviewed in sink-driven audit §3.
- **Rate-limit / attempt-counter (CWE-307)**: no candidates — CLI, no unauthenticated attempt counter. Reviewed in sink-driven audit §6.
- **Race conditions (CWE-367)**: single-threaded asyncio, atomic writes; the only TOCTOU surface (listdir+rmtree/copytree) folds into VULN-003/VULN-004 (FP2 standalone). Clean.
- **Indirect dispatch / plugin architecture**: none found (Phase 1 §1c) — all `getattr` is SDK event attribute access.
- **Path-traversal in agent verify `results_dir_name`**: regex-constrained (`_RE_RESULTS_DIR` forbids `/`,`\`,`..`) — guarded, distinct from the unguarded harness path-traversal Potential (P2).

---

## Artifacts

All artifacts under `vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000/`:

| Path | Contents |
|---|---|
| `README.md` | This run's entry point (summary + links) |
| `REPORT.md` | Full findings report (this file) |
| `preflight_metadata.md` | Mocked preflight metadata (read-only mode) |
| `phase1_output.md` | Recon: sink inventory + input inventory + partitions |
| `partitions/sg-{1,2,3}_data.md` | Per-partition trace-agent data |
| `results/sg-{1,2,3}_{inj,nav,log}_results.md` | 9 class-group trace-agent results |
| `results/sink_driven_results.md` | Sink-driven backward-trace audit |
| `phase2b_output.md` | Adversarial verification (26 candidates → 12 confirmed + downgrades) |
| `phase3_output.md` | PoC/test/fix summary + VULN-NNN assignment table (13 rows) |
| `phase3d_output.md` | Sweep verification table + per-instance triage |
| `poc/VULN-001…013_*.md` | 13 static-trace PoCs |
| `exploit_tests/test_vuln_001…013_*.py` | 13 runnable exploit tests (marked NOT RUN — read-only mode) |
