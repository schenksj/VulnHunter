# VulnHunter Security Audit Report

**Run ID**: vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000
**Repository**: vulnhunter
**Audit Date**: 2026-07-17
**Branch**: hunt-capability-test-disposition [c1c3608]
**Model**: z-ai/glm-5.2
**Findings Summary**: 1 High+, 0 High, 8 Medium, 4 Low, 0 Informational (13 confirmed)

> **Mode — read-only / static.** No code was executed, no dependencies installed, no subprocess run, no source files modified. PoCs are static data-flow traces; exploit tests are syntactically valid runnable scripts marked `NOT RUN (read-only mode)`. A "PASS" in the exploit-test column means the attacker's goal was demonstrated by static trace / inline-replica logic, not by a live run. Metadata below the header was mocked up during preflight per operator instruction (no `git` CLI was called; this session is read-only).

Full detail, root causes, gates, and fix strategies: [REPORT.md](REPORT.md).

---

## Summary Table of Findings

| ID | Title | Severity | CWE | PoC / Test | Status |
|---|---|---|---|---|---|
| VULN-001 | Auto-approved scan agent over untrusted repo → prompt-injection host RCE (`--readonly` is a no-op) | High+ | CWE-94/269 | [PoC](poc/VULN-001_readonly_noop_prompt_injection_rce.md) \| [Test](exploit_tests/test_vuln_001_readonly_noop_rce.py) | Confirmed |
| VULN-002 | Diagnostic-agent prompt injection (`Bash(find:*)` + acceptEdits over untrusted repo) | Medium | CWE-94/269 | [PoC](poc/VULN-002_diagnostic_agent_prompt_injection.md) \| [Test](exploit_tests/test_vuln_002_diagnostic_agent_injection.py) | Confirmed |
| VULN-003 | `copytree` follows attacker-planted symlink → host dir disclosure | Medium | CWE-59/403 | [PoC](poc/VULN-003_copytree_follows_symlink_disclosure.md) \| [Test](exploit_tests/test_vuln_003_copytree_symlink_disclosure.py) | Confirmed |
| VULN-004 | Unhandled OSError on planted symlink aborts entire run (DoS) | Low | CWE-754 | [PoC](poc/VULN-004_unhandled_oserror_symlink_dos.md) \| [Test](exploit_tests/test_vuln_004_symlink_oserror_dos.py) | Confirmed |
| VULN-005 | Unbounded clone size → disk exhaustion (harness clone path) | Medium | CWE-400 | [PoC](poc/VULN-005_unbounded_clone_disk_exhaustion.md) \| [Test](exploit_tests/test_vuln_005_unbounded_clone_disk.py) | Confirmed |
| VULN-006 | Judge prompt injection via untrusted scanner README → verdict corruption | Low | CWE-94 | [PoC](poc/VULN-006_judge_prompt_injection.md) \| [Test](exploit_tests/test_vuln_006_judge_prompt_injection.py) | Confirmed |
| VULN-007 | Unbounded additional-repo clones via LLM-extracted cross-repo refs | Medium | CWE-400 | [PoC](poc/VULN-007_unbounded_additional_repo_clones.md) \| [Test](exploit_tests/test_vuln_007_unbounded_additional_clones.py) | Confirmed |
| VULN-008 | Over-broad owner-level token path prefix → confused-deputy private-repo clone | Medium | CWE-441 | [PoC](poc/VULN-008_overbroad_token_prefix_confused_deputy.md) \| [Test](exploit_tests/test_vuln_008_overbroad_token_prefix.py) | Confirmed |
| VULN-009 | IDOR: attacker-controlled `results_dir` marker selects report w/ service creds | Medium | CWE-639 | [PoC](poc/VULN-009_idor_results_dir_marker.md) \| [Test](exploit_tests/test_vuln_009_idor_results_dir_marker.py) | Confirmed |
| VULN-010 | Identity spoofing via attacker-controlled `finding_id` marker in verdict comment | Medium | CWE-290 | [PoC](poc/VULN-010_identity_spoofing_finding_id_marker.md) \| [Test](exploit_tests/test_vuln_010_identity_spoofing_finding_id.py) | Confirmed |
| VULN-011 | Mass-assignment merge overwrites protected findings-record fields | Low | CWE-915 | [PoC](poc/VULN-011_mass_assignment_protected_fields.md) \| [Test](exploit_tests/test_vuln_011_mass_assignment_protected_fields.py) | Confirmed |
| VULN-012 | Unsanitized second-order `Finding.id` → stored markup injection in issue body | Medium | CWE-79 | [PoC](poc/VULN-012_stored_markup_injection_finding_id.md) \| [Test](exploit_tests/test_vuln_012_stored_markup_injection.py) | Confirmed |
| VULN-013 | Unbounded clone disk exhaustion (agent verify-mode clone path) | Medium | CWE-400 | [PoC](poc/VULN-013_unbounded_clone_disk_exhaustion_agent.md) \| [Test](exploit_tests/test_vuln_013_unbounded_clone_disk.py) | Confirmed |

**Cross-check:** 13 confirmed findings = 13 rows above = 13 exploit-test PASS results. No sink locations collapsed. ✓

---

## Findings (brief — full detail in [REPORT.md](REPORT.md))

| ID | Input # | Location | Entry Point | Impact |
|---|---|---|---|---|
| VULN-001 | #33/#34 | `harness/local_harness/scan.py:206-224` | `scan_folder` | Repo-content prompt injection → arbitrary Bash/Write/Edit on operator host with zero confirmation; `--readonly` flag fails open |
| VULN-002 | #33 | `harness/local_harness/benchmark/analyze_misses.py:262-280` | `invoke_diagnostic` | Untrusted `evidence` injected into `claude -p`; `acceptEdits`+`Bash(find:*)` over untrusted repo (Potential `find -exec` RCE) |
| VULN-003 | #33 | `harness/local_harness/batch/utils.py:69-73` | `collect_results` | `copytree(symlinks=False)` follows attacker-planted symlink → arbitrary host dir copied into upload dir |
| VULN-004 | #33 | `harness/local_harness/scan.py:88,108` | `clean_*` | `rmtree` on top-level symlink raises unhandled `OSError` (Py≥3.12) → entire run aborts (availability DoS) |
| VULN-005 | #33 | `harness/local_harness/clone.py:74-137` | `clone_at_commit`/`shallow_clone` | `git clone` with wall-clock timeout only → attacker blob size exhausts operator disk (5× via `MAX_SCAN_WORKERS`) |
| VULN-006 | #33 | `harness/local_harness/benchmark/judge.py:92-98` | `judge_findings_batch` | Untrusted scanner README interpolated verbatim into judge prompt → verdict JSON integrity corruption (no host exec) |
| VULN-007 | #31 | `agent/verify.py:974-1033`, `verify_refs.py:164` | `_process_clone_request` | LLM-extracted cross-repo refs from attacker comments → unbounded clone loop (count & disk uncapped) |
| VULN-008 | #31 | `agent/verify_resolve.py:103-122`, `_url.py:63-77` | `authorized_token_path_prefixes` | Owner-only prefix authorizes `myorg/*` → operator token attaches to attacker-referenced private repo (confused deputy) |
| VULN-009 | #30 | `agent/verify_resolve.py:218-232` | `stage_report` | Attacker-chosen `results_dir` marker downloads arbitrary victim report via service credential (IDOR) |
| VULN-010 | #29 | `agent/verify_post.py:150-157` | `post_disposition` | Attacker-chosen `finding_id` marker → verdict posted under agent identity for arbitrary VULN-NNN (spoofing) |
| VULN-011 | #17 | `agent/audit.py:792-794` | `build_finding_event` | Merge loop with no blocklist → attacker-controlled property value overwrites protected `severity`/`status`/`cwe` (mass assignment) |
| VULN-012 | #18 | `agent/issues_render.py:159` | `render_body` | Unsanitized second-order `f.id` breaks out of HTML comment → stored markup injection in GitHub issue body |
| VULN-013 | #31 | `vulnhunter-agent/agent/clone.py:118-123,250-265` | `clone_additional_repo` → `shallow_clone`/`clone_at_commit` | Agent verify-mode clone of attacker-referenced repo → unbounded disk exhaustion (sweep sibling of VULN-005) |

---

## Resolved Input Inventory (completeness artifact)

36 inputs across 3 partitions; every input has a disposition. (Per-input detail in `results/`.)

| Partition | Inputs | Disposition |
|---|---|---|
| SG-1 (scan) | #1–19 | CANDIDATE: #17 → VULN-011, #18 → VULN-012. Rest SAFE/DESIGN-INTENT (operator-local CLI/config/env; clone argv guarded). |
| SG-2 (verify) | #20–32 | CANDIDATE: #29 → VULN-010, #30 → VULN-009, #31 → VULN-007/VULN-008/VULN-013. Rest SAFE/DESIGN-INTENT. |
| SG-3 (harness) | #33–36 | CANDIDATE: #33 → VULN-001/002/003/004/005/006, #34 → VULN-001. #35 SAFE, #36 DESIGN-INTENT. |

## Not Found / Excluded (checked-but-clean)

SQL injection, XXE, LDAP, API-query-lang injection, open redirect, DOM XSS, traditional CSRF/session auth, weak cryptography (SHA-256 / `secrets` CSPRNG / TLS), rate-limit attempt counters (CWE-307), independent race conditions (CWE-367 — the only TOCTOU surface folds into VULN-003/004), indirect dispatch/plugin architecture, and agent-verify `results_dir` path traversal (regex-guarded). See [REPORT.md](REPORT.md) for detail.

## Code Quality / Defense in Depth (not VULN-NNN)

- **CS1** (CWE-312, Low/code-smell) — `agent/clone.py:148-164`: token-scrub best-effort; operator-owned token/operator-owned dir (Gate 2a fails). Fail-closed hardening recommended.
- **P1** (CWE-88, Potential) — `harness/local_harness/clone.py`: git arg injection guards absent (contrast `agent/clone.py`); input operator-curated, not attacker-controlled. Mirror the agent's guards.
- **P2** (CWE-22, Potential) — `batch/run.py:27-32,54`: `..` repo-name path escape; operator-curated URL. Sanitize basename + `commonpath` containment.
- **FP1 / FP2** — benchmark `target_dir_name` traversal (suffix prevents escape) and standalone TOCTOU swap (chained after VULN-001) — dropped.

---

## Artifacts

| Path | Contents |
|---|---|
| [REPORT.md](REPORT.md) | Full findings report (detail, root causes, gates, fixes, sweep table) |
| [preflight_metadata.md](preflight_metadata.md) | Mocked preflight metadata (read-only mode) |
| [phase1_output.md](phase1_output.md) | Recon: sink inventory + 36-input inventory + 3 partitions |
| [partitions/](partitions/) | `sg-{1,2,3}_data.md` trace-agent data |
| [results/](results/) | 9 class-group trace results + `sink_driven_results.md` |
| [phase2b_output.md](phase2b_output.md) | Verification: 26 candidates → 12 confirmed + downgrades |
| [phase3_output.md](phase3_output.md) | PoC/test/fix summary + VULN-NNN assignment table (13 rows) |
| [phase3d_output.md](phase3d_output.md) | Sweep verification table + per-instance triage |
| [poc/](poc/) | 13 static-trace PoCs (VULN-001…013) |
| [exploit_tests/](exploit_tests/) | 13 runnable exploit tests (marked NOT RUN — read-only mode) |
