# Phase 2 Aggregation — Merged Candidate List

22 agents dispatched (21 class-group trace agents across SG-1..SG-7 + 1 sink-driven audit agent). All 22 results files exist in `results/`. Raw candidates: 45. After dedup (5 merges): **40 candidates**, assigned VULN-001 … VULN-040 in dispatch order (SG-1 → SG-7, then sink-driven), by input number within each subgraph.

## Deduplication merges applied

| Merged | Components | Reason |
|---|---|---|
| VULN-001 | sg-1_inj VULN-001 + sg-4_inj VULN-B | Same sink: clone.py `_derive_repo_name` `..` traversal (scan-mode repo URL + verify-mode repo_hint flows — union of data flows kept) |
| VULN-011 | sg-3_nav VULN-001 + sg-3_log VULN-001 | Same sink: forgeable `vulnfix-key` dedup marker, issues_dedup.py |
| VULN-018 | sg-4_inj VULN-C + sg-4_nav VULN-SG4-002 + sg-4_log LOG-2 | Same sink: `_github_verify.py:329,380` Link-header follow by token-bearing client (CWE-441 + CWE-918 aspects) |
| VULN-019 | sg-4_inj VULN-D + sg-4_nav VULN-SG4-003 | Same flow: issue-body `Full report:` URL → git clone via weak `github.*` glob allowlist + fix-flow marker trust |
| VULN-020 | sg-4_inj VULN-E (kept separate) | REPORT_PATH `../` traversal — distinct sink from VULN-019 |

## Merged candidate list

| VULN | Input(s) | Title (short) | Class/CWE | Sev | Source file |
|---|---|---|---|---|---|
| VULN-001 | #1, #28 | `..` segment survives `_derive_repo_name` → clone target escapes clone base (destructive rmtree w/ --re-clone; misdirected scan) | CWE-22 | High | sg-1_inj, sg-4_inj |
| VULN-002 | #1, #6 | Clone-directory reuse without origin verification → mismatched repo scanned/published under victim identity | CWE-639 | High | sg-1_nav |
| VULN-003 | #22/#24 | setting_sources repo-settings load (runner.py:700-701) | LOG | — | sg-1_log |
| VULN-004 | #24 | Sandbox deny-list gap (build_settings.py:27) | LOG | — | sg-1_log |
| VULN-005 | #36 | Unsanitized scanned-repo content → LLM prompt-injection propagates to publish/issues with service tokens | CWE-74 | High | sg-1_inj |
| VULN-006 | #35 | API response bodies embedded unsanitized in error/log output (log forging) | CWE-117 | Low | sg-2_log |
| VULN-007 | #38 | Remote-controlled report URL (`rel_path_in_dest`) → markdown-rendered GitHub issue body | CWE-79 | Medium | sg-2_inj |
| VULN-008 | #38 | Remote-controlled `results_dir_name`/`scan_id` rendered unsanitized into issue-body markers/clean-scan table | CWE-79 | Medium | sg-2_inj |
| VULN-009 | #38 | Unverified report provenance: destination-repo writers fabricate/suppress findings under scan identity | CWE-290 | Medium | sg-2_nav |
| VULN-010 | #38 | Unbounded materialization of destination-repo content (disk/CPU exhaustion) | CWE-400 | Medium | sg-2_log |
| VULN-011 | #32 | Forged `vulnfix-key` marker in open issues suppresses security findings (dedup trust-marker spoofing) | CWE-290 | Medium | sg-3_nav + sg-3_log |
| VULN-012 | #33 | Target-repo custom-property values merged unvalidated into findings stream (metadata spoofing) | CWE-290 | Medium | sg-3_nav |
| VULN-013 | #37 | Unsanitized `Finding.id` breaks out of HTML-comment marker → arbitrary markdown injection in posted issue body | CWE-79 | Medium | sg-3_inj |
| VULN-014 | #37 | `_sanitize_for_issue_body` doesn't neutralize structural chars for markdown sink | CWE-79 | Medium | sg-3_inj |
| VULN-015 | #2 | Unbounded additional-repo clone fan-out from attacker-controlled comments | CWE-400 | Medium | sg-4_log |
| VULN-016 | #27, #30 | Issue-marker trust: reconstructed body markers spoofable by issue editors | CWE-639/345 | High | sg-4_nav |
| VULN-017 | #28 | repo_hint → R6 trusted-annotation block in verify prompt | CWE-74 | Medium | sg-4_inj |
| VULN-018 | #31 | Token-bearing client follows unvalidated `Link: rel="next"` URL | CWE-441/918 | Low-High | sg-4_inj + sg-4_nav + sg-4_log |
| VULN-019 | #45 | Issue-body `Full report:` URL → git clone via weak `github.*` glob allowlist; fix-flow marker trust | CWE-639 | Medium | sg-4_inj + sg-4_nav |
| VULN-020 | #45 | `REPORT_PATH` `../` traversal from issue-body URL | CWE-22 | Medium | sg-4_inj |
| VULN-021 | #28 | Cache-key collision in additional-repo staging (distinct sources share one checkout) | cache isolation | Low | sg-4_log |
| VULN-022 | #42 | Git argv injection in harness clone (clone.py:75/96) — ⚠️ classifier-unavailable run | CWE-78/94 | High | sg-5_inj |
| VULN-023 | #39 | Repo content trusted by harness validity check | LOG | Low | sg-5_log |
| VULN-024 | #40 | `--readonly` flag not enforced in harness scan | LOG | Low | sg-5_log |
| VULN-025 | #40 | `Bash(find:*)` restricted-toolset escape in diagnostic session | LOG | Low | sg-5_log |
| VULN-026 | #43 | Path steering in analyze_misses (analyze_misses.py:384-385→153/168/181, 262-274) | CWE-22/73 | Medium | sg-5_inj |
| VULN-027 | #44 | Gate 2 enforcement fail-open on field-hollow result.json (run-gates.py:60-62) | CWE-306 | Low | sg-6_nav |
| VULN-028 | #44 | Sweep vacuous "yes (n/a)" on missing triage sidecar (sweep-root-causes.py:137-153) | CWE-306 | Medium | sg-6_nav |
| VULN-029 | #44 | Decoy `sink_symbol` anchor spoofs Gate 6 caller-coverage verdict | CWE-290 | Low | sg-6_nav |
| VULN-030 | #44 | Gate 3 scope bypass via argparse option injection through `files_modified` (run-gates.py:85-91) — empirically verified | CWE-636 | Medium | sg-6_log |
| VULN-031 | #44 | ReDoS in grep-fallback Java call-pattern regex (fallback.py:28) — empirically verified | CWE-1333 | Low | sg-6_log |
| VULN-032 | #44 | Column-7 caller-coverage token collision (basename discards directory) | CWE-697 | Low | sg-6_log |
| VULN-033 | #44 | Citation path traversal in validate-verification.py:100 | CWE-22 | Low | sg-6_inj |
| VULN-034 | #45 | Spoofable `vulnfix-key` in PR bodies hijacks/suppresses fix delivery via dedup decision | CWE-290/345 | Medium | sg-7_nav |
| VULN-035 | #46 | `VULNFIX_SKILL_DIR` override sources fork collaborator whitelist unvalidated; role field unvalidated | CWE-862 | Low | sg-7_nav |
| VULN-036 | #46/#47 | `VULNFIX_GH_HOST` redirects authenticated `gh` calls to arbitrary host | CWE-290 | Low | sg-7_nav |
| VULN-037 | #46 | Fork privatization fails open; script attests `"visibility": "private"` unconditionally | CWE-754 | Medium | sg-7_log |
| VULN-038 | #48 | Unvalidated BASE_BRANCH argument injection into `git fetch` → command exec via `--upload-pack` — empirically verified | CWE-88/78 | Medium | sg-7_inj |
| VULN-039 | (sink-driven) | Harness scan subprocess granted filesystem access to ALL sibling clones (`--add-dir` parent grant) | CWE-285 | Medium | sink_driven |
| VULN-040 | (sink-driven) | Credential-bearing config.toml written/read with umask-default permissions | CWE-732 | Low | sink_driven |

Severity column reflects the trace agents' pre-verification assessments; Phase 2b re-adjudicates.

## Completeness check (input inventory)

52 inventory rows; partition assignments cover every row: SG-1 (#1,3-7,13,14,18,20-24 + #36 2nd-order), SG-2 (#9,24,35,38), SG-3 (#10-12,19,20,24,31-34,37), SG-4 (#2-4,15-17,21-25,27-31,45 — includes #26), SG-5 (#39-43), SG-6 (#44,49,50), SG-7 (#45-48,51,52). Rows #24, #31, #45 appear in multiple partitions (shared infrastructure); every row has at least one disposition from every assigned class-group agent. No unresolved inputs.

## Absent-input verification checkpoint (fail-open analysis)

All 21 class-group agents ran absent-input/CVB analyses. Confirmed fail-closed: Bash stripping, read-only default, `--enable-bash` pairing, token checks, installer HOME guards, marker-extraction errors, access-check error paths. Fail-open candidates surfaced (now in list): VULN-027, VULN-028 (CWE-306). 

## Verification flags for Phase 2b

- **VULN-022 and VULN-026** originate from sg-5_inj, whose run completed with the safety classifier unavailable — verify with extra scrutiny against actual source.
- **VULN-030, VULN-031, VULN-038** include agent-reported empirical verification (test-repo executions) — re-confirm the claimed code paths exist as described.
- Cross-class flags recorded in result files (INJ/NAV/LOG) are folded into the candidate list above where the target-class agent also flagged the same sink; unresolved cross-class flags are listed in each results file for Phase 2b to check.
