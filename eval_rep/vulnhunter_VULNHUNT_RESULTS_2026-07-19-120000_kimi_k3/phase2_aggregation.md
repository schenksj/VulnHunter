# Phase 2 Aggregation — Merged Candidates

13 trace/audit agents + 1 mop-up agent dispatched (4 partitions × 3 class groups + 1
sink-driven + 1 cross-class mop-up). All produced results files. Dispatch checklist: PASS.

## Completeness

23/23 inputs have dispositions from all relevant class groups. Cross-class flags resolved:
- SG-1 LOG C-3 (`_derive_repo_name` dot-segment, CWE-22/NAV) → absorbed into VULN-001
  (same sink family: clone.py derive-name/reuse branch; union of data flows kept).
- SG-2 NAV flags (#9→INJ ×2, #11→LOG, #13→INJ, #8→LOG-CWE-22) → covered by VULN-008/009,
  VULN-010, VULN-011, and SG-2 NAV's own SAFE verdict on #8 CWE-22 respectively.
- SG-3 NAV flags (run-gates.py:293, sweep-root-causes.py:177, build_graph.py:173-174) →
  first two evaluated SAFE by SG-3 INJ; build_graph.py:173-174 evaluated SAFE by mop-up.
- SG-4 NAV/LOG flags (scan.py:308 CWE-117; judge.py / analyze_misses.py prompt injection) →
  evaluated SAFE by SG-4 INJ (argv-form, LLM-not-exec sink, Gate 3 baseline) and mop-up.
- SG-1 INJ flag (#15, CWE-117 label/response fields → logs) → dispositioned SAFE at Gate 3
  (local CLI; operator's own terminal; label writes need triage perms — same rationale as
  mop-up CWE-117 verdicts). **Phase 2b: adversarially re-check this one.**
- SG-3 INJ flag (#20 → stderr interpolation, CWE-117) → mop-up SAFE (same Gate 3 failure).

## Absent-input verification checkpoint

Fail-closed everywhere checked: empty token → URL unchanged (no anonymous-auth confusion);
empty allow-list → issue-host-only default; missing config → exit 64; missing broker file →
retry then ValueError; missing marker → treated as new finding (fails noisy, not silent);
argparse `required=True` on all gate scripts. No fail-open absences beyond candidated items.

## Dedup / conflicts

- VULN-008 vs VULN-009: both CWE-441 on input #9 but DISTINCT sinks and root causes
  (_url.py path-prefix dot-segments vs clone.py ambient env inheritance). Both kept.
- VULN-012 conflict: SG-2 LOG records CWE-532 (token via uncaptured git stderr) as Low;
  SG-1 LOG empirically DISPROVED the same sink (git strips userinfo in error output).
  Kept as candidate per most-pessimistic rule; **Phase 2b must adjudicate.**
- VULN-010 is the security-relevant consequence of defect D-0 (config.py SyntaxError);
  D-0 itself eliminated at Gates 2a/3 (no attacker input, no attacker capability) and is
  tracked as a defect for the report's code-quality section, not a VULN.

## VULN-NNN assignments (17 candidates)

| ID | Src | Input | Class | Severity (pre-verify) | Sink |
|---|---|---|---|---|---|
| VULN-001 | SG-1 NAV-001 (+C-3) | #1 | Confused deputy / CWE-22 clone-target confusion | Medium-High | clone.py:44-53,81-86 `_derive_repo_name`/reuse branch — basename collision & `.`/`..` names reuse/escape clone target; attacker content scanned/published/filed under another repo's identity |
| VULN-002 | SG-1 NAV-002 | #10 | Security-signal spoofing (CWE-345/290) | Medium | issues_dedup.py — attacker-planted vulnfix-key marker in own issue suppresses finding issue creation |
| VULN-003 | SG-1 LOG-cand-1 | #12 | CWE-400 | Low | runner.py:411-431 `_check_no_prior_results` — planted `*_VULNHUNT_RESULTS_*` dir aborts every scan |
| VULN-004 | SG-1 NAV-003 | #14 | Security-signal spoofing / mass assignment | Medium | repo_properties.py:195-220 — repo-admin custom properties land as top-level findings-record fields |
| VULN-005 | SG-1 INJ-cand-001 | #18 | CWE-79 (HTML-comment context) | Medium | issues.py issue-body assembly — unsanitized `Finding.id` interpolated into GitHub issue body |
| VULN-006 | SG-1 LOG-cand-2 | #18 | CWE-400 | Low | issues_extract.py:198-206 — unbounded README read → extractor prompt; all tiers token-limit fail |
| VULN-007 | SG-2 NAV-001 | #8 | Verdict-routing collapse (CWE-345-adjacent) | Medium | verify_post/verdict routing — duplicate vulnhunt-finding-id across batched issues silently collapses routing |
| VULN-008 | SG-2 INJ-cand-1 | #9 | CWE-441 (+CWE-22-flavored) | High | _url.py:63-77,116-123 `_path_is_authorized` — dot-segment/`%2e%2e` bypass attaches operator token to out-of-prefix clone |
| VULN-009 | SG-2 LOG-001 | #9 | CWE-441 | High | clone.py:95-96 env inheritance — ambient SSH agent/credential helper authenticates attacker-steered clone; read-out via verdict comment |
| VULN-010 | SG-2 LOG-003 | #11 | CWE-400 | Low | _github_verify.py:290-330 — comment/event/edit fetch bounds config-only, inoperative under D-0 |
| VULN-011 | SG-2 INJ-cand-2 | #13 | CWE-59/CWE-22 | High | verify_resolve.py:252 `shutil.copytree` follows attacker-planted symlinks → arbitrary local file read; exfil via verdict comment |
| VULN-012 | SG-2 LOG-002 | #16-adj | CWE-532 | Low (CONTESTED — see conflicts) | clone.py:118-123 uncaptured git stderr |
| VULN-013 | SG-3 INJ-cand-001 | #20 | CWE-22 | Low | sweep-root-causes.py:146 — unvalidated `vuln_id` joined into triage-sidecar path |
| VULN-014 | SG-3 INJ-cand-002 | #20 | CWE-22 | Low | validate-verification.py — unconstrained citation path from PR body joined to worktree for file read |
| VULN-015 | sink-driven #4a | #16-adj | CWE-312 | Medium | clone.py scrub-failure fallback — token persists world-readable in scan-clone .git/config |
| VULN-016 | sink-driven #4b | #16-adj | CWE-312 | Medium | publish.py — reports-token stored in temp clone .git/config, no scrub, crash-persistent |
| VULN-017 | sink-driven #4c | #16-adj | CWE-312 | Medium | issues_remote_report.py — download clones keep reports-token in .git/config until caller cleanup |

## Zero-candidate partitions/agents (coverage record)

SG-3 NAV, SG-3 LOG, SG-4 INJ/NAV/LOG: zero candidates, all inputs dispositioned
(SAFE/NO-MATCH/DESIGN-INTENT) with reasons on file. Sink-driven audits 1,2,3,5,6
(action-scope, credential-issuing, crypto, concurrency, rate-limit): no candidates.
