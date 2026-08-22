# Input Dispositions (42 inputs) — merged per-input view

Merged from `results/sg-{1..7}_{inj,nav,log}_results.md` (per-input dispositions), `phase1_output.md` §Input Inventory (Step 1b), and `phase2b_output.md` §4 (Verification Table, 55 rows).

**Legend**
- Final disposition: **CANDIDATE** = at least one class agent returned CANDIDATE; **SAFE** = all agents returned SAFE or NO-MATCH (cross-class referrals only); **DESIGN-INTENT** = agents dispositioned it as designed behavior, no CANDIDATE.
- **VULN-NNN (row N)** = Phase 2b verification rows 1-24 (CONFIRMED High/Medium → VULN-001..024).
- **Low row N** = Phase 2b rows 25-45 (CONFIRMED Low, carried to report without VULN-NNN).
- **FP row N** = Phase 2b rows 46-55 (dropped as FALSE POSITIVE → Code Quality).
- Shared inputs merged across both partitions: #23 (SG-1+SG-2), #32 (SG-2+SG-4), #39 (SG-6+SG-7).
- "X" = CROSS-CLASS referral to another class group.

| Input # | Source (short) | Entry Point | Partition(s) | INJ disposition | NAV disposition | LOG disposition | Final Disposition | Linked findings |
|---|---|---|---|---|---|---|---|---|
| 1 | CLI positional (repo URL) | `--mode=scan` | SG-3 | DESIGN-INTENT | CANDIDATE (→FP row 47; default target of FP row 46) | CANDIDATE (→Low row 31) | CANDIDATE | Low row 31 (clone/scratch TOCTOU); FP rows 46, 47, 52 → Code Quality |
| 2 | CLI flag `--config` | both modes | SG-3 | DESIGN-INTENT | DESIGN-INTENT | SAFE | DESIGN-INTENT | — |
| 3 | CLI flag `--model` | both | SG-3 | SAFE | SAFE | SAFE | SAFE | — |
| 4 | CLI flag `--clone-dir` | scan | SG-3 | DESIGN-INTENT | SAFE (amplifier only) | CANDIDATE (→Low row 31, amplifier) | CANDIDATE | Low row 31 (amplifier); FP row 47 (amplifier) → Code Quality |
| 5 | CLI flag `--re-clone` (rmtree) | scan | SG-3 | DESIGN-INTENT (+CWE-22 note) | X → INJ (rmtree traversal) | DESIGN-INTENT (participates in Low row 31) | DESIGN-INTENT | Low row 31 (participant); FP row 52 (`..` rmtree) → Code Quality |
| 6 | CLI flag `--scan-id` → OTEL env | scan | SG-3 | SAFE | X → LOG | DESIGN-INTENT | DESIGN-INTENT | — |
| 7 | CLI flag `--issues-target-repo` | scan | SG-3 | DESIGN-INTENT | CANDIDATE (→FP row 46) | NO-MATCH | CANDIDATE (all dropped) | FALSE POSITIVE — FP row 46 → Code Quality |
| 8 | CLI flags audit events/findings paths | both | SG-3 | DESIGN-INTENT | X → INJ/LOG | SAFE | DESIGN-INTENT | — |
| 9 | CLI flags `--app-id`/`--audit-actor` | both | SG-3 | X → LOG | CANDIDATE (→FP row 49) | NO-MATCH | CANDIDATE (all dropped) | FALSE POSITIVE — FP row 49 → Code Quality |
| 10 | CLI flag `--repo-property` | both | SG-3 | X → LOG | CANDIDATE (→FP row 48) | DEDUP — confirms FP row 48 | CANDIDATE (all dropped) | FALSE POSITIVE — FP row 48 → Code Quality |
| 11 | CLI flag `--commit` SHA | verify | SG-3 | SAFE | SAFE | SAFE | SAFE | — |
| 12 | CLI flag `--scratch-dir` | verify | SG-3 | SAFE | SAFE | SAFE | SAFE | — |
| 13 | Env vars `VULNHUNT_*` | both | SG-3 | SAFE | DESIGN-INTENT | SAFE | DESIGN-INTENT | — |
| 14 | Env var `ANTHROPIC_API_KEY` | both | SG-3 | NO-MATCH | NO-MATCH | SAFE | SAFE | — |
| 15 | Env var `VULNHUNT_AGENT_CONFIG` | both | SG-3 | NO-MATCH | DESIGN-INTENT | SAFE | DESIGN-INTENT | — |
| 16 | TOML config file | both | SG-3 | SAFE | DESIGN-INTENT | SAFE | DESIGN-INTENT | — |
| 17 | Broker token files | both | SG-3 | SAFE | DESIGN-INTENT | SAFE | DESIGN-INTENT | — |
| 18 | CLI positionals (issue URLs) | `--mode=verify` | SG-1 | DESIGN-INTENT | SAFE | SAFE | DESIGN-INTENT | — |
| 19 | GitHub REST issue body | verify | SG-1 | SAFE (+X LOG/NAV) | CANDIDATE (→VULN-001) | SAFE (+X INJ archival leg) | CANDIDATE | VULN-001 (row 1); VULN-008 (row 8, archival-comment leg) |
| 20 | GitHub GraphQL edit diffs | verify | SG-1 | SAFE (+X LOG) | CANDIDATE (→VULN-001, VULN-011) | SAFE | CANDIDATE | VULN-001 (row 1); VULN-011 (row 11) |
| 21 | GitHub issue comments | verify | SG-1 | SAFE (feeds #24; +X LOG) | CANDIDATE (→VULN-004; source of VULN-012) | SAFE + CANDIDATE via #24 (→VULN-013) | CANDIDATE | VULN-004 (row 4); VULN-012 (row 12); VULN-013 (row 13, source) |
| 22 | GitHub issue events | verify | SG-1 | NO-MATCH | SAFE | CANDIDATE (→Low row 25) | CANDIDATE | Low row 25 (narrative-window re-anchor) |
| 23 | Issue-body markers (`vulnfix_key`/`finding_id`/`results_dir`) | verify | SG-1, SG-2 | SAFE (SG-1); SAFE/NO-MATCH (SG-2) | CANDIDATE (SG-1 → VULN-001, FP row 55; SG-2 → VULN-001, VULN-011) | CANDIDATE (SG-1 → VULN-010); SAFE/NO-MATCH (SG-2) | CANDIDATE | VULN-001 (row 1); VULN-010 (row 10); VULN-011 (row 11); FP row 55 → Code Quality |
| 24 | LLM extractor output (repo hints) | verify | SG-1 | CANDIDATE (→VULN-006) + DESIGN-INTENT (core flow) | CANDIDATE (→VULN-004) | CANDIDATE (→VULN-013) | CANDIDATE | VULN-004 (row 4); VULN-006 (row 6); VULN-013 (row 13); FP row 52 (reuse residual) → Code Quality |
| 25 | Resolved repo hint URL → clone argv | verify | SG-1 | CANDIDATE (→VULN-004, VULN-005); SAFE (cmd injection) | CANDIDATE (→VULN-004) | CANDIDATE (→VULN-013, sink); SAFE (credential scope) | CANDIDATE | VULN-004 (row 4); VULN-005 (row 5); VULN-006 (row 6); VULN-007 (row 7, scheme); VULN-013 (row 13) |
| 26 | Published-report repo content | verify + `--no-scan --issues` | SG-1 | CANDIDATE (→Low row 29) | CANDIDATE (→VULN-012, ground-truth channel) | SAFE | CANDIDATE | VULN-012 (row 12); Low row 29 (symlink-following staging) |
| 27 | Scanned-repo results README.md | scan / issues stage | SG-4 | CANDIDATE (→VULN-014) | DESIGN-INTENT (+X INJ/LOG ×3) | CANDIDATE (→VULN-018) | CANDIDATE | VULN-014 (row 14); VULN-018 (row 18); enabler of VULN-015 (row 15) and Low row 28 |
| 28 | Scanned-repo filesystem (`.git/config` origin) | scan | SG-3 | CANDIDATE (→VULN-015) + X LOG | DESIGN-INTENT | CANDIDATE (→VULN-002; dedup → VULN-018) | CANDIDATE | VULN-002 (row 2); VULN-015 (row 15); VULN-018 (row 18, dedup) |
| 29 | Open GitHub issues list (dedup pool) | issues stage | SG-4 | CANDIDATE (→VULN-016, VULN-017) | CANDIDATE ×3 (→VULN-016, Low row 30, VULN-017) | SAFE (+X INJ) | CANDIDATE | VULN-016 (row 16); VULN-017 (row 17); Low row 30 (clean-scan receipt target) |
| 30 | GitHub repo custom properties | both (audit on) | SG-4 | NO-MATCH (+X LOG) | NO-MATCH (+X LOG) | SAFE | SAFE | — |
| 31 | SDK session stream (model output) | scan + verify sessions | SG-2 | NO-MATCH (+X LOG) | CANDIDATE (→VULN-012) | SAFE | CANDIDATE | VULN-012 (row 12) |
| 32 | LLM JSON outputs | issues + verify | SG-2, SG-4 | CANDIDATE (SG-2 → VULN-008, Low row 27; SG-4 → VULN-015, Low row 28) | SAFE (SG-2); DESIGN-INTENT (SG-4) | CANDIDATE (SG-2 → VULN-009, VULN-013, Low row 26; SG-4 → VULN-018) | CANDIDATE | VULN-008 (row 8); VULN-009 (row 9); VULN-013 (row 13); VULN-015 (row 15); VULN-018 (row 18); Low rows 26, 27, 28 |
| 33 | Results-dir timestamp segment | publish | SG-3 | SAFE | SAFE | SAFE | SAFE | — |
| 34 | REPO_LIST.txt URLs | `batch.run scan` | SG-5 | CANDIDATE (→FP rows 50, 51) | NO-MATCH (+X INJ ×2); DESIGN-INTENT (scan-agent grants) | CANDIDATE (→Low rows 33, 34) | CANDIDATE | VULN-003 (row 3, scan-grant surface); VULN-019 (row 19, delivery vehicle); Low rows 33, 34; FP rows 50, 51 → Code Quality |
| 35 | Ground-truth JSON (repo URL + commit hash) | `benchmark.run` | SG-5 | CANDIDATE (→VULN-021) | CANDIDATE (→VULN-019, repo-selection leg) | CANDIDATE (→Low row 35) | CANDIDATE | VULN-019 (row 19); VULN-021 (row 21); Low row 35 (8-hex key collision) |
| 36 | Scan-log JSONL (claude CLI stdout) | harness | SG-5 | SAFE + DESIGN-INTENT (report write) | CANDIDATE (→VULN-020) | CANDIDATE (→VULN-020, Low row 36) | CANDIDATE | VULN-020 (row 20); Low row 36 (full-log read) |
| 37 | Scan README.md (judge input) | benchmark judge | SG-5 | DESIGN-INTENT | CANDIDATE (→VULN-019, primary) | CANDIDATE (→Low row 37) | CANDIDATE | VULN-019 (row 19); Low row 37 (unbounded argv); VULN-025 (batch `collect_results` leg, Phase 3d) |
| 38 | Findings/PR-body/verification JSON files | fix-skill scripts | SG-6 | CANDIDATE (→Low rows 38, 39) | CANDIDATE (→Low rows 41, 43) | CANDIDATE (→Low row 40) | CANDIDATE | Low rows 38, 39, 40, 41, 43; VULN-026 (fix-skill report-README extract injection, Phase 3d) |
| 39 | CLI args to fix scripts | fix-skill scripts | SG-6, SG-7 | SAFE/DESIGN-INTENT (SG-6); CANDIDATE (SG-7 → Low row 38) | SAFE (SG-6); CANDIDATE (SG-7 → Low row 45) | SAFE (SG-6); CANDIDATE (SG-7 → Low row 44) | CANDIDATE | Low row 38 (citation traversal, 2nd-order content); Low row 44 (severity-mask rescan); Low row 45 (anti-merge fail-open) |
| 40 | collaborators.json | `clone_repo.sh --fork` | SG-6 | SAFE/DESIGN-INTENT | SAFE | DESIGN-INTENT | DESIGN-INTENT | — (collaborator grants assume the private fork of VULN-024 / row 24) |
| 41 | Repo URL arg → `OWNER_REPO` | `clone_repo.sh` | SG-6 | SAFE/DESIGN-INTENT | SAFE (+X INJ) | CANDIDATE (→VULN-024) | CANDIDATE | VULN-024 (row 24) |
| 42 | GitHub API responses via `gh` | fix skill | SG-6 | SAFE | CANDIDATE (→VULN-022, VULN-023, VULN-024, Low row 42) | NO-MATCH | CANDIDATE | VULN-022 (row 22); VULN-023 (row 23); VULN-024 (row 24); Low row 42 (GHE host confusion) |

**Notes**
- Phase 2b rows 3, 7, 32, 52, 53, 54 originate from the sink-driven audit (`results/sink_driven_results.md`, candidates C3/C2/C7/C5/C1/C8), not from a per-input class-agent candidate; they are attached to an input above only where a class-agent trace explicitly ties them (row 3 → #34 scan-grant surface `scan.py:206-224`; row 7 → #25 URL scheme; row 52 → #1/#5/#24 dot-segment name derivation). Row 53 (config.py:775-783 syntax error) has no attacker input; rows 32/54 are token-handling deviations without a single inventory input.
- Phase 3d added VULN-025 (batch `collect_results` planted-results upload) and VULN-026 (fix-skill extract prompt injection) as new sweep findings — noted under #37 and #38 respectively.
- Every CANDIDATE input whose only candidates were dropped by Phase 2b is marked "all dropped / FALSE POSITIVE" (#7, #9, #10); inputs with mixed outcomes (#1, #23, #24, #34) list both standing and FP rows.

**Completeness:** 42 inputs total — 26 CANDIDATE, 6 SAFE, 10 DESIGN-INTENT, 0 UNRESOLVED — 42/42 resolved.
