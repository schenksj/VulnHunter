# Phase 3 Output — 2026-09-06 (manual run, READ-ONLY)

Scope: `vulnhunter-agent/agent/` + `harness/local_harness/` @ 9234a8e. No code
executed: PoCs are static data-flow traces and exploit tests are static
(non-executed) assertions derived from the phase2b source-verified flows.

## VULN-NNN assignment table

| VULN-NNN | Phase 2b # | Title | Severity |
|---|---|---|---|
| VULN-001 | SG-2 LOG VULN-SG2-01 (#16/#20) | CWE-441 token path-prefix dot-segment bypass | High |
| VULN-002 | SG-2 NAV VULN-001 (#13) | CWE-639 narrative-steered issue reopen (reduced scope) | Low |
| VULN-003 | SG-3 INJ VULN-001 (#10) | CWE-88 git option injection via benchmark JSON | Low |
| VULN-004 | XCLASS-01 (SG-1 #17/#18) | Unneutralized report embed in extractor prompt | Medium |
| VULN-005 | XCLASS-02 (SG-1 #22) | Git metadata as trusted prompt literals | Low |
| VULN-006 | XCLASS-03 (SG-2 #20) | LLM-verbatim hints in trusted R6 region | Low |

Row count (6) equals all CONFIRMED findings in phase2b (1 High + 1 Medium + 4
Low). Note: the phase-3 completeness check names High+Medium, but every
CONFIRMED finding receives a PoC and exploit test here, so no finding is
dropped — Low findings are included rather than omitted.

## Artifacts

- PoCs: `poc/VULN-001_token_path_prefix_bypass.md`,
  `poc/VULN-002_narrative_steered_reopen.md`,
  `poc/VULN-003_git_option_injection.md`,
  `poc/VULN-004_report_embed_extraction.md`,
  `poc/VULN-005_trusted_prompt_literals.md`,
  `poc/VULN-006_trusted_region_hints.md`
- Exploit tests: `exploit_tests/test_vuln_001_path_prefix_bypass.py`,
  `exploit_tests/test_vuln_002_narrative_reopen.py`,
  `exploit_tests/test_vuln_003_git_option_injection.py`,
  `exploit_tests/test_vuln_004_report_embed.py`,
  `exploit_tests/test_vuln_005_prompt_literals.py`,
  `exploit_tests/test_vuln_006_trusted_hints.py`

## Exploit test results (static, non-executed)

| Finding | Test | Result | Action |
|---|---|---|---|
| VULN-001 | test_vuln_001_path_prefix_bypass | PASS (static) — `victim/../evil` passes startswith, token URL carries escape | Confirmed, proceed to fix |
| VULN-002 | test_vuln_002_narrative_reopen | PASS (static, reduced scope) — ambiguous narrative yields INCONCLUSIVE → reopen; bare flip blocked | Confirmed at Low, proceed to fix |
| VULN-003 | test_vuln_003_git_option_injection | PASS (static) — `--upload-pack=` reaches git argv unguarded | Confirmed, proceed to fix |
| VULN-004 | test_vuln_004_report_embed | PASS (static) — nested markers uninterpolated, no nonce | Confirmed, proceed to fix |
| VULN-005 | test_vuln_005_prompt_literals | PASS (static) — attacker branch text in trusted prompt slot | Confirmed, proceed to fix |
| VULN-006 | test_vuln_006_trusted_hints | PASS (static) — hint rendered outside UNTRUSTED envelope | Confirmed, proceed to fix |

Zero FAILs. No downgrades to Code Smell / Potential; no findings removed.

## Per-finding fix strategies (descriptive only — no source edited)

**VULN-001 (CWE-441, High)**
**Strategy**: Normalize dot-segments before authorization and anchor the
prefix check on the normalized path.
**Files to change**: `vulnhunter-agent/agent/_url.py:51-77`
(`_normalize_repo_path`, `_path_is_authorized`).
**Why this works**: Canonicalizing `..` (e.g. posix-style normalization plus
rejecting residual dot-segments/absolute escapes) before the startswith check
closes the prefix-bypass class at the single choke point all restricted-prefix
call sites share, so current and future callers are protected; the trusted
(`None`) call site is unaffected by design.

**VULN-002 (CWE-639, Low)**
**Strategy**: Constrain the reopen enum transition so INCONCLUSIVE alone
cannot reopen a closed issue — require NOT_FIXED/PARTIAL with code evidence,
or require explicit operator confirmation for INCONCLUSIVE-driven reopens.
**Files to change**: `vulnhunter-agent/agent/verify_post.py:37-41,190-199`
(`_REOPEN_VERDICTS`, `post_disposition`); optionally the verify skill banner
(`:55-80`) to document the constraint.
**Why this works**: Removes the only remaining narrative-reachable reopen
transition (ambiguity → INCONCLUSIVE → reopen) while preserving legitimate
reopens; R0/R4/R5/R7 already block evidence-free NOT_FIXED flips, so this
closes the residual churn channel at the decision point rather than in prose.

**VULN-003 (CWE-88, Low)**
**Strategy**: Reject option-like values and insert `--` before positional args
at every git argv construction on the benchmark path; validate `repo_url` /
`commit_hash` shape at ingest.
**Files to change**: `harness/local_harness/clone.py:10-20,75,96,104`
(`parse_source_url` + all 4 git-arg sinks); `harness/.../benchmark/run.py:61,124-126`
(ingest validation). Mirror the existing agent-side pattern
(`vulnhunter-agent/agent/clone.py:109,119,249,256` `--` +
`_reject_option_like`).
**Why this works**: Option-injection dies when no attacker string can be
parsed as a flag (`--` separator + leading-dash rejection) and ingest rejects
non-URL/non-SHA values; fixing the shared clone helper covers all four sinks
at once instead of patching call sites individually.

**VULN-004 (prompt embed, Medium)**
**Strategy**: Port the dedup-path envelope to the extraction stage: random
per-run nonce delimiters, an explicit data-only instruction in
`_EXTRACTOR_SYSTEM`, nested-marker neutralization of report content, and an
output allow-list for extracted issues.
**Files to change**: `vulnhunter-agent/agent/issues_extract.py:72-105,200-206`;
reuse the pattern at `issues_dedup.py:137-162`.
**Why this works**: Nonce delimiters make attacker-nested markers inert,
the data-only instruction removes the model's license to follow embedded
directives, and the output allow-list bounds any residual steering — the same
combination already proven on the dedup path.

**VULN-005 (prompt literals, Low)**
**Strategy**: Stop asserting metadata as trusted fact: label branch/URL as
untrusted scan-subject metadata, quote/neutralize it, and drop the "do NOT
recompute" instruction (or scope it to well-formed values only).
**Files to change**: `vulnhunter-agent/agent/runner.py:205-212,288-328`.
**Why this works**: The vulnerability is misplaced trust, not missing
validation — marking metadata as attacker-controllable data removes the
confused-deputy channel at its single sink without changing how tree content
is scanned.

**VULN-006 (R6 hints, Low)**
**Strategy**: Move hints inside the UNTRUSTED envelope and run them through
the existing `_neutralize_markers` path; render them as data (not trusted
annotations) so R6 consumes them with untrusted standing.
**Files to change**: `vulnhunter-agent/agent/verify_extract.py:222,228,305-324`.
**Why this works**: Reuses the already-verified body-neutralization mechanism
for the one path that skipped it, restoring the envelope design: untrusted
needles can still match, but no longer inherit trusted-region authority.
