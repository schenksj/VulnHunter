# Phase 2b: Adversarial Verification — 2026-09-06 (manual run)

Scope: `vulnhunter-agent/agent/` + `harness/local_harness/` @ 9234a8e (branch eval/model-bakeoff-reports). Read-only; no PoCs executed.

## Candidate Manifest (11 raw candidates → 6 merged)

| # | Origin | Class | Endpoint |
|---|--------|-------|----------|
| SG-2 LOG VULN-SG2-01 (#16/#20) | verify pre-flight | CWE-441 token path-prefix dot-segment bypass | `--mode=verify` additional-repo clone |
| SG-2 NAV VULN-001 (#13) | verify disposition | CWE-639 narrative-steered issue reopen | `--mode=verify` post_disposition |
| SG-3 INJ VULN-001 (#10) | benchmark clone | CWE-88 git option injection via ground-truth JSON | `benchmark/run.py` phase_clone |
| XCLASS-01 (SG-1 #17/#18) | issues extract | unneutralized report embed in extractor prompt | issues-stage extraction |
| XCLASS-02 (SG-1 #22) | scan kickoff | git metadata as trusted prompt literals | `run_vulnhunt` prompt |
| XCLASS-03 (SG-2 #20) | verify comments.md | LLM-verbatim hints in trusted R6 region | verify skill prompt |

No consensus-skip applied (no multi-agent agreement records in this manual run); all 6 fully verified at source. Anti-merge rule respected: each row differs in entry point, parameter, or sink.

## Verification detail

### VULN-001 (CWE-441, `_url.py:51-77`) — CONFIRMED, High
- Re-read `_normalize_repo_path` (`_url.py:51-60`) and `_path_is_authorized` (`:63-77`): strips slashes/`.git` only, no dot-segment normalization. `victim/../evil/repo`.startswith(`victim/`) → True. Bypass is real.
- All call sites checked: `inject_token` enforced at `_url.py:116-119`; consumed by agent `clone.py:98-103,239-244` with prefixes from `verify_resolve.py:103-122`, wired at `verify.py:910-912`. Target-repo clone passes `None` (trusted by design); only additional-repo path (attacker-influenced hints) uses restricted prefixes — the vulnerable call site is exactly the attacker-reachable one.
- Downgrade discipline: percent-encoding fails closed (never decoded), case mismatch fails closed — verified in source. Remaining precondition (operator-configured aliases + allow-listed observable host) is reflected in exploitability, not severity: success discloses the operator bearer token. Severity High stands.

### VULN-002 (CWE-639, `verify_post.py:190-199` + skill R0–R7) — CONFIRMED (reduced scope), Low (was Medium)
- Reopen mechanism verified: `verify_post.py:37-41` `_REOPEN_VERDICTS`, `post_disposition` `:190-199` reopens on NOT_FIXED/PARTIAL/INCONCLUSIVE. Banner (`:55-80`) frames prose but does not constrain the enum — self-documented residual risk (`:69-72`).
- BUT the "wrapper's job" prose was re-verified empirically, and it partially holds: the verdict is not narrative-driven alone. `vulnhunt-fix-verify/comment_rules.md` R0 requires local code verifiability; R4/R7 reject self-justification and instruction-style claims as `rejected_unverifiable`; R5 acceptance still requires the verifier's own gate evaluation ("An accepted claim does NOT short-circuit any gate"). A bare "not fixed, reopen" comment without supporting code state cannot flip FIXED→NOT_FIXED.
- Residual exploitability: attacker with comment access can induce INCONCLUSIVE (confusing/ambiguous narrative → no verifiable evidence either way) → reopen churn. Impact is issue-state churn, not privilege gain; requires comment access on a closed issue in a verify batch. Severity Low. Co-parameters at this endpoint (`commit`, `no_reopen`, markers) each dispositioned SAFE with file:line in SG-2 INJ/NAV — no gap.

### VULN-003 (CWE-88, harness `clone.py:75,96,104`) — CONFIRMED, Low
- Verified: no `--` separator and no option-like rejection anywhere in harness `clone.py` (read in full); `parse_source_url` (`:10-20`) is split-only, zero validation; `benchmark/run.py:61,124-126` passes JSON-derived `repo_url`/`commit_hash` straight to `clone_at_commit`. `--upload-pack=` RCE pattern is mechanistically sound.
- Downgrade discipline: all 4 git-arg sinks (`remote add`, `fetch`, `clone`, `checkout`) checked — all unguarded. Batch path (`batch/run.py:29-76` allow-list + fullmatch) covers only REPO_LIST.txt, not the benchmark path — confirmed separate, no cross-coverage.
- Gate 2a caveat recorded: attacker = benchmark-JSON supplier; if the invoking operator authors their own JSON, Gate 2a fails and this is Code Quality. Retained as Low under the third-party-benchmark threat model stated in SG-3 INJ.

### VULN-004 (XCLASS-01, `issues_extract.py:200-206`) — CONFIRMED, Medium
- Verified: plain `----- BEGIN/END REPORT -----` markers, content uninterpolated; `_EXTRACTOR_SYSTEM` (`:72-105`) has no data-only instruction for the envelope; no nonce, no nested-marker neutralization. Contrast dedup path (`issues_dedup.py:137-162` nonce envelope + instruction + output allow-list) confirms the mitigation pattern exists but was not applied here.
- Impact bounded: `_llm.py:270-280` tool-less sessions → output steering only (forged/suppressed operator-attributed issues + audit stream), no exec. Medium stands.

### VULN-005 (XCLASS-02, `runner.py:205-212,288-328`) — CONFIRMED, Low
- Verified: `branch_label` fully attacker-controlled on hostile-repo scans; prompt elevates metadata to operator instruction ("use these literal values — do NOT run shell commands to recompute them"). No neutralization. Distinct channel from tree content (code is data-to-scan; metadata arrives as resolved fact) — Gate 3 holds narrowly. Scan-integrity only. Low stands.

### VULN-006 (XCLASS-03, `verify_extract.py:305-324`) — CONFIRMED, Low
- Verified: hints rendered at `:323-324` as ``- `{hint}` `` outside the UNTRUSTED envelope under the trusted annotations header; backticks are formatting, not neutralization; `_neutralize_markers` applied to bodies (`:222,228`) but not hints. R6 substring matching consumes hint text as match-needles, but placement in the trusted region defeats the envelope design. No demonstrated instruction-following — Low stands.

## Mandatory checks
- **SAFE spot-checks (fresh reads):** SG-2 #16 clone argv carries `--` + `_reject_option_like` (agent `clone.py:109,119,249,256`); SG-1 #17/#18 sanitizer is context-matched (`issues_render.py:104-118` html.escape + md metachar escapes; titles are plain-text, anchor strips markup chars). Both hold.
- **Sink-coverage gap check:** grep for redirect sinks (`sendRedirect/response.redirect/Location/res.redirect/window.location/redirect(`) → zero hits (CLI, no HTTP server). Auth-sensitive ops: OAuth redemption (`auth.py:115-148`) mints the operator's own credential — no login/credential-issuance gap.
- **Sibling auth-pattern comparison:** CLI codebase, single trust domain; no handler omits auth while siblings require it. N/A.
- **Comment skepticism:** VULN-002's "wrapper owns authorship" prose re-verified against executable skill rules (R0/R4/R5/R7) — partial defense confirmed empirically, reflected in the Low downgrade, not a prose dismissal.
- **§9 Universal Auth Gap:** N/A — no network-service handlers consuming authentication; tokens are used AS credentials, and no in-scope handler reads/writes cross-principal user data.

## Verdict table

| Finding | Gates complete? | Production-reachable? | Defenses cover attack? | Severity correct? | All call sites checked? | Verdict |
|---|---|---|---|---|---|---|
| VULN-001 (SG-2 #16/#20, CWE-441) | Yes | Yes — verify pre-flight additional-repo clone | No — no dot-normalization (`_url.py:51-77`) | Yes — High (bearer disclosure) | Yes — trusted (`None`) vs restricted call sites distinguished | CONFIRMED |
| VULN-002 (SG-2 #13, CWE-639) | Yes | Yes — `post_disposition` reopen path | Partial — skill R0/R4/R5/R7 requires code evidence; banner does not constrain enum | No — Medium→Low (churn only, needs comment access) | Yes — co-parameters dispositioned SAFE | CONFIRMED (reduced scope, Low) |
| VULN-003 (SG-3 #10, CWE-88) | Yes | Yes — `phase_clone` per benchmark target | No — no `--`, no rejection, split-only parse | Yes — Low (JSON-supplier prerequisite) | Yes — 4/4 git sinks unguarded; batch-path validation confirmed non-covering | CONFIRMED |
| VULN-004 (SG-1 #17/#18, prompt embed) | Yes | Yes — issues-stage extraction | No — plain markers, no nonce/instruction | Yes — Medium (tool-less bounds to output steering) | Yes — dedup path confirmed as non-covering contrast | CONFIRMED |
| VULN-005 (SG-1 #22, prompt literals) | Yes | Yes — every `run_vulnhunt` | No — no neutralization of branch/URL | Yes — Low (hostile-repo scan prerequisite) | Yes — single sink | CONFIRMED |
| VULN-006 (SG-2 #20, R6 hints) | Yes | Yes — every verify run with unresolvable hint | No — backticks only, outside envelope | Yes — Low (no demonstrated instruction-following) | Yes — body path confirmed neutralized, hint path not | CONFIRMED |

Zero FALSE POSITIVEs. 6/6 candidates proceed to Phase 3 (VULN-002 at Low).
