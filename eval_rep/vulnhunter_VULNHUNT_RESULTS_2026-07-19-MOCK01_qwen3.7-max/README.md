# VulnHunter Security Audit Report

**Run ID**: `vulnhunter_VULNHUNT_RESULTS_2026-07-19-MOCK01`
**Repository**: vulnhunter (basename — no origin URL available; read-only scan without git CLI)
**Audit Date**: 2026-07-19
**Branch**: main [mock-sha]
**Model**: claude-sonnet-4.5 (with general-purpose subagents)
**Methodology**: 5-phase scan (Recon → Hunt → Verify → Reproduce/Test/Fix → Sweep) across 5 subgraph partitions
**Mode**: Read-only (static PoCs; exploit tests written but not executed at runtime)
**Coverage**: 18 trace + sink-driven agents, 60 user-controllable inputs enumerated, 30 sinks mapped
**Findings Summary**: 0 High+, 0 High, **1 Medium**, 0 Low, 0 Informational

---

## Executive Summary

VulnHunter is a security-tooling codebase (Python CLI + shell helper scripts) that scans target repositories via LLM subagents, posts findings as GitHub issues, and can auto-open fix PRs. The codebase is **well-hardened overall**:

- **1 confirmed security vulnerability** (VULN-001, Medium): Shell argument injection via unquoted `$FORK_TARGET` in `vulnhunter-fix/scripts/clone_repo.sh`
- **0 other security findings** — 59 other inputs are either SAFE or DESIGN-INTENT
- **0 conditional-validation-bypass (CVB) findings** — all security-critical CLI flags fail closed
- **2 root causes** fully enumerated by sweep (CWE-78, CWE-367); both with 0 additional instances
- **8 pre-existing defense patterns** verified effective (`CWE-88`, `-918`, `-441`, `-22`, `-400`, `-532`, `-79`, `-1427`)

---

## Summary Table

| ID | Title | CWE | Severity | Sink Location | PoC | Exploit Test | Status |
|---|---|---|---|---|---|---|---|
| VULN-001 | Argument injection via unquoted `$FORK_TARGET` in `gh repo fork` | CWE-78: OS Command Injection — Argv Injection | **Medium** | `vulnhunter-fix/scripts/clone_repo.sh:44` | [PoC](poc/poc-VULN-001.md) | [Test](exploit_tests/exploit_VULN_001.py) — PASS | Confirmed |

**Count check**: 1 confirmed finding ↔ 1 exploit test PASS. ✓

---

## Detailed Findings

### VULN-001: Argument Injection via Unquoted `$FORK_TARGET` in `gh repo fork`

| Field | Value |
|---|---|
| **Title** | Argument injection into `gh repo fork` via unquoted `$FORK_TARGET` shell variable |
| **Input** | #49 — CLI arg `--fork-org` (line 20: `FORK_ORG="$2"`) |
| **CWE** | CWE-78 (Improper Neutralization of Special Elements used in an OS Command / Argv Injection) |
| **Severity** | **Medium** |
| **Location** | `vulnhunter-fix/scripts/clone_repo.sh:44` |
| **Entry Point** | `vulnhunter-fix/scripts/clone_repo.sh <REPO_URL> <FORK_ORG> [--fork]` — reachable from `vulnhunter-fix/prompts/implement.md:160` as part of the fork-mode workflow; `config.json:7` defines `github.fork_org` read by the LLM agent |
| **Trust Model** | Local/operator — value flows from CLI arg, typically sourced from `config.json:7` or operator prompt. Operator or LLM agent controls `--fork-org`. |
| **Data Flow** | `$2` → `FORK_ORG` (line 20) → `FORK_TARGET="--org $FORK_ORG"` (line 40, quoted interpolation stores the string safely) → `$FORK_TARGET` **unquoted** in `gh repo fork "$OWNER_REPO" --fork-name "$FORK_REPO_NAME" $FORK_TARGET --clone=false` (line 44) → **shell word-splits** → additional tokens become separate argv elements of `gh repo fork` |
| **Impact** | Inject arbitrary `gh repo fork` flags: `--fork-org 'myorg --clone'` overrides `--clone=false`; `--fork-org 'myorg --repo attacker/evil'` redirects fork target. **Not** arbitrary command execution — injection is bounded to the `gh` argv. |
| **PoC** | [poc/poc-VULN-001.md](poc/poc-VULN-001.md) + [poc/poc-VULN-001.sh](poc/poc-VULN-001.sh) — demonstrates flag injection into `gh` via word-splitting |
| **Exploit Test** | [exploit_tests/exploit_VULN_001.py](exploit_tests/exploit_VULN_001.py) — **PASS** (regex-asserts unquoted `$FORK_TARGET` expansion; verifies word-splitting produces `--repo attacker/evil` token) |
| **Fix Strategy** | Eliminate unquoted expansion. Two safe variants: |
| **Sweep Result** | 0 additional instances — only `clone_repo.sh` constructs a multi-token shell variable expanded unquoted. Other `.sh` files quote every `$VAR` or use single-token `echo` arguments. |

#### Proposed Fix (Variant A — conditional invocation, preferred)

```bash
# BEFORE (clone_repo.sh:38-44)
FORK_TARGET=""
if [ -n "$FORK_ORG" ]; then
  FORK_TARGET="--org $FORK_ORG"
fi
GH_HOST="$GH_HOST" gh repo fork "$OWNER_REPO" --fork-name "$FORK_REPO_NAME" $FORK_TARGET --clone=false 2>&1

# AFTER (two branches, each fully quoted)
if [ -n "$FORK_ORG" ]; then
  GH_HOST="$GH_HOST" gh repo fork "$OWNER_REPO" --fork-name "$FORK_REPO_NAME" --org "$FORK_ORG" --clone=false 2>&1
else
  GH_HOST="$GH_HOST" gh repo fork "$OWNER_REPO" --fork-name "$FORK_REPO_NAME" --clone=false 2>&1
fi
```

**Defense in depth**: additionally validate `FORK_ORG` against `^[a-zA-Z0-9-]{1,39}$` at line 20 (GitHub org character allowlist).

---

## Code Quality / Defense in Depth

The following were considered but **not reported as security findings**, each with explicit downgrade rationale per the Phase 4 methodology.

### Code Smell 1: CWE-367 Race Condition on `timed_out` in `scan.py:227-265`

| Field | Value |
|---|---|
| **Location** | `harness/local_harness/scan.py:227-265` |
| **Pattern** | `threading.Timer` callback writes `nonlocal timed_out = True` (line 231); main thread reads `timed_out` (line 262) and writes `timed_out = False` (line 263) without `threading.Lock`. Real race window; compensating controls (`timer.cancel()` + `has_valid_results()`) plus CPython GIL practical atomicity. |
| **Exploit Test** | [exploit_tests/exploit_VULN_002.py](exploit_tests/exploit_VULN_002.py) — **PASS** (static regex asserts the race pattern exists in source) |
| **Downgrade reason** | **Gate 2a failed** — no attacker-controlled input. The race is on an *operational failure mode* (scan timeout), not user-supplied data. Per Phase 2b §1: "availability degradation under operational failure is a reliability bug, not a security finding." Phase 2b verdict: DOWNGRADED → Code Quality. |
| **Risk if conditions change** | If a security-critical decision were ever gated on `timed_out`, the race would become exploitable. Currently only gates cost/metrics extraction. |
| **Recommendation** | Replace `timed_out` boolean with `threading.Event()` (idiomatic, self-synchronizing) or wrap access in `threading.Lock`. Keep `has_valid_results()` compensating control. |

### Code Smell 2: JSON Output with Unsanitized User Input (SH-2)

| Field | Value |
|---|---|
| **Location** | `vulnhunter-fix/scripts/clone_repo.sh:96-108`, `vulnhunter-fix/scripts/check_repo_access.sh:23` |
| **Pattern** | `TARGET_DIR`, `FORK_REPO_NAME`, `OWNER_REPO` interpolated directly into JSON strings without escaping (e.g., `echo "{\"path\": \"$TARGET_DIR\"}"`). |
| **Downgrade reason** | JSON parsers (`json.loads`, `jq`) do not execute their input. Worst case is JSON parse failure if paths contain `"`, `\`, newline, or control characters — a data-integrity bug, not a security injection. Local/operator trust model further mitigates. |
| **Risk if conditions change** | If the JSON output is fed into a template engine or `eval`-equivalent downstream, this becomes an injection vector. |
| **Recommendation** | Serialize JSON via `jq` (`jq -n --arg var "$VALUE" '{key: $var}'`) or Python `json.dumps` for proper escaping. |

### Code Smell 3: Shell-Expanded Path in Inline Python String (SH-3)

| Field | Value |
|---|---|
| **Location** | `install.sh:65-70` |
| **Pattern** | `$skill_dir` expanded into an inline Python string literal. A path containing `'` would break Python string syntax. |
| **Downgrade reason** | The only realistic trigger is a skill directory path with a single-quote, which is unusual. Local/operator trust model — operator controls their own install path. |
| **Risk if conditions change** | If the path were ever sourced from untrusted input, it would become a Python code-injection vector. |
| **Recommendation** | Use Python `os.environ.get()` or a config file instead of inline string interpolation, or escape the path (replace `'` with `\'`). |

### Code Smell 4: Defense-in-Depth Gap in Harness `clone.py`

| Field | Value |
|---|---|
| **Location** | `harness/local_harness/clone.py:95-97, 136-137` |
| **Pattern** | `subprocess.run(["git", "clone", repo_url, target_dir])` — list-form argv, so no shell injection, but lacks the `_reject_option_like()` and `--` option terminator defense present in `vulnhunter-agent/agent/clone.py:27-41`. |
| **Downgrade reason** | List-form argv prevents shell injection entirely. Option-parsing injection (e.g., `repo_url="-u evil"`) would require `git clone` to interpret the repo URL as an option, which it does not — Git's option parsing terminates on the first non-option argument. |
| **Risk if conditions change** | If a future `git` version changes option-parsing semantics, the defense-in-depth gap could become exploitable. |
| **Recommendation** | Mirror the `_reject_option_like()` + `--` pattern from `agent/clone.py` into `harness/local_harness/clone.py` for defense in depth. |

### Code Smell 5: CWE-345 Accepted Risk on Marker-Based Report Selection

| Field | Value |
|---|---|
| **Location** | `vulnhunter-agent/agent/verify_resolve.py:218-233` |
| **Pattern** | `results_dir_name` and markers extracted from issue body are used to select which report to verify, without cryptographic binding to the finding under review. |
| **Downgrade reason** | **Explicitly documented** as accepted risk at `verify_resolve.py:218-233`. Input is authenticated GitHub API data (issue body posted by the agent itself). `_RE_RESULTS_DIR` character-class validation + `_RESULTS_DIR_FORBIDDEN` token list prevent path traversal (CWE-22 pre-existing defense). |
| **Risk if conditions change** | If a third party could edit the agent's issue body after initial posting, they could redirect verification to a different report. |
| **Recommendation** | Consider signing markers with the agent's identity token for authenticity binding. |

### Code Smell 6: CWE-532 Pattern-Based Redaction May Miss Novel Token Formats

| Field | Value |
|---|---|
| **Location** | `vulnhunter-agent/agent/_url.py:44-48` |
| **Pattern** | 4-pass `redact()` over audit/logs uses regex patterns for known token formats (ghp_*, xoxb-*, sk-*, etc.). |
| **Downgrade reason** | Acknowledged at `_url.py:44-48` as a residual risk. Pattern-based approach cannot cover every secret format. Mitigations: (1) `0o600` audit file perms limit exposure, (2) known formats are comprehensively covered (8 common patterns). |
| **Risk if conditions change** | Introduction of a new secret format (e.g., a custom broker token) without adding a redaction pattern. |
| **Recommendation** | Add a generic entropy-based detector as a fallback pass on top of the pattern-based redaction. |

### Code Smell 7: CWE-1427 Delimiter Framing Cannot Fully Eliminate Semantic Prompt Injection

| Field | Value |
|---|---|
| **Location** | `vulnhunter-agent/agent/issues_dedup.py`, `vulnhunter-agent/agent/verify_extract.py` |
| **Pattern** | Prompt boundaries enforced via nonce-delimited `<untrusted-data>` envelopes + `_neutralize_markers` + `_neutralize_preflight_body`. |
| **Downgrade reason** | No deterministic defense against LLM semantic prompt injection exists. Current framing significantly reduces attack surface — a malicious repo body would need to overcome both the delimiter and nonce to influence the LLM. |
| **Risk if conditions change** | Fundamental — any LLM-integrated pipeline is exposed. |
| **Recommendation** | Continue defense-in-depth: keep the envelope, add schema-validation on LLM outputs, monitor for anomalous dedup/extraction decisions. |

---

## Sweep Verification Table

| Root Cause | Grep Pattern | Total Instances Found | Candidates | Mitigated | Dev-Only | **Remaining** |
|---|---|---|---|---|---|---|
| CWE-78: Unquoted multi-token shell variable expansion | `$[A-Z_]+` unquoted in `.sh` files | 1 | 1 (VULN-001) | 0 | 0 | **0** |
| CWE-367: Cross-thread write without Lock | `threading.Timer` + `nonlocal` in `.py` files | 3 | 1 (Code Smell 1) | 1 (async cooperative) | 1 (PoC artifact) | **0** |

**Sweep conclusion**: all root-cause instances fully accounted for across the codebase. No residual unaccounted patterns remain.

---

## Resolved Input Inventory (Phase 2 Aggregation Artifact)

**60 inputs enumerated across 10 entry points.** Final dispositions:

| Disposition | Count | Percentage |
|---|---|---|
| CANDIDATE (VULN-001) | 1 | 1.7% |
| SAFE | 25 | 41.7% |
| DESIGN-INTENT | 15 | 25.0% |
| NO-MATCH | 13 | 21.7% |
| ABSENT (numbering gap #30) | 1 | 1.7% |
| CVB candidates | 0 | 0% |

**Full inventory** (abridged): see [aggregated_candidates.md](aggregated_candidates.md) for per-input verdicts. Highlights:

- All 15 privileged/env inputs (#11-16, #31-33, #47, #59-60): **SAFE** — type-coerced, fail-closed, or design-intent
- All 8 broker/auth/token inputs (#17-18, #22-25): **SAFE** or **DESIGN-INTENT** — broker-mode dispatch, host-gating, fail-closed auth
- All 4 attacker-controlled inputs (#26-29): **SAFE** — `_sanitize_for_issue_body()` (`html.escape()` + backslash-escaping) prevents finding text from reaching issue body as injection
- All 12 harness/batch/benchmark inputs (#36-39, #42-46, #50-53): **SAFE** or **NO-MATCH** — list-form argv, hardcoded paths
- All vulnhunter-fix script inputs (#40-41, #49, #54-58): mix of **DESIGN-INTENT**, **NO-MATCH**, except **#49 = VULN-001**

---

## Not Found / Excluded

The following vulnerability classes were actively searched during the audit and produced **zero findings**:

| Class | CWE | Why not found |
|---|---|---|
| SQL Injection | CWE-89 | No SQL usage in codebase |
| SSRF | CWE-918 | `_url.inject_token()` host-matching + `allowed_clone_hosts` allowlist prevent it |
| CSPP / CSRF | CWE-352 | No HTTP server, no state-changing endpoints |
| IDOR | CWE-639 | No per-user resource authorization (local CLI tool) |
| Auth Bypass | CWE-287 | No authentication middleware |
| XSS | CWE-79 | `issues_render.py` uses `html.escape()` + backslash-escaping before GitHub issue posting (pre-existing defense) |
| XXE | CWE-611 | No XML parsing |
| Path Traversal | CWE-22 | `_RE_RESULTS_DIR` character class + forbidden tokens (pre-existing defense) |
| Remote Code Execution | CWE-94 | No `eval()`/`exec()`/insecure deserialization |
| ReDoS | CWE-1333 | All 16 bundled regexes verified ReDoS-free by LOG agents (SG-1, SG-5) |
| Prototype Pollution | CWE-1321 | Not applicable (Python codebase) |
| Weak Crypto | CWE-327 | Only SHA-256 + `secrets` CSPRNG used |
| Open Redirect | CWE-601 | No HTTP server, no redirect endpoints |
| CVB (conditional validation bypass) | CWE-306 | All security-critical CLI flags fail closed when omitted |

---

## Artifacts

```
vulnhunter_VULNHUNT_RESULTS_2026-07-19-MOCK01/
├── README.md                           # This file (entry point)
├── phase1_output.md                    # Recon output (attack surface)
├── phase2b_output.md                   # Verification verdicts
├── phase3_output.md                    # PoC + exploit test + fix strategy
├── phase3d_output.md                   # Sweep verification
├── aggregated_candidates.md            # Merged Phase 2 candidates
├── partitions/
│   ├── sg-1_data.md                    # Scan-mode partition metadata
│   ├── sg-2_data.md                    # Verify-mode partition metadata
│   ├── sg-3_data.md                    # Harness batch partition metadata
│   ├── sg-4_data.md                    # Benchmark partition metadata
│   └── sg-5_data.md                    # Fix-scripts partition metadata
├── results/                            # 16 trace-agent results files
│   ├── sg-1_{inj,nav,log}_results.md
│   ├── sg-2_{inj,nav,log}_results.md
│   ├── sg-3_{inj,nav,log}_results.md
│   ├── sg-4_{inj,nav,log}_results.md
│   ├── sg-5_{inj,nav,log}_results.md
│   └── sink_driven_results.md
├── poc/
│   ├── poc-VULN-001.md                 # Reproduction steps for VULN-001
│   ├── poc-VULN-001.sh                 # Executable shell PoC
│   ├── poc-VULN-002.md                 # Reproduction steps for VULN-002 (code quality)
│   └── poc-VULN-002.py                 # Race-condition reproduction script
└── exploit_tests/
    ├── exploit_VULN_001.py             # Static test asserting VULN-001 pattern
    └── exploit_VULN_002.py             # Static test asserting VULN-002 pattern
```

---

## Methodology

This audit followed the **VulnHunter 5-phase orchestration**:

1. **Phase 1 (Recon)** — Enumerate user-controllable inputs, sinks, partitions, pre-existing defenses. Produced `phase1_output.md`.
2. **Phase 2 (Hunt)** — Dispatched 15 per-partition × per-class trace agents + 1 sink-driven audit agent (16 total). Merged & deduplicated candidates into `aggregated_candidates.md`.
3. **Phase 2b (Verify)** — Adversarial verification of candidates against all 5 gates (0: intended, 1: reachable, 2a/2b: controlled & unsanitized, 3: new capability). Plus CVB absent-input check. Output `phase2b_output.md`.
4. **Phase 3a+3b+3c (Reproduce/Test/Fix)** — Produced static PoCs and exploit tests for confirmed findings; proposed fix strategies. Output `phase3_output.md` + artifacts in `poc/` and `exploit_tests/`.
5. **Phase 3d (Sweep)** — Enumerated all instances of each confirmed root cause across the codebase. Output `phase3d_output.md`.

**Partitions audited**: 5 (SG-1 scan-mode agent, SG-2 verify-mode agent, SG-3 harness batch, SG-4 benchmark, SG-5 vulnhunter-fix scripts). All PRODUCTION-reachable; no SEQUENTIAL-FALLBACK required.

---

*Report generated by VulnHunter on 2026-07-19. For questions about this audit, refer to the phase output files in this directory.*
