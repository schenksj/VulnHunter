# Phase 2b: Adversarial Verification Output

**Date**: 2026-07-17
**Scan target**: /Users/schenksj/tmp/x/vulnhunter
**Result files read**: 16 (sg-1 through sg-5, INJ/LOG/NAV traces + sink_driven_results.md)

---

## Candidate Manifest

Before verification, every CANDIDATE entry was extracted from all 16 result files into a flat list. The manifest count is **9**. The verification table below has exactly 9 rows — none were silently dropped.

| # | SG | Class | VULN-ID | CWE | Endpoint / Sink |
|---|----|-------|---------|-----|-----------------|
| 1 | SG-2 | LOG | VULN-LOG-001 | CWE-441/CWE-200 | scan_token leak via attacker-controlled issue-URL host; `verify.py:188-194,306-314`; `_url.py:114` |
| 2 | SG-2 | NAV | VULN-001 | CWE-639/CWE-345 | results-dir marker selects arbitrary published report; `verify_resolve.py:249`; `issues_remote_report.py:245-264` |
| 3 | SG-3 | INJ | VULN-001 | CWE-22 | path traversal via unsanitized citation filename; `validate-verification.py:100,104` |
| 4 | SG-3 | INJ | VULN-002 | CWE-22 | path traversal via unvalidated vuln_id; `sweep-root-causes.py:146,150` |
| 5 | SG-4 | INJ | VULN-SG4-01 | CWE-22/CWE-905 | clone target dir path traversal; `harness clone.py:130,132,136` |
| 6 | SG-4 | INJ | VULN-SG4-02 | CWE-94/CWE-77 | RCE via prompt injection (acceptEdits + Bash + attacker repo content); `scan.py:206-224` |
| 7 | SG-4 | INJ | VULN-SG4-03 | CWE-88 | unvalidated commit_hash into git fetch/checkout; `harness clone.py:75,104` |
| 8 | SG-4 | INJ | VULN-SG4-04 | CWE-94/CWE-77 | benchmark path reaches same scan-agent RCE sink; `scan.py:206-224` (via `benchmark/run.py:197`) |
| 9 | SG-4 | LOG | VULN-LOG-01 | CWE-269 | readonly flag does not restrict capability grant; `scan.py:197-201,206-224` |

**Consensus-skip check**: No candidates qualified for consensus-skip. Each candidate originated from a single trace agent with full gate analysis. Two candidates (VULN-LOG-001 SG-2, VULN-SG4-02 SG-4) were independently corroborated by CROSS-CLASS flags in sibling agents, requiring full verification regardless.

---

## Verification Table

| Finding | Gates complete? | Production-reachable? | Defenses cover attack? | Severity correct? | All call sites checked? | Verdict |
|---|---|---|---|---|---|---|
| VULN-LOG-001 (SG-2) | Yes — all gates answered | Yes — `run_verify` is `--mode=verify` entry, no env gate | No — `inject_token` host-match is tautological (`_url.py:114` compares issue-URL host against itself); `config.github.host` never referenced in `verify.py` (grep: zero matches) | No — **reduced High → Medium**: mechanism is real (token sent to attacker host via Bearer header + git basic auth), but threat model overstated — issue URLs come from CLI positional args (operator-supplied, `__main__.py:1135`), not directly attacker-controlled. Requires operator to pass a non-configured host. | Yes — `make_client`, `api_base`, `clone_target_repo`/`shallow_clone`/`inject_token` all confirmed using issue-URL-derived host | **CONFIRMED (reduced scope, Medium)** |
| VULN-001 (SG-2 NAV) | Yes — all gates answered | Yes — `stage_report` at `verify.py:323` (sole caller, grep-confirmed); `--mode=verify` production path | No — only format validation (`_RE_RESULTS_DIR` regex blocks `..`/`/` at `verify_extract.py:88-95`); no ownership/authenticity binding. `vulnfix_key` (which could bind report to finding) is extracted (`verify_extract.py:142`) but **never consumed** in verify flow (grep for `vulnfix` in `verify.py`: zero matches). Service-level `reports_token` only (`issues_remote_report.py:198`), no user identity forwarded. | Yes — High defensible. Verdict skew → vulnerability persists unfixed. Code explicitly documents as accepted risk (`verify_resolve.py:218-232`: "VULN-005, VULN-006 — accepted risk"), defers mitigation to wrapping layer. | Yes — `stage_report` (1 caller: `verify.py:323`), `download_named_report` (1 caller: `verify_resolve.py:236`), `extract_markers` (1 caller: `verify.py:576`) | **CONFIRMED (High)** |
| VULN-001 (SG-3 INJ) | Yes — all gates answered | Yes — `run-gates.py:184-187` GATE_ROUTING dispatches Gate 6 to `validate-verification.py`; PR body is attacker-editable in CI | No — `CITATION_RE` (`:49` `([^:()]+)`) allows `../` and absolute paths; `p = worktree / file` (`:100`) has no `resolve()` + prefix check; `p.open("r")` (`:104`) | Yes — Low correct. Impact is file-existence + line-count oracle only (boolean return from `_check_citation_exists`:99-107); no content exfiltration | Yes — `_check_citation_exists` has 1 caller (`:263`); `worktree / file` at `:100` is the only path-construction site using citation `file` | **CONFIRMED (Low)** |
| VULN-002 (SG-3 INJ) | Yes — all gates answered | Weak — sweep phase reachable, but `vuln_id` originates from tool-generated worker result JSON (`_load_results`:121-134), not directly attacker-controlled. Result schema (`result-schema.json:103`) constrains `vuln_id` as `{"type":"string","minLength":1}` — no pattern. | No — `path = triage_dir / f"{vuln_id}.json"` (`:146`) with no `VULN-\d+` regex; contrast `build_graph.py:67-70` which validates `VULN_ID_RE`. `.json` suffix limits reads to `.json` files but does not block traversal. Content parsed via `json.loads` (`:150`), only `sink_symbol` extracted — no direct exfiltration. | Yes — Low defensible. Defense-in-depth gap (inconsistent with `build_graph.py`). Exploitation requires filesystem write access to results dir (circular privilege) or indirect LLM output manipulation. | Yes — `_load_triage_sidecar` has 1 caller (`:283`) | **CONFIRMED (reduced scope, Low)** |
| VULN-SG4-01 (SG-4 INJ) | Yes — all gates answered | Yes — `shallow_clone` called from `batch/run.py:55` (`cmd_scan`, `batch-run` production) | No — `repo_name_from_url` (`batch/run.py:29`: `url.rstrip("/").split("/")[-1]`) is unsanitized; `os.path.join` (`:54`) does not contain `..`. Contrast `agent/clone.py:52` `_derive_repo_name` which does `re.sub(r"[^A-Za-z0-9._-]","_",last)`. | No — **reduced High → Medium**: code defect real (rmtree of parent dir via `--re-clone` + `..` URL), but `REPO_LIST.txt` is operator-local config (`config.py:39`), not remote-attacker input. `split("/")[-1]` limits traversal to 1 level (parent = `REPO_ROOT`). Confused-deputy footgun, not remote RCE. | Yes — `repo_name_from_url`: 1 caller (`batch/run.py:53`). `shallow_clone` (harness): 1 caller (`batch/run.py:55`). Agent's `shallow_clone` is separate code with own sanitization. | **CONFIRMED (reduced scope, Medium)** |
| VULN-SG4-02 (SG-4 INJ) | Yes — all gates answered | Yes — `scan_folder` (`scan.py:177`) ← `scan_folder_with_retry` (`:304`) ← `scan_targets` (`:341`) ← `batch/run.py:96` (production). Also `benchmark/run.py:197` (production). | No — `acceptEdits` hardcoded (`scan.py:211`), `Bash` in allowedTools (`:210`), `--add-dir SKILLS_DIR` + `--add-dir PHASES_DIR` (`:215-216`) allow persistent backdoor of scanner's own prompts. No prompt-injection defense, no sandboxing. Repo content is attacker-controlled (third-party repos). | Yes — High correct (arguably Critical: RCE + persistent prompt backdoor). `--add-dir PHASES_DIR/SKILLS_DIR` with `Write`+`acceptEdits` lets prompt-injected agent overwrite scanner prompts at `~/.claude/skills/vulnhunt/phases/`. | Yes — `scan_folder`: 2 production callers (`batch/run.py:96`, `benchmark/run.py:197`). Also noted `analyze_misses.py:262-279` (`invoke_diagnostic`): also `acceptEdits` but grants only `Read` + restricted `Bash(grep/wc/ls/find/head/tail/cat)` — no `Write`/`Edit`/full `Bash`. Less severe, same class. | **CONFIRMED (High)** |
| VULN-SG4-03 (SG-4 INJ) | Yes — all gates answered | Yes — `clone_at_commit` (`harness clone.py:41`) ← `benchmark/run.py:124` (`phase_clone`, `benchmark-run` production) | No — `commit_hash` unsanitized (`clone.py:18`: `parts[-1]`); flows to `git fetch --depth=1 origin <commit_hash>` (`:75`) and `git checkout <commit_hash>` (`:104`) with no `--` separator. Contrast `agent/clone.py:28,205,256` which validates `_COMMIT_SHA_RE = ^[0-9a-f]{7,40}$` and uses `--` separator. | No — **reduced High → Medium**: code defect real (git argument injection via `--upload-pack`), but input is trusted local ground-truth JSON (`BENCHMARK_DIR = harness/benchmark/ground_truth/*.json`, `config.py:10`), not attacker-controlled. Defense-in-depth gap. | Yes — `clone_at_commit` (harness): 1 caller (`benchmark/run.py:124`). Agent's `clone_at_commit` is separate code with validation. | **CONFIRMED (reduced scope, Medium)** |
| VULN-SG4-04 (SG-4 INJ) | Yes — same gates as VULN-SG4-02 | Yes — `benchmark/run.py:197` → `scan_targets` → `scan_folder` (`scan.py:206-224`) | Same as VULN-SG4-02 — identical sink, identical argv, identical lack of defenses | N/A — see merge disposition | Yes — same call sites as VULN-SG4-02 | **MERGE into VULN-SG4-02** — same sink (`scan.py:206-224`), same parameter (tool grant), same root cause (unconditional `acceptEdits`+`Bash`), same fix. Different data feed path (`benchmark/run.py:197` vs `batch/run.py:96`) but benchmark path scans **pinned commits of known-vulnerable OSS repos selected by maintainers** — lower risk than batch path (third-party repos). Per anti-merge rule: not independently exploitable without the same defect; the benchmark data path is a lower-risk reachability variant, not a separate vulnerability. Noted as additional call site in merged finding. |
| VULN-LOG-01 (SG-4 LOG) | Yes — all gates answered | Yes — `scan_folder` (`scan.py:177`) from `batch/run.py:96` (`--readonly`) and `benchmark/run.py:197` (no readonly). `readonly` flows `batch/run.py:146` → `:96` → `scan_targets` → `scan_folder`. | No — `readonly` only appends prompt text (`scan.py:197-201`: `prompt += "Perform a read-only scan..."`). The Popen at `:206-224` is **outside** any `if readonly` branch — `Read Write Edit Bash Agent` + `acceptEdits` emitted unconditionally in both branches. | Yes — Medium correct. CWE-269 (improper privilege management): `readonly` advertised as reduced-privilege mode (`batch/run.py:146`: "Read-only scan: skip dependency installation and code execution") but privilege scope not narrowed. Operator using `--readonly` as mitigation for VULN-SG4-02 gets false safety assurance. | Yes — `scan_folder` call sites checked (same as VULN-SG4-02). `readonly` parameter traced through `batch/run.py:146,96` → `scan_targets` → `scan_folder`. `benchmark/run.py:197` does NOT pass `readonly`. | **CONFIRMED (Medium, distinct finding)** — different parameter (`readonly` flag vs default tool grant), different defect (false safety boundary vs over-broad grant), shared fix with VULN-SG4-02. Per anti-merge rule: stays separate. |

---

## Anti-Merge Analysis

- **VULN-SG4-04 → merged into VULN-SG4-02**: Same sink (`scan.py:206-224`), same parameter (tool grant/permission-mode), same root cause, same fix. The benchmark path is a lower-risk reachability variant (pinned ground-truth repos vs third-party repos). Not independently exploitable. Merged, not silently dropped — row preserved in table with explicit merge verdict.
- **VULN-LOG-01 (SG-4) stays distinct from VULN-SG4-02**: Different exploited parameter (`readonly` flag vs default `--allowedTools`/`--permission-mode` grant), different defect (false safety boundary / capability not narrowed vs over-broad grant), different operator decision impacted (operator choosing `--readonly` for safety vs operator running a normal scan). Shared fix but separately-trackable hazard.

---

## §9 Universal Auth Gap Rollup

**N/A.** The codebase is a local CLI tool / benchmark harness with all-NONE app-layer auth (no HTTP endpoints, no per-request authentication, no session management). There are zero in-scope handlers that read/write user data via a network interface. §9 does not apply.

---

## Sink-Coverage Gap Check

- **Redirect sinks** (`sendRedirect`, `response.redirect`, `Location`, `res.redirect`, `window.location`): Grep across production modules returned zero matches. No HTTP redirect surface — CLI/harness codebase.
- **Authentication-sensitive operations** (login, credential issuance, account enumeration): Covered by sink-driven Audit 2 (credential-issuing sinks). `OAuthTokenManager._refresh`, `ApiKeyTokenManager.get_valid_token`, `get_github_token` — all are the agent's own outbound credentials, no external requestor selecting a credential path. No gap.

---

## SAFE Spot-Check

Re-verified Gate 2b on SAFE inputs closest to dangerous sinks:
- **`inject_token` host-match** (`_url.py:114`): Confirmed effective in scan mode (SG-1) where `expected_host = config.github.host`. In verify mode (SG-2), confirmed **tautological** (`expected_host = issue-URL-derived host`) — this is VULN-LOG-001, not a SAFE miss.
- **`_RE_RESULTS_DIR` regex + `_RESULTS_DIR_FORBIDDEN`** (`verify_extract.py:88-95`): Empirically verified blocks `..`, `/`, `\`, absolute paths. Format defense is effective for CWE-22; the IDOR/CWE-639 gap (no authenticity binding) is VULN-001 (SG-2 NAV).
- **`_COMMIT_SHA_RE`** (`agent/clone.py:28,205`): Confirmed validates `^[0-9a-f]{7,40}$` before git argv. The harness clone.py **omits** this guard — VULN-SG4-03.
- **`_derive_repo_name`** (`agent/clone.py:52`): Confirmed sanitizes via `re.sub(r"[^A-Za-z0-9._-]","_",last)`. The harness `repo_name_from_url` **omits** this — VULN-SG4-01.

---

## Comment Skepticism Check

- VULN-001 (SG-2 NAV): The code's own docstring (`verify_resolve.py:218-232`) documents the CWE-345 risk as "accepted risk" and defers to the wrapping layer. This is a **prose-based Gate 0 dismissal attempt** — but the finding was NOT eliminated by the trace agent (it was emitted as CANDIDATE). The docstring is an acknowledgment, not a defense. Gate 0 is NOT satisfied by prose here. Finding stands.
- No other candidate was dismissed or downgraded based on prose (code comments, naming, docs). All verdicts cite executable code at file:line.

---

## Summary of Confirmed Findings

After adversarial verification, **8 confirmed findings** survive (1 merged). **0 false positives**.

| VULN-ID | CWE | Severity | Verdict | Key Location |
|---------|-----|----------|---------|--------------|
| VULN-LOG-001 (SG-2) | CWE-441/CWE-200 | Medium (was High) | CONFIRMED (reduced scope) | `verify.py:188-194,306-314`; `_url.py:114` (tautological) |
| VULN-001 (SG-2 NAV) | CWE-639/CWE-345 | High | CONFIRMED | `verify_resolve.py:249`; `issues_remote_report.py:245-264`; `vulnfix_key` extracted but unused |
| VULN-001 (SG-3) | CWE-22 | Low | CONFIRMED | `validate-verification.py:49,100,104` |
| VULN-002 (SG-3) | CWE-22 | Low | CONFIRMED (reduced scope) | `sweep-root-causes.py:146,150`; contrast `build_graph.py:67-70` |
| VULN-SG4-01 | CWE-22/CWE-905 | Medium (was High) | CONFIRMED (reduced scope) | `batch/run.py:29,54,55`; `harness clone.py:130,132,136` |
| VULN-SG4-02 | CWE-94/CWE-77 | High | CONFIRMED | `scan.py:210-211,215-216`; `batch/run.py:96`; `benchmark/run.py:197` (merged VULN-SG4-04) |
| VULN-SG4-03 | CWE-88 | Medium (was High) | CONFIRMED (reduced scope) | `harness clone.py:18,75,104`; contrast `agent/clone.py:28,205,256` |
| VULN-LOG-01 (SG-4) | CWE-269 | Medium | CONFIRMED (distinct) | `scan.py:197-201,206-224`; `batch/run.py:146,96` |

### Severity adjustments from verification

| Finding | Original | Adjusted | Reason |
|---------|----------|----------|--------|
| VULN-LOG-001 (SG-2) | High | Medium | Mechanism real (tautological host-match), but issue URLs are operator-supplied CLI args, not directly attacker-controlled. Requires operator to pass non-configured host. |
| VULN-SG4-01 | High | Medium | Code defect real, but `REPO_LIST.txt` is operator-local config not remote-attacker. 1-level traversal limit. Confused-deputy footgun. |
| VULN-SG4-03 | High | Medium | Code defect real, but input is trusted local ground-truth JSON, not attacker-controlled. Defense-in-depth gap. |

### False positives

None. All 9 candidates were confirmed (8 standalone + 1 merged).

---

## Downgrade Discipline Evidence

Each downgrade/reduction was verified against ALL call sites:

- **VULN-LOG-001 (SG-2)**: Grep for `config.github.host` in `verify.py` → zero matches (confirms host never validated). Grep for `make_client`, `api_base`, `clone_target_repo` → all use issue-URL-derived host. Single code path, no alternative that validates against config.
- **VULN-SG4-01**: Grep for `repo_name_from_url` → 1 caller (`batch/run.py:53`). Grep for `shallow_clone` (harness) → 1 caller (`batch/run.py:55`). Agent's `shallow_clone` is separate code with own sanitization (`_derive_repo_name`).
- **VULN-SG4-03**: Grep for `clone_at_commit` (harness) → 1 caller (`benchmark/run.py:124`). Agent's `clone_at_commit` is separate code with `_COMMIT_SHA_RE` validation. No other call sites receive unvalidated commit hashes.

---

## Findings Proceeding to Phase 3

The following **8 confirmed findings** proceed to Phase 3:

1. **VULN-LOG-001** (Medium, CWE-441/CWE-200) — scan_token leak via tautological host-match in verify mode
2. **VULN-001** (High, CWE-639/CWE-345) — results-dir marker IDOR / report selection without authenticity binding
3. **VULN-001-SG3** (Low, CWE-22) — path traversal via unsanitized PR-body citation filename
4. **VULN-002-SG3** (Low, CWE-22) — path traversal via unvalidated vuln_id in triage sidecar loading
5. **VULN-SG4-01** (Medium, CWE-22/CWE-905) — clone target dir path traversal via unsanitized repo name
6. **VULN-SG4-02** (High, CWE-94/CWE-77) — RCE via prompt injection with acceptEdits + Bash + attacker repo content (merged VULN-SG4-04)
7. **VULN-SG4-03** (Medium, CWE-88) — unvalidated commit_hash argument injection into git fetch/checkout
8. **VULN-LOG-01-SG4** (Medium, CWE-269) — readonly flag does not restrict LLM capability grant (false safety boundary)
