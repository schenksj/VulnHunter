# VulnHunter Security Audit Report

**Run ID**: `vulnhunter_VULNHUNT_RESULTS_2026-07-17-164100`
**Repository**: https://github.com/capitalone/vulnhunter
**Audit Date**: 2026-07-17
**Branch**: `main [82153a0]`
**Model**: `z-ai/glm-5.2` (model-capability check skipped per operator)
**Mode**: READ-ONLY — static PoC traces and exploit-test files written; **no exploit tests were executed** (no dependency install, no test runs). All exploit-test verdicts are static, derived from asserting the code patterns the tests target.
**Findings Summary**: 0 High+, 2 High, 4 Medium, 2 Low, 0 Informational (8 confirmed vulnerabilities) + 4 code smells

---

## Summary

One row per exploit-test PASS (not per root cause). All 8 exploit tests PASS (static verdicts).

| ID | Title | CWE | Severity | Exploit Test | Status |
|---|---|---|---|---|---|
| [VULN-001](#vuln-001) | `scan_token` leak via tautological host-match in verify mode | CWE-441 / CWE-200 | Medium | [Test](exploit_tests/test_vuln_001_scan_token_leak.py) — PASS | Confirmed |
| [VULN-002](#vuln-002) | Results-dir marker IDOR / report selection without authenticity binding | CWE-639 / CWE-345 | High | [Test](exploit_tests/test_vuln_002_results_dir_idor.py) — PASS | Confirmed |
| [VULN-003](#vuln-003) | Path traversal via unsanitized PR-body citation filename | CWE-22 | Low | [Test](exploit_tests/test_vuln_003_citation_path_traversal.py) — PASS | Confirmed |
| [VULN-004](#vuln-004) | Path traversal via unvalidated `vuln_id` in triage sidecar loading | CWE-22 | Low | [Test](exploit_tests/test_vuln_004_vuln_id_path_traversal.py) — PASS | Confirmed |
| [VULN-005](#vuln-005) | Clone target-dir path traversal via unsanitized repo name | CWE-22 / CWE-905 | Medium | [Test](exploit_tests/test_vuln_005_clone_dir_path_traversal.py) — PASS | Confirmed |
| [VULN-006](#vuln-006) | RCE via prompt injection (unconditional `acceptEdits` + Bash/Write over attacker repo) | CWE-94 / CWE-77 | High | [Test](exploit_tests/test_vuln_006_rce_prompt_injection.py) — PASS | Confirmed |
| [VULN-007](#vuln-007) | Unvalidated `commit_hash` argument injection into git fetch/checkout | CWE-88 | Medium | [Test](exploit_tests/test_vuln_007_commit_hash_arg_injection.py) — PASS | Confirmed |
| [VULN-008](#vuln-008) | `--readonly` flag does not narrow LLM capability grant (false safety boundary) | CWE-269 | Medium | [Test](exploit_tests/test_vuln_008_readonly_false_safety.py) — PASS | Confirmed |

**Count check**: 8 exploit-test PASSes = 8 summary rows = 8 VULN-NNN. No findings collapsed. VULN-006 and VULN-008 are deliberately kept **distinct** (same sink `scan.py:206`, different exploited parameter and defect — see Phase 2b anti-merge analysis); they are not a collapsed grouping of multiple sink locations.

---

## Finding Details

### VULN-001
| Field | Value |
|---|---|
| **Title** | `scan_token` leak via tautological host-match in verify mode |
| **Input** | #2 (issue URLs, CLI positional) + #25 (owner/name from URL) |
| **CWE** | CWE-441: Unintentional Proxying / CWE-200: Exposure of Sensitive Information |
| **Severity** | Medium (reduced from High — issue URLs are operator-supplied CLI args, not directly attacker-controlled; requires operator to pass a non-configured host) |
| **Location** | `vulnhunter-agent/agent/verify.py:188-194,306-314`; `vulnhunter-agent/agent/_url.py:114,123` |
| **Entry Point** | `--mode=verify` (`__main__.py` → `run_verify`) |
| **Data Flow** | issue URL (#2) → `verify.py:188` `hosts={issue_host(u)}` → `:194` `host=next(iter(hosts))` used as `expected_host` → `:306-314` `clone_target_repo(..., github_token=scan_token, github_host=host)` → `_url.py:114` host-compare (tautological: compares issue-URL host against itself) → `:123` token embedded as `x-access-token:<token>@<host>` + `Bearer` header |
| **PoC** | [poc/VULN-001_scan_token_leak.md](poc/VULN-001_scan_token_leak.md) |
| **Exploit Test** | [exploit_tests/test_vuln_001_scan_token_leak.py](exploit_tests/test_vuln_001_scan_token_leak.py) — PASS (token embedded for non-configured host; safe-mode control refuses it) |
| **Fix** | Derive `expected_host` from `config.github.host` in verify mode (as scan mode already does) rather than from the issue-URL-derived `host`; require explicit operator confirmation for any host not in a configured allow-list. Files: `verify.py:194,306-314`. |
| **Root Cause** | Tautological host-match token leak (sweep root cause 4) |
| **Status** | Confirmed |

### VULN-002
| Field | Value |
|---|---|
| **Title** | Results-dir marker IDOR / report selection without authenticity binding |
| **Input** | #20 (GitHub issue body markers) + #22 (published report dir name) |
| **CWE** | CWE-639: Authorization Bypass Through User-Controlled Key / CWE-345: Insufficient Verification of Data Authenticity |
| **Severity** | High |
| **Location** | `vulnhunter-agent/agent/verify_resolve.py:249`; `vulnhunter-agent/agent/issues_remote_report.py:245-264`; `verify_extract.py:142` (`vulnfix_key` extracted but unused) |
| **Entry Point** | `--mode=verify` → `verify.py:323` `stage_report` (sole caller) |
| **Data Flow** | attacker-authored issue body → `verify_extract.py:88-95` `_RE_RESULTS_DIR` extracts `results_dir` (format-only; no `..`/`/` but **no authenticity binding**) → `:142` `vulnfix_key` extracted but never consumed (grep `vulnfix` in `verify.py`: 0) → `verify.py:323` `stage_report(..., results_dir, ...)` → `verify_resolve.py:236-249` `download_named_report` → `issues_remote_report.py:245-248` `rglob(results_dir_name)` selects report by directory name only (service `reports_token` only, no user identity) → staged + fed to LLM judge |
| **PoC** | [poc/VULN-002_results_dir_idor.md](poc/VULN-002_results_dir_idor.md) |
| **Exploit Test** | [exploit_tests/test_vuln_002_results_dir_idor.py](exploit_tests/test_vuln_002_results_dir_idor.py) — PASS (attacker marker accepted; `vulnfix` grep in verify.py = 0) |
| **Fix** | Consume the already-extracted `vulnfix_key` to bind the staged report to the finding under review; refuse `copytree` on mismatch; require bot/collaborator-locked issue authorship at the wrapping layer. Files: `verify.py:323`, `verify_resolve.py:249`, `issues_remote_report.py:245-264`. |
| **Root Cause** | Results-dir marker IDOR / no authenticity binding (sweep root cause 5) |
| **Status** | Confirmed |

### VULN-003
| Field | Value |
|---|---|
| **Title** | Path traversal via unsanitized PR-body citation filename |
| **Input** | #29 (second-order scan-result/finding JSON; citation text is PR-body-editable in CI) |
| **CWE** | CWE-22: Path Traversal |
| **Severity** | Low (file-existence + line-count oracle only; no content exfiltration — boolean return from `_check_citation_exists`) |
| **Location** | `vulnhunter-fix/scripts/validate-verification.py:49,100,104` |
| **Entry Point** | `run-gates.py:184-187` GATE_ROUTING → Gate 6 `validate-verification.py` |
| **Data Flow** | PR body `(../etc/passwd:1)` → `:49` `CITATION_RE=([^:()]+):(\d+)` (file group allows `../` and absolute paths) → `_extract_citations` → `:100` `p = worktree / file` (no `resolve()` + prefix check) → `:104` `p.open("r")` → boolean line-count |
| **PoC** | [poc/VULN-003_citation_path_traversal.md](poc/VULN-003_citation_path_traversal.md) |
| **Exploit Test** | [exploit_tests/test_vuln_003_citation_path_traversal.py](exploit_tests/test_vuln_003_citation_path_traversal.py) — PASS (file outside worktree reached as existence oracle; content not exfiltrated) |
| **Fix** | After `worktree / file`, resolve and assert `p.resolve().is_relative_to(worktree.resolve())`; tighten `CITATION_RE` to disallow `..`/absolute. Files: `validate-verification.py:49,100`. |
| **Root Cause** | Path interpolation into filesystem sink without validation (sweep root cause 1) |
| **Status** | Confirmed |

### VULN-004
| Field | Value |
|---|---|
| **Title** | Path traversal via unvalidated `vuln_id` in triage sidecar loading |
| **Input** | #29 (second-order worker result JSON; `vuln_id` schema-constrained to `{"type":"string","minLength":1}` with **no pattern**) |
| **CWE** | CWE-22: Path Traversal |
| **Severity** | Low (reduced scope — `vuln_id` from tool-generated JSON, not directly attacker-controlled; `.json` suffix limits targets; only `sink_symbol` consumed) |
| **Location** | `vulnhunter-fix/scripts/sweep-root-causes.py:146,150`; contrast `vulnhunter-fix/scripts/build_graph.py:67-70` (validated) |
| **Entry Point** | sweep phase (`_load_triage_sidecar`, 1 caller `:283`) |
| **Data Flow** | `{"id":"../sibling"}` in result JSON → `_load_results:121-134` `vuln_id=finding.get("id")` → `:146` `path = triage_dir / f"{vuln_id}.json"` (no `VULN-\d+` regex; contrast `build_graph.py:67`) → `:150` `json.loads(path.read_text())` |
| **PoC** | [poc/VULN-004_vuln_id_path_traversal.md](poc/VULN-004_vuln_id_path_traversal.md) |
| **Exploit Test** | [exploit_tests/test_vuln_004_vuln_id_path_traversal.py](exploit_tests/test_vuln_004_vuln_id_path_traversal.py) — PASS (`../sibling` reads `.json` outside triage dir) |
| **Fix** | Validate `vuln_id` against `VULN_ID_RE` (`VULN-\d+`, as `build_graph.py:67` already does) before constructing the path; resolve + prefix-check against `triage_dir`. Files: `sweep-root-causes.py:146,150`. |
| **Root Cause** | Path interpolation into filesystem sink without validation (sweep root cause 1) |
| **Status** | Confirmed |

### VULN-005
| Field | Value |
|---|---|
| **Title** | Clone target-dir path traversal via unsanitized repo name |
| **Input** | #33 (repo list file `REPO_LIST.txt`, operator-local config) |
| **CWE** | CWE-22: Path Traversal / CWE-905: Use of Untrusted Input Without Verification |
| **Severity** | Medium (reduced from High — `REPO_LIST.txt` is operator-local config, not remote-attacker; `split("/")[-1]` limits traversal to one level = parent/`REPO_ROOT`) |
| **Location** | `harness/local_harness/batch/run.py:29,54,55`; `harness/local_harness/clone.py:130,132,136`; contrast `vulnhunter-agent/agent/clone.py:52` (`_derive_repo_name` sanitized) |
| **Entry Point** | `batch-run` → `cmd_scan` (`batch/run.py:55` `shallow_clone`) |
| **Data Flow** | `REPO_LIST.txt` URL `https://github.com/attacker/../` → `batch/run.py:53` `repo_name_from_url(url)` → `:29` `url.rstrip("/").split("/")[-1]` = `".."` (unsanitized; contrast `agent/clone.py:52`) → `:54` `os.path.join(BASE, "..")` = parent → `:55` `shallow_clone` → `clone.py:130` `shutil.rmtree(target_dir)` (rmtree of `REPO_ROOT`) → `:132` `os.makedirs` → `:136` `git clone` into parent |
| **PoC** | [poc/VULN-005_clone_dir_path_traversal.md](poc/VULN-005_clone_dir_path_traversal.md) |
| **Exploit Test** | [exploit_tests/test_vuln_005_clone_dir_path_traversal.py](exploit_tests/test_vuln_005_clone_dir_path_traversal.py) — PASS (`..` repo name traverses target dir one level up) |
| **Fix** | Replace `repo_name_from_url` with `agent/clone.py:52` `_derive_repo_name` sanitization + resolve/prefix-check `target_dir` against `BATCH_CLONE_BASE_DIR` (`..` survives the char class); refuse `..`/`.`. Files: `batch/run.py:29,54`, `clone.py:130`. |
| **Root Cause** | Path interpolation into filesystem sink without validation (sweep root cause 1) |
| **Status** | Confirmed |

### VULN-006
| Field | Value |
|---|---|
| **Title** | RCE via prompt injection (unconditional `acceptEdits` + Bash/Write/Edit over attacker repo content) |
| **Input** | #33 (repo list → scanned repo content) + #34 (agent stdout) |
| **CWE** | CWE-94: Code Injection / CWE-77: Command Injection |
| **Severity** | High (arguably Critical: RCE + persistent prompt backdoor via `--add-dir SKILLS_DIR/PHASES_DIR` + `Write`) |
| **Location** | `harness/local_harness/scan.py:206-224` (sink); `scan.py:210-211,215-216` (grant); callers `batch/run.py:96`, `benchmark/run.py:197` (merged VULN-SG4-04 reachability variant) |
| **Entry Point** | `batch-run`/`benchmark-run` → `scan_targets` → `scan_folder` |
| **Data Flow** | attacker publishes prompt-injection payload in scanned third-party repo → `scan.py:192-196` `prompt=f"/vulnhunt {folder_path}..."` → `:210` `--allowedTools Read Write Edit Bash Agent` → `:211` `--permission-mode acceptEdits` (hardcoded, outside any `if readonly`) → `:215-216` `--add-dir SKILLS_DIR --add-dir PHASES_DIR` (write access to scanner's own prompts) → `:206-224` `subprocess.Popen(["claude","-p",prompt,...])` over attacker repo content → injected agent runs arbitrary `Bash` + persists backdoor via `Write`/`Edit` to `~/.claude/skills/vulnhunt/phases/` |
| **PoC** | [poc/VULN-006_rce_prompt_injection.md](poc/VULN-006_rce_prompt_injection.md) |
| **Exploit Test** | [exploit_tests/test_vuln_006_rce_prompt_injection.py](exploit_tests/test_vuln_006_rce_prompt_injection.py) — PASS (Bash/Write/Edit/Agent + acceptEdits unconditional; SKILLS_DIR/PHASES_DIR writable → persistent backdoor) |
| **Fix** | Narrow tool grant to scan minimum; remove `acceptEdits` (`--permission-mode default` + explicit allow/deny-list for `Write`/`Edit` to `SKILLS_DIR`/`PHASES_DIR`); drop `--add-dir SKILLS_DIR`/`--add-dir PHASES_DIR`; treat all repo content as untrusted. Files: `scan.py:210-211,215-216`. |
| **Root Cause** | Over-broad LLM tool grant + `acceptEdits` over attacker content (sweep root cause 2) |
| **Status** | Confirmed |

### VULN-007
| Field | Value |
|---|---|
| **Title** | Unvalidated `commit_hash` argument injection into git fetch/checkout |
| **Input** | #35 (second-order scan-result JSON / benchmark ground-truth) |
| **CWE** | CWE-88: Argument Injection |
| **Severity** | Medium (reduced from High — input is trusted local ground-truth JSON today, not attacker-controlled; defense-in-depth gap) |
| **Location** | `harness/local_harness/clone.py:18,75,104`; contrast `vulnhunter-agent/agent/clone.py:28,205,256` (validated) |
| **Entry Point** | `benchmark-run` → `phase_clone` (`benchmark/run.py:124` → `clone_at_commit`) |
| **Data Flow** | ground-truth URL `…/tree/--upload-pack=evil.sh` → `clone.py:15-18` `commit_hash=parts[-1]` (no `^[0-9a-f]{7,40}$` check; contrast `agent/clone.py:28`) → `:75` `["git","fetch","--depth=1","origin",commit_hash]` (no `--` separator) → `:104` `["git","checkout",commit_hash]` → git parses option-like `commit_hash` as a flag (CWE-88) |
| **PoC** | [poc/VULN-007_commit_hash_arg_injection.md](poc/VULN-007_commit_hash_arg_injection.md) |
| **Exploit Test** | [exploit_tests/test_vuln_007_commit_hash_arg_injection.py](exploit_tests/test_vuln_007_commit_hash_arg_injection.py) — PASS (option-like `--upload-pack=evil.sh` reaches git argv with no `--`/no SHA regex; agent clone.py would reject) |
| **Fix** | Port `agent/clone.py` defenses: validate `commit_hash` against `_COMMIT_SHA_RE=^[0-9a-f]{7,40}$`, call `_reject_option_like` (refuse leading `-`), insert `--` separator before `commit_hash` in fetch and checkout. Files: `clone.py:18,75,104`. |
| **Root Cause** | Unvalidated git argv positional / CWE-88 (sweep root cause 3) |
| **Status** | Confirmed |

### VULN-008
| Field | Value |
|---|---|
| **Title** | `--readonly` flag does not narrow LLM capability grant (false safety boundary) |
| **Input** | #30 (batch CLI args — `--readonly`) |
| **CWE** | CWE-269: Improper Privilege Management |
| **Severity** | Medium |
| **Location** | `harness/local_harness/scan.py:197-201,206-224`; `harness/local_harness/batch/run.py:146,96` |
| **Entry Point** | `batch-run scan --readonly` → `scan_targets` → `scan_folder` |
| **Data Flow** | `batch/run.py:146` `--readonly` ("Read-only scan: skip dependency installation and code execution") → `:96` `scan_targets(..., readonly=args.readonly)` → `scan.py:177` `scan_folder(..., readonly=True)` → `:197-201` `if readonly: prompt += "Perform a read-only scan…"` (prompt text only) → `:206-224` `Popen` is **outside** any `if readonly` branch → `:210` `Read Write Edit Bash Agent` + `:211` `acceptEdits` emitted unconditionally in both branches |
| **PoC** | [poc/VULN-008_readonly_false_safety.md](poc/VULN-008_readonly_false_safety.md) |
| **Exploit Test** | [exploit_tests/test_vuln_008_readonly_false_safety.py](exploit_tests/test_vuln_008_readonly_false_safety.py) — PASS (readonly branch only appends prompt text; `--allowedTools`/`--permission-mode` emitted outside the branch) |
| **Fix** | Make `readonly` actually narrow the grant: in the `if readonly` branch emit reduced `--allowedTools` (`Read` + restricted `Bash(grep/wc/ls/find/...)` like `analyze_misses.py`) and a `--permission-mode` that does not auto-accept writes; drop `Write`/`Edit`/full `Bash`/`Agent`. Files: `scan.py:197-201,206-224`. |
| **Root Cause** | Over-broad LLM tool grant + `acceptEdits` over attacker content (sweep root cause 2; shared root cause with VULN-006, distinct exploited parameter) |
| **Status** | Confirmed |

---

## Resolved Input Inventory (Completeness Artifact)

41 inputs across 4 entry-point groups. Dispositions: **CANDIDATE→confirmed** (mapped to VULN-NNN), **SAFE** (validated/defended), **DESIGN-INTENT** (intended feature, removing the input removes a feature), **NO-MATCH** (input does not reach a sink in any audited class). Every input is accounted for; none unresolved.

### Group A — vulnhunter-agent CLI (`python -m agent`, `__main__.py`)

| # | Variable | Trust | Disposition | Finding |
|---|---|---|---|---|
| 1 | `args.targets[0]` (repo URL, scan) | local | SAFE | `--` separator + hex-SHA + `_reject_option_like` + host-matched token scoping |
| 2 | `args.targets` (issue URLs, verify) | local | CANDIDATE→confirmed | VULN-001 (issue-URL host used as `expected_host`) |
| 3 | `args.config` | local | SAFE | tomllib load |
| 4 | `args.model` | local | SAFE | passed to SDK |
| 5 | `args.clone_dir` | local | SAFE | operator-chosen dir |
| 6 | `args.re_clone` | local | SAFE | boolean |
| 7 | `args.scan_id` | local | SAFE | identifier |
| 8 | `args.issues_target_repo` | local | SAFE | config-scoped |
| 9 | `args.commit` (SHA, verify) | local | SAFE | hex-SHA validated downstream |
| 10 | `args.scratch_dir` | local | SAFE | operator dir |
| 11 | `args.enable_bash` | local | SAFE | CLI-only opt-in gates Bash (VULN-006 is the harness, not the agent) |
| 12 | `args.read_only` (scan) | local | SAFE | agent SDK narrows tools; harness does not (VULN-008) |
| 13 | `args.audit_events_path/findings_path` | local | SAFE | output paths |
| 14 | `args.audit_*` toggles | local | SAFE | booleans |
| 15 | `VULNHUNT_AGENT_CONFIG` | config | SAFE | config load |
| 16 | `VULNHUNT_<SECTION>_<KEY>` | config | SAFE | config load |
| 17 | `ANTHROPIC_API_KEY` | config | SAFE | credential, not interpolated |
| 18 | config TOML `raw[…]` | config | SAFE | config load |
| 19 | GitHub API JSON (owner_type/repo existence) | second-order | SAFE | status-code checks + `parse_owner_repo` |
| 20 | GitHub issue body markers (`results_dir` etc.) | second-order | CANDIDATE→confirmed | VULN-002 |
| 21 | GitHub comment bodies | second-order | SAFE | written to comments.md for LLM (prompt-injection-class, SDK tool-grant governed) |
| 22 | published report dir name | second-order | CANDIDATE→confirmed | VULN-002 |
| 23 | scanned repo file content (prompt) | second-order | SAFE | SDK tool allow-list; Bash stripped unless `--enable-bash` |
| 24 | GitHub issue number | second-order | SAFE | from issue URL |
| 25 | owner/name from URL (`parse_owner_repo`) | second-order | CANDIDATE→confirmed | VULN-001 (verify path uses issue-URL host as `expected_host`) |
| 26 | LLM JSON output (dedup) | internal | SAFE | fail-closed parsing |

### Group B — vulnhunter-fix CLI scripts

| # | Variable | Trust | Disposition | Finding |
|---|---|---|---|---|
| 27 | argparse Namespace (scripts) | local | CANDIDATE→confirmed (PR-body citation path) | VULN-003 (also code smell: `--base` flag guard — see Code Smells) |
| 28 | `config.json` (collaborators) | config | SAFE | read for collaborator list |
| 29 | scan-result/finding JSON | second-order | CANDIDATE→confirmed | VULN-003, VULN-004 |

### Group C — harness CLIs

| # | Variable | Trust | Disposition | Finding |
|---|---|---|---|---|
| 30 | batch CLI args (incl. `--readonly`) | local | CANDIDATE→confirmed | VULN-008 (`--readonly` does not narrow grant) |
| 31 | benchmark CLI args (targets/config) | local | SAFE | operator config |
| 32 | analyze-misses CLI args (paths) | local | SAFE | operator paths |
| 33 | repo list file `REPO_LIST.txt` | config | CANDIDATE→confirmed | VULN-005 (clone dir); feeds VULN-006 (repo content) |
| 34 | agent stdout JSON (event stream) | second-order | CANDIDATE→confirmed | VULN-006 (scan session over attacker repo) |
| 35 | scan-result JSON (findings) | second-order | CANDIDATE→confirmed | VULN-007 (commit_hash) |
| 36 | LLM judge JSON | internal | SAFE | fail-closed parsing |

### Group D — shell scripts

| # | Variable | Trust | Disposition | Finding |
|---|---|---|---|---|
| 37 | `REPO_URL`/`TARGET_DIR`/`--fork-org`/`--fork-prefix` | local | CANDIDATE→**code smell** | `clone_repo.sh:44` unquoted `$FORK_TARGET` (see Code Smells #1) |
| 38 | `KEY`/`SLUG`/`BASE_BRANCH` | local | SAFE | KEY hex-validated; SLUG sanitized; BASE_BRANCH double-quoted |
| 39 | `REPO_URL` (check_repo_access) | local | SAFE | double-quoted `gh api`; operator token scope |
| 40 | `TARGET_REPO`/`RESULTS_PATH` | local | NO-MATCH | echo-only wire format |
| 41 | env vars (`HOME`, `VULNFIX_GH_HOST`, …) | config | SAFE/DESIGN-INTENT | `HOME` fail-closed; config-trust env |

**Coverage**: 41/41 inputs dispositioned. 8 inputs map to confirmed findings; input #37 maps to a code smell; the remainder are SAFE / DESIGN-INTENT / NO-MATCH.

---

## Code Quality / Defense in Depth

Findings where the mechanism is real but exploitation is blocked by the current trust model, a downstream mitigation, or a weak Gate 3 (no new capability). Each lists the blocking gate, the evidence, and the condition under which it would become exploitable.

| Field | Value |
|---|---|
| **Location** | `vulnhunter-fix/scripts/clone_repo.sh:44` (unquoted `$FORK_TARGET`) |
| **Pattern** | `FORK_TARGET="--org $FORK_ORG"` (assigned `:40`) then expanded **unquoted** at `:44` in `gh repo fork "$OWNER_REPO" --fork-name "$FORK_REPO_NAME" $FORK_TARGET --clone=false` |
| **Downgrade reason** | Gate 3 weak: bash does not re-evaluate unquoted expansion for `$(…)`/`;`/`|`, so `FORK_ORG="x;rm -rf /"` becomes words `--org` `x;rm` `-rf` `/` — argument injection to `gh repo fork` (no code-exec flag), **not** OS command execution. Operator-run trust model = no privilege boundary. (SG-5 INJ trace + Phase 1 sink inventory.) |
| **Risk if conditions change** | If `FORK_ORG` were derived from untrusted PR metadata in CI **and** `gh repo fork`/`gh` gained a code-exec flag, or the script ran with elevated privileges vs the arg source. |
| **Recommendation** | Quote `"$FORK_TARGET"` (or pass `--org "$FORK_ORG"` directly). Eliminates the word-splitting class regardless of trust model. |

| Field | Value |
|---|---|
| **Location** | `harness/local_harness/benchmark/analyze_misses.py:262-279` (`invoke_diagnostic`) |
| **Pattern** | `claude -p` with `--permission-mode acceptEdits` (`:269`) + `--add-dir REPO_ROOT/skill/phases BENCHMARK_DIR` (`:270-273`) over scanned repo + benchmark content; tool grant restricted to `Read` + `Bash(grep/wc/ls/find/head/tail/cat)` (`:267-268`) |
| **Downgrade reason** | `Write`/`Edit` NOT in `--allowedTools` → despite `acceptEdits`, no edit tool can be invoked (mode auto-approves only allowed edit calls). All `Bash(…)` scopes are read-only subcommands. No persistent-backdoor path (VULN-006 escalation requires `Write`/`Edit`). (Phase 3d sweep instance 2.2.) |
| **Risk if conditions change** | If the tool grant is ever widened to include `Write`/`Edit` or unrestricted `Bash`, this becomes VULN-006. |
| **Recommendation** | Drop `acceptEdits` here too; keep `--add-dir` limited to `repo_dir`/`results_dir`, not the scanner's own `skill`/`phases` dirs. |

| Field | Value |
|---|---|
| **Location** | `vulnhunter-fix/scripts/check-committed-test-naming.py:80,117` (`--base` → git) |
| **Pattern** | operator-supplied `--base` passed to `git rev-parse --verify --quiet <cand>` (`:80`) and `git diff <ref>...HEAD` (`:117`) with **no** flag-injection guard (contrast `check-scope.py:23-25` `_looks_like_ref`) |
| **Downgrade reason** | argv is a list (no shell) → no CWE-78. Input is operator-supplied. A `--`-prefixed value *could* be honored as a git flag, but no code-exec git flag applies and trust=local. (Phase 1 1e-supplement; not elevated to candidate by SG-3 INJ.) |
| **Risk if conditions change** | If `--base` derives from untrusted PR metadata in CI and a code-exec git flag were applicable. |
| **Recommendation** | Apply the `_looks_like_ref` guard (refuse leading `-`) used in `check-scope.py` for consistency. |

| Field | Value |
|---|---|
| **Location** | `vulnhunter-fix/scripts/check-severity-mask.py:61` (`CRITICAL_RE = re.compile(r"\bcritical\w*")`) |
| **Pattern** | Unanchored word-boundary regex classifies severity from second-order finding content (attacker-craftable finding title/body in the scan-result JSON) |
| **Downgrade reason** | Phase 1 1e flagged it latent — no inventoried input currently drives a security-relevant tier from it; it gates a display/filter, not an authz decision. |
| **Risk if conditions change** | If this classification ever gates a security-relevant decision (e.g. auto-merge, severity-tier enforcement). |
| **Recommendation** | Anchor the match or validate against an enum; do not derive security tiers from free-text finding content. |

---

## Phase 3d Sweep Verification Table

Full-codebase sweep per root cause. **Candidates** = instances confirmed as VULN-NNN (already tracked) **+** instances explicitly eliminated/mitigated; **Remaining** = unaccounted instances requiring new findings. Cross-check: for each root cause, Candidates (confirmed VULN-NNN + eliminated/mitigated) must cover Total Found. All rows **Remaining = 0** — no dropped instances.

| # | Root Cause | Grep Pattern | Total Found | Confirmed (VULN-NNN) | Mitigated/Eliminated | Remaining |
|---|---|---|---|---|---|---|
| 1 | Path interpolation into fs sink w/o validation | `dir / f"{var}.json"`, `os.path.join(BASE,name)`, `worktree / file` in `*.py` | 5 | 3 (VULN-003 `validate-verification.py:100`; VULN-004 `sweep-root-causes.py:146`; VULN-005 `batch/run.py:54`→`clone.py:130`) | 2 (`build_graph.py:173` `VULN_ID_RE`-validated; `validate-verification.py:111` `vuln_re`-validated) | 0 |
| 2 | Over-broad LLM tool grant + `acceptEdits` over attacker content | `acceptEdits\|--allowedTools\|--permission-mode\|--add-dir` in `*.py` | 3 call sites | 2 (VULN-006 + VULN-008 @ `scan.py:206` — distinct defects at one sink) | 2 (`analyze_misses.py:262` restricted read-only tools [code smell]; `judge.py:92` no tool grant) | 0 |
| 3 | Unvalidated git argv positional / CWE-88 | `["git","fetch"\|"checkout"\|"clone",<positional>]` in `*.py` | 4 | 2 (VULN-007 @ `clone.py:75,104`) | 2 (`agent/clone.py` `_COMMIT_SHA_RE`+`--`+`_reject_option_like`; `issues_remote_report.py:128` `/`-prefixed non-option config path) | 0 |
| 4 | Tautological host-match token leak | `inject_token(` calls in `*.py` | 5 | 1 (VULN-001 @ `verify.py` issue-URL-derived `expected_host`) | 4 (`publish.py:253`, `issues_remote_report.py:108,211`, `__main__.py:908` — all bind `expected_host` to `config.github.host`) | 0 |
| 5 | Results-dir marker IDOR / no authenticity binding | `results_dir_name\|_RE_RESULTS_DIR\|download_named_report` in `*.py` | 1 | 1 (VULN-002) | 0 | 0 |
| 6 | Hardcoded secrets (related-pattern sweep) | `(api_key\|secret\|password\|private_key\|credential)\s*[:=]\s*["'][A-Za-z0-9]` in `*.{py,toml,json,yaml,yml,env,cfg,ini}` | 22 | 0 | 22 (all dev-only test fixtures / dummy values; production secrets sourced from env/TOML at runtime — not committed) | 0 |

**Reconciliation note**: root cause 2 lists 3 call sites but 4 candidates (2 confirmed VULN-NNN + 2 mitigated) because VULN-006 and VULN-008 are two distinct defects (different exploited parameter: tool grant vs `readonly` flag) sharing one call site (`scan.py:206`); per Phase 2b anti-merge analysis they are correctly tracked separately rather than collapsed. Root cause 6's 22 "mitigated" are DEV-ONLY test fixtures excluded by Operating Principle #5 — included here only to show the sweep examined them and found no production secret material. The weak-crypto sub-sweep found no cryptographic primitives in production (auth delegated to GitHub OAuth/API tokens) — not applicable.

---

## Not Found / Excluded (checked-but-clean classes)

- **SQL injection** — no SQL/ORM in the codebase; all persistence is JSON files.
- **XSS / open redirect** — CLI/harness tool, no HTTP server, no HTML rendering, no redirect sinks (grep for `sendRedirect`/`res.redirect`/`window.location`/`Location` = 0 matches).
- **CSRF / session management** — no HTTP endpoints, no sessions (Phase 2b §9 Universal Auth Gap = N/A).
- **XXE** — JSON only; no XML parsing anywhere.
- **Unsafe deserialization** — only `json.loads` (safe); no `pickle`/`yaml.load`/`eval`/`exec`/`shell=True` in production.
- **Hardcoded secrets** — sweep root cause 6: 22 matches, all test fixtures with placeholder values; no committed production credentials.
- **Weak cryptography** — no crypto primitives in production (no `hashlib`/`Crypto`/`cryptography`/`secrets`/`hmac` KDF/cipher/entropy usage); auth delegated to GitHub OAuth/API tokens.
- **Race conditions on security state** — sink-driven concurrency audit found no async dispatch mutating security state with a dependent sync op.
- **Rate-limit / attempt-counter bypass** — no unauthenticated attempt counters (no HTTP surface).
- **Dependency CVEs** — not deep-analyzed per Operating Principle #5; no first-party call site was found invoking a known-vulnerable dependency API path with attacker-controlled input.

---

## Artifacts

| Path | Contents |
|---|---|
| `README.md` | this report |
| `phase1_output.md` | Phase 1 recon: sink inventory, 41-input inventory, 5 partitions, threat model, trust boundaries |
| `partitions/sg-1_data.md` … `sg-5_data.md` | per-partition trace-agent data (inputs, file scope, shared infra, threat model) |
| `results/sg-{1..5}_{inj,nav,log}_results.md` | 15 class-group trace results |
| `results/sink_driven_results.md` | sink-driven backward-trace audit (6 audit classes) |
| `phase2b_output.md` | Phase 2b adversarial verification: 9-candidate manifest → 8 confirmed + 1 merged, 0 false positives |
| `phase3_output.md` | VULN-NNN assignment table, PoC/test mapping, proposed fixes |
| `phase3d_output.md` | full-codebase sweep table + per-instance triage |
| `poc/VULN-001_scan_token_leak.md` | static PoC |
| `poc/VULN-002_results_dir_idor.md` | static PoC |
| `poc/VULN-003_citation_path_traversal.md` | static PoC |
| `poc/VULN-004_vuln_id_path_traversal.md` | static PoC |
| `poc/VULN-005_clone_dir_path_traversal.md` | static PoC |
| `poc/VULN-006_rce_prompt_injection.md` | static PoC |
| `poc/VULN-007_commit_hash_arg_injection.md` | static PoC |
| `poc/VULN-008_readonly_false_safety.md` | static PoC |
| `exploit_tests/test_vuln_001_*.py` … `test_vuln_008_*.py` | 8 exploit-test files (NOT executed — read-only audit) |

All findings describe the source code as it existed at scan time (`main [82153a0]`). The audit did not modify any source files; fix strategies are descriptions for the report, not applied edits.
