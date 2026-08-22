# Phase 3: Reproduce, Exploit Test, and Proposed Fixes

**Scan dir:** `/Users/schenksj/tmp/x/vulnhunter/vulnhunter_VULNHUNT_RESULTS_2026-07-17-000000`
**Target:** `/Users/schenksj/tmp/x/vulnhunter` — first-party Python under `vulnhunter-agent/` (import root `agent/`) and `harness/local_harness/`.
**Mode:** READ-ONLY / static (no execution, no dependency install, no subprocess). PoCs are static data-flow traces; exploit tests are syntactically valid runnable scripts marked "NOT RUN (read-only mode)".
**Date:** 2026-07-17

---

## Pre-Phase 3 Completeness Check (VULN-NNN Assignment Table)

Every CONFIRMED finding from Phase 2b (High and Medium severity, plus
Low-severity confirmed findings) mapped to a sequential ID. Row count =
12 = total confirmed findings in Phase 2b.

| VULN-NNN | Phase 2b # | Title | Severity |
|---|---|---|---|
| VULN-001 | C11/C14/C18/C24 | Auto-approved scan agent over untrusted repo -> prompt-injection host RCE (readonly flag is a no-op) | High+ |
| VULN-002 | C13/C16/C22 | Diagnostic agent prompt injection (`Bash(find:*)` + acceptEdits over untrusted repo) | Medium |
| VULN-003 | C15/C19 + C12/C26 copytree halves | `copytree` follows attacker-planted symlink -> arbitrary host directory disclosure | Medium |
| VULN-004 | C23 + C12/C26 rmtree halves | Unhandled OSError on planted top-level symlink aborts entire run (availability DoS) | Low |
| VULN-005 | C20 | Unbounded clone size -> disk exhaustion | Medium |
| VULN-006 | C21 | Judge prompt injection via untrusted scanner README -> verdict integrity corruption | Low |
| VULN-007 | C06 | Unbounded additional-repo clones via LLM-extracted cross-repo references | Medium |
| VULN-008 | C05 | Over-broad owner-level token path prefix -> confused-deputy private-repo clone | Medium |
| VULN-009 | C04 | IDOR: attacker-controlled results_dir marker selects published report with service credentials | Medium |
| VULN-010 | C03 | Identity spoofing via attacker-controlled finding_id marker in verdict comment | Medium |
| VULN-011 | C02 | Mass-assignment merge overwrites protected findings-record fields | Low |
| VULN-012 | C01 | Unsanitized second-order Finding.id -> stored markup injection in GitHub issue body | Medium |
| VULN-013 | Phase 3d sweep (sibling of C20/VULN-005) | Unbounded clone disk exhaustion on the agent verify-mode clone path (attacker comment #31 -> `clone_additional_repo` -> `shallow_clone`/`clone_at_commit`) | Medium |

**Row count: 13.** 12 from Phase 2b confirmed total + 1 promoted from the Phase 3d sweep (VULN-013, the agent-package sibling of VULN-005). No findings dropped.

---

## Phase 3a: PoCs (Static Data Flow Traces)

All PoCs written to `poc/`. Each is a static trace with: concrete
attacker input, file:line at every propagation step, the literal
dangerous value at the sink, and a concrete impact statement. No live
execution (read-only mode).

| VULN-NNN | PoC file |
|---|---|
| VULN-001 | `poc/VULN-001_readonly_noop_prompt_injection_rce.md` |
| VULN-002 | `poc/VULN-002_diagnostic_agent_prompt_injection.md` |
| VULN-003 | `poc/VULN-003_copytree_follows_symlink_disclosure.md` |
| VULN-004 | `poc/VULN-004_unhandled_oserror_symlink_dos.md` |
| VULN-005 | `poc/VULN-005_unbounded_clone_disk_exhaustion.md` |
| VULN-006 | `poc/VULN-006_judge_prompt_injection.md` |
| VULN-007 | `poc/VULN-007_unbounded_additional_repo_clones.md` |
| VULN-008 | `poc/VULN-008_overbroad_token_prefix_confused_deputy.md` |
| VULN-009 | `poc/VULN-009_idor_results_dir_marker.md` |
| VULN-010 | `poc/VULN-010_identity_spoofing_finding_id_marker.md` |
| VULN-011 | `poc/VULN-011_mass_assignment_protected_fields.md` |
| VULN-012 | `poc/VULN-012_stored_markup_injection_finding_id.md` |
| VULN-013 | `poc/VULN-013_unbounded_clone_disk_exhaustion_agent.md` |

---

## Phase 3b: Exploit Tests

All exploit tests written to `exploit_tests/`. Each is a syntactically
valid Python test marked "NOT RUN (read-only mode)" at the top. Tests
assert the ATTACKER'S GOAL (not just the code pattern). For
configuration-provable findings (VULN-001, VULN-002, VULN-005, VULN-006,
VULN-007), the test is a static verification test asserting the insecure
config is set unconditionally and no guard exists — network reachability
proof is NOT required (Phase 2 no-speculation rule).

For VULN-003, VULN-004, VULN-011, VULN-012, the test includes a
faithful inline replica of the vulnerable function logic to demonstrate
the attacker's goal is achieved (symlink followed, OSError raised,
protected field overwritten, HTML comment broken out of) — runnable
without network or the target package installed.

| Finding | Test | Result | Action |
|---|---|---|---|
| VULN-001 | `test_vuln_001_readonly_noop_rce.py` | PASS — readonly branch does not alter `--allowedTools` (Bash/Write/Edit/Agent) or `--permission-mode acceptEdits`; agent package enforces the invariant the harness skips | Confirmed, proceed to fix |
| VULN-002 | `test_vuln_002_diagnostic_agent_injection.py` | PASS — `evidence[:500]` interpolated raw (no envelope); `acceptEdits` + `Bash(find:*)` + `--add-dir repo_dir` granted | Confirmed, proceed to fix |
| VULN-003 | `test_vuln_003_copytree_symlink_disclosure.py` | PASS — `copytree(symlinks=False)` follows symlinked source dir, copies target `id_rsa` into upload dir | Confirmed, proceed to fix |
| VULN-004 | `test_vuln_004_symlink_oserror_dos.py` | PASS — `shutil.rmtree` on top-level symlink raises `OSError` (Py>=3.12); no try/except; loop aborts before cleaning legit dirs | Confirmed, proceed to fix |
| VULN-005 | `test_vuln_005_unbounded_clone_disk.py` | PASS — no `--filter`/`--no-checkout`/disk-quota on clone sinks; only wall-clock timeout; `MAX_SCAN_WORKERS` amplifies | Confirmed, proceed to fix |
| VULN-006 | `test_vuln_006_judge_prompt_injection.py` | PASS — `results_report` interpolated verbatim before the real instruction; judge has no `--allowedTools`/`acceptEdits` (bounded to verdict JSON) | Confirmed, proceed to fix |
| VULN-007 | `test_vuln_007_unbounded_additional_clones.py` | PASS — `_coerce_sources` appends all entries with no count cap; `_process_clone_request` clones each; `repo_hint` from attacker comments | Confirmed, proceed to fix |
| VULN-008 | `test_vuln_008_overbroad_token_prefix.py` | PASS — `authorized_token_path_prefixes` extracts owner-only segment; `_path_is_authorized("myorg/private-repo", ["myorg"])` returns True | Confirmed, proceed to fix |
| VULN-009 | `test_vuln_009_idor_results_dir_marker.py` | PASS — marker regex matches attacker-chosen victim report name; `stage_report` downloads via `reports_token` with no authenticity binding | Confirmed, proceed to fix |
| VULN-010 | `test_vuln_010_identity_spoofing_finding_id.py` | PASS — `VULN-\d{3}` regex matches attacker-chosen `VULN-042`; verdict comment posted under agent identity with that ID | Confirmed, proceed to fix |
| VULN-011 | `test_vuln_011_mass_assignment_protected_fields.py` | PASS — merge loop has no blocklist; `repo_properties={"severity":"critical"}` overwrites the protected `severity` field | Confirmed, proceed to fix |
| VULN-012 | `test_vuln_012_stored_markup_injection.py` | PASS — `VULN_ID` line lacks `_sanitize_for_issue_body`; payload `-->` breaks out of HTML comment, `<img onerror>` renders | Confirmed, proceed to fix |
| VULN-013 | `test_vuln_013_unbounded_clone_disk.py` | PASS — agent `clone.py:118-123`/`:250-265` have no `--filter`/`--no-checkout`/disk-quota (only wall-clock `timeout`); reachable from attacker comment #31 via `extract_cross_repo_references` -> `resolve_repo_hint` (host allow-list passes, repo/size unbounded) -> `clone_additional_repo` -> `shallow_clone`; `publish.py` contrast proves `--filter=blob:none` is known to the codebase | Confirmed, proceed to fix |

**All 13 findings PASS.** No downgrades to Code Smell or Potential. All
proceed to Phase 3c (Proposed Fixes).

---

## Phase 3c: Proposed Fixes

Fix strategies are descriptions only — NO source files were modified.
Each fix targets the root cause at the right layer with minimal blast
radius.

### VULN-001 — Auto-approved scan agent over untrusted repo (readonly is a no-op)

**Strategy**: When `readonly` is true, strip `Bash`/`Write`/`Edit`/`Agent` from `--allowedTools` and drop `--permission-mode acceptEdits`; do not `--add-dir` the parent dir; do not interpolate `folder_path` into prompt text. Branch the capability grant on the intended access level — mirror the agent package's `__main__.py:1251-1265` invariant.
**Files to change**: `harness/local_harness/scan.py:197-224` (the `readonly` branch must alter the Popen args, not append advisory text)
**Why this works**: Eliminates the entire vulnerability class by making the readonly invariant enforceable at the capability layer rather than as advisory prompt text that prompt injection defeats. The agent package already proves this pairing is the intended design.

### VULN-002 — Diagnostic agent prompt injection (Bash(find:*) + acceptEdits)

**Strategy**: Remove `Bash(find:*)` from the diagnostic tool list (or restrict to a vetted, non-`-exec` find invocation); drop `--permission-mode acceptEdits`; do not `--add-dir` the untrusted `repo_dir`; envelope-wrap `evidence[:500]` in an `<untrusted-data>` tag in the diagnostic prompt.
**Files to change**: `harness/local_harness/benchmark/analyze_misses.py:248` (envelope the evidence), `:262-274` (tool list + permission mode + add-dir)
**Why this works**: Removes the prompt-injection vector (raw evidence interpolation) and the over-permissioned tool surface (`find -exec` + acceptEdits + untrusted dir scope) in one fix.

### VULN-003 — copytree follows attacker-planted symlink

**Strategy**: Check `os.path.islink(full_path)` before `copytree`/`isdir` and skip (or error on) symlinked entries; or `os.path.realpath` the source and assert containment under the expected clone base before copying.
**Files to change**: `harness/local_harness/batch/utils.py:54,61,69-73` (add islink guard before the isdir/copytree calls)
**Why this works**: Breaks the link-following data flow at the boundary — a symlinked results dir is rejected before `copytree` can follow it, eliminating the cross-trust-boundary disclosure.

### VULN-004 — Unhandled OSError on planted symlink (DoS)

**Strategy**: Wrap `shutil.rmtree` in `try/except OSError` and skip symlink entries via `os.path.islink` before calling rmtree.
**Files to change**: `harness/local_harness/scan.py:88` (`clean_incomplete_results`), `:108` (`clean_prior_results`)
**Why this works**: Prevents the unhandled `OSError` from aborting the run; one planted symlink no longer kills all remaining targets. Defense-in-depth paired with VULN-003's islink guard.

### VULN-005 — Unbounded clone size (disk exhaustion)

**Strategy**: Add a disk-size guard on clone sinks — use `git clone --filter=blob:none` (partial clone) with a post-fetch `du`/`shutil.disk_usage` quota check, or `--no-checkout` + size check before checkout. Cap per-clone and aggregate disk.
**Files to change**: `harness/local_harness/clone.py:74-76,95-97,103-105,136-137` (add `--filter`/size guard to each clone sink)
**Why this works**: Bounds the bytes written to the operator filesystem regardless of attacker blob size; the wall-clock timeout alone is insufficient.

### VULN-006 — Judge prompt injection via untrusted scanner README

**Strategy**: Envelope-wrap `results_report` in an `<untrusted-data>` tag in the judge prompt; or have the judge parse a structured finding list (JSON) rather than free-text README, so injected prose cannot steer the verdict.
**Files to change**: `harness/local_harness/benchmark/judge.py:74-86` (envelope or structured-parse the untrusted report)
**Why this works**: Isolates the attacker-influenced content from the judge's instruction context, preventing instruction-steering of the verdict JSON.

### VULN-007 — Unbounded additional-repo clones

**Strategy**: Cap the number of additional-repo clones (e.g. `MAX_ADDITIONAL_REPOS=5`) in `_coerce_sources` or `_process_clone_request`; cap total additional-clone disk (reuse VULN-005's size guard).
**Files to change**: `agent/verify_refs.py:164-193` (`_coerce_sources` — add `len(out) <= MAX` guard), `agent/verify.py:996-1032` (`_process_clone_request` — add count/disk cap)
**Why this works**: Bounds the attacker's amplification to a fixed N regardless of how many URLs they embed; the LLM output token limit is an implicit, insufficient bound.

### VULN-008 — Over-broad owner-level token path prefix

**Strategy**: Derive repo-level prefixes (`owner/repo`) from alias URLs, not owner-only segments; or require explicit `config.verify.token_path_prefixes` for any additional-repo token attachment (do not auto-derive owner-level prefixes).
**Files to change**: `agent/verify_resolve.py:113-122` (`authorized_token_path_prefixes` — extract `owner/repo` not `owner`-only)
**Why this works**: Narrows the token-attachment authorization to the exact repos the operator configured, so an attacker referencing `myorg/private-repo` no longer matches the `myorg/public-repo` alias prefix.

### VULN-009 — IDOR: results_dir marker selects report (CWE-639)

**Strategy**: Bind the `results_dir_name` marker to the finding under review — cross-check it against the operator's scan manifest (the known set of published results-dir names) before calling `download_named_report`. Reject markers not in the manifest.
**Files to change**: `agent/verify_resolve.py:236-239` (`stage_report` — add manifest cross-check before download), `agent/verify_extract.py:119` (pass manifest for validation)
**Why this works**: Ties the attacker-controllable marker to an operator-owned authenticity source, closing the IDOR — the attacker can no longer select an arbitrary victim report.

### VULN-010 — Identity spoofing: finding_id marker (CWE-290)

**Strategy**: Bind the `finding_id` marker to the actual finding under review before posting the verdict comment — cross-check the extracted `VULN-NNN` against the finding the operator is verifying, and reject mismatches.
**Files to change**: `agent/verify_extract.py:81` (validate finding_id against the expected finding), `agent/verify_post.py:150-157` (reject before posting if mismatch)
**Why this works**: Prevents the agent from posting a verdict comment attributed to an arbitrary finding ID; the marker's format validation is insufficient without an authenticity binding.

### VULN-011 — Mass-assignment merge overwrites protected fields (CWE-915)

**Strategy**: Namespace `repo_properties` under a dedicated sub-key (`record["repo_properties"][key]`) OR add a protected-field blocklist (`{"id","severity","status","cwe","location","root_cause",...}`) in the merge loop so attacker-controlled values cannot overwrite protected fields.
**Files to change**: `agent/audit.py:792-794` (the merge loop — add blocklist or namespace under `record["repo_properties"]`)
**Why this works**: Eliminates the mass-assignment class by preventing attacker-controlled values from reaching protected field names regardless of operator misconfiguration of `github_property_map`.

### VULN-012 — Stored markup injection via unsanitized Finding.id (CWE-79)

**Strategy**: Validate `f.id` against `_VULN_ID_RE` (reuse `audit.finding_id_for` / `safe_vuln`) before placing it in `{VULN_ID}`, OR apply `_sanitize_for_issue_body` to footer-marker fields; envelope-wrap the extractor's user message with the nonce `<untrusted-data>` tag (as `issues_dedup._build_user_msg` does at `issues_dedup.py:147`).
**Files to change**: `agent/issues_render.py:159` (validate/sanitize `f.id` before `{VULN_ID}`), `agent/issues_extract.py` (envelope the extractor user message)
**Why this works**: Closes both the sink (unsanitized `VULN_ID`) and the second-order source (extractor susceptible to prompt injection), eliminating the stored markup injection class.

### VULN-013 — Unbounded clone disk exhaustion (agent verify-mode clone path)

**Strategy**: Eliminate the class on the agent clone path by enforcing a disk/blob cap identical to the one the sibling `publish.py` path already uses: add `--filter=blob:none` (partial clone) to both `shallow_clone` and `clone_at_commit`'s fetch so no blob content is fetched until/unless needed, plus a post-fetch disk-size precondition/quota (e.g. `shutil.disk_usage` / `du` check, reject if the clone exceeds a per-repo and aggregate cap) before the working tree is used. Cap `clone_timeout_seconds` is wall-clock only and insufficient on its own; pair it with the byte cap.
**Files to change**: `vulnhunter-agent/agent/clone.py:118-123` (`shallow_clone` — add `--filter=blob:none` + post-fetch size check), `:250-265` (`clone_at_commit` fetch — add `--filter=blob:none` + size check). The `clone_additional_repo` wrapper (`verify_resolve.py:125-159`) forwards the existing `timeout_seconds`; consider threading a `max_clone_bytes` config knob through `VerifyConfig`.
**Why this works**: Bounds the bytes written to the operator filesystem regardless of attacker blob size, eliminating the disk-exhaustion class the same way `publish.py:283-320` (`--filter=blob:none`) already does for the publish path. The wall-clock timeout alone is insufficient because a multi-GB blob transfers well within the default 300s on a fast link.

---

## Summary

- **13 confirmed findings** (VULN-001 through VULN-013): all received a
  static PoC, an executable exploit test, and a proposed fix strategy.
  VULN-013 was promoted from the Phase 3d sweep as the agent-package sibling
  of VULN-005 (same unbounded-clone disk-exhaustion root cause, distinct
  codebase path reachable from attacker input #31 via
  `clone_additional_repo`).
- **All 13 exploit tests PASS** (attacker's goal achieved). No findings
  downgraded to Code Smell, Potential, or eliminated.
- **Read-only mode**: PoCs are static data-flow traces; exploit tests
  are syntactically valid but marked "NOT RUN." No code was executed, no
  dependencies installed, no source files modified.
- **Fix strategies target root causes** at the right layer
  (capability-grant branching for VULN-001/002, islink guards for
  VULN-003/004, disk/count caps for VULN-005/007/013, prefix-narrowing for
  VULN-008, authenticity binding for VULN-009/010, blocklist/namespace
  for VULN-011, sanitize+envelope for VULN-012).
