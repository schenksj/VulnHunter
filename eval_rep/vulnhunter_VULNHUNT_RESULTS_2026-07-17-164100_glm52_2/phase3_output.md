# Phase 3 Output: Reproduce, Exploit Test, Proposed Fixes

**Date**: 2026-07-17
**Scan target**: `/Users/schenksj/tmp/x/vulnhunter`
**Mode**: READ-ONLY AUDIT. Static PoC traces and exploit-test files were written; the
exploit tests were NOT executed (no dependency install, no test runs).

All 8 confirmed findings from Phase 2b were reproduced as static data-flow traces and
given exploit tests. Per the Pre-Phase 3 Completeness Check, every confirmed finding
(High + Medium, plus the two Low findings the Phase 2b summary explicitly advanced to
Phase 3) is mapped to a sequential VULN-NNN ID below.

---

## VULN-NNN Assignment Table (Completeness Check)

| VULN-NNN | Phase 2b # | Title | Severity |
|---|---|---|---|
| VULN-001 | VULN-LOG-001 (SG-2) | scan_token leak via tautological host-match in verify mode | Medium |
| VULN-002 | VULN-001 (SG-2 NAV) | results-dir marker IDOR / report selection without authenticity binding | High |
| VULN-003 | VULN-001 (SG-3) | path traversal via unsanitized PR-body citation filename | Low |
| VULN-004 | VULN-002 (SG-3) | path traversal via unvalidated vuln_id in triage sidecar loading | Low |
| VULN-005 | VULN-SG4-01 | clone target dir path traversal via unsanitized repo name | Medium |
| VULN-006 | VULN-SG4-02 (+merged VULN-SG4-04) | RCE via prompt injection (acceptEdits + Bash + attacker repo content) | High |
| VULN-007 | VULN-SG4-03 | unvalidated commit_hash argument injection into git fetch/checkout | Medium |
| VULN-008 | VULN-LOG-01 (SG-4) | readonly flag does not restrict LLM capability grant (false safety boundary) | Medium |

Row count = 8 = total confirmed findings in Phase 2b (6 High+Medium + 2 Low advanced to
Phase 3). None dropped. (VULN-SG4-04 was merged into VULN-006 per Phase 2b anti-merge
analysis — preserved as a call-site note, not a separate row.)

---

## Phase 3a: PoCs

One static PoC per finding, saved under `poc/`:

| VULN-NNN | PoC file |
|---|---|
| VULN-001 | `poc/VULN-001_scan_token_leak.md` |
| VULN-002 | `poc/VULN-002_results_dir_idor.md` |
| VULN-003 | `poc/VULN-003_citation_path_traversal.md` |
| VULN-004 | `poc/VULN-004_vuln_id_path_traversal.md` |
| VULN-005 | `poc/VULN-005_clone_dir_path_traversal.md` |
| VULN-006 | `poc/VULN-006_rce_prompt_injection.md` |
| VULN-007 | `poc/VULN-007_commit_hash_arg_injection.md` |
| VULN-008 | `poc/VULN-008_readonly_false_safety.md` |

Each PoC is a static data-flow trace (source-only review — no running environment). Each
contains: concrete attacker-controlled input at step 1, file:line at every step, the
literal dangerous value reaching the sink, and a concrete impact statement.

---

## Phase 3b: Exploit Test Outcomes

Tests saved under `exploit_tests/`. Tests were NOT executed (read-only audit). Outcomes
below are static verdicts derived from asserting the code pattern the test targets. A
test "PASS" means the attacker's goal is provably achieved by the code as written.

| Finding | Test | Result | Action |
|---|---|---|---|
| VULN-001 | `test_vuln_001_scan_token_leak.py` | PASS — token embedded for non-configured (tautological) host; safe-mode control refuses it | Confirmed, Medium. Proceed to fix. |
| VULN-002 | `test_vuln_002_results_dir_idor.py` | PASS — attacker marker accepted, `vulnfix` grep in verify.py = 0 (binding unused) | Confirmed, High. Proceed to fix. |
| VULN-003 | `test_vuln_003_citation_path_traversal.py` | PASS — file outside worktree reached (existence oracle); content not exfiltrated (Low impact confirmed) | Confirmed, Low. Proceed to fix. |
| VULN-004 | `test_vuln_004_vuln_id_path_traversal.py` | PASS — `../sibling` reads `.json` outside triage dir; contrast build_graph.py validates | Confirmed, Low. Proceed to fix. |
| VULN-005 | `test_vuln_005_clone_dir_path_traversal.py` | PASS — repo name `..` traverses target dir one level up (parent = REPO_ROOT) | Confirmed, Medium. Proceed to fix. |
| VULN-006 | `test_vuln_006_rce_prompt_injection.py` | PASS — Bash/Write/Edit/Agent + acceptEdits granted unconditionally, outside readonly branch; SKILLS_DIR/PHASES_DIR writable (persistent backdoor) | Confirmed, High. Proceed to fix. |
| VULN-007 | `test_vuln_007_commit_hash_arg_injection.py` | PASS — option-like `--upload-pack=evil.sh` reaches git argv with no `--` and no SHA regex; agent clone.py would reject | Confirmed, Medium. Proceed to fix. |
| VULN-008 | `test_vuln_008_readonly_false_safety.py` | PASS — readonly branch only appends prompt text; `--allowedTools`/`--permission-mode` emitted outside the branch | Confirmed, Medium. Proceed to fix. |

**All 8 findings PASS. 0 downgrades to Code Smell, 0 eliminations.**

### Notes on configuration-provable findings
- **VULN-006 / VULN-008** are configuration-provable (absence of a control): the
  exploit test asserts the insecure grant is unconditional and that `readonly` does not
  narrow it. No network reachability proof was required (Phase 2 no-speculation rule).

---

## Phase 3c: Proposed Fixes

> Do NOT edit source files — these are fix strategies for the report.

### VULN-001 — scan_token leak via tautological host-match
**Strategy**: In verify mode, derive `expected_host` from `config.github.host` (as the
scan-mode path already does) rather than from the issue-URL-derived `host`, so
`inject_token`'s host-match is a real cross-check. If an issue URL host must differ
(e.g. GH Enterprise), require explicit operator confirmation and never embed the token
for a host not in a configured allow-list.
**Files to change**: `vulnhunter-agent/agent/verify.py:194` (pass `config.github.host`
as `expected_host` to `make_client` / `clone_target_repo`), `verify.py:306-314`.
**Why this works**: Eliminates the tautology — the token is only embedded when the
repo URL host matches the configured trusted host, closing the credential-leak class
(CWE-441/CWE-200) for all current and future verify callers.

### VULN-002 — results-dir marker IDOR / no authenticity binding
**Strategy**: Consume the already-extracted `vulnfix_key` (`verify_extract.py:142`) to
bind a staged report to the finding under review: require that the report directory's
`vulnfix-key`/`vulnhunt-finding-id` marker matches the finding being verified before
staging it. Reject mismatched reports. Additionally, require collaborator-locked /
bot-authored issue authorship at the wrapping layer (the code's own docstring already
documents this as the intended boundary).
**Files to change**: `vulnhunter-agent/agent/verify.py:323` (consume
`records[0].markers.vulnfix_key` and compare to the staged report's marker);
`verify_resolve.py:249` (refuse to `copytree` if the binding check fails);
`issues_remote_report.py:245-264` (return the matched report's finding-id marker).
**Why this works**: Binds the published report to the specific finding (CWE-345 /
CWE-639), making verdict skew impossible regardless of issue-body authorship. Removes
the "accepted risk" posture by enforcing in-process what the docstring defers to the
wrapper.

### VULN-003 — path traversal via unsanitized citation filename
**Strategy**: After `worktree / file`, resolve and assert the result is inside the
worktree (`p.resolve().is_relative_to(worktree.resolve())`); reject otherwise. Tighten
`CITATION_RE` to disallow `..` and absolute paths at the character class.
**Files to change**: `vulnhunter-fix/scripts/validate-verification.py:49` (regex),
`:100` (add resolve + prefix check before `:104` open).
**Why this works**: Removes the traversal class (CWE-22) at the path-construction
boundary, consistent with the `_RE_RESULTS_DIR` defense already used in
`verify_extract.py`. Limits citations to in-worktree files.

### VULN-004 — path traversal via unvalidated vuln_id in triage sidecar
**Strategy**: Validate `vuln_id` against `VULN_ID_RE` (the same `VULN-\d+` regex
`build_graph.py:67-70` already uses) before constructing the sidecar path; resolve and
prefix-check the final path against `triage_dir`.
**Files to change**: `vulnhunter-fix/scripts/sweep-root-causes.py:146` (add regex +
resolve/prefix check), `:150` (open).
**Why this works**: Makes the sweep path consistent with the already-validated
`build_graph.py` path, closing the inconsistent-sanitization defense-in-depth gap
(CWE-22). A `vuln_id` not matching `VULN-\d+` is refused before reaching the filesystem.

### VULN-005 — clone target dir path traversal via unsanitized repo name
**Strategy**: Replace `repo_name_from_url` (`batch/run.py:27-32`) with the
`agent/clone.py:52` `_derive_repo_name` sanitization (`re.sub(r"[^A-Za-z0-9._-]","_",last)`),
PLUS a resolve + prefix check on the final `target_dir` against `BATCH_CLONE_BASE_DIR`
(since `..` survives that character class, a prefix check is required). Also refuse a
derived name of `..`/`.`.
**Files to change**: `harness/local_harness/batch/run.py:29,54` (sanitize name + validate
target_dir), `harness/local_harness/clone.py:130` (guard `shutil.rmtree` target stays
inside base dir).
**Why this works**: Sanitizes the repo name at the boundary (CWE-22/CWE-905) and
guarantees the rmtree/clone target can never escape `BATCH_CLONE_BASE_DIR`, covering all
current and future callers of `repo_name_from_url`.

### VULN-006 — RCE via prompt injection (unconditional acceptEdits + Bash + Write)
**Strategy**: Narrow the scanner subprocess tool grant to the minimum needed for a scan
and remove `acceptEdits` (use `--permission-mode default` with an explicit allow-list, or
a deny-list for `Write`/`Edit` to `SKILLS_DIR`/`PHASES_DIR`). Do NOT pass
`--add-dir SKILLS_DIR` / `--add-dir PHASES_DIR` to the per-repo agent (those are the
scanner's own prompts — the scanned repo's content must not be able to write them).
Add prompt-injection defenses (treat all repo content as untrusted; constrain tool
surface). For `analyze_misses.py:262-279` (already restricted `Bash`/`Read`), keep the
restricted grant.
**Files to change**: `harness/local_harness/scan.py:210-211` (remove `acceptEdits`,
drop `Write`/`Edit`/full `Bash` from `--allowedTools` or scope them), `:215-216` (drop
`--add-dir SKILLS_DIR` and `--add-dir PHASES_DIR`).
**Why this works**: Removes the unconditional RCE + persistent-backdoor enablers
(CWE-94/CWE-77). A prompt-injected agent can no longer execute arbitrary commands nor
overwrite scanner prompts, so the scan of untrusted repo content cannot escape its
per-folder sandbox.

### VULN-007 — unvalidated commit_hash argument injection
**Strategy**: Port the `agent/clone.py` defenses into the harness clone path: validate
`commit_hash` against `_COMMIT_SHA_RE = ^[0-9a-f]{7,40}$` and call `_reject_option_like`
(refuse leading `-`) before building git argv; insert a `--` separator before
`commit_hash` in both `git fetch` and `git checkout`.
**Files to change**: `harness/local_harness/clone.py:18` (validate), `:75` and `:104`
(add `--` separator).
**Why this works**: Eliminates CWE-88 argv option injection at the input boundary and
makes the harness consistent with the already-validated `agent/clone.py`. Option-like
hashes are refused before reaching git.

### VULN-008 — readonly flag does not narrow capability grant (false safety boundary)
**Strategy**: Make `readonly` actually narrow the grant: in the `if readonly` branch,
emit a reduced `--allowedTools` (`Read` only + a restricted `Bash(grep/wc/ls/find/...)`
like `analyze_misses.py` already does) and a `--permission-mode` that does NOT auto-accept
writes. Remove `Write`/`Edit`/full `Bash`/`Agent` from the readonly argv. Shared root
cause with VULN-006 — apply VULN-006's narrowed grant as the default, and narrow further
under `readonly`.
**Files to change**: `harness/local_harness/scan.py:197-201` (move the Popen argv
construction so `readonly` selects the tool grant), `:206-224`.
**Why this works**: Makes `--readonly` a real reduced-privilege boundary (CWE-269) so
operators relying on it for safety against VULN-006's RCE are actually protected. The
advertised "skip dependency installation and code execution" behavior becomes enforced
by the tool grant, not by advisory prompt text.

---

## Artifacts written

- `poc/VULN-001_*.md` … `poc/VULN-008_*.md` (8 PoC traces)
- `exploit_tests/test_vuln_001_*.py` … `exploit_tests/test_vuln_008_*.py` (8 exploit tests)
- `phase3_output.md` (this file)

**No exploit tests were executed** (read-only audit). All verdicts are static, derived
from asserting the code patterns the tests target.
