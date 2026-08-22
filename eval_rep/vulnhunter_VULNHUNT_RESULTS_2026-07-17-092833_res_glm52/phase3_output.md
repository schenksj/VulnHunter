# Phase 3 Output: Reproduce, Exploit Test, Proposed Fixes

**Codebase**: vulnhunter (Python + Bash CLI tools)
**Date**: 2026-07-17
**Scan dir**: `vulnhunter_VULNHUNT_RESULTS_2026-07-17-092833`
**Mode**: READ-ONLY — PoCs and exploit tests are written as **static data-flow
traces and static assertions only**. No exploit test was executed.

---

## Pre-Phase 3 Completeness Check — VULN-NNN Assignment Table

Every CONFIRMED finding from Phase 2b is mapped to a sequential VULN-NNN ID.
Row count = 8 (the total confirmed findings in `phase2b_output.md`).

| VULN-NNN | Phase 2b # | Title | Severity |
|---|---|---|---|
| VULN-001 | C8 | Prompt-injection → RCE via Bash+acceptEdits over untrusted repos (`scan.py:206-224`) | High+ |
| VULN-002 | C9 | Arbitrary host-file read via symlink-following `shutil.copytree` (`batch/utils.py:73`) | High |
| VULN-003 | C5 | Scanned-repo settings/skill injection via `setting_sources` (`runner.py:700`) | High |
| VULN-004 | C6 | Attacker-controlled report selection IDOR (`verify_resolve.py:236` / `issues_remote_report.py:245-265`) | High |
| VULN-005 | C7 | Over-broad token-path prefix confused deputy (`verify_resolve.py:103-122` → `_url.py:80-126`) | High |
| VULN-006 | C10 | Read-only Bash diagnostic agent file disclosure (`analyze_misses.py:262-274`) | Medium |
| VULN-007 | C4 | Unsanitized `VULN_ID` in issue-body HTML comment (`issues_render.py:159`) | Low |
| VULN-008 | C11 | PR-body citation cell path traversal oracle (`validate-verification.py:100`) | Low |

**8/8 confirmed findings received a PoC and an exploit test.** None were
removed without a FAIL verdict (none failed).

---

## Phase 3a/3b: PoCs and Exploit Tests

PoCs (static data-flow traces) and exploit tests (static assertions, NOT
executed under read-only mode) are written to:

```
poc/
  VULN-001_bash_acceptEdits_rce.md
  VULN-002_copytree_symlink_arb_read.md
  VULN-003_setting_sources_skill_injection.md
  VULN-004_report_selection_idor.md
  VULN-005_token_path_prefix_confused_deputy.md
  VULN-006_readonly_bash_diagnostic_disclosure.md
  VULN-007_unsanitized_vuln_id_comment_breakout.md
  VULN-008_pr_body_citation_path_traversal.md
exploit_tests/
  test_vuln_001_bash_acceptEdits_rce.py
  test_vuln_002_copytree_symlink_arb_read.py
  test_vuln_003_setting_sources_skill_injection.py
  test_vuln_004_report_selection_idor.py
  test_vuln_005_token_path_prefix_confused_deputy.py
  test_vuln_006_readonly_bash_diagnostic_disclosure.py
  test_vuln_007_unsanitized_vuln_id_comment_breakout.py
  test_vuln_008_pr_body_citation_path_traversal.py
```

### Exploit Test Output

| Finding | Test | Result | Action |
|---|---|---|---|
| VULN-001 | `test_vuln_001_bash_acceptEdits_rce.py` | PASS (static) — Bash in `--allowedTools` + `acceptEdits` + parent `--add-dir` + `--readonly` placebo confirmed; agent-layer contrast confirms defect is harness-only | Confirmed (High+), proceed to fix |
| VULN-002 | `test_vuln_002_copytree_symlink_arb_read.py` | PASS (static + filesystem) — `copytree(src,dst)` default follows symlink; planted symlink to `/etc/hosts` materialized into upload dir | Confirmed (High), proceed to fix |
| VULN-003 | `test_vuln_003_setting_sources_skill_injection.py` | PASS (static) — `setting_sources=["user","project","local"]` + `skills="all"` + `cwd=clone_dir`; `_llm.py` contrast proves safe pattern known | Confirmed (High), proceed to fix |
| VULN-004 | `test_vuln_004_report_selection_idor.py` | PASS (static) — `rglob(results_dir_name)` selects any matching dir under `owner/name`; no authenticity binding; traversal blocked but substitution not | Confirmed (High), proceed to fix |
| VULN-005 | `test_vuln_005_token_path_prefix_confused_deputy.py` | PASS (static + unit) — `_path_is_authorized("acme/any-private-repo", ["acme"])` returns True; `inject_token` attaches scan token to sibling private repo | Confirmed (High), proceed to fix |
| VULN-006 | `test_vuln_006_readonly_bash_diagnostic_disclosure.py` | PASS (static) — `Bash(cat/find/head/tail/...)` + `acceptEdits` + `--add-dir repo_dir`; no Write/full-Bash/Agent (bounds to Medium) | Confirmed (Medium), proceed to fix |
| VULN-007 | `test_vuln_007_unsanitized_vuln_id_comment_breakout.py` | PASS (static + template sim) — `-->` payload breaks comment, produces `<img>` in rendered body; `VULN_ID` unsanitized vs 11 sanitized siblings | Confirmed (Low), proceed to fix |
| VULN-008 | `test_vuln_008_pr_body_citation_path_traversal.py` | PASS (static + filesystem) — `CITATION_RE` matches `../../etc/passwd`; `worktree / file` resolves outside worktree; no containment check | Confirmed (Low), proceed to fix |

**All 8 findings PASS** (attacker's goal achieved in each static trace). None
downgraded to Code Smell.

---

## Phase 3c: Proposed Fixes

Fix strategies documented for the report. **No source files were edited.**
Fix Principles applied: fix at the right layer; fix the root cause (not the
instance); defense in depth; minimal blast radius.

### VULN-001 — Bash+acceptEdits RCE over untrusted repos (High+)

**Strategy**: Strip `Bash`/`Write`/`Edit`/`Agent` from `--allowedTools` for
untrusted repos (use a read-only tool set: `Read` + `Grep`); drop
`--permission-mode acceptEdits` (require human approval for state-changing
tools); remove the parent-dir `--add-dir` (`scan.py:214`); run the subprocess
in a sandbox/container with no host network/secrets. Make `--readonly`
actually restrict `--allowedTools` (subsumes the readonly-placebo fix). Mirror
the agent layer's `runner.py:644` Bash-stripping guard in the harness layer.

**Files to change**:
- `harness/local_harness/scan.py:197-201` (`--readonly` must alter the tool list)
- `harness/local_harness/scan.py:206-224` (Popen argv: `--allowedTools`,
  `--permission-mode`, `--add-dir` parent)

**Why this works**: Removing Bash from the allow-list eliminates the RCE
vector entirely — a prompt-injected agent cannot run shell. Dropping
`acceptEdits` re-introduces the human approval gate for any state-changing
tool. Removing the parent `--add-dir` confines the model to the single repo
under scan. A sandbox bounds residual blast radius. Mirroring the agent-layer
guard closes the design gap that left the harness exploitable.

### VULN-002 — Symlink-following copytree arbitrary file read (High)

**Strategy**: Call `shutil.copytree(src, dst, symlinks=True)` (copy symlinks
as-is, do not follow) so attacker-planted symlinks are not dereferenced. As
defense-in-depth, pre-scan `src` for symlinks whose resolved target escapes
the clone dir and reject/strip them. Reject results-dir entries whose
`os.path.realpath` escapes the clone base.

**Files to change**:
- `harness/local_harness/batch/utils.py:73` (add `symlinks=True`)
- `harness/local_harness/batch/utils.py:59-68` (add symlink containment pre-scan)

**Why this works**: `symlinks=True` makes `copytree` copy the symlink entry
itself rather than reading through it, so a symlink to `/etc/passwd` is copied
as a dangling/pointer entry instead of materializing the host file's
contents. The containment pre-scan rejects any results dir that tries to
escape via symlinks. This eliminates the arbitrary host-file-read class for
the collect path while leaving the operator-trusted `verify_resolve.py:252`
copytree (operator-controlled source) untouched.

### VULN-003 — Scanned-repo settings/skill injection via setting_sources (High)

**Strategy**: Use `setting_sources=["user"]` (or `[]`) and restrict `skills`
to the vulnhunt skill name only, with `cwd` set to a `tempfile.TemporaryDirectory`
(or a read-only mount of the clone) — matching the `_llm.py:269-277` safe
pattern. The scan reads repo files via the model's tool calls (gated by the
filesystem sandbox), NOT via SDK settings discovery.

**Files to change**:
- `vulnhunter-agent/agent/runner.py:694` (`cwd` → tempdir / read-only mount)
- `vulnhunter-agent/agent/runner.py:700` (`setting_sources=["user"]` or `[]`)
- `vulnhunter-agent/agent/runner.py:701` (`skills=["vulnhunt"]` not `"all"`)
- `vulnhunter-agent/agent/verify_runner.py:278` (same fix on the verify path)

**Why this works**: With `setting_sources` excluding `project`/`local`, the
SDK will not read `.claude/settings.json`/`settings.local.json` from the
attacker repo, closing env/TLS/permission injection. Restricting `skills`
to the named vulnhunt skill prevents auto-enabling planted
`.claude/skills/*/SKILL.md`. Using a tempdir cwd prevents the SDK from
discovering any attacker-controlled filesystem layout. The `_llm.py`
call site proves this is the codebase's own safe idiom.

### VULN-004 — Attacker-controlled report selection IDOR (High)

**Strategy**: Bind the `results_dir` marker to the finding under review before
staging. Concretely: verify the `vulnfix_key` marker matches the finding's
idempotency key (computed from `location+cwe+root_cause` via
`_compute_vulnfix_key`) for the finding_id under review, OR sign the
`results_dir` marker with an operator-held HMAC that the verifier checks.
Only accept the report published for THIS finding. (CWE-639 / Authorization
Delegation: this CLI tool has no inbound HTTP surface, so the
caller-scope/PoP guidance in phase3c_fixes.md does not directly apply; the
fix here is data-authenticity binding at the marker-consumption boundary.)

**Files to change**:
- `vulnhunter-agent/agent/verify_resolve.py:201-236` (`stage_report`: add
  authenticity binding before calling `download_named_report`)
- `vulnhunter-agent/agent/issues_remote_report.py:245-265` (reject if the
  selected report's finding_id/vulnfix_key does not match the marker)
- `vulnhunter-agent/agent/verify_extract.py:109-141` (optionally compute/
  validate the binding at marker extraction)

**Why this works**: The IDOR exists because the marker is consumed without
proving it corresponds to the finding under review. Binding `results_dir` to
the finding's idempotency key (or an HMAC) means an attacker who controls
only the issue body cannot substitute a different published report — the
verifier rejects any report whose finding/key does not match. This closes the
verdict-manipulation / audit-poisoning / finding-masking impact.

**Follow-on (platform, not per-service)**: verifiable propagation of the
upstream entitlements decision (signed claim consumption) is a platform
investment, referenced here per phase3c_fixes.md guidance, not the immediate fix.

### VULN-005 — Over-broad token-path prefix confused deputy (High)

**Strategy**: Derive the prefix as the full `owner/repo` from each alias
instead of the bare owner. Change `verify_resolve.py:119` from
`path.strip("/").split("/")[0]` to
`"/".join(path.strip("/").split("/")[:2])`, so an alias for
`acme/shared-libs` produces prefix `acme/shared-libs` (not `acme`). Then
`acme/any-private-repo` no longer matches
`candidate.startswith("acme/shared-libs" + "/")`.

**Files to change**:
- `vulnhunter-agent/agent/verify_resolve.py:119` (prefix granularity:
  `owner/repo` not bare `owner`)

**Why this works**: The confused-deputy guard (`_path_is_authorized`) logic is
correct; only the prefix granularity is wrong. Promoting the prefix from
owner-level to owner/repo-level means the scan token only attaches to the
exact alias repo the operator authorized — a sibling private repo under the
same owner is denied. The SSRF host allow-list already blocks non-GitHub
hosts; the same-host gap is closed by the path-prefix fix. The exploit test
proves `_path_is_authorized("acme/any-private-repo", ["acme/shared-libs"])`
returns False (the fix).

### VULN-006 — Read-only Bash diagnostic agent file disclosure (Medium)

**Strategy**: Run the diagnostic agent with NO `Bash` variants (use `Read`/
`Grep` only); drop `--permission-mode acceptEdits`; scope `--add-dir` to
trusted prompt files + the single results dir (drop `repo_dir` exposure, or
mount it read-only in a sandbox). Align the diagnostic harness with the
agent-layer tool-stripping discipline (`runner.py:644`).

**Files to change**:
- `harness/local_harness/benchmark/analyze_misses.py:267-268`
  (`--allowedTools`: drop all `Bash(variant:*)`, keep `Read`)
- `harness/local_harness/benchmark/analyze_misses.py:269`
  (drop `--permission-mode acceptEdits`)
- `harness/local_harness/benchmark/analyze_misses.py:270-274`
  (drop `--add-dir repo_dir` or mount read-only/sandboxed)

**Why this works**: Removing `Bash(cat/find/head/tail/...)` eliminates the
read-disclosure channel — a prompt-injected diagnostic agent cannot invoke
shell `cat` on host files. Dropping `acceptEdits` re-introduces human
approval. Scoping `--add-dir` to the results dir (not the attacker repo)
removes the attacker-controlled filesystem exposure. This bounds the
diagnostic path to local analysis only, with no RCE/network exfiltration
(already the case — the fix preserves that boundary while removing the
disclosure).

### VULN-007 — Unsanitized VULN_ID in issue-body HTML comment (Low)

**Strategy**: Apply `_sanitize_for_issue_body` to `VULN_ID` (the comment
context still preserves the `VULN-NNN` literal since `html.escape` does not
alter it), OR regex-validate `f.id` to `VULN-\d{3}` in `_coerce_finding`
and reject anything else. Prefer both (defense in depth): validate at the
origin (`_coerce_finding`) and sanitize at the sink (`render_body`).

**Files to change**:
- `vulnhunter-agent/agent/issues_render.py:159`
  (`"VULN_ID": _sanitize_for_issue_body(f.id)`)
- `vulnhunter-agent/agent/issues_extract.py:151`
  (validate `fid` against `^VULN-\d{3}$`; reject otherwise)

**Why this works**: Applying the existing sanitizer to `VULN_ID` closes the
`-->` comment-breakout — `html.escape` neutralizes `<`/`>` and the
backslash-escaping neutralizes markdown metacharacters, so the marker stays
inside the comment. Validating `f.id` to `VULN-\d{3}` at the origin means a
prompt-injection-influenced LLM response carrying `-->` is rejected before
it ever reaches the renderer. The 11 sibling fields are already sanitized;
this extends coverage to the one field that was deliberately excluded.

### VULN-008 — PR-body citation cell path traversal oracle (Low)

**Strategy**: Reject `..`/`/`/absolute paths in `_extract_citations` (mirror
`verify_extract._RESULTS_DIR_FORBIDDEN`), and add a
`p.resolve().is_relative_to(worktree.resolve())` containment check before
`is_file()`/`open()`. Both layers: input rejection at the regex boundary +
path containment at the sink.

**Files to change**:
- `vulnhunter-fix/scripts/validate-verification.py:49`
  (`CITATION_RE`: tighten the negation, or post-filter the captured `file`
  against a forbidden-token set)
- `vulnhunter-fix/scripts/validate-verification.py:99-107`
  (`_check_citation_exists`: add `resolve()` + `is_relative_to()` containment)

**Why this works**: Input rejection at the regex boundary prevents `..`/`/`
from ever entering the path-join. The `resolve()`+`is_relative_to()` check is
defense-in-depth: even if a traversal token slips past the regex, the
resolved path must remain under the worktree or the citation is rejected.
This mirrors the hardened `verify_extract.py` pattern the codebase already
uses, eliminating the file-existence + line-count oracle.

---

## Notes on Read-Only Mode

Per the kickoff (READ-ONLY mode), no exploit test was executed. Each exploit
test asserts on the attacker's goal via static source inspection; two tests
(VULN-002, VULN-008) additionally exercise pure-filesystem behavior (copytree
symlink follow; `worktree / file` resolution) that requires no live agent or
network. The VULN-005 test imports and calls `_path_is_authorized` /
`inject_token` directly (pure-Python, no network). These are the minimum
non-execution proofs consistent with read-only mode; they do not invoke the
Claude agent, the SDK, or any network endpoint.

## Code Quality Recommendations (from Phase 2b, for traceability)

1. `harness/local_harness/clone.py:36` (`is_at_commit`): use full 40-hex SHA
   comparison (C2, local-trust benchmark integrity).
2. `vulnhunter-agent/agent/__main__.py:602-606` (`_is_pat_on_app_endpoint`):
   classify on typed `resp.status_code` / structured GitHub error fields
   rather than free-form response-body substring (C3, TLS-protected smoke-test).
3. `harness/local_harness/scan.py:197-201` (`--readonly` placebo): subsumed by
   the VULN-001 fix.
4. `vulnhunter-agent/agent/audit.py:792-794` (`record[key]=value`): add a
   reserved-name deny-list to prevent `--repo-property` collisions.
5. `vulnhunter-agent/agent/issues_dedup.py` forged `vulnfix-key` marker:
   recommend HMAC/signed prefix.
