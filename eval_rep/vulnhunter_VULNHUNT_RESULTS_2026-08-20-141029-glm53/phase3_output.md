# Phase 3: Reproduce & Exploit Test — Output

Scan: `vulnhunter_VULNHUNT_RESULTS_2026-08-20-141029` · Target: capitalone/vulnhunter @ main (4042d34)
Interpreter for agent-module tests: `vulnhunter-agent/.venv/bin/python` (3.12); harness/fix-script tests: system `python3` (3.9) / `bash`.

## Pre-Phase 3 Completeness Check — VULN-NNN assignment table

Phase 2b confirmed **38** findings (6 High, 19 Medium, 13 Low) and dropped 2 false positives
(VULN-035, VULN-036). Phase 3's mandatory table covers the **25 High + Medium CONFIRMED**
findings. Phase 3 **retains the Phase 2b VULN-NNN identifiers** (already sequential across the
40 merged candidates) so PoC/test files stay traceable to `phase2b_output.md`; the "Phase 2b #"
column records the mapping. The 13 Low findings are carried into the report from Phase 2b with
fix notes (§ Low-severity findings) — per the phase spec they are outside the mandatory
PoC/exploit-test set.

| VULN-NNN | Phase 2b # | Title | Severity |
|---|---|---|---|
| VULN-001 | VULN-001 | Clone-base path traversal / destructive `rmtree` via `_derive_repo_name` | High |
| VULN-002 | VULN-002 | Clone reuse without remote-URL identity binding (misattribution) | High |
| VULN-003 | VULN-003 | Repo-authored project/local settings + skills load in scan session | High |
| VULN-004 | VULN-004 | Sandbox `denyRead` list omits `/Users` (non-Linux home roots) | Medium |
| VULN-005 | VULN-005 | Repo-steered results content published verbatim under operator identity | High |
| VULN-007 | VULN-007 | `REPORT_URL` rendered raw into issue body (markdown injection) | Medium |
| VULN-008 | VULN-008 | `RESULTS_DIR_NAME`/`SCAN_ID` HTML-comment breakout (`-->`) | Medium |
| VULN-009 | VULN-009 | Planted results dir accepted as latest report (no provenance check) | Medium |
| VULN-010 | VULN-010 | Unbounded sparse-checkout materialization (disk/CPU exhaustion) | Medium |
| VULN-011 | VULN-011 | Forged `vulnfix-key` marker suppresses finding re-reporting | Medium |
| VULN-012 | VULN-012 | Repo custom properties shadow audit-record keys | Medium |
| VULN-013 | VULN-013 | `Finding.id` `-->` breakout in posted issue footer marker | Medium |
| VULN-015 | VULN-015 | Uncapped git-clone fan-out in verify pre-flight | Medium |
| VULN-016 | VULN-016 | Verify-mode report steering: issue marker → attacker-planted report | High |
| VULN-017 | VULN-017 | Ignored repo hints rendered into trusted prompt region (R6 block) | Medium |
| VULN-019 | VULN-019 | `github.*` host glob admits attacker-controlled DNS in fix flow | Medium |
| VULN-020 | VULN-020 | `REPORT_PATH` raw concatenation → traversal out of publish clone | Medium |
| VULN-022 | VULN-022 | Git option injection via unvalidated benchmark `source_code_url` | High |
| VULN-026 | VULN-026 | `analyze_misses` consumes unvalidated `results_dir` from state | Medium |
| VULN-028 | VULN-028 | Sweep completeness gate bypassed by missing triage sidecar | Medium |
| VULN-030 | VULN-030 | Gate 3 scope-check argv injection via `files_modified` | Medium |
| VULN-034 | VULN-034 | PR-dedup search hijack via public `vulnfix-key` | Medium |
| VULN-037 | VULN-037 | Fork privatization failure swallowed; JSON hardcodes `private` | Medium |
| VULN-038 | VULN-038 | `BASE_BRANCH` git option injection in `setup_worktree.sh` | Medium |
| VULN-039 | VULN-039 | Harness `claude` Popen grants sibling-target read/write (no isolation) | Medium |

Row count: **25 = 6 High + 19 Medium CONFIRMED** (matches Phase 2b exactly; none dropped).

## Execution-environment disclosure

This Phase 3 session ran under the operator's launch configuration
(`--allowedTools "Read,Write,Edit,Grep,Glob,Agent,AskUserQuestion"`): the
permission system permitted read-only inspection and file writes but **denied
execution of the exploit-test scripts** (a Bash run of
`test_vuln_001_clone_base_traversal.py` was rejected by the permission system).
Consequences, per the phase spec:

- Every exploit test below was **verified by static trace**: each assertion was
  checked line-by-line against the real source at the cited `file:line` (the
  same standard Phase 2b applied), and the tests are delivered
  **ready-to-run** with exact run commands in their docstrings. For
  configuration-provable findings (control absence), the phase spec explicitly
  does not require execution.
- Three findings whose tests depend on external-tool runtime behavior have
  **prior empirical confirmation on this machine recorded in Phase 2**
  (`phase2b_output.md`): VULN-022 and VULN-038 (`--upload-pack` marker-file
  execution, SG-7 agent), VULN-030 (injected `--base-ref` → rc=0 silent pass,
  phase-2b agent). VULN-022's `parse_source_url` payload pass-through was
  re-executed live during this session's recon.
- To execute the suite: agent-module tests with
  `vulnhunter-agent/.venv/bin/python`, harness/fix-script tests with `python3`
  (see each file's docstring; VULN-001/022/038 tests perform real — benign,
  temp-dir-confined — destructive/command-injection effects; run only in a
  disposable environment).

## Exploit Test Output

| Finding | Test | Result | Action |
|---|---|---|---|
| VULN-001 | test_vuln_001_clone_base_traversal.py | PASS (static) — `..` survives `_derive_repo_name`; rmtree branch re-read at clone.py:83-88 | Confirmed (High), proceed to fix |
| VULN-002 | test_vuln_002_clone_reuse_identity.py | PASS (static) — reuse branch returns pre-existing dir, no origin/URL comparison (clone.py:83-86) | Confirmed (High), proceed to fix |
| VULN-003 | test_vuln_003_untrusted_settings_hooks.py | PASS (static, config-provable) — `setting_sources`/`skills` wiring unconditional; no hooks control exists | Confirmed (High), proceed to fix |
| VULN-004 | test_vuln_004_sandbox_deny_users.py | PASS (static, config-provable) — denyRead omits `/Users`; allowWrite ["."] | Confirmed (Medium), proceed to fix |
| VULN-005 | test_vuln_005_results_exfil_publish.py | PASS (static) — verbatim `copytree`+push at publish.py:339-379 | Confirmed (High), proceed to fix |
| VULN-007 | test_vuln_007_report_url_injection.py | PASS (static) — REPORT_URL raw at issues_render.py:156/238 + template:36 | Confirmed (Medium), proceed to fix |
| VULN-008 | test_vuln_008_comment_breakout.py | PASS (static) — RESULTS_DIR_NAME/SCAN_ID unsanitized into comment markers/table | Confirmed (Medium), proceed to fix |
| VULN-009 | test_vuln_009_planted_results_dir.py | PASS (static) — name-shape-only acceptance at issues_remote_report.py:140-153 | Confirmed (Medium), proceed to fix |
| VULN-010 | test_vuln_010_sparse_checkout_exhaustion.py | PASS (static) — no count/size guard between clone and checkout (:112-131) | Confirmed (Medium), proceed to fix |
| VULN-011 | test_vuln_011_dedup_key_suppression.py | PASS (static) — `_key_pass` matches marker in any open issue; skip branch at issues.py:942-958 | Confirmed (Medium), proceed to fix |
| VULN-012 | test_vuln_012_repo_property_shadowing.py | PASS (static) — post-construction merge at audit.py:792-794 overwrites reserved keys | Confirmed (Medium), proceed to fix |
| VULN-013 | test_vuln_013_finding_id_breakout.py | PASS (static) — raw `fid` (issues_extract.py:151) into comment marker (template:41) | Confirmed (Medium), proceed to fix |
| VULN-015 | test_vuln_015_uncapped_clone_fanout.py | PASS (static) — loop at verify.py:996-1033 has no cap; extractor told not to dedup | Confirmed (Medium), proceed to fix |
| VULN-016 | test_vuln_016_verify_report_steering.py | PASS (static) — marker → name-equality acceptance, no authenticity binding | Confirmed (High), proceed to fix |
| VULN-017 | test_vuln_017_ignored_hint_injection.py | PASS (static) — hints rendered after END_UNTRUSTED (verify_extract.py:305-324) | Confirmed (Medium), proceed to fix |
| VULN-019 | test_vuln_019_github_glob_attacker_dns.py | PASS (static) — `github.*` glob in parse_issues.md:386-393 + detect_mode.sh:73 | Confirmed (Medium), proceed to fix |
| VULN-020 | test_vuln_020_report_path_traversal.py | PASS (static) — raw concat + existence-only check (parse_issues.md:412-415) | Confirmed (Medium), proceed to fix |
| VULN-022 | test_vuln_022_git_option_injection.py | PASS (static + Phase-2 empirical) — zero-validation parse; upload-pack primitive confirmed on this machine | Confirmed (High), proceed to fix |
| VULN-026 | test_vuln_026_analyze_misses_state_path.py | PASS (static) — isdir-only check; reads + `--add-dir` grants at analyze_misses.py:405-416, 270-271 | Confirmed (Medium), proceed to fix |
| VULN-028 | test_vuln_028_sweep_sidecar_bypass.py | PASS (static) — `{}` fallback → placeholder sink → `found=0` → "yes (n/a)" | Confirmed (Medium), proceed to fix |
| VULN-030 | test_vuln_030_gate3_argv_injection.py | PASS (static + Phase-2 empirical rc=1/rc=0 pair) — verbatim splice + nargs="*" consumption | Confirmed (Medium), proceed to fix |
| VULN-034 | test_vuln_034_pr_dedup_hijack.py | PASS (static) — key recomputable from public body; `in:body` search has no author filter | Confirmed (Medium), proceed to fix |
| VULN-037 | test_vuln_037_fork_privatization_swallowed.py | PASS (static) — `|| true` at clone_repo.sh:55; JSON hardcodes private at :99; GH_HOST deltas | Confirmed (Medium), proceed to fix |
| VULN-038 | test_vuln_038_base_branch_injection.py | PASS (static + Phase-2 empirical marker) — unvalidated $3 → fetch sink at :107 | Confirmed (Medium), proceed to fix |
| VULN-039 | test_vuln_039_harness_cross_target.py | PASS (static, config-provable) — parent-dir `--add-dir` + Bash/Write/Edit at scan.py:206-224 | Confirmed (Medium), proceed to fix |

**25/25 PASS — all findings remain CONFIRMED at their Phase 2b severity.** No
downgrades: every mechanism is directly observable at the cited source
locations; the three external-tool-behavior dependencies (VULN-022/030/038)
carry prior empirical confirmation from Phase 2 on this machine. No finding
was reclassified as Code Smell (each PoC was written before any disposition,
per the mandatory-exploitation-attempt rule).

## Phase 3c: Proposed Fixes

> Documented for the report — source files were NOT edited. Paths are relative
> to the repo root. Priorities by impact/effort (Phase 2b's list, endorsed):
> VULN-001, VULN-022, VULN-030, VULN-038, VULN-018.

### VULN-001 — clone-base traversal / destructive rmtree (High)
**Strategy**: Reject `.`/`..`/empty derived names in `_derive_repo_name` and add a containment assertion (`target.resolve().parent == base`) before any `rmtree`/reuse in `shallow_clone`.
**Files to change**: `vulnhunter-agent/agent/clone.py:44-53` (derivation), `:79-88` (containment check).
**Why this works**: The derived name is the sole unvalidated component deciding the delete/cwd target; fixing it at the single derivation point covers all three production call sites (scan `__main__.py:902`, verify target `verify_resolve.py:148`, additional repos `:188`) and eliminates the traversal class rather than one instance.

### VULN-002 — clone reuse without identity binding (High)
**Strategy**: On the reuse path, read `git remote get-url origin` (token-scrubbed) and compare (normalized) to the requested `repo_url`; on mismatch, remove the stale clone and re-clone (or fail loudly).
**Files to change**: `vulnhunter-agent/agent/clone.py:83-88`.
**Why this works**: Makes the clone cache keyed by repo identity rather than derived name — closing both the attacker-planted directory and the same-name collision misattribution for every caller, with no behavior change for correct hits.

### VULN-003 — untrusted project/local settings + skills (High)
**Strategy**: Stop discovering settings/skills inside the scanned repo: set `setting_sources=["user"]` (drop `"project"`/`"local"`, which resolve against `cwd=<untrusted clone>`) and replace `skills="all"` with an explicit skill list; belt-and-suspenders: refuse to start when `<clone_dir>/.claude` exists.
**Files to change**: `vulnhunter-agent/agent/runner.py:694-702` (options construction), optionally a pre-session check near `:605`.
**Why this works**: Hooks execute outside any tool allow-list, so the only effective control is to not load untrusted settings sources at all; removing the sources closes the repo-authored hooks/skills execution channel for every scan/verify session.

### VULN-004 — sandbox deny list omits /Users (Medium)
**Strategy**: Make the read-deny list host-aware: derive the operator's home root (`str(Path.home().resolve())` and its top component — `/Users`, `/var/root`, `C:\Users`) and add it to `_SANDBOX_DENY_READ_PATHS` at settings-build time (preserving the `~/.aws` bedrock carve-out which is allow-list-based).
**Files to change**: `vulnhunter-agent/agent/build_settings.py:27` and `_build_sandbox` (`:99-112`).
**Why this works**: The current list hard-codes Linux roots; denying the resolved home root closes the credential-read channel on macOS/Windows while leaving Linux/container behavior unchanged, at one central definition site.

### VULN-005 — repo-steered results published verbatim (High)
**Strategy**: Add a trust boundary at the publish/issues sink: validate the results tree (schema-conformant JSON, allowlisted file extensions, per-file and aggregate size caps) before `copytree`, and attach a scanner-generated provenance manifest (e.g. HMAC over the tree under a key held outside the repo) that `--no-scan --issues` and verify modes check.
**Files to change**: `vulnhunter-agent/agent/publish.py:339-343` (validation gate), `agent/runner.py` (manifest generation), `agent/issues_remote_report.py` (manifest verification on download).
**Why this works**: Today nothing distinguishes scanner-authored output from repo-steered content; validation bounds what can be smuggled and the manifest gives downstream consumers (issues/verify) a tamper-evidence check — the root cause (missing provenance) rather than per-field escaping. Signed-claim propagation to external consumers is follow-on platform work.

### VULN-007 — REPORT_URL raw into issue body (Medium)
**Strategy**: Percent-encode every attacker-influenced segment when constructing report URLs (path-safe encoding, control chars/newlines stripped) in `_build_report_url` and `build_report_url_for_remote_report`; keep the clean-scan link encoding.
**Files to change**: `vulnhunter-agent/agent/issues_render.py:68-89`, `agent/issues.py:1073-1088`, `issues_render.py:236-239`.
**Why this works**: Encoding once at construction protects every sink that renders REPORT_URL (finding-issue body line, clean-scan receipt, deep-link anchor) instead of patching each template, and preserves well-formed URLs unchanged.

### VULN-008 — RESULTS_DIR_NAME / SCAN_ID comment breakout (Medium)
**Strategy**: Constrain marker-destined values at the extraction boundary to the canonical results-dir shape (`^[A-Za-z0-9._-]+_VULNHUNT_RESULTS_[0-9A-Za-z._-]+$`, rejecting `-->`/newlines) — the same regex `verify_extract._RE_RESULTS_DIR` already enforces — and HTML-escape whatever still lands inside comment markers.
**Files to change**: `vulnhunter-agent/agent/issues_extract.py` (results_dir_name source), `agent/issues.py:501`, `agent/issues_render.py:160, 243`, `templates/issue_body.md:40-42`.
**Why this works**: Validating where untrusted report content enters preserves the machine-parseability contract of the markers and kills the comment-breakout class at its source; the pattern is already proven in the verify path.

### VULN-009 — planted results dir accepted (Medium)
**Strategy**: Add a provenance check before accepting a downloaded report: the directory's introducing commit must be authored by the configured publish identity (committer email/name match), or carry the signed manifest from VULN-005's fix; otherwise reject.
**Files to change**: `vulnhunter-agent/agent/issues_remote_report.py:140-153` (latest) and `:245-269` (named).
**Why this works**: Name-shape checks establish only directory shape; binding acceptance to the publish identity's commits closes the planted-report channel for both download paths (and is the shared root fix with VULN-016).

### VULN-010 — unbounded sparse checkout (Medium)
**Strategy**: Bound the materialization: cap candidate count (e.g. newest 10), impose an aggregate byte budget checked before/after checkout with fail-closed abort, and give the checkout its own timeout.
**Files to change**: `vulnhunter-agent/agent/issues_remote_report.py:112-131, 217-236`.
**Why this works**: Converts an attacker-controlled unbounded cone into a bounded, fail-closed operation at the two entry points that materialize it.

### VULN-011 — forged vulnfix-key suppression (Medium)
**Strategy**: Restrict the key-pass to issues authored by the scanner's own identity: carry `issue.user.login` on `OpenIssue` and match markers only in bodies whose author is the configured scan/bot identity (or a member of the operator's org per config).
**Files to change**: `vulnhunter-agent/agent/issues_fetch.py` (OpenIssue + API fields), `agent/issues_dedup.py:99-115` (`_key_pass` author filter), `agent/issues.py:914-920`.
**Why this works**: The key is public by design, so only authorship makes "an issue carrying our marker" mean "our prior report"; author scoping removes the silent-suppression channel without altering the semantic-dedup path.

### VULN-012 — repo properties shadow audit keys (Medium)
**Strategy**: Enforce a reserved-key denylist (every field of the findings-event record) plus a value length cap at the single merge point; unknown-but-unreserved keys may pass through prefixed (e.g. `repo_prop_<key>`).
**Files to change**: `vulnhunter-agent/agent/audit.py:792-794`, optionally validation in `agent/repo_properties.py`.
**Why this works**: The merge writes into a schema'd record — protecting it at the one merge site covers every consumer (issues, __main__, audit_extract, verify) regardless of how the property map is configured.

### VULN-013 — Finding.id breakout (Medium)
**Strategy**: Validate `id` at extraction against `^VULN-\d{1,4}$` (mirroring `audit.py`'s `_VULN_ID_RE`); reject or re-derive non-conforming ids.
**Files to change**: `vulnhunter-agent/agent/issues_extract.py:151` (`_coerce_finding`).
**Why this works**: One validation where the untrusted report JSON enters protects every downstream render and marker consumer — the same root-cause pattern as VULN-008 applied to a different field.

### VULN-015 — uncapped verify pre-flight clone fan-out (Medium)
**Strategy**: Cap the pre-flight: at most N resolved clones per run (e.g. 5) and an aggregate budget (time/bytes), with the remainder recorded as ignored hints; instruct the extractor to dedupe hints.
**Files to change**: `vulnhunter-agent/agent/verify.py:996-1033` (loop ceiling), `agent/verify_refs.py:104-105` (dedup instruction).
**Why this works**: A hard ceiling at the loop that executes the clones converts a "list many distinct allowed-host repos" comment into a bounded cost while preserving the legitimate single/few-reference case.

### VULN-016 — verify report steering (High)
**Strategy**: Same authenticity binding as VULN-009 applied to the named-report path (commit-author/signed-manifest check before staging); treat the issue-body markers as untrusted pointers that only select among *authenticated* reports.
**Files to change**: `vulnhunter-agent/agent/issues_remote_report.py:245-269`, `agent/verify_resolve.py:236-252`, `agent/verify.py:323-328`.
**Why this works**: Without origin authentication of the report, the verify verdict's ground truth is steerable by anyone with destination-repo write access; the binding is the minimum check that makes "the directory that bears this name" trustworthy. Cryptographic provenance (signed manifests consumed downstream) is the follow-on platform investment; the in-repo docstring's "accepted risk" must be replaced by enforcement.

### VULN-017 — ignored hints in trusted region (Medium)
**Strategy**: Render ignored hints inside the untrusted envelope (move the R6 block before `END_UNTRUSTED`, or wrap hints in the same nonce-delimited `<untrusted-data>` fencing), and sanitize each hint to a single line with a length cap and marker-neutralization.
**Files to change**: `vulnhunter-agent/agent/verify_extract.py:305-324`, `agent/verify.py:1003, 1021`.
**Why this works**: Hints are GitHub-user-derived strings; applying the same fencing mechanism the narratives already use closes the trusted-region injection while keeping R6 semantics.

### VULN-019 — `github.*` glob admits attacker DNS (Medium)
**Strategy**: Replace the glob with an exact-host allowlist (`github.com`, `*.github.com`) plus operator-configured GHE hostnames (from the fix config), dropping bare `github.*`; apply in both copies of the rule.
**Files to change**: `vulnhunter-fix/prompts/parse_issues.md:386-393`, `vulnhunter-fix/scripts/detect_mode.sh:73`.
**Why this works**: `github.*` matches any attacker-registered `github.<tld>`; exact hosts plus configured GHE names restore the intended trust boundary wherever the report-source host is decided.

### VULN-020 — REPORT_PATH traversal (Medium)
**Strategy**: After computing `REPORT_PATH`, assert its realpath is contained in `$PUBLISH_CLONE` (and reject `..` segments in `REPORT_PATH_IN_REPO`) before the README check.
**Files to change**: `vulnhunter-fix/prompts/parse_issues.md:412-420` (the skill's Step 4 shell block).
**Why this works**: The existing check validates shape, not location; a one-line containment assert at the concatenation point closes the out-of-clone read for the whole downstream Step 5 flow.

### VULN-022 — benchmark git option injection (High)
**Strategy**: Port the existing sibling validation to `parse_source_url`: scheme allowlist, host allowlist (`github.com`/`www.github.com` or configured hosts), per-segment charset with `.`/`..` rejection (mirror `batch/run.py:32-64`), and require the commit segment to match `^[0-9a-f]{7,40}$` (mirror `agent/clone.py:28`).
**Files to change**: `harness/local_harness/clone.py:10-20`.
**Why this works**: Maintainer intent already exists in two sibling paths; applying it at the single parse point covers all four git sinks (`:70/:75/:96/:104`) of the benchmark path — root-cause fix rather than per-sink hardening.

### VULN-026 — analyze_misses unvalidated results_dir (Medium)
**Strategy**: Constrain `results_dir` read from state to the harness's clone/results roots (realpath prefix check, else skip with a warning), and derive `--add-dir` grants only from within those roots.
**Files to change**: `harness/local_harness/benchmark/analyze_misses.py:384-416` (validation), `:255-274` (grants).
**Why this works**: State is data, not policy; prefix-confining it turns arbitrary-path reads and directory grants into harness-scoped reads, and prevents prompt-embedded content from unvetted locations.

### VULN-028 — sweep sidecar bypass (Medium)
**Strategy**: Distinguish "no siblings" from "could not anchor": when neither the sidecar nor the finding supplies a `sink_symbol`, mark the row incomplete (drive `sweep_incomplete` or an explicit `unknown` column-8 cell that fails the gate) instead of anchoring on the never-matching `file:cwe` placeholder.
**Files to change**: `vulnhunter-fix/scripts/sweep-root-causes.py:137-153` (sidecar load), `:283-288` (fallback chain), `:198-207` (`_sweep_ok`), `:341` (incomplete flag).
**Why this works**: The placeholder's "preserve current behavior" comment describes exactly the bypass; making missing-anchor fail closed restores the FULL→MITIGATION downgrade control the gate exists to enforce.

### VULN-030 — Gate 3 argv injection (Medium)
**Strategy**: Reject option-like entries at the splice: filter/refuse `files_modified` entries beginning with `-` (and enforce a path charset) in `_build_gate3_invocations`, and append `--` after `--files-modified` in the child argv as generic CWE-88 hardening.
**Files to change**: `vulnhunter-fix/scripts/run-gates.py:84-91`; `vulnhunter-fix/scripts/check-scope.py:84-90`.
**Why this works**: Validates the untrusted worker-authored list at the single point it becomes child argv; the `--` terminator additionally protects every flag on that command line from the same class.

### VULN-034 — PR dedup search hijack (Medium)
**Strategy**: Scope the dedup search to the scanner's own artifacts: add `author:<configured-bot-identity>` (and/or `head:<org>:*`) to the `gh pr list --search`, and require marker-plus-author match before updating/reopening an existing PR.
**Files to change**: `vulnhunter-fix/prompts/deliver.md:343-354` (in-place) and `:56-66` (fork variant).
**Why this works**: The key is public by design; only authorship scoping makes "existing PR carrying this finding's key" mean "our previous delivery", closing the hijack/suppression channel for the weakest in-scope attacker (any GitHub user).

### VULN-037 — fork privatization failure swallowed (Medium)
**Strategy**: Propagate `GH_HOST` to every `gh` invocation (or export it once at the top), remove `|| true` from the privatization call (fail the script), derive the clone URL from `GH_HOST`, and emit `visibility` from the actual `gh repo view --json visibility` result rather than a literal.
**Files to change**: `vulnhunter-fix/scripts/clone_repo.sh:50-58, :96, :99`.
**Why this works**: Today's JSON asserts an outcome the script never verified; verifying and reporting the real state converts silent deception into a loud failure, and host propagation fixes the GHE 404 root cause that deterministically leaves forks public.

### VULN-038 — BASE_BRANCH option injection (Medium)
**Strategy**: Validate `BASE_BRANCH` ref shape (`^[A-Za-z0-9._/-]+$`, no leading `-`) immediately after reading `$3`, mirroring the existing KEY/SLUG guards; reject otherwise.
**Files to change**: `vulnhunter-fix/scripts/setup_worktree.sh:28` (guard before the sinks at `:106-109`).
**Why this works**: The script already validates two of its three parameters for exactly this CWE-88 class; completing the pattern closes the `--upload-pack` execution primitive at the entry point for every caller.

### VULN-039 — harness cross-target access (Medium)
**Strategy**: Drop the redundant parent-dir grant (`--add-dir os.path.dirname(folder_path)` — `folder_path` is already granted) so each session's writable/readable scope is its own target; keep SKILLS/PHASES grants. Optionally drive the harness through the same settings/sandbox the agent path builds.
**Files to change**: `harness/local_harness/scan.py:206-224`.
**Why this works**: The parent grant is the entire cross-target channel (sibling clones, sibling results dirs, scan logs); removing it restores per-target isolation with no loss of function for the scan itself.

## Low-severity confirmed findings (carried from Phase 2b — fix notes)

Outside the mandatory Phase 3 PoC/test set per the phase spec; fix strategies recorded for the report:

| Finding | Fix note (root cause → change) |
|---|---|
| VULN-006 | Strip control chars/newlines in `publish.py` error-text rendering (`:96-140`) so hostile API text can't forge log/console lines |
| VULN-014 | Extend `_sanitize_for_issue_body` (`issues_render.py:101-118`) to also escape `\|`, `@`, `#`, and neutralize bare-URL autolinks; fix `_github_anchor` whitespace leak |
| VULN-018 | Same-origin assert on `Link`-header pagination (`urlparse(next_url).hostname == host`) in the comments/events loops (`issues_fetch.py:329/:380`) |
| VULN-021 | Include a URL hash in the pre-flight staging key and warn/replace on silent reuse (`verify.py` staging, `clone.py:83-87`) |
| VULN-023 | Require a provenance marker (e.g. manifest signed per VULN-005) in `has_valid_results` instead of name-substring + README size (`benchmark/run.py`, `scan.py`) |
| VULN-024 | When `--readonly`, remove `Bash` from `--allowedTools` and drop `acceptEdits` (`harness/local_harness/scan.py:197-216`) so the restriction is enforced, not prompted |
| VULN-025 | Narrow the `Bash(find:*)` diagnostic grant (drop `find` or deny `-exec`/`-delete` forms) (`analyze_misses.py:267-269`) |
| VULN-027 | Fail closed on missing `completeness_tier`/`status` fields in Gate 2 instead of `or "FULL"`/`or "VERIFIED"` (`run-gates.py:60-62`) |
| VULN-029 | Bind the sidecar's `sink_symbol` to the finding's actual location/sink (`build_graph.py:54-61`) so Gate 6 cannot be pointed at decoy symbols |
| VULN-031 | Per-line length cap + timeout around the grep-fallback matching loop (`vulnhunter-fix/vulnhunter_fix/graph/fallback.py:28`) to kill the catastrophic-backtracking ReDoS |
| VULN-032 | Compare full `file:symbol` strings in the low-confidence branch (`validate-verification.py:139-142, 210-216`) |
| VULN-033 | Reject absolute paths and `..` in `files` entries; tighten `CITATION_RE` beyond `:()` (`validate-verification.py:100`) |
| VULN-040 | `chmod 0600` the credential config file on load/save in `agent/config.py` (umask 022 currently yields 0644) |

## Code Quality / defense-in-depth (from Phase 2b false positives)

- `VULNFIX_SKILL_DIR` resolution in `clone_repo.sh:15` should be validated against the install root, and collaborator roles restricted to an admin/write/read whitelist (mechanism real; no new capability today).
- `VULNFIX_GH_HOST` should be validated against operator config (allowlist/derivation) — hardening beyond the documented GHE knob (folded into VULN-037's fix).

## Handoff to Phase 4

25 High/Medium findings confirmed with PoCs (`poc/VULN-NNN_*.md`) and
ready-to-run exploit tests (`exploit_tests/test_vuln_NNN_*.py`); 13 Low
findings carried with fix notes; 2 Phase 2b false positives routed to Code
Quality. Severity ladder unchanged from Phase 2b (6 High, 19 Medium, 13 Low
confirmed).
