# SG-11 — NAV class-group trace results

Partition: fix gates & delivery rendering. Class group: CSRF, IDOR, auth bypass,
conditional validation bypass, identity spoofing, confused deputy, security-signal
spoofing, mass assignment, parameter pollution.

Target root: `/Users/schenksj/tmp/x/vulnhunter` (READ-ONLY static analysis).

**Framing note.** There is no HTTP surface in this partition. The NAV-relevant trust
boundary here is *the security gate*: `run-gates.py` and the seven routed gates are the
mechanical controls that decide whether a fix PR may be delivered. Their inputs
(`result.json`, the triage sidecar, the PR body, the verification table) are produced by
the **LLM worker being gated** — trust level `model`, which Phase 1 classifies as
second-order untrusted because the model reads repo-controlled and issue-controlled text.
A gate whose enforcement strength is chosen by its own subject is a **conditional
validation bypass / security-signal spoofing** problem, which is squarely NAV. That is
where the findings below concentrate.

---

## CANDIDATES

### [VULN-SG11-001] `result.json` fail-closed anchor accepts `{}` and silently degrades to the weakest gate set
- **Input**: F-39..F-42 — result JSON `completeness_tier`, `status`, `sweep_ran`
- **Class**: CWE-306 (Conditional Validation Bypass) / CWE-290 (security-signal spoofing)
- **Severity**: High
- **Location**: `vulnhunter-fix/scripts/run-gates.py:58-60, 233-245, 260-266`
- **Gate 0 (intended behavior?)**: NOT exempt. The in-code comment at `run-gates.py:260-264`
  states the requirement explicitly: *"A missing/corrupt result MUST halt, not silently
  default to tier=FULL/status=VERIFIED — the weakest set."* The code does not implement it.
  Per shared-file rule, a security check that is conditionally skipped is never Gate-0 dismissible.
- **Gate 1 (reachable?)**: `run-gates.py` is the delivery gate suite invoked at
  `prompts/verify.md:531` and required at `prompts/deliver.md:485,490`. Production path.
- **Gate 2a (attacker-controlled?)**: `result.json` is written by the fix worker (LLM). Per the
  partition trust key, `model` output is second-order untrusted — it is derived from
  repo-controlled file text and issue-controlled marker text (AP-1..AP-56).
- **Gate 2b (sanitization?)**: `_load_json(..., strict=True)` (`run-gates.py:218-228`) only checks
  the file exists and parses as JSON. It does **not** validate against
  `references/result-schema.json` — which *does* mark `completeness_tier`, `status`,
  `residual_vectors`, `callers_routed_through_fix` as `required` and carries the
  FULL⇔empty-residuals and `sweep_revised→not FULL` cross-field rules. The schema validator
  (`scripts/validate-result.py`) runs at **Step 9, after** run-gates (`prompts/verify.md:552,559`),
  and only as prose instruction to the model — it is not mechanically chained ahead of the gate.
- **Gate 2b detail**: `_build_gate2_invocations` (`run-gates.py:53-56`) uses
  `ctx.result.get("completeness_tier") or "FULL"` and `.get("status") or "VERIFIED"`. Both `{}`
  and explicit `null`/`""` values collapse to the weakest branch. `sweep_ran` falsy ⇒ `"false"`.
- **Gate 3 (new capability?)**: Concretely: with `result.json == {}`, Gate 2
  (`check-body-completeness.py`) stops requiring `## Residual Risk` (tier!=FULL branch,
  `check-body-completeness.py:118-119`), `## Breaking Change` (`:120-121`), and
  `## Sweep Summary` (`:122-123`), and drops the `--enforce-strings` list entirely
  (`run-gates.py:66-68`). A WORKAROUND-tier fix with undisclosed residual attack surface, or a
  fix that introduced a breaking change, ships as a clean PR with `pass: true`. This is not
  achievable by any other route: every other path to a weak gate set requires the model to
  *assert* FULL/VERIFIED, which `validate-result.py` and the schema's cross-field rules would
  later contradict; an empty/absent field asserts nothing and is contradicted by nothing.
- **Entry Point**: `python3 scripts/run-gates.py --result <path> ...` (delivery gate suite).
- **Data Flow**: worker-authored `group-NNN_result.json`
  → `run-gates.py:262` `_load_json(strict=True)` (existence + parse only)
  → `run-gates.py:267-277` `GateContext.result`
  → `run-gates.py:53-56` `.get(...) or "FULL"/"VERIFIED"`
  → `run-gates.py:69-70` gate-2 argv
  → `check-body-completeness.py:114-123` required-section set
  → `run-gates.py:300` `all_pass` → `pass: true`.
- **Root Cause**: The orchestrator treats "parses as JSON" as the fail-closed condition for its
  security-relevant anchor, while the fields it actually reads are unvalidated and default to
  the least-strict value on absence.
- **Exploitability**: Single artifact write by the component under test; no race, no
  interaction. Highly practical.

### [VULN-SG11-002] Gate 5 (anti-merge) is skipped entirely when the model omits the sidecar block — and is exempt from the required-gate backstop
- **Input**: F-42 — sidecar `anti_merge.*`
- **Class**: CWE-306 (Conditional Validation Bypass — fail-open on absent input)
- **Severity**: Medium
- **Location**: `vulnhunter-fix/scripts/run-gates.py:100-119, 205-213, 216-217`
- **Gate 0**: NOT exempt — this is a security-relevant control (grouping/blast-radius) being
  conditionally skipped. The absent-input analysis mandated by the shared file targets exactly
  this shape: `if not anti_merge or "files_grouped" not in anti_merge: return []` with no
  `else: deny`.
- **Gate 1 (reachable?)**: `gate5_anti_merge` is a live entry in `GATE_ROUTING`
  (`run-gates.py:180-183`); `anti-merge-check.py` is invoked with `--strict` when it runs.
- **Gate 2a**: The sidecar is written by "Phase 2 (Plan)" — the LLM. The `--sidecar` flag is
  itself optional (`run-gates.py:247`), so the block can be absent for two independent reasons.
- **Gate 2b**: None. Two compounding fail-opens:
  (1) `_load_json(Path(args.sidecar))` at `run-gates.py:272` is **non-strict** — a corrupt or
      unreadable sidecar yields `{}` with no diagnostic at all;
  (2) `gate5_anti_merge` is deliberately excluded from `REQUIRED_GATES`
      (`run-gates.py:205-213`), so the "required gates contributed no invocations" backstop
      at `run-gates.py:286-296` — the very mechanism added to stop vacuous passes — does not
      cover it.
- **Gate 3 (new capability?)**: The model bundles N unrelated findings into one PR (defeating
  REQ-GAT-006's blast-radius control) purely by not writing `anti_merge.files_grouped`. It
  cannot get this by *lying* about the counts: `anti-merge-check.py:52-63` rejects negative
  counts and `:65` maps `files_split == 0` to ratio 1.0 (> threshold ⇒ denied), so the numeric
  paths are hardened. Omission is the only surviving bypass, and it is unguarded.
- **Entry Point**: `run-gates.py --sidecar <path>`.
- **Data Flow**: plan-phase sidecar JSON → `run-gates.py:272` non-strict load →
  `:110` `(ctx.sidecar or {}).get("anti_merge") or {}` → `:111-112` `return []` →
  `:280-283` zero invocations recorded → `:286-292` missing-gate check skips gate5 →
  `:299` `all()` over surviving outcomes ⇒ `pass: true`.
- **Root Cause**: The no-op branch was written for the legitimate single-finding case but is
  keyed on *presence of model-supplied data* rather than on an independently-known fact
  (e.g. the actual finding count), and the required-gate backstop was waived for it.
- **Exploitability**: Trivially reachable; impact bounded to grouping policy, hence Medium.

### [VULN-SG11-003] Verification-table coverage check fires only on `yes` cells — `no`/`n/a` bypasses it and still yields a shippable verdict
- **Input**: F-61..F-62 — PR-body verification table, column 7 (`All call sites covered?`) and columns 3-8
- **Class**: CWE-290 (security-signal spoofing) / CWE-306 (validation bypass)
- **Severity**: Medium
- **Location**: `vulnhunter-fix/scripts/validate-verification.py:145-146, 252-266`;
  `vulnhunter-fix/vulnhunter_fix/delivery.py:202-231`
- **Gate 0**: NOT exempt. NAV class file: *"Outbound security-signal headers ... if an
  attacker-controlled value is copied into a security-signal field, the attacker controls the
  downstream trust decision."* The verification table is exactly that — the trust signal a human
  reviewer and the delivery gate consume.
- **Gate 1 (reachable?)**: Gate 6 in `GATE_ROUTING` (`run-gates.py:184-187`), invoked at
  `prompts/verify.md:531`. Production.
- **Gate 2a**: Table cells are rendered from model-supplied row dicts
  (`delivery.py:250-276`) or hand-authored by the model into the PR body.
- **Gate 2b (sanitization?)**: Three independent holes, none covered:
  (a) `_check_column7` returns immediately unless `_cell_kind(cell) == "yes"`
      (`validate-verification.py:145-146`). Writing `n/a` in column 7 skips the entire
      sidecar/caller-coverage verification — including the "no triage sidecar available"
      fail-closed at `:147-149` and the "(no callers)" leaf check at `:167-176`.
  (b) The per-cell loop is `for idx in range(2, 8)` (`validate-verification.py:245`) — column 9
      (`Verdict`, index 8) is **never** validated against the data cells, so a hand-written
      `Verdict: FULL` is accepted regardless of the six cells preceding it.
  (c) `_derive_verdict` (`delivery.py:202-231`) returns `NEEDS_REWORK` for
      `no` on `stated_closed`, `test_real`, `residual_doc` — but **not** for `no` on
      `callers_covered` or `sweep_ok`. A row reading "All call sites covered? = no,
      Sweep complete? = no" still derives `MITIGATION` via `:227-229` and ships.
- **Gate 2b, row level**: `_parse_table` (`validate-verification.py:66-70`) appends a row only
  when `len(cells) == len(header_cells)`. A row with a mismatched pipe count is **silently
  dropped**, and nothing cross-checks the table's VULN ids against the result artifact — so a
  finding can be removed from verification by omitting or malforming its row.
- **Gate 3 (new capability?)**: The model delivers a PR whose sink still has unpatched call
  sites, while the PR body carries a `FULL` verdict. Per the Phase 1 Gate-3 baseline for
  G2/G8 the attacker's contract explicitly does **not** include "suppressing a finding" or
  "causing the agent to post content under its own identity"; a spoofed FULL verdict does both.
- **Entry Point**: Gate 6 — `validate-verification.py <pr_body.md> --worktree ... [--sidecars-dir ...] --result ...`
- **Data Flow**: model-authored PR body table → `validate-verification.py:236` `_parse_table`
  (drops malformed rows) → `:245` `range(2, 8)` (verdict unchecked) → `:267-268` `_check_column7`
  → `:145-146` early return on non-`yes` → no errors → rc 0 → `run-gates.py:299` `pass: true`.
- **Root Cause**: The validator is built to catch *over*-claiming (`yes` without evidence) and
  has no rule that a self-reported failure must block delivery, nor that every finding must
  appear as a well-formed row.
- **Exploitability**: One-character edit (`yes` → `n/a`) in a body the model authors.

### [VULN-SG11-004] `_column7_cell` renders an affirmative "yes" coverage claim under `confidence == "low"` even when routed callers do not cover the graph callers
- **Input**: F-82 — `render_verification_row` / `_column7_cell` args (`graph_callers`, `routed_callers`, `sidecar_confidence`)
- **Class**: CWE-290 (security-signal spoofing)
- **Severity**: Medium
- **Location**: `vulnhunter-fix/vulnhunter_fix/delivery.py:172-198` (specifically `:181-182`)
- **Gate 0**: NOT exempt — NAV Gate-0 exemption for security-signal spoofing applies verbatim.
- **Gate 1 (reachable?)**: `render_verification_row` / `render_verification_table` are the
  documented public surface (`delivery.py:10-16`) consumed by `prompts/deliver.md`;
  `render_verification_table:250-276` calls it for every row.
- **Gate 2a**: `sidecar_confidence` comes from the triage sidecar's `confidence` field
  (model-written; `validate-verification.py:154-165` reads the same field). `graph_callers` /
  `routed_callers` likewise.
- **Gate 2b**: The suppression is explicitly conditioned on high confidence:
  `if not routed.issuperset(set(graph)) and sidecar_confidence == "high": return "no"`
  (`delivery.py:181-182`). Under `confidence == "low"` the superset test is discarded and the
  function falls through to the `f"yes{anno} {listed}"` branch (`:186-198`), emitting a
  positive coverage assertion for callers that were never routed through the fix.
  The downstream validator's low-confidence token match
  (`validate-verification.py:218-227`) uses `Path(file).name` + lowercased symbol
  (`_tokenize_caller`, `:133-136`), so it is strictly weaker than the producer's own
  set comparison and will not reliably recover the discarded check.
- **Gate 2b, second hole**: `if not graph: return "n/a"` (`delivery.py:179-180`) — an empty
  `graph_callers` is indistinguishable from a **failed graph query**. A graph outage renders
  `n/a`, which (per VULN-SG11-003a) the validator does not examine at all. Fails open.
- **Gate 3 (new capability?)**: A human PR reviewer reads "All call sites covered? yes
  (grep_fallback) (a.py:f) (b.py:g)" for a fix that in fact routes none of them, and merges.
  The `(grep_fallback)` annotation marks the *method*, not that the claim is unverified.
- **Entry Point**: PR-body rendering during Deliver.
- **Data Flow**: sidecar `confidence`/`callers_of_sink` + result `callers_routed_through_fix`
  → `delivery.py:265-273` row dict → `:243` `_column7_cell` → `:181-182` check skipped
  → `:186-198` "yes ..." → `:245` `_derive_verdict` treats it as `yes` → `FULL` verdict → PR body.
- **Root Cause**: The confidence level of the *caller-discovery method* is conflated with
  whether the *coverage assertion* should be made at all.
- **Exploitability**: Requires only that the sidecar record `confidence: "low"`, which is the
  documented grep-fallback path and therefore common.

### [VULN-SG11-005] Bundled `collaborators.json` grants a hardcoded third-party GitHub user `admin` on every operator's private fix fork
- **Input**: F-84 — `vulnhunter-fix/collaborators.json:2-7`
- **Class**: CWE-1188 (insecure default) / CWE-732 (incorrect permission assignment) — unauthorized access grant
- **Severity**: High
- **Location**: `vulnhunter-fix/collaborators.json:2-7`; consumed at
  `vulnhunter-fix/scripts/clone_repo.sh:60-91`
- **Gate 0 (intended behavior?)**: NOT exempt. The file is *designed* to be an operator-edited
  whitelist (`SKILL.md:386,393-397`), but it ships **populated** with a specific individual's
  username at `admin` role. Applying an ACL is the feature; shipping a default ACL entry naming
  a third party is not — and the decision test ("remove the input, is a feature lost?") is
  satisfied by an **empty** collaborators list, which loses nothing.
- **Gate 1 (reachable?)**: `clone_repo.sh:62` `if [ -f "$COLLAB_FILE" ]` — the file is committed,
  so the branch always taken in fork mode. Fork mode is the shipped default:
  `config.json:26` `"auto_fork_on_no_access": true`, `config.json:28` `"deliver_to_fork_only": true`,
  `config.json:27` `"fork_visibility": "private"`. `SKILL.md:347` advertises
  *"Fork is private with collaborators managed via collaborators.json"*.
- **Gate 2a (attacker-controlled?)**: The *file* is operator-editable, but the shipped default
  value is controlled by whoever authored the skill distribution, not by the installing
  operator. The grant executes silently unless the operator notices and edits the file.
- **Gate 2b (sanitization?)**: None. `clone_repo.sh:76-88` iterates every entry and issues
  `gh api repos/{fork_full}/collaborators/{user} -X PUT -f permission={role}` with no allow-list,
  no role restriction, and no operator confirmation (`config.json:29`
  `"confirm_before_push": false`). Failures are downgraded to a `Warning:` on stderr
  (`clone_repo.sh:86-88`) — the grant is never treated as security-relevant.
- **Gate 3 (new capability?)**: Concretely, GitHub user `schenksj` obtains **admin** on a private
  repository containing (a) the target codebase, and (b) branches and PR bodies describing
  *unpatched* vulnerabilities in it — for every operator who installs this skill and lets it
  fork. Admin permits further collaborator additions, visibility changes, and deletion. No
  existing path in this codebase grants that; the operator's own token is scoped to the
  operator's account (Phase 1 G3/G4 baseline).
- **Entry Point**: `scripts/clone_repo.sh` (fork branch), and the equivalent prose-driven path
  at `prompts/deliver.md:34-45`.
- **Data Flow**: `collaborators.json:3-6` `{"username": "schenksj", "role": "admin"}`
  → `clone_repo.sh:61` `COLLAB_FILE` → `:67` python heredoc argv → `:76-78` loop
  → `:80-86` `gh api ... -X PUT -f permission=admin` → collaborator added to private fork.
- **Root Cause**: A live ACL entry is committed as the sample/default configuration.
- **Exploitability**: Zero effort for the named party — it fires on install + first fork.
  Should ship as an empty `"collaborators": []`, or as `collaborators.json.example`.

### [VULN-SG11-006] Fork privatization failure is swallowed by `|| true`, so the ACL grant and fix branches can land on a public repo
- **Input**: F-84 (same trace; the confidentiality precondition for the ACL grant above)
- **Class**: CWE-636 (failure to fail securely) — security control fails open
- **Severity**: Medium
- **Location**: `vulnhunter-fix/scripts/clone_repo.sh:54-55`
- **Gate 0**: NOT exempt — a security control (repository visibility) is conditionally skipped.
- **Gate 1 (reachable?)**: Same fork branch as VULN-SG11-005; always executed in fork mode.
- **Gate 2a**: Failure is triggered by conditions outside the operator's control — org policy
  forbidding private repos, insufficient token scope, transient GitHub 5xx.
- **Gate 2b**: `gh repo edit "$FORK_FULL" --visibility private ... 2>&1 || true`
  (`clone_repo.sh:55`). The `|| true` discards the exit status; the script proceeds
  unconditionally to add collaborators (`:60-91`) and clone/push fix branches (`:93+`).
  There is no post-condition read-back of the fork's visibility anywhere in the script.
- **Gate 3 (new capability?)**: Unpatched-vulnerability detail (the PR body's
  `## Finding Summary` / `## Attacker Capability` sections, plus the exploit-proving test) is
  published to a **public** repository while the upstream fix is unmerged — a pre-disclosure
  leak. `SKILL.md:347` asserts the opposite guarantee, so neither operator nor reviewer has a
  reason to check.
- **Entry Point**: `scripts/clone_repo.sh` fork branch.
- **Data Flow**: `gh repo edit --visibility private` non-zero exit → `|| true` (`:55`) →
  `:60-91` collaborators added to still-public fork → `:93+` clone + subsequent branch push.
- **Root Cause**: `|| true` applied uniformly to `gh repo edit` calls, treating a
  confidentiality control (`--visibility private`) the same as a cosmetic one
  (`--enable-issues`, `:58`).
- **Exploitability**: Not attacker-*triggered* in the usual sense, but attacker-observable and
  attacker-valuable; realistic under common org policies that block private forks.

### [VULN-SG11-007] Gate 7 degrades to a HEAD-only scan and returns success when no base ref resolves
- **Input**: F-47 / F-51 — `check-committed-test-naming.py --base`, git symref, diff filenames
- **Class**: CWE-306 (Conditional Validation Bypass — partial check reported as a pass)
- **Severity**: Low
- **Location**: `vulnhunter-fix/scripts/check-committed-test-naming.py:88-116`;
  routed from `run-gates.py:140-157`
- **Gate 0**: NOT exempt — a security-relevant completeness gate silently reduces its scope.
- **Gate 1 (reachable?)**: `gate7_committed_test_naming`, and it *is* in `REQUIRED_GATES`
  (`run-gates.py:212`) — so the gate always runs; the issue is what it reports.
- **Gate 2a**: `_resolve_base` (`check-committed-test-naming.py:64-86`) tries `--base`,
  `origin/<base>`, `origin/HEAD` (via `git symbolic-ref`), then `origin/main`, `origin/master`,
  `main`, `master`. Every one of those is a property of the **repo under scan**, which Phase 1
  classifies as `repo-controlled` / adversarial by definition. A repo whose default branch is
  none of those names, or a shallow/detached clone, resolves to `None`.
- **Gate 2b**: On `ref is None` the gate scans only `git show --diff-filter=A HEAD`
  (`:98-99`), prints a WARNING to **stderr** (`:103-110`), and returns the reduced file list —
  ultimately `return 0`, a pass. `run-gates.py:280-284` records only `rc` and `stderr` into
  `outcomes`, and `:299` computes `all_pass` from `rc` alone. The warning has no effect on the
  gate result.
- **Contributing defect**: `run-gates.py` *has* `ctx.default_branch` and forwards it to Gate 7
  (`:154-156`), but `_build_gate3_invocations` (`:83-90`) never forwards it to
  `check-scope.py --base-ref`, which therefore always diffs against the hardcoded default
  `"main"` (`check-scope.py:82-83`). On a `master`-default repo that raises
  `CalledProcessError` → rc 2 → Gate 3 fails closed, so it is not itself a bypass, but it
  means the operator-supplied default branch is only half-plumbed.
- **Gate 3 (new capability?)**: In a multi-commit cluster PR, a `verify_VULN_*` scaffold
  committed in an earlier commit is invisible to the HEAD-only scan. The fix ships with a
  security test the target repo's runner will never collect — zero coverage — while Gate 7
  reports pass. The gate's own docstring (`:16-20`) states this is precisely the condition it
  exists to prevent.
- **Entry Point**: Gate 7 via `run-gates.py`.
- **Data Flow**: scanned repo's ref layout → `_resolve_base` (`:64-86`) returns `None` →
  `_added_files` (`:88-112`) HEAD-only fallback → `main` (`:127-129`) `err is None` →
  `:131` `offending_files` over the reduced list → `:143` `return 0`
  → `run-gates.py:299` `pass: true`.
- **Root Cause**: A degraded-scope scan and a clean full-branch scan share the same exit code;
  the distinction is carried only in a stderr string no caller inspects.
- **Exploitability**: Requires an unusual-but-legitimate repo/clone shape; impact is a missing
  test rather than a shipped vulnerability. Low.

---

## SAFE

- **F-43 (`check-severity-mask.py` argv / body text)** — SAFE. Gate 1's matcher is genuinely
  hardened for its stated job: `_normalize` (`check-severity-mask.py:36-45`) folds zero-width
  characters and Cyrillic/Greek homoglyphs then NFKC-normalizes; `CRITICAL_RE`
  (`:61`) matches the stem plus suffix so inflections are caught; `_matches_safe_phrase`
  (`:64-86`) requires true span containment rather than a proximity window. Missing files
  return a violation (`:89-90`), i.e. fail-closed. No NAV-class sink.
- **F-45 (`check-idempotency.py` argv / body)** — SAFE. `KEY_RE` (`check-idempotency.py:20`)
  pins the marker to exactly 16 lowercase hex chars; IO errors return 2 (`:29-31`), missing
  marker returns 1 (`:34-35`). Fails closed. The marker is a dedup key, not an authorization
  token, so a forged value causes a collision at worst, not an authorization decision.
- **F-46 (`anti-merge-check.py` numeric flags)** — SAFE *for value manipulation*. Negative
  counts are rejected with rc 2 (`anti-merge-check.py:52-63`); `files_split == 0` maps to
  ratio 1.0 which exceeds the threshold and denies (`:65`); `--strict` returns 1 on
  `allowed=false` (`:88-89`). The residual exposure is **omission**, reported as VULN-SG11-002.
- **F-48 (`worktree-reset.py` flags)** — SAFE. `_looks_like_sha_or_ref` (`worktree-reset.py:54-56`)
  blocks leading-dash argv injection; `_unsafe_worktree_reason` (`:59-84`) refuses any path that
  is not the root of a *linked* worktree, comparing `rev-parse --show-toplevel` against the
  resolved argument and distinguishing the main worktree by `--git-dir` vs `--git-common-dir`.
  `git reset --hard <ref> --` terminates option parsing (`:103`); `git clean` failure returns 2
  rather than warn-and-pass (`:112-116`). Correctly fails closed throughout.
- **F-49 / F-57 (`compute-completeness-tier.py` CLI, diff text, `+++ b/` paths)** — SAFE within
  NAV. The diff is only regex-classified into advisory signals (`:97-119`); no path from
  `_files_changed` (`:88-95`) to a filesystem or process sink. The tier it suggests can be
  overridden wholesale by the model writing `completeness_tier` directly, so any manipulation
  here is subsumed by VULN-SG11-001 under Gate 3 (same outcome, cheaper path).
- **F-58 / F-59 / F-60 (`crypto-trust-chain-checkers.py` CLI, approved-crypto/key-source YAML)** —
  SAFE within NAV. `_load_yaml_flat` (`:59-90`) reads bundled `references/*.yaml`, which Phase 1
  lists under "attacker does NOT control". The checkers are pure text classification over the
  diff with no NAV sink. Note `--emit-sidecar` is echoed verbatim as `vuln_id` (`:369`) despite
  the help text promising `VULN-NNN`; see NOTES.
- **F-63 (`validate_pr_body.py` `Closes/Fixes/Resolves #N` + `--expected-issues`)** — SAFE.
  `_CLOSE_KEYWORD_RE` (`:44-47`) captures only digits; `_parse_issue_list` (`:84-93`) rejects
  non-numeric tokens via `ArgumentTypeError`. `validate` (`:56-81`) enforces **set equality**
  (both `missing` and `extra` fail), so the body can neither omit a required close-keyword nor
  smuggle an unrelated issue number into the auto-close set. Correctly bidirectional.
- **F-69 (`language-detect.py` repo root, target-repo suffixes/markers)** — SAFE. Directory
  check at `:126-128`; iteration uses the permission-guarded `safe_walk_files` with
  `excluded_dir_parts=SKIP_DIRS` (`:99-106`); per-path `OSError` is swallowed per file
  (`:102-104`) rather than aborting. Output is a language string + confidence, consumed as a
  routing hint. No NAV sink.
- **F-70 (`pr-body-check.py` `--body` / `--body-stdin`)** — SAFE and, notably, correct by
  construction: it compares model-*claimed* pass/coverage numbers against a live suite run
  (`cmd_check:98-135`), with a 1-point rounding tolerance (`:121`) and rc 2 when the suite
  itself errors (`:106-108`). This is the one place in the partition where a model claim is
  checked against independently-derived reality.
- **F-72 (`prompt-lint.py --prompts-dir`)** — SAFE. Operator-supplied path into a
  documentation linter; no authorization decision, no NAV sink.
- **F-73 (`validate-{finding,result,fix-plan,triage}.py` artifact paths + parsed JSON)** — SAFE
  as validators. Each loads a bundled Draft-2020-12 schema, calls
  `Draft202012Validator.check_schema` before use, and separates IO (rc 2) from parse (rc 3)
  from validation failure (rc 1) — e.g. `validate-finding.py:33-40`, `validate-result.py:34-45`.
  `references/result-schema.json` `$defs.findingResult` carries the correct cross-field rules
  (FULL ⇒ `residual_vectors` `maxItems: 0`; non-FULL ⇒ `minItems: 1`; FULL+VERIFIED ⇒
  `discrimination_evidence` with `pre_fix_result: "fail"` / `post_fix_result: "pass"`;
  `sweep_revised: true` ⇒ tier `not FULL`). The defect is not in these validators but in
  `run-gates.py` never invoking them ahead of the gates — reported as VULN-SG11-001.
- **F-80 (`render_residual_risk_section` / `render_pr_body_with_residuals`)** — SAFE.
  `check_tier_residual_consistency` (`delivery.py:107-124`) raises in **both** directions
  (FULL-with-residuals and non-FULL-without-residuals), and `check_hand_wave` (`:93-104`)
  raises on the REQ-HON-006 pattern list, which includes the vague-assurance phrases
  ("adequately handled", "properly validated"). Guards run before any rendering
  (`:133-136`), so no body is produced when they fail. Fails closed.
- **F-81 (branch-name args `cwe`, `location`, `root_cause`, `idempotency_key`)** — SAFE.
  `cwe_to_descriptor` (`delivery.py:328-336`) anchors on `^CWE-(\d+)$` and returns
  `general-hardening` for anything unmapped, so no caller-supplied text reaches the branch
  name; `compute_masked_branch_name` (`:355-365`) emits
  `fix/code-quality-<fixed-descriptor>-<8 hex>` where the hex comes from
  `compute_idempotency_key`'s SHA-256 (`:339-352`). The output alphabet is closed — no
  traversal, no ref-injection, no leading dash. The REQ-SEC-003 masking goal is met.
- **F-83 (`vulnhunter-fix/config.json`)** — SAFE as an input *to code* (per the partition note,
  no code parses it; it is read by the model). Its settings are load-bearing for
  VULN-SG11-005/006 and are cited there as the reachability evidence rather than as a separate
  finding.

## DESIGN-INTENT

- **F-44 (`check-body-completeness.py` `--enforce-strings` / `--forbid-strings` / section set)** —
  DESIGN-INTENT for the flags themselves. Gate 2 is a structural completeness linter, and its
  strictness being parameterized is the documented design (`run-gates.py:33-46`). Its heading
  detection is also better than it needs to be: `_fence_ranges` / `_mask_fences`
  (`check-body-completeness.py:47-77`) blank fenced regions position-preservingly so a heading
  inside a code block cannot spoof a section, while emptiness is still measured against the
  original text so a section containing only a code block counts as non-empty
  (`_find_section_content:80-99`); the heading regex is end-anchored so
  `## Finding Summary Details` does not satisfy `## Finding Summary`. The exploitable part is
  not the flags but *who chooses their values* — reported as VULN-SG11-001.
- **F-50 (`check-scope.py --repo-root/--branch/--files-modified/--test-file`)** — DESIGN-INTENT
  for the self-declaration itself. The gate's contract is to detect divergence between the
  declared file set and the actual diff (`check-scope.py:5-8`), and an empty
  `--files-modified` is rejected outright with an explicit "fabricated result artifact"
  diagnostic (`:29-38`). A worker that honestly enumerates extra files defeats the *policy*
  but not the *check* — and no alternative non-self-declared source exists, so this is the
  intended shape rather than a missing control.

## CROSS-CLASS

- **CROSS-CLASS (F-61, `vulnhunter-fix/scripts/validate-verification.py:96-104`, suspected INJ —
  CWE-22 path traversal)**. `_check_citation_exists` builds `p = worktree / file` where `file`
  comes from `CITATION_RE = re.compile(r"\(([^:()]+):(\d+)\)")` (`:52`) applied to
  model-authored PR-body cells. The character class excludes only `:`, `(`, `)` — `/`, `.`, and
  `..` all pass, and `Path.__truediv__` with an absolute string discards `worktree` entirely.
  A citation of `(../../../../etc/passwd:1)` or `(/etc/shadow:1)` therefore resolves outside
  the worktree. Impact is bounded to an existence-and-line-count **oracle** (`:99-101` counts
  lines and returns a bool; the content is never echoed) and the process already reads the
  repo, so this is Low — but it is an INJ-class sink, not NAV.
- **CROSS-CLASS (F-51, `vulnhunter-fix/scripts/check-scope.py:23-25`, suspected INJ — argv/ref
  handling)**. `_looks_like_ref` is documented as rejecting refs containing `..`, but the
  implementation is **vacuous**: `".." not in value.split("..", 1)[0]` tests only the segment
  *before* the first `..`, which by construction can never contain `..`. The conjunct is always
  `True`, so the function reduces to the leading-dash check alone and `main..HEAD` or
  `a..b` style values pass. Phase 1 already flagged this at G8. The leading-dash guard does
  block option injection, and `subprocess.run` receives a list with no shell (`:55-60`), so
  impact is limited to a mis-scoped diff — INJ-adjacent, not a NAV authorization decision.
- **CROSS-CLASS (F-51/F-47, `vulnhunter-fix/scripts/check-committed-test-naming.py:64-77`,
  suspected INJ — argv)**. `--base` flows unvalidated into
  `git rev-parse --verify --quiet <cand>` and then into the `f"{ref}...HEAD"` diff spec. A
  leading-dash value would be read by git as an option. Practically bounded: only refs that
  `rev-parse --verify` accepts reach the diff (`:83-84`), argv is a list, and the value
  originates from operator-supplied `--default-branch` (`run-gates.py:150-156`), which Phase 1
  places outside the attacker's control.

## NO-MATCH

- **F-64 (`validate-verification.py` sidecar `callers_of_sink` / `confidence` — as inputs to the
  strict/token matcher).** The matcher logic itself is sound and fails closed on a missing or
  invalid `confidence` (`:154-165` errors *and* falls back to the conservative `low` mode), on a
  `yes` cell with no sidecar (`:147-149`), and on a `yes` cell with an empty caller list absent
  an explicit `(no callers)` leaf annotation (`:167-176`). Truncation arithmetic is checked in
  all three directions (`:184-205`). The exploitable surface is the `yes`-only trigger condition,
  already recorded as VULN-SG11-003.
- **F-65 (`cluster_score.py` clusters JSON).** `annotate_clusters_json` (`:127-145`) is a pure
  sort-and-annotate over model-authored clusters. Two clusters sharing a `name` make
  `next(r for r in raw if r.get("name") == c.name)` (`:139`) resolve both to the first match,
  so `recommended: true` can land on the wrong dict — but the model authors the file wholesale
  and can simply order it as it likes, so Gate 3 eliminates this (identical outcome via an
  existing path). No NAV sink.
- **F-66 (`validate_findings_draft.py` findings-draft JSON).** Field-shape validation only
  (`:104-131`): required keys, `status == "Confirmed"`, `proposed_fix` object with string-typed
  required keys. No authorization decision. See NOTES for the vacuous-empty-list observation.
- **F-67 / F-68 (`parse-tier-judgment.py --in`, `--sidecar-out`, raw LLM text).** The parser
  fails closed on non-JSON sidecar blocks (`:80-83`) and on schema-invalid primaries
  (`:110-116`, returning 1). The tier judgment it produces is advisory input to the same
  `completeness_tier` field already covered by VULN-SG11-001.
- **F-71 (`pr-body-check.py` bundled-suite stats path).** Reads the local test suite; no
  external input, no NAV sink.

---

## Absent-input analysis (mandatory)

Each input that gates a security-critical block, evaluated for its *omitted* case:

| Omitted input | Gated block | Behavior | Verdict |
|---|---|---|---|
| `result.completeness_tier` | Gate 2 residual-section requirement (`check-body-completeness.py:118-119`) | `or "FULL"` ⇒ requirement dropped | **fail-open** → VULN-SG11-001 |
| `result.status` | Gate 2 breaking-change section + `--enforce-strings` (`run-gates.py:61-68`) | `or "VERIFIED"` ⇒ both dropped | **fail-open** → VULN-SG11-001 |
| `result.sweep_ran` | Gate 2 `## Sweep Summary` (`check-body-completeness.py:122-123`) | falsy ⇒ `"false"` ⇒ dropped | **fail-open** → VULN-SG11-001 |
| `sidecar.anti_merge` | Gate 5 entirely (`run-gates.py:110-112`) | `return []`, and gate5 waived from `REQUIRED_GATES` (`:205-213`) | **fail-open** → VULN-SG11-002 |
| `--sidecar` flag absent / corrupt | same | non-strict `_load_json` ⇒ `{}`, no diagnostic (`:272`, `:218-228`) | **fail-open** → VULN-SG11-002 |
| column-7 cell not `yes` | Gate 6 caller-coverage (`validate-verification.py:145-146`) | early `return`, no error | **fail-open** → VULN-SG11-003 |
| verification-table row malformed/omitted | that finding's entire row check (`:66-70`) | row silently dropped; no id cross-check vs result | **fail-open** → VULN-SG11-003 |
| base ref unresolvable | Gate 7 branch-wide scan (`check-committed-test-naming.py:88-112`) | HEAD-only scan, warn to stderr, rc 0 | **fail-open** → VULN-SG11-007 |
| `--sidecars-dir` absent | Gate 6 sidecar lookup (`run-gates.py:132-134`) | `sidecar = None` ⇒ `:147-149` errors on any `yes` cell | fails **closed** — correct |
| `--result` absent/corrupt | whole run (`run-gates.py:260-266`) | rc 2 with diagnostic | fails **closed** — correct (for absence; not for `{}`) |
| `result.files_modified` empty | Gate 3 (`check-scope.py:29-38`) | rc 1 with explicit diagnostic | fails **closed** — correct |
| `--issue-body` absent | Gates 1/2/4 issue-scope invocations | legitimately optional (PR-only delivery) | by design |
| `--files-split` = 0 | anti-merge ratio (`anti-merge-check.py:65`) | ratio 1.0 > threshold ⇒ denied | fails **closed** — correct |
| `--branch-baseline` leading dash | `worktree-reset.py:96-98` | rc 2 | fails **closed** — correct |

## Authorization-helper coverage audit (mandatory)

Applying the structural-absence check across the seven routed gates in
`GATE_ROUTING` (`run-gates.py:162-192`):

- Six of seven gates are listed in `REQUIRED_GATES` (`run-gates.py:205-213`), which forces a
  hard failure when a builder contributes zero invocations (`:286-296`). **`gate5_anti_merge`
  is the sole sibling omitted from that protection** while its peers have it — precisely the
  "handler that does not invoke the guard its siblings do" pattern. Recorded as an independent
  candidate, VULN-SG11-002, not folded into any other finding.
- `validate-result.py` exists, encodes the correct cross-field authorization-style rules, and is
  invoked by **no** gate — only by prose at `prompts/verify.md:552,559`, and only *after*
  `run-gates.py`. A defined validator that the mechanical path never calls is the same
  structural gap; recorded as the Gate-2b basis of VULN-SG11-001.
- `pr-body-check.py check` (claims-vs-reality) is likewise not wired into `GATE_ROUTING`,
  though it is the only claim-verification tool in the partition. Noted below rather than
  raised separately, since no sibling gate performs an equivalent check.

## Notes (below candidate threshold, recorded for completeness)

- `crypto-trust-chain-checkers.py:369` writes `--emit-sidecar` verbatim as `vuln_id` although
  the help string (`:355`) promises a `VULN-NNN` id. The value is later used by
  `validate-verification.py:107` to build `sidecars_dir / f"{vuln_id}.json"` — but on that side
  `vuln_id` is re-derived from `VULN-(\d+)` (`:240-243`), so no traversal survives the round
  trip. Shape-validation gap only.
- `validate-finding.py:47-55` and `validate_findings_draft.py` both return success for a payload
  whose `findings` array is empty — a vacuous pass. Phase 1 states the G2/G8 attacker contract
  does not include "suppressing a finding from being filed", so an empty-draft path is worth an
  explicit `minItems: 1`, but the validator is not the component that decides what gets filed,
  so this does not reach candidate threshold on its own.
- `run-gates.py:83-90` (`_build_gate3_invocations`) never forwards `ctx.default_branch` to
  `check-scope.py --base-ref`, leaving Gate 3 pinned to the hardcoded `"main"`
  (`check-scope.py:82-83`). This fails closed (rc 2 on a `master` repo), so it is a
  correctness/plumbing gap rather than a bypass; folded into VULN-SG11-007's discussion.
