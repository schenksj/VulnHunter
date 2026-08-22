# Phase 3 — Reproduce, Exploit Test, Proposed Fixes

Target: `/Users/schenksj/tmp/x/vulnhunter` (READ-ONLY audit — no exploit tests
executed, no target files modified). All 15 CONFIRMED findings from Phase 2b
carried forward; 2 FALSE POSITIVEs (VULN-010, VULN-012) excluded per Phase 2b.

## Pre-Phase 3 Completeness Check — VULN-NNN Assignment Table

| VULN-NNN | Phase 2b # | Title | Severity |
|---|---|---|---|
| VULN-001 | 1 | clone-reuse identity confusion | Medium |
| VULN-002 | 2 | issues dedup marker spoofing | Medium |
| VULN-003 | 3 | prior-results fail-loud DoS | Low |
| VULN-004 | 4 | repo-properties record overwrite | Low (downgraded) |
| VULN-005 | 5 | unsanitized Finding.id → issue body | Medium |
| VULN-006 | 6 | unbounded README read → extractor | Low |
| VULN-007 | 7 | verify verdict routing collapse | Low (downgraded) |
| VULN-008 | 8 | token path-prefix dot-segment bypass | High |
| VULN-009 | 9 | ambient git credentials on steered clone | High |
| VULN-011 | 11 | copytree symlink arbitrary file read | High |
| VULN-013 | 13 | vuln_id → triage-sidecar path traversal | Low |
| VULN-014 | 14 | PR-body citation path-confinement oracle | Low |
| VULN-015 | 15 | clone scrub-failure token persistence | Medium |
| VULN-016 | 16 | publish temp-clone token persistence | Low (downgraded) |
| VULN-017 | 17 | report-download clone token persistence | Low (downgraded) |

Row count: 15 = Phase 2b CONFIRMED count (High 3 + Medium 4 + Low 8).
VULN-010 / VULN-012 received Phase 2b FALSE POSITIVE verdicts and are not
carried into Phase 3.

## Phase 3a — PoCs

One static data-flow-trace PoC per finding, in `poc/`:

| VULN-NNN | PoC file |
|---|---|
| VULN-001 | `poc/VULN-001_clone_reuse_identity_confusion.md` |
| VULN-002 | `poc/VULN-002_dedup_marker_spoofing.md` |
| VULN-003 | `poc/VULN-003_prior_results_fail_loud_dos.md` |
| VULN-004 | `poc/VULN-004_repo_properties_record_overwrite.md` |
| VULN-005 | `poc/VULN-005_unsanitized_vuln_id_issue_body.md` |
| VULN-006 | `poc/VULN-006_unbounded_readme_extractor_read.md` |
| VULN-007 | `poc/VULN-007_verify_verdict_routing_collapse.md` |
| VULN-008 | `poc/VULN-008_token_path_prefix_dot_segment_bypass.md` |
| VULN-009 | `poc/VULN-009_ambient_credentials_steered_clone.md` |
| VULN-011 | `poc/VULN-011_copytree_symlink_arbitrary_file_read.md` |
| VULN-013 | `poc/VULN-013_triage_sidecar_path_traversal.md` |
| VULN-014 | `poc/VULN-014_pr_body_citation_path_oracle.md` |
| VULN-015 | `poc/VULN-015_clone_scrub_failure_token_persistence.md` |
| VULN-016 | `poc/VULN-016_publish_temp_clone_token_persistence.md` |
| VULN-017 | `poc/VULN-017_report_download_clone_token_persistence.md` |

## Phase 3b — Exploit Test Output

READ-ONLY audit: no test was executed. Every test carries "NOT RUN (read-only
audit)" and a static-trace-based exploit-test-equivalent verdict in its
docstring (deterministic code-path reasoning substitutes for execution).

| Finding | Test | Result (static-trace-equivalent) | Action |
|---|---|---|---|
| VULN-001 | test_vuln_001_clone_reuse_identity_confusion.py | PASS — reuse branch (clone.py:83-86) performs no `remote get-url` identity check; `_derive_repo_name` admits `.`/`..`/twins | Confirmed (Medium), proceed to fix |
| VULN-002 | test_vuln_002_dedup_marker_spoofing.py | PASS — `_key_pass` (issues_dedup.py:99-115) trusts any pool body marker; author never recorded (issues_fetch.py:170-183) | Confirmed (Medium), proceed to fix |
| VULN-003 | test_vuln_003_prior_results_fail_loud_dos.py | PASS — substring match + unconditional PriorResultsError (runner.py:411-431) | Confirmed (Low), proceed to fix |
| VULN-004 | test_vuln_004_repo_properties_record_overwrite.py | PASS — un-namespaced `record[key] = value` (audit.py:792-794) overwrites core keys | Confirmed (Low), proceed to fix |
| VULN-005 | test_vuln_005_unsanitized_vuln_id_issue_body.py | PASS — `VULN_ID` interpolated unsanitized at issues_render.py:159 while siblings are escaped | Confirmed (Medium), proceed to fix |
| VULN-006 | test_vuln_006_unbounded_readme_extractor_read.py | PASS — `read_text()` at issues_extract.py:198 has no cap (dedup's 4,000-char cap proves asymmetry) | Confirmed (Low), proceed to fix |
| VULN-007 | test_vuln_007_verify_verdict_routing_collapse.py | PASS — dict last-wins at verify.py:1104 + set-compare at :1069-1084 | Confirmed (Low), proceed to fix |
| VULN-008 | test_vuln_008_token_path_prefix_dot_segment_bypass.py | PASS — `_path_is_authorized` checks un-normalized path; `..`/`%2e%2e` exit the prefix server-side | Confirmed (High), proceed to fix |
| VULN-009 | test_vuln_009_ambient_credentials_steered_clone.py | PASS — env copied wholesale (clone.py:95-96); scp-form skips injection/scoping (_url.py:108) | Confirmed (High), proceed to fix |
| VULN-011 | test_vuln_011_copytree_symlink_arbitrary_file_read.py | PASS — no symlink screening between rglob match and copytree (verify_resolve.py:252) | Confirmed (High), proceed to fix |
| VULN-013 | test_vuln_013_triage_sidecar_path_traversal.py | PASS — `triage_dir / f"{vuln_id}.json"` (sweep-root-causes.py:146) pure pathlib semantics | Confirmed (Low), proceed to fix |
| VULN-014 | test_vuln_014_pr_body_citation_path_oracle.py | PASS — CITATION_RE + absolute-path base-drop + is_file/line-count oracle (validate-verification.py:49,95-107) | Confirmed (Low), proceed to fix |
| VULN-015 | test_vuln_015_clone_scrub_failure_token_persistence.py | PASS — scrub-failure fallback (clone.py:156-164) logs warning and retains token-bearing clone | Confirmed (Medium), proceed to fix |
| VULN-016 | test_vuln_016_publish_temp_clone_token_persistence.py | PASS for the operation-window token-at-rest claim (remote add :288-292, no scrub in module); UNPROVEN for the post-SIGKILL /tmp residue sub-claim (finally :390-391 covers all handled exits — environmental trigger) | Confirmed (Low), proceed to fix |
| VULN-017 | test_vuln_017_report_download_clone_token_persistence.py | PASS for persistence-beyond-need (no scrub after checkout :131/:236; caller-contract cleanup only); UNPROVEN for the hard-kill residue sub-claim (exception-path rmtree + honored finally at verify_resolve.py:254-255 — environmental) | Confirmed (Low), proceed to fix |

No FAIL results; nothing downgraded or eliminated in Phase 3. All 15 findings
proceed to Phase 3c.

### Execution status / known limitations

- **NOT RUN (read-only audit).** Verdicts above are static-trace equivalents.
  Precondition to execute the agent-package tests (001–009, 011, 015–017):
  D-0 repaired — `agent/config.py:775-783` SyntaxError makes the package
  unimportable. Tests 013/014 import standalone scripts and have no D-0
  precondition.
- **Integrity check (resumed run):** a prior agent was interrupted mid-flight.
  `test_vuln_014` (52 lines) and `test_vuln_015` (54 lines) both parse cleanly
  under `ast.parse` and are complete — no rewrite performed.
- **Latent path bug (not fixed, read-only constraint):** test_vuln_013 and
  test_vuln_014 resolve the repo via `Path(__file__).parents[3]`; with the
  results dir at `<repo>/vulnhunter_VULNHUNT_RESULTS_.../exploit_tests/`, the
  repo root is `parents[2]`. Adjust before executing those two tests. Does not
  affect their static-trace verdicts.

## Phase 3c — Proposed Fixes

### VULN-001 — clone-reuse identity confusion (Medium)

**Strategy**: Verify identity before reuse: on the reuse branch run
`git remote get-url origin` and compare against the canonical target
(normalized host/owner/repo); wipe and re-clone on mismatch. Harden
`_derive_repo_name` to reject `.`/`..` and detect basename-twin collisions.
**Files to change**: `vulnhunter-agent/agent/clone.py:44-53`
(`_derive_repo_name` char class), `vulnhunter-agent/agent/clone.py:81-88`
(reuse branch — add the remote-URL comparison before returning the cached
clone).
**Why this works**: re-establishes the invariant "the on-disk clone named X is
repo X" at the single reuse gate all four `shallow_clone` callers share, so the
publish and issues stages can never act under a victim identity; the
dot-segment/twin name confusion is removed at its root rather than per-caller.

### VULN-002 — issues dedup marker spoofing (Medium)

**Strategy**: Bind dedup-marker trust to issue authorship: capture the issue
author when building the pool and have `_key_pass` honor markers only on issues
authored by the agent's own token identity (or an operator allow-list).
**Files to change**: `vulnhunter-agent/agent/issues_fetch.py:170-183`
(`_coerce` — record author), `vulnhunter-agent/agent/issues_dedup.py:99-115`
(`_key_pass` — author gate), consumer at `issues_dedup.py:356-359`.
**Why this works**: the spoof succeeds because any pool body marker is trusted;
scoping marker trust to the agent's own issues removes the attacker's forged
suppression channel while leaving legitimate dedup of the agent's own issues
intact. Minimal blast radius — one field recorded, one comparison added.

### VULN-003 — prior-results fail-loud DoS (Low)

**Strategy**: Replace the substring match with an exact naming-convention
check — regex the directory name against the skill's results-dir pattern
(e.g. `^vulnhunter_VULNHUNT_RESULTS_.*\d{4}-\d{2}-\d{2}-\d{6}$`) and require a
results-dir marker (README.md) before raising.
**Files to change**: `vulnhunter-agent/agent/runner.py:411-431`
(`_check_no_prior_results`).
**Why this works**: attacker-planted names that merely contain the substring no
longer trip the guard, while genuine prior results (which always match the
skill's exact naming and contain a README) still fail loud. Fixes the overly
broad predicate, which is the root cause.

### VULN-004 — repo-properties record overwrite (Low)

**Strategy**: Namespace mapped properties under a dedicated sub-object
(`record["repo_properties"][key] = value`) or a fixed key prefix, and reject
any mapped key that collides with a core finding-event field.
**Files to change**: `vulnhunter-agent/agent/repo_properties.py:195-220`
(`_coerce_from_payload` — collision rejection),
`vulnhunter-agent/agent/audit.py:792-794` (merge site — namespaced write).
**Why this works**: removes the overwrite channel structurally —
attacker-influenced values can no longer clobber core fields regardless of how
the operator's `github_property_map` is configured, covering current and future
consumers of the findings record.

### VULN-005 — unsanitized Finding.id → issue body (Medium)

**Strategy**: Validate `Finding.id` at extraction with a strict shape regex
(e.g. `^[A-Za-z0-9._-]+$` — the value class is an identifier) and also pass it
through `_sanitize_for_issue_body` at render, like every sibling field.
**Files to change**: `vulnhunter-agent/agent/issues_extract.py:149-179`
(validate in `_coerce_finding`), `vulnhunter-agent/agent/issues_render.py:159`
(add `VULN_ID` to the sanitized group at :136-152).
**Why this works**: fixes the root cause at the boundary (an id that cannot
contain `-->`, newlines, or HTML breaks both the content-injection and the
dedup-marker forgery channels); the render-layer sanitize is defense in depth
for any future extraction path that skips validation.

### VULN-006 — unbounded README read → extractor (Low)

**Strategy**: Cap the README read (e.g. first N characters, mirroring the
dedup pool's 4,000-char body cap at `issues_dedup.py:54`) and state the
truncation in the extractor prompt.
**Files to change**: `vulnhunter-agent/agent/issues_extract.py:195-230`
(`read_text()` at :198 and prompt interpolation at :200-206).
**Why this works**: bounds extractor input size, eliminating the
prompt-inflation fail-loud DoS while preserving extraction of realistically
sized reports; symmetric with the cap the codebase already applies to the same
data class in the dedup path.

### VULN-007 — verify verdict routing collapse (Low)

**Strategy**: Fail loud on duplicate `finding_id` records instead of dict
last-wins: count occurrences in `_verify_entry_count` and abort the verify run
when any finding_id appears more than once; extend `_enforce_homogeneity` to
finding_id uniqueness.
**Files to change**: `vulnhunter-agent/agent/verify.py:1104` (`by_finding`
construction), `vulnhunter-agent/agent/verify.py:1069-1084`
(`_verify_entry_count` — duplicate detection),
`vulnhunter-agent/agent/verify.py:622-640` (`_enforce_homogeneity`).
**Why this works**: converts the silent verdict-misdelivery into a loud abort,
so a planted duplicate marker can no longer collapse two findings' verdicts
onto one id; the operator is alerted rather than the tracker desyncing.

### VULN-008 — token path-prefix dot-segment bypass (High)

**Strategy**: Canonicalize before authorization: percent-decode and resolve
`.`/`..` segments in the repo path, reject any path that still contains dot
segments, and only then evaluate the prefix check against the canonical form.
**Files to change**: `vulnhunter-agent/agent/_url.py:51-60`
(`_normalize_repo_path` — add dot-segment resolution and %-decoding),
`vulnhunter-agent/agent/_url.py:63-77` (`_path_is_authorized` — operate on the
canonical path; defense-in-depth: reject `..` outright).
**Why this works**: authorization must be decided on the same canonical path
git/curl/GitHub will route; canonicalize-then-authorize kills the entire bypass
class (`acme/../evil-org/repo`, `%2e%2e`, mixed encodings) at the single choke
point every token-injected URL passes through — not per call site.

### VULN-009 — ambient git credentials on steered clone (High)

**Strategy**: Clone hinted/additional repos with a scrubbed environment: build
env from a minimal allow-list, strip `SSH_AUTH_SOCK`/`GIT_ASKPASS`/`GIT_SSH*`,
set `GIT_CONFIG_NOSYSTEM=1` and an empty `credential.helper`, and reject
non-https hint schemes for steered clones (or route scp-form through the same
token injection + path scoping instead of skipping them).
**Files to change**: `vulnhunter-agent/agent/clone.py:90-123` (env construction
and the steered-clone call), `vulnhunter-agent/agent/verify_resolve.py:63-159`
(hint scheme policy), `vulnhunter-agent/agent/_url.py:104-126` (`inject_token`
scp-form early return).
**Why this works**: removes ambient-identity authentication at the root — the
subprocess environment — so no attacker-steered clone can ever authenticate
with the operator's ssh-agent/askpass/helper identity, regardless of which
future caller steers it. Distinct root cause from VULN-008; both fixes needed.

### VULN-011 — copytree symlink arbitrary file read (High)

**Strategy**: Screen the downloaded tree for symlinks before copying: walk the
matched report directory and reject the download (`RemoteReportError`) if any
entry is a symlink; then copytree with the screened tree.
**Files to change**: `vulnhunter-agent/agent/issues_remote_report.py:245-266`
(post-checkout screening of the matched tree),
`vulnhunter-agent/agent/verify_resolve.py:236-255` (`stage_report` — reject on
screen failure before `copytree` at :252).
**Why this works**: no symlink survives to copytree, so no out-of-tree file
(broker tokens, SSH keys, /etc/passwd) can be materialized into the staged
report and exfiltrated via the public verdict comment. One gate covers the
single copytree consumer and any future one; checking `is_file()` on the
README (which follows symlinks) is replaced by a real symlink policy.

### VULN-013 — vuln_id → triage-sidecar path traversal (Low)

**Strategy**: Constrain `vuln_id` at the boundary with the same regex
`build_graph.py:67-70` already applies to this value class, and/or resolve the
joined path and require `relative_to(triage_dir)` before opening.
**Files to change**: `vulnhunter-fix/scripts/sweep-root-causes.py:121-153`
(join at :146).
**Why this works**: consistent validation (the sibling script proves the
intended shape) eliminates both the `..` traversal and the absolute-path
base-drop, closing the existence/shape oracle and the sink_symbol injection
channel with a one-line predicate at the single load site.

### VULN-014 — PR-body citation path-confinement oracle (Low)

**Strategy**: Tighten `CITATION_RE` to forbid leading `/` and `..`, and confine
the joined path with `p.resolve().relative_to(worktree.resolve())` before the
`is_file()`/line-count checks; treat escape as an invalid citation.
**Files to change**: `vulnhunter-fix/scripts/validate-verification.py:49`
(`CITATION_RE`), `:95-107` (join + confinement before the checks).
**Why this works**: citations can then only reference files inside the
worktree, so the boolean feeding run-gates.py Gate 6 no longer leaks
existence/line-count of arbitrary host files. Regex + resolve/relative_to is
defense in depth at the single confinement point.

### VULN-015 — clone scrub-failure token persistence (Medium)

**Strategy**: Fail closed on scrub failure: when `git remote set-url` returns
non-zero, permission-quarantine the artifact (`chmod 0600 .git/config`,
`0700` on the clone root), mark the clone ineligible for reuse (or remove it),
and raise instead of logging a warning.
**Files to change**: `vulnhunter-agent/agent/clone.py:145-164` (scrub call and
the warning-only fallback branch).
**Why this works**: today the fallback deterministically retains a live
credential at git-default ~0644 in a clone that remains reuse-eligible and
LLM-readable; fail-closed handling bounds the reader set and the residue
window even when the environmental trigger fires, and surfaces the condition
to the operator instead of hiding it in logs.

### VULN-016 — publish temp-clone token persistence (Low)

**Strategy**: Prefer not writing the token to disk at all — authenticate the
fetch/push via per-command credential config (`git -c credential.helper=
-c http.<host>.extraheader="AUTHORIZATION: bearer <TOKEN>"`) so `.git/config`
never holds it. Minimal alternative: `git remote set-url origin <tokenless>`
immediately after the push, inside the `try` before the `finally`.
**Files to change**: `vulnhunter-agent/agent/publish.py:253-257` (token
injection), `:288-292` (`remote add` — replace with extraheader auth or add
the post-push scrub), `:368-391` (push + finally).
**Why this works**: the extraheader approach collapses the token's on-disk
lifetime to zero — eliminating both the operation-duration window and any
post-crash residue — while the set-url scrub bounds it to the push window;
either removes the finding's root cause (token persisted in `.git/config`)
rather than adding cleanup around it.

### VULN-017 — report-download clone token persistence (Low)

**Strategy**: Scrub origin immediately after checkout (`git remote set-url
origin <tokenless>`) at both clone sites — the credential is never needed
past that point — and make cleanup enforceable: give `DownloadedReport` a
context-manager/`weakref.finalize` so a caller that drops `cleanup()` cannot
silently leak the tree.
**Files to change**: `vulnhunter-agent/agent/issues_remote_report.py:108-131`
(`download_latest_report` — post-checkout scrub), `:211-236`
(`download_named_report` — same), `:41-56` (`DownloadedReport` — enforceable
cleanup).
**Why this works**: shrinks the token's on-disk lifetime from "until the
caller remembers" to the clone+checkout window and converts a caller-honored
contract into an enforced one; post-checkout the config carries no live
credential, so even hard-kill residue is token-free. Fixes the root cause
(no scrub + unenforceable cleanup) at the module that owns both clone sites.
