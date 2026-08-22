# VulnHunter Security Audit Report

**Run ID**: vulnhunter_VULNHUNT_RESULTS_2026-07-19-120000
**Repository**: https://github.com/capitalone/vulnhunter
**Audit Date**: 2026-07-19
**Branch**: docs-non-anthropic-models [ef0aee5]
**Model**: moonshotai/kimi-k3 (orchestrator and all subagents)
**Findings Summary**: 0 High+, 3 High, 6 Medium, 8 Low, 0 Informational (17 total)

> **Read-only audit.** No exploit tests were executed and no source files were
> modified. Every exploit test below is marked **NOT RUN**; its verdict is a
> static-trace-equivalent assessment (deterministic code-path reasoning in lieu
> of execution). All findings describe the source as it existed at scan time.
> Run metadata was mocked at preflight (no git CLI access) — see
> [preflight.md](preflight.md); the timestamp in the Run ID is fabricated and
> the branch/URL come from the session snapshot, not from `git`.

## Summary

| ID | Title | CWE | Severity | Exploit Test | Status | Artifacts |
|---|---|---|---|---|---|---|
| VULN-001 | Clone-reuse identity confusion | CWE-441 | Medium | NOT RUN — static-trace PASS | Confirmed | [PoC](poc/VULN-001_clone_reuse_identity_confusion.md) · [Test](exploit_tests/test_vuln_001_clone_reuse_identity_confusion.py) |
| VULN-002 | Dedup marker spoofing suppresses finding issues | CWE-345 | Medium | NOT RUN — static-trace PASS | Confirmed | [PoC](poc/VULN-002_dedup_marker_spoofing.md) · [Test](exploit_tests/test_vuln_002_dedup_marker_spoofing.py) |
| VULN-003 | Planted `*_VULNHUNT_RESULTS_*` dir aborts every scan | CWE-400 | Low | NOT RUN — static-trace PASS | Confirmed | [PoC](poc/VULN-003_prior_results_fail_loud_dos.md) · [Test](exploit_tests/test_vuln_003_prior_results_fail_loud_dos.py) |
| VULN-004 | Repo-admin custom properties overwrite findings-record fields | CWE-915 | Low | NOT RUN — static-trace PASS | Confirmed | [PoC](poc/VULN-004_repo_properties_record_overwrite.md) · [Test](exploit_tests/test_vuln_004_repo_properties_record_overwrite.py) |
| VULN-005 | Unsanitized `Finding.id` → GitHub issue body | CWE-79 | Medium | NOT RUN — static-trace PASS | Confirmed | [PoC](poc/VULN-005_unsanitized_vuln_id_issue_body.md) · [Test](exploit_tests/test_vuln_005_unsanitized_vuln_id_issue_body.py) |
| VULN-006 | Unbounded README read → extractor prompt failure | CWE-400 | Low | NOT RUN — static-trace PASS | Confirmed | [PoC](poc/VULN-006_unbounded_readme_extractor_read.md) · [Test](exploit_tests/test_vuln_006_unbounded_readme_extractor_read.py) |
| VULN-007 | Duplicate `vulnhunt-finding-id` collapses verdict routing | CWE-694 | Low | NOT RUN — static-trace PASS | Confirmed | [PoC](poc/VULN-007_verify_verdict_routing_collapse.md) · [Test](exploit_tests/test_vuln_007_verify_verdict_routing_collapse.py) |
| VULN-008 | Token path-prefix bypass via dot-segments in hint URL | CWE-441 | **High** | NOT RUN — static-trace PASS | Confirmed | [PoC](poc/VULN-008_token_path_prefix_dot_segment_bypass.md) · [Test](exploit_tests/test_vuln_008_token_path_prefix_dot_segment_bypass.py) |
| VULN-009 | Ambient git credentials authenticate attacker-steered clone | CWE-441 | **High** | NOT RUN — static-trace PASS | Confirmed | [PoC](poc/VULN-009_ambient_credentials_steered_clone.md) · [Test](exploit_tests/test_vuln_009_ambient_credentials_steered_clone.py) |
| VULN-011 | `copytree` follows attacker symlinks → arbitrary local file read | CWE-59 | **High** | NOT RUN — static-trace PASS | Confirmed | [PoC](poc/VULN-011_copytree_symlink_arbitrary_file_read.md) · [Test](exploit_tests/test_vuln_011_copytree_symlink_arbitrary_file_read.py) |
| VULN-013 | Unvalidated `vuln_id` → triage-sidecar path traversal | CWE-22 | Low | NOT RUN — static-trace PASS | Confirmed | [PoC](poc/VULN-013_triage_sidecar_path_traversal.md) · [Test](exploit_tests/test_vuln_013_triage_sidecar_path_traversal.py) |
| VULN-014 | PR-body citation path → worktree confinement oracle | CWE-22 | Low | NOT RUN — static-trace PASS | Confirmed | [PoC](poc/VULN-014_pr_body_citation_path_oracle.md) · [Test](exploit_tests/test_vuln_014_pr_body_citation_path_oracle.py) |
| VULN-015 | Clone scrub failure leaves token in reused `.git/config` | CWE-312 | Medium | NOT RUN — static-trace PASS | Confirmed | [PoC](poc/VULN-015_clone_scrub_failure_token_persistence.md) · [Test](exploit_tests/test_vuln_015_clone_scrub_failure_token_persistence.py) |
| VULN-016 | Publish temp-clone stores reports-token, never scrubbed | CWE-312 | Low | NOT RUN — static-trace PASS (main claim); UNPROVEN (hard-kill residue sub-claim) | Confirmed | [PoC](poc/VULN-016_publish_temp_clone_token_persistence.md) · [Test](exploit_tests/test_vuln_016_publish_temp_clone_token_persistence.py) |
| VULN-017 | Report-download clones keep reports-token until caller cleanup | CWE-312 | Low | NOT RUN — static-trace PASS (main claim); UNPROVEN (hard-kill residue sub-claim) | Confirmed | [PoC](poc/VULN-017_report_download_clone_token_persistence.md) · [Test](exploit_tests/test_vuln_017_report_download_clone_token_persistence.py) |
| VULN-018 | Unsanitized `RESULTS_DIR_NAME` → issue body HTML injection (`--no-scan`) | CWE-79 | Medium | NOT RUN — static-trace PASS | Confirmed (sweep) | [PoC](poc/VULN-018_results_dir_name_issue_body_injection.md) · [Test](exploit_tests/test_vuln_018_results_dir_name_issue_body_injection.py) |
| VULN-019 | Symlinked README followed into extractor prompt (`--no-scan`) | CWE-59 | Medium | NOT RUN — static-trace PASS | Confirmed (sweep) | [PoC](poc/VULN-019_symlinked_readme_extractor_prompt.md) · [Test](exploit_tests/test_vuln_019_symlinked_readme_extractor_prompt.py) |

VULN-010 and VULN-012 were adjudicated FALSE POSITIVE in Phase 2b (see
[phase2b_output.md](phase2b_output.md)); their IDs are retired. Row count: 17
confirmed = 17 exploit-test-equivalent PASS results. No collapsed findings.

---

## Findings

### [VULN-001] Clone-reuse identity confusion

| Field | Value |
|---|---|
| **Input** | #1 — CLI repo URL (verify mode: attacker-steered hint URLs reach the same sink) |
| **CWE** | CWE-441: Unintended Proxy or Intermediary ('Confused Deputy') |
| **Severity** | Medium |
| **Location** | `vulnhunter-agent/agent/clone.py:44-53` (`_derive_repo_name`), `:81-86` (reuse branch) |
| **Entry Point** | `python -m agent --mode=scan <repo-url>` (also `--mode=verify` additional-repo clones) |
| **Data Flow** | repo URL → `_derive_repo_name` (char class admits `.`/`..` and basename twins) → `target = base / name` → `target.exists()` → cached dir returned **without cloning or identity check** → scan/publish/issues stages act on the wrong tree under the victim repo's identity with the operator's token |
| **PoC** | [poc/VULN-001_clone_reuse_identity_confusion.md](poc/VULN-001_clone_reuse_identity_confusion.md) |
| **Exploit Test** | [exploit_tests/test_vuln_001_clone_reuse_identity_confusion.py](exploit_tests/test_vuln_001_clone_reuse_identity_confusion.py) — NOT RUN; static-trace PASS (reuse branch has no `git remote get-url` comparison; verified all 4 `shallow_clone` callers) |
| **Fix** | On the reuse branch, compare `git remote get-url origin` against the canonical target and wipe/re-clone on mismatch; harden `_derive_repo_name` to reject `.`/`..` and detect twin collisions (`clone.py:44-53`, `:81-88`) |
| **Root Cause** | RC-1: clone reuse without origin verification |
| **Status** | Confirmed |

### [VULN-002] Dedup marker spoofing suppresses finding issues

| Field | Value |
|---|---|
| **Input** | #10 — GitHub issue titles/bodies (dedup pool), attacker-data |
| **CWE** | CWE-345: Insufficient Verification of Data Authenticity |
| **Severity** | Medium |
| **Location** | `vulnhunter-agent/agent/issues_dedup.py:99-115` (`_key_pass`); pool built at `issues_fetch.py:170-183` |
| **Entry Point** | `--mode=scan`, issues stage (`issues.py:920-958`) |
| **Data Flow** | attacker (repo collaborator) plants the public `vulnfix-key` marker (algorithm at `issues_extract.py:115-121`) in their own issue body → pool fetch → `_key_pass` trusts any pool-body marker (author never recorded) → matching new finding silently skipped (`continue`) → confirmed vulnerability never filed |
| **PoC** | [poc/VULN-002_dedup_marker_spoofing.md](poc/VULN-002_dedup_marker_spoofing.md) |
| **Exploit Test** | [exploit_tests/test_vuln_002_dedup_marker_spoofing.py](exploit_tests/test_vuln_002_dedup_marker_spoofing.py) — NOT RUN; static-trace PASS |
| **Fix** | Record issue author in `_coerce` (`issues_fetch.py:170-183`); honor markers only on issues authored by the agent's own token identity (or operator allow-list) in `_key_pass` (`issues_dedup.py:99-115`) |
| **Root Cause** | RC-2: vulnfix-key marker trusted from any issue body |
| **Status** | Confirmed |

### [VULN-003] Planted `*_VULNHUNT_RESULTS_*` directory aborts every scan

| Field | Value |
|---|---|
| **Input** | #12 — cloned target-repo content, attacker-data |
| **CWE** | CWE-400: Uncontrolled Resource Consumption |
| **Severity** | Low |
| **Location** | `vulnhunter-agent/agent/runner.py:411-431` (`_check_no_prior_results`) |
| **Entry Point** | `--mode=scan` (every run, via `__main__.py:910`) |
| **Data Flow** | attacker commits `x_VULNHUNT_RESULTS_x/` to their repo → clone materializes it → substring match on `clone_dir.iterdir()` → unconditional `PriorResultsError` → scan exits 1 before the model starts; replanted on every re-clone (persistent, deterministic, zero-cost scan evasion) |
| **PoC** | [poc/VULN-003_prior_results_fail_loud_dos.md](poc/VULN-003_prior_results_fail_loud_dos.md) |
| **Exploit Test** | [exploit_tests/test_vuln_003_prior_results_fail_loud_dos.py](exploit_tests/test_vuln_003_prior_results_fail_loud_dos.py) — NOT RUN; static-trace PASS |
| **Fix** | Replace substring match with the exact results-dir naming regex + require a README.md marker before raising (`runner.py:411-431`) |
| **Root Cause** | RC-3: `_VULNHUNT_RESULTS_` substring matching without provenance |
| **Status** | Confirmed |

### [VULN-004] Repo-admin custom properties overwrite findings-record fields

| Field | Value |
|---|---|
| **Input** | #14 — GitHub custom repo properties (repo-admin controlled) |
| **CWE** | CWE-915: Improperly Controlled Modification of Dynamically-Determined Object Attributes |
| **Severity** | Low (downgraded from Medium — field names come from the operator's map; collision requires operator opt-in mapping to a core field name) |
| **Location** | `vulnhunter-agent/agent/audit.py:792-794` (merge), `repo_properties.py:195-220` (`_coerce_from_payload`) |
| **Entry Point** | `--mode=scan` with `[repo_properties].github_property_map` configured |
| **Data Flow** | repo admin sets custom property values → fetched (`__main__.py:751`) → un-namespaced `record[key] = value` → overwrites core finding-event fields set at `audit.py:763-791` → spoofed security signals in the findings stream |
| **PoC** | [poc/VULN-004_repo_properties_record_overwrite.md](poc/VULN-004_repo_properties_record_overwrite.md) |
| **Exploit Test** | [exploit_tests/test_vuln_004_repo_properties_record_overwrite.py](exploit_tests/test_vuln_004_repo_properties_record_overwrite.py) — NOT RUN; static-trace PASS |
| **Fix** | Namespace mapped properties under `record["repo_properties"]` and reject keys colliding with core fields (`repo_properties.py:195-220`, `audit.py:792-794`) |
| **Root Cause** | RC-4: unguarded merge into findings record |
| **Status** | Confirmed |

### [VULN-005] Unsanitized `Finding.id` → GitHub issue body

| Field | Value |
|---|---|
| **Input** | #18 — scan-report markdown (LLM-extracted `Finding.id`), attacker-derived |
| **CWE** | CWE-79: Improper Neutralization of Input During Web Page Generation |
| **Severity** | Medium |
| **Location** | `vulnhunter-agent/agent/issues_render.py:159` (the one field NOT passed through `_sanitize_for_issue_body`); template footer `<!-- vulnhunt-finding-id: {VULN_ID} -->` (`templates/issue_body.md`) |
| **Entry Point** | `--mode=scan`, issues stage (default-on; `issues.py:961`) |
| **Data Flow** | attacker repo content steers scan LLM → extractor takes `f.id` verbatim (`issues_extract.py:151`) → interpolated unsanitized into the HTML-comment footer → `-->` closes the comment early → live content injection into an issue POSTed under the operator's identity; also a dedup-marker forgery channel (marker regex reads body text) |
| **PoC** | [poc/VULN-005_unsanitized_vuln_id_issue_body.md](poc/VULN-005_unsanitized_vuln_id_issue_body.md) |
| **Exploit Test** | [exploit_tests/test_vuln_005_unsanitized_vuln_id_issue_body.py](exploit_tests/test_vuln_005_unsanitized_vuln_id_issue_body.py) — NOT RUN; static-trace PASS (sibling fields escaped at `issues_render.py:136-152`; `VULN_ID` verified in the unsanitized group) |
| **Fix** | Shape-validate `Finding.id` at extraction (`^[A-Za-z0-9._-]+$`, `issues_extract.py:149-179`) AND add `VULN_ID` to the sanitized group at render (`issues_render.py:159`) |
| **Root Cause** | RC-5: unsanitized field → issue body |
| **Status** | Confirmed |

### [VULN-006] Unbounded README read → extractor prompt failure

| Field | Value |
|---|---|
| **Input** | #18 — scan-report markdown, attacker-derived |
| **CWE** | CWE-400: Uncontrolled Resource Consumption |
| **Severity** | Low |
| **Location** | `vulnhunter-agent/agent/issues_extract.py:198` (`read_text()`, no cap), `:200-206` (prompt interpolation) |
| **Entry Point** | `--mode=scan` issues stage; also `--no-scan --issues` |
| **Data Flow** | attacker steers scan LLM into writing an oversized README → unbounded read → full content into extractor prompt → token-limit failure on all tiers → issues stage exits 4; findings never filed. Sibling dedup path caps bodies at 4,000 chars (`issues_dedup.py:54`) — the asymmetry is the defect |
| **PoC** | [poc/VULN-006_unbounded_readme_extractor_read.md](poc/VULN-006_unbounded_readme_extractor_read.md) |
| **Exploit Test** | [exploit_tests/test_vuln_006_unbounded_readme_extractor_read.py](exploit_tests/test_vuln_006_unbounded_readme_extractor_read.py) — NOT RUN; static-trace PASS |
| **Fix** | Cap the README read (mirror the 4,000-char dedup cap) and state truncation in the prompt (`issues_extract.py:195-230`) |
| **Root Cause** | RC-6: unbounded file read → LLM prompt |
| **Status** | Confirmed |

### [VULN-007] Duplicate `vulnhunt-finding-id` collapses verdict routing

| Field | Value |
|---|---|
| **Input** | #8 — GitHub issue-body markers (`vulnhunt-finding-id`), attacker-data |
| **CWE** | CWE-694: Use of Multiple Resources with Duplicate Identifier |
| **Severity** | Low (downgraded — requires operator batching the attacker's closed marker-bearing issue AND favorable CLI ordering; dict last-wins) |
| **Location** | `vulnhunter-agent/agent/verify.py:1104` (`by_finding` dict), `:1069-1084` (set-compare passes duplicates), `:622-640` (`_enforce_homogeneity` keys on repo+results_dir, not finding_id) |
| **Entry Point** | `--mode=verify` with multiple issue URLs |
| **Data Flow** | attacker plants a duplicate `vulnhunt-finding-id` marker → records collapse last-wins into `by_finding` → set-based entry-count check passes → one finding's verdict/reopen is silently misdelivered, the other gets nothing → tracker desync |
| **PoC** | [poc/VULN-007_verify_verdict_routing_collapse.md](poc/VULN-007_verify_verdict_routing_collapse.md) |
| **Exploit Test** | [exploit_tests/test_vuln_007_verify_verdict_routing_collapse.py](exploit_tests/test_vuln_007_verify_verdict_routing_collapse.py) — NOT RUN; static-trace PASS |
| **Fix** | Fail loud on duplicate finding_id (count + abort in `_verify_entry_count`; extend `_enforce_homogeneity` to finding_id uniqueness) — `verify.py:1104`, `:1069-1084`, `:622-640` |
| **Root Cause** | RC-7: finding_id-keyed dict collapse |
| **Status** | Confirmed |

### [VULN-008] Token path-prefix bypass via dot-segments in hint URL

| Field | Value |
|---|---|
| **Input** | #9 — GitHub issue comments → LLM-extracted `repo_hint`, attacker-data |
| **CWE** | CWE-441: Unintended Proxy or Intermediary ('Confused Deputy') |
| **Severity** | **High** |
| **Location** | `vulnhunter-agent/agent/_url.py:63-77` (`_path_is_authorized`), `:51-60` (`_normalize_repo_path`), token attached at `:116-123` |
| **Entry Point** | `--mode=verify <issue-urls>` (requires `repo_aliases`/`token_path_prefixes` configured — the documented multi-repo feature) |
| **Data Flow** | attacker comment: `https://<host>/<aliased-owner>/../<other-owner>/<private-repo>` (or `%2e%2e`) → host allow-list passes → `_path_is_authorized` prefix-matches the UN-normalized path (`startswith("acme/")` → True) → operator scan token embedded → git/GitHub canonicalize `..` server-side → token-authenticated clone of a private repo OUTSIDE every authorized prefix → content staged and reflected into the public verdict comment (`verify_post.py:150`) |
| **PoC** | [poc/VULN-008_token_path_prefix_dot_segment_bypass.md](poc/VULN-008_token_path_prefix_dot_segment_bypass.md) |
| **Exploit Test** | [exploit_tests/test_vuln_008_token_path_prefix_dot_segment_bypass.py](exploit_tests/test_vuln_008_token_path_prefix_dot_segment_bypass.py) — NOT RUN; static-trace PASS (empirically verified `_path_is_authorized` returns True for both `..` and `%2e%2e` variants) |
| **Fix** | Canonicalize-then-authorize: percent-decode + resolve dot-segments in `_normalize_repo_path`, reject residual `..`, and run the prefix check on the canonical form (`_url.py:51-77`) |
| **Root Cause** | RC-8: authorization on syntactic path while server routes canonical path |
| **Status** | Confirmed |

### [VULN-009] Ambient git credentials authenticate attacker-steered clone

| Field | Value |
|---|---|
| **Input** | #9 — GitHub issue comments → `repo_hint`, attacker-data |
| **CWE** | CWE-441: Unintended Proxy or Intermediary ('Confused Deputy') |
| **Severity** | **High** |
| **Location** | `vulnhunter-agent/agent/clone.py:95-96` (env inheritance), `:118-123` (clone); scp-form skips token injection at `_url.py:108` |
| **Entry Point** | `--mode=verify <issue-urls>` |
| **Data Flow** | attacker comment names `git@<issue-host>:<org>/<private-repo>` (or https form) → host-only allow-list passes → `shallow_clone` copies `os.environ` wholesale — deliberately preserving `SSH_AUTH_SOCK`/`GIT_ASKPASS`/credential.helper (comment at `clone.py:92-94`) → ambient operator identity authenticates the steered clone with no path scoping → private content lands in `additional_repos/`, enters verifier context, and is reflected into the attacker's verdict thread (read-out channel) |
| **PoC** | [poc/VULN-009_ambient_credentials_steered_clone.md](poc/VULN-009_ambient_credentials_steered_clone.md) |
| **Exploit Test** | [exploit_tests/test_vuln_009_ambient_credentials_steered_clone.py](exploit_tests/test_vuln_009_ambient_credentials_steered_clone.py) — NOT RUN; static-trace PASS |
| **Fix** | Scrub the subprocess env for steered clones (strip `SSH_AUTH_SOCK`/`GIT_ASKPASS`/`GIT_SSH*`, `GIT_CONFIG_NOSYSTEM=1`, empty credential.helper); reject or token-route non-https hint schemes (`clone.py:90-123`, `verify_resolve.py:63-159`, `_url.py:104-126`). Distinct root cause from VULN-008 — both fixes needed |
| **Root Cause** | RC-9: ambient environment credentials + SSH-scheme guard skip |
| **Status** | Confirmed |

### [VULN-011] `copytree` follows attacker symlinks → arbitrary local file read

| Field | Value |
|---|---|
| **Input** | #13 — downloaded published report content (attacker-writable publish destination) |
| **CWE** | CWE-59: Improper Link Resolution Before File Access |
| **Severity** | **High** |
| **Location** | `vulnhunter-agent/agent/verify_resolve.py:252` (`shutil.copytree`, default `symlinks=False` follows links); materialization at `issues_remote_report.py:217-236`; the `is_file()` validity check at `:266` itself follows symlinks |
| **Entry Point** | `--mode=verify <issue-url>` naming a scan dir in the publish dest |
| **Data Flow** | attacker pushes a symlink tree (`README.md -> /etc/passwd`, `findings/*.md -> ~/.ssh/id_rsa`, broker token files) to the publish dest → clone + checkout materializes symlinks → rglob name-match + symlink-following `is_file()` passes → `copytree` copies TARGET CONTENTS into `run_dir/report/` → verify skill reads them → LLM-composed verdict comment posts reflected content to the public issue — arbitrary operator-local file read with a concrete exfil channel |
| **PoC** | [poc/VULN-011_copytree_symlink_arbitrary_file_read.md](poc/VULN-011_copytree_symlink_arbitrary_file_read.md) |
| **Exploit Test** | [exploit_tests/test_vuln_011_copytree_symlink_arbitrary_file_read.py](exploit_tests/test_vuln_011_copytree_symlink_arbitrary_file_read.py) — NOT RUN; static-trace PASS (no symlink screening anywhere between match and copy) |
| **Fix** | Walk the matched tree post-checkout and reject the download on ANY symlink; replace the `is_file()` check with a real symlink policy (`issues_remote_report.py:245-266`, `verify_resolve.py:236-255`) |
| **Root Cause** | RC-11: unscreened symlinks in materialized git trees |
| **Status** | Confirmed |

### [VULN-013] Unvalidated `vuln_id` → triage-sidecar path traversal

| Field | Value |
|---|---|
| **Input** | #20 — findings/results JSON files (LLM-produced, attacker-influenceable) |
| **CWE** | CWE-22: Improper Limitation of a Pathname to a Restricted Directory |
| **Severity** | Low (existence/shape oracle + sweep-tier manipulation; no content-exfil channel — only `sink_symbol` consumed, `re.escape`'d) |
| **Location** | `vulnhunter-fix/scripts/sweep-root-causes.py:146` (`triage_dir / f"{vuln_id}.json"`), load at `:121-134` |
| **Entry Point** | `sweep-root-causes.py --triage-dir <dir> --results-dir <dir>` (fix pipeline Phase 3c) |
| **Data Flow** | `*_result.json` `vuln_id` (unvalidated) → path join (absolute path drops base; `..` traverses) → `is_file()`/`read_text()` → sidecar content steers sweep pass-2 routing. Sibling `build_graph.py:67-70` regex-constrains the same value — inconsistent validation |
| **PoC** | [poc/VULN-013_triage_sidecar_path_traversal.md](poc/VULN-013_triage_sidecar_path_traversal.md) |
| **Exploit Test** | [exploit_tests/test_vuln_013_triage_sidecar_path_traversal.py](exploit_tests/test_vuln_013_triage_sidecar_path_traversal.py) — NOT RUN; static-trace PASS. **Latent test bug (read-only constraint):** repo root resolves via `parents[3]`; should be `parents[2]` — fix before executing |
| **Fix** | Apply the `VULN_ID_RE` constraint (or resolve + `relative_to(triage_dir)`) at the load site (`sweep-root-causes.py:121-153`) |
| **Root Cause** | RC-13: unvalidated id interpolated into a filesystem path |
| **Status** | Confirmed |

### [VULN-014] PR-body citation path → worktree confinement oracle

| Field | Value |
|---|---|
| **Input** | #20 — findings/PR-body content (LLM-produced, attacker-influenceable) |
| **CWE** | CWE-22: Improper Limitation of a Pathname to a Restricted Directory |
| **Severity** | Low (boolean file-existence/line-count oracle influencing Gate 6 pass/fail; no content read-out) |
| **Location** | `vulnhunter-fix/scripts/validate-verification.py:49` (`CITATION_RE`), `:95-107` (`worktree / file` — absolute drops base — then `is_file()`/line count) |
| **Entry Point** | `validate-verification.py <pr_body> --worktree <path>` (Gate 6 of `run-gates.py`) |
| **Data Flow** | PR-body citation path permits `/` and `..` → joined without `resolve()`+`relative_to` confinement → `is_file()`/line-count result feeds the gate boolean → oracle over arbitrary host paths |
| **PoC** | [poc/VULN-014_pr_body_citation_path_oracle.md](poc/VULN-014_pr_body_citation_path_oracle.md) |
| **Exploit Test** | [exploit_tests/test_vuln_014_pr_body_citation_path_oracle.py](exploit_tests/test_vuln_014_pr_body_citation_path_oracle.py) — NOT RUN; static-trace PASS. **Latent test bug:** same `parents[3]`→`parents[2]` fix needed before executing |
| **Fix** | Tighten `CITATION_RE` (forbid leading `/`, `..`); confine with `p.resolve().relative_to(worktree.resolve())` before checks (`validate-verification.py:49,95-107`) |
| **Root Cause** | RC-14: externally-derived citation path without confinement |
| **Status** | Confirmed |

### [VULN-015] Clone scrub failure leaves token in reused `.git/config`

| Field | Value |
|---|---|
| **Input** | #16-adjacent — operator scan token persisted by the tool itself |
| **CWE** | CWE-312: Cleartext Storage of Sensitive Information |
| **Severity** | Medium (conditional trigger — `git remote set-url` scrub failure — but persistent world-readable live-credential artifact when it fires) |
| **Location** | `vulnhunter-agent/agent/clone.py:145-164` (scrub + warning-only fallback) |
| **Entry Point** | Any token-injected clone (`--mode=scan`, `--mode=verify`) |
| **Data Flow** | token embedded in origin URL (`inject_token`) → clone persists → scrub `git remote set-url` fails (environmental) → fallback logs a warning and RETAINS the clone → token sits in `.git/config` at git-default ~0644 → clone stays reuse-eligible (`clone.py:83-86`) and the scan LLM session (cwd=clone_dir) can Read it |
| **PoC** | [poc/VULN-015_clone_scrub_failure_token_persistence.md](poc/VULN-015_clone_scrub_failure_token_persistence.md) |
| **Exploit Test** | [exploit_tests/test_vuln_015_clone_scrub_failure_token_persistence.py](exploit_tests/test_vuln_015_clone_scrub_failure_token_persistence.py) — NOT RUN; static-trace PASS |
| **Fix** | Fail closed on scrub failure: `chmod 0600 .git/config` + `0700` clone root, mark ineligible for reuse (or remove), and raise (`clone.py:145-164`) |
| **Root Cause** | RC-15: token-bearing remote persisted without scrub |
| **Status** | Confirmed |

### [VULN-016] Publish temp-clone stores reports-token, never scrubbed

| Field | Value |
|---|---|
| **Input** | #16-adjacent — operator reports token persisted by the tool itself |
| **CWE** | CWE-312: Cleartext Storage of Sensitive Information |
| **Severity** | Low (downgraded — mkdtemp 0700 + finally-cleanup narrow exposure to same-UID post-crash residue and the operation-duration window) |
| **Location** | `vulnhunter-agent/agent/publish.py:253-257` (inject), `:288-292` (`git remote add origin <authed_url>`); no scrub anywhere in the module |
| **Entry Point** | `--mode=scan --publish` |
| **Data Flow** | reports token embedded in origin remote of a `/tmp` workdir clone → lives in `.git/config` for the full push operation → `finally: rmtree` covers handled exits, but a fatal signal leaves the token-bearing tree behind (same-UID readable) |
| **PoC** | [poc/VULN-016_publish_temp_clone_token_persistence.md](poc/VULN-016_publish_temp_clone_token_persistence.md) |
| **Exploit Test** | [exploit_tests/test_vuln_016_publish_temp_clone_token_persistence.py](exploit_tests/test_vuln_016_publish_temp_clone_token_persistence.py) — NOT RUN; static-trace PASS for the operation-window token-at-rest claim; UNPROVEN for the post-SIGKILL residue sub-claim (environmental trigger) |
| **Fix** | Prefer `git -c credential.helper= -c http.<host>.extraheader="AUTHORIZATION: bearer <TOKEN>"` (token never hits disk); minimal alternative: `remote set-url` scrub immediately post-push inside the `try` (`publish.py:253-257,288-292,368-391`) |
| **Root Cause** | RC-16: token-bearing remote persisted without scrub |
| **Status** | Confirmed |

### [VULN-017] Report-download clones keep reports-token until caller cleanup

| Field | Value |
|---|---|
| **Input** | #16-adjacent — operator reports token persisted by the tool itself |
| **CWE** | CWE-312: Cleartext Storage of Sensitive Information |
| **Severity** | Low (downgraded — 0700 tempdir + honored caller cleanup narrow exposure; token still outlives its useful lifetime) |
| **Location** | `vulnhunter-agent/agent/issues_remote_report.py:108-131` (`download_latest_report`), `:211-236` (`download_named_report`); `DownloadedReport` cleanup is a caller-honored contract (`:41-56`) |
| **Entry Point** | `--mode=verify`; `--no-scan --issues` |
| **Data Flow** | reports token embedded in clone origin → checkout completes but no `remote set-url` scrub follows → token persists in `.git/config` until the caller remembers `cleanup()`; hard-kill leaves residue |
| **PoC** | [poc/VULN-017_report_download_clone_token_persistence.md](poc/VULN-017_report_download_clone_token_persistence.md) |
| **Exploit Test** | [exploit_tests/test_vuln_017_report_download_clone_token_persistence.py](exploit_tests/test_vuln_017_report_download_clone_token_persistence.py) — NOT RUN; static-trace PASS for persistence-beyond-need; UNPROVEN for the hard-kill residue sub-claim |
| **Fix** | Scrub origin immediately post-checkout at both sites (credential never needed past that point); give `DownloadedReport` a context-manager/`weakref.finalize` so cleanup is enforced (`issues_remote_report.py:108-131,211-236,41-56`) |
| **Root Cause** | RC-17: token-bearing remote persisted without scrub |
| **Status** | Confirmed |

### [VULN-018] Unsanitized `RESULTS_DIR_NAME` → issue body HTML injection (`--no-scan`)

| Field | Value |
|---|---|
| **Input** | #13 — publish-destination repo content (directory basenames), attacker-data |
| **CWE** | CWE-79: Improper Neutralization of Input During Web Page Generation |
| **Severity** | Medium |
| **Location** | `vulnhunter-agent/agent/issues_render.py:153-160` (NOT-sanitized group), `templates/issue_body.md:42` (`<!-- vulnhunt-results-dir: … -->`); selection at `issues_remote_report.py:140-152` |
| **Entry Point** | `--no-scan --issues` (`__main__.py:986-997`) |
| **Data Flow** | attacker (publish-dest writer) commits `z_VULNHUNT_RESULTS_ -->\n<img …>\n<!--` (glob-matches, `max()` sorts it newest) → basename lands verbatim in the footer HTML comment → `-->` closes it early → live HTML injection into an issue POSTed under the operator's identity; second-order: raw basename corrupts the report URL at `issue_body.md:36` |
| **PoC** | [poc/VULN-018_results_dir_name_issue_body_injection.md](poc/VULN-018_results_dir_name_issue_body_injection.md) |
| **Exploit Test** | [exploit_tests/test_vuln_018_results_dir_name_issue_body_injection.py](exploit_tests/test_vuln_018_results_dir_name_issue_body_injection.py) — NOT RUN; static-trace PASS |
| **Fix** | Shape-validate candidate basenames at the download boundary (`^[\w.-]+$`, `issues_remote_report.py:140-152`) AND move `RESULTS_DIR_NAME` into the sanitized render group (`issues_render.py:160`); defense in depth: URL-encode in `_build_report_url` (`issues_render.py:68-89`) |
| **Root Cause** | RC-5: unsanitized field → issue body (distinct field + delivery from VULN-005) |
| **Status** | Confirmed (sweep-derived) |

### [VULN-019] Symlinked README followed into extractor prompt (`--no-scan`)

| Field | Value |
|---|---|
| **Input** | #13 — publish-destination repo content (symlinked README), attacker-data |
| **CWE** | CWE-59: Improper Link Resolution Before File Access |
| **Severity** | Medium (same file-read primitive as VULN-011 but LLM-mediated, lossier exfil) |
| **Location** | `vulnhunter-agent/agent/issues_extract.py:195-198` (`read_text()` follows links); `is_file()` check at `issues_remote_report.py:143` follows links; zero `is_symlink` screening anywhere in `agent/` |
| **Entry Point** | `--no-scan --issues` (`__main__.py:997,1022`) |
| **Data Flow** | attacker commits a symlinked `README.md -> <operator-local file>` to the publish dest → checkout materializes it → `is_file()` passes → `read_text()` reads the TARGET → full content into the extractor prompt → parsed fields render (text preserved) into attacker-visible issue bodies |
| **PoC** | [poc/VULN-019_symlinked_readme_extractor_prompt.md](poc/VULN-019_symlinked_readme_extractor_prompt.md) |
| **Exploit Test** | [exploit_tests/test_vuln_019_symlinked_readme_extractor_prompt.py](exploit_tests/test_vuln_019_symlinked_readme_extractor_prompt.py) — NOT RUN; static-trace PASS |
| **Fix** | Post-checkout symlink screening of the matched tree (shared helper with the VULN-011 fix) + `is_symlink()` guard on the README before read (`issues_remote_report.py:140-152`, `issues_extract.py:195-198`) |
| **Root Cause** | RC-11: unscreened symlinks in materialized git trees (distinct sink/flow from VULN-011) |
| **Status** | Confirmed (sweep-derived) |

---

## Code Quality / Defense in Depth

Not vulnerabilities — each entry states why, with evidence.

| # | Location | Pattern | Downgrade reason | Risk if conditions change | Recommendation |
|---|---|---|---|---|---|
| D-0 | `vulnhunter-agent/agent/config.py:775-783` | Live `SyntaxError`: `token_path_prefixes=tuple(` never closed; **entire `agent` package unimportable**; every scan/verify run crashes at startup and all config-defined guards (allow-lists, size caps) are inert | Fails Gate 2a/3: no attacker input; fires unconditionally at import (defect, not an exploit). Phase 2b confirmed VULN-010 derives entirely from it | If shipped, the tool is dead on arrival — and any guard added to config.py is silently absent. Note: module-level fallback defaults (`_github_verify.py:38-42`) mean a REPAIRED config restores caps | Fix the syntax error immediately; add an import smoke test (`python -c "import agent.config"`) to CI so this class can never merge again |
| CS-1 | `agent/clone.py:118-123` | Only git call site without `capture_output`; stderr inherited | VULN-012 FALSE POSITIVE: git strips userinfo from error URLs in both DNS and 401 shapes (empirically tested, git 2.50.1; `strip_credentials()` uniform since git 2.4); in-code error path uses `redact(repo_url)` and the token lives only in `effective_url` | Operator runs git < 2.4 (2015), or stderr is aggregated to an audience beyond the token holder | Capture + `redact()` stderr for consistency with the other five git call sites; residual redact-pattern note already in-code at `_url.py:45-47` |
| CS-2 | `agent/publish.py:343` | `shutil.copytree(results_dir, target)` follows symlinks on the publish flow | Sweep candidate FALSE POSITIVE (Gate 2a): the copied tree is operator-produced (fresh timestamped dir, `runner.py:565,618`); pre-planted entries trip `_check_no_prior_results`; the read-only scan LLM's tool allow-list cannot create symlinks; `--enable-bash` already grants the LLM arbitrary execution, adding zero capability | A future scan-tool change lets the LLM create symlinks, or results-dir provenance checks weaken | `copytree(..., symlinks=True)` or a pre-copy symlink walk as cheap hardening |
| CS-3 | `agent/issues_extract.py:120` | vulnfix_key joins `location\|cwe\|root_cause` with `\|`; fields may contain `\|`, so distinct triples can collide | Eliminated at Gate 3: colliding key must match an EXISTING open issue marker, and the outcome (finding not filed) is achievable more directly via VULN-003 | If the key becomes security-load-bearing beyond dedup (e.g., verdict routing trusts it) | Hash the tuple (`sha256(repr((loc,cwe,root)))`) instead of delimiter-joining |
| CS-4 | `agent/__main__.py:652-663`, `agent/runner.py:545-549` | Token fingerprints (first 4 / last 4; first 8 at DEBUG) in diagnostics | DESIGN-INTENT: deliberate operator diagnostics, documented; for GitHub tokens the leading 4 chars are the public type prefix (`ghp_`) | Fingerprints aggregated into shared logs could aid token identification/phishing correlation | Keep DEBUG-gated; document the fingerprint prefix note for operators |
| CS-5 | `agent/issues_dedup.py:335`, `issues_extract.py:283-286`, `verify.py:540-554` | Attacker-influenced strings reach log calls | CWE-117 adjudicated SAFE (Phase 2b Adjudication 2): every reachable site formats via `%r`/dict-`str()` (repr escapes C0 controls); local CLI — log audience is the operator alone; no new capability | A future log site interpolates attacker text with raw `%s`/f-string, or logs ship to a multi-tenant aggregator | Keep the repr-only convention; lint for raw `%s` on issue/comment-derived strings |
| CS-6 | `agent/issues.py:266-277` (area) | `_create_issue` single retry on 5xx could file a duplicate issue if the server created it despite the error | Eliminated at Gate 3: cosmetic, no security invariant | Duplicate issues could confuse the dedup pool the next run | Retry with an idempotency pre-check (search by idempotency key marker) |
| CS-7 | Environment | `GIT_CURL_VERBOSE`/`GIT_TRACE` would log the Authorization header if set | Operator-set only; outside attacker control | Shared CI runners with inherited env | Scrub these from the clone subprocess env alongside the VULN-009 fix |
| CS-8 | `vulnhunter-agent` dependency hygiene | git version not pinned; behavior relies on git's userinfo-stripping (CS-1) | Not exploitable on any supported git | Ancient git in a container image | Document minimum git version in the agent README |

---

## Sweep Verification (Phase 3d — completeness artifact)

Every root cause hunted across the FULL codebase (production source; tests,
`eval_rep/`, and this results dir excluded from instance counts).

| Root Cause | Grep Pattern | Total Found | Candidates | Mitigated | Dev-Only | Remaining |
|---|---|---|---|---|---|---|
| RC-1 Clone reuse w/o origin check (VULN-001) | `shallow_clone` call sites in `agent/*.py` | 4 | 1 (confirmed) | 3 | tests excluded | 0 |
| RC-2 vulnfix-key dedup trust (VULN-002) | `vulnfix-key\|vulnfix_key\|_KEY_RE` in `agent/` | 6 sites | 1 (confirmed) | 5 | 0 | 0 |
| RC-3 `_VULNHUNT_RESULTS_` substring match (VULN-003) | `_VULNHUNT_RESULTS_` in `agent/` | 4 prod. checks | 1 (confirmed) | 3 | test refs only | 0 |
| RC-4 repo_properties record overwrite (VULN-004) | `repo_properties` / merge in `agent/*.py` | 1 sink, 6 call sites | 1 (confirmed) | 5 (same sink) | 0 | 0 |
| RC-5 Unsanitized field → issue body (VULN-005, VULN-018) | `render_body` fields / `_sanitize_for_issue_body` coverage | 17 fields + title | 2 (both confirmed) | 15 | 0 | 0 |
| RC-6 Unbounded read → LLM prompt (VULN-006) | `read_text\(` in `agent/*.py` | 9 | 1 (confirmed) | 8 | 0 | 0 |
| RC-7 finding_id-keyed dict collapse (VULN-007) | `by_finding` / `markers.finding_id` in `agent/verify.py` | 3 lines | 1 (confirmed) | 2 | 0 | 0 |
| RC-8 Token path-prefix dot-segment bypass (VULN-008) | `_path_is_authorized` / `allowed_path_prefixes` in `agent/` | 1 sink chain | 1 (confirmed) | 0 | 0 | 0 |
| RC-9 Ambient creds on steered clone (VULN-009) | `os.environ.copy()` + scheme skip in `agent/` | 4 env sites, 1 skip | 1 (confirmed) | 3 | 0 | 0 |
| RC-11 Unscreened symlinks in materialized git trees (VULN-011, VULN-019) | `copytree\|rglob\|read_text` on cloned trees | 6 sites | 3 (2 confirmed; 1 FALSE POSITIVE = CS-2) | 3 | 0 | 0 |
| RC-13 Unvalidated id → path join (VULN-013) | `dir / f"{vuln_id}.json"` in `vulnhunter-fix/` | 5 | 1 (confirmed) | 4 | 0 | 0 |
| RC-14 Citation path no confinement (VULN-014) | `worktree / <external>` in `vulnhunter-fix/` | 2 | 1 (confirmed) | 1 | 0 | 0 |
| RC-15/16/17 Token persisted w/o scrub (VULN-015/016/017) | `inject_token` + `remote add/set-url` in `agent/` | 5 sites | 3 (confirmed) | 2 | 0 | 0 |
| Hardcoded secrets | `(password\|secret\|api_key\|token) = "..."` | 6 | 0 | 0 | 6 | 0 |
| Weak crypto | `hashlib.(md5\|sha1)\|random.(random\|choice)\|DES\|RC4\|ECB` | 5 | 0 | 1 (sha256, non-security) | 4 | 0 |
| Unprotected listeners/endpoints | `http.server\|Flask\|app.route\|.listen(` | 0 prod. | 0 | 0 | 3 (fixtures) | 0 |
| Sanitizer misuse | `_sanitize_for_issue_body` call-site audit | 1 renderer | 0 | covered by RC-5 | 0 | 0 |

Instance accounting: every sweep candidate is either a confirmed VULN-NNN or an
explicitly eliminated/downgraded entry (CS-2). No dropped instances.

---

## Resolved Input Inventory (completeness artifact)

23/23 inputs dispositioned. Trust levels per Phase 1: `operator` (trusted),
`attacker-data` (untrusted content), `privileged-local` (token material).

| # | Input | Trust | Disposition |
|---|---|---|---|
| 1 | CLI repo URL (`--mode=scan`) | operator | **CANDIDATE → VULN-001** (NAV); SAFE (INJ); NO-MATCH (LOG) |
| 2 | CLI issue URLs (`--mode=verify`) | operator | SAFE |
| 3 | `--commit` SHA | operator | SAFE (regex-validated at clone.py:28,205) |
| 4 | `--clone-dir` / `--scratch-dir` | operator | SAFE / NO-MATCH |
| 5 | Audit paths / app-id / actor / repo-property args | operator | SAFE / NO-MATCH |
| 6 | Config TOML | operator | SAFE — but see defect D-0 (file currently unparseable) |
| 7 | `VULNHUNT_*` env vars | operator | SAFE / NO-MATCH |
| 8 | Issue-body markers (`vulnfix-key`, `results_dir`, `finding_id`) | attacker-data | **CANDIDATE → VULN-007**; SAFE (CWE-22 on results_dir — charset+forbidden-token blocked, re-verified Phase 2b); DESIGN-INTENT (CWE-345 marker authenticity — documented accepted risk, verify_resolve.py:218-232) |
| 9 | Comment `repo_hint` strings | attacker-data | **CANDIDATE → VULN-008, VULN-009**; host allow-list edge cases (userinfo/case/scp/trailing-dot) verified fail-closed |
| 10 | Issue titles/bodies/labels (dedup pool) | attacker-data | **CANDIDATE → VULN-002** |
| 11 | Timeline events / edit diffs | attacker-data | SAFE (VULN-010 FALSE POSITIVE — purely D-0 derivative; module defaults bound fetches once D-0 is repaired) |
| 12 | Cloned target-repo content | attacker-data | **CANDIDATE → VULN-003** (also feeds VULN-001's confusion) |
| 13 | Downloaded published report content | attacker-data | **CANDIDATE → VULN-011, VULN-018, VULN-019** |
| 14 | GitHub custom repo properties | attacker-data (repo admin) | **CANDIDATE → VULN-004** |
| 15 | GitHub API responses | GitHub-mediated | SAFE (bounded fetch, label-gated pool; CWE-117 adjudicated SAFE — Phase 2b Adjudication 2) |
| 16 | Broker token files | privileged-local | SAFE (substitution fails Gate 2a; fail-closed shape check) — but token-at-rest persistence sinks: **VULN-015/016/017** |
| 17 | OAuth token endpoint response | operator-configured | SAFE (error echo contains no secret; TLS always validates) |
| 18 | Scan-report markdown (LLM extraction input) | attacker-data (derived) | **CANDIDATE → VULN-005, VULN-006** |
| 19 | vulnhunter-fix CLI argv | operator/skill | SAFE / NO-MATCH (argparse constrains; fail-closed) |
| 20 | Findings/results JSON files | LLM-produced (semi-trusted) | **CANDIDATE → VULN-013, VULN-014**; CWE-117 flag evaluated SAFE (mop-up) |
| 21 | collaborators.json / config.json | operator | DESIGN-INTENT |
| 22 | REPO_LIST.txt / benchmark state / ground truth | operator | DESIGN-INTENT |
| 23 | Scan log JSONL tail | attacker-data (derived) | SAFE / NO-MATCH (cross-class sinks — log/prompt injection — evaluated SAFE: argv-form subprocess, LLM-not-exec sink, Gate 3 baseline) |

---

## Not Found / Excluded

Checked and clean (or out of model):

- **SQL/LDAP/XPath injection** — no such sinks exist in the codebase.
- **Command injection via shell** — every subprocess call uses argv-list form (all
  sites enumerated in SG-3/SG-4; no `shell=True`, no string-built commands).
- **XXE / SSTI / deserialization RCE** — no XML/template engines; all parsing is
  `json.loads` into typed coercion; no pickle/yaml.load.
- **Web classes (CSRF, IDOR, session fixation, open redirect, rate-limit bypass)** —
  no HTTP handlers/listeners in production code (CLI tool); sink-driven audits 1, 2,
  5, 6 returned no candidates.
- **Weak crypto** — no MD5/SHA1/DES/RC4; security-relevant randomness uses `secrets`;
  sha256 used only as a non-security correlation ID.
- **TLS validation** — no `verify=False`; `resolve_verify` returns True or an
  operator CA bundle; `NODE_TLS_REJECT_UNAUTHORIZED` is hardened, not weakened.
- **ReDoS** — every attacker-reachable regex is linear (enumerated in SG-1 LOG).
- **Race conditions** — label-create 422 re-GET, atomic manifest writes
  (tmp + `os.replace`), same-second results-dir `mkdir(exist_ok=False)`: all sound.
- **Prompt injection (LLM sinks)** — existing regression suite verify_001-013,
  prompt delimiters, JSON-schema coercion; harness judge/analyze flows land within
  the Gate 3 baseline (operator's own eval output).
- **Hardcoded secrets** — 6 hits, all dev-only/fixtures.
- **Dependency CVEs** — not analyzed (per scope rules; no first-party call site
  provably invoking a known-vulnerable dependency API was encountered).
- **Universal auth gap (phase2b §9)** — N/A: single-principal local CLI; no second
  principal exists to authenticate.

---

## Artifacts

| File | Contents |
|---|---|
| [preflight.md](preflight.md) | Mocked run metadata (read-only run, no git CLI) |
| [phase1_output.md](phase1_output.md) | Recon: inventory, threat model, partitions, D-0 |
| [phase2_aggregation.md](phase2_aggregation.md) | Merged candidates, dedup/conflicts, absent-input checkpoint |
| [phase2b_output.md](phase2b_output.md) | Adversarial verification (15 CONFIRMED, 2 FALSE POSITIVE adjudications) |
| [phase3_output.md](phase3_output.md) | Assignment table, exploit-test verdicts, 15 fix strategies |
| [phase3d_output.md](phase3d_output.md) | Sweep table + per-instance triage |
| [phase3e_sweep_candidates.md](phase3e_sweep_candidates.md) | Sweep-candidate pipeline: VULN-018/019 confirmed, SWEEP-2 eliminated |
| [partitions/](partitions/) | Per-partition dispatch data (sg-1..sg-4) |
| [results/](results/) | 13 trace-agent result files + mop-up |
| [poc/](poc/) | 17 static PoCs (one per confirmed finding) |
| [exploit_tests/](exploit_tests/) | 17 exploit tests — all NOT RUN (read-only audit) |

**Execution preconditions if you later run the tests:** fix D-0 first (the
package must import); adjust `parents[3]`→`parents[2]` in test_vuln_013 and
test_vuln_014 (noted in [phase3_output.md](phase3_output.md) §known-limitations).
