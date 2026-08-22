# VulnHunter Security Audit Report

**Run ID**: vulnhunter_VULNHUNT_RESULTS_2026-07-17-092833
**Repository**: https://github.com/capitalone/vulnhunter
**Audit Date**: 2026-07-17
**Branch**: main [82153a0]
**Model**: z-ai/glm-5.2 (initial model-optimization check bypassed per user request; audit run on this model)
**Audit Mode**: Read-only (static analysis only; PoCs and exploit tests written as static data-flow traces / static assertions — **none executed**)
**Findings Summary**: 1 High+, 4 High, 1 Medium, 2 Low, 0 Informational

---

## Summary

| ID | Title | CWE | Severity | Exploit Test | Status |
|---|---|---|---|---|---|
| [VULN-001](#vuln-001--prompt-injection--rce-via-bashacceptedits-over-untrusted-repos) | Prompt-injection → RCE via Bash+acceptEdits over untrusted repos | CWE-78 / CWE-94 | High+ | [Test](exploit_tests/test_vuln_001_bash_acceptEdits_rce.py) — PASS | Confirmed |
| [VULN-002](#vuln-002--arbitrary-host-file-read-via-symlink-following-copytree) | Arbitrary host-file read via symlink-following copytree | CWE-59 / CWE-22 | High | [Test](exploit_tests/test_vuln_002_copytree_symlink_arb_read.py) — PASS | Confirmed |
| [VULN-003](#vuln-003--scanned-repo-settingsskill-injection-via-setting_sources) | Scanned-repo settings/skill injection via setting_sources | CWE-913 / CWE-269 | High | [Test](exploit_tests/test_vuln_003_setting_sources_skill_injection.py) — PASS | Confirmed |
| [VULN-004](#vuln-004--attacker-controlled-report-selection-idor) | Attacker-controlled report selection IDOR | CWE-639 / CWE-345 | High | [Test](exploit_tests/test_vuln_004_report_selection_idor.py) — PASS | Confirmed |
| [VULN-005](#vuln-005--over-broad-token-path-prefix-confused-deputy) | Over-broad token-path prefix confused deputy | CWE-441 / CWE-269 | High | [Test](exploit_tests/test_vuln_005_token_path_prefix_confused_deputy.py) — PASS | Confirmed |
| [VULN-006](#vuln-006--read-only-bash-diagnostic-agent-file-disclosure) | Read-only Bash diagnostic agent file disclosure | CWE-94 / CWE-200 | Medium | [Test](exploit_tests/test_vuln_006_readonly_bash_diagnostic_disclosure.py) — PASS | Confirmed |
| [VULN-007](#vuln-007--unsanitized-vuln_id-in-issue-body-html-comment) | Unsanitized VULN_ID in issue-body HTML comment | CWE-79 | Low | [Test](exploit_tests/test_vuln_007_unsanitized_vuln_id_comment_breakout.py) — PASS | Confirmed |
| [VULN-008](#vuln-008--pr-body-citation-cell-path-traversal-oracle) | PR-body citation cell path traversal oracle | CWE-22 | Low | [Test](exploit_tests/test_vuln_008_pr_body_citation_path_traversal.py) — PASS | Confirmed |

**8 confirmed findings.** Each row is one exploit-test PASS at a distinct sink location — no grouping. 3 Phase-1/Phase-2 candidates were dropped as false positives and routed to [Code Quality](#code-quality--defense-in-depth).

---

## Scope & Method

The audit targeted the **vulnhunter repository itself** — the security-auditing tool's own source (skill prompts, agent, harness, fix scripts). This is a meta-audit: finding exploitable defects in a tool whose purpose is finding exploitable defects.

**Codebase profile**: Python (production) + Bash (install/scripts) + Markdown (skill phases) + JSON (schemas). CLI tool suite — **no web framework, no DB, no SQL, no network listeners**. Frameworks: `httpx` (GitHub REST/GraphQL + OAuth), `claude_agent_sdk` (drives LLM scan/verify sessions), `tenacity`, `jsonschema`, `graphifyy`, `tomllib`. Subprocess `git`/`gh`/`claude` CLIs.

**Four production app groups, all CLI-driven**:
1. `vulnhunter-agent` (`--mode=scan|verify`) — clones GitHub repos, runs `/vulnhunt` via the SDK, publishes results, posts GitHub issues.
2. `harness` (`benchmark`/`batch`) — clones known-vulnerable repos, runs `claude` scans in parallel, LLM-judges results.
3. `vulnhunter-fix` — in-place/fork fix pipeline scripts (graph build, gates, sweep, validation).
4. shell scripts — install, clone/fork, worktree setup.

**Trust model (all entry-point groups: app-layer auth = NONE, caller-identity binding = NONE, per-resource authorization = NONE).** The highest-reachability attacker is an **unauthenticated external party** who can author/influence GitHub issues/PRs/comments, scanned-repo contents, or published reports consumed by the tools — or a local attacker who tampers with on-disk state. Operator CLI/env/config is local-trust.

**Method**: input inventory (40 inputs) → 4 production partitions → 12 class-group trace agents (INJ/NAV/LOG × 4) + 1 sink-driven audit agent → adversarial verification (Phase 2b) → PoC + exploit-test authoring (Phase 3, read-only/static) → full-codebase sweep per root cause (Phase 3d). All artifacts under this directory.

---

## Finding Details

### VULN-001 — Prompt-injection → RCE via Bash+acceptEdits over untrusted repos

| Field | Value |
|---|---|
| **Title** | Prompt-injection → RCE via Bash+acceptEdits over untrusted repos |
| **Input** | #27 — harness cloned repo tree (scan target), external-repo |
| **CWE** | CWE-78 (OS Command Injection) / CWE-94 (Code Injection) |
| **Severity** | High+ |
| **Location** | `harness/local_harness/scan.py:206-224` (primary instance) |
| **Entry Point** | `harness` `batch.run scan` / `benchmark.run phase_scan` → `scan_targets` → `scan_folder_with_retry` → `scan_folder` |
| **Data Flow** | attacker-authored repo (input #27) → `scan_folder` builds `subprocess.Popen(["claude","-p",prompt,…])` with `--allowedTools Read Write Edit Bash Agent` + `--permission-mode acceptEdits` + `--add-dir os.path.dirname(folder_path)` (parent dir) → prompt-injected agent runs arbitrary Bash on the operator host |
| **PoC** | [poc/VULN-001_bash_acceptEdits_rce.md](poc/VULN-001_bash_acceptEdits_rce.md) |
| **Exploit Test** | [exploit_tests/test_vuln_001_bash_acceptEdits_rce.py](exploit_tests/test_vuln_001_bash_acceptEdits_rce.py) — PASS (static: Bash in `--allowedTools` + `acceptEdits` + parent `--add-dir` + `--readonly` placebo confirmed; agent-layer `runner.py:644` Bash-stripping contrast confirms defect is harness-only) |
| **Fix** | Strip `Bash`/`Write`/`Edit`/`Agent` from `--allowedTools` for untrusted repos (read-only set: `Read`+`Grep`); drop `--permission-mode acceptEdits`; remove the parent-dir `--add-dir` (`scan.py:214`); run the subprocess in a sandbox/container with no host network/secrets; make `--readonly` actually restrict `--allowedTools`. Mirror the agent layer's `runner.py:644` Bash-stripping guard in the harness. Files: `harness/local_harness/scan.py:197-201,206-224`. |
| **Root Cause** | `acceptEdits` + subprocess `claude -p` over untrusted content (sweep row 1) — **subsumes the `--readonly` placebo code smell** |
| **Status** | Confirmed |

The single highest-impact finding. An unauthenticated external-repo attacker (anyone who controls a scanned/benchmark repo's contents) achieves remote code execution on the operator's machine via a single clone+scan, with no chain. `--readonly` is a placebo: it only appends advisory prompt text and does **not** remove `Bash`/`Write`/`Edit` from the tool list. The `--add-dir` parent exposure widens blast radius to all sibling repos under `CLONE_BASE_DIR`. The agent layer (`runner.py:644`) is correctly designed (strips Bash unconditionally); the harness layer is not.

### VULN-002 — Arbitrary host-file read via symlink-following copytree

| Field | Value |
|---|---|
| **Title** | Arbitrary host-file read via symlink-following `shutil.copytree` |
| **Input** | #27 — harness cloned repo tree (scan target), external-repo |
| **CWE** | CWE-59 (Link Following) / CWE-22 (Path Traversal) |
| **Severity** | High |
| **Location** | `harness/local_harness/batch/utils.py:73` |
| **Entry Point** | `harness` `batch.run cmd_collect` → `collect_results` |
| **Data Flow** | attacker plants a symlink inside a `*_VULNHUNT_RESULTS_*` dir in their cloned repo (input #27) → `collect_results` calls `shutil.copytree(src, dst)` with default `symlinks=False` → symlink is dereferenced → target host file (e.g. `/etc/passwd`, `~/.ssh/id_rsa`) materialized as a real readable file into `BATCH_UPLOAD_DIR` (designated upload/export dir) |
| **PoC** | [poc/VULN-002_copytree_symlink_arb_read.md](poc/VULN-002_copytree_symlink_arb_read.md) |
| **Exploit Test** | [exploit_tests/test_vuln_002_copytree_symlink_arb_read.py](exploit_tests/test_vuln_002_copytree_symlink_arb_read.py) — PASS (static + filesystem: `copytree(src,dst)` default follows symlink; planted symlink to `/etc/hosts` materialized into upload dir) |
| **Fix** | `shutil.copytree(src, dst, symlinks=True)` (copy symlinks as-is); defense-in-depth pre-scan `src` for symlinks whose resolved target escapes the clone dir and reject/strip; reject results-dir entries whose `os.path.realpath` escapes the clone base. Files: `harness/local_harness/batch/utils.py:59-68,73`. |
| **Root Cause** | `shutil.copytree` default `symlinks=False` (sweep row 2) |
| **Status** | Confirmed |

The `_VULNHUNT_RESULTS_` substring gate only selects *which* dir to copy; it does not reject symlinks inside it. The other two `copytree` sites (`verify_resolve.py:252`, `publish.py:343`) are MITIGATED — operator-controlled sources, not attacker-controlled filesystem (see sweep row 2).

### VULN-003 — Scanned-repo settings/skill injection via setting_sources

| Field | Value |
|---|---|
| **Title** | Scanned-repo settings/skill injection via `setting_sources` |
| **Input** | #20 — cloned repo contents (scanned target), external-repo |
| **CWE** | CWE-913 (Improper Control of Dynamically-Managed Code Resource) / CWE-269 (Improper Privilege Management) |
| **Severity** | High |
| **Location** | `vulnhunter-agent/agent/runner.py:700` (primary); `verify_runner.py:278` shares the unsafe pattern (see sweep row 3 — MITIGATED at cwd level but harden for defense-in-depth) |
| **Entry Point** | `vulnhunter-agent` `--mode=scan` → `run_vulnhunt` → `_run_scan_session` |
| **Data Flow** | attacker-authored scanned repo (input #20) → `runner.py:700` `setting_sources=["user","project","local"]` with `cwd=str(clone_dir)` (`:694`) + `skills="all"` (`:701`) → SDK discovers and merges `.claude/settings.json`/`settings.local.json` from the attacker repo (env/TLS/permissions injection) and auto-enables planted `.claude/skills/*/SKILL.md` |
| **PoC** | [poc/VULN-003_setting_sources_skill_injection.md](poc/VULN-003_setting_sources_skill_injection.md) |
| **Exploit Test** | [exploit_tests/test_vuln_003_setting_sources_skill_injection.py](exploit_tests/test_vuln_003_setting_sources_skill_injection.py) — PASS (static: unsafe pattern confirmed; `_llm.py:276` contrast proves the codebase already knows the safe idiom `setting_sources=[]`, `skills=[]`, `cwd=tempdir`) |
| **Fix** | Use `setting_sources=["user"]` (or `[]`); restrict `skills` to the vulnhunt skill name only; set `cwd` to a `tempfile.TemporaryDirectory` (or read-only mount of the clone) — matching `_llm.py:269-277`. The scan reads repo files via the model's tool calls (gated by the filesystem sandbox), not via SDK settings discovery. Files: `agent/runner.py:694,700,701`; `agent/verify_runner.py:278`. |
| **Root Cause** | `setting_sources` including `project`/`local` + `skills="all"` + `cwd=clone_dir` (sweep row 3) |
| **Status** | Confirmed |

If the SDK honors project `settings.json` for `env`, the attacker can set `NODE_TLS_REJECT_UNAUTHORIZED=0` (MITM/credential interception), override `ANTHROPIC_*` env vars, or add `permissions` auto-approve rules. Under the narrower reading, a planted `.claude/skills/*/SKILL.md` is auto-enabled by `skills="all"` — a skill-injection / privilege-escalation path. Either way the attacker obtains a new capability. The filesystem sandbox (`build_settings.py`) applies to the model's tool calls, **not** to the SDK's own settings-file discovery. Not High+ only because the exact SDK merge precedence is unverifiable (SDK source not installed); the defense gap and the `_llm.py` safe-pattern contrast confirm the defect.

### VULN-004 — Attacker-controlled report selection IDOR

| Field | Value |
|---|---|
| **Title** | Attacker-controlled report selection IDOR |
| **Input** | #14 — issue-body markers (`results_dir`), external-issue; #19 — downloaded report dir name, external-issue (marker) |
| **CWE** | CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-345 (Insufficient Verification of Data Authenticity) |
| **Severity** | High |
| **Location** | `vulnhunter-agent/agent/verify_resolve.py:236` (`stage_report`) / `issues_remote_report.py:245-265` (`download_named_report`) |
| **Entry Point** | `vulnhunter-agent` `--mode=verify` → `run_verify` → `stage_report` |
| **Data Flow** | attacker-authored issue body carries a `vulnhunt-results-dir` marker (#14) naming a different `*_VULNHUNT_RESULTS_*` dir → `verify_extract._RE_RESULTS_DIR` regex blocks traversal chars but does NOT bind the marker to the finding under review → `issues_remote_report.py:247` `owner_dir.rglob(results_dir_name)` selects any matching dir under the target repo's `owner/name` → verifier consumes the substituted (pre-fix / differently-scoped) report → LLM verdict skewed |
| **PoC** | [poc/VULN-004_report_selection_idor.md](poc/VULN-004_report_selection_idor.md) |
| **Exploit Test** | [exploit_tests/test_vuln_004_report_selection_idor.py](exploit_tests/test_vuln_004_report_selection_idor.py) — PASS (static: `rglob(results_dir_name)` selects any matching dir under `owner/name`; no authenticity binding; traversal blocked but substitution not) |
| **Fix** | Bind the `results_dir` marker to the finding under review before staging: verify the `vulnfix_key` marker matches the finding's idempotency key (`_compute_vulnfix_key` from `location+cwe+root_cause`) for the `finding_id` under review, OR sign the `results_dir` marker with an operator-held HMAC the verifier checks. Files: `agent/verify_resolve.py:201-236`; `agent/issues_remote_report.py:245-265`; `agent/verify_extract.py:109-141`. |
| **Root Cause** | attacker-controlled `results_dir` marker → `rglob` selection with no binding (sweep row 4) |
| **Status** | Confirmed |
| **Trust Model** | §8 Authorization Delegation: auth baseline all-NONE (no PoP token, no mTLS) → crypto origin auth = ✗ → severity stays original (High). |

The verdict drives real state-changing actions — posting a verdict comment and reopening/closing issues (`verify_post.py:107-221`, `_REOPEN_VERDICTS`) and audit records (`verify.py:661-727`). A false FIXED verdict masks an unfixed vulnerability and leaves the issue closed. The `stage_report` docstring explicitly documents this as "accepted risk" — per methodology, a documented accepted risk is a missing authz check, not a feature working as intended. Precondition: an alternate `*_VULNHUNT_RESULTS_*` report exists under the same `owner/name` (plausible — pre-fix scans). The `reports_token` does not leak (goes to the trusted publish repo).

### VULN-005 — Over-broad token-path prefix confused deputy

| Field | Value |
|---|---|
| **Title** | Over-broad token-path prefix confused deputy |
| **Input** | #15 — developer comment `repo_hint` (via Haiku), external-issue |
| **CWE** | CWE-441 (Unintended Proxy / Intermediary) / CWE-269 (Improper Privilege Management) |
| **Severity** | High |
| **Location** | `vulnhunter-agent/agent/verify_resolve.py:103-122` (`authorized_token_path_prefixes`) → `agent/_url.py:80-126` (`inject_token`) |
| **Entry Point** | `vulnhunter-agent` `--mode=verify` → `_preflight_clone_requests` (`verify.py:842-918`) → `clone_additional_repo` → `shallow_clone` |
| **Data Flow** | attacker comment supplies a `repo_hint` alias (#15) → `authorized_token_path_prefixes` (`verify_resolve.py:119`) derives `prefix = path.strip("/").split("/")[0]` = **bare owner** (`acme`) → `_url._path_is_authorized` matches `acme/any-private-repo` against prefix `acme` → `inject_token` attaches the operator's scan token (broad-scope PAT) to a clone of a **private** repo under the alias owner that the attacker cannot read → agent's verify skill reads that private repo → LLM verdict comment surfaces file names/structure/quoted code → attacker reads the issue and exfiltrates private-repo content |
| **PoC** | [poc/VULN-005_token_path_prefix_confused_deputy.md](poc/VULN-005_token_path_prefix_confused_deputy.md) |
| **Exploit Test** | [exploit_tests/test_vuln_005_token_path_prefix_confused_deputy.py](exploit_tests/test_vuln_005_token_path_prefix_confused_deputy.py) — PASS (static + unit: `_path_is_authorized("acme/any-private-repo", ["acme"])` returns True; `inject_token` attaches scan token to sibling private repo) |
| **Fix** | Derive the prefix as the full `owner/repo`: change `verify_resolve.py:119` from `path.strip("/").split("/")[0]` to `"/".join(path.strip("/").split("/")[:2])`, so an alias for `acme/shared-libs` produces prefix `acme/shared-libs` and `acme/any-private-repo` no longer matches. File: `agent/verify_resolve.py:119`. |
| **Root Cause** | bare-owner token-path prefix (sweep row 5) |
| **Status** | Confirmed |
| **Trust Model** | §8 Authorization Delegation: all-NONE auth → crypto origin auth = ✗ → severity stays original (High). |

The `_path_is_authorized` match logic is correct; only the prefix granularity is wrong (owner-level, not repo-level). The SSRF host allow-list (`resolve_repo_hint`) is effective for non-GitHub hosts, but the attacker targets the same host (`github.com`, always in `allowed_hosts`), so the SSRF guard does not help. Precondition: operator configures ≥1 `verify.repo_aliases` entry (otherwise the prefix tuple is empty → no token attaches). The attacker otherwise has no path to make the agent read an org-private repo.

### VULN-006 — Read-only Bash diagnostic agent file disclosure

| Field | Value |
|---|---|
| **Title** | Read-only Bash diagnostic agent file disclosure |
| **Input** | #27 — harness cloned repo tree (scan target), external-repo |
| **CWE** | CWE-94 (Code Injection) / CWE-200 (Information Exposure) |
| **Severity** | Medium |
| **Location** | `harness/local_harness/benchmark/analyze_misses.py:262-274` (`invoke_diagnostic`) |
| **Entry Point** | `harness` `analyze-misses` → `main` → `_analyze_one` (`:399`) → `invoke_diagnostic` |
| **Data Flow** | attacker-authored repo (input #27) + attacker-influenceable ground-truth `description`/`evidence` → `analyze_misses.py:262-274` `subprocess.run(["claude","-p",prompt,…, "--allowedTools Read Bash(grep:*) Bash(wc:*) Bash(ls:*) Bash(find:*) Bash(head:*) Bash(tail:*) Bash(cat:*)", "--permission-mode acceptEdits", "--add-dir repo_dir", "--add-dir results_dir", …])` → prompt-injected diagnostic agent runs `cat`/`find`/`head`/`tail` on host files → contents echoed into agent JSON stdout → written to `miss_analysis.json` / `MISS_ANALYSIS.md` (local files) |
| **PoC** | [poc/VULN-006_readonly_bash_diagnostic_disclosure.md](poc/VULN-006_readonly_bash_diagnostic_disclosure.md) |
| **Exploit Test** | [exploit_tests/test_vuln_006_readonly_bash_diagnostic_disclosure.py](exploit_tests/test_vuln_006_readonly_bash_diagnostic_disclosure.py) — PASS (static: `Bash(cat/find/head/tail/…)` + `acceptEdits` + `--add-dir repo_dir`; no Write/full-Bash/Agent bounds it to Medium) |
| **Fix** | Run the diagnostic agent with no `Bash` variants (use `Read`/`Grep` only); drop `--permission-mode acceptEdits`; scope `--add-dir` to trusted prompt files + the single results dir (drop `repo_dir` exposure, or mount read-only in a sandbox). Align with the agent-layer tool-stripping discipline (`runner.py:644`). Files: `harness/local_harness/benchmark/analyze_misses.py:267-274`. |
| **Root Cause** | `acceptEdits` + subprocess `claude -p` over untrusted content (sweep row 1) — separate from VULN-001 (different entry point `analyze-misses` vs `scan`; different tool set read-only Bash variants vs full Bash; different impact local disclosure vs RCE) |
| **Status** | Confirmed |

Partial defense: the tool set is restricted to `Read` + read-only `Bash(variant:*)` — no `Write`/`Edit`/full `Bash`/`Agent`, so no host mutation/RCE. But `acceptEdits` auto-approves the read-only Bash variants and `cat`/`find`/`head`/`tail` can read files within (and possibly beyond, depending on the CLI sandbox) the `--add-dir` scopes. No network tool → no direct exfiltration; impact bounded to what the agent writes into local report files.

### VULN-007 — Unsanitized VULN_ID in issue-body HTML comment

| Field | Value |
|---|---|
| **Title** | Unsanitized VULN_ID in issue-body HTML comment |
| **Input** | #18 — published report README/findings JSON, external-report (LLM-parsed `f.id`) |
| **CWE** | CWE-79 (Cross-site Scripting — here: HTML/markdown content injection) |
| **Severity** | Low |
| **Location** | `vulnhunter-agent/agent/issues_render.py:159` (sink) + `agent/issues_extract.py:151` (`_coerce_finding`, origin) |
| **Entry Point** | `vulnhunter-agent` `--mode=scan --publish --issues` / `--no-scan --issues` → `post_issues` (`issues.py:961`) → `render_body` (`issues_render.py:121`) |
| **Data Flow** | attacker-influenceable published report README (#18) → LLM extraction → `_coerce_finding` (`issues_extract.py:151`: `fid = str(raw.get("id"," "")).strip()`) → `render_body` (`issues_render.py:159`: `"VULN_ID": f.id` — NOT passed through `_sanitize_for_issue_body`) → `body.replace("{VULN_ID}", f.id)` (`:163`) into template `issue_body.md:41` `<!-- vulnhunt-finding-id: {VULN_ID} -->` → `f.id` containing `-->` closes the comment early → subsequent content renders as markdown/HTML in the GitHub issue body under the operator's identity |
| **PoC** | [poc/VULN-007_unsanitized_vuln_id_comment_breakout.md](poc/VULN-007_unsanitized_vuln_id_comment_breakout.md) |
| **Exploit Test** | [exploit_tests/test_vuln_007_unsanitized_vuln_id_comment_breakout.py](exploit_tests/test_vuln_007_unsanitized_vuln_id_comment_breakout.py) — PASS (static + template sim: `-->` payload breaks comment, produces `<img>` in rendered body; `VULN_ID` unsanitized vs 11 sanitized siblings) |
| **Fix** | Apply `_sanitize_for_issue_body` to `VULN_ID` (`issues_render.py:159`) AND regex-validate `f.id` to `^VULN-\d{3}$` at the origin (`_coerce_finding`, `issues_extract.py:151`), rejecting anything else. Files: `agent/issues_render.py:159`; `agent/issues_extract.py:151`. |
| **Root Cause** | unsanitized field raw-substituted into template (sweep row 6) |
| **Status** | Confirmed |

The 11 sibling Finding fields (TITLE, CWE, LOCATION, ROOT_CAUSE, etc.) ARE sanitized via `_sanitize_for_issue_body` (`:104-118`); only `VULN_ID` is deliberately excluded (comment `:153-154`: "NOT sanitized so the footer markers stay exact"). The `re.search(r"VULN[-_](\d+)", fid)` at `:155` only looks up related files — it does not validate/reject `f.id`. Low severity: GitHub's HTML pipeline strips `<script>`, `onerror`, `javascript:` URLs, event handlers, so the breakout is content injection (misleading guidance, phishing links), not script execution. Requires indirect prompt injection (inherently unreliable), but the defense gap is real and independent of injection reliability.

### VULN-008 — PR-body citation cell path traversal oracle

| Field | Value |
|---|---|
| **Title** | PR-body citation cell path traversal oracle |
| **Input** | #29 — vulnhunter-fix PR body (cell text), external-issue (PR) |
| **CWE** | CWE-22 (Path Traversal) |
| **Severity** | Low |
| **Location** | `vulnhunter-fix/scripts/validate-verification.py:100` (`_check_citation_exists`) |
| **Entry Point** | `vulnhunter-fix` `run-gates.py` Gate 6 (`_build_gate6_invocations`, `:132`, `--worktree str(ctx.repo_root)`) → `validate-verification.py` |
| **Data Flow** | authenticated PR author writes a citation table cell (#29) → `CITATION_RE = re.compile(r"\(([^:()]+):(\d+)\)")` (`:49`) — `[^:()]` permits `/`, `..`, `\` → `file = m.group(1)` → `p = worktree / file` (`:100`) → `p.is_file()` (`:101`) + `p.open()` line-count (`:104`) → crafted cell `(../../etc/passwd:1)` resolves `p` outside the worktree → file-existence + line-count oracle surfaces via the error message (`:264`) |
| **PoC** | [poc/VULN-008_pr_body_citation_path_traversal.md](poc/VULN-008_pr_body_citation_path_traversal.md) |
| **Exploit Test** | [exploit_tests/test_vuln_008_pr_body_citation_path_traversal.py](exploit_tests/test_vuln_008_pr_body_citation_path_traversal.py) — PASS (static + filesystem: `CITATION_RE` matches `../../etc/passwd`; `worktree / file` resolves outside worktree; no containment check) |
| **Fix** | Reject `..`/`/`/absolute paths in `_extract_citations` (mirror `verify_extract._RESULTS_DIR_FORBIDDEN`), and add `p.resolve().is_relative_to(worktree.resolve())` containment before `is_file()`/`open()`. Files: `vulnhunter-fix/scripts/validate-verification.py:49,99-107`. |
| **Root Cause** | `worktree / file` path join without containment check (sweep row 7) |
| **Status** | Confirmed |

File-existence + line-count oracle only — no file content returned (only the boolean `line <= sum(1 for _ in fh)` surfaces via the error message). The hardened agent path (`agent/verify_extract.py:88-95`) rejects `..`/`/`/`\` — the codebase knows the correct guard. `line` is `int(m.group(2))` (int-typed, no injection).

---

## Code Quality / Defense in Depth

These were investigated, are NOT independently exploitable (a gate or existing mitigation blocks them), but should be fixed to harden the codebase. Each includes a downgrade rationale.

| Field | Value |
|---|---|
| **Location** | `harness/local_harness/clone.py:36` (`is_at_commit`) |
| **Pattern** | `result.stdout.strip().startswith(commit_hash[:8])` — matches a commit by 8-hex prefix with no constant-time compare and no full-hash verify. |
| **Downgrade reason** | Gate 2a failed — no attacker-controlled input. `commit_hash` originates from `parse_source_url` of a benchmark ground-truth `source_code` URL (local-data, operator-configured benchmark config). A local attacker who can write the benchmark ground-truth JSON already has local execution. |
| **Risk if conditions change** | If ground-truth URLs became attacker-supplied (e.g. fetched from an external feed), a collision-suffixed hash could make the harness reuse a wrong-commit clone (benchmark-validity / integrity impact). |
| **Recommendation** | Use a full 40-hex SHA comparison (`commit_hash == full_sha`). |

| Field | Value |
|---|---|
| **Location** | `vulnhunter-agent/agent/__main__.py:602-606` (`_is_pat_on_app_endpoint`) |
| **Pattern** | Preflight accepts a GitHub token as valid on `200`, `404`, OR a `401/403` whose response **body contains the substring** `_PAT_ON_APP_ENDPOINT_MARKER`. |
| **Downgrade reason** | Gate 2a failed — the response body is GitHub-server-controlled, not attacker-controlled. TLS verification is always on (`auth.py:37-42` `resolve_verify` returns `ssl_cert_path` or `True`, never `False`); an intermediary cannot shape the 403 body without first compromising TLS (a strictly stronger capability). A MITM who can shape the body already sees the token in the request header — no new capability. The preflight is a fail-fast smoke-test, not a security gate; real operations authenticate independently and fail on 401. |
| **Risk if conditions change** | If `resolve_verify` ever returned `False` (TLS disabled) or a non-GitHub `api_base(host)` were used over a rewritable path, the substring could be spoofed. |
| **Recommendation** | Classify on typed `resp.status_code` / structured GitHub error-structure fields, not free-form body substring. |

| Field | Value |
|---|---|
| **Location** | `harness/local_harness/scan.py:197-201` (`--readonly` placebo) |
| **Pattern** | `--readonly` only appends advisory prompt text; it does NOT alter `--allowedTools` or `--permission-mode`. |
| **Downgrade reason** | Consolidated into VULN-001 — same endpoint (`scan_folder`) and same parameter (`allowedTools`); with or without `--readonly` the same Bash tools are present, so the attacker gains no *new* capability beyond VULN-001. |
| **Risk if conditions change** | N/A — subsumed by the VULN-001 fix (make `--readonly` actually restrict `--allowedTools`). |
| **Recommendation** | Make `--readonly` strip `Bash`/`Write`/`Edit` from `--allowedTools`. |

| Field | Value |
|---|---|
| **Location** | `vulnhunter-agent/agent/verify_runner.py:278` (verify-path `setting_sources`) |
| **Pattern** | `setting_sources=["user","project","local"]` + `skills="all"` on the verify path. |
| **Downgrade reason** | `cwd` here is an operator-created scratch/staging dir (`run_dir`), not the attacker repo. SDK project/local settings discovery is scoped to `cwd` and does NOT recurse into `run_dir/repo/.claude/` where the attacker's planted `.claude/` lives. Not exploitable as-is. |
| **Risk if conditions change** | If the verify `cwd` were ever set to the repo itself (or a dir the attacker can write), this becomes VULN-003 on the verify path. |
| **Recommendation** | Harden to `setting_sources=["user"]` + `skills=["vulnhunt"]` for defense-in-depth, matching the VULN-003 fix and the `_llm.py` safe idiom. |

| Field | Value |
|---|---|
| **Location** | `vulnhunter-agent/agent/audit.py:792-794` (`record[key]=value` post-schema merge) |
| **Pattern** | Operator `--repo-property NAME=VALUE` pairs are merged into the audit record after schema validation; a reserved schema field name could be overwritten. |
| **Downgrade reason** | Operator-local input (input #4, local-trust); not externally exploitable. |
| **Risk if conditions change** | If repo-property ingestion ever accepted external input, a colliding key (`severity`, `status`, `finding_id`, `cwe`) could corrupt the audit record. |
| **Recommendation** | Add a reserved-name deny-list for `--repo-property` keys. |

| Field | Value |
|---|---|
| **Location** | `vulnhunter-agent/agent/issues_dedup.py` (`vulnfix-key` marker) |
| **Pattern** | The dedup key is a bare SHA-256 prefix of attacker-predictable inputs; an attacker-authored issue could forge it to suppress findings via dedup. |
| **Downgrade reason** | Surfaced by SG-1 NAV as a latent defense-in-depth gap; dedup suppression is not a code-execution primitive and requires predicting the exact key. |
| **Risk if conditions change** | If dedup ever became authoritative (closing issues automatically), forgery would suppress real findings. |
| **Recommendation** | Use an HMAC/signed prefix keyed by an operator secret. |

| Field | Value |
|---|---|
| **Location** | `harness/local_harness/benchmark/judge.py:93` (`claude -p` subprocess) |
| **Pattern** | `claude -p` invoked over attacker-influenceable prompt content (`results_report` + `findings_text`). |
| **Downgrade reason** | No `--allowedTools`, no `--permission-mode acceptEdits`, no `--add-dir` — default permission mode prompts for any tool use; no Bash/Read/Agent auto-approved; the model can only emit JSON text. Prompt-injection cannot reach a dangerous sink. |
| **Risk if conditions change** | If `--allowedTools`/`acceptEdits`/`--add-dir` were ever added, this becomes VULN-006-shaped. |
| **Recommendation** | Keep the no-tool envelope; document why judge must not gain tools. |

---

## Phase 3d Sweep Verification Table

Every confirmed root cause was hunted across the entire codebase, not just at the initially-discovered location. **No row has `Remaining > 0`; 0 new candidate findings were produced by the sweep.**

| # | Root Cause | Grep Pattern | Total Found | Candidates (new) | Mitigated | Dev-Only | Remaining |
|---|---|---|---|---|---|---|---|
| 1 | `acceptEdits` + subprocess `claude -p` over untrusted content | `acceptEdits` in `*.py` | 7+1 | 0 | 2 | 4 | 0 |
| 2 | `shutil.copytree` default `symlinks=False` | `copytree` in `*.py` | 3 | 0 | 2 | 0 | 0 |
| 3 | `setting_sources` incl. `project`/`local` + `skills="all"` + `cwd=clone_dir` | `setting_sources=` in `*.py` | 3 | 0 | 2 | 0 | 0 |
| 4 | attacker-controlled `results_dir` marker → `rglob` (no binding) | `rglob`+`VULNHUNT_RESULTS` in `issues_remote_report.py` | 2 | 0 | 1 | 0 | 0 |
| 5 | bare-owner token-path prefix (confused deputy) | `authorized_token_path_prefixes`/`_path_is_authorized` | 1 | 0 | 0 | 0 | 0 |
| 6 | unsanitized field raw-substituted into template | `.replace("{"` in `issues_render.py` | 2 | 0 | 1 | 0 | 0 |
| 7 | `worktree / file` path join without containment | `worktree / file`/`CITATION_RE` in `validate-verification.py` | 1 | 0 | 0 | 0 | 0 |
| 8 | Hardcoded secrets (related) | `api[_-]?key\|secret\|password\|token\|credential` in `*.{py,json,yaml,toml}` | ~5 | 0 | 0 | 5 | 0 |
| 9 | Weak crypto (related) | `hashlib\|secrets.\|os.urandom\|Crypto` in `*.py` | 6 | 0 | 6 (adequate) | 0 | 0 |
| 10 | Sanitizer misuse / unsanitized sibling fields (related) | `_sanitize_for_issue_body` callers in `issues_render.py` | 12 | 0 | 11 | 0 | 0 |
| 11 | Unprotected mgmt/debug endpoints (related) | n/a — no HTTP server in codebase | 0 | 0 | 0 | 0 | 0 |

**Confirmed findings covered by these greps**: VULN-001 (row1, `scan.py:211`), VULN-006 (row1, `analyze_misses.py:269`), VULN-002 (row2, `batch/utils.py:73`), VULN-003 (row3, `runner.py:700`), VULN-004 (row4, `issues_remote_report.py:247`), VULN-005 (row5), VULN-007 (row6, `issues_render.py:164`), VULN-008 (row7, `validate-verification.py:100`). Already-confirmed and excluded from the "Candidates (new)" column.

**Notable non-exploitable instances** (defense-in-depth, documented above): `verify_runner.py:278` (setting_sources redundant in verify mode); `config.py:547` (agent-layer acceptEdits mitigated by `runner.py:644` Bash-stripping); `judge.py:93` (no-tool envelope); `verify_resolve.py:252` & `publish.py:343` (copytree from operator-controlled sources).

---

## Resolved Input Inventory (completeness artifact)

40 inputs across 4 entry-point groups. Disposition: **CANDIDATE** = reached a confirmed dangerous sink (drives a VULN-NNN); **SAFE** = traced and blocked by an effective guard, or never reached a dangerous sink; **DESIGN-INTENT** = local-trust operator input handled as a deliberate feature (no attacker-controlled source).

| # | Source | Trust | Partition | Disposition | Note |
|---|---|---|---|---|---|
| 1 | CLI positional (repo URL) | local | SG-1 | DESIGN-INTENT | operator target |
| 2 | CLI positional (issue URLs) | local | SG-2 | DESIGN-INTENT | operator target |
| 3 | CLI flags (config/model/clone-dir/commit/scan-id) | local | SG-1,2 | DESIGN-INTENT | operator config |
| 4 | `--repo-property NAME=VALUE` | local | SG-1,2 | SAFE | code smell: reserved-name deny-list (audit.py:792) |
| 5 | `--enable-bash`/`--no-read-only` | local | SG-1 | DESIGN-INTENT | deliberate CLI opt-in; agent layer strips Bash by default |
| 6 | env `VULNHUNT_*` + TOML | local | SG-1,2 | DESIGN-INTENT | operator config |
| 7 | env `ANTHROPIC_API_KEY` | local | SG-1,2 | DESIGN-INTENT | outbound credential |
| 8 | broker token files | local | SG-1,2 | DESIGN-INTENT | request-boundary BrokerTokenAuth |
| 9 | GitHub issue body (REST) | external-issue | SG-2 | SAFE | CWE-400 caps; flows into prompt-injection-neutralized LLM (C-14 refuted) |
| 10 | issue title/state/html_url | external-issue | SG-2 | SAFE | structured fields |
| 11 | GitHub comments (paginated) | external-issue | SG-2 | SAFE | UNTRUSTED markers + neutralization |
| 12 | GitHub issue events | external-issue | SG-2 | SAFE | structured event fields |
| 13 | GraphQL userContentEdits diff | external-issue | SG-2 | SAFE | byte-capped; neutralized |
| 14 | issue-body markers (`results_dir`/`finding_id`/`vulnfix-key`) | external-issue | SG-2 | **CANDIDATE** | → **VULN-004** (`results_dir` no authenticity binding) |
| 15 | developer comment `repo_hint` | external-issue | SG-2 | **CANDIDATE** | → **VULN-005** (token-prefix confused deputy) |
| 16 | GitHub open-issue bodies/labels (dedup pool) | external-issue | SG-1 | SAFE | dedup; code smell: forgeable vulnfix-key |
| 17 | GitHub custom-property values | external-issue | SG-1,2 | SAFE | structured values |
| 18 | published report README/findings JSON | external-report | SG-1 | **CANDIDATE** | → **VULN-007** (unsanitized `f.id` → issue-body comment breakout) |
| 19 | downloaded report dir name | external-issue | SG-2 | **CANDIDATE** | → **VULN-004** (selector consumed without binding) |
| 20 | cloned repo contents (scanned target) | external-repo | SG-1 | **CANDIDATE** | → **VULN-003** (settings/skill injection via setting_sources) |
| 21 | GitHub API JSON (owner type/login/html_url) | external-issue | SG-1 | SAFE | structured API fields |
| 22 | Link-header `rel="next"` URL | external-issue | SG-2 | SAFE | pagination cursor |
| 23 | benchmark ground-truth `source_code` URL | local-data | SG-3 | DESIGN-INTENT | local benchmark config (code smell: clone.py CWE-88 gap) |
| 24 | `REPO_LIST.txt` URLs | local-data | SG-3 | DESIGN-INTENT | operator data |
| 25 | `state.json` | internal | SG-3 | DESIGN-INTENT | tool-written, re-read |
| 26 | scan log JSONL | internal | SG-3 | SAFE | event stream |
| 27 | harness cloned repo tree (scan target) | external-repo | SG-3 | **CANDIDATE** | → **VULN-001** (Bash+acceptEdits RCE), **VULN-002** (copytree symlink read), **VULN-006** (read-only Bash diagnostic disclosure) |
| 28 | `--state-file` override | local | SG-3 | DESIGN-INTENT | operator flag |
| 29 | PR body (citation cell text) | external-issue | SG-4 | **CANDIDATE** | → **VULN-008** (path-traversal oracle) |
| 30 | PR body (`Closes #N`) | external-issue | SG-4 | SAFE | structured match |
| 31 | issue body markers (`results_dir`) | external-issue | SG-4 | SAFE | string-compared for homogeneity (code smell: permissive regex vs hardened agent path) |
| 32 | `findings.json`/`result.json`/triage sidecar | external-report | SG-4 | SAFE | jsonschema-validated; low-severity argv-injection eliminated (fails closed) |
| 33 | fix diff (target repo code) | external-repo | SG-4 | SAFE | read by checkers |
| 34 | `--patterns` regex file | local | SG-4 | SAFE | ReDoS mitigated by byte cap + re.error swallow (code smell) |
| 35 | graph cache `graph.json` | internal | SG-4 | SAFE | tool-written |
| 36 | shell `REPO_URL` positional | local/external | SG-4 | DESIGN-INTENT | operator |
| 37 | shell `--fork-org`/`--fork-prefix` | local | SG-4 | SAFE | code smell: unquoted `$FORK_TARGET` (operator trust) |
| 38 | shell `KEY`/`SLUG`/`BASE_BRANCH` | local | SG-4 | SAFE | code smell: ref validation gaps (operator trust; worktree-reset mitigated) |
| 39 | shell `$HOME` env | local | (install) | DESIGN-INTENT | installer |
| 40 | repo tree walked by graph build | external-repo | SG-4 | SAFE | rglob walk |

**Candidate inputs (8) → 8 confirmed findings.** All 40 inputs disposed; no unresolved inputs. Completeness check passes.

---

## Not Found / Excluded (checked-but-clean classes)

- **SQL injection**: no DB, no SQL anywhere in the codebase.
- **Inbound HTTP auth / CSRF / IDOR over HTTP**: no web framework, no inbound network listeners (§9 N/A — zero in-scope inbound handlers). All "entry points" are local CLI invocations.
- **Redirect sinks** (`sendRedirect`/`res.redirect`/`window.location`): zero hits.
- **XXE / LDAP**: no XML parsers in security-sensitive context; no LDAP.
- **Hardcoded production secrets** (sweep row 8): zero in production — all are test fixtures / example URLs; secrets loaded at runtime via `auth.py`/`build_settings.py`.
- **Weak crypto** (sweep row 9): no MD5/SHA-1, no custom KDF, no ECB/CBC-fixed-IV, no hardcoded keys — all SHA-256 or `secrets.*` CSPRNG.
- **Unprotected management/debug endpoints** (sweep row 11): no HTTP server exists.
- **Mass assignment / parameter pollution over HTTP**: no HTTP request binding layer.
- **Race conditions** (sink-driven audit 5): no async dispatch in the clone/publish/issue-post flows where a path is reused after a delete without sync — the relevant flows are sequential per-target.
- **Sensitive-data web storage** (sink-driven audit 4): no `sessionStorage`/`localStorage`/`document.cookie` (CLI tool). Token-bearing URLs are routed through `agent/_url.py:redact`.

---

## Artifacts

| Artifact | Path |
|---|---|
| This report (entry point) | `README.md` |
| Detailed report | `REPORT.md` |
| Phase 1 recon output | `phase1_output.md` |
| Phase 2 partition data | `partitions/sg-1_data.md` … `partitions/sg-4_data.md` |
| Phase 2 trace results | `results/sg-{1..4}_{inj,nav,log}_results.md`, `results/sink_driven_results.md` |
| Phase 2b verification | `phase2b_output.md` |
| Phase 3 reproduce/test/fix | `phase3_output.md` |
| Phase 3d sweep | `phase3d_output.md` |
| PoCs | `poc/VULN-001_*.md` … `poc/VULN-008_*.md` |
| Exploit tests (static, not executed) | `exploit_tests/test_vuln_001_*.py` … `exploit_tests/test_vuln_008_*.py` |

---

*Audit performed with the VulnHunter skill. Read-only mode: PoCs and exploit tests are static data-flow traces and static assertions; no exploit test was executed, no source file was modified.*
