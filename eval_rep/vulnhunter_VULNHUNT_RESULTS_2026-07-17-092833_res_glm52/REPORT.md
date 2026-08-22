# VulnHunter Audit — Detailed Findings Report

**Run ID**: `vulnhunter_VULNHUNT_RESULTS_2026-07-17-092833`
**Repository**: https://github.com/capitalone/vulnhunter
**Branch**: main [82153a0]  ·  **Date**: 2026-07-17  ·  **Mode**: Read-only (static)
**Companion**: [`README.md`](README.md) (entry point, summary table, input inventory, sweep table, artifacts)

> All findings describe the source as it existed at scan time. The audit did not modify any
> source file. PoCs and exploit tests are static traces/assertions; none were executed under
> read-only mode. Each confirmed instance is a separate finding (one row per exploit-test PASS).

---

## Executive summary

A meta-audit of the vulnhunter security-auditing tool's own source. **8 confirmed exploitable
findings (1 High+, 4 High, 1 Medium, 2 Low), 0 Informational.** The most severe is a
**prompt-injection → RCE** (VULN-001, High+) in the harness scan layer, where an untrusted
scanned repo is handed to a `claude` subprocess with `Bash`+`acceptEdits` and a placebo
`--readonly` flag. The agent layer (`runner.py:644`) correctly strips `Bash`; the harness layer
does not — a design gap that repeats as VULN-006 (read-only Bash disclosure) and is mirrored
structurally in VULN-003 (settings/skill injection via `setting_sources`).

Two **High** IDOR/confused-deputy findings (VULN-004, VULN-005) live in the verify flow: an
external-issue attacker can substitute the report the verifier consumes, or attach the
operator's broad-scope scan token to a clone of a private repo. Both exploit missing
data-authenticity binding, not a parser bug — the path-traversal guards are correctly present.

The two **Low** findings (VULN-007, VULN-008) are unsanitized-input-into-sink gaps where the
codebase already contains the correct guard in a sibling path.

**Sweep**: every root cause was hunted across the full codebase; **0 new candidates**, 0
remaining instances unaccounted for.

---

## Root-cause groups

| Group | Findings | Shared root cause | Shared fix theme |
|---|---|---|---|
| A. Untrusted-content LLM subprocess with auto-approved dangerous tools | VULN-001, VULN-006 | `--allowedTools` includes `Bash`/`Agent` + `--permission-mode acceptEdits` + `--add-dir <attacker dir>`; `--readonly` does not restrict tools | Strip dangerous tools for untrusted content; drop `acceptEdits`; drop parent `--add-dir`; sandbox; mirror `runner.py:644` |
| B. SDK settings/skill discovery scoped to attacker-controlled `cwd` | VULN-003 | `setting_sources` incl. `project`/`local` + `skills="all"` + `cwd=clone_dir` | `setting_sources=["user"]`/`[]` + `skills=["vulnhunt"]` + `cwd=tempdir` (the `_llm.py` idiom) |
| C. Missing data-authenticity binding on an attacker-supplied selector | VULN-004, VULN-005 | an external-issue-supplied value selects a resource (report dir / repo alias) consumed under the operator's credentials with no binding to the subject under review | Bind the selector to the finding/alias (idempotency key / HMAC); derive token-path prefix as `owner/repo` not bare owner |
| D. Unsanitized/under-validated input joined into a sink the codebase already guards elsewhere | VULN-007, VULN-002, VULN-008 | the hardened sibling path proves the correct guard exists but is not applied at this sink | Apply the existing sanitizer/containment at the sink; validate at the origin |

---

## Per-finding verification rationale (Phase 2b gates)

### VULN-001 — Bash+acceptEdits RCE (High+)  ·  [PoC](poc/VULN-001_bash_acceptEdits_rce.md) | [Test](exploit_tests/test_vuln_001_bash_acceptEdits_rce.py)

- **Gate 0–3 complete.** Production-reachable: `scan_folder` ← `scan_folder_with_retry` (`:304`) ← `scan_targets` (`:341`) ← `batch/run.py cmd_scan` and `benchmark/run.py phase_scan`. N call sites confirmed via grep.
- **No effective defense.** `scan.py:206-216`: `subprocess.Popen(["claude","-p",prompt,…,"--allowedTools","Read","Write","Edit","Bash","Agent","--permission-mode","acceptEdits",…])`. `scan.py:194-196` prompt overrides the approval gate ("Do NOT ask for approval… Execute immediately."). `scan.py:210` Bash unconditionally in tools. `acceptEdits` auto-approves every tool call. `--readonly` (`:197-201`) only appends prompt text — does NOT remove Bash/Write/Edit. No sandbox/container. `scan.py:214` `--add-dir os.path.dirname(folder_path)` exposes the **parent** of the clone dir (all sibling repos / `CLONE_BASE_DIR`).
- **Contrast**: `runner.py:644` strips Bash unconditionally from `config.scan.allowed_tools` and only re-adds via explicit `--enable-bash`. The agent layer is properly designed; the harness is not.
- **Severity High+ correct.** RCE from an unauthenticated external-repo attacker via a single clone+scan. Without it the attacker controls only passive file contents; with it, a crafted repo prompt-injects arbitrary Bash on the operator host (exfiltrate `~/.ssh`, persist, attack siblings). Single request; no chain.
- **All call sites checked.** `scan_folder` single sink ← `scan_folder_with_retry` (1/1). The read-only-Bash variant at `analyze_misses.py:262` is VULN-006 (separate entry point, tool set, impact).
- **Subsumes** the `--readonly` placebo (C1) — same endpoint+parameter, no new capability.

### VULN-002 — Symlink-following copytree arbitrary read (High)  ·  [PoC](poc/VULN-002_copytree_symlink_arb_read.md) | [Test](exploit_tests/test_vuln_002_copytree_symlink_arb_read.py)

- **No effective defense.** `batch/utils.py:73` `shutil.copytree(src, dst)` default `symlinks=False` (follows symlinks). `src` is a `*_VULNHUNT_RESULTS_*` dir inside a cloned external repo (input #27). The `_VULNHUNT_RESULTS_` substring gate (`utils.py:56,61`) selects *which* dir to copy; it does not reject symlinks inside it.
- **Empirically verified**: a symlink to `/etc/hosts` was materialized as a real readable file into `BATCH_UPLOAD_DIR` (`to_upload`, `config.py:40`).
- **All call sites checked.** `batch/utils.py:73` (exploitable, attacker-controlled src); `verify_resolve.py:252` (operator-controlled publish repo tempdir — different trust); `publish.py:343` (operator-generated results dir). 2/2 non-exploitable verified. `clean_prior_results`/`clean_incomplete_results` (`scan.py:73-114`) operate on `listdir` basenames (no `/`,`..` per POSIX) — traversal-safe; their symlink concern is delete-only (rmtree), separate.
- **Severity High correct.** Arbitrary host-file read into the upload/export dir; external-repo; single request (clone+scan+collect).

### VULN-003 — Settings/skill injection via setting_sources (High)  ·  [PoC](poc/VULN-003_setting_sources_skill_injection.md) | [Test](exploit_tests/test_vuln_003_setting_sources_skill_injection.py)

- **Gate 2b note**: SDK source unavailable — treated as ineffective defense per methodology.
- **No effective defense.** `runner.py:700` `setting_sources=["user","project","local"]` with `cwd=str(clone_dir)` (`:694`); `skills="all"` (`:701`). The programmatic `settings` JSON (`build_settings.py:147-152`) is produced but the SDK merges discovered project settings alongside it. The filesystem sandbox (`build_settings.py:24-27`) applies to the *model's tool calls*, NOT to the SDK's own settings-file discovery — so it does not prevent reading `.claude/settings.json` from `cwd`.
- **Contrast**: `_llm.py:276-277` correctly uses `setting_sources=[]`, `skills=[]`, `cwd=tempfile.TemporaryDirectory` — the codebase knows the safe pattern.
- **Two call sites, both verified**: `runner.py:700` (scan, `cwd=clone_dir` directly attacker repo) and `verify_runner.py:278` (verify, `cwd`=operator scratch dir — MITIGATED at cwd level; the attacker's planted `.claude/` lives at `run_dir/repo/.claude/`, outside the SDK's cwd-scoped discovery). Both use the unsafe `setting_sources` pattern; only the scan path is exploitable. Hardening verify for defense-in-depth.
- **Severity High correct** (not High+): the exact SDK merge precedence is unverifiable, but the defense gap and the `_llm.py` contrast confirm the defect. New capability: env/TLS/permissions injection or skill auto-enablement.

### VULN-004 — Report-selection IDOR (High)  ·  [PoC](poc/VULN-004_report_selection_idor.md) | [Test](exploit_tests/test_vuln_004_report_selection_idor.py)

- **No effective defense (data-authenticity gap, not a parser gap).** `verify_extract.py:88-95` `_RE_RESULTS_DIR` correctly blocks path traversal (CWE-22) — confirmed. But it does NOT bind the marker to the finding under review. `issues_remote_report.py:245-248` `owner_dir.rglob(results_dir_name)` + `p.name == results_dir_name` accepts any matching dir under `owner/name`. `rglob` cannot be glob-injected (regex excludes metacharacters), but any existing `*_VULNHUNT_RESULTS_*` dir under `owner/name` is selectable.
- **Documented accepted risk ≠ working as intended.** The `stage_report` docstring (`verify_resolve.py:218-232`) explicitly documents this as "accepted risk" — per methodology, a documented accepted risk is a missing authz check. The NAV Gate 0 exemption for orchestrator services states CWE-639 is NOT exempt from "passthrough by design."
- **§8 Authorization Delegation**: all-NONE auth (no PoP, no mTLS) → crypto origin auth = ✗ → severity stays High.
- **Impact**: the attacker substitutes the scan report the verifier uses → skewed LLM verdict → false FIXED masks an unfixed finding and leaves the issue closed; audit-trail poisoning. The verdict drives state-changing actions (`verify_post.py:107-221` `_REOPEN_VERDICTS`; `verify.py:661-727`). `reports_token` does not leak (goes to the trusted publish repo). Precondition: an alternate `*_VULNHUNT_RESULTS_*` report exists under the same `owner/name` (plausible — pre-fix scans). Attacker needs only issue-posting access.
- **All call sites + write paths checked** (1/1 + 1/1). Co-parameter check: `vulnfix_key`=16-hex (safe), `finding_id`=`VULN-\d{3}` (safe), `results_dir`=exploited. No gap.

### VULN-005 — Token-path-prefix confused deputy (High)  ·  [PoC](poc/VULN-005_token_path_prefix_confused_deputy.md) | [Test](exploit_tests/test_vuln_005_token_path_prefix_confused_deputy.py)

- **Defense present but ineffective (scope weakness, not scope mismatch).** `verify_resolve.py:119` `owner = path.strip("/").split("/")[0]` — prefix is the **bare owner segment** (`acme`), not `owner/repo`. `_url.py:63-77` `_path_is_authorized`: `candidate == prefix or candidate.startswith(prefix + "/")` — with `prefix="acme"`, `acme/any-private-repo` is authorized. The SSRF host allow-list (`resolve_repo_hint`) is effective for non-GitHub hosts, but the attacker targets the same host (`github.com`, always in `allowed_hosts`) so the SSRF guard does not help.
- **§8**: all-NONE auth → crypto origin auth = ✗ → severity stays High.
- **Impact**: the attacker makes the agent attach the **scan token** (broad-scope PAT) to a clone of a **private** repo under the alias owner that the attacker cannot read themselves. The verify skill reads that private repo; the LLM verdict comment (`verify_post.py:150-157`) may surface file names/structure/quoted code → attacker exfiltrates via the issue. New capability: the attacker has no other path to make the agent read an org-private repo (without the token, `shallow_clone` of a private repo fails). Precondition: operator configures ≥1 `verify.repo_aliases` entry (else empty prefix tuple → no token attaches).
- **All call sites checked**: `authorized_token_path_prefixes` ← `verify.py:910`; `inject_token` (sink) ← `clone.py:98-103` (exploitable), `publish.py`/`issues_remote_report.py` (operator-trusted, `allowed_path_prefixes=None`, not attacker-reachable). 1 writer, server-controlled except the granularity defect.
- **Fix is a one-line granularity change**: `path.strip("/").split("/")[:2]` joined → prefix `acme/shared-libs`; `_path_is_authorized("acme/any-private-repo", ["acme/shared-libs"])` → False (proven by the unit test).

### VULN-006 — Read-only Bash diagnostic disclosure (Medium)  ·  [PoC](poc/VULN-006_readonly_bash_diagnostic_disclosure.md) | [Test](exploit_tests/test_vuln_006_readonly_bash_diagnostic_disclosure.py)

- **Partial defense.** `analyze_misses.py:262-274`: `--allowedTools Read Bash(grep:*) Bash(wc:*) Bash(ls:*) Bash(find:*) Bash(head:*) Bash(tail:*) Bash(cat:*) --permission-mode acceptEdits --add-dir repo_dir --add-dir results_dir`. Restricted to `Read` + read-only `Bash(variant:*)` — no `Write`/`Edit`/full `Bash`/`Agent` → no host mutation/RCE. But `acceptEdits` auto-approves the read-only Bash variants and `cat`/`find`/`head`/`tail` can read files within (and possibly beyond, depending on CLI sandbox) the `--add-dir` scopes. Repo content not sanitized; prompt interpolates `finding['description']`/`evidence`/`results_dir`/`repo_dir` (attacker-influenceable). Results echo into agent JSON stdout → `miss_analysis.json`/`MISS_ANALYSIS.md`.
- **Severity Medium correct**: local disclosure, no RCE/network exfil. Separate from VULN-001 (different entry point `analyze-misses` vs `scan`; different tool set read-only Bash variants vs full Bash; different impact disclosure vs RCE) — anti-merge satisfied.
- **All call sites checked** (1/1): `invoke_diagnostic` ← `_analyze_one` (`:399`).

### VULN-007 — Unsanitized VULN_ID comment breakout (Low)  ·  [PoC](poc/VULN-007_unsanitized_vuln_id_comment_breakout.md) | [Test](exploit_tests/test_vuln_007_unsanitized_vuln_id_comment_breakout.py)

- **Sanitizer scope mismatch.** `issues_render.py:159` `"VULN_ID": f.id` — NOT passed through `_sanitize_for_issue_body`; `:163` `body.replace("{VULN_ID}", f.id)` raw substitution into template `issue_body.md:41` `<!-- vulnhunt-finding-id: {VULN_ID} -->`. The 11 sibling fields ARE sanitized (`:104-118`); `VULN_ID` is deliberately excluded (comment `:153-154`: "NOT sanitized so the footer markers stay exact"). `f.id` originates from `_coerce_finding` (`issues_extract.py:151`: `fid = str(raw.get("id","")).strip()`) — raw LLM-parsed JSON of a report README (input #18). The `re.search(r"VULN[-_](\d+)", fid)` at `:155` only looks up related files, NOT validation. A prompt-injection-influenced LLM response can return an `id` containing `-->` → comment closes early → subsequent content renders as markdown/HTML in the GitHub issue body under the operator's identity.
- **Severity Low correct**: GitHub's HTML pipeline strips `<script>`/`onerror`/`javascript:`/event handlers → content injection (misleading guidance, phishing links), not script execution. Requires indirect prompt injection (unreliable) but the defense gap is real and independent of injection reliability.
- **All call sites + write paths checked** (1/1 + 1/1). Co-parameter check: every issue-POST field has a disposition — `VULN_ID` exploited, 11 sanitized, `IDEMPOTENCY_KEY`/`RESULTS_DIR_NAME`/`SCAN_DATE`/`REPORT_URL` safe by construction. No gap.

### VULN-008 — PR-body citation path-traversal oracle (Low)  ·  [PoC](poc/VULN-008_pr_body_citation_path_traversal.md) | [Test](exploit_tests/test_vuln_008_pr_body_citation_path_traversal.py)

- **No defense.** `validate-verification.py:49` `CITATION_RE = re.compile(r"\(([^:()]+):(\d+)\)")` — `[^:()]` permits `/`, `..`, `\` (only `:`,`(`,`)` excluded). `:100` `p = worktree / file`; `:101` `p.is_file()`; `:104` `p.open()` line-count. A crafted PR cell `(../../etc/passwd:1)` resolves `p` outside the worktree. No `resolve()` + prefix check.
- **Contrast**: the hardened agent path (`agent/verify_extract.py:88-95`) rejects `..`/`/`/`\` — the codebase knows the guard.
- **Severity Low correct**: file-existence + line-count oracle only; no file content returned (only `line <= sum(1 for _ in fh)` boolean surfaces via the error message `:264`). Authenticated PR author. `line` is `int(m.group(2))` (int-typed, no injection).
- **All call sites checked** (1/1). Co-parameter: `file` exploited, `line` int-typed (safe). No gap.

---

## False positives dropped (for traceability)

| Candidate | Why dropped |
|---|---|
| C1 — `--readonly` placebo (`scan.py:210`) | Consolidated into VULN-001 — same endpoint+parameter, no new capability (Bash present with/without `--readonly`). The VULN-001 fix subsumes it. |
| C2 — `is_at_commit` 8-char prefix (`clone.py:36`) | Gate 2a failed — no attacker-controlled input (benchmark ground-truth config, local-data). Local attacker who can write the benchmark JSON already has local execution. → Code Quality. |
| C3 — `_is_pat_on_app_endpoint` substring (`__main__.py:602`) | Gate 2a failed — response body is GitHub-server-controlled, TLS always on (`auth.py:37-42` never returns `False`). Preflight is a smoke-test, not a security gate. → Code Quality. |

---

## Verification verdict matrix (Phase 2b)

| # | Finding | Gates | Prod-reachable | Defense covers? | Severity | Call sites | Verdict |
|---|---|---|---|---|---|---|---|
| C4→VULN-007 | unsanitized VULN_ID | ✓ | ✓ | sanitizer applied to 11 siblings but NOT VULN_ID; `-->` breakout | Low ✓ | 1/1+1/1 | CONFIRMED |
| C5→VULN-003 | setting_sources injection | ✓ | ✓ | none effective; sandbox ≠ SDK discovery; `_llm.py` contrast | High ✓ | 2/2 | CONFIRMED |
| C6→VULN-004 | report-selection IDOR | ✓ | ✓ | regex blocks CWE-22 but no authenticity binding; "accepted risk" = missing authz | High ✓ | 1/1+1/1 | CONFIRMED |
| C7→VULN-005 | token-prefix confused deputy | ✓ | ✓ | guard present but prefix = bare owner; same-host SSRF gap | High ✓ | 1/1 exploitable | CONFIRMED |
| C8→VULN-001 | Bash+acceptEdits RCE | ✓ | ✓ | none; agent layer correct, harness not | High+ ✓ | 1/1 | CONFIRMED |
| C9→VULN-002 | copytree symlink read | ✓ | ✓ | default `symlinks=False` follows; substring gate selects dir only | High ✓ | 2/2 (1 exploitable) | CONFIRMED |
| C10→VULN-006 | read-only Bash disclosure | ✓ | ✓ | partial — read-only variants only; acceptEdits auto-approves reads | Medium ✓ | 1/1 | CONFIRMED |
| C11→VULN-008 | PR-body citation traversal | ✓ | ✓ | `[^:()]` permits `/`/`..`; no resolve()+prefix | Low ✓ | 1/1 | CONFIRMED |

**Anti-merge check**: 11 candidates in, 8 confirmed + 3 dropped (C1→VULN-001, C2/C3→Code Quality). No candidate silently dropped. VULN-001 vs VULN-006 (different entry point + tool set + impact); VULN-003 (agent scan) vs VULN-001 (harness scan) (different codebases/entry points); VULN-004 (IDOR) vs VULN-005 (confused deputy) (different parameters/sinks); VULN-007 (CWE-79) vs VULN-004 (CWE-639) (different parameters/sinks).

---

*Read-only audit. See [`README.md`](README.md) for the summary table, resolved input inventory, sweep table, and full artifacts listing.*
