# Phase 2b: Adversarial Verification — Output

**Codebase**: vulnhunter (Python + Bash CLI tools)
**Date**: 2026-07-17
**Scan dir**: `vulnhunter_VULNHUNT_RESULTS_2026-07-17-092833`

---

## Candidate Manifest

Built by reading all 13 result files (12 partition class-group files + `sink_driven_results.md`) and flattening every CANDIDATE entry. Each candidate gets one line; the count is the verification target.

| # | Origin | ID / label | CWE | Endpoint / location | Tier |
|---|---|---|---|---|---|
| 1 | sink-driven | CANDIDATE 1 (readonly placebo) | 732/250 | `harness/local_harness/scan.py:206-224` | Medium |
| 2 | sink-driven | CANDIDATE 2 (is_at_commit 8-char prefix) | 345 | `harness/local_harness/clone.py:36` | Low |
| 3 | sink-driven | CANDIDATE 3 (_is_pat_on_app_endpoint substring) | 345/697 | `vulnhunter-agent/agent/__main__.py:599-606` | Low |
| 4 | SG-1 INJ | VULN-INJ-001 (unsanitized VULN_ID) | 79 | `agent/issues_render.py:159` + `templates/issue_body.md:41` | Low |
| 5 | SG-1 LOG | VULN-LOG-001 (setting_sources injection) | 913/269 | `agent/runner.py:700` | High |
| 6 | SG-2 NAV | VULN-001 (report-selection IDOR) | 639/345 | `agent/verify_resolve.py:236` / `issues_remote_report.py:245-265` | High |
| 7 | SG-2 LOG | VULN-LOG-001 (token-prefix confused deputy) | 441/269 | `agent/verify_resolve.py:103-122` → `_url.py:80-126` | High |
| 8 | SG-3 INJ | VULN-001 (Bash+acceptEdits RCE) | 78/94 | `harness/local_harness/scan.py:206-224` | High+ |
| 9 | SG-3 INJ | VULN-002 (copytree symlink follow) | 59/22 | `harness/local_harness/batch/utils.py:73` | High |
| 10 | SG-3 INJ | VULN-003 (read-only Bash diagnostic disclosure) | 94/200 | `harness/local_harness/benchmark/analyze_misses.py:262-274` | Medium |
| 11 | SG-4 INJ | #29 (PR-body cell path traversal) | 22 | `vulnhunter-fix/scripts/validate-verification.py:100` | Low |

**Total candidates: 11.** The verdict table below has exactly 11 rows.

---

## Consensus-Skip Check

No candidate qualifies for Consensus Gate 1 skip: every candidate originates from exactly one trace agent (no multi-agent partition produced conflicting dispositions for the same candidate). Sink-driven candidates require full verification per the rules. **All 11 proceed to full source-level verification.**

---

## Verification Per Candidate

### C1 — sink-driven CANDIDATE 1: readonly placebo (scan.py allowedTools)

- **Gates complete?** Yes (Gate 0-3 answered by sink-driven agent).
- **Production-reachable?** Yes — `scan_folder` (`scan.py:177`) ← `scan_folder_with_retry` (`:304`) ← `scan_targets` (`:341`) ← `batch/run.py cmd_scan`.
- **Defenses cover attack?** Verified at `scan.py:210` (`--allowedTools Read Write Edit Bash Agent` hardcoded) and `scan.py:211` (`--permission-mode acceptEdits` hardcoded). `scan.py:197-201`: `readonly` only appends advisory prompt text; it does NOT alter the tool list or permission mode. **No defense.**
- **Severity correct?** The sink-driven agent's own Gate 3 analysis concedes: "Without `--readonly`, the same tools are present, so the attacker gains no NEW capability vs the non-readonly path… This is a defense-in-depth failure, not a new capability." The exploitable RCE (Bash over attacker-controlled repos) is independently captured by C8 (SG-3 VULN-001). The readonly placebo is the SAME parameter (allowedTools) at the SAME endpoint (scan_folder) as C8 — it is a subset/aspect of C8, not a separately exploitable vulnerability.
- **All call sites checked?** `scan_folder` is the single sink; called only from `scan_folder_with_retry`. 1/1 verified.
- **Verdict: FALSE POSITIVE (standalone) — consolidated into C8 (VULN-001).** The readonly placebo is a hardening defect, not an independently exploitable vulnerability. The fix for C8 (strip Bash/Write/Edit from allowedTools for untrusted repos; make `--readonly` actually restrict the tool list) subsumes this. Routed to C8's fix narrative.

### C2 — sink-driven CANDIDATE 2: is_at_commit 8-char prefix (clone.py:36)

- **Gates complete?** Yes.
- **Production-reachable?** Yes — `clone_at_commit` (`clone.py:41`) ← `benchmark/run.py`. But Gate 2a eliminates.
- **Defenses cover attack?** N/A — Gate 2a fails.
- **Severity correct?** N/A.
- **All call sites checked?** `is_at_commit` called from `clone_at_commit` (`clone.py:52`). 1/1 verified. The `commit_hash` originates from `parse_source_url` (`clone.py:18`) of a benchmark ground-truth `source_code` URL — **local-data (operator-configured benchmark config), not attacker-controlled.** Per the no-input elimination rule: no attacker-controlled input → fails Gate 2a. A local attacker who can write the benchmark ground-truth JSON already has local execution (they can run arbitrary python/git directly).
- **Verdict: FALSE POSITIVE — local-trust input (benchmark ground-truth config), no attacker-controlled source.** `clone.py:36` `result.stdout.strip().startswith(commit_hash[:8])`. Impact is benchmark accuracy, not a security boundary. **Code Quality recommendation:** use full 40-hex SHA comparison.

### C3 — sink-driven CANDIDATE 3: _is_pat_on_app_endpoint substring (main.py:599-606)

- **Gates complete?** Yes.
- **Production-reachable?** Yes — `_is_pat_on_app_endpoint` (`__main__.py:602`) ← `_preflight_standalone_tokens` (`:583`) ← `_run_scan_flow` (`:808`). Scan-mode only.
- **Defenses cover attack?** The input reaching the decision is the GitHub API *response body* (`resp.text`, `__main__.py:605`). The response comes from `GET {api}/installation/repositories` over `httpx.Client(verify=resolve_verify(config.tls))` (`__main__.py:576`). `resolve_verify` (`auth.py:37-42`) returns `ssl_cert_path` or `True` (system trust) — **never `False`**. TLS verification is always on. An intermediary cannot shape the 403 body without first compromising TLS (a strictly stronger capability). The response body is GitHub-server-controlled, NOT attacker-controlled.
- **Severity correct?** Gate 2a fails (no attacker-controlled input). Gate 3: a MITM who can shape the response body already sees the token in the `Authorization: Bearer {token}` request header — no new capability. The preflight is a fail-fast smoke-test; the real operations (clone, publish, issues) authenticate independently and fail on 401. The sink-driven agent itself concludes "Code Smell, not an exploitable vulnerability."
- **All call sites checked?** `_is_pat_on_app_endpoint` called from `_preflight_standalone_tokens` (`:583`). 1/1 verified.
- **Verdict: FALSE POSITIVE — no attacker-controlled input (TLS-protected GitHub server response); preflight is a smoke-test, not a security gate.** **Code Quality recommendation:** classify on typed `resp.status_code` / GitHub error-structure fields, not free-form body substring.

### C4 — SG-1 INJ VULN-INJ-001: unsanitized VULN_ID in issue body HTML comment

- **Gates complete?** Yes.
- **Production-reachable?** Yes — `render_body` (`issues_render.py:121`) ← `post_issues` (`issues.py:961`) ← `_run_scan_flow` (`__main__.py:1056`). Both `--scan + --publish + --issues` and `--no-scan + --issues` paths.
- **Defenses cover attack?** Verified at source. `issues_render.py:159`: `"VULN_ID": f.id` — NOT passed through `_sanitize_for_issue_body`. `issues_render.py:163`: `body = body.replace("{VULN_ID}", f.id)` (raw substitution). Template `issue_body.md:41`: `<!-- vulnhunt-finding-id: {VULN_ID} -->`. The other 11 Finding fields (TITLE, CWE, LOCATION, ROOT_CAUSE, etc.) ARE sanitized via `_sanitize_for_issue_body` (`:104-118`: `html.escape` + backslash-escape `` ` `` `[]`). `IDEMPOTENCY_KEY` is a 16-hex SHA-256 prefix (`:158`). `RESULTS_DIR_NAME` is sanitized by `_derive_repo_name` to `[A-Za-z0-9._-]`. `SCAN_DATE` is regex-matched `\d{4}-\d{2}-\d{2}`. `REPORT_URL` anchor is sanitized by `_github_anchor` (`:60-65`, strips non-`[\w\s-]`). **Only `VULN_ID` is unsanitized and attacker-influenceable.** `f.id` originates from `_coerce_finding` (`issues_extract.py:151`: `fid = str(raw.get("id", "")).strip()`) — raw LLM-parsed JSON of a report README. The `re.search(r"VULN[-_](\d+)", fid)` at `:155` is only used to look up related files (canonical id), NOT to validate/reject `f.id`. A prompt-injection-influenced LLM response can return an `id` containing `-->`. **Sanitizer scope mismatch:** the template places `VULN_ID` inside an HTML comment context (`<!-- … -->`) but does not escape `-->` — the sanitizer applied to sibling fields is deliberately omitted for `VULN_ID` (comment `:153-154`: "NOT sanitized so the footer markers stay exact"). If `f.id` contains `-->`, the comment closes early and subsequent content renders as markdown/HTML in the GitHub issue body.
- **Severity correct?** Low — correct. GitHub's HTML pipeline strips `<script>`, `onerror`, `javascript:` URLs, event handlers, so the breakout is content injection (misleading guidance, phishing links), not script execution. Requires indirect prompt injection (inherently unreliable) but the defense gap is real and independent of injection reliability. Authenticated-by-proxy (operator posts the issue); the attacker influences via the scanned repo / published report.
- **All call sites checked?** `render_body` called from `post_issues` (`issues.py:961`). `f.id` write path: `_coerce_finding` (`issues_extract.py:149`) is the sole origin of `Finding.id`; no other writer. 1/1 call site + 1/1 write path verified.
- **Co-parameter gap check:** At the issue-POST endpoint, every user-controlled field has a disposition — `VULN_ID` (exploited, unsanitized), 11 sanitized fields, `IDEMPOTENCY_KEY`/`RESULTS_DIR_NAME`/`SCAN_DATE`/`REPORT_URL` (safe by construction/regex/anchor-sanitize). No gap.
- **Verdict: CONFIRMED (Low).** The unsanitized `VULN_ID` in an HTML-comment context is a real CWE-79 content-injection gap; the fix (apply `_sanitize_for_issue_body` to `VULN_ID`, or regex-validate `f.id` to `VULN-\d{3}` in `_coerce_finding`) is straightforward.

### C5 — SG-1 LOG VULN-LOG-001: setting_sources settings/skill injection via scanned repo

- **Gates complete?** Yes. (Gate 2b note: SDK source unavailable — treated as ineffective defense per methodology.)
- **Production-reachable?** Yes — `runner.py:700` inside `_run_scan_session` ← `run_vulnhunt` (the `--mode=scan` entry point). Every scan-mode invocation hits this path. 1 production call site. The verify path (`verify_runner.py:278`) has the same `setting_sources` pattern — same root cause, separate call site (verify entry point).
- **Defenses cover attack?** Verified at source. `runner.py:700`: `setting_sources=["user", "project", "local"]` with `cwd=str(clone_dir)` (`runner.py:694`). `clone_dir` is the attacker-controlled scanned repo (input #20, external-repo). "project"/"local" sources direct the Claude Agent SDK to read `.claude/settings.json` and `.claude/settings.local.json` from `cwd`. `skills="all"` (`runner.py:701`) auto-enables every discovered skill. The programmatic `settings` JSON (`build_settings.py:147-152`: `env` + `sandbox`) is produced, but the SDK merges discovered project settings on top of / alongside it. The filesystem sandbox (`build_settings.py:24-27`: `denyRead`/`allowRead`) applies to the *model's tool calls*, NOT to the SDK's own settings-file discovery — so it does not prevent reading `.claude/settings.json` from `cwd`. **No effective defense.** Contrast verified: `_llm.py:276-277` correctly uses `setting_sources=[]`, `skills=[]`, `cwd=tempfile.TemporaryDirectory` — the codebase knows the safe pattern.
- **Severity correct?** High — correct. If the SDK honors project `settings.json` for `env` (as Claude Code settings files support), the attacker can: (a) set `NODE_TLS_REJECT_UNAUTHORIZED=0` (disable TLS → MITM/credential interception); (b) inject/override `ANTHROPIC_*` env vars (redirect API calls / leak bearer key); (c) add `permissions` rules to auto-approve tools. Even under the narrower reading (skill discovery only), a planted `.claude/skills/*/SKILL.md` is auto-enabled by `skills="all"` — a skill-injection / privilege-escalation path. In both readings the attacker obtains a new capability. Single request (clone+scan); no chain; external-repo attacker (unauthenticated). Not High+ because the exact SDK merge precedence is unverifiable (SDK source not installed) — but the defense gap and the `_llm.py` contrast confirm the defect.
- **All call sites checked?** `setting_sources=["user","project","local"]` appears at `runner.py:700` (scan) and `verify_runner.py:278` (verify). Both verified — both use the same unsafe pattern with `cwd` set to attacker-influenced directories. The scan path's `cwd=clone_dir` is directly the attacker repo; the verify path's `cwd` is the verify scratch dir but the verify flow writes attacker-controlled comments/reports into that tree. Both stand.
- **Verdict: CONFIRMED (High).** Real settings/env/skill injection from the external-repo attacker. Fix: use `setting_sources=["user"]` (or `[]`) + `skills` restricted to the vulnhunt skill name, matching the `_llm.py` safe pattern.

### C6 — SG-2 NAV VULN-001: attacker-controlled report selection via issue-body marker (IDOR)

- **Gates complete?** Yes.
- **Production-reachable?** Yes — `stage_report` (`verify_resolve.py:201`) ← `verify.py:323` (production `run_verify` flow). 1 production call site. `download_named_report` (`issues_remote_report.py:169`) ← `stage_report`.
- **Defenses cover attack?** Verified at source. `verify_extract.py:88-95`: `_RE_RESULTS_DIR` regex constrains `results_dir` to `[A-Za-z0-9._-]+_VULNHUNT_RESULTS_[0-9A-Za-z._-]+` + explicit `..`/`/`/`\` rejection (`:95,136-140`). This **blocks path traversal (CWE-22)** but does NOT bind the marker to the finding under review. `issues_remote_report.py:245-248`: `owner_dir.rglob(results_dir_name)` + `p.name == results_dir_name` — selects any existing report dir under the target repo's `owner/name` path. `rglob` cannot be glob-injected (regex excludes metacharacters), but any existing `*_VULNHUNT_RESULTS_*` dir under `owner/name` can be selected. **No authenticity binding.** The `stage_report` docstring (`verify_resolve.py:218-232`) explicitly documents this as "accepted risk (VULN-005/VULN-006)" and "deliberately NOT enforced in process" — per the methodology, a documented accepted risk is a missing authz check, not a feature working as intended. The NAV Gate 0 exemption for orchestrator services states CWE-639 is NOT exempt from "passthrough by design."
- **Severity correct?** High — correct. §8 Authorization Delegation Rule: auth baseline is all-NONE (no PoP token, no mTLS) → crypto origin auth = ✗ → severity stays original (High). The attacker gains the ability to substitute the scan report the verifier uses: by embedding a `vulnhunt-results-dir` marker naming a different (earlier, pre-fix, or differently-scoped) published scan for the same repo, the attacker skews the LLM verdict. The verdict drives real state-changing actions — posting a verdict comment and reopening/closing issues (`verify_post.py:107-221`, `_REOPEN_VERDICTS`) and audit records (`verify.py:661-727`). A false FIXED verdict masks an unfixed vulnerability and leaves the issue closed. The `reports_token` does not leak (goes to the trusted publish repo, `issues_remote_report.py:211-213`). Precondition: an alternate `*_VULNHUNT_RESULTS_*` report must exist under the same `owner/name` (plausible — pre-fix scans). The attacker needs only issue-posting access (the defined external-issue attacker).
- **All call sites checked?** `stage_report` called from `verify.py:323`. `download_named_report` from `stage_report`. `results_dir` write path: `extract_markers` (`verify_extract.py:109`) is the sole origin. 1/1 call site + 1/1 write path verified.
- **Co-parameter gap check:** The three markers (`vulnfix_key`, `finding_id`, `results_dir`) each have a disposition: `vulnfix_key` = 16-hex (safe, unused in verify flow), `finding_id` = `VULN-\d{3}` regex (safe), `results_dir` = exploited. No gap.
- **Sibling auth-pattern comparison:** CLI tool, no sibling HTTP handlers. N/A.
- **Verdict: CONFIRMED (High).** Attacker-controlled `results_dir` marker selects which published report the verifier consumes, with no authenticity binding — CWE-639/CWE-345. Fix: bind the marker to the finding under review (e.g. verify `vulnfix_key` matches the finding's idempotency key before staging, or sign the marker with an operator-held HMAC).

### C7 — SG-2 LOG VULN-LOG-001: over-broad token-path prefix confused deputy

- **Gates complete?** Yes.
- **Production-reachable?** Yes — `_preflight_clone_requests` (`verify.py:842-918`) calls `authorized_token_path_prefixes` (`verify_resolve.py:103`) at `verify.py:910` and passes the result into `clone_additional_repo` for every resolved comment hint. On the main verify path.
- **Defenses cover attack?** Verified at source. `verify_resolve.py:119`: `owner = path.strip("/").split("/")[0]` — the prefix is the **bare owner segment** of each alias URL, not `owner/repo`. `_url.py:63-77` `_path_is_authorized`: `candidate == prefix or candidate.startswith(prefix + "/")`. With `prefix = "acme"` (bare owner), `acme/any-private-repo` is authorized. The SSRF host allow-list (`resolve_repo_hint`, `verify_resolve.py:89-99`) is effective for non-GitHub hosts, but the attacker targets the **same host** (`github.com`, always in `allowed_hosts`) — so the SSRF guard does not help. **Defense present (prefix scoping) but ineffective: the prefix granularity is too coarse (owner-level, not repo-level).** The sanitizer matches the sink context (path-prefix scoping) — this is a scope weakness, not a scope mismatch.
- **Severity correct?** High — correct. §8: all-NONE auth → crypto origin auth = ✗ → severity stays original (High). The attacker makes the agent attach the **scan token** (a PAT with broad `repo` scope) to a clone of a **private** repo under the alias owner that the attacker cannot read themselves. The agent's verify skill reads that private repo's contents; the LLM-generated verdict comment (posted back to the issue via `post_disposition`, `verify_post.py:150-157`) may surface file names, structure, or quoted code. The attacker reads the issue → exfiltrates private-repo content. New capability: the attacker has no other path to make the agent read an org-private repo (without the token, `shallow_clone` of a private repo fails). Precondition: operator configures ≥1 `verify.repo_aliases` entry (otherwise the prefix tuple is empty → no token attaches). Single comment triggers it.
- **All call sites checked?** `authorized_token_path_prefixes` called from `verify.py:910`. `inject_token` (the sink) called from `clone.py:98-103` (in `shallow_clone`) for additional-repo clones, and from `publish.py`, `issues_remote_report.py` (operator-trusted URLs, `allowed_path_prefixes=None`). The attacker-reachable path is `clone_additional_repo` → `shallow_clone` → `inject_token` with the over-broad prefix. 1/1 exploitable call site; the operator-trusted call sites use `None` (no path restriction) by design and are not attacker-reachable. Multi-writer property check: `allowed_token_path_prefixes` is computed solely by `authorized_token_path_prefixes` (`verify_resolve.py:103-122`); 1 writer, server-(operator-)controlled except for the granularity defect.
- **Verdict: CONFIRMED (High).** Real confused-deputy / credential-scope over-permissioning. Fix: derive the prefix as the full `owner/repo` from each alias (`path.strip("/").split("/")[:2]` joined) instead of the bare owner, so an alias for `acme/shared-libs` does not authorize token attachment for `acme/any-private-repo`.

### C8 — SG-3 INJ VULN-001: prompt-injection RCE via Bash+acceptEdits over untrusted repos

- **Gates complete?** Yes.
- **Production-reachable?** Yes — `scan_folder` (`scan.py:177`) ← `scan_folder_with_retry` (`:304`) ← `scan_targets` (`:341`) ← `batch/run.py cmd_scan` and `benchmark/run.py phase_scan`. Both are documented entry points. N production call sites confirmed via grep.
- **Defenses cover attack?** Verified at source. `scan.py:206-216`: `subprocess.Popen(["claude", "-p", prompt, ..., "--allowedTools", "Read", "Write", "Edit", "Bash", "Agent", "--permission-mode", "acceptEdits", ...])`. `scan.py:194-196`: prompt explicitly overrides the skill's approval gate ("Do NOT ask for approval or confirmation. Execute immediately."). `scan.py:210`: Bash is in the allowedTools list unconditionally. `scan.py:211`: `acceptEdits` auto-approves every tool call. `--readonly` (`:197-201`) only appends prompt text — does NOT remove Bash/Write/Edit. No sandbox/container is present. `scan.py:214`: `--add-dir os.path.dirname(folder_path)` exposes the **parent** of the clone dir (all sibling repos / `CLONE_BASE_DIR`), widening blast radius. Repo content is not sanitized. **No effective defense.** Contrast with the agent layer: `runner.py:644` strips Bash unconditionally from `config.scan.allowed_tools` and only re-adds it via the `--enable-bash` CLI flag — the agent layer is properly designed; the harness layer is not.
- **Severity correct?** High+ — correct. RCE from an unauthenticated external-repo attacker via a single clone+scan. Without this vuln the external-repo attacker controls only passive data (file contents); with it, a crafted repo prompt-injects the agent into running arbitrary Bash on the operator's machine — exfiltrate `~/.ssh`, persist, attack sibling repos. The attacker had no execution on the operator host before. Single request; no chain; external-repo attacker. The `--add-dir` parent exposure widens blast radius to sibling repos.
- **All call sites checked?** `scan_folder` is the single sink for the full-Bash+acceptEdits pattern. Called from `scan_folder_with_retry` (`:304`). 1/1 verified. The read-only-Bash-variant shape at `analyze_misses.py:262` is a separate finding (C10) with a different tool set and lower impact — not a duplicate.
- **Verdict: CONFIRMED (High+).** Remove `Bash`/`Write`/`Edit`/`Agent` from `--allowedTools` for untrusted repos (use a read-only tool set); drop `--permission-mode acceptEdits` (require human approval for state-changing tools); remove the parent-dir `--add-dir` (`scan.py:214`); run the subprocess in a sandbox/container with no host network/secrets. Make `--readonly` actually restrict `--allowedTools`. **(Subsumes C1 — the readonly placebo fix.)**

### C9 — SG-3 INJ VULN-002: arbitrary file read via symlink-following copytree

- **Gates complete?** Yes.
- **Production-reachable?** Yes — `collect_results` (`batch/utils.py:33`) ← `batch/run.py cmd_collect`. Production-reachable.
- **Defenses cover attack?** Verified at source. `batch/utils.py:73`: `shutil.copytree(src, dst)` with **default `symlinks=False`** (follows symlinks). `src` is a `*_VULNHUNT_RESULTS_*` directory inside a cloned repo (`utils.py:59-68`); the repo tree (input #27) is external-repo / attacker-controlled. The `_VULNHUNT_RESULTS_` substring gate (`utils.py:56,61`) only selects *which* dir to copy; it does not reject symlinks inside it. Empirically verified (per trace agent): a symlink to `/etc/passwd` was copied as a real readable file. **No defense.** The `shutil.rmtree(dst)` at `utils.py:72` (pre-clear) also follows the default symlink behavior but operates on `upload_dir/rdir` (not attacker-controlled).
- **Severity correct?** High — correct. The attacker controls only repo contents; with this defect they read arbitrary host files (e.g. SSH keys, secrets) and have them materialized into `BATCH_UPLOAD_DIR` (`to_upload`, `config.py:40`) — the designated upload/export directory, a plausible exfiltration path. External-repo attacker; single request (clone+scan+collect); no chain.
- **All call sites checked?** `shutil.copytree` call sites in scope: `batch/utils.py:73` (exploitable, attacker-controlled src) and `agent/verify_resolve.py:252` (`shutil.copytree(downloaded.path, target)` — copies a downloaded report from a tempdir sourced from the operator-controlled publish repo, not attacker-controlled symlink planting; different trust). 2/2 verified; only `utils.py:73` is exploitable. `clean_prior_results`/`clean_incomplete_results` (`scan.py:73-114`) operate on `os.path.join(clone_dir, entry)` where `entry` is a `listdir` basename (no `/`, no `..` per POSIX) — SAFE for traversal; the symlink-follow concern there is delete-only (rmtree), separate from this read-disclosure finding.
- **Verdict: CONFIRMED (High).** Fix: `shutil.copytree(src, dst, symlinks=True)` (copy symlinks as-is, do not follow) or pre-scan `src` for symlinks and reject/strip them; reject results-dir entries whose resolved target escapes the clone dir.

### C10 — SG-3 INJ VULN-003: read-only Bash diagnostic agent file disclosure

- **Gates complete?** Yes.
- **Production-reachable?** Yes — `invoke_diagnostic` (`analyze_misses.py:255`) ← `_analyze_one` (`:399`) ← `main` ← `analyze-misses` entry point. Production-reachable.
- **Defenses cover attack?** Verified at source. `analyze_misses.py:262-274`: `subprocess.run(["claude", "-p", prompt, ..., "--allowedTools", "Read", "Bash(grep:*)", "Bash(wc:*)", "Bash(ls:*)", "Bash(find:*)", "Bash(head:*)", "Bash(tail:*)", "Bash(cat:*)", "--permission-mode", "acceptEdits", "--add-dir", repo_dir, "--add-dir", results_dir, ...])`. Tool set is restricted to `Read` + read-only `Bash(variant:*)` subcommands — no `Write`/`Edit`/full `Bash`/`Agent`. So no host mutation/RCE via this path. But `acceptEdits` (`:269`) auto-approves the read-only Bash variants, and `cat`/`find`/`head`/`tail` can read files within (and possibly beyond, depending on the CLI sandbox) the `--add-dir` scopes. `--add-dir repo_dir` (`:270`) exposes a cloned external repo (input #27, attacker-controlled). The diagnostic prompt (`analyze_misses.py:233-252`) interpolates `finding['description']`, `evidence`, `results_dir`, `repo_dir` — several attacker-influenceable. Results echo into the agent's JSON stdout, which the harness writes to `miss_analysis.json` / `MISS_ANALYSIS.md` (local files). No sanitization of repo content. **Partial defense (read-only tool set) — no mutation, but local disclosure remains.**
- **Severity correct?** Medium — correct. The attacker controls repo content; with this defect a crafted repo can induce the diagnostic agent to read files and surface their contents in the analysis output (local disclosure). No network tool (no direct exfiltration); impact bounded to what the agent writes into local report files. Lower than C8 (no write/full-Bash/Agent). Different entry point (`analyze-misses` vs `scan`) and different tool set — separate finding per anti-merge rule.
- **All call sites checked?** `invoke_diagnostic` is the single sink for the read-only-Bash+acceptEdits pattern. Called from `_analyze_one` (`:399`). 1/1 verified. The full-Bash shape at `scan.py:206` is C8 — separate.
- **Verdict: CONFIRMED (Medium).** Fix: run the diagnostic agent with no `Bash` variants (use `Read`/`Grep` only); drop `--permission-mode acceptEdits`; scope `--add-dir` to trusted prompt files + the single results dir (drop `repo_dir` exposure or mount read-only in a sandbox).

### C11 — SG-4 INJ #29: PR-body cell path traversal (validate-verification.py)

- **Gates complete?** Yes.
- **Production-reachable?** Yes — `validate-verification.py` invoked by `run-gates.py` Gate 6 (`_build_gate6_invocations`, `run-gates.py:132`) with `--worktree str(ctx.repo_root)`. `run-gates.py` is the production gate orchestrator.
- **Defenses cover attack?** Verified at source. `validate-verification.py:49`: `CITATION_RE = re.compile(r"\(([^:()]+):(\d+)\)")`. The `[^:()]` negation permits `/`, `..`, `\` — only `:`, `(`, `)` are excluded. `validate-verification.py:100`: `p = worktree / file`; `:101` `p.is_file()`; `:104` `p.open()` then line-count. A crafted PR cell `(../../etc/passwd:1)` yields `p = worktree / "../../etc/passwd"` which pathlib resolves outside the worktree. No `resolve()` + prefix check. **No defense.** Contrast: the hardened agent path (`agent/verify_extract.py:88-95`) rejects `..`/`/`/`\` — the codebase knows the correct guard.
- **Severity correct?** Low — correct. File-existence + line-count oracle only; no file content returned (only `line <= sum(1 for _ in fh)` boolean surfaces via the error message `:264`). Attacker is authenticated (PR author). Single request. No content exfiltration.
- **All call sites checked?** `_check_citation_exists` (`validate-verification.py:99`) called from the citation-check loop. `worktree / file` is the sole path-join sink for this input. 1/1 verified. `line` is `int(m.group(2))` (int-typed, no injection).
- **Co-parameter gap check:** The `file` and `line` from the PR cell are the user-controlled parameters. `line` is int-typed (safe). `file` is the exploited parameter. No gap.
- **Verdict: CONFIRMED (Low).** Fix: reject `..`/`/`/absolute paths in `_extract_citations` (mirror `verify_extract._RESULTS_DIR_FORBIDDEN`), and add `p.resolve().is_relative_to(worktree.resolve())` containment check before `is_file()`/`open()`.

---

## §9 Universal Auth Gap (rollup)

In-scope handlers = Phase 1 Step 1b entry points that read/write user data, mutate state, or return identifiable-resource info, EXCLUDING the authentication system itself. This codebase is a **CLI tool suite with no inbound HTTP surface** — a repo-wide grep for `FastAPI|Flask|uvicorn|HTTPServer|app.route|listen|bind|aiohttp.web|starlette` returns zero hits in production source. There are no inbound HTTP handlers consuming auth. All "entry points" are local CLI invocations; the attacker influences the *data* the tools consume (GitHub issues, scanned repos, published reports), not the invocation. §9 **N/A** (zero in-scope inbound handlers).

---

## Sink-Coverage Gap Check

Grepped for redirect sinks (`sendRedirect`, `response.redirect`, `Location`, `res.redirect`, `window.location`) — **zero hits** in production source (CLI tools, no HTTP response layer). Authentication-sensitive operations: the `_is_pat_on_app_endpoint` preflight (`__main__.py:602`) is the only credential-adjacent operation — dispositioned as C3 (FALSE POSITIVE, TLS-protected GitHub response). No sink lacks a disposition; no multi-source sink has an untraced flow.

## SAFE Spot-Check (re-verified Gate 2b)

- `agent/_url.py:_path_is_authorized` (`:63-77`): anchored prefix match (`candidate == prefix or candidate.startswith(prefix + "/")`) — correct for CWE-441, but the *prefix granularity* is the defect in C7 (not the match logic).
- `agent/verify_extract.py:_RE_RESULTS_DIR` (`:88-95`): correctly blocks `..`/`/`/`\` — C6's IDOR is a data-authenticity gap, not a traversal gap (confirmed: traversal IS blocked).
- `agent/issues_render.py:_sanitize_for_issue_body` (`:104-118`): HTML-escape + markdown metachar escaping — effective for the 11 fields it covers; C4 is the gap where it is NOT applied to `VULN_ID`.
- `agent/clone.py:109,119`: `_reject_option_like` + `--` separator — effective for the agent clone path (C8 is the harness path which lacks these).

---

## Verification Verdict Table

| # | Finding | Gates complete? | Production-reachable? | Defenses cover attack? | Severity correct? | All call sites checked? | Verdict |
|---|---|---|---|---|---|---|---|
| C1 | sink-driven readonly placebo (scan.py:210) | Yes | Yes | No defense, but no NEW capability (Bash present with/without readonly) | N/A — defense-in-depth failure, not standalone vuln | 1/1 | FALSE POSITIVE (standalone) — consolidated into C8 |
| C2 | is_at_commit 8-char prefix (clone.py:36) | Yes | Yes (but Gate 2a fails) | N/A | N/A | 1/1 | FALSE POSITIVE — local-trust benchmark config, no attacker control (`clone.py:36`); Code Quality |
| C3 | _is_pat_on_app_endpoint substring (main.py:605) | Yes | Yes | TLS always on (`auth.py:37-42` never returns False); response is GitHub-server-controlled | N/A — no attacker-controlled input | 1/1 | FALSE POSITIVE — TLS-protected GitHub response; preflight is smoke-test; Code Quality |
| C4 | unsanitized VULN_ID in issue body HTML comment (issues_render.py:159) | Yes | Yes | `_sanitize_for_issue_body` applied to 11 sibling fields but NOT VULN_ID; `-->` breakout in `<!-- -->` context | Yes — Low (content injection, not script exec; GitHub sanitizer limits) | 1/1 call site + 1/1 write path | CONFIRMED (Low) |
| C5 | setting_sources settings/skill injection (runner.py:700) | Yes (Gate 2b: SDK source unavailable → defense ineffective) | Yes | No effective defense; sandbox applies to model tool calls, not SDK settings discovery; `_llm.py:276` contrast proves safe pattern known | Yes — High (env/TLS/skill injection; not High+ due to unverifiable SDK merge) | 2/2 (scan + verify paths) | CONFIRMED (High) |
| C6 | attacker-controlled report selection IDOR (verify_resolve.py:236) | Yes | Yes | Regex blocks CWE-22 traversal but no authenticity binding; `rglob` selects any `*_VULNHUNT_RESULTS_*` under owner/name; docstring "accepted risk" = missing authz | Yes — High (§8: all-NONE auth → stays High; verdict manipulation + audit poisoning) | 1/1 call site + 1/1 write path | CONFIRMED (High) |
| C7 | over-broad token-path prefix confused deputy (verify_resolve.py:119) | Yes | Yes | `_path_is_authorized` present but prefix is bare owner (not owner/repo); SSRF allow-list doesn't block same-host (github.com) | Yes — High (§8: all-NONE auth → stays High; private-repo exfiltration) | 1/1 exploitable + operator-trusted paths verified | CONFIRMED (High) |
| C8 | Bash+acceptEdits RCE over untrusted repos (scan.py:206) | Yes | Yes | None — Bash in allowedTools, acceptEdits auto-approves, prompt overrides approval gate, `--add-dir` exposes parent; agent layer (`runner.py:644`) is properly designed, harness is not | Yes — High+ (RCE, single request, unauth external-repo) | 1/1 | CONFIRMED (High+) |
| C9 | symlink-following copytree arbitrary file read (utils.py:73) | Yes | Yes | `shutil.copytree(src, dst)` default `symlinks=False` follows attacker-planted symlinks; substring gate selects dir only | Yes — High (arbitrary host-file read into upload dir; external-repo; single request) | 2/2 copytree sites (1 exploitable) | CONFIRMED (High) |
| C10 | read-only Bash diagnostic disclosure (analyze_misses.py:262) | Yes | Yes | Partial — read-only Bash variants only (no Write/full Bash/Agent); acceptEdits auto-approves reads; cat/find/head/tail disclose into local report files | Yes — Medium (local disclosure, no RCE/network exfil; different entry point+tool set than C8) | 1/1 | CONFIRMED (Medium) |
| C11 | PR-body cell path traversal oracle (validate-verification.py:100) | Yes | Yes | `CITATION_RE` `[^:()]` permits `/`/`..`; no resolve()+prefix check | Yes — Low (existence/line-count oracle only, no content; authenticated PR author) | 1/1 | CONFIRMED (Low) |

**Anti-merge check:** 11 candidates in, 11 rows out. No candidate silently dropped. C1 is consolidated into C8 (same endpoint+parameter, no new capability) — recorded here, not silently omitted. C8 and C10 are separate (different entry points: `scan_folder` vs `analyze-misses`; different tool sets: full Bash vs read-only Bash variants; different impacts: RCE vs local disclosure). C5 (agent SDK `runner.py`) and C8 (harness `scan.py`) are separate (different codebases/entry points: agent `--mode=scan` vs harness `batch.run scan`). C6 (IDOR) and C7 (confused deputy) are separate (different exploited parameters: `results_dir` marker vs `repo_hint` token-prefix; different sinks: report download vs token attachment). C4 (CWE-79 content injection) and C6 (CWE-639 IDOR) operate on different parameters at different sinks (issue body `VULN_ID` vs `results_dir` marker) — separate.

---

## Confirmed Findings (proceed to Phase 3)

| VULN-ID | (was) | CWE | Tier | Location | One-line summary |
|---|---|---|---|---|---|
| VULN-001 | C8 | 78/94 | High+ | `harness/local_harness/scan.py:206-224` | Prompt-injection → RCE via Bash+acceptEdits auto-approving scanner agent over attacker-controlled repos; `--readonly` is a placebo; `--add-dir` exposes parent dir. |
| VULN-002 | C9 | 59/22 | High | `harness/local_harness/batch/utils.py:73` | Arbitrary host-file read via symlink-following `shutil.copytree` (default `symlinks=False`) over attacker-controlled results dirs → materialized into `BATCH_UPLOAD_DIR`. |
| VULN-003 | C5 | 913/269 | High | `vulnhunter-agent/agent/runner.py:700` | Scanned-repo settings/skill injection: `setting_sources=["user","project","local"]` + `skills="all"` with `cwd=clone_dir` lets an attacker-authored `.claude/settings.json` inject env/TLS/permissions and `.claude/skills/*/SKILL.md` inject skills. |
| VULN-004 | C6 | 639/345 | High | `vulnhunter-agent/agent/verify_resolve.py:236` / `issues_remote_report.py:245-265` | Attacker-controlled `results_dir` issue-body marker selects which published scan report the verifier consumes, with no authenticity binding → verdict manipulation, audit-trail poisoning, masking unfixed findings. |
| VULN-005 | C7 | 441/269 | High | `vulnhunter-agent/agent/verify_resolve.py:103-122` → `_url.py:80-126` | Over-broad (owner-level) token-path prefix in confused-deputy guard lets an attacker attach the operator's scan token to a clone of a private repo under the alias owner → private-repo content exfiltration via verdict comment. |
| VULN-006 | C10 | 94/200 | Medium | `harness/local_harness/benchmark/analyze_misses.py:262-274` | Prompt-injection → local file disclosure via auto-approved read-only Bash variants (`cat`/`find`/`head`/`tail`) in diagnostic agent over attacker-controlled repo content; bounded to local report files (no RCE/network exfil). |
| VULN-007 | C4 | 79 | Low | `vulnhunter-agent/agent/issues_render.py:159` | Unsanitized `VULN_ID` in GitHub issue-body HTML comment (`<!-- … {VULN_ID} -->`) enables `-->` comment breakout → content injection in issue body under operator's identity; 11 sibling fields are sanitized, `VULN_ID` is not. |
| VULN-008 | C11 | 22 | Low | `vulnhunter-fix/scripts/validate-verification.py:100` | PR-body citation cell `file` permits `/`/`..` (`CITATION_RE` `[^:()]`); `worktree / file` escapes worktree → file-existence + line-count oracle for arbitrary paths. |

**8 confirmed findings.** 3 false positives dropped (C1 consolidated into VULN-001; C2/C3 routed to Code Quality).

---

## Code Quality Recommendations (dropped findings + defense-in-depth notes)

1. **`harness/local_harness/clone.py:36` (`is_at_commit`):** Use a full 40-hex SHA comparison instead of `startswith(commit_hash[:8])` (C2, local-trust benchmark integrity).
2. **`vulnhunter-agent/agent/__main__.py:602-606` (`_is_pat_on_app_endpoint`):** Classify on typed `resp.status_code` / structured GitHub error fields rather than free-form response-body substring (C3, TLS-protected smoke-test).
3. **`harness/local_harness/scan.py:197-201` (`--readonly` placebo):** Make `--readonly` actually strip Bash/Write/Edit from `--allowedTools` (subsumed by VULN-001 fix; recorded for traceability).
4. **`agent/audit.py:792-794` (`record[key]=value` post-schema merge):** Add a reserved-name deny-list (`severity`, `status`, `finding_id`, `cwe`, etc.) to prevent operator `--repo-property` collisions with audit schema fields (latent, not externally exploitable — surfaced by SG-1 NAV).
5. **`agent/issues_dedup.py` forged `vulnfix-key` marker:** A bare SHA-256 prefix of attacker-predictable inputs can be forged by an attacker-authored issue to suppress findings via dedup; recommend an HMAC/signed prefix (surfaced by SG-1 NAV).
