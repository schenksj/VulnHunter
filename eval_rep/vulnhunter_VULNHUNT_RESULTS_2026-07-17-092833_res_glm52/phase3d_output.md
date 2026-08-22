# Phase 3d: Sweep Verification

> READ-ONLY audit. Static sweeps only — no exploit tests executed.
> Codebase root: `/Users/schenksj/tmp/x/vulnhunter`
> Confirmed findings ingested: VULN-001 … VULN-008 (8 distinct sink file:line
> values — pre-sweep validation passes, no finding collapse).

## Sweep Table

| # | Root Cause | Grep Pattern | Total Found | Candidates (new) | Mitigated | Dev-Only | Remaining |
|---|---|---|---|---|---|---|---|
| 1 | `acceptEdits` + subprocess `claude -p` over untrusted content | `acceptEdits` in `*.py` | 7 | 0 | 1 | 4 | 0 |
| 2 | `shutil.copytree` default `symlinks=False` (follows symlinks) | `copytree` in `*.py` | 3 | 0 | 2 | 0 | 0 |
| 3 | `setting_sources=["user","project","local"]` + `skills="all"` + `cwd=clone_dir` | `setting_sources=` in `*.py` | 3 | 0 | 2 | 0 | 0 |
| 4 | attacker-controlled `results_dir` marker → `rglob` selection (no binding) | `rglob` + `VULNHUNT_RESULTS` in `issues_remote_report.py` | 2 | 0 | 1 | 0 | 0 |
| 5 | bare-owner token-path prefix (confused deputy) | `authorized_token_path_prefixes`/`_path_is_authorized` in `*.py` | 1 | 0 | 0 | 0 | 0 |
| 6 | unsanitized field raw-substituted into template (`body.replace`) | `.replace("{"` in `issues_render.py` | 2 | 0 | 1 | 0 | 0 |
| 7 | `worktree / file` path join without containment check | `worktree / file`/`CITATION_RE` in `validate-verification.py` | 1 | 0 | 0 | 0 | 0 |
| 8 | Hardcoded secrets (related-pattern sweep) | `api[_-]?key\|secret\|password\|token\|credential` in `*.{py,json,yaml,toml}` | ~5 | 0 | 0 | 5 | 0 |
| 9 | Weak crypto (related-pattern sweep) | `hashlib\|secrets\.\|os\.urandom\|Crypto` in `*.py` | 6 | 0 | 6 (adequate) | 0 | 0 |
| 10 | Sanitizer misuse / unsanitized sibling fields (related-pattern) | `_sanitize_for_issue_body` callers in `issues_render.py` | 12 | 0 | 11 | 0 | 0 |
| 11 | Unprotected mgmt/debug endpoints (related-pattern) | n/a — no HTTP server in codebase | 0 | 0 | 0 | 0 | 0 |

**Confirmed (prior) findings covered by these greps:** VULN-001 (row 1,
`scan.py:211`), VULN-006 (row 1, `analyze_misses.py:269`), VULN-002 (row 2,
`batch/utils.py:73`), VULN-003 (row 3, `runner.py:700`), VULN-004 (row 4,
`issues_remote_report.py:247`), VULN-005 (row 5), VULN-007 (row 6,
`issues_render.py:164`), VULN-008 (row 7). These are already-confirmed and
excluded from the "Candidates (new)" column.

**No row has Remaining > 0.** No new VULN-NNN findings are produced by this
sweep; every root cause is fully accounted for across the codebase.

---

## Per-Instance Triage

### Row 1 — `acceptEdits` + subprocess `claude -p` over untrusted content

Source pattern: `subprocess.*\["claude".*-p` + `--permission-mode acceptEdits`
+ `--allowedTools` (incl. `Bash` or read-only Bash variants) + `--add-dir
<attacker-controlled>`.
Sink pattern: `acceptEdits` literal.

| Instance | File:Line | Interpolated / exposed var | User-controlled? | Mitigation present | Verdict |
|---|---|---|---|---|---|
| 1 | `harness/local_harness/scan.py:211` | `folder_path` (cloned external repo) + parent dir via `--add-dir` (`:214`) | YES — external-repo attacker (input #27) | none — Bash+Write+Edit+Agent, acceptEdits, parent-dir `--add-dir` | **CONFIRMED → VULN-001** |
| 2 | `harness/local_harness/benchmark/analyze_misses.py:269` | `repo_dir` (cloned external repo) + `results_dir` via `--add-dir` (`:270-271`); `finding['description']` in prompt | YES — external-repo attacker; attacker-influenceable ground-truth `description` | restricted tool set (`Read` + read-only `Bash(variant:*)`); no Write/Edit/full-Bash/Agent | **CONFIRMED → VULN-006** |
| 3 | `vulnhunter-agent/agent/config.py:547` | default `permission_mode="acceptEdits"` for the *agent*-layer (SDK) scan/verify sessions | n/a (default value, not a sink) | YES — `runner.py:644` strips `Bash` from `effective_tools` unconditionally; only re-added via explicit `--enable-bash`. acceptEdits therefore auto-approves only non-Bash tools. The un-mitigated Bash+acceptEdits combination exists only at the *harness* layer (VULN-001). | **MITIGATED** (Bash stripped at agent layer; acceptEdits has no dangerous tool to auto-approve) |
| 4 | `vulnhunter-agent/tests/conftest.py:135` | test fixture | NO — test code | n/a | **DEV-ONLY** |
| 5 | `vulnhunter-agent/tests/test_runner.py:2049` | test fixture | NO — test code | n/a | **DEV-ONLY** |
| 6 | `vulnhunter-agent/tests/test_main.py:576` | test fixture | NO — test code | n/a | **DEV-ONLY** |
| 7 | `vulnhunter-agent/tests/test_main.py:1290` | test fixture | NO — test code | n/a | **DEV-ONLY** |

**Additional subprocess `claude -p` site (no acceptEdits — different pattern,
triaged for completeness):**

| Instance | File:Line | Exposed var | User-controlled? | Mitigation | Verdict |
|---|---|---|---|---|---|
| 8 | `harness/local_harness/benchmark/judge.py:93` | `results_report` + `findings_text` (attacker-influenceable repo content) in prompt | YES (indirect — repo content) | NO `--allowedTools`, NO `--permission-mode acceptEdits`, NO `--add-dir`. Default permission mode prompts for any tool use; no Bash/Read/Agent auto-approved; model can only emit JSON text. No file-read/network capability granted. | **MITIGATED** (no auto-approved tools, no `--add-dir` exposure — prompt-injection cannot reach a dangerous sink) |

### Row 2 — `shutil.copytree` default `symlinks=False`

Source pattern: `shutil.copytree(` without `symlinks=True`.
Sink pattern: `copytree`.

| Instance | File:Line | `src` origin | User-controlled? | Mitigation | Verdict |
|---|---|---|---|---|---|
| 1 | `harness/local_harness/batch/utils.py:73` | `src = entry_path/<results_dir>` nested INSIDE a cloned external-repo dir (`:68-69`) | YES — external-repo attacker plants symlink inside `*_VULNHUNT_RESULTS_*` dir in their cloned repo | none — default `symlinks=False` follows symlinks; substring gate selects dir but doesn't reject symlinks | **CONFIRMED → VULN-002** |
| 2 | `vulnhunter-agent/agent/verify_resolve.py:252` | `downloaded.path` — a report fetched from the operator-controlled publish repo via sparse-checkout (`issues_remote_report.py`) | NO — operator-controlled publish destination repo, not attacker-controlled filesystem; attacker cannot plant symlinks into the publish repo's sparse-checkout tree | trusted source (publish repo) | **MITIGATED** (different trust domain — operator publish repo, not scanned-repo tree) |
| 3 | `vulnhunter-agent/agent/publish.py:343` | `results_dir` — the operator's own scan-output directory produced by the vulnhunt run | NO — operator-generated output directory; a scanned-repo attacker does not directly author the contents of the operator's results dir (it is written by the scan agent/harness on the operator host) | operator-generated source | **MITIGATED** (results_dir is operator output, not attacker-controlled filesystem) |

### Row 3 — `setting_sources=["user","project","local"]` + `skills="all"` + `cwd=<attacker repo>`

Source pattern: `setting_sources=\[` containing `"project"`/`"local"`.
Sink pattern: SDK honors attacker-planted `.claude/settings.json`,
`.claude/settings.local.json`, `.claude/skills/*/SKILL.md` from `cwd`.

| Instance | File:Line | `cwd` | User-controlled? | Mitigation | Verdict |
|---|---|---|---|---|---|
| 1 | `vulnhunter-agent/agent/runner.py:700` | `cwd=str(clone_dir)` (`:694`) — the attacker-controlled scanned repo | YES — external-repo attacker plants `.claude/` inside the scanned repo | none — `setting_sources` includes project/local; `skills="all"`; filesystem sandbox applies to model tool calls, not to SDK settings discovery | **CONFIRMED → VULN-003** |
| 2 | `vulnhunter-agent/agent/verify_runner.py:278` | `cwd=str(cwd)` passed by caller (`verify.py:834` → `cwd=run_dir`) — an operator-created scratch/staging dir, NOT the attacker repo. The repo under review sits at `run_dir/repo/`. SDK project/local settings discovery is scoped to `cwd` (the scratch dir); it does NOT recurse into `repo/.claude/`. | NO at the cwd level — attacker cannot plant `.claude/` at `run_dir` (operator-created tempfile). Attacker's planted `.claude/` lives at `run_dir/repo/.claude/` — outside the SDK's cwd-scoped discovery. | different data flow — cwd is operator scratch, not attacker repo | **MITIGATED** (cwd is operator scratch dir; SDK discovery scoped to cwd, does not reach `repo/.claude/`). *Code smell: redundant `setting_sources` in verify mode — harden to `["user"]` for defense-in-depth, but not exploitable as-is.* |
| 3 | `vulnhunter-agent/agent/_llm.py:276` | `cwd=tempfile.TemporaryDirectory(...)` | NO — tempdir | safe pattern: `setting_sources=[]`, `skills=[]`, `cwd=tempdir` | **MITIGATED (safe pattern / reference)** |

### Row 4 — attacker-controlled `results_dir` marker → `rglob` selection (IDOR)

Source pattern: `rglob(results_dir_name)` (attacker-supplied selector).
Sink pattern: `rglob` over `*_VULNHUNT_RESULTS*` in `issues_remote_report.py`.

| Instance | File:Line | Selector | User-controlled? | Mitigation | Verdict |
|---|---|---|---|---|---|
| 1 | `vulnhunter-agent/agent/issues_remote_report.py:247` | `results_dir_name` — from `<!-- vulnhunt-results-dir -->` marker in attacker-authored issue body (`verify_extract.py:88`) | YES — external-issue attacker; regex blocks traversal chars but does NOT bind marker to the finding under review | none — any `*_VULNHUNT_RESULTS_*` dir under `owner/name` is accepted | **CONFIRMED → VULN-004** |
| 2 | `vulnhunter-agent/agent/issues_remote_report.py:142` (`download_latest_report`) | no attacker selector — `newest = max(candidates, key=lambda p: p.name)` picks the newest by timestamp | NO — selector is timestamp-max, not attacker-supplied; caller (`__main__.py:988`) passes operator `repo_url` only | newest-by-name selection | **MITIGATED** (no attacker-controlled selector; newest report is always chosen) |

### Row 5 — bare-owner token-path prefix (confused deputy)

Source/sink pattern: `authorized_token_path_prefixes` / `_path_is_authorized`.

| Instance | File:Line | Prefix derivation | User-controlled? | Mitigation | Verdict |
|---|---|---|---|---|---|
| 1 | `vulnhunter-agent/agent/verify_resolve.py:103-122` | `prefixes.add(owner)` — bare owner segment (`acme`), not `owner/repo` | YES — external-issue attacker targets a sibling private repo under the same owner | none — `_path_is_authorized` owner-level `startswith(prefix+"/")` match | **CONFIRMED → VULN-005** |

No other `authorized_token_path_prefixes` derivation sites exist; the prefix
set is computed in exactly one place and consumed by `_url.py:_path_is_author-
ized` / `inject_token`. Fully accounted for.

### Row 6 — unsanitized field raw-substituted into template

Source pattern: `body.replace("{" + key + "}", value)` with an unsanitized
`value`.
Sink pattern: `.replace("{"` in `issues_render.py`.

| Instance | File:Line | Field | Sanitized? | User-controlled? | Verdict |
|---|---|---|---|---|---|
| 1 | `vulnhunter-agent/agent/issues_render.py:164` (`render_body`) | `VULN_ID = f.id` (`:159`) — explicitly excluded from `_sanitize_for_issue_body` ("NOT sanitized so the footer markers stay exact", `:153-154`); substituted into `<!-- vulnhunt-finding-id: {VULN_ID} -->` HTML-comment context with no `-->` escaping | NO (unsanitized) | YES — `f.id` from LLM-parsed report JSON (`issues_extract.py:149-151`), attacker-influenceable via scanned repo / published report (indirect prompt injection) | **CONFIRMED → VULN-007** |
| 2 | `vulnhunter-agent/agent/issues_render.py:256` (`render_clean_scan_body`) | `SCAN_ID`, `REPO_SLUG`, `COMMIT_SHA`, `APP_ID`, scan timestamps, `MODEL_VERSION`, `SKILL_VERSION`, `REPORT_URL_LINE` (`:243-252`) | `REPORT_URL_LINE` is percent-encoded for `)`/`(` (`:238`); all other fields are operator/server-controlled scan metadata | NO — operator-configured scan context (scan_id, repo_slug, commit_sha, app_id, model/skill version); repo_slug derives from operator-supplied repo URL, not scanned-repo content | **MITIGATED** (operator-controlled metadata + URL percent-encoding) |

The 11 sibling fields in `render_body` (`TITLE`…`SEVERITY_RATIONALE`,
`:136-150`) are all passed through `_sanitize_for_issue_body` — see Row 10.

### Row 7 — `worktree / file` path join without containment check

Source pattern: `worktree / file` / `CITATION_RE = re.compile(r"\(([^:()]+):(\d+)\)")`.
Sink pattern: `p = worktree / file` then `p.is_file()` / `p.open()`.

| Instance | File:Line | `file` origin | User-controlled? | Mitigation | Verdict |
|---|---|---|---|---|---|
| 1 | `vulnhunter-fix/scripts/validate-verification.py:100` | `file = m.group(1)` from PR-body citation cell via `CITATION_RE` (`:49`); `[^:()]` permits `/`, `..`, `\` | YES — authenticated PR author controls PR-body table cells | none — `worktree / file` with no `resolve()` + `is_relative_to()` containment; `CITATION_RE` permits traversal chars | **CONFIRMED → VULN-008** |

No other `worktree / file` or user-path-join sites exist in
`vulnhunter-fix/scripts/`. The only other `Path / path` resolves are
`REPO_ROOT`-relative script constants (not user-controlled). Fully accounted
for.

### Row 8 — Hardcoded secrets (related-pattern sweep)

Pattern: `api[_-]?key|secret|password|token|credential|private_key` across
`*.{py,json,yaml,yaml,toml,cfg,ini,env}`, excluding tests/results.

| Instance | File:Line | Value | Verdict |
|---|---|---|---|
| 1 | `vulnhunter-agent/tests/fixtures/config_minimal.toml:9` | `client_secret = "minimal-secret"` | **DEV-ONLY** (test fixture) |
| 2 | `vulnhunter-agent/tests/fixtures/config_minimal.toml:7` | `token_endpoint = "https://oauth.example.com/token"` | **DEV-ONLY** (example URL, not a secret) |
| 3 | `vulnhunter-agent/tests/fixtures/config_full.toml:10` | `client_secret = "full-secret"` | **DEV-ONLY** (test fixture) |
| 4 | `vulnhunter-agent/tests/fixtures/config_full.toml:35` | `token = "placeholder-token"` | **DEV-ONLY** (test fixture) |
| 5 | `vulnhunter-agent/tests/_helpers.py:24` / `verify_002_confused_deputy.py:13` | `"test-token"` / `"SECRET-SCAN-TOKEN"` | **DEV-ONLY** (test constant) |

No production hardcoded secrets found. All secrets are loaded at runtime via
`auth.py` (`token_manager.get_valid_token()`), `build_settings.py:110`
(`ANTHROPIC_API_KEY` from `auth_token` / config), or operator config. No
candidate findings.

### Row 9 — Weak crypto (related-pattern sweep)

Pattern: `hashlib|secrets\.|os\.urandom|Crypto|cryptography|jwt\.|hmac\.`
in `*.py` (excluding tests/results).

| Instance | File:Line | Usage | Verdict |
|---|---|---|---|
| 1 | `vulnhunter-agent/agent/audit.py:80` | `secrets.token_bytes(10)` — CSPRNG for audit id | **MITIGATED (adequate)** — `secrets` is CSPRNG |
| 2 | `vulnhunter-agent/agent/issues_dedup.py:147` | `secrets.token_hex(8)` — CSPRNG nonce | **MITIGATED (adequate)** — `secrets` is CSPRNG |
| 3 | `vulnhunter-agent/agent/verify.py:1061` | `hashlib.sha256(hint).hexdigest()[:12]` — non-security digest (cache key) | **MITIGATED (adequate)** — SHA-256, not a password hash |
| 4 | `vulnhunter-fix/vulnhunter_fix/delivery.py:342` | `hashlib.sha256(raw).hexdigest()[:16]` — idempotency key | **MITIGATED (adequate)** |
| 5 | `vulnhunter-agent/agent/issues_extract.py:121` | `hashlib.sha256(raw).hexdigest()[:16]` — idempotency key | **MITIGATED (adequate)** |
| 6 | `vulnhunter-fix/scripts/{parse_results,issue_intake}.py` / `vulnhunter_fix/graph/build.py:73` | `hashlib.sha256` — content hashing / cache | **MITIGATED (adequate)** |

No MD5/SHA-1, no custom KDF with low iterations, no ECB/CBC-with-fixed-IV, no
hardcoded keys. All cryptographic primitives are SHA-256 or `secrets.*`
(CSPRNG). No candidate findings.

### Row 10 — Sanitizer misuse (related-pattern sweep)

Pattern: `_sanitize_for_issue_body` callers in `issues_render.py`.

| Instance | File:Line | Field | Sanitizer matches sink context? | Verdict |
|---|---|---|---|---|
| 1-11 | `issues_render.py:136-150` | TITLE, CWE, CWE_NAME, SEVERITY, LOCATION, ROOT_CAUSE, DATA_FLOW, EXPLOIT_DESCRIPTION, EXPLOIT_IMPACT, FIX_STRATEGY, SEVERITY_RATIONALE | YES — `_sanitize_for_issue_body` (`html.escape` + backslash-escape `` ` `` `[` `]`) matches the markdown issue-body sink | **MITIGATED** (all 11 sibling fields sanitized) |
| 12 | `issues_render.py:159` | `VULN_ID = f.id` | NO — explicitly excluded from sanitizer; substituted raw into HTML-comment context | **CONFIRMED → VULN-007** (already counted in Row 6) |

Only `VULN_ID` is unsanitized (VULN-007). All 11 sibling fields correctly
apply the sanitizer. No new sanitizer-misuse candidates.

### Row 11 — Unprotected management/debug endpoints (related-pattern sweep)

Not applicable. The codebase is a CLI/agent harness with no HTTP server, no
route registration, no `listen()`/`app.route`. No management/debug endpoints
exist to sweep.

---

## Conclusion

**Remaining = 0 for every row.** The sweep produced **0 new candidate
findings**. All 8 confirmed root causes are fully enumerated across the full
codebase (every grep instance is either a confirmed VULN-NNN, mitigated with
a traced reason, or dev-only). No additional VULN-NNN findings are promoted
to the finding pipeline.

Key non-exploitable instances documented above (defense-in-depth
recommendations, not new findings):
- `verify_runner.py:278` — `setting_sources`/`skills` redundant in verify
  mode; cwd is operator scratch so not exploitable, but hardening to
  `["user"]` is recommended (code smell).
- `config.py:547` — agent-layer `acceptEdits` default is mitigated by
  `runner.py:644` Bash-stripping; the dangerous combination exists only at
  the harness layer (VULN-001).
- `judge.py:93` — `claude -p` over attacker-influenceable prompt content but
  with no `--allowedTools`/`--permission-mode`/`--add-dir`; no dangerous sink
  reachable.
