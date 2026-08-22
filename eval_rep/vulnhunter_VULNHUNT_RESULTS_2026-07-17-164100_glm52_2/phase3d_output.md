# Phase 3d: Sweep Verification Output

> **Scope**: FULL codebase (all subgraphs + unassigned files + shared infra).
> Sweep grep targets production source; test/exploit_test files that
> constitute the PoCs for already-confirmed findings are excluded from
> "Total Found" counts (they are the confirmed findings, not new instances).

## Pre-sweep validation

Distinct sink file:line values across the 8 confirmed findings:

| Finding | Sink file:line |
|---|---|
| VULN-001 | `verify.py:306-314`, `_url.py:114,123` |
| VULN-002 | `verify_resolve.py:249`, `issues_remote_report.py:245-264` |
| VULN-003 | `validate-verification.py:104` |
| VULN-004 | `sweep-root-causes.py:150` |
| VULN-005 | `batch/run.py:55`, `clone.py:130,136` |
| VULN-006 | `scan.py:206-224` |
| VULN-007 | `clone.py:75,104` (harness) |
| VULN-008 | `scan.py:206-224` |

8 findings, >8 distinct sink file:line values → **no collapse**. Proceed.

## Sweep Table

| # | Root Cause | Grep Pattern | Total Found | Candidates | Mitigated | Dev-Only | Remaining |
|---|---|---|---|---|---|---|---|
| 1 | Path interpolation into fs sink w/o validation (VULN-003/004/005) | `dir / f"{var}.json"`, `os.path.join(BASE,name)`, `worktree / file` in `*.py` | 5 | 0 | 2 | 0 | 0 |
| 2 | Over-broad LLM tool grant + `acceptEdits` over attacker content (VULN-006/008) | `acceptEdits|--allowedTools|--permission-mode|--add-dir` in `*.py` | 3 call sites | 0 | 2 | 0 | 0 |
| 3 | Unvalidated git argv positional / CWE-88 (VULN-007) | `["git", "fetch"\|"checkout"\|"clone", <positional>]` in `*.py` | 4 | 0 | 2 | 0 | 0 |
| 4 | Tautological host-match token leak (VULN-001) | `inject_token(` calls in `*.py` | 5 | 0 | 3 | 0 | 0 |
| 5 | Results-dir marker IDOR / no authenticity binding (VULN-002) | `results_dir_name`\|`_RE_RESULTS_DIR`\|`download_named_report` in `*.py` | 1 | 0 | 0 | 0 | 0 |
| 6 | Hardcoded secrets (related-pattern sweep) | `(api_key\|secret\|password\|private_key\|credential)\s*[:=]\s*["'][A-Za-z0-9]` in `*.{py,toml,json,yaml,yml,env,cfg,ini}` | 22 | 0 | 0 | 22 | 0 |

All rows **Remaining = 0** — no unaccounted instances. No new VULN-NNN
findings arise from the sweep; every distinct root cause is already
enumerated by a confirmed finding or is mitigated.

---

## Per-Instance Triage

### Root Cause 1 — Path interpolation into filesystem sink without validation

Source pattern: vulnerable construction (`dir / f"{var}.json"`,
`os.path.join(BASE, name)`, `worktree / file`).
Sink pattern: `.read_text()` / `.open("r")` / `shutil.rmtree` / `os.makedirs`.

#### Instance 1.1 — `vulnhunter-fix/scripts/validate-verification.py:100` `worktree / file`
- **Interpolated variable**: `file` (from `CITATION_RE` group 1, PR-body citation).
- **Origin trace**: PR body → `_extract_citations` (`:95-96`) → `file` group
  `[^:()]+` allows `../` and absolute paths. PR body is attacker-editable in CI.
- **Mitigation**: none — no `resolve()` + prefix check.
- **Verdict**: **CONFIRMED** → VULN-003 (already tracked). No new instance.

#### Instance 1.2 — `vulnhunter-fix/scripts/sweep-root-causes.py:146` `triage_dir / f"{vuln_id}.json"`
- **Interpolated variable**: `vuln_id` from worker result JSON (`finding.get("id")`).
- **Origin trace**: `_load_results` globs `*_result.json`; schema constrains
  `id` to `{"type":"string","minLength":1}` with NO pattern. Contrast
  `build_graph.py` which validates `VULN_ID_RE`.
- **Mitigation**: none (no `VULN-\d+` regex; `.json` suffix only).
- **Verdict**: **CONFIRMED** → VULN-004 (already tracked). No new instance.

#### Instance 1.3 — `harness/local_harness/batch/run.py:54` `os.path.join(BATCH_CLONE_BASE_DIR, name)`
- **Interpolated variable**: `name` from `repo_name_from_url(url)` (`:29`,
  `url.rstrip("/").split("/")[-1]` — unsanitized).
- **Origin trace**: `REPO_LIST.txt` operator-local config (`config.py:39`).
  Contrast `agent/clone.py:52` `_derive_repo_name` which `re.sub`s non-safe chars.
- **Mitigation**: none; `split("/")[-1]` limits traversal to one level (parent).
- **Verdict**: **CONFIRMED** → VULN-005 (already tracked). No new instance.

#### Instance 1.4 — `vulnhunter-fix/scripts/build_graph.py:173` `sidecar_dir / f"{sidecar['vuln_id']}.json"`
- **Interpolated variable**: `sidecar['vuln_id']`.
- **Origin trace**: `_build_sidecar` (`:66`) derives `vuln_id` from
  `finding.get("id")`, then **validates** `VULN_ID_RE.search` (`:67`) and
  raises `ValueError` if no match (`:68-69`); only `m.group(0).upper()`
  reaches the path (`:70`). This is the WRITE side of the sidecar flow.
- **Mitigation**: `VULN_ID_RE` (`^[VULN-\d+]` form) enforced before write —
  consistent with the safe pattern. Receiver type confirmed: `vuln_id` is a
  `str` produced by regex match, not a raw dict lookup.
- **Verdict**: **MITIGATED** — `VULN_ID_RE` validation present (contrast
  VULN-004 which omits it). Not a candidate.

#### Instance 1.5 — `vulnhunter-fix/scripts/validate-verification.py:111` `sidecars_dir / f"{vuln_id}.json"`
- **Interpolated variable**: `vuln_id`.
- **Origin trace**: `validate()` (`:249-253`) compiles
  `vuln_re = re.compile(r"VULN-(\d+)", re.IGNORECASE)` and sets
  `vuln_id = m.group(0).upper() if m else None`; the sidecar load (`:279`)
  is gated on `if vuln_id:` (`:270`) so a non-matching id never reaches the
  path. Receiver type confirmed: `vuln_id` is `m.group(0)` (a `VULN-\d+`
  string) or `None`.
- **Mitigation**: `VULN-(\d+)` regex enforced before interpolation —
  traversal/option-like payloads cannot match.
- **Verdict**: **MITIGATED** — regex-validated, same safe form as
  `build_graph.py`. Not a candidate.

**Other `os.path.join`/path-construction sites swept and eliminated**
(reads of trusted local config / repo-name-derived dirs, no external
positional): `agent/clone.py:79` (`_derive_repo_name` sanitized),
`token_client.py:97` (`broker_dir / f"{role}.json"` — role from config,
trusted), `runner.py:408` (`clone_dir.name` — trusted), `batch/utils.py`
(`clone_base`/`entry` — trusted local dirs), `analyze_misses.py`
(`BENCHMARK_DIR`/`RESULTS_DIR` globs — trusted local), `benchmark/run.py`
(`CLONE_BASE_DIR`/`key` — trusted). No file content is interpolated into any
of these; the receiver type of each is a trusted config constant or a
filesystem-safe derived name. None are candidates.

---

### Root Cause 2 — Over-broad LLM tool grant + `acceptEdits` over attacker content

Source pattern: `claude -p` subprocess with `--allowedTools Write Edit Bash`
and/or `--permission-mode acceptEdits` and `--add-dir` to scanner-owned dirs.
Sink pattern: `subprocess.Popen/run(["claude", "-p", ...])`.

#### Instance 2.1 — `harness/local_harness/scan.py:206-224` `scan_folder`
- **Grant**: `--allowedTools Read Write Edit Bash Agent` (`:210`) +
  `--permission-mode acceptEdits` (`:211`) + `--add-dir SKILLS_DIR PHASES_DIR`
  (`:215-216`), emitted OUTSIDE any `if readonly` branch.
- **Content**: scanned third-party repo (attacker-controlled).
- **Verdict**: **CONFIRMED** → VULN-006 + VULN-008 (already tracked).

#### Instance 2.2 — `harness/local_harness/benchmark/analyze_misses.py:262-279` `invoke_diagnostic`
- **Grant**: `--allowedTools Read`, `Bash(grep:*)`, `Bash(wc:*)`, `Bash(ls:*)`,
  `Bash(find:*)`, `Bash(head:*)`, `Bash(tail:*)`, `Bash(cat:*)` (`:267-268`)
  + `--permission-mode acceptEdits` (`:269`) + `--add-dir repo_dir results_dir
  REPO_ROOT/skill/phases BENCHMARK_DIR` (`:270-273`).
- **Content**: scanned repo + benchmark ground-truth (operator-local).
- **Mitigation**: `Write`/`Edit` are NOT in `--allowedTools`, so despite
  `acceptEdits` the agent cannot invoke edit tools (the mode auto-approves
  only allowed edit calls; with no edit tools allowed, no write capability
  exists). All `Bash(...)` grants are read-only (grep/wc/ls/find/head/tail/cat).
  Receiver-type check: every `Bash(...)` scope is a read-only subcommand.
  The `--add-dir REPO_ROOT/skill/phases` access is read-only → no persistent
  backdoor (the VULN-006 escalation path requires `Write`/`Edit` to overwrite
  skill/phases files, which is unavailable here).
- **Verdict**: **MITIGATED** — restricted read-only tool set, no `Write`/`Edit`.
  Lower-risk variant already noted in VULN-006 PoC ("not separately tracked").
  Not a candidate.

#### Instance 2.3 — `harness/local_harness/benchmark/judge.py:92-98` `judge_findings_batch`
- **Grant**: NONE — `["claude", "-p", prompt, "--output-format", "text",
  "--model", model, "--system-prompt", ...]`. No `--allowedTools`, no
  `--permission-mode`, no `--add-dir`.
- **Content**: `results_report` (scanner README from scanned repo) + benchmark
  findings (operator-local ground truth).
- **Mitigation**: no tool grant at all → claude runs with default
  (approval-prompting) permissions and no `--add-dir` to scanner-owned dirs.
  No write/Bash capability auto-approved.
- **Verdict**: **MITIGATED** — no tool grant; this is a judgment-only call, not
  an agentic RCE sink. Not a candidate.

---

### Root Cause 3 — Unvalidated git argv positional / CWE-88 (VULN-007)

Source pattern: `["git", "fetch"|"checkout"|"clone", <positional>]` where the
positional is an external string with no `^[0-9a-f]{7,40}$` check and no `--`
separator.
Sink pattern: `subprocess.run(["git", ...])`.

#### Instance 3.1 — `harness/local_harness/clone.py:75` `["git", "fetch", "--depth=1", "origin", commit_hash]`
- **Interpolated variable**: `commit_hash = parts[-1]` of `source_code_url`
  (`:15-18`), no SHA regex, no `--` separator, no `_reject_option_like`.
- **Origin trace**: benchmark ground-truth JSON (`BENCHMARK_DIR`), trusted-local
  today → reduced-scope defense-in-depth gap.
- **Verdict**: **CONFIRMED** → VULN-007 (already tracked).

#### Instance 3.2 — `harness/local_harness/clone.py:104` `["git", "checkout", commit_hash]`
- Same `commit_hash` as 3.1, same lack of validation.
- **Verdict**: **CONFIRMED** → VULN-007 (already tracked, same call site pair).

#### Instance 3.3 — `vulnhunter-agent/agent/clone.py` fetch/checkout (validated path)
- **Mitigation**: `_COMMIT_SHA_RE = ^[0-9a-f]{7,40}$` (`:28`) +
  `_reject_option_like` (`:31-41`, refuses leading `-`) + `--` separator +
  `_derive_repo_name` sanitization (`:44-53`). This is the safe contrast
  documented in the VULN-007 PoC.
- **Verdict**: **MITIGATED** — validation + option-rejection present. Not a candidate.

#### Instance 3.4 — `vulnhunter-agent/agent/issues_remote_report.py:128,233` `["git", "sparse-checkout", "set", "--no-cone", f"/{sparse_path}/*"]`
- **Interpolated variable**: `sparse_path = f"{source_owner}/{source_name}"`
  (`:107,210`), from `publish.destination_repo` (config-derived owner/repo).
- **Mitigation**: the positional is wrapped as `f"/{sparse_path}/*"` — it
  begins with `/`, so git cannot parse it as an option (options require a
  leading `-`). Origin is config (trusted), not attacker repo content.
  Receiver-type check: `sparse_path` is a config string, not a repo-content
  value.
- **Verdict**: **MITIGATED** — `/`-prefixed (non-option), config-derived. Not a candidate.

(All other `["git", ...]` call sites swept — `publish.py` push/init/add use
`publish.branch`/`rel_path` from config; `preflight.py` uses static flags or
`-C <top>`; `check-committed-test-naming.py` uses `-C repo_root`. None
interpolate external option-like positionals.)

---

### Root Cause 4 — Tautological host-match token leak (VULN-001)

Source pattern: `inject_token(repo_url, token, expected_host)` where
`expected_host` is derived from the same issue URL as `repo_url` (tautological)
instead of `config.github.host`.
Sink pattern: `inject_token` at `_url.py:114` (host compare) → `:123` (token embed).

#### Instance 4.1 — verify path: `vulnhunter-agent/agent/verify.py:188,194,306-314` → `clone.py:98,239`
- `host = next(iter(hosts))` where `hosts = {issue_host(u) for u in issue_urls}`
  (`:188,194`); `expected_host = host` (issue-URL-derived) → tautological.
  Flows to `clone_target_repo(..., github_token=scan_token, github_host=host)`
  (`:306-314`) → `inject_token` (`clone.py:98,239`). `config.github.host` is
  never referenced in `verify.py` (grep: zero matches).
- **Verdict**: **CONFIRMED** → VULN-001 (already tracked).

#### Instance 4.2 — `vulnhunter-agent/agent/publish.py:253-256` `inject_token(..., config.github.host)`
- **expected_host**: `config.github.host` (`:256`) — the safe form.
- **Verdict**: **MITIGATED** — bound to configured host. Not a candidate.

#### Instance 4.3 — `vulnhunter-agent/agent/issues_remote_report.py:108` `inject_token(..., config.github.host)`
- **expected_host**: `config.github.host` (`:108`). Config-bound.
- **Verdict**: **MITIGATED**. Not a candidate.

#### Instance 4.4 — `vulnhunter-agent/agent/issues_remote_report.py:211-212` `inject_token(..., config.github.host)`
- **expected_host**: `config.github.host` (`:212`). Config-bound.
- **Verdict**: **MITIGATED**. Not a candidate.

#### Instance 4.5 — `vulnhunter-agent/agent/__main__.py:908` scan path → `clone.py:98`
- **expected_host**: `config.github.host` (`:908`) forwarded to `shallow_clone`
  → `inject_token`. This is the safe scan-mode form explicitly contrasted in
  the VULN-001 PoC.
- **Verdict**: **MITIGATED** — scan mode binds to `config.github.host`. Not a candidate.

(All `inject_token` callers in production source accounted for: 5 direct
call sites; the only non-`config.github.host` path is the verify flow
[Instance 4.1 = VULN-001]. Test-file callers excluded as PoCs.)

---

### Root Cause 5 — Results-dir marker IDOR / no authenticity binding (VULN-002)

Source pattern: `results_dir_name` extracted from issue-body marker
(`_RE_RESULTS_DIR`) → `download_named_report` selection by directory name.
Sink pattern: `issues_remote_report.py:245-248` `rglob(results_dir_name)`.

#### Instance 5.1 — `verify_extract.py:88-95,142` → `verify.py:323` → `verify_resolve.py:236-249` → `issues_remote_report.py:245-264`
- Single contained flow. `vulnfix_key` (`verify_extract.py:142`) is extracted
  but never consumed in verify (grep `vulnfix` in `verify.py`: 0 matches) →
  no binding between report and finding.
- **Verdict**: **CONFIRMED** → VULN-002 (already tracked). No other consumer of
  the results-dir marker exists (grep `results_dir_name`/`_RE_RESULTS_DIR`:
  single producer in `verify_extract.py`, single consumer chain in
  `verify_resolve.py`/`issues_remote_report.py`). No new instance.

---

### Root Cause 6 — Hardcoded secrets (related-pattern sweep)

Pattern: `(api_key|apikey|secret|password|passwd|private_key|credential)\s*[:=]\s*["'][A-Za-z0-9]`
across `*.{py,toml,json,yaml,yml,env,cfg,ini}`.

#### All 22 matches
- `vulnhunter-agent/tests/fixtures/config_full.toml:10` `client_secret = "full-secret"` — **test fixture placeholder**.
- `vulnhunter-agent/tests/fixtures/config_minimal.toml:9` `client_secret = "minimal-secret"` — **test fixture placeholder**.
- Remaining 20 matches: all in `tests/` (`test_config.py`, `test_auth.py`,
  `test_main.py`, `test_build_settings.py`, `conftest.py`, `test_audit.py`) —
  dummy fixture values and assertions, no real credential material.
- Production secret handling (`agent/config.py`): `scan_token` /
  `VULNHUNT_GITHUB_SCAN_TOKEN` / `client_secret` are sourced from env vars and
  TOML at runtime; no literal secret is committed to source.
- **Verdict**: all **DEV-ONLY** (test fixtures / dummy values). 0 candidates.
  The only secret-related production finding is VULN-001 (token *leak* to a
  non-configured host), not a hardcoded-secret finding.

---

### Weak-crypto sweep (related pattern — no crypto finding among confirmed set)

No confirmed finding involves a cryptographic primitive, so this sub-sweep is
documented for completeness: grep for `hashlib`/`Crypto`/`cryptography`/`secrets`/`hmac`
in production source returns no KDF, cipher-mode, or entropy usage requiring
audit (the project delegates auth to GitHub OAuth / API tokens, no local
crypto primitives). **No instances. Not applicable.**

### Sanitizer-misuse sweep (related pattern)

The only sanitizer-adjacent finding is VULN-003's `CITATION_RE` group
`[^:()]+` (which admits `../`). All other path-validation regexes swept:
`_RE_RESULTS_DIR` (VULN-002, blocks `..`/`/`/`\` — traversal-free but
unbound), `VULN_ID_RE`/`vuln_re` (build_graph / validate-verification — safe),
`_COMMIT_SHA_RE`/`_reject_option_like` (agent clone — safe). No additional
mismatched-sanitizer call sites beyond VULN-003/004 (already tracked).

---

## Conclusion

**No new VULN-NNN findings.** Every distinct root cause discovered during
hunting has been fully enumerated across the full codebase:

- Root Cause 1 (path interpolation): 5 source instances — 3 confirmed
  (VULN-003/004/005), 2 mitigated by `VULN_ID_RE`/`vuln_re` validation.
- Root Cause 2 (over-broad LLM grant): 3 claude call sites — 1 confirmed
  (VULN-006/008), 2 mitigated (restricted read-only tools / no tool grant).
- Root Cause 3 (git argv CWE-88): 4 call sites — 2 confirmed (VULN-007,
  harness clone.py), 2 mitigated (agent clone.py validation;
  issues_remote_report `/`-prefixed config path).
- Root Cause 4 (token-leak host-match): 5 call sites — verify path confirmed
  (VULN-001), 4 mitigated (`config.github.host` bound).
- Root Cause 5 (results-dir IDOR): single contained flow (VULN-002).
- Root Cause 6 (hardcoded secrets): 22 matches, all dev-only test fixtures
  with placeholder values; 0 real secrets.

All rows have **Remaining = 0**. The sweep adds no new candidates requiring
the full Phase 2b/3a/3b pipeline. The 8 confirmed findings constitute the
complete, deduplicated finding set.
