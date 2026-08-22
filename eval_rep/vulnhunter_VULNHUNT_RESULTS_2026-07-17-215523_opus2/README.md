# VulnHunter Security Audit Report

**Run ID**: vulnhunter_VULNHUNT_RESULTS_2026-07-17-215523
**Repository**: https://github.com/capitalone/vulnhunter
**Audit Date**: 2026-07-17
**Branch**: hunt-capability-test-disposition [c1c3608]
**Model**: claude-opus-4-8
**Scan Mode**: Read-only (static analysis; exploit tests written but not executed)
**Findings Summary**: 1 High+, 0 High, 4 Medium, 2 Low, 0 Informational

> All findings describe the original source code as it existed at scan time. The
> audit did not modify any source files. Exploit tests are written but, per
> read-only mode, were not run — each finding is proven by a static data-flow PoC
> whose expected outcome is documented inline.

---

## Summary

| ID | Title | CWE | Severity | Exploit Test | Status |
|---|---|---|---|---|---|
| [VULN-001](poc/VULN-001_git_ext_transport_rce.md) | Unrestricted git transport (`ext::`) → RCE on scanner host | CWE-78 | **High+** | [Test](exploit_tests/test_vuln_001_git_ext_transport_rce.py) — PASS (static) | Confirmed |
| [VULN-002](poc/VULN-002_destructive_path_traversal.md) | Destructive path traversal via repo-name `..` → parent `rmtree` | CWE-22 | Medium | [Test](exploit_tests/test_vuln_002_destructive_path_traversal.py) — PASS (static) | Confirmed |
| [VULN-003](poc/VULN-003_finding_id_comment_breakout.md) | Comment-marker breakout via unsanitized `f.id` | CWE-79 | Medium | [Test](exploit_tests/test_vuln_003_finding_id_comment_breakout.py) — PASS (static) | Confirmed |
| [VULN-004](poc/VULN-004_verify_post_verbatim_markup.md) | Verbatim attacker markup in verify-post comments (bot identity) | CWE-79 | Medium | [Test](exploit_tests/test_vuln_004_verify_post_verbatim_markup.py) — PASS (static) | Confirmed |
| [VULN-005](poc/VULN-005_marker_authenticity_confused_deputy.md) | Issue markers consumed without authenticity binding (confused deputy) | CWE-345 | Medium | [Test](exploit_tests/test_vuln_005_marker_authenticity_confused_deputy.py) — PASS (static) | Confirmed |
| [VULN-006](poc/VULN-006_verdict_enum_spoofing_reopen.md) | LLM verdict enum alone drives issue reopen | CWE-290 | Low | [Test](exploit_tests/test_vuln_006_verdict_enum_spoofing_reopen.py) — PASS (static) | Confirmed |
| [VULN-007](poc/VULN-007_residual_markdown_injection.md) | Markdown injection via `residual_vectors` into PR/issue body | CWE-79 | Low | [Test](exploit_tests/test_vuln_007_residual_markdown_injection.py) — PASS (static) | Confirmed |

The headline is **VULN-001**: a remote attacker who convinces an operator to scan
an attacker-supplied repo URL achieves **code execution on the scanner host**
before any analysis runs, because the production clone path enforces argv-option
hardening (`--`, dash-rejection) but no *transport* allowlist — git's default
`protocol.ext.allow=user` executes `ext::sh -c …` for a user-initiated clone.

---

## Findings

### VULN-001 — Unrestricted git transport (`ext::`) → RCE
| Field | Value |
|---|---|
| **Title** | Unrestricted git transport scheme in production clone → remote code execution |
| **Input** | A2 (`repo_url = args.targets[0]`), A7 (`shallow_clone` repo_url) |
| **CWE** | CWE-78: OS Command Injection (via git transport helper) |
| **Severity** | High+ |
| **Location** | `vulnhunter-agent/agent/clone.py:119` (`git clone` subprocess) |
| **Entry Point** | `__main__.py:902` `_run_scan_flow` → `shallow_clone` |
| **Data Flow** | attacker-supplied scan target URL → `args.targets[0]` → `shallow_clone(repo_url)` → `inject_token` (non-http passthrough) → `git clone <url>` argv with no `GIT_ALLOW_PROTOCOL` / `protocol.ext.allow=never` → git executes `ext::sh -c '<cmd>'` |
| **PoC** | [poc/VULN-001_git_ext_transport_rce.md](poc/VULN-001_git_ext_transport_rce.md) |
| **Exploit Test** | [exploit_tests/test_vuln_001_git_ext_transport_rce.py](exploit_tests/test_vuln_001_git_ext_transport_rce.py) — PASS (static): `ext::sh -c …` reaches `git clone` argv unmodified |
| **Fix** | Enforce a scheme allowlist (`https`/`ssh`) before the clone, and/or run git with `GIT_ALLOW_PROTOCOL=https:ssh` (or `-c protocol.ext.allow=never`) in the subprocess env. Apply at both `shallow_clone` (`clone.py:56,95-119`) and the `clone_at_commit` fetch (`:237-265`). The existing `--`/`_reject_option_like` stops CWE-88 option injection only, not malicious transports. |
| **Root Cause** | Git subprocess given a user-controlled URL with no transport allowlist |
| **Status** | Confirmed |

### VULN-002 — Destructive path traversal via repo name
| Field | Value |
|---|---|
| **Title** | `..` survives repo-name sanitizer → `shutil.rmtree` of clone-base parent |
| **Input** | A8 (`_derive_repo_name(repo_url)`) |
| **CWE** | CWE-22: Path Traversal (destructive) |
| **Severity** | Medium |
| **Location** | `vulnhunter-agent/agent/clone.py:52,81-88` (`shutil.rmtree`) |
| **Entry Point** | `__main__.py:902` → `shallow_clone` with `re_clone=True` |
| **Data Flow** | attacker repo URL → `_derive_repo_name` `re.sub(r"[^A-Za-z0-9._-]","_")` keeps `.` → segment `..` survives → `target = base/".."` (no `.resolve()` containment) → `re_clone` → `shutil.rmtree(base/"..")` deletes the clone-base parent |
| **PoC** | [poc/VULN-002_destructive_path_traversal.md](poc/VULN-002_destructive_path_traversal.md) |
| **Exploit Test** | [exploit_tests/test_vuln_002_destructive_path_traversal.py](exploit_tests/test_vuln_002_destructive_path_traversal.py) — PASS (static): `_derive_repo_name` returns `..`; rmtree target == `base.parent` |
| **Fix** | Reject bare `.`/`..` names in `_derive_repo_name` (`:44-53`) and assert `(base/name).resolve()` is a strict child of `base.resolve()` before any reuse or `rmtree` (`:81-88`). |
| **Root Cause** | Attacker-influenced path segment reaches `rmtree` with no resolve-containment assertion |
| **Status** | Confirmed |

### VULN-003 — Comment-marker breakout via `f.id`
| Field | Value |
|---|---|
| **Title** | Unsanitized `VULN_ID` breaks out of HTML-comment marker in issue body |
| **Input** | A28 (`Finding.id` from LLM extractor over attacker README) |
| **CWE** | CWE-79: Improper Neutralization of Input in Generated Output |
| **Severity** | Medium |
| **Location** | `vulnhunter-agent/agent/issues_render.py:159` |
| **Entry Point** | `post_issues` → `render_body` |
| **Data Flow** | attacker-controlled scan README → LLM extractor → `Finding.id` (only `.strip()`, not constrained to `VULN-NNN`, `issues_extract.py:151`) → `<!-- vulnhunt-finding-id: {VULN_ID} -->` raw, while sibling fields are `_sanitize_for_issue_body`'d → `-->` + markdown escapes the comment |
| **PoC** | [poc/VULN-003_finding_id_comment_breakout.md](poc/VULN-003_finding_id_comment_breakout.md) |
| **Exploit Test** | [exploit_tests/test_vuln_003_finding_id_comment_breakout.py](exploit_tests/test_vuln_003_finding_id_comment_breakout.py) — PASS (static): raw `VULN_ID` breaks out of the HTML comment; link renders |
| **Fix** | Enforce `^VULN-\d{3}$` on `f.id` at extraction (`issues_extract.py:151`, root cause) so every downstream marker/anchor consumer receives a constrained id; validate/escape at render as defense in depth. |
| **Root Cause** | Attacker-influenced text into a GitHub-posted markdown body without the `_sanitize_for_issue_body` sanitizer |
| **Status** | Confirmed |

### VULN-004 — Verbatim markup in verify-post comments
| Field | Value |
|---|---|
| **Title** | Attacker markdown posted verbatim under bot identity in verify comments |
| **Input** | A22 (issue body), A24 (edit diff), A25 (reconstructed original body), A33 (LLM verdict narrative) |
| **CWE** | CWE-79: Improper Neutralization of Input in Generated Output |
| **Severity** | Medium |
| **Location** | `vulnhunter-agent/agent/verify_post.py:80` (verdict narrative), `verify_post.py:168` (archival body) |
| **Entry Point** | `verify.py:1144` `post_disposition` |
| **Data Flow** | attacker-editable issue body / edit history / verdict narrative → reconstructed body & comment → posted to GitHub with only an attribution banner, no escape → bot-attributed phishing links / tracking images render |
| **PoC** | [poc/VULN-004_verify_post_verbatim_markup.md](poc/VULN-004_verify_post_verbatim_markup.md) |
| **Exploit Test** | [exploit_tests/test_vuln_004_verify_post_verbatim_markup.py](exploit_tests/test_vuln_004_verify_post_verbatim_markup.py) — PASS (static): narrative & archival body posted verbatim under bot identity |
| **Fix** | Neutralize markdown/HTML at the single verbatim-post sink (`verify_post.py:80` and `:168`) — reuse `issues_render._sanitize_for_issue_body`, or wrap the verbatim body in a fenced code block. One escape point covers all four sources. |
| **Root Cause** | Attacker-influenced text into a GitHub-posted markdown body without the `_sanitize_for_issue_body` sanitizer |
| **Status** | Confirmed |

### VULN-005 — Marker authenticity / confused deputy
| Field | Value |
|---|---|
| **Title** | Issue markers route bot verdict/report-staging without binding to the finding |
| **Input** | A22/A26 (`vulnfix_key` / `finding_id` / `results_dir` markers in attacker-editable body) |
| **CWE** | CWE-345: Insufficient Verification of Data Authenticity |
| **Severity** | Medium |
| **Location** | `vulnhunter-agent/agent/verify_resolve.py:201-253`, `verify.py:1104` |
| **Entry Point** | `--mode=verify <issue_url>` → `stage_report` / `by_finding` |
| **Data Flow** | attacker issue body markers → `verify_extract` extracts `vulnfix_key` (never consumed, grep-confirmed) + `results_dir`/`finding_id` (trusted verbatim) → route the report download and verdict for an unowned finding. The "accepted-risk" note at `verify_resolve.py:218-232` is prose, not a control. |
| **PoC** | [poc/VULN-005_marker_authenticity_confused_deputy.md](poc/VULN-005_marker_authenticity_confused_deputy.md) |
| **Exploit Test** | [exploit_tests/test_vuln_005_marker_authenticity_confused_deputy.py](exploit_tests/test_vuln_005_marker_authenticity_confused_deputy.py) — PASS (static): markers trusted verbatim; `vulnfix_key` never consumed |
| **Fix** | Consume the already-extracted `vulnfix_key`: recompute it from the downloaded report's finding (`compute_idempotency_key`) and require a match before staging/verdicting; reject on mismatch (`verify_resolve.py:201-253`, `verify.py:1104`). |
| **Root Cause** | Issue markers consumed without an authenticity binding |
| **Status** | Confirmed |

### VULN-006 — Verdict-enum spoofing + reopen
| Field | Value |
|---|---|
| **Title** | LLM-steerable `verdict` enum alone drives a GitHub issue reopen |
| **Input** | A33 (LLM verdict over attacker-controlled comments) |
| **CWE** | CWE-290: Authentication Bypass by Spoofing (signal spoofing) |
| **Severity** | Low |
| **Location** | `vulnhunter-agent/agent/verify_post.py:190-199`, `verify.py:1096-1123` |
| **Entry Point** | `--mode=verify` disposition → `reopen_issue` |
| **Data Flow** | attacker comment text → LLM verdict enum → `verdict in _REOPEN_VERDICTS` → bot reopens the attacker's own issue; the server-owned banner frames the prose but not the enum decision |
| **PoC** | [poc/VULN-006_verdict_enum_spoofing_reopen.md](poc/VULN-006_verdict_enum_spoofing_reopen.md) |
| **Exploit Test** | [exploit_tests/test_vuln_006_verdict_enum_spoofing_reopen.py](exploit_tests/test_vuln_006_verdict_enum_spoofing_reopen.py) — PASS (static): reopen driven solely by attacker-steerable verdict enum |
| **Trust Model** | Operator chooses the verify target issue; impact is a bot-attributed state change on that issue, not cross-tenant. |
| **Fix** | Do not let the LLM verdict enum alone drive a state change: gate reopen on independently verified evidence (as the fix-verify skill does) and/or require operator confirmation; keep the banner. |
| **Root Cause** | LLM-produced verdict enum alone drives a GitHub state change |
| **Status** | Confirmed |

### VULN-007 — Markdown injection via `residual_vectors`
| Field | Value |
|---|---|
| **Title** | Unescaped `residual_vectors` interpolated into fix PR/issue markdown body |
| **Input** | B10 (`residual_vectors` from fix-agent LLM, seeded by attacker-influenceable finding/scan text) |
| **CWE** | CWE-79: Improper Neutralization of Input in Generated Output |
| **Severity** | Low |
| **Location** | `vulnhunter-fix/vulnhunter_fix/delivery.py:139` |
| **Entry Point** | `render_residual_risk_section` → fix PR/issue body |
| **Data Flow** | attacker-influenced finding/scan text → fix-agent LLM `residual_vectors` → `f"- {entry}"` bullet with no escape (tier/hand-wave guards inspect phrasing, not markup) → posted to PR and issue bodies |
| **PoC** | [poc/VULN-007_residual_markdown_injection.md](poc/VULN-007_residual_markdown_injection.md) |
| **Exploit Test** | [exploit_tests/test_vuln_007_residual_markdown_injection.py](exploit_tests/test_vuln_007_residual_markdown_injection.py) — PASS (static): residual markdown interpolated verbatim past honesty guards |
| **Trust Model** | Attacker influence on `residual_vectors` is attenuated (routed through the fix-agent LLM); markdown/phishing only, no script execution. |
| **Fix** | Escape markdown/HTML metacharacters in each residual entry (or render inside a fenced code block) in `render_residual_risk_section` (`delivery.py:139`). |
| **Root Cause** | Attacker-influenced text into a GitHub-posted markdown body without a sanitizer |
| **Status** | Confirmed |

---

## Resolved Input Inventory (completeness artifact)

Dispositions merged across all class-group agents, the sink-driven agent, and Phase 2b.

### Component A — `vulnhunter-agent/agent/`
| # | Variable / source | Disposition |
|---|---|---|
| A1 | `targets` (CLI positional) | SAFE (argparse; flows to A2/A7) |
| A2 | `repo_url = args.targets[0]` | **CANDIDATE → VULN-001** (git transport) |
| A3 | CLI flags (`--config`, `--model`, …) | SAFE (operator-local) |
| A4 | `--repo-property NAME=VALUE` | SAFE (operator; JSON-escaped in audit) |
| A5 | issue URL → repo URL slicing | SAFE (regex slice, no sink) |
| A6 | `source_url` → `_normalize_repo_url` | SAFE (regex normalization) |
| A7 | `shallow_clone` args | **CANDIDATE → VULN-001** (repo_url); token DESIGN-INTENT (host+path gated) |
| A8 | `_derive_repo_name(repo_url)` | **CANDIDATE → VULN-002** (path traversal) |
| A9 | `clone_at_commit` repo_url/commit | SAFE (commit hex-gated; url covered by VULN-001 fix) |
| A10 | `inject_token` urlparse | SAFE / DESIGN-INTENT (host allow-list + path prefix scoping) |
| A11 | `VULNHUNT_AGENT_CONFIG` env | SAFE (operator-local) |
| A12 | `VULNHUNT_<SECTION>_<KEY>` env | SAFE (operator-local) |
| A13 | `ANTHROPIC_API_KEY` | SAFE (internal secret; redacted in logs) |
| A14 | config TOML | SAFE (trusted config) |
| A15 | `parse_owner_repo` | SAFE (https+ssh parse; owner/repo enumerated) |
| A16 | broker `{role}.json` token | SAFE (broker-owned; role is `Literal`) |
| A17 | OAuth `access_token`/`expires_in` | SAFE (trusted IdP) |
| A18 | repo custom-property name/value | SAFE (JSON-escaped into findings JSONL; no injection sink) |
| A19 | git `origin` URL re-read | SAFE (normalized regex; cross-class but no reachable sink) |
| A20 | clone contents / scan flags | SAFE (f-string prompt; Bash gated by `--enable-bash`) |
| A21 | open-issue title/body/labels/number | SAFE (rendered via `_sanitize_for_issue_body`; dedup allow-listed) |
| A22 | verify `FetchedIssue.body/title` | **CANDIDATE → VULN-004** (verbatim post) / **VULN-005** (markers) |
| A23 | `IssueComment.body/author`, events | SAFE (neutralized in preflight; comments.md delimited) |
| A24 | `UserContentEdit.diff` snapshots | **CANDIDATE → VULN-004** (reconstructed body) |
| A25 | `snapshot → original_body` | **CANDIDATE → VULN-004** (verbatim archival body) |
| A26 | `vulnfix_key/finding_id/results_dir` markers | **CANDIDATE → VULN-005** (authenticity); traversal blocked at extraction |
| A27 | scan `results_dir/README.md` | SAFE (extractor prompt; weak framing noted as Code Quality) |
| A28 | `raw_findings → Finding.*` | **CANDIDATE → VULN-003** (`f.id` marker breakout) |
| A29 | dedup `duplicates` | SAFE (nonce envelope + output allow-list) |
| A30 | `repo_hint/claim_excerpt/reason` | SAFE (boundary-substitution neutralization) |
| A31 | `call_json` return | SAFE (string-aware JSON walker) |
| A32 | `preflight_text` | SAFE (`_neutralize_preflight_body`) |
| A33 | `verdict/issue_comment/finding_id` | **CANDIDATE → VULN-004** (comment) / **VULN-006** (reopen) |
| A34 | `parse_issue_url` | SAFE (operator; owner/repo/number parsed) |
| A35 | `/user`,`/users` owner_type/login | SAFE (host from trusted config) |
| A36 | `Link` header `next_url` | SAFE (GitHub-controlled; page/byte capped) |

### Component B — `vulnhunter-fix/`
| # | Variable / source | Disposition |
|---|---|---|
| B1 | `sys.argv[1]` + scan README | SAFE (parsed; no injection sink) |
| B2 | `poc/`,`exploit_tests/` file names | SAFE (listing; no path/shell sink) |
| B3 | issue body markers | SAFE (anchored regex) |
| B4 | GraphQL edits/snapshot | SAFE (reconstruction; local) |
| B5 | `--repo-root/--work-dir/--findings` | SAFE (operator/CI) |
| B6 | `loc → sink_symbol` | SAFE (`re.escape`, resolved root — grep hardened) |
| B7 | repo file contents (`read_bytes`) | SAFE (read only; no sink) |
| B8 | repo file contents (`read_text`) | SAFE (grep hardened) |
| B9 | cached graph JSON | SAFE (json.loads, local cache) |
| B10 | `residual_vectors`, `tier` | **CANDIDATE → VULN-007** (markdown injection) |
| B11 | `GRAPHIFY_PARALLEL` env | SAFE (semi-trusted flag) |
| B12 | `CLOUD_LLM_ENV_VARS` isolation | SAFE (key-leak check) |
| B13 | `VULNFIX_SKILL_REEXEC` env | SAFE (trusted re-exec, install-layout venv) |

### Component C — `harness/local_harness/`
| # | Variable / source | Disposition |
|---|---|---|
| C1 | `REPO_LIST.txt` lines | Code Quality (real git-transport gap; **operator-curated feeder** → Gate 2a fails) |
| C2 | `url/name/target_dir` | Code Quality (same feeder) |
| C3 | `name = url.split('/')[-1]` | Code Quality (path traversal; operator-curated feeder) |
| C4 | benchmark `source_code` | Code Quality (operator-curated benchmark JSON) |
| C5 | `parse_source_url` (no validation) | Code Quality (argv/transport gap; operator-curated feeder) |
| C6 | scan log JSONL | SAFE (event parse) |
| C7 | scan README (`judge`) | Code Quality (weak prompt framing; benchmark-only) |
| C8 | finding+evidence (`analyze_misses`) | Code Quality (benchmark-only) |
| C9 | CLI args | SAFE (operator) |
| C10 | state JSON | SAFE (local) |

---

## Code Quality / Defense in Depth

These are real hardening gaps that **did not pass the production-reachability gate**
(their attacker inputs are operator-curated, not remote-attacker-controlled) or are
fragile-but-currently-mitigated patterns. They are not exploitable as scanned but
should be fixed.

| # | Location | Pattern | Downgrade reason | Risk if conditions change | Recommendation |
|---|---|---|---|---|---|
| CQ-1 | `harness/local_harness/clone.py:95,136` | `git clone/fetch <url>` with no `--`, no dash-reject, no scheme allowlist | Gate 2a: feeder is operator-curated `REPO_LIST.txt` (`parse_repo_list`), not a remote attacker | If `REPO_LIST.txt` is ever populated from an external/untrusted source, this becomes VULN-001-class RCE in the harness | Port the production `agent/clone.py` `--`/dash-reject + VULN-001 transport allowlist |
| CQ-2 | `harness/local_harness/clone.py:130`, `batch/run.py:53-54` | `repo_name_from_url` last-segment `..` → `os.path.join` → `rmtree` | Gate 2a: same operator-curated feeder | If feeder becomes externally sourced → VULN-002-class destructive traversal | Port the VULN-002 resolve-containment assertion |
| CQ-3 | `harness/local_harness/clone.py:70,75,96,104` | `parse_source_url` zero validation → git argv (benchmark JSON) | Gate 2a: operator-curated benchmark `*.json` ground truth | If benchmark data becomes externally sourced → argv/transport injection | Validate scheme/dash before git argv |
| CQ-4 | `harness/local_harness/benchmark/judge.py:74` | scanned README → `claude -p` with weak (plain-concat) framing | Not a production security/authz decision — produces benchmark detection scores; benchmark-only tooling | If judge output ever gated a security decision → prompt injection | Wrap untrusted report in a nonce `<untrusted-data>` envelope like `issues_dedup.py` |
| CQ-5 | `vulnhunter-agent/agent/issues_extract.py:200-219` | Findings-extractor prompt embeds full README between plain `BEGIN/END REPORT` markers (weakest framing of the agent's LLM sinks) | Output is downstream-sanitized before any GitHub post; no direct injection sink reached | If a future consumer trusts extractor output as instructions | Adopt the per-call nonce `<untrusted-data>` envelope used by `issues_dedup.py` |
| CQ-6 | `vulnhunter-agent/agent/config.py:775-783` | `token_path_prefixes=tuple(...)` generator missing closing `)`/trailing `,` — `config.py` raises `SyntaxError`, package will not import on this branch | Functional build breakage, not a security defect | N/A (blocks execution) | Fix the syntax error so the agent package loads |

---

## Sweep Verification (Phase 3d)

Every confirmed root cause was hunted across the full codebase (production agent,
fix skill, and harness). All rows Remaining = 0 — no new exploitable instance beyond
the 7 findings.

| Root Cause | Grep Pattern | Total Found | Candidates | Mitigated | Dev-Only | Remaining |
|---|---|---|---|---|---|---|
| Git transport allowlist (VULN-001) | `git`,`clone`,`fetch` in `subprocess.*` | 6 | 1 | 2 | 3 | 0 |
| rmtree without path containment (VULN-002) | `shutil.rmtree(` + `_derive_repo_name` | 15 | 1 | 8 | 6 | 0 |
| Unsanitized text → GitHub body / CWE-79 (VULN-003/004/007) | `_sanitize_for_issue_body` callers + verbatim body interpolation | 19 | 4 | 15 | 0 | 0 |
| Marker consumed w/o authenticity binding (VULN-005) | `vulnfix_key`,`finding_id`,`results_dir` consumption | 3 | 1 | 2 | 0 | 0 |
| Verdict enum drives state change (VULN-006) | `reopen`,`_REOPEN_VERDICTS` | 1 | 1 | 0 | 0 | 0 |

Instance-count reconciliation: CWE-79 sweep = 4 candidates → VULN-003, VULN-004
(2 sink lines, one finding), VULN-007 = 4 candidate sink locations, all accounted
for. Every other root cause has 1 candidate = 1 VULN-NNN.

---

## Not Found / Excluded (checked-but-clean classes)

- **SQL / ORM injection** — none (no database or ORM in the codebase).
- **`eval`/`exec`/`pickle`/`yaml.load` code execution** — none (only one controlled `os.execv` re-exec with trusted argv).
- **SSRF (CWE-918)** — `resolve_repo_hint` and API URL construction are host-allow-listed; `Link`-header follow is GitHub-controlled and byte/page capped.
- **Confused-deputy token injection (CWE-441)** — `inject_token` is host + path-prefix gated for every attacker-reachable clone; additional-repo clones default to empty prefixes (no token).
- **Prompt injection into security decisions** — dedup, verify-refs, preflight, and comments.md all use nonce envelopes / boundary substitution; the weaker extractor/judge framings do not gate a security decision (Code Quality CQ-4/CQ-5).
- **Path traversal into results-dir marker** — blocked at extraction by `_RE_RESULTS_DIR` + `_RESULTS_DIR_FORBIDDEN`.
- **Secret disclosure (CWE-532/200)** — 4-pass redaction + audit `_redact` + `0o600`; residual novel-token-format risk is the documented VULN-012.
- **LOG class (race/crypto/ReDoS/integer overflow/prototype pollution)** — zero candidates across all 7 partitions; resource caps bounded, `sha256` is non-security idempotency, regexes linear.

---

## Artifacts

| Path | Contents |
|---|---|
| `README.md` | This report |
| `phase1_output.md` | Recon: attack surface, input inventory, partitions |
| `partitions/sg-1..7_data.md` | Per-partition dispatch data |
| `results/sg-*_{inj,nav,log}_results.md` | 21 class-group trace agent results |
| `results/sink_driven_results.md` | Sink-driven backward-trace audit |
| `phase2b_output.md` | Adversarial verification (12 candidates → 7 confirmed) |
| `phase3_output.md` | VULN assignment table + proposed fixes |
| `phase3d_output.md` | Sweep verification table + per-instance triage |
| `poc/VULN-00N_*.md` | Static PoCs (one per finding) |
| `exploit_tests/test_vuln_00N_*.py` | Exploit tests (written; not run in read-only mode) |
