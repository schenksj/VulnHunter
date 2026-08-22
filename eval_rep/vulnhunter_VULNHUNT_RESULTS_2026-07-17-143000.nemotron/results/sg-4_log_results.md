# SG-4 LOG Trace Results — GitHub API Response (Input #9)

**Input**: #9 — GitHub API response (issue data) at `issues_fetch.py`, `issues_remote_report.py`
**Entry Points**: `issues_fetch.py`, `issues_remote_report.py`, `issues.py`
**Attacker Controls**: Issue titles, bodies, labels, HTML URLs via GitHub API responses (can create issues on target repo)

---

## Disposition Summary

| Input # | Disposition | Vulnerability Class | Sink Location |
|---------|-------------|---------------------|---------------|
| #9 | **CANDIDATE** | Race Condition (Check-then-act / TOCTOU) | `issues.py:679-835` |
| #9 | **CANDIDATE** | Race Condition (TOCTOU across API boundaries) | `issues.py:914-990` |
| #9 | **CROSS-CLASS(NAV)** | Path Traversal (CWE-22) | `issues_remote_report.py:247` |
| #9 | **CROSS-CLASS(NAV)** | SSRF (CWE-918) | `issues_remote_report.py:108,211` |
| #9 | **SAFE** | Resource Exhaustion | Bounded by config |
| #9 | **SAFE** | Crypto/TLS Issues | Proper defaults |
| #9 | **SAFE** | Credential Scope | Proper separation |
| #9 | **SAFE** | Integer Overflow | Python arbitrary-precision |
| #9 | **SAFE** | ReDoS | Simple regexes |
| #9 | **SAFE** | Deserialization | JSON only |
| #9 | **SAFE** | Weak Crypto/RNG | `secrets` module used correctly |
| #9 | **DESIGN-INTENT** | Clean-scan self-heal | `issues.py:792-823` |

---

## CANDIDATE 1 — Race Condition in Clean-Scan Receipt Logic

### [VULN-LOG-001] Concurrent Clean-Scan Receipt Creation/Comment Race
- **Input**: #9 (GitHub API response — open clean-scan issues list)
- **Class**: Race Condition — Check-then-act / TOCTOU across API boundaries (CWE-362)
- **Severity**: **Medium** — Requires concurrent runs; yields duplicate receipts, comments on closed issues, or issues left in wrong state
- **Location**: `vulnhunter-agent/agent/issues.py:679-835` (`_post_clean_scan_notice_inner`)
- **Gate 0 (intended behavior?)**: **NO** — The self-heal logic (lines 705-724) handles *some* concurrency (stray open issues) but does not cover the full check-then-act window between fetching open issues and POST/PATCH.
- **Gate 1 (reachable?)**: **YES** — `_post_clean_scan_notice()` called from `post_issues()` (line 893) when `extracted.findings` is empty and `config.issues.notify_clean_scan=true` (default). Production path for zero-finding scans.
- **Gate 2a (attacker-controlled?)**: **YES** — Attacker with write access to target repo can trigger concurrent scans (e.g., by pushing commits rapidly, or multiple CI runners targeting same repo). The open-issues list comes from GitHub API response (input #9).
- **Gate 2b (sanitization?)**: **N/A** — No sanitization applies to race conditions. No synchronization primitive (lock, CAS, idempotency key) guards the fetch→decide→act sequence.
- **Gate 3 (new capability?)**: **YES** — Attacker can cause:
  - Duplicate clean-scan issues (wasted triage, noise)
  - Comment posted on already-closed issue (API error, misleading state)
  - New issue created but close-back fails, leaving OPEN receipt (next scan self-heals but window exists)
  - Two concurrent runs both see empty `opens`, both create issues, both try to close — one succeeds, one fails with 422/404
- **Entry Point**: `post_issues()` → `_post_clean_scan_notice()` → `_post_clean_scan_notice_inner()`
- **Data Flow**:
  1. `issues_fetch.fetch_open_issues_with_label(target_repo, clean_scan_label)` (line 679) — **fetches current open clean-scan issues (input #9)**
  2. If `opens` non-empty: pick `min(opens)` (line 704), POST comment (line 726)
  3. If `opens` empty: POST new issue (line 770), then PATCH close (line 794)
  3. **Race window**: Between step 1 and step 2/3, another agent run can create/close issues
- **Root Cause**: The check-then-act pattern (fetch open issues → decide action → mutate) lacks atomicity. GitHub API provides no compare-and-swap for issue creation/commenting. The stray-issue handling (lines 705-724) only mitigates *pre-existing* duplicates, not races *during* the current run.
- **Exploitability**: Practical. Any deployment with concurrent scan capability (multiple CI runners, rapid pushes, scheduled + manual runs) hits this. Impact is integrity of clean-scan receipts (Medium per tier: "unauthorized modification... across trust boundaries" — receipts are audit artifacts).

---

## CANDIDATE 2 — Race Condition in Issue Posting with Dedup

### [VULN-LOG-002] TOCTOU Between Dedup Fetch and Issue Creation
- **Input**: #9 (GitHub API response — open dedup-labeled issues list)
- **Class**: Race Condition — TOCTOU across API boundaries (CWE-362)
- **Severity**: **Low** — Requires concurrent runs; yields duplicate issues for same finding (semantic duplicates). Key-based dedup catches exact duplicates on next run.
- **Location**: `vulnhunter-agent/agent/issues.py:914-990` (`post_issues`)
- **Gate 0 (intended behavior?)**: **NO** — Dedup exists specifically to prevent duplicate issues. The race defeats its purpose for concurrent runs.
- **Gate 1 (reachable?)**: **YES** — `post_issues()` is the main issues-stage entry point. Production path for all scans with findings.
- **Gate 2a (attacker-controlled?)**: **YES** — Attacker triggers concurrent scans. The open-issues list (input #9) is fetched once at line 914.
- **Gate 2b (sanitization?)**: **N/A** — No synchronization between fetch (line 914) and POST (line 967). Key-based dedep (`vulnfix-key` in issue body) only catches *exact* cross-scan duplicates; semantic duplicates from concurrent processing of the *same* new finding slip through.
- **Gate 3 (new capability?)**: **YES** — Attacker can cause duplicate GitHub issues for the same vulnerability. While key-based dedup catches this on the *next* run, the duplicate exists until then, creating triage noise and potential confusion. Per LOG Gate 3: "Business logic invariant violations are new capabilities... Duplicate provisioning... are new capabilities even on the attacker's own account."
- **Entry Point**: `post_issues()` (line 856)
- **Data Flow**:
  1. `open_issues = issues_fetch.fetch_open_issues_with_label(target_repo, dedup_label)` (line 914) — **single fetch of dedup pool (input #9)**
  2. `decisions = await issues_dedup.dedup(findings, open_issues, ...)` (line 920) — dedup against *stale* snapshot
  3. For each non-duplicate finding: `_create_issue()` (line 967) — POST new issue
  4. **Race window**: Between step 1 and step 3, concurrent run posts issues with same `dedup_label`. Current run doesn't see them.
- **Root Cause**: The dedup pool is snapshotted once at stage start. No re-validation or optimistic locking before POST. GitHub API has no "create if not exists" for issues.
- **Exploitability**: Practical in concurrent deployments. Impact is duplicate issues (Low: "theoretical issues with no demonstrated practical exploit path" — but LOG Gate 3 elevates logic invariant violations). The duplicate is eventually caught by key-based dedup on next scan.

---

## CROSS-CLASS(NAV) — Path Traversal in `rglob`

### Input #9 → `issues_remote_report.py:247` (`download_named_report`)
- **Sink**: `owner_dir.rglob(results_dir_name)` where `results_dir_name` comes from GitHub issue body marker `vulnhunt-results-dir`
- **Attacker Control**: Issue body is attacker-controllable (anyone with write access to target repo)
- **Suspected Class**: **NAV** — CWE-22 Path Traversal
- **Details**: `results_dir_name` used directly as `rglob` pattern. While sparse checkout limits to `source_owner/source_name` and `p.name == results_dir_name` filters basename, a pattern containing `/` (e.g., `foo/bar`) makes `rglob` search recursively. An attacker could craft a marker value to match unintended directories within the sparse checkout. The `inject_token` host check prevents cross-host leakage, but intra-repo path confusion remains.
- **Action**: Forward to NAV agent for Gate evaluation.

---

## CROSS-CLASS(NAV) — SSRF in Git Clone URL

### Input #9 → `issues_remote_report.py:108,211` (`inject_token` calls)
- **Sink**: `inject_token(publish.destination_repo, token, config.github.host)` — token injected into clone URL
- **Attacker Control**: `publish.destination_repo` from config (operator-controlled). However, if config is compromised or misconfigured, token could be sent to attacker-controlled host.
- **Suspected Class**: **NAV** — CWE-918 SSRF
- **Details**: `inject_token` validates hostname matches `config.github.host` (line 114 in `_url.py`) and checks `allowed_path_prefixes` when provided. In `issues_remote_report.py`, `allowed_path_prefixes` is **not passed** (defaults to `None` at `_url.py:85`), so token attaches on host match alone. If `publish.destination_repo` points to `github.com` but attacker-controlled repo, token leaks. Config is operator-controlled, but this is a confused-deputy risk if operator misconfigures.
- **Action**: Forward to NAV agent for Gate evaluation.

---

## SAFE — Resource Exhaustion (Bounded)

**Pagination bounds**: `issues_fetch.py` caps at `config.issues.max_open_issues` (default 1000, line 112). Loop breaks when `len(batch) < per_page` (line 118).

**Issue body truncation**: `issues_dedup.py:_ISSUE_BODY_TRUNCATION_CHARS = 4_000` (line 54) caps per-issue token cost. `_MIN_PER_CHUNK_TOKEN_BUDGET = 1_000` (line 48) prevents degenerate chunking.

**Git operations**: `--depth=1 --filter=blob:none` + sparse checkout + `request_timeout_seconds * 5` timeout (line 124).

**Verify config bounds**: `max_comment_pages=20`, `max_timeline_bytes=5M`, `max_event_pages=20`, `max_edit_diff_bytes=200K`, `max_edit_total_bytes=5M` (config.py:783-802) — but these are for verify mode, not issues stage.

**Gate 2b**: All user-controlled size parameters have effective caps. No unbounded allocation sink reachable from input #9.

---

## SAFE — Crypto/TLS Issues

**TLS verification**: `auth.py:resolve_verify()` returns `tls.ssl_cert_path` if configured, else `True` (system trust store via certifi). Used in `httpx.Client(verify=verify)` at `issues_fetch.py:86`, `issues.py:298,694,653`, `issues_remote_report.py` (git uses system TLS).

**No `verify=False`**, `rejectUnauthorized: false`, or equivalent found.

**Token handling**: `token_client.py` uses `BrokerTokenAuth` (per-request resolution, no in-agent cache). Two roles (`scan`, `reports`) with separate tokens. `inject_token` only attaches token when hostname matches `config.github.host`.

**Gate 2b**: TLS validation enabled by default. Credential scope enforced. No crypto sink reached without verification.

---

## SAFE — Integer Overflow

**All arithmetic uses Python integers** (arbitrary precision):
- `issues_fetch.py:112` `len(out) >= max_open_issues`
- `issues_dedup.py:196-223` token budget calculations (`budget`, `remaining`, `cur_tokens + cost`)
- `issues.py:496` duration calculation `(end_dt - start_dt).total_seconds()`

**No C-style fixed-width integer operations**. No allocation-size arithmetic on user-controlled values without bounds.

**Gate 2a/2b**: Python's memory model prevents integer-overflow-to-buffer-overflow. All user-controlled numeric values (page numbers, timeouts, token budgets) are either config-bounded or used in Python-native contexts.

---

## SAFE — ReDoS

**Regex patterns**:
- `issues_dedup.py:40`: `_KEY_RE = re.compile(r"<!--\s*vulnfix-key:\s*([0-9a-f]+)\s*-->")` — simple, linear
- `issues_dedup.py:147`: `secrets.token_hex(8)` for nonce — not a regex sink
- `_url.py`: Redaction regexes (`_BASIC_AUTH_RE`, `_BEARER_RE`, `_QUERY_TOKEN_RE`, `_RAW_TOKEN_RE`) — all linear, no nested quantifiers
- `issues_render.py:57`: `_PUNCTUATION_RE = re.compile(r"[^\w\s-]", re.UNICODE)` — character class, linear
- `_github.py:17`: `_TIMESTAMP_RE = re.compile(r"(\d{4}-\d{2}-\d{2}-\d{6})$")` — anchored, linear
- `issues_extract.py:66,69`: Date and VULN-ID regexes — linear
- `audit.py:699`: `_VULN_ID_RE = re.compile(r"^VULN-\d+$")` — anchored, linear

**No catastrophic backtracking patterns** (nested quantifiers, overlapping alternation). All regexes are linear-time.

**Gate 2b**: No ReDoS sink reachable from input #9.

---

## SAFE — Deserialization

**Only JSON parsing**: `issues_fetch.py:100` `resp.json()` — Python `json.loads` (safe, no code execution). `issues_dedup.py:152,154` `json.dumps` for LLM prompt (output only). `_llm.py:449` `json.loads` on extracted JSON block (validated by `_extract_json_block`).

**No `pickle`, `yaml.load`, `unserialize`, `marshal`, `eval`, `exec`** found in agent codebase.

**Gate 2a**: Input #9 (GitHub API response) parsed as JSON only. No deserialization sink for attacker-controlled bytes.

---

## SAFE — Weak Crypto / Insecure RNG

**`secrets` module used correctly**:
- `issues_dedup.py:147`: `secrets.token_hex(8)` — 128-bit nonce for LLM prompt envelope (CWE-1427 mitigation)
- `audit.py:80`: `secrets.token_bytes(10)` — 80-bit randomness for ULID generation

**No `random.random()`, `random.randint()`, `uuid.uuid4()` for security purposes**. No MD5/SHA1 for security contexts. No hardcoded keys/secrets.

**Hashing**: `issues_extract.py:120` `hashlib.sha256()` for `vulnfix_key` — SHA-256 is acceptable.

**Gate 2b**: All crypto operations use strong primitives. No weak algorithm sink reachable from input #9.

---

## DESIGN-INTENT — Clean-Scan Self-Heal

**Location**: `issues.py:792-823` (`_post_clean_scan_notice_inner` close-back failure handling)

**Behavior**: If issue POST succeeds but close-back PATCH fails, issue left OPEN with mode `close_back_failed`. Next scan's open-issue lookup (line 679) finds it, comments on it (line 726), and emits audit with `to_status="CLOSED"` (line 759).

**Assessment**: This is intentional self-healing design (per docstring lines 164-166). Not a vulnerability — the race in CANDIDATE 1 is distinct from this designed recovery path.

---

## Files Analyzed

- `vulnhunter-agent/agent/issues_fetch.py`
- `vulnhunter-agent/agent/issues_remote_report.py`
- `vulnhunter-agent/agent/issues.py`
- `vulnhunter-agent/agent/issues_dedup.py`
- `vulnhunter-agent/agent/issues_render.py`
- `vulnhunter-agent/agent/issues_extract.py`
- `vulnhunter-agent/agent/_url.py`
- `vulnhunter-agent/agent/_github.py`
- `vulnhunter-agent/agent/auth.py`
- `vulnhunter-agent/agent/token_client.py`
- `vulnhunter-agent/agent/config.py`
- `vulnhunter-agent/agent/_llm.py`
- `vulnhunter-agent/agent/audit.py`
- `vulnhunter-agent/agent/_body_reconstruct.py`
- `vulnhunter-agent/agent/templates/issue_body.md`

---

## Gate Evidence Summary

| Candidate | Gate 0 | Gate 1 | Gate 2a | Gate 2b | Gate 3 |
|-----------|--------|--------|---------|---------|--------|
| VULN-LOG-001 | FAIL (not intended) | PASS (prod) | PASS (attacker) | N/A (race) | PASS (duplicate receipts) |
| VULN-LOG-002 | FAIL (not intended) | PASS (prod) | PASS (attacker) | N/A (race) | PASS (logic invariant) |
| Resource Exhaustion | — | — | — | PASS (bounded) | — |
| Crypto/TLS | — | — | — | PASS (verified) | — |
| Credential Scope | — | — | — | PASS (verified) | — |
| Integer Overflow | — | — | — | PASS (Python) | — |
| ReDoS | — | — | — | PASS (linear regex |
| Deserialization | — | — | — | PASS (JSON only) | — |
| Weak Crypto | — | — | — | PASS (strong) | — |

---

## Next Steps

1. **VULN-LOG-001** and **VULN-LOG-001** proceed to Phase 2b verification (PoC construction for race conditions).
2. **CROSS-CLASS(NAV)** findings forwarded to NAV agent for Gate evaluation.
3. All SAFE dispositions are final for LOG agent for input #9.

---

**input #9 complete