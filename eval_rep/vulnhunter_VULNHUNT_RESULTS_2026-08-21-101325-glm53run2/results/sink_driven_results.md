# Sink-Driven Audit Results (vulnhunter)

Method: started at each dangerous sink class (token injection, subprocess argv, filesystem deletes/writes, crypto APIs, credential storage, async/TOCTOU, retry/limit counters) and traced backward to every caller, checking for missing trust branching, over-permissioned parallel branches, and protection-mechanism flaws. Read-only scan; no Bash. No VULN-NNN IDs assigned per instructions.

Scope covered: `vulnhunter-agent/agent/**` (all 30 modules), `harness/local_harness/**`, `vulnhunter-fix/scripts/*.sh` + `vulnhunter-fix/vulnhunter_fix/**`, `install.sh`, `uninstall.sh`, `bin/install_codex.sh`. Tests were read only to confirm pinned behavior.

---

## CANDIDATES

### CANDIDATE-1 (N/A sink-driven, `vulnhunter-agent/agent/config.py:775-783`, functional break / CWE-754 malformed code — blocks the confused-deputy guard config)

The `token_path_prefixes=tuple(` call opened at line 775 is never closed. Line 783 begins `max_comment_pages=int(` with no closing `)` for `tuple(` — compare the structurally identical `allowed_clone_hosts=tuple(...)` at lines 766-774, which IS closed with `),`. Verified twice via Read and Grep (exact bytes):

```
775	        token_path_prefixes=tuple(
776	            str(p).strip()
...
782	            if str(p).strip()
783	        max_comment_pages=int(
```

This is a hard `SyntaxError`: the module cannot be imported, so `load_config`, every entrypoint (`python -m agent`), and the entire agent are dead in this snapshot. Security-relevant consequence beyond availability: `verify.token_path_prefixes` — the operator-configurable extension of the CWE-441 confused-deputy token-attachment guard consumed at `verify.py:910-912` / `verify_resolve.py:103-122` — can never be loaded from TOML, and no test pins it (grep of `test_config.py` for `token_path_prefixes`: no matches).
- Gate 1: reachable (module import is the first step of every path).
- Gate 2a: N/A (not attacker-controlled; defect in the mechanism itself).
- Note: this is a functional/availability defect, not an exploit. Reported first because it invalidates any dynamic verification of the other candidates in this snapshot; the seeded-branch context (`hunt-capability-test-disposition` checkout in `.git/logs/HEAD`) suggests it may be an introduced corruption. Fix: add `),` after line 782.

### CANDIDATE-2 (N/A sink-driven, `vulnhunter-agent/agent/_url.py:108` + `agent/clone.py:118`, CWE-319 cleartext transmission of credentials)

Sink: `inject_token()` accepts `parsed.scheme not in ("http", "https")` — i.e. it happily attaches `x-access-token:<TOKEN>@` to a **plaintext `http://`** URL (line 123). The token then rides in the `git clone` argv (clone.py:118-119) and is sent as HTTP Basic auth on the first, cleartext request.

Backward trace (who reaches it):
1. `verify.py:842-913` `_preflight_clone_requests` scans **attacker-authored issue comments** (any comment, any time — the close-event filter is explicitly skipped) via the Haiku extractor (`verify_refs.py:109-161`).
2. The extractor is instructed to copy `repo_hint` URLs **verbatim** (`verify_refs.py:97`).
3. `verify_resolve.resolve_repo_hint:89-100` accepts any URL matching `_URL_LIKE_RE = ^(https?://|git@[^:]+:|ssh://)` whose host is in `allowed_hosts` = `(host, *config.verify.allowed_clone_hosts)` (`verify.py:909`). `http://` passes.
4. `verify.py:1011-1019` → `clone_additional_repo` → `shallow_clone(..., allowed_token_path_prefixes=authorized_token_path_prefixes(...))`.
5. When the URL path falls under an authorized prefix (operator `repo_aliases` owner or `token_path_prefixes`), `inject_token` attaches the operator's scan token — over `http://`.

Gate results:
- Gate 0: not design-intent-exempt — the module's own docstring says "a token never leaks to a different host"; scheme is an unguarded trust dimension.
- Gate 1: reachable (comment → preflight → clone).
- Gate 2a: attacker-controlled (scheme and path of the hint come from the comment).
- Gate 2b: the host allow-list (CWE-918) and path-prefix guard (CWE-441) both apply but **neither constrains the scheme**. Note the behavior is pinned as intended by `tests/test_url.py:79-81` (`test_http_scheme_supported` asserts the token IS injected into an `http://` URL) — the test pins the vulnerable behavior.

Severity: Medium. Requires an on-path observer (MITM) and an operator-configured alias/prefix; with no aliases configured the prefix set is empty and no token is attached. Mitigation that does NOT apply: github.com 301-redirects http→https, but the credential is sent preemptively on the first plaintext request before any redirect. Fix: restrict `inject_token` to `https` (or at minimum refuse token attachment on `http`).

### CANDIDATE-3 (N/A sink-driven, `harness/local_harness/scan.py:206-224` (+ `batch/run.py:161`, `benchmark/run.py:197`), CWE-94/CWE-1021 — auto-approved Bash on untrusted repos; readonly is prompt-only)

Sink: the harness's scan subprocess is launched with:

```python
["claude", "-p", prompt, "--output-format", "stream-json", "--verbose",
 "--allowedTools", "Read", "Write", "Edit", "Bash", "Agent",
 "--permission-mode", "acceptEdits", ...
 "--add-dir", folder_path,
 "--add-dir", os.path.dirname(folder_path),   # one level ABOVE the scanned repo
 "--add-dir", SKILLS_DIR, "--add-dir", PHASES_DIR]
```

Backward trace / parallel-branch analysis (action-scope audit):
- The **restricted branch exists**: `vulnhunter-agent/agent/runner.py:644-653` strips `Bash` unconditionally from the SDK tool allow-list and re-adds it only when the CLI flag `--enable-bash` is passed (config cannot re-enable it; `__main__.py:1246-1265` enforces the `--enable-bash`/`--no-read-only` pairing).
- The **wildcard branch** (harness `scan.py`) always includes `Bash` + `Write` + `Edit` with `acceptEdits`, regardless of `readonly`. The `readonly` parameter (scan.py:197-201) only appends a prompt sentence ("Perform a read-only scan, skip...") — a prompt-level control with zero enforcement.
- Defaults run the relaxed branch: `batch/run.py:161` sets `args.readonly = False`; `benchmark/run.py:197` calls `scan_targets(...)` without `readonly` → False. Batch mode clones arbitrary URLs from `REPO_LIST.txt` and scans them with full Bash.
- `--add-dir os.path.dirname(folder_path)` additionally grants read/write scope to the directory **above** the scanned repo (all sibling clones / the batch root) — beyond what scanning one repo requires.
- The scanned repos are untrusted third-party code; the child inherits the operator's full environment (gh auth, API keys). A prompt-injected repo (e.g. malicious `README.md`/build file content consumed during the scan) gets auto-approved arbitrary command execution on the operator host, with credential exfiltration trivially available.

Gate 1: reachable (any batch/benchmark scan of a hostile repo). Gate 2a: attacker-controlled (scanned-repo content). Gate 2b: no tool-level guard on this path; the guard exists only in the agent runner. Severity: High within the harness threat model (it is the documented purpose of the harness to scan arbitrary repos).

### CANDIDATE-4 (N/A sink-driven, `vulnhunter-agent/agent/verify.py:974-1033`, CWE-400 — unbounded clone fan-out from attacker comments; bounding identifier is attacker-rotatable)

Sink/loop: `_process_clone_request` iterates **every** reference the pre-flight LLM extracts and performs a full `shallow_clone` per distinct hint (up to `clone_timeout_seconds` = 300s and unbounded disk each). There is no cap on the number of additional repos.

Backward trace: attacker comment volume IS bounded upstream (`_github_verify.py` page/byte caps: `max_comment_pages=20`, `max_timeline_bytes=5MB`, applied at `verify.py:581-590`), but the *derived work* is not: each distinct URL in the comment text becomes a distinct `repo_hint`, and the extractor prompt explicitly amplifies it — `verify_refs.py:103-105`: "Do not deduplicate — each distinct mention is one entry." The bounding identifier (the hint string itself) is trivially rotated by the attacker (each new URL = new identifier), so no counter ever trips. A single 5MB comment budget can carry thousands of distinct same-host URLs → thousands of sequential clone attempts (network egress to attacker-chosen same-host paths + disk + hours of wall clock).
- Gate 1: reachable (comment → preflight → per-hint clone).
- Gate 2a: attacker-controlled.
- Gate 2b: partial — host allow-list stops off-host SSRF; token-prefix guard stops token attachment; failed clones are quickly recorded as ignored hints; `_sanitize_clone_subdir` 80-char truncation collapses some collisions. None of these bound the *count*.
Severity: Medium (denial of service / resource exhaustion of the verify worker). Fix: cap `len(state.additional_repos)` (and total clone bytes/time) per run.

### CANDIDATE-5 (N/A sink-driven, `vulnhunter-agent/agent/clone.py:44-53` + `:79-88`, CWE-22/CWE-73 — `_derive_repo_name` returns `..`/`.`; reuse short-circuit and re-clone rmtree operate outside the intended directory)

Sink: `_derive_repo_name("https://github.com/acme/..")` → last path segment `..` survives the `[^A-Za-z0-9._-]` substitution (dot is allowed) → `target = base / ".."`. Then in `shallow_clone`:
- `re_clone=False` (the default): `target.exists()` is True (it IS the base's parent) → logs "Reusing existing clone" and **returns the parent directory of the clone base as the clone**. In scan mode this means `/vulnhunt` runs against `clone_base_dir/..` (e.g. the whole working directory); in verify additional-repo mode the returned path is the `additional_repos` root, which is handed to the verify skill as a source root (`verify.py:1032`, `verify_runner.py:148-151`) — a read-scope bypass beyond the attacker-chosen repo.
- `re_clone=True` (operator passes `--re-clone` on the scan path): `shutil.rmtree(target)` deletes the **parent of the clone base** — a destructive delete driven by a URL string (line 88).

Gate results:
- Gate 1: reachable — the attacker-reachable entry is verify additional-repo hints (`https://github.com/<allowed-host>/..` passes `resolve_repo_hint`'s host allow-list; the path-prefix guard only gates token attachment, not the clone), where `re_clone` defaults to False, so the reuse/scope-bypass variant is live.
- Gate 2a: attacker-controlled for the reuse variant (verify comments); operator-controlled for the rmtree variant (scan CLI URL + `--re-clone`).
- Gate 2b: no guard — `_reject_option_like` only rejects leading `-`; nothing rejects `.`/`..` or resolves/contains the target.
Severity: Low-Medium (scope bypass Low; the rmtree-of-parent variant is operator-input-dependent). Fix: reject `.`/`..` (and empty) in `_derive_repo_name`, and assert containment of `target` under `base` before rmtree/reuse.

### CANDIDATE-6 (N/A sink-driven, `vulnhunter-agent/agent/clone.py:83-88` / `verify.py:298-301`, CWE-367 TOCTOU — no locking around check-then-rmtree/reuse of clone and scratch dirs)

Sinks (check-then-use on the filesystem):
- `shallow_clone`: `if target.exists(): (reuse | rmtree)` then clone — no lock. Two concurrent agent processes targeting the same repo URL into the same `clone_base_dir` (an explicitly anticipated deployment shape — the codebase documents an SQS-driven wrapper/scheduler, e.g. `manifest.py:63-67` "the wrapper sees on disk", `verify.py` "upstream scheduler") race: A's `rmtree` deletes B's in-flight clone, or B "reuses" A's half-written tree and scans corrupted content.
- `verify.py:751-764` `_contained_run_dir` + `run_dir.mkdir(parents=True, exist_ok=True)`: run_id is `<repo>-<scan-short>-<utc-ts>` at **second** precision — two verify runs against the same repo/scan started in the same second share one scratch dir and interleave writes to `comments.md`, `repo/`, `report/`.
- What state changes: directory creation/deletion on shared paths. Dependent ops: the subsequent scan/verify session reads those trees. Sync: none (no lock file, no atomic claim; `runner.py:618` `results_dir.mkdir(exist_ok=False)` DOES atomically reject same-second results-dir collisions — evidence the class was considered and only partially sealed).
- Gate 1: reachable under concurrent invocation. Gate 2a: not directly attacker-controlled (requires a racing invocation). Gate 2b: no lock/transaction.
Severity: Low-Medium. Fix: `mkdir(exist_ok=False)`/O_EXCL claim of the target dir as the lock (mirroring `runner.py`), and per-run unique scratch suffix.

### CANDIDATE-7 (N/A sink-driven, `vulnhunter-agent/agent/publish.py:289` / `agent/clone.py:118` / `agent/issues_remote_report.py:113-125`, CWE-312/532 — credential-bearing URLs exposed in subprocess argv; publish-path `.git/config` never scrubbed)

Sink details:
- All three sites pass the token-embedded URL (`https://x-access-token:<TOKEN>@host/...`) as a **subprocess argv element** (`git clone ... <url>` / `git remote add origin <url>`). On POSIX/macOS, argv is world-readable via `ps`/`/proc/<pid>/cmdline` for the lifetime of the network operation — any local user on a shared host can harvest the scan/reports token. The codebase carefully redacts *logs and error strings* (`_url.redact`, `publish.py:179-184`, `issues_remote_report.py:73-77`) but not argv.
- `publish.py:289` writes the reports token into `<workdir>/dest/.git/config` via `git remote add origin <authed_url>` and **never scrubs it** — in contrast to the parallel restricted branch at `agent/clone.py:139-164`, which explicitly runs `git remote set-url origin <clean-url>` after the target-repo clone and logs a warning when the scrub fails ("Treat the clone's .git/config as containing credentials"). The publish workdir is only removed in `finally` (publish.py:391); a hard crash/power-loss leaves the token on disk (mitigated: `tempfile.mkdtemp` creates the workdir 0700, so exposure requires the same uid or root).
- `issues_remote_report.py` clone argv (both `download_latest_report` and `download_named_report`) carries the reports token for the duration of the fetch.

Gate 1: reachable (every publish / report-download / authenticated clone). Gate 2a: not attacker-controlled (local-observer threat). Gate 2b: partial — log redaction everywhere; scrub exists only on the clone.py path (the parallel restricted branch that proves the publish branch is under-hardened). Severity: Low-Medium on multi-user hosts; Low on single-user. Fix: pass credentials via a short-lived `GIT_ASKPASS` helper or `http.extraHeader`-style env (e.g. `GIT_CONFIG_COUNT`/`http.<url>.extraheader`), never argv; scrub the publish remote URL like clone.py does.

### CANDIDATE-8 (N/A sink-driven, `vulnhunter-agent/agent/_github_verify.py:591-599`, CWE-668-adjacent token handling deviation — verify client snapshots the token; no per-request re-resolution)

Every other GitHub client in the agent is constructed with `auth=BrokerTokenAuth(role, config)` (`issues.py:297-302`, `issues_fetch.py:85-90`, `publish.py:84-89`, `repo_properties.py:137-142`), which re-resolves the broker token on **every** request per TOKEN-CLIENT-004. The verify path instead uses `make_client(scan_token, ...)` (`verify.py:197`), which bakes `Authorization: Bearer <token>` into the client headers once. In broker mode a mid-run token rotation leaves the verify client on a stale bearer → mid-run 401s → the partial-post states the module itself treats as inconsistent (verdict comment landed, reopen failed → exit 1 per `verify.py:443-472`). No confidentiality impact (token still only goes to `api_base(host)`); this is an availability/integrity deviation from the codebase's own no-cache contract. Severity: Low/Informational.

---

## AUDITED AND CLEAR (coverage record)

**Credential-issuing sinks (audit #2) — branching verified:**
- `inject_token` (_url.py:80-126): branches on host (case-insensitive) and, when `allowed_path_prefixes is not None`, on path prefix; empty iterable denies all. The `None` (wildcard) branch is used only by operator-supplied URLs: scan target (`__main__.py:902-909`), verify target derived from operator CLI issue URLs (`verify.py:306-314` → `clone_target_repo`), publish destination (`publish.py:253-257`, host-compat pre-validated at `publish.py:188-211`), report downloads (`issues_remote_report.py:108,211` — operator config destination). Wildcard-with-attacker-input occurs only via CANDIDATE-2's scheme hole. `x-access-token` basic-auth form is the documented GitHub PAT shape.
- `get_github_token` / `BrokerTokenAuth` (token_client.py): branches on role ("scan" for target-repo clone/issue-post/properties; "reports" for publish/report-download); broker files read on demand with a 50ms retry absorbing the atomic-rename window; no in-agent cache. `_validate_modes` + `_preflight_standalone_tokens` (`__main__.py:475-606`) branch token requirements per stage and never log the token (fingerprint is 4+4 chars).
- `OAuthTokenManager._refresh` (auth.py:80-113): client_secret goes only to the configured token endpoint over TLS with `verify=` resolved from config (never `False` — `resolve_verify` returns True or a CA bundle path; no verification-disable anywhere).
- `build_claude_settings` (build_settings.py:98,110): token placed in the settings `env` map (`ANTHROPIC_AUTH_TOKEN`/`ANTHROPIC_API_KEY`) handed to the SDK — process-env scoping, not logs/audit; `runner.py:541-549` logs only an 8+4 char fingerprint at DEBUG.

**Cryptographic sinks (audit #3) — no CWE-327/330 candidates:**
- `secrets.token_bytes(10)` (audit.py:80) for ULID randomness; `secrets.token_hex(8)` (issues_dedup.py:147) for the per-call prompt-injection nonce — both CSPRNG, appropriate sizes for their roles.
- `hashlib.sha256(...)` at issues_extract.py:121, verify.py:1061, vulnhunter_fix/delivery.py:342, scripts/issue_intake.py:193, scripts/parse_results.py:43 — all idempotency/dedup marker keys, not security primitives; SHA-256 truncated prefixes are adequate for that purpose.
- No `random` module, no MD5/SHA1, no `base64` secret handling, no `ssl` context creation, no cert-verification disable in production code. TLS verify is never weakened (`auth.py:37-42`).

**Sensitive data storage (audit #4):**
- Audit JSONL: every string walks `_redact` before serialization (audit.py:350-369); files created 0o600 with parent 0o700 regardless of umask (audit.py:327-347) — CWE-732 correctly handled. Residual (documented in-code as VULN-012): `redact` enumerates token formats (`ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`/`github_pat_`/`sk-ant-`, basic-auth, bearer header, query token) — a Bedrock OAuth JWT or novel format would pass through; no current code path flows that token into audit free-text (notes/evidence derive from exception text and LLM rationales only), and the stdout mirror is operator opt-in. Informational.
- `verify_runner.py:290-293` writes the kickoff prompt to the run log — paths only, no credentials. `clone.py` scrubs the target clone's remote URL post-clone (contrast CANDIDATE-7 for the publish path).

**Concurrency (audit #5):** besides CANDIDATE-6 — harness `ThreadPoolExecutor` (scan.py:339-366) mutates only per-worker folders/logs; result lists are appended solely from the main thread's `as_completed` loop; `threading.Timer` kill is per-process. `ULIDGenerator` is documented single-thread (agent is one asyncio loop). `config.atomic_write_json` (harness) and `manifest.write_manifest` use temp-file + `os.replace` correctly. `_ensure_label` (issues.py:266-277) handles the concurrent-create 422 race explicitly.

**Rate-limit / attempt counters (audit #6):** besides CANDIDATE-4 — all retry loops are bounded with backoff: `issues.py` 2 attempts/30s; `_github_verify._request_with_retry` once/30s; `_llm.py` backoffs `(60,)` per model with one fallback model; `runner.py` `(60,120,300)` cold-start only; harness `scan_folder_with_retry` 3 retries, 60s→×2→cap 300s. `fetch_open_issues_with_label` hard-stops at `max_open_issues` (raises, not silently truncates). Comment/event/edit fetches capped by pages AND cumulative bytes (`_github_verify.py:38-42,268-540`). No counter is keyed on a purely attacker-controlled value except the clone fan-out (CANDIDATE-4).

**Dangerous-primitive sweep:** no `eval`/`exec`/`os.system`/`pickle`/`yaml.load`/`shell=True` anywhere in production code (repo-wide grep). All git invocations use list argv with the absolute git path resolved at module load (Bandit B603/B607 hardening in clone.py, publish.py, runner.py, __main__.py). `clone_at_commit` validates the commit as a 7-40 char hex SHA before it reaches fetch/checkout argv (CWE-88 guard), and `--` separators precede URLs. Harness `clone.py` uses list argv without the `--` separator but takes URLs from operator files only.

**Dismissed after backward trace:**
- `publish.py:327-343` path built from `parse_owner_repo(source_repo_url)`: a `..` owner escapes only `dest_clone` within the per-run `mkdtemp` workdir (first-two-path-segments limit), and the input is operator-controlled — no traversal beyond the ephemeral workdir. `git add --` also refuses outside-repo paths.
- `issues_remote_report.rglob(results_dir_name)`: the marker regex (`verify_extract.py:88-92`) restricts the value to `[A-Za-z0-9._-]_VULNHUNT_RESULTS_...` with an explicit `..`/`/`/`\` reject (line 136) — no glob metacharacters or traversal; `_contained_run_dir` re-guards the mkdir sink (`verify.py:751-764`).
- `verify_resolve.stage_report` / `download_named_report`: documented accepted-risk on marker authenticity (CWE-345, VULN-005/006) — already carried by the SG-4 NAV trace results (`vulnhunter-agent/results/sg-4_nav_results.md`, A22/A26); not re-listed here as a new sink-driven candidate.

## Summary

| # | Sink | Class | Severity |
|---|------|-------|----------|
| 1 | config.py:775-783 unclosed `tuple(` | Functional break (blocks CWE-441 guard config) | Critical (availability) |
| 2 | _url.py:108 token into `http://` URLs | CWE-319 | Medium |
| 3 | harness scan.py:206-224 Bash+acceptEdits, readonly prompt-only, parent `--add-dir` | CWE-94/1021 | High (harness threat model) |
| 4 | verify.py:974-1033 unbounded clone fan-out | CWE-400 | Medium |
| 5 | clone.py:44-53/79-88 `..` repo name → parent reuse/rmtree | CWE-22/73 | Low-Medium |
| 6 | clone.py:83-88 / verify.py:298-301 TOCTOU, no locking | CWE-367 | Low-Medium |
| 7 | publish.py:289 / clone.py:118 / issues_remote_report.py:113 token URL in argv; publish `.git/config` unscrubbed | CWE-312/532 | Low-Medium |
| 8 | _github_verify.py:591-599 token snapshotted in headers | Contract deviation | Low/Info |

Crypto audit: clean (no CWE-327/330). No eval/exec/pickle/os.system/shell=True in production.
