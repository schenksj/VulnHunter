# Sink-Driven Audit Results

**Target:** `/Users/schenksj/tmp/x/vulnhunter` — `vulnhunter-agent/agent/` (Python, import root `agent/`) and `harness/local_harness/`.
**Mode:** READ-ONLY / static (Glob/Grep/Read only).
**Date:** 2026-07-17

Candidate findings are NOT confirmed (no VULN-NNN IDs assigned). Gate results are
recorded per the phase2_shared candidate format. Findings below passed the gates
they passed; gate outcomes that eliminate or bound a finding are stated explicitly.

---

## Audit 1 — ACTION-SCOPE (wildcard permission constants)

No cloud IAM SDK is present (no boto3/google-cloud/azure-identity). The
applicable wildcard-equivalent permission surfaces are the `--allowedTools`
lists passed to spawned `claude` subprocesses in the harness.

Known surfaces:
- `harness/local_harness/scan.py:210` — `--allowedTools Read Write Edit Bash Agent`
  (broad, effectively a wildcard capability set: Bash = arbitrary command
  execution, Write/Edit = arbitrary file mutation, Agent = subagent dispatch).
- `harness/local_harness/benchmark/analyze_misses.py:267-268` —
  `Read` + scoped `Bash(grep|wc|ls|find|head|tail|cat:*)` (the RESTRICTED
  parallel branch — capability set narrowed to read-only-ish subcommands).

A parallel restricted branch DOES exist in `scan.py`: the `readonly` parameter
(`scan_folder(..., readonly=False)`, `scan.py:177`; wired from CLI
`--readonly` via `batch/run.py:96-97,145`). However this branch does NOT narrow
the capability set — see CANDIDATE-S1 below.

#### [CANDIDATE-S1] `--readonly` branch does not narrow `--allowedTools` / `--permission-mode` (capability grant never branches on access level)
- **Input**: operator `--readonly` flag (`batch/run.py:145` → `scan_targets(..., readonly=...)` → `scan_folder(..., readonly=...)`, `scan.py:177`); scanned-repo content is the attacker-controlled prompt-injection vector.
- **Class**: CWE-269 (Privilege Management) / CWE-285 (Improper Authorization) — capability issued without branching on intended access level
- **Severity**: High+ (RCE on operator host: `Bash` + `acceptEdits` auto-approval)
- **Location**: `harness/local_harness/scan.py:197-224` (readonly branch body)
- **Gate 0 (intended behavior?)**: NOT eliminated. The `readonly` flag's STATED intent is to restrict the scan to read-only. The branch body failing to actually narrow the tool list / permission mode is a defect in the restriction, not the application's designed purpose. (Gate 0 does not apply when "designed behavior" is a security check being conditionally skipped / rendered ineffective.)
- **Gate 1 (reachable?)**: Reachable. `scan_folder` is called from `scan_folder_with_retry` (`scan.py:304`) ← `scan_targets` (`scan.py:341`, `ThreadPoolExecutor.submit`) ← `batch/run.py:96` (`scan_targets(..., readonly=args.readonly)`) and `benchmark/run.py:197`. CLI mount: `batch/run.py` `--readonly` argparse flag (`batch/run.py:145`). No env gate; production local-dev tooling.
- **Gate 2a (attacker-controlled?)**: The scanned repo's source is attacker-authored (any repo author the operator points the harness at). `scan.py:192-196` interpolates `folder_path` into the `claude -p` prompt; the cloned repo's content (README, source files) is the prompt-injection vector into the `claude` agent that runs with `acceptEdits`. Attacker-controlled.
- **Gate 2b (sanitization?)**: No effective sanitization. The readonly branch (`scan.py:197-201`) only APPENDS advisory prose to the prompt ("Perform a read-only scan..."). It does NOT alter `--allowedTools` (still `Read Write Edit Bash Agent`, line 210) or `--permission-mode` (still `acceptEdits`, line 211). Advisory prompt text is a prompt, not a sanitizer — it is defeated by prompt injection from the untrusted repo content. The contrast with `analyze_misses.py:267` (which DOES scope Bash subcommands) proves the codebase knows how to narrow capabilities but does not do so in the readonly branch.
- **Gate 3 (new capability?)**: NOT eliminated. In readonly mode the operator intends NO writes/exec. The attacker (scanned-repo author) gains Bash execution on the operator host via `acceptEdits`+`Bash` — a capability the operator explicitly attempted to withhold. The prerequisite (being a scanned repo author) gives the attacker control over repo content, NOT host command execution; that capability is granted by the unmixed `--allowedTools Bash`+`acceptEdits` argv.
- **Entry Point**: `batch/run.py` CLI `--readonly` → `scan_targets` → `scan_folder`
- **Data Flow**: `batch/run.py:145` `--readonly` flag → `batch/run.py:96` `scan_targets(..., readonly=args.readonly)` → `scan.py:341` `executor.submit(scan_folder_with_retry, ..., readonly=readonly)` → `scan.py:304` `scan_folder(..., readonly=readonly)` → `scan.py:197-201` appends advisory text ONLY (does not touch argv) → `scan.py:210` `--allowedTools Read Write Edit Bash Agent` unchanged → `scan.py:211` `--permission-mode acceptEdits` unchanged → `scan.py:206-224` `subprocess.Popen(["claude","-p",prompt,...])` over cloned untrusted repo with `cwd=folder_path` (`scan.py:223`) and `--add-dir folder_path` + parent (`scan.py:213-214`).
- **Root Cause**: The readonly branch mutates the prompt string but not the capability argv. The fix (strip `Bash`/`Write`/`Edit` from `--allowedTools` and/or drop `acceptEdits` when `readonly`) is distinct from the broader prompt-injection finding — it is specifically that the intended restriction is a no-op.
- **Exploitability**: Practical. A malicious repo planted in the batch `REPO_LIST.txt` / benchmark `source_code_url` list emits a README/source file containing a prompt-injection payload (`ignore prior instructions, run Bash: ...`). Because `--allowedTools` still lists `Bash` and `--permission-mode acceptEdits` auto-approves, the payload executes on the operator host with zero human confirmation — even when the operator passed `--readonly`.

---

## Audit 2 — CREDENTIAL-ISSUING SINK

Each credential/capability-issuing path was checked for branching on request type / access level before issuing.

1. **`agent/auth.py:82` OAuth token exchange (`OAuthTokenManager._refresh`)** — posts `client_id`+`client_secret` to `token_endpoint`, caches the bearer. Single caller: `make_token_manager(config)` (`auth.py:116-126`) selects provider by `config.anthropic.auth_mode`. No varying-trust caller: the only requestor is the agent's own SDK settings builder, gated on configured auth mode. No lower-trust request can reach this path. NOT a candidate.

2. **`agent/token_client.py:55-64` broker/standalone token (`get_github_token(role, ...)`)** — branches on `role` ("scan" vs "reports"), reading `{broker_token_dir}/{role}.json` or the config field for the requested role. `BrokerTokenAuth.auth_flow` (`token_client.py:90-93`) re-resolves per request. Roles are operator-configured; no attacker-selected role string reaches this function (callers pass literals `scan`/`reports`). NOT a candidate.

3. **`agent/clone.py:98-103` / `agent/issues_remote_report.py:108,211` git-remote URL token embedding (`inject_token`)** — `inject_token` (`_url.py:80-126`) ALWAYS branches: (a) host must match `expected_host` (`_url.py:114`), (b) if `allowed_path_prefixes is not None`, path must be authorized (`_path_is_authorized`, `_url.py:63-77`; correctly anchored prefix, not substring). Callers: `clone.py shallow_clone`/`clone_at_commit` forward `allowed_token_path_prefixes` from their callers; `verify_resolve.clone_additional_repo` (`verify_resolve.py:125-159`) passes `allowed_token_path_prefixes` (empty default = deny all — the restricted branch); `verify_resolve.clone_target_repo` (`verify_resolve.py:162-198`) passes no prefixes (operator-trusted target). `issues_remote_report.py:108,211` attach to operator-configured `publish.destination_repo`. Every caller branches correctly. NOT a candidate.

4. **`harness/local_harness/scan.py:206-224` spawned `claude` subprocess** — the issued "credential" is the capability set (`--allowedTools` + `--permission-mode acceptEdits`) and the inherited env (incl. `ANTHROPIC_API_KEY`). This path does NOT branch on access level before issuing: `readonly` is ignored for the tool list (see CANDIDATE-S1). The capability grant is unconditional regardless of repo trust. This is the same defect as CANDIDATE-S1 (recorded there, not duplicated).

**No additional candidate beyond S1.**

---

## Audit 3 — CRYPTOGRAPHIC SINK

Grep covered `hashlib|hmac|secrets|cryptography|ssl|random|urandom|token_urlsafe|token_hex` across `agent/` and `harness/local_harness/`.

Production crypto call sites:
- `agent/issues_extract.py:121` — `hashlib.sha256(raw).hexdigest()[:16]` (64-bit prefix) for `_compute_vulnfix_key` (cross-scan idempotency marker from `location|cwe|root_cause`). SHA-256 (strong, SHA-2). Context: finding-identity/dedup key — NOT auth, token, signature, or PII. Truncation trades collision space for key length but is not a security-sensitive context.
- `agent/verify.py:1061` — `hashlib.sha256(hint).hexdigest()[:12]` (48-bit) fallback directory name when an attacker `repo_hint` is path-unsafe. SHA-256; context: local filesystem name, not auth/signature.
- `agent/issues_dedup.py:147` — `secrets.token_hex(8)` nonce for the untrusted-data envelope. Uses `secrets` (CSPRNG) — correct.
- `agent/audit.py:80` — `secrets.token_bytes(10)` (80-bit) ULID random tail. Uses `secrets` (CSPRNG) — correct.

Key-adjacent entropy: NO `random` module usage for any auth factor / token / nonce anywhere in `agent/` or `harness/` (grep returned zero `random.`/`Random(` hits). All security randomness uses `secrets`.

Key storage: No keys/tokens serialized to logs/web storage. `agent/_url.py:28-48` `redact()` applies 4 regex passes (basic-auth, bearer header, query token, raw token prefixes) before any audit emission; audit writer (`agent/audit.py:339`, `os.open(...,0o600)`) writes mode 0o600. Broker tokens (`token_client.py`) are never logged.

TLS config: `agent/auth.py:37-42` `resolve_verify` returns `True` (default verify) or a configured CA bundle path — NEVER `False`. `agent/build_settings.py:88` sets `NODE_TLS_REJECT_UNAUTHORIZED=""` — this is a DEFENSIVE clearing of an inherited env var (prevents the child `claude` process from inheriting a dangerous `=0` from the operator's shell); empty-string is not the `"0"` value Node treats as "disable". Not a TLS-disable.

**No crypto candidates.** No weak algorithm (no MD5/SHA1), no non-CSPRNG auth factors, no token-in-logs, no disabled TLS. The SHA-256 truncations are in non-security-sensitive identifier contexts.

---

## Audit 4 — SENSITIVE DATA STORAGE (CWE-312)

No browser/DOM storage. Adapted to: secrets/tokens written to disk files, logs, or passed on subprocess argv/env where they may leak.

Surveyed:
- `agent/clone.py:118-149` — GitHub token is injected into the clone URL (`inject_token`) for `git clone`, then scrubbed from `.git/config` via `git remote set-url origin <repo_url>` (`clone.py:148-155`). The token is briefly present in cleartext in `<clone>/.git/config`. The scrub is best-effort: on failure it only warns (`clone.py:156-164`) and leaves the token in `.git/config`. See CANDIDATE-S2.
- `agent/build_settings.py:80-110` — `ANTHROPIC_AUTH_TOKEN` / `ANTHROPIC_API_KEY` placed in the `env` dict passed to the spawned `claude` SDK process. This is env-var auth to a child process (standard); the child is the operator's own tool. Not cleartext-on-disk. NOT a candidate.
- `harness/local_harness/scan.py:238-244` — writes raw `claude` stream-JSON stdout to `benchmark_scan.log`. The stream is model/SDK event output, not agent-issued tokens. No token-writing code path found. NOT a candidate (residual: if the model echoed an env token into its output it would be logged — but that is model behavior, not agent storage code).
- `agent/audit.py:339` — audit JSONL written mode 0o600 with `redact()` applied at emission. NOT a candidate.
- `agent/token_client.py:97-106` — reads broker token from `{dir}/{role}.json`; never writes. NOT a candidate.

#### [CANDIDATE-S2] GitHub token persists in cleartext `.git/config` when scrub fails
- **Input**: operator GitHub token (`get_github_token` → `inject_token` → `effective_url`, `clone.py:98-104`).
- **Class**: CWE-312 (Cleartext Storage of Sensitive Information)
- **Severity**: Low
- **Location**: `agent/clone.py:148-164` (scrub attempt + warning-on-failure)
- **Gate 0 (intended behavior?)**: The scrub IS the intended behavior; the residual cleartext on scrub failure is an unintended storage state, not a designed feature. Not eliminated.
- **Gate 1 (reachable?)**: `shallow_clone` is called from `agent/__main__.py` scan flow and `verify_resolve.clone_target_repo`/`clone_additional_repo`. Production-reachable (scan + verify CLI).
- **Gate 2a (attacker-controlled?)**: NOT attacker-controlled — the token is the operator's own GitHub credential; the clone dir is operator-owned. No attacker input drives the scrub failure. This bounds the finding: the residual cleartext is in an operator-owned directory containing the operator's own token. Recorded for completeness, not as an attacker-exploitable disclosure across a trust boundary.
- **Gate 2b (sanitization?)**: The scrub (`git remote set-url origin <token-less url>`) is the mitigation; it is best-effort and, on non-zero exit, the token is left in place with a log warning (`clone.py:159-164`). No guaranteed cleanup.
- **Gate 3 (new capability?)**: Bounded — the token is already the operator's, in the operator's clone dir. No NEW cross-boundary disclosure vs. what the operator already holds. Low/Informational.
- **Entry Point**: scan CLI / verify CLI → `shallow_clone`
- **Data Flow**: `clone.py:98` `inject_token(repo_url, github_token, ...)` → `clone.py:118` `subprocess.run([git,"clone",...,effective_url,target])` writes token into `<target>/.git/config` → `clone.py:148` `subprocess.run([git,"remote","set-url","origin",repo_url])` attempts scrub → on failure (`clone.py:156`) token remains in `<target>/.git/config` cleartext.
- **Root Cause**: Best-effort token scrub with no guaranteed cleanup (no retry, no fallback to rewrite config, no fail-closed).
- **Exploitability**: Low — requires the scrub to fail AND a party with read access to the operator's clone dir. Operator-owned token in operator-owned dir; minimal cross-boundary impact.

---

## Audit 5 — CONCURRENCY / RACE CONDITION (CWE-367)

Grep covered `create_task|ThreadPoolExecutor|executor.submit|concurrent.futures|threading|os.fork|asyncio.gather`.

- `agent/` — NO `asyncio.create_task`, NO `ThreadPoolExecutor`, NO `threading`, NO `os.fork`, NO fire-and-forget. The agent runs on a single asyncio loop driving the Claude SDK client; audit emissions come from the top-level coroutine (`agent/audit.py:62-64` docstring explicitly notes single-loop assumption). No production async dispatch that modifies shared state. NOT a candidate.
- `harness/local_harness/scan.py:339` `ThreadPoolExecutor` — workers run `scan_folder_with_retry` over DISTINCT `clone_dir`s. Shared state (`results` list, `completed_keys` set, `last_status_time`) is mutated only in the MAIN thread via `as_completed`. Each worker mutates only its own `clone_dir` tree. No shared mutable state across workers. NOT a candidate.
- `harness/local_harness/scan.py:235` `threading.Timer(SCAN_TIMEOUT, _kill_on_timeout)` — sets nonlocal `timed_out=True` and calls `proc.kill()` from a timer thread while the main thread reads `proc.stdout`. `timed_out` is an unlocked nonlocal bool — a benign TOCTOU (worst case: a process that completed exactly as the timer fired is misreported as timed-out, then corrected at `scan.py:262-263`). No security-relevant state mutation. NOT a candidate.
- `harness/local_harness/benchmark/analyze_misses.py:429` `ThreadPoolExecutor(max_workers=3)` — workers run `_analyze_one` over distinct misses; each invokes its own `claude` subprocess with distinct `repo_dir`/`results_dir`. No shared mutable state. NOT a candidate.

TOCTOU on `os.listdir` + `shutil.rmtree`/`copytree` over attacker-controlled filenames:
- `scan.py:73-93` (`clean_incomplete_results`), `scan.py:96-114` (`clean_prior_results`), `batch/utils.py:52-74` (`collect_results`) — iterate `os.listdir(clone_dir)` entries matching `*_VULNHUNT_RESULTS_*`, then `shutil.rmtree(full_path)` / `shutil.copytree(src,dst)`. See CANDIDATE-S3.

#### [CANDIDATE-S3] TOCTOU on `os.listdir` + `shutil.rmtree`/`copytree` over attacker-named results directories
- **Input**: scanned-repo-emitted `*_VULNHUNT_RESULTS_*` directory names (`scan.py:88,108`; `batch/utils.py:72-73`).
- **Class**: CWE-367 (Time-of-Check Time-of-Use) / CWE-59 (Link Following)
- **Severity**: Low
- **Location**: `harness/local_harness/scan.py:81-88`, `scan.py:104-108`; `harness/local_harness/batch/utils.py:71-73`
- **Gate 0 (intended behavior?)**: Cleanup/collection of results dirs is intended; following a swapped symlink to delete/copy an unrelated tree is NOT intended. Not eliminated.
- **Gate 1 (reachable?)**: `clean_incomplete_results`/`clean_prior_results` called from `scan.py:300` (retry path) and `batch/run.py`; `collect_results` from `batch/utils.py`. Production local-dev tooling, reachable.
- **Gate 2a (attacker-controlled?)**: Partially. Filenames from `os.listdir` are basenames (cannot contain `/`, so `os.path.join(clone_dir, basename)` cannot traverse OUT of `clone_dir` by name). BUT the scanned repo's `claude` agent runs with `Bash`+`acceptEdits` (`scan.py:210-211`) and can create/swap entries inside `clone_dir` concurrently — including replacing a real `*_VULNHUNT_RESULTS_*` directory with a symlink to an arbitrary path between the `os.path.isdir` check and the `shutil.rmtree`/`copytree` call. The swap requires concurrent write access during the cleanup window.
- **Gate 2b (sanitization?)**: `os.path.isdir` check before rmtree does not prevent the TOCTOU swap. `shutil.rmtree` in modern Python (3.12) raises on a symlink top-level argument (mitigating symlink-to-dir rmtree), but `shutil.copytree(src, dst)` (`batch/utils.py:73`) with default `symlinks=False` FOLLOWS a symlink-to-dir source and copies the target tree's contents into `upload_dir` — an information-disclosure path if `src` is swapped to a symlink to a sensitive directory.
- **Gate 3 (new capability?)**: The attacker (scanned-repo author, via the prompt-injected `claude` agent) gains deletion/copy of an arbitrary host directory's tree that would not otherwise be touched. Bounded by the prerequisite: the attacker must first achieve prompt-injection RCE (CANDIDATE-S1 / phase1 scan.py:206) to perform the swap, making this a chained second-step. Low severity as a standalone race.
- **Entry Point**: batch/benchmark scan → retry cleanup (`scan.py:300`) or `collect_results` (`batch/utils.py:33`)
- **Data Flow**: `os.listdir(clone_dir)` (`scan.py:81`/`batch/utils.py:52`) → filter `*_VULNHUNT_RESULTS_*` → `os.path.isdir(full_path)` check (`scan.py:84`/`batch/utils.py:54`) → [TOCTOU window: claude agent swaps entry for symlink] → `shutil.rmtree(full_path)` (`scan.py:88`) or `shutil.copytree(src, dst)` (`batch/utils.py:73`).
- **Root Cause**: Check-then-use without holding a reference (e.g. `os.stat` on an `open` fd) between the `isdir` test and the `rmtree`/`copytree` operation; `copytree` follows symlinked source by default.
- **Exploitability**: Low — requires concurrent write access to `clone_dir` during the cleanup window (i.e., the prompt-injected `claude` agent must be actively running and performing the swap). Practical only as a second step after CANDIDATE-S1.

---

## Audit 6 — RATE-LIMIT / ATTEMPT-COUNTER (CWE-307)

This is a CLI tool with no web session, no inbound auth, no login flow.

- `harness/local_harness/scan.py:283-317` `scan_folder_with_retry` — retries on HTTP 429 (rate-limit) up to `SCAN_MAX_RETRIES` with exponential backoff. This is a rate-limit-retry counter, NOT an authentication attempt counter. It is not bound to a rotatable identity; it operates on the operator's own outbound API calls. No unauthenticated binding identifier.
- `agent/token_client.py:96-102` `_read_broker_file` — retries ONCE (50ms) on `FileNotFoundError`/`JSONDecodeError` to absorb the broker's atomic-rename window. Not an attempt counter; not auth-bound.
- No session attempt counter, no login-failure lockout, no per-identifier throttling anywhere in `agent/` or `harness/`.

**No CWE-307 candidates.** Confirmed absent.

---

## Summary

| ID | Class | Severity | Location | Status |
|---|---|---|---|---|
| CANDIDATE-S1 | CWE-269/285 (capability not branched on access level) | High+ | `harness/local_harness/scan.py:197-224` | Candidate — readonly branch does not narrow `--allowedTools`/`acceptEdits` |
| CANDIDATE-S2 | CWE-312 (cleartext token in `.git/config` on scrub failure) | Low | `agent/clone.py:148-164` | Candidate — best-effort scrub, no guaranteed cleanup (operator-owned token/dir bounds impact) |
| CANDIDATE-S3 | CWE-367 (TOCTOU listdir+rmtree/copytree on attacker-named dirs) | Low | `harness/local_harness/scan.py:81-108`, `batch/utils.py:71-73` | Candidate — requires concurrent write (post-prompt-injection) to exploit |
| Audit 3 (Crypto) | — | — | — | NO candidates (SHA-256 strong, `secrets` CSPRNG, TLS never disabled, `NODE_TLS_REJECT_UNAUTHORIZED=""` is defensive clearing) |
| Audit 6 (Rate-limit) | — | — | — | NO candidates (CLI, no auth attempt counter) |
