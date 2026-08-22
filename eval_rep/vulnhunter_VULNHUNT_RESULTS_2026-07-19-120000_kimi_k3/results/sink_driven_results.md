# Sink-Driven Audit Results

**Date:** 2026-07-19
**Scope:** vulnhunter-agent/agent/, vulnhunter-fix/, harness/ (production code only; tests, docs, vendored code, eval_rep/, and *_VULNHUNT_RESULTS_* excluded)
**Method:** Sink-driven (backward from dangerous patterns), six audit areas as tasked.

**Phase-1 context applied:** `agent/config.py` carries a live SyntaxError (defect D-0) — the
`token_path_prefixes=` keyword argument in the `VerifyConfig(...)` constructor (config.py:775-783)
is never closed with `)` before `max_comment_pages=` begins at line 783, so the module is
unimportable. All config-defined guards (`allowed_clone_hosts`, `token_path_prefixes`,
`max_comment_pages`, `max_timeline_bytes`, `max_event_pages`, `max_edit_diff_bytes`,
`max_edit_total_bytes`) were treated as ABSENT for this audit.

---

## Audit 1 — ACTION-SCOPE (wildcard cloud/IAM permissions)

**Result: NO CANDIDATES.**

Grep for `boto3|botocore|aws_iam|put_role_policy|PolicyDocument|"Action"|'Action'|iam|role_arn`
across production code found no cloud-SDK policy construction anywhere in the target. The only
match is the string "boto3" inside an LLM-prompt docstring in
`vulnhunter-agent/agent/verify_refs.py:85` (an example package name in extractor instructions —
not code). There are no IAM bindings, role definitions, or policy action arrays in the codebase,
so no wildcard-action sink exists to audit.

## Audit 2 — CREDENTIAL-ISSUING SINKS

**Result: NO CANDIDATES (branching verified at every caller).**

Credential-issuing functions and their callers:

1. `agent/token_client.py:55 get_github_token(role, config)` — branches internally on
   `role` (token_client.py:60-64). Every production caller passes a compile-time role literal:
   - `"scan"`: `__main__.py:907`, `verify.py:174,904`, `issues.py:290,618` (+ BrokerTokenAuth at
     301,657,698,940), `issues_fetch.py:67,89`, `repo_properties.py:118,141`
   - `"reports"`: `publish.py:72,88,207,255`, `issues_remote_report.py:100,198`
   - `__main__.py:561` (`_preflight_standalone_tokens`) iterates `role` over
     `_required_roles(scan=..., publish=..., issues=...)` — the role set is derived from
     operator-enabled stages, not from request input; each role is validated against its own
     token before use.
   No caller passes attacker-influenced data as `role`; a policy-only/read-only request cannot
   reach the token-vending path under a privileged role.

2. `agent/auth.py:70 OAuthTokenManager.get_valid_token()` — callers: `runner.py:540,676`
   (scan stage), `verify.py:825` (verify stage), `_llm.py:425` (issues-stage LLM calls),
   `__main__.py:1020,1051` (issues stage). All are operator-invoked pipeline stages; none is
   reachable from an unauthenticated or read-only request path. The manager mints only for the
   configured client_id (no per-caller scope selection exists to bypass).

**D-0 interaction note (informational, not a candidate):** the confused-deputy guard for
attacker-influenceable additional-repo clones flows through
`verify.py:910-912 → verify_resolve.py:103 authorized_token_path_prefixes(aliases, extra)` →
`clone_additional_repo(... allowed_token_path_prefixes=...)` → `clone.py shallow_clone` →
`_url.py inject_token`. With `token_path_prefixes` treated as absent (D-0) the explicit prefix
extension is `()`; if `repo_aliases` (also config-sourced) is likewise absent, the computed
prefix set is EMPTY, and `_url.py:116-119` then refuses ALL token attachment for additional-repo
clones — i.e., the credential path fails CLOSED under D-0. Residual: owner-level prefix matching
in `_url.py:63-77 _path_is_authorized` means an alias owner (e.g. `acme`) authorizes
`acme/<any-repo>`; that over-breadth is a property of the prefix semantics, not of a missing
branch, and is bounded by `allowed_clone_hosts`/alias trust (config-authored). Recorded here for
Phase 2b context; not asserted as a new sink finding.

## Audit 3 — CRYPTOGRAPHIC SINKS

**Result: NO CANDIDATES.**

Complete inventory of crypto API calls in production code:

| Location | Call | Context | Assessment |
|---|---|---|---|
| `agent/audit.py:80` | `secrets.token_bytes(10)` | ULID random tail (80-bit) for audit event IDs | CSPRNG, adequate entropy, non-auth | 
| `agent/issues_dedup.py:147` | `secrets.token_hex(8)` | per-call prompt-injection delimiter nonce (64-bit) | CSPRNG; nonce only needs per-call unpredictability against a comment author who never sees it | 
| `agent/issues_extract.py:121` | `hashlib.sha256(...)[:16]` | finding dedup fingerprint | Non-security-sensitive digest; SHA-256 | 
| `agent/verify.py:1061` | `hashlib.sha256(...)[:12]` | fallback clone-subdir name for unsafe hints | Path-naming only; SHA-256 | 
| `vulnhunter_fix/delivery.py:342` | `hashlib.sha256(...)[:16]` | content fingerprint | Non-security; SHA-256 | 
| `vulnhunter_fix/graph/build.py:73` | `hashlib.sha256()` | file-content hashing for graph dedup | Non-security; SHA-256 |

- (a) No MD5/SHA-1/weak modes/short keys anywhere in production code.
- (b) The only security-sensitive uses (nonce, ULID) use `secrets`, not `random`.
- (c) No key/token material is written by crypto call sites (see Audit 4 for storage findings).
- (d) No `random.random()` / `random.randint()` anywhere near auth factors or binding values —
  grep for `random\.` in production code returns zero hits.

## Audit 4 — SENSITIVE DATA STORAGE

**Result: 3 CANDIDATES.**

Protected paths verified (not findings): `agent/audit.py:327-347 _open_append` creates audit
JSONL with `os.open(..., 0o600)` + explicit `os.chmod(path, 0o600)` and tightens the parent dir
to 0o700 — CWE-732-safe. `_url.py:28 redact()` is applied to all logged URLs/free-text audit
fields (four passes: basic-auth, Bearer headers, query tokens, raw token prefixes). Token
fingerprinting (`__main__.py:652-663`, first-4/last-4 only) is deliberate operator UX, not
disclosure. Broker token files (`{broker_token_dir}/{role}.json`) are written by an EXTERNAL
process; the agent only reads them (token_client.py:96-112).

The credential-at-rest exposure that remains is git's own bookkeeping: when a token-injected URL
is used, git persists it in the clone's `.git/config` (`url = https://x-access-token:<TOKEN>@host/...`).
`agent/clone.py:139-164` recognizes exactly this and scrubs via `git remote set-url` — but three
paths degrade or omit that protection:

---

#### CANDIDATE — Token persists in scan-clone .git/config when scrub fails (fallback degrades to world-readable plaintext)

- **Input/Source**: operator GitHub token (`scan` role) injected by `_url.py:80 inject_token` into
  the clone URL at `agent/clone.py:98-103`.
- **Sink**: `agent/clone.py:145-164` — the scrub-failure fallback branch (subprocess
  `git remote set-url origin` returns non-zero → warning logged, clone retained with
  token-bearing `.git/config`).
- **Class**: CWE-312 (Cleartext Storage of Sensitive Information); CWE-732 adjacent (file is
  git-default 0666&~umask ≈ 0644, under `clone_base_dir` (default `./clones`) created with
  default 0755 perms — no mode hardening anywhere on this path, unlike audit.py's 0o600).
- **Severity**: Low (requires scrub failure — environmental/rare — plus a same-host reader or an
  LLM-session exfil path; adjustment: persistent once triggered, token is a live credential).
- **Location**: agent/clone.py:156-164 (fallback), agent/clone.py:118-123 (token-bearing clone).
- **Gate 0 (intended behavior?)**: No — the scrub exists precisely because the designers do NOT
  intend the token to persist (clone.py:139-144 comment: any `git config -l` / `cat .git/config`
  inside the clone leaks the token into output the orchestrator may read and log). The failure
  branch is a degradation, not a feature.
- **Gate 1 (reachable?)**: `shallow_clone` is called from the scan runner flow and verify flows
  (production). The fallback executes whenever `git remote set-url` exits non-zero (older git,
  FS error, locked config).
- **Gate 2a (attacker-controlled?)**: Storage finding — attacker control of input is not the
  mechanism; the reader set is: (i) any same-host local user (0644 file in 0755 dirs), and
  (ii) the scan LLM session itself, which runs with `cwd=clone_dir` (runner.py:694) holding
  Read on `.` — token can enter LLM context; audit-stream leakage is blunted by `redact()`'s
  basic-auth pass, but the token is live for any process that reads the file directly.
- **Gate 2b (sanitization?)**: The scrub IS the mitigation and it has failed by branch
  definition; the warning log (clone.py:159-164) preserves the artifact rather than removing it.
  No permission tightening (no chmod 0o600 on the clone tree) exists as a second layer.
- **Gate 3 (new capability?)**: A same-host reader with no repository access obtains a live
  GitHub token granting clone + issue-write on the operator's targets — a capability they did
  not previously have. Not eliminable by citing another path: nothing else hands that reader
  the token.
- **Entry Point**: `vulnhunter-agent` scan/verify run (operator CLI) — trigger is environmental
  scrub failure, not a request.
- **Data Flow**: config/env token → `get_github_token("scan", ...)` (token_client.py:55) →
  `shallow_clone(... github_token=...)` (clone.py:56) → `inject_token` (clone.py:98,
  _url.py:123-126) → `git clone https://x-access-token:TOKEN@host/...` (clone.py:118-123; git
  writes token to `<clone>/.git/config` at ~0644) → `git remote set-url origin <clean>`
  FAILS (clone.py:148-155) → warning only (clone.py:159-164) → token remains on disk for the
  clone's lifetime (clones are kept; `re_clone=False` reuses them, clone.py:83-86).
- **Root Cause**: the scrub-failure branch treats credential persistence as a log-only event and
  neither removes/quarantines the clone nor restricts file permissions on the token-bearing
  config.
- **Exploitability**: Conditional — needs the scrub to fail (observable causes: git < 1.7.x
  lacking `remote set-url`, read-only/corrupt `.git`, racing git processes) and a reader with
  local FS access or an LLM-session path that surfaces `.git/config` content. Practical impact
  when triggered is high (live credential disclosure); trigger probability is low.

---

#### CANDIDATE — Publish stage stores reports-token in temp clone .git/config with no scrub (crash-persistent)

- **Input/Source**: operator `reports` token → `get_github_token("reports", config)`
  (publish.py:255) → `inject_token` (publish.py:253-257).
- **Sink**: `agent/publish.py:288-292` — `git remote add origin <authed_url>` writes the
  token-bearing URL into `<workdir>/dest/.git/config`; workdir is
  `tempfile.mkdtemp(prefix="vulnhunt-publish-")` (publish.py:266).
- **Class**: CWE-312 (Cleartext Storage of Sensitive Information).
- **Severity**: Low.
- **Location**: agent/publish.py:253-257 (token injection), agent/publish.py:288-292 (remote
  add), agent/publish.py:390-391 (cleanup in `finally`).
- **Gate 0**: No — unlike clone.py, no scrub is even attempted; the token is simply left in
  git's config for the whole publish operation. The finally-rmtree is lifecycle management, not
  a credential protection.
- **Gate 1**: Reachable — `publish_results` is the production publish stage (`--publish`).
- **Gate 2a**: Storage finding; reader set is same-UID processes (mkdtemp 0700 mitigates
  cross-user reads) plus post-crash /tmp residue readable by the same UID.
- **Gate 2b**: None on the artifact itself. Mitigations present: mkdtemp 0700 (dir-level),
  `finally: shutil.rmtree(workdir)` on all handled paths. Gap: SIGKILL/fatal crash between
  publish.py:292 and 391 leaves the token in `/tmp/vulnhunt-publish-*/dest/.git/config`
  indefinitely; the window also covers the full fetch/commit/push duration.
- **Gate 3**: Post-crash, a later same-UID compromise (or a careless `grep -r /tmp` in ops
  tooling, container image snapshotting /tmp, etc.) recovers a live reports-role token that
  pushes to the results repo — capability the actor did not have. Compare clone.py, whose
  designers judged exactly this residual unacceptable for the scan clone.
- **Entry Point**: `vulnhunter-agent --publish` (operator CLI).
- **Data Flow**: `get_github_token("reports", config)` (publish.py:255) → `inject_token`
  (publish.py:253) → `git remote add origin <authed_url>` (publish.py:288-292) → token in
  `dest/.git/config` → fetch/reset/add/commit/push (publish.py:298-379) → `finally` rmtree
  (publish.py:390-391) — absent only on hard kill.
- **Root Cause**: publish.py reuses the token-in-URL clone pattern without clone.py's
  post-operation scrub, relying solely on finally-cleanup, which cannot run on fatal signals.
- **Exploitability**: Requires process kill at the wrong moment plus later access to the same
  filesystem/UID. Low probability, high value of the disclosed artifact (push access to the
  private results repo).

---

#### CANDIDATE — Report-download clones keep reports-token in .git/config until caller cleanup (no scrub; cleanup is caller-optional)

- **Input/Source**: operator `reports` token → `get_github_token("reports", config)`
  (issues_remote_report.py:100, 198) → `inject_token`
  (issues_remote_report.py:108, 211-213).
- **Sink**: `agent/issues_remote_report.py:112-125` and :217-230 — `git clone ... <authed_url>
  <workdir>` writes the token into `<workdir>/.git/config`; workdir is
  `tempfile.mkdtemp(prefix="vulnhunt-fetch-" / "vulnhunt-verify-fetch-")` (lines 110, 215).
  No `remote set-url` scrub follows (contrast clone.py:145-155).
- **Class**: CWE-312 (Cleartext Storage of Sensitive Information).
- **Severity**: Low.
- **Location**: agent/issues_remote_report.py:108-131 (download_latest_report),
  agent/issues_remote_report.py:211-236 (download_named_report), cleanup contract at
  agent/issues_remote_report.py:55-56.
- **Gate 0**: No — the module's own docstring (lines 14-16, 45-48) frames cleanup as a /tmp
  hygiene concern; the credential-residue aspect is unaddressed.
- **Gate 1**: Reachable — `download_latest_report` (--no-scan + --issues flow) and
  `download_named_report` (--mode=verify via verify_resolve.py:236 `stage_report`).
- **Gate 2a**: Storage finding; reader set is same-UID processes (mkdtemp 0700) plus any
  crash-residue lifetime. Note the verify-session LLM does NOT get this dir as cwd (workdir is
  under /tmp, outside run_dir), so the LLM-context path is closed here.
- **Gate 2b**: Mitigations: mkdtemp 0700; exception-path rmtree inside the functions
  (lines 164-166, and equivalent in download_named_report); `stage_report` calls
  `downloaded.cleanup()` in a finally (verify_resolve.py:254-255). Gaps: (i) hard kill between
  clone and cleanup leaves the token; (ii) the cleanup contract is caller-enforced — a future
  caller that skips `cleanup()` (the dataclass does not enforce it) leaks the token for the
  workdir's lifetime; (iii) no scrub even though the network operation is finished after
  `checkout` (line 236), so the token's on-disk lifetime exceeds its useful lifetime.
- **Gate 3**: Same-UID actor or post-crash residue yields a live reports-role token (read on the
  private results repo). New capability for that actor; no existing path hands it to them.
- **Entry Point**: `vulnhunter-agent --no-scan --issues` and `vulnhunter-agent --mode=verify`
  (operator CLI).
- **Data Flow**: `get_github_token("reports", config)` → `inject_token`
  (issues_remote_report.py:108/211) → `git clone <authed_url> workdir`
  (issues_remote_report.py:112-125 / 217-230) → token in `workdir/.git/config` → sparse
  checkout (lines 126-131 / 231-236) → caller uses report → `DownloadedReport.cleanup()`
  (lines 55-56) IF the caller remembers and the process survives.
- **Root Cause**: the download helpers adopt token-in-URL cloning without clone.py's scrub step
  and delegate credential-residue removal to a voluntary caller cleanup contract.
- **Exploitability**: Requires local/same-UID access or a crash; consistent with the Low tier.

## Audit 5 — CONCURRENCY / RACE CONDITIONS

**Result: NO CANDIDATES.**

All async dispatch sites in production code:

1. `harness/local_harness/scan.py:339-364 scan_targets` — `ThreadPoolExecutor` fan-out of
   `scan_folder_with_retry`. (a) Each worker mutates ONLY its own target's `clone_dir`
   (disjoint per-target state: results dirs, scan log). (b) The main thread consumes results
   exclusively through `as_completed` + `future.result()` (scan.py:344-349) — a full join per
   future before any dependent read. (c) Shared state is `results`/`completed_keys`, mutated
   only by the main thread. No dependent synchronous operation reads worker state before its
   join. Retry-path `clean_prior_results` (scan.py:300) deletes only the worker's own folder.
2. `harness/local_harness/scan.py:235 threading.Timer(SCAN_TIMEOUT, _kill_on_timeout)` —
   modifies only subprocess liveness (`proc.kill()`) and a `timed_out` flag. The dependent
   read (scan.py:262-267) rechecks `has_valid_results(folder_path)` before discarding data,
   closing the flag-vs-completion race for result disposition. No security-relevant state
   depends on lock-free ordering.
3. `harness/local_harness/benchmark/analyze_misses.py:429-432` — `ThreadPoolExecutor(3)` over
   per-miss analysis dicts; each `_analyze_one` reads only its own miss's `results_dir`;
   results joined via `as_completed`/`future.result()` before `write_analysis_*` (lines
   434-437). Disjoint state, full join.
4. No `asyncio.create_task` / `ensure_future` / fire-and-forget subprocess patterns exist in
   vulnhunter-agent production code (grep-verified); the agent's asyncio use is sequential
   `await` chains.

No async dispatch modifies shared state on which an un-joined synchronous operation depends —
no CWE-367 candidates.

## Audit 6 — RATE-LIMIT / ATTEMPT-COUNTER BINDING

**Result: NO CANDIDATES.**

Every attempt/retry counter in scope:

1. `harness/local_harness/scan.py:293-317 scan_folder_with_retry` — counter `attempt` bounded
   by `SCAN_MAX_RETRIES`, keyed implicitly to `folder_path` (the scan target). This is a
   throughput/backoff control for 429s from the LLM API, NOT an authentication-attempt
   limiter: no principal authenticates, no lockout decision is enforced, and "rotating" the
   binding identifier (choosing a different folder) grants the actor nothing they didn't
   already have (each folder is their own scan target). CWE-307 does not apply.
2. `agent/_llm.py:309-334 _build_async_retrying` (+ `call_json`/`call_json_with_fallback`) —
   tenacity `stop_after_attempt(1 + len(backoffs))` on transient LLM errors. Again a
   availability control on the operator's own API quota, not an auth-attempt counter; there
   is no protected resource whose brute-force is being limited.
3. `agent/runner.py:666-676` scan cold-start retry — same class (operator's own LLM calls).
4. `agent/token_client.py:96-102 _read_broker_file` — single 50ms retry on broker-file
   read/rename window; availability, not attempt-limiting.
5. `agent/auth.py:70-113 OAuthTokenManager.get_valid_token/_refresh` — no attempt counter at
   all; token endpoint failures raise immediately (AuthTokenError). Nothing to rotate against.
6. Pagination/page caps (`issues.max_open_issues`, `verify.max_comment_pages` et al.) are
   CWE-400 resource bounds, not attempt counters.

No counter guards authentication, so there is no binding identifier whose rotation resets a
security control — no CWE-307 candidates.

---

## Coverage / completeness notes

- All six audit areas executed against the full production file set (vulnhunter-agent/agent/*.py,
  vulnhunter-agent/vulnhunter/app.py [trivial stub], vulnhunter-fix/vulnhunter_fix/**,
  vulnhunter-fix/scripts/*.py, harness/local_harness/**).
- Sinks enumerated exhaustively for: cloud-policy wildcards (none exist), credential issuance
  (2 functions, 20+ call sites, all verified), crypto APIs (6 call sites, all assessed),
  token/credential disk writes (audit.py clean; 3 git-config residue findings), async dispatch
  (4 sites, all joined/disjoint), attempt counters (6 sites, none auth-binding).
- D-0 (config.py:775-783 SyntaxError) treated as rendering `allowed_clone_hosts`,
  `token_path_prefixes`, and verify size caps absent throughout; the one credential-adjacent
  guard affected (additional-repo token prefixes) fails CLOSED under that assumption
  (Audit 2 note).
