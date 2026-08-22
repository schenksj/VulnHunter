# Sink-Driven Audit Results — vulnhunter (2026-08-20-141029)

Auditor: sink-driven phase (action-scope, credential-issuing, crypto, sensitive
storage, concurrency, rate-limit). Stack: Python CLI (httpx HTTP, subprocess/git
process execution, no browser frontend, no SQL DB, no AWS/GCP/Azure SDK in
production code).

Production scope audited:
- `vulnhunter-agent/agent/*` (CLI agent)
- `harness/local_harness/*` (scan harness, batch runner, benchmark judge)
- `vulnhunter-fix/vulnhunter_fix/*` + `vulnhunter-fix/scripts/*` (remediation tooling)
- `install.sh`, `install.cmd`, `uninstall.sh`, `uninstall.cmd`

Excluded: `eval_rep/`, prior `*_VULNHUNT_RESULTS_*` output dirs, `.venv`,
`__pycache__`, tests (per Gate 1 rules; tests cited only where they document
behavior).

---

## 1. ACTION-SCOPE AUDIT (wildcard permission constants)

**Searched:** `AllS3Actions`, `AllKMSActions`, `All.*Actions`, `"*"` in policy
action arrays, IAM bindings, role definitions, `boto3` / `google.cloud` /
`azure` imports, policy JSON (`Statement`, `Effect.*Allow`, `"Action"`).

**Result: no cloud/auth SDK policy code exists in production.** The only hits
are (a) the vulnhunt skill's own methodology docs (`vulnhunt/phases/phase2_hunt.md`)
and (b) `vulnhunter-fix/references/approved-key-sources.yaml` /
`approved-crypto-algorithms.yaml` — reference *data files* consumed by the fix
tool's sweep checkers when auditing *other* repositories. Neither constructs or
evaluates a permission policy; there is no wildcard action grant, no parallel
restricted/unrestricted role branch pair, and no destructive-operation set to
compare against.

**Stack-adapted equivalent audited** (the permission system this codebase
actually drives): the Claude Code CLI tool/filesystem grants the harness passes
to the scan subprocess. Two grants found:

- `--allowedTools Read,Write,Edit,Bash,Agent` + `--permission-mode acceptEdits`
  (`harness/local_harness/scan.py:210-211`): broad, but this is the benchmark
  harness executing the /vulnhunt skill, whose designed function includes
  running PoC/exploit code (a `--readonly` flag exists to opt out;
  `harness/local_harness/batch/run.py:204-205`). The production agent
  deliberately defaults Bash OFF and requires `--enable-bash` +
  `--no-read-only` (`vulnhunter-agent/agent/runner.py:527-533`). Gate 0:
  intended behavior. Not a candidate.

- `--add-dir os.path.dirname(folder_path)` (`harness/local_harness/scan.py:214`):
  over-broad filesystem grant — **CANDIDATE below**.

### CANDIDATE 1 — Harness scan subprocess granted filesystem access to ALL sibling clones, not just the scanned repo

- **Input**: scanned-repo content (the canonical untrusted input for this tool —
  per this run's phase1 attacker profile, "anyone who can write to the scanned
  repo"; benchmark targets are arbitrary third-party GitHub repos from
  `REPO_LIST.txt` / ground truth).
- **Class**: CWE-285 (Improper Authorization) / CWE-668 (Exposure of Resource
  to Wrong Session), over-broad permission grant at a trust boundary.
- **Severity**: Medium
- **Location**: `harness/local_harness/scan.py:214` (`"--add-dir", os.path.dirname(folder_path)`)
- **Gate 0 (intended behavior?)**: Partial. Scanning a repo requires access to
  that repo (granted redundantly by `cwd=folder_path` AND `--add-dir folder_path`,
  line 213) and to the skill (`--add-dir SKILLS_DIR` / `PHASES_DIR`, lines
  215-216 — these live under `~/.claude/skills/vulnhunt`, a different tree).
  Nothing in the scan feature requires the *parent* of the clone dir — results
  dirs and scan logs are written *inside* the clone (`scan.py:186`,
  `find_results_dir`). No doc (harness/README, batch/README, benchmark/README)
  documents a reason; the line arrived with the initial open-source commit
  (3c02d6b) and no later commit touched it. The parent grant exceeds the
  feature's requirement — this is the audit-1(c) "wildcard includes operations
  beyond what the feature requires" pattern, translated to filesystem scope.
- **Gate 1 (reachable?)**: Yes. `scan_folder` ← `scan_folder_with_retry` ←
  `scan_targets` (`scan.py:341`) ← `harness/local_harness/batch/run.py:155`
  (`python -m local_harness.batch.run scan`, default command when no subcommand
  given) and `harness/local_harness/benchmark/run.py:197` (benchmark phase 2).
  Both are production entry points; the grant fires on every scan.
- **Gate 2a (attacker-controlled?)**: Yes. The grant takes effect for a
  subprocess whose entire input is the scanned repo's content. A repo author
  (or anyone who can push/compromise a benchmark target) controls files the
  scan agent reads — the documented prompt-injection vector this toolchain
  otherwise defends against (see `issues_dedup.py:137-146` nonce framing for
  the agent's own LLM calls). The injection source is remote-content, not a
  config-file trust decision.
- **Gate 2b (sanitization?)**: None on this path. The sandbox restrictions in
  `vulnhunter-agent/agent/build_settings.py:99-112` (denyWrite `/`, allowWrite
  `.` only, network allow-list) apply ONLY to the agent's own SDK sessions
  (`runner.py:677`, `_llm.py:268`, `verify_runner.py:263`). The harness
  `subprocess.Popen` at `scan.py:206-224` passes no sandbox settings — the
  scan runs with Read/Write/Edit/Bash auto-allowed across the parent dir. The
  scan prompt actively encourages autonomous action ("Do NOT ask for approval
  or confirmation. Execute immediately.", `scan.py:194-196`).
- **Gate 3 (new capability?)**: An attacker who controls repo A's content
  gains read/write access to every sibling clone under the shared base dir
  (`BATCH_CLONE_BASE_DIR` = `<repo>/repos_being_scanned`,
  `CLONE_BASE_DIR` = `<repo>/harness/local_harness/benchmark_repos`), including:
  (a) other targets' source code — for non-public targets this is
  cross-repo disclosure not otherwise available; (b) sibling
  `*_VULNHUNT_RESULTS_*` directories and `benchmark_scan.log` files — the
  operator's scan outputs, not published anywhere else; tampering corrupts
  benchmark integrity and can forge `has_valid_results` /
  `is_rate_limit_failure` signals (`scan.py:64-70`, `117-135`) for sibling
  targets; (c) with `MAX_SCAN_WORKERS = 5` (`config.py:17`), sibling clones are
  mutable *while their scans are in flight* — no isolation between concurrent
  workers' directories. Without the parent grant, the injected scan is
  confined to repo A's own clone (results tampering limited to self).
- **Entry Point**: `python -m local_harness.batch.run scan [--readonly]`;
  `python -m local_harness.benchmark.run` (phase 2 scan).
- **Data Flow**: attacker-authored files in repo A → `shallow_clone` into
  `BATCH_CLONE_BASE_DIR/A` (`batch/run.py:114`, `harness/local_harness/clone.py:137`)
  → `scan_folder` launches `claude -p "/vulnhunt <cloneDir>"` with
  `--add-dir <parent-of-all-clones>` (`scan.py:206-216`) → injected
  instructions in repo A content steer Read/Write/Edit/Bash tools at sibling
  dirs (`BATCH_CLONE_BASE_DIR/B/...`) → cross-target read/write.
- **Root Cause**: The scan subprocess's additional-directory grant is computed
  as `os.path.dirname(folder_path)` — the shared clones base — instead of being
  scoped to the single target the scan is authorized to touch. There is no
  per-target isolation among the 5 concurrent scan workers sharing that base.
- **Exploitability**: Requires a successful prompt injection through scanned
  content into the headless scan agent (a chain, but the exact threat this
  tool exists to model, and the agent-side defenses that mitigate it for the
  production agent are absent on the harness path). One-shot once injected:
  the tools and directory scope are pre-authorized.
- **Fix direction**: drop the parent-dir `--add-dir` (cwd already is the
  clone); if the skill ever needs to write outside the clone, grant a
  per-target scratch dir instead. (Out of scope for this audit to implement.)

---

## 2. CREDENTIAL-ISSUING SINK AUDIT

**Searched:** STS AssumeRole / assume-role, token minting, key generation,
credential vending, GitHub App installation access-token endpoints
(`access_tokens`, `installations`), JWT minting/signing, `client_secret` flows.

**Result: no credential-issuing sink exists in production code.**

- `vulnhunter-agent/agent/auth.py` is a credential *consumer*: the three token
  managers (`ApiKeyTokenManager`, `OAuthTokenManager` client-credentials fetch,
  `SigV4TokenManager`) obtain credentials for the agent's own outbound calls;
  none issue, mint, or vend credentials to any other principal.
- Broker-mode GitHub tokens are minted by an **external parent process**
  (documented at `token_client.py:15-21`, `config.py:139`); this codebase only
  reads `{broker_token_dir}/{role}.json` — no write path exists in the repo.
- `vulnhunter-fix` delegates GitHub auth to the external `gh` CLI
  (`scripts/check_repo_access.sh:16`, `scripts/preflight.py:269`); no token
  handling in `vulnhunter_fix/` itself.
- All callers of the credential *reader* `get_github_token` branch correctly
  on role/request type before use, and fail closed:
  - `token_client.py:55-64` branches by role (`scan` vs `reports`); unknown
    role raises.
  - `__main__.py:475-497` (`_validate_modes`) requires the correct token per
    enabled stage (issues→scan_token, publish→reports_token, --no-scan+issues
    →reports_token), raising `ValueError` when absent — no blanket token use.
  - `__main__.py:504-520` + `_preflight_standalone_tokens` verifies each
    stage-required role against GitHub before any scanning starts; broker
    mode defers to the broker's proven mint (`__main__.py:803-811`).
  - `issues.py` uses the `scan` identity (post/label/dedup on the target
    repo); `publish.py:14-17, 72-75, 207-211` uses the `reports` identity and
    refuses to operate without it. The two identities never cross.
  - `BrokerTokenAuth` (`token_client.py:67-93`) resolves the correct role's
    token per outgoing request — no shared/ambient credential.
  - Token-to-URL attachment is host- and path-scoped with an empty-prefix =
    deny-all semantics for attacker-influenced additional repos
    (`_url.py:80-126`, confused-deputy guard CWE-441).

**No candidates.** No caller reaches a credential path without an
access-level branch.

---

## 3. CRYPTOGRAPHIC SINK AUDIT

**Searched:** `hashlib`, `hmac`, `secrets`, `random`/`os.urandom`/`uuid`,
MD5/SHA1/DES/RC4/Blowfish/Fernet/AES modes, PBKDF2/scrypt, `base64`,
`verify=False`/`CERT_NONE`/`NODE_TLS`.

**Every crypto API call in production code, evaluated per (a)–(d):**

| Site | Call | Context | Verdict |
|---|---|---|---|
| `vulnhunter-agent/agent/verify.py:1061` | `hashlib.sha256(hint)[:12]` | collision-free fallback name for path-traversal-sanitized repo hints (non-security digest) | SAFE — SHA-256, not weak; not a protection mechanism |
| `vulnhunter-agent/agent/issues_extract.py:121`, `issues.py` sha256, `vulnhunter-fix/vulnhunter_fix/delivery.py:342`, `scripts/issue_intake.py:193`, `scripts/parse_results.py:43`, `graph/build.py:73` | `hashlib.sha256(...)[:16]` | stable content-ID digests for issue identity/dedup | SAFE — SHA-256, non-security content hash |
| `vulnhunter-agent/agent/issues_dedup.py:147` | `secrets.token_hex(8)` | per-call nonce delimiting attacker-controllable data in the dedup LLM prompt (CWE-1427 framing) | SAFE — CSPRNG (`secrets`), 64 bits; used as framing nonce, not auth factor |
| `vulnhunter-agent/agent/audit.py:80` | `int.from_bytes(secrets.token_bytes(10), "big")` | 80-bit randomness in event ULIDs | SAFE — CSPRNG; event ordering IDs, not secrets |

- **(a) Algorithm/mode/key size:** No MD5, SHA-1, DES, 3DES, RC4, Blowfish,
  AES-ECB/CBC, or hand-rolled crypto anywhere in production code (the only
  weak-algorithm strings live in `vulnhunter-fix/references/*.yaml` — pattern
  lists the sweep checker uses to *detect* weak crypto in target repos).
- **(b) Context:** No production code performs encryption, signing, password
  hashing, or MAC at all; the only primitives used are SHA-256 digests and
  CSPRNG nonces, none protecting secrets.
- **(c) Key storage:** No key material is generated or persisted. Bearer
  tokens flow config/env → memory → httpx headers (`BrokerTokenAuth`,
  per-request resolution) or subprocess env (`build_settings.py:145,181` —
  in-memory settings JSON handed to the SDK, never written to disk by this
  code). Nothing sensitive is serialized to web storage, cookies, or logs:
  the audit writer passes every string through the 4-pass `redact()`
  (`_url.py:28-48`, applied at `audit.py` per the AuditWriter contract);
  `runner.py:541-549` logs only token prefix/suffix at DEBUG;
  `clone.py:139-164` scrubs the token from the clone's `.git/config` after
  the authenticated clone; `publish.py:178-184` redacts argv and stderr on
  git failure. TLS verification is always `True` or a configured CA bundle
  (`auth.py:53-58`) — no `verify=False` path — and
  `NODE_TLS_REJECT_UNAUTHORIZED` is explicitly *blanked* to neutralize an
  inherited insecure value (`build_settings.py:135`). Publish's token-bearing
  remote URL lives only in a `tempfile.mkdtemp` (0700) workdir removed in
  `finally` (`publish.py:266, 390-391`).
- **(d) Key-adjacent entropy:** Zero uses of `random`, `random.Random`,
  `getrandbits`, or time-seeded generators in production code (grep across
  `vulnhunter-agent/agent`, `harness/local_harness`, `vulnhunter-fix` returns
  no `import random`). CWE-330: no findings.
- Residual noted in-code (already tracked by the project as VULN-012,
  CWE-532): `redact()` is pattern-based over enumerated token formats, so a
  novel secret format would pass through to the audit stream
  (`_url.py:45-47`). Not re-issued here; no *new* weak-crypto finding.

**No CWE-327 / CWE-330 / CWE-312 candidates.** This codebase's crypto usage
is uniformly SHA-256 + `secrets`, i.e. modern-primitive choices, and the
sensitive-data paths have redaction and permission controls in place.

---

## 4. SENSITIVE DATA STORAGE AUDIT

**Searched:** `sessionStorage.setItem`, `localStorage.setItem`,
`document.cookie` — zero hits (no browser frontend; the stack has no web
storage surface at all). Python analogues audited instead (files written with
token/credential/PII content):

- **Audit streams** (`vulnhunter-agent/agent/audit.py:327-347`): JSONL created
  owner-only `0o600` regardless of umask, parent dir tightened `0o700`
  (explicit CWE-732 mitigation), every string value redacted before write.
  SAFE — defense verified in source.
- **Publish temp clone** (`publish.py:266-391`): token-bearing `origin` URL
  exists only inside a 0700 mkdtemp workdir, destroyed in `finally`.
- **Clone remote URL** (`clone.py:145-164`): token scrubbed from
  `.git/config` immediately after the authenticated clone; failure to scrub
  is logged loudly. SAFE.
- **Broker token files**: this code only reads them (external broker owns
  perms — out of repo).
- **Operator config file** (`config.toml`, resolved via explicit path /
  `VULNHUNT_AGENT_CONFIG` / `agent/config.toml` next to the module,
  `config.py:329-346`): stores `scan_token`, `reports_token`, `api_key`,
  OAuth `client_secret` in plaintext. Plaintext-by-design for a CLI config
  (Gate 0-able), gitignored at repo root (`.gitignore`: `config.toml` —
  accidental-commit vector covered), but **no permission tightening or
  group/world-readability warning anywhere**, unlike the audit artifacts.
  Umask-default creation is `0644` on multi-user hosts — every local co-user
  can read all GitHub/Anthropic credentials. CANDIDATE below.

### CANDIDATE 2 — Credential-bearing config.toml written/read with umask-default permissions, no tightening or warning

- **Input**: operator-supplied `[github] scan_token` / `reports_token`,
  `[anthropic] api_key`, `[oauth] client_secret` in `agent/config.toml`
  (example at `config.example.toml:40,58,126-133`).
- **Class**: CWE-732 (Incorrect Permission Assignment for Critical Resource);
  plaintext-at-rest is CWE-312-adjacent but is the accepted CLI-config design
  here — the permissions gap is the defect.
- **Severity**: Low (requires a hostile local co-user on a shared host, i.e.
  a privileged position, to read the file).
- **Location**: `vulnhunter-agent/agent/config.py:412` (`load_config` — reads
  the file with no permission check or warning; no 0600 tightening anywhere;
  contrast `audit.py:327-347` which does exactly this for audit artifacts).
- **Gate 0**: Partial — storing secrets in a user config file is intended
  CLI design, but sibling artifact writers in the same codebase demonstrate
  the project's own standard (0600 audit files); the config loader applies no
  analogous guard. Not the "designed behavior" for the *permission* aspect.
- **Gate 1**: Reachable — `load_config` runs on every agent invocation.
- **Gate 2a**: Attacker = local co-user with read access to the operator's
  checkout/home (multi-user host, or any process running as another local
  user). Not remotely reachable.
- **Gate 2b**: No defense between file creation (operator's editor, umask
  022 → 0644) and read; loader performs no `st_mode` check (grep for
  `chmod|st_mode` in agent code hits only `audit.py`).
- **Gate 3**: A local co-user gains the operator's GitHub scan/reports tokens
  and Anthropic key — account/tenant takeover material they would not
  otherwise have (no other world-readable copy exists; `.git` does not
  contain it — gitignored).
- **Entry Point**: any `vulnhunter-agent` CLI run using file-based config.
- **Data Flow**: operator writes secrets into `agent/config.toml` → file
  exists at umask-default 0644 → `load_config` (`config.py:412`) reads it,
  never checks/warns/tightens → local co-user reads tokens directly from
  disk.
- **Root Cause**: The one credential store in the codebase with no
  permission enforcement, while lesser-sensitive artifacts (audit JSONL) get
  explicit 0600/0700 treatment.
- **Exploitability**: Trivial read if co-located; entirely local-trust
  prerequisite.
- **Fix direction**: `load_config` warns (or tightens) when the config file
  is group/world-readable and contains non-empty secret fields.

---

## 5. CONCURRENCY / RACE CONDITION AUDIT

**Searched:** `ThreadPoolExecutor`, `asyncio.create_task`, `executor.submit`,
`run_in_executor`, `threading.Thread`/`Timer`, goroutines, fire-and-forget
promises, `setImmediate`.

**Every async dispatch in production code:**

1. **`harness/local_harness/scan.py:339-343`** —
   `ThreadPoolExecutor(max_workers=MAX_SCAN_WORKERS)` submitting
   `scan_folder_with_retry` per target (entry: `batch/run.py:155`,
   `benchmark/run.py:197`).
   - (a) State modified: each worker writes only inside its own `clone_dir`
     (its scan log at `scan.py:238`, and — via the subprocess — its results
     dir). Shared objects `results` list and `completed_keys` set
     (`scan.py:334-335`) are appended **only in the main thread** inside the
     `as_completed` loop.
   - (b) Dependent sync ops: `batch/run.py:164-178` summary and
     `benchmark/run.py:199+` state writes run **after** the `with` block
     joins all workers; `atomic_write_json` (`config.py:47-67`) makes state
     file swaps crash-atomic.
   - (c) Sync ensured by executor join + main-thread-only aggregation.
   **SAFE** (CWE-367 not met — no unsynchronized dependency).
   - Cross-worker interference is however *possible via the filesystem* —
     covered as an aggravating factor of CANDIDATE 1 (parent-dir `--add-dir`
     makes sibling clones writable by concurrent scan agents; the executor
     provides no directory isolation, only futures bookkeeping).

2. **`harness/local_harness/benchmark/analyze_misses.py:429-432`** —
   `ThreadPoolExecutor(max_workers=3)` submitting `_analyze_one` per missed
   finding. Read-only analysis of each miss's own `results_dir`; output
   files (`write_analysis_json` / `write_analysis_report`) written strictly
   after the executor block completes. **SAFE.**

3. **`harness/local_harness/scan.py:229-235`** — `threading.Timer` kill-on-
   timeout sets a flag then kills the child; `timed_out` is re-checked after
   `proc.wait()` with a validity rescue (`scan.py:262-263`). Benign
   (availability, not security state).

4. **`vulnhunter-agent`** — single asyncio loop by design (`audit.py:60-64`
   docstring; the only `await` chains are sequential in
   `verify_post.py:150-192` and `runner.py`'s tenacity-retried session).
   Same-second results-dir collisions are guarded by
   `results_dir.mkdir(exist_ok=False)` (`runner.py:618`), turning a would-be
   race into a loud failure.

**No CWE-367 candidates.** All async state mutations are either
thread-confined, joined before dependent reads, or guarded by atomic replace
/ exclusive-create.

---

## 6. RATE-LIMIT / ATTEMPT-COUNTER AUDIT

**Searched:** `session.setAttribute` / `session.set` / `req.session` /
`HttpSession` combined with `attempt|count|limit|tries|lockout|max`, plus
rotatable-binding analysis.

**Result: no session store and no unauthenticated endpoints exist.** Grep for
`flask|fastapi|uvicorn|@app\.|listen|bind|HTTPServer|starlette` in production
code returns only (a) test fixtures in `vulnhunter-fix/tests/` and (b)
transitive lockfile entries in `uv.lock` (claude-agent-sdk dependencies) —
this codebase serves no HTTP; everything is a CLI making outbound httpx/subprocess
calls. There is no login flow, no session attribute state, and therefore no
counter whose binding identifier could be rotated.

The only attempt counters found are **client-side retry loops for LLM API
429/5xx responses** — availability mechanisms, not auth throttles:

- `harness/local_harness/scan.py:293-317` (`SCAN_MAX_RETRIES=3`, exponential
  backoff, driven by parsing the scan log's final `result` event,
  `is_rate_limit_failure` at `scan.py:117-135`);
- `harness/local_harness/benchmark/judge.py:90-128` (`JUDGE_MAX_RETRIES=3`);
- `vulnhunter-agent/agent/runner.py` tenacity `AsyncRetrying` on
  `RateLimitError` and `_llm.py` transient classifiers (`_transient.py`).

None protects an authentication decision, so CWE-307 (rate-limit bypass via
identifier rotation) does not apply to any of them.

**No candidates.**

---

## Summary

| Audit | Sinks found | Candidates |
|---|---|---|
| 1. Action-scope (wildcard permissions) | 0 cloud-policy sinks; 1 stack-adapted grant (CLI `--add-dir`) | **1** (CWE-285/668, Medium) — parent-dir grant exposes sibling clones |
| 2. Credential-issuing | 0 issuing sinks (consumers only, all role-branched, fail-closed) | 0 |
| 3. Cryptographic | 8 call sites, all SHA-256/`secrets` | 0 |
| 4. Sensitive data storage | 0 web-storage sinks; 4 Python file-storage paths audited | **1** (CWE-732, Low) — config.toml permissions |
| 5. Concurrency / race | 4 async dispatch sites | 0 (sibling-clone interference folded into Candidate 1) |
| 6. Rate-limit / attempt counters | 0 session counters (client-side 429 retries only) | 0 |

Net: **2 candidates** (1 Medium, 1 Low). No VULN-NNN IDs assigned, per
instructions; Phase 2b filtering applies.
