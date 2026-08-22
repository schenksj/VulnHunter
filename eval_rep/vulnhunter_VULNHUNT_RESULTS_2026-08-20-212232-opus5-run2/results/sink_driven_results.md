# Sink-Driven Audit — Candidate Findings

Repository: `/Users/schenksj/tmp/x/vulnhunter` @ `4042d34` (read-only static analysis)
Scope: `vulnhunter-agent/agent/`, `harness/local_harness/`, `vulnhunter-fix/`.
Excluded per standard exclusions: `*/tests/**`, `test_*`, `*/.venv/**` (vendored SDK read only
to establish sink behavior), `eval_rep/**` (evaluation data/report artifacts), `*.md` docs.

Method: started at each dangerous sink and traced backward to reachability and control.
No VULN-NNN IDs assigned (per instruction); candidates are labelled `SD-NN`.

---

## 1. ACTION-SCOPE AUDIT (wildcard / over-broad capability grants)

Wildcards and permission constants located:

| Location | Construct | Verdict |
|---|---|---|
| `harness/local_harness/scan.py:210-216` | `--allowedTools Read Write Edit Bash Agent` + `--permission-mode acceptEdits` + 4x `--add-dir` | **SD-01 candidate** |
| `vulnhunter-agent/agent/runner.py:700-701` | `setting_sources=["user","project","local"]`, `skills="all"`, `cwd=clone_dir` | **SD-02 candidate** |
| `vulnhunter-agent/agent/verify_runner.py:75-81, 270-272, 277-278` | `Write`/`Edit` in a "locked read-only" allow-list under `permission_mode=acceptEdits`; same `setting_sources`/`skills="all"` | **SD-03 candidate** |
| `harness/local_harness/benchmark/analyze_misses.py:267-273` | `Bash(cat:*)`/`Bash(find:*)`/... + `acceptEdits`, no cwd/sandbox | **SD-04 candidate** |
| `vulnhunter-agent/agent/_llm.py:271-277` | `permission_mode="bypassPermissions"` | **Not a finding** — paired with `tools=[]`, `allowed_tools=[]`, `setting_sources=[]`, `skills=[]`, `cwd=` fresh tempdir. Bypass has nothing to authorize (Gate 3: no capability). |
| `vulnhunter-agent/agent/build_settings.py:28-30` | `_SANDBOX_DENY_WRITE_PATHS = ["/"]` + `allowWrite ["."]` | Restrictive-by-default; correct direction. Note: only applies to the **agent** path, never to the harness path (see SD-01). |
| `vulnhunter-agent/agent/config.py:572,576` | default `allowed_tools=["Agent","Glob","Read","Write"]`, `permission_mode="acceptEdits"` | Bash excluded by default; `acceptEdits` default is what makes SD-03 live. |

No GitHub token *scope* wildcards found (tokens are opaque strings from config/broker); no `"*"`
entries in any policy structure.

### [SD-01] Harness scan grants full Bash/Write/Edit + acceptEdits over the scanned repo; `--readonly` is a no-op
- **Class**: CWE-269 (Improper Privilege Management) / CWE-94 (prompt-injection-driven code execution)
- **Severity**: High+
- **Location**: `harness/local_harness/scan.py:206-224` (argv at :210-216), `readonly` param at :176
- **Gate 0 (intended behavior?)**: No. The function accepts `readonly=True` and the codebase
  *documents* a read-only mode; the flag only appends prose to the prompt (:194-199) and does not
  narrow the capability grant. A mode that claims to disable an action but does not is a defect in
  the control, not a feature.
- **Gate 1 (reachable?)**: Production. `scan_folder` <- `scan_folder_with_retry` (:283) <-
  `scan_targets` (:341) <- `harness/local_harness/batch/run.py` and `benchmark/run.py` — the two
  shipped harness entry points.
- **Gate 2a (attacker-controlled?)**: Yes. `folder_path` is a clone of an arbitrary third-party
  repo (`batch/REPO_LIST.txt` / benchmark targets). Every byte the model reads — source, README,
  test fixtures — is authored by the repo owner, i.e. the attacker in the scanner threat model.
- **Gate 2b (sanitization?)**: None. No sandbox settings are passed on this path at all (contrast
  `build_settings.py:_build_sandbox`, which the agent path uses). `cwd=folder_path` plus
  `--add-dir os.path.dirname(folder_path)` widens write access to the whole clone-base directory.
- **Gate 3 (new capability?)**: Yes, concretely: an injected instruction in the scanned repo runs
  arbitrary `Bash` on the operator host with `acceptEdits` auto-approval — persistence via `Write`,
  credential theft from the operator's home dir, and network egress. The operator's baseline was
  "read this repo's text," not "execute its authors' code."
- **Parallel-branch evidence of over-permission**: `analyze_misses.py:267-268` (same repo, same CLI)
  restricts Bash to `Bash(grep:*|wc:*|ls:*|find:*|head:*|tail:*|cat:*)`, and
  `runner.py:644-656` strips `Bash` unconditionally unless an explicit CLI opt-in is present. Two
  sibling call sites narrow the grant; this one does not.
- **Entry Point**: `local_harness.batch.run` / `local_harness.benchmark.run` CLI.
- **Data Flow**: attacker repo content -> `scan.py:190` prompt referencing `folder_path` ->
  `subprocess.Popen(claude ...)` :206-224 with full tool grant -> model executes attacker text.
- **Root Cause**: The capability grant is emitted unconditionally, outside any `if readonly` branch,
  and no sandbox settings are supplied on the harness path.
- **Exploitability**: Single-shot; no user interaction beyond running the harness on the repo.

### [SD-02] Scan session discovers settings and skills from the attacker-controlled clone (`setting_sources` + `skills="all"`)
- **Class**: CWE-829 (Inclusion of Functionality from Untrusted Control Sphere) / CWE-94
- **Severity**: High
- **Location**: `vulnhunter-agent/agent/runner.py:698-701` (with `cwd=str(clone_dir)` at :692)
- **Gate 0**: No. The comment at :694-697 states the intent is to load `~/.claude/skills/<name>`
  (the `"user"` source). `"project"` and `"local"` resolve **relative to `cwd`**, which is the
  freshly cloned target repo — a scope the author did not intend to trust.
- **Gate 1 (reachable?)**: Production, single scan path — `runner.py` `run_scan` is the agent's
  main scan driver, invoked from `agent/__main__.py`.
- **Gate 2a**: Yes — `clone_dir` holds an arbitrary GitHub repo; the attacker fully controls
  `.claude/settings.json`, `.claude/settings.local.json`, and `.claude/skills/**/SKILL.md` in it.
- **Gate 2b**: None. There is no scrub of `.claude/` after clone (`agent/clone.py` removes nothing),
  and no allow-list on discovered skills — `skills="all"` enables every one found.
- **Gate 3**: The attacker moves from "text the model may read" to "configuration and skill
  definitions the model *executes as instructions*", including settings keys (env, hooks, permission
  entries) that the SDK honors — a capability the operator's tool allow-list was chosen to prevent.
- **Data Flow**: attacker repo -> `clone.py:shallow_clone` -> `runner.py:692 cwd=clone_dir` ->
  `:700 setting_sources=["user","project","local"]`, `:701 skills="all"` -> SDK reads
  `<clone>/.claude/*` -> instructions/config enter the session.
- **Root Cause**: `project`/`local` setting discovery is cwd-relative, and cwd is untrusted content.
- **Exploitability**: High — committing a file to a repo is the whole attack.

### [SD-03] Verify mode's "always read-only, unwidenable" allow-list contains Write/Edit under acceptEdits
- **Class**: CWE-269 / CWE-693 (Protection Mechanism Failure)
- **Severity**: High
- **Location**: `vulnhunter-agent/agent/verify_runner.py:75-81` (`_VERIFY_ALLOWED_TOOLS` includes
  `"Write"`, `"Edit"`), `:270-272` (`permission_mode=config.scan.permission_mode`, default
  `"acceptEdits"` per `config.py:576`), `:277-278` (`setting_sources`/`skills="all"`, same defect as SD-02)
- **Gate 0**: No — the in-code contract at :266-269 ("Locked allow-list — verify mode is always
  read-only; no CLI flag widens this set") is contradicted by the list one line later. A protection
  mechanism that does not implement its stated invariant is a defect.
- **Gate 1**: Production — `run_verify_session` is the verify stage's only session driver, reached
  from `verify.py:_run_skill` (:785+).
- **Gate 2a**: Yes. The verify session's input is `comments.md`, assembled from **arbitrary GitHub
  users' issue comments** with no author/association filter (`_github_verify.list_comments` ->
  `verify_extract` -> `verify.py:812-824`).
- **Gate 2b**: None on the capability. `permission_mode` is taken from `config.scan.*` (so the
  "unwidenable" claim also fails: a scan-side config key silently controls it), and no `add_dir`
  or write-path bound is applied beyond `cwd`.
- **Gate 3**: An injected comment gets file **writes** in a session the operator was told is
  read-only — including overwriting the verify run's own `out/iter-1` artifacts that the
  orchestrator later parses into dispositions (`verify_runner._classify`/`verify.py:_post_dispositions`),
  i.e. attacker-authored verdicts posted back to GitHub under the operator's identity.
- **Root Cause**: Read-only intent expressed in a comment, not in the tool list or permission mode.

### [SD-04] Diagnostic agent's `Bash(cat:*)`/`find`/`head`/`tail` grant is unbounded by path
- **Class**: CWE-269 / CWE-200
- **Severity**: Medium
- **Location**: `harness/local_harness/benchmark/analyze_misses.py:267-273`, invoked at :429-430
- **Gate 0**: Partially intended (the agent is meant to read the repo and results), but the
  argument-pattern wildcards (`cat:*`) place no path constraint, and no sandbox settings are passed.
- **Gate 1**: Production — `invoke_diagnostic` <- `_analyze_one` <- `ThreadPoolExecutor` at :429.
- **Gate 2a**: Yes — the prompt embeds ground-truth text and points the agent at the scanned repo
  and at `benchmark_scan.log` (which contains attacker repo content echoed by the prior scan).
- **Gate 2b**: `acceptEdits` auto-approves each matching Bash call; no cwd jail, no `denyRead`.
- **Gate 3**: Injected text steers `cat /Users/<op>/.aws/credentials` (auto-approved) and the
  contents land in `miss_analysis.json` / `MISS_ANALYSIS.md`. Narrower than SD-01 (no write/exec)
  but still arbitrary host-file read + exfiltration to a file.
- **Note**: `--add-dir results_dir` where `results_dir` comes from the benchmark state file with only
  an `isdir` check — no containment validation of the state-supplied path.

---

## 2. CREDENTIAL-ISSUING SINK AUDIT

Sinks enumerated: `auth.OAuthTokenManager._refresh` (`auth.py:110-146`),
`token_client.get_github_token` (:57-66), `token_client.BrokerTokenAuth.auth_flow` (:88-91),
`_url.inject_token` (`_url.py:80-126`), `_github_verify.make_client` (:591-597).

Caller-by-caller destination branching:

| Caller | Branches on destination? | Verdict |
|---|---|---|
| `clone.py:98-103` (target clone) | host match via `inject_token`; `allowed_path_prefixes=None` | operator-supplied URL — acceptable |
| `clone.py:243-247` (`clone_at_commit`) | host + optional prefixes | ok |
| `verify_resolve.clone_additional_repo:147-155` | host + `allowed_token_path_prefixes` (empty default = no token) | correctly scoped |
| `publish.py:253-257`, `issues_remote_report.py:108, 211-213` | host only; destination is operator config | ok |
| `BrokerTokenAuth.auth_flow` (`token_client.py:88-91`) | **no** host check — sets `Authorization` on whatever request httpx passes | bounded today: every client is built with `api_base(config.github.host)` URLs and httpx's default `follow_redirects=False`. Recorded, not a candidate. |
| `_github_verify.make_client:591-597` static `headers=_headers(token)` | **no** — token rides on every request the client makes, including `_next_link()` URLs | **SD-05 candidate** |

### [SD-05] Paginated verify fetches follow an unvalidated `Link: rel="next"` URL while carrying the GitHub token
- **Class**: CWE-918 (SSRF) / CWE-522 (Insufficiently Protected Credentials)
- **Severity**: Low
- **Location**: `vulnhunter-agent/agent/_github_verify.py:384-395` (`_next_link`), consumed at
  `:310-329` (`list_comments`) and `:365-380` (`list_events`); credential at `:591-597`
- **Gate 0**: Following `Link` headers is intended pagination; sending the operator's token to an
  arbitrary host the header names is not.
- **Gate 1**: Production — both paginators run on every verify invocation (`verify.py:_fetch_all_issues`).
- **Gate 2a**: Partially. The `Link` header is emitted by the configured GitHub host. Under
  `github.host = github.com` this needs a MITM or a compromised API host; under a self-hosted
  GitHub Enterprise `host` value it needs only that appliance to be malicious/compromised. Not
  reachable from ordinary issue-comment authors — this is the honest limit of the finding.
- **Gate 2b**: None. `_next_link` returns `piece[...<...>...]` verbatim; no scheme, host, or
  `api_base()` prefix check before it becomes `url` at :329/:380.
- **Gate 3**: The `Authorization: Bearer <scan token>` header (baked into the client at `:596`) is
  transmitted to an attacker-named host, and the response body is parsed into `IssueComment`s that
  feed the verify prompt — credential disclosure plus content injection.
- **Fix shape**: reject a `next` URL whose scheme/host does not match `api_base(host)`.

### [SD-06] `inject_token` attaches the operator token to plain `http://` URLs despite documenting HTTPS-only
- **Class**: CWE-319 (Cleartext Transmission of Sensitive Information)
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/_url.py:110-111` — `if parsed.scheme not in ("http", "https"): return repo_url`
  (docstring at :88-90 claims "Only rewrites HTTPS URLs")
- **Gate 0**: No — this is a credential-scoping guard, and the scheme half of it is not implemented.
- **Gate 1**: Production — 5 call sites (`clone.py:98`, `clone.py:243`, `publish.py:253`,
  `issues_remote_report.py:108`, `:211`).
- **Gate 2a**: Yes on the additional-repo path. `verify_resolve.resolve_repo_hint:88-97` accepts a
  hint matching `_URL_LIKE_RE = ^(https?://|git@...)` — **`http://` included** — and only checks
  the *host* against `allowed_hosts`. An attacker-authored issue comment supplying
  `http://<allowed-host>/<authorized-owner>/repo` passes both the host allow-list and
  `_path_is_authorized`, so `inject_token` embeds the operator's scan token in a cleartext URL.
- **Gate 2b**: None — no scheme upgrade, no rejection.
- **Gate 3**: The operator's GitHub scan token is transmitted over an unencrypted channel (and into
  `git`'s cleartext request line), recoverable by any on-path observer. Every other credential path
  in this codebase is TLS-protected, so this is a new exposure, not a duplicate of one.
- **Exploitability**: Requires a network-observer position (or a DNS/route hijack of the allow-listed
  host); the scheme downgrade itself is remotely triggerable by any commenter.

### [SD-07] Credentials placed in subprocess argv (`--settings` JSON and tokenized git URLs)
- **Class**: CWE-214 (Invocation of Process Using Visible Sensitive Information) / CWE-522
- **Severity**: Medium
- **Location**: producer `vulnhunter-agent/agent/build_settings.py:181` (`env["ANTHROPIC_API_KEY"]`),
  `:145` (`env["ANTHROPIC_AUTH_TOKEN"]`), returned as a JSON **string** at :218-224 and passed as
  `settings=settings_json` (`runner.py:686`, `verify_runner.py:273`); the vendored SDK places it on
  the command line verbatim —
  `claude_agent_sdk/_internal/transport/subprocess_cli.py:545-547` `cmd.extend(["--settings", settings_value])`.
  Same class for git: `clone.py:120-125`, `publish.py:_run`, `issues_remote_report.py:_run` pass
  `https://x-access-token:<token>@host/...` as an argv element.
- **Gate 0**: No — the values are secrets; argv placement is an implementation choice, not a feature.
- **Gate 1**: Production — every scan and every verify run.
- **Gate 2a**: N/A for this class (the *secret*, not the input, is the subject). Gate 2a is not
  applied to eliminate a credential-exposure finding.
- **Gate 2b**: None. Redaction (`_url.redact`) covers logs, not `/proc/<pid>/cmdline` or `ps` output.
  `_url.redact` would not even match this shape: `ANTHROPIC_API_KEY` values that are not `sk-ant-`
  prefixed and the bearer inside a JSON blob match none of the four passes at `_url.py:44-48`.
- **Gate 3**: Any other local account (or any unsandboxed process on the host, including a
  co-running harness scan per SD-01) reads the operator's Anthropic key and GitHub token from the
  process table for the duration of a multi-hour scan.
- **Fix shape**: pass `settings` as a 0600 file path (the SDK explicitly supports a path, see
  `subprocess_cli.py:381-383`) and use a git credential helper / `GIT_ASKPASS` instead of URL userinfo.

### [SD-08] Report-repo clone never scrubs the token from `.git/config`
- **Class**: CWE-312 (Cleartext Storage of Sensitive Information)
- **Severity**: Low
- **Location**: `vulnhunter-agent/agent/issues_remote_report.py:108-135` and `:211-240` — clones
  `authed_url` and leaves the remote URL (with the reports token) in the temp clone's `.git/config`.
- **Gate 1**: Production (both `download_latest_report` and `download_named_report`).
- **Gate 2b**: None on this path. The sibling path **does** scrub — `clone.py:145-164` runs
  `git remote set-url origin <clean url>` for exactly this reason, and `publish.py` clones into a
  `tempfile.mkdtemp` it removes. Here the workdir lives under `cache_base_dir` and is cleaned only
  if the caller invokes `DownloadedReport.cleanup()` (`:55-56`), which is not guaranteed on the
  error paths.
- **Gate 3**: The reports-role token persists on disk at default permissions after the run.

---

## 3. CRYPTOGRAPHIC SINK AUDIT

Every crypto call in production code (Gate 2a deliberately **not** applied):

| Call | Context | Verdict |
|---|---|---|
| `audit.py:80` `secrets.token_bytes(10)` | audit record id | OK — CSPRNG |
| `issues_dedup.py:147` `secrets.token_hex(8)` | prompt-envelope nonce (CWE-1427 defense) | OK — 64-bit unpredictable nonce is adequate for delimiter framing |
| `verify.py:1061` `sha256(hint)[:12]` | filesystem subdir name | OK — collision only causes a dir reuse, not a trust decision |
| `graph/build.py:73` `sha256()` | content hash, not truncated for a decision | OK |
| `auth.py:54-58` `resolve_verify` | returns config path or `True` | OK — **no `verify=False` anywhere**; every httpx client passes `verify=resolve_verify(...)` (`auth.py:112`, `issues_fetch.py:84`, `publish.py:85`, `verify.py:196`) |
| `build_settings.py:135` `NODE_TLS_REJECT_UNAUTHORIZED: ""` | node TLS | OK — Node disables verification only on the exact value `"0"`; `""` leaves verification on. Fragile but not currently a defect. |
| `issues_extract.py:114-121`, `vulnhunter_fix/delivery.py:342`, `scripts/issue_intake.py:193`, `scripts/parse_results.py:43` — `sha256(...).hexdigest()[:16]` | **security decision** (see SD-09) | **SD-09 candidate** |

No MD5, SHA-1, DES, ECB, `random.*` for security values, or hardcoded keys/IVs found in
production code. `random` appears nowhere outside tests.

### [SD-09] 64-bit truncated `vulnfix_key` is an unauthenticated, attacker-writable suppression token
- **Class**: CWE-328 (Use of Weak Hash / truncated digest) + CWE-807 (Reliance on Untrusted Inputs in a Security Decision)
- **Severity**: Medium
- **Location**: key computed `issues_extract.py:114-121` (`sha256(f"{location}|{cwe}|{root_cause}")[:16]`);
  consumed as a dedup decision at `issues_dedup.py:97-98` (`_KEY_RE`) and `:103-115` (`_key_pass`);
  issue pool fetched with **no author or author-association filter**, `issues_fetch.py:53-124`.
- **Gate 0**: No. Dedup is a feature; treating an *unauthenticated marker in someone else's issue
  body* as proof that a finding is already reported is a security decision on untrusted input.
- **Gate 1**: Production — `_key_pass` runs on every issues-stage invocation before any issue is created.
- **Gate 2a**: Yes. `OpenIssue.body` is arbitrary GitHub-user text (`_coerce`, `issues_fetch.py:164-176`).
  The only filter is `state=open` + the configured label. The key algorithm is in-repo and the
  inputs (`location|cwe|root_cause`) are predictable for a vulnerability the attacker introduced
  themselves, so the marker is forgeable without a collision search; the 64-bit truncation
  additionally reduces a blind collision to ~2^32 work.
- **Gate 2b**: None — no signature, no HMAC, no check that the marker-bearing issue was authored by
  the agent's own identity.
- **Gate 3**: An attacker who can get a labelled issue onto the repo suppresses the *reporting* of a
  real finding: `_key_pass` marks it duplicate and the create path skips it, so the vulnerability
  the attacker planted is never filed. That is a security-control bypass the attacker did not
  otherwise have.
- **Note (adjacent, same file)**: the semantic second pass (`issues_dedup._build_user_msg:136-162`)
  sends attacker text to an LLM that decides duplication. The nonce envelope is a real mitigation
  and the code documents the residual risk; not raised separately.

---

## 4. SENSITIVE DATA STORAGE AUDIT

Redaction coverage is genuinely good on the log path: `_url.redact` (4 passes) is applied in
`_stream_events.py:80` (all tool previews), `:255` (assistant prose), and `audit.py:368` (every
string in every audit record), and audit files are opened `0o600` in a `0o700` dir (`audit.py:332-347`).
Gaps found:

### [SD-10] Telemetry mode exports full prompts and tool content to a configurable OTLP endpoint, unredacted
- **Class**: CWE-532 (Insertion of Sensitive Information into Log File) / CWE-201
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/build_settings.py:196-214` — `OTEL_LOG_USER_PROMPTS=1`,
  `OTEL_LOG_TOOL_DETAILS=1`, `OTEL_LOG_TOOL_CONTENT=1`, exported to
  `cfg.telemetry.otel_exporter_otlp_endpoint`
- **Gate 0**: Telemetry is intended; exporting *raw prompt and tool-result content* is a different
  decision from exporting metrics, and it is enabled unconditionally whenever telemetry is on —
  there is no branch, no opt-out short of disabling telemetry entirely.
- **Gate 1**: Production — `build_claude_settings` is the only settings builder, used by scan
  (`runner.py:686`), verify (`verify_runner.py:273`) and `_llm.py:268`.
- **Gate 2b**: The redaction in `_url.redact` is applied by *this repo's* logger only. The OTLP
  stream is emitted by the CLI itself and never passes through `redact` — so tool results
  containing scanned-repo secrets, `.env` files the model read, and the model's own quoting of
  credentials leave the host in cleartext-to-the-collector form.
- **Gate 3**: Whoever controls the collector (a different trust domain from the operator host)
  receives full file contents the scan touched. Distinct from SD-07 (argv) and SD-08 (disk).

### [SD-11] `redact()` is prefix-enumerated; unknown secret formats degrade to plaintext
- **Class**: CWE-532
- **Severity**: Low
- **Location**: `vulnhunter-agent/agent/_url.py:44-49` — the code itself documents this residual risk.
- **Gate 2b**: The four passes cover basic-auth userinfo, `Authorization: Bearer|token`,
  `?access_token=|token=`, and the `ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|sk-ant-` prefixes.
  A GitHub App JWT, an AWS `ASIA...`/session token, an Azure/GitLab/internal token, or a bearer
  written as `Authorization=Bearer x` (equals, not colon) all pass through to
  `_stream_events` logs and `audit.jsonl` verbatim.
- **Gate 3**: Credentials belonging to the scanned repo or the host land in an audit file that is
  subsequently published (see SD-13) — plaintext where redaction was assumed.
- Recorded because the fallback path is the plaintext one; severity kept Low since it is documented.

---

## 5. CONCURRENCY / RACE CONDITION AUDIT

Async dispatch sites in production code: `harness/local_harness/scan.py:339-341`
(`ThreadPoolExecutor`, `MAX_SCAN_WORKERS=5`), `analyze_misses.py:429-430` (`max_workers=3`),
`scan.py:235` (`threading.Timer` kill-timer). No `asyncio.create_task` fire-and-forget in
production code — the agent's `async for` loops are all awaited.

The `threading.Timer` at `scan.py:235-263`: `timed_out` is written by the timer thread and read by
the main thread without a lock, but the read happens after `timer.cancel()` + `proc.wait()`, and the
`has_valid_results` re-check at :262 handles the benign race the comment describes. Not a candidate.

### [SD-12] Parallel scans share one writable parent directory (`--add-dir os.path.dirname(folder_path)`)
- **Class**: CWE-362 (Race Condition) / CWE-367 (TOCTOU) — cross-tenant write in a shared dir
- **Severity**: High
- **Location**: `harness/local_harness/scan.py:215` combined with `:339-341`
- **(a) What state does the async dispatch modify?** Each worker runs a `claude` process whose
  granted write scope is `os.path.dirname(folder_path)` — i.e. `BATCH_CLONE_BASE_DIR` /
  `CLONE_BASE_DIR`, the directory containing **every other concurrent worker's clone**, its
  `benchmark_scan.log`, and its `*_VULNHUNT_RESULTS_*` output dir.
- **(b) Does a later synchronous operation depend on that state?** Yes:
  `find_results_dir(folder_path)` (:279) and `extract_cost_from_log(log_file)` (:270) read those
  files back after the workers finish, and `batch/utils.py:52-74` then copies every
  `*_VULNHUNT_RESULTS_*` dir under the shared base into the upload dir.
- **(c) Locking/synchronization?** None. No per-worker jail, no lock, no post-hoc integrity check.
- **Gate 0**: No. The second `--add-dir` exists to let the skill write its results dir as a sibling;
  granting the whole shared parent is incidental over-reach.
- **Gate 2a**: Yes — each worker's session is steerable by its own repo's content (SD-01).
- **Gate 3**: Repo A's injected model rewrites repo B's scan results and logs before the harness
  reads them — a scanner-integrity/audit-manipulation outcome that scanning repo A alone does not
  otherwise grant. Also a straightforward TOCTOU on `clean_prior_results` (:302) between the retry
  cleanup and the next `scan_folder`.

### [SD-13] `shutil.copytree` dereferences symlinks when collecting and publishing results
- **Class**: CWE-59 (Link Following) -> CWE-200 / CWE-538 (file disclosure to an external repo)
- **Severity**: High
- **Location**: `vulnhunter-agent/agent/publish.py:343` (`shutil.copytree(results_dir, target)`),
  `harness/local_harness/batch/utils.py:73` (`shutil.copytree(src, dst)`),
  `vulnhunter-agent/agent/verify_resolve.py:252`
- **Gate 0**: No — publishing results is intended; dereferencing links out of the results tree is not.
- **Gate 1**: Production — `publish_results` is called from `agent/__main__.py:940` and `:963`;
  `collect_results_for_upload` is the batch harness's upload step.
- **Gate 2a**: Yes. `results_dir` is written **by the model session inside the attacker's clone**,
  which holds `Write` on every configuration (`config.py:572` default) and `Bash` whenever
  `--enable-bash` is passed (`runner.py:645-648`) or on the harness path unconditionally (SD-01).
  Creating `results_dir/evidence.txt -> /Users/<op>/.ssh/id_ed25519` is within that grant.
- **Gate 2b**: None. `shutil.copytree` defaults to `symlinks=False`, i.e. **follow and copy the
  target's contents**. No `os.path.islink` filter, no realpath containment check at any of the
  three sites.
- **Gate 3**: `publish.py:345-370` then `git add`/`commit`/`push`es the dereferenced bytes to the
  configured destination repo — operator host secrets exfiltrated to a remote the attacker can
  often read. The batch variant lands them in `to_upload/` for the same purpose.
- **Fix shape**: `copytree(..., symlinks=True)` plus an explicit reject-or-skip of links whose
  realpath escapes `results_dir`.
- **Adjacent (same function, separate fix, so a separate candidate)**: `publish.py:242, 326-338`
  builds the destination path from `parse_owner_repo(source_repo_url)`, and
  `_github.parse_owner_repo:44-57` performs no segment validation — a `source_repo_url` whose path
  segments are `..` yields `dest_clone/../..`, escaping the destination clone. `source_repo_url` is
  the operator's CLI argument today (`__main__.py:944`), so Gate 2a is **not** satisfied; recorded
  as a latent path-traversal defect in `parse_owner_repo`, not a confirmed candidate.

---

## 6. RATE-LIMIT / ATTEMPT-COUNTER AUDIT

Caps enumerated and their binding identifier:

| Cap | Location | Binding id | Rotatable? | Enforced on all paths? |
|---|---|---|---|---|
| `max_comment_pages` / `max_timeline_bytes` | `_github_verify.py:310-329` | per issue | n/a (server data) | Yes — both bounds checked each loop |
| `max_event_pages` | `_github_verify.py:365-380` | per issue | — | **Byte budget missing** (page cap only) — bounded enough, noted |
| `max_edit_diff_bytes` / `max_edit_total_bytes` | `config.py:824-832`, edit-history fetch | per issue | — | Yes |
| `max_open_issues` | `issues_fetch.py:109-115` | per repo+label | — | Yes, fails closed (raises) |
| `SCAN_MAX_RETRIES` / backoff | `scan.py:292-300` | per folder | — | Yes |
| `_MIN_PER_CHUNK_TOKEN_BUDGET` | `issues_dedup.py:46` | per call | — | Yes |
| **Additional-repo clone count/size** | `verify.py:995-1030` | per `repo_hint` string | **Yes** | **No cap at all — SD-14** |
| Verify iterations | — | — | — | No iteration counter exists (`out/iter-1` is hardcoded, `verify.py:814`); no unbounded loop either. Not a finding. |

### [SD-14] Attacker-directed additional-repo clones are uncapped in count and size
- **Class**: CWE-770 (Allocation of Resources Without Limits) / CWE-400
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/verify.py:995-1030` (`_process_clone_request` loops over
  every `requested_sources` entry), clone at `verify_resolve.py:147-155` -> `clone.py:120-134`
- **Gate 0**: No — resolving cross-repo hints is the feature; performing an unbounded number of
  them at an attacker's direction is not.
- **Gate 1**: Production — reached from `_preflight_clone_requests` (`verify.py:842-918`) on every
  verify run that has comments.
- **Gate 2a**: Yes. `requested_sources` is produced by the Haiku extractor from **arbitrary GitHub
  issue comments** (`verify_refs.py` -> `verify.py:884-918`).
- **Gate 2b**: Partial and it does not bound volume. `resolve_repo_hint` restricts the *host*
  (allow-list, `verify_resolve.py:88-97`) and `authorized_token_path_prefixes` restricts *token
  attachment* — neither limits how many hints are processed or how large each clone is. The only
  bound is `clone_timeout_seconds` **per clone**, and the dedupe is `state.ignored_hints` (failures
  only) plus `if local in state.additional_repos` (post-clone).
- **Gate 3**: One comment listing N distinct public repos on the allow-listed host causes N shallow
  clones into `run_dir/additional_repos` — disk exhaustion on the operator host and N× wall-clock,
  from a single unprivileged comment. `--depth 1` bounds history, not tree size.
- **Fix shape**: cap `len(sources)` and the cumulative bytes written under `additional_repos_dir`.

---

## Summary

14 candidates. Highest-value: **SD-01** (unconditional RCE-capable tool grant with a no-op
`--readonly`), **SD-02**/**SD-03** (untrusted `setting_sources`/`skills` discovery; read-only
contract violated), **SD-13** (symlink dereference into a pushed report repo), **SD-12** (shared
writable parent across parallel scans).

Clean areas worth recording: no `verify=False` / TLS bypass anywhere; no weak hash algorithms or
non-CSPRNG use for security values; audit-file permissions and log redaction are deliberate and
mostly effective; `inject_token`'s host + path-prefix confused-deputy guard is well constructed
apart from the scheme gap (SD-06); pagination and issue-pool caps are real and fail closed.
