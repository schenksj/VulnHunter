# Partition SG-1 — LOG class-group trace results

Scope: race conditions, cache/state isolation, credential scope, resource exhaustion,
prototype pollution, crypto, integer overflow.
Target: `/Users/schenksj/tmp/x/vulnhunter` (read-only static analysis).
Files traced: `vulnhunter-agent/agent/{__main__,clone,_url,_github,repo_properties,runner,build_settings,manifest}.py`
plus shared infra reached from them (`config.py`, `auth.py`, `token_client.py`, `verify_resolve.py`, `verify.py`).

---

## CANDIDATES

### [VULN-SG1-LOG-001] Clone-directory cache key omits repo owner; existing clone reused without identity verification
- **Input**: AC-2 (CLI positional target repo URL) + AC-5 (`--clone-dir`) + AC-6 (`--re-clone`, absent-input default) — with the *repo name* attacker-chosen (any GitHub user names their own repo)
- **Class**: CWE-706 / cache-key-completeness + collision (LOG "Cache/State Isolation Failures"); secondary CWE-349
- **Severity**: High
- **Location**: `vulnhunter-agent/agent/clone.py:44-52` (`_derive_repo_name`), `clone.py:81-86` (reuse branch)
- **Gate 0 (intended behavior?)**: No. Clone reuse is a caching optimisation, not a feature the caller asks for. The cache key is meant to identify "this repo"; it does not. Gate 0 does not exempt an isolation control that silently mis-identifies its own cache entry.
- **Gate 1 (reachable?)**: Production. `shallow_clone` call sites: `__main__.py:902` (scan mode, primary), `verify_resolve.py:148` (`clone_additional_repo`), `verify_resolve.py:188` (`clone_target_repo`), `clone.py:211` (`clone_at_commit`). All non-test.
- **Gate 2a (attacker-controlled?)**: Yes. `_derive_repo_name` keys only on the **last path segment** of the URL, after `re.sub(r"[^A-Za-z0-9._-]", "_", ...)` and `.git` stripping. Per the SG-1 threat model, the G1 attacker is "anyone who authors a repository that gets scanned" — they choose the repo *name* freely. `clone_base_dir` defaults to `./clones` (`config.py:547-549`), shared by every scan on the host.
- **Gate 2b (sanitization?)**: None. The reuse branch is:
  ```
  target = base / _derive_repo_name(repo_url)     # clone.py:81
  if target.exists():
      if not re_clone:
          logger.info("Reusing existing clone: %s", target)
          return target                            # clone.py:83-86
  ```
  There is **no** check that `target`'s `origin` remote, HEAD, or any identity marker matches `repo_url`. `re_clone` defaults to `False` (`--re-clone` is `store_true`, `__main__.py:136-140`), so the default path is "reuse". Contrast `harness/local_harness/clone.py:23-34,51-54`, which keys on `f"{repo_name}_{commit_hash[:8]}"` **and** calls `is_at_commit()` before reusing — the agent has neither guard.
- **Gate 3 (new capability?)**: Yes, three distinct outcomes the documented G1 baseline ("publish a repo and get it scanned") does not grant:
  1. **Scan-result substitution.** Attacker publishes `evil/vulnhunter`; it is scanned first. A later scan of `capitalone/vulnhunter` resolves to the same `./clones/vulnhunter` and returns the attacker's tree. The victim repo is never fetched, yet the run is published/attributed to it (`__main__.py:902-925`, `publish_results(..., source_repo_url=repo_url)`).
  2. **Attacker content published under the victim's identity.** The reused clone's `origin` is the attacker's URL, so `runner._git_repo_url` (`runner.py:295-299`) and `_repo_slug_from_url` (`runner.py:330-350`) feed the attacker's slug into the LLM prompt (`runner.py:657-666`) and into the audit stream's `repo_slug` (`runner.py:571-580`, `__main__.py:1190-1203`).
  3. **Collision without a shared name.** Sanitization is not injective: `owner/my repo`, `owner/my+repo` and `owner/my_repo` all collapse to `my_repo`; `owner/repo.git` and `owner/repo` collapse to `repo`; an empty/`/`-only path collapses to the literal `repo` (`clone.py:52`). An attacker can therefore collide with a target whose name they cannot register.
  No cited path gives the attacker any of these outcomes today.
- **Entry Point**: `python -m agent --mode=scan <repo-url>` (`__main__.py:1298`); also `--mode=verify` via `verify_resolve.clone_target_repo:188`.
- **Data Flow**: `args.targets[0]` (`__main__.py:796`) → `repo_url` → `shallow_clone(repo_url, clone_base, re_clone=args.re_clone)` (`__main__.py:902-909`) → `_derive_repo_name(repo_url)` (`clone.py:44-52`) → `target = base/<name>` (`clone.py:81`) → `target.exists() and not re_clone` → **return stale/foreign tree** (`clone.py:83-86`) → `run_vulnhunt(clone_dir, ...)` (`__main__.py:910`) → `_git_context` / `_compute_results_dir` / prompt / publish.
- **Root Cause**: The clone cache is keyed on an unqualified, lossily-sanitized repo basename, and the cache hit is trusted without verifying that the cached directory is actually a clone of the requested URL.
- **Exploitability**: Practical on any host that scans more than one repository into a shared `clone_base_dir` — which is the default and is exactly the batch/fleet workflow (`harness/local_harness/batch/run.py:2`). No race required; only that the attacker's repo is scanned at some point before the victim's.
- **Related interaction (same root cause, note only)**: because the reused clone still contains the previous run's `*_VULNHUNT_RESULTS_*` directory, the *second* scan of a genuinely-same repo aborts via `PriorResultsError` (see LOG-002) — i.e. re-scans fail closed while cross-repo collisions fail open.

### [VULN-SG1-LOG-002] Repo-controlled scan suppression: a planted `*_VULNHUNT_RESULTS_*` directory aborts the scan
- **Input**: AC-53 / AP-75 — cloned-repo directory contents (repo-controlled)
- **Class**: CWE-400 (availability) / logic flaw — untrusted input gates a security-critical operation
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/runner.py:417-431` (`_check_no_prior_results`)
- **Gate 0 (intended behavior?)**: The *check* is intended (don't let the model read its own prior output). Its **input domain** is not: it scans the untrusted clone tree, so the repo under audit gets a veto over whether it is audited. Gate 0 explicitly does not cover a security control that untrusted input can turn off/abort.
- **Gate 1 (reachable?)**: Production — called unconditionally at `runner.py:611` inside `run_vulnhunt`, which is the only scan path (`__main__.py:910`).
- **Gate 2a (attacker-controlled?)**: Yes. The predicate is `entry.is_dir() and "_VULNHUNT_RESULTS_" in entry.name` over `clone_dir.iterdir()` — every top-level entry of the attacker's repository.
- **Gate 2b (sanitization?)**: None; substring match on an attacker-chosen directory name. There is no attempt to distinguish a directory the agent itself created (`_compute_results_dir`, `runner.py:387-395`) from one that arrived in the clone.
- **Gate 3 (new capability?)**: Yes. `PriorResultsError` propagates out of the `try` at `runner.py:609-624` and re-raises, so the scan never starts, no findings are extracted, and no issues are filed. The threat model's G1 baseline grants "publish a repository and get it scanned" and explicitly **not** "suppressing a finding from being filed". Committing an empty directory named e.g. `docs_VULNHUNT_RESULTS_x/` permanently exempts the repo from scanning.
- **Entry Point**: `python -m agent --mode=scan <repo-url>`
- **Data Flow**: repo file tree → `shallow_clone` (`clone.py:110-120`) → `clone_dir` → `run_vulnhunt` (`__main__.py:910`) → `_check_no_prior_results(clone_dir)` (`runner.py:611`) → `raise PriorResultsError` (`runner.py:426-431`) → scan aborted.
- **Root Cause**: A self-protection invariant is enforced by pattern-matching attacker-controlled filenames instead of tracking agent-created state out-of-band (e.g. keeping results outside the clone, or recording the created path).
- **Exploitability**: Trivial — one committed empty directory. Note git does not track empty dirs, so the attacker adds any file inside it.

### [VULN-SG1-LOG-003] `bedrock_sigv4` sandbox grants the scanning model read access to `~/.aws` while it processes untrusted repository content
- **Input**: AC-32 (`HOME` via `expanduser`) + AC-29/AC-33 (`anthropic.auth_mode = "bedrock_sigv4"`), combined with AP-71..AP-75 (repo-controlled content the model reads)
- **Class**: CWE-522 / CWE-668 — credential scope over-permissioning (LOG "Credential/Policy Scope Over-Permissioning")
- **Severity**: High
- **Location**: `vulnhunter-agent/agent/build_settings.py:62-76` (`_sandbox_allow_read_paths`), consumed at `build_settings.py:100-113` (`_build_sandbox`)
- **Gate 0 (intended behavior?)**: The carve-out is deliberate and documented (SSO/profile credentials must be readable). But the *grantee* is wrong: the allow-list is a single filesystem policy for the whole Claude Code process, so it is granted to the **model's `Read` tool** as much as to the CLI's SigV4 signer. A credential-scope grant that leaks to an untrusted consumer is a finding, not a feature.
- **Gate 1 (reachable?)**: Production. `build_claude_settings` is called at `runner.py:669-671` (scan) and mirrored in `verify_runner.py`. `auth_mode` is validated to accept `"bedrock_sigv4"` (`config.py:437-441`); default is `api_key` (`config.py:433`), so the finding is config-gated, not dev-gated — `bedrock_sigv4` is a first-class supported production mode.
- **Gate 2a (attacker-controlled?)**: The path is not attacker-controlled; the **consumer** is. The model reads the attacker's repository verbatim under `cwd=clone_dir` (`runner.py:678`), so repo content is a prompt-injection channel into a session whose filesystem policy includes `~/.aws`.
- **Gate 2b (sanitization?)**: None between the injection source and the read. `sandbox.enabled` defaults `True` (`config.py:504-507`) but the allow entry is deliberately more specific than the `/home` / `/root` deny prefixes and wins (comment at `build_settings.py:66-73`). `Read` is in the default `allowed_tools` (`config.py:553-575`: `["Agent", "Glob", "Read", "Write"]`), and `tools`/`allowed_tools` are set to the same list with `permission_mode` defaulting to `acceptEdits` (`config.py:575-577`) — i.e. no prompt on read.
- **Gate 3 (new capability?)**: Yes — long-lived AWS credentials (`~/.aws/credentials`, `~/.aws/config`, the SSO token cache) become readable by an agent steered by attacker text. `Write` is also allowed and the results directory is published to the reports repo (`__main__.py:930-945`), giving an exfiltration path that does not need the network allow-list (`allowedDomains` is limited to the Bedrock host + regional STS, `build_settings.py:78-96`). The G1 baseline explicitly excludes influencing "the operator's tokens".
- **Entry Point**: `python -m agent --mode=scan <repo-url>` with `[anthropic] auth_mode = "bedrock_sigv4"`.
- **Data Flow**: `auth_mode` (`config.py:432-441`) → `_sandbox_allow_read_paths` appends `os.path.expanduser("~/.aws")` (`build_settings.py:74`) → `_build_sandbox` `filesystem.allowRead` (`build_settings.py:104-107`) → settings JSON (`build_settings.py:216-222`) → `ClaudeAgentOptions(settings=settings_json, tools=effective_tools, cwd=clone_dir)` (`runner.py:669-682`) → model with `Read` reads attacker repo **and** `~/.aws`.
- **Root Cause**: The sandbox's read allow-list is scoped to the process rather than to the credential-signing code path, so a carve-out made for the SigV4 signer is inherited by the untrusted-content-processing model session.
- **Exploitability**: Requires the operator to run `bedrock_sigv4` (a documented, supported mode) and requires prompt injection to land. No Bash needed — `Read` suffices.

### [VULN-SG1-LOG-004] Unsynchronized check-then-act on the shared clone directory across concurrent scans
- **Input**: AC-2 (target URL), AC-5 (`--clone-dir`), AC-6 (`--re-clone`)
- **Class**: CWE-367 (TOCTOU) / CWE-362 — check-then-act race on shared state
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/clone.py:78-120`; secondary `runner.py:609-624`
- **Gate 0 (intended behavior?)**: No — this is an unguarded concurrency window, not a feature.
- **Gate 1 (reachable?)**: Production, and parallelism is a first-class workflow: `harness/local_harness/batch/run.py:2` ("clones repos from REPO_LIST.txt and scans them **in parallel**"), `harness/local_harness/scan.py:320-341` (`ThreadPoolExecutor(max_workers=MAX_SCAN_WORKERS)` around `subprocess.Popen` of the scanner).
- **Gate 2a (attacker-controlled?)**: Partly — the attacker controls the repo *name*, which is what decides whether two concurrent scans collide on the same `target` path (same root cause as LOG-001). Two victim repos with the same basename collide with no attacker at all.
- **Gate 2b (sanitization?)**: None. There is no lock file, no `O_EXCL` directory claim, and no PID/ownership marker:
  - `base.mkdir(parents=True, exist_ok=True)` then `target = base/<name>` then `target.exists()` then `shutil.rmtree(target)` then `git clone` (`clone.py:78-120`) — process B can `rmtree` the tree process A is mid-scan on.
  - `_check_no_prior_results(clone_dir)` immediately followed by `results_dir.mkdir(exist_ok=False)` (`runner.py:611-620`) is itself check-then-act; the in-code comment calls a same-second collision "essentially impossible", but `_compute_results_dir` has only second precision (`runner.py:387-395`) and the batch runner launches workers together.
- **Gate 3 (new capability?)**: Yes — a scan reads a partially-deleted or half-cloned tree and reports on it, or crashes mid-run, producing a report that does not correspond to any commit of any repo. This violates the "one report ↔ one scanned tree" invariant the manifest/audit trail depends on (`manifest.py:75-108`, `runner.py:571-580`).
- **Entry Point**: concurrent `python -m agent --mode=scan` invocations sharing `clone_base_dir` (default `./clones`, `config.py:547-549`).
- **Data Flow**: two processes → `shallow_clone` (`clone.py:78-120`) → same `target` Path → interleaved `exists()` / `rmtree()` / `clone` / read.
- **Root Cause**: The clone directory is shared mutable state with no mutual exclusion; every operation on it is check-then-act.
- **Exploitability**: Requires concurrency (adjustment factor: down one tier), but concurrency is the supported batch mode and the collision key is attacker-influenceable.

---

## CROSS-CLASS

- **CROSS-CLASS (AP-71, AP-73 — git branch name and `remote get-url origin`)** — `runner.py:289-299` → `_build_vulnhunt_prompt` (`runner.py:180-260`, interpolated at `runner.py:657-666`) → LLM prompt. Repo-controlled text is concatenated into the model's instruction block with no delimiting or escaping. Suspected class: **INJ** (prompt injection, CWE-1427).
- **CROSS-CLASS (AC-51 — `git rev-parse HEAD` stdout / AP-72)** — `__main__.py:429`, `runner.py:280,290` → results-directory naming and publish path segments. Suspected class: **NAV** (path construction from subprocess output).
- **CROSS-CLASS (AC-53 — results-dir name / scan report)** — `__main__.py:1183-1203`, `_github.py:56-62` (`extract_timestamp`) → publish path + audit `report_id`. Suspected class: **NAV**.
- **CROSS-CLASS (AC-2 on the scan path — missing `allowed_token_path_prefixes`)** — `__main__.py:902-909` calls `shallow_clone` without `allowed_token_path_prefixes`, so `_url.inject_token` (`_url.py:79-126`) attaches the operator's scan token to **any** path on `config.github.host`. The host pin holds (`_url.py:114-119`), and `repo_url` is operator-supplied here, so this is not a LOG credential-scope finding as-is; flagged for **NAV** confused-deputy review (CWE-441) because the threat model already notes the path pin is unused on the scan clone.
- **CROSS-CLASS (AP-74 / model-written files)** — `manifest.write_manifest` does `tmp_path.write_text(...)` then `os.replace` into `results_dir` (`manifest.py:105-108`) *after* the sandboxed session ends, running unsandboxed. `results_dir` is created `exist_ok=False` and the model has no symlink primitive without `Bash`, so this is not exploitable today; flagged for **NAV** should `--enable-bash` reachability be revisited.

---

## SAFE / NO-MATCH / DESIGN-INTENT (LOG sinks only)

| Input | Disposition | Reason |
|---|---|---|
| AC-1 `--mode` | SAFE | `choices=` constrained argparse enum (`__main__.py:91-105`); dispatch only, reaches no LOG sink. |
| AC-2 targets | **CANDIDATE** | See LOG-001, LOG-004. |
| AC-3 `--config` | NO-MATCH | Path to `load_config`; TOML parse only, no LOG sink. |
| AC-4 `--model` | SAFE | Flows to `_model_tag` (`runner.py:102-130`) — `re.findall(r"\d")` + fixed family list, no backtracking, no allocation sink. `_LONG_CONTEXT_RE` (`build_settings.py:23`) is a fixed alternation, ReDoS-free. |
| AC-5 `--clone-dir` | **CANDIDATE** | See LOG-001/004 (it is the collision namespace). Operator-supplied value itself is design-intent. |
| AC-6 `--re-clone` | **CANDIDATE** | Absent-input analysis: default `False` selects the unverified-reuse branch (`clone.py:83-86`). See LOG-001. |
| AC-7 `--scan-id` | SAFE | Into `OTEL_RESOURCE_ATTRIBUTES` (`build_settings.py:196-205`); telemetry attribute, no LOG sink. |
| AC-8..AC-14 mode flags | SAFE (fail-closed) | Absent-input analysis: `effective_read_only = True if args.read_only is None else args.read_only` (`__main__.py:845`) fails **closed**; `--enable-bash` absent → `Bash` stripped unconditionally at `runner.py:641-643` and only re-added by the CLI flag (config cannot re-enable it); the `enable_bash`/`read_only` pairing is asserted twice (`__main__.py:847-859`, `runner.py:644-652`). |
| AC-15..AC-18 verify controls | SAFE | `--commit` is hex-gated by `_COMMIT_SHA_RE` (`clone.py:27`, enforced `clone.py:203-208`) before any argv; `--scratch-dir` is containment-checked (`verify.py:751-764`). |
| AC-19..AC-27 logging/audit | SAFE | Log level/paths; `--repo-property NAME=VALUE` parsed at `__main__.py:704-724` into a metadata dict, no LOG sink. |
| AC-28 `VULNHUNT_AGENT_CONFIG` | NO-MATCH | Config file path; operator trust, no LOG sink. |
| AC-29 `VULNHUNT_<SECTION>_<KEY>` | Partly **CANDIDATE** | The only LOG-relevant key is `anthropic.auth_mode` → LOG-003. Others are typed via `_resolve(..., kind=)` (`config.py:358-393`); no unbounded allocation or crypto selection is env-driven. |
| AC-30 `ANTHROPIC_API_KEY` | SAFE | Consumed only as `env["ANTHROPIC_API_KEY"]` in the settings JSON (`build_settings.py:184`); never logged (only `logger.debug` prefix/suffix at `runner.py:544-549`, DEBUG-gated by design). |
| AC-31 `os.environ.copy()` into git | DESIGN-INTENT | `clone.py:95,237` — inheriting the operator's environment is required for `credential.helper` / keychain auth to work (documented `clone.py:88-93`); `GIT_TERMINAL_PROMPT=0` is added. Origin is the operator's own process env, not attacker-reachable. |
| AC-32 `HOME` / `expanduser` | **CANDIDATE** | See LOG-003 (`build_settings.py:74`). `config.py:339,346` use is config-path resolution only — SAFE. |
| AC-33 TOML config | SAFE | `tomllib` parse (`config.py:421-422`); no `yaml.load`/`pickle`/`unserialize` anywhere in the partition — deserialization sinks are absent. |
| AC-34..AC-36 alias/host/prop maps | SAFE | `allowed_clone_hosts` is an allow-list that **fails closed** on absence: `resolve_repo_hint` (`verify_resolve.py:87-100`) returns `None` for a URL-shaped hint whose host is not in `allowed_hosts`; the default empty tuple therefore denies all URL hints. `authorized_token_path_prefixes` (`verify_resolve.py:105-122`) derives prefixes from operator aliases only, and the default `()` at `verify_resolve.py:132` denies **all** token attachment on attacker-influenced clones. Correct credential scoping. |
| AC-37 broker token file | SAFE | `token_client.py:96-112`: `json.loads` of a sidecar-written file, `.get("token")` type- and emptiness-checked (`:107-111`). Explicitly no in-agent cache (`BrokerTokenAuth.auth_flow`, `:158-162`, re-resolves per request) — no stale-credential/revocation window. The 50 ms retry (`:105`) absorbs the rename race and retries exactly once; no unbounded loop. |
| AC-38/AC-39 OAuth token JSON | SAFE | `auth.py:138-147`: `expires_in` coerced via `int()` with a config default; `expiry_safety_factor` defaults to **0.9** (`config.py:478-480`), so the cached bearer always expires *before* the issuer's stated lifetime — no over-long revocation window. TLS verification is on (`resolve_verify`, `auth.py:56-61`, returns `True` or a CA-bundle path; there is **no** `verify=False` anywhere). `response.text` in the exception (`auth.py:135`) comes from the operator-configured token endpoint. |
| AC-40 preflight body/headers | SAFE (Low, noted) | `__main__.py:605,631-634`: body truncated to 500 chars, headers from a fixed allow-list. `_token_fingerprint` (`__main__.py:655-663`) emits 4+4 chars of a ≥8-char token — deliberate and documented; 8 of 40 characters is not a practical credential disclosure. Not raised as a candidate. |
| AC-41/AC-42 `/properties/values` | SAFE | `repo_properties.py:180-219`: non-list payloads rejected, non-dict entries skipped, unknown property names dropped via `property_map.get(prop)` (`:213-217`), values normalized by `_stringify` (`:223-235`). Bounded, type-checked; `resp.text[:200]` truncated. |
| AC-51..AC-54 git stdout/stderr, results-dir names | CROSS-CLASS | See CROSS-CLASS section. `_run_git` (`runner.py:352-383`) has a 10 s timeout and static argv; `subprocess.run` never uses `shell=True` anywhere in the partition. |
| AC-55/AC-56 build version, schema file | SAFE | `manifest._load_schema` (`manifest.py:111-116`) resolves from `Path(__file__).resolve().parent.parent`, i.e. the installed package — **not** the scanned clone, so a malicious repo cannot substitute the schema. Validation runs pre-write (`manifest.py:92-104`) and the commit is atomic via `os.replace`. |
| AP-71..AP-75 repo-controlled git metadata | CROSS-CLASS (INJ/NAV) | Reaches the LLM prompt and path construction, not a LOG sink. |
| AP-76 `os.environ.copy()` (publish) | DESIGN-INTENT | Same rationale as AC-31. |
| AP-77 model name | SAFE | See AC-4. |
| AP-78/AP-79 Anthropic bearer, GitHub tokens | SAFE | Credential-scope review: the token is attached only after a host match (`_url.py:114-119`) and, on attacker-influenced clones, only after a path-prefix match (`_url.py:119-124`); it is then **scrubbed from `.git/config`** by `git remote set-url origin <clean-url>` after the clone (`clone.py:145-164`), with a warning if the scrub fails. `redact()` (`_url.py:29-50`) masks basic-auth userinfo, `Authorization: Bearer/token`, `?access_token=`/`&token=` params, and the `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`/`github_pat_`/`sk-ant-` prefixes before any log/audit write. Residual pattern-based-redaction gap is already tracked as VULN-012 in the codebase's own comment (`_url.py:46-49`). |
| AP-80 schema file | SAFE | See AC-56. |
| AP-81 `[verify]` aliases/prefixes/hosts | SAFE | See AC-34..AC-36. |

### Classes with no sink present in this partition
- **Prototype pollution (CWE-1321)** — NO-MATCH. Python only; no JS/TS in the partition file scope.
- **Integer overflow (CWE-190)** — NO-MATCH. Python ints are arbitrary-precision; no user-controlled value reaches an allocation size, array index, or loop bound. `int()` coercions (`auth.py:144`, `config.py:550,481`) feed timeouts/lifetimes only.
- **Insecure randomness / weak hashes** — NO-MATCH. The only hash use is `hashlib.sha256` for a non-security collision-avoidance suffix (`verify.py:1055-1060`); no `random`, `md5`, `sha1`, `DES`, or `RC4` on a security path.
- **Disabled TLS validation (CWE-295)** — SAFE, verified absent. No `verify=False`, no `-k`/`--insecure`, no `rejectUnauthorized`. `build_settings.py:139` sets `NODE_TLS_REJECT_UNAUTHORIZED: ""` — Node only disables verification on the exact value `"0"`, so this **blanks an inherited hostile value** and is a hardening measure, not a weakening one.
- **Deserialization** — NO-MATCH. No `pickle`, `yaml.load`, or `marshal` in the partition; only `json.loads`/`tomllib.load`, both schema- or type-checked at use.
- **ReDoS (CWE-400)** — SAFE. Every regex in scope was inspected for nested quantifiers/overlapping alternation: `_COMMIT_SHA_RE` (`clone.py:27`), `_BASIC_AUTH_RE`/`_BEARER_RE`/`_QUERY_TOKEN_RE`/`_RAW_TOKEN_RE` (`_url.py:17-27`), `_TIMESTAMP_RE` (`_github.py:17`), `_LONG_CONTEXT_RE` (`build_settings.py:23`), `_URL_LIKE_RE` (`verify_resolve.py:46`), `_normalize_repo_url`'s `^git@([^:]+):(.+)$` (`runner.py:317`). All linear; none has a catastrophic-backtracking shape.
- **Unbounded allocation** — SAFE. Every externally-sized read in scope is truncated (`resp.text[:200]` `repo_properties.py:177`; `resp.text[:500]` `__main__.py:634`) or bounded by a subprocess timeout (10 s on every `_run_git`/`_short_sha` call, `clone_timeout_seconds` default 300 on clones). No `LIMIT`/`OFFSET`, no request-DTO collections in this partition.
