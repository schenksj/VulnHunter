# SG-2 LOG Trace Results (verify flow)

Class group: race conditions, cache isolation, credential scope, resource
exhaustion, prototype pollution, crypto issues, integer overflow (+ CWE-532,
deserialization, CWE-295 per class file).

Audit mode: code as-written. Per partition directive, all config-defined guards
(size caps config.py:264-270, `allowed_clone_hosts`, `token_path_prefixes`,
`repo_aliases`) are evaluated as INACTIVE due to D-0 (config.py:775-783
SyntaxError). Guards hardcoded in working modules (clone.py SHA regex,
`_reject_option_like`, `_url.inject_token` host match, verify_extract marker
regex) are evaluated normally.

## Disposition summary

| # | Disposition |
|---|---|
| 2 | NO-MATCH |
| 3 | NO-MATCH |
| 6 | DESIGN-INTENT |
| 7 | DESIGN-INTENT |
| 8 | CROSS-CLASS (NAV) |
| 9 | CANDIDATE (SG2-LOG-001) |
| 11 | CANDIDATE (SG2-LOG-003) |
| 13 | CROSS-CLASS (NAV) |
| 16 | SAFE |
| 17 | SAFE |

Additional note: SG2-LOG-002 (CWE-532, token in git stderr) recorded as Low
with empirical mitigation evidence.

---

#### [SG2-LOG-001] Attacker-steered additional-repo clone authenticates with ambient operator credentials (SSH agent / credential helper), bypassing the CWE-441 token-prefix guard
- **Input**: #9 — GitHub issue comments → `repo_hint` strings (attacker-data)
- **Class**: CWE-441: Unintended Proxy or Intermediary ('Confused Deputy')
- **Severity**: High (exploitability depends on operator environment having
  ambient git credentials; see below)
- **Location**: `agent/clone.py:95-96` (env inheritance), sink at
  `agent/clone.py:118-123`; steered from `agent/verify.py:1001-1019` →
  `agent/verify_resolve.py:125-155`
- **Gate 0 (intended behavior?)**: Cloning repos referenced in fix comments is
  the designed feature, but the design *itself* treats hints as
  attacker-influenceable — that is why the token-prefix guard
  (`allowed_token_path_prefixes`, CWE-441 comment at clone.py:73-77) exists.
  The guard's presence shows unrestricted-credential cloning of hints is NOT
  the intent; the ambient-credential path simply escapes the guard.
- **Gate 1 (reachable?)**: Production path — `_preflight_clone_requests`
  (verify.py:352, 842) → `_process_clone_request` (verify.py:974) →
  `resolve_repo_hint` → `clone_additional_repo` → `shallow_clone`. No
  dev-only guard. (Package currently unimportable per D-0; audited as-written
  per partition directive.)
- **Gate 2a (attacker-controlled?)**: Yes. Attacker authors an issue comment
  containing `git@<issue-host>:<org>/<private-repo>` or
  `https://<issue-host>/<org>/<private-repo>`. verify_refs.py extractor passes
  URLs verbatim (`repo_hint` copied verbatim per its schema); the value flows
  unmodified through `_coerce_sources` (verify_refs.py:182) into
  `resolve_repo_hint`.
- **Gate 2b (sanitization?)**: `resolve_repo_hint` (verify_resolve.py:63-100)
  only checks the URL **host** against `(issue_host, *allowed_clone_hosts)` —
  the issue's own host is always allowed, so any URL on that host resolves.
  `_hint_host` handles userinfo/case/scp-form correctly (verified:
  `evil.com@allowed.com`, trailing-dot, and `git@evil.com:` all fail closed).
  The **path** is unrestricted. `inject_token` scopes only the *injected*
  token (and with config inactive, attaches none — fail-closed). But
  `shallow_clone` explicitly preserves ambient credentials: clone.py:93-96
  copies `os.environ` (incl. `SSH_AUTH_SOCK`) and states "We deliberately
  leave GIT_ASKPASS and the user's credential.helper alone so the macOS
  keychain / gh helper can still authenticate non-interactively." Those
  ambient credentials authenticate the attacker-steered clone with no
  path scoping at all. `_reject_option_like` + `--` block argv injection
  (not this issue).
- **Gate 3 (new capability?)**: Yes. Attacker names any repo on the issue's
  host that the operator's ambient SSH key / credential-helper identity can
  read — including private repos the attacker cannot access. The clone lands
  in `run_dir/additional_repos/`, is listed on the skill kickoff prompt
  (verify_runner.py:148-151), and its content enters the verifier's context;
  derived content is posted back as the verdict comment on the attacker's own
  issue thread (verify_post.py:150) — a read-out channel. Baseline: attacker
  could only have public content read. Do not eliminate under the LOG "new
  capability" rule.
- **Entry Point**: `python -m agent --mode=verify <issue-urls>`; pre-flight at
  verify.py:352.
- **Data Flow**: issue comment (attacker) → `_github_verify.list_comments`
  → `verify._build_preflight_text` (verify.py:921) →
  `verify_refs.extract_cross_repo_references` → `_coerce_sources`
  → `verify._process_clone_request` (verify.py:997) →
  `verify_resolve.resolve_repo_hint` (host-only check, :89-93) →
  `clone_additional_repo` (verify_resolve.py:125) → `clone.shallow_clone`
  (clone.py:56; env inherit :95-96; no token attached :98-103) →
  `git clone git@host:org/private-repo` authenticated by operator's SSH
  agent / credential helper → content staged under
  `run_dir/additional_repos/<sanitized>/<repo>` → skill kickoff prompt →
  verdict comment on attacker's issue.
- **Root Cause**: The CWE-441 mitigation scopes only the explicitly injected
  HTTP token (`allowed_token_path_prefixes`), while the subprocess
  environment deliberately retains every ambient git credential mechanism,
  none of which are scoped by host+path the way `inject_token` is.
- **Exploitability**: Requires the deployment to run the agent where
  `SSH_AUTH_SOCK`, a git credential helper, or an OS keychain holds a GitHub
  identity (the code comments assume exactly this: macOS keychain / gh
  helper). Attacker then needs only a comment on a closed issue the operator
  verifies. The `git@host:` scp form works even with zero HTTP credentials
  configured. Clone failure degrades silently to an R6 annotation, so probing
  is cheap and non-fatal.

---

#### [SG2-LOG-002] Operator token potentially exposed via uncaptured git stderr in `shallow_clone`
- **Input**: #16 (broker/config token) as injected by #2-derived target URL;
  failure triggerable by any clone failure (network, 401, private repo)
- **Class**: CWE-532: Insertion of Sensitive Information into Log File
- **Severity**: Low
- **Location**: `agent/clone.py:118-123` (no `capture_output`), error path
  clone.py:131-137
- **Gate 0**: Not designed — every other git call site in the package
  captures and redacts stderr (clone.py:148/224/250/275,
  issues_remote_report.py:69-77); this one is the inconsistent outlier.
- **Gate 1**: Reachable — target-repo clone on every verify run
  (verify.py:307 → verify_resolve.py:162 → clone.py:56).
- **Gate 2a**: Token is operator-controlled; log readers vary by deployment.
- **Gate 2b**: EMPIRICAL RESULT — on git 2.50.1 (Apple Git-155), the
  `fatal: unable to access '<url>'` messages for connection-refused and
  DNS-failure shapes print the URL with userinfo STRIPPED (tested locally
  against 127.0.0.1:9 and a nonexistent TLD with a credentialed URL). So
  modern git redacts these messages itself. Residual risk: (a) the HTTP
  401/auth-rejection message shape could not be tested without network and
  historically included the full URL; (b) the deployment's git version is
  not pinned anywhere in the audited tree; (c) the code relies on
  undocumented git behavior rather than its own `redact()` used everywhere
  else. Recorded Low for Phase 2b to weigh; not eliminated only because the
  defense is git-version-dependent and unverifiable for the 401 shape.
- **Gate 3**: Token would reach process stderr / collected logs on a failed
  target-repo clone — wider audience than the token holder in aggregated-log
  deployments. Weakened by Gate 2b evidence.
- **Data Flow**: `get_github_token("scan", config)` (token_client.py:55) →
  verify.py:174 → clone_target_repo → shallow_clone → `inject_token` →
  `effective_url` carries `x-access-token:<token>@host` →
  `subprocess.run([git, clone, ..., effective_url, ...])` without
  `capture_output` → git stderr inherited → logs.
- **Root Cause**: Missing `capture_output=True` + `redact()` on the initial
  clone call, inconsistent with every other subprocess site.
- **Exploitability**: Passive; requires a clone failure and log access.

---

#### [SG2-LOG-003] Verify-path fetch bounds are exclusively config-defined and currently inoperative (D-0) — unbounded comment/event/edit accumulation
- **Input**: #11 — GitHub comments / events / edit diffs (attacker-data)
- **Class**: CWE-400: Uncontrolled Resource Consumption
- **Severity**: Low (consequence of already-cataloged D-0; dedupe candidate)
- **Location**: caps defined only at `agent/config.py:264-270` (module
  unparseable, config.py:775-783); consumed at
  `agent/_github_verify.py:290-330` (`list_comments`),
  `agent/_github_verify.py:352-381` (`list_events`),
  `agent/_github_verify.py:497-540` (`list_user_content_edits`);
  callers pass config values at verify.py:519-525, 581-590
- **Gate 0**: Not designed — the bounding loops exist in code; only their
  limit values are missing.
- **Gate 1**: Reachable on every verify run with a closed issue.
- **Gate 2a**: Attacker-controlled — issue comment volume, and (for edit
  history) the attacker's own edits to their issue body.
- **Gate 2b**: Per partition directive the config-defined caps
  (`max_comment_pages`, `max_timeline_bytes`, `max_event_pages`,
  `max_edit_diff_bytes`, `max_edit_total_bytes`) evaluate as INACTIVE — the
  sole definitions live in the unparseable config.py. The module-level
  constants in _github_verify.py:38-42 are function-signature defaults but
  every production caller overrides them with the (broken) config values.
  As written, no operative bound: `while url:` follows every
  `Link: rel="next"` page and accumulates all bodies/diffs in memory.
- **Gate 3**: Attacker floods an issue with comments (or edit history) →
  each page is a 30s-timeout round trip with no overall deadline, and memory
  grows with volume → the verify run hangs/OOMs; repeated runs are
  consistently DoS-able while the flooding persists. Beyond the Gate-3
  baseline ("have content read"): availability loss of the pipeline.
- **Data Flow**: attacker comments → `list_comments` (paginates unboundedly)
  → accumulated `list[IssueComment]` → `build_narrative` /
  `_build_preflight_text` / LLM prompt. Parallel flows for events and
  GraphQL edit diffs.
- **Root Cause**: Security-relevant bounds have no in-code fallback; their
  only source is a module that currently fails to parse.
- **Exploitability**: Unauthenticated (any GitHub user who can comment on
  the repo's issues). Note: even the intended caps (20 pages / 5 MB) bound
  this to nuisance level; the finding is the D-0 amplification.

---

## Cross-class flags

- **CROSS-CLASS #13 → NAV (suspected CWE-59 / CWE-22)**:
  `agent/verify_resolve.py:252` — `shutil.copytree(downloaded.path, target)`
  runs with default `symlinks=False` over a git checkout of the publish
  destination (attacker-influenced content, issues_remote_report.py:217-236).
  Git materializes committed symlinks on checkout; copytree then follows them,
  reading arbitrary local files/dirs (absolute or `..`-relative link targets)
  into the verify scratch tree, where the skill (Read tool) and the LLM can
  surface contents into the issue comment. Not my class group.
- **CROSS-CLASS #8 → NAV (suspected CWE-22)**: attacker-controlled
  `results_dir` marker → `stage_report` (verify_resolve.py:201-255) /
  `rglob` (issues_remote_report.py:247) / same copytree sink. The
  `_RE_RESULTS_DIR` + `_RESULTS_DIR_FORBIDDEN` re-check requested by the
  partition (absolute paths, `..` variants, symlinks, case, trailing
  separators, URL-encoding) is a NAV evaluation. No LOG-group sink.

## NO-MATCH / SAFE / DESIGN-INTENT rationales (LOG group)

- **#2 (issue URLs, operator)**: NO-MATCH. Host/owner/repo reach
  `api_base`, `inject_token` (host-matched, self-consistent), httpx and git
  argv — no LOG sink under attacker control (operator-trust input;
  Gate 2a fails for any hypothesized candidate).
- **#3 (--commit SHA, operator)**: NO-MATCH. `^[0-9a-f]{7,40}$`
  (clone.py:28, enforced :205) — type-constrained; reaches only git argv.
- **#6 (config TOML)**: DESIGN-INTENT. `repo_aliases` / `allowed_clone_hosts`
  / `token_path_prefixes` are operator-authored trust by design
  (verify_resolve.py:78-81: "Aliases are config, so they are trusted
  regardless of host"). Operator misconfiguration is out of threat model.
- **#7 (VULNHUNT_* env)**: DESIGN-INTENT. Same trust class as #6.
- **#16 (broker token files, privileged-local)**: SAFE. `_read_broker_file`
  retry-once (50 ms) absorbs the documented atomic-rename window
  (token_client.py:96-112); a persistently malformed file raises and aborts
  the run (fail-closed). Writer is trusted local infra; no attacker write
  path found.
- **#17 (OAuth token endpoint response)**: SAFE. Endpoint is
  operator-configured. Missing `access_token` → `AuthTokenError`
  (auth.py:104-107); non-int `expires_in` → `ValueError` aborts the run —
  both fail-closed. No weak-crypto/TLS-downgrade: `resolve_verify` returns
  True or an operator CA bundle (auth.py:37-42); no `verify=False` anywhere
  in the package (grep-verified).

## Absent-input analysis (LOG scope)

- Markers absent (#8): `MarkerExtractionError` → run aborts (fail-closed). ✓
- Edits absent (#11): `edits=[]` → current REST body used — correct (no
  edits means untampered); not a validation skip. ✓
- Comments absent (#11): empty narrative, pre-flight skipped; no security
  block conditioned on presence. ✓
- Broker file absent (#16): exception after one retry → exit 3. Fail-closed. ✓
- No conditional-validation-bypass (CVB) patterns found for LOG classes.

## Negative sweep (class coverage)

- Prototype pollution: N/A (Python).
- Deserialization: only `json.loads` / `tomllib` — safe parsers.
- Weak RNG: none in scope (`secrets` used where needed — issues_dedup.py:147,
  audit.py:80).
- Weak hashes: only `hashlib.sha256` for non-security name fallback
  (verify.py:1061).
- Integer overflow: N/A (Python unbounded ints).
- Race conditions: verify flow is sequential asyncio within one coroutine;
  `stage_report` check-then-act (`target.exists()` → rmtree → copytree,
  verify_resolve.py:250-252) has no concurrent actor (per-run unique
  run_dir). Clone-reuse cache (clone.py:83-86) is scoped to per-run scratch
  dirs in verify mode — no cross-run poisoning. Additional-repo clone subdirs
  are per-hint sanitized names (verify.py:1036-1063); a same-name repo from
  two different hints lands in different parents, so no within-run cache
  confusion. Run-ID timestamp collision (verify.py:778, 1-second resolution)
  requires two operator runs in the same second on the same repo+scan —
  not attacker-reachable.
- `http://` URL hints on an allow-listed host (plaintext clone): eliminated
  Gate 3 — no new capability for the issue-author attacker absent a separate
  network attacker; cloned content is untrusted by design either way.
