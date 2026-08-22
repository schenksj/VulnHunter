# SG-2 LOG Trace Results

- **Partition**: SG-2 — publish + download stage (EP-A)
- **Class group**: LOG (race conditions, cache isolation, credential scope, resource exhaustion, prototype pollution, crypto issues, integer overflow)
- **Files traced**: `vulnhunter-agent/agent/publish.py`, `vulnhunter-agent/agent/issues_remote_report.py` (+ shared nodes `_url.py`, `_github.py`, `config.py`, `token_client.py`, `auth.py`, and the `__main__.py` stage flow)
- **Gate 1 reachability** (grep, production call sites, tests excluded):
  - `publish_results` → `agent/__main__.py:940` (scan flow, `--publish`) — REACHABLE
  - `ensure_destination_repo` → `agent/publish.py:246` (inside `publish_results`) — REACHABLE
  - `download_latest_report` → `agent/__main__.py:988` (`--no-scan --issues`) — REACHABLE
  - `download_named_report` → `agent/verify_resolve.py:236` (`--mode=verify`; sink code lives in my file scope) — REACHABLE

## Summary

| Input | Disposition |
|---|---|
| #9 `--publish/--no-publish` | NO-MATCH |
| #24 TOML config → AgentConfig | SAFE (LOG sinks) + CROSS-CLASS pointer (INJ/NAV) |
| #35 GitHub API responses (publish.py:91-135) | CANDIDATE **VULN-SG2-002** (CWE-117, Low); other flows SAFE |
| #38 Downloaded report (issues_remote_report.py) | CANDIDATE **VULN-SG2-001** (CWE-400, Medium); + CROSS-CLASS (INJ); + DESIGN-INTENT |

---

## Input #9 — CLI flag `--publish/--no-publish` (agent/__main__.py:164-178)

**Disposition: NO-MATCH** — does not reach sinks in the LOG class group.

Trace: `_resolve_modes` (`__main__.py:443-446`) resolves the flag to a boolean; `_validate_modes` (`__main__.py:454-497`) uses it only for stage-coherence validation; the boolean gates whether `publish_results` runs (`__main__.py:938`). A boolean stage toggle carries no value data into any sink — no arithmetic, allocation size, crypto parameter, cache key, counter, or credential-scope decision consumes it.

Absent-input (CVB) check: omission falls back to `config.publish.enabled` (operator config, `__main__.py:444`). All stage-combination validations fail closed: `--scan + --no-publish + --issues` rejected (`__main__.py:463-468`); `--no-scan + --issues` requires `destination_repo` + `reports_token` (`__main__.py:469-474, 493-497`); broker mode defers to `download_latest_report`'s own token check (`issues_remote_report.py:100-104`), which raises. No conditional-validation bypass.

---

## Input #24 — TOML config file → AgentConfig (agent/config.py:412-902)

**Disposition: SAFE** (for LOG-class sinks), with one CROSS-CLASS pointer.

Trace of config fields consumed in my file scope:

- `tls.ssl_cert_path` → `resolve_verify` (`auth.py:53-58`) → httpx `verify=` (`publish.py:82-88`). No `verify=False` / disabled TLS validation exists anywhere in the package (grep for `verify=False|CERT_NONE|check_hostname|_create_unverified`: 0 matches). The CA-bundle override is operator config (full trust). No CWE-295.
- `github.reports_token` / `broker_token_dir` → `get_github_token("reports", ...)` at `publish.py:72, 207, 255` and `issues_remote_report.py:100, 198`. **Credential-scope check**: the reports-role token is used exclusively for destination-repo operations (existence check, create, push, clone) and never for the scan/target repo (which uses the scan role — e.g. `issues.py:301`). `inject_token` (`publish.py:253-257`, `issues_remote_report.py:108, 211`) only attaches the token when the URL host matches `github.host` (`_url.py:114`), so the credential cannot be steered to another host. Role/scope separation is enforced and matches the documented design (`config.py:122-148`).
- `publish.branch`, `publish.destination_repo` → git argv and REST URL construction — see CROSS-CLASS note below.
- Integer config values (`issues.request_timeout_seconds` at `issues_remote_report.py:124`, `timeout_seconds`): operator-only knobs affecting the operator's own run; Python ints are arbitrary precision; no allocation-size or array-index arithmetic. No CWE-190/400 from config.
- **CWE-532**: every log/audit site in scope redacts the destination URL before emission (`publish.py:250, 273, 312, 384`; `issues_remote_report.py:137, 148, 253`), and both `_run` helpers redact argv + stderr on failure (`publish.py:179-184`; `issues_remote_report.py:73-77`). The token-bearing URL form `://x-access-token:<tok>@` is masked by `_BASIC_AUTH_RE` regardless of token format (`_url.py:16, 41`).
- **Race conditions**: no shared mutable state keyed by config in scope; workdirs are per-run `tempfile.mkdtemp`.

Gate 2a: config is operator-trust (threat-model attacker profile (a) = local CLI user, full trust); no attacker-reachable write path to the config store exists in this partition. SAFE.

**CROSS-CLASS (input #24; `publish.py:91/102/119` — `client.get(f"{api}/repos/{owner}/{name}")` etc., owner/name interpolated into REST URL paths from `publish.destination_repo`; also `publish.py:284/373` and `issues_remote_report.py:120/128/131` — `publish.branch` into git argv): suspected class INJ/NAV.** Caveat: values are operator config (full trust per this partition's threat model); flagged so the INJ/NAV agents can disposition them under a lower-trust config model if one applies.

---

## Input #35 — GitHub API responses in `ensure_destination_repo` (agent/publish.py:91-135)

**Disposition: CANDIDATE (VULN-SG2-002, CWE-117, Low)** — full write-up in Candidates section. All other #35 flows are SAFE:

- `owner_type` (`publish.py:108`): used only to choose the create endpoint; GitHub enforces authorization server-side on the subsequent POST. A forged `"User"` type with matching `login` (`publish.py:122-127`) redirects creation to `POST /user/repos` — the token identity's OWN namespace. Gate 3: the reports-token holder can call `POST /user/repos` directly with the same token; no new capability. A forged `"Organization"` type hits `/orgs/{owner}/repos`, which the server authorizes independently. No client-side authorization decision rests on #35 alone → SAFE.
- Repo-existence 200 vs 404 (`publish.py:92-95`): a forged 200 skips creation and proceeds to push — the push fails without token write access to that repo (fail-closed). A forged 404 leads to a create attempt → non-201 → `PublishError` (fail-closed). SAFE.
- **TOCTOU (check-404-then-create, `publish.py:91` → `publish.py:135`)**: concurrent creation inside the window makes the POST return non-201 → `PublishError` → exit 2 (`__main__.py:947-955`). Fail-closed; no silently-violated invariant. The "attacker pre-creates the destination and receives the pushed results" variant requires the attacker to hold repo-create rights in the destination owner's namespace AND to grant the token identity write access — an org-insider position where receiving scan results is Gate 3-equivalent to reading the configured destination directly (the operator chose that destination; repo is created `private: True` at `publish.py:112`). Not a candidate.
- `owner_resp.json()` / `me.json()` (`publish.py:108, 123`): JSON parse of remote bodies with no depth/size limit. Python's C json parser raises `RecursionError` on pathological nesting → uncaught → publish stage crashes (fail-loud DoS, exit 1). Same hostile-API precondition and same ingestion locus as VULN-SG2-002; folded in there as a secondary effect rather than a separate finding.
- No store boundary: `owner_type`/`login`/status codes are consumed in-function and never persisted; response bodies appear only in exception messages (traced in VULN-SG2-002).

---

## Input #38 — Downloaded report from publish destination repo (agent/issues_remote_report.py)

**Disposition: CANDIDATE (VULN-SG2-001, CWE-400, Medium)** — full write-up in Candidates section. Remaining flows:

- `newest = max(candidates, key=lambda p: p.name)` (`issues_remote_report.py:152`): destination-repo writers can steer "which report is newest" by planting a lexicographically-larger / future-timestamped directory name. Gate 3: a writer can equally **edit the genuine newest report's contents in place** — identical outcome (control over what the issues stage files) with no timestamp trick → eliminated as a separate finding. The underlying capability is **DESIGN-INTENT (input #38)**: filing issues from the published report is the application's core function, and the trust placed in destination-repo writers is the design assumption (module docstring, `publish.py:1-18`; the report store is the designed input to the issues stage).
- **CWE-532**: download-path logging redacts the destination URL (`issues_remote_report.py:137, 148`) and `_run` redacts argv/stderr (`:73-77`). No secret-bearing log site.
- **Deserialization**: no pickle/yaml/`ObjectInputStream` anywhere in scope; the downloaded tree is only materialized on disk here (content parsing happens in `issues_extract` — cross-class below).
- **Credential scope**: download uses the reports-role token (`issues_remote_report.py:100-108, 198-213`) with host-matched injection — matches the documented role design.
- **Absent-input check**: no matching report → `RemoteReportError` → exit 4 (`__main__.py:992-996`); missing/unreadable destination repo → git clone failure → error exit. Fail-closed.

**CROSS-CLASS (input #38; `agent/issues_extract.py:195-198` → `agent/issues.py:327-336`; suspected class INJ)**: the downloaded `README.md` content (remote-content) is read (`issues_extract.py:198`) and, after LLM extraction, flows into `payload["title"]/["body"]` POSTed to `{api}/repos/{owner}/{name}/issues` (`issues.py:335-337`). Markdown/issue-content injection into the target repo's issue tracker — and LLM prompt injection at the extraction step itself — belongs to the INJ class group / issues-stage partition.

---

## Candidates

### [VULN-SG2-001] Unbounded materialization of destination-repo content (disk/CPU exhaustion of scan worker)

- **Input**: #38 — report archive cloned from the publish destination repo (remote-content: destination-repo writers)
- **Class**: CWE-400 (Uncontrolled Resource Consumption)
- **Severity**: Medium (constrained attacker — write access to the destination repo — achieves resource exhaustion of the agent/CI worker host)
- **Location**: `vulnhunter-agent/agent/issues_remote_report.py:112-131` (clone + sparse checkout), `:140-144` (rglob walk); same pattern at `:217-236` (`download_named_report`, verify-mode entry via `verify_resolve.py:236`)
- **Gate 0 (intended behavior?)**: downloading the prior report is the intended function; materializing an unbounded attacker-sized tree with no cap is not.
- **Gate 1 (reachable?)**: REACHABLE — `download_latest_report` ← `__main__.py:988` (`--no-scan --issues`, EP-A); `download_named_report` ← `verify_resolve.py:236` (`--mode=verify`).
- **Gate 2a (attacker-controlled?)**: per the partition threat model, anyone with write access to `publish.destination_repo` controls the full tree under `<source_owner>/<source_name>/`. The sparse cone `/{sparse_path}/*` (`issues_remote_report.py:128`) is keyed by the SOURCE repo path, but the content under it is entirely writer-controlled.
- **Gate 2b (sanitization?)**: none — no cap on checked-out size, blob count, or walk length anywhere in the path. Time is bounded per subprocess (`timeout=issues.request_timeout_seconds * 5` at `:124`; `_run` default 300s at `:60-61`), but size is not: `--depth=1` bounds history depth only, and `--filter=blob:none` defers blobs only until `git checkout` (`:131`) fetches the entire sparse cone.
- **Gate 3 (new capability?)**: a destination-repo writer (who has no access to the worker host) can fill the worker's `/tmp` (workdir via `tempfile.mkdtemp`, `:110`/`:215`) and burn CPU via `owner_dir.rglob("*VULNHUNT_RESULTS*")` plus per-entry `is_dir()`/`is_file()` stats (`:142-144`), taking down CI runs sharing the host. The writer's baseline capability (pushing content to the destination repo) does not otherwise touch the worker's disk.
- **Entry Point**: `python -m agent --mode=scan <repo-url> --no-scan --issues` (EP-A); also `--mode=verify` via `download_named_report`.
- **Data Flow**: destination-repo tree (writer-controlled) → `git clone --filter=blob:none --no-checkout --depth=1 --branch <branch> <authed_url>` (`issues_remote_report.py:112-125`) → `git sparse-checkout set --no-cone /{owner}/{repo}/*` (`:127-130`) → `git checkout <branch>` materializes the entire cone including all blobs (`:131`) → `owner_dir.rglob("*VULNHUNT_RESULTS*")` walks every entry (`:140-144`) → disk/CPU exhaustion of the worker.
- **Root Cause**: the download path places no size/count bound on the attacker-influenced checkout cone; only per-command wall-clock timeouts exist.
- **Exploitability**: practical for any identity with push access to the destination repo — push a multi-GB blob set (or millions of directories) under the target's `<owner>/<repo>/` prefix; the next `--no-scan --issues` or verify run materializes it. Fix sketch: bound the cone (e.g. `--filter=blob:limit=…`, post-checkout size/file-count assertion, cap on `rglob` candidates) and reject oversized trees with `RemoteReportError`.

### [VULN-SG2-002] API response bodies embedded unsanitized in error/log output (log forging)

- **Input**: #35 — repo-existence / owner-type / user-login API responses (remote-content)
- **Class**: CWE-117 (Improper Output Neutralization for Logs)
- **Severity**: Low
- **Location**: `vulnhunter-agent/agent/publish.py:96-99, 104-107, 137-140` (error construction) → consumed at `agent/__main__.py:948` (`logging.error("Publish stage failed: %s", exc)`) and `:949` (`print(f"Publish:  FAILED ({exc})")`)
- **Gate 0 (intended behavior?)**: surfacing API failures is intended; writing attacker-forged multi-line entries into the audit/console stream is not.
- **Gate 1 (reachable?)**: REACHABLE — every non-200/404 / non-201 outcome on the three REST calls in `ensure_destination_repo` (`publish.py:91, 102, 135`) hits one of these branches; publish path from `__main__.py:940`.
- **Gate 2a (attacker-controlled?)**: per the partition threat model, #35 is granted as remote-content ("anyone who can influence GitHub API responses"). Precondition is strong (MITM on TLS or a hostile/misconfigured GHES host), but the partition assigns this trust level explicitly.
- **Gate 2b (sanitization?)**: none — `resp.text[:200]`/`[:300]` truncate length only; no newline/control-character stripping or encoding neutralization. `redact()` (applied at other sites in these modules) masks credentials only, not control characters. The log formatter (`%(asctime)s %(levelname)-7s %(name)s: %(message)s`, `__main__.py:379-383`) renders embedded `\n` as separate forged log lines.
- **Gate 3 (new capability?)**: the attacker can forge arbitrary log/console lines (misleading audit entries) in the worker's output stream — a capability they do not otherwise hold, since all other remote-derived logging in these modules is redacted/structured.
- **Entry Point**: `python -m agent --mode=scan <repo-url> --publish` (EP-A).
- **Data Flow**: GitHub REST response body → `resp.text` / `owner_resp.text` / `create.text` (`publish.py:98, 106, 139`) → f-string into `PublishError` message → `logging.error(...)` (`__main__.py:948`) and `print(...)` (`__main__.py:949`) → forged log entries.
- **Root Cause**: response bodies from a remote-content trust boundary are interpolated into error text with length truncation but no control-character neutralization.
- **Exploitability**: requires influence over the GitHub API response (per the assigned threat model); impact is log/audit forging only → Low. Secondary effect folded in: `owner_resp.json()` / `me.json()` (`publish.py:108, 123`) parse the same untrusted bodies with no depth limit — pathological nesting raises `RecursionError` and crashes the publish stage (fail-loud DoS; same ingestion locus, same fix).

---

## Class-group coverage checklist

- **Race conditions**: TOCTOU in `ensure_destination_repo` (404→create) fails closed (non-201 → `PublishError` → exit 2); concurrent publishes use isolated `mkdtemp` workdirs and non-forced pushes (rejected loudly); fetch-then-push branch creation fails closed on non-fast-forward. No fire-and-forget async of security-critical operations in scope. No rate-limit/counter scoped to rotatable identifiers (no rate limiting exists in this partition). No exploitable race.
- **Cache isolation**: no in-agent token cache — `BrokerTokenAuth.auth_flow` re-resolves per request (`token_client.py:90-93`); `OAuthTokenManager` caches a single-identity token (`auth.py:96-148`) with no multi-principal cache key to collide. No finding.
- **Credential scope**: reports-role token confined to destination-repo operations with host-matched injection (`_url.py:114`); destination repo created `private: True` (`publish.py:112`). No IAM/policy/scope artifact generation in scope, no wildcard over-permissioning.
- **Resource exhaustion**: VULN-SG2-001 (CWE-400). No ReDoS — the regexes in scope (`_github.py:17`, `_url.py:16-24`) are linear and applied to short operator/URL strings. No request-DTO collections (local CLI; no HTTP body surface).
- **Prototype pollution**: N/A — Python; no recursive merge of untrusted dicts into shared state (config dicts are operator-trust, shallow-copied into frozen dataclasses).
- **Crypto**: no hardcoded secrets, weak algorithms, or insecure randomness in scope (`tempfile.mkdtemp` is CSPRNG-backed); no disabled TLS validation (grep-verified, 0 matches).
- **Integer overflow**: none — no attacker-controlled arithmetic in allocation/index/financial contexts; Python arbitrary-precision ints; no array indexing on remote values.

## Absent-input / CVB analysis (mandatory)

All four inputs fail closed when absent (detail per input above). No conditional-validation bypass found: every security-relevant gate (token presence, `destination_repo` presence, stage coherence) either raises at startup (`__main__.py:454-497`, exit 64) or is re-enforced at the point of use (`issues_remote_report.py:95-104, 191-207`; `publish.py:72-75, 207-211`). The broker-mode early return at `__main__.py:481-482` skips only the *standalone* token preflight; actual operations still fail loudly without a valid token (401/clone failure), so it is not fail-open.

## Completeness

All 4 assigned inputs (#9, #24, #35, #38) have recorded dispositions. Every store boundary encountered (downloaded report tree, git workdirs) was traced through all readers in scope (`issues_extract` → `issues` flagged CROSS-CLASS; `verify_resolve` consumption covered under VULN-SG2-001's second entry point).
