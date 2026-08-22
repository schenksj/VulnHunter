# SG-1 LOG Trace Results

Partition: SG-1 (scan flow) — class group LOG (race conditions, cache isolation,
credential scope, resource exhaustion, prototype pollution, crypto issues, integer overflow).

Target: `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/` (read-only audit).

## Disposition Summary

| # | Input | Disposition |
|---|---|---|
| 1 | CLI repo URL (operator) | NO-MATCH (LOG) + CROSS-CLASS(NAV) — see C-3 |
| 4 | CLI clone_dir / scratch_dir (operator) | NO-MATCH |
| 5 | CLI audit paths / app-id / actor / repo-property (operator) | NO-MATCH |
| 6 | Config TOML (operator) | NO-MATCH; D-0 evaluated below — not a CWE-400 candidate |
| 7 | Env vars (operator) | NO-MATCH |
| 12 | Cloned target-repo content (attacker-data) | CANDIDATE (VULN-cand-1, CWE-400) |
| 14 | GitHub custom repo properties (repo admin) | NO-MATCH |
| 15 | GitHub API responses (GitHub-mediated) | NO-MATCH |
| 16 | Broker token files (privileged-local) | SAFE |
| 18 | Scan-report markdown (attacker-derived) | CANDIDATE (VULN-cand-2, CWE-400) |

---

## [VULN-cand-1] Planted `*_VULNHUNT_RESULTS_*` directory in the target repo aborts every scan (CWE-400)

- **Input**: #12 — cloned target-repo content (all files), attacker-data
- **Class**: CWE-400: Uncontrolled Resource Consumption (availability / scan-evasion logic)
- **Severity**: Low
- **Location**: `agent/runner.py:411-431` (`_check_no_prior_results`), sink reached from `run_vulnhunt` at `agent/runner.py:610-618`
- **Gate 0 (intended behavior?)**: The guard's design intent is to stop the skill reading
  its *own prior output* on re-scan. A directory committed by the repo author is not the
  skill's prior output, but the check cannot distinguish the two — the abort-on-any-match
  behavior is a side effect of the intended safety check, not the designed purpose.
- **Gate 1 (reachable?)**: `run_vulnhunt` is called from the production scan path
  `agent/__main__.py:910` (`_run_scan_flow`). Reachable on every `--mode=scan` run.
- **Gate 2a (attacker-controlled?)**: Yes. The attacker authors the repository; any
  top-level directory whose name contains `_VULNHUNT_RESULTS_` (e.g.
  `x_VULNHUNT_RESULTS_x`) is committed to the repo and lands at the clone root via
  `git clone --depth 1` (`agent/clone.py:118`). The guard iterates `clone_dir.iterdir()`
  and matches on the substring with no provenance check.
- **Gate 2b (sanitization?)**: None. `runner.py:421-426` matches any directory entry whose
  name contains the substring and raises `PriorResultsError` unconditionally
  (`runner.py:427`). No validation that the dir is agent-produced.
- **Gate 3 (new capability?)**: The attacker gains reliable, zero-cost evasion/abortion of
  the security scan of their own repo: every scan attempt fails before the model starts
  (exit 1 via `__main__.main`'s catch-all). Re-cloning replants the directory (it is
  committed), so the failure is persistent until an operator manually intervenes.
  Cheaper aborts (giant repo → clone timeout) exist but are noisy/slow; this is
  deterministic and instant. The failure is fail-loud (error names the directories), and
  impact is bounded to scans of the attacker's own repo — hence Low, not Medium.
- **Entry Point**: `python -m agent --mode=scan <repo-url>`
- **Data Flow**: attacker commits `evil_VULNHUNT_RESULTS_x/` to repo →
  `clone.py:118` `git clone --depth 1` materializes it at clone root →
  `__main__.py:910` `run_vulnhunt(clone_dir, ...)` →
  `runner.py:611` `_check_no_prior_results(clone_dir)` →
  `runner.py:421-426` substring match on attacker dir name →
  `runner.py:427` `raise PriorResultsError` → run exits 1 before the SDK session starts.
- **Root Cause**: The prior-results guard matches a name pattern with no provenance,
  content, or ownership validation, so repo-author-controlled content can trigger the
  guard that exists solely to catch the agent's own leftovers.
- **Exploitability**: Trivial — one committed directory. Deterministic on every scan,
  including `--re-clone` runs and reused clones.

---

## [VULN-cand-2] Unbounded `README.md` read feeds the findings extractor with no size cap (CWE-400)

- **Input**: #18 — scan-report markdown (LLM extraction input), attacker-data derived from #12
- **Class**: CWE-400: Uncontrolled Resource Consumption
- **Severity**: Low
- **Location**: `agent/issues_extract.py:198` (`readme.read_text(encoding="utf-8", errors="replace")`),
  prompt assembled at `issues_extract.py:200-206`
- **Gate 0 (intended behavior?)**: Extracting findings from the report is the designed
  purpose; the absence of any size bound is not.
- **Gate 1 (reachable?)**: `extract_findings` is called from `agent/__main__.py:1022`
  (audit path) and `agent/issues.py:886` (issues stage). Both production.
- **Gate 2a (attacker-controlled?)**: Indirectly. The README is written by the scanning
  model into the results dir, but its content — and, with sustained prompt steering from
  attacker repo content (#12), its size — is attacker-influenced. Compare
  `issues_dedup.py:54` which caps every issue body at 4,000 chars before prompting;
  the extract path has no equivalent truncation, so report size drives prompt size
  one-for-one.
- **Gate 2b (sanitization?)**: None. No byte/line/token cap on the read or on the
  assembled user message; the full content is interpolated into the prompt verbatim.
- **Gate 3 (new capability?)**: An oversized report makes every extractor tier fail with
  token-limit errors (primary → fallback → scan-model, each burning up to a full context
  window of tokens per attempt), and the issues stage then fails (exit 4,
  `__main__.py:1069-1073`) — findings are never filed as issues. Honest tension: the same
  "pipeline disrupted" outcome is achievable more directly via VULN-cand-1, and the
  attacker must steer the model into writing an oversized README (model cooperation
  required, so reliability is unproven). Kept as a Low candidate because the defensive
  asymmetry (dedup truncates, extract doesn't) is real in code; Phase 2b should weigh
  the Gate-3 overlap with cand-1.
- **Entry Point**: issues stage of `--mode=scan` (and `--no-scan --issues` via downloaded report).
- **Data Flow**: attacker repo content (#12) → scan model writes
  `<results_dir>/README.md` (#18) → `issues_extract.py:198` unbounded `read_text()` →
  `issues_extract.py:200-206` full content into prompt → `_llm.call_json_with_fallback`
  → token-limit LLMError on all tiers → `issues.py:886` raises → `__main__.py:1073` exit 4.
- **Root Cause**: Missing size bound on the report-read → LLM-prompt path; sibling code
  (dedup) demonstrates the intended mitigation pattern (per-body truncation) that was
  never applied here.
- **Exploitability**: Requires successful prompt steering of the scan model over many
  turns to inflate the README past the extractor's context window; speculative but
  mechanically simple. Failure is loud (exit 4).

---

## CROSS-CLASS flags

### C-3 — CROSS-CLASS(NAV, CWE-22): `_derive_repo_name` dot-segment / name-collision clone-target confusion

- **Input**: #1 (scan mode, operator) and attacker-influenceable additional-repo hints in
  verify mode (SG-1-adjacent input #10 — issue/comment content per partition note).
- **Sink**: `agent/clone.py:44-53` (`_derive_repo_name`) → `agent/clone.py:81`
  (`target = base / _derive_repo_name(repo_url)`) → reuse branch `clone.py:83-86`.
- **Trace**: the derived name regex `[^A-Za-z0-9._-] → _` permits `.` and `..`
  (`clone.py:52`). A repo URL ending in `/..` yields name `..`, so
  `target = base / ".."` — the *parent* of the clone base. `target.exists()` is always
  true for `.`/`..`, so `shallow_clone` returns the parent (or the base itself for `.`)
  **without cloning**, and the agent then scans/reads that directory as if it were the
  requested repo. Same for any hint whose derived name collides with an already-present
  directory: the existing dir is silently reused with no provenance check.
- **Attacker reachability**: verify mode. `verify_resolve.py:89-100` resolves URL-shaped
  repo hints (docstring at `verify_resolve.py:141-143` states these come from
  "attacker-influenceable comment hints") gated only on host allowlist, then
  `verify_resolve.py:148` calls `shallow_clone(url, base_dir, ...)`. A hint URL
  `https://<allowed-host>/..` passes the host check and escapes the intended per-repo
  clone boundary within the scratch tree (sibling checkouts / the target checkout become
  readable as the "additional repo"), degrading verify integrity.
- **Suspected class group**: NAV (CWE-22 path traversal / clone-target confusion).
  Recorded here because the sink is in SG-1 file scope; NAV agent owns the verdict.

---

## SAFE / DESIGN-INTENT / NO-MATCH details (LOG group)

- **#16 broker token files — SAFE.** `token_client.py:96-112` reads `{role}.json` from
  the operator-configured `broker_token_dir`. Per the threat model the broker dir is
  privileged-local and attacker-inaccessible, so CWE-345 (local substitution) fails
  Gate 2a. The 50 ms retry-once correctly absorbs the atomic-rename window
  (`token_client.py:100-102`). `expires_at` is not validated, but an expired token only
  yields a loud GitHub 401 downstream — fail-closed, no new capability. `BrokerTokenAuth`
  re-resolves per request (no stale-cache window).
- **D-0 (config.py SyntaxError) — evaluated as CWE-400 candidate; eliminated.**
  Confirmed live: `ast.parse` reports `SyntaxError: invalid syntax at line 783 offset 9`
  (the `max_comment_pages=` keyword inside the unclosed `token_path_prefixes=tuple(` call
  opened at line 775). The entire `agent` package is unimportable.
  - Gate 2a: **fails** — no attacker-controlled input is involved; the defect fires
    unconditionally at import with zero attacker action.
  - Gate 3: **fails** — the attacker gains no capability; the CLI fails for every
    operator at startup, before any attacker-reachable surface exists. CWE-400 requires
    attacker-induced resource consumption; a static crash-at-import is a functional
    availability defect of the tool itself, not an exploitable vulnerability.
  - Correctly tracked as defect D-0, not a VULN candidate.
  - Note applied per partition instruction: no LOG candidate above relies on any
    config-defined guard (`allowed_clone_hosts`, `token_path_prefixes`, size caps) for
    its Gate-2b elimination, so D-0's "all config guards inactive" condition does not
    resurrect any eliminated finding here.
- **Token leak via `git` stderr on clone failure (Phase-1 priority hint, clone.py:118-123)
  — does not reproduce; SAFE.** `shallow_clone`'s `git clone` runs with inherited
  stdout/stderr (uncaptured), so any credential echo would bypass `_url.redact`.
  Empirically verified with a fake token (`git version 2.50.1 (Apple Git-155)`):
  - auth failure: `fatal: Authentication failed for 'https://github.com/org/repo.git/'`
  - DNS failure: `fatal: unable to access 'https://host/org/repo.git/': Could not resolve host`
  In both cases git strips the `x-access-token:<token>@` userinfo from the printed URL.
  The RuntimeError message at `clone.py:134-137` uses `redact(repo_url)` and `repo_url`
  never carries the token (only the internal `effective_url` does).
  Residual (not a finding): this relies on git's userinfo-stripping behavior; the deployed
  container's git version is not pinned in this repo. A `GIT_CURL_VERBOSE`/`GIT_TRACE`
  env var (operator-set only) would log the Authorization header.
- **Token fingerprints in diagnostics — DESIGN-INTENT.**
  `__main__.py:652-663` (`_token_fingerprint`: first 4 / last 4 chars) and
  `runner.py:545-549` (first 8 / last 4 at DEBUG) are deliberate operator diagnostics,
  explicitly documented as never logging the full token; DEBUG-gated for the runner one.
  For GitHub tokens the leading 4 chars are the public type prefix (`ghp_` etc.).
- **`auth.py:100` OAuth error echo — SAFE.** The token-endpoint error body is included in
  `AuthTokenError`, but the `client_secret` travels in the *request*; OAuth2 error
  responses do not echo it. Operator-facing only.
- **TLS validation — SAFE (no CWE-295).** `auth.py:37-42` `resolve_verify` returns `True`
  or an operator CA-bundle path; never `False`. `build_settings.py:88` sets
  `NODE_TLS_REJECT_UNAUTHORIZED` to `""`, which *clears* an inherited disable (hardening,
  not weakening). No `verify=False`, no insecure trust managers anywhere in the package.
- **Crypto / RNG — SAFE.** No MD5/SHA1/DES/RC4; `hashlib.sha256` for the dedup idempotency
  key (`issues_extract.py:115-121`) is a non-security correlation ID. ULIDs and the dedup
  nonce envelope use `secrets` (CSPRNG): `audit.py:80`, `issues_dedup.py:147`.
- **Deserialization — NO-MATCH.** No pickle/yaml.load/unserialize in the package; all
  attacker-adjacent parsing is `json.loads` into typed coercion (`_coerce*` functions).
- **Prototype pollution — NO-MATCH.** Python target; dict merges in
  `repo_properties.resolve` use fixed operator-defined keys.
- **ReDoS — SAFE.** Every regex reachable from attacker content is linear:
  `issues_dedup.py:40` (`_KEY_RE`), `issues_extract.py:66-69`, `_llm.py:218` (lazy
  fence match), `_transient.py:51-59`, `_url.py:16-24`. No nested quantifiers or
  overlapping alternations.
- **#15 GitHub API responses — NO-MATCH (LOG).** Dedup-pool fetch is bounded
  (`issues_fetch.py:112-117` `max_open_issues`, default 1000); per-body LLM cost is
  capped (`issues_dedup.py:54` 4,000-char truncation); chunking bounds prompt size
  (`issues_dedup.py:182-223`). The pool is label-gated (`dedup_label`), and applying a
  label requires triage permission on the target repo, so unauthenticated attackers
  cannot seed it. Issue-body prompt injection is the INJ partition's class (verify_009
  regression noted by Phase 1).
- **#14 GitHub repo properties — NO-MATCH (LOG).** Values are coerced to strings and
  stamped into the findings JSON (`repo_properties.py:195-220`); every audit string is
  redacted (`audit.py:356-369`). No cache key, crypto, or allocation sink.
- **Race conditions — SAFE.** Label create race handled via 422 re-GET
  (`issues.py:266-277`); same-second results-dir collision caught by
  `mkdir(exist_ok=False)` (`runner.py:618`); manifest writes are atomic
  (`manifest.py:103-105` tmp + `os.replace`); OAuth refresh race is benign
  (both tokens valid, last write wins). `_create_issue`'s single retry on 5xx could
  duplicate an issue if the server created it despite the error — cosmetic, no security
  invariant; eliminated at Gate 3.
- **vulnfix_key delimiter ambiguity — considered, eliminated (Gate 3).**
  `issues_extract.py:120` joins `location|cwe|root_cause` with `|`; fields can contain
  `|` (legal in filenames / free text), so distinct triples can concatenate identically.
  Exploitation requires steering the extractor into two colliding triples whose key
  matches an *existing open issue* marker; the outcome (a confirmed finding not filed as
  an issue) is achievable more directly via VULN-cand-1. No new capability.
- **#4 / #5 / #6 / #7 (operator-trust inputs) — NO-MATCH (LOG).** No LOG-class sink is
  reachable from operator CLI paths, audit field stamping, TOML values, or env overrides;
  per the threat model these are attacker-controlled only if operator-or-adjacent. Audit
  file writes honor 0o600/0o700 (`audit.py:327-347`); OAuth/OIDC endpoints and GitHub
  hosts are operator config (credential-redirection attacks require config write, which
  the attacker does not have).

## Absent-input analysis (LOG)

- Broker token file absent → one 50 ms retry → `ValueError` (fail closed).
- Config file absent → env-var fallback or explicit `ValueError`/`FileNotFoundError`
  (fail closed, exit 64).
- Stage tokens absent → `_validate_modes` raises before any work (fail closed).
- `github_token` empty in `shallow_clone` → `inject_token` returns the URL unchanged;
  anonymous clone fails loudly on private repos (fail closed).
- No Conditional Validation Bypass findings in the LOG class group.
