# Partition SG-1 — NAV class-group trace results

Class group: CSRF, IDOR, auth bypass, conditional validation bypass, identity
spoofing, confused deputy, security signal spoofing, mass assignment,
parameter pollution.

Scope: `vulnhunter-agent/agent/{__main__.py, clone.py, _url.py, _github.py,
repo_properties.py, runner.py, build_settings.py, manifest.py}` plus shared
infra reached from those (`config.py`, `auth.py`, `token_client.py`,
`verify_resolve.py`, `verify.py`).

Entry points are **CLI processes**, not network endpoints. There is no HTTP
request surface, no session, no cookie, and no request body in this partition,
so CSRF (CWE-352), mass assignment (CWE-915), and parameter pollution have no
sink here. The Request Body Gate is vacuous (no DTO/body type is deserialized
from an untrusted caller in scope). The Resource ID Gate was applied to every
identifier-shaped input below.

---

## Candidates

### [VULN-SG1-NAV-001] Dot-segment bypass of the token-scope guard sends the operator's GitHub token to an unauthorized repo (confused deputy)

- **Input**: AP-81 / AC-34..AC-36 path — the *additional-repo* clone URL derived from an
  attacker-authored GitHub issue comment (`repo_hint`), evaluated against
  `[verify].repo_aliases` / `[verify].token_path_prefixes`.
- **Class**: CWE-441 (confused deputy) / CWE-639 (authorization on an
  attacker-chosen resource identifier). Root defect is CWE-22-style dot-segment
  normalization missing from an **authorization** check.
- **Severity**: High
- **Location**: `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/_url.py:52-73`
  (`_normalize_repo_path` / `_path_is_authorized`), consumed at
  `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/_url.py:110-112`
  (`inject_token`).
- **Gate 0 (intended behavior?)**: No. `allowed_path_prefixes` exists *precisely*
  as the confused-deputy guard (its own docstring at `_url.py:95-107` says so:
  "Used for attacker-influenceable additional-repo clones so a same-host but
  attacker-chosen owner never receives the operator's token"). A security guard
  that can be walked around is not a feature. NAV Gate 0 exemption for
  BFF/forwarding services also applies.
- **Gate 1 (reachable?)**: Production path fully wired, 0 test files involved:
  `verify.py:872-913` (`_preflight_resolve_cross_repo`) →
  `verify.py:973-1035` (`_process_clone_request`) →
  `verify_resolve.py:122-157` (`clone_additional_repo`) →
  `clone.py:56,100-104` (`shallow_clone`) → `_url.py:80-126` (`inject_token`).
  Reached from `__main__.py:1089` `_amain_verify` → `verify.run_verify`.
- **Gate 2a (attacker-controlled?)**: Yes. Per the Phase 1 threat model row G2,
  *any GitHub user who can comment on an issue* in the target repo controls the
  comment text. Chain: issue comment body → `verify.py:910-951`
  (`_build_preflight_text`) → Haiku extractor (`verify_refs.py`) → free-form
  `repo_hint` string → `verify_resolve.resolve_repo_hint` → clone URL. The
  extractor's own boundary-neutralization (`verify.py:966-971`) confirms the
  authors treat this text as hostile.
- **Gate 2b (sanitization?)**: Two guards exist and neither covers this:
  1. `verify_resolve.resolve_repo_hint:63-99` allow-lists the **host** only
     (`_hint_host` → `urlparse().hostname`). A URL of the form
     `https://<config.github.host>/<authorized-owner>/../<victim-owner>/<repo>`
     passes the host check unchanged — the traversal is in the path, not the
     authority.
  2. `_url._path_is_authorized:60-73` compares the raw `urlparse().path` after
     only `strip("/")` and a trailing-`.git` trim (`_normalize_repo_path:52-58`).
     It performs **no RFC-3986 dot-segment removal**, so
     `authorized-owner/../victim-owner/repo` satisfies
     `candidate.startswith(prefix + "/")` for `prefix = "authorized-owner"`
     and the guard returns True.
  `inject_token` then rewrites the netloc to
  `x-access-token:<operator scan token>@<host>` (`_url.py:122-126`) and hands the
  URL to `git clone` (`clone.py:127-131`). libcurl (git's HTTPS transport)
  removes dot segments from the request path by default
  (`CURLU_PATH_AS_IS` is not set by git), so the request that actually goes out
  is `GET /<victim-owner>/<repo>` **carrying the operator's token**.
  `clone.py:110-112` `_reject_option_like` only rejects a leading `-`; it does
  not look at path segments. This is a textbook sanitizer/sink mismatch: a
  *prefix string match* used as an *authorization* decision over a value the
  transport will canonicalize differently.
- **Gate 3 (new capability?)**: Concretely, the attacker obtains: a shallow clone
  of **any repository readable by the operator's `scan` GitHub token** —
  including private repos the operator never aliased — staged into
  `<run_dir>/additional_repos/` (`verify.py:1011-1032`), then fed verbatim into
  the verify LLM's context as an `additional_repos:` kickoff input
  (`verify.py:823`, `verify_runner.py:148-150`), whose output is posted back as
  a comment on the issue the attacker already reads. Baseline for a G2 attacker
  is "open/edit/comment on an issue in a repo they can already file issues on";
  reading the operator's *other* private repositories is strictly outside it.
  No existing code path gives an issue commenter that outcome — `repo_aliases`
  is operator-authored config and `token_path_prefixes` is the only other
  grant, both of which this bypasses.
- **Entry Point**: `python -m agent --mode=verify <issue-url>...`
  (`__main__.py:1297` → `_amain_verify:1089`).
- **Data Flow**:
  `GitHub issue comment body`
  → `verify.py:910-951 _build_preflight_text`
  → `verify_refs.extract_cross_repo_references` (Haiku) → `repo_hint`
  → `verify.py:1000-1005` → `verify_resolve.resolve_repo_hint:63-99` (host allow-list only)
  → `verify.py:1011-1018 clone_additional_repo`
  → `verify_resolve.py:148-155 shallow_clone(url, ..., allowed_token_path_prefixes=...)`
  → `clone.py:100-104 inject_token`
  → `_url.py:110-112 _path_is_authorized` **(bypassed — no dot-segment removal)**
  → `_url.py:122-126` token spliced into netloc
  → `clone.py:127-131 subprocess git clone` (libcurl normalizes `..` out of the path)
  → private repo tree → `verify.py:1032 state.additional_repos`
  → `verify.py:823` / `verify_runner.py:148-150` LLM kickoff prompt.
- **Root Cause**: `_path_is_authorized` performs a textual prefix comparison on a
  non-canonicalized URL path. The path is canonicalized *later* by the HTTP
  client, so the value authorized and the value requested are not the same value.
- **Exploitability**: Practical. Single issue comment, no credentials beyond the
  ability to comment. Prerequisite: at least one entry in
  `[verify].repo_aliases` or `[verify].token_path_prefixes` (an empty set denies
  all token attachment, per `_url.py:104-107`), i.e. any operator who has
  configured the cross-repo feature at all. Suggested fix: run
  `posixpath.normpath` (or reject any path containing a `.`/`..` segment or a
  `%2e` escape) inside `_normalize_repo_path` before the prefix comparison, and
  reject rather than silently drop the token.

---

## Cross-class

- **CROSS-CLASS** (AP-71, AP-73 — repo-controlled git branch name and
  `git remote get-url origin`) — sink
  `vulnhunter-agent/agent/runner.py:205-215` (`_build_vulnhunt_prompt`,
  `VULNHUNT_BRANCH` / `Repository URL` lines of the LLM kickoff prompt), fed from
  `runner.py:278-300`. Suspected class: **INJ** (LLM prompt injection, CWE-1427).
  `_normalize_repo_url:303-329` explicitly documents that non-SSH/non-userinfo
  input "falls through unchanged", and `_run_git` returns raw stdout, so a repo
  whose branch name or origin URL contains newlines and directive text is
  interpolated into the instruction block verbatim. Not a NAV sink: the value
  does not select an authorization scope or an outbound identity header.

- **CROSS-CLASS** (AP-72, AC-51, AC-53 — `git rev-parse HEAD` / `--short HEAD`
  stdout, results-dir basename) — sinks
  `runner.py:571,581` (`repo_slug`, `target_sha` on the audit stream via
  `_audit.build_scan_started`) and `__main__.py:1183-1203`
  (`_repo_slug_for_audit`). Suspected class: **LOG** (CWE-117 audit-record
  spoofing / audit trail manipulation). `_repo_slug_from_url:331-354` takes the
  last two path segments of an unvalidated origin URL, so a scanned repo can
  choose the `owner/repo` string that is stamped on every audit and findings
  record for that run.

- **CROSS-CLASS** (AC-41, AC-42 — `/properties/values` JSON values,
  `resp.text[:200]` logged) — sinks
  `repo_properties.py:190-215` (`_coerce_from_payload` / `_stringify`) →
  findings-stream metadata via `__main__.py:1041-1050`
  (`audit_extract.build_finding_events(..., repo_properties=...)`), and
  `repo_properties.py:167-177` (log). Suspected class: **LOG**. The repo owner
  controls custom-property values; field *names* are pinned by the operator's
  `github_property_map`, so no scope selection occurs — value content only.

- **CROSS-CLASS** (AC-2, AP-73 — repo URL last path segment reaching
  `_derive_repo_name`) — sink
  `vulnhunter-agent/agent/clone.py:44-53` → `clone.py:83` (`target = base /
  _derive_repo_name(repo_url)`) → `clone.py:89` `shutil.rmtree(target)`.
  Suspected class: **INJ** (CWE-22 path traversal). `_derive_repo_name`'s
  character filter `[^A-Za-z0-9._-] -> _` permits `.` and therefore permits a
  final segment of `..` or `.`; `target` is never re-`resolve()`d against `base`
  (only `base` is resolved, `clone.py:81`). A URL ending in `/..` yields
  `target == base.parent`, which is returned as a "clone" on the reuse path
  (`clone.py:85-87`) or `rmtree`'d under `--re-clone` (`clone.py:88-90`).
  Reachable with an attacker-influenced URL through
  `verify_resolve.clone_additional_repo` (same G2 comment path as VULN-SG1-NAV-001)
  and with an operator URL from `__main__.py:902`. Flagged here rather than
  claimed because the capability gained is filesystem write/delete, not an
  authorization-boundary crossing.

---

## SAFE / NO-MATCH / DESIGN-INTENT dispositions

### Missing Auth Assessment (all-NONE threat model, G1/G2)

Applied per `phase2_class_nav.md`. Every entry point in this partition is a
local CLI process invocation (`__main__.py:1219,1297-1298`). The caller **is**
the subject (self-service initiation): there is no second principal whose
resources the invoking operator could reach, no bearer-less reference ID used as
sole access control, and no network listener. **Not a CWE-306 finding.** The
NAV severity floor for "unauthenticated management/admin/debug endpoint bound to
a network-exposed interface" does not apply — nothing in this partition binds a
socket.

### Authorization Helper Coverage audit (mandatory post-trace)

Compared every handler in `__main__.py` and `runner.py`. There is exactly one
authorization-shaped helper family in the partition —
`token_client.get_github_token` / `BrokerTokenAuth` (`token_client.py:56-98`) and
`_preflight_standalone_tokens` (`__main__.py:521-590`) — and these supply
*outbound* credentials rather than gate inbound callers. No handler has a
sibling that performs an inbound authorization check it omits. **No CWE-862 gap.**

### Absent-input analysis (mandatory)

Every security-relevant flag/env was re-checked for fail-open when omitted:

| Omitted input | Behavior | Verdict |
|---|---|---|
| `--read-only` (AC-13) | `effective_read_only = True if args.read_only is None else args.read_only` (`__main__.py:846`) | fails **closed** — SAFE |
| `--enable-bash` (AC-14) | `effective_tools` strips `Bash` unconditionally, re-added only on explicit opt-in (`runner.py:640-652`); `permission_mode`/tool list cannot re-enable it from TOML | fails **closed** — SAFE |
| `--no-read-only` without `--enable-bash` (and vice versa) | `parser.error` at `__main__.py:1244-1259`, plus a defense-in-depth `RuntimeError` at `__main__.py:847-865` for programmatic callers | fails **closed** — SAFE |
| `[sandbox] enabled` / `fail_if_unavailable` (AC-33) | default `True` / `True` (`config.py:504-512`) | fails **closed** — SAFE |
| `[tls] ssl_cert_path` (AC-33) | `resolve_verify` returns `True` (verify TLS) when unset; **no code path returns `False`** (`auth.py:54-59`) | fails **closed** — SAFE |
| `[github] broker_token_dir` present (AC-33/AC-37) | skips both `_validate_modes`' token-presence checks (`__main__.py:481-482`) and `_preflight_standalone_tokens` (`__main__.py:911-914`) | Not a bypass: broker mode substitutes `_read_token_field` (`token_client.py:107-112`), which raises `ValueError` on a missing/empty/non-string `token` field. Fail-closed. SAFE |
| `--scan-id`, `--audit-*`, `--app-id`, `--audit-actor` (AC-7, AC-19..AC-27) | absence disables optional telemetry/audit emission only; no security check is gated on them | SAFE |

No **Conditional Validation Bypass** found: every presence-gated block in the
partition either has no security check inside it, or the alternate branch is
independently fail-closed.

### Per-input dispositions

- **AC-1 (`--mode`)** — DESIGN-INTENT. Constrained by argparse `choices`
  (`__main__.py:91-105`); selects the entrypoint, not an authorization scope. The
  Authorization-Scope-Selection class was evaluated: the two modes carry the same
  credentials, and neither loads a differing permission policy.
- **AC-2 (positional targets)** — Resource ID Gate applied. Scan mode: single
  repo URL, operator-supplied (`__main__.py:1225-1229` enforces exactly one);
  verify mode: issue URLs. Both are operator inputs per the Phase 1
  "Attacker does NOT control" list. No caller-vs-resource ownership boundary
  exists — the operator *is* the only principal, and the token used is the
  operator's own. SAFE for NAV. (Traversal capability flagged CROSS-CLASS above.)
- **AC-3..AC-7, AC-8..AC-14, AC-15..AC-18, AC-19..AC-27** — DESIGN-INTENT
  (operator CLI flags; `__main__.py:117-372`). Mode/flag validation in `main()`
  (`__main__.py:1222-1290`) and `_validate_modes` (`__main__.py:453-497`) rejects
  incoherent combinations; none of these select another principal's resources.
  `--issues-target-repo` (AC-11) was Resource-ID-Gated: it redirects issue
  posting, but the target repo is chosen by the operator and the token presented
  is the operator's — no cross-principal boundary is crossed.
- **AC-28 (`VULNHUNT_AGENT_CONFIG`)**, **AC-29 (`VULNHUNT_<SECTION>_<KEY>`)**,
  **AC-30 (`ANTHROPIC_API_KEY`)**, **AC-32 (`HOME`)**, **AC-33 (TOML)** —
  DESIGN-INTENT. Operator-supplied configuration (`config.py:330-353,356-406,
  409-470`). Treating operator config as attacker-controlled is a different
  threat model, explicitly excluded by Phase 1.
- **AC-31 (`os.environ.copy()` into git subprocess, `clone.py:95,237`)** —
  SAFE for NAV. The copy only adds `GIT_TERMINAL_PROMPT=0`; the inherited
  environment is the operator's own process environment, so no privilege or
  identity boundary is crossed. (`clone.py:91-96` deliberately preserves
  `GIT_ASKPASS`/`credential.helper` — documented intent.)
- **AC-34..AC-36 (`[verify].repo_aliases`, `allowed_clone_hosts`,
  `[repo_properties].github_property_map`)** — Authorization-Scope-Selection
  evaluated. `repo_aliases` and `token_path_prefixes` *are* the authorization
  policy for token attachment (`verify_resolve.py:102-119`
  `authorized_token_path_prefixes`); `allowed_clone_hosts` is the SSRF allow-list
  (`verify_resolve.py:63-99`). Both are operator-authored, so the config itself
  is SAFE — but the *enforcement* of the prefix policy is defective, which is
  VULN-SG1-NAV-001. `github_property_map` pins field names only. SAFE.
- **AC-37 (broker token file JSON)** — SAFE. `token_client.py:96-112`.
  `_read_token_field` requires a non-empty `str` `token` and raises otherwise;
  the file is written by an adjacent trusted broker process. No identity is
  derived from the file's other fields (`app_id` is never read as an identity),
  so no identity-spoofing sink.
- **AC-38, AC-39 (OAuth `access_token` / `expires_in`; `response.text` in the
  exception)** — SAFE for NAV. `auth.py:113-148`. The token endpoint is
  operator-configured (`config.oauth.token_endpoint`) and reached over
  TLS-verified httpx (`auth.py:103,115`). `expires_in` only shortens/extends a
  local cache window for a credential the endpoint itself issued; it selects no
  authorization scope. `response.text` at `auth.py:135` goes into an exception
  message — CROSS-CLASS(LOG) at most, and it is a credential-endpoint response,
  not attacker text.
- **AC-40 (GitHub preflight response body/headers)** — SAFE (Gate 2a).
  `__main__.py:600-607` `_is_pat_on_app_endpoint` treats a `401/403` whose body
  contains `"authenticate with an installation access token"` as auth *success*,
  which is a security signal derived from a response body — the Security Signal
  Spoofing shape. It does not become a candidate because the responder is
  `api_base(config.github.host)` (`__main__.py:568`), an operator-chosen host
  reached over TLS-verified httpx (`resolve_verify`, `auth.py:54-59`), and
  Phase 1 places the GitHub host and the operator's token outside attacker
  control. Note for the operator: this is a *fail-open on response content*, so
  it inherits the trustworthiness of `config.github.host`. Header values at
  `__main__.py:631,634` are only formatted into an error string.
- **AC-41, AC-42 (`/properties/values` payload; `resp.text[:200]`)** —
  CROSS-CLASS(LOG), see above. NAV-wise SAFE: `_coerce_from_payload`
  (`repo_properties.py:190-215`) ignores any `property_name` absent from the
  operator's `github_property_map`, so a repo owner cannot introduce new field
  names, only values for fields the operator already opted into. No
  authorization decision consumes these values.
- **AC-51..AC-54 (`rev-parse HEAD` stdout, cloned-repo origin URL, results-dir
  name / scan report, git stderr)** — CROSS-CLASS(INJ / LOG), see above. NAV
  disposition: NO-MATCH. None of these values reaches an authorization check, an
  outbound identity header, or a resource-ownership decision. Confirmed the
  publish/issues destination is **not** derived from them: `__main__.py:945-949`
  passes `source_repo_url=repo_url` (the operator CLI arg), and
  `__main__.py:1057-1060` derives `target_repo_url` from
  `args.issues_target_repo or config.issues.target_repo or repo_url` — all
  operator-controlled. The repo-controlled origin URL is used only for the
  prompt string and audit `repo_slug`.
- **AC-55, AC-56 (`BUILD_VERSION`, bundled JSON schema)** — SAFE. Build-time
  constants shipped with the package (`skill_version.py:24-27`,
  `manifest.py:115-116`); Phase 1 lists both under "attacker does NOT control".
  `manifest.py` validates against the schema before write — a defense, not a sink.
- **AP-71..AP-75 (branch name, short SHA, `remote get-url origin`, git
  stdout/stderr, clone-dir basename)** — CROSS-CLASS(INJ) for the prompt sink,
  CROSS-CLASS(LOG) for the audit sink; NAV NO-MATCH otherwise. Traced all
  consumers: `runner.py:205-215` (prompt), `runner.py:571-581,595-598,623-626,
  751-754` (audit), `runner.py:181` (`resolved_repo_url` fallback),
  `__main__.py:1195-1203` (`_repo_slug_for_audit`). None is an authorization
  decision point.
- **AP-76 (`os.environ.copy()` in `publish.py:259-264`)** — NAV NO-MATCH; same
  reasoning as AC-31, and `publish.py` is outside this partition's app-specific
  file scope.
- **AP-77 (model name)** — SAFE. Operator input; flows to `_model_tag`
  (`runner.py:99-131`), `resolve_autocompact_pct` (`build_settings.py:36-46`),
  and the SDK `model=` option. Selects no authorization scope.
- **AP-78, AP-79 (Anthropic bearer, GitHub scan/reports tokens)** —
  Outgoing Credential Analysis performed. `build_settings.build_claude_settings`
  (`build_settings.py:113-223`) is the auth chokepoint: the bearer is written
  only into the settings `env` for the sandboxed CLI, whose network allow-list is
  pinned to the single Anthropic/Bedrock host (`_sandbox_allowed_domains`,
  `build_settings.py:76-97`). GitHub tokens: `inject_token` (`_url.py:80-126`)
  pins the host case-insensitively (`_url.py:117-118`) and refuses non-`http(s)`
  schemes and URLs that already carry userinfo (`_url.py:110-114`), and
  `clone.py:135-166` scrubs the token back out of `.git/config` after the clone.
  `BrokerTokenAuth` (`token_client.py:66-98`) re-resolves per request. SAFE **on
  the host axis**; the *path* axis is the defect reported as VULN-SG1-NAV-001.
- **AP-80 (bundled schema file)** — SAFE, see AC-56.
- **AP-81 (`[verify]` aliases / prefixes / hosts)** — see AC-34..AC-36 and
  VULN-SG1-NAV-001.

### Explicitly checked and absent in this partition

- **CSRF (CWE-352)** — no HTTP server, no state-changing endpoint, no ambient
  credential attached by a browser. Not applicable.
- **Mass assignment (CWE-915)** — no request body / DTO / model is deserialized
  from an untrusted caller. The closest shapes are the broker token JSON
  (`token_client.py:106-112`, one field, type-checked) and the GitHub properties
  list (`repo_properties.py:190-215`, allow-listed by `github_property_map`);
  both filter fields explicitly. Not applicable.
- **Parameter pollution / role confusion** — no shared endpoint or shared DTO
  spans two actor types. `--repo-property NAME=VALUE` (`__main__.py:704-724`)
  lets the operator set arbitrary metadata field names, but the operator is the
  only actor and these fields are descriptive metadata, never read back as an
  authorization input. DESIGN-INTENT.
- **JWT / session management / password handling** — no JWT is minted or
  verified by this partition, no session store, no password handling.
  `OAuthTokenManager` (`auth.py:99-148`) consumes an opaque bearer it does not
  parse. Not applicable.
- **Auth decisions on promotable server variables (CWE-290)** — no
  `remote_addr` / client-IP / XFF handling anywhere in the partition. Not applicable.
