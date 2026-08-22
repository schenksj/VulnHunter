# Partition SG-2 — INJ Trace Agent Results

**Agent**: INJ (SQL, command, path traversal, SSRF/URL injection, XSS, open redirect,
XXE, LDAP, API query lang, code eval/SSTI, file upload)
**Partition**: SG-2 (agent verify — `--mode=verify`)
**Codebase root**: `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent`

## Sink inventory in scope (INJ class)

Dangerous sinks present in the audited files:

1. **OS command execution (subprocess)**: `agent/clone.py:118,148,224,250,275`
   (git clone/fetch/checkout/remote-set-url); `agent/issues_remote_report.py:69`
   (`_run` git clone/sparse-checkout/checkout); `agent/__main__.py:412` (`_short_sha`
   git rev-parse).
2. **File system operations**: `mkdir`/`shutil.copytree`/`shutil.rmtree`/`Path`
   joins in `agent/verify.py:301,815,995,1011`, `agent/verify_resolve.py:146,177,234,
   249-252`, `agent/clone.py:80,88,126,133`, `agent/issues_remote_report.py:56,165,
   283`, `agent/verify_runner.py:282`.
3. **Outbound HTTP / URL construction**: `agent/_github_verify.py:246,285,348,460,
   554,578` (REST/GraphQL URL f-strings); `agent/clone.py:98` (`inject_token` URL
   rewrite); `agent/__main__.py:576`; `agent/repo_properties.py:137`; `agent/auth.py:83`.
4. **Code evaluation / SDK calls**: `agent/_llm.py:283` (`client.query(user)`);
   `agent/verify_runner.py:296` (`client.query(prompt)`). These are data-to-LLM
   flows, not `eval`/`exec`/`compile`. LLM prompt injection is CROSS-CLASS.

No SQL execution, LDAP, XPath, XML/XXE parsers, file-upload receivers, HTML/template
engines (jinja/mako), or navigation/redirect sinks exist in the file scope.

---

## Per-input dispositions

### Input #2 — CLI positional `issue_urls` (local trust)
- **DESIGN-INTENT** (#2): The operator-supplied issue URLs are the application's
  primary designed input. `parse_issue_url` (`_github_verify.py:123`) extracts
  `owner`/`repo`/`number` which are interpolated into REST/GraphQL URL f-strings
  (`_github_verify.py:246,285,348,460,554,578`) and used to build the target clone
  URL (`verify.py:647` `_target_repo_url`). All flows originate from the operator
  CLI. Gate 0: removing this input removes the feature. Not a vulnerability.

### Input #3 — CLI flags `--config`/`--model`/`--clone-dir`/`--commit`/`--scan-id`/... (local trust)
- **DESIGN-INTENT** (#3): Operator configuration. `--commit` reaches
  `clone_at_commit` (`clone.py:170`) which validates via `_COMMIT_SHA_RE`
  (`^[0-9a-f]{7,40}$`, `clone.py:28`) before any subprocess argv. `--model` is
  passed to the SDK as a model identifier. `--clone-dir`/`--scratch-dir` are
  operator paths. All local-trust; Gate 0 applies.

### Input #4 — CLI flag `--repo-property NAME=VALUE` (local trust)
- **DESIGN-INTENT** (#4): Operator-defined metadata tags. Parsed by
  `_cli_repo_properties` (`__main__.py:704`) into `RepoProperties.values`, emitted
  into audit JSONL records (`verify.py:421-429`). No INJ sink — values are JSON-
  serialized. Gate 0: this is the feature's purpose.

### Input #6 — env vars `VULNHUNT_*` + TOML config (local trust)
- **DESIGN-INTENT** (#6): Operator configuration loaded by `config.py`. Tokens,
  model, paths, and `repo_aliases`/`allowed_clone_hosts` are all operator-authored.
  `repo_aliases` is consumed as a trusted lookup table in `resolve_repo_hint`
  (`verify_resolve.py:100`). `allowed_clone_hosts` forms the SSRF allowlist
  (`verify.py:909`). Local-trust by design.

### Input #7 — env `ANTHROPIC_API_KEY` (local trust)
- **DESIGN-INTENT** (#7): Operator Anthropic API credential. Used as the auth
  token for LLM SDK calls (`_llm.py`, `auth.py:45-58`). No INJ sink.

### Input #8 — broker token files `scan.json`/`reports.json` (local, parent process)
- **DESIGN-INTENT** (#8): Parent-process-supplied bearer tokens, read on demand by
  `token_client.py:55`. Used as `Authorization: Bearer` headers. No INJ sink.

### Input #9 — GitHub issue body (external-issue)
- **SAFE** (#9): Markers extracted from the body are regex-constrained:
  `vulnfix-key` = `[0-9a-f]{16}` (`verify_extract.py:77-79`); `finding_id` =
  `VULN-\d{3}` (`:80-82`); `results_dir` = `[A-Za-z0-9._-]+_VULNHUNT_RESULTS_…`
  with `..`/`/`/`\` rejection (`:88-95,136-140`). The body text itself flows to:
  (a) `reconstruct_original` (`verify.py:556`) which returns a string — no sink;
  (b) `extract_markers` — regex extraction, safe; (c) `post_comment` as the
  archival comment body (`verify_post.py:168-170`), sent as a JSON `{"body": …}`
  field via httpx — properly serialized, no injection; (d) `logger.info` snippets
  (`verify.py:543,571`) — logging, not an INJ sink. No unsanitized external text
  reaches SQL, command, path, eval, or URL-construction sinks.

### Input #10 — GitHub issue title/state/html_url (external-issue)
- **NO-MATCH** (#10): `state` is used in a control-flow check (`verify.py:508`,
  `if issue.state != "closed"`). `closed_at` flows to `_latest_close_timestamp`
  (`verify_extract.py:181-191`) for comment-time filtering. `title`,
  `html_url`, and `state_reason` are stored in the `FetchedIssue` dataclass but
  have no downstream consumer that reaches an INJ sink (confirmed by grep — no
  reads of `.title`/`.html_url`/`.state_reason` in any verify module).

### Input #11 — GitHub comments body (external-issue)
- **CROSS-CLASS** (#11, `agent/verify_refs.py:145` / `agent/_llm.py:283`, suspected
  class: prompt injection / CWE-1485): Comment bodies are concatenated by
  `_build_preflight_text` (`verify.py:921-952`), neutralized for boundary tokens
  (`_neutralize_preflight_body`, `verify.py:966-971`), and interpolated into the
  Haiku preflight LLM user prompt (`verify_refs.py:132-139` → `_llm.call_json`
  → `_send_prompt` → `client.query(user)`). The same bodies reach the verify skill
  via `comments.md` (`verify_extract.py:243-326`, `write_comments_file`). This is
  the C-14 prompt-injection lead — external text reaches LLM instruction context.
  Prompt injection is outside the INJ/NAV/LOG class groups.
- **SAFE** (#11, for INJ-class sinks): For command injection / SSRF, the comment
  body reaches a git subprocess only indirectly: the LLM extracts a `repo_hint`
  from the comments, which flows to `resolve_repo_hint` (`verify_resolve.py:63`)
  → clone URL → `shallow_clone` → `subprocess.run([git, "clone", …, "--",
  effective_url, target])` (`clone.py:118-119`). Defenses verified:
  - **SSRF host allowlist** (`verify_resolve.py:89-99`): URL-shaped hints are
    resolved only if `_hint_host` is in `allowed_hosts` (set membership, not
    prefix — `verify.py:909` passes `(host, *config.verify.allowed_clone_hosts)`).
    Non-allow-listed hosts return `None`.
  - **`_URL_LIKE_RE`** (`verify_resolve.py:46` = `^(https?://|git@[^:]+:|ssh://)`)
    blocks git `ext::` transport (which could execute commands) — `ext::` hints
    fall through to alias lookup and resolve to `None`.
  - **CWE-88 argv guards**: `_reject_option_like` (`clone.py:109`) rejects leading
    `-`; `--` end-of-options separator precedes the URL (`clone.py:119`).
  - **Confused-deputy guard**: `inject_token` (`_url.py:80-126`) attaches the
    operator token only for authorized path prefixes
    (`allowed_token_path_prefixes`, `verify_resolve.py:103-122,125-159`);
    empty prefix set → no token attached.
  The comment body does not reach any unsanitized INJ sink directly; the indirect
  path through LLM extraction is fully gated.

### Input #12 — GitHub issue events (external-issue)
- **NO-MATCH** (#12): `event` is used for control-flow filtering
  (`verify_extract.py:188`, `ev.event == "closed"`). `actor` and `commit_id` are
  stored in the `IssueEvent` dataclass but have no downstream INJ-sink consumer
  (confirmed by grep — no reads of `.actor`/`.commit_id` in verify modules beyond
  the dataclass). `created_at` is used only for timestamp comparison. No INJ sink.

### Input #13 — GraphQL userContentEdits diff (external-issue)
- **SAFE** (#13): The diff (body snapshot) flows to `reconstruct_original`
  (`verify.py:556`, `_body_reconstruct.py:43`) which returns the oldest snapshot
  as `original_body` — a string with no sink. From there it follows the same path
  as input #9 (markers extraction + archival comment + logging), all of which are
  safe. Diffs are also capped by `max_diff_bytes`/`max_total_bytes` (CWE-400,
  `_github_verify.py:506-531`) and logged in snippets (`verify.py:547-553`). No
  INJ sink reached.

### Input #14 — issue-body markers `results_dir`/`finding_id`/`vulnfix_key` (external-issue)
- **SAFE** (#14): All three marker values are extracted by anchored regexes
  (`verify_extract.py:77-92`) and post-validated:
  - `results_dir`: `[A-Za-z0-9._-]+_VULNHUNT_RESULTS_[0-9A-Za-z._-]+` + `..`/`/`/`\
    rejection (`:95,136-140`). Flows to `stage_report` → `download_named_report`
    → `owner_dir.rglob(results_dir_name)` (`issues_remote_report.py:247`) + exact
    name match (`p.name == results_dir_name`, `:248`) + `destination_dir /
    results_dir_name` (`verify_resolve.py:249`) + `shutil.copytree`
    (`verify_resolve.py:252`). Char class excludes glob metacharacters (`*`,`?`,
    `[`,`]`) and path separators; `..` rejection blocks traversal. The containment
    check `_contained_run_dir` (`verify.py:751-764`) additionally guards the
    `mkdir` sink for the derived `run_id`.
  - `finding_id`: `VULN-\d{3}` (`:80-82`). Flows to `build_kickoff_prompt`
    (`verify_runner.py:137`, comma-joined into prompt) and `post_disposition`
    (`verify_post.py:73`, rendered into verdict banner → JSON comment body).
    Regex-constrained; no metacharacters possible.
  - `vulnfix_key`: `[0-9a-f]{16}` (`:77-79`). Stored in dataclass, no downstream
    INJ-sink consumer (confirmed by grep).
  No unsanitized marker value reaches an INJ sink.

### Input #15 — developer comment `repo_hint` via Haiku (external-issue)
- **SAFE** (#15): The `repo_hint` originates from LLM extraction over attacker
  comment text (`verify_refs.py:182` → `verify.py:998`), then flows to
  `resolve_repo_hint` (`verify_resolve.py:63`) → `clone_additional_repo`
  (`verify_resolve.py:125`) → `shallow_clone` (`clone.py:56`) → `subprocess.run`
  (`clone.py:118`). This is the designed cross-repo clone feature. Defenses
  verified (same as #11's indirect path):
  - SSRF host allowlist: `resolve_repo_hint` returns the URL only if
    `_hint_host(url) in allowed_hosts` (`verify_resolve.py:89-99`); non-URL hints
    resolve only via exact alias match in operator config (`:100`).
  - `_URL_LIKE_RE` blocks `ext::` and other non-http/ssh/git transports.
  - `_reject_option_like` + `--` separator (`clone.py:109,119`) prevent CWE-88
    argv option injection.
  - `_sanitize_clone_subdir` (`verify.py:1036-1063`) replaces every non-
    `[A-Za-z0-9-_]` char (stripping `.`) in the local clone subdir name, with a
    SHA-256 fallback for empty/dot-only results — blocks path traversal in the
    `additional_repos_dir / _sanitize_clone_subdir(hint)` join (`verify.py:1011`).
  - Confused-deputy guard scopes token attachment
    (`authorized_token_path_prefixes`, `verify_resolve.py:103-122`).
  Gate 0: cloning cross-repo references from developer comments is the intended
  feature; the allowlist + guards bound it to trusted hosts. No INJ sink is
  reached unsanitized.

### Input #17 — GitHub custom-property values (external-issue)
- **NO-MATCH** (#17): Values from `GET /repos/{owner}/{repo}/properties/values`
  (`repo_properties.py:129`) are coerced via `_coerce_from_payload`
  (`repo_properties.py:195`) into `RepoProperties.values` (string dict). They are
  emitted into audit JSONL records (`verify.py:421-429,707-727`). No INJ sink —
  values are JSON-serialized by `audit_writer.emit_finding`.

### Input #19 — downloaded report dir name `results_dir_name` (external-issue marker)
- **SAFE** (#19): Same value as input #14's `results_dir`. Regex-constrained at
  extraction (`verify_extract.py:88-95`) to `[A-Za-z0-9._-]+_VULNHUNT_RESULTS_…`
  with `..`/`/`/`\` rejection. In `download_named_report`
  (`issues_remote_report.py:169`) it is used as: (a) `rglob(results_dir_name)`
  (`:247`) — char class excludes glob metacharacters; (b) exact-name check
  (`p.name == results_dir_name`, `:248`); (c) `destination_dir /
  results_dir_name` (`verify_resolve.py:249`) + `shutil.copytree` (`:252`) —
  `..` rejection blocks traversal. Does NOT reach any git argv (the git argv in
  `_run` uses `sparse_path` from local-trust `parse_owner_repo`, not
  `results_dir_name`). No INJ sink reached unsanitized.

---

## Phase 1 lead evaluation

### C-17 — `[local→CWE-88]` `issues_remote_report.py` `_run` git argv
- **SAFE** (command injection, not attacker-controlled): `_run`
  (`issues_remote_report.py:59-78`) passes `authed_url`, `publish.branch`, and
  `f"/{sparse_path}/*"` into `subprocess.run` argv without `_reject_option_like`
  or a `--` separator — a genuine hardening gap vs. `clone.py`'s guards. **However,
  Gate 2a eliminates**: every argv input is local-trust:
  - `authed_url` = `inject_token(publish.destination_repo, token, …)` —
    `publish.destination_repo` and `publish.branch` are from operator config
    (`config.py`).
  - `sparse_path` = `f"{source_owner}/{source_name}"` from
    `parse_owner_repo(source_repo_url)`. In verify mode, `source_repo_url` =
    `target_repo_url` built from the CLI-supplied issue URL's owner/repo
    (`verify.py:643-647`, `__main__.py:1135`). In scan mode, `source_repo_url` =
    `args.targets[0]` (CLI positional). Both are local-trust operator input.
  - `str(workdir)` is an agent-controlled `tempfile.mkdtemp`.
  The only external-issue input to `download_named_report` (`results_dir_name`)
  does NOT enter the git argv — it is used only in `rglob` + path join, both
  defended (see #19). No external-attacker-reachable path injects into the git
  argv. The gap is defense-in-depth, not an exploitable vulnerability. (Note:
  `sparse_path` is prefixed with `/` in the `sparse-checkout set` arg, so even a
  `-`-leading owner from a malformed operator URL would be treated as a path, not
  an option.)

### C-14 — `[external-issue→prompt-injection]` external text in LLM prompts
- **CROSS-CLASS** (#11, #13, #9, `verify_refs.py:145` / `_llm.py:283` /
  `verify_runner.py:296`): External issue body, comments, and edit diffs are
  interpolated into LLM prompts (preflight Haiku extractor and the verify skill's
  `comments.md`). Boundary-token neutralization (`_neutralize_markers`,
  `verify_extract.py:58-70`; `_neutralize_preflight_body`, `verify.py:966-971`)
  and `BEGIN/END UNTRUSTED` markers (`verify_extract.py:34-35`) are in place.
  Prompt injection is outside the INJ/NAV/LOG class groups — this lead is for the
  prompt-injection-specific class agent.

### C-16 — `[external/MITM→CWE-345/287]` preflight token-body substring match
- **CROSS-CLASS** (#8, `__main__.py:583,602`, suspected class: NAV / auth
  CWE-287): `_is_pat_on_app_endpoint` accepts a 403/401 as auth-success when the
  response body contains `_PAT_ON_APP_ENDPOINT_MARKER`. This is an authentication
  integrity concern, not an INJ-class sink. Routed to NAV/auth.

### C-18 — `[privilege]` `_llm.py:275` `permission_mode="bypassPermissions"`
- **CROSS-CLASS** (#11, `_llm.py:275`, suspected class: NAV / privilege): The
  one-shot LLM call uses `permission_mode="bypassPermissions"` scoped to
  `tools=[]`, `allowed_tools=[]`, `cwd=tempdir`. This is a privilege-boundary
  concern (NAV), not an INJ-class injection sink. The user-supplied text reaches
  the LLM as data (prompt injection, see C-14), not as code evaluation.

---

## Absent-input analysis (Conditional Validation Bypass)

Checked every input that gates a security-critical block:
- `scan_token` presence (`verify.py:174-180`): `if not scan_token: return
  _EXIT_AUTH_FAILURE` — **fails closed** (denies). No `else` skip.
- `--mode` absence (`__main__.py:1224`): `parser.error` — **fails closed**.
- Preflight token check (`__main__.py:523-590`): empty token raises
  `PreflightError` — **fails closed**.
- Empty `issue_urls` (`verify.py:157-163`): returns `_EXIT_BAD_ARGS` — **fails
  closed**.
- Empty `preflight_text` (`verify.py:868-874`): preflight skipped — not a security
  gate (non-fatal optimization; skill-side R2 is the safety net).
- Empty `comments_text` (`verify_refs.py:130-131`): returns `[]` — not a security
  gate.

No Conditional Validation Bypass (CVB) findings. All security-critical checks fail
closed when their gating input is absent.

---

## Summary

| # | Disposition | Class | Notes |
|---|---|---|---|
| 2 | DESIGN-INTENT | — | Operator issue URLs (local) |
| 3 | DESIGN-INTENT | — | Operator CLI flags (local) |
| 4 | DESIGN-INTENT | — | Operator metadata tags (local) |
| 6 | DESIGN-INTENT | — | Operator env/TOML config (local) |
| 7 | DESIGN-INTENT | — | Operator API key (local) |
| 8 | DESIGN-INTENT | — | Parent-process broker tokens (local) |
| 9 | SAFE | INJ | Markers regex-constrained; body→archival comment (JSON) + logging |
| 10 | NO-MATCH | — | title/html_url/state_reason unused downstream |
| 11 | CROSS-CLASS | prompt-inj (#11, verify_refs.py:145) | Comment text→LLM prompt; INJ sinks defended (SSRF allowlist + CWE-88) |
| 12 | NO-MATCH | — | Events used only for timestamp filtering |
| 13 | SAFE | INJ | Diffs→reconstruct_original→same as #9 |
| 14 | SAFE | INJ | Markers regex-constrained + path traversal defense |
| 15 | SAFE | INJ | repo_hint→clone: SSRF allowlist + CWE-88 guards + ext:: blocked |
| 17 | NO-MATCH | — | Custom-property values→JSON audit emission |
| 19 | SAFE | INJ | results_dir_name regex-constrained; no git-argv reach |

**C-17 (issues_remote_report git argv without `--`)**: SAFE — all argv inputs are
local-trust (config + CLI); no external-issue input reaches the git argv. Hardening
gap noted, not exploitable.

**CROSS-CLASS findings**: C-14 (prompt injection), C-16 (auth CWE-287, NAV), C-18
(privilege, NAV) — routed to their respective class agents.

No INJ-class CANDIDATEs in this partition. All external-issue inputs either do not
reach INJ-class sinks, or are defended by verified, context-matched controls
(regex anchors, SSRF host allowlist, `_reject_option_like` + `--`, confused-deputy
prefix guard, `ext::` transport exclusion).
