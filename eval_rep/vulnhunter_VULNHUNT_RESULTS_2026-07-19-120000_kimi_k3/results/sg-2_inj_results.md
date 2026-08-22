# SG-2 INJ Trace Results

Class group: SQL / command / path traversal / SSRF / URL injection / XSS / open redirect /
XXE / LDAP / API query lang / code eval-SSTI / file upload.
Target: `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/` (verify flow).
Read-only audit; code audited as-written (D-0 config.py SyntaxError noted where relevant).

---

## Disposition summary

| # | Input | Disposition |
|---|---|---|
| 2 | CLI issue URLs | SAFE (operator trust; not attacker-controlled — Gate 2a) |
| 3 | CLI `--commit` SHA | SAFE (type-constrained `^[0-9a-f]{7,40}$` + `--` separator + option-like rejection) |
| 6 | Config TOML `raw` | SAFE (operator trust; no attacker path) |
| 7 | Env `VULNHUNT_*` | SAFE (operator trust) |
| 8 | Issue-body markers (`results_dir`) | SAFE for CWE-22 (regex char-class + `_RESULTS_DIR_FORBIDDEN` + rglob name-equality + `_contained_run_dir`); CWE-345 aspect = DESIGN-INTENT (documented accepted risk) |
| 9 | Comment `repo_hint` | **CANDIDATE** (VULN-cand-1: CWE-441 token path-prefix bypass) |
| 11 | Timeline events / edit diffs | SAFE (narrative/logs/LLM only; `commit_id` parsed but never consumed) |
| 13 | Downloaded report content | **CANDIDATE** (VULN-cand-2: CWE-59/CWE-22 symlink-following `copytree` → arbitrary local file read) |
| 16 | Broker token files | NO-MATCH (token → Authorization header; design-intent credential use, no INJ sink) |
| 17 | OAuth endpoint response | NO-MATCH (operator-configured endpoint; token → header, no INJ sink) |

Absent-input analysis: no INJ-scope Conditional Validation Bypass. Missing markers abort
(`MarkerExtractionError`, fail-closed); missing comments skip the pre-flight; missing token
files exit auth-failure. (D-0's disabled size caps/allow-lists is a build defect tracked
separately, not an INJ finding.)

---

#### [VULN-cand-1] Confused-deputy: token path-prefix check bypassable via dot-segments in attacker-chosen clone URL
- **Input**: #9 — GitHub issue comment → LLM-extracted `repo_hint` strings
- **Class**: CWE-441 (Unintended Proxy/Confused Deputy); CWE-22-flavored authorization bypass on path prefix; SSRF-adjacent (CWE-918 family)
- **Severity**: High (INJ floor: attacker-controlled value reaches backend with service credentials). Precondition: operator has configured `verify.repo_aliases` or `verify.token_path_prefixes` (non-empty prefix set) — the documented multi-repo verify feature.
- **Location**: `vulnhunter-agent/agent/_url.py:63-77` (`_path_is_authorized`), reached via `inject_token` at `_url.py:116-119`; call chain `verify.py:901-913` → `verify.py:1012` `clone_additional_repo` → `verify_resolve.py:148` `shallow_clone` → `clone.py:98-103` `inject_token`.
- **Gate 0 (intended behavior?)**: No. The designed behavior is "attach the operator token only when the clone path is under an operator-authorized owner/owner-repo prefix" (docstring at `_url.py:93-103`, CWE-441 guard). Authorizing `acme/../evil-org/repo` defeats the guard's stated purpose.
- **Gate 1 (reachable?)**: Production. `run_verify` → `_preflight_clone_requests` (verify.py:352) → `_process_clone_request` (verify.py:901) → `clone_additional_repo` → `shallow_clone`. One call chain, all production.
- **Gate 2a (attacker-controlled?)**: Yes. `repo_hint` originates in attacker-authored issue comments (verify.py:921-952 concatenates every comment), extracted by the Haiku pre-flight (`verify_refs.py:109-161`) with no host/path validation of its own, then passed to `resolve_repo_hint`. A URL-shaped hint whose host matches the allowed set (the issue's own GitHub host is always in `allowed_hosts`, verify.py:909) is returned verbatim (`verify_resolve.py:89-93`) — the URL **path** is fully attacker-controlled.
- **Gate 2b (sanitization?)**: The only guard is `_path_is_authorized` (`_url.py:63-77`). It operates on the **raw, un-normalized** URL path: `_normalize_repo_path` strips slashes and a trailing `.git` only — no dot-segment resolution, no percent-decoding, no lowercasing. Empirically verified:
  - `_path_is_authorized("/acme/../evil-org/private-repo", ("acme",))` → **True** (`candidate.startswith("acme/")`).
  - `_path_is_authorized("/acme/%2e%2e/evil-org/private-repo", ("acme",))` → **True**.
  The guard therefore authorizes paths that resolve (server-side per RFC 3986 dot-segment removal, or after URL-decoding of `%2e%2e`) to repositories **outside** every authorized prefix. Host checks in `resolve_repo_hint`/`inject_token` do not constrain the path. Case-sensitivity mismatch fails safe (no token). No other sanitizer exists between hint and token injection.
- **Gate 3 (new capability?)**: Yes. Baseline (threat model): attacker can have their own content read by the verify pipeline, and can already cause clones of *public* repos on the issue host, or token-authenticated clones strictly under operator-aliased prefixes. New capability: the operator's **scan token is attached to a clone of an arbitrary same-host repository outside every authorized prefix** — including private repos the token can access but the operator never authorized for attacker-driven clones. The cloned private content lands in `run_dir/additional_repos/...` and is read by the verify skill (Read/Glob/Grep envelope, `verify_runner.py:75-82`) and can be reflected into the public verdict comment (`verify_post.py:150`). That is cross-boundary private-data disclosure the attacker could not previously obtain. No in-codebase path gives the same outcome.
- **Entry Point**: `python -m agent --mode=verify <issue-urls...>`; attacker input is a comment on any verified issue containing a URL-shaped repo reference, e.g. `Fixed in https://<host>/<aliased-owner>/../<other-owner>/<private-repo>` (or `%2e%2e` variant).
- **Data Flow**: issue comment (attacker) → `verify.py:943-951` `_build_preflight_text` → `verify_refs.py:145` `call_json` → `verify_refs.py:192-198` `repo_hint` → `verify.py:1001` `resolve_repo_hint` (host allow-list passes, `verify_resolve.py:89-93`) → `verify.py:1012` `clone_additional_repo` → `clone.py:98` `inject_token(url, scan_token, host, allowed_path_prefixes=("<aliased-owner>", ...))` → `_url.py:116-119` `_path_is_authorized` returns True on dot-segment path → `_url.py:123` token embedded as `x-access-token:<token>@host` → `clone.py:118-123` `git clone --depth 1 -- <authed-url> <target>`.
- **Root Cause**: `_path_is_authorized` performs prefix matching on the syntactic (un-normalized) URL path while the HTTP server routes on the canonicalized path; dot-segments (`..`, `%2e%2e`) make the two disagree, so the guard authorizes paths outside its intended scope.
- **Exploitability**: Practical when the operator uses the documented `repo_aliases` feature (non-empty prefix set) and the scan token can read other private repos on the same host. Single issue comment; no race. Exploit reliability of the `..` variant depends on server-side dot-segment normalization (standard at HTTP frontends); the `%2e%2e` variant depends on server URL-decoding before routing — at least one is expected to hold against mainstream GitHub/GHE frontends, and the authorization check is objectively bypassed regardless of which the server honors.

---

#### [VULN-cand-2] Arbitrary local file read via symlink in downloaded report, followed by `shutil.copytree`
- **Input**: #13 — downloaded published report content (`DownloadedReport.path`)
- **Class**: CWE-59 (Improper Link Resolution / link following); CWE-22 (path traversal via absolute symlink)
- **Severity**: High+ candidate — unauthenticated-in-app attacker (GitHub issue author who can also push to the publish destination, per threat model) achieves arbitrary file read on the operator host; exfiltration channel is the LLM-composed public verdict comment. (Phase 2b may weigh the LLM-mediated exfil hop; the file-read primitive itself is direct.)
- **Location**: `vulnhunter-agent/agent/verify_resolve.py:252` (`shutil.copytree(downloaded.path, target)`), reached from `verify.py:323-328` `stage_report`; symlink materialization at `issues_remote_report.py:217-236` (`git clone --filter=blob:none` + sparse-checkout + `git checkout`).
- **Gate 0 (intended behavior?)**: Downloading the named report is the designed feature; **following attacker-planted symlinks out of the downloaded tree is not**. The design copies report *content*; nothing in the design intends the agent to read operator-local files referenced by symlinks in the publish repo.
- **Gate 1 (reachable?)**: Production. `run_verify` → `stage_report` (verify.py:323) on every verify run. `copytree` call site is the single consumer of `downloaded.path`.
- **Gate 2a (attacker-controlled?)**: Yes per threat model: #13 trust = "attacker-data (via publish dest)". The publish-destination repo is cloned and checked out locally; git materializes symlink blobs (mode 120000) as real symlinks with attacker-chosen targets, including absolute paths (`/etc/passwd`, `/home/<op>/.config/vulnhunter/broker/scan.json`, SSH keys). `rglob(results_dir_name)` (`issues_remote_report.py:245-249`) matches by name, and the `(match / "README.md").is_file()` check at line 266 **follows symlinks**, so a symlinked `README.md` pointing at any real local file passes validation.
- **Gate 2b (sanitization?)**: None. `shutil.copytree(src, dst)` defaults to `symlinks=False`, which **copies the contents of the file each symlink points to** (empirically verified: a source symlink → target file results in the target's content at the destination). No symlink detection, no `symlinks=True`, no containment check anywhere in `download_named_report` / `stage_report`. The `results_dir_name` regex (`verify_extract.py:88-95`) constrains only the directory *name*, not the tree's contents.
- **Gate 3 (new capability?)**: Yes. Baseline: attacker can have their own report content read by the verify pipeline. New capability: attacker reads **arbitrary operator-local files** (credential broker files from input #16, SSH keys, `/etc/passwd`) — content that never transits any authorized path. The copied files land in `run_dir/report/<scan>/` and are read by the verify skill; the disposition's `issue_comment` is posted publicly to the issue (`verify_post.py:150-157`), giving a concrete exfiltration channel. No existing code path gives the attacker local-file content.
- **Entry Point**: `python -m agent --mode=verify <issue-url>` where the issue's `vulnhunt-results-dir` marker names a directory in the publish destination whose tree contains attacker-planted symlinks.
- **Data Flow**: attacker pushes symlink tree to publish dest (`<owner>/<repo>/<scan>_VULNHUNT_RESULTS_<ts>/README.md -> /etc/passwd`, plus `findings/*.md -> <local files>`) → `issues_remote_report.py:217-236` clone + sparse-checkout materializes symlinks in the temp workdir → `issues_remote_report.py:245-270` rglob name-match + symlink-following `is_file()` check passes → `verify_resolve.py:236` `download_named_report` returns `DownloadedReport.path` → `verify_resolve.py:252` `shutil.copytree` follows symlinks, copying local file contents into `run_dir/report/<scan>/` → verify skill reads the report dir → `verify_post.py:150` posts LLM-composed comment containing reflected content to the public issue.
- **Root Cause**: `stage_report` copies an attacker-influenceable git checkout with `shutil.copytree` under default `symlinks=False` semantics and no link screening, converting checkout-time symlink materialization into an arbitrary local file read.
- **Exploitability**: Requires write access to the publish destination under the target `<owner>/<repo>/` prefix (assumed attacker capability in the threat model) plus a verify run against an issue naming that scan dir (attacker authors the markers — CWE-345 accepted-risk makes this part available). Deterministic; no race.

---

## SAFE / NO-MATCH / DESIGN-INTENT notes (INJ-scope sinks only)

- **#8 (`results_dir`) — SAFE for CWE-22.** `_RE_RESULTS_DIR` char class `[A-Za-z0-9._-]`
  excludes `/`, `\`, `%`, NUL, glob metacharacters (`*?[]`); `_RESULTS_DIR_FORBIDDEN`
  (`verify_extract.py:95,136-140`) rejects `..` and any residual separator. Consumers:
  `rglob(results_dir_name)` + exact `p.name ==` check (`issues_remote_report.py:245-249`),
  `destination_dir / results_dir_name` copytree target (`verify_resolve.py:249`), and
  `_make_run_id` → `_contained_run_dir` resolve+`is_relative_to` containment
  (`verify.py:751-764`). Absolute paths, `..` variants, trailing separators, URL-encoding,
  and case tricks all blocked by construction. Marker **authenticity** (CWE-345) is the
  documented accepted risk at `verify_resolve.py:218-232` → DESIGN-INTENT; no bypass found
  that yields more than the documented capability (the two candidates above are independent
  mechanisms, not marker-authenticity bypasses).
- **#9 host allow-list (`resolve_repo_hint`, `verify_resolve.py:49-100`) — checked against
  enumerated SSRF bypasses:** userinfo (`evil.com@allowed.com` — real host is allowed.com,
  benign; reverse order rejected), port, case (both sides lowercased), trailing dot
  (`allowed.com.` ≠ `allowed.com`, rejected), subdomain suffix (`allowed.com.evil.com`
  rejected), `git@` scp-form host parse (`_hint_host`, line 56-58), scheme confusion
  (`_URL_LIKE_RE` is case-sensitive; `HTTPS://` falls through to alias lookup → None).
  The host guard holds; the path guard does not (see VULN-cand-1).
- **#11 — SAFE.** Comments → narrative/comments.md (BEGIN/END neutralization,
  `verify_extract.py:58-70`), pre-flight blob (boundary neutralization,
  `verify.py:960-971`), logs. Events → close-timestamp selection only; `commit_id` parsed
  (`_github_verify.py:366`) but has zero consumers. Edit diffs → `_body_reconstruct`
  (pure text; no INJ sinks — grep-verified no eval/exec/subprocess/open). LLM prompt
  injection surface is the documented delimiter/R-rule design, not an INJ-class sink.
- **#2 — SAFE (Gate 2a).** Issue URLs are operator-supplied. `parse_issue_url` segments
  flow into REST URLs (`_github_verify.py:246,285,348`) and the target clone URL
  (`verify.py:643-647`); GraphQL queries are parameterized via variables
  (`_github_verify.py:467-474`). No attacker path to these values.
- **#3 — SAFE.** `_COMMIT_SHA_RE` (`clone.py:28,205`) type-constrains to 7-40 hex;
  `_reject_option_like` + literal `--` argv separators (`clone.py:119,250-259,276`);
  argv list form, no shell.
- **#6/#7 — SAFE (Gate 2a).** Operator-controlled config/env; no attacker write path.
  (D-0 SyntaxError in config.py is a non-INJ build defect.)
- **#16/#17 — NO-MATCH.** Token values flow only into `Authorization: Bearer` headers /
  `inject_token` userinfo — credential use by design; no INJ-class sink.
