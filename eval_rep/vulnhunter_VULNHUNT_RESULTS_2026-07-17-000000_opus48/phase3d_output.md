# Phase 3d — Sweep Verification

Scan target: `/Users/schenksj/tmp/x/vulnhunter` (READ-ONLY)
Confirmed findings swept: VULN-001 … VULN-011 (11 findings, from `poc/`).

## Pre-sweep validation

Distinct sink file:line values across the 11 confirmed findings ≥ 11 (several findings
carry multiple sink lines, e.g. VULN-003 lists clone.py:70/75/96/104). No findings were
collapsed below the VULN-NNN count — no expansion required.

The 11 findings reduce to 5 distinct root causes:

- RC-1 git argv/transport injection in Python `subprocess` git calls (VULN-002, 003, 004)
- RC-2 unvalidated input into `gh`/`git` argv in shell scripts (VULN-006, 007, 010)
- RC-3 token/request host gate seeded from the attacker-supplied issue host (VULN-001, 008)
- RC-4 offline-forgeable / unauthenticated issue-body markers (VULN-005, 009)
- RC-5 attacker-influenceable fields interpolated into issue-body markup unsanitized (VULN-011)

## Sweep Table

| Root Cause | Grep Pattern | Total Found | Candidates | Mitigated | Dev-Only | Remaining |
|---|---|---|---|---|---|---|
| RC-1 git argv injection (no `--`, no scheme allowlist) | `["git", …clone/fetch/checkout` in `*.py` | 6 prod call-sites (2 files) | 0 new (3 in VULN-002/003/004) | 3 (agent/clone.py `--`+SHA regex) | 0 | 0 |
| RC-2 unvalidated input → `gh`/`git` argv in shell | `gh (repo|api|fork)…`, `git …"$VAR"` in `*.sh` | 3 scripts | 0 new (all in VULN-006/007/010) | 0 | 0 | 0 |
| RC-3 host gate from attacker issue host (`api_base(host)`, `inject_token(expected_host=…)`, `allowed_hosts=(host,…)`) | `api_base(`, `inject_token(`, `allowed_hosts` in `*.py` | 12 call-sites | 0 new (2 in VULN-001/008) | 10 (use `config.github.host`) | 0 | 0 |
| RC-4 offline-forgeable vulnfix-key / unauth markers | `hashlib.sha256(…)[:16]`, `vulnfix-key`, results-dir marker | 4 key impls + marker path | 0 new (VULN-005/009 cover the pattern) | 0 | 0 | 0 |
| RC-5 unsanitized field → issue-body markup | `body.replace("{"+key`, `_sanitize_for_issue_body` in `*.py` | 2 render loops | 0 new (1 in VULN-011) | 1 (`render_body` sanitizes all fields) | 0 | 0 |

All rows Remaining = 0. The sweep produced **no new CANDIDATE instances** beyond the 11
already-confirmed findings.

## Per-instance Triage

### RC-1 — git argv injection (`["git", …]` subprocess)

- `harness/local_harness/clone.py:137` `git clone --depth 1 url target` — url from REPO_LIST.
  No `--`, no scheme allowlist. **= VULN-002 (confirmed).**
- `harness/local_harness/clone.py:75` `git fetch --depth=1 origin commit_hash`;
  `:96` `git clone repo_url target`; `:104` `git checkout commit_hash` — commit_hash/repo_url
  from benchmark JSON, no `--`, no hex-SHA gate. **= VULN-003 (confirmed).**
- `harness/local_harness/clone.py` `shutil.rmtree(target)` / URL-derived dir name.
  **= VULN-004 (confirmed).**
- `vulnhunter-agent/agent/clone.py:119,250,276` (`shallow_clone`/`clone_at_commit`) — same
  operation but **MITIGATED**: `_reject_option_like()` rejects leading-dash, `--`
  end-of-options separator present, commit gated by `_COMMIT_SHA_RE ^[0-9a-f]{7,40}$`,
  `inject_token` path-scoped. Verdict: MITIGATED.
- `vulnhunter-agent/agent/publish.py` (`git init/remote add/fetch/push` with `authed_url`)
  and `issues_remote_report.py:113` (`git clone … authed_url`, `sparse-checkout set /owner/name/*`,
  `checkout publish.branch`) — inputs are `config.github.host`/`publish.branch`/`parse_owner_repo`
  outputs (owner/repo shape-validated), not attacker-supplied argv. Verdict: MITIGATED (trusted source).

### RC-2 — `gh`/`git` argv injection in shell scripts

- `vulnhunter-fix/scripts/clone_repo.sh:44` `gh repo fork "$OWNER_REPO" … $FORK_TARGET` —
  OWNER_REPO unvalidated option injection (**= VULN-006**); `$FORK_TARGET` unquoted word-split
  (**= VULN-010**).
- `vulnhunter-fix/scripts/check_repo_access.sh:15` `gh api "repos/${OWNER_REPO}"` — path
  traversal (**= VULN-006**).
- `vulnhunter-fix/scripts/setup_worktree.sh:107,109` `git fetch/worktree add … "$BASE_BRANCH"` —
  BASE_BRANCH unvalidated ref/option injection (**= VULN-007**).
- Other `gh`/`git` uses in these scripts (`gh repo edit "$FORK_FULL"`, `gh api user`,
  `git … clone "https://github.com/${FORK_FULL}.git"`) operate on values derived AFTER the
  OWNER_REPO/FORK regex is applied or on `gh`-returned identities. No new unvalidated argv.
  `scripts/preflight.py` git calls are static argv (`--version`, `rev-parse`, `diff`). MITIGATED.

### RC-3 — host gate seeded from attacker issue host

- `_github_verify.py:246/285/348/460/554/578` `api_base(host)` with `host` = attacker issue
  host → Bearer sent to attacker (**= VULN-001**).
- `verify_resolve.py` `inject_token(expected_host=attacker_host, allowed_path_prefixes=None)`
  (**= VULN-001** clone-URL leg).
- `verify.py:909` `allowed_hosts=(host, *config.verify.allowed_clone_hosts)` seeds allowlist
  with attacker host (**= VULN-008**).
- All OTHER `api_base(...)` / `inject_token(...)` call-sites — `repo_properties.py:128`,
  `publish.py:77,253`, `issues.py:295,626,933`, `issues_fetch.py:73`, `__main__.py:557`,
  `issues_remote_report.py:108,211` — pass **`config.github.host`** (operator config), not an
  attacker-derived host. Verdict: MITIGATED (trusted source). The VULN-001 fix (host==config gate
  in `run_verify`) closes both remaining attacker-host instances.

### RC-4 — forgeable key / unauthenticated markers

- `issues_extract.py:115 _compute_vulnfix_key` — `sha256(location|cwe|root_cause)[:16]`, no
  HMAC; dedup consumes it (**= VULN-009**).
- Additional identical implementations that MUST match by design (cross-module equality tests
  enforce it): `vulnhunter-fix/scripts/issue_intake.py:183`, `scripts/parse_results.py:34`,
  `vulnhunter_fix/delivery.py:332`. Same offline-forgeable weakness — additional instances of
  the VULN-009 root cause, not independent findings; VULN-009's fix (HMAC + trusted-author
  dedup filter) must be applied across all four to fully close the class. No separate exploit
  path beyond VULN-009's suppression primitive. Verdict: same-root-cause instances (fold into VULN-009).
- `verify_resolve.py` results-dir marker (shape-validated only, no authenticity binding) —
  **= VULN-005**. No other unbound issue-body marker steers a trust decision.

### RC-5 — unsanitized field into issue-body markup

- `issues_render.py:256 _render_clean_scan` — SCAN_ID/REPO_SLUG/COMMIT_SHA/etc substituted
  verbatim, no `_sanitize_for_issue_body` (**= VULN-011**).
- `issues_render.py:136-164 render_body` — the sibling finding path routes EVERY attacker
  field through `_sanitize_for_issue_body`. Verdict: MITIGATED (this is the correct template
  VULN-011's fix should mirror).

## Conclusion

Sweep complete. Every root-cause grep is fully enumerated with Remaining = 0. No new CANDIDATE
instances were discovered — additional pattern matches are either the hardened
`vulnhunter-agent/agent/clone.py` (mitigated with `--` + SHA/option gates), call-sites bound to
the trusted `config.github.host`, the correctly-sanitizing `render_body` path, or the
same-toolchain `vulnfix-key` reimplementations that share VULN-009's root cause. Proceed to
report with the 11 confirmed findings; ensure the VULN-009 fix is applied to all four
`compute_vulnfix_key` copies.
