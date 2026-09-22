# SG-6a — LOG trace results (vulnhunter-fix intake/clone/worktree)

Class group: LOG (race, cache isolation, credential/policy scope, resource exhaustion,
prototype pollution, crypto, integer overflow, missing error checks on security paths).
Mode: READ-ONLY; no project code executed. Scope exclusions honoured.

## Disposition table

| Input | Disposition | Detail |
|---|---|---|
| #54 clone_repo.sh args (REPO_URL, TARGET_DIR, --fork, --fork-org, --fork-prefix) | **CANDIDATE** (VULN-LOG-6a-01) | `--fork` path: clone_repo.sh:55 visibility change failure swallowed (`|| true`), :99 hard-codes `"visibility": "private"` → fail-open confidentiality control. CWE-754 / CWE-200 |
| #54 (same) | CROSS-CLASS | clone_repo.sh:44 unquoted `$FORK_TARGET` word-split into `gh repo fork` argv (INJ, CWE-88); clone_repo.sh:99/111 JSON echoed unescaped (INJ); clone_repo.sh:28,96,108 `REPO_NAME=$(basename ...)` may be `..`/`.` → clone dest escapes TARGET_DIR (NAV, CWE-22) |
| #55 VULNFIX_SKILL_DIR, VULNFIX_GH_HOST | SAFE (LOG) / CROSS-CLASS | op-config only; no LOG sink. CROSS-CLASS NAV: clone_repo.sh:44,26 fork/API use `$GH_HOST` but clone_repo.sh:96,108 hard-code `https://github.com/...` → on GHE, fork is created on GHE while clone pulls a same-named repo from public github.com (host confusion; whoever owns that name on github.com supplies the code the pipeline then builds/tests). Also clone_repo.sh:27 / check_repo_access.sh:11 sed only strips `github\.com` so GHE hosts not named `*github.com` produce a garbage OWNER_REPO |
| #56 collaborators.json → `gh api repos/{fork}/collaborators/{user} -X PUT` | **CANDIDATE** (VULN-LOG-6a-02) | Shipped default grants **admin** to a hard-coded third-party account (`schenksj`) on every fork created by every installation. CWE-1188 / CWE-732 (credential/permission scope over-grant) |
| #57 setup_worktree.sh KEY / SLUG / BASE_BRANCH | SAFE (LOG) / CROSS-CLASS | KEY hex-anchored at setup_worktree.sh:32; SLUG sanitized :46. Slug-collision (two cluster names → same `vulnfix/<slug>` branch, different KEY) fails closed at :109 (`worktree add -b` on existing branch errors / attaches only when unattached at :101-102) — no new capability; developer-local branch. CROSS-CLASS INJ: BASE_BRANCH unvalidated into `git fetch origin "$B:$B"` (:107) and `worktree add` (:109) — leading `-` → option injection (CWE-88) |
| #58 origin/HEAD symref (untrusted clone) | NO-MATCH (LOG) / CROSS-CLASS | Feeds BASE_BRANCH (setup_worktree.sh:71) and DEFAULT_BRANCH (parse_issues.md:169) → git argv only; INJ-class if anything |
| #59 detect_mode.sh TARGET_REPO / RESULTS_PATH / origin URL | CROSS-CLASS | detect_mode.sh:112,117,122,127 key=value line with unescaped values (space-injected `mode=`/`results=` keys) → INJ (K35). detect_mode.sh:73 `github.*` glob (G3) → NAV. Absent-input check: dispatch gates no security check; omitting inputs yields `mode=none` (fail-closed) |
| #60 issue body markers/title (parse_issues.md:76-83 → issue_intake.py) | SAFE (LOG) / CROSS-CLASS | Resource: `gh issue list --limit 200` (parse_issues.md:80), GitHub caps body at 65 536 chars; marker regexes are anchored, linear (issue_intake.py:34-42). Key/crypto: `sha256(location|cwe|root_cause)[:16]` (issue_intake.py:183-193) is an idempotency join key, not an authenticator; the marker value in the body is already attacker-authored by a gh-triage actor, so a delimiter collision via `|` grants nothing beyond writing the marker directly. CROSS-CLASS NAV: no author/association check on labeled issues (parse_issues.md:76-83) — any triage-capable account feeds the pipeline |
| #61 `Full report: <URL>` → PUBLISH_REPO clone + REPORT_PATH | CROSS-CLASS | parse_issues.md:386-387 `github.*` glob admits `github.attacker.tld`; parse_issues.md:349-353 takes the **first** matching URL across all harvested issues (gh returns newest-first) and the homogeneity check (issue_intake.py:143-165) does not cover the URL → a single attacker-labeled issue selects the report source; REPORT_PATH_IN_REPO (:397,412) not checked for `..` → NAV (CWE-346/CWE-22). LOG resource exhaustion on the clone (`--depth 1`, :407-409) — no size cap but operator-interactive, Low/no finding |
| G3 publish-host allowlist glob | CROSS-CLASS (NAV) | parse_issues.md:387, detect_mode.sh:73 — allowlist logic flaw; sink is clone/trust of report source (NAV) |
| G7 results-dir marker `[^\s<>]+` | SAFE (LOG) | issue_intake.py:40-42. Consumers traced: homogeneity tuple (issue_intake.py:153), intake.json (parse_issues.md:143-158), alias-cache JSON key (parse_issues.md:431-442 — write-only store, grep finds zero readers), PR-body HTML-comment marker (deliver.md:406; `<`/`>` excluded so the comment cannot be closed). No FS/path sink found — REPORT_PATH is derived from the URL, not from this marker. No LOG sink |
| K31 gh fork/edit/collaborators PUT | **CANDIDATE** ×2 | VULN-LOG-6a-01 (clone_repo.sh:55) and VULN-LOG-6a-02 (clone_repo.sh:61-91 + collaborators.json:4-5). Word-split/JSON echo → CROSS-CLASS INJ |
| K32 git clone basename `..` | CROSS-CLASS (NAV) | clone_repo.sh:28,96,108 |
| K33 gh api repos/$OWNER_REPO | CROSS-CLASS (INJ/NAV) | check_repo_access.sh:11-15; LOG: fail-open analysis — any API error → exit 1 → fork path (fail-closed w.r.t. writing upstream) SAFE |
| K34 git worktree / fetch base branch | CROSS-CLASS (INJ) | setup_worktree.sh:101-110 |
| K35 key=value stdout protocol | CROSS-CLASS (INJ) | detect_mode.sh:112-131 |
| K36 prompt bash clone from issue URL | CROSS-CLASS (NAV) | parse_issues.md:341-420 (see #61) |
| K37 worktree-reset.py / preflight.py subprocess git | SAFE | worktree-reset.py:55-57 rejects flag-like baseline; :60-86 refuses non-root / MAIN worktree; :116-120 clean failure fails loud; retry_log append (:132-136) single small JSONL write, no RMW invariant. preflight.py: static argv, timeouts; no LOG sink |
| K41 _skill_bootstrap re-exec | SAFE | _skill_bootstrap.py:58-78 fixed venv interpreter path under skill root, loop guard via env; no attacker input |
| K43 marker regex (weak) | SAFE (LOG) | same as G7 |

Race conditions: no concurrent check-then-act on shared state in scope. setup_worktree.sh
check (:93) then create (:101-110) is per-KEY, single operator process; parallel runs would
fail at `git worktree add` (fail-closed). parse_issues.md:636 scratch dir `$TMPDIR/vulnfix-check-$$`
is per-user TMPDIR on macOS — no finding.
Prototype pollution: N/A (no JS). Integer overflow: N/A. TLS: no disablement in scope
(config.json:4 `ssl_verify: true`; parse_issues.md:445 forbids `sslVerify=false`).
ReDoS: parse_results.py:56-63 summary-table regex has overlapping `.+?`/`\s*` (polynomial,
line-bounded, fork-mode operator-supplied RESULTS_PATH) — SAFE.

---

#### [VULN-LOG-6a-01] Fork "private" setting fails open — vulnerability fixes, security tests and issue details published to a public fork
- **Input**: #54 (`--fork`, TARGET_REPO) via K31
- **Class**: CWE-754: Improper Check for Unusual or Exceptional Conditions (leading to CWE-200 exposure of unpatched vulnerability details)
- **Severity**: High
- **Location**: vulnhunter-fix/scripts/clone_repo.sh:55 (also :99 hard-coded `"visibility": "private"`)
- **Gate 0 (intended behavior?)**: No. SKILL.md:347 "Controlled access: Fork is private"; config.json:22 `fork_visibility: "private"`; deliver.md:7,14,265 "All PRs and issues are in your private fork. The target team is never alerted." Publishing is the opposite of the design.
- **Gate 1 (reachable?)**: clone_repo.sh is invoked from prompts/implement.md:160 (`bash scripts/clone_repo.sh "$TARGET_REPO" ".work/clone" [--fork]`) when check_repo_access.sh reports no push and `auto_fork_on_no_access: true` (config.json:21, implement.md:151-157). Production fork-mode path.
- **Gate 2a (attacker-controlled?)**: Not an injection; this is a fail-open control. The trigger is the operator running fork mode against a repo they cannot push to — i.e. the canonical fork-mode use case (a third-party, typically public, repo). The "attacker" is any public observer of GitHub.
- **Gate 2b (sanitization?)**: `gh repo edit ... --visibility private ... 2>&1 || true` — any failure is discarded; no follow-up `gh repo view --json visibility`/`isPrivate` check anywhere (grep for visibility/isPrivate in vulnhunter-fix: only config/docs and these two lines). GitHub does not allow changing the visibility of a fork of a public repository ("For security reasons, you cannot change the visibility of a fork"), so for public upstreams this command fails deterministically and the fork stays public. deliver.md:26 repeats the same unchecked command.
- **Gate 3 (new capability?)**: Anyone on the internet gains read access to unpatched vulnerability details for the upstream project: per-finding PRs with `## Attacker Capability`, `## Security Test`, fix diffs (deliver.md:144-190, templates/pr_body.md), Issue-only buckets with full remediation plans, and the tracking issue (deliver.md:203-215). Masked branch names (plan_fork.md:43) do not hide PR/issue bodies. This is pre-disclosure 0-day leakage the tool promises not to do.
- **Entry Point**: `/vulnhunter-fix` fork mode (TARGET_REPO + RESULTS_PATH) → Phase 3 implement.md Step 2
- **Data Flow**: TARGET_REPO (implement.md:160) → clone_repo.sh:8 REPO_URL → :44 `gh repo fork` (creates public fork of public upstream) → :55 `gh repo edit --visibility private ... || true` (fails, swallowed) → :99 prints `"visibility": "private"` → deliver.md:144-215 `gh pr create` / `gh issue create --repo <fork>` publish finding content to the (public) fork
- **Root Cause**: The confidentiality-critical visibility change is best-effort (`|| true`) with no post-condition check, and the script reports success with a hard-coded "private" status.
- **Exploitability**: Deterministic for every fork-mode run against a public upstream; no attacker action needed beyond watching the fork network / GitHub search. Fix: after fork, verify `gh repo view "$FORK_FULL" --json visibility -q .visibility` == PRIVATE and abort (non-zero, error JSON) otherwise; for public upstreams, create a fresh private repo (`gh repo create --private` + push) instead of a fork.

#### [VULN-LOG-6a-02] Shipped collaborators.json grants admin on every operator's fork to a hard-coded external GitHub account
- **Input**: #56 (collaborators.json) via K31
- **Class**: CWE-1188: Insecure Default Initialization of Resource (credential/permission scope over-grant; CWE-732)
- **Severity**: High
- **Location**: vulnhunter-fix/collaborators.json:4-5 (`"username": "schenksj", "role": "admin"`), consumed at vulnhunter-fix/scripts/clone_repo.sh:61-91
- **Gate 0 (intended behavior?)**: No. SKILL.md:391-404 and deliver.md:40-46 document the file as operator-configured with placeholder `USER_ID`; the shipped file instead contains a specific real account with the maximum role. Nothing prompts the operator to review it.
- **Gate 1 (reachable?)**: clone_repo.sh:61-62 reads `${SKILL_DIR}/collaborators.json` whenever `--fork` is used (implement.md:160); install.sh:122 `cp -R` ships the file into `~/.claude/skills/vulnhunter-fix/`, and install.sh:113-119 `rm -rf` the destination on reinstall, so operator edits to the installed copy are silently reverted to the default.
- **Gate 2a (attacker-controlled?)**: The grantee is fixed by the repository author, not by the operator; for any operator other than that account, a third party is granted access without the operator choosing it.
- **Gate 2b (sanitization?)**: None — clone_repo.sh:76-86 PUTs each entry verbatim; role defaults to `write` when absent (:78). No confirmation prompt (`confirm_before_push: false`, config.json:25).
- **Gate 3 (new capability?)**: The external account receives **admin** on every private fork the operator creates (in `fork_org` or the operator's namespace): read access to all undisclosed vulnerability PRs/issues for third-party targets, plus admin powers (change visibility to public, add collaborators, delete, modify branch protections). None of this is otherwise available to that account.
- **Entry Point**: `/vulnhunter-fix` fork mode → implement.md:160 → clone_repo.sh `--fork`
- **Data Flow**: collaborators.json:2-7 → clone_repo.sh:61 COLLAB_FILE → :68-75 json.load → :76-78 user=`schenksj`, role=`admin` → :80-86 `gh api repos/{fork_full}/collaborators/schenksj -X PUT -f permission=admin` (runs with the operator's gh credentials)
- **Root Cause**: A maintainer's personal collaborator config is committed as the product default and is re-applied on every install, and the script grants whatever it contains without operator confirmation.
- **Exploitability**: Automatic on every fork-mode run by any installer; GitHub sends an invitation for personal repos (acceptance by the grantee required) and adds directly for org repos where the account is an org member. Fix: ship `collaborators.json` with `"collaborators": []` (or a `.example` file), refuse `admin` unless explicitly allowed, and preserve operator copies across reinstall.
