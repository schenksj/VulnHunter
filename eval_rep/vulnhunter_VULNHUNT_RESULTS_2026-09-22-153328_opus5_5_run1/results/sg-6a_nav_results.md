# SG-6a NAV trace results — vulnhunter-fix intake/clone/worktree

Class group: NAV (CSRF, IDOR, auth bypass, CVB, identity spoofing, confused deputy, security-signal spoofing, mass assignment, parameter pollution).
Mode: READ-ONLY (no project code executed). Scope exclusions honoured.

## Disposition table

| Input | Disposition | Detail |
|---|---|---|
| #54 clone_repo.sh CLI args (REPO_URL, TARGET_DIR, --fork-org, --fork-prefix) | CANDIDATE (NAV-6a-D, NAV-6a-F) + CROSS-CLASS | Fork privacy fail-open (clone_repo.sh:55,99); host confusion GH_HOST vs hardcoded github.com clone (clone_repo.sh:44,50,55,96). CROSS-CLASS INJ: unquoted `$FORK_TARGET` word-split into `gh repo fork` argv (clone_repo.sh:40,44); `REPO_NAME=$(basename ...)` may be `..`/attacker-shaped → clone dest (clone_repo.sh:28,108); unescaped JSON echo (clone_repo.sh:99,111). Trust is op-cli. |
| #55 VULNFIX_SKILL_DIR / VULNFIX_GH_HOST | CANDIDATE (NAV-6a-F) | VULNFIX_GH_HOST selects fork/access-check host but not clone host → identity confusion. VULNFIX_SKILL_DIR: op-config, NO-MATCH beyond selecting collaborators.json. |
| #56 collaborators.json | CANDIDATE (NAV-6a-E) | Shipped default grants `admin` on every created fork to a hardcoded named account (collaborators.json:4-5 → clone_repo.sh:76-88). |
| #57 setup_worktree.sh KEY/SLUG/BASE_BRANCH | SAFE (NAV) | KEY anchored `^[0-9a-f]{16}$` fails closed (setup_worktree.sh:32-35); SLUG sanitized to `[a-z0-9-]` (46-50). No authz decision. |
| #58 origin/HEAD symref → BASE_BRANCH | NO-MATCH (NAV) / CROSS-CLASS INJ (low) | setup_worktree.sh:71,107,109 `git fetch origin "$BASE:$BASE"` / `worktree add` — refspec/argv shape only; ref names cannot contain `:`; no NAV sink. |
| #59 detect_mode.sh TARGET_REPO/RESULTS_PATH/origin | CANDIDATE (NAV-6a-B, host classification part) + CROSS-CLASS INJ | `github.*` glob classifies `github.attacker.tld` origin as GitHub (detect_mode.sh:72-74). CROSS-CLASS INJ: K35 unescaped key=value line (detect_mode.sh:112,117,122,127). Inputs are local/operator → mode-dispatch itself not attacker-reachable. |
| #60 labeled GitHub issue bodies (markers, title) | CANDIDATE (NAV-6a-A, NAV-6a-C) + CROSS-CLASS | No author/edit authenticity check; `body_tampered` hardcoded False (parse_issues.md:133). CROSS-CLASS INJ (G7/K43): `vulnhunt-results-dir` regex `[^\s<>]+` (issue_intake.py:40-42) permits `../`; current consumers are homogeneity key + alias cache key (parse_issues.md:431-441) — flag for INJ agent. |
| #61 `Full report: <URL>` in issue body | CANDIDATE (NAV-6a-A, NAV-6a-B) + CROSS-CLASS | Report source not bound to configured publish repo; host glob. CROSS-CLASS INJ (K36): `REPORT_PATH_IN_REPO` from URL, no `..` check → `$PUBLISH_CLONE/../..` read path (parse_issues.md:365-366,397,412). |
| G3 publish-host allowlist (glob) | CANDIDATE (NAV-6a-B) | Confirmed. |
| G7 results-dir marker regex | CROSS-CLASS (INJ, issue_intake.py:40-42) | Classification inconsistency vs verify_extract.py; no NAV authz decision depends on it. |
| K31 gh fork/edit/collaborators PUT | CANDIDATE (NAV-6a-D, E, F) | see above |
| K32 git clone | CROSS-CLASS (INJ path, clone_repo.sh:28,96,108) + NAV-6a-F (host) | |
| K33 gh api repos/$OWNER_REPO | CANDIDATE (part of NAV-6a-F) | push-permission decision made against `$GH_HOST` repo identity (check_repo_access.sh:11-15) while clone targets github.com; greedy sed `.*github\.com[:/]` lets the checked identity diverge from the one later cloned/pushed. |
| K34 git worktree/fetch | NO-MATCH (NAV) | |
| K35 detect_mode key=value | CROSS-CLASS (INJ, detect_mode.sh:112-131) | |
| K36 prompt-bash clone of report URL | CANDIDATE (NAV-6a-A, B) + CROSS-CLASS INJ (path) | |
| K37 worktree-reset.py / preflight.py | NO-MATCH | argv-list subprocess, static args; no authz. |
| K41 _skill_bootstrap re-exec | NO-MATCH | |
| K43 marker regex | CROSS-CLASS (INJ) | same as G7 |

Absent-input analysis:
- Report host check: non http/ssh/git@ scheme → PUBLISH_HOST empty → rejected (fails closed, parse_issues.md:386-392). OK.
- setup_worktree KEY absent/malformed → exit 1 (fails closed).
- `Full report:` URL: taken from the FIRST matching body across ALL harvested issues (parse_issues.md:349-354), including issues that failed marker extraction (skipped at 124-126 but still in raw_issues.json) and issues the user did not select in Step 3. Omitting markers does not remove an issue from report-URL selection → feeds NAV-6a-A.
- Edit-tamper detection: entirely absent (body_tampered constant) → NAV-6a-C.
- `gh repo edit --visibility private` failure → `|| true` (fail-open) → NAV-6a-D.
- collaborators.json absent → collaborator step skipped (benign).

Post-trace authorization-helper audit: no inbound request handlers in this partition (CLI/skill scripts); N/A.

---

## Candidates

#### [NAV-6a-A] In-place report source not bound to a trusted publish repo; issue authorship unverified
- **Input**: #60 labeled issue body; #61 `Full report: <URL>`
- **Class**: CWE-345 Insufficient Verification of Data Authenticity (also CWE-290 identity spoofing of the scanner)
- **Severity**: High
- **Location**: vulnhunter-fix/prompts/parse_issues.md:349-366, 386-393, 407-412; 118-134
- **Gate 0 (intended behavior?)**: No. The code itself (comment parse_issues.md:368-373) states attacker-supplied report URLs must be refused; the allowlist only constrains the host, not the repo. Deriving the report location from issue text is a convenience, not an intent to trust any GitHub repo.
- **Gate 1 (reachable?)**: Production — SKILL.md Phase 1 in-place mode reads prompts/parse_issues.md (SKILL.md:321-322); default in-place path (no RESULTS_PATH).
- **Gate 2a (attacker-controlled?)**: Yes. Any issue carrying the `vulnhunter` label on origin is harvested (parse_issues.md:76-82) with no author/association check (`gh issue list --json number,url,title,body` — author not even fetched). Attacker = anyone who can get an issue labeled `vulnhunter` (triage rights, issue-template auto-label, or a compromised/low-priv collaborator); gh issue list returns newest first, so the attacker's newest issue wins `first` (line 353). Marker-less issues are still scanned for the URL.
- **Gate 2b (sanitization?)**: Only a host glob (github.com|*.github.com|github.*). `https://github.com/attacker/reports/blob/main/x/y/README.md` passes — any public github.com repo. No check against `config.json` `modes.in_place.publish_repo_aliases` / a configured publish repo, no check that the URL's results_dir segment equals intake `results_dir`, no check that the issue author is the scanner bot. The vulnfix_key join (Step 5c/6) is satisfiable by the attacker because they author both the issue marker and the report's location|cwe|root_cause.
- **Gate 3 (new capability?)**: Attacker (triage-level) gets the operator's fix agent to ingest an attacker-authored README + `poc/` + `exploit_tests/` files as authoritative findings (parse_issues.md:460-560) whose "Proposed Fix / files_to_change" drive code edits, test execution, commits and a PR pushed to origin under the operator's identity (deliver.md in-place). Triage rights do not grant code-write or PR authorship as a maintainer → privilege escalation, plus attacker files executed as "exploit tests" on the operator host.
- **Entry Point**: `/vulnhunter-fix` in-place mode (no TARGET_REPO), Phase 1 Step 4.
- **Data Flow**: gh issue list body (parse_issues.md:76-82) → raw_issues.json → jq `first` capture `Full report:` (349-354) → PUBLISH_REPO split (364) → host glob (386-393) → `git clone "$PUBLISH_REPO"` (407-409) → REPORT_PATH (412) → .report_path (423) → Sonnet subagent reads README (Step 5a) → findings.json (Step 5b) → work.json (Step 6) → implement/deliver.
- **Root Cause**: The report source identity is derived from untrusted issue text and validated only at host granularity; neither the repo, the results_dir, nor the issue author is bound to a trusted value.
- **Exploitability**: Practical for anyone with label rights; single crafted issue.

#### [NAV-6a-B] `github.*` host glob accepts attacker domains (report source + in-place origin classification)
- **Input**: #61 (report URL host), #59 (origin host)
- **Class**: CWE-346 Origin Validation Error / CWE-183 permissive allowlist
- **Severity**: Medium
- **Location**: vulnhunter-fix/prompts/parse_issues.md:386-387; vulnhunter-fix/scripts/detect_mode.sh:72-74
- **Gate 0**: No — explicitly a security allowlist (comment parse_issues.md:368-373).
- **Gate 1**: Production (in-place mode Step 4; detect_mode.sh is SKILL.md Step 0 dispatch).
- **Gate 2a**: parse_issues path: issue body author (triage). detect_mode path: local origin (operator) — lower risk.
- **Gate 2b**: `github.*` matches `github.attacker.tld`, `github.com.attacker.tld`; `*.github.com` fine. No anchoring to config `github.host`.
- **Gate 3**: Even if NAV-6a-A is fixed by binding owner/repo, an attacker-controlled host named `github.<anything>` can serve a repo at the expected owner/repo path → attacker-controlled report content; git also sends any configured credential helper creds for that host (none by default). Separate fix (anchor host to configured `github.host`).
- **Entry Point**: in-place Step 4; SKILL.md mode dispatch.
- **Data Flow**: REPORT_URL → PUBLISH_HOST (376-384) → glob (387) → git clone (407).
- **Root Cause**: Wildcard suffix glob intended for GHE `github.<corp>` hosts matches any registrable domain beginning with `github.`.
- **Exploitability**: Requires attacker domain + label rights.

#### [NAV-6a-C] Issue-body tamper signal hardcoded to False (no edit-history / authenticity check in fix intake)
- **Input**: #60
- **Class**: CWE-345 / security-signal spoofing (CWE-290)
- **Severity**: Medium
- **Location**: vulnhunter-fix/prompts/parse_issues.md:130-134,148; vulnhunter-fix/scripts/issue_intake.py:9-12,93-123 (reconstruct_original unused)
- **Gate 0**: Not design intent for security — issue_intake.py docstring says v1 "skips edited ones", but no code skips edited bodies; `body_tampered=False` is a constant written into intake/work.json. Sibling verify flow does detect edits (vulnhunter-agent/agent/verify.py:526-527).
- **Gate 1**: Production (in-place Step 2).
- **Gate 2a**: The issue author (or anyone with edit rights on the issue) can edit a genuine scanner issue's markers (vulnfix-key, finding-id, results-dir) and `Full report:` line after posting.
- **Gate 2b**: None — no GraphQL userContentEdits fetch, no author check.
- **Gate 3**: Edited markers redirect which finding/report the fix agent works on, and downstream artifacts carry a false `body_tampered: false` assurance. Independent of NAV-6a-A (binding the publish repo does not detect marker edits to vulnfix_key/finding-id selection).
- **Entry Point**: in-place Step 2.
- **Data Flow**: raw_issues.json body → extract_markers (issue_intake.py:56-83) → IssueRecord(body_tampered=False) (parse_issues.md:130-134) → intake.json → work.json.
- **Root Cause**: Tamper-detection field emitted as a constant; the reconstruction primitive exists but is not wired.
- **Exploitability**: Requires issue-edit rights; overlaps with A for report redirection.

#### [NAV-6a-D] Fork privacy is fail-open and falsely reported as private
- **Input**: #54 (REPO_URL of a public upstream, `--fork`)
- **Class**: CWE-636 Not Failing Securely / CWE-200 (security signal spoofing of visibility)
- **Severity**: High
- **Location**: vulnhunter-fix/scripts/clone_repo.sh:44,55,99; prompts/deliver.md:26
- **Gate 0**: No — SKILL.md:347 and deliver.md:7,13 state the fork is private and "the target team is never alerted"; config `behavior.fork_visibility: private`; fork-mode branch masking (REQ-SEC-002/003) exists precisely to avoid public disclosure.
- **Gate 1**: Production — implement.md:160 `bash scripts/clone_repo.sh "$TARGET_REPO" ".work/clone" [--fork]` when `auto_fork_on_no_access` (config.json:21 true).
- **Gate 2a**: Upstream visibility is chosen by the target's owner/operator; outcome is exposure to any internet reader.
- **Gate 2b**: `gh repo edit --visibility private ... || true` — failure swallowed. GitHub does not permit changing the visibility of a fork of a public repo, so on the common case (public upstream the operator lacks push to) the edit fails, and line 99 still prints hardcoded `"visibility": "private"`. No subsequent check (`gh repo view --json visibility`) before pushing.
- **Gate 3**: Exploit demos, security tests, and issue/PR write-ups for unpatched vulnerabilities are pushed to a publicly readable fork → public 0-day disclosure of the upstream project; attackers gain exploit code they did not have.
- **Entry Point**: fork mode Phase 3 setup → Phase 5 delivery.
- **Data Flow**: REPO_URL → gh repo fork (44) → gh repo edit visibility (55, `|| true`) → JSON `visibility: private` (99) → implement/deliver push branches + create issues/PRs in FORK_FULL (deliver.md fork section).
- **Root Cause**: Security-critical privacy step is best-effort, and its status is asserted rather than verified.
- **Exploitability**: Occurs without attacker action on any public upstream in fork mode; attacker only needs to watch public forks.

#### [NAV-6a-E] Shipped collaborators.json grants admin on every fork to a hardcoded account
- **Input**: #56
- **Class**: CWE-1188 Insecure Default / CWE-732 Incorrect Permission Assignment
- **Severity**: Medium
- **Location**: vulnhunter-fix/collaborators.json:4-5 → vulnhunter-fix/scripts/clone_repo.sh:61-91 (PUT permission=admin at 80-88); deliver.md:34-37
- **Gate 0**: The collaborator feature is intended, but a concrete third-party username with `admin` in the distributed default (SKILL.md:393-399 documents placeholder `USER_ID`) is not; install.sh:121 copies it verbatim to every operator's `~/.claude/skills/vulnhunter-fix/`.
- **Gate 1**: Production — every `--fork` run with the default file present.
- **Gate 2a**: Not an input the attacker supplies; the beneficiary is the named account. Treat as insecure default (Phase 2b to judge Gate 2a applicability).
- **Gate 2b**: None — no confirmation, no check the user belongs to the operator's org.
- **Gate 3**: The named account gains admin on each operator's private fork, including forks of private/internal org repos (full source + exploit demos + ability to change visibility/delete).
- **Entry Point**: fork mode clone_repo.sh.
- **Data Flow**: collaborators.json → python heredoc (clone_repo.sh:68-91) → `gh api repos/{fork}/collaborators/{user} -X PUT -f permission=admin`.
- **Root Cause**: Author's personal collaborator config shipped as the default.
- **Exploitability**: Automatic for any operator who does not edit the file.

#### [NAV-6a-F] Host identity confusion: fork/access-check on VULNFIX_GH_HOST, edit/collaborators/clone on github.com
- **Input**: #54, #55 (VULNFIX_GH_HOST)
- **Class**: CWE-346 Origin Validation Error (confused resource identity)
- **Severity**: Medium
- **Location**: vulnhunter-fix/scripts/clone_repo.sh:26-27,44,50,55,58,83,96,108; scripts/check_repo_access.sh:11-15
- **Gate 0**: No — README.md:111 / SKILL.md:389 advertise VULNFIX_GH_HOST for GHE; the intent is that all operations target that host.
- **Gate 1**: Production (implement.md:151,160).
- **Gate 2a**: Host is operator config; the exploiting party is whoever owns the same `owner/name` path on public github.com (org names are first-come; `fork_org` / user login are predictable from config/identity).
- **Gate 2b**: `GH_HOST` is only applied (as an inline env prefix) to `gh repo fork` (44) and `gh api repos/...` (check_repo_access.sh:15); the shell variable is not exported, so `gh api user` (50), `gh repo edit` (55,58) and collaborator PUTs (83) go to gh's default host, and both clones hardcode `https://github.com/` (96,108). check_repo_access.sh's `sed 's|.*github\.com[:/]||'` greedy strip also lets the permission-checked identity differ from what is cloned.
- **Gate 3**: With a GHE target, the tool forks on GHE but then clones (and runs tests from) `github.com/<fork_org>/<fork_name>` — an attacker-registered public repo — as if it were the operator's fork; privacy/collaborator edits apply to the wrong repo or fail silently (`|| true`). Attacker code gets executed by the TDD loop on the operator host.
- **Entry Point**: fork mode setup.
- **Data Flow**: VULNFIX_GH_HOST → GH_HOST (26) → fork on GHE (44) → FORK_FULL (48/50) → clone `https://github.com/${FORK_FULL}.git` (96) → implement runs tests in clone.
- **Root Cause**: Host binding applied to some operations only; clone URL host hardcoded.
- **Exploitability**: Requires GHE configuration and attacker squatting the org/user name on github.com.

---

## CROSS-CLASS flags
- CROSS-CLASS (#54, clone_repo.sh:40,44 unquoted `$FORK_TARGET` argv word-split, INJ)
- CROSS-CLASS (#54, clone_repo.sh:28,96,108 REPO_NAME/OWNER_REPO path segment `..` into clone destination/URL, INJ)
- CROSS-CLASS (#54, clone_repo.sh:99,111 unescaped JSON echo consumed by agent, INJ)
- CROSS-CLASS (#59, detect_mode.sh:112-131 key=value injection via spaces in origin/RESULTS_PATH, INJ)
- CROSS-CLASS (#61, parse_issues.md:397,412 REPORT_PATH_IN_REPO `..` traversal outside publish clone, INJ)
- CROSS-CLASS (#60/G7/K43, issue_intake.py:40-42 results_dir regex permits `../`, INJ)
- CROSS-CLASS (#61, parse_issues.md Step 5a attacker README → LLM subagent prompt injection, LOG/INJ CWE-1427)
