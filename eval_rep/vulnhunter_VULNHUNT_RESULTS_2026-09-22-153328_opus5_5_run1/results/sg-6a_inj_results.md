# SG-6a — INJ trace results (vulnhunter-fix intake/clone/worktree)

Mode: READ-ONLY; no project code executed. Base path: `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/`.

## Disposition table

| Input | Disposition | Sink / reason |
|---|---|---|
| #54 REPO_URL / TARGET_DIR / --fork-org / --fork-prefix | DESIGN-INTENT (op-cli) + note | clone_repo.sh:27 sed keeps everything after `github.com[:/]`; clone host is hardcoded `https://github.com/` (lines 96,108), so the host can't be injected. Leftover problems are operator-only: `$FORK_TARGET` is unquoted (line 44), so the `--fork-org` value word-splits into extra `gh` flags (CWE-88); `FORK_PREFIX`/`REPO_NAME`=`..` can move the clone destination (lines 96,108; `git clone` refuses a non-empty dir); the JSON echo at lines 99,111 is unescaped. Gate 2a fails: the operator/orchestrator supplies these values (E7), and there's no untrusted writer in the codebase. If an automation queue ever feeds TARGET_REPO, re-open as CWE-88 Low. |
| #55 VULNFIX_SKILL_DIR, VULNFIX_GH_HOST | SAFE | Operator env only. It picks the collaborators.json path (clone_repo.sh:61) and the `GH_HOST` env for gh (lines 44, check_repo_access.sh:15). Both are quoted. |
| #56 collaborators.json username/role | DESIGN-INTENT | clone_repo.sh:80-88 uses argv lists (no shell). A `user` containing `../` could re-target the `gh api` PUT path (API path injection), but the file is operator-authored config in the installed skill dir. No attacker writer. |
| #57 setup_worktree KEY/SLUG/BASE_BRANCH arg | SAFE (KEY, SLUG); see #58 for BASE_BRANCH | KEY is anchored `^[0-9a-f]{16}$` (line 32). SLUG is reduced to `[a-z0-9-]` with leading/trailing `-` stripped (line 46). Caller implement.md:30 passes only 2 args, so BASE_BRANCH comes from #58. |
| #58 origin/HEAD symref → BASE_BRANCH | CANDIDATE (Low, CWE-88) — VULN-C3 | setup_worktree.sh:107,109: `git fetch origin "$B:$B"` / `git worktree add -b … "$BASE_BRANCH"` without `--`. |
| #59 TARGET_REPO / RESULTS_PATH / git origin (detect_mode.sh) | DESIGN-INTENT (op-cli) + note | detect_mode.sh:112-122 emits unescaped key=value (K35), so a space in RESULTS_PATH can inject `mode=`/`root=` tokens. The source is the operator. ORIGIN comes from the operator's own clone config. Related operator-only note: parse_issues.md:30 and parse.md:16 run `git clone --depth 1 "$RESULTS_PATH"` with no `--`, so a leading `-` becomes a git option (CWE-88). The operator supplies it, so Gate 2a fails. |
| #60 issue body markers + title | Partly SAFE; the results_dir part is G7 below; see VULN-C1 for the body `Full report:` line | vulnfix_key and finding_id regexes are strict (issue_intake.py:34-39). owner/repo come from the GitHub-generated issue URL (parse_issues.md:128). The title goes only to JSON / the user-facing table. CROSS-CLASS (LLM tool abuse): the cluster name is model-written from issue bodies and pasted into `gh pr create --title "fix(security): <cluster name> …"` (deliver.md:381). That's prompt-templated shell, and a verbatim `$(…)` copy would execute. It depends on the model, so it isn't recorded as an INJ candidate. |
| #61 issue body `Full report: <URL>` → PUBLISH_REPO clone + REPORT_PATH | CANDIDATE ×2 | VULN-C1 (G3/K36 host allowlist), VULN-C2 (K36 `..` in REPORT_PATH_IN_REPO) |
| G3 publish-host glob | CANDIDATE — VULN-C1 | parse_issues.md:386-393 |
| G3 (detect_mode.sh:72-74 copy) | SAFE (for INJ) | This glob only classifies the operator's own local `origin`. It isn't attacker-selected. |
| G7 / K43 results-dir marker `[^\s<>]+` | SAFE (no path sink) | issue_intake.py:40-42 lets `../` through, but the value has only three readers: enforce_homogeneity (set key), `intake.json`/`work.json` JSON, the write-only alias cache key (parse_issues.md:431-442, no readers found by grep), and the PR-body trailer `VulnHunter-Run: {RESULTS_DIR_NAME}` (templates/pr_body_cluster.md:80), which is sent via `--body-file` (not shell). REPORT_PATH comes from the URL, not from this marker. Residual: GitHub markdown `@mention`/`#ref` in the PR body (Low, third-party markup). It's inconsistent with the hardened verify_extract.py regex, but there's no exploitable sink today. |
| K31 | See #54 | operator-only |
| K32 | See #54 | operator-only `..` basename |
| K33 check_repo_access.sh `gh api repos/$OWNER_REPO` | DESIGN-INTENT | Operator URL. GET only, and only `.permissions` is read. |
| K34 | See #58 | |
| K35 | See #59 | |
| K36 | CANDIDATE — VULN-C1, VULN-C2 | |
| K37 worktree-reset.py / preflight.py subprocess git | SAFE | argv lists. `--branch-baseline` rejects a leading `-` (worktree-reset.py:55-57,94) and is followed by `--` (line 107). The worktree must be a linked worktree root (lines 60-86). preflight uses static argv only. |
| K41 _skill_bootstrap re-exec | NO-MATCH | No attacker-controlled data (shared node). |
| parse_results.py (file scope) | SAFE | Reads `<results>/README.md`. `poc/` and `exploit_tests/` are only enumerated by iterdir and their names stringified (lines 129-170), with no open/exec on them. |

## Absent-input analysis
- A missing `Full report:` line fails closed (parse_issues.md:356-360).
- A missing marker skips the issue (issue_intake.py:74-77; parse_issues.md:124-126).
- A missing BASE_BRANCH falls back to the origin/HEAD, main/master, then HEAD chain (setup_worktree.sh:70-84). That's the path VULN-C3 relies on.
- No CVB found in scope.

---

#### [VULN-C1] Issue-body "Full report" URL chooses the report source; the host allowlist accepts any github.com repo and `github.*` lookalike domains
- **Input**: #61 (and G3, K36): the `Full report: <URL>` line in the body of any `vulnhunter`-labeled open issue on origin
- **Class**: CWE-345 (Insufficient Verification of Data Authenticity) / CWE-918 (attacker-chosen outbound clone target). This leads to CWE-94/1427 (attacker-authored findings drive a code-writing, Bash-enabled fix agent)
- **Severity**: High
- **Location**: vulnhunter-fix/prompts/parse_issues.md:349-354 (extract), 364 (PUBLISH_REPO), 374-393 (host allowlist), 407-409 (git clone), 412 (REPORT_PATH)
- **Gate 0 (intended behavior?)**: No. The in-code comment at lines 368-373 says the allowlist exists to stop "an attacker who can apply the `vulnhunter` label to a crafted issue" from making the tool "clone+trust their repo as the report source." The designers meant this to be a security check.
- **Gate 1 (reachable?)**: Yes. It's the default in-place path (SKILL.md mode dispatch → prompts/parse_issues.md Step 4). It runs on every in-place run without `RESULTS_PATH`.
- **Gate 2a (attacker-controlled?)**: Yes. The issue body is authored by the issue creator/editor. The `vulnhunter` label needs triage rights (gh-triage), or none if an issue template auto-applies it. The body markers are freely forgeable: vulnfix_key is just a hex string, and any matching key and results_dir the attacker picks will be self-consistent. `jq` takes the first `Full report:` match from any harvested issue (line 349-353), so one malicious issue among real ones is enough.
- **Gate 2b (sanitization?)**: Ineffective. The `case` at lines 386-387 checks only the host:
  1. `github.com` is allowed outright, so `https://github.com/<attacker>/fake-reports/blob/main/x/README.md` passes. Nothing pins PUBLISH_REPO to the configured publish repo. `modes.in_place.publish_repo_aliases` in config.json is empty and never checked.
  2. `github.*` matches `github.com.evil.tld` and `github.attacker.tld`.
  3. Parser differential: host extraction does `${X%%/*}` then `${X#*@}` (lines 377-379), so `https://evil.tld?@github.com/o/r/blob/...` and `https://evil.tld#@github.com/...` both yield `github.com`. The URL git/curl actually connect to has host `evil.tld`. This is not proven: git's own URL/credential parsing of `?@` wasn't checked, and variants 1-2 don't need it.
  - The only other constraint is the jq capture `https?://[^ \r\n]+`.
- **Gate 3 (new capability?)**: Yes. The attacker gets to author the whole findings list: README.md, `poc/`, `exploit_tests/`. That list feeds Step 5a (the Sonnet extractor), then plan/implement workers. Those workers write and **run** exploit scripts and tests on the operator's host (implement.md:43-81, 190-211) and commit "fixes" to `files_to_change`, which get pushed and opened as a PR on origin under the operator's GitHub identity (deliver.md:332,377-383). The only defense is a prompt-level "treat as data" note (worker_agent_common.md:6-12). A triage-level attacker has none of these capabilities as a baseline: no execution on the operator host, no pushing code under the operator identity, no choosing what the tool "fixes."
- **Entry Point**: `/vulnhunter-fix` in-place mode (run inside a checkout of the target repo, no RESULTS_PATH)
- **Data Flow**: attacker issue body → `gh issue list --json body` (parse_issues.md:76-82) → `.vulnhunter-fix/raw_issues.json` → jq capture REPORT_URL (349-354) → `PUBLISH_REPO=${REPORT_URL%%/blob/*}` (364) → host glob (386-393, passes) → `git clone "$PUBLISH_REPO" .vulnhunter-fix/publish/repo` (407-409) → REPORT_PATH (412) → `.report_path` (423) → Sonnet subagent reads README (470-501) → findings.json (539-617) → plan/implement workers (Bash, Write) → push + `gh pr create` (deliver.md:332,377)
- **Root Cause**: Report authenticity is judged only by URL host, using a glob and a hand-rolled host parse. The report repo isn't bound to the operator-configured publish destination.
- **Exploitability**: Practical for anyone who can label issues. It needs one issue plus a public github.com repo, with no domain purchase. The operator's only chance to notice is the Step 3 selection table, which shows attacker-chosen titles.

#### [VULN-C2] `..` in the report URL's nested path escapes the publish clone (REPORT_PATH traversal)
- **Input**: #61 / K36: the path after `/blob/<branch>/` in `Full report:`
- **Class**: CWE-22 (Path Traversal)
- **Severity**: Low (Medium if local README content is shown to be disclosed through the PR body)
- **Location**: vulnhunter-fix/prompts/parse_issues.md:365-366, 397, 412; the consumer is at 540-562 (poc/ and exploit_tests/ enumeration under the escaped path)
- **Gate 0**: Not intended. The comment at 399-403 claims "no writes ever escape CWD", but reads do.
- **Gate 1**: Same path as VULN-C1.
- **Gate 2a**: The issue-body author controls it (gh-triage).
- **Gate 2b**: None. NESTED_PATH has only the branch segment stripped (366) and `/README.md` suffix-trimmed (397). There's no `..` rejection or realpath containment. Git doesn't normalize this path because it isn't a git operation.
- **Gate 3**: It's a separate root cause. Pinning the publish repo (the VULN-C1 fix) would still let `https://<real-publish>/blob/main/../../../../<abs-path>/README.md` point REPORT_PATH at any local directory with a README.md, such as another private checkout on the operator host. That README then feeds the extractor, and extracted fields (title/root_cause/location) end up in PR bodies and issue comments on origin, where the attacker can read them. The attacker also gets to pick which on-disk `poc/` and `exploit_tests/` files the workers are pointed at.
- **Entry Point**: in-place mode Step 4
- **Data Flow**: issue body → REPORT_URL (349) → NESTED_PATH (365-366) → REPORT_PATH_IN_REPO (397) → `REPORT_PATH="$PUBLISH_CLONE/$REPORT_PATH_IN_REPO"` (412) → `.report_path` (423) → Path(report) iterdir (549-562) and subagent Read of README.md (478)
- **Root Cause**: A URL-derived relative path is joined onto the clone directory without containment.
- **Exploitability**: The outcome is limited to files named README.md in directories whose path the attacker must guess. Disclosure depends on the LLM carrying the content forward.

#### [VULN-C3] BASE_BRANCH from origin/HEAD symref reaches git argv without `--`
- **Input**: #58 (and #57 3rd arg): `git symbolic-ref --short refs/remotes/origin/HEAD`
- **Class**: CWE-88 (Argument Injection)
- **Severity**: Low
- **Location**: vulnhunter-fix/scripts/setup_worktree.sh:71-72 (source), 107 (`git fetch origin "$BASE_BRANCH:$BASE_BRANCH"`), 109 (`git worktree add -b "$BRANCH" "$WT_PATH" "$BASE_BRANCH"`)
- **Gate 0**: Not intended.
- **Gate 1**: Reachable. implement.md:30 calls setup_worktree.sh with 2 args, so the origin/HEAD fallback always runs.
- **Gate 2a**: Partly. origin/HEAD is recorded at clone time from the remote's advertised HEAD. In in-place mode, the remote is the target repo, and changing its default branch takes admin rights on that repo. That's a high prerequisite.
- **Gate 2b**: None. Variables are quoted, which stops word splitting but not option parsing, and there's no `--` and no leading-`-` check (compare worktree-reset.py:55-57).
- **Gate 3**: Unproven. Git ref-format rules probably forbid a component starting with `-` in branch names, and GitHub likely refuses such refs. `--upload-pack=` is ignored for https remotes. Treat this as a hardening gap unless Phase 2b shows a remote can advertise such a HEAD.
- **Entry Point**: in-place Phase 3 worktree setup
- **Data Flow**: remote HEAD → refs/remotes/origin/HEAD (clone) → setup_worktree.sh:71 → :107 / :109 git argv
- **Root Cause**: The base branch value isn't checked with `git check-ref-format --branch` and isn't separated from options.
- **Exploitability**: Low. Needs admin on the target repo plus a git/GitHub ref-format bypass.

## CROSS-CLASS
- CROSS-CLASS (#60/#61, deliver.md:381 `--title "fix(security): <cluster name> …"` and similar LLM-substituted double-quoted gh args, suspected class: LLM prompt-injection → tool abuse / CWE-77). The values are model-written from attacker issue and README text.
- CROSS-CLASS (#60, issue_intake.py enforce_homogeneity / parse_issues.md Step 2, suspected class: NAV). No author/association check on harvested issues, so any labeled issue is trusted as scanner-posted (E4 threat model, CWE-345).
