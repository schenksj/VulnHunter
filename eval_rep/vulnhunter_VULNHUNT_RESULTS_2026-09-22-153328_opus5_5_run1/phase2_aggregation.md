# Phase 2 Aggregation: vulnhunter @ eval/model-bakeoff-reports (178b5e8)

**Summary:** raw candidates **106** | after dedup **68** | unresolved cross-class **6** | unresolved inputs **0** / 66 | absent-input new candidates **2** (CAND-107, CAND-108) | **final candidate list: 70**

Mode: READ-ONLY. Inputs: 21 trace-result files (SG-1..SG-6b × INJ/NAV/LOG) plus `sink_driven_results.md` (22 files), and `phase1_output.md`. Scope exclusions honored: `eval_rep/` and other `*_VULNHUNT_RESULTS_*` dirs were not read. For steps 1 and 6, I read these source files directly: `_url.py`, `verify.py`, `_github_verify.py`, `verify_extract.py`, `issues_fetch.py`, `config.py`, `issues.py`, `__main__.py`, `run-gates.py`, `result-schema.json`, `judge.py`, `benchmark/run.py`, and `harness scan.py`.

## Dedup criterion (step 3)

Two raw candidates merge when they point at the **same sink file:line and the same vulnerability mechanism**. The merged candidate keeps the lowest CAND-ID, the most pessimistic severity, and the union of flows and source agents. If two candidates share or overlap lines but have different mechanisms that need separate fixes, I kept them apart and cross-referenced them as "Related". Examples: `..` traversal vs host-drop in publish.py; Gate-3 argv injection vs the self-attested allow-list.

---

## Step 2: Raw provisional IDs (dispatch order SG-1, SG-2, SG-3, SG-4, SG-5, SG-6a, SG-6b, sink-driven; then primary input #)

| CAND | Agent label | Input | CAND | Agent label | Input |
|---|---|---|---|---|---|
| 001 | SG1-INJ-002 | #1 | 054 | SG5-INJ-C01 | #48 |
| 002 | LOG-SG1-04 | #1 | 055 | LOG-SG5-005 | #48 |
| 003 | LOG-SG1-05 | #1 | 056 | SG5-INJ-C03 | #50 |
| 004 | LOG-SG1-06 | #1 | 057 | SG5-INJ-C04 | #50 |
| 005 | SG1-INJ-004 | #18 | 058 | SG5-NAV-D | #50 |
| 006 | LOG-SG1-01 | #18 | 059 | SG5-NAV-E | #50 |
| 007 | LOG-SG1-02 | #19 | 060 | LOG-SG5-002 | #50 |
| 008 | SG1-INJ-003 | #22 | 061 | SG5-INJ-C05 | #51 |
| 009 | NAV-1-C | #22 | 062 | SG5-NAV-B | #51 |
| 010 | NAV-1-D | #22 | 063 | LOG-SG5-004 | #51 |
| 011 | LOG-SG1-07 | #22 | 064 | LOG-SG5-006 | #51 |
| 012 | SG1-INJ-001 | #23 | 065 | LOG-SG5-007 | #51 |
| 013 | NAV-1-A | #23 | 066 | SG5-INJ-C02 | #52 |
| 014 | NAV-1-B | #23 | 067 | SG5-NAV-A | #52 |
| 015 | LOG-SG1-03 | #23 | 068 | LOG-SG5-003 | #52 |
| 016 | SG2-INJ-C03 | #1 | 069 | NAV-6a-D | #54 |
| 017 | SG2-INJ-C04 | #1 | 070 | NAV-6a-F | #54 |
| 018 | NAV-SG2-01 | #1 | 071 | LOG-6a-01 | #54 |
| 019 | SG2-LOG-L01 | #1 | 072 | NAV-6a-E | #56 |
| 020 | NAV-SG2-02 | #24 | 073 | LOG-6a-02 | #56 |
| 021 | SG2-INJ-C01 | #27 | 074 | SG6a-INJ-C3 | #58 |
| 022 | SG2-INJ-C02 | #27 | 075 | NAV-6a-A | #60 |
| 023 | SG2-INJ-C05 | #35 | 076 | NAV-6a-C | #60 |
| 024 | NAV-SG2-03 | #35 | 077 | SG6a-INJ-C1 | #61 |
| 025 | SG3-LOG-1 | #28 | 078 | SG6a-INJ-C2 | #61 |
| 026 | SG3-INJ-001 | #29 | 079 | NAV-6a-B | #61 |
| 027 | SG3-INJ-002 | #29 | 080 | SG6b-INJ-C1 | #62 |
| 028 | NAV3-01 | #29 | 081 | NAV-6b-001 | #62 |
| 029 | SG3-LOG-2 | #29 | 082 | LOG-6B-01 | #62 |
| 030 | SG3-LOG-3 | #29 | 083 | LOG-6B-02 | #62 |
| 031 | SG3-LOG-4 | #29 | 084 | LOG-6B-03 | #62 |
| 032 | NAV3-02 | #31 | 085 | LOG-6B-04 | #62 |
| 033 | NAV3-03 | #31 | 086 | LOG-6B-05 | #62 |
| 034 | SG3-LOG-5 | #31 | 087 | SG6b-INJ-C2 | #63 |
| 035 | NAV3-04 | #33 | 088 | SG6b-INJ-C3 | #63 |
| 036 | S4-INJ-01 | #10 | 089 | LOG-6B-06 | #63 |
| 037 | NAV-SG4-005 | #10 | 090 | LOG-6B-07 | #63 |
| 038 | LOG-S4-01 | #10 | 091 | LOG-6B-08 | #63 |
| 039 | NAV-SG4-003 | #36 | 092 | LOG-6B-09 | #63 |
| 040 | NAV-SG4-004 | #37 | 093 | SD-14 | #1 |
| 041 | LOG-S4-04 | #37 | 094 | SD-05 | #10 |
| 042 | S4-INJ-02 | #39 | 095 | SD-07 | #18 |
| 043 | S4-INJ-03 | #39 | 096 | SD-12 | #18 |
| 044 | NAV-SG4-002 | #39 | 097 | SD-02 | #22 |
| 045 | NAV-SG4-001 | #42 | 098 | SD-01 | #23 |
| 046 | NAV-SG4-006 | #42 | 099 | SD-06 | #41 |
| 047 | LOG-S4-02a | #42 | 100 | SD-08 | #42 |
| 048 | LOG-S4-02b | #42 | 101 | SD-03 | #50 |
| 049 | S4-INJ-05 | #43 | 102 | SD-04 | #51 |
| 050 | S4-INJ-04 | #45 | 103 | SD-09 | #54 |
| 051 | LOG-S4-03 | #45 | 104 | SD-10 | #56 |
| 052 | SG5-NAV-C | #47 | 105 | SD-11 | (config token) |
| 053 | LOG-SG5-001 | #47 | 106 | SD-13 | (telemetry cfg) |

---

## Steps 3 and 5: Merged candidate list (post-dedup, 68 plus 2 absent-input = 70)

Severity is the most pessimistic value any source agent gave. "Absorbs" lists the raw IDs merged into the row.

### SG-1: Scan session and clone

| ID | Absorbs | Source agents | Inputs | Sink file:line | Class / CWE | Sev | Description |
|---|---|---|---|---|---|---|---|
| CAND-001 | — | SG1-INJ | #1, #26, #5 | vulnhunter-agent/agent/clone.py:49-53, 81, 83-88 | CWE-22 | Medium | `_derive_repo_name` keeps `..`/`.`, so the clone target resolves to the base or its parent. The result is reuse of a host dir as the scan cwd, or `rmtree` of the parent with `--re-clone`. The verify additional-repo path reaches this too. |
| CAND-002 | 003, 093 | SG1-LOG, SD | #1, #26, #5 | clone.py:81-88, 131-133 | CWE-706 / CWE-367 | Medium | The clone cache is keyed by basename only, with no owner/host/origin check. Cross-owner reuse and a check-then-act race with rmtree on a shared target lead to cross-target misattribution. |
| CAND-004 | 100 | SG1-LOG, SD | #1, #42, G5 | _url.py:108-114 | CWE-319 | Low | `inject_token` accepts `http://`, so the token travels in cleartext (scan URL, verify hints). |
| CAND-005 | 096 | SG1-INJ, SD | #18, #20, G11 | runner.py:644; config.py:553-577; verify_runner.py:268-273 | CWE-184 / CWE-269 | Low | The Bash policy strips only the literal `"Bash"`. `Bash(...)` forms survive, and `permission_mode` is unvalidated and shared with verify. |
| CAND-006 | — | SG1-LOG | #18, #19, #22 | claude_agent_sdk subprocess_cli.py:689-690 via runner.py:680-703, 1014 | CWE-522 / CWE-526 | High | The operator's GitHub, OAuth and Anthropic secrets in os.environ are inherited by the CLI process that handles untrusted repo content (readable via `/proc/self/environ`, or Bash). |
| CAND-007 | 095 | SG1-LOG, SD | #18, #19 | build_settings.py:145, 181, 218-223 → subprocess_cli.py:545-547; clone.py:119, 250-258; publish.py:289; issues_remote_report.py:108-120 | CWE-214 | Medium | Credentials appear on process argv: the API key/bearer in `--settings <json>` and GitHub tokens in git URLs. |
| CAND-008 | 009, 010, 097 | SG1-INJ, SG1-NAV, SD | #22, #20, #27 | runner.py:689-691; config.py:553-576 | CWE-441 / CWE-73 → CWE-200 / CWE-94 | High+ | Unscoped `Read`/`Write` are auto-approved under acceptEdits, and the sandbox confines only Bash. Prompt injection can (a) read host secrets and exfiltrate them via README → publish/issues on the attacker's own repo, or (b) write `~/.claude/settings.json`, shell rc files or the skill, giving persistent code execution. The two sub-variants need separate fixes. |
| CAND-011 | — | SG1-LOG | #22 | runner.py:680-702, 1018-1192 | CWE-770 | Medium | The scan session has no max_turns, budget or wall-clock cap, and attacker-steered activity resets the stall guard. |
| CAND-012 | 013, 014, 015, 098 | SG1-INJ, SG1-NAV, SG1-LOG, SD | #23, #22, D1, AB1 | runner.py:694-701 (`cwd=clone`, `setting_sources=["user","project","local"]`, `skills="all"`); also verify_runner.py:275-279 | CWE-829 → CWE-94 / CWE-522 / CWE-345 | High+ | The untrusted repo's `.claude/settings*.json`, hooks, `.mcp.json`, apiKeyHelper, `env.ANTHROPIC_BASE_URL`, skills/commands/agents and CLAUDE.md are loaded into a session holding operator credentials. Consequences: code execution, API-key redirection, and `/vulnhunt` skill shadowing that forges a clean scan. |
| CAND-105 | — | SD | (config token) | clone.py:141-163 | CWE-312 | Low | If the token scrub from `.git/config` fails, the code only warns. The token stays in the agent-readable clone. |
| CAND-106 | — | SD | (telemetry cfg) | build_settings.py:193-214 | CWE-532 | Low | OTEL tool content and user prompts are hard-wired on whenever telemetry is enabled. |

### SG-2: Publish and report download

| ID | Absorbs | Source agents | Inputs | Sink file:line | Class / CWE | Sev | Description |
|---|---|---|---|---|---|---|---|
| CAND-016 | — | SG2-INJ | #1 | _github.py:43-56 → publish.py:331-343 | CWE-22 | Low | `..` owner/name segments in repo_url send publish `rmtree`/`copytree` outside the mkdtemp workdir. Related: CAND-018. |
| CAND-017 | — | SG2-INJ | #1 | issues_remote_report.py:106-152 | CWE-22 | Low | With `--no-scan --issues`, a `..` owner/name makes `rglob` pick a local results dir outside the reports clone. |
| CAND-018 | 019 | SG2-NAV, SG2-LOG | #1, #35 | _github.py:35-56; publish.py:327-343; issues_remote_report.py:106-152; issues.py:294 | CWE-639 / CWE-706 | High | The report and issue identity keys drop the host. A foreign-host `victim-org/app` scan writes into the victim's report bucket and files issues on the real victim repo. |
| CAND-020 | — | SG2-NAV | #24, #35 | runner.py:228-244, 714; issues_remote_report.py:140-152 | CWE-345 | Medium | "Latest report" is chosen by agent-writable dir name/mtime. An injected `..._zzzz_2099...` dir stays pinned as the latest report permanently. |
| CAND-021 | — | SG2-INJ | #27 | publish.py:343 `shutil.copytree` (symlinks=False) | CWE-59 → CWE-200 | High | Publish dereferences symlinks the agent plants in the results dir (bash-enabled mode), pushing host files to the reports repo. |
| CAND-022 | — | SG2-INJ | #27, #35 | manifest.py:103-105 | CWE-59 | High | The predictable `scan_manifest.json.tmp` is written through a planted symlink, allowing an arbitrary host file overwrite. |
| CAND-023 | — | SG2-INJ | #35 | issues_remote_report.py:140-152; manifest.py:104; publish.py:339-343 | CWE-59 | Low | Symlinks committed to the reports repo are followed on read and write. Requires reports-repo write access. |
| CAND-024 | — | SG2-NAV | #35, #10 | issues_remote_report.py:209-249 via verify.py:306, 323 | CWE-639 | Medium | Verify `download_named_report` selects the report bucket from the issue-URL owner/repo with no host binding, so a cross-principal private report is read. |

### SG-3: Issues stage

| ID | Absorbs | Source agents | Inputs | Sink file:line | Class / CWE | Sev | Description |
|---|---|---|---|---|---|---|---|
| CAND-025 | — | SG3-LOG | #28, #29 | issues.py:889-907; issues_extract.py:281-288 | CWE-636 / CWE-754 | Medium | An empty or steered extractor output fails open into a closed "No Findings" receipt, with no cross-check against the finding count on disk. |
| CAND-026 | 028 | SG3-INJ, SG3-NAV | #29, D6 | issues_render.py:159, 162-164; templates/issue_body.md:1, 40-42 | CWE-74 / CWE-345 | Medium | The raw LLM `id` goes into the body and marker footer, and sequential placeholder re-expansion forges `vulnfix-key`/`results-dir`/`finding-id` markers in a bot-authored issue. |
| CAND-027 | — | SG3-INJ | #29 | issues_render.py:92-95, 101-118 | CWE-116 / CWE-79 | Low | The sanitizer misses @mentions, autolinks, `#refs` and `\|`/newline table breakout, and the title is left unsanitized. |
| CAND-029 | — | SG3-LOG | #29 | issues_extract.py:115-121 | CWE-694 | Low | `vulnfix_key` joins fields with `\|` ambiguously, and all-empty fields produce a constant key, so distinct findings collide and get suppressed. |
| CAND-030 | — | SG3-LOG | #29 | issues_dedup.py:114, 362, 375; issues.py:927-942 | CWE-694 | Low | Duplicate LLM `id`s make a new finding inherit another finding's duplicate verdict. |
| CAND-031 | — | SG3-LOG | #29 | audit.py:138-155 | CWE-694 | Low | The audit identity collapses non-canonical IDs to `:unknown` and normalizes VULN-1, VULN-001 and VULN-0001 to one record. |
| CAND-032 | 034 | SG3-NAV, SG3-LOG | #31, #32, G10 | issues_fetch.py:92-111, 170-183; issues_dedup.py:40, 99-115, 315-334; issues.py:943-958 | CWE-345 / CWE-290 | Medium | Dedup trusts keys and bodies from any issue carrying the `vulnhunter` label, regardless of author, so future findings are suppressed. |
| CAND-033 | — | SG3-NAV | #31 | issues.py:678-767 | CWE-345 | Low | The clean-scan receipt is posted to, and audited against, any issue with the clean-scan label regardless of author. |
| CAND-035 | — | SG3-NAV | #33 | audit.py:792-794; repo_properties.py:209-219 | CWE-915 | Low | Custom-property values can overwrite core findings-record fields; there is no reserved-name guard. |

### SG-4: Verify mode

| ID | Absorbs | Source agents | Inputs | Sink file:line | Class / CWE | Sev | Description |
|---|---|---|---|---|---|---|---|
| CAND-036 | 037, 038, 094 | SG4-INJ, SG4-NAV, SG4-LOG, SD | #10, AB2, G9 | verify.py:174, 188-199, 306-314, 647, 904-908; _github_verify.py:115-121, 246, 385-396; _github.py:31 | CWE-522 / CWE-918 | Medium | Verify sends `scan_token` (Bearer header and git basic-auth) to whatever host the issue URL names, never checked against `config.github.host`. The `Link` next-page header gives an SSRF amplifier. |
| CAND-039 | 050 | SG4-NAV, SG4-INJ | #36, #37, #45 | verify_post.py:44-52, 80, 165-169; _github_verify.py:549-562 | CWE-290 / CWE-79-family | Low | The LLM `issue_comment` and the reconstructed body are posted verbatim under the bot identity, and the archival header attributes attacker text to `/vulnhunt`. This is the exfil channel for CAND-042, CAND-046 and CAND-049. |
| CAND-040 | 041 | SG4-NAV, SG4-LOG | #37 | _github_verify.py:410, 426, 503-504, 522-531; _body_reconstruct.py:74-92 | CWE-345 | Low | Edit-history tamper detection fails open under `first:100`, the byte budget, or null-diff skip. An editor-chosen snapshot is treated as the original. |
| CAND-042 | 045, 047 | SG4-INJ, SG4-NAV, SG4-LOG | #39, #41, #42, G1 | _url.py:51-79 (`_normalize_repo_path`/`_path_is_authorized`); verify_resolve.py:86-122 | CWE-441 / CWE-22 | High | A comment hint `alias-owner/../victim/private` passes the token path-prefix check. Git collapses the dot segments and clones a private repo with the operator token. (S4-INJ-02 also documents CAND-046.) |
| CAND-043 | — | SG4-INJ | #39, #41 | verify_extract.py:300-316; verify.py:951-956 | CWE-74 / CWE-1427 | Medium | An unresolved repo_hint is rendered verbatim in the trusted annotation block outside the UNTRUSTED fence. |
| CAND-044 | — | SG4-NAV | #39 | _github_verify.py:300-307; verify_extract.py:207-268 | CWE-290 / CWE-863 | Medium | Any commenter is treated as "the developer" narrative, and `author_association` is ignored. |
| CAND-046 | 048, 099 | SG4-NAV, SG4-LOG, SD, (SG4-INJ via 042) | #41, #42, G2 | clone.py:88-96, 118-121; verify_resolve.py:46, 56-58, 86-92 | CWE-441 | High | Ambient git credentials (credential.helper, GIT_ASKPASS, SSH agent) are inherited, which defeats the "no token for unauthorized paths" guard. `git@`/`ssh://` hints clone private repos. |
| CAND-049 | — | SG4-INJ | #43, #44, #39 | verify_runner.py:75-82, 266-279 | CWE-22 / CWE-59 / CWE-1427 | High | The verify agent's `Read` is unscoped and repo symlinks are not stripped, so host files leak into the posted comment. |
| CAND-051 | — | SG4-LOG | #45 | verify.py:1076-1078, 1107-1165, 683-727; verify_disposition.schema.json | CWE-770 | Low | Duplicate disposition entries pass the set-based count check, causing N comments, N reopens and contradictory audit records. |

### SG-5: Local harness and installers

| ID | Absorbs | Source agents | Inputs | Sink file:line | Class / CWE | Sev | Description |
|---|---|---|---|---|---|---|---|
| CAND-052 | 053, 057, 101 | SG5-NAV, SG5-LOG, SG5-INJ, SD | #47, #50, K25 | harness/local_harness/scan.py:197-224 | CWE-829 / CWE-94 / CWE-863 / CWE-250 | High+ | Harness `claude -p` runs in the untrusted clone with project settings and hooks loaded, unrestricted Bash, and acceptEdits. `--readonly` only changes prompt text. |
| CAND-054 | — | SG5-INJ | #48, K28 | harness/local_harness/clone.py:70, 75, 96, 104 | CWE-88 → CWE-78 | Medium | An unvalidated ground-truth `commit_hash`/repo_url reaches git argv without `--`: `--upload-pack=` gives command execution. |
| CAND-055 | — | SG5-LOG | #48 | clone.py:23-36; benchmark/run.py:77-86 | CWE-706 | Low | The benchmark target identity omits the owner and uses an 8-hex commit prefix, so targets collide. |
| CAND-056 | — | SG5-INJ | #50 | scan.py:238 `open(log_file,"w")` | CWE-59 | High | A repo-shipped `batch_scan.log` symlink lets the harness truncate and overwrite arbitrary host files. |
| CAND-058 | 060 | SG5-NAV, SG5-LOG | #50 | scan.py:213-214 (`--add-dir dirname(folder_path)`) | CWE-732 / CWE-668 | Medium | Each scan agent gets write access to every sibling target's clone and results. |
| CAND-059 | — | SG5-NAV | #50 | scan.py:215-216; config.py:34-35 | CWE-732 | Medium | The scan agent gets write access to the installed vulnhunt skill and phases, allowing persistent scanner poisoning. |
| CAND-061 | 063, 102 | SG5-INJ, SG5-LOG, SD | #51, K26 | benchmark/analyze_misses.py:262-280 | CWE-77 / CWE-250 | High | The diagnostic agent's `Bash(find:*)` permits `-exec`/`-delete`, and it runs with acceptEdits over attacker-influenced artifacts. |
| CAND-062 | 064 | SG5-NAV, SG5-LOG | #51, K27 | benchmark/run.py:284-299; judge.py:131-146 | CWE-639 / CWE-345 | Low | Judge output `finding_id` is not bound to the requested set, so forged judgments land for other targets and poison `--skip-stable`. |
| CAND-065 | — | SG5-LOG | #51 | judge.py:52-53, 92-97 | CWE-400 / CWE-755 | Low | An unbounded README passed as an argv element causes an unhandled E2BIG, which aborts the judge phase. |
| CAND-066 | — | SG5-INJ | #52, K30 | batch/utils.py:59-73 | CWE-59 / CWE-22 | High | `collect` copies symlinked `*_VULNHUNT_RESULTS_*` dirs, so arbitrary host directories go into the upload bundle. |
| CAND-067 | 068 | SG5-NAV, SG5-LOG | #52, #47 | scan.py:52-70, 262-263, 279; benchmark/run.py:162-169; batch/run.py:132-138; batch/utils.py:56-74 | CWE-345 / CWE-306 pattern | Medium | A repo-planted results dir is trusted as genuine scan output. Effects: the scan is skipped, the report is forged or judged, a timeout is masked, and another target's upload is replaced. |

### SG-6a: vulnhunter-fix intake, clone and worktree

| ID | Absorbs | Source agents | Inputs | Sink file:line | Class / CWE | Sev | Description |
|---|---|---|---|---|---|---|---|
| CAND-069 | 071, 103 | SG6a-NAV, SG6a-LOG, SD | #54, K31 | vulnhunter-fix/scripts/clone_repo.sh:44, 55, 99; prompts/deliver.md:24-27 | CWE-636 / CWE-754 → CWE-200 | High | Fork privacy fails open (`\|\| true`) while "private" is printed as hard-coded text. Unpatched vulnerability PRs and issues end up on a public fork. |
| CAND-070 | — | SG6a-NAV | #54, #55, K33 | clone_repo.sh:26-27, 44, 50, 55, 58, 83, 96, 108; check_repo_access.sh:11-15 | CWE-346 | Medium | Fork and access-check use VULNFIX_GH_HOST, but edit, collaborators and clone use a hard-coded github.com. A squatted github.com repo gets cloned and tested. |
| CAND-072 | 073, 104 | SG6a-NAV, SG6a-LOG, SD | #56, K31 | vulnhunter-fix/collaborators.json:4-5 → clone_repo.sh:61-91 | CWE-1188 / CWE-276 / CWE-732 | High | The shipped default grants `admin` on every fork to a hard-coded external account. |
| CAND-074 | — | SG6a-INJ | #58, K34 | setup_worktree.sh:71-72, 107, 109 | CWE-88 | Low | BASE_BRANCH from the origin/HEAD symref reaches git argv without `--`. Hardening only; exploitation is unproven. |
| CAND-075 | 077 | SG6a-NAV, SG6a-INJ | #60, #61, K36 | prompts/parse_issues.md:118-134, 349-366, 374-393, 407-412 | CWE-345 / CWE-918 → CWE-94 / CWE-1427 | High | The `Full report:` URL from any labeled issue picks the report source; it is not bound to the publish repo or the issue author. The result is an attacker-authored findings list driving fix workers that run exploit tests, push code and open PRs. Includes the `?@` host-parse differential. |
| CAND-076 | — | SG6a-NAV | #60 | parse_issues.md:130-134, 148; issue_intake.py:9-12, 93-123 | CWE-345 | Medium | `body_tampered` is hard-coded to False; there is no edit-history or authenticity check at intake. |
| CAND-078 | — | SG6a-INJ | #61, K36 | parse_issues.md:365-366, 397, 412, 540-562 | CWE-22 | Low | `..` in the report URL's nested path escapes the publish clone into an arbitrary local README path. |
| CAND-079 | — | SG6a-NAV | #61, #59, G3 | parse_issues.md:386-387; detect_mode.sh:72-74 | CWE-346 / CWE-183 | Medium | The `github.*` host glob accepts `github.attacker.tld`. Related: CAND-075. |

### SG-6b: vulnhunter-fix gates, graph and delivery

| ID | Absorbs | Source agents | Inputs | Sink file:line | Class / CWE | Sev | Description |
|---|---|---|---|---|---|---|---|
| CAND-080 | — | SG6b-INJ | #62, K38 | run-gates.py:85-88 → check-scope.py:84-90 | CWE-88 | Low | `files_modified` elements are parsed as argparse options (`--base-ref=`, `--repo-root=`), so Gate 3 diffs nothing. Related: CAND-081. |
| CAND-081 | — | SG6b-NAV | #62 | run-gates.py:85-91; check-scope.py:64-69 | CWE-807 | Medium | The Gate 3 scope allow-list is self-attested by the gated worker, and `fix_plan.files_to_change` is ignored. |
| CAND-082 | — | SG6b-LOG | #62 | vulnhunter_fix/delivery.py:329-342; prompts/deliver.md:53-66, 343-353 | CWE-345 / CWE-639 | Medium | The public, forgeable `vulnfix-key` selects which PR or issue gets the fix: an attacker's PR is adopted, rewritten or reopened by the bot. |
| CAND-083 | — | SG6b-LOG | #62 | validate-verification.py:67-72, 250-281 | CWE-697 | Low | Gate 6 fails open on malformed rows and on rows without a VULN id. |
| CAND-084 | — | SG6b-LOG | #62 | sweep-root-causes.py:290, 308-313; check-scope.py:64-70 | CWE-697 | Low | The sweep marks siblings "mitigated" based on the self-declared `files_modified`. |
| CAND-085 | — | SG6b-LOG | #62 | validate_pr_body.py:44-47, 62-64 | CWE-184 | Low | The close-reference validator misses most GitHub closing syntaxes. |
| CAND-086 | — | SG6b-LOG | #62 | crypto-trust-chain-checkers.py:305-333 | CWE-184 → CWE-295 | Low | The TLS-disable denylist is incomplete; any `https://` is marked approved. |
| CAND-087 | 089 | SG6b-INJ, SG6b-LOG | #63 | vulnhunter_fix/graph/build.py:85-96, 326-333; query.py:44, 158-159; schema.py:121-126; fallback.py:118-131 | CWE-73 / CWE-349 | Medium | A repo-committed `.vulnhunter-fix/cache/graph.json` is trusted on an attacker-computable hash. Its `root_dir` sends grep over the host tree, and a forged `ast`/`high` confidence spoofs Gate 6. |
| CAND-088 | — | SG6b-INJ | #63 | graph/config.py:117-133 (consumers fallback.py:55, sweep-root-causes.py:249) | CWE-59 | Low | The shared repo walker follows file symlinks and reads host files. |
| CAND-090 | — | SG6b-LOG | #63 | sweep-root-causes.py:252-256 | CWE-1333 | Low | Quadratic ReDoS in the sweep pattern over untrusted files; a 1 MB file stalls the pipeline for minutes. |
| CAND-091 | — | SG6b-LOG | #63 | graph/build.py:74-79; fallback.py:55, 100 | CWE-400 | Low | Unbounded full-file reads in the hash and fallback walkers. |
| CAND-092 | — | SG6b-LOG | #63, #62 | graph/query.py:158-159; sweep-root-causes.py:176 | CWE-697 | Low | The grep backend queries the line number for a `file:line` sink, always finds zero callers, and caller coverage becomes vacuous. |

### Absent-input checkpoint additions (step 6)

| ID | Source | Inputs | Sink file:line | Class / CWE | Sev | Description |
|---|---|---|---|---|---|---|
| CAND-107 | Aggregator (absent-input) | #20 (`[issues] dedup_label`, `clean_scan_label`), #31 | config.py:666-667, 732-737 (no non-empty validation) → issues_fetch.py:91-96 (`labels=label`) → issues.py:628, 916 | CWE-306 (fail-open on empty gating value) | Low | Both label values only scope trust (G10, and the receipt target). Setting either to `""` sends `labels=` to GitHub, which likely returns every open issue unfiltered. Any gh-user issue can then act as a dedup authority (CAND-032 without needing triage) or receive the clean-scan receipt (CAND-033). Omitting the key falls back to the default, which is fail-closed. Operator-config precondition; Phase 2b should confirm GitHub's handling of an empty `labels` value. |
| CAND-108 | Aggregator (absent-input); also UNRESOLVED-CROSS-CLASS #5 | #62 (`completeness_tier`, `status`) | vulnhunter-fix/scripts/run-gates.py:60-61 | CWE-306 | Low | When `completeness_tier` is absent, Gate 2 uses `"FULL"` (the weakest required-section set, so no `## Residual Risk`). When `status` is absent, it uses `"VERIFIED"`, which skips `## Breaking Change` enforcement. A `{branches:[...]}` aggregate result has neither key at the top level. The only backstop is the prompt-level `validate-result.py` step (verify.md:552), and run-gates does not enforce it. |

---

## Step 1: Cross-class resolution

### Resolved (the target-class agent evaluated the flagged sink)

| Flag | Origin | Target agent / disposition |
|---|---|---|
| #6 scan_id → OTEL attrs (build_settings.py:196) | SG1-INJ → LOG | SG1-LOG: SAFE / DESIGN-INTENT |
| G5 http token (_url.py:108) | SG1-INJ/NAV → LOG | SG1-LOG: CANDIDATE → CAND-004 |
| #19 creds in session env | SG1-INJ → NAV/LOG | SG1-LOG: CANDIDATE → CAND-006/007 |
| #24 results-dir → publish copytree | SG1 INJ/LOG → SG-2 NAV | SG2-NAV flagged INJ; SG2-INJ: CANDIDATE → CAND-021 |
| D2/#14 tool I/O logged | SG1-INJ/NAV → LOG | SG1-LOG: SAFE (redaction) |
| #25 branch → prompt | SG1-NAV → INJ | SG1-INJ: SAFE (Gate 3) |
| #23 hooks/MCP exec | SG1-NAV/LOG → INJ | SG1-INJ: CANDIDATE → CAND-012 |
| #22 prompt injection → tools | SG1-NAV/LOG → INJ | SG1-INJ: CANDIDATE → CAND-008 |
| #22 no redact on publish/issues | SG1-LOG → SG-2/3 | SD-02 plus SG2-INJ cross note → CAND-008 |
| #1 `..` publish rmtree | SG2-NAV/LOG → INJ | SG2-INJ: CANDIDATE → CAND-016 |
| #27 copytree symlinks | SG2-NAV/LOG → INJ | SG2-INJ: CANDIDATE → CAND-021 |
| #35 reports-repo symlinks (issues_remote_report.py:143) | SG2-NAV → INJ | SG2-INJ: CANDIDATE → CAND-023 |
| #1 → issues.py/issues_fetch API path `%2F`/`..` | SG2-INJ → SG-3 INJ | SG3-INJ evaluated the same sinks for #8: SAFE (op-cli, Gate 2a); host-drop part is in CAND-018 |
| #1 via verify download_named_report | SG2-INJ → SG-4 INJ | SG4-INJ: SAFE (Gate 2a, op-cli); bucket IDOR in CAND-024 |
| #28 extractor prompt injection | SG3-INJ/NAV/LOG | SG3-LOG: CANDIDATE → CAND-025 |
| #29 title unsanitized / D6 re-expansion | SG3-NAV/LOG → INJ | SG3-INJ: CANDIDATE → CAND-026/027 |
| #31 semantic-dedup injection | SG3-INJ/NAV/LOG | SG3-NAV: CANDIDATE → CAND-032 (semantic pass included) |
| #29 audit id collapse | SG3-NAV → LOG | SG3-LOG: CANDIDATE → CAND-031 |
| #16/#33 audit.py:792-794 | SG3-INJ → LOG | SG3-LOG: DESIGN-INTENT/SAFE; SG3-NAV CANDIDATE → CAND-035 |
| #15 audit paths | SG3-NAV → LOG | SG3-LOG: SAFE |
| #8 path segments | SG3-LOG → NAV | SG3-NAV: DESIGN-INTENT |
| #10 host SSRF / owner-repo `..` | SG4-NAV/LOG → INJ/NAV | SG4-INJ: CANDIDATE (host) → CAND-036; owner/repo SAFE (op-cli) |
| #37 archival repost | SG4-LOG → INJ | SG4-INJ: CANDIDATE → CAND-039 |
| #39/#41 prompt injection / ignored_hints | SG4-NAV/LOG → INJ | SG4-INJ: CANDIDATE → CAND-043/049 |
| #43/#44 verify_runner.py:278 setting_sources | SG4-INJ/NAV/LOG → SG-1/INJ | Sink-driven SD-01 evaluated verify_runner.py:275-279: CANDIDATE → CAND-012 |
| #45 verdict → audit RESOLVED | SG4-NAV → LOG | SG4-LOG evaluated verify.py:683-727 → CAND-051 |
| #10 clone reuse (clone.py:83-87) | SG4-INJ → NAV | Covered by CAND-002 (Gate 1 lists the verify `clone_at_commit` caller); SG4-LOG SAFE for the unique run_dir |
| #36-#39 `%r` logging | SG4-INJ → LOG | SG4-LOG: SAFE |
| #46 scp `--upload-pack=...@github.com` | SG5-LOG → INJ | SG5-INJ: SAFE (clone fails before transport) |
| #48 commit_hash argv / #50 settings+Bash / #51 find / #52 copytree | SG5-NAV/LOG → INJ | SG5-INJ: CANDIDATE → CAND-054/052/061/066 |
| #52 integrity / #51 judge verdicts | SG5-INJ → NAV/LOG | CAND-067 / CAND-062 |
| K29 batch/utils.py:72 rmtree | SG5-NAV → INJ | SG5-INJ: SAFE |
| #65 install.sh `python -c` | SG5-LOG → INJ | SG5-INJ: SAFE (Gate 3) |
| #54 `$FORK_TARGET` word-split, REPO_NAME `..`, JSON echo; #59 key=value | SG6a-NAV/LOG → INJ | SG6a-INJ: DESIGN-INTENT (op-cli) |
| #61 REPORT_PATH `..` | SG6a-NAV → INJ | SG6a-INJ: CANDIDATE → CAND-078 |
| G7/K43 marker regex | SG6a-NAV → INJ | SG6a-INJ: SAFE (no path sink) |
| #60 no author check | SG6a-INJ/LOG → NAV | SG6a-NAV: CANDIDATE → CAND-075/076 |
| GH_HOST confusion; G3 | SG6a-LOG → NAV | SG6a-NAV: CANDIDATE → CAND-070/079 |
| #61 Step-5a README injection | SG6a-NAV → LOG/INJ | SG6a-INJ C1 → CAND-075 |
| BASE_BRANCH argv | SG6a-NAV/LOG → INJ | SG6a-INJ: CANDIDATE → CAND-074 |
| validate-verification.py:71 row drop | SG6b-INJ → LOG | SG6b-LOG: CANDIDATE → CAND-083 |
| check-scope.py:25 tautology; gate-5 skip | SG6b-INJ → LOG | SG6b-LOG: SAFE / informational |
| graph cache AST spoof | SG6b-INJ/NAV → LOG | SG6b-LOG: CANDIDATE → CAND-087 |
| validate-verification.py:99-105 citation paths | SG6b-NAV/LOG → INJ | SG6b-INJ: SAFE (existence oracle, no new capability) |
| check-scope `--branch`/`--base-ref`; check-committed-test-naming `--base` | SG6b-NAV/LOG → INJ | SG6b-INJ: SAFE |
| run-gates `files_modified` argv | SG6b-LOG → INJ | SG6b-INJ: CANDIDATE → CAND-080 |
| config.py symlink follow | SG6b-LOG → NAV | SG6b-INJ CANDIDATE → CAND-088 (any-CANDIDATE rule) |
| 6B-01 ownership check | SG6b-LOG → NAV | Already CANDIDATE → CAND-082 |

### UNRESOLVED-CROSS-CLASS (6)

These need re-dispatch or a Phase 2b ruling. Each one was either never evaluated by the target-class agent for the suspected class, or the evaluating agent's premise contradicts the source, which I checked at aggregation time.

| # | Input # | Sink file:line | Suspected class | Partition | Why unresolved |
|---|---|---|---|---|---|
| U1 | #35, #38 (K13) | vulnhunter-agent/agent/verify_resolve.py:245-255 `shutil.copytree` of the downloaded report | CWE-59 symlink following (NAV/INJ) | SG-4 | Flagged by SG2-NAV and SG4-LOG. SG4-INJ judged this copytree only for name, glob and containment safety, and SG4-NAV did not evaluate it. Symlinks committed to the reports repo would be dereferenced into the verify run_dir, where the verify agent reads them. |
| U2 | #22 | vulnhunter-agent/agent/runner.py:375 `_run_git` and __main__.py:412 (git in the clone after the session) | CWE-94 via an agent-written `.git/config` (INJ) | SG-1 | Flagged by SG1-NAV. SG1-INJ judged runner.py:375 SAFE on the premise that ".git/config comes from git clone". That premise ignores the unscoped Write tool (CAND-008). Low confidence, because `rev-parse --abbrev-ref` and `remote get-url` may not trigger config-driven commands. |
| U3 | #51 (K27) | harness/local_harness/benchmark/judge.py:92-97 | CWE-1427 → Read-tool host disclosure (INJ) | SG-5 | SG5-INJ said "the judge passes no tools". The source shows `claude -p` invoked with no `--tools`/`--allowedTools`/`--disallowedTools`, so the CLI default tool set (read-only tools auto-allowed) and the default setting sources apply. SG5-NAV already flagged this. The INJ disposition rests on an incorrect premise. |
| U4 | #52 (K29) | harness/local_harness/benchmark/run.py:178-181 → scan.py:108 `shutil.rmtree(symlink)` | CWE-755 / CWE-400 DoS (LOG) | SG-5 | Flagged by SG5-INJ. SG5-LOG said SAFE because the error is caught at scan.py:350. That is wrong for this path: `clean_prior_results` at benchmark/run.py:178 runs outside any try block. A symlinked results dir with no README over 100 bytes raises an uncaught OSError that aborts the benchmark. |
| U5 | #62 | vulnhunter-fix/scripts/run-gates.py:60-61 (default `FULL`/`VERIFIED`) | Fail-open default (LOG) | SG-6b | Flagged by SG6b-INJ; the SG6b-LOG agent never evaluated it. The aggregator evaluated it in step 6 and recorded it as CAND-108, which Phase 2b should confirm. |
| U6 | #60, #61 | vulnhunter-fix/prompts/deliver.md:381 (`gh pr create --title "fix(security): <cluster name> …"`) and similar LLM-substituted double-quoted gh args | CWE-77 via LLM-templated shell (INJ) | SG-6a | SG6a-INJ flagged it but declined to disposition it ("depends on the model") and named no target class. No agent recorded SAFE or CANDIDATE. |

---

## Step 4: Completeness check. Resolved inventory (66/66 inputs dispositioned, 0 unresolved)

| # | Final | Reason / candidates |
|---|---|---|
| 1 | CANDIDATE | CAND-001, 002, 004, 016, 017, 018 |
| 2 | SAFE | Operator config path (DESIGN-INTENT) |
| 3 | SAFE | `_model_tag` reduction; argv list |
| 4 | SAFE | Operator base dir (DESIGN-INTENT) |
| 5 | CANDIDATE | Amplifier: CAND-001 (`rmtree` of parent), CAND-002 (race) |
| 6 | SAFE | Operator OTEL attrs only (LOG: DESIGN-INTENT) |
| 7 | SAFE | Booleans; read_only defaults True |
| 8 | SAFE | Operator-chosen issue target (DESIGN-INTENT) |
| 9 | CANDIDATE | Amplifier (LOG): widens CAND-006 and enables CAND-021/022 |
| 10 | CANDIDATE | CAND-036, CAND-024 |
| 11 | SAFE | Hex regex before argv |
| 12 | SAFE | Operator path; run_dir containment |
| 13 | SAFE | Operator suppress flags |
| 14 | SAFE | argparse choices; redaction on logs |
| 15 | SAFE | Operator audit paths/identity (DESIGN-INTENT); 0o600 |
| 16 | SAFE | DESIGN-INTENT (operator sets record keys) |
| 17 | SAFE | Operator env (DESIGN-INTENT) |
| 18 | CANDIDATE | CAND-005, 006, 007 |
| 19 | CANDIDATE | CAND-006, 007; exfil target of CAND-012 |
| 20 | CANDIDATE | CAND-005 (allowed_tools), feeds CAND-008 (permission_mode); CAND-107 (empty labels) |
| 21 | SAFE | Token value only; host-gated injection |
| 22 | CANDIDATE | CAND-008, 011, 006 |
| 23 | CANDIDATE | CAND-012 |
| 24 | CANDIDATE | CAND-020 (INJ and LOG said SAFE at Gate 3; NAV CANDIDATE) |
| 25 | SAFE | Prompt-only; Gate 3 no new capability |
| 26 | CANDIDATE | CAND-001, 002 |
| 27 | CANDIDATE | CAND-021, 022 |
| 28 | CANDIDATE | CAND-025 |
| 29 | CANDIDATE | CAND-025, 026, 027, 029, 030, 031 |
| 30 | SAFE | Regex-parsed names; JSON-escaped in audit only |
| 31 | CANDIDATE | CAND-032, 033, 107 |
| 32 | CANDIDATE | CAND-032 |
| 33 | CANDIDATE | CAND-035 |
| 34 | SAFE | GitHub-originated; int parse fails closed |
| 35 | CANDIDATE | CAND-018, 022, 023, 024 (U1 open) |
| 36 | CANDIDATE | CAND-039 |
| 37 | CANDIDATE | CAND-040, 039 |
| 38 | DESIGN-INTENT | Documented accepted risk VULN-005/006 (verify_resolve.py:208-227); regex validation (G6) SAFE |
| 39 | CANDIDATE | CAND-042, 043, 044 |
| 40 | SAFE | Timestamps used for filtering only |
| 41 | CANDIDATE | CAND-042, 043, 046 |
| 42 | CANDIDATE | CAND-042, 046, 004 |
| 43 | CANDIDATE | CAND-049 (also CAND-012 via verify_runner.py:278) |
| 44 | CANDIDATE | CAND-049 (also CAND-012) |
| 45 | CANDIDATE | CAND-039, 051 |
| 46 | SAFE | owner/repo regex; `--upload-pack` variant not exploitable (SG5-INJ) |
| 47 | CANDIDATE | CAND-052 (`--readonly`), CAND-067 (`--resume`) |
| 48 | CANDIDATE | CAND-054, 055 |
| 49 | SAFE | Operator filters |
| 50 | CANDIDATE | CAND-052, 056, 058, 059 |
| 51 | CANDIDATE | CAND-061, 062, 065 (U3 open) |
| 52 | CANDIDATE | CAND-066, 067 (U4 open) |
| 53 | SAFE | Local log, JSON parse for display only |
| 54 | CANDIDATE | CAND-069, 070 |
| 55 | CANDIDATE | CAND-070 |
| 56 | CANDIDATE | CAND-072 |
| 57 | SAFE | KEY hex-anchored; SLUG sanitized |
| 58 | CANDIDATE | CAND-074 (Low) |
| 59 | CANDIDATE | CAND-079 (origin-host classification part); key=value is DESIGN-INTENT |
| 60 | CANDIDATE | CAND-075, 076 (U6 open) |
| 61 | CANDIDATE | CAND-075, 078, 079 |
| 62 | CANDIDATE | CAND-080-086, 108 |
| 63 | CANDIDATE | CAND-087, 088, 090, 091, 092 |
| 64 | SAFE | Leading-`-` rejects, `--`, rev-parse verify |
| 65 | SAFE | HOME guard; invoker already has execution (Gate 3) |
| 66 | SAFE | No input (stub) |

Tally: 41 CANDIDATE, 24 SAFE, 1 DESIGN-INTENT = 66. No input is left without a disposition.

### Non-numbered items

| Item | Final | Notes |
|---|---|---|
| D1 skill discovery | CANDIDATE | CAND-012 |
| D2 stream event log | SAFE | Pattern redaction (SG1-LOG) |
| D3 tenacity retry | SAFE | Bounded |
| D4 model fallback | SAFE | Re-validation per tier |
| D5 gate routing | SAFE | REQUIRED_GATES fail closed; the gate-5 no-op is not a security gate |
| D6 placeholder map | CANDIDATE | CAND-026 |
| AB1 | CANDIDATE | CAND-012 |
| AB2 | CANDIDATE | CAND-036 |
| G1 token path scoping | CANDIDATE | CAND-042 (dot-segment bypass of `_path_is_authorized`) |
| G2 hint host allowlist | CANDIDATE | CAND-046 (ambient creds); the exact-host check itself is OK |
| G3 `github.*` glob | CANDIDATE | CAND-079 |
| G4 PAT preflight marker | SAFE | No agent traced it (unassigned in Phase 1). The aggregator read __main__.py:560-606: the host is `config.github.host`, and the check is a smoke test that gates nothing downstream |
| G5 http token | CANDIDATE | CAND-004 |
| G6 agent results-dir marker | SAFE | Anchored regex plus forbidden tokens |
| G7 fix results-dir marker | SAFE | Permits `../`, but no path sink exists (SG6a-INJ, SG6a-LOG) |
| G8 api_base | SAFE | Config host |
| G9 verify host | CANDIDATE | CAND-036 |
| G10 dedup key pass | CANDIDATE | CAND-032 |
| G11 Bash policy | CANDIDATE | CAND-005 |
| K1-K43 | Mapped | K1 → 008/012; K2 → 049/012; K3 SAFE; K4 → 106/006; K5 → 001/002; K6 → 002; K7 SAFE; K8 → U2; K9 → 007/016; K10 → 021/016; K11 → 016; K12 SAFE; K13 → U1; K14 → 026/027; K15 → 033/025; K16 SAFE; K17 → 036; K18 → 039; K19 → 042/046; K20 SAFE; K21 SAFE; K22 SAFE (not traced beyond SD audit); K23 SAFE; K24 → 022; K25 → 052; K26 → 061; K27 → 062/065/U3; K28 → 054; K29 SAFE/U4; K30 → 066; K31 → 069/072/070; K32 DESIGN-INTENT; K33 → 070; K34 → 074; K35 DESIGN-INTENT; K36 → 075/078; K37 SAFE; K38 → 080; K39 SAFE; K40 SAFE; K41 SAFE; K42 SAFE; K43 SAFE |

---

## Step 6: Absent-input verification checkpoint

Question for each item: "If omitted, does the check fail closed or fail open?" Where I cite code by file:line, I read it during aggregation or it was confirmed by a trace agent.

| # | Gating value | Guarded block | If omitted / empty | Verdict |
|---|---|---|---|---|
| 1 | `github.scan_token` (clone) | Token injection (_url.py:104) | URL returned unchanged; unauthenticated clone | CLOSED |
| 2 | `--enable-bash` | Bash strip (runner.py:644) | Bash removed | CLOSED |
| 3 | `--read-only` | Bash/read-only pairing (__main__.py:844-856, 1251-1265) | Defaults True | CLOSED |
| 4 | Prior `*_VULNHUNT_RESULTS_*` | `_check_no_prior_results` (runner.py:411-431) | Absent → proceeds; present → aborts | CLOSED |
| 5 | `github.broker_token_dir` | Standalone token preflight (__main__.py:806-811) | Absent → preflight runs; present → skipped by design | CLOSED (design) |
| 6 | `[sandbox]` keys | Bash sandbox | Defaults enabled / fail-if-unavailable (config.py:504-522) | CLOSED |
| 7 | `tls.ssl_cert_path` | httpx verify | `verify=True` | CLOSED |
| 8 | `scan.permission_mode`, `scan.allowed_tools` | Tool approval | Permissive defaults (acceptEdits, unscoped Read/Write) | OPEN (existing CAND-008) |
| 9 | Token scrub success | Secret removal from `.git/config` (clone.py:141-163) | Warn only; continues | OPEN (existing CAND-105) |
| 10 | `publish.reports_token`, `publish.destination_repo`, `results_dir_name` | Publish/download (publish.py:72-75, 207-211; issues_remote_report.py:95-104, 191-207) | Raise | CLOSED |
| 11 | `source_commit_hash` | Publish path segment | `"unknown"`; no gate | N/A |
| 12 | Finding `id` | Issue posting | Finding dropped; if all are dropped, a clean receipt is posted | OPEN (existing CAND-025) |
| 13 | Extracted findings / on-disk count cross-check | Clean-scan receipt (issues.py:889-907) | No cross-check | OPEN (existing CAND-025) |
| 14 | Finding `vulnfix_key` | Key pass (issues_dedup.py:113) | Key pass skipped; the issue is still posted | CLOSED |
| 15 | Issue author (`user.login` discarded) | Dedup / receipt trust (issues_fetch.py:170-183) | Any labeled issue trusted | OPEN (existing CAND-032/033) |
| 16 | **`issues.dedup_label` / `issues.clean_scan_label` set to `""`** | Label-scoped trust pool (issues_fetch.py:91-96; issues.py:628, 916; config.py:666-667, 732-737 have no non-empty check) | Omitted → default label (closed). Empty → `labels=` → likely unfiltered open-issue pool | **OPEN → NEW CAND-107** |
| 17 | `html_url` parse | Issue number | Raises IssuePostError | CLOSED |
| 18 | Verify `scan_token` | Verify run (verify.py:174-180) | Exit 3 | CLOSED |
| 19 | Issue host vs `config.github.host` | Token destination | No comparison exists | OPEN (existing CAND-036) |
| 20 | `verify.token_path_prefixes` / `repo_aliases` | Token for hint clones (_url.py:116-119) | Empty → no token attached | CLOSED for the token; OPEN via ambient creds (existing CAND-046) |
| 21 | `verify.allowed_clone_hosts` | Hint host allowlist | Only the issue host allowed (the issue host is itself unchecked, CAND-036) | CLOSED (design) |
| 22 | Issue markers (vulnfix-key / finding-id / results-dir) | Report selection (verify_extract.py:115-128) | MarkerExtractionError | CLOSED |
| 23 | GraphQL `userContentEdits` errors / malformed | Tamper detection (_github_verify.py:481-491) | Raises GitHubVerifyError | CLOSED |
| 24 | `userContentEdits` nodes with null `diff` / >100 edits / budget | Tamper detection (_github_verify.py:499-531; verify.py:524) | `body_tampered=False` or a truncated history, so the edited body is trusted | OPEN (existing CAND-040) |
| 25 | Comment `author_association` | Narrative / preflight trust | All commenters trusted | OPEN (existing CAND-044) |
| 26 | Issue `state` | Verify only closed issues | Non-"closed" → skipped | CLOSED |
| 27 | Disposition uniqueness | One verdict per issue (verify.py:1076-1078) | Set check collapses duplicates | OPEN (existing CAND-051) |
| 28 | `--force-rescan` (benchmark) / `--resume` (batch) | Scan-skip on existing results | Shipped results trusted | OPEN (existing CAND-067) |
| 29 | `--readonly` | Harness execution restriction | Prompt text only | OPEN (existing CAND-052) |
| 30 | `HOME` / `USERPROFILE` | Installer rm/cp targets | Guarded exit | CLOSED |
| 31 | `Full report:` line | Report source (parse_issues.md:356-360) | Fails | CLOSED |
| 32 | Intake markers | Intake (issue_intake.py:74-77) | Issue skipped for intake, but its body is still scanned for `Full report:` | OPEN (existing CAND-075) |
| 33 | Edit / tamper signal at intake | `body_tampered` | Hard-coded False | OPEN (existing CAND-076) |
| 34 | `gh repo edit --visibility private` result | Fork privacy (clone_repo.sh:55) | `\|\| true` | OPEN (existing CAND-069) |
| 35 | `collaborators.json` absent | Collaborator grant | Step skipped | CLOSED (benign); the shipped default is CAND-072 |
| 36 | `publish_repo_aliases` | Report-repo binding | Empty and never checked | OPEN (existing CAND-075) |
| 37 | setup_worktree KEY | Worktree creation | Exit 1 | CLOSED |
| 38 | BASE_BRANCH | Worktree base | origin/HEAD fallback | N/A (existing CAND-074) |
| 39 | detect_mode inputs | Mode dispatch | `mode=none` | CLOSED |
| 40 | run-gates `--result` | All gates (run-gates.py:266-271) | rc 2 | CLOSED |
| 41 | **result `completeness_tier` / `status`** | Gate 2 required sections (run-gates.py:60-61) | Defaults `FULL` / `VERIFIED` (weakest set; Breaking-Change enforcement skipped) | **OPEN → NEW CAND-108** |
| 42 | result `files_modified` | Gate 3 | Empty → fails | CLOSED (the self-attested allow-list is CAND-081) |
| 43 | `--sidecars-dir` | Gate 6 column 7 | Any `yes` fails | CLOSED |
| 44 | `--sidecar` / `anti_merge` | Gate 5 | No-op | OPEN, but not a security gate (grouping efficiency); informational |
| 45 | `--default-branch` | Gate 7 naming / Gate 3 base | HEAD-only fallback; Gate 3 uses `main` | Not a security gate; informational |
| 46 | `--issue-body` | Gates 1, 2 and 4 on the issue body | Only the PR body is checked | Design (issue body optional) |
| 47 | Graph cache presence | Graph trust | Absent → rebuild; repo-shipped → trusted | OPEN (existing CAND-087) |
| 48 | Crypto transport markers | FULL-tier transport check | Any https → approved | OPEN (existing CAND-086) |

New CWE-306 candidates from this checkpoint: **CAND-107, CAND-108** (appended above). Every other fail-open case is already covered by an existing candidate.
