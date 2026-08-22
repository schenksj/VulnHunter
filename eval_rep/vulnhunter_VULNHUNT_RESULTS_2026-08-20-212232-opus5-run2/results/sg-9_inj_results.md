# SG-9 — INJ trace results (fix findings / issue parsing)

Scope: `vulnhunter-fix/scripts/{parse_results.py,issue_intake.py,cluster_score.py,validate_findings_draft.py,validate_pr_body.py,parse-tier-judgment.py,validate-verification.py,_skill_bootstrap.py}` plus second-order consumers reached from those inputs (`prompts/parse_issues.md`, `vulnhunter_fix/delivery.py`).

## Disposition table

| Input | Disposition | Notes |
|---|---|---|
| F-19 (results dir argv → `README.md` read) | SAFE | `parse_results.py:328-333`; `results_path` is operator CLI arg (trust key: CLI flags = operator, explicitly out of threat model). No traversal from attacker-controlled data. |
| F-20 (summary-table `id,title,cwe,severity,exploit_test,status`) | SAFE | `parse_results.py:56-71`; regex-captured, emitted into JSON only. `cwe` reaches `delivery.py:345 compute_masked_branch_name` but is reduced to a fixed descriptor via `cwe_to_descriptor` map (`delivery.py:317-326`) — no attacker text survives into the git branch name / argv. |
| F-21 (`location`) | SAFE (INJ) | `parse_results.py:99-102` → JSON → `compute_vulnfix_key` (hashed, `:33-42`) and PR/issue body text. No INJ sink in this partition. Body-bound rendering is F-52..F-58 (other partition). |
| F-22 (`root_cause`) | SAFE (INJ) | Same as F-21 — hashed into the idempotency key, otherwise markdown text. |
| F-23 (`entry_point`) | SAFE (INJ) | `parse_results.py:107-109`; text passthrough only. |
| F-24 (`data_flow`) | SAFE (INJ) | `parse_results.py:111-113`; text passthrough only. |
| F-25 (`proposed_fix.strategy/files_to_change/why`) | SAFE (INJ) | `parse_results.py:115-127`; free strings, never used as a path or argv. `files_to_change` is advisory prose consumed by the model, not opened by this code. |
| F-26/F-27 (code-smell fields, both formats) | SAFE | `parse_results.py:221-238` / `:242-288`; regex/table extraction into JSON, no sink. |
| F-28/F-29 (`files.poc` / `files.exploit_test` filenames) | SAFE | `parse_results.py:136-172`; filenames come from `iterdir()` of `<results>/poc` and `<results>/exploit_tests`, are only stringified into JSON. Names are attacker-shaped (repo-controlled results dir) but `iterdir` cannot escape the directory and no `open()`/argv use occurs here. |
| F-30 (`vulnfix_key` marker) | SAFE | `issue_intake.py:34-36`; regex `[0-9a-f]{16}` — type-constrained. |
| F-31 (`finding_id` marker) | SAFE | `issue_intake.py:37-39`; regex `VULN-\d{3}` — type-constrained. |
| F-32 (`results_dir` marker, `[^\s<>]+`) | SAFE (INJ, this flow) | `issue_intake.py:40-42` → `ExtractedMarkers.results_dir` → `enforce_homogeneity` (`:143-165`, set equality only) → `prompts/parse_issues.md:113-159` prints it → `intake.json`. Only consumer that touches the value again is `parse_issues.md:431` `python3 - "$RESULTS_DIR_NAME" ...`, where it is passed as **argv to a quoted heredoc script** and used solely as a JSON dict key in `publish_repo_aliases.json` (`:433-441`). It is never joined into a filesystem path or a URL in this flow — the report path is derived from the `Full report:` URL instead (see VULN-A/VULN-B). Path unvalidated is real but currently sink-free. |
| F-33 (gh GraphQL `edits[].editedAt`/`diff`) | SAFE | `issue_intake.py:93-140`; sorted/returned as a string; only re-parsed by `extract_markers`. |
| F-34 (`IssueRecord.*`) | SAFE | `issue_intake.py:118-140`; `owner`/`repo` lowercased for set comparison, no sink in this module. |
| F-61 (CLI + PR-body citations `(file:line)`) | **CANDIDATE** | `validate-verification.py:98-107` — see VULN-C. |
| F-62 (column-7 callers) | SAFE | `validate-verification.py:128-136`; parsed into strings, compared to sidecar/result lists. No sink. |
| F-63 (sidecar `callers_of_sink`, `confidence`) | SAFE | `validate-verification.py:110-126,145-231`; `confidence` allowlisted to `{"high","low"}` (`:161-170`); sidecar path is `sidecars_dir / f"{vuln_id}.json"` with `vuln_id` pinned by `VULN-(\d+)` (`:248-252`) — no traversal. |
| F-64 (CLI body path + `--expected-issues`) | SAFE | `validate_pr_body.py:98-104`; `body_path` is operator argv; `--expected-issues` parsed by `_parse_issue_list` (`:86-95`) which rejects non-digits. |
| F-65 (`Closes/Fixes/Resolves #N`) | SAFE | `validate_pr_body.py:45-53`; regex captures `\d+`, `int()`-cast — type-constrained. |
| F-66 (clusters JSON) | SAFE | `cluster_score.py:104-146`; names/severities used for weight lookup, sort, and error text only. Unknown severity falls back to weight 1 (`:69-76`). No sink. |
| F-67 (findings draft JSON) | SAFE | `validate_findings_draft.py:136-139`; pure shape validation. NOTE: it is a **format validator, not a sanitizer** — `location`, `root_cause`, `title`, `data_flow`, `proposed_fix.*` pass through as arbitrary strings, so downstream consumers must not treat "validated" as "safe". |
| F-68 (`--in`/`--sidecar-out` + raw LLM text) | SAFE | `parse-tier-judgment.py:88-105,115-127`; both paths are operator CLI args; raw text is only `json.loads`-ed and schema-validated (`jsonschema` Draft202012, `:47-56`). Sidecar write target is operator-chosen. |
| `_skill_bootstrap.py` re-exec | SAFE | `_skill_bootstrap.py:60-77`; `os.execv`/`subprocess.run` use a list argv with a fixed interpreter path derived from `__file__`, plus the process's own `sys.argv`. No shell, no attacker-controlled program name. |

## Absent-input analysis
- `extract_markers` (`issue_intake.py:56-83`) **fails closed**: any missing marker raises `MarkerExtractionError`. No fail-open branch.
- `validate-verification.py` column-7 check **fails closed** when `--sidecars-dir` is omitted (`:264-273` + `:155-159`) — the previously-noted fail-open was fixed.
- `parse_issues.md` Step 4 exits 1 when `REPORT_URL` is empty (`:355-359`) — fails closed.
- `_check_column7` returns early when the cell is not `yes` (`:151-152`) — that is the documented contract, not a bypass.

---

## Candidates

### [VULN-A] Publish-repo host allowlist matches any `github.*` host — attacker-chosen clone target
- **Input**: F-30..F-34 group — `Full report: <URL>` line in a GitHub issue body (unauth: any user who can open/label an issue on the target repo)
- **Class**: CWE-918 (SSRF / attacker-controlled outbound fetch) + CWE-20
- **Severity**: High
- **Location**: `vulnhunter-fix/prompts/parse_issues.md:385-393` (host `case`), clone at `:405-408`
- **Gate 0**: Not intended behavior — the code has an explicit, commented security control ("Allowlist the publish host to github.com and GitHub Enterprise installations") that it implements incorrectly. A control that fails to enforce its stated invariant is a vulnerability, not a feature.
- **Gate 1**: Reachable — Step 4 of the default in-place flow (`SKILL.md:36` routes every in-place run through `prompts/parse_issues.md`).
- **Gate 2a**: Attacker-controlled — `REPORT_URL` is jq-extracted from `raw_issues.json` issue bodies (`:337-344`); per the threat model G2/G8 has caller identity binding `NONE` (`issue_intake.py:56-83` never checks who authored the body).
- **Gate 2b**: The only defense is the `case "$PUBLISH_HOST" in github.com|*.github.com|github.*)` glob. `github.*` matches `github.evil.com`, `github.attacker.io`, `github.com.evil.net` — the anchor is a prefix, not a domain boundary. Defense read in source; it does not restrict to GitHub.
- **Gate 3**: New capability — the attacker causes the operator's machine to `git clone` a repository **they** control (`:405-408`) into the project, and that clone's `README.md` becomes the authoritative findings source (Step 5, `:474-480`), driving which code the tool then edits and what goes into PRs. The baseline for G2/G8 explicitly excludes "choosing which report directory is staged." Also an outbound request to an attacker host from inside the operator's sandbox.
- **Entry Point**: `/vulnhunter-fix` in-place mode, Step 4 (Stage the full report)
- **Data Flow**: issue body (`gh` → `.vulnhunter-fix/raw_issues.json`) → `REPORT_URL` (`parse_issues.md:337-344`) → `PUBLISH_REPO` (`:365`) → `PUBLISH_HOST` (`:374-384`) → allowlist `case` (`:385-393`, bypassed) → `git clone "$PUBLISH_REPO"` (`:405-408`)
- **Root Cause**: Prefix glob `github.*` is used where a domain-boundary match (`github.com` or `github.<corp-domain>` with a validated suffix) was intended.
- **Exploitability**: Single crafted issue body containing `Full report: https://github.evil.com/x/y/blob/main/a/README.md`. Requires only issue-open (and, per the prompt, `vulnhunter` label) permission on the target repo.

### [VULN-B] Report path traversal from the `Full report:` URL escapes the publish clone
- **Input**: F-30..F-34 group — `Full report: <URL>` line in a GitHub issue body (unauth)
- **Class**: CWE-22 (Path Traversal)
- **Severity**: Medium
- **Location**: `vulnhunter-fix/prompts/parse_issues.md:366-368` (`NESTED_PATH`), `:396` (`REPORT_PATH_IN_REPO`), `:411` (`REPORT_PATH="$PUBLISH_CLONE/$REPORT_PATH_IN_REPO"`)
- **Gate 0**: Not intended — the comment at `:409-410` asserts the path lives "INSIDE the publish repo"; traversal breaks that stated invariant.
- **Gate 1**: Reachable — same Step 4 path as VULN-A; `REPORT_PATH` is written to `.vulnhunter-fix/.report_path` (`:421`) and read back and opened in Step 5 (`:470-480`).
- **Gate 2a**: Attacker-controlled — same origin as VULN-A.
- **Gate 2b**: None. `${REPORT_URL#*/blob/}` + one `#*/` strip does no normalization; there is no `..` rejection, no absolute-path rejection, and no `realpath`-under-base check anywhere between `:366` and `:411`. The host allowlist (`:385-393`) guards the *clone target*, not the *path*.
- **Gate 3**: New capability — the attacker steers the agent to read a `README.md` **outside** the cloned publish repo (e.g. `.../blob/main/../../../../../../Users/<op>/private-repo/README.md`), whose contents are then treated as the authoritative confirmed-findings report and expanded into the agent's context, plan, and PR bodies. G2/G8's baseline does not include reading files on the operator's host. Constraint: the traversal target must be a file named `README.md` (`:415`), which bounds but does not remove the capability.
- **Entry Point**: `/vulnhunter-fix` in-place mode, Step 4/5
- **Data Flow**: issue body → `REPORT_URL` (`:337-344`) → `NESTED_PATH` (`:366-368`) → `REPORT_PATH_IN_REPO` (`:396`) → `REPORT_PATH` (`:411`) → existence check (`:415`) → `.report_path` (`:421`) → subagent reads `<REPORT_PATH>/README.md` (`:478`)
- **Root Cause**: A URL-derived path segment is concatenated onto a base directory with no traversal normalization or containment check.
- **Exploitability**: Single crafted issue body; no interaction beyond the operator running the skill. Requires knowing/guessing an on-host path containing a `README.md`.

### [VULN-C] PR-body citation path is joined to the worktree without containment (`validate-verification.py`)
- **Input**: F-61 — `(file:line)` citations parsed from the PR body / verification table
- **Class**: CWE-22 (Path Traversal), with a denial-of-service variant
- **Severity**: Low
- **Location**: `vulnhunter-fix/scripts/validate-verification.py:98-107` (`_check_citation_exists`), reached from `:260-268`
- **Gate 0**: Not intended — this function exists specifically to prove a citation resolves *at the worktree*; resolving outside it defeats the check's purpose.
- **Gate 1**: Reachable — documented delivery-time gate (`references/remediation-rigor.md:131`, `references/verification-table-rules.md:19`); `main` at `:290-297` is the production entry point.
- **Gate 2a**: Attacker-controlled (second-order) — the PR body is model-generated text whose content derives from the scanned repo and issue bodies (partition trust: `model` = untrusted second-order). `CITATION_RE = re.compile(r"\(([^:()]+):(\d+)\)")` at `:50` excludes only `:`, `(`, `)` — `/`, `..`, and a leading `/` all pass.
- **Gate 2b**: None. `p = worktree / file` (`:99`) — `pathlib` semantics mean an absolute `file` **discards** `worktree` entirely; `../` segments are never normalized or checked against the base.
- **Gate 3**: New capability — (a) an existence + line-count oracle for arbitrary absolute paths on the operator's host, exposed through the pass/fail of the delivery gate and its stderr message (`:265-267`); (b) a hang: `sum(1 for _ in fh)` at `:104` over a citation such as `(/dev/zero:1)` never terminates, and there is no timeout — the delivery gate blocks indefinitely. Neither is available to the same actor by another path in this script.
- **Entry Point**: `validate-verification.py <pr_body.md> --worktree <path>` (delivery gate)
- **Data Flow**: PR body text → `_parse_table` (`:57-73`) → row cell → `_extract_citations` (`:96-97`, regex `:50`) → `_check_citation_exists(worktree, file, line)` (`:98`) → `worktree / file` (`:99`) → `p.open()` + full read (`:103-104`)
- **Root Cause**: A regex-captured, unsanitized path fragment is joined to a base directory and opened without rejecting absolute paths, `..` segments, or non-regular files.
- **Exploitability**: Requires influencing the PR body the tool assembles (achievable via scanned-repo content steering the model). Impact is bounded to disclosure-by-oracle and a gate hang, hence Low.

## Cross-class / notes
- CROSS-CLASS (F-32, `prompts/parse_issues.md:337-344`, suspected NAV/LOG): the `Full report:` URL and the three markers are consumed with **no verification of who authored the issue** (`issue_intake.py:56-83` shape-checks only). The resulting missing-authorization gap on issue provenance (CWE-306/862) belongs to NAV, not INJ.
- CROSS-CLASS (F-20 `severity`, `cluster_score.py:69-76`, suspected LOG): unrecognized severity labels silently degrade to weight 1 rather than erroring, which lets crafted report text demote a cluster's ranking. Prioritization/trust-decision issue, not injection.
- No SQL, OS-command, LDAP, XPath/API-query-language, XXE, template-eval, XSS, open-redirect, or file-upload sinks exist anywhere in this partition's scripts. `_skill_bootstrap.py` is the only process-spawn site and it is argv-list based with a fixed interpreter.
