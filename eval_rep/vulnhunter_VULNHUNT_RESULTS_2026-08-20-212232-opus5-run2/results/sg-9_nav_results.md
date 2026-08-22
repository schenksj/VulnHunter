# Partition SG-9 — NAV class-group trace results

Scope: CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing,
confused deputy, security-signal spoofing, mass assignment, parameter pollution.
Target: `vulnhunter-fix/scripts/` (+ the prompts that invoke them, which are the
executable pipeline for these scripts).
Mode: read-only static analysis.

Note on the threat model: per Phase 1 all auth fields for G2/G8 are `NONE`, and the
attacker profile is explicitly *"any GitHub user who can open or comment on an issue
in the target repo"* plus *"anyone who authors the repository/report being scanned."*
There are no HTTP endpoints here; the trust boundary is **issue/report text →
machine markers → pipeline trust decisions → `gh` state changes on the operator's
repo under the operator's token**. Every finding below sits on that boundary.

---

## Input dispositions

| Input | Disposition | Note |
|---|---|---|
| F-19 (CLI results dir → `parse_results.py:369-373`) | CROSS-CLASS | `parse_results.py:323-324,134,141,154-155` joins the operator-supplied dir; operator-controlled per Phase 1 (`F-35..F-51` class) → not attacker-controlled. Path handling itself: suspected INJ. |
| F-20 (results `README.md` content → `parse_results.py:329`) | CANDIDATE | VULN-002 (report text is the sole authority for the `vulnfix_key` trust decision). |
| F-21 (`id`/`title`/`cwe`/`severity`/`exploit_test`/`status` summary-table cells, `:66-71`) | CANDIDATE | VULN-003 (`title` and siblings are rendered verbatim into the PR body whose `Closes #N` set is not enforced). `status`-based `Confirmed` filter (`:329-330`) is the report author's own claim — no independent verification, but the report author is the subject → not a separate finding. |
| F-22 (`location`, `:99-104`) | CANDIDATE | VULN-002 (first component of the idempotency/dedupe key). |
| F-23 (`root_cause`, `:106-108`) | CANDIDATE | VULN-002 (third component of the key). |
| F-24 (`entry_point`, `:110-112`) | CANDIDATE | VULN-003 (free text → PR body). |
| F-25 (`data_flow`, `:114-116`) | CANDIDATE | VULN-003 (free text → PR body). |
| F-26 (`proposed_fix.*`, `:118-131`) | SAFE (NAV) | Consumed as guidance text by `plan.md`/`implement.md`; no authz/identity/trust decision keys off it. Content-steering of the fixing model is a prompt-injection concern → CROSS-CLASS (suspected INJ/LOG). |
| F-27 (code-smell fields both formats, `:221-238,282-288`) | SAFE (NAV) | `parse_code_smells` output is counted and displayed only (`:357-366`); it gates no authorization, dedupe, or `gh` mutation. |
| F-28 (`files.poc` filename, `:136-172`) | CROSS-CLASS | `find_related_files`/`discover_all_vuln_files` iterate `results_dir/poc` and emit `str(f)` for any name containing `VULN-N`; the path is later read (and exploit tests are executed) by downstream phases. Attacker-planted symlink/filename in the report dir → suspected INJ (arbitrary file read / test execution), `parse_results.py:134-148,151-172`. |
| F-29 (`files.exploit_test` filename, `:141-148`) | CROSS-CLASS | Same as F-28. |
| F-30 (`vulnfix_key` marker, `issue_intake.py:34-42,64-66,80-82`) | CANDIDATE | VULN-001 + VULN-002. |
| F-31 (`finding_id` marker `VULN-\d{3}`) | CANDIDATE | VULN-001. Shape gate only; `issue_intake.py:56-83` never checks who wrote it. |
| F-32 (`results_dir` marker, `[^\s<>]+`) | CANDIDATE | VULN-001. Not a first-party path sink (only `enforce_homogeneity` key + `publish_repo_aliases.json` JSON key, `parse_issues.md` Step 4), so no traversal in this partition — but it *is* the run's only cross-issue integrity binding and it is attacker-settable. |
| F-33 (gh GraphQL `edits[].editedAt`/`diff` → `reconstruct_original`, `:93-118`) | SAFE (dead code) | Gate 1: 0 production call sites. `parse_issues.md` line ~250 states edit-history reconstruction was dropped from v1; only `tests/test_issue_intake.py` calls it. Not a vulnerability today. Re-evaluate if re-enabled — it returns the *oldest* attacker-authored snapshot with no author check. |
| F-34 (`IssueRecord.*` → `enforce_homogeneity`, `:123-140`) | CANDIDATE | VULN-001. `owner`/`repo` are parsed from `issue["url"]` in the prompt (`parse_issues.md` Step 2) — i.e. from the same unverified issue object. |
| F-61 (PR-body `(file:line)` citations → `validate-verification.py:98-104`) | CROSS-CLASS | `_check_citation_exists` does `worktree / file` with no containment check; `../../..` citations probe file existence and line counts outside the worktree. Read-only existence oracle → suspected INJ (path traversal), low. |
| F-62 (column-7 caller cells, `:129-136,180-231`) | CANDIDATE | VULN-005 (coverage check skipped when the row's VULN id doesn't parse). |
| F-63 (sidecar `callers_of_sink`/`confidence`, `:110-127`) | SAFE | Fails closed: unknown/absent `confidence` → forced `"low"` + recorded error (`:158-166`); absent sidecar → error on any `yes` cell (`:145-148`); empty caller list → error unless `(no callers)` (`:168-179`). Sidecars are broker/internal-written. |
| F-64 (CLI body path + `--expected-issues` → `validate_pr_body.py:98-104`) | SAFE | `--expected-issues` is operator/pipeline-derived (`jq '.items[].issue.number'`), digits-only via `_parse_issue_list:79-88`. |
| F-65 (`Closes/Fixes/Resolves #N` in PR body, `validate_pr_body.py:45-53`) | CANDIDATE | VULN-003. The validator itself is correct (exact-set match); the *invocation* fails open. |
| F-66 (clusters JSON → `cluster_score.py:150-157`) | SAFE (NAV) | Scores/sorts/flags `recommended`; no authz decision, no `gh` mutation. Duplicate cluster names collapse at `:135` (`next(r for r in raw ...)`) — a correctness bug, CROSS-CLASS (suspected LOG). |
| F-67 (findings draft JSON → `validate_findings_draft.py:136-139`) | SAFE | Pure shape validation, fails closed on the first violation; `status != "Confirmed"` rejected (`:112-116`). No sink. |
| F-68 (`--in`/`--sidecar-out` + raw LLM text → `parse-tier-judgment.py:88-105`) | SAFE (NAV) | Paths are operator flags; the primary line is schema-validated (`:113-121`) before emission. Sidecar JSON is written unvalidated to an operator-named path — no identity/authz effect. |
| (extra) `Full report:` URL in issue body → `parse_issues.md` Step 4 host allowlist | CANDIDATE | VULN-004. |

**Absent-input analysis (mandatory pass):**
- Missing any of the three markers → `MarkerExtractionError`, issue skipped with a warning (`parse_issues.md` Step 2) — fails closed for that issue, but see VULN-001: presence of markers is *sufficient*, so the check is a shape gate, not an authenticity gate.
- Missing `Full report:` line → `exit 1`. Fails closed.
- Missing `--sidecars-dir` → sidecar `None`; `_check_column7` now errors on any `yes` (`validate-verification.py:270-281,145-148`). Fails closed (previously fail-open, per the in-code note).
- Missing sidecar `confidence` → forced `low`. Fails closed.
- **Missing/unparseable `VULN-NNN` in a verification-table row → the entire column-7 caller-coverage check is skipped** (`validate-verification.py:266-281`). Fails OPEN → VULN-005.
- **Non-zero exit from `validate_pr_body.py` / `validate_findings_draft.py` / `validate-finding.py`** is never tested in the invoking bash (`deliver.md:373-380`, `parse_issues.md` Step 5b). The next command runs regardless → VULN-003 (and a systemic fail-open pattern noted below).

---

## Candidates

#### [VULN-001] Issue-body machine markers are trusted as scanner provenance with no author verification
- **Input**: F-30/F-31/F-32/F-34 — `vulnfix-key`, `vulnhunt-finding-id`, `vulnhunt-results-dir` HTML-comment markers in a GitHub issue body
- **Class**: CWE-290 (identity/security-signal spoofing); CWE-306 (missing authentication for the intake decision)
- **Severity**: High
- **Location**: `vulnhunter-fix/scripts/issue_intake.py:56-83` (`extract_markers`), `:141-163` (`enforce_homogeneity`); invoked from `vulnhunter-fix/prompts/parse_issues.md` Step 2
- **Gate 0 (intended behavior?)**: Not exempt. The markers exist *specifically* to assert "this issue was posted by the canonical /vulnhunt agent and corresponds to scan X" — the module docstring calls them "the three machine markers /vulnhunt embeds in every issue it posts," and `parse_issues.md` Step 4 says an issue without them "wasn't posted by the canonical agent." That is a provenance claim, i.e. a security signal, and nothing verifies it. Per the NAV Gate-0 exemption, identity/security-signal spoofing is not dismissible as design.
- **Gate 1 (reachable?)**: Reachable — `extract_markers` + `enforce_homogeneity` + `IssueRecord` are called from the production `python3 - <<PY` block in `parse_issues.md` Step 2, the only intake path for in-place mode. `SKILL.md:356-361` lists the module as pipeline code.
- **Gate 2a (attacker-controlled?)**: Yes. Body text of a GitHub issue in the target repo. Phase 1's threat model names this exact actor for G2/G8 ("any GitHub user who can open or comment on an issue… `issue_intake.py:56-83` shape-validates markers but never checks who wrote them"). Reaches the code via `gh issue list --label vulnhunter --json body` or via operator-pasted issue URLs (the explicit-URL path in Step 1 has no label filter at all).
- **Gate 2b (sanitization?)**: Only shape regexes — 16 hex chars, `VULN-\d{3}`, `[^\s<>]+`. There is no signature, no `author.login`/`authorAssociation` check, no GitHub App bot-id check, no comparison against a locally recomputed key. Format validation is explicitly not an authorization control.
- **Gate 3 (new capability?)**: Concretely: the attacker gets a finding of their choosing onto the operator's work list. `enforce_homogeneity` returns *their* `results_dir` when theirs is the only/matching tuple; the join in Step 6 pairs their `vulnfix_key` with a README finding; the operator then spends an interactive session, and the resulting PR body carries their `finding_id`/`results_dir` markers and `Closes #<their issue>` — so the attacker also gets a fix-PR authored under the operator's identity referencing their issue. The G2/G8 baseline explicitly excludes "choosing which report directory is staged, suppressing a finding from being filed, or causing the agent to post content under its own identity." All three are obtained here.
- **Entry Point**: `parse_issues.md` Step 2 (`python3 -c` over `.vulnhunter-fix/raw_issues.json`)
- **Data Flow**: attacker issue body → `gh issue list --json body` (`parse_issues.md` Step 1) → `extract_markers` (`issue_intake.py:64-83`) → `IssueRecord` (`:123-140`) → `enforce_homogeneity` (`:150-158`) → `.vulnhunter-fix/intake.json` → Step 6 join → `work.json` → `deliver.md` PR/issue mutations under the operator's `gh` token
- **Root Cause**: The three markers are a provenance assertion validated only for *shape*; nothing binds them to the scanner identity that is supposed to have written them.
- **Exploitability**: Requires the crafted issue to enter the harvest set — either the `vulnhunter` label (repos that auto-label, or any actor with triage rights, including a compromised low-privilege collaborator) or an operator pasting the URL. No credential of the scanner is needed. Recommended fix: verify `author.login`/`author.is_bot`/App id on harvest, and recompute `vulnfix-key` from the staged report rather than trusting the body.

#### [VULN-002] `vulnfix_key` is a spoofable trust signal that drives create/update/reopen/skip decisions
- **Input**: F-20/F-22/F-23 (README `location`, `root_cause`, `cwe`) and F-30 (`vulnfix-key` marker)
- **Class**: CWE-290 (security-signal spoofing) / CWE-639 (attacker-selected object reference)
- **Severity**: High
- **Location**: `vulnhunter-fix/scripts/parse_results.py:33-42` and `vulnhunter-fix/scripts/issue_intake.py:180-190` (key computation); consumed at `vulnhunter-fix/prompts/deliver.md:53-64` and `:343-350`
- **Gate 0**: Not a feature serving the caller. The key is the pipeline's idempotency/authority join; deduplication is a trust decision, and the NAV Gate-0 exemption for security-signal spoofing applies.
- **Gate 1**: Reachable — `compute_vulnfix_key` is imported by `parse_issues.md` Step 5b and by `parse_results.parse_results:335-347` (fork mode); the dedupe search is `deliver.md` Step 3, a mandatory pre-create step. `vulnhunter_fix/delivery.py:332` is a third producer.
- **Gate 2a**: Yes, doubly. `location`/`root_cause`/`cwe` come from `README.md` inside the scanned/publish repository (repo-controlled, and in the `RESULTS_PATH`-is-a-git-URL sub-mode, from an arbitrary clone). The marker side comes from an issue body (unauth).
- **Gate 2b**: None. `primary_cwe` normalization (`:21-31`) is cosmetic; SHA-256 provides collision *resistance*, not authenticity — the attacker does not need to find a hash collision, they simply *state* the key they want, because the key is read out of the body rather than recomputed and compared.
- **Gate 3**: (a) Suppression: publishing an issue/PR carrying finding F's key makes `deliver.md:60-64` take the "Match found → update the body; skip creation" branch, so a real vulnerability is silently never fixed. (b) Steering: `deliver.md:343-350`'s `gh pr list --search "$VULNFIX_KEY in:body"` matches the attacker's PR, and the operator is prompted to close/reopen/update it. (c) Reopen: `deliver.md:62-70` reopens a *closed* matching artifact. None of these are in the G2/G8 baseline, which explicitly withholds "suppressing a finding from being filed."
- **Entry Point**: `deliver.md` Step 3 dedup (in-place) and the fork-mode dedup table at `deliver.md:53-70`
- **Data Flow**: attacker README text / issue body → `compute_vulnfix_key` (`parse_results.py:33-42` | `issue_intake.py:180-190`) → `findings.json.vulnfix_key` / `intake.json.markers.vulnfix_key` → `work.json` → `gh pr list --search "<key> in:body"` (`deliver.md:346-348`) → create-vs-update-vs-reopen decision
- **Root Cause**: A value that is read from attacker-writable text is used as the authority for "have we already handled this finding," instead of being recomputed from a trusted staged report and compared.
- **Exploitability**: Straightforward for the suppression variant: the attacker needs the target finding's three key inputs, which are published verbatim in the public scan report the tool itself points at. Substring search (`in:body`) widens the match surface further.

#### [VULN-003] `Closes #N` set is attacker-influenceable and the enforcing validator is invoked fail-open
- **Input**: F-21/F-24/F-25 (README `title`, `entry_point`, `data_flow` → PR body) and F-65 (`Closes/Fixes/Resolves #N` in the rendered body)
- **Class**: CWE-441 / parameter pollution leading to unauthorized state change (CWE-862 — no check that the referenced issues belong to this work list at the point that matters)
- **Severity**: Medium
- **Location**: `vulnhunter-fix/scripts/validate_pr_body.py:45-53` (`extract_closes`), `:56-88` (`validate` — correct); broken invocation at `vulnhunter-fix/prompts/deliver.md:367-380`
- **Gate 0**: Not exempt — this is a security check being conditionally (in practice, unconditionally) skipped. Gate 0 explicitly does not apply to a validation that can be bypassed.
- **Gate 1**: Reachable — `deliver.md:373-375` is the documented pre-flight for every in-place cluster PR; `SKILL.md` lists the script.
- **Gate 2a**: Yes. The PR body is rendered from finding fields (`title`, `root_cause`, `entry_point`, `data_flow`) that originate in the scanned repo's report or in issue bodies. A finding titled ``Auth bypass (Closes #12, Closes #13)`` injects close keywords into the body.
- **Gate 2b**: `validate()` is the right check (exact set equality, reports `extra`), but in `deliver.md` the call is a bare statement — no `&&`, no `|| exit 1`, no `set -e` — and `gh pr create` runs on the next line regardless of exit status. The local-report-mode counterpart (`deliver.md:414`, "confirm `Closes #` is ABSENT") is prose addressed to the model with no enforcing script at all. Per Gate 2b, an unenforced defense is no defense.
- **Gate 3**: On merge, GitHub auto-closes every referenced issue under the operator's identity. The attacker closes arbitrary unrelated issues in the target repo (including other `vulnhunter` findings, which also removes them from the next run's `--state open` harvest — chains into VULN-002's suppression). Closing issues in someone else's repo is not in the G2/G8 baseline.
- **Entry Point**: `deliver.md` Step 4 (`gh pr create --body-file`)
- **Data Flow**: report/issue text → finding fields (`parse_results.py:66-116` | Step 5a draft) → `work.json` → PR body render (`deliver.md:403-406`, `templates/pr_body_cluster.md`) → `validate_pr_body.py` (exit code discarded) → `gh pr create` → merge → GitHub auto-close
- **Root Cause**: The one control that would catch injected close keywords is invoked without checking its exit status, so it degrades to advisory output.
- **Exploitability**: Requires the injected text to survive model rendering and a human to merge the PR — but the PR is the intended artifact, so merge is the expected outcome. Fix is one line: `if ! python3 …validate_pr_body.py …; then exit 1; fi`.

#### [VULN-004] Publish-host allowlist is bypassable — `github.*` matches any attacker domain
- **Input**: `Full report: <URL>` line in an issue body (companion to F-30..F-34, harvested from the same `raw_issues.json`)
- **Class**: CWE-290 (spoofed trusted source) / auth-bypass of an explicit allowlist. Cross-class note: the clone/SSRF aspect is INJ.
- **Severity**: High
- **Location**: `vulnhunter-fix/prompts/parse_issues.md` Step 4 — `case "$PUBLISH_HOST" in github.com|*.github.com|github.*)`
- **Gate 0**: Not exempt — the code carries an in-line comment stating the allowlist exists precisely to stop "an attacker who can apply the `vulnhunter` label to a crafted issue" from pointing the tool at their own repo. A control that claims to filter but does so incompletely is explicitly a finding under generic Gate 0.
- **Gate 1**: Reachable — Step 4 runs on every in-place run without `RESULTS_PATH`.
- **Gate 2a**: Yes — `REPORT_URL` is `jq capture`d out of an issue body (`parse_issues.md` Step 4).
- **Gate 2b**: The allowlist is the only defense and the third pattern `github.*` is a shell glob matching any host beginning `github.` — `github.evil.example`, `github.attacker.net` all pass. (`*.github.com` covers the legitimate GHE-subdomain case; `github.*` was intended for `github.<corp-domain>` but admits the whole public DNS namespace under that prefix.)
- **Gate 3**: The attacker becomes the authoritative report source: their `README.md` supplies every finding field (feeding VULN-002 and VULN-003), their `poc/` and `exploit_tests/` directories are enumerated (`parse_issues.md` Step 5b, `parse_results.py:151-172`) and read/executed by later phases, and the operator's `git`/credential-helper context is presented to a host outside `config.github.host` — which G3/G4's baseline explicitly does not include ("does **not** have any capability on *other* hosts"). Separately, `NESTED_PATH` is taken from the same URL and joined as `"$PUBLISH_CLONE/$REPORT_PATH_IN_REPO"` with no `..` rejection → CROSS-CLASS (issue-body `Full report:` URL, `parse_issues.md` Step 4, suspected INJ path traversal escaping `.vulnhunter-fix/`).
- **Entry Point**: `parse_issues.md` Step 4 (`git clone "$PUBLISH_REPO"`)
- **Data Flow**: issue body `Full report:` → `REPORT_URL` → `PUBLISH_REPO`/`PUBLISH_HOST` → `case` allowlist (bypassed) → `git clone` into `.vulnhunter-fix/publish/repo` → `REPORT_PATH` → Step 5a README extraction → findings → delivery
- **Root Cause**: A glob written for `github.<corp-domain>` anchors only the prefix, so it matches every domain whose first label is `github`.
- **Exploitability**: Register `github.<anything>.tld` (or any host starting with `github.`), host a report repo, get one crafted issue into the harvest set. Fix: require exact `github.com` or an operator-configured GHE host list, not a prefix glob.

#### [VULN-005] Column-7 caller-coverage validation is skipped when the row's VULN id doesn't parse (fail-open)
- **Input**: F-62 — PR-body verification-table cells (column 2 `VULN-NNN` and column 7 caller list)
- **Class**: Conditional Validation Bypass (CWE-306 per the NAV class file)
- **Severity**: Medium
- **Location**: `vulnhunter-fix/scripts/validate-verification.py:262-281` — `vuln_id = m.group(0).upper() if m else None`, then `if vuln_id: … _check_column7(...)`
- **Gate 0**: N/A — CVB findings are immune to Gate 0 and Gate 0 dismissal.
- **Gate 1**: Reachable — `references/remediation-rigor.md:123,131` makes `validate-verification.py <pr-body>` a delivery-time gate; the in-file comment records a prior fail-open in this same function that was fixed for `--sidecars-dir` but not for this branch.
- **Gate 2a**: Yes. The PR body is model-rendered from attacker-influenced finding text (same chain as VULN-003); the row label is whatever the renderer emitted.
- **Gate 2b**: None on this path. A row whose column 2 lacks a `VULN-\d+` match (`VULN 007`, `VULN‑007` with a non-ASCII hyphen, `V-007`) still passes the per-cell loop at `:265-278` — that loop only demands a citation and a recognized yes/no/n-a token — but `_check_column7` (the REQ-GRA-013/020 caller-coverage enforcement, including the "unsubstantiated coverage claim" and `(grep_fallback)` checks) never runs. The validator exits 0.
- **Gate 3**: The attacker/degraded renderer gets a "yes — all call sites covered" claim delivered to the reviewer with the enforcement bypassed, i.e. a fix PR that leaves other call sites of the vulnerable sink unpatched while the machine-checked table asserts otherwise. That is exactly the property the gate exists to prevent and is not otherwise obtainable.
- **Entry Point**: delivery-time `validate-verification.py <pr_body.md>`
- **Data Flow**: PR-body row label → `vuln_re.search(row[1])` (`:263`) → `vuln_id = None` → `if vuln_id:` (`:270`) false → `_check_column7` skipped → `errors` empty → `validate` returns 0 (`:296-300`)
- **Root Cause**: A security check is gated on the *presence* of a parseable identifier instead of failing closed when the identifier is absent.
- **Exploitability**: Needs only a malformed VULN id in one row. Fix: `else: errors.append("row has no parseable VULN id")` — deny rather than skip.

---

## Cross-class referrals

- CROSS-CLASS (F-19, `vulnhunter-fix/scripts/parse_results.py:323-324`, suspected INJ) — operator-supplied results dir joined without containment; operator-controlled, so NAV-clear.
- CROSS-CLASS (F-28/F-29, `vulnhunter-fix/scripts/parse_results.py:134-148,151-172`, suspected INJ) — filenames/symlinks under an attacker-authored report dir become emitted paths that later phases read and whose exploit tests are executed.
- CROSS-CLASS (F-26, `vulnhunter-fix/scripts/parse_results.py:118-131`, suspected INJ/LOG) — `proposed_fix.*` is attacker-authored text handed to the fixing model as instructions (prompt injection).
- CROSS-CLASS (F-61, `vulnhunter-fix/scripts/validate-verification.py:98-104`, suspected INJ) — `worktree / file` from PR-body citations, no `..` containment; read-only existence/line-count oracle.
- CROSS-CLASS (`Full report:` URL `NESTED_PATH`, `vulnhunter-fix/prompts/parse_issues.md` Step 4, suspected INJ) — `"$PUBLISH_CLONE/$REPORT_PATH_IN_REPO"` accepts `..` segments; see VULN-004 Gate 3.
- CROSS-CLASS (F-66, `vulnhunter-fix/scripts/cluster_score.py:135`, suspected LOG) — `next(r for r in raw if r.get("name") == c.name)` mis-annotates when two clusters share a name.

## Systemic observation (feeds the fail-open findings above)

Four validators in this partition are invoked as bare statements whose exit status is
never tested, with the "stop on failure" requirement stated only in prose to the model:
`validate_pr_body.py` (`deliver.md:373`), `validate_findings_draft.py` and
`validate-finding.py` (`parse_issues.md` Step 5b), and the local-report-mode
"confirm `Closes #` is ABSENT" rule (`deliver.md:414`). Only VULN-003 is written up
as a candidate because only that one guards a cross-boundary state change; the other
three are recorded here because the same one-line fix (`|| exit 1`) applies and the
pattern is the root cause.

## Post-trace audit: authorization-helper coverage

No authorization helpers (`Can*`, `Has*Permission`, `check*Access`, `require*Role`,
`authorize*`) exist anywhere in `vulnhunter-fix/scripts/` — grep returns zero
definitions. There is therefore no sibling-handler asymmetry to report; the gap is
absolute and is captured by VULN-001 (nothing in the intake path establishes *who*
authored the input that drives the run). `check_repo_access.sh:15-20`'s `.permissions`
read is advisory per Phase 1 G7 and is outside this partition's file scope.
