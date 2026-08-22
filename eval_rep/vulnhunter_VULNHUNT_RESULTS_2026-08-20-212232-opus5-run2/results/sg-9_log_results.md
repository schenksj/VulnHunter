# SG-9 — LOG class-group trace results

Class group: race conditions, cache isolation, credential scope, resource
exhaustion, prototype pollution, crypto, integer overflow.
Scope: `vulnhunter-fix/scripts/` (+ `_skill_bootstrap.py`), tracing into shared
infra (`vulnhunter_fix/graph/*`, `vulnhunter_fix/delivery.py`) and into the
prompt files that are the actual callers (`prompts/parse_issues.md`,
`prompts/deliver.md`, `prompts/verify.md`).
Mode: READ-ONLY. No target code executed; regex-timing checks below were run on
standalone copies of the patterns in a scratch interpreter, not on the target.

Prototype pollution (CWE-1321) is **N/A** — this partition is 100% Python.
Integer overflow (CWE-190) is **N/A** — Python ints are arbitrary-precision;
every arithmetic site traced (`score_breakdown`, `int(m.group(2))` line numbers,
`total_listed`) is unbounded-int safe. No allocation is sized from these values.

---

## Disposition table (all 21 assigned inputs)

| # | Input | Disposition |
|---|---|---|
| F-19 | CLI results dir (`parse_results.py` argv[1]) | SAFE (LOG) — operator-supplied; no LOG sink |
| F-20 | results `README.md` content (`readme.read_text()` :329) | SAFE — see "ReDoS sweep"; unbounded read is a code smell only |
| F-21 | summary-table `id,title,cwe,severity,exploit_test,status` (:66-71) | SAFE — regex type-constrained; no LOG sink |
| F-22 | `location` (:99-101) | SAFE — feeds `compute_vulnfix_key` only; see "vulnfix_key analysis" |
| F-23 | `root_cause` (:103-105) | SAFE — same |
| F-24 | `entry_point` (:107-109) | SAFE — copied to JSON output, no LOG sink |
| F-25 | `data_flow` (:111-113) | SAFE — same |
| F-26 | `proposed_fix.strategy/files_to_change/why` (:115-123) | SAFE — copied to JSON output |
| F-27 | code-smell fields, both formats (:221-238, :282-288) | SAFE — see "ReDoS sweep" (`field_re`, `SMELL_HEADING_RE`) |
| F-28 | `files.poc` / `files.exploit_test` filenames (:136-172) | **CANDIDATE** — VULN-SG9-L4 |
| F-29 | `discover_all_vuln_files` filenames (:151-172) | **CANDIDATE** — VULN-SG9-L4 (same root cause, contributes the ID-normalization half) |
| F-30 | issue-body `vulnfix_key` marker (`issue_intake.py:34-36`) | SAFE — `[0-9a-f]{16}` type-constrained; join key only |
| F-31 | issue-body `finding_id` marker (:37-39) | SAFE — `VULN-\d{3}` type-constrained |
| F-32 | issue-body `results_dir` marker (:40-42, `[^\s<>]+`) | SAFE for LOG (all consumers exhausted, below) + **CROSS-CLASS (NAV)** |
| F-33 | gh GraphQL `edits[].editedAt` / `.diff` (:93-140) | **DEAD CODE** — `reconstruct_original` has 0 production callers |
| F-34 | `IssueRecord.*` → `enforce_homogeneity` (:143-165) | DESIGN-INTENT — see note |
| F-61 | PR-body `(file:line)` citations (`validate-verification.py:292-295, 98-136`) | **CROSS-CLASS (NAV)** — `worktree / file` join; LOG-SAFE (no crypto/alloc sink) |
| F-62 | PR-body column-7 caller cells (:110-160) | **CANDIDATE** — VULN-SG9-L1 (row-drop fail-open reaches this and every other column) |
| F-63 | sidecar `callers_of_sink` (:145) | SAFE — list membership only; empty-list case fails closed at :164-172 |
| F-64 | sidecar `confidence` (:146-155) | DESIGN-INTENT — see note |
| F-65 | CLI body path + `--expected-issues` (`validate_pr_body.py:98-104`) | SAFE — `_parse_issue_list` rejects non-digits (:88); operator-supplied |
| F-66 | `Closes/Fixes/Resolves #N` in PR body (:45-53) | SAFE — fails closed on both missing and extra; set-equality, not superset |
| F-67 | clusters JSON (`cluster_score.py:150-157`) | **CANDIDATE** — VULN-SG9-L2 |
| F-68 | findings-draft JSON (`validate_findings_draft.py:136-139`) + `--in`/`--sidecar-out` + raw LLM text (`parse-tier-judgment.py:88-105`) | **CANDIDATE** — VULN-SG9-L3 (draft half); tier-judgment half SAFE (fails closed) |

---

## Candidates

### [VULN-SG9-L1] Verification-table rows containing a `|` are silently dropped, so delivery Gate 6 passes vacuously
- **Input**: F-62 (and F-61) — model-authored PR body verification table
- **Class**: CWE-1288 (improper validation of specified structural element) / CWE-754 (improper check for exceptional condition) — fail-open validation
- **Severity**: Medium
- **Location**: `vulnhunter-fix/scripts/validate-verification.py:66-70` (row filter), `:233-284` (`validate` returns 0 with `rows == []`); producer side `vulnhunter-fix/vulnhunter_fix/delivery.py:246`
- **Gate 0**: Not designed behavior. This file's entire purpose is REQ-GRA-011..014/020 — refusing PR bodies whose `yes` cells are uncited or whose column-7 coverage is fabricated. A row that escapes the check defeats the stated contract; Gate 0 explicitly does not cover a security check being skipped.
- **Gate 1**: Production-reachable. `run-gates.py:184-187` routes `gate6_verification_table` → this script; `_build_gate6_invocations` (:123-137) is the only builder. Referenced as a mandatory pre-delivery gate at `prompts/verify.md:552` and `references/remediation-rigor.md:131`.
- **Gate 2a**: Attacker-controlled. The PR body is model output (partition trust = `model`), and the model's context at delivery time is saturated with attacker-controlled text — issue bodies (G2/G8, any GitHub user), the scanned repo's source, and the published report README. `verify.md:524` explicitly permits the model to compose the table "verbatim" rather than via `render_verification_table`. The programmatic producer is no safer: `delivery.py:246` does `" | ".join([...])` over model-written cell strings with **no `|` escaping**, so a single citation or prose fragment containing a pipe emits an over-wide row.
- **Gate 2b**: No sanitization. `_parse_table` (:66-70) appends a row **only** `if len(cells) == len(header_cells)`; any other row is discarded with no error, no counter, and no diagnostic. `validate()` then iterates only `rows`; with `rows == []` the sole remaining check is `_check_header`, so it returns 0. No sibling gate cross-checks row count against the cluster's finding count (`check-body-completeness.py` checks headings only; `check-idempotency.py` checks marker presence only; `validate_pr_body.py` counts `Closes #N`, not table rows).
- **Gate 3**: New capability. The attacker gets a PR that ships an unverified or ineffective security fix while carrying a green Gate 6. Concretely, none of these are enforced any more: every `yes` cell must carry a resolving `file:line` citation (REQ-GRA-012), column 7 must enumerate `graph.callers_of()` and match `callers_routed_through_fix` (REQ-GRA-013/020), and unknown cell values must be rejected. There is no other code path that re-checks any of this. Not obtainable via the Gate-3 baseline ("open/edit/comment on an issue") — the baseline explicitly excludes causing the agent to post content under its own identity with a fabricated verification record.
- **Entry Point**: `run-gates.py` Gate 6, invoked from `prompts/deliver.md` pre-delivery gates before `gh pr create`.
- **Data Flow**: model-authored PR body (`prompts/verify.md:524` / `delivery.py:246` unescaped join) → `.vulnhunter-fix/delivery/pr-body-<CLUSTER_KEY>.md` → `run-gates.py:136` → `validate-verification.py:236 validate()` → `_parse_table:66-70` drops the row → `:255 for row in rows` never executes → `:280-284 return 0`.
- **PoC** (verified read-only, against the validator only): a body with the exact 9-column header, separator row, and one data row reading `| 1 | VULN-001 | no | no | no | no | no | no | FAIL (see a|b) |` — every column says **no** — exits **0**. Removing the `|` inside the last cell makes the row parse (10→9 cells) and validation then engages.
- **Root Cause**: A structural mismatch is treated as "not a row" instead of "malformed table". The producer does not escape `|` in cell content and the consumer has no minimum-row or expected-row-count assertion, so the failure mode of the parse is silence rather than rejection.
- **Exploitability**: Practical. One pipe character anywhere in any of nine cells removes that finding's row from validation; a pipe in every row makes the gate a no-op. No timing, no race, no privileged position.
- **Suggested fix**: in `_parse_table`, raise/record an error for a `|`-leading line whose cell count differs from the header instead of skipping it; in `validate`, fail when `rows` is empty or when `len(rows)` disagrees with the caller-supplied finding count; escape `|` as `\|` in `delivery.py:246`.

### [VULN-SG9-L2] Duplicate cluster `name` silently deletes a whole cluster's findings from the remediation work list
- **Input**: F-67 — `.vulnhunter-fix/clusters.json`, model-authored
- **Class**: CWE-694 (use of multiple resources with duplicate identifier) — state-key collision
- **Severity**: Low
- **Location**: `vulnhunter-fix/scripts/cluster_score.py:150-157` (`original = next(r for r in raw if r.get("name") == c.name)`)
- **Gate 0**: Not designed behavior. The script's contract is to annotate and reorder clusters, not to drop members. Nothing in `parse_issues.md` Step 3(b) declares names unique, and the script actively validates names for a *different* property (non-generic, :117-124) while leaving uniqueness unchecked.
- **Gate 1**: Production-reachable — invoked at `prompts/parse_issues.md:288-290`, and its output rewrites `clusters.json` in place.
- **Gate 2a**: Attacker-influenced. Cluster names are model-derived from issue titles, and issue titles/bodies are the G2/G8 unauth surface. The name is also the *lookup key downstream*: `parse_issues.md:323`+ resolves the user's checkbox selection by "look up each selected cluster name in `clusters.json` and union its `members[].number` values".
- **Gate 2b**: None. `annotate_clusters_json` never checks for duplicate names; `is_generic_cluster_name` only rejects `Cluster 1` / `Group 2` shapes.
- **Gate 3**: New capability — findings that were harvested and selected are never remediated, with no error and no log line. Verified by simulation: input clusters `[{name:"Auth", members:[1,2]}, {name:"Auth", members:[3]}]` produce output where **both** entries carry `members:[1,2]`; issue 3 disappears from `clusters.json` entirely and can no longer be selected. The `severity_breakdown` is duplicated too, so the displayed score is wrong for the second entry. This is exactly the "suppress a finding" outcome the SG-9 threat model lists as *outside* the G2/G8 baseline.
- **Entry Point**: `prompts/parse_issues.md` Step 3(b), in-place mode.
- **Data Flow**: issue titles (unauth) → model clustering → `clusters.json` `clusters[].name` → `cluster_score.py:150 next(...)` → rewritten `clusters.json` → `parse_issues.md:323` name-keyed member union → `work.json` → remediation.
- **Root Cause**: `name` is used as a primary key for a back-lookup into `raw` without a uniqueness constraint; `next()` returns the first match for every duplicate.
- **Exploitability**: Requires the model to emit two same-named clusters — plausible from ordinary drift (two "Path traversal" clusters) and steerable via issue titles. Impact is silent omission, not code execution.
- **Suggested fix**: zip `sorted_clusters` back to their source dicts by index/identity rather than by name, and reject duplicate names the way generic names are rejected.

### [VULN-SG9-L3] `validate_findings_draft.py` accepts a truncated or empty findings draft — shape is checked, completeness is not
- **Input**: F-68 — `.vulnhunter-fix/findings.draft.json`, written by the Step 5a subagent
- **Class**: CWE-1288 / CWE-754 — fail-open validation on a security-critical path
- **Severity**: Low
- **Location**: `vulnhunter-fix/scripts/validate_findings_draft.py:64-89` (`validate_payload`), `:136-160` (`main_with_argv`)
- **Gate 0**: Not designed behavior in the exempting sense. The module docstring states its purpose is to catch the subagent "getting it wrong (omitted fields, hallucinated severity, malformed structure)" — omission is in scope by its own contract; it just isn't implemented.
- **Gate 1**: Production-reachable — `prompts/parse_issues.md:533-535`, gating Step 5b ("Do NOT proceed to hashing until validation passes").
- **Gate 2a**: Attacker-influenced. The draft is produced by a Sonnet subagent reading the published report README, which is model output derived from the scanned repository — and, in in-place mode, from issue bodies authored by any GitHub user (G2/G8).
- **Gate 2b**: None for this property. Every rule at :95-133 is per-finding shape (types, `VULN-\d{3}`, `CWE-\d+`, severity enum, `status == "Confirmed"`). Nothing compares the draft against `.vulnhunter-fix/intake.json`: not the finding count, not the `VULN-NNN` set, not the `vulnfix_key` set — even though intake.json already carries a `markers.finding_id` per harvested issue and is on disk at this point. `findings: []` prints `ok: 0 findings` and exits 0. Duplicate `id` values are likewise accepted.
- **Gate 3**: New capability — a finding that was harvested, selected by the user, and confirmed upstream is dropped from `findings.json` and therefore from `plan.md` / `implement.md` / `verify.md`. `parse_issues.md:621` states downstream phases consume `findings.json` "unchanged", so there is no later reconciliation. Same suppression outcome as VULN-SG9-L2, reached by a different, independent mechanism (fixing one does not fix the other).
- **Entry Point**: `prompts/parse_issues.md` Step 5b.
- **Data Flow**: issue bodies / report README (attacker-influenced) → Step 5a subagent → `findings.draft.json` → `validate_findings_draft.py:145 validate_payload` (passes) → `parse_issues.md:568-620` hashing pass → `.vulnhunter-fix/findings.json` → all downstream phases.
- **Root Cause**: The validator has no access to, and never consults, the authoritative set of findings it is supposed to be validating against.
- **Exploitability**: Requires steering the subagent to omit rows; realistic given the subagent's input is attacker-authored prose. Low direct impact, but it defeats the run's completeness guarantee.
- **Suggested fix**: pass `intake.json` (or an expected `VULN-NNN` list) to the validator and assert set equality plus `id` uniqueness.

### [VULN-SG9-L4] PoC/exploit-test discovery matches VULN IDs by substring and by two incompatible zero-padding conventions
- **Input**: F-28, F-29 — filenames under `<results_dir>/poc/` and `<results_dir>/exploit_tests/`
- **Class**: CWE-697 (incorrect comparison) — identifier collision leading to evidence mis-association
- **Severity**: Low
- **Location**: `vulnhunter-fix/scripts/parse_results.py:136-149` (`find_related_files`) and `:151-172` (`discover_all_vuln_files`)
- **Gate 0**: Not designed behavior — attaching VULN-0012's PoC to VULN-001 is not a feature.
- **Gate 1**: Production-reachable — `parse_results.py:341-345` calls `find_related_files` for every confirmed finding; `:358` calls `discover_all_vuln_files`; the script is the fork-mode parse entry point (`prompts/parse.md:29`) and the documented deterministic fallback (`SKILL.md:356`).
- **Gate 2a**: Attacker-controlled. The report directory is cloned from the publish repo (`prompts/parse_issues.md:405-410`); its filenames are repo-controlled, and per the partition trust key repo content is adversarial by definition.
- **Gate 2b**: None. `find_related_files:143` tests `f"VULN-{vuln_num}" in f.name` — an unanchored substring test, so `VULN-001` matches `VULN-0012_poc.py`; it then `break`s on the **first** `iterdir()` hit, whose order is filesystem-dependent. Separately, `find_related_files` uses the ID's literal digits while `discover_all_vuln_files:156-170` re-derives `f"VULN-{m.group(1)}"` from the filename **without** zero-padding, so `poc/VULN-1_x.py` is keyed `VULN-1` and never joins a `VULN-001` finding. The in-place path at `parse_issues.md:565` does normalize (`f"VULN-{int(m.group(1)):03d}"`) — the two producers of the same `vuln_files` map disagree.
- **Gate 3**: New capability, bounded. An attacker who controls the report directory can name a file so that it is presented — and, downstream, read and committed — as the PoC/exploit test for an unrelated finding, or can make a genuine PoC invisible by choosing an unpadded name. Not reachable from the Gate-3 baseline, which grants publishing a repo, not steering which evidence file binds to which finding ID.
- **Entry Point**: `parse_results.py <results_directory>` (fork mode / offline fallback).
- **Data Flow**: publish-repo filenames → `iterdir()` at `:141,147,160,167` → substring/regex match → `finding["files"]` and `vuln_files` in the emitted JSON → downstream fix phases.
- **Root Cause**: Two independent, non-anchored, non-normalized ID matchers for the same join.
- **Exploitability**: Low — requires controlling the published report directory, and the impact is mis-association rather than execution.
- **Suggested fix**: anchor both matchers on a normalized `VULN-(\d+)` capture, zero-pad to 3 digits in both, and treat multiple matches as an error rather than taking the first.

---

## SAFE / DESIGN-INTENT / DEAD-CODE notes (LOG class only)

**ReDoS sweep (CWE-1333) — SAFE.** I extracted every user-facing regex in the
partition and timed it on adversarial inputs at n = 500/1000/2000/4000/16000 in a
scratch interpreter: `parse_results.table_pattern` (:59-66), the per-field
`field_re` (:221-224), `SMELL_HEADING_RE` (:178-185), `section_pattern` (:83-93,
DOTALL), `validate-verification.CITATION_RE` (:47), `TRUNCATION_SUFFIX_RE` (:48),
`validate_pr_body._CLOSE_KEYWORD_RE` (:45-48), `parse-tier-judgment.SIDECAR_RE`
(:38-41). All ran in <2 ms with flat, linear growth. The candidates that *look*
catastrophic are not: `[^\n|]+(?:\|[^\n|]+)*` is unambiguous because `|` is
excluded from the inner class (each iteration has a unique start), and
`[:\s]*(.+?)(?=\n##\s|\Z)` never backtracks because the `\Z` alternative in the
lookahead always succeeds. No nested quantifier over an overlapping class
reaches a failing state.

**`compute_vulnfix_key` / delimiter-collision — SAFE.**
`f"{location}|{primary_cwe(cwe)}|{root_cause}"` (`parse_results.py:41-43`,
`issue_intake.py:189-191`, `delivery.py:341-342` — all three byte-identical, as
`references/idempotency-key-rule.md:25` requires). Checked for the
delimiter-less-concatenation collision class: it does not apply. The template has
a fixed three-field arity, the middle field is normalized to `CWE-\d+|""`, and
`location` from `parse_results.py:99` is captured as `([^`|]+)` so it cannot carry
a pipe. Shifting a boundary would require *deleting* a delimiter, which no input
can do. Truncation to 16 hex = 64 bits: the dedupe consumer is a GitHub body
search (`prompts/deliver.md:344-348`), so suppressing an existing PR requires a
second preimage at 2^64 — not practical. **Code smell only:**
`delivery.py:346 compute_masked_branch_name` truncates the same digest to 8 hex
(32 bits), which *is* grindable offline; I found no path where a branch-name
collision silently skips work (dedup is keyed on the full 16), so no capability —
recording it as a hardening note, not a finding.

**`results_dir` marker (F-32) — LOG-SAFE, CROSS-CLASS to NAV.** The capture
`([^\s<>]+)` at `issue_intake.py:40-42` admits `../`, absolute paths and `%2e%2e`,
and the dataclass comment at `:53` calls it a "basename" it does not enforce. I
exhausted every consumer for a LOG-class sink and found none: (a) set element in
`enforce_homogeneity:152-157` — comparison only; (b) JSON field in `intake.json`
via `json.dump` (`parse_issues.md:140-159`) and re-read at `:341` by `jq`; (c)
`RESULTS_DIR_NAME` passed as **argv** to `python3 -` (`parse_issues.md:431`, no
shell interpolation); (d) `print(f"{owner}/{repo}::{results_dir}")`. The report
path actually used is derived from the `Full report:` URL, not from this marker.
**Cache-isolation check performed** (my class's mandate): the only cache-shaped
store here is `.vulnhunter-fix/publish_repo_aliases.json`
(`parse_issues.md:430-442`), keyed on this attacker-controlled value. Grep across
the whole repo shows it is **write-only** — there is no reader anywhere, and the
`config.json:56 "publish_repo_aliases": {}` key is likewise never read. The "future
runs can skip the parse step" behaviour the comment describes does not exist, so
there is no cache-key-collision surface and no revocation window. Dead state, not
a vulnerability. Referring the traversal-capable shape to NAV.

**`reconstruct_original` (F-33) — DEAD CODE.** `issue_intake.py:93-140`. The
module docstring says "Currently unused — the v1 in-place flow trusts current
bodies and skips edited ones", and grep confirms zero production callers (only
`prompts/parse_issues.md:116` imports `extract_markers`,
`MarkerExtractionError`, `enforce_homogeneity`, `IssueRecord`). Per Gate 1 I did
not pursue it. For the record, the latent issue is `sorted(edits, key=lambda e:
e["editedAt"])` — a lexical sort over ISO-8601 strings, which mis-orders across
differing timezone offsets and would then select the wrong "original" snapshot.
Worth fixing before the function is wired up.

**`enforce_homogeneity` (F-34) — DESIGN-INTENT.** `issue_intake.py:143-165`
raises on any distinct `(owner, repo, results_dir)` tuple, so one crafted
labeled issue aborts the whole in-place run. This is the stated invariant ("one
report per run, all findings tie back to the same scan") and matches what verify
enforces; failing hard is the intended fail-closed behavior, not a fail-open.
Two hardening notes: `owner`/`repo` are lowercased but `results_dir` is not, so
pure case variance splits the tuple; and there is no origin check on who authored
the issue (`G8: "shape-validates markers but never checks who wrote them"`) —
that authorship gap is a NAV/authn concern, referred, not claimed here.

**Sidecar `confidence` (F-64) — DESIGN-INTENT.** `validate-verification.py:146-155`
selects strict case-sensitive matching on `"high"` and the weaker
basename+lowercased-symbol token match on `"low"`. I checked the direction of
every default and they are all conservative: an absent/invalid `confidence`
records an error and falls to `low` **plus** the `(grep_fallback)` annotation
requirement (:225-229); `build_graph.py:89` only emits `"high"` for the `ast`
backend; `schema.py:125`'s `data.get("confidence", "high")` defaults to the
*stricter* mode, so it is fail-closed, not fail-open. Reaching `low` requires the
AST graph build to fail (`graph/build.py:7`, `fallback.py:79`), which weakens the
tool's check on its own fix — no capability an external attacker did not already
have. REQ-GRA-020 documents this as the intended degradation path.

**Absent-input analysis (mandatory) — no CVB findings beyond VULN-SG9-L1.**
Checked every security-gating input for fail-open on omission:
`--sidecars-dir` omitted → `sidecar is None` → `_check_column7:139-142` errors on
any `yes` cell (this was the previously-fixed peer-review blocker #3, and the fix
holds); `--result` omitted → `routed = set()` (:207) → every graph caller reports
missing → fails closed; `callers_of_sink` empty → :164-172 demands an explicit
`(no callers)` annotation → fails closed; no table in the body → `validate:242-245`
returns 1; unreadable body → returns 2; malformed sidecar/result JSON →
`_load_*` returns `None` → the fail-closed paths above. `validate_pr_body`
requires `--expected-issues` and enforces set **equality**, so both missing and
extra `Closes #N` fail. `parse-tier-judgment` exits 2 on empty input, on a
non-JSON primary line, and on a malformed sidecar block. The one omission that
fails open is the *implicit* one in VULN-SG9-L1: omit a well-formed row and
nothing notices.

**Race conditions (all four patterns) — SAFE.** No check-then-act,
read-modify-write, fire-and-forget async, or cross-API TOCTOU is reachable in
this partition. These are single-process, single-threaded CLI scripts with no
threads, no executor, no queue, and no async. The only read-modify-write on a
shared file is the alias-cache block at `parse_issues.md:431-442`
(`json.load` → mutate → `json.dump`, unlocked), and it is moot: the store has no
readers (above), and the sequential prompt flow admits no concurrent writer.
`clusters.json` is rewritten via `> .tmp && mv` (`parse_issues.md:288-290`), which
is atomic on the same filesystem. `parse-tier-judgment.py:120-124` writes the
sidecar non-atomically, but nothing reads it concurrently.

**Resource exhaustion (CWE-400) — no candidate; two code smells.**
(a) `parse_results.py:329 readme.read_text()` loads an attacker-sized README fully
into memory with no cap; (b) `_check_citation_exists:95-103` opens the cited file
and counts **every** line for each `yes` cell, so a body with many citations
pointing at one large file re-scans it repeatedly (O(cells x filesize)). Both are
local, single-user, foreground CLI cost on the operator's own machine with no
invariant violated and no cross-boundary impact — Gate 3 yields no new capability
over "get a repo scanned", so I am not raising either as a finding. There are no
request-DTO collections, no user-controlled allocation sizes, no `LIMIT`/`OFFSET`,
no archive extraction, and no recursive parser without depth limits in scope
(`json.loads` is used throughout; `yaml.load`/`pickle`/`marshal` appear nowhere in
this partition).

**Credential/policy scope over-permissioning — N/A.** This partition generates no
IAM policies, scoped tokens, OAuth scopes, or capability grants; there is no
`requestType` discriminator and no credential-issuing function. `_skill_bootstrap.py`
handles no credentials — it re-execs into a bundled venv (`:64-84`) with paths
derived from `__file__`, not from any input; the `VULNFIX_SKILL_REEXEC` guard
correctly prevents an exec loop, and the Windows `subprocess.run` branch correctly
propagates the child's real return code.

**Sensitive data in log output (CWE-532) — SAFE.** No `password`/`token`/`secret`/
`key`/`ssn` variable is adjacent to a print/log call in any assigned file. The
`vulnfix_key` values that are printed are public idempotency hashes, embedded in
public issue bodies by design.

---

## Cross-class referrals

- **CROSS-CLASS (F-32, `vulnhunter-fix/scripts/issue_intake.py:40-42`, suspected
  class: NAV)** — `_RE_RESULTS_DIR` captures `([^\s<>]+)`, permitting `../`,
  absolute paths and encoded traversal, while the `ExtractedMarkers` docstring at
  `:53` claims a basename. No path sink is reached from *this* partition (all four
  consumers exhausted above), so it is latent here; NAV owns the cross-partition
  view and the parity gap against the agent-side `verify_extract.py` canonical-shape
  check.
- **CROSS-CLASS (F-61, `vulnhunter-fix/scripts/validate-verification.py:95-96`,
  suspected class: NAV)** — `_check_citation_exists` does `worktree / file` where
  `file` comes from `CITATION_RE = \(([^:()]+):(\d+)\)` (:47) in the model-authored
  PR body. The class excludes `:`, `(`, `)` but permits `../` and a leading `/`
  (`Path.__truediv__` with an absolute right operand discards `worktree` entirely).
  The observable is `is_file()` plus a line count, i.e. a filesystem
  existence/size oracle rather than content disclosure — CWE-22, NAV's call.
- **CROSS-CLASS (`vulnhunter-fix/prompts/parse_issues.md:388-397`, suspected
  class: NAV)** — found while tracing where the F-30..F-34 issue-body inputs
  actually resolve to a filesystem path. The publish-host allowlist is
  `case "$PUBLISH_HOST" in github.com|*.github.com|github.*)`. The third pattern
  is a shell glob, so `github.evil.com` (and `github.anything`) matches and passes.
  The `Full report:` URL is taken from **any** harvested issue body
  (`jq ... | first // empty`, :354-359) and the matching repo is then `git clone`d
  and trusted as the report source — which is precisely the attack the comment at
  :371-376 says the allowlist exists to prevent. NAV/INJ should confirm and rate.
