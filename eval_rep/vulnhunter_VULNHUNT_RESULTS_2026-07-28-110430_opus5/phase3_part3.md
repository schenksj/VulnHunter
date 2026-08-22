# Phase 3 — Batch 3 (VULN-019 … VULN-027)

**Target:** `/Users/schenksj/tmp/x/vulnhunter` @ `main` / `8c2e20a`
**Mode:** READ-ONLY. No dependencies installed, no project code executed, **no
exploit test was run**. Every PoC is a static source→sink trace plus the literal
payload that would trigger it; every test file carries a header stating it has
not been run.

Scope note: this file covers **only** VULN-019 through VULN-027. Other batches
are handled concurrently by other agents. The merged summary belongs in
`phase3_output.md`, which this file deliberately does not write.

---

## Assignment table

| VULN-NNN | Severity | CWE | Sink | PoC file | Test file |
|---|---|---|---|---|---|
| VULN-019 | Medium | CWE-290 | `vulnhunter-fix/scripts/detect_mode.sh:73` | `poc/VULN-019.md` | `exploit_tests/test_vuln_019.py` |
| VULN-020 | Low | CWE-235 / CWE-74 | `vulnhunter-fix/scripts/detect_mode.sh:112` (also `:117`, `:122`, `:127`) | `poc/VULN-020.md` | `exploit_tests/test_vuln_020.py` |
| VULN-021 | **High** | CWE-88 → CWE-693 | `vulnhunter-fix/scripts/run-gates.py:87-88` → `vulnhunter-fix/scripts/check-scope.py:25,55-59` | `poc/VULN-021.md` | `exploit_tests/test_vuln_021.py` |
| VULN-022 | Medium | CWE-290 | `vulnhunter-fix/scripts/run-gates.py:60-62` → `check-body-completeness.py:111-116` | `poc/VULN-022.md` | `exploit_tests/test_vuln_022.py` |
| VULN-023 | Low | CWE-306 | `vulnhunter-fix/scripts/run-gates.py:109-110` + `:208-215` | `poc/VULN-023.md` | `exploit_tests/test_vuln_023.py` |
| VULN-024 | Low | CWE-22 / CWE-23 | `vulnhunter-fix/scripts/validate-verification.py:100` (regex `:49`) | `poc/VULN-024.md` | `exploit_tests/test_vuln_024.py` |
| VULN-025 | Medium | CWE-1284 | `vulnhunter-fix/scripts/validate-verification.py:71-72` | `poc/VULN-025.md` | `exploit_tests/test_vuln_025.py` |
| VULN-026 | Medium | CWE-1284 | `vulnhunter-fix/scripts/validate-verification.py:255` (+`:283-287`) | `poc/VULN-026.md` | `exploit_tests/test_vuln_026.py` |
| VULN-027 | Low | CWE-306 | `vulnhunter-fix/scripts/validate-verification.py:270` | `poc/VULN-027.md` | `exploit_tests/test_vuln_027.py` |

Row count: 9 — matches the 9 confirmed findings assigned to this batch in
`phase2b_output.md`.

Shared test helper: `exploit_tests/_vulnfix_loader.py` (loads the hyphen-named
scripts under `vulnhunter-fix/scripts/`, which plain `import` cannot reach).

### Expected outcome table (static reasoning — NOT executed)

| Finding | Test | Expected today | Expected after fix |
|---|---|---|---|
| VULN-019 | `test_vuln_019_non_github_host_must_not_be_treated_as_github` | FAIL — `github.evil.com` accepted, `mode=in_place` emitted | PASS — `mode=none` |
| VULN-020 | `test_vuln_020_origin_cannot_forge_extra_wire_fields` | FAIL — duplicate `owner_repo=` on the dispatch line | PASS |
| VULN-021 | `test_vuln_021_gate3_rejects_undeclared_file_despite_argv_injection` | FAIL — `check-scope.main` returns 0 | PASS — non-zero |
| VULN-021 | `test_vuln_021_looks_like_ref_traversal_clause_is_not_a_tautology` | FAIL — `_looks_like_ref("../../../etc")` is True | PASS |
| VULN-022 | `test_vuln_022_gate2_must_not_take_strictness_from_the_gated_artifact` | FAIL — Gate 2 returns 0 on a body with no `## Residual Risk` | PASS |
| VULN-023 | `test_vuln_023_gate5_must_still_be_invoked_without_a_grouping_record` | FAIL — builder returns `[]` | PASS |
| VULN-023 | `test_vuln_023_gate5_must_be_in_required_gates` | FAIL — absent from `REQUIRED_GATES` | PASS |
| VULN-024 | `test_vuln_024_citation_must_not_resolve_outside_the_worktree` | FAIL — `/etc/hosts` resolves True | PASS |
| VULN-025 | `test_vuln_025_row_with_extra_cell_must_not_be_silently_dropped` | FAIL — `validate()` returns 0 | PASS |
| VULN-026 | `test_vuln_026_verdict_must_be_derived_from_columns_3_to_8` | FAIL — `validate()` returns 0 on `no`/`FULL` | PASS |
| VULN-027 | `test_vuln_027_column7_check_must_run_regardless_of_the_vuln_id` | FAIL — `validate()` returns 0 | PASS |

Each test file also carries at least one **regression guard** asserting the
legitimate case still passes, so a fix cannot satisfy the test by rejecting
everything.

---

## Per-finding fix strategies

> Documented only. **No edits were applied to the target codebase.**

### VULN-019 — `detect_mode.sh` accepts any `github.<anything>` host

**Strategy** — Replace the wildcard host glob with an explicit allow-list built
from `github.com` plus the operator-configured enterprise host, and make the
downstream `gh` host and the parsed `owner_repo` come from the *same* source.

**Files to change**
- `vulnhunter-fix/scripts/detect_mode.sh:69-74` — drop the `github.*` arm.
  Accept `github.com` and `*.github.com` unconditionally; accept any other host
  only on exact equality with `${VULNFIX_GH_HOST:-}` (the documented GHE
  override, `SKILL.md:389`, `README.md:111`), which the operator sets — never
  a value derived from the scanned tree.
- `vulnhunter-fix/scripts/detect_mode.sh:112,117,127` — emit the resolved
  `host=` as a first-class field so downstream `gh` calls bind the host and the
  `owner_repo` together instead of defaulting to github.com independently
  (`clone_repo.sh:16`, `check_repo_access.sh:9`).

**Why this works** — Eliminates the *class* "attacker-chosen host is treated as
the trusted host": the trust decision moves from a pattern match over
attacker-controlled data to equality against an operator-supplied constant.
Emitting the host alongside `owner_repo` also removes the confused-deputy step
where a non-github.com host is validated but a github.com repo is acted on.
Enterprise support is preserved through the input the operator already controls.

---

### VULN-020 — forged fields in the `key=value` dispatch line

**Strategy** — Stop using an unescaped space-delimited `key=value` line as a
trust boundary. Emit one line of JSON (`jq -n --arg …`) and reject field values
containing the delimiter set as a defence-in-depth layer.

**Files to change**
- `vulnhunter-fix/scripts/detect_mode.sh:112,117,122,127,131` — replace each
  `echo "k=v k=v …"` with `jq -nc --arg mode … --arg owner_repo … '$ARGS.named'`.
- `vulnhunter-fix/scripts/detect_mode.sh:44-50` — after reading `ORIGIN` (and at
  `:41-42` for `TARGET_REPO`/`RESULTS_PATH`), reject any value containing
  whitespace, `=`, or a newline with a hard `exit 1` — a git remote URL, a repo
  URL, and a path legitimately contain none of these.
- `vulnhunter-fix/scripts/detect_mode.sh:90-96` — assert
  `owner`/`repo` match `^[A-Za-z0-9._-]+$` before assembling `OWNER_REPO`;
  today `repo="${rest%%/*}"` happily carries injected text through.
- `SKILL.md:46-60` — update the consumer instruction to `jq -r` extraction and
  **remove the "with shell expansion" wording**, which invites `eval` on
  attacker-influenced text.

**Why this works** — A JSON encoder makes field boundaries structural rather than
positional, so no value can synthesise a new field regardless of its content —
this kills the whole injection class, not the specific `owner_repo=` payload.
The charset assertions are a second, independent layer, and removing the
`eval`-suggesting wording closes the CWE-78 escalation path.

---

### VULN-021 (High) — Gate 3 neutralized by argv injection

**Strategy** — Three independent layers: (1) make the gate's runtime parameters
un-influenceable by the artifact it gates, (2) add the `--` end-of-options
separator, (3) fix the tautological traversal guard.

**Files to change**
- `vulnhunter-fix/scripts/run-gates.py:84-91` — validate every element of
  `files_modified` before it reaches argv: reject any element that starts with
  `-`, is absolute, or contains a `..` path component, with an explicit
  gate-failure diagnostic (not a silent drop). Then emit the list **after a
  literal `"--"`**: `[…, "--files-modified", "--", *files]` in combination with
  the parser change below, or move `--files-modified` off argv entirely by
  passing the file list as a JSON temp file the gate reads.
- `vulnhunter-fix/scripts/check-scope.py:88` — stop using `nargs="*"` for
  untrusted input. Prefer a repeatable `--file` (`action="append"`) or a single
  `--files-manifest <path>` argument, so no list element can ever occupy an
  option position.
- `vulnhunter-fix/scripts/check-scope.py:23-25` — fix `_looks_like_ref`:
  `".." not in value.split("..", 1)[0]` is a tautology (the prefix before the
  first `..` can never contain `..`). Replace with `".." not in value`, plus a
  positive `git check-ref-format`-equivalent charset assertion.
- `vulnhunter-fix/scripts/run-gates.py:262-283` — validate `result.json` against
  `references/result-schema.json` **before** the gates run, not at Step 9, and
  tighten `files_modified.items` in that schema
  (`references/result-schema.json:137-141`) with
  `"pattern": "^(?!-)(?!/)(?!.*(^|/)\\.\\.(/|$)).+$"` and a `maxItems`.
- `vulnhunter-fix/scripts/run-gates.py:232-235` — delete or correct the comment
  "Any user input is argparse-validated inside the gate scripts". It is the
  false premise the whole finding rests on: argparse *interprets* option-like
  values, it does not reject them.

**Why this works** — Layer (2) alone would block today's payload; layers (1) and
(3) eliminate the class. Once no untrusted list is splatted into a trailing argv
position and the receiving parser has no greedy `nargs="*"`, no element of any
model-authored array can be promoted to an option of any gate — including
`--repo-root` and `--test-file`, and including gates added later. Fixing the
tautology restores the traversal half of the guard for every current and future
caller of `_looks_like_ref`. The same missing-`--` pattern recurs at
`check-committed-test-naming.py:80`; apply the separator there too so the
convention is uniform even where the input is currently AP-C.

---

### VULN-022 — Gate 2 strictness supplied by the gated artifact

**Strategy** — Take the tier/status/sweep signals from the deterministic
classifier that already exists, and fail closed (strictest required set) when a
signal cannot be determined.

**Files to change**
- `vulnhunter-fix/scripts/run-gates.py:59-62` — replace
  `ctx.result.get("completeness_tier") or "FULL"` with the output of
  `scripts/compute-completeness-tier.py` computed over the branch diff (already
  invoked at `prompts/verify.md` Step 5 — persist its result and read *that*).
  Where a signal is genuinely unavailable, default to the **strictest** value
  (`WORKAROUND` for tier, `BREAKING_CHANGE` for status, `true` for sweep_ran),
  inverting today's weakest-value defaults.
- `vulnhunter-fix/scripts/run-gates.py:60-62` — treat a *disagreement* between
  the model's self-declared field and the classifier as a gate failure, so the
  discrepancy is surfaced rather than silently overridden.
- `vulnhunter-fix/scripts/check-body-completeness.py:150` — add
  `choices=(…, "BREAKING_CHANGE", …)` to `--status`, matching the existing
  treatment of `--tier` (`:149`) and `--sweep-ran` (`:151`), so an unrecognised
  status cannot silently mean "not breaking".

**Why this works** — Removes the structural defect (a control taking its
strictness parameter from the artifact it is checking) rather than blocking one
tier value. Inverting the defaults converts the absent-input path from fail-open
to fail-closed, which is what makes the *omission* payload — the cheapest
variant — stop working. Adding `choices` to `--status` closes the residual
free-form hole for every present and future caller of Gate 2.

---

### VULN-023 — Gate 5 silently disabled

**Strategy** — Make "no grouping decision recorded" deny rather than skip, and
close the required-invocation gap so no routed gate can vanish silently.

**Files to change**
- `vulnhunter-fix/scripts/run-gates.py:101-120` — when `anti_merge` is absent or
  lacks `files_grouped`, do not `return []`. Either emit an invocation with the
  single-finding defaults (`--files-grouped 1 --files-split 1 --strict`, the
  case the comment at `:105-106` describes) or record an explicit
  `gate5_anti_merge: {skipped: true, reason: …}` outcome that `:313` treats as a
  failure.
- `vulnhunter-fix/scripts/run-gates.py:208-215` — add `"gate5_anti_merge"` to
  `REQUIRED_GATES` so the zero-invocation trap at `:300-311` covers it.
- `vulnhunter-fix/scripts/run-gates.py:300-311` — generalise the trap to assert
  `set(GATE_ROUTING) == set(REQUIRED_GATES)` (or that every routed gate has an
  outcome), so a future gate cannot be added to routing and forgotten in the
  required list.
- `vulnhunter-fix/scripts/run-gates.py:277` — consider loading `--sidecar` in
  strict mode when the caller supplied a path: today a corrupt or unreadable
  sidecar degrades to `{}` indistinguishably from "not supplied".

**Why this works** — The generalised trap eliminates the class ("a routed gate
may contribute zero invocations and pass vacuously") rather than patching gate 5
specifically. Making the absent-input path deny turns a one-key deletion from a
silent bypass into a visible failure, and the strict sidecar load removes the
ambiguity that makes the bypass free.

---

### VULN-024 — citation path escapes the worktree

**Strategy** — Assert containment after the join, and reject absolute and
traversing citations at the point of extraction.

**Files to change**
- `vulnhunter-fix/scripts/validate-verification.py:99-107` — in
  `_check_citation_exists`, return `False` when `Path(file).is_absolute()` or
  `".." in Path(file).parts`, and after `p = worktree / file` require
  `p.resolve().is_relative_to(worktree.resolve())` before `is_file()` /
  `open()`. Placing the check *inside* the helper protects every present and
  future caller.
- `vulnhunter-fix/scripts/validate-verification.py:49` — tighten `CITATION_RE`
  to a repo-relative shape (no leading `/`, no `..` segment, no backslash) so
  malformed citations are rejected at parse time with a diagnostic rather than
  silently failing existence.
- `vulnhunter-fix/scripts/validate-verification.py:104-105` — defence in depth
  for the weaker half noted in the PoC: the check verifies existence and line
  count but never content, so an in-tree `README.md:1` already satisfies any
  `yes` cell. Consider requiring the cited path to appear in the branch's diff
  (`result.files_modified ∪ test_file`) for columns 3-5, which makes the
  citation actually load-bearing.

**Why this works** — A single containment assertion in the helper eliminates the
traversal class for both the `..` and the absolute-path variants (the latter
needs no `..` at all, because `pathlib` discards the left operand). Tightening
the regex adds an independent layer at the boundary. The diff-membership
suggestion closes the residual "citation proves nothing" gap that makes this
finding only partly novel.

---

### VULN-025 — malformed rows silently dropped

**Strategy** — Make a cell-count mismatch an error, and make an empty row set
fail closed.

**Files to change**
- `vulnhunter-fix/scripts/validate-verification.py:56-73` — change `_parse_table`
  to return malformed rows alongside well-formed ones (or accept an `errors`
  list), and append
  `"row N: expected {len(header_cells)} cells, got {len(cells)}"` for each
  mismatch. Remove the silent `if len(cells) == len(header_cells)` filter.
- `vulnhunter-fix/scripts/validate-verification.py:240-247` — after parsing,
  fail with rc 1 when `rows` is empty: a verification table containing no
  validatable row proves nothing and must not return 0.
- `vulnhunter-fix/vulnhunter_fix/delivery.py:246` (producer half, tracked
  separately as VULN-029) — escape `|` as `\|` and strip newlines before
  `" | ".join(...)`. Fixing only the consumer would turn a benign finding title
  containing `|` into a hard gate failure; both halves belong to the same class.

**Why this works** — Removes the fail-open branch entirely: every input row now
reaches either the per-row checks or an error, so there is no shape of input for
which the validator does nothing and returns success. The empty-rows guard
covers the aggregate case (all rows malformed), which is the payload that scales
to a multi-finding cluster PR.

---

### VULN-026 — Verdict column never validated

**Strategy** — Implement the REQ-GRA-014 derivation the references already
specify, and compare the stated Verdict against it.

**Files to change**
- `vulnhunter-fix/scripts/validate-verification.py:250-268` — add a
  `_derive_verdict(row) -> str` implementing the table at
  `references/verification-table-rules.md:55-67` (`no` in column 3 or 4 ⇒
  `NEEDS_REWORK`; `no` in column 6 for a non-FULL tier ⇒ `NEEDS_REWORK`; etc.),
  then append an error whenever `row[8]` disagrees with the derived value or is
  not one of the legal verdicts.
- `vulnhunter-fix/scripts/validate-verification.py:255` — extend the per-cell
  loop to `range(2, 9)` (or read `row[8]` explicitly) so the Verdict cell is
  classified at all; index 8 is currently read by no code path in the module.
- `vulnhunter-fix/scripts/validate-verification.py:145-153` — reconsider the
  `_check_column7` early return for a non-`yes` cell: pair it with the derivation
  so a `no` in column 7 has a defined consequence instead of being a cost-free
  way to skip REQ-GRA-013.
- Add a unit test pinning each row of the reference derivation table, so the
  documented rule and the implementation cannot drift apart again.

**Why this works** — Moves the rule from documentation into code, so the class
"a documented mechanical rule that no code enforces" is closed for the Verdict
column and, via the pinned test, stays closed. Because the derivation is computed
rather than trusted, no cell value the model can write produces an
internally inconsistent yet passing table.

---

### VULN-027 — column-7 check skipped when the VULN id does not parse

**Strategy** — Make an unparseable identifier a hard error, and run the
caller-coverage check unconditionally so the identifier is never a precondition
for validation.

**Files to change**
- `vulnhunter-fix/scripts/validate-verification.py:249-253` — when
  `vuln_re.search(row[1])` returns `None`, append an error
  ("row N: column 2 must carry a VULN-<digits> identifier") instead of setting
  `vuln_id = None` silently. The code already anticipates the state — the literal
  `"no VULN id"` is baked into `row_label` at `:252`.
- `vulnhunter-fix/scripts/validate-verification.py:270-281` — remove the
  `if vuln_id:` guard and call `_check_column7` for every row. Pass
  `sidecar=None` when the id cannot be resolved; `_check_column7:155-157` already
  fails closed on a `yes` cell with no sidecar, which is the correct outcome.
- `vulnhunter-fix/scripts/validate-verification.py:258` — the `idx != 6` citation
  exemption for column 7 is only sound while `_check_column7` always runs; once
  the guard above is removed the exemption is safe again, but add a comment
  binding the two so a future edit does not re-open the hole.

**Why this works** — The class is "a validation whose execution is conditional on
an attacker-controlled parse succeeding". Removing the condition makes the check
unconditional, and the existing fail-closed branch inside `_check_column7`
becomes the deny path for exactly the case that previously escaped. This mirrors
the fix already applied one revision earlier for the missing-`--sidecars-dir`
case (comment at `:271-278`) — the same reasoning, applied to the sibling
precondition that was left in place.

---

## Cross-cutting observations

1. **Six of the nine findings are gate-validator logic errors where a check
   silently does nothing** (VULN-022, 023, 025, 026, 027, and the tautology half
   of VULN-021). The recurring shape is *"cannot verify ⇒ skip"* instead of
   *"cannot verify ⇒ deny"*. A single systemic control would catch the class:
   have `run-gates.py` require every gate to report how many rows / files /
   claims it actually inspected, and fail the run when an inspected-count is
   zero — the same reasoning already applied to `REQUIRED_GATES`
   (`run-gates.py:203-207`) but extended from *gates* to *work done inside
   gates*.
2. **`run-gates.py` reads its own strictness from the artifact it gates** in two
   independent places (VULN-021 via `files_modified`, VULN-022 via
   `completeness_tier`/`status`/`sweep_ran`). A useful invariant to state
   explicitly in `references/remediation-rigor.md`: no value originating in
   `result.json` or the sidecar may influence *how* a gate checks, only *what*
   it checks.
3. **`detect_mode.sh` is the skill's mandatory first action** (`SKILL.md:46-48`)
   and both of its findings (VULN-019, VULN-020) flow from treating a
   pattern-matched substring of attacker-controlled data as a trust decision.
   Fixing the host allow-list and switching the wire format to JSON closes both
   at once.
