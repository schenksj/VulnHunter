# SG-11 — INJ trace results (fix gates & delivery rendering)

Scope: SQL, command, path traversal, SSRF/URL, XSS/markup, open redirect, XXE, LDAP,
API query lang, code eval/SSTI, file upload. Read-only static analysis.

**Global observation:** no SQL, no LDAP, no XML parser, no template `compile/render`,
no `eval/exec`, no outbound HTTP client, no file-upload receiver and no `shell=True`
exists anywhere in this partition's file scope. Every `subprocess.run` call is an
argv list with a `shutil.which`-resolved or literal `git`/`pytest` binary
(`run-gates.py:96-104`, `check-scope.py:55`, `check-committed-test-naming.py:55`,
`worktree-reset.py:41`, `pr-body-check.py:61`). Classic command injection is therefore
absent; the residual injection surface is **argv/flag injection**, **path traversal into
`Path` joins**, and **Markdown/table delimiter injection into GitHub PR bodies**.

Per the partition threat model, CLI flags F-35..F-51 are operator-supplied and are NOT
attacker-controlled (Gate 2a eliminates flow that is CLI-only). Model-written JSON
artifacts (`result.json`, triage sidecars, PR/issue body text) ARE attacker-tainted —
the model reads the untrusted target repo and untrusted issue text.

---

## CANDIDATES

#### [VULN-INJ-001] `files_modified[]` flag injection disables the Gate 3 scope check
- **Input**: F-40/F-41 — `result.json` `files_modified[]` (model-written artifact)
- **Class**: CWE-88 (argument injection) → security-gate bypass
- **Severity**: Medium
- **Location**: `vulnhunter-fix/scripts/run-gates.py:85-90` → `vulnhunter-fix/scripts/check-scope.py:84-89`
- **Gate 0**: Not intended behaviour. Gate 3 is a *security control* asserting the branch
  touched only declared files; a control that its own input can silently switch off is a
  defect in the control, not a feature (shared file: "Gate 0 does NOT apply when the
  designed behaviour is a security check being conditionally skipped").
- **Gate 1 (reachable)**: `GATE_ROUTING["gate3_scope"]` (`run-gates.py:171-174`) invokes
  `check-scope.py` on every run; `gate3_scope` is in `REQUIRED_GATES` (`run-gates.py:207`).
- **Gate 2a (attacker-controlled)**: `ctx.result` is `json.loads` of `--result`
  (`run-gates.py:265`), i.e. the worker's `result.json`, authored by the LLM from
  attacker-supplied repo/issue content. `references/result-schema.json:137-141` types
  `files_modified` as `{"type":"string","minLength":1}` with **no pattern** — arbitrary
  strings, including strings beginning with `-`. `run-gates.py` never validates the
  result against that schema before splatting it into argv.
- **Gate 2b (sanitization)**: none. `_build_gate3_invocations` does
  `["--files-modified", *files]` with no leading-`-` rejection. `check-scope.py`
  declares `--files-modified` as `nargs="*"`, so argparse stops consuming at the first
  token that looks like an option and then binds it as a flag.
  `_looks_like_ref()` (`check-scope.py:23-25`) is applied to `--branch`/`--base-ref`
  only, and its `..` conjunct is **vacuous**: `".." not in value.split("..",1)[0]` is
  always True (the prefix before the first `..` cannot contain `..`).
- **Gate 3 (new capability)**: `files_modified = ["src/a.py", "--base-ref", "<branch-sha>"]`
  makes the gate run `git diff --name-only <branch>...<branch>` — an empty diff — so
  `unexpected` is empty and the gate returns 0 no matter which files the branch actually
  touched. The attacker (whose repo/issue text steers the model) gets an out-of-scope
  file change — e.g. a CI workflow, a dependency pin, a second source file — shipped in
  the PR with the scope gate reporting clean. The G8 baseline is "open/edit an issue";
  it does not include suppressing Gate 3.
- **Entry Point**: `run-gates.py --result <path>` (gate orchestrator, G8)
- **Data Flow**: untrusted repo/issue text → LLM worker → `result.json:files_modified[]`
  → `run-gates.py:265` `_load_json` → `run-gates.py:85-90` argv splat →
  `check-scope.py:87` `argparse nargs="*"` → `check-scope.py:26` `base_ref` →
  `check-scope.py:55-58` `git diff base_ref...branch`
- **Root Cause**: Untrusted list elements are splatted into a child process argv with no
  `--` separator and no leading-`-` rejection, so list items are re-interpreted as flags.
- **Exploitability**: Single JSON artifact; deterministic. Requires the model to emit the
  crafted entry, which is exactly the second-order taint this codebase's own trust model
  assumes.
- **Note**: `test_file` (`run-gates.py:89-90`) reaches the same argv the same way, and
  Gate 5's `anti_merge.*` values (`run-gates.py:108-119`) also come from a model-written
  sidecar — but `anti-merge-check.py:39-42` types them `int`, so those fail closed. Fixing
  Gate 3 does not fix the Gate-5 no-op below; see CROSS-CLASS(LOG).

#### [VULN-INJ-002] Path traversal / absolute-path escape in verification-table citation resolution
- **Input**: F-61 — PR-body citations `(file:line)` (model-written body text)
- **Class**: CWE-22 (path traversal), read-side (existence + line-count oracle)
- **Severity**: Low
- **Location**: `vulnhunter-fix/scripts/validate-verification.py:100-108` (`_check_citation_exists`), reached from `:258-263`
- **Gate 0**: Not a feature. The function's stated contract is "cited files exist **at the
  worktree path**" (`validate-verification.py:9-10`); resolving outside the worktree
  contradicts it.
- **Gate 1 (reachable)**: `GATE_ROUTING["gate6_verification_table"]` (`run-gates.py:183-186`),
  in `REQUIRED_GATES`; `_build_gate6_invocations` passes `--worktree <repo-root>`.
- **Gate 2a (attacker-controlled)**: the citation strings are parsed out of the PR body
  markdown, which the model composes from the target repo's code and the issue text.
- **Gate 2b (sanitization)**: none. `CITATION_RE = r"\(([^:()]+):(\d+)\)"`
  (`validate-verification.py:50`) excludes only `:`, `(`, `)` — `/`, `.`, `..` and a
  leading `/` all pass. `p = worktree / file` (`:101`); Python `Path.__truediv__` with an
  **absolute** right operand discards the left operand entirely, so `(/etc/shadow:1)`
  resolves to `/etc/shadow`. No `resolve()`+`is_relative_to()` containment check exists.
  Contrast `_load_sidecar_for_vuln` (`:110-116`), which is safe because `vuln_id` is
  constrained to `VULN-\d+` by `vuln_re` at `:246`.
- **Gate 2b sanitizer-sink match**: n/a — no sanitizer present.
- **Gate 3 (new capability)**: the gate opens the path and counts lines
  (`:104-106`); the pass/fail is surfaced verbatim on stderr as
  `citation <file>:<line> does not resolve at worktree` (`:261-263`). That is a
  boolean oracle over arbitrary host paths outside the scan worktree — file existence
  plus "does line N exist" (a coarse size probe) for e.g. `/root/.ssh/id_rsa`,
  `~/.aws/credentials`, sibling clones. The G8 baseline grants no read access to the
  scanner host's filesystem at all. Contents are not disclosed, hence Low.
- **Entry Point**: `run-gates.py` gate 6 / direct `validate-verification.py <pr_body.md>`
- **Data Flow**: untrusted repo+issue text → LLM → PR body markdown →
  `validate-verification.py:234` `read_text` → `:57-72` `_parse_table` →
  `:97-98` `_extract_citations` → `:258` → `:101` `worktree / file` → `:104` `p.open()`
- **Root Cause**: A user-controlled relative path is joined to a base directory with no
  normalization and no containment assertion, and absolute inputs silently replace the base.
- **Exploitability**: Straightforward; no race, single artifact. Impact bounded to an
  existence/size oracle plus an out-of-worktree file open.

#### [VULN-INJ-003] Markdown table-delimiter injection makes a verification row invisible to its own validator
- **Input**: F-82 — `render_verification_row` / `render_verification_table` cell args
  (`cells6`, `vuln_id`, `graph_callers`, `routed_callers`), all model-supplied
- **Class**: CWE-74 / CWE-1286 (delimiter injection into a structured markup format) → gate bypass
- **Severity**: Medium
- **Location**: `vulnhunter-fix/vulnhunter_fix/delivery.py:235-276` (writer) paired with
  `vulnhunter-fix/scripts/validate-verification.py:57-72` (reader)
- **Gate 0**: Not intended. The table is the machine-checked honesty artifact
  (REQ-GRA-011..014); silently dropping rows from validation is not a feature.
- **Gate 1 (reachable)**: `references/remediation-rigor.md:123`, `prompts/verify.md:524`
  and `prompts/sweep.md:35` all direct the delivery path to assemble the PR table via
  `vulnhunter_fix.delivery.render_verification_table`; the rendered body is then fed to
  gate 6 (`run-gates.py:183-186`). Both halves are production.
- **Gate 2a (attacker-controlled)**: cell text and caller identifiers derive from the
  target repo's symbols/paths and from the LLM's own prose — both attacker-tainted.
- **Gate 2b (sanitization)**: none on either side. The writer does
  `"| " + " | ".join([...]) + " |"` (`delivery.py:247`) with no escaping of `|` and no
  stripping of newlines; `_column7_cell` (`delivery.py:170-199`) interpolates raw caller
  strings as `({c})`. The reader requires `len(cells) == len(header_cells)`
  (`validate-verification.py:69-70`) and simply **skips** any row that does not match,
  and `break`s out of the loop at the first line not starting with `|` (`:67-68`).
- **Gate 3 (new capability)**: one `|` (or one newline) anywhere in a cell — e.g. a
  caller symbol, a repo file path, or a `Verdict` string — pushes the row to 10+ cells,
  so `_parse_table` drops it. A dropped row is never checked by `_check_column7`
  (`:143-229`), never checked for `file:line` citations (`:250-257`), and never
  contributes an error; if every row is dropped, `validate()` returns **0 — pass** with
  an empty `rows` list. That converts the "fails closed on any unverifiable `yes`
  coverage cell" guarantee documented at `run-gates.py:127-131` into a silent pass, and
  the fabricated cells still render as an authoritative table to the human reviewer on
  GitHub. Not covered by the G8 baseline.
- **Entry Point**: delivery/verify prompt → PR body → `run-gates.py` gate 6
- **Data Flow**: repo symbols + LLM prose → `render_verification_row` cells
  (`delivery.py:235-247`) → PR body markdown → `validate-verification.py:63-71`
  `split("|")` → row length mismatch → row skipped → `:290` `return 0`
- **Root Cause**: Structured-markup values are concatenated with the format's field
  delimiter without escaping, and the consuming parser treats a malformed row as absent
  rather than as an error (fail-open).
- **Exploitability**: Trivially reachable — a legitimate symbol containing `|` (Rust
  closures, shell pipelines quoted in a verdict string) triggers it accidentally, and
  deliberately it is a one-character injection.

#### [VULN-INJ-004] Unescaped model text rendered into GitHub PR/issue Markdown (residual-risk bullets)
- **Input**: F-80 — `render_residual_risk_section(vuln_id, tier, residual_vectors[], base_body, issue_number)`
- **Class**: CWE-74 (third-party markup injection; class-file "Third-party markup injection")
- **Severity**: Medium
- **Location**: `vulnhunter-fix/vulnhunter_fix/delivery.py:127-164` (`bullets` at :139, body concat at :148-152, :156-163)
- **Gate 0**: The *feature* is rendering residual text; the defect is that the rendered
  text can forge the surrounding document structure the gates and reviewers rely on.
- **Gate 1 (reachable)**: imported by `prompts/deliver.md:472`; documented in
  `references/remediation-rigor.md:143`; template `templates/residual_risk_section.md`
  carries the same `{RESIDUAL_BULLETS}` hole.
- **Gate 2a (attacker-controlled)**: `residual_vectors[]` is free-form model prose
  summarising an untrusted repo/issue. Result-schema places no character constraints on it.
- **Gate 2b (sanitization)**: the only filters are `check_hand_wave`
  (`delivery.py:93-102`, a five-phrase *content* blocklist) and
  `check_tier_residual_consistency` (`:105-124`, a cross-field arity rule). Neither
  escapes Markdown, neither strips newlines or `#`, and neither is a structural
  sanitizer. **Sanitizer-sink mismatch**: a semantic phrase blocklist does not protect a
  markup sink.
- **Gate 3 (new capability)**: a residual entry containing `\n` plus arbitrary Markdown
  is emitted verbatim after `- ` into the PR/issue body. Concretely the attacker gets:
  (a) forged `## <heading>` sections that satisfy Gate 2's presence-and-non-empty check
  (`check-body-completeness.py:102-119` only looks for the heading string and any body
  text); (b) a forged 9-column verification table, since gate 6 finds the table by
  header substring (`validate-verification.py:60-63`) and takes the **first** match; and
  (c) `Closes #N` / `Fixes #N` GitHub auto-close directives — note
  `scripts/validate_pr_body.py:45-53` exists precisely to enforce an exact close-set, but
  it is **not registered in `GATE_ROUTING`** (`run-gates.py:163-192`), so `run-gates.py`
  never runs it; on merge the PR then closes unrelated issues in the target repo. The G8
  baseline explicitly excludes "suppressing a finding from being filed" and "causing the
  agent to post content under its own identity".
- **Entry Point**: delivery prompt → `gh pr create` / `gh issue create` body
- **Data Flow**: untrusted repo/issue text → LLM `residual_vectors[]` →
  `delivery.py:139` `f"- {entry}"` → `:148-152` body string → `:156-163`
  `render_pr_body_with_residuals` → PR body posted to GitHub
- **Root Cause**: Untrusted text is interpolated into a structured Markdown document
  whose sections are themselves the security-relevant contract, with no escaping or
  newline containment.
- **Exploitability**: Requires the crafted text to survive the model's summarisation;
  otherwise a single artifact, no race. Same class of hole exists in the templates
  (`templates/pr_body.md` `{TEST_CODE}` is interpolated inside a ``` fence — a literal
  triple-backtick in the test code ends the fence and resumes Markdown), which is the
  same root cause and would be fixed by the same escaping pass.

---

## SAFE

- **F-39 (`run-gates.py` CLI flags `--pr-body/--issue-body/--result/--sidecar/--sidecars-dir/--branch/--default-branch/--repo-root`)** — operator-supplied per the partition threat model (F-35..F-51 explicitly "attacker does NOT control"); values reach `Path()` and argv only, never a shell. Gate 2a eliminates.
- **F-39 `completeness_tier` / `status` / `sweep_ran` → gate 2 argv** (`run-gates.py:60-73`) — `check-body-completeness.py:147-151` constrains `--tier` and `--sweep-ran` with argparse `choices`, so an injected value aborts the gate with rc≠0 (fails closed). `status` is free-form but is only compared, never used as a path/argv-flag.
- **F-39 `sidecar.anti_merge.*` → gate 5 argv** (`run-gates.py:108-119`) — all four values are `type=int` at `anti-merge-check.py:39-42`; a flag-shaped string aborts argparse. Negative values are explicitly rejected at `:47-57`. (The *absence* of the block is a separate fail-open — see CROSS-CLASS.)
- **F-43 `check-scope.py --branch` / `--base-ref`** — argv list, no shell; `_looks_like_ref` rejects leading `-`. Operator-supplied. The vacuous `..` conjunct is noted under VULN-INJ-001 but yields no INJ sink on its own (git rejects `..` in ref names).
- **F-44 `check-body-completeness.py`** — reads `--body` and does pure regex/`in` comparisons (`:90-138`). No path join from body content, no subprocess, no output rendering.
- **F-45 `check-idempotency.py`** — `KEY_RE`/`REPORT_ID_RE` (`:20-21`) are anchored `[0-9a-f]{16}` / `[^\s>]+` matches used only for presence testing. No sink.
- **F-46 `check-severity-mask.py`** — reads paths from argv and regex-scans (`:88-100`); reports line content only to stderr. No sink.
- **F-47 `check-committed-test-naming.py` git symref + diff filenames** (`:63-118`) — the `origin/HEAD` symref value is always `origin/<branch>`-prefixed so it cannot start with `-`, git forbids `..` in ref names, argv is a list, and filenames from `git diff` reach only `os.path.basename` + a regex (`:36-47`). Repo-controlled but no sink.
- **F-48 `anti-merge-check.py`** — int-typed args, arithmetic only.
- **F-49 `worktree-reset.py`** — `--branch-baseline` guarded by `_looks_like_sha_or_ref` (`:56-58`), `--` terminator on `git reset` (`:106`), `--exclude=` form on `git clean` (`:114`), and `_unsafe_worktree_reason` (`:61-86`) refuses anything that is not a **linked** worktree root (blocks the `git -C` walk-up to the primary checkout). Log path is operator-supplied. No injection sink.
- **F-50/F-51 PR/issue body text into the gates** — every gate consumes body text read-only via regex; no body-derived value is used to build a path, argv, URL, or query. (The one exception is the citation path — reported as VULN-INJ-002.)
- **F-57 `compute-completeness-tier.py` `--diff/--plan/--result/--phase` and `+++ b/<file>` paths** (`:56-95`) — the extracted filenames are used **only** for `str.endswith()` suffix votes (`:108-115`); they are never opened, joined, or executed. Diff text is only regex-scanned. Attacker-controlled but reaches no INJ sink.
- **F-58/F-59 `crypto-trust-chain-checkers.py`** — `--diff` is read-only text; the regex *patterns* come from `references/*.yaml` which the threat model lists as not attacker-controlled, and `_load_yaml_flat` (`:79-113`) is a hand-rolled line parser with no `yaml.load`, no object construction, no `!!python` tag support — so no deserialization or XXE-equivalent sink. `--repo-root` is documented as unused/reserved (`:355`).
- **F-61..F-63 `validate-verification.py` sidecar lookup** — `vuln_id` is re-derived from `re.compile(r"VULN-(\d+)")` at `:246` and upper-cased before `sidecars_dir / f"{vuln_id}.json"` (`:111`), so the path component is `VULN-<digits>` only. Traversal not possible here. `callers_of_sink` / `confidence` from the sidecar are compared as strings and rendered into error text only.
- **F-64/F-65 `validate_pr_body.py`** — `_CLOSE_KEYWORD_RE` (`:44-47`) extracts integers; `_parse_issue_list` (`:87-96`) rejects non-digits. Pure set comparison. (Its non-registration in `GATE_ROUTING` is cited as impact under VULN-INJ-004, not a sink of its own.)
- **F-66 `cluster_score.py`** — `json.loads` of an operator-supplied path (`:157`), arithmetic scoring only.
- **F-67 `validate_findings_draft.py`** — `json.loads` (`:139`) + shape assertions. No sink.
- **F-68 `parse-tier-judgment.py`** — raw LLM text is `json.loads`-ed (`:72,:80`) and jsonschema-validated against `references/result-schema.json`; `--in`/`--sidecar-out` are operator paths and the write at `:119` uses the flag value, not model content.
- **F-69 `language-detect.py`** — repo root from argv, `is_dir()` checked (`:127-130`); traversal is via the permission-guarded `safe_walk_files` and every path is used only for `path.suffix` (`:100-107`). No content execution, no manifest parsing that constructs objects.
- **F-70/F-71 `pr-body-check.py`** — body text is regex-scanned for claims only (`:82-90`); the pytest subprocess (`:47-62`) uses a `shutil.which`-resolved binary, a **hardcoded** argv, and `cwd=REPO_ROOT` where `REPO_ROOT = Path(__file__).resolve().parent.parent` (`:28`) — i.e. the skill's own repo, never the untrusted target checkout, so no attacker `conftest.py` is collected.
- **F-72 `prompt-lint.py --prompts-dir`** — operator flag; joined names are hardcoded constants (`:39,:49,:53`).
- **F-73 `validate-{finding,result,fix-plan,triage}.py`** — artifact path is an operator flag; schema paths are module-relative constants; payloads go through `json.loads` + Draft-2020-12 validation. No path is built from payload content.
- **F-81 `compute_masked_branch_name` / `cwe_to_descriptor` / `compute_idempotency_key`** (`delivery.py:318-356`) — the branch name is `f"fix/code-quality-{descriptor}-{key_prefix}"` where `descriptor` comes from a **closed literal map** with a `general-hardening` default (`:283-316`) and `key_prefix` is the first 8 chars of a SHA-256 hex digest (`:334-343`). `location`/`root_cause` only enter the hash, never the string. No attacker-controlled character can reach the branch name → no git-ref or argv injection. Type-constrained; genuinely safe.

## NO-MATCH

- **F-60 approved-crypto / key-source YAML** — bundled reference files, listed as not attacker-controlled; no INJ sink.
- **F-83 `vulnhunter-fix/config.json:2-58`** and **F-84 `collaborators.json:2-7`** — operator-authored, and the partition notes they are read by the *model*, not by any code in scope. No code sink in this partition consumes them. (If a future path interpolates `collaborators.json` values into a `gh` argv, re-trace.)

## CROSS-CLASS

- **CROSS-CLASS (F-39, `vulnhunter-fix/scripts/run-gates.py:108-112`, suspected class: LOG)** — `_build_gate5_invocations` returns `[]` when the model-written sidecar omits the `anti_merge` block, and `gate5_anti_merge` is deliberately excluded from `REQUIRED_GATES` (`:200-208`). Omitting one key in an artifact the model controls silently removes the anti-merge gate. This is an absent-input / conditional-validation-bypass shape, not an injection sink.
- **CROSS-CLASS (F-39, `run-gates.py:163-192`, suspected class: LOG)** — `scripts/validate_pr_body.py` (exact `Closes #N` close-set enforcement) is never registered in `GATE_ROUTING`, so the orchestrator never runs it. Referenced as the missing mitigation in VULN-INJ-004; the routing omission itself is a control-coverage gap.
- **CROSS-CLASS (F-40/F-41, `run-gates.py:85-90` → `check-scope.py:26-45`, suspected class: NAV)** — the *allowlist* Gate 3 diffs against (`files_modified ∪ test_file`) is supplied by the same model artifact the gate is meant to police; even without the flag injection of VULN-INJ-001 this is a self-attested authorization boundary. Flagged for NAV per the shared file's field-level-authorization note.
- **CROSS-CLASS (F-42, `run-gates.py:154-157` → `check-committed-test-naming.py:63-78`, suspected class: LOG)** — `--base` flows into `_git(repo_root, "rev-parse", "--verify", "--quiet", cand)` and `f"{ref}...HEAD"` with **no** leading-`-` guard (unlike `check-scope.py:23-25`). Operator-supplied per the threat model, so Gate 2a eliminates it as an INJ finding today; noted because it is the same argv-hardening gap as VULN-INJ-001 and would become live if `--default-branch` is ever sourced from repo/model data. `_added_files` additionally falls back to a HEAD-only scan (warn, not fail) when no base resolves (`:88-110`) — a fail-open worth LOG's attention.

## DESIGN-INTENT

- **F-49 `worktree-reset.py` destructive `git reset --hard` + `git clean -fdx`** — destroying worktree state is the script's declared purpose (REQ-GAT-009/010) and it is fenced by the linked-worktree assertion at `:61-86`. Intended function, not a vulnerability.
- **F-46 `check-severity-mask.py` "critical" blocklist and F-81 branch-name masking (REQ-SEC-002/003)** — deliberately withholding severity/CWE from public artifacts is the product requirement, not an information-handling defect.

---

## Absent-input analysis (mandatory pass)

| Omitted input | Behaviour | Verdict |
|---|---|---|
| `--result` | `_load_json(..., strict=True)` raises `GateInputError`; `main` returns 2 (`run-gates.py:261-268`) | fails closed |
| `--sidecar` | `{}` → gate 5 emits no invocations | fails **open**, see CROSS-CLASS(LOG) |
| `--sidecars-dir` | `sidecar=None` → `_check_column7` errors on any `yes` cell (`validate-verification.py:157-160`) | fails closed |
| `--issue-body` | gates 1/2/4 run against the PR body only (`run-gates.py:50-53,76-79,94-98`) | by design (no issue body exists) |
| `--default-branch` | gate 7 auto-detects, else HEAD-only scan **with a warning, rc 0** (`check-committed-test-naming.py:88-110`) | fails open → CROSS-CLASS(LOG) |
| `result.test_file` | omitted from the Gate 3 allowlist → the test file shows as a scope violation | fails closed |
| `result.files_modified` empty/absent | explicit rejection, rc 1 (`check-scope.py:29-38`) | fails closed |
| verification table absent from PR body | `_parse_table` returns `None` → rc 1 (`validate-verification.py:239-242`) | fails closed |
| all table **rows** malformed (row present, cell count wrong) | `rows == []`, no errors, rc 0 (`:69-70`, `:286-290`) | fails **open** → VULN-INJ-003 |

## Coverage

30/30 assigned inputs dispositioned: 4 CANDIDATE, 21 SAFE, 3 NO-MATCH, 4 CROSS-CLASS
(2 also SAFE-for-INJ), 2 DESIGN-INTENT. No input left untraced.
