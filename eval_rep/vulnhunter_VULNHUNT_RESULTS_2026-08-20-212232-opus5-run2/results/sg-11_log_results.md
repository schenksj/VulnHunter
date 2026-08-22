# SG-11 — LOG class-group trace results

**Partition:** SG-11 (vulnhunter-fix gates, validators, delivery rendering)
**Class group:** LOG (race, cache/state isolation, credential scope, resource exhaustion, prototype pollution, crypto, integer overflow, logic flaws)
**Repo root:** `/Users/schenksj/tmp/x/vulnhunter`
**Mode:** READ-ONLY static analysis. (One regex-timing measurement was run in a scratch interpreter on a stdlib `re` pattern copied out of the source — no target code was executed.)

Trust model applied as given in the partition file: `model` = LLM output, second-order untrusted (it reads the scanned repo + issue text). Operator CLI flags/config are NOT attacker-controlled. The gate scripts exist specifically to be *mechanical* checks that hold when the model is degraded or prompt-injected, so a gate that fails open on model-supplied artifact content is in scope (Gate 0 does not exempt it — a validation that is conditionally skipped is not a feature).

---

## Disposition summary

| Input(s) | Disposition |
|---|---|
| F-39..F-42 | **CANDIDATE** ×2 (VULN-L01, VULN-L02) + **CROSS-CLASS** (INJ) |
| F-43..F-51 | **CANDIDATE** ×2 (VULN-L10, VULN-L12), SAFE for the rest |
| F-57..F-58 | **CANDIDATE** (VULN-L06) |
| F-59..F-60 | **CANDIDATE** (VULN-L05) |
| F-61..F-62 | **CANDIDATE** ×2 (VULN-L03, VULN-L04) + **CROSS-CLASS** (NAV) |
| F-63..F-66 | **CANDIDATE** (VULN-L09); rest SAFE |
| F-67..F-68 | SAFE |
| F-69..F-73 | **CANDIDATE** ×2 (VULN-L13, VULN-L14); schema validators SAFE |
| F-80..F-82 | **CANDIDATE** ×3 (VULN-L07, VULN-L08, VULN-L11) |
| F-83, F-84 | DESIGN-INTENT |

14 candidates total. Details below.

---

## CANDIDATES

### [VULN-L01] Gate 2 required-section set silently degrades to the weakest set when result.json omits fields
- **Input**: F-39/F-40 — `result.json` fields `completeness_tier`, `status`, `sweep_ran` (model-written)
- **Class**: CWE-1188 / Conditional Validation Bypass (missing-input fail-open)
- **Severity**: Medium
- **Location**: `vulnhunter-fix/scripts/run-gates.py:60-62` (consumed at `check-body-completeness.py:108-116`)
- **Gate 0**: Not intended behaviour. The file's own comment at `run-gates.py:262-266` states the exact invariant it violates: *"A missing/corrupt result MUST halt, not silently default to tier=FULL/status=VERIFIED — the weakest set."* That protection is implemented only for a missing **file** (`_load_json(..., strict=True)`), never for missing **fields**.
- **Gate 1**: Reachable — `run-gates.py` is the mandatory pre-delivery gate suite (`prompts/verify.md:531`, `prompts/deliver.md:485,490`).
- **Gate 2a**: `result.json` is written by the fix worker (LLM). Per the partition trust key, model output is second-order untrusted; it is also the artifact being graded, so it is self-attested.
- **Gate 2b**: None. `run-gates.py` never invokes `validate-result.py`; schema validation happens *after* (Step 9 vs Step 8, `prompts/verify.md:552-559`), so an off-schema result is graded before it is rejected.
- **Gate 3**: New capability — a fix whose real tier is MITIGATION/WORKAROUND ships a PR with **no `## Residual Risk` section** (omit `completeness_tier`), no `## Breaking Change` section (omit `status`), and no `## Sweep Summary` (omit/falsify `sweep_ran`). The reviewer sees a PR that looks FULL. `tier` is also on argparse `choices`, so a *wrong-but-present* value fails closed while an *absent* value passes — the omission is strictly stronger than lying.
- **Related shape**: the aggregate `{"branches": [...]}` result form is schema-valid (`references/result-schema.json` top-level `oneOf`), and under it every field `run-gates.py` reads is top-level-absent. That variant is partially caught downstream because Gate 3 rejects empty `files_modified`.
- **Data flow**: worker writes `result.json` → `run-gates.py:267 _load_json` → `:60-62 .get(...) or <default>` → `:72-76` argv → `check-body-completeness.py:108-116` required-heading set.
- **Root cause**: field-level absence is coalesced (`or "FULL"` / `or "VERIFIED"` / falsy→`"false"`) to the least-demanding value instead of failing closed.

### [VULN-L02] Gate 5 (anti-merge) is disabled entirely by omitting one sidecar key, and is exempt from the routing-drift guard
- **Input**: F-42 — triage sidecar `anti_merge.files_grouped` (model-written)
- **Class**: CWE-1188 / Conditional Validation Bypass
- **Severity**: Medium
- **Location**: `vulnhunter-fix/scripts/run-gates.py:108-110`, `:203-215`
- **Gate 0**: The no-op is documented for single-finding PRs, but the discriminator is *the artifact the gate grades*, not an independent count — the model chooses whether it is graded.
- **Gate 1**: Reachable (same gate suite).
- **Gate 2a**: The sidecar comes from the model's Plan phase. Non-strict load: `run-gates.py:277` uses `_load_json(...)` without `strict`, so a corrupt or unreadable sidecar also yields `{}` → gate skipped.
- **Gate 2b**: None. Every other gate is listed in `REQUIRED_GATES` so a zero-invocation builder fails the run (`:300-311`); `gate5_anti_merge` is deliberately excluded, so its zero-invocation case is indistinguishable from drift.
- **Gate 3**: New capability — deliver an over-merged multi-finding PR that the 0.6 grouping threshold (REQ-GAT-006) would have blocked, by writing a sidecar without `anti_merge`. Note the gate itself is correctly hardened (negative counts rejected at `anti-merge-check.py:52-60`, `split=0`→ratio 1.0 fails closed); all of that hardening is bypassed upstream by never invoking it.
- **Root cause**: presence-gated invocation on a model-controlled key, with the gate carved out of the fail-closed required set.

### [VULN-L03] Verification-table validator takes the FIRST table-shaped line and silently drops malformed rows — decoy table / row smuggling
- **Input**: F-61 — PR body text (model-written)
- **Class**: CWE-1286 / improper validation of syntactic correctness (validation-target confusion)
- **Severity**: High
- **Location**: `vulnhunter-fix/scripts/validate-verification.py:56-73`
- **Gate 0**: Not intended. This validator is the enforcement point for REQ-GRA-011..014/020 and its own comment (`:270-278`) records a prior blocker fixed for exactly this fail-open shape.
- **Gate 1**: Reachable as Gate 6 (`run-gates.py:184-187`, `_build_gate6_invocations`).
- **Gate 2a**: PR body is model-rendered from data derived from the scanned repo and issue text.
- **Gate 2b**: None. Unlike `check-body-completeness.py:42-72`, this parser does **not** mask fenced code blocks, so a table inside a ``` fence is treated as the real table.
- **Gate 3**: Two concrete new capabilities:
  1. *Decoy table* — place a syntactically perfect 9-column table (all cells `n/a`) anywhere above the real one, including inside a code fence. `_parse_table` breaks at the first header match (`:56-64`) and validates only the decoy. The real table's `yes` cells, citations, and column-7 caller coverage are never examined; `rc=0`.
  2. *Row smuggling* — `:71` appends a row only `if len(cells) == len(header_cells)`. A row with an extra or missing `|` is dropped **without an error**. A finding whose row is dropped is never checked for citations or call-site coverage.
- **Data flow**: model → PR body markdown → `run-gates.py:132` → `validate-verification.py:240 _parse_table` → per-row checks skipped.
- **Root cause**: first-match table selection with no fence masking, plus silent skip (rather than error) on cell-count mismatch.

### [VULN-L04] Column-7 caller-coverage check is skipped whenever the VULN id cell does not match `VULN-\d+`
- **Input**: F-61/F-62 — PR-body column 2 (`VULN-NNN`) and column 7 cell
- **Class**: CWE-1188 / Conditional Validation Bypass
- **Severity**: High
- **Location**: `vulnhunter-fix/scripts/validate-verification.py:249-252, 258, 270-281`
- **Gate 0**: Not intended — the comment at `:270-278` explicitly asserts the check "always runs" and fails closed.
- **Gate 1**: Reachable as Gate 6.
- **Gate 2a**: Model-controlled cell text.
- **Gate 2b**: None. `_check_column7` fails closed on a missing sidecar, but it is only *called* inside `if vuln_id:`. `vuln_id` is `None` whenever `VULN-(\d+)` does not match column 2 — e.g. `VULN_005`, `vuln 5`, `V-005`, or an empty cell. And `:258` exempts column 7 from the "yes needs a file:line citation" rule (`and idx != 6`). So for such a row, column 7 = `yes` passes every check with zero evidence.
- **Gate 3**: New capability — claim "all call sites covered" (REQ-GRA-013/020) for a fix that routed none of them, defeating the graph cross-check that is the whole point of the 9-column table. Combines with VULN-L03.
- **Root cause**: the coverage check is conditioned on a *cosmetic* field (id formatting) rather than on the cell being validated.

### [VULN-L05] Crypto trust-chain booleans are forgeable from comment text — comment stripping applied to only 1 of 4 checkers
- **Input**: F-60 — fix diff text fed to `crypto-trust-chain-checkers.py --diff`
- **Class**: CWE-347-adjacent / improper verification of security evidence (feeds CWE-327/CWE-330 tier classification)
- **Severity**: Medium
- **Location**: `vulnhunter-fix/scripts/crypto-trust-chain-checkers.py:266-283, 296-302, 323-333` (vs. `:220-224`)
- **Gate 0**: Not intended. `_strip_line_comment` exists precisely so that "an approved identifier sitting in a comment can't green-light weak code (12-seg review S7a)" — the codebase states the invariant, then applies it only in `check_algorithm_approved`.
- **Gate 1**: Reachable — REQ-CWE-009 populates the sidecar `crypto_trust_chain`, consumed at `compute-completeness-tier.py:131-135`.
- **Gate 2a**: The diff is produced by the fix worker (model) from a repo the attacker may author.
- **Gate 2b**: `check_key_source_approved` (`:267`), `check_key_rotation_present` (`:297`), and `check_transport_encrypted` (`:324`) all read `_added_lines(diff)` raw, with no comment stripping. Matching is bare case-insensitive containment (`:271, 277`) or unanchored regex.
- **Gate 3**: New capability — a diff whose real crypto is unrotated, hardcoded-key, cleartext-transport can set all four booleans true by adding comment lines such as `# vault: read secret` / `# rotate_key(` / `# https://`. That suppresses `mitigation.crypto_trust_chain_incomplete` (`compute-completeness-tier.py:131-135`), letting a crypto fix that fails the trust chain be classified FULL instead of MITIGATION — i.e. a PR that reports a crypto issue as fully closed when it is not.
- **Secondary (same file, weaker)**: `TRANSPORT_DENIED[0]` = `\bhttp://(?!localhost|127\.0\.0\.1)` is a prefix-only negative lookahead, so `http://localhost.attacker.tld` evades the cleartext deny list (`:316`). `_annotation_within_window` is correctly hardened by comparison (`:244-263`), which underlines that the other three were simply missed.

### [VULN-L06] Quadratic-blowup regex on unbounded model/repo-controlled diff text (compute-completeness-tier)
- **Input**: F-57 — `--diff` text (path or `-` = stdin), model/repo-controlled
- **Class**: CWE-1333 (inefficient regex complexity) / CWE-400 (uncontrolled resource consumption)
- **Severity**: Medium
- **Location**: `vulnhunter-fix/scripts/compute-completeness-tier.py:147-148`; input read unbounded at `:56-59`
- **Gate 0**: Not a feature.
- **Gate 1**: Reachable — the classifier is the REQ-HON-004 tier gate run in both plan and verify phases.
- **Gate 2a**: The diff is the worker's own patch text, derived from a repository the attacker authored; `_read_diff` also accepts stdin with no size cap.
- **Gate 2b**: No size limit, no line-count limit, no regex timeout. Unlike the gates in `run-gates.py:231-242` (60 s subprocess timeout), this script is invoked directly by the phase prompts, so there is no watchdog.
- **Gate 3**: New capability — hang or wedge the fix pipeline. `^\s*(?:def|func|public|private|protected|fn)\s+\w+\s*\([^)]*\)` under `re.MULTILINE`: `\s` matches `\n`, so at every line start `\s*` swallows the remaining whitespace run and then backtracks one character at a time through the six-way alternation. Measured on CPython 3.9 with a whitespace-only input: 10 KB→0.004 s, 20 KB→0.015 s, 40 KB→0.061 s, 80 KB→0.241 s — clean O(n²). Extrapolating, a 10 MB whitespace-padded diff costs ≈1 hour of pinned CPU, and the input is a file the scanned repository can make arbitrarily large.
- **Root cause**: `\s*` after a `MULTILINE` `^` (whitespace class includes the line terminator) with no input bound.

### [VULN-L07] Idempotency-key formula uses an unescaped `|` delimiter over free-text fields — forced key collision suppresses a finding
- **Input**: F-81 — `location`, `cwe`, `root_cause` (model-derived from report text)
- **Class**: CWE-1023 / CWE-697 (incorrect comparison — ambiguous key encoding)
- **Severity**: Medium
- **Location**: `vulnhunter-fix/vulnhunter_fix/delivery.py:341`; identical formula at `scripts/parse_results.py:42` and `scripts/issue_intake.py:183`
- **Gate 0**: The dedup feature is intended; a *collision* between two distinct findings is not.
- **Gate 1**: Reachable — `prompts/deliver.md:53` makes this key the **first** dedup lookup ("Search bodies for this marker first"), and Gate 4 (`check-idempotency.py:20`) requires the marker in every body.
- **Gate 2a**: `location` and `root_cause` are free text carried out of the VulnHunter report, which is written by the model from repository/issue content the attacker controls (partition trust key: `model`, AP-*, F-52..F-58).
- **Gate 2b**: None. Fields are concatenated raw: `f"{location}|{primary}|{root_cause}"`. `|` is a legal character in both outer fields. `location = "app/x.py:10|CWE-89|reason"` with empty `cwe`/`root_cause` hashes identically to `location="app/x.py:10", cwe="CWE-89", root_cause="reason"`. No brute force is required — the collision is constructed, not searched.
- **Gate 3**: New capability — cause a genuine finding to be treated as "already filed" and skipped at delivery. This is precisely the capability the threat model says the G2/G8 attacker does **not** have ("the documented contract does not grant them … suppressing a finding from being filed"), so Gate 3 cannot be cleared by an existing path.
- **Root cause**: unescaped, non-injective field separator in a security-relevant identity function.

### [VULN-L08] Branch name derived from a 32-bit truncation of the idempotency key
- **Input**: F-81 — `cwe`, `idempotency_key`
- **Class**: CWE-1023 (insufficient identifier entropy)
- **Severity**: Low
- **Location**: `vulnhunter-fix/vulnhunter_fix/delivery.py:345-355`
- **Gate 1/2a**: Reachable (REQ-SEC-002; imported by `prompts/implement.md:178-179`); inputs model-derived.
- **Gate 2b**: None — `(idempotency_key or "")[:8]` is 8 hex chars = 32 bits, and an empty/missing key degrades to the bare descriptor `fix/code-quality-<descriptor>-` with no discriminator at all.
- **Gate 3**: Two findings mapping to the same branch means one fix's commits land on the other's branch (or the push is rejected), and the empty-key path collapses every unmapped CWE onto one shared branch name `fix/code-quality-general-hardening-`. Bounded impact; reported at Low.

### [VULN-L09] Cluster annotation loses a cluster on duplicate names (and crashes on an unmatched name)
- **Input**: F-65 — `clusters.json` (model-written)
- **Class**: CWE-697 (incorrect comparison — name used as identity)
- **Severity**: Low
- **Location**: `vulnhunter-fix/scripts/cluster_score.py:140`
- **Gate 0**: Not intended — the function's contract is to re-emit every cluster with a score.
- **Gate 1**: Reachable via `prompts/parse_issues.md` Step 3(b).
- **Gate 2a**: Cluster names are model-chosen from issue/report topics.
- **Gate 2b**: `is_generic_cluster_name` rejects placeholder names but nothing enforces uniqueness.
- **Gate 3**: `next(r for r in raw if r.get("name") == c.name)` re-resolves the sorted `Cluster` back to a raw dict by **name**. With two identically-named clusters, both output entries are the same raw dict: one cluster's members silently vanish from the work list the developer is shown. If `raw` is empty or a name is unresolvable, the bare `next()` raises `StopIteration` inside a generator expression → `RuntimeError` traceback rather than a directed error (contradicting the module's own stated purpose).
- **Root cause**: identity by mutable display name instead of index.

### [VULN-L10] `check-scope.py::_looks_like_ref` — the `..` conjunct is vacuous (dead check)
- **Input**: F-43 — `--branch` / `--base-ref`
- **Class**: CWE-670 (always-incorrect control flow) — flagged in the partition's own threat model as the "vacuous `..` conjunct"
- **Severity**: Low
- **Location**: `vulnhunter-fix/scripts/check-scope.py:23-25`
- **Detail**: `".." not in value.split("..", 1)[0]` — the text before the *first* `..` cannot by construction contain `..`, so the conjunct is **always True**. The only effective guard is `not value.startswith("-")`. A branch name containing `..` (e.g. `x..y`) reaches `f"{base_ref}...{args.branch}"` at `:57` and is interpreted as a git range expression rather than a ref.
- **Gate 2b/3**: `subprocess.run` is argv-list (no shell), and a malformed range makes git exit non-zero → `return 2`, so today it fails closed. Reported as a Low logic defect because the guard is inert and a future caller would reasonably trust it.
- **Adjacent**: `run-gates.py:87-91` never passes `--base-ref`, so Gate 3 always diffs against a hard-coded `main` regardless of the `--default-branch` the orchestrator already knows (`run-gates.py:255-258`) and passes to Gate 7. On a `master`-default repo Gate 3 fails closed (rc 2) rather than mis-scoping — noted for completeness, not a separate finding.

### [VULN-L11] Verification-table renderer does not escape `|` in model-supplied cells
- **Input**: F-82 — `cells6`, `vuln_id`
- **Class**: CWE-116 (improper encoding for output context) — table-structure smuggling
- **Severity**: Medium (as the producer half of VULN-L03's row-drop)
- **Location**: `vulnhunter-fix/vulnhunter_fix/delivery.py:246, 191, 197`
- **Detail**: `"| " + " | ".join([...]) + " |"` with no escaping of `|` in `vuln_id` or any of the six data cells (which include free-text `residual_doc` and caller identifiers). One embedded `|` changes the row's cell count, which `validate-verification.py:71` then **silently drops** from validation. This is the exact producer/validator pair that makes VULN-L03's row smuggling reachable end-to-end.
- **Secondary (same file, `_derive_verdict` at `:202-231`)**: `is_no(callers_covered)` and `is_no(sweep_ok)` are not in the early `NEEDS_REWORK` block. A row with column 7 = `no` (call sites *not* covered — the value `_column7_cell` itself returns at `:186`) or `sweep_ok` = `no` falls through to the `MITIGATION` branch at `:226-228`, which never inspects either cell. Incomplete call-site coverage is therefore reported as a shipped MITIGATION rather than NEEDS_REWORK.

### [VULN-L12] Severity-mask homoglyph normalization is incomplete
- **Input**: F-46 — artifact body text
- **Class**: CWE-176 (improper handling of Unicode) / CWE-180 (validate-before-canonicalize)
- **Severity**: Low
- **Location**: `vulnhunter-fix/scripts/check-severity-mask.py:23-43`
- **Detail**: `_CONFUSABLES` covers c, i, a, e, o, p, s only. `critical` also contains `r`, `t`, `l`, and the table has no entry for Cyrillic palochka `U+04CF` (`ӏ`, renders as `l`) or Cyrillic `U+0442`. NFKC (`:43`) folds compatibility forms but not these. So `critica` + `U+04CF` renders as "critical" to a human, evades `CRITICAL_RE`, and ships an unmasked Critical severity label in a public PR/issue body — the exact disclosure REQ-GAT-002 exists to prevent.
- **Gate 3**: Bounded — the outcome is premature public severity disclosure, not code execution. The source comment self-describes the control as "best-effort", but the control is mechanical enforcement of a disclosure policy, so the residual gap is reported at Low rather than dismissed.

### [VULN-L13] PR-body honesty check is a no-op when the body simply omits the numbers
- **Input**: F-71 — `--body` / `--body-stdin` PR body text
- **Class**: CWE-1188 / Conditional Validation Bypass
- **Severity**: Low
- **Location**: `vulnhunter-fix/scripts/pr-body-check.py:83-90, 112-125`
- **Detail**: `_parse_body_claims` returns `None` when `BODY_PASSED_RE` / `BODY_COVERAGE_RE` do not match, and both drift comparisons are guarded by `is not None`. A body that states test results in any wording other than "`N` passed" / "`N`% coverage" (e.g. "all tests green", "N tests succeeded") is compared against nothing and reports `OK`. The check that exists to catch "PR body test-plan numbers don't match the branch" is opt-in by the party being checked.
- **Absent-input analysis result**: fails open, no `else` branch.

### [VULN-L14] Unbounded recursive directory walk on an attacker-authored repository
- **Input**: F-69/F-70 — target-repo tree passed to `language-detect.py <repo-root>`
- **Class**: CWE-400 / CWE-674 (uncontrolled recursion)
- **Severity**: Low
- **Location**: `vulnhunter-fix/vulnhunter_fix/graph/config.py:118` (`root.rglob("*")`), consumed at `scripts/language-detect.py:101`
- **Gate 2a**: The scanned repository is `repo-controlled` — adversarial by definition per the partition trust key.
- **Gate 2b (empirically verified)**: I read the CPython 3.9 `pathlib._RecursiveWildcardSelector._iterate_directories` source in this environment: the guard is `if entry_is_dir and not entry.is_symlink()`. **Symlinks are not followed**, so the symlink-loop / escape-the-clone variant is genuinely blocked — that sub-case is SAFE. What remains: `_iterate_directories` is *directly recursive* per directory level, so a repo containing >1000 nested directories raises `RecursionError`, which is not an `OSError` and is caught by none of the guards at `config.py:117-132` or `language-detect.py:102-105` → uncaught traceback. The `yielded` set and the per-directory `entries = list(scandir_it)` also hold the full listing in memory with no cap, and no `.gitignore` is honoured on this path (only the 8-name `SKIP_DIRS`).
- **Gate 3**: Crash/DoS of the scan of a hostile repo. Low.

---

## CROSS-CLASS

- **CROSS-CLASS (F-39/F-41, `vulnhunter-fix/scripts/run-gates.py:87-91`, suspected class: INJ)** — `files_modified[]` and `test_file` from model-written `result.json` are splatted into the child argv (`"--files-modified", *files` and `"--test-file", test_file`) with no leading-`-` rejection. `check-scope.py` parses that argv with argparse, so an element such as `--test-file` or `--base-ref` is consumed as a **flag**, not a value — argument injection into the gate's own option set (e.g. redirecting `--base-ref` to change what the scope diff compares against). `check-scope.py:39-44` guards `--branch`/`--base-ref` values but nothing guards the `files_modified` elements upstream. Same shape for the `str(anti_merge[...])` values at `run-gates.py:111-119`.
- **CROSS-CLASS (F-61, `vulnhunter-fix/scripts/validate-verification.py:100`, suspected class: NAV)** — `_check_citation_exists` does `worktree / file` where `file` comes from the PR-body citation regex `\(([^:()]+):(\d+)\)` (`:49`). `/` and `..` are both inside the permitted character class, and an absolute path makes `Path.__truediv__` discard `worktree` entirely. The function returns a boolean that becomes a validator error message, so it is a file-existence-and-line-count oracle over the whole filesystem rather than a read; still a traversal for NAV to rate.
- **CROSS-CLASS (F-45/F-47, `check-committed-test-naming.py:56` and `worktree-reset.py:132`, suspected class: NAV)** — `--repo-root` flows into `git -C <path>` and `--repo-work-root` into `log_path = log_root / "retry_log.jsonl"` with `mkdir(parents=True)`, i.e. arbitrary-directory creation + append. Both are `operator` trust in this partition's key, so I did not raise them as LOG findings, but NAV should confirm the trust assignment.
- **CROSS-CLASS (F-40, `run-gates.py:277`, suspected class: NAV)** — the `--sidecar` / `--sidecars-dir` paths are joined as `sidecars_dir / f"{vuln_id}.json"` (`validate-verification.py:111`) with `vuln_id` constrained to `VULN-\d+`, so that specific join is constrained; flagged only so NAV can confirm the surrounding path handling.

---

## SAFE / NO-MATCH (my class's sinks only)

- **F-44 `check-body-completeness.py`** — SAFE as a parser: `_fence_ranges`/`_mask_fences` (`:42-72`) correctly prevent heading spoofing from inside code fences and the position mapping is 1:1, and the anchored heading pattern (`:88`) blocks prefix matching. Its weakness is upstream (VULN-L01), not here.
- **F-45 `check-idempotency.py`** — SAFE. Pure regex presence check on `[0-9a-f]{16}`; no sink.
- **F-48 `anti-merge-check.py` arithmetic** — SAFE. Negative counts rejected (`:52-60`); `files_split == 0` yields ratio 1.0 which fails the ≤0.6 threshold (fail-closed); Python ints are arbitrary-precision so there is no integer-overflow path. The bypass is upstream (VULN-L02).
- **F-49 `check-committed-test-naming.py`** — SAFE for LOG. `_resolve_base` falls back to a HEAD-only scan, which is a documented and loudly-warned degradation (`:104-110`), and every git failure returns rc 2 (fail closed).
- **F-59 crypto YAML loader (`_load_yaml_flat`)** — SAFE. `references/*.yaml` is listed in the partition as explicitly **not** attacker-controlled; the `int(v)` at `:113` would raise on a value like `"--5"`, but only an operator can put it there.
- **F-63/F-64 `validate_pr_body.py`** — SAFE. `_CLOSE_KEYWORD_RE` is linear, `_parse_issue_list` is digit-constrained, and `validate()` checks the expected set in **both** directions (missing *and* extra).
- **F-66 `validate_findings_draft.py`** — SAFE for LOG sinks. Types and enums are all checked. (Noted, not raised: duplicate `id` values are not rejected, which is the same identity-collision family as VULN-L07/L09 but with no demonstrated consumer that keys on it in this partition.)
- **F-67/F-68 `parse-tier-judgment.py`** — SAFE. `SIDECAR_RE` is non-greedy so `re.DOTALL` does not create a backtracking hazard; the primary line is schema-validated by `Draft202012Validator` against `#/$defs/tierJudgment`.
- **F-72 `prompt-lint.py`** — SAFE. Operates on the skill's own bundled prompt directory (`DEFAULT_PROMPTS_DIR`); no untrusted input, no sink.
- **F-73 `validate-{finding,result,fix-plan,triage}.py`** — SAFE. All four delegate to `jsonschema.Draft202012Validator` with `check_schema` on a bundled schema, and all three failure modes (IO / parse / invalid) return distinct non-zero codes. `validate-fix-plan.py`'s `Registry` is built only from two named sibling files, so there is no remote-`$ref` fetch. (`validate-finding.py:47-54` returns 0 for `{"findings": []}` — vacuous, but it is invoked per-artifact by a caller that knows the expected count.)
- **F-70 `language-detect.py` detection logic** — SAFE. Misdetecting a language selects a different prompt adapter; no sink and no authorization effect. The walker itself is VULN-L14.
- **Prototype pollution (CWE-1321)** — NO-MATCH for this partition: no JavaScript in the app-specific file scope; the Python `dict` merges present (`delivery.py:141`, `cluster_score.py:141` `dict(original)`) are shallow and non-recursive.
- **Race conditions** — NO-MATCH. Every script in scope is a single-threaded, single-shot CLI process. `run-gates.py:286-295` runs gates strictly sequentially. The one shared-state write, `worktree-reset.py:135-136`, is an `O_APPEND` single-line JSONL write, which is atomic below `PIPE_BUF` on the platforms in scope. There is no check-then-act, read-modify-write, fire-and-forget async, or cross-API TOCTOU pattern in the partition. (`_unsafe_worktree_reason` at `worktree-reset.py:60-86` is a check-then-act shape — verify-then-`git reset --hard` — but the window is local-filesystem-only and the writer is the same operator, so it does not cross a trust boundary.)
- **Rate-limit / counter scope bypass** — NO-MATCH. No counters or rate limits in this partition. (`verification.max_retries` in `config.json` is operator-set.)
- **Integer overflow (CWE-190)** — NO-MATCH. All arithmetic is on Python arbitrary-precision ints (`anti-merge-check.py:62-65`, `cluster_score.py:73-78`) or floats used only for a threshold comparison. `cluster_score.py:77` would raise `ValueError` on a non-numeric `count`, which is a crash, not an overflow.
- **Hardcoded secrets / weak algorithms in first-party code** — NO-MATCH. `hashlib.sha256` (`delivery.py:342`) is the only crypto primitive, used for a non-secret identity digest; the truncation issue is VULN-L07/L08, not algorithm strength. No `verify=False`, `rejectUnauthorized`, `NODE_TLS_REJECT_UNAUTHORIZED`, or MD5/SHA1 in the partition's first-party files. `config.json:4` sets `"ssl_verify": true`.
- **CWE-532 (secrets in logs)** — NO-MATCH for this partition. The gate scripts print paths, ref names, counts, and body excerpts; no variable named `password`/`token`/`secret`/`key` is logged. (`worktree-reset.py:122-136` writes `reason` and `aborted_files` to `retry_log.jsonl` — filenames and a model-written reason string, no credentials.)

---

## DESIGN-INTENT

- **DESIGN-INTENT (F-83, `vulnhunter-fix/config.json:2-58`)** — operator-supplied configuration read by the model, not by any code path in this partition. Per the partition trust key the TOML/JSON config is explicitly listed under "Attacker does NOT control". Changing `github.host`, `behavior.confirm_before_push`, or `models.routing` is the operator reconfiguring their own tool; removing the file would remove an intentional feature. No LOG-class sink. (`"confirm_before_push": false` and `"pr_draft": true` are operator policy choices, not defects.)
- **DESIGN-INTENT (F-84, `vulnhunter-fix/collaborators.json:2-7`)** — operator-maintained ACL list, same trust level. Nothing in the partition's file scope reads it as an authorization decision; `config.json:48` only names the file.

---

## Absent-input analysis (mandatory pass — completed)

Re-walked every input for omission behaviour. Fail-open results are written up above as VULN-L01 (`completeness_tier`/`status`/`sweep_ran` omitted → weakest required-section set), VULN-L02 (`anti_merge` omitted → Gate 5 never runs and is exempt from the drift guard), VULN-L04 (malformed/absent `VULN-NNN` cell → column-7 caller-coverage check skipped entirely), and VULN-L13 (no numeric claim in the body → honesty check reports OK).

Fail-closed on omission, verified by reading the missing-input path: `--result` missing → `run-gates.py:266-271` rc 2. Required gate emits zero invocations → `:300-311` rc 1. `files_modified` empty → `check-scope.py:30-38` rc 1. Column 7 `yes` with no sidecar → `validate-verification.py:155-157` error. Column 7 `yes` with an empty `callers_of_sink` and no `(no callers)` annotation → `:174-180` error. Sidecar `confidence` missing or invalid → `:161-168` records an error *and* falls back to the conservative `low` mode. `--sidecars-dir` absent → sidecar is `None`, which `_check_column7` treats as a hard failure (`:155`).

No CVB candidate here is gated by an environment-classification env var, so the `ENV`/`NODE_ENV` exception does not apply to any of them.

## Completeness check

All 30 assigned inputs (F-39..F-51, F-57..F-73, F-80..F-84) have a recorded disposition. No input was left at a store boundary: `result.json`, the triage sidecar, `clusters.json`, and the rendered PR/issue bodies were each traced forward to every consumer in the partition's file scope (`run-gates.py` → all 7 routed gates; `delivery.py` renderers → `validate-verification.py` + `check-body-completeness.py` + `check-severity-mask.py`; `compute_idempotency_key` → `check-idempotency.py` and the `prompts/deliver.md:53` dedup lookup).
