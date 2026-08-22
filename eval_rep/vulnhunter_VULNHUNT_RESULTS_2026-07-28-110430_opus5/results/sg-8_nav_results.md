# SG-8 — NAV class results (fix intake + results parsing)

**Agent:** NAV trace, partition SG-8
**Scope:** `vulnhunter-fix/scripts/{parse_results.py, issue_intake.py, language-detect.py, preflight.py}` (+ shared `_skill_bootstrap.py`)
**Mode:** read-only static analysis (Grep/Read only)
**Classes:** CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution

> **Scope note:** `_common.md` places `vulnhunter-fix/**/*.md` on the ignore list, so
> `prompts/parse_issues.md` is **not** reported as a sink. It is cited only as
> call-site evidence for Gate 1 reachability of the in-scope Python module.
> All finding locations are anchored in `scripts/issue_intake.py`.

---

## Disposition summary

| # | Source | Disposition |
|---|--------|-------------|
| 64 | LLM-written README → `parse_results.py:329,373` (`content`, `results_path`, `f.name`) | **NO-MATCH** (NAV) + 3 CROSS-CLASS referrals |
| 74 | GitHub issue bodies + `userContentEdits` → `issue_intake.py:56,93,143` (`body`, `edits`, `markers.results_dir`) | **CANDIDATE ×3** (VULN-801, VULN-802, VULN-803) + 1 SAFE sub-path |

Unassigned in-scope files (`language-detect.py`, `preflight.py`, `_skill_bootstrap.py`)
were swept for NAV sinks per the mandatory post-trace audit — see §"Additional sweeps".

---

## Input #74 — GitHub issue body + `userContentEdits` (U, AP-B)

### Trace

`gh issue list --repo $OWNER_REPO --label vulnhunter --json number,url,title,body`
→ `.vulnhunter-fix/raw_issues.json`
→ `issue_intake.extract_markers(body)` (`issue_intake.py:56-83`)
→ `IssueRecord(..., body_tampered=False, original_body=body, markers=markers)`
→ `issue_intake.enforce_homogeneity(records)` (`issue_intake.py:143-165`)
→ `.vulnhunter-fix/intake.json` → `work.json` → `plan` / `implement` / `deliver` phases.

The body also carries the `Full report: <URL>` line that selects **which repository is
cloned** as the authoritative findings source, and whose README then dictates every
file the fixer edits and every PR it opens under the operator's GitHub identity.

### Resource ID Gate (CWE-639) — applied to `markers.results_dir`, `markers.vulnfix_key`, `markers.finding_id`

- (a) **Ownership check:** none. `extract_markers` performs *shape* validation only
  (`[0-9a-f]{16}`, `VULN-\d{3}`, `[^\s<>]+`). Per the gate, format validation does
  not satisfy (a). However, no binding of these IDs to a *caller principal* is
  possible here — the threat model (`_common.md`) records all three auth fields as
  `NONE` and every entry point as a local CLI process. There is no authenticated
  session for the IDs to be bound to.
- (b) **Downstream credential:** the values do not reach an outbound authenticated
  API call carrying a service credential. `vulnfix_key` reaches
  `setup_worktree.sh:26-34`, which **re-validates** `^[0-9a-f]{16}$` and rejects
  otherwise. `finding_id` is `VULN-\d{3}`-constrained.
- (c) **Per-ID evaluation:** done individually below.

`results_dir` is the only unconstrained marker. Traced to **every** consumer:
`enforce_homogeneity` set key (`issue_intake.py:153`), the `results_dir` field in
`intake.json`/`work.json`, and a **JSON dictionary key** in
`.vulnhunter-fix/publish_repo_aliases.json`. It does **not** reach `Path()`
composition, `open()`, `rmtree`, or argv in this component — the report path is
derived from the `Full report:` URL, not from `results_dir`. The
`verify_resolve.py:249-252` gap flagged in the recon leads **does not have a
counterpart here**.

→ **SAFE** (#74 `markers.results_dir` → filesystem path, CWE-22): no path-composition
sink exists in this component. See Code Smell CS-801 for the unenforced
"basename" contract.

### Request Body Gate (CWE-915)

The issue body is not a DTO deserialized into a persistence model; there is no
mapper copying arbitrary caller fields. Only three fixed, regex-extracted fields are
consumed. Steps (a)–(e) yield no mass-assignment surface. **Not applicable.**

### Absent-input analysis

- `body` missing markers → `MarkerExtractionError` → caller skips the issue with a
  warning; if all issues are skipped, `sys.exit(1)`. **Fails closed.**
- `edits` empty/absent → `reconstruct_original` returns `current_body` **unchanged**
  (`issue_intake.py:105-106`). This is the **companion-input CVB pattern**: the
  authenticity check on `body` runs only when the companion input `edits` is
  supplied — and the production caller never supplies it. Folded into VULN-801/802.

---

#### [VULN-801] Harvested issue bodies are trusted as authentic; `body_tampered` is hardcoded `False`

- **Input**: #74 — GitHub issue body (`body`), `scripts/issue_intake.py:56`
- **Class**: CWE-345 (Insufficient Verification of Data Authenticity) / CWE-290 (Spoofing by Security-Signal Falsification)
- **Severity**: **High**
- **Location**: `vulnhunter-fix/scripts/issue_intake.py:56-83`, `129-141`
- **Gate 0 (intended behavior?)**: **Not design intent, and Gate 0 does not apply.**
  The module itself defines a tamper-detection contract — an `IssueRecord.body_tampered`
  field (`:138`) and a `reconstruct_original` recovery routine (`:93`) — and the
  module docstring states the v1 flow "trusts current bodies and **skips edited
  ones**." No skip-on-edited check exists anywhere in the module or its caller.
  A declared security signal that is never actually computed is a defect in the
  check, not a feature.
- **Gate 1 (reachable?)**: **Reachable.** `extract_markers` has production call sites:
  `prompts/parse_issues.md:116,123` (the in-place mode Step 2 `python3` heredoc — the
  default and primary mode per `SKILL.md:37,55`). Non-test importers confirmed;
  `tests/test_issue_intake.py` excluded.
- **Gate 2a (attacker-controlled?)**: **Yes.** `body` originates from the GitHub
  issue body. Per `_common.md`, AP-B is "any user who can open, comment on, or edit
  an issue in the target/report repo" and explicitly reaches input #74. Additionally,
  vulnhunter-authored issue bodies themselves embed AP-A repository content routed
  through the LLM (`_common.md` trust boundary "LLM output → GitHub content",
  `verify_post.py:55-80`, `issues_render.py:155-160`), so the body is untrusted even
  before any edit.
- **Gate 2b (sanitization?)**: **None that matches the context.** The three regexes
  at `:34-42` are anchored shape validators (HTML-comment delimiters + character
  class). Per the sanitizer-sink match rule, a format validator on an authenticity
  sink is not a defense — it validates shape, not provenance. There is **no** author
  allowlist, no signature/HMAC over the marker payload, no comparison against a
  locally recorded scan manifest, and no check of the issue's `authorAssociation` or
  `createdAt`/`lastEditedAt`. The `--label vulnhunter` filter validates a *label*,
  not the *identity asserting the markers* — and per the authentication-branch rule,
  a caller-scope filter does not validate the identity being asserted.
- **Gate 3 (new capability?)**: **Yes — affirmatively demonstrated.** Baseline for
  AP-B is "can post/edit an issue." The vulnerability converts that into: the marker
  set and the co-located `Full report:` URL selected by the attacker become the
  pipeline's authoritative findings source. The operator's run then (1) clones an
  attacker-chosen repository into `.vulnhunter-fix/publish/repo`, (2) treats its
  README's `**Location**`, `**Files to change**`, and `**Proposed Fix** → Strategy`
  fields as the work order, and (3) writes attacker-directed code changes and opens
  PRs **under the operator's GitHub identity**. `_common.md` states the baseline
  explicitly excludes "emit content under the operator's GitHub identity." No
  existing code path grants AP-B that outcome. Gate 3 does not eliminate.
  (The host allowlist at the URL-parsing step restricts the clone target to
  `github.*` hosts — it constrains *which* host, not *which repository*, so any
  attacker-owned GitHub repo qualifies. Per the "no speculated defenses" rule, no
  further mitigation is credited.)
- **Entry Point**: EP-11 — `scripts/issue_intake.py` as a library, invoked from the
  in-place mode issue-harvest step.
- **Data Flow**:
  `gh issue list --json body` → `raw_issues.json`
  → `issue_intake.extract_markers(body)` `issue_intake.py:64-66`
  → `ExtractedMarkers(vulnfix_key, finding_id, results_dir)` `issue_intake.py:79-83`
  → `IssueRecord(body_tampered=False, original_body=body, markers=...)` `issue_intake.py:129-141`
  → `enforce_homogeneity` `issue_intake.py:143-165`
  → `intake.json` → `work.json` → plan/implement/deliver.
- **Root Cause**: The intake path derives trust from the *content* of an
  attacker-writable field rather than from any provenance signal, and the one field
  designed to carry the trust verdict (`body_tampered`) is a constant `False`
  supplied by the caller instead of a computed result.
- **Exploitability**: Single request (one issue edit / one crafted labeled issue),
  no race, no user interaction beyond the operator running the tool — which is the
  expected workflow. Affects every in-place run against the repo.

---

#### [VULN-802] Tamper-recovery helper `reconstruct_original` is defined but never invoked

- **Input**: #74 — `edits` (`userContentEdits`), `scripts/issue_intake.py:93`
- **Class**: CWE-862 (Missing Authorization / defined authorization-helper not invoked) — per the NAV class file's "Defined authorization helpers not invoked" rule, emitted as an **independent** finding, not subsumed into VULN-801
- **Severity**: **Medium**
- **Location**: `vulnhunter-fix/scripts/issue_intake.py:93-123`
- **Gate 0 (intended behavior?)**: No. The module's stated responsibility #2 is
  "Body reconstruction… If a developer edited the issue body, walk the GraphQL
  `userContentEdits` snapshots and return the oldest one." The helper exists
  precisely to defend the trust decision that VULN-801 makes blindly. Its absence
  from the call path is an omission, not a feature.
- **Gate 1 (reachable?)**: The **defect site is reachable** — the handler that omits
  the call (the marker-extraction path at `issue_intake.py:56`) is production code
  with production call sites (see VULN-801 Gate 1). The helper *itself* currently
  has **zero non-test importers**: grep for `reconstruct_original` across the repo
  returns only `tests/test_issue_intake.py` and the module docstring. That is the
  finding, not a Gate-1 elimination: this is a structural-absence check, and the
  absence is at a reachable site.
- **Gate 2a (attacker-controlled?)**: Yes — the edit history that would be inspected
  is written by AP-B (the party editing the issue).
- **Gate 2b (sanitization?)**: N/A — there is no check to sanitize; the check does
  not run.
- **Gate 3 (new capability?)**: Yes. Because no edit-history inspection occurs,
  an attacker can post a benign, correctly-marked issue and later silently swap the
  `Full report:` URL and markers. Nothing in the pipeline observes the change; the
  run consumes the post-edit body. Same outcome class as VULN-801 but reached
  through a distinct mechanism (time-of-post vs time-of-run) requiring a distinct
  fix (fetch + evaluate `userContentEdits`), so per the separate-findings test this
  is not the same finding.
- **Entry Point**: EP-11.
- **Data Flow**: `userContentEdits` (never fetched) ⇢ `reconstruct_original`
  (`issue_intake.py:93`) ⇢ **not called** ⇢ `IssueRecord.body_tampered` forced to
  `False` at the call site.
- **Root Cause**: A tamper-recovery routine was written, tested, and then dropped
  from the wiring; the surrounding data model still advertises the guarantee the
  routine was supposed to provide.
- **Exploitability**: Requires the attacker to edit an issue that the operator later
  processes. Under `_common.md`'s AP-B definition this is in-profile.

---

#### [VULN-803] `reconstruct_original` treats the oldest edit snapshot as the original body

- **Input**: #74 — `edits` (`userContentEdits`), `scripts/issue_intake.py:93,108-123`
- **Class**: CWE-345 (Insufficient Verification of Data Authenticity)
- **Severity**: **Low** (latent — see Gate 1)
- **Location**: `vulnhunter-fix/scripts/issue_intake.py:108-123`
- **Gate 0 (intended behavior?)**: No — the function's contract is to return "the
  closest available to the body at creation time." Returning a post-tamper snapshot
  violates its own contract.
- **Gate 1 (reachable?)**: **Latent.** Zero production callers today (same grep as
  VULN-802). Recorded here because VULN-802's natural fix — wiring the helper in —
  activates this defect, and because it is the exact defect flagged upstream in
  `_common.md` for `_body_reconstruct.py:81` ("treats oldest edit `diff` as
  authoritative original body"). **Not** promoted to a confirmed candidate on its
  own; Gate 1 caps it.
- **Gate 2a (attacker-controlled?)**: Yes — the attacker authors the edits.
- **Gate 2b (sanitization?)**: Type checks only (`isinstance(snapshot, str)`,
  `:118`) — shape, not provenance.
- **Gate 3 (new capability?)**: Would allow an attacker who edits the body **once**
  to have their edited content returned as "the reconstructed original," defeating
  the recovery. Currently no outcome, as the code is unreached.
- **Entry Point**: EP-11 (prospective).
- **Data Flow**: `edits` → `sorted(edits, key=e["editedAt"])[0]["diff"]`
  (`issue_intake.py:108-112`) → returned as `original_body`.
- **Root Cause**: The oldest `UserContentEdit.diff` is the *after*-state of the first
  edit, not the pre-edit body. With exactly one edit, the "original" recovered is the
  attacker's edited text. Recovering the true original requires the edit *before*
  the first recorded change, which GitHub does not expose — meaning the correct
  behavior is to **fail closed** (mark tampered, skip the issue) when
  `len(edits) > 0`, which is what the docstring claims v1 does.
- **Exploitability**: Not currently exploitable (dead code). Fix alongside VULN-802.

---

## Input #64 — LLM-written README + results dir (M / AP-A)

### Trace

`sys.argv[1]` → `parse_results(results_path)` `parse_results.py:315,373`
→ `Path(results_path) / "README.md"` `:323-324`
→ `readme.read_text()` `:329` → 12 regexes (`:56, 80, 86, 97, 101, 105, 109, 113,
116, 117, 118, 157, 184, 201, 210, 232`)
→ `find_related_files` / `discover_all_vuln_files` `iterdir` over
`results_dir/poc` and `results_dir/exploit_tests` `:134-172`
→ `json.dumps` to stdout `:374`.

### NAV gate evaluation

- **Resource ID Gate (CWE-639)** — the only identifier-shaped values are `vuln_id`
  (`VULN-\d+`, used for substring matching against filenames at `:137,144` — never
  path-composed) and `results_path`. `results_path` is **AP-C** (`_common.md`: CLI
  args are supplied by the local operator, "same privilege as running the binary").
  There is no principal to bind it to and no privilege boundary crossed → gate (a)
  is vacuous, gate (b) finds no outbound credentialed call, gate (c) finds no second
  ID. **No IDOR.**
- **Request Body Gate (CWE-915)** — no DTO, no mapper, no persistence model. The
  parsed dict is emitted to stdout. **Not applicable.**
- **Identity / security-signal spoofing** — `vulnfix_key` (`:34-43`) is an
  *idempotency* correlation key, not an authentication or trust signal; it is
  re-validated as `^[0-9a-f]{16}$` at `setup_worktree.sh:31-34` before any use as a
  path component. No outbound identity or trust header is constructed anywhere in
  this file.
- **Confused deputy** — no outbound request, no credential attachment.
- **CSRF / auth bypass / CVB** — no state-changing endpoint, no security-gating
  conditional. `if poc_dir.exists()` / `if tests_dir.exists()` gate *discovery*, not
  a security check; absence yields an empty `files` dict.
- **Mass assignment / parameter pollution** — `finding.update(detail)` at `:339`
  merges regex-extracted keys into the finding dict, but the key set is a fixed
  literal list (`location`, `root_cause`, `entry_point`, `data_flow`,
  `proposed_fix`) hardcoded at `:97-124`. The README cannot introduce new keys.
  `primary_cwe` and `vulnfix_key` are written **after** the merge (`:346-351`), so a
  README cannot pre-seed them. **SAFE.**

→ **NO-MATCH (#64)** — no NAV-class sink is reached.

### CROSS-CLASS referrals

- **CROSS-CLASS (#64, `parse_results.py:56-63,232-235`, suspected class: LOG)** —
  ReDoS surface. `table_pattern` (`:56`) chains six lazy `.+?` / `[\d,\s\w/-]+?`
  groups whose character classes overlap the trailing `\s*` separators, giving
  polynomial backtracking on a long unterminated table row from an untrusted README.
  `field_re` (`:232`) uses `([^\n|]+(?:\|[^\n|]+)*)`. Impact is confined to hanging
  the operator's own parse process (availability), not a NAV outcome.
- **CROSS-CLASS (#64, `parse_results.py:134-147,159-171`, suspected class: NAV/INJ
  path handling — referred to the path/traversal owner)** — `poc_dir.exists()` and
  `iterdir()` follow symlinks. A `poc/` entry that is a symlink out of the results
  tree is emitted verbatim as `str(f)` into `findings[].files.poc` / `.exploit_test`,
  which downstream phases read and execute as the exploit demo. There is no
  `resolve()`-and-containment check and no `is_symlink()` filter. Reachable when the
  results directory is attacker-influenced — which VULN-801 establishes.
- **CROSS-CLASS (#64, `parse_results.py:97-124` → downstream implement phase,
  suspected class: INJ / prompt-and-plan steering)** — `location`,
  `files_to_change`, and `strategy` are lifted verbatim from an untrusted README and
  become the work order that selects which files the fixer edits. Within SG-8 this
  is Gate-0 design intent (reading the report is the tool's purpose); the trust
  question of *whose* README is VULN-801.

---

## Additional sweeps (mandatory post-trace audit)

**Authorization-helper coverage across the partition.** Comparing sibling functions
per the NAV class file's structural-absence rule:

- `issue_intake.py` defines two guard-shaped helpers: `enforce_homogeneity`
  (invoked at `prompts/parse_issues.md:140`) and `reconstruct_original` (**never
  invoked**) → emitted as **VULN-802**. No other handler/helper asymmetry found.
- `parse_results.py`, `language-detect.py`, `preflight.py` define no
  authorization/authentication helpers; there is no sibling to be asymmetric with.

**`language-detect.py` — NO-MATCH (NAV).** `argv[1]` (AP-C) → `Path` → `is_file()`
manifest probes (`:68-74`) and `safe_walk_files` (`vulnhunter_fix/graph/config.py:96-133`,
read and verified: `rglob` + `is_file()` + part-based exclusion, all
`OSError`-guarded). Dispatch is a pure dict lookup into `SUFFIX_MAP` / `MANIFEST_MAP`
(`:33-63`); the resulting value is one of nine hardcoded strings emitted as JSON.
No subprocess, no import, no `eval`, no path composition from file content. The
`.git`/`node_modules` exclusion is a scan-cost filter, not a security boundary. No
NAV sink.

**`preflight.py` — NO-MATCH (NAV).** Takes no CLI input.
- `tempfile.mkdtemp(prefix=".vulnfix-probe-", dir=".")` (`:151`) creates an
  unpredictable name with `O_EXCL` 0700 semantics; the `rmtree` at `:176` targets
  exactly that handle, and `shutil.rmtree` refuses a symlinked top-level. The
  pre-planted-symlink redirect hypothesised in the recon leads **does not hold** —
  there is no glob and no predictable reused name. **SAFE (CWE-59/CWE-22).**
- All `subprocess` argv are constant lists (`:71, 90, 106, 155, 190, 199, 228, 232,
  245`); the only interpolated value is `probe_dir` (mkdtemp-generated) and `top`
  (from `git rev-parse --show-toplevel`, passed via `-C`). No shell.
- `check_backend_isolation` (`:285-296`) is a real fail-closed control: any set
  cloud-LLM env var increments `CHECKS_FAILED` → `sys.exit(1)` at `:362`. Correct.
- `_detect_in_place_root` (`:204`) uses `if "github" not in origin.lower()` — a
  substring test that accepts e.g. `https://evil.example/github/x`. It gates only
  which *local* probes run (worktree prune, clean-tree check); no credential, clone
  target, or trust decision derives from it. **Low-value; recorded as CS-802, not a
  candidate** (Gate 3: no capability gained).

**`_skill_bootstrap.py` — DESIGN-INTENT / no NAV sink.** The import-time
`os.execv(_VENV_PY, ...)` at `:49-57` is guarded by `os.path.isfile(_VENV_PY)`,
a `realpath` interpreter comparison, and a `VULNFIX_SKILL_REEXEC` loop guard. The
target path is derived entirely from `__file__` — no environment or user input
selects it. Exploiting it presupposes write access to the installed skill tree,
which `_common.md` lists under "attacker does NOT control." Matches the documented
trust boundary "Installed skill dir → interpreter"; no new capability.

---

## Code smells (mechanism without demonstrated outcome — not candidates)

- **CS-801** — `_RE_RESULTS_DIR` (`issue_intake.py:40-42`) captures `[^\s<>]+`, which
  admits `../`, leading `/`, and `%`-encoding, while `ExtractedMarkers.results_dir`
  is documented as a "results-dir **basename**" (`:53`). No basename enforcement
  exists. Every current consumer in this component treats the value as an opaque
  string or a JSON key, so Gate 3 yields no outcome today — but the identical marker
  in the sibling agent (`verify_extract.py` → `verify_resolve.py:249-252`) *is*
  path-composed, and the contract mismatch is one refactor away from being live.
  Recommend `os.path.basename` + a `^[A-Za-z0-9._-]+$` allowlist at extraction time.
- **CS-802** — `preflight.py:204` substring host check (`"github" not in origin`)
  where the rest of the codebase uses proper host parsing. No security decision
  depends on it today.
- **CS-803** — `enforce_homogeneity` (`issue_intake.py:152-158`) case-folds `owner`
  and `repo` but not `results_dir`, so two issues differing only in results-dir case
  are treated as a heterogeneous set and abort the run. Availability/consistency
  nit, not a security boundary.

---

## Coverage statement

Both assigned inputs (#64, #74) carry a disposition. Every marker field of #74 was
evaluated independently under the Resource ID Gate; the Request Body Gate was
evaluated and found inapplicable to both inputs with reasons recorded. Absent-input
analysis was performed for #74 (`body` and `edits`) and #64 (`poc/`,
`exploit_tests/`). The mandatory authorization-helper coverage audit was performed
across all four in-scope scripts. All non-assigned in-scope files were swept for NAV
sinks. No input was closed at a store boundary without enumerating its readers:
`results_dir`, `vulnfix_key`, and `finding_id` were each traced through
`intake.json` → `work.json` to their terminal consumers.
