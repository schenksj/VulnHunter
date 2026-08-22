# SG-6 INJ (Injection) Trace Results

Partition: vulnhunter-fix core (delivery, graph, gates, clone) — inputs #38–#42.
Class group: INJ (SQL, command, path traversal, SSRF/URL injection, XSS, open
redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload).

Trust model recap (from partition): #38 = 2nd-order (attacker-influenced iff a
third party controlled the scanned repo), #39–#41 = local (requires shell on
operator workstation), #42 = remote GitHub API content. No entry point
enforces/binds/authorizes an inbound caller (NAV group owns that posture).

## Disposition summary

| # | Input | Disposition |
|---|-------|-------------|
| 38 | Findings/PR-body/verification JSON files | CANDIDATE ×2 (VULN-1, VULN-2); SAFE for remaining paths; 1 DESIGN-INTENT; 1 CROSS-CLASS(LOG) |
| 39 | CLI args to fix scripts (`--repo-root`, `--results-dir`, `--graph`, `--body`, ...) | SAFE / DESIGN-INTENT (local trust; no new capability) |
| 40 | collaborators.json (`fork_full`, `user`, `role`) | SAFE / DESIGN-INTENT |
| 41 | Repo URL arg → `OWNER_REPO` | SAFE / DESIGN-INTENT |
| 42 | GitHub API responses via `gh` | SAFE (feeds #38 paths; covered by VULN-1) |

Coverage note: every sink in the assigned file scope was enumerated via grep
for `subprocess`/`shell=True`/`eval`/`exec`/file-IO path construction. All
subprocess calls in scope are argv-list form (zero `shell=True`). Content-
derived path joins exist at exactly two sites (VULN-1, VULN-2).

---

## Candidates

### [VULN-1] Path traversal / absolute-path acceptance in PR-body citation resolution
- **Input**: #38 — PR body file (2nd-order: PR body is assembled by the fix
  pipeline from scan-output-derived finding data; the partition threat model
  states the scanned-repo controller controls PR-body JSON/markdown content)
- **Class**: CWE-22 (Path Traversal) — INJ
- **Severity**: Low
- **Location**: vulnhunter-fix/scripts/validate-verification.py:103 (sink),
  :96 (extraction), :99-107 (check)
- **Gate 0 (intended behavior?)**: No. The validator's documented design
  (docstring line 8: "Cited files exist at the worktree path") is to scope
  citations to the worktree. Accepting `../` sequences and absolute paths
  (a leading `/` makes `worktree / file` absolute, discarding the worktree
  prefix) defeats that scoping — not a designed feature.
- **Gate 1 (reachable?)**: Yes — production. Routed as Gate 6 by
  run-gates.py:184-187 (`GATE_ROUTING["gate6_verification_table"]`); invoked
  from prompts/verify.md:531 and required by prompts/deliver.md:485 ("All
  seven gates must report pass: true") before every `gh pr create`.
- **Gate 2a (attacker-controlled?)**: The citation `file` value is extracted
  from the PR body's verification-table cells via
  `CITATION_RE = re.compile(r"\(([^:()]+):(\d+)\)")` (validate-verification.py:49).
  PR body content derives from finding data produced by scanning the target
  repo (#38, 2nd-order per partition threat model) and is rendered by the
  LLM-driven deliver phase — attacker-steerable under the stated model.
- **Gate 2b (sanitization?)**: None. The regex excludes only `:`, `(`, `)`.
  `/`, `..`, and a leading `/` all pass. There is no resolution or
  containment check (`file` is joined to `worktree` without verifying the
  result stays under it). Sanitizer-sink match: FAIL (no sanitizer present).
- **Gate 3 (new capability?)**: Two concrete gains: (1) **Honesty-gate
  bypass** — a fabricated `yes` cell citing e.g. `(../../../../etc/passwd:1)`
  or `(/etc/passwd:1)` passes REQ-GRA-012 validation by resolving a file
  outside the worktree, weakening the verification-table integrity control
  that blocks fabricated verification claims; (2) a blind file-existence +
  line-count oracle on the operator's machine via distinct outcomes
  ("citation does not resolve" vs. pass). No file content is disclosed.
- **Entry Point**: fix-skill delivery/verify phases → `run-gates.py --pr-body
  ... --worktree ...` → Gate 6 → validate-verification.py.
- **Data Flow**: scanned repo content → scan findings (#38) → deliver-phase
  PR body (verification-table cells) → run-gates.py `_build_gate6_invocations`
  (run-gates.py:132-137, passes `--worktree`) → validate-verification.py
  `validate()` :235 reads body → `_extract_citations` :96 →
  `_check_citation_exists` :99-107 → `p = worktree / file` :103 →
  `p.open("r")` :104 — unsanitized read outside the worktree.
- **Root Cause**: `_check_citation_exists` joins an unvalidated,
  body-derived path component onto the worktree root without rejecting
  absolute paths or `..` traversal, and without resolving + prefix-checking
  the result.
- **Exploitability**: Requires the 2nd-order precondition (attacker
  controlled the scanned repo and steered PR-body cell content) or a
  dishonest worker whose fabricated citation needs to pass. Exploit is a
  single string in a table cell; outcome is gate bypass + trivial oracle.
  Fix: reject `Path(file).is_absolute()` and verify
  `(worktree / file).resolve()` is relative to `worktree.resolve()`.

### [VULN-2] Path traversal in triage-sidecar lookup via unconstrained `vuln_id`
- **Input**: #38 — `*_result.json` files in the results dir (2nd-order scan
  output consumed as input)
- **Class**: CWE-22 (Path Traversal) — INJ
- **Severity**: Low
- **Location**: vulnhunter-fix/scripts/sweep-root-causes.py:146 (sink
  `path = triage_dir / f"{vuln_id}.json"`), :283 (taint source
  `finding.get("vuln_id", "")`)
- **Gate 0 (intended behavior?)**: No. The design is to load
  `<work-dir>/triage/<VULN>.json` (docstring :140); traversal via a crafted
  `vuln_id` is not intended.
- **Gate 1 (reachable?)**: Yes — production. Invoked at prompts/sweep.md:23
  and prompts/verify.md:511; runs "between validation and delivery for every
  VERIFIED finding" (references/remediation-rigor.md:119).
- **Gate 2a (attacker-controlled?)**: Weak-to-moderate. `vuln_id` in
  result.json is written by the fix worker, normally copied from finding IDs.
  Under the partition threat model the scanned-repo controller influences
  finding content that steers worker output (LLM-mediated), so indirect
  control exists; direct control requires a hostile/corrupted result.json in
  the work dir. Recorded per the "trace reached a dangerous effect" rule;
  Phase 2b may weigh the indirect chain.
- **Gate 2b (sanitization?)**: None at the sink. Notably,
  references/result-schema.json:103 defines `vuln_id` as only
  `{"type": "string", "minLength": 1}` — the sibling schemas
  (finding-schema.json:12, triage-schema.json:18, fix_plan-schema.json:20)
  all enforce `^VULN-\d+$`, so the one consumer that builds a filesystem
  path from this field is the one field the schema leaves unconstrained.
- **Gate 3 (new capability?)**: Blind arbitrary-`*.json` read relative to
  the triage dir (contents parsed as JSON; only `sink_symbol` is consumed
  downstream, and it flows into `re.escape`d grep patterns —
  fallback.py:119 — so no injection beyond the read). Compared to baseline:
  an attacker controlling result.json already controls the `sink_symbol`
  fallback field (sweep-root-causes.py:286) and thus the same sweep outcome
  directly; the *new* gain is only the file-read/parse-success oracle.
- **Entry Point**: fix-skill verify/sweep phase → `sweep-root-causes.py
  --results-dir ... --triage-dir ...`.
- **Data Flow**: `*_result.json` (2nd-order, #38) → `_load_results`
  (sweep-root-causes.py:121-134) → `finding.get("vuln_id")` :283 →
  `_load_triage_sidecar(triage_dir, vuln_id)` :283 → `triage_dir /
  f"{vuln_id}.json"` :146 → `path.read_text()` :150 — unsanitized read.
- **Root Cause**: Filesystem path built by string interpolation of a JSON
  field that the result schema does not pattern-constrain.
- **Exploitability**: Low — requires influence over result.json `vuln_id`
  and yields only a blind `.json` read. Fix: validate `vuln_id` against
  `^VULN-\d+$` before the join (mirroring the sibling schemas), or add the
  pattern to result-schema.json and validate before sweep.

---

## Per-input detail

### #38 — Findings/PR-body/verification JSON files (2nd-order)

Traced forward from parse_results.py:329, build_graph.py:145, sweep-root-
causes.py:125/150, validate-*.py, pr-body-check.py:103, run-gates.py:224.

- **CANDIDATE** VULN-1 (validate-verification.py:103, CWE-22) — above.
- **CANDIDATE** VULN-2 (sweep-root-causes.py:146, CWE-22) — above.
- **SAFE** — parse_results.py: README content → regex extraction → JSON to
  stdout. `compute_vulnfix_key` (parse_results.py:34-43) SHA-256-hashes
  tainted strings. `find_related_files`/`discover_all_vuln_files`
  (:129-173) build paths only from directory iteration, not content. No INJ
  sink in the file; output is consumed by the prompt layer.
- **SAFE** — build_graph.py:145 findings JSON → `_sink_symbol_from_finding`
  (:46-61) → `GraphQuery.callers_of`/`blast_radius`. AST path is pure
  dict/string lookup (query.py:150-268). Grep path reaches a subprocess sink
  (fallback.py:127-131) but the symbol passes through `re.escape`
  (fallback.py:119) and argv is a list — sanitizer verified by reading the
  source (option (a)): the pattern is `rf"\b{re.escape(symbol_name)}\s*\("`,
  always begins with `\b` so it cannot be misread as a grep option, and
  `re.escape` neutralizes regex metacharacters. Sidecar write path
  (build_graph.py:173) is regex-constrained (`VULN_ID_RE` :39, `m.group(0)`)
  so no write-path traversal.
- **SAFE** — validate-result/findings-draft/fix-plan/triage/finding.py:
  jsonschema validation only; the only path join
  (validate-fix-plan.py:35-36) iterates a hardcoded sibling tuple.
- **SAFE** — pr-body-check.py:103: body → claim regexes (numbers) compared
  to suite stats. No sink.
- **SAFE** — run-gates.py: result.json fields (`completeness_tier`, `status`,
  `files_modified`, `test_file`, `sweep_ran`) flow as argparse argv values to
  gate scripts (:71-95, :293). All downstream uses are set membership
  (check-scope.py:65-69) or string comparison; `branch`/`base-ref` are
  guarded by `_looks_like_ref` (check-scope.py:23-25). No shell, no path
  construction from these values.
- **SAFE** — check-body-completeness.py / check-severity-mask.py /
  check-idempotency.py / anti-merge-check.py / validate_pr_body.py /
  compute-completeness-tier.py / cluster_score.py /
  crypto-trust-chain-checkers.py / parse-tier-judgment.py: bodies and JSON
  flow into regex matching, string comparison, and JSON serialization only.
  parse-tier-judgment.py:119 writes to a CLI-provided path (#39).
- **SAFE** — issue_intake.py: markers extracted from GitHub issue bodies
  (#42-adjacent) are regex-bounded (`[0-9a-f]{16}`, `VULN-\d{3}`,
  `[^\s<>]+`) and used for homogeneity matching, not path or command
  construction.
- **DESIGN-INTENT** — delivery.py `render_residual_risk_section` /
  `render_pr_body_with_residuals` / `render_verification_table`: tainted-
  derived strings are rendered into PR-body Markdown that is published via
  `gh pr create` (prompts/deliver.md:147-160). Quoting scanned-repo-derived
  finding text in the remediation PR is the tool's core purpose (Gate 0);
  the renderer is GitHub's own Markdown pipeline (outside the audited
  codebase), which sanitizes scripts/`javascript:` URLs. No HTML/email/SSTI
  sink exists in the audited code.
- **CROSS-CLASS (LOG)** — #38 → run-gates.py:295/314: gate stderr (containing
  PR-body-derived diagnostics) is embedded in the stdout JSON
  (`outcomes[key] = {"rc":..., "stderr":..., ...}`) consumed by the skill
  prompt — a log/prompt channel carrying 2nd-order content. Secondary:
  check-scope.py:71-77 prints repo-derived diff filenames to stderr. Suspected
  class: LOG (log injection / unsanitized content in operator-facing output).

### #39 — CLI args to fix scripts (local)

- **SAFE / DESIGN-INTENT** — All sinks are `Path()` operations and
  argv-list subprocess calls driven by the local operator, who already holds
  a shell (Gate 3: no new capability; Gate 0: choosing which repo/results to
  operate on is the feature). Guards verified where present:
  - check-scope.py:23-25 `_looks_like_ref` rejects flag-like refs before
    `git diff` (argv list, :55-59).
  - worktree-reset.py:55-57 `_looks_like_sha_or_ref` + :60-86
    `_unsafe_worktree_reason` (refuses non-linked-worktree roots) +
    `--` terminator (:107) before `git reset --hard`.
  - preflight.py: all subprocess argv are fixed commands
    (`git --version`, `gh --version`, `claude --version`, `git init` probe).
  - pr-body-check.py:53-63: fixed pytest argv via `shutil.which`.
  - build_graph.py / sweep-root-causes.py / parse-tier-judgment.py: paths
    used only for their own file I/O.
  - install.sh / uninstall.sh / bin/install_codex.sh: fixed destination
    names under `$HOME` with empty-HOME guards (install.sh:6-9,
    uninstall.sh:7-10, bin/install_codex.sh:4-7); no user-controlled
    interpolation anywhere — installer triage clean.
- **Note (no finding)**: setup_worktree.sh accepts an optional 3rd
  positional `base_branch` that reaches `git fetch origin "$B:$B"` and
  `git worktree add` (:107-109) without a leading-`-` check. Exploitation
  requires the local caller to pass a flag-shaped value — same trust as
  running git directly; the two required args are sanitized
  (KEY: `^[0-9a-f]{16}$` :32-35; SLUG: `[a-z0-9-]` :46-51).

### #40 — collaborators.json → `fork_full`, `user`, `role` (local file)

- **SAFE / DESIGN-INTENT** — clone_repo.sh:68-91: values are passed through
  argv to `gh api` via `subprocess.run([...])` (:80-88) — no shell, and the
  single-quoted heredoc passes values via `sys.argv` so no Python-source
  injection (documented at :64-67). `user`/`role` interpolations live inside
  the gh API URL path (`repos/{fork_full}/collaborators/{user}`); a crafted
  `user` could in principle alter the API path, but the file is operator-
  local config and adding collaborators is the feature (Gate 0) — the
  operator can already run `gh api` directly (Gate 3: no new capability).
  `role` is scoped to `-f permission=<role>` form data.

### #41 — Repo URL arg → `OWNER_REPO` (local)

- **SAFE / DESIGN-INTENT** — clone_repo.sh:8/27: `REPO_URL` → sed strip →
  `OWNER_REPO` used only in quoted argv (`gh repo fork "$OWNER_REPO"` :44,
  `gh repo edit "$FORK_FULL"` :55-58) and in clone URLs that hardcode the
  host prefix `https://github.com/` (:96, :108). RFC 3986 dot-segment
  removal cannot escape a fixed authority, so the clone host cannot be
  redirected; `REPO_NAME`/`FORK_REPO_NAME` only name the local clone target
  directory under the operator-chosen `TARGET_DIR`. Choosing which repo to
  clone is the feature (Gate 0). Note: `$FORK_TARGET` is unquoted at :44
  (intended two-word `--org X` split) — word-splitting could inject extra
  `gh repo fork` flags, but only from a local `--fork-org` value; same trust
  as invoking gh directly.

### #42 — GitHub API responses via `gh` (remote)

- **SAFE** — clone_repo.sh:50: `FORK_FULL="$(gh api user --jq '.login')/..."`
  — the login is the authenticated operator's own GitHub login (GitHub-
  constrained character set), then used in quoted argv gh calls and the
  hardcoded-host clone URL (see #41). Other gh outputs (issue/PR bodies,
  labels) are written to body/result files that reduce to the #38 traces
  above (gate scripts are pure regex; the PR-body path lands on VULN-1's
  sink, already recorded). issue_intake marker extraction is regex-bounded.
  No URL-construction, header-construction, or command sink consumes raw gh
  output in the audited scripts.

---

## Absent-input analysis (mandatory)

Security-relevant conditional blocks checked for fail-open on missing input:

- run-gates.py `--result` missing/corrupt → `GateInputError`, exit 2
  (run-gates.py:266-271). **Fails closed.**
- run-gates.py `--sidecar` missing → `{}` (best-effort by design); Gate 6
  compensates: a 'yes' column-7 cell with no sidecar is an error
  (validate-verification.py:155-156) and a sidecar with no callers fails
  unless annotated '(no callers)' (:174-179). **Fails closed.**
- check-scope.py empty `files_modified` → exit 1 with explicit error
  (check-scope.py:30-38). **Fails closed.**
- sweep-root-causes.py `--graph` missing/unparseable → `sweep_incomplete`,
  exit 3 (:268, :361-368). **Fails closed.**
- sweep-root-causes.py `--triage-dir` absent (or sidecar missing) → sink
  falls back to a `file_path:cwe` placeholder "that never matches"
  (:283-287) → Pass-1 silently anchors nothing. **Fail-open degradation**
  of the sweep honesty gate (documented as SCH-5 design). Not a CVB — no
  auth/session/CSRF block is involved — but a 2nd-order attacker who keeps
  a finding's sidecar from being written gets a weaker sweep and a fuller
  tier. Flagged for the LOG/honesty reviewer's attention.
- check-committed-test-naming.py unresolvable base → HEAD-only scan with a
  loud warning (:85-111). Fail-open with warning; documented degradation.
- clone_repo.sh missing collaborators.json → block silently skipped (:62).
  Config-dependent; not security-critical.

No Conditional Validation Bypass findings: no authentication, session,
CSRF, or rate-limiting blocks exist in this partition's code paths.

## Notes

- **Indirect dispatch (partition Step 1c)** —
  vulnhunter_fix/graph/fallback.py:25-31 `CALL_PATTERN_LANG`: the dict key is
  `language_for_path(path)` (config.py:73-74), which maps a fixed suffix set
  (config.py:35-45) to fixed strings. The regexes themselves are hardcoded;
  scanned-repo content selects only among the five fixed keys. **Verified
  benign.**
- **Dependency boundary** — graphifyy/jsonschema are third-party;
  first-party callers pass only `Path` lists / validated dicts into them.
  `_skill_bootstrap.py:49-57` `os.execv` is an interpreter swap to the
  bundled venv python with a fixed path — no code swap.
- **Sanitizer verification method** — Gate 2b option (a) used throughout:
  sanitizer sources were read directly (`re.escape` at fallback.py:119;
  regex-bounded IDs at build_graph.py:39/67, issue_intake.py:34-42;
  slug sanitization at setup_worktree.sh:46-51). No defense was assumed
  from training knowledge alone.
