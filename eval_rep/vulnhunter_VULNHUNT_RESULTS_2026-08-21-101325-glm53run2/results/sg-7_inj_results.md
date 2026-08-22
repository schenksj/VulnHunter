# SG-7 INJ (Injection) Trace Results

- **Partition:** SG-7 — vulnhunter-fix lint/validator scripts (`vulnhunter-fix/scripts/`)
- **Input:** #39 — CLI args to fix scripts (argparse: `--repo-root`, `--results-dir`, `--body`, paths, flag values). Trust level: **local** (requires shell on the operator workstation).
- **Method:** input-driven forward trace of #39 through all 21 in-scope scripts, plus a sink-pattern sweep of the whole `scripts/` tree to confirm no missed sink classes.
- **Sink sweep results (all of `vulnhunter-fix/scripts/`):** 0 hits for `shell=True`, `os.system`, `os.popen`, `eval(`/`exec(`/non-re.compile `compile(`; 0 hits for network APIs (`urlopen`, `requests`, `urllib`, `http.client`, `socket`); 0 hits for XML parsers (`xml.etree`, `lxml`, `sax`, `minidom`); 0 hits for SQL. All `subprocess` calls use argv-list form. **No SSRF, XXE, SQL, XSS, LDAP, SSTI, email, or file-upload sinks exist in this partition.** The only sink classes reachable from #39 are (a) local file open/write on operator-named paths and (b) argv-list `subprocess` calls.

---

## Candidates

### [VULN-SG7-001] Uncontained citation path allows arbitrary file open outside `--worktree`
- **Input**: #39 (indirect / 2nd-order: `--worktree` selects the base directory; the traversing path component comes from the PR body *file contents* the arg selects — per the partition threat model, attacker can cause scan-derived file content to be parsed)
- **Class**: CWE-22: Path Traversal (`validate-verification.py`)
- **Severity**: Low (read-only existence + line-count oracle; no content disclosure)
- **Location**: `vulnhunter-fix/scripts/validate-verification.py:99-107` (`_check_citation_exists`), reached from `:262-266`
- **Gate 0 (intended behavior?)**: Partially. Verifying that PR-body citations resolve inside the worktree is the designed purpose; reading files *outside* the worktree (via absolute paths or `../`) is not.
- **Gate 1 (reachable?)**: Yes — production. Invoked as Gate 6 by `run-gates.py` (`gate6_verification_table`, run-gates.py:184) and directly by the `/vulnhunter-fix` skill.
- **Gate 2a (attacker-controlled?)**: The path component is `CITATION_RE` group 1 (`\(([^:()]+):(\d+)\)`, :49) extracted from the PR body markdown (2nd-order: scan output / target-repo-derived content; also fully controllable by the local operator via #39 file choice).
- **Gate 2b (sanitization?)**: **None.** `p = worktree / file` (:100) has no `resolve()` + containment check. `Path("wt") / "/etc/passwd"` yields `/etc/passwd` (absolute override); `../../etc/passwd` escapes relative to the worktree. Contrast: `_load_sidecar_for_vuln` (:111) is safe because `vuln_id` is regex-constrained to `VULN-\d+` (:249, :253).
- **Gate 3 (new capability?)**: Weak. The opened file's content is never emitted — only `line <= sum(1 for _ in fh)` (:105), i.e. a boolean "file exists and has ≥ N lines" reflected in the stderr diagnostic `citation {file}:{line} does not resolve at worktree` (:265). For the local-operator attacker this is strictly less than existing shell read capability; for the 2nd-order (remote) attacker there is no feedback channel back to them. Mechanism proven, outcome marginal — borderline Code Smell.
- **Entry Point**: `validate-verification.py <pr_body.md> --worktree <path> ...` (CLI, operator/skill-invoked)
- **Data Flow**: PR body file (selected by #39 `pr_body` arg) → `validate()` reads it (:235) → `_parse_table` (:240) → row cells → `_extract_citations` (:96, regex `[^:()]+`) → `_check_citation_exists(worktree, file, line)` (:263) → `p = worktree / file` (:100) → `p.open("r")` (:104) — no containment between extraction and open.
- **Root Cause**: Citation file names taken from PR body markdown are joined to the worktree root without resolving and verifying the result stays under it.
- **Exploitability**: Trivial to trigger (craft a `(/etc/passwd:1)` citation in the PR body) but yields only an existence/line-count oracle on the operator's machine; the file content is never returned.
- **Suggested fix**: In `_check_citation_exists`, compute `p = (worktree / file).resolve()` and reject unless `p.is_relative_to(worktree.resolve())` (and reject absolute `file` values) before opening.

---

## SAFE dispositions (input #39, INJ-class sinks only)

1. **Operator-named file reads (design intent; no new capability for a local executor who already has shell read):**
   - `validate-finding.py:37` — argv path → `Path(path).read_text()` → JSON schema validation only.
   - `validate-fix-plan.py:52` — same pattern; schemas loaded from the script's own `REPO_ROOT` (:24-26), not from args.
   - `validate-result.py:41` — same pattern.
   - `validate-triage.py:37` — same pattern.
   - `validate_findings_draft.py:139` — same pattern.
   - `validate_pr_body.py:107` — body read; `--expected-issues` digit-validated by `_parse_issue_list` (:84-93, `token.isdigit()`), used only in set arithmetic.
   - `check-body-completeness.py:102` — `--body` read; `--kind/--tier/--sweep-ran` are `choices=`-constrained; `--enforce-strings/--forbid-strings` used only in substring membership tests (:129, :135); headings matched via `re.escape`d hardcoded constants (:88) — no regex injection/ReDoS from args.
   - `check-idempotency.py:26` — `--body` read; regex-only checks.
   - `compute-completeness-tier.py:59,65` — `--diff/--plan/--result` reads (or stdin); all regexes hardcoded, input only ever the match target.
   - `crypto-trust-chain-checkers.py:120` — `--diff` read; `--repo-root` is unused (:354, "currently unused; reserved"); `--emit-sidecar` only becomes a JSON field value (:367). Regex terms come from in-repo trusted YAML and are `re.escape`d (:155).
   - `parse-tier-judgment.py:96` — `--in` read (or stdin).
   - `pr-body-check.py:103` — `--body` read / `--body-stdin`; body content flows only into narrow regexes (:44-45).
   - `language-detect.py:124` — `--repo-root` → `is_dir` + suffix-only walk via `safe_walk_files` (`vulnhunter_fix/graph/config.py:96`); file *contents* never read.
   - `prompt-lint.py:40-44` — `--prompts-dir` names a directory; only fixed hardcoded filenames are read beneath it.
   - `cluster_score.py:157` — clusters path read → pure computation → `json.dump` to stdout.
2. **Command-injection surface (argv-list subprocess, no shell, local trust):**
   - `check-committed-test-naming.py:55-57` — `subprocess.run(["git", "-C", repo_root, *args])`, list form, no shell. `--base` values must first survive `git rev-parse --verify --quiet <cand>` (:80) before being used in `git diff ... {ref}...HEAD` (:117); option-shaped (`-`-prefixed) values fail the rev-parse gate, and ref names cannot carry `../..` semantics. Even a successful injection would only re-execute git with the operator's own privileges — the local attacker already has arbitrary command execution.
   - `check-scope.py:55-58` — list-form subprocess **with an explicit flag-injection guard**: `_looks_like_ref` (:23-25) rejects `-`-prefixed and malformed values, enforced at :39-44 before the `git diff` call. Cited defense.
   - `pr-body-check.py:53-63` — `_run_suite` runs a **fixed** argv list (`pytest --tb=no -q --cov=...`); no #39-derived value reaches `cmd`. `--body` feeds regexes only.
3. **File-write sink (design intent):**
   - `parse-tier-judgment.py:117-123` — `--sidecar-out` write: the operator (already holding shell) chooses the destination; the payload is `json.dumps`-serialized (structure-safe text). The 2nd-order content attacker cannot choose the destination — only the operator can. No arbitrary-write capability beyond what the operator directs.

## NO-MATCH (input #39 does not reach INJ sinks)

- **#39 → anti-merge-check.py** — all args are `type=int` (plus a boolean flag); pure arithmetic over counts; no file, subprocess, URL, or eval sinks.
- **#39 → heading-sync-lint.py** — takes no CLI arguments at all (`main()` ignores argv); reads only fixed in-repo paths. #39 never enters.
- **#39 → safe-phrase-sync-lint.py** — no CLI arguments; reads two fixed in-repo files.
- **#39 → worker-preamble-sync-lint.py** — no CLI arguments. (Note: the `SYNC:<source>:<block>` sentinel at :35 allows `/`/`..` in `source_name`, which is joined at :103 — but that value comes from the repo's own `prompts/worker_agent_common.md` (maintainer-controlled, fixed path), not from #39; modifying it presumes repo write access = code execution.)
- **#39 → issue_intake.py** — library module, no CLI/argv surface; pure regex + SHA-256 functions, no sinks.

## CROSS-CLASS

- **CROSS-CLASS (#39 2nd-order, `check-severity-mask.py:101`, suspected class: LOG)** — the violation diagnostic echoes the raw *line content* of scanned files (`{line_content!r}`) to stderr; that content is 2nd-order scan output. Log-injection-shaped echo (CWE-117 territory) — LOG agent to disposition.
- **CROSS-CLASS (#39 2nd-order, `validate-verification.py:268` (also :216, :225), suspected class: LOG)** — PR-body cell contents and caller lists are echoed into stderr diagnostics. LOG agent to disposition.
- **CROSS-CLASS (#39, various, suspected class: LOG — aggregate, minimal)** — operator-supplied path args are interpolated into stderr diagnostics across the validators (e.g., `validate-finding.py:39`, `check-body-completeness.py:104`, `check-idempotency.py:28`, `cluster_score.py:159`). Local-trust input echoed to the operator's own terminal; noted for completeness only.
- No CROSS-CLASS (NAV) findings: no outbound HTTP/headers, no redirects, no request bodies, no resource-ID authorization flows in this partition (CLI scripts, auth = NONE by design — see partition threat model).

## Second-order note for SG-6 aggregation

- `issue_intake.py:56-83` extracts `results_dir` (`_RE_RESULTS_DIR`, `[^\s<>]+`) from GitHub issue bodies and returns it to callers; the consumers are prompt-layer (`prompts/parse_issues.md` `python3 -c` snippets), outside this partition's file scope. No in-module sink; flagged so the SG-6 trace (file contents / issue-body inputs) can follow it.

## Absent-input analysis (mandatory)

- **Argparse fail-closed:** every scoped script uses `required=True` and/or `choices=` for gating args; omitted/malformed args exit non-zero with a usage error (e.g., `validate-finding.py:65-67` rc 64; `check-body-completeness.py` required args). No `if (param) { validate(); }` without `else { deny(); }` patterns.
- **validate-verification.py optional args** (`--sidecars-dir`, `--result` default None): absence fails **closed** — a missing sidecar makes any `yes` column-7 cell an error (:155-156); a missing result yields an empty routed set so the strict caller match fails (:208-217). The comment at :270-281 documents the prior fail-open bug and its fix (peer review re-review blocker #3). Verified current code fails closed.
- **check-committed-test-naming.py `--base` fallback (:91-111):** when no base ref resolves (shallow/detached clone), the gate degrades to a HEAD-only scan, prints a loud WARNING, and returns rc 0 — a documented fail-open *coverage* degrade (scaffolds committed in earlier branch commits go undetected). **Not recorded as CVB:** the gate polices the delivery agent's own output, not a boundary protecting an asset from the defined attacker (local executor = the gated actor); no external trust boundary is crossed, and the production orchestrator (`run-gates.py`) supplies refs. Recorded here for Phase 2b visibility.
- **anti-merge-check.py advisory default:** exits 0 even when `allowed:false` unless `--strict`. The production caller passes `--strict` (`run-gates.py:111-115`), so the advisory default is not the delivery-gating path. Documented dual-mode design (docstring :17-24).

## Completeness check

All 21 in-scope scripts were read in full and every use of input #39 within them traced to a sink or to termination. Dispositions recorded: 1 CANDIDATE, SAFE (grouped by sink pattern across 15 scripts), 5 NO-MATCH, 3 CROSS-CLASS (LOG) entries, 1 second-order note. No input in the partition inventory is left without a disposition.
