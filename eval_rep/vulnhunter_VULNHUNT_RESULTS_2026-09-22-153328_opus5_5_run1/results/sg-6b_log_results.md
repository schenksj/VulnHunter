# SG-6b — LOG trace results (vulnhunter-fix gates / graph / delivery)

Class group: LOG (race, cache isolation, credential scope, resource exhaustion, prototype pollution, crypto, integer overflow, logic/incorrect checks).
Mode: READ-ONLY. Traversal: SEQUENTIAL-FALLBACK, file by file. Files read in full: run-gates.py, check-scope.py,
check-severity-mask.py, check-committed-test-naming.py, check-idempotency.py, anti-merge-check.py,
check-body-completeness.py, validate-finding.py, validate-fix-plan.py, validate-result.py, validate-triage.py,
validate-verification.py, validate_findings_draft.py, validate_pr_body.py, pr-body-check.py, build_graph.py,
cluster_score.py, sweep-root-causes.py, compute-completeness-tier.py, crypto-trust-chain-checkers.py,
language-detect.py, parse-tier-judgment.py, heading-sync-lint.py, prompt-lint.py, safe-phrase-sync-lint.py,
worker-preamble-sync-lint.py, _skill_bootstrap.py, worktree-reset.py, vulnhunter_fix/delivery.py,
vulnhunter_fix/graph/{__init__,build,config,fallback,query,schema}.py. I also read these for context: parse_results.py:1-120,
references/result-schema.json:90-175, references/sweep-patterns.md (pattern list), prompts/verify.md:520-552,
prompts/deliver.md:45-70,340-356, prompts/plan.md:70-76, templates/issue_body.md:100-111, SKILL.md:36,62,268.
No prototype pollution (Python only). No integer-overflow sinks (Python arbitrary-precision ints). No credential-issuing code in scope.

## Disposition summary

| Input | Disposition |
|---|---|
| #62 results/sidecars/result.json/PR+issue bodies → gates | CANDIDATE VULN-6B-01, -02, -03, -04, -05; CROSS-CLASS INJ (run-gates.py:85-91) |
| #63 target repo files → graph build/fallback/sweep/language-detect | CANDIDATE VULN-6B-06, -07, -08, -09; CROSS-CLASS NAV (config.py:122-133 symlink follow) |
| #64 CLI args (branch/ref/repo-root) | SAFE for LOG (see notes); CROSS-CLASS INJ (check-committed-test-naming.py:73-81, `--base` not flag-checked) |
| D5 GATE_ROUTING | SAFE (static table, REQUIRED_GATES fail closed at run-gates.py:300-311). Absent-input notes below (Gate 5 is dead code; Gate 3 base always `main`) |
| K37 git subprocess | SAFE for LOG (argv lists, timeouts). `_looks_like_ref` `..` clause is a no-op (check-scope.py:25). Informational |
| K38 gate subprocess | SAFE (sys.executable + fixed script path, 60s timeout, run-gates.py:231-243) |
| K39 grep re.escape | SAFE for LOG (argv list, 30s timeout, fallback.py:127-131). Related logic flaw in VULN-6B-09 |
| K40 pytest | NO-MATCH (runs the skill's own suite in REPO_ROOT, dev tool, pr-body-check.py:48-63) |
| K41 venv re-exec | SAFE (fixed `_VENV_PY`; loop guard `VULNFIX_SKILL_REEXEC`, _skill_bootstrap.py:58-78) |

---

## Candidates

#### [VULN-6B-01] Forgeable, public idempotency key picks which PR/issue receives the fix (attacker PR adopted as the fix)
- **Input**: #62 (finding location/cwe/root_cause → vulnfix-key); GitHub PR/issue bodies (gh-user)
- **Class**: CWE-345: Insufficient Verification of Data Authenticity (identity key with no author binding). Also CWE-694-style ambiguity: `|`-joined free text
- **Severity**: Medium
- **Location**: vulnhunter_fix/delivery.py:329-342 (key producer); prompts/deliver.md:53,62-66 and :343-353 (consumer: `gh pr list --state all --search "$VULNFIX_KEY in:body"` → "update that PR's body instead of creating a new one" / reopen if closed)
- **Gate 0**: Dedup is intended. Adopting an artifact written by *someone else* as the tool's own fix is not intended. The lookup has no author, label or bot-identity check.
- **Gate 1**: Reachable. deliver.md Step 3 runs on every in-place cluster delivery, and implement.md:178-180 calls compute_idempotency_key in production.
- **Gate 2a**: The key is public: templates/issue_body.md:111 embeds `<!-- vulnfix-key: … -->` in every labeled issue, and in-place mode harvests those same issues. Any GitHub user who can open a PR or issue on the repo can paste the marker into a body. The key can also be derived as sha256(location|cwe|root_cause)[:16] from the published report.
- **Gate 2b**: Nothing is sanitized. Match = "the body contains the key". check-idempotency.py:20 only checks that the marker is present. Fields are joined with `|` but can themselves contain `|`: loc="a|CWE-79", root_cause="b" and loc="a", cwe="CWE-79", root_cause="|b" give the same key.
- **Gate 3**: Without this, the attacker can only open PRs as themselves. With it, the operator's token rewrites the attacker's PR body with the tool's verified-fix narrative, the verification table and `Closes #N`. The real fix PR is suppressed (or "SOME members" triggers an operator prompt). A closed attacker PR/issue is reopened by the bot. Maintainers see the attacker's code carrying the tool's "verified" body.
- **Entry Point**: /vulnhunter-fix in-place delivery (deliver.md Step 3), fork-mode dedup (deliver.md:49-66)
- **Data Flow**: issue body marker (issue_body.md:111) → attacker copies it into their own PR body → deliver.md:347 `gh pr list --search "$KEY in:body"` → match → body update/reopen with the bot token
- **Root Cause**: The artifact identity is a content marker any author can reproduce. The dedup lookup doesn't check that the matched PR/issue was created by the tool's identity or sits on its `fix/code-quality-*` branch.
- **Exploitability**: Practical on public repos: one PR with a copied HTML comment. The damage depends on a maintainer merging on the strength of the body. Also CROSS-CLASS(NAV, CWE-639): no ownership check on the matched artifact.

#### [VULN-6B-02] Gate 6 verification-table validator fails open on malformed rows and on rows without a VULN id
- **Input**: #62 (LLM-composed PR body; the LLM can be steered by untrusted report or repo text)
- **Class**: CWE-697: Incorrect Comparison / fail-open validation
- **Severity**: Low
- **Location**: scripts/validate-verification.py:67-72 (a row whose cell count ≠ header count is silently dropped), :250-281 (column-7 caller-coverage check runs only `if vuln_id`), :258 (column 7 exempt from the citation requirement)
- **Gate 0**: No. The docstring and verify.md:552 promise the gate "fails closed on any `yes` coverage cell it cannot verify".
- **Gate 1**: Reachable. It is Gate 6, invoked by run-gates.py:184-187 and required at :213.
- **Gate 2a**: The PR body is written by the fix agent (llm-derived).
- **Gate 2b**: Two gaps. (a) A row with an extra/missing `|` is dropped, so a table with a valid header and zero parseable rows passes rc=0. (b) A row whose VULN cell doesn't match ASCII `VULN-\d+` (e.g. `VULN‑001` with U+2011, or `V-001`) skips `_check_column7`, and column 7 needs no citation (idx 6 exemption), so `yes` passes with no sidecar backing.
- **Gate 3**: A fabricated "All call sites covered? yes" / FULL verdict ships through the mechanical gate built to stop exactly that.
- **Data Flow**: pr-body.md → run-gates.py:132 → validate-verification.py:_parse_table:67-72 → validate():250-281 → rc 0
- **Root Cause**: Unparseable rows and unidentifiable rows are skipped instead of counted as errors.
- **Exploitability**: Only needs the LLM to emit a malformed row (prompt-injection or error). The impact is on the integrity of the security claims in the PR.

#### [VULN-6B-03] Sweep credits siblings as "mitigated" from the self-declared files_modified list; Gate 3 only checks one direction
- **Input**: #62 (result.json `files_modified`, llm-derived)
- **Class**: CWE-697: Incorrect Comparison (mitigation decided from a claim, not the diff)
- **Severity**: Low
- **Location**: scripts/sweep-root-causes.py:290, :308-313 (mitigated = sibling file ∈ files_modified); scripts/check-scope.py:64-70 (only `diff − allowed` is checked, `allowed − diff` never is)
- **Gate 0**: No. The REQ-SWP-006 FULL→MITIGATION downgrade is supposed to be mechanical.
- **Gate 1**: Reachable. The sweep is Phase 3c, and files_modified comes from result-schema.json:137-141 (unconstrained array of strings).
- **Gate 2a**: files_modified is written by the worker LLM.
- **Gate 2b**: Nothing checks that the listed files were actually changed. Gate 3 accepts extra, untouched entries.
- **Gate 3**: If files_modified lists every sibling-defect file, `remaining` = 0, `sweep_revised` = false and sweep_ok = "yes". The fix ships as FULL while the siblings stay unfixed and no follow-up issues are filed.
- **Data Flow**: result.json files_modified → sweep-root-causes.py:290 → :308-313 mitigated → :313 sweep_revised=False → column 8 "yes"
- **Root Cause**: Mitigation membership should be `files_modified ∩ git diff`, not the declared list.

#### [VULN-6B-04] PR-body close-reference validator misses most GitHub closing syntaxes
- **Input**: #62 (PR body; finding text from untrusted report/issue content is interpolated into it)
- **Class**: CWE-184: Incomplete List of Disallowed Inputs
- **Severity**: Low
- **Location**: scripts/validate_pr_body.py:44-47, :62-64
- **Gate 0**: No. The docstring says it checks the body "closes EXACTLY the expected set".
- **Gate 1**: Reachable. deliver.md cluster flow calls it before `gh pr create`.
- **Gate 2a**: Body text includes finding title/root cause/data flow from the report and issue (untrusted-repo / gh-user via LLM).
- **Gate 2b**: The regex only matches `closes|fixes|resolves` + `[ \t]+#N`. GitHub also closes on `close/closed/fix/fixed/resolve/resolved`, `Closes: #N`, `owner/repo#N` and full issue URLs. None of these are flagged as "extra".
- **Gate 3**: Merging the fix PR silently closes unrelated issues (for example other open vulnhunter security issues) named in injected text, which suppresses tracking of real findings.
- **Data Flow**: finding text → PR body → validate_pr_body.extract_closes (misses `fixed #12`) → ok → merge → GitHub closes #12

#### [VULN-6B-05] Crypto trust-chain transport checker: incomplete TLS denylist marks disabled verification as "approved transport"
- **Input**: #62 (fix diff produced by the LLM worker)
- **Class**: CWE-184 → drives CWE-295 misclassification
- **Severity**: Low
- **Location**: scripts/crypto-trust-chain-checkers.py:315-333 (also :305-313)
- **Gate 0**: No. The checker exists to refuse FULL tier for weak transport.
- **Gate 1**: Reachable. It feeds `crypto_trust_chain`, which compute-completeness-tier.py:131-135 consumes.
- **Gate 2b**: The denylist is only `verify=False` (exact, no spaces), `http://`, `ftp://` and `insecure_skip_verify: true`. It misses `verify = False`, `rejectUnauthorized: false`, Go `InsecureSkipVerify: true`, `ssl.CERT_NONE`, `check_hostname = False`, `NODE_TLS_REJECT_UNAUTHORIZED=0`. The lookahead `http://(?!localhost|127\.0\.0\.1)` also accepts `http://localhost.attacker.tld`. Any `https://` in the diff sets approved=true.
- **Gate 3**: A fix that disables certificate validation is reported as transport_encrypted=true, so no mitigation downgrade.
- **Data Flow**: diff → check_transport_encrypted:324-333 → TrustChainResult.transport_encrypted → completeness tier

#### [VULN-6B-06] Graph cache poisoning: in-place cache lives inside the target repo, is trusted on an attacker-computable hash, and fails open to backend=ast/confidence=high
- **Input**: #63 (target repo contents, including a tracked `.vulnhunter-fix/cache/graph.json`)
- **Class**: CWE-349/CWE-345: accepting untrusted cached data; cache isolation failure
- **Severity**: Low
- **Location**: vulnhunter_fix/graph/build.py:85-96, :326-333; schema.py:121-126 (defaults `backend="ast"`, `confidence="high"`); query.py:44 (`source_root` = attacker `root_dir`), :158-159; scripts/build_graph.py:123-127, :164
- **Gate 0**: The content-hash cache is intended. Loading a cache that the scanned repo itself ships is not.
- **Gate 1**: Reachable. plan.md:70-75 runs build_graph.py with work-dir `<repo>/.vulnhunter-fix/` in in-place mode. SKILL.md:268 creates the dir but never clears pre-existing (tracked) contents, and `.git/info/exclude` doesn't untrack committed files.
- **Gate 2a**: A contributor who lands a file in the repo controls graph.json. content_hash = sha256 over the supported-suffix source files, which the attacker knows because they authored the tree. graph.json itself isn't hashed (not a source suffix).
- **Gate 2b**: The only validity check is `content_hash` + `schema_version`. There is no provenance, no root_dir comparison, and missing fields default to high confidence.
- **Gate 3**: Forged `callers_of_sink` / edges / `confidence:"high"` flow into the triage sidecars (build_graph.py:77,89) and drive Gate 6 column 7 and sweep pass 1. The attacker can make the tool report "all call sites covered" and zero siblings for an incomplete fix. With `backend:"grep"` and `root_dir:"/"`, grep_callers_of runs `grep -r` over an attacker-chosen host path (resource exhaustion, and host `file:symbol` strings in sidecars / PR body).
- **Data Flow**: repo/.vulnhunter-fix/cache/graph.json → build.py:_load_cache_if_valid:89-96 → GraphDocument.from_dict (schema.py:124-125 defaults) → GraphQuery(doc) (build_graph.py:164; query.py:44) → callers_of → sidecar → validate-verification / sweep
- **Root Cause**: The cache is stored in attacker-writable repo space and trusted on a hash that the attacker can compute.

#### [VULN-6B-07] Quadratic ReDoS in sweep pass-2 over untrusted repo files (1 MB cap not enough)
- **Input**: #63
- **Class**: CWE-1333 / CWE-400
- **Severity**: Low
- **Location**: scripts/sweep-root-causes.py:252-256 (re.finditer of references/sweep-patterns.md:45 `execute\([\"'].*?\%s`; also `[^)]*` patterns at :34,:47,:74), plus the per-match `text[:m.start()].count("\n")` O(n·matches)
- **Gate 1**: Reachable. Phase 3c runs once per finding across the whole repo.
- **Gate 2a**: File contents come from the untrusted repo.
- **Gate 2b**: The only bound is MAX_SWEEP_FILE_BYTES = 1,000,000 (:215). There is no per-regex timeout.
- **Evidence**: The copied regex (standalone, not project code) on the synthetic line `"execute('"*n` took 0.11s at 12 KB, 1.7s at 48 KB and 27.7s at 192 KB, so it grows quadratically. Extrapolated: about 12 minutes per 1 MB file, per injection-class finding. N such files multiply that.
- **Gate 3**: A repo author can stall the operator's fix pipeline for hours (DoS).

#### [VULN-6B-08] Unbounded full-file reads in content-hash / grep-fallback walkers (no size cap; follows file symlinks)
- **Input**: #63
- **Class**: CWE-400 / CWE-770
- **Severity**: Low
- **Location**: vulnhunter_fix/graph/build.py:74-79 (`p.read_bytes()` for every source file); fallback.py:55, :100; config.py:118-133 (rglob + is_file follows file symlinks)
- **Gate 2b**: Unlike sweep (:215), these paths have no size cap. A multi-GB `*.py`, or a symlink `x.py → <large host file>`, is read fully into memory on every build_or_load (build_graph.py:127).
- **Gate 3**: The repo author exhausts the operator host's memory. CROSS-CLASS(NAV): symlinked files outside the repo are read. Only hashes and `def name(` symbols are derived, so disclosure is minimal.

#### [VULN-6B-09] Grep-backend callers_of queries the line number for `file:line` sinks → always zero callers → coverage/sweep vacuous
- **Input**: #63 / #62 (finding location `path:42`)
- **Class**: CWE-697 (logic flaw that disables a verification control)
- **Severity**: Low
- **Location**: vulnhunter_fix/graph/query.py:158-159 (`symbol.split(":",1)[-1]` → "42"); sweep-root-causes.py:176 (same); build_graph.py:54-61 (location is usually `file:line`)
- **Gate 1**: The grep backend is the default whenever ANTHROPIC_API_KEY (or any other key in config.py:24-30) is set (build.py:106-113), or graphify is missing.
- **Gate 3**: `grep -E '\b42\s*\('` finds nothing, so callers_of_sink = []. validate-verification.py:174 then accepts column-7 "yes" with just a "(no callers)" annotation, and sweep pass 1 finds no siblings. The caller-coverage control goes silently vacuous for most findings.

---

## Cross-class flags
- CROSS-CLASS (#62, scripts/run-gates.py:85-91 → check-scope.py:84-90, INJ/CWE-88): `files_modified` items (unconstrained strings, result-schema.json:137-141) are splatted after `--files-modified`. An entry `--base-ref`,`HEAD` or `--repo-root`,`/tmp/x` re-parses Gate 3 options: a `HEAD...<branch>` diff (empty) or another repo, so the scope gate passes vacuously.
- CROSS-CLASS (#64, scripts/check-committed-test-naming.py:73-81,117, INJ/CWE-88): `--base` (from `--default-branch`) is not checked for a leading `-` before `git rev-parse --verify` and `git diff "<ref>...HEAD"`. Exploitability is limited by rev-parse having to succeed first.
- CROSS-CLASS (#63, vulnhunter_fix/graph/config.py:122-133 and sweep-root-causes.py:231-249, NAV): file symlinks are followed out of the repo root.
- CROSS-CLASS (#62, validate-verification.py:99-105, NAV): citation `file` is joined to the worktree unnormalized (`../`, absolute) → file-existence and line-count oracle on the host. Low.
- CROSS-CLASS (VULN-6B-01, NAV/CWE-639): no ownership check on the PR/issue matched by vulnfix-key.

## SAFE / non-security notes (LOG)
- run-gates.py:218-228/266-271: `--result` is strictly loaded (fails closed). check-body-completeness.py:149 argparse `choices` rejects unknown tier (fails closed). anti-merge-check.py:52-60 rejects negative counts. Division by zero is guarded (:62).
- D5 absent-input: Gate 5 never fires. The `anti_merge` sidecar block is read only at run-gates.py:108, and no producer anywhere in prompts/scripts/references writes it (grep). Gate 5 is a grouping-efficiency gate, not a security control, so this is Informational.
- D5: run-gates.py:84-91 never forwards `--default-branch` to check-scope `--base-ref`, so Gate 3 always diffs against `main`. On `master`-default repos it fails closed (availability). A stale local `main` gives a wrong scope set. Informational.
- check-scope.py:25: `".." not in value.split("..",1)[0]` is always true (dead clause). Only the leading-`-` rejection is effective. Informational.
- check-severity-mask.py:23-43: normalization misses U+00AD soft hyphen, U+2062-2064, combining marks and Cyrillic/Greek homoglyphs for r/t/l. This is a style-policy mask, not a security boundary. Informational.
- validate-verification.py:210-217: the "high" confidence check compares graph callers to the worker's self-declared `callers_routed_through_fix`. It verifies a claim, not code routing (DESIGN-INTENT per REQ-GRA-020; noted). compute-completeness-tier.py:157-174 FULL signals are likewise self-attested.
- delivery.py:345-355: branch name uses 8 hex chars (32 bits) of the key. Collision is only a branch-name clash. Informational.
- cluster_score.py:76-78,140: negative `severity_breakdown` counts are accepted, and duplicate cluster names map to the first original (:140), which loses the second cluster's metadata. This only affects the recommendation ordering the operator sees. Informational.
- build.py:99-101 non-atomic cache write: concurrent readers get a JSONDecodeError → rebuild (fails safe). worktree-reset.py:98-107 check-then-reset window is local-only, no attacker. No race candidate.
- Lints (heading/prompt/safe-phrase/worker-preamble), language-detect.py, parse-tier-judgment.py, validate-{finding,fix-plan,result,triage}.py, validate_findings_draft.py: they operate on trusted skill files or only count/validate shape. No LOG sink. SAFE.
