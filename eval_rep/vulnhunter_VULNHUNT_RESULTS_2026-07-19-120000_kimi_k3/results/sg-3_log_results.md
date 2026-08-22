# SG-3 LOG-Class Trace Results

Class group: race conditions, cache isolation, credential scope, resource
exhaustion, prototype pollution, crypto issues, integer overflow (plus
deserialization, CWE-532, and other LOG-pattern sinks per phase2_class_log.md).

Target: `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-fix/` (scripts/*.py,
vulnhunter_fix/delivery.py, vulnhunter_fix/graph/*, _skill_bootstrap.py,
clone_repo.sh via input #21).

## Per-Input Dispositions

### Input #19 — CLI argv (`args.*`, operator/skill trust)

**NO-MATCH (LOG)**

Traced every argparse consumer in scope (preflight.py, run-gates.py,
build_graph.py, worktree-reset.py, check-scope.py, check-committed-test-naming.py,
anti-merge-check.py, compute-completeness-tier.py, pr-body-check.py,
validate-*.py, cluster_score.py, sweep-root-causes.py, parse-tier-judgment.py,
validate_pr_body.py). argv values reach:

- subprocess argv lists (git/gh/pytest) — INJ class, other agent's partition.
- Filesystem paths — NAV class.
- `--retry-number` (type=int) → JSON log entry only; Python bigint, no overflow.
- anti-merge counts (type=int, negative values rejected at
  anti-merge-check.py:52-60 before ratio division) — no integer-overflow or
  logic bypass; split=0 handled as ratio 1.0 by design (REQ-GAT-006 semantics).

No LOG-class sink (crypto, deserialization, allocation-size, regex-on-argv,
rate counter, cache key, credential artifact) is reachable from argv.

### Input #20 — Findings/results JSON (`payload`, LLM-produced, attacker-influenceable)

**NO-MATCH (LOG)**

Traced field values through every consumer named in the partition:

- build_graph.py:145-174 — `vuln_id` is regex-constrained (`VULN_ID_RE`,
  `VULN-\d+`, build_graph.py:39,67-70) before use as a sidecar filename;
  `sink_symbol`/`location` flow to `GraphQuery.callers_of` →
  `fallback.grep_callers_of` where the symbol is `re.escape`'d
  (fallback.py:119) and passed as an argv-list element (no shell). No LOG sink.
- parse_results.py — all regexes over README content are linear-time
  (lazy quantifiers, no nested-quantifier overlap in `table_pattern`,
  `SMELL_HEADING_RE`, smell field regexes); no catastrophic backtracking.
  `compute_vulnfix_key` uses SHA-256 (non-security idempotency marker —
  not a confidentiality/integrity control). No LOG sink.
- sweep-root-causes.py:116-150 — result JSONs / triage sidecars feed
  `sink_symbol` into the same `re.escape`d grep path; pass-2 patterns come
  from the operator-shipped `references/sweep-patterns.md` (not attacker
  data), and pass-2 file reads are capped at `MAX_SWEEP_FILE_BYTES = 1 MB`
  (sweep-root-causes.py:215,244). No ReDoS from attacker data; no unbounded
  read.
- cluster_score.py:157 — `severity_breakdown` counts go through `int(count)`
  (cluster_score.py:77); Python bigint arithmetic, no overflow; list sizes
  bounded by the pipeline-produced file. No CWE-400 sink of security
  significance (local CLI, memory proportional to input file size).
- validate-finding/result/triage/fix-plan — payload validated against fixed,
  locally-shipped jsonschema schemas; schema itself is not attacker-controlled.
  `json.loads` only — no pickle/yaml.load/marshal anywhere in scope.
- validate-verification.py — citation regexes linear; `_check_citation_exists`
  counts file lines (bounded by file size); fails closed on unverifiable
  'yes' cells.
- worktree-reset.py / delivery.py — SHA-256 idempotency keys, constrained
  branch-name charset (`compute_masked_branch_name`, delivery.py:345-355).
  No LOG sink.

### Input #21 — collaborators.json / config.json (operator trust)

**DESIGN-INTENT (21)**

- collaborators.json `role` → `gh api repos/{fork}/collaborators/{user} -f
  permission={role}` (clone_repo.sh:73-91). The operator grants chosen
  collaborators access to the operator's own private fork — the feature's
  entire purpose; not reachable from semi-trusted findings data (per the
  partition threat model, #21 is operator-side and pure operator-misuse is
  DESIGN-INTENT). Partition rule applied: handling is argv-list subprocess
  (no shell), and the values never come from input #20.
- config.json — `ssl_verify: true`; no hardcoded secrets/keys; retry/timeout
  counters are operator policy. No LOG finding.

## Class-Wide Sweep (absent-input + pattern grep)

- **Crypto**: No MD5/SHA1-for-security, DES/RC4, hardcoded keys, insecure
  RNG, or disabled TLS verification in production scope. `hashlib.sha256`
  used only for non-security idempotency/content addressing. Grep hits for
  `verify=False` are the crypto checker's own *denied-pattern list*
  (crypto-trust-chain-checkers.py:318) and tests.
- **Deserialization**: json.loads exclusively. No pickle/yaml.load/eval/exec.
- **Race conditions**: Only theoretical local-FS TOCTOU —
  (a) worktree-reset.py check-then-act between `_unsafe_worktree_reason`
  (worktree-reset.py:60-86) and `git reset --hard` (line 107);
  (b) non-atomic graph cache write (build.py:99-101) with concurrent
  `build_or_load`. Both eliminated at Gate 2a/Gate 3: the threat model gives
  the attacker no local filesystem access, and a torn cache read falls back
  to a rebuild on JSONDecodeError (build.py:88-91) — no new capability.
- **Fork-visibility window** (clone_repo.sh:44-55, fork → mark private):
  no disclosure — GitHub forces forks of private repos to be private; public
  sources are already public. No new capability (Gate 3).
- **Cache isolation**: graph cache keyed on full source-content SHA-256 over
  sorted paths+bytes plus schema_version (build.py:63-96), stored per
  operator-chosen work-dir. No cross-repo key sharing, no user-controlled
  key concatenation.
- **Fail-closed (absent-input) checks**: run-gates.py loads `--result`
  strict (run-gates.py:267-271); validate-verification fails closed on 'yes'
  cells it cannot verify (validate-verification.py:270-281); worktree-reset
  refuses main-worktree/non-root paths; preflight + build.py refuse AST mode
  when cloud-LLM env vars are set (config.py:64-70, build.py:106-113 —
  isolation fails closed to grep). No conditional-validation bypass found.
- **Resource exhaustion**: pass-2 sweep capped at 1 MB/file; subprocess
  timeouts everywhere (git 120 s, grep 30 s, gates 60 s, pytest 300 s);
  no unbounded allocation driven by attacker-influenceable values.
- **CWE-532 (sensitive data in logs)**: preflight prints only the *names* of
  set cloud-LLM env vars (preflight.py:287-294), never values. retry_log.jsonl
  records worktree paths/SHAs/file names — no secrets.
- **Prototype pollution / integer overflow**: N/A (Python; bigint).

## Summary

| Input | Disposition |
|---|---|
| #19 CLI argv | NO-MATCH (LOG) |
| #20 Findings/results JSON | NO-MATCH (LOG) |
| #21 collaborators.json / config.json | DESIGN-INTENT |

**Zero LOG-class candidates.** No CROSS-CLASS flags from this agent beyond
what the partition already routes to INJ/NAV agents (argv→subprocess,
findings-field→subprocess/path flows were noted but belong to those
partitions' class lists).
