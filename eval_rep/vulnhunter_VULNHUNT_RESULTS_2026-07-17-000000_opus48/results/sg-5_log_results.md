# SG-5 — LOG class results (App 3: vulnhunter-fix)

Class group: Race, cache/state isolation, credential scope, resource exhaustion,
prototype pollution, crypto, integer overflow. Read-only scan.

No LOG-class CANDIDATES. Two cross-class (INJ) items flagged. Details per input below.

## Dispositions

| # | Disposition | Notes |
|---|-------------|-------|
| 40 | NO-MATCH | build_graph `--repo-root/--work-dir/--findings` are operator CLI paths, `.resolve()`+`is_dir` checked. No crypto/race/DoS sink. (Path traversal, if any, is NAV — but operator-run, design-intent.) |
| 41 | SAFE | Findings `location`→`_sink_symbol_from_finding`→`grep_callers_of` is `re.escape`'d + argv-list (no ReDoS, no shell). `compute_vulnfix_key` SHA-256[:16] is an idempotency marker, not a security control → design-intent crypto. |
| 42 | SAFE | `_content_hash` walks+reads repo bytes = core purpose of a graph builder (Gate 0). SHA-256 cache key not security-sensitive. `grep_callers_of` `re.escape` + argv. `pass2_pattern` byte-capped (`MAX_SWEEP_FILE_BYTES=1MB`) + dir-excludes → bounded. No unbounded/ReDoS DoS. |
| 43 | SAFE | parse_results regexes (`table_pattern`, section/detail, smell field_re, `SMELL_HEADING_RE`) reviewed for catastrophic backtracking: lazy quantifiers with literal delimiters and disjoint/pipe-anchored char classes → polynomial at worst on bounded README lines, no exponential blowup (CWE-1333 not met). No deserialization. |
| 44 | SAFE | issue_intake marker regexes bounded (`[0-9a-f]{16}`, `VULN-\d{3}`, `[^\s<>]+`) → no ReDoS. `reconstruct_original` sorts dicts, no deserialization. SHA-256[:16] idempotency = design-intent. |
| 45 | SAFE | sweep `sink`/`file_path`→`pass1_symbol`→`grep_callers_of`: `re.escape`+argv, no shell. `pass2_pattern` regexes come from operator config (sweep-patterns.md), byte-capped, `re.error` caught. No attacker-controlled ReDoS pattern. |
| 46 | CROSS-CLASS | (input #46, sink check-committed-test-naming.py:80, suspected class: INJ) `run-gates --default-branch` flows to Gate7 `--base`, reaching the unguarded `git rev-parse --verify --quiet <cand>` (see #48). Not a LOG sink. |
| 47 | SAFE | validate_pr_body regex `\b(?:closes\|fixes\|resolves)\b[ \t]+#(\d+)` bounded, no ReDoS. Other validators JSON via `json.loads` (no pickle/yaml.load). No crypto. |
| 48 | CROSS-CLASS | (input #48, sink check-committed-test-naming.py:80, suspected class: INJ, CWE-88) `--base` has NO leading-dash guard (unlike worktree-reset `_looks_like_sha_or_ref`). Candidates `[base, f"origin/{base}"]` passed as argv to `git rev-parse --verify --quiet <cand>` — a `-`-leading value is a git argument-injection vector. Argument/ref injection = INJ class, not LOG. |
| 49 | SAFE | worktree-reset `--branch-baseline` dash-guarded (`_looks_like_sha_or_ref`), `git reset --hard <sha> --` terminator, and `_unsafe_worktree_reason` refuses non-linked/main worktrees. TOCTOU between safety-check and reset is not attacker-reachable (single-process operator CLI, no concurrent request model). No LOG race. |

## Crypto note
All hashing in scope is SHA-256 used for idempotency keys (`compute_vulnfix_key`)
and content-hash cache keying (`_content_hash`) — non-security uses, strong
algorithm, design-intent. No MD5/SHA1/DES/RC4, no insecure `random`, no disabled
TLS, no pickle/`yaml.load`/`eval` in assigned inputs. (grep hits for md5/sha1 etc.
are in references/templates/checker scripts that *detect* those patterns, not use them.)

## Absent-input / CVB check
Scripts are operator/CI batch CLIs, not request handlers; no auth/session/CSRF
input gates a security block that could fail-open on omission. No CVB findings.
