# SG-5 LOG Trace Results — Logic/Crypto Class Group

**Partition**: SG-5 (vulnhunter-fix scripts)
**Agent**: LOG (Logic/Crypto)
**Date**: 2026-07-19

## Class Scope Evaluated

- Race conditions (check-then-act, read-modify-write, fire-and-forget async, TOCTOU)
- Cache/state isolation failures
- Credential/policy scope over-permissioning
- Resource exhaustion (ReDoS, unbounded allocation, recursive parsing)
- Prototype pollution (JS only — N/A for this Python codebase)
- Cryptographic issues (hardcoded secrets, weak algorithms, insecure RNG, missing TLS validation)
- Integer overflow/underflow in business logic
- Deserialization of untrusted data (pickle, yaml.load, eval, exec)

## Disposition Summary

| # | Disposition | Detail |
|---|---|---|
| 40 | NO-MATCH | CLI args `--repo-root`, `--work-dir`, `--findings` → Path objects and JSON parsing. No LOG-class sinks reached (no crypto ops, no deserialization, no race conditions). |
| 41 | NO-MATCH | Various script CLI args → argparse-validated inputs. All subprocess calls use list-form argv (no `shell=True`). Reaches INJ-class sinks (subprocess.run/check_output) — see INJ agent. No LOG-class sinks. |
| 47 | NO-MATCH | `GRAPHIFY_PARALLEL` env var → boolean toggle for ProcessPoolExecutor. Performance config only (build.py:51-56). No LOG-class sink. |
| 49 | CROSS-CLASS (INJ) | `--fork-org` → unquoted `$FORK_TARGET` in `gh repo fork` command (clone_repo.sh:44). Shell argument injection. Suspected class: INJ. |
| 54 | NO-MATCH | PR body markdown → processed by check-body-completeness.py, check-severity-mask.py. All regex patterns are safe: heading detection uses `re.escape()` (check-body-completeness.py:88-89), severity mask uses `\bcritical\w*` (check-severity-mask.py:61). No nested quantifiers or catastrophic backtracking structures. No LOG-class sinks. |
| 55 | NO-MATCH | result.json → parsed via `json.loads()` (safe, not eval/exec). Values extracted and passed as CLI args to gate scripts. No deserialization of untrusted objects. No LOG-class sinks. |
| 56 | NO-MATCH | Unified diff → processed by compute-completeness-tier.py and crypto-trust-chain-checkers.py. All regex patterns verified safe: alternations (e.g., `\b(ratelimit|rate_limit|...)\b`), `re.escape()`-wrapped terms, `[^)]*\(` anchored patterns. No nested quantifiers, no catastrophic backtracking. Diff is parsed line-by-line — no recursive parsing. No LOG-class sinks. |
| 57 | SAFE | Regex patterns from sweep-patterns.md → used in `re.finditer()` at sweep-root-causes.py:254 against source files. All 16 patterns in sweep-patterns.md verified free of ReDoS-prone structures: no nested quantifiers (`(a+)+`), no alternation with overlap, no unbounded lazy quantifiers. Additionally, operator controls which file is passed via `--patterns` CLI arg (threat model: local/operator). Per-file size capped at MAX_SWEEP_FILE_BYTES=1,000,000 (sweep-root-causes.py:215). File count implicit-bounded by `iter_source_files` (supported language suffixes only, excluded dirs: .git, .venv, node_modules, __pycache__, build, dist, vendor). SAFE: patterns are operator-controlled AND pattern set verified safe. |
| 58 | DESIGN-INTENT | `--branch` → validated by `_looks_like_ref()` at check-scope.py:23-25 (rejects `-` prefix and `..` content). Used in `git diff` three-dot notation. Branch name is a git ref — this is the tool's designed purpose (comparing branch scope against expected file set). |
| 59 | SAFE | `VULNFIX_SKILL_REEXEC` env var → checked at _skill_bootstrap.py:52. When NOT set to "1", re-exec fires; when set to "1", re-exec is skipped (loop guard). The re-exec target is the hardcoded bundled venv Python (`_VENV_PY = .venv/bin/python3` at line 35), not attacker-influenced. Process replacement is bounded to a single re-exec. SAFE: env var guard prevents infinite loop, target binary is hardcoded path. |
| 60 | DESIGN-INTENT | API key env vars (`ANTHROPIC_API_KEY` et al.) → read at preflight.py:254-259 and config.py:24-30 for backend isolation check. Presence of these vars FAILS the preflight check (forces them to be unset). No crypto operations performed on the keys. Presence check is the designed purpose — enforcing AST-only isolation (REQ-GRA-004). |

## ReDoS Deep-Dive: sweep-root-causes.py:254

**Sink**: `re.finditer(pat, text)` — patterns from sweep-patterns.md applied to source files.

**Pattern analysis** (all 16 patterns in sweep-patterns.md):
- Auth: decorator-block pattern, fallback branch OR, header access — all line-bounded
- Injection: SQL `execute(`, `os.system(`, subprocess shell=True, pickle.loads, innerHTML, XXE — all literal match or single-pass
- Crypto: AES mode enum, MD5/SHA1 word-boundary, verify=False, insecure_skip_verify, DES.new — all keyword match
- Resource: while True read, logger sensitive field, readlines — all keyword match
- Config: IAM wildcard, publicly_accessible, CIDR — all literal match

**Verdict**: SAFE. No pattern has `(\w+)+`, `(a|ab)+`, `(a+)*`, or any other catastrophic backtracking structure. Each pattern is bounded (single-line scope, literal anchors, simple alternations).

## ReDoS Deep-Dive: Hardcoded regex on untrusted text

**Fallback graph** (fallback.py):
- `CALL_PATTERN_LANG` Java regex: `r"^\s*(?:public|private|protected|static)?\s*[\w<>,\s]+\s+(\w+)\s*\("` — lazy quantifier `[\w<>,\s]+` combined with required `\s+` and `(\w+)\s*\(`. On non-matching lines, engine fails quickly because `\w+` and `\(` are anchoring.
- `_ENCLOSING_FN_RE`: `r"^\s*(?:def|func|fn|...)[\w<>\[\],\s\*&]*?\s(\w+)\s*\("` — lazy quantifier with required anchoring group. Source lines are typically short; non-match terminates quickly.

**compute-completeness-tier.py**: Function signature pattern `r"^\s*(?:def|func|public|private|protected|fn)\s+\w+\s*\([^)]*\)"` — `[^)]*` bounds to function parameter section. No catastrophic backtracking.

**check-body-completeness.py**: Heading pattern uses `re.escape(heading)` — escape prevents regex interpretation of heading text. No ReDoS possible.

**check-severity-mask.py**: `\bcritical\w*` — simple stem + suffix. No ReDoS possible.

**Verdict**: SAFE. All hardcoded regex patterns applied to user-influenced text (diffs, PR bodies, source files) are free from catastrophic backtracking.

## Absent-Input Analysis

| Input | Security-Critical? | Fail Behavior | Verdict |
|---|---|---|---|
| 40 (--repo-root) | N/A (CLI tool) | argparse exits with error | N/A |
| 47 (GRAPHIFY_PARALLEL) | N/A | Defaults to sequential on Darwin | N/A |
| 59 (VULNFIX_SKILL_REEXEC) | N/A | Not set → re-exec fires; set → skip | Safe loop guard |
| 60 (API key env vars) | Indirect (isolation check) | Not set → isolation check PASSES | Fail-closed: absence is the safe state |

No conditional validation bypass found. The `VULNFIX_SKILL_REEXEC` guard (input #59) is correctly implemented: absence triggers re-exec (intended), and the guard prevents infinite loop.

## Authentication Branch Enumeration

N/A — local CLI tool with no authentication branches. The operator IS the authenticated user.

## Cross-Class Notes

- Input #49 (`--fork-org`) is INJ-class: unquoted `$FORK_TARGET` enables argument injection in `gh repo fork` (clone_repo.sh:44). Already noted as SH-1 in partition data.
- All subprocess sinks (S18-S23) use list-form argv with no `shell=True` — consistent INJ-class defense, but INJ agent should evaluate completeness.

## Conclusion

**0 CANDIDATE findings** for the LOG class group. The vulnhunter-fix codebase is a local CLI tool that:
- Uses `json.loads()` (safe) instead of `pickle`/`eval`/`exec` for all deserialization
- Applies only safe regex patterns (no catastrophic backtracking) to all text processing
- Has no concurrent request handling (single-threaded CLI, no race conditions)
- Uses SHA-256 for content hashing (secure)
- Has no integer arithmetic on user-controlled values in business logic
- Caps file scan size (1MB per file) and limits to supported language suffixes for resource exhaustion mitigation
- The `os.execv` re-exec in `_skill_bootstrap.py` is bounded by an env var guard preventing infinite loops

All inputs either don't reach LOG-class sinks, are operator-controlled design-intent operations, or have verified safe handling.
