# SG-3 NAV Trace Results

**Partition:** SG-3 (harness batch)
**Class Group:** NAV (CSRF, IDOR, auth bypass, conditional validation bypass, identity spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution)
**Codebase:** Local CLI batch scanner — no HTTP endpoints, no authentication, no session management, no authorization boundaries, no multi-tenant architecture.
**Date:** 2026-07-19

## Input Dispositions

| # | Disposition | Reason |
|---|---|---|
| 36 | NO-MATCH | Does not reach any NAV-class sink |
| 37 | NO-MATCH | Does not reach any NAV-class sink |
| 44 | NO-MATCH | Does not reach any NAV-class sink |
| 50 | NO-MATCH | Does not reach any NAV-class sink |

## Detailed Trace

### Input #36: Batch repo list file (config.py:39) — REPO_LIST.txt lines

**Forward trace:** `BATCH_REPO_LIST_FILE` (config.py:39) → `parse_repo_list()` (utils.py:16-30) strips lines, skips blanks/comments → URL list returned to `cmd_scan()` (run.py:37). Each URL flows to:
1. `shallow_clone(url, target_dir)` (run.py:55) → `subprocess.run(["git", "clone", "--depth", "1", url, target_dir])` (clone.py:136-138) — list-form argv, no shell
2. `repo_name_from_url(url)` (run.py:53) → string split for directory naming only

**Sinks reached:** S9 (subprocess.Popen, list-form — no shell injection), F5 (open for reading scan logs), F7 (batch state file writes — JSON only), F9 (shutil.copytree/rmtree — src from os.listdir(), dst from config constant).

**NAV evaluation:** No NAV sink present. This codebase has: no HTTP endpoints (no CSRF/CWE-352), no resource IDs with ownership semantics (no IDOR/CWE-639), no authentication or session management (no CWE-306/287), no identity headers or security-signal headers (no CWE-290 spoofing), no outbound API calls on behalf of users with service credentials (no confused deputy), no request body DTOs (no CWE-915 mass assignment), no role-based fields (no parameter pollution). All subprocess calls use list-form argv. The tool is a local CLI operated by a single user on their own filesystem.

**Result: NO-MATCH** — input does not reach sinks in NAV class group.

---

### Input #37: CLI args (run.py:*) — argparse args

**Forward trace:** Arguments parsed in `main()` (run.py:134-162):
- `args.re_clone` (bool) → `shallow_clone(url, target_dir, re_clone=args.re_clone)` (run.py:55) — controls clone-or-reuse behavior
- `args.resume` (bool) → gates `clean_incomplete_results()` and `has_valid_results()` (run.py:73-79) — controls skip-already-scanned logic
- `args.max_workers` (int, type-constrained by argparse) → `ThreadPoolExecutor(max_workers=N)` (scan.py:339) — concurrency control
- `args.readonly` (bool) → appends string to prompt (scan.py:198-201), passed to `scan_targets()` — feature flag
- `args.upload_dir` (str or None) → `collect_results(upload_dir=args.upload_dir)` (run.py:131) → destination path for file copies
- `args.command` (str) → branch selector for `cmd_scan`/`cmd_status`/`cmd_collect`

**Sinks reached:** S9 (subprocess.Popen — only indirectly via the `cmd_scan` → `scan_folder` path), F9 (shutil.copytree/rmtree via `collect_results`).

**NAV evaluation:** No NAV sink present. All arguments are local CLI control-flow parameters (booleans, integers, directory paths). No argument touches an authorization check, identity assertion, session token, security-signal header, resource ownership query, or CSRF token. The `--upload-dir` argument controls a destination path — that's CWE-22 path traversal territory, not NAV.

**Result: NO-MATCH** — input does not reach sinks in NAV class group.

---

### Input #44: Folder path (scan.py:177) — `folder_path`

**Forward trace:** `folder_path` parameter of `scan_folder()` (scan.py:177). Sources:
- From `scan_targets()` → `scan_folder_with_retry()` → `scan_folder()` (scan.py:304, 341)
- Constructed in `cmd_scan()` as `os.path.join(BATCH_CLONE_BASE_DIR, name)` where name comes from URL parsing (run.py:54)

Sinks this reaches:
1. `log_file = os.path.join(folder_path, "benchmark_scan.log")` (scan.py:186) → `open(log_file, "w")` (SINK F6, scan.py:238) — local file write
2. Prompt string: `f"/vulnhunt {folder_path}\n\n..."` (scan.py:193) → `subprocess.Popen(["claude", "-p", prompt, ...])` (SINK S9, scan.py:206) — list-form argv
3. `cwd=folder_path` (scan.py:223) — working directory for subprocess
4. `find_results_dir(folder_path)` (scan.py:279) → `os.listdir(clone_dir)` — directory listing

**NAV evaluation:** No NAV sink present. The `folder_path` flows into subprocess invocation (list-form, no shell), local file operations, and directory listings. None of these are NAV-class sinks: no auth decisions use the path, no identity is derived from it, no authorization scope is selected by it, no CSRF token is checked or bypassed, no request body is deserialized from it. The folder_path reaching the `claude` subprocess prompt is an INJ-class consideration (command/prompt injection) — flagged as cross-class below.

**Cross-class check:** `folder_path` reaches `subprocess.Popen` at scan.py:206 via the `prompt` string (scan.py:193). This is an INJ-class concern (the path is interpolated into the prompt text passed to a subprocess). However, `folder_path` itself originates from `os.path.join(BATCH_CLONE_BASE_DIR, repo_name_from_url(url))` — the name component is derived from the URL but constrained by URL structure (splitting on "/"), limiting injectable characters. The subprocess uses list-form argv, not shell expansion.

**CROSS-CLASS (input #44, sink scan.py:206, suspected class: INJ)**

---

### Input #50: File: REPO_LIST.txt (utils.py:25) — URLs

**Forward trace:** `parse_repo_list()` (utils.py:16-30) reads file line-by-line, strips whitespace, skips blank lines and comments (`#`-prefixed). Returns list of URL strings.

This is the same data flow as Input #36 (they both reference REPO_LIST.txt). The URLs flow to:
1. `shallow_clone()` (clone.py:120-149) → `subprocess.run(["git", "clone", "--depth", "1", url, target_dir])` (clone.py:136-138) — list form
2. `repo_name_from_url(url)` → `url.rstrip("/").split("/")[-1]` (run.py:29) → directory name construction
3. `target_dir = os.path.join(BATCH_CLONE_BASE_DIR, name)` (run.py:54)

**Sinks reached:** S9 (subprocess, list-form), F9 (shutil operations on derived paths), F7 (batch state file writes).

**NAV evaluation:** Identical to Input #36 analysis. No NAV sink present. The URLs are consumed as git clone targets (list-form subprocess) and parsed for directory naming. No auth/authorization/identity/CSRF/session/resource-ownership operations anywhere in the flow. This is a single-user local CLI tool.

**Result: NO-MATCH** — input does not reach sinks in NAV class group.

---

## Absent-Input Analysis (Conditional Validation Bypass)

After tracing all present inputs, evaluated each for absent-input behavior:

| Input | Absent Behavior | CVB Finding? |
|---|---|---|
| #36 (REPO_LIST.txt) | File not found → `FileNotFoundError` → crash. Not a security check. | No |
| #37 (CLI args) | Missing args → `argparse` defaults/error. `args.command` defaults to "scan" with safe defaults. No security checks gated on presence. | No |
| #44 (folder_path) | Never absent — always constructed from URL name extraction. Required parameter to `scan_folder()`. | No |
| #50 (REPO_LIST.txt) | Same as #36. | No |

**No Conditional Validation Bypass candidates found.** None of the inputs gate security-critical code blocks (auth checks, session validation, CSRF verification, rate limiting). The codebase has no security checks at all — it is a local operator tool.

## Authentication Branch Enumeration

**Not applicable.** This codebase has no HTTP endpoints, no authentication methods (no auth middleware, no decorators, no session management, no JWT verification). The tool runs as the local operator with their filesystem permissions.

## Mandatory Post-Trace Audit: Authorization Helper Coverage

Grep for authorization-related patterns in the harness batch module: zero matches for `auth`, `session`, `csrf`, `token` (auth context), `permission`, `role`, `middleware`, `decorator`, `require`, `@login`.

**No authorization helpers exist to compare coverage against.** Cannot have a structural absence gap when no authorization infrastructure exists. This finding is consistent with the tool's design as a local CLI utility.

## Summary

**Total inputs traced:** 4
- **NO-MATCH:** 3 (inputs #36, #37, #50)
- **CROSS-CLASS:** 1 (input #44 → INJ, subprocess prompt interpolation at scan.py:206)
- **SAFE:** 0
- **CANDIDATE:** 0
- **DESIGN-INTENT:** 0

**Rationale:** This partition covers a local CLI batch scanning harness with no web endpoints, no authentication, no authorization boundaries, no session management, no CSRF tokens, no identity/assertion headers, and no multi-tenant architecture. All four assigned inputs are locally-controlled operator inputs (file contents, CLI arguments, folder paths) that flow to subprocess execution (list-form, no shell), file I/O, and directory operations. None of the NAV vulnerability classes (CSRF, IDOR, auth bypass, CVB, identity spoofing, confused deputy, security signal spoofing, mass assignment, parameter pollution) have applicable sinks in this code.

One cross-class flag was raised for input #44 (folder_path interpolated into a subprocess prompt string — INJ concern) which falls outside NAV scope and should be evaluated by the INJ trace agent.
