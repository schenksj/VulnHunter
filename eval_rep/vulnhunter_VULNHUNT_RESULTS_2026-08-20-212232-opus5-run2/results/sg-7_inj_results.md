# SG-7 — INJ trace results (`harness/local_harness/benchmark/analyze_misses.py`)

Scope: injection class group (SQL, command, path traversal, SSRF/URL, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload).
Mode: read-only static analysis. Target root `/Users/schenksj/tmp/x/vulnhunter`.

## Disposition table

| Input | Source | Disposition |
|---|---|---|
| H-27 | CLI `--finding` (`analyze_misses.py:356`) | SAFE — used only as an equality filter (`:377`) and echoed to stdout (`:390`); reaches no INJ sink. |
| H-28 | CLI `--state-file` (`:358`, read at `:364,369`) | DESIGN-INTENT — operator-supplied path; per the partition threat model CLI flags are operator-controlled, and "point the analyzer at a state file" is the flag's entire purpose. Note it below as the *taint entry* for H-29 rather than a finding of its own. |
| H-29 | `state["scan_targets"][*]["results_dir"]` → `miss["results_dir"]` (`:384-385`) | **CANDIDATE** — VULN-A (path traversal / arbitrary read + `--add-dir` scope grant). |
| H-30 | GT `repo_name` → `glob.glob` (`:227`), `description` → prompt (`:238`) | **CANDIDATE** — VULN-B (prompt injection into a Bash-capable agent). Glob side: SAFE (result used only as a display string at `:242`). |
| H-31 | Scan artifacts `phase2b_output.md`, `results/*`, `phase1_output.md` (`:152-181`) | **CANDIDATE** — VULN-B (same sink; artifact text becomes `evidence` → prompt). Filenames from `os.listdir` (`:167`) are `join`ed within the results dir — no traversal from the name itself. |
| H-32 | CLI `--verbose` (`:360`) | SAFE — boolean, gates a `print` only (`:413`). |

## Candidates

#### [VULN-A] `results_dir` from benchmark state reaches file reads and `--add-dir` grants without confinement
- **Input**: H-29 — `state["scan_targets"][…]["results_dir"]`, plus `repo_dir = os.path.dirname(results_dir)`
- **Class**: CWE-22 / CWE-73 (external control of file path; path traversal)
- **Severity**: Medium
- **Location**: `harness/local_harness/benchmark/analyze_misses.py:384-385`, sinks at `:152-155`, `:165-169`, `:179-181`, `:270-271`, `:416`
- **Gate 0**: Not design intent. The module's purpose is to read *its own* benchmark results tree; nothing in it advertises reading operator-chosen arbitrary paths, and the `--add-dir` grants are meant to scope the diagnostic session narrowly.
- **Gate 1**: Reachable. `main()` is the module entry point (`:354`, `:457`), documented usage `python -m local_harness.benchmark.analyze_misses` (`:8`), and advertised by `harness/local_harness/benchmark/tally.py`. Single production invocation path; no dev-only guard.
- **Gate 2a**: Attacker-controlled indirectly. `results_dir` is written by `benchmark/run.py:163-166,204,217` from `local_harness.scan.find_results_dir(clone_dir)` (`harness/local_harness/scan.py:52-61`), which returns `os.path.join(clone_dir, entry)` for the first entry in the *cloned repository* whose name contains `_VULNHUNT_RESULTS_`. A scanned repo controls its own directory entries, including committing a **symlink** named e.g. `x_VULNHUNT_RESULTS_y` pointing at `/`, `$HOME/.ssh`, or `$HOME/.claude`. `os.path.isdir()` (`scan.py:59`, `analyze_misses.py:405`) follows symlinks, and no `os.path.islink`/`realpath`/prefix-confinement check exists anywhere in `harness/local_harness/` (grep for `islink|realpath|symlink` returns zero hits in non-test harness code). State is also plain JSON on disk with no integrity check (`:369`).
- **Gate 2b**: No sanitization. The only check is `os.path.isdir(miss["results_dir"])` (`:405`) — an existence/type check, not a confinement check (format validator vs. path sink mismatch per the shared Gate 2b rule). The value flows verbatim into `open()` (`:155`), `os.listdir` (`:167`), and into the child argv as `--add-dir` (`:270-271`).
- **Gate 3**: New capability. Concretely the attacker gets (a) file content outside the clone read into `evidence` (`:162,176`) and then into the diagnostic prompt (`:248`) and into the world-readable `MISS_ANALYSIS.md` / `miss_analysis.json` (`:321,349`), and (b) a `claude` session granted `--add-dir <attacker-chosen path>` with `Read` plus `Bash(cat/grep/find/ls/head/tail)` — i.e. read of host files that "publish a repo and get it scanned" (the documented G6 baseline) does not otherwise confer.
- **Entry Point**: G6 — `python -m local_harness.benchmark.analyze_misses`
- **Data Flow**: scanned repo commits symlink `*_VULNHUNT_RESULTS_*` → `scan.py:56-60 find_results_dir` → `benchmark/run.py:166,204,217` writes `state.json` → `analyze_misses.py:369` loads state → `:384-385` `results_dir` → `:410 locate_loss_phase` → `:152-155 open()`, `:167 os.listdir`, `:179-181 open()` → `:416 repo_dir = dirname(...)` → `:270-271 --add-dir` → `:278 subprocess.run(cmd)`
- **Root Cause**: A path discovered inside untrusted cloned-repo content is persisted to state and later used as both a read root and a sandbox-grant root, with only an `isdir` check and no `realpath`-under-`RESULTS_DIR`/`CLONE_BASE_DIR` confinement or symlink rejection.
- **Exploitability**: Practical but requires the scan to also produce a miss for that repo, so `analyze_misses` runs against it. `subprocess.run` uses a list argv with no shell (`:278`), so this is path/scope control, not command injection.

#### [VULN-B] Attacker-controlled text interpolated into the diagnostic agent prompt (prompt injection → `Bash(find:*)` execution)
- **Input**: H-30 (`finding['description']`, `type`, `finding_id`, `repo_name`) and H-31 (`evidence` excerpted from `phase2b_output.md`, `results/*`, `phase1_output.md`)
- **Class**: CWE-94 (code/instruction injection into an interpreted context) — LLM prompt injection reaching an execution-capable tool grant
- **Severity**: High
- **Location**: `harness/local_harness/benchmark/analyze_misses.py:233-252` (prompt build), `:262-274` (tool grants), `:278` (`subprocess.run`)
- **Gate 0**: Not design intent. The prompt is meant to convey *data* (a finding description and an evidence excerpt) to the diagnostic model; the model treating that data as instructions is not a feature. Gate 0's proxy/forwarding exemption does not apply — this process adds its own trust-sensitive metadata (the system prompt, the tool allowlist, and `--permission-mode acceptEdits`) around the attacker text.
- **Gate 1**: Reachable — same single production entry point as VULN-A; `invoke_diagnostic` is called unconditionally per miss at `:418`.
- **Gate 2a**: Attacker-controlled. `evidence` is `m["context"]` — raw lines lifted out of scan artifacts (`:132-137` → `:162,176`), and those artifacts are LLM output derived from the scanned repository's files (partition trust key: `model` = second-order untrusted, `repo-controlled` = adversarial by definition). A scanned repo can plant text in a file that the scanner quotes into `results/*_results.md`, and the identifier matcher (`:118-138`) will select it whenever it contains an identifier from the finding description. `finding['description']` comes from ground-truth JSON under `BENCHMARK_DIR` (`:448-453`).
- **Gate 2b**: No sanitization whatsoever. `evidence[:500]` (`:248`) and `finding['description']` (`:238`) are f-string-interpolated straight into the prompt. Truncation is a length bound, not a neutralizer; there is no delimiter fencing, no marker escaping (contrast the `_neutralize_markers` pattern used elsewhere in this codebase), and no instruction to treat the block as data. Per Gate 2b the absence of any context-matched defense leaves the finding intact.
- **Gate 3**: New capability. The child session is launched with `--permission-mode acceptEdits` (`:269`) and `--allowedTools Read, Bash(grep:*), Bash(wc:*), Bash(ls:*), Bash(find:*), Bash(head:*), Bash(tail:*), Bash(cat:*)` (`:267-269`). `Bash(find:*)` is **not** a read-only grant: `find . -exec <cmd> {} \;` and `find . -delete` are permitted by that prefix pattern, so successful injection converts "get a repo scanned" into arbitrary command execution / file deletion on the operator's host, under the operator's `claude` credentials and with `--add-dir` grants over the repo, results, `skill/phases`, and `BENCHMARK_DIR`. The G6 baseline ("publish a repository and get it scanned") explicitly does not include running code on the scanner host.
- **Entry Point**: G6 — `python -m local_harness.benchmark.analyze_misses`
- **Data Flow**: repo file text / GT description → scanner LLM → `results/*_results.md`, `phase2b_output.md` → `analyze_misses.py:114-117 open/readlines` → `:132-137 context` → `:162/:176 evidence` → `:410` → `:418 invoke_diagnostic` → `:233-252 build_diagnostic_prompt` (f-string, unescaped) → `:263 cmd = ["claude","-p",prompt, …, "--allowedTools", …, "Bash(find:*)", …, "--permission-mode","acceptEdits"]` → `:278 subprocess.run`
- **Root Cause**: Untrusted repo/model-derived text is concatenated into an agent prompt with no fencing or marker neutralization, while that agent holds a tool grant (`Bash(find:*)`) whose prefix pattern permits arbitrary execution via `-exec`/`-delete`.
- **Exploitability**: Requires the planted text to land in an artifact excerpt the analyzer selects — achievable by seeding a file whose lines contain identifiers likely to appear in the ground-truth description, or simply by influencing the scanner's own write-ups of the planted code. `subprocess.run` argv is a list, so the injection is into the *prompt*, not the shell. Two independent sinks are involved but one fix (neutralize/fence the interpolated text **and** narrow the `find` grant) has two distinct parts; the over-broad `Bash(find:*)` grant at `:267-269` is separately worth reporting as a hardening defect even absent injection.

## Cross-class

- CROSS-CLASS (H-31, `analyze_misses.py:86,91,103`, suspected class: LOG) — `extract_identifiers` runs unanchored regexes, including the nested-quantifier `\b[a-z]+(?:[A-Z][a-z]+){1,}\b` and `[\w/.-]+\.\w{1,4}`, over an untrusted-length `description`; potential catastrophic backtracking / CPU DoS. Not an INJ sink.
- CROSS-CLASS (H-31, `analyze_misses.py:118-138`, suspected class: LOG) — `search_file_for_identifiers` reads the whole artifact into memory via `readlines()` with no size cap; a large planted artifact is an unbounded-allocation vector.
- CROSS-CLASS (H-29, `analyze_misses.py:369`, suspected class: NAV) — `state.json` is consumed with no integrity or ownership check; any local write to that file fully steers this process. Recorded here for completeness; the primary INJ consequence is VULN-A.

## Absent-input analysis

- `--state-file` absent → defaults to `STATE_FILE` (`config.py:13`); missing file fails closed with `sys.exit(1)` (`:364-367`). Safe.
- `--finding` absent → analyzes all misses (broader work, no security check skipped). Safe.
- `--verbose` absent → suppresses a print only. Safe.
- `judgment["scan_target"]` / `results_dir` absent → `miss["results_dir"]` is `None`, `:405` short-circuits and the finding is skipped without invoking the agent — fails closed. Safe.
- `finding['repo_name']` absent from ground truth → `glob` yields nothing, `gt_path = "unknown"` (`:228`); no security block bypassed. Safe.
- No security-critical check in this module is gated on the presence of an input, so no Conditional Validation Bypass candidate arises here.

## Completeness

All 6 assigned inputs (H-27..H-32) have a recorded disposition. 2 INJ candidates, 3 cross-class referrals.
