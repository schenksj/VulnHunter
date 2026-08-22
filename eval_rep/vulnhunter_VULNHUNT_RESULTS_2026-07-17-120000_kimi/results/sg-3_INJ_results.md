# SG-3 INJ Trace Results

**Agent:** INJ trace agent (Partition SG-3)  
**Scope:** `harness/local_harness/batch/*` and `harness/local_harness/benchmark/*`  
**Date:** 2026-07-17

## Dispositions

| # | Input | Disposition | Sink (if any) | Reason |
|---|-------|-------------|---------------|--------|
| 19 | Batch repo list file lines (`raw_url`) | DESIGN-INTENT | `harness/local_harness/clone.py:136` (`subprocess.run` git clone) | The harness batch runner is designed to clone arbitrary repositories supplied in `REPO_LIST.txt`. The URL is passed as a positional argv element to `git clone` with `shell=False`; it is not interpreted by a shell. The sink behavior (contacting the supplied URL) is the application's intended core function, and the threat model already grants the attacker the capability to cause arbitrary repo clones. |
| 20 | Benchmark `source_code_url` JSON | DESIGN-INTENT | `harness/local_harness/clone.py:70,75,96,104` (`subprocess.run` git remote/fetch/clone/checkout) | The benchmark harness is designed to clone repos at specific commits from the supplied `source_code_url`. Both `repo_url` and `commit_hash` are passed as positional argv elements to git commands with `shell=False`. Cloning arbitrary public URLs is an intentional feature; the threat model lists this as an existing attacker capability, so no new capability is introduced. |

## Class-specific notes

- **SQL / LDAP / XXE / API query language / file upload / open redirect / SSTI:** No sinks for these classes were reached by inputs #19 or #20.
- **Command injection:** Subprocess calls in `clone.py` use static git argv lists with `shell=False`. User-controlled values (`url`, `repo_url`, `commit_hash`) are positional arguments placed after non-option tokens or explicit repo/ref positions, so option-like values cannot be injected as flags.
- **SSRF / URL injection:** The URL does reach git network operations, but the harness's explicit purpose is to clone arbitrary repositories. The SG-3 threat model already states the attacker can cause the harness to "clone and scan arbitrary repo URLs"; therefore the sink behavior provides no new capability.
- **Path traversal:** Target directory names are derived from the last path segment of the URL or the benchmark repo name. Because `str.split('/')` is used, directory-traversal sequences cannot be introduced through earlier URL segments, and a trailing `..` segment would cause git clone to fail against the existing parent directory rather than write outside the base dir.
- **XSS / HTML / email / navigation sinks:** The harness is a CLI tool with no HTTP response rendering or email construction; no navigation or HTML sinks are present.

## Absent-input / conditional validation bypass check

Both inputs are file/JSON data consumed directly by the batch and benchmark runners. If the repo list is empty or absent, `batch/run.py` prints an error and exits (`sys.exit(1)`). If benchmark JSON files are missing, `benchmark/run.py` prints an error and exits. No security-critical branch is conditionally skipped when these inputs are absent; therefore no conditional validation bypass candidates were found.
