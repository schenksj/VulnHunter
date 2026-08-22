# SG-2 INJ Trace Results

**Agent:** INJ trace agent (Partition SG-2)  
**Scope:** `vulnhunter-agent/agent` — `--mode=verify` path  
**Date:** 2026-07-17

## Dispositions

| # | Input | Disposition | Sink (if any) | Reason |
|---|-------|-------------|---------------|--------|
| 2 | CLI positional issue URLs (`args.targets`) | DESIGN-INTENT | `agent/_github_verify.py:247` (HTTP API), `agent/clone.py:118` (`subprocess.run` git) | The issue URL is the core input to `--mode=verify`; contacting that host/repo via HTTP and git clone is the intended feature. Token injection is gated by `config.github.host`; `--` end-of-options and option-like rejection prevent command injection. |
| 3 | CLI `--config` path (`args.config`) | DESIGN-INTENT | `agent/config.py:401` (`config_path.open("rb")`) | Specifying the config file path is a standard CLI feature. Content is parsed as TOML and is not reflected to the caller, so no exploitable injection sink. |
| 4 | CLI `--model` (`args.model`) | NO-MATCH | — | Model string only influences SDK model selection, autocompact math, and log lines; reaches no SQL/command/path/URL/HTML/eval/LDAP/XXE sink. |
| 6 | CLI `--scratch-dir` (`args.scratch_dir`) | DESIGN-INTENT | `agent/verify.py:301` (`run_dir.mkdir`) | User-selected scratch directory is an intentional output location. The derived `run_id` is validated with `_contained_run_dir` containment check. |
| 13 | TOML config values (`AgentConfig.*`) | DESIGN-INTENT | Various config-defined sinks | Configuration values define agent behavior (hosts, paths, tokens). Reaching the configured sinks is the application's intended operation; the attacker must already control deployment configuration to alter them. |
| 14 | Environment variables (`VULNHUNT_*`) | DESIGN-INTENT | Same as #13 | Env vars override TOML config; same sinks and rationale as #13. |
| 15 | Broker token files (`github.broker_token_dir`) | DESIGN-INTENT | `agent/token_client.py:106` (`path.read_text`) | Broker token directory is a deployment configuration knob. Filename is fixed (`scan.json`/`reports.json`); no path metacharacters are accepted. |
| 16 | GitHub issue body markers (`results_dir`, `finding_id`, `vulnfix_key`) | SAFE | `agent/verify_resolve.py:249` (`destination_dir / results_dir_name`) | `results_dir` is constrained by regex (`[A-Za-z0-9._-]+_VULNHUNT_RESULTS_[0-9A-Za-z._-]+`) and post-checked for `..`, `/`, `\`; cannot escape the destination parent. Other markers match strict `VULN-\d{3}` / hex key regexes. |
| 17 | GitHub issue comments (`comments`, `events`) | NO-MATCH | — | Comments are written to a fixed path (`run_dir/comments.md`) and fed to an LLM pre-flight. No SQL/command/path/URL/HTML/eval/LDAP/XXE sink is reached directly. |
| 18 | Developer `repo_hint` in comments | SAFE | `agent/verify_resolve.py:148` → `agent/clone.py:118` (`subprocess.run` git), HTTP via git fetch | URL-shaped hints must match an allow-listed host (`config.verify.allowed_clone_hosts` + issue URL host); aliases are config-trusted. Git URL is passed after `--` and option-like values are rejected. Local subdirectory is sanitized by `_sanitize_clone_subdir`. |

## Class-specific notes

- **SQL / LDAP / XXE / API query language / file upload / open redirect / SSTI:** No sinks found in the verify-mode path for these classes.
- **SSRF / URL injection:** Primary sinks are `httpx` calls in `_github_verify.py` and git clone/fetch commands in `clone.py`. Both are gated by host validation or are intentional target URLs supplied by the CLI.
- **Command injection:** The only subprocess sinks use static `git` argv with the user URL as a positional argument after `--`; leading-dash option-like values are rejected.
- **Path traversal:** All user-influenced path segments (`results_dir`, repo hint subdirectory, scratch/run IDs) are either regex-constrained to basenames, sanitized, or containment-checked.

## Absent-input / conditional validation bypass check

No conditional validation bypass candidates were found. Token checks (`agent/verify.py:174`), homogeneity checks (`agent/verify.py:214`), and marker extraction (`agent/verify_extract.py:109`) execute unconditionally for every verify run and fail closed when inputs are missing or malformed.
