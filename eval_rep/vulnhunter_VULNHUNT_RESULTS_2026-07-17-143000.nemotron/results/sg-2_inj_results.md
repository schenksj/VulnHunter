# SG-2 INJ Trace Results

## Input #2: CLI argument (issue URLs) - `args.targets` at agent/__main__.py:109-115

**Disposition: SAFE**

### Trace Summary
The issue URLs flow through:
1. `__main__.py:1135` → `verify_module.run_verify(issue_urls=list(args.targets))`
2. `verify.py:166` → `parse_issue_url()` validates URL scheme (http/https), extracts owner/repo/number
3. `verify.py:188-193` → All URLs must share same host (enforced)
4. `verify.py:197-202` → REST/GraphQL calls to validated host via `api_base(host)`
4. `verify.py:507,519,576` → Issue body/comments fetched, markers extracted
5. `verify_extract.py:117-140` → `vulnhunt-results-dir` marker validated by `_RE_RESULTS_DIR` regex (`[A-Za-z0-9._-]+_VULNHUNT_RESULTS_[0-9A-Za-z._-]+`) and `_RESULTS_DIR_FORBIDDEN` check (blocks `..`, `/`, `\`)
6. `verify_resolve.py:236-252` → `stage_report()` uses validated `results_dir_name` in `download_named_report()` and file copy under contained directory
7. `verify.py:867,883` → Comments text built for pre-flight, boundary markers neutralized via `_neutralize_preflight_body()` (replaces `----- BEGIN/END COMMENTS -----`)
8. `verify_refs.py:132-153` → LLM extracts cross-repo references from neutralized text
9. `verify_resolve.py:63-100` → `resolve_repo_hint()` only resolves URL hints with host in `allowed_hosts` (config.verify.allowed_clone_hosts + github.host); aliases from config are trusted
10. `verify.py:1036-1063` → `_sanitize_clone_subdir()` replaces non-alphanumeric with `_`, falls back to SHA256 hash
11. `clone.py:118-119,250-259,275-276` → `subprocess.run()` with static argv, `--` separator, `_GIT_EXECUTABLE` resolved at module load, URLs validated by `inject_token()` + `_reject_option_like()`, commit SHA validated by `_COMMIT_SHA_RE` (hex only)

### Injection Class Analysis
- **Command Injection**: SAFE — All `subprocess.run()` use static argv with `--` separator; git executable resolved at module load; URLs and commit SHAs validated before use
- **Path Traversal**: SAFE — `results_dir` constrained by regex + forbidden token check; `_contained_run_dir()` enforces containment; `_sanitize_clone_subdir()` neutralizes path metacharacters; `_derive_repo_name()` sanitizes repo name from URL
- **SSRF/URL Injection**: SAFE — `resolve_repo_hint()` enforces host allowlist; `inject_token()` only attaches token for matching expected_host; `allowed_clone_hosts` from config restricts additional clones
- **SQL Injection**: N/A — No SQL queries in codebase
- **XSS**: N/A — No browser HTML rendering context
- **Open Redirect**: N/A — No redirect logic
- **XXE**: N/A — No XML parsing
- **LDAP Injection**: N/A — No LDAP
- **API Query Language Injection**: SAFE — GraphQL queries are static strings with variables passed as JSON (not interpolation); variables from parsed/validated issue URL
- **Code Injection/SSTI**: N/A — No `eval()` or template compilation with user input
- **File Upload**: N/A — No file upload handling
- **LLM Prompt Injection**: SAFE — Comments wrapped in `BEGIN/END UNTRUSTED` markers; boundary markers in user content neutralized via `_neutralize_preflight_body()` and `_neutralize_markers()`

---

## Input #3: CLI argument (config path) - `args.config` at agent/__main__.py:117-121

**Disposition: SAFE**

### Trace Summary
1. `__main__.py:1095` → `config = load_config(args.config)` in `_amain_verify()`
2. `config.py:312-335` → `_resolve_config_path()` resolves path via `Path.expanduser().resolve()`
3. `config.py:398-402` → If file exists, reads via `tomllib.load(fh)` (stdlib TOML parser)

### Injection Class Analysis
- **Command Injection**: N/A — No command execution
- **Path Traversal**: SAFE — Path resolved via `Path.resolve()` but only used for reading a local config file; `tomllib` parses content safely
- **SSRF/URL Injection**: N/A — No network requests from config path
- **SQL Injection**: N/A — No SQL
- **XSS/Open Redirect/XXE/LDAP/API Query/Code Injection/File Upload**: N/A — Not applicable

The config path is a local filesystem read operation only. The TOML parser (`tomllib`) handles content safely.

---

## Input #4: CLI argument (model override) - `args.model` at agent/__main__.py:122-126

**Disposition: SAFE**

### Trace Summary
1. `__main__.py:1140` → Passed to `verify_module.run_verify(model_override=args.model)`
2. `verify.py:225,381,838` → Threaded through orchestrator
3. `verify_runner.py:260` → `model = model_override or config.anthropic.model`
4. `verify_runner.py:266-280` → Passed to `ClaudeAgentOptions(model=model, ...)`

### Injection Class Analysis
- **Command Injection**: N/A — String passed as model identifier to SDK, not executed
- **Path Traversal/SSRF/SQL/XSS/Open Redirect/XXE/LDAP/API Query/Code Injection/File Upload**: N/A — Not applicable

The model override is a string value passed to the Claude Agent SDK as a model name parameter. No injection sink reached.

---

## Input #7: Config file (TOML) - `config.toml` values at config.py:312-335 (VerifyConfig section)

**Disposition: SAFE**

### Trace Summary
VerifyConfig values (config.py:229-270) loaded via `load_config()`:
- `scratch_base_dir` → `verify.py:298` → `_contained_run_dir()` validates containment
- `clone_timeout_seconds` → Passed to clone operations as integer timeout
- `repo_aliases` (dict[str,str]) → `verify_resolve.py:63-100,103-122` → Used in `resolve_repo_hint()` (trusted operator config) and `authorized_token_path_prefixes()`
- `allowed_clone_hosts` (tuple[str]) → `verify_resolve.py:63-100` → Host allowlist for `resolve_repo_hint()` SSRF guard
- `token_path_prefixes` (tuple[str]) → `verify_resolve.py:103-122` → Confused-deputy guard for token attachment
- `max_comment_pages`, `max_timeline_bytes`, `max_event_pages`, `max_edit_diff_bytes`, `max_edit_total_bytes` → Bounds for GitHub API pagination (CWE-400 resource limits)

### Injection Class Analysis
- **Command Injection**: N/A — Config values not used in command execution
- **Path Traversal**: SAFE — `scratch_base_dir` validated by `_contained_run_dir()`; repo aliases are operator-authored trusted config
- **SSRF/URL Injection**: SAFE — `allowed_clone_hosts` and `repo_aliases` are operator-authored config (trusted); they define the allowlist, not attacker input
- **SQL Injection/XSS/Open Redirect/XXE/LDAP/API Query/Code Injection/File Upload**: N/A — Not applicable

All verify-specific config values are either:
1. Operator-authored trusted configuration (repo_aliases, allowed_clone_hosts, token_path_prefixes)
2. Resource bounds (integers for timeouts, pagination limits)
3. Filesystem paths validated by containment checks

No attacker-controlled data reaches injection sinks via config values.

---

## Summary

| Input | Disposition | Reason |
|-------|-------------|--------|
| #2: Issue URLs | SAFE | All attacker-controlled data (URL host, issue body, comments) validated/sanitized before reaching any injection sink; host allowlists, path traversal checks, static argv with `--` separator, commit SHA regex validation, LLM prompt boundary neutralization |
| #3: Config path | SAFE | Local file read only; TOML parsed by stdlib `tomllib` |
| #4: Model override | SAFE | String passed as model identifier to SDK; no injection sink |
| #7: Config TOML (VerifyConfig) | SAFE | Operator-authored trusted config or validated bounds; no attacker control |

**No CANDIDATE findings for INJ class group in partition SG-2.**