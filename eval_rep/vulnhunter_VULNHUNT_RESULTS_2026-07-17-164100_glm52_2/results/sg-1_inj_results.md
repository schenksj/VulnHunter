# SG-1 INJ Trace Results

**Agent**: INJ trace agent, partition SG-1 (scan mode)
**Class group**: SQL, command, path traversal, SSRF/URL injection, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload
**Scope files**: `clone.py`, `runner.py`, `publish.py`, `issues.py`, `_github.py`, `_url.py`, `_llm.py`, `auth.py`, `token_client.py`, `config.py`, `build_settings.py`, `_github_verify.py`, `verify_post.py`, `__main__.py`

## Summary

No CANDIDATE findings in the INJ class group. All sinks are either design-intent features (cloning/publishing operator-supplied repos; LLM scan session), guarded by argv-list + `--` separator + option-rejection (CWE-88), host-matched token scoping (CWE-441), or gated behind explicit operator CLI opt-in (`--enable-bash`). No `shell=True`, `eval`/`exec`/`compile`, SQL, XML-parser, LDAP, redirect, or upload sinks exist in scope. The clone stage gates `parse_owner_repo`-derived path segments before they reach the publish path-construction sinks, neutralizing the one theoretical path-traversal vector.

## Per-input dispositions

### #1 — `args.targets[0]` (repo URL) — DESIGN-INTENT
**Source**: CLI positional, `__main__.py:109`, trust=local.

Data flow: `__main__.py:797,862` `repo_url` → `shallow_clone(repo_url, ...)` (`__main__.py:902`) → `clone.py:81` `target = base / _derive_repo_name(repo_url)`; `clone.py:98` `effective_url = inject_token(repo_url, github_token, github_host)`; `clone.py:118` `subprocess.run([git,"clone","--progress","--depth","1","--", effective_url, str(target)])`. Also flows to `publish_results(source_repo_url=repo_url)` (`__main__.py:944`) and `parse_owner_repo` (see #25).

Sinks evaluated:
- **Command/argv injection** (`clone.py:118`): argv list (no shell). `--` end-of-options separator (`clone.py:119`) ensures the URL is positional. `_reject_option_like` (`clone.py:109`) refuses leading-`-` values (CWE-88). Effective — no option injection.
- **Path traversal** (`shutil.rmtree` `clone.py:88,126,133`): `target = base / _derive_repo_name(repo_url)`. `_derive_repo_name` (`clone.py:44-53`) sanitizes via `re.sub(r"[^A-Za-z0-9._-]", "_", last)` — `/` and `..` separators collapse to `_`, so no traversal. SAFE.
- **SSRF / token leak** (`inject_token` → git clone): `inject_token` (`_url.py:80-126`) only rewrites URLs whose `parsed.hostname.lower() == github_host.lower()` (`_url.py:114`) and refuses URLs with existing userinfo (`_url.py:110`). `https://github.com.evil.com/...` and `https://user@evil.com/...` do NOT receive the token. Token is sent only to the configured GitHub host. No cross-host token leak.
- **Gate 0**: Cloning the operator-supplied repo URL is the application's core designed function ("scan this repo"). Removing the input removes the feature. DESIGN-INTENT.

**Disposition**: DESIGN-INTENT (core scan feature; argv-list + `--` + option-rejection + host-matched token scoping).

### #5 — `args.clone_dir` — DESIGN-INTENT
**Source**: CLI flag `--clone-dir`, `__main__.py:131`, trust=local.

Flow: `__main__.py:901` `clone_base = args.clone_dir or config.scan.clone_base_dir` → `shallow_clone(..., clone_base, ...)`. In `clone.py:79` `base = Path(clone_base_dir).expanduser().resolve()` → `base.mkdir`; `target = base / _derive_repo_name(repo_url)`. `shutil.rmtree(target)` only operates on the agent-derived `target` under `base`.

**Gate 0**: `--clone-dir` is an operator config knob for where clones live on the operator's own machine. The operator already controls the local filesystem; choosing the clone location is design intent. The value never reaches a shell, SQL, or eval sink — only `Path.resolve()` + `mkdir` + an agent-owned subpath.

**Disposition**: DESIGN-INTENT.

### #6 — `args.re_clone` — NO-MATCH
**Source**: CLI boolean flag `--re-clone`, `__main__.py:136`, trust=local.

Boolean. Flows only as `re_clone=args.re_clone` → `shallow_clone(..., re_clone=...)` → `if not re_clone: return target` / `shutil.rmtree(target)` (`clone.py:84-88`). The rmtree target is `base / _derive_repo_name(repo_url)` (agent-owned, sanitized — see #1). The input carries no taint and selects no attacker-controlled path.

**Disposition**: NO-MATCH (boolean gating an agent-owned, sanitized path).

### #8 — `args.issues_target_repo` — DESIGN-INTENT
**Source**: CLI flag `--issues-target-repo`, `__main__.py:197`, trust=local.

Flow: `__main__.py:1052-1054` `target_repo_url = args.issues_target_repo or config.issues.target_repo or repo_url` → `post_issues(target_repo_url=...)` (`issues.py:856`) → `parse_owner_repo(target_repo_url)` (`issues.py:932`) → `owner, name` interpolated into `f"{api}/repos/{owner}/{name}/..."` httpx calls (`issues.py:241,255,267,335,381,423`; `_create_issue` :336; `_close_issue` :382; `_post_issue_comment` :424).

Sinks evaluated:
- **SSRF/URL injection**: `api = api_base(config.github.host)` is fixed to `https://api.github.com` or `https://<host>/api/v3` (`_github.py:24-32`). `owner`/`name` are URL path segments only — they cannot change the host. `parse_owner_repo` takes only the first two `/`-delimited path segments (`_github.py:53-56`), so no query/fragment smuggling across segments. httpx calls authenticate via `BrokerTokenAuth("scan", config)` (GitHub token, host-scoped) — token does not attach to a different host.
- **Path traversal**: owner/name do not reach filesystem paths in the issues stage.
- **Gate 0**: `--issues-target-repo` is an operator knob selecting where findings receipts are posted. Design intent.

**Disposition**: DESIGN-INTENT (operator-supplied target; fixed-host API; path-segment-only interpolation).

### #11 — `args.enable_bash` — NO-MATCH
**Source**: CLI boolean flag `--enable-bash`, `__main__.py:237`, trust=local. Default False.

Boolean toggle. Flow: `enable_bash=args.enable_bash` → `run_vulnhunt(..., enable_bash=...)` → `runner.py:644-646` `effective_tools = [t for t in config.scan.allowed_tools if t != "Bash"]; if enable_bash: effective_tools.append("Bash")`. Config default `allowed_tools = ["Agent","Glob","Read","Write"]` (`config.py:543`) — Bash intentionally absent and stripped even if a TOML tries to add it. Bash is re-added ONLY via this CLI flag, which `main()` (`__main__.py:1252-1265`) requires be paired with `--no-read-only`.

The input carries no attacker data; it is a capability toggle. Command execution via the LLM agent is an explicit operator opt-in for exploit-test verification (design intent, see #23). No INJ sink is reached by the boolean itself.

**Disposition**: NO-MATCH (boolean capability toggle; no taint carried; command exec is design-intent opt-in).

### #12 — `args.read_only` — NO-MATCH
**Source**: CLI boolean flag `--read-only`/`--no-read-only`, `__main__.py:219`, trust=local. Default True (read-only).

Boolean. Flow: `effective_read_only` (`__main__.py:846`) → `run_vulnhunt(read_only=...)` → `_build_vulnhunt_prompt(read_only=...)` appends `_READONLY_PROMPT_SUFFIX` (`runner.py:92-95,168-169`) telling the model to skip dependency install/code execution; also gates the `enable_bash`/`read_only` pairing invariant (`runner.py:647-654`). No attacker data; selects prompt suffix and invariant check.

**Disposition**: NO-MATCH (boolean; default fail-closed to read-only).

### #19 — second-order GitHub API JSON (`owner_type`/repo existence) — NO-MATCH
**Source**: `publish.py:91,102,108` (`ensure_destination_repo`), trust=second-order (GitHub API response for the configured destination repo owner).

Flow: `publish.py:108` `owner_type = owner_resp.json().get("type")` → branch selector: `if owner_type == "Organization": create_url = f"{api}/orgs/{owner}/repos"` elif `== "User"`: `f"{api}/user/repos"` (`publish.py:118-133`). `owner`/`name` here come from `parse_owner_repo(publish.destination_repo)` = **config**, not attacker (see `_validate_token_compatibility` `publish.py:192-206` enforces destination host == configured host).

`owner_type` is a branch selector between two hardcoded URL templates; it is not interpolated into a command, SQL, path, or eval sink. The API response is for the operator's own destination-repo owner (config-controlled), not an attacker-chosen identity.

**Disposition**: NO-MATCH (branch selector; owner/name from config; no INJ sink).

### #23 — second-order scanned repo file content → scan prompt — DESIGN-INTENT
**Source**: `runner.py:656` (`_build_vulnhunt_prompt`), trust=second-order (scanned repo content is attacker-controlled per threat model).

Flow: `clone_dir` (contains attacker repo content) → `runner.py:656` `prompt = _build_vulnhunt_prompt(clone_dir, ...)` → `runner.py:694` `ClaudeAgentOptions(cwd=str(clone_dir), tools=list(effective_tools), ...)` → `runner.py:1016` `await client.query(prompt)` → `_run_scan_session` (`runner.py:941`). The SDK session runs with `cwd=clone_dir`; the model reads repo files via Read/Grep/Glob.

Sink evaluation:
- **Code eval / command injection**: No `eval`/`exec`/`compile`/`os.system`/`shell=True` sinks exist in scope (verified by grep). The repo content does NOT flow into a deterministic code-eval string. It flows into the LLM context (the scan prompt), which is the application's core scanning mechanism.
- **Bash command sink**: The only command-execution surface is the LLM agent's Bash tool. By default Bash is stripped (`runner.py:644`; `config.py:543,536-542`); it is re-added ONLY when the operator passes `--enable-bash` paired with `--no-read-only` (#11), enforced at `__main__.py:1252-1265` and re-asserted at `runner.py:847-858`. In the default (read-only) configuration the model has no command-execution tool, so prompt-injection→command-exec is not reachable. With `--enable-bash`, command execution is the operator's explicit opt-in for exploit-test verification — design intent (Gate 0).
- **File write sink**: `Write`/`Edit` are in the default allow-list. Prompt-injected repo content could in principle steer the model to write outside the results dir. This is an indirect prompt-injection/agentic-safety concern, not a classical INJ-class sink where input is concatenated into a path/command/SQL/eval string — the path is chosen by the LLM, not interpolated from input. Out of INJ class group's deterministic-sink model.
- **Gate 0**: Reading repo content into the LLM scan session is the application's entire purpose. "If I removed this input, would the application lose an intentional feature?" — yes, the scan. DESIGN-INTENT.

**Disposition**: DESIGN-INTENT (scanning repo content via LLM is the app's purpose; the only command-exec sink (Bash) is gated behind explicit operator CLI opt-in `--enable-bash`; no deterministic code-eval/SQL/path/redirect/XXE/LDAP/upload sink is reached).

### #25 — second-order owner/name from URL (`parse_owner_repo`) — NO-MATCH (clone-gated)
**Source**: `_github.py:35` `parse_owner_repo`, trust=second-order (parsed from repo/destination URL).

Flow: `parse_owner_repo` returns `(parts[0], parts[1])` of the URL path (`_github.py:43-56`). Consumers:
- `publish.py:242` `source_owner, source_name = _parse_owner_repo(source_repo_url)` → `publish.py:327` `rel_path = f"{source_owner}/{source_name}/..."` → `publish.py:331-338` `target = dest_clone / source_owner / source_name / ...` → `publish.py:343` `shutil.copytree(results_dir, target)`; `publish.py:347` `git add -- rel_path`; `publish.py:341` `shutil.rmtree(target)`.
- `publish.py:76` `_parse_owner_repo(publish.destination_repo)` → `publish.py:91,102,119,128,135` httpx to `f"{api}/repos/{owner}/{name}/..."`.
- `issues.py:294,932` `parse_owner_repo(target_repo_url)` → httpx (see #8).

Sink evaluation:
- **Path traversal** (`publish.py:331-343`, `shutil.copytree`/`rmtree`/`git add`): `parse_owner_repo` does NOT sanitize `owner`/`name` — a URL like `https://github.com/../repo` would yield `owner=".."`, making `target = dest_clone / ".." / "repo"` traverse above the publish workdir. HOWEVER: in scan mode, `publish_results` is only reached AFTER `shallow_clone` succeeds (`__main__.py:902-919`). `shallow_clone` raises `RuntimeError` on non-zero git exit (`clone.py:131-137`), aborting the run before publish. git/HTTP normalize `..` in the URL path, so a `..` owner resolves to a non-existent repo → clone fails → publish never runs. The traversal owner cannot reach the publish path-construction sink from a successful scan. (The `--no-scan + --issues` path skips publish entirely; it only feeds `parse_owner_repo` into fixed-host httpx URLs — no filesystem path.)
- **SSRF/URL injection** (httpx `f"{api}/repos/{owner}/{name}/..."`): `api` is fixed to the configured GitHub host (`_github.py:24-32`). owner/name are path segments; they cannot change the host. `..` segments are path-normalized by the HTTP client and do not redirect to an internal service. Auth is `BrokerTokenAuth` (host-scoped GitHub token); no token attaches to a different host.
- **Gate 2a (attacker-controlled?)**: source_repo_url derives from #1 (operator-supplied). Per threat model an attacker can influence it, but the clone-gate prevents traversal-shaped values from reaching publish.

**Disposition**: NO-MATCH (path-traversal variant unreachable: clone stage rejects `..`-owner URLs before publish_results runs; SSRF variant neutralized by fixed-host API base and path-segment-only interpolation).

## CROSS-CLASS flags

None. No assigned input reaches a sink belonging to the NAV or LOG class groups in a way that requires a cross-class flag. The token-scoping defense (`_url.inject_token`) is a NAV/confused-deputy control that was evaluated and found effective (host-match enforced at `_url.py:114`), so no token-leak finding is raised.

## Absent-input analysis (Conditional Validation Bypass)

Checked each input gating a security-critical block:
- **#1 targets**: required positional (`nargs="+"`); absent → argparse error. Fail-closed.
- **#11 enable_bash** (gates Bash tool): default `False` (`__main__.py:241`). Absent → Bash not added (`runner.py:644`). Fail-closed (no command exec). Additionally, `--enable-bash` without `--no-read-only` is rejected at `__main__.py:1252-1258`; `--no-read-only` without `--enable-bash` rejected at `__main__.py:1259-1265`. Paired invariant re-asserted at `runner.py:847-858`.
- **#12 read_only** (gates read-only prompt + bash pairing): default True (`__main__.py:224`, `runner.py:846`). Absent → read-only. Fail-closed.
- **Token presence** for issues/publish: `_validate_modes` (`__main__.py:483-497`) raises ValueError if `scan_token`/`reports_token` missing for the enabled stage. Fail-closed. `_preflight_standalone_tokens` (`__main__.py:523-590`) re-verifies each token against GitHub before cloning. Fail-closed.

No Conditional Validation Bypass findings — every security gate fails closed when its gating input is absent.

## Completeness check

All 9 assigned inputs (#1, #5, #6, #8, #11, #12, #19, #23, #25) have a disposition recorded. No CANDIDATE findings in the INJ class group for partition SG-1.
