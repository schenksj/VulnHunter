# SG-1 — INJ trace results

Scope: `vulnhunter-agent/agent/{__main__,clone,_url,_github,repo_properties,runner,build_settings,manifest}.py`
(+ traced into `config.py`, `auth.py`, `token_client.py`, `verify_resolve.py` as callers).

## Candidates

#### [VULN-SG1-INJ-001] Repo-controlled git branch name interpolated into the /vulnhunt LLM kickoff prompt
- **Input**: AP-71 (git branch name of the scanned repo, `runner.py:288-292` via `_run_git("rev-parse","--abbrev-ref","HEAD")`)
- **Class**: CWE-94 (instruction/prompt injection into an LLM control channel; adjacent CWE-77 when `--enable-bash`)
- **Severity**: High
- **Location**: `vulnhunter-agent/agent/runner.py:205-213` (prompt assembly), reached from `runner.py:664-672`
- **Gate 0**: Not intended behavior. The prompt block is explicitly labeled "Pre-resolved scan metadata (use these literal values)" — it is metadata plumbing, not a feature that lets the scanned repo address the model.
- **Gate 1**: Reachable. `_build_vulnhunt_prompt` called at `runner.py:664` in `run_vulnhunt`, which is the sole scan path from `__main__.py:910`. Production, non-test.
- **Gate 2a**: Attacker-controlled. Threat model G1 — anyone who publishes a repo that gets scanned controls its default branch name. `shallow_clone` (`clone.py:120`) clones the default branch; `_git_branch_label` reads it back verbatim.
- **Gate 2b**: No sanitization anywhere on the path. `_run_git` (`runner.py:411-451`) only `.strip()`s stdout. `_git_branch_label` f-strings it into `"<branch> [<sha>]"`; `_build_vulnhunt_prompt` f-strings that into the prompt. No escaping, no length cap, no allowlist. (Git's own ref-format rules block NUL/newline/space, so the injected text is confined to one line — this constrains, but does not eliminate, the injection.)
- **Gate 3**: New capability. The G1 baseline is "publish a repo and get it scanned"; it does NOT include placing attacker text into the orchestrator's *system-adjacent* kickoff prompt, which is processed before and outside the repo-content-is-untrusted framing the skill applies to file contents. Concretely the attacker gets a channel to steer the agent that also holds the Anthropic bearer, the GitHub scan/publish tokens, and (with `--enable-bash`, `runner.py:645-647`) the Bash tool.
- **Entry Point**: `python -m agent --mode=scan <repo-url>` (`__main__.py:1298` → `_run_scan_flow` → `run_vulnhunt`).
- **Data Flow**: attacker default branch name → `git rev-parse --abbrev-ref HEAD` (`runner.py:289`) → `_run_git` returns raw stdout (`runner.py:451`) → `_git_branch_label` (`runner.py:292`) → `_git_context()["branch_label"]` (`runner.py:346`) → `run_vulnhunt` (`runner.py:570`) → `_build_vulnhunt_prompt(branch_label=...)` (`runner.py:669`) → `f"- VULNHUNT_BRANCH: {branch_label}"` (`runner.py:211`) → SDK prompt (`runner.py:707`).
- **Root Cause**: Untrusted repo metadata is concatenated into an LLM instruction string with no delimiting, escaping, or validation.
- **Exploitability**: Practical — single `git branch -m` on the repo the scanner is pointed at. Limited by git's ref charset (no newline/space/colon), so the payload must be single-line dot/slash/dash separated text.

#### [VULN-SG1-INJ-002] `_derive_repo_name` can emit `.` or `..`, escaping the clone base directory
- **Input**: AC-2 (`repo_url` CLI positional, `__main__.py:797`) — and, via the same function, the attacker-influenceable additional-repo hint that reaches `clone_additional_repo` (`verify_resolve.py:148`)
- **Class**: CWE-22 (path traversal) / CWE-706
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/clone.py:46-55` (`_derive_repo_name`), consumed at `clone.py:83`, `clone.py:88`
- **Gate 0**: Not intended. The function's stated contract is "extract a filesystem-safe repo name"; producing a relative-traversal token is a failure of that contract.
- **Gate 1**: Reachable. `shallow_clone` called at `__main__.py:902`, `verify_resolve.py:148`, `verify_resolve.py:188`, `clone.py:211`. All production.
- **Gate 2a**: Attacker-controlled on the `verify_resolve.clone_additional_repo` path — the URL comes from an issue-comment repo hint (threat model G2: any GitHub user who can comment). `resolve_repo_hint` (`verify_resolve.py:88-99`) validates only the **host** against `allowed_clone_hosts`; the path is unconstrained. Operator-controlled on the `__main__.py:902` scan path.
- **Gate 2b**: `re.sub(r"[^A-Za-z0-9._-]", "_", last)` (`clone.py:53`) whitelists `.`, so the last path segment `..` survives intact, and `...git` → `..` (the `.git` strip at `clone.py:51-52` runs first). Result: `target = base / ".."` (`clone.py:83`). There is no `resolve()`-and-contains check on `target`, unlike the `base` handling at `clone.py:81`.
- **Gate 3**: New capability. (a) `target.exists()` is True for `base/..`, so with `re_clone=False` (the `clone_additional_repo` default) the function returns the clone base's **parent** as "the cloned repo" (`clone.py:85-87`); the verify agent then reads that whole directory — other scanned repos, scratch state, prior reports — into the LLM context. (b) With `re_clone=True` the same value reaches `shutil.rmtree(target)` (`clone.py:89`), recursively deleting the parent of the clone base. Neither is available from the G1/G2 baseline.
- **Entry Point**: `--mode=verify <issue-url>` (additional-repo hint) and `--mode=scan <repo-url>`.
- **Data Flow**: URL path → `urlparse().path` (`clone.py:48`) → last segment (`clone.py:50`) → `.git` strip (`clone.py:51`) → charset sub keeps `.` (`clone.py:53`) → `base / name` (`clone.py:83`) → `target.exists()` reuse-return (`clone.py:86`) / `shutil.rmtree(target)` (`clone.py:89`) / `git clone -- <url> <target>` (`clone.py:120`).
- **Root Cause**: Filename sanitizer allowlists `.` without rejecting the reserved names `.` and `..`, and the derived path is never re-resolved against the base.
- **Exploitability**: Straightforward for the verify path (post a comment containing a repo hint `https://github.com/x/...git`); requires a hostile operator URL on the scan path.

#### [VULN-SG1-INJ-003] Clone directory is keyed on bare repo basename — cross-owner clone-cache collision
- **Input**: AC-2 (`repo_url`) + AC-5 (`--clone-dir` / `config.scan.clone_base_dir`)
- **Class**: CWE-706 (use of incorrectly-resolved name) / cache poisoning
- **Severity**: Medium
- **Location**: `vulnhunter-agent/agent/clone.py:46-55` and `clone.py:83-87`
- **Gate 0**: Reuse-if-present is a deliberate speed feature, but the *identity* collapse (dropping host and owner from the key) is not — the code documents the target as `<clone_base_dir>/<repo_name>` with no owner namespacing.
- **Gate 1**: Reachable — same four call sites as VULN-SG1-INJ-002.
- **Gate 2a**: Attacker-controlled. Threat model G1 baseline is exactly "publish a repository and get it scanned"; the attacker chooses the repo *name*.
- **Gate 2b**: None. `_derive_repo_name` deliberately discards everything but the last path segment; `shallow_clone` performs no `git remote get-url origin` comparison before the `return target` at `clone.py:87`.
- **Gate 3**: New capability. After `evil/widget` is scanned into `<base>/widget`, a subsequent scan of `acme/widget` (without `--re-clone`) silently reuses the attacker's tree. The scan report, the published results, and the filed issues are then attributed to `acme/widget` — the attacker gets content published under the operator's identity into a repo they do not control, which the documented baseline does not grant them.
- **Entry Point**: `python -m agent --mode=scan <repo-url>` (`__main__.py:902`).
- **Data Flow**: `repo_url` → `_derive_repo_name` (host+owner discarded, `clone.py:47-50`) → `target = base / name` (`clone.py:83`) → `if target.exists() and not re_clone: return target` (`clone.py:85-87`) → `run_vulnhunt(clone_dir=...)` (`__main__.py:910`) → publish/issues stages.
- **Root Cause**: Cache key omits the fields that establish repo identity (host, owner).
- **Exploitability**: Requires ordering (attacker repo scanned first, same clone base, no `--re-clone`). Realistic on a shared scanner host / batch runner.

## CROSS-CLASS

- CROSS-CLASS (AP-73, `runner.py:211` `Repository URL:` prompt line, suspected LOG/NAV) — `_normalize_repo_url` (`runner.py:302-328`) explicitly "falls through unchanged" on non-matching input and the docstring assumes `git remote get-url origin` "never returns free-form garbage". On the scan path origin is the operator URL (post-scrub, `clone.py:143-147`), so it is not repo-controlled today; the assumption is a latent fragility, not a live INJ finding.
- CROSS-CLASS (AC-40, `__main__.py:634` and AC-41/42, `repo_properties.py:177`, suspected LOG) — GitHub response body (`resp.text[:500]` / `[:200]`) is embedded in exception text and log lines without passing through `_url.redact()`, unlike every other logged remote string in the codebase.
- CROSS-CLASS (AC-51/AC-52, `runner.py:434-440`, `__main__.py:424-427`, `clone.py:158-162`, suspected LOG) — git stderr from a repo-controlled clone is logged; `clone.py:161` redacts, `runner.py:437` and `__main__.py:426` do not.
- CROSS-CLASS (AC-53, `runner.py:228-245` `_find_results_dir` / `runner.py:565` `_compute_results_dir`, suspected NAV) — the results-directory basename becomes `report_id` (`runner.py:566`) and flows into publish paths and issue URLs. A scanned repo cannot inject one (`_check_no_prior_results`, `runner.py:414-431`, hard-fails when the clone already contains a `*_VULNHUNT_RESULTS_*` dir), but the model can create a sibling dir during the scan and `_find_results_dir` picks by mtime with no name validation.
- CROSS-CLASS (AC-31, `clone.py:95,237` `os.environ.copy()` into git subprocess, suspected NAV) — the full parent environment (including `GIT_SSH_COMMAND`, `GIT_CONFIG_*`, credential helpers) is inherited; only `GIT_TERMINAL_PROMPT` is pinned. Operator-trust origin, so no INJ finding.

## SAFE / NO-MATCH / DESIGN-INTENT

- SAFE (AC-1, AC-4, AC-6..AC-14, AC-19..AC-27) — flags are `store_true`/`choices`-constrained or feed booleans, log levels and OTEL attributes; none reach an INJ sink. `--model` reaches `_model_tag` (`runner.py:100-129`, regex digit extraction) and `json.dumps`'d settings env (`build_settings.py:213-218`) only.
- DESIGN-INTENT (AC-3, AC-5, AC-16, AC-22, AC-23) — `--config`, `--clone-dir`, `--scratch-dir`, `--audit-*-path` are operator-chosen filesystem locations; choosing them is the flag's purpose. Threat model states operator CLI/config is not attacker-controlled.
- SAFE (AC-15 `--commit`) — hard-gated by `_COMMIT_SHA_RE = ^[0-9a-f]{7,40}$` (`clone.py:25`, enforced `clone.py:205-208`) before reaching the fetch/checkout argv.
- SAFE (AC-28, AC-29, AC-30, AC-32, AC-33..AC-36) — config/env/TOML resolution (`config.py:330-406`) is operator-trust per the threat model. Config values reaching argv/URLs (`github.host` → `_github.api_base:26-30` → `f"{api}/installation/repositories"`, `__main__.py:577`) are operator-supplied; Gate 2a fails.
- SAFE (AC-31 as INJ) — argv at `clone.py:120` and `clone.py:245-253` is statically constructed with a `--` end-of-options separator, plus `_reject_option_like` (`clone.py:31-42`) refusing leading-dash URLs. No shell (`shell=True` absent everywhere in scope). No command injection.
- SAFE (AC-37) — broker token file is written by an adjacent trusted process; `_read_token_field` (`token_client.py:104-111`) type-checks and rejects empty. It reaches an httpx header (`token_client.py:92`), where httpx rejects CR/LF in header values — no CWE-93.
- SAFE (AC-38, AC-39) — `access_token` reaches `json.dumps`'d settings (`build_settings.py:148`, `:227`) and an httpx bearer header; both contexts are escape-safe. `expires_in` is `int()`-coerced (`auth.py:143`).
- SAFE (AC-41, AC-42 as INJ) — `_coerce_from_payload` (`repo_properties.py:191-215`) type-checks each entry, ignores any property not in the operator-authored `property_map`, and `_stringify` (`repo_properties.py:218-235`) produces plain strings that terminate in audit JSON fields. No INJ sink.
- SAFE (AC-55, AC-56, AP-80) — build-version constant and the bundled JSON schema are repo-internal; `manifest.py:113-116` loads the schema from a path derived from `__file__` only.
- SAFE (manifest write path) — `manifest.py:100-107` writes to `results_dir / "scan_manifest.json"` (constant filename) after Draft-2020-12 validation; content is `json.dumps`'d. No injection.
- NO-MATCH (AC-7, AC-17, AC-18, AC-21) — `--scan-id` reaches only an OTEL resource-attribute string (`build_settings.py:196-198`); the rest are booleans.
- NO-MATCH (AP-76..AP-79, AP-81) — environment copy, model name, and secrets; no INJ sink in scope. Secrets handling is a LOG-class concern.
- NO-MATCH — no SQL, XML/XXE, LDAP, XPath, GraphQL/ES DSL, HTML/template rendering, `eval`/`exec`, file-upload receiver, or navigation/redirect sink exists anywhere in the SG-1 file scope (verified by grep for `etree|xml|sqlite|execute\(|innerHTML|render|Template|yaml.load|pickle` and for `subprocess|eval|exec`).
