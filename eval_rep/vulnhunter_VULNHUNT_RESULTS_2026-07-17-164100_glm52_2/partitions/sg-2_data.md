# Partition SG-2 (verify) — Trace Agent Data

**Entry point**: `--mode=verify` (`python -m agent ... <issue-urls>`) via `vulnhunter-agent/agent/__main__.py:82`. PRODUCTION (no env gate).

**App-specific files (scope)**:
- `vulnhunter-agent/agent/verify.py` — `run_verify` orchestrator
- `vulnhunter-agent/agent/verify_extract.py` — extract markers from GitHub issue body/comments; `_RE_RESULTS_DIR:88`, `_RE_*` regex anchored extraction
- `vulnhunter-agent/agent/verify_resolve.py` — `stage_report` → `download_named_report`; `shutil.copytree(downloaded.path, target)` :252; `destination_dir / results_dir_name` :249
- `vulnhunter-agent/agent/issues_remote_report.py` — sparse-checkout + report fetch; `_run` subprocess :69 (**lacks** `_GIT_EXECUTABLE` swap); `sparse-checkout set --no-cone f"/{sparse_path}/*"` :128
- `vulnhunter-agent/agent/verify_runner.py` — `_run_verify_session` (Claude SDK); `client.query(prompt)` :296; cwd = scratch dir with attacker-authored `comments.md` + report + repo content; `json.loads` manifest/schema :196,206
- `vulnhunter-agent/agent/verify_post.py` — verdict comment POST (httpx) :108
- `vulnhunter-agent/agent/_github_verify.py` — GraphQL edits lookup :195,241,269
- `vulnhunter-agent/agent/clone.py` (shared with SG-1)
- `vulnhunter-agent/agent/_url.py`, `_github.py`, `auth.py`, `token_client.py`, `config.py`, `build_settings.py`, `audit.py`

**Shared infrastructure nodes used**: `_url`, `auth`/`token_client`, `config`, `build_settings`, `audit`/`_stream_events`/`audit_extract`.

## Assigned inputs

| # | Source | Location | Variable | Entry | Trust |
|---|---|---|---|---|---|
| 2 | CLI positional | `__main__.py:109` | `args.targets` (issue URLs) | `--mode=verify` | local |
| 9 | CLI flag | `__main__.py:252` | `args.commit` (SHA) | verify | local |
| 10 | CLI flag | `__main__.py:258` | `args.scratch_dir` | verify | local |
| 20 | second-order: GitHub issue body | `verify_extract.py:117-133` | `vulnfix_key`, `finding_id`, `results_dir` | verify extraction | second-order |
| 21 | second-order: GitHub comment bodies | `verify_extract.py:200-215` | `comments` list | comments.md | second-order |
| 22 | second-order: published report dir name | `verify_resolve.py:249` | `results_dir_name` | stage_report | second-order |
| 24 | second-order: GitHub issue number | `issues.py:381,423` | `number` | issue posting | second-order |
| 25 | second-order: owner/name from URL | `_github.py:35` | `owner`,`name` | clone/publish/issues | second-order |

## Phase-1 sink hints (candidates to evaluate; verify in source)

- `shutil.copytree(downloaded.path, target)` — `verify_resolve.py:252`; `target = destination_dir / results_dir_name` :249 — **results_dir_name from GitHub issue body (attacker-authored)**. Path-traversal blocked by `verify_extract._RE_RESULTS_DIR:88` regex; verdict-skewing accepted risk (docstring :218-232, CWE-345). VERIFY the regex actually blocks `../` and absolute paths.
- `subprocess.run(cmd,...)` — `issues_remote_report.py:69` — `_run` is the **only** subprocess site that does NOT swap in absolute `_GIT_EXECUTABLE` (Bandit B607 residual). argv static list — confirm no interpolation of attacker data.
- `sparse-checkout set --no-cone f"/{sparse_path}/*"` — `issues_remote_report.py:128` — `sparse_path = f"{source_owner}/{source_name}"` from repo URL. CWE-88/22 candidate via path interpolation into git argv.
- `subprocess.run([git,"clone",...])` / fetch / checkout — `clone.py` (shared; commit hex-SHA validated :205).
- `httpx.AsyncClient` POST/PATCH/GET — `verify_post.py:108`, `_github_verify.py:195,241,269` — GraphQL edits.
- `httpx` `f"{api}/repos/{owner}/{name}/issues/{number}/comments"` — `issues.py:423`, `verify_post.py` — number from issue URL.
- Prompt-injection sink: `client.query(prompt)` (verify) — `verify_runner.py:296`; cwd = scratch dir with attacker-authored `comments.md` + report + repo content.
- `json.loads` — `verify_runner.py:196,206` (manifest + schema).

## Threat model (from Phase 1 Step 2)

- App-layer auth / caller identity binding / per-resource authorization: all `NONE` for SG-2. Issue URLs are positional args; issue-body markers are **not cryptographically bound** to a finding. `verify_resolve.stage_report:218-232` explicitly accepts no authenticity binding (CWE-345).
- **Attacker profile**: any party that can supply issue URLs / issue-body markers to the operator (or influence the issue queue if unattended).
- **Attacker controls**: issue URLs (#2), issue body markers (#20-22), comment bodies (#21), repo content, GitHub API responses.
- **Attacker does NOT control**: agent GitHub tokens, `ANTHROPIC_API_KEY`, configured `destination_repo`, `--enable-bash`, tool allow-list.

## Phase-1 prioritization note (highest priority partition)
SG-2 is the **highest-priority** partition: attacker-authored issue-body markers reach a file-path sink (`verify_resolve.py:249`) and a sparse-checkout argv (`issues_remote_report.py:128`); CWE-345/22/88 candidates. `issues_remote_report._run:69` lacks the absolute-git-path hardening present elsewhere. The verify flow lets an attacker-authored issue body select which published report the verify agent reads (verdict-skewing) — evaluate whether this is a true capability gain (Gate 3) or documented/accepted design intent.
