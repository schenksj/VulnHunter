# Phase 1 — Reconnaissance / Attack Surface Report

**Target**: `/Users/schenksj/tmp/x/vulnhunter` (branch `main`, commit `8c2e20a`)
**Mode**: READ-ONLY (no dependency install, no project code executed)

---

## Step 1 — Structural Overview

**Languages**: Python 3 (~23k LOC production), Bash (install/uninstall + 4 skill scripts), Markdown (skill prompt files — these are *executable-by-LLM* instruction assets, not compiled code, but they define the agent's behavior and are treated as configuration).

**Frameworks / libraries**:
- `argparse` (all CLI entry points), `asyncio` (agent orchestration)
- `httpx` (all outbound HTTP: GitHub REST/GraphQL, OAuth token endpoint)
- `tomllib` (config), `json`, `jsonschema` (Draft202012Validator) for artifact validation
- `claude-agent-sdk` / `claude` CLI subprocess (LLM invocation)
- `graphifyy>=0.8.14,<0.9.0` + `jsonschema>=4.18` (vulnhunter-fix runtime deps, `install.sh:19`)
- `git` and `gh` CLIs invoked as subprocesses throughout

**No web framework, no ORM, no server.** There is no HTTP listener, webhook receiver, socket bind, or daemon loop anywhere in the tree (verified: zero hits for Flask/FastAPI/Django/aiohttp.web/`.listen(`/`bind(`). `vulnhunter-agent/vulnhunter/app.py` is a 5-line `print("Hello, Python Project!")` stub with zero attack surface.

**Module structure — 4 production components:**

| Component | Root | Role |
|---|---|---|
| C1 `vulnhunter-agent` | `vulnhunter-agent/agent/` | CLI agent: clones target repos, runs the vulnhunt skill via the Claude SDK, publishes results, files/verifies GitHub issues |
| C2 `harness` | `harness/local_harness/` | Local batch + benchmark harness; clones repos, runs `claude` scans, LLM-judges results |
| C3 `vulnhunter-fix` | `vulnhunter-fix/vulnhunter_fix/` + `vulnhunter-fix/scripts/` | Remediation tooling: worktree management, gate scripts, artifact validators, call-graph builder |
| C4 `install` | `install.sh`, `uninstall.sh` | Copies skill directories into `~/.claude/skills` |

Skill prompt directories (`vulnhunt/`, `vulnhunt-fix-verify/`, and the `.md` phase files under `vulnhunter-fix/`) contain no executable code. `eval_rep/` and `.vulnhunter-fix/` are prior scan output / working state — excluded from the audit as generated artifacts. `*/tests/` excluded per Operating Principle #5.

### Step 4 — Build-Time Code Swapping Detection

`install.sh:93-126` iterates `SKILLS=(...)` and runs `rm -rf "$dst"` then `cp -R "$src" "$dst"` from the repo tree into `$HOME/.claude/skills/<name>`. This is a straight copy of repo source — **no prod/mock variant directories exist**, no `ln -s`, no rsync-from-alternate-source, no Dockerfile/bundler swap. `.oss-sync.json` is a provenance marker only.

**Conclusion: the repo tree IS the production code.** Read sinks directly from the paths cited below.

One related item worth Phase 2 attention: `vulnhunter-fix/scripts/_skill_bootstrap.py:52-57` performs `os.execv(_VENV_PY, [_VENV_PY, *sys.argv])` **at import time**, re-executing every gate script under `<skill>/.venv/bin/python3`. That interpreter path is created by `install.sh:55-60` under `$HOME`. Write access to the installed skill dir yields execution in every script that imports the bootstrap.

---

## Step 1a — Sink Inventory

No `eval`, `exec`, `shell=True`, `pickle`, `yaml.load`, `os.system`, `tarfile`/`zipfile`/`extractall`, or SQL anywhere in production code (verified by grep across all four components). The sink classes present are: **subprocess argv**, **filesystem path/delete**, **outbound URL construction**, **LLM prompt construction**, and **GitHub content emission**.

### S-A. Subprocess argv (git / gh / claude / python)

| ID | file:line | Sink | Notes |
|---|---|---|---|
| SK-01 | `vulnhunter-agent/agent/clone.py:118` | `git clone --progress --depth 1 -- <url> <target>` | Guarded by `_reject_option_like` (`clone.py:31`) + `--` terminator |
| SK-02 | `vulnhunter-agent/agent/clone.py:148,224,250,275` | `git` scrub / rev-parse / fetch / checkout | commit SHA-regex-validated at `clone.py:28` |
| SK-03 | `vulnhunter-agent/agent/publish.py:170,298` | `git` via `_run()`, inline `git fetch` | absolute `_GIT_EXECUTABLE` |
| SK-04 | `vulnhunter-agent/agent/issues_remote_report.py:69` | `subprocess.run(cmd)` | `cmd[0]` is the **bare string `"git"`** — PATH-dependent, unlike every sibling module |
| SK-05 | `vulnhunter-agent/agent/runner.py:375`, `__main__.py:412` | `git rev-parse` in clone dir | |
| SK-06 | `harness/local_harness/clone.py:70,75,96,104,137` | `git remote add / fetch / clone / checkout` | **No validation of any kind** — no leading-`-` rejection, no `--` terminator, no SHA check |
| SK-07 | `harness/local_harness/scan.py:206-224` | `Popen(["claude","-p",prompt,"--add-dir",folder,"--permission-mode","acceptEdits","--allowedTools","Bash"...])`, `cwd=folder` | Bash+acceptEdits granted inside an untrusted cloned repo — largest blast radius in C2 |
| SK-08 | `harness/local_harness/benchmark/judge.py:92` | `claude -p <prompt>` | prompt embeds untrusted scan README |
| SK-09 | `harness/local_harness/benchmark/analyze_misses.py:262-280` | `claude -p ... --add-dir <repo_dir> --add-dir <results_dir>` | dirs come from LLM-populated state JSON |
| SK-10 | `vulnhunter-fix/scripts/clone_repo.sh:44` | `gh repo fork "$OWNER_REPO" --fork-name "$FORK_REPO_NAME" $FORK_TARGET --clone=false` | **`$FORK_TARGET` unquoted** (built at `:40`); `$OWNER_REPO` from `sed` over an arbitrary URL |
| SK-11 | `vulnhunter-fix/scripts/clone_repo.sh:96,108` | `git ... clone "https://github.com/${OWNER_REPO}.git" "${TARGET_DIR}/${REPO_NAME}"` | URL prefix blocks flag injection; path components unvalidated |
| SK-12 | `vulnhunter-fix/scripts/clone_repo.sh:68-91` | heredoc python → `gh api repos/{fork_full}/collaborators/{user} -f permission=<role>` | user/role from `collaborators.json` |
| SK-13 | `vulnhunter-fix/scripts/check_repo_access.sh:15` | `gh api "repos/${OWNER_REPO}"` | `OWNER_REPO` from `sed` on arbitrary URL; `../` traverses the API path |
| SK-14 | `vulnhunter-fix/scripts/setup_worktree.sh:102,107,109` | `git fetch origin "$BASE_BRANCH:$BASE_BRANCH"`, `git worktree add ... "$BASE_BRANCH"` | **`$3 BASE_BRANCH` is the only positional never validated** (KEY at `:32`, SLUG at `:46` are) |
| SK-15 | `vulnhunter-fix/scripts/run-gates.py:293` | `subprocess.run([sys.executable, str(script), *argv_tail])` | argv tail built from LLM-written `result.json` fields; no `--` separator |
| SK-16 | `vulnhunter-fix/scripts/check-scope.py:55-59` | `git -C <repo_root> diff --name-only "{base}...{branch}" --` | branch/base flag-checked; `--repo-root` is not |
| SK-17 | `vulnhunter-fix/scripts/check-committed-test-naming.py:55,80,100,117` | `git rev-parse/diff/show <ref>` | `--base` unvalidated |
| SK-18 | `vulnhunter-fix/scripts/worktree-reset.py:41,107,116` | `git reset --hard <baseline> --`, `git clean -fdx` | **destructive**; guarded by `_unsafe_worktree_reason` (`:60-86`) + `_looks_like_sha_or_ref` (`:55`) |
| SK-19 | `vulnhunter-fix/vulnhunter_fix/graph/fallback.py:127` | `grep -rIin -E <pattern> <root>` | pattern `re.escape`d ✅ |
| SK-20 | `vulnhunter-fix/scripts/preflight.py:71,90,105,154,227,231,245` | `git`/`gh` version + status probes | constant argv |
| SK-21 | `vulnhunter-fix/scripts/pr-body-check.py:61` | `pytest` via `shutil.which` | |
| SK-22 | `install.sh:60` | `pip install "${VULNFIX_DEPS[@]}"` | network fetch from PyPI, version-ranged, **no hash pinning** |
| SK-23 | `vulnhunter-fix/scripts/_skill_bootstrap.py:57` | `os.execv(_VENV_PY, ...)` at import | see Step 4 |

### S-B. Filesystem (path construction / delete / write)

| ID | file:line | Sink |
|---|---|---|
| SK-30 | `vulnhunter-agent/agent/clone.py:80,88,126,133` | `mkdir` + `shutil.rmtree(target)`; target from `_derive_repo_name` (`:43`, sanitized `[A-Za-z0-9._-]`) |
| SK-31 | `vulnhunter-agent/agent/publish.py:325-343` | `rmtree(target)` + `copytree(results_dir, target)`; path from `parse_owner_repo` (`_github.py:35`) — **no `..` rejection** |
| SK-32 | `vulnhunter-agent/agent/verify_resolve.py:146,177,234,251-252` | `mkdir` + `rmtree(target)` + `copytree`; `target = destination_dir / results_dir_name` where the name is **marker-derived from an attacker-authored issue body** |
| SK-33 | `vulnhunter-agent/agent/verify.py:301,815,995,1011` | `mkdir`; `_contained_run_dir` guard at `:751-764`, `_sanitize_clone_subdir` at `:1036-1064` |
| SK-34 | `vulnhunter-agent/agent/audit.py:333,339` | `mkdir` + `os.open(path, O_CREAT, 0o600)` at CLI/env-controlled audit paths |
| SK-35 | `vulnhunter-agent/agent/{verify_extract.py:340, manifest.py:104, verify_runner.py:282,290, runner.py:618}` | `write_text` / `mkdir` |
| SK-36 | `harness/local_harness/clone.py:57,91,130` | `shutil.rmtree(target_dir)`; target from unvalidated `repo_name`/`commit_hash` |
| SK-37 | `harness/local_harness/batch/run.py:54` | `os.path.join(BATCH_CLONE_BASE_DIR, name)` → `shallow_clone` → `rmtree`; `name = url.rstrip("/").split("/")[-1]` |
| SK-38 | `harness/local_harness/scan.py:88,108,112` | `rmtree(full_path)` / `os.remove(log_file)`; `entry` = any dir name matching `*_VULNHUNT_RESULTS_*` inside a scanned repo |
| SK-39 | `harness/local_harness/batch/utils.py:72-73` | `rmtree(dst)` + `copytree(src,dst)`; `dst = upload_dir / rdir` from repo dir listing |
| SK-40 | `vulnhunter-fix/scripts/validate-verification.py:100-108` | `p = worktree / file; p.open()` — `file` taken verbatim from the PR-body citation regex `\(([^:()]+):(\d+)\)` at `:49`. Absolute path or `../` both unblocked |
| SK-41 | `vulnhunter-fix/scripts/{sweep-root-causes.py:358, parse-tier-judgment.py:119, build_graph.py:124,162,173, graph/build.py:99}` | arbitrary `write_text` / `mkdir` at CLI-supplied paths |
| SK-42 | `vulnhunter-fix/scripts/worktree-reset.py:132-136` | `mkdir(parents=True)` + append to `<--repo-work-root>/retry_log.jsonl` |
| SK-43 | `install.sh:55,118`; `uninstall.sh:23,26` | `rm -rf "$venv"` / `rm -rf "$dst"`; HOME-guarded (`install.sh:6-9`, `uninstall.sh:7-10`) |

### S-C. URL construction / outbound requests (SSRF + credential leakage)

| ID | file:line | Sink |
|---|---|---|
| SK-50 | `vulnhunter-agent/agent/_url.py:80-126` | `inject_token` — **the credential-attachment decision point**: HTTPS-only, exact host match, no pre-existing userinfo, optional `allowed_path_prefixes` |
| SK-51 | `vulnhunter-agent/agent/_github.py:24-32` | `api_base(host)` → `f"https://{host}/api/v3"` |
| SK-52 | `vulnhunter-agent/agent/_github_verify.py:311,370` (`_next_link` at `:384`) | **Follows the `Link: rel="next"` URL from the response verbatim**, no host re-validation |
| SK-53 | `vulnhunter-agent/agent/_github_verify.py:246,460,553,578` | REST + GraphQL endpoints |
| SK-54 | `vulnhunter-agent/agent/{repo_properties.py:129, issues_fetch.py:92, issues.py:256,336,382,424}` | GitHub API calls |
| SK-55 | `vulnhunter-agent/agent/auth.py:118` | OAuth client-credentials POST with `client_secret` |
| SK-56 | `vulnhunter-agent/agent/token_client.py:92` | `Authorization: Bearer` injection per request |
| SK-57 | `vulnhunter-agent/agent/{issues_render.py:86-89,238, __main__.py:577}` | report blob URL / installation preflight |

**URL-path-concatenation sweep (mandatory)**: f-string/`+` interpolation into an HTTP client URL argument occurs at SK-51, SK-53, SK-54 and in `verify_resolve.py:100` (alias→clone URL). All GitHub REST paths interpolate `owner`/`repo`/`issue_number`. `parse_owner_repo` (`_github.py:35`) applies **no traversal rejection**, so `..` segments can rewrite the API path (`repos/../../user`) — recorded as a Phase-2 candidate. `check_repo_access.sh:15` has the same shape in Bash.

### S-D. LLM prompt construction (prompt injection sinks)

| ID | file:line | Envelope |
|---|---|---|
| SK-60 | `vulnhunter-agent/agent/issues_extract.py:200-206` | `----- BEGIN REPORT -----` fence, **no nonce, no neutralization** — over the target repo's scan README (most attacker-controlled input in C1) |
| SK-61 | `vulnhunter-agent/agent/issues_dedup.py:137-163` | `<untrusted-data nonce="...">` — hardened |
| SK-62 | `vulnhunter-agent/agent/verify_refs.py:132-136` | fence; neutralized at `verify.py:966-972` |
| SK-63 | `vulnhunter-agent/agent/verify_extract.py:243-326` | `BEGIN/END UNTRUSTED USER CONTENT`; neutralized at `:58-70` |
| SK-64 | `vulnhunter-agent/agent/{runner.py:132-215, verify_runner.py:118-153}` | kickoff prompts embedding repo URL / branch label / paths |
| SK-65 | `harness/local_harness/benchmark/judge.py:47-53` | untrusted scan README spliced into the judge prompt, no envelope |
| SK-66 | `harness/local_harness/benchmark/analyze_misses.py:262` | diagnostic prompt over finding text |

### S-E. GitHub content emission (markup / content injection)

| ID | file:line | Sink |
|---|---|---|
| SK-70 | `vulnhunter-agent/agent/issues_render.py:104-118` | `_sanitize_for_issue_body` (`html.escape` + escape of `` \ ` [ ] ``) applied to 11 fields at `:136-152` — **not applied** to `SCAN_DATE`, `REPORT_URL`, `IDEMPOTENCY_KEY`, `VULN_ID`, `RESULTS_DIR_NAME` (`:155-160`), two of which are model-supplied and land in machine markers re-parsed by verify mode |
| SK-71 | `vulnhunter-agent/agent/verify_post.py:55-80` | `_render_verdict_comment` — **posts the LLM's `issue_comment` markdown verbatim**, only a trust banner prepended |
| SK-72 | `vulnhunter-agent/agent/verify_post.py:168` | `archival_body = _ARCHIVAL_HEADER + original_body` — raw attacker-authored issue body echoed back as a comment |
| SK-73 | `vulnhunter-agent/agent/issues.py:328-336,419-424` | `_create_issue(title, body)`, `_post_issue_comment` |
| SK-74 | `vulnhunter-fix/scripts/detect_mode.sh:112-127` | prints unescaped `key=value` dispatch lines; a `RESULTS_PATH`/origin URL with `=`/newline can forge extra fields |

### S-F. Deserialization / regex (parsing untrusted structured data)

| ID | file:line | Sink |
|---|---|---|
| SK-80 | `harness/local_harness/{benchmark/judge.py:142, benchmark/analyze_misses.py:310, scan.py:128,157, benchmark/run.py:100, benchmark/finding_history.py:18, batch/utils.py:139}` | `json.loads` on LLM/child output and state files, **no schema validation**; `run.py:287` does `judgment["finding_id"]` on LLM-produced data |
| SK-81 | `vulnhunter-fix/scripts/{run-gates.py:267,277, sweep-root-causes.py:116,127,150, build_graph.py:145, validate-verification.py:110,115,124}` | LLM JSON consumed **without** schema validation before values reach argv/paths |
| SK-82 | `vulnhunter-fix/scripts/{validate-*.py, parse-tier-judgment.py:96}` | `jsonschema.Draft202012Validator` ✅ |
| SK-83 | `vulnhunter-fix/scripts/sweep-root-causes.py:254` | `re.finditer(pat, text)` with `pat` loaded from the `--patterns` markdown file, applied to every source file, no timeout — **ReDoS** |
| SK-84 | `vulnhunter-fix/scripts/parse_results.py:56-63,80-118,184-191,210-233` | 12 regexes over an LLM-written README, incl. multi-line `(.+?)…\|` table patterns |
| SK-85 | `harness/local_harness/benchmark/analyze_misses.py:78-106,123` | 5 regexes × every file in the results dir |
| SK-86 | `vulnhunter-agent/agent/config.py:421` | `tomllib.load` of the config file |
| SK-87 | `vulnhunter-agent/agent/{issues_extract.py:273-288, issues_dedup.py:316, verify_refs.py:109-148, verify_runner.py:165-171, _body_reconstruct.py:81}` | LLM JSON → typed records; `verify_runner` is schema-validated ✅ |

### Sink coverage cross-check (mandatory)

| Component | Sink entries present? |
|---|---|
| C1 `vulnhunter-agent/agent` | ✅ SK-01..05, 30..35, 50..57, 60..64, 70..73, 86, 87 |
| C1 `vulnhunter-agent/vulnhunter` | ✅ N/A — verified stub (`app.py`, 5 lines, no sinks) |
| C2 `harness/local_harness` | ✅ SK-06..09, 36..39, 65, 66, 80, 85 |
| C3 `vulnhunter-fix/vulnhunter_fix` | ✅ SK-19, 41 |
| C3 `vulnhunter-fix/scripts` | ✅ SK-10..18, 20..21, 23, 40..42, 74, 81..84 |
| C4 `install.sh`/`uninstall.sh` | ✅ SK-22, 43 |

No component has zero sinks.

---

## Step 1b — Input Inventory

**64 inputs across 12 entry points.**

Trust legend: **P** = privileged (local operator running the CLI) · **A** = authenticated-remote (GitHub API under the operator's token) · **U** = untrusted (any GitHub user who can open/comment/edit an issue, or anyone who controls the contents of a scanned repository) · **M** = model/LLM output (semi-trusted: derived from U, non-deterministic, must be treated as untrusted) · **E** = environment/deployment-adjacent.

### C1 — `vulnhunter-agent` (entry points EP-1, EP-2)

| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| 1 | CLI positional | `agent/__main__.py:797,862` | `repo_url = args.targets[0]` | EP-1 `--mode=scan` | P |
| 2 | CLI positional | `agent/__main__.py:1135` | `issue_urls = args.targets` | EP-2 `--mode=verify` | P |
| 3 | CLI flag `--clone-dir` | `agent/__main__.py:901` | `clone_base` | EP-1 | P |
| 4 | CLI flag `--scan-id` | `agent/__main__.py:914` | `args.scan_id` → OTEL attrs | EP-1 | P |
| 5 | CLI flag `--enable-bash` | `agent/__main__.py:916` | `args.enable_bash` → SDK tool allow-list | EP-1 | P |
| 6 | CLI flag `--issues-target-repo` | `agent/__main__.py:1052` | `target_repo_url` | EP-1 | P |
| 7 | CLI flag `--scratch-dir` | `agent/__main__.py:1111` | `scratch_dir` | EP-2 | P |
| 8 | CLI flag `--commit` (git ref) | `agent/__main__.py:1137` | `args.commit` | EP-2 | P |
| 9 | CLI flags `--audit-events-path`/`--audit-findings-path` | `agent/__main__.py:673-675` | `updates[...]` | EP-1,2 | P |
| 10 | CLI flag `--repo-property NAME=VALUE` (repeatable) | `agent/__main__.py:712-723` | `raw` → `values[name]` | EP-1,2 | P |
| 11 | Env var | `agent/config.py:344` | `VULNHUNT_AGENT_CONFIG` (config path) | EP-1,2 | E |
| 12 | Env var (generic override) | `agent/config.py:391` | `VULNHUNT_<SECTION>_<KEY>` — overrides **every** config key incl. hosts/tokens | EP-1,2 | E |
| 13 | Env var | `agent/config.py:446` | `ANTHROPIC_API_KEY` | EP-1,2 | E |
| 14 | Config file (TOML) | `agent/config.py:421` | `raw = tomllib.load(fh)` | EP-1,2 | P |
| 15 | Env inheritance into subprocess | `agent/clone.py:95`, `publish.py:259`, `issues_remote_report.py:67` | `os.environ.copy()` → git env (`GIT_*`, `GIT_SSH_COMMAND`, `http_proxy`) | EP-1,2 | E |
| 16 | File (token broker dir) | `agent/token_client.py:106` | `json.loads(path.read_text())["token"]` from `{scan,reports}.json` | EP-1,2 | P |
| 17 | File from cloned repo | `agent/issues_extract.py:198` | `content = readme.read_text()` (scan README) | EP-1 | **U** |
| 18 | Filesystem enumeration in clone | `agent/issues_extract.py:141-145` | `results_dir/poc/*`, `exploit_tests/*` filenames | EP-1 | U |
| 19 | LLM JSON | `agent/issues_extract.py:273-288` | `parsed["findings"][i]` → all 12 `Finding` fields | EP-1 | **M** |
| 20 | GitHub API response | `agent/issues_fetch.py:170-183` | `raw["number"/"title"/"body"/"html_url"/"labels"]` → `OpenIssue` | EP-1 | **U** |
| 21 | LLM JSON | `agent/issues_dedup.py:316` | `parsed["duplicates"]` | EP-1 | M |
| 22 | GitHub API response | `agent/repo_properties.py:182,213-219` | `entry["property_name"]`, `entry["value"]` | EP-1,2 | A |
| 23 | Remote git tree listing | `agent/issues_remote_report.py:140-152` | `owner_dir.rglob("*VULNHUNT_RESULTS*")` → `newest` | EP-1 (`--no-scan`) | A |
| 24 | Remote git tree listing | `agent/issues_remote_report.py:245-266` | `matches` for `results_dir_name` | EP-2 | A |
| 25 | GitHub API response | `agent/_github_verify.py:253-262` | `data["state"/"state_reason"/"title"/"body"/...]` → `FetchedIssue` | EP-2 | **U** |
| 26 | GitHub API response | `agent/_github_verify.py:298-305` | `item["body"]`, `item["user"]["login"]` → `IssueComment` | EP-2 | **U** |
| 27 | GitHub API response | `agent/_github_verify.py:360-366` | `item["event"/"actor"/"commit_id"]` → `IssueEvent` | EP-2 | U |
| 28 | GitHub GraphQL response | `agent/_github_verify.py:482-535` | `node["diff"]`, `node["editor"]["login"]` → `UserContentEdit` | EP-2 | **U** |
| 29 | HTTP response header | `agent/_github_verify.py:311,370` | `resp.headers["link"]` → `next_url` (**followed**) | EP-2 | A |
| 30 | Derived from #28 | `agent/_body_reconstruct.py:81` | `snapshot = oldest["diff"]` — becomes "original body" | EP-2 | **U** |
| 31 | Markers parsed from #25/#30 | `agent/verify_extract.py:117-145` | `vulnfix_key`, `finding_id`, `results_dir` | EP-2 | **U** |
| 32 | LLM JSON over #26 | `agent/verify_refs.py:109-148`, `verify.py:921-953` | `references[i]["repo_hint"]`, `["claim_excerpt"]` | EP-2 | **M over U** |
| 33 | LLM file output | `agent/verify_runner.py:165-171` | `out_dir/verify_disposition.json` (schema-validated) | EP-2 | M |
| 34 | Derived from #33 | `agent/verify.py:1107-1122` | `entry["finding_id"/"verdict"/"issue_comment"]` | EP-2 | M |
| 35 | Filesystem enum in clone | `agent/runner.py:228-241,398-424` | `*_VULNHUNT_RESULTS_*` dir (model-chosen name) | EP-1 | M |
| 36 | git metadata of clone | `agent/runner.py:256-330` | `repo_url`, `branch_label` from `git remote get-url` / `rev-parse` | EP-1 | U |
| 37 | Template file | `agent/issues_render.py:127,226-227` | `templates/issue_body.md`, `clean_scan_*.md` | EP-1 | P |
| 38 | OAuth token endpoint JSON | `agent/auth.py:138-146` | `body["access_token"]`, `body["expires_in"]` | EP-1,2 | A |
| 39 | GitHub preflight response | `agent/__main__.py:583-606,631` | `resp.text`, `resp.headers` → error message | EP-1 | A |
| 40 | Config aliases | `agent/verify_resolve.py:100` | `aliases[cleaned]` → clone URL | EP-2 | P |

### C2 — `harness` (entry points EP-3..EP-5)

| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| 41 | Config file (repo list) | `local_harness/batch/utils.py:16-30` | `urls` from `harness/batch/REPO_LIST.txt` | EP-3 `batch.run scan` | **U** |
| 42 | Derived from #41 | `local_harness/batch/run.py:27-32` | `name = url.rstrip("/").split("/")[-1]` | EP-3 | **U** |
| 43 | CLI flags | `local_harness/batch/run.py:139-146,151` | `--re-clone --resume --max-workers --readonly --upload-dir` | EP-3 | P |
| 44 | Config files (ground truth JSON) | `local_harness/benchmark/run.py:56-65` | `findings` from `benchmark/ground_truth/*.json` | EP-4 `benchmark.run` | U-shaped |
| 45 | Derived from #44 | `local_harness/clone.py:10-20` | `repo_url`, `repo_name`, `commit_hash` — **zero validation** | EP-4 | **U** |
| 46 | CLI flags | `local_harness/benchmark/run.py:359-366` | `--repos --findings --max-workers --skip-stable --force-*` | EP-4 | P |
| 47 | State file | `local_harness/benchmark/run.py:96-104` | `state` from `benchmark_results/state.json` | EP-4,5 | M (LLM-populated) |
| 48 | History file | `local_harness/benchmark/finding_history.py:14-22` | `history` | EP-4 | M |
| 49 | Child-process JSONL log | `local_harness/scan.py:117-174` | `event`, `cost_data` | EP-3,4 | **M** |
| 50 | Child-process JSONL log | `local_harness/batch/utils.py:130-153` | `ev` (last line) | EP-3 `status` | **M** |
| 51 | LLM judge stdout | `local_harness/benchmark/judge.py:131-151` | `judgments[i]["finding_id"]` (brace-slice + `json.loads`) → state keys | EP-4 | **M** |
| 52 | LLM diagnostic stdout | `local_harness/benchmark/analyze_misses.py:303-316` | `diagnostic` | EP-5 `analyze_misses` | **M** |
| 53 | CLI + state values | `local_harness/benchmark/analyze_misses.py:369-386` | `--state-file`, `miss["results_dir"]` | EP-5 | M |
| 54 | Finding description text | `local_harness/benchmark/analyze_misses.py:78-106` | `identifiers` (5 regexes) | EP-5 | U-shaped |
| 55 | Directory names in cloned repo | `local_harness/scan.py:52-61,73-114` | `entry` (`*_VULNHUNT_RESULTS_*`) | EP-3,4 | **U** |
| 56 | Directory names under scan root | `local_harness/batch/utils.py:52-73` | `entry`, `rdir` | EP-3 `collect` | **U** |
| 57 | Scan README | `local_harness/benchmark/judge.py:47-53` | `results_report` → judge prompt | EP-4 | **U** |

No env vars are read anywhere in C2 (verified: zero `os.environ`/`getenv` hits).

### C3 — `vulnhunter-fix` (entry points EP-6..EP-11)

| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| 58 | Shell positionals | `scripts/clone_repo.sh:8-9,20-21` | `REPO_URL`, `TARGET_DIR`, `FORK_ORG`, `FORK_PREFIX` | EP-6 `clone_repo.sh` | **U** |
| 59 | Env vars | `scripts/clone_repo.sh:15,26`; `check_repo_access.sh:13` | `VULNFIX_SKILL_DIR`, `VULNFIX_GH_HOST` | EP-6,8 | E |
| 60 | Config file | `scripts/clone_repo.sh:61-68` | `collaborators.json` → `username`, `role` | EP-6 | P |
| 61 | Shell positionals | `scripts/setup_worktree.sh:26-28` | `KEY` (validated `:32`), `SLUG` (sanitized `:46`), **`BASE_BRANCH` (unvalidated)** | EP-7 `setup_worktree.sh` | **U** |
| 62 | Shell positional | `scripts/check_repo_access.sh:8` | `REPO_URL` → `OWNER_REPO` (via `sed`) | EP-8 | **U** |
| 63 | Env/positional + git origin | `scripts/detect_mode.sh:41-42,50` | `TARGET_REPO`, `RESULTS_PATH`, `ORIGIN` | EP-9 `detect_mode.sh` | **U** |
| 64 | LLM-written README | `scripts/parse_results.py:329,373` | `content`, `results_path`, `f.name` | EP-10 `parse_results.py` | **M** |
| 65 | CLI + LLM result JSON | `scripts/run-gates.py:247-259,267,277` | `args.*`; `result["files_modified"/"test_file"/"completeness_tier"/"status"]`, `sidecar["anti_merge"]` | EP-11 `run-gates.py` | **M** |
| 66 | CLI args | `scripts/worktree-reset.py:144-149` | `--worktree --branch-baseline --vuln-id --reason --repo-work-root` | EP-11 | P/M |
| 67 | CLI + findings JSON | `scripts/build_graph.py:108-114,145` | `finding["location"/"id"/"files"]` | EP-11 | **M** |
| 68 | Patterns file + graph/result JSON | `scripts/sweep-root-causes.py:82,116,127,150` | `patterns`, `graph`, `finding` | EP-11 | **M** |
| 69 | LLM-authored PR body markdown | `scripts/validate-verification.py:49,230-235` | `file`, `line`, `callers` from citation regex | EP-11 | **M** |
| 70 | LLM stdout / `--in` file | `scripts/parse-tier-judgment.py:96,101` | `primary`, `sidecar` (schema-validated) | EP-11 | M |
| 71 | LLM JSON artifacts | `scripts/{validate_findings_draft.py:139, validate-finding.py, validate-result.py, validate-fix-plan.py, validate-triage.py}` | `payload` (schema-validated) | EP-11 | M |
| 72 | PR/issue body markdown | `scripts/{check-body-completeness.py:102, check-severity-mask.py:91, check-idempotency.py:26, validate_pr_body.py:107, pr-body-check.py:103}` | `text`/`body` | EP-11 | **M** |
| 73 | Unified diff (stdin or file) | `scripts/{compute-completeness-tier.py:59,229, crypto-trust-chain-checkers.py:120,353}` | `added`/`removed` | EP-11 | **M** |
| 74 | GitHub issue bodies + `userContentEdits` | `scripts/issue_intake.py:56,93,143` | `body`, `edits`, `markers.results_dir` | EP-11 (library) | **U** |
| 75 | Env var | `vulnhunter_fix/graph/build.py:51` | `GRAPHIFY_PARALLEL` | EP-11 | E |
| 76 | Env vars (presence check) | `vulnhunter_fix/graph/config.py:64-70`; `scripts/preflight.py:287` | `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `DEEPSEEK_API_KEY`, `MOONSHOT_API_KEY` | EP-11 | E |
| 77 | Env var | `scripts/_skill_bootstrap.py:52,56` | `VULNFIX_SKILL_REEXEC` (re-exec guard) | all EP-10/11 scripts | E |
| 78 | Target repo file tree | `vulnhunter_fix/graph/build.py:74`; `config.py:118` | file paths/contents (`rglob`, `read_bytes`) | EP-11 | **U** |
| 79 | Findings symbol name | `vulnhunter_fix/graph/fallback.py:111-131` | `symbol_name` → grep pattern (`re.escape`d) | EP-11 | M |

### C4 — `install.sh` / `uninstall.sh` (EP-12)

| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| 80 | Env var | `install.sh:4-12`; `uninstall.sh:7-10` | `$HOME` (guarded against empty) | EP-12 | E |
| 81 | Repo tree | `install.sh:93-126` | `$src` skill dirs, `SKILL.md` presence check | EP-12 | P |
| 82 | Network (PyPI) | `install.sh:58-60` | `VULNFIX_DEPS` packages | EP-12 | E |

### Sibling-input / zero-input check

- Every `argparse` flag on EP-1/EP-2 is enumerated (rows 1-10) including the boolean toggles that do not obviously reach a sink (`--re-clone`, `--scan/--no-scan`, `--publish/--no-publish`, `--issues/--no-issues`, `--notify-clean-scan`, `--read-only`, `--no-post`, `--no-reopen`, `-v/-vv`, `--log-level`, `--model`, `--app-id`, `--audit-actor`) — these are folded into rows 3-10 as they share the same `args` namespace and trust level; Phase 2 determines safety.
- **Zero-input entry points**: `vulnhunter-agent/vulnhunter/app.py:1 main()` accepts no input and performs no operation — synthetic entry: source type `no-input endpoint`, variable `N/A`, trust `P (local exec)`. Not a CWE-306 candidate (no sensitive operation).
- `scripts/preflight.py` takes no arguments; it reads only local git/gh state. Synthetic entry: `no-input endpoint`, trust `P`.

### Step 1c — Indirect Dispatch Detection

| Pattern | Location | Enumerated targets |
|---|---|---|
| **Gate-script dispatch table** | `vulnhunter-fix/scripts/run-gates.py:52-157` (7 builder functions) → `_run` at `:237` → `subprocess.run([sys.executable, script, *argv_tail])` at `:293` | `check-severity-mask.py`, `check-body-completeness.py`, `check-scope.py`, `check-idempotency.py`, `anti-merge-check.py`, `validate-verification.py`, `check-committed-test-naming.py`. **Each receives LLM-controlled argv (#65) and is an independent entry point** — flagged `indirect dispatch` |
| **Auth-mode factory** | `vulnhunter-agent/agent/auth.py:151-164 make_token_manager` selects on `config.anthropic.auth_mode` | `ApiKeyTokenManager` (`:61`), `OAuthTokenManager` (`:96`), `SigV4TokenManager` (`:77`). Mode string validated at `config.py:437-442` |
| **Token-role factory** | `vulnhunter-agent/agent/token_client.py:50-63,90-102` | roles `scan`, `reports`; standalone vs broker resolution. `BrokerTokenAuth.auth_flow` re-reads the file per request |
| **Graph backend factory** | `vulnhunter-fix/vulnhunter_fix/graph/build.py:104+` | `graphify.detect` (external lib) or `build_fallback_graph` (`fallback.py:38` → grep subprocess) |
| **Mode dispatch** | `vulnhunter-agent/agent/__main__.py:1297-1298` | `_amain_verify` / `_amain` — the two top-level flows |
| **Import-time re-exec** | `vulnhunter-fix/scripts/_skill_bootstrap.py:52-57` `os.execv` | Every script that imports it re-enters under a different interpreter — a hidden call edge on *all* EP-10/EP-11 scripts |
| **Re-export/wrapper** | `vulnhunter-agent/agent/_github.py:35 parse_owner_repo` | Called by `publish.py:325`, `issues_remote_report.py:107`, `__main__.py` URL handling — one unvalidated parser feeding three path/URL sinks |

No actor/message framework, no plugin registry, no strategy map keyed by user input.

### Step 1e — Authorization & Classification Gate Audit

Grep for `.contains(`/`includes(`/`indexOf(`/`in ` membership tests in access-control positions:

| Gate | Location | Assessment |
|---|---|---|
| Token-URL host match | `agent/_url.py:80-126` | Exact host equality + HTTPS scheme + no pre-existing userinfo. Not a substring match. **PASS**, but the optional `allowed_path_prefixes` uses prefix semantics — a prefix `owner/repo` also matches `owner/repo-evil`. **CANDIDATE (gate logic)** |
| Clone-host allow-list | `agent/verify.py:974-1064` `resolve_repo_hint` + `_sanitize_clone_subdir` | Host allow-list + traversal guard. Verify in Phase 2 whether the host check is exact or suffix-based |
| Run-dir containment | `agent/verify.py:751-764` `_contained_run_dir` | Path containment check before `mkdir`. **CANDIDATE** — verify it uses resolved-path prefix with a separator boundary, not a bare string prefix |
| Worktree safety | `scripts/worktree-reset.py:60-86` `_unsafe_worktree_reason` | Requires a *linked* worktree root before `git reset --hard`/`clean -fdx`. Strongest guard in the tree |
| Ref shape check | `scripts/worktree-reset.py:55` `_looks_like_sha_or_ref`; `scripts/check-scope.py:23-25` | Shape validators only — they constrain form, not authority |
| `vuln_id` regex | `scripts/build_graph.py:39,67-70`; `validate-verification.py:110` | Regex-validated before path join. **PASS** |
| KEY / SLUG validation | `scripts/setup_worktree.sh:32,46` | 16-hex and `[a-z0-9-]` — but **`BASE_BRANCH` has no equivalent**. **CANDIDATE (inconsistent classification of sibling inputs from the same caller)** |
| Owner/repo parse | `agent/_github.py:35`; `check_repo_access.sh:27`; `detect_mode.sh:50` | Three *different* implementations deriving the same `owner/repo` dimension from a URL, none rejecting `..`. **CANDIDATE — classification-consistency violation** |

### Step 1f — Authentication Path Enumeration

No entry point returns credentials or authorization decisions to a remote caller — there is no inbound auth surface. The credential-*acquisition* branches are:

| Branch | Location | Credential | Cryptographically verified? |
|---|---|---|---|
| `api_key` | `agent/auth.py:61`; key from `config.py:444-446` | static API key from config/env | N/A (bearer) |
| `bedrock_oauth` | `agent/auth.py:96,118` | client-credentials POST → `access_token` | Server-side; TLS via `resolve_verify` (`auth.py:53`) |
| `bedrock_sigv4` | `agent/auth.py:77`; `build_settings.py:141` sets `CLAUDE_CODE_SKIP_BEDROCK_AUTH=1` | AWS credential chain; token manager returns `""` | Delegated to the CLI/SDK. **CANDIDATE — verify the skip-auth flag cannot be reached with the other modes** |
| GitHub standalone | `agent/token_client.py:60-63` | literal `scan_token`/`reports_token` from config | Bearer |
| GitHub broker | `agent/token_client.py:90-102` | `broker_token_dir/{role}.json`, re-read per request | Bearer; file-permission-dependent |

Role gating: `__main__.py:504-520 _required_roles`, enforced by `_validate_modes` (`:481-497`) and `_preflight_standalone_tokens` (`:523-590`).

**Explicit accepted-risk block** at `agent/verify_resolve.py:218-232` (labelled VULN-005/006, CWE-345): issue markers are consumed "without an authenticity binding," and verify results are declared "advisory" absent an external wrapper. Per Phase-1 anti-pattern rules, a comment asserting external protection is **not** admissible evidence — this remains a live candidate for Phase 2. Grep for `bypass|skip auth|without auth|no token` returns this block plus `CLAUDE_CODE_SKIP_BEDROCK_AUTH` (`build_settings.py:141`); both carried forward.

---

## Step 2 — Threat Model

Derived strictly from audited code. Every entry point is a **local CLI process**: there is no network listener, so there is no inbound credential to enforce, bind, or authorize. All three fields are therefore `NONE` for every row — the operating boundary is process execution, not a network request.

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization |
|---|---|---|---|
| EP-1 `agent --mode=scan <repo-url>` | `NONE` | `NONE` | `NONE` |
| EP-2 `agent --mode=verify <issue-url>…` | `NONE` | `NONE` (explicit non-binding at `agent/verify_resolve.py:218-232`) | `NONE` |
| EP-3..EP-5 `local_harness.{batch.run, benchmark.run, benchmark.analyze_misses}` | `NONE` | `NONE` | `NONE` |
| EP-6..EP-9 `scripts/{clone_repo,setup_worktree,check_repo_access,detect_mode}.sh` | `NONE` | `NONE` | `NONE` |
| EP-10/EP-11 `scripts/*.py` (parse/validate/gate/graph CLIs) | `NONE` | `NONE` | `NONE` |
| EP-12 `install.sh` / `uninstall.sh` | `NONE` | `NONE` | `NONE` |

**Attacker profile (per row)** — all rows: *any party that can reach this execution boundary*. Concretely, three distinct profiles matter for Phase 2:

- **AP-A — repository-content attacker**: controls the contents of a repository that the tool is pointed at (a public repo submitted for scanning, or a fork). Reaches inputs #17, #18, #35, #36, #41, #42, #44, #45, #55, #56, #57, #78 and, through the LLM, all `M` rows.
- **AP-B — GitHub issue participant**: any user who can open, comment on, or edit an issue in the target/report repo. Reaches #20, #25, #26, #27, #28, #30, #31, #74. This is the *lowest-privilege remote* profile and the highest-value one — GitHub issue comments are world-writable on public repos.
- **AP-C — local operator / CI job definition**: supplies CLI args, env, config (#1-16, #43, #46, #58-63, #66, #75-77, #80-82). Same privilege as running the binary.

**Attacker controls**: rows marked **U** and **M** above (the model is downstream of U at SK-60/SK-65 in particular, so `M` is not an independent trust tier).

**Attacker does NOT control**: the GitHub/Anthropic tokens themselves (`token_client.py:60-63,90-102`, `auth.py:61-146`), the TLS trust store (`auth.py:53`), the operator's `$HOME` and installed skill tree, the constant argv prefixes (`git`, `gh`, `claude`, `sys.executable`), the `jsonschema` schemas (`scan_manifest.schema.json`, `verify_disposition.schema.json`), and the issue-body templates (`agent/templates/*.md`).

**Existing attacker capabilities (Gate 3 baseline)**: All three threat-model fields are `NONE`, so the baseline for every row is **"can reach the entry point"** — nothing more. For AP-A that means "can publish repository content that the operator chooses to scan." For AP-B it means "can post an issue comment." Neither baseline includes causing the tool to write outside its work dirs, execute additional processes, attach a credential to a non-allow-listed host, or emit content under the operator's GitHub identity. The absence of an auth layer does **not** pre-authorize those operations; CWE-22/78/88/94/306/601/918 evaluation proceeds normally in Phase 2.

---

## Step 3 — Trust Boundaries

| Boundary | Location | Input Source | Validation |
|---|---|---|---|
| CLI/env → process | `agent/__main__.py:91-372`; `config.py:339-446`; all `argparse` parsers | operator + deployment env | Type/shape only; `VULNHUNT_<SECTION>_<KEY>` (`config.py:391`) can override any config value incl. hosts |
| Untrusted repo content → filesystem enumeration | `runner.py:228-241`; `scan.py:52-114`; `batch/utils.py:52-73`; `graph/build.py:74` | AP-A | Glob-pattern match only; no path normalization before `rmtree`/`copytree` |
| Untrusted repo content → LLM prompt | `issues_extract.py:200-206` (**no nonce**); `judge.py:47-53` (**no envelope**) | AP-A | SK-61/63 use nonce envelopes; SK-60/65 do not |
| GitHub API → in-process records | `_github_verify.py:253-535`; `issues_fetch.py:170-183`; `issue_intake.py:56-143` | AP-B | Field extraction; `_body_reconstruct.py:81` treats the oldest edit `diff` as authoritative original body |
| Issue markers → filesystem path | `verify_extract.py:117-145` → `verify_resolve.py:249-252` | AP-B | **Explicitly unbound** (`verify_resolve.py:218-232`); `_sanitize_clone_subdir` guards the sibling clone path but not this one |
| LLM output → subprocess argv | `run-gates.py:267-293`; `analyze_misses.py:262-280` | AP-A via M | No schema validation, no `--` separator |
| LLM output → GitHub content | `verify_post.py:55-80,168`; `issues_render.py:155-160` | AP-B via M | `_sanitize_for_issue_body` skips 5 fields; verdict comment posted verbatim |
| LLM output → persisted state keys | `judge.py:142` → `benchmark/run.py:287-289` | AP-A via M | None |
| Process → git/gh remote | SK-01..18 | — | `agent/clone.py:31` rejects option-like args; `harness/clone.py` and `setup_worktree.sh:107` do not |
| Process → credential attachment | `_url.py:80-126` | — | Host equality + scheme + userinfo checks; path-prefix allow-list is prefix-semantics |
| Process → HTTP redirect/pagination follow | `_github_verify.py:311,370,384` | AP-B (server-influenced) | `Link` header URL followed with no host re-validation |
| Repo tree → `$HOME/.claude/skills` | `install.sh:93-126` | AP-C | HOME emptiness guard; `SKILL.md` presence check |
| Installed skill dir → interpreter | `_skill_bootstrap.py:52-57` `os.execv` | filesystem write access | Re-exec guard env var only |

---

## Shared Infrastructure Catalog

| Module | Role | Files |
|---|---|---|
| Config loader | env/TOML config, generic `VULNHUNT_*` overrides | `vulnhunter-agent/agent/config.py` |
| Token acquisition | GitHub token roles (standalone/broker) | `vulnhunter-agent/agent/token_client.py` |
| Anthropic auth | 3-mode token manager + TLS verify resolution | `vulnhunter-agent/agent/auth.py`, `build_settings.py` |
| HTTP/GitHub base | API base URL, owner/repo parsing | `vulnhunter-agent/agent/_github.py` |
| Retry/backoff | transient-error classification | `vulnhunter-agent/agent/_transient.py` |
| SDK stream handling | event decoding, cost accounting | `vulnhunter-agent/agent/_stream_events.py` |
| Audit logging | append-only JSONL, 0600 | `vulnhunter-agent/agent/audit.py`, `audit_extract.py` |
| Manifest writer | schema-validated scan manifest | `vulnhunter-agent/agent/manifest.py`, `scan_manifest.schema.json` |
| LLM invocation wrapper | prompt→SDK call | `vulnhunter-agent/agent/_llm.py` |
| Harness config | path constants, atomic JSON write | `harness/local_harness/config.py` |
| Skill bootstrap | venv re-exec (import side-effect) | `vulnhunter-fix/scripts/_skill_bootstrap.py` |
| JSON-schema validators | artifact validation | `vulnhunter-fix/scripts/validate-*.py`, `references/*-schema.json` |
| Graph config/schema | backend selection, node schema | `vulnhunter-fix/vulnhunter_fix/graph/{config,schema}.py` |

**Exception (NOT shared infrastructure — application-specific sinks):**
- `vulnhunter-agent/agent/_url.py` — interpolates a token into a URL; included in every partition that clones.
- `vulnhunter-agent/agent/_github.py:35 parse_owner_repo` — interpolates untrusted segments into API paths and filesystem paths; included in SG-1, SG-2, SG-3.
- `harness/local_harness/clone.py` — builds git argv and rmtree targets from unvalidated input; included in SG-4 and SG-5.

---

## Subgraph Partitions

| Partition | Inputs | Entry Points | App-Specific Files | Shared Nodes Used | Reachability |
|---|---|---|---|---|---|
| **SG-1** — agent scan flow | 1, 3-6, 9-19, 21-23, 35-37, 39 | EP-1 `agent --mode=scan` | `agent/__main__.py`, `runner.py`, `clone.py`, `publish.py`, `issues.py`, `issues_extract.py`, `issues_fetch.py`, `issues_dedup.py`, `issues_render.py`, `issues_remote_report.py`, `repo_properties.py`, `skill_version.py`, `_url.py`, `_github.py` | config, token_client, auth, audit, manifest, _llm, _stream_events, _transient | PRODUCTION |
| **SG-2** — agent verify flow | 2, 7-16, 22, 24-34, 40 | EP-2 `agent --mode=verify` | `agent/verify.py`, `verify_extract.py`, `verify_refs.py`, `verify_resolve.py`, `verify_runner.py`, `verify_post.py`, `_github_verify.py`, `_body_reconstruct.py`, `clone.py`, `issues_remote_report.py`, `_url.py`, `_github.py` | config, token_client, auth, audit, _llm, _stream_events, _transient | PRODUCTION |
| **SG-3** — harness batch scan | 41-43, 49, 50, 55, 56 | EP-3 `local_harness.batch.run` (scan/status/collect) | `local_harness/batch/run.py`, `batch/utils.py`, `clone.py`, `scan.py` | harness config | PRODUCTION |
| **SG-4** — harness benchmark + miss analysis | 44-48, 49, 51-55, 57 | EP-4 `benchmark.run`, EP-5 `benchmark.analyze_misses` | `local_harness/benchmark/run.py`, `benchmark/judge.py`, `benchmark/tally.py`, `benchmark/finding_history.py`, `benchmark/analyze_misses.py`, `clone.py`, `scan.py` | harness config | PRODUCTION |
| **SG-5** — fix shell entry points | 58-63 | EP-6 `clone_repo.sh`, EP-7 `setup_worktree.sh`, EP-8 `check_repo_access.sh`, EP-9 `detect_mode.sh` | `scripts/clone_repo.sh`, `setup_worktree.sh`, `check_repo_access.sh`, `detect_mode.sh`, `collaborators.json` | — | PRODUCTION |
| **SG-6** — fix gate/dispatch pipeline | 65, 66, 69, 70, 71, 72, 73, 77 | EP-11 `run-gates.py` + 7 dispatched gate scripts + `worktree-reset.py` + validators | `scripts/run-gates.py`, `check-scope.py`, `check-severity-mask.py`, `check-body-completeness.py`, `check-idempotency.py`, `anti-merge-check.py`, `validate-verification.py`, `check-committed-test-naming.py`, `worktree-reset.py`, `validate_pr_body.py`, `pr-body-check.py`, `compute-completeness-tier.py`, `crypto-trust-chain-checkers.py`, `parse-tier-judgment.py`, `validate-*.py`, `_skill_bootstrap.py` | jsonschema validators | PRODUCTION · **DEPTH-SPLIT** (indirect dispatch, 15 files) |
| **SG-7** — fix graph + sweep | 67, 68, 75, 78, 79 | EP-11 `build_graph.py`, `sweep-root-causes.py` | `scripts/build_graph.py`, `sweep-root-causes.py`, `cluster_score.py`, `vulnhunter_fix/graph/{build,query,fallback,config,schema}.py` | graph config/schema | PRODUCTION |
| **SG-8** — fix intake + results parsing | 64, 74 | EP-10 `parse_results.py`, `issue_intake.py` | `scripts/parse_results.py`, `issue_intake.py`, `language-detect.py`, `preflight.py` | — | PRODUCTION |
| **SG-9** — installer | 80-82 | EP-12 `install.sh`, `uninstall.sh` | `install.sh`, `uninstall.sh` | — | PRODUCTION |
| **SG-10** — delivery/lint utilities | (no external inputs) | library API only | `vulnhunter_fix/delivery.py`, `scripts/{prompt-lint,heading-sync-lint,safe-phrase-sync-lint,worker-preamble-sync-lint}.py` | — | PRODUCTION · merged into SG-6 (undersized: ≤2 inputs) |
| **SG-X** — stub | (none) | `vulnhunter/app.py:1 main()` | `vulnhunter-agent/vulnhunter/app.py` | — | PRODUCTION but **SKIPPED — zero-input, zero-sink stub (`app.py:1-5` prints a constant)** |

### Pathological-partition check
- **Oversized**: SG-6 has 15 app-specific files → marked `DEPTH-SPLIT`. Phase 2 should split it into (a) `run-gates.py` + the 7 dispatched gate scripts (the argv-injection chain), and (b) the standalone validators/`worktree-reset.py`.
- **Single connecting function**: `_skill_bootstrap.py` (import-time `os.execv`) touches every C3 Python script. Promoted to the shared catalog; it does not merge SG-6/SG-7/SG-8.
- **Undersized**: SG-10 (≤2 inputs, no external input source) merged into SG-6.
- **Monolithic**: none. No `SEQUENTIAL-FALLBACK` needed.

### Partition coverage check (mandatory, per app)

| Component / directory | Covered by | Pass |
|---|---|---|
| `vulnhunter-agent/agent/` (scan half) | SG-1 | ✅ |
| `vulnhunter-agent/agent/` (verify half) | SG-2 | ✅ |
| `vulnhunter-agent/vulnhunter/` | SG-X (skipped, justified) | ✅ |
| `harness/local_harness/batch/` | SG-3 | ✅ |
| `harness/local_harness/benchmark/` | SG-4 | ✅ |
| `harness/local_harness/` (clone.py, scan.py, config.py) | SG-3 + SG-4 | ✅ |
| `vulnhunter-fix/scripts/*.sh` | SG-5 | ✅ |
| `vulnhunter-fix/scripts/*.py` (gates/validators) | SG-6 | ✅ |
| `vulnhunter-fix/scripts/*.py` (graph/sweep) | SG-7 | ✅ |
| `vulnhunter-fix/scripts/*.py` (intake/parse/preflight) | SG-8 | ✅ |
| `vulnhunter-fix/vulnhunter_fix/graph/` | SG-7 | ✅ |
| `vulnhunter-fix/vulnhunter_fix/delivery.py` | SG-6 (merged SG-10) | ✅ |
| `install.sh` / `uninstall.sh` | SG-9 | ✅ |

No component has zero partition coverage. **No `DEV-ONLY` partitions** — nothing in this tree is environment-gated; every entry point is an installed console script or a skill-invoked script.

---

## Application Call Graph (per entry point)

| Entry Point | Inputs | App Functions Called | Sinks Reached | Files Touched |
|---|---|---|---|---|
| EP-1 `--mode=scan` | 1,3-6,9-19,21-23,35-37,39 | `load_config` → `_apply_*_overrides` → `writer_from_config` → `_run_scan_flow` → `_preflight_standalone_tokens` → `_resolve_repo_properties` → `shallow_clone` → `run_vulnhunt` → `_short_sha` → `publish_results` → `extract_findings` → `build_finding_events` → `post_issues` (`issues_fetch`→`issues_dedup`→`issues_render`→`_create_issue`) → `write_manifest` | SK-01,02,03,04,05,30,31,34,35,50,51,54,57,60,61,64,70,73,86,87 | `agent/__main__.py`, `config.py`, `audit.py`, `clone.py`, `runner.py`, `publish.py`, `issues*.py`, `repo_properties.py`, `manifest.py`, `_url.py`, `_github.py` |
| EP-2 `--mode=verify` | 2,7-16,22,24-34,40 | `load_config` → `_issue_url_to_repo_url` → `run_verify` → `_fetch_all_issues` (`get_issue`/`list_comments`/`list_events`/`list_user_content_edits` → `reconstruct_original` → `extract_markers`) → `_enforce_homogeneity` → `_contained_run_dir` → `clone_target_repo` → `stage_report` (`download_named_report`) → `_preflight_clone_requests` (`extract_cross_repo_references` → `resolve_repo_hint` → `_sanitize_clone_subdir` → `clone_additional_repo`) → `write_comments_file` → `_run_skill` → `classify_output` → `_post_dispositions` (`_render_verdict_comment` → `post_comment` → `reopen_issue`) | SK-01,02,04,32,33,35,50,52,53,55,56,62,63,64,71,72,73,87 | `agent/verify*.py`, `_github_verify.py`, `_body_reconstruct.py`, `clone.py`, `issues_remote_report.py` |
| EP-3 `batch.run scan` | 41-43,49,55 | `parse_repo_list` → `repo_name_from_url` → `shallow_clone` → `clean_incomplete_results`/`has_valid_results` → `scan_targets` → `scan_folder_with_retry` → `scan_folder` | SK-06,07,36,37,38,80 | `batch/run.py`, `batch/utils.py`, `clone.py`, `scan.py`; writes `repos_being_scanned/**`, `batch_scan.log` |
| EP-3 `batch.run collect`/`status` | 43,50,56 | `collect_results`, `scan_status`, `extract_cost_from_log` | SK-39,80 | `batch/utils.py`; writes `to_upload/**` |
| EP-4 `benchmark.run` | 44-49,51,55,57 | `load_all_benchmarks` → `parse_source_url` → `deduplicate_targets` → `phase_clone`/`clone_at_commit` → `phase_scan`/`clean_prior_results`/`scan_targets` → `phase_judge`/`read_results_report`/`judge_findings_batch`/`_parse_judge_output` → `phase_tally` → `update_history` | SK-06,07,08,36,38,65,80 | `benchmark/*.py`, `clone.py`, `scan.py`; writes `benchmark_repos/**`, `benchmark_results/**`, `finding_history.json` |
| EP-5 `analyze_misses` | 52-54 | `locate_loss_phase` → `search_file_for_identifiers` → `invoke_diagnostic` → `_parse_diagnostic_output` | SK-09,66,80,85 | `analyze_misses.py`; writes `miss_analysis.json`, `MISS_ANALYSIS.md` |
| EP-6 `clone_repo.sh` | 58-60 | sed URL parse → `gh repo fork` → `gh api user` → `gh repo edit`×2 → inline python `gh api collaborators` → `git clone` | SK-10,11,12 | `collaborators.json` (r), `${TARGET_DIR}/${REPO_NAME}/**` (w) |
| EP-7 `setup_worktree.sh` | 61 | validate KEY/SLUG → `git rev-parse` → append `.git/info/exclude` → `git worktree prune` → `git fetch` → `git worktree add` | SK-14 | `.vulnhunter-fix/worktrees/<key>/`, `.git/info/exclude` |
| EP-8 `check_repo_access.sh` | 59,62 | sed URL parse → `gh api repos/<owner_repo>` | SK-13 | none |
| EP-9 `detect_mode.sh` | 63 | `git rev-parse`, `git remote get-url origin` → print `key=value` | SK-74 | none |
| EP-10 `parse_results.py` | 64 | read README → 12 regexes → iterdir `poc/`, `exploit_tests/` → JSON stdout | SK-84 | results dir (r) |
| EP-11 `run-gates.py` (+dispatch) | 65,72,73 | `_load_json`×2 → 7 builders → `_run` → each gate script → `git diff`/`git rev-parse`/`git show`, `worktree/file` open | SK-15,16,17,40,81 | result/sidecar JSON, PR body files, target repo via git |
| EP-11 `worktree-reset.py` | 66 | `_unsafe_worktree_reason` (3× `git rev-parse`) → `git status` → `git reset --hard` → `git clean -fdx` → append `retry_log.jsonl` | SK-18,42 | worktree (destructive), `retry_log.jsonl` |
| EP-11 `build_graph.py` | 67,75,78,79 | `build_or_load` → `graphify.detect` or `build_fallback_graph` → `_content_hash` (reads all sources) → `_save_cache` → `GraphQuery.callers_of` (grep) → write sidecars | SK-19,41,81 | `<work-dir>/cache/graph.json`, `graph_context/VULN-NNN.json` |
| EP-11 `sweep-root-causes.py` | 68 | `_load_patterns` → `_load_graph`/`_load_results`/`_load_triage_sidecar` → `pass1_symbol` (grep) → `pass2_pattern` (regex over tree) → write out | SK-19,41,83 | `--out` path |
| EP-11 `preflight.py` | (none) | `git`/`gh` version probes, mkdtemp+rmtree in cwd | SK-20 | temp dir in cwd |
| EP-11 `issue_intake.py` | 74 | parse issue body + `userContentEdits` → extract markers | SK-81 | none |
| EP-12 `install.sh`/`uninstall.sh` | 80-82 | HOME guard → venv create → `pip install` → per-skill `rm -rf` + `cp -R` → write `.installed-from` | SK-22,43 | `$HOME/.claude/skills/**` |

---

## Priority Queue for Phase 2

Ordered by attacker accessibility (lowest trust first).

**Tier 1 — AP-B (any GitHub issue participant, remote, unauthenticated on public repos):**
1. `verify_post.py:55-80` + `verify.py:1122` — LLM `issue_comment` markdown posted **verbatim** under the operator's identity; the model's input is attacker-authored issue comments (SG-2). Content-injection chain U→M→GitHub.
2. `verify_post.py:168` — raw attacker-authored `original_body` echoed into a comment unsanitized (SG-2).
3. `verify_extract.py:117-145` → `verify_resolve.py:249-252` — issue-body marker `results_dir` becomes a `copytree`/`rmtree` target with **no authenticity binding** (self-declared at `:218-232`, not admissible) (SG-2).
4. `_github_verify.py:311,370,384` — `Link: rel="next"` URL followed with no host re-validation, while a bearer token is attached (SSRF + credential exfil) (SG-2).
5. `issue_intake.py:56-143` — same marker-extraction shape in C3 (SG-8).

**Tier 2 — AP-A (controls scanned repository content):**
6. `harness/local_harness/clone.py:75,96,104,137` — `repo_url`/`commit_hash` from `parse_source_url` reach `git fetch`/`clone`/`checkout` with **no validation, no `--` terminator, no leading-`-` rejection** (`--upload-pack=` → command execution) (SG-3, SG-4).
7. `scripts/setup_worktree.sh:107,109` — `$3 BASE_BRANCH` reaches `git fetch origin "$B:$B"` unvalidated while its siblings are validated; errors suppressed by `2>/dev/null || true` (SG-5).
8. `scripts/clone_repo.sh:44` — unquoted `$FORK_TARGET` + unanchored `$OWNER_REPO` into `gh` (SG-5).
9. `issues_extract.py:200-206` — the only major prompt with **no nonce envelope**, over the target repo's README (SG-1); same shape at `judge.py:47-53` (SG-4).
10. `batch/run.py:54` + `clone.py:130` — `name` = last URL path segment → `os.path.join` → `shutil.rmtree` (a trailing `/..` escapes the clone base) (SG-3).
11. `scan.py:88,108,112` / `batch/utils.py:72-73` — `rmtree`/`copytree` on directory names harvested from an untrusted repo (SG-3, SG-4).
12. `scan.py:206-224` — `claude` spawned with `--allowedTools Bash --permission-mode acceptEdits`, `cwd` inside the untrusted clone (SG-3, SG-4).

**Tier 3 — M (LLM output crossing back into argv / paths / state):**
13. `run-gates.py:293` — LLM-controlled `files_modified`/`test_file` become child argv with no `--` separator and no schema validation (SG-6).
14. `validate-verification.py:100-108` — `worktree / file` with `file` verbatim from PR-body citations; absolute paths and `../` both unblocked (SG-6).
15. `issues_render.py:155-160` — `VULN_ID` and `RESULTS_DIR_NAME` bypass `_sanitize_for_issue_body` and land in machine markers that EP-2 re-parses into a filesystem path (cross-stage confusion, SG-1→SG-2) (SG-1).
16. `judge.py:142` → `benchmark/run.py:287-289` — unvalidated LLM JSON keys written into persisted state (SG-4).
17. `sweep-root-causes.py:254` — arbitrary regex from `--patterns` over the whole tree, no timeout (ReDoS) (SG-7).

**Tier 4 — shared parsing / infrastructure:**
18. `_github.py:35 parse_owner_repo` — no `..` rejection; feeds `publish.py:325-343` path joins and `issues_remote_report.py:107` sparse-checkout patterns; three divergent implementations of the same parse (`check_repo_access.sh:27`, `detect_mode.sh:50`) (SG-1, SG-2, SG-5).
19. `_url.py:80-126` — `allowed_path_prefixes` uses prefix semantics (`owner/repo` also matches `owner/repo-evil`) (SG-1, SG-2).
20. `issues_remote_report.py:69` — bare `"git"` in argv while every sibling resolves an absolute path (PATH hijack) (SG-1, SG-2).
21. `_skill_bootstrap.py:52-57` — import-time `os.execv` under a `$HOME`-writable interpreter path (SG-6).
22. `config.py:391` — `VULNHUNT_<SECTION>_<KEY>` can override any config key including GitHub host and token paths (SG-1, SG-2).
23. `detect_mode.sh:112-127` — unescaped `key=value` output allows field forgery into the parsed dispatch line (SG-5).
24. `build_settings.py:141` — `CLAUDE_CODE_SKIP_BEDROCK_AUTH=1`; verify it is unreachable outside `bedrock_sigv4` (SG-1, SG-2).
