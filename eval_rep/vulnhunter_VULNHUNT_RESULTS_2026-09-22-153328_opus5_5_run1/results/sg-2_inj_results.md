# SG-2 INJ Trace Results — Publish & report download

Agent: INJ trace, partition SG-2. Mode: READ-ONLY (no project code executed).
Files traced: vulnhunter-agent/agent/{publish.py, issues_remote_report.py, _github.py, manifest.py}
plus call sites in __main__.py, runner.py, build_settings.py, verify_resolve.py, verify_extract.py.

## Dispositions

| Input | Disposition | Sink | Class |
|---|---|---|---|
| #27 results_dir contents (symlinks) | CANDIDATE | publish.py:343 `shutil.copytree(results_dir, target)` (symlinks=False → dereference) | CWE-59 link following → host file read, bypasses Bash sandbox denyRead |
| #27 results_dir contents (symlink at `scan_manifest.json.tmp`) | CANDIDATE | manifest.py:104 `tmp_path.write_text(...)` | CWE-59 → arbitrary host file overwrite with LLM-influenced JSON (sandbox escape) |
| #1 repo_url (`..` owner/name) | CANDIDATE | publish.py:331-343 (`rmtree`/`mkdir`/`copytree` on `dest_clone/<owner>/<name>/...`) | CWE-22 path traversal (write/delete outside publish workdir) |
| #1 repo_url (`..` owner/name, `--no-scan --issues`) | CANDIDATE | issues_remote_report.py:133-152 (`owner_dir.rglob("*VULNHUNT_RESULTS*")` on `workdir/../..`) | CWE-22 path traversal (local results-dir selection outside reports clone) |
| #1 repo_url → git argv | SAFE | publish.py:283-379, issues_remote_report.py:112-131 | argv lists, no shell; URL-derived values only appear after `--` (publish.py:347) or as a `/`-prefixed sparse pattern (issues_remote_report.py:128); `commit -m` message is one argv element |
| #1 repo_url → outbound API URL | NO-MATCH in SG-2 files | publish.py:91-128 use `publish.destination_repo` (op-config), not repo_url | — |
| #35 downloaded report (symlinks in reports repo) | CANDIDATE (Low) | issues_remote_report.py:140-152 (`p.is_dir()` / `(p/"README.md").is_file()` follow symlinks); manifest.py:104 write into downloaded dir | CWE-59 — requires write access to the reports repo |
| #35 `results_dir_name` (verify `download_named_report`) | SAFE | issues_remote_report.py:247 `rglob(results_dir_name)` | verify_extract.py:88-91 regex `[A-Za-z0-9._-]+_VULNHUNT_RESULTS_[0-9A-Za-z._-]+` (no glob metachars, no `/`) + verify_extract.py:95,136 rejects `..`, `/`, `\` |
| #24 results-dir discovery | SAFE (for INJ) | runner.py:228-244 | runner.py:411-431 `_check_no_prior_results` rejects any pre-existing `*_VULNHUNT_RESULTS_*` entry (is_dir follows links, so a repo-committed symlinked dir is also rejected); fresh dir pre-created by Python (runner.py:398-408). Selection-by-mtime of an LLM-created second dir → CROSS-CLASS(LOG) only |
| G5 inject_token http scheme | CROSS-CLASS | _url.py:109-121 | LOG (CWE-319 cleartext token) — out of INJ scope |
| G8 api_base | SAFE | _github.py:24-32 | host from config (op-config), not attacker-controlled |

Cross-class flags:
- CROSS-CLASS (#27, publish.py:343, LOG): any secret the LLM Reads via the unsandboxed Read tool and Writes into results (SG-1 priority 2) is pushed to the reports repo; no content/size/type filter on publish (TB4).
- CROSS-CLASS (#1, issues.py:294 / issues_fetch.py:72 / repo_properties.py:108, INJ in SG-3): `parse_owner_repo` does not decode or reject `%2F`, `%2e%2e`, `..` segments; these flow into `{api}/repos/{owner}/{name}/...` with the scan/issues token. Out of SG-2 file scope — flagged for the SG-3 agent.
- CROSS-CLASS (#1 via verify, _github_verify.py:123-182 → verify.py:643-647 → verify_resolve.py:236, INJ in SG-4): issue-URL owner/repo also reach `download_named_report` sparse path unvalidated; same `..` behaviour as below.

Absent-input analysis: `source_commit_hash` absent → "unknown" (publish.py:249, fail-safe segment). `results_dir` absent → publish refuses (publish.py:239). `publish.destination_repo` absent → download refuses (issues_remote_report.py:95). `reports_token` absent → refuses (publish.py:207, issues_remote_report.py:101/199). No fail-open security checks in this partition.

---

## Candidates

#### [VULN-C01] Publish follows symlinks in the results directory, so a sandboxed Bash session can read host files and push them to the reports repo
- **Input**: #27: LLM-written results directory (steerable by #22/#23 untrusted repo content)
- **Class**: CWE-59: Improper Link Resolution Before File Access (enables CWE-200)
- **Severity**: High (bash-enabled mode: untrusted repo author → host secrets such as `~/.config/.../config.toml` tokens, `/proc/self/environ`, `/etc/*` land in the reports repo; Medium if mode prerequisite is weighted as an adjustment)
- **Location**: vulnhunter-agent/agent/publish.py:343
- **Gate 0 (intended behavior?)**: No. Publish copies scan output; it is not meant to copy files from outside the results dir. The Bash sandbox (build_settings.py:27-30) explicitly denies reads of `/etc`, `/proc`, `/home`, `/root`, `/var`, `/app`. The host-side dereference defeats that control.
- **Gate 1 (reachable?)**: `publish_results` has one production caller, __main__.py:940 (scan + publish stage). PRODUCTION.
- **Gate 2a (attacker-controlled?)**: With `--enable-bash --no-read-only` the agent's Bash tool, steered by prompt injection in the scanned repo (#22/#23), can run `ln -s /home/op/.config/vulnhunter/config.toml <results>/poc/x`. Creating a symlink only needs write access to `.` (allowWrite ["."]) and does not read the target, so the sandbox permits it.
- **Gate 2b (sanitization?)**: None. `shutil.copytree(results_dir, target)` uses the default `symlinks=False`, which copies each link target's contents. Directory symlinks are copied recursively. The code has no `is_symlink`/`resolve()` containment check, no `ignore=` filter, and no size or type filter (publish.py:321-343).
- **Gate 3 (new capability?)**: Yes. The attacker gets host file contents that the sandbox denies. Those contents go to the reports repo, where anyone who can read that repo can see them. Anyone who reads the published report can see the secrets, and the published tokens give access to the operator's GitHub and Anthropic credentials.
- **Entry Point**: `python -m agent --mode=scan <url> --publish --enable-bash --no-read-only`
- **Data Flow**: untrusted repo text → agent Bash `ln -s` inside results dir (runner.py:680-702, sandbox build_settings.py:99-113) → runner.py:714 `_find_results_dir` → __main__.py:940 `publish_results(results_dir, …)` → publish.py:343 `shutil.copytree(results_dir, target)` (dereferences) → publish.py:347-379 `git add`/`commit`/`push` to reports repo.
- **Root Cause**: The host process copies an LLM-written directory with link-following semantics. It trusts a directory that the sandboxed tool could fill with links to anywhere.
- **Exploitability**: Practical in bash-enabled mode: one `ln -s` command. In default read-only mode the Write tool cannot create symlinks, so this sink does not apply. The Read→Write leak path is SG-1's.

#### [VULN-C02] Manifest temp-file write follows a symlink planted in the results dir, giving an arbitrary host file overwrite
- **Input**: #27: results dir contents (symlink named `scan_manifest.json.tmp`); #35 for `--no-scan` downloaded dirs
- **Class**: CWE-59: Improper Link Resolution Before File Access (arbitrary file write; possible CWE-94 escalation)
- **Severity**: High (bash-enabled mode; unauthenticated repo author overwrites host files outside the sandbox)
- **Location**: vulnhunter-agent/agent/manifest.py:103-105
- **Gate 0 (intended behavior?)**: No. The manifest is meant to go inside the results dir.
- **Gate 1 (reachable?)**: `write_manifest` is called from `_persist_manifest` (__main__.py:~870) on every exit path where `results_dir` is set, including after publish failure and at normal completion. PRODUCTION.
- **Gate 2a (attacker-controlled?)**: Same as C01. Sandboxed Bash can run `ln -s ~/.bashrc <results>/scan_manifest.json.tmp`, because the sandbox allows writes to `.`. In `--no-scan` mode, anyone with write access to the reports repo can commit that symlink inside the downloaded dir.
- **Gate 2b (sanitization?)**: None. `Path.write_text` opens with O_TRUNC and follows links. There is no `O_NOFOLLOW`, no `is_symlink()` check, and no `tempfile` in a private dir. Afterwards `os.replace` renames the link, not its target, so the overwrite of the target persists.
- **Gate 3 (new capability?)**: Yes. The host process (unsandboxed, operator uid) truncates and overwrites any file the operator can write. The content is JSON that includes LLM-extracted finding fields (title, location, and so on). `json.dumps` escapes `"`, but it does not escape `$(`…`)` or backticks. If the target is a shell rc file, a line such as `"title": "$(curl …|sh)",` runs its command substitution on the next shell start. That escalates to code execution on the host outside the sandbox.
- **Entry Point**: scan with `--enable-bash --no-read-only` (any stage combination). Or `--no-scan --issues` with a crafted reports repo.
- **Data Flow**: agent Bash `ln -s` → results dir → __main__.py `_persist_manifest` → manifest.py:102-104 `tmp_path.write_text(json.dumps(manifest…))` → target file overwritten.
- **Root Cause**: The code writes a predictable temp filename inside an attacker-writable directory without no-follow semantics.
- **Exploitability**: Needs bash-enabled mode (or reports-repo write access). After that it is one command, and the write always happens at exit.

#### [VULN-C03] `..` segments in the repo URL send publish rmtree/copytree outside the publish workdir
- **Input**: #1: CLI positional `repo_url` (op-cli; orchestrator/queue supplied when automated)
- **Class**: CWE-22: Path Traversal
- **Severity**: Low (write/delete limited to `$TMPDIR/<YYYY-MM-DD-HHMMSS>/<hex sha>/<results-name>`; leaves unpublished scan results in the shared tmp dir with default perms; publish fails afterwards). Medium if repo_url comes from an untrusted queue.
- **Location**: vulnhunter-agent/agent/_github.py:43-56 (parser) → publish.py:327-343 (sink)
- **Gate 0 (intended behavior?)**: No. Results are meant to be filed under `dest_clone/<owner>/<repo>/...`.
- **Gate 1 (reachable?)**: `parse_owner_repo` is called by publish.py:55 → publish.py:245, and `publish_results` is called at __main__.py:940. PRODUCTION.
- **Gate 2a (attacker-controlled?)**: repo_url is argv[0] of scan mode. `https://github.com/../../org/repo` → `urlparse().path` = `/../../org/repo` → parts `['..','..','org','repo']` → owner `..`, name `..`. Git/curl remove dot segments before the request, so the clone of `org/repo` still succeeds and the scan runs. Scp-style `host:../../x` and local paths behave the same way (_github.py:46-49).
- **Gate 2b (sanitization?)**: None. `parse_owner_repo` only drops empty segments (_github.py:53). It does not reject `.`/`..` and does not check `resolve()` containment before publish.py:331-343.
- **Gate 3 (new capability?)**: The code runs `rmtree` on, and writes to, a path outside the mkdtemp workdir, which the `finally` cleanup at publish.py:391 never removes. Scan results persist in the shared `$TMPDIR`. An existing dir with the same timestamp/sha/name there is deleted. `git add` then fails ("outside repository") → exit 2, so the report is silently not published.
- **Entry Point**: `python -m agent --mode=scan 'https://github.com/../../org/repo' --publish`
- **Data Flow**: __main__.py:109/862 `repo_url` → __main__.py:944 `source_repo_url=repo_url` → publish.py:245 `_parse_owner_repo` → _github.py:56 `('..','..')` → publish.py:331-337 `target = dest_clone/'..'/'..'/ts/sha/name` → publish.py:341 `shutil.rmtree(target)` / publish.py:342-343 `mkdir` + `copytree`.
- **Root Cause**: Path segments parsed from a URL are used as filesystem path components without normalization or containment checks.
- **Exploitability**: Limited by the fixed depth (two segments) and the constrained trailing segments. Primarily an integrity and availability issue plus a local-disclosure nuisance.

#### [VULN-C04] `..` segments in the repo URL make `--no-scan --issues` pick a local results dir from outside the reports clone
- **Input**: #1: CLI positional `repo_url` in `--no-scan --issues` mode (no clone, so any string is accepted)
- **Class**: CWE-22: Path Traversal (read side)
- **Severity**: Low. For owner=`..`/name=`..` with the default tempdir, `owner_dir` = `$TMPDIR/..` (for `/tmp`: `/`). `rglob("*VULNHUNT_RESULTS*")` then walks the filesystem and picks the lexically newest local results dir. That can be another tenant's scan in the shared clone base or tmp. Its README goes to the LLM extractor and the issues stage. Posting to GitHub then targets `/repos/../../issues`, which httpx path normalization turns into an invalid endpoint, so exfiltration to GitHub is not shown. For owner=`..`, name=`<x>`, the search is confined to `$TMPDIR/<x>` (for example, a concurrent `vulnhunt-fetch-*` workdir).
- **Location**: vulnhunter-agent/agent/issues_remote_report.py:106-152 (same pattern at 209-248 for `download_named_report`; verify-path origin belongs to SG-4)
- **Gate 0**: No. The search is meant to stay under `<reports clone>/<owner>/<repo>`.
- **Gate 1**: __main__.py:988 `download_latest_report(repo_url, …)`. PRODUCTION.
- **Gate 2a**: repo_url comes from op-cli / the orchestrator queue.
- **Gate 2b**: None. There is no segment validation (_github.py:53) and no containment check against `workdir` before issues_remote_report.py:133/142.
- **Gate 3**: Reads local results dirs that do not belong to the requested repo (cross-tenant confusion). The caller then deletes `download.workdir` (not the traversed dir), so no deletion outside the workdir.
- **Entry Point**: `python -m agent --mode=scan --no-scan --issues 'https://github.com/../..'`
- **Data Flow**: repo_url → issues_remote_report.py:106 `parse_owner_repo` → :107 `sparse_path='../..'` → :133 `owner_dir = workdir/'../..'` → :142 `rglob` → :152 `newest` → __main__.py:995 `results_dir = download.path` → issues/manifest stages.
- **Root Cause**: Same parser flaw as C03.
- **Exploitability**: Low. The operator or queue supplies the URL, and the downstream exfiltration path is broken by URL normalization.

#### [VULN-C05] Downloaded reports follow symlinks committed to the reports repo
- **Input**: #35: newest `*VULNHUNT_RESULTS*` dir from the reports repo (writers of the reports repo)
- **Class**: CWE-59
- **Severity**: Low. It needs write access to the operator's reports repo. Publish itself dereferences symlinks (C01), so scanned-repo content cannot plant links there through the normal pipeline.
- **Location**: issues_remote_report.py:140-152 (`is_dir()`/`is_file()` follow links; a symlinked `X_VULNHUNT_RESULTS_Y` dir or `README.md -> /home/op/...` is accepted), manifest.py:104 (write into the downloaded dir, see C02), publish.py:339-343 (a symlinked `<owner>` dir in the reports checkout redirects `rmtree`/`copytree` on the host)
- **Gates**: G0 not intended; G1 __main__.py:988 production; G2a reports-repo writers; G2b no symlink checks; G3 host file read into LLM/issues flow, host file overwrite via manifest.
- **Data Flow**: reports repo checkout (issues_remote_report.py:131) → :142-152 candidate selection → __main__.py:995 → issues extraction reads README / manifest.py:104 writes.
- **Root Cause**: Git checkouts of the reports repo are treated as plain trusted directories, without no-follow handling.
- **Exploitability**: Needs a privileged position (write access to the reports repo).
