# SG-2 INJ Trace Results

**Class group**: INJ (SQL, command, path traversal, SSRF/URL injection, XSS, open redirect, XXE, LDAP, API query lang, code eval/SSTI, file upload)
**Partition**: SG-2 (verify mode)
**Entry point**: `--mode=verify` (`python -m agent ... <issue-urls>`)

---

## Dispositions

### Input #2 — `args.targets` (issue URLs), CLI positional, local trust
- **DESIGN-INTENT** — Reaches clone sink (`clone.py:119` via `clone_target_repo`/`shallow_clone`) and HTTP sinks (`_github_verify.py` REST/GraphQL URL construction with `ref.owner`/`ref.repo`/`ref.number` interpolated into API paths). However the operator (local trust) supplying issue URLs to select which repo/issues to verify IS the application's designed purpose (Gate 0). Injection guards are present: clone argv is a static list with `--` end-of-options separator and `_reject_option_like` (`clone.py:109,249`); `number` is `int()`-constrained (`_github_verify.py:176`); host is single-host-constrained by the homogeneity check (`verify.py:189`). No INJ-class candidate — selecting the target is the feature.

### Input #9 — `args.commit` (SHA), CLI flag `--commit`, local trust
- **SAFE** — Flows to `clone_at_commit` (`clone.py:170`) → git fetch/checkout argv. Validated by `_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")` at `clone.py:205` BEFORE reaching any subprocess argv. Rejects leading-dash and all metacharacters (CWE-88 blocked). Additionally local-trust (operator-supplied), so Gate 2a (attacker-controlled) fails. Hex-SHA regex is a content-validating sanitizer matched to the command-arg context.

### Input #10 — `args.scratch_dir`, CLI flag `--scratch-dir`, local trust
- **SAFE** — Flows to `scratch_root` → `_contained_run_dir` (`verify.py:751`) → `run_dir.mkdir(parents=True)` (filesystem sink). Input is local-trust (operator-supplied), not attacker-controlled → Gate 2a fails. Additionally `_contained_run_dir` asserts `run_dir.is_relative_to(root)` (CWE-22 sink-side guard). Not an attacker-controlled vector.

### Input #20 — second-order GitHub issue body markers (`vulnfix_key`, `finding_id`, `results_dir`), `verify_extract.py:117-133`, second-order
- **SAFE** (for INJ-class sinks) — All three markers are extracted by anchored regexes with strict character classes:
  - `vulnfix_key`: `_RE_VULNFIX_KEY` → `[0-9a-f]{16}` only (`verify_extract.py:77-79`).
  - `finding_id`: `_RE_FINDING_ID` → `VULN-\d{3}` only (`:80-82`). Flows to `fixed_ids`/`build_kickoff_prompt`/narratives; type-constrained, no injection metacharacters possible.
  - `results_dir`: `_RE_RESULTS_DIR` → `[A-Za-z0-9._-]+_VULNHUNT_RESULTS_[0-9A-Za-z._-]+` (`:88-92`) PLUS `_RESULTS_DIR_FORBIDDEN = ("..", "/", "\\")` post-check (`:95`, enforced `:136`). Char class excludes `/` and `\`; the `..` composed of allowed `.` chars is caught by the forbidden-token check. **Empirically verified** (see test below): `..`, `/`, absolute paths, and `a/../b` are all blocked. Path traversal at `verify_resolve.py:249` (`destination_dir / results_dir_name`) is neutralized.
  - The residual CWE-345 "verdict-skewing / no authenticity binding" risk (`verify_resolve.py:218-232` docstring) is NOT an INJ-class issue (it is a NAV/CWE-345 authenticity concern) and is documented as accepted design intent.

### Input #21 — second-order GitHub comment bodies, `verify_extract.py:200-215`, second-order
- **SAFE** (for INJ-class sinks) — Comment bodies (`comment.body`) flow to:
  1. `build_narrative` → `_neutralize_markers` → `render_comments_file` → `write_comments_file` → `comments.md` on disk (`verify_extract.py:223,329-340`). The file path is agent-owned (`run_dir / "comments.md"`); content is DATA, not a path — not a path-traversal sink.
  2. Pre-flight: `_build_preflight_text` → Haiku `extract_cross_repo_references` → `repo_hint` strings → `resolve_repo_hint` (`verify_resolve.py:63`). Any `repo_hint` reaching the clone sink (`clone_additional_repo` → `shallow_clone`) is guarded: URL-shaped hints must match `_URL_LIKE_RE` AND have a host in the `allowed_hosts` allowlist (SSRF guard, CWE-918, `verify_resolve.py:89-99`); non-URL hints must match an operator-authored alias key. A non-allowlisted host resolves to `None` and is recorded as an ignored hint (R6). The clone argv is a static list with `--` separator and `_reject_option_like` (`clone.py:109,119`). `_sanitize_clone_subdir` (`verify.py:1036`) strips non-`[A-Za-z0-9-_]` (including `.`) from the subdir name. No attacker-controlled host reaches the clone/SSRF sink.
- **CROSS-CLASS (LOG)** — `verify_runner.py:296` `client.query(prompt)`: attacker-authored comment content lands in `comments.md` placed in the skill's `cwd` and is read by the LLM at runtime (wrapped in `BEGIN/END UNTRUSTED` markers). This is a prompt-injection vector, not an INJ-class code-eval/SSTI sink (the prompt string itself contains only validated `fixed_ids` + agent-owned paths, not attacker prose). Suspected class group: LOG (prompt/log injection into an LLM pipeline). Not an INJ sink.

### Input #22 — second-order published report dir name (`results_dir_name`), `verify_resolve.py:249`, `stage_report`, second-order
- **SAFE** — Same data as #20's `results_dir` (extracted via `_RE_RESULTS_DIR`). Reaches the path-traversal sink at `verify_resolve.py:249` (`target = destination_dir / results_dir_name`) → `shutil.copytree(downloaded.path, target)` at `:252`. Sanitization is upstream at extraction (`verify_extract.py:88-95,136`): char class excludes `/` and `\`; `_RESULTS_DIR_FORBIDDEN` rejects `..`. **Empirically verified** the regex+forbidden check blocks `..`, `/`, `\`, and absolute paths (cannot match a leading `/`). The value also flows into `download_named_report` (`:169`) where it is used in `owner_dir.rglob(results_dir_name)` and `p.name == results_dir_name` exact-match — no glob metacharacters are possible (char class excludes `*`/`?`), and the matched `path` is under the sparse-checkout workdir. Path traversal neutralized; no INJ candidate.

### Input #24 — second-order GitHub issue number (`number`), `issues.py:381,423`, issue posting, second-order
- **SAFE** — The issue number is GitHub-server-assigned (not attacker-controlled) when created by the scanner; in the verify path it is derived from `parse_issue_url` which `int()`-constrains it (`_github_verify.py:176`) and rejects `n <= 0` (`:179`). Used in REST URL construction `f"{api}/repos/{owner}/{name}/issues/{number}/comments"` (`issues.py:423`, `_github_verify.py:246,285,554`). Integer-typed, so no path/query/header metacharacters can enter the URL. Gate 2a also fails (server-generated, not attacker-controlled). SAFE.

### Input #25 — second-order owner/name from URL (`owner`,`name`), `_github.py:35`, clone/publish/issues, second-order
- **SAFE** — `parse_owner_repo` (`_github.py:35`) splits the repo URL path into the first two segments; flows into `sparse_path = f"{source_owner}/{source_name}"` (`issues_remote_report.py:107,210`) → git argv element `f"/{sparse_path}/*"` at `:128` and `:233`.
  - **CWE-88 (argv option injection) blocked**: the f-string prepends a literal `/`, so the sparse-checkout positional argument always starts with `/` and can never be parsed as a git option (option injection requires a leading `-`). The argv is a static list (no `shell=True`); `_run` uses `subprocess.run(cmd, ...)` with a list, not a shell string.
  - **Clone URL is config-controlled**: `authed_url = inject_token(publish.destination_repo, ...)` where `publish.destination_repo` and `publish.branch` come from operator config, NOT from attacker input (`issues_remote_report.py:108,121,211,225`). The destination repo is hardcoded.
  - The owner/name originate from the operator-supplied issue URL (#2, local trust) — selecting which repo's published report to fetch IS the designed function (Gate 0). The residual B607 (no absolute `_GIT_EXECUTABLE` swap in `_run`) is a tooling-hardening gap, not an exploitable injection (static argv list, no shell, option-like values blocked by the leading `/`).
  - Note: `owner_dir = workdir / sparse_path` (`:133,238`) could resolve outside the workdir if owner/name contain `..`, but this reads from the just-cloned destination repo and is bounded by the sparse-checkout `--depth=1`/`--no-checkout` clone; the attacker selecting the repo via issue URL is design-intent and yields no new capability (Gate 3) beyond what the operator already authorized via the issue URL.

---

## Cross-class notes

- **#21 → `verify_runner.py:296` `client.query(prompt)`**: CROSS-CLASS (LOG). Attacker-authored comment bodies reach an LLM execution context via `comments.md` in the skill's `cwd`. Not an INJ code-eval sink (the prompt string is agent-built from validated `fixed_ids` + agent paths; attacker prose is in a separate file the skill reads, wrapped in untrusted markers). Routes to LOG/prompt-injection assessment.

## Absent-input analysis (CVB)
- `--commit` (#9): when absent, `commit=None` → `clone_target_repo` uses `shallow_clone` (HEAD). No security gate skipped.
- `--scratch-dir` (#10): when absent, falls back to `config.verify.scratch_base_dir`. No fail-open.
- `--no-post`/`--no-reopen` (not in inventory): suppress GitHub mutations, fail closed (no posting). Not INJ-relevant.
- No INJ-class conditional-validation-bypass found: all path/command/URL sinks either sanitize unconditionally or are design-intent operator selections.

## Empirical verification (Gate 2b, #20/#22)

```
$ python3 -c "..."  # _RE_RESULTS_DIR + _RESULTS_DIR_FORBIDDEN
'<!-- vulnhunt-results-dir: repo_VULNHUNT_RESULTS_2026-07-17-164100 -->' -> PASS
'<!-- vulnhunt-results-dir: .._VULNHUNT_RESULTS_2026-07-17 -->'         -> FORBIDDEN-HIT (..)
'<!-- vulnhunt-results-dir: ../_VULNHUNT_RESULTS_x -->'                 -> NO MATCH (/ excluded)
'<!-- vulnhunt-results-dir: /etc_VULNHUNT_RESULTS_x -->'                -> NO MATCH (leading / excluded)
'<!-- vulnhunt-results-dir: a..b_VULNHUNT_RESULTS_x -->'                -> FORBIDDEN-HIT (..)
'<!-- vulnhunt-results-dir: a/../b_VULNHUNT_RESULTS_x -->'              -> NO MATCH (/ excluded)
```
Confirms `..`, `/`, `\`, and absolute paths cannot reach `verify_resolve.py:249`.

---

## Summary

| # | Disposition | Sink | Class |
|---|---|---|---|
| 2 | DESIGN-INTENT | clone.py:119; _github_verify.py REST/GraphQL | command/URL (design-purpose) |
| 9 | SAFE | clone.py:205 (hex-SHA gate) | command (CWE-88) |
| 10 | SAFE | verify.py:751 (local trust + containment) | path (CWE-22) |
| 20 | SAFE | verify_extract.py:88-95 (regex+forbidden) | path (CWE-22) |
| 21 | SAFE (+CROSS-CLASS LOG) | verify_resolve.py:63 (host allowlist); verify_runner.py:296 (LLM) | SSRF/command; prompt-inj |
| 22 | SAFE | verify_resolve.py:249 (upstream regex) | path (CWE-22) |
| 24 | SAFE | issues.py:423 (int-constrained) | URL (CWE-22/88) |
| 25 | SAFE | issues_remote_report.py:128,233 (leading-`/`) | command (CWE-88) |

**No INJ-class CANDIDATEs identified in SG-2.** All attacker-reachable INJ sinks (path traversal, command/argv, SSRF) are either sanitized with context-matched defenses verified empirically, type-constrained, design-intent operator selections, or not attacker-controlled.
