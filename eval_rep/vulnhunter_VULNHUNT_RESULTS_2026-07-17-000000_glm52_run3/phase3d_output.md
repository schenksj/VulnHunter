# Phase 3d — Sweep Verification Output

**Target codebase:** `/Users/schenksj/tmp/x/vulnhunter`
- First-party production Python: `vulnhunter-agent/agent/` (import root `agent/`) and `harness/local_harness/`.
- Mode: READ-ONLY / static only (Glob/Grep/Read). No code execution, no exploit tests run.
- Scope of grep: BOTH `vulnhunter-agent/` and `harness/local_harness/`, plus shared infra. Tests (`*/tests/*`), `eval_rep/`, `vulnhunter_VULNHUNT_RESULTS_*/`, and `vulnhunter-fix/` hits are excluded from production counts.

## Pre-sweep validation

Distinct sink file:line values across the 12 confirmed findings = 12 (one sink location per VULN-NNN; VULN-005/VULN-004 each cite >1 line in the same function but collapse to one root-cause sink). 12 sinks == 12 findings — no collapsing. Proceeding.

## Sweep Table

| Root Cause | Grep Pattern | Total Found | Candidates | Mitigated | Dev-Only | Remaining |
|---|---|---|---|---|---|---|
| VULN-001 readonly-noop RCE (`acceptEdits`+Bash, readonly branch advisory) | `acceptEdits\|--allowedTools\|readonly` in `*.py` (prod) | 3 | 1 | 2 | 0 | 0 |
| VULN-002 diagnostic-agent prompt injection (`acceptEdits`+Bash(find) over untrusted repo, evidence interpolated) | `claude.*-p\|acceptEdits\|Bash(find` in `*.py` (prod) | 2 | 1 | 1 | 0 | 0 |
| VULN-003 copytree follows symlink disclosure | `shutil.copytree\|os.path.isdir` in `*.py` (prod) | 3 calls | 1 | 2 | 0 | 0 |
| VULN-004 unhandled OSError symlink DoS (rmtree on listdir entry) | `shutil.rmtree` in `*.py` (prod) | 15 | 2 | 13 | 0 | 0 |
| VULN-005 unbounded clone disk exhaustion (git clone/fetch, no disk cap) | `git.*clone\|git.*fetch\|subprocess.run.*git` in `*.py` (prod) | 6 | 2 | 4 | 0 | 0 |

> **Promotion (post-sweep):** the 2 candidates for this root cause are now
> **VULN-005** (harness, confirmed) + **VULN-013** (agent package, confirmed).
> The agent-package sibling at `vulnhunter-agent/agent/clone.py:118-123` /
> `:250-265` was promoted to VULN-013 after a static follow-up confirmed
> reachability from attacker input #31 (verify-mode issue comment cross-repo
> reference → `extract_cross_repo_references` → `resolve_repo_hint` →
> `clone_additional_repo` → `shallow_clone`/`clone_at_commit`). The host
> allow-list (`resolve_repo_hint`) is an SSRF guard (CWE-918) and does NOT
> bound repo blob size; the attacker picks any giant public repo on the
> allow-listed issue host. See `poc/VULN-013_unbounded_clone_disk_exhaustion_agent.md`
> and `exploit_tests/test_vuln_013_unbounded_clone_disk.py`. Full writeup +
> fix strategy appended to `phase3_output.md`.
| VULN-006 judge prompt injection (untrusted report interpolated into `claude -p`, no tools) | `claude.*-p\|results_report\|judge` in `*.py` (prod) | 1 | 1 | 0 | 0 | 0 |
| VULN-007 unbounded additional-repo clones (clone_additional_repo loop, no count cap) | `clone_additional_repo\|_coerce_sources\|requested_sources` in `*.py` (prod) | 1 loop | 1 | 0 | 0 | 0 |
| VULN-008 overbroad token-path-prefix confused deputy (owner-only prefix) | `authorized_token_path_prefixes\|_path_is_authorized\|inject_token` in `*.py` (prod) | 5 | 1 | 4 | 0 | 0 |
| VULN-009 IDOR results_dir marker (attacker-chosen report w/ service cred) | `download_named_report\|results_dir_name\|_RE_RESULTS_DIR` in `*.py` (prod) | 2 | 1 | 1 | 0 | 0 |
| VULN-010 identity-spoofing finding_id marker | `_RE_FINDING_ID\|finding_id\|post_comment` in `*.py` (prod) | 1 | 1 | 0 | 0 | 0 |
| VULN-011 mass-assignment of protected findings fields | `record\[.*\] = \|repo_properties\|for key, value in` in `*.py` (prod) | 1 | 1 | 0 | 0 | 0 |
| VULN-012 stored markup injection finding_id (unsanitized f.id in template) | `body.replace\|_sanitize_for_issue_body\|VULN_ID\|f.id` in `*.py` (prod) | 2 | 1 | 1 | 0 | 0 |

**Totals:** 12 root causes, 12 confirmed VULN-NNN instances reconciled. 1
CANDIDATE surfaced by the sweep (`agent/clone.py:118-123`/`:250-265`,
sibling of VULN-005) has been **promoted to VULN-013** following a static
follow-up that confirmed reachability from attacker input #31 via
`clone_additional_repo` (see Promotion note under the VULN-005 row and the
VULN-005 per-instance triage). All other sibling call sites are either the
confirmed sink itself, already-mitigated, or funnels into the same confirmed sink.

---

## Per-Instance Triage

### VULN-001 — readonly-noop prompt-injection RCE
**Root cause function/pattern:** `scan_folder` launches `claude -p` with `--allowedTools Read Write Edit Bash Agent` + `--permission-mode acceptEdits` unconditionally; the `if readonly:` branch appends advisory prose only and does NOT narrow the tool list or permission mode.

**Source pattern:** `if readonly:` advisory append. **Sink pattern:** `--allowedTools ... Bash` + `acceptEdits` in a `claude -p` subprocess.

Instances (production `acceptEdits` sites):
1. `harness/local_harness/scan.py:206-224` — **CONFIRMED (VULN-001).** `readonly` branch at `:197-201` is advisory; Bash/Write/Edit/Agent + acceptEdits granted unconditionally; `--add-dir` widens to parent dir. Candidate = the confirmed finding.
2. `harness/local_harness/benchmark/analyze_misses.py:263-269` — grants `Bash(find:*)` + `acceptEdits` over an untrusted clone. No `readonly` branch exists here, so it is NOT a VULN-001 (readonly-noop) instance; it is the confirmed VULN-002 sink. Counted under VULN-001 as MITIGATED-for-this-root-cause (the readonly-noop defect does not apply: there is no readonly claim to violate).
3. `vulnhunter-agent/agent/config.py:547` — `permission_mode` default `"acceptEdits"` for the agent's OWN SDK invocation. The agent package enforces the invariant at `__main__.py:1251-1265` (`--enable-bash` requires `--no-read-only`, fail-closed `parser.error`) and `__main__.py:847-858` (defense-in-depth `RuntimeError`). This is the contrast that proves the harness path is the defect. **MITIGATED** (agent never grants Bash in read-only mode).

**Verdict:** 1 candidate (the confirmed VULN-001). No additional readonly-noop instances. Remaining 0.

### VULN-002 — diagnostic-agent prompt injection
**Root cause:** `build_diagnostic_prompt` interpolates `evidence[:500]` (derived from scanner artifacts over an attacker repo) RAW into a `claude -p` prompt launched with `acceptEdits` + `Bash(find:*)` + `--add-dir` over the untrusted clone.

**Source pattern:** `{evidence` interpolation into diagnostic prompt. **Sink pattern:** `claude -p` + `acceptEdits` + `Bash(find`.

Instances:
1. `harness/local_harness/benchmark/analyze_misses.py:248,262-274` — **CONFIRMED (VULN-002).** The only `claude -p` invocation in the codebase that both (a) interpolates untrusted scanner-derived evidence into the prompt and (b) grants `Bash(find:*)` under `acceptEdits`. Candidate = the confirmed finding.
2. `harness/local_harness/scan.py:206-224` — also `claude -p` + `acceptEdits` + Bash, but its prompt is the static `/vulnhunt {folder_path}` directive (no per-finding `evidence` interpolation); it is VULN-001's sink, not the diagnostic-evidence root cause. **MITIGATED for this root cause** (different data flow: no `evidence` interpolation).

**Verdict:** 1 candidate (VULN-002). No sibling diagnostic-prompt sites. Remaining 0.

### VULN-003 — copytree follows symlink disclosure
**Root cause:** `shutil.copytree(src, dst)` with default `symlinks=False` invoked on a `src` selected by iterating `os.listdir` + `os.path.isdir` (which follows symlinks) over an attacker-cloned tree; no `os.path.islink` / `realpath` containment check.

**Source pattern:** `os.path.isdir(os.path.join(entry_path, d))` over clone dir. **Sink pattern:** `shutil.copytree(src, dst)`.

Instances (production `shutil.copytree` call sites):
1. `harness/local_harness/batch/utils.py:59-73` — **CONFIRMED (VULN-003).** `collect_results` lists clone entries, matches `_VULNHUNT_RESULTS_` dirs via `os.path.isdir` (follows symlink), `copytree(src, dst)` copies the symlink TARGET. Candidate = the confirmed finding.
2. `vulnhunter-agent/agent/publish.py:343` — `shutil.copytree(results_dir, target)`. `results_dir` is the operator's own scan results dir (a Path the agent owns / created), `target` is under the operator's publish-destination clone. Neither `src` nor `dst` is selected by listing an attacker-controlled tree; `src` is a trusted local results path. **MITIGATED** (src is operator-owned, not attacker-listdir-selected).
3. `vulnhunter-agent/agent/verify_resolve.py:252` — `shutil.copytree(downloaded.path, target)`. `downloaded.path` is a `tempfile.mkdtemp` workdir populated by a sparse-checkout of the publish destination; `results_dir_name` is validated by `_RE_RESULTS_DIR` (forbids `/`,`\`,`..`) at `verify_extract.py:88-95`. The sparse-checkout materializes real dirs (git does not materialize attacker symlinks into a path the agent then `listdir`s for `copytree` source selection). **MITIGATED** (src is a git sparse-checkout workdir, not a `listdir`-selected attacker symlink; path-traversal in `results_dir_name` is blocked at extraction).

**Verdict:** 1 candidate (VULN-003). 2 mitigated. Remaining 0.

### VULN-004 — unhandled OSError symlink DoS
**Root cause:** `shutil.rmtree(full_path)` called inside a loop over `os.listdir(clone_dir)` where `full_path` may be an attacker-planted symlink; on Python >=3.12 `rmtree` refuses a top-level symlink and raises `OSError` with no `try/except`, aborting the whole run.

**Source pattern:** `for entry in os.listdir(...)` + `if "_VULNHUNT_RESULTS_" in entry` + `shutil.rmtree(full_path)`. **Sink pattern:** `shutil.rmtree(<listdir entry>)` without `try/except` / `ignore_errors`.

Instances (production `shutil.rmtree` call sites — 15 total):
1. `harness/local_harness/scan.py:88` (`clean_incomplete_results`) — **CONFIRMED (VULN-004).** rmtree on a `listdir`-selected, `_VULNHUNT_RESULTS_`-matching entry that may be a symlink; no try/except. Candidate.
2. `harness/local_harness/scan.py:108` (`clean_prior_results`) — **CONFIRMED (VULN-004).** Same pattern. Candidate. (VULN-004's PoC cites both lines as the single root-cause sink.)
3. `harness/local_harness/clone.py:57,91,130` — rmtree on `target_dir` constructed from `repo_name+commit_hash` (a harness-built path), NOT a `listdir`-selected attacker-named entry. No symlink-name selection. **MITIGATED** (different data flow: target path is constructed, not listdir-selected).
4. `harness/local_harness/batch/utils.py:72` — `if os.path.isdir(dst): shutil.rmtree(dst)` where `dst` is under the operator's `upload_dir` (a path the harness constructs), not a listdir-selected attacker entry. **MITIGATED**.
5. `vulnhunter-agent/agent/clone.py:88` — rmtree on `target = base / _derive_repo_name(repo_url)`; `base` is `.resolve()`d; target is constructed, not listdir-selected. **MITIGATED**.
6. `vulnhunter-agent/agent/clone.py:126,133` — rmtree with `ignore_errors=True` on a failed-clone target (constructed path). OSError suppressed by `ignore_errors=True`. **MITIGATED**.
7. `vulnhunter-agent/agent/publish.py:341` — rmtree on `target` under the operator's publish-dest clone (constructed path). **MITIGATED**.
8. `vulnhunter-agent/agent/publish.py:391` — rmtree(workdir, `ignore_errors=True`) on a mkdtemp workdir. **MITIGATED** (`ignore_errors=True`).
9. `vulnhunter-agent/agent/issues_remote_report.py:56,165,283` — all `shutil.rmtree(workdir, ignore_errors=True)` on mkdtemp workdirs. **MITIGATED** (`ignore_errors=True`; OSError swallowed).
10. `vulnhunter-agent/agent/verify_resolve.py:251` — rmtree on `target = destination_dir / results_dir_name`; `destination_dir` is a fresh agent scratch dir, `results_dir_name` is validated to forbid `/`,`\`,`..` (no path traversal), and the agent controls the scratch dir (no pre-existing attacker symlink). **MITIGATED**.

**Verdict:** 2 candidates (both = VULN-004 confirmed sink). 13 mitigated. Remaining 0.

### VULN-005 — unbounded clone disk exhaustion
**Root cause:** `git clone`/`git fetch` via `subprocess.run` with only a wall-clock `timeout` (no byte/disk-size guard, no `--filter` blob cap, no quota precondition); attacker controls repo blob size; `MAX_SCAN_WORKERS` gives concurrent amplification.

**Source pattern:** `subprocess.run(["git", "clone"|"fetch", ...], timeout=...)`. **Sink pattern:** git clone/fetch with no disk cap.

Instances (production git clone/fetch sites — 6 total):
1. `harness/local_harness/clone.py:74-76` (fetch --depth=1), `:95-97` (full clone), `:103-105` (checkout), `:136-137` (shallow_clone) — **CONFIRMED (VULN-005).** All four sites in the harness clone module; only `CLONE_TIMEOUT`/`timeout=120` bound time, not bytes. Candidate (the confirmed finding).
2. `vulnhunter-agent/agent/clone.py:118-123` (`shallow_clone`) and `:250-265` (`clone_at_commit` fetch) — **CONFIRMED (VULN-013).** Same pattern: `subprocess.run([git, clone, --depth, 1, ...], timeout=timeout_seconds)` with no disk cap, no `--filter`. Reachable from attacker input #31 (verify-mode issue-comment cross-repo reference): `extract_cross_repo_references` (`verify_refs.py:109`) copies the attacker URL verbatim as `repo_hint` → `resolve_repo_hint` (`verify_resolve.py:89-93`) returns it as-is when the host is in `allowed_hosts` (the issue host `github.com` is allow-listed; the SSRF guard bounds the host, NOT the repo or blob size) → `clone_additional_repo` (`verify_resolve.py:148`) → `shallow_clone` (`clone.py:118-123`); the `clone_at_commit` fetch at `:250-265` is reached when `--commit <sha>` is supplied. The attacker picks any giant public repo on the allow-listed host → disk exhaustion. Promoted to VULN-013 (PoC: `poc/VULN-013_unbounded_clone_disk_exhaustion_agent.md`; exploit test: `exploit_tests/test_vuln_013_unbounded_clone_disk.py`; fix + writeup appended to `phase3_output.md`).
3. `vulnhunter-agent/agent/publish.py:283-320` and `issues_remote_report.py:217-236` — these use `git clone --filter=blob:none --no-checkout --depth=1 --branch` (sparse / partial clone). `--filter=blob:none` IS a blob-size mitigation (no blob content fetched until sparse-checkout). **MITIGATED** (`--filter=blob:none` bounds transferred bytes).
4. `vulnhunter-agent/agent/clone.py:148-155` (`git remote set-url`) — not a clone/fetch; no data transfer. **MITIGATED** (not a disk-writing sink).
5. `vulnhunter-agent/agent/runner.py` `_run_git` (`rev-parse`, `get-url`) — read-only git metadata; no blob fetch. **MITIGATED**.

**Verdict:** 2 candidates — VULN-005 (harness, confirmed) + VULN-013 (agent package, confirmed and promoted post-sweep). 4 mitigated. Remaining 0. The agent-package clone sibling was promoted to VULN-013 after a static follow-up confirmed reachability from attacker input #31 via `clone_additional_repo` (the additional-repo path is attacker-steerable; the host allow-list is an SSRF guard, not a disk/blob-size cap).

### VULN-006 — judge prompt injection
**Root cause:** `judge_findings_batch` interpolates `results_report` (scanner README derived from attacker repo content) VERBATIM into the `claude -p` prompt with no untrusted-data envelope; the injected instruction precedes the real task instruction and steers the verdict. No tools granted (impact bounded to verdict JSON).

**Source pattern:** `{results_report}` in judge prompt. **Sink pattern:** `claude -p prompt` with no `--allowedTools`/`acceptEdits`.

Instances:
1. `harness/local_harness/benchmark/judge.py:74-98` — **CONFIRMED (VULN-006).** The only `claude -p` invocation with NO `--allowedTools` and NO `acceptEdits` (host capability = none). `results_report` interpolated verbatim at `:76`. Candidate = the confirmed finding. No other judge/prompt-only `claude -p` site exists in production.

**Verdict:** 1 candidate (VULN-006). Remaining 0.

### VULN-007 — unbounded additional-repo clones
**Root cause:** `_coerce_sources` appends EVERY LLM-extracted cross-repo hint with no count cap; `_process_clone_request` loops `for entry in sources: clone_additional_repo(...)` with no `len(sources)` bound; per-clone `timeout` bounds time not disk.

**Source pattern:** `for entry in sources:` / `for entry in raw: out.append(...)`. **Sink pattern:** `clone_additional_repo(...)` in a loop.

Instances:
1. `vulnhunter-agent/agent/verify_refs.py:164-199` (`_coerce_sources`) + `vulnhunter-agent/agent/verify.py:996-1032` (`_process_clone_request`) — **CONFIRMED (VULN-007).** Single loop, single call chain. Candidate = the confirmed finding. No second `clone_additional_repo` loop exists (grep shows `clone_additional_repo` defined once at `verify_resolve.py:125`, imported once at `verify.py:76`, called once at `verify.py:1012`).

**Verdict:** 1 candidate (VULN-007). Remaining 0.

### VULN-008 — overbroad token-path-prefix confused deputy
**Root cause:** `authorized_token_path_prefixes` extracts ONLY the OWNER segment of each alias URL (`owner = path.strip("/").split("/")[0]`), so the allowlist entry is `"myorg"` not `"myorg/public-repo"`; `_path_is_authorized` then authorizes any `myorg/*` path, letting the operator's token attach to an attacker-referenced private repo under the same owner.

**Source pattern:** `owner = path.strip("/").split("/")[0]`. **Sink pattern:** `inject_token(...)` with `allowed_path_prefixes` derived from `authorized_token_path_prefixes`.

Instances (production `inject_token` call sites — 5 total):
1. `vulnhunter-agent/agent/verify_resolve.py:103-122` + `vulnhunter-agent/agent/_url.py:63-77` — **CONFIRMED (VULN-008).** Owner-only prefix; `_path_is_authorized` startswith match authorizes sibling private repos. Candidate = the confirmed finding. Consumed at `verify.py:910` (`allowed_token_path_prefixes=authorized_token_path_prefixes(...)`) and forwarded to `clone_additional_repo` -> `shallow_clone` -> `inject_token`.
2. `vulnhunter-agent/agent/clone.py:98` (`shallow_clone`) and `:239` (`clone_at_commit` fetch) — both forward `allowed_token_path_prefixes` to `inject_token`. When called for the TARGET repo (`__main__.py:902`, `verify_resolve.clone_target_repo:188`) they pass `allowed_token_path_prefixes=None` (operator-trusted target) — no confused-deputy risk because the target is operator-designated. When called via `clone_additional_repo:148` they pass the (overbroad) prefixes from #1 — that IS VULN-008's sink, already counted. **MITIGATED for the target-repo path** (`None` = no path restriction, but target is trusted).
3. `vulnhunter-agent/agent/publish.py:253` — `inject_token(publish.destination_repo, reports_token, ...)` with NO `allowed_path_prefixes`. `publish.destination_repo` is operator-configured (trusted); the token IS the reports token scoped to that repo. Not an attacker-chosen path. **MITIGATED** (operator-owned destination).
4. `vulnhunter-agent/agent/issues_remote_report.py:108` (`download_latest_report`) and `:211` (`download_named_report`) — `inject_token(publish.destination_repo, reports_token, ...)` with NO `allowed_path_prefixes`. Same as #3: clone target is the operator's publish destination, not an attacker-chosen owner/repo. **MITIGATED** (operator-owned destination; the attacker-chosen value here is `results_dir_name`/`sparse_path`, which is a path WITHIN the trusted publish repo, not a different repo the token gets re-attached to).

**Verdict:** 1 candidate (VULN-008). 4 mitigated. Remaining 0.

### VULN-009 — IDOR results_dir marker
**Root cause:** `stage_report` calls `download_named_report(source_repo_url, results_dir_name, ...)` using `reports_token` (a service credential), where `results_dir_name` is extracted from the attacker-controllable `vulnhunt-results-dir` issue marker; the marker is format-validated (no traversal) but NOT authenticity/ownership-bound, so the attacker selects WHICH victim's published report the agent downloads.

**Source pattern:** `vulnhunt-results-dir:` marker -> `results_dir_name`. **Sink pattern:** `download_named_report(..., results_dir_name, ...)` with service credential.

Instances (production `download_named_report` call sites — 2 total):
1. `vulnhunter-agent/agent/verify_resolve.py:236-239` (`stage_report`) — **CONFIRMED (VULN-009).** The only `download_named_report` call driven by the attacker-controllable marker. Candidate = the confirmed finding. Marker extraction at `verify_extract.py:88-95,119,133-140` (format-only validation).
2. `vulnhunter-agent/agent/issues_remote_report.py:169` — this is the DEFINITION of `download_named_report`, not a second caller. Counted as the sink implementation. **MITIGATED-for-sweep** (it is the function body, not an additional call site; the `rglob(results_dir_name)` at `:247` is bounded to the trusted publish-destination sparse checkout, and `results_dir_name` is path-traversal-validated upstream).

**Verdict:** 1 candidate (VULN-009). 1 mitigated (the definition itself). Remaining 0.

### VULN-010 — identity-spoofing finding_id marker
**Root cause:** `verify_extract._RE_FINDING_ID` validates the `vulnhunt-finding-id` marker FORMAT (`VULN-\d{3}`) but not authenticity/ownership; the extracted `finding_id` is passed through `post_disposition` -> `_render_verdict_comment` -> `post_comment`, posting a verdict under the agent's trusted identity for an attacker-chosen VULN-NNN.

**Source pattern:** `vulnhunt-finding-id:` marker -> `finding_id`. **Sink pattern:** `post_comment(... _render_verdict_comment(finding_id=...) ...)`.

Instances:
1. `vulnhunter-agent/agent/verify_post.py:150-157` — **CONFIRMED (VULN-010).** Single `post_comment` call for the verdict comment; `finding_id` sourced from the attacker-controllable marker via `verify_extract.py:80-82,118,143`. Candidate = the confirmed finding. The only other `post_comment` call is `verify_post.py:170` (the archival body-tampering comment), which does NOT carry a `finding_id` in its body — it posts `original_body`, not a VULN-NNN-attributed verdict. **MITIGATED** (archival comment, no finding_id spoofing surface).

**Verdict:** 1 candidate (VULN-010). Remaining 0.

### VULN-011 — mass-assignment of protected findings fields
**Root cause:** `build_finding_event` sets protected fields (`severity`, `status`, `cwe`, ...) FIRST, then runs `for key, value in (repo_properties or {}).items(): if value: record[key] = value` with NO protected-field blocklist, overwriting protected fields when the operator misconfigures `github_property_map` to map a GitHub custom property to a protected field name.

**Source pattern:** `for key, value in (repo_properties or {}).items(): record[key] = value`. **Sink pattern:** `record[key] = value` after protected fields set.

Instances:
1. `vulnhunter-agent/agent/audit.py:792-794` — **CONFIRMED (VULN-011).** The ONLY `record[key] = value` mass-assignment merge in production. `repo_properties` is fed from multiple callers (`issues.py:128`, `audit_extract.py:143`, `verify.py:428`, `verify.py:725`) but ALL funnel into this single sink via `build_finding_event`. Candidate = the confirmed finding. The `for key, value in fields.items(): body = body.replace(...)` loops at `issues_render.py:163,255` are template string substitution, NOT dict-merges onto a protected record — **MITIGATED** (different operation: string template fill, keys are a fixed agent-owned set, no attacker-controlled key overwrite).

**Verdict:** 1 candidate (VULN-011). Remaining 0.

### VULN-012 — stored markup injection finding_id
**Root cause:** `render_body` places `f.id` into the `VULN_ID` template field WITHOUT `_sanitize_for_issue_body` (every other attacker-influenced Finding field IS sanitized); `body.replace("{VULN_ID}", value)` substitutes the unsanitized id into `<!-- vulnhunt-finding-id: {VULN_ID} -->`, and a `-->` in the payload closes the HTML comment, injecting markup into the GitHub issue body.

**Source pattern:** `"VULN_ID": f.id` (unsanitized). **Sink pattern:** `body.replace("{" + key + "}", value)`.

Instances (production template-substitution sites — 2 total):
1. `vulnhunter-agent/agent/issues_render.py:159,163-164` — **CONFIRMED (VULN-012).** `VULN_ID` = `f.id` placed in the NOT-sanitized group; `body.replace` substitutes it into the template footer marker. Candidate = the confirmed finding. The other unsanitized fields in that group (`SCAN_DATE`, `REPORT_URL`, `IDEMPOTENCY_KEY`, `RESULTS_DIR_NAME`) are agent-derived / machine-parseable and not attacker-steerable via the second-order extractor; `f.id` is the one field the extractor can be steered to emit non-canonical.
2. `vulnhunter-agent/agent/issues_render.py:255` (`_render_clean_scan`) — `for key, value in fields.items(): body = body.replace(...)` for the clean-scan template. ALL `CleanScanContext` fields are agent-derived (scan_id, repo_slug, commit_sha, app_id, timestamps, model/skill version, report_url); none originate from an attacker-influenceable LLM extraction. `report_url` is percent-encoded for `)`/`(` at `:238`. **MITIGATED** (no attacker-controllable field reaches the template unsanitized).

**Verdict:** 1 candidate (VULN-012). 1 mitigated. Remaining 0.

---

## Sweep Summary

- 12 root causes swept across the FULL first-party codebase (`vulnhunter-agent/agent/` + `harness/local_harness/`).
- All 12 confirmed VULN-NNN findings reconcile 1:1 with their root-cause row.
- **1 new CANDIDATE instance surfaced** beyond the 12 confirmed findings:
  - **`vulnhunter-agent/agent/clone.py:118-123` and `:250-265`** — sibling of VULN-005 (unbounded clone disk exhaustion): `subprocess.run([git, clone/fetch, --depth, 1, ...], timeout=timeout_seconds)` with no disk-size guard, no `--filter`. The agent-package clone path is a distinct codebase from the harness clone module; when scanning an untrusted repo, attacker-controlled HEAD blob size exhausts the disk identically.
  - **Status: PROMOTED to VULN-013.** A static follow-up confirmed reachability from attacker input #31 (verify-mode issue-comment cross-repo reference → `extract_cross_repo_references` → `resolve_repo_hint` → `clone_additional_repo` → `shallow_clone`/`clone_at_commit`). The host allow-list is an SSRF guard (CWE-918), not a disk/blob-size cap; the attacker picks any giant public repo on the allow-listed issue host. PoC at `poc/VULN-013_unbounded_clone_disk_exhaustion_agent.md`; exploit test at `exploit_tests/test_vuln_013_unbounded_clone_disk.py`; fix strategy + assignment-table row appended to `phase3_output.md`.
- All other sibling call sites (rmtree, copytree, inject_token, body.replace, repo_properties merge, etc.) are either the confirmed sink itself, already-mitigated (`ignore_errors=True`, operator-owned paths, `--filter=blob:none`, format-validated markers, agent-owned template keys), or funnels into the single confirmed sink.
- No row has Remaining > 0.
