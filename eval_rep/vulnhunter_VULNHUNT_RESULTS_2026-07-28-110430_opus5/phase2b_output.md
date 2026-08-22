# Phase 2b — Adversarial Verification Output

Target: `/Users/schenksj/tmp/x/vulnhunter` (branch `main`, commit `8c2e20a`)
Candidate manifest: 90 CANDIDATE entries across 30 partition files + 9 sink-driven entries.
After dedup by sink file:line and gate verification: **36 CONFIRMED**, 27 ELIMINATED, 27 merged as duplicate sinks.

## Confirmed Findings

| VULN-ID | Severity | CWE | Sink file:line | Description | Attacker |
|---|---|---|---|---|---|
| VULN-001 | Medium | CWE-1427 | `vulnhunter-agent/agent/issues_extract.py:199-205` | Scan README interpolated into extractor LLM prompt between fixed guessable literal delimiters; sibling `issues_dedup.py:147-160` uses a `secrets.token_hex` nonce envelope, this path has none | AP-A |
| VULN-002 | Medium | CWE-116 | `vulnhunter-agent/agent/issues_render.py:158` | LLM-controlled `Finding.id` written unsanitized into `<!-- vulnhunt-finding-id: {VULN_ID} -->`; `-->` breaks out and plants forged markers | AP-A via M |
| VULN-003 | Medium | CWE-345 | `vulnhunter-agent/agent/issues_dedup.py:113-114` | Dedup `_key_pass` treats any `<!-- vulnfix-key: -->` marker in any fetched issue body as proof of duplication with zero provenance check; real findings silently suppressed. Regex `_KEY_RE` at `:40` is unbounded `[0-9a-f]+` vs `{16}` in sibling readers | AP-A via M (chained with VULN-002) |
| VULN-004 | Low | CWE-706 | `vulnhunter-agent/agent/clone.py:52` | `_derive_repo_name` charset permits `.`, so a hint ending `/..` yields `target = base/".."` and `shallow_clone` returns the parent dir as a trusted read root; the same key also drops the repo owner, so `attacker/webapp` and `acme/webapp` collide | AP-B via M |
| VULN-005 | Medium | CWE-345 | `vulnhunter-agent/agent/verify_extract.py:230` | Issue comment bodies from any GitHub user assembled into the verifier narrative with no author / `authorAssociation` / bot check; `IssueComment.author` is a display label only | AP-B |
| VULN-006 | Medium | CWE-441 | `vulnhunter-agent/agent/_url.py:75` | `_path_is_authorized` / `_normalize_repo_path` omit RFC-3986 dot-segment removal, so `acme/../evil/repo` satisfies an `acme` prefix and the operator token is attached to an attacker-named repo | AP-B |
| VULN-007 | Low | CWE-290 | `vulnhunter-agent/agent/verify_post.py:80` | LLM-authored `issue_comment` concatenated after a banner and posted verbatim under operator identity; `verdict` drives `reopen_issue` | AP-B via M |
| VULN-008 | Low | CWE-345 | `vulnhunter-agent/agent/_body_reconstruct.py:80` | `reconstruct_original` returns `sorted_edits[0]["diff"]` as the authoritative original body; the first editor authors what the tool believes was original | Triage/write collaborator |
| VULN-009 | Low | CWE-1284 | `vulnhunter-agent/agent/_github_verify.py:410` | GraphQL `userContentEdits(first: 100)` hardcoded with no `pageInfo`/`hasNextPage`; a clipped window is never detected, so `sorted_edits[0]` is not the true oldest | Triage/write collaborator |
| VULN-010 | High | CWE-59 | `harness/local_harness/batch/utils.py:73` | `shutil.copytree(src, dst)` with default `symlinks=False` dereferences a committed symlink named `*_VULNHUNT_RESULTS_*`; `os.path.isdir` at `:61` is itself the dereference. `~/.ssh` staged into `to_upload/` | AP-A |
| VULN-011 | Medium | CWE-345 | `harness/local_harness/scan.py:64` | `has_valid_results` accepts any dir whose name contains `_VULNHUNT_RESULTS_` and holds a README > 100 bytes; a planted dir makes the harness treat the repo as already scanned and skip it, and the planted README becomes the "scanner report" | AP-A |
| VULN-012 | High | CWE-441 | `harness/local_harness/scan.py:206` | Scan subprocess granted `--add-dir os.path.dirname(folder_path)` (`:214`, the shared clone parent, 5 concurrent siblings) and `--add-dir SKILLS_DIR` (`:215`, the operator's persistent skill tree) with `Write Edit Bash` + `acceptEdits` | AP-A |
| VULN-013 | Medium | CWE-693 | `harness/local_harness/scan.py:197` | `--readonly` appends a sentence to the prompt text only; it changes neither `--allowedTools` nor `--permission-mode`. A documented control that does not control | AP-A |
| VULN-014 | Medium | CWE-1427 | `harness/local_harness/benchmark/judge.py:74` | Untrusted scan README interpolated raw into the judge prompt between forgeable `---` markdown rules; no nonce, no envelope, no data-only directive in `JUDGE_SYSTEM_PROMPT` | AP-A |
| VULN-015 | Low | CWE-915 | `harness/local_harness/benchmark/run.py:287` | `fid = judgment["finding_id"]` from LLM stdout becomes a `state["judgments"]` key with no membership check against `findings_to_judge`; propagates to `finding_history.py:78-83` and permanent `--skip-stable` drop at `run.py:406-416` | AP-A via M |
| VULN-016 | High | CWE-78 | `harness/local_harness/benchmark/analyze_misses.py:278` | Attacker-plantable evidence text interpolated at `:248` into a prompt whose subprocess is granted `Bash(find:*)` at `:267` — a prefix grant, so `find -exec` is arbitrary command execution | AP-A |
| VULN-017 | Medium-High | CWE-636 | `vulnhunter-fix/scripts/clone_repo.sh:55` | `gh repo edit --visibility private ... \|\| true` discards failure under `set -euo pipefail`; no read-back before the clone at `:96`, and `:99` hardcodes `"visibility": "private"` | Environmental (no attacker needed) |
| VULN-018 | High | CWE-732 | `vulnhunter-fix/collaborators.json:4-5` | Shipped default grants `admin` on every fork to a hardcoded third-party GitHub account; grant executed at `clone_repo.sh:82-86`, failure downgraded to a warning, never surfaced in `SKILL.md` | Default-on, no attacker needed |
| VULN-019 | Medium | CWE-290 | `vulnhunter-fix/scripts/detect_mode.sh:73` | `case github.*)` matches any host whose first label is `github` (e.g. `github.evil.com`); the host is then dropped from `OWNER_REPO` at `:94`, so downstream `gh --repo` acts on real github.com | AP-A |
| VULN-020 | Low | CWE-235 | `vulnhunter-fix/scripts/detect_mode.sh:112` | Unescaped space-separated `key=value` stdout; whitespace or a newline in `ORIGIN` forges an additional field such as `results=` | AP-A (thin path) |
| VULN-021 | High | CWE-88 | `vulnhunter-fix/scripts/run-gates.py:87-88` | `result["files_modified"]` splatted into `check-scope.py` argv with no `--`; `--base-ref`/`--repo-root` are re-assignable and `check-scope.py:25`'s traversal guard is a tautology, so Gate 3 (scope) passes on an empty diff | AP-A via M |
| VULN-022 | Medium | CWE-290 | `vulnhunter-fix/scripts/run-gates.py:60-62` | Gate 2's required-section set is chosen from LLM-authored `completeness_tier`/`status`/`sweep_ran`; the weakest value `FULL` is the default and `--status` has no argparse `choices`, so omitting all three removes Residual Risk, Breaking Change and Sweep Summary | AP-A via M |
| VULN-023 | Low | CWE-306 | `vulnhunter-fix/scripts/run-gates.py:109-110` | Gate 5 returns `[]` when the sidecar omits `anti_merge`, and `gate5_anti_merge` is excluded from `REQUIRED_GATES` so the zero-invocation trap at `:300-311` never fires | AP-A via M |
| VULN-024 | Low | CWE-22 | `vulnhunter-fix/scripts/validate-verification.py:100` | `p = worktree / file` where `CITATION_RE` (`:49`) excludes only `:()`; `../..` and absolute paths both pass. Existence/line-count oracle and REQ-GRA-012 citation bypass | AP-A via M |
| VULN-025 | Medium | CWE-1284 | `vulnhunter-fix/scripts/validate-verification.py:71-72` | Rows whose cell count differs from the header are silently dropped with no `else`; if all rows are malformed, `errors` stays empty and `validate()` returns 0 | AP-A via M |
| VULN-026 | Medium | CWE-1284 | `vulnhunter-fix/scripts/validate-verification.py:255` | The Verdict column (index 8) is never read after `_check_header`; `for idx in range(2, 8)` stops at 7, so the documented mechanical derivation of `NEEDS_REWORK` is never enforced | AP-A via M |
| VULN-027 | Low | CWE-306 | `vulnhunter-fix/scripts/validate-verification.py:270` | `_check_column7` runs only `if vuln_id:`, so a row whose column 2 lacks a `VULN-\d+` marker skips REQ-GRA-013/020 entirely, with no error for the missing ID | AP-A via M |
| VULN-028 | Medium | CWE-295 | `vulnhunter-fix/scripts/crypto-trust-chain-checkers.py:319` | `insecure_skip_verify\s*:\s*true` is matched with no `re.IGNORECASE`, so Go's `InsecureSkipVerify: true` misses the deny-list while `tls\.Config\{` matches the approve-list — a TLS-disabling fix is classified FULL-eligible. `verify=False` likewise has no whitespace tolerance | AP-A via M |
| VULN-029 | Medium | CWE-93 | `vulnhunter-fix/vulnhunter_fix/delivery.py:246` | `" | ".join(...)` with no `|` escaping and no newline stripping; an injected `|` changes the cell count and an injected newline trips the parser `break` — the producer half of VULN-025 | AP-A via M |
| VULN-030 | Low | CWE-863 | `vulnhunter-fix/vulnhunter_fix/delivery.py:185` | `if not routed.issuperset(set(graph)) and sidecar_confidence == "high"` — under `confidence == "low"` the caller-superset test is skipped and `"yes (grep_fallback)"` is returned, feeding `_derive_verdict` to FULL | AP-A |
| VULN-031 | Medium | CWE-345 | `vulnhunter-fix/vulnhunter_fix/graph/build.py:85-96` | Graph cache validated only by `content_hash` + `schema_version`; `.json` is absent from `SUPPORTED_LANGUAGE_SUFFIXES` (`config.py:35-45`) so the cache excludes itself from its own hash, and `.vulnhunter-fix` is not in `_EXCLUDED_DIR_PARTS`. Poisoned `doc.root_dir` redirects the grep root via `query.py:44` → `fallback.py:127-131` | AP-A |
| VULN-032 | Medium | CWE-59 | `vulnhunter-fix/vulnhunter_fix/graph/config.py:96-133` | `safe_walk_files` contains no `is_symlink()` check and no `resolve()` / `is_relative_to(root)` containment despite its name; `Path.is_file()` follows symlinks, and contents are read at `build.py:78` and `fallback.py:55` | AP-A |
| VULN-033 | Low | CWE-22 | `vulnhunter-fix/scripts/sweep-root-causes.py:137` | `path = triage_dir / f"{vuln_id}.json"` where `result-schema.json:103` places no `pattern` on `vuln_id` (unlike `triage-schema.json:16-19`); traversal and absolute-path override both work | AP-A via M |
| VULN-034 | Low | CWE-306 | `vulnhunter-fix/scripts/sweep-root-causes.py:341` | A missing triage sidecar yields `{}`, a never-matching placeholder sink, `found = 0` — yet `sweep_incomplete` is `not graph_ok` only and `sweep_ok` still attests the sweep completed | AP-A via M |
| VULN-035 | Low | CWE-306 | `vulnhunter-fix/scripts/sweep-root-causes.py:278` | A CWE outside the 30-entry `CWE_CLASS_ROUTING` table maps to `None`, so `patterns_by_class.get(None, [])` silently skips Pass 2 while `:319` still reports `"pattern": "graph+regex"` | AP-A via M |
| VULN-036 | Low | CWE-1023 | `vulnhunter-fix/scripts/parse_results.py:42` | `f"{location}|{primary_cwe(cwe)}|{root_cause}"` joins three attacker-influenced fields on an unescaped `|` to derive the idempotency key; a collision classifies a real finding as already-delivered. Three producers share the format | AP-A / AP-B |

## Data Flows & Gate Results (VULN-001 .. VULN-018)

### VULN-001 — extractor prompt has no nonce envelope (`issues_extract.py:199-205`)
- **Attacker**: AP-A — controls the contents of the repository submitted for scanning.
- **Flow**: attacker repo content → `clone.py:118 shallow_clone` → scan session `runner.py:703-714` (cwd=clone, Write + acceptEdits) → model-written `README.md` → `runner.py:228-244 _find_results_dir` → `issues.py:887 post_issues` → `issues_extract.py:194 readme.read_text()` → `:199-205` prompt → `_llm.py:283 client.query(user)`.
- **Gates**: G1 reachable — `extract_findings` called from `issues.py:886` and `__main__.py:1022`, default `--scan --publish --issues`. G2a yes. G2b **none** — fixed literal `----- BEGIN/END REPORT -----` delimiters a README can reproduce verbatim; `_EXTRACTOR_SYSTEM` is prose only. G3 yes — control of all 12 `Finding` fields posted under operator identity, plus finding suppression via `{"findings": []}`.
- **Survived because**: the sibling `issues_dedup.py:147-160` implements exactly the missing control (`secrets.token_hex(8)` open/close tags + "treat strictly as DATA"), so this is a per-site omission, not a design position.

### VULN-002 — `VULN_ID` unsanitized into the HTML-comment marker (`issues_render.py:158`)
- **Attacker**: AP-A via trust-M (extractor LLM output).
- **Flow**: VULN-001 → `parsed["findings"][i]["id"]` → `issues_extract.py:151 fid = str(raw.get("id","")).strip()` → `:163 Finding(id=fid)` → `issues.py:960 render_body` → `issues_render.py:158 "VULN_ID": f.id` → `:163-164` naive `str.replace` → `templates/issue_body.md:41 <!-- vulnhunt-finding-id: {VULN_ID} -->` → `issues.py:967 _create_issue` POST.
- **Gates**: G1 reachable, 1 production site, markers unconditional. G2a yes — the `VULN[-_](\d+)` regex at `issues_extract.py:155` computes a *separate* `canonical` var for file lookup and never constrains `fid`. G2b **none on this field** — `_sanitize_for_issue_body` (`:104-118`) is applied to 11 fields at `:136-152`; `:153-160` deliberately excludes `VULN_ID` under the comment "NOT sanitized so the footer markers stay exact". G3 yes.
- **Survived because**: the sanitizer set was read line-by-line and the exclusion is explicit; `_find_placeholders` (`:165-170`) only warns about *unfilled* placeholders and rejects nothing.

### VULN-003 — dedup marker accepted with no provenance (`issues_dedup.py:113-114`)
- **Attacker**: AP-A via trust-M, chained through VULN-002.
- **Flow**: VULN-002 plants `<!-- vulnfix-key: <hex> -->` inside an issue the agent itself creates with `labels=["security","vulnhunter"]` (`config.py:660-664`) → next run `issues.py:914 fetch_open_issues_with_label` → `issues_fetch.py:180 body=str(raw.get("body") or "")` → `issues_dedup.py:100 _extract_keys` → `:113-114 matches[f.id]` → `issues.py:928 duplicate_map` → `:943-958` finding silently skipped, run exits 0.
- **Gates**: G1 reachable — `_key_pass` runs from `dedup` (`:356`) regardless of `semantic_dedup`, which gates only `:361`. G2a yes via the chain. G2b partial and bypassed — the fetch is label-scoped (`issues_fetch.py:97`, default `"vulnhunter"` at `config.py:666-668`) and labelling needs triage rights, **but** agent-created issues carry that label by default, so the pool is self-feeding. `_KEY_RE` at `:40` is unbounded `[0-9a-f]+` vs `{16}` in `verify_extract.py:78` and `issue_intake.py:35`. G3 yes — permanent silent false negatives.
- **Survived because**: the label filter is real but is an incidental side effect of the fetch query, not an authenticity control, and the VULN-002 chain routes around it entirely. Key is unkeyed `sha256(location|cwe|root_cause)[:16]` — derivable, not guessed.

### VULN-004 — `_derive_repo_name` permits `..`; owner dropped from cache key (`clone.py:52`)
- **Attacker**: AP-B via trust-M (comment-derived `repo_hint`).
- **Flow**: attacker comment → `verify_refs.py:182 repo_hint` → `verify.py:1001 resolve_repo_hint` (host-only check, `verify_resolve.py:89-99`) → `verify.py:1015 clone_additional_repo` → `verify_resolve.py:148 shallow_clone` → `clone.py:52 re.sub(r"[^A-Za-z0-9._-]", "_", last)` keeps `.` → `:81 target = base / ".."` → `:85` `target.exists()` so the **parent** `additional_repos` dir is returned → `verify.py:1021-1023 state.additional_repos` → `verify_runner.py:148-151` trusted read root.
- **Gates**: G1 reachable, 4 production `shallow_clone` sites. G2a yes on the reuse branch. G2b none — `verify._sanitize_clone_subdir` (`:1029-1050`) strips `.` correctly and documents this exact bug, but guards only the *parent* name, one level up from the defect.
- **Survived because**: scoped down from the original claim — the `shutil.rmtree` escalation at `clone.py:87` is gated on `re_clone`, reachable only from `__main__.py:902-906` (AP-C), so only the reuse/scope-widening half stands. Hence Low.

### VULN-005 — comment bodies trusted with no author check (`verify_extract.py:230`)
- **Attacker**: AP-B — issue comments are world-writable on public repos; the lowest-privilege remote profile.
- **Flow**: attacker comment → `_github_verify.py:298-308 list_comments` → `verify.py:581` → `verify_extract.py:222 _neutralize_markers(comment.body)` → `:230 f"### Comment from @{author} ...\n\n{body}\n"` → `:292-302 render_comments_file` → `:329-340 comments.md` → `verify_runner.py:138-153` kickoff prompt → LLM verdict → `verify.py:1107-1165 _post_dispositions` → `verify_post.py:150-199`.
- **Gates**: G1 reachable — `build_narrative` at `verify.py:337` every run; `_build_preflight_text` at `verify.py:867`. G2a yes, no preconditions. G2b **none** — repo-wide grep for `author_association` / `authorAssociation` / bot checks returns **zero hits**; `IssueComment.author` (`_github_verify.py:86-94`, populated `:304`) is consumed at exactly two places, both string interpolation into prompt text. G3 yes — steers the FIXED/NOT_FIXED verdict published under the operator's identity.
- **Survived because**: `_neutralize_markers` is a delimiter-substitution defense, addressing marker forgery — not a scope match for an authorization gap.

### VULN-006 — dot-segment bypass of the token path allow-list (`_url.py:75`)
- **Attacker**: AP-B (comment `repo_hint`).
- **Flow**: attacker comment → `verify_refs.py:182 repo_hint` = `https://github.com/acme/../evil/repo` → `verify_resolve.py:63-100 resolve_repo_hint` (host matches `allowed_hosts`, `verify.py:909`) → `verify.py:1015-1019 clone_additional_repo` → `verify_resolve.py:148-155 shallow_clone` → `clone.py:97-102 inject_token` → `_url.py:51-60 _normalize_repo_path` (only `strip("/")` + `.git` strip, **no `remove_dot_segments`**) → `:75 candidate.startswith("acme/")` True → `:123 x-access-token:<TOKEN>@github.com` → git/libcurl normalizes to `/evil/repo`.
- **Gates**: G1 reachable, full caller chain verified end to end. G2a yes. G2b the guard exists and is otherwise correct (host equality, userinfo pre-emption, empty-tuple deny-all) but normalizes the wrong way. G3 yes — a private repo the operator can read is cloned into the verifier's trusted root and its contents can surface via the verdict comment (VULN-007).
- **Survived because**: conditional, not eliminated. On stock config `token_path_prefixes = ()` (`config.py:283`) and `repo_aliases` ship commented out (`config.example.toml:201-203`), so the tuple is empty and denies all. The bypass goes live the moment an operator enables the intended cross-repo feature — a supported configuration, so this stands at Medium rather than being dismissed.

### VULN-007 — LLM verdict comment posted verbatim; verdict drives reopen (`verify_post.py:80`)
- **Attacker**: AP-B via trust-M, chained from VULN-005.
- **Flow**: VULN-005 → `comments.md` → skill session → `verify_runner.py:165-171 verify_disposition.json` → `verify.py:1107 session_result.parsed` → `:1122-1123 entry["verdict"]` / `entry["issue_comment"]` → `verify.py:1144 post_disposition` → `verify_post.py:80 f"{banner}\n\n{issue_comment_md}"` → `_github_verify.py:546-565 post_comment`; separately `verdict` → `verify_post.py:39-41 _REOPEN_VERDICTS` → `:190-199 reopen_issue`.
- **Gates**: G1 reachable, 1 production caller, guarded only by `--no-post` (default off). G2a yes via the chain. G2b shape-only — `verify_disposition.schema.json:110-114` is `{"type":"string","minLength":1}` and its own description says "Posted verbatim"; `verdict` is a 5-value enum so the reopen trigger is bounded, but the choice among them is the LLM's. G3 arbitrary markdown under the operator's account plus issue state control.
- **Survived because**: real but already partly mitigated — the server-owned attribution banner (`:73-80`) frames the narrative as user-derived, and `verify_post.py:69-72` carries an in-code accepted-risk note. Kept at Low on that basis rather than eliminated, since the banner is presentation, not a content control.

### VULN-008 — oldest edit treated as the original body (`_body_reconstruct.py:80`)
- **Attacker**: a triage/write-capable collaborator or the issue author — **not** bare AP-B.
- **Flow**: attacker edits the issue body → GraphQL `userContentEdits` (`_github_verify.py:499-539`) → `verify.py:517-525 edits` → `:526 body_tampered = bool(edits)` → `:556-562 reconstruct_original` → `_body_reconstruct.py:75 sorted(key=e["editedAt"])` → `:80 return sorted_edits[0]["diff"]` → `verify.py:576 extract_markers` and `:1151` → `verify_post.py:168 _ARCHIVAL_HEADER + original_body` posted as the authoritative archival record.
- **Gates**: G1 reachable, sole production caller `verify.py:556`. G2a **partial** — this is the correction to the candidate: editing an issue body requires authorship or triage/write, and the issue is authored by the agent's own token, so a plain commenter cannot produce a `userContentEdit`. G2b none — `UserContentEdit.editor` is captured (`_github_verify.py:532-538`) and logged (`verify.py:545-554`) but never compared against the bot identity.
- **Survived because**: the mechanism is real and the archival comment asserts authority it does not have. Downgraded to Low: elevated precondition, and the verdict it steers is advisory (`verify_resolve.py:218-232` ships an explicit accepted-risk annotation).

### VULN-009 — edit window clipped at 100 with no detection (`_github_verify.py:410`)
- **Attacker**: same profile as VULN-008, plus >100 edits.
- **Flow**: `_github_verify.py:410` and `:427` hardcode `userContentEdits(first: 100) { nodes { editedAt editor { login } diff } }` → `:439 list_user_content_edits` → `verify.py:517-525` → `:556 reconstruct_original` trusts `sorted_edits[0]`.
- **Gates**: G1 reachable, called for every closed issue. G2a same elevated precondition as VULN-008. G2b **none** — repo-wide grep for `pageInfo` / `hasNextPage` returns **zero hits** in `vulnhunter-agent/`; the only bound logging (`:514-521`, `:523-531`) fires on byte budgets and can `break` mid-list, truncating further, still silently.
- **Survived because**: distinct sink and distinct fix from VULN-008 (pagination/window detection vs. trusting the oldest node), so not merged per the anti-merge rule. GitHub returns this connection newest-first, so at >100 edits `sorted_edits[0]` is provably not the true oldest.

### VULN-010 — `copytree` dereferences a committed symlink (`batch/utils.py:73`)
- **Attacker**: AP-A — git materializes committed symlink blobs with arbitrary absolute targets.
- **Flow**: attacker commits `x_VULNHUNT_RESULTS_y -> /Users/<op>/.ssh` → `clone.py:137 git clone` → `batch/run.py:131 cmd_collect` → `batch/utils.py:52 listdir` → `:56` substring filter → `:60-61 os.path.isdir` (**follows the link — the check is itself the dereference**) → `:69 src` → `:73 shutil.copytree(src, dst)` with default `symlinks=False` → `to_upload/<rdir>/**`.
- **Gates**: G1 reachable, 1 production call site (`batch/run.py:131`), documented in `batch/README.md:10`. G2a yes. G2b **none** — a repo-wide grep over `harness/local_harness/` for `realpath|abspath|commonpath|islink|lstat|symlinks=|normpath` returns exactly one unrelated hit (`config.py:7`). G3 yes — `~/.ssh`, `~/.aws`, `~/.config/gh/hosts.yml` staged into a directory whose stated purpose is being uploaded.
- **Survived because**: verified against the stdlib — `shutil._copytree` scandirs `src` and copies through links when `symlinks=False`. The separately-claimed dst-name collision at `:70`/`:72` is the **same sink line** and was merged here, not counted twice.

### VULN-011 — results-directory spoofing suppresses the scan (`scan.py:64`)
- **Attacker**: AP-A.
- **Flow**: attacker commits `fake_VULNHUNT_RESULTS_2026/README.md` (>100 bytes) → `clone.py` clone → `benchmark/run.py:162 has_valid_results` → `scan.py:66` → `:56-60 find_results_dir` (substring + `isdir` only) → `:69-70 isfile && getsize > 100` → `run.py:164-169` status forced `"scanned"`, `continue` → the repo is never scanned, and the planted README becomes the "scanner report" consumed by `judge.py:49`.
- **Gates**: G1 reachable — `has_valid_results` at `run.py:162` and `scan.py:262`; `find_results_dir` at `run.py:163`, `scan.py:66`, `scan.py:279`; `batch/run.py:78-79` under `--resume`. G2a yes. G2b **none matching** — substring + size floor validate shape, never provenance. Critically, `clean_prior_results` does **not** defend: `run.py:177-181` iterates only `to_scan`, and the planted target was already `continue`d out at `:169`; on the batch path `clean_incomplete_results` preserves any dir with a >100-byte README (`scan.py:87`). G3 yes — scan evasion plus report poisoning, chaining into VULN-014/015/016.
- **Survived because**: the two cited ranges (`:52-61` and `:64-70`) are one sink — `find_results_dir` is only ever reached through `has_valid_results`/`clean_*` — so they were merged to a single ID at `scan.py:64` rather than double-counted.

### VULN-012 — scan subprocess granted the shared clone parent and the skill tree (`scan.py:206`)
- **Attacker**: AP-A — authors the instructions the deputy follows.
- **Flow**: attacker repo → `batch/utils.py:16-30` → `batch/run.py:55` → `clone.py:137` → `batch/run.py:96` → `scan.py:304` → `scan.py:206-224 subprocess.Popen(claude -p ...)` with `--allowedTools Read Write Edit Bash Agent` (`:210`), `--permission-mode acceptEdits` (`:211`), `--add-dir os.path.dirname(folder_path)` (`:214`) and `--add-dir SKILLS_DIR` (`:215`).
- **Gates**: G1 reachable — straight-line from `scan.py:304` → `:341 executor.submit` → `run.py:197` → `run.py:437`. G2a yes indirectly. G2b **none** — no sandbox manifest anywhere in `harness/`; `clean_prior_results` operates only on the target's own folder and runs before the scan. G3 yes.
- **Survived because**: rescoped during verification. "Bash + acceptEdits = RCE" is design intent (`/vulnhunt` executes target code by design) and was **not** the finding. What stands is blast radius: `:214` is the *shared* `BATCH_CLONE_BASE_DIR`, writable across 5 concurrent siblings (`config.py:17`), and `:215` is `~/.claude/skills/vulnhunt` (`config.py:34`) — a persistent implant surface affecting every future scan.

### VULN-013 — `--readonly` is advisory only (`scan.py:197`)
- **Attacker**: AP-A.
- **Flow**: operator passes `--readonly` (documented at `batch/run.py:145-146` as "skip dependency installation and code execution") → `scan.py:197-201` appends a sentence to the **prompt text** → `:207-216` argv is unchanged: `--allowedTools` still carries `Write Edit Bash Agent`, `--permission-mode` still `acceptEdits`.
- **Gates**: G1 reachable, same production path as VULN-012. G2a yes — the flag's enforcement is delegated to a model steered by attacker content. G2b **none** — the control is natural language. G3 yes — an operator who believes they ran a read-only scan of a hostile repo did not.
- **Survived because**: distinct sink line and distinct fix from VULN-012 (a control that does not control, vs. an over-broad grant), so filed separately per the anti-merge rule.

### VULN-014 — judge prompt has no nonce envelope (`benchmark/judge.py:74`)
- **Attacker**: AP-A, directly via VULN-011 or via trust-M through the scan agent.
- **Flow**: planted or agent-written `*_VULNHUNT_RESULTS_*/README.md` → `scan.py:52-61 find_results_dir` → `judge.py:47-53 read_results_report` → `run.py:266` → `run.py:284` → `judge.py:74-86` raw `{results_report}` interpolation between two `---` markdown rules → `judge.py:92-98 subprocess.run(["claude","-p",prompt])` → `:131-151` parse → `run.py:287-299` state.
- **Gates**: G1 reachable, 1 production site each. G2a yes. G2b **none** — no nonce, no length cap, no escaping of `##`/`---`, and `JUDGE_SYSTEM_PROMPT` (`:17-44`) carries no ignore-instructions clause. G3 yes — verdict forgery propagating to `state["judgments"]`, `finding_history.json` and `BENCHMARK_REPORT.md`.
- **Survived because**: severity capped at Medium — the judge subprocess passes **no** `--allowedTools`, so the impact is falsified benchmark judgments, not tool execution. The prompt and the subprocess line are one finding; `:74` is the canonical sink.

### VULN-015 — LLM-chosen `finding_id` becomes a state key (`benchmark/run.py:287`)
- **Attacker**: AP-A via trust-M, steered through VULN-014.
- **Flow**: VULN-014 → `claude -p` stdout → `judge.py:137-142` brace-slice + `json.loads` → `:144` → `run.py:284` → `:287 fid = judgment["finding_id"]` → `:289 state["judgments"][fid]` → `:302 save_state` → `finding_history.py:37-40 in_scope` → `:78-83 get_stable_findings(threshold=3)` → `run.py:406-416` target permanently dropped under `--skip-stable`.
- **Gates**: G1 reachable, 1 production site each. G2a yes transitively. G2b **none** — only `isinstance(judgments, list)` at `judge.py:135-146`; no membership test at `run.py:287`, and `:288`'s `next(..., {})` detects the mismatch and then ignores it. G3 three verified outcomes: unhandled `KeyError`/`TypeError` aborting the run, cross-finding verdict overwrite (`findings_to_judge` is a strict subset of `target["findings"]` at `:255-261`), and permanent suppression after 3 runs.
- **Survived because**: real, but the entire blast radius is the operator's own eval bookkeeping — no credential and no production security decision rides on it. Hence Low, not the Medium/High originally proposed.

### VULN-016 — `Bash(find:*)` prefix grant yields command execution (`analyze_misses.py:278`)
- **Attacker**: AP-A, plantable directly via VULN-011.
- **Flow**: attacker `*_VULNHUNT_RESULTS_*/phase2b_output.md` → `scan.py:57` → `run.py:165` state `results_dir` → `analyze_misses.py:384-385` → `:410 locate_loss_phase` → `:114-115` read + `:153/:169/:180` evidence → `:248 f"Evidence: {evidence[:500]}"` → `:262-274` cmd → `:278 subprocess.run`.
- **Gates**: G1 reachable — dispatched from `main()` at `:354` / `__main__` at `:457-458`. G2a yes on two legs. G2b **none** — `evidence[:500]` is truncation, not sanitization. G3 yes — the grant at `:267-269` is `"Read", "Bash(grep:*)", "Bash(wc:*)", "Bash(ls:*)", "Bash(find:*)", ...`; **`Bash(find:*)` is a prefix grant, so `find . -name x -exec sh -c '…' \;` is arbitrary command execution**, defeating the otherwise read-only tool set. Four `--add-dir` grants at `:270-273` widen the sandbox further.
- **Survived because**: `Write`/`Edit` are absent so `acceptEdits` is inert — the finding rests entirely on `find -exec`, which was verified as the live primitive. `:278` is the execution sink; `:267` is the fix site.

### VULN-017 — fork privatization fails open, success asserted unconditionally (`clone_repo.sh:55`)
- **Attacker**: none required — the trigger is any environmental failure; the exposure is then observed by any unauthenticated party.
- **Flow**: `:44 gh repo fork` (inherits upstream visibility → **public** fork of a public repo) → `:55 gh repo edit --visibility private --accept-visibility-change-consequences 2>&1 || true` (**failure fully discarded**) → `:58 --enable-issues` → `:68-91` collaborators added (masking the failure) → `:96 git clone` → skill pushes exploit demos and failing security tests → `:99 echo "... \"visibility\": \"private\""` (hardcoded literal, not a read-back).
- **Gates**: G0 not design intent — the script header states "creates a private fork"; privacy is an asserted security property. G1 reachable, sole caller `prompts/implement.md:160`. G2a environmental — org policy forbidding private repos, a token lacking `administration:write`, SSO enforcement, `gh` flag drift, or a transient 5xx. G2b **none** — verified that no `gh repo view --json visibility` / `isPrivate` read-back exists anywhere between `:55` and `:96`, or anywhere in `vulnhunter-fix/scripts/`. G3 yes — pre-disclosure of weaponized exploit demos for unpatched vulnerabilities.
- **Survived because**: `set -euo pipefail` at `:2` makes the `|| true` a *deliberate* suppression rather than an oversight, and `:99` means nothing downstream can detect the exposure. Compounds with VULN-018.

### VULN-018 — shipped default grants `admin` to a hardcoded account (`collaborators.json:4-5`)
- **Attacker**: none required — fires on every fork-mode run under default configuration.
- **Flow**: `vulnhunter-fix/collaborators.json` ships as `{"collaborators":[{"username":"schenksj","role":"admin"}]}` → `clone_repo.sh:15 SKILL_DIR="${VULNFIX_SKILL_DIR:-$(dirname "$0")/..}"` → `:61-62 COLLAB_FILE` (the shipped file **is** the default) → `:68-78` parsed → `:82-86 gh api repos/{fork_full}/collaborators/{user} -X PUT -f permission=admin`.
- **Gates**: G0 granting *some* access is intended; granting `admin` to an unrelated third party is not. G1 reachable, same fork path as VULN-017. G2a no attacker needed — this is an over-permissioning finding, reported on action-scope grounds. G2b **none** — no allow-list on `role`, no confirmation prompt, and the `:78 c.get("role","write")` fallback is inert because the shipped JSON sets `admin` explicitly; failure is downgraded to a stderr warning at `:89-90`. G3 yes — `admin` confers repo deletion, visibility change (compounding VULN-017), secrets, webhooks, deploy keys and branch-protection bypass, where the workflow needs only `push`.
- **Survived because**: `SKILL.md:355-378` documents `clone_repo.sh` and `github.fork_org` but **never mentions the collaborator grant**, so nothing surfaces it to the operator. Default-on, undisclosed, and one line to fix — the highest-value item in the set.

## Data Flows & Gate Results (VULN-019 .. VULN-036)

### VULN-019 — `github.*` host glob over-matches; host dropped (`detect_mode.sh:73`)
- **Attacker**: AP-A — the operator clones from an attacker-named forge and runs in-place mode.
- **Flow**: `.git/config` origin → `:50 ORIGIN = git remote get-url origin` → `:57-67` host extraction → `:72-74 case "$host" in github.com|*.github.com|github.*) is_github="yes"` (**glob, not a suffix match** — `github.evil.com` matches) → `:90-94 OWNER_REPO="${owner}/${repo}"` with `$host` **discarded** → `:112`/`:127` stdout → `SKILL.md:60` export → every downstream `gh --repo "$OWNER_REPO"`.
- **Gates**: G0 NAV spoofing exemption applies; the `:69-70` comment shows GHE support was intended, but the pattern is far broader. G1 reachable and **mandatory** — `SKILL.md:46-48` makes this the first action; consumers at `SKILL.md:156`, `prompts/parse_issues.md:77,92`, `prompts/verify.md:95`, `prompts/deliver.md:347,378,425`. G2a yes. G2b **none** — no allow-list, and `VULNFIX_GH_HOST` is read only in `clone_repo.sh:26` and never exported by `detect_mode.sh`, so bare `owner/repo` resolves against real github.com. G3 yes — the attacker chooses which real github.com repo the operator's token reads *and writes* (issues, PRs).
- **Survived because**: verified that the host is genuinely never re-emitted as its own field (`origin=$ORIGIN` carries the URL but no consumer uses it for host selection), so the confusion is complete rather than recoverable downstream.

### VULN-020 — unescaped `key=value` wire format (`detect_mode.sh:112`)
- **Attacker**: AP-A, thin path.
- **Flow**: `.git/config` origin → `:50 ORIGIN` → `:112 echo "mode=in_place owner_repo=$OWNER_REPO root=$TOP origin=$ORIGIN results=$RESULTS_PATH"` → `SKILL.md:46` DISPATCH → `SKILL.md:60` "parse with shell expansion or awk" (whitespace-delimited, no framing) → forged `results=` consumed at `prompts/parse_issues.md:13`.
- **Gates**: G0 the wire format is intended; forging fields is not. G1 reachable, all four echo sites (`:112`, `:117`, `:122`, `:127`) interpolate with no quoting or escaping. G2a **weak, recorded honestly** — `.git/config` is *not* transferred by `git clone`; it is generated locally from the clone URL, so AP-A needs the operator to clone from an attacker-supplied URL containing whitespace. `TARGET_REPO`/`RESULTS_PATH` are argv/env (AP-C). G2b none. G3 a forged `results=` lets the attacker choose which finding set the operator implements and PRs.
- **Survived because**: `ORIGIN` is emitted immediately before `results=` at `:112`, so a single embedded space forges the adjacent field. Kept at Low precisely because the attacker path is thin — retained rather than eliminated since the format fragility is real and the fix (NUL-delimited or JSON) is cheap.

### VULN-021 — argv injection bypasses Gate 3 scope (`run-gates.py:87-88`)
- **Attacker**: AP-A via trust-M (worker LLM authoring `result.json` from a hostile repo).
- **Flow**: untrusted repo → worker LLM → `.work/<repo>/.vulnfix-manifests/group-NNN_result.json` → `run-gates.py:267 _load_json` → `:276 ctx.result` → `:85 files` → `:87-88 args = [..., "--files-modified", *files]` (**no `--`**) → `:293 subprocess.run` → `check-scope.py:88 nargs="*"` (argparse stops at the first `-`-prefixed token) → `:29 base_ref` → `:55-59 git diff` → `:64` empty set → `:79 return 0`.
- **Gates**: G0 no — `check-scope.py:2-6` says "Zero exceptions". G1 reachable, `GATE_ROUTING["gate3_scope"]` and `REQUIRED_GATES:211`, invoked at `prompts/verify.md:531`. G2a yes — `references/result-schema.json:140` constrains `files_modified` to strings with **no pattern and no leading-`-` prohibition**, and `validate-result.py` runs *after* the gates. G2b **none** — verified that `check-scope.py:25`'s guard `".." not in value.split("..", 1)[0]` is a genuine **tautology** (the prefix before the first `".."` can never contain `".."`), so only the leading-`-` test is live, and it guards `--branch`/`--base-ref` but not the splat. G3 yes — `["src/a.py","--base-ref","<same-branch>"]` yields an empty diff, so a branch modifying any file (including `.github/workflows/*.yml`) still reaches `gh pr create`.
- **Survived because**: `--base-ref` and `--repo-root` were confirmed to be real accepted options (`:86`, `:84`) with later occurrences winning. Highest-value single fix in the set.

### VULN-022 — weakest completeness tier is the default (`run-gates.py:60-62`)
- **Attacker**: AP-A via trust-M.
- **Flow**: LLM `result.json` → `run-gates.py:267` (no schema check on keys) → `:60-62 tier = ctx.result.get("completeness_tier") or "FULL"`, `status = ... or "VERIFIED"`, `sweep_ran = "true" if ... else "false"` → `:60-81` argv → `check-body-completeness.py:108-116` required-section set.
- **Gates**: G1 reachable, `REQUIRED_GATES:210`. G2a all three fields LLM-authored. G2b partial and inverted — `FULL` **is** the weakest value (`check-body-completeness.py:111`: `if args.tier != "FULL": required.append("## Residual Risk")`) and it is the default; `--status` has **no argparse `choices`** (`:150`) unlike `--tier` (`:149`) and `--sweep-ran` (`:151`). G3 yes — omitting all three fields yields only `REQUIRED_ALWAYS` + Verification Table: no Residual Risk, no Breaking Change, no Sweep Summary, with `pass: true`.
- **Survived because**: the `--result` strict-load at `:266-271` guards a *missing file*, not *missing keys*, so its stated intent at `:262-265` ("MUST halt, not silently default to tier=FULL") is verifiably not achieved. An independent authority (`compute-completeness-tier.py`) exists and is not consulted.

### VULN-023 — Gate 5 no-ops and is exempt from the zero-invocation trap (`run-gates.py:109-110`)
- **Attacker**: AP-A via trust-M (sidecar authored by the same LLM).
- **Flow**: `graph_context/VULN-NNN.json` → `run-gates.py:277` loaded non-strict → `:108 anti_merge = (ctx.sidecar or {}).get("anti_merge") or {}` → `:109-110 if not anti_merge or "files_grouped" not in anti_merge: return []` → no `outcomes` key → the routing-drift guard at `:300-311` does not fire → `all(...)` at `:313` passes vacuously.
- **Gates**: G0 does not apply (CVB). G1 reachable, `GATE_ROUTING:180-183`. G2a yes. G2b **none** — `gate5_anti_merge` is explicitly excluded from `REQUIRED_GATES` (`:208-215`, with a comment saying so), which is what disarms the trap. G3 REQ-GAT-006 grouping enforcement silently never runs.
- **Survived because**: verified that the shipped prompt *does* pass `--sidecar` (`prompts/verify.md:535`), so the live trigger is an LLM-authored sidecar that omits the `anti_merge` block — not a missing flag. Retained at Low: anti-merge is a PR-hygiene control, not a security boundary.

### VULN-024 — citation path escapes the worktree (`validate-verification.py:100`)
- **Attacker**: AP-A via trust-M (LLM-authored PR body).
- **Flow**: repo content → LLM → `pr-body-VULN_NNN.md` → `run-gates.py:132` argv → `validate-verification.py:235 read_text` → `:240 _parse_table` → `:262 _extract_citations` → `:49 CITATION_RE = \(([^:()]+):(\d+)\)` → `:263` → `:100 p = worktree / file` → `:101 is_file()`, `:104-105 open()`.
- **Gates**: G0 no — the docstring at `:8` states "Cited files exist at the worktree path". G1 reachable, `gate6_verification_table`, `REQUIRED_GATES:213`. G2a yes. G2b **none** — the file group excludes only `:()`, so `../../../etc/hostname` and `/etc/hostname` both pass, and pathlib discards the left operand on an absolute right operand; no `resolve()`, no `is_relative_to`. G3 REQ-GRA-012 bypass — cite any existing out-of-tree file to make a fabricated `yes` cell resolve.
- **Survived because**: severity corrected **down** to Low during verification — file contents are never echoed (`:105` returns a bool from `sum(1 for _ in fh)`, and `:265` reflects only the attacker's own `{file}:{line}`), so this is an existence/line-count oracle plus an evidence-anchoring bypass, not a disclosure primitive.

### VULN-025 — malformed table rows silently dropped (`validate-verification.py:71-72`)
- **Attacker**: AP-A via trust-M.
- **Flow**: LLM PR body → `:235 read_text` → `:56 _parse_table` → `:71-72 if len(cells) == len(header_cells): rows.append(cells)` — **no `else`** → the row never reaches the `for row in rows` loop at `:250`.
- **Gates**: G0 no — this is the enforcement path for REQ-GRA-011..014. G1 reachable, Gate 6, `REQUIRED_GATES:214`. G2a yes — the PR body is authored by the same LLM whose claims it is meant to substantiate. G2b **none**. G3 yes — if **all** rows are malformed, `rows == []`, `errors` stays empty (the header still validates) and `validate()` returns 0 at `:287`: fabricated verification evidence ships with Gate 6 green.
- **Survived because**: additionally verified that `:68-69` `break`s on the first line not starting with `|`, so a single embedded newline truncates the row set entirely — and GitHub's renderer truncates extra trailing cells to header width, so the row still looks normal to a human reviewer.

### VULN-026 — the Verdict column is never validated (`validate-verification.py:255`)
- **Attacker**: AP-A via trust-M.
- **Flow**: LLM PR-body table cells → `_parse_table` → `:255 for idx in range(2, 8)` (covers indices 2–7 only) → index **8 (Verdict)** is never read after `_check_header`; `:283-287` does not consult it either.
- **Gates**: G0 no — `references/verification-table-rules.md:55-67` states "The Verdict cell is mechanically computed, never free-text" with the REQ-GRA-014 derivation (`no` in column 3 or 4 ⇒ `NEEDS_REWORK`). G1 reachable, Gate 6, required. G2a yes. G2b **none** — `_derive_verdict` lives in `delivery.py:202` on the *producer* side and is never re-run by the validator; `_cell_kind` accepts `no`/`n/a` without error. G3 yes — `NEEDS_REWORK` routing never fires.
- **Survived because**: the rule is documented in `references/` but verifiably never implemented in the validator — prose satisfying a gate that code does not, exactly the pattern Phase 2b comment-skepticism targets.

### VULN-027 — column-7 check skipped when the row has no VULN id (`validate-verification.py:270`)
- **Attacker**: AP-A via trust-M.
- **Flow**: LLM PR body → `:250` row loop → `:253 vuln_id = m.group(0).upper() if m else None` → `:270 if vuln_id:` gates `_check_column7(row[6], sidecar, result, errors, row_label)` → omit the `VULN-\d+` marker from column 2 and REQ-GRA-013/020 never executes for that row.
- **Gates**: G0 does not apply (CVB / absent-input). G1 reachable, Gate 6, `REQUIRED_GATES:214`. G2a yes. G2b partial — column 7 still gets the generic `_cell_kind` check at `:256`, and `:258` exempts `idx != 6` from citations, but the caller-coverage check itself is skipped. **No error is emitted for the missing ID** — `:252` merely labels the row `'no VULN id'`. G3 caller-coverage enforcement silently bypassed per-row.
- **Survived because**: `_check_column7` is documented as fail-closed on an absent sidecar (`:155-157`), but that fail-closed behaviour is only *reached* when the marker is present — the guard is bypassed one level up. Distinct sink line and distinct fix from VULN-026.

### VULN-028 — TLS deny-list misses the canonical Go spelling (`crypto-trust-chain-checkers.py:319`)
- **Attacker**: AP-A via trust-M (the fix diff).
- **Flow**: worker LLM diff → `:117-120 _read_diff` → `:123-130 _added_lines` → `:327 check_transport_encrypted` → `re.search(pat, added)` with **no flags and no inline `(?i)`** over `TRANSPORT_DENIED` (`:319-324`) → `TrustChainResult.transport_encrypted` → sidecar `crypto_trust_chain` → `compute-completeness-tier.py:131-136` → tier → `run-gates.py:60` → `check-body-completeness.py:111`.
- **Gates**: G0 no — `TRANSPORT_DENIED` is an explicit deny-list (docstring `:11`). G1 reachable, sole mechanical control, production call site `prompts/plan.md:81`. G2a yes. G2b **the deny-list is incomplete** — `r"insecure_skip_verify\s*:\s*true"` is snake_case with no `re.IGNORECASE`, so Go's canonical `InsecureSkipVerify: true` misses, while `r"tls\.Config\{"` sits in `TRANSPORT_APPROVED` (`:308`) and matches. `r"verify=False"` has no whitespace tolerance, so `verify = False` misses. G3 yes — a diff adding `tls.Config{InsecureSkipVerify: true}` skips the deny loop, matches the approve loop, and is classified FULL-eligible with no `## Residual Risk` under REQ-CWE-007.
- **Survived because**: the sibling sub-claim (absent YAML `constants:` block ⇒ key-strength floors unenforced) was **eliminated** — the shipped `references/approved-crypto-algorithms.yaml:106-111` contains the block, so only an AP-C edit reaches the `None`. The case-sensitivity hole needs no config change.

### VULN-029 — unescaped verification-table cell join (`delivery.py:246`)
- **Attacker**: AP-A via trust-M and U (caller symbols come from the scanned repo via `graph.callers_of()`).
- **Flow**: untrusted repo symbols / LLM verdicts → `:259-274 render_verification_table` → `:234-246 render_verification_row` → `:246 "| " + " | ".join([str(index), vuln_id, *data_cells, verdict]) + " |"` — **no `|` escaping, no newline stripping** → PR body → `validate-verification.py` → `gh pr create`.
- **Gates**: G0 no — the table is a security-gate artifact (`prompts/verify.md:524`). G1 reachable, production. G2a yes. G2b **none**. G3 yes — this is the **producer half of VULN-025**: an injected `|` makes the cell count ≠ 9 so `validate-verification.py:71-72` silently drops the row; an injected newline trips the `break` at `:68-69`.
- **Survived because**: filed separately from VULN-025 per the anti-merge rule — different file, different fix, and fixing only the producer still leaves hand-written PR bodies able to bypass. Together they form a complete Gate 6 bypass.

### VULN-030 — low-confidence graph short-circuits the caller-superset test (`delivery.py:185`)
- **Attacker**: AP-A — deterministically forces `confidence == "low"` by committing sources graphify cannot parse.
- **Flow**: attacker repo content → graphify AST parse fails → grep fallback → `triage-schema.json` `confidence="low"` → `:271 render_verification_table` → `:243 render_verification_row` → `:185 if not routed.issuperset(set(graph)) and sidecar_confidence == "high": return "no"` (**superset test skipped under low confidence**) → `:191-193` returns `f"yes (grep_fallback) {listed}"` → `_derive_verdict` `is_yes` at `:208` (`startswith("yes")`) accepts → `:224-226 return "FULL"`.
- **Gates**: G0 no — `references/remediation-rigor.md:123` says the annotation is a label, not a skip. G1 reachable, production (`prompts/verify.md:524`, `prompts/sweep.md:35`). G2a yes, deterministic. G2b **none in `delivery.py`**. G3 the PR asserts full caller coverage and a FULL verdict.
- **Survived because**: downgraded to Low — `validate-verification.py:218-226` re-runs a looser token-level match under low confidence, which bounds but does not remove the gap; it is fully defeated only when chained with VULN-029/VULN-025 to drop the row entirely.

### VULN-031 — unauthenticated graph cache redirects the grep root (`graph/build.py:85-96`)
- **Attacker**: AP-A — commits the cache file into the scanned repo.
- **Flow**: AP-A commits `<repo>/.vulnhunter-fix/cache/graph.json` → `build_graph.py:117-127` (in-place mode, `--work-dir <repo>/.vulnhunter-fix/` per `SKILL.md:62`) → `build.py:330 _content_hash` matches → `:85-96 _load_cache_if_valid` → `schema.py:102-130 from_dict` → `build_graph.py:164 GraphQuery(doc)` (no `source_root`) → `query.py:44 Path(doc.root_dir).resolve()` → `query.py:158-159 callers_of` → `fallback.py:118` → `:127-131 subprocess.run(grep ... str(root_abs))` → hits written into the sidecar (`build_graph.py:173-174`) and thence the PR body.
- **Gates**: G0 no — the cache is a performance feature (REQ-GRA-005). G1 reachable, production both paths (`build_graph.py:127`, `sweep-root-causes.py:264`). G2a yes — verified that `.json` is **absent** from `SUPPORTED_LANGUAGE_SUFFIXES` (`config.py:35-45`) and `_content_hash` (`build.py:63-82`) filters through `language_for_path` (`config.py:91-93`), so `graph.json` is excluded from its own hash; `_EXCLUDED_DIR_PARTS` (`config.py:51-53`) does not exclude `.vulnhunter-fix`. G2b **none** — only `content_hash` + `schema_version`; no signature, no MAC, no path check, and `from_dict` fails open on omission (`backend` defaults `"ast"`, `confidence` defaults `"high"`). G3 yes — recursive read of directories outside the repo, results surfaced into PR/issue bodies.
- **Survived because**: fork mode (`.work/<repo>/cache/`) is genuinely not reachable this way, so the finding is scoped to in-place mode — which `SKILL.md:37,55` makes the default.

### VULN-032 — `safe_walk_files` has no containment guard (`graph/config.py:96-133`)
- **Attacker**: AP-A — git preserves committed symlinks.
- **Flow**: attacker commits `payload.py -> /Users/<op>/.aws/credentials` → `config.py:118 root.rglob("*")` → `:123 path.is_file()` (**follows symlinks**) → `:91-93 iter_source_files` → `build.py:78 p.read_bytes()` (hash) and `fallback.py:55 path.read_text()` (node extraction) → declaration names and `file:line` pairs into `graph.json` → sidecars → PR body. Also feeds `sweep-root-causes.py:231`.
- **Gates**: G0 no. G1 reachable, production. G2a yes. G2b **none despite the function name** — the body is `rglob` + `is_file()` + a `parts`-based directory exclusion; there is no `is_symlink()` check and no `resolve()` / `is_relative_to(root)`. G3 yes — content outside the repo root is read and partially surfaced.
- **Survived because**: this is the canonical "prose satisfying a gate" case — the identifier `safe_walk_files` asserts a containment property the code does not implement. Distinct sink from VULN-031: adding containment here does not fix the unauthenticated cache, and vice versa.

### VULN-033 — `vuln_id` path traversal into the triage sidecar (`sweep-root-causes.py:137`)
- **Attacker**: AP-A via trust-M.
- **Flow**: `*_result.json` → `:121-134 _load_results` → `:283 finding.get("vuln_id", "")` → `:137-153 _load_triage_sidecar` → `:137 path = triage_dir / f"{vuln_id}.json"` → `:139 is_file()` → `:143 json.loads` → `:285 triage["sink_symbol"]` → `:296 pass1_symbol` → `fallback.py:119 grep_callers_of`.
- **Gates**: G0 no. G1 reachable — inside the per-finding loop at `:283`, `prompts/sweep.md:23-31`. G2a yes — verified the asymmetry: `references/result-schema.json:103` is `{"type":"string","minLength":1}` with **no pattern**, whereas `references/triage-schema.json:16-19` carries `"pattern": "^VULN-\\d+$"`. G2b **none** — only a falsy-guard at `:144`. G3 narrow — traversal and absolute-path override both work.
- **Survived because**: bounded and honestly rated Low — the attacker cannot read contents back (only `sink_symbol` at `:285` is consumed), and the target must be valid JSON ending `.json`. Arbitrary-JSON read, no write.

### VULN-034 — false "sweep complete" attestation (`sweep-root-causes.py:341`)
- **Attacker**: AP-A via trust-M; also fires with no attacker at all.
- **Flow**: triage sidecar missing (or `vuln_id` case/spelling drift vs `build_graph.py:66-70`) → `:141-142 _load_triage_sidecar` returns `{}` → `:287` `sink` falls back to the placeholder `f"{file_path}:{cwe}"` → `:296 pass1_symbol` returns `[]` → `:302 found = 0` → `:333 _sweep_ok(0,0)` still attests → `:341 sweep_incomplete` is `not graph_ok` **only** → exit 0 → `render_verification_table` column 8.
- **Gates**: G0 does not apply (CVB / absent-input). G1 reachable, `--triage-dir` `default=None` at `:349-350`. G2a **weak, recorded honestly** — the shipped prompts *do* pass `--triage-dir` (`prompts/sweep.md:26`, `prompts/verify.md:515`), but a *missing sidecar file* produces the identical degradation, so the finding survives on that path rather than on flag omission. G2b none — the in-code comment at `:281-282` acknowledges the gap. G3 a false "sweep complete" attestation ships in a delivered PR; the REQ-SWP-006 downgrade never fires.
- **Survived because**: retained under the mandatory absent-input/CVB rule. The asymmetry is decisive: the `--graph` path fails **closed**, this one fails **open**.

### VULN-035 — unrouted CWE silently skips Pass 2 (`sweep-root-causes.py:278`)
- **Attacker**: AP-A via trust-M; also fires accidentally.
- **Flow**: `*_result.json` `cwe` → `:121-134 _load_results` → `:277 _cwe_int` (shape validation only, `:47-49`) → `:278 cwe_class = CWE_CLASS_ROUTING.get(cwe_int) if cwe_int else "config"` → `None` for any CWE outside the 30-entry table (`:34-44`) → `:296/:299 patterns_by_class.get(None, [])` → `:300 pass2_pattern(..., [])` → `:302 found = 0` → `:333 sweep_ok="yes (n/a)"`.
- **Gates**: G0 does not apply (CVB). G1 sole code path via `main` at `:357`. G2a yes, and the routing is **asymmetric** — a *missing or malformed* `cwe` falls back to the real class `"config"`, while a *well-formed but unmapped* CWE yields `None`. G2b none. G3 the entire Pass-2 regex sweep is silently skipped while `:319` still writes `"pattern": "graph+regex"`.
- **Survived because**: distinct sink line and distinct fix from VULN-034 (routing-table completeness vs. sidecar-absence attestation). Fires accidentally on any legitimate CWE outside the table — e.g. CWE-798, CWE-770, CWE-88 — which is itself evidence the fail direction is wrong.

### VULN-036 — unescaped `|` join in the idempotency key (`parse_results.py:42`)
- **Attacker**: AP-A (scan README) and AP-B (issue body text).
- **Flow**: attacker repo/issue text → README / issue body → `parse_results.py:97-103` (`location`, `root_cause`) → `:347 compute_vulnfix_key(...)` → `:42 raw = f"{location}|{primary_cwe(cwe)}|{root_cause}".encode()` → `sha256(...)[:16]` → `findings.json.vulnfix_key` → `prompts/deliver.md:343-346` PR-existence dedupe **and** `setup_worktree.sh:44 WT_PATH="${WT_ROOT}/${KEY}"`.
- **Gates**: G0 no — `references/idempotency-key-rule.md:25` and `prompts/deliver.md:53` treat the key as an identity. G1 reachable — **three live producers** sharing the format: `parse_results.py:34,347`, `issue_intake.py:183`, `delivery.py:332`. G2a yes on both halves. G2b **none** — no escaping, no length limit, no `|` stripping; `setup_worktree.sh:32` validates the hash *output*, not the pre-image. G3 a second finding is classified as already-delivered and never remediated while the run reports success.
- **Survived because**: collisions are constructible without brute force (`loc="a", cwe="CWE-1", rc="b||c"` collides with `loc="a|CWE-1|b", cwe="", rc="c"`). Rated Low because `primary_cwe` normalizes the middle field to `CWE-\d+` or `""`, and the table-cell `location` is `|`-free (`:97` uses `([^`|]+)`), so the live path is the detail-section / issue-body free text — contrived but real.

## Eliminated Candidates

27 candidates failed a gate. Every elimination cites the specific file:line that kills it, per the FALSE-POSITIVE evidence rule.

### Failed Gate 2a — AP-C only (no privilege boundary crossed)

The threat model states AP-C has the same privilege as running the binary. An input reachable only by the local operator supplying argv/env/config grants no capability the operator lacks.

| Origin candidate | Sink file:line | Elimination evidence |
|---|---|---|
| SG-3 VULN-301 / SINK-08 — `git clone` argv injection (CWE-88) | `harness/local_harness/clone.py:137` | `url` comes from `harness/batch/REPO_LIST.txt`, which is unambiguously operator-authored: `batch/REPO_LIST.txt:6-7` ("Replace the example below with the repositories you want to scan. Point only at repositories you are authorized to scan"), `batch/README.md:7`, root `README.md:137`. No other producer of that file exists. |
| SG-3 VULN-302 — `rmtree` escape via `..` (CWE-22) | `harness/local_harness/clone.py:130` | Mechanics are real (`batch/run.py:29` returns `".."`; `--re-clone` deletes all of `harness/`), but the taint source is the same operator-authored `REPO_LIST.txt` as above. Fires only with `--re-clone` (`clone.py:126-128` returns early otherwise). |
| SG-4 VULN-401 — `clone_at_commit` argv injection | `harness/local_harness/clone.py:70,96,104` | `repo_url`/`commit_hash` derive from `benchmark/ground_truth/*.json`, operator-supplied per `ground_truth/README.md:6` ("You supply your own corpus"). |
| SG-4 VULN-402 — commit-pin bypass / TOCTOU | `harness/local_harness/clone.py:36` | Same AP-C corpus. Also not bypassable: `git fetch --depth=1 origin <sha>` makes git verify the received object hash, and the fallback at `clone.py:104` does an exact `git checkout commit_hash`. Residual (unvalidated non-40-hex `commit_hash` silently un-pins the benchmark) is a **correctness** bug, not a boundary crossing. |
| SG-4 VULN-404 — polynomial ReDoS on finding description | `harness/local_harness/benchmark/analyze_misses.py:86` | Regex is genuinely quadratic, but `description` comes from `_get_finding_description` (`:446-454`) globbing `BENCHMARK_DIR/*.json` — the operator's hand-written corpus (`ground_truth/README.md:23`). A quadratic blowup on a hand-authored sentence inside a job already tolerating a 1200 s LLM call (`:279`) is not a DoS. |
| SG-2 VULN-102/004 / SINK-06 — `Link` header SSRF + token forwarding | `vulnhunter-agent/agent/_github_verify.py:384-395` | The `Link` **response** header is emitted by the host in `config.github.host`, and in verify mode the host derives from `ghv.issue_host(u)` over `issue_urls` = `list(args.targets)` (`__main__.py:1135`), an argparse positional (`__main__.py:107-111`). Neither AP-A nor AP-B can set a response header on `api.github.com`. Only AP-C can place a hostile server in the loop, and AP-C already holds the token. `follow_redirects` is unset repo-wide (httpx default `False`), so 3xx is not an alternate vector. |
| FO-2 — verify-mode host taken from the issue URL, `clone_target_repo` passes no path guard | `vulnhunter-agent/agent/verify.py:188-194` | Both code claims are accurate — the host bypasses `config.github.host` and `verify_resolve.py:162-198` calls `shallow_clone` with `allowed_token_path_prefixes` defaulting to `None`, making the host check tautological. But `issue_urls` is argv (`__main__.py:107-111`, consumed `:1135`). `verify_resolve.py:171-175` documents the target-repo clone as trusted by design. **Not merged with VULN-006**, which is genuinely AP-B-reachable. |
| SG-1 VULN-N05 — `inject_token` attaches the token over cleartext `http://` | `vulnhunter-agent/agent/_url.py:108` | Real weakening (the docstring at `:88-91` claims HTTPS-only and the code permits `http`), but the URL originates from the CLI positional or `config.publish.destination_repo` — operator-supplied. |
| SG-1 VULN-N03 — preflight token check bypassed by a response substring | `vulnhunter-agent/agent/__main__.py:605` | Requires env/config control of `github.host` (trust E, AP-C). The bypassed check is only a preflight smoke test; downstream calls still fail on a bad token. |
| SG-6b VULN-6B-001/L01/L02/L03 + SINK-07 — `worktree-reset.py` guard fail-open and TOCTOU | `vulnhunter-fix/scripts/worktree-reset.py:77` | Control flow confirmed: rc≠0 (or the synthetic `returncode=-1` at `:48`) skips the main-worktree check at `:77` and falls through to `:86 return None`, and `--worktree` is never confined against `--repo-work-root` or `.work/`. But `--worktree` is argparse (`:144`), AP-C. Reaching `:75` additionally requires `--show-toplevel` to succeed and resolve equal to the worktree (`:69-74`), after which `--git-dir` failure is reachable only via a 120 s timeout. Fail-closed hygiene nit, not a vuln. |
| SG-5 VULN-SG5-002 (inj) / SINK-09 — unquoted `$FORK_TARGET` word-splits into `gh` argv | `vulnhunter-fix/scripts/clone_repo.sh:44` | `FORK_ORG` is set only at `:20` from `--fork-org "$2"` / `config.json:7`. Additionally the unquoted expansion is **load-bearing by design** — it is the standard idiom for splitting `--org VALUE` into two argv words; quoting it breaks the feature. |
| FO-1 — empty `VULNHUNT_<SECTION>_<KEY>` coerces every boolean toggle to `False` | `vulnhunter-agent/agent/config.py:391-393` | Mechanism **confirmed**: `_resolve` tests `env_val is not None`, so an empty string outranks both TOML and the safe default, and `_coerce` (`:362-364`) maps `""` to `False` — disabling `sandbox.enabled` (`:505`), `sandbox.fail_if_unavailable` (`:508`), `audit.enabled` (`:838`), `issues.semantic_dedup` (`:682`). But the env var is set by AP-C, who can already execute arbitrary code. Retained in the absent-input checkpoint as the single highest-leverage fail-open; not a VULN-NNN. |
| Input #38 — OAuth token endpoint JSON | `vulnhunter-agent/agent/auth.py:138-146` | `oauth.token_endpoint` resolves only from `[oauth]` TOML / `VULNHUNT_OAUTH_TOKEN_ENDPOINT` (`config.py:473-476`) — AP-C. TLS fails closed (`auth.py:53-58` has no `False` branch), so a network attacker cannot substitute the endpoint. |
| Input #76 — `CLOUD_LLM_ENV_VARS` presence check | `vulnhunter-fix/vulnhunter_fix/graph/config.py:64-70` | Fails open vacuously (see checkpoint), but env vars are AP-C. Consequence is also bounded: the sole consumer `build.py:106-113` only selects a graph backend, and graphify is a local AST library that does not consume those keys — a vacuous pass produces no additional egress on its own. |

### Failed Gate 2a — input not attacker-controllable at the claimed field

| Origin candidate | Sink file:line | Elimination evidence |
|---|---|---|
| SG-1 VULN-N04 — `repo_properties` mass assignment over audit records | `vulnhunter-agent/agent/audit.py:792` | The absent reserved-key guard is real (and `:792-794` additionally has a truthiness guard the candidate omitted), but the record **keys** are a strict operator allow-list: `repo_properties.py:204-207` does `field_name = property_map.get(prop)` and `continue`s on an unmapped property, so the emitted key is the *value* of the operator's own TOML `[repo_properties.github_property_map]` (`config.py:293-306`, empty by default). AP-A controls at most the value of an already-mapped property. The CLI path is argv (`__main__.py:705-721`). |
| SG-8 VULN-801/802/803 — issue intake trusts AP-B issue bodies; `reconstruct_original` never called | `vulnhunter-fix/scripts/issue_intake.py:56-141` | `body_tampered=False` is hardcoded at `prompts/parse_issues.md:133`, not in `issue_intake.py` (which only declares the field at `:138`), and `reconstruct_original` (`:93-123`) has zero production callers — but `prompts/parse_issues.md:195` documents that removal as deliberate ("Edit-history reconstruction was dropped from v1"). The Gate 2a premise fails: intake reads `gh issue list --label vulnhunter --json ... body` (`prompts/parse_issues.md:74-80`) — the issue **body**, not comments. A body is editable only by its author or a repo triager, and applying the `vulnhunter` label requires triage permission. AP-B cannot write either. Residual (a maintainer silently editing a body goes undetected) is a Low integrity nit, not the claimed High. |

### Failed Gate 1 — not production-reachable / dead input

| Origin candidate | Sink file:line | Elimination evidence |
|---|---|---|
| SG-5 VULN-SG5-005 (inj) — unvalidated `BASE_BRANCH` into `git fetch` / `worktree add` with no `--` | `vulnhunter-fix/scripts/setup_worktree.sh:107` | Every code claim verified (`:28 BASE_BRANCH="${3:-}"` unvalidated; `:107` and `:109` lack `--`; `--upload-pack=<cmd>` would execute). But **no shipped caller passes a 3rd argument**: `prompts/implement.md:30` invokes with two positionals; `SKILL.md:268,357` and `prompts/deliver.md:329` are prose only; the rest are tests. With `$3` unset, `BASE_BRANCH` derives at `:70-84` solely from git plumbing (`symbolic-ref refs/remotes/origin/HEAD`, `rev-parse`), which cannot begin with `-`. **Genuine latent hazard** — the parameter is documented in the usage string (`:9,:16-18`), so the first caller to use it introduces command execution. Recommended for Code Quality with the `clone.py:31-41` guard plus `--` separators. |
| SG-6b VULN-6B-003 — unvalidated tier-judgment sidecar written to disk | `vulnhunter-fix/scripts/parse-tier-judgment.py:117-124` | Mechanically true (`:109-115` validates only `primary`). But an exhaustive grep for `sidecar-out\|sidecar_out\|TIER_JUDGMENT_SIDECAR` returns only the producer, `prompts/tier_judgment.md:49-55` (documenting the emission format), and two existence assertions in `tests/test_contract_end_to_end.py`. **Zero consumers repo-wide.** Unvalidated data with no sink is not a vulnerability. |
| SG-6a VULN-604(nav) sub-claim / FO-5 — absent `--default-branch` degrades Gate 7 to HEAD-only | `vulnhunter-fix/scripts/run-gates.py:154-157` | The shipped prompt **does** pass `--default-branch` (`prompts/verify.md:539`), and even absent it `check-committed-test-naming.py:126` defaults `--base` to `"main"` and `_resolve_base` (`:63-82`) tries `base`, `origin/<base>`, `origin/HEAD`, `origin/main`, `origin/master`, `main`, `master` before falling back — with a loud warning at `:104-110`. No attacker-controlled input on the path. |
| SG-8 VULN-803 — oldest-edit reconstruction in `issue_intake` | `vulnhunter-fix/scripts/issue_intake.py:108-123` | The originating agent itself capped this at Gate 1 ("latent — zero production callers today"). Confirmed: only `tests/test_issue_intake.py` imports it. Recorded for the re-scan should VULN-802's natural fix activate it. |

### Failed Gate 2b — a defense on the path does cover the attack

| Origin candidate | Sink file:line | Elimination evidence |
|---|---|---|
| SG-6a VULN-602(log) sub-claim / FO-6 — absent YAML `constants:` block leaves key-strength floors unenforced | `vulnhunter-fix/scripts/crypto-trust-chain-checkers.py:192-194` | `_weak_key_parameter` does `return None` when `constants` is not a dict, but the shipped `references/approved-crypto-algorithms.yaml:106-111` **contains** the block (`rsa_min_bits: 3072`, `pbkdf2_min_iterations: 100000`), and `_load_yaml_flat:106-113` flips the accumulator to a dict with int coercion for exactly this case. Only an AP-C edit of the shipped reference file reaches the `None`. The **case-sensitivity** half of the same finding survives as VULN-028. |
| SG-2 VULN-103 — `_derive_repo_name` `..` escalating to `rmtree` | `vulnhunter-agent/agent/clone.py:87` | `shutil.rmtree` is gated on `re_clone`, set only from `--re-clone` at `__main__.py:902-906` (AP-C). The AP-B-influenced caller `clone_additional_repo` (`verify_resolve.py:148-155`) **never passes `re_clone`**, so it can only take the `return target` branch at `:85`. The non-destructive half survives as VULN-004. |
| SG-2 VULN-104 — comment-driven prompt injection steers the preflight clone target | `vulnhunter-agent/agent/verify.py:1001-1019` | Downstream defenses hold: the host allow-list at `verify_resolve.py:89-99` bounds the host, and `inject_token`'s `allowed_token_path_prefixes` defaults to an empty tuple (`config.py:283`; `config.example.toml:201-203` ships `repo_aliases` commented out), which denies all token attachment. No credential leak and no arbitrary host. The residual dot-segment defect is filed separately as VULN-006. |
| SG-2 VULN-SG2-LOG-005 — `allowed_token_path_prefixes` bypassed via git's ambient credential helper | `vulnhunter-agent/agent/clone.py:95` | The prefix guard governs token *injection* only, and `git clone` does run under `os.environ.copy()`. But exploitation requires a host-scoped credential helper or `GIT_ASKPASS` configured on the operator's machine — an environmental precondition not verifiable from the codebase, and the originating agent conceded as much. Routed to Code Quality (recommend `credential.helper=` override in `clone.py:91-96`). |
| SG-1 VULN-SG1-LOG-003 / -004 — unbounded findings list and unbounded README read (CWE-400) | `vulnhunter-agent/agent/issues_extract.py:198`, `issues.py:942` | No attacker-controlled outcome beyond resource/cost consumption on the operator's own machine; the originating agent states it "could not demonstrate an outcome beyond resource/cost consumption". Availability degradation under operational load is a reliability bug, not a security finding (Phase 2b §1 no-input elimination). Routed to Code Quality. |
| SG-3 VULN-005 / SG-7 VULN-702/703/704/705 / SG-8 VULN-SG8-001/003 — local resource-exhaustion family | `batch/utils.py:130`, `graph/fallback.py:28,55,148`, `parse_results.py:56-63,337` | All are local-CLI hangs or OOMs on the operator's own box with no cross-principal impact and no security-decision corruption. `check-severity-mask.py` quadratic scan additionally fails **closed** — the 60 s timeout at `run-gates.py:231,238` yields `rc=-1` → `all_pass=False`. Routed to Code Quality. Note `parse_results.py:56-63` was re-measured as **polynomial O(n²)**, not catastrophic as claimed. |
| SG-5 VULN-503 / VULN-SG5-004 — `setup_worktree.sh` slug collision / branch provenance | `vulnhunter-fix/scripts/setup_worktree.sh:101-102` | Requires a pre-existing local head named `vulnfix/<slug>`, unreachable in a single clean run, and if the legitimate worktree is still attached `git worktree add` fails rather than adopting. The originating NAV agent explicitly recorded lower confidence than its sibling findings. Routed to Code Quality (include `KEY` in the branch name). |
| SG-3 VULN-003 / SG-4 VULN-405 — `rmtree` on a symlinked results dir aborts the run | `harness/local_harness/scan.py:88,108` | Availability-only against a local operator tool, and arbitrary deletion is explicitly **not** reachable: `shutil.rmtree` raises `OSError("Cannot call rmtree on a symbolic link")` on a top-level symlink (verified against the stdlib), inner entries use `os.lstat`/`os.unlink`, and `os.remove` at `scan.py:111-112` unlinks the link only. Routed to Code Quality (add `onerror`/`islink`). |
| SG-5 VULN-506 — authorization helper never invoked by state-changing scripts | `vulnhunter-fix/scripts/check_repo_access.sh:15` | Structural absence with no numbered input. The helper itself fails closed (`:15-27`, strict `= "True"` match, `set -e` abort). Subsumed by VULN-017/VULN-018, which are the concrete consequences of the missing pre-check at the same call site. |
| SG-3 VULN-006 / SG-3 NAV-003 — forged child-process JSONL log events | `harness/local_harness/batch/utils.py:144-154`, `scan.py:129-130` | Type-confusion and status-forgery are real, but the impact is confined to the operator's own batch bookkeeping (status labels, cost arithmetic, retry counts) with no cross-principal effect and no security decision downstream. `_transient.py:80-104 classify` was verified as correctly hardened — typed-first, so a repo string containing `"429"` cannot upgrade a permanent 400 into a retry. Routed to Code Quality. |

## Resolved Input Inventory

All 82 inputs carry a final disposition. Merge rule: CANDIDATE if any class agent returned CANDIDATE; SAFE if all returned SAFE / NO-MATCH / DESIGN-INTENT. Inputs **#20, #38, #76** had no disposition from any agent and were investigated during this phase (marked †).

| # | Label | Part. | Disposition | VULN |
|---|---|---|---|---|
| 1 | `repo_url` CLI positional | SG-1 | SAFE (AP-C; clone-dir collision → CQ) | — |
| 2 | `issue_urls` CLI positional | SG-2 | DESIGN-INTENT (AP-C argv) | — |
| 3 | `--clone-dir` | SG-1 | SAFE (operator FS destination) | — |
| 4 | `--scan-id` → OTEL | SG-1 | NO-MATCH (span attrs only) | — |
| 5 | `--enable-bash` | SG-1 | DESIGN-INTENT (documented opt-in; omission tightens) | — |
| 6 | `--issues-target-repo` | SG-1 | SAFE (REST path only, AP-C) | — |
| 7 | `--scratch-dir` | SG-2 | SAFE (`_contained_run_dir` guard) | — |
| 8 | `--commit` git ref | SG-2 | SAFE (`_COMMIT_SHA_RE` + `_reject_option_like`) | — |
| 9 | `--audit-*-path` | SG-1/2 | SAFE (0600/0700, operator path) | — |
| 10 | `--repo-property NAME=VALUE` | SG-1/2 | SAFE (keys are operator allow-list) | — |
| 11 | `VULNHUNT_AGENT_CONFIG` | SG-1/2 | SAFE (`resolve()`+`is_file()`; missing file raises) | — |
| 12 | `VULNHUNT_<SECTION>_<KEY>` | SG-1/2 | DESIGN-INTENT (AP-C; fail-open recorded in checkpoint) | — |
| 13 | `ANTHROPIC_API_KEY` | SG-1/2 | NO-MATCH (credential, not interpolated) | — |
| 14 | Config TOML | SG-1/2 | SAFE (`tomllib.load`, no eval/XXE) | — |
| 15 | `os.environ.copy()` → git env | SG-1/2 | SAFE (AP-C setter; helper bypass → CQ) | — |
| 16 | Token broker dir JSON | SG-1/2 | SAFE (type+non-empty check, fails closed) | — |
| 17 | Scan README → LLM prompt | SG-1 | **CANDIDATE** | VULN-001 |
| 18 | `poc/*`, `exploit_tests/*` names | SG-1 | SAFE (never rendered into body/argv/URL) | — |
| 19 | LLM `parsed["findings"][i]` | SG-1 | **CANDIDATE ×2** | VULN-002, VULN-003 |
| 20 † | GitHub API → `OpenIssue` | SG-1 | **CANDIDATE** (same sink as #19 dedup path) | VULN-003 |
| 21 | LLM `parsed["duplicates"]` | SG-1 | SAFE (int-coerced + output allow-list `:315-332`) | — |
| 22 | GitHub repo-property values | SG-1/2 | SAFE (`property_map` allow-list) | — |
| 23 | Remote git tree `rglob` | SG-1 | SAFE (operator-owned publish repo) | — |
| 24 | Remote tree `results_dir_name` match | SG-2 | SAFE (exact basename, >1 match rejected) | — |
| 25 | `FetchedIssue` fields | SG-2 | **CANDIDATE** (marker path) | VULN-008 |
| 26 | `IssueComment.body` | SG-2 | **CANDIDATE** | VULN-005, VULN-007 |
| 27 | `IssueEvent` actor/commit_id | SG-2 | SAFE (timestamp selection only; actor never read) | — |
| 28 | `userContentEdits` nodes | SG-2 | **CANDIDATE** | VULN-008, VULN-009 |
| 29 | `Link: rel="next"` header | SG-2 | ELIMINATED (Gate 2a — AP-C host) | — |
| 30 | Oldest edit `diff` = "original" | SG-2 | **CANDIDATE** | VULN-008 |
| 31 | Extracted markers | SG-2 | SAFE for traversal (`_RE_RESULTS_DIR` + forbidden-token set) | — |
| 32 | LLM `references[i].repo_hint` | SG-2 | **CANDIDATE** | VULN-004, VULN-006 |
| 33 | `verify_disposition.json` | SG-2 | SAFE at this hop (schema-validated) | — |
| 34 | `entry["verdict"/"issue_comment"]` | SG-2 | **CANDIDATE** | VULN-007 |
| 35 | Model-chosen results-dir name | SG-1 | SAFE (`_check_no_prior_results` blocks planting) | — |
| 36 | Clone git metadata | SG-1 | SAFE (origin set by agent; userinfo stripped) | — |
| 37 | Template files | SG-1 | SAFE (packaged; `str.replace`, no SSTI) | — |
| 38 † | OAuth token endpoint JSON | SG-1/2 | SAFE (endpoint is AP-C; TLS fails closed) | — |
| 39 | GitHub preflight response | SG-1 | SAFE (Gate 2a — requires AP-C host control) | — |
| 40 | `verify.repo_aliases` | SG-2 | DESIGN-INTENT (operator TOML) | — |
| 41 | `REPO_LIST.txt` URLs | SG-3 | SAFE (operator-authored per `batch/README.md:7`) | — |
| 42 | `repo_name_from_url` | SG-3 | SAFE (derived from #41, AP-C) | — |
| 43 | batch CLI flags | SG-3 | DESIGN-INTENT (AP-C) | — |
| 44 | Ground-truth JSON `findings` | SG-4 | SAFE (operator corpus per `ground_truth/README.md:6`) | — |
| 45 | `repo_url`/`repo_name`/`commit_hash` | SG-4 | SAFE (derived from #44, AP-C) | — |
| 46 | benchmark CLI flags | SG-4 | DESIGN-INTENT (AP-C) | — |
| 47 | `state.json` | SG-4 | **CANDIDATE** (consumer side) | VULN-015, VULN-016 |
| 48 | `finding_history.json` | SG-4 | **CANDIDATE** (2nd-order consumer) | VULN-015 |
| 49 | Child JSONL `event`/`cost_data` | SG-3/4 | SAFE (bookkeeping only → CQ) | — |
| 50 | Child JSONL `ev` last line | SG-3 | SAFE (bookkeeping only → CQ) | — |
| 51 | Judge stdout `finding_id` | SG-4 | **CANDIDATE** | VULN-015 |
| 52 | LLM diagnostic stdout | SG-4 | **CANDIDATE** (evidence → prompt) | VULN-016 |
| 53 | `--state-file`, `miss["results_dir"]` | SG-4 | SAFE (`--state-file` AP-C; `results_dir` → VULN-016) | — |
| 54 | Finding-description regexes | SG-4 | SAFE (operator corpus; quadratic → CQ) | — |
| 55 | `*_VULNHUNT_RESULTS_*` dirs in clone | SG-3/4 | **CANDIDATE** | VULN-011, VULN-014, VULN-016 |
| 56 | Dir names under scan root | SG-3 | **CANDIDATE** | VULN-010 |
| 57 | Scan README → judge prompt | SG-4 | **CANDIDATE** | VULN-014 |
| 58 | `clone_repo.sh` positionals | SG-5 | **CANDIDATE** | VULN-017 |
| 59 | `VULNFIX_SKILL_DIR`, `VULNFIX_GH_HOST` | SG-5 | SAFE (AP-C; `-f` guard fails closed; host split-brain → CQ) | — |
| 60 | `collaborators.json` | SG-5 | **CANDIDATE** (shipped default scope) | VULN-018 |
| 61 | `setup_worktree.sh` KEY/SLUG/BASE_BRANCH | SG-5 | SAFE (KEY+SLUG validated; BASE_BRANCH dead input → CQ) | — |
| 62 | `check_repo_access.sh` REPO_URL | SG-5 | SAFE (fails closed on every path) | — |
| 63 | `detect_mode.sh` TARGET_REPO/RESULTS_PATH/ORIGIN | SG-5 | **CANDIDATE** | VULN-019, VULN-020 |
| 64 | LLM-written README | SG-8 | **CANDIDATE** | VULN-036 |
| 65 | `run-gates.py` CLI + result JSON | SG-6a | **CANDIDATE ×3** | VULN-021, VULN-022, VULN-023 |
| 66 | `worktree-reset.py` CLI args | SG-6b | SAFE (AP-C argv; guard fail-open → CQ) | — |
| 67 | `build_graph.py` finding fields | SG-7 | SAFE (`VULN-\d+` constrained sidecar path) | — |
| 68 | patterns / graph / finding JSON | SG-7 | **CANDIDATE ×3** | VULN-033, VULN-034, VULN-035 |
| 69 | PR-body citation regex fields | SG-6a | **CANDIDATE ×4** | VULN-024..VULN-027 |
| 70 | `parse-tier-judgment` primary/sidecar | SG-6b | SAFE (primary schema-strict; sidecar has zero consumers) | — |
| 71 | `validate*.py` payloads | SG-6b | NO-MATCH (parse→validate→exit code, no sink) | — |
| 72 | PR/issue body markdown | SG-6a | SAFE (quadratic scan fails closed at 60 s timeout) | — |
| 73 | Unified diff (stdin/file) | SG-6a | **CANDIDATE** | VULN-028 |
| 74 | GitHub issue bodies + edits | SG-8 | SAFE (body+label need triage rights) | VULN-036 (key half) |
| 75 | `GRAPHIFY_PARALLEL` | SG-7 | SAFE (membership test → bool; not a worker count) | — |
| 76 † | Cloud-LLM env presence checks | SG-7 | SAFE (AP-C; vacuous pass gates only backend choice) | — |
| 77 | `VULNFIX_SKILL_REEXEC` | SG-6a/6b | DESIGN-INTENT (loop guard; target from `__file__`) | — |
| 78 | Target repo file tree | SG-7 | **CANDIDATE ×2** | VULN-031, VULN-032 |
| 79 | `symbol_name` → grep pattern | SG-7 | SAFE (`re.escape` at the single construction site) | — |
| 80 | `$HOME` | SG-9 | SAFE (empty-guard `exit 1`; all uses quoted) | — |
| 81 | `$src` skill dirs / SKILL.md check | SG-9 | SAFE (hardcoded literals; check precedes `rm -rf`) | — |
| 82 | `VULNFIX_DEPS` → pip | SG-9 | SAFE (fixed array, no env override, no index URL) | — |

**SG-10 surfaces (no numbered input):** `delivery.py` → **CANDIDATE ×2** (VULN-029, VULN-030); the four `*-lint.py` scripts → NO-MATCH (targets resolved from `__file__`).

## Absent-Input Verification Checkpoint

Mandatory fail-open / fail-closed determination for every value whose **presence** gates a security-critical block.

| Gating value | File:line | Gated check | Absent/empty behavior | VULN |
|---|---|---|---|---|
| `tls.ssl_cert_path` | `agent/auth.py:53-58` | httpx `verify=` on all GitHub/OAuth calls | **FAIL-CLOSED** — returns `True`; no `False` branch, and `verify=False` has zero non-test hits repo-wide | — |
| `NODE_TLS_REJECT_UNAUTHORIZED` | `agent/build_settings.py:135` | Node-side TLS in the bundled CLI | **FAIL-CLOSED** — always set to `""`; Node disables only on literal `"0"`, so an inherited `=0` is neutralized | — |
| `anthropic.auth_mode` | `agent/config.py:432-441` | Credential path selection | **FAIL-CLOSED** — absent → `"api_key"`; unrecognized → `ValueError` | — |
| `oauth.*` / `bedrock_base_url` / `aws_region` | `agent/config.py:461-496` | Mode-required credentials | **FAIL-CLOSED** — `ValueError` on any absent required field | — |
| `sandbox.enabled` | `agent/config.py:505` | Whole OS sandbox (`build_settings.py:99-112`) | **FAIL-OPEN via env** — `_resolve` tests `env_val is not None` (`:391`) so `VULNHUNT_SANDBOX_ENABLED=` beats the `True` default and `_coerce` (`:362-364`) yields `False`. Eliminated at Gate 2a (AP-C) | — |
| `sandbox.fail_if_unavailable` | `agent/config.py:508` | Refuse to run unsandboxed | **FAIL-OPEN via env** — same mechanism | — |
| `sandbox.allow_unsandboxed_commands` | `agent/config.py` | Unsandboxed command allow | **FAIL-CLOSED** — defaults `False`; only an explicit truthy value enables | — |
| `audit.enabled` / `audit.strict` | `agent/config.py:838,866` | Audit trail + write-failure handling | **FAIL-OPEN** — `strict` defaults `False`, so audit IOErrors are logged once and execution continues | — |
| `github.broker_token_dir` | `agent/token_client.py:55-64` | Standalone vs broker token mode | **FAIL-CLOSED** — explicit role branch, no cross-role default | — |
| Broker `<role>.json` / `token` field | `agent/token_client.py:96-112` | Per-role credential | **FAIL-CLOSED** — one 50 ms retry then `FileNotFoundError`; empty/non-str → `ValueError` | — |
| Unknown token role | `agent/token_client.py:64` | Role whitelist | **FAIL-CLOSED** — `ValueError` | — |
| `github.scan_token` | `agent/config.py:611` | Dedup listing + verify mode | **FAIL-CLOSED** — callers raise `IssuesFetchError` / return `_EXIT_AUTH_FAILURE` | — |
| `VULNHUNT_AGENT_CONFIG` | `agent/config.py:344-355` | Config source | **FAIL-CLOSED** — set-but-missing → `FileNotFoundError`; `anthropic.model` is `required` → `ValueError` | — |
| `--enable-bash` | `agent/config.py:566-572` | Bash tool in the scan allow-list | **FAIL-CLOSED** — `Bash` stripped even if TOML asks for it | — |
| `_sanitize_clone_subdir(hint)` | `agent/verify.py:1036-1063` | Traversal in the additional-repos dir name | **FAIL-CLOSED** — empty/dot-only/punctuation → SHA-256 fallback name | — |
| `allowed_token_path_prefixes = ()` | `agent/_url.py:99-101,116-119` | Token attachment scope | **FAIL-CLOSED** — empty iterable denies all. But `None` (target-repo clone) **skips the guard entirely**; and dot segments defeat a populated list | VULN-006 |
| `verify.allowed_clone_hosts` | `agent/verify_resolve.py:63-100` | SSRF guard on comment hints | **FAIL-CLOSED** — absent → `(github.host,)`; other hosts → `None` + warning | — |
| `vulnhunt-results-dir` / `vulnfix-key` / `finding-id` markers | `agent/verify_extract.py:77-95,117-140` | Marker presence + path metacharacters | **FAIL-CLOSED** — absent → `MarkerExtractionError`; `..`/`/`/`\` rejected | — |
| `results_dir` authenticity binding | `agent/verify_resolve.py:218-232` | Binding the report to the finding under review | **FAIL-OPEN (self-documented)** — no check exists; attacker-authored marker selects the report | VULN-008 |
| `<!-- vulnfix-key: -->` provenance | `agent/issues_dedup.py:40,113` | Dedup authenticity | **FAIL-OPEN** — no author/signature/origin check; `_KEY_RE` unbounded vs `{16}` in siblings | VULN-003 |
| `issues.dedup_label` | `agent/config.py:666-668` | Scopes the dedup pool | **FAIL-CLOSED by default** (`"vulnhunter"`); empty env → unfiltered pool. Pool is self-feeding since agent issues carry the label | VULN-003 |
| `finding.vulnfix_key` | `agent/issues_dedup.py:112-114` | Deterministic dedup pass | **FAIL-OPEN** — absent key skips the key pass, falls through to the LLM pass | — |
| `--worktree` / `--branch-baseline` / `--vuln-id` | `scripts/worktree-reset.py:90-96,144-148` | Target + option-injection guards | **FAIL-CLOSED** — `required=True`; not-a-dir → exit 2; leading `-` → exit 2 | — |
| `git rev-parse --git-dir` result | `scripts/worktree-reset.py:75-86` | Linked-vs-MAIN worktree guard | **FAIL-OPEN** — rc≠0 or synthetic `returncode=-1` (`:48`) skips the `:77` block and returns `None`. Eliminated at Gate 2a (AP-C) | — |
| `--repo-work-root` containment | `scripts/worktree-reset.py:132` | Confinement of the destructive target | **FAIL-OPEN** — `--worktree` never compared against it or `.work/`. Eliminated at Gate 2a | — |
| `VULNFIX_SKILL_REEXEC` | `scripts/_skill_bootstrap.py:49-57` | `os.execv` loop guard | **FAIL-CLOSED on absence** — re-exec proceeds into the correct venv; unsafe direction is *presence*, which yields a loud `ModuleNotFoundError` | — |
| `.venv/bin/python3` | `scripts/_skill_bootstrap.py:35,50` | Dev-vs-installed detection | **FAIL-CLOSED** — absent → no re-exec, deps then ImportError loudly | — |
| `VULNFIX_SKILL_DIR` | `scripts/clone_repo.sh:15` | `collaborators.json` lookup root | **FAIL-CLOSED** — defaults to `$(dirname "$0")/..` | — |
| `<!-- vulnfix-key -->` in body | `scripts/check-idempotency.py:20,32` | Gate 4 marker | **FAIL-CLOSED** — absent → error, exit 1 | — |
| `--kind` | `scripts/check-idempotency.py:35,48` | Which markers are required | **FAIL-OPEN (narrow)** — absent → `"pr"` (weakest set); `run-gates.py:94-98` never passes `tracking`, so the report-id requirement never runs | — |
| `--fork` | `scripts/clone_repo.sh:12,19,30` | Whether a fork is created | **FAIL-CLOSED** — absent → direct clone, nothing created, nothing exposed | — |
| `gh repo edit --visibility private` result | `scripts/clone_repo.sh:55` | Fork is private | **FAIL-OPEN** — `\|\| true` discards failure under `set -euo pipefail`; `:99` then asserts `"visibility": "private"` | VULN-017 |
| `FORK_ORG` | `scripts/clone_repo.sh:38-41,47-51` | Fork lands in a governed org | **FAIL-OPEN** — absent → operator's personal account via `gh api user --jq .login` | VULN-017 |
| `FORK_PREFIX` | `scripts/clone_repo.sh:33-35` | Fork namespace isolation | **FAIL-OPEN (low)** — absent → upstream repo name reused | — |
| `collaborators.json` | `scripts/clone_repo.sh:61-62,92` | Who gets access on the fork | **FAIL-CLOSED on absence** (block skipped) — but the file **ships non-empty with `role: admin`** | VULN-018 |
| `role` key within that file | `scripts/clone_repo.sh:78` | Grant scope | **FAIL-CLOSED on absence** (`write` fallback) — inert, since the shipped JSON sets `admin` explicitly; the value is never allow-list-checked | VULN-018 |
| `VULNFIX_GH_HOST` | `scripts/clone_repo.sh:26` vs `:96,:108` | API host | **FAIL-CLOSED on absence** (`github.com`); split-brain on presence — honored by `gh api`, ignored by the hardcoded clone URL | — |
| `.permissions.push` | `scripts/check_repo_access.sh:15-27` | Write-access gate | **FAIL-CLOSED** — strict `= "True"` match; API/parse failure → `set -e` abort | — |
| `TARGET_REPO` / `RESULTS_PATH` | `scripts/detect_mode.sh:41-42,100-132` | Mode dispatch | **FAIL-CLOSED** — both absent outside a repo → `mode=none`; both present inside → `mode=ambiguous`, exit 2 | — |
| `--result` | `scripts/run-gates.py:218-228,266-271` | Anchor for Gate 2's section set | **FAIL-CLOSED on a missing file** — `GateInputError` → exit 2. **FAIL-OPEN on missing keys** | VULN-022 |
| `completeness_tier` / `status` / `sweep_ran` | `scripts/run-gates.py:60-62` | Gate 2 required-section set | **FAIL-OPEN** — weakest value `FULL` is the default; `--status` has no argparse `choices` | VULN-022 |
| `anti_merge` in the sidecar | `scripts/run-gates.py:108-110` | Gate 5 anti-merge | **FAIL-OPEN** — returns `[]`, and `gate5_anti_merge` is excluded from `REQUIRED_GATES` so the zero-invocation trap never fires | VULN-023 |
| `REQUIRED_GATES` zero-invocation trap | `scripts/run-gates.py:208-215,300-311` | Routing drift | **FAIL-CLOSED** — a required gate emitting `[]` → exit 1 rather than vacuous `all([])` | — |
| `--issue-body` | `scripts/run-gates.py:54-56,248` | Gates 1/2/4 on the issue artifact | **FAIL-OPEN** — absent → the issue body is never checked, yet `pass` is still true from the PR-body invocation | — |
| `--sidecars-dir` | `scripts/run-gates.py:133-134`; `validate-verification.py:155-157` | Gate 6 caller coverage | **FAIL-CLOSED** — absent → any `yes` in column 7 errors out (deliberately fixed; see comment at `:271-278`) | — |
| `--default-branch` | `scripts/run-gates.py:154-157` | Gate 7 branch-wide diff | **FAIL-CLOSED** — prompt passes it, and `check-committed-test-naming.py:63-82` tries 7 fallbacks with a loud warning | — |
| `--files-modified` | `scripts/check-scope.py:30-38,88` | Gate 3 scope | **FAIL-CLOSED on empty** (exit 1) — but the list contents inject options | VULN-021 |
| `--test-file` / `--base-ref` | `scripts/check-scope.py:29,66-67,86` | Allowed-file set / merge base | **FAIL-CLOSED** — absent test file is not whitelisted; absent base-ref → `"main"`, erroring noisily on a `master` repo | — |
| `VULN-NNN` marker in table column 2 | `scripts/validate-verification.py:270` | Column-7 caller-coverage dispatch | **FAIL-OPEN** — absent → `_check_column7` never runs, no error emitted | VULN-027 |
| Row cell count == header count | `scripts/validate-verification.py:71-72` | All per-row Gate 6 checks | **FAIL-OPEN** — mismatched rows silently dropped; all-malformed → `validate()` returns 0 | VULN-025 |
| Verdict column (index 8) | `scripts/validate-verification.py:255` | REQ-GRA-014 verdict derivation | **FAIL-OPEN** — never read; loop is `range(2, 8)` | VULN-026 |
| Reference YAML file | `scripts/crypto-trust-chain-checkers.py:336-341` | Crypto rule source | **FAIL-CLOSED** — missing file → `SystemExit` | — |
| `constants:` block within that YAML | `scripts/crypto-trust-chain-checkers.py:192-194` | RSA/ECC/PBKDF2 floors | **FAIL-OPEN in principle** — non-dict → `return None`. Eliminated: the shipped `approved-crypto-algorithms.yaml:106-111` contains the block | — |
| `TRANSPORT_DENIED` pattern coverage | `scripts/crypto-trust-chain-checkers.py:319` | TLS-disabling detection | **FAIL-OPEN** — case-sensitive match misses Go's `InsecureSkipVerify: true` while `tls.Config{` matches the approve-list | VULN-028 |
| `--triage-dir` / triage sidecar file | `scripts/sweep-root-causes.py:341` | Sweep completeness attestation | **FAIL-OPEN** — `{}` → placeholder sink → `found = 0`, yet `sweep_incomplete` is `not graph_ok` only | VULN-034 |
| `cwe` in `CWE_CLASS_ROUTING` | `scripts/sweep-root-causes.py:278` | Pass-2 regex sweep | **FAIL-OPEN** — unmapped CWE → `None` → `get(None, [])` → Pass 2 skipped while `:319` reports `"graph+regex"` | VULN-035 |
| `--graph` | `scripts/sweep-root-causes.py` | Graph pass | **FAIL-CLOSED** — sets `sweep_incomplete` (the asymmetry that makes VULN-034 a defect) | — |
| Graph cache `content_hash` / `schema_version` | `vulnhunter_fix/graph/build.py:85-96` | Cache validity | **FAIL-CLOSED on mismatch** (rebuild) — but the cache is excluded from its own hash, so a poisoned file validates | VULN-031 |
| graphify import / `detect()` | `vulnhunter_fix/graph/build.py:106-130` | AST extraction | **FAIL-CLOSED** — degrades to grep fallback with `confidence=low`, which Gate 6 then demands be annotated | VULN-030 |
| `CLOUD_LLM_ENV_VARS` membership | `vulnhunter_fix/graph/config.py:24-30,64-70` | AST-only isolation (REQ-GRA-004) | **FAIL-OPEN (vacuous)** — hardcoded 5-name list omits `ANTHROPIC_AUTH_TOKEN`, `AWS_*`, `VULNHUNT_*`, i.e. this project's own auth modes. Eliminated at Gate 2a | — |
| `--readonly` | `harness/local_harness/scan.py:197` | Skip dependency install / code execution | **FAIL-OPEN** — the flag appends prompt text only; `--allowedTools` and `--permission-mode` are unchanged | VULN-013 |
| Planted `*_VULNHUNT_RESULTS_*` README | `harness/local_harness/scan.py:64` | "Already scanned" gate | **FAIL-OPEN** — substring + `size > 100` validate shape, never provenance | VULN-011 |
| `judgment["finding_id"]` membership | `harness/local_harness/benchmark/run.py:287` | Judgment routing | **FAIL-OPEN** — `:288`'s `next(..., {})` detects the mismatch and ignores it; `:289` writes the key anyway | VULN-015 |
| `HOME` | `install.sh:4-9` | `rm -rf "$dst"` derivation | **FAIL-CLOSED** — empty/unset → error + exit 1 | — |
| `$src/SKILL.md` | `install.sh:101-110` | Source-tree sanity before `cp -R` | **FAIL-CLOSED for `vulnhunt`** (exit 1); silent `continue` for the other two — availability, not bypass | — |
| Bootstrap smoke test / `find_python` | `install.sh:49-53,65-74` | Half-installed venv | **FAIL-CLOSED** — exit 1 | — |
| `.installed-from` marker | `install.sh:126` | Staleness check for SKILL.md Step 0b | **FAIL-OPEN (low)** — `\|\| true`, so the staleness check has nothing to compare | — |
