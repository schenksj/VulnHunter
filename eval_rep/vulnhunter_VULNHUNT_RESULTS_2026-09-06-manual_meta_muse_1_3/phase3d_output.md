# Phase 3d: Sweep Verification

Scope: `vulnhunter-agent/agent/` + `harness/local_harness/` @ 9234a8e. READ-ONLY — static sweep only, nothing executed.

## Pre-sweep validation

6 confirmed VULN vs distinct sink file:lines: VULN-001 (1: `_url.py:116-119`), VULN-002 (1: `verify_post.py:190-199`), VULN-003 (**4**: harness `clone.py:70,75,96,104`), VULN-004 (1: `issues_extract.py:200-206`), VULN-005 (1: `runner.py:205-212`), VULN-006 (1: `verify_extract.py:323-324`) = 9 sink lines > 6 VULN. VULN-003 is collapsed: one finding covers 4 git-arg sinks on the same tainted path (`parse_source_url` → `clone_at_commit`). Expanded below as VULN-003a..d (same root cause, same fix); the sweep adds VULN-003e (`shallow_clone` `:137`).

## Sweep table

| Root Cause | Grep Pattern | Total Found | Candidates | Mitigated | Dev-Only | Remaining |
|---|---|---|---|---|---|---|
| Dot-segment path-prefix bypass in token scoping | `_path_is_authorized\|allowed_path_prefixes\|inject_token` in `vulnhunter-agent/agent/*.py` | 14 | 1 (VULN-001) | 13 | 0 | 0 |
| Narrative-steered reopen via INCONCLUSIVE | `_REOPEN_VERDICTS\|post_disposition\|verdict in ("NOT_FIXED"` in `vulnhunter-agent/agent/*.py` | 5 | 1 (VULN-002) | 4 | 0 | 0 |
| Git argv option injection (CWE-88) | `subprocess.run\(\|_GIT_EXECUTABLE\|_reject_option_like\|_COMMIT_SHA_RE` in `harness/` + `vulnhunter-agent/agent/{clone,publish,issues_remote_report}.py` | 19 | 5 (VULN-003a..e) | 14 | 0 | 0 |
| Unneutralized report embed in extractor prompt | `BEGIN REPORT\|_EXTRACTOR_SYSTEM\|BEGIN COMMENTS\|untrusted-data nonce` in `vulnhunter-agent/agent/*.py` | 4 envelope constructions | 1 (VULN-004) | 3 | 0 | 0 |
| Git metadata as trusted prompt literals | `branch_label\|VULNHUNT_BRANCH\|literal values` in `vulnhunter-agent/agent/runner.py` | 6 refs, 1 sink construction | 1 (VULN-005) | 5 refs (plumbing) | 0 | 0 |
| LLM-verbatim hints in trusted R6 region | `ignored_hints\|render_comments_file\|R6` in `vulnhunter-agent/agent/{verify,verify_extract}.py` | 8 refs, 1 sink render site | 1 (VULN-006) | 7 refs (producers/plumbing) | 0 | 0 |
| Hardcoded secrets | `apikey\|secret\|password\|token\|private_key\|ghp_\|sk-ant-\|AKIA` in source + config | ~30 | 0 | ~30 (placeholders, redactor patterns, test fixtures) | 0 | 0 |
| Weak crypto | `hashlib.(md5\|sha1)\|DES\|RC4\|random.random\|verify=False\|CERT_NONE` | 0 prod hits | 0 | 0 (only `secrets.token_hex/bytes`: `issues_dedup.py:147`, `audit.py:80`) | 0 | 0 |
| Unprotected mgmt/debug endpoints | `add_route\|Flask\|FastAPI\|listen\|bind\|0.0.0.0` | 0 | 0 | CLI-only tool, no network surface | 0 | 0 |

## Per-instance triage

### RC1 — `_path_is_authorized` dot-segment bypass (`_url.py:63-77`)
- `vulnhunter-agent/agent/_url.py:63-77` — root cause def. `_normalize_repo_path` strips `/`/`.git` only, no `..` resolution. **CANDIDATE** (VULN-001, confirmed).
- `vulnhunter-agent/agent/clone.py:98-103` (`shallow_clone`) + `:239-244` (`clone_at_commit`) — both forward `allowed_token_path_prefixes` to `inject_token`; both reachable from `verify_resolve.clone_additional_repo:147-155` ← `verify.py:910-912` with attacker-influenced hints. Same choke point as VULN-001, no new finding. **CANDIDATE-family, covered**.
- `vulnhunter-agent/agent/verify_resolve.py:103-122` (`authorized_token_path_prefixes`) — builds prefixes from operator `repo_aliases` owners + `token_path_prefixes` config. Trusted config source; the flaw is downstream normalization, not here. **MITIGATED** (trusted origin).
- `vulnhunter-agent/agent/clone.py:211-219` (`clone_at_commit` → `shallow_clone`) + `verify_resolve.py:180-194` (`clone_target_repo`, passes no prefixes = `None`) — operator-supplied target repo, trusted by design. **MITIGATED** (trusted origin).
- `vulnhunter-agent/agent/publish.py:253-257` (`inject_token`, no prefixes) + `issues_remote_report.py:108,211` (`inject_token`, no prefixes) — operator-configured destination repos. **MITIGATED** (trusted origin; host-match still enforced).
- `vulnhunter-agent/tests/test_url.py`, `verify_002_confused_deputy.py` — tests. **MITIGATED**.

### RC2 — INCONCLUSIVE reopen (`verify_post.py:37-41,190-199`)
- `vulnhunter-agent/agent/verify_post.py:37-41` + `:190-199` — reopen set + `post_disposition` call. **CANDIDATE** (VULN-002, confirmed).
- `vulnhunter-agent/agent/verify.py:676,739` (`verdict in ("NOT_FIXED","PARTIAL","INCONCLUSIVE")` → FAIL/REOPENED accounting) — same enum, same transition, downstream tally of the same verdict. Fixed by the same enum-constraint fix. **CANDIDATE-family, covered**.
- `vulnhunter-agent/agent/__main__.py:1139,1243` (`no_reopen` flag plumbing), `verify.py:404-410` (`no_reopen` passthrough) — operator-only suppression switch, not attacker-reachable. **MITIGATED**.
- `verify_post.py:55-80` banner — frames prose, self-documents residual risk; not a bypass. **MITIGATED**.

### RC3 — git option injection (harness `clone.py`, CWE-88)
- `harness/local_harness/clone.py:70` (`remote add origin <repo_url>`), `:75` (`fetch --depth=1 origin <commit_hash>`), `:96` (`clone <repo_url>`), `:104` (`checkout <commit_hash>`) — all consume `parse_source_url` output (`:10-20`, split-only, zero validation) from benchmark JSON (`benchmark/run.py:61,124-126`). **CANDIDATE** (VULN-003a..d, confirmed as one finding).
- `harness/local_harness/clone.py:136-137` (`shallow_clone`: `git clone --depth 1 <url>`) — same unguarded class, reached from `batch/run.py:114` (URL validated by `_repo_parts_from_url:32-64`, which rejects `.`/`..`/non-fullmatch components → **MITIGATED** on that path) but `shallow_clone` itself has no guard, so any future caller is exposed. **CANDIDATE** (VULN-003e, same-family; needs own exploit test per pipeline before promotion).
- `vulnhunter-agent/agent/clone.py:109,119,249,256` (`_reject_option_like` + `--` separators) + `:205-208` (`_COMMIT_SHA_RE` hex-SHA gate) — agent-side sinks already guarded. **MITIGATED**.
- `vulnhunter-agent/agent/publish.py:284,299,316,347` (`init --initial-branch <branch>`, `fetch ... origin <branch>`, `add -- <rel_path>`) — branch/paths from operator publish config + agent-derived owner/repo; no attacker-controlled input on these paths. **MITIGATED** (trusted origin).
- `vulnhunter-agent/agent/issues_remote_report.py:112-131` (`clone --filter ... --branch <branch>`, `sparse-checkout set`, `checkout <branch>`) — branch/sparse path from operator config + operator CLI `source_repo_url`. **MITIGATED** (trusted origin).
- `harness/local_harness/benchmark/judge.py:92-98` (`["claude","-p",prompt,...]`) — `prompt` embeds finding text but is the *value* of `-p`, followed by more flags; a leading-`-` prompt value is consumed as the `-p` argument, not parsed as an option. **MITIGATED** (positional-value, no option confusion).
- `benchmark/analyze_misses.py:278` (static argv: `--model`, `--allowedTools`, `--add-dir` + fixed dirs) — no tainted interpolation. **MITIGATED**.
- `vulnhunter-agent/agent/runner.py:375-381`, `__main__.py:412-413` (`rev-parse`, `remote get-url`, static argv) — no tainted args. **MITIGATED**.

### RC4 — extractor prompt envelopes
- `vulnhunter-agent/agent/issues_extract.py:200-206` (plain `----- BEGIN/END REPORT -----`, uninterpolated content, no data-only instruction in `_EXTRACTOR_SYSTEM :72-105`). **CANDIDATE** (VULN-004, confirmed).
- `vulnhunter-agent/agent/issues_dedup.py:140-162` (per-call `secrets.token_hex(8)` nonce envelope + instruction + output allow-list) — the mitigation pattern. **MITIGATED**.
- `vulnhunter-agent/agent/verify_refs.py:136-138` (`----- BEGIN/END COMMENTS -----`) + `verify.py:931-971` (`_neutralize_preflight_body` substitutes boundary tokens inside user content). **MITIGATED**.
- `vulnhunter-agent/agent/verify_extract.py:278-304` (`BEGIN/END UNTRUSTED USER CONTENT` + `_neutralize_markers :58-70` on bodies `:222` and authors `:228`). **MITIGATED** (hint gap is VULN-006, separate row).

### RC5 — trusted prompt literals (`runner.py:205-212`)
- Single sink construction: `VULNHUNT_BRANCH: {branch_label}` / `Repository URL: {resolved_repo_url}` with "use these literal values" instruction. Sources `_git_branch_label :288` / `_git_context :256` (local `git rev-parse`/`remote get-url` on the hostile checkout — attacker-controlled). No other interpolation of repo metadata into prompts found. **CANDIDATE** (VULN-005, confirmed). Remaining refs are plumbing. **Remaining 0**.

### RC6 — trusted-region hints (`verify_extract.py:323-324`)
- Single render site: `- \`{hint}\`` outside `END_UNTRUSTED`, hints never through `_neutralize_markers` (bodies `:222`, authors `:228` are). Producers (`verify.py:351,805,991,1006,1024`) only populate `ignored_hints`; the flaw is the render placement. **CANDIDATE** (VULN-006, confirmed). **Remaining 0**.

### Related patterns
- **Hardcoded secrets**: hits are `api_key = ""` / `client_secret = ""` placeholders (`config.example.toml`, `config.py` defaults), env-var resolution (`ANTHROPIC_API_KEY`, `VULNHUNT_*`), `redact()` regexes (`_url.py:16-25`), test fixtures (`ghp_...` in `__main__.py:656` format help + tests). No live credential in source or config. **0 candidates**.
- **Weak crypto**: no `md5`/`sha1`/`DES`/`RC4`/`random.random`/`verify=False`/`CERT_NONE` in prod; randomness is `secrets.*`; TLS verify resolves from `tls.ssl_cert_path` (`auth.py:55-57`), never disabled. **0 candidates**.
- **Mgmt/debug endpoints**: no route/listener registration of any kind; CLI-only tool. **0 candidates**.
- **Sanitizer misuse**: `_neutralize_markers` covers bodies, authors, preflight (`verify.py:931`); `html.escape`+md-escape in `issues_render.py:104-118` is context-matched; `redact()` residual risk (novel token formats, self-noted `_url.py:45-48` re VULN-012) is a pre-existing accepted pattern outside these findings' scope. Only gap is VULN-006 itself. **0 new candidates**.

## Verdict

All rows Remaining = 0. One same-family expansion: harness `clone.py:136-137` (`shallow_clone` git-arg, VULN-003e) is currently protected only by its sole caller's (`batch/run.py`) URL validator, not by any guard in `clone.py` itself — it must pass the full pipeline (gates + PoC + PASS exploit test) before promotion to a VULN-NNN finding. No other unaccounted instances.
