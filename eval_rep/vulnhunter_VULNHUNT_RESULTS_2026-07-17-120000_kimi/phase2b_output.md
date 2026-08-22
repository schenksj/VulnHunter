# Phase 2b: Adversarial Verification Results

**Scan date:** 2026-07-17  
**Scope:** /Users/schenksj/tmp/x/vulnhunter  
**Candidate findings:** 10

## Candidate Manifest

| VULN ID | CWE / Class | Sink | Attacker-controlled input(s) |
|---|---|---|---|
| VULN-001 | CWE-22 Path Traversal | vulnhunter-agent/agent/publish.py:331-343 | SG-1 #1 repo URL |
| VULN-002 | CWE-79 XSS / Markup Injection | vulnhunter-agent/agent/issues_render.py:256 | SG-1 #1 repo URL (`repo_slug`), SG-1 #11 `--app-id` |
| VULN-003 | CWE-290 Identity Spoofing | vulnhunter-agent/agent/audit.py:768 | SG-1 #11 `--app-id` |
| VULN-004 | CWE-290 Identity Spoofing | vulnhunter-agent/agent/audit.py:390 | SG-1 #11 `--audit-actor` |
| VULN-005 | CWE-290 Security Signal Spoofing | vulnhunter-agent/agent/audit.py:794 | SG-1 #12 `--repo-property` |
| VULN-006 | CWE-295 / CWE-296 Certificate Validation / Chain Trust | vulnhunter-agent/agent/auth.py:39-41 | SG-1 #13 `[tls].ssl_cert_path`, SG-1 #14 `VULNHUNT_TLS_SSL_CERT_PATH` |
| VULN-007 | CWE-441 Confused Deputy | vulnhunter-agent/agent/_github_verify.py:595 / clone.py:118 | SG-2 #2 issue URLs |
| VULN-008 | CWE-639 IDOR | vulnhunter-agent/agent/issues_remote_report.py:247 | SG-2 #16 issue-body `results_dir` marker |
| VULN-009 | CWE-441 Confused Deputy | vulnhunter-agent/agent/verify_resolve.py:149 | SG-2 #18 `repo_hint` in comments |
| VULN-010 | CWE-400 ReDoS | vulnhunter-fix/scripts/sweep-root-causes.py:254 | SG-4 `--patterns` file |

**Consensus-skip:** None. No candidate had all partition agents citing identical gating evidence at the same file:line.

**Universal Auth Gap (§9):** N/A. The repository is a Python CLI / background service with no HTTP request handlers that consume authentication, so the in-scope-handler set is empty.

---

## Verification Methodology

For each candidate the following was re-checked against the full codebase:

1. **Gates answered** — Gate 0/1/2a/2b/3 fields were reviewed and confirmed complete.
2. **Production reachability** — Confirmed by tracing from CLI entry points (`agent/__main__.py`, script `main`) to the cited sink.
3. **Defenses between source and sink** — Grep/read of shared middleware/helpers, sanitizers, and configuration handling. Any claimed mitigation was verified at the actual source line.
4. **Severity calibration** — Re-evaluated against the Phase 2 tier definitions, attacker authentication level, and preconditions.
5. **All call sites checked** — For sinks reached from multiple paths, every production call site was inspected.

---

## Verdict Table

| Finding | Gates complete? | Production-reachable? | Defenses cover attack? | Severity correct? | All call sites checked? | Verdict |
|---|---|---|---|---|---|---|
| VULN-001 | Yes | Yes, when `--publish` / `publish.enabled` true | No — `_parse_owner_repo` accepts `..` segments; target path built verbatim (`publish.py:242`, `publish.py:331-343`) | Yes — Medium | 1/1 call site verified | **CONFIRMED** |
| VULN-002 | Yes | Yes, when `issues.notify_clean_scan` true | No — `report_url` only escapes `(` and `)`; `REPO_SLUG`/`APP_ID` inserted into `clean_scan_body.md` without markdown/HTML escaping. (`issues_render.py:256`, `templates/clean_scan_body.md`) | Acceptable — Medium (comment template unaffected) | 1/1 call site verified | **CONFIRMED** |
| VULN-003 | Yes | Yes, on every scan/write to findings stream | No — `config.audit.app_id` copied to `app_id` field without binding to any authenticated principal (`audit.py:768`) | Yes — Medium | 1/1 call site verified | **CONFIRMED** |
| VULN-004 | Yes | Yes, on every audit event | No — `config.audit.actor` copied to `actor` field without authentication cross-check (`audit.py:390`) | Yes — Medium | 1/1 call site verified | **CONFIRMED** |
| VULN-005 | Yes | Yes, on every findings event | No — `--repo-property NAME=VALUE` pairs merged after record construction and can shadow built-in fields (`audit.py:792-794`) | Yes — Medium | 1/1 call site verified | **CONFIRMED** |
| VULN-006 | Yes | Yes, all outbound TLS paths reachable in standalone/publish/issue/verify modes | No — `ssl_cert_path` passed raw to every `httpx.Client(verify=...)` / `httpx.AsyncClient(verify=...)` (`auth.py:39-41`); replaces system trust store for GitHub, OAuth and broker traffic. 9 call sites all use `resolve_verify(config.tls)`. | Yes — High | 9/9 call sites verified (`auth.py:82`; `repo_properties.py:137`; `__main__.py:576`; `publish.py:84`; `issues.py:297,653,694,936`; `_github_verify.py:595`; `issues_fetch.py:85`) | **CONFIRMED** |
| VULN-007 | Yes | Yes, `python -m agent --mode=verify <issue-url>` | No — `host` is parsed from attacker-supplied issue URL with no whitelist against `config.github.host`; `make_client` attaches Bearer token to that host (`_github_verify.py:595`) and `inject_token` rewrites clone URL for the same host (`clone.py:98`, `verify_resolve.py:162-188`) | Yes — High | 2/2 call sites verified (`_github_verify.py:595`, `clone.py:118` via `verify_resolve.py:162-188`) | **CONFIRMED** |
| VULN-008 | Yes | Yes, `--mode=verify` downloads named report | **Partial** — `_RE_RESULTS_DIR` regex and forbidden-token check block path traversal (`verify_extract.py:88-140`), but `results_dir` is only bound to the target repo's `owner/name` prefix (`issues_remote_report.py:209-210`, `verify.py:643-647`); it is **not** bound to the specific scan/issue that created it. Cross-repo access is blocked; read of any scan under the same `owner/name` is still possible. | Downgraded — **Medium** (from High) due to owner/repo prefix binding | Call sites for `download_named_report`: 1/1. `rglob(results_dir_name)` is the only site (`issues_remote_report.py:247`). | **CONFIRMED (reduced scope/severity)** |
| VULN-009 | Yes | Yes, pre-flight clone path in verify mode | Partial — `resolve_repo_hint` allow-lists hosts to `(issue-host, config.verify.allowed_clone_hosts)` and aliases only (`verify_resolve.py:63-100`). `inject_token` restricts token attachment to `authorized_token_path_prefixes` derived from operator aliases (`verify_resolve.py:103-122`, `clone.py:80-119`). However the issue URL supplies the allowed host, and an alias-derived prefix can cover any repo under the same owner. | Yes — Medium | 1/1 call site verified (`verify_resolve.py:149`) | **CONFIRMED** |
| VULN-010 | Yes | Yes, when `sweep-root-causes.py` is run | No — patterns from the file are passed directly to `re.finditer(...)` with no backtracking guard, timeout, or complexity check (`sweep-root-causes.py:252-258`) | Yes — Low | 1/1 call site verified | **CONFIRMED** |

---

## Findings Dropped / FALSE POSITIVE

None. All 10 candidates survive Phase 2b verification.

---

## Confidence Notes

- **VULN-001** impact is bounded by the `tempfile.mkdtemp` workdir prefix; actual writes escape `dest_clone` but are constrained to the temp-directory parent (e.g., `/tmp` on Linux). Still exploitable path traversal.
- **VULN-002** only affects `clean_scan_body.md`; the related `clean_scan_comment.md` template does not contain `REPO_SLUG` or `APP_ID` placeholders, so the comment path is safe.
- **VULN-008** original report overstated the scope as "arbitrary report directory under `publish.destination_repo`"; the code constrains the search to `owner/name` derived from the issue/target repo URLs. The remaining risk is selection among any published scan for that same owner/name.
- Sink-driven audit, CVB, redirect, and authentication-gateway gap checks were performed and produced no additional candidates or false dismissals.
