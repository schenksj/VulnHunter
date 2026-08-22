# Sink-Driven Audit Results

Target: `/Users/schenksj/tmp/x/hunting/vulnhunter` (first-party production only; tests/benchmarks flagged where in-scope by the audit brief).
Method: start at each dangerous sink, trace backward to who reaches it and under what conditions. No VULN-NNN IDs assigned.

Legend: **CANDIDATE** = attacker can reach sink past (or absent) the guard; **SAFE** = guard proven to gate every reachable caller; **DESIGN-INTENT** = reachable but the exposure is operator/first-party-only or an explicitly-documented accepted residual.

---

## 1. Action-scope / over-permission audit

### 1.1 Additional-repo clone token scoping (confused-deputy)
- caller ref: attacker-authored GitHub issue **comment** → `verify.py:882` extractor → `_process_clone_request` → `clone_additional_repo` → `shallow_clone(..., allowed_token_path_prefixes=...)`
- sink: `vulnhunter-agent/agent/_url.py:80` `inject_token` (token → clone URL)
- gates:
  - host allow-list: `resolve_repo_hint` (`verify_resolve.py:63`) returns `None` unless the URL host is in `(github.host, *allowed_clone_hosts)` — SSRF/host guard. PASS
  - path allow-list: `authorized_token_path_prefixes(config.verify.repo_aliases, token_path_prefixes)` (`verify_resolve.py:103`) computes owner prefixes from operator-authored aliases; forwarded to `inject_token`, which attaches the token only when the URL path is under an authorized prefix (`_path_is_authorized`, `_url.py:63`). PASS
  - default-deny: `clone_additional_repo`'s default `allowed_token_path_prefixes=()` means an empty prefix set attaches **no** token. PASS
- prefix-boundary check: `_path_is_authorized` requires `candidate == prefix or candidate.startswith(prefix + "/")`, so prefix `acme` does NOT authorize `acme-evil/repo`. No boundary bypass.
- **verdict: SAFE.** The attacker-influenceable sibling (additional-repo) clone is strictly narrower than the operator target clone: it host-gates AND path-gates the token, whereas the target clone (below) intentionally path-unrestricts. This is the correct asymmetry.

### 1.2 Operator target-repo clone
- caller ref: operator CLI `repo_url` → `__main__.py:902` / `verify_resolve.clone_target_repo:162`
- sink: same `inject_token`, called with `allowed_path_prefixes=None` (no path restriction)
- **verdict: DESIGN-INTENT.** `None` = host-match only, documented as appropriate for the operator-supplied trusted target. Not attacker-influenceable.

---

## 2. Credential-issuing sink audit (CWE-441)

`inject_token` callers, each checked for host/prefix gating before the credential enters a URL/argv:

| caller | file:line | token role | host check | path check | attacker-influenceable URL? | verdict |
|---|---|---|---|---|---|---|
| `shallow_clone` | clone.py:98 | scan | yes (expected_host) | forwarded | only for additional-repo (then gated, §1.1) | SAFE |
| `clone_at_commit` | clone.py:239 | scan | yes | forwarded | no (verify target) | SAFE |
| `download_latest_report` | issues_remote_report.py:108 | reports | yes | none (`allowed_path_prefixes` omitted → None) | no — `publish.destination_repo` is operator config | DESIGN-INTENT |
| `download_named_report` | issues_remote_report.py:211 | reports | yes | none | no — operator config | DESIGN-INTENT |
| `publish_results` | publish.py:253 | reports | yes | none | no — operator config | DESIGN-INTENT |

- Token providers: `token_client.get_github_token` (broker file / config PAT) and `auth.OAuthTokenManager._refresh` (OAuth mint). Neither vends into a URL directly — every URL injection goes through `inject_token`'s host gate.
- **verdict: no confused-deputy CANDIDATE.** Every attacker-reachable injection (§1.1) is path-scoped; every unscoped injection targets operator-config hosts/paths.

---

## 3. Subprocess / argv-injection audit (CWE-88/CWE-77)

### 3.1 `vulnhunter-agent/agent/clone.py` — HARDENED reference
- `subprocess.run([git,"clone","--progress","--depth","1","--",effective_url,target])` (line 119); `fetch ... "--" effective_url commit` (line 250)
- guards: `_reject_option_like` rejects leading-dash URLs (line 109/249); `--` end-of-options separator present; `_COMMIT_SHA_RE` forces commit to `^[0-9a-f]{7,40}$` before it reaches argv; absolute git path.
- **verdict: SAFE.** No transport-prefix/option-like value reaches argv unguarded.

### 3.2 `harness/local_harness/clone.py` — NOT hardened (contrast target)
- `subprocess.run(["git","clone",repo_url,target_dir])` (line 96); `["git","fetch","--depth=1","origin",commit_hash]` (line 75); bare `git`, **no `--`, no leading-dash reject**.
- input ref: `repo_url`/`commit_hash` from `parse_source_url(source_code_url)` — benchmark ground-truth config the operator curates; not a production scan input.
- **verdict: DESIGN-INTENT (weak).** A `-`-leading or `ext::`/`ssh://`-prefixed `repo_url` WOULD be option/transport-injected here — the guard that `agent/clone.py` has is absent — but the only feeder is operator-curated benchmark data. If benchmark URLs ever become externally sourced this becomes a live CANDIDATE (CWE-88). Recommend porting the `--`/dash guard for parity.

### 3.3 `issues_remote_report.py::_run` (git clone/fetch/sparse-checkout)
- `authed_url`, `publish.branch`, `sparse_path` reach argv with **no `--`**; bare `git`.
- inputs: `publish.destination_repo`/`branch` = operator config; `sparse_path = owner/name` from operator-supplied `source_repo_url`. Not attacker-influenceable.
- **verdict: DESIGN-INTENT.** Minor hardening gap (no `--`) vs `agent/clone.py`; not attacker-reachable.

### 3.4 `publish.py::_run`, `runner.py::_run_git`, `__main__.py::_short_sha`
- Statically-constructed argv, agent-owned `cwd`, absolute git path. **SAFE.**

### 3.5 `vulnhunter_fix/graph/fallback.py::grep_callers_of`
- `subprocess.run([grep,"-rIin","--include=...","-E",pattern,root])`; `pattern = rf"\b{re.escape(symbol_name)}\s*\("`, `root` resolved. symbol_name is `re.escape`'d and cannot start with `-` in the argv slot (prefixed by `\b`). argv list, no shell. **SAFE.**

---

## 4. Markup / posted-content audit (CWE-79)

### 4.1 `issues_render.py` — ESCAPED reference
- `_sanitize_for_issue_body` (line 104) HTML-escapes (`html.escape`) AND backslash-escapes markdown metachars (`\ ` \` `[` `]`) on every attacker-influenced Finding field (title, cwe, location, root_cause, data_flow, exploit_*, fix_strategy, severity_rationale) before they land in the issue-body table. Machine markers deliberately unsanitized but are agent-derived. Clean-scan URL slot percent-encodes `(`/`)`. **SAFE.**

### 4.2 `verify_post.py` — verdict/archival comment bodies NOT escaped
- sink: `post_comment(client, host, ref, body)` where `body = _render_verdict_comment(issue_comment_md)` (LLM verdict narrative, developer-influenceable) and `_ARCHIVAL_HEADER + original_body` (reconstructed original issue body).
- neither field is HTML/markdown-escaped; posted verbatim under the agent identity.
- mitigations present: a server-owned attribution **banner** frames the narrative as untrusted developer input (documented VULN-008/CWE-290); the narrative is a full markdown comment body (not a constrained table cell), so escaping would corrupt intended formatting.
- **verdict: DESIGN-INTENT (residual).** Unescaped markdown/HTML can render, but the content is framed-untrusted first-party/developer text under the agent's own comment, and the accepted residual is documented. Lower severity than an unescaped attacker field in an operator-attributed structured body. Flag if the trust model tightens.

### 4.3 `vulnhunter_fix/delivery.py::render_residual_risk_section`
- `bullets = "\n".join(f"- {entry}" for entry in residual_vectors)` interpolated raw into the PR body; `render_pr_body_with_residuals` appends to `base_body`.
- `residual_vectors` originate from the fix skill's own LLM output (first-party), gated by `check_hand_wave` / tier-consistency guards — not attacker-supplied repo/issue text.
- **verdict: DESIGN-INTENT.** First-party content; no external attacker field reaches the body unescaped.

---

## 5. Path-construction / destructive-FS audit (CWE-22)

| sink | file:line | attacker-derived segment | containment/traversal guard | verdict |
|---|---|---|---|---|
| `shutil.rmtree(target)` + clone dest | clone.py:81/88 | repo-URL last segment | `_derive_repo_name` regex-scrubs to `[A-Za-z0-9._-]`→`_`; joined under resolved `base` | SAFE |
| clone subdir | verify.py:1011 `_sanitize_clone_subdir` | repo_hint (attacker comment) | strips all non-`[A-Za-z0-9-_]` (incl. `.`), rejects dot-only, SHA fallback — blocks `..` | SAFE |
| `rmtree(target)` + `copytree` | verify_resolve.py:249-252 | `results_dir_name` (issue marker) | relies on upstream `verify_extract._RE_RESULTS_DIR` (VULN-004) to reject `..`/`/`; join under agent-owned `destination_dir` | DESIGN-INTENT (guard is upstream, documented) |
| `owner_dir.rglob(results_dir_name)` | issues_remote_report.py:247 | `results_dir_name` | pattern bounded to `owner_dir` subtree, filtered by `p.is_dir() and p.name == results_dir_name` | SAFE (name-equality, subtree-bounded) |
| `rglob("*VULNHUNT_RESULTS*")` | issues_remote_report.py:142 | none (static glob) | — | SAFE |
| audit file writes | audit.py:339 `os.open(...,0o600)` | config paths | dir 0o700 / file 0o600; not attacker-pathed | SAFE |

- Note on the verify_resolve.py row: destructive `rmtree`+`copytree` on a path whose leaf is the issue-body `results_dir_name` marker is safe **only** if `_RE_RESULTS_DIR` runs before `stage_report`. The code comments assert it does (VULN-004); no independent containment (`is_relative_to`) is re-checked at the sink. Belt-and-suspenders `is_relative_to(destination_dir)` would harden it. Not a live CANDIDATE given the documented upstream guard.

---

## 6. Prompt-injection audit (data-to-instruction)

Ranked by framing strength (strongest first):

1. **`verify.py` pre-flight + `verify_extract.py`** — attacker GitHub **comments** → Haiku/skill. Strongest: nonce-style boundary neutralization. `_neutralize_preflight_body` (verify.py:966) substitutes the literal `----- BEGIN/END COMMENTS -----` markers inside user content; `verify_extract._neutralize_markers` substitutes `vulnhunt-fix-verify` and wraps user text in fixed `BEGIN/END UNTRUSTED USER CONTENT` markers. **DESIGN-INTENT (well-framed).**
2. **`issues_extract.py:200`** — scan `README.md` → Haiku extractor, plain `----- BEGIN/END REPORT -----` markers, no neutralization. Feeder is the trusted first-party scan output (not attacker text directly), though scanned-repo content can influence it. Moderate framing. **DESIGN-INTENT.**
3. **`harness/local_harness/benchmark/judge.py:74`** — scanned-repo `results_report` (README) interpolated into the judge prompt with only plain `---` separators; **no marker neutralization**. `subprocess.run(["claude","-p",prompt,...])`. **CANDIDATE (weak-framed) / DESIGN-INTENT-benchmark.** Attacker-controlled scanned-repo text could steer the judge, but the judge only produces benchmark detection scores (no security/authz decision) and the harness is operator-run benchmark tooling. Weakest-framed untrusted-into-prompt sink in the tree.
4. **`harness/local_harness/benchmark/analyze_misses.py:255`** — finding/evidence text into an agentic diagnostic `claude -p` (tools: Read/grep/etc.), plain markers. Benchmark-only; **DESIGN-INTENT-benchmark (weak).**
5. **`harness/local_harness/scan.py:206`** — `folder_path` into a `/vulnhunt <path>` prompt; operator-supplied path, not untrusted text. SAFE.

- argv note for 3-5: `claude -p prompt` passes the whole prompt as one list element (no shell), so this is prompt-injection (data-to-instruction), not shell/argv injection.

---

## 7. Secret-handling audit (CWE-532/CWE-200)

- **`audit.py`** — every string value passes `_url.redact` before JSONL write (`_clean`, line 367); files created `0o600`, dir `0o700`. Redaction is pattern-based over enumerated token prefixes (`ghp_`,`gho_`,`ghu_`,`ghs_`,`ghr_`,`github_pat_`,`sk-ant-`) + basic-auth/bearer/query forms. Documented residual (VULN-012): a novel secret format not in the pass-list would pass through. **DESIGN-INTENT (documented residual).**
- **`runner.py:547`** — `logger.debug("Token forwarded to SDK: %s...%s (len=%d)", token[:8], token[-4:], len)`. Partial token disclosure (first 8 + last 4 chars + length). Guarded: emitted only at DEBUG, with an explicit "keep out of INFO / reveals JWT header bytes" comment. **DESIGN-INTENT / low (CWE-532 residual).** Consider truncating to a non-reversible fingerprint if DEBUG logs are ever shipped.
- **`build_settings.py:98/110`** — `ANTHROPIC_AUTH_TOKEN` / `ANTHROPIC_API_KEY` placed in the settings JSON returned by `build_claude_settings`, passed to `ClaudeAgentOptions(settings=...)`. Not logged anywhere in-repo (grep of `settings_json`/`build_claude_settings` shows construction + SDK handoff only). OTEL block sets `OTEL_LOG_USER_PROMPTS=1`/`OTEL_LOG_TOOL_CONTENT=1` — logs prompts/tool content (repo + README text), not credentials. **SAFE (in-repo); telemetry prompt-logging is by design.**
- **`auth.py:99`** — `AuthTokenError(f"...{response.status_code} - {response.text}")` on non-200; `client_secret` is in the request body, not echoed by a well-behaved endpoint. Low residual if the endpoint reflects the request. **DESIGN-INTENT / low.**
- **`publish.py` / `issues_remote_report.py`** — git stderr and command argv are run through `redact` before landing in exception messages (`_run`, publish.py:179-181, issues_remote_report.py:73). `remote set-url origin` in clone.py:149 scrubs the injected token from `.git/config` post-clone. **SAFE.**

---

## Summary

No high-confidence exploitable CANDIDATE in first-party **production** code: every attacker-reachable credential injection, destructive-FS path, and posted issue body is gated (host+path token scoping, filename sanitization, HTML/markdown escaping) or is a documented accepted residual.

Items worth follow-up (all currently non-exploitable given feeders / documented guards):
- **harness/local_harness/clone.py** (§3.2): missing `--`/leading-dash git guard that `agent/clone.py` has — CWE-88 latent if benchmark URLs ever become externally sourced.
- **harness judge.py / analyze_misses.py** (§6.3-6.4): weakest prompt-injection framing (scanned-repo text into `claude -p`, no marker neutralization) — benchmark tooling only.
- **verify_post.py** (§4.2): verdict/archival comment bodies posted unescaped — mitigated by untrusted-content banner; documented VULN-008 residual.
- **verify_resolve.stage_report** (§5): destructive `rmtree`+`copytree` on the issue-marker `results_dir_name` leaf relies on an upstream regex guard rather than a sink-side `is_relative_to` containment check.
- **runner.py:547** (§7): DEBUG-only partial-token log.
