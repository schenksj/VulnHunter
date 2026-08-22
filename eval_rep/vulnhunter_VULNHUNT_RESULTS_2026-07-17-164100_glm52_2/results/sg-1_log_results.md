# SG-1 LOG Trace Results

**Class group**: race conditions, cache isolation, credential scope, resource exhaustion, prototype pollution, crypto issues, integer overflow, deserialization.
**Entry point**: `--mode=scan` (production, no env gate).
**Codebase language**: Python (prototype pollution N/A; no pickle/yaml.load deserialization sinks present).

## Input Dispositions

### Input #1: `args.targets[0]` (repo URL) — `__main__.py:109`
- **LOG sinks reached**: `inject_token` (credential scope) at `clone.py:98` → `_url.py:80`.
  - `shallow_clone` (`__main__.py:902`) calls `inject_token(repo_url, github_token, github_host, allowed_path_prefixes=None)`. `None` means attach-on-host-match with no path restriction — the documented behavior for the operator-supplied target repo.
  - Host-match defense (`_url.py:114`) prevents token attachment to any URL whose hostname differs from `config.github.host`. Existing-credentials guard (`_url.py:110`) blocks userinfo-bearing URLs (`https://github.com@attacker.com/...` → hostname is `attacker.com`, no match, no token). Token is scrubbed from `.git/config` post-clone (`clone.py:148`).
  - Port trick (`https://github.com:<port>/...`) passes host-match, but the connection target remains `github.com` — the attacker cannot receive traffic on GitHub's ports. No credential leak in the code.
  - **DESIGN-INTENT** (LOG credential scope): operator-supplied target repo is designed to receive the token; host-match + existing-creds + scrub defenses are intact and context-matched.
- **Non-LOG sinks**: `subprocess.run([git,"clone","--",effective_url,...])` (`clone.py:118`) — argv injection (INJ); `_derive_repo_name`→`shutil.rmtree`/`Path` (`clone.py:81,88,126,133`) — path traversal (NAV).
  - **CROSS-CLASS** (input #1, clone.py:118, suspected class: INJ/CWE-88)
  - **CROSS-CLASS** (input #1, clone.py:88/126/133, suspected class: NAV/CWE-22)

### Input #5: `args.clone_dir` — `__main__.py:131`
- Flows to `clone_base = args.clone_dir or config.scan.clone_base_dir` (`__main__.py:901`) → `shallow_clone(..., clone_base, ...)` → `Path(clone_base_dir).expanduser().resolve()` (`clone.py:79`) and `shutil.rmtree(target)` (`clone.py:88`).
- **NO-MATCH** (input #5): reaches filesystem path sinks (NAV/path-traversal), no LOG-class sink (no crypto, race, resource exhaustion, credential-scope, or integer-overflow sink on this value).
- **CROSS-CLASS** (input #5, clone.py:79/88, suspected class: NAV/CWE-22) — operator config; low trust.

### Input #6: `args.re_clone` — `__main__.py:136`
- Boolean flag → `shallow_clone(..., re_clone=args.re_clone, ...)`. Gates the check-then-act on `target.exists()` (`clone.py:83-88`).
- **Race condition analysis**: `if target.exists(): if not re_clone: return; shutil.rmtree(target)` is a TOCTOU on the local filesystem. However: (a) the attacker does not control the target path (derived from repo URL via `_derive_repo_name` regex-sanitized at `clone.py:52` + operator clone_base); (b) exploitation requires two concurrent operator-initiated scans targeting the same derived path within the race window — not an attacker-driven concurrent-request scenario; (c) local-execution tool, no multi-tenant request surface. No security invariant is violated by an external attacker via this flag.
- **NO-MATCH** (input #6): no LOG-class sink reached with attacker exploitability.

### Input #8: `args.issues_target_repo` — `__main__.py:197`
- Flows to `target_repo_url = args.issues_target_repo or config.issues.target_repo or repo_url` (`__main__.py:1053`) → `post_issues(..., target_repo_url, ...)` → `parse_owner_repo(target_repo_url)` (`issues.py:294,932`) → `f"{api}/repos/{owner}/{name}/..."` URL construction (`issues.py:241,255,267,335,381,423`).
- **LOG sinks reached**: none. `BrokerTokenAuth("scan", config)` (`issues.py:301,940`) attaches the token via `Authorization: Bearer` header to `api_base(config.github.host)` — token scoping is by configured host, not influenced by owner/name. No credential-scope issue: owner/name shape the URL path but the token destination host is fixed.
- **NO-MATCH** (input #8): no LOG-class sink. URL construction with operator-config-derived owner/name is a NAV/SSRF concern.
- **CROSS-CLASS** (input #8, issues.py:241/335, suspected class: NAV/CWE-918) — operator config, low trust.

### Input #11: `args.enable_bash` — `__main__.py:237`
- Boolean CLI flag → `run_vulnhunt(..., enable_bash=args.enable_bash, ...)` → `effective_tools.append("Bash")` (`runner.py:645`) → `ClaudeAgentOptions(tools=..., allowed_tools=...)` (`runner.py:680-702`). CLI-only (no config-file knob). Paired with `--no-read-only` enforced at `__main__.py:1252-1265` and `__main__.py:847-858`.
- **NO-MATCH** (input #11): this is a tool-permission policy flag, not a LOG-class sink (no race, cache, crypto, resource-exhaustion, or integer-overflow sink). It is a security-control toggle, design-intent (operator opt-in for code execution).

### Input #12: `args.read_only` (`--read-only`/`--no-read-only`) — `__main__.py:219`
- Boolean flag → `effective_read_only` (`__main__.py:846`) → `run_vulnhunt(..., read_only=..., ...)` → prompt suffix (`runner.py:168`) and `enable_bash` pairing invariant. Default True (read-only) when omitted.
- **NO-MATCH** (input #12): prompt/policy control, not a LOG-class sink.

### Input #19: second-order GitHub API JSON (`owner_type`/repo existence) — `publish.py:91,102,108`
- `ensure_destination_repo` (`publish.py:60`): `client.get(f"{api}/repos/{owner}/{name}")` (line 91), `owner_resp = client.get(f"{api}/users/{owner}")` (line 102), `owner_type = owner_resp.json().get("type")` (line 108).
- owner/name come from `parse_owner_repo(publish.destination_repo)` — **config**, not attacker. `owner_type` is a trusted GitHub API response (second-order, but GitHub is the trusted source).
- **Logic-flaw analysis**: branches on `owner_type == "Organization"` → `/orgs/{owner}/repos`; `== "User"` → `/user/repos` with identity check `me.json().get("login") == owner` (line 123); `else` → raises `PublishError` (fails closed for unknown type, line 130). Per-branch consistency holds; no over-permissioning. `json.loads` is safe (not a deserialization sink).
- **NO-MATCH** (input #19): no LOG-class sink. Trusted source, fails closed, safe JSON parsing.

### Input #23: second-order scanned repo file content — `runner.py:656` (prompt)
- Clone dir contains attacker-controlled repo content. `_build_vulnhunt_prompt(clone_dir, ...)` (`runner.py:656`) passes `clone_path` (a Path) into the prompt; `ClaudeAgentOptions(cwd=str(clone_dir))` (`runner.py:694`). The model reads repo files via tools (Read/Glob/Grep/Write/Edit per `runner.py:644`).
- **LOG sinks reached (resource exhaustion)**: none in the agent code. The agent does not allocate based on repo content size; the SDK's context window + autocompact (`build_settings.py:76`) bounds memory. Tool reads (Read default 2000 lines, Grep/Glob head_limits) are SDK-bounded, not unbounded allocations from input size.
- **LOG sinks reached (ReDoS)**: `_extract_json_block` (`_llm.py:203`) is invoked on LLM output (influenced by repo content via prompt injection). The brace-walker is O(n) linear (no catastrophic backtracking); the code-fence regex `re.search(r"```(?:json)?\s*(.*?)\s*```", text, re.DOTALL)` uses a lazy `.*?` (linear). No nested quantifiers. No ReDoS.
- **LOG sinks reached (deserialization)**: `json.loads(block)` (`_llm.py:450`) on LLM output — Python `json.loads` is safe (no object instantiation). No `pickle`/`yaml.load`/`unserialize`.
- **NO-MATCH** (input #23) for LOG class group.
- **CROSS-CLASS** (input #23, runner.py:656/680-702, suspected class: INJ/CWE-prompt-injection) — repo content reaching the LLM prompt is a prompt-injection concern, not LOG.

### Input #25: second-order owner/name from URL — `_github.py:35` (`parse_owner_repo`)
- `parse_owner_repo` extracts (owner, name) from a repo URL. Consumed by `publish.py:76` (from `publish.destination_repo`, config) and `issues.py:294,932` (from `target_repo_url`, operator config/repo_url).
- **LOG sinks reached**: none. owner/name shape URL paths (`f"{api}/repos/{owner}/{name}/..."`) — a NAV/SSRF concern. No crypto, race, resource-exhaustion, credential-scope, or integer-overflow sink.
- **NO-MATCH** (input #25) for LOG class group.
- **CROSS-CLASS** (input #25, issues.py:241/335 + publish.py:91/102/119, suspected class: NAV/CWE-918).

## Absent-Input Analysis (Conditional Validation Bypass)

Checked each input that gates a security-critical block:

- **#1 repo_url** (required positional): omitted → argparse errors ("required"). Fails closed.
- **#5 clone_dir** (optional): omitted → falls back to `config.scan.clone_base_dir`. No security check bypassed.
- **#6 re_clone** (optional, default False): omitted → no rmtree, reuses existing clone. Fails closed.
- **#8 issues_target_repo** (optional): omitted → falls back to `config.issues.target_repo` then `repo_url`. No auth check skipped; `BrokerTokenAuth` still attaches per-request.
- **#11 enable_bash** (default False): omitted → Bash stripped from tool list (`runner.py:644`). Fails closed (no code execution).
- **#12 read_only** (default None → True): omitted → read-only scan. Fails closed.
- **#19/#23/#25** (second-order): not gating inputs; absent-omission N/A.

**Preflight auth** (`_preflight_standalone_tokens`, `__main__.py:523`) runs unconditionally based on resolved stage flags (`scan`/`publish`/`issues`) when `not config.github.broker_token_dir` — not gated on input presence. Token-missing → raises `PreflightError`. Fails closed.

**No Conditional Validation Bypass findings.**

## Crypto / TLS Spot Checks

- **Hardcoded secrets**: none in scanned files. Defaults (`commit_author_email`, `app_id="NA"`, `actor="vulnhunter-agent"`) are not secrets.
- **Weak algorithms**: no MD5/SHA1/DES/RC4 usage for security purposes.
- **Insecure random**: no `random.*` used for security tokens.
- **TLS validation** (`auth.py:37` `resolve_verify`): returns `tls.ssl_cert_path` (if set) or `True` (system trust). No `verify=False` anywhere. `build_settings.py:88` sets `NODE_TLS_REJECT_UNAUTHORIZED=""` (empty string, NOT `"0"`) — this **clears** any inherited disabling value; Node.js only disables TLS on the exact string `"0"`. This is a defense, not a vuln.
- **`redact()` (`_url.py:28`)**: CWE-532 defense applied at all log/error sites (`clone.py:90,128,135,159,163,269,287`; `publish.py:179,181,250,274,312,384`). Pattern-based with a documented residual-risk note (line 45-47) for novel token formats — a defense limitation, not a sink reachable by my assigned inputs.

## Summary

| # | LOG Disposition | CROSS-CLASS |
|---|---|---|
| 1 | DESIGN-INTENT (inject_token credential scoping: operator target, host-match + scrub intact) | INJ (clone.py:118); NAV (clone.py:88/126/133) |
| 5 | NO-MATCH | NAV (clone.py:79/88) |
| 6 | NO-MATCH | — |
| 8 | NO-MATCH | NAV (issues.py:241/335) |
| 11 | NO-MATCH | — |
| 12 | NO-MATCH | — |
| 19 | NO-MATCH | — |
| 23 | NO-MATCH | INJ prompt-injection (runner.py:656/680-702) |
| 25 | NO-MATCH | NAV (issues.py:241/335, publish.py:91/102/119) |

**No LOG-class CANDIDATE findings.** All LOG-class sinks reached (inject_token credential scoping, redaction, JSON parsing, retry/race patterns) are either design-intent features, well-defended, or operate on trusted/operator-controlled values. No unbounded resource-exhaustion sink, no ReDoS, no weak crypto, no TLS-validation bypass, no integer overflow on attacker-controlled arithmetic, no deserialization of untrusted bytes, no prototype-pollution-merge sink (Python). Absent-input analysis yielded no Conditional Validation Bypass.
