# SG-1 LOG (Logic/Crypto) Results — App 1 vulnhunter-agent

Class focus: race conditions, cache isolation, credential scope, resource
exhaustion, prototype pollution, crypto, integer overflow.
Scope note: single CLI invocation, no inbound listener, no concurrent request
handling → structural race/cache-isolation surface is absent by design.

## Per-input dispositions

| # | Input | Disposition | Reason |
|---|-------|-------------|--------|
| 1 | repo_url (CLI) | NO-MATCH (LOG) | Clone target; `_reject_option_like` + `--` guard (CWE-88 is INJ). No LOG sink. |
| 3 | args.* CLI flags | SAFE | Operator-controlled (trust O), not attacker. |
| 4 | repo_url→dirname | SAFE | `_derive_repo_name` restricts to `[A-Za-z0-9._-]`; no LOG sink. |
| 5 | README→Haiku extractor | DESIGN-INTENT | Unbounded `readme.read_text()` fed to LLM, but scanning the attacker repo is the app's purpose; cost is operator's, model enforces token limits. Prompt-injection framing = CWE-1427 (not LOG). |
| 6 | poc/exploit_tests filenames | SAFE | `_VULN_FILE_RE` `\d+` → `int()`→`%03d`; Python bigint, no integer overflow. |
| 7 | `_find_results_dir` | SAFE | mtime dir selection; no LOG sink. |
| 8 | LLM Finding fields | CROSS-CLASS (INJ, CWE-79) | `vulnfix_key` = sha256 (non-security hash, fine). But `f.id`/`results_dir_name`/`scan_date` land in issue body UNSANITIZED at issues_render.py:155-160 while sibling fields are HTML+markdown escaped. Markdown/HTML injection → INJ. |
| 9 | git metadata (`remote get-url`,…) | SAFE | Static argv; `_normalize_repo_url` strips userinfo; no LOG sink. |
| 18 | repo custom properties | SAFE | Opt-in config map, blank-on-failure; `_stringify` only; no LOG sink. |
| 19 | open issues → dedup | SAFE | Bounded: `max_open_issues` cap, 4000-char body truncation, budget chunking, nonce data-envelope. No resource-exhaustion / no LOG sink. |
| 20 | config + env (VULNHUNT_*) | NO-MATCH | See note below — config.py:783 is a SyntaxError (functional bug), not a LOG vuln. |
| 21 | broker token files scan/reports.json | SAFE | `json.loads` (safe deser); reads `token` str field only. |
| 22 | --commit SHA | SAFE | `_COMMIT_SHA_RE ^[0-9a-f]{7,40}$` + option guard. |

## Notes (not LOG vulnerabilities)

- **config.py:775-783** — `token_path_prefixes=tuple(... if str(p).strip()` is
  missing its closing `)`; `ast.parse` fails with `SyntaxError` at line 783. This
  breaks module import entirely — it does NOT "disable token scoping" at runtime
  (nothing runs). Functional defect, not an exploitable LOG finding.
- **Crypto review clean**: sha256 used only as idempotency key (non-security);
  `secrets` for nonces; `resolve_verify` defaults `verify=True`; no MD5/SHA1
  for security, no `verify=False`, no pickle/yaml.load/eval. No CWE-295/327/502.
- **Credential scope** (`_url.inject_token`): host-matched + optional
  `allowed_path_prefixes` (CWE-441 guard). Target-repo clone passes `None`
  (trusted operator repo) — Gate 0 intended. No over-permissioning.

## Confirmed LOG candidates: NONE
