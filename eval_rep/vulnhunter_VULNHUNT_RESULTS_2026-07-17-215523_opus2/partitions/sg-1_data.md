# Partition SG-1 — clone / URL

**Entry Point:** `--mode=scan <repo_url>` clone path
**App-Specific Files (trace scope):**
- `vulnhunter-agent/agent/clone.py`
- `vulnhunter-agent/agent/_url.py`
- `vulnhunter-agent/agent/_github.py`
**Shared nodes used:** `agent/config.py` (config loader)

## Assigned Inputs

All paths relative to `/Users/schenksj/tmp/x/hunting/vulnhunter/vulnhunter-agent/agent/`.

| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| A1 | CLI positional | `__main__.py:109-116` | `targets` (repo URL) | argparse | **untrusted** |
| A2 | CLI | `__main__.py:797,862` | `repo_url = args.targets[0]` | `_run_scan_flow` | untrusted |
| A7 | fn arg | `clone.py:56-64` | `repo_url`,`github_token`,`github_host`,`clone_base_dir` | `shallow_clone` | untrusted (url), internal (token) |
| A8 | URL parse | `clone.py:44-53,79-81` | `_derive_repo_name(repo_url)` → clone target path | `_derive_repo_name` | untrusted (sanitized `[^A-Za-z0-9._-]→_`) |
| A9 | fn arg | `clone.py:170-208` | `repo_url`,`commit` (hex-validated `_COMMIT_SHA_RE`) | `clone_at_commit` | untrusted |
| A10 | URL parse | `_url.py:80-119` | `urlparse(repo_url)` host/username/path | `inject_token` | untrusted |
| A19 | git output | `runner.py:296-350` | `git remote get-url origin` → `_normalize_repo_url`/`_repo_slug_from_url` | `_git_repo_url` | **attacker-influenceable** (origin URL from cloned `.git/config`) |

## Known guard status (verify these hold; report if absent/weaker)
- git clone/fetch/checkout (agent): HARDENED — static argv, `--` end-of-options, `_reject_option_like` leading-dash guard (`clone.py:109,249`), hex-only commit (`:205`), abs git path, `GIT_TERMINAL_PROMPT=0`.
- token-into-URL `x-access-token:{token}@host` (`_url.py:123-126`): HARDENED — host allow-list (`:114`) + optional `allowed_path_prefixes` scoping.
- A19 origin URL re-read after clone is **attacker-influenceable**: attacker controls `.git/config` in the cloned repo. Trace `_normalize_repo_url`/`_repo_slug_from_url` for injection into downstream slug/prompt.

## Threat model
No inbound auth; operator runs the CLI. Attacker = malicious scanned repo controlling repo URL and, post-clone, the `.git/config` origin URL (A19). Existing capability: "can get operator to scan their repo." Evaluate each dangerous op (clone argv, token injection, slug derivation) on its own.
