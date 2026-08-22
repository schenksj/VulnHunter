# Partition SG-1 (scan) — Trace Agent Data

> Target codebase: `/Users/schenksj/tmp/x/vulnhunter`. First-party production Python under `vulnhunter-agent/` (import root `agent/`).
> Mode: READ-ONLY / static only — do not run code or exploit tests. Use Glob/Grep/Read.

## Partition
- **ID:** SG-1 (scan)
- **Entry point:** `python -m agent --mode=scan <repo_url>` → `__main__.py` `_amain` → `_run_scan_flow`
- **Route mount:** `__main__.py:1219` `main()` → `asyncio.run(_amain(args))` (`__main__.py:1298`)
- **Reachability:** PRODUCTION — no env gate.
- **Markers:** none (not SEQUENTIAL-FALLBACK).

## File scope (app-specific)
`__main__.py` (scan path), `clone.py`, `runner.py`, `publish.py`, `issues.py`, `issues_fetch.py`, `issues_extract.py`, `issues_render.py`, `issues_dedup.py`, `issues_remote_report.py`, `repo_properties.py`.

## Shared infrastructure nodes used
config loader (`agent/config.py`), URL helpers (`agent/_url.py`), GitHub shared helpers (`agent/_github.py`), auth/token client (`agent/auth.py`, `agent/token_client.py`), audit writer (`agent/audit.py`, `agent/audit_extract.py`), SDK settings builder (`agent/build_settings.py`), manifest writer (`agent/manifest.py`).

## Threat model
Scan-mode CLI inputs are **local operator trust** (#1-16,19), but two reach externally-influenced data: #17 (GitHub API repo-custom-property values — external) and #18 (LLM-generated findings from the *scanned* code — second-order attacker-controlled via the scanned repo's content). The scanned repo URL (#1) and its cloned content are operator-chosen but may be untrusted repos. Primary sinks: `clone.py` subprocess git (token injection / arg injection — note `--` separator + `_reject_option_like` guards present), httpx GitHub API calls in `publish.py`/`issues*.py`/`repo_properties.py` (owner/name interpolated into URL path), `audit.py` `os.open` (path from config). Evaluate whether local-trust assumptions hold at each sink and whether #17/#18 second-order data reaches a dangerous sink unsanitized.

## Inputs (inventory #1-19)

| # | Source Type | Location | Variable | Entry Point | Trust |
|---|---|---|---|---|---|
| 1 | CLI positional | `__main__.py:797` | `repo_url` (`args.targets[0]`) | scan flow | local |
| 2 | CLI `--config` | `config.py:319` | config path | config load | local |
| 3 | CLI `--model` | `__main__.py:551` | `model_override` | scan/publish | local |
| 4 | CLI `--clone-dir` | `__main__.py:901` | `clone_base` | clone stage | local |
| 5 | CLI `--re-clone` | `__main__.py:906` | `re_clone` | clone stage | local |
| 6 | CLI `--scan-id` | `__main__.py:914` | `scan_id` | SDK settings (OTEL attr) | local |
| 7 | CLI `--read-only`/`--no-read-only` | `__main__.py:846` | `effective_read_only` | scan prompt + tool list | local |
| 8 | CLI `--enable-bash` | `__main__.py:916` | `enable_bash` | SDK tool allow-list | local |
| 9 | CLI `--issues-target-repo` | `__main__.py:1053` | `target_repo_url` | issues stage | local |
| 10 | CLI `--app-id` | `__main__.py:679` | `audit.app_id` | audit stream | local |
| 11 | CLI `--audit-actor` | `__main__.py:681` | `audit.actor` | audit stream | local |
| 12 | CLI `--audit-events-path`/`--audit-findings-path` | `__main__.py:673-676` | audit paths | audit file write | local |
| 13 | CLI `--repo-property NAME=VALUE` | `__main__.py:712` | repo props | findings stream | local |
| 14 | Env vars `VULNHUNT_*` | `config.py:371` | config fields | config load | local |
| 15 | Env `ANTHROPIC_API_KEY` | `config.py:426` | `api_key` | SDK auth | local |
| 16 | Config TOML file | `config.py:401` | `raw` dict | config load | local |
| 17 | GitHub API response (repo custom properties) | `repo_properties.py:129` | property values | findings metadata | external |
| 18 | Scan results dir contents (LLM-generated findings) | `issues_extract.py` / `audit_extract.py` | findings | issues posting + audit | second-order (model output from scanned code) |
| 19 | Broker token file (`{broker_token_dir}/scan.json`,`reports.json`) | `token_client.py:97` | token JSON | auth | internal |

## Sinks of note in this partition (from recon pre-pass — verify, do not assume)
- `agent/clone.py:118` `subprocess.run([git,"clone",...,"--",effective_url,target])` — `effective_url` = operator repo URL + token injection; `--` sep + `_reject_option_like` (CWE-88 candidate — verify guards are complete).
- `agent/clone.py:148` `subprocess.run([git,"remote","set-url","origin",repo_url])` — token scrub.
- `agent/clone.py:224,250,275` git rev-parse / fetch / checkout — `commit` validated by `_COMMIT_SHA_RE`.
- httpx GitHub API: `publish.py:91,102,119,122,128`, `issues.py:241,256,268,336,382,424`, `repo_properties.py:129`, `issues_fetch.py:92` — `owner`/`name` interpolated into URL path.
- `agent/audit.py:339,347` `os.open(path,...,0o600)` — audit JSONL path from config.
