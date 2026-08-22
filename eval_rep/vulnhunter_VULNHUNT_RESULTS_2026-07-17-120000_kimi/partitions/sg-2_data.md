# SG-2 Data — Agent verify mode

## Inputs

| # | Source type | Location | Variable | Entry point | Trust level | Notes |
|---|---|---|---|---|---|---|
| 2 | CLI positional issue URLs | `agent/__main__.py:110` | `args.targets` | `python -m agent --mode=verify <issue-url> ...` | unauthenticated* | Parsed by `ghv.parse_issue_url`; drive verify flow. |
| 3 | CLI `--config` path | `agent/__main__.py:118` | `args.config` | both modes | privileged | Loaded by `load_config`; controls tokens, allowed hosts, tool lists, verify aliases. |
| 4 | CLI `--model` | `agent/__main__.py:123` | `args.model` | both modes | privileged | Flows to SDK model selection and `_model_tag`. |
| 6 | CLI `--scratch-dir` | `agent/__main__.py:260` | `args.scratch_dir` | verify mode | privileged | Overrides `verify.scratch_base_dir`. |
| 13 | TOML config values | `agent/config.py` | `AgentConfig.*` | both modes | privileged | Controls tokens, `publish.destination_repo`, `verify.allowed_hosts`, `verify.repo_aliases`, `scan.allowed_tools`, TLS verify mode. |
| 14 | Environment variables | `agent/config.py` | `VULNHUNT_*` | both modes | privileged | Override config values. |
| 15 | Broker token files | `agent/token_client.py` | token files | both modes | privileged | Read from `github.broker_token_dir`. |
| 16 | GitHub issue body markers | `agent/verify_extract.py` | `results_dir`, `finding_id`, `vulnfix_key` | `--mode=verify` | unauthenticated* | Parsed from issue body; used to download report, build kickoff prompt. |
| 17 | GitHub issue comments | `agent/verify.py` | `comments`, `events` | `--mode=verify` | unauthenticated* | Fed to cross-repo reference extractor and to verifier skill. |
| 18 | Developer `repo_hint` in comments | `agent/verify_refs.py`, `verify_resolve.py` | `hint` | `--mode=verify` pre-flight | unauthenticated* | Resolved against `verify.allowed_hosts` / `verify.repo_aliases`; drives additional clones. |

## Entry Points

`python -m agent --mode=verify`

## App-Specific Files

- `agent/__main__.py`
- `agent/verify.py`
- `agent/verify_extract.py`
- `agent/verify_resolve.py`
- `agent/verify_runner.py`
- `agent/verify_post.py`
- `agent/_github_verify.py`
- `agent/_body_reconstruct.py`
- `agent/clone.py`
- `agent/verify_refs.py`

## Shared Infrastructure Nodes Used

- config (`agent/config.py`)
- auth / token_client (`agent/auth.py`, `agent/token_client.py`)
- _url helpers (`agent/_url.py`)
- _github helpers (`agent/_github.py`)
- audit writer (`agent/audit.py`)
- _stream_events (`agent/_stream_events.py`)

## Threat Model

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization | Attacker profile |
|---|---|---|---|---|
| `--mode=verify` | `agent/__main__.py:1097` → `verify.run_verify` | GitHub token checked during issue fetch and clone | NONE — all issues supplied on CLI are processed | Any party with CLI access and valid scan token. |

| Entry-point group | Attacker controls | Attacker does NOT control | Existing attacker capabilities |
|---|---|---|---|
| `--mode=verify` | #2 issue URLs, #16–#18 issue body markers/comments, #3–#14 config/CLI | Token secrets, broker key, target repo commit unless `--commit` specified | Can trigger clone of target repo + arbitrary additional repos if aliased/allow-listed; influence verifier prompt via comments. |
