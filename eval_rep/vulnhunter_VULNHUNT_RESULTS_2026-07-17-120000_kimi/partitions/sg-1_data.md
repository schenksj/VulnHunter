# SG-1 Data — Agent scan mode

## Inputs

| # | Source type | Location | Variable | Entry point | Trust level | Notes |
|---|---|---|---|---|---|---|
| 1 | CLI positional repo URL | `agent/__main__.py:110` | `args.targets[0]` | `python -m agent --mode=scan <repo-url>` | unauthenticated* | Drives `shallow_clone`, `publish_results`, issues posting, audit repo slug. |
| 3 | CLI `--config` path | `agent/__main__.py:118` | `args.config` | both modes | privileged | Loaded by `load_config`; controls tokens, allowed hosts, tool lists, verify aliases. |
| 4 | CLI `--model` | `agent/__main__.py:123` | `args.model` | both modes | privileged | Flows to SDK model selection and `_model_tag`. |
| 5 | CLI `--clone-dir` | `agent/__main__.py:132` | `args.clone_dir` | scan mode | privileged | Overrides `scan.clone_base_dir`. |
| 7 | CLI `--scan-id` | `agent/__main__.py:142` | `args.scan_id` | scan mode | privileged | Embedded in OTEL/SDK resource attributes. |
| 9 | CLI `--audit-events-path` | `agent/__main__.py:318` | `args.audit_events_path` | both modes | privileged | Audit file path override. |
| 10 | CLI `--audit-findings-path` | `agent/__main__.py:324` | `args.audit_findings_path` | both modes | privileged | Audit file path override. |
| 11 | CLI `--app-id`, `--audit-actor` | `agent/__main__.py:343`, `349` | `args.app_id`, `args.audit_actor` | both modes | privileged | Audit metadata fields. |
| 12 | CLI `--repo-property NAME=VALUE` | `agent/__main__.py:364` | `args.repo_property` | both modes | privileged | Arbitrary key/value pairs injected into findings stream. |
| 13 | TOML config values | `agent/config.py` | `AgentConfig.*` | both modes | privileged | Controls tokens, `publish.destination_repo`, `verify.allowed_hosts`, `verify.repo_aliases`, `scan.allowed_tools`, TLS verify mode. |
| 14 | Environment variables | `agent/config.py` | `VULNHUNT_*` | both modes | privileged | Override config values. |
| 15 | Broker token files | `agent/token_client.py` | token files | both modes | privileged | Read from `github.broker_token_dir`. |

## Entry Points

`python -m agent --mode=scan`

## App-Specific Files

- `agent/__main__.py`
- `agent/clone.py`
- `agent/runner.py`
- `agent/publish.py`
- `agent/issues_extract.py`
- `agent/issues.py`
- `agent/issues_remote_report.py`
- `agent/repo_properties.py`
- `agent/issues_render.py`
- `agent/manifest.py`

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
| `--mode=scan` | `agent/__main__.py:808` — `_preflight_standalone_tokens` validates required tokens | GitHub token checked against `/installation/repositories` | NONE | Any party with CLI access; if tokens are valid, they operate as the GitHub identity the tokens represent. |

| Entry-point group | Attacker controls | Attacker does NOT control | Existing attacker capabilities |
|---|---|---|---|
| `--mode=scan` | #1 repo URL, #3–#14 config/CLI overrides, #13 TOML values, #14 env values | GitHub token secrets, broker private key, model host endpoint (unless `--model` used) | Can clone arbitrary git URLs, run scanner, publish results, post issues. |
