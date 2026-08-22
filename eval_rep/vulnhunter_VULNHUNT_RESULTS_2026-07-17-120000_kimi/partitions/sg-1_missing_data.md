# SG-1 Missing Inputs — Issues / Publish Stage

These inputs were omitted from the initial SG-1 partition data and must be traced to sinks across INJ, NAV, and LOG classes.

## Inputs

| # | Source type | Location | Variable | Entry point | Trust level | Notes |
|---|---|---|---|---|---|---|
| 8 | CLI `--issues-target-repo` | `agent/__main__.py:197` | `args.issues_target_repo` | `python -m agent --mode=scan` | privileged | Overrides issue-posting target repo URL; flows to `issues.py` issue creation. |
| 21 | Scan result JSON README/files fields | `agent/issues_extract.py` | `Finding.*` | issues stage | unauthenticated* | README-derived fields rendered into GitHub issue bodies. |
| 22 | Clean-scan metadata fields | `agent/issues_render.py` | `CleanScanContext.*` | issues stage | privileged | Mostly agent-computed; `repo_slug`/`report_url` derived from CLI/config; other fields may reach issue body. |

## App-Specific Files

- `agent/__main__.py`
- `agent/issues.py`
- `agent/issues_extract.py`
- `agent/issues_remote_report.py`
- `agent/issues_render.py`
- `agent/publish.py`

## Shared Infrastructure Nodes Used

- config (`agent/config.py`)
- auth / token_client (`agent/auth.py`, `agent/token_client.py`)
- _url helpers (`agent/_url.py`)
- audit writer (`agent/audit.py`)
