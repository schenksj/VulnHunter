# Phase 1: Reconnaissance Output

**Languages**: Python
**Frameworks**: argparse (CLI)
**Input Inventory**: 12 inputs across 1 entry point

| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 1 | CLI argument | vulnhunter-agent/agent/__main__.py:92 | `--mode` | `python -m agent` | unauth |
| 2 | CLI argument | vulnhunter-agent/agent/__main__.py:110 | `targets` | `python -m agent` | unauth |
| 3 | CLI argument | vulnhunter-agent/agent/__main__.py:118 | `--config` | `python -m agent` | unauth |
| 4 | CLI argument | vulnhunter-agent/agent/__main__.py:123 | `--model` | `python -m agent` | unauth |
| 5 | CLI argument | vulnhunter-agent/agent/__main__.py:132 | `--clone-dir` | `python -m agent` | unauth |
| 6 | CLI argument | vulnhunter-agent/agent/__main__.py:137 | `--re-clone` | `python -m agent` | unauth |
| 7 | CLI argument | vulnhunter-agent/agent/__main__.py:142 | `--scan-id` | `python -m agent` | unauth |
| 8 | CLI argument | vulnhunter-agent/agent/__main__.py:149 | `--scan` | `python -m agent` | unauth |
| 9 | CLI argument | vulnhunter-agent/agent/__main__.py:166 | `--publish` | `python -m agent` | unauth |
| 10 | CLI argument | vulnhunter-agent/agent/__main__.py:182 | `--issues` | `python -m agent` | unauth |
| 11 | CLI argument | vulnhunter-agent/agent/__main__.py:197 | `--issues-target-repo` | `python -m agent` | unauth |
| 12 | CLI argument | vulnhunter-agent/agent/__main__.py:343 | `--app-id` | `python -m agent` | unauth |

#### Threat Model

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization |
|---|---|---|---|
| `python -m agent` | NONE | NONE | NONE |

- **Attacker profile (per row):** Any party that can execute the CLI.
- **Attacker controls:** #1-12
- **Attacker does NOT control:** Server-side configuration files, GitHub tokens in environment.
- **Existing attacker capabilities (per row):** Can reach the endpoint.

#### Trust Boundaries
| Boundary | Location | Input Source | Validation |
|---|---|---|---|
| CLI -> System | `vulnhunter-agent/agent/__main__.py` | `sys.argv` | `argparse` type/choice checks |
| System -> GitHub API | `vulnhunter-agent/agent/_github.py` | `repo_url`, `tokens` | HTTPS/TLS |
| System -> Local FS | `vulnhunter-agent/agent/clone.py` | `clone_dir` | Path resolution |

#### Shared Infrastructure Catalog
| Module | Role | Files |
|---|---|---|
| config | Configuration loading | `vulnhunter-agent/agent/config.py` |
| auth | Token management | `vulnhunter-agent/agent/auth.py` |
| _github | GitHub API wrapper | `vulnhunter-agent/agent/_github.py` |

#### Subgraph Partitions
| Partition | Inputs | Entry Points | App-Specific Files | Shared Nodes Used |
|---|---|---|---|---|
| SG-1 | #1-12 | `python -m agent` | `vulnhunter-agent/agent/__main__.py`, `vulnhunter-agent/agent/runner.py`, `vulnhunter-agent/agent/clone.py`, `vulnhunter-agent/agent/publish.py`, `vulnhunter-agent/agent/issues.py` | config, auth, _github |

**Production Reachability**: SG-1: PRODUCTION (CLI tool)
**Coverage Check**: 
- vulnhunter-agent: PASS
