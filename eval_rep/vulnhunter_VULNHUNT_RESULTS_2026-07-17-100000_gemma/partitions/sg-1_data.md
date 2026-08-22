# Partition SG-1 Data

## Inputs
- #1: `--mode` (`vulnhunter-agent/agent/__main__.py:92`)
- #2: `targets` (`vulnhunter-agent/agent/__main__.py:110`)
- #3: `--config` (`vulnhunter-agent/agent/__main__.py:118`)
- #4: `--model` (`vulnhunter-agent/agent/__main__.py:123`)
- #5: `--clone-dir` (`vulnhunter-agent/agent/__main__.py:132`)
- #6: `--re-clone` (`vulnhunter-agent/agent/__main__.py:137`)
- #7: `--scan-id` (`vulnhunter-agent/agent/__main__.py:142`)
- #8: `--scan` (`vulnhunter-agent/agent/__main__.py:149`)
- #9: `--publish` (`vulnhunter-agent/agent/__main__.py:166`)
- #10: `--issues` (`vulnhunter-agent/agent/__main__.py:182`)
- #11: `--issues-target-repo` (`vulnhunter-agent/agent/__main__.py:197`)
- #12: `--app-id` (`vulnhunter-agent/agent/__main__.py:343`)

## Entry Points
- `python -m agent` (`vulnhunter-agent/agent/__main__.py`)

## App-Specific Files
- `vulnhunter-agent/agent/__main__.py`
- `vulnhunter-agent/agent/runner.py`
- `vulnhunter-agent/agent/clone.py`
- `vulnhunter-agent/agent/publish.py`
- `vulnhunter-agent/agent/issues.py`

## Shared Infrastructure
- config (`vulnhunter-agent/agent/config.py`)
- auth (`vulnhunter-agent/agent/auth.py`)
- _github (`vulnhunter-agent/agent/_github.py`)

## Markers
- None
