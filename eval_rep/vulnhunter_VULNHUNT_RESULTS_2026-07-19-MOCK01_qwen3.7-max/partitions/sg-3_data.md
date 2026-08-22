# Partition SG-3: harness batch

## Entry Point
`batch.run scan/status/collect`

## Assigned Inputs

| # | Source Type | Location | Variable | Trust Level |
|---|---|---|---|---|
| 36 | Batch repo list file | harness/local_harness/config.py:39 | REPO_LIST.txt lines | local/operator |
| 37 | CLI args (harness) | harness/local_harness/batch/run.py:* | argparse args | local/operator |
| 44 | Folder path (scan) | harness/local_harness/scan.py:177 | `folder_path` | local/operator |
| 50 | File: REPO_LIST.txt | harness/local_harness/batch/utils.py:25 | URLs | local/operator |

## App-Specific Files
- harness/local_harness/batch/run.py
- harness/local_harness/batch/utils.py
- harness/local_harness/scan.py
- harness/local_harness/config.py

## Shared Infrastructure Used
- harness config: harness/local_harness/config.py

## Sinks
| # | Location | Sink Type | Expression |
|---|---|---|---|
| S9 | harness/local_harness/scan.py:206 | subprocess.Popen (no shell=True) | `["claude", "-p", prompt, ...]` |
| F5 | harness/local_harness/scan.py:44-45 | open(path, "rb") | `_tail_lines(path)` |
| F6 | harness/local_harness/scan.py:238 | open(log_file, "w") | scan log write |
| F7 | harness/local_harness/batch/utils.py:* | open/write | batch state files |
| F9 | harness/local_harness/batch/utils.py:72-73 | shutil.copytree/rmtree | `collect_results()` — src from `os.listdir()`, dst from config |

## Threat Model
- **No app-layer auth enforcement.** CLI tool, local operator.
- **Attacker controls:** CLI args, repo list file contents (URLs), folder paths.
- **Most dangerous data flow:** REPO_LIST.txt URLs — each line is a git repo URL that gets cloned and scanned.

## Pre-Existing Defenses
- All subprocess: List-form argv (no `shell=True`)

## Codebase root
`/Users/schenksj/tmp/x/hunting/vulnhunter`
