# Partition SG-5 — harness batch + benchmark

Repo root: `/Users/schenksj/tmp/x/vulnhunter`. Path resolution: `harness/local_harness/...` paths are relative to repo root.

## Partition Definition

| Partition | Inputs | Entry Points | App-Specific Files | Shared Nodes Used | Marker |
|---|---|---|---|---|---|
| SG-5 harness batch+benchmark | #39-43 | EP-C, EP-D | harness/local_harness/batch/*.py, scan.py, clone.py, benchmark/*.py | harness/config.py | PRODUCTION |

**PRODUCTION marker rationale**: harness is self-described "Dev-only harness" in `harness/pyproject.toml` description, but there is **no code-level gate** — every entry point is a CLI invoked directly. Per the file:line rule (pyproject description is not code), treat as production.

Call-graph context:
- EP-C batch: `cmd_scan`→`parse_repo_list`/`repo_target_name_from_url`/`shallow_clone`/`scan_targets`→`scan_folder`(Popen claude)/`collect_results`. Sinks: subprocess git clone; Popen `claude -p` **with Bash allowed**; file copies to upload dir.
- EP-D benchmark: `run`→`scan_folder_with_retry`/`judge_findings`(Popen claude)/`tally`/`finding_history`/`analyze_misses`. Sinks: Popen claude (judge); git clone; JSON state writes.

Note (Step 1c): `harness/local_harness/scan.py:206` dispatches to the `claude` CLI as an external process with a prompt-embedded path.

## Assigned Inputs (from Phase 1 inventory)

| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 39 | harness input file | harness/local_harness/batch/run.py:81 (`parse_repo_list`) | `REPO_LIST.txt` URLs | batch scan | file (operator-curated but arbitrary URLs) |
| 40 | harness CLI flags | harness/local_harness/batch/run.py:194-211 | `--re-clone --resume --max-workers --readonly --upload-dir` | batch | local |
| 41 | harness CLI flags | harness/local_harness/benchmark/run.py:348-365 | `--scan-only --judge-only --tally-only --force-rescan --force-rejudge --repos --findings --max-workers --skip-stable` | benchmark | local |
| 42 | benchmark ground truth | harness/local_harness/benchmark/ (CSV, judge.py:92 prompt) | findings + ground-truth rows | benchmark judge | file |
| 43 | benchmark state | analyze_misses.py:356-360 | `--finding`, `--state-file` | analyze_misses | file |

## File Scope

- harness/local_harness/batch/run.py
- harness/local_harness/batch/utils.py
- harness/local_harness/scan.py
- harness/local_harness/clone.py
- harness/local_harness/config.py
- harness/local_harness/benchmark/run.py
- harness/local_harness/benchmark/judge.py
- harness/local_harness/benchmark/tally.py
- harness/local_harness/benchmark/finding_history.py
- harness/local_harness/analyze_misses.py

## Shared Infrastructure Catalog

| Module | Role | Files |
|---|---|---|
| harness constants | paths, model, timeouts | harness/local_harness/config.py |

## Threat Model

No network listeners; every entry point is local CLI invocation. For remote-content inputs the relevant boundary is "can supply content that the process fetches/acts on."

- **Attacker profile**: (a) local CLI user (full trust); (b) authors of any repo listed in `REPO_LIST.txt` (#39 — URLs are operator-curated but point at arbitrary repos whose content is attacker-influenced); (c) findings/ground-truth file contents (#42, #43).
- **Attacker controls**: REPO_LIST.txt URLs (#39); scanned repo contents (cloned then fed to a **Bash-enabled** Claude session); findings + ground-truth rows (#42); state file (#43).
- **Attacker does NOT control**: operator identity, local FS outside harness dirs (absent a vulnerability).
- **Existing capabilities (Gate 3 baseline)**: harness clones listed repos and runs a Bash-enabled Claude session over their content (this is the documented contract — the Bash-enabled sandbox is by design here, unlike the agent CLI).

## Trust Boundaries (relevant rows)

| Boundary | Location | Input Source | Validation |
|---|---|---|---|
| CLI argv/env → process | harness CLIs (batch/run.py, benchmark/run.py) | local operator | argparse |
| Scanned repo content → LLM prompt → tool execution (Bash allowed) | harness/local_harness/scan.py:192-224 | arbitrary repo authors | **no sandbox stripping in harness scan path** — prompt-embedded path, Bash allowed by design |
