# SG-3 — harness batch scan

**Read `partitions/_common.md` first** (threat model, trust boundaries, shared infra, path conventions, ignore list).

**Entry point:** EP-3 — `python -m local_harness.batch.run` subcommands `scan`, `status`, `collect`

**Call graph (scan):** `parse_repo_list` → `repo_name_from_url` → `shallow_clone` → `clean_incomplete_results` / `has_valid_results` → `scan_targets` → `scan_folder_with_retry` → `scan_folder`
**Call graph (collect/status):** `collect_results`, `scan_status`, `extract_cost_from_log`

Writes: `repos_being_scanned/**`, `batch_scan.log`, `to_upload/**`

## File scope (all under `harness/`)

`local_harness/batch/run.py`, `local_harness/batch/utils.py`, `local_harness/clone.py`, `local_harness/scan.py`
Shared node: `local_harness/config.py`

## Assigned inputs

| # | Source Type | Location | Variable | Trust |
|---|---|---|---|---|
| 41 | Config file (repo list) | `local_harness/batch/utils.py:16-30` | `urls` from `harness/batch/REPO_LIST.txt` | **U** |
| 42 | Derived from #41 | `local_harness/batch/run.py:27-32` | `name = url.rstrip("/").split("/")[-1]` | **U** |
| 43 | CLI flags | `local_harness/batch/run.py:139-146,151` | `--re-clone --resume --max-workers --readonly --upload-dir` | P |
| 49 | Child-process JSONL log | `local_harness/scan.py:117-174` | `event`, `cost_data` | **M** |
| 50 | Child-process JSONL log | `local_harness/batch/utils.py:130-153` | `ev` (last line) | **M** |
| 55 | Directory names in cloned repo | `local_harness/scan.py:52-61,73-114` | `entry` (`*_VULNHUNT_RESULTS_*`) | **U** |
| 56 | Directory names under scan root | `local_harness/batch/utils.py:52-73` | `entry`, `rdir` | **U** |

## Recon leads for this partition (verify independently — do not assume)

- `harness/local_harness/clone.py` builds git argv and `rmtree` targets **without** the option-injection guard that `vulnhunter-agent/agent/clone.py:31` has. A repo URL beginning with `-` or `--upload-pack=` may reach `git` argv (CWE-88).
- `#42` derives a directory name via `url.rstrip("/").split("/")[-1]` with no validation — a URL ending in `..` or containing path separators may escape the scan root and reach `rmtree`/`copytree`.
- `scan.py:52-114` and `batch/utils.py:52-73` enumerate `*_VULNHUNT_RESULTS_*` directories **inside a cloned untrusted repo** and then delete/copy them. Glob-match only, no path normalization, and the clone can contain symlinks. Check `clean_incomplete_results` carefully (CWE-22/59).
- `#49`/`#50` parse child-process JSONL where the child is the LLM-driven scanner — the model influences these fields.
- No env vars are read anywhere in this component (Phase 1 verified zero `os.environ`/`getenv` hits).
