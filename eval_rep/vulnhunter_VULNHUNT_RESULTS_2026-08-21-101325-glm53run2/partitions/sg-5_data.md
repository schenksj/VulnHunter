# Partition SG-5 — Local harness (batch + benchmark)

## Scan context

- **Repo root (codebase under audit):** /Users/schenksj/tmp/x/hunting/vulnhunter
- **Reachability:** PRODUCTION — shipped and installable via `pip install -e harness`. README/pyproject label it "dev-only harness", but there is **no code-level environment gate** — reachability is by execution, not by env. Treated as production-reachable for this audit.
- **Scan mode:** read-only. The Bash tool is unavailable — use Read/Grep/Glob/Write only.
- **Exclusion:** `harness/tests/**` is TEST CODE — out of scope. Only `harness/local_harness/**` is in scope.

## Assigned inputs (#34–#37)

Trust levels: **local file** = content of local corpus/config files (bring-your-own); **2nd-order** = model/scan output consumed as input (attacker-influenced if a third party controls the scanned repo).

| # | Source Type | Location | Variable | Entry Point | Trust Level |
|---|---|---|---|---|---|
| 34 | REPO_LIST.txt URLs | harness/local_harness/batch/utils.py:17-30 | `urls` | `batch.run scan` | local file |
| 35 | Ground-truth JSON (source_code URL + commit hash) | benchmark/run.py:49-66 → clone.py:10-20 | `repo_url`, `commit_hash` | `benchmark.run` | local file (bring-your-own-corpus) |
| 36 | Scan-log JSONL (claude CLI stdout) | scan.py:238-253; judge.py:122 | `event` dicts | harness | 2nd-order (model output) |
| 37 | Scan README.md (judge input) | benchmark/judge.py:47-53 | `results_report` | benchmark judge | 2nd-order |

## File scope

**Entry point group:** `python -m local_harness.batch.run`, `python -m local_harness.benchmark.run`.

**App-specific files** (paths relative to repo root):
- harness/local_harness/batch/run.py
- harness/local_harness/batch/utils.py
- harness/local_harness/benchmark/run.py
- harness/local_harness/benchmark/judge.py
- harness/local_harness/benchmark/tally.py
- harness/local_harness/benchmark/analyze_misses.py
- harness/local_harness/benchmark/finding_history.py
- harness/local_harness/clone.py
- harness/local_harness/scan.py
- harness/local_harness/config.py

**Shared nodes used:** none (self-contained partition).

**Phase-1 boundary note:** the trust-boundary table records that the agent-side git-subprocess boundary uses `--` separators + hex-SHA regex + option-reject, but **the harness clone.py has none of those guards** — evaluate harness clone argv construction on its own merits.

## Threat model (Phase 1)

No entry point enforces, binds, or authorizes an *inbound* caller.

| Entry-point group | App-layer auth enforcement | Caller identity binding | Per-resource authorization |
|---|---|---|---|
| harness CLIs (`batch.run`, `benchmark.run`) | NONE | NONE | NONE |

- **Attacker profile:** anyone who controls the local corpus/config files (#34, #35 — typically the operator, but the corpus is bring-your-own and may be fetched from elsewhere); anyone who controls a scanned repo (its content produces #36/#37 scan outputs consumed by the judge).
- **Attacker controls:** #34, #35 (local corpus files); #36, #37 (scanned-repo owner, via generated scan output).
- **Attacker does NOT control:** operator credentials, the harness's own code.
- **Existing attacker capabilities (Gate 3 baseline):** can cause chosen URLs/commit hashes to reach clone argv construction; can cause arbitrary scan-output content to reach the judge. Downstream operations (git clone argv, file writes from judge parsing) remain subject to standard gate evaluation.
