# Partition SG-4 (harness) — Trace Agent Data

**Entry point**: `batch-run` (`batch/run.py:135`), `benchmark-run` (`benchmark/run.py:348`), `analyze-misses` (`benchmark/analyze_misses.py:355`). PRODUCTION (no env gate).

**App-specific files (scope)**:
- `harness/local_harness/clone.py` — `subprocess.run(["git",...])` ×9 (:31,65,69,74,79,95,103,136,140); clone/init/remote/checkout; repo URL + target dir CLI-derived; `commit_hash` interpolated into `git fetch origin <commit_hash>` (:75) and `git checkout <commit_hash>` (:104) **with no hex-SHA validation** (contrast `agent/clone.py:205`); `rmtree`/`copytree` :57,91,130; **no URL scheme validation** (`file://`/`ssh://`/local paths accepted)
- `harness/local_harness/scan.py` — `subprocess.Popen(...)` :206 (launches `claude` agent over a repo; args from harness CLI/config; `--allowedTools Read Write Edit Bash Agent --permission-mode acceptEdits --add-dir <untrusted-repo>`, cwd=cloned repo); `json.loads(line)` ×3 (:128,154,247) on agent SDK event stream; `rmtree`/`os.remove` :88,92,108,112
- `harness/local_harness/batch/run.py` — argparse :135 (repo list, output dir, concurrency)
- `harness/local_harness/batch/utils.py` — `rmtree`/`copytree` :72,73 where `rdir` from `os.listdir` of scanned-repo result dirs (**second-order crafted dir name**); `dst=upload_dir/rdir`
- `harness/local_harness/benchmark/run.py` — argparse :348; reads scan-result JSON :59,101
- `harness/local_harness/benchmark/analyze_misses.py` — argparse :355; `claude` with Bash+acceptEdits over untrusted repo :278; `json.loads` :310,:450
- `harness/local_harness/benchmark/judge.py` — `json.loads(text)` :142 on LLM judge response; `_send_prompt` LLM :92
- `harness/local_harness/benchmark/tally.py`, `finding_history.py:19`, `analyze_misses.py:450`
- `harness/local_harness/config.py` — `os.replace` atomic write :61
- `harness/local_harness/scan.py` event stream → JSON (no schema validation)

**Shared infrastructure nodes used**: `config`, `audit`.

## Assigned inputs

| # | Source | Location | Variable | Entry | Trust |
|---|---|---|---|---|---|
| 30 | CLI args | `batch/run.py:135` | repo list, output dir, concurrency | `batch-run` | local |
| 31 | CLI args | `benchmark/run.py:348` | targets, config | `benchmark-run` | local |
| 32 | CLI args | `benchmark/analyze_misses.py:355` | paths | `analyze-misses` | local |
| 33 | repo list file | `batch/REPO_LIST.txt` | repo URLs | batch | config |
| 34 | second-order: agent stdout JSON | `scan.py:128,154,247` | `event` | scan driver | second-order |
| 35 | second-order: scan-result JSON | `benchmark/run.py:59,101`; `analyze_misses.py:450`; `finding_history.py:19` | findings | benchmark | second-order |
| 36 | second-order: LLM judge JSON | `benchmark/judge.py:142` | judgments | judge | internal |

## Phase-1 sink hints (candidates to evaluate; verify in source) — HIGHEST-IMPACT PARTITION

- **`scan.py:206-224`** — **highest-impact sink**: `subprocess.Popen` launches `claude` with `--allowedTools Read Write Edit Bash Agent --permission-mode acceptEdits --add-dir <untrusted-repo>` cwd=cloned repo. This grants the LLM (reading attacker repo content) Write/Edit/Bash over the host with `acceptEdits` (auto-accept). Prompt-injection → arbitrary file write / command exec on the host running the harness. Verify `--add-dir` confinement and whether `acceptEdits` is gated behind operator trust.
- **`clone.py` scheme validation** — **no** URL scheme validation: `file://`/`ssh://`/local paths accepted. An operator-fed `file://` or local path may cause clone to read/write outside expected locations. CWE-22/905 candidate.
- **`clone.py:75,104`** — `commit_hash` interpolated into `git fetch origin <commit_hash>` and `git checkout <commit_hash>` **with no hex-SHA validation** (contrast `agent/clone.py:205`). CWE-88 candidate — `commit_hash` could be a ref/flag. argv list (no shell) but flag-injection into git possible.
- **`batch/utils.py:70-73`** — `rmtree`/`copytree` `dst=upload_dir/rdir` where `rdir` from `os.listdir` of scanned-repo result dirs (**second-order crafted dir name** from a malicious scanned repo's output). CWE-22 candidate — `..` in a result dir name escapes `upload_dir`.
- `analyze_misses.py:278` — `claude` with Bash+acceptEdits over untrusted repo (same class as scan.py:206).
- `judge.py:92` / `analyze_misses.py:310` — `json.loads` on LLM output (verify fail-closed on malformed JSON).
- `scan.py:128,154,247` — `json.loads` on agent SDK event stream (no schema validation).

## Threat model (from Phase 1 Step 2)

- App-layer auth / caller identity binding / per-resource authorization: all `NONE` (local CLI). No credential check on the operator invoking the harness.
- **Attacker profile**: operator running the harness over a repo list; the scanned repo's content is attacker-controlled. If the harness runs unattended over a supplied repo list (#33), anyone who can influence the repo list / repo content is an attacker.
- **Attacker controls**: agent stdout JSON (#34), result JSON (#35), repo list (#33), and the scanned repo content (which reaches the LLM prompt).
- **Attacker does NOT control**: harness CLI flags directly (operator).

## Phase-1 prioritization note (2nd priority, highest impact)
SG-4 holds the highest-impact sink in the whole codebase: `scan.py:206` grants an LLM (reading attacker repo content) Write/Edit/Bash + `acceptEdits` over the host. Also `clone.py` no-scheme/no-hex-SHA-validation, and `batch/utils.py` second-order crafted dir name reaching rmtree/copytree. Trace the repo URL → `Popen`/`rmtree`/`copytree` flows carefully.
