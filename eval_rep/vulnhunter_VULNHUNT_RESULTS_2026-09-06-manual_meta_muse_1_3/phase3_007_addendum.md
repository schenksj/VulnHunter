# VULN-003e promotion (VULN-007) — ELIMINATED at Gate 2b

## Verdict: ELIMINATED (Gate 2b — effective sanitization on the only production path). No VULN-007 ID assigned. No PoC / exploit test written.

### Candidate
- **Input**: REPO_LIST.txt lines via `parse_repo_list` (`harness/local_harness/batch/utils.py:16-30`, no validation at read time).
- **Sink**: `git clone --depth 1 <url>` at `harness/local_harness/clone.py:136-137` (no `--` separator, no leading-dash rejection in `shallow_clone` itself).
- **Class**: CWE-88 git option injection (same family as VULN-003).

### Gates
- **Gate 0 (intended behavior?)**: PASS — cloning an operator-supplied repo URL is the batch runner's purpose, but an option-like URL (`--upload-pack=<cmd>`) is not an intended repo value; flagging it is legitimate. Proceeds.
- **Gate 1 (reachable?)**: PASS — production path: `batch/run.py:112-114` (`cmd_scan`) calls `shallow_clone(url, ...)` for every repo-list entry. Reachable. Proceeds.
- **Gate 2a (attacker-controlled?)**: PASS (conditional) — REPO_LIST.txt is operator-authored; attacker = whoever can write that file (a malicious repo-list supplier in a shared/benchmark workflow). Same threat-model caveat as VULN-003. Proceeds.
- **Gate 2b (sanitization?)**: FAIL — every URL reaching the sink on the sole production path must first pass `repo_target_name_from_url` → `_repo_parts_from_url` (`harness/local_harness/batch/run.py:29-64,89-94`): scp-style `git@github.com:...` (no `://`) is handled by the `partition(":")` branch, and a bare `--upload-pack=...` value has no `://` and no `:`, so `separator` is empty → `ValueError`. Any `://` value must use an allow-listed scheme and a github.com hostname, and owner/repo must each fully match `[A-Za-z0-9._-]+` with no `.`/`..`/empty components — a leading-dash payload cannot survive. `_repo_parts_from_url` raising means the entry lands in `clone_failures` and never reaches `shallow_clone` (run.py:89-94 vs 112-114). Per phase2_shared Gate 2b, a safe sole caller clears the finding. No second production caller exists (only tests: `harness/tests/test_clone.py`, `test_batch_run.py`).
- **Gate 3**: not evaluated (eliminated at 2b).

### Why this is not VULN-003 revisited
VULN-003's benchmark path (`benchmark/run.py:61,124-126` → `parse_source_url`, `clone.py:10-20`) has zero validation before 4 unguarded git-arg sinks. VULN-003e's batch path has a verified allow-list validator between source and sink. Different disposition, same family.

### Residual note (defense-in-depth, not a finding)
`shallow_clone` itself (`clone.py:120-149`) trusts its caller: no `--` separator, no leading-dash rejection. Any future caller that skips `_repo_parts_from_url` reopens CWE-88. Optional hardening (not required to close anything): mirror the agent-side guarded pattern (`vulnhunter-agent/agent/clone.py:31-41,107-109` — `_reject_option_like` + `--` before the URL positional) inside harness `shallow_clone`, i.e. reject leading-`-` URLs and insert `--` in the argv at `clone.py:136-137`. One-function change, zero behavior change for legitimate URLs, protects all future callers at the sink layer.
