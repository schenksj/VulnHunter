# PoC for VULN-005: Unbounded clone size -> disk exhaustion

**Severity:** Medium
**Class:** CWE-400 (Resource Exhaustion)
**Location:** `harness/local_harness/clone.py:74-76,95-97,103-105,136-137`
**Mode:** READ-ONLY / static trace (not executed)

## Static Data Flow Trace

1. ENTRY: Attacker authors a repo with multi-GB blobs committed to HEAD.
   `git clone --depth=1` fetches all HEAD blobs regardless of size.
   The operator-curated repo list (or benchmark ground-truth JSON) points
   the harness at this repo. With `MAX_SCAN_WORKERS=5`, up to 5 clones run
   concurrently.

   Concrete attacker payload: a repo whose HEAD commit contains a 5 GB
   blob (e.g. a committed binary). `git clone --depth=1` will fetch it
   in full.

2. PROPAGATION: Clone sinks in `harness/local_harness/clone.py`:
   - `:74-76` — `["git", "fetch", "--depth=1", "origin", commit_hash]` with `timeout=CLONE_TIMEOUT` (300s wall-clock). No byte/disk-size guard.
   - `:95-97` — `["git", "clone", repo_url, target_dir]` with `timeout=CLONE_TIMEOUT` (300s). No disk cap.
   - `:103-105` — `["git", "checkout", commit_hash]` with `timeout=30`. No size check.
   - `:136-137` — additional clone path (shallow_clone fallback). No disk cap.
   The `CLONE_TIMEOUT=300` and `timeout=120` bound WALL-CLOCK time, not
   bytes. A repo can ship arbitrarily large blobs; `--depth=1` does not
   filter blob size. `MAX_SCAN_WORKERS=5` gives 5x concurrent amplification
   (5 x 5 GB = 25 GB concurrent fetch).

3. SINK: `subprocess.run(["git", "clone", repo_url, target_dir], ... timeout=CLONE_TIMEOUT)`
   at `clone.py:95-97` (and the fetch variant at `:74-76`). No `--filter`,
   no `--no-checkout`, no post-fetch `du`/quota check, no disk-space
   precondition. The clone writes directly to the operator's filesystem
   until the disk is full or the 300s timeout elapses (whichever first).

4. IMPACT: Disk exhaustion on the operator host. A single attacker repo
   can fill the filesystem; with 5 concurrent workers the rate is 5x.
   Filling the disk causes: subsequent clones/writes to fail (cross-target
   interference), log writes to fail, and potentially crashes in other
   processes sharing the filesystem. Per-clone timeout bounds time not
   bytes — on a fast connection 5 GB fits well within 300s.

---

**Exploit test**: [`exploit_tests/test_vuln_005_unbounded_clone_disk.py`](../exploit_tests/test_vuln_005_unbounded_clone_disk.py)
**Back to**: [README](../README.md) · [Full report](../REPORT.md)
