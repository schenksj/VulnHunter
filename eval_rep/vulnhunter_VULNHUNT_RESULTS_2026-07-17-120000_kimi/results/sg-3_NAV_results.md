# SG-3 NAV Trace Results

Partition: `sg-3` — Navigation / Auth class group  
Base path: `/Users/schenksj/tmp/x/vulnhunter/harness/local_harness`

## Disposition Summary

| # | Input | Disposition | Sink / Class |
|---|-------|-------------|--------------|
| 19 | Batch repo list file lines (`raw_url`) | **CROSS-CLASS** | `harness/local_harness/clone.py:137` — INJ (git subprocess with attacker-controlled URL) |
| 20 | Benchmark `source_code_url` JSON | **CROSS-CLASS** | `harness/local_harness/clone.py:70`, `clone.py:75`, `clone.py:96`, `clone.py:104` — INJ (git subprocess with attacker-controlled URL and commit hash) |

---

## Cross-Class Findings

- **#19** reaches an OS-command / argument-injection sink at `/Users/schenksj/tmp/x/vulnhunter/harness/local_harness/clone.py:137` (`shallow_clone` → `subprocess.run(["git", "clone", "--depth", "1", url, target_dir], ...)`). Suspected **INJ** class: attacker-controlled repo URL is passed as a positional argument to `git clone`.
- **#20** reaches OS-command / argument-injection sinks at:
  - `/Users/schenksj/tmp/x/vulnhunter/harness/local_harness/clone.py:70` (`subprocess.run(["git", "remote", "add", "origin", repo_url], ...)`)
  - `/Users/schenksj/tmp/x/vulnhunter/harness/local_harness/clone.py:75` (`subprocess.run(["git", "fetch", "--depth=1", "origin", commit_hash], ...)`)
  - `/Users/schenksj/tmp/x/vulnhunter/harness/local_harness/clone.py:96` (`subprocess.run(["git", "clone", repo_url, target_dir], ...)`)
  - `/Users/schenksj/tmp/x/vulnhunter/harness/local_harness/clone.py:104` (`subprocess.run(["git", "checkout", commit_hash], ...)`)

  Suspected **INJ** class: both `repo_url` and `commit_hash` are attacker-controlled (parsed from `source_code_url`) and passed as positional arguments to git subprocesses.

---

## NAV Class Assessment

No NAV-class candidates were identified for inputs #19 or #20.

### IDOR / Resource ID Gate (CWE-639)
Both inputs are resource identifiers (repo URLs / commit hashes) that select which repository the harness clones. The harness's explicit purpose is to clone arbitrary repositories supplied by the operator:

- **Batch mode** (`python -m local_harness.batch.run scan`) reads operator-curated `REPO_LIST.txt` and clones every listed repository.
- **Benchmark mode** (`python -m local_harness.benchmark.run`) reads a ground-truth JSON file of known-vulnerable repositories and clones each at the specified commit.

Per **Gate 0**, removing the caller's ability to supply the URL/commit would eliminate the intentional feature. GitHub token scopes (when configured) enforce actual repository access at clone time. Therefore the resource-selection flow is **DESIGN-INTENT** for NAV and is not recorded as a NAV candidate.

### Missing Auth Assessment (CWE-306)
The entry points are local CLI commands with no application-layer authentication. The threat model attacker profile is "Operator / anyone who can place entries in `REPO_LIST.txt`" — i.e., a principal who already controls the execution environment. The harness is not bound to a network-exposed interface, so the **NAV severity floor for unauthenticated network-exposed endpoints does not apply**. No CWE-306 candidate.

### CSRF (CWE-352)
The SG-3 surface is a set of CLI invocations (`python -m local_harness.batch.run`, `python -m local_harness.benchmark.run`). There are no HTTP state-changing endpoints that accept browser-form submissions. **NO-MATCH** for CSRF across the inventory.

### Conditional Validation Bypass
Reviewed absent-input behavior for both inputs. All paths fail closed:

- **#19 absent/empty `REPO_LIST.txt`**: `parse_repo_list()` returns an empty list; `cmd_scan()` prints "No URLs found in REPO_LIST.txt" and exits with code 1 (`batch/run.py:37-40`).
- **#20 missing `source_code` field**: `parse_source_url(finding["source_code"])` raises an exception before any clone occurs; execution does not proceed with a default or skipped validation.
- No security-critical block is conditionally skipped based on the presence/absence of these inputs.

### Mass Assignment / Parameter Pollution / Role Confusion (CWE-915)
No request body, DTO, or shared endpoint model is present in the inventory. Inputs are either file lines or a single JSON field parsed into discrete variables. No unfiltered mapper copies role-restricted fields. **NO-MATCH** for mass assignment and parameter pollution.

### Identity Spoofing / Security Signal Spoofing (CWE-290)
Neither input flows into an outbound identity header, audit attribution field, risk-decision header, rate-limiting signal, or trust-classification header. **NO-MATCH**.

### Confused Deputy (CWE-441)
The harness performs git clones on behalf of the operator using credentials the operator configures. The operator controls both the execution and the target URL selection; there is no separation between caller identity and the downstream authorization decision that would allow a lesser-privileged caller to coerce the service into accessing resources it should not. The threat model's "Existing attacker capabilities" explicitly notes the attacker "Can cause harness to clone and scan arbitrary repo URLs" — this is the operator's intended capability, not a confused-deputy escalation. **NO-MATCH**.

---

## Data Flows (for cross-class reference)

### #19 — Batch repo list line → git clone
1. `harness/local_harness/batch/utils.py:25-29` — `parse_repo_list()` reads `REPO_LIST.txt` lines; `line = line.strip()`; non-comment lines appended to `urls`.
2. `harness/local_harness/batch/run.py:37` — `urls = parse_repo_list()`.
3. `harness/local_harness/batch/run.py:52-55` — for `url` in `urls`: `name = repo_name_from_url(url)`; `target_dir = os.path.join(BATCH_CLONE_BASE_DIR, name)`; `target_dir, error = shallow_clone(url, target_dir, re_clone=args.re_clone)`.
4. `harness/local_harness/clone.py:120` — `shallow_clone(url, target_dir, re_clone=False)`.
5. `harness/local_harness/clone.py:137` — `subprocess.run(["git", "clone", "--depth", "1", url, target_dir], ...)`.

### #20 — Benchmark `source_code_url` → git fetch / clone / checkout
1. `harness/local_harness/benchmark/run.py:61` — `repo_url, repo_name, commit_hash = parse_source_url(finding["source_code"])`.
2. `harness/local_harness/clone.py:10-20` — `parse_source_url(source_code_url)` splits the URL and returns `repo_url`, `repo_name`, `commit_hash`.
3. `harness/local_harness/benchmark/run.py:124-126` — `target_dir, error = clone_at_commit(target["repo_url"], target["commit_hash"], target["clone_dir"])`.
4. `harness/local_harness/clone.py:41` — `clone_at_commit(repo_url, commit_hash, target_dir)`.
5. `harness/local_harness/clone.py:70` — `subprocess.run(["git", "remote", "add", "origin", repo_url], ...)`.
6. `harness/local_harness/clone.py:75` — `subprocess.run(["git", "fetch", "--depth=1", "origin", commit_hash], ...)`.
7. `harness/local_harness/clone.py:96` — `subprocess.run(["git", "clone", repo_url, target_dir], ...)` (fallback path).
8. `harness/local_harness/clone.py:104` — `subprocess.run(["git", "checkout", commit_hash], ...)`.
