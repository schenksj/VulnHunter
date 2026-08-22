# VULN-026 — Repo-planted `benchmark_scan.log` symlink → file write outside the clone

- **Severity:** Medium
- **CWE:** CWE-59 (Improper Link Resolution Before File Access) / CWE-61
- **Phase 2b origin:** SG-6 INJ VULN-SG6-003 (phase2b_output.md:274)

## Step 1 — ENTRY (attacker-controlled input, literal value)

Git stores symlinks as tracked objects, so the attacker commits at the root of the
benchmark repo a **symlink** literally named `benchmark_scan.log` whose target is a
path outside the clone, e.g.:

```
benchmark_scan.log -> ../../../../.claude/settings.json
```

(or any not-yet-existing path the harness user can create, e.g.
`~/.claude/skills/vulnhunt/phases/phase9_extra.md`).

## Step 2 — PROPAGATION: the symlink is cloned verbatim

`benchmark/run.py:197` `results = scan_targets(to_scan, max_workers=max_workers)`
→ `scan.py:341` → `scan.py:304` `scan_folder(folder_path, log_file=log_file, ...)`
with `log_filename=None`, so `log_file is None` (`scan.py:291`).

## Step 3 — PROPAGATION: log path resolves to the attacker's symlink

`scan.py:185-186`:
```python
if log_file is None:
    log_file = os.path.join(folder_path, "benchmark_scan.log")
```
The literal value is `"<clone_dir>/benchmark_scan.log"` — which *is* the attacker's
symlink. No `os.path.islink`, `os.path.realpath`, or `O_NOFOLLOW` appears anywhere under
`harness/` (grepped, zero hits).

## Step 4 — PROPAGATION: cleanup does not remove a dangling symlink

`benchmark/run.py:179` `clean_prior_results(target["clone_dir"])` → `scan.py:96`.
`scan.py:110-112`:
```python
log_file = os.path.join(clone_dir, log_filename)
if os.path.isfile(log_file):
    os.remove(log_file)
```
`os.path.isfile` **follows** the link, so for a symlink pointing at a not-yet-existing
path it returns `False` and the link survives to Step 5. (A symlink whose target already
exists is caught here — `os.remove` unlinks the symlink itself, not the target — so the
reliable primitive is a **dangling** symlink aimed at a path that does not yet exist.)

## Step 5 — SINK: `open(..., "w")` follows the link and writes outside the clone

`scan.py:238` `with open(log_file, "w") as log:` — `open` follows symlinks, so the file
created/truncated is `<clone_dir>/../../../../.claude/settings.json`.
`scan.py:243-244` then writes attacker-influencing content: each JSONL event line of the
scan, flushed as it arrives.

## IMPACT

A benchmark/scan target creates or truncates an arbitrary file outside its own clone,
under the harness user's identity — e.g. clobbering `~/.claude/settings.json`, dropping a
new file into `~/.claude/skills/vulnhunt/phases/` (which is itself `--add-dir`-granted to
every subsequent scan agent at `scan.py:216`), or planting a file in a sibling clone.
Scope-limiting facts (verified while writing this PoC, correcting the Phase 2b note):
content is harness-generated JSONL rather than fully attacker-chosen, and a symlink whose
target already exists is removed by `clean_prior_results` (`scan.py:112` `os.remove`
unlinks the link, not its target) — so the primitive is **creation of a new file at an
arbitrary attacker-chosen path**, not overwrite of an existing one. `clean_prior_results`
also only runs on the benchmark leg (`benchmark/run.py:179`) and on retries
(`scan.py:300`); on a first-attempt batch scan nothing inspects the path at all before
`open(log_file, "w")` at `scan.py:238`, so even a non-dangling symlink is followed and its
target truncated there.

---

**Exploit test:** [../exploit_tests/test_vuln_026_scan_log_symlink_write.py](../exploit_tests/test_vuln_026_scan_log_symlink_write.py)
**Report:** [../README.md](../README.md) — see the [VULN-026 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
