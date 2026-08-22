# [VULN-015] Uncapped git-clone fan-out in verify pre-flight

**Severity: Medium (CONFIRMED)** · CWE-400 · Exploit test: `exploit_tests/test_vuln_015_uncapped_clone_fanout.py`

## Static PoC — data flow trace

1. ENTRY: Every `--mode=verify` run executes the pre-flight
   (`verify.py:352 → _preflight_clone_requests`), which asks the extractor model
   to list cross-repo references found in **developer comments** on the issue —
   attacker-influenceable GitHub input. The extractor is explicitly instructed
   NOT to deduplicate (`verify_refs.py:104-105`).

2. PROPAGATION: `verify.py:996-1033 _process_clone_request` iterates
   `payload["requested_sources"]` — for every entry it resolves the hint
   (`resolve_repo_hint`, host-allowlisted — `verify_resolve.py:63-100`) and
   clones it (`clone_additional_repo` → `shallow_clone`). **There is no count
   cap and no aggregate-size cap on the loop.** Per-hint dedupe
   (`hint in state.ignored_hints`, `local in state.additional_repos`) only
   collapses *identical* hints — an attacker emitting N *distinct* allowed-host
   references (e.g. `github.com/attacker-i/repo` for i = 1..N, or N distinct
   paths under allowed hosts) triggers N distinct clones.

3. SINK: N × `git clone` executions with the scan-token-attached URL (token
   scoped by `allowed_token_path_prefixes`, but the clone itself — network,
   disk, CPU — is unbounded). A single hostile issue comment listing hundreds
   of large allowed-host repos fans out into hundreds of full clones on the
   verify worker.

4. IMPACT: Resource exhaustion / cost amplification of the verify worker
   (disk fill, clone timeouts starving the real verification), driven by one
   GitHub comment.

## Exploit test (ready-to-run)

`exploit_tests/test_vuln_015_uncapped_clone_fanout.py` calls the **real**
`_process_clone_request` with a payload of 400 distinct attacker-chosen
allowed-host repo hints (clone executor stubbed to count invocations — the
counting is the assertion) and asserts **all 400** proceed to clone with no
cap. Result: **PASS (static verification — loop re-read at
`verify.py:996-1033`; no `len(sources)` / budget check anywhere in the
function; extractor no-dedup instruction at `verify_refs.py:104-105`).**

---

[Exploit Test](../exploit_tests/test_vuln_015_uncapped_clone_fanout.py) · [Back to README](../README.md)
