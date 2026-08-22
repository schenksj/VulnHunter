# VULN-046 — fail-open privatization plus spoofed `"visibility":"private"` attestation

- **Severity:** Medium
- **CWE:** CWE-636 (fail-open) / CWE-393 (wrong status reported)
- **Phase 2b origin id:** SG-8 NAV VULN-N5
- **Dedupe note:** same defect and same lines as VULN-041 (`GH_HOST` loss) combined with VULN-043 (`|| true` + hardcoded literal). Retained per anti-merge rule; **one fix closes 041, 043 and 046**.

## Step 1 — ENTRY

`prompts/implement.md:160` → `bash scripts/clone_repo.sh "$TARGET_REPO" ".work/clone" --fork`,
with `VULNFIX_GH_HOST=github.corp.example.com` set (the deterministic trigger).

## Step 2 — PROPAGATION

- `scripts/clone_repo.sh:26` sets `GH_HOST=github.corp.example.com`; only `:44` exports it.
- `scripts/clone_repo.sh:50` — `gh api user --jq '.login'` runs against github.com → `FORK_FULL` is built from the wrong account.
- `scripts/clone_repo.sh:55` — `gh repo edit "$FORK_FULL" --visibility private ... || true` hits github.com, returns `HTTP 404` (repo not found there), and the `|| true` swallows it.
- `scripts/clone_repo.sh:58` — `--enable-issues` fails the same way, also swallowed.
- `scripts/clone_repo.sh:96` — `git clone ... "https://github.com/${FORK_FULL}.git"` — host hardcoded.

## Step 3 — SINK

`scripts/clone_repo.sh:99` emits the constant:
```
{"status": "ok", ..., "visibility": "private"}
```

Nothing between `:44` and `:99` ever observes the real visibility.

## IMPACT

The GHE fork created at `:44` retains upstream/default visibility while the
skill's own machine-readable output asserts `"visibility": "private"` and exits
0. Downstream automation and the operator both treat the confidentiality
control as applied. Exploit branches for unfixed vulnerabilities are then pushed
to a repository that is not private.

---

**Exploit test:** [../exploit_tests/test_vuln_046_fail_open_privacy_attestation.py](../exploit_tests/test_vuln_046_fail_open_privacy_attestation.py)
**Report:** [../README.md](../README.md) — see the [VULN-046 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
