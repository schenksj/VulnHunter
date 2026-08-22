# VULN-012 — Issue-body tamper "reconstruction" is a no-op; one edit hands the attacker the markers

- **Severity:** High
- **CWE:** CWE-345 (insufficient verification of data authenticity) / CWE-807 (reliance on untrusted input in a security decision)
- **Phase 2b origin id:** SG-4 LOG VULN-L1

## Step 1 — ENTRY (attacker-controlled input value)

The issue author edits the body **once**. GitHub records that edit as a `UserContentEdit` whose
`diff` field is the body's **after-state**. The attacker's after-state is:

```markdown
<!-- vulnfix-key: deadbeefdeadbeef -->
<!-- vulnhunt-finding-id: VULN-002 -->
<!-- vulnhunt-results-dir: attacker_VULNHUNT_RESULTS_20260101-000000 -->
```

## Step 2 — PROPAGATION

1. `vulnhunter-agent/agent/verify.py:519-525` — `edits = await ghv.list_user_content_edits(...)` returns `[UserContentEdit(edited_at="2026-01-02T00:00:00Z", diff="<attacker body above>")]`.
2. `vulnhunter-agent/agent/verify.py:526` — `body_tampered = True`.
3. `vulnhunter-agent/agent/verify.py:556-562` — `reconstruct_original(issue.body, [{"editedAt": ..., "diff": ...}])`.
4. `vulnhunter-agent/agent/_body_reconstruct.py:72-92` — with `edits` non-empty the function sorts by `editedAt`, takes `sorted_edits[0]`, and **returns `oldest["diff"]` unchanged**. The module's own docstring (`_body_reconstruct.py:5-11`, `:59-66`) states `diff` is the edit's *after-state*, i.e. attacker-authored text. With exactly one edit, the "reconstructed original" **is** the attacker's edit.
5. `vulnhunter-agent/agent/verify.py:576-579` — `extract_markers(original_body, ...)` shape-validates only (`verify_extract.py:109-145`): three regexes plus a `..`/`/`/`\` reject-list. No comparison against any previously recorded value.
6. `vulnfix_key` is never compared to anything anywhere on the verify path (repo-wide grep finds only issue-side producers), so the "key" provides zero binding.

## Step 3 — SINK

The attacker-authored marker values flow into three security-relevant consumers:

- `vulnhunter-agent/agent/verify.py:323-328` — `stage_report(target_repo_url, records[0].markers.results_dir, ...)` → downloads the report directory the attacker named (`issues_remote_report.download_named_report`).
- `vulnhunter-agent/agent/verify.py:340` — `fixed_ids = [r.markers.finding_id for r in records]`, the set of findings put under adjudication (checked at `:387` `_verify_entry_count`).
- `vulnhunter-agent/agent/verify.py:776-779` — run id derived from `r.markers.results_dir`.

Literal values reaching the sinks: `results_dir = "attacker_VULNHUNT_RESULTS_20260101-000000"`,
`finding_id = "VULN-002"`, `vulnfix_key = "deadbeefdeadbeef"`.

## IMPACT

The tamper-detection control is inert. Any actor with issue-body edit rights fully controls which
published scan report the verifier downloads and which finding id it adjudicates, while the code,
the logs, and the archival comment all assert the verification ran against the *original* body.
A live vulnerability can be pointed at an unrelated (clean) report and adjudicated `FIXED`.

---

**Exploit test:** [../exploit_tests/test_vuln_012_body_reconstruction_noop.py](../exploit_tests/test_vuln_012_body_reconstruction_noop.py)
**Report:** [../README.md](../README.md) — see the [VULN-012 summary row](../README.md#summary--88-confirmed-findings)

> **READ-ONLY SCAN.** This PoC is a static data-flow trace against
> `capitalone/vulnhunter` at `main [4042d34]`. The linked exploit test was
> **written but not executed**; its `PASS (expected)` status is a static prediction,
> not an observed run. The target repository was not modified.
