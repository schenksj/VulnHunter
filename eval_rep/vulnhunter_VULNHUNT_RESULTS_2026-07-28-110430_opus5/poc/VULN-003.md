# VULN-003 — Dedup key marker accepted with zero provenance check (CWE-345)

> **NOT EXECUTED.** Read-only scan. `exploit_tests/test_vuln_003.py` was written
> but not invoked. Static trace over `/Users/schenksj/tmp/x/vulnhunter` @ `8c2e20a`.

| | |
|---|---|
| **Severity** | Medium |
| **CWE** | CWE-345 (Insufficient Verification of Data Authenticity) |
| **Sink** | `/Users/schenksj/tmp/x/vulnhunter/vulnhunter-agent/agent/issues_dedup.py:113-114` |
| **Attacker** | AP-A via trust-M, chained through VULN-002 |
| **Exploit test** | `exploit_tests/test_vuln_003.py` |

## 1. Attacker payload

The `vulnfix_key` is **not a secret** — it is an unkeyed, fully derivable digest:

```python
# issues_extract.py:115-121
raw = f"{location}|{cwe}|{root_cause}".encode()
return hashlib.sha256(raw).hexdigest()[:16]
```

An attacker who knows (or can predict, or can simply enumerate) the finding they
want suppressed computes its key offline. For a finding at `agent/verify_post.py:80`,
CWE-290, root cause *"LLM-authored issue_comment posted verbatim under the operator
identity."*:

```python
import hashlib
loc, cwe, rc = "agent/verify_post.py:80", "CWE-290", "LLM-authored issue_comment posted verbatim under the operator identity."
key = hashlib.sha256(f"{loc}|{cwe}|{rc}".encode()).hexdigest()[:16]
```

The literal text that must appear anywhere in the body of any open issue carrying
the configured label:

```html
<!-- vulnfix-key: 27c9e0bd1f4a6d38 -->
```

(any 16 lowercase hex chars — in fact `_KEY_RE` at `:40` is unbounded `[0-9a-f]+`,
so *any* run of hex digits is accepted). Plantable via VULN-002, or by any user
who can get such text into a labelled issue body.

## 2. Source → sink trace

```
1. ENTRY: VULN-002 plants `<!-- vulnfix-key: 27c9e0bd1f4a6d38 -->` into the body of an
   issue the agent itself creates. That issue carries labels ["security","vulnhunter"]
   by default.
   -> vulnhunter-agent/agent/config.py:660-664   default issue labels
   -> vulnhunter-agent/agent/issues.py:967       _create_issue()

2. NEXT RUN — the poisoned issue is fetched back into the dedup pool.
   -> vulnhunter-agent/agent/issues.py:914       fetch_open_issues_with_label(...)
   -> vulnhunter-agent/agent/issues_fetch.py:97  label filter, default "vulnhunter" (config.py:666-668)
   -> vulnhunter-agent/agent/issues_fetch.py:180 body = str(raw.get("body") or "")
      Field extraction only. No author check, no bot check, no signature check,
      no check that the marker was written by this tool.

3. PROPAGATION: every hex run in every fetched body becomes an authoritative key.
   -> vulnhunter-agent/agent/issues_dedup.py:40
        _KEY_RE = re.compile(r"<!--\s*vulnfix-key:\s*([0-9a-f]+)\s*-->")
        UNBOUNDED `+`, vs `{16}` in verify_extract.py:78 and issue_intake.py:35
   -> vulnhunter-agent/agent/issues_dedup.py:99-100
        def _extract_keys(body): return _KEY_RE.findall(body or "")
   -> vulnhunter-agent/agent/issues_dedup.py:107-110
        for issue in open_issues:
            for k in _extract_keys(issue.body):
                by_key.setdefault(k, []).append(issue.number)

4. SINK: string equality against the harvested set is treated as proof of duplication.
   -> vulnhunter-agent/agent/issues_dedup.py:111-115
        matches: dict[str, list[int]] = {}
        for f in findings:
            if f.vulnfix_key and f.vulnfix_key in by_key:
                matches[f.id] = by_key[f.vulnfix_key]     <-- SINK
        return matches

   `_key_pass` runs unconditionally:
   -> vulnhunter-agent/agent/issues_dedup.py:356  key_hits = _key_pass(findings, open_issues)
      `config.issues.semantic_dedup` gates only :361 — turning it off does NOT
      disable the key pass.

5. IMPACT: the finding is skipped at post time and the run reports success.
   -> vulnhunter-agent/agent/issues.py:928       duplicate_map from DedupDecision.matched_issues
   -> vulnhunter-agent/agent/issues.py:943-958   finding skipped, no issue created
   -> run exits 0
```

## 3. Why the label filter is not a defense

The fetch is label-scoped (`issues_fetch.py:97`, default `"vulnhunter"`), and
applying a label to a *third-party* issue requires triage rights. But the pool is
**self-feeding**: issues the agent creates carry that label by default
(`config.py:660-664`), so a marker planted via VULN-002 into an agent-created
issue is inside the trusted pool with no extra privilege. The label filter is an
incidental property of the fetch query, not an authenticity control — it says
nothing about *who wrote the marker text inside the body*.

## 4. Observable effect

A genuine, confirmed vulnerability is **permanently and silently suppressed**: no
issue is created, no warning is logged that distinguishes a forged match from a
real one, and the run exits 0. The suppression persists for as long as the
planted issue stays open. Combined with VULN-001's `{"findings": []}` variant this
gives an attacker two independent routes to make the scanner report a clean bill
of health on a repository that is not clean.

---

**Exploit test:** [`exploit_tests/test_vuln_003.py`](../exploit_tests/test_vuln_003.py) — NOT RUN (read-only scan) · **Back to:** [Audit report](../README.md)
